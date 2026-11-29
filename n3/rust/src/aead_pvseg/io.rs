//! Streaming seal/open for format 0x22 with bounded memory.
//!
//! Seal is a single pass over the plaintext with one-segment lookahead (to set
//! the last-segment flag). Each segment is POLYVAL-SIV sealed independently;
//! the final tag, which binds the tag list, segment count and total length, is
//! written after the last segment. Seekable input is not required for seal, so
//! stdin works.
//!
//! Open is two passes over a seekable blob:
//!   1. Walk stored segment tags (seeking over ciphertext), verify the final
//!      tag, and allocate no plaintext.
//!   2. Rewind and decrypt+verify segments in batches of at most
//!      [`BATCH_SEGS_PER_THREAD`] * threads, writing plaintext to the sink.
//! If pass 2 fails after some plaintext was written, the caller MUST discard
//! the sink (n3file writes to a private temp and publishes only on success).
//! Non-seekable ciphertext (stdin) must be spooled to a file first.
//!
//! The in-memory [`AeadPvSeg::seal`] / [`AeadPvSeg::open`] APIs keep the
//! historical 1 GiB cap. This streaming path does not; it only refuses a
//! message whose stored-tag list would exceed [`STREAM_MAX_TAG_LIST`] or
//! whose lengths overflow.
//!
//! Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.

use super::{
    ad_digest, fin_bind, seg_bind, seg_size, AeadPvSeg, BatchStatus, Job, BATCH_SEGS_PER_THREAD,
    HEADER_LEN, MAX_THREADS, MIN_BLOB_LEN, PVS_FORMAT, TRAILER_LEN,
};
#[cfg(test)]
use super::worker_panic_hook;
use crate::aead::{ct_eq, AeadError, AEAD_NONCE_LEN, TAG_LEN};
use crate::SPONGE_PREFIX;
use std::io::{self, Read, Seek, SeekFrom, Write};
use zeroize::{Zeroize, Zeroizing};

/// Refuse a stream whose stored-tag list would exceed this many bytes (256 MiB).
/// That is 8,388,608 segments: 256 GiB of plaintext at 32 KiB, 2 TiB at 256 KiB.
pub const STREAM_MAX_TAG_LIST: usize = 256 << 20;

/// Error from a streaming seal or open: an AEAD failure, or an I/O error.
#[derive(Debug)]
pub enum StreamError {
    Aead(AeadError),
    Io(io::Error),
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamError::Aead(e) => write!(f, "{e}"),
            StreamError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for StreamError {}

impl From<AeadError> for StreamError {
    fn from(e: AeadError) -> Self {
        StreamError::Aead(e)
    }
}

impl From<io::Error> for StreamError {
    fn from(e: io::Error) -> Self {
        StreamError::Io(e)
    }
}

/// Lengths produced by a streaming seal or a successful streaming open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamSummary {
    pub msg_len: u64,
    pub nseg: u64,
}

struct Layout {
    seg: usize,
    nseg: u64,
    msg_len: u64,
}

fn layout_from_body(body_len: u64, seg: usize) -> Result<Layout, AeadError> {
    let stride = (seg + TAG_LEN) as u64;
    if body_len < TAG_LEN as u64 {
        return Err(AeadError::BadFormat);
    }
    let nseg = body_len.div_ceil(stride);
    if nseg == 0 {
        return Err(AeadError::BadFormat);
    }
    let rem = body_len - (nseg - 1) * stride;
    if rem < TAG_LEN as u64 || (rem == TAG_LEN as u64 && nseg > 1) {
        return Err(AeadError::BadFormat);
    }
    let msg_len = body_len - (TAG_LEN as u64) * nseg;
    Ok(Layout { seg, nseg, msg_len })
}

fn seg_plain_len(layout: &Layout, i: u64) -> usize {
    if i + 1 == layout.nseg {
        (layout.msg_len - i * layout.seg as u64) as usize
    } else {
        layout.seg
    }
}

fn read_upto<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0usize;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

fn tag_list_would_exceed(nseg: u64) -> bool {
    nseg.checked_mul(TAG_LEN as u64).map_or(true, |v| v > STREAM_MAX_TAG_LIST as u64)
}

impl AeadPvSeg {
    /// Seal `input` to `output` with bounded memory. One pass, one-segment
    /// lookahead. Bytes are identical to [`Self::seal_with_code`] for every
    /// message the in-memory path accepts. `threads` is a hint; output bytes
    /// never depend on it.
    pub fn seal_reader<R: Read, W: Write + ?Sized>(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        ad: &[u8],
        mut input: R,
        output: &mut W,
        code: u8,
        threads: usize,
    ) -> Result<StreamSummary, StreamError> {
        let seg = seg_size(code)?;
        let threads = threads.clamp(1, MAX_THREADS);
        let batch_n = (BATCH_SEGS_PER_THREAD * threads).max(1);
        let mut hdr = [0u8; HEADER_LEN];
        hdr[..5].copy_from_slice(SPONGE_PREFIX);
        hdr[5] = PVS_FORMAT;
        hdr[6] = code;
        hdr[7..].copy_from_slice(nonce);
        output.write_all(&hdr)?;
        let adh = ad_digest(ad);
        let mut tags = Vec::new();
        let mut msg_len: u64 = 0;
        let mut nseg: u64 = 0;
        let mut pending: Vec<Vec<u8>> = Vec::with_capacity(batch_n);

        let mut cur = vec![0u8; seg];
        let mut cur_n = read_upto(&mut input, &mut cur)?;

        if cur_n == 0 {
            if tag_list_would_exceed(1) {
                return Err(StreamError::Aead(AeadError::TooLong));
            }
            self.seal_one(&hdr, &adh, 0, true, &[], output, &mut tags)?;
            nseg = 1;
        } else {
            loop {
                if tag_list_would_exceed(nseg + pending.len() as u64 + 1) {
                    return Err(StreamError::Aead(AeadError::TooLong));
                }
                if cur_n < seg {
                    if !pending.is_empty() {
                        let count = pending.len() as u64;
                        self.seal_non_last_batch(&hdr, &adh, nseg, &mut pending, threads, output, &mut tags)?;
                        nseg += count;
                    }
                    self.seal_one(&hdr, &adh, nseg, true, &cur[..cur_n], output, &mut tags)?;
                    msg_len = msg_len.checked_add(cur_n as u64).ok_or(AeadError::TooLong)?;
                    nseg += 1;
                    cur[..cur_n].zeroize();
                    break;
                }
                // Full segment: peek the next one to learn whether this is last.
                let mut next = vec![0u8; seg];
                let next_n = read_upto(&mut input, &mut next)?;
                if next_n == 0 {
                    if !pending.is_empty() {
                        let count = pending.len() as u64;
                        self.seal_non_last_batch(&hdr, &adh, nseg, &mut pending, threads, output, &mut tags)?;
                        nseg += count;
                    }
                    self.seal_one(&hdr, &adh, nseg, true, &cur[..seg], output, &mut tags)?;
                    msg_len = msg_len.checked_add(seg as u64).ok_or(AeadError::TooLong)?;
                    nseg += 1;
                    cur.zeroize();
                    break;
                }
                // `cur` is a full non-last segment.
                let mut owned = vec![0u8; seg];
                owned.copy_from_slice(&cur[..seg]);
                pending.push(owned);
                cur.zeroize();
                cur = next;
                cur_n = next_n;
                msg_len = msg_len.checked_add(seg as u64).ok_or(AeadError::TooLong)?;
                if pending.len() >= batch_n {
                    let count = pending.len() as u64;
                    self.seal_non_last_batch(&hdr, &adh, nseg, &mut pending, threads, output, &mut tags)?;
                    nseg += count;
                }
            }
        }

        let (fa, fnn) = fin_bind(&hdr, &adh, nseg, msg_len);
        let ft = self.pv.tag_of(&fa, &fnn, &tags);
        output.write_all(&ft)?;
        tags.zeroize();
        Ok(StreamSummary { msg_len, nseg })
    }

    fn seal_one<W: Write + ?Sized>(
        &self,
        hdr: &[u8; HEADER_LEN],
        adh: &[u8; 32],
        idx: u64,
        last: bool,
        pt: &[u8],
        output: &mut W,
        tags: &mut Vec<u8>,
    ) -> Result<(), StreamError> {
        let (sa, sn) = seg_bind(hdr, adh, idx, last);
        let mut buf = Zeroizing::new(pt.to_vec());
        let tag = self.pv.tag_of(&sa, &sn, &buf);
        if !buf.is_empty() {
            self.pv.ctr_xor_from(&sn, &tag, &mut buf, 0);
        }
        output.write_all(&tag)?;
        output.write_all(&buf)?;
        tags.extend_from_slice(&tag);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_non_last_batch<W: Write + ?Sized>(
        &self,
        hdr: &[u8; HEADER_LEN],
        adh: &[u8; 32],
        first_idx: u64,
        segs: &mut Vec<Vec<u8>>,
        threads: usize,
        output: &mut W,
        tags: &mut Vec<u8>,
    ) -> Result<(), StreamError> {
        let n = segs.len();
        if n == 0 {
            return Ok(());
        }
        let mut outs: Vec<Vec<u8>> = segs
            .iter()
            .map(|p| {
                let mut o = vec![0u8; TAG_LEN + p.len()];
                o[TAG_LEN..].copy_from_slice(p);
                o
            })
            .collect();
        let workers = threads.clamp(1, MAX_THREADS).min(n);
        if workers <= 1 {
            for (i, o) in outs.iter_mut().enumerate() {
                self.seal_prepared(hdr, adh, first_idx + i as u64, false, o);
            }
        } else {
            let chunk = n.div_ceil(workers);
            std::thread::scope(|s| {
                let mut first = 0usize;
                for c in outs.chunks_mut(chunk) {
                    let base = first_idx + first as u64;
                    let nthis = c.len();
                    let (hdr, adh) = (hdr, adh);
                    s.spawn(move || {
                        for (k, o) in c.iter_mut().enumerate() {
                            self.seal_prepared(hdr, adh, base + k as u64, false, o);
                        }
                    });
                    first += nthis;
                }
            });
        }
        for o in &outs {
            output.write_all(o)?;
            tags.extend_from_slice(&o[..TAG_LEN]);
        }
        for o in &mut outs {
            o.zeroize();
        }
        for p in segs.iter_mut() {
            p.zeroize();
        }
        segs.clear();
        Ok(())
    }

    fn seal_prepared(&self, hdr: &[u8; HEADER_LEN], adh: &[u8; 32], idx: u64, last: bool, o: &mut [u8]) {
        let (t, ct) = o.split_at_mut(TAG_LEN);
        let (sa, sn) = seg_bind(hdr, adh, idx, last);
        let tag = self.pv.tag_of(&sa, &sn, ct);
        t.copy_from_slice(&tag);
        if !ct.is_empty() {
            self.pv.ctr_xor_from(&sn, &tag, ct, 0);
        }
    }

    /// Open a seekable 0x22 blob with bounded memory. The final tag is verified
    /// before any decrypt. Plaintext is written to `output` only after that
    /// check; a later segment-tag failure may have written earlier batches, so
    /// the caller must discard `output` on `Err` (n3file uses a private temp).
    pub fn open_seek<R: Read + Seek, W: Write + ?Sized>(
        &self,
        ad: &[u8],
        input: &mut R,
        output: &mut W,
        threads: usize,
    ) -> Result<StreamSummary, StreamError> {
        let start = input.stream_position()?;
        let end = input.seek(SeekFrom::End(0))?;
        let blob_len = end.checked_sub(start).ok_or(AeadError::BadFormat)?;
        input.seek(SeekFrom::Start(start))?;
        if blob_len < MIN_BLOB_LEN as u64 {
            return Err(StreamError::Aead(AeadError::TooShort));
        }

        let mut hdr = [0u8; HEADER_LEN];
        input.read_exact(&mut hdr)?;
        if &hdr[..5] != SPONGE_PREFIX {
            return Err(StreamError::Aead(AeadError::BadPrefix));
        }
        if hdr[5] != PVS_FORMAT {
            return Err(StreamError::Aead(AeadError::BadFormat));
        }
        let seg = seg_size(hdr[6])?;
        let body_len = blob_len - HEADER_LEN as u64 - TRAILER_LEN as u64;
        let layout = layout_from_body(body_len, seg)?;
        if tag_list_would_exceed(layout.nseg) {
            return Err(StreamError::Aead(AeadError::TooLong));
        }
        let nseg_us = usize::try_from(layout.nseg).map_err(|_| AeadError::TooLong)?;

        let mut tags = vec![0u8; nseg_us * TAG_LEN];
        for i in 0..layout.nseg {
            let off = (i as usize) * TAG_LEN;
            input.read_exact(&mut tags[off..off + TAG_LEN])?;
            let clen = seg_plain_len(&layout, i);
            input.seek(SeekFrom::Current(clen as i64))?;
        }
        let mut trailer = [0u8; TRAILER_LEN];
        input.read_exact(&mut trailer)?;

        let adh = ad_digest(ad);
        let (fa, fnn) = fin_bind(&hdr, &adh, layout.nseg, layout.msg_len);
        let fin = self.pv.tag_of(&fa, &fnn, &tags);
        tags.zeroize();
        if !ct_eq(&fin, &trailer) {
            return Err(StreamError::Aead(AeadError::AuthFailed));
        }

        // Pass 2: decrypt and verify, now that the tag list and lengths are authentic.
        input.seek(SeekFrom::Start(start + HEADER_LEN as u64))?;
        let threads = threads.clamp(1, MAX_THREADS);
        let per_batch = (BATCH_SEGS_PER_THREAD * threads).max(1);
        let mut idx = 0u64;
        while idx < layout.nseg {
            let remaining = (layout.nseg - idx) as usize;
            let nb = per_batch.min(remaining);
            let bytes: usize = (0..nb).map(|k| seg_plain_len(&layout, idx + k as u64)).sum();
            let mut packed = vec![0u8; bytes + nb * TAG_LEN];
            let mut pt = Zeroizing::new(vec![0u8; bytes]);
            {
                let mut woff = 0usize;
                for k in 0..nb {
                    let l = seg_plain_len(&layout, idx + k as u64);
                    let rec = TAG_LEN + l;
                    input.read_exact(&mut packed[woff..woff + rec])?;
                    woff += rec;
                }
            }
            let mut jobs: Vec<Job<'_>> = Vec::with_capacity(nb);
            {
                let mut poff = 0usize;
                let mut region = &mut pt[..];
                for k in 0..nb {
                    let l = seg_plain_len(&layout, idx + k as u64);
                    let rec = TAG_LEN + l;
                    let (pt_part, rest) = std::mem::take(&mut region).split_at_mut(l);
                    region = rest;
                    let i = idx + k as u64;
                    jobs.push(Job {
                        idx: usize::try_from(i).map_err(|_| AeadError::TooLong)?,
                        last: i + 1 == layout.nseg,
                        blk: &packed[poff..poff + rec],
                        pt: pt_part,
                    });
                    poff += rec;
                }
            }
            let workers = threads.min(jobs.len());
            let status = if workers <= 1 {
                if jobs.iter_mut().fold(true, |a, j| a & self.verify_job(&hdr, &adh, j)) {
                    BatchStatus::Ok
                } else {
                    BatchStatus::AuthFailed
                }
            } else {
                let chunk = jobs.len().div_ceil(workers);
                let mut status = BatchStatus::Ok;
                #[cfg(test)]
                let _hook_guard = worker_panic_hook::guard_workers();
                std::thread::scope(|s| {
                    let hs: Vec<_> = jobs
                        .chunks_mut(chunk)
                        .map(|c| {
                            let (hdr, adh) = (&hdr, &adh);
                            s.spawn(move || {
                                #[cfg(test)]
                                worker_panic_hook::maybe_inject();
                                c.iter_mut().fold(true, |a, j| a & self.verify_job(hdr, adh, j))
                            })
                        })
                        .collect();
                    for h in hs {
                        match h.join() {
                            Ok(true) => {}
                            Ok(false) => {
                                if matches!(status, BatchStatus::Ok) {
                                    status = BatchStatus::AuthFailed;
                                }
                            }
                            Err(_) => status = BatchStatus::WorkerPanic,
                        }
                    }
                });
                status
            };
            drop(jobs);
            packed.zeroize();
            match status {
                BatchStatus::Ok => {
                    output.write_all(&pt)?;
                    pt.zeroize();
                }
                BatchStatus::AuthFailed => {
                    pt.zeroize();
                    return Err(StreamError::Aead(AeadError::AuthFailed));
                }
                BatchStatus::WorkerPanic => {
                    pt.zeroize();
                    return Err(StreamError::Aead(AeadError::Internal));
                }
            }
            idx += nb as u64;
        }
        Ok(StreamSummary { msg_len: layout.msg_len, nseg: layout.nseg })
    }
}

#[cfg(test)]
mod tests {
    use crate::aead::{AEAD_NONCE_LEN, TAG_LEN};
    use crate::aead_pvseg::{AeadPvSeg, HEADER_LEN, SIZE_CODES};
    use crate::SEED_LEN;
    use std::io::Cursor;

    fn seed(k: u8) -> [u8; SEED_LEN] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0xA5) ^ k)
    }
    fn data(n: usize) -> Vec<u8> {
        let mut x: u64 = 0x9E3779B97F4A7C15;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn stream_matches_in_memory_many_sizes_and_codes() {
        let a = AeadPvSeg::new(&seed(0));
        let nonce = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        for (code, seg) in SIZE_CODES.iter().copied().enumerate() {
            let sizes = [
                0usize,
                1,
                17,
                1000,
                seg - 1,
                seg,
                seg + 1,
                2 * seg,
                2 * seg + 5,
                3 * seg - 1,
                3 * seg,
            ];
            for &n in &sizes {
                // Keep the 256 KiB code cases from getting huge in unit tests:
                // all of these stay at or under 3 segments.
                let pt = data(n);
                for threads in [1usize, 2, 4] {
                    let mem = a.seal_with_code(&nonce, b"ad", &pt, code as u8, threads).unwrap();
                    let mut streamed = Vec::new();
                    let sum = a
                        .seal_reader(&nonce, b"ad", pt.as_slice(), &mut streamed, code as u8, threads)
                        .unwrap();
                    assert_eq!(sum.msg_len, n as u64, "code={code} n={n} t={threads}");
                    assert_eq!(mem, streamed, "seal identity code={code} n={n} t={threads}");
                    let mut opened = Vec::new();
                    let o = a
                        .open_seek(b"ad", &mut Cursor::new(&streamed), &mut opened, threads)
                        .unwrap();
                    assert_eq!(o.msg_len, n as u64);
                    assert_eq!(opened, pt, "open identity code={code} n={n} t={threads}");
                }
            }
        }
    }

    #[test]
    fn stream_thread_count_does_not_change_bytes() {
        let a = AeadPvSeg::new(&seed(1));
        let nonce = [7u8; 16];
        let pt = data((64 << 10) + 100);
        let mut a1 = Vec::new();
        let mut a4 = Vec::new();
        a.seal_reader(&nonce, b"x", pt.as_slice(), &mut a1, 1, 1).unwrap();
        a.seal_reader(&nonce, b"x", pt.as_slice(), &mut a4, 1, 4).unwrap();
        assert_eq!(a1, a4);
        assert_eq!(a.seal_with_code(&nonce, b"x", &pt, 1, 8).unwrap(), a1);
    }

    #[test]
    fn stream_open_rejects_tamper_truncate_extend() {
        let a = AeadPvSeg::new(&seed(0));
        let nonce = [3u8; 16];
        let pt = data((32 << 10) + 100);
        let mut ct = Vec::new();
        a.seal_reader(&nonce, b"ad", pt.as_slice(), &mut ct, 0, 2).unwrap();
        let mut cases = Vec::new();
        for i in 0..HEADER_LEN {
            let mut v = ct.clone();
            v[i] ^= 1;
            cases.push(v);
        }
        for off in [HEADER_LEN, HEADER_LEN + TAG_LEN, ct.len() - 1, ct.len() - 32] {
            let mut v = ct.clone();
            v[off] ^= 0x80;
            cases.push(v);
        }
        cases.push(ct[..ct.len() - 1].to_vec());
        cases.push(ct[..HEADER_LEN].to_vec());
        let mut ext = ct.clone();
        ext.push(0);
        cases.push(ext);
        // Flip the second segment tag (length-preserving; two-segment blob).
        {
            let stride = (32 << 10) + TAG_LEN;
            if ct.len() > HEADER_LEN + stride + 1 {
                let mut v = ct.clone();
                v[HEADER_LEN + stride] ^= 0x01;
                cases.push(v);
            }
        }
        for v in &cases {
            let mut out = Vec::new();
            let r = a.open_seek(b"ad", &mut Cursor::new(v.as_slice()), &mut out, 2);
            assert!(r.is_err(), "accepted a tampered blob of {} bytes", v.len());
            assert!(out.is_empty(), "released {} plaintext bytes on error", out.len());
        }
        let mut out = Vec::new();
        a.open_seek(b"ad", &mut Cursor::new(&ct), &mut out, 2).unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn stream_matches_official_kats() {
        let path = format!(
            "{}/../vectors/aead_pvseg22_kats.txt",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        let mut n = 0usize;
        for (lineno, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(parts.len(), 6, "KAT line {}", lineno + 1);
            let seed_b = unhex(parts[0]);
            let nonce_b = unhex(parts[1]);
            let ad = if parts[2] == "-" { Vec::new() } else { unhex(parts[2]) };
            let msg = if parts[3] == "-" { Vec::new() } else { unhex(parts[3]) };
            let code: u8 = parts[4].parse().unwrap();
            let want = unhex(parts[5]);
            let mut seed = [0u8; SEED_LEN];
            seed.copy_from_slice(&seed_b);
            let mut nonce = [0u8; AEAD_NONCE_LEN];
            nonce.copy_from_slice(&nonce_b);
            let a = AeadPvSeg::new(&seed);
            let mem = a.seal_with_code(&nonce, &ad, &msg, code, 1).unwrap();
            assert_eq!(mem, want, "in-memory KAT line {}", lineno + 1);
            let mut streamed = Vec::new();
            a.seal_reader(&nonce, &ad, msg.as_slice(), &mut streamed, code, 3).unwrap();
            assert_eq!(streamed, want, "stream seal KAT line {}", lineno + 1);
            let mut opened = Vec::new();
            a.open_seek(&ad, &mut Cursor::new(&want), &mut opened, 2).unwrap();
            assert_eq!(opened, msg, "stream open KAT line {}", lineno + 1);
            n += 1;
        }
        assert!(n >= 6, "expected at least 6 KATs, got {n}");
    }
}
