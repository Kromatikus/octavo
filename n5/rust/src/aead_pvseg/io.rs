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
    ad_digest, fin_bind, seg_bind, seg_size, AeadPvSeg, Job, BATCH_SEGS_PER_THREAD,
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
        // V2: one persistent worker pool for the whole stream; the calling thread reads
        // (one-segment lookahead for the last flag) and writes in order while workers seal.
        // In flight: at most `depth` segments (bounded memory).
        let depth = (BATCH_SEGS_PER_THREAD * 2 * threads).max(2);
        let mut cur = Zeroizing::new(vec![0u8; seg]);
        let mut cur_n = read_upto(&mut input, &mut cur)?;
        let mut idx: u64 = 0;
        let mut done = false;
        let (hdr_r, adh_r) = (&hdr, &adh);
        let r = crate::pipe::run(
            threads,
            depth,
            || -> Result<Option<(u64, bool, Vec<u8>)>, StreamError> {
                if done {
                    return Ok(None);
                }
                if tag_list_would_exceed(idx + 1) {
                    return Err(StreamError::Aead(AeadError::TooLong));
                }
                let (last, n) = if cur_n < seg {
                    (true, cur_n)
                } else {
                    // Full segment: peek the next one to learn whether this is last.
                    let mut next = Zeroizing::new(vec![0u8; seg]);
                    let next_n = read_upto(&mut input, &mut next)?;
                    if next_n == 0 {
                        (true, seg)
                    } else {
                        let mut o = vec![0u8; TAG_LEN + seg];
                        o[TAG_LEN..].copy_from_slice(&cur[..seg]);
                        cur = next;
                        cur_n = next_n;
                        msg_len = msg_len.checked_add(seg as u64).ok_or(AeadError::TooLong)?;
                        let i = idx;
                        idx += 1;
                        return Ok(Some((i, false, o)));
                    }
                };
                let mut o = vec![0u8; TAG_LEN + n];
                o[TAG_LEN..].copy_from_slice(&cur[..n]);
                cur.zeroize();
                msg_len = msg_len.checked_add(n as u64).ok_or(AeadError::TooLong)?;
                done = true;
                let i = idx;
                idx += 1;
                debug_assert!(last);
                Ok(Some((i, last, o)))
            },
            |(i, last, mut o): (u64, bool, Vec<u8>)| {
                self.seal_prepared(hdr_r, adh_r, i, last, &mut o);
                o
            },
            |mut o: Vec<u8>| -> Result<(), StreamError> {
                if let Err(e) = output.write_all(&o) {
                    o.zeroize();
                    return Err(StreamError::Io(e));
                }
                tags.extend_from_slice(&o[..TAG_LEN]);
                nseg += 1;
                o.zeroize();
                Ok(())
            },
            || StreamError::Aead(AeadError::Internal),
        );
        if let Err(e) = r {
            tags.zeroize();
            return Err(e);
        }
        let (fa, fnn) = fin_bind(&hdr, &adh, nseg, msg_len);
        let ft = self.pv.tag_of(&fa, &fnn, &tags);
        output.write_all(&ft)?;
        tags.zeroize();
        Ok(StreamSummary { msg_len, nseg })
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

    /// Open a seekable 0x32 blob with bounded memory. The final tag is verified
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
        // V2: persistent worker pool; the calling thread reads records and writes verified
        // plaintext in order while workers decrypt+verify. At most `depth` segments in flight.
        input.seek(SeekFrom::Start(start + HEADER_LEN as u64))?;
        let threads = threads.clamp(1, MAX_THREADS);
        let depth = (BATCH_SEGS_PER_THREAD * 2 * threads).max(2);
        #[cfg(test)]
        let _hook_guard = worker_panic_hook::guard_workers();
        let mut idx = 0u64;
        let (hdr_r, adh_r, layout_r) = (&hdr, &adh, &layout);
        crate::pipe::run(
            threads,
            depth,
            || -> Result<Option<(u64, Vec<u8>)>, StreamError> {
                if idx >= layout_r.nseg {
                    return Ok(None);
                }
                let l = seg_plain_len(layout_r, idx);
                let mut rec = vec![0u8; TAG_LEN + l];
                input.read_exact(&mut rec)?;
                let i = idx;
                idx += 1;
                Ok(Some((i, rec)))
            },
            |(i, rec): (u64, Vec<u8>)| -> Option<Zeroizing<Vec<u8>>> {
                #[cfg(test)]
                worker_panic_hook::maybe_inject();
                let mut pt = Zeroizing::new(vec![0u8; rec.len() - TAG_LEN]);
                let ok = match usize::try_from(i) {
                    Ok(iu) => {
                        let mut j = Job { idx: iu, last: i + 1 == layout_r.nseg, blk: &rec, pt: &mut pt[..] };
                        self.verify_job(hdr_r, adh_r, &mut j)
                    }
                    Err(_) => false,
                };
                if ok {
                    Some(pt)
                } else {
                    None // pt is wiped on drop
                }
            },
            |r: Option<Zeroizing<Vec<u8>>>| -> Result<(), StreamError> {
                match r {
                    Some(pt) => {
                        output.write_all(&pt)?;
                        Ok(())
                    }
                    None => Err(StreamError::Aead(AeadError::AuthFailed)),
                }
            },
            || StreamError::Aead(AeadError::Internal),
        )?;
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
        // N5 0x32 KATs from the independent Python reference (tools/gen_n5_vectors.py).
        use sha2::{Digest, Sha256};
        let path = format!("{}/../vectors/aead_stream_n5_kats.txt", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        let seed_hex = text.lines().find_map(|l| l.strip_prefix("# seed ")).expect("seed line");
        let mut seed = [0u8; SEED_LEN];
        seed.copy_from_slice(&unhex(seed_hex.trim()));
        let a = AeadPvSeg::new(&seed);
        let mut n = 0usize;
        for (lineno, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(parts.len(), 7, "KAT line {}", lineno + 1);
            let code: u8 = parts[0].parse().unwrap();
            let len: usize = parts[1].parse().unwrap();
            let salt: u8 = parts[2].parse().unwrap();
            let ad = if parts[3] == "-" { Vec::new() } else { unhex(parts[3]) };
            let mut nonce = [0u8; AEAD_NONCE_LEN];
            nonce.copy_from_slice(&unhex(parts[4]));
            let blen: usize = parts[5].parse().unwrap();
            let msg: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31) ^ salt ^ (i >> 8) as u8).collect();
            let hexd = |b: &[u8]| Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect::<String>();
            let mem = a.seal_with_code(&nonce, &ad, &msg, code, 1).unwrap();
            assert_eq!(mem.len(), blen, "in-memory KAT length line {}", lineno + 1);
            assert_eq!(hexd(&mem), parts[6], "in-memory KAT line {}", lineno + 1);
            let mut streamed = Vec::new();
            a.seal_reader(&nonce, &ad, msg.as_slice(), &mut streamed, code, 3).unwrap();
            assert_eq!(streamed, mem, "stream seal KAT line {}", lineno + 1);
            let mut opened = Vec::new();
            a.open_seek(&ad, &mut Cursor::new(&mem), &mut opened, 2).unwrap();
            assert_eq!(opened, msg, "stream open KAT line {}", lineno + 1);
            n += 1;
        }
        assert!(n >= 6, "expected at least 6 KATs, got {n}");
    }
}
