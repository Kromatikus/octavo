//! EXPERIMENTAL SN3C/ segmented AEAD, format 0x21: "N3-POLYVAL-SIV-SEG". Every segment is sealed with
//! the unchanged 0x1E POLYVAL-SIV (`AeadPv::tag_of` then CTR from that tag), STREAM-style, so segments
//! are independent and can be sealed and opened on separate cores. Homemade, unattacked, not wired
//! into n3file. Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
//! The exact byte layout is in FORMAT.md at the repository root of this lab folder.
//!
//! Summary:
//! * Header (23 bytes): "SN3C/" || 0x21 || size_code(1) || nonce(16). size_code 0..3 = 32/64/128/256 KiB;
//!   any other value is rejected (`BadFormat`). No length field: the message length comes from the blob length.
//! * Segments: ceil(len/seg) of them (one empty segment for the empty message), each `tag(32) || ct`.
//!   All but the last carry exactly `seg` plaintext bytes; the last carries 1..=seg (or 0 only if the whole
//!   message is empty).
//! * Per-segment binding. `adh = SHA-256("SN3S2/AD" || u64le(|AD|) || AD)`.
//!   `seg_ad(i, last) = header(23) || adh(32) || u64le(i) || last(1)`   (64 bytes, passed as the 0x1E AD, so the
//!   whole header, the user AD, the index and the last flag are inside every segment's POLYVAL).
//!   `seg_nonce(i, last) = SHA-256("SN3S2/SEGNONCE" || seg_ad(i, last))[..16]` (the 0x1E nonce; it feeds the per-nonce
//!   POLYVAL key, the tag input and every CTR block).
//! * Keys: the 0x1E key schedule is run on a seed derived from the master seed with a 0x21-specific KDF, so
//!   0x1E / 0x1F / 0x20 / 0x21 never share keys.
//! * Sealer picks `seg = nearest of {32,64,128,256} KiB to clamp(len / (4 * threads), 32 KiB, 256 KiB)`.
//!   The opener reads the code from the header and works with any thread count.
//! * Opener processes bounded batches of at most `2 * threads` segments (see [`batch_cap_bytes`]): each batch
//!   is decrypted, verified, and only then committed, and the first failing batch aborts everything.
//!   `open` returns plaintext only if every segment (including the last-flag one) verifies.
//!   `open_stream` hands verified plaintext to a sink batch by batch with only the batch scratch in memory;
//!   a truncation or later tamper is then reported at the end, after earlier batches were released.

use crate::aead::{ct_eq, AeadError, AEAD_NONCE_LEN, MAX_MSG_LEN, TAG_LEN};
use crate::aead_pv::{wipe, AeadPv};
use crate::{SEED_LEN, SPONGE_PREFIX};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const PVS_FORMAT: u8 = 0x21;
/// Allowed segment sizes, indexed by the header size code.
pub const SIZE_CODES: [usize; 4] = [32 << 10, 64 << 10, 128 << 10, 256 << 10];
pub const HEADER_LEN: usize = 5 + 1 + 1 + AEAD_NONCE_LEN; // 23
/// Worker threads are clamped to 1..=MAX_THREADS (hint only; output bytes never depend on it).
pub const MAX_THREADS: usize = 64;
/// Opener batch = BATCH_SEGS_PER_THREAD segments per worker.
pub const BATCH_SEGS_PER_THREAD: usize = 2;

const SEG_AD_LEN: usize = HEADER_LEN + 32 + 8 + 1; // 64

/// Size code the sealer picks: nearest allowed size to clamp(len / (4 * threads), 32 KiB, 256 KiB).
pub fn pick_code(len: usize, threads: usize) -> u8 {
    let t = threads.clamp(1, MAX_THREADS);
    let raw = (len / (4 * t)).clamp(SIZE_CODES[0], SIZE_CODES[3]);
    let mut best = 0usize;
    for (i, s) in SIZE_CODES.iter().enumerate() {
        if s.abs_diff(raw) < SIZE_CODES[best].abs_diff(raw) {
            best = i;
        }
    }
    best as u8
}

fn nsegs(len: usize, seg: usize) -> usize {
    ((len + seg - 1) / seg).max(1)
}

/// Total bytes added to a message of `len` bytes sealed with `code`: 23 + 32 * nseg.
pub fn overhead(len: usize, code: u8) -> usize {
    HEADER_LEN + TAG_LEN * nsegs(len, SIZE_CODES[code as usize])
}

/// Upper bound on plaintext bytes the opener holds in flight (decrypt scratch of `open_stream`):
/// `threads * seg * 2`, threads clamped to 1..=64.
pub fn batch_cap_bytes(code: u8, threads: usize) -> usize {
    SIZE_CODES[code as usize] * BATCH_SEGS_PER_THREAD * threads.clamp(1, MAX_THREADS)
}

fn kdf_seed(seed: &[u8; SEED_LEN]) -> [u8; SEED_LEN] {
    let mut out = [0u8; SEED_LEN];
    for (ctr, chunk) in out.chunks_mut(32).enumerate() {
        let mut h = Sha256::new();
        h.update(SPONGE_PREFIX);
        h.update([PVS_FORMAT]);
        h.update(b"SEG-SEED");
        h.update((ctr as u32).to_be_bytes());
        h.update(seed);
        chunk.copy_from_slice(&h.finalize());
    }
    out
}

fn ad_digest(ad: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SN3S2/AD");
    h.update((ad.len() as u64).to_le_bytes());
    h.update(ad);
    h.finalize().into()
}

/// (segment AD, segment nonce) for segment `idx`.
fn seg_bind(hdr: &[u8; HEADER_LEN], adh: &[u8; 32], idx: u64, last: bool) -> ([u8; SEG_AD_LEN], [u8; 16]) {
    let mut sa = [0u8; SEG_AD_LEN];
    sa[..HEADER_LEN].copy_from_slice(hdr);
    sa[HEADER_LEN..HEADER_LEN + 32].copy_from_slice(adh);
    sa[HEADER_LEN + 32..HEADER_LEN + 40].copy_from_slice(&idx.to_le_bytes());
    sa[SEG_AD_LEN - 1] = last as u8;
    let mut h = Sha256::new();
    h.update(b"SN3S2/SEGNONCE");
    h.update(sa);
    let d = h.finalize();
    let mut n = [0u8; 16];
    n.copy_from_slice(&d[..16]);
    (sa, n)
}

struct Parsed<'a> {
    seg: usize,
    hdr: [u8; HEADER_LEN],
    body: &'a [u8],
    nseg: usize,
    msg_len: usize,
}

fn parse(blob: &[u8]) -> Result<Parsed<'_>, AeadError> {
    if blob.len() < HEADER_LEN + TAG_LEN {
        return Err(AeadError::TooShort);
    }
    if &blob[..5] != SPONGE_PREFIX {
        return Err(AeadError::BadPrefix);
    }
    if blob[5] != PVS_FORMAT {
        return Err(AeadError::BadFormat);
    }
    let code = blob[6] as usize;
    if code >= SIZE_CODES.len() {
        return Err(AeadError::BadFormat);
    }
    let seg = SIZE_CODES[code];
    let mut hdr = [0u8; HEADER_LEN];
    hdr.copy_from_slice(&blob[..HEADER_LEN]);
    let body = &blob[HEADER_LEN..];
    let stride = seg + TAG_LEN;
    let nseg = (body.len() + stride - 1) / stride;
    let rem = body.len() - (nseg - 1) * stride;
    // the last segment needs a full tag; an empty last segment is only legal for the empty message
    if rem < TAG_LEN || (rem == TAG_LEN && nseg > 1) {
        return Err(AeadError::BadFormat);
    }
    let msg_len = body.len() - TAG_LEN * nseg;
    if msg_len > MAX_MSG_LEN {
        return Err(AeadError::TooLong);
    }
    Ok(Parsed { seg, hdr, body, nseg, msg_len })
}

/// Where verified plaintext goes. `region(n)` hands out the next `n` bytes the batch decrypts into.
trait Dst {
    fn region(&mut self, n: usize) -> &mut [u8];
    fn commit(&mut self, n: usize);
    fn abort(&mut self);
}

struct VecDst {
    v: Vec<u8>,
    pos: usize,
}
impl Dst for VecDst {
    fn region(&mut self, n: usize) -> &mut [u8] {
        let p = self.pos;
        self.pos += n;
        &mut self.v[p..p + n]
    }
    fn commit(&mut self, _n: usize) {}
    fn abort(&mut self) {
        self.v.zeroize();
    }
}

struct SinkDst<'a> {
    scratch: Vec<u8>,
    sink: &'a mut dyn FnMut(&[u8]),
}
impl Dst for SinkDst<'_> {
    fn region(&mut self, n: usize) -> &mut [u8] {
        &mut self.scratch[..n]
    }
    fn commit(&mut self, n: usize) {
        (self.sink)(&self.scratch[..n]);
        self.scratch[..n].zeroize();
    }
    fn abort(&mut self) {
        self.scratch.zeroize();
    }
}

struct Job<'a> {
    idx: usize,
    last: bool,
    blk: &'a [u8],
    pt: &'a mut [u8],
}

/// Segment-sealed AEAD over 0x1E (format 0x21).
pub struct AeadPvSeg {
    pv: AeadPv,
}

impl AeadPvSeg {
    pub fn new(seed: &[u8; SEED_LEN]) -> Self {
        let mut s = kdf_seed(seed);
        let pv = AeadPv::new(&s).with_threads(1);
        wipe(&mut s);
        AeadPvSeg { pv }
    }

    /// Seal with the size picked from the message length and a threads hint (>= 1; 0 is treated as 1).
    pub fn seal(&self, nonce: &[u8; AEAD_NONCE_LEN], ad: &[u8], msg: &[u8], threads: usize) -> Result<Vec<u8>, AeadError> {
        self.seal_with_code(nonce, ad, msg, pick_code(msg.len(), threads), threads)
    }

    /// Seal with an explicit size code (0..=3), for tests, benches and callers that want a fixed size.
    pub fn seal_with_code(&self, nonce: &[u8; AEAD_NONCE_LEN], ad: &[u8], msg: &[u8], code: u8, threads: usize) -> Result<Vec<u8>, AeadError> {
        if code as usize >= SIZE_CODES.len() {
            return Err(AeadError::BadFormat);
        }
        if msg.len() > MAX_MSG_LEN {
            return Err(AeadError::TooLong);
        }
        let seg = SIZE_CODES[code as usize];
        let nseg = nsegs(msg.len(), seg);
        let mut hdr = [0u8; HEADER_LEN];
        hdr[..5].copy_from_slice(SPONGE_PREFIX);
        hdr[5] = PVS_FORMAT;
        hdr[6] = code;
        hdr[7..].copy_from_slice(nonce);
        let adh = ad_digest(ad);
        let mut out = vec![0u8; HEADER_LEN + msg.len() + TAG_LEN * nseg];
        out[..HEADER_LEN].copy_from_slice(&hdr);
        let body = &mut out[HEADER_LEN..];
        let t = threads.clamp(1, MAX_THREADS).min(nseg);
        if t <= 1 {
            self.seal_range(&hdr, &adh, seg, 0, nseg, msg, body);
        } else {
            let (base, extra) = (nseg / t, nseg % t);
            std::thread::scope(|s| {
                let (mut pt, mut ob) = (msg, body);
                let mut first = 0usize;
                for k in 0..t {
                    let cnt = base + (k < extra) as usize;
                    let bytes = (cnt * seg).min(pt.len());
                    let (p, prest) = pt.split_at(bytes);
                    pt = prest;
                    let (o, orest) = std::mem::take(&mut ob).split_at_mut(bytes + TAG_LEN * cnt);
                    ob = orest;
                    let (hdr, adh) = (&hdr, &adh);
                    s.spawn(move || self.seal_range(hdr, adh, seg, first, nseg, p, o));
                    first += cnt;
                }
            });
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_range(&self, hdr: &[u8; HEADER_LEN], adh: &[u8; 32], seg: usize, first: usize, nseg: usize, pt: &[u8], out: &mut [u8]) {
        for (i, (p, o)) in pt.chunks(seg).zip(out.chunks_mut(seg + TAG_LEN)).enumerate() {
            let idx = first + i;
            let (sa, sn) = seg_bind(hdr, adh, idx as u64, idx + 1 == nseg);
            let (t, ct) = o.split_at_mut(TAG_LEN);
            ct.copy_from_slice(p);
            let tag = self.pv.tag_of(&sa, &sn, ct);
            t.copy_from_slice(&tag);
            self.pv.ctr_xor_from(&sn, &tag, ct, 0);
        }
        // the empty message still has one (empty) segment
        if pt.is_empty() && first == 0 && nseg == 1 {
            let (sa, sn) = seg_bind(hdr, adh, 0, true);
            let tag = self.pv.tag_of(&sa, &sn, &[]);
            out[..TAG_LEN].copy_from_slice(&tag);
        }
    }

    fn verify_job(&self, hdr: &[u8; HEADER_LEN], adh: &[u8; 32], j: &mut Job<'_>) -> bool {
        let (sa, sn) = seg_bind(hdr, adh, j.idx as u64, j.last);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&j.blk[..TAG_LEN]);
        j.pt.copy_from_slice(&j.blk[TAG_LEN..]);
        self.pv.ctr_xor_from(&sn, &tag, j.pt, 0);
        let v = self.pv.tag_of(&sa, &sn, j.pt);
        ct_eq(&v, &tag)
    }

    fn open_core(&self, ad: &[u8], p: &Parsed<'_>, threads: usize, dst: &mut dyn Dst) -> Result<(), AeadError> {
        let adh = ad_digest(ad);
        let t = threads.clamp(1, MAX_THREADS);
        let per_batch = BATCH_SEGS_PER_THREAD * t;
        let stride = p.seg + TAG_LEN;
        let mut idx = 0usize;
        while idx < p.nseg {
            let nb = per_batch.min(p.nseg - idx);
            let seg_len = |i: usize| if i + 1 == p.nseg { p.msg_len - i * p.seg } else { p.seg };
            let bytes: usize = (idx..idx + nb).map(seg_len).sum();
            let mut region = dst.region(bytes);
            let mut jobs: Vec<Job<'_>> = Vec::with_capacity(nb);
            for i in idx..idx + nb {
                let l = seg_len(i);
                let (pt, rest) = std::mem::take(&mut region).split_at_mut(l);
                region = rest;
                jobs.push(Job { idx: i, last: i + 1 == p.nseg, blk: &p.body[i * stride..i * stride + TAG_LEN + l], pt });
            }
            let workers = t.min(jobs.len());
            let ok = if workers <= 1 {
                jobs.iter_mut().fold(true, |a, j| a & self.verify_job(&p.hdr, &adh, j))
            } else {
                let chunk = (jobs.len() + workers - 1) / workers;
                let mut all = true;
                std::thread::scope(|s| {
                    let hs: Vec<_> = jobs
                        .chunks_mut(chunk)
                        .map(|c| {
                            let (hdr, adh) = (&p.hdr, &adh);
                            s.spawn(move || c.iter_mut().fold(true, |a, j| a & self.verify_job(hdr, adh, j)))
                        })
                        .collect();
                    for h in hs {
                        all &= h.join().unwrap_or(false);
                    }
                });
                all
            };
            drop(jobs);
            if !ok {
                dst.abort();
                return Err(AeadError::AuthFailed);
            }
            dst.commit(bytes);
            idx += nb;
        }
        Ok(())
    }

    /// Verify and decrypt. Plaintext is returned only if every segment verifies. `threads` is a hint for
    /// this call only and need not match the sealer.
    pub fn open(&self, ad: &[u8], blob: &[u8], threads: usize) -> Result<Vec<u8>, AeadError> {
        let p = parse(blob)?;
        // zeroed, lazily committed by the OS; size is bounded by the blob that is already in memory
        let mut dst = VecDst { v: vec![0u8; p.msg_len], pos: 0 };
        self.open_core(ad, &p, threads, &mut dst)?;
        Ok(dst.v)
    }

    /// Streaming open: calls `sink` with each verified batch of plaintext, in order. Memory in flight is the
    /// scratch of [`batch_cap_bytes`] (never more than the message). On `Err` the sink may already have
    /// received earlier verified batches (a dropped last segment or a later tamper is only caught at the end);
    /// the caller must discard what it received.
    pub fn open_stream(&self, ad: &[u8], blob: &[u8], threads: usize, sink: &mut dyn FnMut(&[u8])) -> Result<(), AeadError> {
        let p = parse(blob)?;
        let code = SIZE_CODES.iter().position(|&s| s == p.seg).unwrap_or(0) as u8;
        let cap = batch_cap_bytes(code, threads).min(p.msg_len);
        let mut dst = SinkDst { scratch: vec![0u8; cap], sink };
        let r = self.open_core(ad, &p, threads, &mut dst);
        dst.scratch.zeroize();
        r
    }
}

impl Zeroize for AeadPvSeg {
    fn zeroize(&mut self) {
        self.pv.zeroize();
    }
}

impl Drop for AeadPvSeg {
    fn drop(&mut self) {
        self.zeroize();
    }
}
