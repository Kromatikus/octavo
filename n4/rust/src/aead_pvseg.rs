//! EXPERIMENTAL SN4C/ segmented AEAD, format 0x22: "N4-POLYVAL-SIV-SEG2". Successor of the lab format 0x21
//! (which is rejected here). Every segment is sealed with the unchanged 0x1E POLYVAL-SIV (`tag_of` then CTR from
//! that tag), STREAM-style, and a 32-byte FINAL TAG over the list of segment tags (plus header, AD hash,
//! segment count and total length) closes the blob. The opener verifies the final tag before decrypting or
//! releasing anything. Homemade, only locally attacked, not wired into n3file.
//! Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
//! The exact byte layout is in FORMAT.md at the repository root of this lab folder.
//!
//! Summary:
//! * Header (23 bytes): "SN4C/" || 0x22 || size_code(1) || nonce(16). size_code 0..3 = 32/64/128/256 KiB;
//!   any other value is rejected (`BadFormat`).
//! * Segments: ceil(len/seg) (one empty segment for the empty message), each `tag(32) || ct`. All but the last carry
//!   exactly `seg` plaintext bytes; the last carries 1..=seg (0 only for the empty message). Then the 32-byte final tag.
//! * Segment binding: `seg_ad(i, last) = header || adh || u64le(i) || last` (64 B, the 0x1E AD);
//!   `seg_nonce = SHA-256("SN3S3/SEGNONCE" || seg_ad)[..16]`.
//! * Final tag: `fin_ad = header || adh || u64le(nseg) || u64le(msg_len) || 0x02` (72 B),
//!   `fin_nonce = SHA-256("SN3S3/FINNONCE" || fin_ad)[..16]`, `final = tag_of(fin_ad, fin_nonce, tag_0 || .. || tag_{n-1})`.
//! * Keys: 0x22-specific KDF, so 0x1E / 0x1F / 0x20 / 0x21 / 0x22 never share keys.
//! * Opener: (1) parse, (2) verify the final tag from the stored tags alone, (3) only then allocate the output (buffered)
//!   or the bounded scratch (streaming), (4) per batch of at most `2 * threads` segments: decrypt, verify every segment
//!   tag, then either keep the bytes (buffered open) or hand them to the sink. [`AeadPvSeg::open`] decrypts **in place**
//!   into a zeroizing output buffer and is all-or-nothing: it returns plaintext only if the final tag and every segment
//!   verified (on failure the buffer is wiped). A blob whose trailer fails is rejected with no `msg_len` allocation. The
//!   streaming API is [`AeadPvSeg::open_stream_provisional`]: every sink chunk is [`Provisional`], and **only
//!   `Ok(Committed)` commits it**. On `Err` the caller MUST discard every provisional chunk. An in-place ciphertext
//!   change in a LATER segment can deliver earlier provisional batches before the error (the final tag covers stored
//!   tags, not ciphertext). Truncation, extension, reorder, splice and tag-list edits are caught by the final tag
//!   before the sink is called. A panic in a verify worker is [`AeadError::Internal`], not [`AeadError::AuthFailed`].
//! * Nonce reuse: use [`AeadPvSeg::seal_random`] (OS RNG, 128-bit nonce). Reuse of (key, nonce, AD, size code) is
//!   tolerated better than in 0x21: genuine segments can no longer be mixed between messages (the final tag fails),
//!   but equal segments at equal positions still leak equality.

use crate::aead::{ct_eq, AeadError, AEAD_NONCE_LEN, MAX_MSG_LEN, TAG_LEN};
use crate::aead_pv::{wipe, AeadPv};
use crate::{SEED_LEN, SPONGE_PREFIX};
use sha2::{Digest, Sha256};
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
mod worker_panic_hook {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, MutexGuard};

    static LOCK: Mutex<()> = Mutex::new(());
    static TEST_PANIC_WORKER: AtomicBool = AtomicBool::new(false);
    thread_local! { static INJECTING: Cell<bool> = const { Cell::new(false) }; }

    /// Run `f` with the next spawned verify worker set to panic. Serializes against
    /// other test-build worker spawns so a parallel test cannot consume the hook.
    pub fn with_next_worker_panic<R>(f: impl FnOnce() -> R) -> R {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        INJECTING.with(|c| c.set(true));
        TEST_PANIC_WORKER.store(true, Ordering::SeqCst);
        let r = f();
        TEST_PANIC_WORKER.store(false, Ordering::SeqCst);
        INJECTING.with(|c| c.set(false));
        r
    }

    pub fn guard_workers() -> Option<MutexGuard<'static, ()>> {
        if INJECTING.with(|c| c.get()) {
            None
        } else {
            Some(LOCK.lock().unwrap_or_else(|e| e.into_inner()))
        }
    }

    pub fn maybe_inject() {
        if TEST_PANIC_WORKER.swap(false, Ordering::SeqCst) {
            panic!("octavo-n3: injected worker panic");
        }
    }
}

#[cfg(test)]
pub use worker_panic_hook::with_next_worker_panic;

/// Lab timings for one open (nanoseconds). Zero when unused.
#[derive(Clone, Debug, Default)]
pub struct OpenPhases {
    pub parse_ns: u64,
    pub final_tag_ns: u64,
    pub alloc_ns: u64,
    pub decrypt_ns: u64,
    pub copy_ns: u64,
    pub wipe_ns: u64,
    pub total_ns: u64,
}

pub const PVS_FORMAT: u8 = 0x22;
/// Allowed segment sizes, indexed by the header size code.
pub const SIZE_CODES: [usize; 4] = [32 << 10, 64 << 10, 128 << 10, 256 << 10];
pub const HEADER_LEN: usize = 5 + 1 + 1 + AEAD_NONCE_LEN; // 23
/// Final tag at the end of the blob.
pub const TRAILER_LEN: usize = TAG_LEN;
/// Shortest legal blob: header + one (empty) segment tag + final tag = 87.
pub const MIN_BLOB_LEN: usize = HEADER_LEN + TAG_LEN + TRAILER_LEN;
/// Worker threads are clamped to 1..=MAX_THREADS (hint only; output bytes never depend on it).
pub const MAX_THREADS: usize = 64;
/// Opener batch = BATCH_SEGS_PER_THREAD segments per worker.
pub const BATCH_SEGS_PER_THREAD: usize = 2;

const SEG_AD_LEN: usize = HEADER_LEN + 32 + 8 + 1; // 64
const FIN_AD_LEN: usize = HEADER_LEN + 32 + 8 + 8 + 1; // 72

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

fn seg_size(code: u8) -> Result<usize, AeadError> {
    SIZE_CODES.get(code as usize).copied().ok_or(AeadError::BadFormat)
}

/// Number of segments for `len` bytes (checked: None only if `len + seg - 1` would overflow).
fn nsegs(len: usize, seg: usize) -> Option<usize> {
    len.checked_add(seg - 1).map(|v| (v / seg).max(1))
}

/// Total bytes added to a message of `len` bytes sealed with `code`: 23 + 32 * nseg + 32.
/// Errors: `BadFormat` for a size code > 3, `TooLong` for `len > MAX_MSG_LEN`.
pub fn overhead(len: usize, code: u8) -> Result<usize, AeadError> {
    let seg = seg_size(code)?;
    if len > MAX_MSG_LEN {
        return Err(AeadError::TooLong);
    }
    let n = nsegs(len, seg).ok_or(AeadError::TooLong)?;
    n.checked_mul(TAG_LEN)
        .and_then(|v| v.checked_add(HEADER_LEN + TRAILER_LEN))
        .ok_or(AeadError::TooLong)
}

/// Upper bound on plaintext bytes the opener holds in flight (its zeroizing scratch):
/// `threads * seg * 2`, threads clamped to 1..=64. Error: `BadFormat` for a size code > 3.
pub fn batch_cap_bytes(code: u8, threads: usize) -> Result<usize, AeadError> {
    seg_size(code)?
        .checked_mul(BATCH_SEGS_PER_THREAD * threads.clamp(1, MAX_THREADS))
        .ok_or(AeadError::TooLong)
}

fn kdf_seed(seed: &[u8; SEED_LEN]) -> [u8; SEED_LEN] {
    let mut out = [0u8; SEED_LEN];
    for (ctr, chunk) in out.chunks_mut(32).enumerate() {
        let mut h = Sha256::new();
        h.update(SPONGE_PREFIX);
        h.update([PVS_FORMAT]);
        h.update(b"SEG3-KDF");
        h.update((ctr as u32).to_be_bytes());
        h.update(seed);
        chunk.copy_from_slice(&h.finalize());
    }
    out
}

fn ad_digest(ad: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SN3S3/AD");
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
    h.update(b"SN3S3/SEGNONCE");
    h.update(sa);
    let d = h.finalize();
    let mut n = [0u8; 16];
    n.copy_from_slice(&d[..16]);
    (sa, n)
}

/// (final AD, final nonce): binds header, AD hash, segment count and total length.
fn fin_bind(hdr: &[u8; HEADER_LEN], adh: &[u8; 32], nseg: u64, msg_len: u64) -> ([u8; FIN_AD_LEN], [u8; 16]) {
    let mut fa = [0u8; FIN_AD_LEN];
    fa[..HEADER_LEN].copy_from_slice(hdr);
    fa[HEADER_LEN..HEADER_LEN + 32].copy_from_slice(adh);
    fa[HEADER_LEN + 32..HEADER_LEN + 40].copy_from_slice(&nseg.to_le_bytes());
    fa[HEADER_LEN + 40..HEADER_LEN + 48].copy_from_slice(&msg_len.to_le_bytes());
    fa[FIN_AD_LEN - 1] = 0x02;
    let mut h = Sha256::new();
    h.update(b"SN3S3/FINNONCE");
    h.update(fa);
    let d = h.finalize();
    let mut n = [0u8; 16];
    n.copy_from_slice(&d[..16]);
    (fa, n)
}

struct Parsed<'a> {
    seg: usize,
    hdr: [u8; HEADER_LEN],
    /// segments only (no header, no final tag)
    body: &'a [u8],
    trailer: [u8; TRAILER_LEN],
    nseg: usize,
    msg_len: usize,
}

fn parse(blob: &[u8]) -> Result<Parsed<'_>, AeadError> {
    if blob.len() < MIN_BLOB_LEN {
        return Err(AeadError::TooShort);
    }
    if &blob[..5] != SPONGE_PREFIX {
        return Err(AeadError::BadPrefix);
    }
    if blob[5] != PVS_FORMAT {
        return Err(AeadError::BadFormat);
    }
    let seg = seg_size(blob[6])?;
    let mut hdr = [0u8; HEADER_LEN];
    hdr.copy_from_slice(&blob[..HEADER_LEN]);
    let split = blob.len() - TRAILER_LEN;
    let body = &blob[HEADER_LEN..split];
    let mut trailer = [0u8; TRAILER_LEN];
    trailer.copy_from_slice(&blob[split..]);
    let stride = seg + TAG_LEN;
    // body.len() >= 32 here, so nseg >= 1
    let nseg = body.len().div_ceil(stride);
    let rem = body.len() - (nseg - 1) * stride;
    // the last segment needs a full tag; an empty last segment is only legal for the empty message
    if rem < TAG_LEN || (rem == TAG_LEN && nseg > 1) {
        return Err(AeadError::BadFormat);
    }
    let msg_len = body.len() - TAG_LEN * nseg;
    if msg_len > MAX_MSG_LEN {
        return Err(AeadError::TooLong);
    }
    Ok(Parsed { seg, hdr, body, trailer, nseg, msg_len })
}

struct Job<'a> {
    idx: usize,
    last: bool,
    blk: &'a [u8],
    pt: &'a mut [u8],
}

enum BatchStatus {
    Ok,
    AuthFailed,
    WorkerPanic,
}

/// A plaintext chunk handed to a streaming sink BEFORE the call has committed.
///
/// The bytes of this chunk had their own segment tags verified, but later segments
/// may still fail. **On `Err` the caller MUST discard every [`Provisional`] chunk.**
/// The only commit signal is [`AeadPvSeg::open_stream_provisional`] returning
/// [`Committed`].
#[derive(Clone, Copy, Debug)]
pub struct Provisional<'a> {
    pub bytes: &'a [u8],
}

/// Witness that a streaming open finished successfully.
///
/// This is the **only** commit signal. Only after `open_stream_provisional` returns
/// `Ok(committed)` may the caller treat previously delivered [`Provisional`] chunks
/// as authentic plaintext (see [`Committed::len`]). If the function returns `Err`,
/// discard everything the sink received.
///
/// A `Committed` cannot be constructed outside this module:
///
/// ```compile_fail
/// use octavo_n4::aead_pvseg::Committed;
/// let _ = Committed { len: 1 };
/// ```
#[must_use = "Committed is the only signal that provisional chunks are authentic; do not ignore it"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Committed {
    len: usize,
    _priv: (),
}

impl Committed {
    fn new(len: usize) -> Self {
        Committed { len, _priv: () }
    }

    /// Total plaintext bytes delivered to the sink.
    pub fn len(&self) -> usize {
        self.len
    }
}

/// Segment-sealed AEAD over 0x1E with a final tag (format 0x22).
pub struct AeadPvSeg {
    pv: AeadPv,
}

/// Destination for a verified batch. Buffered [`AeadPvSeg::open`] writes in place into the
/// output vector; the stream path uses a zeroizing scratch.
trait OpenDst {
    fn region(&mut self, n: usize) -> &mut [u8];
    fn commit(&mut self, n: usize, phases: Option<&mut OpenPhases>);
    fn abort(&mut self);
}

struct VecDst<'a> {
    v: &'a mut [u8],
    pos: usize,
}
impl OpenDst for VecDst<'_> {
    fn region(&mut self, n: usize) -> &mut [u8] {
        let p = self.pos;
        self.pos += n;
        &mut self.v[p..p + n]
    }
    fn commit(&mut self, _n: usize, _phases: Option<&mut OpenPhases>) {}
    fn abort(&mut self) {
        self.v.zeroize();
    }
}

struct StreamDst<'a> {
    scratch: Zeroizing<Vec<u8>>,
    sink: &'a mut dyn FnMut(&[u8]),
}
impl OpenDst for StreamDst<'_> {
    fn region(&mut self, n: usize) -> &mut [u8] {
        &mut self.scratch[..n]
    }
    fn commit(&mut self, n: usize, mut phases: Option<&mut OpenPhases>) {
        if n > 0 {
            let t = Instant::now();
            (self.sink)(&self.scratch[..n]);
            if let Some(ph) = phases.as_deref_mut() {
                ph.copy_ns += t.elapsed().as_nanos() as u64;
            }
        }
        let t = Instant::now();
        self.scratch[..n].zeroize();
        if let Some(ph) = phases.as_deref_mut() {
            ph.wipe_ns += t.elapsed().as_nanos() as u64;
        }
    }
    fn abort(&mut self) {
        self.scratch.zeroize();
    }
}


impl AeadPvSeg {
    pub fn new(seed: &[u8; SEED_LEN]) -> Self {
        let mut s = kdf_seed(seed);
        let pv = AeadPv::new(&s).with_threads(1);
        wipe(&mut s);
        AeadPvSeg { pv }
    }

    /// Seal with the size picked from the message length and a threads hint (>= 1; 0 is treated as 1).
    /// The caller must supply a nonce that is unique per (key, message); prefer [`Self::seal_random`].
    pub fn seal(&self, nonce: &[u8; AEAD_NONCE_LEN], ad: &[u8], msg: &[u8], threads: usize) -> Result<Vec<u8>, AeadError> {
        self.seal_with_code(nonce, ad, msg, pick_code(msg.len(), threads), threads)
    }

    /// Seal under a fresh random 128-bit nonce from the OS RNG (written to the header). Error: `Entropy`.
    pub fn seal_random(&self, ad: &[u8], msg: &[u8], threads: usize) -> Result<Vec<u8>, AeadError> {
        self.seal_random_with_code(ad, msg, pick_code(msg.len(), threads), threads)
    }

    /// [`Self::seal_random`] with an explicit size code.
    pub fn seal_random_with_code(&self, ad: &[u8], msg: &[u8], code: u8, threads: usize) -> Result<Vec<u8>, AeadError> {
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|_| AeadError::Entropy)?;
        self.seal_with_code(&nonce, ad, msg, code, threads)
    }

    /// Seal with an explicit size code (0..=3), for tests, benches and callers that want a fixed size.
    pub fn seal_with_code(&self, nonce: &[u8; AEAD_NONCE_LEN], ad: &[u8], msg: &[u8], code: u8, threads: usize) -> Result<Vec<u8>, AeadError> {
        let seg = seg_size(code)?;
        if msg.len() > MAX_MSG_LEN {
            return Err(AeadError::TooLong);
        }
        let nseg = nsegs(msg.len(), seg).ok_or(AeadError::TooLong)?;
        let mut hdr = [0u8; HEADER_LEN];
        hdr[..5].copy_from_slice(SPONGE_PREFIX);
        hdr[5] = PVS_FORMAT;
        hdr[6] = code;
        hdr[7..].copy_from_slice(nonce);
        let adh = ad_digest(ad);
        let body_len = msg.len() + TAG_LEN * nseg;
        let mut out = vec![0u8; HEADER_LEN + body_len + TRAILER_LEN];
        out[..HEADER_LEN].copy_from_slice(&hdr);
        let (_, rest) = out.split_at_mut(HEADER_LEN);
        let (body, trailer) = rest.split_at_mut(body_len);
        let t = threads.clamp(1, MAX_THREADS).min(nseg);
        if t <= 1 {
            self.seal_range(&hdr, &adh, seg, 0, nseg, msg, body);
        } else {
            let (base, extra) = (nseg / t, nseg % t);
            std::thread::scope(|s| {
                let (mut pt, mut ob) = (msg, &mut *body);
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
        let ft = self.final_tag(&hdr, &adh, seg, nseg, msg.len(), body);
        trailer.copy_from_slice(&ft);
        Ok(out)
    }

    /// Final tag over the stored segment tags of `body` (`stride`-spaced), bound to header, AD hash, count and length.
    fn final_tag(&self, hdr: &[u8; HEADER_LEN], adh: &[u8; 32], seg: usize, nseg: usize, msg_len: usize, body: &[u8]) -> [u8; TAG_LEN] {
        let stride = seg + TAG_LEN;
        let mut tags = Vec::with_capacity(nseg * TAG_LEN);
        for i in 0..nseg {
            tags.extend_from_slice(&body[i * stride..i * stride + TAG_LEN]);
        }
        let (fa, fnn) = fin_bind(hdr, adh, nseg as u64, msg_len as u64);
        self.pv.tag_of(&fa, &fnn, &tags)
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

    /// Verify the trailer final tag from the stored segment tags alone. No plaintext
    /// buffer is allocated or written. Returns the AD hash for the subsequent decrypt pass.
    fn check_final_tag(
        &self,
        ad: &[u8],
        p: &Parsed<'_>,
        mut phases: Option<&mut OpenPhases>,
    ) -> Result<[u8; 32], AeadError> {
        let adh = ad_digest(ad);
        let t_fin = Instant::now();
        let fin = self.final_tag(&p.hdr, &adh, p.seg, p.nseg, p.msg_len, p.body);
        if let Some(ph) = phases.as_deref_mut() {
            ph.final_tag_ns += t_fin.elapsed().as_nanos() as u64;
        }
        if !ct_eq(&fin, &p.trailer) {
            return Err(AeadError::AuthFailed);
        }
        Ok(adh)
    }

    /// Decrypt and verify segments into `dst`. The caller must already have accepted the final tag.
    fn open_core(
        &self,
        adh: &[u8; 32],
        p: &Parsed<'_>,
        threads: usize,
        dst: &mut dyn OpenDst,
        mut phases: Option<&mut OpenPhases>,
    ) -> Result<(), AeadError> {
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
            let t_dec = Instant::now();
            let status = if workers <= 1 {
                if jobs.iter_mut().fold(true, |a, j| a & self.verify_job(&p.hdr, adh, j)) {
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
                            let (hdr, adh) = (&p.hdr, adh);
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
            if let Some(ph) = phases.as_deref_mut() {
                ph.decrypt_ns += t_dec.elapsed().as_nanos() as u64;
            }
            match status {
                BatchStatus::Ok => dst.commit(bytes, phases.as_deref_mut()),
                BatchStatus::AuthFailed => {
                    dst.abort();
                    return Err(AeadError::AuthFailed);
                }
                BatchStatus::WorkerPanic => {
                    dst.abort();
                    return Err(AeadError::Internal);
                }
            }
            idx += nb;
        }
        Ok(())
    }

    /// Verify and decrypt, all-or-nothing: plaintext is returned only if the final tag and every
    /// segment verify. The trailer is checked **before** the `msg_len` output buffer is allocated, so
    /// an invalid trailer is rejected with no large allocation. Decrypts **in place** into a zeroizing
    /// output buffer (no extra plaintext copy). A failure never yields a `Vec` to the caller and wipes
    /// any partial plaintext (contrast [`Self::open_stream_provisional`], whose sink may see earlier
    /// [`Provisional`] batches). `threads` is a hint for this call only and need not match the sealer.
    /// Intermediate plaintext lives in zeroizing buffers, so a failure (or a panic) wipes it. A panic
    /// in a worker thread is [`AeadError::Internal`].
    pub fn open(&self, ad: &[u8], blob: &[u8], threads: usize) -> Result<Vec<u8>, AeadError> {
        self.open_inner(ad, blob, threads, None)
    }

    /// Like [`Self::open`], also filling lab phase timings.
    pub fn open_timed(&self, ad: &[u8], blob: &[u8], threads: usize) -> Result<(Vec<u8>, OpenPhases), AeadError> {
        let mut ph = OpenPhases::default();
        let t0 = Instant::now();
        let out = self.open_inner(ad, blob, threads, Some(&mut ph))?;
        ph.total_ns = t0.elapsed().as_nanos() as u64;
        Ok((out, ph))
    }

    fn open_inner(
        &self,
        ad: &[u8],
        blob: &[u8],
        threads: usize,
        mut phases: Option<&mut OpenPhases>,
    ) -> Result<Vec<u8>, AeadError> {
        let t_parse = Instant::now();
        let p = parse(blob)?;
        if let Some(ph) = phases.as_deref_mut() {
            ph.parse_ns += t_parse.elapsed().as_nanos() as u64;
        }
        // msg_len is only trusted after the final tag passes; allocate nothing until then.
        let adh = self.check_final_tag(ad, &p, phases.as_deref_mut())?;
        // zeroed, lazily committed by the OS; size is bounded by the (now authenticated) length.
        // decrypt writes in place; on success the Vec is moved out so it is not wiped.
        let t_alloc = Instant::now();
        let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0u8; p.msg_len]);
        if let Some(ph) = phases.as_deref_mut() {
            ph.alloc_ns += t_alloc.elapsed().as_nanos() as u64;
        }
        let mut dst = VecDst { v: &mut out[..], pos: 0 };
        self.open_core(&adh, &p, threads, &mut dst, phases)?;
        Ok(std::mem::take(&mut *out))
    }

    /// Streaming open with **provisional** early output. Calls `sink` with each batch whose *own*
    /// segment tags have verified, in order. Memory in flight is the scratch of [`batch_cap_bytes`]
    /// (never more than the message).
    ///
    /// # Provisional output (read this first)
    ///
    /// Every chunk passed to `sink` is [`Provisional`]. **The only commit signal is this function
    /// returning `Ok(Committed)`.** If it returns `Err`, the caller MUST discard every byte
    /// the sink received. Do not write provisional chunks to a durable destination, or treat them
    /// as authentic, until the `Ok` arrives.
    ///
    /// The final tag over all stored segment tags, the segment count, the total length, the header
    /// and the AD is verified BEFORE the first call to `sink`, so truncation, extension, reordering,
    /// splicing from other messages and any edit of the stored tags never invoke the sink. Each
    /// batch is additionally verified segment by segment before it is handed over. What this cannot
    /// know in advance is an in-place change to the ciphertext of a LATER segment (the final tag
    /// covers tags, not ciphertext): earlier batches may already have been delivered as
    /// [`Provisional`] when the error arrives.
    ///
    /// The buffered [`Self::open`] path is all-or-nothing and never returns plaintext unless the
    /// final tag and every segment have verified.
    pub fn open_stream_provisional(
        &self,
        ad: &[u8],
        blob: &[u8],
        threads: usize,
        sink: &mut dyn FnMut(Provisional<'_>),
    ) -> Result<Committed, AeadError> {
        self.open_stream_inner(ad, blob, threads, sink, None)
    }

    fn open_stream_inner(
        &self,
        ad: &[u8],
        blob: &[u8],
        threads: usize,
        sink: &mut dyn FnMut(Provisional<'_>),
        mut phases: Option<&mut OpenPhases>,
    ) -> Result<Committed, AeadError> {
        let t_parse = Instant::now();
        let p = parse(blob)?;
        if let Some(ph) = phases.as_deref_mut() {
            ph.parse_ns += t_parse.elapsed().as_nanos() as u64;
        }
        let adh = self.check_final_tag(ad, &p, phases.as_deref_mut())?;
        let cap = (BATCH_SEGS_PER_THREAD * threads.clamp(1, MAX_THREADS))
            .saturating_mul(p.seg)
            .min(p.msg_len);
        let t_alloc = Instant::now();
        let mut len = 0usize;
        let mut dst = StreamDst {
            scratch: Zeroizing::new(vec![0u8; cap]),
            sink: &mut |c: &[u8]| {
                len += c.len();
                sink(Provisional { bytes: c });
            },
        };
        if let Some(ph) = phases.as_deref_mut() {
            ph.alloc_ns += t_alloc.elapsed().as_nanos() as u64;
        }
        self.open_core(&adh, &p, threads, &mut dst, phases)?;
        Ok(Committed::new(len))
    }

    /// Like [`Self::open_stream_provisional`], also filling lab phase timings.
    pub fn open_stream_timed(
        &self,
        ad: &[u8],
        blob: &[u8],
        threads: usize,
        sink: &mut dyn FnMut(Provisional<'_>),
    ) -> Result<(Committed, OpenPhases), AeadError> {
        let mut ph = OpenPhases::default();
        let t0 = Instant::now();
        let c = self.open_stream_inner(ad, blob, threads, sink, Some(&mut ph))?;
        ph.total_ns = t0.elapsed().as_nanos() as u64;
        Ok((c, ph))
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

mod io;
pub use io::{StreamError, StreamSummary, STREAM_MAX_TAG_LIST};

