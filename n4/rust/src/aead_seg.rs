//! LAB ONLY, EXPERIMENTAL format 0x1F: "N3-POLYVAL-SIV-SEG" (STREAM-style segmenting of 0x1E).
//! Homemade, unattacked, not wired into n3file. For real secrets use AES-GCM-SIV, age, or libsodium.
//!
//! The message is cut into segments of `seg` bytes (last one shorter, never empty unless the whole
//! message is empty). Each segment is sealed with the unchanged 0x1E per-segment SIV (`AeadPv::tag_of`,
//! then CTR from that tag) so both passes run while the segment is cache-hot. The 0x1E nonce for
//! segment i is  SHA-256("SN3S/SEGNONCE" || nonce(16) || SHA-256(AD) || seg_size u32le || i u64le || last u8)[..16],
//! so every segment is bound to the message nonce, the AD, the segment size, its position and the
//! last-segment flag (reorder / swap / truncation / extension all fail the tag). The 0x1E keys are
//! derived from the master seed with a separate 0x1F KDF, so 0x1E and 0x1F never share keys.
//!
//! Blob: "SN3C/" || 0x1F || seg_size u32le || nonce(16) || { tag(32) || ct }*  Overhead = 26 + 32 * nseg.
//!
//! Variants (output bytes are identical across all of them): `with_threads(n)` seals contiguous
//! ranges of segments on n scoped threads; `with_interleave(k)` takes k consecutive segments per
//! thread, computes their k tags, then runs their CTR keystream in one shared block batch.

use crate::aead::{ct_eq, AeadError, AEAD_NONCE_LEN, MAX_MSG_LEN, TAG_LEN};
use crate::aead_pv::{wipe, AeadPv};
use crate::{BLOCK_LEN, SEED_LEN, SPONGE_PREFIX};
use sha2::{Digest, Sha256};

pub const SEG_FORMAT: u8 = 0x1F;
/// Growing-size layout (4 KiB, 8 KiB, ... doubling to a cap, then cap-size; optional equal-piece tail).
pub const GROW_FORMAT: u8 = 0x20;
pub const SEG_HEADER_LEN: usize = 6 + 4 + AEAD_NONCE_LEN; // 26 (0x1F)
pub const GROW_HEADER_LEN: usize = 6 + 4 + 1 + AEAD_NONCE_LEN; // 27 (0x20): cap u32 + tail pieces u8
const GROW_BASE: usize = 4096;
const BATCH: usize = 64;
const MAX_SEG: usize = 1 << 28;

pub fn overhead(msg_len: usize, seg: usize) -> usize {
    SEG_HEADER_LEN + TAG_LEN * nsegs(msg_len, seg)
}

/// Overhead bytes of the growing layout (header 27 + 32 per segment).
pub fn overhead_grow(msg_len: usize, cap: usize, tail: usize) -> usize {
    GROW_HEADER_LEN + TAG_LEN * layout(Mode::Grow { cap, tail }, msg_len).len()
}

/// Segment plaintext lengths of the growing layout (for tests and benches).
pub fn grow_layout(msg_len: usize, cap: usize, tail: usize) -> Vec<usize> {
    layout(Mode::Grow { cap, tail }, msg_len)
}

fn nsegs(msg_len: usize, seg: usize) -> usize {
    ((msg_len + seg - 1) / seg).max(1)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mode {
    Fixed { seg: usize },
    Grow { cap: usize, tail: usize },
}

impl Mode {
    fn valid(self) -> bool {
        match self {
            Mode::Fixed { seg } => seg_ok(seg),
            Mode::Grow { cap, tail } => seg_ok(cap) && cap >= GROW_BASE && (1..=64).contains(&tail),
        }
    }
    /// Bound into every segment nonce so layout parameters cannot be changed.
    fn param(self) -> u64 {
        match self {
            Mode::Fixed { seg } => seg as u64,
            Mode::Grow { cap, tail } => cap as u64 | (1u64 << 32) | ((tail as u64) << 40),
        }
    }
    fn format(self) -> u8 {
        match self {
            Mode::Fixed { .. } => SEG_FORMAT,
            Mode::Grow { .. } => GROW_FORMAT,
        }
    }
    fn header_len(self) -> usize {
        match self {
            Mode::Fixed { .. } => SEG_HEADER_LEN,
            Mode::Grow { .. } => GROW_HEADER_LEN,
        }
    }
}

/// Segment plaintext lengths, derived only from the mode and the message length (never stored).
/// Never contains an empty segment except for the empty message (one empty segment).
/// Grow: sizes min(4 KiB << i, cap) for the ramp; then cap-size segments; with tail = T > 1 the
/// bulk is whole rounds of T cap-size segments and the leftover L is split into min(T, ceil(L/128))
/// near-equal pieces (128-byte block granularity, the last piece absorbs the partial block).
fn layout(mode: Mode, n: usize) -> Vec<usize> {
    match mode {
        Mode::Fixed { seg } => {
            let ns = nsegs(n, seg);
            let mut v = vec![seg; ns];
            v[ns - 1] = n - (ns - 1) * seg;
            v
        }
        Mode::Grow { cap, tail } => {
            if n == 0 {
                return vec![0];
            }
            let mut v = Vec::new();
            let mut rem = n;
            let mut size = GROW_BASE;
            while rem > 0 && size < cap {
                let t = size.min(rem);
                v.push(t);
                rem -= t;
                size = (size * 2).min(cap);
            }
            if tail <= 1 {
                while rem > 0 {
                    let t = cap.min(rem);
                    v.push(t);
                    rem -= t;
                }
            } else if rem > 0 {
                let q = rem / (tail * cap);
                v.extend(std::iter::repeat(cap).take(q * tail));
                rem -= q * tail * cap;
                if rem > 0 {
                    let lb = (rem + BLOCK_LEN - 1) / BLOCK_LEN;
                    let np = tail.min(lb);
                    let (b, extra) = (lb / np, lb % np);
                    let mut left = rem;
                    for i in 0..np {
                        let blocks = b + (i < extra) as usize;
                        let t = (blocks * BLOCK_LEN).min(left);
                        v.push(t);
                        left -= t;
                    }
                    debug_assert_eq!(left, 0);
                }
            }
            v
        }
    }
}

/// Invert body_len = msg_len + 32 * nseg(msg_len); both layouts have a strictly increasing map.
fn solve_len(mode: Mode, body_len: usize) -> Option<usize> {
    let f = |m: usize| m + TAG_LEN * layout(mode, m).len();
    let (mut lo, mut hi) = (0usize, body_len.saturating_sub(TAG_LEN));
    if f(lo) > body_len {
        return None;
    }
    while lo < hi {
        let mid = lo + (hi - lo + 1) / 2;
        if f(mid) <= body_len {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    if f(lo) == body_len {
        Some(lo)
    } else {
        None
    }
}

/// Contiguous ranges of segments [a, b) balanced by bytes across t workers.
fn partition(lens: &[usize], t: usize) -> Vec<(usize, usize)> {
    let total: usize = lens.iter().sum();
    let mut out = Vec::new();
    let (mut start, mut cum, mut k) = (0usize, 0usize, 1usize);
    for (i, l) in lens.iter().enumerate() {
        cum += l;
        if k < t && cum * t >= k * total && i + 1 < lens.len() {
            out.push((start, i + 1));
            start = i + 1;
            while k < t && cum * t >= k * total {
                k += 1;
            }
        }
    }
    out.push((start, lens.len()));
    out
}

fn seg_ok(seg: usize) -> bool {
    seg >= BLOCK_LEN && seg <= MAX_SEG && seg % BLOCK_LEN == 0
}

fn kdf_seed(seed: &[u8; SEED_LEN]) -> [u8; SEED_LEN] {
    let mut out = [0u8; SEED_LEN];
    for (ctr, chunk) in out.chunks_mut(32).enumerate() {
        let mut h = Sha256::new();
        h.update(SPONGE_PREFIX);
        h.update([SEG_FORMAT]);
        h.update(b"SEG-SEED");
        h.update((ctr as u32).to_be_bytes());
        h.update(seed);
        chunk.copy_from_slice(&h.finalize());
    }
    out
}

fn ad_digest(ad: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SN3S/AD");
    h.update((ad.len() as u64).to_le_bytes());
    h.update(ad);
    h.finalize().into()
}

fn seg_nonce(nonce: &[u8; 16], adh: &[u8; 32], param: u64, idx: u64, last: bool) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"SN3S/SEGNONCE");
    h.update(nonce);
    h.update(adh);
    h.update(param.to_le_bytes());
    h.update(idx.to_le_bytes());
    h.update([last as u8]);
    let d = h.finalize();
    let mut o = [0u8; 16];
    o.copy_from_slice(&d[..16]);
    o
}

/// Same counter-block layout as 0x1E: tag(32) || "SN3V/CTR" || nonce(16) || 0^64 || u64le(i).
fn ctr_block(tag: &[u8; TAG_LEN], nonce: &[u8; 16], i: u64) -> [u8; BLOCK_LEN] {
    let mut b = [0u8; BLOCK_LEN];
    b[..TAG_LEN].copy_from_slice(tag);
    b[TAG_LEN..TAG_LEN + 8].copy_from_slice(b"SN3V/CTR");
    b[TAG_LEN + 8..TAG_LEN + 8 + 16].copy_from_slice(nonce);
    b[BLOCK_LEN - 8..].copy_from_slice(&i.to_le_bytes());
    b
}

pub struct AeadSeg {
    pv: AeadPv,
    mode: Mode,
    threads: usize,
    interleave: usize,
}

struct Ctx {
    nonce: [u8; 16],
    adh: [u8; 32],
    param: u64,
    nseg: usize,
}

impl AeadSeg {
    pub fn new(seed: &[u8; SEED_LEN]) -> Self {
        let mut s = kdf_seed(seed);
        let pv = AeadPv::new(&s).with_threads(1);
        wipe(&mut s);
        AeadSeg { pv, mode: Mode::Fixed { seg: 64 * 1024 }, threads: 1, interleave: 1 }
    }
    /// Fixed-size segments (format 0x1F).
    pub fn with_seg(mut self, seg: usize) -> Self {
        self.mode = Mode::Fixed { seg };
        self
    }
    /// Growing segments 4 KiB, 8 KiB, ... up to `cap` (format 0x20). `tail` = T > 1 splits the
    /// leftover after whole rounds of T cap-size segments into near-equal pieces.
    pub fn with_grow(mut self, cap: usize, tail: usize) -> Self {
        self.mode = Mode::Grow { cap, tail };
        self
    }
    pub fn with_threads(mut self, n: usize) -> Self {
        self.threads = n.max(1);
        self
    }
    pub fn with_interleave(mut self, k: usize) -> Self {
        self.interleave = k.clamp(1, 8);
        self
    }

    fn ctr_group(&self, items: &mut [([u8; 16], [u8; TAG_LEN], &mut [u8])]) {
        if items.len() == 1 {
            let (sn, tag, buf) = &mut items[0];
            self.pv.ctr_xor_from(sn, tag, buf, 0);
            return;
        }
        let k = items.len();
        let span = BATCH * BLOCK_LEN;
        let maxlen = items.iter().map(|i| i.2.len()).max().unwrap_or(0);
        let nbat = (maxlen + span - 1) / span;
        let mut ks = vec![[0u8; BLOCK_LEN]; k * BATCH];
        let mut cnt = vec![0usize; k];
        for b in 0..nbat {
            let start = b * span;
            let mut n = 0;
            for (j, it) in items.iter().enumerate() {
                if start >= it.2.len() {
                    cnt[j] = 0;
                    continue;
                }
                let nb = ((it.2.len() - start).min(span) + BLOCK_LEN - 1) / BLOCK_LEN;
                for q in 0..nb {
                    ks[n + q] = ctr_block(&it.1, &it.0, (b * BATCH + q) as u64);
                }
                cnt[j] = nb;
                n += nb;
            }
            self.pv.enc_blocks(&mut ks[..n]);
            let mut off = 0;
            for (j, it) in items.iter_mut().enumerate() {
                if cnt[j] == 0 {
                    continue;
                }
                let end = (start + span).min(it.2.len());
                for (i, byte) in it.2[start..end].iter_mut().enumerate() {
                    *byte ^= ks[off + i / BLOCK_LEN][i % BLOCK_LEN];
                }
                off += cnt[j];
            }
        }
        for b in ks.iter_mut() {
            wipe(b);
        }
    }

    /// Seal a contiguous range of segments. `lens` = their plaintext lengths, `pt` = their
    /// plaintext, `out` = their strided output (tag(32) || ct per segment).
    fn seal_range(&self, c: &Ctx, first: usize, lens: &[usize], mut pt: &[u8], mut out: &mut [u8]) {
        let mut it = lens.iter().enumerate();
        loop {
            let group: Vec<_> = it.by_ref().take(self.interleave).collect();
            if group.is_empty() {
                break;
            }
            let mut items: Vec<([u8; 16], [u8; TAG_LEN], &mut [u8])> = Vec::with_capacity(group.len());
            for (i, &l) in group {
                let idx = first + i;
                let (p, prest) = pt.split_at(l);
                pt = prest;
                let (o, orest) = std::mem::take(&mut out).split_at_mut(TAG_LEN + l);
                out = orest;
                let sn = seg_nonce(&c.nonce, &c.adh, c.param, idx as u64, idx + 1 == c.nseg);
                let (t, ct) = o.split_at_mut(TAG_LEN);
                ct.copy_from_slice(p);
                let tag = self.pv.tag_of(b"", &sn, ct);
                t.copy_from_slice(&tag);
                items.push((sn, tag, ct));
            }
            self.ctr_group(&mut items);
        }
    }

    /// Open a contiguous range: `ct` = strided blob region, `pt` = matching plaintext region.
    fn open_range(&self, c: &Ctx, first: usize, lens: &[usize], mut ct: &[u8], mut pt: &mut [u8]) -> bool {
        let mut it = lens.iter().enumerate();
        let mut ok = true;
        loop {
            let group: Vec<_> = it.by_ref().take(self.interleave).collect();
            if group.is_empty() {
                break;
            }
            let mut items: Vec<([u8; 16], [u8; TAG_LEN], &mut [u8])> = Vec::with_capacity(group.len());
            for (i, &l) in group {
                let idx = first + i;
                let (blk, crest) = ct.split_at(TAG_LEN + l);
                ct = crest;
                let (p, prest) = std::mem::take(&mut pt).split_at_mut(l);
                pt = prest;
                let sn = seg_nonce(&c.nonce, &c.adh, c.param, idx as u64, idx + 1 == c.nseg);
                let mut tag = [0u8; TAG_LEN];
                tag.copy_from_slice(&blk[..TAG_LEN]);
                p.copy_from_slice(&blk[TAG_LEN..]);
                items.push((sn, tag, p));
            }
            self.ctr_group(&mut items);
            for (sn, tag, p) in items.iter() {
                let v = self.pv.tag_of(b"", sn, p);
                ok &= ct_eq(&v, tag);
            }
        }
        ok
    }

    pub fn seal(&self, nonce: &[u8; AEAD_NONCE_LEN], ad: &[u8], msg: &[u8]) -> Result<Vec<u8>, AeadError> {
        let mode = self.mode;
        if !mode.valid() {
            return Err(AeadError::BadFormat);
        }
        if msg.len() > MAX_MSG_LEN {
            return Err(AeadError::TooLong);
        }
        let lens = layout(mode, msg.len());
        let nseg = lens.len();
        let c = Ctx { nonce: *nonce, adh: ad_digest(ad), param: mode.param(), nseg };
        let hl = mode.header_len();
        let mut out = vec![0u8; hl + msg.len() + TAG_LEN * nseg];
        out[..5].copy_from_slice(SPONGE_PREFIX);
        out[5] = mode.format();
        match mode {
            Mode::Fixed { seg } => out[6..10].copy_from_slice(&(seg as u32).to_le_bytes()),
            Mode::Grow { cap, tail } => {
                out[6..10].copy_from_slice(&(cap as u32).to_le_bytes());
                out[10] = tail as u8;
            }
        }
        out[hl - 16..hl].copy_from_slice(nonce);
        let body = &mut out[hl..];
        let t = self.threads.min(nseg).max(1);
        if t <= 1 {
            self.seal_range(&c, 0, &lens, msg, body);
        } else {
            let parts = partition(&lens, t);
            std::thread::scope(|s| {
                let c = &c;
                let (mut pt, mut ob) = (msg, body);
                for &(a, b) in &parts {
                    let l = &lens[a..b];
                    let bytes: usize = l.iter().sum();
                    let (p, prest) = pt.split_at(bytes);
                    pt = prest;
                    let (o, orest) = std::mem::take(&mut ob).split_at_mut(bytes + TAG_LEN * l.len());
                    ob = orest;
                    s.spawn(move || self.seal_range(c, a, l, p, o));
                }
            });
        }
        Ok(out)
    }

    pub fn open(&self, ad: &[u8], blob: &[u8]) -> Result<Vec<u8>, AeadError> {
        if blob.len() < SEG_HEADER_LEN + TAG_LEN {
            return Err(AeadError::TooShort);
        }
        if &blob[..5] != SPONGE_PREFIX {
            return Err(AeadError::BadPrefix);
        }
        let mode = match blob[5] {
            SEG_FORMAT => Mode::Fixed { seg: u32::from_le_bytes([blob[6], blob[7], blob[8], blob[9]]) as usize },
            GROW_FORMAT => {
                if blob.len() < GROW_HEADER_LEN + TAG_LEN {
                    return Err(AeadError::TooShort);
                }
                Mode::Grow { cap: u32::from_le_bytes([blob[6], blob[7], blob[8], blob[9]]) as usize, tail: blob[10] as usize }
            }
            _ => return Err(AeadError::BadFormat),
        };
        if !mode.valid() {
            return Err(AeadError::BadFormat);
        }
        let hl = mode.header_len();
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&blob[hl - 16..hl]);
        let body = &blob[hl..];
        let msg_len = solve_len(mode, body.len()).ok_or(AeadError::BadFormat)?;
        if msg_len > MAX_MSG_LEN {
            return Err(AeadError::TooLong);
        }
        let lens = layout(mode, msg_len);
        let nseg = lens.len();
        let c = Ctx { nonce, adh: ad_digest(ad), param: mode.param(), nseg };
        let mut pt = vec![0u8; msg_len];
        let t = self.threads.min(nseg).max(1);
        let ok = if t <= 1 {
            self.open_range(&c, 0, &lens, body, &mut pt)
        } else {
            let parts = partition(&lens, t);
            let mut all = true;
            std::thread::scope(|s| {
                let c = &c;
                let (mut b, mut p) = (body, &mut pt[..]);
                let mut hs = Vec::new();
                for &(x, y) in &parts {
                    let l = &lens[x..y];
                    let bytes: usize = l.iter().sum();
                    let (bb, brest) = b.split_at(bytes + TAG_LEN * l.len());
                    b = brest;
                    let (pp, prest) = std::mem::take(&mut p).split_at_mut(bytes);
                    p = prest;
                    hs.push(s.spawn(move || self.open_range(c, x, l, bb, pp)));
                }
                for h in hs {
                    all &= h.join().unwrap_or(false);
                }
            });
            all
        };
        if ok {
            Ok(pt)
        } else {
            wipe(&mut pt);
            Err(AeadError::AuthFailed)
        }
    }
}
