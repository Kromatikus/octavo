//! Attack round 2 on format 0x22: new witness / defence tests (see /workspace/attacks_n3_segfmt2/REPORT.md).
//! Tests named `holds_*` show a defence holding, `residual_*` show a known weakness that is still present,
//! `finding_*` show a behaviour the report ranks. Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
use crate::aead::{AeadError, MAX_MSG_LEN};
use crate::aead_pv::AeadPv;
use crate::aead_pvseg::{
    batch_cap_bytes, overhead, pick_code, AeadPvSeg, Committed, BATCH_SEGS_PER_THREAD, HEADER_LEN, MIN_BLOB_LEN,
    SIZE_CODES, TRAILER_LEN,
};
use std::sync::Mutex;

const SEED: [u8; 128] = {
    let mut s = [0u8; 128];
    let mut i = 0;
    while i < 128 {
        s[i] = (i as u8).wrapping_mul(53).wrapping_add(5);
        i += 1;
    }
    s
};
const N: [u8; 16] = [0x17u8; 16];
const T: usize = 32;

fn fill(n: usize, salt: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(13).wrapping_add(salt).wrapping_add((i >> 9) as u8)).collect()
}
fn segr(code: u8, i: usize, nseg: usize, len: usize) -> core::ops::Range<usize> {
    let seg = SIZE_CODES[code as usize];
    let s = HEADER_LEN + i * (seg + T);
    let l = if i + 1 == nseg { len - i * seg } else { seg };
    s..s + T + l
}
fn nseg_of(code: u8, len: usize) -> usize {
    len.div_ceil(SIZE_CODES[code as usize]).max(1)
}
fn trailer(b: &[u8]) -> core::ops::Range<usize> {
    b.len() - TRAILER_LEN..b.len()
}

/// Outcome of the stream opener: (result, bytes handed to the sink, concatenated bytes).
fn stream(k: &AeadPvSeg, ad: &[u8], blob: &[u8], th: usize) -> (Result<Committed, AeadError>, Vec<u8>) {
    let mut got = Vec::new();
    let r = k.open_stream_provisional(ad, blob, th, &mut |p| got.extend_from_slice(p.bytes));
    (r, got)
}
/// Both openers reject; stream delivered nothing.
fn rejected_clean(k: &AeadPvSeg, ad: &[u8], blob: &[u8], what: &str) {
    for th in [1usize, 3, 8] {
        assert!(k.open(ad, blob, th).is_err(), "open accepted: {what}");
        let (r, got) = stream(k, ad, blob, th);
        assert!(r.is_err(), "stream committed: {what}");
        assert!(got.is_empty(), "stream released {} provisional bytes: {what}", got.len());
    }
}

// ---------------------------------------------------------------- allocator probe (wipe witnesses)
mod probe {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    thread_local! { static ON: Cell<bool> = const { Cell::new(false) }; }
    pub static BIG_FREED: AtomicUsize = AtomicUsize::new(0);
    pub static DIRTY: AtomicUsize = AtomicUsize::new(0);
    pub static MAX_ALLOC: AtomicUsize = AtomicUsize::new(0);
    pub const MIN: usize = 16 * 1024;
    pub struct Probe;
    fn bump(n: usize) {
        if n >= MIN && ON.try_with(|c| c.get()).unwrap_or(false) {
            MAX_ALLOC.fetch_max(n, SeqCst);
        }
    }
    unsafe impl GlobalAlloc for Probe {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            bump(l.size());
            System.alloc(l)
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            bump(l.size());
            System.alloc_zeroed(l)
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            bump(n);
            System.realloc(p, l, n)
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            if l.size() >= MIN && ON.try_with(|c| c.get()).unwrap_or(false) {
                BIG_FREED.fetch_add(1, SeqCst);
                let s = std::slice::from_raw_parts(p, l.size());
                if s.iter().any(|b| *b != 0) {
                    DIRTY.fetch_add(1, SeqCst);
                }
            }
            System.dealloc(p, l)
        }
    }
    pub fn arm() {
        BIG_FREED.store(0, SeqCst);
        DIRTY.store(0, SeqCst);
        MAX_ALLOC.store(0, SeqCst);
        ON.with(|c| c.set(true));
    }
    /// (big buffers freed on this thread while armed, how many of them still held non-zero bytes)
    pub fn disarm() -> (usize, usize) {
        ON.with(|c| c.set(false));
        (BIG_FREED.load(SeqCst), DIRTY.load(SeqCst))
    }
    /// Largest allocation (>= MIN) on this thread while armed.
    pub fn max_alloc() -> usize {
        MAX_ALLOC.load(SeqCst)
    }
}
#[global_allocator]
static PROBE: probe::Probe = probe::Probe;
static PROBE_LOCK: Mutex<()> = Mutex::new(());

/// Positive control: the detector flags a freed buffer that still holds data.
#[test]
fn probe_control_detects_dirty_free() {
    let _g = PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let v = vec![0xAAu8; 40_000];
    probe::arm();
    drop(v);
    let (freed, dirty) = probe::disarm();
    assert_eq!((freed, dirty), (1, 1));
}

/// F5 re-check + new: every failing / panicking open path frees its plaintext buffer zeroed.
#[test]
fn holds_wipe_on_error_and_panic() {
    let _g = PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let k = AeadPvSeg::new(&SEED);
    let seg = SIZE_CODES[0];
    let len = 7 * seg + 11;
    let m = fill(len, 4);
    let b = k.seal_with_code(&N, b"", &m, 0, 3).unwrap();
    let ns = nseg_of(0, len);
    for th in [1usize, 2, 4] {
        // (a) later-segment ciphertext flip: earlier batches verified, a later one fails
        for victim in [0usize, 3, ns - 1] {
            let mut c = b.clone();
            c[segr(0, victim, ns, len)][T + 5] ^= 1;
            probe::arm();
            let r = k.open(b"", &c, th);
            let (freed, dirty) = probe::disarm();
            assert_eq!(r, Err(AeadError::AuthFailed));
            assert!(freed >= 1, "probe saw no big buffer (open, th={th}, victim={victim})");
            assert_eq!(dirty, 0, "open left plaintext in a freed buffer (th={th}, victim={victim})");
            probe::arm();
            let (r, got) = stream_nodup(&k, &c, th);
            let (freed, dirty) = probe::disarm();
            assert_eq!(r, Err(AeadError::AuthFailed));
            assert!(freed >= 1);
            assert_eq!(dirty, 0, "stream scratch not wiped (th={th}, victim={victim})");
            let _ = got;
        }
        // (b) sink panics after the first batch: unwinding must wipe the scratch
        probe::arm();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = k.open_stream_provisional(b"", &b, th, &mut |_| panic!("sink"));
        }));
        let (freed, dirty) = probe::disarm();
        assert!(res.is_err());
        assert!(freed >= 1);
        assert_eq!(dirty, 0, "scratch not wiped after sink panic (th={th})");
        // (c) successful stream: scratch is wiped after the last batch too
        probe::arm();
        let (r, _) = stream_nodup(&k, &b, th);
        let (freed, dirty) = probe::disarm();
        assert_eq!(r.map(|c| c.len()), Ok(len));
        assert!(freed >= 1);
        assert_eq!(dirty, 0, "scratch not wiped after success (th={th})");
    }
}
/// Stream with a sink that does not allocate (so the probe window only sees the opener's buffers).
fn stream_nodup(k: &AeadPvSeg, blob: &[u8], th: usize) -> (Result<Committed, AeadError>, usize) {
    let mut n = 0usize;
    let r = k.open_stream_provisional(b"", blob, th, &mut |p| n += p.bytes.len());
    (r, n)
}

// ---------------------------------------------------------------- F1..F5 re-checks (0x21 vs 0x22)
/// F1 on the OLD format 0x21 (lab): the hybrid still opens there (witness is real); on 0x22 it is rejected.
#[cfg(feature = "lab")]
#[test]
fn f1_old_0x21_hybrid_opens_new_0x22_rejects() {
    use crate::aead_pvseg21::AeadPvSeg as Old;
    let (old, new) = (Old::new(&SEED), AeadPvSeg::new(&SEED));
    let seg = SIZE_CODES[0];
    let len = 3 * seg;
    let (ma, mb) = (fill(len, 1), fill(len, 99));
    let mut hy = Vec::new();
    for (k_is_old, hybrid) in [(true, ()), (false, ())] {
        let _ = hybrid;
        let (a, b) = if k_is_old {
            (old.seal_with_code(&N, b"", &ma, 0, 1).unwrap(), old.seal_with_code(&N, b"", &mb, 0, 1).unwrap())
        } else {
            (new.seal_with_code(&N, b"", &ma, 0, 1).unwrap(), new.seal_with_code(&N, b"", &mb, 0, 1).unwrap())
        };
        let mut h = a.clone();
        h[segr(0, 1, 3, len)].copy_from_slice(&b[segr(0, 1, 3, len)]);
        hy.push(if k_is_old { old.open(b"", &h, 1).is_ok() } else { new.open(b"", &h, 1).is_ok() });
    }
    assert_eq!(hy, vec![true, false], "F1: 0x21 hybrid must open, 0x22 hybrid must not");
}

/// F3 changed: 0x21 `open_stream` released a truncated prefix as plain bytes; 0x22 returns Err and releases nothing.
#[cfg(feature = "lab")]
#[test]
fn f3_old_0x21_truncated_prefix_new_0x22_none() {
    use crate::aead_pvseg21::AeadPvSeg as Old;
    let (old, new) = (Old::new(&SEED), AeadPvSeg::new(&SEED));
    let seg = SIZE_CODES[0];
    let len = 10 * seg;
    let m = fill(len, 8);
    let bo = old.seal_with_code(&N, b"", &m, 0, 1).unwrap();
    let cut = HEADER_LEN + 7 * (seg + T);
    let mut released = 0usize;
    let r = old.open_stream(b"", &bo[..cut], 1, &mut |c| released += c.len());
    assert!(r.is_err() && released > 0, "0x21 still released a prefix ({released}) before the error");
    let bn = new.seal_with_code(&N, b"", &m, 0, 1).unwrap();
    let (r, got) = stream(&new, b"", &bn[..HEADER_LEN + 7 * (seg + T)], 1);
    assert!(r.is_err() && got.is_empty());
}

// ---------------------------------------------------------------- trailer / tag-list binding
/// Tag-list edits (swap two stored tags, swap whole segments, replace a segment by a copy of another, drop or
/// duplicate a segment) with ciphertext untouched or moved with its tag. Equal plaintext per segment so position
/// binding (index, last flag) is what has to catch it.
#[test]
fn holds_tag_list_reorder_drop_duplicate() {
    let k = AeadPvSeg::new(&SEED);
    let seg = SIZE_CODES[0];
    let len = 5 * seg;
    let blk = fill(seg, 3);
    let m: Vec<u8> = (0..5).flat_map(|_| blk.clone()).collect(); // five IDENTICAL plaintext segments
    let b = k.seal_with_code(&N, b"ad", &m, 0, 2).unwrap();
    assert_eq!(k.open(b"ad", &b, 2).unwrap(), m);
    // identical plaintext -> five different stored segments (index is bound)
    for i in 0..5 {
        for j in i + 1..5 {
            assert_ne!(b[segr(0, i, 5, len)], b[segr(0, j, 5, len)]);
        }
    }
    for i in 0..5usize {
        for j in 0..5usize {
            if i == j {
                continue;
            }
            // swap whole segments
            let mut x = b.clone();
            let (ri, rj) = (segr(0, i, 5, len), segr(0, j, 5, len));
            let (si, sj) = (b[ri.clone()].to_vec(), b[rj.clone()].to_vec());
            x[ri.clone()].copy_from_slice(&sj);
            x[rj.clone()].copy_from_slice(&si);
            rejected_clean(&k, b"ad", &x, "swap segments");
            // overwrite segment i by a copy of j
            let mut x = b.clone();
            x[ri.clone()].copy_from_slice(&sj);
            rejected_clean(&k, b"ad", &x, "copy segment");
            // swap only the 32-byte tags
            let mut x = b.clone();
            x[ri.start..ri.start + T].copy_from_slice(&sj[..T]);
            x[rj.start..rj.start + T].copy_from_slice(&si[..T]);
            rejected_clean(&k, b"ad", &x, "swap tags only");
        }
        // drop segment i (blob shrinks by one stride; trailer kept)
        let mut x = b[..segr(0, i, 5, len).start].to_vec();
        x.extend_from_slice(&b[segr(0, i, 5, len).end..]);
        rejected_clean(&k, b"ad", &x, "drop segment");
        // duplicate segment i in place
        let mut x = b[..segr(0, i, 5, len).end].to_vec();
        x.extend_from_slice(&b[segr(0, i, 5, len)]);
        x.extend_from_slice(&b[segr(0, i, 5, len).end..]);
        rejected_clean(&k, b"ad", &x, "duplicate segment");
    }
    // trailer: drop, double, zero, flip every byte
    rejected_clean(&k, b"ad", &b[..b.len() - T], "no trailer");
    let mut x = b.clone();
    x.extend_from_slice(&b[trailer(&b)]);
    rejected_clean(&k, b"ad", &x, "doubled trailer");
    let mut x = b.clone();
    let tr = trailer(&x);
    x[tr].fill(0);
    rejected_clean(&k, b"ad", &x, "zero trailer");
    for p in 0..T {
        let mut x = b.clone();
        let at = b.len() - T + p;
        x[at] ^= 0x80;
        rejected_clean(&k, b"ad", &x, "trailer flip");
    }
}

/// The final tag covers nseg and msg_len: removing/adding one ciphertext byte at the end of the last segment
/// (trailer kept) fails at the final tag (AuthFailed) before anything is decrypted; same for 1-byte, 0-byte and
/// exact-boundary messages.
#[test]
fn holds_final_tag_binds_length() {
    let k = AeadPvSeg::new(&SEED);
    let seg = SIZE_CODES[0];
    for len in [0usize, 1, 2, seg - 1, seg, seg + 1, 2 * seg - 1, 2 * seg, 2 * seg + 1] {
        let m = fill(len, 5);
        let b = k.seal_with_code(&N, b"", &m, 0, 2).unwrap();
        // delete one byte just before the trailer
        if b.len() - T > HEADER_LEN + T {
            let mut x = b[..b.len() - T - 1].to_vec();
            x.extend_from_slice(&b[trailer(&b)]);
            rejected_clean(&k, b"", &x, &format!("1 byte shorter, len {len}"));
        }
        // insert one byte just before the trailer
        let mut x = b[..b.len() - T].to_vec();
        x.push(0);
        x.extend_from_slice(&b[trailer(&b)]);
        rejected_clean(&k, b"", &x, &format!("1 byte longer, len {len}"));
        // also verify the error is the final-tag one (AuthFailed) for the length-edit cases that parse
        if len >= 1 {
            let mut y = b[..b.len() - T - 1].to_vec();
            y.extend_from_slice(&b[trailer(&b)]);
            if y.len() >= MIN_BLOB_LEN {
                // either the length-shape check (BadFormat: empty last segment) or the final tag fires first
                let e = k.open(b"", &y, 1).unwrap_err();
                assert!(matches!(e, AeadError::AuthFailed | AeadError::BadFormat), "{e:?}");
            }
        }
    }
}

/// Size-code swap: every other valid code, with header otherwise unchanged, on every length class.
#[test]
fn holds_size_code_swap() {
    let k = AeadPvSeg::new(&SEED);
    for code in 0..4u8 {
        let seg = SIZE_CODES[code as usize];
        for len in [0usize, 1, seg - 1, seg, seg + 1, 2 * seg, 3 * seg + 7] {
            let m = fill(len, 6);
            let b = k.seal_with_code(&N, b"x", &m, code, 2).unwrap();
            for other in (0..=255u8).filter(|c| *c != code) {
                let mut x = b.clone();
                x[6] = other;
                rejected_clean(&k, b"x", &x, &format!("code {code}->{other}, len {len}"));
            }
        }
    }
}

/// Cross-message splice grid, random (unique) nonces and nonce reuse: every body/segment/tag/trailer/header
/// combination of two genuine blobs other than the two originals is rejected, with nothing delivered.
#[test]
fn holds_cross_message_splice_grid() {
    let k = AeadPvSeg::new(&SEED);
    let seg = SIZE_CODES[0];
    let len = 3 * seg + 5;
    let ns = 4;
    let ma = fill(len, 1);
    let mb = fill(len, 2);
    for reuse in [true, false] {
        let a = k.seal_with_code(&N, b"ad", &ma, 0, 1).unwrap();
        let nb = if reuse { N } else { [0x99u8; 16] };
        let b = k.seal_with_code(&nb, b"ad", &mb, 0, 1).unwrap();
        // parts: header(h), segments 0..ns, trailer(t); take each part from A or B (2^6 combos)
        for mask in 0u32..(1 << (ns + 2)) {
            let from = |bit: usize| if mask >> bit & 1 == 1 { &b } else { &a };
            let mut x = from(0)[..HEADER_LEN].to_vec();
            for i in 0..ns {
                x.extend_from_slice(&from(1 + i)[segr(0, i, ns, len)]);
            }
            x.extend_from_slice(&from(ns + 1)[trailer(&a)]);
            // under nonce reuse the two headers are byte-identical, so a blob that equals A or B is genuine
            if x == a || x == b {
                let want = if x == a { &ma } else { &mb };
                assert_eq!(&k.open(b"ad", &x, 2).unwrap(), want);
            } else {
                rejected_clean(&k, b"ad", &x, &format!("splice mask {mask:#b} reuse={reuse}"));
            }
        }
    }
}

/// Under nonce reuse, a tag list + trailer from B over ciphertext from A passes the final tag (it covers
/// tags, not ciphertext) and is only rejected per segment: if A and B share leading plaintext the shared
/// prefix is delivered Provisional before the Err. Never `Committed`, never from `open`.
#[test]
fn residual_reuse_foreign_tags_pass_final_tag_deliver_shared_prefix_provisionally() {
    let k = AeadPvSeg::new(&SEED);
    let seg = SIZE_CODES[0];
    let len = 6 * seg;
    let ma = fill(len, 1);
    let mut mb = ma.clone();
    for x in &mut mb[4 * seg..] {
        *x ^= 0x55; // B shares the first 4 segments with A
    }
    let a = k.seal_with_code(&N, b"", &ma, 0, 1).unwrap();
    let b = k.seal_with_code(&N, b"", &mb, 0, 1).unwrap();
    // body = A's ciphertext for segs 0..6 but B's stored tags and B's trailer
    let mut x = a.clone();
    for i in 0..6 {
        let r = segr(0, i, 6, len);
        x[r.start..r.start + T].copy_from_slice(&b[r.start..r.start + T]);
    }
    let t = trailer(&x);
    x[t].copy_from_slice(&b[trailer(&b)]);
    let (res, got) = stream(&k, b"", &x, 1);
    assert_eq!(res, Err(AeadError::AuthFailed));
    // segs 0..4 identical in A and B -> their tags agree; 4,5 differ -> batch (2 segs) 0,1 delivered = 4 segs
    assert_eq!(got.len(), 4 * seg);
    assert_eq!(got[..], ma[..4 * seg]);
    assert!(k.open(b"", &x, 1).is_err());
}

/// AD swaps: empty vs non-empty, prefix/suffix extension, length-prefix confusion, same bytes split differently.
#[test]
fn holds_ad_swaps() {
    let k = AeadPvSeg::new(&SEED);
    let m = fill(70_000, 7);
    let ads: [&[u8]; 8] = [b"", b"\0", b"a", b"ab", b"a\0", &[0u8; 8], &[0u8; 9], b"SN3S3/AD"];
    let blobs: Vec<Vec<u8>> = ads.iter().map(|a| k.seal_with_code(&N, a, &m, 0, 2).unwrap()).collect();
    for (i, bi) in blobs.iter().enumerate() {
        for (j, aj) in ads.iter().enumerate() {
            let r = k.open(aj, bi, 2);
            assert_eq!(r.is_ok(), i == j, "ad {i} vs {j}");
            let (rs, got) = stream(&k, aj, bi, 2);
            if i != j {
                assert!(rs.is_err() && got.is_empty(), "stream with wrong AD must fail at the final tag");
            }
        }
    }
    // large AD
    let big = fill(3 << 20, 1);
    let b = k.seal_with_code(&N, &big, b"hi", 0, 1).unwrap();
    assert_eq!(k.open(&big, &b, 1).unwrap(), b"hi");
    let mut big2 = big.clone();
    *big2.last_mut().unwrap() ^= 1;
    assert!(k.open(&big2, &b, 1).is_err());
}

/// Empty, 1-byte, and exact-segment-boundary messages x all codes x threads 1..=8 (seal and open independent),
/// seal output byte-identical for every thread count, stream delivery equals the message and commits.
#[test]
fn holds_boundary_lengths_all_codes_threads() {
    let k = AeadPvSeg::new(&SEED);
    for code in 0..4u8 {
        let seg = SIZE_CODES[code as usize];
        for len in [0usize, 1, seg - 1, seg, seg + 1, 2 * seg - 1, 2 * seg, 2 * seg + 1, 3 * seg] {
            let m = fill(len, code);
            let ref_blob = k.seal_with_code(&N, b"b", &m, code, 1).unwrap();
            assert_eq!(ref_blob.len(), len + overhead(len, code).unwrap());
            for ts in 1..=8usize {
                let b = k.seal_with_code(&N, b"b", &m, code, ts).unwrap();
                assert_eq!(b, ref_blob, "seal output depends on threads (code {code}, len {len}, ts {ts})");
            }
            for to in 1..=8usize {
                assert_eq!(k.open(b"b", &ref_blob, to).unwrap(), m, "open code {code} len {len} th {to}");
                let (r, got) = stream(&k, b"b", &ref_blob, to);
                assert_eq!(r.map(|c| c.len()), Ok(len));
                assert_eq!(got, m);
            }
        }
    }
    // pick_code with hostile arguments never panics and stays in range
    for (l, t) in [(0usize, 0usize), (usize::MAX, usize::MAX), (usize::MAX, 0), (1 << 30, 1), (1, 64)] {
        assert!(pick_code(l, t) < 4);
    }
}

/// Batch-boundary edges with threads 1..=8: lengths around `2*threads` segments. A ciphertext flip in segment j
/// delivers exactly the segments of the batches before j's batch (provisional), never Committed; open yields none.
#[test]
fn holds_batch_boundary_provisional_exact() {
    let k = AeadPvSeg::new(&SEED);
    for code in [0u8, 1, 3] {
        let seg = SIZE_CODES[code as usize];
        for th in 1..=8usize {
            let pb = BATCH_SEGS_PER_THREAD * th; // segments per batch
            let mut lens = vec![pb * seg - 1, pb * seg, pb * seg + 1, 2 * pb * seg, 2 * pb * seg + 1];
            if code == 3 && th > 4 {
                lens.truncate(3); // keep the cost down
            }
            for len in lens {
                let m = fill(len, 21);
                let ns = nseg_of(code, len);
                let seal_th = 1 + (th % 8);
                let b = k.seal_with_code(&N, b"", &m, code, seal_th).unwrap();
                let (r, got) = stream(&k, b"", &b, th);
                assert_eq!(r.map(|c| c.len()), Ok(len));
                assert_eq!(got, m);
                // flip one ciphertext byte of segment j for the first/last of each batch and the final segment
                let mut js = vec![0usize, ns - 1];
                if ns > pb {
                    js.extend([pb - 1, pb]);
                }
                for j in js {
                    let mut c = b.clone();
                    let rr = segr(code, j, ns, len);
                    c[rr.end - 1] ^= 1;
                    let (r, got) = stream(&k, b"", &c, th);
                    assert_eq!(r, Err(AeadError::AuthFailed), "code {code} th {th} len {len} j {j}");
                    let expect = (j / pb) * pb * seg;
                    assert_eq!(got.len(), expect, "provisional bytes for j={j}, pb={pb}, len={len}");
                    assert_eq!(got[..], m[..expect], "provisional bytes must be the genuine prefix");
                    assert_eq!(k.open(b"", &c, th), Err(AeadError::AuthFailed));
                    // a different opener thread count changes only the batch grid, never acceptance
                    assert!(k.open(b"", &c, 1 + (th % 8)).is_err());
                }
            }
        }
    }
}

/// Exhaustive single-bit flips of a small blob (header, every tag, every byte of a 3-byte message, trailer) and
/// strided flips of a 3-segment blob: no flip is accepted, none returns Committed.
#[test]
fn holds_bit_flips_never_commit() {
    let k = AeadPvSeg::new(&SEED);
    for (len, stride) in [(0usize, 1usize), (1, 1), (3, 1), (2 * SIZE_CODES[0] + 17, 97)] {
        let m = fill(len, 33);
        let b = k.seal_with_code(&N, b"q", &m, 0, 2).unwrap();
        let ns = nseg_of(0, len);
        let mut positions: Vec<usize> = (0..b.len()).step_by(stride).collect();
        // always include every structural byte: header, tags, trailer
        positions.extend(0..HEADER_LEN);
        for i in 0..ns {
            let r = segr(0, i, ns, len);
            positions.extend(r.start..r.start + T);
        }
        positions.extend(b.len() - T..b.len());
        positions.sort_unstable();
        positions.dedup();
        for p in positions {
            for bit in [0u8, 7] {
                let mut x = b.clone();
                x[p] ^= 1 << bit;
                let o = k.open(b"q", &x, 2);
                let (s, _) = stream(&k, b"q", &x, 2);
                assert!(o.is_err() && s.is_err(), "flip at {p} bit {bit} (len {len}) accepted");
            }
        }
    }
}

// ---------------------------------------------------------------- misuse / API
/// N5 fix: a `Committed` only comes from a successful stream open; callers use `len()`.
/// Construction from outside the module is a compile error (doctest `compile_fail` on `Committed`).
#[test]
fn holds_committed_len_accessor() {
    let k = AeadPvSeg::new(&SEED);
    let b = k.seal_with_code(&N, b"", b"hi", 0, 1).unwrap();
    let real = k.open_stream_provisional(b"", &b, 1, &mut |_| {}).unwrap();
    assert_eq!(real.len(), 2);
    let other = k.open_stream_provisional(b"", &b, 1, &mut |_| {}).unwrap();
    assert_eq!(real, other);
}

/// A sink that re-enters the same cipher (open of another blob) and one that drops the chunk: nothing breaks.
#[test]
fn holds_reentrant_sink() {
    let k = AeadPvSeg::new(&SEED);
    let seg = SIZE_CODES[0];
    let m = fill(5 * seg, 2);
    let b = k.seal_with_code(&N, b"", &m, 0, 1).unwrap();
    let inner = k.seal_with_code(&N, b"i", b"inner", 0, 1).unwrap();
    let mut n = 0;
    let r = k.open_stream_provisional(b"", &b, 2, &mut |p| {
        assert_eq!(k.open(b"i", &inner, 2).unwrap(), b"inner");
        n += p.bytes.len();
    });
    assert_eq!(r.map(|c| c.len()), Ok(5 * seg));
    assert_eq!(n, 5 * seg);
}

/// The final-tag-first order means wrong key / wrong AD / tampered tag list never call the sink, whatever the batch size.
#[test]
fn holds_wrong_key_never_calls_sink() {
    let k = AeadPvSeg::new(&SEED);
    let mut s2 = SEED;
    s2[127] ^= 1;
    let k2 = AeadPvSeg::new(&s2);
    let m = fill(9 * SIZE_CODES[0], 2);
    let b = k.seal_with_code(&N, b"", &m, 0, 1).unwrap();
    rejected_clean(&k2, b"", &b, "wrong key");
}

// ---------------------------------------------------------------- limits / overflow
/// Sizes above MAX_MSG_LEN: seal and open reject before any work; helpers return errors. Uses lazily-zeroed
/// (never touched) allocations only.
#[test]
fn holds_size_limits() {
    let k = AeadPvSeg::new(&SEED);
    let over = vec![0u8; MAX_MSG_LEN + 1];
    assert_eq!(k.seal_with_code(&N, b"", &over, 3, 8), Err(AeadError::TooLong));
    assert_eq!(k.seal(&N, b"", &over, 8), Err(AeadError::TooLong));
    assert_eq!(k.seal_random(b"", &over, 8), Err(AeadError::TooLong));
    drop(over);
    // blob claiming msg_len = MAX+1 (code 3: nseg = 4097)
    let seg = SIZE_CODES[3];
    let nseg = (MAX_MSG_LEN + 1).div_ceil(seg);
    let total = HEADER_LEN + (MAX_MSG_LEN + 1) + nseg * T + TRAILER_LEN;
    let mut blob = vec![0u8; total];
    blob[..5].copy_from_slice(b"SN4C/");
    blob[5] = 0x22;
    blob[6] = 3;
    assert_eq!(k.open(b"", &blob, 8), Err(AeadError::TooLong));
    let (r, got) = stream(&k, b"", &blob, 8);
    assert_eq!(r, Err(AeadError::TooLong));
    assert!(got.is_empty());
    drop(blob);
    assert_eq!(overhead(MAX_MSG_LEN, 3).unwrap(), HEADER_LEN + T * (MAX_MSG_LEN / seg) + TRAILER_LEN);
    assert_eq!(overhead(MAX_MSG_LEN + 1, 3), Err(AeadError::TooLong));
    assert_eq!(batch_cap_bytes(3, usize::MAX).unwrap(), 64 * 2 * (256 << 10));
    // threads hints beyond range are harmless
    let b = k.seal_with_code(&N, b"", b"abc", 0, usize::MAX).unwrap();
    for t in [0usize, 65, usize::MAX] {
        assert_eq!(k.open(b"", &b, t).unwrap(), b"abc");
    }
}

/// Shortest/odd blob shapes: every length 0..=200 of garbage with a valid prefix, plus 86/87-byte edges.
#[test]
fn holds_short_blob_shapes() {
    let k = AeadPvSeg::new(&SEED);
    for n in 0..=200usize {
        let mut x = vec![0u8; n];
        if n >= 7 {
            x[..5].copy_from_slice(b"SN4C/");
            x[5] = 0x22;
            x[6] = 0;
        }
        let e = k.open(b"", &x, 1).unwrap_err();
        let (s, got) = stream(&k, b"", &x, 1);
        assert_eq!(s, Err(e));
        assert!(got.is_empty());
        if n < MIN_BLOB_LEN {
            assert_eq!(e, AeadError::TooShort);
        }
    }
}

/// seal_random: nonce taken from the OS RNG, and no zero / constant nonce across many seals.
#[test]
fn holds_seal_random_nonces_distinct() {
    let k = AeadPvSeg::new(&SEED);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..2000 {
        let b = k.seal_random(b"", b"", 1).unwrap();
        assert_ne!(b[7..23], [0u8; 16]);
        assert!(seen.insert(b[7..23].to_vec()), "random nonce repeated");
    }
}

// ---------------------------------------------------------------- KDF / domain separation
/// Key separation across 0x1E and 0x22 from the same seed: identical (nonce, AD, message) never gives the
/// same tag, and no 0x1E blob (any relabelling) opens as 0x22 or vice versa. Lab: 0x21 as well.
#[test]
fn holds_kdf_domain_separation() {
    let k = AeadPvSeg::new(&SEED);
    let pv = AeadPv::new(&SEED);
    let m = fill(500, 3);
    let b22 = k.seal_with_code(&N, b"", &m, 0, 1).unwrap();
    let b1e = pv.seal(&N, b"", &m).unwrap();
    // tags: 0x1E tag at [22..54]; 0x22 first segment tag at [23..55]
    assert_ne!(b1e[22..54], b22[HEADER_LEN..HEADER_LEN + 32]);
    // 0x1E ciphertext vs 0x22 ciphertext of the same message differ
    assert_ne!(b1e[54..], b22[HEADER_LEN + 32..HEADER_LEN + 32 + 500]);
    // 0x1E body re-framed as a single-segment 0x22 blob
    let mut x = b22[..HEADER_LEN].to_vec();
    x.extend_from_slice(&b1e[22..]);
    x.extend_from_slice(&[0u8; 32]);
    assert!(k.open(b"", &x, 1).is_err());
    // 0x22 body re-framed as 0x1E
    let mut y = b1e[..22].to_vec();
    y.extend_from_slice(&b22[HEADER_LEN..b22.len() - 32]);
    assert!(pv.open(b"", &y).is_err());
    #[cfg(feature = "lab")]
    {
        use crate::aead_pvseg21::AeadPvSeg as Old;
        let old = Old::new(&SEED);
        let b21 = old.seal_with_code(&N, b"", &m, 0, 1).unwrap();
        // 0x21 segment 0 tag at [23..55]
        assert_ne!(b21[23..55], b22[23..55]);
        assert_ne!(b21[55..55 + 500], b22[55..55 + 500]);
        // 0x21 body + a trailer-shaped suffix presented as 0x22
        let mut z = b21.clone();
        z[5] = 0x22;
        z.extend_from_slice(&[0u8; 32]);
        assert!(k.open(b"", &z, 1).is_err());
        let mut w = b22.clone();
        w[5] = 0x21;
        assert!(old.open(b"", &w, 1).is_err());
        w.truncate(w.len() - 32);
        assert!(old.open(b"", &w, 1).is_err());
    }
}

/// Under nonce reuse, one message that is a PREFIX of another (A = first 2 segments of B) shares the
/// segment-0 bytes (equality leak, F2) but not segment 1 (last flag differs) nor the trailer.
#[test]
fn residual_reuse_prefix_equality_only_on_non_last_segments() {
    let k = AeadPvSeg::new(&SEED);
    let seg = SIZE_CODES[0];
    let mb = fill(4 * seg, 9);
    let ma = mb[..2 * seg].to_vec();
    let a = k.seal_with_code(&N, b"", &ma, 0, 1).unwrap();
    let b = k.seal_with_code(&N, b"", &mb, 0, 1).unwrap();
    assert_eq!(a[segr(0, 0, 2, 2 * seg)], b[segr(0, 0, 4, 4 * seg)], "segment 0 equality leaks under reuse");
    assert_ne!(a[segr(0, 1, 2, 2 * seg)], b[segr(0, 1, 4, 4 * seg)]);
    assert_ne!(a[trailer(&a)], b[trailer(&b)]);
}

// ---------------------------------------------------------------- N1 / N6 fixes
fn hwm_kib() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

/// N1: a never-valid 256 MiB blob (legal header, zero body and trailer) is rejected at the
/// final tag with no `msg_len` allocation and in a few milliseconds, not ~190 ms.
#[test]
fn holds_invalid_trailer_no_large_alloc() {
    let _g = PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let k = AeadPvSeg::new(&SEED);
    let mib = 256usize;
    let total = mib << 20;
    let mut blob = vec![0u8; total];
    blob[..5].copy_from_slice(b"SN4C/");
    blob[5] = 0x22;
    blob[6] = 3; // 256 KiB segments; claimed msg_len is almost the blob size
    let base = hwm_kib();
    probe::arm();
    let t0 = std::time::Instant::now();
    let r = k.open(b"", &blob, 8);
    let dt = t0.elapsed();
    let max = probe::max_alloc();
    let (freed, dirty) = probe::disarm();
    let after = hwm_kib();
    assert_eq!(r, Err(AeadError::AuthFailed));
    assert!(
        max < (1 << 20),
        "open allocated {max} bytes on a failed trailer (must be far below 256 MiB)"
    );
    // HWM may already include the blob; it must not grow by ~256 MiB more
    let growth = after.saturating_sub(base);
    assert!(
        growth < 8 * 1024,
        "VmHWM grew {growth} KiB ({} -> {} KiB) opening an invalid 256 MiB trailer",
        base,
        after
    );
    assert!(
        dt.as_secs_f64() < 0.100,
        "invalid-trailer open took {:.1} ms, expected a few ms not ~190 ms",
        dt.as_secs_f64() * 1e3
    );
    let _ = (freed, dirty);
    // stream path: still AuthFailed, still no sink bytes, still cheap
    let t0 = std::time::Instant::now();
    let (sr, got) = stream(&k, b"", &blob, 8);
    assert_eq!(sr, Err(AeadError::AuthFailed));
    assert!(got.is_empty());
    assert!(t0.elapsed().as_secs_f64() < 0.100);
    eprintln!(
        "N1 invalid 256 MiB trailer: open {:?} in {:.2} ms, max_alloc {} B, VmHWM {} -> {} KiB (growth {} KiB)",
        r, dt.as_secs_f64() * 1e3, max, base, after, growth
    );
}

/// A valid trailer with a later-segment ciphertext flip still has to allocate `msg_len`
/// (the length is now authentic). That residual is expected; this just locks it in.
#[test]
fn holds_valid_trailer_bad_segment_still_allocates() {
    let _g = PROBE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let k = AeadPvSeg::new(&SEED);
    let seg = SIZE_CODES[0];
    let len = 8 * seg;
    let m = fill(len, 9);
    let mut b = k.seal_with_code(&N, b"", &m, 0, 2).unwrap();
    // flip ciphertext of the last segment (tag untouched, so the final tag still passes)
    let ns = nseg_of(0, len);
    b[segr(0, ns - 1, ns, len)][T + 7] ^= 1;
    probe::arm();
    let r = k.open(b"", &b, 2);
    let max = probe::max_alloc();
    let (freed, dirty) = probe::disarm();
    assert_eq!(r, Err(AeadError::AuthFailed));
    assert!(max >= len, "expected a msg_len allocation after a valid trailer, max={max} len={len}");
    assert!(freed >= 1);
    assert_eq!(dirty, 0);
}

/// N6: a panic in a verify worker is `Internal`, never `AuthFailed`. Nothing is committed,
/// the stream sink is not given a first batch (the hook fires on the first worker), and a
/// later open of the same blob still succeeds.
#[test]
fn holds_worker_panic_is_internal_not_authfailed() {
    let k = AeadPvSeg::new(&SEED);
    let seg = SIZE_CODES[0];
    let len = 8 * seg;
    let m = fill(len, 1);
    let b = k.seal_with_code(&N, b"", &m, 0, 4).unwrap();
    let r = crate::aead_pvseg::with_next_worker_panic(|| k.open(b"", &b, 4));
    assert_eq!(r, Err(AeadError::Internal), "worker panic must not be AuthFailed");
    let mut n = 0usize;
    let r = crate::aead_pvseg::with_next_worker_panic(|| {
        k.open_stream_provisional(b"", &b, 4, &mut |p| n += p.bytes.len())
    });
    assert_eq!(r, Err(AeadError::Internal));
    assert_eq!(n, 0, "first-batch worker panic must not deliver provisional bytes");
    assert_eq!(k.open(b"", &b, 4).unwrap(), m);
}

