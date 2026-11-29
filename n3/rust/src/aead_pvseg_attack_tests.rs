//! Regression tests for the attack round on 0x21, now against 0x22. The former witnesses (nonce-reuse hybrid
//! messages, length-changing splices, truncated stream prefix, helper panics) must all FAIL to work now.
//! Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
use crate::aead::AeadError;
use crate::aead_pv::AeadPv;
use crate::aead_pvseg::{batch_cap_bytes, overhead, AeadPvSeg, HEADER_LEN, SIZE_CODES, TRAILER_LEN};

const SEED: [u8; 128] = {
    let mut s = [0u8; 128];
    let mut i = 0;
    while i < 128 {
        s[i] = (i as u8).wrapping_mul(29).wrapping_add(11);
        i += 1;
    }
    s
};
const N: [u8; 16] = [0x42u8; 16];
const T: usize = 32;
const SEG: usize = 32 << 10; // code 0

fn fill(n: usize, salt: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(7).wrapping_add(salt).wrapping_add((i >> 8) as u8)).collect()
}
fn r(i: usize, nseg: usize, len: usize) -> core::ops::Range<usize> {
    let s = HEADER_LEN + i * (SEG + T);
    let l = if i + 1 == nseg { len - i * SEG } else { SEG };
    s..s + T + l
}
fn trailer(b: &[u8]) -> core::ops::Range<usize> {
    b.len() - TRAILER_LEN..b.len()
}
/// Both openers must reject, and the stream must not deliver any provisional chunk.
fn assert_rejected(k: &AeadPvSeg, ad: &[u8], blob: &[u8], what: &str) {
    for th in [1usize, 4] {
        assert!(k.open(ad, blob, th).is_err(), "open accepted: {what}");
        let mut released = 0usize;
        assert!(
            k.open_stream_provisional(ad, blob, th, &mut |p| released += p.bytes.len()).is_err(),
            "open_stream_provisional accepted: {what}"
        );
        assert_eq!(released, 0, "stream delivered provisional data before rejecting: {what}");
    }
}

/// W1 (was: hybrid A0|B1|A2 opened under nonce reuse). Now the final tag rejects it.
#[test]
fn regress_nonce_reuse_hybrid_message_rejected() {
    let k = AeadPvSeg::new(&SEED);
    let len = 3 * SEG;
    let (ma, mb) = (fill(len, 1), fill(len, 99));
    let a = k.seal_with_code(&N, b"ad", &ma, 0, 1).unwrap();
    let b = k.seal_with_code(&N, b"ad", &mb, 0, 1).unwrap();
    for i in 0..3 {
        let mut h = a.clone();
        h[r(i, 3, len)].copy_from_slice(&b[r(i, 3, len)]);
        assert_rejected(&k, b"ad", &h, "hybrid with B's segment, A's trailer");
        let mut h2 = h.clone();
        let tb = trailer(&b);
        h2[trailer(&h)].copy_from_slice(&b[tb]);
        assert_rejected(&k, b"ad", &h2, "hybrid with B's segment, B's trailer");
    }
    // A's body with B's trailer (and vice versa)
    let mut x = a.clone();
    x[trailer(&a)].copy_from_slice(&b[trailer(&b)]);
    assert_rejected(&k, b"ad", &x, "A body + B trailer");
    // the genuine blobs still open
    assert_eq!(k.open(b"ad", &a, 2).unwrap(), ma);
    assert_eq!(k.open(b"ad", &b, 2).unwrap(), mb);
}

/// W2 (was: A0|B1 and B0|A1|A2 opened). Now rejected.
#[test]
fn regress_nonce_reuse_length_change_rejected() {
    let k = AeadPvSeg::new(&SEED);
    let (la, lb) = (3 * SEG - 100, SEG + 500);
    let (ma, mb) = (fill(la, 3), fill(lb, 77));
    let a = k.seal_with_code(&N, b"", &ma, 0, 1).unwrap();
    let b = k.seal_with_code(&N, b"", &mb, 0, 1).unwrap();
    // A0 | B1 with either trailer
    for tr in [&a[trailer(&a)], &b[trailer(&b)]] {
        let mut h = a[..HEADER_LEN].to_vec();
        h.extend_from_slice(&a[r(0, 3, la)]);
        h.extend_from_slice(&b[r(1, 2, lb)]);
        h.extend_from_slice(tr);
        assert_rejected(&k, b"", &h, "A0|B1");
        let mut h2 = b[..HEADER_LEN].to_vec();
        h2.extend_from_slice(&b[r(0, 2, lb)]);
        h2.extend_from_slice(&a[r(1, 3, la)]);
        h2.extend_from_slice(&a[r(2, 3, la)]);
        h2.extend_from_slice(tr);
        assert_rejected(&k, b"", &h2, "B0|A1|A2");
    }
}

/// W3 stays: under nonce reuse the per-segment equality still leaks (documented residual risk).
#[test]
fn residual_nonce_reuse_segment_equality_still_leaks() {
    let k = AeadPvSeg::new(&SEED);
    let len = 3 * SEG;
    let ma = fill(len, 5);
    let mut mb = ma.clone();
    mb[2 * SEG + 10] ^= 1;
    let a = k.seal_with_code(&N, b"", &ma, 0, 1).unwrap();
    let b = k.seal_with_code(&N, b"", &mb, 0, 1).unwrap();
    assert_eq!(a[r(0, 3, len)], b[r(0, 3, len)]);
    assert_eq!(a[r(1, 3, len)], b[r(1, 3, len)]);
    assert_ne!(a[r(2, 3, len)], b[r(2, 3, len)]);
    assert_ne!(a[trailer(&a)], b[trailer(&b)]);
}

/// Distinct nonces: every cross-message splice fails too.
#[test]
fn holds_unique_nonce_blocks_splices() {
    let k = AeadPvSeg::new(&SEED);
    let len = 3 * SEG;
    let a = k.seal_with_code(&N, b"", &fill(len, 1), 0, 1).unwrap();
    let mut n2 = N;
    n2[15] ^= 1;
    let b = k.seal_with_code(&n2, b"", &fill(len, 9), 0, 1).unwrap();
    for i in 0..3 {
        let mut h = a.clone();
        h[r(i, 3, len)].copy_from_slice(&b[r(i, 3, len)]);
        assert_rejected(&k, b"", &h, "unique-nonce splice");
    }
    let mut h = a.clone();
    h[..HEADER_LEN].copy_from_slice(&b[..HEADER_LEN]);
    assert_eq!(k.open(b"", &h, 1), Err(AeadError::AuthFailed));
    let mut h = a.clone();
    let tl = trailer(&h);
    h[tl].copy_from_slice(&b[trailer(&b)]);
    assert_rejected(&k, b"", &h, "foreign trailer");
}

/// Length edges: boundary cuts, tail trims, empty shape, appended segments, dropped/duplicated trailer.
#[test]
fn holds_length_edges() {
    let k = AeadPvSeg::new(&SEED);
    for &len in &[SEG, SEG + 1, 2 * SEG, 3 * SEG - 1] {
        let b = k.seal_with_code(&N, b"", &fill(len, 2), 0, 1).unwrap();
        let nseg = (len + SEG - 1) / SEG;
        for i in 1..nseg {
            let cut = HEADER_LEN + i * (SEG + T);
            assert_rejected(&k, b"", &b[..cut], "boundary cut, no trailer");
            // cut at a boundary and re-attach the genuine trailer
            let mut c = b[..cut].to_vec();
            c.extend_from_slice(&b[trailer(&b)]);
            assert_rejected(&k, b"", &c, "boundary cut + original trailer");
        }
        assert_rejected(&k, b"", &b[..b.len() - 1], "trailer short by one");
        assert_rejected(&k, b"", &b[..b.len() - TRAILER_LEN], "trailer dropped");
        let mut dup = b.clone();
        dup.extend_from_slice(&b[trailer(&b)]);
        assert_rejected(&k, b"", &dup, "trailer duplicated");
        assert_rejected(&k, b"", &b[..HEADER_LEN + T + TRAILER_LEN], "empty-shape truncation");
        for i in 0..nseg {
            // append a copy of segment i before the trailer, and after it
            let mut e = b[..b.len() - TRAILER_LEN].to_vec();
            e.extend_from_slice(&b[r(i, nseg, len)]);
            e.extend_from_slice(&b[trailer(&b)]);
            assert_rejected(&k, b"", &e, "segment appended before trailer");
            let mut e2 = b.clone();
            e2.extend_from_slice(&b[r(i, nseg, len)]);
            assert_rejected(&k, b"", &e2, "segment appended after trailer");
        }
    }
    let e = k.seal_with_code(&N, b"", &[], 0, 1).unwrap();
    assert_eq!(e.len(), 87);
    assert_eq!(k.open(b"", &e, 1).unwrap(), Vec::<u8>::new());
    let mut e1 = e.clone();
    e1.push(0);
    assert_rejected(&k, b"", &e1, "empty + 1 byte");
}

/// Every byte of the final tag and every header byte/size code is checked.
#[test]
fn holds_header_size_code_and_trailer() {
    let k = AeadPvSeg::new(&SEED);
    let len = 70_000;
    let b = k.seal_with_code(&N, b"", &fill(len, 4), 0, 1).unwrap();
    for c in 1..=255u8 {
        let mut m = b.clone();
        m[6] = c;
        assert!(k.open(b"", &m, 1).is_err(), "code {c}");
    }
    for i in 0..HEADER_LEN {
        for bit in 0..8 {
            let mut m = b.clone();
            m[i] ^= 1 << bit;
            assert!(k.open(b"", &m, 1).is_err());
        }
    }
    for i in trailer(&b) {
        for bit in 0..8 {
            let mut m = b.clone();
            m[i] ^= 1 << bit;
            assert_rejected(&k, b"", &m, "trailer bit flip");
        }
    }
    let b1 = k.seal_with_code(&N, b"", &fill(len, 4), 1, 1).unwrap();
    assert_ne!(b[HEADER_LEN..HEADER_LEN + T], b1[HEADER_LEN..HEADER_LEN + T]);
}

/// Cross-format: 0x1E <-> 0x22 relabelling, and (lab builds) a genuine 0x21 blob.
#[test]
fn holds_cross_format() {
    let k = AeadPvSeg::new(&SEED);
    let pv = AeadPv::new(&SEED);
    let m = fill(1000, 6);
    let b22 = k.seal_with_code(&N, b"", &m, 0, 1).unwrap();
    let b1e = pv.seal(&N, b"", &m).unwrap();
    assert!(pv.open(b"", &b22).is_err());
    let mut x = b22.clone();
    x[5] = 0x1E;
    assert!(pv.open(b"", &x).is_err());
    let mut x = b22.clone();
    x[5] = 0x21;
    assert_eq!(k.open(b"", &x, 1), Err(AeadError::BadFormat));
    assert!(k.open(b"", &b1e, 1).is_err());
    for c in 0..4u8 {
        let mut y = b1e.clone();
        y[5] = 0x22;
        y[6] = c;
        assert!(k.open(b"", &y, 1).is_err());
    }
    #[cfg(feature = "lab")]
    {
        let old = crate::aead_pvseg21::AeadPvSeg::new(&SEED);
        let b21 = old.seal_with_code(&N, b"", &m, 0, 1).unwrap();
        assert_eq!(b21[5], 0x21);
        assert_eq!(k.open(b"", &b21, 1), Err(AeadError::BadFormat));
        // relabel as 0x22 (adds no trailer; blob is 32 B short of valid shape or fails the tags)
        let mut z = b21.clone();
        z[5] = 0x22;
        assert!(k.open(b"", &z, 1).is_err());
        // and the 0x22 blob is not opened by the old module
        assert!(old.open(b"", &b22, 1).is_err());
    }
}

/// W4 (was: truncated stream released a genuine prefix). Now the final tag / parse fails first and
/// the sink is never called. A later-segment ciphertext flip still delivers earlier batches, but
/// only as [`crate::aead_pvseg::Provisional`]; the call returns `Err` and buffered `open` yields nothing.
#[test]
fn regress_open_stream_truncation_releases_nothing() {
    let k = AeadPvSeg::new(&SEED);
    let len = 10 * SEG;
    let m = fill(len, 8);
    let b = k.seal_with_code(&N, b"", &m, 0, 1).unwrap();
    for keep in [1usize, 3, 7, 9] {
        let cut = HEADER_LEN + keep * (SEG + T);
        assert_rejected(&k, b"", &b[..cut], "truncated stream");
        let mut c = b[..cut].to_vec();
        c.extend_from_slice(&b[trailer(&b)]);
        assert_rejected(&k, b"", &c, "truncated stream + trailer");
    }
    // tamper with a stored tag in the LAST segment: final tag fails first, nothing delivered
    let mut t = b.clone();
    t[HEADER_LEN + 9 * (SEG + T) + 3] ^= 1;
    assert_rejected(&k, b"", &t, "last segment tag");
    // residual: change ciphertext (not tag) in segment 9 -> earlier batches delivered as Provisional, then Err
    let mut c = b.clone();
    c[HEADER_LEN + 9 * (SEG + T) + T + 50] ^= 1;
    let mut got = Vec::new();
    let res = k.open_stream_provisional(b"", &c, 1, &mut |p| got.extend_from_slice(p.bytes));
    assert_eq!(res, Err(AeadError::AuthFailed), "must not return Committed on later-segment tamper");
    assert_eq!(got.len(), 8 * SEG, "4 verified batches (8 segments) delivered provisionally before the bad one");
    assert_eq!(&got[..], &m[..8 * SEG]);
    assert_eq!(k.open(b"", &c, 1), Err(AeadError::AuthFailed), "buffered open releases nothing");
    assert_eq!(k.open(b"", &c, 4), Err(AeadError::AuthFailed));
    // the genuine blob still commits
    let mut got = Vec::new();
    let ok = k.open_stream_provisional(b"", &b, 1, &mut |p| got.extend_from_slice(p.bytes)).unwrap();
    assert_eq!(ok.len(), len);
    assert_eq!(got, m);
}

/// W5 (was: helpers panicked / overflowed). Now plain errors.
#[test]
fn regress_helpers_return_errors() {
    for code in 4..=255u8 {
        assert_eq!(overhead(10, code), Err(AeadError::BadFormat));
        assert_eq!(batch_cap_bytes(code, 1), Err(AeadError::BadFormat));
    }
    assert_eq!(overhead(usize::MAX, 0), Err(AeadError::TooLong));
    assert_eq!(overhead(usize::MAX - 5, 3), Err(AeadError::TooLong));
    assert_eq!(overhead((1 << 30) + 1, 3), Err(AeadError::TooLong));
    assert_eq!(overhead(0, 0), Ok(HEADER_LEN + T + TRAILER_LEN));
    assert_eq!(overhead(SEG + 1, 0), Ok(HEADER_LEN + 2 * T + TRAILER_LEN));
    for t in [0usize, 1, 64, 65, usize::MAX] {
        assert!(batch_cap_bytes(3, t).unwrap() <= SIZE_CODES[3] * 2 * 64);
    }
    let k = AeadPvSeg::new(&SEED);
    assert_eq!(k.seal_with_code(&N, b"", b"x", 4, 1), Err(AeadError::BadFormat));
    assert_eq!(k.seal_with_code(&N, b"", b"x", 255, 1), Err(AeadError::BadFormat));
}

/// Fix 2: random-nonce seal.
#[test]
fn seal_random_nonces_differ_and_open() {
    let k = AeadPvSeg::new(&SEED);
    let m = fill(100_000, 12);
    let a = k.seal_random(b"ad", &m, 4).unwrap();
    let b = k.seal_random(b"ad", &m, 4).unwrap();
    assert_ne!(a[7..23], b[7..23], "two random nonces collided");
    assert_ne!(a[23..], b[23..]);
    assert_eq!(k.open(b"ad", &a, 3).unwrap(), m);
    assert_eq!(k.open(b"ad", &b, 1).unwrap(), m);
    let e = k.seal_random_with_code(b"", &[], 2, 1).unwrap();
    assert_eq!(k.open(b"", &e, 1).unwrap(), Vec::<u8>::new());
    assert_eq!(k.seal_random_with_code(b"", b"x", 9, 1), Err(AeadError::BadFormat));
}

/// Fix 5: a panicking sink unwinds cleanly (scratch is a Zeroizing buffer) and the cipher stays usable.
#[test]
fn panicking_sink_unwinds_cleanly() {
    let k = AeadPvSeg::new(&SEED);
    let m = fill(5 * SEG, 3);
    let b = k.seal_with_code(&N, b"", &m, 0, 2).unwrap();
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = k.open_stream_provisional(b"", &b, 1, &mut |_| panic!("sink panic"));
    }));
    assert!(res.is_err());
    assert_eq!(k.open(b"", &b, 2).unwrap(), m);
}

/// Hostile thread hints and AD binding.
#[test]
fn holds_threads_and_ad_binding() {
    let k = AeadPvSeg::new(&SEED);
    let m = fill(5 * SEG + 3, 10);
    let b = k.seal_with_code(&N, b"", &m, 0, usize::MAX).unwrap();
    for t in [0usize, 1, 3, 64, 65, usize::MAX] {
        assert_eq!(k.open(b"", &b, t).unwrap(), m);
    }
    assert!(k.open(b"\0", &b, 1).is_err());
}
