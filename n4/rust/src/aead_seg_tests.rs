use crate::aead::AeadError;
use crate::aead_seg::{overhead, AeadSeg, SEG_HEADER_LEN};

const SEED: [u8; 128] = {
    let mut s = [0u8; 128];
    let mut i = 0;
    while i < 128 {
        s[i] = (i as u8).wrapping_mul(29).wrapping_add(3);
        i += 1;
    }
    s
};
const SEG: usize = 1024;
const NONCE: [u8; 16] = [9u8; 16];

fn msg(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(7).wrapping_add((i >> 8) as u8)).collect()
}
fn mk() -> AeadSeg {
    AeadSeg::new(&SEED).with_seg(SEG)
}
fn stride() -> usize {
    SEG + 32
}

#[test]
fn roundtrip_many_sizes() {
    let a = mk();
    for n in [0usize, 1, 127, 128, 1023, 1024, 1025, 2048, 3 * 1024 + 5, 7 * 1024, 20_000] {
        let m = msg(n);
        let b = a.seal(&NONCE, b"ad", &m).unwrap();
        assert_eq!(b.len(), n + overhead(n, SEG));
        assert_eq!(a.open(b"ad", &b).unwrap(), m, "n={n}");
    }
}

#[test]
fn threads_and_interleave_give_identical_bytes() {
    let m = msg(9 * 1024 + 77);
    let base = mk().seal(&NONCE, b"x", &m).unwrap();
    for th in [1usize, 2, 4, 8] {
        for k in [1usize, 2, 4] {
            let a = mk().with_threads(th).with_interleave(k);
            let b = a.seal(&NONCE, b"x", &m).unwrap();
            assert_eq!(b, base, "th={th} k={k}");
            assert_eq!(a.open(b"x", &base).unwrap(), m, "open th={th} k={k}");
        }
    }
    // interleave with segments of unequal batch counts (last short) and a multi-batch segment
    let a = AeadSeg::new(&SEED).with_seg(16 * 1024).with_interleave(4);
    let m = msg(16 * 1024 * 3 + 300);
    let b0 = AeadSeg::new(&SEED).with_seg(16 * 1024).seal(&NONCE, b"", &m).unwrap();
    assert_eq!(a.seal(&NONCE, b"", &m).unwrap(), b0);
}

#[test]
fn tamper_every_region_rejected() {
    let a = mk();
    let m = msg(3 * SEG + 10);
    let b = a.seal(&NONCE, b"", &m).unwrap();
    for pos in [0usize, 5, 6, 9, 10, 25, 26, 30, 26 + 32 + 5, 26 + stride() + 1, 26 + 3 * stride() + 40, b.len() - 1] {
        let mut t = b.clone();
        t[pos] ^= 1;
        assert!(a.open(b"", &t).is_err(), "pos={pos}");
    }
    assert_eq!(a.open(b"other", &b), Err(AeadError::AuthFailed));
}

#[test]
fn truncation_drop_last_segment_rejected() {
    let a = mk();
    for n in [3 * SEG + 10, 3 * SEG] {
        let b = a.seal(&NONCE, b"", &msg(n)).unwrap();
        // drop the last segment entirely
        let nseg = if n % SEG == 0 { n / SEG } else { n / SEG + 1 };
        let cut = SEG_HEADER_LEN + (nseg - 1) * stride();
        assert!(a.open(b"", &b[..cut]).is_err(), "dropped last segment n={n}");
        // drop last bytes
        assert!(a.open(b"", &b[..b.len() - 1]).is_err());
        // drop whole body
        assert!(a.open(b"", &b[..SEG_HEADER_LEN]).is_err());
    }
}

#[test]
fn reorder_swap_duplicate_extend_rejected() {
    let a = mk();
    let b = a.seal(&NONCE, b"", &msg(4 * SEG)).unwrap();
    let seg = |i: usize| SEG_HEADER_LEN + i * stride();
    // swap segments 1 and 2
    let mut s = b.clone();
    let (x, y) = (b[seg(1)..seg(2)].to_vec(), b[seg(2)..seg(3)].to_vec());
    s[seg(1)..seg(2)].copy_from_slice(&y);
    s[seg(2)..seg(3)].copy_from_slice(&x);
    assert!(a.open(b"", &s).is_err(), "swap");
    // reorder: rotate segments
    let mut r = b[..SEG_HEADER_LEN].to_vec();
    for i in [1usize, 2, 3, 0] {
        r.extend_from_slice(&b[seg(i)..seg(i + 1)]);
    }
    assert!(a.open(b"", &r).is_err(), "rotate");
    // duplicate segment 0 over segment 1
    let mut d = b.clone();
    let f = b[seg(0)..seg(1)].to_vec();
    d[seg(1)..seg(2)].copy_from_slice(&f);
    assert!(a.open(b"", &d).is_err(), "dup");
    // swap the final segment with an earlier one (both full size)
    let mut w = b.clone();
    let (x, y) = (b[seg(0)..seg(1)].to_vec(), b[seg(3)..seg(4)].to_vec());
    w[seg(0)..seg(1)].copy_from_slice(&y);
    w[seg(3)..seg(4)].copy_from_slice(&x);
    assert!(a.open(b"", &w).is_err(), "swap with last");
    // append a copy of an existing segment
    let mut e = b.clone();
    e.extend_from_slice(&b[seg(3)..seg(4)]);
    assert!(a.open(b"", &e).is_err(), "extend");
    // append an empty (tag-only) trailing segment
    let mut e2 = b.clone();
    e2.extend_from_slice(&[0u8; 32]);
    assert!(a.open(b"", &e2).is_err(), "empty trailing");
    // segments from another message under another nonce
    let o = a.seal(&[8u8; 16], b"", &msg(4 * SEG)).unwrap();
    let mut m = b.clone();
    m[seg(1)..seg(2)].copy_from_slice(&o[seg(1)..seg(2)]);
    assert!(a.open(b"", &m).is_err(), "splice other message");
}

#[test]
fn header_seg_size_and_other_formats_rejected() {
    let a = mk();
    let b = a.seal(&NONCE, b"", &msg(2 * SEG)).unwrap();
    let mut t = b.clone();
    t[6..10].copy_from_slice(&(2048u32).to_le_bytes());
    assert!(a.open(b"", &t).is_err());
    t[6..10].copy_from_slice(&(100u32).to_le_bytes());
    assert_eq!(a.open(b"", &t), Err(AeadError::BadFormat));
    let mut f = b.clone();
    f[5] = 0x1E;
    assert_eq!(a.open(b"", &f), Err(AeadError::BadFormat));
    assert_eq!(a.open(b"", &b[..10]), Err(AeadError::TooShort));
    assert_eq!(AeadSeg::new(&SEED).with_seg(100).seal(&NONCE, b"", b"x"), Err(AeadError::BadFormat));
}

#[test]
fn wrong_key_rejected_and_parallel_open_detects_tamper() {
    let a = mk().with_threads(4).with_interleave(2);
    let b = a.seal(&NONCE, b"", &msg(9 * SEG)).unwrap();
    let mut seed2 = SEED;
    seed2[0] ^= 1;
    assert!(AeadSeg::new(&seed2).with_seg(SEG).open(b"", &b).is_err());
    let mut t = b.clone();
    let n = t.len();
    t[n - 100] ^= 4; // inside last segment, handled by the last worker
    assert!(a.open(b"", &t).is_err());
    t = b.clone();
    t[26 + 40] ^= 4; // first segment
    assert!(a.open(b"", &t).is_err());
}

// ---- growing-size layout (format 0x20) ----
use crate::aead_seg::{grow_layout, overhead_grow};

const CAP: usize = 16 * 1024;
fn gmk(tail: usize) -> AeadSeg {
    AeadSeg::new(&SEED).with_grow(CAP, tail)
}

#[test]
fn grow_layout_shape() {
    // 4 KiB, 8 KiB, then cap-size; no empty segments; sums right; count nondecreasing in length
    assert_eq!(grow_layout(0, CAP, 1), vec![0]);
    assert_eq!(grow_layout(100, CAP, 1), vec![100]);
    assert_eq!(grow_layout(4096, CAP, 1), vec![4096]);
    assert_eq!(grow_layout(4097, CAP, 1), vec![4096, 1]);
    assert_eq!(grow_layout(4096 + 8192 + 16384 + 5, CAP, 1), vec![4096, 8192, 16384, 5]);
    for tail in [1usize, 2, 4, 8] {
        for n in (0..200_000usize).step_by(97).chain([4096 + 8192 + 8 * CAP, 4096 + 8192 + 8 * CAP + 1]) {
            let l = grow_layout(n, CAP, tail);
            assert_eq!(l.iter().sum::<usize>(), n);
            assert!(n == 0 || l.iter().all(|&x| x > 0 && x <= CAP), "n={n} {l:?}");
            let f = n + 32 * l.len();
            let l2 = grow_layout(n + 1, CAP, tail);
            assert!(n + 1 + 32 * l2.len() > f, "f not strictly increasing at n={n} tail={tail}");
        }
    }
    // tail split: leftover after ramp + whole rounds is split into <= T near-equal pieces
    let n = 4096 + 8192 + 4 * 2 * CAP + 5 * CAP / 2 + 77; // ramp, one round of 4*? (T=4 -> 2 rounds), leftover 2.5 cap + 77
    let l = grow_layout(n, CAP, 4);
    let ramp = 2;
    assert_eq!(&l[..ramp], &[4096, 8192]);
    assert_eq!(l.len(), ramp + 8 + 4);
    let tail_pieces = &l[ramp + 8..];
    let (mx, mn) = (*tail_pieces.iter().max().unwrap(), *tail_pieces.iter().min().unwrap());
    assert!(mx - mn <= 128 + 128, "pieces not near equal {tail_pieces:?}");
}

#[test]
fn grow_roundtrip_threads_identical() {
    for tail in [1usize, 4, 8] {
        let base = gmk(tail);
        for n in [0usize, 1, 127, 4095, 4096, 4097, 12288, 12289, 28672, 28673, 100_000, 300_000, 4096 + 8192 + 8 * CAP + 1000] {
            let m = msg(n);
            let b = base.seal(&NONCE, b"ad", &m).unwrap();
            assert_eq!(b.len(), n + overhead_grow(n, CAP, tail));
            assert_eq!(base.open(b"ad", &b).unwrap(), m, "n={n} tail={tail}");
            for th in [2usize, 4, 8] {
                let a = gmk(tail).with_threads(th);
                assert_eq!(a.seal(&NONCE, b"ad", &m).unwrap(), b, "th={th} n={n} tail={tail}");
                assert_eq!(a.open(b"ad", &b).unwrap(), m);
            }
        }
    }
}

#[test]
fn grow_tamper_truncate_reorder_swap_rejected() {
    let a = gmk(4);
    let n = 4096 + 8192 + 2 * 4 * CAP + 4 * 10240; // ramp(2) + 8 cap segs + 4 equal tail pieces
    let m = msg(n);
    let b = a.seal(&NONCE, b"", &m).unwrap();
    let lens = grow_layout(n, CAP, 4);
    let hl = 27;
    let mut off = vec![hl];
    for l in &lens {
        off.push(off.last().unwrap() + 32 + l);
    }
    assert_eq!(*off.last().unwrap(), b.len());
    // tamper at several places incl header fields
    for pos in [0usize, 5, 6, 9, 10, 11, 26, 27, 40, off[1] + 3, off[3] + 100, b.len() - 1] {
        let mut t = b.clone();
        t[pos] ^= 1;
        assert!(a.open(b"", &t).is_err(), "pos={pos}");
    }
    assert!(a.open(b"x", &b).is_err());
    // truncation: drop last segment, drop last byte
    assert!(a.open(b"", &b[..off[lens.len() - 1]]).is_err(), "drop last");
    assert!(a.open(b"", &b[..b.len() - 1]).is_err());
    assert!(a.open(b"", &b[..off[1]]).is_err(), "keep only first");
    // swap two equal-size cap segments (indices 2 and 3)
    let seg = |i: usize| off[i]..off[i + 1];
    assert_eq!(lens[2], lens[3]);
    let mut s = b.clone();
    let (x, y) = (b[seg(2)].to_vec(), b[seg(3)].to_vec());
    s[seg(2)].copy_from_slice(&y);
    s[seg(3)].copy_from_slice(&x);
    assert!(a.open(b"", &s).is_err(), "swap equal-size");
    // swap the two ramp segments (different sizes -> layout mismatch or tag failure)
    let mut r = b[..off[0]].to_vec();
    for i in [1usize, 0] {
        r.extend_from_slice(&b[seg(i)]);
    }
    r.extend_from_slice(&b[off[2]..]);
    assert!(a.open(b"", &r).is_err(), "swap ramp");
    // swap a late segment with the last one when they have equal size (T=4 pieces are near-equal)
    let k = lens.len();
    let mut w = b.clone();
    assert_eq!(lens[k - 1], 10240);
    assert_eq!(lens[k - 2], 10240);
    let (x, y) = (b[seg(k - 2)].to_vec(), b[seg(k - 1)].to_vec());
    w[seg(k - 2)].copy_from_slice(&y);
    w[seg(k - 1)].copy_from_slice(&x);
    assert!(a.open(b"", &w).is_err(), "swap tail pieces (incl. last)");
    // extend with a copy of a segment / an empty trailing segment
    let mut e = b.clone();
    e.extend_from_slice(&b[seg(2)]);
    assert!(a.open(b"", &e).is_err(), "extend");
    let mut e2 = b.clone();
    e2.extend_from_slice(&[0u8; 32]);
    assert!(a.open(b"", &e2).is_err(), "empty trailing");
    // header parameter changes: cap, tail count, format byte swapped to fixed
    let mut h = b.clone();
    h[10] = 8;
    assert!(a.open(b"", &h).is_err(), "tail param");
    let mut h = b.clone();
    h[6..10].copy_from_slice(&(32768u32).to_le_bytes());
    assert!(a.open(b"", &h).is_err(), "cap param");
    let mut h = b.clone();
    h[5] = 0x1F;
    assert!(a.open(b"", &h).is_err(), "format");
    // cross-nonce splice
    let o = a.seal(&[8u8; 16], b"", &m).unwrap();
    let mut m2 = b.clone();
    m2[seg(2)].copy_from_slice(&o[seg(2)]);
    assert!(a.open(b"", &m2).is_err(), "splice");
    // a fixed-0x1F blob does not open as grow, and wrong key fails
    let mut seed2 = SEED;
    seed2[0] ^= 1;
    assert!(AeadSeg::new(&seed2).with_grow(CAP, 4).open(b"", &b).is_err());
}
