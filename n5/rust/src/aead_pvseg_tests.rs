use crate::aead::AeadError;
use crate::aead_pvseg::{batch_cap_bytes, overhead, pick_code, AeadPvSeg, HEADER_LEN, SIZE_CODES};

const SEED: [u8; 128] = {
    let mut s = [0u8; 128];
    let mut i = 0;
    while i < 128 {
        s[i] = (i as u8).wrapping_mul(31).wrapping_add(5);
        i += 1;
    }
    s
};
const NONCE: [u8; 16] = [7u8; 16];
const TAGL: usize = 32;

fn msg(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(13).wrapping_add((i >> 9) as u8)).collect()
}
fn mk() -> AeadPvSeg {
    AeadPvSeg::new(&SEED)
}
/// byte range of segment i (tag + ct) inside a blob of a message of `len` bytes sealed with `code`
fn seg_range(len: usize, code: u8, i: usize) -> core::ops::Range<usize> {
    let seg = SIZE_CODES[code as usize];
    let nseg = ((len + seg - 1) / seg).max(1);
    let start = HEADER_LEN + i * (seg + TAGL);
    let l = if i + 1 == nseg { len - i * seg } else { seg };
    start..start + TAGL + l
}

#[test]
fn pick_code_rule() {
    // clamp(len/(4*T), 32K, 256K), nearest allowed
    assert_eq!(pick_code(0, 1), 0);
    assert_eq!(pick_code(256 << 10, 8), 0);
    assert_eq!(pick_code(1 << 20, 1), 3); // 256K
    assert_eq!(pick_code(1 << 20, 2), 2); // 128K
    assert_eq!(pick_code(1 << 20, 4), 1); // 64K
    assert_eq!(pick_code(1 << 20, 8), 0); // 32K
    assert_eq!(pick_code(4 << 20, 8), 2); // 128K
    assert_eq!(pick_code(16 << 20, 8), 3);
    assert_eq!(pick_code(256 << 20, 1), 3);
    assert_eq!(pick_code(256 << 20, 64), 3);
    assert_eq!(pick_code(1 << 20, 0), 3); // threads 0 == 1
    assert_eq!(pick_code(1 << 20, 1_000_000), 0); // clamped to 64
    // the rule's pick matches the sweep's table for 256 KiB .. 256 MiB at 1/2/4/8
    let want: [(usize, [u8; 4]); 5] = [
        (256 << 10, [1, 0, 0, 0]),
        (1 << 20, [3, 2, 1, 0]),
        (4 << 20, [3, 3, 3, 2]),
        (16 << 20, [3, 3, 3, 3]),
        (256 << 20, [3, 3, 3, 3]),
    ];
    for (len, codes) in want {
        for (k, t) in [1usize, 2, 4, 8].iter().enumerate() {
            assert_eq!(pick_code(len, *t), codes[k], "len={len} t={t}");
        }
    }
}

#[test]
fn roundtrip_all_codes_many_lengths() {
    let a = mk();
    for code in 0u8..4 {
        let seg = SIZE_CODES[code as usize];
        let mut lens = vec![0usize, 1, 2, 15, 16, 17, 127, 128, 129, seg - 1, seg, seg + 1, 2 * seg - 1, 2 * seg, 2 * seg + 1, 3 * seg, 3 * seg + 7];
        // many lengths
        let mut n = 3;
        while n < 3 * seg + 5000 {
            lens.push(n);
            n += 4099 + (n % 7);
        }
        for len in lens {
            let m = msg(len);
            let b = a.seal_with_code(&NONCE, b"ad", &m, code, 1).unwrap();
            assert_eq!(b.len(), len + overhead(len, code).unwrap(), "code={code} len={len}");
            assert_eq!(a.open(b"ad", &b, 1).unwrap(), m, "code={code} len={len}");
        }
    }
}

#[test]
fn seal_threads_and_open_threads_independent() {
    let a = mk();
    for code in 0u8..4 {
        let seg = SIZE_CODES[code as usize];
        let len = 5 * seg + 1234;
        let m = msg(len);
        let base = a.seal_with_code(&NONCE, b"x", &m, code, 1).unwrap();
        for st in [0usize, 1, 2, 4, 8, 64, 1000] {
            let b = a.seal_with_code(&NONCE, b"x", &m, code, st).unwrap();
            assert_eq!(b, base, "seal threads {st} code {code}");
            for ot in [0usize, 1, 2, 4, 8, 64, 1000] {
                assert_eq!(a.open(b"x", &b, ot).unwrap(), m, "code={code} seal_t={st} open_t={ot}");
            }
        }
    }
    // auto-picked size via seal(): header byte equals pick_code and round-trips on every open thread count
    for (len, t) in [(300_000usize, 8usize), (3 << 20, 4), (3 << 20, 1)] {
        let m = msg(len);
        let b = a.seal(&NONCE, b"", &m, t).unwrap();
        assert_eq!(b[6], pick_code(len, t));
        for ot in [1usize, 2, 4, 8] {
            assert_eq!(a.open(b"", &b, ot).unwrap(), m);
        }
    }
}

#[test]
fn tamper_every_header_byte_and_regions() {
    let a = mk();
    let len = 3 * SIZE_CODES[0] + 10;
    let m = msg(len);
    let b = a.seal_with_code(&NONCE, b"", &m, 0, 2).unwrap();
    for pos in 0..HEADER_LEN {
        let mut t = b.clone();
        t[pos] ^= 1;
        assert!(a.open(b"", &t, 2).is_err(), "header byte {pos}");
    }
    let r = |i| seg_range(len, 0, i);
    for pos in [r(0).start, r(0).start + 31, r(0).start + 32, r(0).end - 1, r(1).start + 5, r(2).end - 1, r(3).start, r(3).end - 1, b.len() - 1] {
        let mut t = b.clone();
        t[pos] ^= 0x80;
        assert_eq!(a.open(b"", &t, 4), Err(AeadError::AuthFailed), "pos {pos}");
    }
}

#[test]
fn header_size_code_edits() {
    let a = mk();
    // multi-segment: changing the code to another valid one changes the layout (or fails the tag)
    let b = a.seal_with_code(&NONCE, b"", &msg(300_000), 1, 1).unwrap();
    for newc in [0u8, 2, 3] {
        let mut t = b.clone();
        t[6] = newc;
        assert!(a.open(b"", &t, 1).is_err(), "code {newc}");
    }
    // single-segment blob: layout stays parseable for every valid code, so only the header binding rejects it
    let b = a.seal_with_code(&NONCE, b"", &msg(1000), 0, 1).unwrap();
    for newc in [1u8, 2, 3] {
        let mut t = b.clone();
        t[6] = newc;
        assert_eq!(a.open(b"", &t, 1), Err(AeadError::AuthFailed), "single-seg code {newc}");
    }
    // every code outside the four allowed values is rejected before any work
    for c in 4u16..=255 {
        let mut t = b.clone();
        t[6] = c as u8;
        assert_eq!(a.open(b"", &t, 1), Err(AeadError::BadFormat), "invalid code {c}");
    }
    // seal refuses invalid codes too
    for c in [4u8, 5, 255] {
        assert_eq!(a.seal_with_code(&NONCE, b"", b"x", c, 1), Err(AeadError::BadFormat));
    }
}

#[test]
fn truncation_rejected() {
    let a = mk();
    for code in [0u8, 3] {
        let seg = SIZE_CODES[code as usize];
        for len in [3 * seg + 10, 3 * seg] {
            let b = a.seal_with_code(&NONCE, b"", &msg(len), code, 1).unwrap();
            let nseg = (len + seg - 1) / seg;
            // drop the last segment entirely
            let cut = HEADER_LEN + (nseg - 1) * (seg + TAGL);
            assert!(a.open(b"", &b[..cut], 2).is_err(), "drop last segment code={code} len={len}");
            // drop the last byte, the last tag-length, to header + one segment, to header + tag, to header
            for c in [b.len() - 1, b.len() - TAGL, HEADER_LEN + seg + TAGL, HEADER_LEN + TAGL, HEADER_LEN, 0, 10] {
                assert!(a.open(b"", &b[..c], 1).is_err(), "cut {c} code={code} len={len}");
            }
        }
    }
}

#[test]
fn reorder_swap_duplicate_extend_splice_rejected() {
    let a = mk();
    let code = 0u8;
    let seg = SIZE_CODES[0];
    let len = 5 * seg; // exactly five full segments, equal sizes so swaps keep the layout valid
    let b = a.seal_with_code(&NONCE, b"", &msg(len), code, 1).unwrap();
    let r = |i| seg_range(len, code, i);
    // swap 1 and 2
    let mut s = b.clone();
    let (x, y) = (b[r(1)].to_vec(), b[r(2)].to_vec());
    s[r(1)].copy_from_slice(&y);
    s[r(2)].copy_from_slice(&x);
    assert_eq!(a.open(b"", &s, 4), Err(AeadError::AuthFailed), "swap");
    // swap with the last
    let mut s = b.clone();
    let (x, y) = (b[r(0)].to_vec(), b[r(4)].to_vec());
    s[r(0)].copy_from_slice(&y);
    s[r(4)].copy_from_slice(&x);
    assert_eq!(a.open(b"", &s, 1), Err(AeadError::AuthFailed), "swap with last");
    // rotate
    let mut rot = b[..HEADER_LEN].to_vec();
    for i in [1usize, 2, 3, 4, 0] {
        rot.extend_from_slice(&b[r(i)]);
    }
    assert!(a.open(b"", &rot, 2).is_err(), "rotate");
    // reverse
    let mut rev = b[..HEADER_LEN].to_vec();
    for i in (0..5).rev() {
        rev.extend_from_slice(&b[r(i)]);
    }
    assert!(a.open(b"", &rev, 2).is_err(), "reverse");
    // duplicate segment 0 over segment 1
    let mut d = b.clone();
    let f = b[r(0)].to_vec();
    d[r(1)].copy_from_slice(&f);
    assert!(a.open(b"", &d, 1).is_err(), "dup");
    // extension: copy a segment, a tag-only segment, junk bytes
    for extra in [b[r(4)].to_vec(), b[r(0)].to_vec(), vec![0u8; 32], vec![1u8], vec![0u8; 33]] {
        let mut e = b.clone();
        e.extend_from_slice(&extra);
        assert!(a.open(b"", &e, 1).is_err(), "extend by {} bytes", extra.len());
    }
    // splice a segment from the same message sealed with another nonce / another AD / another key
    let o_nonce = a.seal_with_code(&[8u8; 16], b"", &msg(len), code, 1).unwrap();
    let o_ad = a.seal_with_code(&NONCE, b"other", &msg(len), code, 1).unwrap();
    let mut seed2 = SEED;
    seed2[3] ^= 1;
    let o_key = AeadPvSeg::new(&seed2).seal_with_code(&NONCE, b"", &msg(len), code, 1).unwrap();
    for o in [&o_nonce, &o_ad, &o_key] {
        let mut m = b.clone();
        m[r(2)].copy_from_slice(&o[r(2)]);
        assert!(a.open(b"", &m, 1).is_err(), "splice");
    }
    // same nonce, same AD, different message (nonce reuse): a segment of the other message no longer opens,
    // because the final tag covers the whole tag list (0x21 accepted this slot-wise splice).
    let mut other_msg = msg(len);
    other_msg[2 * seg + 5] ^= 1;
    let o_msg = a.seal_with_code(&NONCE, b"", &other_msg, code, 1).unwrap();
    let mut m = b.clone();
    m[r(1)].copy_from_slice(&o_msg[r(1)]); // identical content segment: byte-identical, still opens
    assert_eq!(a.open(b"", &m, 1).unwrap(), msg(len));
    let mut m = b.clone();
    m[r(2)].copy_from_slice(&o_msg[r(2)]); // differing segment: rejected by the final tag
    assert_eq!(a.open(b"", &m, 1), Err(AeadError::AuthFailed), "reuse splice must fail in 0x32");
}

#[test]
fn wrong_key_ad_and_other_formats() {
    let a = mk();
    let m = msg(200_000);
    let b = a.seal(&NONCE, b"ad", &m, 4).unwrap();
    assert_eq!(a.open(b"AD", &b, 4), Err(AeadError::AuthFailed));
    assert_eq!(a.open(b"", &b, 4), Err(AeadError::AuthFailed));
    let mut seed2 = SEED;
    seed2[0] ^= 1;
    assert_eq!(AeadPvSeg::new(&seed2).open(b"ad", &b, 4), Err(AeadError::AuthFailed));
    for fmt in [0x1Cu8, 0x1D, 0x1E, 0x22, 0x2E, 0x1F, 0x20, 0x21, 0x23, 0x33, 0] {
        let mut t = b.clone();
        t[5] = fmt;
        assert_eq!(a.open(b"ad", &t, 1), Err(AeadError::BadFormat), "format {fmt:#x}");
    }
    let mut t = b.clone();
    t[0] = b'X';
    assert_eq!(a.open(b"ad", &t, 1), Err(AeadError::BadPrefix));
    assert_eq!(a.open(b"ad", &b[..10], 1), Err(AeadError::TooShort));
    assert_eq!(a.open(b"ad", &[], 1), Err(AeadError::TooShort));
}

#[test]
fn stream_open_bounded_batches_and_early_abort() {
    let a = mk();
    let code = 0u8;
    let seg = SIZE_CODES[0];
    let len = 40 * seg + 99;
    let m = msg(len);
    let b = a.seal_with_code(&NONCE, b"", &m, code, 4).unwrap();
    for t in [1usize, 2, 4, 8] {
        let cap = batch_cap_bytes(code, t).unwrap();
        assert_eq!(cap, 2 * t * seg);
        let mut got = Vec::new();
        let mut max_call = 0usize;
        let mut calls = 0usize;
        let c = a
            .open_stream_provisional(b"", &b, t, &mut |p| {
                max_call = max_call.max(p.bytes.len());
                calls += 1;
                got.extend_from_slice(p.bytes);
            })
            .unwrap();
        assert_eq!(c.len(), len);
        assert_eq!(got, m);
        assert!(max_call <= cap, "t={t}: batch {max_call} > cap {cap}");
        assert!(calls >= (len + cap - 1) / cap, "t={t}: not batched");
    }
    // hostile: tampered first-segment ciphertext of a long blob -> nothing delivered, error after the first batch
    let big_len = 64 * seg;
    let mut big = a.seal_with_code(&NONCE, b"", &msg(big_len), code, 4).unwrap();
    big[HEADER_LEN + 40] ^= 1;
    let mut released = 0usize;
    let r = a.open_stream_provisional(b"", &big, 2, &mut |p| released += p.bytes.len());
    assert_eq!(r, Err(AeadError::AuthFailed));
    assert_eq!(released, 0);
    assert!(a.open(b"", &big, 2).is_err(), "buffered open must release nothing");
    // tamper ciphertext in a later batch: earlier chunks delivered only as Provisional, then Err
    let mut big = a.seal_with_code(&NONCE, b"", &msg(big_len), code, 4).unwrap();
    let k = 10 * 2 * 1; // segment index 20 -> batch 10 at t=1 (batch = 2 segs)
    let pos = HEADER_LEN + k * (seg + TAGL) + 100;
    big[pos] ^= 1;
    let mut released = 0usize;
    let r = a.open_stream_provisional(b"", &big, 1, &mut |p| released += p.bytes.len());
    assert_eq!(r, Err(AeadError::AuthFailed), "later-segment tamper must not commit");
    assert_eq!(released, k * seg, "provisional delivery of verified batches before the bad one");
    assert!(a.open(b"", &big, 1).is_err(), "buffered open on same tampered input releases nothing");
    // truncation (drop last segment): final tag / parse fails first, sink is never called
    let good = a.seal_with_code(&NONCE, b"", &msg(big_len), code, 4).unwrap();
    let cut = HEADER_LEN + (64 - 1) * (seg + TAGL);
    let mut released = 0usize;
    let r = a.open_stream_provisional(b"", &good[..cut], 4, &mut |p| released += p.bytes.len());
    assert!(r.is_err());
    assert_eq!(released, 0, "truncation must not deliver provisional chunks");
    assert!(a.open(b"", &good[..cut], 4).is_err());
    // garbage body, many segments: nothing delivered
    let mut junk = good[..HEADER_LEN].to_vec();
    junk.extend((0..(30 * (seg + TAGL))).map(|i| (i * 7) as u8));
    let mut released = 0usize;
    assert!(a.open_stream_provisional(b"", &junk, 8, &mut |p| released += p.bytes.len()).is_err());
    assert_eq!(released, 0);
    assert!(a.open(b"", &junk, 8).is_err());
}

/// Untampered stream commits; a later-segment ciphertext flip delivers earlier bytes only as
/// Provisional and returns Err; buffered `open` on that same blob yields no plaintext.
#[test]
fn open_stream_provisional_commit_and_later_tamper() {
    let a = mk();
    let seg = SIZE_CODES[0];
    let len = 10 * seg;
    let m = msg(len);
    let b = a.seal_with_code(&NONCE, b"", &m, 0, 1).unwrap();
    let mut got = Vec::new();
    let c = a
        .open_stream_provisional(b"", &b, 1, &mut |p| got.extend_from_slice(p.bytes))
        .expect("untampered blob must commit");
    assert_eq!(c.len(), len);
    assert_eq!(got, m);
    assert_eq!(a.open(b"", &b, 1).unwrap(), m);

    // flip ciphertext (not the stored tag) of the last segment
    let mut t = b.clone();
    t[HEADER_LEN + 9 * (seg + TAGL) + TAGL + 50] ^= 1;
    let mut got = Vec::new();
    let r = a.open_stream_provisional(b"", &t, 1, &mut |p| got.extend_from_slice(p.bytes));
    assert_eq!(r, Err(AeadError::AuthFailed));
    assert_eq!(got, m[..8 * seg], "earlier batches only, and only as Provisional");
    // all-or-nothing open must not return any plaintext
    assert_eq!(a.open(b"", &t, 1), Err(AeadError::AuthFailed));
    assert_eq!(a.open(b"", &t, 8), Err(AeadError::AuthFailed));
}

#[test]
fn empty_and_tiny_messages() {
    let a = mk();
    for t in [1usize, 8] {
        let b = a.seal(&NONCE, b"", &[], t).unwrap();
        assert_eq!(b.len(), HEADER_LEN + TAGL + TAGL);
        assert_eq!(a.open(b"", &b, t).unwrap(), Vec::<u8>::new());
        // flipping any byte of the empty message blob fails
        for pos in 0..b.len() {
            let mut x = b.clone();
            x[pos] ^= 1;
            assert!(a.open(b"", &x, 1).is_err(), "empty blob byte {pos}");
        }
        let b1 = a.seal(&NONCE, b"", &[0xAB], t).unwrap();
        assert_eq!(a.open(b"", &b1, t).unwrap(), vec![0xAB]);
    }
    // empty message must differ from "one empty message + trailing tag" (length-extension of empty)
    let b = a.seal(&NONCE, b"", &[], 1).unwrap();
    let mut e = b.clone();
    e.extend_from_slice(&[0u8; 32]);
    assert!(a.open(b"", &e, 1).is_err());
}
