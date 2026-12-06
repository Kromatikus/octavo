//! N5 port of the N4 attacks_n4_mix1 attack-5 witnesses: 0x32 (SN5C/) streaming format regressions.
//! Forgery, truncation, reorder, segment swap, nonce reuse, re-prefix (N3/N4 confusion), cross key.
//! Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
use octavo_n5::aead::AeadError;
use octavo_n5::aead_pvseg::{AeadPvSeg, HEADER_LEN, SIZE_CODES, TRAILER_LEN};

const T: usize = 32;
fn key(s: u8) -> AeadPvSeg { let sd: [u8; 128] = core::array::from_fn(|i| (i as u8).wrapping_mul(7) ^ s); AeadPvSeg::new(&sd) }
fn msg(n: usize, salt: u8) -> Vec<u8> { (0..n).map(|i| (i as u8).wrapping_mul(31) ^ salt ^ (i >> 8) as u8).collect() }
fn seg_range(code: u8, i: usize, nseg: usize, len: usize) -> core::ops::Range<usize> {
    let seg = SIZE_CODES[code as usize];
    let s = HEADER_LEN + i * (seg + T);
    let l = if i + 1 == nseg { len - i * seg } else { seg };
    s..s + T + l
}
fn rejects(k: &AeadPvSeg, ad: &[u8], b: &[u8]) -> bool {
    let mut released = 0usize;
    let s = k.open_stream_provisional(ad, b, 2, &mut |p| released += p.bytes.len());
    k.open(ad, b, 2).is_err() && s.is_err()
}
const N: [u8; 16] = [0x42; 16];
const LEN: usize = 3 * 32768 + 1000; // 4 segments at code 0

#[test]
fn n5_prefix_and_roundtrip() {
    let k = key(1);
    let m = msg(LEN, 0);
    let b = k.seal_with_code(&N, b"ad", &m, 0, 2).unwrap();
    assert_eq!(&b[..5], b"SN5C/");
    assert_eq!(b[5], 0x32);
    assert_eq!(k.open(b"ad", &b, 2).unwrap(), m);
    assert_eq!(b.len(), HEADER_LEN + LEN + 4 * T + TRAILER_LEN);
}

#[test]
fn forgery_bit_flips_every_region_rejected() {
    let k = key(1);
    let m = msg(LEN, 0);
    let b = k.seal_with_code(&N, b"ad", &m, 0, 2).unwrap();
    let mut idx: Vec<usize> = (0..HEADER_LEN).collect();
    for i in 0..4 { let r = seg_range(0, i, 4, LEN); idx.extend([r.start, r.start + 31, r.start + 32, r.end - 1, (r.start + r.end) / 2]); }
    idx.extend(b.len() - TRAILER_LEN..b.len());
    let mut n = 0;
    for &p in &idx { for bit in [0u8, 7] {
        let mut x = b.clone(); x[p] ^= 1 << bit;
        assert!(k.open(b"ad", &x, 2).is_err(), "flip at {p} bit {bit} accepted");
        let r = k.open_stream_provisional(b"ad", &x, 2, &mut |_| {});
        assert!(r.is_err(), "stream committed flip at {p}");
        n += 1;
    } }
    assert!(n > 100);
    // wrong AD
    assert!(rejects(&k, b"ad2", &b));
}

#[test]
fn truncation_and_extension_rejected() {
    let k = key(1);
    let m = msg(LEN, 0);
    let b = k.seal_with_code(&N, b"ad", &m, 0, 2).unwrap();
    let mut cuts: Vec<usize> = vec![0, 1, 5, 6, HEADER_LEN, HEADER_LEN + 1, b.len() - 1, b.len() - TRAILER_LEN];
    for i in 0..4 { let r = seg_range(0, i, 4, LEN); cuts.extend([r.start, r.end, r.end + 32]); }
    for &c in &cuts { if c < b.len() { assert!(rejects(&k, b"ad", &b[..c]), "truncation to {c} accepted"); } }
    // drop whole last segment, keep trailer
    let r3 = seg_range(0, 3, 4, LEN);
    let mut x = b[..r3.start].to_vec(); x.extend_from_slice(&b[b.len() - TRAILER_LEN..]);
    assert!(rejects(&k, b"ad", &x), "dropped last segment accepted");
    // extension: append bytes, append a duplicated segment
    let mut e = b.clone(); e.push(0); assert!(rejects(&k, b"ad", &e));
    let r0 = seg_range(0, 0, 4, LEN);
    let mut d = b[..b.len() - TRAILER_LEN].to_vec(); d.extend_from_slice(&b[r0.clone()]); d.extend_from_slice(&b[b.len() - TRAILER_LEN..]);
    assert!(rejects(&k, b"ad", &d), "extended with duplicate segment accepted");
}

#[test]
fn reorder_and_cross_message_segment_swap_rejected() {
    let k = key(1);
    let m = msg(LEN, 0);
    let b = k.seal_with_code(&N, b"ad", &m, 0, 2).unwrap();
    let (r0, r1) = (seg_range(0, 0, 4, LEN), seg_range(0, 1, 4, LEN));
    let mut x = b.clone(); x[r0.clone()].copy_from_slice(&b[r1.clone()]); x[r1.clone()].copy_from_slice(&b[r0.clone()]);
    assert!(rejects(&k, b"ad", &x), "segment reorder accepted");
    // nonce reuse: second message under the SAME key/nonce/AD, swap segment 1 in
    let m2 = msg(LEN, 0x55);
    let b2 = k.seal_with_code(&N, b"ad", &m2, 0, 2).unwrap();
    let mut y = b.clone(); y[r1.clone()].copy_from_slice(&b2[r1.clone()]);
    assert!(rejects(&k, b"ad", &y), "same-nonce cross-message segment swap accepted");
    // and with the other message's trailer too (tag list mixes)
    let mut z = y.clone(); let t = z.len() - TRAILER_LEN; z[t..].copy_from_slice(&b2[t..]);
    assert!(rejects(&k, b"ad", &z), "segment+trailer splice accepted");
    // different nonce
    let b3 = k.seal_with_code(&[0x43; 16], b"ad", &m2, 0, 2).unwrap();
    let mut w = b.clone(); w[r1.clone()].copy_from_slice(&b3[r1.clone()]);
    assert!(rejects(&k, b"ad", &w));
    // cross key: whole blob, and segment
    let k2 = key(2);
    assert!(rejects(&k2, b"ad", &b), "other key opened the blob");
}

#[test]
fn nonce_reuse_leaks_only_equal_segments_info() {
    // Documented residual (Info): equal (key, nonce, AD, code, position, content, last-flag) -> equal segment.
    let k = key(1);
    let m = msg(LEN, 0);
    let mut m2 = m.clone(); m2[40000] ^= 1; // differs in segment 1 only
    let (b, b2) = (k.seal_with_code(&N, b"ad", &m, 0, 2).unwrap(), k.seal_with_code(&N, b"ad", &m2, 0, 2).unwrap());
    let eq: Vec<bool> = (0..4).map(|i| { let r = seg_range(0, i, 4, LEN); b[r.clone()] == b2[r] }).collect();
    assert_eq!(eq, vec![true, false, true, true], "SIV determinism: equal segments equal under nonce reuse");
    // the differing segment shares no keystream structure: xor of ciphertexts is not the xor of plaintexts
    let r = seg_range(0, 1, 4, LEN);
    let same = b[r.start + T..r.end].iter().zip(&b2[r.start + T..r.end]).filter(|(x, y)| x == y).count();
    assert!(same < 300, "ciphertexts of a 1-bit-different segment are unrelated (equal bytes {same})");
    // with distinct nonces nothing is equal
    let b3 = k.seal_with_code(&[0x99; 16], b"ad", &m, 0, 2).unwrap();
    for i in 0..4 { let r = seg_range(0, i, 4, LEN); assert_ne!(b[r.clone()], b3[r]); }
}

#[test]
fn n3_n4_n5_prefix_confusion_rejected() {
    let k = key(1);
    let m = msg(5000, 0);
    let b = k.seal_with_code(&N, b"ad", &m, 0, 1).unwrap();
    let mut x = b.clone(); x[..5].copy_from_slice(b"SN3C/");
    assert_eq!(k.open(b"ad", &x, 1), Err(AeadError::BadPrefix));
    assert_eq!(k.open_stream_provisional(b"ad", &x, 1, &mut |_| panic!("sink called")), Err(AeadError::BadPrefix));
    for bad in [&b"SN2C/"[..], b"sn5c/", b"SN5C\0", b"SN4C/"] { let mut y = b.clone(); y[..5].copy_from_slice(bad); assert!(k.open(b"ad", &y, 1).is_err()); }
    // other mode bytes under SN5C/ (incl. every N4 mode id and the N5 SIV id)
    for fb in [0x1Cu8, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x2E, 0x00, 0xFF] { let mut y = b.clone(); y[5] = fb; assert!(k.open(b"ad", &y, 1).is_err(), "mode byte {fb:#x} accepted"); }
    for sc in [4u8, 5, 0x80, 0xFF, 1, 2, 3] { let mut y = b.clone(); y[6] = sc; assert!(k.open(b"ad", &y, 1).is_err(), "size code {sc} accepted"); }
}
