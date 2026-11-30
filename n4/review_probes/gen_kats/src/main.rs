//! Emit explicit 0x22 KATs plus the official n4_seg22_kat digest.
//! Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
use octavo_n3_draft3::aead_pvseg::AeadPvSeg;
use octavo_n3_draft3::SEED_LEN;
use sha2::{Digest, Sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn msg(n: usize, tag: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(tag)).collect()
}

fn main() {
    println!("# N4 0x22 POLYVAL-SIV-SEG2 known-answer tests");
    println!("# Columns: seed nonce ad msg code blob");
    println!("# Empty AD or msg is written as '-'.");
    println!("# Official crate digest n4_seg22_kat (SHA-256 of 8 sealed blobs, see rust/src/n4_kat_tests.rs):");
    println!("#   066ecc3542ccbf85f280a0f4f0e52a81228fb11f652a320a8127b4c07aa9ae1a");
    println!("# Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.");
    println!();

    // Explicit small vectors (fixed size code 0 = 32 KiB).
    let seed: [u8; SEED_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let a = AeadPvSeg::new(&seed);
    let seed_h = hex(&seed);
    let cases: &[(&[u8], &[u8], &[u8])] = &[
        (b"\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a", b"", b""),
        (b"\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a", b"n4-kat", b""),
        (b"\x5b\x5b\x5b\x5b\x5b\x5b\x5b\x5b\x5b\x5b\x5b\x5b\x5b\x5b\x5b\x5b", b"n4-kat", b"A"),
        (b"\x5c\x5c\x5c\x5c\x5c\x5c\x5c\x5c\x5c\x5c\x5c\x5c\x5c\x5c\x5c\x5c", b"ad-x", &msg(127, 2)),
        (b"\x5d\x5d\x5d\x5d\x5d\x5d\x5d\x5d\x5d\x5d\x5d\x5d\x5d\x5d\x5d\x5d", b"n4-kat", &msg(128, 3)),
        (b"\x5e\x5e\x5e\x5e\x5e\x5e\x5e\x5e\x5e\x5e\x5e\x5e\x5e\x5e\x5e\x5e", b"", &msg(129, 4)),
    ];
    for (nonce, ad, m) in cases {
        let mut n = [0u8; 16];
        n.copy_from_slice(nonce);
        let blob = a.seal_with_code(&n, ad, m, 0, 1).unwrap();
        assert_eq!(a.open(ad, &blob, 1).unwrap(), *m);
        let ad_h = if ad.is_empty() { "-".to_string() } else { hex(ad) };
        let m_h = if m.is_empty() { "-".to_string() } else { hex(m) };
        println!("{seed_h} {} {ad_h} {m_h} 0 {}", hex(&n), hex(&blob));
    }

    // Recompute the official digest so the file can be checked against the crate test.
    let mut h = Sha256::new();
    for (k, &n) in [0usize, 1, 127, 128, 129, 4096, 70_000, 300_001].iter().enumerate() {
        let nonce = [k as u8 ^ 0x5A; 16];
        let blob = a.seal(&nonce, b"n4-kat", &msg(n, k as u8), 3).unwrap();
        h.update(&blob);
        assert_eq!(a.open(b"n4-kat", &blob, 3).unwrap(), msg(n, k as u8));
    }
    let d = hex(&h.finalize());
    eprintln!("n4_seg22_kat digest {d}");
    assert_eq!(d, "066ecc3542ccbf85f280a0f4f0e52a81228fb11f652a320a8127b4c07aa9ae1a");
}
