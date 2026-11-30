//! N4 known-answer tests. N4-mix (octavo_n4_mix1) adds the "tie" layer after S2
//! and moves to prefix SN4C/ + key-schedule byte 0x24, so every output changed on
//! purpose. The digests below were captured from this tree after checking that every
//! backend, the constant-time reference, the table reference and the independent
//! Python reference (python/octavo_n4.py, vectors/n4mix_vectors.json) agree.
//! The old N3 digests are kept as N3_* to prove N4 output really differs.
//! Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.

use crate::aead::Aead;
use crate::aead_pv::AeadPv;
use crate::aead_pvseg::AeadPvSeg;
use crate::{Backend, Cipher, BLOCK_LEN, NONCE_LEN, SEED_LEN};
use sha2::{Digest, Sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn xs(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn fill(state: &mut u64, buf: &mut [u8]) {
    for c in buf.chunks_mut(8) {
        let r = xs(state).to_le_bytes();
        c.copy_from_slice(&r[..c.len()]);
    }
}

/// 24 keys x 6 blocks, encrypt then decrypt, every supported backend.
pub(crate) fn block_digest(backend: Backend) -> String {
    let mut st = 0x0C7A_70A4_5B0C_0001u64;
    let mut h = Sha256::new();
    for _ in 0..24 {
        let mut seed = [0u8; SEED_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        fill(&mut st, &mut seed);
        fill(&mut st, &mut nonce);
        let c = Cipher::with_backend(&seed, &nonce, backend).unwrap();
        let mut blocks = vec![[0u8; BLOCK_LEN]; 6];
        for b in blocks.iter_mut() {
            fill(&mut st, b);
        }
        let orig = blocks.clone();
        c.encrypt_blocks(&mut blocks);
        for b in &blocks {
            h.update(b);
        }
        c.decrypt_blocks(&mut blocks);
        assert_eq!(blocks, orig, "roundtrip {}", backend.name());
    }
    hex(&h.finalize())
}

fn msg(n: usize, tag: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(tag)).collect()
}

pub(crate) fn seg22_digest() -> String {
    let seed: [u8; SEED_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let a = AeadPvSeg::new(&seed);
    let mut h = Sha256::new();
    for (k, &n) in [0usize, 1, 127, 128, 129, 4096, 70_000, 300_001].iter().enumerate() {
        let nonce = [k as u8 ^ 0x5A; 16];
        let blob = a.seal(&nonce, b"n4-kat", &msg(n, k as u8), 3).unwrap();
        h.update(&blob);
        assert_eq!(a.open(b"n4-kat", &blob, 3).unwrap(), msg(n, k as u8));
    }
    hex(&h.finalize())
}

pub(crate) fn aead_backend_digest(backend: Backend) -> String {
    let seed: [u8; SEED_LEN] = core::array::from_fn(|i| (i as u8) ^ 0xC3);
    let a = Aead::with_backend(&seed, backend).unwrap();
    let p = AeadPv::with_backend(&seed, backend).unwrap();
    let mut h = Sha256::new();
    for (k, &n) in [0usize, 5, 128, 1000, 5000].iter().enumerate() {
        let nonce = [k as u8 ^ 0x11; 16];
        h.update(a.seal(&nonce, b"ad", &msg(n, 1)).unwrap());
        h.update(p.seal(&nonce, b"ad", &msg(n, 2)).unwrap());
    }
    hex(&h.finalize())
}

// N4-mix digests (all backends equal).
const BLOCK_KAT: &str = "170cf61e94a4c4d0b0012bcea88f9ad3b7f6c8601204c637ba4298aeec304540";
const SEG22_KAT: &str = "066ecc3542ccbf85f280a0f4f0e52a81228fb11f652a320a8127b4c07aa9ae1a";
const AEAD_KAT: &str = "4dbaa1a398ad312e6a5e6bec269fbd3df914d6ca4bbd059978d65644643fff23";
// N3 / N4-sbox digests (octavo_n3_segfmt3 == octavo_n4_sbox1), must NOT match any more.
const N3_BLOCK_KAT: &str = "2a05ea963de6072dd04da0baddbb44ba502d960f6bddf11d79ce8512308e6ef0";
const N3_SEG22_KAT: &str = "250950e8c4217fa19aedd1949978303cd38ea262c78d55ead0fc1665c5c16dca";
const N3_AEAD_KAT: &str = "8dba02eb39ab1ac45f14d7b02d3cbfbe09ad1abafa6b7ea64e5d226acfd19830";

#[test]
fn n4mix_outputs_differ_from_n3() {
    assert_ne!(BLOCK_KAT, N3_BLOCK_KAT);
    assert_ne!(SEG22_KAT, N3_SEG22_KAT);
    assert_ne!(AEAD_KAT, N3_AEAD_KAT);
    assert_eq!(crate::SPONGE_PREFIX, b"SN4C/");
    assert_eq!(crate::FORMAT_BYTE, 0x24);
}

/// N3 blobs (prefix SN3C/) are rejected cleanly as BadPrefix by every N4 opener:
/// no old-version path, no decryption attempt.
#[test]
fn n3_prefixed_blobs_rejected_cleanly() {
    use crate::aead::AeadError;
    let seed: [u8; SEED_LEN] = core::array::from_fn(|i| i as u8);
    let nonce = [9u8; 16];
    let a = Aead::new(&seed);
    let p = AeadPv::new(&seed);
    let s = AeadPvSeg::new(&seed);
    let m = msg(1000, 4);
    let mut b1 = a.seal(&nonce, b"x", &m).unwrap();
    let mut b2 = p.seal(&nonce, b"x", &m).unwrap();
    let mut b3 = s.seal(&nonce, b"x", &m, 2).unwrap();
    for b in [&b1, &b2, &b3] {
        assert_eq!(&b[..5], b"SN4C/");
    }
    b1[..5].copy_from_slice(b"SN3C/");
    b2[..5].copy_from_slice(b"SN3C/");
    b3[..5].copy_from_slice(b"SN3C/");
    assert_eq!(a.open(b"x", &b1), Err(AeadError::BadPrefix));
    assert_eq!(p.open(b"x", &b2), Err(AeadError::BadPrefix));
    assert!(matches!(s.open(b"x", &b3, 2), Err(AeadError::BadPrefix)));
}

/// The tie is the chord 8x8 MDS on each staff: branch number 9, checked exhaustively
/// for input weight 1 and 2 (weight-1 -> 8 active, weight-2 -> >= 7 active), and the
/// inverse undoes it.
#[test]
fn tie_branch_number_and_inverse() {
    let c = Cipher::with_backend(&[1u8; SEED_LEN], &[2u8; NONCE_LEN], Backend::Reference).unwrap();
    let w = |g: &[u8; BLOCK_LEN]| g[..8].iter().filter(|&&x| x != 0).count();
    for i in 0..8 {
        for a in 1..=255u8 {
            let mut g = [0u8; BLOCK_LEN];
            g[i] = a;
            c.tie_for_test(&mut g, false);
            assert_eq!(w(&g), 8);
            assert!(g[8..].iter().all(|&x| x == 0), "tie stays inside one face");
            c.tie_for_test(&mut g, true);
            let mut e = [0u8; BLOCK_LEN];
            e[i] = a;
            assert_eq!(g, e);
        }
    }
    for i in 0..8 {
        for j in i + 1..8 {
            for a in 1..=255u8 {
                for b in 1..=255u8 {
                    let mut g = [0u8; BLOCK_LEN];
                    g[i] = a;
                    g[j] = b;
                    c.tie_for_test(&mut g, false);
                    assert!(w(&g) >= 7, "branch < 9 at ({i},{j},{a},{b})");
                }
            }
        }
    }
}

#[test]
fn n4_block_kat_every_backend() {
    for b in Backend::ALL {
        if b.supported() {
            assert_eq!(block_digest(b), BLOCK_KAT, "backend {}", b.name());
        }
    }
}

#[test]
fn n4_seg22_kat() {
    assert_eq!(seg22_digest(), SEG22_KAT);
}

#[test]
fn n4_aead_kat_every_backend() {
    for b in Backend::ALL {
        if b.supported() {
            assert_eq!(aead_backend_digest(b), AEAD_KAT, "backend {}", b.name());
        }
    }
}

#[test]
fn n4_block_equivalence_table_vs_ct_every_backend() {
    // 40 keys x 4 blocks: old N3 table path == N4 constant-time reference ==
    // every fast backend, both directions.
    let mut st = 0x7AB1_E000_0000_0001u64;
    for k in 0..40 {
        let mut seed = [0u8; SEED_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        fill(&mut st, &mut seed);
        fill(&mut st, &mut nonce);
        let r = Cipher::with_backend(&seed, &nonce, Backend::Reference).unwrap();
        for _ in 0..4 {
            let mut pt = [0u8; BLOCK_LEN];
            fill(&mut st, &mut pt);
            let ct_tab = r.encrypt_block_table_n3(&pt);
            let ct_ref = r.encrypt_block_portable(&pt);
            assert_eq!(ct_tab, ct_ref, "table vs ct reference k={k}");
            assert_eq!(r.decrypt_block_table_n3(&ct_tab), pt);
            assert_eq!(r.decrypt_block_portable(&ct_ref), pt);
            for b in Backend::ALL {
                if b.supported() {
                    let c = Cipher::with_backend(&seed, &nonce, b).unwrap();
                    assert_eq!(c.encrypt_block(&pt), ct_tab, "backend {} k={k}", b.name());
                    assert_eq!(c.decrypt_block(&ct_tab), pt, "backend {} k={k}", b.name());
                }
            }
        }
    }
}

#[test]
fn n4_table_name_still_parses_to_ct_reference() {
    assert_eq!(Backend::parse("table"), Some(Backend::Reference));
    assert_eq!(Backend::Reference.name(), "reference");
}
