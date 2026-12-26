//! Provable reduced-round breaks for Octavo N6 v2.
//!
//! The 1024-bit block is 4 voices of 16 bytes. Each round, `aes_staff` runs
//! AESENC on each voice, `perm64` rotates voices (shift 1 / 3), and
//! `counterpoint_mix` feeds the opposite staff back per voice. So after
//! r rounds an input byte can only reach O(r) voices: integral attacks stay
//! alive through r=2 (and r=3), and bit-dependency is incomplete at r=1.
//! Full 16 rounds is not broken here; the CLI break on Windows is separate.

use octavo_n6::cipher::{bit_dependency_1024, N6Key, BLOCK_LEN, KEY_LEN, NONCE_LEN};

fn make_key() -> N6Key {
    let mut key = [0u8; KEY_LEN];
    for (i, b) in key.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(0x1D).wrapping_add(0x07);
    }
    let mut nonce = [0u8; NONCE_LEN];
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = 0x50u8.wrapping_add(i as u8);
    }
    N6Key::new(&key, &nonce)
}

fn balanced_bytes(k: &N6Key, r: usize, vary_bytes: usize) -> usize {
    // Integral over 2^(8*vary_bytes) plaintexts varying the first bytes.
    let total = 1usize << (8 * vary_bytes);
    let mut xor_sum = [0u8; BLOCK_LEN];
    for x in 0..total {
        let mut blk = [0x3Cu8; BLOCK_LEN];
        for (i, b) in blk.iter_mut().enumerate().take(vary_bytes) {
            *b = ((x >> (8 * i)) & 0xFF) as u8;
        }
        k.encrypt_rounds_portable(&mut blk, 0, r);
        for i in 0..BLOCK_LEN {
            xor_sum[i] ^= blk[i];
        }
    }
    xor_sum.iter().filter(|&&b| b == 0).count()
}

#[test]
fn attack_integral_r1_r2_alive() {
    let k = make_key();
    // 2^8 integral (vary byte 0): alive at r=1 (109/128), weakened at r=2
    // (16/128, two-tap mix), dead at r=3.
    for r in [1usize, 2] {
        let bal = balanced_bytes(&k, r, 1);
        println!("r={r}: 2^8 integral balanced bytes {bal}/128");
        assert!(bal > 3, "expected integral alive at r={r}, got {bal}/128");
    }
    let bal2_8 = balanced_bytes(&k, 2, 1);
    assert!(
        bal2_8 < 32,
        "two-tap mix should weaken r=2 2^8 integral below 32, got {bal2_8}"
    );
    // 2^16 integral (vary bytes 0..1): alive at r=2 (17/128), dead at r=3.
    let bal2 = balanced_bytes(&k, 2, 2);
    println!("r=2: 2^16 integral balanced bytes {bal2}/128");
    assert!(
        bal2 > 3,
        "expected 2^16 integral alive at r=2, got {bal2}/128"
    );
    // r=3: both integrals dead with the two-tap mix.
    let bal3_8 = balanced_bytes(&k, 3, 1);
    println!("r=3: 2^8 integral balanced bytes {bal3_8}/128");
    assert!(bal3_8 <= 2, "r=3 2^8 integral should be dead, got {bal3_8}");
    let bal3_16 = balanced_bytes(&k, 3, 2);
    println!("r=3: 2^16 integral balanced bytes {bal3_16}/128");
    assert!(
        bal3_16 <= 2,
        "r=3 2^16 integral should be dead, got {bal3_16}"
    );
    // Control: r=4 is dead for 2^8 (matches upstream v2_cryptanalysis).
    let bal4 = balanced_bytes(&k, 4, 1);
    println!("r=4: 2^8 integral balanced bytes {bal4}/128 (control)");
    assert!(
        bal4 <= 3,
        "control: r=4 2^8 integral should be dead, got {bal4}"
    );
}

#[test]
fn attack_bit_dependency_incomplete_r1() {
    let k = make_key();
    let (comp, _min_in, _) = bit_dependency_1024(
        &|b, rr| k.encrypt_rounds_portable(b, 0, rr),
        1,
        24,
        0xCAFE_BABE,
    );
    println!("r=1: {comp}/1024 complete bit-dependency");
    assert!(comp < 1024, "r=1 should be incomplete, got {comp}/1024");
}

#[test]
fn attack_bit_dependency_completes_at_r3() {
    let k = make_key();
    let (comp, _min_in, _) = bit_dependency_1024(
        &|b, rr| k.encrypt_rounds_portable(b, 0, rr),
        3,
        24,
        0xCAFE_BABE,
    );
    println!("r=3: {comp}/1024 complete bit-dependency");
    assert_eq!(
        comp, 1024,
        "r=3 should have full bit-dependency, got {comp}"
    );
}

#[test]
fn attack_differential_r1_huge() {
    let k = make_key();
    let pairs = 4096usize;
    let mut st = 0x1234_5678_9ABC_DEF1u64;
    let mut next = || {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        st
    };
    let mut counts = [0u32; 1024];
    for _ in 0..pairs {
        let mut a = [0u8; BLOCK_LEN];
        for c in a.chunks_mut(8) {
            c.copy_from_slice(&next().to_le_bytes());
        }
        let mut b = a;
        b[0] ^= 0x01;
        k.encrypt_rounds_portable(&mut a, 0, 1);
        k.encrypt_rounds_portable(&mut b, 0, 1);
        for byte in 0..BLOCK_LEN {
            let d = a[byte] ^ b[byte];
            for bit in 0..8 {
                counts[byte * 8 + bit] += ((d >> bit) & 1) as u32;
            }
        }
    }
    let mean = pairs as f64 * 0.5;
    let sd = (pairs as f64 * 0.25).sqrt();
    let max_z = counts
        .iter()
        .map(|&c| ((c as f64) - mean).abs() / sd)
        .fold(0.0f64, f64::max);
    println!("r=1: 1-bit diff max|z| = {max_z:.2}");
    assert!(
        max_z > 20.0,
        "expected huge r=1 differential bias, got {max_z}"
    );
}
