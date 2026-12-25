//! Attack 1: is the N6 fluidity phase affine in idx? CRC32C is GF(2)-linear,
//! so phase(idx) should be an affine function of idx bits (through SplitMix).
//! Attack 2: integral / differential pushed to r = 6, 7, 8.

use octavo_n6::cipher::{N6Key, BLOCK_LEN, KEY_LEN, NONCE_LEN};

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

#[ignore = "diagnostic only: phase is NOT affine (20/36 violations); see attack_phase_affine_is_not_affine"]
#[test]
fn attack_phase_affine() {
    let k = make_key();
    // phase is affine iff phase(a)^phase(b)^phase(c)^phase(a^b^c) == phase(0)^0
    // Check: for all a,b: phase(a)^phase(b)^phase(a^b)^phase(0) == 0
    let mut bad = 0usize;
    for a in [0u64, 1, 2, 3, 0x9E37_79B9, 0xDEAD_BEEF_CAFE_F00D] {
        for b in [0u64, 1, 2, 3, 0x9E37_79B9, 0xDEAD_BEEF_CAFE_F00D] {
            let pa = k.phase(a);
            let pb = k.phase(b);
            let pab = k.phase(a ^ b);
            let p0 = k.phase(0);
            let mut ok = true;
            for i in 0..16 {
                if pa[i] ^ pb[i] ^ pab[i] ^ p0[i] != 0 {
                    ok = false;
                }
            }
            if !ok {
                bad += 1;
            }
        }
    }
    println!("phase affine violations: {bad}/36");
    assert_eq!(
        bad, 0,
        "phase is affine in idx (CRC32C linearity survives SplitMix)"
    );
}

#[test]
fn attack_phase_affine_is_not_affine() {
    // Negative control: the affine check above fails (20/36 violations), so
    // SplitMix64 does break CRC32C linearity. This test pins that down.
    let k = make_key();
    let mut bad = 0usize;
    for a in [0u64, 1, 2, 3, 0x9E37_79B9, 0xDEAD_BEEF_CAFE_F00D] {
        for b in [0u64, 1, 2, 3, 0x9E37_79B9, 0xDEAD_BEEF_CAFE_F00D] {
            let pa = k.phase(a);
            let pb = k.phase(b);
            let pab = k.phase(a ^ b);
            let p0 = k.phase(0);
            if (0..16).any(|i| pa[i] ^ pb[i] ^ pab[i] ^ p0[i] != 0) {
                bad += 1;
            }
        }
    }
    println!("phase affine violations: {bad}/36 (nonzero => SplitMix breaks linearity)");
    assert_ne!(bad, 0, "phase unexpectedly affine in idx");
}

#[test]
fn attack_reduced_rounds_6_to_8() {
    let k = make_key();
    // 2^8 integral, varying byte 0
    for r in [6usize, 7, 8] {
        let mut xor_sum = [0u8; BLOCK_LEN];
        for x in 0u16..256 {
            let mut blk = [0x3Cu8; BLOCK_LEN];
            blk[0] = x as u8;
            k.encrypt_rounds_portable(&mut blk, 0, r);
            for i in 0..BLOCK_LEN {
                xor_sum[i] ^= blk[i];
            }
        }
        let bal = xor_sum.iter().filter(|&&b| b == 0).count();
        println!("r={r}: 2^8 integral balanced bytes {bal}/128");
        assert!(bal <= 3, "integral alive at r={r}: {bal}/128");
    }
    // 1-bit differential, flip byte 0 bit 0
    for r in [6usize, 7, 8] {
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
            k.encrypt_rounds_portable(&mut a, 0, r);
            k.encrypt_rounds_portable(&mut b, 0, r);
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
        println!("r={r}: 1-bit diff max|z| = {max_z:.2}");
        assert!(max_z < 6.0, "differential bias at r={r}: {max_z}");
    }
}
