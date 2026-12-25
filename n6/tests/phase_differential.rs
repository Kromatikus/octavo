//! Standalone fluidity-phase differential regression test for Octavo N6.
//!
//! Checks that phase(idx) ^ phase(idx ^ (1 << b)) has no biased or deterministic
//! output bits (the old phase had a deterministic flip at phase bit 27 for b = 0),
//! and that 1,000,000 consecutive indices produce no phase collisions.

use octavo_n6::cipher::N6Key;
use std::collections::HashSet;

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn bit(p: &[u8; 16], i: usize) -> u32 {
    ((p[i / 8] >> (i % 8)) & 1) as u32
}

#[test]
fn standalone_phase_differential_unbiased() {
    const TRIALS: usize = 16_384;
    let bits = [0u32, 1, 7, 15, 31, 32, 63];
    let keys: [([u8; 32], [u8; 16]); 4] = [
        ([0u8; 32], [0u8; 16]),
        ([0xFFu8; 32], [0xFFu8; 16]),
        (core::array::from_fn(|i| i as u8), core::array::from_fn(|i| 0xA0 + i as u8)),
        ([0x5Au8; 32], [0xC3u8; 16]),
    ];
    let n = TRIALS as f64;
    let mut overall_max = 0.0f64;
    let mut biased = 0usize;
    for (ki, (key, nonce)) in keys.iter().enumerate() {
        let k = N6Key::new(key, nonce);
        let mut rng = 0x0C7A_70D6_2026_1224u64 ^ (ki as u64);
        let idx: Vec<u64> = (0..TRIALS).map(|_| splitmix64(&mut rng)).collect();
        for &b in &bits {
            let mut flips = [0u32; 128];
            for &i in &idx {
                let p0 = k.phase(i);
                let p1 = k.phase(i ^ (1u64 << b));
                for j in 0..128 {
                    flips[j] += bit(&p0, j) ^ bit(&p1, j);
                }
            }
            let mut max_z = 0.0f64;
            let mut max_bit = 0usize;
            for j in 0..128 {
                let z = (flips[j] as f64 - n / 2.0) / (n / 4.0).sqrt();
                if z.abs() > 5.0 {
                    biased += 1;
                }
                if z.abs() > max_z {
                    max_z = z.abs();
                    max_bit = j;
                }
            }
            let z27 = (flips[27] as f64 - n / 2.0) / (n / 4.0).sqrt();
            println!(
                "key {ki} b={b:2}: max|z|={max_z:.2} (bit {max_bit}), bit27 flips={}/{TRIALS} z={z27:.2}",
                flips[27]
            );
            overall_max = overall_max.max(max_z);
        }
    }
    println!("overall max|z| = {overall_max:.2}; biased bits (|z|>5) = {biased}");
    assert_eq!(biased, 0, "standalone phase has biased differential bits");
}

#[test]
fn standalone_phase_no_collisions_1m() {
    for (key, nonce) in [([3u8; 32], [4u8; 16]), ([0u8; 32], [0u8; 16])] {
        let k = N6Key::new(&key, &nonce);
        let mut set = HashSet::with_capacity(1_000_000);
        for i in 0..1_000_000u64 {
            set.insert(k.phase(i));
        }
        println!("phase collisions over 1,000,000 consecutive indices: {}", 1_000_000 - set.len());
        assert_eq!(set.len(), 1_000_000);
    }
    // Also around the u64 wrap boundary.
    let k = N6Key::new(&[7u8; 32], &[8u8; 16]);
    let mut set = HashSet::new();
    for d in 0..200_000u64 {
        set.insert(k.phase(u64::MAX.wrapping_sub(100_000).wrapping_add(d)));
    }
    assert_eq!(set.len(), 200_000);
}
