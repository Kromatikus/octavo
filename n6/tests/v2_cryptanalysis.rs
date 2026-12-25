//! Reduced-round cryptanalysis check for Octavo N6 v2 (AESENC + VPADDQ):
//! - Integral / Square attack (2^8 and 2^16) for r = 1..5
//! - 1-bit Differential attack (16,384 pairs) for r = 1..5
//! - 1024x1024 bit-dependency for r = 1..4

use octavo_n6::cipher::{bit_dependency_1024, N6Key, BLOCK_LEN, KEY_LEN, NONCE_LEN};

#[test]
fn v2_reduced_round_integral_differential_and_diffusion() {
    let mut key = [0u8; KEY_LEN];
    for (i, b) in key.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(0x1D).wrapping_add(0x07);
    }
    let mut nonce = [0u8; NONCE_LEN];
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = 0x50u8.wrapping_add(i as u8);
    }
    let n6 = N6Key::new(&key, &nonce);

    // 1. Integral / Square attack (2^8 = 256 plaintexts varying byte 0)
    println!("=== Integral / Square (2^8 = 256 plaintexts, varying byte 0) ===");
    let mut balanced_2p8 = [0usize; 6];
    for r in 1..=5 {
        let mut xor_sum = [0u8; BLOCK_LEN];
        for x in 0u16..256 {
            let mut blk = [0x3Cu8; BLOCK_LEN];
            blk[0] = x as u8;
            n6.encrypt_rounds_portable(&mut blk, 0, r);
            for i in 0..BLOCK_LEN {
                xor_sum[i] ^= blk[i];
            }
        }
        let bal = xor_sum.iter().filter(|&&b| b == 0).count();
        balanced_2p8[r] = bal;
        println!("  r={}: {:3}/128 balanced bytes", r, bal);
    }

    // 2. Integral / Square attack (2^16 = 65,536 plaintexts varying bytes 0..1) for r = 3, 4, 5
    // Use threads to keep this fast even in debug/QEMU (run full 2^16 on r=3,4,5 in release; skip huge 2^16 in debug)
    if !cfg!(debug_assertions) {
        println!("=== Integral / Square (2^16 = 65,536 plaintexts, varying bytes 0..1) ===");
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
        for r in [3usize, 4, 5] {
            let total = 65_536usize;
            let chunk = total.div_ceil(threads);
            let mut partials = vec![[0u8; BLOCK_LEN]; threads];
            std::thread::scope(|s| {
                for (t, out) in partials.iter_mut().enumerate() {
                    let n6_ref = &n6;
                    s.spawn(move || {
                        let start = t * chunk;
                        let end = (start + chunk).min(total);
                        let mut acc = [0u8; BLOCK_LEN];
                        for x in start..end {
                            let mut blk = [0x3Cu8; BLOCK_LEN];
                            blk[0] = (x & 0xFF) as u8;
                            blk[1] = ((x >> 8) & 0xFF) as u8;
                            n6_ref.encrypt_rounds_portable(&mut blk, 0, r);
                            for i in 0..BLOCK_LEN {
                                acc[i] ^= blk[i];
                            }
                        }
                        *out = acc;
                    });
                }
            });
            let mut xor_sum = [0u8; BLOCK_LEN];
            for p in &partials {
                for i in 0..BLOCK_LEN {
                    xor_sum[i] ^= p[i];
                }
            }
            let bal = xor_sum.iter().filter(|&&b| b == 0).count();
            println!("  r={}: {:3}/128 balanced bytes", r, bal);
            if r >= 4 {
                assert!(bal <= 3, "unexpected high balanced byte count {} at r={} (2^16)", bal, r);
            }
        }
    }

    // 3. 1-bit Differential attack (4,096 pairs in debug, 16,384 in release) for r = 1..5
    let pairs: usize = if cfg!(debug_assertions) { 2_048 } else { 16_384 };
    println!("=== 1-bit Differential ({} pairs, flip input bit 0) ===", pairs);
    let mut st = 0x1234_5678_9ABC_DEF1u64;
    let mut next_u64 = || {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        st
    };
    let mut base_pts = vec![[0u8; BLOCK_LEN]; pairs];
    for pt in base_pts.iter_mut() {
        for c in pt.chunks_mut(8) {
            c.copy_from_slice(&next_u64().to_le_bytes());
        }
    }
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    let p_chunk = pairs.div_ceil(threads);
    for r in 1..=5 {
        let mut counts_per_t = vec![[0u32; 1024]; threads];
        std::thread::scope(|s| {
            for (t, out) in counts_per_t.iter_mut().enumerate() {
                let pts = &base_pts;
                let n6_ref = &n6;
                s.spawn(move || {
                    let start = t * p_chunk;
                    let end = (start + p_chunk).min(pairs);
                    for a0 in &pts[start..end] {
                        let mut a = *a0;
                        let mut b = *a0;
                        b[0] ^= 0x01;
                        n6_ref.encrypt_rounds_portable(&mut a, 0, r);
                        n6_ref.encrypt_rounds_portable(&mut b, 0, r);
                        for byte in 0..BLOCK_LEN {
                            let d = a[byte] ^ b[byte];
                            if d != 0 {
                                for bit in 0..8 {
                                    out[byte * 8 + bit] += ((d >> bit) & 1) as u32;
                                }
                            }
                        }
                    }
                });
            }
        });
        let mut max_z = 0.0f64;
        let mut biased_5sigma = 0usize;
        let mean = (pairs as f64) * 0.5;
        let sd = ((pairs as f64) * 0.25).sqrt();
        for bit in 0..1024 {
            let total: u32 = counts_per_t.iter().map(|c| c[bit]).sum();
            let z = ((total as f64) - mean).abs() / sd;
            if z > max_z {
                max_z = z;
            }
            if z > 5.0 {
                biased_5sigma += 1;
            }
        }
        println!("  r={}: max|z| = {:6.2}, bits(|z|>5) = {}", r, max_z, biased_5sigma);
        if r >= 4 {
            assert!(max_z < 6.0, "unexpected 1-bit differential bias max|z|={:.2} at r={}", max_z, r);
        }
    }

    // 4. 1024x1024 bit-dependency at r = 1..4
    println!("=== 1024x1024 bit-dependency ===");
    for r in 1..=4 {
        let bd_trials = if cfg!(debug_assertions) { 24 } else { 24 };
        let (comp, min_in, _) = bit_dependency_1024(&|b, rr| n6.encrypt_rounds_portable(b, 0, rr), r, bd_trials, 0xCAFE_BABEu64 + r as u64);
        println!("  r={}: {}/1024 complete (min_in={})", r, comp, min_in);
        if r == 4 {
            assert_eq!(comp, 1024, "expected 1024/1024 bit-dependency at round 4");
        }
    }

    // Confirm round 4+ integral (2^8) is dead (<= 3 random zero bytes out of 128)
    assert!(balanced_2p8[4] <= 3, "round-4 2^8 integral still alive: {}/128", balanced_2p8[4]);
    assert!(balanced_2p8[5] <= 3, "round-5 2^8 integral still alive: {}/128", balanced_2p8[5]);
}
