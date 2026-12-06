//! bench-n4-vs-n5: same harness, same machine, N4 vs N5.
//! Usage: bench-n4-vs-n5 [seconds-per-case]   (default 1.0)
//! Prints MiB/s (best of 5 runs) for: raw block encrypt (64-block batches, 1 thread),
//! key setup, SIV seal of 1 MiB (1 thread), and streaming seal of 64 MiB (all threads).
//! Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
use std::time::{Duration, Instant};

fn best_rate(bytes: usize, secs: f64, mut f: impl FnMut()) -> f64 {
    let mut best = 0f64;
    for _ in 0..5 {
        let t = Instant::now();
        let mut n = 0usize;
        while t.elapsed() < Duration::from_secs_f64(secs / 5.0) || n == 0 {
            f();
            n += 1;
        }
        let r = (bytes * n) as f64 / t.elapsed().as_secs_f64() / (1024.0 * 1024.0);
        if r > best {
            best = r;
        }
    }
    best
}

fn best_time_us(mut f: impl FnMut()) -> f64 {
    let mut best = f64::MAX;
    for _ in 0..30 {
        let t = Instant::now();
        f();
        best = best.min(t.elapsed().as_secs_f64() * 1e6);
    }
    best
}

fn main() {
    let secs: f64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(1.0);
    let seed: [u8; 128] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0xA5));
    let nonce: [u8; 16] = core::array::from_fn(|i| i as u8 + 1);
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    println!("bench-n4-vs-n5  seconds/case={secs}  threads(stream)={threads}");
    println!("backend: n4={} n5={}", octavo_n4::Backend::detect().name(), octavo_n5::Backend::detect().name());

    // raw blocks
    let c4 = octavo_n4::Cipher::new(&seed, &nonce);
    let c5 = octavo_n5::Cipher::new(&seed, &nonce);
    let mut b4 = vec![[0x5Au8; 128]; 64];
    let mut b5 = vec![[0x5Au8; 128]; 64];
    let r4 = best_rate(64 * 128, secs, || c4.encrypt_blocks(&mut b4));
    let r5 = best_rate(64 * 128, secs, || c5.encrypt_blocks(&mut b5));
    println!("block encrypt (64-block batches, 1 thread): N4 {r4:8.1} MiB/s   N5 {r5:8.1} MiB/s   ratio {:.2}x", r5 / r4);
    let r4d = best_rate(64 * 128, secs, || c4.decrypt_blocks(&mut b4));
    let r5d = best_rate(64 * 128, secs, || c5.decrypt_blocks(&mut b5));
    println!("block decrypt (64-block batches, 1 thread): N4 {r4d:8.1} MiB/s   N5 {r5d:8.1} MiB/s   ratio {:.2}x", r5d / r4d);
    let mut one4 = [[0x11u8; 128]; 1];
    let mut one5 = [[0x11u8; 128]; 1];
    let s4 = best_rate(128, secs, || c4.encrypt_blocks(&mut one4));
    let s5 = best_rate(128, secs, || c5.encrypt_blocks(&mut one5));
    println!("block encrypt (single block, 1 thread):     N4 {s4:8.1} MiB/s   N5 {s5:8.1} MiB/s   ratio {:.2}x", s5 / s4);

    // key setup
    let k4 = best_time_us(|| {
        std::hint::black_box(octavo_n4::Cipher::new(&seed, &nonce));
    });
    let k5 = best_time_us(|| {
        std::hint::black_box(octavo_n5::Cipher::new(&seed, &nonce));
    });
    println!("key setup (one Cipher::new):                N4 {k4:8.1} us      N5 {k5:8.1} us      ratio {:.2}x faster", k4 / k5);

    // SIV seal 1 MiB, one thread
    let m = vec![0x33u8; 1 << 20];
    let n16 = [7u8; 16];
    let pmac4 = octavo_n4::aead::Aead::new(&seed).with_threads(1);
    let pv4 = octavo_n4::aead_pv::AeadPv::new(&seed).with_threads(1);
    let pv5 = octavo_n5::aead_pv::AeadPv::new(&seed).with_threads(1);
    let a1c = best_rate(m.len(), secs, || {
        std::hint::black_box(pmac4.seal(&n16, b"ad", &m).unwrap());
    });
    let a1e = best_rate(m.len(), secs, || {
        std::hint::black_box(pv4.seal(&n16, b"ad", &m).unwrap());
    });
    let a2e = best_rate(m.len(), secs, || {
        std::hint::black_box(pv5.seal(&n16, b"ad", &m).unwrap());
    });
    println!("SIV seal 1 MiB, 1 thread:  N4 0x1C PMAC-SIV {a1c:7.1} | N4 0x1E POLYVAL-SIV {a1e:7.1} | N5 0x2E POLYVAL-SIV {a2e:7.1} MiB/s");

    // streaming seal 64 MiB, all threads
    let big = vec![0x44u8; 64 << 20];
    let s4 = octavo_n4::aead_pvseg::AeadPvSeg::new(&seed);
    let s5 = octavo_n5::aead_pvseg::AeadPvSeg::new(&seed);
    let st4 = best_rate(big.len(), secs * 2.0, || {
        std::hint::black_box(s4.seal(&n16, b"ad", &big, threads).unwrap());
    });
    let st5 = best_rate(big.len(), secs * 2.0, || {
        std::hint::black_box(s5.seal(&n16, b"ad", &big, threads).unwrap());
    });
    println!("stream seal 64 MiB, {threads} threads: N4 0x22 {st4:8.1} MiB/s   N5 0x32 {st5:8.1} MiB/s   ratio {:.2}x", st5 / st4);
    println!("Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.");
}
