//! N4 speed-lab bench. Reports median of several trials.
//! single-block, 64-block, 128-block, and 16 MiB AEAD (1 thread and default threads).
//! Back-to-back friendly: one backend per run. Homemade; not for real secrets.
use octavo_n3_draft3::aead::{default_threads, Aead};
use octavo_n3_draft3::{Backend, Cipher, BLOCK_LEN, NONCE_LEN, SEED_LEN};
use std::hint::black_box;
use std::time::Instant;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        0.5 * (v[n / 2 - 1] + v[n / 2])
    }
}

fn mean_minmax(v: &[f64]) -> (f64, f64, f64) {
    let min = v.iter().copied().fold(f64::INFINITY, f64::min);
    let max = v.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    (median(v.to_vec()), min, max)
}

fn seed_pt() -> ([u8; SEED_LEN], [u8; NONCE_LEN], [u8; BLOCK_LEN]) {
    let seed: [u8; SEED_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0xA5));
    let nonce: [u8; NONCE_LEN] = core::array::from_fn(|i| i as u8 + 1);
    let pt: [u8; BLOCK_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(0x11));
    (seed, nonce, pt)
}

fn bench_us(trials: usize, warmup_s: f64, target_s: f64, mut body: impl FnMut()) -> Vec<f64> {
    let t0 = Instant::now();
    let mut n = 0usize;
    while t0.elapsed().as_secs_f64() < warmup_s {
        body();
        n += 1;
    }
    let _ = n;
    let mut out = Vec::with_capacity(trials);
    for _ in 0..trials {
        let t0 = Instant::now();
        let mut n = 0usize;
        while t0.elapsed().as_secs_f64() < target_s * 0.15 {
            body();
            n += 1;
        }
        let per = t0.elapsed().as_secs_f64() / n.max(1) as f64;
        let reps = ((target_s / per) as usize).max(1);
        let t = Instant::now();
        for _ in 0..reps {
            body();
        }
        let dt = t.elapsed().as_secs_f64();
        out.push(dt / reps as f64);
    }
    out
}

fn mbps_from_us_per_block(us: f64) -> f64 {
    (BLOCK_LEN as f64) / us // bytes / us = MB/s
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let trials: usize = args
        .iter()
        .find_map(|a| a.strip_prefix("--trials=").and_then(|s| s.parse().ok()))
        .unwrap_or(7);
    let only: Vec<Backend> = args.iter().filter_map(|a| Backend::parse(a)).collect();
    let features = {
        let mut s = Vec::new();
        if cfg!(feature = "speed_2block") {
            s.push("speed_2block");
        }
        if cfg!(feature = "speed_bow") {
            s.push("speed_bow");
        }
        if cfg!(feature = "speed_bridges") {
            s.push("speed_bridges");
        }
        if cfg!(feature = "speed_chord") {
            s.push("speed_chord");
        }
        if cfg!(feature = "speed_overlap") {
            s.push("speed_overlap");
        }
        if cfg!(feature = "speed_sbox") {
            s.push("speed_sbox");
        }
        if s.is_empty() {
            "baseline".to_string()
        } else {
            s.join(",")
        }
    };
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    println!(
        "n4speed features={features} trials={trials} loadavg={} default_threads={}",
        load.trim(),
        default_threads()
    );
    let (seed, nonce, pt0) = seed_pt();
    for b in Backend::ALL {
        if !b.supported() || (!only.is_empty() && !only.contains(&b)) {
            continue;
        }
        // Skip AVX2 in the default report unless asked: the brief asks AVX-512 and portable.
        if only.is_empty() && !matches!(b, Backend::Avx512Gfni | Backend::Portable | Backend::Reference)
        {
            continue;
        }
        let c = Cipher::with_backend(&seed, &nonce, b).unwrap();
        // identity vs this backend's own portable-or-ref check is done in n4speedcheck

        // single-block
        let mut x = pt0;
        let samples = bench_us(trials, 0.15, 0.35, || {
            x = black_box(c.encrypt_block(black_box(&x)));
        });
        let us: Vec<f64> = samples.iter().map(|s| *s * 1e6).collect();
        let mb: Vec<f64> = us.iter().map(|u| mbps_from_us_per_block(*u)).collect();
        let (um, umn, umx) = mean_minmax(&us);
        let (mm, mmn, mmx) = mean_minmax(&mb);
        println!(
            "{:<12} single-enc     {um:8.3} us/block  [{umn:.3}..{umx:.3}]  {mm:7.2} MB/s [{mmn:.2}..{mmx:.2}]",
            b.name()
        );

        for width in [64usize, 128] {
            let mut blocks = vec![pt0; width];
            for (i, blk) in blocks.iter_mut().enumerate() {
                blk[0] = i as u8;
            }
            let samples = bench_us(trials, 0.15, 0.35, || {
                c.encrypt_blocks(black_box(&mut blocks));
            });
            let us: Vec<f64> = samples.iter().map(|s| *s * 1e6 / width as f64).collect();
            let mb: Vec<f64> = us.iter().map(|u| mbps_from_us_per_block(*u)).collect();
            let (um, umn, umx) = mean_minmax(&us);
            let (mm, mmn, mmx) = mean_minmax(&mb);
            println!(
                "{:<12} batch-{:<4} enc {um:8.3} us/block  [{umn:.3}..{umx:.3}]  {mm:7.2} MB/s [{mmn:.2}..{mmx:.2}]",
                b.name(),
                width
            );
        }

        if matches!(b, Backend::Avx512Gfni | Backend::Portable) {
            let msg_len = 4usize << 20;
            let msg: Vec<u8> = (0..msg_len)
                .map(|i| (i as u8).wrapping_mul(3).wrapping_add(0x11))
                .collect();
            let nonce16 = [1u8; 16];
            let def = default_threads();
            for th in [1usize, def] {
                let a = Aead::with_backend(&seed, b).unwrap().with_threads(th);
                let samples = bench_us(trials, 0.2, 0.5, || {
                    black_box(a.seal(&nonce16, b"", black_box(&msg)).unwrap());
                });
                let mb: Vec<f64> = samples.iter().map(|s| msg_len as f64 / 1e6 / *s).collect();
                let (mm, mmn, mmx) = mean_minmax(&mb);
                println!(
                    "{:<12} aead-4MiB T{th:<2}                  {mm:7.2} MB/s [{mmn:.2}..{mmx:.2}]",
                    b.name()
                );
            }
        }
    }
}
