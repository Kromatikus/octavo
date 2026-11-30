//! Lab bench: whole-message 0x1E seal vs segmented 0x1F seal (segment size, threads, interleave).
//! usage: n3segbench <size_kib,...> [samples_small] [verify:1]   prints CSV lines.
use octavo_n4::aead_pv::AeadPv;
use octavo_n4::aead_seg::{overhead, overhead_grow, AeadSeg};
use std::hint::black_box;
use std::time::Instant;

fn median(v: &mut Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

/// median seconds per call over `samples` samples; each sample runs enough reps to last >= 40 ms.
fn bench<F: FnMut()>(samples: usize, mut f: F) -> f64 {
    let t0 = Instant::now();
    f();
    let one = t0.elapsed().as_secs_f64();
    let reps = ((0.04 / one).ceil() as usize).clamp(1, 20000);
    let mut v = Vec::new();
    for _ in 0..samples {
        let t = Instant::now();
        for _ in 0..reps {
            f();
        }
        v.push(t.elapsed().as_secs_f64() / reps as f64);
    }
    median(&mut v)
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let sizes: Vec<usize> = a.get(0).map(|s| s.split(',').map(|x| x.parse::<usize>().unwrap() * 1024).collect()).unwrap_or(vec![4096]);
    let samples_small: usize = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(7);
    let seed: [u8; 128] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0xA5));
    let nonce = [1u8; 16];
    println!("size_bytes,scheme,seg_kib,threads,interleave,MBps_median,samples,overhead_bytes");
    for &n in &sizes {
        let msg: Vec<u8> = (0..n).map(|i| (i as u8).wrapping_mul(3).wrapping_add(0x11)).collect();
        let samples = if n >= 128 << 20 { 3 } else if n >= 8 << 20 { 5 } else { samples_small };
        let mbps = |t: f64| n as f64 / 1e6 / t;
        // baseline 0x1E
        for th in [1usize, 8] {
            let pv = AeadPv::new(&seed).with_threads(th);
            let blob = pv.seal(&nonce, b"", &msg).unwrap();
            assert_eq!(pv.open(b"", &blob).unwrap(), msg);
            let t = bench(samples, || {
                black_box(pv.seal(&nonce, b"", black_box(&msg)).unwrap());
            });
            println!("{n},whole-0x1E,0,{th},1,{:.1},{samples},{}", mbps(t), blob.len() - n);
        }
        // segmented
        let mut configs: Vec<(usize, usize, usize)> = Vec::new(); // (seg_kib, threads, interleave)
        for s in [16usize, 64, 256, 1024] {
            configs.push((s, 1, 1));
        }
        for s in [16usize, 64, 256, 1024] {
            for th in [2usize, 4, 8] {
                configs.push((s, th, 1));
            }
        }
        for s in [16usize, 64, 256, 1024] {
            for k in [2usize, 4] {
                configs.push((s, 1, k));
            }
        }
        for (s, th, k) in configs {
            let seg = s * 1024;
            let e = AeadSeg::new(&seed).with_seg(seg).with_threads(th).with_interleave(k);
            let blob = e.seal(&nonce, b"", &msg).unwrap();
            assert_eq!(blob.len() - n, overhead(n, seg));
            // verify round trip every config below 64 MiB, else just the 64 KiB ones
            if n < (64 << 20) || s == 64 {
                assert!(e.open(b"", &blob).unwrap() == msg, "roundtrip failed");
            }
            drop(blob);
            let t = bench(samples, || {
                black_box(e.seal(&nonce, b"", black_box(&msg)).unwrap());
            });
            println!("{n},seg-0x1F,{s},{th},{k},{:.1},{samples},{}", mbps(t), overhead(n, seg));
        }
        // growing layout: 4 KiB doubling to cap; tail=1 plain, tail=8 equal-piece tail split
        for cap_kib in [256usize, 1024] {
            for (th, tail) in [(1usize, 1usize), (8, 1), (1, 8), (8, 8)] {
                let cap = cap_kib * 1024;
                let e = AeadSeg::new(&seed).with_grow(cap, tail).with_threads(th);
                let blob = e.seal(&nonce, b"", &msg).unwrap();
                assert_eq!(blob.len() - n, overhead_grow(n, cap, tail));
                if n < (64 << 20) || cap_kib == 1024 {
                    assert!(e.open(b"", &blob).unwrap() == msg, "grow roundtrip failed");
                }
                drop(blob);
                let t = bench(samples, || {
                    black_box(e.seal(&nonce, b"", black_box(&msg)).unwrap());
                });
                println!("{n},grow-0x20-tail{tail},{cap_kib},{th},1,{:.1},{samples},{}", mbps(t), overhead_grow(n, cap, tail));
            }
        }
    }
}
