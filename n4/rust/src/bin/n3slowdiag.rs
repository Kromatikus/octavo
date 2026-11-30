//! Phase timings for 0x22 vs 0x21 open. Lab only. usage: n3slowdiag
//! Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
use octavo_n4::aead_pvseg::{AeadPvSeg, OpenPhases};
use octavo_n4::aead_pvseg21::AeadPvSeg as AeadPvSeg21;
use std::hint::black_box;
use std::time::Instant;
use zeroize::Zeroize;

fn mbps(n: usize, ns: u64) -> f64 {
    if ns == 0 {
        0.0
    } else {
        (n as f64) / 1e6 / (ns as f64 / 1e9)
    }
}

fn us(ns: u64) -> f64 {
    ns as f64 / 1e3
}

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() { 0.0 } else { v.iter().sum::<f64>() / v.len() as f64 }
}

fn main() {
    let seed: [u8; 128] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0xA5));
    let nonce = [1u8; 16];
    let k22 = AeadPvSeg::new(&seed);
    let k21 = AeadPvSeg21::new(&seed);
    let sizes = [1usize << 20, 16 << 20, 256 << 20];
    let ths = [1usize, 8];
    let runs = 4usize;

    println!("# n3slowdiag  date-local  runs={runs} (plus 1 warmup)");
    println!("# size th path  total_MBps  parse_us  fin_us  alloc_us  decrypt_us  copy_us  wipe_us  total_us");

    for &n in &sizes {
        let msg: Vec<u8> = (0..n).map(|i| (i as u8).wrapping_mul(3).wrapping_add(0x11)).collect();
        for &th in &ths {
            let b22 = k22.seal(&nonce, b"", &msg, th).unwrap();
            let b21 = k21.seal(&nonce, b"", &msg, th).unwrap();
            // warmup + correctness
            assert_eq!(k22.open(b"", &b22, th).unwrap(), msg);
            assert_eq!(k21.open(b"", &b21, th).unwrap(), msg);

            // --- 0x21 open (external timer only) ---
            let mut t21 = Vec::new();
            for _ in 0..runs {
                let t0 = Instant::now();
                let out = k21.open(b"", black_box(&b21), th).unwrap();
                let ns = t0.elapsed().as_nanos() as u64;
                assert_eq!(out.len(), n);
                drop(out);
                t21.push(ns);
                println!(
                    "{n} {th} open-0x21  {:.1}  -  -  -  -  -  -  {:.0}",
                    mbps(n, ns),
                    us(ns)
                );
            }

            // --- 0x22 open timed ---
            let mut t22 = Vec::new();
            let mut acc = OpenPhases::default();
            for _ in 0..runs {
                let (out, ph) = k22.open_timed(b"", black_box(&b22), th).unwrap();
                assert_eq!(out.len(), n);
                drop(out);
                t22.push(ph.total_ns);
                acc.parse_ns += ph.parse_ns;
                acc.final_tag_ns += ph.final_tag_ns;
                acc.alloc_ns += ph.alloc_ns;
                acc.decrypt_ns += ph.decrypt_ns;
                acc.copy_ns += ph.copy_ns;
                acc.wipe_ns += ph.wipe_ns;
                acc.total_ns += ph.total_ns;
                println!(
                    "{n} {th} open-0x22  {:.1}  {:.0}  {:.0}  {:.0}  {:.0}  {:.0}  {:.0}  {:.0}",
                    mbps(n, ph.total_ns),
                    us(ph.parse_ns),
                    us(ph.final_tag_ns),
                    us(ph.alloc_ns),
                    us(ph.decrypt_ns),
                    us(ph.copy_ns),
                    us(ph.wipe_ns),
                    us(ph.total_ns)
                );
            }

            // --- 0x22 stream, discard sink (no output Vec; still scratch wipe) ---
            for _ in 0..runs {
                let (c, ph) = k22
                    .open_stream_timed(b"", black_box(&b22), th, &mut |_| {})
                    .unwrap();
                assert_eq!(c.len(), n);
                println!(
                    "{n} {th} stream-discard-0x22  {:.1}  {:.0}  {:.0}  {:.0}  {:.0}  {:.0}  {:.0}  {:.0}",
                    mbps(n, ph.total_ns),
                    us(ph.parse_ns),
                    us(ph.final_tag_ns),
                    us(ph.alloc_ns),
                    us(ph.decrypt_ns),
                    us(ph.copy_ns),
                    us(ph.wipe_ns),
                    us(ph.total_ns)
                );
            }

            // --- 0x22 stream, copy into Vec (same traffic as current open) ---
            for _ in 0..runs {
                let mut got = Vec::with_capacity(n);
                let (c, ph) = k22
                    .open_stream_timed(b"", black_box(&b22), th, &mut |p| got.extend_from_slice(p.bytes))
                    .unwrap();
                assert_eq!(c.len(), n);
                drop(got);
                println!(
                    "{n} {th} stream-copy-0x22  {:.1}  {:.0}  {:.0}  {:.0}  {:.0}  {:.0}  {:.0}  {:.0}",
                    mbps(n, ph.total_ns),
                    us(ph.parse_ns),
                    us(ph.final_tag_ns),
                    us(ph.alloc_ns),
                    us(ph.decrypt_ns),
                    us(ph.copy_ns),
                    us(ph.wipe_ns),
                    us(ph.total_ns)
                );
            }

            // --- 0x21 stream discard ---
            for _ in 0..runs {
                let t0 = Instant::now();
                let mut rel = 0usize;
                k21.open_stream(b"", black_box(&b21), th, &mut |c| rel += c.len()).unwrap();
                let ns = t0.elapsed().as_nanos() as u64;
                assert_eq!(rel, n);
                println!(
                    "{n} {th} stream-discard-0x21  {:.1}  -  -  -  -  -  -  {:.0}",
                    mbps(n, ns),
                    us(ns)
                );
            }

            let m21 = mean(&t21.iter().map(|&x| mbps(n, x)).collect::<Vec<_>>());
            let m22 = mean(&t22.iter().map(|&x| mbps(n, x)).collect::<Vec<_>>());
            let r = runs as u64;
            println!(
                "# mean {n} {th} open-0x21={m21:.1} open-0x22={m22:.1}  0x22-phases-mean-us parse={:.0} fin={:.0} alloc={:.0} decrypt={:.0} copy={:.0} wipe={:.0} total={:.0}",
                us(acc.parse_ns / r),
                us(acc.final_tag_ns / r),
                us(acc.alloc_ns / r),
                us(acc.decrypt_ns / r),
                us(acc.copy_ns / r),
                us(acc.wipe_ns / r),
                us(acc.total_ns / r)
            );
        }
        // isolated memops at this size (once each, after the timed opens)
        {
            let t0 = Instant::now();
            let mut v = vec![0u8; n];
            let alloc_z_ns = t0.elapsed().as_nanos() as u64;
            let t0 = Instant::now();
            for b in v.iter_mut() {
                *b = 0xA5;
            }
            let fill_ns = t0.elapsed().as_nanos() as u64;
            let t0 = Instant::now();
            v.zeroize();
            let wipe_ns = t0.elapsed().as_nanos() as u64;
            let t0 = Instant::now();
            let mut w = Vec::with_capacity(n);
            w.extend_from_slice(&v);
            let cap_copy_ns = t0.elapsed().as_nanos() as u64;
            drop(w);
            drop(v);
            println!(
                "# memop n={n} alloc_zeroed_us={:.0} ({:.1} MB/s) fill_us={:.0} ({:.1}) zeroize_us={:.0} ({:.1}) cap+copy_us={:.0} ({:.1})",
                us(alloc_z_ns),
                mbps(n, alloc_z_ns),
                us(fill_ns),
                mbps(n, fill_ns),
                us(wipe_ns),
                mbps(n, wipe_ns),
                us(cap_copy_ns),
                mbps(n, cap_copy_ns)
            );
        }
        drop(msg);
    }
}
