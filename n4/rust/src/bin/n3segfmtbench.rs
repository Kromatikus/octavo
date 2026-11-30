//! Bench for format 0x22 (auto-picked segment size) vs lab 0x21 vs whole-message 0x1E, seal and open, shuffled passes.
//! usage: n3segfmtbench [passes] [seed]    CSV: pass,seq,size_bytes,scheme,threads,op,MBps,seg_code,overhead
use octavo_n4::aead_pv::AeadPv;
use octavo_n4::aead_pvseg::{overhead, pick_code, AeadPvSeg};
use octavo_n4::aead_pvseg21::{overhead as overhead21, AeadPvSeg as AeadPvSeg21};
use std::hint::black_box;
use std::time::Instant;

fn xorshift64(s: &mut u64) -> u64 {
    let mut x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    x
}

#[derive(Clone, Copy)]
struct Cell {
    size_idx: usize,
    scheme: u8, // 0 = whole 0x1E, 1 = lab 0x21, 2 = 0x22
    th: usize,
    open: bool,
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let passes: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(5);
    let mut rng: u64 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(20261126);
    let seed: [u8; 128] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0xA5));
    let nonce = [1u8; 16];
    let sizes = [1usize << 20, 16 << 20, 256 << 20];
    let ths = [1usize, 8];
    let msgs: Vec<Vec<u8>> = sizes.iter().map(|&n| (0..n).map(|i| (i as u8).wrapping_mul(3).wrapping_add(0x11)).collect()).collect();
    let pv: Vec<AeadPv> = ths.iter().map(|&t| AeadPv::new(&seed).with_threads(t)).collect();
    let sg = AeadPvSeg::new(&seed);
    let s21 = AeadPvSeg21::new(&seed);
    let mut blobs_21: Vec<Vec<Vec<u8>>> = Vec::new();
    // pre-sealed blobs for the open cells
    let mut blobs_w: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut blobs_s: Vec<Vec<Vec<u8>>> = Vec::new();
    for (si, m) in msgs.iter().enumerate() {
        let _ = si;
        blobs_w.push(ths.iter().enumerate().map(|(ti, _)| pv[ti].seal(&nonce, b"", m).unwrap()).collect());
        blobs_21.push(ths.iter().map(|&t| s21.seal(&nonce, b"", m, t).unwrap()).collect());
        blobs_s.push(ths.iter().map(|&t| sg.seal(&nonce, b"", m, t).unwrap()).collect());
    }
    // correctness before timing
    for (si, m) in msgs.iter().enumerate() {
        for (ti, &t) in ths.iter().enumerate() {
            assert_eq!(pv[ti].open(b"", &blobs_w[si][ti]).unwrap(), *m);
            assert_eq!(sg.open(b"", &blobs_s[si][ti], t).unwrap(), *m);
            assert_eq!(s21.open(b"", &blobs_21[si][ti], t).unwrap(), *m);
            // opener thread count independent of sealer's
            assert_eq!(sg.open(b"", &blobs_s[si][ti], if t == 1 { 8 } else { 1 }).unwrap(), *m);
        }
    }
    println!("# seed passes={passes}");
    println!("pass,seq,size_bytes,scheme,threads,op,MBps,seg_code,overhead_bytes");
    let mut cells = Vec::new();
    for (si, _) in sizes.iter().enumerate() {
        for (ti, _) in ths.iter().enumerate() {
            let _ = ti;
            for scheme in [0u8, 1, 2] {
                for open in [false, true] {
                    cells.push(Cell { size_idx: si, scheme, th: ths[ti], open });
                }
            }
        }
    }
    let run = |c: &Cell| -> f64 {
        let n = sizes[c.size_idx];
        let ti = ths.iter().position(|&t| t == c.th).unwrap();
        let t = Instant::now();
        match (c.scheme, c.open) {
            (0, false) => drop(black_box(pv[ti].seal(&nonce, b"", black_box(&msgs[c.size_idx])).unwrap())),
            (0, true) => drop(black_box(pv[ti].open(b"", black_box(&blobs_w[c.size_idx][ti])).unwrap())),
            (1, false) => drop(black_box(s21.seal(&nonce, b"", black_box(&msgs[c.size_idx]), c.th).unwrap())),
            (1, true) => drop(black_box(s21.open(b"", black_box(&blobs_21[c.size_idx][ti]), c.th).unwrap())),
            (_, false) => drop(black_box(sg.seal(&nonce, b"", black_box(&msgs[c.size_idx]), c.th).unwrap())),
            (_, true) => drop(black_box(sg.open(b"", black_box(&blobs_s[c.size_idx][ti]), c.th).unwrap())),
        }
        let secs = t.elapsed().as_secs_f64();
        n as f64 / 1e6 / secs
    };
    for c in &cells {
        // warmup
        run(c);
        if sizes[c.size_idx] <= 1 << 20 {
            run(c);
        }
    }
    for pass in 1..=passes {
        let mut order = cells.clone();
        for i in (1..order.len()).rev() {
            let j = (xorshift64(&mut rng) as usize) % (i + 1);
            order.swap(i, j);
        }
        for (seq, c) in order.iter().enumerate() {
            let n = sizes[c.size_idx];
            // small message: average a few reps to get above timer noise
            let reps = if n <= 1 << 20 { 5 } else { 1 };
            let mbps = (0..reps).map(|_| run(c)).sum::<f64>() / reps as f64;
            let code = pick_code(n, c.th);
            let (scheme, oh) = match c.scheme { 0 => ("whole-0x1E", 54), 1 => ("seg-0x21", overhead21(n, code)), _ => ("seg-0x22", overhead(n, code).unwrap()) };
            println!(
                "{pass},{seq},{n},{scheme},{},{},{mbps:.1},{},{oh}",
                c.th,
                if c.open { "open" } else { "seal" },
                if c.scheme == 0 { 0 } else { 32usize << code }
            );
        }
    }
}
