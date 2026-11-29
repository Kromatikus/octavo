//! Speed lab 2 bench (one process = one measurement set). Prints `metric MB/s` lines.
//! usage: n4speed2 t1|t8     (t1: single-thread metrics; t8: 8-thread AEAD metrics)
//! Each metric: 0.1 s warm-up, then the median of 5 x ~0.15 s samples. Homemade; not for real secrets.
use octavo_n4::aead::Aead;
use octavo_n4::aead_pvseg::AeadPvSeg;
use octavo_n4::{Backend, Cipher, BLOCK_LEN, NONCE_LEN, SEED_LEN};
use std::hint::black_box;
use std::time::Instant;

fn med(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn mbps(bytes: usize, mut f: impl FnMut()) -> f64 {
    let t0 = Instant::now();
    while t0.elapsed().as_secs_f64() < 0.1 {
        f();
    }
    let mut v = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let mut n = 0usize;
        while t.elapsed().as_secs_f64() < 0.15 {
            f();
            n += 1;
        }
        v.push((n * bytes) as f64 / t.elapsed().as_secs_f64() / 1e6);
    }
    med(v)
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "t1".into());
    let seed: [u8; SEED_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0xA5));
    let nonce: [u8; NONCE_LEN] = core::array::from_fn(|i| i as u8 + 1);
    let n16 = [7u8; 16];
    let msg: Vec<u8> = (0..16usize << 20).map(|i| (i as u8).wrapping_mul(31).wrapping_add(3)).collect();
    let th = if mode == "t8" { 8 } else { 1 };
    if mode == "t1" {
        let c = Cipher::with_backend(&seed, &nonce, Backend::Avx512Gfni).unwrap();
        let mut blocks = vec![[0x5au8; BLOCK_LEN]; 64];
        for (i, b) in blocks.iter_mut().enumerate() {
            b[0] = i as u8;
        }
        println!("enc64 {:.1}", mbps(64 * BLOCK_LEN, || c.encrypt_blocks(black_box(&mut blocks))));
        println!("dec64 {:.1}", mbps(64 * BLOCK_LEN, || c.decrypt_blocks(black_box(&mut blocks))));
    }
    let a = Aead::with_backend(&seed, Backend::Avx512Gfni).unwrap().with_threads(th);
    let m4 = &msg[..4 << 20];
    println!("x1c_seal_{mode} {:.1}", mbps(m4.len(), || {
        black_box(a.seal(&n16, b"ad", black_box(m4)).unwrap());
    }));
    let blob1c = a.seal(&n16, b"ad", m4).unwrap();
    println!("x1c_open_{mode} {:.1}", mbps(m4.len(), || {
        black_box(a.open(b"ad", black_box(&blob1c)).unwrap());
    }));
    let s = AeadPvSeg::new(&seed);
    println!("x22_seal_{mode} {:.1}", mbps(msg.len(), || {
        black_box(s.seal_with_code(&n16, b"ad", black_box(&msg), 1, th).unwrap());
    }));
    let blob = s.seal_with_code(&n16, b"ad", &msg, 1, th).unwrap();
    println!("x22_open_{mode} {:.1}", mbps(msg.len(), || {
        black_box(s.open(b"ad", black_box(&blob), th).unwrap());
    }));
}
