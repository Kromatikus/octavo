//! N5 lab cross-check (`--features lab`): every backend in this build must match the CT
//! reference and the non-CT table reference on many random keys and messages, decrypt must
//! invert encrypt, and the 0x2E AEAD must give identical bytes on every backend. Ends with a
//! rough single-thread speed line. Ported from N4's n4speedcheck.
use octavo_n5::{Backend, Cipher, BLOCK_LEN, NONCE_LEN, SEED_LEN};

fn xs(st: &mut u64) -> u64 {
    *st ^= *st << 13;
    *st ^= *st >> 7;
    *st ^= *st << 17;
    *st
}

fn fill(st: &mut u64, buf: &mut [u8]) {
    for chunk in buf.chunks_mut(8) {
        let b = xs(st).to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
}

fn main() {
    let n_keys: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let n_msg: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(40);
    let mut st = 0xA5A5_C0FF_EE00_0001u64;
    let mut backends = Vec::new();
    for b in Backend::ALL {
        if b.supported() {
            backends.push(b);
        }
    }
    let mut mismatches = 0u64;
    let mut checked = 0u64;
    for k in 0..n_keys {
        let mut seed = [0u8; SEED_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        fill(&mut st, &mut seed);
        fill(&mut st, &mut nonce);
        let mut ciph = Vec::new();
        for &b in &backends {
            ciph.push(Cipher::with_backend(&seed, &nonce, b).unwrap());
        }
        let cref = Cipher::with_backend(&seed, &nonce, Backend::Reference).unwrap();
        for m in 0..n_msg {
            let mut pt = [0u8; BLOCK_LEN];
            fill(&mut st, &mut pt);
            let expect = cref.encrypt_block_portable(&pt);
            checked += 1;
            if cref.encrypt_block_table(&pt) != expect {
                mismatches += 1;
                eprintln!("table-reference mismatch key={k} msg={m}");
            }
            for (i, c) in ciph.iter().enumerate() {
                let got = c.encrypt_block(&pt);
                checked += 1;
                if got != expect {
                    mismatches += 1;
                    if mismatches <= 8 {
                        eprintln!(
                            "mismatch key={k} msg={m} backend={}",
                            backends[i].name()
                        );
                    }
                }
                let back = c.decrypt_block(&got);
                if back != pt {
                    mismatches += 1;
                    if mismatches <= 8 {
                        eprintln!(
                            "roundtrip fail key={k} msg={m} backend={}",
                            backends[i].name()
                        );
                    }
                }
            }
            // batch of 64 and 128 (and 3 leftover)
            for width in [3usize, 64, 128] {
                let blocks: Vec<[u8; BLOCK_LEN]> = (0..width)
                    .map(|i| {
                        let mut b = pt;
                        b[0] ^= i as u8;
                        b[1] ^= (i >> 8) as u8;
                        b
                    })
                    .collect();
                let expect: Vec<[u8; BLOCK_LEN]> = blocks
                    .iter()
                    .map(|p| cref.encrypt_block_portable(p))
                    .collect();
                for (bi, c) in ciph.iter().enumerate() {
                    let mut work = blocks.clone();
                    c.encrypt_blocks(&mut work);
                    checked += 1;
                    if work != expect {
                        mismatches += 1;
                        if mismatches <= 8 {
                            eprintln!(
                                "batch-{width} mismatch key={k} msg={m} backend={}",
                                backends[bi].name()
                            );
                        }
                    }
                    c.decrypt_blocks(&mut work);
                    if work != blocks {
                        mismatches += 1;
                        if mismatches <= 8 {
                            eprintln!(
                                "batch-{width} dec mismatch key={k} msg={m} backend={}",
                                backends[bi].name()
                            );
                        }
                    }
                }
            }
        }
    }
    // AEAD seal identity across backends for a few messages (same seed/nonce)
    use octavo_n5::aead::Aead;
    let seed: [u8; SEED_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0xA5));
    let nonce = [9u8; 16];
    let msg: Vec<u8> = (0..(200 * 128 + 17))
        .map(|i| (i as u8).wrapping_mul(5).wrapping_add(3))
        .collect();
    let mut ref_blob = None;
    for &b in &backends {
        if matches!(b, Backend::Reference) {
            continue;
        }
        let a = Aead::with_backend(&seed, b).unwrap();
        let blob = a.seal(&nonce, b"ad", &msg).unwrap();
        checked += 1;
        match &ref_blob {
            None => ref_blob = Some(blob),
            Some(r) => {
                if &blob != r {
                    mismatches += 1;
                    eprintln!("aead mismatch backend={}", b.name());
                }
            }
        }
    }
    let c = Cipher::new(&seed, &nonce);
    let mut blocks = vec![[0x5Au8; BLOCK_LEN]; 64];
    let reps = 400usize;
    let t0 = std::time::Instant::now();
    for _ in 0..reps {
        c.encrypt_blocks(&mut blocks);
    }
    let dt = t0.elapsed().as_secs_f64();
    let mib = (reps * 64 * BLOCK_LEN) as f64 / (1024.0 * 1024.0);
    println!(
        "n5speed backend={} block-encrypt-64batch-1thread={:.1} MiB/s (rough; see n5/tools/bench_n4_vs_n5)",
        c.backend().name(),
        mib / dt
    );
    println!(
        "n5speed uses_gfni={} (default backend {})",
        c.uses_gfni(),
        c.backend().name()
    );
    println!(
        "n5speed keys={n_keys} msgs={n_msg} checked={checked} mismatches={mismatches}"
    );
    if mismatches != 0 {
        std::process::exit(1);
    }
}
