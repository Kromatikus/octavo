// N4 dudect for the constant-time keyed S-box and the CT reference block path.
// usage: n3dudect_sbox <test> [seconds]
// tests (class 0 vs class 1):
//   sbox_in        N4 CT forward S-box on 128 bytes, fixed key: fixed vs random input
//   sbox_inv_in    N4 CT inverse S-box, fixed key: fixed vs random input
//   sbox_key       N4 CT forward S-box, fixed input: fixed key (16 equal copies) vs 16 random keys
//                  (optional 3rd arg "swap" swaps the classes to tell a class effect from noise)
//   sbox_key_aa    A/A control for sbox_key: both classes are copies of the fixed key
//   sbox_key_x     sbox_key with the two key pools swapped in memory (layout check)
//   sbox_table_in  old N3 table lookup, fixed key: fixed vs random input (control; L1-resident
//                  tables rarely show in a plain timing test, cache attacks need a spy)
//   ct_ctl         known constant-time ARX control (u64 add/xor/const-rotate): fixed vs random input
//   leaky_ctl      deliberately leaky control: skips zero bytes; all-zero vs random input
//   ref_block      N4 CT Reference backend, block encrypt: fixed vs random plaintext
//   ref_block_dec  N4 CT Reference backend, block decrypt: fixed vs random ciphertext
//   auto_block     auto-selected backend block encrypt: fixed vs random plaintext
// |t| > 4.5 = evidence of a leak. Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
use octavo_n4::lab_sbox::{LabSbox, KEY_BYTES};
use octavo_n4::{Backend, Cipher, BLOCK_LEN, NONCE_LEN, SEED_LEN};
use std::hint::black_box;
use std::time::Instant;

#[inline(always)]
fn ticks() -> u64 {
    unsafe {
        core::arch::x86_64::_mm_lfence();
        let t = core::arch::x86_64::_rdtsc();
        core::arch::x86_64::_mm_lfence();
        t
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let b = self.next().to_le_bytes();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
    }
}

#[derive(Default, Clone, Copy)]
struct W {
    n: f64,
    mean: f64,
    m2: f64,
}
impl W {
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.m2 += d * (x - self.mean);
    }
    fn t(a: &W, b: &W) -> f64 {
        if a.n < 2.0 || b.n < 2.0 {
            return 0.0;
        }
        let va = a.m2 / (a.n - 1.0);
        let vb = b.m2 / (b.n - 1.0);
        (a.mean - b.mean) / (va / a.n + vb / b.n).sqrt()
    }
}

#[inline(never)]
fn leaky(x: &mut [u8], s: &LabSbox) {
    for b in x.iter_mut() {
        if *b == 0 {
            continue;
        }
        let mut one = [*b];
        s.fwd_ct(&mut one);
        *b = one[0];
    }
}

/// Known constant-time control: fixed-count XOR / add / constant-rotate mixing
/// (no tables, no branches, no secret addresses), similar run time to sbox_in.
#[inline(never)]
fn ct_ctl(x: &mut [u8; 128]) {
    let mut w = [0u64; 16];
    for (i, c) in x.chunks(8).enumerate() {
        w[i] = u64::from_le_bytes(c.try_into().unwrap());
    }
    for r in 0..90u64 {
        for i in 0..16 {
            let j = (i + 1) & 15;
            w[i] = w[i].wrapping_add(w[j].rotate_left(13)) ^ (r.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        }
    }
    for (i, c) in x.chunks_mut(8).enumerate() {
        c.copy_from_slice(&w[i].to_le_bytes());
    }
}

const POOL: usize = 16;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let test = a.get(1).cloned().unwrap_or("sbox_in".into());
    let secs: f64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(20.0);
    let swap = a.get(3).map(|s| s == "swap").unwrap_or(false);
    let mut r = Rng(0x5B0C_D00D_0000_0001);
    let mut kb = [0u8; KEY_BYTES];
    r.fill(&mut kb);
    let fixed_key = LabSbox::from_bytes(&kb);
    // Equal-footprint pools: 16 separately built copies of the fixed key, so
    // class 0 and class 1 touch the same number of key objects.
    let mut keys0: Vec<LabSbox> = (0..POOL).map(|_| LabSbox::from_bytes(&kb)).collect();
    // sbox_key_aa: A/A control, class 1 is ALSO 16 copies of the fixed key
    // (same layout as sbox_key, no key difference). A flag here = layout/noise.
    let keys1: Vec<LabSbox> = (0..POOL)
        .map(|_| {
            let mut k = [0u8; KEY_BYTES];
            r.fill(&mut k);
            if test == "sbox_key_aa" {
                k = kb;
            }
            LabSbox::from_bytes(&k)
        })
        .collect();
    // sbox_key_x: same classes as sbox_key (0 = fixed key, 1 = random keys) but
    // the two pools trade memory places, to tell a layout effect from a key effect.
    let mut keys1 = keys1;
    if test == "sbox_key_x" {
        std::mem::swap(&mut keys0, &mut keys1);
    }
    let seed: [u8; SEED_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0xA5));
    let nonce = [7u8; NONCE_LEN];
    let refc = Cipher::with_backend(&seed, &nonce, Backend::Reference).unwrap();
    let auto = Cipher::new(&seed, &nonce);
    let mut tmpl = [0u8; BLOCK_LEN];
    r.fill(&mut tmpl);
    if test == "leaky_ctl" || test.ends_with("_zero") {
        tmpl = [0u8; BLOCK_LEN];
    }
    let mk = |r: &mut Rng, fixed: bool| -> Vec<[u8; BLOCK_LEN]> {
        (0..POOL)
            .map(|_| {
                let mut v = [0u8; BLOCK_LEN];
                if fixed {
                    v = tmpl;
                } else {
                    r.fill(&mut v);
                }
                v
            })
            .collect()
    };
    let in0 = mk(&mut r, true);
    let in1 = if test.starts_with("sbox_key") { mk(&mut r, true) } else { mk(&mut r, false) };
    let mut work = [0u8; BLOCK_LEN];
    let mut run = |class: usize, i: usize| -> u64 {
        work = if class == 0 { in0[i] } else { in1[i] };
        let s;
        let e;
        match test.as_str() {
            "sbox_in" => {
                s = ticks();
                fixed_key.fwd_ct(black_box(&mut work));
                e = ticks();
            }
            "sbox_inv_in" => {
                s = ticks();
                fixed_key.inv_ct(black_box(&mut work));
                e = ticks();
            }
            "sbox_key" | "sbox_key_aa" | "sbox_key_x" => {
                let use0 = ((class == 0) != swap) != (test == "sbox_key_x");
                let k = if use0 { &keys0[i] } else { &keys1[i] };
                s = ticks();
                k.fwd_ct(black_box(&mut work));
                e = ticks();
            }
            "sbox_table_in" => {
                s = ticks();
                fixed_key.fwd_table(black_box(&mut work));
                e = ticks();
            }
            "ct_ctl" => {
                s = ticks();
                ct_ctl(black_box(&mut work));
                e = ticks();
            }
            "leaky_ctl" => {
                s = ticks();
                leaky(black_box(&mut work), &fixed_key);
                e = ticks();
            }
            "ref_block" => {
                s = ticks();
                work = refc.encrypt_block_portable(black_box(&work));
                e = ticks();
            }
            "ref_block_dec" => {
                s = ticks();
                work = refc.decrypt_block_portable(black_box(&work));
                e = ticks();
            }
            "auto_block" => {
                s = ticks();
                work = auto.encrypt_block(black_box(&work));
                e = ticks();
            }
            "tie_ref" | "tie_ref_zero" => {
                s = ticks();
                refc.lab_tie_ref(black_box(&mut work), false);
                e = ticks();
            }
            "tie_ref_inv" => {
                s = ticks();
                refc.lab_tie_ref(black_box(&mut work), true);
                e = ticks();
            }
            "auto_block_dec" => {
                s = ticks();
                work = auto.decrypt_block(black_box(&work));
                e = ticks();
            }
            _ => panic!("unknown test {test}"),
        }
        black_box(&work);
        e - s
    };
    for i in 0..POOL {
        black_box(run(0, i));
        black_box(run(1, i));
    }
    let batch = 200usize;
    let pcts = [1.0f64, 0.99, 0.95, 0.9, 0.8, 0.5];
    let mut acc = vec![[W::default(); 2]; pcts.len()];
    let mut thr: Vec<f64> = vec![];
    let t0 = Instant::now();
    let mut slot = 0usize;
    let mut rr = Rng(0xC1A5_5000);
    while t0.elapsed().as_secs_f64() < secs {
        let mut samples = Vec::with_capacity(batch);
        for _ in 0..batch {
            let c = (rr.next() & 1) as usize;
            let i = slot % POOL;
            slot += 1;
            samples.push((c, run(c, i) as f64));
        }
        if thr.is_empty() {
            let mut v: Vec<f64> = samples.iter().map(|s| s.1).collect();
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            thr = pcts
                .iter()
                .map(|&p| if p >= 1.0 { f64::INFINITY } else { v[((v.len() - 1) as f64 * p) as usize] })
                .collect();
            continue;
        }
        for (c, x) in samples {
            for (k2, &th) in thr.iter().enumerate() {
                if x <= th {
                    acc[k2][c].push(x);
                }
            }
        }
    }
    let mut maxt = 0f64;
    for (k2, p) in pcts.iter().enumerate() {
        let t = W::t(&acc[k2][0], &acc[k2][1]);
        if t.abs() > maxt.abs() {
            maxt = t;
        }
        println!(
            "crop<=p{:<4} n0={:>9.0} n1={:>9.0} mean0={:>10.0} mean1={:>10.0} t={:+.2}",
            (p * 100.0) as u32,
            acc[k2][0].n,
            acc[k2][1].n,
            acc[k2][0].mean,
            acc[k2][1].mean,
            t
        );
    }
    println!(
        "RESULT test={test} secs={secs} swap={swap} max|t|={:.2} {}",
        maxt.abs(),
        if maxt.abs() > 4.5 { "LEAK?" } else { "ok" }
    );
}
