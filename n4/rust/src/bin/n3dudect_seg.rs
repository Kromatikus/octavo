use octavo_n4::aead_pvseg::{
    AeadPvSeg, HEADER_LEN, Provisional, SIZE_CODES, TRAILER_LEN,
};
use octavo_n4::SEED_LEN;
use std::cell::RefCell;
use std::hint::black_box;
use std::time::Instant;

#[inline(always)]
fn ticks() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::x86_64::_mm_lfence();
        let t = core::arch::x86_64::_rdtsc();
        core::arch::x86_64::_mm_lfence();
        t
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        static T0: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        T0.get_or_init(Instant::now).elapsed().as_nanos() as u64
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

// Dudect for 0x22 segmented AEAD (provisional streaming + in-place buffered open).
// usage: n3dudect_seg <test> <code> [seconds] [threads] [nseg] [swap]
// tests:
//   seal                 fixed vs random plaintext (secret-content, seal path)
//   open_valid           buffered open of valid CTs, fixed vs random PT (secret-content)
//   open_stream          open_stream_provisional of valid CTs, fixed vs random PT (secret-content)
//   open_inv_first/last  valid vs tag-invalid in that segment (public: early final-tag reject)
//   open_ct_first/last   valid vs CT-byte-invalid in that segment (public validity; prior flags)
//   open_first_last      invalid first vs last SEGMENT TAG (both fail final tag)
//   open_ct_first_last   invalid first vs last CT byte (batch-position; public if multi-batch)
//   open_tagpos          invalid tag byte 0 vs 31, last seg
//   open_trailer_pos     invalid final-tag byte 0 vs 31
//   open_trailer_vs_tag  invalid trailer vs invalid last-segment tag (both reject at final tag)
// Optional 6th arg "swap" swaps class 0 and class 1 (used to test whether a flag tracks class or noise).
// Equal-footprint pools: POOL separately allocated buffers per class, same index sequence.
// |t| > 4.5 = evidence of a leak. Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let test = a.get(1).cloned().unwrap_or("seal".into());
    let code: u8 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    let secs: f64 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(20.0);
    let threads: usize = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(1);
    let nseg: usize = a.get(5).and_then(|s| s.parse().ok()).unwrap_or(2);
    let swap = a.get(6).map(|s| s == "swap").unwrap_or(false);
    let seg = SIZE_CODES[code as usize];
    let len = (nseg - 1) * seg + seg / 2 + 7; // last segment partial
    let mut r = Rng(0x5E6D_0001 ^ code as u64);
    let seed: [u8; SEED_LEN] =
        core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0xA5));
    let nonce = *b"dudect-seg-00001";
    let ad = b"dudect-ad";
    let k = AeadPvSeg::new(&seed);
    const POOL: usize = 16;
    let mut tmpl = vec![0u8; len];
    r.fill(&mut tmpl);
    let mk_pt = |r: &mut Rng, fixed: bool| -> Vec<Vec<u8>> {
        (0..POOL)
            .map(|_| {
                let mut v = vec![0u8; len];
                if fixed {
                    v.copy_from_slice(&tmpl);
                } else {
                    r.fill(&mut v);
                }
                v
            })
            .collect()
    };
    let mut pt0 = mk_pt(&mut r, true);
    let mut pt1 = mk_pt(&mut r, false);
    let seal = |p: &Vec<u8>| k.seal_with_code(&nonce, ad, p, code, threads).expect("seal");
    let tag_off = |i: usize| HEADER_LEN + i * (seg + 32);
    let _ = TRAILER_LEN;
    let corrupt = |b: &mut Vec<u8>, segi: usize, byte: usize| {
        let o = tag_off(segi) + byte;
        b[o] ^= 0x01;
    };
    let corrupt_trailer = |b: &mut Vec<u8>, byte: usize| {
        let n = b.len();
        b[n - TRAILER_LEN + byte] ^= 1;
    };
    // class blobs
    let (mut b0, mut b1): (Vec<Vec<u8>>, Vec<Vec<u8>>) = match test.as_str() {
        "seal" => (vec![], vec![]),
        "open_valid" | "open_stream" => {
            // both valid; class 0 = fixed PT, class 1 = random PT
            (pt0.iter().map(seal).collect(), pt1.iter().map(seal).collect())
        }
        "open_inv_first" | "open_inv_last" => {
            let si = if test == "open_inv_first" { 0 } else { nseg - 1 };
            let v: Vec<Vec<u8>> = pt1.iter().map(seal).collect();
            let inv: Vec<Vec<u8>> = mk_pt(&mut r, false).iter().map(|p| {
                let mut b = seal(p);
                corrupt(&mut b, si, 5);
                b
            }).collect();
            (v, inv)
        }
        "open_first_last" => {
            let f = pt0.iter().map(|_| {
                let mut v = vec![0u8; len];
                r.fill(&mut v);
                let mut b = seal(&v);
                corrupt(&mut b, 0, 5);
                b
            }).collect();
            let l = pt0.iter().map(|_| {
                let mut v = vec![0u8; len];
                r.fill(&mut v);
                let mut b = seal(&v);
                corrupt(&mut b, nseg - 1, 5);
                b
            }).collect();
            (f, l)
        }
        "open_tagpos" => {
            let f = pt0.iter().map(|_| {
                let mut v = vec![0u8; len];
                r.fill(&mut v);
                let mut b = seal(&v);
                corrupt(&mut b, nseg - 1, 0);
                b
            }).collect();
            let l = pt0.iter().map(|_| {
                let mut v = vec![0u8; len];
                r.fill(&mut v);
                let mut b = seal(&v);
                corrupt(&mut b, nseg - 1, 31);
                b
            }).collect();
            (f, l)
        }
        "open_ct_first" | "open_ct_last" => {
            // ciphertext byte (not the tag) corrupted: passes the final tag, fails in the batch verify
            let si = if test == "open_ct_first" { 0 } else { nseg - 1 };
            let v: Vec<Vec<u8>> = pt1.iter().map(seal).collect();
            let inv: Vec<Vec<u8>> = mk_pt(&mut r, false).iter().map(|p| {
                let mut b = seal(p);
                corrupt(&mut b, si, 40);
                b
            }).collect();
            (v, inv)
        }
        "open_ct_first_last" => {
            let f = pt0.iter().map(|_| {
                let mut v = vec![0u8; len];
                r.fill(&mut v);
                let mut b = seal(&v);
                corrupt(&mut b, 0, 40);
                b
            }).collect();
            let l = pt0.iter().map(|_| {
                let mut v = vec![0u8; len];
                r.fill(&mut v);
                let mut b = seal(&v);
                corrupt(&mut b, nseg - 1, 40);
                b
            }).collect();
            (f, l)
        }
        "open_trailer_pos" => {
            let mut mk2 = |byte: usize| -> Vec<Vec<u8>> {
                (0..POOL)
                    .map(|_| {
                        let mut v = vec![0u8; len];
                        r.fill(&mut v);
                        let mut b = seal(&v);
                        corrupt_trailer(&mut b, byte);
                        b
                    })
                    .collect()
            };
            (mk2(0), mk2(31))
        }
        "open_trailer_vs_tag" => {
            // both reject at the final-tag check (trailer flip vs stored segment-tag flip)
            let trailer = pt0.iter().map(|_| {
                let mut v = vec![0u8; len];
                r.fill(&mut v);
                let mut b = seal(&v);
                corrupt_trailer(&mut b, 5);
                b
            }).collect();
            let segtag = pt0.iter().map(|_| {
                let mut v = vec![0u8; len];
                r.fill(&mut v);
                let mut b = seal(&v);
                corrupt(&mut b, nseg - 1, 5);
                b
            }).collect();
            (trailer, segtag)
        }
        _ => {
            eprintln!("bad test");
            std::process::exit(2);
        }
    };
    if swap {
        std::mem::swap(&mut b0, &mut b1);
        std::mem::swap(&mut pt0, &mut pt1);
    }
    let stream_scratch = RefCell::new(vec![0u8; len]);
    let run = |class: usize, i: usize| -> u64 {
        if test == "seal" {
            let p = if class == 0 { &pt0[i] } else { &pt1[i] };
            let s = ticks();
            let o = black_box(k.seal_with_code(
                black_box(&nonce),
                black_box(&ad[..]),
                black_box(p),
                code,
                threads,
            ));
            let e = ticks();
            black_box(o.is_ok());
            drop(o);
            e - s
        } else if test == "open_stream" {
            let b = if class == 0 { &b0[i] } else { &b1[i] };
            let mut scratch = stream_scratch.borrow_mut();
            let mut pos = 0usize;
            let mut sink = |p: Provisional| {
                let n = p.bytes.len();
                scratch[pos..pos + n].copy_from_slice(p.bytes);
                pos += n;
            };
            let s = ticks();
            let o = black_box(k.open_stream_provisional(
                black_box(&ad[..]),
                black_box(b.as_slice()),
                threads,
                &mut sink,
            ));
            let e = ticks();
            black_box(o.is_ok());
            black_box(&scratch[..pos]);
            let _ = o;
            e - s
        } else {
            let b = if class == 0 { &b0[i] } else { &b1[i] };
            let s = ticks();
            let o = black_box(k.open(black_box(&ad[..]), black_box(b.as_slice()), threads));
            let e = ticks();
            black_box(o.is_ok());
            drop(o);
            e - s
        }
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
    while t0.elapsed().as_secs_f64() < secs {
        let mut samples = Vec::with_capacity(batch);
        for _ in 0..batch {
            let c = (r.next() & 1) as usize;
            let i = slot % POOL;
            slot += 1;
            samples.push((c, run(c, i) as f64));
        }
        if thr.is_empty() {
            let mut v: Vec<f64> = samples.iter().map(|s| s.1).collect();
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            thr = pcts
                .iter()
                .map(|&p| {
                    if p >= 1.0 {
                        f64::INFINITY
                    } else {
                        v[((v.len() - 1) as f64 * p) as usize]
                    }
                })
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
            "crop<=p{:<4} n0={:>8.0} n1={:>8.0} mean0={:>12.0} mean1={:>12.0} t={:+.2}",
            (p * 100.0) as u32,
            acc[k2][0].n,
            acc[k2][1].n,
            acc[k2][0].mean,
            acc[k2][1].mean,
            t
        );
    }
    println!(
        "RESULT test={test} code={code} seg={seg} nseg={nseg} len={len} threads={threads} secs={secs} swap={swap} max|t|={:.2} {}",
        maxt.abs(),
        if maxt.abs() > 4.5 { "LEAK?" } else { "ok" }
    );
}
