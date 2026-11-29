//! Cheap mutational fuzz of the 0x22 opener (`open` + `open_stream_provisional`). Reports panics,
//! forgeries, and any `Committed` returned on a tampered blob (`committed_on_tamper` must stay 0).
//! `provisional_released_then_err` is expected/allowed (later-segment ciphertext flip).
//! usage: n3segfuzz [seconds] [rng_seed]
//! Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
use octavo_n4::aead_pvseg::{AeadPvSeg, HEADER_LEN};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let secs: f64 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(60.0);
    let mut r = Rng(a.get(2).and_then(|s| s.parse().ok()).unwrap_or(0x5E6F_u64));
    std::panic::set_hook(Box::new(|_| {}));
    let seed: [u8; 128] = core::array::from_fn(|i| (i as u8) ^ 0x3C);
    let k = AeadPvSeg::new(&seed);
    // corpus of genuine blobs: code 0 (32 KiB) mostly small, a few multi-segment
    let lens = [0usize, 1, 31, 32, 33, 1000, 32767, 32768, 32769, 65536, 70000, 100000];
    let mut corpus = Vec::new();
    // two message versions per length under the SAME nonce/AD/code, so splices between them exercise nonce reuse
    for salt in [0usize, 7] {
        for (j, &l) in lens.iter().enumerate() {
            let m: Vec<u8> = (0..l).map(|i| (i * 31 + j + salt) as u8).collect();
            let code = if l > 65536 { (j % 2) as u8 } else { 0 };
            let n: [u8; 16] = core::array::from_fn(|i| (i + j) as u8);
            corpus.push(k.seal_with_code(&n, b"ad", &m, code, 1).unwrap());
        }
    }
    let t0 = Instant::now();
    let (mut iters, mut panics, mut forgeries, mut accepted_same, mut early, mut committed_on_tamper) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut kinds = [0u64; 8];
    while t0.elapsed().as_secs_f64() < secs {
        let src = &corpus[r.below(corpus.len())];
        let mut b = src.clone();
        let kind = r.below(8);
        kinds[kind] += 1;
        match kind {
            0 => { for _ in 0..1 + r.below(4) { let p = r.below(b.len()); b[p] ^= 1 << r.below(8); } }
            1 => { let p = r.below(b.len()); b[p] = r.next() as u8; }
            2 => { let n = r.below(b.len() + 1); b.truncate(n); }
            3 => { for _ in 0..1 + r.below(70000) { b.push(r.next() as u8); } }
            4 => { b[6] = r.next() as u8; }
            5 => { // duplicate / move a random slice inside the body
                if b.len() > HEADER_LEN + 2 {
                    let s = HEADER_LEN + r.below(b.len() - HEADER_LEN);
                    let e = s + r.below(b.len() - s);
                    let piece = b[s..e].to_vec();
                    let at = HEADER_LEN + r.below(b.len() - HEADER_LEN);
                    b.splice(at..at, piece);
                }
            }
            6 => { // splice from another genuine blob
                let o = &corpus[r.below(corpus.len())];
                let n = r.below(b.len().min(o.len()));
                let s = r.below(b.len().min(o.len()) - n + 1);
                b[s..s + n].copy_from_slice(&o[s..s + n]);
            }
            _ => { // random garbage with a valid 7-byte prefix
                let n = r.below(200);
                let mut g = src[..7].to_vec();
                for _ in 0..n { g.push(r.next() as u8); }
                b = g;
            }
        }
        let th = 1 + r.below(9);
        let res = catch_unwind(AssertUnwindSafe(|| {
            let o = k.open(b"ad", &b, th);
            let mut sink_bytes = 0usize;
            let s = k.open_stream_provisional(b"ad", &b, th, &mut |p| sink_bytes += p.bytes.len());
            (o.is_ok(), s.is_ok(), sink_bytes, s.ok().map(|c| c.len()))
        }));
        match res {
            Err(_) => { panics += 1; if panics <= 5 { eprintln!("PANIC kind={kind} len={}", b.len()); } }
            Ok((o, s, rel, clen)) => {
                let genuine = corpus.iter().any(|c| *c == b);
                // expected/allowed: later-segment ciphertext flip delivers Provisional bytes, then Err
                if !s && rel > 0 { early += 1; }
                if o != s { eprintln!("open/open_stream_provisional disagree kind={kind}"); forgeries += 1; }
                if o {
                    if genuine { accepted_same += 1; } else { forgeries += 1; eprintln!("FORGERY kind={kind} len={}", b.len()); }
                }
                // stream returned Ok(Committed) on a blob that is not a genuine corpus member
                if s && !genuine {
                    committed_on_tamper += 1;
                    eprintln!("COMMITTED_ON_TAMPER kind={kind} len={}", b.len());
                }
                if s {
                    if let Some(n) = clen {
                        if n != rel { eprintln!("Committed.len() != sink bytes kind={kind}"); forgeries += 1; }
                    }
                }
            }
        }
        iters += 1;
    }
    println!("iters={iters} panics={panics} forgeries={forgeries} accepted_unchanged={accepted_same} provisional_released_then_err={early} committed_on_tamper={committed_on_tamper} secs={:.1} kinds={:?}", t0.elapsed().as_secs_f64(), kinds);
}
