//! attacks_n4_mix1: N4 (octavo_n4_mix1) attack probes on the table reference (HULL_MODE=n4 forced).
//! Stages (trace index): 0 rk,1 S,2 chord,3 bridge,4 trip,5 bow,6 SM,7 cross,8 S2,9 tie(end of round).
use hull_lab::*;
use std::collections::HashMap;
use std::sync::Arc;

pub const NS: usize = 10;
fn round_tr(p: &Pub, g: &mut [u8; 128], rd: &Rnd, r: usize, tr: &mut [[u8; 128]; NS]) {
    let mut t9 = [[0u8; 128]; NL];
    round_enc(p, g, rd, r, Some(&mut t9));
    for i in 0..NL { tr[i] = t9[i]; }
    tr[9] = *g;
}
/// encrypt to (round R (0-based index of last round run), stage s); returns state at that point.
fn enc_to(p: &Pub, k: &Key, pt: &[u8; 128], r_last: usize, st: usize) -> [u8; 128] {
    let mut g = *pt;
    for r in 0..r_last { round_enc(p, &mut g, &k.r[r], r, None); }
    if st == 9 { round_enc(p, &mut g, &k.r[r_last], r_last, None); return g; }
    let mut tr = [[0u8; 128]; NS];
    round_tr(p, &mut g, &k.r[r_last], r_last, &mut tr);
    tr[st]
}
fn setup() -> (Arc<Pub>, Vec<Key>) {
    std::env::set_var("HULL_MODE", "n4");
    let (d, kf, _) = data_paths();
    (Arc::new(Pub::load(&format!("{d}/pub.bin"))), load_keys(&kf, 64))
}
fn threads() -> usize { std::env::var("NT").ok().and_then(|v| v.parse().ok()).unwrap_or(4) }

fn ddt(s: &[u8; 256]) -> Vec<u16> { let mut t = vec![0u16; 65536]; for a in 0..256 { for x in 0..256 { t[a * 256 + (s[x] ^ s[x ^ a]) as usize] += 1; } } t }

// ---------- 1. face super box S2_r -> tie -> rk -> S_(r+1) -> chord staff half ----------
fn superbox(p: &Pub, keys: &[Key], logm: u32, nk: usize) {
    println!("# face super box: S2_r (8 bytes of one face) -> tie -> xor rk_(r+1) -> S_(r+1) -> chord staff matrix; empirical 2^{logm} pairs per case");
    let mut rng = Rng(0xA11CE);
    let mut gmax = 0u32;
    let exp_z = |m: f64, j: usize| { // expected count of j zero bytes among 8 for random diffs (non-zero overall)
        let q: f64 = 1.0 / 256.0; let c = [1.0, 8.0, 28.0, 56.0, 70.0, 56.0, 28.0, 8.0, 1.0][j];
        m * c * q.powi(j as i32) * (1.0 - q).powi(8 - j as i32) };
    let mut ztot = [0u64; 9];
    let mut cases = 0u64;
    for ki in 0..nk {
        let k = &keys[ki];
        for case in 0..6 {
            let r = (rng.next() % 15) as usize; let f = (rng.next() % 16) as usize;
            let w = if case < 3 { 1 } else { 2 };
            let mut a = [0u8; 8];
            let mut pos = vec![];
            while pos.len() < w { let q = (rng.next() % 8) as usize; if !pos.contains(&q) { pos.push(q); } }
            for &q in &pos { a[q] = 1 + (rng.next() % 255) as u8; }
            let sb = |x: &[u8; 8]| -> [u8; 8] {
                let mut y = [0u8; 8];
                for i in 0..8 { y[i] = k.r[r].s2[x[i] as usize]; }
                let mut z = [0u8; 8];
                for i in 0..8 { let mut acc = 0; for j in 0..8 { acc ^= p.m(p.chord[i][j], y[j]); } z[i] = acc; }
                for i in 0..8 { z[i] = k.r[r + 1].s[(z[i] ^ k.r[r + 1].rk[8 * f + i]) as usize]; }
                let mut o = [0u8; 8];
                for i in 0..8 { let mut acc = 0; for j in 0..8 { acc ^= p.m(p.chord[i][j], z[j]); } o[i] = acc; }
                o
            };
            let m = 1u64 << logm;
            let mut h: HashMap<u64, u32> = HashMap::with_capacity(m as usize);
            let mut zc = [0u64; 9];
            for _ in 0..m {
                let mut x = [0u8; 8]; rng.fill(&mut x);
                let mut x2 = x; for i in 0..8 { x2[i] ^= a[i]; }
                let (y1, y2) = (sb(&x), sb(&x2));
                let mut d = [0u8; 8]; for i in 0..8 { d[i] = y1[i] ^ y2[i]; }
                zc[d.iter().filter(|&&b| b == 0).count()] += 1;
                *h.entry(u64::from_le_bytes(d)).or_default() += 1;
            }
            let mx = *h.values().max().unwrap();
            gmax = gmax.max(mx);
            for j in 0..9 { ztot[j] += zc[j]; }
            cases += m;
            println!("key {ki} r {r} face {f} in-weight {w} a {:02x?}: distinct out {} of {m}, max multiplicity {mx}, zero-byte hist {:?}", a, h.len(), &zc[..5]);
        }
    }
    println!("overall max multiplicity {gmax} (sampling floor 1 = 2^-{logm})");
    print!("zero bytes in 8-byte output diff, total {cases} pairs: observed vs random-expected:");
    for j in 0..5 { print!(" {j}:{}/{:.1}", ztot[j], exp_z(cases as f64, j)); } println!();
}

/// exact fixed-key DP of the face super box for 1-byte S2 input difference a at position j,
/// for the output difference d that the best single trail picks; reports clustering = exact / best trail.
fn superbox_exact(p: &Pub, keys: &[Key], nk: usize) {
    println!("# exact fixed-key DP of super box S2_r -> tie -> S_(r+1) (chord-staff output is a bijection of S-output diff, so it is dropped)");
    println!("# for each (key, r, j, a): best single trail b*, d* = argmax per box; exact DP(a->d*) = sum_b DP2(a,b) prod_i DP_S(M_ij b -> d*_i)");
    let mut worst_log = -1000f64; let mut worst_clu = 0f64; let mut sum_clu = 0f64; let mut n = 0u64;
    let mut hist_log = [0u64; 8];
    for ki in 0..nk {
        let k = &keys[ki];
        for r in 0..15 {
            let d2 = ddt(&k.r[r].s2); let ds = ddt(&k.r[r + 1].s);
            for j in 0..8 {
                for a in 1..256usize {
                    // best trail
                    let mut best = (0f64, 0usize, [0u8; 8]);
                    for b in 1..256usize {
                        let pb = d2[a * 256 + b] as f64 / 256.0; if pb == 0.0 { continue; }
                        let mut pr = pb; let mut dd = [0u8; 8];
                        for i in 0..8 { let e = p.m(p.chord[i][j], b as u8) as usize;
                            let (mut mv, mut mi) = (0u16, 0usize); for c in 1..256 { let v = ds[e * 256 + c]; if v > mv { mv = v; mi = c; } }
                            pr *= mv as f64 / 256.0; dd[i] = mi as u8; }
                        if pr > best.0 { best = (pr, b, dd); }
                    }
                    let dd = best.2;
                    let mut ex = 0f64;
                    for b in 1..256usize {
                        let pb = d2[a * 256 + b] as f64 / 256.0; if pb == 0.0 { continue; }
                        let mut pr = pb;
                        for i in 0..8 { let e = p.m(p.chord[i][j], b as u8) as usize; pr *= ds[e * 256 + dd[i] as usize] as f64 / 256.0; if pr == 0.0 { break; } }
                        ex += pr;
                    }
                    let clu = ex / best.0; let lg = ex.log2();
                    worst_log = worst_log.max(lg); worst_clu = worst_clu.max(clu); sum_clu += clu; n += 1;
                    let bin = ((-lg - 42.0).max(0.0) as usize).min(7); hist_log[bin] += 1;
                }
            }
        }
    }
    println!("cases {n}: max exact DP 2^{worst_log:.2}; clustering factor exact/best-trail: mean {:.4}, max {worst_clu:.3}", sum_clu / n as f64);
    println!("hist of -log2 DP binned from 42 (bin0 <=43): {:?}", hist_log);
}

// ---------- DL / Walsh probe ----------
fn walsh_max(cnt: &[u32; 256], n: f64) -> (f64, usize) {
    let mut f = [0f64; 256]; for i in 0..256 { f[i] = cnt[i] as f64; }
    let mut h = 1; while h < 256 { for i in (0..256).step_by(2 * h) { for j in i..i + h { let (x, y) = (f[j], f[j + h]); f[j] = x + y; f[j + h] = x - y; } } h *= 2; }
    let mut best = (0f64, 0usize); for m in 1..256 { let c = (f[m] / n).abs(); if c > best.0 { best = (c, m); } } best
}
fn dl_one(p: &Pub, k: &Key, delta: &[(usize, u8)], r_last: usize, st: usize, logn: u32, seed: u64, noise: bool) -> (f64, usize, usize) {
    let n = 1u64 << logn;
    let mut cnt = vec![[0u32; 256]; 128];
    let mut rng = Rng(seed);
    for _ in 0..n {
        let mut x = [0u8; 128]; rng.fill(&mut x);
        let mut x2 = x;
        if noise { rng.fill(&mut x2); } else { for &(q, v) in delta { x2[q] ^= v; } }
        let (y1, y2) = (enc_to(p, k, &x, r_last, st), enc_to(p, k, &x2, r_last, st));
        for i in 0..128 { cnt[i][(y1[i] ^ y2[i]) as usize] += 1; }
    }
    let mut best = (0f64, 0usize, 0usize);
    for i in 0..128 { let (c, m) = walsh_max(&cnt[i], n as f64); if c > best.0 { best = (c, i, m); } }
    (best.0 * (n as f64).sqrt(), best.1, best.2)
}
fn parse_delta(s: &str) -> Vec<(usize, u8)> { s.split(',').map(|t| { let mut it = t.split(':'); (it.next().unwrap().parse().unwrap(), u8::from_str_radix(it.next().unwrap(), 16).unwrap()) }).collect() }
fn dl(p: Arc<Pub>, keys: Vec<Key>, deltas: &str, r_last: usize, st: usize, logn: u32, nk: usize) {
    let keys = Arc::new(keys);
    let mut jobs = vec![];
    for ds in deltas.split('/') {
        let noise = ds == "noise";
        for ki in 0..nk { jobs.push((ds.to_string(), noise, ki)); }
    }
    let jobs = Arc::new(std::sync::Mutex::new(jobs.into_iter().enumerate().collect::<Vec<_>>()));
    let out = Arc::new(std::sync::Mutex::new(vec![]));
    let mut hs = vec![];
    for _ in 0..threads() {
        let (p, keys, jobs, out) = (p.clone(), keys.clone(), jobs.clone(), out.clone());
        hs.push(std::thread::spawn(move || loop {
            let j = { let mut g = jobs.lock().unwrap(); g.pop() };
            let Some((idx, (ds, noise, ki))) = j else { break };
            let delta = if noise { vec![] } else { parse_delta(&ds) };
            let seed = 0x5EED ^ (ki as u64).wrapping_mul(0x9E3779B97F4A7C15) ^ (idx as u64) << 40;
            let (z, b, m) = dl_one(&p, &keys[if noise { ki % keys.len() } else { ki }], &delta, r_last, st, logn, seed, noise);
            out.lock().unwrap().push((ds, ki, z, b, m));
        }));
    }
    for h in hs { h.join().unwrap(); }
    let mut o = out.lock().unwrap().clone();
    o.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut by: HashMap<String, Vec<f64>> = HashMap::new();
    for (ds, ki, z, b, m) in &o { println!("delta {ds} key {ki} round {} stage {st}: max z {z:.3} (byte {b} mask {m:02x})", r_last + 1); by.entry(ds.clone()).or_default().push(*z); }
    let mut ks: Vec<_> = by.keys().cloned().collect(); ks.sort();
    for d in ks { let mut v = by[&d].clone(); v.sort_by(|a, b| a.partial_cmp(b).unwrap()); let n = v.len();
        let mean = v.iter().sum::<f64>() / n as f64; let p75 = v[((0.75 * n as f64).ceil() as usize).max(1) - 1]; let p99 = v[((0.99 * n as f64).ceil() as usize).max(1) - 1];
        println!("SUMMARY delta {d} r {} st {st} lgN {logn} keys {n}: mean {mean:.3} P75 {p75:.3} P99 {p99:.3} max {:.3}", r_last + 1, v[n - 1]); }
}

// ---------- integral / cube sums ----------
fn integral(p: Arc<Pub>, keys: Vec<Key>, bits: Vec<usize>, rounds: usize, nk: usize, label: &str) {
    let n = bits.len();
    let keys = Arc::new(keys);
    for ki in 0..nk {
        let mut rng = Rng(0xC0BE ^ ki as u64 ^ (n as u64) << 32);
        let mut base = [0u8; 128]; rng.fill(&mut base);
        for &b in &bits { base[b / 8] &= !(1 << (b % 8)); }
        let nt = threads();
        let total = 1u64 << n;
        let mut hs = vec![];
        for t in 0..nt {
            let (p, keys, bits) = (p.clone(), keys.clone(), bits.clone());
            hs.push(std::thread::spawn(move || {
                let mut acc = vec![[0u8; 128]; rounds * NS];
                let mut v = t as u64;
                while v < total {
                    let mut x = base;
                    for (i, &b) in bits.iter().enumerate() { if (v >> i) & 1 == 1 { x[b / 8] |= 1 << (b % 8); } }
                    let mut g = x; let mut tr = [[0u8; 128]; NS];
                    for r in 0..rounds { round_tr(&p, &mut g, &keys[ki].r[r], r, &mut tr);
                        for s in 0..NS { let a = &mut acc[r * NS + s]; for i in 0..128 { a[i] ^= tr[s][i]; } } }
                    v += nt as u64;
                }
                acc
            }));
        }
        let mut acc = vec![[0u8; 128]; rounds * NS];
        for h in hs { let a = h.join().unwrap(); for q in 0..rounds * NS { for i in 0..128 { acc[q][i] ^= a[q][i]; } } }
        for r in 0..rounds {
            let mut line = format!("{label} dim {n} key {ki} round {}: zero-sum bytes per stage [rk S chord bridge trip bow SM cross S2 tie] =", r + 1);
            for s in 0..NS { let zb = acc[r * NS + s].iter().filter(|&&b| b == 0).count(); let zbit: u32 = acc[r * NS + s].iter().map(|b| 8 - b.count_ones()).sum(); line += &format!(" {zb}/{zbit}b"); }
            println!("{line}");
        }
    }
    println!("# random expectation: 0.5 zero-sum bytes of 128, 512 zero-sum bits of 1024 (format zeroBytes/zeroBits b)");
}

// ---------- subspace (affine span rank of a 1-byte or 2-byte set) ----------
fn rank_gf2(vs: &mut Vec<[u64; 16]>) -> usize {
    let mut rank = 0; let n = vs.len();
    for bit in 0..1024 { let (w, b) = (bit / 64, bit % 64);
        let mut piv = None; for i in rank..n { if (vs[i][w] >> b) & 1 == 1 { piv = Some(i); break; } }
        let Some(pi) = piv else { continue }; vs.swap(rank, pi); let pr = vs[rank];
        for i in 0..n { if i != rank && (vs[i][w] >> b) & 1 == 1 { for q in 0..16 { vs[i][q] ^= pr[q]; } } }
        rank += 1; if rank == n { break; } }
    rank
}
fn subspace(p: &Pub, keys: &[Key], nk: usize) {
    println!("# affine span dimension (GF(2) rank of S(x) xor S(x0)) of the set {{x0 with byte(s) varied}} at every stage of rounds 1-2");
    for ki in 0..nk { for (label, poss) in [("1byte b0", vec![0usize]), ("1byte b77", vec![77]), ("2byte b0,b1 (same face)", vec![0, 1]), ("2byte b0,b64 (two shells)", vec![0, 64])] {
        let mut rng = Rng(77 + ki as u64); let mut base = [0u8; 128]; rng.fill(&mut base);
        let cnt = 1usize << (8 * poss.len()); let cap = cnt.min(4096);
        let mut sets = vec![vec![]; 2 * NS];
        let mut ref_tr = vec![[0u8; 128]; 2 * NS];
        for v in 0..cap {
            let vv = if cnt > 4096 { (rng.next() as usize) % cnt } else { v };
            let mut x = base; for (i, &q) in poss.iter().enumerate() { x[q] = (vv >> (8 * i)) as u8; }
            let mut g = x; let mut tr = [[0u8; 128]; NS]; let mut all = vec![[0u8; 128]; 2 * NS];
            for r in 0..2 { round_tr(p, &mut g, &keys[ki].r[r], r, &mut tr); for s in 0..NS { all[r * NS + s] = tr[s]; } }
            if v == 0 { ref_tr = all.clone(); continue; }
            for q in 0..2 * NS { let mut w = [0u64; 16]; for i in 0..128 { w[i / 8] |= ((all[q][i] ^ ref_tr[q][i]) as u64) << (8 * (i % 8)); } sets[q].push(w); }
        }
        let mut line = format!("key {ki} {label} ({} points): rank r1[rk S chord bridge trip bow SM cross S2 tie] r2[...] =", cap);
        for q in 0..2 * NS { let mut s = sets[q].clone(); line += &format!(" {}", rank_gf2(&mut s)); }
        println!("{line}");
    } }
    println!("# max possible: 255 for 1 byte (256 points); min(cap-1,1024) for 2 bytes. Dimension 8/16 = trail survives (subspace preserved).");
}


// ---------- related-key / related-nonce outputs ----------
fn relkey(p: &Pub) {
    let ks = load_keys("/workspace/attacks_n4_mix1/data/relkeys.bin", 1000);
    println!("# {} schedules = {} related pairs (alternating seed-bit-flip / nonce-bit-flip); same plaintext under both keys", ks.len(), ks.len() / 2);
    let mut rng = Rng(0x8E1);
    for rounds in [1usize, 2, 3, 16] { for kind in 0..2 {
        let (mut sum, mut sq, mut mn, mut mx, mut n, mut zb) = (0f64, 0f64, 1024u32, 0u32, 0f64, 0u64);
        for pi in 0..ks.len() / 2 { if (pi % 2) != kind { continue; } let (a, b) = (&ks[2 * pi], &ks[2 * pi + 1]);
            for _ in 0..256 { let mut x = [0u8; 128]; rng.fill(&mut x);
                let (y1, y2) = (encrypt_rounds(p, a, &x, rounds), encrypt_rounds(p, b, &x, rounds));
                let w: u32 = (0..128).map(|i| (y1[i] ^ y2[i]).count_ones()).sum();
                zb += (0..128).filter(|&i| y1[i] == y2[i]).count() as u64;
                sum += w as f64; sq += (w as f64).powi(2); mn = mn.min(w); mx = mx.max(w); n += 1.0; } }
        let mean = sum / n; let sd = (sq / n - mean * mean).sqrt();
        println!("rounds {rounds} {}: {n} pts, output-diff Hamming weight mean {mean:.2} sd {sd:.2} min {mn} max {mx} (random 512 / 16.0); equal bytes {:.5} (random 0.00391)", if kind == 0 { "seed-flip" } else { "nonce-flip" }, zb as f64 / (n * 128.0));
    } }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (p, keys) = setup();
    match a.get(1).map(|s| s.as_str()).unwrap_or("") {
        "superbox" => superbox(&p, &keys, a[2].parse().unwrap(), a[3].parse().unwrap()),
        "superbox_exact" => superbox_exact(&p, &keys, a[2].parse().unwrap()),
        "dl" => dl(p, keys, &a[2], a[3].parse::<usize>().unwrap() - 1, a[4].parse().unwrap(), a[5].parse().unwrap(), a[6].parse().unwrap()),
        "integral_bytes" => { let poss: Vec<usize> = a[2].split(',').map(|s| s.parse().unwrap()).collect();
            let bits: Vec<usize> = poss.iter().flat_map(|&q| (0..8).map(move |b| 8 * q + b)).collect();
            integral(p, keys, bits, a[3].parse().unwrap(), a[4].parse().unwrap(), &format!("bytes[{}]", a[2])) }
        "cube_bits" => { let n: usize = a[2].parse().unwrap(); let mut rng = Rng(0xB175 ^ n as u64); let mut bits = vec![];
            while bits.len() < n { let b = (rng.next() % 1024) as usize; if !bits.contains(&b) { bits.push(b); } }
            integral(p, keys, bits, a[3].parse().unwrap(), a[4].parse().unwrap(), "randbits") }
        "relkey" => relkey(&p),
        "subspace" => subspace(&p, &keys, a[2].parse().unwrap()),
        "speed" => { let t = std::time::Instant::now(); let mut g = [1u8; 128]; for _ in 0..20000 { round_enc(&p, &mut g, &keys[0].r[0], 0, None); } println!("{:.2} us/round {}", t.elapsed().as_secs_f64() / 20000.0 * 1e6, g[0]); }
        _ => eprintln!("usage: n4atk superbox LOGM NK | superbox_exact NK | dl DELTAS R ST LOGN NK | integral_bytes P,Q R NK | cube_bits N R NK | subspace NK | speed"),
    }
}
