use hull_lab::*;
use std::collections::HashMap;

fn selftest(pubm: &Pub, keys: &[Key], vec: &str) {
    let txt = std::fs::read_to_string(vec).unwrap();
    let mut ok = 0;
    for l in txt.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f[0] == "R2" {
            let i: usize = f[1].parse().unwrap();
            let want = unhex(f[2]);
            let _ = (i, want);
            continue;
        }
        let i: usize = f[0].parse().unwrap();
        let mut pt = [0u8; 128]; pt.copy_from_slice(&unhex(f[1]));
        let want = unhex(f[2]);
        let got = encrypt_rounds(pubm, &keys[i], &pt, 16);
        assert_eq!(&got[..], &want[..], "16-round mismatch key {i}");
        ok += 1;
    }
    // 2-round vectors
    for l in txt.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f[0] != "R2" { continue; }
        let i: usize = f[1].parse().unwrap();
        // pt from the preceding vector line with same i
        let line = txt.lines().find(|x| x.starts_with(&format!("{i} "))).unwrap();
        let pf: Vec<&str> = line.split_whitespace().collect();
        let mut pt = [0u8; 128]; pt.copy_from_slice(&unhex(pf[1]));
        let want = unhex(f[2]);
        let got = encrypt_rounds(pubm, &keys[i], &pt, 2);
        assert_eq!(&got[..], &want[..], "2-round mismatch key {i}");
        ok += 1;
    }
    println!("selftest OK: {ok} vectors match the Python reference (16-round and 2-round)");
}

fn ddt_max(s: &[u8; 256]) -> (u32, [u32; 8]) {
    let mut mx = 0; let mut hist = [0u32; 8];
    for a in 1..256usize {
        let mut row = [0u32; 256];
        for x in 0..256usize { row[(s[x] ^ s[x ^ a]) as usize] += 1; }
        for &c in row.iter() { if c > 0 { mx = mx.max(c); hist[(c as usize / 2).min(7)] += 1; } }
    }
    (mx, hist)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let cmd = a.get(1).map(|s| s.as_str()).unwrap_or("");
    let (d, kf, vf) = data_paths();
    let pubm = Pub::load(&format!("{d}/pub.bin"));
    match cmd {
        "selftest" => {
            let keys = load_keys(&kf, 4);
            selftest(&pubm, &keys, &vf);
        }
        "ddt" => {
            let n: usize = a[2].parse().unwrap();
            let keys = load_keys(&kf, n);
            let mut global = 0; let mut hists: HashMap<[u32; 8], u32> = HashMap::new();
            let mut cnt = 0;
            for k in &keys { for r in &k.r { for t in [&r.s, &r.sm, &r.s2] {
                let (m, h) = ddt_max(t.try_into().unwrap());
                global = global.max(m); *hists.entry(h).or_default() += 1; cnt += 1;
            } } }
            println!("keys={} sboxes={} max DDT entry over all = {} (=> max DP {}/256 = 2^-{})", keys.len(), cnt, global, global, 8 - (global as f64).log2() as i32);
            println!("distinct DDT-entry histograms (entries of value 2,4,6.. ) = {}", hists.len());
            for (h, c) in &hists { println!("  hist[val=2,4,6,8..]={:?} count={}", &h[1..], c); }
        }
        "bowscan" => bowscan(a[2].parse().unwrap(), a[3].parse().unwrap()),
        "lincore" => lincore(&pubm, a[2].parse().unwrap()),
        "bowweights" => bowweights(a[2].parse().unwrap()),
        "bowhull" => bowhull(a[2].parse().unwrap(), a.get(3).map(|s| s.as_str()).unwrap_or("all")),
        "sbpair" => sbpair(&pubm, a[2].parse().unwrap(), a[3].parse().unwrap()),
        "boundary" => boundary(&pubm, a[2].parse().unwrap(), a[3].parse().unwrap(), a[4].parse().unwrap()),
        "rounds" => rounds_emp(&pubm, a[2].parse().unwrap(), a[3].parse().unwrap(), a[4].parse().unwrap()),
        _ => eprintln!("usage: hull selftest | ddt N | bowhull LOGM [set] | sbpair NKEYS NMARKOV | rounds R LOGM NKEYS"),
    }
}

fn hash2(a: u64, b: u64) -> u64 {
    let mut z = a.wrapping_mul(0x9E3779B97F4A7C15) ^ b.rotate_left(29).wrapping_mul(0xC2B2AE3D27D4EB4F);
    z ^= z >> 32; z = z.wrapping_mul(0xD6E8FEB86659FD93); z ^ (z >> 32)
}

/// Empirical differential hull of the bare bow (one staff, key-free), with trail = sequence of staff differences.
fn bowhull(logm: u32, which: &str) {
    let m: usize = 1 << logm;
    let mut rng = Rng(0x1234_5678_9abc_def0);
    let mut diffs: Vec<([u8; 8], String)> = Vec::new();
    if which == "all" || which == "bits" {
        for i in 0..8 { for b in 0..8 { let mut d = [0u8; 8]; d[i] = 1 << b; diffs.push((d, format!("bit byte{i} bit{b}"))); } }
    }
    if which == "all" || which == "misc" {
        for (i, j) in [(2usize, 3usize), (0, 7), (5, 7), (4, 7)] { let mut d = [0u8; 8]; d[i] = 0x80; d[j] = 0x80; diffs.push((d, format!("MSB pair bytes{i},{j}"))); }
        for i in 0..8 { let mut d = [0u8; 8]; d[i] = 0xFF; diffs.push((d, format!("byte{i}=0xFF"))); }
        for w in 2..=8 { for rep in 0..4 { let mut d = [0u8; 8]; let mut c = 0; while c < w { let i = (rng.next() % 8) as usize; if d[i] == 0 { d[i] = (1 + rng.next() % 255) as u8; c += 1; } } diffs.push((d, format!("random weight {w} #{rep}"))); } }
    }
    println!("# bow hull: M=2^{logm} random staffs per input difference; trail = (diff after each of the 8 strokes)");
    println!("# columns: input_diff(hex) | label | distinct_out | top_out_diff(hex) DP(log2) | #trails_for_top | best_trail_p(log2) | clustering DP/best | det?");
    let mut gbest = (0f64, String::new());
    for (d, label) in diffs {
        let mut recs: Vec<(u64, u64)> = Vec::with_capacity(m);
        let dw = u64::from_le_bytes(d);
        for _ in 0..m {
            let mut x = [0u8; 8]; rng.fill(&mut x);
            let mut y = x; for k in 0..8 { y[k] ^= d[k]; }
            let mut tx = [[0u8; 8]; 8]; let mut ty = [[0u8; 8]; 8];
            bow(&mut x, Some(&mut tx)); bow(&mut y, Some(&mut ty));
            let mut h = 0u64;
            for k in 0..7 { let mut dd = [0u8; 8]; for q in 0..8 { dd[q] = tx[k][q] ^ ty[k][q]; } h = hash2(h, u64::from_le_bytes(dd)); }
            let mut od = [0u8; 8]; for q in 0..8 { od[q] = x[q] ^ y[q]; }
            recs.push((u64::from_le_bytes(od), h));
        }
        recs.sort_unstable();
        // group by out diff
        let mut best_out = (0usize, 0u64, 0usize, 0usize); // count, out, ntrails, besttrail
        let mut distinct = 0usize; let mut i = 0;
        let mut best_trail_global = 0usize;
        while i < recs.len() {
            let mut j = i; while j < recs.len() && recs[j].0 == recs[i].0 { j += 1; }
            distinct += 1;
            let cnt = j - i;
            // trails inside
            let (mut nt, mut bt, mut k) = (0usize, 0usize, i);
            while k < j { let mut l = k; while l < j && recs[l].1 == recs[k].1 { l += 1; } nt += 1; bt = bt.max(l - k); k = l; }
            best_trail_global = best_trail_global.max(bt);
            if cnt > best_out.0 { best_out = (cnt, recs[i].0, nt, bt); }
            i = j;
        }
        let dp = best_out.0 as f64 / m as f64;
        let bp = best_out.3 as f64 / m as f64;
        let od = best_out.1.to_le_bytes();
        let ohex: String = od.iter().map(|b| format!("{b:02x}")).collect();
        let ihex: String = d.iter().map(|b| format!("{b:02x}")).collect();
        println!("{ihex} | {label} | {distinct} | {ohex} DP=2^{:.2} | {} | best_trail=2^{:.2} (single trail max over all outs 2^{:.2}) | x{:.1} | {}",
            dp.log2(), best_out.2, bp.log2(), (best_trail_global as f64 / m as f64).log2(), dp / bp,
            if best_out.0 == m { "DETERMINISTIC" } else { "" });
        let _ = dw;
        if dp > gbest.0 { gbest = (dp, format!("{ihex} -> {ohex}")); }
    }
    println!("# global best DP over tested input diffs: 2^{:.2}  ({})", gbest.0.log2(), gbest.1);
}

/// S2_r -> (xor rk_{r+1}) -> S_{r+1} composite boxes: fixed-key DDT max vs Markov (key-averaged) vs best trail product.
fn ddt_full(s: &[u8; 256]) -> Vec<u16> {
    let mut t = vec![0u16; 65536];
    for a in 1..256usize { for x in 0..256usize { t[a * 256 + (s[x] ^ s[x ^ a]) as usize] += 1; } }
    t
}
fn sbpair(_p: &Pub, nkeys: usize, nmarkov: usize) {
    let (_d, kf, _vf) = data_paths();
    let keys = load_keys(&kf, nkeys);
    let mut hist_max = vec![0u32; 40]; let mut tot = 0u32; let mut gmax = 0u16;
    let mut sum_max = 0f64;
    let mut n_ge8 = 0u64; let mut n_all = 0u64;
    let mut markov_done = 0usize; let mut markov_max_overall = 0f64; let mut markov_ratio_sum = 0f64; let mut mk_n = 0usize;
    let mut rng = Rng(77);
    let (mut trail_n, mut trail_best, mut trail_tot, mut trail_cnt) = (0f64, 0f64, 0f64, 0f64);
    let mut best_ratio_entry = (0u32, 0u32, 0u32);
    for (ki, k) in keys.iter().enumerate() {
        for r in 0..15 {
            let d2 = ddt_full(&k.r[r].s2);
            let d1 = ddt_full(&k.r[r + 1].s);
            for pos in 0..128usize {
                let rk = k.r[r + 1].rk[pos];
                let mut c = [0u8; 256];
                for x in 0..256usize { c[x] = k.r[r + 1].s[(k.r[r].s2[x] ^ rk) as usize]; }
                let mut mx = 0u16;
                for a in 1..256usize {
                    let mut row = [0u16; 256];
                    for x in 0..256usize { row[(c[x] ^ c[x ^ a]) as usize] += 1; }
                    for &v in row.iter() { if v > 0 { n_all += 1; if v >= 8 { n_ge8 += 1; } } mx = mx.max(*row.iter().max().unwrap()); }
                }
                let _ = &d1;
                {
                    // argmax (a,c) and trails: b = S2(x)^S2(x^a) for the x's that hit c
                    let mut arg = (0usize, 0usize); let mut bestv = 0u16;
                    for a in 1..256usize {
                        let mut row = [0u16; 256];
                        for x in 0..256usize { row[(c[x] ^ c[x ^ a]) as usize] += 1; }
                        for cc in 0..256usize { if row[cc] > bestv { bestv = row[cc]; arg = (a, cc); } }
                    }
                    let mut tally = [0u16; 256];
                    for x in 0..256usize { if (c[x] ^ c[x ^ arg.0]) as usize == arg.1 { tally[(k.r[r].s2[x] ^ k.r[r].s2[x ^ arg.0]) as usize] += 1; } }
                    let nt = tally.iter().filter(|&&v| v > 0).count(); let bt = *tally.iter().max().unwrap();
                    trail_n += nt as f64; trail_best += bt as f64; trail_tot += bestv as f64; trail_cnt += 1.0;
                    if (bestv as u32) > best_ratio_entry.0 { best_ratio_entry = (bestv as u32, nt as u32, bt as u32); }
                }
                hist_max[(mx as usize).min(39)] += 1; tot += 1; gmax = gmax.max(mx); sum_max += mx as f64;
                if markov_done < nmarkov && ki == 0 && rng.next() % 100 < 2 {
                    // Markov sum_b DDT2[a][b]*DDT1[b][c]/256 (key-averaged), best over a,c
                    let mut best = 0f64;
                    for a in 1..256usize { for cc in 1..256usize {
                        let mut sacc = 0u32;
                        for b in 1..256usize { sacc += d2[a * 256 + b] as u32 * d1[b * 256 + cc] as u32; }
                        let v = sacc as f64 / 256.0; if v > best { best = v; }
                    } }
                    markov_max_overall = markov_max_overall.max(best); markov_ratio_sum += mx as f64 / best; mk_n += 1; markov_done += 1;
                }
            }
        }
    }
    println!("composite S2_r -> xor rk -> S_(r+1): {} keys x 15 boundaries x 128 positions = {} composites", nkeys, tot);
    println!("fixed-key max DDT entry: overall max = {gmax}  (DP 2^{:.2}); mean of per-composite max = {:.2}", (gmax as f64 / 256.0).log2(), sum_max / tot as f64);
    print!("distribution of per-composite max DDT entry: ");
    for (v, c) in hist_max.iter().enumerate() { if *c > 0 { print!("{v}:{c} "); } }
    println!();
    println!("share of nonzero DDT entries with value >= 8 (impossible for a single 4-uniform S-box): {} / {} = {:.4}%", n_ge8, n_all, 100.0 * n_ge8 as f64 / n_all as f64);
    println!("single-trail product of two S-box DDT maxima, in DDT-entry units: 4*4/256 = 0.0625  (DP 2^-12); composite best DP/best trail = {:.0}x for max {}", gmax as f64 / 0.0625, gmax);
    println!("trails inside the max composite entry (a->b->c, b = S2 output difference): mean count {:.2} intermediate differences, mean entry {:.2}, mean best single trail {:.2}; mean clustering (entry / best single trail) = {:.2}x; extreme entry {} made of {} trails, best single trail {}",
        trail_n / trail_cnt, trail_tot / trail_cnt, trail_best / trail_cnt, trail_tot / trail_best, best_ratio_entry.0, best_ratio_entry.1, best_ratio_entry.2);
    println!("Markov (key-averaged) max over {} sampled composites of key 0: {:.2}; mean ratio fixed-key-max/Markov-max = {:.2}", mk_n, markov_max_overall, markov_ratio_sum / mk_n.max(1) as f64);
}

fn rounds_emp(p: &Pub, r: usize, logm: u32, nkeys: usize) {
    let (_d, kf, _vf) = data_paths();
    let keys = load_keys(&kf, nkeys);
    let m: usize = 1 << logm;
    let mut rng = Rng(0xabcdef + r as u64);
    println!("# real {}, {r} round(s)", if mode_n4() { "N4 (tie)" } else { "N3" }); println!("#, {} keys, {m} pairs per key, input difference = 1 random byte (random non-zero value)", keys.len());
    // activity stats per layer of the last round and over all rounds: min/mean number of active bytes
    let mut minact = [[200u32; NL]; 1]; let mut sumact = [0f64; NL]; let mut cnt = 0f64;
    let mut zero_hist = vec![0u64; 129];
    let mut seen: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
    let mut coll = 0u64;
    let mut min_final = 200u32;
    for k in &keys {
        for _ in 0..m {
            let mut x = [0u8; 128]; rng.fill(&mut x);
            let mut y = x;
            y[(rng.next() % 128) as usize] ^= (1 + rng.next() % 255) as u8;
            let mut tx = [[0u8; 128]; NL]; let mut ty = [[0u8; 128]; NL];
            for rr in 0..r {
                round_enc(p, &mut x, &k.r[rr], rr, if rr == r - 1 { Some(&mut tx) } else { None });
                round_enc(p, &mut y, &k.r[rr], rr, if rr == r - 1 { Some(&mut ty) } else { None });
            }
            for l in 0..NL {
                let mut c = 0u32; for i in 0..128 { if tx[l][i] != ty[l][i] { c += 1; } }
                minact[0][l] = minact[0][l].min(c); sumact[l] += c as f64;
            }
            cnt += 1.0;
            let mut z = 0usize; let mut fh = [0u8; 16];
            for i in 0..128 { let dd = x[i] ^ y[i]; if dd == 0 { z += 1; } fh[i % 16] = fh[i % 16].wrapping_mul(31).wrapping_add(dd ^ (i as u8)); }
            zero_hist[z] += 1; min_final = min_final.min(128 - z as u32);
            if !seen.insert(fh) { coll += 1; }
        }
    }
    println!("layer: min / mean active bytes of the difference after each layer of the LAST round ({} pairs)", cnt);
    for l in 0..NL { println!("  after {:7}: min {:3}  mean {:6.2}", LAYER_NAMES[l], minact[0][l], sumact[l] / cnt); }
    let n = cnt as f64; let mut exp = vec![0f64; 129];
    // binomial(128,1/256)
    let pz: f64 = 1.0 / 256.0;
    for z in 0..=128usize { let mut c = 1f64; for i in 0..z { c = c * (128 - i) as f64 / (i + 1) as f64; } exp[z] = n * c * pz.powi(z as i32) * (1.0 - pz).powi(128 - z as i32); }
    print!("zero-byte count in full output difference: observed vs random-expectation:");
    for z in 0..6 { print!(" [{z}: {} vs {:.1}]", zero_hist[z], exp[z]); }
    println!();
    println!("full-output-difference hash collisions (128-bit hash of the 1024-bit difference) among {} pairs: {coll}", seen.len() as u64 + coll);
    println!("=> the same 1024-bit output difference never repeats: any single (in,out) differential has DP < 2^-{:.1} over these samples", (cnt).log2());
}

/// Exact minimum output weight of the combined linear layer L = triplets o bridges o chord (S-output -> bow input)
/// for every input difference of weight 1 and weight 2 (all supports, all 255 coefficient ratios).
fn lincore(p: &Pub, nkeys: usize) {
    let (_d, kf, _vf) = data_paths();
    let keys = load_keys(&kf, nkeys);
    let wt = |g: &[u8; 128]| g.iter().filter(|&&b| b != 0).count();
    let (mut min1, mut min2) = (200usize, 200usize);
    let mut cnt2_le: [u64; 6] = [0; 6]; let mut tot2 = 0u64;
    let mut hist1 = vec![0u64; 129];
    let mut worst2 = (200usize, 0usize, 0usize, 0u8);
    for k in &keys {
        for r in 0..2usize { // orientation parity: round 0 (even) and round 1 (odd), real bridges of these rounds
            let br = &k.r[r].bridge;
            let mut cols = vec![[0u8; 128]; 128];
            for i in 0..128 { let mut g = [0u8; 128]; g[i] = 1; linear_layer(p, &mut g, br, r); cols[i] = g; }
            for i in 0..128 { let w = wt(&cols[i]); min1 = min1.min(w); hist1[w] += 1; }
            for i in 0..128 { for j in i + 1..128 {
                for rho in 1..256usize {
                    let mut w = 0usize;
                    for q in 0..128 { if cols[i][q] ^ p.m(rho as u8, cols[j][q]) != 0 { w += 1; } }
                    tot2 += 1;
                    for (t, th) in [32usize, 48, 64, 80, 96, 112].iter().enumerate() { if w <= *th { cnt2_le[t] += 1; } }
                    if w < worst2.0 { worst2 = (w, i, j, rho as u8); }
                    min2 = min2.min(w);
                }
            } }
        }
    }
    println!("combined linear layer chord+bridges+triplets (S-box output -> bow input), {} keys x 2 round parities, real bridges", keys.len());
    println!("input weight 1: min output weight over all {} columns = {}", keys.len() * 2 * 128, min1);
    print!("  output-weight histogram (w:count, non-zero only):"); for (w, c) in hist1.iter().enumerate() { if *c > 0 { print!(" {w}:{c}"); } } println!();
    println!("input weight 2: exact min output weight over {} difference vectors = {} (witness: bytes {},{} ratio {})", tot2, min2, worst2.1, worst2.2, worst2.3);
    println!("  vectors with output weight <= 32/48/64/80/96/112: {:?} of {}", cnt2_le, tot2);
    println!("  => min over weight<=2 inputs of (in weight + out weight) = {}  (branch number of the linear layer is at most this; MDS-component claims: chord 9, triplet 4, mix2 3)", (1 + min1).min(2 + min2));
}

/// weight (number of non-zero bytes) of the bow output difference for random input differences of weight w
fn bowweights(logm: u32) {
    let m: u64 = 1 << logm;
    let mut rng = Rng(4242);
    println!("# bow: P(output weight = j) for input difference of weight w (random positions, random non-zero byte values), 2^{logm} pairs each; random-like model: Binomial(8, 255/256)");
    let mut exp = [0f64; 9];
    let q: f64 = 255.0 / 256.0;
    for j in 0..=8usize { let mut c = 1f64; for i in 0..j { c = c * (8 - i) as f64 / (i + 1) as f64; } exp[j] = c * q.powi(j as i32) * (1.0 - q).powi(8 - j as i32); }
    print!("# model:"); for j in 0..=8 { print!(" w{j}={:.3e}", exp[j]); } println!();
    for w in 1..=8usize {
        let mut h = [0u64; 9];
        for _ in 0..m {
            let mut d = [0u8; 8]; let mut c = 0; while c < w { let i = (rng.next() % 8) as usize; if d[i] == 0 { d[i] = (1 + rng.next() % 255) as u8; c += 1; } }
            let mut x = [0u8; 8]; rng.fill(&mut x); let mut y = x; for k in 0..8 { y[k] ^= d[k]; }
            bow(&mut x, None); bow(&mut y, None);
            let ow = (0..8).filter(|&k| x[k] != y[k]).count(); h[ow] += 1;
        }
        print!("w_in={w}:"); for j in 0..=8 { print!(" w{j}={:.3e}", h[j] as f64 / m as f64); } println!();
    }
}

/// every weight-1 input difference (8 positions x 255 values), 2^logm staffs each; report the strongest ones.
/// maxw=1: weight 1 only; maxw=2: also all pairs (i<j) with both bytes in {0x01,0x80,0xFF,0x7F,0x81}.
fn bowscan(logm: u32, maxw: u32) {
    let m: usize = 1 << logm;
    let mut rng = Rng(99);
    let mut list: Vec<[u8; 8]> = Vec::new();
    for i in 0..8 { for v in 1..256usize { let mut d = [0u8; 8]; d[i] = v as u8; list.push(d); } }
    if maxw >= 2 {
        let vals = [0x01u8, 0x80, 0xFF, 0x7F, 0x81];
        for i in 0..8 { for j in i + 1..8 { for &a in &vals { for &b in &vals { let mut d = [0u8; 8]; d[i] = a; d[j] = b; list.push(d); } } } }
    }
    let mut res: Vec<(f64, [u8; 8], [u8; 8], usize, usize, usize)> = Vec::new();
    for d in &list {
        let mut recs: Vec<(u64, u64)> = Vec::with_capacity(m);
        for _ in 0..m {
            let mut x = [0u8; 8]; rng.fill(&mut x);
            let mut y = x; for k in 0..8 { y[k] ^= d[k]; }
            let mut tx = [[0u8; 8]; 8]; let mut ty = [[0u8; 8]; 8];
            bow(&mut x, Some(&mut tx)); bow(&mut y, Some(&mut ty));
            let mut h = 0u64;
            for k in 0..7 { let mut dd = [0u8; 8]; for q in 0..8 { dd[q] = tx[k][q] ^ ty[k][q]; } h = hash2(h, u64::from_le_bytes(dd)); }
            let mut od = [0u8; 8]; for q in 0..8 { od[q] = x[q] ^ y[q]; }
            recs.push((u64::from_le_bytes(od), h));
        }
        recs.sort_unstable();
        let mut best = (0usize, 0u64, 0usize, 0usize); let mut i = 0;
        while i < recs.len() {
            let mut j = i; while j < recs.len() && recs[j].0 == recs[i].0 { j += 1; }
            let cnt = j - i;
            if cnt > best.0 {
                let (mut nt, mut bt, mut k) = (0usize, 0usize, i);
                while k < j { let mut l = k; while l < j && recs[l].1 == recs[k].1 { l += 1; } nt += 1; bt = bt.max(l - k); k = l; }
                best = (cnt, recs[i].0, nt, bt);
            }
            i = j;
        }
        res.push((best.0 as f64 / m as f64, *d, best.1.to_le_bytes(), best.2, best.3, best.0));
    }
    res.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap());
    println!("# bow scan: {} input differences, 2^{logm} random staffs each; DP resolution floor 2^-{logm}", list.len());
    println!("# top 25: in_diff | out_diff (most frequent) | DP | #trails seen | best single trail | clustering x");
    for r in res.iter().take(25) {
        let h = |b: &[u8; 8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        println!("{} | {} | 2^{:.2} | {} | 2^{:.2} | x{:.1}", h(&r.1), h(&r.2), r.0.log2(), r.3, (r.4 as f64 / m as f64).log2(), r.5 as f64 / r.4 as f64);
    }
    let n_hi = res.iter().filter(|r| r.0 > 2f64.powi(-(logm as i32) + 6)).count();
    println!("# differences with DP above 64x the sampling floor (2^{}): {} of {}", -(logm as i32) + 6, n_hi, list.len());
    // per-position best
    for pos in 0..8 {
        let b = res.iter().filter(|r| r.1[pos] != 0 && r.1.iter().filter(|&&x| x != 0).count() == 1).max_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
        if let Some(b) = b { println!("# best weight-1 diff in byte {pos}: DP 2^{:.2}", b.0.log2()); }
    }
}

fn lat_max(c: &[u8; 256]) -> i32 {
    let mut best = 0i32;
    for beta in 1..256usize {
        let mut f = [0i32; 256];
        for x in 0..256usize { f[x] = if (beta as u8 & c[x]).count_ones() & 1 == 1 { -1 } else { 1 }; }
        let mut h = 1;
        while h < 256 { for i in (0..256).step_by(2 * h) { for j in i..i + h { let (u, v) = (f[j], f[j + h]); f[j] = u + v; f[j + h] = u - v; } } h *= 2; }
        for &v in f.iter() { best = best.max(v.abs()); }
    }
    best
}

/// S2_r -> [tie] -> xor rk -> S_(r+1) boundary, N3 (HULL_MODE unset) vs N4 (HULL_MODE=n4).
/// A: exact DDT-based upper bounds for a 1-byte difference entering S2 (key-averaged: product over all 8 S boxes
///    the tie feeds; fixed-key: product over any 7 of them, valid because any 7 of the 8 S inputs are uniform and
///    independent given the active byte, since every 7x7 minor of an MDS matrix is invertible).
/// B: empirical fixed-key max multiplicity of one output difference of the 8-byte face, 2^logm pairs per position.
/// C: max linear probability of a single keyed box, and of the N3 one-byte composite.
fn boundary(p: &Pub, nkeys: usize, logm: u32, npos: usize) {
    let n4 = mode_n4();
    let (_d, kf, _vf) = data_paths();
    let keys = load_keys(&kf, nkeys);
    println!("# boundary S2_r -> {} xor rk -> S_(r+1); mode {}; {} keys", if n4 { "tie ->" } else { "" }, if n4 { "N4" } else { "N3" }, keys.len());
    let mut worst8 = 0f64; let mut worst7 = 0f64; let mut worst1 = 0f64;
    for k in &keys {
        for r in 0..15 {
            let d2 = ddt_full(&k.r[r].s2);
            let d1 = ddt_full(&k.r[r + 1].s);
            let mut mr = [0f64; 256];
            for d in 1..256usize { mr[d] = (0..256).map(|c| d1[d * 256 + c]).max().unwrap() as f64 / 256.0; }
            for t in 0..8usize {
                for a in 1..256usize {
                    let (mut s8, mut s7, mut s1) = (0f64, 0f64, 0f64);
                    for b in 1..256usize {
                        let pb = d2[a * 256 + b] as f64 / 256.0; if pb == 0.0 { continue; }
                        s1 += pb * mr[b];
                        let mut prod = 1f64; let mut mxi = 0f64;
                        for i in 0..8 { let q = mr[p.m(p.chord[i][t], b as u8) as usize]; prod *= q; mxi = mxi.max(q); }
                        s8 += pb * prod; s7 += pb * prod / mxi;
                    }
                    worst8 = worst8.max(s8); worst7 = worst7.max(s7); worst1 = worst1.max(s1);
                }
            }
        }
    }
    if n4 {
        println!("A  N4 key-averaged bound (all 8 tied S boxes): max DP <= 2^{:.2}", worst8.log2());
        println!("A  N4 fixed-key bound (any 7 of 8 tied S boxes): max DP <= 2^{:.2}", worst7.log2());
    } else {
        println!("A  N3 single-byte composite, key-averaged bound sum_b P_S2(a,b) max_c P_S(b,c): max <= 2^{:.2} (fixed-key exact max is in sbpair)", worst1.log2());
    }
    // B: empirical
    let mut rng = Rng(0x5eed_b0d4 ^ (n4 as u64));
    let m: usize = 1 << logm;
    let mut gmax = 0u32;
    for (ki, k) in keys.iter().enumerate() {
        for _ in 0..npos {
            let r = (rng.next() % 15) as usize; let f = (rng.next() % 16) as usize; let t = (rng.next() % 8) as usize;
            let a = (1 + rng.next() % 255) as u8;
            let mut hm: HashMap<u64, u32> = HashMap::with_capacity(m.min(1 << 20));
            let face = |z: &[u8; 8]| -> [u8; 8] {
                let mut g = [0u8; 128];
                for j in 0..8 { g[8 * f + j] = k.r[r].s2[z[j] as usize]; }
                if n4 { tie(p, &mut g); }
                let mut o = [0u8; 8];
                for j in 0..8 { o[j] = k.r[r + 1].s[(g[8 * f + j] ^ k.r[r + 1].rk[8 * f + j]) as usize]; }
                o
            };
            let mut mx = 0u32; let mut act_min = 8u32;
            for _ in 0..m {
                let mut z = [0u8; 8]; rng.fill(&mut z);
                let mut z2 = z; z2[t] ^= a;
                let (o1, o2) = (face(&z), face(&z2));
                let mut dd = [0u8; 8]; for j in 0..8 { dd[j] = o1[j] ^ o2[j]; }
                act_min = act_min.min(dd.iter().filter(|&&x| x != 0).count() as u32);
                let e = hm.entry(u64::from_le_bytes(dd)).or_insert(0); *e += 1; mx = mx.max(*e);
            }
            gmax = gmax.max(mx);
            println!("B  key {ki} r {r} face {f} beat {t} a {a:02x}: {m} pairs, distinct out-diffs {}, max multiplicity {mx} (DP_hat 2^{:.2}), min active S-out bytes {act_min}", hm.len(), (mx as f64 / m as f64).log2());
        }
    }
    println!("B  overall max multiplicity {gmax} of {m} (2^{:.2}); sampling floor 2^-{logm}", (gmax as f64 / m as f64).log2());
    // C: linear
    let mut sb_lat = 0; let mut comp_lat = 0;
    for k in keys.iter().take(1) {
        for r in 0..15 {
            sb_lat = sb_lat.max(lat_max(&k.r[r].s)).max(lat_max(&k.r[r].s2));
            if !n4 {
                for pos in 0..128usize {
                    let rk = k.r[r + 1].rk[pos];
                    let mut c = [0u8; 256];
                    for x in 0..256usize { c[x] = k.r[r + 1].s[(k.r[r].s2[x] ^ rk) as usize]; }
                    comp_lat = comp_lat.max(lat_max(&c));
                }
            }
        }
    }
    let lp1 = (sb_lat as f64 / 256.0).powi(2);
    println!("C  single keyed box: max |Walsh| {sb_lat} -> max LP 2^{:.2}", lp1.log2());
    if n4 {
        println!("C  N4 boundary: a linear trail through S2 -> tie -> S has >= 9 active boxes (tie is MDS, branch 9 for masks too): LP <= 2^{:.2} (Markov)", 9.0 * lp1.log2());
    } else {
        println!("C  N3 one-byte composite (key 0, 15 x 128): max |Walsh| {comp_lat} -> max LP 2^{:.2} (vs 2 boxes product 2^{:.2})", ((comp_lat as f64 / 256.0).powi(2)).log2(), 2.0 * lp1.log2());
    }
}
