//! attacks_n4_mix1 witness tests (N4-mix table reference, HULL_MODE=n4). Run: cargo test --release --test n4_witness
use hull_lab::*;

fn setup() -> (Pub, Vec<Key>) {
    std::env::set_var("HULL_MODE", "n4");
    let (d, kf, _) = data_paths();
    (Pub::load(&format!("{d}/pub.bin")), load_keys(&kf, 8))
}
fn ddt(s: &[u8; 256]) -> Vec<u16> { let mut t = vec![0u16; 65536]; for a in 0..256 { for x in 0..256 { t[a * 256 + (s[x] ^ s[x ^ a]) as usize] += 1; } } t }
/// state after the given trace stage of round 1 (0 rk .. 8 S2), or end of round (9)
fn r1(p: &Pub, k: &Key, x: &[u8; 128], st: usize) -> [u8; 128] {
    let mut g = *x; let mut tr = [[0u8; 128]; NL];
    round_enc(p, &mut g, &k.r[0], 0, Some(&mut tr));
    if st == 9 { g } else { tr[st] }
}

/// I1 (Info): the face super box S2 -> tie -> S has no hull clustering: exact DP / best trail <= 1.05, DP <= 2^-50.
#[test]
fn superbox_no_clustering() {
    let (p, keys) = setup();
    for k in keys.iter().take(2) { for r in [0usize, 7] {
        let (d2, ds) = (ddt(&k.r[r].s2), ddt(&k.r[r + 1].s));
        for j in [0usize, 5] { for a in [1usize, 0x80, 0xc3] {
            let mut best = (0f64, [0u8; 8]);
            for b in 1..256usize { let pb = d2[a * 256 + b] as f64 / 256.0; if pb == 0.0 { continue; }
                let mut pr = pb; let mut dd = [0u8; 8];
                for i in 0..8 { let e = p.m(p.chord[i][j], b as u8) as usize; let (mut mv, mut mi) = (0, 0); for c in 1..256 { if ds[e * 256 + c] > mv { mv = ds[e * 256 + c]; mi = c; } } pr *= mv as f64 / 256.0; dd[i] = mi as u8; }
                if pr > best.0 { best = (pr, dd); } }
            let mut ex = 0f64;
            for b in 1..256usize { let mut pr = d2[a * 256 + b] as f64 / 256.0; for i in 0..8 { if pr == 0.0 { break; } let e = p.m(p.chord[i][j], b as u8) as usize; pr *= ds[e * 256 + best.1[i] as usize] as f64 / 256.0; } ex += pr; }
            assert!(ex <= 2f64.powi(-50), "super box DP too high");
            assert!(ex / best.0 <= 1.05, "clustering {}", ex / best.0);
        } }
    } }
}

/// I2 (Info): mid-round-1 integral: all 2^16 values of bytes 0 and 8 (beat 0 of faces 0,1) give >= 60 balanced bytes after
/// the bow and SM, and the property is gone at the end of round 1 (<= 6 zero-sum bytes, random ~0.5).
#[test]
fn integral_mid_round_only() {
    let (p, keys) = setup();
    let mut rng = Rng(3); let mut base = [0u8; 128]; rng.fill(&mut base);
    let (mut s5, mut s6, mut s9) = ([0u8; 128], [0u8; 128], [0u8; 128]);
    for v in 0..65536usize {
        let mut x = base; x[0] = v as u8; x[8] = (v >> 8) as u8;
        let (a, b, c) = (r1(&p, &keys[0], &x, 5), r1(&p, &keys[0], &x, 6), r1(&p, &keys[0], &x, 9));
        for i in 0..128 { s5[i] ^= a[i]; s6[i] ^= b[i]; s9[i] ^= c[i]; }
    }
    let z = |s: &[u8; 128]| s.iter().filter(|&&b| b == 0).count();
    assert!(z(&s5) >= 60 && z(&s6) >= 60, "mid-round balance {} {}", z(&s5), z(&s6));
    assert!(z(&s9) <= 6, "end-of-round balance {}", z(&s9));
}

/// I3 (Info): 1-byte affine set stays 8-dim through S/chord/bridges/triplets and becomes full (255) at the bow.
#[test]
fn subspace_dies_at_bow() {
    let (p, keys) = setup();
    let rank = |vs: Vec<[u8; 128]>| -> usize { let mut rows: Vec<u128> = vec![]; let _ = &mut rows;
        let mut m: Vec<Vec<u8>> = vs.into_iter().map(|v| v.to_vec()).collect(); let mut r = 0;
        for bit in 0..1024 { let (by, bi) = (bit / 8, bit % 8);
            let Some(pi) = (r..m.len()).find(|&i| (m[i][by] >> bi) & 1 == 1) else { continue }; m.swap(r, pi); let pr = m[r].clone();
            for i in 0..m.len() { if i != r && (m[i][by] >> bi) & 1 == 1 { for q in 0..128 { m[i][q] ^= pr[q]; } } } r += 1; } r };
    let mut rng = Rng(9); let mut base = [0u8; 128]; rng.fill(&mut base);
    for (st, want) in [(4usize, 8usize), (5, 255)] {
        let y0 = r1(&p, &keys[1], &base, st);
        let vs: Vec<[u8; 128]> = (1..256).map(|v| { let mut x = base; x[0] ^= v as u8; let y = r1(&p, &keys[1], &x, st); let mut d = [0u8; 128]; for i in 0..128 { d[i] = y[i] ^ y0[i]; } d }).collect();
        assert_eq!(rank(vs), want, "stage {st}");
    }
}

/// I4 (Info, unchanged from N3 hull1 F2): bow 1-byte -> 1-byte differential byte7 0x88 -> byte2 0x88 with DP ~2^-8.3.
#[test]
fn bow_sparse_transition_still_present() {
    let mut rng = Rng(5); let (mut hit, n) = (0u32, 1u32 << 20);
    for _ in 0..n { let mut s = [0u8; 8]; rng.fill(&mut s); let mut t = s; t[7] ^= 0x88; bow(&mut s, None); bow(&mut t, None);
        let d: Vec<u8> = (0..8).map(|i| s[i] ^ t[i]).collect(); if d == [0, 0, 0x88, 0, 0, 0, 0, 0] { hit += 1; } }
    assert!(hit as f64 / n as f64 > 2f64.powi(-10), "hit rate {hit}");
}

/// I5 (Info): 1-round N4 output differences are random-like (no repeated 1024-bit difference, >= 110 active bytes).
#[test]
fn one_round_random_like() {
    let (p, keys) = setup();
    let mut rng = Rng(11); let mut seen = std::collections::HashSet::new(); let mut minw = 128;
    for _ in 0..(1 << 16) { let mut x = [0u8; 128]; rng.fill(&mut x); let mut x2 = x; x2[3] ^= 0x5a;
        let (a, b) = (encrypt_rounds(&p, &keys[2], &x, 1), encrypt_rounds(&p, &keys[2], &x2, 1));
        let d: Vec<u8> = (0..128).map(|i| a[i] ^ b[i]).collect(); minw = minw.min(d.iter().filter(|&&q| q != 0).count()); assert!(seen.insert(d)); }
    assert!(minw >= 110, "min active {minw}");
}

/// I6 (Info): mid-round-1 DL weak keys (as in N3 dlwalsh1/2): key 23, delta byte64 ^= 0x01, after the bow (stage 5)
/// byte 46 (face 5, beat 6), mask 0xff: |z| > 7 at 2^16 pairs; gone (max |z| over all bytes/masks < 6) at the end of round 1.
#[test]
fn dl_weak_key_mid_round_only() {
    std::env::set_var("HULL_MODE", "n4");
    let (d, kf, _) = data_paths();
    let p = Pub::load(&format!("{d}/pub.bin"));
    let keys = load_keys(&kf, 24);
    let k = &keys[23];
    let n = 1usize << 16;
    let mut rng = Rng(0xD1);
    let mut par = 0i64;
    let mut cnt = vec![[0u32; 256]; 128];
    for _ in 0..n {
        let mut x = [0u8; 128]; rng.fill(&mut x); let mut x2 = x; x2[64] ^= 1;
        let (a5, b5) = (r1(&p, k, &x, 5), r1(&p, k, &x2, 5));
        par += if (a5[46] ^ b5[46]).count_ones() % 2 == 0 { 1 } else { -1 };
        let (a9, b9) = (r1(&p, k, &x, 9), r1(&p, k, &x2, 9));
        for i in 0..128 { cnt[i][(a9[i] ^ b9[i]) as usize] += 1; }
    }
    let zmid = (par as f64 / n as f64).abs() * (n as f64).sqrt();
    assert!(zmid > 7.0, "mid-round z {zmid}");
    let mut zend = 0f64;
    for i in 0..128 { for m in 1..256usize { let mut s = 0i64; for v in 0..256usize { let c = cnt[i][v] as i64; s += if (v & m).count_ones() % 2 == 0 { c } else { -c }; }
        zend = zend.max((s as f64 / n as f64).abs() * (n as f64).sqrt()); } }
    assert!(zend < 6.0, "end-of-round z {zend}");
}
