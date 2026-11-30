//! Hull lab: standalone table-based reduced-round N3 reference (matches the repo's Python reference).
//! Layers per round: xor rk; S; chord; bridges; triplets; bow; SM; cross; S2 [; tie when HULL_MODE=n4].
pub const POLY: u8 = 0xF5; // 0x1F5 low byte
pub const KEY_BYTES: usize = 16 * (128 + 768 + 64) + 128;

pub fn gmul_raw(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    for _ in 0..8 {
        if b & 1 != 0 { p ^= a; }
        b >>= 1;
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 { a ^= POLY; }
    }
    p
}

pub struct Pub {
    pub mul: Vec<u8>, // 65536
    pub chord: [[u8; 8]; 8],
    pub cross: [[u8; 16]; 16],
    pub trip: [[[u8; 3]; 3]; 6],
}
impl Pub {
    pub fn load(path: &str) -> Pub {
        let d = std::fs::read(path).expect("pub.bin");
        let mut mul = vec![0u8; 65536];
        for a in 0..256 { for b in 0..256 { mul[a * 256 + b] = gmul_raw(a as u8, b as u8); } }
        let mut chord = [[0u8; 8]; 8];
        let mut cross = [[0u8; 16]; 16];
        let mut trip = [[[0u8; 3]; 3]; 6];
        for i in 0..8 { for j in 0..8 { chord[i][j] = d[i * 8 + j]; } }
        for i in 0..16 { for j in 0..16 { cross[i][j] = d[64 + i * 16 + j]; } }
        for t in 0..6 { for i in 0..3 { for j in 0..3 { trip[t][i][j] = d[64 + 256 + t * 9 + i * 3 + j]; } } }
        Pub { mul, chord, cross, trip }
    }
    #[inline] pub fn m(&self, a: u8, b: u8) -> u8 { self.mul[a as usize * 256 + b as usize] }
}

#[derive(Clone)]
pub struct Rnd { pub rk: [u8; 128], pub s: [u8; 256], pub sm: [u8; 256], pub s2: [u8; 256], pub bridge: [u8; 64] }
#[derive(Clone)]
pub struct Key { pub r: Vec<Rnd>, pub white: [u8; 128] }

pub fn load_keys(path: &str, limit: usize) -> Vec<Key> {
    let d = std::fs::read(path).expect("keys");
    let n = (d.len() / KEY_BYTES).min(limit);
    let mut out = Vec::with_capacity(n);
    for k in 0..n {
        let mut o = k * KEY_BYTES;
        let mut r = Vec::new();
        for _ in 0..16 {
            let mut x = Rnd { rk: [0; 128], s: [0; 256], sm: [0; 256], s2: [0; 256], bridge: [0; 64] };
            x.rk.copy_from_slice(&d[o..o + 128]); o += 128;
            x.s.copy_from_slice(&d[o..o + 256]); o += 256;
            x.sm.copy_from_slice(&d[o..o + 256]); o += 256;
            x.s2.copy_from_slice(&d[o..o + 256]); o += 256;
            x.bridge.copy_from_slice(&d[o..o + 64]); o += 64;
            r.push(x);
        }
        let mut white = [0u8; 128];
        white.copy_from_slice(&d[o..o + 128]);
        out.push(Key { r, white });
    }
    out
}

pub const BOW: [(usize, usize, usize); 8] = [(2, 3, 4), (5, 7, 1), (0, 7, 3), (4, 7, 6), (1, 6, 0), (1, 7, 2), (2, 5, 4), (0, 3, 1)];

#[inline] pub fn rotl8(x: u8, n: u32) -> u8 { x.rotate_left(n & 7) }

#[inline]
pub fn bow_stroke(u: u8, v: u8, p: u8) -> (u8, u8) {
    let r1 = 1 + (p as u32 % 7);
    let r2 = 1 + ((p as u32 >> 3) % 7);
    let u2 = u.wrapping_add(rotl8(v, r1));
    let v2 = v ^ rotl8(u2, r2);
    (u2, v2)
}

/// Bow on one 8-byte staff; optionally records the staff state after each stroke.
#[inline]
pub fn bow(s: &mut [u8], trace: Option<&mut [[u8; 8]; 8]>) {
    let mut tr = trace;
    for (k, &(i, j, p)) in BOW.iter().enumerate() {
        let (a, b) = bow_stroke(s[i], s[j], s[p]);
        s[i] = a; s[j] = b;
        if let Some(t) = tr.as_deref_mut() { t[k].copy_from_slice(&s[..8]); }
    }
}

/// Layer indices for traces: after xor_rk, S, chord, bridges, triplets, bow, SM, cross, S2
pub const NL: usize = 9;
pub const LAYER_NAMES: [&str; NL] = ["rk", "S", "chord", "bridge", "trip", "bow", "SM", "cross", "S2"];

pub fn round_enc(p: &Pub, g: &mut [u8; 128], rd: &Rnd, r: usize, trace: Option<&mut [[u8; 128]; NL]>) {
    let mut tr = trace;
    macro_rules! snap { ($k:expr) => { if let Some(t) = tr.as_deref_mut() { t[$k] = *g; } } }
    for i in 0..128 { g[i] ^= rd.rk[i]; }
    snap!(0);
    for i in 0..128 { g[i] = rd.s[g[i] as usize]; }
    snap!(1);
    // chord
    for lo in [0usize, 8] {
        for f in lo..lo + 8 {
            let mut o = [0u8; 8];
            for i in 0..8 { let mut a = 0; for j in 0..8 { a ^= p.m(p.chord[i][j], g[8 * f + j]); } o[i] = a; }
            g[8 * f..8 * f + 8].copy_from_slice(&o);
        }
        for t in 0..8 {
            let mut o = [0u8; 8];
            for i in 0..8 { let mut a = 0; for j in 0..8 { a ^= p.m(p.chord[i][j], g[8 * (lo + j) + t]); } o[i] = a; }
            for i in 0..8 { g[8 * (lo + i) + t] = o[i]; }
        }
    }
    snap!(2);
    // bridges
    for c in 0..64 {
        let (fi, ti) = (c / 8, c % 8);
        let b = rd.bridge[c] as usize;
        let (fo, to) = (b / 8 + 8, b % 8);
        let (i, j) = (8 * fi + ti, 8 * fo + to);
        if r % 2 == 0 {
            let (u, v) = (g[i], g[j]);
            g[i] = u ^ v; g[j] = u ^ p.m(2, v);
        } else {
            let (u, v) = (g[j], g[i]);
            g[j] = u ^ v; g[i] = u ^ p.m(2, v);
        }
    }
    snap!(3);
    // triplets
    for f in 0..16 {
        for t in 0..6 {
            let (a, b, c) = (g[8 * f + t], g[8 * f + t + 1], g[8 * f + t + 2]);
            let m = &p.trip[t];
            let x = [a, b, c];
            let mut o = [0u8; 3];
            for i in 0..3 { for j in 0..3 { o[i] ^= p.m(m[i][j], x[j]); } }
            g[8 * f + t] = o[0]; g[8 * f + t + 1] = o[1]; g[8 * f + t + 2] = o[2];
        }
    }
    snap!(4);
    for f in 0..16 { bow(&mut g[8 * f..8 * f + 8], None); }
    snap!(5);
    for i in 0..128 { g[i] = rd.sm[g[i] as usize]; }
    snap!(6);
    // cross
    for t in 0..8 {
        let mut o = [0u8; 16];
        for i in 0..16 { let mut a = 0; for j in 0..16 { a ^= p.m(p.cross[i][j], g[8 * j + t]); } o[i] = a; }
        for i in 0..16 { g[8 * i + t] = o[i]; }
    }
    snap!(7);
    for i in 0..128 { g[i] = rd.s2[g[i] as usize]; }
    snap!(8);
    if tie_on() { tie(p, g); }
}

/// N4 mode switch (HULL_MODE=n4): tie layer after S2.
pub fn tie_on() -> bool { mode_n4() }
pub fn mode_n4() -> bool { std::env::var("HULL_MODE").map(|v| v == "n4").unwrap_or(false) }
/// (data dir, keys file, vec file) for the selected mode. N3 data is read from attacks_n3_hull1 (read-only).
pub fn data_paths() -> (String, String, String) {
    if mode_n4() {
        let d = "/workspace/octavo_n4_review1/review_probes/data".to_string();
        (d.clone(), format!("{d}/keys_n4.bin"), format!("{d}/vec_n4.txt"))
    } else {
        let d = "/workspace/octavo_n4_review1/review_probes/data_n3_unused".to_string();
        (d.clone(), format!("{d}/keys3000.bin"), format!("{d}/vec.txt"))
    }
}
/// N4 tie: chord 8x8 MDS along each staff (8 beats of a face).
pub fn tie(p: &Pub, g: &mut [u8; 128]) {
    for f in 0..16 {
        let mut o = [0u8; 8];
        for i in 0..8 { let mut a = 0; for j in 0..8 { a ^= p.m(p.chord[i][j], g[8 * f + j]); } o[i] = a; }
        g[8 * f..8 * f + 8].copy_from_slice(&o);
    }
}

pub fn encrypt_rounds(p: &Pub, k: &Key, pt: &[u8; 128], rounds: usize) -> [u8; 128] {
    let mut g = *pt;
    for r in 0..rounds { round_enc(p, &mut g, &k.r[r], r, None); }
    if rounds == 16 { for i in 0..128 { g[i] ^= k.white[i]; } }
    g
}

pub struct Rng(pub u64);
impl Rng {
    #[inline] pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    pub fn fill(&mut self, b: &mut [u8]) { for c in b.chunks_mut(8) { let x = self.next().to_le_bytes(); c.copy_from_slice(&x[..c.len()]); } }
}

pub fn unhex(s: &str) -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() }

/// chord + bridges + triplets only (GF(2^8)-linear), same code as round_enc.
pub fn linear_layer(p: &Pub, g: &mut [u8; 128], bridge: &[u8; 64], r: usize) {
    let dummy = Rnd { rk: [0; 128], s: { let mut t = [0u8; 256]; for i in 0..256 { t[i] = i as u8; } t }, sm: { let mut t = [0u8; 256]; for i in 0..256 { t[i] = i as u8; } t }, s2: { let mut t = [0u8; 256]; for i in 0..256 { t[i] = i as u8; } t }, bridge: *bridge };
    // identity S-boxes + a bow-free path: replicate the layers by calling round_enc pieces
    let _ = dummy;
    for lo in [0usize, 8] {
        for f in lo..lo + 8 {
            let mut o = [0u8; 8];
            for i in 0..8 { let mut a = 0; for j in 0..8 { a ^= p.m(p.chord[i][j], g[8 * f + j]); } o[i] = a; }
            g[8 * f..8 * f + 8].copy_from_slice(&o);
        }
        for t in 0..8 {
            let mut o = [0u8; 8];
            for i in 0..8 { let mut a = 0; for j in 0..8 { a ^= p.m(p.chord[i][j], g[8 * (lo + j) + t]); } o[i] = a; }
            for i in 0..8 { g[8 * (lo + i) + t] = o[i]; }
        }
    }
    for c in 0..64 {
        let (fi, ti) = (c / 8, c % 8);
        let b = bridge[c] as usize;
        let (fo, to) = (b / 8 + 8, b % 8);
        let (i, j) = (8 * fi + ti, 8 * fo + to);
        if r % 2 == 0 { let (u, v) = (g[i], g[j]); g[i] = u ^ v; g[j] = u ^ p.m(2, v); }
        else { let (u, v) = (g[j], g[i]); g[j] = u ^ v; g[i] = u ^ p.m(2, v); }
    }
    for f in 0..16 {
        for t in 0..6 {
            let x = [g[8 * f + t], g[8 * f + t + 1], g[8 * f + t + 2]];
            let m = &p.trip[t];
            let mut o = [0u8; 3];
            for i in 0..3 { for j in 0..3 { o[i] ^= p.m(m[i][j], x[j]); } }
            g[8 * f + t] = o[0]; g[8 * f + t + 1] = o[1]; g[8 * f + t + 2] = o[2];
        }
    }
}
