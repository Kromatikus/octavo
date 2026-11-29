//! Octavo N4 block cipher: 16-round 1024-bit staff cipher with a constant-time
//! key schedule (sponge prefix SN4C/, format byte 0x24; 8-stroke bow; tie mix
//! after S2).
//!
//! Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

mod affine;
mod gf;
mod sbox_aff;
mod sbox_ct;
mod iso;
#[cfg(target_arch = "x86_64")]
mod gfni;
mod key_ct;
mod benes_soft;
mod fallback;
pub mod aead;
pub mod aead_pv;
mod polyval_wide;
#[doc(hidden)]
pub mod pipe;
pub mod aead_seg;
pub mod aead_pvseg;
#[cfg(feature = "lab")]
pub mod aead_pvseg21;

#[cfg(target_arch = "x86_64")]
use crate::gfni::GfniKey;
use crate::fallback::FbKey;
use crate::sbox_aff::KeyedSbox;

pub const NF: usize = 16;
pub const NB: usize = 8;
pub const NR: usize = 16;
pub const BLOCK_LEN: usize = 128;
pub const NONCE_LEN: usize = 16;
pub const SEED_LEN: usize = 128;
pub const FIELD_POLY: u16 = 0x1F5;
/// Domain-separation prefix for the constant-time key schedule.
pub const SPONGE_PREFIX: &[u8] = b"SN4C/";
/// Distinct format marker for this key schedule. Not interchangeable with
/// draft-3's 0x16 / 0x17 / 0x19. Absorbed into the sponge after the prefix.
pub const FORMAT_BYTE: u8 = 0x24;

/// Volatile overwrite of secret bytes, then a compiler fence. Used by Drop wipes
/// and AEAD helpers. Length is public.
pub(crate) fn wipe_bytes(b: &mut [u8]) {
    for x in b.iter_mut() {
        unsafe { core::ptr::write_volatile(x, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Wipe a `Copy`-style value as raw bytes (padding included).
pub(crate) fn wipe_val<T: Sized>(v: &mut T) {
    let n = core::mem::size_of::<T>();
    unsafe {
        let p = v as *mut T as *mut u8;
        for i in 0..n {
            core::ptr::write_volatile(p.add(i), 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// True when this CPU can run the AVX-512 GFNI data path.
pub fn gfni_available() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        crate::gfni::available()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Data path choice (fallback1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// AVX-512 (F/BW/VL/VBMI) + GFNI: the perm1 path.
    Avx512Gfni,
    /// AVX2 + GFNI (VEX 256-bit), 4 blocks per pass.
    Avx2Gfni,
    /// AVX2 only, constant-time soft S-box, 4 blocks per pass.
    Avx2,
    /// Portable u64 SWAR, constant time, any CPU.
    Portable,
    /// Scalar reference, one byte at a time. N4: constant time (no tables,
    /// no secret-dependent branches or addresses). Slow; never auto-selected.
    /// Was the N3 lookup-table path ("table" still parses to it).
    Reference,
}

impl Backend {
    pub const ALL: [Backend; 5] =
        [Backend::Avx512Gfni, Backend::Avx2Gfni, Backend::Avx2, Backend::Portable, Backend::Reference];

    pub fn name(self) -> &'static str {
        match self {
            Backend::Avx512Gfni => "avx512gfni",
            Backend::Avx2Gfni => "avx2gfni",
            Backend::Avx2 => "avx2",
            Backend::Portable => "portable",
            Backend::Reference => "reference",
        }
    }

    pub fn parse(s: &str) -> Option<Backend> {
        match s.trim().to_ascii_lowercase().as_str() {
            "avx512gfni" | "avx512" | "gfni512" => Some(Backend::Avx512Gfni),
            "avx2gfni" | "gfni256" | "avx2+gfni" => Some(Backend::Avx2Gfni),
            "avx2" | "avx2soft" => Some(Backend::Avx2),
            "portable" | "swar" | "scalar" => Some(Backend::Portable),
            "table" | "reference" | "ref" => Some(Backend::Reference),
            _ => None,
        }
    }

    /// Whether this CPU can run the backend.
    pub fn supported(self) -> bool {
        match self {
            Backend::Avx512Gfni => gfni_available(),
            #[cfg(target_arch = "x86_64")]
            Backend::Avx2Gfni => {
                std::is_x86_feature_detected!("avx2")
                    && std::is_x86_feature_detected!("avx")
                    && std::is_x86_feature_detected!("gfni")
            }
            #[cfg(target_arch = "x86_64")]
            Backend::Avx2 => std::is_x86_feature_detected!("avx2"),
            #[cfg(not(target_arch = "x86_64"))]
            Backend::Avx2Gfni | Backend::Avx2 => false,
            Backend::Portable | Backend::Reference => true,
        }
    }

    /// Fastest constant-time backend this CPU supports.
    pub fn best() -> Backend {
        for b in [Backend::Avx512Gfni, Backend::Avx2Gfni, Backend::Avx2] {
            if b.supported() {
                return b;
            }
        }
        Backend::Portable
    }

    /// `best()`, unless `OCTAVO_N3_BACKEND` names a supported backend.
    pub fn detect() -> Backend {
        if let Ok(v) = std::env::var("OCTAVO_N3_BACKEND") {
            match Backend::parse(&v) {
                Some(b) if b.supported() => return b,
                Some(b) => eprintln!(
                    "OCTAVO_N3_BACKEND={} not supported on this CPU; using {}",
                    b.name(),
                    Backend::best().name()
                ),
                None => eprintln!("OCTAVO_N3_BACKEND={v:?} not recognised; using auto"),
            }
        }
        Backend::best()
    }
}


/// Published SM4/SMS4 S-box, GB/T 32907-2016.
pub const SM4_SBOX: [u8; 256] = [
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
];

// fix1 (format 0x1B): 8-stroke bow, full diffusion in both directions (OHLO's choice over the
// 10-stroke sawtooth, kept in lab/sawtooth10).
const BOW_STROKES: [(usize, usize, usize); 8] =
    [(2, 3, 4), (5, 7, 1), (0, 7, 3), (4, 7, 6), (1, 6, 0), (1, 7, 2), (2, 5, 4), (0, 3, 1)];
const BOW_PRESSURE_ROT: [u32; 8] = [0; 8];
const BOW_ROT_BASE: u32 = 1;
const BOW_ROT_MOD: u32 = 7;
const BOW_R2_SHIFT: u32 = 3;
const TRIPLET_WINDOWS: [(usize, usize, usize); 6] = [
    (0, 1, 2),
    (1, 2, 3),
    (2, 3, 4),
    (3, 4, 5),
    (4, 5, 6),
    (5, 6, 7),
];

#[inline]
fn idx(face: usize, beat: usize) -> usize {
    8 * face + beat
}

fn mul_raw(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        b >>= 1;
        let hi = a & 0x80;
        a = a.wrapping_shl(1);
        if hi != 0 {
            a ^= FIELD_POLY as u8; // 0xF5 of the low 8 bits of 0x1F5
        }
    }
    p
}

/// Tables and public linear maps, filled once.
struct Field {
    mul: [[u8; 256]; 256],
    inv: [u8; 256],
    inv3: u8,
    chord: [[u8; 8]; 8],
    chord_inv: [[u8; 8]; 8],
    cross: [[u8; 16]; 16],
    cross_inv: [[u8; 16]; 16],
    trip: [[[u8; 3]; 3]; 6],
    trip_inv: [[[u8; 3]; 3]; 6],
}

impl Field {
    fn new() -> Self {
        let mut mul = [[0u8; 256]; 256];
        for a in 0..256 {
            for b in 0..256 {
                mul[a][b] = mul_raw(a as u8, b as u8);
            }
        }
        let mut inv = [0u8; 256];
        for a in 1..256 {
            let mut x = a as u8;
            for _ in 0..253 {
                x = mul[x as usize][a];
            }
            inv[a] = x;
            debug_assert_eq!(mul[a][x as usize], 1);
        }
        let mut f = Field {
            mul,
            inv,
            inv3: inv[3],
            chord: [[0; 8]; 8],
            chord_inv: [[0; 8]; 8],
            cross: [[0; 16]; 16],
            cross_inv: [[0; 16]; 16],
            trip: [[[0; 3]; 3]; 6],
            trip_inv: [[[0; 3]; 3]; 6],
        };
        f.chord = f.cauchy_8(&(0..8).collect::<Vec<_>>(), &(8..16).collect::<Vec<_>>());
        f.chord_inv = f.invert_n(&f.chord.iter().map(|r| r.to_vec()).collect::<Vec<_>>());
        let xs: Vec<u8> = (0..16).collect();
        let ys: Vec<u8> = (16..32).collect();
        f.cross = f.cauchy_16(&xs, &ys);
        f.cross_inv = f.invert_n(&f.cross.iter().map(|r| r.to_vec()).collect::<Vec<_>>());
        for t in 0..6 {
            let ys = [3 + 3 * t as u8, 4 + 3 * t as u8, 5 + 3 * t as u8];
            f.trip[t] = f.cauchy_3(&[0, 1, 2], &ys);
            f.trip_inv[t] = f.invert_3(&f.trip[t]);
        }
        f
    }

    #[inline]
    fn m(&self, a: u8, b: u8) -> u8 {
        self.mul[a as usize][b as usize]
    }

    fn cauchy(&self, xs: &[u8], ys: &[u8]) -> Vec<Vec<u8>> {
        xs.iter()
            .map(|&x| {
                ys.iter()
                    .map(|&y| {
                        let s = x ^ y;
                        assert!(s != 0);
                        self.inv[s as usize]
                    })
                    .collect()
            })
            .collect()
    }

    fn cauchy_8(&self, xs: &[u8], ys: &[u8]) -> [[u8; 8]; 8] {
        let m = self.cauchy(xs, ys);
        let mut out = [[0u8; 8]; 8];
        for i in 0..8 {
            out[i].copy_from_slice(&m[i]);
        }
        out
    }

    fn cauchy_16(&self, xs: &[u8], ys: &[u8]) -> [[u8; 16]; 16] {
        let m = self.cauchy(xs, ys);
        let mut out = [[0u8; 16]; 16];
        for i in 0..16 {
            out[i].copy_from_slice(&m[i]);
        }
        out
    }

    fn cauchy_3(&self, xs: &[u8], ys: &[u8]) -> [[u8; 3]; 3] {
        let m = self.cauchy(xs, ys);
        let mut out = [[0u8; 3]; 3];
        for i in 0..3 {
            out[i].copy_from_slice(&m[i]);
        }
        out
    }

    fn invert_n<const N: usize>(&self, m: &[Vec<u8>]) -> [[u8; N]; N] {
        let n = m.len();
        assert_eq!(n, N);
        let mut a = vec![vec![0u8; 2 * n]; n];
        for i in 0..n {
            for j in 0..n {
                a[i][j] = m[i][j];
            }
            a[i][n + i] = 1;
        }
        for col in 0..n {
            let piv = (col..n).find(|&i| a[i][col] != 0).expect("singular");
            a.swap(col, piv);
            let scale = self.inv[a[col][col] as usize];
            for j in 0..2 * n {
                a[col][j] = self.m(a[col][j], scale);
            }
            for i in 0..n {
                if i == col || a[i][col] == 0 {
                    continue;
                }
                let f = a[i][col];
                for j in 0..2 * n {
                    a[i][j] ^= self.m(f, a[col][j]);
                }
            }
        }
        let mut out = [[0u8; N]; N];
        for i in 0..n {
            out[i].copy_from_slice(&a[i][n..]);
        }
        out
    }

    fn invert_3(&self, m: &[[u8; 3]; 3]) -> [[u8; 3]; 3] {
        let v: Vec<Vec<u8>> = m.iter().map(|r| r.to_vec()).collect();
        self.invert_n(&v)
    }

    /// `ct` is a public flag: true = constant-time gf::mul (N4 reference),
    /// false = old Field.mul table (test / lab table reference only).
    #[inline]
    /// In a default (non-lab) build the table branch is not compiled at all.
    fn mat_vec_sel(&self, rows: &[&[u8]], vec: &[u8], out: &mut [u8], ct: bool) {
        #[cfg(any(test, feature = "lab"))]
        if !ct {
            return self.mat_vec(rows, vec, out);
        }
        let _ = ct;
        mat_vec_ct(rows, vec, out)
    }

    #[cfg(any(test, feature = "lab"))]
    fn mat_vec(&self, rows: &[&[u8]], vec: &[u8], out: &mut [u8]) {
        for (i, row) in rows.iter().enumerate() {
            let mut acc = 0u8;
            for (j, &x) in vec.iter().enumerate() {
                acc ^= self.m(row[j], x);
            }
            out[i] = acc;
        }
    }
}


#[cfg(test)]
fn bitmat_invertible(rows: &[u8; 8]) -> bool {
    let mut work = *rows;
    let mut rank = 0;
    for bit in 0..8 {
        let mut piv = None;
        for i in rank..8 {
            if (work[i] >> bit) & 1 == 1 {
                piv = Some(i);
                break;
            }
        }
        let Some(piv) = piv else { continue };
        work.swap(rank, piv);
        for i in 0..8 {
            if i != rank && (work[i] >> bit) & 1 == 1 {
                work[i] ^= work[rank];
            }
        }
        rank += 1;
    }
    rank == 8
}

struct Sponge {
    domain: u8,
    seed: [u8; SEED_LEN],
    nonce: [u8; NONCE_LEN],
    ctr: u32,
    buf: Vec<u8>,
}

impl Sponge {
    fn new(domain: u8, seed: &[u8; SEED_LEN], nonce: &[u8; NONCE_LEN]) -> Self {
        Self {
            domain,
            seed: *seed,
            nonce: *nonce,
            ctr: 0,
            buf: Vec::new(),
        }
    }

    fn more(&mut self) {
        let mut h = Sha256::new();
        h.update(SPONGE_PREFIX);
        h.update([crate::FORMAT_BYTE]);
        h.update([self.domain]);
        h.update(self.ctr.to_be_bytes());
        h.update(self.seed);
        h.update(self.nonce);
        self.buf.extend_from_slice(&h.finalize());
        self.ctr += 1;
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            self.more();
        }
        self.buf.drain(..n).collect()
    }

    fn take_n<const N: usize>(&mut self) -> [u8; N] {
        while self.buf.len() < N {
            self.more();
        }
        let mut a = [0u8; N];
        a.copy_from_slice(&self.buf[..N]);
        self.buf.drain(..N);
        a
    }

    #[allow(dead_code)]
    fn below(&mut self, n: u32) -> u32 {
        let lim = 256 - (256 % n);
        loop {
            let b = self.take(1)[0] as u32;
            if b < lim {
                return b % n;
            }
        }
    }

    #[allow(dead_code)]
    fn perm(&mut self, n: usize) -> Vec<u8> {
        let mut p: Vec<u8> = (0..n as u8).collect();
        for i in (1..n).rev() {
            let j = self.below((i + 1) as u32) as usize;
            p.swap(i, j);
        }
        p
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        wipe_bytes(&mut self.seed);
        wipe_bytes(&mut self.nonce);
        wipe_bytes(&mut self.buf);
        self.ctr = 0;
        self.domain = 0;
    }
}

struct Round {
    rk: [u8; BLOCK_LEN],
    bridge: [u8; 64],
    ks: KeyedSbox,
    ks2: KeyedSbox,
    ksm: KeyedSbox,
}

pub struct Cipher {
    field: Field,
    rounds: Vec<Round>,
    white: [u8; BLOCK_LEN],
    #[cfg(target_arch = "x86_64")]
    gfni: Option<Box<GfniKey>>,
    fb: Option<Box<FbKey>>,
    backend: Backend,
}

impl Cipher {

    /// Wipe expanded key material. Output of encrypt/decrypt is unchanged while
    /// the object is still in use; this is only for Drop (and tests).
    pub(crate) fn zeroize_secret(&mut self) {
        for r in &mut self.rounds {
            wipe_bytes(&mut r.rk);
            wipe_bytes(&mut r.bridge);
            wipe_val(&mut r.ks);
            wipe_val(&mut r.ks2);
            wipe_val(&mut r.ksm);
        }
        wipe_bytes(&mut self.white);
        #[cfg(target_arch = "x86_64")]
        if let Some(g) = self.gfni.as_mut() {
            g.zeroize_secret();
        }
        if let Some(f) = self.fb.as_mut() {
            f.zeroize_secret();
        }
    }
    /// Key setup with the auto-selected backend (`Backend::detect()`).
    pub fn new(seed: &[u8; SEED_LEN], nonce: &[u8; NONCE_LEN]) -> Self {
        Self::with_backend(seed, nonce, Backend::detect()).expect("detected backend is supported")
    }

    /// Key setup forcing one backend. Errors if this CPU can't run it.
    pub fn with_backend(
        seed: &[u8; SEED_LEN],
        nonce: &[u8; NONCE_LEN],
        backend: Backend,
    ) -> Result<Self, String> {
        if !backend.supported() {
            return Err(format!("backend {} not supported on this CPU", backend.name()));
        }
        let field = Field::new();
        let mut sp = Sponge::new(b'K', seed, nonce);
        let mut rounds = Vec::with_capacity(NR);
        for _ in 0..NR {
            let rk = sp.take_n::<BLOCK_LEN>();
            let a1 = key_ct::gl2_from_bytes(&sp.take_n::<{ key_ct::GL2_LEN }>());
            let a2 = key_ct::gl2_from_bytes(&sp.take_n::<{ key_ct::GL2_LEN }>());
            let b = sp.take_n::<2>();
            // N4: the keyed S-boxes are kept only in affine form (KeyedSbox) and
            // evaluated in constant time. The forward tables below are built with
            // public indices, used only for the N3 distinctness tweaks (same
            // values as N3), and wiped before this iteration ends.
            let ks = KeyedSbox::new(&a1, b[0], &a2, b[1]);
            let mut s = sbox_ct::fwd_table(&ks);
            let a3 = key_ct::gl2_from_bytes(&sp.take_n::<{ key_ct::GL2_LEN }>());
            let a4 = key_ct::gl2_from_bytes(&sp.take_n::<{ key_ct::GL2_LEN }>());
            let b34 = sp.take_n::<2>();
            let mut s2_raw = sbox_ct::fwd_table(&KeyedSbox::new(&a3, b34[0], &a4, b34[1]));
            let t2 = key_ct::ct_tables_equal(&s, &s2_raw);
            let b4 = b34[1] ^ t2;
            let ks2 = KeyedSbox::new(&a3, b34[0], &a4, b4);
            let mut s2 = sbox_ct::fwd_table(&ks2);
            let a5 = key_ct::gl2_from_bytes(&sp.take_n::<{ key_ct::GL2_LEN }>());
            let a6 = key_ct::gl2_from_bytes(&sp.take_n::<{ key_ct::GL2_LEN }>());
            let b56 = sp.take_n::<2>();
            let mut sm_raw = sbox_ct::fwd_table(&KeyedSbox::new(&a5, b56[0], &a6, b56[1]));
            let dmid = key_ct::sbox_distinct_delta(&s, &s2, &sm_raw);
            let b6 = b56[1] ^ dmid;
            let ksm = KeyedSbox::new(&a5, b56[0], &a6, b6);
            wipe_bytes(&mut s);
            wipe_bytes(&mut s2_raw);
            wipe_bytes(&mut s2);
            wipe_bytes(&mut sm_raw);
            let tags = key_ct::tags_from_bytes::<64>(&sp.take_n::<{ key_ct::PERM64_LEN }>());
            let bridge = key_ct::shuffle_from_tags(&tags);
            rounds.push(Round {
                rk,
                bridge,
                ks,
                ks2,
                ksm,
            });
        }
        let white = sp.take_n::<BLOCK_LEN>();
        #[cfg(target_arch = "x86_64")]
        let gfni = if backend == Backend::Avx512Gfni {
            GfniKey::new(&field, &rounds, &white)
        } else {
            None
        };
        let fb = match backend {
            Backend::Avx2Gfni | Backend::Avx2 | Backend::Portable => {
                Some(FbKey::new(&field, &rounds, &white))
            }
            _ => None,
        };
        Ok(Cipher {
            field,
            rounds,
            white,
            #[cfg(target_arch = "x86_64")]
            gfni,
            fb,
            backend,
        })
    }

    /// Whether this cipher will use the GFNI / AVX-512 data path.
    pub fn uses_gfni(&self) -> bool {
        self.backend == Backend::Avx512Gfni
    }

    pub fn backend(&self) -> Backend {
        self.backend
    }

    fn run_blocks(&self, blocks: &mut [[u8; BLOCK_LEN]], enc: bool) {
        match self.backend {
            #[cfg(target_arch = "x86_64")]
            Backend::Avx512Gfni => {
                let g = self.gfni.as_ref().expect("gfni key");
                if enc {
                    g.encrypt_blocks(blocks)
                } else {
                    g.decrypt_blocks(blocks)
                }
            }
            #[cfg(target_arch = "x86_64")]
            Backend::Avx2Gfni => unsafe {
                fallback::avx2::gfni_blocks(self.fb.as_ref().expect("fb key"), blocks, enc)
            },
            #[cfg(target_arch = "x86_64")]
            Backend::Avx2 => unsafe {
                fallback::avx2::soft_blocks(self.fb.as_ref().expect("fb key"), blocks, enc)
            },
            Backend::Portable => {
                let k = self.fb.as_ref().expect("fb key");
                for b in blocks.iter_mut() {
                    if enc {
                        fallback::swar_encrypt(k, b)
                    } else {
                        fallback::swar_decrypt(k, b)
                    }
                }
            }
            _ => {
                for b in blocks.iter_mut() {
                    *b = if enc {
                        self.encrypt_block_portable_inner(b)
                    } else {
                        self.decrypt_block_portable_inner(b)
                    };
                }
            }
        }
    }

    pub fn encrypt_block_portable(&self, pt: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        self.encrypt_block_portable_inner(pt)
    }

    pub fn decrypt_block_portable(&self, ct: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        self.decrypt_block_portable_inner(ct)
    }

    /// Independent blocks, same schedule, on the selected backend.
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_LEN]]) {
        self.run_blocks(blocks, true)
    }

    pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_LEN]]) {
        self.run_blocks(blocks, false)
    }

    pub fn encrypt_block(&self, pt: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        #[cfg(target_arch = "x86_64")]
        if let Some(g) = self.gfni.as_ref() {
            return g.encrypt_block(pt);
        }
        let mut b = [*pt];
        self.run_blocks(&mut b, true);
        b[0]
    }

    pub fn decrypt_block(&self, ct: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        #[cfg(target_arch = "x86_64")]
        if let Some(g) = self.gfni.as_ref() {
            return g.decrypt_block(ct);
        }
        let mut b = [*ct];
        self.run_blocks(&mut b, false);
        b[0]
    }

    fn encrypt_block_portable_inner(&self, pt: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let mut g = *pt;
        for r in 0..NR {
            self.round_enc(&mut g, r);
        }
        xor_in_place(&mut g, &self.white);
        g
    }

    fn decrypt_block_portable_inner(&self, ct: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let mut g = *ct;
        xor_in_place(&mut g, &self.white);
        for r in (0..NR).rev() {
            self.round_dec(&mut g, r);
        }
        g
    }

    fn round_enc(&self, g: &mut [u8; BLOCK_LEN], r: usize) {
        let rk = &self.rounds[r];
        xor_in_place(g, &rk.rk);
        sbox_ct::sub_bytes(g, &rk.ks, false);
        self.chord(g, false, true);
        bridges_ct(g, &rk.bridge, r, false);
        self.triplets(g, false, true);
        bow(g, false);
        sbox_ct::sub_bytes(g, &rk.ksm, false);
        self.cross(g, false, true);
        sbox_ct::sub_bytes(g, &rk.ks2, false);
        self.tie(g, false, true);
    }

    fn round_dec(&self, g: &mut [u8; BLOCK_LEN], r: usize) {
        let rk = &self.rounds[r];
        self.tie(g, true, true);
        sbox_ct::sub_bytes(g, &rk.ks2, true);
        self.cross(g, true, true);
        sbox_ct::sub_bytes(g, &rk.ksm, true);
        bow(g, true);
        self.triplets(g, true, true);
        bridges_ct(g, &rk.bridge, r, true);
        self.chord(g, true, true);
        sbox_ct::sub_bytes(g, &rk.ks, true);
        xor_in_place(g, &rk.rk);
    }

    /// The old N3 lookup-table reference (secret-indexed 256-byte S-box tables,
    /// Field.mul table, state addressed by the bridge permutation). NOT constant
    /// time. Test / lab only, kept to prove the N4 path computes the same bytes.
    #[cfg(any(test, feature = "lab"))]
    pub fn encrypt_block_table_n3(&self, pt: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let t = table_ref::Tables::new(self);
        let mut g = *pt;
        for r in 0..NR {
            let rk = &self.rounds[r];
            xor_in_place(&mut g, &rk.rk);
            table_ref::sub_bytes(&mut g, &t.s[r]);
            self.chord(&mut g, false, false);
            self.bridges(&mut g, &rk.bridge, r, false);
            self.triplets(&mut g, false, false);
            table_ref::bow(&mut g, false);
            table_ref::sub_bytes(&mut g, &t.sm[r]);
            self.cross(&mut g, false, false);
            table_ref::sub_bytes(&mut g, &t.s2[r]);
            self.tie(&mut g, false, false);
        }
        xor_in_place(&mut g, &self.white);
        g
    }

    #[cfg(any(test, feature = "lab"))]
    pub fn decrypt_block_table_n3(&self, ct: &[u8; BLOCK_LEN]) -> [u8; BLOCK_LEN] {
        let t = table_ref::Tables::new(self);
        let mut g = *ct;
        xor_in_place(&mut g, &self.white);
        for r in (0..NR).rev() {
            let rk = &self.rounds[r];
            self.tie(&mut g, true, false);
            table_ref::sub_bytes(&mut g, &t.si2[r]);
            self.cross(&mut g, true, false);
            table_ref::sub_bytes(&mut g, &t.sim[r]);
            table_ref::bow(&mut g, true);
            self.triplets(&mut g, true, false);
            self.bridges(&mut g, &rk.bridge, r, true);
            self.chord(&mut g, true, false);
            table_ref::sub_bytes(&mut g, &t.si[r]);
            xor_in_place(&mut g, &rk.rk);
        }
        g
    }

    /// Lab hook (dudect): the constant-time reference tie on one block.
    #[cfg(feature = "lab")]
    pub fn lab_tie_ref(&self, g: &mut [u8; BLOCK_LEN], inverse: bool) {
        self.tie(g, inverse, true)
    }

    #[cfg(test)]
    pub(crate) fn tie_for_test(&self, g: &mut [u8; BLOCK_LEN], inverse: bool) {
        self.tie(g, inverse, true)
    }

    /// N4 "tie": the 8x8 chord MDS (branch 9) along each staff (the 8 beats of one face),
    /// applied after S2 so S2_r and S_(r+1) are no longer one composite byte box.
    fn tie(&self, g: &mut [u8; BLOCK_LEN], inverse: bool, ct: bool) {
        let m: &[[u8; 8]; 8] = if inverse {
            &self.field.chord_inv
        } else {
            &self.field.chord
        };
        let rows: Vec<&[u8]> = m.iter().map(|r| r.as_slice()).collect();
        for f in 0..NF {
            let mut v = [0u8; 8];
            v.copy_from_slice(&g[idx(f, 0)..idx(f, 0) + 8]);
            let mut out = [0u8; 8];
            self.field.mat_vec_sel(&rows, &v, &mut out, ct);
            g[idx(f, 0)..idx(f, 0) + 8].copy_from_slice(&out);
        }
    }

    fn chord(&self, g: &mut [u8; BLOCK_LEN], inverse: bool, ct: bool) {
        let m: &[[u8; 8]; 8] = if inverse {
            &self.field.chord_inv
        } else {
            &self.field.chord
        };
        let rows: Vec<&[u8]> = m.iter().map(|r| r.as_slice()).collect();
        let apply_staffs = |g: &mut [u8; BLOCK_LEN], lo: usize| {
            for f in lo..lo + 8 {
                let mut v = [0u8; 8];
                v.copy_from_slice(&g[idx(f, 0)..idx(f, 0) + 8]);
                let mut out = [0u8; 8];
                self.field.mat_vec_sel(&rows, &v, &mut out, ct);
                g[idx(f, 0)..idx(f, 0) + 8].copy_from_slice(&out);
            }
        };
        let apply_faces = |g: &mut [u8; BLOCK_LEN], lo: usize| {
            for t in 0..NB {
                let mut v = [0u8; 8];
                for i in 0..8 {
                    v[i] = g[idx(lo + i, t)];
                }
                let mut out = [0u8; 8];
                self.field.mat_vec_sel(&rows, &v, &mut out, ct);
                for i in 0..8 {
                    g[idx(lo + i, t)] = out[i];
                }
            }
        };
        for lo in [0, 8] {
            if !inverse {
                apply_staffs(g, lo);
                apply_faces(g, lo);
            } else {
                apply_faces(g, lo);
                apply_staffs(g, lo);
            }
        }
    }

    #[cfg(any(test, feature = "lab"))]
    fn bridges(&self, g: &mut [u8; BLOCK_LEN], bridge: &[u8; 64], r: usize, inverse: bool) {
        for c in 0..64 {
            let fi = c / NB;
            let ti = c % NB;
            let oc = bridge[c] as usize;
            let fo = oc / NB + 8;
            let to = oc % NB;
            let (ia, ib) = if r % 2 == 0 {
                (idx(fi, ti), idx(fo, to))
            } else {
                (idx(fo, to), idx(fi, ti))
            };
            let (u, v) = if inverse {
                self.mix2_inv(g[ia], g[ib])
            } else {
                self.mix2(g[ia], g[ib])
            };
            g[ia] = u;
            g[ib] = v;
        }
    }

    #[cfg(any(test, feature = "lab"))]
    fn mix2(&self, u: u8, v: u8) -> (u8, u8) {
        (u ^ v, u ^ self.field.m(2, v))
    }

    #[cfg(any(test, feature = "lab"))]
    fn mix2_inv(&self, a: u8, b: u8) -> (u8, u8) {
        let v = self.field.m(self.field.inv3, a ^ b);
        let u = a ^ v;
        (u, v)
    }

    fn triplets(&self, g: &mut [u8; BLOCK_LEN], inverse: bool, ct: bool) {
        let mats: &[[[u8; 3]; 3]; 6] = if inverse {
            &self.field.trip_inv
        } else {
            &self.field.trip
        };
        let order: Box<dyn Iterator<Item = usize>> = if inverse {
            Box::new((0..6).rev())
        } else {
            Box::new(0..6)
        };
        // Collect order first; applying per face for each t.
        let seq: Vec<usize> = order.collect();
        for f in 0..NF {
            for &t in &seq {
                let (i, j, k) = TRIPLET_WINDOWS[t];
                let v = [g[idx(f, i)], g[idx(f, j)], g[idx(f, k)]];
                let rows: Vec<&[u8]> = mats[t].iter().map(|r| r.as_slice()).collect();
                let mut out = [0u8; 3];
                self.field.mat_vec_sel(&rows, &v, &mut out, ct);
                g[idx(f, i)] = out[0];
                g[idx(f, j)] = out[1];
                g[idx(f, k)] = out[2];
            }
        }
    }

    fn cross(&self, g: &mut [u8; BLOCK_LEN], inverse: bool, ct: bool) {
        let m: &[[u8; 16]; 16] = if inverse {
            &self.field.cross_inv
        } else {
            &self.field.cross
        };
        let rows: Vec<&[u8]> = m.iter().map(|r| r.as_slice()).collect();
        for t in 0..NB {
            let mut v = [0u8; 16];
            for f in 0..NF {
                v[f] = g[idx(f, t)];
            }
            let mut out = [0u8; 16];
            self.field.mat_vec_sel(&rows, &v, &mut out, ct);
            for f in 0..NF {
                g[idx(f, t)] = out[f];
            }
        }
    }
}

fn xor_in_place(g: &mut [u8; BLOCK_LEN], k: &[u8; BLOCK_LEN]) {
    for i in 0..BLOCK_LEN {
        g[i] ^= k[i];
    }
}

/// N4 constant-time matrix-vector product over GF(2^8)/0x1F5: public matrix
/// entries, secret vector, gf::mul is a fixed masked shift-XOR loop.
fn mat_vec_ct(rows: &[&[u8]], vec: &[u8], out: &mut [u8]) {
    for (i, row) in rows.iter().enumerate() {
        let mut acc = 0u8;
        for (j, &x) in vec.iter().enumerate() {
            acc ^= gf::mul(row[j], x);
        }
        out[i] = acc;
    }
}

/// N4 constant-time bridge layer. The bridge permutation is secret, so the
/// partner byte of each source cell c (faces 0..7, cell c) in faces 8..15 is
/// fetched and stored back with a full 64-cell masked scan: every access is to
/// a public address. Pairs are disjoint (bridge is a permutation), so doing
/// all gathers, then all mixes, then all scatters equals the N3 sequential loop.
fn bridges_ct(g: &mut [u8; BLOCK_LEN], bridge: &[u8; 64], r: usize, inverse: bool) {
    let mut hi = [0u8; 64];
    for (c, h) in hi.iter_mut().enumerate() {
        let mut v = 0u8;
        for o in 0..64 {
            v |= g[64 + o] & key_ct::ct_eq_u8(o as u8, bridge[c]);
        }
        *h = v;
    }
    let even = r & 1 == 0; // round index: public
    for (c, h) in hi.iter_mut().enumerate() {
        let (a, b) = if even { (g[c], *h) } else { (*h, g[c]) };
        let (u, v) = if inverse { mix2_inv_ct(a, b) } else { mix2_ct(a, b) };
        if even {
            g[c] = u;
            *h = v;
        } else {
            *h = u;
            g[c] = v;
        }
    }
    for o in 0..64 {
        let mut v = 0u8;
        for (c, h) in hi.iter().enumerate() {
            v |= h & key_ct::ct_eq_u8(bridge[c], o as u8);
        }
        g[64 + o] = v;
    }
    wipe_bytes(&mut hi);
}

#[inline(always)]
fn mix2_ct(u: u8, v: u8) -> (u8, u8) {
    (u ^ v, u ^ gf::xtime(v))
}

#[inline(always)]
fn mix2_inv_ct(a: u8, b: u8) -> (u8, u8) {
    let v = gf::mul(gf::INV3, a ^ b);
    (a ^ v, v)
}

/// N4: variable rotate with no branch (x86 ROL by CL is constant time; the
/// N3 version branched on n == 0, and n can come from state bytes in the bow).
#[inline(always)]
fn rotl8(x: u8, n: u32) -> u8 {
    x.rotate_left(n & 7)
}

#[cfg(any(test, feature = "lab"))]
mod table_ref {
    //! Old N3 table pieces (NOT constant time), test / lab only.
    use super::*;

    pub(super) struct Tables {
        pub s: Vec<[u8; 256]>,
        pub si: Vec<[u8; 256]>,
        pub s2: Vec<[u8; 256]>,
        pub si2: Vec<[u8; 256]>,
        pub sm: Vec<[u8; 256]>,
        pub sim: Vec<[u8; 256]>,
    }

    impl Tables {
        pub fn new(c: &Cipher) -> Tables {
            let mut t = Tables { s: vec![], si: vec![], s2: vec![], si2: vec![], sm: vec![], sim: vec![] };
            for rd in &c.rounds {
                let (a, b) = key_ct::tables_from_keyed(&rd.ks);
                t.s.push(a);
                t.si.push(b);
                let (a, b) = key_ct::tables_from_keyed(&rd.ks2);
                t.s2.push(a);
                t.si2.push(b);
                let (a, b) = key_ct::tables_from_keyed(&rd.ksm);
                t.sm.push(a);
                t.sim.push(b);
            }
            t
        }
    }

    pub(super) fn sub_bytes(g: &mut [u8; BLOCK_LEN], box_: &[u8; 256]) {
        for b in g.iter_mut() {
            *b = box_[*b as usize];
        }
    }

    fn rotl8_old(x: u8, n: u32) -> u8 {
        let n = n & 7;
        if n == 0 {
            x
        } else {
            x.rotate_left(n)
        }
    }

    fn stroke(u: u8, v: u8, p: u8, inv: bool) -> (u8, u8) {
        let r1 = BOW_ROT_BASE + (p as u32 % BOW_ROT_MOD);
        let r2 = BOW_ROT_BASE + ((p as u32 >> BOW_R2_SHIFT) % BOW_ROT_MOD);
        if !inv {
            let u = u.wrapping_add(rotl8_old(v, r1));
            let v = v ^ rotl8_old(u, r2);
            (u, v)
        } else {
            let v = v ^ rotl8_old(u, r2);
            let u = u.wrapping_sub(rotl8_old(v, r1));
            (u, v)
        }
    }

    pub(super) fn bow(g: &mut [u8; BLOCK_LEN], inverse: bool) {
        for f in 0..NF {
            let mut s = [0u8; 8];
            s.copy_from_slice(&g[idx(f, 0)..idx(f, 0) + 8]);
            if !inverse {
                for (st, &k) in BOW_STROKES.iter().zip(BOW_PRESSURE_ROT.iter()) {
                    let (i, j, p) = *st;
                    let (u, v) = stroke(s[i], s[j], rotl8_old(s[p], k), false);
                    s[i] = u;
                    s[j] = v;
                }
            } else {
                for (st, &k) in BOW_STROKES.iter().zip(BOW_PRESSURE_ROT.iter()).rev() {
                    let (i, j, p) = *st;
                    let (u, v) = stroke(s[i], s[j], rotl8_old(s[p], k), true);
                    s[i] = u;
                    s[j] = v;
                }
            }
            g[idx(f, 0)..idx(f, 0) + 8].copy_from_slice(&s);
        }
    }
}

fn bow_stroke(u: u8, v: u8, p: u8) -> (u8, u8) {
    let r1 = BOW_ROT_BASE + (p as u32 % BOW_ROT_MOD);
    let r2 = BOW_ROT_BASE + ((p as u32 >> BOW_R2_SHIFT) % BOW_ROT_MOD);
    let u = u.wrapping_add(rotl8(v, r1));
    let v = v ^ rotl8(u, r2);
    (u, v)
}

fn unbow_stroke(u: u8, v: u8, p: u8) -> (u8, u8) {
    let r1 = BOW_ROT_BASE + (p as u32 % BOW_ROT_MOD);
    let r2 = BOW_ROT_BASE + ((p as u32 >> BOW_R2_SHIFT) % BOW_ROT_MOD);
    let v = v ^ rotl8(u, r2);
    let u = u.wrapping_sub(rotl8(v, r1));
    (u, v)
}

fn bow(g: &mut [u8; BLOCK_LEN], inverse: bool) {
    for f in 0..NF {
        let mut s = [0u8; 8];
        s.copy_from_slice(&g[idx(f, 0)..idx(f, 0) + 8]);
        if !inverse {
            for (stroke, &k) in BOW_STROKES.iter().zip(BOW_PRESSURE_ROT.iter()) {
                let (i, j, p) = *stroke;
                let (u, v) = bow_stroke(s[i], s[j], rotl8(s[p], k));
                s[i] = u;
                s[j] = v;
            }
        } else {
            for (stroke, &k) in BOW_STROKES.iter().zip(BOW_PRESSURE_ROT.iter()).rev() {
                let (i, j, p) = *stroke;
                let (u, v) = unbow_stroke(s[i], s[j], rotl8(s[p], k));
                s[i] = u;
                s[j] = v;
            }
        }
        g[idx(f, 0)..idx(f, 0) + 8].copy_from_slice(&s);
    }
}


#[cfg(feature = "lab")]
pub fn run_layer_profile_only() {
    let seed: [u8; SEED_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(0xA5));
    let nonce: [u8; NONCE_LEN] = core::array::from_fn(|i| i as u8 + 1);
    let c = Cipher::with_backend(&seed, &nonce, Backend::detect()).expect("backend");
    println!("backend={}", c.backend().name());
    #[cfg(target_arch = "x86_64")]
    if let Some(ref key) = c.gfni {
        gfni::run_layer_profile(key);
    }
}

impl Zeroize for Cipher {
    fn zeroize(&mut self) {
        self.zeroize_secret();
    }
}

impl Drop for Cipher {
    fn drop(&mut self) {
        self.zeroize();
    }
}


#[cfg(test)]
mod branch;
#[cfg(test)]
mod fallback_tests;
#[cfg(test)]
mod aead_tests;
#[cfg(test)]
mod aead_pv_tests;
#[cfg(test)]
mod aead_seg_tests;
#[cfg(test)]
mod aead_pvseg_tests;
#[cfg(test)]
mod aead_pvseg_attack_tests;
#[cfg(test)]
mod aead_pvseg2_attack_tests;
#[cfg(test)]
mod n4_kat_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_one() {
        let mut seed = [0u8; SEED_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        let mut pt = [0u8; BLOCK_LEN];
        for i in 0..SEED_LEN {
            seed[i] = (3u8.wrapping_mul(i as u8)).wrapping_add(7);
        }
        for i in 0..NONCE_LEN {
            nonce[i] = i as u8;
        }
        for i in 0..BLOCK_LEN {
            pt[i] = (5u8.wrapping_mul(i as u8)).wrapping_add(1);
        }
        let c = Cipher::new(&seed, &nonce);
        let ct = c.encrypt_block(&pt);
        let pt2 = c.decrypt_block(&ct);
        assert_eq!(pt, pt2);
        assert_ne!(pt, ct);
        let ct_p = c.encrypt_block_portable(&pt);
        assert_eq!(ct, ct_p, "GFNI and portable encrypt must match");
        assert_eq!(c.decrypt_block_portable(&ct_p), pt);
    }

    fn hex_to_arr<const N: usize>(s: &str) -> [u8; N] {
        let mut a = [0u8; N];
        for i in 0..N {
            a[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        a
    }

    fn parse_vector_records(raw: &str) -> Vec<[String; 5]> {
        let keys = ["name", "seed", "nonce", "pt", "ct"];
        let toks: Vec<&str> = raw.split('"').collect();
        let mut recs = Vec::new();
        let mut cur = [String::new(), String::new(), String::new(), String::new(), String::new()];
        let mut have = 0u8;
        let mut i = 0;
        while i + 2 < toks.len() {
            if let Some(idx) = keys.iter().position(|&x| x == toks[i]) {
                cur[idx] = toks[i + 2].to_string();
                have |= 1 << idx;
                if have == 0b11111 {
                    recs.push(cur.clone());
                    have = 0;
                }
            }
            i += 1;
        }
        recs
    }

    #[test]
    fn fix1_vectors_match_portable_and_gfni() {
        let raw = include_str!("../../vectors/n4mix_vectors.json");
        let recs = parse_vector_records(raw);
        assert!(recs.len() >= 5, "parsed {} vectors", recs.len());
        for rec in &recs {
            let seed = hex_to_arr::<SEED_LEN>(&rec[1]);
            let nonce = hex_to_arr::<NONCE_LEN>(&rec[2]);
            let pt = hex_to_arr::<BLOCK_LEN>(&rec[3]);
            let ct_exp = hex_to_arr::<BLOCK_LEN>(&rec[4]);
            let c = Cipher::new(&seed, &nonce);
            let ct_p = c.encrypt_block_portable(&pt);
            assert_eq!(ct_p, ct_exp, "portable mismatch on {}", rec[0]);
            let ct = c.encrypt_block(&pt);
            assert_eq!(ct, ct_exp, "dispatch mismatch on {}", rec[0]);
            assert_eq!(c.decrypt_block(&ct), pt);
            assert_eq!(c.decrypt_block_portable(&ct_p), pt);
        }
    }

    #[test]
    fn random_10k_gfni_matches_portable() {
        let mut st = 0xC0FF_EE12_3456_7891u64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        let mut fill = |buf: &mut [u8]| {
            let mut i = 0;
            while i < buf.len() {
                let r = next().to_le_bytes();
                let n = (buf.len() - i).min(8);
                buf[i..i + n].copy_from_slice(&r[..n]);
                i += n;
            }
        };
        let mut n = 0usize;
        while n < 10_000 {
            let mut seed = [0u8; SEED_LEN];
            let mut nonce = [0u8; NONCE_LEN];
            fill(&mut seed);
            fill(&mut nonce);
            if seed.iter().all(|&b| b == 0) {
                seed[0] = 1;
            }
            let c = Cipher::new(&seed, &nonce);
            // 500 blocks per key, 20 keys
            for _ in 0..500 {
                let mut pt = [0u8; BLOCK_LEN];
                fill(&mut pt);
                let ct_p = c.encrypt_block_portable(&pt);
                let ct = c.encrypt_block(&pt);
                assert_eq!(ct, ct_p);
                assert_eq!(c.decrypt_block(&ct), pt);
                assert_eq!(c.decrypt_block_portable(&ct_p), pt);
                n += 1;
            }
        }
        assert_eq!(n, 10_000);
    }

    fn packed_width_match_portable(width: usize, seed_tag: u64) {
        let mut st = seed_tag;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        let mut fill = |buf: &mut [u8]| {
            let mut i = 0;
            while i < buf.len() {
                let r = next().to_le_bytes();
                let n = (buf.len() - i).min(8);
                buf[i..i + n].copy_from_slice(&r[..n]);
                i += n;
            }
        };
        let mut seed = [0u8; SEED_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        fill(&mut seed);
        fill(&mut nonce);
        seed[0] |= 1;
        let c = Cipher::new(&seed, &nonce);
        let mut blocks = vec![[0u8; BLOCK_LEN]; width];
        let mut expect = vec![[0u8; BLOCK_LEN]; width];
        for b in 0..width {
            fill(&mut blocks[b]);
            expect[b] = c.encrypt_block_portable(&blocks[b]);
        }
        c.encrypt_blocks(&mut blocks);
        assert_eq!(blocks, expect, "encrypt_blocks width={width}");
        let cts = blocks.clone();
        let mut rec = cts.clone();
        c.decrypt_blocks(&mut rec);
        let mut rec_p = cts.clone();
        for b in 0..width {
            rec_p[b] = c.decrypt_block_portable(&cts[b]);
        }
        assert_eq!(rec, rec_p, "decrypt_blocks width={width}");
    }

    #[test]
    fn packed_4_and_8_match_portable() {
        packed_width_match_portable(4, 0x1111_2222_3333_4444);
        packed_width_match_portable(8, 0x1111_2222_3333_4445);
    }

    #[test]
    fn packed_16_and_32_and_remainders_match_portable() {
        packed_width_match_portable(16, 0x1111_2222_3333_4410);
        packed_width_match_portable(32, 0x1111_2222_3333_4420);
        // remainders exercise the dispatcher (32+8+4+1, 16+1, 5)
        packed_width_match_portable(5, 0x1111_2222_3333_4005);
        packed_width_match_portable(17, 0x1111_2222_3333_4017);
        packed_width_match_portable(45, 0x1111_2222_3333_4045);
    }

    #[test]
    fn packed_64_and_sliced_remainders_match_portable() {
        packed_width_match_portable(64, 0x1111_2222_3333_4464);
        packed_width_match_portable(32, 0x1111_2222_3333_4432); // sliced-32
        packed_width_match_portable(65, 0x1111_2222_3333_4065); // 64 + 1
        packed_width_match_portable(96, 0x1111_2222_3333_4096); // 64 + 32
        packed_width_match_portable(80, 0x1111_2222_3333_4080); // 64 + 16
    }

    fn ddt_max(box_: &[u8; 256]) -> u32 {
        let mut ddt = [[0u32; 256]; 256];
        for x in 0..256 {
            for dx in 0..256 {
                let dy = box_[x] ^ box_[x ^ dx];
                ddt[dx][dy as usize] += 1;
            }
        }
        let mut m = 0u32;
        for dx in 1..256 {
            for dy in 0..256 {
                if ddt[dx][dy] > m {
                    m = ddt[dx][dy];
                }
            }
        }
        m
    }

    struct TestTabs {
        s: [u8; 256],
        si: [u8; 256],
        s2: [u8; 256],
        si2: [u8; 256],
        sm: [u8; 256],
        sim: [u8; 256],
        bridge: [u8; 64],
    }

    #[test]
    fn key_schedule_sboxes_distinct_bijective_and_sm4_ddt() {
        let sm4_max = ddt_max(&SM4_SBOX);
        assert_eq!(sm4_max, 4, "unexpected SM4 DDT max {sm4_max}");
        let mut st = 0xA5A5_C3C3_1234_5678u64;
        let mut next = || {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st
        };
        let mut fill = |buf: &mut [u8]| {
            let mut i = 0;
            while i < buf.len() {
                let r = next().to_le_bytes();
                let n = (buf.len() - i).min(8);
                buf[i..i + n].copy_from_slice(&r[..n]);
                i += n;
            }
        };
        // 32 random keys: every S/S2/S_mid bijective and pairwise distinct,
        // every bridge a permutation. DDT checked on the first 4 keys.
        for k in 0..32 {
            let mut seed = [0u8; SEED_LEN];
            let mut nonce = [0u8; NONCE_LEN];
            fill(&mut seed);
            fill(&mut nonce);
            seed[0] |= 1;
            let c = Cipher::new(&seed, &nonce);
            assert_eq!(c.rounds.len(), NR);
            for (r, rd) in c.rounds.iter().enumerate() {
                let (s, si) = key_ct::tables_from_keyed(&rd.ks);
                let (s2, si2) = key_ct::tables_from_keyed(&rd.ks2);
                let (sm, sim) = key_ct::tables_from_keyed(&rd.ksm);
                let rd = TestTabs { s, si, s2, si2, sm, sim, bridge: rd.bridge };
                let mut seen = [false; 256];
                for x in 0..256 {
                    seen[rd.s[x] as usize] = true;
                    assert_eq!(rd.si[rd.s[x] as usize], x as u8);
                    assert_eq!(rd.si2[rd.s2[x] as usize], x as u8);
                    assert_eq!(rd.sim[rd.sm[x] as usize], x as u8);
                }
                assert!(seen.iter().all(|&b| b), "S not bijective r={r} k={k}");
                assert_ne!(rd.s, rd.s2, "S == S2 r={r} k={k}");
                assert_ne!(rd.s, rd.sm, "S == S_mid r={r} k={k}");
                assert_ne!(rd.s2, rd.sm, "S2 == S_mid r={r} k={k}");
                let mut got = [false; 64];
                for i in 0..64 {
                    got[rd.bridge[i] as usize] = true;
                }
                assert!(got.iter().all(|&b| b), "bridge not a perm r={r} k={k}");
            }
            if k < 4 {
                for rd in &c.rounds {
                    assert_eq!(ddt_max(&crate::sbox_ct::fwd_table(&rd.ks)), sm4_max);
                    assert_eq!(ddt_max(&crate::sbox_ct::fwd_table(&rd.ks2)), sm4_max);
                    assert_eq!(ddt_max(&crate::sbox_ct::fwd_table(&rd.ksm)), sm4_max);
                }
            }
        }
    }
}

/// Lab-only hooks to time the keyed S-box on its own (n3dudect_sbox).
#[cfg(feature = "lab")]
pub mod lab_sbox {
    use crate::key_ct;
    use crate::sbox_aff::KeyedSbox;

    pub const KEY_BYTES: usize = 2 * key_ct::GL2_LEN + 2;

    pub struct LabSbox {
        ks: KeyedSbox,
        fwd: [u8; 256],
    }

    impl LabSbox {
        /// Same derivation as one key-schedule S-box: two GL(8,2) matrices from
        /// sponge-style bytes plus two XOR constants.
        pub fn from_bytes(b: &[u8; KEY_BYTES]) -> LabSbox {
            let g = key_ct::GL2_LEN;
            let a1 = key_ct::gl2_from_bytes(b[..g].try_into().unwrap());
            let a2 = key_ct::gl2_from_bytes(b[g..2 * g].try_into().unwrap());
            let ks = KeyedSbox::new(&a1, b[2 * g], &a2, b[2 * g + 1]);
            let fwd = crate::sbox_ct::fwd_table(&ks);
            LabSbox { ks, fwd }
        }
        /// N4 constant-time forward S-box over a buffer.
        pub fn fwd_ct(&self, x: &mut [u8]) {
            crate::sbox_ct::sub_bytes(x, &self.ks, false)
        }
        /// N4 constant-time inverse S-box over a buffer.
        pub fn inv_ct(&self, x: &mut [u8]) {
            crate::sbox_ct::sub_bytes(x, &self.ks, true)
        }
        /// Old N3 style: secret-indexed 256-byte table lookup (control only).
        pub fn fwd_table(&self, x: &mut [u8]) {
            for b in x.iter_mut() {
                *b = self.fwd[*b as usize];
            }
        }
    }
}
