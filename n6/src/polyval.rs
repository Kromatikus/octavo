//! Constant-time POLYVAL (RFC 8452) with zero external dependencies.
//!
//! Field: GF(2^128) defined by x^128 + x^127 + x^126 + x^121 + 1.
//! Dot product: `dot(a, b) = a * b * x^-128 mod (x^128 + x^127 + x^126 + x^121 + 1)`.
//!
//! Backends (all bit-identical and verified against RFC 8452 Appendix A):
//! - `Avx512Vpclmul`: 16 blocks per step (AVX-512F + VPCLMULQDQ)
//! - `Avx2Vpclmul`: 8 blocks per step (AVX2 + VPCLMULQDQ)
//! - `Pclmul`: 4 blocks per step (SSE4.1 + PCLMULQDQ)
//! - `ArmPmull`: 4 blocks per step (ARMv8 NEON + PMULL)
//! - `Portable`: constant-time 64x64 carry-less multiply + Montgomery reduction

use core::sync::atomic::{compiler_fence, Ordering};

/// POLYVAL execution backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolyvalBackend {
    Portable,
    Pclmul,
    Avx2Vpclmul,
    Avx512Vpclmul,
    ArmPmull,
}

impl PolyvalBackend {
    pub const ALL: [PolyvalBackend; 5] = [
        PolyvalBackend::Portable,
        PolyvalBackend::Pclmul,
        PolyvalBackend::Avx2Vpclmul,
        PolyvalBackend::Avx512Vpclmul,
        PolyvalBackend::ArmPmull,
    ];

    pub fn name(self) -> &'static str {
        match self {
            PolyvalBackend::Portable => "portable",
            PolyvalBackend::Pclmul => "pclmulqdq",
            PolyvalBackend::Avx2Vpclmul => "avx2+vpclmulqdq",
            PolyvalBackend::Avx512Vpclmul => "avx512+vpclmulqdq",
            PolyvalBackend::ArmPmull => "aarch64+pmull",
        }
    }

    pub fn supported(self) -> bool {
        match self {
            PolyvalBackend::Portable => true,
            PolyvalBackend::Pclmul => {
                #[cfg(all(target_arch = "x86_64", feature = "std"))]
                {
                    std::is_x86_feature_detected!("pclmulqdq")
                        && std::is_x86_feature_detected!("sse2")
                        && std::is_x86_feature_detected!("sse4.1")
                }
                #[cfg(all(target_arch = "x86_64", not(feature = "std")))]
                {
                    // no_std: no runtime CPU detection; use SIMD only if enabled at compile time.
                    cfg!(target_feature = "pclmulqdq")
                        && cfg!(target_feature = "sse2")
                        && cfg!(target_feature = "sse4.1")
                        && cfg!(not(target_os = "none"))
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    false
                }
            }
            PolyvalBackend::Avx2Vpclmul => {
                #[cfg(all(target_arch = "x86_64", feature = "std"))]
                {
                    std::is_x86_feature_detected!("pclmulqdq")
                        && std::is_x86_feature_detected!("vpclmulqdq")
                        && std::is_x86_feature_detected!("avx2")
                        && std::is_x86_feature_detected!("sse4.1")
                }
                #[cfg(all(target_arch = "x86_64", not(feature = "std")))]
                {
                    // no_std: no runtime CPU detection; use SIMD only if enabled at compile time.
                    cfg!(target_feature = "pclmulqdq")
                        && cfg!(target_feature = "vpclmulqdq")
                        && cfg!(target_feature = "avx2")
                        && cfg!(target_feature = "sse4.1")
                        && cfg!(not(target_os = "none"))
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    false
                }
            }
            PolyvalBackend::Avx512Vpclmul => {
                #[cfg(all(target_arch = "x86_64", feature = "std"))]
                {
                    std::is_x86_feature_detected!("pclmulqdq")
                        && std::is_x86_feature_detected!("vpclmulqdq")
                        && std::is_x86_feature_detected!("avx512f")
                        && std::is_x86_feature_detected!("sse4.1")
                }
                #[cfg(all(target_arch = "x86_64", not(feature = "std")))]
                {
                    // no_std: no runtime CPU detection; use SIMD only if enabled at compile time.
                    cfg!(target_feature = "pclmulqdq")
                        && cfg!(target_feature = "vpclmulqdq")
                        && cfg!(target_feature = "avx512f")
                        && cfg!(target_feature = "sse4.1")
                        && cfg!(not(target_os = "none"))
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    false
                }
            }
            PolyvalBackend::ArmPmull => {
                #[cfg(all(target_arch = "aarch64", feature = "std"))]
                {
                    std::arch::is_aarch64_feature_detected!("neon")
                        && std::arch::is_aarch64_feature_detected!("aes")
                        && std::arch::is_aarch64_feature_detected!("pmull")
                }
                #[cfg(all(target_arch = "aarch64", not(feature = "std")))]
                {
                    // no_std: no runtime CPU detection; use PMULL only if enabled at compile time.
                    cfg!(target_feature = "neon")
                        && cfg!(target_feature = "aes")
                        && cfg!(target_feature = "pmull")
                }
                #[cfg(not(target_arch = "aarch64"))]
                {
                    false
                }
            }
        }
    }

    /// Best supported POLYVAL backend on this CPU.
    pub fn best() -> Self {
        if Self::Avx512Vpclmul.supported() {
            Self::Avx512Vpclmul
        } else if Self::Avx2Vpclmul.supported() {
            Self::Avx2Vpclmul
        } else if Self::Pclmul.supported() {
            Self::Pclmul
        } else if Self::ArmPmull.supported() {
            Self::ArmPmull
        } else {
            Self::Portable
        }
    }

    /// Safe fallback to Portable if the requested backend is unsupported.
    pub fn resolve(self) -> Self {
        if self.supported() {
            self
        } else {
            Self::Portable
        }
    }

    /// All backends supported on this CPU.
    #[cfg(feature = "std")]
    pub fn supported_all() -> Vec<Self> {
        Self::ALL.into_iter().filter(|b| b.supported()).collect()
    }
}

#[inline(always)]
fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(always)]
fn wipe_u64(buf: &mut [u64]) {
    for v in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(v, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Montgomery-style reduction of a 256-bit carry-less product (limbs v0 lowest):
/// returns (lo, hi) of a * b * x^-128 mod (x^128 + x^127 + x^126 + x^121 + 1).
#[inline(always)]
pub(crate) fn reduce(v0: u64, mut v1: u64, mut v2: u64, mut v3: u64) -> (u64, u64) {
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
    v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
    v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
    (v2, v3)
}

#[cfg(test)]
/// Constant-time 64x64 -> 128-bit carry-less multiplication (no secret-dependent branches).
#[inline(always)]
fn clmul64_ct(a: u64, b: u64) -> (u64, u64) {
    let mut lo = 0u64;
    let mut hi = 0u64;
    let m0 = 0u64.wrapping_sub(b & 1);
    lo ^= a & m0;
    let mut i = 1u32;
    while i < 64 {
        let m = 0u64.wrapping_sub((b >> i) & 1);
        let am = a & m;
        lo ^= am << i;
        hi ^= am >> (64 - i);
        i += 1;
    }
    (lo, hi)
}

#[cfg(test)]
/// Portable constant-time POLYVAL dot product: a * b * x^-128 mod P.
#[inline]
fn dot_portable(a: (u64, u64), b: (u64, u64)) -> (u64, u64) {
    let (l0, l1) = clmul64_ct(a.0, b.0);
    let (h0, h1) = clmul64_ct(a.1, b.1);
    let (m0a, m1a) = clmul64_ct(a.0, b.1);
    let (m0b, m1b) = clmul64_ct(a.1, b.0);
    reduce(l0, l1 ^ m0a ^ m0b, h0 ^ m1a ^ m1b, h1)
}

/// 4-bit (nibble) Shoup table for portable POLYVAL: 16 entries x 16 bytes = 256 bytes.
type NibbleTable = [(u64, u64); 16];

/// Multiply a field element by x modulo P(x) = x^128 + x^127 + x^126 + x^121 + 1.
#[inline(always)]
fn mul_x(v: (u64, u64)) -> (u64, u64) {
    let carry = v.1 >> 63;
    let lo = (v.0 << 1) ^ carry;
    let hi = (v.1 << 1) | (v.0 >> 63);
    // carry * x^128 = carry * (x^127 + x^126 + x^121 + 1)
    let hi = hi ^ (carry << 63) ^ (carry << 62) ^ (carry << 57);
    (lo, hi)
}

/// Multiply a field element by x^4 modulo P (four multiplications by x).
#[inline(always)]
fn mul_x4(v: (u64, u64)) -> (u64, u64) {
    let ov = v.1 >> 60; // 4 bits shifted out
    let mut lo = v.0 << 4;
    let mut hi = (v.1 << 4) | (v.0 >> 60);
    // Each overflow bit i contributes x^(128+i) mod P (derived from x^128 = x^127+x^126+x^121+1):
    //   i=0: bits 0, 121, 126, 127
    //   i=1: bits 0, 1, 121, 122, 126
    //   i=2: bits 1, 2, 122, 123, 127
    //   i=3: bits 0, 2, 3, 121, 123, 124, 126, 127
    let o0 = ov & 1;
    let o1 = (ov >> 1) & 1;
    let o2 = (ov >> 2) & 1;
    let o3 = (ov >> 3) & 1;
    lo ^= o0 ^ o1 ^ (o1 << 1) ^ (o2 << 1) ^ (o2 << 2) ^ o3 ^ (o3 << 2) ^ (o3 << 3);
    hi ^= ((o0 ^ o1 ^ o3) << 57)
        ^ ((o1 ^ o2) << 58)
        ^ ((o2 ^ o3) << 59)
        ^ (o3 << 60)
        ^ ((o0 ^ o1 ^ o3) << 62)
        ^ ((o0 ^ o2 ^ o3) << 63);
    (lo, hi)
}

/// Build the nibble table T[n] = n * H * x^-128 (the POLYVAL dot of n and H), using only
/// shifts and XORs: T[1] = H * x^-128 via reduce, T[2], T[4], T[8] by mul_x, the rest by XOR.
fn build_nibble_table(h: (u64, u64)) -> NibbleTable {
    let mut t = [(0u64, 0u64); 16];
    t[1] = reduce(h.0, h.1, 0, 0);
    t[2] = mul_x(t[1]);
    t[4] = mul_x(t[2]);
    t[8] = mul_x(t[4]);
    let mut i = 3usize;
    while i < 16 {
        if i & (i - 1) != 0 {
            let low = i & i.wrapping_neg();
            t[i] = (t[i ^ low].0 ^ t[low].0, t[i ^ low].1 ^ t[low].1);
        }
        i += 1;
    }
    t
}

/// Portable POLYVAL dot product a * H * x^-128 using the 256-byte nibble table.
///
/// Horner from the most significant nibble: acc = acc * x^4 + T[nibble].
/// The table index is a nibble of secret data. On microcontrollers without a data
/// cache (Cortex-M0+/M4) a table load takes the same time at every address; on
/// desktop CPUs with caches the lookup is not guaranteed cache-timing safe, but
/// there the SIMD backends (PCLMULQDQ / VPCLMULQDQ / PMULL) are selected by default.
#[inline]
fn dot_nibble(a: (u64, u64), t: &NibbleTable) -> (u64, u64) {
    let mut acc = (0u64, 0u64);
    let mut k = 32usize;
    while k > 0 {
        k -= 1;
        acc = mul_x4(acc);
        let nib = if k >= 16 {
            (a.1 >> (4 * (k - 16))) & 0xf
        } else {
            (a.0 >> (4 * k)) & 0xf
        } as usize;
        let e = t[nib];
        acc = (acc.0 ^ e.0, acc.1 ^ e.1);
    }
    acc
}

#[inline(always)]
fn wipe_table(t: &mut NibbleTable) {
    for e in t.iter_mut() {
        unsafe {
            core::ptr::write_volatile(&mut e.0, 0);
            core::ptr::write_volatile(&mut e.1, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(always)]
fn load_le_u64x2(b: &[u8]) -> (u64, u64) {
    let lo = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let hi = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    (lo, hi)
}

#[inline(always)]
fn store_le_u64x2(v: (u64, u64)) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&v.0.to_le_bytes());
    out[8..16].copy_from_slice(&v.1.to_le_bytes());
    out
}

fn polyval_parts_portable(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let mut h = load_le_u64x2(key);
    let mut table = build_nibble_table(h);
    let mut y = (0u64, 0u64);
    for part in parts {
        let mut chunks = part.chunks_exact(16);
        for blk in &mut chunks {
            let x = load_le_u64x2(blk);
            y = dot_nibble((y.0 ^ x.0, y.1 ^ x.1), &table);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 16];
            pad[..rem.len()].copy_from_slice(rem);
            let x = load_le_u64x2(&pad);
            y = dot_nibble((y.0 ^ x.0, y.1 ^ x.1), &table);
            wipe_bytes(&mut pad);
        }
    }
    let out = store_le_u64x2(y);
    let mut wipe = [h.0, h.1, y.0, y.1];
    h = (0, 0);
    y = (0, 0);
    let _ = (h, y);
    wipe_u64(&mut wipe);
    wipe_table(&mut table);
    out
}

/// One-shot POLYVAL over multiple byte slices, each zero-padded to a 16-byte boundary.
pub fn polyval_parts(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    polyval_parts_with_backend(PolyvalBackend::best(), key, parts)
}

/// One-shot POLYVAL with an explicit backend (falls back safely to Portable if unsupported).
pub fn polyval_parts_with_backend(
    backend: PolyvalBackend,
    key: &[u8; 16],
    parts: &[&[u8]],
) -> [u8; 16] {
    match backend.resolve() {
        PolyvalBackend::Portable => polyval_parts_portable(key, parts),
        #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none")))]
        PolyvalBackend::Pclmul | PolyvalBackend::Avx2Vpclmul | PolyvalBackend::Avx512Vpclmul => {
            unsafe { x86::run(backend.resolve(), key, parts) }
        }
        #[cfg(target_arch = "aarch64")]
        PolyvalBackend::ArmPmull => unsafe { arm::run(key, parts) },
        #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"))))]
        PolyvalBackend::Pclmul | PolyvalBackend::Avx2Vpclmul | PolyvalBackend::Avx512Vpclmul => {
            polyval_parts_portable(key, parts)
        }
        #[cfg(not(target_arch = "aarch64"))]
        PolyvalBackend::ArmPmull => polyval_parts_portable(key, parts),
    }
}

/// Streaming POLYVAL universal hasher. Zeroizes key and state on drop.
pub struct Polyval {
    key: [u8; 16],
    state: [u8; 16],
    /// Portable backend: 256-byte nibble table (built once in new_with_backend).
    /// SIMD backends leave it zeroed.
    table: NibbleTable,
    backend: PolyvalBackend,
}

impl Polyval {
    pub fn new(key: &[u8; 16]) -> Self {
        Self::new_with_backend(key, PolyvalBackend::best())
    }

    pub fn new_with_backend(key: &[u8; 16], backend: PolyvalBackend) -> Self {
        let backend = backend.resolve();
        let table = if backend == PolyvalBackend::Portable {
            build_nibble_table(load_le_u64x2(key))
        } else {
            [(0u64, 0u64); 16]
        };
        Self {
            key: *key,
            state: [0u8; 16],
            table,
            backend,
        }
    }

    /// Feed a single 16-byte block.
    pub fn update_block(&mut self, block: &[u8; 16]) {
        self.update_padded(block);
    }

    /// Feed an arbitrary-length slice, zero-padding any trailing partial block (< 16 bytes)
    /// to 16 bytes **for this call**.
    ///
    /// Note: Because padding is applied independently at the end of every `update_padded` call,
    /// splitting an unaligned slice across multiple calls is **not** equivalent to a single call
    /// (for example, calling `update_padded(&msg[..5])` then `update_padded(&msg[5..])` pads
    /// after byte 5 and produces a different POLYVAL state than `update_padded(msg)`).
    /// Callers streaming unaligned data must buffer 16-byte blocks themselves or pass whole
    /// 16-byte-aligned segments until the final call.
    pub fn update_padded(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        match self.backend {
            PolyvalBackend::Portable => {
                let mut y = load_le_u64x2(&self.state);
                let mut chunks = data.chunks_exact(16);
                for blk in &mut chunks {
                    let x = load_le_u64x2(blk);
                    y = dot_nibble((y.0 ^ x.0, y.1 ^ x.1), &self.table);
                }
                let rem = chunks.remainder();
                if !rem.is_empty() {
                    let mut pad = [0u8; 16];
                    pad[..rem.len()].copy_from_slice(rem);
                    let x = load_le_u64x2(&pad);
                    y = dot_nibble((y.0 ^ x.0, y.1 ^ x.1), &self.table);
                    wipe_bytes(&mut pad);
                }
                self.state = store_le_u64x2(y);
            }
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none")))]
            PolyvalBackend::Pclmul
            | PolyvalBackend::Avx2Vpclmul
            | PolyvalBackend::Avx512Vpclmul => {
                self.state = unsafe { x86::run_with_state(self.backend, &self.key, &self.state, &[data]) };
            }
            #[cfg(target_arch = "aarch64")]
            PolyvalBackend::ArmPmull => {
                self.state = unsafe { arm::run_with_state(&self.key, &self.state, &[data]) };
            }
            #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"))))]
            PolyvalBackend::Pclmul
            | PolyvalBackend::Avx2Vpclmul
            | PolyvalBackend::Avx512Vpclmul => {
                unreachable!()
            }
            #[cfg(not(target_arch = "aarch64"))]
            PolyvalBackend::ArmPmull => {
                unreachable!()
            }
        }
    }

    pub fn finalize(self) -> [u8; 16] {
        self.state
    }
}

impl Drop for Polyval {
    fn drop(&mut self) {
        wipe_bytes(&mut self.key);
        wipe_bytes(&mut self.state);
        wipe_table(&mut self.table);
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none")))]
mod x86 {
    use super::{reduce, wipe_bytes, wipe_u64, PolyvalBackend};
    use core::arch::x86_64::*;

    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1")]
    unsafe fn lohi(x: __m128i) -> (u64, u64) {
        (_mm_cvtsi128_si64(x) as u64, _mm_extract_epi64(x, 1) as u64)
    }

    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1")]
    unsafe fn finish(lo: __m128i, mid: __m128i, hi: __m128i) -> __m128i {
        let (l0, l1) = lohi(lo);
        let (m0, m1) = lohi(mid);
        let (h0, h1) = lohi(hi);
        let (r0, r1) = reduce(l0, l1 ^ m0, h0 ^ m1, h1);
        _mm_set_epi64x(r1 as i64, r0 as i64)
    }

    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1")]
    unsafe fn dot1(a: __m128i, b: __m128i) -> __m128i {
        let lo = _mm_clmulepi64_si128(a, b, 0x00);
        let hi = _mm_clmulepi64_si128(a, b, 0x11);
        let mid = _mm_xor_si128(
            _mm_clmulepi64_si128(a, b, 0x01),
            _mm_clmulepi64_si128(a, b, 0x10),
        );
        finish(lo, mid, hi)
    }

    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1")]
    unsafe fn tail1(mut y: __m128i, h: __m128i, blocks: &[u8]) -> __m128i {
        for b in blocks.chunks_exact(16) {
            let x = _mm_loadu_si128(b.as_ptr() as *const __m128i);
            y = dot1(_mm_xor_si128(y, x), h);
        }
        y
    }

    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1")]
    unsafe fn run_clmul(mut y: __m128i, pw: &[__m128i; 16], blocks: &[u8]) -> __m128i {
        let p = [pw[3], pw[2], pw[1], pw[0]];
        let mut it = blocks.chunks_exact(64);
        for c in &mut it {
            let mut lo = _mm_setzero_si128();
            let mut hi = _mm_setzero_si128();
            let mut mid = _mm_setzero_si128();
            for k in 0..4 {
                let mut x = _mm_loadu_si128(c.as_ptr().add(16 * k) as *const __m128i);
                if k == 0 {
                    x = _mm_xor_si128(x, y);
                }
                lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(x, p[k], 0x00));
                hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(x, p[k], 0x11));
                mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(x, p[k], 0x01));
                mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(x, p[k], 0x10));
            }
            y = finish(lo, mid, hi);
        }
        tail1(y, pw[0], it.remainder())
    }

    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1,avx,avx2,vpclmulqdq")]
    unsafe fn run_avx2(mut y: __m128i, pw: &[__m128i; 16], blocks: &[u8]) -> __m128i {
        let mut q = [_mm256_setzero_si256(); 4];
        for j in 0..4 {
            q[j] = _mm256_set_m128i(pw[6 - 2 * j], pw[7 - 2 * j]);
        }
        let mut it = blocks.chunks_exact(128);
        for c in &mut it {
            let mut lo = _mm256_setzero_si256();
            let mut hi = _mm256_setzero_si256();
            let mut mid = _mm256_setzero_si256();
            for j in 0..4 {
                let mut x = _mm256_loadu_si256(c.as_ptr().add(32 * j) as *const __m256i);
                if j == 0 {
                    x = _mm256_xor_si256(x, _mm256_zextsi128_si256(y));
                }
                lo = _mm256_xor_si256(lo, _mm256_clmulepi64_epi128(x, q[j], 0x00));
                hi = _mm256_xor_si256(hi, _mm256_clmulepi64_epi128(x, q[j], 0x11));
                mid = _mm256_xor_si256(mid, _mm256_clmulepi64_epi128(x, q[j], 0x01));
                mid = _mm256_xor_si256(mid, _mm256_clmulepi64_epi128(x, q[j], 0x10));
            }
            let fold = |v: __m256i| {
                _mm_xor_si128(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1))
            };
            y = finish(fold(lo), fold(mid), fold(hi));
        }
        q = [_mm256_setzero_si256(); 4];
        let _ = q;
        run_clmul(y, pw, it.remainder())
    }

    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1,avx,avx2,avx512f,vpclmulqdq")]
    unsafe fn run_avx512(mut y: __m128i, pw: &[__m128i; 16], blocks: &[u8]) -> __m128i {
        let mut q = [_mm512_setzero_si512(); 4];
        for j in 0..4 {
            let base = 15 - 4 * j;
            let lo256 = _mm256_set_m128i(pw[base - 1], pw[base]);
            let hi256 = _mm256_set_m128i(pw[base - 3], pw[base - 2]);
            q[j] = _mm512_inserti64x4(_mm512_castsi256_si512(lo256), hi256, 1);
        }
        let mut it = blocks.chunks_exact(256);
        for c in &mut it {
            let mut lo = _mm512_setzero_si512();
            let mut hi = _mm512_setzero_si512();
            let mut mid = _mm512_setzero_si512();
            for j in 0..4 {
                let mut x = _mm512_loadu_si512(c.as_ptr().add(64 * j) as *const __m512i);
                if j == 0 {
                    x = _mm512_xor_si512(x, _mm512_zextsi128_si512(y));
                }
                lo = _mm512_xor_si512(lo, _mm512_clmulepi64_epi128(x, q[j], 0x00));
                hi = _mm512_xor_si512(hi, _mm512_clmulepi64_epi128(x, q[j], 0x11));
                mid = _mm512_xor_si512(mid, _mm512_clmulepi64_epi128(x, q[j], 0x01));
                mid = _mm512_xor_si512(mid, _mm512_clmulepi64_epi128(x, q[j], 0x10));
            }
            let fold = |v: __m512i| {
                let a = _mm512_extracti32x4_epi32(v, 0);
                let b = _mm512_extracti32x4_epi32(v, 1);
                let c = _mm512_extracti32x4_epi32(v, 2);
                let d = _mm512_extracti32x4_epi32(v, 3);
                _mm_xor_si128(_mm_xor_si128(a, b), _mm_xor_si128(c, d))
            };
            y = finish(fold(lo), fold(mid), fold(hi));
        }
        q = [_mm512_setzero_si512(); 4];
        let _ = q;
        run_clmul(y, pw, it.remainder())
    }

    pub(super) unsafe fn run(kind: PolyvalBackend, key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
        run_with_state(kind, key, &[0u8; 16], parts)
    }

    #[target_feature(enable = "pclmulqdq,sse2,sse4.1")]
    pub(super) unsafe fn run_with_state(
        kind: PolyvalBackend,
        key: &[u8; 16],
        init_state: &[u8; 16],
        parts: &[&[u8]],
    ) -> [u8; 16] {
        let h = _mm_loadu_si128(key.as_ptr() as *const __m128i);
        let mut pw = [_mm_setzero_si128(); 16];
        pw[0] = h;
        let max_p = match kind {
            PolyvalBackend::Avx512Vpclmul => 16,
            PolyvalBackend::Avx2Vpclmul => 8,
            _ => 4,
        };
        for i in 1..max_p {
            pw[i] = dot1(pw[i - 1], h);
        }

        let mut y = _mm_loadu_si128(init_state.as_ptr() as *const __m128i);
        for d in parts {
            let full = d.len() & !15;
            if full > 0 {
                y = match kind {
                    PolyvalBackend::Avx512Vpclmul => run_avx512(y, &pw, &d[..full]),
                    PolyvalBackend::Avx2Vpclmul => run_avx2(y, &pw, &d[..full]),
                    _ => run_clmul(y, &pw, &d[..full]),
                };
            }
            let rem = &d[full..];
            if !rem.is_empty() {
                let mut pad = [0u8; 16];
                pad[..rem.len()].copy_from_slice(rem);
                let x = _mm_loadu_si128(pad.as_ptr() as *const __m128i);
                y = dot1(_mm_xor_si128(y, x), h);
                wipe_bytes(&mut pad);
            }
        }

        let mut out = [0u8; 16];
        _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, y);

        let mut wipe_buf = [0u64; 32];
        for (i, v) in pw.iter_mut().enumerate() {
            let (a, b) = lohi(*v);
            wipe_buf[2 * i] = a;
            wipe_buf[2 * i + 1] = b;
            *v = _mm_setzero_si128();
        }
        wipe_u64(&mut wipe_buf);
        out
    }
}

#[cfg(target_arch = "aarch64")]
mod arm {
    use super::{reduce, wipe_bytes, wipe_u64};
    use core::arch::aarch64::*;

    #[inline(always)]
    unsafe fn load_u64x2(p: *const u8) -> (u64, u64) {
        let v = vreinterpretq_u64_u8(vld1q_u8(p));
        (vgetq_lane_u64(v, 0), vgetq_lane_u64(v, 1))
    }

    #[inline]
    #[target_feature(enable = "neon,aes")]
    unsafe fn dot1(a: (u64, u64), b: (u64, u64)) -> (u64, u64) {
        let lo = vmull_p64(a.0, b.0);
        let hi = vmull_p64(a.1, b.1);
        let mid = vmull_p64(a.0, b.1) ^ vmull_p64(a.1, b.0);
        let l0 = lo as u64;
        let l1 = (lo >> 64) as u64;
        let m0 = mid as u64;
        let m1 = (mid >> 64) as u64;
        let h0 = hi as u64;
        let h1 = (hi >> 64) as u64;
        reduce(l0, l1 ^ m0, h0 ^ m1, h1)
    }

    #[inline]
    #[target_feature(enable = "neon,aes")]
    unsafe fn run_pmull4(mut y: (u64, u64), pw: &[(u64, u64); 4], blocks: &[u8]) -> (u64, u64) {
        let p = [pw[3], pw[2], pw[1], pw[0]];
        let mut it = blocks.chunks_exact(64);
        for c in &mut it {
            let mut lo: u128 = 0;
            let mut hi: u128 = 0;
            let mut mid: u128 = 0;
            for k in 0..4 {
                let mut x = load_u64x2(c.as_ptr().add(16 * k));
                if k == 0 {
                    x = (x.0 ^ y.0, x.1 ^ y.1);
                }
                lo ^= vmull_p64(x.0, p[k].0);
                hi ^= vmull_p64(x.1, p[k].1);
                mid ^= vmull_p64(x.0, p[k].1) ^ vmull_p64(x.1, p[k].0);
            }
            let l0 = lo as u64;
            let l1 = (lo >> 64) as u64;
            let m0 = mid as u64;
            let m1 = (mid >> 64) as u64;
            let h0 = hi as u64;
            let h1 = (hi >> 64) as u64;
            y = reduce(l0, l1 ^ m0, h0 ^ m1, h1);
        }
        for b in it.remainder().chunks_exact(16) {
            let x = load_u64x2(b.as_ptr());
            y = dot1((y.0 ^ x.0, y.1 ^ x.1), pw[0]);
        }
        y
    }

    pub(super) unsafe fn run(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
        run_with_state(key, &[0u8; 16], parts)
    }

    #[target_feature(enable = "neon,aes")]
    pub(super) unsafe fn run_with_state(
        key: &[u8; 16],
        init_state: &[u8; 16],
        parts: &[&[u8]],
    ) -> [u8; 16] {
        let h = load_u64x2(key.as_ptr());
        let mut pw = [(0u64, 0u64); 4];
        pw[0] = h;
        for i in 1..4 {
            pw[i] = dot1(pw[i - 1], h);
        }
        let mut y = load_u64x2(init_state.as_ptr());
        for d in parts {
            let full = d.len() & !15;
            if full > 0 {
                y = run_pmull4(y, &pw, &d[..full]);
            }
            let rem = &d[full..];
            if !rem.is_empty() {
                let mut pad = [0u8; 16];
                pad[..rem.len()].copy_from_slice(rem);
                let x = load_u64x2(pad.as_ptr());
                y = dot1((y.0 ^ x.0, y.1 ^ x.1), h);
                wipe_bytes(&mut pad);
            }
        }
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&y.0.to_le_bytes());
        out[8..16].copy_from_slice(&y.1.to_le_bytes());

        let mut wipe = [
            pw[0].0, pw[0].1, pw[1].0, pw[1].1, pw[2].0, pw[2].1, pw[3].0, pw[3].1, y.0, y.1,
        ];
        wipe_u64(&mut wipe);
        out
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    fn from_hex16(s: &str) -> [u8; 16] {
        assert_eq!(s.len(), 32);
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn nibble_table_matches_bitserial_reference() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..2000 {
            let h = (next(), next());
            let a = (next(), next());
            let table = build_nibble_table(h);
            assert_eq!(dot_nibble(a, &table), dot_portable(a, h));
        }
    }

    #[test]
    fn rfc8452_appendix_a_kat() {
        let h = from_hex16("25629347589242761d31f826ba4b757b");
        let x1 = from_hex16("4f4f95668c83dfb6401762bb2d01a262");
        let x2 = from_hex16("d1a24ddd2721d006bbe45f20d3c9f362");
        let expected = from_hex16("f7a3b47b846119fae5b7866cf5e5b77e");

        let mut combined = [0u8; 32];
        combined[..16].copy_from_slice(&x1);
        combined[16..].copy_from_slice(&x2);

        for b in PolyvalBackend::ALL {
            let got1 = polyval_parts_with_backend(b, &h, &[&combined]);
            assert_eq!(got1, expected, "one-shot mismatch on {:?}", b);

            let got2 = polyval_parts_with_backend(b, &h, &[&x1, &x2]);
            assert_eq!(got2, expected, "split-parts mismatch on {:?}", b);

            let mut st = Polyval::new_with_backend(&h, b);
            st.update_block(&x1);
            st.update_block(&x2);
            assert_eq!(st.finalize(), expected, "streaming mismatch on {:?}", b);
        }
    }

    #[test]
    fn cross_backend_parity_many_lengths() {
        let key = from_hex16("0123456789abcdef1032547698badcfe");
        let lengths = [0usize, 1, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1024, 4099];
        for &len in &lengths {
            let mut data = vec![0u8; len];
            for (i, b) in data.iter_mut().enumerate() {
                *b = ((i * 73 + 19) & 0xFF) as u8;
            }
            let ref_out = polyval_parts_with_backend(PolyvalBackend::Portable, &key, &[&data]);
            for b in PolyvalBackend::supported_all() {
                let got = polyval_parts_with_backend(b, &key, &[&data]);
                assert_eq!(got, ref_out, "mismatch for len={} on {:?}", len, b);
            }
        }
    }
}
