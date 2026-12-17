//! Speed lab 2 (V1): wide POLYVAL (RFC 8452) with aggregated reduction.
//!
//! Output is bit-identical to the RustCrypto `polyval` crate (tests below compare
//! every kernel against it). Kernels, picked once at runtime:
//! * AVX-512F + VPCLMULQDQ: 16 blocks per step (4 zmm x 4 lanes), one reduction per 16 blocks;
//! * AVX2 + VPCLMULQDQ: 8 blocks per step (4 ymm x 2 lanes);
//! * PCLMULQDQ: 4 blocks per step (xmm);
//! * otherwise the `polyval` crate (portable soft backend).
//!
//! Timing (dudect) was measured on an AVX-512 CPU for all three x86 kernels (AVX2 and PCLMUL
//! forced via the lab-only OCTAVO_PV_KIND knob); timing on real non-AVX-512 CPUs was not measured.
//!
//! Aggregation: S' = (S ^ X1).D_m ^ X2.D_(m-1) ^ ... ^ Xm.D_1 where a.b = a*b*x^-128 and
//! D_k = H.H...H (k factors). The 256-bit carry-less products are XOR-summed and reduced
//! once (the Montgomery-style reduction below is linear). Carry-less multiply is constant
//! time on these CPUs; there are no secret-dependent branches or table indices. Key powers
//! and the running state are wiped before return; callers keep their `scrub_stack`.
#![allow(unsafe_code)]

use polyval::universal_hash::{KeyInit, UniversalHash};
use polyval::Polyval;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    Avx512,
    Avx2,
    Clmul,
    Crate,
}

fn wipe_u64(x: &mut [u64]) {
    for v in x.iter_mut() {
        unsafe { core::ptr::write_volatile(v, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn detect() -> Kind {
    use std::sync::atomic::{AtomicU8, Ordering};
    static K: AtomicU8 = AtomicU8::new(0);
    let k = K.load(Ordering::Relaxed);
    let kind = match k {
        1 => Kind::Avx512,
        2 => Kind::Avx2,
        3 => Kind::Clmul,
        4 => Kind::Crate,
        _ => {
            let d = detect_now();
            K.store(
                match d {
                    Kind::Avx512 => 1,
                    Kind::Avx2 => 2,
                    Kind::Clmul => 3,
                    Kind::Crate => 4,
                },
                Ordering::Relaxed,
            );
            d
        }
    };
    kind
}

fn detect_now() -> Kind {
    #[cfg(target_arch = "x86_64")]
    {
        let cl = std::is_x86_feature_detected!("pclmulqdq") && std::is_x86_feature_detected!("sse2");
        let vcl = cl && std::is_x86_feature_detected!("vpclmulqdq");
        // Lab builds only (`--features lab`): OCTAVO_PV_KIND=crate|clmul|avx2 forces a kernel
        // (if this CPU supports it) for benches and timing tests. Output never changes.
        #[cfg(feature = "lab")]
        if let Some(v) = std::env::var_os("OCTAVO_PV_KIND") {
            match v.to_str() {
                Some("crate") => return Kind::Crate,
                Some("clmul") if cl => return Kind::Clmul,
                Some("avx2") if vcl && std::is_x86_feature_detected!("avx2") => return Kind::Avx2,
                _ => {}
            }
        }
        if vcl && std::is_x86_feature_detected!("avx512f") {
            return Kind::Avx512;
        }
        if vcl && std::is_x86_feature_detected!("avx2") {
            return Kind::Avx2;
        }
        if cl {
            return Kind::Clmul;
        }
    }
    Kind::Crate
}

/// Kinds this CPU can run (for tests).
#[cfg(test)]
pub(crate) fn supported() -> Vec<Kind> {
    let mut v = vec![Kind::Crate];
    #[cfg(target_arch = "x86_64")]
    {
        let cl = std::is_x86_feature_detected!("pclmulqdq");
        let vcl = cl && std::is_x86_feature_detected!("vpclmulqdq");
        if cl {
            v.push(Kind::Clmul);
        }
        if vcl && std::is_x86_feature_detected!("avx2") {
            v.push(Kind::Avx2);
        }
        if vcl && std::is_x86_feature_detected!("avx512f") {
            v.push(Kind::Avx512);
        }
    }
    v
}

/// POLYVAL(key, pad16(parts\[0\]) || pad16(parts\[1\]) || ...), state 0. Same as feeding each part
/// to the crate with `update_padded`.
pub(crate) fn polyval_parts(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    polyval_parts_kind(detect(), key, parts)
}

pub(crate) fn polyval_parts_kind(kind: Kind, key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    match kind {
        #[cfg(target_arch = "x86_64")]
        Kind::Avx512 | Kind::Avx2 | Kind::Clmul => unsafe { x86::run(kind, key, parts) },
        _ => {
            let mut p = Polyval::new(key.into());
            for d in parts {
                p.update_padded(d);
            }
            p.finalize().into()
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use super::{wipe_u64, Kind};
    use core::arch::x86_64::*;

    /// Montgomery-style reduction of a 256-bit carry-less product (limbs v0 lowest), same as the
    /// crate's clmul backend: returns (lo, hi) of a*b*x^-128 mod x^128+x^127+x^126+x^121+1.
    #[inline(always)]
    fn reduce(v0: u64, mut v1: u64, mut v2: u64, mut v3: u64) -> (u64, u64) {
        v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
        v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
        v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
        v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
        (v2, v3)
    }

    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1")]
    unsafe fn lohi(x: __m128i) -> (u64, u64) {
        (_mm_cvtsi128_si64(x) as u64, _mm_extract_epi64(x, 1) as u64)
    }

    /// Reduce accumulated lo/mid/hi 128-bit partial products.
    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1")]
    unsafe fn finish(lo: __m128i, mid: __m128i, hi: __m128i) -> __m128i {
        let (l0, l1) = lohi(lo);
        let (m0, m1) = lohi(mid);
        let (h0, h1) = lohi(hi);
        let (r0, r1) = reduce(l0, l1 ^ m0, h0 ^ m1, h1);
        _mm_set_epi64x(r1 as i64, r0 as i64)
    }

    /// One dot product a.b.
    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1")]
    unsafe fn dot1(a: __m128i, b: __m128i) -> __m128i {
        let lo = _mm_clmulepi64_si128(a, b, 0x00);
        let hi = _mm_clmulepi64_si128(a, b, 0x11);
        let mid = _mm_xor_si128(_mm_clmulepi64_si128(a, b, 0x01), _mm_clmulepi64_si128(a, b, 0x10));
        finish(lo, mid, hi)
    }

    /// Feed `blocks` (whole 16-byte blocks) one at a time: y = (y ^ x).H.
    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1")]
    unsafe fn tail1(mut y: __m128i, h: __m128i, blocks: &[u8]) -> __m128i {
        for b in blocks.chunks_exact(16) {
            let x = _mm_loadu_si128(b.as_ptr() as *const __m128i);
            y = dot1(_mm_xor_si128(y, x), h);
        }
        y
    }

    /// 4 blocks per step; pw = [D4, D3, D2, D1].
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

    /// 8 blocks per step with ymm VPCLMULQDQ; lanes of q\[j\] = \[D(8-2j), D(7-2j)\].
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
            let f = |v: __m256i| _mm_xor_si128(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1));
            y = finish(f(lo), f(mid), f(hi));
        }
        q = [_mm256_setzero_si256(); 4];
        core::hint::black_box(&mut q);
        run_clmul(y, pw, it.remainder())
    }

    /// 16 blocks per step with zmm VPCLMULQDQ; lanes of q\[j\] = \[D(16-4j), .., D(13-4j)\].
    #[inline]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1,avx,avx2,avx512f,vpclmulqdq")]
    unsafe fn run_avx512(mut y: __m128i, pw: &[__m128i; 16], blocks: &[u8]) -> __m128i {
        let mut q = [_mm512_setzero_si512(); 4];
        for j in 0..4 {
            let b = 15 - 4 * j; // index of D(16-4j)
            let lo = _mm256_set_m128i(pw[b - 1], pw[b]);
            let hi = _mm256_set_m128i(pw[b - 3], pw[b - 2]);
            q[j] = _mm512_inserti64x4(_mm512_castsi256_si512(lo), hi, 1);
        }
        let mut it = blocks.chunks_exact(256);
        for c in &mut it {
            let x0 = _mm512_xor_si512(_mm512_loadu_si512(c.as_ptr() as *const _), _mm512_zextsi128_si512(y));
            let x1 = _mm512_loadu_si512(c.as_ptr().add(64) as *const _);
            let x2 = _mm512_loadu_si512(c.as_ptr().add(128) as *const _);
            let x3 = _mm512_loadu_si512(c.as_ptr().add(192) as *const _);
            let x = [x0, x1, x2, x3];
            let mut lo = _mm512_clmulepi64_epi128(x[0], q[0], 0x00);
            let mut hi = _mm512_clmulepi64_epi128(x[0], q[0], 0x11);
            let mut mid = _mm512_xor_si512(
                _mm512_clmulepi64_epi128(x[0], q[0], 0x01),
                _mm512_clmulepi64_epi128(x[0], q[0], 0x10),
            );
            for j in 1..4 {
                lo = _mm512_xor_si512(lo, _mm512_clmulepi64_epi128(x[j], q[j], 0x00));
                hi = _mm512_xor_si512(hi, _mm512_clmulepi64_epi128(x[j], q[j], 0x11));
                mid = _mm512_ternarylogic_epi64(
                    mid,
                    _mm512_clmulepi64_epi128(x[j], q[j], 0x01),
                    _mm512_clmulepi64_epi128(x[j], q[j], 0x10),
                    0x96,
                );
            }
            let f = |v: __m512i| {
                let a = _mm256_xor_si256(_mm512_castsi512_si256(v), _mm512_extracti64x4_epi64(v, 1));
                _mm_xor_si128(_mm256_castsi256_si128(a), _mm256_extracti128_si256(a, 1))
            };
            y = finish(f(lo), f(mid), f(hi));
        }
        for v in q.iter_mut() {
            *v = _mm512_setzero_si512();
        }
        core::hint::black_box(&mut q);
        run_clmul(y, pw, it.remainder())
    }

    #[inline(never)]
    #[target_feature(enable = "pclmulqdq,sse2,sse4.1")]
    pub(super) unsafe fn run(kind: Kind, key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
        let h = _mm_loadu_si128(key.as_ptr() as *const __m128i);
        // pw[k] = D_(k+1)
        let mut pw = [_mm_setzero_si128(); 16];
        let npow = match kind {
            Kind::Avx512 => 16,
            Kind::Avx2 => 8,
            _ => 4,
        };
        pw[0] = h;
        for k in 1..npow {
            pw[k] = dot1(pw[k - 1], h);
        }
        let mut y = _mm_setzero_si128();
        for d in parts {
            let full = d.len() / 16 * 16;
            y = match kind {
                Kind::Avx512 => run_avx512(y, &pw, &d[..full]),
                Kind::Avx2 => run_avx2(y, &pw, &d[..full]),
                _ => run_clmul(y, &pw, &d[..full]),
            };
            if full < d.len() {
                let mut last = [0u8; 16];
                last[..d.len() - full].copy_from_slice(&d[full..]);
                y = tail1(y, h, &last);
                for b in last.iter_mut() {
                    core::ptr::write_volatile(b, 0);
                }
            }
        }
        let mut out = [0u8; 16];
        _mm_storeu_si128(out.as_mut_ptr() as *mut __m128i, y);
        // wipe key powers and state copies held in this frame
        let mut raw: [u64; 32] = core::mem::transmute(pw);
        wipe_u64(&mut raw);
        pw = [_mm_setzero_si128(); 16];
        core::hint::black_box(&mut pw);
        y = _mm_setzero_si128();
        core::hint::black_box(&mut y);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    #[test]
    fn all_kernels_match_crate() {
        let mut s = 0x1234_5678_9abc_def1u64;
        let kinds = supported();
        let lens = [0usize, 1, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 257, 300, 511, 512, 1000, 4096, 4097, 65536 + 37];
        for round in 0..40 {
            let mut key = [0u8; 16];
            for b in key.iter_mut() {
                *b = rng(&mut s) as u8;
            }
            if round == 0 {
                key = [0u8; 16];
            }
            if round == 1 {
                key = [0xffu8; 16];
            }
            for &la in &[0usize, 5, 16, 74, 300] {
                for &lm in &lens {
                    let ad: Vec<u8> = (0..la).map(|_| rng(&mut s) as u8).collect();
                    let msg: Vec<u8> = (0..lm).map(|_| rng(&mut s) as u8).collect();
                    let len = [7u8; 16];
                    let want = polyval_parts_kind(Kind::Crate, &key, &[&ad, &msg, &len]);
                    for &k in &kinds {
                        assert_eq!(polyval_parts_kind(k, &key, &[&ad, &msg, &len]), want, "{k:?} la={la} lm={lm}");
                    }
                }
            }
        }
        eprintln!("polyval kernels tested: {kinds:?}");
    }

    #[test]
    #[ignore]
    fn bench_kernels() {
        let key = [0x5au8; 16];
        let msg = vec![0xa5u8; 65536];
        for &k in &supported() {
            let mut best = f64::MAX;
            for _ in 0..7 {
                let t = std::time::Instant::now();
                for _ in 0..200 {
                    core::hint::black_box(polyval_parts_kind(k, &key, &[core::hint::black_box(&msg)]));
                }
                best = best.min(t.elapsed().as_secs_f64());
            }
            eprintln!("polyval {k:?}: {:.0} MB/s (64 KiB, best of 7)", 200.0 * 65536.0 / best / 1e6);
        }
    }
}
