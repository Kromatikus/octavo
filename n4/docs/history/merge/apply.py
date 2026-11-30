#!/usr/bin/env python3
"""Apply chord+overlap as default, and __cpuid fix, in combined1 only."""
from pathlib import Path

ROOT = Path("/workspace/octavo_n4_combined1")

def once(hay, needle, repl, label):
    n = hay.count(needle)
    if n != 1:
        raise SystemExit(f"{label}: expected 1 occurrence, got {n}\nNEEDLE START:\n{needle[:200]!r}")
    return hay.replace(needle, repl, 1)

# ---------------------------------------------------------------------------
# 1. fallback.rs
# ---------------------------------------------------------------------------
fb = (ROOT / "rust/src/fallback.rs").read_text()

fb = once(
    fb,
    "    unsafe fn mulc(p: &Self::Pre, c: u8, k: &FbKey) -> Self::V;\n\n    #[inline(always)]\n",
    "    unsafe fn mulc(p: &Self::Pre, c: u8, k: &FbKey) -> Self::V;\n"
    "    /// XOR of two `pre()` results. Valid because xtime (and nibble split) is linear.\n"
    "    unsafe fn pre_xor(a: &Self::Pre, b: &Self::Pre) -> Self::Pre;\n\n"
    "    #[inline(always)]\n",
    "Ops trait pre_xor",
)

KARA = r'''
/// Dyadic Karatsuba: M[i][j] = c[i^j], 27 muls for 8x8 (was 64) and 81 for 16x16 (was 256).
/// `pre(x0+x1)` is `pre(x0)+pre(x1)` because xtime is linear.
#[inline(always)]
unsafe fn kara2<O: Ops>(c0: u8, c1: u8, p0: &O::Pre, p1: &O::Pre, k: &FbKey) -> (O::V, O::V) {
    let a = O::mulc(p0, c0, k);
    let b = O::mulc(p1, c1, k);
    let s = O::pre_xor(p0, p1);
    let p = O::mulc(&s, c0 ^ c1, k);
    let y0 = O::xor(a, b);
    (y0, O::xor(p, y0))
}

#[inline(always)]
unsafe fn kara4<O: Ops>(c: &[u8; 4], p: &[O::Pre; 4], k: &FbKey) -> [O::V; 4] {
    let (y00, y01) = kara2::<O>(c[0], c[1], &p[0], &p[1], k);
    let (y20, y21) = kara2::<O>(c[2], c[3], &p[2], &p[3], k);
    let s0 = O::pre_xor(&p[0], &p[2]);
    let s1 = O::pre_xor(&p[1], &p[3]);
    let (y10, y11) = kara2::<O>(c[0] ^ c[2], c[1] ^ c[3], &s0, &s1, k);
    [O::xor(y00, y20), O::xor(y01, y21), O::xor(y10, O::xor(y00, y20)), O::xor(y11, O::xor(y01, y21))]
}

#[inline(always)]
unsafe fn kara8<O: Ops>(c: &[u8; 8], p: &[O::Pre; 8], k: &FbKey) -> [O::V; 8] {
    let c0: [u8; 4] = [c[0], c[1], c[2], c[3]];
    let c1: [u8; 4] = [c[4], c[5], c[6], c[7]];
    let p0: [O::Pre; 4] = [p[0], p[1], p[2], p[3]];
    let p1: [O::Pre; 4] = [p[4], p[5], p[6], p[7]];
    let y0 = kara4::<O>(&c0, &p0, k);
    let y2 = kara4::<O>(&c1, &p1, k);
    let s: [O::Pre; 4] = [
        O::pre_xor(&p[0], &p[4]),
        O::pre_xor(&p[1], &p[5]),
        O::pre_xor(&p[2], &p[6]),
        O::pre_xor(&p[3], &p[7]),
    ];
    let cx: [u8; 4] = [c[0] ^ c[4], c[1] ^ c[5], c[2] ^ c[6], c[3] ^ c[7]];
    let y1 = kara4::<O>(&cx, &s, k);
    [
        O::xor(y0[0], y2[0]),
        O::xor(y0[1], y2[1]),
        O::xor(y0[2], y2[2]),
        O::xor(y0[3], y2[3]),
        O::xor(y1[0], O::xor(y0[0], y2[0])),
        O::xor(y1[1], O::xor(y0[1], y2[1])),
        O::xor(y1[2], O::xor(y0[2], y2[2])),
        O::xor(y1[3], O::xor(y0[3], y2[3])),
    ]
}

#[inline(always)]
unsafe fn matvec8_dyadic<O: Ops>(m: &[[u8; 8]; 8], x: &mut [O::V], k: &FbKey) {
    debug_assert!((0..8).all(|i| (0..8).all(|j| m[i][j] == m[0][i ^ j])));
    let c: [u8; 8] = core::array::from_fn(|j| m[0][j]);
    let p: [O::Pre; 8] = core::array::from_fn(|j| O::pre(x[j]));
    let y = kara8::<O>(&c, &p, k);
    for i in 0..8 {
        x[i] = y[i];
    }
}

#[inline(always)]
unsafe fn matvec16_dyadic<O: Ops>(m: &[[u8; 16]; 16], x: &mut [O::V], k: &FbKey) {
    debug_assert!((0..16).all(|i| (0..16).all(|j| m[i][j] == m[0][i ^ j])));
    let c: [u8; 16] = core::array::from_fn(|j| m[0][j]);
    let p: [O::Pre; 16] = core::array::from_fn(|j| O::pre(x[j]));
    let c0: [u8; 8] = core::array::from_fn(|j| c[j]);
    let c1: [u8; 8] = core::array::from_fn(|j| c[8 + j]);
    let p0: [O::Pre; 8] = core::array::from_fn(|j| p[j]);
    let p1: [O::Pre; 8] = core::array::from_fn(|j| p[8 + j]);
    let y0 = kara8::<O>(&c0, &p0, k);
    let y2 = kara8::<O>(&c1, &p1, k);
    let s: [O::Pre; 8] = core::array::from_fn(|j| O::pre_xor(&p[j], &p[8 + j]));
    let cx: [u8; 8] = core::array::from_fn(|j| c[j] ^ c[8 + j]);
    let y1 = kara8::<O>(&cx, &s, k);
    for i in 0..8 {
        x[i] = O::xor(y0[i], y2[i]);
        x[8 + i] = O::xor(y1[i], O::xor(y0[i], y2[i]));
    }
}

'''

fb = once(
    fb,
    "        x[i] = acc;\n    }\n}\n\n#[inline(always)]\nunsafe fn sbox_all",
    "        x[i] = acc;\n    }\n}\n" + KARA + "#[inline(always)]\nunsafe fn sbox_all",
    "kara insertion after matvec",
)

n8 = fb.count("matvec::<O, 8>(")
if n8 != 5:
    raise SystemExit(f"matvec 8 count {n8}")
fb = fb.replace("matvec::<O, 8>(", "matvec8_dyadic::<O>(")
n16 = fb.count("matvec::<O, 16>(")
if n16 != 2:
    raise SystemExit(f"matvec 16 count {n16}")
fb = fb.replace("matvec::<O, 16>(", "matvec16_dyadic::<O>(")
if fb.count("matvec::<O, 3>(") != 1:
    raise SystemExit("lost 3x3 matvec")

fb = once(
    fb,
    "            r ^= p[i] & 0u64.wrapping_sub(((c >> i) & 1) as u64);\n        }\n        r\n    }\n}\n\npub(crate) fn swar_encrypt",
    "            r ^= p[i] & 0u64.wrapping_sub(((c >> i) & 1) as u64);\n        }\n        r\n    }\n"
    "    #[inline(always)]\n"
    "    unsafe fn pre_xor(a: &[u64; 8], b: &[u64; 8]) -> [u64; 8] {\n"
    "        core::array::from_fn(|i| a[i] ^ b[i])\n"
    "    }\n}\n\npub(crate) fn swar_encrypt",
    "Swar64 pre_xor",
)

fb = once(
    fb,
    "            nib_apply(p, &k.mulc_nib[c as usize])\n        }\n    }\n\n    /// AVX2 + GFNI (VEX-256).\n",
    "            nib_apply(p, &k.mulc_nib[c as usize])\n        }\n"
    "        #[inline(always)]\n"
    "        unsafe fn pre_xor(a: &(__m256i, __m256i), b: &(__m256i, __m256i)) -> (__m256i, __m256i) {\n"
    "            (_mm256_xor_si256(a.0, b.0), _mm256_xor_si256(a.1, b.1))\n"
    "        }\n    }\n\n    /// AVX2 + GFNI (VEX-256).\n",
    "Avx2 pre_xor",
)

fb = once(
    fb,
    "            _mm256_gf2p8affine_epi64_epi8::<0>(*p, _mm256_set1_epi64x(k.mulc_q[c as usize] as i64))\n        }\n        #[inline(always)]\n        unsafe fn rotl8(x: __m256i, kk: u32, k: &FbKey) -> __m256i {\n",
    "            _mm256_gf2p8affine_epi64_epi8::<0>(*p, _mm256_set1_epi64x(k.mulc_q[c as usize] as i64))\n        }\n"
    "        #[inline(always)]\n"
    "        unsafe fn pre_xor(a: &__m256i, b: &__m256i) -> __m256i {\n"
    "            _mm256_xor_si256(*a, *b)\n"
    "        }\n        #[inline(always)]\n        unsafe fn rotl8(x: __m256i, kk: u32, k: &FbKey) -> __m256i {\n",
    "Avx2Gfni pre_xor",
)

for bad in ("speed_sbox", "speed_2block", "speed_chord", "speed_overlap"):
    if bad in fb:
        raise SystemExit(f"unexpected {bad} in fallback.rs")

(ROOT / "rust/src/fallback.rs").write_text(fb)
print("fallback.rs patched")

# ---------------------------------------------------------------------------
# 2. gfni_slice.rs
# ---------------------------------------------------------------------------
gs = (ROOT / "rust/src/gfni_slice.rs").read_text()

gs = once(
    gs,
    "        for t in 0..8 {\n            let mut v = [_mm512_setzero_si512(); 8];\n            for i in 0..8 {\n                v[i] = pos[pidx(base + i, t)];\n            }\n",
    "        for t in 0..8 {\n"
    "            if t + 1 < 8 {\n"
    "                for i in 0..8 {\n"
    "                    core::arch::x86_64::_mm_prefetch(\n"
    "                        &pos[pidx(base + i, t + 1)] as *const _ as *const i8,\n"
    "                        core::arch::x86_64::_MM_HINT_T0,\n"
    "                    );\n"
    "                }\n"
    "            }\n"
    "            let mut v = [_mm512_setzero_si512(); 8];\n            for i in 0..8 {\n                v[i] = pos[pidx(base + i, t)];\n            }\n",
    "staff prefetch",
)

OVERLAP = r'''
#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_prefetch_round(rk: &RoundK) {
    core::arch::x86_64::_mm_prefetch(rk as *const _ as *const i8, core::arch::x86_64::_MM_HINT_T0);
    core::arch::x86_64::_mm_prefetch(rk.benes.as_ptr() as *const i8, core::arch::x86_64::_MM_HINT_T0);
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_trip_bow_lo(lo: &mut [__m512i; 64], c: &Consts, inv: bool) {
    for f in 0..8 {
        let mut v = [_mm512_setzero_si512(); 8];
        for t in 0..8 {
            v[t] = lo[8 * f + t];
        }
        if !inv {
            trip_fwd_z(&mut v);
            bow_cols512(&mut v, c, false);
        } else {
            bow_cols512(&mut v, c, true);
            trip_inv_z(&mut v);
        }
        for t in 0..8 {
            lo[8 * f + t] = v[t];
        }
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_s_lo(lo: &mut [__m512i; 64], s: &Sb) {
    let mut p = 0;
    while p < 64 {
        lo[p] = sbox512(lo[p], s);
        lo[p + 1] = sbox512(lo[p + 1], s);
        lo[p + 2] = sbox512(lo[p + 2], s);
        lo[p + 3] = sbox512(lo[p + 3], s);
        p += 4;
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_faces_lo(lo: &mut [__m512i; 64], inv: bool) {
    for f in 0..8 {
        let mut v = [_mm512_setzero_si512(); 8];
        for t in 0..8 {
            v[t] = lo[8 * f + t];
        }
        if inv {
            staff_inv_z(&mut v);
        } else {
            staff_fwd_z(&mut v);
        }
        for t in 0..8 {
            lo[8 * f + t] = v[t];
        }
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_staff_lo(lo: &mut [__m512i; 64], inv: bool) {
    for t in 0..8 {
        let mut v = [_mm512_setzero_si512(); 8];
        for i in 0..8 {
            v[i] = lo[pidx(i, t)];
        }
        if inv {
            staff_inv_z(&mut v);
        } else {
            staff_fwd_z(&mut v);
        }
        for i in 0..8 {
            lo[pidx(i, t)] = v[i];
        }
    }
}

/// Bridges, then inner-shell trip+bow+SM while inverse Benes finishes on hi,
/// then outer trip+bow+SM. Output-identical to bridges; trip_bow; SM.
#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_bridges_then_trip_sm(
    pos: &mut [__m512i; 128],
    rk: &RoundK,
    c: &Consts,
    sm: &Sb,
    inv_bow: bool,
    mix_inv: bool,
) {
    let (lo, hi) = pos.split_at_mut(64);
    let lo: &mut [__m512i; 64] = lo.try_into().unwrap();
    let hi: &mut [__m512i; 64] = hi.try_into().unwrap();
    let mk = &rk.benes;
    benes_pass_a(hi, mk, true);
    benes_pass_b(hi, mk, true);
    for r in 0..8 {
        let mut v = [_mm512_setzero_si512(); 8];
        for t in 0..8 {
            v[t] = hi[r + 8 * t];
        }
        benes_stage8(&mut v, mk, 8, r, 8, 1);
        benes_stage8(&mut v, mk, 9, r, 8, 2);
        benes_stage8(&mut v, mk, 10, r, 8, 4);
        for t in 0..8 {
            bridge_mix_z(&mut lo[r + 8 * t], &mut v[t], rk.even, c, mix_inv);
        }
        benes_stage8(&mut v, mk, 10, r, 8, 4);
        benes_stage8(&mut v, mk, 9, r, 8, 2);
        benes_stage8(&mut v, mk, 8, r, 8, 1);
        for t in 0..8 {
            hi[r + 8 * t] = v[t];
        }
    }
    // lo is finished with bridges: trip+bow + SM on the inner shell.
    slice64_trip_bow_lo(lo, c, inv_bow);
    slice64_s_lo(lo, sm);
    // finish scatter of hi
    benes_pass_b(hi, mk, false);
    benes_pass_a(hi, mk, false);
    // now hi is finished; outer trip+bow + SM
    slice64_trip_bow_lo(hi, c, inv_bow);
    slice64_s_lo(hi, sm);
}

/// Decrypt: after mix, inner chord-inv + S-inv, then inv Benes, then outer chord-inv + S-inv.
#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_bridges_then_chord_s(
    pos: &mut [__m512i; 128],
    rk: &RoundK,
    c: &Consts,
    si: &Sb,
) {
    let (lo, hi) = pos.split_at_mut(64);
    let lo: &mut [__m512i; 64] = lo.try_into().unwrap();
    let hi: &mut [__m512i; 64] = hi.try_into().unwrap();
    let mk = &rk.benes;
    benes_pass_a(hi, mk, true);
    benes_pass_b(hi, mk, true);
    for r in 0..8 {
        let mut v = [_mm512_setzero_si512(); 8];
        for t in 0..8 {
            v[t] = hi[r + 8 * t];
        }
        benes_stage8(&mut v, mk, 8, r, 8, 1);
        benes_stage8(&mut v, mk, 9, r, 8, 2);
        benes_stage8(&mut v, mk, 10, r, 8, 4);
        for t in 0..8 {
            bridge_mix_z(&mut lo[r + 8 * t], &mut v[t], rk.even, c, true);
        }
        benes_stage8(&mut v, mk, 10, r, 8, 4);
        benes_stage8(&mut v, mk, 9, r, 8, 2);
        benes_stage8(&mut v, mk, 8, r, 8, 1);
        for t in 0..8 {
            hi[r + 8 * t] = v[t];
        }
    }
    // inner chord-inv: faces then staff, both only on lo
    slice64_faces_lo(lo, true);
    slice64_staff_lo(lo, true);
    slice64_s_lo(lo, si);
    benes_pass_b(hi, mk, false);
    benes_pass_a(hi, mk, false);
    slice64_faces_lo(hi, true);
    slice64_staff_lo(hi, true);
    slice64_s_lo(hi, si);
}

'''

CRYPT_NEW = r'''#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn crypt_slice64(key: &GfniKey, blocks: &mut [[u8; BLOCK_LEN]], encrypt: bool) {
    debug_assert_eq!(blocks.len(), 64);
    let mut pos = [_mm512_setzero_si512(); 128];
    slice64_load(blocks, &mut pos);
    slice64_crypt_in_pos(key, &mut pos, encrypt);
    slice64_store(&pos, blocks);
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_crypt_in_pos(key: &GfniKey, pos: &mut [__m512i; 128], encrypt: bool) {
    let c = &key.c;
    if encrypt {
        for r in 0..NR {
            let rk = &key.rounds[r];
            if r + 1 < NR {
                slice64_prefetch_round(&key.rounds[r + 1]);
            }
            slice64_xor(pos, &rk.rk);
            slice64_s(pos, &rk.s);
            slice64_chord(pos, false);
            slice64_bridges_then_trip_sm(pos, rk, c, &rk.sm, false, false);
            slice64_cross(pos, false);
            slice64_s(pos, &rk.s2);
            slice64_faces(pos, false); // N4 tie (within-face chord MDS)
        }
        slice64_xor(pos, &key.white);
    } else {
        slice64_xor(pos, &key.white);
        for r in (0..NR).rev() {
            let rk = &key.rounds[r];
            if r > 0 {
                slice64_prefetch_round(&key.rounds[r - 1]);
            }
            slice64_faces(pos, true); // N4 tie inverse
            slice64_s(pos, &rk.si2);
            slice64_cross(pos, true);
            slice64_s(pos, &rk.sim);
            slice64_trip_bow(pos, c, true);
            slice64_bridges_then_chord_s(pos, rk, c, &rk.si);
            slice64_xor(pos, &rk.rk);
        }
    }
}
'''

CRYPT_OLD = """#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn crypt_slice64(key: &GfniKey, blocks: &mut [[u8; BLOCK_LEN]], encrypt: bool) {
    debug_assert_eq!(blocks.len(), 64);
    let mut pos = [_mm512_setzero_si512(); 128];
    slice64_load(blocks, &mut pos);
    let c = &key.c;
    if encrypt {
        for r in 0..NR {
            let rk = &key.rounds[r];
            slice64_xor(&mut pos, &rk.rk);
            slice64_s(&mut pos, &rk.s);
            slice64_chord(&mut pos, false);
            slice64_bridges_benes(&mut pos, rk, c, false);
            slice64_trip_bow(&mut pos, c, false);
            slice64_s(&mut pos, &rk.sm);
            slice64_cross(&mut pos, false);
            slice64_s(&mut pos, &rk.s2);
            slice64_faces(&mut pos, false); // N4 tie (within-face chord MDS)
        }
        slice64_xor(&mut pos, &key.white);
    } else {
        slice64_xor(&mut pos, &key.white);
        for r in (0..NR).rev() {
            let rk = &key.rounds[r];
            slice64_faces(&mut pos, true); // N4 tie inverse
            slice64_s(&mut pos, &rk.si2);
            slice64_cross(&mut pos, true);
            slice64_s(&mut pos, &rk.sim);
            slice64_trip_bow(&mut pos, c, true);
            slice64_bridges_benes(&mut pos, rk, c, true);
            slice64_chord(&mut pos, true);
            slice64_s(&mut pos, &rk.si);
            slice64_xor(&mut pos, &rk.rk);
        }
    }
    slice64_store(&pos, blocks);
}
"""

# Insert overlap helpers just before crypt_slice64, then replace crypt body
marker = '#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]\nunsafe fn crypt_slice64'
if gs.count(marker) != 1:
    raise SystemExit("crypt_slice64 marker")
gs = gs.replace(marker, OVERLAP + marker, 1)
gs = once(gs, CRYPT_OLD, CRYPT_NEW, "crypt_slice64 body")

for bad in ("speed_sbox", "speed_2block", "speed_chord", "speed_overlap", "#[cfg(feature"):
    if bad in gs:
        raise SystemExit(f"unexpected {bad} in gfni_slice.rs")

(ROOT / "rust/src/gfni_slice.rs").write_text(gs)
print("gfni_slice.rs patched")

# ---------------------------------------------------------------------------
# 3. benes_soft.rs __cpuid
# ---------------------------------------------------------------------------
bs = (ROOT / "rust/src/benes_soft.rs").read_text()
bs = once(
    bs,
    "    use core::arch::x86_64::__cpuid;\n    let v = __cpuid(0);\n",
    "    use core::arch::x86_64::__cpuid;\n    // rustc 1.100: __cpuid is an unsafe function.\n    let v = unsafe { __cpuid(0) };\n",
    "__cpuid(0)",
)
bs = once(
    bs,
    "    let l1 = __cpuid(1);\n",
    "    let l1 = unsafe { __cpuid(1) };\n",
    "__cpuid(1)",
)
(ROOT / "rust/src/benes_soft.rs").write_text(bs)
print("benes_soft.rs patched")
print("apply.py done")
