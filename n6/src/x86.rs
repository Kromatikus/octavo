//! x86_64 backends: AVX2+AES-NI+PCLMULQDQ and AVX-512 (VAES, VPCLMULQDQ, VBMI).

use crate::{N6Key, BLOCK_LEN, NR};
use core::arch::x86_64::*;

#[inline(always)]
unsafe fn scalar_phase_128_x86(seed0: u64, seed1: u64, idx: u64) -> __m128i {
    let c0 = _mm_crc32_u64(seed0 as u32 as u64, idx ^ seed1);
    let c1 = _mm_crc32_u64((seed0 >> 32) as u32 as u64, idx.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seed0);
    let lo = crate::cipher::splitmix64_finalize(c0 | (c1 << 32)).rotate_left(27) ^ seed0;
    let hi = crate::cipher::splitmix64_finalize(c1 | (c0 << 32)).rotate_left(31) ^ seed1;
    _mm_set_epi64x(hi as i64, lo as i64)
}

pub(crate) mod avx2 {
    use super::*;

    #[inline(always)]
    unsafe fn rotl64_128<const L: i32, const R: i32>(x: __m128i) -> __m128i {
        _mm_or_si128(_mm_slli_epi64::<L>(x), _mm_srli_epi64::<R>(x))
    }

    /// dst ^ ((clmul_lo ^ clmul_hi) +_u64 rotl64(src))
    #[inline(always)]
    unsafe fn mix_128<const L: i32, const R: i32>(dst: __m128i, src: __m128i, h: __m128i) -> __m128i {
        let p0 = _mm_clmulepi64_si128(src, h, 0x00);
        let p1 = _mm_clmulepi64_si128(src, h, 0x11);
        let rot = rotl64_128::<L, R>(src);
        let bass = _mm_add_epi64(_mm_xor_si128(p0, p1), rot);
        _mm_xor_si128(dst, bass)
    }

    #[inline(always)]
    unsafe fn load(p: *const u8) -> __m128i {
        _mm_loadu_si128(p as *const __m128i)
    }

    #[target_feature(enable = "avx2,aes,pclmulqdq,sse4.2")]
    #[inline(never)]
    pub unsafe fn encrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        for (bi, b) in blocks.iter_mut().enumerate() {
            let p16 = scalar_phase_128_x86(key.phase_seed0, key.phase_seed1, start_idx.wrapping_add(bi as u64));
            let mut plo = [_mm_setzero_si128(); 4];
            let mut phi = [_mm_setzero_si128(); 4];
            for v in 0..4 {
                plo[v] = _mm_xor_si128(p16, load(key.phase_lane_mask_lo.as_ptr().add(v * 16)));
                phi[v] = _mm_xor_si128(p16, load(key.phase_lane_mask_hi.as_ptr().add(v * 16)));
            }
            let p = b.as_mut_ptr();
            let mut l = [load(p), load(p.add(16)), load(p.add(32)), load(p.add(48))];
            let mut h = [load(p.add(64)), load(p.add(80)), load(p.add(96)), load(p.add(112))];
            for v in 0..4 {
                l[v] = _mm_xor_si128(l[v], _mm_xor_si128(load(key.white_in_lo.as_ptr().add(v * 16)), plo[v]));
                h[v] = _mm_xor_si128(h[v], _mm_xor_si128(load(key.white_in_hi.as_ptr().add(v * 16)), phi[v]));
            }

            for r in 0..NR {
                for v in 0..4 {
                    let rkl = _mm_xor_si128(load(key.rk_lo[r].as_ptr().add(v * 16)), plo[v]);
                    let pl = load(key.vperm_lo[r].as_ptr().add(v * 16));
                    l[v] = _mm_shuffle_epi8(_mm_aesenc_si128(l[v], rkl), pl);
                }
                l = [l[1], l[2], l[3], l[0]];
                for v in 0..4 {
                    l[v] = mix_128::<13, 51>(l[v], h[v], load(key.h0[r].as_ptr().add(v * 16)));
                }

                for v in 0..4 {
                    let rkh = _mm_xor_si128(load(key.rk_hi[r].as_ptr().add(v * 16)), phi[v]);
                    let ph = load(key.vperm_hi[r].as_ptr().add(v * 16));
                    h[v] = _mm_shuffle_epi8(_mm_aesenc_si128(h[v], rkh), ph);
                }
                h = [h[3], h[0], h[1], h[2]];
                for v in 0..4 {
                    h[v] = mix_128::<19, 45>(h[v], l[v], load(key.h1[r].as_ptr().add(v * 16)));
                }
            }

            for v in 0..4 {
                let wl = _mm_xor_si128(load(key.white_out_lo.as_ptr().add(v * 16)), plo[v]);
                let wh = _mm_xor_si128(load(key.white_out_hi.as_ptr().add(v * 16)), phi[v]);
                _mm_storeu_si128(p.add(v * 16) as *mut __m128i, _mm_xor_si128(l[v], wl));
                _mm_storeu_si128(p.add(64 + v * 16) as *mut __m128i, _mm_xor_si128(h[v], wh));
            }
        }
    }

    #[target_feature(enable = "avx2,aes,pclmulqdq,sse4.2")]
    #[inline(never)]
    pub unsafe fn decrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        let z = _mm_setzero_si128();
        for (bi, b) in blocks.iter_mut().enumerate() {
            let p16 = scalar_phase_128_x86(key.phase_seed0, key.phase_seed1, start_idx.wrapping_add(bi as u64));
            let mut plo = [z; 4];
            let mut phi = [z; 4];
            for v in 0..4 {
                plo[v] = _mm_xor_si128(p16, load(key.phase_lane_mask_lo.as_ptr().add(v * 16)));
                phi[v] = _mm_xor_si128(p16, load(key.phase_lane_mask_hi.as_ptr().add(v * 16)));
            }
            let p = b.as_mut_ptr();
            let mut l = [z; 4];
            let mut h = [z; 4];
            for v in 0..4 {
                l[v] = _mm_xor_si128(load(p.add(v * 16)), _mm_xor_si128(load(key.white_out_lo.as_ptr().add(v * 16)), plo[v]));
                h[v] = _mm_xor_si128(load(p.add(64 + v * 16)), _mm_xor_si128(load(key.white_out_hi.as_ptr().add(v * 16)), phi[v]));
            }

            for r in (0..NR).rev() {
                for v in 0..4 {
                    h[v] = mix_128::<19, 45>(h[v], l[v], load(key.h1[r].as_ptr().add(v * 16)));
                }
                h = [h[1], h[2], h[3], h[0]];
                for v in 0..4 {
                    let ph = load(key.vperm_hi_inv[r].as_ptr().add(v * 16));
                    let rkh = _mm_xor_si128(load(key.rk_hi[r].as_ptr().add(v * 16)), phi[v]);
                    h[v] = _mm_aesdeclast_si128(_mm_aesimc_si128(_mm_xor_si128(_mm_shuffle_epi8(h[v], ph), rkh)), z);
                }

                for v in 0..4 {
                    l[v] = mix_128::<13, 51>(l[v], h[v], load(key.h0[r].as_ptr().add(v * 16)));
                }
                l = [l[3], l[0], l[1], l[2]];
                for v in 0..4 {
                    let pl = load(key.vperm_lo_inv[r].as_ptr().add(v * 16));
                    let rkl = _mm_xor_si128(load(key.rk_lo[r].as_ptr().add(v * 16)), plo[v]);
                    l[v] = _mm_aesdeclast_si128(_mm_aesimc_si128(_mm_xor_si128(_mm_shuffle_epi8(l[v], pl), rkl)), z);
                }
            }

            for v in 0..4 {
                let wl = _mm_xor_si128(load(key.white_in_lo.as_ptr().add(v * 16)), plo[v]);
                let wh = _mm_xor_si128(load(key.white_in_hi.as_ptr().add(v * 16)), phi[v]);
                _mm_storeu_si128(p.add(v * 16) as *mut __m128i, _mm_xor_si128(l[v], wl));
                _mm_storeu_si128(p.add(64 + v * 16) as *mut __m128i, _mm_xor_si128(h[v], wh));
            }
        }
    }
}

pub(crate) mod avx512 {
    use super::*;

    #[inline(always)]
    unsafe fn expand(p16: __m128i, mask: *const u8) -> __m512i {
        _mm512_xor_si512(_mm512_broadcast_i32x4(p16), _mm512_loadu_si512(mask as *const __m512i))
    }

    #[inline(always)]
    unsafe fn ld(p: *const u8) -> __m512i {
        _mm512_loadu_si512(p as *const __m512i)
    }

    #[inline(always)]
    unsafe fn round_fwd(lo: &mut __m512i, hi: &mut __m512i, key: &N6Key, r: usize, plo: __m512i, phi: __m512i) {
        // Half 1: Treble AESENC (with MixColumns) + VPERMB bridge || Bass VPCLMULQDQ + VPROLQ + VPADDQ
        let lo_br = _mm512_permutexvar_epi8(ld(key.perm64_lo[r].as_ptr()), _mm512_aesenc_epi128(*lo, _mm512_xor_si512(ld(key.rk_lo[r].as_ptr()), plo)));
        let p0 = _mm512_clmulepi64_epi128(*hi, ld(key.h0[r].as_ptr()), 0x00);
        let p1 = _mm512_clmulepi64_epi128(*hi, ld(key.h0[r].as_ptr()), 0x11);
        let h_rot = _mm512_rol_epi64(*hi, 13);
        *lo = _mm512_xor_si512(lo_br, _mm512_add_epi64(_mm512_xor_si512(p0, p1), h_rot));

        // Half 2: Bass AESENC (with MixColumns) + VPERMB bridge || Treble VPCLMULQDQ + VPROLQ + VPADDQ
        let hi_br = _mm512_permutexvar_epi8(ld(key.perm64_hi[r].as_ptr()), _mm512_aesenc_epi128(*hi, _mm512_xor_si512(ld(key.rk_hi[r].as_ptr()), phi)));
        let q0 = _mm512_clmulepi64_epi128(*lo, ld(key.h1[r].as_ptr()), 0x00);
        let q1 = _mm512_clmulepi64_epi128(*lo, ld(key.h1[r].as_ptr()), 0x11);
        let l_rot = _mm512_rol_epi64(*lo, 19);
        *hi = _mm512_xor_si512(hi_br, _mm512_add_epi64(_mm512_xor_si512(q0, q1), l_rot));
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn round_inv(
        lo: &mut __m512i,
        hi: &mut __m512i,
        key: &N6Key,
        r: usize,
        plo: __m512i,
        phi: __m512i,
        zero: __m512i,
    ) {
        let q0 = _mm512_clmulepi64_epi128(*lo, ld(key.h1[r].as_ptr()), 0x00);
        let q1 = _mm512_clmulepi64_epi128(*lo, ld(key.h1[r].as_ptr()), 0x11);
        let l_rot = _mm512_rol_epi64(*lo, 19);
        let hi_un = _mm512_xor_si512(*hi, _mm512_add_epi64(_mm512_xor_si512(q0, q1), l_rot));
        let hi_y = _mm512_xor_si512(
            _mm512_permutexvar_epi8(ld(key.perm64_hi_inv[r].as_ptr()), hi_un),
            _mm512_xor_si512(ld(key.rk_hi[r].as_ptr()), phi),
        );
        // InvMixColumns(x) == VAESDEC(VAESENCLAST(x, 0), 0)
        let hi_imc = _mm512_aesdec_epi128(_mm512_aesenclast_epi128(hi_y, zero), zero);
        *hi = _mm512_aesdeclast_epi128(hi_imc, zero);

        let p0 = _mm512_clmulepi64_epi128(*hi, ld(key.h0[r].as_ptr()), 0x00);
        let p1 = _mm512_clmulepi64_epi128(*hi, ld(key.h0[r].as_ptr()), 0x11);
        let h_rot = _mm512_rol_epi64(*hi, 13);
        let lo_un = _mm512_xor_si512(*lo, _mm512_add_epi64(_mm512_xor_si512(p0, p1), h_rot));
        let lo_y = _mm512_xor_si512(
            _mm512_permutexvar_epi8(ld(key.perm64_lo_inv[r].as_ptr()), lo_un),
            _mm512_xor_si512(ld(key.rk_lo[r].as_ptr()), plo),
        );
        let lo_imc = _mm512_aesdec_epi128(_mm512_aesenclast_epi128(lo_y, zero), zero);
        *lo = _mm512_aesdeclast_epi128(lo_imc, zero);
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vbmi,vaes,vpclmulqdq,sse4.2")]
    #[inline(never)]
    pub unsafe fn encrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        let wil = ld(key.white_in_lo.as_ptr());
        let wih = ld(key.white_in_hi.as_ptr());
        let wol = ld(key.white_out_lo.as_ptr());
        let woh = ld(key.white_out_hi.as_ptr());
        let (s0, s1) = (key.phase_seed0, key.phase_seed1);
        let z = _mm512_setzero_si512();
        let n = blocks.len();
        let mut i = 0;
        while i + 4 <= n {
            let mut plo = [z; 4];
            let mut phi = [z; 4];
            let mut l = [z; 4];
            let mut h = [z; 4];
            for t in 0..4 {
                let p16 = scalar_phase_128_x86(s0, s1, start_idx.wrapping_add((i + t) as u64));
                plo[t] = expand(p16, key.phase_lane_mask_lo.as_ptr());
                phi[t] = expand(p16, key.phase_lane_mask_hi.as_ptr());
                let bp = blocks[i + t].as_ptr();
                l[t] = _mm512_ternarylogic_epi64(ld(bp), wil, plo[t], 0x96);
                h[t] = _mm512_ternarylogic_epi64(ld(bp.add(64)), wih, phi[t], 0x96);
            }
            for r in 0..NR {
                for t in 0..4 {
                    round_fwd(&mut l[t], &mut h[t], key, r, plo[t], phi[t]);
                }
            }
            for t in 0..4 {
                let bp = blocks[i + t].as_mut_ptr();
                _mm512_storeu_si512(bp as *mut __m512i, _mm512_ternarylogic_epi64(l[t], wol, plo[t], 0x96));
                _mm512_storeu_si512(bp.add(64) as *mut __m512i, _mm512_ternarylogic_epi64(h[t], woh, phi[t], 0x96));
            }
            i += 4;
        }
        while i < n {
            let p16 = scalar_phase_128_x86(s0, s1, start_idx.wrapping_add(i as u64));
            let plo = expand(p16, key.phase_lane_mask_lo.as_ptr());
            let phi = expand(p16, key.phase_lane_mask_hi.as_ptr());
            let bp = blocks[i].as_mut_ptr();
            let mut l = _mm512_ternarylogic_epi64(ld(bp), wil, plo, 0x96);
            let mut h = _mm512_ternarylogic_epi64(ld(bp.add(64)), wih, phi, 0x96);
            for r in 0..NR {
                round_fwd(&mut l, &mut h, key, r, plo, phi);
            }
            _mm512_storeu_si512(bp as *mut __m512i, _mm512_ternarylogic_epi64(l, wol, plo, 0x96));
            _mm512_storeu_si512(bp.add(64) as *mut __m512i, _mm512_ternarylogic_epi64(h, woh, phi, 0x96));
            i += 1;
        }
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vbmi,vaes,vpclmulqdq,sse4.2")]
    #[inline(never)]
    pub unsafe fn decrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        let z = _mm512_setzero_si512();
        let wil = ld(key.white_in_lo.as_ptr());
        let wih = ld(key.white_in_hi.as_ptr());
        let wol = ld(key.white_out_lo.as_ptr());
        let woh = ld(key.white_out_hi.as_ptr());
        let (s0, s1) = (key.phase_seed0, key.phase_seed1);
        let n = blocks.len();
        let mut i = 0;
        while i < n {
            let group = if n - i >= 4 { 4 } else { 1 };
            let mut plo = [z; 4];
            let mut phi = [z; 4];
            let mut l = [z; 4];
            let mut h = [z; 4];
            for t in 0..group {
                let p16 = scalar_phase_128_x86(s0, s1, start_idx.wrapping_add((i + t) as u64));
                plo[t] = expand(p16, key.phase_lane_mask_lo.as_ptr());
                phi[t] = expand(p16, key.phase_lane_mask_hi.as_ptr());
                let bp = blocks[i + t].as_ptr();
                l[t] = _mm512_ternarylogic_epi64(ld(bp), wol, plo[t], 0x96);
                h[t] = _mm512_ternarylogic_epi64(ld(bp.add(64)), woh, phi[t], 0x96);
            }
            for r in (0..NR).rev() {
                for t in 0..group {
                    round_inv(&mut l[t], &mut h[t], key, r, plo[t], phi[t], z);
                }
            }
            for t in 0..group {
                let bp = blocks[i + t].as_mut_ptr();
                _mm512_storeu_si512(bp as *mut __m512i, _mm512_ternarylogic_epi64(l[t], wil, plo[t], 0x96));
                _mm512_storeu_si512(bp.add(64) as *mut __m512i, _mm512_ternarylogic_epi64(h[t], wih, phi[t], 0x96));
            }
            i += group;
        }
    }
}
