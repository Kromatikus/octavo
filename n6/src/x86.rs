//! x86_64 backends: AVX2+AES-NI+PCLMULQDQ and AVX-512 (VAES, VPCLMULQDQ, VBMI).

use crate::{N6Key, BLOCK_LEN, NONCE_LEN, NR};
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

    #[inline(always)]
    unsafe fn encrypt_one_state(
        key: &N6Key,
        l: &mut [__m128i; 4],
        h: &mut [__m128i; 4],
        plo: &[__m128i; 4],
        phi: &[__m128i; 4],
    ) {
        for r in 0..NR {
            for v in 0..4 {
                let rkl = _mm_xor_si128(load(key.rk_lo[r].as_ptr().add(v * 16)), plo[v]);
                let pl = load(key.vperm_lo[r].as_ptr().add(v * 16));
                l[v] = _mm_shuffle_epi8(_mm_aesenc_si128(l[v], rkl), pl);
            }
            *l = [l[1], l[2], l[3], l[0]];
            for v in 0..4 {
                l[v] = mix_128::<23, 41>(mix_128::<13, 51>(l[v], h[v], load(key.h0[r].as_ptr().add(v * 16))), h[(v + 1) & 3], load(key.h0[r].as_ptr().add(v * 16)));
            }

            for v in 0..4 {
                let rkh = _mm_xor_si128(load(key.rk_hi[r].as_ptr().add(v * 16)), phi[v]);
                let ph = load(key.vperm_hi[r].as_ptr().add(v * 16));
                h[v] = _mm_shuffle_epi8(_mm_aesenc_si128(h[v], rkh), ph);
            }
            *h = [h[3], h[0], h[1], h[2]];
            for v in 0..4 {
                h[v] = mix_128::<9, 55>(mix_128::<19, 45>(h[v], l[v], load(key.h1[r].as_ptr().add(v * 16))), l[(v + 1) & 3], load(key.h1[r].as_ptr().add(v * 16)));
            }
        }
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

            encrypt_one_state(key, &mut l, &mut h, &plo, &phi);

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
    pub unsafe fn ctr_xor_copy(
        key: &N6Key,
        nonce: &[u8; NONCE_LEN],
        tag: &[u8; 32],
        start_idx: u64,
        src: &[u8],
        dst: &mut [u8],
    ) {
        debug_assert_eq!(src.len(), dst.len());
        let mut lo_base = [0u8; 64];
        lo_base[0..32].copy_from_slice(tag);
        lo_base[32..40].copy_from_slice(b"SN6C/CTR");
        lo_base[40..56].copy_from_slice(nonce);

        let mut ctr_lo_w = [_mm_setzero_si128(); 4];
        let mut wih = [_mm_setzero_si128(); 4];
        for v in 0..4 {
            ctr_lo_w[v] = _mm_xor_si128(
                load(lo_base.as_ptr().add(v * 16)),
                load(key.white_in_lo.as_ptr().add(v * 16)),
            );
            wih[v] = load(key.white_in_hi.as_ptr().add(v * 16));
        }

        let full_blocks = src.len() / BLOCK_LEN;
        let mut blk_idx = start_idx;
        let mut off = 0usize;

        for _ in 0..full_blocks {
            let p16 = scalar_phase_128_x86(key.phase_seed0, key.phase_seed1, blk_idx);
            let mut plo = [_mm_setzero_si128(); 4];
            let mut phi = [_mm_setzero_si128(); 4];
            for v in 0..4 {
                plo[v] = _mm_xor_si128(p16, load(key.phase_lane_mask_lo.as_ptr().add(v * 16)));
                phi[v] = _mm_xor_si128(p16, load(key.phase_lane_mask_hi.as_ptr().add(v * 16)));
            }
            let mut l = [
                _mm_xor_si128(ctr_lo_w[0], plo[0]),
                _mm_xor_si128(ctr_lo_w[1], plo[1]),
                _mm_xor_si128(ctr_lo_w[2], plo[2]),
                _mm_xor_si128(ctr_lo_w[3], plo[3]),
            ];
            let idx_vec = _mm_set_epi64x(blk_idx as i64, 0);
            let mut h = [
                _mm_xor_si128(wih[0], phi[0]),
                _mm_xor_si128(wih[1], phi[1]),
                _mm_xor_si128(wih[2], phi[2]),
                _mm_xor_si128(_mm_xor_si128(idx_vec, wih[3]), phi[3]),
            ];

            encrypt_one_state(key, &mut l, &mut h, &plo, &phi);

            let sp = src.as_ptr().add(off);
            let dp = dst.as_mut_ptr().add(off);
            for v in 0..4 {
                let wl = _mm_xor_si128(load(key.white_out_lo.as_ptr().add(v * 16)), plo[v]);
                let wh = _mm_xor_si128(load(key.white_out_hi.as_ptr().add(v * 16)), phi[v]);
                let ksl = _mm_xor_si128(l[v], wl);
                let ksh = _mm_xor_si128(h[v], wh);
                _mm_storeu_si128(dp.add(v * 16) as *mut __m128i, _mm_xor_si128(load(sp.add(v * 16)), ksl));
                _mm_storeu_si128(dp.add(64 + v * 16) as *mut __m128i, _mm_xor_si128(load(sp.add(64 + v * 16)), ksh));
            }

            off += BLOCK_LEN;
            blk_idx = blk_idx.wrapping_add(1);
        }

        let rem = src.len() - off;
        if rem > 0 {
            let p16 = scalar_phase_128_x86(key.phase_seed0, key.phase_seed1, blk_idx);
            let mut plo = [_mm_setzero_si128(); 4];
            let mut phi = [_mm_setzero_si128(); 4];
            for v in 0..4 {
                plo[v] = _mm_xor_si128(p16, load(key.phase_lane_mask_lo.as_ptr().add(v * 16)));
                phi[v] = _mm_xor_si128(p16, load(key.phase_lane_mask_hi.as_ptr().add(v * 16)));
            }
            let mut l = [
                _mm_xor_si128(ctr_lo_w[0], plo[0]),
                _mm_xor_si128(ctr_lo_w[1], plo[1]),
                _mm_xor_si128(ctr_lo_w[2], plo[2]),
                _mm_xor_si128(ctr_lo_w[3], plo[3]),
            ];
            let idx_vec = _mm_set_epi64x(blk_idx as i64, 0);
            let mut h = [
                _mm_xor_si128(wih[0], phi[0]),
                _mm_xor_si128(wih[1], phi[1]),
                _mm_xor_si128(wih[2], phi[2]),
                _mm_xor_si128(_mm_xor_si128(idx_vec, wih[3]), phi[3]),
            ];
            encrypt_one_state(key, &mut l, &mut h, &plo, &phi);
            let mut ks = [0u8; BLOCK_LEN];
            let kp = ks.as_mut_ptr();
            for v in 0..4 {
                let wl = _mm_xor_si128(load(key.white_out_lo.as_ptr().add(v * 16)), plo[v]);
                let wh = _mm_xor_si128(load(key.white_out_hi.as_ptr().add(v * 16)), phi[v]);
                _mm_storeu_si128(kp.add(v * 16) as *mut __m128i, _mm_xor_si128(l[v], wl));
                _mm_storeu_si128(kp.add(64 + v * 16) as *mut __m128i, _mm_xor_si128(h[v], wh));
            }
            for i in 0..rem {
                dst[off + i] = src[off + i] ^ ks[i];
            }
            crate::aead::wipe_bytes(&mut ks);
        }
        crate::aead::wipe_bytes(&mut lo_base);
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
                    h[v] = mix_128::<9, 55>(mix_128::<19, 45>(h[v], l[v], load(key.h1[r].as_ptr().add(v * 16))), l[(v + 1) & 3], load(key.h1[r].as_ptr().add(v * 16)));
                }
                h = [h[1], h[2], h[3], h[0]];
                for v in 0..4 {
                    let ph = load(key.vperm_hi_inv[r].as_ptr().add(v * 16));
                    let rkh = _mm_xor_si128(load(key.rk_hi[r].as_ptr().add(v * 16)), phi[v]);
                    h[v] = _mm_aesdeclast_si128(_mm_aesimc_si128(_mm_xor_si128(_mm_shuffle_epi8(h[v], ph), rkh)), z);
                }

                for v in 0..4 {
                    l[v] = mix_128::<23, 41>(mix_128::<13, 51>(l[v], h[v], load(key.h0[r].as_ptr().add(v * 16))), h[(v + 1) & 3], load(key.h0[r].as_ptr().add(v * 16)));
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
    unsafe fn expand(p16: __m128i, mask: __m512i) -> __m512i {
        _mm512_xor_si512(_mm512_broadcast_i32x4(p16), mask)
    }

    #[inline(always)]
    unsafe fn ld(p: *const u8) -> __m512i {
        _mm512_loadu_si512(p as *const __m512i)
    }


    /// Fixed permute: dst voice v reads src voice (v+1) mod 4. Used for the
    /// second tap of the two-tap counterpoint mix.
    #[inline(always)]
    unsafe fn voice_rotate(src: __m512i) -> __m512i {
        static VOICE_ROT: [u8; 64] = [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        _mm512_permutexvar_epi8(_mm512_loadu_si512(VOICE_ROT.as_ptr() as *const __m512i), src)
    }

    #[inline(always)]
    unsafe fn round_fwd(lo: &mut __m512i, hi: &mut __m512i, key: &N6Key, r: usize, plo: __m512i, phi: __m512i) {
        let lo_br = _mm512_permutexvar_epi8(ld(key.perm64_lo[r].as_ptr()), _mm512_aesenc_epi128(*lo, _mm512_xor_si512(ld(key.rk_lo[r].as_ptr()), plo)));
        let h0 = ld(key.h0[r].as_ptr());
        let p0 = _mm512_clmulepi64_epi128(*hi, h0, 0x00);
        let p1 = _mm512_clmulepi64_epi128(*hi, h0, 0x11);
        let h_rot = _mm512_rol_epi64(*hi, 13);
        let hi_rot_src = voice_rotate(*hi);
        let r0 = _mm512_clmulepi64_epi128(hi_rot_src, h0, 0x00);
        let r1 = _mm512_clmulepi64_epi128(hi_rot_src, h0, 0x11);
        let h_rot2 = _mm512_rol_epi64(hi_rot_src, 13 ^ 0x5A);
        *lo = _mm512_xor_si512(lo_br, _mm512_xor_si512(_mm512_add_epi64(_mm512_xor_si512(p0, p1), h_rot), _mm512_add_epi64(_mm512_xor_si512(r0, r1), h_rot2)));

        let hi_br = _mm512_permutexvar_epi8(ld(key.perm64_hi[r].as_ptr()), _mm512_aesenc_epi128(*hi, _mm512_xor_si512(ld(key.rk_hi[r].as_ptr()), phi)));
        let h1 = ld(key.h1[r].as_ptr());
        let q0 = _mm512_clmulepi64_epi128(*lo, h1, 0x00);
        let q1 = _mm512_clmulepi64_epi128(*lo, h1, 0x11);
        let l_rot = _mm512_rol_epi64(*lo, 19);
        let lo_rot_src = voice_rotate(*lo);
        let s0 = _mm512_clmulepi64_epi128(lo_rot_src, h1, 0x00);
        let s1 = _mm512_clmulepi64_epi128(lo_rot_src, h1, 0x11);
        let l_rot2 = _mm512_rol_epi64(lo_rot_src, 19 ^ 0x5A);
        *hi = _mm512_xor_si512(hi_br, _mm512_xor_si512(_mm512_add_epi64(_mm512_xor_si512(q0, q1), l_rot), _mm512_add_epi64(_mm512_xor_si512(s0, s1), l_rot2)));
    }

    /// 4-way lockstep forward round: hoists round keys, VPERMB masks, and harmonic constants
    /// once per half-round across all 4 independent 1024-bit blocks.
    #[inline(always)]
    unsafe fn round_fwd_4(
        l: &mut [__m512i; 4],
        h: &mut [__m512i; 4],
        key: &N6Key,
        r: usize,
        plo: &[__m512i; 4],
        phi: &[__m512i; 4],
    ) {
        let rk_l = ld(key.rk_lo[r].as_ptr());
        let perm_l = ld(key.perm64_lo[r].as_ptr());
        let h0 = ld(key.h0[r].as_ptr());
        for t in 0..4 {
            let lo_br = _mm512_permutexvar_epi8(
                perm_l,
                _mm512_aesenc_epi128(l[t], _mm512_xor_si512(rk_l, plo[t])),
            );
            let p0 = _mm512_clmulepi64_epi128(h[t], h0, 0x00);
            let p1 = _mm512_clmulepi64_epi128(h[t], h0, 0x11);
            let h_rot = _mm512_rol_epi64(h[t], 13);
            let h_rot_src = voice_rotate(h[t]);
            let r0 = _mm512_clmulepi64_epi128(h_rot_src, h0, 0x00);
            let r1 = _mm512_clmulepi64_epi128(h_rot_src, h0, 0x11);
            let h_rot2 = _mm512_rol_epi64(h_rot_src, 13 ^ 0x5A);
            l[t] = _mm512_xor_si512(lo_br, _mm512_xor_si512(_mm512_add_epi64(_mm512_xor_si512(p0, p1), h_rot), _mm512_add_epi64(_mm512_xor_si512(r0, r1), h_rot2)));
        }

        let rk_h = ld(key.rk_hi[r].as_ptr());
        let perm_h = ld(key.perm64_hi[r].as_ptr());
        let h1 = ld(key.h1[r].as_ptr());
        for t in 0..4 {
            let hi_br = _mm512_permutexvar_epi8(
                perm_h,
                _mm512_aesenc_epi128(h[t], _mm512_xor_si512(rk_h, phi[t])),
            );
            let q0 = _mm512_clmulepi64_epi128(l[t], h1, 0x00);
            let q1 = _mm512_clmulepi64_epi128(l[t], h1, 0x11);
            let l_rot = _mm512_rol_epi64(l[t], 19);
            let l_rot_src = voice_rotate(l[t]);
            let s0 = _mm512_clmulepi64_epi128(l_rot_src, h1, 0x00);
            let s1 = _mm512_clmulepi64_epi128(l_rot_src, h1, 0x11);
            let l_rot2 = _mm512_rol_epi64(l_rot_src, 19 ^ 0x5A);
            h[t] = _mm512_xor_si512(hi_br, _mm512_xor_si512(_mm512_add_epi64(_mm512_xor_si512(q0, q1), l_rot), _mm512_add_epi64(_mm512_xor_si512(s0, s1), l_rot2)));
        }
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
        let h1 = ld(key.h1[r].as_ptr());
        let q0 = _mm512_clmulepi64_epi128(*lo, h1, 0x00);
        let q1 = _mm512_clmulepi64_epi128(*lo, h1, 0x11);
        let l_rot = _mm512_rol_epi64(*lo, 19);
        let lo_rot_src = voice_rotate(*lo);
        let s0 = _mm512_clmulepi64_epi128(lo_rot_src, h1, 0x00);
        let s1 = _mm512_clmulepi64_epi128(lo_rot_src, h1, 0x11);
        let l_rot2 = _mm512_rol_epi64(lo_rot_src, 19 ^ 0x5A);
        let hi_un = _mm512_xor_si512(*hi, _mm512_xor_si512(_mm512_add_epi64(_mm512_xor_si512(q0, q1), l_rot), _mm512_add_epi64(_mm512_xor_si512(s0, s1), l_rot2)));
        let hi_y = _mm512_xor_si512(
            _mm512_permutexvar_epi8(ld(key.perm64_hi_inv[r].as_ptr()), hi_un),
            _mm512_xor_si512(ld(key.rk_hi[r].as_ptr()), phi),
        );
        let hi_imc = _mm512_aesdec_epi128(_mm512_aesenclast_epi128(hi_y, zero), zero);
        *hi = _mm512_aesdeclast_epi128(hi_imc, zero);

        let h0 = ld(key.h0[r].as_ptr());
        let p0 = _mm512_clmulepi64_epi128(*hi, h0, 0x00);
        let p1 = _mm512_clmulepi64_epi128(*hi, h0, 0x11);
        let h_rot = _mm512_rol_epi64(*hi, 13);
        let hi_rot_src = voice_rotate(*hi);
        let r0 = _mm512_clmulepi64_epi128(hi_rot_src, h0, 0x00);
        let r1 = _mm512_clmulepi64_epi128(hi_rot_src, h0, 0x11);
        let h_rot2 = _mm512_rol_epi64(hi_rot_src, 13 ^ 0x5A);
        let lo_un = _mm512_xor_si512(*lo, _mm512_xor_si512(_mm512_add_epi64(_mm512_xor_si512(p0, p1), h_rot), _mm512_add_epi64(_mm512_xor_si512(r0, r1), h_rot2)));
        let lo_y = _mm512_xor_si512(
            _mm512_permutexvar_epi8(ld(key.perm64_lo_inv[r].as_ptr()), lo_un),
            _mm512_xor_si512(ld(key.rk_lo[r].as_ptr()), plo),
        );
        let lo_imc = _mm512_aesdec_epi128(_mm512_aesenclast_epi128(lo_y, zero), zero);
        *lo = _mm512_aesdeclast_epi128(lo_imc, zero);
    }

    #[inline(always)]
    unsafe fn round_inv_4(
        l: &mut [__m512i; 4],
        h: &mut [__m512i; 4],
        key: &N6Key,
        r: usize,
        plo: &[__m512i; 4],
        phi: &[__m512i; 4],
        zero: __m512i,
    ) {
        let h1 = ld(key.h1[r].as_ptr());
        let perm_hi = ld(key.perm64_hi_inv[r].as_ptr());
        let rk_hi = ld(key.rk_hi[r].as_ptr());
        for t in 0..4 {
            let q0 = _mm512_clmulepi64_epi128(l[t], h1, 0x00);
            let q1 = _mm512_clmulepi64_epi128(l[t], h1, 0x11);
            let l_rot = _mm512_rol_epi64(l[t], 19);
            let l_rot_src = voice_rotate(l[t]);
            let s0 = _mm512_clmulepi64_epi128(l_rot_src, h1, 0x00);
            let s1 = _mm512_clmulepi64_epi128(l_rot_src, h1, 0x11);
            let l_rot2 = _mm512_rol_epi64(l_rot_src, 19 ^ 0x5A);
            let hi_un = _mm512_xor_si512(h[t], _mm512_xor_si512(_mm512_add_epi64(_mm512_xor_si512(q0, q1), l_rot), _mm512_add_epi64(_mm512_xor_si512(s0, s1), l_rot2)));
            let hi_y = _mm512_xor_si512(
                _mm512_permutexvar_epi8(perm_hi, hi_un),
                _mm512_xor_si512(rk_hi, phi[t]),
            );
            let hi_imc = _mm512_aesdec_epi128(_mm512_aesenclast_epi128(hi_y, zero), zero);
            h[t] = _mm512_aesdeclast_epi128(hi_imc, zero);
        }

        let h0 = ld(key.h0[r].as_ptr());
        let perm_lo = ld(key.perm64_lo_inv[r].as_ptr());
        let rk_lo = ld(key.rk_lo[r].as_ptr());
        for t in 0..4 {
            let p0 = _mm512_clmulepi64_epi128(h[t], h0, 0x00);
            let p1 = _mm512_clmulepi64_epi128(h[t], h0, 0x11);
            let h_rot = _mm512_rol_epi64(h[t], 13);
            let h_rot_src = voice_rotate(h[t]);
            let r0 = _mm512_clmulepi64_epi128(h_rot_src, h0, 0x00);
            let r1 = _mm512_clmulepi64_epi128(h_rot_src, h0, 0x11);
            let h_rot2 = _mm512_rol_epi64(h_rot_src, 13 ^ 0x5A);
            let lo_un = _mm512_xor_si512(l[t], _mm512_xor_si512(_mm512_add_epi64(_mm512_xor_si512(p0, p1), h_rot), _mm512_add_epi64(_mm512_xor_si512(r0, r1), h_rot2)));
            let lo_y = _mm512_xor_si512(
                _mm512_permutexvar_epi8(perm_lo, lo_un),
                _mm512_xor_si512(rk_lo, plo[t]),
            );
            let lo_imc = _mm512_aesdec_epi128(_mm512_aesenclast_epi128(lo_y, zero), zero);
            l[t] = _mm512_aesdeclast_epi128(lo_imc, zero);
        }
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vbmi,vaes,vpclmulqdq,sse4.2")]
    #[inline(never)]
    pub unsafe fn encrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        let (s0, s1) = (key.phase_seed0, key.phase_seed1);
        let z = _mm512_setzero_si512();
        let n = blocks.len();
        let mut i = 0;
        while i + 4 <= n {
            let wil = ld(key.white_in_lo.as_ptr());
            let wih = ld(key.white_in_hi.as_ptr());
            let mask_lo = ld(key.phase_lane_mask_lo.as_ptr());
            let mask_hi = ld(key.phase_lane_mask_hi.as_ptr());
            let mut plo = [z; 4];
            let mut phi = [z; 4];
            let mut l = [z; 4];
            let mut h = [z; 4];
            for t in 0..4 {
                let p16 = scalar_phase_128_x86(s0, s1, start_idx.wrapping_add((i + t) as u64));
                plo[t] = expand(p16, mask_lo);
                phi[t] = expand(p16, mask_hi);
                let bp = blocks[i + t].as_ptr();
                l[t] = _mm512_ternarylogic_epi64(ld(bp), wil, plo[t], 0x96);
                h[t] = _mm512_ternarylogic_epi64(ld(bp.add(64)), wih, phi[t], 0x96);
            }
            for r in 0..NR {
                round_fwd_4(&mut l, &mut h, key, r, &plo, &phi);
            }
            let wol = ld(key.white_out_lo.as_ptr());
            let woh = ld(key.white_out_hi.as_ptr());
            for t in 0..4 {
                let bp = blocks[i + t].as_mut_ptr();
                _mm512_storeu_si512(bp as *mut __m512i, _mm512_ternarylogic_epi64(l[t], wol, plo[t], 0x96));
                _mm512_storeu_si512(bp.add(64) as *mut __m512i, _mm512_ternarylogic_epi64(h[t], woh, phi[t], 0x96));
            }
            i += 4;
        }
        if i < n {
            let wil = ld(key.white_in_lo.as_ptr());
            let wih = ld(key.white_in_hi.as_ptr());
            let wol = ld(key.white_out_lo.as_ptr());
            let woh = ld(key.white_out_hi.as_ptr());
            let mask_lo = ld(key.phase_lane_mask_lo.as_ptr());
            let mask_hi = ld(key.phase_lane_mask_hi.as_ptr());
            while i < n {
                let p16 = scalar_phase_128_x86(s0, s1, start_idx.wrapping_add(i as u64));
                let plo = expand(p16, mask_lo);
                let phi = expand(p16, mask_hi);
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
    }

    /// Direct 4-way AVX-512 CTR keystream generation + XOR from `src` into `dst`.
    /// Generates counter blocks directly in ZMM registers with zero intermediate keystream buffer.
    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vbmi,vaes,vpclmulqdq,sse4.2")]
    #[inline(never)]
    pub unsafe fn ctr_xor_copy(
        key: &N6Key,
        nonce: &[u8; NONCE_LEN],
        tag: &[u8; 32],
        start_idx: u64,
        src: &[u8],
        dst: &mut [u8],
    ) {
        debug_assert_eq!(src.len(), dst.len());
        let mut lo_base = [0u8; 64];
        lo_base[0..32].copy_from_slice(tag);
        lo_base[32..40].copy_from_slice(b"SN6C/CTR");
        lo_base[40..56].copy_from_slice(nonce);

        let (s0, s1) = (key.phase_seed0, key.phase_seed1);
        let z = _mm512_setzero_si512();
        let ctr_lo_w = _mm512_xor_si512(ld(lo_base.as_ptr()), ld(key.white_in_lo.as_ptr()));
        let full_blocks = src.len() / BLOCK_LEN;
        let mut i = 0usize;

        while i + 4 <= full_blocks {
            let wih = ld(key.white_in_hi.as_ptr());
            let mask_lo = ld(key.phase_lane_mask_lo.as_ptr());
            let mask_hi = ld(key.phase_lane_mask_hi.as_ptr());
            let mut plo = [z; 4];
            let mut phi = [z; 4];
            let mut l = [z; 4];
            let mut h = [z; 4];
            for t in 0..4 {
                let idx = start_idx.wrapping_add((i + t) as u64);
                let p16 = scalar_phase_128_x86(s0, s1, idx);
                plo[t] = expand(p16, mask_lo);
                phi[t] = expand(p16, mask_hi);
                l[t] = _mm512_xor_si512(ctr_lo_w, plo[t]);
                let ctr_hi = _mm512_set_epi64(idx as i64, 0, 0, 0, 0, 0, 0, 0);
                h[t] = _mm512_ternarylogic_epi64(ctr_hi, wih, phi[t], 0x96);
            }
            for r in 0..NR {
                round_fwd_4(&mut l, &mut h, key, r, &plo, &phi);
            }
            let wol = ld(key.white_out_lo.as_ptr());
            let woh = ld(key.white_out_hi.as_ptr());
            let base_off = i * BLOCK_LEN;
            for t in 0..4 {
                let off = base_off + t * BLOCK_LEN;
                let sp = src.as_ptr().add(off);
                let dp = dst.as_mut_ptr().add(off);
                let ksl = _mm512_ternarylogic_epi64(l[t], wol, plo[t], 0x96);
                let ksh = _mm512_ternarylogic_epi64(h[t], woh, phi[t], 0x96);
                _mm512_storeu_si512(dp as *mut __m512i, _mm512_xor_si512(ld(sp), ksl));
                _mm512_storeu_si512(dp.add(64) as *mut __m512i, _mm512_xor_si512(ld(sp.add(64)), ksh));
            }
            i += 4;
        }

        if i < full_blocks || (src.len() % BLOCK_LEN) != 0 {
            let wih = ld(key.white_in_hi.as_ptr());
            let wol = ld(key.white_out_lo.as_ptr());
            let woh = ld(key.white_out_hi.as_ptr());
            let mask_lo = ld(key.phase_lane_mask_lo.as_ptr());
            let mask_hi = ld(key.phase_lane_mask_hi.as_ptr());

            while i < full_blocks {
                let idx = start_idx.wrapping_add(i as u64);
                let p16 = scalar_phase_128_x86(s0, s1, idx);
                let plo = expand(p16, mask_lo);
                let phi = expand(p16, mask_hi);
                let mut l = _mm512_xor_si512(ctr_lo_w, plo);
                let ctr_hi = _mm512_set_epi64(idx as i64, 0, 0, 0, 0, 0, 0, 0);
                let mut h = _mm512_ternarylogic_epi64(ctr_hi, wih, phi, 0x96);
                for r in 0..NR {
                    round_fwd(&mut l, &mut h, key, r, plo, phi);
                }
                let off = i * BLOCK_LEN;
                let sp = src.as_ptr().add(off);
                let dp = dst.as_mut_ptr().add(off);
                let ksl = _mm512_ternarylogic_epi64(l, wol, plo, 0x96);
                let ksh = _mm512_ternarylogic_epi64(h, woh, phi, 0x96);
                _mm512_storeu_si512(dp as *mut __m512i, _mm512_xor_si512(ld(sp), ksl));
                _mm512_storeu_si512(dp.add(64) as *mut __m512i, _mm512_xor_si512(ld(sp.add(64)), ksh));
                i += 1;
            }

            let off = full_blocks * BLOCK_LEN;
            let rem = src.len() - off;
            if rem > 0 {
                let idx = start_idx.wrapping_add(full_blocks as u64);
                let p16 = scalar_phase_128_x86(s0, s1, idx);
                let plo = expand(p16, mask_lo);
                let phi = expand(p16, mask_hi);
                let mut l = _mm512_xor_si512(ctr_lo_w, plo);
                let ctr_hi = _mm512_set_epi64(idx as i64, 0, 0, 0, 0, 0, 0, 0);
                let mut h = _mm512_ternarylogic_epi64(ctr_hi, wih, phi, 0x96);
                for r in 0..NR {
                    round_fwd(&mut l, &mut h, key, r, plo, phi);
                }
                let mut ks = [0u8; BLOCK_LEN];
                _mm512_storeu_si512(ks.as_mut_ptr() as *mut __m512i, _mm512_ternarylogic_epi64(l, wol, plo, 0x96));
                _mm512_storeu_si512(ks.as_mut_ptr().add(64) as *mut __m512i, _mm512_ternarylogic_epi64(h, woh, phi, 0x96));
                for k in 0..rem {
                    dst[off + k] = src[off + k] ^ ks[k];
                }
                crate::aead::wipe_bytes(&mut ks);
            }
        }
        crate::aead::wipe_bytes(&mut lo_base);
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vbmi,vaes,vpclmulqdq,sse4.2")]
    #[inline(never)]
    pub unsafe fn decrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        let z = _mm512_setzero_si512();
        let (s0, s1) = (key.phase_seed0, key.phase_seed1);
        let n = blocks.len();
        let mut i = 0;
        while i + 4 <= n {
            let wol = ld(key.white_out_lo.as_ptr());
            let woh = ld(key.white_out_hi.as_ptr());
            let mask_lo = ld(key.phase_lane_mask_lo.as_ptr());
            let mask_hi = ld(key.phase_lane_mask_hi.as_ptr());
            let mut plo = [z; 4];
            let mut phi = [z; 4];
            let mut l = [z; 4];
            let mut h = [z; 4];
            for t in 0..4 {
                let p16 = scalar_phase_128_x86(s0, s1, start_idx.wrapping_add((i + t) as u64));
                plo[t] = expand(p16, mask_lo);
                phi[t] = expand(p16, mask_hi);
                let bp = blocks[i + t].as_ptr();
                l[t] = _mm512_ternarylogic_epi64(ld(bp), wol, plo[t], 0x96);
                h[t] = _mm512_ternarylogic_epi64(ld(bp.add(64)), woh, phi[t], 0x96);
            }
            for r in (0..NR).rev() {
                round_inv_4(&mut l, &mut h, key, r, &plo, &phi, z);
            }
            let wil = ld(key.white_in_lo.as_ptr());
            let wih = ld(key.white_in_hi.as_ptr());
            for t in 0..4 {
                let bp = blocks[i + t].as_mut_ptr();
                _mm512_storeu_si512(bp as *mut __m512i, _mm512_ternarylogic_epi64(l[t], wil, plo[t], 0x96));
                _mm512_storeu_si512(bp.add(64) as *mut __m512i, _mm512_ternarylogic_epi64(h[t], wih, phi[t], 0x96));
            }
            i += 4;
        }
        if i < n {
            let wil = ld(key.white_in_lo.as_ptr());
            let wih = ld(key.white_in_hi.as_ptr());
            let wol = ld(key.white_out_lo.as_ptr());
            let woh = ld(key.white_out_hi.as_ptr());
            let mask_lo = ld(key.phase_lane_mask_lo.as_ptr());
            let mask_hi = ld(key.phase_lane_mask_hi.as_ptr());
            while i < n {
                let p16 = scalar_phase_128_x86(s0, s1, start_idx.wrapping_add(i as u64));
                let plo = expand(p16, mask_lo);
                let phi = expand(p16, mask_hi);
                let bp = blocks[i].as_mut_ptr();
                let mut l = _mm512_ternarylogic_epi64(ld(bp), wol, plo, 0x96);
                let mut h = _mm512_ternarylogic_epi64(ld(bp.add(64)), woh, phi, 0x96);
                for r in (0..NR).rev() {
                    round_inv(&mut l, &mut h, key, r, plo, phi, z);
                }
                _mm512_storeu_si512(bp as *mut __m512i, _mm512_ternarylogic_epi64(l, wil, plo, 0x96));
                _mm512_storeu_si512(bp.add(64) as *mut __m512i, _mm512_ternarylogic_epi64(h, wih, phi, 0x96));
                i += 1;
            }
        }
    }
}
