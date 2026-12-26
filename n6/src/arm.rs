//! ARM64 backend: NEON + AES + PMULL + CRC32 (D1 counterpoint with D2 scalar fluidity).

use crate::{N6Key, BLOCK_LEN, NR};
use core::arch::aarch64::*;

pub(crate) mod neon {
    use super::*;

    /// Scalar fluidity phase using the ARMv8 CRC32 instructions (crc32cx).
    #[inline(always)]
    unsafe fn scalar_phase_128_arm(seed0: u64, seed1: u64, idx: u64) -> uint8x16_t {
        let c0 = __crc32cd(seed0 as u32, idx ^ seed1) as u64;
        let c1 = __crc32cd((seed0 >> 32) as u32, idx.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seed0) as u64;
        let lo = crate::cipher::splitmix64_finalize(c0 | (c1 << 32)).rotate_left(27) ^ seed0;
        let hi = crate::cipher::splitmix64_finalize(c1 | (c0 << 32)).rotate_left(31) ^ seed1;
        vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi)))
    }

    #[inline(always)]
    unsafe fn ld(p: *const u8) -> uint8x16_t {
        vld1q_u8(p)
    }

    /// dst ^ ((pmull(src_lo, h_lo) ^ pmull(src_hi, h_hi)) +_u64 rotl64(src))
    #[inline(always)]
    unsafe fn mix_128<const L: i32, const R: i32>(dst: uint8x16_t, src: uint8x16_t, h: uint8x16_t) -> uint8x16_t {
        let s64 = vreinterpretq_u64_u8(src);
        let h64 = vreinterpretq_u64_u8(h);
        let p0 = vreinterpretq_u8_p128(vmull_p64(vgetq_lane_u64(s64, 0), vgetq_lane_u64(h64, 0)));
        let p1 = vreinterpretq_u8_p128(vmull_p64(vgetq_lane_u64(s64, 1), vgetq_lane_u64(h64, 1)));
        let rot = vorrq_u64(vshlq_n_u64::<L>(s64), vshrq_n_u64::<R>(s64));
        let bass = vreinterpretq_u8_u64(vaddq_u64(vreinterpretq_u64_u8(veorq_u8(p0, p1)), rot));
        veorq_u8(dst, bass)
    }

    #[inline(always)]
    unsafe fn phases(key: &N6Key, idx: u64) -> ([uint8x16_t; 4], [uint8x16_t; 4]) {
        let p16 = scalar_phase_128_arm(key.phase_seed0, key.phase_seed1, idx);
        let mut plo = [vdupq_n_u8(0); 4];
        let mut phi = [vdupq_n_u8(0); 4];
        for v in 0..4 {
            plo[v] = veorq_u8(p16, ld(key.phase_lane_mask_lo.as_ptr().add(v * 16)));
            phi[v] = veorq_u8(p16, ld(key.phase_lane_mask_hi.as_ptr().add(v * 16)));
        }
        (plo, phi)
    }

    #[target_feature(enable = "neon,aes,crc,aes")]
    #[inline(never)]
    pub unsafe fn encrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        let zero = vdupq_n_u8(0);
        for (bi, b) in blocks.iter_mut().enumerate() {
            let (plo, phi) = phases(key, start_idx.wrapping_add(bi as u64));
            let p = b.as_mut_ptr();
            let mut l = [ld(p), ld(p.add(16)), ld(p.add(32)), ld(p.add(48))];
            let mut h = [ld(p.add(64)), ld(p.add(80)), ld(p.add(96)), ld(p.add(112))];
            for v in 0..4 {
                l[v] = veorq_u8(l[v], veorq_u8(ld(key.white_in_lo.as_ptr().add(v * 16)), plo[v]));
                h[v] = veorq_u8(h[v], veorq_u8(ld(key.white_in_hi.as_ptr().add(v * 16)), phi[v]));
            }
            for r in 0..NR {
                for v in 0..4 {
                    let rkl = veorq_u8(ld(key.rk_lo[r].as_ptr().add(v * 16)), plo[v]);
                    let pl = ld(key.vperm_lo[r].as_ptr().add(v * 16));
                    // AESMC(AESE(x, 0)) ^ rk == AESENC(x, rk)
                    l[v] = vqtbl1q_u8(veorq_u8(vaesmcq_u8(vaeseq_u8(l[v], zero)), rkl), pl);
                }
                l = [l[1], l[2], l[3], l[0]];
                for v in 0..4 {
                    l[v] = mix_128::<23, 41>(mix_128::<13, 51>(l[v], h[v], ld(key.h0[r].as_ptr().add(v * 16))), h[(v + 1) & 3], ld(key.h0[r].as_ptr().add(v * 16)));
                }
                for v in 0..4 {
                    let rkh = veorq_u8(ld(key.rk_hi[r].as_ptr().add(v * 16)), phi[v]);
                    let ph = ld(key.vperm_hi[r].as_ptr().add(v * 16));
                    h[v] = vqtbl1q_u8(veorq_u8(vaesmcq_u8(vaeseq_u8(h[v], zero)), rkh), ph);
                }
                h = [h[3], h[0], h[1], h[2]];
                for v in 0..4 {
                    h[v] = mix_128::<9, 55>(mix_128::<19, 45>(h[v], l[v], ld(key.h1[r].as_ptr().add(v * 16))), l[(v + 1) & 3], ld(key.h1[r].as_ptr().add(v * 16)));
                }
            }
            for v in 0..4 {
                let wl = veorq_u8(ld(key.white_out_lo.as_ptr().add(v * 16)), plo[v]);
                let wh = veorq_u8(ld(key.white_out_hi.as_ptr().add(v * 16)), phi[v]);
                vst1q_u8(p.add(v * 16), veorq_u8(l[v], wl));
                vst1q_u8(p.add(64 + v * 16), veorq_u8(h[v], wh));
            }
        }
    }

    #[target_feature(enable = "neon,aes,crc,aes")]
    #[inline(never)]
    pub unsafe fn decrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        let zero = vdupq_n_u8(0);
        for (bi, b) in blocks.iter_mut().enumerate() {
            let (plo, phi) = phases(key, start_idx.wrapping_add(bi as u64));
            let p = b.as_mut_ptr();
            let mut l = [zero; 4];
            let mut h = [zero; 4];
            for v in 0..4 {
                l[v] = veorq_u8(ld(p.add(v * 16)), veorq_u8(ld(key.white_out_lo.as_ptr().add(v * 16)), plo[v]));
                h[v] = veorq_u8(ld(p.add(64 + v * 16)), veorq_u8(ld(key.white_out_hi.as_ptr().add(v * 16)), phi[v]));
            }
            for r in (0..NR).rev() {
                for v in 0..4 {
                    h[v] = mix_128::<9, 55>(mix_128::<19, 45>(h[v], l[v], ld(key.h1[r].as_ptr().add(v * 16))), l[(v + 1) & 3], ld(key.h1[r].as_ptr().add(v * 16)));
                }
                h = [h[1], h[2], h[3], h[0]];
                for v in 0..4 {
                    let ph = ld(key.vperm_hi_inv[r].as_ptr().add(v * 16));
                    let rkh = veorq_u8(ld(key.rk_hi[r].as_ptr().add(v * 16)), phi[v]);
                    // AESD(AESIMC(x ^ rk), 0) == AESDECLAST(InvMixColumns(x ^ rk), 0)
                    h[v] = vaesdq_u8(vaesimcq_u8(veorq_u8(vqtbl1q_u8(h[v], ph), rkh)), zero);
                }
                for v in 0..4 {
                    l[v] = mix_128::<23, 41>(mix_128::<13, 51>(l[v], h[v], ld(key.h0[r].as_ptr().add(v * 16))), h[(v + 1) & 3], ld(key.h0[r].as_ptr().add(v * 16)));
                }
                l = [l[3], l[0], l[1], l[2]];
                for v in 0..4 {
                    let pl = ld(key.vperm_lo_inv[r].as_ptr().add(v * 16));
                    let rkl = veorq_u8(ld(key.rk_lo[r].as_ptr().add(v * 16)), plo[v]);
                    l[v] = vaesdq_u8(vaesimcq_u8(veorq_u8(vqtbl1q_u8(l[v], pl), rkl)), zero);
                }
            }
            for v in 0..4 {
                let wl = veorq_u8(ld(key.white_in_lo.as_ptr().add(v * 16)), plo[v]);
                let wh = veorq_u8(ld(key.white_in_hi.as_ptr().add(v * 16)), phi[v]);
                vst1q_u8(p.add(v * 16), veorq_u8(l[v], wl));
                vst1q_u8(p.add(64 + v * 16), veorq_u8(h[v], wh));
            }
        }
    }
}
