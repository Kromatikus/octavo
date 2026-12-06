// Position-sliced batch path (gfni3 idea 2).
// Transpose a group of 64 (or 32) independent blocks once so pos[p] holds
// byte p of every block. Linear layers are then mul-by-constant + XOR on
// whole registers with no per-round shuffles; S-boxes are GF2P8AFFINEINVQB
// per register (N5 has no bow ARX step). Transpose back on the way out.
// Bridge pairing is key-derived. The sliced path applies it with a
// bitonic network (public addresses, mask-select swaps) so the data
// path has no key-dependent loads, stores, or branches.

#[inline]
fn pidx(face: usize, beat: usize) -> usize {
    8 * face + beat
}

// ---- 256-bit helpers for the 32-block slice ----

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn sbox256(x: __m256i, s: &Sb) -> __m256i {
    let y = _mm256_xor_si256(aff256(x, s.pre), _mm256_set1_epi8(s.pre_c as i8));
    _mm256_xor_si256(
        _mm256_gf2p8affineinv_epi64_epi8::<0>(y, _mm256_set1_epi64x(s.post as i64)),
        _mm256_set1_epi8(s.post_c as i8),
    )
}

// ---- 64-block transpose (tiled 16x16, an involution on each tile) ----

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_load(blocks: &[[u8; BLOCK_LEN]], pos: &mut [__m512i; 128]) {
    debug_assert_eq!(blocks.len(), 64);
    for pos_base in (0..BLOCK_LEN).step_by(16) {
        for blk_base in (0..64).step_by(16) {
            let mut m = [_mm_setzero_si128(); 16];
            for i in 0..16 {
                m[i] = _mm_loadu_si128(blocks[blk_base + i].as_ptr().add(pos_base) as *const _);
            }
            transpose_16x16(&mut m);
            let base = pos.as_mut_ptr() as *mut u8;
            for j in 0..16 {
                _mm_storeu_si128(base.add((pos_base + j) * 64 + blk_base) as *mut _, m[j]);
            }
        }
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_store(pos: &[__m512i; 128], blocks: &mut [[u8; BLOCK_LEN]]) {
    debug_assert_eq!(blocks.len(), 64);
    for pos_base in (0..BLOCK_LEN).step_by(16) {
        for blk_base in (0..64).step_by(16) {
            let mut m = [_mm_setzero_si128(); 16];
            let base = pos.as_ptr() as *const u8;
            for j in 0..16 {
                m[j] = _mm_loadu_si128(base.add((pos_base + j) * 64 + blk_base) as *const _);
            }
            transpose_16x16(&mut m);
            for i in 0..16 {
                _mm_storeu_si128(
                    blocks[blk_base + i].as_mut_ptr().add(pos_base) as *mut _,
                    m[i],
                );
            }
        }
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice32_load(blocks: &[[u8; BLOCK_LEN]], pos: &mut [__m256i; 128]) {
    debug_assert_eq!(blocks.len(), 32);
    for pos_base in (0..BLOCK_LEN).step_by(16) {
        for blk_base in (0..32).step_by(16) {
            let mut m = [_mm_setzero_si128(); 16];
            for i in 0..16 {
                m[i] = _mm_loadu_si128(blocks[blk_base + i].as_ptr().add(pos_base) as *const _);
            }
            transpose_16x16(&mut m);
            let base = pos.as_mut_ptr() as *mut u8;
            for j in 0..16 {
                _mm_storeu_si128(base.add((pos_base + j) * 32 + blk_base) as *mut _, m[j]);
            }
        }
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice32_store(pos: &[__m256i; 128], blocks: &mut [[u8; BLOCK_LEN]]) {
    debug_assert_eq!(blocks.len(), 32);
    for pos_base in (0..BLOCK_LEN).step_by(16) {
        for blk_base in (0..32).step_by(16) {
            let mut m = [_mm_setzero_si128(); 16];
            let base = pos.as_ptr() as *const u8;
            for j in 0..16 {
                m[j] = _mm_loadu_si128(base.add((pos_base + j) * 32 + blk_base) as *const _);
            }
            transpose_16x16(&mut m);
            for i in 0..16 {
                _mm_storeu_si128(
                    blocks[blk_base + i].as_mut_ptr().add(pos_base) as *mut _,
                    m[i],
                );
            }
        }
    }
}

// ---- shared layer kernels, 64-wide ----

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_xor(pos: &mut [__m512i; 128], k: &[u8; BLOCK_LEN]) {
    for p in 0..BLOCK_LEN {
        pos[p] = _mm512_xor_si512(pos[p], _mm512_set1_epi8(k[p] as i8));
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_s(pos: &mut [__m512i; 128], s: &Sb) {
    let mut p = 0;
    while p < BLOCK_LEN {
        pos[p] = sbox512(pos[p], s);
        pos[p + 1] = sbox512(pos[p + 1], s);
        pos[p + 2] = sbox512(pos[p + 2], s);
        pos[p + 3] = sbox512(pos[p + 3], s);
        p += 4;
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_staff(pos: &mut [__m512i; 128], inv: bool) {
    for base in [0usize, 8] {
        for t in 0..8 {
            if t + 1 < 8 {
                for i in 0..8 {
                    core::arch::x86_64::_mm_prefetch(
                        &pos[pidx(base + i, t + 1)] as *const _ as *const i8,
                        core::arch::x86_64::_MM_HINT_T0,
                    );
                }
            }
            let mut v = [_mm512_setzero_si512(); 8];
            for i in 0..8 {
                v[i] = pos[pidx(base + i, t)];
            }
            if inv {
                staff_inv_z(&mut v);
            } else {
                staff_fwd_z(&mut v);
            }
            for i in 0..8 {
                pos[pidx(base + i, t)] = v[i];
            }
        }
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_faces(pos: &mut [__m512i; 128], inv: bool) {
    for f in 0..16 {
        let mut v = [_mm512_setzero_si512(); 8];
        for t in 0..8 {
            v[t] = pos[pidx(f, t)];
        }
        if inv {
            staff_inv_z(&mut v);
        } else {
            staff_fwd_z(&mut v);
        }
        for t in 0..8 {
            pos[pidx(f, t)] = v[t];
        }
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_chord(pos: &mut [__m512i; 128], inv: bool) {
    if !inv {
        slice64_staff(pos, false);
        slice64_faces(pos, false);
    } else {
        slice64_faces(pos, true);
        slice64_staff(pos, true);
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_trip(pos: &mut [__m512i; 128], inv: bool) {
    for f in 0..16 {
        let mut v = [_mm512_setzero_si512(); 8];
        for t in 0..8 {
            v[t] = pos[pidx(f, t)];
        }
        if !inv {
            trip_fwd_z(&mut v);
        } else {
            trip_inv_z(&mut v);
        }
        for t in 0..8 {
            pos[pidx(f, t)] = v[t];
        }
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_cross(pos: &mut [__m512i; 128], inv: bool) {
    for t in 0..8 {
        let mut v = [_mm512_setzero_si512(); 16];
        for f in 0..16 {
            v[f] = pos[pidx(f, t)];
        }
        if inv {
            cross_inv_z(&mut v);
        } else {
            cross_fwd_z(&mut v);
        }
        for f in 0..16 {
            pos[pidx(f, t)] = v[f];
        }
    }
}


#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_prefetch_round(rk: &RoundK) {
    core::arch::x86_64::_mm_prefetch(rk as *const _ as *const i8, core::arch::x86_64::_MM_HINT_T0);
    core::arch::x86_64::_mm_prefetch(rk.benes.as_ptr() as *const i8, core::arch::x86_64::_MM_HINT_T0);
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_trip_lo(lo: &mut [__m512i; 64], inv: bool) {
    for f in 0..8 {
        let mut v = [_mm512_setzero_si512(); 8];
        for t in 0..8 {
            v[t] = lo[8 * f + t];
        }
        if !inv {
            trip_fwd_z(&mut v);
        } else {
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

/// Bridges, then inner-shell trip+SM while inverse Benes finishes on hi,
/// then outer trip+SM. Output-identical to bridges; trip; SM.
#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice64_bridges_then_trip_sm(
    pos: &mut [__m512i; 128],
    rk: &RoundK,
    c: &Consts,
    sm: &Sb,
    inv_trip: bool,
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
    // lo is finished with bridges: trip + SM on the inner shell.
    slice64_trip_lo(lo, inv_trip);
    slice64_s_lo(lo, sm);
    // finish scatter of hi
    benes_pass_b(hi, mk, false);
    benes_pass_a(hi, mk, false);
    // now hi is finished; outer trip + SM
    slice64_trip_lo(hi, inv_trip);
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

#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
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
            slice64_trip(pos, true);
            slice64_bridges_then_chord_s(pos, rk, c, &rk.si);
            slice64_xor(pos, &rk.rk);
        }
    }
}

// ---- 32-block (ymm) kernels, same layout ----

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice32_xor(pos: &mut [__m256i; 128], k: &[u8; BLOCK_LEN]) {
    for p in 0..BLOCK_LEN {
        pos[p] = _mm256_xor_si256(pos[p], _mm256_set1_epi8(k[p] as i8));
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice32_s(pos: &mut [__m256i; 128], s: &Sb) {
    let mut p = 0;
    while p < BLOCK_LEN {
        pos[p] = sbox256(pos[p], s);
        pos[p + 1] = sbox256(pos[p + 1], s);
        pos[p + 2] = sbox256(pos[p + 2], s);
        pos[p + 3] = sbox256(pos[p + 3], s);
        p += 4;
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice32_staff(pos: &mut [__m256i; 128], inv: bool) {
    for base in [0usize, 8] {
        for t in 0..8 {
            let mut v = [_mm256_setzero_si256(); 8];
            for i in 0..8 {
                v[i] = pos[pidx(base + i, t)];
            }
            if inv {
                staff_inv_y(&mut v);
            } else {
                staff_fwd_y(&mut v);
            }
            for i in 0..8 {
                pos[pidx(base + i, t)] = v[i];
            }
        }
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice32_faces(pos: &mut [__m256i; 128], inv: bool) {
    for f in 0..16 {
        let mut v = [_mm256_setzero_si256(); 8];
        for t in 0..8 {
            v[t] = pos[pidx(f, t)];
        }
        if inv {
            staff_inv_y(&mut v);
        } else {
            staff_fwd_y(&mut v);
        }
        for t in 0..8 {
            pos[pidx(f, t)] = v[t];
        }
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice32_chord(pos: &mut [__m256i; 128], inv: bool) {
    if !inv {
        slice32_staff(pos, false);
        slice32_faces(pos, false);
    } else {
        slice32_faces(pos, true);
        slice32_staff(pos, true);
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice32_bridges(pos: &mut [__m256i; 128], rk: &RoundK, c: &Consts, inv: bool) {
    let (lo, hi) = pos.split_at_mut(64);
    let lo: &mut [__m256i; 64] = lo.try_into().unwrap();
    let hi: &mut [__m256i; 64] = hi.try_into().unwrap();
    let mut hz = y64_to_z64(hi);
    benes_apply_z(&mut hz, &rk.benes, true);
    *hi = z64_to_y64(&hz);
    for cidx in 0..64 {
        let (a, b) = if rk.even {
            (lo[cidx], hi[cidx])
        } else {
            (hi[cidx], lo[cidx])
        };
        if !inv {
            let a2 = _mm256_xor_si256(a, b);
            let b2 = _mm256_xor_si256(a, aff256(b, c.m2));
            if rk.even {
                lo[cidx] = a2;
                hi[cidx] = b2;
            } else {
                hi[cidx] = a2;
                lo[cidx] = b2;
            }
        } else {
            let v = aff256(_mm256_xor_si256(a, b), c.minv3);
            let u = _mm256_xor_si256(a, v);
            if rk.even {
                lo[cidx] = u;
                hi[cidx] = v;
            } else {
                hi[cidx] = u;
                lo[cidx] = v;
            }
        }
    }
    let mut hz = y64_to_z64(hi);
    benes_apply_z(&mut hz, &rk.benes, false);
    *hi = z64_to_y64(&hz);
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice32_trip(pos: &mut [__m256i; 128], inv: bool) {
    for f in 0..16 {
        let mut v = [_mm256_setzero_si256(); 8];
        for t in 0..8 {
            v[t] = pos[pidx(f, t)];
        }
        if !inv {
            trip_fwd_y(&mut v);
        } else {
            trip_inv_y(&mut v);
        }
        for t in 0..8 {
            pos[pidx(f, t)] = v[t];
        }
    }
}

#[inline]
#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn slice32_cross(pos: &mut [__m256i; 128], inv: bool) {
    for t in 0..8 {
        let mut v = [_mm256_setzero_si256(); 16];
        for f in 0..16 {
            v[f] = pos[pidx(f, t)];
        }
        if inv {
            cross_inv_y(&mut v);
        } else {
            cross_fwd_y(&mut v);
        }
        for f in 0..16 {
            pos[pidx(f, t)] = v[f];
        }
    }
}

#[target_feature(enable = "gfni,avx512f,avx512bw,avx512vl,avx512vbmi,ssse3,avx2")]
unsafe fn crypt_slice32(key: &GfniKey, blocks: &mut [[u8; BLOCK_LEN]], encrypt: bool) {
    debug_assert_eq!(blocks.len(), 32);
    let mut pos = [_mm256_setzero_si256(); 128];
    slice32_load(blocks, &mut pos);
    let c = &key.c;
    if encrypt {
        for r in 0..NR {
            let rk = &key.rounds[r];
            slice32_xor(&mut pos, &rk.rk);
            slice32_s(&mut pos, &rk.s);
            slice32_chord(&mut pos, false);
            slice32_bridges(&mut pos, rk, c, false);
            slice32_trip(&mut pos, false);
            slice32_s(&mut pos, &rk.sm);
            slice32_cross(&mut pos, false);
            slice32_s(&mut pos, &rk.s2);
            slice32_faces(&mut pos, false); // N4 tie (within-face chord MDS)
        }
        slice32_xor(&mut pos, &key.white);
    } else {
        slice32_xor(&mut pos, &key.white);
        for r in (0..NR).rev() {
            let rk = &key.rounds[r];
            slice32_faces(&mut pos, true); // N4 tie inverse
            slice32_s(&mut pos, &rk.si2);
            slice32_cross(&mut pos, true);
            slice32_s(&mut pos, &rk.sim);
            slice32_trip(&mut pos, true);
            slice32_bridges(&mut pos, rk, c, true);
            slice32_chord(&mut pos, true);
            slice32_s(&mut pos, &rk.si);
            slice32_xor(&mut pos, &rk.rk);
        }
    }
    slice32_store(&pos, blocks);
}
