// Octavo N6 CUDA backend: scalar port of cipher::portable.
//
// One thread per 128-byte block. The key schedule arrives as one flat
// 8,592-byte blob (see n6/src/cuda_schedule.rs for the layout); the kernel
// reads round `r` at `base + r*64` in each table. S-boxes are derived on the
// device from the AES polynomial exactly as the portable path does, so the
// digest is byte-identical to the CPU backends.

#include <cstdint>
#include <cstddef>

// Schedule blob offsets (must match cuda_schedule.rs).
#define OFF_RK_LO        0u
#define OFF_RK_HI        1024u
#define OFF_H0           2048u
#define OFF_H1           3072u
#define OFF_PERM_LO      4096u
#define OFF_PERM_HI      5120u
#define OFF_PERM_LO_INV  6144u
#define OFF_PERM_HI_INV  7168u
#define OFF_WHITE_IN_LO  8192u
#define OFF_WHITE_IN_HI  8256u
#define OFF_WHITE_OUT_LO 8320u
#define OFF_WHITE_OUT_HI 8384u
#define OFF_MASK_LO      8448u
#define OFF_MASK_HI      8512u
#define OFF_SEED0        8576u
#define OFF_SEED1        8584u

#define NR_ROUNDS 16u
#define BLOCK_LEN 128u

__device__ __forceinline__ uint64_t load_le64(const uint8_t* p) {
    uint64_t v = 0;
    #pragma unroll
    for (int i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

__device__ __forceinline__ void store_le64(uint8_t* p, uint64_t v) {
    #pragma unroll
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

__device__ __forceinline__ uint8_t rotl8(uint8_t v, int n) {
    return uint8_t((v << n) | (v >> (8 - n)));
}

__device__ __forceinline__ uint8_t gf256_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        uint8_t mask = uint8_t(uint8_t(0u) - uint8_t(b & 1u));
        p ^= uint8_t(a & mask);
        uint8_t hi = uint8_t(uint8_t(0u) - uint8_t((a >> 7) & 1u));
        a = uint8_t(uint8_t(a << 1) ^ uint8_t(0x1B & hi));
        b = uint8_t(b >> 1);
    }
    return p;
}

__device__ __forceinline__ uint8_t gf256_inv(uint8_t x) {
    uint8_t x2 = gf256_mul(x, x);
    uint8_t x3 = gf256_mul(x2, x);
    uint8_t x6 = gf256_mul(x3, x3);
    uint8_t x12 = gf256_mul(x6, x6);
    uint8_t x15 = gf256_mul(x12, x3);
    uint8_t x30 = gf256_mul(x15, x15);
    uint8_t x60 = gf256_mul(x30, x30);
    uint8_t x120 = gf256_mul(x60, x60);
    uint8_t x240 = gf256_mul(x120, x120);
    uint8_t x252 = gf256_mul(x240, x12);
    return gf256_mul(x252, x2);
}

__device__ __forceinline__ uint8_t aes_sbox_ct(uint8_t x) {
    uint8_t b = gf256_inv(x);
    return uint8_t(b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63u);
}

__device__ __forceinline__ uint8_t aes_inv_sbox_ct(uint8_t y) {
    uint8_t b = uint8_t(rotl8(y, 1) ^ rotl8(y, 3) ^ rotl8(y, 6) ^ 0x05u);
    return gf256_inv(b);
}

__device__ __forceinline__ uint8_t xtime(uint8_t x) {
    return uint8_t(uint8_t(x << 1) ^ uint8_t(0x1Bu & uint8_t(0u - uint8_t(x >> 7))));
}

__device__ __forceinline__ void mix_columns(uint8_t* s) {
    #pragma unroll
    for (int c = 0; c < 4; ++c) {
        int i = c * 4;
        uint8_t s0 = s[i], s1 = s[i + 1], s2 = s[i + 2], s3 = s[i + 3];
        uint8_t t = uint8_t(s0 ^ s1 ^ s2 ^ s3);
        s[i]     = uint8_t(s0 ^ t ^ xtime(uint8_t(s0 ^ s1)));
        s[i + 1] = uint8_t(s1 ^ t ^ xtime(uint8_t(s1 ^ s2)));
        s[i + 2] = uint8_t(s2 ^ t ^ xtime(uint8_t(s2 ^ s3)));
        s[i + 3] = uint8_t(s3 ^ t ^ xtime(uint8_t(s3 ^ s0)));
    }
}

__device__ __forceinline__ void inv_mix_columns(uint8_t* s) {
    #pragma unroll
    for (int c = 0; c < 4; ++c) {
        int i = c * 4;
        uint8_t u = xtime(xtime(uint8_t(s[i] ^ s[i + 2])));
        uint8_t v = xtime(xtime(uint8_t(s[i + 1] ^ s[i + 3])));
        s[i] ^= u;
        s[i + 1] ^= v;
        s[i + 2] ^= u;
        s[i + 3] ^= v;
    }
    mix_columns(s);
}

__device__ __forceinline__ void aesenc(uint8_t* state, const uint8_t* rk) {
    // ShiftRows(SubBytes(state)) then MixColumns, then XOR rk.
    static const uint8_t SR[16] = {0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11};
    uint8_t out[16];
    #pragma unroll
    for (int i = 0; i < 16; ++i) out[i] = aes_sbox_ct(state[SR[i]]);
    mix_columns(out);
    #pragma unroll
    for (int i = 0; i < 16; ++i) state[i] = uint8_t(out[i] ^ rk[i]);
}

__device__ __forceinline__ void aesenc_inv(uint8_t* state, const uint8_t* rk) {
    static const uint8_t ISR[16] = {0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3};
    uint8_t tmp[16];
    #pragma unroll
    for (int i = 0; i < 16; ++i) tmp[i] = uint8_t(state[i] ^ rk[i]);
    inv_mix_columns(tmp);
    #pragma unroll
    for (int i = 0; i < 16; ++i) state[i] = aes_inv_sbox_ct(tmp[ISR[i]]);
}

__device__ __forceinline__ void clmul64(uint64_t a, uint64_t b, uint64_t& lo, uint64_t& hi) {
    lo = 0; hi = 0;
    #pragma unroll
    for (int i = 0; i < 64; ++i) {
        uint64_t mask = uint64_t(0u) - uint64_t((b >> i) & 1u);
        uint64_t a_m = a & mask;
        if (i == 0) {
            lo ^= a_m;
        } else {
            lo ^= a_m << i;
            hi ^= a_m >> (64 - i);
        }
    }
}

__device__ __forceinline__ uint32_t crc32c_u64(uint32_t crc, uint64_t val) {
    uint32_t c = crc;
    #pragma unroll
    for (int byte = 0; byte < 8; ++byte) {
        c ^= (uint32_t)(val & 0xFFu);
        val >>= 8;
        #pragma unroll
        for (int bit = 0; bit < 8; ++bit) {
            uint32_t mask = uint32_t(0u) - uint32_t(c & 1u);
            c = (c >> 1) ^ (0x82F63B78u & mask);
        }
    }
    return c;
}

__device__ __forceinline__ uint64_t splitmix64_finalize(uint64_t z) {
    z ^= z >> 30;
    z *= 0xBF58476D1CE4E5B9ULL;
    z ^= z >> 27;
    z *= 0x94D049BB133111EBULL;
    z ^= z >> 31;
    return z;
}

__device__ __forceinline__ uint64_t rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

__device__ __forceinline__ void scalar_phase_128(uint64_t seed0, uint64_t seed1,
                                                  uint64_t idx, uint8_t out[16]) {
    uint64_t c0 = (uint64_t)crc32c_u64((uint32_t)seed0, idx ^ seed1);
    uint64_t c1 = (uint64_t)crc32c_u64((uint32_t)(seed0 >> 32),
        idx * 0x9E3779B97F4A7C15ULL ^ seed0);
    uint64_t lo = rotl64(splitmix64_finalize(c0 | (c1 << 32)), 27) ^ seed0;
    uint64_t hi = rotl64(splitmix64_finalize(c1 | (c0 << 32)), 31) ^ seed1;
    store_le64(out, lo);
    store_le64(out + 8, hi);
}

__device__ __forceinline__ void expand_phase(const uint8_t* sched, uint64_t idx,
                                              uint8_t plo[64], uint8_t phi[64]) {
    uint8_t p16[16];
    scalar_phase_128(load_le64(sched + OFF_SEED0), load_le64(sched + OFF_SEED1),
                     idx, p16);
    #pragma unroll
    for (int v = 0; v < 4; ++v) {
        #pragma unroll
        for (int i = 0; i < 16; ++i) {
            plo[v * 16 + i] = uint8_t(p16[i] ^ sched[OFF_MASK_LO + v * 16 + i]);
            phi[v * 16 + i] = uint8_t(p16[i] ^ sched[OFF_MASK_HI + v * 16 + i]);
        }
    }
}

__device__ __forceinline__ void aes_staff(uint8_t* staff, const uint8_t* rk,
                                           const uint8_t* ph) {
    #pragma unroll
    for (int v = 0; v < 4; ++v) {
        uint8_t k[16];
        #pragma unroll
        for (int i = 0; i < 16; ++i) k[i] = uint8_t(rk[v * 16 + i] ^ ph[v * 16 + i]);
        aesenc(staff + v * 16, k);
    }
}

__device__ __forceinline__ void aes_staff_inv(uint8_t* staff, const uint8_t* rk,
                                               const uint8_t* ph) {
    #pragma unroll
    for (int v = 0; v < 4; ++v) {
        uint8_t k[16];
        #pragma unroll
        for (int i = 0; i < 16; ++i) k[i] = uint8_t(rk[v * 16 + i] ^ ph[v * 16 + i]);
        aesenc_inv(staff + v * 16, k);
    }
}

__device__ __forceinline__ void apply_perm64(const uint8_t* src, const uint8_t* idx,
                                              uint8_t* out) {
    #pragma unroll
    for (int i = 0; i < 64; ++i) out[i] = src[idx[i]];
}

__device__ __forceinline__ void counterpoint_mix(uint8_t* dst, const uint8_t* src,
                                                  const uint8_t* h, int rot) {
    #pragma unroll
    for (int v = 0; v < 4; ++v) {
        int b = v * 16;
        int nb = ((v + 1) & 3) * 16;  // two-tap: also voice v+1 of src
        uint64_t s_lo = load_le64(src + b);
        uint64_t s_hi = load_le64(src + b + 8);
        uint64_t t_lo = load_le64(src + nb);
        uint64_t t_hi = load_le64(src + nb + 8);
        uint64_t p0_lo, p0_hi, p1_lo, p1_hi, q0_lo, q0_hi, q1_lo, q1_hi;
        clmul64(s_lo, load_le64(h + b), p0_lo, p0_hi);
        clmul64(s_hi, load_le64(h + b + 8), p1_lo, p1_hi);
        clmul64(t_lo, load_le64(h + b), q0_lo, q0_hi);
        clmul64(t_hi, load_le64(h + b + 8), q1_lo, q1_hi);
        uint64_t bass_lo = ((p0_lo ^ p1_lo) + rotl64(s_lo, rot)) ^ ((q0_lo ^ q1_lo) + rotl64(t_lo, rot ^ 0x5A));
        uint64_t bass_hi = ((p0_hi ^ p1_hi) + rotl64(s_hi, rot)) ^ ((q0_hi ^ q1_hi) + rotl64(t_hi, rot ^ 0x5A));
        store_le64(dst + b, load_le64(dst + b) ^ bass_lo);
        store_le64(dst + b + 8, load_le64(dst + b + 8) ^ bass_hi);
    }
}

extern "C" __global__ void octavo_n6_encrypt(uint8_t* blocks, const uint8_t* sched,
                                              uint64_t start_idx) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= (uint64_t)gridDim.x * blockDim.x) return;
    uint8_t* block = blocks + tid * BLOCK_LEN;
    uint64_t idx = start_idx + tid;
    uint8_t plo[64], phi[64];
    expand_phase(sched, idx, plo, phi);
    uint8_t lo[64], hi[64];
    #pragma unroll
    for (int i = 0; i < 64; ++i) {
        lo[i] = uint8_t(block[i] ^ sched[OFF_WHITE_IN_LO + i] ^ plo[i]);
        hi[i] = uint8_t(block[64 + i] ^ sched[OFF_WHITE_IN_HI + i] ^ phi[i]);
    }
    #pragma unroll 1
    for (uint32_t r = 0; r < NR_ROUNDS; ++r) {
        aes_staff(lo, sched + OFF_RK_LO + r * 64, plo);
        {
            uint8_t tmp[64];
            apply_perm64(lo, sched + OFF_PERM_LO + r * 64, tmp);
            #pragma unroll
            for (int i = 0; i < 64; ++i) lo[i] = tmp[i];
        }
        counterpoint_mix(lo, hi, sched + OFF_H0 + r * 64, 13);
        aes_staff(hi, sched + OFF_RK_HI + r * 64, phi);
        {
            uint8_t tmp[64];
            apply_perm64(hi, sched + OFF_PERM_HI + r * 64, tmp);
            #pragma unroll
            for (int i = 0; i < 64; ++i) hi[i] = tmp[i];
        }
        counterpoint_mix(hi, lo, sched + OFF_H1 + r * 64, 19);
    }
    #pragma unroll
    for (int i = 0; i < 64; ++i) {
        block[i] = uint8_t(lo[i] ^ sched[OFF_WHITE_OUT_LO + i] ^ plo[i]);
        block[64 + i] = uint8_t(hi[i] ^ sched[OFF_WHITE_OUT_HI + i] ^ phi[i]);
    }
}

extern "C" __global__ void octavo_n6_decrypt(uint8_t* blocks, const uint8_t* sched,
                                              uint64_t start_idx) {
    uint64_t tid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    if (tid >= (uint64_t)gridDim.x * blockDim.x) return;
    uint8_t* block = blocks + tid * BLOCK_LEN;
    uint64_t idx = start_idx + tid;
    uint8_t plo[64], phi[64];
    expand_phase(sched, idx, plo, phi);
    uint8_t lo[64], hi[64];
    #pragma unroll
    for (int i = 0; i < 64; ++i) {
        lo[i] = block[i];
        hi[i] = block[64 + i];
    }
    #pragma unroll
    for (int i = 0; i < 64; ++i) {
        lo[i] ^= uint8_t(sched[OFF_WHITE_OUT_LO + i] ^ plo[i]);
        hi[i] ^= uint8_t(sched[OFF_WHITE_OUT_HI + i] ^ phi[i]);
    }
    for (int32_t r = (int32_t)NR_ROUNDS - 1; r >= 0; --r) {
        counterpoint_mix(hi, lo, sched + OFF_H1 + (uint32_t)r * 64, 19);
        {
            uint8_t tmp[64];
            apply_perm64(hi, sched + OFF_PERM_HI_INV + (uint32_t)r * 64, tmp);
            #pragma unroll
            for (int i = 0; i < 64; ++i) hi[i] = tmp[i];
        }
        aes_staff_inv(hi, sched + OFF_RK_HI + (uint32_t)r * 64, phi);
        counterpoint_mix(lo, hi, sched + OFF_H0 + (uint32_t)r * 64, 13);
        {
            uint8_t tmp[64];
            apply_perm64(lo, sched + OFF_PERM_LO_INV + (uint32_t)r * 64, tmp);
            #pragma unroll
            for (int i = 0; i < 64; ++i) lo[i] = tmp[i];
        }
        aes_staff_inv(lo, sched + OFF_RK_LO + (uint32_t)r * 64, plo);
    }
    #pragma unroll
    for (int i = 0; i < 64; ++i) {
        block[i] = uint8_t(lo[i] ^ sched[OFF_WHITE_IN_LO + i] ^ plo[i]);
        block[64 + i] = uint8_t(hi[i] ^ sched[OFF_WHITE_IN_HI + i] ^ phi[i]);
    }
}
