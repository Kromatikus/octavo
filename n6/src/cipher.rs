//! Octavo N6 — unified 1024-bit (128-byte) block core, 16 rounds (Step 1).
//!
//! Combines the best working ideas of the N5 ganged lab:
//! - **D1 Treble/Bass port counterpoint:** in each half-round one 64-byte staff runs
//!   AESENCLAST + shell-bridge byte permutation while the opposite staff runs
//!   carry-less multiply + 64-bit lane rotate, combined with a 3-way XOR (VPTERNLOGQ),
//!   then the roles swap. Naturally reaches full 1024-bit bit dependency by round 4.
//! - **D2 scalar CRC32C + MUL fluidity:** every block index `start_idx + i` gets its own
//!   128-bit phase, computed on scalar integer ports, XORed into the round keys and the
//!   input/output whitening. Parallel, random-access, constant-time.
//! - **SHA-256 key schedule** (domain `"OCTAVO-N6-CORE-V2"`) from a 32-byte key + 16-byte nonce,
//!   and key material wiped on drop.
//! - Four byte-identical backends: portable, AVX2+AES-NI, AVX-512 (VAES/VPCLMULQDQ/VBMI),
//!   and ARM64 NEON+AES+PMULL+CRC32, with safe fallback to portable.
//!
//! Homemade and not cryptanalyzed. For real secrets use AES-GCM-SIV, age, or libsodium.

use crate::sha256::Sha256;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "mini")))]
use crate::x86;
#[cfg(all(target_arch = "aarch64", not(feature = "mini")))]
use crate::arm;

use core::sync::atomic::{compiler_fence, Ordering};

pub const BLOCK_LEN: usize = 128;
pub const NR: usize = 16;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 16;
pub const DOMAIN: &[u8] = b"OCTAVO-N6-CORE-V2";

/// Execution backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Portable,
    Avx2Aesni,
    Avx512Orch,
    NeonCrypto,
}

impl Backend {
    pub const ALL: [Backend; 4] =
        [Backend::Portable, Backend::Avx2Aesni, Backend::Avx512Orch, Backend::NeonCrypto];

    pub fn name(self) -> &'static str {
        match self {
            Backend::Portable => "portable",
            Backend::Avx2Aesni => "avx2+aesni",
            Backend::Avx512Orch => "avx512+orch",
            Backend::NeonCrypto => "aarch64+neon-crypto",
        }
    }

    /// True if this backend can run on the current CPU / architecture.
    pub fn supported(self) -> bool {
        match self {
            Backend::Portable => true,
            Backend::Avx2Aesni => {
                #[cfg(all(target_arch = "x86_64", feature = "std"))]
                {
                    std::is_x86_feature_detected!("avx2")
                        && std::is_x86_feature_detected!("aes")
                        && std::is_x86_feature_detected!("pclmulqdq")
                        && std::is_x86_feature_detected!("sse4.2")
                }
                #[cfg(all(target_arch = "x86_64", not(feature = "std")))]
                {
                    // no_std: no runtime CPU detection; use SIMD only if enabled at compile time.
                    cfg!(target_feature = "avx2")
                        && cfg!(target_feature = "aes")
                        && cfg!(target_feature = "pclmulqdq")
                        && cfg!(target_feature = "sse4.2")
                        && cfg!(not(target_os = "none"))
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    false
                }
            }
            Backend::Avx512Orch => {
                #[cfg(all(target_arch = "x86_64", feature = "std"))]
                {
                    std::is_x86_feature_detected!("avx512f")
                        && std::is_x86_feature_detected!("avx512bw")
                        && std::is_x86_feature_detected!("avx512vl")
                        && std::is_x86_feature_detected!("avx512vbmi")
                        && std::is_x86_feature_detected!("vaes")
                        && std::is_x86_feature_detected!("vpclmulqdq")
                        && std::is_x86_feature_detected!("sse4.2")
                }
                #[cfg(all(target_arch = "x86_64", not(feature = "std")))]
                {
                    // no_std: no runtime CPU detection; use SIMD only if enabled at compile time.
                    cfg!(target_feature = "avx512f")
                        && cfg!(target_feature = "avx512bw")
                        && cfg!(target_feature = "avx512vl")
                        && cfg!(target_feature = "avx512vbmi")
                        && cfg!(target_feature = "vaes")
                        && cfg!(target_feature = "vpclmulqdq")
                        && cfg!(target_feature = "sse4.2")
                        && cfg!(not(target_os = "none"))
                }
                #[cfg(not(target_arch = "x86_64"))]
                {
                    false
                }
            }
            Backend::NeonCrypto => {
                #[cfg(all(target_arch = "aarch64", feature = "std"))]
                {
                    std::arch::is_aarch64_feature_detected!("neon")
                        && std::arch::is_aarch64_feature_detected!("aes")
                        && std::arch::is_aarch64_feature_detected!("crc")
                        && std::arch::is_aarch64_feature_detected!("pmull")
                }
                #[cfg(all(target_arch = "aarch64", not(feature = "std")))]
                {
                    // no_std: no runtime CPU detection; use NEON crypto only if enabled at compile time.
                    cfg!(target_feature = "neon")
                        && cfg!(target_feature = "aes")
                        && cfg!(target_feature = "crc")
                        && cfg!(target_feature = "pmull")
                }
                #[cfg(not(target_arch = "aarch64"))]
                {
                    false
                }
            }
        }
    }

    /// Fastest backend supported on this CPU.
    /// All core backends supported on this CPU.
    #[cfg(feature = "std")]
    pub fn supported_all() -> Vec<Backend> {
        Self::ALL.into_iter().filter(|b| b.supported()).collect()
    }

    pub fn best() -> Backend {
        if Backend::Avx512Orch.supported() {
            Backend::Avx512Orch
        } else if Backend::Avx2Aesni.supported() {
            Backend::Avx2Aesni
        } else if Backend::NeonCrypto.supported() {
            Backend::NeonCrypto
        } else {
            Backend::Portable
        }
    }

    /// The backend that will actually run for a request: the request itself if supported,
    /// otherwise `Portable`.
    pub fn resolve(self) -> Backend {
        if self.supported() {
            self
        } else {
            Backend::Portable
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Key schedule
// ---------------------------------------------------------------------------------------------

/// Domain-separated SHA-256 counter-mode expander.
struct Kdf {
    key: [u8; KEY_LEN],
    nonce: [u8; NONCE_LEN],
    ctr: u32,
    block: [u8; 32],
    pos: usize,
}

impl Kdf {
    fn new(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN]) -> Self {
        Self { key: *key, nonce: *nonce, ctr: 0, block: [0u8; 32], pos: 32 }
    }
    fn next_block(&mut self) {
        let mut h = Sha256::new();
        h.update(DOMAIN);
        h.update(&[0x01]);
        h.update(&self.key);
        h.update(&self.nonce);
        h.update(&self.ctr.to_le_bytes());
        self.block = h.finalize();
        self.ctr = self.ctr.wrapping_add(1);
        self.pos = 0;
    }
    fn fill(&mut self, out: &mut [u8]) {
        for o in out.iter_mut() {
            if self.pos == 32 {
                self.next_block();
            }
            *o = self.block[self.pos];
            self.pos += 1;
        }
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill(&mut b);
        let val = u64::from_le_bytes(b);
        wipe(&mut b);
        val
    }
    /// Uniform-ish integer in 0..n via rejection (n <= 256).
    fn uniform(&mut self, n: usize) -> usize {
        let limit = 256 - (256 % n);
        let mut b = [0u8; 1];
        loop {
            self.fill(&mut b);
            if (b[0] as usize) < limit {
                let res = (b[0] as usize) % n;
                wipe(&mut b);
                return res;
            }
        }
    }
}

impl Drop for Kdf {
    fn drop(&mut self) {
        wipe(&mut self.key);
        wipe(&mut self.nonce);
        wipe(&mut self.block);
    }
}

#[inline(never)]
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: b is a valid, aligned, dereferenceable pointer to a u8 we own.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn gen_voice_perm(kdf: &mut Kdf) -> [u8; 16] {
    let mut p = [0u8; 16];
    for (i, v) in p.iter_mut().enumerate() {
        *v = i as u8;
    }
    for i in (1..16).rev() {
        let j = kdf.uniform(i + 1);
        p.swap(i, j);
    }
    p
}

/// Compose 4 per-voice 16-byte permutations with a voice rotation into one 64-byte permutation
/// (so AVX-512 can do the whole shell bridge with one VPERMB).
fn compose_perm64(vperm: &[u8; 64], voice_shift: usize) -> ([u8; 64], [u8; 64]) {
    let mut fwd = [0u8; 64];
    for dst_v in 0..4 {
        let src_v = (dst_v + voice_shift) & 3;
        for k in 0..16 {
            fwd[dst_v * 16 + k] = (src_v * 16 + (vperm[src_v * 16 + k] as usize)) as u8;
        }
    }
    let mut inv = [0u8; 64];
    for i in 0..64 {
        inv[fwd[i] as usize] = i as u8;
    }
    (fwd, inv)
}

/// N6 key schedule output. All key material is wiped when dropped.
pub struct N6Key {
    /// Octavo Mini mode: only the 32-byte key, 16-byte nonce and the small schedule tail
    /// (whitening, phase seeds and lane masks) are stored; per-round material is
    /// regenerated on the fly (byte-identical schedule).
    #[cfg(feature = "mini")]
    seed_key: [u8; KEY_LEN],
    #[cfg(feature = "mini")]
    seed_nonce: [u8; NONCE_LEN],
    #[cfg(not(feature = "mini"))]
    pub(crate) rk_lo: [[u8; 64]; NR],
    #[cfg(not(feature = "mini"))]
    pub(crate) rk_hi: [[u8; 64]; NR],
    #[cfg(not(feature = "mini"))]
    pub(crate) h0: [[u8; 64]; NR],
    #[cfg(not(feature = "mini"))]
    pub(crate) h1: [[u8; 64]; NR],
    #[cfg(not(feature = "mini"))]
    pub(crate) vperm_lo: [[u8; 64]; NR],
    #[cfg(not(feature = "mini"))]
    pub(crate) vperm_lo_inv: [[u8; 64]; NR],
    #[cfg(not(feature = "mini"))]
    pub(crate) vperm_hi: [[u8; 64]; NR],
    #[cfg(not(feature = "mini"))]
    pub(crate) vperm_hi_inv: [[u8; 64]; NR],
    #[cfg(not(feature = "mini"))]
    pub(crate) perm64_lo: [[u8; 64]; NR],
    #[cfg(not(feature = "mini"))]
    pub(crate) perm64_lo_inv: [[u8; 64]; NR],
    #[cfg(not(feature = "mini"))]
    pub(crate) perm64_hi: [[u8; 64]; NR],
    #[cfg(not(feature = "mini"))]
    pub(crate) perm64_hi_inv: [[u8; 64]; NR],
    pub(crate) white_in_lo: [u8; 64],
    pub(crate) white_in_hi: [u8; 64],
    pub(crate) white_out_lo: [u8; 64],
    pub(crate) white_out_hi: [u8; 64],
    pub(crate) phase_seed0: u64,
    pub(crate) phase_seed1: u64,
    pub(crate) phase_lane_mask_lo: [u8; 64],
    pub(crate) phase_lane_mask_hi: [u8; 64],
}

impl N6Key {
    /// Derive an N6 key schedule from a 32-byte key and 16-byte nonce/tweak.
    pub fn new(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN]) -> Self {
        #[cfg(feature = "mini")]
        {
            let t = mini::load_tail(key, nonce);
            N6Key {
                seed_key: *key,
                seed_nonce: *nonce,
                white_in_lo: t.white_in_lo,
                white_in_hi: t.white_in_hi,
                white_out_lo: t.white_out_lo,
                white_out_hi: t.white_out_hi,
                phase_seed0: t.phase_seed0,
                phase_seed1: t.phase_seed1,
                phase_lane_mask_lo: t.mask_lo,
                phase_lane_mask_hi: t.mask_hi,
            }
        }
        #[cfg(not(feature = "mini"))]
        {
        let mut kdf = Kdf::new(key, nonce);
        let mut k = N6Key {
            rk_lo: [[0; 64]; NR],
            rk_hi: [[0; 64]; NR],
            h0: [[0; 64]; NR],
            h1: [[0; 64]; NR],
            vperm_lo: [[0; 64]; NR],
            vperm_lo_inv: [[0; 64]; NR],
            vperm_hi: [[0; 64]; NR],
            vperm_hi_inv: [[0; 64]; NR],
            perm64_lo: [[0; 64]; NR],
            perm64_lo_inv: [[0; 64]; NR],
            perm64_hi: [[0; 64]; NR],
            perm64_hi_inv: [[0; 64]; NR],
            white_in_lo: [0; 64],
            white_in_hi: [0; 64],
            white_out_lo: [0; 64],
            white_out_hi: [0; 64],
            phase_seed0: 0,
            phase_seed1: 0,
            phase_lane_mask_lo: [0; 64],
            phase_lane_mask_hi: [0; 64],
        };
        for r in 0..NR {
            kdf.fill(&mut k.rk_lo[r]);
            kdf.fill(&mut k.rk_hi[r]);
            kdf.fill(&mut k.h0[r]);
            kdf.fill(&mut k.h1[r]);
            for q in 0..8 {
                // every 64-bit harmonic multiplier: odd (invertible) and MSB set
                k.h0[r][q * 8] |= 1;
                k.h0[r][q * 8 + 7] |= 0x80;
                k.h1[r][q * 8] |= 1;
                k.h1[r][q * 8 + 7] |= 0x80;
            }
            for v in 0..4 {
                let mut p = gen_voice_perm(&mut kdf);
                k.vperm_lo[r][v * 16..(v + 1) * 16].copy_from_slice(&p);
                wipe(&mut p);
                let mut q = gen_voice_perm(&mut kdf);
                k.vperm_hi[r][v * 16..(v + 1) * 16].copy_from_slice(&q);
                wipe(&mut q);
            }
            for v in 0..4 {
                for i in 0..16 {
                    k.vperm_lo_inv[r][v * 16 + k.vperm_lo[r][v * 16 + i] as usize] = i as u8;
                    k.vperm_hi_inv[r][v * 16 + k.vperm_hi[r][v * 16 + i] as usize] = i as u8;
                }
            }
            let (a, ai) = compose_perm64(&k.vperm_lo[r], 1);
            k.perm64_lo[r] = a;
            k.perm64_lo_inv[r] = ai;
            let (b, bi) = compose_perm64(&k.vperm_hi[r], 3);
            k.perm64_hi[r] = b;
            k.perm64_hi_inv[r] = bi;
        }
        kdf.fill(&mut k.white_in_lo);
        kdf.fill(&mut k.white_in_hi);
        kdf.fill(&mut k.white_out_lo);
        kdf.fill(&mut k.white_out_hi);
        k.phase_seed0 = kdf.next_u64();
        k.phase_seed1 = kdf.next_u64();
        kdf.fill(&mut k.phase_lane_mask_lo);
        kdf.fill(&mut k.phase_lane_mask_hi);
        k
        }
    }

    /// True if every byte of key material is zero (used by the zeroization smoke test).
    #[doc(hidden)]
    pub fn is_wiped(&self) -> bool {
        #[cfg(feature = "mini")]
        {
            let mut acc = 0u8;
            let tail: [&[u8]; 6] = [
                &self.white_in_lo,
                &self.white_in_hi,
                &self.white_out_lo,
                &self.white_out_hi,
                &self.phase_lane_mask_lo,
                &self.phase_lane_mask_hi,
            ];
            for b in self.seed_key.iter().chain(self.seed_nonce.iter()).chain(tail.iter().flat_map(|t| t.iter())) {
                acc |= unsafe { core::ptr::read_volatile(b) };
            }
            // SAFETY: u64 fields are valid and aligned.
            unsafe {
                acc |= core::ptr::read_volatile(&self.phase_seed0) as u8;
                acc |= (core::ptr::read_volatile(&self.phase_seed0) >> 8) as u8;
                acc |= core::ptr::read_volatile(&self.phase_seed1) as u8;
                acc |= (core::ptr::read_volatile(&self.phase_seed1) >> 8) as u8;
            }
            let seeds = self.phase_seed0 | self.phase_seed1;
            if seeds != 0 {
                acc |= 1;
            }
            acc == 0
        }
        #[cfg(not(feature = "mini"))]
        {
        let mut acc = 0u8;
        let mut check = |s: &[u8]| {
            for &b in s {
                // volatile read so the check cannot be optimized against the wipe
                acc |= unsafe { core::ptr::read_volatile(&b) };
            }
        };
        for r in 0..NR {
            check(&self.rk_lo[r]);
            check(&self.rk_hi[r]);
            check(&self.h0[r]);
            check(&self.h1[r]);
            check(&self.vperm_lo[r]);
            check(&self.vperm_lo_inv[r]);
            check(&self.vperm_hi[r]);
            check(&self.vperm_hi_inv[r]);
            check(&self.perm64_lo[r]);
            check(&self.perm64_lo_inv[r]);
            check(&self.perm64_hi[r]);
            check(&self.perm64_hi_inv[r]);
        }
        check(&self.white_in_lo);
        check(&self.white_in_hi);
        check(&self.white_out_lo);
        check(&self.white_out_hi);
        check(&self.phase_lane_mask_lo);
        check(&self.phase_lane_mask_hi);
        check(&self.phase_seed0.to_le_bytes());
        check(&self.phase_seed1.to_le_bytes());
        acc == 0
        }
    }

    /// Wipe all key material (also done automatically on drop).
    pub fn zeroize(&mut self) {
        #[cfg(feature = "mini")]
        {
            wipe(&mut self.seed_key);
            wipe(&mut self.seed_nonce);
            wipe(&mut self.white_in_lo);
            wipe(&mut self.white_in_hi);
            wipe(&mut self.white_out_lo);
            wipe(&mut self.white_out_hi);
            wipe(&mut self.phase_lane_mask_lo);
            wipe(&mut self.phase_lane_mask_hi);
            // SAFETY: u64 fields are valid and aligned.
            unsafe {
                core::ptr::write_volatile(&mut self.phase_seed0, 0);
                core::ptr::write_volatile(&mut self.phase_seed1, 0);
            }
            compiler_fence(Ordering::SeqCst);
        }
        #[cfg(not(feature = "mini"))]
        {
        for r in 0..NR {
            wipe(&mut self.rk_lo[r]);
            wipe(&mut self.rk_hi[r]);
            wipe(&mut self.h0[r]);
            wipe(&mut self.h1[r]);
            wipe(&mut self.vperm_lo[r]);
            wipe(&mut self.vperm_lo_inv[r]);
            wipe(&mut self.vperm_hi[r]);
            wipe(&mut self.vperm_hi_inv[r]);
            wipe(&mut self.perm64_lo[r]);
            wipe(&mut self.perm64_lo_inv[r]);
            wipe(&mut self.perm64_hi[r]);
            wipe(&mut self.perm64_hi_inv[r]);
        }
        wipe(&mut self.white_in_lo);
        wipe(&mut self.white_in_hi);
        wipe(&mut self.white_out_lo);
        wipe(&mut self.white_out_hi);
        wipe(&mut self.phase_lane_mask_lo);
        wipe(&mut self.phase_lane_mask_hi);
        // SAFETY: u64 fields are valid and aligned.
        unsafe {
            core::ptr::write_volatile(&mut self.phase_seed0, 0);
            core::ptr::write_volatile(&mut self.phase_seed1, 0);
        }
        compiler_fence(Ordering::SeqCst);
        }
    }

    /// Encrypt `blocks` in place. Block `i` uses index `start_idx.wrapping_add(i as u64)`.
    /// Safe for every backend: an unsupported or wrong-architecture backend falls back to portable.
    pub fn encrypt_blocks(&self, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64, backend: Backend) {
        match backend.resolve() {
            Backend::Portable => {
                #[cfg(feature = "mini")]
                mini::encrypt_blocks(self, blocks, start_idx);
                #[cfg(not(feature = "mini"))]
                for (i, b) in blocks.iter_mut().enumerate() {
                    portable::encrypt(self, b, start_idx.wrapping_add(i as u64), NR);
                }
            }
            Backend::Avx2Aesni => {
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "mini")))]
                // SAFETY: resolve() confirmed the required CPU features.
                unsafe {
                    x86::avx2::encrypt_blocks(self, blocks, start_idx)
                }
                #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "mini"))))]
                unreachable_portable_enc(self, blocks, start_idx);
            }
            Backend::Avx512Orch => {
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "mini")))]
                // SAFETY: resolve() confirmed the required CPU features.
                unsafe {
                    x86::avx512::encrypt_blocks(self, blocks, start_idx)
                }
                #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "mini"))))]
                unreachable_portable_enc(self, blocks, start_idx);
            }
            Backend::NeonCrypto => {
                #[cfg(all(target_arch = "aarch64", not(feature = "mini")))]
                // SAFETY: resolve() confirmed the required CPU features.
                unsafe {
                    arm::neon::encrypt_blocks(self, blocks, start_idx)
                }
                #[cfg(not(all(target_arch = "aarch64", not(feature = "mini"))))]
                unreachable_portable_enc(self, blocks, start_idx);
            }
        }
    }

    /// Decrypt `blocks` in place. Block `i` uses index `start_idx.wrapping_add(i as u64)`.
    /// Safe for every backend: an unsupported or wrong-architecture backend falls back to portable.
    pub fn decrypt_blocks(&self, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64, backend: Backend) {
        match backend.resolve() {
            Backend::Portable => {
                #[cfg(feature = "mini")]
                mini::decrypt_blocks(self, blocks, start_idx);
                #[cfg(not(feature = "mini"))]
                for (i, b) in blocks.iter_mut().enumerate() {
                    portable::decrypt(self, b, start_idx.wrapping_add(i as u64), NR);
                }
            }
            Backend::Avx2Aesni => {
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "mini")))]
                // SAFETY: resolve() confirmed the required CPU features.
                unsafe {
                    x86::avx2::decrypt_blocks(self, blocks, start_idx)
                }
                #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "mini"))))]
                unreachable_portable_dec(self, blocks, start_idx);
            }
            Backend::Avx512Orch => {
                #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "mini")))]
                // SAFETY: resolve() confirmed the required CPU features.
                unsafe {
                    x86::avx512::decrypt_blocks(self, blocks, start_idx)
                }
                #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "mini"))))]
                unreachable_portable_dec(self, blocks, start_idx);
            }
            Backend::NeonCrypto => {
                #[cfg(all(target_arch = "aarch64", not(feature = "mini")))]
                // SAFETY: resolve() confirmed the required CPU features.
                unsafe {
                    arm::neon::decrypt_blocks(self, blocks, start_idx)
                }
                #[cfg(not(all(target_arch = "aarch64", not(feature = "mini"))))]
                unreachable_portable_dec(self, blocks, start_idx);
            }
        }
    }

    /// Direct CTR keystream XOR from `src` into `dst` starting at block index `start_idx`.
    /// Byte-identical to generating counter blocks `[tag(32) || "SN6C/CTR"(8) || nonce(16) || 0(64) || idx_le(8)]`
    /// and encrypting with `encrypt_blocks`.
    pub(crate) fn ctr_xor_copy(
        &self,
        nonce: &[u8; NONCE_LEN],
        tag: &[u8; 32],
        start_idx: u64,
        src: &[u8],
        dst: &mut [u8],
        backend: Backend,
    ) {
        debug_assert_eq!(src.len(), dst.len());
        if src.is_empty() {
            return;
        }
        match backend.resolve() {
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "mini")))]
            Backend::Avx512Orch => unsafe {
                x86::avx512::ctr_xor_copy(self, nonce, tag, start_idx, src, dst);
            },
            #[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "mini")))]
            Backend::Avx2Aesni => unsafe {
                x86::avx2::ctr_xor_copy(self, nonce, tag, start_idx, src, dst);
            },
            resolved => {
                #[cfg(feature = "mini")]
                const BATCH: usize = mini::MINI_BATCH_BLOCKS; // 8 x 128-byte keystream blocks (1 KiB) on the stack
                #[cfg(not(feature = "mini"))]
                const BATCH: usize = 64;
                let mut ks = [[0u8; BLOCK_LEN]; BATCH];
                let mut offset = 0usize;
                let mut blk_idx = start_idx;
                while offset < src.len() {
                    let rem_bytes = src.len() - offset;
                    let n_blocks = rem_bytes.div_ceil(BLOCK_LEN).min(BATCH);
                    for (b, block) in ks[..n_blocks].iter_mut().enumerate() {
                        block.fill(0);
                        block[0..32].copy_from_slice(tag);
                        block[32..40].copy_from_slice(b"SN6C/CTR");
                        block[40..56].copy_from_slice(nonce);
                        block[120..128]
                            .copy_from_slice(&blk_idx.wrapping_add(b as u64).to_le_bytes());
                    }
                    self.encrypt_blocks(&mut ks[..n_blocks], blk_idx, resolved);
                    for block in &ks[..n_blocks] {
                        let take = (src.len() - offset).min(BLOCK_LEN);
                        let s = &src[offset..offset + take];
                        let d = &mut dst[offset..offset + take];
                        for i in 0..take {
                            d[i] = s[i] ^ block[i];
                        }
                        offset += take;
                    }
                    blk_idx = blk_idx.wrapping_add(n_blocks as u64);
                }
                for b in ks.iter_mut() {
                    crate::aead::wipe_bytes(b);
                }
            }
        }
    }

    /// Encrypt one block at index `idx` with the best supported backend.
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK_LEN], idx: u64) {
        let mut tmp = [*block];
        self.encrypt_blocks(&mut tmp, idx, Backend::best());
        *block = tmp[0];
    }

    /// Decrypt one block at index `idx` with the best supported backend.
    pub fn decrypt_block(&self, block: &mut [u8; BLOCK_LEN], idx: u64) {
        let mut tmp = [*block];
        self.decrypt_blocks(&mut tmp, idx, Backend::best());
        *block = tmp[0];
    }

    /// Portable reduced-round encryption (for diffusion analysis). `rounds <= 16`.
    /// Output whitening is applied only when `rounds == 16`.
    pub fn encrypt_rounds_portable(&self, block: &mut [u8; BLOCK_LEN], idx: u64, rounds: usize) {
        assert!(rounds <= NR, "rounds must be <= 16");
        portable::encrypt(self, block, idx, rounds);
    }

    /// 128-bit fluidity phase for a block index (portable reference).
    pub fn phase(&self, idx: u64) -> [u8; 16] {
        #[cfg(feature = "mini")]
        {
            scalar_phase_128_portable(self.phase_seed0, self.phase_seed1, idx)
        }
        #[cfg(not(feature = "mini"))]
        {
            scalar_phase_128_portable(self.phase_seed0, self.phase_seed1, idx)
        }
    }
}

impl Drop for N6Key {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn unreachable_portable_enc(k: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
    #[cfg(feature = "mini")]
    mini::encrypt_blocks(k, blocks, start_idx);
    #[cfg(not(feature = "mini"))]
    for (i, b) in blocks.iter_mut().enumerate() {
        portable::encrypt(k, b, start_idx.wrapping_add(i as u64), NR);
    }
}
#[cfg(target_arch = "x86_64")]
fn unreachable_portable_enc(_k: &N6Key, _blocks: &mut [[u8; BLOCK_LEN]], _start_idx: u64) {
    // Only reachable for NeonCrypto, which resolve() maps to Portable on x86_64.
    portable_all_enc(_k, _blocks, _start_idx);
}
#[cfg(target_arch = "aarch64")]
fn unreachable_portable_enc(_k: &N6Key, _blocks: &mut [[u8; BLOCK_LEN]], _start_idx: u64) {
    portable_all_enc(_k, _blocks, _start_idx);
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn unreachable_portable_dec(k: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
    #[cfg(feature = "mini")]
    mini::decrypt_blocks(k, blocks, start_idx);
    #[cfg(not(feature = "mini"))]
    for (i, b) in blocks.iter_mut().enumerate() {
        portable::decrypt(k, b, start_idx.wrapping_add(i as u64), NR);
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn unreachable_portable_dec(k: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
    portable_all_dec(k, blocks, start_idx);
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn portable_all_enc(k: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
    #[cfg(feature = "mini")]
    mini::encrypt_blocks(k, blocks, start_idx);
    #[cfg(not(feature = "mini"))]
    for (i, b) in blocks.iter_mut().enumerate() {
        portable::encrypt(k, b, start_idx.wrapping_add(i as u64), NR);
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn portable_all_dec(k: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
    #[cfg(feature = "mini")]
    mini::decrypt_blocks(k, blocks, start_idx);
    #[cfg(not(feature = "mini"))]
    for (i, b) in blocks.iter_mut().enumerate() {
        portable::decrypt(k, b, start_idx.wrapping_add(i as u64), NR);
    }
}

// ---------------------------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------------------------

#[inline(always)]
pub fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1B & hi);
        b >>= 1;
        i += 1;
    }
    p
}

#[inline(always)]
pub fn gf256_inv(x: u8) -> u8 {
    let x2 = gf256_mul(x, x);
    let x3 = gf256_mul(x2, x);
    let x6 = gf256_mul(x3, x3);
    let x12 = gf256_mul(x6, x6);
    let x15 = gf256_mul(x12, x3);
    let x30 = gf256_mul(x15, x15);
    let x60 = gf256_mul(x30, x30);
    let x120 = gf256_mul(x60, x60);
    let x240 = gf256_mul(x120, x120);
    let x252 = gf256_mul(x240, x12);
    gf256_mul(x252, x2)
}

/// Constant-time AES S-box.
#[inline(always)]
pub fn aes_sbox_ct(x: u8) -> u8 {
    let b = gf256_inv(x);
    b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63
}

/// Constant-time inverse AES S-box.
#[inline(always)]
pub fn aes_inv_sbox_ct(y: u8) -> u8 {
    let b = y.rotate_left(1) ^ y.rotate_left(3) ^ y.rotate_left(6) ^ 0x05;
    gf256_inv(b)
}

/// AESENCLAST(state, rk) = ShiftRows(SubBytes(state)) ^ rk.
#[inline]
pub fn aesenclast_portable(state: &[u8; 16], rk: &[u8; 16]) -> [u8; 16] {
    const SR: [usize; 16] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = aes_sbox_ct(state[SR[i]]) ^ rk[i];
    }
    out
}

/// Inverse of AESENCLAST: InvSubBytes(InvShiftRows(state ^ rk)).
#[inline]
pub fn aesenclast_inv_portable(state: &[u8; 16], rk: &[u8; 16]) -> [u8; 16] {
    const ISR: [usize; 16] = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3];
    let mut tmp = [0u8; 16];
    for i in 0..16 {
        tmp[i] = state[i] ^ rk[i];
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = aes_inv_sbox_ct(tmp[ISR[i]]);
    }
    out
}

/// Constant-time multiplication by x in GF(2^8) mod x^8 + x^4 + x^3 + x + 1 (0x1b).
#[inline(always)]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1bu8 & 0u8.wrapping_sub(x >> 7))
}

/// Constant-time AES MixColumns on a 16-byte column-major state.
#[inline]
fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let (s0, s1, s2, s3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        let t = s0 ^ s1 ^ s2 ^ s3;
        s[i] = s0 ^ t ^ xtime(s0 ^ s1);
        s[i + 1] = s1 ^ t ^ xtime(s1 ^ s2);
        s[i + 2] = s2 ^ t ^ xtime(s2 ^ s3);
        s[i + 3] = s3 ^ t ^ xtime(s3 ^ s0);
    }
}

/// Constant-time AES InvMixColumns on a 16-byte column-major state.
#[inline]
fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let u = xtime(xtime(s[i] ^ s[i + 2]));
        let v = xtime(xtime(s[i + 1] ^ s[i + 3]));
        s[i] ^= u;
        s[i + 1] ^= v;
        s[i + 2] ^= u;
        s[i + 3] ^= v;
    }
    mix_columns(s);
}

/// Full AESENC(state, rk) = MixColumns(ShiftRows(SubBytes(state))) ^ rk.
#[inline]
pub fn aesenc_portable(state: &[u8; 16], rk: &[u8; 16]) -> [u8; 16] {
    const SR: [usize; 16] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = aes_sbox_ct(state[SR[i]]);
    }
    mix_columns(&mut out);
    for i in 0..16 {
        out[i] ^= rk[i];
    }
    out
}

/// Inverse of AESENC: InvSubBytes(InvShiftRows(InvMixColumns(state ^ rk))).
#[inline]
pub fn aesenc_inv_portable(state: &[u8; 16], rk: &[u8; 16]) -> [u8; 16] {
    const ISR: [usize; 16] = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3];
    let mut tmp = [0u8; 16];
    for i in 0..16 {
        tmp[i] = state[i] ^ rk[i];
    }
    inv_mix_columns(&mut tmp);
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = aes_inv_sbox_ct(tmp[ISR[i]]);
    }
    out
}

/// 64x64 -> 128-bit carry-less product (lo, hi).
#[inline]
pub fn clmul64(a: u64, b: u64) -> (u64, u64) {
    let mut lo = 0u64;
    let mut hi = 0u64;
    let mut i = 0;
    while i < 64 {
        let mask = 0u64.wrapping_sub((b >> i) & 1);
        let a_m = a & mask;
        if i == 0 {
            lo ^= a_m;
        } else {
            lo ^= a_m << i;
            hi ^= a_m >> (64 - i);
        }
        i += 1;
    }
    (lo, hi)
}

/// Constant-time Castagnoli CRC32C(crc, val), matching `_mm_crc32_u64` and `__crc32cd`.
#[inline]
pub fn crc32c_u64_portable(crc: u32, mut val: u64) -> u32 {
    let mut c = crc;
    let mut byte = 0;
    while byte < 8 {
        c ^= (val & 0xFF) as u32;
        val >>= 8;
        let mut bit = 0;
        while bit < 8 {
            let mask = 0u32.wrapping_sub(c & 1);
            c = (c >> 1) ^ (0x82F6_3B78u32 & mask);
            bit += 1;
        }
        byte += 1;
    }
    c
}

/// SplitMix64 finalizer (Stafford mix13), shared by every backend's fluidity phase.
///
/// CRC32C is GF(2)-linear and multiplication by an odd constant leaves bit 0 fixed, so the
/// old mul + rotate_left(27) phase carried a deterministic differential into phase bit 27.
/// The xorshifts here mix bit 0 into the high bits *before* any rotate, giving full avalanche.
#[inline(always)]
pub(crate) fn splitmix64_finalize(mut z: u64) -> u64 {
    z ^= z >> 30;
    z = z.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z ^= z >> 27;
    z = z.wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    z
}

/// Scalar fluidity phase (portable reference). Identical on every backend.
#[inline]
pub fn scalar_phase_128_portable(seed0: u64, seed1: u64, idx: u64) -> [u8; 16] {
    let c0 = crc32c_u64_portable(seed0 as u32, idx ^ seed1) as u64;
    let c1 =
        crc32c_u64_portable((seed0 >> 32) as u32, idx.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seed0) as u64;
    let lo = splitmix64_finalize(c0 | (c1 << 32)).rotate_left(27) ^ seed0;
    let hi = splitmix64_finalize(c1 | (c0 << 32)).rotate_left(31) ^ seed1;
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&lo.to_le_bytes());
    out[8..16].copy_from_slice(&hi.to_le_bytes());
    out
}

/// Full 1024x1024 input-bit -> output-bit dependency check.
#[cfg(feature = "std")]
/// Returns `(complete_output_bits, min_inputs_any_output_depends_on, incomplete_output_bits)`.
pub fn bit_dependency_1024(
    enc_rounds: &(dyn Fn(&mut [u8; BLOCK_LEN], usize) + Sync),
    rounds: usize,
    trials: usize,
    rng_seed: u64,
) -> (usize, usize, Vec<usize>) {
    let mut pts = vec![[0u8; BLOCK_LEN]; trials];
    let mut st = rng_seed | 1;
    let mut next = move || {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        st
    };
    for p in pts.iter_mut() {
        for c in p.chunks_mut(8) {
            c.copy_from_slice(&next().to_le_bytes());
        }
    }
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    let chunk = 1024usize.div_ceil(threads);
    // rows[i] = 1024-bit mask of output bits that depend on input bit i
    let mut rows = vec![[0u64; 16]; 1024];
    std::thread::scope(|s| {
        for (t, out) in rows.chunks_mut(chunk).enumerate() {
            let pts = &pts;
            s.spawn(move || {
                for (k, row) in out.iter_mut().enumerate() {
                    let i = t * chunk + k;
                    for a0 in pts.iter() {
                        let mut a = *a0;
                        let mut b = *a0;
                        b[i / 8] ^= 1u8 << (i % 8);
                        enc_rounds(&mut a, rounds);
                        enc_rounds(&mut b, rounds);
                        for byte in 0..BLOCK_LEN {
                            let d = a[byte] ^ b[byte];
                            if d != 0 {
                                row[byte / 8] |= (d as u64) << ((byte % 8) * 8);
                            }
                        }
                    }
                }
            });
        }
    });
    // transpose: for each output bit j count input bits it depends on
    let mut complete = 0usize;
    let mut min_in = 1024usize;
    let mut incomplete = Vec::new();
    for j in 0..1024usize {
        let mut cnt = 0usize;
        for row in rows.iter() {
            cnt += ((row[j / 64] >> (j % 64)) & 1) as usize;
        }
        min_in = min_in.min(cnt);
        if cnt == 1024 {
            complete += 1;
        } else {
            incomplete.push(j);
        }
    }
    (complete, min_in, incomplete)
}

// ---------------------------------------------------------------------------------------------
// Portable backend
// ---------------------------------------------------------------------------------------------

pub mod portable {
    use super::*;

    #[inline]
    pub(super) fn apply_perm64(src: &[u8; 64], idx: &[u8; 64]) -> [u8; 64] {
        let mut out = [0u8; 64];
        for i in 0..64 {
            out[i] = src[idx[i] as usize];
        }
        out
    }

    #[inline]
    pub(super) fn aes_staff(staff: &mut [u8; 64], rk: &[u8; 64], ph: &[u8; 64]) {
        for v in 0..4 {
            let s: [u8; 16] = staff[v * 16..(v + 1) * 16].try_into().unwrap();
            let mut k = [0u8; 16];
            for i in 0..16 {
                k[i] = rk[v * 16 + i] ^ ph[v * 16 + i];
            }
            staff[v * 16..(v + 1) * 16].copy_from_slice(&aesenc_portable(&s, &k));
        }
    }

    #[inline]
    pub(super) fn aes_staff_inv(staff: &mut [u8; 64], rk: &[u8; 64], ph: &[u8; 64]) {
        for v in 0..4 {
            let s: [u8; 16] = staff[v * 16..(v + 1) * 16].try_into().unwrap();
            let mut k = [0u8; 16];
            for i in 0..16 {
                k[i] = rk[v * 16 + i] ^ ph[v * 16 + i];
            }
            staff[v * 16..(v + 1) * 16].copy_from_slice(&aesenc_inv_portable(&s, &k));
        }
    }

    /// dst ^= ((clmul(src_lo, h_lo) ^ clmul(src_hi, h_hi)) +_u64 rotl64(src)) per 128-bit voice.
    #[inline]
    pub(super) fn counterpoint_mix(dst: &mut [u8; 64], src: &[u8; 64], h: &[u8; 64], rot: u32) {
        for v in 0..4 {
            let b = v * 16;
            let g = |x: &[u8; 64], o: usize| u64::from_le_bytes(x[b + o..b + o + 8].try_into().unwrap());
            let (s_lo, s_hi) = (g(src, 0), g(src, 8));
            let (p0_lo, p0_hi) = clmul64(s_lo, g(h, 0));
            let (p1_lo, p1_hi) = clmul64(s_hi, g(h, 8));
            let bass_lo = (p0_lo ^ p1_lo).wrapping_add(s_lo.rotate_left(rot));
            let bass_hi = (p0_hi ^ p1_hi).wrapping_add(s_hi.rotate_left(rot));
            let d_lo = g(dst, 0) ^ bass_lo;
            let d_hi = g(dst, 8) ^ bass_hi;
            dst[b..b + 8].copy_from_slice(&d_lo.to_le_bytes());
            dst[b + 8..b + 16].copy_from_slice(&d_hi.to_le_bytes());
        }
    }

    #[cfg(not(feature = "mini"))]
    pub(crate) fn expand_phase(key: &N6Key, idx: u64) -> ([u8; 64], [u8; 64]) {
        let p16 = scalar_phase_128_portable(key.phase_seed0, key.phase_seed1, idx);
        let mut plo = [0u8; 64];
        let mut phi = [0u8; 64];
        for v in 0..4 {
            for i in 0..16 {
                plo[v * 16 + i] = p16[i] ^ key.phase_lane_mask_lo[v * 16 + i];
                phi[v * 16 + i] = p16[i] ^ key.phase_lane_mask_hi[v * 16 + i];
            }
        }
        (plo, phi)
    }

    pub fn encrypt(key: &N6Key, block: &mut [u8; BLOCK_LEN], idx: u64, rounds: usize) {
        #[cfg(feature = "mini")]
        {
            super::mini::encrypt(key, block, idx, rounds);
        }
        #[cfg(not(feature = "mini"))]
        {
        let (plo, phi) = expand_phase(key, idx);
        let mut lo: [u8; 64] = block[0..64].try_into().unwrap();
        let mut hi: [u8; 64] = block[64..128].try_into().unwrap();
        for i in 0..64 {
            lo[i] ^= key.white_in_lo[i] ^ plo[i];
            hi[i] ^= key.white_in_hi[i] ^ phi[i];
        }
        for r in 0..rounds {
            aes_staff(&mut lo, &key.rk_lo[r], &plo);
            lo = apply_perm64(&lo, &key.perm64_lo[r]);
            counterpoint_mix(&mut lo, &hi, &key.h0[r], 13);

            aes_staff(&mut hi, &key.rk_hi[r], &phi);
            hi = apply_perm64(&hi, &key.perm64_hi[r]);
            counterpoint_mix(&mut hi, &lo, &key.h1[r], 19);
        }
        if rounds == NR {
            for i in 0..64 {
                lo[i] ^= key.white_out_lo[i] ^ plo[i];
                hi[i] ^= key.white_out_hi[i] ^ phi[i];
            }
        }
        block[0..64].copy_from_slice(&lo);
        block[64..128].copy_from_slice(&hi);
        }
    }

    pub fn decrypt(key: &N6Key, block: &mut [u8; BLOCK_LEN], idx: u64, rounds: usize) {
        #[cfg(feature = "mini")]
        {
            super::mini::decrypt(key, block, idx, rounds);
        }
        #[cfg(not(feature = "mini"))]
        {
        let (plo, phi) = expand_phase(key, idx);
        let mut lo: [u8; 64] = block[0..64].try_into().unwrap();
        let mut hi: [u8; 64] = block[64..128].try_into().unwrap();
        if rounds == NR {
            for i in 0..64 {
                lo[i] ^= key.white_out_lo[i] ^ plo[i];
                hi[i] ^= key.white_out_hi[i] ^ phi[i];
            }
        }
        for r in (0..rounds).rev() {
            counterpoint_mix(&mut hi, &lo, &key.h1[r], 19);
            hi = apply_perm64(&hi, &key.perm64_hi_inv[r]);
            aes_staff_inv(&mut hi, &key.rk_hi[r], &phi);

            counterpoint_mix(&mut lo, &hi, &key.h0[r], 13);
            lo = apply_perm64(&lo, &key.perm64_lo_inv[r]);
            aes_staff_inv(&mut lo, &key.rk_lo[r], &plo);
        }
        for i in 0..64 {
            lo[i] ^= key.white_in_lo[i] ^ plo[i];
            hi[i] ^= key.white_in_hi[i] ^ phi[i];
        }
        block[0..64].copy_from_slice(&lo);
        block[64..128].copy_from_slice(&hi);
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::sha256;
    use std::collections::HashSet;

    type Blk = [u8; BLOCK_LEN];

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn fill(&mut self, b: &mut [u8]) {
            for c in b.chunks_mut(8) {
                let w = self.next().to_le_bytes();
                c.copy_from_slice(&w[..c.len()]);
            }
        }
        fn block(&mut self) -> Blk {
            let mut b = [0u8; BLOCK_LEN];
            self.fill(&mut b);
            b
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha256_nist_vectors() {
        assert_eq!(hex(&sha256::sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256::sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        // multi-block + incremental update across buffer boundaries
        let long = vec![b'a'; 1000];
        let mut h = sha256::Sha256::new();
        for c in long.chunks(7) {
            h.update(c);
        }
        assert_eq!(hex(&h.finalize()), hex(&sha256::sha256(&long)));
        assert_eq!(
            hex(&sha256::sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn primitives() {
        assert_eq!(aes_sbox_ct(0), 0x63);
        assert_eq!(aes_sbox_ct(0x53), 0xed);
        for x in 0..=255u8 {
            assert_eq!(aes_inv_sbox_ct(aes_sbox_ct(x)), x);
        }
        let mut rng = Rng(99);
        for _ in 0..1000 {
            let c = rng.next() as u32;
            let v = rng.next();
            let p = crc32c_u64_portable(c, v);
            #[cfg(target_arch = "x86_64")]
            if std::is_x86_feature_detected!("sse4.2") {
                assert_eq!(p, unsafe { core::arch::x86_64::_mm_crc32_u64(c as u64, v) } as u32);
            }
            #[cfg(target_arch = "aarch64")]
            if std::arch::is_aarch64_feature_detected!("crc") {
                assert_eq!(p, unsafe { core::arch::aarch64::__crc32cd(c, v) });
            }
        }
    }

    fn sample_keys() -> Vec<N6Key> {
        let mut rng = Rng(0xABCDEF01);
        let mut v = vec![N6Key::new(&[0u8; 32], &[0u8; 16]), N6Key::new(&[0xFF; 32], &[0xFF; 16])];
        for _ in 0..3 {
            let mut k = [0u8; 32];
            let mut n = [0u8; 16];
            rng.fill(&mut k);
            rng.fill(&mut n);
            v.push(N6Key::new(&k, &n));
        }
        v
    }

    fn reference(k: &N6Key, pt: &[Blk], start: u64) -> Vec<Blk> {
        pt.iter()
            .enumerate()
            .map(|(i, b)| {
                let mut x = *b;
                portable::encrypt(k, &mut x, start.wrapping_add(i as u64), NR);
                x
            })
            .collect()
    }

    fn blocks(n: usize, seed: u64) -> Vec<Blk> {
        let mut rng = Rng(seed | 1);
        (0..n)
            .map(|i| match i {
                0 => [0u8; BLOCK_LEN],
                1 => [0xFFu8; BLOCK_LEN],
                _ => rng.block(),
            })
            .collect()
    }

    #[test]
    fn safe_fallback_on_unsupported_or_wrong_arch_backend() {
        let mut checked = 0;
        for k in sample_keys() {
            let pt = blocks(9, 5);
            let want = reference(&k, &pt, 42);
            for be in Backend::ALL {
                let mut ct = pt.clone();
                k.encrypt_blocks(&mut ct, 42, be);
                assert_eq!(ct, want, "{:?}", be);
                let mut rt = ct.clone();
                k.decrypt_blocks(&mut rt, 42, be);
                assert_eq!(rt, pt, "{:?}", be);
                if !be.supported() {
                    assert_eq!(be.resolve(), Backend::Portable);
                }
                checked += 1;
            }
        }
        assert_eq!(checked, 20);
        assert!(Backend::ALL.iter().any(|b| b.supported() && *b != Backend::Portable) || cfg!(not(any(target_arch = "x86_64", target_arch = "aarch64"))));
        println!("best backend: {}", Backend::best().name());
    }

    #[test]
    fn odd_batch_sizes_extreme_keys_unaligned() {
        for k in sample_keys() {
            for &n in &[0usize, 1, 2, 3, 5, 7, 15, 17, 63, 65] {
                let pt = blocks(n, n as u64 + 7);
                let want = reference(&k, &pt, 3);
                for be in Backend::ALL {
                    // unaligned: copy into a byte buffer offset by 1
                    let mut raw = vec![0u8; n * BLOCK_LEN + 1];
                    for (i, b) in pt.iter().enumerate() {
                        raw[1 + i * BLOCK_LEN..1 + (i + 1) * BLOCK_LEN].copy_from_slice(b);
                    }
                    let mut tmp = pt.clone();
                    for (i, b) in tmp.iter_mut().enumerate() {
                        b.copy_from_slice(&raw[1 + i * BLOCK_LEN..1 + (i + 1) * BLOCK_LEN]);
                    }
                    k.encrypt_blocks(&mut tmp, 3, be);
                    assert_eq!(tmp, want, "n={n} {:?}", be);
                    for (i, b) in tmp.iter().enumerate() {
                        raw[1 + i * BLOCK_LEN..1 + (i + 1) * BLOCK_LEN].copy_from_slice(b);
                    }
                    for (i, b) in tmp.iter_mut().enumerate() {
                        b.copy_from_slice(&raw[1 + i * BLOCK_LEN..1 + (i + 1) * BLOCK_LEN]);
                    }
                    k.decrypt_blocks(&mut tmp, 3, be);
                    assert_eq!(tmp, pt, "n={n} {:?}", be);
                }
            }
        }
    }

    #[test]
    fn random_access_start_idx_all_backends() {
        for k in sample_keys() {
            for start in [100u64, u64::MAX - 2] {
                let pt = blocks(17, start);
                for be in Backend::ALL {
                    let mut ct = pt.clone();
                    k.encrypt_blocks(&mut ct, start, be);
                    // single block 7 at idx start+7
                    let mut one = [ct[7]];
                    k.decrypt_blocks(&mut one, start.wrapping_add(7), be);
                    assert_eq!(one[0], pt[7], "start={start} {:?}", be);
                    // sub-slice 4..17 at idx start+4
                    let mut sub = ct[4..17].to_vec();
                    k.decrypt_blocks(&mut sub, start.wrapping_add(4), be);
                    assert_eq!(sub, pt[4..17], "start={start} {:?}", be);
                    // wrong index must not decrypt
                    let mut wrong = [ct[7]];
                    k.decrypt_blocks(&mut wrong, start.wrapping_add(8), be);
                    assert_ne!(wrong[0], pt[7]);
                    // decrypt of same plaintext at different index differs
                    let mut a = [pt[0]];
                    let mut b = [pt[0]];
                    k.encrypt_blocks(&mut a, 1, be);
                    k.encrypt_blocks(&mut b, 2, be);
                    assert_ne!(a, b, "fluidity must depend on index");
                }
            }
        }
    }

    #[test]
    fn cross_backend_identity() {
        let mut compared = 0usize;
        for k in sample_keys() {
            let pt = blocks(1024, 77);
            let mut base = pt.clone();
            k.encrypt_blocks(&mut base, 9, Backend::Portable);
            for be in Backend::ALL {
                if !be.supported() {
                    continue;
                }
                let mut ct = pt.clone();
                k.encrypt_blocks(&mut ct, 9, be);
                assert_eq!(ct, base, "{:?}", be);
                k.decrypt_blocks(&mut ct, 9, be);
                assert_eq!(ct, pt, "{:?}", be);
                compared += pt.len();
            }
        }
        println!("cross-backend identity: {compared} block comparisons, 0 mismatches");
    }

    #[test]
    fn full_1024x1024_round4_bit_dependency_5_keys() {
        for (ki, k) in sample_keys().iter().enumerate() {
            let f = |b: &mut Blk, r: usize| k.encrypt_rounds_portable(b, 0, r);
            let (complete, min_in, inc) = bit_dependency_1024(&f, 4, 32, 0x1234_5678_9ABC_DEF1 + ki as u64);
            println!("key {ki}: round 4 complete {complete}/1024 (min inputs per output {min_in})");
            assert_eq!(complete, 1024, "key {ki} incomplete at round 4: {:?}", inc);
        }
    }

    #[test]
    fn phase_collisions_and_zeroization() {
        let k = N6Key::new(&[3u8; 32], &[4u8; 16]);
        let mut set = HashSet::with_capacity(1_000_000);
        for i in 0..1_000_000u64 {
            set.insert(k.phase(i));
        }
        println!("phase collisions: {}", 1_000_000 - set.len());
        assert_eq!(set.len(), 1_000_000);
        assert!(!k.is_wiped());
        let mut md = std::mem::ManuallyDrop::new(k);
        unsafe { std::mem::ManuallyDrop::drop(&mut md) };
        assert!(md.is_wiped(), "Drop must wipe key material");
    }

    #[test]
    fn rounds_guard() {
        let k = N6Key::new(&[1u8; 32], &[2u8; 16]);
        let mut b = [0u8; BLOCK_LEN];
        k.encrypt_rounds_portable(&mut b, 0, 16);
        let mut full = [0u8; BLOCK_LEN];
        k.encrypt_block(&mut full, 0);
        assert_eq!(b, full);
        assert!(std::panic::catch_unwind(|| {
            let k = N6Key::new(&[1u8; 32], &[2u8; 16]);
            let mut b = [0u8; BLOCK_LEN];
            k.encrypt_rounds_portable(&mut b, 0, 17);
        })
        .is_err());
    }

    #[test]
    fn key_schedule_bijective_bridges_and_harmonics() {
        for k in sample_keys() {
            for r in 0..NR {
                #[cfg(feature = "mini")]
                let (plo_, phi_, plo_inv, phi_inv, h0_, h1_) = {
                    let fwd = mini::round_at(&k.seed_key, &k.seed_nonce, r, false);
                    let inv = mini::round_at(&k.seed_key, &k.seed_nonce, r, true);
                    (fwd.perm_lo, fwd.perm_hi, inv.perm_lo, inv.perm_hi, fwd.h0, fwd.h1)
                };
                #[cfg(not(feature = "mini"))]
                let (plo_, phi_, plo_inv, phi_inv, h0_, h1_) = (
                    k.perm64_lo[r],
                    k.perm64_hi[r],
                    k.perm64_lo_inv[r],
                    k.perm64_hi_inv[r],
                    k.h0[r],
                    k.h1[r],
                );
                for p in [&plo_, &phi_] {
                    let mut seen = [false; 64];
                    for &x in p.iter() {
                        assert!((x as usize) < 64 && !seen[x as usize]);
                        seen[x as usize] = true;
                    }
                }
                for i in 0..64 {
                    assert_eq!(plo_[plo_inv[i] as usize], i as u8);
                    assert_eq!(phi_[phi_inv[i] as usize], i as u8);
                }
                for h in [&h0_, &h1_] {
                    for q in 0..8 {
                        assert_eq!(h[q * 8] & 1, 1);
                        assert_eq!(h[q * 8 + 7] & 0x80, 0x80);
                    }
                }
            }
        }
        // nonce separation
        let a = N6Key::new(&[1u8; 32], &[0u8; 16]);
        let b = N6Key::new(&[1u8; 32], &[1u8; 16]);
        let mut x = [7u8; BLOCK_LEN];
        let mut y = x;
        a.encrypt_block(&mut x, 0);
        b.encrypt_block(&mut y, 0);
        assert_ne!(x, y);
    }
}


// ---------------------------------------------------------------------------------------------
// Octavo Mini (low-RAM) key schedule: round material is regenerated on the fly from the
// stored 32-byte key + 16-byte nonce instead of being cached (opt-in feature "mini").
// ---------------------------------------------------------------------------------------------
#[cfg(feature = "mini")]
mod mini {
    use super::*;

    /// Tail of the key schedule (everything after the 16 rounds).
    pub(super) struct Tail {
        pub white_in_lo: [u8; 64],
        pub white_in_hi: [u8; 64],
        pub white_out_lo: [u8; 64],
        pub white_out_hi: [u8; 64],
        pub phase_seed0: u64,
        pub phase_seed1: u64,
        pub mask_lo: [u8; 64],
        pub mask_hi: [u8; 64],
    }

    impl Drop for Tail {
        fn drop(&mut self) {
            wipe(&mut self.white_in_lo);
            wipe(&mut self.white_in_hi);
            wipe(&mut self.white_out_lo);
            wipe(&mut self.white_out_hi);
            wipe(&mut self.mask_lo);
            wipe(&mut self.mask_hi);
            // SAFETY: u64 fields are valid and aligned.
            unsafe {
                core::ptr::write_volatile(&mut self.phase_seed0, 0);
                core::ptr::write_volatile(&mut self.phase_seed1, 0);
            }
            compiler_fence(Ordering::SeqCst);
        }
    }

    /// One round of key material (384 bytes on the stack).
    pub(super) struct Round {
        pub rk_lo: [u8; 64],
        pub rk_hi: [u8; 64],
        pub h0: [u8; 64],
        pub h1: [u8; 64],
        /// Forward composed permutation (encrypt) or its inverse (decrypt).
        pub perm_lo: [u8; 64],
        pub perm_hi: [u8; 64],
    }

    impl Drop for Round {
        fn drop(&mut self) {
            wipe(&mut self.rk_lo);
            wipe(&mut self.rk_hi);
            wipe(&mut self.h0);
            wipe(&mut self.h1);
            wipe(&mut self.perm_lo);
            wipe(&mut self.perm_hi);
        }
    }

    /// The KDF stream interleaves the voices: for each voice, the lo permutation
    /// comes first, then the hi permutation (same order as the expanded N6Key::new).
    fn read_voice_perms(kdf: &mut Kdf, lo: &mut [u8; 64], hi: &mut [u8; 64]) {
        for v in 0..4 {
            let mut p = gen_voice_perm(kdf);
            lo[v * 16..(v + 1) * 16].copy_from_slice(&p);
            wipe(&mut p);
            let mut q = gen_voice_perm(kdf);
            hi[v * 16..(v + 1) * 16].copy_from_slice(&q);
            wipe(&mut q);
        }
    }

    /// Consume one round from the KDF stream without keeping it.
    fn skip_round(kdf: &mut Kdf) {
        let mut scratch = [0u8; 64];
        for _ in 0..4 {
            kdf.fill(&mut scratch);
        }
        wipe(&mut scratch);
        for _ in 0..8 {
            let mut p = gen_voice_perm(kdf);
            wipe(&mut p);
        }
    }

    /// Read the next round from the KDF stream (same order as N6Key::new).
    #[inline(never)]
    fn read_round(kdf: &mut Kdf, inverse: bool) -> Round {
        let mut rd = Round {
            rk_lo: [0; 64],
            rk_hi: [0; 64],
            h0: [0; 64],
            h1: [0; 64],
            perm_lo: [0; 64],
            perm_hi: [0; 64],
        };
        kdf.fill(&mut rd.rk_lo);
        kdf.fill(&mut rd.rk_hi);
        kdf.fill(&mut rd.h0);
        kdf.fill(&mut rd.h1);
        for q in 0..8 {
            rd.h0[q * 8] |= 1;
            rd.h0[q * 8 + 7] |= 0x80;
            rd.h1[q * 8] |= 1;
            rd.h1[q * 8 + 7] |= 0x80;
        }
        let mut vperm_lo = [0u8; 64];
        let mut vperm_hi = [0u8; 64];
        read_voice_perms(kdf, &mut vperm_lo, &mut vperm_hi);
        let (a, ai) = compose_perm64(&vperm_lo, 1);
        rd.perm_lo = if inverse { ai } else { a };
        let (b, bi) = compose_perm64(&vperm_hi, 3);
        rd.perm_hi = if inverse { bi } else { b };
        wipe(&mut vperm_lo);
        wipe(&mut vperm_hi);
        rd
    }

    #[inline(never)]
    pub(super) fn load_tail(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN]) -> Tail {
        let mut kdf = Kdf::new(key, nonce);
        for _ in 0..NR {
            skip_round(&mut kdf);
        }
        let mut t = Tail {
            white_in_lo: [0; 64],
            white_in_hi: [0; 64],
            white_out_lo: [0; 64],
            white_out_hi: [0; 64],
            phase_seed0: 0,
            phase_seed1: 0,
            mask_lo: [0; 64],
            mask_hi: [0; 64],
        };
        kdf.fill(&mut t.white_in_lo);
        kdf.fill(&mut t.white_in_hi);
        kdf.fill(&mut t.white_out_lo);
        kdf.fill(&mut t.white_out_hi);
        t.phase_seed0 = kdf.next_u64();
        t.phase_seed1 = kdf.next_u64();
        kdf.fill(&mut t.mask_lo);
        kdf.fill(&mut t.mask_hi);
        t
    }

    /// Snapshots of the KDF stream position at the start of each round (~1.5 KiB stack),
    /// so reverse-order decryption regenerates each round in one step.
    pub(super) struct RoundStarts {
        snaps: [Kdf; NR],
    }

    impl RoundStarts {
        #[inline(never)]
        pub(super) fn new(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN]) -> Self {
            let mut kdf = Kdf::new(key, nonce);
            let mut snaps: [Kdf; NR] = core::array::from_fn(|_| kdf.snapshot());
            for r in 0..NR {
                snaps[r] = kdf.snapshot();
                skip_round(&mut kdf);
            }
            Self { snaps }
        }

        #[inline(never)]
        pub(super) fn round(&self, r: usize, inverse: bool) -> Round {
            let mut kdf = self.snaps[r].snapshot();
            read_round(&mut kdf, inverse)
        }
    }

    /// Regenerate round r (used for reverse-order decryption and tests).
    #[inline(never)]
    #[cfg(all(test, feature = "std"))]
    pub(super) fn round_at(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], r: usize, inverse: bool) -> Round {
        let mut kdf = Kdf::new(key, nonce);
        for _ in 0..r {
            skip_round(&mut kdf);
        }
        read_round(&mut kdf, inverse)
    }

    /// Blocks processed together by the round-outer batched mini path.
    pub(super) const MINI_BATCH_BLOCKS: usize = 8;

    /// Split a 128-byte block into its two 64-byte staffs in place.
    #[inline(always)]
    fn staffs(block: &mut [u8; BLOCK_LEN]) -> (&mut [u8; 64], &mut [u8; 64]) {
        let (lo, hi) = block.split_at_mut(64);
        (lo.try_into().unwrap(), hi.try_into().unwrap())
    }

    /// Per-block expanded phases for one batch (kept on the stack, wiped after use).
    struct BatchPhases {
        lo: [[u8; 64]; MINI_BATCH_BLOCKS],
        hi: [[u8; 64]; MINI_BATCH_BLOCKS],
    }

    impl BatchPhases {
        fn new(t: &N6Key, start_idx: u64, n: usize) -> Self {
            let mut p = BatchPhases {
                lo: [[0; 64]; MINI_BATCH_BLOCKS],
                hi: [[0; 64]; MINI_BATCH_BLOCKS],
            };
            for i in 0..n {
                let (plo, phi) = expand_phase(t, start_idx.wrapping_add(i as u64));
                p.lo[i] = plo;
                p.hi[i] = phi;
            }
            p
        }
    }

    impl Drop for BatchPhases {
        fn drop(&mut self) {
            for i in 0..MINI_BATCH_BLOCKS {
                wipe(&mut self.lo[i]);
                wipe(&mut self.hi[i]);
            }
        }
    }

    /// Round-outer batched encryption: each round's key material is derived ONCE per batch
    /// and applied to every block in the batch (byte-identical to per-block mini::encrypt).
    #[inline(never)]
    fn encrypt_batch(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        let t = key;
        let n = blocks.len();
        debug_assert!(n <= MINI_BATCH_BLOCKS);
        let ph = BatchPhases::new(t, start_idx, n);
        for (i, block) in blocks.iter_mut().enumerate() {
            let (lo, hi) = staffs(block);
            for j in 0..64 {
                lo[j] ^= t.white_in_lo[j] ^ ph.lo[i][j];
                hi[j] ^= t.white_in_hi[j] ^ ph.hi[i][j];
            }
        }
        let mut kdf = Kdf::new(&key.seed_key, &key.seed_nonce);
        for _ in 0..NR {
            let rd = read_round(&mut kdf, false);
            for (i, block) in blocks.iter_mut().enumerate() {
                let (lo, hi) = staffs(block);
                portable::aes_staff(lo, &rd.rk_lo, &ph.lo[i]);
                *lo = portable::apply_perm64(lo, &rd.perm_lo);
                portable::counterpoint_mix(lo, hi, &rd.h0, 13);

                portable::aes_staff(hi, &rd.rk_hi, &ph.hi[i]);
                *hi = portable::apply_perm64(hi, &rd.perm_hi);
                portable::counterpoint_mix(hi, lo, &rd.h1, 19);
            }
        }
        for (i, block) in blocks.iter_mut().enumerate() {
            let (lo, hi) = staffs(block);
            for j in 0..64 {
                lo[j] ^= t.white_out_lo[j] ^ ph.lo[i][j];
                hi[j] ^= t.white_out_hi[j] ^ ph.hi[i][j];
            }
        }
    }

    /// Round-outer batched decryption: the round-start snapshots are built ONCE per batch.
    #[inline(never)]
    fn decrypt_batch(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        let t = key;
        let n = blocks.len();
        debug_assert!(n <= MINI_BATCH_BLOCKS);
        let ph = BatchPhases::new(t, start_idx, n);
        for (i, block) in blocks.iter_mut().enumerate() {
            let (lo, hi) = staffs(block);
            for j in 0..64 {
                lo[j] ^= t.white_out_lo[j] ^ ph.lo[i][j];
                hi[j] ^= t.white_out_hi[j] ^ ph.hi[i][j];
            }
        }
        let starts = RoundStarts::new(&key.seed_key, &key.seed_nonce);
        for r in (0..NR).rev() {
            let rd = starts.round(r, true);
            for (i, block) in blocks.iter_mut().enumerate() {
                let (lo, hi) = staffs(block);
                portable::counterpoint_mix(hi, lo, &rd.h1, 19);
                *hi = portable::apply_perm64(hi, &rd.perm_hi);
                portable::aes_staff_inv(hi, &rd.rk_hi, &ph.hi[i]);

                portable::counterpoint_mix(lo, hi, &rd.h0, 13);
                *lo = portable::apply_perm64(lo, &rd.perm_lo);
                portable::aes_staff_inv(lo, &rd.rk_lo, &ph.lo[i]);
            }
        }
        for (i, block) in blocks.iter_mut().enumerate() {
            let (lo, hi) = staffs(block);
            for j in 0..64 {
                lo[j] ^= t.white_in_lo[j] ^ ph.lo[i][j];
                hi[j] ^= t.white_in_hi[j] ^ ph.hi[i][j];
            }
        }
    }

    /// Encrypt `blocks` in place with the batched mini path (chunks of MINI_BATCH_BLOCKS).
    pub(super) fn encrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        let mut off = 0usize;
        while off < blocks.len() {
            let n = (blocks.len() - off).min(MINI_BATCH_BLOCKS);
            encrypt_batch(key, &mut blocks[off..off + n], start_idx.wrapping_add(off as u64));
            off += n;
        }
    }

    /// Decrypt `blocks` in place with the batched mini path (chunks of MINI_BATCH_BLOCKS).
    pub(super) fn decrypt_blocks(key: &N6Key, blocks: &mut [[u8; BLOCK_LEN]], start_idx: u64) {
        let mut off = 0usize;
        while off < blocks.len() {
            let n = (blocks.len() - off).min(MINI_BATCH_BLOCKS);
            decrypt_batch(key, &mut blocks[off..off + n], start_idx.wrapping_add(off as u64));
            off += n;
        }
    }

    fn expand_phase(t: &N6Key, idx: u64) -> ([u8; 64], [u8; 64]) {
        let p16 = scalar_phase_128_portable(t.phase_seed0, t.phase_seed1, idx);
        let mut plo = [0u8; 64];
        let mut phi = [0u8; 64];
        for v in 0..4 {
            for i in 0..16 {
                plo[v * 16 + i] = p16[i] ^ t.phase_lane_mask_lo[v * 16 + i];
                phi[v * 16 + i] = p16[i] ^ t.phase_lane_mask_hi[v * 16 + i];
            }
        }
        (plo, phi)
    }

    #[inline(never)]
    pub(super) fn encrypt(key: &N6Key, block: &mut [u8; BLOCK_LEN], idx: u64, rounds: usize) {
        let t = key;
        let (plo, phi) = expand_phase(t, idx);
        let mut lo: [u8; 64] = block[0..64].try_into().unwrap();
        let mut hi: [u8; 64] = block[64..128].try_into().unwrap();
        for i in 0..64 {
            lo[i] ^= t.white_in_lo[i] ^ plo[i];
            hi[i] ^= t.white_in_hi[i] ^ phi[i];
        }
        let mut kdf = Kdf::new(&key.seed_key, &key.seed_nonce);
        for _ in 0..rounds {
            let rd = read_round(&mut kdf, false);
            portable::aes_staff(&mut lo, &rd.rk_lo, &plo);
            lo = portable::apply_perm64(&lo, &rd.perm_lo);
            portable::counterpoint_mix(&mut lo, &hi, &rd.h0, 13);

            portable::aes_staff(&mut hi, &rd.rk_hi, &phi);
            hi = portable::apply_perm64(&hi, &rd.perm_hi);
            portable::counterpoint_mix(&mut hi, &lo, &rd.h1, 19);
        }
        if rounds == NR {
            for i in 0..64 {
                lo[i] ^= t.white_out_lo[i] ^ plo[i];
                hi[i] ^= t.white_out_hi[i] ^ phi[i];
            }
        }
        block[0..64].copy_from_slice(&lo);
        block[64..128].copy_from_slice(&hi);
    }

    #[inline(never)]
    pub(super) fn decrypt(key: &N6Key, block: &mut [u8; BLOCK_LEN], idx: u64, rounds: usize) {
        let t = key;
        let (plo, phi) = expand_phase(t, idx);
        let mut lo: [u8; 64] = block[0..64].try_into().unwrap();
        let mut hi: [u8; 64] = block[64..128].try_into().unwrap();
        if rounds == NR {
            for i in 0..64 {
                lo[i] ^= t.white_out_lo[i] ^ plo[i];
                hi[i] ^= t.white_out_hi[i] ^ phi[i];
            }
        }
        let starts = RoundStarts::new(&key.seed_key, &key.seed_nonce);
        for r in (0..rounds).rev() {
            let rd = starts.round(r, true);
            portable::counterpoint_mix(&mut hi, &lo, &rd.h1, 19);
            hi = portable::apply_perm64(&hi, &rd.perm_hi);
            portable::aes_staff_inv(&mut hi, &rd.rk_hi, &phi);

            portable::counterpoint_mix(&mut lo, &hi, &rd.h0, 13);
            lo = portable::apply_perm64(&lo, &rd.perm_lo);
            portable::aes_staff_inv(&mut lo, &rd.rk_lo, &plo);
        }
        for i in 0..64 {
            lo[i] ^= t.white_in_lo[i] ^ plo[i];
            hi[i] ^= t.white_in_hi[i] ^ phi[i];
        }
        block[0..64].copy_from_slice(&lo);
        block[64..128].copy_from_slice(&hi);
    }

}

#[cfg(feature = "mini")]
impl Kdf {
    /// Snapshot of the expander position (mini decryption regenerates rounds in reverse).
    fn snapshot(&self) -> Kdf {
        Kdf { key: self.key, nonce: self.nonce, ctr: self.ctr, block: self.block, pos: self.pos }
    }
}
