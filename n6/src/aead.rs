//! Octavo N6 POLYVAL-SIV AEAD (`SN6C` wire format).
//!
//! Nonce-misuse-resistant SIV construction adapted to Octavo N6's 128-byte block:
//! - Master key (32 bytes) derives three domain-separated N6 core keys via SHA-256
//!   with domain `"OCTAVO-N6-AEAD-V1"`:
//!   - `k_ak` (label `"AK"`): derives per-nonce 16-byte POLYVAL key
//!   - `k_tag` (label `"TG"`): turns POLYVAL^nonce into the 32-byte synthetic IV / tag
//!   - `k_enc` (label `"EN"`): encrypts/decrypts plaintext in 128-byte CTR mode using `start_idx`
//! - Wire format (`SN6C`):
//!   `b"SN6C" (4) || VERSION (0x01, 1) || nonce (16) || tag (32) || ciphertext (N)`
//!   Total overhead: 53 bytes.
//! - On decryption, tag verification is constant-time; if authentication fails, the
//!   plaintext buffer is wiped and `Err(AeadError::AuthFailed)` is returned without
//!   ever releasing unauthenticated plaintext.
//!
//! Homemade and not cryptanalyzed. For real secrets use AES-GCM-SIV, age, or libsodium.

use crate::cipher::{Backend, N6Key, BLOCK_LEN, KEY_LEN, NONCE_LEN};
use crate::polyval::{polyval_parts_with_backend, Polyval, PolyvalBackend};
use crate::sha256::Sha256;
use core::fmt;
use core::sync::atomic::{compiler_fence, Ordering};

pub const MAGIC: &[u8; 4] = b"SN6C";
pub const VERSION: u8 = 0x01;
pub const DOMAIN: &[u8] = b"OCTAVO-N6-AEAD-V1";
pub const TAG_LEN: usize = 32;
pub const HEADER_LEN: usize = 4 + 1 + NONCE_LEN; // 21 bytes
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN; // 53 bytes

/// L1-cache-resident tile size for fused CTR decrypt + POLYVAL (64 blocks = 8 KiB).
const DECRYPT_TILE_BYTES: usize = 64 * BLOCK_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadError {
    BadFormat,
    AuthFailed,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AeadError::BadFormat => write!(f, "invalid SN6C header or truncated ciphertext"),
            AeadError::AuthFailed => write!(f, "authentication tag verification failed"),
        }
    }
}

impl core::error::Error for AeadError {}

#[inline(always)]
pub(crate) fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time byte-slice equality.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    let mut v = diff;
    let res = unsafe { core::ptr::read_volatile(&v) } == 0;
    unsafe { core::ptr::write_volatile(&mut v, 0) };
    compiler_fence(Ordering::SeqCst);
    res
}

fn derive_subkey(master_key: &[u8; KEY_LEN], label: &[u8]) -> [u8; KEY_LEN] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(&[0u8]);
    h.update(label);
    h.update(&[0u8]);
    h.update(master_key);
    h.finalize()
}

/// Keyed Octavo N6 POLYVAL-SIV AEAD instance. Zeroizes key material on drop.
pub struct N6Aead {
    #[cfg(not(feature = "mini"))]
    k_ak: N6Key,
    #[cfg(not(feature = "mini"))]
    k_tag: N6Key,
    #[cfg(not(feature = "mini"))]
    k_enc: N6Key,
    /// Octavo Mini mode: only the 32-byte master key is stored; the three N6 sub-keys are
    /// re-derived on the fly for each operation.
    #[cfg(feature = "mini")]
    master: [u8; KEY_LEN],
}

#[cfg(feature = "mini")]
impl Drop for N6Aead {
    fn drop(&mut self) {
        wipe_bytes(&mut self.master);
    }
}

#[cfg(feature = "mini")]
const AK_NONCE: &[u8; NONCE_LEN] = b"SN6C/PV-AK-V1\0\0\0";
#[cfg(feature = "mini")]
const TG_NONCE: &[u8; NONCE_LEN] = b"SN6C/PV-TG-V1\0\0\0";
#[cfg(feature = "mini")]
const EN_NONCE: &[u8; NONCE_LEN] = b"SN6C/PV-EN-V1\0\0\0";

impl N6Aead {
    /// Construct a new AEAD instance from a 32-byte master key.
    pub fn new(master_key: &[u8; KEY_LEN]) -> Self {
        #[cfg(feature = "mini")]
        {
            Self { master: *master_key }
        }
        #[cfg(not(feature = "mini"))]
        {
        let mut sk_ak = derive_subkey(master_key, b"AK");
        let mut sk_tg = derive_subkey(master_key, b"TG");
        let mut sk_en = derive_subkey(master_key, b"EN");

        let k_ak = N6Key::new(&sk_ak, b"SN6C/PV-AK-V1\0\0\0");
        let k_tag = N6Key::new(&sk_tg, b"SN6C/PV-TG-V1\0\0\0");
        let k_enc = N6Key::new(&sk_en, b"SN6C/PV-EN-V1\0\0\0");

        wipe_bytes(&mut sk_ak);
        wipe_bytes(&mut sk_tg);
        wipe_bytes(&mut sk_en);

        Self { k_ak, k_tag, k_enc }
        }
    }

    /// Octavo Mini mode: derive one of the three N6 sub-keys on the fly.
    #[cfg(feature = "mini")]
    #[inline(never)]
    fn sub_key(&self, label: &[u8], nonce: &[u8; NONCE_LEN]) -> N6Key {
        let mut sk = derive_subkey(&self.master, label);
        let k = N6Key::new(&sk, nonce);
        wipe_bytes(&mut sk);
        k
    }

    fn derive_polyval_key(&self, nonce: &[u8; NONCE_LEN], backend: Backend) -> [u8; 16] {
        let mut blk = [[0u8; BLOCK_LEN]; 1];
        blk[0][0..8].copy_from_slice(b"SN6C/AK\0");
        blk[0][16..32].copy_from_slice(nonce);
        #[cfg(feature = "mini")]
        self.sub_key(b"AK", AK_NONCE).encrypt_blocks(&mut blk, 0, backend);
        #[cfg(not(feature = "mini"))]
        self.k_ak.encrypt_blocks(&mut blk, 0, backend);
        let mut out = [0u8; 16];
        out.copy_from_slice(&blk[0][0..16]);
        wipe_bytes(&mut blk[0]);
        out
    }

    fn finalize_tag_from_s(&self, nonce: &[u8; NONCE_LEN], mut s: [u8; 16], backend: Backend) -> [u8; TAG_LEN] {
        for i in 0..16 {
            s[i] ^= nonce[i];
        }
        let mut t_blk = [[0u8; BLOCK_LEN]; 1];
        t_blk[0][0..16].copy_from_slice(&s);
        t_blk[0][16..24].copy_from_slice(b"SN6C/TAG");
        #[cfg(feature = "mini")]
        self.sub_key(b"TG", TG_NONCE).encrypt_blocks(&mut t_blk, 0, backend);
        #[cfg(not(feature = "mini"))]
        self.k_tag.encrypt_blocks(&mut t_blk, 0, backend);

        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&t_blk[0][0..TAG_LEN]);

        wipe_bytes(&mut s);
        wipe_bytes(&mut t_blk[0]);
        tag
    }

    fn compute_tag(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> [u8; TAG_LEN] {
        let mut pv_key = self.derive_polyval_key(nonce, backend);
        let mut len_blk = [0u8; 16];
        let aad_bits = (aad.len() as u64).wrapping_mul(8);
        let pt_bits = (plaintext.len() as u64).wrapping_mul(8);
        len_blk[0..8].copy_from_slice(&aad_bits.to_le_bytes());
        len_blk[8..16].copy_from_slice(&pt_bits.to_le_bytes());

        let s = polyval_parts_with_backend(pv_backend, &pv_key, &[aad, plaintext, &len_blk]);
        wipe_bytes(&mut pv_key);
        self.finalize_tag_from_s(nonce, s, backend)
    }

    /// Seal `plaintext` into a caller-supplied `out_ct` slice (must have `out_ct.len() == plaintext.len()`),
    /// returning the 32-byte detached authentication tag. Performs zero heap allocations.
    pub fn seal_detached_into(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        out_ct: &mut [u8],
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> [u8; TAG_LEN] {
        assert_eq!(out_ct.len(), plaintext.len(), "out_ct length must equal plaintext length");
        let tag = self.compute_tag(nonce, aad, plaintext, backend, pv_backend);
        #[cfg(feature = "mini")]
        self.sub_key(b"EN", EN_NONCE).ctr_xor_copy(nonce, &tag, 0, plaintext, out_ct, backend);
        #[cfg(not(feature = "mini"))]
        self.k_enc.ctr_xor_copy(nonce, &tag, 0, plaintext, out_ct, backend);
        tag
    }

    /// Seal `plaintext` into a detached `(tag, ciphertext)` pair using explicit backends.
    #[cfg(feature = "std")]
    pub fn seal_detached_with_backend(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> ([u8; TAG_LEN], Vec<u8>) {
        let mut ct = vec![0u8; plaintext.len()];
        let tag = self.seal_detached_into(nonce, aad, plaintext, &mut ct, backend, pv_backend);
        (tag, ct)
    }

    /// Decrypt and authenticate `ciphertext` directly into a caller-supplied `out_pt` slice
    /// (must have `out_pt.len() == ciphertext.len()`) using an L1-cache-tiled fused CTR + POLYVAL pass.
    /// Zeroizes `out_pt` if authentication fails. Performs zero heap allocations.
    pub fn open_detached_into(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        tag: &[u8; TAG_LEN],
        ciphertext: &[u8],
        out_pt: &mut [u8],
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<(), AeadError> {
        assert_eq!(out_pt.len(), ciphertext.len(), "out_pt length must equal ciphertext length");

        let mut pv_key = self.derive_polyval_key(nonce, backend);
        let mut pv = Polyval::new_with_backend(&pv_key, pv_backend);
        wipe_bytes(&mut pv_key);

        pv.update_padded(aad);

        // Octavo Mini: derive the EN sub-key once per call (not once per 8 KiB tile).
        // `k_enc` is zeroized by `N6Key::drop` when this function returns.
        #[cfg(feature = "mini")]
        let k_enc = (!ciphertext.is_empty()).then(|| self.sub_key(b"EN", EN_NONCE));

        let mut offset = 0usize;
        let mut blk_idx = 0u64;
        while offset < ciphertext.len() {
            let end = (offset + DECRYPT_TILE_BYTES).min(ciphertext.len());
            #[cfg(feature = "mini")]
            k_enc
                .as_ref()
                .expect("EN sub-key derived for non-empty ciphertext")
                .ctr_xor_copy(
                nonce,
                tag,
                blk_idx,
                &ciphertext[offset..end],
                &mut out_pt[offset..end],
                backend,
            );
            #[cfg(not(feature = "mini"))]
            self.k_enc.ctr_xor_copy(
                nonce,
                tag,
                blk_idx,
                &ciphertext[offset..end],
                &mut out_pt[offset..end],
                backend,
            );
            // Every non-final tile has length 64 * 128 = 8192 bytes (a multiple of 16),
            // so update_padded pads only the final partial 16-byte block if any — byte-identical
            // to polyval_parts_with_backend(pv_backend, &pv_key, &[aad, pt, &len_blk]).
            pv.update_padded(&out_pt[offset..end]);
            offset = end;
            blk_idx = blk_idx.wrapping_add((DECRYPT_TILE_BYTES / BLOCK_LEN) as u64);
        }

        let mut len_blk = [0u8; 16];
        let aad_bits = (aad.len() as u64).wrapping_mul(8);
        let pt_bits = (ciphertext.len() as u64).wrapping_mul(8);
        len_blk[0..8].copy_from_slice(&aad_bits.to_le_bytes());
        len_blk[8..16].copy_from_slice(&pt_bits.to_le_bytes());
        pv.update_block(&len_blk);

        let s = pv.finalize();
        let expected = self.finalize_tag_from_s(nonce, s, backend);

        if ct_eq(tag, &expected) {
            Ok(())
        } else {
            wipe_bytes(out_pt);
            Err(AeadError::AuthFailed)
        }
    }

    /// Decrypt and authenticate a detached `(tag, ciphertext)` pair using explicit backends.
    /// Never releases unauthenticated plaintext.
    #[cfg(feature = "std")]
    pub fn open_detached_with_backend(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        tag: &[u8; TAG_LEN],
        ciphertext: &[u8],
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<Vec<u8>, AeadError> {
        let mut pt = vec![0u8; ciphertext.len()];
        self.open_detached_into(nonce, aad, tag, ciphertext, &mut pt, backend, pv_backend)?;
        Ok(pt)
    }

    /// Seal `plaintext` into a self-contained `SN6C` wire blob using the best supported backends.
    #[cfg(feature = "std")]
    pub fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        self.seal_with_backend(nonce, aad, plaintext, Backend::best(), PolyvalBackend::best())
    }

    /// Seal `plaintext` into an `SN6C` wire blob using explicit backends.
    #[cfg(feature = "std")]
    pub fn seal_with_backend(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Vec<u8> {
        let mut out = vec![0u8; OVERHEAD + plaintext.len()];
        let tag = self.seal_detached_into(
            nonce,
            aad,
            plaintext,
            &mut out[OVERHEAD..],
            backend,
            pv_backend,
        );
        out[0..4].copy_from_slice(MAGIC);
        out[4] = VERSION;
        out[5..21].copy_from_slice(nonce);
        out[21..53].copy_from_slice(&tag);
        out
    }

    /// Open and authenticate an `SN6C` wire blob using the best supported backends.
    #[cfg(feature = "std")]
    pub fn open(&self, aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, AeadError> {
        self.open_with_backend(aad, blob, Backend::best(), PolyvalBackend::best())
    }

    /// Open and authenticate an `SN6C` wire blob using explicit backends.
    #[cfg(feature = "std")]
    pub fn open_with_backend(
        &self,
        aad: &[u8],
        blob: &[u8],
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<Vec<u8>, AeadError> {
        if blob.len() < OVERHEAD {
            return Err(AeadError::BadFormat);
        }
        if &blob[0..4] != MAGIC || blob[4] != VERSION {
            return Err(AeadError::BadFormat);
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&blob[5..21]);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&blob[21..53]);
        let ct = &blob[53..];
        self.open_detached_with_backend(&nonce, aad, &tag, ct, backend, pv_backend)
    }
}
