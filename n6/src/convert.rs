//! Converter: N5 (SN5F v1 streaming, 128-byte seed) -> N6 (SN6F streaming,
//! 32-byte master key). Open with the N5 CLI lib, reseal with the N6 lib.
//! Keys are independent: the N6 master key is drawn fresh from the OS RNG.

use crate::stream::{N6Stream, DEFAULT_CHUNK_SIZE};
use crate::{KEY_LEN, NONCE_LEN};
use octavo_n5::aead::Aead;
use octavo_n5::SEED_LEN;
use octavo_n5_file::format::{open_stream, MAGIC};
use std::io::Cursor;

/// Detect SN5F v1 by magic.
pub fn is_sn5f(blob: &[u8]) -> bool {
    blob.len() >= MAGIC.len() && &blob[..MAGIC.len()] == MAGIC
}

/// Open an SN5F v1 blob with a 128-byte N5 seed and user AD.
pub fn open_sn5f(seed: &[u8; SEED_LEN], user_ad: &[u8], blob: &[u8]) -> Result<Vec<u8>, String> {
    let aead = Aead::new(seed);
    let mut out = Vec::new();
    open_stream(&aead, Cursor::new(blob), &mut out, user_ad, 1)
        .map_err(|e| format!("open SN5F: {e}"))?;
    Ok(out)
}

/// Seal plaintext as SN6F (streaming) under a fresh 32-byte master key.
/// Returns (master_key_hex, blob). The nonce is random.
pub fn seal_sn6f(
    master_key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let st = N6Stream::new(master_key);
    st.seal_bytes(nonce, aad, plaintext, DEFAULT_CHUNK_SIZE)
        .map_err(|e| format!("seal SN6F: {e}"))
}

/// Full migration: SN5F blob -> plaintext -> SN6F blob.
/// `nonce` must be fresh (caller supplies it; tests use a fixed one).
pub fn migrate_sn5f_to_sn6f(
    seed: &[u8; SEED_LEN],
    user_ad: &[u8],
    sn5f_blob: &[u8],
    master_key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let pt = open_sn5f(seed, user_ad, sn5f_blob)?;
    seal_sn6f(master_key, nonce, aad, &pt)
}

/// Hex helpers (no external deps).
pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 * b.len());
    for &x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let v = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    b.chunks(2)
        .map(|p| Some((v(p[0])? << 4) | v(p[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use octavo_n5_file::format::{seal_stream, DEFAULT_CHUNK, FILE_NONCE_LEN};
    use std::io::Cursor;

    fn seed() -> [u8; SEED_LEN] {
        let mut s = [0u8; SEED_LEN];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(0x2B).wrapping_add(0x11);
        }
        s
    }

    fn master() -> [u8; KEY_LEN] {
        let mut k = [0u8; KEY_LEN];
        for (i, b) in k.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(0x1D).wrapping_add(0x07);
        }
        k
    }

    fn sn5f_blob(pt: &[u8]) -> Vec<u8> {
        let aead = Aead::new(&seed());
        let mut out = Vec::new();
        seal_stream(
            &aead,
            Cursor::new(pt),
            &mut out,
            DEFAULT_CHUNK,
            b"label",
            &[0x42u8; FILE_NONCE_LEN],
            1,
        )
        .unwrap();
        out
    }

    #[test]
    fn migrate_roundtrip() {
        let pt = b"hello octavo, migrate me";
        let blob5 = sn5f_blob(pt);
        assert!(is_sn5f(&blob5));
        let nonce = [0x11u8; NONCE_LEN];
        let blob6 =
            migrate_sn5f_to_sn6f(&seed(), b"label", &blob5, &master(), &nonce, b"label").unwrap();
        assert_eq!(&blob6[..4], b"SN6F");
        let st = N6Stream::new(&master());
        let back = st.open_bytes(b"label", &blob6).unwrap();
        assert_eq!(back, pt);
    }

    #[test]
    fn migrate_wrong_seed_fails() {
        let pt = b"secret";
        let blob5 = sn5f_blob(pt);
        let mut bad = seed();
        bad[0] ^= 1;
        assert!(open_sn5f(&bad, b"label", &blob5).is_err());
    }
}
