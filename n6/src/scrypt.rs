//! Zero-dependency RFC 7914 `scrypt` password-based key derivation and `SN6P` passphrase envelope.
//!
//! Built directly on `crate::sha256::Sha256`:
//! - HMAC-SHA256 (RFC 2104)
//! - PBKDF2-HMAC-SHA256 (RFC 2898 / RFC 8018)
//! - Salsa20/8 core, `scryptBlockMix`, `scryptROMix`, and `scrypt` (RFC 7914)
//! - `SN6P` passphrase envelope header (30 bytes) with safe parameter bounds and AAD binding.
//!
//! All intermediate secret buffers (HMAC pads, PBKDF2 blocks, ROMix `V`/`X`/`Y`, `B`)
//! are explicitly zeroized using `write_volatile` + `SeqCst` fence on exit/drop.

use crate::sha256::Sha256;
use core::fmt;
use core::sync::atomic::{compiler_fence, Ordering};

/// `SN6P` passphrase envelope magic bytes.
pub const SN6P_MAGIC: &[u8; 4] = b"SN6P";
/// `SN6P` envelope format version.
pub const SN6P_VERSION: u8 = 0x01;
/// Random salt length in bytes.
pub const SN6P_SALT_LEN: usize = 16;
/// Fixed `SN6P` header length: `magic(4) || ver(1) || log2_n(1) || r(4 LE) || p(4 LE) || salt(16)`.
pub const SN6P_HEADER_LEN: usize = 30;
/// Domain prefix for binding the `SN6P` header and user AAD into inner `SN6C`/`SN6F` AAD.
pub const SN6P_AAD_DOMAIN: &[u8] = b"OCTAVO-N6-SN6P-AAD-V1\0";

/// Default CLI scrypt parameters: `N = 32768` (`log2_n = 15`), `r = 8`, `p = 1` (32 MiB RAM).
pub const DEFAULT_LOG2_N: u8 = 15;
pub const DEFAULT_R: u32 = 8;
pub const DEFAULT_P: u32 = 1;

/// Safe upper bounds enforced when parsing untrusted `SN6P` headers (anti-OOM/DoS).
pub const MAX_SN6P_LOG2_N: u8 = 20;
pub const MAX_SN6P_R: u32 = 64;
pub const MAX_SN6P_P: u32 = 16;
/// Maximum allowed scrypt working memory (256 MiB) for `SN6P` / default `scrypt`.
pub const MAX_SCRYPT_MEM_BYTES: usize = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScryptError {
    BadHeader(&'static str),
    InvalidParams(&'static str),
    MemoryLimitExceeded,
}

impl fmt::Display for ScryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScryptError::BadHeader(msg) => write!(f, "invalid SN6P header: {}", msg),
            ScryptError::InvalidParams(msg) => write!(f, "invalid scrypt parameters: {}", msg),
            ScryptError::MemoryLimitExceeded => {
                write!(f, "scrypt parameters exceed maximum allowed memory ({} MiB)", MAX_SCRYPT_MEM_BYTES / (1024 * 1024))
            }
        }
    }
}

impl std::error::Error for ScryptError {}

#[inline(never)]
fn wipe_u8(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: b is a valid, aligned, dereferenceable pointer to a u8 we own.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn wipe_u32(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        // SAFETY: w is a valid, aligned, dereferenceable pointer to a u32 we own.
        unsafe { core::ptr::write_volatile(w, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

struct ZeroizingU8Vec(Vec<u8>);
impl Drop for ZeroizingU8Vec {
    fn drop(&mut self) {
        wipe_u8(&mut self.0);
    }
}

struct ZeroizingU32Vec(Vec<u32>);
impl Drop for ZeroizingU32Vec {
    fn drop(&mut self) {
        wipe_u32(&mut self.0);
    }
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let mut hk = Sha256::new();
        hk.update(key);
        let digest = hk.finalize();
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let mut inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let out = outer.finalize();

    wipe_u8(&mut key_block);
    wipe_u8(&mut ipad);
    wipe_u8(&mut opad);
    wipe_u8(&mut inner_hash);
    out
}

/// PBKDF2-HMAC-SHA256 (RFC 2898 / RFC 8018).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    assert!(iterations >= 1, "PBKDF2 iterations must be >= 1");
    if out.is_empty() {
        return;
    }

    let mut key_block = [0u8; 64];
    if password.len() > 64 {
        let mut hk = Sha256::new();
        hk.update(password);
        let digest = hk.finalize();
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..password.len()].copy_from_slice(password);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut block_idx: u32 = 1;
    let mut offset = 0usize;
    let mut u = [0u8; 32];
    let mut t = [0u8; 32];

    while offset < out.len() {
        // U_1 = PRF(Password, Salt || INT_32_BE(i))
        let mut inner = Sha256::new();
        inner.update(&ipad);
        inner.update(salt);
        inner.update(&block_idx.to_be_bytes());
        let mut inner_hash = inner.finalize();

        let mut outer = Sha256::new();
        outer.update(&opad);
        outer.update(&inner_hash);
        u = outer.finalize();
        wipe_u8(&mut inner_hash);

        t = u;
        for _ in 1..iterations {
            let mut ih = Sha256::new();
            ih.update(&ipad);
            ih.update(&u);
            let mut d = ih.finalize();
            let mut oh = Sha256::new();
            oh.update(&opad);
            oh.update(&d);
            u = oh.finalize();
            wipe_u8(&mut d);
            for j in 0..32 {
                t[j] ^= u[j];
            }
        }

        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_idx = block_idx.wrapping_add(1);
    }

    wipe_u8(&mut key_block);
    wipe_u8(&mut ipad);
    wipe_u8(&mut opad);
    wipe_u8(&mut u);
    wipe_u8(&mut t);
}

#[inline(always)]
fn salsa20_8_core(b: &mut [u32; 16]) {
    let mut x = *b;
    for _ in 0..4 {
        // Column round
        x[4] ^= x[0].wrapping_add(x[12]).rotate_left(7);
        x[8] ^= x[4].wrapping_add(x[0]).rotate_left(9);
        x[12] ^= x[8].wrapping_add(x[4]).rotate_left(13);
        x[0] ^= x[12].wrapping_add(x[8]).rotate_left(18);

        x[9] ^= x[5].wrapping_add(x[1]).rotate_left(7);
        x[13] ^= x[9].wrapping_add(x[5]).rotate_left(9);
        x[1] ^= x[13].wrapping_add(x[9]).rotate_left(13);
        x[5] ^= x[1].wrapping_add(x[13]).rotate_left(18);

        x[14] ^= x[10].wrapping_add(x[6]).rotate_left(7);
        x[2] ^= x[14].wrapping_add(x[10]).rotate_left(9);
        x[6] ^= x[2].wrapping_add(x[14]).rotate_left(13);
        x[10] ^= x[6].wrapping_add(x[2]).rotate_left(18);

        x[3] ^= x[15].wrapping_add(x[11]).rotate_left(7);
        x[7] ^= x[3].wrapping_add(x[15]).rotate_left(9);
        x[11] ^= x[7].wrapping_add(x[3]).rotate_left(13);
        x[15] ^= x[11].wrapping_add(x[7]).rotate_left(18);

        // Row round
        x[1] ^= x[0].wrapping_add(x[3]).rotate_left(7);
        x[2] ^= x[1].wrapping_add(x[0]).rotate_left(9);
        x[3] ^= x[2].wrapping_add(x[1]).rotate_left(13);
        x[0] ^= x[3].wrapping_add(x[2]).rotate_left(18);

        x[6] ^= x[5].wrapping_add(x[4]).rotate_left(7);
        x[7] ^= x[6].wrapping_add(x[5]).rotate_left(9);
        x[4] ^= x[7].wrapping_add(x[6]).rotate_left(13);
        x[5] ^= x[4].wrapping_add(x[7]).rotate_left(18);

        x[11] ^= x[10].wrapping_add(x[9]).rotate_left(7);
        x[8] ^= x[11].wrapping_add(x[10]).rotate_left(9);
        x[9] ^= x[8].wrapping_add(x[11]).rotate_left(13);
        x[10] ^= x[9].wrapping_add(x[8]).rotate_left(18);

        x[12] ^= x[15].wrapping_add(x[14]).rotate_left(7);
        x[13] ^= x[12].wrapping_add(x[15]).rotate_left(9);
        x[14] ^= x[13].wrapping_add(x[12]).rotate_left(13);
        x[15] ^= x[14].wrapping_add(x[13]).rotate_left(18);
    }
    for i in 0..16 {
        b[i] = b[i].wrapping_add(x[i]);
    }
    wipe_u32(&mut x);
}

#[inline(always)]
fn scrypt_block_mix(b: &[u32], y: &mut [u32], r: usize) {
    let mut x = [0u32; 16];
    let last_offset = (2 * r - 1) * 16;
    x.copy_from_slice(&b[last_offset..last_offset + 16]);

    for i in 0..(2 * r) {
        let src = &b[i * 16..(i + 1) * 16];
        for j in 0..16 {
            x[j] ^= src[j];
        }
        salsa20_8_core(&mut x);
        let dst_idx = if (i & 1) == 0 {
            (i / 2) * 16
        } else {
            (r + i / 2) * 16
        };
        y[dst_idx..dst_idx + 16].copy_from_slice(&x);
    }
    wipe_u32(&mut x);
}

fn scrypt_ro_mix(b: &mut [u32], n: usize, r: usize, v: &mut [u32], x_buf: &mut [u32], y_buf: &mut [u32]) {
    let block_words = 32 * r;
    x_buf.copy_from_slice(b);

    let mut cur_x: &mut [u32] = x_buf;
    let mut cur_y: &mut [u32] = y_buf;

    for i in 0..n {
        v[i * block_words..(i + 1) * block_words].copy_from_slice(cur_x);
        scrypt_block_mix(cur_x, cur_y, r);
        core::mem::swap(&mut cur_x, &mut cur_y);
    }

    let mask = (n as u64) - 1;
    let last_block_base = (2 * r - 1) * 16;
    for _ in 0..n {
        let lo = cur_x[last_block_base] as u64;
        let hi = cur_x[last_block_base + 1] as u64;
        let j = ((lo | (hi << 32)) & mask) as usize;
        let vj = &v[j * block_words..(j + 1) * block_words];
        for k in 0..block_words {
            cur_x[k] ^= vj[k];
        }
        scrypt_block_mix(cur_x, cur_y, r);
        core::mem::swap(&mut cur_x, &mut cur_y);
    }

    b.copy_from_slice(cur_x);
}

/// Validate scrypt parameters against RFC 7914 constraints and `max_mem_bytes`.
pub fn validate_params(log2_n: u8, r: u32, p: u32, max_mem_bytes: usize) -> Result<usize, ScryptError> {
    if log2_n == 0 || log2_n > 30 {
        return Err(ScryptError::InvalidParams("log2_n must be in 1..=30"));
    }
    if r == 0 || p == 0 {
        return Err(ScryptError::InvalidParams("r and p must be >= 1"));
    }
    // RFC 7914 Section 6: p <= ((2^32 - 1) * 32) / (128 * r) <=> r * p < 2^30
    let rp = (r as u64).checked_mul(p as u64).ok_or(ScryptError::InvalidParams("r * p overflow"))?;
    if rp >= (1u64 << 30) {
        return Err(ScryptError::InvalidParams("r * p must be < 2^30"));
    }

    let n = 1usize.checked_shl(log2_n as u32).ok_or(ScryptError::MemoryLimitExceeded)?;
    let r_usize = r as usize;
    let p_usize = p as usize;

    let v_bytes = 128usize
        .checked_mul(n)
        .and_then(|x| x.checked_mul(r_usize))
        .ok_or(ScryptError::MemoryLimitExceeded)?;
    let b_bytes = 128usize
        .checked_mul(p_usize)
        .and_then(|x| x.checked_mul(r_usize))
        .ok_or(ScryptError::MemoryLimitExceeded)?;
    let total_mem = v_bytes.checked_add(b_bytes).ok_or(ScryptError::MemoryLimitExceeded)?;
    if total_mem > max_mem_bytes {
        return Err(ScryptError::MemoryLimitExceeded);
    }
    Ok(total_mem)
}

/// RFC 7914 `scrypt` key derivation with default memory cap (`MAX_SCRYPT_MEM_BYTES` = 256 MiB).
pub fn scrypt(
    password: &[u8],
    salt: &[u8],
    log2_n: u8,
    r: u32,
    p: u32,
    out: &mut [u8],
) -> Result<(), ScryptError> {
    scrypt_with_max_mem(password, salt, log2_n, r, p, MAX_SCRYPT_MEM_BYTES, out)
}

/// RFC 7914 `scrypt` key derivation with an explicit working-memory cap in bytes.
pub fn scrypt_with_max_mem(
    password: &[u8],
    salt: &[u8],
    log2_n: u8,
    r: u32,
    p: u32,
    max_mem_bytes: usize,
    out: &mut [u8],
) -> Result<(), ScryptError> {
    validate_params(log2_n, r, p, max_mem_bytes)?;

    let n = 1usize << (log2_n as u32);
    let r_usize = r as usize;
    let p_usize = p as usize;
    let block_bytes = 128 * r_usize;
    let block_words = 32 * r_usize;

    let mut b_bytes = ZeroizingU8Vec(vec![0u8; block_bytes * p_usize]);
    pbkdf2_hmac_sha256(password, salt, 1, &mut b_bytes.0);

    let mut b_words = ZeroizingU32Vec(vec![0u32; block_words]);
    let mut v = ZeroizingU32Vec(vec![0u32; block_words * n]);
    let mut x_buf = ZeroizingU32Vec(vec![0u32; block_words]);
    let mut y_buf = ZeroizingU32Vec(vec![0u32; block_words]);

    for i in 0..p_usize {
        let slice = &mut b_bytes.0[i * block_bytes..(i + 1) * block_bytes];
        for w in 0..block_words {
            b_words.0[w] = u32::from_le_bytes([
                slice[4 * w],
                slice[4 * w + 1],
                slice[4 * w + 2],
                slice[4 * w + 3],
            ]);
        }
        scrypt_ro_mix(&mut b_words.0, n, r_usize, &mut v.0, &mut x_buf.0, &mut y_buf.0);
        for w in 0..block_words {
            slice[4 * w..4 * w + 4].copy_from_slice(&b_words.0[w].to_le_bytes());
        }
    }

    pbkdf2_hmac_sha256(password, &b_bytes.0, 1, out);
    Ok(())
}

/// Parsed `SN6P` passphrase envelope header.
///
/// Wire format (30 bytes):
/// `b"SN6P" (4) || ver=0x01 (1) || log2_n (1) || r (4 LE) || p (4 LE) || salt (16)`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sn6pHeader {
    pub log2_n: u8,
    pub r: u32,
    pub p: u32,
    pub salt: [u8; SN6P_SALT_LEN],
}

impl Sn6pHeader {
    /// Construct a new header with the default CLI scrypt parameters and a random salt.
    pub fn new_default(salt: [u8; SN6P_SALT_LEN]) -> Self {
        Self {
            log2_n: DEFAULT_LOG2_N,
            r: DEFAULT_R,
            p: DEFAULT_P,
            salt,
        }
    }

    /// Encode this header into its 30-byte wire representation.
    pub fn encode(&self) -> [u8; SN6P_HEADER_LEN] {
        let mut out = [0u8; SN6P_HEADER_LEN];
        out[0..4].copy_from_slice(SN6P_MAGIC);
        out[4] = SN6P_VERSION;
        out[5] = self.log2_n;
        out[6..10].copy_from_slice(&self.r.to_le_bytes());
        out[10..14].copy_from_slice(&self.p.to_le_bytes());
        out[14..30].copy_from_slice(&self.salt);
        out
    }

    /// Decode and strictly validate a 30-byte `SN6P` header before any scrypt allocation.
    pub fn decode(bytes: &[u8; SN6P_HEADER_LEN]) -> Result<Self, ScryptError> {
        if &bytes[0..4] != SN6P_MAGIC {
            return Err(ScryptError::BadHeader("bad magic (expected SN6P)"));
        }
        if bytes[4] != SN6P_VERSION {
            return Err(ScryptError::BadHeader("unsupported SN6P version"));
        }
        let log2_n = bytes[5];
        let r = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
        let p = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);

        if log2_n == 0 || log2_n > MAX_SN6P_LOG2_N {
            return Err(ScryptError::InvalidParams("SN6P log2_n out of safe range (1..=20)"));
        }
        if r == 0 || r > MAX_SN6P_R {
            return Err(ScryptError::InvalidParams("SN6P r out of safe range (1..=64)"));
        }
        if p == 0 || p > MAX_SN6P_P {
            return Err(ScryptError::InvalidParams("SN6P p out of safe range (1..=16)"));
        }
        validate_params(log2_n, r, p, MAX_SCRYPT_MEM_BYTES)?;

        let mut salt = [0u8; SN6P_SALT_LEN];
        salt.copy_from_slice(&bytes[14..30]);
        Ok(Self { log2_n, r, p, salt })
    }

    /// Bind the 30-byte `SN6P` header and user AAD into a domain-separated, length-prefixed
    /// inner AAD so tampering with KDF parameters or salt fails authentication.
    pub fn bind_aad(header_bytes: &[u8; SN6P_HEADER_LEN], user_aad: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(SN6P_AAD_DOMAIN.len() + 8 + SN6P_HEADER_LEN + 8 + user_aad.len());
        out.extend_from_slice(SN6P_AAD_DOMAIN);
        out.extend_from_slice(&(SN6P_HEADER_LEN as u64).to_le_bytes());
        out.extend_from_slice(header_bytes);
        out.extend_from_slice(&(user_aad.len() as u64).to_le_bytes());
        out.extend_from_slice(user_aad);
        out
    }

    /// Derive a 32-byte Octavo N6 key from `passphrase` using this header's parameters and salt.
    pub fn derive_key(&self, passphrase: &[u8]) -> Result<[u8; 32], ScryptError> {
        let mut key = [0u8; 32];
        scrypt(passphrase, &self.salt, self.log2_n, self.r, self.p, &mut key)?;
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    #[test]
    fn rfc7914_section12_kats() {
        // Vector 1: P="", S="", N=16, r=1, p=1, dkLen=64
        let mut dk1 = [0u8; 64];
        scrypt(b"", b"", 4, 1, 1, &mut dk1).unwrap();
        assert_eq!(
            to_hex(&dk1),
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        );

        // Vector 2: P="password", S="NaCl", N=1024, r=8, p=16, dkLen=64
        let mut dk2 = [0u8; 64];
        scrypt(b"password", b"NaCl", 10, 8, 16, &mut dk2).unwrap();
        assert_eq!(
            to_hex(&dk2),
            "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
        );

        // Vector 3: P="pleaseletmein", S="SodiumChloride", N=16384, r=8, p=1, dkLen=64
        let mut dk3 = [0u8; 64];
        scrypt(b"pleaseletmein", b"SodiumChloride", 14, 8, 1, &mut dk3).unwrap();
        assert_eq!(
            to_hex(&dk3),
            "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
        );
    }

    #[test]
    fn sn6p_header_rejects_malicious_params() {
        let mut bad = Sn6pHeader::new_default([0x55u8; 16]).encode();
        // Huge log2_n = 30
        bad[5] = 30;
        assert!(Sn6pHeader::decode(&bad).is_err());

        // Huge r = 1_000_000
        let mut bad_r = Sn6pHeader::new_default([0x55u8; 16]).encode();
        bad_r[6..10].copy_from_slice(&1_000_000u32.to_le_bytes());
        assert!(Sn6pHeader::decode(&bad_r).is_err());

        // Huge p = 1_000_000
        let mut bad_p = Sn6pHeader::new_default([0x55u8; 16]).encode();
        bad_p[10..14].copy_from_slice(&1_000_000u32.to_le_bytes());
        assert!(Sn6pHeader::decode(&bad_p).is_err());

        // Valid individual bounds (log2_n=20, r=64) that exceed 256 MiB total memory (8 GiB!)
        let mut oom = Sn6pHeader::new_default([0x55u8; 16]).encode();
        oom[5] = 20;
        oom[6..10].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(Sn6pHeader::decode(&oom), Err(ScryptError::MemoryLimitExceeded));
    }
}
