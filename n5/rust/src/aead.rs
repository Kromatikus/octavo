//! Shared AEAD definitions for Octavo N5 (errors, sizes, thread count, constant-time compare).
//!
//! N5 keeps exactly two authenticated modes:
//! * **0x2E, N5-POLYVAL-SIV** (`crate::aead_pv`): the one misuse-resistant SIV mode, in memory.
//! * **0x32, N5-POLYVAL-SIV-STREAM** (`crate::aead_pvseg`): segmented streaming built on 0x2E.
//!
//! N4's PMAC-SIV (0x1C) is not part of N5. [`Aead`] is an alias for the 0x2E mode so callers
//! have one obvious type to reach for.
//!
//! Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.

/// The single N5 SIV mode (0x2E POLYVAL-SIV).
pub type Aead = crate::aead_pv::AeadPv;

/// AEAD format byte of the default SIV mode (0x2E).
pub const AEAD_FORMAT: u8 = crate::aead_pv::PV_FORMAT;
pub const TAG_LEN: usize = 32;
pub const AEAD_NONCE_LEN: usize = 16;
pub const HEADER_LEN: usize = 6; // "SN5C/" || format byte
pub const OVERHEAD: usize = HEADER_LEN + AEAD_NONCE_LEN + TAG_LEN; // 54
/// Largest accepted message / ciphertext (1 GiB). Longer blobs are rejected as `TooLong`.
pub const MAX_MSG_LEN: usize = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadError {
    /// Blob shorter than the 54-byte header + nonce + tag.
    TooShort,
    /// Ciphertext longer than MAX_MSG_LEN.
    TooLong,
    /// First five bytes are not "SN5C/".
    BadPrefix,
    /// Format byte is not the expected AEAD format (0x2E, or 0x32 on the streaming path).
    BadFormat,
    /// Tag mismatch (tampering, wrong key, wrong AD, truncation inside the ciphertext).
    AuthFailed,
    /// The OS random number generator failed (random-nonce seal only).
    Entropy,
    /// Internal failure (for example a panic in a verify/decrypt worker).
    /// Not a tag mismatch. Buffers are wiped and nothing is released as committed.
    Internal,
}

impl core::fmt::Display for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            AeadError::TooShort => "blob too short",
            AeadError::TooLong => "blob too long",
            AeadError::BadPrefix => "bad prefix (expected SN5C/)",
            AeadError::BadFormat => "unsupported format byte",
            AeadError::AuthFailed => "authentication failed",
            AeadError::Entropy => "entropy source failed",
            AeadError::Internal => "internal error",
        };
        f.write_str(s)
    }
}
impl std::error::Error for AeadError {}

/// Default and maximum worker count when `N5_THREADS` is unset.
const MAX_DEFAULT_THREADS: usize = 8;

/// Thread count: `N5_THREADS` (a positive integer) if set, else the number of CPUs, at most 8.
/// The count never changes the output bytes.
pub fn default_threads() -> usize {
    if let Ok(v) = std::env::var("N5_THREADS") {
        if let Ok(n) = v.trim().parse::<usize>() {
            if n >= 1 {
                return n.min(256);
            }
        }
    }
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(MAX_DEFAULT_THREADS)
}

/// Constant-time equality for equal-length slices (length is public).
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= core::hint::black_box(x ^ y);
    }
    let acc = core::hint::black_box(acc) as u32;
    // 1 iff acc == 0, without a data-dependent branch before this point
    ((acc.wrapping_sub(1) >> 8) & 1) == 1
}
