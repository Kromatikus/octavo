//! Octavo N6 — 1024-bit block cipher core with POLYVAL-SIV AEAD (`SN6C`),
//! chunked streaming (`SN6F`), RFC 7914 `scrypt` passphrase envelope (`SN6P`),
//! fluid musical WAV synthesis (`hear`), and CLI.
//!
//! Zero external dependencies. Four byte-identical core backends
//! (AVX-512, AVX2+AES-NI, ARM64 NEON+AES+PMULL+CRC32, Portable) and
//! hardware-accelerated constant-time POLYVAL (AVX-512 VPCLMULQDQ, AVX2 VPCLMULQDQ,
//! PCLMULQDQ, ARM64 PMULL, Portable).
//!
//! Homemade and not cryptanalyzed. For real secrets use AES-GCM-SIV, age, or libsodium.

pub mod aead;
pub mod cipher;
pub mod convert;
#[cfg(feature = "cuda")]
pub mod cuda;
#[cfg(feature = "cuda")]
pub mod cuda_schedule;
pub mod hear;
pub mod polyval;
pub mod scrypt;
pub mod sha256;
pub mod stream;

#[cfg(target_arch = "aarch64")]
mod arm;
#[cfg(target_arch = "x86_64")]
mod x86;

pub use crate::aead::{AeadError, N6Aead};
pub use crate::cipher::{Backend, N6Key, BLOCK_LEN, DOMAIN, KEY_LEN, NONCE_LEN, NR};
pub use crate::polyval::{Polyval, PolyvalBackend};
pub use crate::scrypt::{ScryptError, Sn6pHeader};
pub use crate::stream::{N6Stream, StreamError};
