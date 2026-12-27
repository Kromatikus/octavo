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
//!
//! `no_std`: build with `default-features = false` to compile the core (`cipher`,
//! `polyval`, `aead`, `sha256`) without `std` or a heap allocator, for bare-metal
//! targets. The zero-allocation APIs (`N6Aead::seal_detached_into`,
//! `N6Aead::open_detached_into`, block encrypt/decrypt, streaming POLYVAL, SHA-256)
//! stay available; `Vec`-returning convenience methods, `stream`, `scrypt`, `hear`,
//! and the CLI require the default `std` feature. Without `std`, SIMD backends are
//! selected only when enabled at compile time (`target_feature`); otherwise the
//! Portable backend is used.

#![cfg_attr(not(feature = "std"), no_std)]

pub mod aead;
pub mod cipher;
#[cfg(feature = "std")]
pub mod hear;
pub mod polyval;
#[cfg(feature = "std")]
pub mod scrypt;
pub mod sha256;
#[cfg(feature = "std")]
pub mod stream;

// The x86 SIMD kernels enable SSE via #[target_feature]; bare-metal x86_64
// (x86_64-unknown-none) disables SSE by default and Rust 1.100 rejects enabling it
// there (even with `-C target-feature=+sse2`, because of its soft-float ABI), so only
// compile them when SSE2 is enabled for the target and the OS is not `none` (always
// true on x86_64-unknown-linux-gnu). Otherwise the Portable backend is used.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2", not(target_os = "none"), not(feature = "compact")))]
mod x86;
#[cfg(all(target_arch = "aarch64", not(feature = "compact")))]
mod arm;

pub use crate::cipher::{Backend, N6Key, BLOCK_LEN, DOMAIN, KEY_LEN, NONCE_LEN, NR};
pub use crate::aead::{AeadError, N6Aead};
pub use crate::polyval::{Polyval, PolyvalBackend};
#[cfg(feature = "std")]
pub use crate::scrypt::{ScryptError, Sn6pHeader};
#[cfg(feature = "std")]
pub use crate::stream::{N6Stream, StreamError};
