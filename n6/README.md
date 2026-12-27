# Octavo N6 v2 (primary version)

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

N6 v2 is the primary Octavo version. It is a new 1024-bit (128-byte) block design,
separate from N5: 16 rounds of Treble/Bass counterpoint (one 64-byte staff runs
AESENC-based substitution with a shell-bridge byte permutation while the other runs
a carry-less multiply and 64-bit lane rotates, then the roles swap), plus a
per-block CRC32C + SplitMix64 "fluidity" phase mixed into the round keys and
whitening. A SHA-256 key schedule (domain `"OCTAVO-N6-CORE-V2"`) takes a 32-byte
key and a 16-byte nonce.

N6 shares no keys, labels or formats with N5, N4 or N2. `octavo-n6` refuses N5
(`SN5F/`) files with "unrecognized magic header", and `octavo-n5` refuses N6 files.
There is no converter. N5 (`n5/`, tag `n5-v1.0.1`), N4 and archived N2 are kept
unchanged in this repository.

## What is in N6 v2

- **`SN6C` POLYVAL-SIV AEAD**: nonce-misuse-resistant single-shot mode.
  Wire format `SN6C` (4) || version 0x01 || nonce (16) || tag (32) || ciphertext; 53 bytes overhead.
- **`SN6F` chunked streaming**: bounded-memory authenticated streaming (default 64 KiB chunks),
  with optional multi-threaded wave processing (`--threads N`, `0` = auto). Multi-threaded
  output is byte-identical to single-threaded output.
- **`SN6P` passphrase envelope**: RFC 7914 `scrypt` (N=32768, r=8, p=1, random 16-byte salt),
  30-byte header bound into the inner AAD.
- **Zero external dependencies**: SHA-256, POLYVAL (RFC 8452) and scrypt are implemented in this crate.
- **Four byte-identical core backends**: AVX-512 (VAES, VPCLMULQDQ, VBMI), AVX2+AES-NI,
  ARM64 NEON+AES+PMULL+CRC32, and portable. POLYVAL backends: AVX-512 VPCLMULQDQ,
  AVX2 VPCLMULQDQ, PCLMULQDQ, ARM64 PMULL, portable.
- **`hear`**: `octavo-n6 hear` renders a ~7.2 s fluid musical WAV; `octavo-n6 hear --sid`
  renders a ~29.5 s Commodore 64 SID-style 3-voice chiptune WAV. Both are display-only
  sound derived from the key material; they are not the key.

## Layout

| Path | What |
|---|---|
| `Cargo.toml`, `Cargo.lock` | crate `octavo-n6` (library `octavo_n6` + CLI `octavo-n6`), no dependencies |
| `src/` | `cipher.rs` (core), `x86.rs`, `arm.rs`, `aead.rs` (SN6C), `stream.rs` (SN6F), `scrypt.rs` (SN6P), `polyval.rs`, `sha256.rs`, `hear.rs`, `lib.rs`, `main.rs` (CLI) |
| `tests/` | frozen KATs and tamper tests, adversarial audit tests, audit-fix regressions (RFC 7914 scrypt KATs), phase differential test, v2 reduced-round cryptanalysis checks, v2 upgrade tests (parallel SN6F, `hear --sid`), turbo and key-source tests (`turbo_and_keys.rs`) |
| `verify.sh` | full verification (see below) |

This folder differs from the lab copy in two packaging details only: `verify.sh` writes its
demo WAV into its temporary directory instead of the source folder, and `.gitignore`
ignores `target/`, `*.wav` and `*.log`. No source or test file changed.

## Build and quick start

Needs [Rust](https://rustup.rs) 1.89 or newer, because the AVX-512 intrinsics N6
uses were stabilised in 1.89 (the lab tested rustc 1.100). Any current stable
toolchain works on Linux, macOS and Windows. From the repository root:

```bash
cargo build --release --locked --manifest-path n6/Cargo.toml
BIN=n6/target/release/octavo-n6

# 32-byte key as 64 hex digits
KEY=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f

# Streaming SN6F (default), optionally parallel
$BIN enc --in file.bin --out file.sn6f --key-hex $KEY --aad "label"
$BIN enc --in file.bin --out file.sn6f --key-hex $KEY --aad "label" --threads 4
$BIN dec --in file.sn6f --out file.bin --key-hex $KEY --aad "label"

# Single-shot SN6C AEAD
$BIN enc --mode aead --in file.bin --out file.sn6c --key-hex $KEY --aad "label"

# Passphrase (SN6P envelope + scrypt), stdin/stdout
$BIN enc --passphrase "correct horse" --aad "label" < file.bin > file.sn6p
$BIN dec --passphrase "correct horse" --aad "label" < file.sn6p > file.bin

$BIN selftest
$BIN bench --bytes 1048576            # add --threads N for the parallel SN6F numbers

# Raw key from an environment variable (64 hex digits) or a file (raw 32 bytes or 64 hex digits)
export OCTAVO_N6_KEY=$KEY
$BIN enc --in file.bin --out file.sn6f --key-env OCTAVO_N6_KEY --aad "label"
$BIN dec --in file.sn6f --out file.bin --key-file ./octavo.key --aad "label"
```

`--key-env VAR` and `--key-file PATH` keep a raw key off the command line (shell
history and process listings). They work with `enc`, `dec` and `hear`, and cannot
be combined with each other, `--key-hex`, `--passphrase` or `--passphrase-env`.

`--out` writes atomically (temp file + rename on success only). `dec` buffers output
until every check passes unless `--stream-stdout` is given.

## Hear: fluid audio and C64 SID chiptune

```bash
# Fluid audio: ~7.2 s, 44.1 kHz 16-bit mono WAV (635,084 bytes)
$BIN hear --out fluid.wav
$BIN hear --out fluid.wav --key-hex $KEY

# C64 SID chiptune: ~29.5 s, 44.1 kHz 16-bit mono WAV (2,605,552 bytes)
$BIN hear --sid --out sid.wav
$BIN hear --sid --out sid.wav --key-hex $KEY
```

`hear` requires `--out PATH.wav`. Without a key or passphrase it uses a fixed demo key.
A passphrase is stretched with scrypt (domain `"OCTAVO-N6-HEAR-V1"`). `octavo-n6 --help`
lists the `hear` line with `[--sid]`.

## Tests

```bash
n6/verify.sh
```

`verify.sh` runs, with `RUSTFLAGS="-D warnings"` and `RUSTDOCFLAGS="-D warnings"`:
x86_64 `cargo test` (debug and release), `cargo doc --no-deps`, an ARM64
cross-compile with the QEMU test suite and `selftest`, and CLI smoke checks
(SN6F round trip, parallel vs single-thread byte identity, SN6P+SN6C via
stdin/stdout, tamper rejection with no output left behind, fluid and SID WAV checks).

On the lab machine (8-core Intel Xeon, AVX-512/VAES): 55/55 tests pass on x86_64
in debug and in release, and 49/49 under ARM64 QEMU; `cargo doc` is clean; zero warnings.

## Speed (lab machine, `octavo-n6 bench`, best backends)

1 MiB payload (fits in cache), single thread:

| Mode | AVX-512 enc / dec | AVX2+AES-NI enc / dec |
|---|---|---|
| SN6C AEAD | ~1,765–1,789 / ~1,779–1,784 MiB/s | ~659–667 / ~663–668 MiB/s |
| SN6F stream, 1 thread | ~1,475–1,518 / ~1,143–1,167 MiB/s | ~614–623 / ~548–558 MiB/s |
| Raw core (64-block batches) | ~2,224–2,389 / ~1,490–1,521 MiB/s | ~749–760 / ~398–400 MiB/s |

64 MiB payload, SN6F streaming, AVX-512:

| Threads | enc | dec |
|---|---|---|
| 1 | ~690–760 MiB/s | ~625–657 MiB/s |
| 4 | ~820 MiB/s | ~780 MiB/s |
| 8 | ~815–866 MiB/s | ~802–818 MiB/s |

### Turbo N6 v2 (`n6-v1.0.2`)

`n6-v1.0.2` is an implementation speedup only; every output is byte-identical to
`n6-v1.0.0` and `n6-v1.0.1`.

| Workload | Backend | `n6-v1.0.1` enc / dec | `n6-v1.0.2` enc / dec |
|---|---|---|---|
| `SN6F` stream, 64 MiB, 8 threads | AVX-512 | ~800 / ~767 MiB/s | **4,144 / 3,909 MiB/s** |
| `SN6F` stream, 64 MiB, 8 threads | AVX2+AES-NI | ~757 / ~761 MiB/s | **2,594 / 2,510 MiB/s** |
| `SN6F` stream, 16 MiB, 1 thread | AVX-512 | ~1,426 / ~1,112 MiB/s | **1,528 / 1,655 MiB/s** |
| `SN6C` AEAD, 16 MiB, 1 thread | AVX-512 | ~1,593 / ~1,598 MiB/s | **1,720 / 1,762 MiB/s** (peak 1,856) |
| `SN6C` AEAD, 64 MiB, 1 thread | AVX-512 | ~651 / ~672 MiB/s | **824 / 956 MiB/s** |

- Parallel `SN6F` reuses pre-allocated wave buffers instead of allocating and
  copying per wave, and uses 1 MiB I/O buffers.
- The AVX-512 path processes four 1024-bit blocks in lockstep on ZMM registers
  and XORs CTR keystream directly from ZMM registers.
- Decrypt fuses CTR and POLYVAL in 8 KiB L1-cache tiles.

Large payloads run slower than 1 MiB because they leave the cache. Numbers vary
by a few percent between runs. For comparison, on the same CPU OpenSSL
AES-256-GCM is about 9.6 GiB/s and ChaCha20-Poly1305 about 3.5 GiB/s (16 KiB
buffers, single core).

## Octavo Mini (low-RAM `no_std` mode)

**Octavo Mini** is the opt-in low-RAM mode of N6 for small microcontrollers. Build the
`#![no_std]` core with the `mini` feature:

```bash
cargo build --release --manifest-path n6/Cargo.toml --no-default-features --features mini
```

- `N6Key` stores only the 32-byte key, 16-byte nonce and a small schedule tail; per-round
  material is regenerated on the fly. `N6Aead` stores only the 32-byte master key and
  re-derives its three N6 sub-keys per operation. On `open`, the `EN` sub-key is derived
  once per call and reused across 8 KiB tiles. CTR derives each round's key material once
  per batch of up to 8 blocks (round-outer batching) and uses an 8-block (1 KiB) keystream buffer.
- The wire format and the frozen KATs are identical to the default build, so Octavo Mini
  output interoperates byte for byte with standard N6.
- Zero external dependencies. The portable backend is used.
- The `mini` feature also works with the default `std` build.

Measured on QEMU with `opt-level = "z"`; every run returned `RESULT == 0` (all frozen KATs passed):

| Stored state | Default `no_std` | Octavo Mini |
|---|---|---|
| `N6Aead` | 38,064 B | **32 B** |
| `N6Key` | 12,688 B | **448 B** |
| `Polyval` | 296 B | 296 B |
| `Sha256` | 112 B | 112 B |

| Target | Operation | Flash | Peak stack |
|---|---|---|---|
| Cortex-M0+ (`thumbv6m-none-eabi`) | `seal` | 14,953 B | 4,140 B |
| Cortex-M0+ (`thumbv6m-none-eabi`) | `open` | 18,006 B | 4,172 B |
| Cortex-M0+ (`thumbv6m-none-eabi`) | full KAT smoke test | 21,477 B | 7,852 B |
| Cortex-M4 (`thumbv7em-none-eabi`) | `seal` | 14,463 B | 4,056 B |
| Cortex-M4 (`thumbv7em-none-eabi`) | `open` | 17,138 B | 4,112 B |
| Cortex-M4 (`thumbv7em-none-eabi`) | full KAT smoke test | 20,043 B | 7,592 B |

### Octavo Mini speed-ups (`n6-v1.1.1`)

`n6-v1.1.1` speeds up Octavo Mini without changing any output; it stays byte-for-byte
compatible with standard N6 and the frozen KATs.

- **8-block round-outer batching.** Mini `seal`/`open` are about **1.5–1.8× faster** on
  1–16 KiB packets than in `n6-v1.1.0` (portable backend, about 0.5 → 0.9 MB/s at 16 KiB).
- **Hoisted `EN` sub-key.** Mini `open` derives the `EN` sub-key once per call instead of
  once per 8 KiB tile.
- **256-byte portable POLYVAL nibble table.** Standalone portable POLYVAL is about
  **1.85× faster** (about 57 → 106 MB/s). `Polyval` grows from 33 B to 296 B; the table is
  zeroized on drop. This applies to the portable backend in every build, not only `mini`.
- **RAM.** On Cortex-M0+ (QEMU, `opt-level = "z"`), Mini `seal`/`open` use about
  **5.5–6.1 KB** of total RAM, so Octavo Mini still fits a **16 KB RAM / 32 KB Flash** part.

The smallest microcontroller class Octavo Mini fits comfortably is a **Cortex-M0+ with
32 KB Flash and 16 KB RAM**. An 8 KB RAM part is too tight once firmware shares the stack.

Octavo Mini is the same homemade cipher. **Octavo is still homemade; for real secrets use
AES-GCM-SIV, age, or libsodium.**

## Honest verdict

N6 v2 has in-house tests only: frozen KATs (including RFC 8452 POLYVAL and RFC 7914
scrypt), tamper and adversarial audit tests, cross-backend identity, reduced-round
checks (full 1024-bit dependency by round 4), and mutation checks. It has had
**no outside formal cryptanalysis**. ARM64 was checked under QEMU, not on native
hardware. **Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**
