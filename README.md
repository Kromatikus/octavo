<p align="center"><img src="logo.png" alt="Octavo logo" width="120"></p>

# Octavo

Octavo is a homemade, experimental, music-themed 1024-bit block cipher with
SIV-style authenticated encryption. It is a learning project. **N6 v2 is the
primary version**; N5 (`n5-v1.0.1`) is kept alongside it as the previous lead
version, N4 is frozen and still supported through `octavo-n4`, and N2 is archived.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

There is no completed independent external review of any Octavo version, and
nothing in this repository is a proof of security. In particular, **N6 and N5
have had no outside formal cryptanalysis**.

## Versions in this repository

| Folder | Version | Status |
|---|---|---|
| [`n6/`](n6/) | **N6 v2, the primary version** | New 1024-bit, 16-round Treble/Bass counterpoint core with a per-block fluidity phase. `SN6C` POLYVAL-SIV AEAD, `SN6F` parallel chunked streaming, `SN6P` RFC 7914 `scrypt` passphrase envelope, zero external dependencies, four byte-identical backends. `octavo-n6` CLI with `hear` (fluid audio) and `hear --sid` (C64 SID chiptune). No outside review. |
| [`n5/`](n5/) | N5 (`n5-v1.0.1`), **legacy, previous lead** | N4 trimmed: plain fixed SM4 S-boxes, no bow, simpler key schedule, 0x2E POLYVAL-SIV plus streaming 0x32. `octavo-n5` CLI. Kept intact. |
| [`n4/`](n4/) | N4 (n4-v1.1.x), **frozen** | Kept alongside and still supported: outputs are byte-identical to before N5 (docs-only edits). `octavo-n4` CLI, SN4F over 0x1C PMAC-SIV, 0x1E, streaming 0x22, display-only music. |
| [`archive/n2/`](archive/n2/) | N2 (legacy), **archived** | `sneak_n2.py`, `octavo.py`, the `rust/` `octavo` CLI, published score vectors, N2 analysis. |

The versions cannot read each other's data. `octavo-n6` refuses N5 files
("unrecognized magic header"), and `octavo-n5` refuses N6 files. **N5 cannot read
N4 files**: it refuses N4 (`SN4F/`, `SN4C/`) and N3 files with a clear error and
points you to `octavo-n4`, and N4 refuses N5 files the same way. There is no
converter; to move data to a newer version, open it with the CLI that wrote it
and seal it again.

## Quick start (N6 v2, primary)

Needs [Rust](https://rustup.rs) (the lab used rustc 1.100). From the repository root:

```bash
export PATH="$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH"
export RUSTFLAGS="-D warnings"
cargo build --release --locked --manifest-path n6/Cargo.toml
BIN=n6/target/release/octavo-n6
KEY=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f   # 32-byte key, 64 hex digits

# SN6F chunked streaming (default); --threads N for parallel streaming
$BIN enc --in file.bin --out file.sn6f --key-hex $KEY --aad "label"
$BIN dec --in file.sn6f --out file.bin --key-hex $KEY --aad "label"

# SN6C single-shot POLYVAL-SIV AEAD
$BIN enc --mode aead --in file.bin --out file.sn6c --key-hex $KEY --aad "label"

# SN6P passphrase envelope (RFC 7914 scrypt)
$BIN enc --passphrase "correct horse" --aad "label" < file.bin > file.sn6p
$BIN dec --passphrase "correct horse" --aad "label" < file.sn6p > file.bin

# Hear: fluid audio (~7.2 s WAV)
$BIN hear --out fluid.wav
$BIN hear --out fluid.wav --key-hex $KEY

# Hear: C64 SID chiptune (~29.5 s WAV)
$BIN hear --sid --out sid.wav
$BIN hear --sid --out sid.wav --key-hex $KEY

$BIN selftest
```

`hear` needs `--out PATH.wav`; with no key it uses a fixed demo key. The sound is
display-only and is not the key. `--out` writes atomically and publishes the
output only on success. See [n6/README.md](n6/README.md).

### N6 v2 speed (lab machine: 8-core Intel Xeon, AVX-512/VAES, `octavo-n6 bench`)

| Mode, 1 MiB payload, single thread | AVX-512 enc / dec | AVX2+AES-NI enc / dec |
|---|---|---|
| `SN6C` AEAD | ~1,765–1,789 / ~1,779–1,784 MiB/s | ~659–667 / ~663–668 MiB/s |
| `SN6F` stream, 1 thread | ~1,475–1,518 / ~1,143–1,167 MiB/s | ~614–623 / ~548–558 MiB/s |

| `SN6F` stream, 64 MiB payload, AVX-512 | enc | dec |
|---|---|---|
| 1 thread | ~690–760 MiB/s | ~625–657 MiB/s |
| 8 threads | ~815–866 MiB/s | ~802–818 MiB/s |

Large payloads are slower because they leave the cache, and parallel scaling on
this shared box is modest. On the same CPU, OpenSSL AES-256-GCM does about
10.3 GiB/s and ChaCha20-Poly1305 about 3.4 GiB/s (single core).

## Legacy

### Quick start (N5, `n5-v1.0.1`)

```bash
export PATH="$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH"
export RUSTFLAGS="-D warnings"
cargo build --release --manifest-path n5/cli/Cargo.toml
BIN=n5/cli/target/release/octavo-n5

$BIN keygen -o my.key
$BIN seal -k my.key --ad "label" -o file.sn5f file.bin
$BIN open -k my.key --ad "label" -o file.bin file.sn5f

# Streaming 0x32 (no 1 GiB cap; segment = --chunk-size of 32/64/128/256 KiB)
$BIN seal -k my.key --format 0x32 --ad "label" -o file.sn5s file.bin

# Key earworm: prints 16 notes derived one-way from the key (not the key); optional files
$BIN hear -k my.key --wav e.wav --midi e.mid --sid e.sid --sid-wav e_sid.wav
```

Exit codes: 0 ok; 1 rejected or failed; 2 usage error. `open` publishes the
output file only after every check passes. See [n5/README.md](n5/README.md),
[n5/SPEC.md](n5/SPEC.md) and [n5/cli/FORMAT.md](n5/cli/FORMAT.md).

### Quick start (N4)

```bash
export PATH="$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH"
export RUSTFLAGS="-D warnings"
cargo build --release --manifest-path n4/cli/Cargo.toml
BIN=n4/cli/target/release/octavo-n4
$BIN keygen -o my.key
$BIN seal -k my.key --ad "label" -o file.n4f file.bin
$BIN open -k my.key --ad "label" -o file.bin file.n4f
$BIN seal -k my.key --format 0x22 --ad "label" -o file.n4s file.bin
$BIN music --blob file.n4f --wav song.wav     # display-only song
```

`n3file` (CLI) and `n3aead` (lab tool) are **deprecated** aliases kept unchanged
for old scripts; use `octavo-n4`. See [n4/README.md](n4/README.md).

## Try it in the playground

A local browser playground under [`playground/`](playground/) lets you try
N5 (the default tab), the frozen N4, legacy N2 and AES-256-GCM-SIV side by side
on `127.0.0.1`: text, files, a 1-bit-flip demo and the published test vectors.
The playground does not cover N6 yet. See [playground/README.md](playground/README.md).

## Running the tests

```bash
n6/verify.sh                          # N6 v2 (primary): x86_64 debug + release tests, cargo doc, ARM64 cross-compile + QEMU tests, CLI smoke checks (-D warnings)
n5/tools/verify.sh                    # N5: builds (-D warnings), Rust + CLI tests, cli_test.sh, Python KATs, identity
n4/tools/verify.sh                    # N4: unchanged; builds, tests, KATs, identity, music
python3 -B playground/test_app.py     # playground (needs the N5, N4 and N2 CLIs built)
bash archive/n2/run_n2_tests.sh       # legacy N2 (not part of the default verify; ~15 min)
```

N2 is excluded from the default verification. Its 565 Python checks, 21 app
checks and Rust tests still pass from `archive/n2/` with the script above.
There is no CI on this repository; please run the tests locally.

## Repository map

| Path | What |
|---|---|
| `n6/` | N6 v2 (primary): crate `octavo-n6` (library + `octavo-n6` CLI), `tests/`, `verify.sh`, `README.md` |
| `n5/` | N5 (legacy): `rust/` crate (`octavo_n5`), `cli/` (`octavo-n5`), `python/` reference, `vectors/`, `tools/` (verify, vector generator, CP-SAT bound, N4-vs-N5 bench), `SPEC.md` |
| `n4/` | N4: rust crate, `octavo-n4` CLI, Python reference, SPEC, ATTACKS, SECURITY, design history (`spec/N4_SPEC.md`) |
| `playground/` | Local playground (N5, N4, legacy N2, AES-GCM-SIV) |
| `archive/n2/` | Legacy N2: Python cipher and app API, Rust port and CLI, score vectors, independent checker, N2 analysis, the N2-era README/SPEC/SECURITY/ATTACKS/LINER_NOTES |
| `SPEC.md`, `SECURITY.md`, `ATTACKS.md` | Short index pages pointing at each version's own docs |
| `CHANGELOG.md` | Changes by release |

## Status and verdict

N6 v2 is the primary version. It is a new design, not a revision of N5, and it is
much faster than N5 (about 1.8 GiB/s `SN6C` AEAD on one AVX-512 core, versus about
254 MiB/s for the N5 raw block cipher). Its checks are in-house only: frozen KATs
(RFC 8452 POLYVAL, RFC 7914 scrypt), tamper and adversarial audit tests,
cross-backend identity, reduced-round checks, and mutation checks. It has had
**no outside formal cryptanalysis**, and ARM64 was tested under QEMU only.

N5, the previous lead version, is a simplification of N4, not a strengthening.
Its in-house byte-model bound and its limits are in [n5/SPEC.md](n5/SPEC.md)
and [n5/tools/bound/README.md](n5/tools/bound/README.md): 108 bits after one
round, then 150 more per added round, where round 1 is exact and rounds 2 to 4
are the solver's best results, not proofs of optimality. N5 has had far less
in-house attack time than N4 and **no outside review**.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**
