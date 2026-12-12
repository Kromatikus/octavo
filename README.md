<p align="center"><img src="logo.png" alt="Octavo logo" width="120"></p>

# Octavo

Octavo is a homemade, experimental, music-themed 1024-bit block cipher with
SIV-style authenticated encryption. It is a learning project. **N5 is the lead
version**; N4 is kept alongside it, frozen and still supported through
`octavo-n4`; N2 is archived.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

There is no completed independent external review of any Octavo version, and
nothing in this repository is a proof of security. In particular, **N5 has had
no outside review at all**, and its active-S-box bounds past one round are
solver results, not proofs.

## Versions in this repository

| Folder | Version | Status |
|---|---|---|
| [`n5/`](n5/) | **N5, the lead version** | N4 trimmed: plain fixed SM4 S-boxes, no bow, simpler key schedule, one SIV mode (0x2E POLYVAL-SIV) plus streaming (0x32). `octavo-n5` CLI. No outside review yet. |
| [`n4/`](n4/) | N4 (n4-v1.1.x), **frozen** | Kept alongside N5 and still supported: outputs are byte-identical to before N5 (docs-only edits). `octavo-n4` CLI, SN4F over 0x1C PMAC-SIV, 0x1E, streaming 0x22, display-only music. |
| [`archive/n2/`](archive/n2/) | N2 (legacy), **archived** | `sneak_n2.py`, `octavo.py`, the `rust/` `octavo` CLI, published score vectors, N2 analysis. |

The versions cannot read each other's data. **N5 cannot read N4 files**: it
refuses N4 (`SN4F/`, `SN4C/`) and N3 files with a clear error and points you to
`octavo-n4`, and N4 refuses N5 files the same way. If you have N4 ciphertexts,
keep using `octavo-n4` (it stays in the repository) to open them; there is no
converter, so re-seal with `octavo-n5` after opening if you want N5 files.

## Quick start (N5)

Needs [Rust](https://rustup.rs) (the lab used rustc 1.100). From the repository root:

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

## Quick start (N4)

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
See [playground/README.md](playground/README.md).

## Running the tests

```bash
n5/tools/verify.sh                    # N5: builds (-D warnings), Rust + CLI tests, cli_test.sh, Python KATs, identity
n4/tools/verify.sh                    # N4: unchanged; builds, tests, KATs, identity, music
python3 -B playground/test_app.py     # playground, 35 checks (needs the N5, N4 and N2 CLIs built)
bash archive/n2/run_n2_tests.sh       # legacy N2 (not part of the default verify; ~15 min)
```

N2 is excluded from the default verification. Its 565 Python checks, 21 app
checks and Rust tests still pass from `archive/n2/` with the script above.
There is no CI on this repository; please run the tests locally.

## Repository map

| Path | What |
|---|---|
| `n5/` | N5: `rust/` crate (`octavo_n5`), `cli/` (`octavo-n5`), `python/` reference, `vectors/`, `tools/` (verify, vector generator, CP-SAT bound, N4-vs-N5 bench), `SPEC.md` |
| `n4/` | N4: rust crate, `octavo-n4` CLI, Python reference, SPEC, ATTACKS, SECURITY, design history (`spec/N4_SPEC.md`) |
| `playground/` | Local playground (N5, N4, legacy N2, AES-GCM-SIV) |
| `archive/n2/` | Legacy N2: Python cipher and app API, Rust port and CLI, score vectors, independent checker, N2 analysis, the N2-era README/SPEC/SECURITY/ATTACKS/LINER_NOTES |
| `SPEC.md`, `SECURITY.md`, `ATTACKS.md` | Short index pages pointing at each version's own docs |
| `CHANGELOG.md` | Changes by release |

## Status and verdict

N5 is the lead version, but it is a simplification of N4, not a strengthening.
It removes parts that earned no credit in N4's own active-S-box bound (the bow,
the keyed S-box wraps, PMAC-SIV) and is faster: about 1.3x on the raw block cipher and 1.2x
on the streaming mode on the lab machine (details in [n5/README.md](n5/README.md)).
Its in-house byte-model bound and its limits are in [n5/SPEC.md](n5/SPEC.md)
and [n5/tools/bound/README.md](n5/tools/bound/README.md): 108 bits after one
round, then 150 more per added round, where round 1 is exact and rounds 2 to 4
are the solver's best results, not proofs of optimality. That bound counts only
the S-box layer on one byte-level model; it says nothing about other attack
families or the key schedule. N5 has had far less in-house attack time than N4
and **no outside review**; a related-key and key-schedule review is the most
useful thing it still lacks.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**
