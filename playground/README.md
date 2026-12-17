# Local Octavo playground

A localhost-only web app for trying **Octavo N5** (the default, lead cipher), the frozen **N4** beside it, legacy **N2**, and a vetted AES-256-GCM-SIV path side by side: text, files (up to 8 MiB), and published test vectors.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

The playground binds to `127.0.0.1` only. Keys are generated in memory and are not written to disk automatically (temporary 0600 files used to call the official CLIs are deleted before the request returns). N5 is the default tab. N4, N2 and AES-GCM-SIV stay available and are not interchangeable with N5 or each other. **N5 cannot open N4 files** (`SN4F/` / `SN4C/`), N2 files or leftover N3 files, and N4 cannot open N5 files (`SN5F/` / `SN5C/`); each refuses the other's blobs with a clear format error instead of an authentication failure. The N5 tab has a **Hear key (N5)** box that calls `octavo-n5 hear` on the N5 seed and plays the key earworm, with downloads for WAV, MIDI, C64 `.sid` and the rendered SID WAV (N5 has no N4-style `music` for sealed blobs; the tune is not the key). N5 has had no outside review, and its bounds past one round are solver results, not proofs.

N3 is no longer a playground tab: its code was replaced by N4 under [`n4/`](../n4/). Previous N3 remains in git history at commit `a1b378a` and in the frozen `octavo_n3_004` snapshot. Leftover N3 blobs are rejected with a clear error.

## Build the CLIs

From the repository root. N5 and N4 need rustup's cargo, typically the 1.100 toolchain at `~/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin`, also often on `PATH` as `~/.cargo/bin/cargo`:

```bash
export PATH="$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH"

# N5 CLI (default playground engine). Treat warnings as errors.
export RUSTFLAGS="-D warnings"
cargo build --release --manifest-path n5/cli/Cargo.toml
# Binary: n5/cli/target/release/octavo-n5 (n5/target/release/octavo-n5 from n5/tools/verify.sh is found too)

# N4 CLI (frozen; kept alongside N5). Treat warnings as errors.
# In this repository the N4 tree lives under n4/ (it replaced the N3 snapshot).
export RUSTFLAGS="-D warnings"
cargo build --release --manifest-path n4/cli/Cargo.toml
# Binary: n4/cli/target/release/octavo-n4

# Optional: N4 lab n3aead (legacy, deprecated binary name; kept unchanged), used only to recheck 0x1C vectors on each Rust backend.
cargo build --release --features lab --bin n3aead --manifest-path n4/rust/Cargo.toml

# Optional: helper for the published 0x22 KATs (lab seeds are too structured for the CLI policy).
cargo build --release --manifest-path playground/n4_pvseg_kat/Cargo.toml

# Legacy N2 CLI
unset RUSTFLAGS
cargo build --release -p octavo-cli --manifest-path archive/n2/rust/Cargo.toml
```

The playground looks for `n5/cli/target/release/octavo-n5` (or `n5/target/release/octavo-n5`), `n4/cli/target/release/octavo-n4` and `archive/n2/rust/target/release/octavo`, then for `octavo-n5` / `octavo-n4` / `octavo` on `PATH`. You can override those with `OCTAVO_N5_BIN`, `OCTAVO_N4_BIN` and `OCTAVO_BIN`. The server still starts if a CLI is missing; `/api/info` and the endpoints that need it will say exactly which `cargo build --release` command to run.

N5 sealing uses the official `octavo-n5` CLI: default SN5F (chunked 0x2E POLYVAL-SIV), or `format=0x32` for the streaming POLYVAL-SIV blob. N5 files download as `.n5f` / `.n5s`. N5 Hear uses the seed in the key box: `POST /api/hear` with `{"engine": "n5", "seed": ...}` returns the WAV plus MIDI, SID and SID WAV as base64, byte-identical to `octavo-n5 hear`. The seed is written to a 0600 temp key file in a private temp directory that is deleted before the request returns; missing, wrong-length and weak seeds are refused.

N4 sealing uses the official `octavo-n4` CLI: default SN4F (chunked 0x1C), or `format=0x22` for the streaming POLYVAL-SIV-SEG2 blob. A display-only earworm is available via `octavo-n4 music` on a sealed N4 blob.

## Run

From the repository root:

```bash
python3 playground/server.py          # http://127.0.0.1:8780/
python3 -B playground/test_app.py     # automated checks (N5, N4, N2, and vetted; 37 checks)
```

The legacy N2 Python cipher (`archive/n2/sneak_n2.py`, `archive/n2/octavo.py`) and the published vectors in `archive/n2/score/`, `archive/n2/independent_check/`, `n4/vectors/` (N4 KATs) and `n5/vectors/` (N5 KATs) are used from this repository. The page also serves the existing `logo.png` and `archive/n2/sneak-staff-n2.png` (not redrawn). The playground covers N5, N4 and N2. The Check tab's N5 suite (18 vectors: block, 0x2E, 0x32) runs the slow Python reference in `n5/python/` against `n5/vectors/`; it does not run the Rust crate (`n5/tools/verify.sh` does that).

Vetted mode uses the real Python `cryptography` AES-GCM-SIV library when it is installed. `age` is not faked if it is missing.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**
