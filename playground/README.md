# Local Octavo playground

A localhost-only web app for trying **Octavo N4** (the default cipher), legacy **N2**, and a vetted AES-256-GCM-SIV path side by side: text, files (up to 8 MiB), and published test vectors.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

The playground binds to `127.0.0.1` only. Keys are generated in memory and are not written to disk automatically (temporary 0600 files used to call the official CLIs are deleted before the request returns). N4 is the default tab. N2 and AES-GCM-SIV stay available and are not interchangeable with N4. N4 cannot open N2 files or leftover N3 (`SN3C/` / `SN3F/`) files.

N3 is no longer a playground tab: its code was replaced by N4 under [`n4/`](../n4/). Previous N3 remains in git history at commit `a1b378a` and in the frozen `octavo_n3_004` snapshot. Leftover N3 blobs are rejected with a clear error.

## Build the CLIs

From the repository root. N4 needs rustup's cargo, typically the 1.100 toolchain at `~/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin`, also often on `PATH` as `~/.cargo/bin/cargo`:

```bash
export PATH="$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH"

# N4 CLI (default playground engine). Treat warnings as errors.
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

The playground looks for `n4/cli/target/release/octavo-n4` and `archive/n2/rust/target/release/octavo`, then for `octavo-n4` / `octavo` on `PATH`. You can override those with `OCTAVO_N4_BIN` and `OCTAVO_BIN`. The server still starts if a CLI is missing; `/api/info` and the endpoints that need it will say exactly which `cargo build --release` command to run.

N4 sealing uses the official `octavo-n4` CLI: default SN4F (chunked 0x1C), or `format=0x22` for the streaming POLYVAL-SIV-SEG2 blob. A display-only earworm is available via `octavo-n4 music` on a sealed N4 blob.

## Run

From the repository root:

```bash
python3 playground/server.py          # http://127.0.0.1:8780/
python3 -B playground/test_app.py     # automated checks (N4, N2, and vetted)
```

The legacy N2 Python cipher (`archive/n2/sneak_n2.py`, `archive/n2/octavo.py`) and the published vectors in `archive/n2/score/`, `archive/n2/independent_check/`, and `n4/vectors/` (N4 KATs) are used from this repository. The page also serves the existing `logo.png` and `archive/n2/sneak-staff-n2.png` (not redrawn). The playground covers N2 and N4; N5 is CLI-only for now (`n5/cli`).

Vetted mode uses the real Python `cryptography` AES-GCM-SIV library when it is installed. `age` is not faked if it is missing.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**
