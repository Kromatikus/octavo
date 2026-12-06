# Octavo N4

> In the Kromatikus/octavo repository this tree lives under `n4/` — it replaced
> the previous N3 snapshot. Previous N3 remains in git history at commit
> `a1b378a` and in the frozen `octavo_n3_004` snapshot. Verify logs from the
> freeze (`appready_verification/*.log` and `results/logs/`) were omitted from
> this checkout; the original freeze, including those logs, is `octavo_n4_002`.


**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

N4 is an experimental 1024-bit block cipher and a small set of SIV-style AEAD
modes built on it. This tree is the polished N4 snapshot: one CLI, a slow
Python reference, a full spec, and the in-house tests and attack notes. It is
not a finished, reviewed cipher, and it is not a substitute for AES-GCM-SIV,
age, or libsodium.

## Honest verdict

In-house attacks on the 16-round N4 block function found no full-round break.
Known-answer tests, an identity harness (7,684 checks), and a timing-leak
check on the combined build all passed. There is **no completed independent
external review**, and none of that is a proof of security. Treat this as a
lab cipher with music theming, not as something to protect real secrets.

## Quick start

The user-facing command is `octavo-n4`. `n3file` is a compatibility alias for
the same binary, so older scripts keep working. **Deprecated:** the `n3file`
alias and the lab tool name `n3aead` are kept (unchanged) for old scripts, but
new scripts should call `octavo-n4`. N5, the lead version of this repository, lives in
[`../n5/`](../n5/) with its own `octavo-n5` binary and no aliases. N4 stays here, frozen,
for existing N4 files (N5 cannot read them).

```bash
export PATH="/home/box/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH"
export RUSTFLAGS="-D warnings"

# Library only (default rust build; lab benches are behind --features lab)
cargo build --release --manifest-path rust/Cargo.toml

# CLI
cargo build --release --manifest-path cli/Cargo.toml

# The CLI binary is cli/target/release/octavo-n4
# (or $CARGO_TARGET_DIR/release/octavo-n4 if you set that variable).
BIN=cli/target/release/octavo-n4
$BIN keygen -o my.key
$BIN seal -k my.key --ad "label" -o file.n4f file.bin
$BIN open -k my.key --ad "label" -o file.bin file.n4f

# Streaming 0x22 (no 1 GiB cap; good for large files)
$BIN seal -k my.key --format 0x22 --ad "label" -o file.n4s file.bin

# Display-only song from a sealed file (does not change the cipher)
$BIN music --blob file.n4f --wav song.wav
# or: python3 python/n4_music.py --blob file.n4f --wav song.wav
```

Exit codes: 0 ok; 1 rejected or failed; 2 usage error. `open` publishes the
output file only after every check passes. For SN4F, `-o -` needs
`--stdout-unverified-tail` and may already have written a verified prefix if a
later chunk fails. The 0x22 path withholds plaintext until the whole blob
verifies.

`tools/verify.sh` builds debug and release with `-D warnings`, runs the Rust
tests, CLI tests, Python KATs, music tests, and the 7,684-check identity
harness. See `appready_verification/` for a captured run.

N4 cannot open N2 or N3 files. Decrypt the old version, check the plaintext,
seal with a **fresh** N4 seed and nonce, check the round-trip, then delete
intermediates carefully. Do not reuse the public N2 demo seed or an N2 32/64-byte
app key. See [MIGRATION.md](MIGRATION.md) for the older N2 → N3 notes.

## Performance (n4-v1.1.0 speed build)

Output is byte-identical to n4-v1.0.0 (commit `376ac7c`): same blobs, same files, same
KATs. Only scheduling, I/O and the POLYVAL kernel changed. CLI end to end on one 8-core
AVX-512/GFNI box, including writing and fsyncing the output file; paired back-to-back runs,
2 cycles x 5-run medians (full logs in `docs/history/speed_lab2_results/`):

| CLI operation | v1.0.0 | v1.1.0 (256 MiB) | v1.1.0 (1 GiB) |
|---|---|---|---|
| seal, SN4F (default) | ~300 MiB/s | ~585 MiB/s (+91%) | ~630 MiB/s (+101%) |
| open, SN4F | ~290-350 MiB/s | ~580 MiB/s (+102%) | ~650 MiB/s (+87%) |
| seal, `--format 0x22` | ~240-275 MiB/s | ~720 MiB/s (+200%) | ~760 MiB/s (+188%) |
| open, 0x22 | ~280-340 MiB/s | ~730 MiB/s (+235%) | ~850 MiB/s (+159%) |

What changed:
- **All cores busy.** One worker pool per file (`rust/src/pipe.rs`); the main thread reads and
  writes in order while workers seal/open chunks. At most a fixed number of chunks are in
  flight, so memory stays flat (0x22 at 1 GiB: about 7-9 MB peak RSS).
- **Background writeback.** A helper thread asks the kernel to start writing each finished
  8 MiB of the private temp file, so the final fsync is short. Durability is unchanged: the
  file is still fsynced before it is published.
- **Fewer copies.** Unbuffered file input and a 64 KiB output buffer, so chunk-sized
  records go straight to and from the file.
- **Wide POLYVAL** for 0x1E/0x22 (`rust/src/polyval_wide.rs`): AVX-512 VPCLMULQDQ 16 blocks
  per step, AVX2 8, PCLMUL 4, else the RustCrypto `polyval` crate. 64 KiB on one core:
  22.3 GB/s vs 2.1 GB/s for the crate. 0x1C (PMAC) does not use POLYVAL.

Tried and rejected (no gain): fused S2+tie pass, mmap input, inline writeback hints.
Numbers are from one machine; expect different absolute speeds elsewhere.

## What it is

- **Block cipher.** 128-byte blocks, 1024-bit seed, 16-byte nonce, 16 rounds
  over GF(2^8) with reduction polynomial `0x1F5`. The state is 16 faces × 8
  beats (a “staff”). Each round is:
  `g ^= rk; S; chord; bridges; triplets; bow; SM; cross; S2; tie`.
  The key schedule uses sponge prefix `SN4C/` and format byte `0x24`. The
  S-box has a closed form that the constant-time backends evaluate without
  secret-indexed tables.
- **AEAD 0x1C (default for files).** PMAC-SIV over the N4 block cipher. Blob
  prefix `SN4C/` || `0x1C`. This is what SN4F uses, one chunk at a time.
- **AEAD 0x1E.** POLYVAL-SIV (lab mode, same 54-byte overhead).
- **AEAD 0x22.** Segmented POLYVAL-SIV-SEG2, for multi-core and large files.
  `octavo-n4 seal --format 0x22` streams with no 1 GiB cap. The in-memory crate
  API still has that cap. The CLI does **not** call the provisional streaming
  opener, which can leak unverified later-segment plaintext.
- **SN4F v1.** The default file container: a 26-byte header and chunk records
  of tag || ciphertext, each chunk a 0x1C seal. Bound to the header, the user
  AD, the chunk index, and a last-chunk flag.

The public demo seed passes the weak-seed *structure* check but is public:
`seal` refuses it unless you pass `--allow-demo-seed`.

## CLI commands

| Command | What it does |
|---|---|
| `octavo-n4 keygen -o KEY` | Write a new 1024-bit seed (256 hex digits, mode 0600). Refuses to overwrite. |
| `octavo-n4 check-key -k KEY` | Check a key file against the weak-seed rule (never prints the key). |
| `octavo-n4 seal -k KEY [-o OUT] [IN]` | Encrypt. Default SN4F; `--format 0x22` for a streaming 0x22 blob. |
| `octavo-n4 open -k KEY -o OUT [IN]` | Decrypt and verify. Auto-detects SN4F or 0x22. Refuses N3-era files. |
| `octavo-n4 policy` | Print the weak-seed policy. |
| `octavo-n4 music --blob FILE [--wav X] [--midi X] [--sid X]` | Display-only song from a sealed blob. |
| `n3file …` | The same binary, under the old name. Deprecated; use `octavo-n4`. |

## Python reference

`python/octavo_n4.py` is a slow, independent implementation of the **block
function**. `python/test_octavo_n4.py` checks it against
`vectors/n4mix_vectors.json` and, via `tools/aead_ref_n4.py`, the 0x1C vectors
in `vectors/aead_n4mix_vectors.txt`. It does not implement 0x1E or 0x22; those
KATs live in the Rust tests. This code is for checking, not for speed or for
real secrets.

```bash
python3 python/test_octavo_n4.py
```

## Documents

| Path | What |
|---|---|
| [SPEC.md](SPEC.md) | Full, self-contained N4 specification |
| [SECURITY.md](SECURITY.md) | Threat model, limits, nonce misuse, streaming caveats |
| [ATTACKS.md](ATTACKS.md) | In-house attack and timing-check results |
| [LINER_NOTES.md](LINER_NOTES.md) | Music theme (display only) |
| [cli/FORMAT.md](cli/FORMAT.md) | SN4F and 0x22 on-wire layouts |
| [docs/AEAD_ARGUMENT.md](docs/AEAD_ARGUMENT.md) | Security argument for the 0x22 composition |
| [docs/history/](docs/history/) | Older lab reports (not the living spec) |

Historical design notes (`N4_MIX.md`, `N4_SBOX.md`, `SPEC_DELTA.md`,
[`spec/N4_SPEC.md`](spec/N4_SPEC.md) (the N3 design spec, renamed from `N3_SPEC.md` in the N5 cleanup), `DESIGN_NOTES.md`) record how N4 grew out of N3. If they
disagree with `SPEC.md`, the spec wins.

## What is here

| Path | What |
|---|---|
| `rust/` | N4 crate (library in the default build; lab bins behind `--features lab`) |
| `cli/` | `octavo-n4` / `n3file` |
| `python/` | Slow block-function reference and the music tool |
| `vectors/` | Known-answer tests |
| `tools/verify.sh` | App-ready verification script |
| `appready_verification/` | Captured output of that script |

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
