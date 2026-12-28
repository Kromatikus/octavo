# Changelog

Facts below are taken from the existing repository docs. This is not a complete
list of every historical revision; the N2 history remains in
[archive/n2/README.md](archive/n2/README.md).

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## n6-v1.1.2 — Windows CLI randomness and housekeeping

- **Windows CLI randomness:** `octavo-n6` filled random nonces and `SN6P` salts by
  reading `/dev/urandom`, so on Windows random-nonce `enc`, passphrase `enc` and
  `hear` without `--nonce-hex` failed. On Windows the CLI now calls
  `BCryptGenRandom` (system-preferred RNG) through a direct `bcrypt` declaration,
  with no new dependency; Unix still reads `/dev/urandom` unchanged. A buffer
  longer than `u32::MAX` bytes is refused, and a non-zero `NTSTATUS` is reported
  as an error. Other operating systems now fail at compile time instead of
  returning an unfilled buffer. Output format, wire format and frozen KATs are
  unchanged.
- **Housekeeping:** `n6/Cargo.toml` declares `rust-version = "1.89"` (the README
  minimum); `n6/README.md` says 56/56 tests instead of 55/55; the duplicate
  `"aes"` is removed from two `target_feature` attributes in `n6/src/arm.rs`;
  `n6/verify.sh` also runs `cargo test --release --all-targets --features mini`
  and `cargo check --no-default-features` (plain and `--features mini`), and its
  pinned lab toolchain `PATH` entry is only used when that directory exists.
  This changelog gains the missing `n6-v1.1.0` and `n6-v1.1.1` entries.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## n6-v1.1.1 — Octavo Mini speed-ups

- **100% wire-compatible** with earlier N6 releases: output is byte-identical and
  the wire format and frozen KATs are unchanged.
- **8-block round-outer batching (Octavo Mini):** each round's key material is
  derived once per batch of up to 8 blocks, and Mini CTR uses an 8-block (1 KiB)
  keystream buffer. Mini `seal`/`open` are about 1.5–1.8× faster on 1–16 KiB
  packets than in `n6-v1.1.0`.
- **Hoisted `EN` sub-key:** Mini `open` derives the `EN` sub-key once per call
  instead of once per 8 KiB tile.
- **256-byte portable POLYVAL nibble table:** a 16 × 128-bit 4-bit table, built
  with shifts and XORs and zeroized on drop. Standalone portable POLYVAL is about
  1.85× faster; `Polyval` grows from 33 B to 296 B. Applies to the portable
  backend in every build, not only `mini`.
- **Crate version:** `octavo-n6` is `1.1.1`.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## n6-v1.1.0 — `no_std` support and Octavo Mini low-RAM mode

- **`no_std` support:** the N6 core builds without `std`
  (`--no-default-features`); `std` stays the default, and there are no API, wire
  format or KAT changes.
- **Octavo Mini:** an opt-in `mini` feature (first named `compact`, renamed before
  release) for small microcontrollers. `N6Key` stores only the key, nonce and a
  small schedule tail and regenerates per-round material on the fly; `N6Aead`
  stores only the 32-byte master key and re-derives its sub-keys per operation.
  Only the portable backend is compiled. Byte-identical output, zero external
  dependencies, and it also works with the default `std` build.
- **Size:** stored `N6Aead` drops from 38,064 B to 32 B and `N6Key` from
  12,688 B to 448 B.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## n6-v1.0.2 — Turbo N6 v2 (wire-compatible speedups, `--key-env` / `--key-file`)

- **100% wire-compatible** with `n6-v1.0.0` and `n6-v1.0.1`: `SN6C`, `SN6F`,
  `SN6P`, `hear` and `hear --sid` outputs are byte-identical, and files cross-decrypt
  between the versions.
- **Faster parallel `SN6F`:** reusable pre-allocated wave buffers and 1 MiB I/O
  buffers. 8-thread `SN6F` on a 64 MiB payload went from about 800 / 767 MiB/s to
  **4,144 / 3,909 MiB/s** (enc / dec) on AVX-512, and from about 757 / 761 MiB/s to
  **2,594 / 2,510 MiB/s** on AVX2+AES-NI.
- **Faster single-thread AVX-512:** four 1024-bit blocks processed in lockstep on
  ZMM registers, direct ZMM CTR-XOR, and an 8 KiB L1-tiled fused decrypt + POLYVAL
  pass. 1-thread `SN6C` on 16 MiB: **1,720 / 1,762 MiB/s** (peak 1,856).
- **Key hygiene:** `octavo-n6 enc`, `dec` and `hear` accept `--key-env VAR`
  (64 hex digits in an environment variable) and `--key-file PATH` (raw 32 bytes
  or 64 hex digits), so a raw key need not appear on the command line. Temporary
  key buffers are zeroized, and giving more than one key source is an error.
- **Playground:** `playground/server.py` now passes raw N6 keys to `octavo-n6`
  through `--key-env OCTAVO_N6_KEY` in the child process environment only, never
  on the command line, for `enc`, `dec`, `hear` and `hear --sid`.
  `playground/test_app.py` adds a check for this.
- **Tests:** 55/55 on x86_64 (debug and release), 49/49 under ARM64 QEMU, including
  the new `n6/tests/turbo_and_keys.rs`.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## Unreleased — N6 v2 becomes the primary version

- **New: N6 v2** in [`n6/`](n6/), now the primary Octavo version. A new 1024-bit,
  16-round Treble/Bass counterpoint core with a per-block CRC32C + SplitMix64
  fluidity phase and a SHA-256 key schedule; `SN6C` POLYVAL-SIV AEAD, `SN6F`
  chunked streaming with optional parallel processing (`--threads N`, byte-identical
  to single-threaded output), and an `SN6P` RFC 7914 `scrypt` passphrase envelope.
  Zero external dependencies; four byte-identical core backends (AVX-512,
  AVX2+AES-NI, ARM64 NEON+AES+PMULL+CRC32, portable). CLI `octavo-n6` with
  `enc`, `dec`, `bench`, `selftest`, `hear` (fluid audio WAV) and `hear --sid`
  (C64 SID chiptune WAV).
- **Verification:** `n6/verify.sh` runs x86_64 debug and release tests, `cargo doc`,
  an ARM64 cross-compile with QEMU tests, and CLI smoke checks, all with
  `-D warnings`. Two packaging-only differences from the lab copy: the demo WAV
  goes to the script's temp directory, and `n6/.gitignore` ignores `target/`,
  `*.wav` and `*.log`. No source or test change.
- **N5 kept intact as legacy** (`n5/`, tag `n5-v1.0.1`), along with frozen N4 and
  archived N2. N6 and N5 refuse each other's files; there is no converter.
- **Docs:** root `README.md` puts N6 v2 first and moves N5 into a Legacy section;
  `SPEC.md`, `SECURITY.md`, `ATTACKS.md` and `CONTRIBUTING.md` index pages mention N6.
- **Polish (after `n6-v1.0.0`):** the README Quick Start no longer hard-codes the
  lab's Linux toolchain path and notes that N6 needs Rust 1.89+ (AVX-512
  intrinsics; tested on 1.100). The `playground/` now supports
  N6 v2 as its default tab (`SN6F`, `SN6C`, `SN6P` seal/open, `hear` fluid audio
  and `hear --sid` C64 SID chiptune), with N5, N4, N2 and AES-GCM-SIV unchanged.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## Unreleased — N5 polish (playground N5 Hear, doc warnings)

- **Playground: N5 Hear.** The N5 tab now shows a **Hear key (N5)** box, like the
  N2 one. It calls `octavo-n5 hear` on the N5 seed, plays the key earworm and the
  note names, and offers WAV, MIDI, C64 `.sid` and rendered SID WAV downloads
  (files named `octavo-n5-earworm.*`), all byte-identical to the command line.
  `POST /api/hear` with `engine=n5` takes the 128-byte seed; the seed goes to a
  0600 temp key file in a private temp directory that is deleted before the
  request returns. Missing, wrong-length, non-hex and weak seeds are refused.
  `/api/info` now reports N5 `music: true` with a `music_note`. Still
  localhost-only. `playground/test_app.py` goes from 35 to 36 checks: the old
  "N5 hear is refused" check is replaced by two N5 Hear checks.
- **Docs: `cargo doc -D warnings` for N5.** Math-notation brackets in doc
  comments (`[x]`, `[j]`, `[c]`, `[i]`, `[0]`, `[1]`, `[INV]`, `[0:16]`) were read
  as intra-doc links. They are now escaped with backslashes in `n5/rust/src/`
  (`iso.rs`, `gfni_benes.rs`, `key_ct.rs`, `benes_soft.rs`, `fallback.rs`,
  `polyval_wide.rs`; these are private items, so they only failed with
  `--document-private-items`) and in `n5/cli/src/policy.rs` (public, failed the
  plain `cargo doc -D warnings`). Comment text only: no code, behaviour or
  output change. The same kind of warning remains in the frozen `n4/` and
  `archive/n2/` trees, which were left untouched.
- **Playground display fix:** `.flip-row { display: flex }` and `.bar { display: flex }`
  overrode the browser's `[hidden] { display: none }`, so the N4 format dropdown
  showed on the N5 tab (and the N5 format dropdown on the N4 tab, and both on N2
  and Vetted), and the empty section bars showed before anything was sealed. Added
  `[hidden] { display: none !important; }`; each format dropdown now shows only on
  its own engine tab, and the bars appear only after sealing. One new
  `playground/test_app.py` check (37 total).

- **Tag:** a local annotated tag `n5-v1.0.1` marks this polished N5. The
  existing `n5-v1.0.0` tag points at `1319f77`, before the dead-code cleanup,
  the Field-table cache and `octavo-n5 hear`.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## Unreleased — N5 becomes the lead version

- **`octavo-n5 hear` (key earworm) ported from N2** into `n5/cli/` (`src/earworm.rs`,
  `src/sid.rs`, the `hear` subcommand; no new dependencies, `n5/rust/`, `n4/`, vectors and
  the Python reference untouched). Same options as N2 (`--wav`, `--midi`, `--program`, `--sid`,
  `--sid-wav`, `--force`). The tune is SHA-256(`"Octavo N5 earworm v1"` ‖ seed), so a key sounds
  different in N5 than in N2 (which hashed `key_sig(seed)` under `"Octavo earworm v1"`); PSID
  title `Octavo N5 key earworm`, author `octavo-n5 hear --sid`. The tune is not the key. The
  optional sidplayfp cross-check test was not ported (it needs N2's Python helper). New tests:
  10 CLI cargo tests (30 total) and 20 `cli_test.sh` checks (130 total).

- **N5 is now the lead version on `main`.** `README.md`, `SPEC.md`, `SECURITY.md`,
  `CONTRIBUTING.md` and the N5 docs say so. N4 is kept alongside it, frozen and
  still supported through `octavo-n4`; N2 stays archived in `archive/n2/`.
  **N5 cannot read N4 files** (it refuses them with a clear error), and N4
  refuses N5 files; there is no converter. N5 has had no outside review, and its
  active-S-box bounds past one round are solver results, not proofs.
- **Playground covers N5** (new default tab): text and file seal/open for SN5F
  (default, 0x2E chunks, `.n5f`) and 0x32 streaming (`.n5s`), 1-bit-flip and
  header views, N4 and N5 reject each other's blobs with a specific message,
  `/api/keygen` returns `n5_seed`, N5 has no Hear (no `music`), and the Check tab
  has an N5 suite of 18 published vectors (6 block, 6 0x2E, 6 0x32; Python
  reference). `OCTAVO_N5_BIN` overrides the CLI path. `playground/test_app.py` goes
  from 27 to 35 checks; the 27 existing checks are unchanged.
- **Stale links fixed** in the archived N2 docs (`archive/n2/{README,SECURITY,SPEC,
  ATTACKS,LINER_NOTES}.md`: `n4/…` and `playground/…` now resolve from
  `archive/n2/`) and in older CHANGELOG entries (`rust/` and `analysis/` now point
  into `archive/n2/`). Every relative link in every tracked markdown file now
  resolves.
- **N4 unchanged**: no N4 code, vectors, formats or outputs changed; the only N4
  edits are docs wording (this status note in `n4/README.md`).

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## Unreleased — n5-trim (N5 trim, built on a branch)

- **New: N5** in [`n5/`](n5/). A trimmed N4: same 16 rounds, 1024-bit block and
  linear layers (chord, shell bridges, triplets, folded cross, tie), but plain
  fixed SM4 S-boxes instead of keyed affine wraps, **no bow** (it earned no credit
  in the bound and was not itself bounded), and a key schedule that draws only a
  round key and bridge tags per round plus whitening. Block domain `SN5C/` +
  `0x25`.
- One SIV mode, **0x2E POLYVAL-SIV**, plus streaming **0x32**; PMAC-SIV is dropped.
  File container `SN5F/` v1 over 0x2E. New CLI binary `octavo-n5` (no aliases, no
  `music`); it refuses N4 and N3 files with a clear "use octavo-n4" error.
- New Python reference, KATs (6 block, 6 0x2E, 6 0x32), roundtrip/attack/CLI tests,
  `n5/tools/verify.sh`, the CP-SAT bound rerun (`n5/tools/bound/`) and an N4-vs-N5
  bench (`n5/tools/bench_n4_vs_n5/`). See [n5/README.md](n5/README.md).
- **N4 unchanged**: no N4 code, vectors or formats changed; outputs are byte-identical.
  Docs only: `n4/spec/N3_SPEC.md` renamed to `n4/spec/N4_SPEC.md` (links fixed), and
  the `n3file` / `n3aead` aliases are marked deprecated (still shipped).
- **Legacy N2 moved to [`archive/n2/`](archive/n2/)** with `git mv` (`sneak_n2.py`,
  `octavo.py`, the `rust/` CLI and its tests, score, analysis, and the N2-era root
  docs). N2 is no longer part of the default verification; run
  `archive/n2/run_n2_tests.sh` (565 checks still pass). The playground now loads N2
  from `archive/n2/`. New short root `README.md`, `SPEC.md`, `SECURITY.md` and
  `ATTACKS.md` index the versions.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## Unreleased — docs: N4 active-S-box bound wording

- Docs only; no code, test, vector or output changes. Corrected how the N4
  active-S-box bound is stated: 108 bits after one round, then +150 bits per
  added round (25 active S-boxes at 6 bits each), not "150 bits per round";
  super-box count 144 per added round. Added what the bound does not cover (the
  bow, non-trail attacks, linear by duality, no outside review), a
  bias-versus-correlation note for the S-box LAT, and N2-era labels on older
  trail-search figures in `README.md`, `LINER_NOTES.md`, `SPEC.md` and
  `n4/spec/N3_SPEC.md` (now [`n4/spec/N4_SPEC.md`](n4/spec/N4_SPEC.md)).

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## Unreleased — n4-v1.1.1 (folder rename)

- Moved N4 sources from `n3/` to [`n4/`](n4/). No cipher, format, CLI, or output
  changes. Older tags (`n4-v1.0.0`, `n4-v1.1.0`) still point at `n3/`.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## 2026-11-29 — n4-v1.1.0 (N4 speed build)

- **N4 is about 2x to 2.9x faster in the CLI, with byte-identical output.** Every
  blob and file matches n4-v1.0.0: all test vectors, the 7,684-case identity check,
  and 360 saved CLI outputs (SN4F and 0x22, several chunk sizes and thread counts).
  The tree under [`n4/`](n4/) is now the speed build, frozen as `octavo_n4_003`.
- The CLI and the 0x22 streaming path now keep all cores busy with one worker pool
  per file, with a fixed cap on chunks in flight, so memory stays flat. Before, each
  batch was read, encrypted and written one after another, using about half the cores.
- Output files are written back to disk in the background while encryption runs; the
  file is still fsynced before it appears. File input is unbuffered, and the output
  buffer is 64 KiB.
- POLYVAL (0x1E and 0x22) uses wide carry-less multiply kernels (AVX-512, AVX2 or
  PCLMUL) with the RustCrypto crate as fallback: about 10x faster on its own.
- On the lab machine (8 cores, AVX-512, 1 GiB file, including fsync): SN4F seal about
  630 MiB/s (+101%), open about 650 MiB/s (+87%); 0x22 seal about 760 MiB/s (+188%),
  open about 850 MiB/s (+159%). Details in [n4/README.md](n4/README.md) and
  [n4/CHANGES_n4-v1.1.0.md](n4/CHANGES_n4-v1.1.0.md).
- [n4/SECURITY.md](n4/SECURITY.md) lists the POLYVAL kernel timing results. The 64 KiB
  runs were clean. The 4 KiB runs were noisy on the lab VM, flagging the unchanged
  v1.0.0 build just as often. Timing on CPUs without AVX-512 was not measured.
- Tried and dropped: a fused S-box + tie pass, memory-mapped input, and inline
  writeback hints (no gain).

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## 2026-11-29

- **N4 is now the primary version** of Octavo in this repository. The N4 tree
  (frozen as `octavo_n4_002`) replaces the previous contents of [`n4/`](n4/) (then named `n3/`).
  The previous N3 snapshot remains in git history at commit `a1b378a` and in
  the frozen `octavo_n3_004` snapshot. N4 cannot open N2 or N3 files.
- N4 adds a single `octavo-n4` CLI (`n3file` is a compatibility alias) with
  `keygen`, `check-key`, `seal` (default SN4F over 0x1C, or `--format 0x22`
  streaming with no 1 GiB cap), `open`, `policy`, and `music`. A slow Python
  reference matches the block and 0x1C test vectors. Docs: [n4/SPEC.md](n4/SPEC.md),
  [n4/README.md](n4/README.md), [n4/SECURITY.md](n4/SECURITY.md),
  [n4/ATTACKS.md](n4/ATTACKS.md), [n4/LINER_NOTES.md](n4/LINER_NOTES.md).
- Speed: leaner chord multiplies and idle-lane overlap. On the lab machine the
  combined build was about 11% faster on AVX-512 (128 blocks) and about 11%
  faster on the portable AEAD path versus the first N4 freeze, winning back
  most of the tie-mix cost. Cipher output is byte-identical to `octavo_n4_001`
  (7,684 identity checks). A timing-leak check on the combined build was clean.
- The playground now defaults to N4 (SN4F or 0x22 streaming, plus Hear from a
  sealed file). The N3 tab and N3 004 vector suite were removed, since the N3
  code is no longer in the tree; leftover `SN3C/` / `SN3F/` files are rejected
  with a clear error. Legacy N2 and vetted AES-GCM-SIV still work.
- README.md now leads with N4. N2 (`sneak_n2.py`, `octavo.py`, and the
  [`rust/`](archive/n2/rust/) `octavo` CLI) is described as legacy but still available.
  No N2 cipher, format, or sneak-staff picture was changed.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## 2026-11-25

- N3 Hear now renders three voices in WAV, MIDI and SID: the original 16-note
  melody (notes text unchanged), plus a slow pentatonic bass and a quieter
  harmony line, all derived from the sealed 0x1C blob. Display only — the N3
  cipher, 0x1C format, and vectors are unchanged.
- N3 Hear gained `--style ultima`: an original 3-voice piece in the calmer
  title/loading spirit of 1980s Ultima III/IV (plucked 8th-note lead, slow
  modal pads, measured bass, 70–90 bpm). It does not copy any Ultima tune.
  `--style castle` is an original bouncy major-key arcade piece in the
  spirit of early-1980s Universal games (bright square lead, oom-pah bass,
  short stabs, 140–170 bpm). It does not copy the Mr. Do's Castle tune or
  any public-domain melody that game quoted. Default `--style earworm` is
  unchanged. The playground Hear blob (N3) button offers the choice.

## 2026-11-24

- Added a local localhost playground under [`playground/`](playground/) for
  trying **N2** (still the default), experimental **N3**, and a vetted
  AES-256-GCM-SIV path (text, files, and published test vectors). It binds to
  `127.0.0.1` only and does not write keys to disk automatically.
- N3 Hear: `n4/python/n3_music.py` renders WAV, MIDI and SID from a sealed
  0x1C blob by reusing N2's earworm renderer. Display only — the N3 cipher,
  format, and vectors are unchanged. The playground Hear button works for N3
  blobs too.
- No N2 or N3 cipher code or formats were changed. See
  [playground/README.md](playground/README.md).

## 2026-11-23

- Added the experimental N3 lab snapshot (`octavo_n3_004`) under `n3/` (now [`n4/`](n4/))
  (block format `SN3C/` 0x1B, authenticated format `SN3C/` 0x1C, N3-PMAC-SIV).
  **N2 remains the default** (`sneak_n2.py`, `octavo.py`, [`rust/`](archive/n2/rust/)).
  No existing N2 code or formats were changed.
- N3 is a new cipher and a new blob format. It does not open N2 v6 / v7 / v9
  (`SN2`) data, and N2 does not open N3 data. Existing users who want to try N3
  must re-encrypt: decrypt with N2, verify, seal with `n3aead`, verify the
  round-trip. See [n4/MIGRATION.md](n4/MIGRATION.md) and `n4/migrate.py`.
- Recommend a **fresh** 1024-bit N3 seed. Do not reuse the public N2 demo seed
  or an N2 app key (32/64-byte HKDF input).
- Known limits: no external review of N3; lab CLI `n3aead` takes the seed as
  command-line hex; no MIDI/score in this snapshot.

## 2026-11-22

- Published a byte-compatible [Rust port](archive/n2/rust/) and the `octavo` CLI in
  `rust/` on GitHub (commit `afa6659`), including `hear --midi` and
  `hear --sid` / `--sid-wav` (C64 SID). The cipher and formats are unchanged
  versus `sneak_n2.py` SHA-256 `19181bc1…e71eee`.
- In-house dudect timing tests: no evidence of a leak in the data path, tag
  compares, streaming open, or the VPSLLVW bow rotation; expected flags for
  key-schedule rejection sampling, valid-vs-tampered early exit, and a known
  many-key cache effect on `gfni-simd`. See [rust/dudect/REPORT.md](archive/n2/rust/dudect/REPORT.md).
- Fresh-clone fixes: test scripts and Python cross-compat use this
  repository's `sneak_n2.py` (or `$OCTAVO_PY_DIR`) instead of a machine-local
  path; `tools/run_all.sh` checks the committed `diff_random.json` fixture
  instead of rewriting it; README build steps work without `--offline`.

## 2026-11-21

- Independent checker in `independent_check/`, written from [SPEC.md](SPEC.md)
  alone, rebuilds all 79 score-v11 vectors and the 6 app vectors. Cipher unchanged.
- In-house reduced-round tests and automated trail search reports in
  [analysis/](archive/n2/analysis/). Cipher unchanged.

## 2026-11-15

- Live Python revision **rehearsal-honest2** (current). Fixes from the
  in-house rehearsal-honest attack (L1, L2, I1–I6). No ciphertext change:
  v6, v7 and v9 blobs, `key_sig` and `rehearsal_sig` are byte-identical to
  the previous revision. Score version 11 (79 vectors unchanged; header adds
  published SHAs for `etudes.py` and `generate_score.py`).
- App-ready `octavo.py` wrappers (`seal` / `open_`, 32- or 64-byte keys via
  HKDF-SHA512), `pip install .` as `octavo-demo` 0.1.0. Cipher unchanged.

Earlier Python revisions (rehearsal-honest back through packaging, beat and
bow work, and so on) are recorded in the README revision history.
