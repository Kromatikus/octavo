# octavo_n4_003 — N4 speed build freeze (n4-v1.1.0)

**Date:** Sunday, November 29, 2026, about 6:00 PM ET (America/New_York)
**Path:** `/workspace/octavo_n4_003` (read-only after freeze)
**Source:** `/workspace/octavo_n4_speed2/variants/combined1`, which started as `git archive 376ac7c n3/`
(the pushed n4-v1.0.0 tree). Frozen `octavo_n4_001`, `octavo_n4_002`, older work folders and
the pushed repo clones were not modified. Local box only: no git push, no posting, no CloudAgent.
The previous snapshot note (002) is in `docs/history/SNAPSHOT_n4_002.md`.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## What changed vs n4-v1.0.0 (`376ac7c`)

Cipher, AEAD and file outputs are **byte-identical**. Speed only:
- `rust/src/pipe.rs`: bounded, ordered worker pool used by the CLI (SN4F) and the 0x22 streaming seal/open.
- `cli/src/fsio.rs`, `cli/src/app.rs`: helper-thread writeback of the private temp output (fsync before
  publish unchanged), unbuffered file input, 64 KiB output buffer.
- `rust/src/polyval_wide.rs`: AVX-512 / AVX2 VPCLMULQDQ and PCLMUL POLYVAL with aggregated reduction;
  RustCrypto `polyval` fallback. Lab-only knob `OCTAVO_PV_KIND` (only with `--features lab`).
- Lab bench `rust/src/bin/n4speed2.rs` (`--features lab`), tools in `tools/speed_lab2/`, results in
  `docs/history/speed_lab2_results/`, notes in `CHANGES_n4-v1.1.0.md`, README "Performance", SECURITY.md.
- No runtime environment knobs were added to the default build (pre-existing `OCTAVO_N3_BACKEND`
  and `OCTAVO_N4_ROOT` are unchanged).

## Verification (copy in `/workspace/octavo_n4_003_verify`, `tools/verify.sh`, RUSTFLAGS=-D warnings)

- VERIFY OK; zero `warning:` lines in debug and release build logs.
- Rust lib tests 134 passed / 1 ignored (bench); CLI cargo tests incl. 0x22 streaming KATs ok;
  `cli_test.sh` 93/0 for `n3file` and `octavo-n4`; music tests ok; Python reference 42/0.
- Identity: `n4speedcheck 24 16` checked=7684 mismatches=0.
- Golden CLI outputs vs n4-v1.0.0: 360/360 identical (SN4F 65536/4096/128 and 0x22 32K/64K/256K,
  1/3/8 threads, fixed test nonce).
- `appready_verification/SUMMARY.txt` is the summary from that verify run.

## Speed (8-core AVX-512/GFNI box, CLI incl. fsync, paired 2 cycles x 5)

256 MiB: SN4F seal +91% (~585 MiB/s), open +102% (~580); 0x22 seal +200% (~720), open +235% (~730).
1 GiB: SN4F seal +101% (~630), open +87% (~650); 0x22 seal +188% (~760), open +159% (~850).
0x22 peak RSS at 1 GiB about 7-9 MB.

## Timing check (see SECURITY.md)

AVX-512 POLYVAL kernel 64 KiB |t| <= 2.21; AVX2/PCLMUL forced 64 KiB |t| 1.41-3.28. 4 KiB runs were
noise-limited on this VM (every kernel, including the unchanged v1.0.0 build, sometimes exceeded 4.5).
Timing on real non-AVX-512 CPUs was not measured.

## Manifest

`MANIFEST.sha256` lists the SHA-256 of every file in this snapshot except `MANIFEST.sha256` and
`SNAPSHOT.md`. Check with: `cd /workspace/octavo_n4_003 && sha256sum -c MANIFEST.sha256`.

Files in manifest: 208. SHA-256 of MANIFEST.sha256: `114fdf35568869d9b9fdc33e0663c7a36a8ac6283a7186e7f504ec5f3148fbed`.
