# octavo_n4_002 — polished N4 freeze

**Date:** Sunday, November 29, 2026, 2:09 PM ET (America/New_York)  
**Path:** `/workspace/octavo_n4_002`  
**Source:** `/workspace/octavo_n4_polish1`, itself a copy of `/workspace/octavo_n4_stream1`
(combined N4 plus streaming 0x22). Frozen `/workspace/octavo_n4_001` and older
work folders were not modified. Local box only: no git push, no posting, no
CloudAgent.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

## What this freeze contains

The cipher's block and AEAD outputs are byte-identical to `octavo_n4_001`.
This snapshot adds user-facing polish and the streaming 0x22 path:

- M1 fix (N3-era SN3F/ / SN3C/ refused with a clear format error), already
  in the 001 line and kept
- Review fixes (SM d=0 checks, n3file/octavo-n4 `--format 0x22`, MDS /
  invariant / super-box probes, AEAD argument, 0x22 KATs)
- Speed wins: leaner chord multiplies and idle-lane overlap
  (AVX-512 128-block +11.1%, AEAD T1 +4.0%, portable AEAD T1 +10.8% versus
  `octavo_n4_001`, measured in `octavo_n4_combined1`)
- Streaming 0x22 in the CLI: no 1 GiB cap, all-or-nothing open, byte-identical
  to the in-memory sealer; 5 GiB checks in `octavo_n4_stream1`
- Music tool accepts N4 blobs (SN4C/ 0x1C / 0x1E / 0x22 and SN4F/)
- Single CLI `octavo-n4` (`n3file` is a compatibility alias), with
  keygen, check-key, seal, open, policy, and music
- Docs in one place: `SPEC.md`, `README.md`, `SECURITY.md`, `LINER_NOTES.md`,
  `ATTACKS.md`; older lab reports in `docs/history/`
- Slow Python block reference `python/octavo_n4.py` plus `test_octavo_n4.py`
- Packaging: `LICENSE` (MIT), `pyproject.toml`, `tools/verify.sh`,
  `appready_verification/`
- Lab / bench / probe binaries gated behind the rust crate's `lab` feature;
  the default rust build is the library only

KDF labels and wire constants that still say `SN3` (for example
`SN3F/nonce`, `SN3C/AEAD-MAC`, `SEG3-KDF`) were left unchanged so outputs
stay identical.

## Identity

`n4speedcheck 24 16`: 7,684 checks, 0 mismatches (all supported backends
versus the constant-time reference, batches of 3/64/128, decrypt
round-trip, plus a 200-block+ 0x1C AEAD seal). Official KATs, including
`vectors/aead_pvseg22_kats.txt`, match. Streaming 0x22 seal output matches
the in-memory sealer (CLI cargo tests).

## Tests (rustc 1.100.0, RUSTFLAGS=-D warnings, zero build warnings)

Recorded in `appready_verification/` on this source tree, 2:03–2:07 PM ET:

- rust default: 131 lib + 6 integration (`n4_attack_regress`) + 1 doctest
- rust `--features lab`: 133 lib + 6 integration + 1 doctest
- CLI cargo tests: 8 format + 11 seg22
- `cli_test.sh`: 93 passed on `n3file` and 93 passed on `octavo-n4`
- music: 30,634 checks; N4 vector 0 is
  `E5 G4 E5 G4- C4 G5 G5 D4- E4 A5- E5- A5- E5 A5 E5 E5-`
- Python reference: 42 checks, 0 failed (block KATs + 0x1C AEAD reference)

## Speeds (from earlier labs; not re-benchmarked at freeze time)

From `octavo_n4_combined1` versus frozen `octavo_n4_001`, paired medians:

- AVX-512, 128-block encrypt: 239.00 → 265.44 MB/s (**+11.1%**)
- AVX-512 AEAD, 4 MiB, one thread: 111.31 → 115.73 MB/s (**+4.0%**)
- portable AEAD, 4 MiB, one thread: 0.94 → 1.04 MB/s (**+10.8%**)

From `octavo_n4_stream1`, 5 GiB patterned file, `-j 8 --chunk-size 65536`
(includes disk I/O; peak RSS about 9–11 MiB):

- 0x22 seal 222.3 MB/s (10.7 MiB RSS); open 272.4 MB/s (9.0 MiB)
- SN4F / 0x1C seal 390.7 MB/s (11.0 MiB); open 400.8 MB/s (11.5 MiB)

## Timing check (from `octavo_n4_ct002`, cipher unchanged)

dudect on an idle machine, 20 s per target, flag if uncropped |t| > 4.5.
Maximum uncropped |t| on the constant-time targets was **1.585** (portable
decrypt). All under 4.5. The leaky control flagged as expected.

## Honest line

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
