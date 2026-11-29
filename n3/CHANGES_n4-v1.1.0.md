# n4-v1.1.0 — N4 speed build (2026-11-29)

Changelog-ready notes. Output is byte-identical to n4-v1.0.0 (`376ac7c`): all KATs,
vectors, the 7,684-case identity check and 360 saved CLI outputs (SN4F and 0x22, three
chunk sizes each, 1/3/8 threads) match.

- CLI and 0x22 streaming: one persistent worker pool per file with ordered, bounded
  in-flight chunks (`rust/src/pipe.rs`), replacing per-batch thread spawns and serial
  read -> compute -> write. Memory stays flat.
- CLI output: helper-thread writeback (`sync_file_range`) of the private temp file;
  fsync before publish unchanged. Unbuffered file input, 64 KiB output buffer.
- 0x1E/0x22: wide POLYVAL kernels (AVX-512 / AVX2 VPCLMULQDQ, PCLMUL) with runtime
  detection and the RustCrypto crate as fallback.
- Lab only (`--features lab`): `OCTAVO_PV_KIND=crate|clmul|avx2` forces a POLYVAL kernel;
  new bench `n4speed2`.
- CLI speed on an 8-core AVX-512 box (1 GiB, incl. fsync): SN4F seal +101%, open +87%;
  0x22 seal +188%, open +159%. See README "Performance".
- SECURITY.md: POLYVAL kernel timing results, including the noisy 4 KiB dudect runs, and
  the fact that timing on non-AVX-512 CPUs was not measured.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
