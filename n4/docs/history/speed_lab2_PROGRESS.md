# N4 speed lab 2 (octavo_n4_speed2)
Started Sun Nov 29 2026 (ET). Source: git archive of commit 376ac7c `n3/` from
/workspace/octavo_n4_push1/postpush_clone (read-only use) -> src_n4/ (untouched baseline copy).
Backup tarball: baseline_backup/n3_376ac7c.tar. Variants live in separate copies under variants/.
Installed linux-perf (apt) for profiling.

## Steps
- [x] 0 setup folder + copy
- [x] 1 baseline build + profile (toolchain: env.sh -> rust 1.100; system 1.85 cannot build AVX-512 intrinsics)
  Baseline bins: bins/baseline/. Golden CLI outputs: results/golden_baseline.txt (360 lines, tools/golden.sh).
  Bench harness: tools/clibench.py (A/A noise on 256 MiB about +-8%, fsync-dominated).
  Profile (results/profile, perf 6.12): 256 MiB SN4F seal 0.76 s @393% CPU (of 800%); to stdout 0.52 s @521%.
   fsync in publish = 0.14-0.23 s (20-30% of wall). Cipher kernels ~75% of SN4F cycles
   (crypt_slice64 46%, trip_bow 27%, ctr glue 7%), PMAC feed 1.7%.
   0x22 seal 1.08 s @230%: cipher ~45%, POLYVAL (crate, 1 block/step) 5%, open 9.5%; scrub_stack 3%;
   page-fault/zeroing from fresh vec! per batch ~10%. Serial read->compute->write per batch,
   threads spawned per batch (1-2 MiB), no I/O/compute overlap.
   n4speed baseline: batch-128 258 MB/s/core, aead-4MiB T1 117, T8 704 MB/s.
- [x] 2 V1 wide POLYVAL tag pass (variants/v1_polyval, rust/src/polyval_wide.rs; bins/v1)
  Kernels AVX-512 16 blk/step, AVX2 8, PCLMUL 4, crate fallback; unit test vs crate all kinds: ok.
  Microbench 64 KiB 1 core: crate 2060 MB/s, PCLMUL 8018, AVX2 13362, AVX-512 22261.
  Golden CLI 360/360 identical (also with OCTAVO_PV_KIND=crate). n4speedcheck 7684/0.
  Lib bench (results/libbench_v1_v3.txt): x22 seal T1 +13.0% [+10.3..+15.7], open T1 +6.9% [+0.5..+13.4];
  T8 seal +12.2%, open +8.4%. 0x1C unaffected (PMAC path has no POLYVAL). CLI alone: noise (I/O-bound).
- [x] 3 V2 CLI multi-core / I/O overlap (variants/v2_pipeline; rust/src/pipe.rs; io.rs + cli format.rs use it)
  Golden 360/360 identical. Compute-only (seal -> /dev/null, 256 MiB): SN4F 0.60 -> 0.37 s (CPU 484% -> 730%),
  0x22 0.77 -> 0.27 s (296% -> 618%). CLI 256 MiB vs base (results/bench_v2_v4_256.txt):
  seal sn4f +30.2% [+26.6..+33.7], open sn4f +42.5% [+31.8..+53.1], seal 0x22 +83.8% [+81.5..+86.2],
  open 0x22 +68.0% [+67.2..+68.8]. Remaining limit: page-cache write + final fsync (~0.25 s).
- [x] 4 V3 fused S2+tie  -> REJECTED (rerun results/libbench_v3_rerun.txt, 3 cycles: v3a enc64 +0.1% [-4.0..+3.4],
  dec64 -1.8%; v3b enc64 +2.1% [+1.2..+5.1], dec64 +0.5% [0..+2.4], AEAD metrics -5..+3% i.e. noise) (variants/v3_fused; v3a = S2+tie, feature v3b = also next rk+S / white)
  n4speedcheck 7684/0 for both. First lib bench: enc64 v3a -2.6% [-7.1..+1.9], v3b +1.6% [+0.6..+2.7];
  dec64 v3a -4.4%, v3b -0.7%. Re-run T1-only before deciding (cycle 2 was perturbed by a build).
- [x] 5 V4 I/O (variants/v4_io; stack1 = V2+V1+V4 knobs incl. OCTAVO_LAB_WB=2 helper-thread writeback)
  Golden identical for direct/mmap/wb/outbuf. On baseline (serial) all knobs ~noise, inline wb -13% seal.
  On V2 (results/bench_stack_knobs_256.txt): wb2 (helper thread sync_file_range) +35..46% all four ops;
  direct input +3/+4% seal, ~0 open; mmap ~0 (reject: no gain + SIGBUS risk on truncation);
  outbuf 64K +4.5/+6.8% sn4f, -1.2% open 0x22; inline wb1 -3..-9% (reject). V1 at CLI level: noise.
- [x] 6 combined (variants/combined1 = V1 + V2 + V4 helper-thread writeback + unbuffered file input;
  OCTAVO_LAB_OUTBUF knob kept for one A/B) -> build, golden, bench 256M/1G, verify.sh, dudect, cleanup
  6a [x] combined1 built (rust lab + cli, RUSTFLAGS=-D warnings, zero warnings); bins/combined1; golden 360/360 identical.
     (an interrupted 3-cycle bench was killed; rerun below with 2 cycles)
  6b [x] CLI 256 MiB, 2 cycles x 5 (results/bench_combined_256.txt) vs base: combined1 seal sn4f +98.3% [+82.5..+114.2],
     open sn4f +79.5%, seal 0x22 +138.3%, open 0x22 +149.4%; with 64 KiB outbuf: +92.3/+87.0/+161.4/+173.7%.
     -> 64 KiB file-output buffer made the default (OUT_BUF in app.rs); rebuilt, golden 360/360 identical.
  6c [x] CLI 1 GiB, 2 cycles x 5 (results/bench_combined_1g.txt) vs base: seal sn4f +101.1% [+78.6..+123.6],
     open sn4f +87.2% [+86.3..+88.0], seal 0x22 +187.6% [+175.2..+200.0], open 0x22 +159.3% [+150.1..+168.6].
  6d [x] RSS (/usr/bin/time maxRSS): combined1 1 GiB seal/open sn4f 13.0/13.3 MB, 0x22 7.4/9.3 MB
     (baseline 11.1/11.5 and 8.8/7.4 MB; 256 MiB v2 0x22 8.7/9.5 MB; 0x22 from stdin 7.2 MB) -> constant, bounded.
  6e [x] verify.sh in variants/combined1 -> VERIFY OK (results/verify_combined1.log; appready_verification/SUMMARY.txt):
     rust lib tests 134 pass/1 ignored (lab 136), cli cargo tests ok, cli_test.sh 93/0 x2, music ok, python ref 42/0,
     n4speedcheck 7684/0, zero warnings (RUSTFLAGS=-D warnings, debug+release).
  6f [x] dudect n3dudect_pv 0x1E (new POLYVAL kernel, AVX-512 selected), 20 s each, 1 thread pinned
     (results/dudect_combined1_pv.txt): seal 4 KiB |t|=0.80, seal 64 KiB 2.21, open 4 KiB 1.35, open 64 KiB 2.19 (< 4.5: no evidence of leak).
     AVX2/PCLMUL kernels: unit-tested equal to the crate, not dudect-timed (not selected on this CPU).
  6g [x] Deleted big test data in data/ (p256, p1g, ciphertexts, outputs; ~6 GB). Kept data/k, golden_in/ (small).
     Build targets (~1.3 GB, rebuildable) left in variants/*/.

## DONE (step 6 complete). Adopted: V1 wide POLYVAL, V2 pipeline, V4 helper-thread writeback +
## unbuffered file input + 64 KiB output buffer. Rejected: V3 fused S2+tie, mmap, inline writeback.
Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.

## Follow-up (push prep, OHLO approved "Do all the above")
- [x] F0 combined1 final tidy: OCTAVO_PV_KIND gated behind `--features lab` (crate|clmul|avx2), OCTAVO_LAB_OUTBUF
  removed (64 KiB OUT_BUF hardcoded). Rebuilt, zero warnings, golden 360/360 (results/golden_combined1_final.txt).
- [x] A1 final 256 MiB paired bench, 2x5 (results/bench_combined_final_256.txt), combined1_final vs pushed build:
  seal sn4f +91.4% [+83.0..+99.7] (~585 MiB/s), open sn4f +101.6% [+97.0..+106.2] (~578),
  seal 0x22 +199.8% [+187.3..+212.3] (~720), open 0x22 +234.9% [+172.4..+297.5] (~728; base had one slow cycle 164 MiB/s).
- [x] A2 dudect 0x1E with OCTAVO_PV_KIND=avx2/clmul (results/dudect_pv_kinds_*.txt):
  first pass 64 KiB: avx2 seal 3.28 open 2.16, clmul seal 1.47 open 1.41 (all < 4.5).
  4 KiB first pass flagged (avx2 11.04/8.04, clmul 8.46/13.12) -> controls + 3 repeats incl. the PUSHED build
  (old polyval crate): pushed also flags (open 7.59, 13.01), default AVX-512 flags (6.84, 10.45, earlier 7.11),
  avx2 ranges 1.17..17.16, clmul 1.07..8.21; same kernel swings from <2 to >8 between repeats; mean gaps
  ~2-5 cycles of ~107k. Verdict: 4 KiB 0x1E harness is noise-limited on this VM; no kernel-specific signal
  (the unchanged pushed build flags just as often). Not a clean pass; documented as such.
  Timing on real non-AVX-512 CPUs not measured.
