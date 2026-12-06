# N4 mix: the "tie" layer between S2 and the next S (octavo_n4_mix1)

**Changes outputs on purpose.** N4-mix ciphertexts, tags and blobs differ from N3 / N4-sbox.
Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.

Finding fixed: attacks_n3_hull1 F1 [Low]. `S2_r`, `xor rk_(r+1)` and `S_(r+1)` had no linear
layer between them, so they were one keyed byte permutation (fixed-key DP up to 18/256 = 2^-3.83,
linear LP up to 2^-2.95), and the sound byte-model bound's steady slope fell from 108 (18 boxes/round, not
sound once composite boxes are priced) to 57 bits per added round (N3). With the tie, N4's slope is 150 bits per added
round (25 boxes at 6 bits; 108 bits at one round). See [ATTACKS.md](ATTACKS.md).

## The change
Round is now: `xor rk; S; chord; bridges; triplets; bow; SM; cross; S2; tie` (all 16 rounds).
`tie` = the existing 8x8 Cauchy MDS chord matrix over GF(2^8)/0x1F5 applied along every staff
(the 8 beats of one face), i.e. the same map as the first half of chord. Decrypt applies the
inverse (chord_inv) before S2^-1.

Why this one:
- Branch number 9 (MDS; checked exhaustively for input weight 1 and 2 in
  `tie_branch_number_and_inverse`). One active S2 byte now feeds 8 S boxes of the next round.
- Orthogonal to `cross` (cross mixes the 16 faces of one beat, tie mixes the 8 beats of one face),
  so cross + S2 + tie spreads one byte to all 128.
- SAT byte model (same model as hull1) picked it over the alternatives:
  min active boxes R=2/R=3: staff-tie 43/68, faces-tie (8 faces per beat) 37/60, second cross 44/65
  (and cross costs twice as much).
- Constant time and cheap everywhere because it reuses existing, already audited kernels:
  reference = `Field::mat_vec_sel(ct=true)`, fallback (portable SWAR / AVX2 / AVX2+GFNI) =
  `tr8 + matvec<8> + tr8`, AVX-512+GFNI = `staff_fwd_x/z` (one block / 4-pack) and
  `slice64/32_faces` (sliced 64/32). Multiplication by public constants only, no tables indexed
  by data, no data-dependent branches.

## Version handling (simplest safe option: reject, no old-version path)
- Blob/KDF prefix `SPONGE_PREFIX` `SN3C/` -> `SN4C/` and key-schedule byte `FORMAT_BYTE` 0x1B -> 0x24.
  Every blob of every mode (0x1C, 0x1E, 0x1F, 0x21, 0x22) now starts `SN4C/`, and every KDF and
  key schedule is domain-separated from N3, so N3 and N4 keys never coincide.
- Per-mode format bytes are unchanged (0x22 is still "segmented POLYVAL-SIV v2", now under SN4C/).
- Any N3 blob is rejected cleanly as `BadPrefix` before any key use or decryption
  (`n3_prefixed_blobs_rejected_cleanly`; `threads_cross_check_with_original_binary` feeds real
  blobs from the N3 `n3aead` binary and checks the N3 binary also refuses N4 blobs).
  To read old N3 files, use an N3 build (octavo_n3_004 / octavo_n4_sbox1).
- Internal domain strings ("SN3C/AEAD-MAC", "SN3S3/AD", ...) were left as they are; they are
  already separated by the new prefix inside the KDFs.

## Files
- rust/src: lib.rs (tie in CT reference + lab table reference, prefix/format), fallback.rs,
  gfni.rs, gfni_slice.rs; tests n4_kat_tests.rs (new KATs, N3 KATs kept as must-differ,
  tie branch test, N3 rejection), aead_tests.rs, aead_pv_tests.rs, fallback_tests.rs;
  bin/n3dudect_sbox.rs (tie_ref, tie_ref_zero, tie_ref_inv, auto_block_dec).
- python/octavo_n4.py (independent reference), tools/gen_n4mix_vectors.py, tools/aead_ref_n4.py,
  vectors/n4mix_vectors.json, vectors/aead_n4mix_vectors.txt. All backends match the Python vectors.
- Not updated: python/octavo_n3.py, old vector files, spec/N3_SPEC.md (now spec/N4_SPEC.md), n3file/CLI wording (still N3).
