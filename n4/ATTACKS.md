# In-house attacks and checks on Octavo N4

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

This is a summary of work already done on N4, not a new attack and not an
external review. The cipher in this tree is byte-identical to the frozen
`octavo_n4_001` block and AEAD outputs (tie mix, `SN4C/`, format `0x24`).
Later work added tests, a streaming 0x22 path, docs, and speed of the same
function.

## Why the tie mix is there (`attacks_n4_mix1`)

Before the tie layer, `S2_r`, the next round key, and `S_{r+1}` formed one
keyed byte permutation (finding F1 in the earlier hull work). The sound
byte-model bound dropped from about 108 to 57 bits per round. N4 puts the
existing 8×8 Cauchy chord matrix along every staff after S2, so one active
S2 byte feeds eight S-boxes of the next round. The SAT byte model then
reported minimum active S-boxes 18 / 43 / 68 / 93 / 118 over 1–5 rounds
(about 150 bits per round; a stricter face-super-box count is 144 bits per
round and passes 1,024 bits by round 8).

## Review probes (`octavo_n4_review1`)

Re-run against this cipher (outputs unchanged):

- **SM distinctness.** When the mid-round S-box would collide with S or S2,
  the schedule XORs the output bias with the smallest `d ∈ {0,1,2,3}` that
  makes it distinct. `d = 0` is never chosen on a real collision. Exhaustive
  checks on that tweak, plus 64 live keys × 16 rounds, were all pairwise
  distinct.
- **MDS.** Every square minor of the 8×8 chord/tie matrix is nonsingular
  (branch number 9). The 16×16 cross is the published Cauchy matrix with
  `x = 0..15`, `y = 16..31`; every checked minor was nonsingular, and the
  Cauchy theorem says it is MDS (branch 17).
- **Invariants.** Keyed N4 S-boxes: 0 of 3,072 degree-≤4 invariants, 0 of
  384 degree-≤5. Tie/chord staff quadratic forms: dimension 0 of 224. Cross:
  dimension 0 of 448. Mid-round-1 integral and an 8-dimensional subspace
  both die by the end of round 1 / at the bow.
- **Differential-linear, worst key.** 64 keys, 2^18 pairs. After the bow in
  round 1, one delta showed a weak-key tail (max z ≈ 19.7). At the end of
  the same round, after the tie, the same delta was random-like (max z ≈
  5.6). No distinguisher reached a full round.
- **Face super-box hull.** S2 → tie → next S on one face, 122,400 cases: max
  exact DP 2^-53.98, clustering at most 1.014. The earlier bound stands.
- **0x22 in the CLI.** 335 tampered, truncated, or extended files were
  rejected, with no plaintext released. (The later streaming work kept that
  all-or-nothing rule on large files, including a 5 GiB tamper suite.)

## Timing check (`octavo_n4_ct002`)

dudect on an idle machine, pinned to one core, 20 seconds per target, flag
if uncropped |t| > 4.5. Combined-build paths:

| target | uncropped t | verdict |
|---|---|---|
| AVX-512 enc / dec, 64-block batches | 0.993 / 1.251 | no evidence |
| AVX-512 enc / dec, 128-block batches | 0.199 / 1.067 | no evidence |
| portable enc / dec | −1.162 / 1.585 | no evidence |
| S-box / inverse S-box (crop ≤ p100) | −0.840 / −0.920 | ok |
| leaky control | −631.4 (max \|t\| ~ 3.6e4) | flagged, as expected |

Maximum uncropped |t| on the constant-time targets was **1.585** (portable
decrypt). All under 4.5. The leaky control lit up, so the harness was
working. This is one run on one box, not a proof.

## What this does not show

A full 16-round break was not found, and the tests we ran did not fail. That
is not an independent review, not a proof, and not a reason to use N4 for
real secrets.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
