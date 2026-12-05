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
reported minimum active S-boxes 18 / 43 / 68 / 93 / 118 over 1–5 rounds.

Every active S-box is priced at 6 bits. The keyed S-boxes are affine wraps of
SM4, so they have SM4's spectra exactly: differential uniformity 4 (DP ≤ 2^-6)
and maximum linear correlation 2^-3 (LP ≤ 2^-6). Re-measured on SM4 and 288
keyed boxes (S, S2 and SM over 6 keys × 16 rounds): all gave DDT max 4,
max |Walsh| 32 and algebraic degree 7. That gives 108 / 258 / 408 / 558 / 708
bits for 1–5 rounds:

- **108 bits after one round** (18 active S-boxes), then a steady slope of
  25 active S-boxes = **150 bits per additional round** (S 8 + SM 16 + S2 1),
  about 150·R − 42 bits over R rounds. "About 150 bits per round" in earlier
  text meant this added-per-round slope, not the one-round value.
- A stricter face-super-box count prices each face's S2 + S as max(#S2, #S).
  It gives 24 units per additional round = **144 bits per additional round**
  (about 144·R − 36) and passes 1,024 bits at round 8.
- Extrapolated to 16 rounds: about 2,360 bits (flat count) or 2,270 bits
  (super-box count). A bound that uses only the branch numbers (cross 17,
  tie 9) by hand gives at least 17·R + 1 active S-boxes, about 1,640 bits at
  16 rounds. All of these are above the 1,024-bit block size.

What these numbers are not. They are single-trail bounds on a byte-level
model in which the bow (the add-and-rotate step) is relaxed to "may cancel":
the bow earns no credit and is not itself bounded. They say nothing about
integral, cube, algebraic, differential-linear or related-key attacks, and the
bow's own security has only been tested empirically (to about one round). The
linear figures follow by duality (the transposed chord, tie and cross layers
keep branch numbers 9 / 9 / 17, checked on weight-1 inputs); the linear SAT
model was not solved separately. The 1-round minimum of 18 is exact in the
model (S ≥ 1, and SM + S2 ≥ 17 from the cross branch number), and the repo's
CaDiCaL runs proved the 1–3 round minima; an independent CP-SAT re-run
reproduced 18 / 43 / 68 but could not prove optimality. No outside
cryptanalyst has reviewed any of this.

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
