# N5 active-S-box bound (CP-SAT)

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

`bytemodel_cpsat_n5.py` is a copy of the N4 boundcheck script
(`/workspace/octavo_n4_boundcheck1/work/bytemodel_cpsat.py`, sha256 `28b9b26c...`),
not edited in place, with two changes for N5: the bow constraints are removed
(N5 has no bow) and the bridges come from the N5 schedule (`n5/python/octavo_n5.py`).
Model: truncated-differential byte model, MDS branch-number rules on chord (9),
shell bridges (mix2, 3), triplets (4), folded cross (17) and tie (9). Three S-box
layers per round (S, SM, S2), 128 active-or-not bytes. One key (`sha256("boundcheck0")`).

```bash
python3 n5/tools/bound/bytemodel_cpsat_n5.py R KEY SECONDS tie WORKERS [s1]
```

## Results (min active S-boxes found; bits = 6 per box)

SM4 has differential uniformity 4 and max |Walsh| 32 (DP and LP both 2^-6), and N5 uses
plain SM4 in all three layers, so each active S-box costs at most 6 bits.

| Rounds | Active S-boxes (best found) | Bits | N4 (same model, with bow relaxed) | Proof status |
|---|---|---|---|---|
| 1 | 18 | 108 | 18 | **exact**: S >= 1 and SM+S2 >= 17 (cross branch number); 18 is reached |
| 2 | 43 | 258 | 43 | feasible, not proven optimal (600 s) |
| 3 | 68 | 408 | 68 | feasible, not proven optimal (900 s, 4 workers; a 600 s / 2-worker run found 69) |
| 4 | 93 | 558 | 93 | feasible, not proven optimal (best 94 unhinted in 900 s; 93 with the search hint below) |

The pattern is the same as N4: 108 bits after one round, then +25 active S-boxes
(S 8 + SM 16 + S2 1) = **+150 bits per added round**; 18 + 25 (R-1) gives 43 / 68 / 93.
The R4 value 93 came from a run restricted to trails with exactly one active byte at
the input of round 1 (`s1`); such a trail is still a valid trail, so 93 is a valid
upper bound on the minimum, but the solver's own lower bound (59) is far below it.

**What this means.** CP-SAT did not prove optimality for R2-R4 (its lower bound `best_bound` was 0 in the
600 s runs, 39 for R3 and 40 for R4 in the 900 s runs, 59 for the hinted R4 run). Only R1 is exact (by
hand, see above). N4's own notes record the same: its CP-SAT re-run "reproduced 18 / 43 / 68 but could not
prove optimality", and its CaDiCaL runs proved the 1-3 round minima. N5's found values (18 / 43 / 68 / 93)
equal N4's; the 2-4 round values are therefore upper bounds on the true minimum found by search, not a new
proof for N5. The byte model is N4's with the relaxed bow removed (it never earned credit), but the
bridges here come from one N5 key, so the equality with N4 is a consistency check, not a derivation.
Extrapolated at the +150-bit slope to 16 rounds: about 150 x 16 - 42 = 2,358 bits, above the 1,024-bit block.

**What the bound does not cover.** Single-trail differential/linear bounds on a byte model
say nothing about integral, cube, algebraic, differential-linear or related-key attacks,
or the schedule. Removing the bow removes something that was never bounded; it does not
add proven strength. No outside cryptanalyst has reviewed N5.

Raw solver outputs are in `results/` (file names give rounds, time cap and workers).
