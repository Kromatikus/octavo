# Octavo specification (legacy N2)

The primary cipher in this repository is now **N4**. Its specification is
[n4/SPEC.md](../../n4/SPEC.md). The rest of this file is the specification of the
legacy N2 cipher (`sneak_n2.py` / [`rust/`](rust/)).

## Current live revision — rehearsal-honest2 (2026-11-15, not frozen)

Rehearsal-honest2 fixes every finding of the in-house attack on
rehearsal-honest (`/workspace/attacks_octavo_honest/REPORT.md`: L1, L2
and I1–I6). **No ciphertext changed:** v6, v7 and v9 blobs are byte-identical, `key_sig`
(`340dc1e062502bb13462a94ba490c3dc`) and `rehearsal_sig`
(`07172e74d02a04a42ea0a51b8e69cbf1`) did not move, and all 79 vectors are
byte-identical. The score is now **version 11**: the 79 vectors are unchanged and
the header adds published SHAs for `etudes.py` and `generate_score.py`. Still homemade,
**not for real secrets** (use AES-GCM-SIV, age or libsodium). This revision has
not been attacked yet.

- **L1, import check false rejects.** `_check_module_bindings` now checks only the
  names bound by top-level import statements, so `__builtins__` (present under
  PyPy and whenever the file runs as `__main__`) is not treated as a binding
  change. The C-builtin identity checks (`hashlib.shake_256` and the rest) run
  only on CPython (`platform.python_implementation()`). `python3 sneak_n2.py`,
  `python3 -m sneak_n2`, `runpy`, and PyPy 3.11 all import and run.
- **L2, `--check-sha` typo footgun.** `score/generate_score.py` uses argparse.
  Regeneration requires an explicit `--write`. Unknown arguments (including
  typo flags such as `--check_sha`) exit 2 without writing. `--check-sha` never
  writes, even if `--write` is also passed.
- **I1.** The `_check_module_bindings` docstring now says it catches a rebinding
  that is in place when the check runs. `keygen` and `save_seed` re-run the
  binding check on each call, so a rebinding appended after the import checks
  is refused when a key is made or written.
- **I2.** The score publishes `etudes_sha256` and `generate_score_sha256`.
  `--check-sha` verifies `sneak_n2.py`, `etudes.py` and `generate_score.py`.
- **I3.** `.gitattributes` sets `*.py eol=lf` and treats `score/vectors.json`
  and `score/nondemo-test-seed.txt` as `-text`, so a Windows checkout keeps
  the published bytes (a CRLF conversion of `sneak_n2.py` would fail the SHA
  check).
- **I4.** `load_seed` also warns on a group-writable ancestor without the
  sticky bit (0775/0770). A sticky group-writable ancestor (1770/1775) does
  not warn, same rule as a sticky `/tmp`.
- **I5.** `save_seed` runs the same folder and ancestor checks as `load_seed`
  and warns (`SeedWarning`) if the destination is unsafe; the file is still
  written.
- **I6.** `workers > 1` falls back to `__loader__.get_source()` when the `.py`
  path cannot be opened (zip installs). A sourceless `.pyc-only` install still
  has no source, so `workers > 1` stays unavailable there.
- **Identifiers.** sneak_n2.py SHA-256 `19181bc1623115c075dc5dee25edec388f5413466777d47b7f19fa66d1e71eee`; `EXPECTED_MIX_SHA256` `1fafb4adc1cae574a1158fc19695b5a7c354e405666278ab5f66444122f8f34a`
  (was `2bc45b77…`), core `9b8ac067676c92f2150d897c7ea9fa1021952ee6c728269ba9bdecf6a4b1efb1` (was `e48c6878…`); `EXPECTED_REHEARSAL_SHA256`
  `44ad0a4a2eb86b7b98ff147ecf0374552e16bd9fe031fbe32b6b7ed0b1f67737` (was `8987bf9f…`), core `636d48eea97eb29449fbd0270d41d75826d6b9cab6a743e19e5cbb3a8319da72` (was `0d6d9122…`);
  `EXPECTED_SEED_POLICY_SHA256` `0fc482e65533814588ade098f6c8d5e68693aca76e6a1232f76466b5e609cd5e` (unchanged). Only the core halves
  of `KEY_SIG_PIN` / `REHEARSAL_SIG_PIN` were re-pinned. `REVISION` =
  "rehearsal-honest2".
- **Docs (2026-11-21).** The consolidated *Implementer's reference* below states every live wire-level
  detail (bit orders, rejection rule, shuffle and rotation directions, signatures, v6/v7/v9 layouts, score inputs).
- Tests: 544/544 passed, 27 skipped (about 13 min, 11:17–11:30 AM ET; `honest2_verification/test_run_final.txt`). Pre-change backup:
  `/workspace/sneak_n2_backups_rebuilt/pre_honest2/`. Work: `/workspace/honest2_work/`.

## Implementer's reference (2026-11-21, docs only)

This section consolidates the **live** wire-level definitions in one place. It is a documentation fix only: no code, constant, vector or ciphertext changed (`sneak_n2.py` SHA-256 is still `19181bc1…`). Every statement below was confirmed by an independent from-scratch implementation written from this spec (`/workspace/independent_check/`, `python3 run_check.py`), which rebuilds all **79** score-v11 vectors byte for byte, opens them, and opens the 3 `score/app_vectors.json` blobs. Where an older section below disagrees, **this section wins**; those older statements are now marked "[Superseded — see Implementer's reference]". Still homemade, **not for real secrets** (use AES-GCM-SIV, age or libsodium).

### R1. StaffSponge, signatures, seed-only keys

- `StaffSponge(dom, k, nonce).take(n)` = the first n bytes of `SHA-256(b"SN2/" ‖ dom ‖ ctr ‖ k ‖ nonce)` for ctr = 0, 1, 2, …, with **ctr a 4-byte big-endian** integer. `nonce` may have any length.
- `key_sig(k) = StaffSponge(b"G", k, KS).take(16)`, where KS is the 32-byte signature half of `KEY_SIG_PIN`: `fe93996970ecd92693b5f8f43ffb2cad5e96867f258a38b12637f1014b12b4c6`.
- `rehearsal_sig(k) = StaffSponge(b"H", k, RS).take(16)`, where RS is the signature half of `REHEARSAL_SIG_PIN`: `a21cf6e768a88cc21b4698b54426cf2d1527936f101f783862a609efa8bbad45`.
- Check values: demo seed `340dc1e0…` / `07172e74…`; non-demo test seed `399f98cf…` / `4bc90949…`.
- `clef = StaffSponge(b"C", k, 16 zero bytes).take(16)`; `K_commit = StaffSponge(b"U", k, 16 zero bytes).take(32)`; `mac_key = StaffSponge(b"M", k, nonce).take(32)`.
- `encode_ad(ad) = uint64be(len(ad)) ‖ ad`; `encode_block(m) = bytes([len(m)]) ‖ m ‖ zeros` (128 bytes, len ≤ 127).

### R2. Key schedule `Schedule(k, nonce)`

One byte stream `StaffSponge(b"K", k, nonce)`, consumed strictly in this order. For r = 0..15:
1. `rk_r`: 128 bytes.
2. `A1`: take 8 bytes as 8 rows; if the GF(2) rank is not 8, discard them and take 8 more, until invertible. Then `A2` the same way.
3. `b1`, `b2`: one byte each (b1 first).
4. `SH[0..15]`: 16 draws of `randint(8)`. `SV[0..7]`: 8 draws of `randint(16)`.
5. `σ_0 … σ_15`: 16 Fisher–Yates permutations of 8 (face 0 first). Then `bridge`: one Fisher–Yates permutation of 64.
6. `A3`, `A4` (as in step 2), `b3`, `b4`.

After round 15: `white` = the next 128 bytes.

- **Matrix · byte:** output bit i (bit 0 = least significant) = parity(`row_i AND x`), where `row_i` is the i-th byte drawn. So row i gives output bit i, and row bit j multiplies input bit j.
- **Keyed S-boxes:** `S(x) = A2·SM4[A1·x ⊕ b1] ⊕ b2` and `S2(x) = A4·SM4[A3·x ⊕ b3] ⊕ b4`, with SI and SI2 their table inverses.
- **`randint(n)` (uniform in [0, n)):** take one byte b. Reject it and take another if b ≥ 256 − (256 mod n); otherwise return b mod n. For n = 8, 16 and 64 nothing is ever rejected.
- **Fisher–Yates:** start from the identity list p = [0, …, n−1]. For i = n−1 down to 1: j = randint(i+1), then swap p[i] and p[j].

### R3. Grid and layers

- **Grid:** block byte `8f + t` is face f, beat t. Faces 0–7 are the inner shell and faces 8–15 the outer shell.
- **Field:** GF(2^8) with polynomial 0x1F5.
- **mix2 (live, everywhere):** `mix2(u,v) = (u ⊕ v, u ⊕ 2⊗v)` in that field. Inverse: `v = 3⁻¹⊗(a ⊕ b)`, `u = a ⊕ v`. The butterfly, the shell bridges, the four cross layers and the Latin pair all use this field mix2. **No live layer uses the mod-256 mix2** `(u+v, u+2v)`.
- **Weave:**
  1. Rotate each face **left** by `SH[f]`: `new[f][t] = old[f][(t + SH[f]) mod 8]`.
  2. Then rotate each beat column: `new[f][t] = old[(f − SV[t]) mod 16][t]`. Face f's byte moves to face f + SV[t].
- **Butterfly:** layers m = 1, 2, 4 in that order. In each layer, for each i with `i & m = 0`, apply `(u, v) = (g[f][σ_f[i]], g[f][σ_f[i|m]])` ← mix2(u, v).
- **Bridges:** inner cell c is block byte c, for c = 0..63. Its partner is block byte `64 + bridge[c]`. In **even** rounds (round 0 included) u = the inner cell and v = the outer cell. In **odd** rounds u = the outer cell and v = the inner cell.
- **Bars (per staff, in order):**
  1. B0 on (0,1) is the keyed Latin pair `x = u ⊕ v`, `y = u ⊕ 2⊗v`, `u' = S_r[x]`, `v' = S2_r[y]`.
  2. Then B1 (1,2) `((1,1),(1,2))`, M2 (2,3) `((3,5),(1,2))`, B2 (3,4) `((1,3),(1,4))`, M3 (4,5) `((5,2),(2,1))`, B3 (5,6) `((2,1),(1,1))` and B4 (6,7) `((3,1),(2,1))`. Each maps `(a⊗u ⊕ b⊗v, c⊗u ⊕ d⊗v)` in the field.
- **Triplets:** T0..T5 in ascending order (§11 matrices), over Z/256.
- **Bow:** the 7 strokes and pressure views of the beat-0 rotation section, applied in order, each reading the current pressure byte.
- **Odd restack:** the Latin pair (with S_r, S2_r) on (0,1), (2,3), (4,5), (6,7).
- **Cross:** four layers in order: opposite, radial, adjacent, bridge. Each mixes every listed staff pair (a, b), a < b, at every beat t = 0..7 with `(g[a][t], g[b][t])` ← mix2.

### R4. Exact round order (live)

```
round r (r = 0 .. R-1):
  g ^= rk_r ; g = S_r[g] ; weave(SH_r, SV_r) ; butterfly(σ_r) ; bridges(bridge_r, r)
  bars(S_r, S2_r) ; triplets ; bow ; odd_restack(S_r, S2_r) ; cross
  g = S2_r[g]
  bars(S_r, S2_r) ; triplets ; bow ; odd_restack(S_r, S2_r) ; cross      # encore
after the last round:  g ^= white
```

R = 16 for live formats. An R-round étude uses rounds 0..R−1 of the full 16-round schedule and then the same `white`. Decryption runs every step's inverse in reverse order.

### R5. Single block (v6) and étude block

- **Layout:** `ver ‖ SN2 ‖ pickup16 ‖ nonce16 ‖ commit32 ‖ ct128 ‖ tag32` (228 bytes).
- **Live nonce:** `SHA-256(clef ‖ pickup ‖ encode_block(m) ‖ encode_ad(ad))[:16]`.
- **Étude nonce:** `SHA-256(clef ‖ ver ‖ pickup ‖ encode_block(m) ‖ encode_ad(ad))[:16]`.
- **Commitment:** `commit = HMAC(K_commit, U ‖ ver ‖ SN2 ‖ pickup ‖ nonce ‖ encode_ad(ad))`.
- **Ciphertext:** `ct = E(encode_block(m))` under `Schedule(k, nonce)`.
- **Tag:** `tag = HMAC(mac_key, clef ‖ key_sig(k) ‖ ver ‖ SN2 ‖ pickup ‖ nonce ‖ commit ‖ ct ‖ encode_ad(ad))`.
- **Which key k:** live k = the seed. For an étude, k = `K_e = StaffSponge(b"E", seed, bytes([R]) ‖ 15 zero bytes).take(128)` for **everything**, including **`key_sig(K_e)`** in the tag (not key_sig(seed)).

### R6. Movements (v7) and étude movements

- **Layout:** `ver ‖ SN2 ‖ pickup16 ‖ nonce16 ‖ commit32 ‖ nmov32 ‖ (ct128 ‖ cadence32) × nmov ‖ coda32`.
- **Chunks:** the message is split into 127-byte chunks (the last may be shorter). The empty message is one empty chunk, so 1000 bytes give 8 movements and 128 bytes give 2.
- **Nonce:** `SHA-256(clef ‖ [ver, études only] ‖ pickup ‖ uint64be(len m) ‖ m ‖ encode_ad(ad))[:16]`.
- **Commitment:** `commit = HMAC(K_commit, U ‖ ver ‖ SN2 ‖ pickup ‖ nonce ‖ encode_ad(ad) ‖ nmov32)`.
- **Per movement i:** `index64` = uint64be(i). `final` is **one byte**: 0x01 on the last movement, 0x00 otherwise.
  - `theme_0 = StaffSponge(b"T", k, nonce).take(128)`.
  - `tweak_i = StaffSponge(b"W", k, SHA-256(b"SN2/I" ‖ nonce ‖ index64 ‖ final)[:16]).take(128)`.
  - `ct_i = E(encode_block(chunk_i) ⊕ theme_i ⊕ tweak_i)`, all movements under one `Schedule(k, nonce)`.
  - `theme_{i+1} = StaffSponge(b"T", k, SHA-256(b"SN2/T" ‖ theme_i ‖ ct_i ‖ index64 ‖ final)[:16]).take(128)`.
- **The commitment sits right after the nonce in both MACs:**
  - `cadence_i = HMAC(StaffSponge(b"D", k, nonce).take(32), clef ‖ key_sig(k) ‖ ver ‖ SN2 ‖ pickup ‖ nonce ‖ commit ‖ index64 ‖ final ‖ theme_i ‖ ct_i ‖ encode_ad(ad))`. Here theme_i is the theme used to encrypt movement i.
  - `coda = HMAC(StaffSponge(b"O", k, nonce).take(32), clef ‖ key_sig(k) ‖ ver ‖ SN2 ‖ pickup ‖ nonce ‖ commit ‖ nmov32 ‖ ct_0 ‖ … ‖ ct_{n−1} ‖ cadence_0 ‖ … ‖ cadence_{n−1} ‖ encode_ad(ad))`.

### R7. Rehearsal (v9)

- **Header:** `0x09 ‖ SN2 ‖ pickup16 ‖ nonce16 ‖ commit32 ‖ cs32`, where `cs32 = uint32be(chunk_size)`.
- **Commitment:** `commit = HMAC(K_commit, U ‖ 0x09 ‖ SN2 ‖ pickup ‖ nonce ‖ encode_ad(ad) ‖ cs32)`.
- **AD digest:** `ad_digest = SHA-256(b"SN2/A" ‖ encode_ad(ad))`.
- **Labels:** "sched‖9" and "chunk‖9" are the ASCII words `sched` and `chunk` followed by the raw byte **0x09**.
- **Schedule:** one per stream, `Schedule(seed, StaffSponge(b"R", seed, b"sched" ‖ 0x09 ‖ pickup ‖ nonce ‖ cs32 ‖ ad_digest).take(16))`, full 16 rounds.
- **Chunks:**
  - Every non-final chunk carries exactly chunk_size bytes, and the final chunk carries the remaining 0 … chunk_size−1 bytes. A message whose length is a multiple of chunk_size therefore ends with an empty final chunk.
  - The final chunk is padded `rest ‖ 0x80 ‖ zeros` to a multiple of 128.
- **Chunk i keys:** let `idx = uint64be(i)`, let `final8` = 0x01 on the final chunk and 0x00 otherwise, and let nb = (chunk bytes)/128.
  - `out = StaffSponge(b"R", seed, b"chunk" ‖ 0x09 ‖ pickup ‖ nonce ‖ cs32 ‖ idx ‖ final8 ‖ ad_digest).take(32 + 128·nb)`.
  - The chunk MAC key `K_i = out[0:32]`, and block b's tweak is `T_b = out[32+128b : 160+128b]`.
- **Blocks:** `C_b = E(P_b ⊕ T_b) ⊕ T_b`.
- **Tags:** `tag_i = HMAC(K_i, clef ‖ rehearsal_sig(seed) ‖ 0x09 ‖ SN2 ‖ pickup ‖ nonce ‖ commit ‖ cs32 ‖ idx ‖ final8 ‖ ad_digest ‖ tag_{i−1} ‖ ct_i)`, with tag_{−1} = 32 zero bytes. The score's `final_tag` is the last chunk's tag.

### R8. Score test messages

These are the plaintexts behind the score vectors that are recorded only as SHA-256 and length:
- `MSG_1 = b"A"`
- `MSG_127 = bytes(range(127))`
- `MV_128 = bytes(range(128))`
- `MV_1000 = bytes((3i + 1) mod 256 for i in 0..999)`
- `MV_4096 = bytes((7i + 13) mod 256 for i in 0..4095)` (movements and rehearsal-4096)
- `RH_70000 = bytes((11i + 5) mod 256 for i in 0..69999)`
- `hello world` = `b"hello world"`
- AD = `b"from:alice"`

`score/README.md` lists them too.

## Previous revision — rehearsal-honest (2026-11-15, not frozen; backup /workspace/sneak_n2_backups_rebuilt/pre_honest2/; attacked in `attacks_octavo_honest/`)

Rehearsal-honest fixes every finding of the in-house attack on
rehearsal-seedguard (`/workspace/attacks_octavo_seedguard/REPORT.md`: L1, L2
and I1–I6). It also says plainly what the import self-checks are: **they catch
mistakes and honest drift, not a determined editor of the file, so they are not a tamper guard.** The real
tamper check is comparing `sha256(sneak_n2.py)` with the `sneak_n2_sha256` in
the published score (`python3 score/generate_score.py --check-sha`) and with a
copy you trust (SECURITY.md, "The import self-checks are not a tamper guard").
**No ciphertext changed:** v6, v7 and v9 blobs are byte-identical, `key_sig`
(`340dc1e062502bb13462a94ba490c3dc`) and `rehearsal_sig`
(`07172e74d02a04a42ea0a51b8e69cbf1`) did not move, and all 79 score-version-10
vectors regenerate byte for byte (header identifiers only). Still homemade,
**not for real secrets** (use AES-GCM-SIV, age or libsodium). Attacked in
`/workspace/attacks_octavo_honest/` (0 high, 0 medium, 2 low, 6 info; no
cryptographic break); those findings are fixed in rehearsal-honest2.

- **L1, module rebinding.** Imported modules are now attested by name
  (`module:<name>` in every digest walk). A new core check,
  `_check_module_bindings`, runs inside `mix_description` at import. It
  requires each module global to be the very `sys.modules` object, and the
  bound module names to be exactly `_EXPECTED_MODULES`. It also requires
  `os.urandom`, `os.open`, `os.write`, `os.read`, `os.fsync`, `os.link`,
  `os.fstat`, `os.stat`, `os.unlink`, `os.fspath`, `hashlib.sha256`,
  `hashlib.shake_256` and `hmac.compare_digest` to be C builtins owned by a
  real module, and `hmac.new`, `hmac.digest` and `os.fsdecode` to be the stdlib
  functions. The attack's w01 tamper (with zero re-pins) and four variants are
  refused at import. `score/generate_score.py --check-sha` compares the file
  SHA with the score.
- **L2, subclass constants.** `_canon_data` matches exact built-in types by
  identity, so a subclass raises `TypeError`. The policy lint requires exact
  `int` / `tuple` / `frozenset` constants and checks their elements
  recursively (`_exact_constant`). The attack's w02 tamper (an `int` subclass
  renamed "int", zero re-pins) is refused at import.
- **I1.** Any exception from the policy becomes a fresh `ValueError` with no
  cause or context. Its message is "weak seed", or "weak seed: <reason>" when
  the reason has one of the known shapes (numbers only, never seed bytes).
- **I2 / I3.** The lint refuses `while`, `**`, `<<`, annotated assignments,
  argument and return annotations, and `match` (the policy's own annotations
  were removed). Nested `range` loops can still burn time; this is documented
  as a trusted-code denial of service.
- **I4.** `keygen()` makes one draw. If the policy rejects it, keygen raises
  `RuntimeError` instead of redrawing, so the excluded rule can't choose
  among draws.
- **I5.** `load_seed` caps the file at 16384 bytes, turns non-UTF-8 content
  into a plain `ValueError`, and warns on any world-writable ancestor folder
  without the sticky bit. A sticky one such as `/tmp` doesn't warn: other
  users can't rename or delete your entries in it.
- **I6.** `save_seed` accepts bytes paths, like `load_seed`.
- **Identifiers.** sneak_n2.py SHA-256 `476f8a8b1a4e924d302401e42d5914f882b5dfbc0ac961cc656902548f4496e3`; `EXPECTED_MIX_SHA256` `2bc45b7785ef96f5aeed181bb24180fa87bdfe9152e072570d056406dc6010a9`
  (was `e41a177c…`), core `e48c68782f5280a199f9a62b3f066d01ac2a53ac2c3d82d1d80fd353027c7dab` (was `43cd3014…`); `EXPECTED_REHEARSAL_SHA256`
  `8987bf9fd0129d440cdc90e26e7fe71a995bc76bf5b9dce7b531949bcbda2785` (was `40a58c01…`), core `0d6d9122ce920a2e31cf588a5dc3c2052f82a08a0bae61edc18e80717798d04b` (was `e4dc803c…`);
  `EXPECTED_SEED_POLICY_SHA256` `0fc482e65533814588ade098f6c8d5e68693aca76e6a1232f76466b5e609cd5e` (was `612ff6ce…`). Only the core halves
  of `KEY_SIG_PIN` / `REHEARSAL_SIG_PIN` were re-pinned. `REVISION` =
  "rehearsal-honest".
- Tests: 533/533 passed, 27 skipped (honest_verification/test_run_final.txt). The L1/L2 re-check is in `honest_verification/`.
  The picture was re-rendered. Pre-change backup:
  `/workspace/sneak_n2_backups_rebuilt/pre_seedguard2/`.

## Previous revision — rehearsal-seedguard (2026-11-15, not frozen; backup /workspace/sneak_n2_backups_rebuilt/pre_seedguard2/; attacked in `attacks_octavo_seedguard/`)

Rehearsal-seedguard fixes every finding of the in-house attack on
rehearsal-chainfix (`/workspace/attacks_octavo_chainfix/REPORT.md`: L1 and
I1–I6). **No ciphertext changed:** v6, v7 and v9 blobs are byte-identical to
rehearsal-chainfix, `key_sig` (demo seed `340dc1e062502bb13462a94ba490c3dc`)
and `rehearsal_sig` (demo seed `07172e74d02a04a42ea0a51b8e69cbf1`) did not
move, and all 79 score-version-10 vectors regenerate byte for byte (the score
stays version 10; only its header identifiers changed). Still homemade, **not
for real secrets** (use AES-GCM-SIV, age or libsodium). This revision has not
been attacked yet.

- **L1, excluded code could still change keys.** Only the accept/reject
  weak-seed rule (`_seed_policy_check`, `_weak_seed_reason`) is excluded from
  the cipher core now. `load_seed` (file read, hex parse, length check),
  `keygen`, `save_seed`, `_fsync_dir` and `SeedWarning` moved into the core, so
  every byte of a key is decided by code under the core digests. `_seed_bytes`
  builds the key (an immutable `_CheckedSeed`) **before** calling the policy and
  keeps it on the evaluation stack, where frame / `f_locals` writes cannot reach
  it. The policy gets its own immutable copy, and the new core gate
  `_policy_verdict` accepts only a `None` return; any other return value is a
  `RuntimeError`. The new core lint `_check_policy_purity` runs inside
  `mix_description` at every import and refuses policy source that names
  `sys`, frames, `globals`, `__import__`, imports, or any attribute outside a
  short allowlist. Re-check of the attack's tampers (`/workspace/chainfix2_work/`):
  T1 (frame write-through) is **refused at import**. T2 (`load_seed` weakens
  explicit-path keys) is **refused at import** (core attestation mismatch) when
  only the three non-core pins are re-pinned. If the core pins are re-pinned
  too, `key_sig`, `rehearsal_sig` and every score vector move. The docs and
  comments now say plainly that excluded code is trusted code: **a change to
  `EXPECTED_SEED_POLICY_SHA256` needs the same review as a change to the core
  pins.** The score already reads the non-demo seed through the explicit-path
  `load_seed`, and that path is core now, so no score line was added.
- **I1.** The `_CheckedSeed` shortcut also requires `len == 128` (and the exact
  type). A hand-built 3-byte or empty marker raises `ValueError`.
- **I2.** Docs only. The import checks are **not a runtime guard**: monkeypatching after
  import is not re-checked (same-process code can do anything).
- **I3.** `save_seed` writes an anonymous `O_TMPFILE` file (0600) on Linux and
  publishes it with `linkat` (`os.link` via `/proc/self/fd`), so a SIGKILL
  leaves nothing. The fallback (no `O_TMPFILE`, no `/proc`, or the link refused)
  is the chainfix dot-temp file. A SIGKILL in that window leaves
  `.<name>.<random>.tmp` holding the full key; this is documented.
- **I4.** `SeedWarning` gets an appended `always` filter, like
  `LegacyFormatWarning`: 5 of 5 calls warn under the default filters.
- **I5.** `load_seed(path)` opens with `O_NOFOLLOW | O_NONBLOCK` and checks the
  **opened** descriptor (`fstat`): a racing symlink swap is never read silently
  (0 silent reads in a 3000-read race test), and a FIFO or directory raises
  `ValueError` instead of hanging. It also warns when the folder is reached
  through a symlink or is writable by group/others.
- **I6.** The stale SECURITY.md line about `_seed_bytes` / `_DerivedKey` is fixed.
- **Identifiers.** sneak_n2.py SHA-256 `21213355199f45c934358a83a2a49c230068129d80195c238e9a8b490e97c42c`;
  `EXPECTED_MIX_SHA256` `e41a177c2ee6b15d55122eb2f360a70d12536047997309d7420f3696983836b6` (was `b6e0fa2a…`), core
  `43cd301469d5ea3fd6c62882a1d216fc58d72aee0f3beb20f6e66e68870c14dc` (was `a4b54e7e…`); `EXPECTED_REHEARSAL_SHA256`
  `40a58c015443c7bd6ccb386247b30b9514f6bc3330321977fa5377f5935d6cdb` (was `d0550f7f…`), core
  `e4dc803c5921f20ee753e5934008289ea4678bdf30c6d0908a17598d88519939` (was `f1e21f50…`); `EXPECTED_SEED_POLICY_SHA256`
  `612ff6ce280d48e4b4ea888414f63eed41157e2f040ff4fc427b91b0e983bc24` (was `ab5cdce4…`). Only the core halves of
  `KEY_SIG_PIN` / `REHEARSAL_SIG_PIN` were re-pinned. The signature halves (`fe939969…`, `a21cf6e7…`) are unchanged.
  `REVISION` = "rehearsal-seedguard". FEATURES unchanged.
- Tests: 523/523 passed, 0 failed, 27 skipped (about 20 min, 08:48-09:08 ET; seedguard_verification/test_run_final.txt) (new seedguard block; older chainfix checks updated: the
  policy-returns-a-key check now expects `RuntimeError`, and the coverage lists
  have the key tools in the core). Full log: `seedguard_verification/`. The
  picture was re-rendered. Pre-change backup:
  `/workspace/sneak_n2_backups_rebuilt/pre_chainfix2/` (the full rehearsal-chainfix tree).

## Previous revision — rehearsal-chainfix (2026-11-14; frozen as /workspace/octavo015, pushed as 36b535d; attacked in `attacks_octavo_chainfix/`)

Rehearsal-chainfix fixes every finding of the in-house attack on
rehearsal-chain (`/workspace/attacks_octavo_rehearsalchain/REPORT.md`: L1–L4
and I1–I7). **No ciphertext changed:** v6, v7 and v9 blobs are byte-identical
to rehearsal-chain for the same seed, pickup and nonce, `key_sig` (demo seed
`340dc1e062502bb13462a94ba490c3dc`) and `rehearsal_sig` (demo seed
`07172e74d02a04a42ea0a51b8e69cbf1`) did not move, and all 72 score-version-9
vectors are byte-identical. v8 streams still open only through
`decrypt_rehearsal_legacy(..., allow_unchained=True)`. Still homemade, **not
for real secrets** (use AES-GCM-SIV, age or libsodium). This revision has not
been attacked yet.

- **L1, the digest-exclusion blind spot.** The seed policy is now a pure
  accept-or-reject check. `_seed_bytes` moved into the cipher core. It
  normalises the seed itself and then calls the excluded
  `_seed_policy_check(bytes(s))`, ignoring anything it returns. So an edit to
  excluded code can refuse keys or let weak ones through, but it can no longer
  change which key is used. Editing `_seed_bytes` (or `_DerivedKey`, also core
  now) moves the core digest, and therefore `key_sig` and every tag, unless
  `KEY_SIG_PIN` is deliberately re-pinned. The report's w07 T1 tamper
  ("keep 2 bytes of every non-demo key") now has to live in the core, and
  re-pinning only `EXPECTED_*` no longer keeps `key_sig`. **Score version 10**
  adds 7 vectors under a published **non-demo** test seed
  (`score/nondemo-test-seed.txt` = SHAKE-256("Octavo published non-demo test
  seed v1", 128 bytes); it is public, so it is not a key). They cover live v6 ×2, v7 ×2,
  v9 ×2 and one 4-round étude block, plus that seed's `key_sig` / `rehearsal_sig`.
  They were made by the rehearsal-chain code and reproduce byte for byte
  (`chainfix_verification/nondemo_pre.json`). A test checks
  `_seed_bytes(x) == x` for random `x` (bytes, bytearray, memoryview, int).
  The policy also has its own pinned digest, **`EXPECTED_SEED_POLICY_SHA256`**
  (`ab5cdce45c3078c80a0fd0af3ca573bd5d73267cea8ef81d7cc8bb2db272a2a0`), which is checked at import and shown in the score. A policy
  change therefore shows up as its own line.
- **L2, unattested key tools.** `keygen`, `save_seed` (and its `_fsync_dir`)
  and `SeedWarning` are in `MIX_CODE_FUNCS` (import check) and in
  `SEED_POLICY_NAMES` (seed-policy digest), but not in the core. Tampering with
  them now fails the import unless the digests are re-pinned.
- **L3, partial seed file.** `save_seed` writes to a private dot-temp file in
  the same directory (`O_CREAT | O_EXCL | O_NOFOLLOW`, 0600), fsyncs it,
  publishes it with `link()` (which never clobbers: an existing file, a live or dangling
  symlink, a directory or a FIFO all give `FileExistsError`), removes the temp
  name and fsyncs the directory. On any error the temp file is removed. Under
  a 100-byte file-size limit it now raises `OSError` and leaves nothing behind,
  and the retry works.
- **L4, weak-seed bypasses.** Documented. The weak-seed rule is a **sanity
  check** against obvious structure, not an entropy test. Hashed passphrases,
  `random.Random(k)` output, small-generator powers, structured halves, and
  trivial variants of a listed constant or of the demo seed all pass it.
  **`keygen()` is the real protection.** No new rejection rules were added (no
  ciphertext or accepted-seed change).
- **I1.** `LegacyFormatWarning` now shows on every call under Python's default
  filters (an appended `always` filter, as for `UnfinalizedStreamWarning`;
  your own `-W` / `simplefilter` settings still win).
- **I2.** The private `_RehearsalDecryptorV8` is gated. It raises `ValueError`
  unless `allow_unchained=True` (exactly True) and warns on construction, so
  `update()` / `finalize()` on a v8 stream is never silent.
- **I3.** The seed is checked first in every public entry point: v6/v7
  encrypt/decrypt/siv_nonce, the v2/v3 legacy helpers (after their flag
  gate), the rehearsal classes and `decrypt_rehearsal_legacy`, and every étude
  method. So `seed=None` with a malformed blob raises
  `TypeError("seed is required…")`. Études now also raise `TypeError` for a
  missing seed (was `ValueError`). `bool`, `str`, `float` and list seeds raise
  `TypeError`. Negative or ≥ 2^1024 ints raise `ValueError` (was
  `OverflowError`). `StaffSponge` is documented as a low-level primitive with
  no seed policy.
- **I4.** `load_seed(path)` warns (`SeedWarning`, a `UserWarning`) when the path is a
  symlink, the file is readable or writable by group/others, or characters
  other than hex digits and whitespace were dropped (for example dash-decorated
  hex). It still reads the file, and the public demo seed never warns. It now
  closes its file handle. `save_seed()` warns when asked to store the public
  demo seed.
- **I5.** The pin logic (`_core_digest`, `_seed_policy_digest`,
  `_signature_nonce`, the three `_init_*` functions, `_verify_executed_code`,
  `_executed_pyc_code`, `_module_source_snapshot`) and the helpers
  (`encrypt_hello`, `grid_rows`, `ddt_max`, `lat_max`) are attested
  (`MIX_CODE_FUNCS`) but not core. Every module function or class is now
  covered by the mix or rehearsal digest. The import checks run as the
  module's last statements. The core digest also hashes its own exclusion
  list, so moving a function out of the core moves the core.
- **I6.** The seed memo is gone. Every public call runs the weak-seed rule
  once (about 0.2 ms; a v6 encrypt is about 25 ms), and helpers inside that
  call reuse the result through the private `_CheckedSeed` marker. There is no
  cross-call cache, so timing no longer shows whether a seed was used recently.
- **I7.** The test suite installs a `sys.excepthook` that reports any
  uncaught exception as a FAIL plus the totals so far. The octavo014
  cross-check is wrapped, so a mismatch reports FAIL instead of aborting.
- **Identifiers.** sneak_n2.py SHA-256 `48d261e36671a35b15000e68dbd82469e631be14cc77a3f391e115d19e8b9786`;
  `EXPECTED_MIX_SHA256` `b6e0fa2a5852a1bddb2aa407101080f989fb1efe1e4ddc590a58c8cdfe261991` (was `8b2c59fa…`), core `a4b54e7e2ac6d311ed461235b02a91472dd411ddaf2c0db332bc83fcc14202ff`
  (was `4947e89d…`); `EXPECTED_REHEARSAL_SHA256` `d0550f7fdb09d4f823c27f2497f40b30dd1f31627b643089af555c435bd6a491` (was `a21cf6e7…`),
  core `f1e21f5006a27ff5b19f352ce17c2d24c042252586c515dd99763b1934cd5432` (was `5e91e290…`); new `EXPECTED_SEED_POLICY_SHA256`
  `ab5cdce45c3078c80a0fd0af3ca573bd5d73267cea8ef81d7cc8bb2db272a2a0`. Only the **core half** of `KEY_SIG_PIN` / `REHEARSAL_SIG_PIN`
  was re-pinned, to the new cores. The signature halves (`fe939969…`,
  `a21cf6e7…`) are unchanged, which is why `key_sig` and `rehearsal_sig` did
  not move. Score version 10 (79 vectors). `REVISION` = "rehearsal-chainfix".
  FEATURES unchanged.
- Tests: 516/516 passed, 0 failed, 27 skipped (new chainfix block; older checks updated for the intended
  changes: no seed memo, études `TypeError`, coverage lists, score version 10,
  rehearsal pin). The attack's `run_all.py`, run against a copy of this tree,
  shows the L1–L4 witnesses failing (`chainfix_verification/`). The picture
  was re-rendered. Pre-change backup:
  `/workspace/sneak_n2_backups_rebuilt/pre_chainfix/` (the full rehearsal-chain
  tree).


### rehearsal-chainfix: seed path, exactly

```
_seed_bytes(seed)                                   # CORE (in the mix and rehearsal core digests)
  _CheckedSeed            -> returned as is (checked earlier in this call chain)
  None                    -> TypeError("seed is required ...")
  bool, other non-bytes   -> TypeError
  int                     -> 0 <= seed < 2**1024 else ValueError; seed.to_bytes(128, "big")
  bytes / bytearray / memoryview -> memoryview(seed).tobytes()     (raw copy, never __bytes__)
  len != 128              -> ValueError
  _seed_policy_check(bytes(s))                      # EXCLUDED predicate: raise or return; result ignored
  return _CheckedSeed(s)
```

- Core digest (`_core_digest`): the closure of the roots (plus `MIX_CODE_FUNCS` for the mix) minus
  `ATTEST_ONLY_NAMES` = `SEED_POLICY_NAMES` ∪ `PIN_LOGIC_NAMES` ∪ `HELPER_NAMES`, framed as before, now
  with `put(b"excluded", _canon_data(ATTEST_ONLY_NAMES))` after the `octavo-core-v1` header.
- `SEED_POLICY_NAMES` = `_seed_policy_check`, `_weak_seed_reason`, `load_seed`, `keygen`, `save_seed`,
  `_fsync_dir`, `SeedWarning`. `_seed_policy_digest()` = SHA-256 over `octavo-seed-policy-v1` + the name
  list, then (sorted) each policy function's name, source and defaults, then each module data value
  those functions name (thresholds, `KNOWN_CONSTANT_SEEDS_SHA256`, `DEMO_SEED_SHA256`); core functions
  they call are not followed. Pinned as `EXPECTED_SEED_POLICY_SHA256` = `ab5cdce45c3078c80a0fd0af3ca573bd5d73267cea8ef81d7cc8bb2db272a2a0`.
- `PIN_LOGIC_NAMES` = `_core_digest`, `_seed_policy_digest`, `_signature_nonce`, `_init_attestation`,
  `_init_rehearsal_attestation`, `_init_seed_policy_attestation`, `_executed_pyc_code`,
  `_verify_executed_code`, `_module_source_snapshot`; `HELPER_NAMES` = `encrypt_hello`, `grid_rows`,
  `ddt_max`, `lat_max`. All are listed in `MIX_CODE_FUNCS`, so `EXPECTED_MIX_SHA256` covers their source.
- Import order: every definition, then `_init_attestation()`, `_init_rehearsal_attestation()`,
  `_init_seed_policy_attestation()`, `_verify_executed_code()` as the last four statements.
- Pins: `KEY_SIG_PIN` = (`a4b54e7e2ac6d311ed461235b02a91472dd411ddaf2c0db332bc83fcc14202ff`, `fe93996970ecd92693b5f8f43ffb2cad5e96867f258a38b12637f1014b12b4c6`),
  `REHEARSAL_SIG_PIN` = (`f1e21f5006a27ff5b19f352ce17c2d24c042252586c515dd99763b1934cd5432`, `a21cf6e768a88cc21b4698b54426cf2d1527936f101f783862a609efa8bbad45`).
- The weak-seed rule (`_weak_seed_reason`, thresholds unchanged) is a **sanity check**, not an entropy test;
  `keygen()` is the real protection. No memo: one rule run per public call (`_CheckedSeed` inside the call).
- `save_seed(path, seed)`: `.<name>.<16 hex>.tmp` in the target directory, `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`
  0600, full write loop, `fsync`, `os.link(tmp, path, follow_symlinks=False)`, `unlink(tmp)` (always), then
  `fsync` of the directory. Demo seed: `SeedWarning`.
- `load_seed(path)`: explicit path only, unless the parsed seed is the demo seed: `SeedWarning` for a symlink,
  `st_mode & 0o077`, or any character that is not a hex digit or whitespace. Parsing is unchanged.
- `LegacyFormatWarning`: `warnings.filterwarnings("always", category=LegacyFormatWarning, append=True)`.
- `_RehearsalDecryptorV8(seed, ad, *, allow_unchained=False, workers, max_chunk_size, worker_timeout)`:
  `_require_unchained(allow_unchained)` (ValueError unless exactly True; warns) before the base `__init__`.
- Score version 10: section `nondemo` (seed hex, SHA-256, `key_sig` `399f98cf52595841cabaade39428b3cb`, `rehearsal_sig` `4bc909495e10e7e40bce69297b401f4b`,
  7 vectors with full blob hex); `EXPECTED_SEED_POLICY_SHA256` top-level field; counts gain `nondemo: 7`, total 79.

## Previous revision — rehearsal-chain (2026-11-14, not frozen; attacked in `attacks_octavo_rehearsalchain/`; full tree backed up in /workspace/sneak_n2_backups_rebuilt/pre_chainfix/)

Rehearsal-chain answers the tester's claim 1 (`review_tester_claims/`): under a
forced repeated pickup and stream nonce (same seed, AD and chunk size), v8
chunks with the same index could be swapped between two streams, and all 14
splices of two 4-chunk streams opened. The new **rehearsal format version 9**
chains the chunk tags. It builds on key-fix (below). The round function, key
schedule, constants and the v6/v7 formats are unchanged: **v6 and v7 blobs are
byte-identical** to key-fix and octavo014, and `EXPECTED_MIX_SHA256`
(`8b2c59fa…`) and `key_sig` (demo seed `340dc1e062502bb13462a94ba490c3dc`) did
not move. Still homemade, **not for real secrets** (use AES-GCM-SIV, age or
libsodium). This change has not been attacked yet.

- **Chained tags.** In v9 every chunk tag also covers the previous chunk's
  tag: `tag_i = HMAC(K_i, clef || rehearsal_sig || 9 || SN2 || pickup ||
  nonce || commit || chunk_size32 || index64 || final8 || ad_digest ||
  tag_{i-1} || ct_i)`, with `tag_{-1}` = 32 zero bytes. The stream (pickup,
  nonce, commitment), the chunk index and the final flag were already bound;
  the chain makes the tag of chunk *i* authenticate the whole stream up to *i*,
  and the final tag authenticate the whole stream, so no separate whole-stream
  tag is needed. The v9 sponge labels carry the version byte (`sched‖9`,
  `chunk‖9`; i.e. ASCII `sched`/`chunk` then the raw byte 0x09, see Implementer's reference R7) and the commitment binds it, so v9 keys, tweaks, blocks and
  commitments are unrelated to v8's. Same 72-byte header (version byte 9),
  same chunk layout and sizes, same release rule. Blocks are still encrypted
  in parallel with `workers`; only the tags run in order, and output stays
  byte-identical to `workers=1`.
- **The w1 witness now fails.** Re-run on v9 (`rehearsalchain_verification/`,
  and the tester's script in `/workspace/review_tester_claims_rerun_chain/`):
  0 of 14 splices open (v8: 14 of 14), P2 chunk 0 + P1 rest is rejected, and
  dropped, cut, reordered, duplicated and cross-index chunks are rejected. Of
  all 111,110 streams assembled from 1–5 chunks of four forced-reuse streams,
  none opened except the four genuine ones. Two things are unchanged and
  documented: equal plaintext chunks at equal positions still give equal
  ciphertext under a repeated nonce (an equality leak), and a stream that is
  byte-identical to another genuine stream (e.g. its shorter sibling) still
  opens, because it is that stream (replay is not detected).
- **v8 is rejected by default.** `decrypt_rehearsal`, `RehearsalDecryptor`,
  `iter_rehearsal` and `decrypt_rehearsal_file` raise `UnsupportedVersion` on
  a version-8 stream. **Legacy opt-in:**
  `decrypt_rehearsal_legacy(blob, seed, ad, allow_unchained=True)` opens one
  (one-shot, all-or-nothing, version 8 only, under the frozen rehearsal-curtain
  digest `REHEARSAL_V8_SHA256` = `50c077f3…`). Without the flag it raises
  `ValueError`; every call emits `LegacyFormatWarning`. Open old streams once
  and re-encrypt them as v9. The 8 published score-version-8 rehearsal vectors
  and the old `rehearsal-demo.txt` are kept in `legacy_v8/` and open this way.
  v6/v7 and the v2/v3 legacy helpers are unchanged.
- **Identifiers.** sneak_n2.py SHA-256
  `b0e25f4d3bcb31eae7a64413376ab23f34665f97316876746f57642a1dd0c0d7`;
  `EXPECTED_REHEARSAL_SHA256`
  `a21cf6e768a88cc21b4698b54426cf2d1527936f101f783862a609efa8bbad45` (key-fix
  `efd31092…`), core `5e91e290…`; `REHEARSAL_SIG_PIN` re-pinned to these, so
  `rehearsal_sig` (demo seed) is now `07172e74d02a04a42ea0a51b8e69cbf1` (was
  `7ea74c1e…`). `EXPECTED_MIX_SHA256`, its core and `key_sig` unchanged.
  `FMT_REHEARSAL` = 9, `FMT_REHEARSAL_V8` = 8. FEATURES: "rehearsal v9
  chained stream".
- **Score version 9.** The 8 rehearsal vectors were regenerated as v9 (headers,
  blocks and tags all change); the 16 permute, 24 AEAD and 24 movements
  vectors and the étude keys are byte-identical. `rehearsal-demo.txt` was
  re-sealed as v9 with the same pickup and nonce as the v8 sample
  (`rehearsalchain_verification/make_rehearsal_demo.py`). hello-world and
  movements-demo blobs are unchanged (labels updated). The picture was
  re-rendered (footer now shows "previous tag"). Pre-change backup:
  `/workspace/sneak_n2_backups_rebuilt/keyfix/` (the key-fix files; the /tmp backup was lost in a box reboot and rebuilt, sneak_n2.py SHA-verified).

## Previous revision — key-fix (2026-11-14, not frozen; backup /workspace/sneak_n2_backups_rebuilt/keyfix/)

Key-fix changes only how seeds are made and checked. The round function, key
schedule, constants and all wire formats are unchanged, and **v6, v7 and v8
blobs are byte-identical to rehearsal-curtain** (octavo014) for the same seed,
pickup and nonce: `key_sig` (demo seed `340dc1e062502bb13462a94ba490c3dc`) and
`rehearsal_sig` (demo seed `7ea74c1edbfe3c7eee503d04c2ff6391`) did not move,
and all 72 score vectors are byte-identical (score version 8; only the
metadata SHA labels changed). Still homemade, **not for real secrets** (use
AES-GCM-SIV, age or libsodium).

- **`keygen()`** returns a fresh 128-byte (1024-bit) seed from `os.urandom`,
  checked by the weak-seed rule below (redrawn up to 16 times; a generator
  that fails all 16 raises `RuntimeError`). **`save_seed(path, seed)`** writes
  it as hex to a new file: mode 0600, `O_CREAT | O_EXCL | O_NOFOLLOW` (never
  overwrites, never follows a symlink), fsynced. It refuses weak seeds.
- **`seed=None` is refused.** Every API that takes a seed now raises
  `TypeError("seed is required: use keygen() ... or load_seed() for the PUBLIC
  demo seed ...")` when it is missing; it used to mean the public demo seed.
  The demo seed is reached only through an explicit `load_seed()`. Études keep
  their `lab_seed=True` opt-in (which now calls `load_seed()` itself). Caveat:
  the decrypt functions check blob structure first, so a malformed blob still
  raises `Rejected` / `UnsupportedVersion` before the missing seed is noticed.
- **Weak seeds are rejected** with `ValueError("weak seed: <reason>")`. On
  top of the old rule (at least 32 distinct nonzero bytes) a seed is refused
  when: any one byte value occurs more than 11 times (catches half-zero and
  zero-padded seeds); its Hamming weight is outside 384..640 of 1024 bits;
  every byte is printable ASCII or below 0x80 (passphrases, text); more than
  13 bytes equal the byte k places on, k = 1..64 (repeated patterns, period
  up to 64); more than 13 neighbours at distance 1, 2, 3, 4, 8, 16, 32 or 64
  share one difference mod 256 or one XOR (incrementing / arithmetic
  sequences, interleaved counters); a strictly rising or falling run is longer
  than 15 bytes; or its SHA-256 is one of 16 known constants
  (`KNOWN_CONSTANT_SEEDS`: first 1024 bits of pi, e, sqrt 2, sqrt 3, sqrt 5,
  the golden ratio and ln 2; SHA-256 K and H, SHA-512 K and H; the SM4 and
  AES S-box halves). The public demo seed passes the rule.
- **False-reject rate, measured:** 0 of 1,000,000 `os.urandom(128)` seeds
  rejected (`SPEC.md`). The closest any random seed came: 82 distinct nonzero
  bytes (limit 32), a byte count of 9 (limit 11), weight 512 ± 77 (limit
  ± 128), 8 lag-equal (limit 13), 9 lag-differences (limit 13), a monotone run
  of 11 (limit 15). A union bound over the tests gives about 6e-11 per seed
  (byte count 5.0e-11, monotone run 1.1e-11, the rest below 1e-12), so
  `keygen()` practically never redraws. A check costs about 185 µs, once per
  distinct seed (memoised).
- **Identifiers.** Because the seed rule lives in attested code,
  `EXPECTED_MIX_SHA256` is now `8b2c59fa8756e269ad11c35d6e812bdea7b83ea36c2c4be39a9c4257dd85bee5`
  (was `fe939969…`) and `EXPECTED_REHEARSAL_SHA256` is
  `efd31092b9c98cf6419cebe66cbc65ed9ae28322e49576b85ca1d704e5b2bae4` (was
  `50c077f3…`). To keep every existing blob valid, the value that goes into
  `key_sig` / `rehearsal_sig` is **pinned**: a second digest, the *core*
  digest (`EXPECTED_MIX_CORE_SHA256` `4947e89d…`,
  `EXPECTED_REHEARSAL_CORE_SHA256` `59ff3036…`), hashes the same closure
  minus the seed-policy code (`SEED_POLICY_NAMES`: `_seed_bytes`,
  `load_seed`, `_DerivedKey`). While the core equals the rehearsal-curtain
  core, the signatures use the rehearsal-curtain digests (`KEY_SIG_PIN`,
  `REHEARSAL_SIG_PIN`); any change to the round function, schedule, formats
  or v8 API code changes the core and therefore the signatures, exactly as
  before. Trade-off: edits to the seed-policy functions now move only the
  attestation, not the signatures. The full attestation is still checked at
  import and still covers those functions.
- Tests: 495/495 (new key-fix block: seed=None across the APIs, keygen,
  save_seed, 33 weak seeds, 5000 random seeds, thresholds, byte identity with
  octavo014). Tests and études that used structured seeds such as
  `bytes(range(...))` now use SHA-512-derived seeds. The picture was
  re-rendered (file SHA and attestation labels). Pre-change backup:
  `/tmp/sneak_n2_pre_keyfix` (lost in a box reboot; the module is byte-identical to frozen octavo014).

## Previous revision — rehearsal-curtain (2026-11-14, frozen as octavo014)

Rehearsal-curtain applies the fixes suggested by the fourth rehearsal attack
(`attacks_octavo_rehearsalfinale/REPORT.md`: 0 High, 0 Medium, 1 Low, 7 Info,
no cryptographic break of v8). The round function, key schedule, constants
and all wire formats are unchanged. **v6 and v7 are byte-identical to
octavo010**, `EXPECTED_MIX_SHA256` and `key_sig` did not move, and **v8
headers and ciphertext blocks are byte-identical to rehearsal-finale** for the
same pickup and nonce. Only the v8 chunk **tags** changed, because the
rehearsal digest attests all v8 API code (file helpers and workers included).
**Unlike earlier rounds, rehearsal-finale v8 was published** (score version 7
and `rehearsal-demo.txt` in the GitHub repo), and those v8 streams **do not
open here**; there is no legacy v8 reader. Still N2 / SN2 (project name:
Octavo), still homemade, **not for real secrets** (use AES-GCM-SIV, age or
libsodium). These fixes have not been attacked again. The picture was
re-rendered.

- **L1, the whole module code object is checked.** The rehearsal-finale
  executed-bytecode check compared only plain functions and classes, so a
  `.pyc` with statements appended after the check (or a module-level
  rebinding to a bound method before it) imported cleanly. Now, when a cached
  `.pyc` that Python would have used is present (timestamp `.pyc` whose
  recorded mtime and size match the `.py`, an unchecked hash-based `.pyc`, or
  a checked one whose source hash matches), the import compares its **whole
  module code object** with the one compiled from `_MODULE_SOURCE`. Code
  objects compare recursively, so module-level statements, class bodies,
  every function, constant and line table are covered, and any difference
  fails the import ("executed bytecode for <module> does not match").
  Bound methods, `functools.partial` objects, static/class methods and
  properties bound to module globals are also unwrapped and compared.
  Limit: the check re-reads the `.pyc` after Python did, so someone who can
  write `__pycache__` and put the honest file back within the import window
  is not caught. Checked-hash pycs (`python -m py_compile
  --invalidation-mode checked-hash`) or a read-only install avoid trusting
  timestamps at all; anyone who can write the install can still change what
  runs.
- **I1, overwrite races.** Before the `RENAME_EXCHANGE` commit the old dst's
  inode is recorded. After a swap-back the code checks that dst really holds
  that inode again. If it does, the error says "the old dst was put back";
  if not (a second race), it says "the old dst could NOT be restored" and
  leaves the `.swap` name as found instead of claiming success. A name is
  unlinked only while it still holds what this call put there: a file someone
  renames over dst after the exchange is refused (`RuntimeError`) but **no
  longer deleted**. After a good exchange, whatever dst held at that instant
  (the file `overwrite=True` replaces, now under this call's own `.swap` name)
  is unlinked as before. A dst that is a directory is refused with
  `IsADirectoryError` at commit too, and if it turns into a directory just
  before the exchange, the exchange is undone and `IsADirectoryError` is
  raised. The `os.replace` fallback (no `renameat2`) keeps its documented
  limit.
- **I2, spot check in every chunk.** The parent now recomputes up to
  `REHEARSAL_SPOT_BLOCKS = 8` distinct random blocks in **every** chunk of a
  worker batch (all blocks when a chunk has 8 or fewer), instead of one block
  per batch. Extra work is about 8/512 = 1/64 of the chunk at the default
  64 KiB chunk size. Real odds: a chunk in which a worker falsified `w` of its
  `n` blocks is caught with probability 1 − C(n−w, 8)/C(n, 8): 100 % when the
  chunk has at most 8 blocks, 8/n when `w = 1` (1/64 at the default size),
  above 99.9 % once half the blocks are wrong. A worker that falsifies one
  block in every chunk escapes all 64 chunks of a 4 MiB stream with
  probability (1 − 8/512)^64 ≈ 37%. It is still a spot check, not a proof:
  workers stay in the trusted base.
- **I3, worker frame length.** A worker reply must announce exactly the
  chunk's length. Any other announced length is refused (`RuntimeError`,
  workers killed) **before** any body byte is read, so a bad worker can no
  longer make the parent buffer an arbitrarily large frame.
- **I4, the warning under `-X dev` / `-W default`.** `UnfinalizedStreamWarning`
  is now issued with `warnings.warn_explicit(..., registry=None)`, so the
  `default` action (used by `-X dev`, `-W default` and
  `PYTHONWARNINGS=default`) no longer de-duplicates it per call site: 5
  dropped decryptors give 5 warnings. `-W once` still means once, `-W error`
  still reaches `sys.unraisablehook` and `-W ignore` still silences it.
- **I5, directory fsync.** `_rehearsal_fsync_dir` takes only an open
  directory descriptor; the unused path branch (which opened by name without
  `O_CLOEXEC` / `O_NOFOLLOW`) is gone, and a path raises `TypeError`.
- **I6, module docstring.** It now counts four in-house rehearsal attacks
  and names the revisions that fixed them.
- **I7** (no break, no regression) needed no change; regression tests keep it
  that way.

- Live `sneak_n2.py` SHA-256: `329c0647989a35019a06b00ef2ae660494a8e8ad0c1523787b37436562cd78a4`.
- `EXPECTED_MIX_SHA256`: `fe93996970ecd92693b5f8f43ffb2cad5e96867f258a38b12637f1014b12b4c6` (unchanged).
- key_sig (demo seed): `340dc1e062502bb13462a94ba490c3dc` (unchanged).
- `EXPECTED_REHEARSAL_SHA256`: `50c077f3b2105b36e027bf0c94770dcad64f7242974c4b7e67d3f0226810a4a8` (was `f28badba…`).
- rehearsal_sig (demo seed): `7ea74c1edbfe3c7eee503d04c2ff6391` (was `a3b4c820…`).
- hello-world and movements-demo blobs: unchanged from octavo010.
- `rehearsal-demo.txt`: re-sealed with the **same** pickup and nonce as the
  rehearsal-finale sample; header and both ciphertext chunks identical, only
  the two tags differ.
- Score: `score/vectors.json`, score version 8, 72 vectors. The 64 étude
  vectors are unchanged; the 8 rehearsal vectors were regenerated and only
  their tags differ from score version 7
  (`rehearsalcurtain_verification/v8_compare.txt`: 8/8).
- Tests: 476/476 passed (live, 18:46–18:55 America/New_York, 2026-11-14) (`python3 test_sneak_n2.py`, about 10 minutes; `rehearsalcurtain_verification/test_run_live.txt`). The new
  checks turn the rehearsal-finale attack's witnesses into regression tests.
- Witness rerun: `/workspace/rehearsalcurtain_witness_rerun/` (`SUMMARY.txt`).

## Previous revision — rehearsal-finale (2026-11-11, frozen as octavo011 and octavo013; attacked in `attacks_octavo_rehearsalfinale/`)

Rehearsal-finale applies the fixes suggested by the third rehearsal attack
(`attacks_octavo_rehearsalpolish/REPORT.md`: 0 High, 0 Medium, 3 Low, 9 Info,
no cryptographic break of v8). As in rehearsal-polish, every change is in the
file helpers, the worker plumbing and the streaming API. **v6 and v7 are
byte-identical to octavo010**, `EXPECTED_MIX_SHA256` and `key_sig` did not
move, and **v8 headers and ciphertext blocks are byte-identical to
rehearsal-polish** for the same pickup and nonce. Only the v8 chunk **tags**
changed, again because the rehearsal digest attests all v8 API code, so
rehearsal-polish v8 streams do not open here (v8 was never published). Still
N2 / SN2 (project name: Octavo), still homemade, **not for real secrets**
(use AES-GCM-SIV, age or libsodium). These fixes have not been attacked
again. The picture was re-rendered.

- **L1, copy fallback.** When hard links are unavailable, the copy's
  descriptor now stays **open** through the inode check and until the helper
  returns, so its inode number cannot be freed and handed to a file someone
  creates at dst in the gap. A substitute is refused (`RuntimeError`) and
  removed (since rehearsal-curtain I1 it is refused but left in place, because
  this call did not create it).
- **L2, the warning is no longer lost.** `UnfinalizedStreamWarning` is raised
  outside the destructor's own `try/except`, so under `-W error` it reaches
  `sys.unraisablehook` ("Exception ignored in … UnfinalizedStreamWarning" on
  stderr) instead of vanishing. A destructor still cannot fail the program
  (exit code unchanged). An `always` filter for this category is appended at
  import, so **every** dropped decryptor warns, not once per call site; your
  own `-W` / `PYTHONWARNINGS` / `simplefilter` settings come first and still
  win (`-W ignore` silences it).
- **L3, no file probe.** `iter_rehearsal` never consults the filesystem for a
  `bytes` src: bytes are always ciphertext, and a non-stream gets the same
  `UnsupportedVersion` whether or not it names a file (the rehearsal-polish
  `TypeError` guard is gone).
- **I1/I2, overwrite.** `overwrite=True` onto a missing dst now links
  directly (no hidden name). Onto an existing dst it links to a fresh
  `.swap` name and swaps it with dst atomically (Linux `renameat2`
  `RENAME_EXCHANGE`, via ctypes). If dst is then not this call's file, it
  swaps back, so **a refused race keeps the caller's old dst**. Without
  `renameat2` (other OS, old libc, unsupported filesystem) it falls back to
  `os.replace` plus the check, where a refused race can still cost the old dst.
  **A crash during an `overwrite=True` commit can leave a 0600
  `.<dst>.XXXXXXXX.swap` file** holding the new plaintext or the old dst. With
  `O_TMPFILE`, a crash *mid-stream* leaves nothing. Clean up stale `.*.swap`,
  `.*.tmp` and `.*.partial` dot-files after a crash.
- **I3, no silent loss.** On the `O_TMPFILE` path, any `/proc` link failure
  (ENOENT, EACCES: odd `/proc`, hidepid, sandboxes) falls back to the copy,
  because the verified bytes are still in the descriptor. `keep_partial` falls
  back to a fresh dot-name on **any** error for `dst.partial` (taken,
  ENAMETOOLONG for a 248+ byte dst, a refused race). If keeping still fails,
  the reason is on the exception as `partial_error`. If the whole stream
  verified but publishing failed (dst appeared with `overwrite=False`), the
  kept file is `dst.complete`, not `dst.partial`.
- **I4, same file.** The same-file check is repeated relative to the opened
  directory fd, and again just before publishing, so a parent-symlink swap
  can no longer make `overwrite=True` replace the ciphertext source with its
  own plaintext (`ValueError`).
- **I5, executed bytecode.** At import the module compiles `_MODULE_SOURCE`
  and requires every function and method it defined to have exactly that
  code object. A `.pyc` built from different source (same size and mtime) or
  a `.py` swapped between Python's read and the snapshot makes the import fail
  (`RuntimeError`, "executed bytecode … does not match"). Module-level
  statements were not compared in this revision (the rehearsal-finale attack's
  L1); rehearsal-curtain compares the whole module code object of the `.pyc`.
- **I6, workers.** Workers start as `python -I -B -S -c …` with an **empty
  environment** (no `site`, so no `.pth` files; no `LD_PRELOAD`,
  `LD_LIBRARY_PATH` or locale variables; on Windows only `SYSTEMROOT`). The
  parent spot-checks **one random block per batch** (rehearsal-curtain: up to
  8 blocks in every chunk) against its own
  computation and kills the workers on a mismatch (`RuntimeError`). That is a
  spot check, not a proof: workers stay in the trusted base, together with
  `sys.executable`, the interpreter and the stdlib.
- **I7, `read_size`.** Must be an `int` (not `bool`) ≥ 1 on
  `decrypt_rehearsal_file`, `iter_rehearsal` and `encrypt_rehearsal_file`
  (`None` keeps encrypt's default): 0 or −1 raise `ValueError`, `True`,
  `1.5` or `"8"` raise `TypeError`.
- **I8, rejects keep nothing.** On a bad final padding (only a seed holder can
  build such a stream) the decrypted chunk list is cleared, and the streaming
  `padded`/`msg` dropped, before `AuthError` is raised, so no plaintext is
  reachable from the traceback.
- **Not fixed, on purpose: `load_seed()`'s unclosed file handle** (it is
  mix-attested; touching it would move `EXPECTED_MIX_SHA256`, `key_sig` and
  every v6/v7 blob). I9 needed nothing; `workers` still raises `ValueError`
  for a bad type.

- Live `sneak_n2.py` SHA-256: `929bacc1bef5ebd6dee7df817aba6061ca58e871d4a18992d33fc0bc107b772f`.
- `EXPECTED_MIX_SHA256`: `fe93996970ecd92693b5f8f43ffb2cad5e96867f258a38b12637f1014b12b4c6` (unchanged).
- key_sig (demo seed): `340dc1e062502bb13462a94ba490c3dc` (unchanged).
- `EXPECTED_REHEARSAL_SHA256`: `f28badba6dcd70e80f2524d9adb00bc177374d609a0555453256fa10451804a4` (was `dd02f707…`).
- rehearsal_sig (demo seed): `a3b4c820528562ac17a74eb414a389a3` (was `1f8097d2…`).
- hello-world and movements-demo blobs: unchanged from octavo010.
- `rehearsal-demo.txt`: re-sealed with the **same** pickup and nonce as the
  rehearsal-polish sample; header and both ciphertext chunks identical, only
  the two tags differ.
- Score: `score/vectors.json`, score version 7, 72 vectors. The 64 étude
  vectors are unchanged; the 8 rehearsal vectors were regenerated and only
  their tags differ from score version 6
  (`rehearsalfinale_verification/v8_compare.txt`: 8/8).
- Tests: 459/459 passed (live, 21:46–21:55 ET, `rehearsalfinale_verification/test_run_live.txt`; and inside the frozen octavo011) (`python3 test_sneak_n2.py`, about 10 minutes). The new
  checks turn the rehearsal-polish attack's witnesses into regression tests.
- Witness rerun: `/workspace/rehearsalfinale_witness_rerun/` (`SUMMARY.txt`):
  L1–L3, I3–I8 and I1 on the `renameat2` path no longer reproduce; I1 on the
  `os.replace` fallback and the I2 `.swap` leftover remain (documented), as
  does the deliberate `load_seed` handle. v8 core, timing and v6/v7
  regression checks all hold.

---

## Previous revision — rehearsal-polish (2026-11-11, not frozen; attacked in `attacks_octavo_rehearsalpolish/`)

Rehearsal-polish applies the fixes suggested by the second rehearsal attack
(`attacks_octavo_rehearsalfix/REPORT.md`: 0 High, 0 Medium, 2 Low, 9 Info, no
cryptographic break of v8). Every change is in the file helpers, the worker
plumbing and the streaming API. The cipher and the v8 format are untouched:
**v6 and v7 are byte-identical to octavo010**, `EXPECTED_MIX_SHA256` and
`key_sig` did not move, and **v8 headers and ciphertext blocks are
byte-identical to rehearsal-fix** for the same pickup and nonce. Only the v8
chunk **tags** changed. That is because the rehearsal digest attests the
source of *all* v8 API code (file helpers and workers included, by design),
so editing that code moved `EXPECTED_REHEARSAL_SHA256` and therefore
`rehearsal_sig`, which every chunk tag binds. Rehearsal-fix v8 streams
therefore do not open here, and the other way round. v8 was never published.
Still N2 / SN2 (project name: Octavo), still homemade, **not for real
secrets** (use AES-GCM-SIV, age or libsodium). These fixes have not been
attacked again at the time; `attacks_octavo_rehearsalpolish/` later found
3 Low and 9 Info (no cryptographic break), fixed in rehearsal-finale above.

**Read streams with `iter_rehearsal`.** It always runs `finalize()`. A bare
`RehearsalDecryptor.update()` loop is the one API that can hand you a
verified prefix of a cut stream without an exception.

- **L1, commit race.** dst's directory is opened once (a directory fd), from
  an absolute path fixed when the call starts. Every create, link, rename,
  stat and unlink is relative to that fd. Output goes to an **anonymous
  `O_TMPFILE`** in dst's directory (0600). It has no name anyone can swap, and
  a crash mid-stream leaves nothing behind (rehearsal-finale I2: a crash
  during an `overwrite=True` commit can leave a `.swap` file). It is published with
  `linkat(/proc/self/fd/N → dst)`. Where `O_TMPFILE` is unavailable, the
  helpers use a unique dot-name created `O_CREAT | O_EXCL | O_NOFOLLOW`, linked
  with `follow_symlinks=False`. After publishing, dst must be the very inode
  this call wrote (checked with `lstat` against the open descriptor). If it is
  not, the name this call created is removed and `RuntimeError` is raised, so
  the helper never vouches for someone else's file and never hard-links dst to
  a symlink's target. `overwrite=True` links to a fresh name, renames it over
  dst and checks again. `keep_partial` goes through the same publish-and-check
  path. dst's directory should still not be writable by others (or should be
  sticky): such a user can replace dst after the call returns.
- **L2, plain-loop footgun.** A decryptor dropped after it received data but
  before `finalize()` now emits `UnfinalizedStreamWarning`, a `UserWarning`
  that Python's default filters **show**. It replaces the hidden
  `ResourceWarning`. (Corrected in rehearsal-finale L2: under `-W error` this
  revision swallowed it completely; it now reaches `sys.unraisablehook`.) It
  arrives only when the object is collected. So the plain
  loop still returns a verified prefix by design. It is documented, warned
  about, and `iter_rehearsal` leads the docs.
- **I1, worker trust.** The module source is read **once at import**
  (`_MODULE_SOURCE`) and primed into `linecache`, so both attestations hash
  those exact bytes. Workers no longer read `sneak_n2.py` from disk: the
  parent sends that source over the pipe, and the worker executes it under a
  private name. The worker answers `sha256(received source) || rehearsal
  digest`, and the parent refuses a mismatch. That hello is now only a
  pipe/version sanity check. A file replaced on disk after import (appended
  payload, or a fake that echoes the digest) is never run. Workers are still
  part of the trusted base (SECURITY.md).
- **I2, worker timeout.** Every frame to and from a worker has a deadline:
  `worker_timeout` seconds, default `REHEARSAL_WORKER_TIMEOUT = 600` per hello
  or per chunk; a 1 MiB chunk takes about a minute here. The new keyword is
  on every rehearsal API. A worker that misses its deadline is SIGKILLed and
  reaped, and the call raises `RuntimeError`. A worker failure still leaves
  the decryptor dead, as a reject does; that is documented.
- **I3, no-hard-link fallback.** Only `EPERM`, `EOPNOTSUPP`/`ENOTSUP`,
  `ENOSYS`, `EXDEV` and `EMLINK` count as "no hard links here". Any other link
  error (`EIO`, `ENOSPC`, `EACCES`, …) is raised. The fallback creates dst with
  `O_CREAT | O_EXCL | O_NOFOLLOW` and copies the bytes in. It never clobbers a
  file created in the gap; check-then-`os.replace` is gone.
- **I4, paths.** src and dst paths are made absolute when the call starts
  (without normalising `..`). Thanks to the directory fd, a `chdir` or a
  swapped parent symlink during the call no longer moves the output or
  leaves an orphaned temp file. With `O_TMPFILE`, a SIGKILL leaves nothing.
  The named-temp fallback can still leave a 0600 dot-file.
- **I5, long names.** The temp prefix is cut to 100 **bytes** at a whole UTF-8
  character, so 240-byte CJK or emoji names work.
- **I6, helper loose ends.** `overwrite`, `keep_partial` and
  `stream_verified_prefix` must be real `bool`s (`overwrite="no"` now raises
  `TypeError`). A kept partial is fsync'd, then its directory. A reject before
  any chunk verified keeps no empty partial. It is documented that
  `keep_partial` does nothing for a file-object dst, and that the file-object
  spool lives in `$TMPDIR`.
- **I7, `iter_rehearsal(bytes)`.** bytes are always ciphertext. A bytes value
  that cannot be a stream but names an existing file raises `TypeError` (removed
  in rehearsal-finale L3: that check was a file-existence oracle)
  ("pass the path as str or os.PathLike") instead of a confusing
  `UnsupportedVersion`.
- **I8, one-shot memory.** Documented: about 4× the blob at peak for a
  genuine `decrypt_rehearsal` (5× at chunk size 128) and about 2× for
  `encrypt_rehearsal`. `max_chunk_size` stays opt-in (default `None`).
- **Not fixed, on purpose: `load_seed()`'s unclosed file handle.**
  `load_seed` is in `MIX_CODE_FUNCS`, so touching its source would move
  `EXPECTED_MIX_SHA256`, `key_sig` and every v6/v7 blob. It stays as is (a
  `ResourceWarning` only under `-W error` / `-X dev`).

- Live `sneak_n2.py` SHA-256: `7ea3dd843b19b6712a00c535d6232da449972737ea54752217a913d8265c111f`.
- `EXPECTED_MIX_SHA256`: `fe93996970ecd92693b5f8f43ffb2cad5e96867f258a38b12637f1014b12b4c6` (unchanged).
- key_sig (demo seed): `340dc1e062502bb13462a94ba490c3dc` (unchanged).
- `EXPECTED_REHEARSAL_SHA256`: `dd02f7078f46f48c14ac6ca09243a72a56c7d378f476d4ec312c960c145f1a50` (was `584758f7…`).
- rehearsal_sig (demo seed): `1f8097d2d6554347d28b15b412641fcd` (was `4ed3c0f3…`).
- hello-world and movements-demo blobs: unchanged from octavo010.
- `rehearsal-demo.txt`: re-sealed with the **same** pickup and nonce as the
  rehearsal-fix sample. The header and both ciphertext chunks are identical;
  only the two tags differ.
- Score: `score/vectors.json`, score version 6, 72 vectors. The 64 étude
  vectors are unchanged. The 8 rehearsal vectors were regenerated, and only
  their tags differ from score version 5
  (`rehearsalpolish_verification/v8_compare.txt`: 8/8).
- Tests: 448/448 passed (live and a fresh copy; `python3 test_sneak_n2.py`, about 10 minutes). The new
  checks turn the rehearsal-fix attack's witnesses into regression tests.
- Witness rerun: `/workspace/rehearsalpolish_witness_rerun/` (L1, L2, I1–I8
  no longer reproduce).

```python
import sneak_n2 as N
for piece in N.iter_rehearsal("msg.oct", seed, ad=b"label", max_chunk_size=65536):
    sink.write(piece)          # verified; the stream is complete only when the loop ends
N.encrypt_rehearsal_file("in.bin", "out.oct", seed, workers=8, worker_timeout=120)  # FileExistsError if out.oct exists
N.decrypt_rehearsal_file("out.oct", "back.bin", seed, workers=8, overwrite=True)
```

---

## Previous revision — rehearsal-fix (2026-11-11, not frozen; attacked in `attacks_octavo_rehearsalfix/`)

Rehearsal-fix applies the fixes from the rehearsal attack
(`attacks_octavo_rehearsal/REPORT.md`: 0 High, 1 Medium, 3 Low, 6 Info, no
cryptographic break of v8). Most of them are in the file helpers and the
streaming API, not the cipher. The one format change is I1: the AD digest
now enters the per-chunk keys, tweaks and schedule nonce, so **every v8
ciphertext changed**. v8 was never published, so there is no legacy v8 path.
The round function is unchanged, **v6 and v7 are byte-identical to
octavo010**, and `EXPECTED_MIX_SHA256` and `key_sig` did not move. Still
N2 / SN2 (project name: Octavo), still homemade, **not for real secrets**
(use AES-GCM-SIV, age or libsodium). These fixes were attacked in
`attacks_octavo_rehearsalfix/` (2 Low, 9 Info, no cryptographic break);
rehearsal-polish applies that attack's fixes.
The picture was re-rendered.

- **M1 / L1, file helpers.** `encrypt_rehearsal_file` and
  `decrypt_rehearsal_file` no longer open the fixed names `dst.tmp` /
  `dst.partial`. Output to a dst path goes through a private temporary file
  made by `tempfile.mkstemp` in dst's own directory (`O_CREAT | O_EXCL |
  O_NOFOLLOW`, unique random dot-name, mode 0600). Only the temporary file the
  call itself created is ever removed, and only after checking that it is
  still the same inode. A symlink planted at the old names is never written
  through or removed. A symlink at dst is never followed. When src and dst are
  one file (same realpath, or the same `(st_dev, st_ino)` through a symlink,
  hard link or shared descriptor), the call raises `ValueError` before it
  writes anything. So `encrypt_rehearsal_file("report.tmp", "report")` and
  `decrypt_rehearsal_file("h.partial", "h")` now work and destroy nothing.
- **L2, file modes and durability.** Output is created 0600 whatever the
  source mode or umask. The file is fsync'd before it is moved into place, and
  the directory after. A new `overwrite=False` default makes an existing dst
  (including a symlink or a dangling symlink) raise `FileExistsError`; the
  no-clobber move uses `os.link`, which is atomic. With `overwrite=True`, dst
  is replaced with `os.replace`, and a symlink at dst is replaced, not
  followed. A directory dst is refused before any work. With
  `keep_partial=True`, the verified prefix is kept as `dst.partial` when that
  name is free (it is linked, never clobbered), otherwise under the call's own
  temporary name. Either way the path is set as `exc.partial_path`.
- **L3, the forgot-`finalize()` footgun.** The new `iter_rehearsal(src, seed,
  ad)` is a generator that always runs `finalize()`, so a stream cut anywhere
  (including exactly at a chunk boundary) raises `AuthError` from the loop.
  It takes a path, a file object, bytes, or an iterable of pieces. Leaving a
  `with RehearsalDecryptor(...)` block normally after data arrived but before
  `finalize()` raises `AuthError("stream not finalized")`. A decryptor that is
  garbage-collected in that state emits a `ResourceWarning`. `close()`
  abandons a stream on purpose. A file-object dst for `decrypt_rehearsal_file`
  is now buffered in an anonymous 0600 temporary file and receives nothing
  until the whole stream verifies; `stream_verified_prefix=True` restores the
  old write-as-you-go behaviour.
- **I3, one-shot verifies everything first.** `decrypt_rehearsal()` checks
  every chunk tag, the final chunk's included, before it decrypts any block. A
  forged final chunk after valid chunks now costs only HMACs (about 0.05 ms
  for a 9-chunk stream, against about 85 ms before). The streaming
  decryptor still finds a forged final chunk only at the end, because it keeps
  memory bounded.
- **I1, AD in the chunk keys.** `ad_digest = SHA-256(SN2/A || encode_ad(ad))`
  is appended to both R-sponge inputs:
  `sched || pickup || nonce || chunk_size32 || ad_digest` and
  `chunk || pickup || nonce || chunk_size32 || index64 || final8 || ad_digest`.
  So the same pickup and nonce under two ADs now give unrelated blocks. Nonce
  reuse under the same AD is still not misuse-resistant (see SECURITY.md).
- **I2, workers.** `workers` is capped at `min(32, os.cpu_count())`, and
  workers start lazily, at most one per chunk in the batch. A worker is a
  fresh interpreter (`python -I -B -c …`, started with `subprocess`), never a
  fork. It loads the same `sneak_n2.py`, must report the same rehearsal
  digest, and receives only the stream's `Schedule` round material and
  tweak-masked blocks. It never gets the seed, the AD, a MAC key, a tweak or
  plaintext. `multiprocessing` spawn and forkserver were not used, because
  they re-run the caller's unguarded `__main__` in every worker. Workers exit
  when the stream finalizes, is rejected or closed, or is garbage-collected.
- **I4, receiver limit.** `RehearsalDecryptor`, `decrypt_rehearsal`,
  `iter_rehearsal` and `decrypt_rehearsal_file` take an optional
  `max_chunk_size`. A header that declares a larger chunk size is rejected at
  the header (`AuthError("chunk size above max_chunk_size")`), before anything
  is buffered.
- **I5 / I6:** nothing required; unchanged.

- Live `sneak_n2.py` SHA-256: `81686d301c6d43746a8e691223d61e53cca7093a9e187c29a014d6d404078539`.
- `EXPECTED_MIX_SHA256`: `fe93996970ecd92693b5f8f43ffb2cad5e96867f258a38b12637f1014b12b4c6` (unchanged).
- key_sig (demo seed): `340dc1e062502bb13462a94ba490c3dc` (unchanged).
- `EXPECTED_REHEARSAL_SHA256`: `584758f7550f51913da0b723e8c90d73bf296aa1ecde1963ab03cfe0b1ef527e` (was `e767ae50…`).
- rehearsal_sig (demo seed): `4ed3c0f3817acda643a5c44a50c55f57` (was `d33225ce…`).
- hello-world and movements-demo blobs: unchanged from octavo010.
- `rehearsal-demo.txt`: regenerated (v8 changed), same plaintext, AD and chunk size.
- Score: `score/vectors.json`, score version 5, 72 vectors (the 64 étude
  vectors unchanged, the 8 rehearsal vectors regenerated).
- Tests: 437/437 on the live tree and on a fresh copy (`python3 test_sneak_n2.py`, about 9 minutes). The new checks turn the rehearsal attack's witnesses into regression tests.

```python
import sneak_n2 as N
for piece in N.iter_rehearsal("msg.oct", seed, ad=b"label", max_chunk_size=65536):
    sink.write(piece)          # verified; the stream is complete only when the loop ends
N.encrypt_rehearsal_file("in.bin", "out.oct", seed, workers=8)                  # FileExistsError if out.oct exists
N.decrypt_rehearsal_file("out.oct", "back.bin", seed, workers=8, overwrite=True)
```

---

## Previous revision — rehearsal (2026-11-11, not frozen; attacked in `attacks_octavo_rehearsal/`)

Rehearsal adds a **streaming mode**, format version 8, that lifts the
1,040,384-byte movements cap. It is built STREAM-style (in the spirit of
Hoang–Reyhanitabar–Rogaway–Vizar online AE) on the unchanged 16-round
staff-core and the existing outer pieces (pickup, domain-U commitment,
HMAC-SHA256 tags, clef). Still N2 / SN2 (project name: Octavo), still
homemade, **not for real secrets** (use AES-GCM-SIV, age or libsodium).
Rehearsal itself had **not been attacked yet** when this section was written (it was then: see the rehearsal-fix section above). The picture was re-rendered.

**v6 and v7 are byte-identical to octavo010.** None of the rehearsal code is
reachable from `MIX_CODE_ROOTS`, so `EXPECTED_MIX_SHA256` and `key_sig` did
not move, and the tests compare 18 fixed-pickup v6/v7 blobs against the
frozen octavo010 module byte for byte (plus the hello-world and
movements-demo samples and the 64 existing score vectors).

- **Header (72 bytes):** `version(1)=8 || SN2(3) || pickup(16) || nonce(16) || commit(32) || chunk_size(4, uint32be)`.
  The pickup and the per-stream nonce are fresh for every stream (there is
  no SIV nonce: a stream cannot be hashed before it is sent).
- **Commitment:** `HMAC-SHA256(K_commit, U || 8 || SN2 || pickup || nonce || encode_ad(ad) || chunk_size32)`,
  same seed-only `K_commit` as v6/v7.
- **Chunks:** fixed size (default 64 KiB; any multiple of 128 from 128 bytes
  to 1 MiB). A non-final chunk is `ct(chunk_size) || tag(32)` and carries
  exactly `chunk_size` bytes; the final chunk carries 0 … chunk_size−1
  bytes, padded `msg || 0x80 || zeros` to a multiple of 128, plus its tag.
  Every stream has exactly one final chunk (the empty stream is 232 bytes).
- **Per-chunk keys** (output split: first 32 bytes MAC key, then one 128-byte tweak per block; schedule nonce = 16 bytes; see Implementer's reference R7): a new sponge domain `R` over
  `chunk || pickup || nonce || chunk_size32 || index64 || final8` gives the
  chunk MAC key and one 128-byte tweak per block. Blocks are
  `E(P ⊕ T) ⊕ T` under one per-stream `Schedule` (its nonce also comes from
  domain `R`). The chunk tag is HMAC over
  `clef || rehearsal_sig || 8 || SN2 || pickup || nonce || commit || chunk_size32 || index64 || final8 || SHA-256(SN2/A || encode_ad(ad)) || ct`.
  So truncation, reordering, duplication, cross-stream splicing and
  chunk-size changes all fail.
- **API:** `RehearsalEncryptor` / `RehearsalDecryptor` (`update` /
  `finalize`, optional `workers=N` process pool, byte-identical output),
  `encrypt_rehearsal` / `decrypt_rehearsal` (one-shot, all-or-nothing) and
  `encrypt_rehearsal_file` / `decrypt_rehearsal_file`. The decryptor never
  releases plaintext from a chunk before its tag (and, for chunk 0, the
  commitment) verifies. A stream cut early yields only verified,
  chunk-aligned prefix chunks from `update()`, then `finalize()` raises
  `AuthError`. The file helper writes to `dst.partial` and renames only on
  success (replaced in rehearsal-fix by a private mkstemp file; see above).
- **Rejects:** a version byte other than 8 raises `UnsupportedVersion`, as
  every other decrypt API does. Everything else is `AuthError`, a
  `Rejected`. Chunk 0 always computes both the commitment and its tag
  before one combined reject (commit-fail / tag-fail / ct-fail medians
  agree within a few percent).
- **Limits:** chunk size 128 B … 1 MiB, at most 2^24 chunks per stream
  (final included; 1 TiB at the default size), AD ≤ 65,536 bytes.
  Throughput is pure-Python slow: about 19 KB/s per core to encrypt and
  13 KB/s to decrypt; a 5 MB stream took about 37 s to encrypt and 53 s to
  decrypt with `workers=8`.
- **Attestation:** rehearsal has its own digest
  `EXPECTED_REHEARSAL_SHA256` over everything reachable from
  `REHEARSAL_CODE_ROOTS` plus the live mix digest, and its own seed-keyed
  `rehearsal_signature` (domain `H`) hidden in every chunk tag.
- **Études:** no streaming mode (not trivial to key-separate, so left out).

Also fixed in this revision (docs and labels only): ATTACKS.md now covers
the whole series through octavo010; the module docstring no longer calls
the whole scheme "unreviewed" (the round function had one independent,
non-expert review; the outer layer only in-house attacks); the movements
timings above use the exact recorded values; and the FEATURES nonce entry
names the real SIV inputs.

- Live `sneak_n2.py` SHA-256: `85a67178ab21399603629c31b55335276c8c792b7770d468dc08eb092047030f`.
- `EXPECTED_MIX_SHA256`: `fe93996970ecd92693b5f8f43ffb2cad5e96867f258a38b12637f1014b12b4c6` (unchanged).
- key_sig (demo seed): `340dc1e062502bb13462a94ba490c3dc` (unchanged).
- `EXPECTED_REHEARSAL_SHA256`: `e767ae50e25cd04681b6565ec78f11a9ee9d235f6d3278f2e3e9ec458c3f682e`.
- rehearsal_sig (demo seed): `d33225ce751062f359fd0b937f5ba337`.
- hello-world and movements-demo blobs: unchanged from octavo010.
- New sample: `rehearsal-demo.txt` (v8, chunk size 128, AD `rehearsal-demo`).
- Score: `score/vectors.json`, score version 4, 72 vectors (the 64 étude
  vectors unchanged, plus 8 live rehearsal vectors).
- Tests: 414/414 on the live tree and on a fresh copy (`python3 test_sneak_n2.py`, about 9 minutes).

```python
import sneak_n2 as N
enc = N.RehearsalEncryptor(seed, ad=b"label")          # chunk_size=65536
stream = enc.update(part1) + enc.update(part2) + enc.finalize()
dec = N.RehearsalDecryptor(seed, ad=b"label")
plain = dec.update(stream) + dec.finalize()             # AuthError if cut or forged
N.encrypt_rehearsal_file("in.bin", "out.oct", seed, workers=8)
N.decrypt_rehearsal_file("out.oct", "back.bin", seed, workers=8)
```

---

## Previous revision — conductor-polish (2026-11-11, frozen as octavo010)

This section supersedes the conductor section below. It applies the
suggested fixes from the conductor attack
(`/workspace/attacks_octavo_conductor`, 0 High / 0 Medium / 3 Low / 7 Info).
**The round function and the v6/v7 wire formats are unchanged**: the same
seed, pickup and input give the same nonce, commitment and 16-round
ciphertext byte for byte; only the key_sig-bound tags, cadences and coda
moved. Still N2 / SN2 (project name: Octavo), still homemade, **not for
real secrets** (use AES-GCM-SIV, age or libsodium). The picture was
re-rendered.

- **Equal-time movements rejects (L1).** `decrypt_movements()` and
  `Etude.decrypt_movements()` always compute the commitment and the coda,
  combine them without short-circuit and raise one
  `AuthError("authentication failed")`. Nothing is decrypted before both
  pass. Commitment-fail vs coda-fail medians (`test_results.txt`, 4,000
  interleaved trials per class): 4.84 µs vs 11.87 µs before, 12.45 µs vs
  12.42 µs after (3 movements); 5.22 µs vs 14.75 µs before, 14.70 µs vs
  14.68 µs after (10 movements).
- **`LegacyFormatWarning` is a `UserWarning` (L2)**, so it is shown by
  default, including when a library module calls a legacy helper.
- **Fixed-width mask unpad (L3).** Same results as the old rule on every
  length, about 12× faster, and the L=0 vs L=127 gap fell from about
  780 ns to under 100 ns.
- **Private legacy bodies are gated and version-pinned (I2).**
  `_decrypt_legacy_v2/_v3` and `Etude._decrypt_legacy_block/_movements`
  need `allow_noncommitting=True`, warn, and open only their own version
  byte (the étude ones also apply the demo-seed gate).
- **`Rejected` (I3).** `AuthError`, `DecodeError` and `UnsupportedVersion`
  share the parent `Rejected(ValueError)`. SECURITY.md recommends an
  allowlist or cutoff for any legacy fallback, never
  `except UnsupportedVersion`.
- **Legacy étude end date (I1).** The legacy étude helpers are removed in
  the first post-octavo010 revision that touches `etudes.py`, and no
  later than 2027-03-01.
- **Seed cache keyed on inode and ctime (I4)**, **16-entry LRU memo with
  étude keys never memoized (I5)**, and **read-only `Etude.lab_seed`
  (I6)**.

Because attested source changed (movements decrypt, legacy gates, unpad,
seed cache, the new `Rejected` and `_DerivedKey` classes),
`EXPECTED_MIX_SHA256` and `key_signature` moved.

- Live `sneak_n2.py` SHA-256: `c07707bfde75ed4b77a4ad4f09797526f9fabe1509914fb3a49fa5288bd39d50`.
- `EXPECTED_MIX_SHA256`: `fe93996970ecd92693b5f8f43ffb2cad5e96867f258a38b12637f1014b12b4c6`.
- key_sig (demo seed): `340dc1e062502bb13462a94ba490c3dc`.
- hello-world pickup `2b87dc4e184cd78e6c77b829273b17a3`, nonce `d4a86fc3847623035bbe3a19ceda33b1` (empty AD; same commitment and ciphertext as conductor, new tag).
- movements-demo pickup `ed535a481e4373d21f0b7d05272735ee` (same ciphertext, new cadences and coda).
- Score: `score/vectors.json` (64 vectors, score version 3, regenerated; étude bytes unchanged).

---

## Previous revision — conductor (2026-11-11)

This section supersedes the tuning-fix section below. It applies the fixes
from the tuning-fix attack (`/workspace/attacks_octavo_tuningfix`) and the
conductor's mark constant-time review (`/workspace/review_octavo_conductor`).
**The round function is unchanged**: the same seed, nonce and input still
produce the same 16-round ciphertext, and the hello-world and
movements-demo samples keep their pickup, nonce, commitment and ciphertext
byte for byte (only the key_sig-bound tag, cadences and coda moved). Live
wire formats are unchanged: single-block **v6, 228 bytes**; movements
**v7, 72-byte header**. Still N2 / SN2 (project name: Octavo), still
homemade, **not for real secrets** (use AES-GCM-SIV, age or libsodium).
The picture was re-rendered.

- **Equal-time single-block rejects (review M1).** `decrypt()` always
  computes and compares both the commitment and the tag, combines the two
  results without short-circuit, and raises one
  `AuthError("authentication failed")`. Commitment-fail and tag-fail now
  cost the same; before, they took about 8 µs and 24 µs. No `Schedule` is
  built until both pass. Movements keep commitment-first (so a wrong key
  never walks a large body); timing there still reveals which stage failed,
  as documented in SECURITY.md.
- **Études are key-separated (attack Low 1).** Every étude derives its own
  key `K_e = StaffSponge(b"E", seed, rounds‖15 zero bytes).take(128)` and
  uses it for clef, commitment key, MAC key, `key_sig` (the tag binds `key_sig(K_e)`, not key_sig(seed)), `Schedule`, theme, tweak,
  cadence and coda. The étude version byte is hashed into the SIV nonce.
  An étude can no longer decrypt or unpermute a live ciphertext, and a
  reduced-round étude given a live pickup no longer reproduces that blob's
  nonce or round keys. Études refuse `seed=None` and the public demo seed
  unless the handle is made with `etude(r, lab_seed=True)`. New étude
  bytes: `0x82`/`0x84`/`0x86`/`0x90` (single-block) and
  `0x83`/`0x85`/`0x87`/`0x91` (movements). The never-published tuning-fix
  étude bytes `0xA*`/`0xB*` are rejected. The 16-round étude permutation
  is still the live 16-round core, keyed by `K_e`.
- **`Etude(r)` pins its round count (attack Info 5).** `decrypt`,
  `decrypt_movements` and the legacy étude helpers reject another round
  count's blob with `UnsupportedVersion("étude round count mismatch")`.
- **Legacy hygiene (attack Info 3).** `UnsupportedVersion` is a
  `ValueError` but no longer an `AuthError`, so an `except AuthError:`
  handler cannot fall into a legacy path by accident. `decrypt_legacy`,
  `decrypt_movements_legacy` and the `Etude` equivalents require
  `allow_noncommitting=True` (otherwise `ValueError`) and emit
  `LegacyFormatWarning` (a `DeprecationWarning`). The published octavo009
  v2/v3 and `0xE*`/`0xF*` samples still open that way.
- **Constant-structure unpad (review L4).** `_unpad_block` checks the
  length byte and padding with masks over all 127 bytes; movements decode
  every block before one combined `DecodeError` decision.
- **Seed caching (review I3).** The default seed file is parsed once
  (cached by path, mtime and size), and validated seeds are remembered in a
  bounded set.
- **Not applied, documented as port requirements:** secret-indexed S-boxes
  (M2), the GF(2^8) table (L1: a masked-doubling multiply is bit-identical
  and tested, but about 3× slower in CPython), rotations (L2), schedule
  rejection sampling (L3) and permutation addressing (L5). See SECURITY.md,
  "Rust port requirements".
- **The default seed is a public demo seed.** `sneak1024-seed.txt` is
  published in full in `score/vectors.json`. Anything encrypted with
  `seed=None` is readable by anyone.

Because attested wrapper source changed (decrypt, legacy gates, unpad,
seed cache), `EXPECTED_MIX_SHA256` and `key_signature` moved. The
16-round permutation did not.

- Live `sneak_n2.py` SHA-256: `469c7b0b3bc755966a8274703e64e187fd79b805c0807cbe6bc391d4a43ae062`.
- `EXPECTED_MIX_SHA256`: `53df74e18aa01bc0de218680fe88af6f4d166f7ad5cac70d81f43c5575fae797`.
- key_sig (demo seed): `46d1acfb174975057fb7b63cf2002d74`.
- hello-world pickup `2b87dc4e184cd78e6c77b829273b17a3`, nonce `d4a86fc3847623035bbe3a19ceda33b1` (empty AD; same ciphertext as tuning-fix, new tag).
- movements-demo pickup `ed535a481e4373d21f0b7d05272735ee` (same ciphertext, new cadences and coda).
- Score: `score/vectors.json` (64 vectors, score version 3, regenerated under étude keys). Lab API: `etudes.etude(rounds, lab_seed=...)`.

---

## Previous revision — tuning-fix (2026-11-11)

Wrapper change only: the 16-round function, S-boxes, schedule, mixes, bow,
rehair and cross-staff layers are unchanged from the tuning / etudes /
movements-polish revisions. The same seed, nonce and input still produce
the same ciphertext. Still homemade. **Not for real secrets.** Use
AES-GCM-SIV, age or libsodium. The picture was redrawn from the new
hello-world sample.

### Tuning-fix (AD-bound key commitment, unified errors, legacy opt-in)

A current blob can only ever open under one key, and confirming that key
from a captured blob requires the associated data. The construction is:

- `K_commit = StaffSponge(b"U", seed, 16 zero bytes).take(32)`
  (seed-only, like the clef; domain letter `U` is unused elsewhere).
- Single-block:
  `commit = HMAC-SHA256(K_commit, b"U" || version || SN2 || pickup || nonce || encode_ad(ad))`
- Movements:
  `commit = HMAC-SHA256(K_commit, b"U" || version || SN2 || pickup || nonce || encode_ad(ad) || nmov32)`
  The movement count is bound so a rewritten `nmov` fails the commitment
  before the body is parsed. Ciphertext stays out, so a wrong key still
  returns before a huge body is walked.
- `decrypt` and `decrypt_movements` check the commitment with
  `hmac.compare_digest` **first**, after the version and length checks and
  before any tag, cadence, coda, MAC-key or `Schedule` work.
- Commitment, tag, cadence and coda failures all raise
  `AuthError("authentication failed")`. The exception type and message do
  not distinguish a wrong key from wrong associated data. Structural
  errors (bad length, bad version prefix, bad movement count) and
  `UnsupportedVersion` keep their own messages.
- The single-block tag is still
  `HMAC-SHA256(mac_key, clef || key_sig || version || SN2 || pickup || nonce || commit || ct || encode_ad(ad))`.
  Movements cadences and the coda likewise cover the commitment, placed right after the nonce
  (`… ‖ pickup ‖ nonce ‖ commit ‖ index64 ‖ final8 ‖ …` and `… ‖ nonce ‖ commit ‖ nmov32 ‖ …`;
  `final` is one byte; see Implementer's reference R6).

### Formats

- Single-block **version 6**, 228 bytes:
  `version(1) || SN2(3) || pickup(16) || nonce(16) || commit(32) || ct(128) || tag(32)`.
  Offsets: pickup `[4:20]`, nonce `[20:36]`, commit `[36:68]`,
  ciphertext `[68:196]`, tag `[196:228]`.
- Movements **version 7**:
  `version(1) || SN2(3) || pickup(16) || nonce(16) || commit(32) || nmov(4) || (ct(128)||cadence(32))*nmov || coda(32)`.
  `nmov` is at `[68:72]`; the header is 72 bytes.

### Legacy and unpublished formats

Default `decrypt()` / `decrypt_movements()` accept only versions 6 and 7.
Everything else, including published version-2 / version-3 blobs and the
unpublished tuning versions 4 and 5, raises `UnsupportedVersion`.

`decrypt_legacy()` and `decrypt_movements_legacy()` are the transition
helpers for published octavo009 v2/v3 samples. They have no commitment.
Their tags bind the frozen octavo009 mix digest `LEGACY_MIX_SHA256 =
4e9a7ded574924fe9635e2b7b908ba7c5fa5c489062137203d3ce03341a06ee6`
(key_sig `d8a1358aae4116aaafcee90ec74a4d8e` on the demo seed). They are
**not** key-committing and must not be used for new messages.

Unpublished v4/v5 blobs are rejected by those helpers too. They were
never frozen or pushed, and the new commitment input would not verify a
v4/v5 commitment. Accepting them on the default path would leave a hole
in the key-commitment story, which is why they are refused outright.

### Études and the score

Études also carry the AD-bound (and, for movements, nmov-bound)
commitment and use new version bytes:

- single-block: `0xA2` (2), `0xA4` (4), `0xA6` (6), `0xB0` (16)
- movements: `0xA3` (2), `0xA5` (4), `0xA7` (6), `0xB1` (16)

Pre-tuning étude bytes (`0xE2`/`0xE4`/`0xE6`/`0xF0` and
`0xE3`/`0xE5`/`0xE7`/`0xF1`) open only through `Etude.decrypt_legacy()` /
`decrypt_movements_legacy()`, with the frozen key_sig; they are not
key-committing. Unpublished tuning étude bytes (`0xC2`/`0xC4`/`0xC6`/`0xD0`
and `0xC3`/`0xC5`/`0xC7`/`0xD1`) are rejected. `decrypt` /
`decrypt_movements` reject every étude version as `UnsupportedVersion`.
The published score in `score/vectors.json` was regenerated (still 64
vectors). A 16-round étude permutation, and the ciphertext of a 16-round
étude with the same seed, pickup and message, remain byte-identical to
the live full-round cipher. Commitments and tags differ because they
bind the étude version byte (and now also AD / nmov).

### FEATURES

The picture-header strings now also say
`tuning: HMAC-U commitment over version‖SN2‖pickup‖nonce‖AD (and nmov); checked first`.
`REVISION` is `tuning-fix` (2026-11-11). Those labels remain in
`_ATTEST_SKIP`. Because attested wrapper source, version numbers and the
new public legacy helpers changed, `sha256(mix_description())`,
`EXPECTED_MIX_SHA256` and `key_signature` moved. The round function
did not.

### Identifiers

- Live `sneak_n2.py` SHA-256: `e845419417b9d9d157636d7863c26dcb605f99767d54a5e61f3c5df397b24221`
- `EXPECTED_MIX_SHA256`: `947eb322addb5fd5177dd5fde4ca6e6593429088cbb009c26113154995f3d62b`
- key_sig (demo seed): `37e14a077a546e12a40c8013e78e949b`
- hello-world pickup `2b87dc4e184cd78e6c77b829273b17a3`, nonce `d4a86fc3847623035bbe3a19ceda33b1` (empty AD)
- movements-demo (188-byte plaintext, 2 movements, 424-byte blob) pickup `ed535a481e4373d21f0b7d05272735ee`
- Score: `score/vectors.json` (64 vectors, regenerated)

---

## Previous revision — tuning (2026-11-11)

Wrapper change only: the 16-round function, S-boxes, schedule, mixes, bow,
rehair and cross-staff layers are unchanged from the etudes / movements-polish
revisions. The same seed, nonce and input still produce the same ciphertext.
Still homemade. **Not for real secrets.** Use AES-GCM-SIV, age or libsodium.
The picture was redrawn from the new hello-world sample.

### Tuning (key commitment)

A current blob can only ever open under one key. The construction is:

- `K_commit = StaffSponge(b"U", seed, 16 zero bytes).take(32)`
  (seed-only, like the clef; domain letter `U` is new and unused elsewhere).
- `commit = HMAC-SHA256(K_commit, b"U" || version || SN2 || pickup || nonce)`
  (32 bytes). The domain letter is pinned in the HMAC input so this MAC
  cannot be confused with the `M` / `D` / `O` tags.
- `decrypt` and `decrypt_movements` check the commitment with
  `hmac.compare_digest` **first**, after the version and length checks and
  before any tag, cadence, coda, MAC-key or `Schedule` work. Failure raises
  `CommitError` ("commitment mismatch"), a subclass of `AuthError`.
- The single-block tag is
  `HMAC-SHA256(mac_key, clef || key_sig || version || SN2 || pickup || nonce || commit || ct || encode_ad(ad))`.
  Movements cadences and the coda likewise cover the commitment, placed right after the nonce
  (`… ‖ pickup ‖ nonce ‖ commit ‖ index64 ‖ final8 ‖ …` and `… ‖ nonce ‖ commit ‖ nmov32 ‖ …`;
  `final` is one byte; see Implementer's reference R6).

Associated data is not in the commitment: a wrong AD still fails the tag
after a passing commitment check. That keeps "wrong key" and "wrong AD"
as distinct errors.

### Formats

- Single-block **version 4**, 228 bytes:
  `version(1) || SN2(3) || pickup(16) || nonce(16) || commit(32) || ct(128) || tag(32)`.
  Offsets: pickup `[4:20]`, nonce `[20:36]`, commit `[36:68]`,
  ciphertext `[68:196]`, tag `[196:228]`.
- Movements **version 5**:
  `version(1) || SN2(3) || pickup(16) || nonce(16) || commit(32) || nmov(4) || (ct(128)||cadence(32))*nmov || coda(32)`.
  `nmov` is at `[68:72]`; the header is 72 bytes.

### Legacy compatibility

Version-2 single-block (196-byte) and version-3 movements blobs still
decrypt. They have no commitment. Their tags bind the frozen octavo009
mix digest `LEGACY_MIX_SHA256 =
4e9a7ded574924fe9635e2b7b908ba7c5fa5c489062137203d3ce03341a06ee6`
(key_sig `d8a1358aae4116aaafcee90ec74a4d8e` on the demo seed). They are
**not** key-committing. Version 1 and any other version byte still raise
`UnsupportedVersion`. This is deliberate: the round function did not
change, so previously published v2/v3 samples should still open, with
the lack of key commitment documented.

### Études and the score

Études also carry a commitment and use new version bytes:

- single-block: `0xC2` (2), `0xC4` (4), `0xC6` (6), `0xD0` (16)
- movements: `0xC3` (2), `0xC5` (4), `0xC7` (6), `0xD1` (16)

Pre-tuning étude bytes (`0xE2`/`0xE4`/`0xE6`/`0xF0` and
`0xE3`/`0xE5`/`0xE7`/`0xF1`) still open, with the frozen key_sig.
`decrypt` / `decrypt_movements` reject every étude version as
`UnsupportedVersion`. The published score in `score/vectors.json` was
regenerated (still 64 vectors). A 16-round étude permutation, and the
ciphertext of a 16-round étude with the same seed, pickup and message,
remain byte-identical to the live full-round cipher. Commitments and
tags differ because they bind the étude version byte.

### FEATURES

The picture-header strings now also say
`HMAC tag over clef‖key_sig‖version‖SN2‖pickup‖nonce‖tuning‖ct‖AD`
and `tuning: HMAC-U commitment checked first`.
`REVISION` is `tuning` (2026-11-11). Those labels remain in
`_ATTEST_SKIP`. Because attested wrapper source and new constants
(`COMMIT_LEN`, `COMMIT_DOMAIN`, `LEGACY_MIX_SHA256`, version numbers,
blob sizes, and the new helpers) changed, `sha256(mix_description())`,
`EXPECTED_MIX_SHA256` and `key_signature` moved. The round function
did not.

### Identifiers

- Live `sneak_n2.py` SHA-256: `53d0f3afbef1166bade608123d008fe229123a2e36cc9acd08b5e599ce0ad10c`
- `EXPECTED_MIX_SHA256`: `edbf9b90d95640e1c2c0595a49a956f987356df5b0d1c2cf0750744e74b1e1b9`
- key_sig (demo seed): `5af75cc47068872de8a7513365cc9a03`
- hello-world pickup `bba68569633acd16123080de10fedc2e`, nonce `00fe980e268c6dbf21b47ecab3577d9e` (empty AD)
- movements-demo (188-byte plaintext, 2 movements, 424-byte blob) pickup `2e3efbd2330156584528c24def9ab9a3`
- Score: `score/vectors.json` (64 vectors, regenerated)

---

## Previous revision — etudes (2026-11-11)

Documentation and lab-API addition only: the 16-round function, S-boxes,
schedule, mixes, bow, rehair, cross-staff layers and the full-round
wrappers (`encrypt`, `decrypt`, `encrypt_movements`, `decrypt_movements`
and their helpers) are unchanged from movements-polish. Still homemade.
**Not for real secrets.** Use AES-GCM-SIV, age or libsodium.
The picture was redrawn so the header shows this revision. The
hello-world and movements-demo blobs are the same bytes as
movements-polish and still open.

### Études (reduced-round variants)

`etudes.py` publishes `etude(rounds)` for `rounds` in `{2, 4, 6, 16}`.
Any other round count is rejected. These are intentionally weakened and
are for cryptanalysis only. They are not selectable from the normal
encrypt or decrypt APIs.

The handle offers `permute` / `unpermute` (raw 128-byte keyed
permutation plus whitening), `encrypt` / `decrypt` (single-block AEAD)
and `encrypt_movements` / `decrypt_movements`. A reduced-round call uses
the first `rounds` keys of a full 16-round `Schedule`, then the same
whitening the full cipher uses (squeezed after all 16 rounds of schedule
material), which is the existing `encrypt_grid(..., rounds=)` behaviour.

Étude blobs keep the live layout but start with a distinct version byte:

- single-block: `0xE2` (2), `0xE4` (4), `0xE6` (6), `0xF0` (16)
- movements: `0xE3` (2), `0xE5` (4), `0xE7` (6), `0xF1` (16)

`decrypt` and `decrypt_movements` reject those as `UnsupportedVersion`.
Étude decrypt likewise rejects ordinary version-2 and version-3 blobs.
HMAC tags (and movements cadences and coda) bind the étude version byte.
The lab encrypt functions accept an optional fixed `pickup` so published
vectors are deterministic; the normal APIs still have no public pickup
argument.

A 16-round étude permutation, and the ciphertext of a 16-round étude
with the same seed, pickup and message, are byte-identical to the live
full-round cipher. Tags differ.

### Published score

`score/vectors.json` is a fixed set of 64 deterministic vectors: 16 raw
permutation vectors, 24 single-block AEAD vectors (lengths 0, 1, 127,
with and without AD) and 24 movements vectors (sizes 0, 128, 1000, 4096,
plus two with AD), each at 2, 4, 6 and 16 rounds. Large blobs are stored
as SHA-256 plus length. `score/generate_score.py` rebuilds the file.
The test suite regenerates the vectors in memory and compares them to
the committed score.

### FEATURES

The picture-header string now also says `études 2/4/6 (lab only)`.
`REVISION` is `etudes` (2026-11-11). Those labels remain in
`_ATTEST_SKIP`. Because no attested function source or mix data changed,
`sha256(mix_description())`, `EXPECTED_MIX_SHA256` and `key_signature`
are unchanged from movements-polish, and previous movements-polish
blobs still verify.

### Identifiers

- Live `sneak_n2.py` SHA-256: `38301026bad66f177e848a68ea4f56f78e28c43085bc0df3549737423eb83784`
- `EXPECTED_MIX_SHA256`: `4e9a7ded574924fe9635e2b7b908ba7c5fa5c489062137203d3ce03341a06ee6` (unchanged)
- key_sig (demo seed): `d8a1358aae4116aaafcee90ec74a4d8e` (unchanged)
- hello-world pickup `c9a332594dfc60c3f16795a3cba3b16b`, nonce `eeb1b7f8afbc85008b1258efe3dc038d` (empty AD; same blob as movements-polish)
- movements-demo (188-byte plaintext, 2 movements, 392-byte blob) pickup `5e223cf6d0e24a0defccc9fb0bbf735a` (unchanged)
- Score: `score/vectors.json` (64 vectors)

---

## Previous revision — movements-polish (2026-11-10)

Wrapper polish only: the 16-round function, S-boxes, schedule, mixes, bow,
rehair and cross-staff layers are unchanged from the movements revision and
from the outer-fix revision (octavo007).
Still homemade. **Not for real secrets.** Use AES-GCM-SIV, age or libsodium.
The picture was redrawn from the new hello-world sample.

Format version stays 3 and the blob layout is unchanged, but the coda HMAC
now includes every cadence byte, so earlier movements blobs fail closed.

### Cadence and coda (polished)

Each movement carries a cadence
`HMAC-SHA256(cad_key, clef || key_sig || version || SN2 || pickup || nonce || index64 || final || theme || ct || encode_ad(ad))`
with `cad_key = StaffSponge(b"D", seed, nonce).take(32)`.

The coda is
`HMAC-SHA256(coda_key, clef || key_sig || version || SN2 || pickup || nonce || nmov32 || ct_0 || … || ct_{n-1} || cadence_0 || … || cadence_{n-1} || encode_ad(ad))`
with `coda_key = StaffSponge(b"O", seed, nonce).take(32)`. It covers the header,
the movement count, every ciphertext, every cadence and the associated data.

`decrypt_movements` checks the version byte, length, magic and count, then
verifies the coda with `compare_digest`. The cadence key is derived only after
that check passes. Every cadence is then verified before constructing
`Schedule`. A junk blob is rejected without expanding 16 rounds of key material.
A cadence-only edit fails the coda check.

StaffSponge domains remain `b"T"` theme, `b"W"` tweak, `b"D"` cadence MAC key,
`b"O"` coda MAC key, plus `b"SN2/T"` and `b"SN2/I"` for theme chaining and the
tweak mid-hash. Existing domains `C`, `G`, `K`, `M`, `P` are unchanged.

### FEATURES

The picture-header string now says `movements: theme T; cadence HMAC-D over
theme‖index‖ct; coda HMAC-O over header‖count‖ct‖cadences‖AD`.
`REVISION` is `movements-polish` (2026-11-10). Those labels remain in
`_ATTEST_SKIP`.

Because the attested wrapper source (`_coda_tag`, `encrypt_movements`,
`decrypt_movements`) changed, `sha256(mix_description())` changed, so
`EXPECTED_MIX_SHA256`, `key_signature`, and every HMAC tag changed.
Previous movements and outer-fix / octavo007 blobs fail with **tag mismatch**
or **coda mismatch**. Single-block blobs are still version 2 (196 bytes).

### Identifiers

- Live `sneak_n2.py` SHA-256: `48cf88aca92a7157b3a4522d1afb3437deddb7a41852a4b9cfadfa305ac0b559`
- `EXPECTED_MIX_SHA256`: `4e9a7ded574924fe9635e2b7b908ba7c5fa5c489062137203d3ce03341a06ee6`
- key_sig (demo seed): `d8a1358aae4116aaafcee90ec74a4d8e`
- hello-world pickup `c9a332594dfc60c3f16795a3cba3b16b`, nonce `eeb1b7f8afbc85008b1258efe3dc038d` (empty AD)
- movements-demo (188-byte plaintext, 2 movements, 392-byte blob) pickup `5e223cf6d0e24a0defccc9fb0bbf735a`

---

## Previous revision — movements mode (2026-11-10)

Wrapper and mode addition only: the 16-round function, S-boxes, schedule, mixes, bow,
rehair and cross-staff layers are unchanged from the outer-fix revision (octavo007).
Still homemade. **Not for real secrets.** Use AES-GCM-SIV, age or libsodium.
The picture was redrawn from the new hello-world sample.

This adds a duplex / SpongeWrap-style multi-block mode named after musical movements.
Single-block `encrypt` / `decrypt` stay on format version 2 (196-byte blobs) and the
same padding, pickup, SIV nonce and HMAC string as outer-fix. Because the new mode is
attested (`encrypt_movements`, `decrypt_movements` and their helpers are in
`MIX_CODE_ROOTS` / `MIX_CODE_FUNCS`), `sha256(mix_description())` changed, so
`EXPECTED_MIX_SHA256`, `key_signature`, and every version-2 HMAC tag changed.
Outer-fix / octavo007 version-2 blobs fail with **tag mismatch**.

### API

`encrypt_movements(msg, seed=None, ad=b"", nonce=None)` and
`decrypt_movements(blob, seed=None, ad=b"")` take the same bytes-like types and
`MAX_AD_LEN` (65536) cap as the single-block API. Messages longer than
`MAX_MOVEMENTS_MSG` (8192 × 127 = 1,040,384 bytes) raise `ValueError`.
The empty message is one empty movement, so there is always at least one
movement and never a "zero movements vs one empty movement" ambiguity.

### Blob layout (format version 3)

`version(1)=3 || b"SN2" || pickup(16) || nonce(16) || nmov(uint32be) || (ct(128) || cadence(32))*nmov || coda(32)`.

A version-3 blob is rejected by `decrypt` as `UnsupportedVersion`, and a version-2
blob is rejected by `decrypt_movements` the same way, so the two formats cannot be
confused. Minimum size (one movement) is 232 bytes.

### Pickup, SIV nonce, theme, tweak

Pickup is still `_fresh_pickup()`. The synthetic nonce is
`SHA-256(clef || pickup || uint64be(len(msg)) || msg || encode_ad(ad))[:16]`.
The length prefix keeps the framing unambiguous for any payload up to the cap.
A caller-supplied nonce must equal that value.

The running state ("theme") starts as `StaffSponge(b"T", seed, nonce).take(128)`.
After each movement it absorbs that movement's ciphertext, index and final flag:
`theme' = StaffSponge(b"T", seed, SHA-256(b"SN2/T" || theme || ct || index64 || final)[:16]).take(128)`.
Each movement is also XOR-bound to a tweak
`StaffSponge(b"W", seed, SHA-256(b"SN2/I" || nonce || index64 || final)[:16]).take(128)`,
so the block input is `encode_block(chunk) XOR theme XOR tweak`. Chunks are 127 bytes
(the last may be shorter) and reuse the single-block length-byte plus zero padding,
so a final partial movement has no length ambiguity. One `Schedule(seed, nonce)`
encrypts every movement (duplex-style: one keyed permutation, evolving theme).

New StaffSponge domains: `b"T"` theme, `b"W"` tweak, `b"D"` cadence MAC key,
`b"O"` coda MAC key. Existing domains `C`, `G`, `K`, `M`, `P` are unchanged.

### Cadence and coda

Each movement carries a cadence
`HMAC-SHA256(cad_key, clef || key_sig || version || SN2 || pickup || nonce || index64 || final || theme || ct || encode_ad(ad))`
with `cad_key = StaffSponge(b"D", seed, nonce).take(32)`.

The coda is
`HMAC-SHA256(coda_key, clef || key_sig || version || SN2 || pickup || nonce || nmov32 || ct_0 || … || ct_{n-1} || encode_ad(ad))`
with `coda_key = StaffSponge(b"O", seed, nonce).take(32)`. It covers the header,
the movement count, every ciphertext and the associated data.

`decrypt_movements` checks the version byte, length, magic and count, then verifies
the coda and every cadence with `compare_digest` before constructing `Schedule`.
A junk blob is rejected without expanding 16 rounds of key material. After the tags
pass, each block is decrypted, un-XORed, checked for a well-formed length/padding,
concatenated, and checked against the synthetic SIV nonce.

Truncating, extending, flipping bits, reordering movements, dropping or duplicating
one, splicing a movement from another message, using the wrong seed or AD, or
presenting a version-2 blob all fail closed.

### FEATURES

The picture-header strings now also say `movements mode (v3 theme/cadence/coda)`.
`REVISION` is `movements` (2026-11-10). Those labels remain in `_ATTEST_SKIP`.

### Identifiers

- Live `sneak_n2.py` SHA-256: `e5dd55e13eb0aa8df140f99aab514629477fbc60e48454bc7180243ed9692eff`
- `EXPECTED_MIX_SHA256`: `f7049b7f4aede9ab1ecc778220c13e982dedd890becb4510d7f954d0b528bae2`
- key_sig (demo seed): `925d1cd5341a9126dfa731475ef8c4fb`
- hello-world pickup `fdb720ab5f5641df76b480010d7e8b4e`, nonce `65283ad51c8025a7cf369f44b2dac34c` (empty AD)
- movements-demo (188-byte plaintext, 2 movements, 392-byte blob) pickup `f3cc61bbbae5e9adf3fd26be68968a00`

---

## Previous revision — outer-layer fixes (2026-11-10)

Wrapper fixes only: the 16-round function, S-boxes, schedule, mixes, bow,
rehair and cross-staff layers are unchanged from the unused-B0 attestation
revision, the seed-only revision, and octavo006.
Still homemade. **Not for real secrets.** Use AES-GCM-SIV, age or libsodium.
The picture was redrawn from the new hello-world sample.

These close the two Minor findings and the FEATURES/AD-cap Info items from
`attacks_octavo_outer/REPORT.md`.

### Strict bytes-like inputs

`encrypt(msg, seed=None, nonce=None, ad=b"")` and `decrypt(blob, seed=None, ad=b"")`
require `msg`, `blob` and `ad` to be `bytes`, `bytearray` or `memoryview`.
Anything else, including `int`, `list`, `str` and `None`, raises `TypeError`.
Omitted AD still defaults to `b""`; empty and omitted AD remain the same.
`siv_nonce` applies the same rule to `msg`, `pickup` and `ad`.

### Verify the tag before expanding the schedule

`decrypt` now computes `mac_key = StaffSponge(b"M", seed, nonce).take(32)` and
checks the HMAC with `compare_digest` before constructing `Schedule`. The tag
string is unchanged: `clef || key_sig || version || SN2 || pickup || nonce || ct || encode_ad(ad)`.
On a mismatch the full 16-round schedule is never built. A valid blob still
builds `Schedule` after the tag passes (the MAC key is derived again inside
`Schedule`, same as before).

### Associated-data length cap

`MAX_AD_LEN = 65536`. Longer AD raises `ValueError("associated data too long
(max 65536 bytes)")` on encrypt and decrypt, before the tag is checked.

### FEATURES

The picture-header strings now say `SIV nonce from clef‖pickup‖msg‖AD` and
`HMAC tag over clef‖key_sig‖version‖SN2‖pickup‖nonce‖ct‖AD`. `REVISION` is
`outer-fix` (2026-11-10). Those labels remain in `_ATTEST_SKIP`.

Because the attested wrapper source and `MAX_AD_LEN` changed,
`sha256(mix_description())` changed, so `EXPECTED_MIX_SHA256`, `key_signature`,
and every HMAC tag changed. Previous unused-B0 / octavo006 version-2 blobs fail
with **tag mismatch**. The blob format is still version 2 (196 bytes).
`demo-nonce.txt` is unchanged.

### Identifiers

- Live `sneak_n2.py` SHA-256: `3e61bdcd151771001b9d0e0307bde5d2f373a1fa31c21ccb173b110e958cb7ed`
- `EXPECTED_MIX_SHA256`: `389b90afbc68ab02636b922a0331a7d7ed4f55d97db164a044cfbe1a096d1641`
- key_sig (demo seed): `42ded003543b35fa0695a2e767f4415e`
- hello-world pickup `f50732d765b08bbb2556fc989087f4fa`, nonce `b2ab07a9cc0d1f1e46b1812316eb69a8` (empty AD)

---

## Previous revision — unused-B0 attestation and picture (2026-11-10)

Attestation and picture only: the 16-round function, S-boxes, schedule, mixes,
bow, rehair and cross-staff layers are unchanged from the seed-only revision,
the info-fix revision, the packaging revision, and the beat-0 pressure-rotation
revision below.
Still homemade. **Not for real secrets.** Use AES-GCM-SIV, age or libsodium.
The picture was redrawn from the new hello-world sample.

`BARS[0]` no longer stores the unused field matrix `((1, 5), (1, 6))` that
`bar_mix` never applied. The slot is `None`, and `BARS_INV[0]` is `None`, so
the dead matrix is not hashed into `key_signature`. `_canon_data` encodes
set, frozenset, bytearray, memoryview, float and complex deterministically,
and raises `TypeError` for any other type.

Because those attested values and the `_canon_data` source changed,
`sha256(mix_description())` changed, so `EXPECTED_MIX_SHA256`, `key_signature`,
and every HMAC tag changed. Previous seed-only version-2 blobs fail with
**tag mismatch**. The blob format is still version 2 (196 bytes).
`demo-nonce.txt` is unchanged.

### Identifiers

- Live `sneak_n2.py` SHA-256: `3eb1da8fd3aec1c9b76a1e962b0973cdde15224e895672fad0aca0ba75f8798d`
- `EXPECTED_MIX_SHA256`: `a368523b89b85d2e7bbfa2f0c0934086c1908b83fac55d68b79d356e1a00f1b1`
- key_sig (demo seed): `f716aa939283e46ea7760717a22a7307`
- hello-world pickup `25e3a20bca148ff3931e8c2eaef008b0`, nonce `6eff97c6129e9a14ba3d75dd4e119490` (empty AD)

---

## Previous revision — seed-only path (2026-11-10)

Seed-path cleanup only: the 16-round function, S-boxes, schedule, mixes, bow,
rehair and cross-staff layers are unchanged from the info-fix revision, the
packaging revision, and the beat-0 pressure-rotation revision below.
Still homemade. **Not for real secrets.** Use AES-GCM-SIV, age or libsodium.
No picture redraw.

`load_seed()` with no argument now reads only `SEED_PATH` (`sneak1024-seed.txt`
next to this module). The previous fallback to `/workspace/sneak1024-seed.txt`
is gone. If the module-relative file is missing, `load_seed()` raises
(`FileNotFoundError`) instead of quietly loading another file. An explicit
`path` argument is unchanged.

Because `load_seed` is attested, `sha256(mix_description())` changed, so
`EXPECTED_MIX_SHA256`, `key_signature`, and every HMAC tag changed. Previous
info-fix version-2 blobs fail with **tag mismatch**. The blob format is still
version 2 (196 bytes). `demo-nonce.txt` is unchanged.

### Identifiers

- Live `sneak_n2.py` SHA-256: `082d5c808085500ab5f0516bc4d032e09a0b2dc466ed5c0df97c77818cdfb331`
- `EXPECTED_MIX_SHA256`: `90ebb01d5668d84d29567fafd4708eca90e949610085a0b6e0f7662d7950f8da`
- key_sig (demo seed): `55daf5b7fde67625397935b918af6c1a`
- hello-world pickup `6b8f46a0f6d032103e7bbd17dda25444`, nonce `a293ac73d853e5948e24223b9b158aab` (empty AD)

---

## Previous revision — info fixes (2026-11-09)

API and blob-version changes only: the 16-round function, S-boxes, schedule,
mixes, bow, rehair and cross-staff layers are unchanged from the packaging
revision and from the beat-0 pressure-rotation revision below.
Still homemade. **Not for real secrets.** Use AES-GCM-SIV, age or libsodium.

These close Info items 6 and part of 8 from `attacks_octavo_beat6/REPORT.md`.
Item 5 (guessable seeds) was already fixed. Item 7 (not constant-time) and the
rest of item 8 (one 127-byte block, no multi-block mode) are documented, not
redesigned. Review finding 6 is unchanged.

### Hardened pickup

`encrypt` no longer uses `os.urandom(16)` as the pickup itself. Each call
computes

```
pickup = SHA-256(b"SN2/P" || os.urandom(16) || time_ns(8) || counter(8) || pid(4))[:16]
```

`counter` is a per-process monotonic integer starting at 1. Two encryptions in
the same process never share a pickup, even if the OS generator returns identical
bytes. The pickup remains 16 bytes in the blob. There is still no public
`pickup=` argument.

### Associated data

`encrypt(msg, seed=None, nonce=None, ad=b"")` and `decrypt(blob, seed=None, ad=b"")`.
AD is encoded unambiguously as `uint64be(len(ad)) || ad` (`_encode_ad`). That
encoding is appended:

- to the SIV nonce: `SHA-256(clef || pickup || encode_block(msg) || encode_ad(ad))[:16]`
- to the HMAC: `clef || key_sig || version || SN2 || pickup || nonce || ct || encode_ad(ad)`

AD is not stored in the blob. The caller must supply the same AD on decrypt.
Empty AD and omitted AD are identical. A wrong or missing AD fails the tag
(`AuthError: tag mismatch`) before any payload is returned.

### Blob format version 2

Blobs are still 196 bytes:

```
version (1 byte, FMT_VERSION = 2) || SN2 || pickup (16) || nonce (16) || ct (128) || tag (32)
```

Offsets are unchanged: version `[0:4]`, pickup `[4:20]`, nonce `[20:36]`,
ciphertext `[36:164]`, tag `[164:196]`. `decrypt` checks the first byte before
the length and before the tag. A blob whose first byte is not `2` — including
every version-1 196-byte blob and every older 195-byte `SN2...` blob — raises
`UnsupportedVersion("unsupported version")`.

### Timing side channels (Info 7)

Octavo is **not constant-time**. The round function uses 256-entry S-box table
lookups and data-dependent rotations in bow pressure (`r1` / `r2` are derived
from a pressure byte). Pure Python cannot provide a meaningful constant-time
implementation; bitsliced or masked replacements would still run in CPython's
interpreter and are out of scope. The HMAC comparison uses `hmac.compare_digest`.
That is the only deliberate constant-time step.

### Remaining format limits (Info 8)

A message is one 127-byte block. There is no multi-block mode, no streaming API
and no chunked associated-data API. Minimum overhead is 69 bytes (196 − 127).
AD itself can be any length because it is not stored in the blob.

### Identifiers

- Live `sneak_n2.py` SHA-256: `2d7c18e2c9a00146361bc7cdf0708af181fb692a1c121aadb200af1cc3a6a39f`
- `EXPECTED_MIX_SHA256`: `8c12ae0d2a88b0aed3bf6d14e2031903a18d801ee5c7f56c7fc34cb7437ac31c`
- key_sig (demo seed): `6fcc97151089539a8084e4cc3886921a`
- hello-world pickup `3f703b2e5515d2613767372de752343e`, nonce `0a08ea35ec9a2ac650773b407f6d93df` (empty AD)

---

## Previous revision — packaging (2026-11-09)

Packaging only: the 16-round function, S-boxes, schedule, mixes, bow, rehair and
cross-staff layers are unchanged from the beat-0 pressure-rotation revision below.
Still homemade. **Not for real secrets.** Use AES-GCM-SIV, age or libsodium.

Triggered by the independent review in [issue #1](https://github.com/Kromatikus/octavo/issues/1)
(@liqdmetal): no cipher break reported, but a fresh clone could not run the suite
or the advertised quick start.

### Seed path

`SEED_PATH` is `sneak1024-seed.txt` next to this module (`os.path.dirname(abspath(__file__))`).
`load_seed()` with no argument uses that file, and falls back to
`/workspace/sneak1024-seed.txt` only if the module-relative file is missing.
The runtime absolute value of `SEED_PATH` is listed in `_ATTEST_SKIP` and is
**not** hashed into `mix_description`, so two installs of the same source produce
the same `key_signature`.

### Key signature (cached, embedded)

`mix_description()` is still the canonical JSON of parameters plus length-framed
function sources and reachable module data. It is computed from source when
`inspect.getsource` works.

`EXPECTED_MIX_SHA256` is `sha256(mix_description())` stored in the module. It is
also in `_ATTEST_SKIP`, so the constant is not part of what it names
(chicken-and-egg). At import:

1. If source is readable, compute the digest and compare it to `EXPECTED_MIX_SHA256`.
   A mismatch raises `RuntimeError`.
2. If source is not readable (a `.pyc`-only install), use the embedded digest.

`key_signature(seed)` is `StaffSponge(b"G", seed, bytes.fromhex(digest)).take(16)`. **[Superseded — see Implementer's reference (2026-11-21), R1: live key_sig uses the pinned signature half fe939969… of KEY_SIG_PIN; rehearsal_sig uses domain H and a21cf6e7…]**
The sponge nonce is the 32-byte digest, not the full JSON. That is a packaging
change to the commitment encoding; the round function is untouched. Encrypt and
decrypt therefore no longer re-parse source on every call.

`MIX_CODE_ROOTS` includes `mix_description` so the description helpers and the
data they name stay in the closure. In-process monkeypatches after import still
change a fresh `mix_description()`, but they do **not** move the cached
`key_signature`. A changed *file* (with `EXPECTED_MIX_SHA256` left as
`TO_BE_FILLED` or updated) computes a new digest at import and so a new
`key_signature`.

### Blob format version

Blobs are 196 bytes:

```
version (1 byte, FMT_VERSION = 1) || SN2 || pickup (16) || nonce (16) || ct (128) || tag (32)
```

Offsets: version `[0:4]` (the version byte plus `SN2`), pickup `[4:20]`, nonce
`[20:36]`, ciphertext `[36:164]`, tag `[164:196]`.

`decrypt` checks the first byte before the length and before the tag. A blob
whose first byte is not `1` — including every older 195-byte `SN2...` blob —
raises `UnsupportedVersion("unsupported version")`. The HMAC authenticates
`clef || key_sig || version || SN2 || pickup || nonce || ct`. Sponge domain
strings remain `b"SN2/"`.

### Weak seeds

`_seed_bytes` rejects a 128-byte seed with fewer than 32 distinct nonzero bytes
(`ValueError: weak seed: need at least 32 distinct nonzero bytes`). Integer
`1` and the all-zero key are rejected. The published demo seed has 100 distinct
nonzero bytes and is accepted.

---

# Sneak staff-core N2: live specification

## Previous revision — beat-0 pressure rotation fix (2026-11-09)

This section supersedes everything below for the bow, including the beat-6 section that
follows. Still N2 / SN2 (project name: Octavo), still homemade, **not for real secrets** (use
AES-GCM-SIV, age or libsodium). `BOW_STROKES` unchanged; new `BOW_PRESSURE_ROT` and updated
`bow_pressure` / `unbow_pressure`. No table name, sponge domain, blob format or API changed.
No PNG, renderer, seed, frozen snapshot, attack folder, baseline, GitHub clone or demo-nonce
was changed; the picture is stale (previous revision's hello-world cells).

**Motivation** (`attacks_octavo_beat6/REPORT.md` §6). Three strokes share beat 0's rotations.
Proposed and lab-screened fix: distinct views of beat 0 before r1/r2.

**Live bow.**

```
BOW_STROKES      = (0,1,2),(2,3,4),(4,5,0),(6,7,0),(1,2,3),(3,4,5),(5,6,0)   # (i, j, pressure)
BOW_PRESSURE_ROT = (0,    0,    0,     3,     0,     0,     5    )           # per-stroke rotl of p
view = rotl8(pressure_byte, BOW_PRESSURE_ROT[stroke_index])
r1 = 1 + view%7 ; r2 = 1 + (view>>3)%7
u = (u + rotl8(v,r1)) & 255 ; v ^= rotl8(u,r2)
```

`(4,5,0)` uses `p`; `(6,7,0)` uses `rotl8(p,3)`; `(5,6,0)` uses `rotl8(p,5)`. Non-beat-0
readers use rot 0 (identity). `unbow_pressure` applies the same views in reverse stroke order.
Beat 0 is written only by stroke `(0,1,2)`, before every later reader, so the bow stays
invertible.

**No-singleton arguments** (any base, any delta, any tables). Each uses only "pressure byte
unchanged ⇒ rotations fixed" (still true under a fixed per-stroke function of p) and that
`x ↦ x+c`, `x ↦ x⊕c` are bijections:

* **Beat 0 (written).** Stroke `(0,1,2)` has fixed rotations (beat 2 unchanged), so
  `u = s0 + rotl(s1)` changes. Beat 0's final value is that `u`, and s1 changes. Stroke
  `(2,3,4)` is untouched, so `(1,2,3)` has fixed rotations: beat 1 changes, then beat 2
  changes. Neither is written again. Outputs 0, 1 and 2 change → two rehair pairs.
* **Beat 4 (written).** Stroke `(4,5,0)` reads beat 0, which beat 4 cannot reach before
  stroke 3, so its rotations are fixed. u3 changes and beat 5 changes. `(6,7,0)` is
  untouched. `(5,6,0)` has fixed rotations: beat 5 changes, then beat 6 changes. Outputs 5
  and 6 change → two pairs.
* **Beat 6 (written; unchanged by this fix).** Outputs 5 and 7 always change (pairs (4,5)
  and (6,7)). See the beat-6 section below.
* **Beat 7 / odd beats (written; unchanged).** See the beat-7 section below.
* **Beat 2 (measured only; partial proof).** If the bow's beat-0 output is unchanged
  (~15% of cases), strokes that read beat 0 are untouched and outputs 3 and 4 always change.
  Otherwise: measured ≥ 3 active pairs in all sampled cases; no complete written argument.

**Verified / identifiers.**
- Live `sneak_n2.py` SHA-256: `25cfe812ac6a5d5c22a26ba17440843f417dd44e060498850a78b68964612ff0`.
- key_sig: `1946c5ac57f19d045eeacd9e5ed823fb` (changes with `BOW_PRESSURE_ROT` and the bow
  sources; closure data names now 36, including `BOW_PRESSURE_ROT`).
- Previous sample pickup `d450337d…` → tag mismatch. Backup: `/tmp/sneak_n2_pre_beat0rot`.
- New hello-world pickup `7d4b4694011a7ab66e7f5f24c235c3f8`.
- Scan folder: `/workspace/sneak_n2/fix_beat0rot_verification/` — A: 0/534.8 M per even beat
  (2^21); B: 0 on all 8 beats (2^18); diffs beat 0/6/7 → 2^-10.19 / 2^-7.07 / 2^-7.33.
  Forced changes: beat 0→{0,1,2}, beat 4→{5,6}, beat 6→{5,7}. Does not modify any `attacks_*`.
- Tests: **237/237 passed**. Picture / `render_n2.py` untouched (stale).

**Honest limits.** Fixed-rotation ARX integrals/cubes when beat 0 is constant remain; this
fix only splits the shared `(r1,r2)`. Still homemade — use AES-GCM-SIV, age, or libsodium.

---


## Previous revision — beat-6 bow fix (2026-11-09)

This section supersedes everything below for the bow, including the beat-7 section that
follows. Still N2 / SN2 (project name: Octavo), still homemade, **not for real secrets** (use
AES-GCM-SIV, age or libsodium). One constant changed; no function, table name, sponge domain,
blob format or API changed. No PNG, renderer, seed, frozen snapshot, attack folder, baseline or
demo-nonce was changed; the picture is stale.

**What the attack found** (`attacks_octavo_beat7/REPORT.md`, issue 1). The beat-7 fix only
argued odd beats, and the strict test only scanned odd beats. A larger scan over all eight
beats found rare single-byte leaks from **beat 6**: about 1 in a million beat-6 changes
(19 in 16.7 M in the cleanest run; table-independent; 3 witnesses stayed single-byte under all
16 round tables). Mechanism, from witness `[90,8,17,194,106,100,92,5]`, beat 6 ^ 28: stroke
`(4,5,6)` read beat 6, so its r2 changed and beat 5 shifted; `(3,4,5)` happened to keep its
rotations; `(5,6,0)` then added the changed beat 6 into beat 5 and cancelled the shift. The
final bow delta `(…,0,36,18)` sat in rehair pair (6,7) with du = 2·dv, the Latin pair's
y-kernel, so exactly one byte changed. Same trap as the old beat-7 problem, one stroke earlier.

**The change.** Third bow stroke `(4,5,6)` -> `(4,5,0)` (pressure read from beat 0, which no
stroke writes after `(0,1,2)`). Live bow:

```
BOW_STROKES = (0,1,2),(2,3,4),(4,5,0),(6,7,0),(1,2,3),(3,4,5),(5,6,0)   # (i, j, pressure)
r1 = 1 + p%7 ; r2 = 1 + (p>>3)%7 ; u = (u + rotl8(v,r1)) & 255 ; v ^= rotl8(u,r2)
```

Stroke formula, rotations, order, the no-(7,0)-pair rule and the odd rehair are unchanged.
`unbow_pressure` still undoes the strokes in reverse; the pressure cell is never written by its
own stroke (beat 0 is only written by stroke 1, before every stroke that reads it), so
inversion is exact (tested: 20,000 random + uniform staffs two-sided, full-cipher round trips).

**Beat 6, by argument (any base, any delta, any tables).** Beat 6 is now read as pressure by no
stroke. Strokes 1-3 don't touch it. `(6,7,0)` has fixed rotations (beat 0 unchanged), so
u = s6 + rotl(s7) changes and s7' = s7 ^ rotl(u, r2) changes; beat 7 is never written again.
`(1,2,3)` and `(3,4,5)` don't see beats 5-7 changed (beat 5 is still unchanged, so `(3,4,5)`
has fixed pressure and unchanged inputs). `(5,6,0)` has fixed rotations and adds the changed
beat 6 into an unchanged beat 5, so beat 5 changes. Beats 5 and 7 therefore both change, in
rehair pairs (4,5) and (6,7); a singleton needs the bow delta inside one pair, so the rehair
changes at least 2 bytes. The beat-7, beat-5, beat-3 and beat-1 arguments in the section below
still hold unchanged (for beat 5, `(4,5,0)` has fixed pressure, so it always changes beat 4).

**Even beats 0, 2, 4: measured only, not proved.** 0 singletons in every scan below, but there
is no written argument for them.

**Correction to the beat-7 section below.** It said "a random 400,000-case scan over all 8
beats: 0 bow+rehair singletons on every beat". That scan (about 50,000 cases per beat) was far
too small to see a ~1e-6 per-case rate, so it said nothing about beat 6. It was not evidence
that even beats were clean.

**Verified.**
- Strict test, now **all 8 beats** (512 bases x 8 beats x 255 deltas = **1,044,480** cases,
  same protocol; odd subset = the old 522,240): bow+rehair singletons per beat
  **[0,0,0,0,0,0,0,0]**, min 2 changed bytes; 0x80 deltas 0/4,096. Bow alone (before rehair):
  [0,93,0,120,0,127,0,808] = 1,148 (was 1,083 on odd beats), all absorbed by the rehair.
- Beat-6 scan (NumPy model of bow + live round-0 rehair, checked against the live
  `bow_pressure`/`odd_restack` on 5,000 staffs): **0 / 16,711,680** beat-6 cases (65,536
  random bases x 255 deltas) and 0 / 4,177,920 on each other beat. The same scan with the old
  `(4,5,6)` layout patched in finds 17 beat-6 singletons (negative control, not in the suite).
- The 4 pre-fix beat-6 witnesses (the 3 all-table ones plus the mechanism example) now change
  4 bytes under all 16 rounds' tables; with `(4,5,6)` patched back in they are single-byte
  again (negative-control test).
- Lemma test: 200,000 random beat-6 changes never touch beats 0-4 and always change beats 5
  and 7. The beat-7 lemma (200,000) still passes.
- Key signature: no new functions or tables. `BOW_STROKES` is in the `mix_data` digest, so
  key_sig and every tag changed. Closure still 57 code names (all in the 62-name
  `MIX_CODE_FUNCS`) and 35 data names.
- Previous hello-world sample (pickup `ee95ddb278a849bae4a34fe594ee87e5`) fails with tag
  mismatch. Pre-change copy: `/tmp/sneak_n2_pre_beat6`.
- Speed unchanged (encrypt+decrypt about 79-80 ms both before and after on the box).
- Tests: **229/229 passed** (222 before, plus 7 new checks: beat-6 lemma, no stroke reads beat 6,
  the 4 witnesses, a `(4,5,6)` negative control, NumPy-model equality, the 16.7 M beat-6 scan, and
  the previous sample failing on tag; the strict singleton test was widened from odd beats to all
  8 beats, and the bow-stroke literal check now pins `(4,5,0)`). Full suite about 7-14 min.

**Honest costs.**
- Beat 0 now feeds the rotations of **three** strokes (`(4,5,0)`, `(6,7,0)`, `(5,6,0)`), so
  with beat 0 fixed those three are fixed-rotation ARX. That deepens the shared-rotation
  structure from the attack report (issue 2).
- Bow-alone best beat-6 differential gets worse, about 2^-7.75 -> about 2^-5.68 (lab figure
  from `attacks_octavo_beat7/attack_fix_sidefx_results.json`); beat 7 stays about 2^-4.8. The
  rehair S-boxes absorb this: bow+rehair best differential was ≤ 2^-13 on every beat in the lab.
- Bow-alone single-byte changes rise (lab: 6,721 -> 7,835 per 8.36 M all-beat cases; strict
  test 1,083 -> 1,148). None survive the rehair.
- Not fixed and not touched: the bow 2-bit linear relation (−0.145, capped at 0.0037 by the
  rehair), the bow single-bit 0.039 relation, and the three in-process key-signature blind
  spots from the report.
This is a fix to one local property; it is not evidence the cipher is secure.

## History — beat-7 bow fix (2026-11-09, superseded above for the bow)

This section superseded everything below for the bow (now itself superseded by the beat-6 section above). Still N2 / SN2, still homemade,
**not for real secrets** (use AES-GCM-SIV, age or libsodium). One constant changed; no
function, table name, sponge domain, blob format or API changed. No PNG, renderer, seed,
frozen snapshot, attack folder, baseline or demo-nonce was changed; the picture is stale.

**Root cause of the 5 singletons.** A rehair (odd-restack) pair can only leave a single
changed byte if the bow's output change sits entirely inside that one pair, in both cells,
with du = dv or du = 2dv (the field step's kernel; true of any 2-cell Latin pair, so no other
matrix can remove it). For a beat-7-only change, the old last bow stroke `(5,6,7)` read its
pressure from beat 7. Beat 7 had changed, so that stroke's rotations changed too, and the change
to beat 6 could be rotated into exactly the same addend for beat 5. Beat 5 then came out
unchanged, the whole bow delta stayed in pair (6,7), and 5 of 522,240 scanned cases hit the
kernel. All 5 were beat 7 and table-independent.

**The change.** Last bow stroke `(5,6,7)` -> `(5,6,0)` (pressure read from beat 0, which no
stroke writes after `(0,1,2)`). Live bow:

```
BOW_STROKES = (0,1,2),(2,3,4),(4,5,6),(6,7,0),(1,2,3),(3,4,5),(5,6,0)   # (i, j, pressure)
r1 = 1 + p%7 ; r2 = 1 + (p>>3)%7 ; u = (u + rotl8(v,r1)) & 255 ; v ^= rotl8(u,r2)
```

Stroke formula, rotations, order, the no-(7,0)-pair rule (only pressure reads may wrap) and
the odd rehair (keyed Latin pairs (0,1),(2,3),(4,5),(6,7): x=u^v, y=u^gf_mul(2,v), u'=S[x],
v'=S2[y]) are unchanged. `unbow_pressure` still undoes the strokes in reverse; the pressure
cell is never written by its own stroke, so inversion is exact.

**Why there are now 0 odd-input singletons (argument, any base, any delta, any tables).**
A pair whose input changes in one cell only changes both outputs (Latin property), and a
change spread over two pairs changes at least one output in each, so a singleton needs a bow
delta inside one pair, in both cells.
- Beat 7: strokes 1-3 and 5-6 don't touch it. `(6,7,0)` (pressure beat 0, unchanged) always
  changes beat 6. `(5,6,0)` has fixed rotations and fixed beat 5 input, so beat 5 always
  changes; beat 4 never does. Pair (4,5) gets a one-cell change, so >=2 output bytes change.
- Beat 5: `(4,5,6)` always changes beat 4. If beat 5 ends changed, `(5,6,0)` (fixed pressure,
  fixed beat 6) also changes beat 6, a second pair. Otherwise no pair holds a two-cell delta.
- Beat 3: `(2,3,4)` always changes beat 2. If beat 3 ends changed, `(3,4,5)` (fixed pressure,
  fixed beat 4) also changes beat 4, a second pair. Beat 0 never changes.
- Beat 1: `(0,1,2)` always changes beat 0, which nothing writes later. If beat 1 ends
  changed, `(1,2,3)` (fixed pressure, fixed beat 2) also changes beat 2.
With the old `(5,6,7)`, beats 1, 3 and 5 had the same argument; only beat 7 broke.

**Verified.**
- Strict test (522,240 odd-input cases, all 255 deltas, test protocol): bow+rehair singletons
  **0** (was 5), min 2 changed bytes; 0x80 0/2,048. A random 400,000-case scan over all 8 beats:
  0 bow+rehair singletons on every beat (old code: 1 on beat 7). [Correction: too small to see a
  ~1e-6 rate; a later 16.7 M scan found beat-6 singletons. Fixed by the beat-6 section above.]
- The 5 old witnesses now change beats 4, 5, 6, 7 under all 16 rounds' tables.
- Lemma test: 200,000 random beat-7 changes never touch beats 0-4 and always change beat 5.
- B0 and every rehair pair: still 0 exhaustive single-input singletons for all 16 rounds' tables
  (the pair code is untouched). Bow, rehair and full-cipher inverses pass.
- Key signature: no new functions or tables. `BOW_STROKES` was already in the `mix_data`
  digest (and in the description), so key_sig and every tag changed. Closure still 57 code
  names (all in the 62-name `MIX_CODE_FUNCS`) and 35 data names.
- Tests: **222/222 passed** (219 before, plus 3 new checks; the stored "exactly 5 singletons"
  check became "0 singletons", and the bow-stroke literal check was updated to `(5,6,0)`).
  16-round bit avalanche mean 511.8/1024 (min 460, max 573).
- Previous hello-world sample (pickup `76908595dcdc8f11ff9e045ac25c080c`) fails with tag
  mismatch. Pre-change copy: `/tmp/sneak_n2_pre_beat7`.

**Honest side effects.** The bow ALONE (before rehair) now leaves more single-byte changes:
1,083/522,240 in the test scan (was 555), almost all beat 7 changes that end up in beat 5 only.
These are not singletons after the rehair (that pair then sees a one-cell change), which is the
property the design relies on. Beat 0 now feeds two pressure reads (`(6,7,0)` and `(5,6,0)`),
so beat 0 has slightly more control over the bow's rotations. The bow-local linear relation
from the attack report (cell 6 bit 0 -> cell 7 bit 4, corr about 0.04) is unchanged.
This is a fix to one local property; it is not evidence the cipher is secure.

## History — key-signature coverage gap closed (2026-11-09, superseded above for the bow)

Superseded for the bow by the beat-7 fix above. This section superseded everything below, including the keyed Latin pair notes. The
cipher arithmetic was **unchanged**. Only what `key_signature` commits to changed, so the
key signature and every tag changed. Still N2 / SN2, still homemade, **not for real secrets**.
No PNG, seed, frozen snapshot, attack folder, baseline, renderer or demo-nonce was changed.

**The gap.** `mix_code` hashed source only for a hand-picked list. `staff_mix`, `staff_unmix`,
`shell_mix`, `shell_unmix`, `weave`, `unweave`, `xor_grid`, the schedule (`Schedule`,
`StaffSponge`, `keyed_sbox`, `mat_apply`, `mat_invertible`), the block encoding, whitening and
AE wrapper were outside it. The earlier attack showed that replacing `staff_mix` with a copying
identity left key_sig unchanged.

**The fix.**
- `MIX_CODE_ROOTS = (encrypt, decrypt, siv_nonce, key_signature, split_blob)`.
- `mix_code_closure()` walks the AST of each reachable module-level function or class on every
  call, resolving `ast.Name` references in the module's current globals. A replaced function, and
  any new module-level helper it names, is therefore followed.
- `MIX_CODE_FUNCS` is now the full explicit list (62 names). That is the 57 reachable
  functions and classes plus 5 import-time table builders (`_gf_mul_raw`, `bar_det`, `bar_inv`,
  `triplet_det`, `triplet_inv`). Added: staff_mix, staff_unmix, shell_mix, shell_unmix, weave,
  unweave, xor_grid, encrypt_grid, decrypt_grid, bytes_to_grid, grid_to_bytes, encode_block,
  Schedule, StaffSponge, keyed_sbox, mat_apply, mat_invertible, staff_clef, siv_nonce, _tag,
  encrypt, decrypt, split_blob, key_signature, mix_description, mix_code_closure,
  _referenced_globals, _canon_data, _seed_bytes, load_seed, AuthError and DecodeError.
- `mix_description()` hashes, per function: name, source, and canonical `__defaults__` /
  `__kwdefaults__`, plus any extra names the live closure finds.
- New `mix_data` digest: every module-level data value the closure reaches is canonically
  encoded and hashed. There are 35 names: BARS, BARS_INV, TRIPLETS, TRIPLETS_INV, CROSS_*,
  BOW_*, LAYERS, SM4_SBOX, _GF_MUL, MIX2_MATRIX/INV, FIELD_POLY, all sizes and offsets,
  VERSION, SEED_PATH and the coverage lists themselves.
- Fails closed: unreadable source, a non-Python callable (a builtin, `functools.partial`) or
  unencodable data raises an error instead of being skipped.
- Outside coverage, and checked by a test: only `ddt_max`, `lat_max`, `grid_rows` and
  `encrypt_hello`, which are analysis and display helpers that encrypt/decrypt never reach.
- Cost: `key_signature` takes about 17 ms per call. It runs on every encrypt and decrypt.

**Verified.**
- An independent AST walk in the test finds nothing reachable that is missing.
- Independent recomputation of both digests matches.
- A behaviour-preserving modified copy of each of the 60 covered functions and classes (all
  but the two exception classes) changes key_sig, and makes live decrypt of the hello-world
  fail with AuthError "tag mismatch".
- Re-run of the copied-identity `staff_mix` demo: key_sig now differs, its blob fails live on
  **tag** (before: tag valid, then DecodeError), and the genuine hello-world fails on tag inside
  the tampered process.
- A replacement that calls a new helper puts that helper in the closure, and changing only the
  helper changes key_sig.
- Changing LAYERS, SM4_SBOX, _GF_MUL, BARS_INV, TRIPLETS_INV, MIX2_INV, NR or VERSION changes
  key_sig. None of these were covered before.
- The previous sample (pickup `24d554eb3d22f0b6412d7da59e504df1`) fails with tag mismatch.
- Tests: **218/219 passed**. The one failure is still the strict bow+rehair no-singleton test
  (5/522,240, the table-independent field-kernel cases described in the history below).
- 16-round bit avalanche: mean 511.1/1024. Ciphertext-byte chi-square: 196.9 < 330.5.

**Limits (honest).** This is source attestation of the running process, not runtime
integrity. It does not see:
- C-level or interpreter changes, or the stdlib (hashlib, hmac, os, json, inspect, ast,
  textwrap, types).
- Helpers living in another module that a foreign replacement calls. The replacement's own
  source is hashed; its foreign helpers are not.
- A swapped `__code__` whose file inspect reads differently, or edited `linecache` contents.
- Mutation of runtime-built per-message tables inside `Schedule` objects.
- An attacker who also patches `inspect` or `ast`, or replaces the attestation consistently.

Bytecode is deliberately not hashed, so signatures stay stable across Python versions.
Anyone who can run code in the process can still build their own tampered implementation.
The signature only ensures that such an implementation does not validate genuine tags.

## History — keyed Latin pair for B0 and odd rehair (2026-11-09, superseded above)

Superseded by the signature-gap fix above; kept as history. It had superseded the rotation
retune earlier the same day. Still live **N2 / SN2**, not N3, still homemade, **not for real secrets** (use
AES-GCM-SIV, age or libsodium). No PNG, seed, frozen snapshot, attack folder, baseline,
renderer or demo-nonce was changed; the picture is stale.

**Design as implemented.** B0 (bar boundary 0, pair (0,1)) and all four odd-rehair pairs
(t-1,t), t = 1,3,5,7, no longer use ARX. Each is the same keyed "Latin" pair:

```
x  = u XOR v ;  y = u XOR gf_mul(2, v)       # MIX2_MATRIX ((1,1),(1,2)), SM4 field 0x1F5
u' = S[x]    ;  v' = S2[y]                    # the CURRENT round's two keyed S-boxes
inverse: x = SI[u'], y = SI2[v'];  v = gf_mul(gf_inv(3), x XOR y);  u = x XOR v
```

`latin_pair(u, v, Sa, Sb)` / `latin_unpair(u, v, SIa, SIb)` implement it; `b0_apply/b0_unapply`
wrap it; `bar_mix(g, Sa, Sb)`, `bar_unmix(g, SIa, SIb)`, `odd_restack(staff, Sa, Sb)`,
`unodd_restack(staff, SIa, SIb)` take the tables explicitly (no defaults). `round_enc` passes
`rk["S"], rk["S2"]` to both bar passes and both rehair passes; `round_dec` passes
`rk["SI"], rk["SI2"]`. No new sponge domain was needed. The six field pairs, triplets, bow,
cross layers, schedule, encoding and AE format are unchanged.

`B0_ROT_R1/R2` and `ODD_RESTACK_R1/R2` were removed. `mix_description()` now records B0 and
odd_restack as `kind="field+keyed-sbox"`, `field=((1,1),(1,2))`,
`tables="u'=S[x];v'=S2[y];inverse SI,SI2"`. `MIX_CODE_FUNCS` gained `latin_pair`,
`latin_unpair`, `round_enc` and `round_dec`. The last two were added because the choice of
tables is made in `round_enc`/`round_dec`, so the key signature now commits to it.

**Why one-input changes cannot be singletons.** Change u alone by d: x and y both change by d.
Change v alone: x changes by d and y by gf_mul(2,d), which is nonzero. Bijective S-boxes keep both
changes, so both outputs change for any tables.

**Measured (demo schedule).**
- Exhaustive single-input singletons, 2 x 255 x 65,536 per map: B0 = **0** (pure Python, round-0
  tables) and B0 plus each rehair pair (0,1),(2,3),(4,5),(6,7) = **0** for all 16 rounds'
  tables (80 maps). Before: ARX (2,7) had 10,752.
- B0 40,000-sample one-input test: **0** (before: 9). The strict test now passes.
- Bow+rehair odd-input scan (522,240 cases): **5** singletons (before: ARX (5,4) had 3).
  0x80: **0/2,048**. The strict no-singleton test **still fails**, and it was not loosened.
  All 5 are beat-7 changes where the bow's (6,7) stroke leaves a two-cell delta with
  du = dv or du = 2dv, which is exactly the field step's kernel. They are table-independent:
  all 5 stay singletons under every round's tables (e.g. uniform staff 26, beat 7 ^ 0x24 gives
  bow delta (0x2b,0x2b) on (6,7), and only beat 7 changes).
- Exact affine output bits: **none** for any of the 16 rounds' tables (before: two LSB relations).
- (0,0) is **not** a fixed point in any round, e.g. round 0 maps it to (142,210). Each table pair
  still has 0 to 3 fixed points (u,v)->(u,v), as expected for random-like permutations.
- Old `(0,0)` vs `(5,1)` witness is no longer `(0,3)`.

**Results:** test suite **193/194 passed, 1 failed**. The one failure is the strict bow+rehair
no-singleton assertion described above. 16-round bit avalanche mean 511.1/1024 (min 449, max 570);
ciphertext-byte chi-square 230.7 < 330.5. See `test_results.txt`. The previous hello-world sample (pickup
`a287436b086c25ff762366eb747704d0`) fails with **tag mismatch**. Pre-change copy:
`/tmp/sneak_n2_pre_latin_mix`.

**Inherent leftovers:** two-input differences with du = dv or du = 2dv cancel one output of
any invertible linear 2-cell step, and keyed S-boxes after it cannot change that. The bow can
feed such a delta to pair (6,7) (5 cases above). [Closed by the beat-7 bow fix at the top: last stroke now `(5,6,0)`.]

## History — rotation retune (2026-11-09, superseded by the keyed Latin pair above)

Superseded the same day by the keyed Latin pair; kept as history. Was live
**N2 / SN2**, not N3, still homemade, **not for real secrets** (use AES-GCM-SIV, age or
libsodium). Only four constants changed; the ARX formula
`u'=(u+rotl8(v,r1))&255; v'=v^rotl8(u',r2)` is unchanged. No PNG, seed, frozen
snapshot, attack folder, renderer or demo-nonce was changed; the picture is stale.

| Layer | Before | After | r1+r2 mod 8 |
|---|---|---|---|
| B0 ARX (`B0_ROT_R1`, `B0_ROT_R2`) | 3, 5 | **2, 7** | 0 -> 1 |
| Odd-beat rehair (`ODD_RESTACK_R1`, `ODD_RESTACK_R2`) | 2, 6 | **5, 4** | 0 -> 1 |

**How chosen (exhaustive over all 49 pairs in 1..7):**

- B0: single-input singletons over all 255 x 65,536 changes in each input depend only
  on `(r1+r2) mod 8`: 0 -> 2,173,952; 4 -> 205,312; 2 or 6 -> 52,224; 3 or 5 -> 46,080;
  **1 or 7 -> 10,752** (minimum). A u-only change is never a singleton for any pair.
  **Zero is impossible in this ARX form:** a v-change of `0xFF` is rotation-invariant,
  and with u in {0,128} the sum changes by exactly `0xFF`, which cancels in v' for every
  rotation choice. Among the 12 minimum pairs, (2,7) had the fewest hits (9) in the
  test's seeded 40,000-sample protocol and shares no value with the rehair pair.
  The u=0 row is no longer constant: v' takes 128 values (was 1). `b0_apply(0,1)=(4,3)`.
- Odd rehair: bow+rehair odd-input singletons with the test protocol (256 uniform +
  256 seeded staffs, 4 odd beats, all 255 deltas = 522,240 cases). Sum 0 pairs gave
  129..171; (2,6) gave 150 (7/2,048 high-bit). **(5,4) gave 3** (minimum; next 4) and
  **0/2,048** for delta 0x80; even-beat singletons 0. No pair reached 0.

**Exact single-bit routings left** (only the carry-free LSB of the addition, verified on
all 65,536 pairs): B0 `u'_0 = u_0 ^ v_6`, `v'_7 = u_0 ^ v_6 ^ v_7`; rehair
`u'_0 = u_0 ^ v_3`, `v'_4 = u_0 ^ v_3 ^ v_4`. No output bit now equals a single input bit
(previously B0 `v'_5 = u_0` and rehair `v'_6 = u_0`).

**Results:** test suite **188/190 passed, 2 failed**. The two failures are the deliberately
strict no-singleton assertions, left unweakened: B0 still has 9/40,000 sampled singletons
(10,752 exhaustive, e.g. `(0,0)` vs `(0,0xFF)` gives `(0,0)` vs `(0xFF,0)`), and bow+rehair
still has 3/522,240 (all-zero staff, beat 3/5/7 flipped by `0xFF` leaves only beat 0/2/4
changed by `0xFF`). The old `(0,0)` vs `(5,1)` witness now XORs to `(0x09,0x85)`.
`mix_description()` and the key signature changed; the previous hello-world sample
(pickup `724da1f4...`) fails as **tag mismatch**. New hello-world: pickup
`a287436b086c25ff762366eb747704d0`, nonce `df0f7538e837990acef5d7564b4ab2fb`, decrypts to
`b'hello world'`. Pre-change copy: `/tmp/sneak_n2_pre_rotation_retune`.

## Previous revision — four requested leftover-shape changes (2026-11-08)

Superseded on 2026-11-09 by the rotation retune above; kept as history. This was live **N2 / SN2**,
not N3, and is still a homemade 1024-bit block cipher, **not for real secrets**.
No PNG, seed, frozen snapshot, attack report, renderer or demo-nonce was changed.
The picture is stale; `demo-nonce.txt` is NOT the new hello-world sample's nonce.

**Important verification finding:** the prescribed ARX formulas and rotations were
implemented exactly, but two promised properties are false. Tests deliberately
retain the intended no-singleton assertions; they are not weakened to hide this.
B0 `(0,0)` vs `(0,1)` outputs `(0,0)` vs `(8,0)`, so a one-input difference
can still leave only one changed output. With `r1+r2=8`, at `u=0` we have
`rotl8(rotl8(v,3),5)=v`, hence B0's second output is zero for every v.
The odd rehair `(2,6)` has the analogous rotation cancellation. At a zero staff,
changing input beat 3 by `0x55` leaves just beat 1 changed after bow, and just
beat 0 changed after bow+rehair. Thus these four edits must **not** be described
as four successfully closed issues. No unrequested extra ARX step or alternate
rotation choice was added. See `test_results.txt` for the full verification.

### Unchanged format, API and authentication

- Layout remains **195 bytes**: `SN2 || pickup(16) || nonce(16) || ct(128) || tag(32)`.
  Offsets are `[3:19]`, `[19:35]`, `[35:163]`, `[163:195]`. Payload max is 127 bytes.
- `encrypt(msg, seed=None, nonce=None)` has no new public arguments. Pickup is
  fresh `os.urandom(16)`; nonce is `SHA-256(clef || pickup || encode_block(msg))[:16]`.
  Clef remains `StaffSponge(b"C", seed, bytes(16)).take(16)`.
- `key_sig = StaffSponge(b"G", seed, mix_description()).take(16)` is unchanged. **[Superseded — see Implementer's reference (2026-11-21), R1: live nonce is the pinned 32-byte digest fe939969…]**
  Tag is `HMAC-SHA256(mac_key, clef || key_sig || SN2 || pickup || nonce || ct)`.
  Length, prefix and tag are checked before decryption; SIV is checked after decode.
  The pre-change 195-byte sample fails on **tag**; old 179-byte samples fail on **length**.
- State remains 16 faces × 8 byte-beats, 16 rounds, final whitening, two keyed
  SM4-affine S-box colorings, original schedule, weave, butterfly and shell bridges.
  No AES wrapper, new public version, or new attack campaign was introduced.

### 1. Fourth cross-staff layer

Each cross pass copies the grid and rows and mixes matching beats `t=0..7`
with the existing SM4-field `mix2`, always lower staff index first:

1. Opposite: `(0,4),(1,5),(2,6),(3,7),(8,12),(9,13),(10,14),(11,15)`.
2. Radial: `(0,8),(1,9),(2,10),(3,11),(4,12),(5,13),(6,14),(7,15)`.
3. Adjacent: `(0,1),(2,3),(4,5),(6,7),(8,9),(10,11),(12,13),(14,15)`.
4. **CROSS_BRIDGE:** `(1,2),(5,6),(9,10),(13,14)`.

The first three are perfect matchings; the fourth intentionally covers only eight
staffs. Their union now has **one connected 16-staff component**, joining the
previous two groups `{0,1,4,5,8,9,12,13}` and `{2,3,6,7,10,11,14,15}`.
Invert all four layers in reverse order using `mix2_inv`; input is never mutated.
Graph connectivity is not a proof that every differential spreads to every staff.
`mix2(u,v)=(u XOR v,u XOR gf_mul(2,v))` remains over SM4 GF(2^8), polynomial
**0x1F5**, determinant 3; inverse is `gf_inv(3)` times `((2,1),(1,1))`.

### 2. Nonlinear B0 only

B0 remains first in BARS on pair `(0,1)`, with `B0_ROT_R1=2`, `B0_ROT_R2=7` (were 3, 5 on 2026-11-08).
Its historical matrix slot is retained for names/order/history but is **not used**
by bar_mix/bar_unmix and is **not described as its active operation** in JSON.

```
u' = (u + rotl8(v,2)) & 255
v' = v XOR rotl8(u',7)
v  = v' XOR rotl8(u',7)       # inverse first
u  = (u' - rotl8(v,2)) & 255
```

B1, M2, B2, M3, B3 and B4 retain their field matrices. Both bar passes use the
same nonlinear B0. All six triplets remain exactly **Z/256Z** with unchanged
helpers/tables. The old `(0,0)` vs `(5,1)` witness now gives output XOR
**`(0x09,0x85)`** with (2,7) (was `(0x0d,0xa0)` with 3,5), not `(0,3)`, and that differential is no longer base-independent.
This does not imply all cancellation is gone: the counterexample above remains.

### 3. Odd-beat rehair

After **each bow and before each cross pass**, copy each staff and apply the same
ARX pair formula with `ODD_RESTACK_R1=5`, `ODD_RESTACK_R2=4` (were 2, 6 on 2026-11-08), on pairs
`(0,1),(2,3),(4,5),(6,7)` in this order. `unodd_restack` undoes odd beats
`7,5,3,1`, XORing back v before subtracting from u. No third pressure cell;
beat 7 mixes only with beat 6, never beat 0. Bow itself remained unchanged at the time
(since the 2026-11-09 beat-7 fix the last stroke is `(5,6,0)`, see top):
`(0,1,2),(2,3,4),(4,5,6),(6,7,0),(1,2,3),(3,4,5),(5,6,7)` with rotations
`1+p%7`, `1+(p>>3)%7`. Only the pressure read, not a mixed pair, may wrap.
Bow+rehair still has sampled odd-input singleton counterexamples, as noted above.

### 4. Listed mix-code commitment

`mix_description()` is recomputed canonical ASCII JSON (`sort_keys=True`, compact
separators). It describes the active B0 as kind ARX/pair/r1/r2 (not its old matrix),
other pair matrices, integer triplets, field mix2, bow, rehair, all four cross
matchings/effective order and placements, plus a SHA-256 source digest.

`MIX_CODE_FUNCS` is an ordered tuple of **function names resolved dynamically**.
For each name, hash its UTF-8 name followed by `inspect.getsource(globals()[name])`
in UTF-8; each part is prefixed by its 8-byte unsigned big-endian byte length.
The digest is recorded as lowercase hex, along with the function list and framing.
Source is not cached; unavailable source raises rather than silently omitting it.
This intentionally does **not** hash the entire file.

Listed functions: bar_mix/bar_unmix; triplet_mix/triplet_unmix/triplet_apply/
triplet_det/triplet_inv; bow_pressure/unbow_pressure/bow_stroke/unbow_stroke;
rotl8; cross_staff_mix/cross_staff_unmix; odd_restack/unodd_restack;
b0_apply/b0_unapply; mix2/mix2_inv; bar_apply/bar_inv/bar_det;
gf_mul/gf_inv/_gf_mul_raw.

A copied bar_mix that skips B0 while BARS stays identical changes the description
and key signature; its alternate valid blob fails live authentication on **tag**,
not DecodeError. Replacing a listed runtime function object is also detected.
This is stronger source attestation, **not runtime integrity**: omitted helpers,
cached tables, equivalent rewrites inspect does not see as those objects, or
changes to unlisted callers can still evade it. It is not a security proof.

### Actual round order

Forward: XOR rk → S → weave → field butterfly → field bridges → bar_mix
(nonlinear B0, six field pairs) → triplet_mix → bow_pressure → **odd_restack** →
**cross_staff_mix (four layers)** → S2 → encore bar_mix → encore triplet_mix →
encore bow_pressure → **odd_restack** → **cross_staff_mix (four layers)**.

Inverse (first statement remains cross_staff_unmix): **uncross → unodd_restack →
unbow** → encore untriplets → encore unbars → SI2 → **uncross → unodd_restack →
unbow** → mid untriplets → mid unbars → unbridges → unbutterfly → unweave → SI → XOR rk.

### Completed verification result

Full suite completed: **181/183 passed, 2 failed**, with no flake or rerun.
Ciphertext-byte chi-square was **261.9 < 330.5**; all statistical thresholds
were retained and passed. Both failures are deterministic counterexamples to the
requested spreading properties, not inverse/authentication failures:

- B0 one-input scan: **2,609 / 40,000** derivatives changed only one output.
  Old `(5,1)` differential has **30 distinct output XORs** across all 65,536 bases,
  none wiping either output; so the old named witness is gone, not all singletons.
- Odd-input scan, 256 uniform + 256 seeded random staffs × 4 odd beats × all
  255 deltas: bow alone **555 / 522,240** singletons; bow+rehair still
  **150 / 522,240**. For delta **0x80** alone: **9 / 2,048 → 7 / 2,048**.
  Explicit 0x80 counterexample: input `[0xc0]*8`, flip beat 3; bow+rehair outputs
  `[200,13,44,52,216,28,116,165]` and `[192,13,44,52,216,28,116,165]`.

All field/B0/bow/rehair/cross/round/full-cipher inverses, connected graph,
parameter and copied-code attestation, exact forward/reverse order, old sample
rejections, and protected baselines passed. The source SHA-256 is
`991ae8f61ee53ec899003b57bc143d70dc9fcdb37de6bd2b334a18f020ebdf5f`.
New hello-world: pickup `724da1f42b3aa81489b97a1dcaeb14c4`, nonce
`4c6c2d12c72419fcb721e2d2aad9800c`, 195 bytes; independently verified formula,
plaintext `b'hello world'`, and fresh encryption differs.
The protected manifest contains **663 unchanged files** (including all non-target
live-tree files, the frozen trees, attack folders, PNGs, seed, demo-nonce and renderer).
The exact prescribed changes remain applied, with failures visible; this is **not**
a clean all-tests-passing claim and no additional redesign was attempted.

### Verification and remaining limits

Run `python3 -B test_sneak_n2.py > test_results.txt`; no statistical threshold was
loosened. The suite includes the intended two-sided inverses, 1,000 cross-grid
inverses, parameter/source commitment, explicit/instrumented order, historical
blob rejection, odd-beat delta scans including 0x80, tamper checks, statistical
bounds, and frozen-tree baselines. Any false intended property remains a failing
assertion, not a passed test obtained by changing its meaning.

The `(0,0)` ARX fixed point remains. Other linear field pairs can still cancel at
the mix; triplets are still integer. Anyone holding the seed can decrypt. Linear,
algebraic, slide and related-nonce attacks remain untested on this revision.
Python lookup timing and single-block limits remain. Measurements are not a
security proof. **Use AES-GCM-SIV, age or libsodium for real secrets.**

Backup: `/tmp/sneak_n2_pre_four_leftovers` (full pre-edit live tree minus `__pycache__`).
Only sneak_n2.py, test_sneak_n2.py, SPEC.md, README.md, hello-world.txt and
 test_results.txt were edited. Frozen/attack files, both live PNG copies, seed,
`demo-nonce.txt` and `render_n2.py` remain untouched.

# Historical appendix — superseded revisions

Everything below describes earlier revisions, including text formerly labelled
"current". The live formulas/order/limits are exclusively the section above.

# Sneak staff-core N2: specification (8-bit cells; seven pair mixes + six triplets per pass)

## Current change — random pickup / anacrusis (2026-11-08)

Encryption is no longer deterministic. Each `encrypt` call draws a fresh **16-byte pickup** with `os.urandom(16)` (the anacrusis before the downbeat). It is used only for the pickup, never for the nonce.

- **Blob (195 bytes):** `b"SN2" ‖ pickup(16) ‖ nonce(16) ‖ ct(128) ‖ tag(32)`; offsets: pickup `[3:19]`, nonce `[19:35]`, ct `[35:163]`, tag `[163:195]`. 1,560 bits.
- **Nonce:** `SHA-256(clef ‖ pickup ‖ encode_block(msg))[:16]`; clef unchanged (seed-only, not stored).
- **Tag:** `HMAC-SHA256(mac_key, clef ‖ "SN2" ‖ pickup ‖ nonce ‖ ct)`, checked first with `compare_digest`.
- **Decrypt:** length must be exactly 195 (old 179-byte blobs → `AuthError` on length), version, tag (binds the pickup), decrypt, decode, then recheck `nonce == SHA-256(clef ‖ pickup ‖ encode_block(msg))[:16]` → `AuthError` on mismatch.
- **API:** `encrypt(msg, seed=None, nonce=None)` has **no public `pickup=` argument** (passing a target's pickup back in would rebuild the dictionary attack). A supplied `nonce` is checked against the synthetic nonce for the fresh pickup and almost always raises `ValueError`. `siv_nonce(msg, pickup, seed)` now needs the pickup.
- **Demo:** hello-world pickup `8b9291ce06eaf92767cfa2c89d68b639`, nonce `4ea3cefffeabc7257c7f26181a63f08a` (one random sample; see `hello-world.txt`). Decrypts to `b'hello world'`. `demo-nonce.txt` still holds the old pre-pickup nonce and is used only as a fixed test schedule nonce. `sneak-staff-n2.png` was **not** regenerated and is stale.
- **Unchanged:** BARS, TRIPLETS, mix2, S-boxes, schedule, clef derivation, encoding, `SN2` magic, 16 rounds.

**Honest leftovers:**
- This stops the public `encrypt(guess) == blob` PIN match. Anyone who has the seed and reimplements the cipher can still test guesses using the pickup copied from the target blob.
- Triplets and mix2/butterfly/bridges remain integer mixes with isolated even-coefficient high-bit behavior.
- Field-linear multi-input cancellations remain on the named pairs.
- No key signature: mix tables are still not committed in the tag. Old 179-byte blobs (pre-pickup, pre-field-retune, pre-triplet, pre-join, testn3) now fail because the **length** changed, not because the mixes are named in the MAC.
- Still homemade and **not for real secrets**. Use AES-GCM-SIV, age, or libsodium.

Sections below describe earlier revisions where they mention a 179-byte blob, deterministic SIV, or 1,432 bit flips.


## Current field retune (2026-11-08)

Only the seven named pair arithmetic operations were retuned, including their encore. Coefficient tuples, identities, application order and open-staff boundaries are unchanged. Pair multiplication uses GF(2^8) with the SM4 irreducible polynomial x^8+x^7+x^6+x^5+x^4+x^2+1 = **0x1F5**, reduction constant **0xF5**, not AES's polynomial and **not AES MixColumns**. The standard SM4 S-box table and its affine layers are unchanged.

For M=((a,b),(c,d)), bar_apply returns (a⊗u XOR b⊗v, c⊗u XOR d⊗v). det=(a⊗d) XOR (b⊗c); the inverse is det⁻¹⊗((d,b),(c,a)).

| Name | Pair | Unchanged matrix | Field det |
|---|---|---|---|
| B0 start | (0,1) | ((1,5),(1,6)) | 3 |
| B1 bar 2 | (1,2) | ((1,1),(1,2)) | 3 |
| M2 beats 3-4 | (2,3) | ((3,5),(1,2)) | 3 |
| B2 center | (3,4) | ((1,3),(1,4)) | 7 |
| M3 beats 5-6 | (4,5) | ((5,2),(2,1)) | 1 |
| B3 bar 6 | (5,6) | ((2,1),(1,1)) | 3 |
| B4 end | (6,7) | ((3,1),(2,1)) | 1 |

Correction to the proposed determinant list: M2 is **3**, not 10: (3⊗2) XOR (5⊗1) = 6 XOR 5 = 3. These degree-low products need no polynomial reduction. Coefficients were not changed.

All nonzero single-cell XOR differences affect both outputs of every pair, at every base state: all four coefficients are nonzero field elements. Tests exhaust the derivatives and multiplication XOR-linearity, and all 65,536 inverse inputs per matrix. Triplets remain exactly Z/256Z determinant-1 mixes; mix2, butterfly and bridges remain Z/256Z. **[Superseded — see Implementer's reference (2026-11-21), R3: live mix2, butterfly, bridges and cross layers all use the SM4-field mix2 (u⊕v, u⊕2⊗v); only the triplets are Z/256]** The combined field-pair/integer-triplet layer is NOT a single linear matrix over either ring; old parity-column proofs and weights below apply only to the historical pre-retune revision. Current combined/encore 0x80 checks cover zero and all 256 uniform base states, not a proof for every possible nonuniform base.

(Historical, field-retune revision) Blob was **179 bytes**, SN2 || nonce(16) || ct(128) || tag(32). No pickup, randomness, key-signature commitment, nonce/MAC change or N3 was added. Hello-world nonce remains b98b9c3815374fac6048ec47c9760eb3. Decryption still undoes encore triplets before encore bars, S2, mid triplets and mid bars.

**PNG is stale:** no PNG was regenerated or touched; use hello-world.txt for the new ciphertext/grid. Historical descriptions and measurements below are superseded for named-pair arithmetic by this section.

**Leftovers:** deterministic PIN dictionary matching still works; pre-field-retune/pre-triplet/pre-join/testn3 tags still verify and old demo blobs fail closed as DecodeError or AuthError, not universal version rejection. Integer helpers retain isolated even-coefficient high-bit behavior. Field-linear mixes still permit multi-input cancellation. These are layer-level properties, not full-cipher security. Homemade, not for real secrets.


> **Historical change — triplets only (2026-11-08):** six overlapping det-1 3×3 mixes over Z/256Z now follow each bar pass, including the encore. Seven named pair matrices stay unchanged. See §11 for matrices, the exact single-cell-difference proof and composite high-bit measurements. No PNG, seed, named snapshot, attack folder, nonce/MAC formula or blob format was changed. PIN guessing and same-version old-blob tags remain known leftovers. Historical tables below do not measure this revision.

> **WARNING:** N2 is a **homemade, unreviewed scheme**. Nobody but its author has analyzed the block cipher. It is *authenticated*, because an HMAC-SHA256 tag is checked before anything is decrypted, but the cipher underneath is an art-and-puzzle SPN. **Do not use it for real secrets.** For anything that matters use **AES-GCM-SIV (RFC 8452), age, or libsodium**.

**Files** (all in `/workspace/sneak_n2/`):
- `sneak_n2.py`: the library.
- `test_sneak_n2.py`: the tests, with output in `test_results.txt`.
- `sm4_vector_check.py`: a reference SM4 used **only by the tests** to authenticate the S-box table against published vectors. N2 does not use SM4 itself.
- `render_n2.py`: writes `hello-world.txt`, `sneak-staff-n2.png` and `/workspace/sneak-staff-n2.png`.
- `demo-nonce.txt`: the frozen demo nonce.
- `baselines/`: sha256 lists of the frozen trees.
- `attacks/`: the attack pass on the **first, 4-bit** N2. It is still the 4-bit report: it was **not** re-run on any later version, including the 8-bit cells, the bar-line layer and second coloring. Its numbers describe 4-bit nibbles, PRESENT-affine S-boxes and a mod-16 mix, not the current cipher. It is left untouched as a snapshot.

**Change log (all 2026-11-08, version tag stays `SN2`):**
1. **First N2:** 16 × 8 nibbles, 64-byte block, 115-byte blob. This is the version attacked in `attacks/`.
2. **Staff loop added**, then **metered staffs** (203-byte blob), then **unlooped**.
3. **Reverted** to 16 × 8 nibbles, unlooped. This was functionally the first N2 again.
4. **8-bit cells:** every beat is now one **byte** instead of a nibble.
   - **S-box:** 8-bit and keyed, built as an affine map around the published SM4 S-box.
   - **Mix:** the same two-cell mix, now mod 256.
   - **Sizes:** a 1024-bit (128-byte) block, a 179-byte blob, and a maximum payload of 127 bytes.
   - **Unchanged:** the layout (16 faces × 8 open beats, two measures of 4/4, no loop), the weave, the 1:1 bridges, the SHA-256 schedule, 16 rounds, whitening, the tag-first decrypt, the seed file and the demo nonce.
   - **Old blobs:** 115-byte 4-bit blobs and 203-byte metered blobs fail closed at the length check (`AuthError`). This is tested.
5. **Five bar-line mixes (historical step):** each 8-beat staff is read as **four measures of 2/4** between **five bar lines**, at beat boundaries 0, 2, 4, 6 and 8. Every bar line performs a **different** invertible 2-byte mix, applied each round after the shell bridges (§4, §5).
   - Format, sizes and everything else are unchanged.
   - Ciphertexts changed, and the demo was re-encrypted with the same nonce.
   - At this historical step the pre-bar demo still passed the old tag, then failed decoding. Since the later clef change, those pre-clef blobs fail authentication instead.

6. **Late coloring, clef, encore and SIV:** described below; earlier tables are historical.
7. **Interior joins:** M2 and M3 complete the seven adjacent pair mixes, without wrapping.
8. **Triplets (current):** six overlapping determinant-1 3×3 matrices immediately after each bar pass, including the encore (§11).

**What is homemade and what is not:**
- **Homemade:** the whole 1024-bit block cipher. That covers the dual-octahedra layout, the affine keying of the S-boxes, the face-beat weave, the staff butterflies and shell bridges built from the two-cell mix `(u+v, u+2v) mod 256`, the seven pair mixes, six overlapping triplets per pass, and the round structure.
- **Standard parts:**
  - SHA-256 as the one-way expander (the "staff sponge"),
  - HMAC-SHA256 as the integrity tag,
  - the **published SM4 (SMS4) S-box table** as the base of the keyed S-boxes.
- **Not used anywhere:** AES, the AES S-box table, MixColumns, AES-GCM, or the `cryptography` package. A test scans the library for these.
- **An honest caveat on "not AES":** the SM4 S-box, like the AES S-box (and Camellia's and ARIA's), is built from inversion in GF(2^8) wrapped in affine maps. All such boxes lie in the **same affine-equivalence class**, which is exactly why they share DDT max 4 and nonlinearity 112. We checked this: SM4's DDT spectrum is identical to that of plain GF(2^8) inversion (computed with a non-AES polynomial). So N2 uses no AES component, but its S-box class is the well-studied "inversion" class, not something new.

## 1. State, key, blob
- **State:** 1024 bits = 16 faces × 8 beats × **8-bit cells**.
  - Faces 0–7 are the **inner** octahedron (`inner 1–8`) and faces 8–15 the **outer** one (`o1–o8`).
  - `g[f][t]` is the byte at face f, beat t, and block byte 8f + t is face f, beat t.
  - Each staff has 8 beats, read as four measures of 2/4 between five bar lines B0–B4. It is an open line: beat 1 and beat 8 are its two ends, not neighbours.
- **Seed:** `/workspace/sneak1024-seed.txt` (256 hex digits = 1024 bits), the same file and parse as N1, taken as 128 bytes.
- **Nonce (homemade SIV-style):** `nonce = SHA-256(clef ‖ encode_block(msg))[:16]`, computed by `encrypt`; there is no `os.urandom` default. A caller-supplied `nonce=` that differs from this value raises `ValueError`.
- **Encoding:** `bytes([len]) + msg + zeros`, 128 bytes in total, so **`len ≤ 127`**. Larger messages are rejected.
- **Blob:** `b"SN2" ‖ nonce(16) ‖ ct(128) ‖ tag(32)`, **179 bytes** in total.
  - `tag = HMAC-SHA256(mac_key, clef ‖ b"SN2" ‖ nonce ‖ ct)`, with `clef = StaffSponge(b"C", seed, bytes(16)).take(16)` (seed-only, zero nonce as concert pitch; never stored in the blob).

## 2. Staff sponge (key schedule)
```
stream(domain) = SHA-256("SN2/" ‖ domain ‖ ctr32 ‖ seed ‖ nonce) for ctr = 0, 1, 2, …
mac_key  = first 32 bytes of stream("M")
schedule = stream("K"), consumed in order:
  for r = 0..15:  rk_r (128 bytes as a 16×8 byte grid)
                  A1, A2: invertible 8×8 GF(2) matrices (8 byte rows each, resampled until GF(2) rank is 8;
                          row i -> output bit i, LSB first; see Implementer's reference R2)
                  b1, b2: one byte each
                  SH[16] ∈ 0..7, SV[8] ∈ 0..15
                  σ_f, a permutation of 8 beats for each of 16 faces
                  bridge, a permutation of 64 (inner cell c ↔ outer cell bridge[c])
                  A3, A4: resample invertible 8×8 GF(2) matrices; b3, b4: one byte each
                  S2, SI2 = keyed_sbox(A3,b3,A4,b4); resample these parameters if S2 == S
  white (128 bytes)
```
- Bounded integers are drawn by byte rejection sampling (no bias), and permutations by Fisher–Yates. Exactly: randint(n) takes one byte b, rejects b ≥ 256 − (256 mod n), returns b mod n; Fisher–Yates runs i = n−1 down to 1 with j = randint(i+1), swapping p[i], p[j] (Implementer's reference R2).
- **One-way:** every schedule byte is a SHA-256 output over `seed ‖ nonce`. This closes N1's linear, invertible schedule. Preimage resistance beyond SHA-256's is not claimed and cannot be unit-tested.
- **Historical bar-lines-only measurement:** a 1-bit nonce flip changes **49.96%** of the 17,408 round-key and whitening bits on average (min 48.99%, max 50.97%, over all 128 nonce bits). It also changes every round's S-box, weave, σ and bridge, and the MAC key. A seed-bit flip also gives about 50%.
- **Domain separation:** the MAC key comes from `M` and the cipher material from `K`, and the MAC key never appears in the schedule (tested).

## 3. Keyed 8-bit S-boxes
- **Base:** the **SM4 (SMS4) S-box**.
  - **Source:** GB/T 32907-2016, as printed in draft-ribose-cfrg-sm4-10 §6.2.3 (Tse, Wong, Saarinen; IRTF CFRG, 2018). The same table appears in the original 2006 SMS4 publication (Diffie and Ledin's English translation, ePrint 2008/329).
  - **Authenticated by test:** a reference SM4 built on the table reproduces GB/T 32907-2016 Example 1 (`681edf34d206965e86b3e94f536e4246`) and the draft's Example 4 (`f766678f13f01adeac1b3ea955adb594`). `S(0xEF) = 0x84`, matching the draft's worked example.
- **Construction, per round:** `S_r(x) = A2 · SM4(A1 · x ⊕ b1) ⊕ b2` over GF(2)^8. It is applied to all 128 cells.
- **Late second coloring:** `S2_r(x) = A4 · SM4(A3 · x ⊕ b3) ⊕ b4`, also on all 128 cells, **after the mid-round bars and triplets**. Its inverse `SI2` follows inverse encore triplets and bars, and precedes inverse mid-round triplets and bars. Both maps and all four matrices/offsets are stored in the round dictionary. Fresh parameters come from the same `K` stream after the bridge; round 0 retains all earlier prefixes, later rounds and whitening shift. This is separately derived keying, not independent entropy or a different algebraic S-box family.
- Both colorings are affine-equivalent to SM4: identical DDT/LAT spectra, DDT max 4 and LAT max bias 16. An additional nonlinear layer is not a proof of improved security; adjacent round boundaries may combine local maps.
- **Measured (test_results.txt):**

| Box | Permutation | DDT max | Best differential probability | LAT max \|#−128\| | Linear bias | Nonlinearity |
|---|---|---|---|---|---|---|
| SM4 base | yes | **4** | 4/256 = 2⁻⁶ | **16** | 16/256 = 2⁻⁴ | 112 |
| 32 keyed boxes (two per round, demo nonce) | yes, with correct inverse | **4** (all 32) | 2⁻⁶ | **16** (all 32) | 2⁻⁴ | 112 |
| 160 keyed boxes (5 random nonces) | yes | ≤ 4 | | | | |

- Affine equivalence preserves the DDT and LAT spectra exactly, so every round box inherits the base's bounds, as the measurements confirm.
- **Bias versus correlation.** LAT max |#−128| = 16 is a *bias* of 16/256 = 2⁻⁴, i.e. a *correlation* of 2⁻³. The cost of one active S-box in a linear trail is the squared correlation, LP = 2⁻⁶, the same 6 bits as the differential case. Do not price linear boxes at 4 bits from the 2⁻⁴ figure.
- The 16 demo boxes are all distinct, and none equals the SM4 base.

**Why 8-bit helps:**

| | 4-bit N2 (PRESENT-affine) | 8-bit N2 (SM4-affine) |
|---|---|---|
| Best differential through one active S-box | 4/16 = **2⁻²** | 4/256 = **2⁻⁶** |
| Best linear bias through one active S-box | 4/16 = 2⁻² | 16/256 = **2⁻⁴** |
| S-boxes per round | 128 (nibbles) | 256 (bytes: two layers) |
| Block | 512 bits | 1024 bits |

- A trail with k active S-boxes has probability at most 2⁻²ᵏ in 4-bit N2 but 2⁻⁶ᵏ in 8-bit N2. For the same count of active boxes that is 3× more "bits of cost" per box, and roughly 2× more per linear-bias box (piling-up).
- This is the main margin improvement. *(Written before the trail searches. Active S-boxes have since been counted: see [`analysis/`](analysis/) for N2 and [`n4/ATTACKS.md`](../../n4/ATTACKS.md) for N4.)* At the time of writing no concrete bound was claimed.

## 4. Mix layers (on bytes)
**Two-cell mix** (the user's original from test1), now **mod 256**:
```
# [Superseded — see Implementer's reference R3: live mix2 is (u XOR v, u XOR 2*v) in GF(2^8)/0x1F5]
mix2(u, v)    = (u + v,  u + 2v) mod 256       matrix [[1,1],[1,2]], det = 1 (a unit mod 256)
mix2⁻¹(a, b)  = (2a − b, b − a)  mod 256
```
Tested exhaustively bijective on all 65,536 byte pairs.

**Staffs are linear (unlooped).** There is no end-to-end loop layer; the library has none, and neither do `round_enc` or `round_dec` (tested).

**Staff butterfly (within each face):** three layers m = 1, 2, 4 pair `σ_f[i]` (u) with `σ_f[i|m]` (v) for i with `i & m = 0`. That is 4 pairs per layer, 192 byte mix2 calls per round, and every byte of a face reaches all 8 bytes of that face.

**Shell bridges (1:1):** 64 disjoint pairs, inner cell c ↔ outer cell `bridge[c]`, both shells mixed every round. The "u" side alternates by round: inner is u in even rounds (round 0 included), outer is u in odd rounds.

**Weave:** rotate face f by `SH[f]` beats, then rotate each beat column across the 16 faces by `SV[b]`. Directions: face rotation is left, `new[f][t] = old[f][(t+SH[f]) mod 8]`; column rotation is `new[f][t] = old[(f−SV[t]) mod 16][t]` (Implementer's reference R3).

**Pair layer (five bar lines plus two interior joins, seven mixes per staff per pass):**
```
staff:   B0 | b1 b2 | B1 | b3 b4 | B2 | b5 b6 | B3 | b7 b8 | B4          (four measures of 2/4)
bar  boundary  pair (0-based beats)  matrix [[a,b],[c,d]]  map (u,v) ->        det  inverse mod 256
B0   0 start   (0,1)  first measure  [[1,5],[1,6]]         (u+5v,  u+6v)        1    [[6,-5],[-1,1]]
B1   2         (1,2)  across bar     [[1,1],[1,2]]         (u+v,   u+2v)        1    [[2,-1],[-1,1]]
M2   (3)       (2,3)  interior join  [[3,5],[1,2]]         (3u+5v, u+2v)        1    [[2,-5],[-1,3]]
B2   4 center  (3,4)  across bar     [[1,3],[1,4]]         (u+3v,  u+4v)        1    [[4,-3],[-1,1]]
M3   (5)       (4,5)  interior join  [[5,2],[2,1]]         (5u+2v, 2u+v)        1    [[1,-2],[-2,5]]
B3   6         (5,6)  across bar     [[2,1],[1,1]]         (2u+v,  u+v)         1    [[1,-1],[-1,2]]
B4   8 end     (6,7)  last measure   [[3,1],[2,1]]         (3u+v,  2u+v)        1    [[1,-1],[-2,3]]
```
- These are the recommended matrices, unchanged. All seven are different, and each has det 1 (odd, so invertible mod 256).
- They are applied **B0, B1, M2, B2, M3, B3, B4** on each staff. Adjacent pairs overlap, so order matters. Decryption reverses that sequence after undoing the triplets.
- **No end-to-end loop:** beat 8 is never paired with beat 1, and the staffs stay open.
- **Tested:** each of the seven pair mixes is a bijection on all 65,536 byte pairs and its inverse undoes it; the whole bar layer inverts; it is wired into `round_enc` and `round_dec`; and no bar pairs (7, 0).
- **Historical placement experiment (before S2/encore/joins/triplets):** both placements allowed by the design were measured on identical inputs (1,500 samples, keyed rounds, no whitening). Placing the bars *before* the bridges, right after the butterfly, made early rounds slightly **worse** than having no bars at all: the 1-round mean was 53.6 vs 55.7 bits, and the 2-round mean 415.3 vs 422.6 bits. That happens because two linear within-staff layers back to back partly cancel, much as the old staff loop did. Placing them *after* the bridges re-spreads each staff's freshly bridged cells and was clearly better (§7), so that is the chosen order.

**What the bar layer is and is not (honest):**
- It is **seven different linear maps** over Z/256. Composed with the linear butterfly and bridges, the whole mixing stage is still one linear map per round, so linear layers can partly cancel each other, as the measurement above showed for the other placement.
- **Both S-box colorings break the mixes’ bit-plane structure.** Modular addition also has Boolean carry nonlinearity; these mixes are linear over Z/256, not over GF(2) on all bits. The bar matrices also keep the bit-plane structure of every mod-256 mix: carries go only upward, the LSB plane is GF(2)-linear, and 0x80-type differences pass with probability 1 (for example B4 maps (0x80, 0) to (0x80, 0)).
- The bar layer adds **structural diversity and faster cell-level spread**. It is **not a security proof**, and it adds no nonlinearity.

**The mix is still partly linear (honest):**
- **Carries only move upward.** Bit k of `u+v` or `u+2v` depends only on bits 0…k of the inputs. So the mix is "triangular" over bit-planes: high bits never affect low bits inside a mix.
- **The least significant bit-plane is exactly GF(2)-linear:** `lsb(u+v) = lsb u ⊕ lsb v`, and `lsb(u+2v) = lsb u`.
- **Power-of-two planes stay structured.** A difference of `0x80` (msb only) passes mix2 with probability 1: (0x80, 0) → (0x80, 0x80) and (0, 0x80) → (0x80, 0). More generally, low-weight differences in the high planes propagate deterministically or with high probability.
- **Only the S-boxes break these structures.** Moving from mod 16 to mod 256 adds more carry nonlinearity in the middle planes, but it does **not** remove the linear LSB plane or the deterministic msb differences.
- **Branch number:** the mix's branch number is 2, the same as before.

## 5. Round function (16 rounds)
**[Superseded — see Implementer's reference (2026-11-21), R4: the live round also runs bow → odd_restack → cross after each bar+triplet pass, mid-round and encore; this listing predates them.]**
```
round r:  g ^= rk_r                      (all 128 bytes)
          g  = S_r[g]                    (keyed 8-bit S-box on all 128 bytes)
          g  = weave(g, SH_r, SV_r)      (rotate faces, then beat columns)
          g  = staff_butterfly(g, σ_r)   (byte mix2 within each open 8-beat staff)
          g  = shell_bridges(g, bridge_r, r)   (64 inner ↔ 64 outer, 1:1)
          g  = bar_lines(g)              (B0,B1,M2,B2,M3,B3,B4: seven different det-1 byte mixes per staff)
          g  = triplet_mix(g)             (T0..T5, six adjacent overlapping triples per staff)
          g  = S2_r[g]                   (late second coloring on all 128 bytes)
          g  = same 7 pair mixes again    (bar-line encore)
          g  = triplet_mix(g)             (triplet encore: separates S2_r and S_{r+1})
after round 15:  g ^= white
```
Decryption runs the inverse layers in reverse order (encore triplets⁻¹ first, then encore bars⁻¹, SI2, mid-round triplets⁻¹, mid-round bars⁻¹ in reverse pair order, bridges⁻¹, butterfly⁻¹, unweave, S⁻¹, ⊕ key), with the schedule regenerated from seed and nonce. Every round and the full cipher are tested to invert.

## 6. Decrypt order (tag first)
1. Reject the blob unless its length is exactly **195** bytes (was 179 before the pickup). Old 115-byte (4-bit) and 203-byte (metered) blobs stop here.
2. Reject it unless the prefix is `SN2` (`compare_digest`).
3. Derive `mac_key`, recompute the tag and compare it with `hmac.compare_digest`. On mismatch raise `AuthError`, with **no decryption and no payload**.
4. Only after the tag verifies, decrypt the block. As a secondary sanity check it requires `len ≤ 127` and zero padding (`DecodeError`).
5. Recompute the SIV nonce from the recovered message; mismatch raises `AuthError`, never plaintext.

**Measured:**
- All **1,560** single-bit flips of the 195-byte demo blob raise `AuthError`, checked per region: version, pickup, nonce, ct and tag.
- 0 of 1000 random 195-byte blobs and 0 of 1000 random `SN2`-prefixed blobs are accepted.
- Every truncation, an extended blob, other version prefixes, splicing and wrong seeds all fail closed.
- The old 4-bit 115-byte blob, raw, zero-padded or re-wrapped to 179 bytes, fails closed. So do the old 203-byte metered blobs, raw or cut to 179 bytes.

## 7. Historical diffusion (pre-triplet; current diagnostics in `test_results.txt`)
**Method:**
- Take a 1-byte input difference at each of the 128 cells, 4 trials each, with a random state and nonce.
- Record the union of output **bytes** that differ after r keyed rounds (no whitening).
- For 4-bit N2 the same method was run on nibbles, with 6 trials.

**Historical bar-lines-only measurements below (before second coloring); historical second-coloring comparison is in §10; triplet checks are in §11 and `test_results.txt`.**

**Minimum over input positions of the dependence-union size (out of 128 cells):**

| Rounds | 1 | 2 | 3 | 4 |
|---|---|---|---|---|
| **8-bit N2 + bar lines (historical), bytes** | 57 | **128** | 128 | 128 |
| 8-bit N2 before bars, bytes | 37 | 127 | **128** | 128 |
| 4-bit N2, nibbles | 47 | 127 | **128** | 128 |
| N1, nibbles | 9 | 18 | 34 | 56 (full at round 8) |

**Mean cells changed per trial:**

| Rounds | 1 | 2 | 3 | 4 |
|---|---|---|---|---|
| **8-bit N2 + bars (random 127.5)** | 26.0 | 126.7 | 127.5 | 127.5 |
| 8-bit N2 before bars | 15.9 | 112.9 | 127.5 | 127.6 |
| 4-bit N2 (random 120) | 14.5 | 98.3 | 119.6 | 120.0 |

**Full cell dependence:** **round 2** with the bar lines, against round 3 for both 8-bit N2 before the bars and 4-bit N2.

**Historical bit avalanche, mean bits changed (min), from the earlier test run (300 samples per row, 1000 for 16 rounds):**

| Rounds | 1 | 2 | 3 | 4 | 16 |
|---|---|---|---|---|---|
| **8-bit N2 + bars, of 1024** | 88.6 (5) | 489.4 (181) | 512.1 (470) | 512.3 (458) | 512.6 (466) |
| 8-bit N2 before bars, of 1024 | 58.2 (2) | 422.2 (307) | 510.9 (465) | 511.4 (467) | 511.9 (466) |
| 4-bit N2, of 512 | 26.0 (1) | 185.6 (20) | 253.1 (54) | 256.3 (222) | 256.5 (221) |

**Same-input comparison, the fairer test** (1,500 identical samples, mean / minimum / 1st percentile / median):

| Rounds | before bars | bars after bridges (historical) | bars before bridges (rejected) |
|---|---|---|---|
| 1 | 55.7 / 2 / 16 / 57 | **88.7 / 3 / 24 / 91** | 53.6 / 4 / 15 / 55 |
| 2 | 422.6 / 121 / 322 / 426 | **489.3 / 208 / 437 / 490** | 415.3 / 137 / 313 / 418 |
| 3 | 511.2 / 459 / 474 / 512 | 511.6 / 448 / 476 / 512 | — |

- **Early-round avalanche got better** with the chosen order: the round-1 mean rose about 59%, the round-2 mean rose from 423 to 489, and the round-2 1st percentile from 322 to 437.
- The 300-sample minima in the first table are noisy. "Before bars" happened to draw 307 at round 2 there, but its true tail is lower (121 in the larger same-input run).
- From round 3 on, both versions are random-like (512 ± 16), so the bars do not change the late-round statistics.
- The ciphertext byte χ² over 2000 nonces is 237.6 (255 degrees of freedom).

## 8. Which change closes which N1 hole
| N1 hole (from `sneak_t1n/attacks/REPORT.md`) | N2 repair |
|---|---|
| No integrity: ~1/255 random blobs "decoded" | HMAC-SHA256 over `SN2‖nonce‖ct`, checked first and constant-time: 0/2000 random blobs, 0/1432 flips |
| Linear, invertible schedule | SHA-256 staff sponge over seed‖nonce; separate MAC domain |
| Interval mix, best additive characteristic ≈ 0.44 | Byte staff butterflies + 1:1 cross-shell bridges + five bar-line mixes every round; full dependence at round 2 |
| Shuffled 4-bit S-box, DDT 8/16 | Keyed SM4-affine **8-bit** S-box per round: DDT 4/256, LAT 16/256, on all 128 bytes |
| Fixed S-box / nonce-reuse guesser | All round material is a function of seed **and** nonce |

## 9. Remaining limitations (honest)
- **The SPN is unreviewed.** `attacks/` is still the 4-bit report; the later attack folders describe their respective earlier revisions, not the new triplet cipher. No full new attack campaign was run here. The numbers above are crude statistics, not bounds. Nobody has counted active S-boxes or trails, or done integral or related-nonce analysis.
- **The primitive two-cell mix has branch number 2 and partly linear bit-planes** (§4). The LSB plane is GF(2)-linear and msb differences pass deterministically. Only the S-boxes break this, which explained the historical bar-lines-only 1-round minimum of 2 bits.
- **The bar lines are linear.** They speed up cell-level diffusion but add no nonlinearity. Stacked linear layers can partly cancel; the other placement measurably did. The bar+triplet composite has been checked for one-active-input crossings (§11); multi-active-input/full-round bounds are not established.
- **The S-box class is the inversion class** (same as AES, SM4, Camellia, ARIA). It is well studied, which is good, and it also carries known algebraic structure (low-degree implicit equations of the inverse map). Affine keying does not change that class.
- **Single block only:** at most 127 bytes. There is no mode for longer messages.
- **Deterministic AE:** the SIV-style nonce means the same message always gives the same blob. Caller-chosen nonce reuse is gone, and `encrypt(guess, nonce=target_nonce)` is rejected unless that nonce is the SIV value for `guess`. But anyone with an encryption oracle can still test `encrypt(guess) == target` as a dictionary/PIN check, and equal messages are visibly equal. The PIN oracle is **not** fully dead.
- **Side channels:** this is Python with 256-entry table lookups (cache-timing exposure). It is not constant-time apart from the tag comparison.
- **Integrity** rests on HMAC-SHA256 and the secrecy of the seed. **Confidentiality** rests on the homemade SPN, which is the unproven part.
- **Not a replacement for AES-GCM-SIV, age or libsodium.**

## 10. Contrast
- **v13:** AES-256-GCM with a homemade wrapper.
- **N1:** fully homemade, with no MAC and a linear schedule. It was broken by the attack suite.
- **4-bit N2:** a repaired 512-bit SPN with 4-bit PRESENT-affine boxes.
- **8-bit N2 (current):**
  - a homemade 1024-bit SPN with keyed SM4-affine 8-bit S-boxes, a matching mod-256 byte mix, and seven pair mixes plus six triplets per pass per open 8-beat staff (four bars of 2/4), on dual octahedra;
  - sealed with HMAC-SHA256 and keyed through a SHA-256 sponge;
  - a better margin per active S-box than 4-bit N2, but still a puzzle or art piece, not protection.

## Historical second-coloring revision and compatibility

Historical order before triplets/joins: XOR round key → first coloring → weave → staff butterfly → shell bridges → B0–B4 → second coloring → B0–B4 encore. Current order is in §5 and §11. Layout stays 16×8 bytes, 16 rounds, final whitening unchanged in form, 179-byte `SN2 || nonce || ct || tag` layout, encoding and MAC domain unchanged.

At the historical second-coloring step, the old 179-byte demo still authenticated under the then-unchanged MAC, but decrypted to malformed encoding and raised **DecodeError**. Pre-clef demos now fail the clef-bound tag; same-clef pre-triplet demos still authenticate (§11). This is not authenticated version separation: a legacy blob could accidentally decode as a different valid message. Only the tested legacy demo is confirmed to fail closed; no universal old-format rejection is claimed. A future production format would need a distinct authenticated version/domain, outside this requested change.

`compare_color2.py` records matched empirical results in `color2_comparison.json`; it requires the pre-coloring backup at `/tmp/sneak_n2_8bit_precolor2`. These are sampling diagnostics, not proof of dependence for every input or security bounds. `attacks/` remains the old 4-bit report and was not re-run. Still homemade and NOT for real secrets: use AES-GCM-SIV, age, or libsodium.

### Matched empirical comparison (second coloring)

300 identical seeded nonce/input/bit-flip samples per round; dependence uses all 128 positions × four trials.

| Diagnostic | Bars only | With S2 |
|---|---:|---:|
| Full sampled byte-dependence union | round 2 | round 2 |
| Minimum byte unions rounds 1–3 | 57,128,128 | 57,128,128 |
| 1-round mean flipped bits /1024 | 88.20 | 103.74 |
| 1-round minimum / 1st percentile | 2 / 14 | 9 / 51 |
| 2-round mean flipped bits /1024 | 487.42 | 508.79 |
| 2-round minimum / 1st percentile | 152 / 435 | 194 / 459 |

The schedule changes after round 0, so later-round differences include both schedule and layer changes. These results do not establish cryptographic security.

## Clef, encore and SIV nonce (unchanged by triplets)

- **Round order at that revision** **[Superseded — see Implementer's reference R4]**: ⊕ rk → S → weave → butterfly → bridges → seven pairs → six triplets → S2 → encore seven pairs → encore six triplets. Decrypt reverses this, starting with encore triplets. The encore prevents per-cell fusion of S2 with the next round's S.
- **Clef:** `clef = StaffSponge(b"C", seed, bytes(16)).take(16)`, seed-only (avoids a cycle with the nonce), not in the blob.
- **Tag:** `HMAC-SHA256(mac_key, clef ‖ "SN2" ‖ nonce ‖ ct)`, `mac_key = StaffSponge(b"M", seed, nonce)`, checked with `compare_digest` before any decryption. Pre-clef 179-byte blobs (including every earlier 8-bit demo) now raise `AuthError`, not `DecodeError` or the wrong plaintext.
- **SIV nonce:** `nonce = SHA-256(clef ‖ encode_block(msg))[:16]`; `Schedule(seed, nonce)`. After the tag and decode pass, decrypt recomputes the SIV nonce from the recovered message; mismatch → `AuthError`.
- **Demo:** "hello world" → nonce `b98b9c3815374fac6048ec47c9760eb3` (see `hello-world.txt`).
- **Honest limits:** this is deterministic AE, so `encrypt(guess) == target` still works as a dictionary/PIN check for anyone who can encrypt, and identical messages produce identical blobs. Per-cell fusion is blocked, but same-clef pre-triplet/pre-join/testn3 tags still verify (old-blob version separation is NOT fixed); `attacks/` and `attacks_8bit/` were **not** re-run against this version. Still homemade and **not for real secrets** — use AES-GCM-SIV, age, or libsodium.

## 11. Triplet fix (current, 2026-11-08)

Historical pre-field-retune revision: only the triplet fix had been applied. This remains **N2 / SN2**, not N3. The dual-octahedra / hex-grid design, 16 faces × 8 bytes, two keyed SM4-affine colorings and all seven named 2×2 pair matrices remain unchanged. There is no AES wrapper, field-mix substitution, random pickup/anacrusis or key-signature/version commitment.

### Matrices and placement

Each staff, on **both inner and outer shells**, gets the six overlapping adjacent windows below in ascending order. Each matrix acts on a column vector over **Z/256Z**, with all results reduced modulo 256. The layer copies the input grid. The inverses are adjugate/determinant inverses and are applied in **reverse window order T5..T0**.

| Name | Beats (0-based) | Matrix (rows) | Integer determinant |
|---|---|---|---:|
| T0 | (0, 1, 2) | `((5, 1, 1), (2, 3, 1), (5, 5, 2))` | 1 |
| T1 | (1, 2, 3) | `((1, 3, 1), (3, 5, 2), (3, 2, 1))` | 1 |
| T2 | (2, 3, 4) | `((2, 1, 1), (1, 3, 1), (3, 3, 2))` | 1 |
| T3 | (3, 4, 5) | `((3, 3, 1), (2, 5, 3), (1, 3, 2))` | 1 |
| T4 | (4, 5, 6) | `((1, 1, 1), (1, 3, 2), (3, 2, 3))` | 1 |
| T5 | (5, 6, 7) | `((2, 1, 3), (3, 1, 3), (1, 2, 5))` | 1 |

Every row and column has at least two odd entries. The matrices were found by searching small positive coefficients `{1,2,3,5}` for integer determinant 1 and checking the composed layer's parity columns, not by assuming all small matrices are invertible. They are pairwise distinct. Exact two-sided inverse products and random-grid round trips are checked in the suite.

There are **7 pair mixes + 6 triplet mixes = 13 local maps per staff per pass**, and two passes per round (26 per staff; 416 maps over all 16 staffs). This count excludes the unchanged butterfly and bridges. Windows are exactly `(0,1,2), (1,2,3), (2,3,4), (3,4,5), (4,5,6), (5,6,7)`. **No wrap** `(6,7,0)` or `(7,0,1)`, and no direct join of beat 8 to beat 1. Overlapping passes can transmit dependence along the open line; no-wrap does not prohibit such indirect dependence.

Round order (historical; **[Superseded — see Implementer's reference R4]**, which adds bow, odd_restack and cross after each pass):
```
XOR rk -> S -> weave -> butterfly -> bridges
       -> bars (B0,B1,M2,B2,M3,B3,B4) -> triplets (T0..T5)
       -> S2 -> encore bars (same seven) -> encore triplets (same six)
```
Decryption starts with **encore triplet_unmix**, then encore bar_unmix, SI2, mid-round triplet_unmix, mid-round bar_unmix, inverse bridges, inverse butterfly, unweave, SI and XOR rk. Final whitening is unchanged. Tests compare the explicit forward/inverse pipelines and instrument the actual call sequence.

### Why triplets, and what was proved

An all-odd 2×2 has even determinant and cannot be invertible mod 256. **An all-odd 3×3 cannot be invertible either:** every 2×2 minor is even (equivalently, its reduction mod 2 is the rank-one all-ones matrix), so the determinant is even. Triplets do **not** evade that fact. Instead these invertible matrices allow even entries but give every column at least **two odd coefficients**, leaving two surviving output cells when an even term cancels a high-bit difference.

For a single changed input cell j, write its values as `x` and `x XOR a`, with `a != 0`. The additive difference is `d = ((x XOR a) - x) mod 256`, which is nonzero. Output additive differences are exactly `M[:,j] * d mod 256`, **independent of the values/completions of the other cells**. An odd coefficient is a unit mod 256 and cannot annihilate nonzero d. Output XOR support equals additive support (both are zero exactly when the two values are equal).

The suite exhausts **all 3 × 255 × 256** choices of j, a and x for each matrix; this is an exact reduction of all choices of the other two cells, not a sample. Every case represents **all 256² completions**. There are **zero single-cell output events**, for all nonzero single-cell XOR input differences, not just probability-1 or 0x80 events. Each individual triplet changes at least two outputs. No rare exceptions were found because the unit-coefficient argument rules them out entirely.

Composition can cancel spreading, so individual matrices are not sufficient evidence. We computed the exact 8×8 composed matrices over Z/256 by applying each layer to all eight basis vectors. The number of **odd coefficients in each column**, also the exact output weight for a one-cell `0x80` XOR difference, is:

| Input beat (0-based) | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Triplet-only layer | 5 | 5 | 3 | 5 | 5 | 4 | 3 | 3 |
| **Bars then triplets (also encore)** | **5** | **5** | **5** | **3** | **5** | **3** | **3** | **2** |

Thus **all probability-1 single-cell 0x80 crossings through the combined bar+triplet layer and the encore are gone**. Stronger: at least two odd coefficients per composite column prove no single-cell output event for **any** nonzero single-cell input difference at **any** base state. This statement is about those layers, not a lower bound on full-round trails involving the butterfly, bridges, nonlinear colorings and multiple active inputs.

### Current verification

The full suite completed with **114/114 checks passed, 0 failed**; output is in `test_results.txt`. This includes all original checks, triplet regressions, 256 pre-triplet and 256 pre-join random old blobs (all fail closed), and pre-clef authentication rejection. The first run stopped on a test-harness `inspect` error for an unregistered dynamically loaded backup module; registering that module fixed the harness, with no cipher change, and the complete rerun passed.

Current sampled byte-dependence min-unions for rounds 1–6 are `[80,128,128,128,128,128]`, reaching the full union at round 2. Mean affected bytes after one round is 50.7. Bit-avalanche means /1024 for rounds 1,2,3,4,16 are `201.8,511.6,509.8,512.4,512.0`; the 16-round minimum is 462 (1000 samples). Ciphertext-byte chi-square is 248.1 (255 df, 2000 random messages). These are sampling diagnostics, not security bounds or matched comparisons against the older tables.

### Honest leftovers and compatibility

- The seven pair matrices still have even coefficients and still leak single-cell high-bit differences **when considered alone**. The new triplet layers stop those singleton crossings through the **combined bar+triplet** pass. This is not a conversion to GF(2^8).
- All these mixes are still linear over Z/256Z; carries go upward, the LSB plane is GF(2)-linear, and `0x80` differences still propagate **deterministically**, now to multiple cells. Multi-input cancellation and other differential/algebraic weaknesses remain possible. No full-cipher security or MDS/branch-number claim is made.
- **PIN dictionary guessing is unchanged:** deterministic SIV means `encrypt(guess) == target_blob` still works for anyone with encryption access, and equal messages produce equal blobs. No randomness was added.
- **Pre-triplet, pre-join and testn3 blobs still pass the live tag**, because the clef, MAC formula/key and `SN2` prefix are unchanged. The tested old blobs fail closed with DecodeError or AuthError, never plaintext; this is not a universal authentication-rejection guarantee. A wrong plaintext would still have to pass the subsequent 128-bit SIV check. Pre-clef blobs fail authentication. No key-signature, domain bump or version change was applied.
- The blob is still **179 bytes**: `SN2 || nonce(16) || ct(128) || tag(32)`. Clef domain, SIV nonce, MAC formula, encoding, seed path, S-boxes, weave, butterfly, bridges and deterministic/no-urandom encrypt are unchanged.
- `hello-world.txt` is regenerated **as text only**; decrypt returns `b'hello world'`. The nonce remains `b98b9c3815374fac6048ec47c9760eb3`; ciphertext and tag changed.
- **No PNG was regenerated.** `sneak-staff-n2.png` shows the pre-triplet grid (and also predates the pair joins), not the current text demo. The old attack folders and named snapshots are unchanged; no new attack campaign was run. Earlier empirical tables are historical, not current triplet results. Current checks and diagnostics are in `test_results.txt`.
- Backup before edits: `/tmp/sneak_n2_pre_triplet` (tree copy excluding `__pycache__`).

Still **homemade, unreviewed, not for real secrets**. Use **AES-GCM-SIV, age, or libsodium** for those.
