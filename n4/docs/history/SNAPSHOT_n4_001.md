# octavo_n4_001 — frozen N4 lab snapshot

Frozen 2026-11-29, 11:04 AM ET (America/New_York), from /workspace/octavo_n4_fix1 (itself a copy of /workspace/octavo_n4_mix1 plus the M1 prefix fix). Rust and CLI build output (`target/`) excluded (rebuildable). Do not modify. New work goes in a new folder.

N4 is N3 plus two cipher changes, then this file-format fix:

- **Constant-time S-box:** arithmetic only, no secret-indexed tables. Outputs are identical to N3's S-box.
- **Tie mix (mix1):** the chord's 8×8 Cauchy matrix applied across the 8 beats of each face, after S2. Branch number 9.
- **Prefixes:** cipher blob prefix `SN4C/`, schedule/format byte `0x24`. N3 (`SN3C/`) blobs are rejected as `BadPrefix`.
- **M1 fix (this freeze):** `n3file` writes container magic `SN4F/` and reconstructs each chunk with `SPONGE_PREFIX` (`SN4C/`). A build from mix1 still wrote `SN3C/` on open, so it could not open files it had just sealed. N3-era `SN3F/` files are refused with a clear error: "this is an N3 (SN3F/) file; this n3file build is N4 (SN4F/) and cannot open it". Per-chunk KDF labels remain `SN3F/nonce` and `SN3F/ad`.

Round order: `g ^= rk; S; chord; bridges; triplets; bow; SM; cross; S2; tie`. 16 rounds, 128-byte state (16 faces × 8 beats), field GF(2^8)/0x1F5.

Formats: block cipher `SN4C/` **0x24**; authenticated blobs `SN4C/` **0x1C** (PMAC-SIV) and the other lab modes under the same prefix; `n3file` container `SN4F/` v1 over the 0x1C AEAD. Not interchangeable with N3 (`SN3C/` / `SN3F/`, schedule 0x1B).

Evidence, rustc 1.100.0, `export PATH=$HOME/.cargo/bin:$PATH`, `cargo test --offline --release` from /workspace/octavo_n4_fix1 (rechecked from a scratch copy at /workspace/octavo_n4_001_verify):

- Rust crate default features: **124** lib tests + **6** integration tests (`rust/tests/n4_attack_regress.rs`, format/prefix regression from attacks_n4_mix1) + **1** doctest. 0 failed.
- Rust crate `--features lab`: **126** lib tests + **6** integration + **1** doctest. 0 failed.
- `n3file` CLI crate: **8** tests (the previous 6, plus `n4_file_magic_and_roundtrip` and `n3_era_file_rejected_with_clear_error`). 0 failed.
- Zero rustc warnings on `cargo test` / `cargo build` (default, lab, and CLI).
- Witness `/workspace/octavo_n4_fix1/tests/witness_n3file_roundtrip.sh`: seal then open is byte-identical with an `SN4F/` header; an N3-era `SN3F/` file exits 1 with the clear error above, not an authentication failure.

File hashes of this snapshot: `MANIFEST.sha256` (every file except that manifest). The older `SHA256SUMS` file in this tree is a historical N3 list and is not the manifest of this freeze.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
