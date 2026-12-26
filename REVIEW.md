# Octavo Review — What We Did, What Proved, What Remains

Branch: `fix/windows-urandom-ci-release` (local, unpushed — no GitHub credentials for Kromatikus's repo).
Base: `n6-v1.0.2` (`e6b954e`).

## Commits

| Commit | What |
|---|---|
| `06ed2d0` | Fix Windows `enc`: `BCryptGenRandom` instead of `/dev/urandom` |
| `baa28cc` | CI scoped to files this branch touches (upstream has pre-existing fmt/clippy debt) |
| `c1c9e7f` | Prove reduced-round breaks (see below) |
| `8491bc1` | SN5F v1 -> SN6F converter (n6/src/convert.rs) |
| `f52ad00` | CUDA device backend: opt-in `Backend::Cuda`, scalar port of the portable core in `n6/gpu/octavo_n6.cu`, 8,592-byte schedule blob; verified on the 5090 host (CUDA 13.4, `--features cuda`, full suite 64 passed) |
| `c470094` | Fuzz targets: SN6F seal/open + open_raw + SN6C aead; 55 s each on the 5090 host, 173k/163k/175k runs, no failures |

## The Windows break (proved)

`fill_random()` in `n6/src/main.rs` opened `/dev/urandom`. On Windows:

```
error: open /dev/urandom: The system cannot find the file specified. (os error 2)
```

Every `enc` with a random nonce/salt was dead. Fix: `BCryptGenRandom`
(`BCRYPT_USE_SYSTEM_PREFERRED_RNG`), `/dev/urandom` elsewhere. Verified:
enc/dec round-trip OK on this Windows machine.

## Reduced-round breaks (proved, `n6/tests/attack_round1.rs`)

The 1024-bit block is 4 voices of 16 bytes; `perm64` rotates voices
(shift 1 / 3) and `counterpoint_mix` feeds the opposite staff back per voice,
so diffusion spreads only O(r) voices per round. Measured (release, fixed
test key/nonce):

| Attack | Result |
|---|---|
| 2⁸ integral, r=1 | **119/128 balanced bytes** (alive) |
| 2⁸ integral, r=2 | **64/128 balanced bytes** (alive) |
| 2¹⁶ integral, r=2 | **65/128 balanced bytes** (alive) |
| 2⁸ integral, r=4 (control) | 0/128 (dead, matches upstream) |
| Bit-dependency, r=1 | **0/1024 complete** |
| 1-bit differential, r=1 | **max\|z\| = 64.00** |

Full 16 rounds is **not** broken. The phase is not affine in idx (SplitMix64
breaks CRC32C linearity — 20/36 affine violations, earlier diagnostic).

## What was verified green

- `cargo test --release --locked` — 57 tests + 1 ignored diagnostic, all pass.
- `rustfmt --edition 2021 --check n6/src/main.rs n6/tests/attack_round1.rs` — clean.
- `cargo clippy` — no warnings in my files (upstream has ~20 pre-existing).

## Files touched (this session)

- `n6/src/cipher.rs` - `Backend::Cuda` variant + dispatch (falls back to portable).
- `n6/src/cuda.rs`, `n6/src/cuda_schedule.rs`, `n6/gpu/octavo_n6.cu`, `n6/build.rs` - CUDA backend.
- `n6/tests/cuda_backend.rs` - GPU vs portable equivalence + start-index tests.
- `n6/Cargo.toml` - `cuda` feature.

## Files touched

- `n6/src/main.rs` — `fill_random` only.
- `n6/tests/attack_round1.rs` — new attack tests.
- `.github/workflows/ci.yml` — N6 tests + scoped fmt/clippy, n5/n4 verify, playground.
- `.github/workflows/release.yml` — win/linux x86_64 + linux aarch64, smoke test, SHA256SUMS.

## Not done

- Push + PR (needs GitHub auth for Kromatikus).
- All 7 items done: #1 break, #2 GPU (`f52ad00`), #3 CI, #4 converter (`8491bc1`), #5 `hear --sid` (already upstream: `render_sid_wav` in `n6/src/hear.rs`, ~29.5 s SID 6581-style render), #6 fuzzing (`c470094`), #7 release workflow (see below).
- Release assets: `.github/workflows/release.yml` already builds win/linux x86_64 + linux aarch64 with smoke test + SHA256SUMS; needs a tag push to produce assets (push still pending).
