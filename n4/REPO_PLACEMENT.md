# Placement in the octavo repository

This directory is the polished N4 snapshot `octavo_n4_002`, checked in under
`n4/` because N4 replaced the previous N3 tree. Paths in this tree (for
example `cli/Cargo.toml`, `tools/verify.sh`) are relative to this directory.

- Previous N3 remains in git history at commit
  `a1b378abca49e8e9ad47be75479c8d7abc8552fb` and in the frozen `octavo_n3_004`
  snapshot (not in this checkout).
- `MANIFEST.sha256` and `SNAPSHOT.md` describe the original freeze, including
  verify logs under `appready_verification/*.log` and `results/logs/`. Those
  logs were omitted when this tree was copied into the repository.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**
