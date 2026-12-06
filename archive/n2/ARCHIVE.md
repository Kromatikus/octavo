# Legacy N2 archive

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

Everything in this folder was at the repository root until the N5 cleanup
(2026-12-05, branch `n5-trim`). It was moved with `git mv`, so `git log --follow`
still shows its history. No file content changed except this note, the
`run_n2_tests.sh` runner, and a copy of `LICENSE` (for `pyproject.toml`).

- `README.md`, `SPEC.md`, `SECURITY.md`, `ATTACKS.md`, `LINER_NOTES.md`, `SNAPSHOT.md`
  are the root docs as they were at `c98149a`. The N2 test suite reads them, so
  they are kept verbatim; their links assume the old root layout (for example
  `n4/` is now `../../n4/` and `logo.png` is `../../logo.png`). The relative
  links to `n4/…` and `playground/…` in those docs were rewritten to
  `../../n4/…` and `../../playground/…` so they resolve from here (link targets
  only; no other text changed). The prose in them still calls N4 the primary
  version, as it did at `c98149a`; N5 is now the lead version (see
  [`../../README.md`](../../README.md)).
- The relative layout inside this folder is unchanged (`sneak_n2.py`, `score/`,
  `rust/`, `independent_check/`, `analysis/`, ...), so scripts that locate files
  relative to themselves keep working from here.
- The `octavo-demo` packaging files (`pyproject.toml`, `setup.py`, `MANIFEST.in`,
  `requirements.txt`) moved here too, so the package now builds from `archive/n2/`.
  Building the wheel was not re-tested in this cleanup.
- `n4/migrate.py` (unchanged N4 code) defaults to the repository root for N2;
  run it with `OCTAVO_N2_ROOT=archive/n2`.

Run every N2 check (not part of the default verify):

```bash
bash archive/n2/run_n2_tests.sh [LOG_DIR]
```

It builds and tests the N2 Rust port (`-D warnings`), runs `rust/tools/run_all.sh`,
`quick_check.py`, `test_octavo_app.py` (21 checks) and `test_sneak_n2.py`
(565 checks, 27 skipped on machines without the historical lab snapshots).
