# Contributing

Octavo is an experimental, homemade cipher for learning and for fun.

**Do not use it to protect real data.** Use AES-GCM-SIV, age, or libsodium.

## Reporting a weakness or a bug

Please open a GitHub issue with a description and, if you can, a script that
reproduces it. Credible cryptographic findings are added to
[ATTACKS.md](ATTACKS.md) with credit. [SECURITY.md](SECURITY.md) has more on
what the self-checks do and do not guarantee.

## Running the tests

There is no CI on this repository yet. Please run the tests locally before
opening a pull request.

N6 v2 (primary version), N5 (legacy) and N4 (frozen), with rustc 1.100 and `RUSTFLAGS=-D warnings`:

```bash
n6/verify.sh
n5/tools/verify.sh
n4/tools/verify.sh
```

Playground (needs the N5, N4 and N2 CLIs built; see `playground/README.md`):

```bash
python3 -B playground/test_app.py     # 35 checks
```

Before opening a pull request that touches markdown, check that relative links
still resolve (every relative link in every tracked `.md` file should point at
an existing file).

Legacy N2 (archived in `archive/n2/`; not part of the default verify). Python
3.10+ with numpy, Rust 1.89 or newer:

```bash
bash archive/n2/run_n2_tests.sh       # Rust build + tests, run_all.sh, quick_check, 21 app checks, 565 checks
python3 -B archive/n2/independent_check/run_check.py
```

`archive/n2/sneak_n2.py` must stay at SHA-256
`19181bc1623115c075dc5dee25edec388f5413466777d47b7f19fa66d1e71eee` unless the
change is a deliberate, documented cipher or format revision with new vectors.
N4 outputs (`n4/vectors/`, goldens) must stay byte-identical; N5 changes go in `n5/`.
