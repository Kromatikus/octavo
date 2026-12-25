# Attacks and findings (index)

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

- **N6 v2** (primary version): in-house reduced-round checks only (integral, differential
  and 1024x1024 bit-dependency tests in `n6/tests/v2_cryptanalysis.rs`) and mutation checks;
  no outside formal cryptanalysis.
- **N5**: no dedicated attack campaign yet. N5 inherits N4's linear layers and the
  plain SM4 S-box; the byte-model bound rerun for N5 is in
  [n5/tools/bound/README.md](n5/tools/bound/README.md), and the N4 attack regression
  tests that still apply were ported to `n5/rust/tests/n5_attack_regress.rs` and the
  AEAD attack tests in `n5/rust/src/`.
- **N4**: [n4/ATTACKS.md](n4/ATTACKS.md).
- **N2** (legacy): [archive/n2/ATTACKS.md](archive/n2/ATTACKS.md) (the root
  `ATTACKS.md` before N5, unchanged) and the N2 analysis folders under
  [archive/n2/](archive/n2/).

New findings are welcome as GitHub issues and will be added here with credit.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**
