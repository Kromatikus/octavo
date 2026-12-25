# Security

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

Octavo (every version: N6, N5, N4, legacy N2) is an experimental cipher written for
learning. It has in-house attacks, known-answer tests, identity checks and
single-trail active-S-box bounds on a byte-level model. It has **no completed
independent external review**, and none of the checks in this repository is a
proof of security. Do not use it to protect anything that matters.

Version notes:

- **N6 v2** (primary version): [n6/README.md](n6/README.md). In-house checks only
  (KATs, tamper and adversarial audit tests, cross-backend identity, reduced-round
  checks, mutation checks). **No outside formal cryptanalysis**; ARM64 checked under QEMU only.
- **N5** (legacy, previous lead version): [n5/SPEC.md](n5/SPEC.md) §5–6 and [n5/tools/bound/README.md](n5/tools/bound/README.md)
  (what the bound does and does not cover). N5 removes the keyed S-box wraps and
  the bow from N4; neither earned credit in N4's bound, so N5's bound is the
  same S-box-only argument, but N5 has had far less in-house attack time than N4.
  N5 **has had no outside review**, and its bounds past
  one round are solver results (CP-SAT best found), not proofs. The key schedule
  and related-key behaviour are not covered by the bound.
- **N4** (frozen, kept alongside N5): [n4/SECURITY.md](n4/SECURITY.md) and [n4/ATTACKS.md](n4/ATTACKS.md).
- **N2** (legacy): [archive/n2/SECURITY.md](archive/n2/SECURITY.md).

## Reporting

Please open a GitHub issue with a description and, if you can, a script that
reproduces the problem. Credible findings are recorded in [ATTACKS.md](ATTACKS.md).

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**
