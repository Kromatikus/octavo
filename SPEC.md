# Octavo specifications (index)

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

Each version keeps its own specification next to its code:

- **N6 v2** (primary version; no outside formal cryptanalysis): [n6/README.md](n6/README.md).
  1024-bit, 16-round Treble/Bass counterpoint core; `SN6C` POLYVAL-SIV AEAD, `SN6F`
  chunked streaming (optionally parallel), `SN6P` RFC 7914 `scrypt` passphrase envelope.
- **N5** (legacy, previous lead version; no outside review, bounds past 1 round are solver results, not proofs): [n5/SPEC.md](n5/SPEC.md), container and CLI formats in
  [n5/cli/FORMAT.md](n5/cli/FORMAT.md). Block domain `SN5C/` + `0x25`; modes 0x2E
  POLYVAL-SIV and 0x32 POLYVAL-SIV-STREAM; file container `SN5F/` v1.
- **N4** (frozen, unchanged, kept alongside N5; N5 cannot read N4 files): [n4/SPEC.md](n4/SPEC.md), formats in
  [n4/cli/FORMAT.md](n4/cli/FORMAT.md). The N3 design note N4 grew out of is
  [n4/spec/N4_SPEC.md](n4/spec/N4_SPEC.md) (renamed from `N3_SPEC.md`).
- **N2** (legacy, archived): [archive/n2/SPEC.md](archive/n2/SPEC.md). This was the
  root `SPEC.md` before N5; the text is unchanged.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**
