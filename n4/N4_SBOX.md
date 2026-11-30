# N4 constant-time S-box (octavo_n4_sbox1)

Wire-compatible with N3: every ciphertext, tag and 0x22 blob is byte-for-byte
the same, so no format byte or version tag was bumped.

What changed (repo/n4/rust/src):
- New `sbox_ct.rs`: keyed S-box S(x) = Mout·inv(Min·x ⊕ cin) ⊕ cout over
  GF(2^8)/0x1F5 evaluated with masked-XOR bit-matrix affines and a fixed
  x^254 chain. No tables, no secret branches or addresses.
- `Backend::Table` is now `Backend::Reference` ("table" still parses to it):
  constant-time scalar reference (CT S-box, CT gf::mul instead of the
  Field.mul table, bridge layer by 64-cell masked scan instead of
  secret-addressed state access, branch-free rotate in the bow).
  `encrypt_block_portable` / `decrypt_block_portable` use it.
- `Round` no longer stores the six 256-byte S-box tables. The key schedule
  builds forward tables with public indices only for the N3 distinctness
  tweaks, then wipes them.
- The old table path survives only as `encrypt_block_table_n3` /
  `decrypt_block_table_n3` under `cfg(test)` or `--features lab`, to prove
  equivalence. Not compiled into a default build.
- The fast backends (AVX-512+GFNI, AVX2+GFNI, AVX2, portable SWAR) were
  already table-free and are unchanged.

Tests added: exhaustive 256-input S-box equivalence over 5,000 keys (vs the
SM4-table definition and the N3 tables, forward and inverse) plus 300 keys
against the independent masked-scan construction; fixed-key S-box KAT;
gf::mul vs Field table over all 65,536 pairs; block/AEAD/0x22 KAT digests
captured from the unmodified N3 code, checked on every backend; table vs CT
reference vs every backend over 40 keys.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
