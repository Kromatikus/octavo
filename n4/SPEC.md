# Octavo N4 specification

**Date:** 29 November 2026, America/New_York  
**Status:** Self-contained specification of the N4 block cipher and the
0x1C / 0x1E / 0x22 AEAD modes, plus the SN4F v1 file container. This
describes the cipher in this tree, whose block and AEAD outputs are
byte-identical to the frozen `octavo_n4_001` snapshot.

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

This spec is for implementers and reviewers. Passing its test vectors shows
the document is complete enough to reimplement, not that the cipher is
secure. See [SECURITY.md](SECURITY.md) and [ATTACKS.md](ATTACKS.md).

If an older note (`N4_MIX.md`, `N4_SBOX.md`, `SPEC_DELTA.md`,
[`spec/N4_SPEC.md`](spec/N4_SPEC.md) (formerly `spec/N3_SPEC.md`), `DESIGN_NOTES.md`) disagrees with this file, this file
wins. Historical KDF *labels* that still contain the letters `SN3` are
intentional and must not be “fixed.”

---

## 1. Identifiers

| Item | Value |
|---|---|
| Block size | 128 bytes (1024 bits) |
| Seed (key) | 128 bytes |
| Block-cipher nonce | 16 bytes |
| Rounds | 16 |
| Field | GF(2^8) with reduction polynomial `0x1F5` (x^8 + x^7 + x^6 + x^5 + x^2 + 1) |
| State layout | 16 faces × 8 beats; byte index `8*face + beat` |
| Inner / outer shells | faces 0–7 and 8–15 |
| Sponge / blob prefix | `SN4C/` (5 ASCII bytes) |
| Key-schedule format byte | `0x24` |
| AEAD 0x1C (PMAC-SIV) | blob `"SN4C/" \|\| 0x1C \|\| nonce(16) \|\| tag(32) \|\| ciphertext` |
| AEAD 0x1E (POLYVAL-SIV) | blob `"SN4C/" \|\| 0x1E \|\| nonce(16) \|\| tag(32) \|\| ciphertext` |
| AEAD 0x22 (POLYVAL-SIV-SEG2) | header `"SN4C/" \|\| 0x22 \|\| size_code \|\| nonce(16)`, then segment records, then a 32-byte final tag |
| File container | `SN4F/` version 0x01 over 0x1C (default CLI path) |

N4 must refuse N2 (`SN2`) and N3 (`SN3C/`, `SN3F/`) inputs with a format
error, not an authentication failure. N4 files cannot be opened by N3.

---

## 2. Field and public linear maps

Bytes are elements of GF(2^8) modulo `0x1F5`. Addition is XOR. Multiplication
is schoolbook with reduction when the high bit is about to shift out:
`a ← (a << 1) ⊕ 0x1F5` if `a & 0x80`, else `a << 1`, for each of eight
steps. `0` has no inverse. A Cauchy matrix of order n is

```
C[i][j] = (x_i ⊕ y_j)^{-1}
```

with all `x_i`, `y_j` distinct and the two lists disjoint. Such a matrix is
MDS.

**Chord and tie** use the same 8×8 Cauchy matrix, `x = (0..7)`, `y = (8..15)`.
Branch number 9.

**Cross** uses the 16×16 Cauchy matrix, `x = (0..15)`, `y = (16..31)`.
Branch number 17.

**Triplets.** Six overlapping 3-beat windows on each staff:

```
(0,1,2), (1,2,3), (2,3,4), (3,4,5), (4,5,6), (5,6,7)
```

Window `t` uses the 3×3 Cauchy matrix with `x = (0,1,2)` and
`y = (3+3t, 4+3t, 5+3t)`. Forward applies T0..T5; inverse applies T5..T0
with the inverse matrices.

**mix2** (shell bridges only): `(u, v) ↦ (u ⊕ v, u ⊕ 2v)` in the field.
Inverse: `v = 3^{-1}(a ⊕ b)`, `u = a ⊕ v`, where `3^{-1}` is the field inverse
of 3.

**Chord** on a 128-byte grid, forward, for each shell `{0..7}` and `{8..15}`:
first apply the 8×8 matrix along each staff (the 8 beats of one face), then
along each beat (the 8 faces of the shell). Inverse undoes beats, then
staffs, with the inverse matrix.

**Tie** applies only the staff 8×8 map to each of the 16 faces (no
across-faces step). Inverse uses the inverse matrix on each staff.

**Cross** applies the 16×16 matrix to the 16 faces, independently at each of
the 8 beats. Inverse uses the inverse matrix.

---

## 3. S-boxes

The public SM4/SMS4 S-box is the GB/T 32907-2016 table (the same 256-byte
table N2 uses; see `python/octavo_n4.py` and `rust/src/lib.rs`).

A keyed S-box is an affine-SM4-affine permutation of the byte:

```
S(x) = A2 · SM4[A1 · x ⊕ b1] ⊕ b2
```

`A1` and `A2` are invertible 8×8 bit-matrices. A row of such a matrix is a
byte; output bit `i` (LSB = bit 0) is the parity of `(row_i AND x)`. `b1`
and `b2` are bytes. This is equivalent to the closed form

```
S(x) = Mout · inv(Min · x ⊕ cin) ⊕ cout
```

over the same field, with `inv(0) = 0` and `inv(a) = a^{254}` for `a ≠ 0`.
The constant-time backends evaluate that form with masked-XOR bit-matrix
maps and a fixed `x^{254}` chain: no tables, and no secret-dependent
branches or addresses on the data path. The Python reference builds forward
and inverse tables from the SM4 definition and is not constant-time.

Each round has three keyed S-boxes, `S`, `SM` (mid, after the bow), and
`S2`. Decrypt uses their inverses in reverse order.

---

## 4. Key schedule

Per message, a schedule is derived from a 128-byte seed and a 16-byte nonce.
The sponge is SHA-256 of the concatenation

```
SN4C/  ||  0x24  ||  domain  ||  ctr32be  ||  seed  ||  nonce
```

`domain` is the single byte `K` (ASCII 0x4B) for the block-cipher schedule.
`ctr` starts at 0 and increases by one for each SHA-256 block absorbed into
an internal buffer. `take(n)` returns the next `n` bytes.

An invertible 8×8 bit-matrix is encoded in 72 bytes as `P · L · U`:

- bytes 0..3, little-endian `u32`: bits of a unit-lower-triangular matrix `L`
  (below-diagonal entries, row-major);
- bytes 4..7: unit-upper-triangular `U` (above-diagonal entries);
- bytes 8..71: 64 big-endian `u64` tags. A fixed bitonic sort of
  `(tag, original index)` yields a permutation `P`. The matrix is the
  eight rows of `L·U` in the order given by that permutation.

For each of 16 rounds, in this order, the sponge yields:

1. `rk` — 128 bytes, the round key, laid out as 16×8.
2. `A1`, `A2` (72 bytes each) and `b1`, `b2` (one byte each) → `S`.
3. `A3`, `A4`, `b3`, `b4` → a candidate `S2`. If `S2` equals `S` as a table,
   XOR `b4` with 1 and rebuild `S2`. This is a constant-time select of a
   tweak, not rejection sampling.
4. `A5`, `A6`, `b5`, `b6` → a candidate `SM`. Let `d` be the smallest value
   in `{0,1,2,3}` such that `(SM ⊕ d)` (XOR every output byte with `d`)
   differs from both `S` and `S2`. XOR `b6` with `d` and rebuild `SM`.
   `d = 0` is used only when `SM` is already distinct. A working `d` always
   exists.
5. 64 bytes of tags (512 bits) → a permutation `bridge` of `{0..63}` by the
   same bitonic sort, used as the shell-bridge pairing.

After the 16 rounds, `take(128)` is the whitening block `white`.

Unused N2 material (`SH`, `SV`, `sigma`) is not drawn. Stream positions are
not compatible with N3 draft-3.

---

## 5. Round function

Layout: `g[face][beat]`, face `0..15`, beat `0..7`.

**Encrypt one round `r = 0..15`:**

```
g ^= rk_r
g = S_r[g]          # byte substitution
chord
shell_bridges       # 64 mix2 pairings from bridge; orientation flips with r
triplets            # T0..T5 on each staff
bow
g = SM_r[g]
cross
g = S2_r[g]
tie
```

After the last round, `g ^= white`.

**Decrypt** inverts that, last round first: XOR `white`, then for
`r = 15..0`:

```
tie^{-1}
S2_r^{-1}
cross^{-1}
SM_r^{-1}
bow^{-1}
triplets^{-1}
shell_bridges^{-1}
chord^{-1}
S_r^{-1}
g ^= rk_r
```

**Shell bridges.** For `c` in `0..63`, let `(fi, ti) = divmod(c, 8)` and
`(fo, to) = divmod(bridge[c], 8)`, then `fo += 8`. If `r` is even, apply
`mix2` to `(g[fi][ti], g[fo][to])`; if odd, apply it to
`(g[fo][to], g[fi][ti])`. Inverse uses `mix2_inv` with the same pairing and
orientation. Pairs are disjoint.

**Bow** (8 strokes, full diffusion forward and inverse). On each staff of 8
bytes, independently. Rotations are 8-bit rotates. For each stroke
`(i, j, p)` in this order:

```
(2,3,4), (5,7,1), (0,7,3), (4,7,6), (1,6,0), (1,7,2), (2,5,4), (0,3,1)
```

with pressure rotate `k = 0` for every stroke, and

```
r1 = 1 + (p' mod 7)
r2 = 1 + ((p' >> 3) mod 7)
u, v = staff[i], staff[j]
u = (u + rotl8(v, r1)) mod 256     # integer add, not field add
v = v XOR rotl8(u, r2)
```

where `p' = rotl8(staff[p], k)`. Inverse walks the strokes in reverse and
undoes the two assignments (`v ^= rotl8(u, r2)` then
`u = (u - rotl8(v, r1)) mod 256`).

---

## 6. AEAD format 0x1C (PMAC-SIV)

This is the default file-chunk primitive.

**Keying** (historical labels; do not change):

```
seed_mac = SHA-256-expand("SN4C/" || 0x1C || "AEAD-KDF" || "M" || ctr || seed)
seed_enc = SHA-256-expand("SN4C/" || 0x1C || "AEAD-KDF" || "E" || ctr || seed)
```

Each expand concatenates four SHA-256 blocks with `ctr = 0,1,2,3` (32-bit
big-endian) to make a 128-byte seed. Two block-cipher instances:

```
MAC cipher: seed_mac, nonce = "SN3C/AEAD-MAC" || 0x00×3
ENC cipher: seed_enc, nonce = "SN3C/AEAD-ENC" || 0x00×3
```

(`SN3C/AEAD-MAC` is 13 bytes; three zero bytes pad it to 16. Same for ENC.)

**PMAC** over the 128-byte N4 block. Let `L = E_mac(0^{128})`, and let
`L[i]` be `L` doubled in GF(2^{1024}) with reduction polynomial
`x^{1024} + x^{19} + x^6 + x + 1`, `i` times. Offsets `Δ_k` and the
full/partial masks `3L` and `5L` follow the usual PMAC construction
(see `tools/aead_ref_n4.py` for a complete reference).

The transcript that is PMACed is uniquely length-prefixed and starts with
`H = "SN4C/" || 0x1C`. The 32-byte tag is the first 32 bytes of the PMAC
output.

**Keystream.** Block `i` (i starts at 0) of the ENC cipher is applied to

```
tag(32) || "SN3C/CTR" || zeros || u64le(i)
```

with the counter in the last eight bytes of the 128-byte block. XOR that
keystream with the message.

**Blob:** `"SN4C/" || 0x1C || nonce(16) || tag(32) || ciphertext`. Overhead
54 bytes. Maximum message length for the in-memory API is 1 GiB
(`2^{30}` bytes).

Open checks the prefix and format byte, recomputes the tag, and compares in
constant time before releasing plaintext. A failed check returns no message.

---

## 7. AEAD format 0x1E (POLYVAL-SIV)

A separate lab mode with the same 54-byte overhead. Historical KDF labels
are unchanged.

Three block-cipher instances are keyed from the master seed with format
byte `0x1E` and 16-byte cipher nonces `"SN3C/PV-AK"`, `"SN3C/PV-TG"`,
`"SN3C/PV-EN"` (zero-padded). A 16-byte POLYVAL key is taken from a keyed
block beginning `"SN3V/AK\0"`. The 32-byte tag is the first 32 bytes of a
keyed block beginning `"SN3V/TAG"`. The length block follows RFC 8452.
CTR blocks are

```
tag(32) || "SN3V/CTR" || nonce(16) || 0^{64} || u64le(i)
```

**Blob:** `"SN4C/" || 0x1E || nonce(16) || tag(32) || ciphertext`. The
authoritative wiring is `rust/src/aead_pv.rs`. Official combined 0x1C+0x1E
digest: see §11.

---

## 8. AEAD format 0x22 (POLYVAL-SIV-SEG2)

Header (23 bytes):

```
"SN4C/" || 0x22 || size_code || nonce(16)
```

`size_code` 0..3 means 32 / 64 / 128 / 256 KiB segments. Then, for each
segment: `tag(32) || ciphertext`. The last segment may be short. A 32-byte
final tag follows the last segment.

Each segment is sealed with the 0x1E construction under a per-segment AD and
nonce derived with the historical labels `SEG3-KDF`, `SN3S3/AD`,
`SN3S3/SEGNONCE`, and `SN3S3/FINNONCE`. The final tag binds the stored tag
list, the segment count, and the total length. The authoritative wiring is
`rust/src/aead_pvseg.rs` and [docs/AEAD_ARGUMENT.md](docs/AEAD_ARGUMENT.md).

**Streaming (CLI).** Seal is one pass over the plaintext with one-segment
lookahead (to set the last-segment flag). Open is two passes over a
seekable blob: verify the final tag first, then decrypt. Plaintext is
published only on complete success. Non-seekable ciphertext is spooled to a
private temporary file first. The CLI does not call `open_stream_provisional`.

The in-memory `AeadPvSeg::{seal,open}` APIs remain capped at 1 GiB and stay
byte-identical to the streaming sealer on every size they support.

Nonce reuse under the same key can leak equality of equal segments. Prefer a
fresh random file nonce.

---

## 9. SN4F v1 file container

Default `octavo-n4 seal` path. Layout:

```
header (26 bytes):  "SN4F/" || version 0x01 || chunk_size u32le || file_nonce(16)
record i:           tag(32) || ct          # last record may be short
```

`chunk_size` is a multiple of 128 in 128..=1,048,576 (default 65,536).
`file_nonce` is 16 random bytes (or a test-only fixed value).

Each record is a 0x1C blob with the 22-byte prefix omitted. The reader
rebuilds

```
nonce_i = SHA-256("SN3F/nonce" || H || u64le(i) || final_i)[0..16]
ad_i    = "SN3F/ad" || H || SHA-256(user_ad) || u64le(i) || final_i
```

`H` is the 26-byte header. `final_i` is 1 for the last chunk and 0
otherwise. The labels `"SN3F/nonce"` and `"SN3F/ad"` are historical and
must stay. N3-era `"SN3F/"` files are refused.

Opening verifies chunks in parallel batches, writes plaintext to a private
temporary file, and publishes it only if every chunk and the final flag
check out. Output bytes do not depend on the thread count.

---

## 10. Seed policy (CLI)

A key file is UTF-8, hex digits and whitespace only, exactly 256 hex digits,
mode preferably 0600. The weak-seed rule (see `octavo-n4 policy`) refuses
structured guesses (low variety, extreme Hamming weight, long runs,
arithmetic sequences, and a short list of published constants). It is not
an entropy test. `keygen` draws once from the OS CSPRNG and does not redraw.
The public demo seed is identified by SHA-256
`8d1f7c16876c149c2d445c2817a230ffaaec9d8a2fc9769e2f3aae155e3b8e24` and is
refused for `seal` without `--allow-demo-seed`.

---

## 11. Test vectors

Official digests (Rust, every supported backend agrees):

```
block  (24 keys × 6 blocks, see rust/src/n4_kat_tests.rs):
  170cf61e94a4c4d0b0012bcea88f9ad3b7f6c8601204c637ba4298aeec304540

0x1C + 0x1E combined (n4_aead_kat_every_backend):
  4dbaa1a398ad312e6a5e6bec269fbd3df914d6ca4bbd059978d65644643fff23

0x22   (n4_seg22_kat, eight messages):
  066ecc3542ccbf85f280a0f4f0e52a81228fb11f652a320a8127b4c07aa9ae1a
```

Those three differ from the corresponding N3 digests, on purpose.

**Block vector `zero-pt`** from `vectors/n4mix_vectors.json` (prefix `SN4C/`,
format byte `0x24`). Seed and nonce are hex; plaintext is 128 zero bytes.

```
seed  f65a6e56122307cf99c0a538aaf0eb7d94b0039e104f3b21abac372a24289956
      c730f2ea83ffedd17e819378d5be8ddff5007ad4559e0b55d8776ac7052e9039
      e47bdc442753fd0919fd68b857fd52fd693f2f3fff2852da7d241dc6e00dfedb
      d51b5be2a6165fa5f02267b54ac3ae91c39c143ceeccb6ad7fd25128a2fce42e
nonce 2a587fa5919a66f12521ae34455592b3
pt    00 × 128
ct    ccda28cc2767180b90b17d71f5cd33d19bdc4f2fdf5b10e9b59c9ee22c053155
      878dd02d8970a0a4368b58df909fe1d6772bda0e1779902f51570a46d1fc4c6e
      47e176be88d75b25e0543f252a7ed91e93c1e3c1429e2fdc3a3b13ae09a137cc
      8aad5ec24902321fdcba8efb72777bb88bda2967c21fed98e6c0df4189e7a0d0
```

Further block vectors: `vectors/n4mix_vectors.json`.  
0x1C vectors: `vectors/aead_n4mix_vectors.txt`.  
0x22 vectors: `vectors/aead_pvseg22_kats.txt`.

The slow Python block reference `python/octavo_n4.py` must match the block
file; `tools/aead_ref_n4.py` must match the 0x1C file. Run
`python3 python/test_octavo_n4.py`.

---

## 12. What this spec does not claim

N4 is homemade. A complete, correct implementation of this document is not
a reason to encrypt real secrets with it. Use AES-GCM-SIV, age, or
libsodium.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
