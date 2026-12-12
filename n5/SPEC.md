# Octavo N5 specification (lead version)

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

N5 is a trimmed N4. It keeps N4's 16-round, 1024-bit structure and every linear
layer, and removes the parts that added complexity without adding provable
strength: the keyed S-box wraps, the bow add-and-rotate step, and the PMAC-SIV
mode. Everything here is reproduced byte-for-byte by two independent
implementations: the slow Python reference in [`python/`](python/) and the Rust
crate in [`rust/`](rust/). N5 cannot open N4, N3 or N2 data, and N4 cannot open
N5 data (different prefixes and labels everywhere).

## 1. What changed from N4

| | N4 (`n4/`, unchanged) | N5 (this folder) |
|---|---|---|
| Rounds, block, seed, nonce | 16, 1024-bit, 128-byte seed, 16-byte nonce | same |
| Linear layers | chord, shell bridges, triplets, folded cross, tie | same (identical matrices) |
| S-boxes (S, SM, S2) | SM4 wrapped in key-derived affine maps (3 per round, with an SM distinctness tweak) | the plain, fixed, public SM4 S-box |
| Bow (ARX add-and-rotate per staff) | yes | **removed** |
| Key schedule per round | rk + bridge tags + 3 affine wraps + bow amounts | rk (128 bytes) + bridge tags (512 bytes) |
| Block-function domain | `SN4C/` + `0x24` | `SN5C/` + `0x25` |
| One-shot AEAD | 0x1C PMAC-SIV (default) and 0x1E POLYVAL-SIV | **0x2E POLYVAL-SIV only** |
| Streaming AEAD | 0x22 (segmented POLYVAL-SIV) | 0x32 (same shape, N5 labels) |
| File container | SN4F v1 over 0x1C | SN5F v1 over 0x2E |
| CLI | `octavo-n4` (+ deprecated `n3file` alias), `music` | `octavo-n5` only (adds `hear`, the N2 key earworm; no N4-style `music` for sealed blobs) |

### Why the bow was removed

The bow was the only non-linear step outside the S-boxes. In every N4 bound it
was relaxed to "may cancel", so it earned no credit, and its own security was
only tested empirically to about one round. It cost a schedule draw and a
data-dependent-looking ARX pass in every round on every backend. Removing it
leaves the S-box-only bound exactly as strong as before (§5) and makes the
round easier to model and to check. It could not be "quickly justified", so it
went.

### Why plain SM4 S-boxes

N4's keyed S-boxes are affine wraps of SM4, so they have SM4's spectra exactly
(differential uniformity 4, max |Walsh| 32, degree 7). The bound prices every
active S-box at 6 bits either way, so the wraps add no provable strength. They
did add three affine draws per round, the SM distinctness tweak, and a large
part of key-setup time. N5 uses the public SM4 table (GB/T 32907-2016)
through the same constant-time GF(2^8) inversion path as N4, with identity
affine maps (`KeyedSbox::sm4()` in Rust, `SM4_SBOX` in Python).

### Why POLYVAL-SIV (0x2E) and not PMAC-SIV

N4 shipped two SIV modes. The PMAC-SIV one (0x1C, GF(2^1024) doubling) is about
half the speed of POLYVAL-SIV (0x1E) on the same block cipher (117 vs 223 MiB/s,
one thread, this box) and the streaming mode is built on POLYVAL-SIV anyway.
N5 keeps one SIV mode (0x2E POLYVAL-SIV) plus streaming (0x32), and drops the
third mode.

## 2. Block function

State: 128 bytes as 16 faces × 8 beats; face `f`, beat `t` is byte `8f + t`.
Faces 0–7 are the inner shell, 8–15 the outer shell. Field GF(2^8) with
polynomial 0x1F5 (same as N4).

Round `r` (0..15) on state `g`:

1. `g ^= rk_r`
2. **S**: every byte through SM4
3. **chord**: per shell, the 8×8 Cauchy MDS along each face, then across the 8 faces at each beat
4. **shell bridges**: 64 pairs (inner byte `c`, outer byte `64 + bridge_r[c]`) through `mix2(u, v) = (u ^ v, u ^ 2·v)`; the pair orientation alternates with `r`
5. **triplets**: six overlapping 3×3 MDS mixes on each face (windows (0,1,2) … (5,6,7))
6. **SM**: every byte through SM4
7. **folded cross**: the 16×16 Cauchy MDS across the 16 faces at each beat
8. **S2**: every byte through SM4
9. **tie**: the 8×8 chord matrix along every face

After round 15: `g ^= white`. Decryption runs the inverse layers in reverse.

## 3. Key schedule (format 0x25)

One counter-mode SHA-256 stream per (seed, nonce):

```
block_i = SHA-256("SN5C/" || 0x25 || "K" || u32be(i) || seed(128) || nonce(16))
```

Bytes are taken in order: for each round, `rk_r` (128 bytes), then 512 bytes of
tags that become `bridge_r` (64 big-endian u64 tags, sorted with a constant-time
bitonic network on (tag, index); `bridge_r[i]` is the original index that lands
at position `i`). After 16 rounds, `white` (128 bytes). Nothing else is drawn.

## 4. Modes

### 0x2E POLYVAL-SIV (one-shot)

Three N5 ciphers from the master seed, keyed once:

```
K_X = SHA-256("SN5C/" || 0x2E || "AEAD-KDF" || X || u32be(c) || seed), c = 0..3, concatenated (128 bytes)
AK = N5(K_A, nonce = "SN5C/PV-AK" padded to 16), TG = N5(K_T, "SN5C/PV-TG"), EN = N5(K_E, "SN5C/PV-EN")
```

Seal(nonce, ad, msg):

```
h   = AK("SN5V/AK\0" || 0^8 || nonce || 0^96)[0..16]
s   = POLYVAL_h(pad16(ad) || pad16(msg) || u64le(8·|ad|) || u64le(8·|msg|)) XOR nonce
tag = TG(s || "SN5V/TAG" || 0^104)[0..32]
ks_i = EN(tag || "SN5V/CTR" || nonce || 0^64 || u64le(i))
blob = "SN5C/" || 0x2E || nonce(16) || tag(32) || msg XOR ks
```

Overhead 54 bytes; in-memory cap 1 GiB. Open recomputes the tag and compares in
constant time. Vectors: [`vectors/aead_n5_vectors.txt`](vectors/aead_n5_vectors.txt).

### 0x32 POLYVAL-SIV-STREAM

The N4 0x22 shape over 0x2E with N5 labels. Master key `SHA-256("SN5C/" || 0x32 ||
"SN5-SEG-KDF" || u32be(c) || seed)` × 4; header `"SN5C/" || 0x32 || size_code ||
nonce(16)`; size codes 0..3 = 32/64/128/256 KiB. Each segment is a 0x2E tag + body
under AD `hdr || SHA-256("SN5S/AD" || u64le(|ad|) || ad) || u64le(i) || last` and
nonce `SHA-256("SN5S/SEGNONCE" || AD)[0..16]`. The final tag is 0x2E over the list
of segment tags, bound to the segment count and total length (`SN5S/FINNONCE`).
Open checks the final tag before releasing any plaintext. KATs:
[`vectors/aead_stream_n5_kats.txt`](vectors/aead_stream_n5_kats.txt). Container and CLI
details: [`cli/FORMAT.md`](cli/FORMAT.md).

## 5. Active-S-box bound

See [`tools/bound/README.md`](tools/bound/README.md): 18 / 43 / 68 / 93 active S-boxes over 1-4 rounds (108 bits, then +150 per round); round 1 is exact, rounds 2-4 are CP-SAT search results, not proven optimal.

## 6. What N5 does not claim

Single-trail bounds on a byte model are not a security proof. Nothing here
covers integral, algebraic, differential-linear, related-key or side-channel
attacks beyond the tests in this tree, and no outside cryptanalyst has reviewed
N5. **Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**
