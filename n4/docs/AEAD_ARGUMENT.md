# A security argument for N4 format 0x22 (POLYVAL-SIV-SEG2)

**This is not a proof.** It is a plain description of what the 0x22
composition is trying to do, what it assumes, and where it is weak or
unproven. Octavo is still homemade; for real secrets use AES-GCM-SIV,
age, or libsodium.

The mode lives in `rust/src/aead_pvseg.rs` and is built on the 0x1E
POLYVAL-SIV primitive in `rust/src/aead_pv.rs`. `n3file seal --format 0x22`
writes this blob; `n3file open` auto-detects it and does not use the
provisional streaming API.

## Blob layout

```
header (23)  = "SN4C/" || 0x22 || size_code(0..3) || nonce(16)
segment i    = tag_i(32) || ct_i
trailer (32) = final_tag
```

`size_code` 0..3 selects a segment size of 32, 64, 128, or 256 KiB.
The empty message has one empty segment. Every non-empty message has a
last segment of 1..=seg bytes (an empty last segment on a non-empty
message is `BadFormat`). Shortest legal blob: 87 bytes. A wrong prefix
is `BadPrefix` (an N3 `SN3C/` blob included). A format byte other than
`0x22` is `BadFormat`. The in-memory crate APIs (`AeadPvSeg::{seal,open}`) keep a 1 GiB cap. The n3file streaming path has no 1 GiB cap; it only refuses a message whose stored-tag list would exceed 256 MiB or whose lengths overflow.

## Keys

From the 128-byte master seed, a 0x22-specific KDF produces a 128-byte
subseed:

```
KDF_chunk(ctr) = SHA-256( "SN4C/" || 0x22 || "SEG3-KDF" || u32be(ctr) || seed )
```

That subseed is fed to the 0x1E constructor, which itself derives three
independent N4 keys for `E_ak`, `E_tag`, and `E_enc` (format byte 0x1E,
labels `'A'`, `'T'`, `'E'`). So 0x1C, 0x1E, 0x1F, 0x20, 0x21, and 0x22
never share keys: each has its own domain in the KDF. The inner 0x1E
domain strings (`SN3V/AK`, `SN3V/TAG`, `SN3V/CTR`, `SN3C/PV-AK`, and so
on) are historical labels; they are not the blob prefix. Changing them
would change every 0x1E/0x22 output, so they were left alone.

## The 0x1E `tag_of` primitive

For associated data `AD`, nonce `N`, and message `M`:

1. One 128-byte block `A = E_ak( "SN3V/AK\0" || 0^8 || N(16) || 0^96 )`.
   The POLYVAL key is `K = A[0..16]` (128 bits).
2. `P = POLYVAL(K, pad16(AD) || pad16(M) || LEN)` as in RFC 8452 §4,
   with `LEN = u64le(8*|AD|) || u64le(8*|M|)` (bit lengths, little-endian).
   `pad16` appends zero bytes to a 16-byte multiple (an empty input
   contributes no pad blocks; the length block is always present, so a
   zero-length message is well-defined).
3. `P ^= N` (all 16 bytes).
4. `T_blk = E_tag( P(16) || "SN3V/TAG" || 0^104 )`. The tag is
   `T_blk[0..32]` (32 bytes).

The 32-byte tag is an expansion of a 128-bit hash. Forgery resistance is
therefore at most about 128 bits, not 256, even though 32 bytes are
stored. The extra 16 bytes mainly give the CTR mode a wide SIV input.

CTR encryption uses `E_enc` with counter block `i`:

```
tag(32) || "SN3V/CTR" || N(16) || 0^64 || u64le(i)
```

The nonce sits in every counter block, so a tag collision across
*different* nonces does not reuse a keystream (that was a flaw in the
unreleased 0x1D cut). The counter is a 64-bit little-endian integer
starting at 0; it will not wrap under the 1 GiB in-memory message limit. In 0x22 the counter is per segment (at most 256 KiB = 2,048 blocks), so it also does not wrap on the streaming path.

Deviation from AES-GCM-SIV (RFC 8452): this construction does not derive
a per-nonce encryption key. The CTR key is per master key. The argument
that keystreams stay unique is that the SIV tag and the nonce both sit
in every counter block, so two different `(N, AD, M)` pairs should
produce different keystreams unless the tags collide under the same
nonce.

## Segment binding

Let `H` be the 23-byte header (so `H` already contains the nonce and
the size code).

```
adh       = SHA-256( "SN3S3/AD" || u64le(|AD|) || AD )
seg_ad(i) = H || adh || u64le(i) || last          # 64 bytes; last is 0 or 1
seg_N(i)  = SHA-256( "SN3S3/SEGNONCE" || seg_ad(i) )[0..16]
tag_i     = tag_of( seg_ad(i), seg_N(i), plaintext_i )
ct_i      = CTR( seg_N(i), tag_i, plaintext_i )
```

`i` is the 0-based segment index. The last segment has `last = 1`;
every other segment has `last = 0`. The empty message is one segment
with `i = 0` and `last = 1`.

The final tag is `tag_of` over the **concatenation of the stored
segment tags**, not over the ciphertext:

```
fin_ad    = H || adh || u64le(nseg) || u64le(|M|) || 0x02     # 72 bytes
fin_N     = SHA-256( "SN3S3/FINNONCE" || fin_ad )[0..16]
final_tag = tag_of( fin_ad, fin_N, tag_0 || … || tag_{nseg-1} )
```

The opener recomputes `final_tag` from the stored tags and compares it
to the trailer **before decrypting or handing any plaintext to a
caller**. That is the “show nothing unless verified” rule for
`AeadPvSeg::open` and for `n3file`.

## What this is meant to prevent

| Attack | Why it should fail |
|---|---|
| Edit the header (prefix, format, size code, nonce) | Parse check, or every `seg_ad` / `fin_ad` changes |
| Edit a segment tag or ciphertext byte | That segment's `tag_of` fails; the final tag, which covers the tag list, also fails and is checked first |
| Truncate or append segments or trailer bytes | `nseg` or `|M|` in `fin_ad` changes, or the tag list changes |
| Reorder, drop, or duplicate a segment | Index `i` and/or the tag list change |
| Splice a segment from another message | Header (hence nonce / size code) or `adh` differs |
| Flip the last-segment flag by rearranging lengths | `last` is in `seg_ad`; `nseg` and `|M|` are in `fin_ad` |
| Wrong key or wrong user AD | `adh` changes, or the 0x1E keys differ |
| Open an N3 `SN3C/` 0x22 blob on this N4 build | `BadPrefix` |
| Empty message / empty AD | Both have a defined encoding (one empty segment; length block still present) |

These checks have a large in-crate test suite (round-trip, bit flips,
truncation, extension, reorder, splice, wrong key/AD, empty and tiny
messages, size-code edits, and `n3file` wiring tests). That is evidence
the implementation matches the description, not a reductionist proof.

## Nonce misuse

Prefer a fresh random 128-bit nonce (`seal_random`, or `n3file`'s OS-RNG
file nonce). If a nonce is reused under the same key:

- Two identical messages with identical AD seal to identical blobs
  (SIV determinism). That leaks equality.
- Two messages that share a non-last segment of equal plaintext, under
  the same header-derived bindings, can leak that those segments are
  equal. This is a documented leftover (see the in-house 0x22 attack
  notes). It is not “full keystream recovery from any reuse,” but it is
  also not nonce-misuse resistance in the AES-GCM-SIV sense for a
  *segmented* message.
- A same-nonce tag collision on `tag_of` (two different inputs whose
  POLYVAL^nonce values match, on the order of `q^2 L / 2^129` for `q`
  queries of about `L` blocks) would share a CTR keystream and leak
  the XOR of those plaintexts.

So 0x22 is at best “misuse-resistant at the segment-SIV layer, with an
equality leak on reuse.” It is not a license to reuse nonces.

## Provisional streaming hazard

`AeadPvSeg::open_stream_provisional` can hand a sink `Provisional`
chunks after each segment tag verifies, *before* the final tag (and
later segments) have been checked. The only commit signal is a
`Committed` return. On `Err`, every provisional chunk must be
discarded. If a caller writes those bytes to a file or to stdout and
then hits a late failure, unverified-looking-but-segment-tagged
plaintext has already escaped.

`n3file` does **not** use this API. It uses a two-pass streaming open
(final tag first, then decrypt-and-verify into a private temporary file)
and publishes only on success.
The `--stdout-unverified-tail` warning remains relevant for the SN4F
/ 0x1C chunked path, which writes each chunk as soon as *that* chunk
verifies.

## Assumptions and limits

- The 1024-bit N4 block cipher is treated as a secret-keyed permutation
  of 128-byte blocks. That is an assumption, not a theorem. In-house
  attacks have not shown a full 16-round break; there is no independent
  proof, no related-key proof, and the trail bounds are model-specific.
- POLYVAL is the RFC 8452 field hash, used here as a 128-bit universal
  hash. The usual GHASH/POLYVAL caveats apply (key must be secret and
  look uniform; length encoding must be as specified, which it is).
- `tag_of` only uses 16 bytes of a 128-byte N4 block for the POLYVAL
  key and 32 bytes of another block for the tag. The leftover bytes of
  those blocks are ignored. We assume that does not introduce a usable
  related-output relation; this has not been proven.
- SHA-256 is used as a KDF and as a collision-resistant hash for `adh`
  and the per-segment / final nonces. Those derived 16-byte nonces are
  not required to be secret, only 1-1 for distinct bindings under
  standard SHA-256 assumptions.
- There is no formal reduction to AES-GCM-SIV or to a named game
  (NMR-CPA, INT-CTXT, etc.). The resemblance is intentional and
  informal.
- Multi-user security, related-key security, and nonce-hidden security
  are not claimed.
- The implementation aims to be constant-time in the usual “no
  secret-indexed tables, no secret branches on key/message bytes”
  sense, and has some dudect evidence from earlier lab work. That is
  not a side-channel proof.

## Known-answer tests

- Crate digest `n4_seg22_kat`: SHA-256
  `066ecc3542ccbf85f280a0f4f0e52a81228fb11f652a320a8127b4c07aa9ae1a`
  over eight sealed blobs (lengths 0, 1, 127, 128, 129, 4096, 70000,
  300001; AD `n4-kat`; see `rust/src/n4_kat_tests.rs`).
- Explicit hex vectors: `vectors/aead_pvseg22_kats.txt`.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
