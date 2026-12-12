# SN5F v1 — octavo-n5 streaming container

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

The default `octavo-n5` path is SN5F, a chunked, online (STREAM-style) file format for the N5
cipher (plain SM4 S-boxes, no bow, simplified schedule; see `../SPEC.md`). The cipher on that path
is the N5 0x2E AEAD (POLYVAL-SIV over the 1024-bit N5 block cipher), used as a primitive.
SN5F v1 is the N4 SN4F v1 design re-labelled for N5; only the magic, the labels, and the record
AEAD (0x2E instead of N4's PMAC-SIV 0x1C) differ.

`octavo-n5 seal --format 0x32` writes a raw N5 0x32 (POLYVAL-SIV-STREAM) blob instead of an SN5F file.
`octavo-n5 open` auto-detects SN5F v1 or an `SN5C/` / 0x32 blob. N4 (`SN4F/`, `SN4C/`) and N3
(`SN3F/`, `SN3C/`) files are refused with a clear format error (not an authentication failure);
open N4 files with `octavo-n4`. `octavo-n5 hear` (the key earworm: a tune derived one-way from the key, optionally written as WAV, MIDI, C64 `.sid` and a rendered SID WAV) does not touch any file format; N5 has no N4-style `music` subcommand for sealed blobs, use `octavo-n4 music` for that.

## Layout

```
header (26 bytes):  "SN5F/" (5) [N4 "SN4F/" and N3 "SN3F/" are refused] | version 0x01 (1) | chunk_size u32le (4) | file_nonce (16)
record 0:           tag (32) | ct (chunk_size bytes)
record 1:           tag (32) | ct (chunk_size bytes)
...
record n-1 (final): tag (32) | ct (1..=chunk_size bytes; 0 bytes only for an empty file)
```

* `chunk_size` is a multiple of 128 in 128..=1048576 (default 65536). Overhead: 26 + 32 per chunk.
* `file_nonce` is 16 bytes drawn once from the OS CSPRNG (getrandom) per seal. A hidden test-only flag
  (`--test-file-nonce`) fixes it so tests can compare bytes.
* Each record is the 0x2E blob `"SN5C/" | 0x2E | nonce_i | tag | ct` with the 22-byte prefix left
  out. The reader rebuilds the prefix from `nonce_i`.
* The reader decides which record is final by length: a short record, or a full record followed
  by EOF, is the final one. A file whose size is an exact multiple of `chunk_size` has no empty
  tail chunk.

## Per-chunk nonce and AD

```
H      = the 26 header bytes
nonce_i = SHA-256("SN5F/nonce" | H | u64le(i) | final_i)[0..16]
ad_i    = "SN5F/ad" | H | SHA-256(user_ad) | u64le(i) | final_i        (74 bytes)
record_i = 0x2E-seal(key, nonce_i, ad_i, chunk_i) without its 22-byte prefix
```

`final_i` is 1 for the last chunk and 0 for every other chunk. Every chunk's tag covers the whole
header (magic, version, chunk size, file nonce), the user AD, its own index, and whether it is final:

| attack                                 | why it fails                                             |
|----------------------------------------|----------------------------------------------------------|
| edit header (any byte)                 | magic/version/size parse check, or every ad_i/nonce_i changes |
| edit a chunk byte or tag               | POLYVAL-SIV tag check                                    |
| reorder / duplicate / drop a mid chunk | index i is in nonce_i and ad_i                           |
| drop the tail / truncate at a boundary | the new last chunk was sealed with final=0               |
| truncate mid-record                    | the short record is now read as final, so its index/flag/tag no longer match |
| append anything                        | the real final chunk is now read with final=0            |
| splice a chunk from another file       | file_nonce (in H) differs                                |
| wrong key / wrong AD                   | tag check on chunk 0                                     |

SIV means that if a file nonce ever repeats, the only leak is whether two equal chunks (same key,
same AD, same index and final flag) are equal.

## Opening

Chunks verify in parallel batches. Each plaintext goes into a private 0600 temporary file in the
output directory (O_TMPFILE, or a dot-named file as a fallback). The temp file is published with
an atomic link/rename only after every chunk **and** the final flag verify. On any failure it is
wiped and removed, nothing is written, and the exit code is 1. You can write to stdout only with
`-o - --stdout-unverified-tail`. The tool warns that a verified prefix may already be out by the
time a later chunk fails.

Memory is bounded at about 2 × threads × 4 × chunk_size, independent of file size. Output bytes do
not depend on `-j`.


## `--format 0x32` (N5-POLYVAL-SIV-STREAM)

This is not a second container around 0x2E. It is the crate's streaming POLYVAL-SIV AEAD, written
as one blob:

```
header (23):  "SN5C/" (5) | 0x32 (1) | size_code 0..3 (1) | nonce (16)
segment i:    tag (32) | ct  (all but the last carry exactly `seg` plaintext bytes)
trailer:      final_tag (32)
```

`size_code` 0..3 = 32 / 64 / 128 / 256 KiB. `octavo-n5 seal --format 0x32` takes `--chunk-size` as one
of those four lengths (default 65536 = 64 KiB). Seal is a single pass over the input with
one-segment lookahead (to set the last-segment flag); stdin is accepted. Open is two passes
over a seekable blob: the final tag is verified first, then segments are decrypted in batches
of at most two per worker thread. Memory is about `2 × threads × segment size`, plus 32 bytes
per segment for the stored-tag list. There is no 1 GiB cap. A stream is refused only if that
tag list would exceed 256 MiB (8,388,608 segments: 256 GiB at 32 KiB, 2 TiB at 256 KiB) or a
length overflows. Non-seekable ciphertext (stdin) is spooled to a private temporary file, then
opened the same way.

Each segment is sealed with the 0x2E POLYVAL-SIV construction under a per-segment AD and nonce
bound to the header, a hash of the user AD, the segment index, and a last-segment flag. The
final tag is POLYVAL-SIV over the **stored segment tags** (not the ciphertext), bound to the
header, the AD hash, the segment count and the total length. The opener checks the final tag
**before decrypting or releasing any plaintext**. Truncation, extension, reordering, splicing,
and any edit of the stored tag list therefore fail before any output is produced. `octavo-n5 open`
writes plaintext into a private 0600 temporary file in the output directory and publishes it
with an atomic link/rename only after the final tag **and** every segment verify. On failure
the temp is wiped and removed, so no output file is left and 0 bytes are released. The same
all-or-nothing rule applies to `-o -`: plaintext is completed in a temp and copied to stdout
only on success.

KDF and binding labels are N5-only (`SN5-SEG-KDF`, `SN5S/AD`, `SN5S/SEGNONCE`, `SN5S/FINNONCE`)
and the blob prefix is `SN5C/` || 0x32, so N4 `SN4C/` 0x32 blobs are refused and the two
generations never share keys. Vectors: `../vectors/aead_stream_n5_kats.txt` (generated by the
independent Python reference `../python/aead_ref_n5.py`).

Nonce reuse under the same key is not misuse-resistant: equal segments can leak equality. Prefer
a fresh random file nonce (the default). The provisional streaming API
(`open_stream_provisional`) is **not** used by `octavo-n5`; that API can hand a caller unverified
later-segment plaintext and is a documented misuse hazard (see `../../n4/docs/AEAD_ARGUMENT.md`, written for N4; the shape is the same).

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
