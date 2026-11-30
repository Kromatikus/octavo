# Liner notes

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

The cipher is drawn as a staff: sixteen faces, eight beats, a bow, bridges
between two shells, a chord, a tie. Those words are the layout of a 128-byte
block, not a keying rule. The field is GF(2^8). The music is a separate,
one-way display of a sealed file.

`octavo-n4 music` (or `python3 python/n4_music.py`) hashes a sealed N4 blob —
SN4C/ in 0x1C, 0x1E, or 0x22, or an SN4F file — and turns the digest into a
short tune. The default scale is C-major pentatonic. A few bits pick note
length. Nothing about that map runs inside encrypt or decrypt, and changing
the arrangement does not change a ciphertext.

The first official N4 test vector renders as:

`E5 G4 E5 G4- C4 G5 G5 D4- E4 A5- E5- A5- E5 A5 E5 E5-`

Older N3 songs are unchanged when you pass an N3 blob to the same tool.
Styles `ultima` and `castle` only change the texture of the rendering.

These notes stay short on purpose. The math that protects a file, such as it
is, lives in [SPEC.md](SPEC.md). The song is liner notes you can hear.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
