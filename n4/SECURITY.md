# Security notes for Octavo N4

**Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

This is a threat model and a list of limits, not a proof. In-house tests and
attacks are summarized in [ATTACKS.md](ATTACKS.md). The algorithms are
specified in [SPEC.md](SPEC.md).

## What this is for

N4 is a lab cipher. The intended use of this tree is to study the design, to
run the tests, and to seal sample files whose loss would not matter. It is
not intended to protect passwords, messages, backups, or anything you would
regret leaking.

## Trust and threat model

Assume an attacker can see ciphertexts, headers, nonces, associated data, and
file lengths, and can submit chosen ciphertexts and associated data for
opening. The opener should then either return the original plaintext or
reject the input. A reject must not publish an output file.

The design aims for nonce-misuse *resistance in the SIV sense* on the 0x1C
and 0x1E modes: if a nonce is reused under the same key, the leak is whether
two messages (and their AD) were equal. It does **not** aim to hide message
length, and it does not claim key-commitment, post-quantum security, or
security if the block cipher itself is weak.

N4 has no completed independent external review. A pass in our own tests is
not a substitute for one.

## Keys and seeds

A key is a 1024-bit seed, stored as 256 hex digits in a mode-0600 file.
`octavo-n4 keygen` draws it once from the OS CSPRNG and never redraws. Every
seed the CLI reads must pass a weak-seed *structure* rule (see
`octavo-n4 policy`). That rule is not an entropy test: many guessable seeds
still pass it. There is no passphrase option. The public demo seed is refused
for `seal` unless you pass `--allow-demo-seed`.

Do not reuse an N2 or N3 seed, the public demo seed, or a 32/64-byte N2 app
key as an N4 seed.

## Nonce misuse

- **0x1C and 0x1E.** A repeated (key, nonce, AD, message) pair produces the
  same blob. A repeated (key, nonce) with a different message or AD should
  not decrypt, and should not leak more than equality of identical inputs.
  Still: use a fresh random nonce (the CLI default).
- **0x22 and SN4F.** These bind a file-level nonce into each chunk or
  segment. Reusing a file nonce under the same key and AD can leak equality
  of equal chunks or segments at the same index. The hidden
  `--test-file-nonce` flag exists only so tests can compare bytes. Never use
  it on data you care about.
- **Streaming / online use.** Do not treat a file nonce as a counter you can
  safely repeat.

## Opening and streaming

`octavo-n4 open` (and `n3file open`) is all-or-nothing for files written to
disk: the output path is published only after every tag verifies. Tampered,
truncated, reordered, or extended inputs must be rejected with no output
file and no released plaintext.

For SN4F, writing to stdout (`-o - --stdout-unverified-tail`) is different:
each chunk is written as soon as *that* chunk verifies, so a later failure
cannot take back a verified prefix. Exit code 1 then means “discard what you
already read.”

For 0x22, even `-o -` withholds plaintext in a temporary file until the final
tag and every segment verify, then copies to stdout.

The crate also exposes `open_stream_provisional` on the 0x22 path. That API
can hand a caller plaintext from later segments before the final tag is
checked. **The CLI does not call it.** Do not use it if you cannot afford
that leak. See [docs/AEAD_ARGUMENT.md](docs/AEAD_ARGUMENT.md).

The in-memory `AeadPvSeg::{seal,open}` APIs still cap messages at 1 GiB. The
CLI streaming path has no 1 GiB cap; it refuses only if the tag list would
exceed 256 MiB (8,388,608 segments) or a length overflows.

## Side channels

The encrypt/decrypt backends used in the default library are written to avoid
secret-indexed tables and secret-dependent branches on the data path. A
dudect run on the combined build (see [ATTACKS.md](ATTACKS.md)) did not flag
the tested paths. That is evidence from one machine and one harness, not a
proof of constant-time behavior on every CPU or every future change.

The Python reference is not constant-time and is not for production use.

### POLYVAL kernels (n4-v1.1.0)

`rust/src/polyval_wide.rs` computes POLYVAL with carry-less multiply (AVX-512 or AVX2
VPCLMULQDQ, or PCLMULQDQ) and one aggregated reduction per group of blocks; without those
instructions it uses the RustCrypto `polyval` crate. There are no secret-dependent branches
or table indices; key powers and state are wiped before return and the callers keep their
stack scrub. Every kernel is unit-tested to give the same output as the crate.

Timing (dudect, `n3dudect_pv` on 0x1E, one thread, 15-20 s per run, |t| > 4.5 = flag):
- AVX-512 kernel (default here): 64 KiB seal 2.21, open 2.19; 4 KiB seal 0.80, open 1.35 on
  the first pass.
- AVX2 and PCLMUL kernels, forced on the AVX-512 box with the lab-only `OCTAVO_PV_KIND`:
  64 KiB 1.41-3.28 (no flag).
- 4 KiB runs are **not** a clean pass: across repeats every kernel, and also the unchanged
  v1.0.0 build with the original crate, sometimes went over 4.5 (up to 17) and sometimes
  stayed under 2. Mean gaps were 2-5 cycles out of ~107,000. We read this as noise on this
  VM, since there was no kernel-specific pattern, but it is not proof.
- Timing on real CPUs **without** AVX-512 (where AVX2 or PCLMUL is picked) was not measured.

The CLI's worker pool and writeback thread change scheduling only, not the cipher or
AEAD math.

## What is not claimed

- Security if the N4 block cipher is not a good PRP / strong-PRP.
- A PMAC or POLYVAL security proof *for N4 itself* (N4 is not a proven PRP).
- Key-committing AEAD, or hiding of message length.
- Robustness against a compromised or lingering process, a malicious
  filesystem, or a leaked key file.
- Compatibility with N2 or N3 ciphertext.
- Fitness for real secrets.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
