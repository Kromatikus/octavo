#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

unset CARGO_TARGET_DIR
# Prefer the lab's pinned toolchain when it is installed; otherwise use whatever
# cargo/rustc is already on PATH.
LAB_TOOLCHAIN_BIN="$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin"
if [ -d "$LAB_TOOLCHAIN_BIN" ]; then
    export PATH="$LAB_TOOLCHAIN_BIN:$PATH"
fi
export RUSTFLAGS="-D warnings"
export RUSTDOCFLAGS="-D warnings"

echo "=== [1/8] x86_64 cargo test (debug) ==="
cargo test

echo "=== [2/8] x86_64 cargo test (release) ==="
cargo test --release

echo "=== [3/8] Octavo Mini and no_std checks ==="
cargo test --release --all-targets --features mini
cargo check --no-default-features
cargo check --no-default-features --features mini

echo "=== [4/8] cargo doc --no-deps (-D warnings) ==="
cargo doc --no-deps

echo "=== [5/8] ARM64 cross-compile + QEMU test suite + selftest ==="
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
cargo build --release --target aarch64-unknown-linux-gnu
QEMU_BIN="$(command -v qemu-aarch64-static || command -v qemu-aarch64)"
echo "Using QEMU: $QEMU_BIN"

"$QEMU_BIN" -L /usr/aarch64-linux-gnu -cpu max "$ROOT/target/aarch64-unknown-linux-gnu/release/octavo-n6" selftest

CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER="$QEMU_BIN -L /usr/aarch64-linux-gnu -cpu max" \
    cargo test --release --target aarch64-unknown-linux-gnu

echo "=== [6/8] CLI round-trip, tamper rejection, and hear WAV smoke test ==="
BIN="$ROOT/target/release/octavo-n6"
"$BIN" selftest

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

# 200 KiB deterministic payload (spans > 3 default 64 KiB chunks)
head -c 204800 /dev/zero | tr '\0' 'A' > "$TMPDIR/plain.bin"
printf 'Octavo N6 CLI test payload 0123456789\n' >> "$TMPDIR/plain.bin"

KEYHEX="000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

# Stream (SN6F) round-trip
"$BIN" enc --in "$TMPDIR/plain.bin" --out "$TMPDIR/stream.sn6f" --key-hex "$KEYHEX" --aad "cli-aad"
"$BIN" dec --in "$TMPDIR/stream.sn6f" --out "$TMPDIR/stream.out" --key-hex "$KEYHEX" --aad "cli-aad"
cmp -s "$TMPDIR/plain.bin" "$TMPDIR/stream.out"

# Parallel Stream (SN6F, --threads 4) round-trip & byte-identity with --threads 1
"$BIN" enc --in "$TMPDIR/plain.bin" --out "$TMPDIR/stream_t1.sn6f" --key-hex "$KEYHEX" --nonce-hex "00112233445566778899aabbccddeeff" --aad "cli-aad" --threads 1
"$BIN" enc --in "$TMPDIR/plain.bin" --out "$TMPDIR/stream_t4.sn6f" --key-hex "$KEYHEX" --nonce-hex "00112233445566778899aabbccddeeff" --aad "cli-aad" --threads 4
cmp -s "$TMPDIR/stream_t1.sn6f" "$TMPDIR/stream_t4.sn6f"
"$BIN" dec --in "$TMPDIR/stream_t4.sn6f" --out "$TMPDIR/stream_t4.out" --key-hex "$KEYHEX" --aad "cli-aad" --threads 4
cmp -s "$TMPDIR/plain.bin" "$TMPDIR/stream_t4.out"

# AEAD (SN6P + SN6C) round-trip via stdin/stdout + passphrase
"$BIN" enc --mode aead --passphrase "octavo-n6-smoke" --aad "stdin-aad" < "$TMPDIR/plain.bin" > "$TMPDIR/aead.sn6p"
"$BIN" dec --mode auto --passphrase "octavo-n6-smoke" --aad "stdin-aad" < "$TMPDIR/aead.sn6p" > "$TMPDIR/aead.out"
cmp -s "$TMPDIR/plain.bin" "$TMPDIR/aead.out"

# Tamper rejection check (flip last byte of SN6F and SN6P+SN6C)
cp "$TMPDIR/stream.sn6f" "$TMPDIR/stream_bad.sn6f"
python3 -c "p='$TMPDIR/stream_bad.sn6f'; b=bytearray(open(p,'rb').read()); b[-1]^=1; open(p,'wb').write(b)"
if "$BIN" dec --in "$TMPDIR/stream_bad.sn6f" --out "$TMPDIR/should_fail.out" --key-hex "$KEYHEX" --aad "cli-aad" 2>/dev/null; then
    echo "ERROR: tampered SN6F unexpectedly succeeded!"
    exit 1
fi
if [ -e "$TMPDIR/should_fail.out" ]; then
    echo "ERROR: tampered SN6F left output file behind!"
    exit 1
fi

cp "$TMPDIR/aead.sn6p" "$TMPDIR/aead_bad.sn6p"
python3 -c "p='$TMPDIR/aead_bad.sn6p'; b=bytearray(open(p,'rb').read()); b[-1]^=1; open(p,'wb').write(b)"
if "$BIN" dec --in "$TMPDIR/aead_bad.sn6p" --out "$TMPDIR/should_fail2.out" --passphrase "octavo-n6-smoke" --aad "stdin-aad" 2>/dev/null; then
    echo "ERROR: tampered SN6P+SN6C unexpectedly succeeded!"
    exit 1
fi

# Fluid hear WAV generation
# Demo WAV goes to the temp dir so verify never writes into the source tree.
"$BIN" hear --out "$TMPDIR/n6_fluid_demo.wav" --key-hex "$KEYHEX"
python3 -c "
import struct, wave
with wave.open('$TMPDIR/n6_fluid_demo.wav', 'rb') as w:
    assert w.getnchannels() == 1
    assert w.getsampwidth() == 2
    assert w.getframerate() == 44100
    n = w.getnframes()
    raw = w.readframes(n)
    samples = struct.unpack('<' + 'h'*n, raw)
    print(f'WAV verified: frames={n} ({n/44100:.2f}s), first={samples[0]}, last={samples[-1]}, peak={max(abs(s) for s in samples)}')
    assert samples[0] == 0 and samples[-1] == 0
"

echo "=== [7/8] hear --sid WAV smoke test ==="

"$BIN" hear --sid --out "$TMPDIR/smoke_sid.wav"
test -s "$TMPDIR/smoke_sid.wav"

echo "=== [8/8] ALL VERIFICATION CHECKS PASSED ==="
