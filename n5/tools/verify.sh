#!/bin/bash
# Verification for Octavo N5: debug + release builds with RUSTFLAGS=-D warnings,
# all Rust and CLI tests, cli_test.sh, the Python reference KATs, and the
# backend identity check (n5speed). Root is this script's parent (n5/).
# Logs go to $N5_VERIFY_LOG (default n5/verify_logs/, git-ignored).
# Local only. The N4 tree is checked by n4/tools/verify.sh; legacy N2 by
# archive/n2/run_n2_tests.sh. Neither is run here.
#
# Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
set -euo pipefail
export PATH="/home/box/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG="${N5_VERIFY_LOG:-$ROOT/verify_logs}"
BIN="$LOG/bins"
mkdir -p "$LOG" "$BIN"
export CARGO_TARGET_DIR="$ROOT/target"
export RUSTFLAGS="-D warnings"

ts() { date '+%Y-%m-%d %H:%M:%S %Z'; }
step() { echo; echo "======== $1  ($(ts)) ========"; }
nowarn() {
  if grep -E 'warning:' "$1"; then echo "WARNINGS in $2 ($1)"; exit 1; fi
}
nofail() {
  if grep -E 'test result: FAILED|^error(\[|:)' "$1"; then echo "FAILURES in $2 ($1)"; exit 1; fi
}

step "0. tree $ROOT"
test -f "$ROOT/rust/Cargo.toml"
test -f "$ROOT/cli/Cargo.toml"
test -f "$ROOT/python/octavo_n5.py"
test -f "$ROOT/vectors/aead_stream_n5_kats.txt"
echo "rustc $(rustc --version)"

step "1. rust debug build (library only, -D warnings)"
cargo build --offline --locked --manifest-path "$ROOT/rust/Cargo.toml" 2>&1 | tee "$LOG/build_rust_debug.log"
nowarn "$LOG/build_rust_debug.log" "rust debug"
if [[ -x "$CARGO_TARGET_DIR/debug/n5speed" ]]; then echo "lab binary in default build"; exit 1; fi

step "2. cli debug build (-D warnings)"
cargo build --offline --locked --manifest-path "$ROOT/cli/Cargo.toml" 2>&1 | tee "$LOG/build_cli_debug.log"
nowarn "$LOG/build_cli_debug.log" "cli debug"
test -x "$CARGO_TARGET_DIR/debug/octavo-n5"

step "3. rust release library"
cargo build --offline --locked --release --manifest-path "$ROOT/rust/Cargo.toml" 2>&1 | tee "$LOG/build_rust_release.log"
nowarn "$LOG/build_rust_release.log" "rust release"

step "4. rust release lab bin (n5speed)"
cargo build --offline --locked --release --features lab --manifest-path "$ROOT/rust/Cargo.toml" \
  --bin n5speed --lib 2>&1 | tee "$LOG/build_rust_lab.log"
nowarn "$LOG/build_rust_lab.log" "rust lab release"
cp -a "$CARGO_TARGET_DIR/release/n5speed" "$BIN/n5speed"

step "5. cli release build"
cargo build --offline --locked --release --manifest-path "$ROOT/cli/Cargo.toml" 2>&1 | tee "$LOG/build_cli_release.log"
nowarn "$LOG/build_cli_release.log" "cli release"
cp -a "$CARGO_TARGET_DIR/release/octavo-n5" "$BIN/octavo-n5"

step "6. rust tests default (release)"
cargo test --offline --locked --release --manifest-path "$ROOT/rust/Cargo.toml" \
  -- --test-threads=8 2>&1 | tee "$LOG/test_rust_default.log"
nowarn "$LOG/test_rust_default.log" "rust tests"; nofail "$LOG/test_rust_default.log" "rust tests"

step "7. rust tests --features lab (release)"
cargo test --offline --locked --release --features lab --manifest-path "$ROOT/rust/Cargo.toml" \
  -- --test-threads=8 2>&1 | tee "$LOG/test_rust_lab.log"
nowarn "$LOG/test_rust_lab.log" "rust lab tests"; nofail "$LOG/test_rust_lab.log" "rust lab tests"

step "8. CLI cargo tests (release; includes the 0x32 stream KATs)"
cargo test --offline --locked --release --manifest-path "$ROOT/cli/Cargo.toml" \
  -- --test-threads=8 2>&1 | tee "$LOG/test_cli.log"
nowarn "$LOG/test_cli.log" "cli tests"; nofail "$LOG/test_cli.log" "cli tests"

step "9. cli_test.sh on octavo-n5"
bash "$ROOT/cli/tests/cli_test.sh" "$BIN/octavo-n5" "$ROOT/vectors/demo-seed.txt" 2>&1 | tee "$LOG/test_cli_sh.log"
grep -qE 'cli_test: [0-9]+ passed, 0 failed' "$LOG/test_cli_sh.log"

step "10. Python reference KATs (block, 0x2E, 0x32)"
python3 -B "$ROOT/python/test_octavo_n5.py" 2>&1 | tee "$LOG/test_python_n5.log"
grep -qE 'passed, 0 failed' "$LOG/test_python_n5.log"

step "11. n5speed identity: every backend vs CT and table references, 24 keys x 16 msgs"
"$BIN/n5speed" 24 16 2>&1 | tee "$LOG/n5speed.log"
grep -q 'mismatches=0' "$LOG/n5speed.log"

step "12. CLI smoke (help)"
"$BIN/octavo-n5" --help > "$LOG/help_octavo_n5.txt" 2>&1
grep -q 'keygen' "$LOG/help_octavo_n5.txt"
grep -q 'homemade' "$LOG/help_octavo_n5.txt"
grep -qE '^ +hear ' "$LOG/help_octavo_n5.txt"
if grep -qE '^ +music ' "$LOG/help_octavo_n5.txt"; then echo "music subcommand present"; exit 1; fi

step "13. SUMMARY"
sumtests() { grep -h 'test result' "$1" | awk '{p+=$4; f+=$6; i+=$8} END {print p " passed, " f " failed, " i " ignored"}'; }
{
  echo "Octavo N5 verification"
  echo "Tree: $ROOT"
  echo "Finished: $(ts)"
  echo "rustc: $(rustc --version)"
  echo "Builds: rust debug, cli debug, rust release, rust lab n5speed, cli release; RUSTFLAGS=-D warnings, no warning: lines."
  echo "rust default tests: $(sumtests "$LOG/test_rust_default.log")"
  echo "rust lab tests:     $(sumtests "$LOG/test_rust_lab.log")"
  echo "cli cargo tests:    $(sumtests "$LOG/test_cli.log")"
  echo "cli_test.sh:        $(tail -n 1 "$LOG/test_cli_sh.log")"
  echo "python KATs:        $(tail -n 1 "$LOG/test_python_n5.log")"
  echo "identity:           $(tail -n 1 "$LOG/n5speed.log")"
  echo
  echo "Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium."
} | tee "$LOG/SUMMARY.txt"
echo
echo "N5 VERIFY OK  $(ts)"
