#!/bin/bash
# App-ready verification for Octavo N4: debug+release builds with
# RUSTFLAGS=-D warnings, all tests, KATs, identity (7684 checks), music.
# Root is this script's parent, so the same script works in a freeze copy.
# Local only: does not write to frozen snapshots or older work folders.
set -euo pipefail
export PATH="/home/box/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH"
export RUSTC=/home/box/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin/rustc
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG="$ROOT/appready_verification"
BIN="$LOG/bins"
mkdir -p "$LOG" "$BIN"
export CARGO_TARGET_DIR="$ROOT/target"
export RUSTFLAGS="-D warnings"

ts() { date '+%Y-%m-%d %H:%M:%S %Z'; }
step() { echo; echo "======== $1  ($(ts)) ========"; }
nowarn() {
  local f="$1" label="$2"
  if grep -E 'warning:' "$f"; then
    echo "WARNINGS in $label ($f)"
    exit 1
  fi
}

step "0. tree $ROOT"
test -f "$ROOT/rust/Cargo.toml"
test -f "$ROOT/cli/Cargo.toml"
test -f "$ROOT/python/octavo_n4.py"
test -f "$ROOT/vectors/aead_pvseg22_kats.txt"
echo "rustc $($RUSTC --version)"

step "1. rust debug build (library only, default features, -D warnings)"
cargo build --offline --locked --manifest-path "$ROOT/rust/Cargo.toml" \
  2>&1 | tee "$LOG/build_rust_debug.log"
nowarn "$LOG/build_rust_debug.log" "rust debug"
# default build must not ship lab binaries
if [[ -x "$CARGO_TARGET_DIR/debug/n4speedcheck" ]] || [[ -x "$CARGO_TARGET_DIR/debug/n3aead" ]]; then
  echo "lab binary present in default debug build"
  exit 1
fi
echo "default debug build has no lab bins (good)"

step "2. cli debug build (-D warnings)"
cargo build --offline --locked --manifest-path "$ROOT/cli/Cargo.toml" \
  2>&1 | tee "$LOG/build_cli_debug.log"
nowarn "$LOG/build_cli_debug.log" "cli debug"
test -x "$CARGO_TARGET_DIR/debug/octavo-n4"
test -x "$CARGO_TARGET_DIR/debug/n3file"

step "3. rust release library"
cargo build --offline --locked --release --manifest-path "$ROOT/rust/Cargo.toml" \
  2>&1 | tee "$LOG/build_rust_release.log"
nowarn "$LOG/build_rust_release.log" "rust release"

step "4. rust release lab bins (n4speedcheck)"
cargo build --offline --locked --release --features lab --manifest-path "$ROOT/rust/Cargo.toml" \
  --bin n4speedcheck --lib \
  2>&1 | tee "$LOG/build_rust_lab.log"
nowarn "$LOG/build_rust_lab.log" "rust lab release"
cp -a "$CARGO_TARGET_DIR/release/n4speedcheck" "$BIN/n4speedcheck"

step "5. cli release build"
cargo build --offline --locked --release --manifest-path "$ROOT/cli/Cargo.toml" \
  2>&1 | tee "$LOG/build_cli_release.log"
nowarn "$LOG/build_cli_release.log" "cli release"
cp -a "$CARGO_TARGET_DIR/release/octavo-n4" "$BIN/octavo-n4"
cp -a "$CARGO_TARGET_DIR/release/n3file" "$BIN/n3file"

step "6. rust tests default (release, -D warnings)"
cargo test --offline --locked --release --manifest-path "$ROOT/rust/Cargo.toml" \
  -- --test-threads=8 \
  2>&1 | tee "$LOG/test_rust_default.log"

step "7. rust tests --features lab (release, -D warnings)"
cargo test --offline --locked --release --features lab --manifest-path "$ROOT/rust/Cargo.toml" \
  -- --test-threads=8 \
  2>&1 | tee "$LOG/test_rust_lab.log"

step "8. CLI cargo tests (release, -D warnings; includes 0x22 streaming KATs)"
cargo test --offline --locked --release --manifest-path "$ROOT/cli/Cargo.toml" \
  -- --test-threads=8 \
  2>&1 | tee "$LOG/test_cli.log"

step "9. cli_test.sh on n3file (compat alias)"
chmod 600 "$ROOT/results/demo-seed.txt"
bash "$ROOT/cli/tests/cli_test.sh" "$BIN/n3file" "$ROOT/results/demo-seed.txt" \
  2>&1 | tee "$LOG/test_cli_sh_n3file.log"

step "10. cli_test.sh on octavo-n4"
bash "$ROOT/cli/tests/cli_test.sh" "$BIN/octavo-n4" "$ROOT/results/demo-seed.txt" \
  2>&1 | tee "$LOG/test_cli_sh_octavo_n4.log"

step "11. music tests"
python3 "$ROOT/python/test_n3_music.py" 2>&1 | tee "$LOG/test_music.log"

step "12. Python reference KATs (slow; block + 0x1C)"
python3 "$ROOT/python/test_octavo_n4.py" 2>&1 | tee "$LOG/test_python_n4.log"

step "13. n4speedcheck identity 24 keys x 16 msgs (7684 checks)"
"$BIN/n4speedcheck" 24 16 2>&1 | tee "$LOG/n4speedcheck.log"
grep -q 'checked=7684 mismatches=0' "$LOG/n4speedcheck.log"

step "14. CLI smoke (help, both names, music help)"
"$BIN/octavo-n4" --help 2>&1 | tee "$LOG/help_octavo_n4.txt" >/dev/null
"$BIN/n3file" --help 2>&1 | tee "$LOG/help_n3file.txt" >/dev/null
"$BIN/octavo-n4" music --help 2>&1 | tee "$LOG/help_music.txt" >/dev/null
grep -q 'Commands:' "$LOG/help_octavo_n4.txt"
grep -q 'keygen' "$LOG/help_octavo_n4.txt"
grep -q 'music' "$LOG/help_octavo_n4.txt"
grep -q 'Usage: n3file' "$LOG/help_n3file.txt"
grep -q 'homemade' "$LOG/help_octavo_n4.txt"

step "15. write SUMMARY"
{
  echo "Octavo N4 app-ready verification"
  echo "Tree: $ROOT"
  echo "Finished: $(ts)"
  echo "rustc: $($RUSTC --version)"
  echo
  echo "Builds: rust debug (lib only), cli debug, rust release, rust lab n4speedcheck, cli release."
  echo "RUSTFLAGS=-D warnings; no warning: lines in build logs."
  echo
  echo "----- rust default tests -----"
  grep -E 'test result:|running ' "$LOG/test_rust_default.log" | tail -20
  echo
  echo "----- rust lab tests -----"
  grep -E 'test result:|running ' "$LOG/test_rust_lab.log" | tail -20
  echo
  echo "----- cli cargo tests -----"
  grep -E 'test result:|running ' "$LOG/test_cli.log" | tail -20
  echo
  echo "----- cli_test.sh -----"
  tail -5 "$LOG/test_cli_sh_n3file.log"
  tail -5 "$LOG/test_cli_sh_octavo_n4.log"
  echo
  echo "----- music -----"
  tail -8 "$LOG/test_music.log"
  echo
  echo "----- python reference -----"
  tail -8 "$LOG/test_python_n4.log"
  echo
  echo "----- identity -----"
  cat "$LOG/n4speedcheck.log"
  echo
  echo "Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium."
} | tee "$LOG/SUMMARY.txt"

echo
echo "VERIFY OK  $(ts)"
echo "See $LOG/SUMMARY.txt"
