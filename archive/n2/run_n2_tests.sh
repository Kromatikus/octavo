#!/bin/bash
# Legacy N2 test suite, run from its archive location (archive/n2/).
# Not part of the default verify (n5/tools/verify.sh, n4/tools/verify.sh).
#
#   bash archive/n2/run_n2_tests.sh [LOG_DIR]
#
# Steps: N2 Rust debug + release builds (-D warnings), cargo test (workspace,
# all features), rust/tools/run_all.sh (CI-equivalent), then the Python
# checks: quick_check.py, test_octavo_app.py (21) and test_sneak_n2.py (565,
# about 15 minutes). Needs numpy for test_sneak_n2.py.
#
# Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
set -euo pipefail
export PATH="/home/box/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$HOME/.cargo/bin:$PATH"
N2="$(cd "$(dirname "$0")" && pwd)"
LOG="${1:-$N2/logs}"
mkdir -p "$LOG"
step() { echo; echo "======== $1  ($(date '+%Y-%m-%d %H:%M:%S %Z')) ========"; }
nowarn() {
  if grep -E 'warning:' "$1"; then echo "WARNINGS in $2 ($1)"; exit 1; fi
}
export RUSTFLAGS="-D warnings"

step "1. N2 rust debug build (-D warnings)"
cargo build --locked --manifest-path "$N2/rust/Cargo.toml" 2>&1 | tee "$LOG/n2_build_debug.log"
nowarn "$LOG/n2_build_debug.log" "N2 debug"

step "2. N2 rust release build (-D warnings)"
cargo build --locked --release --manifest-path "$N2/rust/Cargo.toml" 2>&1 | tee "$LOG/n2_build_release.log"
nowarn "$LOG/n2_build_release.log" "N2 release"
test -x "$N2/rust/target/release/octavo"

step "3. N2 rust tests (release, all features)"
cargo test --locked --release --workspace --all-features --manifest-path "$N2/rust/Cargo.toml" \
  -- --test-threads=8 2>&1 | tee "$LOG/n2_cargo_test.log"
nowarn "$LOG/n2_cargo_test.log" "N2 cargo test"
if grep -E 'test result: FAILED' "$LOG/n2_cargo_test.log"; then exit 1; fi

step "4. N2 rust tools/run_all.sh (CI-equivalent)"
( cd "$N2/rust" && tools/run_all.sh ) 2>&1 | tee "$LOG/n2_run_all.sh.log"
nowarn "$LOG/n2_run_all.sh.log" "N2 run_all.sh"

step "5. N2 Python: quick_check.py"
python3 -B "$N2/quick_check.py" 2>&1 | tee "$LOG/n2_quick_check.log"
grep -q '^OK:' "$LOG/n2_quick_check.log"

step "6. N2 Python: test_octavo_app.py"
python3 -B "$N2/test_octavo_app.py" 2>&1 | tee "$LOG/n2_test_octavo_app.log"
grep -qE '^[0-9]+/[0-9]+ passed, 0 failed' "$LOG/n2_test_octavo_app.log"

step "7. N2 Python: test_sneak_n2.py (slow)"
python3 -B "$N2/test_sneak_n2.py" 2>&1 | tee "$LOG/n2_test_sneak_n2.log"
grep -qE '^[0-9]+/[0-9]+ passed, 0 failed' "$LOG/n2_test_sneak_n2.log"

step "SUMMARY"
grep -h 'test result' "$LOG/n2_cargo_test.log" | awk '{p+=$4; f+=$6; i+=$8} END {print "N2 cargo tests: " p " passed, " f " failed, " i " ignored"}'
tail -n 1 "$LOG/n2_test_octavo_app.log" | sed 's/^/test_octavo_app: /'
grep -E '^[0-9]+/[0-9]+ passed' "$LOG/n2_test_sneak_n2.log" | sed 's/^/test_sneak_n2: /'
echo "N2 ALL PASSED  ($(date '+%Y-%m-%d %H:%M:%S %Z'))"
