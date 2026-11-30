#!/bin/bash
set -euo pipefail
export PATH="/home/box/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH"
ROOT=/workspace/octavo_n4_combined1
FREEZE=/workspace/octavo_n4_001
LOG=$ROOT/results/logs
BIN=$ROOT/results/bins
mkdir -p "$LOG" "$BIN"
export RUSTFLAGS="-D warnings"
ts() { date '+%Y-%m-%d %H:%M:%S %Z'; }
step() { echo; echo "======== $1  ($(ts)) ========"; }

FREEZE_HASH_BEFORE=$LOG/freeze_manifest_before.txt
if [ ! -s "$FREEZE_HASH_BEFORE" ]; then
  (cd "$FREEZE" && find . -type f ! -path './.*' -print0 | sort -z | xargs -0 sha256sum) > "$FREEZE_HASH_BEFORE"
fi

step "8. n3file cli_test.sh (official demo seed)"
bash "$ROOT/cli/tests/cli_test.sh" "$BIN/n3file_combined" "$ROOT/results/demo-seed.txt" \
  2>&1 | tee "$LOG/test_cli_sh.log"

step "9. music tests"
python3 "$ROOT/python/test_n3_music.py" 2>&1 | tee "$LOG/test_music.log"

step "10. n4speedcheck identity 24 keys x 16 msgs (7684 checks)"
"$BIN/n4speedcheck_combined" 24 16 2>&1 | tee "$LOG/n4speedcheck.log"

step "11. Build freeze n3aead + n4speed (sources read-only, target in this folder)"
export CARGO_TARGET_DIR=$ROOT/target-freeze
cargo build --offline --locked --release --manifest-path "$FREEZE/rust/Cargo.toml" --bin n3aead --lib \
  2>&1 | tee "$LOG/build_freeze_n3aead.log"
cp -a "$CARGO_TARGET_DIR/release/n3aead" "$BIN/n3aead_freeze"
cargo build --offline --release --manifest-path "$ROOT/tools/freeze_n4speed/Cargo.toml" \
  2>&1 | tee "$LOG/build_freeze_n4speed.log"
cp -a "$CARGO_TARGET_DIR/release/n4speed-freeze" "$BIN/n4speed_freeze"

step "12. AEAD identity vs frozen N4 (avx512gfni + portable)"
python3 - << 'PY'
import os, subprocess, hashlib, sys
from pathlib import Path
BIN = Path("/workspace/octavo_n4_combined1/results/bins")
LOG = Path("/workspace/octavo_n4_combined1/results/logs/ident_aead_vs_freeze.log")
seed = bytes(((i * 17 + 0xA5) & 0xFF) for i in range(128)).hex()
nonce = bytes((i + 1) & 0xFF for i in range(16)).hex()
ad = b"ad-ident".hex()
cases = [
    b"",
    b"x",
    bytes(range(17)),
    bytes((i * 3 + 0x11) & 0xFF for i in range(3 * 128)),
    bytes((i * 3 + 0x11) & 0xFF for i in range(64 * 128)),
    bytes((i * 3 + 0x11) & 0xFF for i in range(128 * 128)),
    bytes((i * 5 + 3) & 0xFF for i in range(200 * 128 + 17)),
]
mism = 0
checked = 0
lines = []
for backend in ("avx512gfni", "portable"):
    env = os.environ.copy()
    env["OCTAVO_N3_BACKEND"] = backend
    for i, msg in enumerate(cases):
        def seal(binpath):
            r = subprocess.run(
                [str(binpath), "seal", seed, nonce, ad],
                input=msg, capture_output=True, env=env,
            )
            if r.returncode != 0:
                raise SystemExit(f"seal failed {binpath} {backend} case{i}: {r.stderr.decode()[:400]}")
            return r.stdout
        a = seal(BIN / "n3aead_freeze")
        b = seal(BIN / "n3aead_combined")
        checked += 1
        ok = a == b
        if not ok:
            mism += 1
        lines.append(f"{backend} case{i} len={len(msg)} blob={len(a)} sha={hashlib.sha256(a).hexdigest()[:16]} {'OK' if ok else 'MISMATCH'}")
print("\n".join(lines))
print(f"ident_aead checked={checked} mismatches={mism}")
LOG.write_text("\n".join(lines) + f"\nident_aead checked={checked} mismatches={mism}\n")
if mism:
    sys.exit(1)
PY

step "13. Paired benches vs freeze (2 cycles, 5-trial medians, taskset core 2)"
python3 - << 'PY'
import subprocess, re, time
from pathlib import Path

BIN = Path("/workspace/octavo_n4_combined1/results/bins")
LOG = Path("/workspace/octavo_n4_combined1/results/logs/bench_paired.log")
OUT = Path("/workspace/octavo_n4_combined1/results/bench_paired.txt")
taskset = ["taskset", "-c", "2"]

pat = re.compile(
    r"^(?P<be>\S+)\s+(?P<kind>single-enc|batch-\d+\s+enc|aead-4MiB T\d+)\s+(?:(?P<us>[0-9.]+)\s+us/block\s+\[.*\]\s+)?(?P<mb>[0-9.]+)\s+MB/s"
)

def run(binpath, label, backends):
    cmd = taskset + [str(binpath), "--trials=5"] + list(backends)
    print("RUN", label, " ".join(cmd), flush=True)
    r = subprocess.run(cmd, capture_output=True, text=True)
    (LOG.parent / f"bench_{label}.raw.txt").write_text(r.stdout + "\n--- stderr ---\n" + r.stderr)
    if r.returncode != 0:
        raise SystemExit(f"bench failed {label}: {r.stderr[-400:]}")
    rows = {}
    for line in r.stdout.splitlines():
        print(line)
        m = pat.search(line)
        if m:
            kind = re.sub(r"\s+", " ", m.group("kind")).strip()
            rows[(m.group("be"), kind)] = float(m.group("mb"))
    return rows, r.stdout

backends = ["avx512gfni", "portable"]
cycles = []
all_log = [f"paired benches started {time.strftime('%Y-%m-%d %H:%M:%S %Z')}"]
for cyc in range(2):
    all_log.append(f"\n===== cycle {cyc+1} loadavg={Path('/proc/loadavg').read_text().strip()} =====")
    fr, fo = run(BIN / "n4speed_freeze", f"freeze_c{cyc+1}", backends)
    co, cot = run(BIN / "n4speed_combined", f"combined_c{cyc+1}", backends)
    all_log.append(fo)
    all_log.append(cot)
    keys = sorted(set(fr) | set(co))
    cyc_pct = {}
    for k in keys:
        if k in fr and k in co and fr[k] > 0:
            pct = (co[k] - fr[k]) / fr[k] * 100.0
            cyc_pct[k] = (fr[k], co[k], pct)
            all_log.append(f"  cycle{cyc+1} {k[0]:12} {k[1]:18} freeze={fr[k]:8.2f} combined={co[k]:8.2f}  {pct:+6.1f}%")
    cycles.append(cyc_pct)

headline = [
    ("avx512gfni", "batch-128 enc"),
    ("avx512gfni", "aead-4MiB T1"),
    ("portable", "aead-4MiB T1"),
]
summary = ["# Paired benches vs frozen octavo_n4_001", f"# {time.strftime('%Y-%m-%d %H:%M:%S %Z')}",
           "# 2 cycles, n4speed --trials=5, taskset -c 2, MB/s medians, +% = (combined-freeze)/freeze"]
seen = set()
for be, kind in headline + sorted({k for d in cycles for k in d}):
    if (be, kind) in seen:
        continue
    seen.add((be, kind))
    p1 = cycles[0].get((be, kind))
    p2 = cycles[1].get((be, kind))
    if not p1 or not p2:
        summary.append(f"{be:12} {kind:18}  MISSING")
        continue
    avg = 0.5 * (p1[2] + p2[2])
    summary.append(
        f"{be:12} {kind:18}  freeze={0.5*(p1[0]+p2[0]):7.2f}  combined={0.5*(p1[1]+p2[1]):7.2f}  "
        f"{avg:+5.1f}%  ({p1[2]:+.1f}%, {p2[2]:+.1f}%)"
    )
text = "\n".join(summary)
print("\n" + text)
OUT.write_text(text + "\n")
LOG.write_text("\n".join(all_log) + "\n\n" + text + "\n")
PY

step "14. Confirm freeze tree unchanged"
FREEZE_HASH_AFTER=$LOG/freeze_manifest_after.txt
(cd "$FREEZE" && find . -type f ! -path './.*' -print0 | sort -z | xargs -0 sha256sum) > "$FREEZE_HASH_AFTER"
if ! cmp -s "$FREEZE_HASH_BEFORE" "$FREEZE_HASH_AFTER"; then
  echo "ERROR: freeze tree changed"
  diff -u "$FREEZE_HASH_BEFORE" "$FREEZE_HASH_AFTER" | head
  exit 1
fi
echo "freeze tree unchanged"

echo
echo "ALL VERIFY REST COMPLETE  ($(ts))"
