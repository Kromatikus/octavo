#!/bin/bash
# CLI throughput, N4 vs N5, on one file (default 1 GiB), including writing and
# fsyncing the output. Seal and open for the default container (SN4F vs SN5F)
# and the streaming mode (0x22 vs 0x32). Best of N runs, MiB/s.
#
#   bash n5/tools/bench_cli.sh OCTAVO_N4_BIN OCTAVO_N5_BIN WORK_DIR [MiB] [RUNS]
#
# WORK_DIR must be a scratch directory you own; the script creates and removes
# its own files inside it only. Octavo is still homemade; for real secrets use
# AES-GCM-SIV, age, or libsodium.
set -euo pipefail
N4="$1"; N5="$2"; W="$3"; MIB="${4:-1024}"; RUNS="${5:-3}"
mkdir -p "$W"
T=$(mktemp -d "$W/bench_cli.XXXXXX")
trap 'rm -rf -- "$T"' EXIT
head -c $((MIB * 1024 * 1024)) /dev/urandom > "$T/in.bin"
"$N4" keygen -o "$T/k4" >/dev/null 2>&1
"$N5" keygen -o "$T/k5" >/dev/null 2>&1
best() { # label, then command; prints best MiB/s over RUNS
  local label="$1"; shift; local b=0
  for _ in $(seq "$RUNS"); do
    rm -f "$T/out"
    local t0 t1; t0=$(date +%s.%N); "$@" >/dev/null 2>&1; t1=$(date +%s.%N)
    b=$(python3 -c "import sys; r=$MIB/($t1-$t0); print(max(r, $b))")
  done
  printf '%-34s %8.1f MiB/s\n' "$label" "$b"
}
echo "bench_cli: ${MIB} MiB file, best of ${RUNS}, threads=default, output fsynced"
"$N4" seal -k "$T/k4" -o "$T/c4f" "$T/in.bin" 2>/dev/null
"$N5" seal -k "$T/k5" -o "$T/c5f" "$T/in.bin" 2>/dev/null
"$N4" seal -k "$T/k4" --format 0x22 -o "$T/c4s" "$T/in.bin" 2>/dev/null
"$N5" seal -k "$T/k5" --format 0x32 -o "$T/c5s" "$T/in.bin" 2>/dev/null
best "N4 SN4F seal (0x1C PMAC-SIV)"  "$N4" seal -k "$T/k4" -o "$T/out" "$T/in.bin"
best "N5 SN5F seal (0x2E POLYVAL-SIV)" "$N5" seal -k "$T/k5" -o "$T/out" "$T/in.bin"
best "N4 SN4F open"                  "$N4" open -k "$T/k4" -o "$T/out" "$T/c4f"
best "N5 SN5F open"                  "$N5" open -k "$T/k5" -o "$T/out" "$T/c5f"
best "N4 0x22 stream seal"           "$N4" seal -k "$T/k4" --format 0x22 -o "$T/out" "$T/in.bin"
best "N5 0x32 stream seal"           "$N5" seal -k "$T/k5" --format 0x32 -o "$T/out" "$T/in.bin"
best "N4 0x22 stream open"           "$N4" open -k "$T/k4" -o "$T/out" "$T/c4s"
best "N5 0x32 stream open"           "$N5" open -k "$T/k5" -o "$T/out" "$T/c5s"
rm -f "$T/out"; "$N5" open -k "$T/k5" -o "$T/out" "$T/c5s" 2>/dev/null; cmp -s "$T/out" "$T/in.bin" && echo "N5 roundtrip ok"
