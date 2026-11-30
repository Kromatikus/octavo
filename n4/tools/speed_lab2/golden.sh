#!/bin/bash
# golden.sh BIN OUT : seal every golden input with fixed nonce in several formats/chunks/threads,
# print sha256 of each ciphertext, and check open round-trips. Output deterministic.
set -euo pipefail
B="$1"; OUT="$2"; J=/workspace/octavo_n4_speed2
T=$(mktemp -d $J/golden_tmp.XXXXXX); trap 'rm -rf -- "$T"' EXIT
N=0f1e2d3c4b5a69788796a5b4c3d2e1f0
: > "$OUT"
for f in $(ls $J/golden_in | sort -V); do
  for spec in "sn4f 65536" "sn4f 4096" "sn4f 128" "0x22 32768" "0x22 65536" "0x22 262144"; do
    set -- $spec
    for j in 1 3 8; do
      "$B" seal -k $J/data/k --test-file-nonce $N --format $1 --chunk-size $2 --ad "golden-ad" -j $j -o $T/c -f $J/golden_in/$f 2>/dev/null
      h=$(sha256sum < $T/c | cut -c1-64)
      "$B" open -k $J/data/k --ad "golden-ad" -j $j -o $T/o -f $T/c 2>/dev/null
      cmp -s $T/o $J/golden_in/$f || { echo "ROUNDTRIP FAIL $f $spec j$j"; exit 1; }
      echo "$f $1 $2 j$j $h" >> "$OUT"
    done
  done
done
echo "golden lines: $(wc -l < "$OUT")"
