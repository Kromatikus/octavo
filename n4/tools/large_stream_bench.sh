#!/bin/bash
# Large-file streaming checks for n3file 0x22. Data lives in DATA_DIR only.
set -euo pipefail
ROOT=/workspace/octavo_n4_stream1
DATA=/workspace/octavo_n4_stream1_data
BIN=$ROOT/target/release/n3file
LOG=$ROOT/results/logs/large_stream_bench.log
KEY=$DATA/bench.key
exec > >(tee "$LOG") 2>&1

echo "=== start $(date '+%Y-%m-%d %H:%M:%S %Z') ==="
uptime
df -h /workspace
free -h
nproc

mkdir -p "$DATA"
if [[ ! -f "$KEY" ]]; then
  "$BIN" keygen -o "$KEY"
fi
chmod 600 "$KEY"

write_pattern() {
  local path="$1" nbytes="$2"
  python3 - "$path" "$nbytes" << 'PY'
import os, sys
path, nbytes = sys.argv[1], int(sys.argv[2])
block = 1024 * 1024
os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
with open(path, "wb") as f:
    left = nbytes
    i = 0
    # Fast unique-per-block pattern: 8-byte index + a 1 MiB cycling pattern.
    cycle = bytes((j * 31 + 7) & 0xFF for j in range(block))
    buf = bytearray(block)
    while left > 0:
        n = block if left >= block else left
        buf[:] = cycle
        buf[:8] = i.to_bytes(8, "little")
        f.write(buf[:n])
        left -= n
        i += 1
print(f"wrote {path} ({nbytes} bytes)")
PY
}

time_run() {
  local label="$1" bytes="$2"
  shift 2
  echo
  python3 /workspace/octavo_n4_stream1/tools/time_run.py "$label" "$bytes" "$@"
}

echo
if [[ "${SKIP_SMALL:-}" == 1 ]]; then
  echo "SKIP_SMALL=1: skipping 64 MiB section"
else
echo "======== A. 64 MiB identity: file seal vs stdin seal (fixed nonce), open ========"
SZ64=$((64 * 1024 * 1024))
write_pattern "$DATA/p64.bin" "$SZ64"
NONCE=00112233445566778899aabbccddeeff
"$BIN" seal -k "$KEY" --format 0x22 --test-file-nonce "$NONCE" -j 8 --chunk-size 65536 \
  -o "$DATA/p64.file.n4s" "$DATA/p64.bin"
"$BIN" seal -k "$KEY" --format 0x22 --test-file-nonce "$NONCE" -j 4 --chunk-size 65536 \
  -o "$DATA/p64.stdin.n4s" - < "$DATA/p64.bin"
cmp -s "$DATA/p64.file.n4s" "$DATA/p64.stdin.n4s"
echo "OK: 64 MiB file seal == stdin seal (nonce fixed, -j 8 vs 4)"
"$BIN" open -k "$KEY" -o "$DATA/p64.out.bin" "$DATA/p64.file.n4s"
cmp -s "$DATA/p64.bin" "$DATA/p64.out.bin"
echo "OK: 64 MiB open matches plaintext"
# stdin open (spool path)
"$BIN" open -k "$KEY" -o "$DATA/p64.out2.bin" - < "$DATA/p64.file.n4s"
cmp -s "$DATA/p64.bin" "$DATA/p64.out2.bin"
echo "OK: 64 MiB open from stdin (spooled) matches plaintext"
rm -f "$DATA/p64.bin" "$DATA/p64.file.n4s" "$DATA/p64.stdin.n4s" "$DATA/p64.out.bin" "$DATA/p64.out2.bin"
fi

echo
echo "======== B. 5 GiB seal/open 0x22 vs default SN4F, then tamper ========"
BYTES=$((5 * 1024 * 1024 * 1024))
echo "plaintext size: $BYTES bytes (5 GiB)"
if [[ -f "$DATA/p5g.bin" && "$(stat -c %s "$DATA/p5g.bin")" -eq "$BYTES" ]]; then
  echo "reusing existing $DATA/p5g.bin"
else
  write_pattern "$DATA/p5g.bin" "$BYTES"
fi
ls -lh "$DATA/p5g.bin"
df -h /workspace

time_run "0x22-seal-5GiB" "$BYTES" \
  "$BIN" seal -k "$KEY" --format 0x22 -j 8 --chunk-size 65536 -o "$DATA/p5g.n4s" "$DATA/p5g.bin"
ls -lh "$DATA/p5g.n4s"

time_run "0x22-open-5GiB" "$BYTES" \
  "$BIN" open -k "$KEY" -j 8 -o "$DATA/p5g.out.bin" "$DATA/p5g.n4s"
cmp -s "$DATA/p5g.bin" "$DATA/p5g.out.bin"
echo "OK: 5 GiB 0x22 open matches plaintext"
rm -f "$DATA/p5g.out.bin"

time_run "SN4F-seal-5GiB" "$BYTES" \
  "$BIN" seal -k "$KEY" -j 8 --chunk-size 65536 -o "$DATA/p5g.n4f" "$DATA/p5g.bin"
ls -lh "$DATA/p5g.n4f"

time_run "SN4F-open-5GiB" "$BYTES" \
  "$BIN" open -k "$KEY" -j 8 -o "$DATA/p5g.out.sn4f.bin" "$DATA/p5g.n4f"
cmp -s "$DATA/p5g.bin" "$DATA/p5g.out.sn4f.bin"
echo "OK: 5 GiB SN4F open matches plaintext"
rm -f "$DATA/p5g.out.sn4f.bin" "$DATA/p5g.n4f"

echo
echo "======== C. Tamper/truncate/reorder/extend on 5 GiB 0x22 blob ========"
# Helpers: mutate in place, try open, confirm no dest, restore
DEST="$DATA/p5g.should_not_exist.bin"
rm -f "$DEST"

try_open_fail() {
  local name="$1"
  set +e
  "$BIN" open -k "$KEY" -j 8 -o "$DEST" "$DATA/p5g.n4s" >"$DATA/open.out" 2>"$DATA/open.err"
  local rc=$?
  set -e
  if [[ $rc -eq 0 ]]; then
    echo "FAIL: $name was accepted"
    exit 1
  fi
  if [[ -e "$DEST" ]]; then
    echo "FAIL: $name left an output file ($(stat -c %s "$DEST") bytes)"
    exit 1
  fi
  # also no leftover published name; temp dots should be gone
  local leftovers
  leftovers=$(find "$DATA" -maxdepth 1 -name '.p5g.should_not_exist.bin*' -o -name '.n3file-0x22-*' | wc -l)
  if [[ "$leftovers" -ne 0 ]]; then
    echo "FAIL: $name left temp leftovers:"
    find "$DATA" -maxdepth 1 -name '.p5g.should_not_exist.bin*' -o -name '.n3file-0x22-*'
    exit 1
  fi
  echo "OK: $name rejected (rc=$rc), no output file, 0 bytes released; err=$(head -c 200 "$DATA/open.err" | tr '\n' ' ')"
}

# 1. flip a header byte
python3 - "$DATA/p5g.n4s" << 'PY'
import sys
p=sys.argv[1]
with open(p,'r+b') as f:
    f.seek(10)
    b=f.read(1)
    f.seek(10)
    f.write(bytes([b[0]^0x01]))
    open(p+'.flip10','w').write(str(b[0]))
print('flipped byte 10')
PY
try_open_fail "flip-header-byte-10"
python3 - "$DATA/p5g.n4s" << 'PY'
import sys
p=sys.argv[1]
orig=int(open(p+'.flip10').read())
with open(p,'r+b') as f:
    f.seek(10); f.write(bytes([orig]))
print('restored byte 10')
PY

# 2. flip a ciphertext/tag byte in the middle of the file
MID=$((23 + 2 * (65536 + 32) + 5))  # inside an early segment, not last
python3 - "$DATA/p5g.n4s" "$MID" << 'PY'
import sys
p, off = sys.argv[1], int(sys.argv[2])
with open(p,'r+b') as f:
    f.seek(off)
    b=f.read(1)
    f.seek(off)
    f.write(bytes([b[0]^0x80]))
    open(p+'.flipmid','w').write(f"{off} {b[0]}")
print('flipped byte', off)
PY
try_open_fail "flip-mid-ciphertext"
python3 - "$DATA/p5g.n4s" << 'PY'
import sys
p=sys.argv[1]
off, orig = open(p+'.flipmid').read().split()
off, orig = int(off), int(orig)
with open(p,'r+b') as f:
    f.seek(off); f.write(bytes([orig]))
print('restored mid byte')
PY

# 3. flip last byte of the final tag
python3 - "$DATA/p5g.n4s" << 'PY'
import sys, os
p=sys.argv[1]
size=os.path.getsize(p)
with open(p,'r+b') as f:
    f.seek(size-1)
    b=f.read(1)
    f.seek(size-1)
    f.write(bytes([b[0]^0x01]))
    open(p+'.fliptail','w').write(str(b[0]))
print('flipped final tag last byte; size', size)
PY
try_open_fail "flip-final-tag"
python3 - "$DATA/p5g.n4s" << 'PY'
import sys, os
p=sys.argv[1]
orig=int(open(p+'.fliptail').read())
size=os.path.getsize(p)
with open(p,'r+b') as f:
    f.seek(size-1); f.write(bytes([orig]))
print('restored final tag')
PY

# 4. truncate last 1 byte (save tail, shrink, restore)
python3 - "$DATA/p5g.n4s" << 'PY'
import sys, os
p=sys.argv[1]
size=os.path.getsize(p)
with open(p,'r+b') as f:
    f.seek(size-1)
    tail=f.read(1)
    open(p+'.tail1','wb').write(tail)
os.truncate(p, size-1)
print('truncated 1 byte, old size', size)
PY
try_open_fail "truncate-1-byte"
python3 - "$DATA/p5g.n4s" << 'PY'
import sys, os
p=sys.argv[1]
tail=open(p+'.tail1','rb').read()
with open(p,'ab') as f:
    f.write(tail)
print('restored truncated byte, size', os.path.getsize(p))
PY

# 5. extend by 1 byte
echo -n -e '\x00' >> "$DATA/p5g.n4s"
try_open_fail "extend-1-byte"
# drop the extra byte
python3 - "$DATA/p5g.n4s" << 'PY'
import sys, os
p=sys.argv[1]
os.truncate(p, os.path.getsize(p)-1)
print('removed extension, size', os.path.getsize(p))
PY

# 6. reorder: swap first two full segment records (tag||ct of 65536)
python3 - "$DATA/p5g.n4s" << 'PY'
import sys
p=sys.argv[1]
hdr, tag, seg = 23, 32, 65536
stride = tag + seg
with open(p,'r+b') as f:
    f.seek(hdr)
    a=f.read(stride)
    b=f.read(stride)
    assert len(a)==stride and len(b)==stride
    f.seek(hdr)
    f.write(b)
    f.write(a)
print('swapped first two segment records')
PY
try_open_fail "reorder-first-two-segments"
python3 - "$DATA/p5g.n4s" << 'PY'
import sys
p=sys.argv[1]
hdr, tag, seg = 23, 32, 65536
stride = tag + seg
with open(p,'r+b') as f:
    f.seek(hdr)
    a=f.read(stride)
    b=f.read(stride)
    f.seek(hdr)
    f.write(b)
    f.write(a)
print('restored segment order')
PY

# Confirm a clean open still works after restorations
"$BIN" open -k "$KEY" -j 8 -o "$DATA/p5g.final.bin" "$DATA/p5g.n4s"
cmp -s "$DATA/p5g.bin" "$DATA/p5g.final.bin"
echo "OK: after all restore steps, 5 GiB 0x22 still opens and matches"
rm -f "$DATA/p5g.final.bin"

echo
echo "======== cleanup large files ========"
rm -f "$DATA/p5g.bin" "$DATA/p5g.n4s" "$DATA/p5g.n4s.flip10" "$DATA/p5g.n4s.flipmid" \
      "$DATA/p5g.n4s.fliptail" "$DATA/p5g.n4s.tail1" "$DATA/open.out" "$DATA/open.err" \
      "$DATA/p5g.out.bin" "$DATA/p5g.out.sn4f.bin" "$DATA/p5g.n4f" "$DEST"
# keep the bench key
ls -la "$DATA"
df -h /workspace
echo "=== done $(date '+%Y-%m-%d %H:%M:%S %Z') ==="
