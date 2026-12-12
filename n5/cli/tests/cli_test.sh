#!/bin/bash
# CLI checks for octavo-n5: keys, roundtrips (SN5F and 0x32), -j identity, N4/N3 refusal,
# the `hear` key earworm, and "no output file on any reject".
# Usage: cli_test.sh /abs/path/to/octavo-n5 /abs/path/to/demo-seed.txt
set -euo pipefail
B="$1"; DEMO="$2"
mkdir -p "$(cd "$(dirname "$0")/.." && pwd)/target"
T=$(mktemp -d "$(cd "$(dirname "$0")/.." && pwd)/target/cli_test.XXXXXX")
trap 'rm -rf -- "$T"' EXIT
pass=0; failn=0
ok() { pass=$((pass+1)); }
bad() { echo "FAIL: $*"; failn=$((failn+1)); }
expect() { # expect CODE cmd...
  local want=$1; shift
  set +e; "$@" >"$T/out.txt" 2>"$T/err.txt"; local got=$?; set -e
  if [ "$got" = "$want" ]; then ok; else bad "exit $got != $want: $* :: $(head -c 300 "$T/err.txt")"; fi
}
cd "$T"
# keys
expect 0 "$B" keygen -o "$T/k1"
[ "$(stat -c %a "$T/k1")" = 600 ] && ok || bad "key mode"
[ "$(tr -d '\n' < "$T/k1" | wc -c)" = 256 ] && ok || bad "key length"
expect 1 "$B" keygen -o "$T/k1"                       # refuses overwrite
expect 0 "$B" keygen -o "$T/k2"
expect 0 "$B" check-key -k "$T/k1"
python3 -c "print('00'*128)" > "$T/weak"; chmod 600 "$T/weak"
expect 1 "$B" check-key -k "$T/weak"
python3 -c "print(''.join('%02x'%(i*17+0xa5 & 255) for i in range(128)))" > "$T/ctr"; chmod 600 "$T/ctr"
expect 1 "$B" check-key -k "$T/ctr"                    # arithmetic sequence
cp "$DEMO" "$T/demo"; chmod 600 "$T/demo"
head -c 5000 /dev/urandom > "$T/p5k"
expect 1 "$B" seal -k "$T/demo" -o "$T/d.sn5f" "$T/p5k"   # demo seed refused
[ ! -e "$T/d.sn5f" ] && ok || bad "demo seal left a file"
expect 0 "$B" seal -k "$T/demo" --allow-demo-seed -o "$T/d.sn5f" "$T/p5k"
expect 2 "$B" seal -k "$T/k1" --chunk-size 1000 -o "$T/x" "$T/p5k"   # usage
expect 2 "$B" seal -k "$T/k1" --ad a --ad-hex 00 -o "$T/x" "$T/p5k"
expect 2 "$B" seal -k "$T/k1" --ad-hex zz -o "$T/x" "$T/p5k"
# roundtrips (chunk 4096) at 0, 1, c-1, c, c+1, multi
for n in 0 1 4095 4096 4097 40000 1048576; do
  head -c $n /dev/urandom > "$T/p$n"
  expect 0 "$B" seal -k "$T/k1" --chunk-size 4096 --ad "hello" -o "$T/c$n" "$T/p$n"
  expect 0 "$B" open -k "$T/k1" --ad "hello" -o "$T/r$n" "$T/c$n"
  cmp -s "$T/p$n" "$T/r$n" && ok || bad "roundtrip $n"
done
# stdin/stdout seal, stdout open needs the explicit flag
"$B" seal -k "$T/k1" < "$T/p40000" > "$T/s.sn5f" 2>/dev/null && ok || bad "stdin seal"
expect 2 "$B" open -k "$T/k1" "$T/s.sn5f"
expect 2 "$B" open -k "$T/k1" -o - "$T/s.sn5f"
"$B" open -k "$T/k1" -o - --stdout-unverified-tail "$T/s.sn5f" > "$T/s.out" 2>"$T/s.err" && ok || bad "stdout open"
cmp -s "$T/s.out" "$T/p40000" && ok || bad "stdout open content"
grep -q "cannot be withheld" "$T/s.err" && ok || bad "stdout warning"
# -j byte identity with a fixed (test-only) nonce
head -c 3000000 /dev/urandom > "$T/pj"
for j in 1 2 3 8; do
  "$B" seal -k "$T/k1" -j $j --test-file-nonce 000102030405060708090a0b0c0d0e0f -o "$T/j$j" "$T/pj" 2>/dev/null
done
for j in 2 3 8; do cmp -s "$T/j1" "$T/j$j" && ok || bad "-j$j differs"; done
"$B" seal -k "$T/k1" -o "$T/rnd1" "$T/pj" && "$B" seal -k "$T/k1" -o "$T/rnd2" "$T/pj"
cmp -s "$T/rnd1" "$T/rnd2" && bad "two RNG seals equal" || ok
# existing output: refused without -f, replaced with -f
expect 1 "$B" open -k "$T/k1" --ad hello -o "$T/r40000" "$T/c40000"
expect 0 "$B" open -k "$T/k1" --ad hello -f -o "$T/r40000" "$T/c40000"
# tampering: every reject exits 1 and leaves NO output file and no temp files
C="$T/c40000"; L=$(stat -c %s "$C"); R=$((32+4096)); H=26
tam() { # name, then a python expression transforming bytes d
  python3 - "$C" "$T/tam" "$2" <<'PY'
import sys
d=bytearray(open(sys.argv[1],'rb').read()); H=26; R=32+4096
d=eval(sys.argv[3]); open(sys.argv[2],'wb').write(bytes(d))
PY
  mkdir -p "$T/o"; rm -f "$T/o/"* "$T/o/".??* 2>/dev/null || true
  expect 1 "$B" open -k "$T/k1" --ad hello -o "$T/o/out" "$T/tam"
  [ -z "$(ls -A "$T/o")" ] && ok || bad "$1 left output: $(ls -A "$T/o")"
}
tam "magic"        'd[:0]+bytearray([d[0]^1])+d[1:]'
tam "version"      'd[:5]+bytearray([2])+d[6:]'
tam "chunk size"   'd[:6]+(8192).to_bytes(4,"little")+d[10:]'
tam "file nonce"   'd[:12]+bytearray([d[12]^1])+d[13:]'
tam "tag byte"     'd[:H+R+5]+bytearray([d[H+R+5]^1])+d[H+R+6:]'
tam "chunk byte"   'd[:H+2*R+100]+bytearray([d[H+2*R+100]^1])+d[H+2*R+101:]'
tam "last byte"    'd[:-1]+bytearray([d[-1]^1])'
tam "swap 0/1"     'd[:H]+d[H+R:H+2*R]+d[H:H+R]+d[H+2*R:]'
tam "drop last"    'd[:H+(len(d)-H)//R*R] if (len(d)-H)%R else d[:-R]'
tam "drop chunk 3" 'd[:H+3*R]+d[H+4*R:]'
tam "dup chunk 2"  'd[:H+3*R]+d[H+2*R:H+3*R]+d[H+3*R:]'
tam "truncate 1"   'd[:-1]'
tam "truncate boundary" 'd[:H+5*R]'
tam "header only"  'd[:H]'
tam "empty"        'd[:0]'
tam "append 1"     'd+b"\x00"'
tam "append rec"   'd+d[H:H+R]'
mkdir -p "$T/o"; rm -f "$T/o/"* 2>/dev/null || true
expect 1 "$B" open -k "$T/k1" --ad hellO -o "$T/o/out" "$C"; [ -z "$(ls -A "$T/o")" ] && ok || bad "wrong AD left output"
expect 1 "$B" open -k "$T/k1" -o "$T/o/out" "$C"; [ -z "$(ls -A "$T/o")" ] && ok || bad "missing AD left output"
expect 1 "$B" open -k "$T/k2" --ad hello -o "$T/o/out" "$C"; [ -z "$(ls -A "$T/o")" ] && ok || bad "wrong key left output"
# an existing target is untouched by a failed open with -f
echo keep > "$T/o/out"
expect 1 "$B" open -k "$T/k2" --ad hello -f -o "$T/o/out" "$C"
[ "$(cat "$T/o/out")" = keep ] && [ "$(ls -A "$T/o")" = out ] && ok || bad "failed -f open touched target"
# 0x32 streaming POLYVAL-SIV: roundtrip, magic, tamper leaves no output, bad chunk size is usage
expect 0 "$B" seal -k "$T/k1" --format 0x32 --chunk-size 32768 --ad s -o "$T/st.bin" "$T/p1048576"
[ "$(head -c 6 "$T/st.bin" | od -An -tx1 | tr -d ' \n')" = "534e35432f32" ] && ok || bad "0x32 magic"
expect 0 "$B" open -k "$T/k1" --ad s -o "$T/st.out" "$T/st.bin"
cmp -s "$T/st.out" "$T/p1048576" && ok || bad "0x32 roundtrip"
python3 -c "import sys;d=bytearray(open(sys.argv[1],'rb').read());d[5000]^=1;open(sys.argv[2],'wb').write(d)" "$T/st.bin" "$T/st.tam"
mkdir -p "$T/o2"; expect 1 "$B" open -k "$T/k1" --ad s -o "$T/o2/out" "$T/st.tam"
[ -z "$(ls -A "$T/o2")" ] && ok || bad "0x32 tamper left output"
expect 2 "$B" seal -k "$T/k1" --format 0x32 --chunk-size 4096 -o "$T/x" "$T/p5k"
# N4 / N3 files are refused as a format error that points at octavo-n4
for m in SN4F/ SN4C/ SN3F/; do
  python3 -c "import sys;open(sys.argv[1],'wb').write(sys.argv[2].encode()+bytes([1])+(4096).to_bytes(4,'little')+bytes(16+64))" "$T/old.bin" "$m"
  expect 1 "$B" open -k "$T/k1" -o "$T/o2/out" "$T/old.bin"
  grep -q "cannot open it" "$T/err.txt" && ok || bad "$m refusal message"
done
grep -q "octavo-n4" <("$B" open -k "$T/k1" -o "$T/o2/out2" "$T/old.bin" 2>&1; python3 -c "import sys;open(sys.argv[1],'wb').write(b'SN4F/'+bytes(90))" "$T/old4.bin"; "$B" open -k "$T/k1" -o "$T/o2/out3" "$T/old4.bin" 2>&1) && ok || bad "N4 refusal names octavo-n4"
# hear: the key earworm (notes on stdout; optional WAV/MIDI/SID/SID-WAV, 0600, no clobber without -f)
mkdir -p "$T/h"
expect 0 "$B" hear -k "$T/k1" --wav "$T/h/e.wav" --midi "$T/h/e.mid" --sid "$T/h/e.sid" --sid-wav "$T/h/s.wav"
[ "$(wc -w < "$T/out.txt")" = 16 ] && ok || bad "hear prints 16 notes"
for f in e.wav e.mid e.sid s.wav; do
  [ -s "$T/h/$f" ] && ok || bad "hear wrote $f"
  [ "$(stat -c %a "$T/h/$f")" = 600 ] && ok || bad "hear $f mode"
done
[ "$(head -c 4 "$T/h/e.wav")" = RIFF ] && [ "$(head -c 4 "$T/h/e.mid")" = MThd ] && [ "$(head -c 4 "$T/h/e.sid")" = PSID ] && ok || bad "hear file magics"
grep -qi "$(tr -d '\n' < "$T/k1")" "$T/out.txt" "$T/err.txt" && bad "hear printed the key" || ok
cp "$T/out.txt" "$T/h/notes1.txt"
expect 1 "$B" hear -k "$T/k1" --wav "$T/h/e.wav"                      # refuses to overwrite
expect 0 "$B" hear -k "$T/k1" --wav "$T/h/e.wav" --force
cmp -s "$T/out.txt" "$T/h/notes1.txt" && ok || bad "hear is deterministic per key"
expect 0 "$B" hear -k "$T/k2"
cmp -s "$T/out.txt" "$T/h/notes1.txt" && bad "different keys, same tune" || ok
expect 1 "$B" hear -k "$T/weak" --wav "$T/h/w.wav"                    # weak seed refused
[ ! -e "$T/h/w.wav" ] && ok || bad "hear wrote a file for a weak seed"
expect 2 "$B" hear -k "$T/k1" --midi "$T/h/p.mid" --program 128       # --program is 0..=127
expect 2 "$B" music --blob "$T/st.bin"                  # no `music` subcommand in N5 (the tune tool is `hear`)
# keys never printed anywhere
K1=$(tr -d '\n' < "$T/k1")
for f in "$T"/out.txt "$T"/err.txt "$T"/s.err; do grep -qi "$K1" "$f" && bad "key printed in $f" || ok; done
"$B" --help 2>&1 | grep -q "AES-GCM-SIV" && ok || bad "help honesty"
"$B" --help 2>&1 | grep -q "N5" && ok || bad "help names N5"
"$B" --version 2>&1 | grep -q "octavo-n5" && ok || bad "version names octavo-n5"
echo "cli_test: $pass passed, $failn failed"
[ "$failn" = 0 ]
