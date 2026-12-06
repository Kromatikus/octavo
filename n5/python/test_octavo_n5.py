#!/usr/bin/env python3
"""Known-answer tests for the slow Python N5 references (octavo_n5.py and
aead_ref_n5.py) against the committed N5 vectors.

The vectors were generated from these references (tools/gen_n5_vectors.py) and
the Rust crate reproduces them byte-for-byte; this file guards the Python side.
It is a correctness check, not a security proof.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import octavo_n5 as n5  # noqa: E402
import aead_ref_n5 as ref  # noqa: E402

PASSED = 0
FAILED = 0


def check(cond: bool, msg: str) -> None:
    global PASSED, FAILED
    if cond:
        PASSED += 1
    else:
        FAILED += 1
        print(f"FAIL: {msg}")


def unhex(s: str) -> bytes:
    return b"" if s in ("-", "") else bytes.fromhex(s)


def msg(n: int, salt: int) -> bytes:
    return bytes(((i * 31) ^ salt ^ (i >> 8)) & 0xFF for i in range(n))


def test_identifiers() -> None:
    check(n5.SPONGE_PREFIX == b"SN5C/", "sponge prefix is SN5C/")
    check(n5.FORMAT_BYTE == 0x25, "block format byte is 0x25")
    check(ref.PV_FORMAT == 0x2E and ref.PVS_FORMAT == 0x32, "mode ids 0x2E / 0x32")
    check(ref.OVERHEAD == 54, "0x2E overhead is 54 bytes")
    check(ref.SIZE_CODES == (32768, 65536, 131072, 262144), "0x32 size codes")
    check(len(set(n5.SM4_SBOX)) == 256, "SM4 S-box is a permutation")
    check(n5.SM4_SBOX[0] == 0xD6 and n5.SM4_SBOX[255] == 0x48, "SM4 S-box matches GB/T 32907 ends")
    check(all(n5.SM4_INV[n5.SM4_SBOX[x]] == x for x in range(256)), "SM4 inverse")


def test_linear_maps() -> None:
    for name, ok in n5.verify_linear_maps().items():
        check(ok, f"linear map check {name}")


def test_polyval() -> None:
    check(ref.selftest_polyval(), "RFC 8452 POLYVAL vector")


def test_block_vectors() -> None:
    d = json.loads((ROOT / "vectors" / "n5_block_vectors.json").read_text())
    check(d["prefix"] == "SN5C/" and d["format_byte"] == 0x25, "block vector header")
    check(len(d["vectors"]) == 6, "6 block vectors")
    for v in d["vectors"]:
        seed, nonce, pt, ct = (bytes.fromhex(v[k]) for k in ("seed", "nonce", "pt", "ct"))
        c = n5.Cipher(seed, nonce)
        check(c.encrypt_block(pt) == ct, f"block encrypt {v['name']}")
        check(c.decrypt_block(ct) == pt, f"block decrypt {v['name']}")


def test_aead_vectors() -> None:
    n = 0
    for line in (ROOT / "vectors" / "aead_n5_vectors.txt").read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        seed, nonce, ad, m, blob = (unhex(x) for x in line.split())
        a = ref.AeadPv(seed)
        check(blob[:6] == b"SN5C/\x2e", f"0x2E header line {n}")
        check(a.seal(nonce, ad, m) == blob, f"0x2E seal line {n}")
        check(a.open(ad, blob) == m, f"0x2E open line {n}")
        bad = bytearray(blob)
        bad[-1] ^= 1
        check(a.open(ad, bytes(bad)) is None, f"0x2E tamper rejected line {n}")
        n += 1
    check(n == 6, "6 AEAD vectors")


def test_stream_kats() -> None:
    lines = (ROOT / "vectors" / "aead_stream_n5_kats.txt").read_text().splitlines()
    seed = bytes.fromhex(next(l for l in lines if l.startswith("# seed "))[7:].strip())
    a = ref.AeadStream(seed)
    n = 0
    for line in lines:
        if not line.strip() or line.startswith("#"):
            continue
        code, ln, salt, ad, nonce, blen, digest = line.split()
        blob = a.seal_with_code(unhex(nonce), unhex(ad), msg(int(ln), int(salt)), int(code))
        check(blob[:6] == b"SN5C/\x32", f"0x32 header line {n}")
        check(len(blob) == int(blen), f"0x32 length line {n}")
        check(hashlib.sha256(blob).hexdigest() == digest, f"0x32 digest line {n}")
        n += 1
    check(n == 6, "6 stream KATs")


def main() -> int:
    for t in (test_identifiers, test_linear_maps, test_polyval, test_block_vectors, test_aead_vectors, test_stream_kats):
        t()
    print(f"test_octavo_n5: {PASSED} passed, {FAILED} failed")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
