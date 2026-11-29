#!/usr/bin/env python3
"""Known-answer tests for the slow Python N4 block-function reference
and the 0x1C AEAD reference in tools/aead_ref_n4.py.

This is a correctness check against published vectors. It is not a
security proof, and the Python code is not for production use.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tools"))

import octavo_n4 as n4  # noqa: E402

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
    if s in ("-", ""):
        return b""
    return bytes.fromhex(s)


def test_identifiers() -> None:
    check(n4.SPONGE_PREFIX == b"SN4C/", "sponge prefix")
    check(n4.FORMAT_BYTE == 0x24, "format byte 0x24")
    check(n4.FIELD_POLY == 0x1F5, "field 0x1F5")
    check((n4.NF, n4.NB, n4.NR, n4.BLOCK_LEN, n4.SEED_LEN, n4.NONCE_LEN) == (16, 8, 16, 128, 128, 16), "sizes")


def test_linear_maps() -> None:
    out = n4.verify_linear_maps()
    for k, v in out.items():
        check(bool(v), f"linear map: {k}")


def test_block_kats() -> None:
    import json

    path = ROOT / "vectors" / "n4mix_vectors.json"
    data = json.loads(path.read_text())
    check(data.get("prefix") == "SN4C/", "n4mix prefix")
    check(int(data.get("format_byte")) == 0x24, "n4mix format_byte")
    vecs = data["vectors"]
    check(len(vecs) >= 5, f"n4mix vector count ({len(vecs)})")
    for v in vecs:
        seed, nonce = unhex(v["seed"]), unhex(v["nonce"])
        pt, ct = unhex(v["pt"]), unhex(v["ct"])
        got = n4.encrypt_block(seed, nonce, pt)
        check(got == ct, f"block encrypt {v['name']}")
        back = n4.decrypt_block(seed, nonce, ct)
        check(back == pt, f"block decrypt {v['name']}")


def test_aead_0x1c_kats() -> None:
    import aead_ref_n4 as ref  # type: ignore

    path = ROOT / "vectors" / "aead_n4mix_vectors.txt"
    n = 0
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        seed_h, nonce_h, ad_h, msg_h, blob_h = line.split()
        seed, nonce, ad, msg, blob = map(unhex, (seed_h, nonce_h, ad_h, msg_h, blob_h))
        a = ref.Aead(seed)
        got = a.seal(nonce, ad, msg)
        check(got == blob, f"0x1C seal vector {n} (msg len {len(msg)})")
        check(got[:5] == b"SN4C/" and got[5] == 0x1C, f"0x1C prefix vector {n}")
        n += 1
    check(n == 6, f"0x1C vector count ({n})")


def test_python_does_not_claim_other_aeads() -> None:
    check(not hasattr(n4, "seal") and not hasattr(n4, "Aead"), "block ref does not claim AEAD seal")
    # 0x1E and 0x22 are covered by the Rust KATs (n4_aead_kat / n4_seg22_kat).
    # This file records that the Python block reference does not implement them.
    check(True, "0x1E/0x22 noted as Rust-only in this reference")


def main() -> int:
    print("test_octavo_n4.py — slow Python reference only")
    print("Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.")
    t0 = time.time()
    test_identifiers()
    test_linear_maps()
    test_block_kats()
    test_aead_0x1c_kats()
    test_python_does_not_claim_other_aeads()
    dt = time.time() - t0
    print(f"passed {PASSED}, failed {FAILED}, {dt:.1f}s")
    if FAILED:
        print("FAILED")
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
