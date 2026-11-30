#!/usr/bin/env python3
"""N4 tie-layer (prefix SN4C/, format 0x24) block vectors from the Python reference python/octavo_n4.py.
Same names/seeds/nonces/pts as ctkey1_vectors.json; new ciphertexts.
Homemade; for real secrets use AES-GCM-SIV, age, or libsodium."""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
import octavo_n4 as n4
assert n4.FORMAT_BYTE == 0x24 and n4.SPONGE_PREFIX == b"SN4C/"
old = json.load(open(ROOT / "vectors/ctkey1_vectors.json"))
n3v = {v["name"]: v["ct"] for v in json.load(open(ROOT / "vectors/fix1_vectors.json"))["vectors"]}
out = {"draft": "n4-tie", "format_byte": 0x24, "prefix": "SN4C/", "vectors": []}
for v in old["vectors"]:
    seed, nonce, pt = (bytes.fromhex(v[k]) for k in ("seed", "nonce", "pt"))
    ct = n4.encrypt_block(seed, nonce, pt)
    assert n4.decrypt_block(seed, nonce, ct) == pt
    assert ct.hex() != n3v.get(v["name"])
    out["vectors"].append({"name": v["name"], "seed": v["seed"], "nonce": v["nonce"], "pt": v["pt"], "ct": ct.hex()})
    print(v["name"], ct.hex()[:32], flush=True)
json.dump(out, open(ROOT / "vectors/n4mix_vectors.json", "w"), indent=2)
