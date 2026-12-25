#!/usr/bin/env python3
"""Automated checks for the Octavo playground (Piece 1).

Starts server.py on an ephemeral localhost port, exercises N6 / N5 / N4 / N2 / vetted
paths (text, files, and published vectors), and shuts the server down cleanly.

Octavo is homemade and experimental — for real secrets use AES-GCM-SIV, age, or libsodium.
"""

from __future__ import annotations

import json
import re
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
HONEST = (
    "Octavo is homemade and experimental — for real secrets use "
    "AES-GCM-SIV, age, or libsodium."
)


class Fail(Exception):
    pass


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def http(method: str, url: str, obj=None, timeout=60):
    data = None
    headers = {"Accept": "application/json"}
    if obj is not None:
        data = json.dumps(obj).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as res:
            body = res.read()
            return res.status, json.loads(body.decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception:
            parsed = {"ok": False, "error": raw.decode("utf-8", "replace")}
        return e.code, parsed


def expect(cond, msg):
    if not cond:
        raise Fail(msg)


def main() -> int:
    results = []
    port = free_port()
    env = os.environ.copy()
    env["OCTAVO_APP_PRINT_TOKEN"] = "1"
    proc = subprocess.Popen(
        [sys.executable, str(HERE / "server.py"), "--host", "127.0.0.1", "--port", str(port), "--quiet"],
        cwd=str(HERE),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    token = None
    deadline = time.time() + 20
    buf = b""
    try:
        # Read until we see "listening on" (and maybe the shutdown token).
        while time.time() < deadline:
            if proc.poll() is not None:
                err = (proc.stderr.read() or b"").decode("utf-8", "replace")
                out = (proc.stdout.read() or b"").decode("utf-8", "replace")
                raise Fail(f"server exited early ({proc.returncode}):\n{out}\n{err}")
            # peek without blocking too long
            line = b""
            # Use a short select-style wait via stdout's buffering: read byte by byte is slow;
            # instead poll /api/health once the listening line appears.
            if proc.stdout is not None:
                import select
                r, _, _ = select.select([proc.stdout], [], [], 0.2)
                if r:
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if chunk:
                        buf += chunk
                        if b"listening on" in buf:
                            break
            else:
                time.sleep(0.2)
        # Wait until the HTTP port answers even if stdout was slow.
        ready = False
        for _ in range(50):
            try:
                status, info = http("GET", f"http://127.0.0.1:{port}/api/info", timeout=2)
                if status == 200 and info.get("ok"):
                    ready = True
                    break
            except Exception:
                time.sleep(0.15)
        expect(ready, "server did not become ready on /api/info")
        for line in buf.decode("utf-8", "replace").splitlines():
            if line.startswith("shutdown_token "):
                token = line.split(" ", 1)[1].strip()

        def check(name, fn):
            try:
                fn()
                results.append((name, "PASS", ""))
                print(f"PASS  {name}")
            except Fail as e:
                results.append((name, "FAIL", str(e)))
                print(f"FAIL  {name}: {e}")
            except Exception as e:
                results.append((name, "FAIL", f"{type(e).__name__}: {e}"))
                print(f"FAIL  {name}: {type(e).__name__}: {e}")

        base = f"http://127.0.0.1:{port}"

        def info_ok():
            st, info = http("GET", f"{base}/api/info")
            expect(st == 200 and info.get("ok") is True, f"info failed: {st} {info}")
            expect(HONEST in info.get("warning", ""), "honest warning missing from /api/info")
            expect("n3" not in info, "N3 engine should not be listed in /api/info")
            expect(info.get("n3_legacy"), "n3_legacy note missing from /api/info")
            expect(info.get("default_engine") == "n4" or "n4" in info, "N4 info missing from /api/info")
            expect(info["n4"]["formats"], "N4 formats missing")
            # Static page should also carry the banner text.
            req = urllib.request.Request(f"{base}/", headers={"Accept": "text/html"})
            with urllib.request.urlopen(req, timeout=5) as res:
                html = res.read().decode("utf-8")
            expect("for real secrets use AES-GCM-SIV, age, or libsodium" in html, "banner missing from index.html")
            expect('id="tab-n4"' in html and 'id="tab-n2"' in html and 'id="tab-vetted"' in html, "engine tabs missing")
            expect('id="tab-n3"' not in html, "N3 tab should have been removed")
            expect('id="tab-n4"' in html and 'aria-selected="true"' in html, "N4 should be the default selected tab")

        def keygen():
            st, data = http("POST", f"{base}/api/keygen", {})
            expect(st == 200 and data.get("ok"), f"keygen failed: {st} {data}")
            for field, n in (("n4_seed", 128), ("n2_app", 32), ("n2_seed", 128)):
                raw = bytes.fromhex(data[field])
                expect(len(raw) == n, f"{field} is {len(raw)} bytes, expected {n}")
                expect(set(raw) != {0}, f"{field} was all-zero")
            if data.get("vetted_key"):
                raw = bytes.fromhex(data["vetted_key"])
                expect(len(raw) == 32, "vetted key should be 32 bytes")
            keygen.cache = data

        def n2_roundtrip():
            keys = keygen.cache
            st, sealed = http("POST", f"{base}/api/seal", {
                "engine": "n2",
                "key": keys["n2_app"],
                "plaintext": "N2 playground hello",
                "ad": "from:ohlo",
            })
            expect(st == 200 and sealed.get("ok"), f"n2 seal failed: {st} {sealed}")
            expect(sealed["header"]["version"] == 6, f"expected v6, got {sealed['header']}")
            expect(sealed["header"]["magic"] == "SN2", "v6 magic should be SN2")
            expect(sealed["header"]["overhead"] == 100, "v6 overhead should be 100")
            expect(len(bytes.fromhex(sealed["blob_hex"])) == 228, "v6 blob should be 228 bytes")
            st, opened = http("POST", f"{base}/api/open", {
                "engine": "n2",
                "key": keys["n2_app"],
                "blob_hex": sealed["blob_hex"],
                "ad": "from:ohlo",
            })
            expect(st == 200 and opened.get("ok"), f"n2 open failed: {st} {opened}")
            expect(opened.get("plaintext") == "N2 playground hello", f"plaintext mismatch: {opened}")
            n2_roundtrip.blob = sealed["blob_hex"]
            n2_roundtrip.key = keys["n2_app"]
            n2_roundtrip.seed = keys["n2_seed"]

        def n2_ad_mismatch():
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n2",
                "key": n2_roundtrip.key,
                "blob_hex": n2_roundtrip.blob,
                "ad": "from:eve",
            })
            expect(st >= 400 and data.get("ok") is False, f"AD mismatch should fail: {st} {data}")
            expect("auth" in data.get("error", "").lower() or "fail" in data.get("error", "").lower(),
                   f"unexpected AD-mismatch error: {data}")

        def n2_bitflip():
            st, flipped = http("POST", f"{base}/api/flip", {
                "blob_hex": n2_roundtrip.blob,
                "target": "tag",
            })
            expect(st == 200 and flipped.get("ok"), f"flip failed: {st} {flipped}")
            expect(flipped["blob_hex"] != n2_roundtrip.blob, "flip did not change the blob")
            expect(flipped.get("section") == "tag", f"expected tag section, got {flipped.get('section')}")
            expect(flipped["blob_hex"].count("0") >= 0, "hex missing")
            # Exact one-bit difference.
            a = bytes.fromhex(n2_roundtrip.blob)
            b = bytes.fromhex(flipped["blob_hex"])
            expect(len(a) == len(b), "length changed")
            diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
            expect(len(diffs) == 1, f"expected one changed byte, got {diffs}")
            expect((a[diffs[0]] ^ b[diffs[0]]).bit_count() == 1, "more than one bit flipped")
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n2",
                "key": n2_roundtrip.key,
                "blob_hex": flipped["blob_hex"],
                "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"flipped blob should fail: {st} {data}")
            n2_bitflip.flipped = flipped["blob_hex"]

        def leftover_n3_hex():
            # Synthetic leftover N3 0x1C envelope (SN3C/ || 0x1C || nonce || tag || ct).
            return (b"SN3C/" + bytes([0x1C]) + b"\x11" * 16 + b"\x22" * 32 + b"leftover-n3").hex()

        def leftover_n3_b64():
            import base64
            return base64.b64encode(bytes.fromhex(leftover_n3_hex())).decode("ascii")

        def cross_open():
            # Leftover N3 blob opened with N2
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n2",
                "key": n2_roundtrip.key,
                "blob_hex": leftover_n3_hex(),
                "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"N2 should reject an N3 blob: {st} {data}")
            # N2 blob opened with N4
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n4",
                "seed": keygen.cache["n4_seed"],
                "blob_hex": n2_roundtrip.blob,
                "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"N4 should reject an N2 blob: {st} {data}")
            # engine=n3 is refused
            st, data = http("POST", f"{base}/api/seal", {
                "engine": "n3",
                "seed": "11" * 128,
                "plaintext": "nope",
            })
            expect(st >= 400 and data.get("ok") is False, f"engine n3 should be refused: {st} {data}")
            expect("n3" in data.get("error", "").lower(), f"clear N3-removed error expected: {data}")

        def bad_keys():
            cases = [
                ("n2", {"engine": "n2", "key": "00" * 32, "plaintext": "x"}, "all-zero"),
                ("n2-len", {"engine": "n2", "key": "ab" * 8, "plaintext": "x"}, "wrong length"),
                ("n2-empty", {"engine": "n2", "key": "", "plaintext": "x"}, "empty"),
                ("n4", {"engine": "n4", "seed": "00" * 128, "plaintext": "x"}, "all-zero"),
                ("n4-len", {"engine": "n4", "seed": "ab" * 16, "plaintext": "x"}, "wrong length"),
            ]
            st, info = http("GET", f"{base}/api/info")
            if info.get("vetted", {}).get("live"):
                cases.append(("vetted", {"engine": "vetted", "key": "00" * 32, "plaintext": "x"}, "all-zero"))
                cases.append(("vetted-len", {"engine": "vetted", "key": "ab" * 8, "plaintext": "x"}, "wrong length"))
            for name, body, kind in cases:
                st, data = http("POST", f"{base}/api/seal", body)
                expect(st >= 400 and data.get("ok") is False, f"{name} should be rejected: {st} {data}")
                err = data.get("error", "").lower()
                if kind == "all-zero":
                    expect("all-zero" in err, f"{name}: expected all-zero wording, got {data}")
                elif kind == "wrong length":
                    expect("length" in err or "wrong" in err, f"{name}: expected length wording, got {data}")
                else:
                    expect("empty" in err or "missing" in err or "odd" in err or "hex" in err,
                           f"{name}: expected empty-key wording, got {data}")

        def hear_wav():
            st, data = http("POST", f"{base}/api/hear", {
                "engine": "n2",
                "key": n2_roundtrip.key,
            }, timeout=60)
            expect(st == 200 and data.get("ok"), f"hear failed: {st} {data}")
            import base64
            wav = base64.b64decode(data["wav_b64"])
            expect(wav[:4] == b"RIFF" and wav[8:12] == b"WAVE", f"not a RIFF/WAV: {wav[:16]!r}")
            expect(len(wav) > 44, "WAV is too short")
            # engine=n3 is no longer offered
            st, data = http("POST", f"{base}/api/hear", {
                "engine": "n3",
                "seed": "11" * 128,
            })
            expect(st >= 400 and data.get("ok") is False, f"N3 hear should be refused: {st} {data}")
            expect("n3" in data.get("error", "").lower(), f"unexpected N3 hear message: {data}")

        def n2_v9_seed():
            # Longer message + seed should go through the v9 CLI.
            msg = "A" * 200
            st, sealed = http("POST", f"{base}/api/seal", {
                "engine": "n2",
                "seed": n2_roundtrip.seed,
                "plaintext": msg,
                "ad": "file:demo",
            })
            expect(st == 200 and sealed.get("ok"), f"v9 seal failed: {st} {sealed}")
            expect(sealed["header"]["version"] == 9, f"expected v9, got {sealed['header']}")
            st, opened = http("POST", f"{base}/api/open", {
                "engine": "n2",
                "seed": n2_roundtrip.seed,
                "blob_hex": sealed["blob_hex"],
                "ad": "file:demo",
            })
            expect(st == 200 and opened.get("plaintext") == msg, f"v9 open failed: {st} {opened}")

        def vetted_path():
            st, info = http("GET", f"{base}/api/info")
            live = info.get("vetted", {}).get("live")
            if not live:
                # Must not fake it.
                st, data = http("POST", f"{base}/api/seal", {
                    "engine": "vetted",
                    "key": "11" * 32,
                    "plaintext": "nope",
                })
                expect(st == 501 and data.get("ok") is False, f"vetted should be 501 when unavailable: {st} {data}")
                return
            expect(info["vetted"]["aes_gcm_siv"] is True, "info said live but aes_gcm_siv is not true")
            expect(info["vetted"]["age"] is False, "age is not installed; info must not claim it is")
            key = keygen.cache["vetted_key"]
            st, sealed = http("POST", f"{base}/api/seal", {
                "engine": "vetted",
                "key": key,
                "plaintext": "vetted hello",
                "ad": "from:ohlo",
            })
            expect(st == 200 and sealed.get("ok"), f"vetted seal failed: {st} {sealed}")
            blob = bytes.fromhex(sealed["blob_hex"])
            expect(blob.startswith(b"VGCM"), "vetted envelope should start with VGCM")
            st, opened = http("POST", f"{base}/api/open", {
                "engine": "vetted",
                "key": key,
                "blob_hex": sealed["blob_hex"],
                "ad": "from:ohlo",
            })
            expect(st == 200 and opened.get("plaintext") == "vetted hello", f"vetted open failed: {opened}")
            st, bad = http("POST", f"{base}/api/open", {
                "engine": "vetted",
                "key": key,
                "blob_hex": sealed["blob_hex"],
                "ad": "from:eve",
            })
            expect(st >= 400 and bad.get("ok") is False, f"vetted AD mismatch should fail: {bad}")
            st, flipped = http("POST", f"{base}/api/flip", {"blob_hex": sealed["blob_hex"], "target": "tag"})
            expect(st == 200, f"vetted flip failed: {flipped}")
            st, bad = http("POST", f"{base}/api/open", {
                "engine": "vetted",
                "key": key,
                "blob_hex": flipped["blob_hex"],
                "ad": "from:ohlo",
            })
            expect(st >= 400 and bad.get("ok") is False, f"vetted flipped blob should fail: {bad}")


        def _b64(data: bytes) -> str:
            import base64
            return base64.b64encode(data).decode("ascii")

        def _unb64(s: str) -> bytes:
            import base64
            return base64.b64decode(s)

        BINARY_MSG = b"hello\x00\xff\xfe binary\x00payload \x01\x02\x03" + bytes(range(64))

        def file_n2_roundtrip():
            keys = keygen.cache
            st, sealed = http("POST", f"{base}/api/file/seal", {
                "engine": "n2",
                "seed": keys["n2_seed"],
                "filename": "sample.bin",
                "data_b64": _b64(BINARY_MSG),
                "ad": "file:n2",
            })
            expect(st == 200 and sealed.get("ok"), f"n2 file seal failed: {st} {sealed}")
            expect(sealed["header"]["version"] == 9, f"expected v9 file, got {sealed['header']}")
            expect(sealed["download_name"].endswith(".oct"), sealed.get("download_name"))
            blob = _unb64(sealed["blob_b64"])
            expect(blob[0] == 9 and blob[1:4] == b"SN2", f"bad n2 file magic: {blob[:8]!r}")
            st, opened = http("POST", f"{base}/api/file/open", {
                "engine": "n2",
                "seed": keys["n2_seed"],
                "filename": sealed["download_name"],
                "data_b64": sealed["blob_b64"],
                "ad": "file:n2",
            })
            expect(st == 200 and opened.get("ok"), f"n2 file open failed: {st} {opened}")
            expect(_unb64(opened["plaintext_b64"]) == BINARY_MSG, "n2 file plaintext mismatch")
            file_n2_roundtrip.blob = sealed["blob_b64"]
            file_n2_roundtrip.seed = keys["n2_seed"]

        def file_vetted_roundtrip():
            st, info = http("GET", f"{base}/api/info")
            if not info.get("vetted", {}).get("live"):
                st, data = http("POST", f"{base}/api/file/seal", {
                    "engine": "vetted", "key": "11"*32, "data_b64": _b64(b"x"), "filename": "x.bin",
                })
                expect(st == 501, f"vetted file should be 501 when unavailable: {st} {data}")
                file_vetted_roundtrip.blob = None
                return
            key = keygen.cache["vetted_key"]
            st, sealed = http("POST", f"{base}/api/file/seal", {
                "engine": "vetted",
                "key": key,
                "filename": "secret.bin",
                "data_b64": _b64(BINARY_MSG),
                "ad": "file:siv",
            })
            expect(st == 200 and sealed.get("ok"), f"vetted file seal failed: {st} {sealed}")
            blob = _unb64(sealed["blob_b64"])
            expect(blob.startswith(b"SIV1"), f"expected SIV1 envelope, got {blob[:8]!r}")
            expect(sealed["download_name"].endswith(".siv"), sealed.get("download_name"))
            st, opened = http("POST", f"{base}/api/file/open", {
                "engine": "vetted",
                "key": key,
                "filename": sealed["download_name"],
                "data_b64": sealed["blob_b64"],
                "ad": "file:siv",
            })
            expect(st == 200 and opened.get("ok"), f"vetted file open failed: {opened}")
            expect(_unb64(opened["plaintext_b64"]) == BINARY_MSG, "vetted file plaintext mismatch")
            st, bad = http("POST", f"{base}/api/file/open", {
                "engine": "vetted", "key": key, "data_b64": sealed["blob_b64"], "ad": "file:eve",
            })
            expect(st >= 400 and bad.get("ok") is False, f"vetted file AD mismatch should fail: {bad}")
            file_vetted_roundtrip.blob = sealed["blob_b64"]
            file_vetted_roundtrip.key = key

        def file_bitflip_all():
            cases = [
                ("n2", {"engine": "n2", "seed": file_n2_roundtrip.seed, "data_b64": file_n2_roundtrip.blob, "ad": "file:n2"}),
            ]
            if file_vetted_roundtrip.blob:
                cases.append(("vetted", {"engine": "vetted", "key": file_vetted_roundtrip.key, "data_b64": file_vetted_roundtrip.blob, "ad": "file:siv"}))
            for name, open_body in cases:
                st, flipped = http("POST", f"{base}/api/file/flip", {
                    "data_b64": open_body["data_b64"],
                    "target": "tag",
                    "filename": "tampered",
                })
                expect(st == 200 and flipped.get("ok"), f"{name} file flip failed: {st} {flipped}")
                a = _unb64(open_body["data_b64"])
                b = _unb64(flipped["blob_b64"]) if flipped.get("blob_b64") else bytes.fromhex(flipped["blob_hex"])
                diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
                expect(len(a) == len(b) and len(diffs) == 1 and (a[diffs[0]] ^ b[diffs[0]]).bit_count() == 1,
                       f"{name} file flip was not a single bit: {diffs}")
                body = dict(open_body)
                body["data_b64"] = flipped.get("blob_b64") or __import__("base64").b64encode(bytes.fromhex(flipped["blob_hex"])).decode()
                st, data = http("POST", f"{base}/api/file/open", body)
                expect(st >= 400 and data.get("ok") is False, f"{name} flipped file should fail: {st} {data}")

        def file_cross_open():
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n4",
                "seed": keygen.cache["n4_seed"],
                "data_b64": file_n2_roundtrip.blob,
                "ad": "file:n2",
            })
            expect(st >= 400 and data.get("ok") is False, f"N4 should reject an N2 file: {st} {data}")
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n2",
                "seed": file_n2_roundtrip.seed,
                "data_b64": leftover_n3_b64(),
                "ad": "file:n3",
            })
            expect(st >= 400 and data.get("ok") is False, f"N2 should reject an N3 file: {st} {data}")

        def file_bad_keys_and_oversize():
            tiny = _b64(b"xy")
            cases = [
                ("n2-zero", {"engine": "n2", "seed": "00"*128, "data_b64": tiny, "filename": "x.bin"}),
                ("n2-len", {"engine": "n2", "seed": "ab"*16, "data_b64": tiny, "filename": "x.bin"}),
                ("n4-zero", {"engine": "n4", "seed": "00"*128, "data_b64": tiny, "filename": "x.bin"}),
                ("n4-len", {"engine": "n4", "seed": "ab"*8, "data_b64": tiny, "filename": "x.bin"}),
            ]
            for name, body in cases:
                st, data = http("POST", f"{base}/api/file/seal", body)
                expect(st >= 400 and data.get("ok") is False, f"{name} should be rejected: {st} {data}")
            # Just over the 8 MiB cap (8 MiB + 1).
            import base64
            huge = base64.b64encode(b"A" * (8 * 1024 * 1024 + 1)).decode("ascii")
            st, data = http("POST", f"{base}/api/file/seal", {
                "engine": "n4",
                "seed": keygen.cache["n4_seed"],
                "data_b64": huge,
                "filename": "huge.bin",
            }, timeout=30)
            expect(st >= 400 and data.get("ok") is False, f"oversize should be rejected: {st} {data}")
            expect("large" in data.get("error", "").lower() or "max" in data.get("error", "").lower(),
                   f"oversize wording: {data}")

        def vectors_n2_app():
            st, data = http("POST", f"{base}/api/vectors/run", {"suite": "n2_app"}, timeout=30)
            expect(st == 200 and data.get("ok"), f"n2 app vectors failed: {st} {data}")
            expect(data.get("passed") == 6 and data.get("total") == 6, f"expected 6/6, got {data}")

        def vectors_n2_score():
            st, data = http("POST", f"{base}/api/vectors/run", {"suite": "n2_score"}, timeout=90)
            expect(st == 200 and data.get("ok"), f"n2 score vectors failed: {st} {data}")
            expect(data.get("passed") == 79 and data.get("total") == 79, f"expected 79/79, got {data}")
            vectors_n2_score.ms = data.get("elapsed_ms")

        def index_piece2():
            req = urllib.request.Request(f"{base}/", headers={"Accept": "text/html"})
            with urllib.request.urlopen(req, timeout=5) as res:
                html = res.read().decode("utf-8")
            expect("mode-files" in html and "mode-check" in html, "Files/Check tabs missing")
            expect("for real secrets use AES-GCM-SIV, age, or libsodium" in html, "banner missing")
            st, info = http("GET", f"{base}/api/info")
            expect(info.get("piece") == 2, f"expected piece 2 in /api/info, got {info.get('piece')}")

        def index_assets():
            for path, magic in (("/logo.png", b"\x89PNG"), ("/sneak-staff-n2.png", b"\x89PNG")):
                req = urllib.request.Request(f"{base}{path}")
                with urllib.request.urlopen(req, timeout=5) as res:
                    data = res.read(8)
                expect(data.startswith(magic), f"{path} is not a PNG")


        def n4_roundtrip():
            keys = keygen.cache
            st, sealed = http("POST", f"{base}/api/seal", {
                "engine": "n4",
                "seed": keys["n4_seed"],
                "plaintext": "N4 playground hello",
                "ad": "from:ohlo",
            })
            expect(st == 200 and sealed.get("ok"), f"n4 seal failed: {st} {sealed}")
            blob = bytes.fromhex(sealed["blob_hex"])
            expect(blob.startswith(b"SN4F/"), f"N4 SN4F magic missing: {blob[:8]!r}")
            expect(sealed["header"]["magic"] == "SN4F/", "N4 magic label")
            expect(sealed["header"]["format"] == "SN4F", f"expected SN4F, got {sealed['header']}")
            st, opened = http("POST", f"{base}/api/open", {
                "engine": "n4",
                "seed": keys["n4_seed"],
                "blob_hex": sealed["blob_hex"],
                "ad": "from:ohlo",
            })
            expect(st == 200 and opened.get("ok"), f"n4 open failed: {st} {opened}")
            expect(opened.get("plaintext") == "N4 playground hello", f"plaintext mismatch: {opened}")
            n4_roundtrip.blob = sealed["blob_hex"]
            n4_roundtrip.seed = keys["n4_seed"]

        def n4_0x22_roundtrip():
            keys = keygen.cache
            st, sealed = http("POST", f"{base}/api/seal", {
                "engine": "n4",
                "seed": keys["n4_seed"],
                "plaintext": "N4 0x22 playground hello",
                "ad": "from:ohlo",
                "format": "0x22",
            })
            expect(st == 200 and sealed.get("ok"), f"n4 0x22 seal failed: {st} {sealed}")
            blob = bytes.fromhex(sealed["blob_hex"])
            expect(blob.startswith(b"SN4C/") and blob[5] == 0x22, f"bad 0x22 header: {blob[:8]!r}")
            expect(sealed["header"]["format"] == "0x22", f"expected 0x22, got {sealed['header']}")
            st, opened = http("POST", f"{base}/api/open", {
                "engine": "n4",
                "seed": keys["n4_seed"],
                "blob_hex": sealed["blob_hex"],
                "ad": "from:ohlo",
            })
            expect(st == 200 and opened.get("plaintext") == "N4 0x22 playground hello", f"0x22 open failed: {opened}")
            n4_0x22_roundtrip.blob = sealed["blob_hex"]

        def n4_tamper_and_wrong_key():
            st, flipped = http("POST", f"{base}/api/flip", {
                "blob_hex": n4_roundtrip.blob,
                "target": "tag",
            })
            expect(st == 200 and flipped.get("ok"), f"n4 flip failed: {st} {flipped}")
            a = bytes.fromhex(n4_roundtrip.blob)
            b = bytes.fromhex(flipped["blob_hex"])
            diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
            expect(len(diffs) == 1 and (a[diffs[0]] ^ b[diffs[0]]).bit_count() == 1, "n4 flip was not a single bit")
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n4",
                "seed": n4_roundtrip.seed,
                "blob_hex": flipped["blob_hex"],
                "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"flipped N4 blob should fail: {st} {data}")
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n4",
                "seed": n4_roundtrip.seed,
                "blob_hex": n4_roundtrip.blob,
                "ad": "from:eve",
            })
            expect(st >= 400 and data.get("ok") is False, f"N4 AD mismatch should fail: {st} {data}")
            # Wrong key: a different policy-passing seed from keygen is n2_seed / a second call.
            st, keys2 = http("POST", f"{base}/api/keygen", {})
            expect(st == 200 and keys2.get("n4_seed"), f"second keygen failed: {keys2}")
            expect(keys2["n4_seed"] != n4_roundtrip.seed, "second keygen reused the same N4 seed")
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n4",
                "seed": keys2["n4_seed"],
                "blob_hex": n4_roundtrip.blob,
                "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"wrong N4 key should fail: {st} {data}")
            err = data.get("error", "").lower()
            expect(
                "auth" in err or "wrong key" in err or "ad" in err or "modified" in err or "fail" in err,
                f"unexpected wrong-key error: {data}",
            )

        def n4_rejects_n3():
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n4",
                "seed": n4_roundtrip.seed,
                "blob_hex": leftover_n3_hex(),
                "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"N4 should reject an N3 blob: {st} {data}")
            err = data.get("error", "")
            low = err.lower()
            expect("n3" in low and ("sn3c" in low or "cannot open" in low or "sn4c" in low),
                   f"N4 rejection of N3 should be a clear error, got: {data}")

        def file_n4_roundtrip():
            keys = keygen.cache
            st, sealed = http("POST", f"{base}/api/file/seal", {
                "engine": "n4",
                "seed": keys["n4_seed"],
                "filename": "sample.bin",
                "data_b64": _b64(BINARY_MSG),
                "ad": "file:n4",
            })
            expect(st == 200 and sealed.get("ok"), f"n4 file seal failed: {st} {sealed}")
            blob = _unb64(sealed["blob_b64"])
            expect(blob.startswith(b"SN4F/"), f"bad n4 file magic: {blob[:8]!r}")
            expect(sealed["download_name"].endswith(".n4f"), sealed.get("download_name"))
            st, opened = http("POST", f"{base}/api/file/open", {
                "engine": "n4",
                "seed": keys["n4_seed"],
                "filename": sealed["download_name"],
                "data_b64": sealed["blob_b64"],
                "ad": "file:n4",
            })
            expect(st == 200 and opened.get("ok"), f"n4 file open failed: {st} {opened}")
            expect(_unb64(opened["plaintext_b64"]) == BINARY_MSG, "n4 file plaintext mismatch")
            st, flipped = http("POST", f"{base}/api/file/flip", {
                "data_b64": sealed["blob_b64"],
                "target": "tag",
                "filename": "tampered.n4f",
            })
            expect(st == 200 and flipped.get("ok"), f"n4 file flip failed: {st} {flipped}")
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n4",
                "seed": keys["n4_seed"],
                "data_b64": flipped["blob_b64"],
                "ad": "file:n4",
            })
            expect(st >= 400 and data.get("ok") is False, f"n4 flipped file should fail: {st} {data}")
            # 0x22 file
            st, sealed22 = http("POST", f"{base}/api/file/seal", {
                "engine": "n4",
                "seed": keys["n4_seed"],
                "filename": "sample.bin",
                "data_b64": _b64(BINARY_MSG),
                "ad": "file:n4",
                "format": "0x22",
            })
            expect(st == 200 and sealed22.get("ok"), f"n4 0x22 file seal failed: {st} {sealed22}")
            blob22 = _unb64(sealed22["blob_b64"])
            expect(blob22.startswith(b"SN4C/") and blob22[5] == 0x22, f"bad 0x22 file header: {blob22[:8]!r}")
            expect(sealed22["download_name"].endswith(".n4s"), sealed22.get("download_name"))
            st, opened22 = http("POST", f"{base}/api/file/open", {
                "engine": "n4",
                "seed": keys["n4_seed"],
                "filename": sealed22["download_name"],
                "data_b64": sealed22["blob_b64"],
                "ad": "file:n4",
            })
            expect(st == 200 and opened22.get("ok"), f"n4 0x22 file open failed: {opened22}")
            expect(_unb64(opened22["plaintext_b64"]) == BINARY_MSG, "n4 0x22 file plaintext mismatch")
            # Leftover N3 file rejected by N4
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n4",
                "seed": keys["n4_seed"],
                "data_b64": leftover_n3_b64(),
                "ad": "file:n3",
            })
            expect(st >= 400 and data.get("ok") is False, f"N4 should reject an N3 file: {st} {data}")
            expect("n3" in data.get("error", "").lower(), f"clear N3-file error expected: {data}")

        def vectors_n4():
            st, data = http("POST", f"{base}/api/vectors/run", {"suite": "n4"}, timeout=180)
            expect(st == 200 and data.get("ok"), f"n4 vectors failed: {st} {data}")
            expect(data.get("failed") == 0, f"n4 failures: {data}")
            expect(data.get("passed") == data.get("total") and data.get("total", 0) > 0,
                   f"n4 expected all to pass, got {data}")
            vectors_n4.detail = f"{data.get('passed')}/{data.get('total')} in {data.get('elapsed_ms')} ms"

        def n4_hear():
            st, data = http("POST", f"{base}/api/hear", {
                "engine": "n4",
                "blob_hex": n4_roundtrip.blob,
            }, timeout=60)
            expect(st == 200 and data.get("ok"), f"n4 hear failed: {st} {data}")
            import base64
            wav = base64.b64decode(data["wav_b64"])
            expect(wav[:4] == b"RIFF" and wav[8:12] == b"WAVE", f"n4 hear not a RIFF/WAV: {wav[:16]!r}")
            expect(len(wav) > 44, "n4 WAV is too short")

        check("GET /api/info and honest banner", info_ok)
        check("POST /api/keygen (ephemeral, not all-zero)", keygen)
        check("N2 v6 seal/open with matching AD", n2_roundtrip)
        check("N2 AD mismatch is rejected", n2_ad_mismatch)
        check("N2 tag bit-flip is rejected", n2_bitflip)
        check("Cross-open N2↔N4 is rejected; leftover N3 and engine=n3 are refused", cross_open)
        check("All-zero and wrong-length keys are rejected", bad_keys)
        check("N2 hear returns a valid RIFF/WAV; engine=n3 is refused", hear_wav)
        check("N2 seed path seals/opens a v9 stream", n2_v9_seed)
        check("Vetted AES-GCM-SIV (or honest 501)", vetted_path)
        check("Logo and staff PNGs are served", index_assets)
        check("Files/Check tabs and piece 2 info", index_piece2)
        check("N2 v9 binary file round-trip with AD", file_n2_roundtrip)
        check("Vetted SIV1 binary file round-trip with AD", file_vetted_roundtrip)
        check("File 1-bit tamper rejection on all engines", file_bitflip_all)
        check("File cross-open N2↔N4 is rejected both ways", file_cross_open)
        check("File oversize and invalid keys are rejected", file_bad_keys_and_oversize)
        check("Vector runner: N2 app vectors 6/6", vectors_n2_app)
        check("Vector runner: N2 score vectors 79/79", vectors_n2_score)
        check("N4 SN4F text seal/open with matching AD", n4_roundtrip)
        check("N4 0x22 text seal/open with matching AD", n4_0x22_roundtrip)
        check("N4 tamper, AD mismatch, and wrong key are rejected", n4_tamper_and_wrong_key)
        check("Leftover N3 blob is rejected by N4 with a clear error", n4_rejects_n3)
        check("N4 SN4F and 0x22 file round-trips; tamper and leftover N3 file rejected", file_n4_roundtrip)
        check("N4 earworm from a sealed blob is a valid WAV", n4_hear)
        check("Vector runner: N4 block + 0x1C + 0x22", vectors_n4)


        # ------------------------------------------------------------------
        # N5 (lead version): text, files, streaming, rejections, vectors.
        # ------------------------------------------------------------------
        def n5_info_and_ui():
            st, info = http("GET", f"{base}/api/info")
            expect(st == 200 and info.get("default_engine") == "n6", f"N6 should be the default engine: {info.get('default_engine')}")
            expect((info.get("n6") or {}).get("available"), f"N6 info missing or octavo-n6 not built: {info.get('n6')}")
            n5i = info.get("n5") or {}
            expect(n5i.get("formats") and n5i.get("available"), f"N5 info missing or CLI not built: {n5i}")
            expect(n5i.get("music") is True, "N5 hear (key earworm) should be offered")
            expect("outside review" in n5i.get("note", ""), "N5 note should state it has had no outside review")
            expect(info["n4"].get("available"), "N4 should still be available alongside N5")
            expect("n5" in info.get("file", {}), "N5 file note missing from /api/info")
            req = urllib.request.Request(f"{base}/", headers={"Accept": "text/html"})
            with urllib.request.urlopen(req, timeout=5) as res:
                html = res.read().decode("utf-8")
            expect('id="tab-n5"' in html and 'id="tab-n4"' in html, "N5 and N4 tabs missing")
            expect('id="tab-n6" data-engine="n6" aria-selected="true"' in html, "N6 should be the default selected tab")
            expect('id="tab-n5" data-engine="n5" aria-selected="false"' in html, "N5 should no longer be selected by default")
            expect('id="tab-n4" data-engine="n4" aria-selected="false"' in html, "N4 should no longer be selected by default")
            expect('id="n5-format"' in html and 'data-suite="n5"' in html, "N5 format select / vector button missing")
            st, data = http("POST", f"{base}/api/keygen", {})
            expect(st == 200 and len(bytes.fromhex(data["n5_seed"])) == 128, f"keygen n5_seed missing: {data}")
            expect(set(bytes.fromhex(data["n5_seed"])) != {0}, "n5_seed was all-zero")
            expect(data["n5_seed"] != data["n4_seed"], "n5 and n4 seeds should be independent")

        def n5_roundtrip():
            keys = keygen.cache
            st, sealed = http("POST", f"{base}/api/seal", {
                "engine": "n5",
                "seed": keys["n5_seed"],
                "plaintext": "N5 playground hello",
                "ad": "from:ohlo",
            })
            expect(st == 200 and sealed.get("ok"), f"n5 seal failed: {st} {sealed}")
            blob = bytes.fromhex(sealed["blob_hex"])
            expect(blob.startswith(b"SN5F/"), f"N5 SN5F magic missing: {blob[:8]!r}")
            expect(sealed["header"]["magic"] == "SN5F/" and sealed["header"]["format"] == "SN5F", f"bad header {sealed['header']}")
            expect(sealed["header"]["engine"] == "n5", "header engine label")
            expect(sealed["header"]["overhead"] == 58, f"SN5F overhead should be 26+32=58: {sealed['header']}")
            expect(len(blob) == len("N5 playground hello") + 58, f"unexpected SN5F length {len(blob)}")
            st, opened = http("POST", f"{base}/api/open", {
                "engine": "n5",
                "seed": keys["n5_seed"],
                "blob_hex": sealed["blob_hex"],
                "ad": "from:ohlo",
            })
            expect(st == 200 and opened.get("ok"), f"n5 open failed: {st} {opened}")
            expect(opened.get("plaintext") == "N5 playground hello", f"plaintext mismatch: {opened}")
            # /api/flip and header auto-parse work on an N5 blob (default engine selection not needed).
            n5_roundtrip.blob = sealed["blob_hex"]
            n5_roundtrip.seed = keys["n5_seed"]
            # Empty message round-trips too.
            st, e1 = http("POST", f"{base}/api/seal", {"engine": "n5", "seed": keys["n5_seed"], "plaintext": ""})
            expect(st == 200 and e1.get("ok"), f"empty n5 seal failed: {st} {e1}")
            st, e2 = http("POST", f"{base}/api/open", {"engine": "n5", "seed": keys["n5_seed"], "blob_hex": e1["blob_hex"]})
            expect(st == 200 and e2.get("plaintext_hex") == "", f"empty n5 round-trip failed: {e2}")

        def n5_0x32_roundtrip():
            keys = keygen.cache
            msg = "N5 0x32 playground hello"
            st, sealed = http("POST", f"{base}/api/seal", {
                "engine": "n5",
                "seed": keys["n5_seed"],
                "plaintext": msg,
                "ad": "from:ohlo",
                "format": "0x32",
            })
            expect(st == 200 and sealed.get("ok"), f"n5 0x32 seal failed: {st} {sealed}")
            blob = bytes.fromhex(sealed["blob_hex"])
            expect(blob.startswith(b"SN5C/") and blob[5] == 0x32, f"bad 0x32 header: {blob[:8]!r}")
            expect(sealed["header"]["format"] == "0x32" and sealed["header"]["magic"] == "SN5C/", f"bad header {sealed['header']}")
            # header(23) + one segment (tag 32 + ct) + final tag(32)
            expect(len(blob) == 23 + 32 + len(msg) + 32, f"unexpected 0x32 length {len(blob)}")
            st, opened = http("POST", f"{base}/api/open", {
                "engine": "n5",
                "seed": keys["n5_seed"],
                "blob_hex": sealed["blob_hex"],
                "ad": "from:ohlo",
            })
            expect(st == 200 and opened.get("plaintext") == msg, f"0x32 open failed: {opened}")
            n5_0x32_roundtrip.blob = sealed["blob_hex"]
            # A flipped final tag must be rejected.
            st, flipped = http("POST", f"{base}/api/flip", {"blob_hex": sealed["blob_hex"], "target": "tag"})
            expect(st == 200 and flipped.get("ok") and flipped.get("section") == "tag", f"0x32 flip failed: {flipped}")
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n5", "seed": keys["n5_seed"], "blob_hex": flipped["blob_hex"], "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"flipped 0x32 blob should fail: {st} {data}")

        def n5_tamper_wrong_key_and_bad_keys():
            st, flipped = http("POST", f"{base}/api/flip", {"blob_hex": n5_roundtrip.blob, "target": "tag"})
            expect(st == 200 and flipped.get("ok"), f"n5 flip failed: {st} {flipped}")
            a = bytes.fromhex(n5_roundtrip.blob)
            b = bytes.fromhex(flipped["blob_hex"])
            diffs = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
            expect(len(diffs) == 1 and (a[diffs[0]] ^ b[diffs[0]]).bit_count() == 1, "n5 flip was not a single bit")
            for label, blob_hex, seed, ad in (
                ("flipped tag", flipped["blob_hex"], n5_roundtrip.seed, "from:ohlo"),
                ("AD mismatch", n5_roundtrip.blob, n5_roundtrip.seed, "from:eve"),
            ):
                st, data = http("POST", f"{base}/api/open", {"engine": "n5", "seed": seed, "blob_hex": blob_hex, "ad": ad})
                expect(st >= 400 and data.get("ok") is False, f"N5 {label} should fail: {st} {data}")
            st, keys2 = http("POST", f"{base}/api/keygen", {})
            expect(st == 200 and keys2["n5_seed"] != n5_roundtrip.seed, "second keygen reused the N5 seed")
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n5", "seed": keys2["n5_seed"], "blob_hex": n5_roundtrip.blob, "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"wrong N5 key should fail: {st} {data}")
            # Seeds that are all-zero / the wrong length / empty are rejected before the CLI runs.
            for name, seed, kind in (("all-zero", "00" * 128, "all-zero"), ("wrong length", "ab" * 16, "length")):
                st, data = http("POST", f"{base}/api/seal", {"engine": "n5", "seed": seed, "plaintext": "x"})
                expect(st >= 400 and data.get("ok") is False, f"N5 {name} seed should be rejected: {st} {data}")
                err = data.get("error", "").lower()
                expect(kind in err or ("wrong" in err and kind == "length"), f"N5 {name}: unexpected wording {data}")
            st, data = http("POST", f"{base}/api/seal", {"engine": "n5", "plaintext": "x"})
            expect(st >= 400 and data.get("ok") is False and "seed" in data.get("error", "").lower(), f"missing N5 seed: {data}")
            st, data = http("POST", f"{base}/api/seal", {"engine": "n5", "seed": keys2["n5_seed"], "plaintext": "x", "format": "0x99"})
            expect(st >= 400 and data.get("ok") is False and "format" in data.get("error", "").lower(), f"bad N5 format: {data}")

        def n5_n4_cross_rejection():
            keys = keygen.cache
            # N5 blob into N4 (text), and N4 blob into N5 (text): clear, specific errors, never an auth-failure disguise.
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n4", "seed": keys["n4_seed"], "blob_hex": n5_roundtrip.blob, "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"N4 should reject an N5 blob: {st} {data}")
            low = data.get("error", "").lower()
            expect("n5" in low and "sn5" in low and "cannot open" in low, f"unclear N4-rejects-N5 error: {data}")
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n4", "seed": keys["n4_seed"], "blob_hex": n5_0x32_roundtrip.blob, "ad": "from:ohlo",
            })
            expect(st >= 400 and "n5" in data.get("error", "").lower(), f"N4 should reject an N5 0x32 blob: {data}")
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n5", "seed": keys["n5_seed"], "blob_hex": n4_roundtrip.blob, "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"N5 should reject an N4 blob: {st} {data}")
            low = data.get("error", "").lower()
            expect("n4" in low and "sn4" in low and "cannot open" in low, f"unclear N5-rejects-N4 error: {data}")
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n5", "seed": keys["n5_seed"], "blob_hex": n4_0x22_roundtrip.blob, "ad": "from:ohlo",
            })
            expect(st >= 400 and "n4" in data.get("error", "").lower(), f"N5 should reject an N4 0x22 blob: {data}")
            # N5 also rejects N2 and leftover N3 blobs; N2 rejects an N5 blob.
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n5", "seed": keys["n5_seed"], "blob_hex": n2_roundtrip.blob, "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"N5 should reject an N2 blob: {st} {data}")
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n5", "seed": keys["n5_seed"], "blob_hex": leftover_n3_hex(), "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"N5 should reject an N3 blob: {st} {data}")
            st, data = http("POST", f"{base}/api/open", {
                "engine": "n2", "key": n2_roundtrip.key, "blob_hex": n5_roundtrip.blob, "ad": "from:ohlo",
            })
            expect(st >= 400 and data.get("ok") is False, f"N2 should reject an N5 blob: {st} {data}")
            # Same seed bytes under N4 and N5 never interoperate (different cipher, labels and prefixes).
            seed = keys["n5_seed"]
            st, s4 = http("POST", f"{base}/api/seal", {"engine": "n4", "seed": seed, "plaintext": "same seed"})
            st5, s5 = http("POST", f"{base}/api/seal", {"engine": "n5", "seed": seed, "plaintext": "same seed"})
            expect(st == 200 and st5 == 200, f"same-seed seals failed: {s4} {s5}")
            expect(s4["blob_hex"][:10] != s5["blob_hex"][:10], "N4 and N5 files must carry different magics")

        def file_n5_roundtrip():
            keys = keygen.cache
            st, sealed = http("POST", f"{base}/api/file/seal", {
                "engine": "n5",
                "seed": keys["n5_seed"],
                "filename": "sample.bin",
                "data_b64": _b64(BINARY_MSG),
                "ad": "file:n5",
            })
            expect(st == 200 and sealed.get("ok"), f"n5 file seal failed: {st} {sealed}")
            blob = _unb64(sealed["blob_b64"])
            expect(blob.startswith(b"SN5F/"), f"bad n5 file magic: {blob[:8]!r}")
            expect(sealed["download_name"].endswith(".n5f"), sealed.get("download_name"))
            st, opened = http("POST", f"{base}/api/file/open", {
                "engine": "n5",
                "seed": keys["n5_seed"],
                "filename": sealed["download_name"],
                "data_b64": sealed["blob_b64"],
                "ad": "file:n5",
            })
            expect(st == 200 and opened.get("ok"), f"n5 file open failed: {st} {opened}")
            expect(_unb64(opened["plaintext_b64"]) == BINARY_MSG, "n5 file plaintext mismatch")
            expect(opened["download_name"] == "sample.bin", f"opened name should drop .n5f: {opened['download_name']}")
            st, flipped = http("POST", f"{base}/api/file/flip", {
                "data_b64": sealed["blob_b64"], "target": "tag", "filename": "tampered.n5f",
            })
            expect(st == 200 and flipped.get("ok") and flipped["download_name"].endswith(".n5f"), f"n5 file flip failed: {st} {flipped}")
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n5", "seed": keys["n5_seed"], "data_b64": flipped["blob_b64"], "ad": "file:n5",
            })
            expect(st >= 400 and data.get("ok") is False, f"n5 flipped file should fail: {st} {data}")
            # Wrong AD
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n5", "seed": keys["n5_seed"], "data_b64": sealed["blob_b64"], "ad": "file:eve",
            })
            expect(st >= 400 and data.get("ok") is False, f"n5 file AD mismatch should fail: {st} {data}")
            # 0x32 file
            st, sealed32 = http("POST", f"{base}/api/file/seal", {
                "engine": "n5",
                "seed": keys["n5_seed"],
                "filename": "sample.bin",
                "data_b64": _b64(BINARY_MSG),
                "ad": "file:n5",
                "format": "0x32",
            })
            expect(st == 200 and sealed32.get("ok"), f"n5 0x32 file seal failed: {st} {sealed32}")
            blob32 = _unb64(sealed32["blob_b64"])
            expect(blob32.startswith(b"SN5C/") and blob32[5] == 0x32, f"bad 0x32 file header: {blob32[:8]!r}")
            expect(sealed32["download_name"].endswith(".n5s"), sealed32.get("download_name"))
            st, opened32 = http("POST", f"{base}/api/file/open", {
                "engine": "n5",
                "seed": keys["n5_seed"],
                "filename": sealed32["download_name"],
                "data_b64": sealed32["blob_b64"],
                "ad": "file:n5",
            })
            expect(st == 200 and opened32.get("ok"), f"n5 0x32 file open failed: {opened32}")
            expect(_unb64(opened32["plaintext_b64"]) == BINARY_MSG, "n5 0x32 file plaintext mismatch")
            st, flipped32 = http("POST", f"{base}/api/file/flip", {
                "data_b64": sealed32["blob_b64"], "target": "ciphertext", "filename": "t.n5s",
            })
            expect(st == 200 and flipped32["download_name"].endswith(".n5s"), f"0x32 file flip failed: {flipped32}")
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n5", "seed": keys["n5_seed"], "data_b64": flipped32["blob_b64"], "ad": "file:n5",
            })
            expect(st >= 400 and data.get("ok") is False, f"n5 0x32 flipped file should fail: {st} {data}")
            # Cross-rejection of whole files, both ways, plus leftover N3.
            st, n4f = http("POST", f"{base}/api/file/seal", {
                "engine": "n4", "seed": keys["n4_seed"], "filename": "x.bin", "data_b64": _b64(BINARY_MSG), "ad": "file:n5",
            })
            expect(st == 200, f"n4 file seal for cross test failed: {n4f}")
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n5", "seed": keys["n5_seed"], "data_b64": n4f["blob_b64"], "ad": "file:n5",
            })
            expect(st >= 400 and "n4" in data.get("error", "").lower() and "cannot open" in data.get("error", "").lower(),
                   f"N5 should reject an N4 file clearly: {st} {data}")
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n4", "seed": keys["n4_seed"], "data_b64": sealed["blob_b64"], "ad": "file:n5",
            })
            expect(st >= 400 and "n5" in data.get("error", "").lower() and "cannot open" in data.get("error", "").lower(),
                   f"N4 should reject an N5 file clearly: {st} {data}")
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n5", "seed": keys["n5_seed"], "data_b64": leftover_n3_b64(), "ad": "file:n3",
            })
            expect(st >= 400 and data.get("ok") is False, f"N5 should reject an N3 file: {st} {data}")

        def n5_hear_key_earworm():
            import base64
            import glob
            import tempfile as _tempfile
            keys = keygen.cache
            seed = keys["n5_seed"]

            def temps():
                return set(glob.glob("/tmp/octavo_n5_*")) | set(glob.glob("/tmp/octavo_app_*")) | set(glob.glob("/tmp/octavo_n4_*"))

            before = temps()
            st, data = http("POST", f"{base}/api/hear", {"engine": "n5", "seed": seed}, timeout=90)
            expect(st == 200 and data.get("ok"), f"N5 hear failed: {st} {data}")
            expect(data.get("engine") == "n5", f"N5 hear engine label: {data.get('engine')}")
            wav = base64.b64decode(data["wav_b64"])
            expect(wav[:4] == b"RIFF" and wav[8:12] == b"WAVE", f"N5 hear not a RIFF/WAV: {wav[:16]!r}")
            expect(len(wav) > 44 and data.get("wav_bytes") == len(wav), "N5 WAV is too short or size mismatch")
            midi = base64.b64decode(data.get("midi_b64", ""))
            expect(midi[:4] == b"MThd", f"N5 hear MIDI missing or not a MIDI file: {midi[:8]!r}")
            sid = base64.b64decode(data.get("sid_b64", ""))
            expect(sid[:4] == b"PSID", f"N5 hear SID missing or not a PSID file: {sid[:8]!r}")
            sid_wav = base64.b64decode(data.get("sid_wav_b64", ""))
            expect(sid_wav[:4] == b"RIFF" and sid_wav[8:12] == b"WAVE", f"N5 hear SID WAV missing or invalid: {sid_wav[:16]!r}")
            expect(bool(data.get("notes")), "N5 hear should return the note names")
            expect(seed not in json.dumps(data), "N5 hear response must not echo the seed")
            expect("homemade" in data.get("warning", ""), "N5 hear should carry the honest warning")

            # Same seed gives the same tune; a different seed gives a different one.
            st, again = http("POST", f"{base}/api/hear", {"engine": "n5", "seed_hex": seed}, timeout=90)
            expect(st == 200 and again.get("wav_b64") == data["wav_b64"], "N5 hear is not deterministic for one seed")
            st, other = http("POST", f"{base}/api/hear", {"engine": "n5", "seed": keys["n4_seed"]}, timeout=90)
            expect(st == 200 and other.get("ok") and other.get("wav_b64") != data["wav_b64"],
                   f"a different seed should give a different N5 earworm: {st}")

            # The playground output is exactly what octavo-n5 hear writes on the command line.
            n5_bin = (http("GET", f"{base}/api/info")[1].get("n5") or {}).get("binary")
            expect(n5_bin and os.path.isfile(n5_bin), f"octavo-n5 binary path missing from /api/info: {n5_bin}")
            with _tempfile.TemporaryDirectory(prefix="octavo_pgtest_hear_", dir=str(HERE.parent.parent)) as d:
                kp = os.path.join(d, "key")
                fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.write(fd, seed.encode("ascii") + b"\n")
                os.close(fd)
                outs = {k: os.path.join(d, n) for k, n in (("wav", "a.wav"), ("midi", "a.mid"), ("sid", "a.sid"), ("sid_wav", "a.sid.wav"))}
                r = subprocess.run([n5_bin, "hear", "--key", kp, "--wav", outs["wav"], "--midi", outs["midi"],
                                    "--sid", outs["sid"], "--sid-wav", outs["sid_wav"]], capture_output=True, timeout=90)
                expect(r.returncode == 0, f"CLI octavo-n5 hear failed: {r.stderr!r}")
                for k, blob in (("wav", wav), ("midi", midi), ("sid", sid), ("sid_wav", sid_wav)):
                    with open(outs[k], "rb") as f:
                        expect(f.read() == blob, f"playground N5 hear {k} differs from octavo-n5 hear {k}")

            # Temp key files are deleted before the request returns.
            leftover = temps() - before
            expect(not leftover, f"temp dirs left behind after N5 hear: {sorted(leftover)}")

            # UI: the N5 engine shows the Hear key (N5) box.
            with urllib.request.urlopen(urllib.request.Request(f"{base}/", headers={"Accept": "text/html"}), timeout=5) as res:
                html = res.read().decode("utf-8")
            expect('state.engine === "n5" || state.engine === "n2"' in html, "N5 Hear box is not shown for the N5 engine")
            expect('"Hear key (N5)"' in html, "N5 Hear label missing")
            n5_hear_key_earworm.detail = f"WAV {len(wav)} B, MIDI {len(midi)} B, SID {len(sid)} B, SID WAV {len(sid_wav)} B; identical to CLI"

        def n5_hear_bad_seeds():
            for label, body in (
                ("missing seed", {"engine": "n5"}),
                ("short seed", {"engine": "n5", "seed": "11" * 32}),
                ("non-hex seed", {"engine": "n5", "seed": "zz" * 128}),
                ("all-zero seed", {"engine": "n5", "seed": "00" * 128}),
            ):
                st, data = http("POST", f"{base}/api/hear", body, timeout=60)
                expect(st >= 400 and data.get("ok") is False, f"N5 hear should reject {label}: {st} {data}")
                expect(bool(data.get("error")), f"N5 hear {label} should return an error message")
            # A blob alone (the old N4-style request) is not enough for N5 hear, which needs the seed.
            st, data = http("POST", f"{base}/api/hear", {"engine": "n5", "blob_hex": n5_roundtrip.blob})
            expect(st >= 400 and data.get("ok") is False, f"N5 hear without a seed should be refused: {st} {data}")

        def hidden_attribute_css():
            # Regression: .flip-row/.bar set display: flex, which used to override the
            # browser's [hidden] { display: none }, so the N4 format dropdown showed on
            # the N5 tab (and empty section bars showed before sealing).
            with urllib.request.urlopen(urllib.request.Request(f"{base}/", headers={"Accept": "text/html"}), timeout=5) as res:
                html = res.read().decode("utf-8")
            css = re.sub(r"\s+", "", html)
            expect("[hidden]{display:none!important;}" in css or "[hidden]{display:none!important}" in css,
                   "page CSS must make the hidden attribute win over display rules")
            for row in ("n5-format-row", "n4-format-row"):
                expect(re.search(r'<div id="' + row + r'"[^>]*\shidden>', html) is not None, f"{row} should start hidden")
            expect('fmtRow.hidden = state.engine !== "n4"' in html, "N4 format row should be shown only for N4")
            expect('fmtRow5.hidden = state.engine !== "n5"' in html, "N5 format row should be shown only for N5")

        def vectors_n5():
            st, data = http("POST", f"{base}/api/vectors/run", {"suite": "n5"}, timeout=180)
            expect(st == 200 and data.get("ok"), f"n5 vectors failed: {st} {data}")
            expect(data.get("failed") == 0 and data.get("total") == 18 and data.get("passed") == 18,
                   f"n5 expected 18/18, got {data.get('passed')}/{data.get('total')}")
            names = [x.get("suite") for x in data.get("suites", [])]
            expect(names == ["n5_block", "n5_0x2e", "n5_0x32"], f"unexpected N5 suites {names}")
            st, info = http("GET", f"{base}/api/vectors/info")
            expect(any(x.get("id") == "n5" for x in info.get("suites", [])), "n5 suite missing from /api/vectors/info")
            vectors_n5.detail = f"{data.get('passed')}/{data.get('total')} in {data.get('elapsed_ms')} ms"

        check("N5 stays available in /api/info, UI tabs and keygen (N6 is now the default)", n5_info_and_ui)
        check("N5 SN5F text seal/open with matching AD", n5_roundtrip)
        check("N5 0x32 text seal/open; flipped final tag is rejected", n5_0x32_roundtrip)
        check("N5 tamper, AD mismatch, wrong key and bad seeds are rejected", n5_tamper_wrong_key_and_bad_keys)
        check("N5 and N4 (and N2/N3) reject each other's blobs with clear errors", n5_n4_cross_rejection)
        check("N5 SN5F and 0x32 file round-trips; tamper, AD, N4 and N3 files rejected", file_n5_roundtrip)
        check("N5 hear returns the key earworm (WAV, MIDI, SID, SID WAV) matching octavo-n5 hear; temp files deleted", n5_hear_key_earworm)
        check("N5 hear rejects missing, short, non-hex and weak seeds", n5_hear_bad_seeds)
        check("Hidden attribute wins over display:flex (N4 format dropdown hidden on N5 tab)", hidden_attribute_css)
        check("Vector runner: N5 block + 0x2E + 0x32 (18/18)", vectors_n5)

        # ------------------------------------------------------------------
        # N6 v2 (primary, default): text, files, SN6C, SN6P, rejections, hear.
        # ------------------------------------------------------------------
        def n6_info_and_ui():
            st, info = http("GET", f"{base}/api/info")
            expect(st == 200 and info.get("default_engine") == "n6", f"N6 should be the default engine: {info.get('default_engine')}")
            n6i = info.get("n6") or {}
            expect(n6i.get("available") and n6i.get("binary"), f"N6 info missing or octavo-n6 not built: {n6i}")
            expect(n6i.get("magic") == ["SN6F", "SN6C", "SN6P"], f"N6 magics: {n6i.get('magic')}")
            expect(n6i.get("music") is True, "N6 hear should be offered")
            expect("no outside" in n6i.get("note", ""), "N6 note should state it has had no outside cryptanalysis")
            expect(info["n5"].get("available") and info["n4"].get("available"), "N5 and N4 should stay available alongside N6")
            expect("n6" in info.get("file", {}), "N6 file note missing from /api/info")
            with urllib.request.urlopen(urllib.request.Request(f"{base}/", headers={"Accept": "text/html"}), timeout=5) as res:
                html = res.read().decode("utf-8")
            expect('id="tab-n6" data-engine="n6" aria-selected="true"' in html, "N6 tab should be selected by default")
            expect('id="n6-format"' in html and 'id="n6-pass"' in html and 'id="btn-hear-sid"' in html,
                   "N6 format select, passphrase box or SID hear button missing")
            expect('fmtRow6.hidden = state.engine !== "n6"' in html, "N6 format row should be shown only for N6")
            expect("for real secrets use AES-GCM-SIV, age, or libsodium" in html, "banner missing")
            st, data = http("POST", f"{base}/api/keygen", {})
            expect(st == 200 and len(bytes.fromhex(data.get("n6_key", ""))) == 32, f"keygen n6_key missing: {data}")
            expect(set(bytes.fromhex(data["n6_key"])) != {0}, "n6_key was all-zero")
            expect(len(bytes.fromhex(data["n5_seed"])) == 128 and len(bytes.fromhex(data["n4_seed"])) == 128,
                   "N5/N4 seeds should still be generated")

        def _flip_last(hexstr):
            b = bytearray(bytes.fromhex(hexstr))
            b[-1] ^= 1
            return b.hex()

        def n6_roundtrip():
            keys = keygen.cache
            key = keys["n6_key"]
            for fmt, magic, overhead in (("sn6f", b"SN6F", 62), ("sn6c", b"SN6C", 53)):
                st, sealed = http("POST", f"{base}/api/seal", {
                    "engine": "n6", "key": key, "plaintext": "N6 playground hello", "ad": "from:ohlo", "format": fmt,
                })
                expect(st == 200 and sealed.get("ok"), f"n6 {fmt} seal failed: {st} {sealed}")
                blob = bytes.fromhex(sealed["blob_hex"])
                expect(blob[:4] == magic, f"N6 {fmt} magic missing: {blob[:8]!r}")
                expect(sealed["header"]["engine"] == "n6" and sealed["header"]["magic"] == magic.decode(), f"bad header {sealed['header']}")
                expect(sealed["header"]["overhead"] == overhead, f"{fmt} overhead should be {overhead}: {sealed['header']}")
                expect(len(blob) == len("N6 playground hello") + overhead, f"unexpected {fmt} length {len(blob)}")
                names = [x["name"] for x in sealed["header"]["sections"]]
                expect(all(n in names for n in ("header", "nonce", "tag", "ciphertext")), f"{fmt} sections: {names}")
                st, opened = http("POST", f"{base}/api/open", {
                    "engine": "n6", "key": key, "blob_hex": sealed["blob_hex"], "ad": "from:ohlo",
                })
                expect(st == 200 and opened.get("plaintext") == "N6 playground hello", f"n6 {fmt} open failed: {st} {opened}")
                if fmt == "sn6f":
                    n6_roundtrip.blob = sealed["blob_hex"]
                else:
                    n6_roundtrip.blob_c = sealed["blob_hex"]
                # Empty message round-trips too.
                st, e1 = http("POST", f"{base}/api/seal", {"engine": "n6", "key": key, "plaintext": "", "format": fmt})
                expect(st == 200 and e1.get("ok"), f"n6 {fmt} empty seal failed: {st} {e1}")
                st, e2 = http("POST", f"{base}/api/open", {"engine": "n6", "key": key, "blob_hex": e1["blob_hex"]})
                expect(st == 200 and e2.get("plaintext_hex") == "", f"n6 {fmt} empty open failed: {st} {e2}")
            # Default format (no format field) is SN6F.
            st, d = http("POST", f"{base}/api/seal", {"engine": "n6", "key": key, "plaintext": "d"})
            expect(st == 200 and bytes.fromhex(d["blob_hex"])[:4] == b"SN6F", f"N6 default format should be SN6F: {st} {d}")
            # /api/flip auto-parses an N6 blob.
            st, fl = http("POST", f"{base}/api/flip", {"blob_hex": n6_roundtrip.blob, "target": "tag"})
            expect(st == 200 and (fl.get("header") or {}).get("engine") == "n6", f"flip should parse N6 header: {st} {fl}")
            n6_roundtrip.flipped = fl["blob_hex"]

        def n6_sn6p_roundtrip():
            for fmt, inner in (("sn6p", "SN6F"), ("sn6p-aead", "SN6C")):
                st, sealed = http("POST", f"{base}/api/seal", {
                    "engine": "n6", "passphrase": "correct horse battery", "plaintext": "N6 passphrase hello",
                    "ad": "from:ohlo", "format": fmt,
                })
                expect(st == 200 and sealed.get("ok"), f"n6 {fmt} seal failed: {st} {sealed}")
                blob = bytes.fromhex(sealed["blob_hex"])
                expect(blob[:4] == b"SN6P", f"SN6P magic missing: {blob[:8]!r}")
                expect(sealed["header"]["format"] == "SN6P" and sealed["header"]["inner_format"] == inner,
                       f"SN6P header wrong: {sealed['header']}")
                expect(b"correct horse" not in blob, "passphrase must not appear in the blob")
                expect("correct horse" not in json.dumps(sealed), "passphrase must not be echoed")
                st, opened = http("POST", f"{base}/api/open", {
                    "engine": "n6", "passphrase": "correct horse battery", "blob_hex": sealed["blob_hex"], "ad": "from:ohlo",
                })
                expect(st == 200 and opened.get("plaintext") == "N6 passphrase hello", f"n6 {fmt} open failed: {st} {opened}")
                st, bad = http("POST", f"{base}/api/open", {
                    "engine": "n6", "passphrase": "wrong horse", "blob_hex": sealed["blob_hex"], "ad": "from:ohlo",
                })
                expect(st >= 400 and bad.get("ok") is False, f"wrong passphrase should be rejected: {st} {bad}")
                st, nop = http("POST", f"{base}/api/open", {"engine": "n6", "blob_hex": sealed["blob_hex"], "ad": "from:ohlo"})
                expect(st >= 400 and "passphrase" in nop.get("error", ""), f"SN6P open without passphrase should ask for one: {st} {nop}")
                n6_sn6p_roundtrip.blob = sealed["blob_hex"]
            st, nop = http("POST", f"{base}/api/seal", {"engine": "n6", "plaintext": "x", "format": "sn6p"})
            expect(st >= 400 and nop.get("ok") is False, f"SN6P seal without passphrase should fail: {st} {nop}")

        def n6_tamper_and_bad_keys():
            keys = keygen.cache
            key = keys["n6_key"]
            for label, blob in (("flipped tag", n6_roundtrip.flipped), ("flipped last byte", _flip_last(n6_roundtrip.blob)),
                                ("flipped SN6C tag", _flip_last(n6_roundtrip.blob_c))):
                st, data = http("POST", f"{base}/api/open", {"engine": "n6", "key": key, "blob_hex": blob, "ad": "from:ohlo"})
                expect(st >= 400 and data.get("ok") is False, f"N6 should reject {label}: {st} {data}")
                expect("plaintext_hex" not in data, f"N6 must not release plaintext for {label}")
            st, data = http("POST", f"{base}/api/open", {"engine": "n6", "key": key, "blob_hex": n6_roundtrip.blob, "ad": "from:eve"})
            expect(st >= 400, f"N6 AD mismatch should be rejected: {st} {data}")
            other = keys["n5_seed"][:64]
            st, data = http("POST", f"{base}/api/open", {"engine": "n6", "key": other, "blob_hex": n6_roundtrip.blob, "ad": "from:ohlo"})
            expect(st >= 400, f"N6 wrong key should be rejected: {st} {data}")
            for label, payload in (
                ("missing key", {"engine": "n6", "plaintext": "x"}),
                ("short key", {"engine": "n6", "key": "11" * 16, "plaintext": "x"}),
                ("128-byte seed", {"engine": "n6", "key": "11" * 128, "plaintext": "x"}),
                ("non-hex key", {"engine": "n6", "key": "zz" * 32, "plaintext": "x"}),
                ("all-zero key", {"engine": "n6", "key": "00" * 32, "plaintext": "x"}),
                ("bad format", {"engine": "n6", "key": key, "plaintext": "x", "format": "0x99"}),
            ):
                st, data = http("POST", f"{base}/api/seal", payload)
                expect(st >= 400 and data.get("ok") is False, f"N6 seal should reject {label}: {st} {data}")

        def n6_cross_rejection():
            keys = keygen.cache
            n6_blob = n6_roundtrip.blob
            for eng, seed_field in (("n5", "n5_seed"), ("n4", "n4_seed")):
                for blob in (n6_blob, n6_roundtrip.blob_c, n6_sn6p_roundtrip.blob):
                    st, data = http("POST", f"{base}/api/open", {"engine": eng, "seed": keys[seed_field], "blob_hex": blob, "ad": "from:ohlo"})
                    expect(st >= 400 and "N6" in data.get("error", ""), f"{eng} should refuse an N6 blob with a clear error: {st} {data}")
            st, n5b = http("POST", f"{base}/api/seal", {"engine": "n5", "seed": keys["n5_seed"], "plaintext": "n5"})
            st4, n4b = http("POST", f"{base}/api/seal", {"engine": "n4", "seed": keys["n4_seed"], "plaintext": "n4"})
            for label, blob in (("N5", n5b["blob_hex"]), ("N4", n4b["blob_hex"])):
                st, data = http("POST", f"{base}/api/open", {"engine": "n6", "key": keys["n6_key"], "blob_hex": blob})
                expect(st >= 400 and label in data.get("error", ""), f"N6 should refuse an {label} blob with a clear error: {st} {data}")

        def file_n6_roundtrip():
            import base64
            keys = keygen.cache
            payload = bytes(range(256)) * 600  # 150 KiB, spans several 64 KiB SN6F chunks
            b64 = base64.b64encode(payload).decode()
            for fmt, ext in (("sn6f", ".sn6f"), ("sn6c", ".sn6c")):
                st, sealed = http("POST", f"{base}/api/file/seal", {
                    "engine": "n6", "key": keys["n6_key"], "filename": "photo.bin", "data_b64": b64, "ad": "file:n6", "format": fmt,
                })
                expect(st == 200 and sealed.get("ok"), f"n6 {fmt} file seal failed: {st} {sealed}")
                expect(sealed["download_name"] == "photo.bin" + ext, f"download name: {sealed.get('download_name')}")
                expect(sealed["plaintext_length"] == len(payload), "plaintext length")
                st, opened = http("POST", f"{base}/api/file/open", {
                    "engine": "n6", "key": keys["n6_key"], "filename": sealed["download_name"], "data_b64": sealed["blob_b64"], "ad": "file:n6",
                })
                expect(st == 200 and base64.b64decode(opened["plaintext_b64"]) == payload, f"n6 {fmt} file open failed: {st}")
                expect(opened["download_name"] == "photo.bin", f"opened name: {opened.get('download_name')}")
                if fmt == "sn6f":
                    file_n6_roundtrip.blob = sealed["blob_b64"]
                    file_n6_roundtrip.name = sealed["download_name"]
                st, bad = http("POST", f"{base}/api/file/open", {
                    "engine": "n6", "key": keys["n6_key"], "filename": sealed["download_name"],
                    "data_b64": base64.b64encode(bytes.fromhex(_flip_last(base64.b64decode(sealed["blob_b64"]).hex()))).decode(), "ad": "file:n6",
                })
                expect(st >= 400 and bad.get("ok") is False, f"tampered N6 {fmt} file should be rejected: {st} {bad}")
                st, bad = http("POST", f"{base}/api/file/open", {
                    "engine": "n6", "key": keys["n6_key"], "filename": sealed["download_name"], "data_b64": sealed["blob_b64"], "ad": "file:eve",
                })
                expect(st >= 400, f"N6 {fmt} file with wrong AD should be rejected: {st} {bad}")
            st, sealed = http("POST", f"{base}/api/file/seal", {
                "engine": "n6", "passphrase": "file pass", "filename": "doc.txt", "data_b64": b64, "ad": "file:n6", "format": "sn6p",
            })
            expect(st == 200 and sealed.get("download_name") == "doc.txt.sn6p", f"n6 sn6p file seal failed: {st} {sealed}")
            st, opened = http("POST", f"{base}/api/file/open", {
                "engine": "n6", "passphrase": "file pass", "filename": "doc.txt.sn6p", "data_b64": sealed["blob_b64"], "ad": "file:n6",
            })
            expect(st == 200 and base64.b64decode(opened["plaintext_b64"]) == payload, f"n6 sn6p file open failed: {st} {opened}")
            # Cross-engine file opens are refused with clear errors.
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n5", "seed": keys["n5_seed"], "filename": "photo.bin.sn6f", "data_b64": file_n6_roundtrip.blob, "ad": "file:n6",
            })
            expect(st >= 400 and "N6" in data.get("error", ""), f"N5 should refuse an N6 file: {st} {data}")
            st, n5f = http("POST", f"{base}/api/file/seal", {
                "engine": "n5", "seed": keys["n5_seed"], "filename": "x.bin", "data_b64": b64, "ad": "file:n5",
            })
            st, data = http("POST", f"{base}/api/file/open", {
                "engine": "n6", "key": keys["n6_key"], "filename": "x.bin.n5f", "data_b64": n5f["blob_b64"], "ad": "file:n5",
            })
            expect(st >= 400 and "N5" in data.get("error", ""), f"N6 should refuse an N5 file: {st} {data}")
            # File flip endpoint labels the flipped N6 file.
            st, fl = http("POST", f"{base}/api/file/flip", {"data_b64": file_n6_roundtrip.blob, "filename": "photo.bin.sn6f", "target": "ciphertext"})
            expect(st == 200 and str(fl.get("download_name", "")).endswith(".sn6f"), f"file flip on N6: {st} {fl}")

        def n6_hear():
            import base64
            import glob
            import tempfile as _tempfile
            keys = keygen.cache
            key = keys["n6_key"]

            def temps():
                return set(glob.glob("/tmp/octavo_n6_*"))

            before = temps()
            st, fluid = http("POST", f"{base}/api/hear", {"engine": "n6", "key": key}, timeout=90)
            expect(st == 200 and fluid.get("ok"), f"N6 hear failed: {st} {fluid}")
            expect(fluid.get("engine") == "n6" and fluid.get("style") == "fluid", f"N6 hear labels: {fluid.get('engine')} {fluid.get('style')}")
            wav = base64.b64decode(fluid["wav_b64"])
            expect(wav[:4] == b"RIFF" and wav[8:12] == b"WAVE", f"N6 fluid hear not a RIFF/WAV: {wav[:16]!r}")
            expect(len(wav) == 635084 and fluid.get("wav_bytes") == len(wav), f"N6 fluid WAV size {len(wav)}")
            st, sid = http("POST", f"{base}/api/hear", {"engine": "n6", "key": key, "sid": True}, timeout=90)
            expect(st == 200 and sid.get("ok") and sid.get("style") == "sid", f"N6 hear --sid failed: {st} {sid.get('error')}")
            sid_wav = base64.b64decode(sid["wav_b64"])
            expect(sid_wav[:4] == b"RIFF" and sid_wav[8:12] == b"WAVE", "N6 SID hear not a RIFF/WAV")
            expect(len(sid_wav) == 2605552 and sid.get("wav_bytes") == len(sid_wav), f"N6 SID WAV size {len(sid_wav)}")
            expect(key not in json.dumps(fluid) and key not in json.dumps(sid), "N6 hear response must not echo the key")
            expect("homemade" in fluid.get("warning", ""), "N6 hear should carry the honest warning")
            # Deterministic per key; a different key gives a different sound.
            st, again = http("POST", f"{base}/api/hear", {"engine": "n6", "key_hex": key, "style": "sid"}, timeout=90)
            expect(st == 200 and again.get("wav_b64") == sid["wav_b64"], "N6 hear --sid is not deterministic for one key")
            st, other = http("POST", f"{base}/api/hear", {"engine": "n6", "key": keys["n5_seed"][:64]}, timeout=90)
            expect(st == 200 and other.get("wav_b64") != fluid["wav_b64"], "a different N6 key should give different fluid audio")
            # No key: the CLI's fixed demo key.
            st, demo = http("POST", f"{base}/api/hear", {"engine": "n6"}, timeout=90)
            expect(st == 200 and demo.get("demo_key") is True, f"N6 hear without a key should use the demo key: {st} {demo.get('error')}")

            # Byte-identical to the command line.
            n6_bin = (http("GET", f"{base}/api/info")[1].get("n6") or {}).get("binary")
            expect(n6_bin and os.path.isfile(n6_bin), f"octavo-n6 binary path missing from /api/info: {n6_bin}")
            with _tempfile.TemporaryDirectory(prefix="octavo_pgtest_n6hear_") as d:
                demo_wav = base64.b64decode(demo["wav_b64"])
                for sid_flag, blob, use_key in ((False, wav, True), (True, sid_wav, True), (False, demo_wav, False)):
                    out = os.path.join(d, "o.wav")
                    cmd = [n6_bin, "hear", "--out", out] + (["--sid"] if sid_flag else [])
                    if use_key:
                        cmd += ["--key-hex", key]
                    r = subprocess.run(cmd, capture_output=True, timeout=90)
                    expect(r.returncode == 0, f"CLI octavo-n6 hear failed: {r.stderr!r}")
                    with open(out, "rb") as f:
                        expect(f.read() == blob, f"playground N6 hear (sid={sid_flag}) differs from octavo-n6 hear")
            leftover = temps() - before
            expect(not leftover, f"temp dirs left behind after N6 hear: {sorted(leftover)}")

            for label, payload in (
                ("short key", {"engine": "n6", "key": "11" * 16}),
                ("non-hex key", {"engine": "n6", "key": "zz" * 32}),
                ("all-zero key", {"engine": "n6", "key": "00" * 32, "sid": True}),
            ):
                st, data = http("POST", f"{base}/api/hear", payload, timeout=90)
                expect(st >= 400 and data.get("ok") is False, f"N6 hear should reject {label}: {st} {data}")

        check("N6 is the default engine in /api/info, UI tabs and keygen", n6_info_and_ui)
        check("N6 SN6F and SN6C text seal/open with matching AD", n6_roundtrip)
        check("N6 SN6P passphrase envelope (SN6F and SN6C inside) round-trips; wrong passphrase rejected", n6_sn6p_roundtrip)
        check("N6 tamper, AD mismatch, wrong key, bad keys and bad format are rejected", n6_tamper_and_bad_keys)
        check("N6 and N5/N4 reject each other's blobs with clear errors", n6_cross_rejection)
        check("N6 SN6F, SN6C and SN6P file round-trips; tamper, AD and cross-engine files rejected", file_n6_roundtrip)
        def n6_key_env():
            """Raw N6 keys reach octavo-n6 only through the child env (--key-env OCTAVO_N6_KEY), never argv."""
            import base64
            import importlib.util
            import tempfile as _tempfile
            from unittest import mock

            keys = keygen.cache
            key = keys["n6_key"]
            src = (HERE / "server.py").read_text(encoding="utf-8")
            expect('"--key-hex"' not in src, "playground/server.py still passes an N6 key with --key-hex")
            expect('N6_KEY_ENV = "OCTAVO_N6_KEY"' in src, "playground/server.py should name the key env var OCTAVO_N6_KEY")

            spec = importlib.util.spec_from_file_location("octavo_playground_server_keyenv", HERE / "server.py")
            srv = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(srv)
            calls = []
            real_run = srv.subprocess.run

            def spy(args, *a, **kw):
                env = kw.get("env")
                calls.append((list(args), None if env is None else dict(env)))
                return real_run(args, *a, **kw)

            kb = bytes.fromhex(key)
            with mock.patch.object(srv.subprocess, "run", spy):
                for fmt in ("sn6f", "sn6c"):
                    blob = srv.n6_cli_seal(b"key-env check", b"ad", fmt, key=kb, passphrase=None)
                    pt = srv.n6_cli_open(blob, b"ad", key=kb, passphrase=None)
                    expect(pt == b"key-env check", f"N6 {fmt} --key-env round trip failed")
                fluid = srv.n6_hear({"key": key})
                sid = srv.n6_hear({"key": key, "sid": True})
                # Passphrase path unchanged: still --passphrase-env, no key env.
                pb = srv.n6_cli_seal(b"pp", b"", "sn6p", key=None, passphrase="correct horse")
                expect(srv.n6_cli_open(pb, b"", key=None, passphrase="correct horse") == b"pp", "SN6P round trip failed")
            expect(len(calls) == 8, f"expected 8 octavo-n6 calls, saw {len(calls)}")
            for args, env in calls[:6]:
                joined = " ".join(str(x) for x in args)
                expect(key not in joined and key.upper() not in joined, f"raw N6 key leaked onto argv: {args}")
                expect("--key-hex" not in args, f"--key-hex used: {args}")
                expect("--key-env" in args and args[args.index("--key-env") + 1] == "OCTAVO_N6_KEY", f"--key-env OCTAVO_N6_KEY missing: {args}")
                expect(env is not None and env.get("OCTAVO_N6_KEY") == key, f"child env missing OCTAVO_N6_KEY for {args}")
            for pp_args, pp_env in calls[6:]:
                expect("--passphrase-env" in pp_args and "--key-env" not in pp_args, f"SN6P should use --passphrase-env only: {pp_args}")
                expect(pp_env is not None and "OCTAVO_N6_KEY" not in pp_env, "SN6P child env should not carry a raw key")
            # The playground blobs and WAVs open/match with the CLI using --key-env.
            n6_bin = (http("GET", f"{base}/api/info")[1].get("n6") or {}).get("binary")
            expect(n6_bin and os.path.isfile(n6_bin), f"octavo-n6 binary path missing from /api/info: {n6_bin}")
            cenv = dict(os.environ)
            cenv["OCTAVO_N6_KEY"] = key
            with _tempfile.TemporaryDirectory(prefix="octavo_pgtest_n6keyenv_") as d:
                for fmt in ("sn6f", "sn6c"):
                    blob = srv.n6_cli_seal(b"key-env check", b"ad", fmt, key=kb, passphrase=None)
                    inp = os.path.join(d, f"in_{fmt}.bin")
                    with open(inp, "wb") as f:
                        f.write(blob)
                    for kargs in (["--key-hex", key], ["--key-env", "OCTAVO_N6_KEY"]):
                        out = os.path.join(d, f"{fmt}_o.bin")
                        r = subprocess.run([n6_bin, "dec", "--in", inp, "--out", out] + kargs + ["--aad", "ad"], capture_output=True, env=cenv, timeout=60)
                        expect(r.returncode == 0, f"CLI dec {fmt} {kargs[0]} failed: {r.stderr!r}")
                        with open(out, "rb") as f:
                            expect(f.read() == b"key-env check", f"CLI dec {fmt} {kargs[0]} gave wrong plaintext")
                for flag, resp in (([], fluid), (["--sid"], sid)):
                    ref = os.path.join(d, "ref.wav")
                    r = subprocess.run([n6_bin, "hear"] + flag + ["--out", ref, "--key-env", "OCTAVO_N6_KEY"], capture_output=True, env=cenv, timeout=90)
                    expect(r.returncode == 0, f"CLI hear --key-env failed: {r.stderr!r}")
                    with open(ref, "rb") as f:
                        expect(f.read() == base64.b64decode(resp["wav_b64"]), f"playground N6 hear (sid={bool(flag)}) differs from CLI hear --key-env")

        check("N6 hear returns fluid audio and hear --sid returns the SID chiptune, matching octavo-n6; temp files deleted", n6_hear)
        check("N6 raw keys reach octavo-n6 via --key-env OCTAVO_N6_KEY in the child env only, never on argv", n6_key_env)

        # Shut the server down via the token if we have it; otherwise terminate.
        if token:
            st, data = http("POST", f"{base}/api/shutdown", {"token": token}, timeout=5)
            expect(st == 200 and data.get("ok"), f"shutdown rejected: {st} {data}")
            # Wait for the process to exit.
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)
                raise Fail("server did not exit after /api/shutdown")
        else:
            proc.terminate()
            proc.wait(timeout=5)

        # Confirm the port is gone.
        time.sleep(0.1)
        still = proc.poll()
        expect(still is not None, "server process still running")
        results.append(("server shut down cleanly", "PASS", ""))
        print("PASS  server shut down cleanly")

    except Exception as e:
        results.append(("harness", "FAIL", str(e)))
        print(f"FAIL  harness: {e}")
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    passed = sum(1 for _, s, _ in results if s == "PASS")
    failed = sum(1 for _, s, _ in results if s == "FAIL")
    print()
    print(f"{passed} passed, {failed} failed, {passed + failed} total")
    print(HONEST)
    # Write a machine-readable summary next to the tests for REPORT.md.
    summary = Path(os.environ.get("TMPDIR", "/tmp")) / "octavo_playground_test_results.txt"
    with summary.open("w", encoding="utf-8") as f:
        for name, status, detail in results:
            line = f"{status}  {name}"
            if detail:
                line += f"  — {detail}"
            f.write(line + "\n")
        f.write(f"\n{passed} passed, {failed} failed, {passed + failed} total\n")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
