#!/usr/bin/env python3
"""Run published Octavo test vectors for the playground Check tab.

Octavo is homemade and experimental — for real secrets use AES-GCM-SIV, age, or libsodium.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
N2_ROOT = REPO_ROOT / "archive" / "n2"  # legacy N2 lives in archive/n2/ since N5
SCORE_APP = N2_ROOT / "score" / "app_vectors.json"
SCORE_VECS = N2_ROOT / "score" / "vectors.json"
IC_DIR = N2_ROOT / "independent_check"
N4_ROOT = REPO_ROOT / "n4"
N4_BLOCK = N4_ROOT / "vectors" / "n4mix_vectors.json"
N4_AEAD_1C = N4_ROOT / "vectors" / "aead_n4mix_vectors.txt"
N4_AEAD_22 = N4_ROOT / "vectors" / "aead_pvseg22_kats.txt"
N4_LAB_N3AEAD = N4_ROOT / "rust" / "target" / "release" / "n3aead"
N4_LAB_BUILD_CMD = (
    "export PATH=\"$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH\" "
    "&& export RUSTFLAGS=\"-D warnings\" "
    "&& cargo build --release --features lab --bin n3aead --manifest-path n4/rust/Cargo.toml"
)
N4_CLI_EXPECTED = "n4/cli/target/release/octavo-n4"
N4_PVSEG_KAT = "playground/n4_pvseg_kat/target/release/n4-pvseg-kat"
N4_PVSEG_BUILD_CMD = (
    "export PATH=\"$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH\" "
    "&& export RUSTFLAGS=\"-D warnings\" "
    "&& cargo build --release --manifest-path playground/n4_pvseg_kat/Cargo.toml"
)
N4_CLI_BUILD_CMD = (
    "export PATH=\"$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH\" "
    "&& export RUSTFLAGS=\"-D warnings\" "
    "&& cargo build --release --manifest-path n4/cli/Cargo.toml"
)
N5_ROOT = REPO_ROOT / "n5"
N5_BLOCK = N5_ROOT / "vectors" / "n5_block_vectors.json"
N5_AEAD_2E = N5_ROOT / "vectors" / "aead_n5_vectors.txt"
N5_STREAM_32 = N5_ROOT / "vectors" / "aead_stream_n5_kats.txt"
N4_BACKENDS = ("avx512gfni", "avx2gfni", "avx2", "portable")
N4_SIZE_CODES = (32768, 65536, 131072, 262144)

# Import octavo / sneak_n2 from archive/n2/, not this folder.
sys.path.insert(0, str(N2_ROOT))


def _ms(t0: float) -> int:
    return int(round((time.perf_counter() - t0) * 1000))


def run_n2_app() -> dict[str, Any]:
    """Six published app-API vectors via octavo.py (3 key expansions + 3 opens)."""
    import octavo

    t0 = time.perf_counter()
    data = json.loads(SCORE_APP.read_text(encoding="utf-8"))
    cases: list[dict[str, Any]] = []
    keys: dict[str, bytes] = {}
    passed = failed = 0

    for k in data["keys"]:
        raw = bytes.fromhex(k["key"])
        try:
            seed = octavo.expand_key(raw)
            ok = seed.hex() == k["seed"]
            note = "" if ok else "expanded seed did not match"
        except Exception as e:
            ok = False
            note = str(e)
        keys[k["id"]] = raw
        passed += int(ok)
        failed += int(not ok)
        cases.append({"id": f"app-key:{k['id']}", "ok": ok, "note": note})

    for b in data["blobs"]:
        ad = bytes.fromhex(b.get("ad_hex") or "")
        try:
            pt = octavo.open_(keys[b["key_id"]], bytes.fromhex(b["blob"]), ad)
            ok = pt.hex() == b["msg_hex"]
            note = "" if ok else "plaintext did not match"
        except Exception as e:
            ok = False
            note = str(e)
        passed += int(ok)
        failed += int(not ok)
        cases.append({"id": f"app-open:{b['id']}", "ok": ok, "note": note})

    total = passed + failed
    return {
        "suite": "n2_app",
        "label": "N2 app vectors (octavo.py)",
        "ok": failed == 0 and total == 6,
        "passed": passed,
        "failed": failed,
        "total": total,
        "expected": 6,
        "elapsed_ms": _ms(t0),
        "cases": cases,
    }


def run_n2_score() -> dict[str, Any]:
    """Full published score: 79 vectors via independent_check/run_check.py."""
    t0 = time.perf_counter()
    if not (IC_DIR / "run_check.py").is_file() or not SCORE_VECS.is_file():
        return {
            "suite": "n2_score",
            "label": "N2 score vectors (independent_check)",
            "ok": False,
            "passed": 0,
            "failed": 0,
            "total": 0,
            "expected": 79,
            "elapsed_ms": _ms(t0),
            "error": "vector files are missing",
        }
    r = subprocess.run(
        [sys.executable, "run_check.py"],
        cwd=str(IC_DIR),
        capture_output=True,
        text=True,
        timeout=90,
    )
    elapsed = _ms(t0)
    out = (r.stdout or "") + (("\n" + r.stderr) if r.stderr else "")
    failed_ids = []
    sections: dict[str, str] = {}
    score_line = ""
    for line in out.splitlines():
        if line.startswith("FAIL "):
            parts = line.split()
            failed_ids.append(" ".join(parts[1:3]) if len(parts) >= 3 else line[5:])
        if line.startswith("SCORE:"):
            score_line = line
        for name in ("block_cipher", "aead", "movements", "rehearsal", "nondemo"):
            if line.strip().startswith(name):
                sections[name] = line.strip()
    # SCORE: 79/79 of 79 vectors match (skipped 0)
    passed = failed = total = 0
    import re
    m = re.search(r"SCORE:\s+(\d+)/(\d+)\s+of\s+(\d+)", out)
    if m:
        passed, counted, total = int(m.group(1)), int(m.group(2)), int(m.group(3))
        failed = counted - passed
        total = counted
    else:
        failed = 1
        total = 79
    return {
        "suite": "n2_score",
        "label": "N2 score vectors (independent_check, 79)",
        "ok": r.returncode == 0 and failed == 0 and passed == 79,
        "passed": passed,
        "failed": failed,
        "total": total or 79,
        "expected": 79,
        "elapsed_ms": elapsed,
        "sections": sections,
        "failed_ids": failed_ids,
        "score_line": score_line,
        "returncode": r.returncode,
    }


def _hex_dash(s: str) -> bytes:
    return b"" if s == "-" else bytes.fromhex(s)


def _parse_aead_fix2(path: Path) -> list[tuple[str, bytes, bytes, bytes, bytes, bytes]]:
    rows = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 5:
            raise ValueError(f"{path.name} line {i}: expected 5 fields, got {len(parts)}")
        seed, nonce, ad, msg, blob = parts
        rows.append((f"aead-fix2-{len(rows)+1}", _hex_dash(seed), _hex_dash(nonce), _hex_dash(ad), _hex_dash(msg), _hex_dash(blob)))
    return rows


def _resolve_n4_cli() -> Optional[Path]:
    raw = os.environ.get("OCTAVO_N4_BIN")
    if raw:
        p = Path(raw).expanduser()
        return p if p.is_file() and os.access(p, os.X_OK) else None
    p = REPO_ROOT / N4_CLI_EXPECTED
    if p.is_file() and os.access(p, os.X_OK):
        return p
    found = __import__("shutil").which("octavo-n4")
    return Path(found) if found else None


def _resolve_n4_lab_n3aead() -> Optional[Path]:
    # Distinct from the N3 n3aead: this is the N4 crate's lab binary (SN4C/ 0x1C).
    p = N4_LAB_N3AEAD
    if p.is_file() and os.access(p, os.X_OK):
        return p
    return None


def _cpu_backend_list(names: tuple[str, ...]) -> list[str]:
    flags: set[str] = set()
    try:
        text = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ["portable"]
    for line in text.splitlines():
        if line.lower().startswith("flags") or line.lower().startswith("features"):
            parts = line.split(":", 1)
            if len(parts) == 2:
                flags.update(parts[1].split())
    has_avx512 = "avx512f" in flags or "avx512vbmi" in flags or "avx512bw" in flags
    has_gfni = "gfni" in flags
    has_avx2 = "avx2" in flags
    available = []
    for b in names:
        if b == "avx512gfni" and has_avx512 and has_gfni:
            available.append(b)
        elif b == "avx2gfni" and has_avx2 and has_gfni:
            available.append(b)
        elif b == "avx2" and has_avx2:
            available.append(b)
        elif b == "portable":
            available.append(b)
    return available or ["portable"]


def _write_0600(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def run_n4_block() -> dict[str, Any]:
    """N4 block-cipher KATs from vectors/n4mix_vectors.json via python/octavo_n4.py."""
    t0 = time.perf_counter()
    py_dir = str(N4_ROOT / "python")
    if py_dir not in sys.path:
        sys.path.insert(0, py_dir)
    cases: list[dict[str, Any]] = []
    passed = failed = 0
    if not N4_BLOCK.is_file():
        return {
            "suite": "n4_block",
            "label": "N4 block KATs (octavo_n4.py)",
            "ok": False,
            "passed": 0,
            "failed": 1,
            "total": 0,
            "expected": 5,
            "elapsed_ms": _ms(t0),
            "error": "vectors/n4mix_vectors.json is missing",
        }
    try:
        import octavo_n4 as n4  # type: ignore
        data = json.loads(N4_BLOCK.read_text(encoding="utf-8"))
        rows = data.get("vectors") or []
        for v in rows:
            name = v.get("name") or f"block-{len(cases)+1}"
            note = ""
            ok = False
            try:
                seed = bytes.fromhex(v["seed"])
                nonce = bytes.fromhex(v["nonce"])
                pt = bytes.fromhex(v["pt"])
                want = bytes.fromhex(v["ct"])
                c = n4.Cipher(seed, nonce)
                got = c.encrypt_block(pt)
                if got != want:
                    note = f"ciphertext mismatch ({len(got)} vs {len(want)} bytes)"
                else:
                    ok = True
            except Exception as e:
                note = str(e)
            passed += int(ok)
            failed += int(not ok)
            cases.append({"id": name, "ok": ok, "note": note, "backend": "python"})
        expected = len(rows)
    except Exception as e:
        return {
            "suite": "n4_block",
            "label": "N4 block KATs (octavo_n4.py)",
            "ok": False,
            "passed": 0,
            "failed": 1,
            "total": 0,
            "expected": 5,
            "elapsed_ms": _ms(t0),
            "error": str(e),
        }
    return {
        "suite": "n4_block",
        "label": "N4 block KATs (octavo_n4.py)",
        "ok": failed == 0 and passed == expected and expected > 0,
        "passed": passed,
        "failed": failed,
        "total": passed + failed,
        "expected": expected,
        "elapsed_ms": _ms(t0),
        "cases": cases if failed else [{"id": c["id"], "ok": True} for c in cases],
    }


def run_n4_0x1c(backends: Optional[list[str]] = None) -> dict[str, Any]:
    """N4 0x1C AEAD KATs: Python reference, plus the N4 lab n3aead on available backends."""
    t0 = time.perf_counter()
    if not N4_AEAD_1C.is_file():
        return {
            "suite": "n4_0x1c",
            "label": "N4 0x1C AEAD vectors (SN4C/)",
            "ok": False,
            "passed": 0,
            "failed": 1,
            "total": 0,
            "expected": 0,
            "elapsed_ms": _ms(t0),
            "error": "vectors/aead_n4mix_vectors.txt is missing",
        }
    tools_dir = str(N4_ROOT / "tools")
    py_dir = str(N4_ROOT / "python")
    for d in (tools_dir, py_dir):
        if d not in sys.path:
            sys.path.insert(0, d)
    rows = _parse_aead_fix2(N4_AEAD_1C)
    cases: list[dict[str, Any]] = []
    passed = failed = 0

    # Python reference (always).
    try:
        import aead_ref_n4 as ref  # type: ignore
        for vid, seed, nonce, ad, msg, blob in rows:
            note = ""
            ok = False
            try:
                got = ref.Aead(seed).seal(nonce, ad, msg)
                if got != blob:
                    note = f"python seal mismatch ({len(got)} vs {len(blob)} bytes)"
                elif not (got.startswith(b"SN4C/") and got[5] == 0x1C):
                    note = "python blob missing SN4C/ 0x1C prefix"
                else:
                    ok = True
            except Exception as e:
                note = str(e)
            passed += int(ok)
            failed += int(not ok)
            cases.append({"id": f"{vid}@python", "ok": ok, "note": note, "backend": "python"})
    except Exception as e:
        failed += 1
        cases.append({"id": "python-import", "ok": False, "note": str(e), "backend": "python"})

    lab = _resolve_n4_lab_n3aead()
    use = list(backends or _cpu_backend_list(N4_BACKENDS))
    if lab is None:
        cases.append({
            "id": "lab-n3aead-missing",
            "ok": True,
            "note": "N4 lab n3aead is not built; Python reference still ran. Build it with: " + N4_LAB_BUILD_CMD,
            "backend": "skip",
        })
    else:
        for backend in use:
            env = os.environ.copy()
            env["OCTAVO_N3_BACKEND"] = backend
            for vid, seed, nonce, ad, msg, blob in rows:
                note = ""
                ok = False
                try:
                    ad_arg = ad.hex() if ad else "-"
                    seal = subprocess.run(
                        [str(lab), "seal", seed.hex(), nonce.hex(), ad_arg],
                        input=msg,
                        capture_output=True,
                        timeout=15,
                        env=env,
                    )
                    if seal.returncode != 0:
                        note = (seal.stderr or seal.stdout or b"").decode("utf-8", "replace")[:200]
                    elif seal.stdout != blob:
                        note = f"sealed blob mismatch ({len(seal.stdout)} bytes vs {len(blob)})"
                    else:
                        opened = subprocess.run(
                            [str(lab), "open", seed.hex(), ad_arg],
                            input=blob,
                            capture_output=True,
                            timeout=15,
                            env=env,
                        )
                        if opened.returncode != 0:
                            note = (opened.stderr or opened.stdout or b"").decode("utf-8", "replace")[:200]
                        elif opened.stdout != msg:
                            note = "opened plaintext mismatch"
                        else:
                            ok = True
                except Exception as e:
                    note = str(e)
                passed += int(ok)
                failed += int(not ok)
                cases.append({"id": f"{vid}@{backend}", "ok": ok, "note": note, "backend": backend})
    total = passed + failed
    expected = len(rows) * (1 + (len(use) if lab is not None else 0))
    return {
        "suite": "n4_0x1c",
        "label": "N4 0x1C AEAD vectors (python + lab n3aead backends)",
        "ok": failed == 0 and total == expected and expected > 0,
        "passed": passed,
        "failed": failed,
        "total": total,
        "expected": expected,
        "vectors": len(rows),
        "backends": (["python"] + (use if lab is not None else [])),
        "elapsed_ms": _ms(t0),
        "cases": cases if failed else [{"id": c["id"], "ok": True} for c in cases],
        "note": "No published 0x1E text vectors; that mode is Rust-only.",
    }


def _parse_pvseg22(path: Path) -> list[tuple[str, bytes, bytes, bytes, bytes, int, bytes]]:
    rows = []
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 6:
            raise ValueError(f"{path.name} line {i}: expected 6 fields, got {len(parts)}")
        seed, nonce, ad, msg, code, blob = parts
        rows.append((
            f"pvseg22-{len(rows)+1}",
            _hex_dash(seed),
            _hex_dash(nonce),
            _hex_dash(ad),
            _hex_dash(msg),
            int(code),
            _hex_dash(blob),
        ))
    return rows


def _resolve_n4_pvseg_kat() -> Optional[Path]:
    p = REPO_ROOT / N4_PVSEG_KAT
    if p.is_file() and os.access(p, os.X_OK):
        return p
    found = __import__("shutil").which("n4-pvseg-kat")
    return Path(found) if found else None


def run_n4_0x22() -> dict[str, Any]:
    """N4 0x22 KATs via a small crate helper (official vectors use structured lab seeds
    that the octavo-n4 CLI's weak-seed policy would refuse)."""
    t0 = time.perf_counter()
    binp = _resolve_n4_pvseg_kat()
    if binp is None:
        return {
            "suite": "n4_0x22",
            "label": "N4 0x22 vectors (n4-pvseg-kat)",
            "ok": False,
            "passed": 0,
            "failed": 0,
            "total": 0,
            "expected": 0,
            "elapsed_ms": _ms(t0),
            "error": "The n4-pvseg-kat helper is not built yet. From the repository root run: "
            + N4_PVSEG_BUILD_CMD
            + ". Expected at "
            + N4_PVSEG_KAT
            + ". (The official octavo-n4 CLI refuses the structured lab seeds in this vector file.)",
        }
    if not N4_AEAD_22.is_file():
        return {
            "suite": "n4_0x22",
            "label": "N4 0x22 vectors (n4-pvseg-kat)",
            "ok": False,
            "passed": 0,
            "failed": 1,
            "total": 0,
            "expected": 0,
            "elapsed_ms": _ms(t0),
            "error": "vectors/aead_pvseg22_kats.txt is missing",
        }
    rows = _parse_pvseg22(N4_AEAD_22)
    cases: list[dict[str, Any]] = []
    passed = failed = 0
    for vid, seed, nonce, ad, msg, code, blob in rows:
        note = ""
        ok = False
        try:
            r = subprocess.run(
                [
                    str(binp),
                    "seal",
                    seed.hex(),
                    nonce.hex(),
                    ad.hex() if ad else "-",
                    msg.hex() if msg else "-",
                    str(code),
                ],
                capture_output=True,
                timeout=30,
            )
            if r.returncode != 0:
                note = (r.stderr or r.stdout or b"").decode("utf-8", "replace")[:240]
            elif r.stdout != blob:
                note = f"sealed blob mismatch ({len(r.stdout)} bytes vs {len(blob)})"
            else:
                ok = True
        except Exception as e:
            note = str(e)
        passed += int(ok)
        failed += int(not ok)
        cases.append({"id": vid, "ok": ok, "note": note})
    total = passed + failed
    expected = len(rows)
    return {
        "suite": "n4_0x22",
        "label": "N4 0x22 vectors (n4-pvseg-kat, aead_pvseg22_kats.txt)",
        "ok": failed == 0 and total == expected and expected > 0,
        "passed": passed,
        "failed": failed,
        "total": total,
        "expected": expected,
        "elapsed_ms": _ms(t0),
        "cases": cases if failed else [{"id": c["id"], "ok": True} for c in cases],
    }


def _n5_import():
    """Import the slow Python N5 references (n5/python). Names differ from N4's, so both can coexist."""
    py_dir = str(N5_ROOT / "python")
    if py_dir not in sys.path:
        sys.path.insert(0, py_dir)
    import octavo_n5 as n5  # type: ignore
    import aead_ref_n5 as ref  # type: ignore
    return n5, ref


def _n5_missing(suite: str, label: str, path: Path, t0: float, expected: int) -> dict[str, Any]:
    return {
        "suite": suite,
        "label": label,
        "ok": False,
        "passed": 0,
        "failed": 1,
        "total": 0,
        "expected": expected,
        "elapsed_ms": _ms(t0),
        "error": f"{path.relative_to(REPO_ROOT)} is missing",
    }


def _n5_result(suite: str, label: str, cases: list[dict[str, Any]], expected: int, t0: float, **extra: Any) -> dict[str, Any]:
    passed = sum(1 for c in cases if c["ok"])
    failed = len(cases) - passed
    out = {
        "suite": suite,
        "label": label,
        "ok": failed == 0 and passed == expected,
        "passed": passed,
        "failed": failed,
        "total": passed + failed,
        "expected": expected,
        "elapsed_ms": _ms(t0),
        "cases": cases if failed else [{"id": c["id"], "ok": True} for c in cases],
    }
    out.update(extra)
    return out


def run_n5_block() -> dict[str, Any]:
    """N5 block-cipher KATs from n5/vectors/n5_block_vectors.json via n5/python/octavo_n5.py
    (encrypt and decrypt per vector)."""
    t0 = time.perf_counter()
    label = "N5 block KATs (octavo_n5.py)"
    if not N5_BLOCK.is_file():
        return _n5_missing("n5_block", label, N5_BLOCK, t0, 6)
    cases: list[dict[str, Any]] = []
    try:
        n5, _ref = _n5_import()
        data = json.loads(N5_BLOCK.read_text(encoding="utf-8"))
        rows = data.get("vectors") or []
        for v in rows:
            name = v.get("name") or f"block-{len(cases) + 1}"
            note = ""
            ok = False
            try:
                seed, nonce, pt, want = (bytes.fromhex(v[k]) for k in ("seed", "nonce", "pt", "ct"))
                c = n5.Cipher(seed, nonce)
                if c.encrypt_block(pt) != want:
                    note = "ciphertext mismatch"
                elif c.decrypt_block(want) != pt:
                    note = "decrypt mismatch"
                else:
                    ok = True
            except Exception as e:
                note = str(e)
            cases.append({"id": name, "ok": ok, "note": note, "backend": "python"})
        expected = len(rows)
    except Exception as e:
        return {**_n5_missing("n5_block", label, N5_BLOCK, t0, 6), "error": str(e)}
    return _n5_result("n5_block", label, cases, expected if expected else 6, t0)


def run_n5_0x2e() -> dict[str, Any]:
    """N5 0x2E POLYVAL-SIV AEAD KATs via the Python reference (seal == blob, open round-trips,
    a flipped last byte is rejected). The Rust crate is checked against the same file by
    n5/tools/verify.sh; this suite does not run it."""
    t0 = time.perf_counter()
    label = "N5 0x2E AEAD vectors (aead_ref_n5.py)"
    if not N5_AEAD_2E.is_file():
        return _n5_missing("n5_0x2e", label, N5_AEAD_2E, t0, 6)
    cases: list[dict[str, Any]] = []
    try:
        _n5, ref = _n5_import()
        rows = [ln for ln in N5_AEAD_2E.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.startswith("#")]
        for i, line in enumerate(rows):
            note = ""
            ok = False
            try:
                seed, nonce, ad, msg, blob = (_hex_dash(x) for x in line.split())
                a = ref.AeadPv(seed)
                if blob[:6] != b"SN5C/\x2e":
                    note = "blob missing SN5C/ 0x2E prefix"
                elif a.seal(nonce, ad, msg) != blob:
                    note = "seal mismatch"
                elif a.open(ad, blob) != msg:
                    note = "open mismatch"
                else:
                    bad = bytearray(blob)
                    bad[-1] ^= 1
                    if a.open(ad, bytes(bad)) is not None:
                        note = "tampered blob was accepted"
                    else:
                        ok = True
            except Exception as e:
                note = str(e)
            cases.append({"id": f"aead-2e-{i}", "ok": ok, "note": note, "backend": "python"})
        expected = len(rows)
    except Exception as e:
        return {**_n5_missing("n5_0x2e", label, N5_AEAD_2E, t0, 6), "error": str(e)}
    return _n5_result("n5_0x2e", label, cases, expected if expected else 6, t0)


def run_n5_0x32() -> dict[str, Any]:
    """N5 0x32 streaming KATs via the Python reference: blob length and SHA-256 digest."""
    import hashlib

    t0 = time.perf_counter()
    label = "N5 0x32 stream vectors (aead_ref_n5.py)"
    if not N5_STREAM_32.is_file():
        return _n5_missing("n5_0x32", label, N5_STREAM_32, t0, 6)
    cases: list[dict[str, Any]] = []

    def kat_msg(n: int, salt: int) -> bytes:
        # Same deterministic message generator as n5/python/test_octavo_n5.py.
        return bytes(((i * 31) ^ salt ^ (i >> 8)) & 0xFF for i in range(n))

    try:
        _n5, ref = _n5_import()
        lines = N5_STREAM_32.read_text(encoding="utf-8").splitlines()
        seed = bytes.fromhex(next(ln for ln in lines if ln.startswith("# seed "))[7:].strip())
        a = ref.AeadStream(seed)
        rows = [ln for ln in lines if ln.strip() and not ln.startswith("#")]
        for i, line in enumerate(rows):
            note = ""
            ok = False
            try:
                code, ln, salt, ad, nonce, blen, digest = line.split()
                blob = a.seal_with_code(_hex_dash(nonce), _hex_dash(ad), kat_msg(int(ln), int(salt)), int(code))
                if blob[:6] != b"SN5C/\x32":
                    note = "blob missing SN5C/ 0x32 prefix"
                elif len(blob) != int(blen):
                    note = f"length {len(blob)} != {blen}"
                elif hashlib.sha256(blob).hexdigest() != digest:
                    note = "sha256 mismatch"
                else:
                    ok = True
            except Exception as e:
                note = str(e)
            cases.append({"id": f"stream-32-{i}", "ok": ok, "note": note, "backend": "python"})
        expected = len(rows)
    except Exception as e:
        return {**_n5_missing("n5_0x32", label, N5_STREAM_32, t0, 6), "error": str(e)}
    return _n5_result("n5_0x32", label, cases, expected if expected else 6, t0)


def run_n5() -> dict[str, Any]:
    t0 = time.perf_counter()
    suites = [run_n5_block(), run_n5_0x2e(), run_n5_0x32()]
    return {
        "suite": "n5",
        "label": "N5 vector suites (block + 0x2E + 0x32; Python reference)",
        "ok": all(s.get("ok") for s in suites),
        "passed": sum(s.get("passed", 0) for s in suites),
        "failed": sum(s.get("failed", 0) for s in suites),
        "total": sum(s.get("total", 0) for s in suites),
        "elapsed_ms": _ms(t0),
        "suites": suites,
    }


def run_n4() -> dict[str, Any]:
    t0 = time.perf_counter()
    suites = [run_n4_block(), run_n4_0x1c(), run_n4_0x22()]
    return {
        "suite": "n4",
        "label": "N4 vector suites (block + 0x1C + 0x22)",
        "ok": all(s.get("ok") for s in suites),
        "passed": sum(s.get("passed", 0) for s in suites),
        "failed": sum(s.get("failed", 0) for s in suites),
        "total": sum(s.get("total", 0) for s in suites),
        "elapsed_ms": _ms(t0),
        "suites": suites,
    }


def run_suite(name: str) -> dict[str, Any]:
    name = (name or "").strip().lower()
    if name in ("n2_app", "app", "n2-app"):
        return run_n2_app()
    if name in ("n2_score", "score", "n2-score"):
        return run_n2_score()
    if name in ("n3", "n3_aead", "n3-004"):
        raise ValueError(
            "the N3 004 vector suite was removed; N3 is no longer in this playground. "
            "Use n5, n4, n2_app, n2_score, or all. Previous N3 remains in git history at a1b378a."
        )
    if name in ("n5", "n5_all", "n5-kats"):
        return run_n5()
    if name in ("n5_block", "n5-block"):
        return run_n5_block()
    if name in ("n5_0x2e", "n5_aead", "n5-2e"):
        return run_n5_0x2e()
    if name in ("n5_0x32", "n5_stream", "n5-32"):
        return run_n5_0x32()
    if name in ("n4", "n4_all", "n4-kats"):
        return run_n4()
    if name in ("n4_block", "n4-block"):
        return run_n4_block()
    if name in ("n4_0x1c", "n4_aead", "n4-1c"):
        return run_n4_0x1c()
    if name in ("n4_0x22", "n4_pvseg", "n4-22"):
        return run_n4_0x22()
    if name in ("all", ""):
        t0 = time.perf_counter()
        n5 = run_n5()
        n4 = run_n4()
        suites = [run_n2_app(), run_n2_score()] + list(n5.get("suites") or [n5]) + list(n4.get("suites") or [n4])
        return {
            "suite": "all",
            "label": "All vector suites",
            "ok": all(s.get("ok") for s in suites),
            "passed": sum(s.get("passed", 0) for s in suites),
            "failed": sum(s.get("failed", 0) for s in suites),
            "total": sum(s.get("total", 0) for s in suites),
            "elapsed_ms": _ms(t0),
            "suites": suites,
        }
    raise ValueError(f"unknown vector suite {name!r} (try n2_app, n2_score, n5, n4, or all)")


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    result = run_suite(which)
    print(json.dumps(result, indent=2))
    sys.exit(0 if result.get("ok") else 1)
