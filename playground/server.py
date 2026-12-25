#!/usr/bin/env python3
"""Octavo playground: a local, 127.0.0.1-only demo of N6 v2 (primary, default), N5 (legacy), N4, N2, and vetted AEAD.

Octavo is homemade and experimental — for real secrets use AES-GCM-SIV, age, or libsodium.

This server never writes keys to disk automatically. Temporary key files used to
call the official CLIs are created mode 0600 in a private directory and deleted
before the request returns. Bind address is localhost only.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import traceback
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
# Legacy N2 (octavo.py, sneak_n2.py, rust/ CLI) lives in archive/n2/ since N5.
N2_ROOT = REPO_ROOT / "archive" / "n2"
sys.path.insert(0, str(N2_ROOT))

import octavo  # noqa: E402
import sneak_n2 as n2  # noqa: E402

STATIC_DIR = HERE / "static"

# Official build commands (from the repository root).
OCTAVO_BUILD_CMD = "cargo build --release -p octavo-cli --manifest-path archive/n2/rust/Cargo.toml"
N4_BUILD_CMD = (
    "export PATH=\"$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH\" "
    "&& export RUSTFLAGS=\"-D warnings\" "
    "&& cargo build --release --manifest-path n4/cli/Cargo.toml"
)
N5_BUILD_CMD = (
    "export PATH=\"$HOME/.rustup/toolchains/1.100.0-x86_64-unknown-linux-gnu/bin:$PATH\" "
    "&& export RUSTFLAGS=\"-D warnings\" "
    "&& cargo build --release --manifest-path n5/cli/Cargo.toml"
)
OCTAVO_EXPECTED = "archive/n2/rust/target/release/octavo"
N4_EXPECTED = "n4/cli/target/release/octavo-n4"
N5_EXPECTED = "n5/cli/target/release/octavo-n5"
# n5/tools/verify.sh builds into n5/target; accept that location too.
N5_ALT_EXPECTED = "n5/target/release/octavo-n5"
N6_BUILD_CMD = (
    "export RUSTFLAGS=\"-D warnings\" "
    "&& cargo build --release --locked --manifest-path n6/Cargo.toml"
)
N6_EXPECTED = "n6/target/release/octavo-n6"


def _resolve_cli(env_name: str, repo_rel: str, which_name: str, *alts: str) -> Optional[Path]:
    """Resolve a CLI: env override, then the repo release path(s), then PATH.

    If the env var is set, it wins (and a bad path means "not available").
    """
    raw = os.environ.get(env_name)
    if raw:
        p = Path(raw).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return p
        return None
    for rel in (repo_rel, *alts):
        p = REPO_ROOT / rel
        if p.is_file() and os.access(p, os.X_OK):
            return p
    found = shutil.which(which_name)
    return Path(found) if found else None


def _cli_help(kind: str) -> str:
    if kind == "octavo":
        return (
            "The octavo CLI is not built yet. From the repository root run: "
            f"{OCTAVO_BUILD_CMD}. Expected at {OCTAVO_EXPECTED} "
            "(or set OCTAVO_BIN to the binary)."
        )
    if kind == "n4":
        return (
            "The octavo-n4 CLI is not built yet. From the repository root run: "
            f"{N4_BUILD_CMD}. Expected at {N4_EXPECTED} "
            "(or set OCTAVO_N4_BIN to the binary)."
        )
    if kind == "n5":
        return (
            "The octavo-n5 CLI is not built yet. From the repository root run: "
            f"{N5_BUILD_CMD}. Expected at {N5_EXPECTED} "
            "(or set OCTAVO_N5_BIN to the binary)."
        )
    if kind == "n6":
        return (
            "The octavo-n6 CLI is not built yet. From the repository root run: "
            f"{N6_BUILD_CMD}. Expected at {N6_EXPECTED} "
            "(or set OCTAVO_N6_BIN to the binary)."
        )
    raise ValueError(f"unknown CLI kind {kind!r}")


OCTAVO_BIN = _resolve_cli("OCTAVO_BIN", OCTAVO_EXPECTED, "octavo")
N4_BIN = _resolve_cli("OCTAVO_N4_BIN", N4_EXPECTED, "octavo-n4")
N5_BIN = _resolve_cli("OCTAVO_N5_BIN", N5_EXPECTED, "octavo-n5", N5_ALT_EXPECTED)
N6_BIN = _resolve_cli("OCTAVO_N6_BIN", N6_EXPECTED, "octavo-n6")

# Repo-root images only (fixed allowlist; never serve arbitrary paths).
REPO_ASSETS = {
    "/logo.png": REPO_ROOT / "logo.png",
    "/static/logo.png": REPO_ROOT / "logo.png",
    "/sneak-staff-n2.png": N2_ROOT / "sneak-staff-n2.png",
    "/static/sneak-staff-n2.png": N2_ROOT / "sneak-staff-n2.png",
}

HONEST = (
    "Octavo is homemade and experimental — for real secrets use "
    "AES-GCM-SIV, age, or libsodium."
)

N2_APP_LENS = (32, 64)
SEED_LEN = 128
N3_HEADER = b"SN3C/"
N4_SN4F_MAGIC = b"SN4F/"
N4_AEAD_MAGIC = b"SN4C/"
N4_SN3F_MAGIC = b"SN3F/"
N4_FORMAT_1C = 0x1C
N4_FORMAT_1E = 0x1E
N4_FORMAT_22 = 0x22
N4_SN4F_HEADER_LEN = 26  # SN4F/ + version + chunk_size + file_nonce
N4_SEG22_HEADER_LEN = 23  # SN4C/ + 0x22 + size_code + nonce
N4_TAG_LEN = 32
N4_SIZE_CODES = (32768, 65536, 131072, 262144)
# N5 (lead). SN5F v1 = N4's SN4F v1 design re-labelled over the 0x2E POLYVAL-SIV AEAD;
# 0x32 is the streaming POLYVAL-SIV blob: SN5C/ | 0x32 | size_code | nonce(16) | segments | final tag(32).
N5_SN5F_MAGIC = b"SN5F/"
N5_AEAD_MAGIC = b"SN5C/"
N5_FORMAT_2E = 0x2E
N5_FORMAT_32 = 0x32
N5_SN5F_HEADER_LEN = 26  # SN5F/ + version + chunk_size + file_nonce
N5_SEG32_HEADER_LEN = 23  # SN5C/ + 0x32 + size_code + nonce
N5_TAG_LEN = 32
N5_SIZE_CODES = (32768, 65536, 131072, 262144)
# N6 v2 (primary). SN6F chunked stream: SN6F | ver(1) | chunk_size u32le | nonce(16), then
# chunks flags(1) | ct_len u32le | tag(32) | ct. SN6C single-shot POLYVAL-SIV AEAD:
# SN6C | ver(1) | nonce(16) | tag(32) | ct. SN6P passphrase envelope: 30-byte header
# (SN6P | ver | log2_n | r u32le | p u32le | salt(16)) followed by an inner SN6F or SN6C.
N6_SN6F_MAGIC = b"SN6F"
N6_SN6C_MAGIC = b"SN6C"
N6_SN6P_MAGIC = b"SN6P"
N6_KEY_LEN = 32
N6_SN6F_HEADER_LEN = 25
N6_SN6C_HEADER_LEN = 53  # 4 + 1 + nonce(16) + tag(32)
N6_SN6P_HEADER_LEN = 30
N6_CHUNK_FRAME_LEN = 37  # flags(1) + ct_len(4) + tag(32)
N6_TAG_LEN = 32
N6_MAGICS = (N6_SN6F_MAGIC, N6_SN6C_MAGIC, N6_SN6P_MAGIC)
N6_PASSPHRASE_ENV = "OCTAVO_N6_PLAYGROUND_PASSPHRASE"
N6_KEY_ENV = "OCTAVO_N6_KEY"
N6_MAX_PASSPHRASE = 1024
VETTED_MAGIC = b"VGCM"
VETTED_NONCE_LEN = 12
VETTED_TAG_LEN = 16
VETTED_OVERHEAD = 4 + 12 + 16  # magic + nonce + tag (tag lives at end of ciphertext)
# File-tab vetted envelope (distinct from the text-tab VGCM wrapper).
SIV1_MAGIC = b"SIV1"
SIV1_OVERHEAD = 4 + 12 + 16  # SIV1 || nonce(12) || tag(16)
MAX_BODY = 2 * 1024 * 1024
MAX_PLAYGROUND_MSG = 1 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
# 8 MiB file as base64 is ~11 MiB, plus JSON wrapping.
MAX_FILE_REQUEST = 12 * 1024 * 1024
N4_BACKENDS_ALL = ("avx512gfni", "avx2gfni", "avx2", "portable")
# `table` is a non-constant-time test path and is never auto-selected.
SUBPROCESS_TIMEOUT = 30
HEAR_TIMEOUT = 45

# ---------------------------------------------------------------------------
# Optional vetted cipher (real AES-GCM-SIV only; never faked)
# ---------------------------------------------------------------------------

AESGCMSIV = None
CRYPTO_VERSION = None
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV as _AESGCMSIV
    import cryptography as _crypto

    # Probe that AES-GCM-SIV actually works on this box.
    _k = _AESGCMSIV.generate_key(256)
    _c = _AESGCMSIV(_k)
    _n = b"\x00" * 12
    _ct = _c.encrypt(_n, b"probe", b"ad")
    assert _c.decrypt(_n, _ct, b"ad") == b"probe"
    AESGCMSIV = _AESGCMSIV
    CRYPTO_VERSION = getattr(_crypto, "__version__", "unknown")
except Exception:
    AESGCMSIV = None
    CRYPTO_VERSION = None

AGE_BIN = shutil.which("age")


class AppError(Exception):
    """User-facing error with an HTTP status."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _cpu_flags() -> set[str]:
    flags: set[str] = set()
    try:
        text = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return flags
    for line in text.splitlines():
        if line.lower().startswith("flags") or line.lower().startswith("features"):
            parts = line.split(":", 1)
            if len(parts) == 2:
                flags.update(parts[1].split())
    return flags


def detect_n4_backends() -> dict[str, Any]:
    """CPU backends advertised for the N4 rust crate (env name is historical)."""
    flags = _cpu_flags()
    has_avx512 = "avx512f" in flags or "avx512vbmi" in flags or "avx512bw" in flags
    has_gfni = "gfni" in flags
    has_avx2 = "avx2" in flags
    available = ["portable"]
    if has_avx2:
        available.insert(0, "avx2")
    if has_avx2 and has_gfni:
        available.insert(0, "avx2gfni")
    if has_avx512 and has_gfni:
        available.insert(0, "avx512gfni")
    ordered = [b for b in N4_BACKENDS_ALL if b in available]
    default = ordered[0] if ordered else "portable"
    return {
        "available": ordered,
        "default": default,
        "override_env": "OCTAVO_N3_BACKEND",
        "table_note": "table is a non-constant-time test path and is never auto-selected",
    }


def octavo_cli_version() -> str:
    if OCTAVO_BIN is None or not Path(OCTAVO_BIN).is_file():
        return "missing"
    try:
        r = subprocess.run(
            [str(OCTAVO_BIN), "--version"],
            capture_output=True,
            timeout=5,
            text=True,
        )
        out = (r.stdout or r.stderr or "").strip().splitlines()
        # Skip the honest-warning line if present.
        for line in out:
            line = line.strip()
            if line and "homemade" not in line.lower() and "WARNING" not in line:
                return line
        return out[0] if out else "unknown"
    except Exception:
        return "unknown"


N4_BACKEND_INFO = detect_n4_backends()
OCTAVO_VERSION = octavo_cli_version()


def octavo_n4_cli_version() -> str:
    if N4_BIN is None or not Path(N4_BIN).is_file():
        return "missing"
    try:
        r = subprocess.run(
            [str(N4_BIN), "--version"],
            capture_output=True,
            timeout=5,
            text=True,
        )
        out = (r.stdout or r.stderr or "").strip().splitlines()
        for line in out:
            line = line.strip()
            if line and "homemade" not in line.lower() and "WARNING" not in line:
                return line
        return out[0] if out else "unknown"
    except Exception:
        return "unknown"


N4_VERSION = octavo_n4_cli_version()


def octavo_n5_cli_version() -> str:
    if N5_BIN is None or not Path(N5_BIN).is_file():
        return "missing"
    try:
        r = subprocess.run(
            [str(N5_BIN), "--version"],
            capture_output=True,
            timeout=5,
            text=True,
        )
        out = (r.stdout or r.stderr or "").strip().splitlines()
        for line in out:
            line = line.strip()
            if line and "homemade" not in line.lower() and "WARNING" not in line:
                return line
        return out[0] if out else "unknown"
    except Exception:
        return "unknown"


N5_VERSION = octavo_n5_cli_version()


def octavo_n6_cli_version() -> str:
    if N6_BIN is None or not Path(N6_BIN).is_file():
        return "missing"
    try:
        r = subprocess.run(
            [str(N6_BIN), "--help"],
            capture_output=True,
            timeout=5,
            text=True,
        )
        out = ((r.stdout or "") + "\n" + (r.stderr or "")).strip().splitlines()
        for line in out:
            line = line.strip()
            if line.startswith("octavo-n6"):
                return line
        return "octavo-n6"
    except Exception:
        return "unknown"


N6_VERSION = octavo_n6_cli_version()


def _unhex(s: str, *, name: str) -> bytes:
    if s is None:
        raise AppError(f"{name} is missing")
    raw = "".join(str(s).split())
    if raw.startswith("0x") or raw.startswith("0X"):
        raw = raw[2:]
    if not raw:
        raise AppError(f"{name} is empty")
    if len(raw) % 2 != 0:
        raise AppError(f"{name} has an odd number of hex digits")
    try:
        return bytes.fromhex(raw)
    except ValueError:
        raise AppError(f"{name} is not valid hex") from None


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _is_all_zero(b: bytes) -> bool:
    return len(b) > 0 and set(b) == {0}



def _field(obj: dict, *names: str):
    """Return (present, value) for the first named key that was supplied (even if empty)."""
    for name in names:
        if name in obj and obj[name] is not None:
            return True, obj[name]
    return False, None


def require_key(data: bytes, allowed_lens: tuple[int, ...], name: str) -> bytes:
    if not data:
        raise AppError(f"{name} is empty")
    if len(data) not in allowed_lens:
        want = " or ".join(f"{n} bytes ({n * 2} hex digits)" for n in allowed_lens)
        raise AppError(f"{name} is the wrong length: got {len(data)} bytes, expected {want}")
    if _is_all_zero(data):
        raise AppError(f"all-zero {name} is rejected")
    return data


def fresh_n2_seed() -> bytes:
    """CSPRNG 128-byte seed that also passes N2's weak-seed policy when possible."""
    last_err: Optional[Exception] = None
    for _ in range(32):
        seed = secrets.token_bytes(SEED_LEN)
        if _is_all_zero(seed):
            continue
        try:
            n2._seed_bytes(seed)
            return seed
        except Exception as e:  # policy reject; try again
            last_err = e
            continue
    if last_err:
        raise AppError(f"could not generate a policy-passing N2 seed: {last_err}", 500)
    raise AppError("could not generate an N2 seed", 500)


def fresh_n4_seed() -> bytes:
    """CSPRNG 128-byte seed that passes the same weak-seed policy the N4 CLI uses."""
    last_err: Optional[Exception] = None
    for _ in range(32):
        seed = secrets.token_bytes(SEED_LEN)
        if _is_all_zero(seed):
            continue
        try:
            n2._seed_bytes(seed)
            return seed
        except Exception as e:
            last_err = e
            continue
    if last_err:
        raise AppError(f"could not generate a policy-passing N4 seed: {last_err}", 500)
    raise AppError("could not generate an N4 seed", 500)


def fresh_n5_seed() -> bytes:
    """CSPRNG 128-byte seed that passes the same weak-seed policy the N5 CLI uses
    (identical to the N4 policy; see n5/cli/src/policy.rs)."""
    last_err: Optional[Exception] = None
    for _ in range(32):
        seed = secrets.token_bytes(SEED_LEN)
        if _is_all_zero(seed):
            continue
        try:
            n2._seed_bytes(seed)
            return seed
        except Exception as e:
            last_err = e
            continue
    if last_err:
        raise AppError(f"could not generate a policy-passing N5 seed: {last_err}", 500)
    raise AppError("could not generate an N5 seed", 500)


def fresh_app_key() -> bytes:
    return octavo.generate_key()


def decode_payload(obj: dict, field: str = "plaintext", *, optional: bool = False) -> bytes:
    """Read bytes from plaintext / plaintext_hex / plaintext_b64 (or ad*)."""
    hex_key = field + "_hex"
    b64_key = field + "_b64"
    if hex_key in obj and obj[hex_key] is not None and obj[hex_key] != "":
        return _unhex(str(obj[hex_key]), name=hex_key)
    if b64_key in obj and obj[b64_key] is not None and obj[b64_key] != "":
        try:
            return base64.b64decode(str(obj[b64_key]), validate=True)
        except Exception:
            raise AppError(f"{b64_key} is not valid base64") from None
    if field in obj and obj[field] is not None:
        val = obj[field]
        if isinstance(val, (bytes, bytearray)):
            return bytes(val)
        return str(val).encode("utf-8")
    if optional:
        return b""
    raise AppError(f"{field} is missing")


def cap_msg(data: bytes, *, name: str = "plaintext") -> bytes:
    if len(data) > MAX_PLAYGROUND_MSG:
        raise AppError(f"{name} is too long for this playground (max {MAX_PLAYGROUND_MSG} bytes)")
    return data


# ---------------------------------------------------------------------------
# Header breakdowns
# ---------------------------------------------------------------------------

def _section(name: str, offset: int, data: bytes, *, text: Optional[str] = None) -> dict[str, Any]:
    item = {
        "name": name,
        "offset": offset,
        "length": len(data),
        "value_hex": data.hex(),
    }
    if text is not None:
        item["value_text"] = text
    return item


def parse_n2_blob(blob: bytes) -> dict[str, Any]:
    if not blob:
        raise AppError("blob is empty")
    version = blob[0]
    magic = blob[1:4] if len(blob) >= 4 else blob[1:]
    magic_txt = ""
    try:
        magic_txt = magic.decode("ascii")
    except Exception:
        magic_txt = ""

    if version == 6 and len(blob) >= 4 and magic == b"SN2":
        # version(1) || SN2(3) || pickup(16) || nonce(16) || commit(32) || ct(128) || tag(32)
        if len(blob) != n2.BLOB_LEN:
            # Still try to label what we can, but flag the length.
            pass
        need = n2.BLOB_LEN
        if len(blob) < 68:
            raise AppError(f"N2 v6 blob is too short ({len(blob)} bytes)")
        pickup = blob[4:20]
        nonce = blob[20:36]
        commit = blob[36:68]
        # Remainder: ciphertext || tag(32) if long enough
        if len(blob) >= 100:
            ct = blob[68:-32]
            tag = blob[-32:]
        else:
            ct = blob[68:]
            tag = b""
        sections = [
            _section("version", 0, blob[0:1], text="6"),
            _section("magic", 1, blob[1:4], text="SN2"),
            _section("pickup", 4, pickup),
            _section("nonce", 20, nonce),
            _section("commit", 36, commit),
            _section("ciphertext", 68, ct),
        ]
        if tag:
            sections.append(_section("tag", 68 + len(ct), tag))
        return {
            "engine": "n2",
            "format": "v6",
            "version": 6,
            "magic": "SN2",
            "overhead": 100,  # 228 - 128; v6 always pads to one 128-byte block
            "ciphertext_length": len(ct),
            "total_length": len(blob),
            "expected_length": need,
            "sections": sections,
        }

    if version == 9 and len(blob) >= 4 and magic == b"SN2":
        # version(1) || SN2(3) || pickup(16) || nonce(16) || commit(32) || chunk_size(4) || body
        if len(blob) < 76:
            raise AppError(f"N2 v9 blob is too short ({len(blob)} bytes)")
        pickup = blob[4:20]
        nonce = blob[20:36]
        commit = blob[36:68]
        chunk_size = blob[68:72]
        body = blob[72:]
        # Last 32 bytes of the stream are the final chunk tag.
        tag = body[-32:] if len(body) >= 32 else b""
        ct = body[:-32] if len(body) >= 32 else body
        cs_int = int.from_bytes(chunk_size, "big")
        sections = [
            _section("version", 0, blob[0:1], text="9"),
            _section("magic", 1, blob[1:4], text="SN2"),
            _section("pickup", 4, pickup),
            _section("nonce", 20, nonce),
            _section("commit", 36, commit),
            _section("chunk_size", 68, chunk_size, text=str(cs_int)),
            _section("ciphertext", 72, ct),
        ]
        if tag:
            sections.append(_section("tag", 72 + len(ct), tag))
        return {
            "engine": "n2",
            "format": "v9",
            "version": 9,
            "magic": "SN2",
            "overhead": 72 + 32,  # header + at least one 32-byte tag (more tags if multi-chunk)
            "ciphertext_length": len(ct),
            "total_length": len(blob),
            "chunk_size": cs_int,
            "sections": sections,
        }

    return {
        "engine": "n2",
        "format": "unknown",
        "version": version,
        "magic": magic_txt or magic.hex(),
        "overhead": None,
        "ciphertext_length": None,
        "total_length": len(blob),
        "sections": [
            _section("version", 0, blob[0:1], text=str(version)),
            _section("rest", 1, blob[1:]),
        ],
        "note": "unrecognised N2 blob layout",
    }


def n3_legacy_error() -> None:
    """Clear error for leftover N3 (SN3C/ or SN3F/) files. N3 is no longer in the playground."""
    raise AppError(
        "this is an N3 (SN3C/ or SN3F/) blob; this playground no longer includes N3, "
        "and octavo-n4 (SN4C/ / SN4F/) cannot open it. Previous N3 remains in git "
        "history at commit a1b378a."
    )


def parse_vetted_blob(blob: bytes) -> dict[str, Any]:
    if len(blob) < 4 + VETTED_NONCE_LEN + VETTED_TAG_LEN:
        raise AppError(f"vetted blob is too short ({len(blob)} bytes)")
    if blob[:4] != VETTED_MAGIC:
        raise AppError("vetted blob does not start with VGCM")
    nonce = blob[4:16]
    body = blob[16:]  # ciphertext || tag(16)
    if len(body) < VETTED_TAG_LEN:
        raise AppError("vetted blob is missing its tag")
    ct, tag = body[:-16], body[-16:]
    return {
        "engine": "vetted",
        "format": "AES-GCM-SIV",
        "version": None,
        "magic": "VGCM",
        "overhead": 4 + 12 + 16,
        "ciphertext_length": len(ct),
        "total_length": len(blob),
        "sections": [
            _section("header", 0, blob[:4], text="VGCM"),
            _section("nonce", 4, nonce),
            _section("ciphertext", 16, ct),
            _section("tag", 16 + len(ct), tag),
        ],
    }



def parse_siv1_blob(blob: bytes) -> dict[str, Any]:
    if len(blob) < SIV1_OVERHEAD:
        raise AppError(f"SIV1 blob is too short ({len(blob)} bytes)")
    if blob[:4] != SIV1_MAGIC:
        raise AppError("vetted file does not start with SIV1")
    nonce = blob[4:16]
    body = blob[16:]
    if len(body) < VETTED_TAG_LEN:
        raise AppError("SIV1 blob is missing its tag")
    ct, tag = body[:-16], body[-16:]
    return {
        "engine": "vetted",
        "format": "AES-GCM-SIV (SIV1 file envelope)",
        "version": None,
        "magic": "SIV1",
        "overhead": SIV1_OVERHEAD,
        "ciphertext_length": len(ct),
        "total_length": len(blob),
        "sections": [
            _section("header", 0, blob[:4], text="SIV1"),
            _section("nonce", 4, nonce),
            _section("ciphertext", 16, ct),
            _section("tag", 16 + len(ct), tag),
        ],
    }


def n5_blob_in_n4_error() -> None:
    raise AppError(
        "this is an N5 (SN5F/ or SN5C/) blob; octavo-n4 cannot open it. Open it with "
        "the N5 tab (octavo-n5). N4 and N5 are separate formats and keys."
    )


def n4_blob_in_n5_error() -> None:
    raise AppError(
        "this is an N4 (SN4F/ or SN4C/) blob; octavo-n5 cannot open it. Open it with "
        "the N4 tab (octavo-n4). N5 refuses N4 files by design."
    )


def parse_n4_blob(blob: bytes) -> dict[str, Any]:
    if blob.startswith(N5_SN5F_MAGIC) or blob.startswith(N5_AEAD_MAGIC):
        n5_blob_in_n4_error()
    if blob.startswith(N3_HEADER) or blob.startswith(N4_SN3F_MAGIC):
        raise AppError(
            "this is an N3 (SN3C/ or SN3F/) blob; this octavo-n4 build is N4 "
            "(SN4C/ / SN4F/) and cannot open it"
        )
    if blob.startswith(N4_SN4F_MAGIC):
        if len(blob) < N4_SN4F_HEADER_LEN + N4_TAG_LEN:
            raise AppError(
                f"N4 SN4F file is too short ({len(blob)} bytes, need at least "
                f"{N4_SN4F_HEADER_LEN + N4_TAG_LEN})"
            )
        version = blob[5]
        if version != 0x01:
            raise AppError(f"SN4F version is 0x{version:02X}, expected 0x01")
        chunk_size = int.from_bytes(blob[6:10], "little")
        file_nonce = blob[10:26]
        body = blob[N4_SN4F_HEADER_LEN:]
        tag = body[:N4_TAG_LEN]
        rest = body[N4_TAG_LEN:]
        return {
            "engine": "n4",
            "format": "SN4F",
            "version": 1,
            "magic": "SN4F/",
            "chunk_size": chunk_size,
            "overhead": N4_SN4F_HEADER_LEN + N4_TAG_LEN,
            "ciphertext_length": max(0, len(blob) - N4_SN4F_HEADER_LEN - N4_TAG_LEN),
            "total_length": len(blob),
            "sections": [
                _section("header", 0, blob[:N4_SN4F_HEADER_LEN], text="SN4F/ v1 + chunk size + file nonce"),
                _section("nonce", 10, file_nonce),
                _section("tag", N4_SN4F_HEADER_LEN, tag),
                _section("ciphertext", N4_SN4F_HEADER_LEN + N4_TAG_LEN, rest),
            ],
        }
    if blob.startswith(N4_AEAD_MAGIC):
        if len(blob) < 6:
            raise AppError(f"N4 blob is too short ({len(blob)} bytes)")
        fmt = blob[5]
        if fmt == N4_FORMAT_22:
            if len(blob) < N4_SEG22_HEADER_LEN + N4_TAG_LEN:
                raise AppError(
                    f"N4 0x22 blob is too short ({len(blob)} bytes, need at least "
                    f"{N4_SEG22_HEADER_LEN + N4_TAG_LEN})"
                )
            size_code = blob[6]
            nonce = blob[7:N4_SEG22_HEADER_LEN]
            mid = blob[N4_SEG22_HEADER_LEN:-N4_TAG_LEN]
            tag = blob[-N4_TAG_LEN:]
            seg = N4_SIZE_CODES[size_code] if size_code < len(N4_SIZE_CODES) else None
            return {
                "engine": "n4",
                "format": "0x22",
                "version": fmt,
                "magic": "SN4C/",
                "size_code": size_code,
                "segment_size": seg,
                "overhead": N4_SEG22_HEADER_LEN + N4_TAG_LEN,
                "ciphertext_length": len(mid),
                "total_length": len(blob),
                "sections": [
                    _section("header", 0, blob[:N4_SEG22_HEADER_LEN], text="SN4C/ + 0x22 + size code + nonce"),
                    _section("nonce", 7, nonce),
                    _section("ciphertext", N4_SEG22_HEADER_LEN, mid),
                    _section("tag", len(blob) - N4_TAG_LEN, tag),
                ],
            }
        if fmt == N4_FORMAT_1C:
            if len(blob) < 54:
                raise AppError(f"N4 0x1C blob is too short ({len(blob)} bytes, need at least 54)")
            nonce, tag, ct = blob[6:22], blob[22:54], blob[54:]
            return {
                "engine": "n4",
                "format": "0x1C",
                "version": fmt,
                "magic": "SN4C/",
                "overhead": 54,
                "ciphertext_length": len(ct),
                "total_length": len(blob),
                "sections": [
                    _section("header", 0, blob[:6], text="SN4C/ + 0x1C"),
                    _section("nonce", 6, nonce),
                    _section("tag", 22, tag),
                    _section("ciphertext", 54, ct),
                ],
            }
        if fmt == N4_FORMAT_1E:
            raise AppError("N4 0x1E (POLYVAL-SIV) is a lab mode and is not offered in this playground")
        raise AppError(f"N4 SN4C/ format byte is 0x{fmt:02X}, expected 0x1C or 0x22")
    raise AppError("N4 blob does not start with SN4F/ or SN4C/")


def parse_n5_blob(blob: bytes) -> dict[str, Any]:
    if blob.startswith(N4_SN4F_MAGIC) or blob.startswith(N4_AEAD_MAGIC):
        n4_blob_in_n5_error()
    if blob.startswith(N3_HEADER) or blob.startswith(N4_SN3F_MAGIC):
        raise AppError(
            "this is an N3 (SN3C/ or SN3F/) blob; octavo-n5 cannot open it and this "
            "playground no longer includes N3"
        )
    if blob.startswith(N5_SN5F_MAGIC):
        if len(blob) < N5_SN5F_HEADER_LEN + N5_TAG_LEN:
            raise AppError(
                f"N5 SN5F file is too short ({len(blob)} bytes, need at least "
                f"{N5_SN5F_HEADER_LEN + N5_TAG_LEN})"
            )
        version = blob[5]
        if version != 0x01:
            raise AppError(f"SN5F version is 0x{version:02X}, expected 0x01")
        chunk_size = int.from_bytes(blob[6:10], "little")
        file_nonce = blob[10:26]
        body = blob[N5_SN5F_HEADER_LEN:]
        tag = body[:N5_TAG_LEN]
        rest = body[N5_TAG_LEN:]
        return {
            "engine": "n5",
            "format": "SN5F",
            "version": 1,
            "magic": "SN5F/",
            "chunk_size": chunk_size,
            "overhead": N5_SN5F_HEADER_LEN + N5_TAG_LEN,
            "ciphertext_length": max(0, len(blob) - N5_SN5F_HEADER_LEN - N5_TAG_LEN),
            "total_length": len(blob),
            "sections": [
                _section("header", 0, blob[:N5_SN5F_HEADER_LEN], text="SN5F/ v1 + chunk size + file nonce"),
                _section("nonce", 10, file_nonce),
                _section("tag", N5_SN5F_HEADER_LEN, tag),
                _section("ciphertext", N5_SN5F_HEADER_LEN + N5_TAG_LEN, rest),
            ],
        }
    if blob.startswith(N5_AEAD_MAGIC):
        if len(blob) < 6:
            raise AppError(f"N5 blob is too short ({len(blob)} bytes)")
        fmt = blob[5]
        if fmt == N5_FORMAT_32:
            if len(blob) < N5_SEG32_HEADER_LEN + N5_TAG_LEN:
                raise AppError(
                    f"N5 0x32 blob is too short ({len(blob)} bytes, need at least "
                    f"{N5_SEG32_HEADER_LEN + N5_TAG_LEN})"
                )
            size_code = blob[6]
            nonce = blob[7:N5_SEG32_HEADER_LEN]
            mid = blob[N5_SEG32_HEADER_LEN:-N5_TAG_LEN]
            tag = blob[-N5_TAG_LEN:]
            seg = N5_SIZE_CODES[size_code] if size_code < len(N5_SIZE_CODES) else None
            return {
                "engine": "n5",
                "format": "0x32",
                "version": fmt,
                "magic": "SN5C/",
                "size_code": size_code,
                "segment_size": seg,
                "overhead": N5_SEG32_HEADER_LEN + N5_TAG_LEN,
                "ciphertext_length": len(mid),
                "total_length": len(blob),
                "sections": [
                    _section("header", 0, blob[:N5_SEG32_HEADER_LEN], text="SN5C/ + 0x32 + size code + nonce"),
                    _section("nonce", 7, nonce),
                    _section("ciphertext", N5_SEG32_HEADER_LEN, mid),
                    _section("tag", len(blob) - N5_TAG_LEN, tag),
                ],
                "note": "ciphertext includes each segment's own 32-byte tag; the last 32 bytes are the final tag",
            }
        if fmt == N5_FORMAT_2E:
            raise AppError(
                "a bare N5 0x2E blob is a library primitive (it is the record format inside SN5F) "
                "and is not opened by the octavo-n5 CLI; use SN5F or 0x32"
            )
        raise AppError(f"N5 SN5C/ format byte is 0x{fmt:02X}, expected 0x32")
    raise AppError("N5 blob does not start with SN5F/ or SN5C/")


def n6_blob_elsewhere_error(where: str) -> None:
    raise AppError(
        f"this is an N6 (SN6F, SN6C or SN6P) blob; {where} cannot open it. Open it with "
        "the N6 tab (octavo-n6). N6 is a separate design and format."
    )


def _n6_sn6f_plain_len(blob: bytes, base: int) -> int:
    """Sum of chunk ciphertext lengths (plaintext length for an untampered stream)."""
    pos = base + N6_SN6F_HEADER_LEN
    total = 0
    while pos + N6_CHUNK_FRAME_LEN <= len(blob):
        flags = blob[pos]
        n = int.from_bytes(blob[pos + 1:pos + 5], "little")
        total += n
        pos += N6_CHUNK_FRAME_LEN + n
        if flags == 0x01:
            break
    return total


def _n6_inner_sections(blob: bytes, base: int, magic: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Describe an SN6F or SN6C blob that starts at offset base inside blob."""
    if magic == N6_SN6F_MAGIC:
        if len(blob) < base + N6_SN6F_HEADER_LEN + N6_CHUNK_FRAME_LEN:
            raise AppError(
                f"N6 SN6F stream is too short ({len(blob)} bytes, need at least "
                f"{base + N6_SN6F_HEADER_LEN + N6_CHUNK_FRAME_LEN})"
            )
        version = blob[base + 4]
        if version != 0x01:
            raise AppError(f"SN6F version is 0x{version:02X}, expected 0x01")
        chunk_size = int.from_bytes(blob[base + 5:base + 9], "little")
        nonce_off = base + 9
        first = base + N6_SN6F_HEADER_LEN
        first_len = int.from_bytes(blob[first + 1:first + 5], "little")
        tag_off = first + 5
        ct_off = first + N6_CHUNK_FRAME_LEN
        info = {
            "format": "SN6F",
            "magic": "SN6F",
            "chunk_size": chunk_size,
            "overhead": len(blob) - base - _n6_sn6f_plain_len(blob, base),
        }
        sections = [
            _section("header", base, blob[base:base + N6_SN6F_HEADER_LEN], text="SN6F v1 + chunk size + nonce"),
            _section("nonce", nonce_off, blob[nonce_off:nonce_off + 16]),
            _section("tag", tag_off, blob[tag_off:tag_off + N6_TAG_LEN], text="first chunk tag"),
            _section("ciphertext", ct_off, blob[ct_off:min(len(blob), ct_off + first_len)], text="first chunk ciphertext"),
        ]
        rest_off = ct_off + first_len
        if rest_off < len(blob):
            sections.append(_section("rest", rest_off, blob[rest_off:], text="later chunks (each with its own tag)"))
        return info, sections
    if magic == N6_SN6C_MAGIC:
        if len(blob) < base + N6_SN6C_HEADER_LEN:
            raise AppError(
                f"N6 SN6C blob is too short ({len(blob)} bytes, need at least {base + N6_SN6C_HEADER_LEN})"
            )
        version = blob[base + 4]
        if version != 0x01:
            raise AppError(f"SN6C version is 0x{version:02X}, expected 0x01")
        info = {"format": "SN6C", "magic": "SN6C", "overhead": N6_SN6C_HEADER_LEN}
        sections = [
            _section("header", base, blob[base:base + 5], text="SN6C v1"),
            _section("nonce", base + 5, blob[base + 5:base + 21]),
            _section("tag", base + 21, blob[base + 21:base + 53]),
            _section("ciphertext", base + 53, blob[base + 53:]),
        ]
        return info, sections
    raise AppError("N6 envelope does not contain an SN6F or SN6C blob")


def parse_n6_blob(blob: bytes) -> dict[str, Any]:
    if blob.startswith(N5_SN5F_MAGIC) or blob.startswith(N5_AEAD_MAGIC):
        raise AppError("this is an N5 (SN5F/ or SN5C/) blob; octavo-n6 cannot open it. Open it with the N5 tab (octavo-n5).")
    if blob.startswith(N4_SN4F_MAGIC) or blob.startswith(N4_AEAD_MAGIC):
        raise AppError("this is an N4 (SN4F/ or SN4C/) blob; octavo-n6 cannot open it. Open it with the N4 tab (octavo-n4).")
    if blob.startswith(N3_HEADER) or blob.startswith(N4_SN3F_MAGIC):
        n3_legacy_error()
    magic = blob[:4]
    if magic == N6_SN6P_MAGIC:
        if len(blob) < N6_SN6P_HEADER_LEN + 5:
            raise AppError(f"N6 SN6P envelope is too short ({len(blob)} bytes)")
        version = blob[4]
        if version != 0x01:
            raise AppError(f"SN6P version is 0x{version:02X}, expected 0x01")
        log2_n = blob[5]
        r_cost = int.from_bytes(blob[6:10], "little")
        p_cost = int.from_bytes(blob[10:14], "little")
        inner_magic = blob[N6_SN6P_HEADER_LEN:N6_SN6P_HEADER_LEN + 4]
        info, sections = _n6_inner_sections(blob, N6_SN6P_HEADER_LEN, inner_magic)
        inner_fmt = info["format"]
        sections = [
            _section("header", 0, blob[:N6_SN6P_HEADER_LEN], text=f"SN6P v1 scrypt envelope (log2 N={log2_n}, r={r_cost}, p={p_cost}) + salt"),
        ] + sections
        inner_over = int(info.get("overhead") or 0)
        return {
            "engine": "n6",
            "format": "SN6P",
            "inner_format": inner_fmt,
            "version": 1,
            "magic": "SN6P",
            "scrypt": {"log2_n": log2_n, "r": r_cost, "p": p_cost},
            "overhead": N6_SN6P_HEADER_LEN + inner_over,
            "ciphertext_length": max(0, len(blob) - N6_SN6P_HEADER_LEN - inner_over),
            "total_length": len(blob),
            "sections": sections,
            "note": "Passphrase envelope: open it with the same passphrase (octavo-n6 --passphrase).",
        }
    if magic in (N6_SN6F_MAGIC, N6_SN6C_MAGIC):
        info, sections = _n6_inner_sections(blob, 0, magic)
        overhead = int(info.get("overhead") or 0)
        out = {
            "engine": "n6",
            "format": info["format"],
            "version": 1,
            "magic": info["magic"],
            "overhead": overhead,
            "ciphertext_length": max(0, len(blob) - overhead),
            "total_length": len(blob),
            "sections": sections,
        }
        if "chunk_size" in info:
            out["chunk_size"] = info["chunk_size"]
        return out
    raise AppError("N6 blob does not start with SN6F, SN6C or SN6P")


def parse_blob_auto(blob: bytes) -> dict[str, Any]:
    if blob[:4] in N6_MAGICS:
        return parse_n6_blob(blob)
    if blob.startswith(N5_SN5F_MAGIC) or blob.startswith(N5_AEAD_MAGIC):
        return parse_n5_blob(blob)
    if blob.startswith(N4_SN4F_MAGIC) or blob.startswith(N4_AEAD_MAGIC):
        return parse_n4_blob(blob)
    if blob.startswith(N3_HEADER) or blob.startswith(N4_SN3F_MAGIC):
        n3_legacy_error()
    if blob.startswith(VETTED_MAGIC):
        return parse_vetted_blob(blob)
    if blob.startswith(SIV1_MAGIC):
        return parse_siv1_blob(blob)
    if len(blob) >= 4 and blob[1:4] == b"SN2":
        return parse_n2_blob(blob)
    raise AppError("unrecognised blob (expected SN6F, SN6C, SN6P, SN5F/, SN5C/, SN4F/, SN4C/, SN2, SN3C/, or VGCM)")


def envelope(blob: bytes, header: dict[str, Any], **extra: Any) -> dict[str, Any]:
    out = {
        "ok": True,
        "warning": HONEST,
        "blob_hex": blob.hex(),
        "blob_b64": _b64(blob),
        "header": header,
    }
    out.update(extra)
    return out


# ---------------------------------------------------------------------------
# Engines
# ---------------------------------------------------------------------------

def n2_seal(obj: dict) -> dict[str, Any]:
    msg = cap_msg(decode_payload(obj, "plaintext"))
    ad = cap_msg(decode_payload(obj, "ad", optional=True), name="ad")
    has_key, key_raw = _field(obj, "key_hex", "key")
    has_seed, seed_raw = _field(obj, "seed_hex", "seed")

    if has_key:
        if key_raw == "":
            raise AppError("N2 app key is empty")
        key = require_key(_unhex(str(key_raw), name="key"), N2_APP_LENS, "N2 app key")
        if len(msg) > n2.MAX_MSG:
            # Auto-upgrade to the v9 rehearsal stream using the expanded seed,
            # so longer playground messages still work.
            seed = octavo.expand_key(key)
            blob = _n2_cli_seal(seed, msg, ad)
            header = parse_n2_blob(blob)
            return envelope(blob, header, engine="n2", used="octavo v9 (app key expanded; message > 127 bytes)")
        try:
            blob = octavo.seal(key, msg, ad)
        except (ValueError, TypeError) as e:
            raise AppError(str(e)) from e
        except n2.Rejected as e:
            raise AppError(str(e) or "rejected") from e
        header = parse_n2_blob(blob)
        return envelope(blob, header, engine="n2", used="octavo.py v6")

    if has_seed:
        if seed_raw == "":
            raise AppError("N2 seed is empty")
        seed = require_key(_unhex(str(seed_raw), name="seed"), (SEED_LEN,), "N2 seed")
        try:
            n2._seed_bytes(seed)
        except Exception as e:
            raise AppError(f"N2 seed rejected: {e}") from e
        blob = _n2_cli_seal(seed, msg, ad)
        header = parse_n2_blob(blob)
        return envelope(blob, header, engine="n2", used="octavo CLI v9")

    raise AppError("N2 seal needs a 32- or 64-byte app key, or a 128-byte seed")


def n2_open(obj: dict) -> dict[str, Any]:
    blob = _blob_from(obj)
    ad = cap_msg(decode_payload(obj, "ad", optional=True), name="ad")
    has_key, key_raw = _field(obj, "key_hex", "key")
    has_seed, seed_raw = _field(obj, "seed_hex", "seed")

    if has_key:
        if key_raw == "":
            raise AppError("N2 app key is empty")
        key = require_key(_unhex(str(key_raw), name="key"), N2_APP_LENS, "N2 app key")
        # v6 first; if the blob is v9, expand and use the CLI.
        if blob and blob[0] == 9:
            seed = octavo.expand_key(key)
            pt = _n2_cli_open(seed, blob, ad)
            return {
                "ok": True,
                "warning": HONEST,
                "engine": "n2",
                "used": "octavo CLI v9 (app key expanded)",
                "plaintext": _safe_text(pt),
                "plaintext_hex": pt.hex(),
                "plaintext_b64": _b64(pt),
                "header": parse_n2_blob(blob),
            }
        try:
            pt = octavo.open_(key, blob, ad)
        except n2.AuthError as e:
            raise AppError(str(e) or "authentication failed") from e
        except n2.UnsupportedVersion as e:
            raise AppError(str(e) or "unsupported version") from e
        except n2.Rejected as e:
            raise AppError(str(e) or "rejected") from e
        except (ValueError, TypeError) as e:
            raise AppError(str(e)) from e
        return {
            "ok": True,
            "warning": HONEST,
            "engine": "n2",
            "used": "octavo.py v6",
            "plaintext": _safe_text(pt),
            "plaintext_hex": pt.hex(),
            "plaintext_b64": _b64(pt),
            "header": parse_n2_blob(blob),
        }

    if has_seed:
        if seed_raw == "":
            raise AppError("N2 seed is empty")
        seed = require_key(_unhex(str(seed_raw), name="seed"), (SEED_LEN,), "N2 seed")
        pt = _n2_cli_open(seed, blob, ad)
        return {
            "ok": True,
            "warning": HONEST,
            "engine": "n2",
            "used": "octavo CLI v9",
            "plaintext": _safe_text(pt),
            "plaintext_hex": pt.hex(),
            "plaintext_b64": _b64(pt),
            "header": parse_n2_blob(blob),
        }

    raise AppError("N2 open needs a 32- or 64-byte app key, or a 128-byte seed")


@contextmanager
def _temp_key_file(seed: bytes):
    """Write a 0600 hex seed file for the official CLI, then delete it."""
    if OCTAVO_BIN is None or not Path(OCTAVO_BIN).is_file():
        raise AppError(_cli_help("octavo"), 503)
    d = tempfile.mkdtemp(prefix="octavo_app_", dir="/tmp")
    path = os.path.join(d, "key")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, seed.hex().encode("ascii") + b"\n")
        os.close(fd)
        fd = -1
        yield path, d
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        # Best-effort cleanup of everything we created.
        try:
            for name in os.listdir(d):
                try:
                    os.remove(os.path.join(d, name))
                except OSError:
                    pass
            os.rmdir(d)
        except OSError:
            pass


def _n2_cli_seal(seed: bytes, msg: bytes, ad: bytes) -> bytes:
    with _temp_key_file(seed) as (key_path, _d):
        cmd = [str(OCTAVO_BIN), "seal", "--key", key_path, "-o", "-", "-"]
        if ad:
            cmd.extend(["--ad-hex", ad.hex()])
        r = subprocess.run(
            cmd,
            input=msg,
            capture_output=True,
            timeout=SUBPROCESS_TIMEOUT,
        )
    if r.returncode != 0:
        err = _cli_err(r)
        raise AppError(err or "N2 CLI seal failed")
    return r.stdout


def _n2_cli_open(seed: bytes, blob: bytes, ad: bytes) -> bytes:
    with _temp_key_file(seed) as (key_path, _d):
        cmd = [str(OCTAVO_BIN), "open", "--key", key_path, "-o", "-", "-"]
        if ad:
            cmd.extend(["--ad-hex", ad.hex()])
        r = subprocess.run(
            cmd,
            input=blob,
            capture_output=True,
            timeout=SUBPROCESS_TIMEOUT,
        )
    if r.returncode != 0:
        err = _cli_err(r)
        # Normalise auth failures so the UI can show a short phrase.
        low = err.lower()
        if "auth" in low or "failed" in low or "reject" in low or "verify" in low:
            raise AppError("authentication failed")
        raise AppError(err or "N2 CLI open failed")
    return r.stdout


def _cli_err(r: subprocess.CompletedProcess) -> str:
    text = (r.stderr or r.stdout or b"").decode("utf-8", errors="replace").strip()
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    # Drop the honest-warning prefix so the actual reason is visible.
    kept = [
        ln
        for ln in lines
        if not ln.startswith("WARNING:")
        and "homemade" not in ln.lower()
        and "libsodium" not in ln.lower()
    ]
    msg = " ".join(kept) or " ".join(lines)
    # Never echo a key if a path leaked; keep it short.
    if len(msg) > 400:
        msg = msg[:400] + "…"
    return msg


def _n4_format(obj: dict) -> str:
    raw = str(obj.get("format") or obj.get("n4_format") or "sn4f").strip().lower()
    if raw in ("sn4f", "n4f", "0x1c", "1c", "default", ""):
        return "sn4f"
    if raw in ("0x22", "22", "pvseg", "seg", "streaming"):
        return "0x22"
    raise AppError('N4 format must be "sn4f" (default) or "0x22"')


@contextmanager
def _temp_workspace(prefix: str = "octavo_n4_"):
    """Private temp directory for 0600 key/input/output files; always deleted."""
    d = tempfile.mkdtemp(prefix=prefix, dir="/tmp")
    try:
        yield d
    finally:
        try:
            for name in os.listdir(d):
                try:
                    os.remove(os.path.join(d, name))
                except OSError:
                    pass
            os.rmdir(d)
        except OSError:
            pass


def _write_0600(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


def _n4_need_bin() -> Path:
    if N4_BIN is None or not Path(N4_BIN).is_file():
        raise AppError(_cli_help("n4"), 503)
    return Path(N4_BIN)


def _n4_seed_from(obj: dict, *, action: str) -> bytes:
    seed_raw = obj.get("seed_hex") or obj.get("seed") or obj.get("key_hex") or obj.get("key")
    if not seed_raw:
        raise AppError(f"N4 {action} needs a 128-byte seed")
    return require_key(_unhex(str(seed_raw), name="seed"), (SEED_LEN,), "N4 seed")


def n4_cli_seal(seed: bytes, msg: bytes, ad: bytes, fmt: str) -> bytes:
    _n4_need_bin()
    with _temp_workspace() as d:
        key_path = os.path.join(d, "key")
        in_path = os.path.join(d, "in.bin")
        out_path = os.path.join(d, "out.bin")
        _write_0600(key_path, seed.hex().encode("ascii") + b"\n")
        _write_0600(in_path, msg)
        cmd = [str(N4_BIN), "seal", "--key", key_path, "-o", out_path, in_path]
        if ad:
            cmd.extend(["--ad-hex", ad.hex()])
        if fmt == "0x22":
            cmd.extend(["--format", "0x22"])
        r = subprocess.run(cmd, capture_output=True, timeout=SUBPROCESS_TIMEOUT)
        if r.returncode != 0:
            err = _cli_err(r)
            if err.startswith("octavo-n4:"):
                err = err[len("octavo-n4:") :].strip()
            raise AppError(err or "N4 CLI seal failed")
        try:
            with open(out_path, "rb") as f:
                return f.read()
        except OSError as e:
            raise AppError(f"N4 CLI seal produced no output file: {e}", 500) from e


def n4_cli_open(seed: bytes, blob: bytes, ad: bytes) -> bytes:
    _n4_need_bin()
    with _temp_workspace() as d:
        key_path = os.path.join(d, "key")
        in_path = os.path.join(d, "in.bin")
        out_path = os.path.join(d, "out.bin")
        _write_0600(key_path, seed.hex().encode("ascii") + b"\n")
        _write_0600(in_path, blob)
        cmd = [str(N4_BIN), "open", "--key", key_path, "-o", out_path, in_path]
        if ad:
            cmd.extend(["--ad-hex", ad.hex()])
        r = subprocess.run(cmd, capture_output=True, timeout=SUBPROCESS_TIMEOUT)
        if r.returncode != 0:
            err = _cli_err(r)
            if err.startswith("octavo-n4:"):
                err = err[len("octavo-n4:") :].strip()
            low = err.lower()
            if any(k in low for k in ("auth", "reject", "sn3c", "sn3f", "n3 (", "wrong key", "modified", "prefix", "too short")):
                raise AppError(err or "authentication failed")
            raise AppError(err or "N4 CLI open failed")
        if not os.path.isfile(out_path):
            raise AppError("N4 open failed (no output file was published)")
        with open(out_path, "rb") as f:
            return f.read()


def n4_seal(obj: dict) -> dict[str, Any]:
    _n4_need_bin()
    msg = cap_msg(decode_payload(obj, "plaintext"))
    ad = cap_msg(decode_payload(obj, "ad", optional=True), name="ad")
    seed = _n4_seed_from(obj, action="seal")
    fmt = _n4_format(obj)
    blob = n4_cli_seal(seed, msg, ad, fmt)
    header = parse_n4_blob(blob)
    used = "octavo-n4 SN4F (0x1C chunks)" if fmt == "sn4f" else "octavo-n4 0x22 streaming"
    return envelope(blob, header, engine="n4", used=used, format=header.get("format"))


def n4_open(obj: dict) -> dict[str, Any]:
    _n4_need_bin()
    blob = _blob_from(obj)
    ad = cap_msg(decode_payload(obj, "ad", optional=True), name="ad")
    seed = _n4_seed_from(obj, action="open")
    if blob[:4] in N6_MAGICS:
        n6_blob_elsewhere_error("octavo-n4")
    if blob.startswith(N5_SN5F_MAGIC) or blob.startswith(N5_AEAD_MAGIC):
        n5_blob_in_n4_error()
    if blob.startswith(N3_HEADER) or blob.startswith(N4_SN3F_MAGIC):
        raise AppError(
            "this is an N3 (SN3C/ or SN3F/) blob; this octavo-n4 build is N4 "
            "(SN4C/ / SN4F/) and cannot open it"
        )
    pt = n4_cli_open(seed, blob, ad)
    try:
        header = parse_n4_blob(blob)
    except AppError:
        header = {"total_length": len(blob)}
    return {
        "ok": True,
        "warning": HONEST,
        "engine": "n4",
        "used": "octavo-n4",
        "plaintext": _safe_text(pt),
        "plaintext_hex": pt.hex(),
        "plaintext_b64": _b64(pt),
        "header": header,
    }


def _n5_format(obj: dict) -> str:
    raw = str(obj.get("format") or obj.get("n5_format") or "sn5f").strip().lower()
    if raw in ("sn5f", "n5f", "0x2e", "2e", "default", ""):
        return "sn5f"
    if raw in ("0x32", "32", "stream", "streaming", "seg"):
        return "0x32"
    raise AppError('N5 format must be "sn5f" (default) or "0x32"')


def _n5_need_bin() -> Path:
    if N5_BIN is None or not Path(N5_BIN).is_file():
        raise AppError(_cli_help("n5"), 503)
    return Path(N5_BIN)


def _n5_seed_from(obj: dict, *, action: str) -> bytes:
    seed_raw = obj.get("seed_hex") or obj.get("seed") or obj.get("key_hex") or obj.get("key")
    if not seed_raw:
        raise AppError(f"N5 {action} needs a 128-byte seed")
    return require_key(_unhex(str(seed_raw), name="seed"), (SEED_LEN,), "N5 seed")


def n5_cli_seal(seed: bytes, msg: bytes, ad: bytes, fmt: str) -> bytes:
    _n5_need_bin()
    with _temp_workspace("octavo_n5_") as d:
        key_path = os.path.join(d, "key")
        in_path = os.path.join(d, "in.bin")
        out_path = os.path.join(d, "out.bin")
        _write_0600(key_path, seed.hex().encode("ascii") + b"\n")
        _write_0600(in_path, msg)
        cmd = [str(N5_BIN), "seal", "--key", key_path, "-o", out_path, in_path]
        if ad:
            cmd.extend(["--ad-hex", ad.hex()])
        if fmt == "0x32":
            cmd.extend(["--format", "0x32"])
        r = subprocess.run(cmd, capture_output=True, timeout=SUBPROCESS_TIMEOUT)
        if r.returncode != 0:
            err = _cli_err(r)
            if err.startswith("octavo-n5:"):
                err = err[len("octavo-n5:") :].strip()
            raise AppError(err or "N5 CLI seal failed")
        try:
            with open(out_path, "rb") as f:
                return f.read()
        except OSError as e:
            raise AppError(f"N5 CLI seal produced no output file: {e}", 500) from e


def n5_cli_open(seed: bytes, blob: bytes, ad: bytes) -> bytes:
    _n5_need_bin()
    with _temp_workspace("octavo_n5_") as d:
        key_path = os.path.join(d, "key")
        in_path = os.path.join(d, "in.bin")
        out_path = os.path.join(d, "out.bin")
        _write_0600(key_path, seed.hex().encode("ascii") + b"\n")
        _write_0600(in_path, blob)
        cmd = [str(N5_BIN), "open", "--key", key_path, "-o", out_path, in_path]
        if ad:
            cmd.extend(["--ad-hex", ad.hex()])
        r = subprocess.run(cmd, capture_output=True, timeout=SUBPROCESS_TIMEOUT)
        if r.returncode != 0:
            err = _cli_err(r)
            if err.startswith("octavo-n5:"):
                err = err[len("octavo-n5:") :].strip()
            raise AppError(err or "N5 CLI open failed")
        if not os.path.isfile(out_path):
            raise AppError("N5 open failed (no output file was published)")
        with open(out_path, "rb") as f:
            return f.read()


def _n5_used(fmt: str) -> str:
    return "octavo-n5 SN5F (0x2E chunks)" if fmt == "sn5f" else "octavo-n5 0x32 streaming"


def n5_seal(obj: dict) -> dict[str, Any]:
    _n5_need_bin()
    msg = cap_msg(decode_payload(obj, "plaintext"))
    ad = cap_msg(decode_payload(obj, "ad", optional=True), name="ad")
    seed = _n5_seed_from(obj, action="seal")
    fmt = _n5_format(obj)
    blob = n5_cli_seal(seed, msg, ad, fmt)
    header = parse_n5_blob(blob)
    return envelope(blob, header, engine="n5", used=_n5_used(fmt), format=header.get("format"))


def n5_open(obj: dict) -> dict[str, Any]:
    _n5_need_bin()
    blob = _blob_from(obj)
    ad = cap_msg(decode_payload(obj, "ad", optional=True), name="ad")
    seed = _n5_seed_from(obj, action="open")
    if blob[:4] in N6_MAGICS:
        n6_blob_elsewhere_error("octavo-n5")
    if blob.startswith(N4_SN4F_MAGIC) or blob.startswith(N4_AEAD_MAGIC):
        n4_blob_in_n5_error()
    pt = n5_cli_open(seed, blob, ad)
    try:
        header = parse_n5_blob(blob)
    except AppError:
        header = {"total_length": len(blob)}
    return {
        "ok": True,
        "warning": HONEST,
        "engine": "n5",
        "used": "octavo-n5",
        "plaintext": _safe_text(pt),
        "plaintext_hex": pt.hex(),
        "plaintext_b64": _b64(pt),
        "header": header,
    }


def _n6_need_bin() -> Path:
    if N6_BIN is None or not Path(N6_BIN).is_file():
        raise AppError(_cli_help("n6"), 503)
    return Path(N6_BIN)


def _n6_format(obj: dict) -> str:
    raw = str(obj.get("format") or obj.get("n6_format") or "sn6f").strip().lower()
    if raw in ("sn6f", "n6f", "stream", "streaming", "default", ""):
        return "sn6f"
    if raw in ("sn6c", "n6c", "aead"):
        return "sn6c"
    if raw in ("sn6p", "n6p", "passphrase"):
        return "sn6p"
    if raw in ("sn6p-aead", "sn6p-sn6c", "sn6p+sn6c"):
        return "sn6p-aead"
    raise AppError('N6 format must be "sn6f" (default), "sn6c", "sn6p" (passphrase, SN6F inside) or "sn6p-aead" (passphrase, SN6C inside)')


def _n6_key_from(obj: dict, *, action: str) -> bytes:
    key_raw = obj.get("key_hex") or obj.get("key") or obj.get("seed_hex") or obj.get("seed")
    if not key_raw:
        raise AppError(f"N6 {action} needs a 32-byte key (64 hex digits)")
    return require_key(_unhex(str(key_raw), name="key"), (N6_KEY_LEN,), "N6 key")


def _n6_passphrase_from(obj: dict, *, action: str) -> str:
    val = obj.get("passphrase")
    if val is None or str(val) == "":
        raise AppError(f"N6 {action} of an SN6P passphrase envelope needs a passphrase")
    text = str(val)
    if len(text.encode("utf-8")) > N6_MAX_PASSPHRASE:
        raise AppError(f"passphrase is too long (max {N6_MAX_PASSPHRASE} bytes)")
    if "\x00" in text:
        raise AppError("passphrase cannot contain a NUL character")
    return text


def _n6_aad_text(ad: bytes) -> Optional[str]:
    """octavo-n6 takes --aad as a command-line string, so the AAD must be UTF-8 text without NUL."""
    if not ad:
        return None
    if b"\x00" in ad:
        raise AppError("N6 associated data cannot contain a NUL byte (octavo-n6 takes --aad as text)")
    try:
        return ad.decode("utf-8")
    except UnicodeDecodeError:
        raise AppError("N6 associated data must be UTF-8 text (octavo-n6 takes --aad as text)") from None


def _n6_run(
    args: list[str], *, passphrase: Optional[str], timeout: int, key: Optional[bytes] = None
) -> subprocess.CompletedProcess:
    """Run octavo-n6 without a shell. The raw key (--key-env) and the passphrase
    (--passphrase-env) go through child-only environment variables, never on the command line."""
    env = None
    if passphrase is not None or key is not None:
        env = dict(os.environ)
        # Never let a stray inherited value stand in for the request's own credential.
        env.pop(N6_KEY_ENV, None)
        env.pop(N6_PASSPHRASE_ENV, None)
        if passphrase is not None:
            env[N6_PASSPHRASE_ENV] = passphrase
        if key is not None:
            env[N6_KEY_ENV] = key.hex()
    try:
        return subprocess.run(args, capture_output=True, timeout=timeout, env=env)
    finally:
        if env is not None:
            env.pop(N6_PASSPHRASE_ENV, None)
            env.pop(N6_KEY_ENV, None)


def _n6_err(r: subprocess.CompletedProcess, fallback: str) -> str:
    err = _cli_err(r)
    if err.startswith("error:"):
        err = err[len("error:"):].strip()
    if err.startswith("octavo-n6:"):
        err = err[len("octavo-n6:"):].strip()
    return err or fallback


def n6_cli_seal(msg: bytes, ad: bytes, fmt: str, *, key: Optional[bytes], passphrase: Optional[str]) -> bytes:
    binp = _n6_need_bin()
    aad = _n6_aad_text(ad)
    with _temp_workspace("octavo_n6_") as d:
        in_path = os.path.join(d, "in.bin")
        out_path = os.path.join(d, "out.bin")
        _write_0600(in_path, msg)
        cmd = [str(binp), "enc", "--in", in_path, "--out", out_path]
        if passphrase is not None:
            cmd.extend(["--passphrase-env", N6_PASSPHRASE_ENV])
        else:
            assert key is not None
            cmd.extend(["--key-env", N6_KEY_ENV])
        if fmt in ("sn6c", "sn6p-aead"):
            cmd.extend(["--mode", "aead"])
        if aad is not None:
            cmd.extend(["--aad", aad])
        r = _n6_run(cmd, passphrase=passphrase, key=key if passphrase is None else None, timeout=SUBPROCESS_TIMEOUT)
        if r.returncode != 0:
            raise AppError(_n6_err(r, "N6 CLI seal failed"))
        try:
            with open(out_path, "rb") as f:
                return f.read()
        except OSError as e:
            raise AppError(f"N6 CLI seal produced no output file: {e}", 500) from e


def n6_cli_open(blob: bytes, ad: bytes, *, key: Optional[bytes], passphrase: Optional[str]) -> bytes:
    binp = _n6_need_bin()
    aad = _n6_aad_text(ad)
    with _temp_workspace("octavo_n6_") as d:
        in_path = os.path.join(d, "in.bin")
        out_path = os.path.join(d, "out.bin")
        _write_0600(in_path, blob)
        cmd = [str(binp), "dec", "--in", in_path, "--out", out_path, "--mode", "auto"]
        if passphrase is not None:
            cmd.extend(["--passphrase-env", N6_PASSPHRASE_ENV])
        else:
            assert key is not None
            cmd.extend(["--key-env", N6_KEY_ENV])
        if aad is not None:
            cmd.extend(["--aad", aad])
        r = _n6_run(cmd, passphrase=passphrase, key=key if passphrase is None else None, timeout=SUBPROCESS_TIMEOUT)
        if r.returncode != 0:
            raise AppError(_n6_err(r, "N6 CLI open failed"))
        if not os.path.isfile(out_path):
            raise AppError("N6 open failed (no output file was published)")
        with open(out_path, "rb") as f:
            return f.read()


def _n6_check_foreign(blob: bytes) -> None:
    if blob.startswith(N5_SN5F_MAGIC) or blob.startswith(N5_AEAD_MAGIC):
        raise AppError("this is an N5 (SN5F/ or SN5C/) blob; octavo-n6 cannot open it. Open it with the N5 tab (octavo-n5).")
    if blob.startswith(N4_SN4F_MAGIC) or blob.startswith(N4_AEAD_MAGIC):
        raise AppError("this is an N4 (SN4F/ or SN4C/) blob; octavo-n6 cannot open it. Open it with the N4 tab (octavo-n4).")
    if blob.startswith(N3_HEADER) or blob.startswith(N4_SN3F_MAGIC):
        n3_legacy_error()


def _n6_credentials(obj: dict, *, action: str, passphrase_mode: bool) -> tuple[Optional[bytes], Optional[str]]:
    if passphrase_mode:
        return None, _n6_passphrase_from(obj, action=action)
    return _n6_key_from(obj, action=action), None


def _n6_used(fmt: str) -> str:
    return {
        "sn6f": "octavo-n6 SN6F chunked streaming",
        "sn6c": "octavo-n6 SN6C single-shot POLYVAL-SIV AEAD",
        "sn6p": "octavo-n6 SN6P passphrase envelope (RFC 7914 scrypt) over SN6F",
        "sn6p-aead": "octavo-n6 SN6P passphrase envelope (RFC 7914 scrypt) over SN6C",
    }[fmt]


def n6_seal(obj: dict) -> dict[str, Any]:
    _n6_need_bin()
    msg = cap_msg(decode_payload(obj, "plaintext"))
    ad = cap_msg(decode_payload(obj, "ad", optional=True), name="ad")
    fmt = _n6_format(obj)
    key, passphrase = _n6_credentials(obj, action="seal", passphrase_mode=fmt.startswith("sn6p"))
    blob = n6_cli_seal(msg, ad, fmt, key=key, passphrase=passphrase)
    header = parse_n6_blob(blob)
    return envelope(blob, header, engine="n6", used=_n6_used(fmt), format=header.get("format"))


def n6_open(obj: dict) -> dict[str, Any]:
    _n6_need_bin()
    blob = _blob_from(obj)
    ad = cap_msg(decode_payload(obj, "ad", optional=True), name="ad")
    _n6_check_foreign(blob)
    key, passphrase = _n6_credentials(obj, action="open", passphrase_mode=blob[:4] == N6_SN6P_MAGIC)
    pt = n6_cli_open(blob, ad, key=key, passphrase=passphrase)
    try:
        header = parse_n6_blob(blob)
    except AppError:
        header = {"total_length": len(blob)}
    return {
        "ok": True,
        "warning": HONEST,
        "engine": "n6",
        "used": "octavo-n6",
        "plaintext": _safe_text(pt),
        "plaintext_hex": pt.hex(),
        "plaintext_b64": _b64(pt),
        "header": header,
    }


def n6_hear(obj: dict) -> dict[str, Any]:
    """Display-only N6 sound from the key: fluid audio (octavo-n6 hear) or, with
    "sid": true, the C64 SID chiptune (octavo-n6 hear --sid). With no key the CLI's
    fixed demo key is used. The sound is not the key.

    The raw key is passed to octavo-n6 through a child-only environment variable
    (--key-env), never on the command line and never written to disk. A passphrase,
    if given instead, goes through a child-only environment variable too.
    """
    binp = _n6_need_bin()
    sid_raw = obj.get("sid", False)
    if isinstance(sid_raw, str):
        sid = sid_raw.strip().lower() in ("1", "true", "yes", "sid")
    else:
        sid = bool(sid_raw)
    if str(obj.get("style") or "").strip().lower() == "sid":
        sid = True
    key: Optional[bytes] = None
    passphrase: Optional[str] = None
    if obj.get("passphrase") not in (None, ""):
        passphrase = _n6_passphrase_from(obj, action="hear")
    elif any(obj.get(k) not in (None, "") for k in ("key_hex", "key", "seed_hex", "seed")):
        key = _n6_key_from(obj, action="hear")
    with _temp_workspace("octavo_n6_") as d:
        wav_path = os.path.join(d, "sid.wav" if sid else "fluid.wav")
        cmd = [str(binp), "hear", "--out", wav_path]
        if sid:
            cmd.append("--sid")
        if passphrase is not None:
            cmd.extend(["--passphrase-env", N6_PASSPHRASE_ENV])
        elif key is not None:
            cmd.extend(["--key-env", N6_KEY_ENV])
        r = _n6_run(cmd, passphrase=passphrase, key=key, timeout=HEAR_TIMEOUT)
        if r.returncode != 0:
            raise AppError(_n6_err(r, "octavo-n6 hear failed"))
        try:
            with open(wav_path, "rb") as f:
                wav = f.read()
        except OSError:
            wav = b""
        notes = ""
        for ln in (r.stdout or b"").decode("utf-8", errors="replace").splitlines():
            ln = ln.strip()
            if ln.startswith("wrote "):
                notes = ln
                break
    if len(wav) < 12 or wav[:4] != b"RIFF" or wav[8:12] != b"WAVE":
        raise AppError("octavo-n6 hear did not return a valid WAV file", 500)
    out: dict[str, Any] = {
        "ok": True,
        "warning": HONEST,
        "engine": "n6",
        "style": "sid" if sid else "fluid",
        "wav_b64": _b64(wav),
        "wav_bytes": len(wav),
        "content_type": "audio/wav",
        "demo_key": key is None and passphrase is None,
        "note": (
            "Display-only N6 C64 SID chiptune (octavo-n6 hear --sid); the sound is derived from the key material and is not the key."
            if sid
            else "Display-only N6 fluid audio (octavo-n6 hear); the sound is derived from the key material and is not the key."
        ),
    }
    if notes:
        out["cli_output"] = notes
    return out


def vetted_available() -> dict[str, Any]:
    return {
        "live": AESGCMSIV is not None,
        "aes_gcm_siv": AESGCMSIV is not None,
        "cryptography": CRYPTO_VERSION,
        "age": bool(AGE_BIN),
        "age_path": AGE_BIN,
        "note": (
            "AES-GCM-SIV is available via the Python cryptography library."
            if AESGCMSIV is not None
            else "AES-GCM-SIV is not available on this box."
        )
        + (" age is not installed." if not AGE_BIN else f" age is at {AGE_BIN}."),
    }


def vetted_seal(obj: dict) -> dict[str, Any]:
    if AESGCMSIV is None:
        raise AppError("vetted mode is not available (cryptography AES-GCM-SIV is not installed)", 501)
    msg = cap_msg(decode_payload(obj, "plaintext"))
    ad = cap_msg(decode_payload(obj, "ad", optional=True), name="ad")
    key_raw = obj.get("key_hex") or obj.get("key") or obj.get("seed_hex") or obj.get("seed")
    if not key_raw:
        raise AppError("vetted seal needs a 32-byte AES-GCM-SIV key")
    key = require_key(_unhex(str(key_raw), name="key"), (32,), "vetted key")
    nonce = secrets.token_bytes(VETTED_NONCE_LEN)
    try:
        body = AESGCMSIV(key).encrypt(nonce, msg, ad)
    except Exception as e:
        raise AppError(f"AES-GCM-SIV seal failed: {e}") from e
    blob = VETTED_MAGIC + nonce + body
    return envelope(blob, parse_vetted_blob(blob), engine="vetted", used="cryptography AES-GCM-SIV")


def vetted_open(obj: dict) -> dict[str, Any]:
    if AESGCMSIV is None:
        raise AppError("vetted mode is not available (cryptography AES-GCM-SIV is not installed)", 501)
    blob = _blob_from(obj)
    ad = cap_msg(decode_payload(obj, "ad", optional=True), name="ad")
    key_raw = obj.get("key_hex") or obj.get("key") or obj.get("seed_hex") or obj.get("seed")
    if not key_raw:
        raise AppError("vetted open needs a 32-byte AES-GCM-SIV key")
    key = require_key(_unhex(str(key_raw), name="key"), (32,), "vetted key")
    if not blob.startswith(VETTED_MAGIC) or len(blob) < 4 + VETTED_NONCE_LEN + VETTED_TAG_LEN:
        raise AppError("vetted open rejected this blob (expected a VGCM AES-GCM-SIV envelope)")
    nonce = blob[4:16]
    body = blob[16:]
    try:
        pt = AESGCMSIV(key).decrypt(nonce, body, ad)
    except Exception:
        raise AppError("authentication failed") from None
    return {
        "ok": True,
        "warning": HONEST,
        "engine": "vetted",
        "used": "cryptography AES-GCM-SIV",
        "plaintext": _safe_text(pt),
        "plaintext_hex": pt.hex(),
        "plaintext_b64": _b64(pt),
        "header": parse_vetted_blob(blob),
    }


def _blob_from(obj: dict) -> bytes:
    if obj.get("blob_hex") or (obj.get("hex") and "target" not in obj and "bit_index" not in obj):
        raw = obj.get("blob_hex") or obj.get("hex")
        return cap_msg(_unhex(str(raw), name="blob_hex"), name="blob")
    if obj.get("blob_b64"):
        try:
            data = base64.b64decode(str(obj["blob_b64"]), validate=True)
        except Exception:
            raise AppError("blob_b64 is not valid base64") from None
        return cap_msg(data, name="blob")
    if obj.get("blob"):
        # Allow raw hex in `blob` as well.
        s = str(obj["blob"]).strip()
        try:
            return cap_msg(_unhex(s, name="blob"), name="blob")
        except AppError:
            try:
                return cap_msg(base64.b64decode(s, validate=True), name="blob")
            except Exception:
                raise AppError("blob is not valid hex or base64") from None
    raise AppError("blob_hex or blob_b64 is missing")


def _safe_text(data: bytes) -> Optional[str]:
    try:
        t = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # Keep control characters out of the JSON text field (hex is always there).
    if any(ord(ch) < 32 and ch not in "\n\r\t" for ch in t):
        return None
    return t


# ---------------------------------------------------------------------------
# Flip / hear / info / keygen
# ---------------------------------------------------------------------------

def flip_blob(obj: dict) -> dict[str, Any]:
    if obj.get("blob_hex") or obj.get("hex") or obj.get("blob") or obj.get("blob_b64"):
        # Reuse blob reader; `hex` is also accepted as an alias.
        if "blob_hex" not in obj and "hex" in obj:
            obj = dict(obj)
            obj["blob_hex"] = obj["hex"]
        blob = bytearray(_blob_from(obj))
    else:
        raise AppError("blob_hex is missing")
    if not blob:
        raise AppError("blob is empty")

    header: Optional[dict[str, Any]] = None
    try:
        header = parse_blob_auto(bytes(blob))
    except AppError:
        header = None

    target = (obj.get("target") or obj.get("section") or "").strip().lower()
    bit_index = obj.get("bit_index")
    if bit_index is not None and bit_index != "":
        try:
            bit_index = int(bit_index)
        except (TypeError, ValueError):
            raise AppError("bit_index must be an integer") from None
        if bit_index < 0:
            raise AppError("bit_index must be >= 0")

    byte_index: int
    bit_in_byte: int
    section_name: Optional[str] = None

    if target and target not in ("bit_index", "bit", ""):
        if header is None:
            raise AppError("cannot map a named section on an unrecognised blob; pass bit_index instead")
        sections = {s["name"]: s for s in header.get("sections", [])}
        # Alias: "body" -> ciphertext, "header" already present on N3/vetted;
        # on N2, "header" means version+magic+pickup (bytes 0..20).
        if target == "body":
            target = "ciphertext"
        if target == "header" and "header" not in sections:
            # Flip the first bit of the version byte (the format header).
            byte_index = 0
            bit_in_byte = 0 if bit_index is None else (bit_index % 8)
            if bit_index is not None:
                # bit_index is an offset within the 20-byte N2 prefix (or whole header area).
                header_len = 20 if len(blob) >= 20 else len(blob)
                abs_bit = bit_index
                if abs_bit >= header_len * 8:
                    raise AppError(f"bit_index {bit_index} is outside the header ({header_len} bytes)")
                byte_index = abs_bit // 8
                bit_in_byte = abs_bit % 8
            section_name = "header"
        elif target in sections:
            sec = sections[target]
            off, length = sec["offset"], sec["length"]
            if length <= 0:
                raise AppError(f"section {target!r} is empty")
            if bit_index is None:
                byte_index = off
                bit_in_byte = 0
            else:
                if bit_index >= length * 8:
                    raise AppError(f"bit_index {bit_index} is outside section {target!r} ({length} bytes)")
                byte_index = off + (bit_index // 8)
                bit_in_byte = bit_index % 8
            section_name = target
        else:
            raise AppError(f"unknown section {target!r}; try header, nonce, tag, or ciphertext")
    else:
        if bit_index is None:
            raise AppError("pass bit_index or a section (header, nonce, tag, ciphertext)")
        if bit_index >= len(blob) * 8:
            raise AppError(f"bit_index {bit_index} is outside the blob ({len(blob)} bytes)")
        byte_index = bit_index // 8
        bit_in_byte = bit_index % 8
        if header:
            for sec in header.get("sections", []):
                o, l = sec["offset"], sec["length"]
                if o <= byte_index < o + l:
                    section_name = sec["name"]
                    break

    original = blob[byte_index]
    blob[byte_index] = original ^ (1 << bit_in_byte)
    new = blob[byte_index]
    tampered = bytes(blob)
    abs_bit = byte_index * 8 + bit_in_byte
    out = {
        "ok": True,
        "warning": HONEST,
        "blob_hex": tampered.hex(),
        "blob_b64": _b64(tampered),
        "byte_index": byte_index,
        "bit_in_byte": bit_in_byte,
        "bit_index": abs_bit,
        "section": section_name,
        "original_byte": f"{original:02x}",
        "new_byte": f"{new:02x}",
        "mask": f"{1 << bit_in_byte:02x}",
    }
    try:
        out["header"] = parse_blob_auto(tampered)
    except AppError:
        if header is not None:
            out["header"] = header
    return out


def n4_hear(obj: dict) -> dict[str, Any]:
    """Display-only song from a sealed N4 blob (`octavo-n4 music`)."""
    _n4_need_bin()
    blob = _blob_from(obj)
    with _temp_workspace() as d:
        in_path = os.path.join(d, "blob.bin")
        wav_path = os.path.join(d, "earworm.wav")
        midi_path = os.path.join(d, "earworm.mid")
        _write_0600(in_path, blob)
        cmd = [
            str(N4_BIN),
            "music",
            "--blob",
            in_path,
            "--wav",
            wav_path,
            "--midi",
            midi_path,
        ]
        r = subprocess.run(cmd, capture_output=True, timeout=HEAR_TIMEOUT)
        if r.returncode != 0:
            err = _cli_err(r)
            if err.startswith("octavo-n4:"):
                err = err[len("octavo-n4:") :].strip()
            raise AppError(err or "octavo-n4 music failed")

        def _read(path: str):
            try:
                with open(path, "rb") as f:
                    return f.read()
            except OSError:
                return None

        wav = _read(wav_path)
        midi = _read(midi_path)

    if not wav or len(wav) < 12 or wav[:4] != b"RIFF" or wav[8:12] != b"WAVE":
        raise AppError("octavo-n4 music did not return a valid WAV file", 500)
    out = {
        "ok": True,
        "warning": HONEST,
        "engine": "n4",
        "wav_b64": _b64(wav),
        "wav_bytes": len(wav),
        "content_type": "audio/wav",
        "note": "Display-only earworm from the sealed blob; it does not change the cipher.",
    }
    if midi:
        out["midi_b64"] = _b64(midi)
        out["midi_bytes"] = len(midi)
    return out


def n5_hear(obj: dict) -> dict[str, Any]:
    """Key earworm from the N5 seed (`octavo-n5 hear`): WAV, MIDI, C64 .sid and SID WAV.

    The seed goes into a 0600 temp key file in a private temp directory; the
    directory and every file in it are deleted before the request returns.
    The tune is derived one-way from the seed; it is not the key.
    """
    _n5_need_bin()
    seed = _n5_seed_from(obj, action="hear")
    with _temp_workspace("octavo_n5_") as d:
        key_path = os.path.join(d, "key")
        wav_path = os.path.join(d, "earworm.wav")
        midi_path = os.path.join(d, "earworm.mid")
        sid_path = os.path.join(d, "earworm.sid")
        sid_wav_path = os.path.join(d, "earworm.sid.wav")
        _write_0600(key_path, seed.hex().encode("ascii") + b"\n")
        cmd = [
            str(N5_BIN),
            "hear",
            "--key",
            key_path,
            "--wav",
            wav_path,
            "--midi",
            midi_path,
            "--sid",
            sid_path,
            "--sid-wav",
            sid_wav_path,
        ]
        r = subprocess.run(cmd, capture_output=True, timeout=HEAR_TIMEOUT)
        if r.returncode != 0:
            err = _cli_err(r)
            if err.startswith("octavo-n5:"):
                err = err[len("octavo-n5:") :].strip()
            raise AppError(err or "octavo-n5 hear failed")

        def _read(path: str) -> Optional[bytes]:
            try:
                with open(path, "rb") as f:
                    return f.read()
            except OSError:
                return None

        wav = _read(wav_path)
        midi = _read(midi_path)
        sid = _read(sid_path)
        sid_wav = _read(sid_wav_path)
        notes = ""
        for ln in (r.stdout or b"").decode("utf-8", errors="replace").splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("WARNING:") and "homemade" not in ln.lower():
                notes = ln
                break

    def _is_wav(b: Optional[bytes]) -> bool:
        return bool(b) and len(b) >= 12 and b[:4] == b"RIFF" and b[8:12] == b"WAVE"

    if not _is_wav(wav):
        raise AppError("octavo-n5 hear did not return a valid WAV file", 500)

    out: dict[str, Any] = {
        "ok": True,
        "warning": HONEST,
        "engine": "n5",
        "wav_b64": _b64(wav),
        "wav_bytes": len(wav),
        "content_type": "audio/wav",
        "note": "Display-only N5 key earworm (octavo-n5 hear); the tune is not the key and cannot give it back.",
    }
    if notes:
        out["notes"] = notes
    if midi:
        out["midi_b64"] = _b64(midi)
        out["midi_bytes"] = len(midi)
    if sid:
        out["sid_b64"] = _b64(sid)
        out["sid_bytes"] = len(sid)
    if _is_wav(sid_wav):
        out["sid_wav_b64"] = _b64(sid_wav)
        out["sid_wav_bytes"] = len(sid_wav)
    return out


def hear_key(obj: dict) -> dict[str, Any]:
    engine = (obj.get("engine") or "n2").strip().lower()
    if engine == "n3":
        raise AppError(
            "N3 is no longer in this playground. Hear is offered for N4 (sealed blob) "
            "and N2 (key). Previous N3 remains in git history at commit a1b378a."
        )
    if engine == "n6":
        return n6_hear(obj)
    if engine == "n5":
        return n5_hear(obj)
    if engine == "n4":
        return n4_hear(obj)
    if engine == "vetted":
        raise AppError("Hear is an Octavo feature; the vetted cipher has no earworm.")
    if OCTAVO_BIN is None or not Path(OCTAVO_BIN).is_file():
        raise AppError(_cli_help("octavo"), 503)

    seed: Optional[bytes] = None
    if obj.get("seed") or obj.get("seed_hex"):
        seed = require_key(
            _unhex(str(obj.get("seed_hex") or obj.get("seed")), name="seed"),
            (SEED_LEN,),
            "N2 seed",
        )
    elif obj.get("key") or obj.get("key_hex"):
        key = require_key(
            _unhex(str(obj.get("key_hex") or obj.get("key")), name="key"),
            N2_APP_LENS,
            "N2 app key",
        )
        seed = octavo.expand_key(key)
    else:
        raise AppError("Hear needs an N2 seed (128 bytes) or an N2 app key (32 or 64 bytes)")

    try:
        n2._seed_bytes(seed)
    except Exception as e:
        raise AppError(f"N2 seed rejected: {e}") from e

    with _temp_key_file(seed) as (key_path, tmpdir):
        wav_path = os.path.join(tmpdir, "earworm.wav")
        midi_path = os.path.join(tmpdir, "earworm.mid")
        sid_path = os.path.join(tmpdir, "earworm.sid")
        cmd = [
            str(OCTAVO_BIN),
            "hear",
            "--key",
            key_path,
            "--wav",
            wav_path,
            "--midi",
            midi_path,
            "--sid",
            sid_path,
        ]
        r = subprocess.run(cmd, capture_output=True, timeout=HEAR_TIMEOUT)
        if r.returncode != 0:
            raise AppError(_cli_err(r) or "octavo hear failed")
        def _read(path: str) -> Optional[bytes]:
            try:
                with open(path, "rb") as f:
                    return f.read()
            except OSError:
                return None

        wav = _read(wav_path)
        midi = _read(midi_path)
        sid = _read(sid_path)

    if not wav or len(wav) < 12 or wav[:4] != b"RIFF" or wav[8:12] != b"WAVE":
        raise AppError("octavo hear did not return a valid WAV file", 500)

    out = {
        "ok": True,
        "warning": HONEST,
        "engine": "n2",
        "wav_b64": _b64(wav),
        "wav_bytes": len(wav),
        "content_type": "audio/wav",
    }
    if midi:
        out["midi_b64"] = _b64(midi)
        out["midi_bytes"] = len(midi)
    if sid:
        out["sid_b64"] = _b64(sid)
        out["sid_bytes"] = len(sid)
    return out


def api_info() -> dict[str, Any]:
    vetted = vetted_available()
    return {
        "ok": True,
        "warning": HONEST,
        "app": "playground",
        "piece": 2,
        "default_engine": "n6",
        "file": {
            "max_bytes": MAX_FILE,
            "n6": "default SN6F chunked streaming, format=sn6c single-shot POLYVAL-SIV AEAD, or format=sn6p / sn6p-aead passphrase envelope (SN6P, RFC 7914 scrypt), via octavo-n6 (N6 cannot open N5 or N4 files)",
            "n5": "default SN5F v1 over the 0x2E POLYVAL-SIV AEAD, or format=0x32 streaming, via octavo-n5 (N5 cannot open N4 files)",
            "n4": "default SN4F v1 over 0x1C, or format=0x22 streaming, via octavo-n4 (frozen; kept alongside N5)",
            "n2": "v9 rehearsal stream via the octavo CLI (AD supported with --ad-hex)",
            "n3_legacy": "N3 (SN3C/ / SN3F/) is no longer in this playground; leftover files are rejected with a clear error. Previous N3 remains in git history at a1b378a.",
            "vetted": "AES-256-GCM-SIV file envelope SIV1 || nonce(12) || ciphertext || tag(16)",
        },
        "bind": "127.0.0.1 only",
        "n6": {
            "label": "Octavo N6 v2 (default, primary version)",
            "cli_version": N6_VERSION,
            "formats": ["SN6F chunked streaming (default)", "SN6C single-shot POLYVAL-SIV AEAD", "SN6P passphrase envelope (RFC 7914 scrypt) over SN6F or SN6C"],
            "magic": ["SN6F", "SN6C", "SN6P"],
            "key_bytes": N6_KEY_LEN,
            "binary": str(N6_BIN) if N6_BIN and Path(N6_BIN).is_file() else None,
            "available": bool(N6_BIN and Path(N6_BIN).is_file()),
            "build": N6_BUILD_CMD,
            "expected": N6_EXPECTED,
            "music": True,
            "music_note": "octavo-n6 hear renders ~7.2 s of fluid audio WAV; octavo-n6 hear --sid renders a ~29.5 s C64 SID chiptune WAV. Display-only; the sound is not the key.",
            "note": "N6 v2 is the primary version. It has had no outside formal cryptanalysis.",
        },
        "n5": {
            "label": "Octavo N5 (legacy, previous lead version)",
            "cli_version": N5_VERSION,
            "formats": ["SN5F v1 (default, chunked 0x2E POLYVAL-SIV)", "0x32 streaming POLYVAL-SIV-STREAM"],
            "magic": ["SN5F/", "SN5C/"],
            "binary": str(N5_BIN) if N5_BIN and Path(N5_BIN).is_file() else None,
            "available": bool(N5_BIN and Path(N5_BIN).is_file()),
            "build": N5_BUILD_CMD,
            "expected": N5_EXPECTED,
            "backends": N4_BACKEND_INFO,
            "music": True,
            "music_note": "octavo-n5 hear renders the N5 key earworm (WAV, MIDI, C64 .sid, SID WAV) from the 128-byte seed. Display-only; the tune is not the key.",
            "note": "N5 has had no outside review. Bounds past one round are solver results, not proofs. N5 cannot open N4 files.",
        },
        "n4": {
            "label": "Octavo N4 (frozen, kept alongside N5)",
            "cli_version": N4_VERSION,
            "formats": ["SN4F v1 (default, chunked 0x1C)", "0x22 streaming POLYVAL-SIV-SEG2"],
            "magic": ["SN4F/", "SN4C/"],
            "binary": str(N4_BIN) if N4_BIN and Path(N4_BIN).is_file() else None,
            "available": bool(N4_BIN and Path(N4_BIN).is_file()),
            "build": N4_BUILD_CMD,
            "expected": N4_EXPECTED,
            "backends": N4_BACKEND_INFO,
            "music": True,
            "music_note": "octavo-n4 music renders a display-only song from a sealed SN4F or SN4C/ blob.",
        },
        "n2": {
            "label": "Octavo N2",
            "cli_version": OCTAVO_VERSION,
            "formats": ["v6 single-message (octavo.py, 32- or 64-byte app key)", "v9 rehearsal stream (octavo CLI, 128-byte seed)"],
            "binary": str(OCTAVO_BIN) if OCTAVO_BIN and Path(OCTAVO_BIN).is_file() else None,
            "available": bool(OCTAVO_BIN and Path(OCTAVO_BIN).is_file()),
            "build": OCTAVO_BUILD_CMD,
            "expected": OCTAVO_EXPECTED,
            "python_api": "octavo.py / sneak_n2.py",
        },
        "n3_legacy": {
            "label": "Octavo N3 (removed from this playground)",
            "note": "N3 was replaced by N4 under n4/. Leftover SN3C/ and SN3F/ files are rejected. Previous N3 remains in git history at commit a1b378a and in the frozen octavo_n3_004 snapshot.",
            "magic": ["SN3C/", "SN3F/"],
        },
        "vetted": {
            "label": "Vetted (recommended for real secrets)",
            "live": vetted["live"],
            "aes_gcm_siv": vetted["aes_gcm_siv"],
            "cryptography": vetted["cryptography"],
            "age": vetted["age"],
            "envelope": "VGCM || nonce(12) || ciphertext || tag(16)",
            "note": vetted["note"],
        },
        "keys": "Ephemeral CSPRNG keys stay in memory. This server never writes keys to disk automatically.",
    }


def api_keygen() -> dict[str, Any]:
    n2_app = fresh_app_key()
    n2_seed = fresh_n2_seed()
    n4_seed = fresh_n4_seed()
    n5_seed = fresh_n5_seed()
    n6_key = b""
    for _ in range(8):
        cand = secrets.token_bytes(N6_KEY_LEN)
        if not _is_all_zero(cand):
            n6_key = cand
            break
    out: dict[str, Any] = {
        "ok": True,
        "warning": HONEST,
        "note": "Keys are ephemeral and were not written to disk. Keep them in memory only.",
        "n6_key": n6_key.hex(),
        "n6_key_bytes": len(n6_key),
        "n5_seed": n5_seed.hex(),
        "n5_seed_bytes": len(n5_seed),
        "n4_seed": n4_seed.hex(),
        "n4_seed_bytes": len(n4_seed),
        "n2_app": n2_app.hex(),
        "n2_app_bytes": len(n2_app),
        "n2_seed": n2_seed.hex(),
        "n2_seed_bytes": len(n2_seed),
    }
    if AESGCMSIV is not None:
        for _ in range(8):
            vk = secrets.token_bytes(32)
            if not _is_all_zero(vk):
                out["vetted_key"] = vk.hex()
                out["vetted_key_bytes"] = 32
                out["vetted_alg"] = "AES-256-GCM-SIV"
                break
    return out



# ---------------------------------------------------------------------------
# Files tab and vector runner
# ---------------------------------------------------------------------------

def _file_bytes(obj: dict) -> tuple[bytes, str]:
    name = str(obj.get("filename") or obj.get("name") or "message.bin")
    name = Path(name).name or "message.bin"
    if obj.get("data_b64") or obj.get("file_b64") or obj.get("blob_b64"):
        raw = obj.get("data_b64") or obj.get("file_b64") or obj.get("blob_b64")
        try:
            data = base64.b64decode(str(raw), validate=True)
        except Exception:
            raise AppError("data_b64 is not valid base64") from None
    elif obj.get("data_hex") or obj.get("file_hex") or obj.get("blob_hex"):
        data = _unhex(str(obj.get("data_hex") or obj.get("file_hex") or obj.get("blob_hex")), name="data_hex")
    else:
        raise AppError("data_b64 or data_hex is missing")
    if len(data) > MAX_FILE:
        raise AppError(f"file is too large for this playground (max {MAX_FILE} bytes, got {len(data)})")
    return data, name


def _n2_file_seed(obj: dict) -> bytes:
    has_key, key_raw = _field(obj, "key_hex", "key")
    has_seed, seed_raw = _field(obj, "seed_hex", "seed")
    if has_seed:
        if seed_raw == "":
            raise AppError("N2 seed is empty")
        seed = require_key(_unhex(str(seed_raw), name="seed"), (SEED_LEN,), "N2 seed")
        try:
            n2._seed_bytes(seed)
        except Exception as e:
            raise AppError(f"N2 seed rejected: {e}") from e
        return seed
    if has_key:
        if key_raw == "":
            raise AppError("N2 app key is empty")
        key = require_key(_unhex(str(key_raw), name="key"), N2_APP_LENS, "N2 app key")
        return octavo.expand_key(key)
    raise AppError("N2 file seal/open needs a 128-byte seed or a 32- or 64-byte app key")


def _download_name(filename: str, ext: str) -> str:
    stem = filename or "message.bin"
    lower = stem.lower()
    if lower.endswith(ext):
        return stem
    return stem + ext


def _opened_name(filename: str) -> str:
    name = filename or "opened.bin"
    for ext in (".oct", ".n3", ".siv", ".n4f", ".n4s", ".n4", ".n5f", ".n5s", ".sn6f", ".sn6c", ".sn6p"):
        if name.lower().endswith(ext):
            return name[: -len(ext)] or "opened.bin"
    return name + ".opened"


def file_seal(obj: dict) -> dict[str, Any]:
    engine = (obj.get("engine") or "").strip().lower()
    data, filename = _file_bytes(obj)
    ad = decode_payload(obj, "ad", optional=True)
    if len(ad) > n2.MAX_AD_LEN:
        raise AppError(f"associated data is too long (max {n2.MAX_AD_LEN} bytes)")
    if engine == "n2":
        seed = _n2_file_seed(obj)
        blob = _n2_cli_seal(seed, data, ad)
        header = parse_n2_blob(blob)
        download = _download_name(filename, ".oct")
        used = "octavo CLI v9 rehearsal stream"
    elif engine == "n3":
        raise AppError(
            "N3 is no longer in this playground and cannot seal files here. "
            "Previous N3 remains in git history at commit a1b378a."
        )
    elif engine == "n6":
        fmt = _n6_format(obj)
        key, passphrase = _n6_credentials(obj, action="file seal", passphrase_mode=fmt.startswith("sn6p"))
        blob = n6_cli_seal(data, ad, fmt, key=key, passphrase=passphrase)
        header = parse_n6_blob(blob)
        download = _download_name(filename, {"sn6f": ".sn6f", "sn6c": ".sn6c", "sn6p": ".sn6p", "sn6p-aead": ".sn6p"}[fmt])
        used = _n6_used(fmt)
    elif engine == "n5":
        seed = _n5_seed_from(obj, action="file seal")
        fmt = _n5_format(obj)
        blob = n5_cli_seal(seed, data, ad, fmt)
        header = parse_n5_blob(blob)
        download = _download_name(filename, ".n5s" if fmt == "0x32" else ".n5f")
        used = _n5_used(fmt)
    elif engine == "n4":
        seed = _n4_seed_from(obj, action="file seal")
        fmt = _n4_format(obj)
        blob = n4_cli_seal(seed, data, ad, fmt)
        header = parse_n4_blob(blob)
        download = _download_name(filename, ".n4s" if fmt == "0x22" else ".n4f")
        used = "octavo-n4 SN4F (0x1C chunks)" if fmt == "sn4f" else "octavo-n4 0x22 streaming"
    elif engine == "vetted":
        if AESGCMSIV is None:
            raise AppError("vetted mode is not available (cryptography AES-GCM-SIV is not installed)", 501)
        key_raw = obj.get("key_hex") or obj.get("key") or obj.get("seed_hex") or obj.get("seed")
        if not key_raw:
            raise AppError("vetted file seal needs a 32-byte AES-GCM-SIV key")
        key = require_key(_unhex(str(key_raw), name="key"), (32,), "vetted key")
        nonce = secrets.token_bytes(VETTED_NONCE_LEN)
        try:
            body = AESGCMSIV(key).encrypt(nonce, data, ad)
        except Exception as e:
            raise AppError(f"AES-GCM-SIV seal failed: {e}") from e
        blob = SIV1_MAGIC + nonce + body
        header = parse_siv1_blob(blob)
        download = _download_name(filename, ".siv")
        used = "cryptography AES-256-GCM-SIV (SIV1 file envelope)"
    else:
        raise AppError('engine must be "n6", "n5", "n4", "n2", or "vetted"')
    return {
        "ok": True,
        "warning": HONEST,
        "engine": engine,
        "used": used,
        "filename": filename,
        "download_name": download,
        "plaintext_length": len(data),
        "sealed_length": len(blob),
        "overhead": len(blob) - len(data),
        "blob_hex": blob.hex(),
        "blob_b64": _b64(blob),
        "header": header,
    }


def file_open(obj: dict) -> dict[str, Any]:
    engine = (obj.get("engine") or "").strip().lower()
    blob, filename = _file_bytes(obj)
    ad = decode_payload(obj, "ad", optional=True)
    if engine == "n2":
        seed = _n2_file_seed(obj)
        pt = _n2_cli_open(seed, blob, ad)
        header = parse_n2_blob(blob) if len(blob) >= 4 and blob[1:4] == b"SN2" else {"total_length": len(blob)}
        used = "octavo CLI v9 rehearsal stream"
    elif engine == "n3":
        raise AppError(
            "N3 is no longer in this playground and cannot open files here. "
            "Previous N3 remains in git history at commit a1b378a."
        )
    elif engine == "n6":
        _n6_check_foreign(blob)
        key, passphrase = _n6_credentials(obj, action="file open", passphrase_mode=blob[:4] == N6_SN6P_MAGIC)
        pt = n6_cli_open(blob, ad, key=key, passphrase=passphrase)
        try:
            header = parse_n6_blob(blob)
        except AppError:
            header = {"total_length": len(blob)}
        used = "octavo-n6"
    elif engine == "n5":
        seed = _n5_seed_from(obj, action="file open")
        if blob[:4] in N6_MAGICS:
            n6_blob_elsewhere_error("octavo-n5")
        if blob.startswith(N4_SN4F_MAGIC) or blob.startswith(N4_AEAD_MAGIC):
            n4_blob_in_n5_error()
        pt = n5_cli_open(seed, blob, ad)
        try:
            header = parse_n5_blob(blob)
        except AppError:
            header = {"total_length": len(blob)}
        used = "octavo-n5"
    elif engine == "n4":
        seed = _n4_seed_from(obj, action="file open")
        if blob[:4] in N6_MAGICS:
            n6_blob_elsewhere_error("octavo-n4")
        if blob.startswith(N5_SN5F_MAGIC) or blob.startswith(N5_AEAD_MAGIC):
            n5_blob_in_n4_error()
        if blob.startswith(N3_HEADER) or blob.startswith(N4_SN3F_MAGIC):
            raise AppError(
                "this is an N3 (SN3C/ or SN3F/) blob; this octavo-n4 build is N4 "
                "(SN4C/ / SN4F/) and cannot open it"
            )
        pt = n4_cli_open(seed, blob, ad)
        try:
            header = parse_n4_blob(blob)
        except AppError:
            header = {"total_length": len(blob)}
        used = "octavo-n4"
    elif engine == "vetted":
        if AESGCMSIV is None:
            raise AppError("vetted mode is not available (cryptography AES-GCM-SIV is not installed)", 501)
        key_raw = obj.get("key_hex") or obj.get("key") or obj.get("seed_hex") or obj.get("seed")
        if not key_raw:
            raise AppError("vetted file open needs a 32-byte AES-GCM-SIV key")
        key = require_key(_unhex(str(key_raw), name="key"), (32,), "vetted key")
        if not blob.startswith(SIV1_MAGIC) or len(blob) < SIV1_OVERHEAD:
            raise AppError("vetted file open rejected this blob (expected a SIV1 AES-GCM-SIV envelope)")
        nonce, body = blob[4:16], blob[16:]
        try:
            pt = AESGCMSIV(key).decrypt(nonce, body, ad)
        except Exception:
            raise AppError("authentication failed") from None
        header = parse_siv1_blob(blob)
        used = "cryptography AES-256-GCM-SIV (SIV1 file envelope)"
    else:
        raise AppError('engine must be "n6", "n5", "n4", "n2", or "vetted"')
    return {
        "ok": True,
        "warning": HONEST,
        "engine": engine,
        "used": used,
        "filename": filename,
        "download_name": _opened_name(filename),
        "plaintext_length": len(pt),
        "plaintext_b64": _b64(pt),
        "plaintext_hex": pt.hex(),
        "header": header,
    }


def file_flip(obj: dict) -> dict[str, Any]:
    blob, filename = _file_bytes(obj)
    flip_obj = dict(obj)
    flip_obj["blob_hex"] = blob.hex()
    out = flip_blob(flip_obj)
    out["filename"] = filename
    ext = ".oct"
    if blob[:4] == N6_SN6F_MAGIC:
        ext = ".sn6f"
    elif blob[:4] == N6_SN6C_MAGIC:
        ext = ".sn6c"
    elif blob[:4] == N6_SN6P_MAGIC:
        ext = ".sn6p"
    elif blob.startswith(N5_SN5F_MAGIC):
        ext = ".n5f"
    elif blob.startswith(N5_AEAD_MAGIC):
        ext = ".n5s" if len(blob) > 5 and blob[5] == N5_FORMAT_32 else ".n5f"
    elif blob.startswith(N4_SN4F_MAGIC):
        ext = ".n4f"
    elif blob.startswith(N4_AEAD_MAGIC):
        ext = ".n4s" if len(blob) > 5 and blob[5] == N4_FORMAT_22 else ".n4f"
    elif blob.startswith(N3_HEADER):
        ext = ".n3"
    elif blob.startswith(SIV1_MAGIC) or blob.startswith(VETTED_MAGIC):
        ext = ".siv"
    out["download_name"] = _download_name(filename if filename.endswith(ext) else filename, ext)
    # Keep blob_b64 (flip_blob already sets it).
    return out


def api_vectors_run(obj: dict) -> dict[str, Any]:
    import vector_runner

    suite = str(obj.get("suite") or "all")
    try:
        result = vector_runner.run_suite(suite)
    except ValueError as e:
        raise AppError(str(e)) from e
    except subprocess.TimeoutExpired:
        raise AppError("vector suite timed out", 504) from None
    result.setdefault("ok", False)
    result["warning"] = HONEST
    return result


def dispatch_seal(obj: dict) -> dict[str, Any]:
    engine = (obj.get("engine") or "").strip().lower()
    if engine == "n6":
        return n6_seal(obj)
    if engine == "n5":
        return n5_seal(obj)
    if engine == "n4":
        return n4_seal(obj)
    if engine == "n2":
        return n2_seal(obj)
    if engine == "n3":
        raise AppError(
            "N3 is no longer in this playground. Use N5 (default), N4, N2, or vetted mode. "
            "Previous N3 remains in git history at commit a1b378a."
        )
    if engine == "vetted":
        return vetted_seal(obj)
    raise AppError('engine must be "n6", "n5", "n4", "n2", or "vetted"')


def dispatch_open(obj: dict) -> dict[str, Any]:
    engine = (obj.get("engine") or "").strip().lower()
    if engine == "n6":
        return n6_open(obj)
    if engine == "n5":
        return n5_open(obj)
    if engine == "n4":
        return n4_open(obj)
    if engine == "n2":
        return n2_open(obj)
    if engine == "n3":
        raise AppError(
            "N3 is no longer in this playground. Use N5 (default), N4, N2, or vetted mode. "
            "Previous N3 remains in git history at commit a1b378a."
        )
    if engine == "vetted":
        return vetted_open(obj)
    raise AppError('engine must be "n6", "n5", "n4", "n2", or "vetted"')


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

SHUTDOWN_TOKEN = secrets.token_hex(16)
_httpd_holder: dict[str, Any] = {}


class Handler(BaseHTTPRequestHandler):
    server_version = "OctavoPlayground/1"

    def log_message(self, fmt: str, *args: Any) -> None:
        if _httpd_holder.get("quiet"):
            return
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, status: int, body: bytes, content_type: str, *, extra_headers: Optional[dict] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        # HTTP headers must be latin-1; keep the honest warning ASCII here.
        # The JSON body and HTML banner keep the typographic wording.
        self.send_header(
            "X-Octavo-Warning",
            "Octavo is homemade and experimental -- for real secrets use AES-GCM-SIV, age, or libsodium.",
        )
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj: dict[str, Any]) -> None:
        obj.setdefault("warning", HONEST)
        data = json.dumps(obj, indent=2, sort_keys=False).encode("utf-8") + b"\n"
        self._send(status, data, "application/json; charset=utf-8")

    def _read_json(self) -> dict:
        length = self.headers.get("Content-Length")
        try:
            n = int(length) if length else 0
        except ValueError:
            raise AppError("invalid Content-Length")
        # File endpoints allow a larger body (8 MiB file, base64-wrapped).
        path = urlparse(self.path).path
        limit = MAX_FILE_REQUEST if path.startswith("/api/file/") else MAX_BODY
        if n > limit:
            raise AppError("request body too large", 413)
        raw = self.rfile.read(n) if n else b"{}"
        if not raw:
            return {}
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise AppError("request body is not valid JSON") from None
        if not isinstance(obj, dict):
            raise AppError("request JSON must be an object")
        return obj

    def do_GET(self) -> None:  # noqa: N802
        try:
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                return self._file(STATIC_DIR / "index.html", "text/html; charset=utf-8", root=STATIC_DIR)
            if path in REPO_ASSETS:
                return self._file(REPO_ASSETS[path], "image/png", root="asset")
            if path == "/api/info":
                return self._json(200, api_info())
            if path == "/api/health":
                return self._json(200, {"ok": True, "warning": HONEST})
            if path == "/api/vectors/info":
                return self._json(200, {
                    "ok": True,
                    "warning": HONEST,
                    "suites": [
                        {"id": "n2_app", "label": "N2 app vectors", "expected": 6},
                        {"id": "n2_score", "label": "N2 score vectors", "expected": 79},
                        {"id": "n3", "label": "N3 004 AEAD 0x1C vectors", "expected": 6, "backends": 4},
                        {"id": "n5", "label": "N5 block, 0x2E, and 0x32 vectors (Python reference)", "expected": 18},
                        {"id": "n4", "label": "N4 block, 0x1C, and 0x22 vectors"},
                        {"id": "all", "label": "Run all"},
                    ],
                })
            self._json(404, {"ok": False, "error": "not found"})
        except AppError as e:
            self._json(e.status, {"ok": False, "error": e.message})
        except Exception:
            traceback.print_exc()
            self._json(500, {"ok": False, "error": "internal error"})

    def do_POST(self) -> None:  # noqa: N802
        try:
            path = urlparse(self.path).path
            obj = self._read_json()
            if path == "/api/keygen":
                return self._json(200, api_keygen())
            if path == "/api/seal":
                return self._json(200, dispatch_seal(obj))
            if path == "/api/open":
                return self._json(200, dispatch_open(obj))
            if path == "/api/flip":
                return self._json(200, flip_blob(obj))
            if path == "/api/hear":
                result = hear_key(obj)
                return self._json(200 if result.get("ok") else 200, result)
            if path == "/api/file/seal":
                return self._json(200, file_seal(obj))
            if path == "/api/file/open":
                return self._json(200, file_open(obj))
            if path == "/api/file/flip":
                return self._json(200, file_flip(obj))
            if path == "/api/vectors/run":
                return self._json(200, api_vectors_run(obj))
            if path == "/api/shutdown":
                # Local test helper: only succeeds with the process-private token.
                token = str(obj.get("token") or "")
                if not secrets.compare_digest(token, SHUTDOWN_TOKEN):
                    return self._json(403, {"ok": False, "error": "bad shutdown token"})
                self._json(200, {"ok": True, "message": "shutting down"})
                threading.Thread(target=_shutdown_soon, daemon=True).start()
                return
            self._json(404, {"ok": False, "error": "not found"})
        except AppError as e:
            self._json(e.status, {"ok": False, "error": e.message})
        except subprocess.TimeoutExpired:
            self._json(504, {"ok": False, "error": "subprocess timed out"})
        except Exception:
            traceback.print_exc()
            self._json(500, {"ok": False, "error": "internal error"})

    def _file(self, path: Path, content_type: str, *, root: Any = None) -> None:
        # Allowlist only: static/index.html, or the two repo-root images.
        try:
            resolved = path.resolve()
        except Exception:
            return self._json(404, {"ok": False, "error": "not found"})
        if root == "asset":
            allowed = {(REPO_ROOT / "logo.png").resolve(), (N2_ROOT / "sneak-staff-n2.png").resolve()}
            if resolved not in allowed:
                return self._json(404, {"ok": False, "error": "not found"})
        else:
            try:
                resolved.relative_to(STATIC_DIR.resolve())
            except Exception:
                return self._json(404, {"ok": False, "error": "not found"})
        if not resolved.is_file():
            return self._json(404, {"ok": False, "error": "not found"})
        data = resolved.read_bytes()
        self._send(200, data, content_type, extra_headers={"Cache-Control": "public, max-age=3600"})

    def do_HEAD(self) -> None:  # noqa: N802
        # Enough for simple health pings.
        if urlparse(self.path).path in ("/", "/api/health", "/api/info"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


def _shutdown_soon() -> None:
    import time

    time.sleep(0.05)
    httpd = _httpd_holder.get("httpd")
    if httpd is not None:
        httpd.shutdown()


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Octavo playground (local only). " + HONEST)
    p.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1; do not change unless you mean to)")
    p.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8780")), help="port (default 8780)")
    p.add_argument("--quiet", action="store_true")
    args = p.parse_args(argv)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("Refusing to bind to a non-localhost address. This playground is local-only.", file=sys.stderr)
        return 2
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    _httpd_holder["httpd"] = httpd
    _httpd_holder["quiet"] = args.quiet
    host, port = httpd.server_address[:2]
    print(f"listening on {host}:{port}", flush=True)
    print(HONEST, flush=True)
    print(f"open http://127.0.0.1:{port}/", flush=True)
    # Expose the shutdown token only on stdout when OCTAVO_APP_PRINT_TOKEN=1 (tests).
    if os.environ.get("OCTAVO_APP_PRINT_TOKEN") == "1":
        print(f"shutdown_token {SHUTDOWN_TOKEN}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping", flush=True)
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
