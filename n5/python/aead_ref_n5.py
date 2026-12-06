"""Octavo N5 AEAD reference (slow, independent Python): 0x2E POLYVAL-SIV and
0x32 POLYVAL-SIV-STREAM.

POLYVAL is implemented here from RFC 8452 with Python integers (no crate, no
tables), so these vectors check the Rust wiring independently. Correctness
reference only; slow and not constant time.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
"""

from __future__ import annotations

import hashlib

import octavo_n5 as n5

PREFIX = n5.SPONGE_PREFIX  # b"SN5C/"
PV_FORMAT = 0x2E
PVS_FORMAT = 0x32
TAG_LEN = 32
NONCE_LEN = 16
HEADER_LEN = 6
OVERHEAD = HEADER_LEN + NONCE_LEN + TAG_LEN  # 54
SIZE_CODES = (32 << 10, 64 << 10, 128 << 10, 256 << 10)
SEG_HEADER_LEN = 5 + 1 + 1 + NONCE_LEN  # 23

# --- POLYVAL (RFC 8452) ------------------------------------------------------
_P = (1 << 128) | (1 << 127) | (1 << 126) | (1 << 121) | 1


def _clmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        b >>= 1
    return r


def _mod(a: int) -> int:
    while a.bit_length() > 128:
        a ^= _P << (a.bit_length() - 129)
    return a


def _gmul(a: int, b: int) -> int:
    return _mod(_clmul(a, b))


def _gpow(a: int, e: int) -> int:
    r = 1
    while e:
        if e & 1:
            r = _gmul(r, a)
        a = _gmul(a, a)
        e >>= 1
    return r


_X128_INV = _gpow(_mod(1 << 128), (1 << 128) - 2)


def _dot(a: int, b: int) -> int:
    return _gmul(_gmul(a, b), _X128_INV)


def polyval(h: bytes, data: bytes) -> bytes:
    assert len(h) == 16 and len(data) % 16 == 0
    H = int.from_bytes(h, "little")
    s = 0
    for i in range(0, len(data), 16):
        s = _dot(s ^ int.from_bytes(data[i : i + 16], "little"), H)
    return s.to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    return b + bytes((-len(b)) % 16)


# --- 0x2E POLYVAL-SIV --------------------------------------------------------
def _kdf(seed: bytes, fmt: int, label: bytes) -> bytes:
    return b"".join(
        hashlib.sha256(PREFIX + bytes([fmt]) + b"AEAD-KDF" + label + ctr.to_bytes(4, "big") + seed).digest()
        for ctr in range(4)
    )


def _cnonce(label: bytes) -> bytes:
    return label + bytes(16 - len(label))


class AeadPv:
    def __init__(self, seed: bytes):
        assert len(seed) == 128
        self.ak = n5.Cipher(_kdf(seed, PV_FORMAT, b"A"), _cnonce(b"SN5C/PV-AK"))
        self.tg = n5.Cipher(_kdf(seed, PV_FORMAT, b"T"), _cnonce(b"SN5C/PV-TG"))
        self.en = n5.Cipher(_kdf(seed, PV_FORMAT, b"E"), _cnonce(b"SN5C/PV-EN"))

    def tag_of(self, ad: bytes, nonce: bytes, msg: bytes) -> bytes:
        blk = b"SN5V/AK\0" + bytes(8) + nonce + bytes(128 - 32)
        key = self.ak.encrypt_block(blk)[:16]
        lens = (8 * len(ad)).to_bytes(8, "little") + (8 * len(msg)).to_bytes(8, "little")
        s = polyval(key, _pad16(ad) + _pad16(msg) + lens)
        s = bytes(x ^ y for x, y in zip(s, nonce))
        tb = s + b"SN5V/TAG" + bytes(128 - 24)
        return self.tg.encrypt_block(tb)[:TAG_LEN]

    def ctr_xor(self, nonce: bytes, tag: bytes, data: bytes) -> bytes:
        out = bytearray(data)
        for i in range(0, len(data), 128):
            cb = tag + b"SN5V/CTR" + nonce + bytes(128 - 56 - 8) + (i // 128).to_bytes(8, "little")
            ks = self.en.encrypt_block(cb)
            for j in range(min(128, len(data) - i)):
                out[i + j] ^= ks[j]
        return bytes(out)

    def seal(self, nonce: bytes, ad: bytes, msg: bytes) -> bytes:
        tag = self.tag_of(ad, nonce, msg)
        return PREFIX + bytes([PV_FORMAT]) + nonce + tag + self.ctr_xor(nonce, tag, msg)

    def open(self, ad: bytes, blob: bytes) -> bytes | None:
        if len(blob) < OVERHEAD or blob[:5] != PREFIX or blob[5] != PV_FORMAT:
            return None
        nonce, tag, ct = blob[6:22], blob[22:54], blob[54:]
        pt = self.ctr_xor(nonce, tag, ct)
        return pt if self.tag_of(ad, nonce, pt) == tag else None


# --- 0x32 POLYVAL-SIV-STREAM -------------------------------------------------
def _seg_kdf(seed: bytes) -> bytes:
    return b"".join(
        hashlib.sha256(PREFIX + bytes([PVS_FORMAT]) + b"SN5-SEG-KDF" + ctr.to_bytes(4, "big") + seed).digest()
        for ctr in range(4)
    )


class AeadStream:
    def __init__(self, seed: bytes):
        self.pv = AeadPv(_seg_kdf(seed))

    def seal_with_code(self, nonce: bytes, ad: bytes, msg: bytes, code: int) -> bytes:
        seg = SIZE_CODES[code]
        nseg = max(1, (len(msg) + seg - 1) // seg)
        hdr = PREFIX + bytes([PVS_FORMAT, code]) + nonce
        adh = hashlib.sha256(b"SN5S/AD" + len(ad).to_bytes(8, "little") + ad).digest()
        body = b""
        tags = b""
        for i in range(nseg):
            p = msg[i * seg : (i + 1) * seg]
            sa = hdr + adh + i.to_bytes(8, "little") + bytes([1 if i + 1 == nseg else 0])
            sn = hashlib.sha256(b"SN5S/SEGNONCE" + sa).digest()[:16]
            t = self.pv.tag_of(sa, sn, p)
            body += t + self.pv.ctr_xor(sn, t, p)
            tags += t
        fa = hdr + adh + nseg.to_bytes(8, "little") + len(msg).to_bytes(8, "little") + b"\x02"
        fn = hashlib.sha256(b"SN5S/FINNONCE" + fa).digest()[:16]
        return hdr + body + self.pv.tag_of(fa, fn, tags)


def selftest_polyval() -> bool:
    """RFC 8452 Appendix A POLYVAL vector."""
    h = bytes.fromhex("25629347589242761d31f826ba4b757b")
    x = bytes.fromhex("4f4f95668c83dfb6401762bb2d01a262d1a24ddd2721d006bbe45f20d3c9f362")
    return polyval(h, x).hex() == "f7a3b47b846119fae5b7866cf5e5b77e"
