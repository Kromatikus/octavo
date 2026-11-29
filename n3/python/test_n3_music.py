#!/usr/bin/env python3
"""Tests for n3_music.py. Display-only: these do not touch the N3/N4 cipher or vectors.

Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
"""

from __future__ import annotations

import hashlib
import io
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
N3_ROOT = HERE.parent
REPO = N3_ROOT.parent
VECTORS = N3_ROOT / "vectors" / "aead_fix2_vectors.txt"
N4_VECTORS = N3_ROOT / "vectors" / "aead_n4mix_vectors.txt"

# Published melody for the first 0x1C vector. Must stay unchanged.
VECTOR0_NOTES = "E4 E4 A5 D5- D4 D4 G4- E4- D4 E5 D4- A4- D5 E4 E4 A4-"

sys.path.insert(0, str(HERE))
import n3_music  # noqa: E402


CHECKS = 0


def expect(cond, msg):
    global CHECKS
    if not cond:
        raise AssertionError(msg)
    CHECKS += 1


def load_blobs():
    blobs = []
    for line in VECTORS.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        blobs.append(bytes.fromhex(parts[-1]))
    return blobs


def load_n4_blobs():
    blobs = []
    for line in N4_VECTORS.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        blobs.append(bytes.fromhex(parts[-1]))
    return blobs


def make_n4_flat(fmt: int, msg: bytes = b"") -> bytes:
    return b"SN4C/" + bytes([fmt]) + b"N" * 16 + b"T" * 32 + msg


def make_n4_seg(size_code: int = 0) -> bytes:
    # Shortest legal 0x22 blob: header 23 + one segment tag 32 + final tag 32.
    return b"SN4C/" + bytes([0x22, size_code]) + b"N" * 16 + b"S" * 32 + b"F" * 32


def make_sn4f(chunk_size: int = 128, ct: bytes = b"hello n4", nonce: bytes = b"\x00" * 16, tag: bytes = b"\x11" * 32) -> bytes:
    header = b"SN4F/" + bytes([0x01]) + chunk_size.to_bytes(4, "little") + nonce
    return header + tag + ct


def must_reject(blob: bytes, *needles: str, label: str = "") -> None:
    try:
        n3_music.parse_blob(blob)
        raise AssertionError(f"{label or blob[:8]!r} should have been rejected")
    except ValueError as e:
        msg = str(e).lower()
        expect(
            any(n.lower() in msg for n in needles),
            f"{label or 'reject'}: unexpected error {e!r}, wanted one of {needles}",
        )


def test_n4():
    n4_blobs = load_n4_blobs()
    expect(len(n4_blobs) >= 2, "need at least two published N4 0x1C vectors")
    a, b = n4_blobs[0], n4_blobs[1]
    expect(a.startswith(b"SN4C/") and a[5] == 0x1C, "N4 vector 0 is not SN4C/ 0x1C")
    expect(b.startswith(b"SN4C/") and b[5] == 0x1C, "N4 vector 1 is not SN4C/ 0x1C")
    expect(len(a) >= 54 and len(b) >= 54, "N4 vectors shorter than 54-byte overhead")
    expect(a != b, "first two N4 vectors should differ")

    out = n3_music.render(a)
    wav, mid, sid = out["wav"], out["midi"], out["sid"]
    expect(wav[:4] == b"RIFF" and wav[8:12] == b"WAVE", f"N4 WAV header: {wav[:16]!r}")
    expect(len(wav) > 44, "N4 WAV is too short")
    expect(mid[:4] == b"MThd", f"N4 MIDI header: {mid[:16]!r}")
    expect(len(mid) > 14, "N4 MIDI is too short")
    expect(sid[:4] == b"PSID", f"N4 SID header: {sid[:16]!r}")
    expect(int.from_bytes(sid[4:6], "big") == 2, "N4 SID version should be 2")

    again = n3_music.render(a)
    expect(again["wav"] == wav, "N4 WAV is not deterministic")
    expect(again["midi"] == mid, "N4 MIDI is not deterministic")
    expect(again["sid"] == sid, "N4 SID is not deterministic")
    expect(again["notes"] == out["notes"], "N4 notes are not deterministic")
    expect(again["voices"] == out["voices"], "N4 voices are not deterministic")

    other = n3_music.render(b)
    expect(other["wav"] != wav, "different N4 blobs produced the same WAV")
    expect(other["midi"] != mid, "different N4 blobs produced the same MIDI")
    expect(other["sid"] != sid, "different N4 blobs produced the same SID")
    expect(other["notes"] != out["notes"] or other["voices"] != out["voices"],
           "different N4 blobs produced the same arrangement")

    expect(n3_music.notes_text(out["arrangement"].tune) == out["notes"],
           "N4 arrangement melody diverged from notes text")
    expect(
        n3_music.notes_text(n3_music.tune_from_blob(a)) == out["notes"],
        "N4 tune_from_blob diverged from render notes",
    )

    # 0x1E and 0x22 (layout-valid) and an SN4F v1 file must be accepted.
    flat_1e = make_n4_flat(0x1E, b"pv")
    seg = make_n4_seg(0)
    sn4f = make_sn4f()
    for label, blob in (("0x1E", flat_1e), ("0x22", seg), ("SN4F", sn4f)):
        parsed = n3_music.parse_blob(blob)
        expect(parsed == blob, f"{label} parse should return the bytes unchanged")
        rendered = n3_music.render(blob)
        expect(rendered["wav"][:4] == b"RIFF", f"{label} WAV header")
        expect(rendered["midi"][:4] == b"MThd", f"{label} MIDI header")
        expect(rendered["sid"][:4] == b"PSID", f"{label} SID header")
        twice = n3_music.render(blob)
        expect(twice["wav"] == rendered["wav"], f"{label} WAV not deterministic")
        expect(twice["midi"] == rendered["midi"], f"{label} MIDI not deterministic")
        expect(twice["sid"] == rendered["sid"], f"{label} SID not deterministic")

    # Size codes 1..3 are also legal for 0x22.
    for code in (1, 2, 3):
        n3_music.parse_blob(make_n4_seg(code))
        expect(True, f"0x22 size_code {code} accepted")

    # Empty SN4F (header + 32-byte tag) and a full-chunk record are legal.
    empty = make_sn4f(ct=b"")
    expect(len(empty) == 58, "empty SN4F should be 58 bytes")
    n3_music.parse_blob(empty)
    full = make_sn4f(chunk_size=128, ct=b"\x00" * 128)
    n3_music.parse_blob(full)
    expect(True, "empty and full-chunk SN4F accepted")

    # Rejections: bad prefix, unknown N4 format (including schedule byte 0x24),
    # N3 SN3F/ files, short blobs, bad SN4F fields, bad 0x22 size_code.
    must_reject(b"SN2" + b"\x00" * 60, "SN3C/", "SN4C/", "SN4F/", label="N2-like prefix")
    must_reject(make_n4_flat(0x24), "0x24", "0x1c", "0x1e", "0x22", label="schedule byte 0x24")
    must_reject(b"SN3F/" + b"\x00" * 60, "SN3F/", label="N3 SN3F file")
    must_reject(b"SN4C/" + bytes([0x1C]) + b"\x00" * 40, "too short", label="short 0x1C")
    must_reject(b"SN4C/" + bytes([0x1E]) + b"\x00" * 40, "too short", label="short 0x1E")
    must_reject(b"SN4C/" + bytes([0x22, 0]) + b"\x00" * 40, "too short", "0x22", label="short 0x22")
    must_reject(make_n4_seg(4), "size_code", label="0x22 size_code 4")
    must_reject(b"SN4F/" + b"\x00" * 20, "too short", label="short SN4F")
    bad_ver = b"SN4F/" + bytes([0x02]) + (128).to_bytes(4, "little") + b"\x00" * 16 + b"\x11" * 32
    must_reject(bad_ver, "version", label="SN4F version 2")
    bad_chunk = b"SN4F/" + bytes([0x01]) + (100).to_bytes(4, "little") + b"\x00" * 16 + b"\x11" * 32
    must_reject(bad_chunk, "chunk size", label="SN4F chunk 100")
    # Length not a valid record sequence (header + 31 leftover bytes after a full record).
    jagged = make_sn4f(chunk_size=128, ct=b"\x00" * 128) + b"\x00" * 31
    must_reject(jagged, "length", "chunk", label="SN4F jagged tail")

    # Music stays a one-way hash of the sealed blob: no key/seed import, and a
    # 1-bit tweak of an N4 blob changes the tune.
    expect("octavo_n4" not in sys.modules, "n3_music imported the N4 cipher")
    expect("octavo_n3" not in sys.modules, "n3_music imported the N3 cipher")
    tweaked = bytearray(a)
    tweaked[-1] ^= 1
    expect(
        n3_music.notes_text(n3_music.tune_from_blob(bytes(tweaked))) != out["notes"],
        "tweaking a sealed N4 blob left the tune unchanged",
    )
    return out


def wav_peak(wav: bytes) -> int:
    expect(len(wav) > 44, "WAV is too short to measure")
    data = wav[44:]
    n = len(data) // 2
    samples = struct.unpack("<" + "h" * n, data[: n * 2])
    return max(abs(s) for s in samples) if samples else 0


def midi_format_tracks(mid: bytes) -> tuple[int, int]:
    expect(mid[:4] == b"MThd", f"bad MIDI header: {mid[:16]!r}")
    fmt = int.from_bytes(mid[8:10], "big")
    ntrks = int.from_bytes(mid[10:12], "big")
    return fmt, ntrks


def has_program_changes(mid: bytes) -> set[int]:
    """Return channels that have a program-change status byte in the file."""
    found = set()
    # Format-1 file: walk tracks loosely and look for 0xCn status bytes.
    pos = 14
    while pos + 8 <= len(mid) and mid[pos:pos + 4] == b"MTrk":
        ln = int.from_bytes(mid[pos + 4:pos + 8], "big")
        body = mid[pos + 8:pos + 8 + ln]
        i = 0
        while i < len(body):
            # skip a VLQ delta (we only need to find status bytes)
            while i < len(body) and body[i] & 0x80 and i + 1 < len(body):
                # This is too sloppy for general MIDI; after a delta the next
                # byte is often a status. Search for Cx / 9x / 8x patterns.
                break
            i += 1
        for i, b in enumerate(body):
            if b & 0xF0 == 0xC0:
                found.add(b & 0x0F)
        pos += 8 + ln
    return found


def sid_writes_three_freqs(sid: bytes) -> None:
    # STA abs to each voice's frequency registers: $D400/$D401, $D407/$D408, $D40E/$D40F.
    for addr in (0xD400, 0xD401, 0xD407, 0xD408, 0xD40E, 0xD40F):
        pat = bytes([0x8D, addr & 0xFF, addr >> 8])
        expect(pat in sid, f"SID player never writes frequency at ${addr:04X}")
    # Gate / wave control for all three voices.
    for addr in (0xD404, 0xD40B, 0xD412):
        pat = bytes([0x8D, addr & 0xFF, addr >> 8])
        expect(pat in sid, f"SID player never writes control at ${addr:04X}")


def check_no_clash(arr: n3_music.Arrangement, label: str) -> None:
    # Required: no semitone / whole-tone clash with the melody on simultaneous onsets.
    mel_on = {ev.start: ev.midi for ev in arr.melody}
    for name, evs in (("bass", arr.bass), ("harmony", arr.harmony)):
        for ev in evs:
            if ev.start in mel_on:
                expect(
                    not n3_music.clashes(ev.midi, mel_on[ev.start]),
                    f"{label}: {name} {n3_music.midi_name(ev.midi)} clashes with "
                    f"melody {n3_music.midi_name(mel_on[ev.start])} at eighth {ev.start}",
                )
    # Stronger listenability check: no such clash while the voices overlap.
    for t in range(arr.total_eighths):
        m = n3_music._sounding(arr.melody, t)
        b = n3_music._sounding(arr.bass, t)
        h = n3_music._sounding(arr.harmony, t)
        expect(m is not None, f"{label}: melody gap at eighth {t}")
        expect(b is not None, f"{label}: bass gap at eighth {t}")
        expect(h is not None, f"{label}: harmony gap at eighth {t}")
        expect(
            not n3_music.clashes(b, m),
            f"{label}: bass {n3_music.midi_name(b)} clashes with melody "
            f"{n3_music.midi_name(m)} while overlapping at eighth {t}",
        )
        expect(
            not n3_music.clashes(h, m),
            f"{label}: harmony {n3_music.midi_name(h)} clashes with melody "
            f"{n3_music.midi_name(m)} while overlapping at eighth {t}",
        )
        # All voices stay on the C major pentatonic.
        for name, p in (("melody", m), ("bass", b), ("harmony", h)):
            expect(
                (p % 12) in n3_music.PENTATONIC_PCS,
                f"{label}: {name} {n3_music.midi_name(p)} is off the pentatonic",
            )
    # Bass prefers a slow quarter-note grid (even eighths). It may split a
    # held root when no single pitch stays consonant for the whole span.
    for ev in arr.bass:
        expect(
            ev.start % 2 == 0,
            f"{label}: bass onset at eighth {ev.start} is not on a beat",
        )
        expect(
            ev.length >= 1,
            f"{label}: empty bass note at {ev.start}",
        )
        # Bass register: about G1–E3, one or two octaves below mid-register roots.
        expect(
            31 <= ev.midi <= 52,
            f"{label}: bass {n3_music.midi_name(ev.midi)} is outside G1–E3",
        )


def main() -> int:
    blobs = load_blobs()
    expect(len(blobs) >= 2, "need at least two published 0x1C vectors")
    a, b = blobs[0], blobs[1]
    expect(a.startswith(b"SN3C/") and a[5] == 0x1C, "vector 0 is not 0x1C")
    expect(b.startswith(b"SN3C/") and b[5] == 0x1C, "vector 1 is not 0x1C")
    expect(a != b, "first two vectors should differ")

    out = n3_music.render(a)
    wav, mid, sid = out["wav"], out["midi"], out["sid"]
    expect(wav[:4] == b"RIFF" and wav[8:12] == b"WAVE", f"bad WAV header: {wav[:16]!r}")
    expect(len(wav) > 44, "WAV is too short")
    expect(mid[:4] == b"MThd", f"bad MIDI header: {mid[:16]!r}")
    expect(len(mid) > 14, "MIDI is too short")
    expect(sid[:4] == b"PSID", f"bad SID header: {sid[:16]!r}")
    expect(int.from_bytes(sid[4:6], "big") == 2, "SID version should be 2")
    expect(int.from_bytes(sid[6:8], "big") == 0x7C, "SID dataOffset should be 0x7C")
    expect(len(sid) > 0x7C + 2, "SID is too short")

    expect(out["notes"] == VECTOR0_NOTES, f"melody notes changed: {out['notes']}")
    expect(
        out["voices"].splitlines()[0].split(None, 1)[1] == VECTOR0_NOTES,
        "voices text melody line does not match published notes",
    )

    fmt, ntrks = midi_format_tracks(mid)
    expect(fmt == 1, f"MIDI format should be 1, got {fmt}")
    expect(ntrks == 3, f"MIDI should have 3 tracks, got {ntrks}")
    expect(mid.count(b"MTrk") == 3, "MIDI file does not contain 3 MTrk chunks")
    channels = has_program_changes(mid)
    expect(channels == {0, 1, 2}, f"MIDI program changes should be on channels 0-2, got {channels}")

    sid_writes_three_freqs(sid)

    peak = wav_peak(wav)
    expect(peak < 32767, f"WAV peaks at full scale ({peak})")
    expect(peak > 2000, f"WAV is nearly silent (peak {peak})")

    again = n3_music.render(a)
    expect(again["wav"] == wav, "WAV is not deterministic")
    expect(again["midi"] == mid, "MIDI is not deterministic")
    expect(again["sid"] == sid, "SID is not deterministic")
    expect(again["notes"] == out["notes"], "notes are not deterministic")
    expect(again["voices"] == out["voices"], "voices are not deterministic")

    other = n3_music.render(b)
    expect(other["wav"] != wav, "different blobs produced the same WAV")
    expect(other["midi"] != mid, "different blobs produced the same MIDI")
    expect(other["sid"] != sid, "different blobs produced the same SID")
    expect(other["notes"] != out["notes"] or other["voices"] != out["voices"],
           "different blobs produced the same arrangement")

    check_no_clash(out["arrangement"], "vector 0")
    check_no_clash(other["arrangement"], "vector 1")
    for i, blob in enumerate(blobs):
        arr = n3_music.voices_from_blob(blob)
        check_no_clash(arr, f"vector {i}")
        expect(n3_music.notes_text(arr.tune) == n3_music.notes_text(n3_music.tune_from_blob(blob)),
               f"vector {i}: arrangement melody diverged from tune_from_blob")

    # Extra raw blobs so clash avoidance is not just luck on the published set.
    for k in range(40):
        raw = bytes([k, 0xA5, 0x5A, k * 3 & 0xFF]) + bytes((k * 17 + i) % 256 for i in range(60))
        arr = n3_music.voices_from_blob(raw, raw=True)
        check_no_clash(arr, f"raw {k}")

    # Music must not depend on importing or running the cipher, and must
    # reject a non-0x1C blob unless --raw is set.
    try:
        n3_music.tune_from_blob(b"SN2" + b"\x00" * 60)
        raise AssertionError("N2-like prefix should be rejected")
    except ValueError as e:
        expect("SN3C/" in str(e) or "format" in str(e).lower(), f"unexpected error: {e}")

    try:
        n3_music.tune_from_blob(b"SN3C/" + bytes([0x1B]) + b"\x00" * 50)
        raise AssertionError("0x1B should be rejected")
    except ValueError as e:
        expect("0x1c" in str(e).lower() or "0x1b" in str(e).lower(), f"unexpected error: {e}")

    # --raw still produces a valid (different) tune from arbitrary bytes.
    raw = n3_music.render(b"not a blob at all", raw=True)
    expect(raw["wav"][:4] == b"RIFF" and raw["sid"][:4] == b"PSID", "raw render failed")
    expect(raw["wav"] != wav, "raw bytes collided with a real blob's WAV")
    fmt_r, ntrks_r = midi_format_tracks(raw["midi"])
    expect(fmt_r == 1 and ntrks_r == 3, "raw MIDI is not format 1 with 3 tracks")
    check_no_clash(raw["arrangement"], "raw phrase")

    # Default earworm output must stay byte-identical to commit 728c1e3.
    GOLDEN = {
        0: {
            "wav": "d68def31f135b6c42f5147f01c1fa0071f9bd8eed673e31169be9f8164ca9834",
            "midi": "9f1f9c2c873e94ebba179c3bd86d23cde796bf2d03dbc015d9f3d910c5feaeb3",
            "sid": "735c5ed840f6abcea0167b341ada66b0f4693d3c872ac7337ff097b17d6f3dd8",
        },
        1: {
            "wav": "a835bbfc5288f21cacc0747268966db41303760755496ab2bacbf221c31265ea",
            "midi": "74716eccc27b6c1f638b261dd97713fe1465c051f03d48a17372ab7e7967821d",
            "sid": "5477d9e46e6876f9bec6affba254ccc293760ad95d7125f8716625f9c3d2e7cc",
        },
        2: {
            "wav": "15575081ccecac620899c72a081dd1f7304e7117a12607b9c33e2503835b335f",
            "midi": "39f447066645a0aee8198c3b8d9f01a8aeb49129a840366b167f3da032ab55e8",
            "sid": "e59c5b747d557abfa2a30646bcc7ac13ba90d03b8c784613d0118a70a70ee3cf",
        },
        3: {
            "wav": "754c4c944e5f1169a555d82767e0632e2e98ea820dccb49343121a562e980b6c",
            "midi": "4b232f7e93a6e5e6ff0f5d07d6214b34817065d0d59075ae596329bfaa5ebb48",
            "sid": "eb897d6f264bddba0824c814347d605c877460e478d5f54d8e60984d5ccba680",
        },
        4: {
            "wav": "e050959ae10e3faf76d7922a53031b1b5ceb2c7466e54797464ee5050980e515",
            "midi": "0e68a1ef4004236a9b82629798140972cdc724e8ae157f9324a66572bc1e15fd",
            "sid": "c3a939f8112a2d61ea0d496534f4af769d260bf7bd8873a8e7c3acaa1d4e9b4d",
        },
        5: {
            "wav": "77eb601a6604ba490deba420255f34ee9a37a99c2342f1a34de24d73510d357f",
            "midi": "3057274a22c84f474ca0082cf2765b86d740a13fddbb824062ddea64bfc742ff",
            "sid": "920e3a2a3d990f99680fa52d8760923b8c722647c2230f676a4204a8baaa0d08",
        },
    }
    for i, blob in enumerate(blobs):
        got = n3_music.render(blob)
        for key, expect_hash in GOLDEN[i].items():
            h = hashlib.sha256(got[key]).hexdigest()
            expect(h == expect_hash, f"vector {i} default {key} changed: {h}")
        expect(got.get("style", "earworm") == "earworm", "default style should be earworm")

    # Ultima style: original arrangement, 3 voices, no minor-second clashes.
    u = n3_music.render(a, style="ultima")
    expect(u["style"] == "ultima", "style flag missing")
    expect(u["notes"] == VECTOR0_NOTES, f"ultima notes_text changed the published melody: {u['notes']}")
    expect(u["wav"] != wav, "ultima WAV matched earworm")
    expect(u["midi"] != mid, "ultima MIDI matched earworm")
    expect(u["sid"] != sid, "ultima SID matched earworm")
    expect(u["wav"][:4] == b"RIFF" and u["wav"][8:12] == b"WAVE", "ultima WAV header")
    expect(u["midi"][:4] == b"MThd", "ultima MIDI header")
    expect(u["sid"][:4] == b"PSID", "ultima SID header")
    fmt_u, ntrks_u = midi_format_tracks(u["midi"])
    expect(fmt_u == 1 and ntrks_u == 3, f"ultima MIDI should be format 1 with 3 tracks, got {fmt_u}/{ntrks_u}")
    expect(u["midi"].count(b"MTrk") == 3, "ultima MIDI missing 3 MTrk chunks")
    expect(has_program_changes(u["midi"]) == {0, 1, 2}, "ultima MIDI should program-change channels 0-2")
    sid_writes_three_freqs(u["sid"])
    upeak = wav_peak(u["wav"])
    expect(upeak < 32767, f"ultima WAV peaks at full scale ({upeak})")
    expect(upeak > 2000, f"ultima WAV is nearly silent (peak {upeak})")
    expect(70 <= u["bpm"] <= 90, f"ultima bpm {u['bpm']} not in 70-90")
    import wave, io
    with wave.open(io.BytesIO(u["wav"])) as wf:
        dur = wf.getnframes() / float(wf.getframerate())
    expect(18.0 <= dur <= 35.0, f"ultima WAV duration {dur:.1f}s not in 18-35s")
    again_u = n3_music.render(a, style="ultima")
    expect(again_u["wav"] == u["wav"] and again_u["midi"] == u["midi"] and again_u["sid"] == u["sid"],
           "ultima render is not deterministic")
    other_u = n3_music.render(b, style="ultima")
    expect(other_u["wav"] != u["wav"], "different blobs produced the same ultima WAV")

    def check_ultima_clash(arr, label):
        n = n3_music.grid_len(arr)
        expect(n > 0, f"{label}: empty grid")
        for t in range(n):
            m = n3_music._sounding(arr.melody, t)
            bs = n3_music._sounding(arr.bass, t)
            h = n3_music._sounding(arr.harmony, t)
            expect(m is not None and bs is not None and h is not None, f"{label}: gap at {t}")
            expect(
                not n3_music.clashes_ultima(bs, m),
                f"{label}: bass {n3_music.midi_name(bs)} minor-second vs melody {n3_music.midi_name(m)} at {t}",
            )
            expect(
                not n3_music.clashes_ultima(h, m),
                f"{label}: arp {n3_music.midi_name(h)} minor-second vs melody {n3_music.midi_name(m)} at {t}",
            )

    def check_ultima_lead(arr, label):
        for ev in arr.melody:
            expect(
                ev.length <= 2,
                f"{label}: lead event of {ev.length} eighths at {ev.start} (max 1 beat)",
            )
        run = 0
        prev = None
        for t in range(n3_music.grid_len(arr)):
            m = n3_music._sounding(arr.melody, t)
            if m == prev:
                run += 1
            else:
                run = 1
                prev = m
            expect(
                run <= 2,
                f"{label}: lead holds {n3_music.midi_name(m)} for {run} eighths (>1 beat) at {t}",
            )

    check_ultima_clash(u["arrangement"], "ultima vector 0")
    check_ultima_lead(u["arrangement"], "ultima vector 0")
    for i, blob in enumerate(blobs):
        arr = n3_music.voices_from_blob_ultima(blob)
        check_ultima_clash(arr, f"ultima vector {i}")
        check_ultima_lead(arr, f"ultima vector {i}")
    for k in range(20):
        rawb = bytes([k, 0x5A, 0xA5, k * 9 & 0xFF]) + bytes((k * 13 + i) % 256 for i in range(60))
        arr = n3_music.voices_from_blob_ultima(rawb, raw=True)
        check_ultima_clash(arr, f"ultima raw {k}")
        check_ultima_lead(arr, f"ultima raw {k}")

    # Castle style: original bouncy arcade arrangement, 140-170 bpm major.
    c = n3_music.render(a, style="castle")
    expect(c["style"] == "castle", "castle style flag missing")
    expect(c["notes"] == VECTOR0_NOTES, f"castle notes_text changed the published melody: {c['notes']}")
    expect(c["wav"] != wav, "castle WAV matched earworm")
    expect(c["wav"] != u["wav"], "castle WAV matched ultima")
    expect(c["midi"] != mid and c["sid"] != sid, "castle MIDI/SID matched earworm")
    expect(c["wav"][:4] == b"RIFF" and c["wav"][8:12] == b"WAVE", "castle WAV header")
    expect(c["midi"][:4] == b"MThd", "castle MIDI header")
    expect(c["sid"][:4] == b"PSID", "castle SID header")
    fmt_c, ntrks_c = midi_format_tracks(c["midi"])
    expect(fmt_c == 1 and ntrks_c == 3, f"castle MIDI should be format 1 with 3 tracks, got {fmt_c}/{ntrks_c}")
    expect(c["midi"].count(b"MTrk") == 3, "castle MIDI missing 3 MTrk chunks")
    expect(has_program_changes(c["midi"]) == {0, 1, 2}, "castle MIDI should program-change channels 0-2")
    sid_writes_three_freqs(c["sid"])
    cpeak = wav_peak(c["wav"])
    expect(cpeak < 32767, f"castle WAV peaks at full scale ({cpeak})")
    expect(cpeak > 2000, f"castle WAV is nearly silent (peak {cpeak})")
    expect(140 <= c["bpm"] <= 170, f"castle bpm {c['bpm']} not in 140-170")
    with wave.open(io.BytesIO(c["wav"])) as wf:
        cdur = wf.getnframes() / float(wf.getframerate())
    expect(12.0 <= cdur <= 20.0, f"castle WAV duration {cdur:.1f}s not in 12-20s")
    again_c = n3_music.render(a, style="castle")
    expect(again_c["wav"] == c["wav"] and again_c["midi"] == c["midi"] and again_c["sid"] == c["sid"],
           "castle render is not deterministic")
    other_c = n3_music.render(b, style="castle")
    expect(other_c["wav"] != c["wav"], "different blobs produced the same castle WAV")

    CASTLE_GOLDEN = {
        0: {
            "wav": "5d260d3c46e6230ae195ea707994d26bb06d7dc11f24d80bcb14932e6c680ee9",
            "midi": "ace700c3b3db80784bb6feb423aed894dd320e7fcd3d833db1e20065a21bf942",
            "sid": "5da6a2c6d34fd65d47f8c66b20309b2116323f85cdae2c42ad4b47f7f47231a8",
        },
        1: {
            "wav": "5650e34b1bfcf09740f6b13b4bdc42bad984aa1e99c6a1940d0b4c9f8243f5a0",
            "midi": "48bb50acd6d38c4af4dbf613a6d6f5b5c14dc5f5e7086b9c60424ec790a03621",
            "sid": "23acb88d63bcd4ff63ab612736c057e8554aa5d4b08e0fbddd27f4d6a9736c67",
        },
        2: {
            "wav": "4ea105e2ff54322360e53e10a5b238f5fc417f590dba4091e89e6b844553517c",
            "midi": "421dade10252fb3759fd0c2e49e53191d73569d65ef13f5bea8631deec17ff42",
            "sid": "a8c48db0341ff71118f89f8bb58dd6a061b102d9bae1b513bfd6a62b61fa5918",
        },
        3: {
            "wav": "dee05172f0e17169593ba05209eb73c04a0c3f0280ba8cb01ae98b3a0c022063",
            "midi": "f2012d1e8c77b7764f3dbc9364cfea21de1e3f1ba07245684a39c763437c5d93",
            "sid": "c323c869cd725b6c93e2558a39546ed1ac650efa734fdf0490ab8e1f50a95bd1",
        },
        4: {
            "wav": "f03ff7d62fa4aa869ea9f29683048f52f7c4533fbbad42025be74a3d620d83d4",
            "midi": "7a4cae3f4e93744717059ca4ba21487a8a318e2cb67f0303a1d858fc43c2108c",
            "sid": "9327731b331009fca63f8cab622108027706babb51bb4162a1f8ef205b074b26",
        },
        5: {
            "wav": "8e2d121555924ba16704b819d3d7f2954264f61a6895503478a229540109223f",
            "midi": "d421ebdfa2b2b645de320c0de9709acc3b37f39d0acfaaea23b20159b23042af",
            "sid": "bddab97cdef01fdb427ff2c8d13028b05281b2c9a71352662420dd9313fac969",
        },
    }
    for i, blob in enumerate(blobs):
        got = n3_music.render(blob, style="castle")
        for key, expect_hash in CASTLE_GOLDEN[i].items():
            h = hashlib.sha256(got[key]).hexdigest()
            expect(h == expect_hash, f"vector {i} castle {key} changed: {h}")

    def check_castle_clash(arr, label):
        n = n3_music.grid_len(arr)
        expect(n == 80, f"{label}: expected 80 eighths, got {n}")
        expect(140 <= arr.bpm <= 170, f"{label}: bpm {arr.bpm} not in 140-170")
        for ev in arr.melody:
            expect(ev.length <= 2, f"{label}: lead event of {ev.length} eighths at {ev.start}")
        run = 0
        prev = None
        for t in range(n):
            m = n3_music._sounding(arr.melody, t)
            bs = n3_music._sounding(arr.bass, t)
            h = n3_music._sounding(arr.harmony, t)
            expect(m is not None, f"{label}: lead gap at {t}")
            expect(bs is not None, f"{label}: bass gap at {t}")
            expect(
                not n3_music.clashes_castle(bs, m),
                f"{label}: bass {n3_music.midi_name(bs)} clashes vs melody {n3_music.midi_name(m)} at {t}",
            )
            if h is not None:
                expect(
                    not n3_music.clashes_castle(h, m),
                    f"{label}: stab {n3_music.midi_name(h)} clashes vs melody {n3_music.midi_name(m)} at {t}",
                )
            if m == prev:
                run += 1
            else:
                run = 1
                prev = m
            expect(run <= 2, f"{label}: lead holds {n3_music.midi_name(m)} for {run} eighths at {t}")

    check_castle_clash(c["arrangement"], "castle vector 0")
    for i, blob in enumerate(blobs):
        check_castle_clash(n3_music.voices_from_blob_castle(blob), f"castle vector {i}")
    for k in range(20):
        rawb = bytes([k, 0x5A, 0xA5, k * 9 & 0xFF]) + bytes((k * 13 + i) % 256 for i in range(60))
        check_castle_clash(n3_music.voices_from_blob_castle(rawb, raw=True), f"castle raw {k}")

    try:
        n3_music.render(a, style="jazz")
        raise AssertionError("unknown style should be rejected")
    except ValueError as e:
        expect("style" in str(e).lower() or "earworm" in str(e).lower(), f"unexpected style error: {e}")

    n4_out = test_n4()

    print("PASS  N3 music headers, 3 voices, determinism, golden earworm, ultima, and castle style")
    print(f"checks: {CHECKS}")
    print(f"notes (vector 0): {out['notes']}")
    print(f"N4 notes (vector 0): {n4_out['notes']}")
    print(out["voices"])
    print(f"WAV {len(wav)} peak {peak}  MIDI {len(mid)}  SID {len(sid)}")
    print(f"ultima: {u['bpm']} bpm, {u['mode']}")
    print(u["voices"])
    print(f"castle: {c['bpm']} bpm, {c['mode']}")
    print(c["voices"])
    print("Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as e:
        print(f"FAIL  {e}", file=sys.stderr)
        sys.exit(1)
