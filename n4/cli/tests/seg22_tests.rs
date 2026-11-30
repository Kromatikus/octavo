//! n3file 0x22 (POLYVAL-SIV-SEG2) path: round-trip, tamper, truncation, N3-era refusal.
//! Open is all-or-nothing (show nothing unless verified).
use octavo_n4::aead::TAG_LEN;
use octavo_n4::aead_pvseg::{HEADER_LEN, PVS_FORMAT, SIZE_CODES, TRAILER_LEN};
use octavo_n4::SPONGE_PREFIX;
use octavo_n4_file::format::{self, FileError};
use octavo_n4_file::seg22;
use std::io::Cursor;

fn seed(k: u8) -> [u8; 128] {
    let mut s = [0u8; 128];
    for (i, b) in s.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(0xA5) ^ k;
    }
    s
}
fn data(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9E3779B97F4A7C15;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}
const NONCE: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
// Smallest 0x22 segment so multi-segment tests stay light.
const CS: usize = 32 << 10; // 32768, size code 0

fn seal(pt: &[u8], ad: &[u8], t: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let s = seg22::seal_stream(&seed(0), pt, &mut out, CS, ad, &NONCE, t).unwrap();
    assert_eq!(s.bytes, pt.len() as u64);
    out
}
fn open(ct: &[u8], ad: &[u8], t: usize) -> Result<Vec<u8>, FileError> {
    let mut out = Vec::new();
    seg22::open_detected_seek(&seed(0), &mut Cursor::new(ct), &mut out, ad, t).map(|_| out)
}
fn open_key(k: u8, ct: &[u8], ad: &[u8], t: usize) -> Result<Vec<u8>, FileError> {
    let mut out = Vec::new();
    seg22::open_detected_seek(&seed(k), &mut Cursor::new(ct), &mut out, ad, t).map(|_| out)
}

#[test]
fn pvseg_roundtrip_sizes() {
    for n in [0, 1, 17, 1000, CS - 1, CS, CS + 1, 2 * CS + 5] {
        let pt = data(n);
        let ct = seal(&pt, b"ad", 2);
        assert_eq!(&ct[..5], SPONGE_PREFIX);
        assert_eq!(ct[5], PVS_FORMAT);
        assert_eq!(ct[6], 0, "size code 0 for 32 KiB chunks");
        assert_eq!(&ct[7..23], &NONCE);
        assert_eq!(open(&ct, b"ad", 2).unwrap(), pt);
        assert_eq!(open(&ct, b"ad", 1).unwrap(), pt);
    }
}

#[test]
fn pvseg_thread_count_byte_identity() {
    let pt = data(CS + 100);
    let a = seal(&pt, b"x", 1);
    let b = {
        let mut out = Vec::new();
        seg22::seal_stream(&seed(0), pt.as_slice(), &mut out, CS, b"x", &NONCE, 4).unwrap();
        out
    };
    assert_eq!(a, b, "seal bytes must not depend on thread count");
}

#[test]
fn pvseg_nonce_and_ad_change_everything() {
    let pt = data(200);
    let a = seal(&pt, b"ad", 1);
    let mut other = Vec::new();
    seg22::seal_stream(&seed(0), pt.as_slice(), &mut other, CS, b"ad", &[7u8; 16], 1).unwrap();
    assert_ne!(a, other);
    assert!(open(&a, b"aD", 1).is_err());
    assert!(open(&a, b"", 1).is_err());
}

#[test]
fn pvseg_tamper_and_truncation_rejected() {
    let pt = data(CS + 100); // two segments
    let ct = seal(&pt, b"ad", 1);
    assert!(ct.len() > HEADER_LEN + TAG_LEN + TRAILER_LEN);
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..HEADER_LEN {
        let mut v = ct.clone();
        v[i] ^= 0x01;
        cases.push((format!("header byte {i}"), v));
    }
    // first segment tag, a ciphertext byte, last byte of final tag
    for off in [HEADER_LEN, HEADER_LEN + 16, HEADER_LEN + TAG_LEN, HEADER_LEN + TAG_LEN + 10, ct.len() - 1, ct.len() - 32] {
        if off < ct.len() {
            let mut v = ct.clone();
            v[off] ^= 0x80;
            cases.push((format!("byte {off}"), v));
        }
    }
    // truncation
    let mut cuts: Vec<usize> = (0..ct.len()).step_by(113).collect();
    cuts.extend([0, 5, 6, 22, 23, 54, 86, 87, ct.len() - 1, ct.len() - 32, ct.len() - 33]);
    for cut in cuts {
        if cut < ct.len() {
            cases.push((format!("truncate to {cut}"), ct[..cut].to_vec()));
        }
    }
    // append
    for (name, extra) in [("append 1", vec![0u8]), ("append 32", vec![0u8; 32]), ("append 200", vec![0u8; 200])] {
        let mut v = ct.clone();
        v.extend_from_slice(&extra);
        cases.push((name.into(), v));
    }
    let mut rejected = 0usize;
    for (name, v) in &cases {
        let before = v.clone(); // ensure we only care about Err, not partial write
        let mut out = Vec::new();
        let r = seg22::open_detected_seek(&seed(0), &mut Cursor::new(v.as_slice()), &mut out, b"ad", 1);
        assert!(r.is_err(), "accepted tampered 0x22 blob: {name}");
        assert!(
            out.is_empty(),
            "show-nothing-unless-verified failed for {name}: wrote {} bytes on error",
            out.len()
        );
        let _ = before;
        rejected += 1;
    }
    assert!(matches!(open(&ct, b"aD", 1), Err(FileError::Auth(_))));
    assert!(matches!(open_key(1, &ct, b"ad", 1), Err(FileError::Auth(_))));
    assert_eq!(open(&ct, b"ad", 2).unwrap(), pt);
    eprintln!("{} tampered 0x22 variants rejected, 0 bytes leaked", rejected);
}

#[test]
fn pvseg_n3_era_sn3c_rejected_with_clear_error() {
    // Well-formed-looking N3 0x22 header must fail as N3-era, not as a tag mismatch.
    let mut n3 = Vec::from(*b"SN3C/");
    n3.push(PVS_FORMAT);
    n3.push(0);
    n3.extend_from_slice(&[0u8; 16]);
    n3.extend_from_slice(&[0u8; TAG_LEN]); // empty-segment tag
    n3.extend_from_slice(&[0u8; TRAILER_LEN]);
    let err = open(&n3, b"ad", 1).unwrap_err();
    match err {
        FileError::Format(ref s) => {
            assert!(s.contains("N3") && s.contains("SN3C/"), "unclear error: {s}");
            assert!(!s.to_lowercase().contains("authentication failed"));
        }
        other => panic!("expected Format, got {other}"),
    }
}

#[test]
fn open_detected_seek_still_opens_sn4f_and_keeps_n3f_refusal() {
    use octavo_n4::aead::Aead;
    let a = Aead::new(&seed(0)).with_threads(1);
    let pt = data(2000);
    let mut sn4f = Vec::new();
    format::seal_stream(&a, pt.as_slice(), &mut sn4f, 1024, b"ad", &NONCE, 1).unwrap();
    assert_eq!(&sn4f[..5], b"SN4F/");
    assert_eq!(open(&sn4f, b"ad", 1).unwrap(), pt);

    let mut n3f = Vec::from(*format::N3_MAGIC);
    n3f.push(format::VERSION);
    n3f.extend_from_slice(&1024u32.to_le_bytes());
    n3f.extend_from_slice(&[0u8; 16]);
    n3f.extend_from_slice(&[0u8; 40]);
    let err = open(&n3f, b"ad", 1).unwrap_err();
    match err {
        FileError::Format(ref s) => assert!(s.contains("SN3F/"), "unclear error: {s}"),
        other => panic!("expected Format, got {other}"),
    }
}

#[test]
fn size_code_rejects_non_pvseg_chunks() {
    assert_eq!(seg22::size_code_from_chunk(SIZE_CODES[0]).unwrap(), 0);
    assert_eq!(seg22::size_code_from_chunk(65536).unwrap(), 1);
    assert!(seg22::size_code_from_chunk(1024).is_err());
    assert!(seg22::size_code_from_chunk(128).is_err());
}


#[test]
fn stream_matches_in_memory_and_all_size_codes() {
    use octavo_n4::aead_pvseg::AeadPvSeg;
    let a = AeadPvSeg::new(&seed(0));
    for (code, &seg) in SIZE_CODES.iter().enumerate() {
        for n in [0usize, 1, seg - 1, seg, seg + 1, 2 * seg + 3] {
            let pt = data(n);
            let mem = a.seal_with_code(&NONCE, b"ad", &pt, code as u8, 2).unwrap();
            let mut streamed = Vec::new();
            seg22::seal_stream(&seed(0), pt.as_slice(), &mut streamed, seg, b"ad", &NONCE, 2).unwrap();
            assert_eq!(mem, streamed, "identity code={code} n={n}");
            assert_eq!(open(&streamed, b"ad", 3).unwrap(), pt);
        }
    }
}

#[test]
fn official_pvseg22_kats_via_n3file_stream() {
    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    let path = format!("{}/../vectors/aead_pvseg22_kats.txt", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let mut n = 0usize;
    for (lineno, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let p: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(p.len(), 6, "line {}", lineno + 1);
        let mut seed_b = [0u8; 128];
        seed_b.copy_from_slice(&unhex(p[0]));
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&unhex(p[1]));
        let ad = if p[2] == "-" { vec![] } else { unhex(p[2]) };
        let msg = if p[3] == "-" { vec![] } else { unhex(p[3]) };
        let code: u8 = p[4].parse().unwrap();
        let want = unhex(p[5]);
        let chunk = SIZE_CODES[code as usize];
        let mut got = Vec::new();
        seg22::seal_stream(&seed_b, msg.as_slice(), &mut got, chunk, &ad, &nonce, 3).unwrap();
        assert_eq!(got, want, "stream KAT line {}", lineno + 1);
        let mut out = Vec::new();
        seg22::open_seek(&seed_b, &mut Cursor::new(&want), &mut out, &ad, 2).unwrap();
        assert_eq!(out, msg);
        n += 1;
    }
    assert!(n >= 6, "got {n} KATs");
}

#[test]
fn stream_open_tamper_leaves_no_output_file() {
    use octavo_n4_file::fsio::TempOut;
    let pt = data(CS + 50);
    let ct = seal(&pt, b"ad", 2);
    let dir = std::env::temp_dir();
    let dst = dir.join(format!("n3file-stream1-tamper-{}.bin", std::process::id()));
    let _ = std::fs::remove_file(&dst);
    for (name, blob) in [
        ("truncate", ct[..ct.len() - 1].to_vec()),
        ("extend", { let mut v = ct.clone(); v.push(0); v }),
        ("flip", { let mut v = ct.clone(); v[HEADER_LEN + 4] ^= 1; v }),
    ] {
        assert!(!dst.exists() || std::fs::metadata(&dst).map(|m| m.len()).unwrap_or(0) == 0);
        let mut t = TempOut::for_dst(&dst).unwrap();
        let r = {
            let mut w = &mut t.file;
            seg22::open_seek(&seed(0), &mut Cursor::new(&blob), &mut w, b"ad", 2)
        };
        assert!(r.is_err(), "{name} should fail");
        drop(t); // unpublished: wipe + remove
        assert!(!dst.exists(), "{name} left an output file");
    }
}

#[test]
fn stream_reorder_segments_rejected() {
    let pt = data(2 * CS + 10); // three segments
    let ct = seal(&pt, b"ad", 2);
    let stride = CS + TAG_LEN;
    let body_start = HEADER_LEN;
    let body_end = ct.len() - TRAILER_LEN;
    assert!(body_end - body_start > 2 * stride);
    let mut swapped = ct.clone();
    let a = body_start;
    let b = body_start + stride;
    let rec_a = ct[a..a + stride].to_vec();
    let rec_b = ct[b..b + stride].to_vec();
    swapped[a..a + stride].copy_from_slice(&rec_b);
    swapped[b..b + stride].copy_from_slice(&rec_a);
    let mut out = Vec::new();
    let r = seg22::open_seek(&seed(0), &mut Cursor::new(&swapped), &mut out, b"ad", 2);
    assert!(r.is_err());
    assert!(out.is_empty());
}
