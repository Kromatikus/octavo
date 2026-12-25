//! Frozen KATs, adversarial tamper tests, cross-backend parity tests, and hear WAV test
//! for Octavo N6 (core, POLYVAL, SN6C AEAD, SN6F streaming).

use octavo_n6::aead::{self, AeadError, N6Aead};
use octavo_n6::cipher::{Backend, N6Key, BLOCK_LEN, KEY_LEN, NONCE_LEN};
use octavo_n6::hear::render_fluid_wav;
use octavo_n6::polyval::{polyval_parts_with_backend, Polyval, PolyvalBackend};
use octavo_n6::sha256::sha256;
use octavo_n6::stream::{self, N6Stream, StreamError, HEADER_LEN};
use std::io::Cursor;

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

fn kat_key_nonce() -> ([u8; KEY_LEN], [u8; NONCE_LEN]) {
    let mut key = [0u8; KEY_LEN];
    for (i, b) in key.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut nonce = [0u8; NONCE_LEN];
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = 0xA0 + i as u8;
    }
    (key, nonce)
}

#[test]
fn frozen_kat_core() {
    let (key, nonce) = kat_key_nonce();
    let n6 = N6Key::new(&key, &nonce);
    let mut pt = [0u8; BLOCK_LEN];
    for (i, b) in pt.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(3);
    }

    for cb in Backend::supported_all() {
        let mut blk0 = pt;
        let mut blk42 = pt;
        n6.encrypt_blocks(std::slice::from_mut(&mut blk0), 0, cb);
        n6.encrypt_blocks(std::slice::from_mut(&mut blk42), 42, cb);

        assert_eq!(
            hex(&sha256(&blk0)),
            "d36be44d51e30ae93d0ee48257b4e7cde7288a5aaebae6489d8b9845eea45843",
            "core blk0 SHA-256 mismatch on {:?}", cb
        );
        assert_eq!(hex(&blk0[..16]), "184febdae6f6b26752c48e44be9e2b12");
        assert_eq!(
            hex(&sha256(&blk42)),
            "97566c82fa291ef800b34abbc7627b4995130c940503b9d0c6993e61193e7877",
            "core blk42 SHA-256 mismatch on {:?}", cb
        );
        assert_eq!(hex(&blk42[..16]), "606a04b3e0246c9f287d0ffd4a5f12d9");

        n6.decrypt_blocks(std::slice::from_mut(&mut blk0), 0, cb);
        n6.decrypt_blocks(std::slice::from_mut(&mut blk42), 42, cb);
        assert_eq!(blk0, pt);
        assert_eq!(blk42, pt);
    }
}

#[test]
fn frozen_kat_polyval_rfc8452() {
    let h = [
        0x25, 0x62, 0x93, 0x47, 0x58, 0x92, 0x42, 0x76, 0x1d, 0x31, 0xf8, 0x26, 0xba, 0x4b, 0x75, 0x7b,
    ];
    let x1 = [
        0x4f, 0x4f, 0x95, 0x66, 0x8c, 0x83, 0xdf, 0xb6, 0x40, 0x17, 0x62, 0xbb, 0x2d, 0x01, 0xa2, 0x62,
    ];
    let x2 = [
        0xd1, 0xa2, 0x4d, 0xdd, 0x27, 0x21, 0xd0, 0x06, 0xbb, 0xe4, 0x5f, 0x20, 0xd3, 0xc9, 0xf3, 0x62,
    ];
    let expected = "f7a3b47b846119fae5b7866cf5e5b77e";

    for pv in PolyvalBackend::ALL {
        let got = polyval_parts_with_backend(pv, &h, &[&x1, &x2]);
        assert_eq!(hex(&got), expected, "RFC 8452 POLYVAL KAT mismatch on {:?}", pv);

        let mut st = Polyval::new_with_backend(&h, pv);
        st.update_block(&x1);
        st.update_block(&x2);
        assert_eq!(hex(&st.finalize()), expected);
    }
}

#[test]
fn frozen_kat_aead_sn6c() {
    let (key, nonce) = kat_key_nonce();
    let aead = N6Aead::new(&key);

    let mut pt300 = [0u8; 300];
    for (i, b) in pt300.iter_mut().enumerate() {
        *b = ((i * 17 + 5) & 0xFF) as u8;
    }

    for cb in Backend::supported_all() {
        for pvb in PolyvalBackend::supported_all() {
            // Empty plaintext, empty AAD
            let c_empty = aead.seal_with_backend(&nonce, b"", b"", cb, pvb);
            assert_eq!(c_empty.len(), 53);
            assert_eq!(
                hex(&c_empty),
                "534e364301a0a1a2a3a4a5a6a7a8a9aaabacadaeafb7ba81dd35f2e2cedc4f65de218551100b4455210262670bd7b25a7464214311"
            );
            assert_eq!(aead.open_with_backend(b"", &c_empty, cb, pvb).unwrap(), b"");

            // Short plaintext
            let c_short = aead.seal_with_backend(&nonce, b"", b"Octavo N6 POLYVAL-SIV", cb, pvb);
            assert_eq!(c_short.len(), 74);
            assert_eq!(
                hex(&c_short),
                "534e364301a0a1a2a3a4a5a6a7a8a9aaabacadaeaf846e514694d15e0c17c6d9890df33048edec5645e7317b3826aa3b1bc6667aa7ae05c40de0ffd4107a17adec002e04b03768dfe374"
            );
            assert_eq!(
                aead.open_with_backend(b"", &c_short, cb, pvb).unwrap(),
                b"Octavo N6 POLYVAL-SIV"
            );

            // Multi-block plaintext with AAD
            let c_multi = aead.seal_with_backend(&nonce, b"header-aad-v1", &pt300, cb, pvb);
            assert_eq!(c_multi.len(), 353);
            assert_eq!(
                hex(&sha256(&c_multi)),
                "83a433a1932f611830a0567daacd661c89998948b33462fdf087f6c87f4b7244"
            );
            assert_eq!(
                hex(&c_multi[21..53]),
                "71ad5e8df91eb191f4f795036b5d539ede32880685b107ef4982a11a6cb4e782"
            );
            assert_eq!(
                aead.open_with_backend(b"header-aad-v1", &c_multi, cb, pvb).unwrap(),
                &pt300[..]
            );
        }
    }

    // Nonce-reuse determinism & SIV misuse resistance
    let a1 = aead.seal(&nonce, b"aad", b"message one");
    let a2 = aead.seal(&nonce, b"aad", b"message one");
    let b1 = aead.seal(&nonce, b"aad", b"message two");
    assert_eq!(a1, a2, "SIV must be deterministic for identical (nonce, aad, pt)");
    assert_ne!(&a1[21..53], &b1[21..53], "different messages under same nonce must produce distinct SIV tags");
    assert_ne!(&a1[53..], &b1[53..], "different messages under same nonce must not share keystream");
}

/// Frozen multi-batch SN6C AEAD KAT (mutation-gap closure for CTR block indexing).
///
/// 10,000-byte payload = 79 x 128-byte blocks (last block partial: 10,000 - 78*128 = 16 bytes),
/// which crosses the CTR `BATCH = 64` boundary, so the second keystream batch runs with
/// `blk_idx = 64 != 0`. Any change that freezes the CTR batch index (e.g. `blk_idx -> 0`)
/// alters blocks 64..78 and breaks this frozen digest.
#[test]
fn frozen_kat_aead_sn6c_multibatch_10000() {
    const PT_LEN: usize = 10_000;
    const BLOCKS: usize = (PT_LEN + BLOCK_LEN - 1) / BLOCK_LEN;
    assert_eq!(BLOCKS, 79, "10,000 bytes must span 79 blocks");
    assert!(BLOCKS > 64, "payload must cross the CTR BATCH = 64 boundary");

    let (key, nonce) = kat_key_nonce();
    let aead = N6Aead::new(&key);
    let aad = b"multibatch-aad-v1";

    let mut pt = vec![0u8; PT_LEN];
    for (i, b) in pt.iter_mut().enumerate() {
        *b = ((i * 31 + 7) & 0xFF) as u8;
    }

    let mut reference: Option<Vec<u8>> = None;
    let mut checked = 0usize;
    for cb in Backend::supported_all() {
        for pvb in PolyvalBackend::supported_all() {
            let ct = aead.seal_with_backend(&nonce, aad, &pt, cb, pvb);
            assert_eq!(ct.len(), 53 + PT_LEN);
            assert_eq!(&ct[0..4], b"SN6C");
            assert_eq!(
                hex(&sha256(&ct)),
                "0fbb928e9f4f35e6bdd0c3f0c3ab9f171a271983e0169648266bff8843db7c82",
                "multi-batch SN6C KAT SHA-256 mismatch on {:?}/{:?}",
                cb,
                pvb
            );
            assert_eq!(
                aead.open_with_backend(aad, &ct, cb, pvb).unwrap(),
                pt,
                "multi-batch SN6C round-trip failed on {:?}/{:?}",
                cb,
                pvb
            );
            assert!(aead.open_with_backend(b"multibatch-aad-v2", &ct, cb, pvb).is_err());

            match &reference {
                None => reference = Some(ct),
                Some(r) => assert_eq!(&ct, r, "multi-batch SN6C output differs across backends"),
            }
            checked += 1;
        }
    }
    assert!(checked >= 1);
}

#[test]
fn frozen_kat_stream_sn6f() {
    let (key, nonce) = kat_key_nonce();
    let st = N6Stream::new(&key);
    let pt500: Vec<u8> = (0..500).map(|i| ((i * 13 + 3) & 0xFF) as u8).collect();
    let pt2048: Vec<u8> = (0..2048).map(|i| ((i * 19 + 7) & 0xFF) as u8).collect();
    let pt2500: Vec<u8> = (0..2500).map(|i| ((i * 23 + 11) & 0xFF) as u8).collect();

    for cb in Backend::supported_all() {
        for pvb in PolyvalBackend::supported_all() {
            let s_empty = st.seal_bytes_with_backend(&nonce, b"stream-aad", b"", 1024, cb, pvb).unwrap();
            assert_eq!(s_empty.len(), 62);
            assert_eq!(
                hex(&s_empty),
                "534e36460100040000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf01000000001ae84a5dc1235384c7810d59bebe30aef1e5002972f10fda99ec4fded0069eb7"
            );
            assert_eq!(st.open_bytes_with_backend(b"stream-aad", &s_empty, cb, pvb).unwrap(), b"");

            let s_single = st.seal_bytes_with_backend(&nonce, b"stream-aad", &pt500, 1024, cb, pvb).unwrap();
            assert_eq!(s_single.len(), 562);
            assert_eq!(hex(&sha256(&s_single)), "0206270e44d3373d17996fbcaefe3a5a78c33da3056269cf9429ea5d630214cb");
            assert_eq!(st.open_bytes_with_backend(b"stream-aad", &s_single, cb, pvb).unwrap(), pt500);

            let s_exact = st.seal_bytes_with_backend(&nonce, b"stream-aad", &pt2048, 1024, cb, pvb).unwrap();
            assert_eq!(s_exact.len(), 2147);
            assert_eq!(hex(&sha256(&s_exact)), "43f202a3dac66f7ca8caaf5a0143560633d0beb20d4d28aa3f099a7d4f8fecaa");
            assert_eq!(st.open_bytes_with_backend(b"stream-aad", &s_exact, cb, pvb).unwrap(), pt2048);

            let s_multi = st.seal_bytes_with_backend(&nonce, b"stream-aad", &pt2500, 1024, cb, pvb).unwrap();
            assert_eq!(s_multi.len(), 2636);
            assert_eq!(hex(&sha256(&s_multi)), "1df2d8436241fc3c88c9ec97566b837229017e7000529d63f50a3f98a33e8fcb");
            assert_eq!(st.open_bytes_with_backend(b"stream-aad", &s_multi, cb, pvb).unwrap(), pt2500);
        }
    }
}

#[test]
fn tamper_aead_sn6c_exhaustive() {
    let (key, nonce) = kat_key_nonce();
    let aead = N6Aead::new(&key);
    let pt = b"Confidential Octavo N6 payload spanning enough bytes to test every field thoroughly.";
    let aad = b"associated-metadata-v1";
    let blob = aead.seal(&nonce, aad, pt);

    // 1. Flip 1 bit in every single byte of the blob (magic, version, nonce, tag, ciphertext)
    for byte_idx in 0..blob.len() {
        let mut bad = blob.clone();
        bad[byte_idx] ^= 0x01;
        let err = aead.open(aad, &bad).unwrap_err();
        if byte_idx < 5 {
            assert_eq!(err, AeadError::BadFormat);
        } else {
            assert_eq!(err, AeadError::AuthFailed);
        }
    }

    // 2. Flip 1 bit in AAD
    let mut bad_aad = aad.to_vec();
    bad_aad[0] ^= 0x80;
    assert_eq!(aead.open(&bad_aad, &blob).unwrap_err(), AeadError::AuthFailed);
    assert_eq!(aead.open(b"", &blob).unwrap_err(), AeadError::AuthFailed);

    // 3. Truncate blob
    assert_eq!(aead.open(aad, &blob[..blob.len() - 1]).unwrap_err(), AeadError::AuthFailed);
    assert_eq!(aead.open(aad, &blob[..aead::OVERHEAD - 1]).unwrap_err(), AeadError::BadFormat);

    // 4. Append 1 byte
    let mut ext = blob.clone();
    ext.push(0x00);
    assert_eq!(aead.open(aad, &ext).unwrap_err(), AeadError::AuthFailed);

    // 5. Wrong key
    let mut wrong_key = key;
    wrong_key[31] ^= 0x01;
    let aead2 = N6Aead::new(&wrong_key);
    assert_eq!(aead2.open(aad, &blob).unwrap_err(), AeadError::AuthFailed);
}

#[test]
fn tamper_stream_sn6f_exhaustive() {
    let (key, nonce) = kat_key_nonce();
    let st = N6Stream::new(&key);
    let aad = b"stream-tamper-aad";
    let chunk_size = 1024usize;
    let pt: Vec<u8> = (0..2500).map(|i| ((i * 41 + 9) & 0xFF) as u8).collect(); // 3 chunks: 1024, 1024, 452
    let blob = st.seal_bytes(&nonce, aad, &pt, chunk_size).unwrap();

    // Chunk framing offsets:
    // header: 0..25
    // chunk 0: 25 .. 25 + 5 + 32 + 1024 = 1086
    // chunk 1: 1086 .. 1086 + 5 + 32 + 1024 = 2147
    // chunk 2: 2147 .. 2147 + 5 + 32 + 452 = 2636
    let c0_start = HEADER_LEN;
    let c1_start = c0_start + 5 + 32 + 1024;
    let c2_start = c1_start + 5 + 32 + 1024;
    assert_eq!(blob.len(), c2_start + 5 + 32 + 452);

    // 1. Flip 1 bit in magic, version, chunk_size, nonce
    for idx in [0usize, 3, 4, 5, 8, 9, 24] {
        let mut bad = blob.clone();
        bad[idx] ^= 0x01;
        assert!(st.open_bytes(aad, &bad).is_err(), "header byte {} tamper must fail", idx);
    }

    // 2. Flip 1 bit in AAD
    assert!(matches!(st.open_bytes(b"stream-tamper-aae", &blob), Err(StreamError::AuthFailed)));

    // 3. Flip 1 bit in chunk 0 flags, ct_len, tag, ciphertext
    for idx in [c0_start, c0_start + 1, c0_start + 5, c0_start + 36, c0_start + 37, c0_start + 500] {
        let mut bad = blob.clone();
        bad[idx] ^= 0x01;
        assert!(st.open_bytes(aad, &bad).is_err(), "chunk0 byte {} tamper must fail", idx);
    }

    // 4. Flip 1 bit in final chunk flags (final -> intermediate), tag, ciphertext
    for idx in [c2_start, c2_start + 5, c2_start + 37, blob.len() - 1] {
        let mut bad = blob.clone();
        bad[idx] ^= 0x01;
        assert!(st.open_bytes(aad, &bad).is_err(), "final chunk byte {} tamper must fail", idx);
    }

    // 5. Truncation: mid-header, after chunk 0 (before final), mid-chunk 2
    assert!(matches!(st.open_bytes(aad, &blob[..10]), Err(StreamError::BadFormat(_))));
    assert!(matches!(st.open_bytes(aad, &blob[..c1_start]), Err(StreamError::Truncated)));
    assert!(matches!(st.open_bytes(aad, &blob[..c2_start + 10]), Err(StreamError::Truncated)));

    // 6. Extension: 1 trailing byte after final chunk
    let mut ext = blob.clone();
    ext.push(0x42);
    assert!(matches!(st.open_bytes(aad, &ext), Err(StreamError::TrailingData)));

    // 7. Reorder chunks: swap chunk 0 and chunk 1
    let mut reordered = Vec::with_capacity(blob.len());
    reordered.extend_from_slice(&blob[..c0_start]);
    reordered.extend_from_slice(&blob[c1_start..c2_start]);
    reordered.extend_from_slice(&blob[c0_start..c1_start]);
    reordered.extend_from_slice(&blob[c2_start..]);
    assert!(matches!(st.open_bytes(aad, &reordered), Err(StreamError::AuthFailed)));

    // 8. Duplicate chunk 0 in place of chunk 1
    let mut dup = Vec::with_capacity(blob.len());
    dup.extend_from_slice(&blob[..c1_start]);
    dup.extend_from_slice(&blob[c0_start..c1_start]);
    dup.extend_from_slice(&blob[c2_start..]);
    assert!(matches!(st.open_bytes(aad, &dup), Err(StreamError::AuthFailed)));

    // 9. Wrong key
    let mut wrong_key = key;
    wrong_key[0] ^= 0x80;
    let st2 = N6Stream::new(&wrong_key);
    assert!(matches!(st2.open_bytes(aad, &blob), Err(StreamError::AuthFailed)));

    // 10. Verify SN6C and SN6F domain separation (SN6C blob rejected by SN6F and vice versa)
    let aead = N6Aead::new(&key);
    let aead_blob = aead.seal(&nonce, aad, &pt);
    assert!(matches!(st.open_bytes(aad, &aead_blob), Err(StreamError::BadFormat(_))));
    assert_eq!(aead.open(aad, &blob).unwrap_err(), AeadError::BadFormat);

    // 11. Verify decrypt_stream does not emit tampered chunk 0 bytes
    let mut bad_c0 = blob.clone();
    bad_c0[c0_start + 50] ^= 0xFF;
    let mut out = Vec::new();
    let res = st.decrypt_stream(aad, &mut Cursor::new(&bad_c0), &mut out);
    assert!(matches!(res, Err(StreamError::AuthFailed)));
    assert!(out.is_empty(), "tampered chunk must not leak plaintext to writer");

    // 12. Verify stream magic constant is SN6F
    assert_eq!(&blob[0..4], stream::MAGIC);
}

#[test]
fn hear_wav_valid_and_clean_fade() {
    let (key, nonce) = kat_key_nonce();
    let n6 = N6Key::new(&key, &nonce);
    let tmp = std::env::temp_dir().join("octavo_n6_test_hear.wav");
    let tmp_str = tmp.to_str().unwrap();
    let (bytes, first, last) = render_fluid_wav(&n6, tmp_str).unwrap();
    assert!(bytes > 44);
    assert_eq!(first, 0, "WAV must start at 0 amplitude");
    assert_eq!(last, 0, "WAV must fade cleanly to 0 amplitude");

    let raw = std::fs::read(&tmp).unwrap();
    assert_eq!(raw.len(), bytes);
    assert_eq!(&raw[0..4], b"RIFF");
    assert_eq!(&raw[8..16], b"WAVEfmt ");
    assert_eq!(&raw[36..40], b"data");
    let _ = std::fs::remove_file(&tmp);
}
