//! Tests for Octavo N6 v2 upgrades:
//! - Multi-threaded SN6F streaming (threads = 1, 4, 8) byte-identity and tamper rejection
//! - Built-in `octavo-n6 hear --sid` WAV synthesis

use octavo_n6::cipher::{N6Key, KEY_LEN, NONCE_LEN};
use octavo_n6::hear::render_sid_wav;
use octavo_n6::stream::{N6Stream, StreamError, HEADER_LEN};

#[test]
fn parallel_sn6f_byte_identical_across_threads_and_sizes() {
    let key = [0x3Au8; KEY_LEN];
    let nonce = [0x7Bu8; NONCE_LEN];
    let aad = b"parallel-stream-aad-v2";
    let st = N6Stream::new(&key);

    let sizes = [0usize, 1, 1023, 1024, 1025, 2048, 4096, 65_536, 200_000, 500_000];
    let chunk_size = 4096usize;

    for &sz in &sizes {
        let pt: Vec<u8> = (0..sz).map(|i| ((i * 29 + 13) & 0xFF) as u8).collect();
        let ct1 = st.seal_bytes_parallel(&nonce, aad, &pt, chunk_size, 1).unwrap();
        let ct4 = st.seal_bytes_parallel(&nonce, aad, &pt, chunk_size, 4).unwrap();
        let ct8 = st.seal_bytes_parallel(&nonce, aad, &pt, chunk_size, 8).unwrap();

        assert_eq!(ct1, ct4, "threads=4 ciphertext differs from threads=1 for size {}", sz);
        assert_eq!(ct1, ct8, "threads=8 ciphertext differs from threads=1 for size {}", sz);

        assert_eq!(st.open_bytes_parallel(aad, &ct1, 1).unwrap(), pt);
        assert_eq!(st.open_bytes_parallel(aad, &ct1, 4).unwrap(), pt);
        assert_eq!(st.open_bytes_parallel(aad, &ct1, 8).unwrap(), pt);
    }
}

#[test]
fn parallel_sn6f_tamper_rejection_matches_single_thread() {
    let key = [0x91u8; KEY_LEN];
    let wrong_key = [0x92u8; KEY_LEN];
    let nonce = [0x44u8; NONCE_LEN];
    let aad = b"parallel-tamper-aad";
    let st = N6Stream::new(&key);
    let st_wrong = N6Stream::new(&wrong_key);

    // 10 chunks of 1024 bytes + partial final chunk (spans multiple waves even at 4 threads)
    let pt: Vec<u8> = (0..10_500).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let blob = st.seal_bytes_parallel(&nonce, aad, &pt, 1024, 4).unwrap();

    for &t in &[1usize, 4, 8] {
        // Wrong key
        assert!(matches!(st_wrong.open_bytes_parallel(aad, &blob, t), Err(StreamError::AuthFailed)));
        // Wrong AAD
        assert!(matches!(st.open_bytes_parallel(b"wrong-aad", &blob, t), Err(StreamError::AuthFailed)));

        // Flip 1 bit in header nonce
        let mut bad_hdr = blob.clone();
        bad_hdr[10] ^= 0x01;
        assert!(matches!(st.open_bytes_parallel(aad, &bad_hdr, t), Err(StreamError::AuthFailed)));

        // Flip 1 bit in first chunk ciphertext
        let mut bad_c0 = blob.clone();
        bad_c0[HEADER_LEN + 5 + 32 + 10] ^= 0x80;
        assert!(matches!(st.open_bytes_parallel(aad, &bad_c0, t), Err(StreamError::AuthFailed)));

        // Flip 1 bit in last byte (final chunk)
        let mut bad_last = blob.clone();
        *bad_last.last_mut().unwrap() ^= 0x01;
        assert!(matches!(st.open_bytes_parallel(aad, &bad_last, t), Err(StreamError::AuthFailed)));

        // Truncated stream
        let trunc = &blob[..blob.len() - 10];
        assert!(matches!(st.open_bytes_parallel(aad, trunc, t), Err(StreamError::Truncated)));

        // Truncated after chunk 0 (no final chunk)
        let chunk0_len = 5 + 32 + 1024;
        let trunc_c0 = &blob[..HEADER_LEN + chunk0_len];
        assert!(matches!(st.open_bytes_parallel(aad, trunc_c0, t), Err(StreamError::Truncated)));

        // Trailing garbage byte
        let mut trailing = blob.clone();
        trailing.push(0x00);
        assert!(matches!(st.open_bytes_parallel(aad, &trailing, t), Err(StreamError::TrailingData)));

        // Reorder chunks 0 and 1
        let mut reordered = blob.clone();
        let c0_start = HEADER_LEN;
        let c1_start = HEADER_LEN + chunk0_len;
        let c0 = blob[c0_start..c1_start].to_vec();
        let c1 = blob[c1_start..c1_start + chunk0_len].to_vec();
        reordered[c0_start..c1_start].copy_from_slice(&c1);
        reordered[c1_start..c1_start + chunk0_len].copy_from_slice(&c0);
        assert!(matches!(st.open_bytes_parallel(aad, &reordered, t), Err(StreamError::AuthFailed)));

        // Duplicate chunk 0 into chunk 1
        let mut dup = blob.clone();
        dup[c1_start..c1_start + chunk0_len].copy_from_slice(&c0);
        assert!(matches!(st.open_bytes_parallel(aad, &dup, t), Err(StreamError::AuthFailed)));
    }
}

#[test]
fn hear_sid_wav_valid_clean_fade_and_deterministic() {
    let mut key = [0u8; KEY_LEN];
    key[0] = 0x65;
    key[1] = 0x81;
    let nonce = [0x65u8; NONCE_LEN];
    let n6 = N6Key::new(&key, &nonce);

    let tmp1 = std::env::temp_dir().join(format!("octavo_n6_sid_t1_{}.wav", std::process::id()));
    let tmp2 = std::env::temp_dir().join(format!("octavo_n6_sid_t2_{}.wav", std::process::id()));
    let p1 = tmp1.to_str().unwrap();
    let p2 = tmp2.to_str().unwrap();

    let rep1 = render_sid_wav(&n6, p1).unwrap();
    let rep2 = render_sid_wav(&n6, p2).unwrap();

    let bytes1 = std::fs::read(&tmp1).unwrap();
    let bytes2 = std::fs::read(&tmp2).unwrap();
    let _ = std::fs::remove_file(&tmp1);
    let _ = std::fs::remove_file(&tmp2);

    assert_eq!(bytes1, bytes2, "SID rendering must be deterministic for the same key/nonce");
    assert_eq!(bytes1.len(), rep1.wav_bytes);
    assert_eq!(&bytes1[0..4], b"RIFF");
    assert_eq!(&bytes1[8..12], b"WAVE");
    assert_eq!(u16::from_le_bytes([bytes1[22], bytes1[23]]), 1, "mono");
    assert_eq!(u32::from_le_bytes([bytes1[24], bytes1[25], bytes1[26], bytes1[27]]), 44_100);
    assert_eq!(u16::from_le_bytes([bytes1[34], bytes1[35]]), 16, "16-bit PCM");
    assert!((rep1.duration_secs - 29.5).abs() < 0.1, "expected ~29.5s, got {}", rep1.duration_secs);
    assert_eq!(rep1.first_sample, 0, "first sample must be 0");
    assert_eq!(rep1.last_sample, 0, "last sample must be 0");
    assert!(rep1.peak >= 24_900 && rep1.peak <= 25_050, "expected peak ~25000, got {}", rep1.peak);
    assert!(rep1.lead_notes > 80, "expected rich lead melody, got {} notes", rep1.lead_notes);
    assert_eq!(rep1.prog.len(), 16);

    // Check 0 clipping across every PCM sample
    let pcm_bytes = &bytes1[44..];
    assert_eq!(pcm_bytes.len(), rep1.samples * 2);
    let mut clipped = 0usize;
    for chunk in pcm_bytes.chunks_exact(2) {
        let s = i16::from_le_bytes([chunk[0], chunk[1]]);
        if s == i16::MAX || s == i16::MIN {
            clipped += 1;
        }
    }
    assert_eq!(clipped, 0, "expected 0 clipped samples");
    let _ = rep2;
}
