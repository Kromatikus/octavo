//! Targeted parity tests for multi-block AVX-512/AVX2 CTR interleaving, L1-tiled fused decrypt,
//! zero-allocation parallel SN6F streaming, and CLI --key-env / --key-file regression coverage.

use octavo_n6::aead::{AeadError, N6Aead};
use octavo_n6::cipher::{Backend, N6Key, BLOCK_LEN};
use octavo_n6::polyval::PolyvalBackend;
use octavo_n6::stream::{N6Stream, DEFAULT_CHUNK_SIZE};
use std::io::Cursor;
#[cfg(target_arch = "x86_64")]
use std::path::PathBuf;
#[cfg(target_arch = "x86_64")]
use std::process::Command;

#[cfg(target_arch = "x86_64")]
fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_octavo-n6")
}

#[cfg(target_arch = "x86_64")]
fn temp_path(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("octavo-n6-turbo-test-{}-{}", std::process::id(), name));
    p
}

#[test]
fn multiblock_core_parity_across_block_counts() {
    let key = [0x3Au8; 32];
    let nonce = [0xC5u8; 16];
    let n6 = N6Key::new(&key, &nonce);

    let counts = [1usize, 2, 3, 4, 5, 7, 8, 9, 17, 65];
    for &count in &counts {
        for &start_idx in &[0u64, 1, 3, 7, 0xFFFF_FFFF_FFFF_FFFD] {
            let mut base = vec![[0u8; BLOCK_LEN]; count];
            for (b, blk) in base.iter_mut().enumerate() {
                for (j, byte) in blk.iter_mut().enumerate() {
                    *byte = (b.wrapping_mul(131).wrapping_add(j * 17).wrapping_add(start_idx as usize) & 0xFF) as u8;
                }
            }

            let mut ref_enc = base.clone();
            n6.encrypt_blocks(&mut ref_enc, start_idx, Backend::Portable);

            for backend in Backend::supported_all() {
                if backend == Backend::Portable {
                    continue;
                }
                let mut got = base.clone();
                n6.encrypt_blocks(&mut got, start_idx, backend);
                assert_eq!(
                    got, ref_enc,
                    "encrypt_blocks mismatch on {} for count={} start_idx={}",
                    backend.name(),
                    count,
                    start_idx
                );
                n6.decrypt_blocks(&mut got, start_idx, backend);
                assert_eq!(
                    got, base,
                    "decrypt_blocks roundtrip mismatch on {} for count={} start_idx={}",
                    backend.name(),
                    count,
                    start_idx
                );
            }
        }
    }
}

#[test]
fn aead_ctr_and_fused_decrypt_parity_all_lengths_and_tails() {
    let key = [0x5Cu8; 32];
    let nonce = [0x19u8; 16];
    let aad = b"turbo-parity-aad-v1";
    let aead = N6Aead::new(&key);

    // Covers 0..65 blocks, odd tails, 4-block AVX-512 boundaries, and 8 KiB L1 tile boundaries.
    let lengths = [
        0usize, 1, 15, 16, 17, 127, 128, 129, 255, 256, 383, 384, 511, 512, 513, 640, 896, 1024,
        1152, 2176, 8191, 8192, 8193, 8320, 16500,
    ];

    for &len in &lengths {
        let pt: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        let ref_blob = aead.seal_with_backend(
            &nonce,
            aad,
            &pt,
            Backend::Portable,
            PolyvalBackend::Portable,
        );

        for cb in Backend::supported_all() {
            for pvb in PolyvalBackend::supported_all() {
                let blob = aead.seal_with_backend(&nonce, aad, &pt, cb, pvb);
                assert_eq!(
                    blob, ref_blob,
                    "SN6C seal mismatch for len={} on {}+{}",
                    len,
                    cb.name(),
                    pvb.name()
                );

                let opened = aead.open_with_backend(aad, &blob, cb, pvb).unwrap();
                assert_eq!(opened, pt);

                // Verify open_detached_into wipes output on auth failure
                if len > 0 {
                    let mut bad_tag = [0u8; 32];
                    bad_tag.copy_from_slice(&blob[21..53]);
                    bad_tag[0] ^= 0x01;
                    let mut out_pt = vec![0xAAu8; len];
                    let err = aead.open_detached_into(
                        &nonce,
                        aad,
                        &bad_tag,
                        &blob[53..],
                        &mut out_pt,
                        cb,
                        pvb,
                    );
                    assert_eq!(err, Err(AeadError::AuthFailed));
                    assert!(
                        out_pt.iter().all(|&b| b == 0),
                        "open_detached_into must wipe out_pt on AuthFailed (len={})",
                        len
                    );
                }
            }
        }
    }
}

#[test]
fn sn6f_parallel_zero_alloc_byte_identical_across_threads() {
    let key = [0x77u8; 32];
    let nonce = [0x22u8; 16];
    let aad = b"sn6f-parallel-parity";
    let st = N6Stream::new(&key);

    for &len in &[0usize, 1, 65_536, 65_537, 524_288 + 777] {
        let pt: Vec<u8> = (0..len).map(|i| ((i * 29 + 7) & 0xFF) as u8).collect();
        let ref_ct = st
            .seal_bytes_with_backend(
                &nonce,
                aad,
                &pt,
                DEFAULT_CHUNK_SIZE,
                Backend::Portable,
                PolyvalBackend::Portable,
            )
            .unwrap();

        for &threads in &[1usize, 4, 8] {
            // Slice path
            let ct_slice = st
                .seal_bytes_parallel(&nonce, aad, &pt, DEFAULT_CHUNK_SIZE, threads)
                .unwrap();
            assert_eq!(ct_slice, ref_ct, "seal_bytes_parallel mismatch len={} t={}", len, threads);
            let dec_slice = st.open_bytes_parallel(aad, &ct_slice, threads).unwrap();
            assert_eq!(dec_slice, pt, "open_bytes_parallel mismatch len={} t={}", len, threads);

            // Streaming Read/Write path
            let mut r = Cursor::new(&pt);
            let mut ct_stream = Vec::new();
            st.encrypt_stream_parallel(&nonce, aad, DEFAULT_CHUNK_SIZE, threads, &mut r, &mut ct_stream)
                .unwrap();
            assert_eq!(ct_stream, ref_ct, "encrypt_stream_parallel mismatch len={} t={}", len, threads);

            let mut cr = Cursor::new(&ct_stream);
            let mut dec_stream = Vec::new();
            st.decrypt_stream_parallel(aad, threads, &mut cr, &mut dec_stream)
                .unwrap();
            assert_eq!(dec_stream, pt, "decrypt_stream_parallel mismatch len={} t={}", len, threads);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn cli_key_env_and_key_file_roundtrip_and_errors() {
    let key_hex = "00112233445566778899aabbccddeeff0123456789abcdef0123456789abcdef";
    let key_raw: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&key_hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    let nonce_hex = "aabbccddeeff00112233445566778899";

    let pt_path = temp_path("pt.bin");
    let ct_hex_path = temp_path("ct_hex.sn6f");
    let ct_env_path = temp_path("ct_env.sn6f");
    let ct_fhex_path = temp_path("ct_fhex.sn6f");
    let ct_fraw_path = temp_path("ct_fraw.sn6f");
    let dec_path = temp_path("dec.bin");
    let kf_hex = temp_path("key_hex.txt");
    let kf_raw = temp_path("key_raw.bin");
    let kf_bad = temp_path("key_bad.txt");
    let wav_env = temp_path("hear_env.wav");
    let wav_file = temp_path("hear_file.wav");

    let payload = b"Octavo N6 key-env and key-file test payload 1234567890!";
    std::fs::write(&pt_path, payload).unwrap();
    std::fs::write(&kf_hex, format!("  {}  \n", key_hex)).unwrap();
    std::fs::write(&kf_raw, &key_raw).unwrap();
    std::fs::write(&kf_bad, "not-a-valid-key").unwrap();

    // 1. Encrypt with --key-hex, --key-env (with whitespace), --key-file (hex), --key-file (raw 32B)
    let st1 = Command::new(bin_path())
        .args(["enc", "--in", pt_path.to_str().unwrap(), "--out", ct_hex_path.to_str().unwrap(), "--key-hex", key_hex, "--nonce-hex", nonce_hex])
        .output().unwrap();
    assert!(st1.status.success(), "enc --key-hex failed: {}", String::from_utf8_lossy(&st1.stderr));

    let st2 = Command::new(bin_path())
        .env("OCTAVO_TEST_KEY", format!("\n {} \n", key_hex))
        .args(["enc", "--in", pt_path.to_str().unwrap(), "--out", ct_env_path.to_str().unwrap(), "--key-env", "OCTAVO_TEST_KEY", "--nonce-hex", nonce_hex])
        .output().unwrap();
    assert!(st2.status.success(), "enc --key-env failed: {}", String::from_utf8_lossy(&st2.stderr));

    let st3 = Command::new(bin_path())
        .args(["enc", "--in", pt_path.to_str().unwrap(), "--out", ct_fhex_path.to_str().unwrap(), "--key-file", kf_hex.to_str().unwrap(), "--nonce-hex", nonce_hex])
        .output().unwrap();
    assert!(st3.status.success(), "enc --key-file (hex) failed: {}", String::from_utf8_lossy(&st3.stderr));

    let st4 = Command::new(bin_path())
        .args(["enc", "--in", pt_path.to_str().unwrap(), "--out", ct_fraw_path.to_str().unwrap(), "--key-file", kf_raw.to_str().unwrap(), "--nonce-hex", nonce_hex])
        .output().unwrap();
    assert!(st4.status.success(), "enc --key-file (raw) failed: {}", String::from_utf8_lossy(&st4.stderr));

    let ct_hex = std::fs::read(&ct_hex_path).unwrap();
    assert_eq!(ct_hex, std::fs::read(&ct_env_path).unwrap());
    assert_eq!(ct_hex, std::fs::read(&ct_fhex_path).unwrap());
    assert_eq!(ct_hex, std::fs::read(&ct_fraw_path).unwrap());

    // 2. Decrypt with --key-env and --key-file (hex & raw)
    for (flag, val, env_pair) in [
        ("--key-env", "OCTAVO_TEST_KEY", Some(("OCTAVO_TEST_KEY", key_hex))),
        ("--key-file", kf_hex.to_str().unwrap(), None),
        ("--key-file", kf_raw.to_str().unwrap(), None),
    ] {
        let mut cmd = Command::new(bin_path());
        if let Some((k, v)) = env_pair {
            cmd.env(k, v);
        }
        let out = cmd
            .args(["dec", "--in", ct_hex_path.to_str().unwrap(), "--out", dec_path.to_str().unwrap(), flag, val])
            .output().unwrap();
        assert!(out.status.success(), "dec {} failed: {}", flag, String::from_utf8_lossy(&out.stderr));
        assert_eq!(std::fs::read(&dec_path).unwrap(), payload);
    }

    // 3. hear works with --key-env and --key-file and produces identical WAV
    let h1 = Command::new(bin_path())
        .env("OCTAVO_TEST_KEY", key_hex)
        .args(["hear", "--out", wav_env.to_str().unwrap(), "--key-env", "OCTAVO_TEST_KEY", "--nonce-hex", nonce_hex])
        .output().unwrap();
    assert!(h1.status.success(), "hear --key-env failed: {}", String::from_utf8_lossy(&h1.stderr));

    let h2 = Command::new(bin_path())
        .args(["hear", "--out", wav_file.to_str().unwrap(), "--key-file", kf_raw.to_str().unwrap(), "--nonce-hex", nonce_hex])
        .output().unwrap();
    assert!(h2.status.success(), "hear --key-file failed: {}", String::from_utf8_lossy(&h2.stderr));
    assert_eq!(std::fs::read(&wav_env).unwrap(), std::fs::read(&wav_file).unwrap());

    // 4. Error cases: missing env, invalid env hex, missing file, bad file, conflicting flags
    let e_miss_env = Command::new(bin_path())
        .env_remove("OCTAVO_MISSING_KEY_VAR")
        .args(["enc", "--in", pt_path.to_str().unwrap(), "--out", dec_path.to_str().unwrap(), "--key-env", "OCTAVO_MISSING_KEY_VAR"])
        .output().unwrap();
    assert!(!e_miss_env.status.success());

    let e_bad_env = Command::new(bin_path())
        .env("OCTAVO_BAD_KEY", "zzzz")
        .args(["enc", "--in", pt_path.to_str().unwrap(), "--out", dec_path.to_str().unwrap(), "--key-env", "OCTAVO_BAD_KEY"])
        .output().unwrap();
    assert!(!e_bad_env.status.success());

    let e_miss_file = Command::new(bin_path())
        .args(["enc", "--in", pt_path.to_str().unwrap(), "--out", dec_path.to_str().unwrap(), "--key-file", "/nonexistent/octavo_key.bin"])
        .output().unwrap();
    assert!(!e_miss_file.status.success());

    let e_bad_file = Command::new(bin_path())
        .args(["enc", "--in", pt_path.to_str().unwrap(), "--out", dec_path.to_str().unwrap(), "--key-file", kf_bad.to_str().unwrap()])
        .output().unwrap();
    assert!(!e_bad_file.status.success());

    let e_conflict1 = Command::new(bin_path())
        .env("OCTAVO_TEST_KEY", key_hex)
        .args(["enc", "--in", pt_path.to_str().unwrap(), "--out", dec_path.to_str().unwrap(), "--key-hex", key_hex, "--key-env", "OCTAVO_TEST_KEY"])
        .output().unwrap();
    assert!(!e_conflict1.status.success());

    let e_conflict2 = Command::new(bin_path())
        .args(["enc", "--in", pt_path.to_str().unwrap(), "--out", dec_path.to_str().unwrap(), "--key-file", kf_raw.to_str().unwrap(), "--passphrase", "secret"])
        .output().unwrap();
    assert!(!e_conflict2.status.success());

    for p in [&pt_path, &ct_hex_path, &ct_env_path, &ct_fhex_path, &ct_fraw_path, &dec_path, &kf_hex, &kf_raw, &kf_bad, &wav_env, &wav_file] {
        let _ = std::fs::remove_file(p);
    }
}
