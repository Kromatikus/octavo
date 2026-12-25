//! Regression tests for all 7 audit findings in Octavo N6 AEAD/Stream/CLI.

use octavo_n6::aead::N6Aead;
use octavo_n6::scrypt::{self, ScryptError, Sn6pHeader, SN6P_HEADER_LEN, SN6P_MAGIC};
use octavo_n6::stream::N6Stream;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[test]
fn rfc7914_scrypt_official_kats() {
    let mut dk1 = [0u8; 64];
    scrypt::scrypt(b"", b"", 4, 1, 1, &mut dk1).unwrap();
    assert_eq!(
        to_hex(&dk1),
        "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
    );

    let mut dk2 = [0u8; 64];
    scrypt::scrypt(b"password", b"NaCl", 10, 8, 16, &mut dk2).unwrap();
    assert_eq!(
        to_hex(&dk2),
        "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
    );

    let mut dk3 = [0u8; 64];
    scrypt::scrypt(b"pleaseletmein", b"SodiumChloride", 14, 8, 1, &mut dk3).unwrap();
    assert_eq!(
        to_hex(&dk3),
        "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"
    );
}

#[test]
fn sn6p_envelope_roundtrip_and_tamper_rejection() {
    let pass = b"correct-horse-battery-staple";
    let user_aad = b"user-aad";
    let msg = b"Octavo N6 SN6P envelope test payload spanning multiple blocks 0123456789abcdef";

    // Use small N=16 for fast unit test (CLI default N=32768 is tested in CLI tests)
    let hdr1 = Sn6pHeader { log2_n: 4, r: 1, p: 1, salt: [0x11; 16] };
    let hdr2 = Sn6pHeader { log2_n: 4, r: 1, p: 1, salt: [0x22; 16] };
    let h1_bytes = hdr1.encode();
    let h2_bytes = hdr2.encode();
    assert_eq!(&h1_bytes[0..4], SN6P_MAGIC);
    assert_eq!(Sn6pHeader::decode(&h1_bytes).unwrap(), hdr1);

    let k1 = hdr1.derive_key(pass).unwrap();
    let k2 = hdr2.derive_key(pass).unwrap();
    assert_ne!(k1, k2, "different salts must derive different keys");

    let bound1 = Sn6pHeader::bind_aad(&h1_bytes, user_aad);
    let nonce = [0xAA; 16];

    // SN6P + SN6C round-trip
    let aead = N6Aead::new(&k1);
    let ct_c = aead.seal(&nonce, &bound1, msg);
    assert_eq!(aead.open(&bound1, &ct_c).unwrap(), msg);

    // Tampering with any byte in SN6P header breaks AAD binding
    for byte_idx in 0..SN6P_HEADER_LEN {
        let mut tampered_hdr = h1_bytes;
        tampered_hdr[byte_idx] ^= 0x01;
        let tampered_aad = Sn6pHeader::bind_aad(&tampered_hdr, user_aad);
        assert!(
            aead.open(&tampered_aad, &ct_c).is_err(),
            "tampered SN6P header byte {} must fail auth",
            byte_idx
        );
    }

    // SN6P + SN6F round-trip
    let stream = N6Stream::new(&k1);
    let ct_f = stream.seal_bytes(&nonce, &bound1, msg, 4096).unwrap();
    assert_eq!(stream.open_bytes(&bound1, &ct_f).unwrap(), msg);
    assert!(stream.open_bytes(&Sn6pHeader::bind_aad(&h2_bytes, user_aad), &ct_f).is_err());

    // Malicious header params rejected cleanly before allocation
    let mut bad_n = h1_bytes;
    bad_n[5] = 28;
    assert!(Sn6pHeader::decode(&bad_n).is_err());

    let mut bad_r = h1_bytes;
    bad_r[6..10].copy_from_slice(&999_999u32.to_le_bytes());
    assert!(Sn6pHeader::decode(&bad_r).is_err());

    let mut bad_p = h1_bytes;
    bad_p[10..14].copy_from_slice(&999_999u32.to_le_bytes());
    assert!(Sn6pHeader::decode(&bad_p).is_err());

    let mut bad_mem = h1_bytes;
    bad_mem[5] = 20;
    bad_mem[6..10].copy_from_slice(&64u32.to_le_bytes());
    assert_eq!(Sn6pHeader::decode(&bad_mem), Err(ScryptError::MemoryLimitExceeded));
}

/// Exact boundary test for `MAX_SN6P_LOG2_N = 20` (mutation-gap closure).
///
/// Header validation only (`Sn6pHeader::decode`) — no scrypt derivation is run, so this
/// stays fast and allocates nothing.
#[test]
fn sn6p_header_exact_log2_n_boundary() {
    use octavo_n6::scrypt::MAX_SN6P_LOG2_N;

    assert_eq!(MAX_SN6P_LOG2_N, 20, "SN6P log2_n cap must be exactly 20");

    let base = Sn6pHeader { log2_n: 4, r: 1, p: 1, salt: [0x33; 16] }.encode();

    // log2_n = 20, r = 1, p = 1: 128 * 2^20 * 1 + 128 = 128 MiB + 128 B <= 256 MiB cap -> accepted.
    let mut ok20 = base;
    ok20[5] = 20;
    let decoded = Sn6pHeader::decode(&ok20).expect("log2_n = 20, r = 1, p = 1 must pass header validation");
    assert_eq!(decoded, Sn6pHeader { log2_n: 20, r: 1, p: 1, salt: [0x33; 16] });
    assert_eq!(decoded.encode(), ok20);
    assert_eq!(
        scrypt::validate_params(20, 1, 1, scrypt::MAX_SCRYPT_MEM_BYTES).unwrap(),
        128 * (1 << 20) + 128
    );

    // log2_n = 21, r = 1, p = 1: must be rejected by the SN6P log2_n cap itself
    // (exact error, so raising the cap cannot hide behind the memory-limit check).
    let mut bad21 = base;
    bad21[5] = 21;
    assert_eq!(
        Sn6pHeader::decode(&bad21),
        Err(ScryptError::InvalidParams("SN6P log2_n out of safe range (1..=20)")),
        "log2_n = 21 must be rejected by the SN6P log2_n cap before allocation"
    );

    // Every value above the cap (22..=255) is rejected too.
    for n in 22..=255u8 {
        let mut bad = base;
        bad[5] = n;
        assert!(Sn6pHeader::decode(&bad).is_err(), "log2_n = {} must be rejected", n);
    }

    // log2_n = 0 is rejected.
    let mut zero = base;
    zero[5] = 0;
    assert!(Sn6pHeader::decode(&zero).is_err());
}

#[cfg(target_arch = "x86_64")]
mod cli_regressions {
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    const BIN: &str = env!("CARGO_BIN_EXE_octavo-n6");
    const KEYHEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const WRONG_KEYHEX: &str = "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let mut p = std::env::temp_dir();
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            p.push(format!("octavo_n6_reg_{}_{}_{}", tag, pid, nanos));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn cli_in_place_enc_dec_and_failed_dec_preserves_original() {
        let dir = TempDir::new("inplace");
        let target = dir.0.join("data.bin");
        let original: Vec<u8> = (0..18_000).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();

        for mode in ["stream", "aead"] {
            fs::write(&target, &original).unwrap();

            // In-place encrypt (--in == --out)
            let st = Command::new(BIN)
                .args([
                    "enc",
                    "--mode",
                    mode,
                    "--in",
                    target.to_str().unwrap(),
                    "--out",
                    target.to_str().unwrap(),
                    "--key-hex",
                    KEYHEX,
                    "--aad",
                    "inplace-aad",
                ])
                .status()
                .unwrap();
            assert!(st.success(), "in-place enc failed for mode {}", mode);
            let ct = fs::read(&target).unwrap();
            assert_ne!(ct, original);

            // Failed in-place decrypt (wrong key) MUST preserve ciphertext byte-for-byte
            let bad = Command::new(BIN)
                .args([
                    "dec",
                    "--in",
                    target.to_str().unwrap(),
                    "--out",
                    target.to_str().unwrap(),
                    "--key-hex",
                    WRONG_KEYHEX,
                    "--aad",
                    "inplace-aad",
                ])
                .output()
                .unwrap();
            assert!(!bad.status.success(), "wrong-key in-place dec unexpectedly succeeded");
            assert_eq!(
                fs::read(&target).unwrap(),
                ct,
                "failed in-place dec corrupted original ciphertext for mode {}",
                mode
            );

            // Valid in-place decrypt restores exact original
            let ok = Command::new(BIN)
                .args([
                    "dec",
                    "--in",
                    target.to_str().unwrap(),
                    "--out",
                    target.to_str().unwrap(),
                    "--key-hex",
                    KEYHEX,
                    "--aad",
                    "inplace-aad",
                ])
                .status()
                .unwrap();
            assert!(ok.success(), "in-place dec failed for mode {}", mode);
            assert_eq!(fs::read(&target).unwrap(), original);
        }
    }

    #[test]
    fn cli_failed_stream_dec_preserves_preexisting_out_and_leaves_no_tmp() {
        let dir = TempDir::new("preexist");
        let plain_path = dir.0.join("plain.bin");
        let ct_path = dir.0.join("ct.sn6f");
        let out_path = dir.0.join("important.txt");

        fs::write(&plain_path, vec![0x41u8; 20_000]).unwrap();
        let sentinel = b"DO NOT DELETE THIS PRE-EXISTING FILE";
        fs::write(&out_path, sentinel).unwrap();

        let st = Command::new(BIN)
            .args([
                "enc",
                "--in",
                plain_path.to_str().unwrap(),
                "--out",
                ct_path.to_str().unwrap(),
                "--key-hex",
                KEYHEX,
                "--chunk-size",
                "4096",
            ])
            .status()
            .unwrap();
        assert!(st.success());

        // Corrupt last byte of stream ciphertext
        let mut ct = fs::read(&ct_path).unwrap();
        *ct.last_mut().unwrap() ^= 0x80;
        fs::write(&ct_path, &ct).unwrap();

        let dec = Command::new(BIN)
            .args([
                "dec",
                "--in",
                ct_path.to_str().unwrap(),
                "--out",
                out_path.to_str().unwrap(),
                "--key-hex",
                KEYHEX,
            ])
            .output()
            .unwrap();
        assert!(!dec.status.success());
        assert_eq!(
            fs::read(&out_path).unwrap(),
            sentinel,
            "failed stream dec modified or deleted pre-existing --out!"
        );

        // Ensure no leftover .octavo-n6-tmp-* files
        for entry in fs::read_dir(&dir.0).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(!name.starts_with(".octavo-n6-tmp-"), "leftover temp file: {}", name);
        }
    }

    #[test]
    fn cli_stdout_stream_dec_emits_zero_bytes_on_corrupt_truncated_or_trailing() {
        let dir = TempDir::new("stdout_safe");
        let plain_path = dir.0.join("plain.bin");
        let ct_path = dir.0.join("ct.sn6f");
        let payload: Vec<u8> = (0..20_000).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        fs::write(&plain_path, &payload).unwrap();

        let st = Command::new(BIN)
            .args([
                "enc",
                "--in",
                plain_path.to_str().unwrap(),
                "--out",
                ct_path.to_str().unwrap(),
                "--key-hex",
                KEYHEX,
                "--chunk-size",
                "4096",
            ])
            .status()
            .unwrap();
        assert!(st.success());
        let valid_ct = fs::read(&ct_path).unwrap();

        let run_dec_stdout = |input: &[u8], extra_args: &[&str]| {
            let mut cmd = Command::new(BIN);
            cmd.args(["dec", "--key-hex", KEYHEX]).args(extra_args);
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.as_mut().unwrap().write_all(input).unwrap();
            child.wait_with_output().unwrap()
        };

        // 1. Valid stream -> full exact plaintext
        let ok = run_dec_stdout(&valid_ct, &[]);
        assert!(ok.status.success());
        assert_eq!(ok.stdout, payload);

        // 2. Valid stream with --stream-stdout -> full exact plaintext
        let ok_stream = run_dec_stdout(&valid_ct, &["--stream-stdout"]);
        assert!(ok_stream.status.success());
        assert_eq!(ok_stream.stdout, payload);

        // 3. Corrupted final chunk -> 0 bytes on stdout!
        let mut corrupt = valid_ct.clone();
        *corrupt.last_mut().unwrap() ^= 0x01;
        let res_corrupt = run_dec_stdout(&corrupt, &[]);
        assert!(!res_corrupt.status.success());
        assert!(
            res_corrupt.stdout.is_empty(),
            "stdout emitted {} bytes on corrupted final chunk!",
            res_corrupt.stdout.len()
        );

        // 4. Truncated mid-stream (after first 2 chunks) -> 0 bytes on stdout!
        let truncated = &valid_ct[..valid_ct.len() / 2];
        let res_trunc = run_dec_stdout(truncated, &[]);
        assert!(!res_trunc.status.success());
        assert!(
            res_trunc.stdout.is_empty(),
            "stdout emitted {} bytes on truncated stream!",
            res_trunc.stdout.len()
        );

        // 5. Trailing garbage after final chunk -> 0 bytes on stdout!
        let mut trailing = valid_ct.clone();
        trailing.push(0x42);
        let res_trail = run_dec_stdout(&trailing, &[]);
        assert!(!res_trail.status.success());
        assert!(
            res_trail.stdout.is_empty(),
            "stdout emitted {} bytes on trailing-garbage stream!",
            res_trail.stdout.len()
        );
    }

    #[test]
    fn cli_passphrase_env_sn6p_non_determinism_and_malicious_header() {
        let dir = TempDir::new("sn6p_cli");
        let plain_path = dir.0.join("plain.bin");
        let ct1_path = dir.0.join("ct1.sn6p");
        let ct2_path = dir.0.join("ct2.sn6p");
        let out_path = dir.0.join("out.bin");

        let payload = b"Passphrase SN6P CLI test payload with random salt and scrypt";
        fs::write(&plain_path, payload).unwrap();

        // Encrypt twice with same passphrase -> must differ (random 16-byte salt)
        for dst in [&ct1_path, &ct2_path] {
            let st = Command::new(BIN)
                .args([
                    "enc",
                    "--mode",
                    "stream",
                    "--in",
                    plain_path.to_str().unwrap(),
                    "--out",
                    dst.to_str().unwrap(),
                    "--passphrase-env",
                    "OCTAVO_N6_TEST_PASS",
                    "--aad",
                    "env-aad",
                ])
                .env("OCTAVO_N6_TEST_PASS", "my-secret-passphrase")
                .status()
                .unwrap();
            assert!(st.success());
        }
        let ct1 = fs::read(&ct1_path).unwrap();
        let ct2 = fs::read(&ct2_path).unwrap();
        assert_eq!(&ct1[0..4], b"SN6P");
        assert_eq!(&ct2[0..4], b"SN6P");
        assert_ne!(ct1, ct2, "random salt must make repeated passphrase encryptions differ");

        // Decrypt with --passphrase-env
        let dec = Command::new(BIN)
            .args([
                "dec",
                "--in",
                ct1_path.to_str().unwrap(),
                "--out",
                out_path.to_str().unwrap(),
                "--passphrase-env",
                "OCTAVO_N6_TEST_PASS",
                "--aad",
                "env-aad",
            ])
            .env("OCTAVO_N6_TEST_PASS", "my-secret-passphrase")
            .status()
            .unwrap();
        assert!(dec.success());
        assert_eq!(fs::read(&out_path).unwrap(), payload);

        // Tamper with SN6P salt byte -> must fail
        let mut tampered = ct1.clone();
        tampered[20] ^= 0x01;
        let bad_path = dir.0.join("tampered.sn6p");
        fs::write(&bad_path, &tampered).unwrap();
        let bad_dec = Command::new(BIN)
            .args([
                "dec",
                "--in",
                bad_path.to_str().unwrap(),
                "--out",
                out_path.to_str().unwrap(),
                "--passphrase",
                "my-secret-passphrase",
                "--aad",
                "env-aad",
            ])
            .output()
            .unwrap();
        assert!(!bad_dec.status.success());

        // Malicious huge log2_n in SN6P header -> clean rejection before allocation
        let mut dos = ct1.clone();
        dos[5] = 28;
        let dos_path = dir.0.join("dos.sn6p");
        fs::write(&dos_path, &dos).unwrap();
        let dos_dec = Command::new(BIN)
            .args([
                "dec",
                "--in",
                dos_path.to_str().unwrap(),
                "--out",
                out_path.to_str().unwrap(),
                "--passphrase",
                "my-secret-passphrase",
            ])
            .output()
            .unwrap();
        assert!(!dos_dec.status.success());
    }

    #[test]
    fn cli_bench_bytes_cap_rejects_huge_and_zero() {
        let huge = Command::new(BIN)
            .args(["bench", "--bytes", "100000000000"])
            .output()
            .unwrap();
        assert!(!huge.status.success(), "bench --bytes 100000000000 must fail cleanly");
        let stderr = String::from_utf8_lossy(&huge.stderr);
        assert!(stderr.contains("256 MiB") || stderr.contains("268435456"), "unexpected stderr: {}", stderr);

        let zero = Command::new(BIN)
            .args(["bench", "--bytes", "0"])
            .output()
            .unwrap();
        assert!(!zero.status.success(), "bench --bytes 0 must fail cleanly");
    }
}
