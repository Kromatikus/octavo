//! Independent adversarial audit tests for Octavo N6 AEAD/streaming (audit copy only).
#![allow(clippy::all)]

use octavo_n6::aead::{ct_eq, AeadError, N6Aead, OVERHEAD};
use octavo_n6::cipher::{Backend, N6Key, BLOCK_LEN};
use octavo_n6::polyval::{polyval_parts_with_backend, Polyval, PolyvalBackend};
use octavo_n6::sha256::sha256;
use octavo_n6::stream::{N6Stream, StreamError, HEADER_LEN, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};
use std::io::{Cursor, Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};

static CHECKS: AtomicUsize = AtomicUsize::new(0);
fn ck() {
    CHECKS.fetch_add(1, Ordering::Relaxed);
}

fn pat(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| ((i as u64).wrapping_mul(131).wrapping_add(seed as u64 * 17 + 3) & 0xff) as u8).collect()
}

// ---------------- Independent bit-serial POLYVAL reference ----------------
// Field GF(2^128) with P(x) = x^128 + x^127 + x^126 + x^121 + 1; bit i of the
// little-endian integer is the coefficient of x^i. POLYVAL dot(a,b) = a*b*x^-128 mod P.
// x^-128 mod P = 0x9204...0001 (RFC 8452 sec 7: 0100..0492) (computed by extended Euclid).
const X_INV_128: u128 = 0x9204_0000_0000_0000_0000_0000_0000_0001;

fn poly_mod(r: &mut [u64; 4]) -> u128 {
    for i in (128..256).rev() {
        let limb = i / 64;
        let bit = i % 64;
        if (r[limb] >> bit) & 1 == 1 {
            // x^i = x^{i-128} * (x^127 + x^126 + x^121 + 1)
            r[limb] ^= 1u64 << bit;
            let k = i - 128;
            for t in [0usize, 121, 126, 127] {
                let j = k + t;
                r[j / 64] ^= 1u64 << (j % 64);
            }
        }
    }
    (r[0] as u128) | ((r[1] as u128) << 64)
}

fn poly_mul(a: u128, b: u128) -> [u64; 4] {
    let mut r = [0u64; 4];
    for i in 0..128 {
        if (b >> i) & 1 == 1 {
            // r ^= a << i
            let lo = if i == 0 { a } else { a << i };
            let hi = if i == 0 { 0 } else { a >> (128 - i) };
            r[0] ^= lo as u64;
            r[1] ^= (lo >> 64) as u64;
            r[2] ^= hi as u64;
            r[3] ^= (hi >> 64) as u64;
        }
    }
    r
}

fn ref_dot(a: u128, b: u128) -> u128 {
    let mut p = poly_mul(a, b);
    let prod = poly_mod(&mut p);
    let mut q = poly_mul(prod, X_INV_128);
    poly_mod(&mut q)
}

fn le128(b: &[u8]) -> u128 {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[..16]);
    u128::from_le_bytes(a)
}

/// Independent reference POLYVAL over parts, each part zero-padded to 16 bytes separately.
fn ref_polyval(h: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let hb = le128(h);
    let mut y = 0u128;
    for p in parts {
        let mut i = 0;
        while i < p.len() {
            let end = (i + 16).min(p.len());
            let mut blk = [0u8; 16];
            blk[..end - i].copy_from_slice(&p[i..end]);
            y = ref_dot(y ^ le128(&blk), hb);
            i += 16;
        }
    }
    y.to_le_bytes()
}

#[test]
fn audit_reference_self_consistency() {
    // RFC 8452 Appendix A
    let h: [u8; 16] = [0x25, 0x62, 0x93, 0x47, 0x58, 0x92, 0x42, 0x76, 0x1d, 0x31, 0xf8, 0x26, 0xba, 0x4b, 0x75, 0x7b];
    let x1: [u8; 16] = [0x4f, 0x4f, 0x95, 0x66, 0x8c, 0x83, 0xdf, 0xb6, 0x40, 0x17, 0x62, 0xbb, 0x2d, 0x01, 0xa2, 0x62];
    let x2: [u8; 16] = [0xd1, 0xa2, 0x4d, 0xdd, 0x27, 0x21, 0xd0, 0x06, 0xbb, 0xe4, 0x5f, 0x20, 0xd3, 0xc9, 0xf3, 0x62];
    let exp: [u8; 16] = [0xf7, 0xa3, 0xb4, 0x7b, 0x84, 0x61, 0x19, 0xfa, 0xe5, 0xb7, 0x86, 0x6c, 0xf5, 0xe5, 0xb7, 0x7e];
    assert_eq!(ref_polyval(&h, &[&x1, &x2]), exp);
    ck();
}

fn all_lengths() -> Vec<usize> {
    let mut v: Vec<usize> = (0..=260).collect();
    v.extend_from_slice(&[511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097]);
    v
}

#[test]
fn audit_polyval_all_backends_all_lengths_vs_independent_reference() {
    let keys: [[u8; 16]; 3] = [
        [0x25, 0x62, 0x93, 0x47, 0x58, 0x92, 0x42, 0x76, 0x1d, 0x31, 0xf8, 0x26, 0xba, 0x4b, 0x75, 0x7b],
        [0xff; 16],
        [0u8; 16],
    ];
    for (ki, key) in keys.iter().enumerate() {
        for len in all_lengths() {
            // unaligned storage: offset by 1 byte
            let mut storage = pat(len + 1, ki as u8);
            storage[0] = 0xEE;
            let data = &storage[1..];
            let want = ref_polyval(key, &[data]);
            for b in PolyvalBackend::ALL {
                let got = polyval_parts_with_backend(b, key, &[data]);
                assert_eq!(got, want, "polyval mismatch len={} backend={:?} key#{}", len, b, ki);
                ck();
                // unsupported backend must equal portable (safe fallback)
                if !b.supported() {
                    assert_eq!(got, polyval_parts_with_backend(PolyvalBackend::Portable, key, &[data]));
                    ck();
                }
            }
            // multi-part split at every 1..len with odd splits (padding per part)
            if len <= 70 {
                for split in 0..=len {
                    let (a, c) = data.split_at(split);
                    let want2 = ref_polyval(key, &[a, c]);
                    for b in PolyvalBackend::ALL {
                        let got = polyval_parts_with_backend(b, key, &[a, c]);
                        assert_eq!(got, want2, "polyval split mismatch len={} split={} {:?}", len, split, b);
                        ck();
                    }
                }
            }
        }
    }
    // three-part splits with partials
    for b in PolyvalBackend::ALL {
        let a = pat(5, 1);
        let c = pat(16, 2);
        let d = pat(33, 3);
        let want = ref_polyval(&keys[0], &[&a, &c, &d, &[]]);
        assert_eq!(polyval_parts_with_backend(b, &keys[0], &[&a, &c, &d, &[]]), want);
        ck();
    }
}

#[test]
fn audit_polyval_streaming_api_semantics() {
    let key = [0x5au8; 16];
    for b in PolyvalBackend::ALL {
        // update_block twice == one-shot over concatenation
        let d = pat(32, 7);
        let mut st = Polyval::new_with_backend(&key, b);
        st.update_block(d[..16].try_into().unwrap());
        st.update_block(d[16..].try_into().unwrap());
        assert_eq!(st.finalize(), polyval_parts_with_backend(b, &key, &[&d]));
        ck();
        // Document behaviour: update_padded zero-pads EACH call, so splitting a partial block
        // across calls is NOT equivalent to one-shot. Not used by the AEAD, recorded as info.
        let mut st = Polyval::new_with_backend(&key, b);
        st.update_padded(&d[..5]);
        st.update_padded(&d[5..20]);
        let split = st.finalize();
        let one = polyval_parts_with_backend(b, &key, &[&d[..20]]);
        println!("polyval {:?}: update_padded split-partial equals one-shot? {}", b, split == one);
        ck();
    }
}

#[test]
fn audit_core_wrong_arch_backend_falls_back() {
    let k = N6Key::new(&[3u8; 32], &[4u8; 16]);
    for n in [0usize, 1, 3, 4, 5, 7, 64, 65] {
        let mut src = vec![[0u8; BLOCK_LEN]; n];
        for (i, b) in src.iter_mut().enumerate() {
            *b = pat(BLOCK_LEN, i as u8).try_into().unwrap();
        }
        let mut reference = src.clone();
        k.encrypt_blocks(&mut reference, u64::MAX - 2, Backend::Portable);
        for b in Backend::ALL {
            let mut x = src.clone();
            k.encrypt_blocks(&mut x, u64::MAX - 2, b);
            assert_eq!(x, reference, "enc backend {:?} n={}", b, n);
            k.decrypt_blocks(&mut x, u64::MAX - 2, b);
            assert_eq!(x, src, "dec backend {:?} n={}", b, n);
            ck();
        }
    }
}

fn seal_open_case(aead: &N6Aead, nonce: &[u8; 16], aad: &[u8], pt: &[u8], cb: Backend, pb: PolyvalBackend) -> Vec<u8> {
    let blob = aead.seal_with_backend(nonce, aad, pt, cb, pb);
    assert_eq!(blob.len(), pt.len() + OVERHEAD);
    let got = aead.open_with_backend(aad, &blob, cb, pb).expect("open");
    assert_eq!(got, pt, "roundtrip len={}", pt.len());
    ck();
    blob
}

#[test]
fn audit_sn6c_edge_lengths_all_backend_pairs() {
    let aead = N6Aead::new(&[0x42u8; 32]);
    let nonce = [0x24u8; 16];
    let lens = [0usize, 1, 15, 16, 17, 127, 128, 129, 255, 256, 8191, 8192, 8193, 8192 * 2 + 5];
    for &l in &lens {
        let pt = pat(l, 9);
        for aad_len in [0usize, 1, 15, 16, 17] {
            let aad = pat(aad_len, 3);
            let reference = seal_open_case(&aead, &nonce, &aad, &pt, Backend::Portable, PolyvalBackend::Portable);
            for cb in Backend::ALL {
                for pb in PolyvalBackend::ALL {
                    let blob = seal_open_case(&aead, &nonce, &aad, &pt, cb, pb);
                    assert_eq!(blob, reference, "backend pair ({:?},{:?}) differs from portable", cb, pb);
                    // cross-open: sealed with portable, opened with this pair
                    assert_eq!(aead.open_with_backend(&aad, &reference, cb, pb).unwrap(), pt);
                    ck();
                }
            }
        }
    }
}

#[test]
fn audit_sn6c_aad_pt_boundary_ambiguity() {
    let aead = N6Aead::new(&[0x77u8; 32]);
    let nonce = [0x11u8; 16];
    let cases: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"ab".to_vec(), b"c".to_vec()),
        (b"a".to_vec(), b"bc".to_vec()),
        (b"abc".to_vec(), b"".to_vec()),
        (b"".to_vec(), b"abc".to_vec()),
        (b"".to_vec(), vec![0u8; 16]),
        (vec![0u8; 16], b"".to_vec()),
        (vec![0u8; 15], vec![0u8; 1]),
        (vec![0u8; 1], vec![0u8; 15]),
        (b"ab\0".to_vec(), b"c".to_vec()),
        (b"ab".to_vec(), b"\0c".to_vec()),
    ];
    let mut tags = Vec::new();
    for (aad, pt) in &cases {
        let blob = aead.seal(&nonce, aad, pt);
        tags.push(blob[21..53].to_vec());
        assert_eq!(aead.open(aad, &blob).unwrap(), *pt);
        ck();
    }
    for i in 0..tags.len() {
        for j in i + 1..tags.len() {
            assert_ne!(tags[i], tags[j], "tag collision between case {} and {}", i, j);
            ck();
        }
    }
    // cross-open with swapped AAD/PT split must fail
    let b1 = aead.seal(&nonce, b"ab", b"c");
    assert!(aead.open(b"a", &b1).is_err());
    ck();
    // Determinism (SIV): same inputs -> same output
    assert_eq!(aead.seal(&nonce, b"ab", b"c"), b1);
    ck();
}

#[test]
fn audit_sn6c_tamper_every_region_and_no_plaintext_release() {
    let aead = N6Aead::new(&[0x99u8; 32]);
    let nonce = [0x55u8; 16];
    let aad = b"audit-aad";
    let pt = pat(300, 5);
    let blob = aead.seal(&nonce, aad, &pt);
    for pos in 0..blob.len() {
        for bit in [0u8, 3, 7] {
            let mut bad = blob.clone();
            bad[pos] ^= 1 << bit;
            let r = aead.open(aad, &bad);
            assert!(r.is_err(), "tamper at byte {} bit {} accepted", pos, bit);
            ck();
        }
    }
    for cut in 0..blob.len() {
        assert!(aead.open(aad, &blob[..cut]).is_err(), "truncation to {} accepted", cut);
        ck();
    }
    let mut ext = blob.clone();
    ext.push(0);
    assert!(aead.open(aad, &ext).is_err());
    ck();
    assert!(aead.open(b"other", &blob).is_err());
    ck();
    assert!(N6Aead::new(&[0x98u8; 32]).open(aad, &blob).is_err());
    ck();
    // detached API: failed open returns Err only
    let (tag, ct) = aead.seal_detached_with_backend(&nonce, aad, &pt, Backend::Portable, PolyvalBackend::Portable);
    let mut badtag = tag;
    badtag[0] ^= 1;
    assert_eq!(aead.open_detached_with_backend(&nonce, aad, &badtag, &ct, Backend::Portable, PolyvalBackend::Portable), Err(AeadError::AuthFailed));
    ck();
    // format errors
    assert_eq!(aead.open(aad, &[]), Err(AeadError::BadFormat));
    assert_eq!(aead.open(aad, &blob[..52]), Err(AeadError::BadFormat));
    ck();
    // ct_eq basics
    assert!(ct_eq(&[1, 2, 3], &[1, 2, 3]));
    assert!(!ct_eq(&[1, 2, 3], &[1, 2, 4]));
    assert!(!ct_eq(&[1, 2], &[1, 2, 3]));
    ck();
}

#[test]
fn audit_sn6c_malformed_fuzz_no_panic() {
    let aead = N6Aead::new(&[1u8; 32]);
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for i in 0..3000 {
        let len = (rnd() % 200) as usize;
        let mut v: Vec<u8> = (0..len).map(|_| (rnd() & 0xff) as u8).collect();
        if i % 3 == 0 && v.len() >= 4 {
            v[..4].copy_from_slice(b"SN6C");
        }
        if i % 5 == 0 && v.len() >= 5 {
            v[..4].copy_from_slice(b"SN6C");
            v[4] = 1;
        }
        let r = catch_unwind(AssertUnwindSafe(|| aead.open(b"x", &v)));
        assert!(r.is_ok(), "panic on fuzz input {:?}", v);
        if let Ok(Ok(_)) = r {
            panic!("random garbage authenticated?!");
        }
        ck();
    }
}

// ---------------- SN6F ----------------

fn chunks_of(blob: &[u8]) -> Vec<(usize, usize, u8)> {
    // returns (start, end, flags)
    let mut out = Vec::new();
    let mut p = HEADER_LEN;
    while p < blob.len() {
        let flags = blob[p];
        let l = u32::from_le_bytes(blob[p + 1..p + 5].try_into().unwrap()) as usize;
        let end = p + 5 + 32 + l;
        out.push((p, end, flags));
        p = end;
    }
    out
}

#[test]
fn audit_sn6f_chunk_boundaries_and_small_chunk_sizes() {
    let st = N6Stream::new(&[0x31u8; 32]);
    let nonce = [0x13u8; 16];
    let aad = b"stream-aad";
    for cs in [1usize, 16, 128, 1023, MIN_CHUNK_SIZE, 1025, 4096] {
        let allowed = (MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&cs);
        for mult in 0..=3usize {
            for d in [-(1isize), 0, 1] {
                let base = mult * cs;
                if d < 0 && base == 0 {
                    continue;
                }
                let l = (base as isize + d) as usize;
                let pt = pat(l, 2);
                let r = st.seal_bytes(&nonce, aad, &pt, cs);
                if !allowed {
                    assert!(matches!(r, Err(StreamError::BadFormat(_))), "cs={} should be rejected", cs);
                    ck();
                    continue;
                }
                let blob = r.unwrap();
                let ch = chunks_of(&blob);
                let expect_chunks = if l <= cs { 1 } else { (l + cs - 1) / cs };
                assert_eq!(ch.len(), expect_chunks, "chunk count cs={} len={}", cs, l);
                assert_eq!(ch.last().unwrap().2, 1, "last chunk must be final");
                for c in &ch[..ch.len() - 1] {
                    assert_eq!(c.2, 0);
                }
                let got = st.open_bytes(aad, &blob).unwrap();
                assert_eq!(got, pt, "stream roundtrip cs={} len={}", cs, l);
                for cb in Backend::ALL {
                    for pb in PolyvalBackend::ALL {
                        assert_eq!(st.open_bytes_with_backend(aad, &blob, cb, pb).unwrap(), pt);
                        ck();
                    }
                }
                ck();
            }
        }
    }
    // empty stream
    let blob = st.seal_bytes(&nonce, aad, b"", MIN_CHUNK_SIZE).unwrap();
    assert_eq!(st.open_bytes(aad, &blob).unwrap(), Vec::<u8>::new());
    ck();
}

#[test]
fn audit_sn6f_malformed_headers_no_panic_no_oom() {
    let st = N6Stream::new(&[0x31u8; 32]);
    let good = st.seal_bytes(&[1u8; 16], b"", &pat(3000, 1), 1024).unwrap();
    let mk = |cs: u32| {
        let mut h = good.clone();
        h[5..9].copy_from_slice(&cs.to_le_bytes());
        h
    };
    for cs in [0u32, 1, 16, 128, 1023, (MAX_CHUNK_SIZE as u32) + 1, 0x7fff_ffff, u32::MAX] {
        let r = catch_unwind(AssertUnwindSafe(|| st.open_bytes(b"", &mk(cs))));
        assert!(matches!(r, Ok(Err(StreamError::BadFormat(_)))), "cs={} -> {:?}", cs, r.map(|x| x.map(|v| v.len())));
        ck();
    }
    // huge ct_len
    for ctl in [1025u32, 1 << 20, u32::MAX] {
        let mut h = good.clone();
        h[HEADER_LEN + 1..HEADER_LEN + 5].copy_from_slice(&ctl.to_le_bytes());
        let r = catch_unwind(AssertUnwindSafe(|| st.open_bytes(b"", &h)));
        assert!(matches!(r, Ok(Err(StreamError::BadFormat(_)))), "ct_len={} -> {:?}", ctl, r.is_ok());
        ck();
    }
    // short / empty / garbage
    for cut in 0..HEADER_LEN {
        let r = catch_unwind(AssertUnwindSafe(|| st.open_bytes(b"", &good[..cut])));
        assert!(matches!(r, Ok(Err(_))));
        ck();
    }
    let mut seed = 99u64;
    for i in 0..3000 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let len = (seed % 300) as usize;
        let mut v: Vec<u8> = (0..len).map(|j| ((seed >> (j % 56)) ^ (j as u64 * 31)) as u8).collect();
        if v.len() >= 9 && i % 2 == 0 {
            v[..4].copy_from_slice(b"SN6F");
            v[4] = 1;
            v[5..9].copy_from_slice(&1024u32.to_le_bytes());
        }
        let r = catch_unwind(AssertUnwindSafe(|| st.open_bytes(b"", &v)));
        assert!(r.is_ok(), "panic on stream fuzz");
        if let Ok(Ok(_)) = r {
            panic!("garbage stream authenticated");
        }
        ck();
    }
    // invalid flags
    let mut bad = good.clone();
    bad[HEADER_LEN] = 2;
    assert!(matches!(st.open_bytes(b"", &bad), Err(StreamError::BadFormat(_))));
    ck();
}

#[test]
fn audit_sn6f_reorder_drop_dup_truncate_extend_transplant() {
    let key = [0x61u8; 32];
    let st = N6Stream::new(&key);
    let aad = b"sa";
    let cs = 1024;
    let pt = pat(cs * 3 + 100, 4);
    let a = st.seal_bytes(&[0xAAu8; 16], aad, &pt, cs).unwrap();
    let b = st.seal_bytes(&[0xBBu8; 16], aad, &pt, cs).unwrap(); // different stream nonce, same key/plaintext
    let ca = chunks_of(&a);
    let cb = chunks_of(&b);
    assert_eq!(ca.len(), 4);
    let piece = |blob: &[u8], c: &(usize, usize, u8)| blob[c.0..c.1].to_vec();
    let build = |hdr: &[u8], parts: &[Vec<u8>]| {
        let mut v = hdr.to_vec();
        for p in parts {
            v.extend_from_slice(p);
        }
        v
    };
    let ha = &a[..HEADER_LEN];
    let pa: Vec<Vec<u8>> = ca.iter().map(|c| piece(&a, c)).collect();
    let pb: Vec<Vec<u8>> = cb.iter().map(|c| piece(&b, c)).collect();
    assert_eq!(st.open_bytes(aad, &a).unwrap(), pt);
    ck();

    let mut bad_cases: Vec<(&str, Vec<u8>)> = Vec::new();
    bad_cases.push(("reorder 0<->1", build(ha, &[pa[1].clone(), pa[0].clone(), pa[2].clone(), pa[3].clone()])));
    bad_cases.push(("reorder 1<->2", build(ha, &[pa[0].clone(), pa[2].clone(), pa[1].clone(), pa[3].clone()])));
    bad_cases.push(("drop chunk 1", build(ha, &[pa[0].clone(), pa[2].clone(), pa[3].clone()])));
    bad_cases.push(("drop final", build(ha, &[pa[0].clone(), pa[1].clone(), pa[2].clone()])));
    bad_cases.push(("dup chunk 1", build(ha, &[pa[0].clone(), pa[1].clone(), pa[1].clone(), pa[2].clone(), pa[3].clone()])));
    bad_cases.push(("dup chunk 0 at front", build(ha, &[pa[0].clone(), pa[0].clone(), pa[1].clone(), pa[2].clone(), pa[3].clone()])));
    let mut tr = a.clone();
    tr.truncate(a.len() - 1);
    bad_cases.push(("truncate 1 byte", tr));
    let mut ex = a.clone();
    ex.push(0);
    bad_cases.push(("trailing garbage", ex));
    let mut ex2 = a.clone();
    ex2.extend_from_slice(&pa[3]);
    bad_cases.push(("trailing duplicate final chunk", ex2));
    // prefix truncation: drop final and mark chunk 2 as final -> flag change breaks auth
    let mut pf = build(ha, &[pa[0].clone(), pa[1].clone(), pa[2].clone()]);
    let c2 = chunks_of(&pf)[2].0;
    pf[c2] = 1;
    bad_cases.push(("truncation + forged final flag", pf));
    // transplant chunk 0 from B into A
    bad_cases.push(("transplant B.0 -> A.0", build(ha, &[pb[0].clone(), pa[1].clone(), pa[2].clone(), pa[3].clone()])));
    bad_cases.push(("transplant B.1 -> A.1", build(ha, &[pa[0].clone(), pb[1].clone(), pa[2].clone(), pa[3].clone()])));
    bad_cases.push(("transplant B.final -> A.final", build(ha, &[pa[0].clone(), pa[1].clone(), pa[2].clone(), pb[3].clone()])));
    // whole B body under A header
    bad_cases.push(("B body under A header", build(ha, &pb)));
    // header nonce swap
    let mut hn = a.clone();
    hn[9] ^= 1;
    bad_cases.push(("header nonce bit flip", hn));
    let mut hc = a.clone();
    hc[5..9].copy_from_slice(&2048u32.to_le_bytes());
    bad_cases.push(("header chunk_size change", hc));

    for (name, blob) in &bad_cases {
        let r = st.open_bytes(aad, blob);
        assert!(r.is_err(), "SN6F attack succeeded: {}", name);
        ck();
    }
    assert!(st.open_bytes(b"other-aad", &a).is_err());
    ck();
    assert!(N6Stream::new(&[0x62u8; 32]).open_bytes(aad, &a).is_err());
    ck();
    // cross-format: SN6C blob opened as stream and vice versa
    let c = N6Aead::new(&key).seal(&[0u8; 16], aad, &pt);
    assert!(st.open_bytes(aad, &c).is_err());
    assert!(N6Aead::new(&key).open(aad, &a).is_err());
    ck();
    // Same key + same stream nonce + same plaintext => identical stream (deterministic), recorded
    let a2 = st.seal_bytes(&[0xAAu8; 16], aad, &pt, cs).unwrap();
    assert_eq!(a, a2);
    ck();
    // Stream key vs AEAD key separation: SN6C under same master key must not share keystream with SN6F chunk.
    // (domain separation) -- just ensure N6Stream::new differs from N6Aead::new outputs structurally.
}

/// Writer that records how many bytes were written and can fail.
struct CountingSink {
    data: Vec<u8>,
}
impl Write for CountingSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.data.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn audit_sn6f_partial_plaintext_release_to_generic_writer() {
    let st = N6Stream::new(&[0x71u8; 32]);
    let cs = 1024;
    let pt = pat(cs * 5, 8);
    let mut blob = st.seal_bytes(&[2u8; 16], b"", &pt, cs).unwrap();
    let ch = chunks_of(&blob);
    assert_eq!(ch.len(), 5);
    // tamper chunk #4 (0-based) ciphertext
    let p = ch[4].0 + 5 + 32 + 10;
    blob[p] ^= 1;
    let mut sink = CountingSink { data: Vec::new() };
    let r = st.decrypt_stream(b"", &mut Cursor::new(&blob), &mut sink);
    assert!(matches!(r, Err(StreamError::AuthFailed)));
    println!(
        "SN6F library decrypt_stream to generic Write: after failure on chunk 4, sink holds {} bytes ({} authenticated plaintext bytes from chunks 0-3)",
        sink.data.len(),
        sink.data.len()
    );
    assert_eq!(sink.data.len(), cs * 4, "expected earlier chunks already written");
    assert_eq!(&sink.data[..], &pt[..cs * 4]);
    ck();

    // trailing data after final chunk: final plaintext already released
    let mut blob2 = st.seal_bytes(&[2u8; 16], b"", &pt, cs).unwrap();
    blob2.push(7);
    let mut sink = CountingSink { data: Vec::new() };
    let r = st.decrypt_stream(b"", &mut Cursor::new(&blob2), &mut sink);
    assert!(matches!(r, Err(StreamError::TrailingData)));
    println!("SN6F trailing data: sink holds {} of {} plaintext bytes", sink.data.len(), pt.len());
    ck();

    // open_bytes is all-or-nothing
    assert!(st.open_bytes(b"", &blob).is_err());
    ck();
}

/// Reader that returns at most 1 byte per call and sometimes Interrupted.
struct Dribble<'a> {
    data: &'a [u8],
    pos: usize,
    toggle: bool,
}
impl<'a> Read for Dribble<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.toggle = !self.toggle;
        if self.toggle {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        if self.pos >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        buf[0] = self.data[self.pos];
        self.pos += 1;
        Ok(1)
    }
}

#[test]
fn audit_sn6f_short_reads_and_interrupted() {
    let st = N6Stream::new(&[0x81u8; 32]);
    for l in [0usize, 1023, 1024, 1025, 2048, 2049, 5000] {
        let pt = pat(l, 6);
        let mut out = Vec::new();
        let mut r = Dribble { data: &pt, pos: 0, toggle: false };
        st.encrypt_stream(&[3u8; 16], b"d", 1024, &mut r, &mut out).unwrap();
        let reference = st.seal_bytes(&[3u8; 16], b"d", &pt, 1024).unwrap();
        assert_eq!(out, reference, "short-read encryption differs len={}", l);
        let mut dec = Vec::new();
        let mut r2 = Dribble { data: &out, pos: 0, toggle: false };
        st.decrypt_stream(b"d", &mut r2, &mut dec).unwrap();
        assert_eq!(dec, pt);
        ck();
    }
}

#[test]
fn audit_sha256_known_answers() {
    assert_eq!(sha256(b""), [0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55]);
    assert_eq!(sha256(b"abc"), [0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad]);
    for l in [55usize, 56, 63, 64, 65, 119, 120, 1000] {
        let d = pat(l, 1);
        let mut h = octavo_n6::sha256::Sha256::new();
        for b in d.chunks(7) {
            h.update(b);
        }
        assert_eq!(h.finalize(), sha256(&d));
        ck();
    }
    ck();
}

#[test]
fn zz_audit_report_check_count() {
    // runs last alphabetically only if --test-threads=1; informational
    println!("audit checks so far: {}", CHECKS.load(Ordering::Relaxed));
}
