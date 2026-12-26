#![no_main]
// (plain comment: doc comments before #![no_main] warn as unused)
use libfuzzer_sys::fuzz_target;
use octavo_n6::{KEY_LEN, N6Aead, NONCE_LEN};

// SN6C seal -> open round-trip with arbitrary aad/plaintext. open(seal(pt))
// == pt exactly; a wrong aad must fail.
fuzz_target!(|data: &[u8]| {
    if data.len() < KEY_LEN + NONCE_LEN + 1 {
        return;
    }
    let (key, rest) = data.split_at(KEY_LEN);
    let (nonce, rest) = rest.split_at(NONCE_LEN);
    let aad_len = (rest[0] % 33) as usize;
    if rest.len() < 1 + aad_len {
        return;
    }
    let (aad, plaintext) = rest[1..].split_at(aad_len.min(rest[1..].len()));
    let aead = N6Aead::new(key.try_into().unwrap());
    let blob = aead.seal(nonce.try_into().unwrap(), aad, plaintext);
    match aead.open(aad, &blob) {
        Ok(pt) => assert_eq!(pt, plaintext, "SN6C round-trip mismatch"),
        Err(e) => panic!("SN6C round-trip failed: {e:?}"),
    }
    // Wrong aad must not open to the same plaintext (usually BadTag).
    let mut bad_aad = aad.to_vec();
    if bad_aad.is_empty() {
        bad_aad.push(0);
    } else {
        bad_aad[0] ^= 1;
    }
    if let Ok(pt) = aead.open(&bad_aad, &blob) {
        assert_ne!(pt, plaintext, "wrong aad opened to same pt");
    }
});
