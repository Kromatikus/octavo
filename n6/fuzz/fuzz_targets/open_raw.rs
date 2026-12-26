#![no_main]
// (plain comment: doc comments before #![no_main] warn as unused)
use libfuzzer_sys::fuzz_target;
use octavo_n6::stream::N6Stream;
use octavo_n6::{KEY_LEN, NONCE_LEN};

// Arbitrary bytes as an SN6F blob: open_bytes must never panic, and any blob
// that does open must re-seal to itself (idempotence of the wire format).
fuzz_target!(|data: &[u8]| {
    if data.len() < KEY_LEN + 5 {
        return;
    }
    let (key, rest) = data.split_at(KEY_LEN);
    let (aad_len, rest) = rest.split_first().map_or((0usize, rest), |(b, r)| ((*b % 33) as usize, r));
    let (aad, blob) = rest.split_at(aad_len.min(rest.len()));
    let stream = N6Stream::new(key.try_into().unwrap());
    if let Ok(pt) = stream.open_bytes(aad, blob) {
        // Re-seal with the blob's own nonce (bytes 9..25 of an SN6F header).
        if blob.len() >= 25 && &blob[..4] == b"SN6F" {
            let nonce: [u8; NONCE_LEN] = blob[9..25].try_into().unwrap();
            if let Ok(resealed) = stream.seal_bytes(&nonce, aad, &pt, 64 * 1024) {
                assert_eq!(resealed, blob, "SN6F re-seal != original blob");
            }
        }
    }
});
