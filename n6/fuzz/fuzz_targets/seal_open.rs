#![no_main]
// (plain comment: doc comments before #![no_main] warn as unused)
use libfuzzer_sys::fuzz_target;
use octavo_n6::stream::{N6Stream, DEFAULT_CHUNK_SIZE};
use octavo_n6::{KEY_LEN, NONCE_LEN};

fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if data.len() < n {
        return None;
    }
    let (head, tail) = data.split_at(n);
    *data = tail;
    Some(head)
}

// SN6F seal -> open round-trip, plus single-byte tampering of the blob.
// Invariants: open(seal(pt)) == pt exactly; a tampered blob never panics and
// never opens to the original plaintext.
fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let Some(key) = take(&mut rest, KEY_LEN) else { return };
    let Some(nonce) = take(&mut rest, NONCE_LEN) else { return };
    let aad_len = if rest.is_empty() {
        return;
    } else {
        (rest[0] % 33) as usize
    };
    let Some(aad) = take(&mut rest, aad_len) else { return };
    let plaintext = rest;

    let stream = N6Stream::new(key.try_into().unwrap());
    let nonce_arr: [u8; NONCE_LEN] = nonce.try_into().unwrap();
    let Ok(blob) = stream.seal_bytes(&nonce_arr, aad, plaintext, DEFAULT_CHUNK_SIZE) else {
        return;
    };
    match stream.open_bytes(aad, &blob) {
        Ok(pt) => assert_eq!(pt, plaintext, "SN6F round-trip mismatch"),
        Err(e) => panic!("SN6F round-trip failed: {e:?}"),
    }
    // Flip one byte: must not panic; if it still opens, it must not be pt.
    if !blob.is_empty() {
        let mut tampered = blob.clone();
        let idx = (data.len() as u64 % tampered.len() as u64) as usize;
        tampered[idx] ^= 1 << ((data.len() % 8) as u32);
        if let Ok(pt) = stream.open_bytes(aad, &tampered) {
            assert_ne!(pt, plaintext, "tampered blob opened to original pt");
        }
    }
});
