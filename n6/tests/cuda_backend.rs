//! CUDA backend equivalence: encrypt/decrypt on the GPU must match the
//! portable CPU path byte-for-byte, and round-trip, for several keys and a
//! start index that is not zero. Skips (not fails) when the `cuda` feature
//! built no cubin or no device is present, so the suite stays green on the
//! Windows dev box; on the 5090 host it runs the real kernels.

use octavo_n6::cipher::{Backend, N6Key, BLOCK_LEN, KEY_LEN, NONCE_LEN};

fn sample_blocks(n: usize, seed: u64) -> Vec<[u8; BLOCK_LEN]> {
    let mut st = seed | 1;
    let mut next = move || {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        st
    };
    (0..n)
        .map(|i| match i {
            0 => [0u8; BLOCK_LEN],
            1 => [0xFFu8; BLOCK_LEN],
            _ => {
                let mut b = [0u8; BLOCK_LEN];
                for c in b.chunks_mut(8) {
                    c.copy_from_slice(&next().to_le_bytes()[..c.len()]);
                }
                b
            }
        })
        .collect()
}

#[test]
fn cuda_matches_portable_and_round_trips() {
    if !Backend::Cuda.supported() {
        eprintln!("skip: no CUDA cubin/device (run with --features cuda on a GPU host)");
        return;
    }
    let keys: Vec<N6Key> = vec![
        N6Key::new(&[0u8; KEY_LEN], &[0u8; NONCE_LEN]),
        N6Key::new(&[0xFFu8; KEY_LEN], &[0xFFu8; NONCE_LEN]),
        N6Key::new(&[0x11u8; KEY_LEN], &[0x22u8; NONCE_LEN]),
    ];
    for (ki, key) in keys.iter().enumerate() {
        let pt = sample_blocks(257, 0xB1A2_0000 + ki as u64); // >1 launch block (256)
        let mut want = pt.clone();
        key.encrypt_blocks(&mut want, 42, Backend::Portable);
        let mut got = pt.clone();
        key.encrypt_blocks(&mut got, 42, Backend::Cuda);
        assert_eq!(got, want, "cuda encrypt != portable for key {ki}");
        let mut rt = got.clone();
        key.decrypt_blocks(&mut rt, 42, Backend::Cuda);
        assert_eq!(rt, pt, "cuda decrypt round-trip failed for key {ki}");
        // Decrypt of the CPU ciphertext on the GPU must agree too.
        let mut cross = want.clone();
        key.decrypt_blocks(&mut cross, 42, Backend::Cuda);
        assert_eq!(cross, pt, "cuda decrypt of portable ct failed for key {ki}");
    }
}

#[test]
fn cuda_start_index_is_honored() {
    if !Backend::Cuda.supported() {
        return;
    }
    let key = N6Key::new(&[0x55u8; KEY_LEN], &[0x66u8; NONCE_LEN]);
    let pt = sample_blocks(3, 0x77);
    let mut a = pt.clone();
    key.encrypt_blocks(&mut a, 0, Backend::Cuda);
    let mut b = pt.clone();
    key.encrypt_blocks(&mut b, 1, Backend::Cuda);
    assert_ne!(a, b, "start index must change the phase");
    let mut want = pt.clone();
    key.encrypt_blocks(&mut want, 1, Backend::Portable);
    assert_eq!(b, want, "cuda at start_idx=1 != portable at start_idx=1");
}
