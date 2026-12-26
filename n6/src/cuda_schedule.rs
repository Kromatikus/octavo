// Flat key-schedule blob shared by the host and the CUDA kernel.
//
// Layout (8,576 bytes, all little-endian, u8 arrays verbatim from N6Key):
//
//   offset 0        rk_lo[16][64]            1024
//   offset 1024     rk_hi[16][64]            1024
//   offset 2048     h0[16][64]               1024
//   offset 3072     h1[16][64]               1024
//   offset 4096     perm64_lo[16][64]        1024
//   offset 5120     perm64_hi[16][64]        1024
//   offset 6144     perm64_lo_inv[16][64]    1024
//   offset 7168     perm64_hi_inv[16][64]    1024
//   offset 8192     white_in_lo[64]          64
//   offset 8256     white_in_hi[64]          64
//   offset 8320     white_out_lo[64]         64
//   offset 8384     white_out_hi[64]         64
//   offset 8448     phase_lane_mask_lo[64]   64
//   offset 8512     phase_lane_mask_hi[64]   64
//   offset 8576-8   phase_seed0 (u64 LE)
//   offset 8576-8   phase_seed1 (u64 LE) -- see SCHEDULE_LEN below
//
// Total: 8192 (round tables) + 256 (whitening) + 128 (masks) + 16 (seeds)
// = 8,592 bytes. The kernel reads round `r` at `r * 64` within each table.
//
// The vperm_* tables are NOT uploaded: the kernel only needs the composed
// perm64 and its inverse, which are exactly what encrypt/decrypt use.

use crate::cipher::{N6Key, NR};

pub const SCHEDULE_LEN: usize = 8192 + 256 + 128 + 16; // 8,592

// Table bases within the blob.
pub const OFF_RK_LO: usize = 0;
pub const OFF_RK_HI: usize = 1024;
pub const OFF_H0: usize = 2048;
pub const OFF_H1: usize = 3072;
pub const OFF_PERM_LO: usize = 4096;
pub const OFF_PERM_HI: usize = 5120;
pub const OFF_PERM_LO_INV: usize = 6144;
pub const OFF_PERM_HI_INV: usize = 7168;
pub const OFF_WHITE_IN_LO: usize = 8192;
pub const OFF_WHITE_IN_HI: usize = 8256;
pub const OFF_WHITE_OUT_LO: usize = 8320;
pub const OFF_WHITE_OUT_HI: usize = 8384;
pub const OFF_MASK_LO: usize = 8448;
pub const OFF_MASK_HI: usize = 8512;
pub const OFF_SEED0: usize = 8576;
pub const OFF_SEED1: usize = 8584;

fn put_round_table(dst: &mut [u8; SCHEDULE_LEN], base: usize, table: &[[u8; 64]; NR]) {
    for r in 0..NR {
        dst[base + r * 64..base + (r + 1) * 64].copy_from_slice(&table[r]);
    }
}

/// Serialize an `N6Key` into the flat blob the CUDA kernel consumes.
pub fn schedule_blob(key: &N6Key) -> [u8; SCHEDULE_LEN] {
    let mut blob = [0u8; SCHEDULE_LEN];
    put_round_table(&mut blob, OFF_RK_LO, &key.rk_lo);
    put_round_table(&mut blob, OFF_RK_HI, &key.rk_hi);
    put_round_table(&mut blob, OFF_H0, &key.h0);
    put_round_table(&mut blob, OFF_H1, &key.h1);
    put_round_table(&mut blob, OFF_PERM_LO, &key.perm64_lo);
    put_round_table(&mut blob, OFF_PERM_HI, &key.perm64_hi);
    put_round_table(&mut blob, OFF_PERM_LO_INV, &key.perm64_lo_inv);
    put_round_table(&mut blob, OFF_PERM_HI_INV, &key.perm64_hi_inv);
    blob[OFF_WHITE_IN_LO..OFF_WHITE_IN_LO + 64].copy_from_slice(&key.white_in_lo);
    blob[OFF_WHITE_IN_HI..OFF_WHITE_IN_HI + 64].copy_from_slice(&key.white_in_hi);
    blob[OFF_WHITE_OUT_LO..OFF_WHITE_OUT_LO + 64].copy_from_slice(&key.white_out_lo);
    blob[OFF_WHITE_OUT_HI..OFF_WHITE_OUT_HI + 64].copy_from_slice(&key.white_out_hi);
    blob[OFF_MASK_LO..OFF_MASK_LO + 64].copy_from_slice(&key.phase_lane_mask_lo);
    blob[OFF_MASK_HI..OFF_MASK_HI + 64].copy_from_slice(&key.phase_lane_mask_hi);
    blob[OFF_SEED0..OFF_SEED0 + 8].copy_from_slice(&key.phase_seed0.to_le_bytes());
    blob[OFF_SEED1..OFF_SEED1 + 8].copy_from_slice(&key.phase_seed1.to_le_bytes());
    blob
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::{KEY_LEN, NONCE_LEN};

    #[test]
    fn schedule_blob_layout_is_stable() {
        let key = N6Key::new(&[0x11u8; KEY_LEN], &[0x22u8; NONCE_LEN]);
        let blob = schedule_blob(&key);
        // Round tables land verbatim at their bases.
        assert_eq!(&blob[OFF_RK_LO..OFF_RK_LO + 64], &key.rk_lo[0], "rk_lo[0]");
        assert_eq!(
            &blob[OFF_PERM_HI + 3 * 64..OFF_PERM_HI + 4 * 64],
            &key.perm64_hi[3],
            "perm64_hi[3]"
        );
        assert_eq!(
            &blob[OFF_WHITE_OUT_HI..OFF_WHITE_OUT_HI + 64],
            &key.white_out_hi,
            "white_out_hi"
        );
        assert_eq!(
            &blob[OFF_SEED0..OFF_SEED0 + 8],
            &key.phase_seed0.to_le_bytes(),
            "seed0"
        );
        assert_eq!(
            &blob[OFF_SEED1..OFF_SEED1 + 8],
            &key.phase_seed1.to_le_bytes(),
            "seed1"
        );
        // No byte is uninitialized: a second key gives a different blob.
        let other = N6Key::new(&[0x33u8; KEY_LEN], &[0x44u8; NONCE_LEN]);
        assert_ne!(blob, schedule_blob(&other));
    }
}
