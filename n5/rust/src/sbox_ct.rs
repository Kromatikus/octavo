//! Constant-time scalar evaluation of the S-box in affine-inverse form (N5: plain SM4).
//!
//! S(x) = Mout · inv(Min · x ⊕ cin) ⊕ cout over GF(2^8)/0x1F5, which is exactly
//! the N3 keyed SM4 map A2·SM4[A1·x ⊕ b1] ⊕ b2 (see sbox_aff.rs). The affine
//! layers are 8 masked XORs (Mat8::apply) and the field inverse is x^254 by a
//! fixed chain of 7 squarings and 6 multiplies, each a fixed 8-step shift /
//! masked-XOR loop (gf.rs). No table, no secret-dependent branch or address.
//! Same function as the old 256-byte tables, bit for bit (exhaustive tests below).
//! Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.

use crate::gf;
use crate::sbox_aff::KeyedSbox;

/// Forward keyed S-box, constant time.
#[inline(always)]
pub(crate) fn fwd(ks: &KeyedSbox, x: u8) -> u8 {
    ks.m_out.apply(gf::inv(ks.m_in.apply(x) ^ ks.c_in)) ^ ks.c_out
}

/// Inverse keyed S-box, constant time: x = Min⁻¹·(inv(Mout⁻¹·(y ⊕ cout)) ⊕ cin).
#[inline(always)]
pub(crate) fn inv(ks: &KeyedSbox, y: u8) -> u8 {
    let (min_inv, cin, mout_inv, cout) = ks.inverse_parts();
    min_inv.apply(gf::inv(mout_inv.apply(y ^ cout)) ^ cin)
}

/// Apply the forward (or inverse) S-box to every byte. `inverse` is public.
#[inline]
pub(crate) fn sub_bytes(g: &mut [u8], ks: &KeyedSbox, inverse: bool) {
    if inverse {
        for b in g.iter_mut() {
            *b = inv(ks, *b);
        }
    } else {
        for b in g.iter_mut() {
            *b = fwd(ks, *b);
        }
    }
}

/// Forward table only, built with public indices (tests).
#[cfg(test)]
pub(crate) fn fwd_table(ks: &KeyedSbox) -> [u8; 256] {
    let mut t = [0u8; 256];
    for (x, o) in t.iter_mut().enumerate() {
        *o = fwd(ks, x as u8);
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_ct::{gl2_from_bytes, keyed_sbox_ct, keyed_sbox_ct_scan};
    use crate::SM4_SBOX;

    fn xs(st: &mut u64) -> u64 {
        *st ^= *st << 13;
        *st ^= *st >> 7;
        *st ^= *st << 17;
        *st
    }

    fn rand_key(st: &mut u64) -> ([u8; 8], u8, [u8; 8], u8) {
        let mut b1 = [0u8; crate::key_ct::GL2_LEN];
        let mut b2 = [0u8; crate::key_ct::GL2_LEN];
        for c in b1.chunks_mut(8).chain(b2.chunks_mut(8)) {
            c.copy_from_slice(&xs(st).to_le_bytes()[..c.len()]);
        }
        let k = xs(st);
        (gl2_from_bytes(&b1), k as u8, gl2_from_bytes(&b2), (k >> 8) as u8)
    }

    fn parity_apply(rows: &[u8; 8], x: u8) -> u8 {
        let mut o = 0u8;
        for (i, r) in rows.iter().enumerate() {
            o |= (((r & x).count_ones() & 1) as u8) << i;
        }
        o
    }

    /// The N3 definition straight from the published SM4 table.
    fn sm4_def(a1: &[u8; 8], b1: u8, a2: &[u8; 8], b2: u8, x: u8) -> u8 {
        parity_apply(a2, SM4_SBOX[(parity_apply(a1, x) ^ b1) as usize]) ^ b2
    }

    #[test]
    fn n4_sbox_equivalence_exhaustive_5000_keys() {
        let mut st = 0x5B0C_C7C7_0000_0001u64;
        for k in 0..5000 {
            let (a1, b1, a2, b2) = rand_key(&mut st);
            let ks = KeyedSbox::new(&a1, b1, &a2, b2);
            let (tf, ti) = keyed_sbox_ct(&a1, b1, &a2, b2);
            for x in 0..=255u8 {
                let y = fwd(&ks, x);
                assert_eq!(y, sm4_def(&a1, b1, &a2, b2, x), "fwd vs SM4 def k={k} x={x}");
                assert_eq!(y, tf[x as usize], "fwd vs N3 table k={k} x={x}");
                assert_eq!(inv(&ks, x), ti[x as usize], "inv vs N3 table k={k} x={x}");
                assert_eq!(inv(&ks, y), x, "inv(fwd) k={k} x={x}");
            }
        }
    }

    #[test]
    fn n4_sbox_equivalence_vs_masked_scan_300_keys() {
        // Independent second construction (masked scan over the SM4 table).
        let mut st = 0x0BAD_5EED_1234_0001u64;
        for k in 0..300 {
            let (a1, b1, a2, b2) = rand_key(&mut st);
            let ks = KeyedSbox::new(&a1, b1, &a2, b2);
            let (sf, si) = keyed_sbox_ct_scan(&a1, b1, &a2, b2);
            for x in 0..=255u8 {
                assert_eq!(fwd(&ks, x), sf[x as usize], "k={k} x={x}");
                assert_eq!(inv(&ks, x), si[x as usize], "k={k} x={x}");
            }
        }
    }

    #[test]
    fn n4_sbox_identity_key_is_sm4_and_kat() {
        let id = [1, 2, 4, 8, 16, 32, 64, 128];
        let ks = KeyedSbox::new(&id, 0, &id, 0);
        for x in 0..=255u8 {
            assert_eq!(fwd(&ks, x), SM4_SBOX[x as usize]);
        }
        // Fixed-key KAT: digest of the 256-entry forward table for one key.
        let mut st = 0x4B41_5400_0000_0001u64;
        let (a1, b1, a2, b2) = rand_key(&mut st);
        let t = fwd_table(&KeyedSbox::new(&a1, b1, &a2, b2));
        use sha2::{Digest, Sha256};
        let d: String = Sha256::digest(t).iter().map(|b| format!("{b:02x}")).collect();
        let (tf, _) = keyed_sbox_ct(&a1, b1, &a2, b2);
        let d2: String = Sha256::digest(tf).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(d, d2);
        assert_eq!(d, SBOX_KAT, "fixed-key S-box KAT");
    }

    #[test]
    fn n4_gf_mul_matches_field_table() {
        let f = crate::Field::new();
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(gf::mul(a, b), f.m(a, b));
            }
        }
    }

    const SBOX_KAT: &str = "2b27648aebf2c6cc87501153416b2c3c5e8dbd0643f7178884949d07af7c6923";
}
