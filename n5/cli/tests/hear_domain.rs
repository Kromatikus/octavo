//! `octavo-n5 hear`: the tune's domain tag (independent SHA-256 re-derivation and a fixed demo-seed
//! vector), WAV output, weak-seed refusal, usage errors, and that the key never appears in output.
mod common;
use common::*;
use octavo_n5_file::earworm;
use sha2::{Digest, Sha256};
use std::path::Path;

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// Independent derivation of the 16 (note, length) pairs: SHA-256(tag || seed), first 16 bytes.
fn derive(tag: &[u8], seed: &[u8; 128]) -> Vec<(usize, u32)> {
    let d = Sha256::new().chain_update(tag).chain_update(seed).finalize();
    d[..16].iter().enumerate().map(|(i, &b)| ((b as usize) % 10, if i % 4 == 3 || (b >> 6) == 3 { 2 } else { 1 })).collect()
}

#[test]
fn tune_uses_the_n5_domain_tag_and_not_the_n2_one() {
    assert_eq!(earworm::EARWORM_DOMAIN, b"Octavo N5 earworm v1");
    let mut rng = Rng(77);
    for _ in 0..8 {
        let seed = good_seed(&mut rng);
        assert_eq!(earworm::tune(&seed), derive(b"Octavo N5 earworm v1", &seed));
        assert_ne!(earworm::tune(&seed), derive(b"Octavo earworm v1", &seed), "N2's tag must not be used");
    }
}

/// Fixed vector: the public demo seed (n5/vectors/demo-seed.txt) always sounds like this
/// (cross-checked against an independent Python hashlib derivation).
#[test]
fn demo_seed_tune_is_fixed() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/demo-seed.txt")).unwrap();
    let seed = octavo_n5_file::parse_seed_text(text.as_bytes()).unwrap();
    assert_eq!(earworm::notes_text(&earworm::tune(&seed)), "G4 D4 C5- A4- G4 C5 C5- A4- A4 E4 G4- C4- D4- G5- G5 D5-");
}

#[test]
fn hear_prints_notes_writes_valid_wav_and_never_prints_the_key() {
    let d = scratch("hear-wav");
    let seed = good_seed(&mut Rng(78));
    let key = write_key(&d, "k", &seed);
    let wav = d.join("t.wav");
    let o = run(&d, &["hear", "-k", s(&key), "--wav", s(&wav)], None);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8(o.stdout).unwrap();
    assert_eq!(out.trim(), earworm::notes_text(&earworm::tune(&seed)));
    let w = std::fs::read(&wav).unwrap();
    assert_eq!(&w[..4], b"RIFF");
    assert_eq!(&w[8..12], b"WAVE");
    assert_eq!(u32::from_le_bytes(w[4..8].try_into().unwrap()) as usize, w.len() - 8);
    let hexkey = octavo_n5_file::hex(&seed);
    assert!(!out.contains(&hexkey) && !String::from_utf8_lossy(&o.stderr).contains(&hexkey));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn hear_refuses_weak_seed_and_bad_program_and_writes_nothing() {
    let d = scratch("hear-weak");
    let weak = write_key(&d, "weak", &[0u8; 128]);
    let wav = d.join("w.wav");
    let o = run(&d, &["hear", "-k", s(&weak), "--wav", s(&wav)], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty(), "no notes for a refused key");
    assert!(!wav.exists());
    let good = write_key(&d, "good", &good_seed(&mut Rng(79)));
    let o = run(&d, &["hear", "-k", s(&good), "--midi", s(&d.join("m.mid")), "--program", "128"], None);
    assert_eq!(o.status.code(), Some(2), "--program is 0..=127");
    assert!(!d.join("m.mid").exists());
    let _ = std::fs::remove_dir_all(&d);
}
