//! Check published N4 0x22 KATs via the crate API (CLI seed policy is skipped
//! because official vectors use structured lab seeds). Homemade; for real secrets
//! use AES-GCM-SIV, age, or libsodium.
use octavo_n4::aead_pvseg::AeadPvSeg;
use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s == "-" {
        return Ok(vec![]);
    }
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    // n4-pvseg-kat seal <seed> <nonce> <ad|-> <msg|-> <code>
    if args.get(1).map(|s| s.as_str()) != Some("seal") || args.len() != 7 {
        eprintln!("usage: n4-pvseg-kat seal <seed_hex> <nonce_hex> <ad_hex|-> <msg_hex|-> <size_code>");
        return ExitCode::from(2);
    }
    let seed_v = match unhex(&args[2]) {
        Ok(v) if v.len() == 128 => v,
        Ok(v) => {
            eprintln!("n4-pvseg-kat: seed must be 128 bytes (got {})", v.len());
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("n4-pvseg-kat: seed: {e}");
            return ExitCode::from(2);
        }
    };
    let mut seed = [0u8; 128];
    seed.copy_from_slice(&seed_v);
    let nonce_v = match unhex(&args[3]) {
        Ok(v) if v.len() == 16 => v,
        Ok(v) => {
            eprintln!("n4-pvseg-kat: nonce must be 16 bytes (got {})", v.len());
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("n4-pvseg-kat: nonce: {e}");
            return ExitCode::from(2);
        }
    };
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_v);
    let ad = match unhex(&args[4]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("n4-pvseg-kat: ad: {e}");
            return ExitCode::from(2);
        }
    };
    let msg = match unhex(&args[5]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("n4-pvseg-kat: msg: {e}");
            return ExitCode::from(2);
        }
    };
    let code: u8 = match args[6].parse() {
        Ok(c) if c <= 3 => c,
        _ => {
            eprintln!("n4-pvseg-kat: size_code must be 0..=3");
            return ExitCode::from(2);
        }
    };
    let a = AeadPvSeg::new(&seed);
    match a.seal_with_code(&nonce, &ad, &msg, code, 2) {
        Ok(blob) => match a.open(&ad, &blob, 2) {
            Ok(pt) if pt == msg => {
                if io::stdout().write_all(&blob).is_err() {
                    return ExitCode::from(3);
                }
                ExitCode::SUCCESS
            }
            Ok(_) => {
                eprintln!("n4-pvseg-kat: opened plaintext mismatch");
                ExitCode::from(1)
            }
            Err(e) => {
                eprintln!("n4-pvseg-kat: open: {e}");
                ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("n4-pvseg-kat: {e}");
            ExitCode::from(1)
        }
    }
}
