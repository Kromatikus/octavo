//! Attack round 2 probes for 0x22 (lab only). usage: n3attack2probe rng | rss <MiB>
//! rng: seal_random once and print the result (run with LD_PRELOAD=libfailrng.so to make getrandom(2) fail).
//! rss: open() / open_stream_provisional() of a never-valid blob of ~MiB (header ok, rest zero) and report the
//! peak-RSS growth and time: shows what an unauthenticated blob costs the opener.
//! Homemade; for real secrets use AES-GCM-SIV, age, or libsodium.
use octavo_n4::aead_pvseg::AeadPvSeg;
use std::time::Instant;

fn hwm_kib() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines().find(|l| l.starts_with("VmHWM:")).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse().ok()).unwrap_or(0)
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let seed: [u8; 128] = core::array::from_fn(|i| (i as u8) ^ 0x3C);
    let k = AeadPvSeg::new(&seed);
    match a.get(1).map(|s| s.as_str()) {
        Some("rng") => match k.seal_random(b"ad", b"secret", 1) {
            Ok(b) => println!("seal_random: Ok, blob {} bytes, nonce {:02x?}", b.len(), &b[7..23]),
            Err(e) => println!("seal_random: Err({e:?})"),
        },
        Some("rss") => {
            let mib: usize = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(128);
            let total = mib << 20;
            let mut blob = vec![0u8; total];
            blob[..5].copy_from_slice(b"SN4C/");
            blob[5] = 0x22;
            blob[6] = 3;
            let base = hwm_kib();
            let t = Instant::now();
            let r = k.open(b"", &blob, 8);
            let dt = t.elapsed();
            let after_open = hwm_kib();
            println!("open: {:?} in {:.1} ms, VmHWM {} KiB -> {} KiB (blob {} MiB)", r.map(|v| v.len()), dt.as_secs_f64() * 1e3, base, after_open, mib);
            let t = Instant::now();
            let mut n = 0usize;
            let r = k.open_stream_provisional(b"", &blob, 8, &mut |p| n += p.bytes.len());
            let dt = t.elapsed();
            println!("stream: {:?} (sink bytes {}) in {:.1} ms, VmHWM {} KiB -> {} KiB", r, n, dt.as_secs_f64() * 1e3, after_open, hwm_kib());
        }
        _ => eprintln!("usage: n3attack2probe rng | rss <MiB>"),
    }
}
