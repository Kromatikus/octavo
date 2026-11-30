use hull_lab::*;
/// N4 mode: lab round (with tie) matches python/octavo_n4.py, and a 1-byte S2 difference reaches 8 S boxes.
#[test]
fn n4_lab_matches_python_and_tie_spreads() {
    std::env::set_var("HULL_MODE", "n4");
    let (d, kf, vf) = data_paths();
    let p = Pub::load(&format!("{d}/pub.bin"));
    let keys = load_keys(&kf, 4);
    let txt = std::fs::read_to_string(vf).unwrap();
    let mut n = 0;
    for l in txt.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f[0] == "R2" { continue; }
        let i: usize = f[0].parse().unwrap();
        let mut pt = [0u8; 128]; pt.copy_from_slice(&unhex(f[1]));
        assert_eq!(&encrypt_rounds(&p, &keys[i], &pt, 16)[..], &unhex(f[2])[..]);
        n += 1;
    }
    assert_eq!(n, 4);
    for t in 0..8 { for a in 1..=255u8 {
        let mut g = [0u8; 128]; g[8 * 3 + t] = a; tie(&p, &mut g);
        assert_eq!(g.iter().filter(|&&x| x != 0).count(), 8);
    } }
}
