//! Standalone `octavo_n5_file` library: only `format` (SN5F v1 seal/open).
//!
//! The full crate in `lib.rs` adds `fsio`/`app`/`stream`, which use Unix-only
//! APIs (`O_TMPFILE`, `MetadataExt::ino`, ...). The N6 converter
//! (`n6/src/convert.rs`) only needs `format`, so this entry point keeps it
//! buildable on Windows too. `octavo-n5` binary still uses `lib.rs`.

pub mod format;
/// Older-magics helpers `format::parse_header` needs; kept here (not in
/// `stream`, which also pulls `fsio`/`TempOut`) so this lib stays Unix-free.
const OLDER: [(&[u8; 5], &str); 4] = [
    (b"SN4F/", "an N4 (SN4F/) file; open it with octavo-n4"),
    (b"SN4C/", "an N4 (SN4C/) blob; open it with octavo-n4"),
    (b"SN3F/", "an N3 (SN3F/) file"),
    (b"SN3C/", "an N3 (SN3C/) blob"),
];

pub fn is_older_prefix(magic: &[u8]) -> bool {
    magic.len() >= 5 && OLDER.iter().any(|(m, _)| &magic[..5] == *m)
}

pub fn older_era_error(magic: &[u8]) -> format::FileError {
    let what = OLDER
        .iter()
        .find(|(m, _)| magic.len() >= 5 && &magic[..5] == *m)
        .map_or("an older Octavo file", |(_, w)| *w);
    format::FileError::Format(format!(
        "this is {what}; this octavo-n5 build is N5 (SN5F/, SN5C/) and cannot open it"
    ))
}
