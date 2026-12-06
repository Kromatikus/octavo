//! octavo-n5 support for the N5 0x32 streaming POLYVAL-SIV AEAD (N5-POLYVAL-SIV-STREAM).
//!
//! This is a whole-message blob (`SN5C/` || 0x32 || size_code || nonce || segments ||
//! final_tag). The default octavo-n5 path remains SN5F v1 over 0x2E; this module is used
//! when the caller seals with `--format 0x32`, or when `open` sees an `SN5C/` / 0x32
//! header.
//!
//! Seal streams with bounded memory (one pass, one-segment lookahead). Open is
//! all-or-nothing: the final tag is checked before any decrypt, segments are
//! decrypted in batches into a private temporary file, and that file is published
//! only after every segment verifies. There is no 1 GiB cap on this path.
//!
//! **Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.**

use crate::format::{self, FileError, Summary, FILE_NONCE_LEN};
use crate::fsio::TempOut;
use octavo_n5::aead::{Aead, AeadError, AEAD_NONCE_LEN};
use octavo_n5::aead_pvseg::{AeadPvSeg, StreamError, PVS_FORMAT, SIZE_CODES, STREAM_MAX_TAG_LIST};
use octavo_n5::{SEED_LEN, SPONGE_PREFIX};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Map a `--chunk-size` to a 0x32 size code, or explain the four allowed sizes.
pub fn size_code_from_chunk(chunk_size: usize) -> Result<u8, String> {
    for (i, &s) in SIZE_CODES.iter().enumerate() {
        if s == chunk_size {
            return Ok(i as u8);
        }
    }
    Err(format!(
        "for --format 0x32, --chunk-size must be one of 32768, 65536, 131072, or 262144 (32/64/128/256 KiB), got {chunk_size}"
    ))
}

pub fn map_err(e: AeadError) -> FileError {
    match e {
        AeadError::BadPrefix => FileError::Format(
            "bad magic or prefix (expected an SN5C/ 0x32 blob, or an SN5F/ file)".into(),
        ),
        AeadError::BadFormat => FileError::Format("not a valid N5 0x32 (POLYVAL-SIV-STREAM) blob".into()),
        AeadError::TooShort => FileError::Format("0x32 blob is shorter than the 87-byte minimum".into()),
        AeadError::TooLong => FileError::Format(format!(
            "0x32 message is too large (over the in-memory 1 GiB cap, or the streaming tag list would exceed {} MiB)",
            STREAM_MAX_TAG_LIST / (1024 * 1024)
        )),
        AeadError::AuthFailed => FileError::Auth(0),
        AeadError::Entropy => FileError::Format("OS RNG failed while sealing a 0x32 blob".into()),
        AeadError::Internal => FileError::Format("internal error in the 0x32 AEAD".into()),
    }
}

pub fn map_stream_err(e: StreamError) -> FileError {
    match e {
        StreamError::Aead(e) => map_err(e),
        StreamError::Io(e) => FileError::Io(e),
    }
}

/// Seal a message as an N5 0x32 blob with bounded memory. One pass over the
/// input (one-segment lookahead). stdin is accepted; the input need not be
/// seekable. Output bytes match the in-memory sealer for every size that
/// sealer supports.
pub fn seal_stream<R: Read, W: Write + ?Sized>(
    seed: &[u8; SEED_LEN],
    r: R,
    w: &mut W,
    chunk_size: usize,
    user_ad: &[u8],
    file_nonce: &[u8; FILE_NONCE_LEN],
    threads: usize,
) -> Result<Summary, FileError> {
    let code = size_code_from_chunk(chunk_size).map_err(FileError::Format)?;
    debug_assert_eq!(FILE_NONCE_LEN, AEAD_NONCE_LEN);
    let aead = AeadPvSeg::new(seed);
    let sum = aead
        .seal_reader(file_nonce, user_ad, r, w, code, threads)
        .map_err(map_stream_err)?;
    Ok(Summary {
        chunks: sum.nseg,
        bytes: sum.msg_len,
    })
}

/// Open a complete 0x32 blob already in memory. Returns plaintext only if the
/// final tag and every segment verify. This in-memory helper still uses the
/// crate's 1 GiB cap; octavo-n5 itself uses [`open_seek`].
pub fn open_blob(
    seed: &[u8; SEED_LEN],
    ad: &[u8],
    blob: &[u8],
    threads: usize,
) -> Result<Vec<u8>, FileError> {
    if is_older_prefix(blob) {
        return Err(older_era_error(blob));
    }
    if blob.len() >= 6 && (&blob[..5] != SPONGE_PREFIX || blob[5] != PVS_FORMAT) {
        return Err(FileError::Format(
            "not an N5 0x32 (SN5C/ + 0x32) blob".into(),
        ));
    }
    let aead = AeadPvSeg::new(seed);
    aead.open(ad, blob, threads).map_err(map_err)
}

/// Open a seekable 0x32 blob with bounded memory. The reader must be positioned
/// at the start of the blob. Final tag is verified before any decrypt; plaintext
/// may be written to `w` in batches after that, so on `Err` the caller must
/// discard `w` (the CLI uses a private temp and publishes only on success).
pub fn open_seek<R: Read + Seek, W: Write + ?Sized>(
    seed: &[u8; SEED_LEN],
    r: &mut R,
    w: &mut W,
    user_ad: &[u8],
    threads: usize,
) -> Result<Summary, FileError> {
    let pos = r.stream_position()?;
    let mut peek = [0u8; 6];
    let npeek = r.read(&mut peek)?;
    r.seek(SeekFrom::Start(pos))?;
    if is_older_prefix(&peek[..npeek]) {
        return Err(older_era_error(&peek[..npeek]));
    }
    if npeek >= 6 && !is_pvseg_header(&peek[..npeek]) {
        return Err(FileError::Format(
            "not an N5 0x32 (SN5C/ + 0x32) blob".into(),
        ));
    }
    let aead = AeadPvSeg::new(seed);
    let sum = aead
        .open_seek(user_ad, r, w, threads)
        .map_err(map_stream_err)?;
    Ok(Summary {
        chunks: sum.nseg,
        bytes: sum.msg_len,
    })
}

/// Spool a non-seekable 0x32 blob to a private temp file in `dir` and rewind it.
/// The caller must keep the [`TempOut`] alive for the duration of [`open_seek`]
/// and drop it afterwards (it is never published).
pub fn spool_blob<R: Read>(already: &[u8], mut rest: R, dir: &Path) -> Result<TempOut, FileError> {
    let mut t = TempOut::new_in(dir, "octavo-n5-0x32-spool").map_err(FileError::Io)?;
    t.file.write_all(already)?;
    io::copy(&mut rest, &mut t.file)?;
    t.file.flush()?;
    t.file.seek(SeekFrom::Start(0))?;
    Ok(t)
}

/// Older Octavo magics this build refuses with a clear message (never as an auth failure).
const OLDER: [(&[u8; 5], &str); 4] = [
    (b"SN4F/", "an N4 (SN4F/) file; open it with octavo-n4"),
    (b"SN4C/", "an N4 (SN4C/) blob; open it with octavo-n4"),
    (b"SN3F/", "an N3 (SN3F/) file"),
    (b"SN3C/", "an N3 (SN3C/) blob"),
];

pub fn is_older_prefix(magic: &[u8]) -> bool {
    magic.len() >= 5 && OLDER.iter().any(|(m, _)| &magic[..5] == *m)
}

pub fn is_pvseg_header(hdr: &[u8]) -> bool {
    hdr.len() >= 6 && &hdr[..5] == SPONGE_PREFIX && hdr[5] == PVS_FORMAT
}

/// Clear error for an older (N4 / N3) file or cipher blob.
pub fn older_era_error(magic: &[u8]) -> FileError {
    let what = OLDER
        .iter()
        .find(|(m, _)| magic.len() >= 5 && &magic[..5] == *m)
        .map_or("an older Octavo file", |(_, w)| *w);
    FileError::Format(format!("this is {what}; this octavo-n5 build is N5 (SN5F/, SN5C/) and cannot open it"))
}

/// Peek the magic on a seekable reader and open either an SN5F v1 file or an
/// N5 0x32 blob. For 0x32, plaintext is written only after the final tag
/// verifies; on error the caller must discard `w`.
pub fn open_detected_seek<R: Read + Seek, W: Write + ?Sized>(
    seed: &[u8; SEED_LEN],
    r: &mut R,
    w: &mut W,
    user_ad: &[u8],
    threads: usize,
) -> Result<Summary, FileError> {
    let pos = r.stream_position()?;
    let mut peek = [0u8; 6];
    let npeek = r.read(&mut peek)?;
    r.seek(SeekFrom::Start(pos))?;
    let magic = &peek[..npeek];
    if is_older_prefix(magic) {
        return Err(older_era_error(magic));
    }
    if is_pvseg_header(magic) {
        return open_seek(seed, r, w, user_ad, threads);
    }
    let aead = Aead::new(seed).with_threads(1);
    format::open_stream(&aead, r, w, user_ad, threads)
}
