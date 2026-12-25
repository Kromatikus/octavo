//! Octavo N6 Chunked Streaming AEAD (`SN6F` wire format).
//!
//! Bounded-memory `Read`/`Write` authenticated streaming over N6 POLYVAL-SIV, supporting
//! both single-threaded (`O(chunk_size)`) and zero-dependency multi-threaded wave
//! processing via `std::thread::scope` (`O(threads * chunk_size)`, 100% byte-identical
//! to single-threaded output):
//! - Domain separation: `"OCTAVO-N6-STREAM-V1"` derives a stream-specific master key
//!   via SHA-256 so `SN6C` and `SN6F` never share keys.
//! - Header (25 bytes):
//!   `b"SN6F" (4) || VERSION (0x01, 1) || chunk_size (u32le, 4) || nonce (16)`
//! - Chunks: each chunk `i = 0, 1, ...` is framed as:
//!   `flags (1: 0x00=intermediate, 0x01=final) || ct_len (u32le, 4) || tag (32) || ct (ct_len)`
//! - Per-chunk AAD binds the full 25-byte header, `SHA-256(user_aad)`, `u64le(chunk_idx)`,
//!   and `flags`, and per-chunk nonce is derived via SHA-256 from `"SN6F/CHUNK-NONCE-V1"`,
//!   header, `chunk_idx`, and `flags`.
//! - Truncation, extension (trailing bytes), chunk reordering, chunk duplication, or
//!   flipping any header/AAD/flag/ciphertext/tag bit all fail authentication cleanly.
//!
//! Homemade and not cryptanalyzed. For real secrets use AES-GCM-SIV, age, or libsodium.

use crate::aead::{wipe_bytes, AeadError, N6Aead, TAG_LEN};
use crate::cipher::{Backend, KEY_LEN, NONCE_LEN};
use crate::polyval::PolyvalBackend;
use crate::sha256::Sha256;
use core::fmt;
use std::io::{self, Read, Write};

pub const MAGIC: &[u8; 4] = b"SN6F";
pub const VERSION: u8 = 0x01;
pub const DOMAIN: &[u8] = b"OCTAVO-N6-STREAM-V1";
pub const HEADER_LEN: usize = 4 + 1 + 4 + NONCE_LEN; // 25 bytes
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024; // 64 KiB
pub const MIN_CHUNK_SIZE: usize = 1024; // 1 KiB
pub const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024; // 16 MiB

const FLAG_INTERMEDIATE: u8 = 0x00;
const FLAG_FINAL: u8 = 0x01;

/// Resolve a requested thread count: `0` auto-detects available parallelism, `>= 1` uses exact count.
pub fn resolve_threads(threads: usize) -> usize {
    if threads == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        threads
    }
}

#[derive(Debug)]
pub enum StreamError {
    BadFormat(&'static str),
    AuthFailed,
    Truncated,
    TrailingData,
    Io(io::Error),
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StreamError::BadFormat(msg) => write!(f, "invalid SN6F stream format: {}", msg),
            StreamError::AuthFailed => write!(f, "stream chunk authentication failed"),
            StreamError::Truncated => write!(f, "stream truncated before final chunk"),
            StreamError::TrailingData => write!(f, "unexpected trailing data after final chunk"),
            StreamError::Io(e) => write!(f, "I/O error: {}", e),
        }
    }
}

impl std::error::Error for StreamError {}

impl From<io::Error> for StreamError {
    fn from(e: io::Error) -> Self {
        StreamError::Io(e)
    }
}

fn read_up_to<R: Read>(reader: &mut R, dst: &mut [u8]) -> io::Result<usize> {
    let mut total = 0usize;
    while total < dst.len() {
        match reader.read(&mut dst[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn chunk_aad_and_nonce(
    header: &[u8; HEADER_LEN],
    aad_hash: &[u8; 32],
    chunk_idx: u64,
    flags: u8,
) -> ([u8; HEADER_LEN + 32 + 8 + 1], [u8; NONCE_LEN]) {
    let mut chunk_aad = [0u8; HEADER_LEN + 32 + 8 + 1];
    chunk_aad[0..HEADER_LEN].copy_from_slice(header);
    chunk_aad[HEADER_LEN..HEADER_LEN + 32].copy_from_slice(aad_hash);
    chunk_aad[HEADER_LEN + 32..HEADER_LEN + 40].copy_from_slice(&chunk_idx.to_le_bytes());
    chunk_aad[HEADER_LEN + 40] = flags;

    let mut h = Sha256::new();
    h.update(b"SN6F/CHUNK-NONCE-V1\0");
    h.update(header);
    h.update(&chunk_idx.to_le_bytes());
    h.update(&[flags]);
    let digest = h.finalize();
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&digest[..NONCE_LEN]);
    (chunk_aad, nonce)
}

/// Keyed Octavo N6 chunked streaming AEAD (`SN6F`).
pub struct N6Stream {
    aead: N6Aead,
}

impl N6Stream {
    pub fn new(master_key: &[u8; KEY_LEN]) -> Self {
        let mut h = Sha256::new();
        h.update(DOMAIN);
        h.update(&[0u8]);
        h.update(master_key);
        let mut sk = h.finalize();
        let aead = N6Aead::new(&sk);
        wipe_bytes(&mut sk);
        Self { aead }
    }

    /// Encrypt a stream in constant memory (`O(chunk_size)`) using the best supported backends.
    pub fn encrypt_stream<R: Read, W: Write>(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        chunk_size: usize,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<u64, StreamError> {
        self.encrypt_stream_with_backend(
            nonce,
            aad,
            chunk_size,
            reader,
            writer,
            Backend::best(),
            PolyvalBackend::best(),
        )
    }

    /// Encrypt a stream using explicit backends (single-threaded).
    pub fn encrypt_stream_with_backend<R: Read, W: Write>(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        chunk_size: usize,
        reader: &mut R,
        writer: &mut W,
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<u64, StreamError> {
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(StreamError::BadFormat("chunk_size out of valid range"));
        }

        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(MAGIC);
        header[4] = VERSION;
        header[5..9].copy_from_slice(&(chunk_size as u32).to_le_bytes());
        header[9..25].copy_from_slice(nonce);
        writer.write_all(&header)?;

        let aad_hash = {
            let mut h = Sha256::new();
            h.update(aad);
            h.finalize()
        };
        let mut buf = vec![0u8; chunk_size + 1];
        let mut filled = read_up_to(reader, &mut buf)?;
        let mut chunk_idx = 0u64;
        let mut total_plain = 0u64;

        loop {
            let is_final = filled <= chunk_size;
            let flags = if is_final { FLAG_FINAL } else { FLAG_INTERMEDIATE };
            let take = if is_final { filled } else { chunk_size };

            let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, chunk_idx, flags);
            let (tag, ct) = self.aead.seal_detached_with_backend(
                &c_nonce,
                &c_aad,
                &buf[..take],
                backend,
                pv_backend,
            );

            writer.write_all(&[flags])?;
            writer.write_all(&(ct.len() as u32).to_le_bytes())?;
            writer.write_all(&tag)?;
            writer.write_all(&ct)?;

            total_plain += take as u64;
            chunk_idx += 1;

            if is_final {
                break;
            }
            buf[0] = buf[chunk_size];
            let n = read_up_to(reader, &mut buf[1..])?;
            filled = 1 + n;
        }

        wipe_bytes(&mut buf);
        Ok(total_plain)
    }

    /// Encrypt a stream using `threads` worker threads (`0` = auto) with best backends.
    ///
    /// Processes waves of up to `threads * 2` chunks in parallel via `std::thread::scope`,
    /// keeping memory bounded to `O(threads * chunk_size)` and writing chunks strictly in
    /// order so the output is 100% byte-identical to single-threaded `encrypt_stream`.
    pub fn encrypt_stream_parallel<R: Read, W: Write>(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        chunk_size: usize,
        threads: usize,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<u64, StreamError> {
        self.encrypt_stream_parallel_with_backend(
            nonce,
            aad,
            chunk_size,
            threads,
            reader,
            writer,
            Backend::best(),
            PolyvalBackend::best(),
        )
    }

    /// Encrypt a stream in parallel using explicit backends.
    #[allow(clippy::too_many_arguments)]
    pub fn encrypt_stream_parallel_with_backend<R: Read, W: Write>(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        chunk_size: usize,
        threads: usize,
        reader: &mut R,
        writer: &mut W,
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<u64, StreamError> {
        let eff_threads = resolve_threads(threads);
        if eff_threads <= 1 {
            return self.encrypt_stream_with_backend(
                nonce, aad, chunk_size, reader, writer, backend, pv_backend,
            );
        }

        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(StreamError::BadFormat("chunk_size out of valid range"));
        }

        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(MAGIC);
        header[4] = VERSION;
        header[5..9].copy_from_slice(&(chunk_size as u32).to_le_bytes());
        header[9..25].copy_from_slice(nonce);
        writer.write_all(&header)?;

        let aad_hash = {
            let mut h = Sha256::new();
            h.update(aad);
            h.finalize()
        };

        let wave_mult = if chunk_size <= 256 * 1024 { 16 } else { 2 };
        let wave_cap = eff_threads.saturating_mul(wave_mult).max(2);
        let mut carry: Option<u8> = None;
        let mut chunk_idx = 0u64;
        let mut total_plain = 0u64;
        let mut done = false;

        let mut wave_buf = vec![0u8; wave_cap * chunk_size + 1];
        while !done {
            let max_read = wave_cap * chunk_size + 1;
            let filled = if let Some(c) = carry.take() {
                wave_buf[0] = c;
                1 + read_up_to(reader, &mut wave_buf[1..max_read])?
            } else {
                read_up_to(reader, &mut wave_buf[..max_read])?
            };

            let mut meta: Vec<(u64, u8, usize, usize)> = Vec::with_capacity(wave_cap);
            if filled == 0 {
                meta.push((chunk_idx, FLAG_FINAL, 0, 0));
                chunk_idx += 1;
                done = true;
            } else {
                let mut off = 0usize;
                while off < filled && meta.len() < wave_cap {
                    let rem = filled - off;
                    if rem > chunk_size {
                        meta.push((chunk_idx, FLAG_INTERMEDIATE, off, chunk_size));
                        chunk_idx += 1;
                        off += chunk_size;
                    } else {
                        meta.push((chunk_idx, FLAG_FINAL, off, rem));
                        chunk_idx += 1;
                        off += rem;
                        done = true;
                        break;
                    }
                }
                if !done && off < filled {
                    // Exactly 1 lookahead byte remains at wave_buf[off]
                    carry = Some(wave_buf[off]);
                }
            }

            let n_items = meta.len();
            let workers = eff_threads.min(n_items);
            let mut outputs: Vec<(u8, [u8; TAG_LEN], Vec<u8>)> =
                vec![(0u8, [0u8; TAG_LEN], Vec::new()); n_items];

            if workers <= 1 {
                for (slot, &(idx, flags, off, len)) in outputs.iter_mut().zip(meta.iter()) {
                    let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, idx, flags);
                    let (tag, ct) = self.aead.seal_detached_with_backend(
                        &c_nonce,
                        &c_aad,
                        &wave_buf[off..off + len],
                        backend,
                        pv_backend,
                    );
                    *slot = (flags, tag, ct);
                }
            } else {
                let per_worker = n_items.div_ceil(workers);
                let aead = &self.aead;
                let hdr_ref = &header;
                let aad_ref = &aad_hash;
                let buf_ref = &wave_buf[..filled];
                std::thread::scope(|s| {
                    let mut meta_chunks = meta.chunks(per_worker);
                    let mut out_chunks = outputs.chunks_mut(per_worker);
                    while let (Some(m_slice), Some(out_slice)) =
                        (meta_chunks.next(), out_chunks.next())
                    {
                        s.spawn(move || {
                            for (slot, &(idx, flags, off, len)) in
                                out_slice.iter_mut().zip(m_slice.iter())
                            {
                                let (c_aad, c_nonce) =
                                    chunk_aad_and_nonce(hdr_ref, aad_ref, idx, flags);
                                let (tag, ct) = aead.seal_detached_with_backend(
                                    &c_nonce,
                                    &c_aad,
                                    &buf_ref[off..off + len],
                                    backend,
                                    pv_backend,
                                );
                                *slot = (flags, tag, ct);
                            }
                        });
                    }
                });
            }

            wipe_bytes(&mut wave_buf[..filled]);

            for (flags, tag, ct) in outputs {
                writer.write_all(&[flags])?;
                writer.write_all(&(ct.len() as u32).to_le_bytes())?;
                writer.write_all(&tag)?;
                writer.write_all(&ct)?;
                total_plain += ct.len() as u64;
            }
        }

        Ok(total_plain)
    }

    /// Decrypt and authenticate a stream in constant memory (`O(chunk_size)`) using best backends.
    ///
    /// Each chunk's POLYVAL-SIV tag is verified before that chunk's plaintext bytes are written
    /// to `writer`. However, because chunks are emitted incrementally as they authenticate, if a
    /// **later** chunk fails authentication, the stream is truncated, or trailing bytes appear
    /// after the final chunk, earlier authenticated chunks will already have been written to
    /// `writer`. Callers that require all-or-nothing whole-stream release (such as writing to
    /// `stdout` or replacing an existing file) should write to a temporary buffer or temporary
    /// file and commit/emit only after `decrypt_stream` returns `Ok`.
    pub fn decrypt_stream<R: Read, W: Write>(
        &self,
        aad: &[u8],
        reader: &mut R,
        writer: &mut W,
    ) -> Result<u64, StreamError> {
        self.decrypt_stream_with_backend(aad, reader, writer, Backend::best(), PolyvalBackend::best())
    }

    /// Decrypt and authenticate a stream using explicit backends (single-threaded).
    pub fn decrypt_stream_with_backend<R: Read, W: Write>(
        &self,
        aad: &[u8],
        reader: &mut R,
        writer: &mut W,
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<u64, StreamError> {
        let mut header = [0u8; HEADER_LEN];
        let hn = read_up_to(reader, &mut header)?;
        if hn < HEADER_LEN {
            return Err(StreamError::BadFormat("header shorter than 25 bytes"));
        }
        if &header[0..4] != MAGIC {
            return Err(StreamError::BadFormat("bad magic (expected SN6F)"));
        }
        if header[4] != VERSION {
            return Err(StreamError::BadFormat("unsupported version"));
        }
        let chunk_size = u32::from_le_bytes([header[5], header[6], header[7], header[8]]) as usize;
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(StreamError::BadFormat("chunk_size out of valid range"));
        }

        let aad_hash = {
            let mut h = Sha256::new();
            h.update(aad);
            h.finalize()
        };
        let mut ct_buf = vec![0u8; chunk_size];
        let mut chunk_idx = 0u64;
        let mut total_plain = 0u64;

        loop {
            let mut prefix = [0u8; 5];
            let pn = read_up_to(reader, &mut prefix)?;
            if pn == 0 {
                return Err(StreamError::Truncated);
            }
            if pn < 5 {
                return Err(StreamError::Truncated);
            }
            let flags = prefix[0];
            if flags != FLAG_INTERMEDIATE && flags != FLAG_FINAL {
                return Err(StreamError::BadFormat("invalid chunk flag"));
            }
            let ct_len = u32::from_le_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
            if ct_len > chunk_size {
                return Err(StreamError::BadFormat("chunk exceeds declared chunk_size"));
            }
            if flags == FLAG_INTERMEDIATE && ct_len != chunk_size {
                return Err(StreamError::BadFormat("non-final chunk shorter than chunk_size"));
            }

            let mut tag = [0u8; TAG_LEN];
            if read_up_to(reader, &mut tag)? < TAG_LEN {
                return Err(StreamError::Truncated);
            }
            if read_up_to(reader, &mut ct_buf[..ct_len])? < ct_len {
                return Err(StreamError::Truncated);
            }

            let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, chunk_idx, flags);
            let mut pt = self
                .aead
                .open_detached_with_backend(
                    &c_nonce,
                    &c_aad,
                    &tag,
                    &ct_buf[..ct_len],
                    backend,
                    pv_backend,
                )
                .map_err(|e| match e {
                    AeadError::AuthFailed => StreamError::AuthFailed,
                    AeadError::BadFormat => StreamError::BadFormat("inner AEAD format error"),
                })?;

            writer.write_all(&pt)?;
            wipe_bytes(&mut pt);

            total_plain += ct_len as u64;
            chunk_idx += 1;

            if flags == FLAG_FINAL {
                let mut extra = [0u8; 1];
                if read_up_to(reader, &mut extra)? > 0 {
                    return Err(StreamError::TrailingData);
                }
                break;
            }
        }

        wipe_bytes(&mut ct_buf);
        Ok(total_plain)
    }

    /// Decrypt and authenticate a stream using `threads` worker threads (`0` = auto).
    ///
    /// Processes waves of up to `threads * 2` chunks in parallel via `std::thread::scope`,
    /// verifying every chunk's POLYVAL-SIV tag before writing plaintext in order and
    /// wiping any decrypted buffers if any chunk in the wave fails authentication.
    pub fn decrypt_stream_parallel<R: Read, W: Write>(
        &self,
        aad: &[u8],
        threads: usize,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<u64, StreamError> {
        self.decrypt_stream_parallel_with_backend(
            aad,
            threads,
            reader,
            writer,
            Backend::best(),
            PolyvalBackend::best(),
        )
    }

    /// Decrypt and authenticate a stream in parallel using explicit backends.
    pub fn decrypt_stream_parallel_with_backend<R: Read, W: Write>(
        &self,
        aad: &[u8],
        threads: usize,
        reader: &mut R,
        writer: &mut W,
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<u64, StreamError> {
        let eff_threads = resolve_threads(threads);
        if eff_threads <= 1 {
            return self.decrypt_stream_with_backend(aad, reader, writer, backend, pv_backend);
        }

        let mut header = [0u8; HEADER_LEN];
        let hn = read_up_to(reader, &mut header)?;
        if hn < HEADER_LEN {
            return Err(StreamError::BadFormat("header shorter than 25 bytes"));
        }
        if &header[0..4] != MAGIC {
            return Err(StreamError::BadFormat("bad magic (expected SN6F)"));
        }
        if header[4] != VERSION {
            return Err(StreamError::BadFormat("unsupported version"));
        }
        let chunk_size = u32::from_le_bytes([header[5], header[6], header[7], header[8]]) as usize;
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(StreamError::BadFormat("chunk_size out of valid range"));
        }

        let aad_hash = {
            let mut h = Sha256::new();
            h.update(aad);
            h.finalize()
        };

        let wave_mult = if chunk_size <= 256 * 1024 { 16 } else { 2 };
        let wave_cap = eff_threads.saturating_mul(wave_mult).max(2);
        let mut chunk_idx = 0u64;
        let mut total_plain = 0u64;
        let mut saw_final = false;

        while !saw_final {
            let mut wave: Vec<(u64, u8, [u8; TAG_LEN], Vec<u8>)> = Vec::with_capacity(wave_cap);
            let mut read_err: Option<StreamError> = None;

            while wave.len() < wave_cap {
                let mut prefix = [0u8; 5];
                let pn = read_up_to(reader, &mut prefix)?;
                if pn == 0 || pn < 5 {
                    read_err = Some(StreamError::Truncated);
                    break;
                }
                let flags = prefix[0];
                if flags != FLAG_INTERMEDIATE && flags != FLAG_FINAL {
                    read_err = Some(StreamError::BadFormat("invalid chunk flag"));
                    break;
                }
                let ct_len =
                    u32::from_le_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
                if ct_len > chunk_size {
                    read_err = Some(StreamError::BadFormat("chunk exceeds declared chunk_size"));
                    break;
                }
                if flags == FLAG_INTERMEDIATE && ct_len != chunk_size {
                    read_err = Some(StreamError::BadFormat(
                        "non-final chunk shorter than chunk_size",
                    ));
                    break;
                }

                let mut tag = [0u8; TAG_LEN];
                if read_up_to(reader, &mut tag)? < TAG_LEN {
                    read_err = Some(StreamError::Truncated);
                    break;
                }
                let mut ct = vec![0u8; ct_len];
                if read_up_to(reader, &mut ct)? < ct_len {
                    read_err = Some(StreamError::Truncated);
                    break;
                }

                wave.push((chunk_idx, flags, tag, ct));
                chunk_idx += 1;

                if flags == FLAG_FINAL {
                    let mut extra = [0u8; 1];
                    if read_up_to(reader, &mut extra)? > 0 {
                        read_err = Some(StreamError::TrailingData);
                    }
                    saw_final = true;
                    break;
                }
            }

            // If we read any chunks before hitting a framing/truncation error, still reject
            // cleanly without emitting unverified data; if no chunks were read, return the error.
            if let Some(err) = read_err {
                if wave.is_empty() {
                    return Err(err);
                }
                // Check if an earlier chunk in this wave already failed authentication so
                // tampered-then-truncated streams still report AuthFailed cleanly.
                let mut first_auth_err: Option<StreamError> = None;
                for (idx, flags, tag, ct) in &wave {
                    let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, *idx, *flags);
                    match self.aead.open_detached_with_backend(
                        &c_nonce, &c_aad, tag, ct, backend, pv_backend,
                    ) {
                        Ok(mut pt) => wipe_bytes(&mut pt),
                        Err(AeadError::AuthFailed) => {
                            first_auth_err = Some(StreamError::AuthFailed);
                            break;
                        }
                        Err(AeadError::BadFormat) => {
                            first_auth_err =
                                Some(StreamError::BadFormat("inner AEAD format error"));
                            break;
                        }
                    }
                }
                return Err(first_auth_err.unwrap_or(err));
            }

            let n_items = wave.len();
            let workers = eff_threads.min(n_items);
            let mut results: Vec<Result<Vec<u8>, AeadError>> =
                (0..n_items).map(|_| Ok(Vec::new())).collect();

            if workers <= 1 {
                for (slot, (idx, flags, tag, ct)) in results.iter_mut().zip(wave.iter()) {
                    let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, *idx, *flags);
                    *slot = self.aead.open_detached_with_backend(
                        &c_nonce, &c_aad, tag, ct, backend, pv_backend,
                    );
                }
            } else {
                let per_worker = n_items.div_ceil(workers);
                let aead = &self.aead;
                let hdr_ref = &header;
                let aad_ref = &aad_hash;
                std::thread::scope(|s| {
                    let mut wave_chunks = wave.chunks(per_worker);
                    let mut res_chunks = results.chunks_mut(per_worker);
                    while let (Some(in_slice), Some(out_slice)) =
                        (wave_chunks.next(), res_chunks.next())
                    {
                        s.spawn(move || {
                            for (slot, (idx, flags, tag, ct)) in
                                out_slice.iter_mut().zip(in_slice.iter())
                            {
                                let (c_aad, c_nonce) =
                                    chunk_aad_and_nonce(hdr_ref, aad_ref, *idx, *flags);
                                *slot = aead.open_detached_with_backend(
                                    &c_nonce, &c_aad, tag, ct, backend, pv_backend,
                                );
                            }
                        });
                    }
                });
            }

            // If any chunk in the wave failed authentication, wipe all decrypted buffers and fail.
            if let Some(first_err) = results.iter().find_map(|r| r.as_ref().err().copied()) {
                for res in results.iter_mut() {
                    if let Ok(ref mut pt) = res {
                        wipe_bytes(pt);
                    }
                }
                return Err(match first_err {
                    AeadError::AuthFailed => StreamError::AuthFailed,
                    AeadError::BadFormat => StreamError::BadFormat("inner AEAD format error"),
                });
            }

            for res in results {
                let mut pt = res.unwrap();
                writer.write_all(&pt)?;
                total_plain += pt.len() as u64;
                wipe_bytes(&mut pt);
            }
        }

        Ok(total_plain)
    }

    /// Buffered convenience: encrypt bytes into an `SN6F` Vec (single-threaded).
    pub fn seal_bytes(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        chunk_size: usize,
    ) -> Result<Vec<u8>, StreamError> {
        self.seal_bytes_with_backend(
            nonce,
            aad,
            plaintext,
            chunk_size,
            Backend::best(),
            PolyvalBackend::best(),
        )
    }

    pub fn seal_bytes_with_backend(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        chunk_size: usize,
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<Vec<u8>, StreamError> {
        self.seal_bytes_parallel_with_backend(
            nonce, aad, plaintext, chunk_size, 1, backend, pv_backend,
        )
    }

    /// Buffered convenience: encrypt bytes into an `SN6F` Vec using `threads` workers (`0` = auto).
    pub fn seal_bytes_parallel(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        chunk_size: usize,
        threads: usize,
    ) -> Result<Vec<u8>, StreamError> {
        self.seal_bytes_parallel_with_backend(
            nonce,
            aad,
            plaintext,
            chunk_size,
            threads,
            Backend::best(),
            PolyvalBackend::best(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_bytes_parallel_with_backend(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
        chunk_size: usize,
        threads: usize,
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<Vec<u8>, StreamError> {
        let mut cursor = io::Cursor::new(plaintext);
        let chunks_est = plaintext.len().div_ceil(chunk_size.max(1)).max(1);
        let mut out = Vec::with_capacity(plaintext.len() + HEADER_LEN + chunks_est * (5 + TAG_LEN));
        self.encrypt_stream_parallel_with_backend(
            nonce,
            aad,
            chunk_size,
            threads,
            &mut cursor,
            &mut out,
            backend,
            pv_backend,
        )?;
        Ok(out)
    }

    /// Buffered convenience: all-or-nothing decryption of an `SN6F` byte slice (single-threaded).
    pub fn open_bytes(&self, aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, StreamError> {
        self.open_bytes_with_backend(aad, blob, Backend::best(), PolyvalBackend::best())
    }

    pub fn open_bytes_with_backend(
        &self,
        aad: &[u8],
        blob: &[u8],
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<Vec<u8>, StreamError> {
        self.open_bytes_parallel_with_backend(aad, blob, 1, backend, pv_backend)
    }

    /// Buffered convenience: all-or-nothing parallel decryption of an `SN6F` byte slice.
    pub fn open_bytes_parallel(
        &self,
        aad: &[u8],
        blob: &[u8],
        threads: usize,
    ) -> Result<Vec<u8>, StreamError> {
        self.open_bytes_parallel_with_backend(
            aad,
            blob,
            threads,
            Backend::best(),
            PolyvalBackend::best(),
        )
    }

    pub fn open_bytes_parallel_with_backend(
        &self,
        aad: &[u8],
        blob: &[u8],
        threads: usize,
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<Vec<u8>, StreamError> {
        let mut cursor = io::Cursor::new(blob);
        let mut out = Vec::with_capacity(blob.len());
        match self.decrypt_stream_parallel_with_backend(
            aad,
            threads,
            &mut cursor,
            &mut out,
            backend,
            pv_backend,
        ) {
            Ok(_) => Ok(out),
            Err(e) => {
                wipe_bytes(&mut out);
                Err(e)
            }
        }
    }
}
