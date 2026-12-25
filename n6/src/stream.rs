//! Octavo N6 Chunked Streaming AEAD (`SN6F` wire format).
//!
//! Bounded-memory `Read`/`Write` authenticated streaming over N6 POLYVAL-SIV, supporting
//! both single-threaded (`O(chunk_size)`) and zero-dependency multi-threaded wave
//! processing via `std::thread::scope` (`O(threads * chunk_size)`, zero per-chunk/per-wave
//! heap allocations, 100% byte-identical to single-threaded output):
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
const CHUNK_OVERHEAD: usize = 5 + TAG_LEN; // flags (1) + ct_len (4) + tag (32)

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

    /// Encrypt a stream using explicit backends (single-threaded, zero per-chunk heap allocations).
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
        let mut frame = vec![0u8; CHUNK_OVERHEAD + chunk_size];
        let mut filled = read_up_to(reader, &mut buf)?;
        let mut chunk_idx = 0u64;
        let mut total_plain = 0u64;

        loop {
            let is_final = filled <= chunk_size;
            let flags = if is_final { FLAG_FINAL } else { FLAG_INTERMEDIATE };
            let take = if is_final { filled } else { chunk_size };

            let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, chunk_idx, flags);
            let tag = self.aead.seal_detached_into(
                &c_nonce,
                &c_aad,
                &buf[..take],
                &mut frame[CHUNK_OVERHEAD..CHUNK_OVERHEAD + take],
                backend,
                pv_backend,
            );

            frame[0] = flags;
            frame[1..5].copy_from_slice(&(take as u32).to_le_bytes());
            frame[5..5 + TAG_LEN].copy_from_slice(&tag);
            writer.write_all(&frame[..CHUNK_OVERHEAD + take])?;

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
    /// Processes waves of chunks in parallel via `std::thread::scope` using persistent
    /// pre-allocated wave buffers (zero per-chunk or per-wave heap allocations), keeping
    /// memory bounded to `O(threads * chunk_size)` and writing chunks strictly in order
    /// so output is 100% byte-identical to single-threaded `encrypt_stream`.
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

    /// Encrypt a stream in parallel using explicit backends (zero per-chunk/per-wave allocations).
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
        let frame_stride = CHUNK_OVERHEAD + chunk_size;

        // Persistent wave buffers allocated once and reused across every wave.
        let mut wave_in = vec![0u8; wave_cap * chunk_size + 1];
        let mut wave_out = vec![0u8; wave_cap * frame_stride];
        let mut meta: Vec<(u64, u8, usize, usize)> = Vec::with_capacity(wave_cap);

        let mut carry: Option<u8> = None;
        let mut chunk_idx = 0u64;
        let mut total_plain = 0u64;
        let mut done = false;

        while !done {
            let max_read = wave_cap * chunk_size + 1;
            let filled = if let Some(c) = carry.take() {
                wave_in[0] = c;
                1 + read_up_to(reader, &mut wave_in[1..max_read])?
            } else {
                read_up_to(reader, &mut wave_in[..max_read])?
            };

            meta.clear();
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
                    // Exactly 1 lookahead byte remains at wave_in[off]
                    carry = Some(wave_in[off]);
                }
            }

            let n_items = meta.len();
            let workers = eff_threads.min(n_items);
            let wave_out_slice = &mut wave_out[..n_items * frame_stride];

            if workers <= 1 {
                for (k, &(idx, flags, off, len)) in meta.iter().enumerate() {
                    let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, idx, flags);
                    let slot = &mut wave_out_slice[k * frame_stride..k * frame_stride + CHUNK_OVERHEAD + len];
                    let tag = self.aead.seal_detached_into(
                        &c_nonce,
                        &c_aad,
                        &wave_in[off..off + len],
                        &mut slot[CHUNK_OVERHEAD..CHUNK_OVERHEAD + len],
                        backend,
                        pv_backend,
                    );
                    slot[0] = flags;
                    slot[1..5].copy_from_slice(&(len as u32).to_le_bytes());
                    slot[5..5 + TAG_LEN].copy_from_slice(&tag);
                }
            } else {
                let per_worker = n_items.div_ceil(workers);
                let aead = &self.aead;
                let hdr_ref = &header;
                let aad_ref = &aad_hash;
                let buf_ref = &wave_in[..filled];
                std::thread::scope(|s| {
                    let mut meta_chunks = meta.chunks(per_worker);
                    let mut out_chunks = wave_out_slice.chunks_mut(per_worker * frame_stride);
                    while let (Some(m_slice), Some(out_slice)) =
                        (meta_chunks.next(), out_chunks.next())
                    {
                        s.spawn(move || {
                            for (k, &(idx, flags, off, len)) in m_slice.iter().enumerate() {
                                let (c_aad, c_nonce) =
                                    chunk_aad_and_nonce(hdr_ref, aad_ref, idx, flags);
                                let base = k * frame_stride;
                                let slot = &mut out_slice[base..base + CHUNK_OVERHEAD + len];
                                let tag = aead.seal_detached_into(
                                    &c_nonce,
                                    &c_aad,
                                    &buf_ref[off..off + len],
                                    &mut slot[CHUNK_OVERHEAD..CHUNK_OVERHEAD + len],
                                    backend,
                                    pv_backend,
                                );
                                slot[0] = flags;
                                slot[1..5].copy_from_slice(&(len as u32).to_le_bytes());
                                slot[5..5 + TAG_LEN].copy_from_slice(&tag);
                            }
                        });
                    }
                });
            }

            wipe_bytes(&mut wave_in[..filled]);

            // All chunks 0..n_items-1 have exact length chunk_size, so wave_out[..total_framed]
            // is a single contiguous framed byte slice.
            let last_len = meta[n_items - 1].3;
            let total_framed = (n_items - 1) * frame_stride + CHUNK_OVERHEAD + last_len;
            writer.write_all(&wave_out[..total_framed])?;
            total_plain += ((n_items - 1) * chunk_size + last_len) as u64;
        }

        Ok(total_plain)
    }

    /// Decrypt and authenticate a stream in constant memory (`O(chunk_size)`) using best backends.
    pub fn decrypt_stream<R: Read, W: Write>(
        &self,
        aad: &[u8],
        reader: &mut R,
        writer: &mut W,
    ) -> Result<u64, StreamError> {
        self.decrypt_stream_with_backend(
            aad,
            reader,
            writer,
            Backend::best(),
            PolyvalBackend::best(),
        )
    }

    /// Decrypt and authenticate a stream using explicit backends (single-threaded, zero per-chunk allocations).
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
        let mut pt_buf = vec![0u8; chunk_size];
        let mut chunk_idx = 0u64;
        let mut total_plain = 0u64;

        loop {
            let mut prefix = [0u8; 5];
            let pn = read_up_to(reader, &mut prefix)?;
            if pn == 0 || pn < 5 {
                wipe_bytes(&mut ct_buf);
                wipe_bytes(&mut pt_buf);
                return Err(StreamError::Truncated);
            }
            let flags = prefix[0];
            if flags != FLAG_INTERMEDIATE && flags != FLAG_FINAL {
                wipe_bytes(&mut ct_buf);
                wipe_bytes(&mut pt_buf);
                return Err(StreamError::BadFormat("invalid chunk flag"));
            }
            let ct_len = u32::from_le_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
            if ct_len > chunk_size {
                wipe_bytes(&mut ct_buf);
                wipe_bytes(&mut pt_buf);
                return Err(StreamError::BadFormat("chunk length exceeds header chunk_size"));
            }

            let mut tag = [0u8; TAG_LEN];
            if read_up_to(reader, &mut tag)? < TAG_LEN {
                wipe_bytes(&mut ct_buf);
                wipe_bytes(&mut pt_buf);
                return Err(StreamError::Truncated);
            }

            if read_up_to(reader, &mut ct_buf[..ct_len])? < ct_len {
                wipe_bytes(&mut ct_buf);
                wipe_bytes(&mut pt_buf);
                return Err(StreamError::Truncated);
            }

            let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, chunk_idx, flags);
            if let Err(e) = self.aead.open_detached_into(
                &c_nonce,
                &c_aad,
                &tag,
                &ct_buf[..ct_len],
                &mut pt_buf[..ct_len],
                backend,
                pv_backend,
            ) {
                wipe_bytes(&mut ct_buf);
                wipe_bytes(&mut pt_buf);
                return Err(match e {
                    AeadError::AuthFailed => StreamError::AuthFailed,
                    AeadError::BadFormat => StreamError::BadFormat("inner AEAD format error"),
                });
            }

            writer.write_all(&pt_buf[..ct_len])?;

            total_plain += ct_len as u64;
            chunk_idx += 1;

            if flags == FLAG_FINAL {
                let mut extra = [0u8; 1];
                if read_up_to(reader, &mut extra)? > 0 {
                    wipe_bytes(&mut ct_buf);
                    wipe_bytes(&mut pt_buf);
                    return Err(StreamError::TrailingData);
                }
                break;
            }
        }

        wipe_bytes(&mut ct_buf);
        wipe_bytes(&mut pt_buf);
        Ok(total_plain)
    }

    /// Decrypt and authenticate a stream using `threads` worker threads (`0` = auto).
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

    /// Decrypt and authenticate a stream in parallel using explicit backends
    /// (zero per-chunk/per-wave allocations via persistent wave buffers).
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

        // Persistent wave buffers allocated once and reused across every wave.
        let mut wave_ct = vec![0u8; wave_cap * chunk_size];
        let mut wave_pt = vec![0u8; wave_cap * chunk_size];
        let mut meta: Vec<(u64, u8, [u8; TAG_LEN], usize)> = Vec::with_capacity(wave_cap);
        let mut errs: Vec<Option<AeadError>> = vec![None; wave_cap];

        let mut chunk_idx = 0u64;
        let mut total_plain = 0u64;
        let mut saw_final = false;

        while !saw_final {
            meta.clear();
            let mut read_err: Option<StreamError> = None;

            while meta.len() < wave_cap {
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
                    read_err = Some(StreamError::BadFormat("chunk length exceeds header chunk_size"));
                    break;
                }

                let mut tag = [0u8; TAG_LEN];
                if read_up_to(reader, &mut tag)? < TAG_LEN {
                    read_err = Some(StreamError::Truncated);
                    break;
                }

                let k = meta.len();
                let slot_ct = &mut wave_ct[k * chunk_size..k * chunk_size + ct_len];
                if read_up_to(reader, slot_ct)? < ct_len {
                    read_err = Some(StreamError::Truncated);
                    break;
                }

                meta.push((chunk_idx, flags, tag, ct_len));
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

            if let Some(err) = read_err {
                if meta.is_empty() {
                    wipe_bytes(&mut wave_pt);
                    return Err(err);
                }
                let mut first_auth_err: Option<StreamError> = None;
                for (k, &(idx, flags, tag, ct_len)) in meta.iter().enumerate() {
                    let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, idx, flags);
                    let res = self.aead.open_detached_into(
                        &c_nonce,
                        &c_aad,
                        &tag,
                        &wave_ct[k * chunk_size..k * chunk_size + ct_len],
                        &mut wave_pt[k * chunk_size..k * chunk_size + ct_len],
                        backend,
                        pv_backend,
                    );
                    wipe_bytes(&mut wave_pt[k * chunk_size..k * chunk_size + ct_len]);
                    if let Err(e) = res {
                        first_auth_err = Some(match e {
                            AeadError::AuthFailed => StreamError::AuthFailed,
                            AeadError::BadFormat => StreamError::BadFormat("inner AEAD format error"),
                        });
                        break;
                    }
                }
                wipe_bytes(&mut wave_pt);
                return Err(first_auth_err.unwrap_or(err));
            }

            let n_items = meta.len();
            let workers = eff_threads.min(n_items);
            for e in errs[..n_items].iter_mut() {
                *e = None;
            }

            if workers <= 1 {
                for (k, &(idx, flags, tag, ct_len)) in meta.iter().enumerate() {
                    let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, idx, flags);
                    if let Err(e) = self.aead.open_detached_into(
                        &c_nonce,
                        &c_aad,
                        &tag,
                        &wave_ct[k * chunk_size..k * chunk_size + ct_len],
                        &mut wave_pt[k * chunk_size..k * chunk_size + ct_len],
                        backend,
                        pv_backend,
                    ) {
                        errs[k] = Some(e);
                    }
                }
            } else {
                let per_worker = n_items.div_ceil(workers);
                let aead = &self.aead;
                let hdr_ref = &header;
                let aad_ref = &aad_hash;
                let ct_ref = &wave_ct[..n_items * chunk_size];
                let pt_slice = &mut wave_pt[..n_items * chunk_size];
                let err_slice = &mut errs[..n_items];

                std::thread::scope(|s| {
                    let mut meta_chunks = meta.chunks(per_worker);
                    let mut ct_chunks = ct_ref.chunks(per_worker * chunk_size);
                    let mut pt_chunks = pt_slice.chunks_mut(per_worker * chunk_size);
                    let mut err_chunks = err_slice.chunks_mut(per_worker);
                    while let (Some(m_s), Some(ct_s), Some(pt_s), Some(e_s)) = (
                        meta_chunks.next(),
                        ct_chunks.next(),
                        pt_chunks.next(),
                        err_chunks.next(),
                    ) {
                        s.spawn(move || {
                            for (k, &(idx, flags, tag, ct_len)) in m_s.iter().enumerate() {
                                let (c_aad, c_nonce) =
                                    chunk_aad_and_nonce(hdr_ref, aad_ref, idx, flags);
                                let base = k * chunk_size;
                                if let Err(e) = aead.open_detached_into(
                                    &c_nonce,
                                    &c_aad,
                                    &tag,
                                    &ct_s[base..base + ct_len],
                                    &mut pt_s[base..base + ct_len],
                                    backend,
                                    pv_backend,
                                ) {
                                    e_s[k] = Some(e);
                                }
                            }
                        });
                    }
                });
            }

            if let Some(first_err) = errs[..n_items].iter().find_map(|e| *e) {
                wipe_bytes(&mut wave_pt[..n_items * chunk_size]);
                return Err(match first_err {
                    AeadError::AuthFailed => StreamError::AuthFailed,
                    AeadError::BadFormat => StreamError::BadFormat("inner AEAD format error"),
                });
            }

            // Fast contiguous write when all non-final chunks are full-sized (the common case).
            let all_full_prefix = meta[..n_items - 1].iter().all(|m| m.3 == chunk_size);
            if all_full_prefix {
                let wave_len = (n_items - 1) * chunk_size + meta[n_items - 1].3;
                writer.write_all(&wave_pt[..wave_len])?;
                total_plain += wave_len as u64;
            } else {
                for (k, &(_, _, _, ct_len)) in meta.iter().enumerate() {
                    writer.write_all(&wave_pt[k * chunk_size..k * chunk_size + ct_len])?;
                    total_plain += ct_len as u64;
                }
            }
        }

        wipe_bytes(&mut wave_pt);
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

    /// Zero-copy parallel slice-to-Vec `SN6F` seal (byte-identical to `encrypt_stream`).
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
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(StreamError::BadFormat("chunk_size out of valid range"));
        }

        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(MAGIC);
        header[4] = VERSION;
        header[5..9].copy_from_slice(&(chunk_size as u32).to_le_bytes());
        header[9..25].copy_from_slice(nonce);

        let aad_hash = {
            let mut h = Sha256::new();
            h.update(aad);
            h.finalize()
        };

        let n_chunks = if plaintext.is_empty() {
            1
        } else {
            plaintext.len().div_ceil(chunk_size)
        };
        let total_len = HEADER_LEN + n_chunks * CHUNK_OVERHEAD + plaintext.len();
        let mut out = vec![0u8; total_len];
        out[0..HEADER_LEN].copy_from_slice(&header);

        let eff_threads = resolve_threads(threads);
        let workers = eff_threads.min(n_chunks);
        let frame_stride = CHUNK_OVERHEAD + chunk_size;
        let out_body = &mut out[HEADER_LEN..];

        if workers <= 1 {
            for k in 0..n_chunks {
                let in_off = k * chunk_size;
                let in_end = (in_off + chunk_size).min(plaintext.len());
                let len = in_end - in_off;
                let flags = if k + 1 == n_chunks { FLAG_FINAL } else { FLAG_INTERMEDIATE };
                let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, k as u64, flags);
                let out_off = k * frame_stride;
                let slot = &mut out_body[out_off..out_off + CHUNK_OVERHEAD + len];
                let tag = self.aead.seal_detached_into(
                    &c_nonce,
                    &c_aad,
                    &plaintext[in_off..in_end],
                    &mut slot[CHUNK_OVERHEAD..CHUNK_OVERHEAD + len],
                    backend,
                    pv_backend,
                );
                slot[0] = flags;
                slot[1..5].copy_from_slice(&(len as u32).to_le_bytes());
                slot[5..5 + TAG_LEN].copy_from_slice(&tag);
            }
        } else {
            let per_worker = n_chunks.div_ceil(workers);
            let aead = &self.aead;
            let hdr_ref = &header;
            let aad_ref = &aad_hash;
            std::thread::scope(|s| {
                let mut rem_out: &mut [u8] = out_body;
                let mut start_k = 0usize;
                while start_k < n_chunks {
                    let count = per_worker.min(n_chunks - start_k);
                    let end_k = start_k + count;
                    let slice_bytes = if end_k == n_chunks {
                        rem_out.len()
                    } else {
                        count * frame_stride
                    };
                    let (worker_out, rest) = rem_out.split_at_mut(slice_bytes);
                    rem_out = rest;
                    let sk = start_k;
                    s.spawn(move || {
                        for local_k in 0..count {
                            let k = sk + local_k;
                            let in_off = k * chunk_size;
                            let in_end = (in_off + chunk_size).min(plaintext.len());
                            let len = in_end - in_off;
                            let flags = if k + 1 == n_chunks { FLAG_FINAL } else { FLAG_INTERMEDIATE };
                            let (c_aad, c_nonce) =
                                chunk_aad_and_nonce(hdr_ref, aad_ref, k as u64, flags);
                            let out_off = local_k * frame_stride;
                            let slot = &mut worker_out[out_off..out_off + CHUNK_OVERHEAD + len];
                            let tag = aead.seal_detached_into(
                                &c_nonce,
                                &c_aad,
                                &plaintext[in_off..in_end],
                                &mut slot[CHUNK_OVERHEAD..CHUNK_OVERHEAD + len],
                                backend,
                                pv_backend,
                            );
                            slot[0] = flags;
                            slot[1..5].copy_from_slice(&(len as u32).to_le_bytes());
                            slot[5..5 + TAG_LEN].copy_from_slice(&tag);
                        }
                    });
                    start_k = end_k;
                }
            });
        }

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

    /// Zero-copy parallel slice-to-Vec `SN6F` open (byte-identical error and output semantics).
    pub fn open_bytes_parallel_with_backend(
        &self,
        aad: &[u8],
        blob: &[u8],
        threads: usize,
        backend: Backend,
        pv_backend: PolyvalBackend,
    ) -> Result<Vec<u8>, StreamError> {
        if blob.len() < HEADER_LEN {
            return Err(StreamError::BadFormat("header shorter than 25 bytes"));
        }
        let mut header = [0u8; HEADER_LEN];
        header.copy_from_slice(&blob[0..HEADER_LEN]);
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

        // Parse chunk descriptors in one linear scan: (idx, flags, tag, ct_off, ct_len, pt_off)
        let mut chunks: Vec<(u64, u8, [u8; TAG_LEN], usize, usize, usize)> =
            Vec::with_capacity(blob.len().div_ceil(chunk_size.max(1)).max(1));
        let mut pos = HEADER_LEN;
        let mut pt_total = 0usize;
        let mut chunk_idx = 0u64;
        let mut parse_err: Option<StreamError> = None;

        loop {
            if pos + 5 > blob.len() {
                parse_err = Some(StreamError::Truncated);
                break;
            }
            let flags = blob[pos];
            if flags != FLAG_INTERMEDIATE && flags != FLAG_FINAL {
                parse_err = Some(StreamError::BadFormat("invalid chunk flag"));
                break;
            }
            let ct_len = u32::from_le_bytes([
                blob[pos + 1],
                blob[pos + 2],
                blob[pos + 3],
                blob[pos + 4],
            ]) as usize;
            if ct_len > chunk_size {
                parse_err = Some(StreamError::BadFormat("chunk length exceeds header chunk_size"));
                break;
            }
            if pos + CHUNK_OVERHEAD + ct_len > blob.len() {
                parse_err = Some(StreamError::Truncated);
                break;
            }
            let mut tag = [0u8; TAG_LEN];
            tag.copy_from_slice(&blob[pos + 5..pos + 5 + TAG_LEN]);
            let ct_off = pos + CHUNK_OVERHEAD;
            chunks.push((chunk_idx, flags, tag, ct_off, ct_len, pt_total));
            pt_total += ct_len;
            pos = ct_off + ct_len;
            chunk_idx += 1;

            if flags == FLAG_FINAL {
                if pos < blob.len() {
                    parse_err = Some(StreamError::TrailingData);
                }
                break;
            }
        }

        if let Some(err) = parse_err {
            if chunks.is_empty() {
                return Err(err);
            }
            // Check earlier chunks for AuthFailed first (matches streaming semantics).
            let mut scratch = vec![0u8; chunk_size];
            for &(idx, flags, tag, ct_off, ct_len, _) in &chunks {
                let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, idx, flags);
                let res = self.aead.open_detached_into(
                    &c_nonce,
                    &c_aad,
                    &tag,
                    &blob[ct_off..ct_off + ct_len],
                    &mut scratch[..ct_len],
                    backend,
                    pv_backend,
                );
                wipe_bytes(&mut scratch[..ct_len]);
                if let Err(e) = res {
                    return Err(match e {
                        AeadError::AuthFailed => StreamError::AuthFailed,
                        AeadError::BadFormat => StreamError::BadFormat("inner AEAD format error"),
                    });
                }
            }
            return Err(err);
        }

        let n_chunks = chunks.len();
        let mut out = vec![0u8; pt_total];
        let eff_threads = resolve_threads(threads);
        let workers = eff_threads.min(n_chunks);

        if workers <= 1 {
            for &(idx, flags, tag, ct_off, ct_len, pt_off) in &chunks {
                let (c_aad, c_nonce) = chunk_aad_and_nonce(&header, &aad_hash, idx, flags);
                if let Err(e) = self.aead.open_detached_into(
                    &c_nonce,
                    &c_aad,
                    &tag,
                    &blob[ct_off..ct_off + ct_len],
                    &mut out[pt_off..pt_off + ct_len],
                    backend,
                    pv_backend,
                ) {
                    wipe_bytes(&mut out);
                    return Err(match e {
                        AeadError::AuthFailed => StreamError::AuthFailed,
                        AeadError::BadFormat => StreamError::BadFormat("inner AEAD format error"),
                    });
                }
            }
        } else {
            let per_worker = n_chunks.div_ceil(workers);
            let mut errs: Vec<Option<AeadError>> = vec![None; n_chunks];
            let aead = &self.aead;
            let hdr_ref = &header;
            let aad_ref = &aad_hash;

            std::thread::scope(|s| {
                let mut rem_out: &mut [u8] = &mut out[..];
                let mut meta_chunks = chunks.chunks(per_worker);
                let mut err_chunks = errs.chunks_mut(per_worker);
                while let (Some(m_s), Some(e_s)) = (meta_chunks.next(), err_chunks.next()) {
                    let worker_pt_bytes: usize = m_s.iter().map(|m| m.4).sum();
                    let base_pt_off = m_s[0].5;
                    let (worker_out, rest) = rem_out.split_at_mut(worker_pt_bytes);
                    rem_out = rest;
                    s.spawn(move || {
                        for (k, &(idx, flags, tag, ct_off, ct_len, pt_off)) in m_s.iter().enumerate() {
                            let (c_aad, c_nonce) =
                                chunk_aad_and_nonce(hdr_ref, aad_ref, idx, flags);
                            let rel_off = pt_off - base_pt_off;
                            if let Err(e) = aead.open_detached_into(
                                &c_nonce,
                                &c_aad,
                                &tag,
                                &blob[ct_off..ct_off + ct_len],
                                &mut worker_out[rel_off..rel_off + ct_len],
                                backend,
                                pv_backend,
                            ) {
                                e_s[k] = Some(e);
                            }
                        }
                    });
                }
            });

            if let Some(first_err) = errs.into_iter().flatten().next() {
                wipe_bytes(&mut out);
                return Err(match first_err {
                    AeadError::AuthFailed => StreamError::AuthFailed,
                    AeadError::BadFormat => StreamError::BadFormat("inner AEAD format error"),
                });
            }
        }

        Ok(out)
    }
}
