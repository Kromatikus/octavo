//! `octavo-n6` CLI: encrypt/decrypt (`SN6F` streaming default, `SN6C` single-shot AEAD,
//! `SN6P` RFC 7914 `scrypt` passphrase envelope), benchmark, fluid musical WAV (`hear`),
//! and built-in `selftest`.
//!
//! Octavo N6 is homemade and not cryptanalyzed. For real secrets use AES-GCM-SIV, age, or libsodium.

use core::sync::atomic::{compiler_fence, Ordering};
use octavo_n6::aead::{self, N6Aead};
use octavo_n6::cipher::{Backend, N6Key, BLOCK_LEN, KEY_LEN, NONCE_LEN};
use octavo_n6::hear::{render_fluid_wav, render_sid_wav};
use octavo_n6::polyval::{polyval_parts_with_backend, PolyvalBackend};
use octavo_n6::scrypt::{self, Sn6pHeader, SN6P_HEADER_LEN, SN6P_MAGIC, SN6P_SALT_LEN};
use octavo_n6::stream::{self, resolve_threads, N6Stream, DEFAULT_CHUNK_SIZE};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

/// Maximum allowed payload size for `octavo-n6 bench --bytes` (256 MiB).
const MAX_BENCH_BYTES: usize = 268_435_456;

/// Buffer size for file-backed BufReader/BufWriter (1 MiB).
const IO_BUF_BYTES: usize = 1024 * 1024;

#[inline(never)]
fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: b is a valid, aligned, dereferenceable pointer to a u8 we own.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline(never)]
fn wipe_string(s: &mut String) {
    // SAFETY: writing all-zero bytes to a String's buffer leaves valid UTF-8 (NUL bytes).
    let bytes = unsafe { s.as_bytes_mut() };
    wipe_bytes(bytes);
    s.clear();
}

struct ZeroizingKey([u8; KEY_LEN]);
impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

struct ZeroizingNonce([u8; NONCE_LEN]);
impl Drop for ZeroizingNonce {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

struct ZeroizingBytes(Vec<u8>);
impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

enum KeySource {
    RawKey(ZeroizingKey),
    Passphrase(ZeroizingBytes),
}

fn usage() -> ! {
    eprintln!(
        "octavo-n6 — Octavo N6 POLYVAL-SIV AEAD (SN6C), Chunked Streaming (SN6F), & scrypt Passphrase Envelope (SN6P) CLI
Homemade and not cryptanalyzed. For real secrets use AES-GCM-SIV, age, or libsodium.

Usage:
  octavo-n6 enc  [--in PATH] [--out PATH] (--key-hex HEX64 | --key-env VAR | --key-file PATH | --passphrase STR | --passphrase-env VAR)
                 [--aad STR] [--nonce-hex HEX32] [--mode stream|aead] [--chunk-size BYTES] [--threads N]
  octavo-n6 dec  [--in PATH] [--out PATH] (--key-hex HEX64 | --key-env VAR | --key-file PATH | --passphrase STR | --passphrase-env VAR)
                 [--aad STR] [--mode auto|stream|aead] [--stream-stdout] [--threads N]
  octavo-n6 bench [--bytes N] [--threads N]   (--bytes 1..=268435456, default 1048576; --threads 0=auto)
  octavo-n6 hear --out PATH.wav [--sid] [--key-hex HEX64 | --key-env VAR | --key-file PATH | --passphrase STR | --passphrase-env VAR] [--nonce-hex HEX32]
  octavo-n6 selftest

Notes:
  --passphrase / --passphrase-env wraps output in an SN6P header (RFC 7914 scrypt, random 16-byte salt,
    N=32768, r=8, p=1) bound into the inner AAD. --key-hex / --key-env / --key-file write raw SN6F/SN6C.
  --key-env VAR reads a 64-hex-char 32-byte key from environment variable VAR (ASCII whitespace trimmed).
  --key-file PATH reads a 32-byte key from PATH (either raw 32 bytes or 64 hex chars + optional whitespace).
  --out writes atomically via a temp file in the destination directory and renames only on success
    (--in and --out may safely refer to the same file; pre-existing --out is untouched on error).
  --stream-stdout (dec only): emit authenticated chunks to stdout immediately instead of buffering
    until EOF. Without this flag, stdout receives 0 bytes if any later chunk or EOF fails."
    );
    process::exit(2);
}

fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(windows)]
    {
        // BCryptGenRandom: zero-dependency OS CSPRNG on Windows.
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                hAlgorithm: *mut core::ffi::c_void,
                pBuffer: *mut u8,
                cbBuffer: u32,
                dwFlags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        let rc = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if rc != 0 {
            return Err(format!("BCryptGenRandom: status 0x{:08X}", rc as u32));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {}", e))?;
        f.read_exact(buf)
            .map_err(|e| format!("read /dev/urandom: {}", e))?;
        Ok(())
    }
}

fn random_hex(nbytes: usize) -> Result<String, String> {
    let mut raw = vec![0u8; nbytes];
    fill_random(&mut raw)?;
    let mut s = String::with_capacity(nbytes * 2);
    for b in raw {
        s.push_str(&format!("{:02x}", b));
    }
    Ok(s)
}

fn decode_hex(s: &str) -> Result<ZeroizingBytes, String> {
    if s.len() % 2 != 0 {
        return Err("hex string must have even length".to_string());
    }
    let mut out = ZeroizingBytes(Vec::with_capacity(s.len() / 2));
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).map_err(|_| "non-utf8 hex")?;
        let v = u8::from_str_radix(pair, 16).map_err(|_| format!("invalid hex byte: {}", pair))?;
        out.0.push(v);
    }
    Ok(out)
}

fn parse_hex_key_32(hx: &str, label: &str) -> Result<ZeroizingKey, String> {
    let trimmed = hx.trim();
    let v = decode_hex(trimmed).map_err(|e| format!("{}: {}", label, e))?;
    if v.0.len() != KEY_LEN {
        return Err(format!(
            "{} must be 64 hex chars (32 bytes), got {} bytes",
            label,
            v.0.len()
        ));
    }
    let mut k = ZeroizingKey([0u8; KEY_LEN]);
    k.0.copy_from_slice(&v.0);
    Ok(k)
}

fn read_key_file(path: &str) -> Result<ZeroizingKey, String> {
    let f = File::open(path).map_err(|e| format!("--key-file '{}': {}", path, e))?;
    // Cap read at 257 bytes so oversized files fail cleanly without allocating large buffers.
    let mut raw = ZeroizingBytes(Vec::with_capacity(128));
    let mut limited = f.take(257);
    limited
        .read_to_end(&mut raw.0)
        .map_err(|e| format!("--key-file '{}': {}", path, e))?;
    if raw.0.len() > 256 {
        return Err(format!(
            "--key-file '{}': file too large (expected raw 32 bytes or 64 hex chars)",
            path
        ));
    }
    if raw.0.len() == KEY_LEN {
        let mut k = ZeroizingKey([0u8; KEY_LEN]);
        k.0.copy_from_slice(&raw.0);
        return Ok(k);
    }
    let text = core::str::from_utf8(&raw.0).map_err(|_| {
        format!(
            "--key-file '{}': expected raw 32 bytes or 64 hex chars, got {} non-UTF-8 bytes",
            path,
            raw.0.len()
        )
    })?;
    parse_hex_key_32(text, &format!("--key-file '{}'", path))
}

fn resolve_key_source(
    key_hex: Option<&str>,
    key_env: Option<&str>,
    key_file: Option<&str>,
    passphrase: Option<&str>,
    passphrase_env: Option<&str>,
) -> Result<KeySource, String> {
    let count = usize::from(key_hex.is_some())
        + usize::from(key_env.is_some())
        + usize::from(key_file.is_some())
        + usize::from(passphrase.is_some())
        + usize::from(passphrase_env.is_some());
    if count > 1 {
        return Err(
            "specify only one of --key-hex, --key-env, --key-file, --passphrase, or --passphrase-env"
                .to_string(),
        );
    }
    if let Some(hx) = key_hex {
        return Ok(KeySource::RawKey(parse_hex_key_32(hx, "--key-hex")?));
    }
    if let Some(var) = key_env {
        let val = env::var(var)
            .map_err(|_| format!("--key-env: environment variable '{}' is not set", var))?;
        let raw = ZeroizingBytes(val.into_bytes());
        let text = core::str::from_utf8(&raw.0)
            .map_err(|_| format!("--key-env '{}': invalid UTF-8", var))?;
        return Ok(KeySource::RawKey(parse_hex_key_32(
            text,
            &format!("--key-env '{}'", var),
        )?));
    }
    if let Some(path) = key_file {
        return Ok(KeySource::RawKey(read_key_file(path)?));
    }
    if let Some(pass) = passphrase {
        return Ok(KeySource::Passphrase(ZeroizingBytes(
            pass.as_bytes().to_vec(),
        )));
    }
    if let Some(var) = passphrase_env {
        let val =
            env::var(var).map_err(|_| format!("environment variable '{}' is not set", var))?;
        return Ok(KeySource::Passphrase(ZeroizingBytes(val.into_bytes())));
    }
    Err(
        "missing key: provide --key-hex, --key-env, --key-file, --passphrase, or --passphrase-env"
            .to_string(),
    )
}

fn resolve_nonce(nonce_hex: Option<&str>, default_zero: bool) -> Result<ZeroizingNonce, String> {
    match nonce_hex {
        Some(hx) => {
            let v = decode_hex(hx)?;
            if v.0.len() != NONCE_LEN {
                return Err(format!(
                    "--nonce-hex must be 32 hex chars (16 bytes), got {} bytes",
                    v.0.len()
                ));
            }
            let mut n = ZeroizingNonce([0u8; NONCE_LEN]);
            n.0.copy_from_slice(&v.0);
            Ok(n)
        }
        None if default_zero => Ok(ZeroizingNonce([0u8; NONCE_LEN])),
        None => {
            let mut n = ZeroizingNonce([0u8; NONCE_LEN]);
            fill_random(&mut n.0)?;
            Ok(n)
        }
    }
}

/// Atomic output file writer: writes to a unique temp file in the destination's parent directory
/// and atomically renames it onto `dest_path` only when `commit()` is called.
/// On drop without commit, removes only the temp file and leaves any pre-existing `dest_path` untouched.
struct AtomicOutput {
    tmp_path: PathBuf,
    dest_path: PathBuf,
    writer: Option<BufWriter<File>>,
    committed: bool,
}

impl AtomicOutput {
    fn create(dest: &Path) -> Result<Self, String> {
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        for _ in 0..16 {
            let suffix = random_hex(16)?;
            let tmp_path = parent.join(format!(".octavo-n6-tmp-{}", suffix));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
            {
                Ok(file) => {
                    return Ok(Self {
                        tmp_path,
                        dest_path: dest.to_path_buf(),
                        writer: Some(BufWriter::with_capacity(IO_BUF_BYTES, file)),
                        committed: false,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("{}: {}", tmp_path.display(), e)),
            }
        }
        Err("failed to create unique temporary output file".to_string())
    }

    fn writer_mut(&mut self) -> &mut BufWriter<File> {
        self.writer
            .as_mut()
            .expect("AtomicOutput writer already taken")
    }

    fn commit(mut self) -> Result<(), String> {
        if let Some(mut w) = self.writer.take() {
            w.flush()
                .map_err(|e| format!("{}: {}", self.tmp_path.display(), e))?;
            drop(w);
        }
        fs::rename(&self.tmp_path, &self.dest_path).map_err(|e| {
            format!(
                "rename {} -> {}: {}",
                self.tmp_path.display(),
                self.dest_path.display(),
                e
            )
        })?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for AtomicOutput {
    fn drop(&mut self) {
        if !self.committed {
            drop(self.writer.take());
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

/// RAII temporary staging file for all-or-nothing stdout stream decryption.
struct TempStageFile {
    path: PathBuf,
    file: Option<File>,
}

impl TempStageFile {
    fn create() -> Result<Self, String> {
        let dir = env::temp_dir();
        for _ in 0..16 {
            let suffix = random_hex(16)?;
            let path = dir.join(format!(".octavo-n6-stage-{}", suffix));
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => {
                    return Ok(Self {
                        path,
                        file: Some(file),
                    })
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("{}: {}", path.display(), e)),
            }
        }
        Err("failed to create unique temporary staging file".to_string())
    }
}

impl Drop for TempStageFile {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.path);
    }
}

fn read_exact_or_short<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut got = 0usize;
    while got < buf.len() {
        match reader.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

fn cmd_enc(args: &[String]) -> Result<(), String> {
    let mut in_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut key_hex: Option<String> = None;
    let mut key_env: Option<String> = None;
    let mut key_file: Option<String> = None;
    let mut passphrase: Option<String> = None;
    let mut passphrase_env: Option<String> = None;
    let mut aad = String::new();
    let mut nonce_hex: Option<String> = None;
    let mut mode = "stream".to_string();
    let mut chunk_size = DEFAULT_CHUNK_SIZE;
    let mut threads: usize = 0; // 0 = auto

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--in" => {
                i += 1;
                in_path = Some(args.get(i).ok_or("--in needs value")?.clone());
            }
            "--out" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("--out needs value")?.clone());
            }
            "--key-hex" => {
                i += 1;
                key_hex = Some(args.get(i).ok_or("--key-hex needs value")?.clone());
            }
            "--key-env" => {
                i += 1;
                key_env = Some(args.get(i).ok_or("--key-env needs value")?.clone());
            }
            "--key-file" => {
                i += 1;
                key_file = Some(args.get(i).ok_or("--key-file needs value")?.clone());
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(args.get(i).ok_or("--passphrase needs value")?.clone());
            }
            "--passphrase-env" => {
                i += 1;
                passphrase_env = Some(args.get(i).ok_or("--passphrase-env needs value")?.clone());
            }
            "--aad" => {
                i += 1;
                aad = args.get(i).ok_or("--aad needs value")?.clone();
            }
            "--nonce-hex" => {
                i += 1;
                nonce_hex = Some(args.get(i).ok_or("--nonce-hex needs value")?.clone());
            }
            "--mode" => {
                i += 1;
                mode = args.get(i).ok_or("--mode needs value")?.clone();
            }
            "--chunk-size" => {
                i += 1;
                chunk_size = args
                    .get(i)
                    .ok_or("--chunk-size needs value")?
                    .parse()
                    .map_err(|_| "invalid --chunk-size")?;
            }
            "--threads" => {
                i += 1;
                threads = args
                    .get(i)
                    .ok_or("--threads needs value")?
                    .parse()
                    .map_err(|_| "invalid --threads")?;
            }
            "--help" | "-h" => usage(),
            other => return Err(format!("unknown flag: {}", other)),
        }
        i += 1;
    }

    if mode != "stream" && mode != "aead" {
        return Err(format!("invalid --mode: {} (use stream or aead)", mode));
    }

    let key_src = resolve_key_source(
        key_hex.as_deref(),
        key_env.as_deref(),
        key_file.as_deref(),
        passphrase.as_deref(),
        passphrase_env.as_deref(),
    );
    if let Some(ref mut s) = key_hex {
        wipe_string(s);
    }
    if let Some(ref mut s) = passphrase {
        wipe_string(s);
    }
    let key_src = key_src?;

    let nonce = resolve_nonce(nonce_hex.as_deref(), false);
    if let Some(ref mut s) = nonce_hex {
        wipe_string(s);
    }
    let nonce = nonce?;

    let (key, sn6p_prefix, eff_aad): (ZeroizingKey, Option<[u8; SN6P_HEADER_LEN]>, Vec<u8>) =
        match key_src {
            KeySource::RawKey(k) => (k, None, aad.as_bytes().to_vec()),
            KeySource::Passphrase(pass) => {
                let mut salt = [0u8; SN6P_SALT_LEN];
                fill_random(&mut salt)?;
                let hdr = Sn6pHeader::new_default(salt);
                let hdr_bytes = hdr.encode();
                let derived = hdr.derive_key(&pass.0).map_err(|e| e.to_string())?;
                let bound = Sn6pHeader::bind_aad(&hdr_bytes, aad.as_bytes());
                (ZeroizingKey(derived), Some(hdr_bytes), bound)
            }
        };

    let mut reader: Box<dyn Read> = match in_path {
        Some(ref p) => Box::new(BufReader::with_capacity(
            IO_BUF_BYTES,
            File::open(p).map_err(|e| format!("{}: {}", p, e))?,
        )),
        None => Box::new(BufReader::new(io::stdin())),
    };

    if let Some(ref p) = out_path {
        let mut atomic = AtomicOutput::create(Path::new(p))?;
        {
            let w = atomic.writer_mut();
            if let Some(ref hdr) = sn6p_prefix {
                w.write_all(hdr).map_err(|e| e.to_string())?;
            }
            match mode.as_str() {
                "stream" => {
                    let st = N6Stream::new(&key.0);
                    st.encrypt_stream_parallel(
                        &nonce.0,
                        &eff_aad,
                        chunk_size,
                        threads,
                        &mut reader,
                        w,
                    )
                    .map_err(|e| e.to_string())?;
                }
                "aead" => {
                    let mut pt = ZeroizingBytes(Vec::new());
                    reader.read_to_end(&mut pt.0).map_err(|e| e.to_string())?;
                    let aead = N6Aead::new(&key.0);
                    let blob = aead.seal(&nonce.0, &eff_aad, &pt.0);
                    w.write_all(&blob).map_err(|e| e.to_string())?;
                }
                _ => unreachable!(),
            }
        }
        // Close reader before atomic rename (clean when --in == --out).
        drop(reader);
        atomic.commit()?;
    } else {
        let mut writer = BufWriter::new(io::stdout());
        if let Some(ref hdr) = sn6p_prefix {
            writer.write_all(hdr).map_err(|e| e.to_string())?;
        }
        match mode.as_str() {
            "stream" => {
                let st = N6Stream::new(&key.0);
                st.encrypt_stream_parallel(
                    &nonce.0,
                    &eff_aad,
                    chunk_size,
                    threads,
                    &mut reader,
                    &mut writer,
                )
                .map_err(|e| e.to_string())?;
                writer.flush().map_err(|e| e.to_string())?;
            }
            "aead" => {
                let mut pt = ZeroizingBytes(Vec::new());
                reader.read_to_end(&mut pt.0).map_err(|e| e.to_string())?;
                let aead = N6Aead::new(&key.0);
                let blob = aead.seal(&nonce.0, &eff_aad, &pt.0);
                writer.write_all(&blob).map_err(|e| e.to_string())?;
                writer.flush().map_err(|e| e.to_string())?;
            }
            _ => unreachable!(),
        }
    }
    Ok(())
}

fn cmd_dec(args: &[String]) -> Result<(), String> {
    let mut in_path: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut key_hex: Option<String> = None;
    let mut key_env: Option<String> = None;
    let mut key_file: Option<String> = None;
    let mut passphrase: Option<String> = None;
    let mut passphrase_env: Option<String> = None;
    let mut aad = String::new();
    let mut mode = "auto".to_string();
    let mut stream_stdout = false;
    let mut threads: usize = 0; // 0 = auto

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--in" => {
                i += 1;
                in_path = Some(args.get(i).ok_or("--in needs value")?.clone());
            }
            "--out" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("--out needs value")?.clone());
            }
            "--key-hex" => {
                i += 1;
                key_hex = Some(args.get(i).ok_or("--key-hex needs value")?.clone());
            }
            "--key-env" => {
                i += 1;
                key_env = Some(args.get(i).ok_or("--key-env needs value")?.clone());
            }
            "--key-file" => {
                i += 1;
                key_file = Some(args.get(i).ok_or("--key-file needs value")?.clone());
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(args.get(i).ok_or("--passphrase needs value")?.clone());
            }
            "--passphrase-env" => {
                i += 1;
                passphrase_env = Some(args.get(i).ok_or("--passphrase-env needs value")?.clone());
            }
            "--aad" => {
                i += 1;
                aad = args.get(i).ok_or("--aad needs value")?.clone();
            }
            "--mode" => {
                i += 1;
                mode = args.get(i).ok_or("--mode needs value")?.clone();
            }
            "--stream-stdout" => {
                stream_stdout = true;
            }
            "--threads" => {
                i += 1;
                threads = args
                    .get(i)
                    .ok_or("--threads needs value")?
                    .parse()
                    .map_err(|_| "invalid --threads")?;
            }
            "--help" | "-h" => usage(),
            other => return Err(format!("unknown flag: {}", other)),
        }
        i += 1;
    }

    if mode != "auto" && mode != "stream" && mode != "aead" {
        return Err(format!("invalid --mode: {}", mode));
    }

    let key_src = resolve_key_source(
        key_hex.as_deref(),
        key_env.as_deref(),
        key_file.as_deref(),
        passphrase.as_deref(),
        passphrase_env.as_deref(),
    );
    if let Some(ref mut s) = key_hex {
        wipe_string(s);
    }
    if let Some(ref mut s) = passphrase {
        wipe_string(s);
    }
    let key_src = key_src?;

    let mut reader: Box<dyn Read> = match in_path {
        Some(ref p) => Box::new(BufReader::with_capacity(
            IO_BUF_BYTES,
            File::open(p).map_err(|e| format!("{}: {}", p, e))?,
        )),
        None => Box::new(BufReader::new(io::stdin())),
    };

    // Peek 4-byte outer magic
    let mut magic = [0u8; 4];
    if read_exact_or_short(&mut reader, &mut magic).map_err(|e| e.to_string())? < 4 {
        return Err("input shorter than 4-byte magic header".to_string());
    }

    let (key, eff_aad, inner_magic): (ZeroizingKey, Vec<u8>, [u8; 4]) = if &magic == SN6P_MAGIC {
        let pass = match key_src {
            KeySource::Passphrase(p) => p,
            KeySource::RawKey(_) => {
                return Err(
                    "input is passphrase-encrypted (SN6P); provide --passphrase or --passphrase-env"
                        .to_string(),
                );
            }
        };
        let mut hdr_bytes = [0u8; SN6P_HEADER_LEN];
        hdr_bytes[0..4].copy_from_slice(&magic);
        if read_exact_or_short(&mut reader, &mut hdr_bytes[4..]).map_err(|e| e.to_string())?
            < SN6P_HEADER_LEN - 4
        {
            return Err("truncated SN6P header (expected 30 bytes)".to_string());
        }
        let hdr = Sn6pHeader::decode(&hdr_bytes).map_err(|e| e.to_string())?;
        let derived = hdr.derive_key(&pass.0).map_err(|e| e.to_string())?;
        let bound = Sn6pHeader::bind_aad(&hdr_bytes, aad.as_bytes());

        let mut inner = [0u8; 4];
        if read_exact_or_short(&mut reader, &mut inner).map_err(|e| e.to_string())? < 4 {
            return Err("SN6P payload shorter than inner 4-byte magic header".to_string());
        }
        (ZeroizingKey(derived), bound, inner)
    } else {
        let raw_key = match key_src {
            KeySource::RawKey(k) => k,
            KeySource::Passphrase(_) => {
                return Err(
                    "input is not an SN6P passphrase envelope; use --key-hex for raw SN6F/SN6C"
                        .to_string(),
                );
            }
        };
        (raw_key, aad.as_bytes().to_vec(), magic)
    };

    let effective_mode = match mode.as_str() {
        "auto" => {
            if &inner_magic == stream::MAGIC {
                "stream"
            } else if &inner_magic == aead::MAGIC {
                "aead"
            } else {
                return Err("unrecognized magic header (expected SN6F, SN6C, or SN6P)".to_string());
            }
        }
        "stream" | "aead" => mode.as_str(),
        _ => unreachable!(),
    };

    let mut chained = io::Cursor::new(inner_magic).chain(reader);

    match effective_mode {
        "stream" => {
            let st = N6Stream::new(&key.0);
            if let Some(ref p) = out_path {
                let mut atomic = AtomicOutput::create(Path::new(p))?;
                st.decrypt_stream_parallel(&eff_aad, threads, &mut chained, atomic.writer_mut())
                    .map_err(|e| e.to_string())?;
                drop(chained);
                atomic.commit()?;
            } else if stream_stdout {
                let mut out = BufWriter::new(io::stdout());
                st.decrypt_stream_parallel(&eff_aad, threads, &mut chained, &mut out)
                    .map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
            } else {
                // Default safe stdout: authenticate the entire stream into a staging file first,
                // and emit to stdout only after final chunk and EOF verify cleanly.
                let mut stage = TempStageFile::create()?;
                let mut stage_writer = BufWriter::new(stage.file.take().unwrap());
                st.decrypt_stream_parallel(&eff_aad, threads, &mut chained, &mut stage_writer)
                    .map_err(|e| e.to_string())?;
                let mut stage_file = stage_writer.into_inner().map_err(|e| e.to_string())?;
                stage_file
                    .seek(SeekFrom::Start(0))
                    .map_err(|e| e.to_string())?;
                let mut out = BufWriter::new(io::stdout());
                io::copy(&mut stage_file, &mut out).map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
                stage.file = Some(stage_file);
            }
        }
        "aead" => {
            let mut blob = Vec::new();
            chained.read_to_end(&mut blob).map_err(|e| e.to_string())?;
            drop(chained);
            let aead = N6Aead::new(&key.0);
            let pt = ZeroizingBytes(aead.open(&eff_aad, &blob).map_err(|e| e.to_string())?);
            if let Some(ref p) = out_path {
                let mut atomic = AtomicOutput::create(Path::new(p))?;
                atomic
                    .writer_mut()
                    .write_all(&pt.0)
                    .map_err(|e| e.to_string())?;
                atomic.commit()?;
            } else {
                let mut out = BufWriter::new(io::stdout());
                out.write_all(&pt.0).map_err(|e| e.to_string())?;
                out.flush().map_err(|e| e.to_string())?;
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn cmd_hear(args: &[String]) -> Result<(), String> {
    let mut out_path: Option<String> = None;
    let mut key_hex: Option<String> = None;
    let mut key_env: Option<String> = None;
    let mut key_file: Option<String> = None;
    let mut passphrase: Option<String> = None;
    let mut passphrase_env: Option<String> = None;
    let mut nonce_hex: Option<String> = None;
    let mut sid_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_path = Some(args.get(i).ok_or("--out needs value")?.clone());
            }
            "--key-hex" => {
                i += 1;
                key_hex = Some(args.get(i).ok_or("--key-hex needs value")?.clone());
            }
            "--key-env" => {
                i += 1;
                key_env = Some(args.get(i).ok_or("--key-env needs value")?.clone());
            }
            "--key-file" => {
                i += 1;
                key_file = Some(args.get(i).ok_or("--key-file needs value")?.clone());
            }
            "--passphrase" => {
                i += 1;
                passphrase = Some(args.get(i).ok_or("--passphrase needs value")?.clone());
            }
            "--passphrase-env" => {
                i += 1;
                passphrase_env = Some(args.get(i).ok_or("--passphrase-env needs value")?.clone());
            }
            "--nonce-hex" => {
                i += 1;
                nonce_hex = Some(args.get(i).ok_or("--nonce-hex needs value")?.clone());
            }
            "--sid" => {
                sid_mode = true;
            }
            "--help" | "-h" => usage(),
            other => return Err(format!("unknown flag: {}", other)),
        }
        i += 1;
    }

    let path = out_path.ok_or("hear requires --out PATH.wav")?;
    let key = if key_hex.is_none()
        && key_env.is_none()
        && key_file.is_none()
        && passphrase.is_none()
        && passphrase_env.is_none()
    {
        ZeroizingKey([0x42u8; KEY_LEN])
    } else {
        let src = resolve_key_source(
            key_hex.as_deref(),
            key_env.as_deref(),
            key_file.as_deref(),
            passphrase.as_deref(),
            passphrase_env.as_deref(),
        );
        if let Some(ref mut s) = key_hex {
            wipe_string(s);
        }
        if let Some(ref mut s) = passphrase {
            wipe_string(s);
        }
        match src? {
            KeySource::RawKey(k) => k,
            KeySource::Passphrase(pass) => {
                let mut k = ZeroizingKey([0u8; KEY_LEN]);
                scrypt::scrypt(&pass.0, b"OCTAVO-N6-HEAR-V1", 14, 8, 1, &mut k.0)
                    .map_err(|e| e.to_string())?;
                k
            }
        }
    };
    let nonce = resolve_nonce(nonce_hex.as_deref(), true);
    if let Some(ref mut s) = nonce_hex {
        wipe_string(s);
    }
    let nonce = nonce?;

    let n6 = N6Key::new(&key.0, &nonce.0);
    if sid_mode {
        let rep = render_sid_wav(&n6, &path).map_err(|e| e.to_string())?;
        println!(
            "wrote {} ({} bytes, {:.2}s, peak={}, first_sample={}, last_sample={}, notes={}, ornaments={})",
            path, rep.wav_bytes, rep.duration_secs, rep.peak, rep.first_sample, rep.last_sample, rep.lead_notes, rep.ornaments
        );
    } else {
        let (bytes, first, last) = render_fluid_wav(&n6, &path).map_err(|e| e.to_string())?;
        println!(
            "wrote {} ({} bytes, first_sample={}, last_sample={})",
            path, bytes, first, last
        );
    }
    Ok(())
}

fn bench_mib_s<F: FnMut()>(bytes: usize, min_secs: f64, mut f: F) -> f64 {
    // Warmup
    f();
    let t0 = Instant::now();
    let mut iters = 0u64;
    loop {
        f();
        iters += 1;
        let dt = t0.elapsed().as_secs_f64();
        if dt >= min_secs && iters >= 3 {
            return (bytes as f64 * iters as f64) / (1024.0 * 1024.0) / dt;
        }
    }
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let mut size: usize = 1024 * 1024; // 1 MiB default
    let mut threads: usize = 0; // 0 = auto
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bytes" => {
                i += 1;
                size = args
                    .get(i)
                    .ok_or("--bytes needs value")?
                    .parse()
                    .map_err(|_| "invalid --bytes")?;
            }
            "--threads" => {
                i += 1;
                threads = args
                    .get(i)
                    .ok_or("--threads needs value")?
                    .parse()
                    .map_err(|_| "invalid --threads")?;
            }
            "--help" | "-h" => usage(),
            other => return Err(format!("unknown flag: {}", other)),
        }
        i += 1;
    }
    let eff_threads = resolve_threads(threads);

    if size == 0 || size > MAX_BENCH_BYTES {
        return Err(format!(
            "--bytes must be in 1..={} (256 MiB max), got {}",
            MAX_BENCH_BYTES, size
        ));
    }

    let key = [0x11u8; KEY_LEN];
    let nonce = [0x22u8; NONCE_LEN];
    let aad = b"octavo-n6-bench-aad";
    let mut msg = vec![0u8; size];
    for (idx, b) in msg.iter_mut().enumerate() {
        *b = ((idx * 37 + 11) & 0xFF) as u8;
    }

    println!(
        "Octavo N6 single-threaded benchmark (payload = {} bytes)",
        size
    );
    println!("-------------------------------------------------------------------------");

    // Core 64-block bench
    let core_key = N6Key::new(&key, &nonce);
    let mut blocks = vec![[0x5Au8; BLOCK_LEN]; 64];
    println!("Core (64-block = 8192 B):");
    for b in Backend::supported_all() {
        let min_s = if b == Backend::Portable { 0.05 } else { 0.30 };
        let enc = bench_mib_s(64 * BLOCK_LEN, min_s, || {
            core_key.encrypt_blocks(&mut blocks, 0, b);
        });
        let dec = bench_mib_s(64 * BLOCK_LEN, min_s, || {
            core_key.decrypt_blocks(&mut blocks, 0, b);
        });
        println!(
            "  {:20} enc = {:8.1} MiB/s   dec = {:8.1} MiB/s",
            b.name(),
            enc,
            dec
        );
    }

    // POLYVAL bench
    let pv_key = [0x33u8; 16];
    println!("POLYVAL ({} bytes):", size);
    for pv in PolyvalBackend::supported_all() {
        let min_s = if pv == PolyvalBackend::Portable {
            0.05
        } else {
            0.30
        };
        let mut sink = 0u8;
        let rate = bench_mib_s(size, min_s, || {
            let tag = polyval_parts_with_backend(pv, &pv_key, &[aad, &msg]);
            sink ^= tag[0];
        });
        std::hint::black_box(sink);
        println!("  {:20} {:8.1} MiB/s", pv.name(), rate);
    }

    // AEAD SN6C bench
    let aead = N6Aead::new(&key);
    println!("AEAD SN6C ({} bytes):", size);
    for cb in Backend::supported_all() {
        if cb == Backend::Portable {
            continue;
        }
        for pvb in PolyvalBackend::supported_all() {
            if pvb == PolyvalBackend::Portable {
                continue;
            }
            let ct = aead.seal_with_backend(&nonce, aad, &msg, cb, pvb);
            let enc = bench_mib_s(size, 0.30, || {
                let c = aead.seal_with_backend(&nonce, aad, &msg, cb, pvb);
                std::hint::black_box(c);
            });
            let dec = bench_mib_s(size, 0.30, || {
                let p = aead.open_with_backend(aad, &ct, cb, pvb).unwrap();
                std::hint::black_box(p);
            });
            println!(
                "  {:12} + {:16} enc = {:8.1} MiB/s   dec = {:8.1} MiB/s",
                cb.name(),
                pvb.name(),
                enc,
                dec
            );
        }
    }

    // Streaming SN6F bench (64 KiB chunks, 1 thread)
    let stream = N6Stream::new(&key);
    println!("Stream SN6F ({} bytes, 64 KiB chunks, 1 thread):", size);
    for cb in Backend::supported_all() {
        if cb == Backend::Portable {
            continue;
        }
        for pvb in PolyvalBackend::supported_all() {
            if pvb == PolyvalBackend::Portable {
                continue;
            }
            let ct = stream
                .seal_bytes_with_backend(&nonce, aad, &msg, DEFAULT_CHUNK_SIZE, cb, pvb)
                .unwrap();
            let enc = bench_mib_s(size, 0.30, || {
                let c = stream
                    .seal_bytes_with_backend(&nonce, aad, &msg, DEFAULT_CHUNK_SIZE, cb, pvb)
                    .unwrap();
                std::hint::black_box(c);
            });
            let dec = bench_mib_s(size, 0.30, || {
                let p = stream.open_bytes_with_backend(aad, &ct, cb, pvb).unwrap();
                std::hint::black_box(p);
            });
            println!(
                "  {:12} + {:16} enc = {:8.1} MiB/s   dec = {:8.1} MiB/s",
                cb.name(),
                pvb.name(),
                enc,
                dec
            );
        }
    }

    if eff_threads > 1 {
        println!(
            "Stream SN6F ({} bytes, 64 KiB chunks, {} threads):",
            size, eff_threads
        );
        for cb in Backend::supported_all() {
            if cb == Backend::Portable {
                continue;
            }
            for pvb in PolyvalBackend::supported_all() {
                if pvb == PolyvalBackend::Portable {
                    continue;
                }
                let ct = stream
                    .seal_bytes_parallel_with_backend(
                        &nonce,
                        aad,
                        &msg,
                        DEFAULT_CHUNK_SIZE,
                        eff_threads,
                        cb,
                        pvb,
                    )
                    .unwrap();
                let enc = bench_mib_s(size, 0.30, || {
                    let c = stream
                        .seal_bytes_parallel_with_backend(
                            &nonce,
                            aad,
                            &msg,
                            DEFAULT_CHUNK_SIZE,
                            eff_threads,
                            cb,
                            pvb,
                        )
                        .unwrap();
                    std::hint::black_box(c);
                });
                let dec = bench_mib_s(size, 0.30, || {
                    let p = stream
                        .open_bytes_parallel_with_backend(aad, &ct, eff_threads, cb, pvb)
                        .unwrap();
                    std::hint::black_box(p);
                });
                println!(
                    "  {:12} + {:16} enc = {:8.1} MiB/s   dec = {:8.1} MiB/s",
                    cb.name(),
                    pvb.name(),
                    enc,
                    dec
                );
            }
        }
    }

    Ok(())
}

fn cmd_selftest() -> Result<(), String> {
    let key = [0xA5u8; KEY_LEN];
    let nonce = [0x3Cu8; NONCE_LEN];
    let aad = b"octavo-n6-selftest-aad";
    let mut msg = vec![0u8; 70_000];
    for (i, b) in msg.iter_mut().enumerate() {
        *b = ((i * 131 + 17) & 0xFF) as u8;
    }

    // Cross-backend core parity
    let core = N6Key::new(&key, &nonce);
    let mut base = vec![[0u8; BLOCK_LEN]; 8];
    for (i, blk) in base.iter_mut().enumerate() {
        for (j, byte) in blk.iter_mut().enumerate() {
            *byte = ((i * 29 + j * 7 + 3) & 0xFF) as u8;
        }
    }
    let mut ref_ct = base.clone();
    core.encrypt_blocks(&mut ref_ct, 42, Backend::Portable);
    for b in Backend::supported_all() {
        let mut ct = base.clone();
        core.encrypt_blocks(&mut ct, 42, b);
        if ct != ref_ct {
            return Err(format!("core encrypt parity mismatch on {}", b.name()));
        }
        core.decrypt_blocks(&mut ct, 42, b);
        if ct != base {
            return Err(format!("core decrypt round-trip mismatch on {}", b.name()));
        }
    }

    // Cross-backend POLYVAL parity
    let pv_key = [0x5Au8; 16];
    let ref_pv =
        polyval_parts_with_backend(PolyvalBackend::Portable, &pv_key, &[aad, &msg[..4099]]);
    for pvb in PolyvalBackend::supported_all() {
        let got = polyval_parts_with_backend(pvb, &pv_key, &[aad, &msg[..4099]]);
        if got != ref_pv {
            return Err(format!("POLYVAL parity mismatch on {}", pvb.name()));
        }
    }

    // AEAD & Stream parity across all supported backend pairs
    let aead = N6Aead::new(&key);
    let ref_aead = aead.seal_with_backend(
        &nonce,
        aad,
        &msg[..4099],
        Backend::Portable,
        PolyvalBackend::Portable,
    );
    for cb in Backend::supported_all() {
        for pvb in PolyvalBackend::supported_all() {
            let blob = aead.seal_with_backend(&nonce, aad, &msg[..4099], cb, pvb);
            if blob != ref_aead {
                return Err(format!(
                    "AEAD seal parity mismatch on ({:?}, {:?})",
                    cb, pvb
                ));
            }
            let pt = aead
                .open_with_backend(aad, &blob, cb, pvb)
                .map_err(|e| e.to_string())?;
            if pt != &msg[..4099] {
                return Err(format!("AEAD open mismatch on ({:?}, {:?})", cb, pvb));
            }
        }
    }

    let st = N6Stream::new(&key);
    let ref_stream = st
        .seal_bytes_with_backend(
            &nonce,
            aad,
            &msg,
            16_384,
            Backend::Portable,
            PolyvalBackend::Portable,
        )
        .map_err(|e| e.to_string())?;
    for cb in Backend::supported_all() {
        for pvb in PolyvalBackend::supported_all() {
            let blob = st
                .seal_bytes_with_backend(&nonce, aad, &msg, 16_384, cb, pvb)
                .map_err(|e| e.to_string())?;
            if blob != ref_stream {
                return Err(format!(
                    "Stream seal parity mismatch on ({:?}, {:?})",
                    cb, pvb
                ));
            }
            let pt = st
                .open_bytes_with_backend(aad, &blob, cb, pvb)
                .map_err(|e| e.to_string())?;
            if pt != msg {
                return Err(format!("Stream open mismatch on ({:?}, {:?})", cb, pvb));
            }
        }
    }

    // RFC 7914 scrypt quick self-check (N=16, r=1, p=1)
    let mut dk = [0u8; 64];
    scrypt::scrypt(b"", b"", 4, 1, 1, &mut dk).map_err(|e| e.to_string())?;
    if dk[0] != 0x77 || dk[63] != 0x06 {
        return Err("scrypt selftest vector mismatch".to_string());
    }

    println!(
        "octavo-n6 selftest PASS (core backends: {}, polyval backends: {}, scrypt: RFC 7914)",
        Backend::supported_all().len(),
        PolyvalBackend::supported_all().len()
    );
    Ok(())
}

fn main() {
    let mut args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
    }
    let res = match args[1].as_str() {
        "enc" => cmd_enc(&args[2..]),
        "dec" => cmd_dec(&args[2..]),
        "bench" => cmd_bench(&args[2..]),
        "hear" => cmd_hear(&args[2..]),
        "selftest" => cmd_selftest(),
        "--help" | "-h" => usage(),
        _ => usage(),
    };
    for a in &mut args {
        wipe_string(a);
    }
    if let Err(e) = res {
        eprintln!("error: {}", e);
        process::exit(1);
    }
}
