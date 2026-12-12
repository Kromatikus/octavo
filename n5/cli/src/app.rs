//! `octavo-n5`: seal/open files with the experimental N5 cipher (SN5F v1 container over the 0x2E
//! POLYVAL-SIV AEAD, or `--format 0x32` for the streaming POLYVAL-SIV blob).
//! Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use octavo_n5::aead::{default_threads, Aead};
use crate::format::{self, FileError, PrefixReader, FILE_NONCE_LEN};
use crate::{earworm, fsio, policy, sid, stream, HONEST};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const BANNER: &str = "WARNING: Octavo N5 is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.";
const IO_BUF: usize = 1 << 20;
/// V4: file-output BufWriter capacity. Records (tag + 64 KiB chunk) are larger, so they go
/// straight to the file (one copy); small writes still coalesce.
const OUT_BUF: usize = 64 << 10;

fn prog() -> String {
    std::env::args_os()
        .next()
        .map(PathBuf::from)
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "octavo-n5".to_string())
}

fn emit(msg: impl std::fmt::Display) {
    eprintln!("{}: {msg}", prog());
}


#[derive(Parser)]
#[command(
    name = "octavo-n5",
    version,
    about = "octavo-n5: seal/open files with the experimental 1024-bit N5 cipher (default: SN5F v1 over the 0x2E POLYVAL-SIV AEAD; --format 0x32 writes a streaming POLYVAL-SIV blob).",
    before_help = BANNER,
    after_help = "Octavo is still homemade; for real secrets use AES-GCM-SIV, age, or libsodium.\n\nExit codes: 0 ok; 1 rejected or failed (bad key file, weak seed, auth/format error, I/O); 2 usage error.\n\nN5 cannot open N4 (SN4F/, SN4C/) or older files; use octavo-n4 for those."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Make a new key: a 1024-bit seed from the OS CSPRNG, written as 256 hex digits to a NEW 0600 file.
    #[command(before_help = BANNER, after_help = HONEST)]
    Keygen {
        /// Key file to create (refuses to overwrite).
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Check a key file against the seed policy (never prints the key).
    #[command(before_help = BANNER, after_help = HONEST)]
    CheckKey {
        #[arg(short, long)]
        key: PathBuf,
    },
    /// Encrypt a file or stdin. Default: SN5F v1 (chunked, each chunk sealed with the N5 0x2E POLYVAL-SIV AEAD). `--format 0x32` writes a streaming N5 0x32 blob (no 1 GiB cap).
    #[command(before_help = BANNER, after_help = HONEST)]
    Seal(SealArgs),
    /// Decrypt and verify. Auto-detects SN5F v1 or an N5 0x32 blob. The output file appears only if EVERY chunk (and, for 0x32, the final tag and every segment) verify. N4 (SN4F/, SN4C/) and N3 (SN3F/, SN3C/) files are refused.
    #[command(before_help = BANNER, after_help = HONEST)]
    Open(OpenArgs),
    /// Play the "key earworm": a short tune derived one-way from the key, to check a key by ear. Prints the 16 notes; can also write WAV, MIDI, C64 .sid and a rendered SID WAV. The tune is not the key and cannot give it back.
    #[command(before_help = BANNER, after_help = HONEST)]
    Hear {
        #[arg(short, long)]
        key: PathBuf,
        /// Also write the tune as a WAV file (mode 0600; refuses to overwrite without --force).
        #[arg(long)]
        wav: Option<PathBuf>,
        /// Also write the tune as a standard MIDI file (format 0, one track; mode 0600; refuses to
        /// overwrite without --force).
        #[arg(long)]
        midi: Option<PathBuf>,
        /// General MIDI program (instrument) for --midi, 0..=127. Default 0 = Acoustic Grand Piano.
        #[arg(long, default_value_t = earworm::DEFAULT_PROGRAM, value_parser = clap::value_parser!(u8).range(0..=127))]
        program: u8,
        /// Also write the tune as a Commodore 64 PSID v2 .sid file (own 6502 player; 3 voices: melody,
        /// bass, arpeggio; PAL; loops). Mode 0600; refuses to overwrite without --force.
        #[arg(long)]
        sid: Option<PathBuf>,
        /// Also write that SID tune rendered to a WAV (44.1 kHz) by the built-in 6502 + SID-style synth.
        /// Mode 0600; refuses to overwrite without --force.
        #[arg(long)]
        sid_wav: Option<PathBuf>,
        /// Replace existing --wav / --midi / --sid / --sid-wav files (atomically).
        #[arg(short, long)]
        force: bool,
    },
    /// Print the weak-seed policy.
    #[command(before_help = BANNER, after_help = HONEST)]
    Policy,
}

#[derive(Args)]
struct Common {
    /// Key file (256 hex digits, 0600), e.g. from `octavo-n5 keygen`.
    #[arg(short, long)]
    key: PathBuf,
    /// Input file; `-` or omitted = stdin.
    input: Option<PathBuf>,
    /// Output file (`-` = stdout).
    #[arg(short, long)]
    out: Option<PathBuf>,
    /// Associated data (UTF-8 text), must match on open.
    #[arg(long, conflicts_with = "ad_hex")]
    ad: Option<String>,
    /// Associated data as hex.
    #[arg(long)]
    ad_hex: Option<String>,
    /// Worker threads (default: CPUs, at most 8). Output bytes do not depend on it.
    #[arg(short = 'j', long, value_parser = clap::value_parser!(u16).range(1..=256))]
    threads: Option<u16>,
    /// Replace an existing output file (atomically).
    #[arg(short, long)]
    force: bool,
}

#[derive(Args)]
struct SealArgs {
    #[command(flatten)]
    c: Common,
    /// Plaintext bytes per chunk. SN5F: a multiple of 128 in 128..=1048576 (default 65536).
    /// For `--format 0x32`: one of 32768, 65536, 131072, or 262144 (32/64/128/256 KiB).
    #[arg(long, default_value_t = format::DEFAULT_CHUNK)]
    chunk_size: usize,
    /// Output format: `sn5f` (default, SN5F v1 over 0x2E) or `0x32` (raw N5 streaming POLYVAL-SIV blob).
    #[arg(long, value_enum, default_value_t = SealFormat::Sn5f)]
    format: SealFormat,
    /// Allow the PUBLIC demo seed (samples and tests only).
    #[arg(long)]
    allow_demo_seed: bool,
    /// TESTS ONLY: use this 32-hex-digit file nonce instead of a fresh OS-RNG one. Reusing a file
    /// nonce with the same key and AD makes equal files encrypt equally.
    #[arg(long, hide = true)]
    test_file_nonce: Option<String>,
}

#[derive(Args)]
struct OpenArgs {
    #[command(flatten)]
    c: Common,
    /// Allow `-o -` (stdout). Each chunk is written as soon as IT verifies, so if a later chunk
    /// fails (or the file was cut short), stdout already holds a verified prefix that cannot be
    /// withheld; the tool then exits 1 and you must discard that output.
    #[arg(long)]
    stdout_unverified_tail: bool,
}

/// Sealer output format. `open` auto-detects either kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum SealFormat {
    /// SN5F v1 chunked container over the 0x2E POLYVAL-SIV AEAD (default).
    #[default]
    Sn5f,
    /// Raw N5 0x32 streaming POLYVAL-SIV blob (`SN5C/` || 0x32 || ...).
    #[value(name = "0x32", alias = "stream", alias = "seg")]
    Pvseg,
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("{}: error: {msg}", prog());
    ExitCode::from(1)
}
fn usage(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("{}: usage error: {msg}", prog());
    ExitCode::from(2)
}

fn user_ad(c: &Common) -> Result<Vec<u8>, ExitCode> {
    match (&c.ad, &c.ad_hex) {
        (Some(t), _) => Ok(t.as_bytes().to_vec()),
        (None, Some(h)) => crate::unhex(h.trim()).ok_or_else(|| usage("--ad-hex is not an even-length hex string")),
        (None, None) => Ok(Vec::new()),
    }
}

fn load_key(p: &Path) -> Result<crate::Seed, ExitCode> {
    match crate::load_key(p) {
        Ok((seed, warn)) => {
            for w in warn {
                emit(format!("warning: {w}"));
            }
            Ok(seed)
        }
        Err(e) => Err(fail(e)),
    }
}

fn is_stdio(p: &Option<PathBuf>) -> bool {
    p.as_ref().map_or(true, |p| p.as_os_str() == "-")
}

fn open_input(c: &Common) -> Result<Box<dyn Read>, ExitCode> {
    if is_stdio(&c.input) {
        return Ok(Box::new(BufReader::with_capacity(IO_BUF, io::stdin().lock())));
    }
    let p = c.input.as_ref().unwrap();
    match File::open(p) {
        Ok(f) => Ok(fsio::input_reader(f)),
        Err(e) => Err(fail(format!("cannot open {}: {e}", p.display()))),
    }
}

/// For a file output: refuse an existing file without --force, refuse output == input, and make
/// a private temp file next to it (published only on success).
fn prepare_out(c: &Common, dst: &Path) -> Result<fsio::TempOut, ExitCode> {
    if !c.force && std::fs::symlink_metadata(dst).is_ok() {
        return Err(fail(format!("{} exists (use --force to replace it)", dst.display())));
    }
    if !is_stdio(&c.input) {
        if let (Some(a), Some(b)) = (fsio::ident(c.input.as_ref().unwrap()), fsio::ident(dst)) {
            if a == b {
                return Err(fail("input and output are the same file"));
            }
        }
    }
    fsio::TempOut::for_dst(dst).map_err(|e| fail(format!("cannot create a temporary file next to {}: {e}", dst.display())))
}

type Job<'a> = dyn FnMut(&mut dyn Write) -> Result<format::Summary, FileError> + 'a;

/// Run `job` into `-o FILE` (temp + atomic publish) or stdout.
fn run_to(c: &Common, to_stdout: bool, job: &mut Job) -> ExitCode {
    if to_stdout {
        let out = io::stdout();
        let mut w = BufWriter::with_capacity(IO_BUF, out.lock());
        let r = job(&mut w);
        let flushed = w.flush();
        return match (r, flushed) {
            (Ok(_), Ok(())) => ExitCode::SUCCESS,
            (Err(e), _) => fail(e),
            (_, Err(e)) => fail(format!("writing stdout: {e}")),
        };
    }
    let dst = c.out.as_ref().unwrap();
    let mut t = match prepare_out(c, dst) {
        Ok(t) => t,
        Err(code) => return code,
    };
    let r = {
        // V4: a helper thread starts writeback of each finished 8 MiB window, so the fsync in
        // `publish` has little left to do (durability unchanged: publish still fsyncs first).
        let mut wb = fsio::WritebackWriter::new(&mut t.file);
        let mut w = BufWriter::with_capacity(OUT_BUF, &mut wb);
        match job(&mut w) {
            Ok(s) => w.flush().map(|_| s).map_err(FileError::Io),
            Err(e) => Err(e),
        }
    };
    match r {
        // dropping `t` without publishing wipes and removes the temp file: nothing is written
        Err(e) => fail(e),
        Ok(_) => match t.publish(dst, c.force) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(format!("cannot publish {}: {e}", dst.display())),
        },
    }
}

fn run_seal(a: SealArgs) -> ExitCode {
    let c = &a.c;
    if a.format == SealFormat::Sn5f {
        if let Err(e) = format::check_chunk_size(a.chunk_size) {
            return usage(e);
        }
    } else if let Err(e) = stream::size_code_from_chunk(a.chunk_size) {
        return usage(e);
    }
    let ad = match user_ad(c) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let mut nonce = [0u8; FILE_NONCE_LEN];
    match &a.test_file_nonce {
        Some(h) => match crate::unhex(h.trim()) {
            Some(v) if v.len() == FILE_NONCE_LEN => {
                nonce.copy_from_slice(&v);
                emit("warning: --test-file-nonce is for tests only; never reuse a file nonce for real data");
            }
            _ => return usage("--test-file-nonce needs exactly 32 hex digits"),
        },
        None => {
            if let Err(e) = getrandom::getrandom(&mut nonce) {
                return fail(format!("OS RNG failed: {e}"));
            }
        }
    }
    let to_stdout = is_stdio(&c.out);
    if to_stdout && io::stdout().is_terminal() {
        return usage("refusing to write ciphertext to a terminal; use -o FILE or redirect stdout");
    }
    let seed = match load_key(&c.key) {
        Ok(s) => s,
        Err(code) => return code,
    };
    if policy::is_demo_seed(&seed[..]) {
        if !a.allow_demo_seed {
            return fail("this key is the PUBLIC demo seed; anyone can open what it seals (pass --allow-demo-seed for samples/tests)");
        }
        emit("warning: sealing with the PUBLIC demo seed: this protects nothing");
    }
    let threads = c.threads.map_or_else(default_threads, |t| t as usize);
    let mut input = match open_input(c) {
        Ok(r) => r,
        Err(code) => return code,
    };
    match a.format {
        SealFormat::Sn5f => {
            let aead = Aead::new(&seed).with_threads(1);
            drop(seed);
            run_to(c, to_stdout, &mut |w| format::seal_stream(&aead, &mut input, w, a.chunk_size, &ad, &nonce, threads))
        }
        SealFormat::Pvseg => {
            run_to(c, to_stdout, &mut |w| {
                stream::seal_stream(&seed, &mut input, w, a.chunk_size, &ad, &nonce, threads)
            })
        }
    }
}

fn parent_or_temp(c: &Common) -> PathBuf {
    match &c.out {
        Some(p) if p.as_os_str() != "-" => match p.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        },
        _ => std::env::temp_dir(),
    }
}

/// Run a 0x32 open into a private temp, and only publish (or copy to stdout)
/// after the final tag and every segment have verified. Nothing is released
/// on failure.
fn run_0x32_open(c: &Common, to_stdout: bool, job: &mut Job) -> ExitCode {
    if !to_stdout {
        return run_to(c, false, job);
    }
    let dir = parent_or_temp(c);
    let mut t = match fsio::TempOut::new_in(&dir, "octavo-n5-0x32-pt") {
        Ok(t) => t,
        Err(e) => return fail(format!("cannot create a temporary plaintext file: {e}")),
    };
    let r = {
        // V4: a helper thread starts writeback of each finished 8 MiB window, so the fsync in
        // `publish` has little left to do (durability unchanged: publish still fsyncs first).
        let mut wb = fsio::WritebackWriter::new(&mut t.file);
        let mut w = BufWriter::with_capacity(OUT_BUF, &mut wb);
        match job(&mut w) {
            Ok(s) => w.flush().map(|_| s).map_err(FileError::Io),
            Err(e) => Err(e),
        }
    };
    match r {
        Err(e) => fail(e),
        Ok(_) => {
            if let Err(e) = t.file.seek(SeekFrom::Start(0)) {
                return fail(format!("rewinding verified plaintext: {e}"));
            }
            let out = io::stdout();
            let mut w = BufWriter::with_capacity(IO_BUF, out.lock());
            match io::copy(&mut t.file, &mut w).and_then(|_| w.flush()) {
                Ok(_) => ExitCode::SUCCESS,
                Err(e) => fail(format!("writing stdout: {e}")),
            }
        }
    }
}

fn run_open(a: OpenArgs) -> ExitCode {
    let c = &a.c;
    let ad = match user_ad(c) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let to_stdout = match &c.out {
        None => return usage("open needs -o FILE (or `-o - --stdout-unverified-tail` to stream to stdout)"),
        Some(p) if p.as_os_str() == "-" => {
            if !a.stdout_unverified_tail {
                return usage("`-o -` needs --stdout-unverified-tail (stdout cannot be withheld if a later SN5F chunk fails; 0x32 still withholds until the whole blob verifies)");
            }
            true
        }
        Some(_) => {
            if a.stdout_unverified_tail {
                return usage("--stdout-unverified-tail only applies to `-o -`");
            }
            false
        }
    };
    let seed = match load_key(&c.key) {
        Ok(s) => s,
        Err(code) => return code,
    };
    if policy::is_demo_seed(&seed[..]) {
        emit("warning: this key is the PUBLIC demo seed: whatever it sealed is not secret");
    }
    let threads = c.threads.map_or_else(default_threads, |t| t as usize);

    // Peek the input ourselves so 0x32 can use a seekable file (or a spool)
    // and SN5F can stay a single streaming pass.
    if is_stdio(&c.input) {
        let mut stdin = BufReader::with_capacity(IO_BUF, io::stdin().lock());
        let mut peek = [0u8; 6];
        let npeek = match stdin.read(&mut peek) {
            Ok(n) => n,
            Err(e) => return fail(format!("reading stdin: {e}")),
        };
        let magic = &peek[..npeek];
        if stream::is_older_prefix(magic) {
            return fail(stream::older_era_error(magic));
        }
        if stream::is_pvseg_header(magic) {
            if to_stdout {
                eprintln!(
                    "{}: warning: writing a 0x32 blob to stdout; plaintext is withheld in a temporary file until the final tag and every segment verify, then copied to stdout.",
                    prog()
                );
            }
            let dir = parent_or_temp(c);
            let mut spool = match stream::spool_blob(magic, stdin, &dir) {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            return run_0x32_open(c, to_stdout, &mut |w| {
                stream::open_seek(&seed, &mut spool.file, w, &ad, threads)
            });
        }
        if to_stdout {
            eprintln!(
                "{}: warning: writing to stdout chunk by chunk; if a later chunk fails or the file was cut short, \
                 stdout already holds a verified prefix that cannot be withheld. Exit code 1 means: discard the output.",
                prog()
            );
        }
        let mut chained = PrefixReader::new(peek[..npeek].to_vec(), stdin);
        return run_to(c, to_stdout, &mut |w| {
            let aead = Aead::new(&seed).with_threads(1);
            format::open_stream(&aead, &mut chained, w, &ad, threads)
        });
    }

    let path = c.input.as_ref().unwrap();
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => return fail(format!("cannot open {}: {e}", path.display())),
    };
    let mut peek = [0u8; 6];
    let npeek = match file.read(&mut peek) {
        Ok(n) => n,
        Err(e) => return fail(format!("reading {}: {e}", path.display())),
    };
    if let Err(_e) = file.seek(SeekFrom::Start(0)) {
        // Named pipe or other non-seekable path: spool 0x32, or PrefixReader for SN5F.
        if stream::is_older_prefix(&peek[..npeek]) {
            return fail(stream::older_era_error(&peek[..npeek]));
        }
        if stream::is_pvseg_header(&peek[..npeek]) {
            if to_stdout {
                eprintln!(
                    "{}: warning: writing a 0x32 blob to stdout; plaintext is withheld in a temporary file until the final tag and every segment verify, then copied to stdout.",
                    prog()
                );
            }
            let dir = parent_or_temp(c);
            let mut spool = match stream::spool_blob(&peek[..npeek], file, &dir) {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            return run_0x32_open(c, to_stdout, &mut |w| {
                stream::open_seek(&seed, &mut spool.file, w, &ad, threads)
            });
        }
        if to_stdout {
            eprintln!(
                "{}: warning: writing to stdout chunk by chunk; if a later chunk fails or the file was cut short, \
                 stdout already holds a verified prefix that cannot be withheld. Exit code 1 means: discard the output.",
                prog()
            );
        }
        let mut chained = PrefixReader::new(peek[..npeek].to_vec(), file);
        return run_to(c, to_stdout, &mut |w| {
            let aead = Aead::new(&seed).with_threads(1);
            format::open_stream(&aead, &mut chained, w, &ad, threads)
        });
    }
    let magic = &peek[..npeek];
    if stream::is_older_prefix(magic) {
        return fail(stream::older_era_error(magic));
    }
    if stream::is_pvseg_header(magic) {
        if to_stdout {
            eprintln!(
                "{}: warning: writing a 0x32 blob to stdout; plaintext is withheld in a temporary file until the final tag and every segment verify, then copied to stdout.",
                prog()
            );
        }
        return run_0x32_open(c, to_stdout, &mut |w| {
            stream::open_seek(&seed, &mut file, w, &ad, threads)
        });
    }
    if to_stdout {
        eprintln!(
            "{}: warning: writing to stdout chunk by chunk; if a later chunk fails or the file was cut short, \
             stdout already holds a verified prefix that cannot be withheld. Exit code 1 means: discard the output.",
            prog()
        );
    }
    let mut file = fsio::input_reader(file);
    run_to(c, to_stdout, &mut |w| {
        let aead = Aead::new(&seed).with_threads(1);
        format::open_stream(&aead, &mut file, w, &ad, threads)
    })
}

pub fn cli_main() -> ExitCode {
    let name: &'static str = Box::leak(prog().into_boxed_str());
    let cmd = Cli::command().name(name);
    let cli = match Cli::from_arg_matches(&cmd.get_matches()) {
        Ok(c) => c,
        Err(e) => e.exit(),
    };
    match cli.cmd {
        Cmd::Keygen { out } => {
            let seed = match crate::keygen_seed() {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            match fsio::write_new_secret(&out, &crate::seed_file_text(&seed)) {
                Ok(()) => {
                    eprintln!("{}: wrote a new key to {} (mode 0600). Keep it secret; it is never printed.", prog(), out.display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("cannot write {}: {e}", out.display())),
            }
        }
        Cmd::CheckKey { key } => match crate::load_key(&key) {
            Ok((seed, warn)) => {
                for w in warn {
                    emit(format!("warning: {w}"));
                }
                if policy::is_demo_seed(&seed[..]) {
                    println!("key OK by the weak-seed rule, BUT it is the PUBLIC demo seed (seal refuses it without --allow-demo-seed)");
                } else {
                    println!("key OK: 1024-bit seed passes the weak-seed rule (a structure check, not an entropy test)");
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Cmd::Seal(a) => run_seal(a),
        Cmd::Open(a) => run_open(a),
        Cmd::Hear { key, wav, midi, program, sid: sid_out, sid_wav, force } => {
            let seed = match load_key(&key) {
                Ok(s) => s,
                Err(e) => return e,
            };
            let t = earworm::tune(&seed);
            drop(seed); // the key is wiped (Zeroizing) as soon as the tune is derived
            println!("{}", earworm::notes_text(&t));
            // private (0600) temp file next to the target, published only when complete; an existing
            // file is never clobbered unless --force (then replaced atomically)
            let write_out = |p: &Path, data: &[u8]| -> io::Result<()> {
                if !force && std::fs::symlink_metadata(p).is_ok() {
                    return Err(io::Error::new(io::ErrorKind::AlreadyExists, "file exists (use --force to replace it)"));
                }
                let mut t = fsio::TempOut::for_dst(p)?;
                t.file.write_all(data)?;
                t.publish(p, force)
            };
            let sid_wav_data = match sid_wav.as_ref().map(|_| sid::sid_wav(&t)).transpose() {
                Ok(d) => d,
                Err(e) => return fail(format!("SID render failed: {e}")),
            };
            for (p, data) in [
                (wav.as_ref(), wav.as_ref().map(|_| earworm::wav(&t))),
                (midi.as_ref(), midi.as_ref().map(|_| earworm::midi(&t, program))),
                (sid_out.as_ref(), sid_out.as_ref().map(|_| sid::psid(&t))),
                (sid_wav.as_ref(), sid_wav_data),
            ] {
                if let (Some(p), Some(data)) = (p, data) {
                    if let Err(e) = write_out(p, &data) {
                        return fail(format!("cannot write {}: {e}", p.display()));
                    }
                    emit(format!("wrote {}", p.display()));
                }
            }
            ExitCode::SUCCESS
        }
        Cmd::Policy => {
            print!("{}", policy::POLICY_TEXT);
            ExitCode::SUCCESS
        }
    }
}
