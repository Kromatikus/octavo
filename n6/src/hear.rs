//! Musical WAV renderers (`octavo-n6 hear` and `octavo-n6 hear --sid`):
//!
//! 1. **Fluid mode** (default): renders a ~7.2-second 44.1 kHz 16-bit mono WAV where
//!    N6's per-block CRC32C+SplitMix64 fluidity phase modulates vibrato rate/depth and
//!    2nd/3rd/5th harmonic overtone balance across an 8-note C-major octave progression.
//! 2. **SID mode** (`--sid`): renders a ~29.5-second 44.1 kHz 16-bit mono Commodore 64
//!    SID 6581-style 3-voice chiptune in D Dorian at 132 BPM driven deterministically by
//!    1,024 N6 ciphertext bytes (PWM pulse lead with grace notes & vibrato, 50 Hz PAL
//!    chord arpeggios, saw/triangle octave bass multiplexed with 15-bit LFSR noise snare
//!    and hat hits, resonant SVF low-pass sweep, soft saturation, peak ~25,000, 0 clipping,
//!    clean fade to 0 at both ends).

use crate::cipher::{Backend, N6Key, BLOCK_LEN};
use std::f64::consts::{PI, TAU};
use std::fs::File;
use std::io::{BufWriter, Write};

fn write_wav_mono_i16(path: &str, sample_rate: u32, pcm: &[i16]) -> std::io::Result<usize> {
    let data_bytes = (pcm.len() * 2) as u32;
    let mut f = BufWriter::new(File::create(path)?);
    f.write_all(b"RIFF")?;
    f.write_all(&(36 + data_bytes).to_le_bytes())?;
    f.write_all(b"WAVEfmt ")?;
    f.write_all(&16u32.to_le_bytes())?;
    f.write_all(&1u16.to_le_bytes())?;
    f.write_all(&1u16.to_le_bytes())?;
    f.write_all(&sample_rate.to_le_bytes())?;
    f.write_all(&(sample_rate * 2).to_le_bytes())?;
    f.write_all(&2u16.to_le_bytes())?;
    f.write_all(&16u16.to_le_bytes())?;
    f.write_all(b"data")?;
    f.write_all(&data_bytes.to_le_bytes())?;
    for &sample in pcm {
        f.write_all(&sample.to_le_bytes())?;
    }
    f.flush()?;
    Ok((44 + data_bytes) as usize)
}

/// Render the N6 fluid musical WAV to `path`.
/// Returns `(total_wav_bytes, first_sample, last_sample)`.
pub fn render_fluid_wav(key: &N6Key, path: &str) -> std::io::Result<(usize, i16, i16)> {
    let sample_rate = 44_100u32;
    // 8-note C-major octave (C4..C5) + resolve to C4, 0.8s per note = 7.2s
    let freqs: [f64; 9] = [
        261.6256, // C4
        293.6648, // D4
        329.6276, // E4
        349.2282, // F4
        391.9954, // G4
        440.0000, // A4
        493.8833, // B4
        523.2511, // C5
        261.6256, // C4 resolve
    ];
    let note_samples = (sample_rate as f64 * 0.80) as usize;
    let total_samples = note_samples * freqs.len();
    let mut pcm = Vec::<i16>::with_capacity(total_samples);

    let mut phase_acc = 0.0f64;
    let mut drone_acc = 0.0f64;
    let drone_freq = 130.8128f64; // C3 warm bass drone

    let fade_in_len = (sample_rate as f64 * 0.25) as usize;
    let fade_out_len = (sample_rate as f64 * 0.45) as usize;

    for (note_idx, &base_freq) in freqs.iter().enumerate() {
        let p16 = key.phase(note_idx as u64);
        let vib_rate = 4.2 + (p16[0] as f64 / 255.0) * 2.6;
        let vib_depth = 0.003 + (p16[1] as f64 / 255.0) * 0.006;
        let h2 = 0.18 + (p16[2] as f64 / 255.0) * 0.22;
        let h3 = 0.08 + (p16[3] as f64 / 255.0) * 0.16;
        let h5 = 0.03 + (p16[4] as f64 / 255.0) * 0.08;
        let timbre_mod = (p16[8] & 0x0F) as f64 / 15.0;

        for s in 0..note_samples {
            let t = (s as f64) / (sample_rate as f64);
            let frac = (s as f64) / (note_samples as f64);
            let attack = (t / 0.045).min(1.0);
            let release = ((1.0 - frac) / 0.12).min(1.0);
            let env = attack * release;

            let lfo = (TAU * vib_rate * t).sin();
            let inst_freq = base_freq * (1.0 + vib_depth * lfo);
            phase_acc += TAU * inst_freq / (sample_rate as f64);
            drone_acc += TAU * drone_freq / (sample_rate as f64);

            let sweep = 0.5 + 0.5 * (TAU * (0.6 + timbre_mod) * t).sin();
            let tone = phase_acc.sin()
                + (h2 * (0.7 + 0.6 * sweep)) * (2.0 * phase_acc).sin()
                + (h3 * (1.2 - 0.5 * sweep)) * (3.0 * phase_acc).sin()
                + h5 * (5.0 * phase_acc).sin();

            let drone = 0.22 * drone_acc.sin() + 0.08 * (1.5 * drone_acc).sin();

            let g = note_idx * note_samples + s;
            let fin = if g < fade_in_len {
                0.5 - 0.5 * (PI * g as f64 / fade_in_len as f64).cos()
            } else {
                1.0
            };
            let from_end = total_samples - 1 - g;
            let fout = if from_end < fade_out_len {
                0.5 - 0.5 * (PI * from_end as f64 / fade_out_len as f64).cos()
            } else {
                1.0
            };
            let master = fin * fout;

            let sample = (((tone * 0.36 * env) + drone * 0.45) * master).clamp(-0.98, 0.98);
            pcm.push((sample * 32767.0).round() as i16);
        }
    }

    let first = *pcm.first().unwrap_or(&0);
    let last = *pcm.last().unwrap_or(&0);
    let wav_bytes = write_wav_mono_i16(path, sample_rate, &pcm)?;
    Ok((wav_bytes, first, last))
}

// ---------------------------------------------------------------------------------------------
// SID 6581-style 3-voice chiptune renderer (octavo-n6 hear --sid)
// ---------------------------------------------------------------------------------------------

/// Summary statistics for a rendered SID WAV file.
#[derive(Debug, Clone)]
pub struct SidReport {
    pub wav_bytes: usize,
    pub samples: usize,
    pub duration_secs: f64,
    pub peak: i16,
    pub first_sample: i16,
    pub last_sample: i16,
    pub lead_notes: usize,
    pub ornaments: usize,
    pub prog: Vec<&'static str>,
}

struct ByteStream<'a> {
    data: &'a [u8],
    idx: usize,
}

impl<'a> ByteStream<'a> {
    fn new(data: &'a [u8], off: usize) -> Self {
        Self { data, idx: off }
    }
    fn b(&mut self) -> u8 {
        let v = self.data[self.idx % self.data.len()];
        self.idx += 1;
        v
    }
    fn pick<'b, T>(&mut self, seq: &'b [T]) -> &'b T {
        let i = (self.b() as usize) % seq.len();
        &seq[i]
    }
}

fn is_dorian(m: i32) -> bool {
    matches!(m.rem_euclid(12), 0 | 2 | 4 | 5 | 7 | 9 | 11)
}

fn chord_info(name: &str) -> (i32, [i32; 3]) {
    match name {
        "Dm" => (2, [2, 5, 9]),
        "Em" => (4, [4, 7, 11]),
        "F" => (5, [5, 9, 0]),
        "G" => (7, [7, 11, 2]),
        "Am" => (9, [9, 0, 4]),
        "C" => (0, [0, 4, 7]),
        _ => (2, [2, 5, 9]),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    A,
    B,
    A2,
    Coda,
}

fn section_of(bar: usize) -> Section {
    if bar < 4 {
        Section::A
    } else if bar < 8 {
        Section::B
    } else if bar < 12 {
        Section::A2
    } else {
        Section::Coda
    }
}

#[inline]
fn midi_hz(m: i32) -> f64 {
    440.0 * 2.0f64.powf((m as f64 - 69.0) / 12.0)
}

fn env_adsr(n: usize, sr: f64, a_sec: f64, d_sec: f64, s_lvl: f64, r_sec: f64, gate: usize) -> Vec<f64> {
    let a = ((a_sec * sr) as usize).max(1) as f64;
    let d = ((d_sec * sr) as usize).max(1) as f64;
    let r = ((r_sec * sr) as usize).max(1) as f64;
    let mut e = vec![0.0f64; n];
    for (idx, slot) in e.iter_mut().enumerate() {
        let fidx = idx as f64;
        *slot = if fidx < a {
            (fidx / a).min(1.0)
        } else {
            s_lvl + (1.0 - s_lvl) * (1.0 - (fidx - a) / d).clamp(0.0, 1.0)
        };
    }
    if gate < n {
        let lvl = e[gate.min(n - 1)];
        for (idx, slot) in e.iter_mut().enumerate().skip(gate) {
            let rel = lvl * (1.0 - (idx - gate) as f64 / r).clamp(0.0, 1.0);
            *slot = rel;
        }
    }
    e
}

fn lfsr15(n: usize, seed: u16) -> Vec<f64> {
    let mut reg = if (seed & 0x7FFF) == 0 { 1 } else { seed & 0x7FFF };
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let bit = ((reg >> 0) ^ (reg >> 1)) & 1;
        reg = (reg >> 1) | (bit << 14);
        out.push(if (reg & 1) != 0 { 1.0 } else { -1.0 });
    }
    out
}

fn svf_lowpass(x: &[f64], fc_arr: &[f64], q: f64, sr: f64) -> Vec<f64> {
    let mut low = 0.0f64;
    let mut band = 0.0f64;
    let mut y = vec![0.0f64; x.len()];
    let qq = 1.0 / q;
    let block = 64usize;
    let mut i = 0usize;
    while i < x.len() {
        let fc = fc_arr[i.min(fc_arr.len() - 1)];
        let f = 2.0 * (PI * fc.min(sr / 6.5) / sr).sin();
        let end = (i + block).min(x.len());
        for j in i..end {
            low += f * band;
            let high = x[j] - low - qq * band;
            band += f * high;
            y[j] = low;
        }
        i = end;
    }
    y
}

/// Render a 29.5-second 44.1 kHz 16-bit mono C64 SID-style chiptune driven deterministically
/// by 1,024 N6 ciphertext bytes produced from `key`.
pub fn render_sid_wav(key: &N6Key, path: &str) -> std::io::Result<SidReport> {
    let mut blocks = [[0u8; BLOCK_LEN]; 8];
    key.encrypt_blocks(&mut blocks, 0, Backend::best());
    let mut ct = [0u8; 1024];
    for (i, b) in blocks.iter().enumerate() {
        ct[i * BLOCK_LEN..(i + 1) * BLOCK_LEN].copy_from_slice(b);
    }
    render_sid_wav_from_bytes(&ct, path)
}

/// Render the SID chiptune directly from a deterministic byte stream (typically 1,024 N6 ciphertext bytes).
pub fn render_sid_wav_from_bytes(ct: &[u8], path: &str) -> std::io::Result<SidReport> {
    assert!(!ct.is_empty(), "SID seed ciphertext must be non-empty");

    const SR_U32: u32 = 44_100;
    const SR: f64 = 44_100.0;
    const BPM: f64 = 132.0;
    const BEAT: f64 = 60.0 / BPM;
    const BAR: f64 = 4.0 * BEAT;
    const BARS: usize = 16;
    const STEP: f64 = 0.020; // 50 Hz PAL arpeggio frame
    const TAIL: f64 = 0.45;
    let dur = (BARS as f64) * BAR + TAIL;
    let n_total = (dur * SR).round() as usize;

    // --- Harmony (D Dorian) ---
    const A_BANK: [[&str; 4]; 6] = [
        ["Dm", "C", "F", "G"],
        ["Dm", "G", "Dm", "C"],
        ["Dm", "F", "C", "G"],
        ["Dm", "Am", "C", "G"],
        ["Dm", "C", "G", "Dm"],
        ["Dm", "Em", "F", "G"],
    ];
    const B_BANK: [[&str; 4]; 6] = [
        ["F", "C", "G", "Dm"],
        ["F", "G", "Em", "Am"],
        ["C", "G", "Am", "F"],
        ["F", "Em", "Dm", "G"],
        ["Am", "G", "F", "C"],
        ["C", "Am", "F", "G"],
    ];
    let mut hs = ByteStream::new(ct, 0);
    let prog_a = *hs.pick(&A_BANK);
    let prog_b = *hs.pick(&B_BANK);
    let mut prog_a2 = prog_a;
    prog_a2[3] = if prog_a[3] != "G" { "G" } else { "C" };
    let coda = [
        prog_a[0],
        if prog_a[0] != "C" { "C" } else { "F" },
        "G",
        "Dm",
    ];
    let mut prog: Vec<&'static str> = Vec::with_capacity(BARS);
    prog.extend_from_slice(&prog_a);
    prog.extend_from_slice(&prog_b);
    prog.extend_from_slice(&prog_a2);
    prog.extend_from_slice(&coda);

    // --- Lead melody ---
    const RHY_A: [&[(usize, usize)]; 4] = [
        &[(0, 2), (2, 2), (4, 2), (6, 2), (8, 4), (12, 2), (14, 2)],
        &[(0, 4), (4, 2), (6, 2), (8, 2), (10, 2), (12, 4)],
        &[(0, 2), (2, 1), (3, 1), (4, 2), (6, 2), (8, 3), (11, 1), (12, 4)],
        &[(0, 3), (3, 1), (4, 4), (8, 2), (10, 2), (12, 2), (14, 2)],
    ];
    const RHY_B: [&[(usize, usize)]; 3] = [
        &[(0, 2), (2, 2), (4, 1), (5, 1), (6, 2), (8, 2), (10, 2), (12, 2), (14, 2)],
        &[(0, 1), (1, 1), (2, 2), (4, 2), (6, 1), (7, 1), (8, 2), (10, 2), (12, 3), (15, 1)],
        &[(0, 2), (2, 2), (4, 2), (6, 2), (8, 1), (9, 1), (10, 1), (11, 1), (12, 4)],
    ];
    const RHY_HI: [&[(usize, usize)]; 3] = [
        &[(0, 1), (1, 1), (2, 2), (4, 1), (5, 1), (6, 2), (8, 2), (10, 1), (11, 1), (12, 2), (14, 2)],
        &[(0, 2), (2, 1), (3, 1), (4, 1), (5, 1), (6, 2), (8, 1), (9, 1), (10, 2), (12, 1), (13, 1), (14, 2)],
        &[(0, 2), (2, 2), (4, 1), (5, 1), (6, 1), (7, 1), (8, 2), (10, 2), (12, 1), (13, 1), (14, 1), (15, 1)],
    ];

    let mut ms = ByteStream::new(ct, 137);
    let mut orn_s = ByteStream::new(ct, 401);
    let mut pwm_s = ByteStream::new(ct, 613);

    const LEAD_LO: i32 = 62; // D4
    const LEAD_HI: i32 = 86; // D6
    let scale: Vec<i32> = (LEAD_LO..=LEAD_HI).filter(|&m| is_dorian(m)).collect();

    struct LeadNote {
        start: f64,
        dur: f64,
        midi: i32,
        vel: f64,
        orn: bool,
    }
    let mut lead_notes: Vec<LeadNote> = Vec::new();
    let mut prev = 74i32;
    let mut motif: Vec<Option<(&'static [(usize, usize)], Vec<u8>)>> = vec![None; BARS];

    for bar in 0..BARS {
        let sec = section_of(bar);
        let (_, tones) = chord_info(prog[bar]);
        let chord_m: Vec<i32> = scale
            .iter()
            .copied()
            .filter(|&m| tones.contains(&m.rem_euclid(12)))
            .collect();

        let pos_in_sec = bar % 4;
        let (rhythm, contour, transpose_reuse) =
            if (pos_in_sec == 1 || pos_in_sec == 3) && bar > 0 && motif[bar - 1].is_some() && orn_s.b() % 3 != 0 {
                let (r, c) = motif[bar - 1].as_ref().unwrap();
                (*r, c.clone(), true)
            } else {
                let r: &'static [(usize, usize)] = match sec {
                    Section::A2 | Section::Coda => *ms.pick(&RHY_HI),
                    Section::B => *ms.pick(&RHY_B),
                    Section::A => *ms.pick(&RHY_A),
                };
                let c: Vec<u8> = (0..r.len()).map(|_| ms.b()).collect();
                motif[bar] = Some((r, c.clone()));
                (r, c, false)
            };

        let t0 = (bar as f64) * BAR;
        for (k, (&(s16, l16), &cb)) in rhythm.iter().zip(contour.iter()).enumerate() {
            let strong = s16 % 4 == 0;
            let mut m = if bar == BARS - 1 && k == rhythm.len() - 1 {
                if (prev - 74).abs() > (prev - 62).abs() { 62 } else { 74 }
            } else if strong || cb % 4 != 0 {
                let mut scored = chord_m.clone();
                scored.sort_by_key(|&c| (c - prev).abs());
                let mut pick = scored[(cb as usize) % scored.len().min(3)];
                if cb % 7 == 0 && scored.len() > 3 {
                    pick = scored[3];
                }
                pick
            } else {
                let idx = scale
                    .iter()
                    .enumerate()
                    .min_by_key(|&(_, &v)| (v - prev).abs())
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                let next_idx = if cb % 2 != 0 {
                    (idx + 1).min(scale.len() - 1)
                } else {
                    idx.saturating_sub(1)
                };
                scale[next_idx]
            };

            if transpose_reuse && !tones.contains(&m.rem_euclid(12)) && strong {
                m = *chord_m.iter().min_by_key(|&&c| (c - m).abs()).unwrap_or(&m);
            }
            if matches!(sec, Section::A2 | Section::Coda) && m < 69 && m + 12 <= LEAD_HI && cb % 3 == 0 {
                m += 12;
            }
            let start = t0 + (s16 as f64) * BEAT / 4.0;
            let note_dur = (l16 as f64) * BEAT / 4.0;
            let orn = l16 >= 2 && orn_s.b() % 4 == 0;
            let mut vel = if strong { 1.0 } else { 0.85 };
            if sec == Section::A {
                vel *= 0.9;
            }
            lead_notes.push(LeadNote {
                start,
                dur: note_dur,
                midi: m,
                vel,
                orn,
            });
            prev = m;
        }
    }

    // --- Voice 1: PWM pulse lead ---
    let mut lead = vec![0.0f64; n_total];
    let mut phrase_depth: [Option<f64>; 16] = [None; 16];
    let mut ornaments = 0usize;

    for note in &lead_notes {
        if note.orn {
            ornaments += 1;
        }
        let phrase = ((note.start / (2.0 * BAR)) as usize).min(15);
        let depth = *phrase_depth[phrase].get_or_insert_with(|| 0.08 + 0.22 * (pwm_s.b() as f64 / 255.0));
        let s0 = (note.start * SR).round() as usize;
        if s0 >= n_total {
            continue;
        }
        let len_sec = note.dur * 0.96 + 0.03;
        let n = ((len_sec * SR).round() as usize).min(n_total - s0);
        if n == 0 {
            continue;
        }
        let g = ((0.035 * SR) as usize).min(n);
        let nb = if is_dorian(note.midi + 2) {
            note.midi + 2
        } else {
            note.midi + 1
        };
        let base_hz = midi_hz(note.midi);
        let orn_hz = midi_hz(nb);
        let rate = 0.35 + 0.25 * ((phrase % 3) as f64);
        let gate = (note.dur * 0.92 * SR) as usize;
        let env = env_adsr(n, SR, 0.004, 0.09, 0.70, 0.03, gate);

        let mut ph = 0.0f64;
        for i in 0..n {
            let t_local = (i as f64) / SR;
            let f0 = if note.orn && i < g { orn_hz } else { base_hz };
            let vib_on = ((t_local - 0.18) / 0.1).clamp(0.0, 1.0);
            let f = f0 * 2.0f64.powf((0.12 / 12.0) * vib_on * (TAU * 5.5 * t_local).sin());
            ph = (ph + f / SR).fract();
            let abst = ((s0 + i) as f64) / SR;
            let pw = 0.5 + depth * (TAU * rate * abst + 0.7 * (phrase as f64)).sin();
            let w = if ph < pw { 1.0 } else { -1.0 };
            lead[s0 + i] += w * env[i] * note.vel;
        }
    }

    // --- Voice 2: 50 Hz PAL chord arpeggio ---
    let mut arp = vec![0.0f64; n_total];
    let mut arp_s = ByteStream::new(ct, 777);
    let nsteps = (dur / STEP).ceil() as usize;
    for st in 0..nsteps {
        let start = (st as f64) * STEP;
        let bar = ((start / BAR) as usize).min(BARS - 1);
        let (root, tones) = chord_info(prog[bar]);
        let sec = section_of(bar);
        let mut base = 60 + root;
        if base < 62 {
            base += 12;
        }
        let third = base + (tones[1] - root).rem_euclid(12);
        let fifth = base + (tones[2] - root).rem_euclid(12);
        let pattern = if matches!(sec, Section::A2 | Section::Coda) && arp_s.b() % 5 == 0 {
            [base, fifth, base + 12, fifth + 12]
        } else {
            [base, third, fifth, base + 12]
        };
        let m = pattern[st % 4];
        let s0 = (start * SR).round() as usize;
        if s0 >= n_total {
            break;
        }
        let n = ((STEP * SR).round() as usize).min(n_total - s0);
        if n == 0 {
            break;
        }
        let f = midi_hz(m);
        let mut ph = 0.0f64;
        for i in 0..n {
            ph = (ph + f / SR).fract();
            let pw = 0.5 + 0.18 * (TAU * 0.22 * ((s0 + i) as f64) / SR).sin();
            let w = if ph < pw { 1.0 } else { -1.0 };
            let tt = (i as f64) / SR;
            let e = 0.55 + 0.45 * (-tt / 0.012).exp();
            arp[s0 + i] += w * e;
        }
    }

    // --- Voice 3: octave bass + multiplexed 15-bit LFSR noise drums ---
    let mut bass = vec![0.0f64; n_total];
    let mut bass_s = ByteStream::new(ct, 911);
    let sixteenth = BEAT / 4.0;
    let nst = BARS * 16;
    for k in 0..nst {
        let start = (k as f64) * sixteenth;
        let bar = k / 16;
        let pos = k % 16;
        let (root, tones) = chord_info(prog[bar]);
        let mut m = 38 + root; // D2 = 38
        if m > 45 {
            m -= 12;
        }
        if pos % 2 == 1 {
            m += 12;
        }
        if pos == 15 && bass_s.b() % 2 == 0 {
            m = (38 + root) + (tones[2] - root).rem_euclid(12);
            if m > 50 {
                m -= 12;
            }
        }
        let s0 = (start * SR).round() as usize;
        if s0 >= n_total {
            continue;
        }
        let n = ((sixteenth * 0.98 * SR).round() as usize).min(n_total - s0);
        let f = midi_hz(m);
        for i in 0..n {
            let ph = ((i as f64) * f / SR).fract();
            let saw = 2.0 * ph - 1.0;
            let tri = 4.0 * (ph - 0.5).abs() - 1.0;
            let w = 0.62 * saw + 0.38 * tri;
            let tt = (i as f64) / SR;
            let e = (tt / 0.003).min(1.0) * (0.25 + 0.75 * (-tt / 0.055).exp());
            bass[s0 + i] += w * e;
        }
    }

    let mut drums = vec![0.0f64; n_total];
    let noise = lfsr15((0.12 * SR) as usize + 10, 0x7ACE);
    for bar in 0..BARS {
        for &beat in &[1usize, 3usize] {
            let start = (bar as f64) * BAR + (beat as f64) * BEAT;
            let s0 = (start * SR).round() as usize;
            let n = ((0.075 * SR) as usize).min(n_total.saturating_sub(s0));
            for i in 0..n {
                let tt = (i as f64) / SR;
                let e = (-tt / 0.028).exp();
                let body = (TAU * 180.0 * tt).sin() * (-tt / 0.03).exp() * 0.5;
                drums[s0 + i] += (noise[i] * 0.8 + body) * e;
            }
            let h0 = s0 + (0.5 * BEAT * SR) as usize;
            let hn = (0.025 * SR) as usize;
            if h0 + hn < n_total {
                for i in 0..hn {
                    let th = (i as f64) / SR;
                    drums[h0 + i] += noise[i] * (-th / 0.008).exp() * 0.35;
                }
            }
        }
    }

    // Channel multiplexing: duck bass for 60 ms on snare beats 2 & 4
    let mut duck = vec![1.0f64; n_total];
    for bar in 0..BARS {
        for &beat in &[1usize, 3usize] {
            let s0 = (((bar as f64) * BAR + (beat as f64) * BEAT) * SR).round() as usize;
            let end = (s0 + (0.06 * SR) as usize).min(n_total);
            for slot in &mut duck[s0..end] {
                *slot = 0.0;
            }
        }
    }

    // --- Resonant SVF low-pass sweep on backing ---
    let mut backing_in = vec![0.0f64; n_total];
    let mut fc = vec![0.0f64; n_total];
    for i in 0..n_total {
        let bass_mux = bass[i] * duck[i] + drums[i] * 0.9;
        backing_in[i] = 0.55 * arp[i] + 0.95 * bass_mux;

        let t = (i as f64) / SR;
        let barpos = t / BAR;
        let mut f = 500.0 + 900.0 * (0.5 + 0.5 * (TAU * t / (4.0 * BAR) - PI / 2.0).sin());
        if barpos >= 8.0 {
            f += 700.0;
        }
        if barpos >= 12.0 {
            f += 300.0;
        }
        fc[i] = f.clamp(350.0, 3200.0);
    }
    let filtered_backing = svf_lowpass(&backing_in, &fc, 2.2, SR);

    // --- Final mix, 9 kHz 1-pole LP, section lift, DC removal, soft saturation, fades ---
    let mut mix = vec![0.0f64; n_total];
    let a_lp = (-TAU * 9000.0 / SR).exp();
    let mut acc = 0.0f64;
    for i in 0..n_total {
        let raw = 0.42 * lead[i] + 0.75 * filtered_backing[i];
        acc = (1.0 - a_lp) * raw + a_lp * acc;
        mix[i] = acc;
    }

    let b8 = (8.0 * BAR * SR).round() as usize;
    let b12 = (12.0 * BAR * SR).round() as usize;
    let ramp = (0.03 * SR) as usize;
    for (i, sample) in mix.iter_mut().enumerate() {
        let gain = if i >= b12 {
            1.28
        } else if i + ramp >= b12 {
            let frac = (i + ramp - b12) as f64 / (ramp as f64);
            1.18 + (1.28 - 1.18) * frac
        } else if i >= b8 {
            1.18
        } else if i + ramp >= b8 {
            let frac = (i + ramp - b8) as f64 / (ramp as f64);
            1.0 + (1.18 - 1.0) * frac
        } else {
            1.0
        };
        *sample *= gain;
    }

    let mean = mix.iter().sum::<f64>() / (n_total as f64);
    for s in mix.iter_mut() {
        *s -= mean;
    }

    let max_abs = mix.iter().fold(0.0f64, |m, &x| m.max(x.abs())) + 1e-12;
    for s in mix.iter_mut() {
        *s = (1.3 * *s / max_abs).tanh();
    }

    let fin = (0.010 * SR) as usize;
    let fout = (0.400 * SR) as usize;
    for i in 0..fin.min(n_total) {
        let w = 0.5 - 0.5 * (PI * (i as f64) / (fin as f64)).cos();
        mix[i] *= w;
    }
    for i in 0..fout.min(n_total) {
        let w = 0.5 + 0.5 * (PI * (i as f64) / (fout as f64)).cos();
        mix[n_total - fout + i] *= w;
    }
    mix[0] = 0.0;
    mix[n_total - 1] = 0.0;

    let post_max = mix.iter().fold(0.0f64, |m, &x| m.max(x.abs())).max(1e-12);
    let scale_pcm = 25_000.0 / post_max;
    let mut pcm = Vec::<i16>::with_capacity(n_total);
    let mut peak = 0i16;
    for &s in &mix {
        let v = (s * scale_pcm).round().clamp(-32767.0, 32767.0) as i16;
        peak = peak.max(v.saturating_abs());
        pcm.push(v);
    }
    pcm[0] = 0;
    pcm[n_total - 1] = 0;

    let wav_bytes = write_wav_mono_i16(path, SR_U32, &pcm)?;
    Ok(SidReport {
        wav_bytes,
        samples: n_total,
        duration_secs: (n_total as f64) / SR,
        peak,
        first_sample: pcm[0],
        last_sample: pcm[n_total - 1],
        lead_notes: lead_notes.len(),
        ornaments,
        prog,
    })
}
