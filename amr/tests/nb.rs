//! AMR-NB bit-exactness against the reference.
//!
//! The vectors in `vectors/nb/` were made with `gen/gensig.c` (the input signal) and
//! `gen/mkvec.c`, linked to opencore-amr 0.1.6 built with `-fwrapv` (the build that passes
//! all of the 3GPP TS 26.074 test sequences):
//!
//! * `input.pcm`: 16-bit LE 8 kHz input (speech-like bursts, noise, silence, tones, chirp,
//!   clipping-level squares and impulses, DC, sawtooth).
//! * `enc_m{mode}_dtx{0,1}.bin`: the encoder's frames, each `[ft][bits...]`.
//! * `enc_switch_dtx{0,1}.bin`: random mode changes, each frame `[mode][ft][bits...]`.
//! * `dec_*.hash`: FNV-1a 64 (LE) of each decoded frame's 320 bytes, decoding the
//!   corresponding `enc_*` stream.
//! * `dec_damaged.bin`: frames `[ft or 0xff = lost][len][bytes...]` (losses, bursts, bit
//!   errors, truncated, too long, garbage frame types and SIDs); `dec_damaged.pcm` is the
//!   reference's output. Frame types 9..=14 are given to the reference as NO_DATA.
//!
//! `conformance_3gpp` checks the 3GPP sequences when `AMR_NB_3GPP_DIR` points at the unpacked
//! TS 26.074 archive (the directory holding `TS_AMR_h01_NODTX` and `TS_AMR_h01_DTX`).

use amr::nb::{bits, Decoder, Encoder, SAMPLES};
use std::path::{Path, PathBuf};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/nb")
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn pcm16(b: &[u8]) -> Vec<i16> {
    b.chunks_exact(2).map(|c| i16::from_le_bytes([c[0], c[1]])).collect()
}

fn input() -> Vec<[i16; SAMPLES]> {
    pcm16(&read("input.pcm")).chunks_exact(SAMPLES).map(|c| c.try_into().unwrap()).collect()
}

fn nbytes(ft: u8) -> usize {
    bits(ft).div_ceil(8)
}

fn fnv(pcm: &[i16; SAMPLES]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for s in pcm {
        for b in s.to_le_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    h
}

/// Splits an encoder vector into (mode, ft, bits) frames.
fn frames(data: &[u8], with_mode: bool, fixed_mode: u8) -> Vec<(u8, u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let mode = if with_mode {
            i += 1;
            data[i - 1]
        } else {
            fixed_mode
        };
        let ft = data[i];
        let n = nbytes(ft);
        out.push((mode, ft, data[i + 1..i + 1 + n].to_vec()));
        i += 1 + n;
    }
    out
}

fn check_encoder(name: &str, dtx: bool, with_mode: bool, fixed_mode: u8) -> Vec<(u8, u8, Vec<u8>)> {
    let pcm = input();
    let want = frames(&read(name), with_mode, fixed_mode);
    assert_eq!(want.len(), pcm.len(), "{name}: frame count");
    let mut enc = Encoder::new(dtx);
    for (i, (frame, (mode, ft, b))) in pcm.iter().zip(&want).enumerate() {
        let (gft, gb) = enc.encode(*mode, frame);
        assert_eq!((gft, &gb), (*ft, b), "{name}: frame {i} (mode {mode})");
    }
    want
}

fn check_decoder(name: &str, frames: &[(u8, u8, Vec<u8>)]) {
    let want: Vec<u64> = read(name).chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
    assert_eq!(want.len(), frames.len(), "{name}: frame count");
    let mut dec = Decoder::new();
    let mut out = [0i16; SAMPLES];
    for (i, ((_, ft, b), h)) in frames.iter().zip(&want).enumerate() {
        dec.decode(Some((*ft, b)), &mut out);
        assert_eq!(fnv(&out), *h, "{name}: frame {i} (ft {ft})");
    }
}

#[test]
fn encode_decode_fixed_modes() {
    for dtx in [false, true] {
        for mode in 0..8u8 {
            let d = dtx as u8;
            let f = check_encoder(&format!("enc_m{mode}_dtx{d}.bin"), dtx, false, mode);
            check_decoder(&format!("dec_m{mode}_dtx{d}.hash"), &f);
        }
    }
}

#[test]
fn encode_decode_mode_switching() {
    for dtx in [false, true] {
        let d = dtx as u8;
        let f = check_encoder(&format!("enc_switch_dtx{d}.bin"), dtx, true, 0);
        check_decoder(&format!("dec_switch_dtx{d}.hash"), &f);
    }
}

#[test]
fn decode_damaged() {
    let data = read("dec_damaged.bin");
    let want = pcm16(&read("dec_damaged.pcm"));
    let mut dec = Decoder::new();
    let mut out = [0i16; SAMPLES];
    let (mut i, mut n) = (0, 0);
    while i < data.len() {
        let (ft, len) = (data[i], data[i + 1] as usize);
        let b = &data[i + 2..i + 2 + len];
        dec.decode(if ft == 0xff { None } else { Some((ft, b)) }, &mut out);
        assert_eq!(&out[..], &want[n * SAMPLES..(n + 1) * SAMPLES], "frame {n} (ft {ft}, len {len})");
        i += 2 + len;
        n += 1;
    }
    assert_eq!(n * SAMPLES, want.len());
}

struct Lcg(u32);
impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1664525).wrapping_add(1013904223);
        self.0 >> 8
    }
}

#[test]
fn decode_garbage_never_panics() {
    let mut r = Lcg(4242);
    let mut dec = Decoder::new();
    let mut out = [0i16; SAMPLES];
    let mut buf = [0u8; 80];
    for _ in 0..6000 {
        let ft = match r.next() % 10 {
            0 => 8,
            1 => 15,
            2 => (r.next() % 256) as u8,
            _ => (r.next() % 8) as u8,
        };
        let len = match r.next() % 4 {
            0 => (r.next() % 80) as usize,
            _ => nbytes(ft & 15).min(80),
        };
        for b in buf.iter_mut() {
            *b = match r.next() % 4 {
                0 => 0,
                1 => 0xff,
                _ => r.next() as u8,
            };
        }
        if r.next() % 8 == 0 {
            dec.decode(None, &mut out);
        } else {
            dec.decode(Some((ft, &buf[..len])), &mut out);
        }
    }
}

#[test]
fn encode_extreme_pcm_never_panics() {
    let mut r = Lcg(99);
    for dtx in [false, true] {
        let mut enc = Encoder::new(dtx);
        let mut dec = Decoder::new();
        let mut out = [0i16; SAMPLES];
        for i in 0..1200 {
            let kind = (i / 40) % 6;
            let mut pcm = [0i16; SAMPLES];
            for (k, s) in pcm.iter_mut().enumerate() {
                *s = match kind {
                    0 => r.next() as i16,
                    1 => if (k / 3) % 2 == 0 { i16::MAX } else { i16::MIN },
                    2 => if r.next() % 2 == 0 { i16::MAX } else { i16::MIN },
                    3 => i16::MIN,
                    4 => if k % 2 == 0 { 32767 } else { -32768 },
                    _ => ((r.next() % 64) as i16) - 32,
                };
            }
            let (ft, b) = enc.encode((r.next() % 8) as u8, &pcm);
            assert_eq!(b.len(), nbytes(ft));
            dec.decode(Some((ft, &b)), &mut out);
        }
    }
}

// ---------------------------------------------------------------- 3GPP TS 26.074

fn words(p: &Path) -> Vec<i16> {
    pcm16(&std::fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
}

/// One frame of a 3GPP `.COD` file (250 words: tx type, 244 bits, mode, padding) as
/// (frame type, storage-format bits).
fn cod_frame(w: &[i16]) -> (u8, Vec<u8>) {
    let (tx, mode) = (w[0], w[245] as u8);
    let set = |out: &mut Vec<u8>, i: usize, v: bool| {
        if v {
            out[i / 8] |= 0x80 >> (i % 8);
        }
    };
    match tx {
        0 => {
            let order = amr::nb::storage_order(mode);
            let mut out = vec![0u8; nbytes(mode)];
            for (i, &k) in order.iter().enumerate() {
                set(&mut out, i, w[1 + k as usize] != 0);
            }
            (mode, out)
        }
        1 | 2 => {
            let mut out = vec![0u8; nbytes(8)];
            for i in 0..35 {
                set(&mut out, i, w[1 + i] != 0);
            }
            set(&mut out, 35, tx == 2);
            for i in 0..3 {
                set(&mut out, 36 + i, (mode >> i) & 1 != 0);
            }
            (8, out)
        }
        _ => (15, vec![]),
    }
}

fn conf_encode(inp: &Path, cod: &Path, dtx: bool, modes: &dyn Fn(usize) -> u8) -> usize {
    let pcm = words(inp);
    let cod = words(cod);
    let mut enc = Encoder::new(dtx);
    let mut bad = 0;
    for (i, f) in pcm.chunks_exact(SAMPLES).enumerate() {
        let f: [i16; SAMPLES] = f.try_into().unwrap();
        let got = enc.encode(modes(i), &f);
        if got != cod_frame(&cod[250 * i..250 * i + 250]) {
            bad += 1;
        }
        if f.iter().all(|&s| s == 8) {
            enc.reset(); // encoder homing frame
        }
    }
    bad
}

fn conf_decode(cod: &Path, out: &Path) -> usize {
    let cod = words(cod);
    let want = words(out);
    // decoder homing frames: what the encoder makes of an encoder homing frame
    let dhf: Vec<Vec<u8>> = (0..8).map(|m| Encoder::new(false).encode(m, &[8; SAMPLES]).1).collect();
    let mut dec = Decoder::new();
    let (mut reset_old, mut bad) = (true, 0);
    for (i, w) in cod.chunks_exact(250).enumerate() {
        let (ft, b) = cod_frame(w);
        let home = ft <= 7 && b == dhf[ft as usize];
        let mut pcm = [0i16; SAMPLES];
        // as the TS 26.073 decoder: a homing frame after a homing frame (or at the start)
        // outputs the encoder homing frame instead of being decoded
        let reset = home;
        if reset_old && reset {
            pcm = [8; SAMPLES];
        } else {
            dec.decode(Some((ft, &b)), &mut pcm);
        }
        if reset {
            dec.reset();
        }
        reset_old = reset;
        if pcm[..] != want[SAMPLES * i..SAMPLES * (i + 1)] {
            bad += 1;
        }
    }
    bad
}

#[test]
fn conformance_3gpp() {
    let Some(root) = std::env::var_os("AMR_NB_3GPP_DIR").map(PathBuf::from) else {
        eprintln!("AMR_NB_3GPP_DIR not set, skipping the 3GPP TS 26.074 sequences");
        return;
    };
    let names = ["475", "515", "59", "67", "74", "795", "102", "122"];
    let (mut runs, mut failed) = (0, Vec::new());
    let nodtx = root.join("TS_AMR_h01_NODTX/NODTX_h00");
    for (m, name) in names.iter().enumerate() {
        let d = nodtx.join(format!("T_{name}"));
        let mut files: Vec<_> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().path()).collect();
        files.sort();
        for cod in files.iter().filter(|p| p.extension().is_some_and(|e| e == "COD")) {
            let stem = cod.file_stem().unwrap().to_str().unwrap().to_string();
            let inp = nodtx.join("T_INP").join(format!("{}.INP", &stem[..3]));
            runs += 2;
            let b = conf_encode(&inp, cod, false, &|_| m as u8);
            if b > 0 {
                failed.push(format!("enc {stem}: {b} frames"));
            }
            let out = cod.with_extension("OUT");
            if out.exists() {
                let b = conf_decode(cod, &out);
                if b > 0 {
                    failed.push(format!("dec {stem}: {b} frames"));
                }
            }
        }
    }
    // mode switching
    let modes: Vec<u8> = std::fs::read_to_string(nodtx.join("T_INP/T21.MOD"))
        .unwrap()
        .split_whitespace()
        .map(|s| names.iter().position(|n| s == format!("MR{n}")).unwrap() as u8)
        .collect();
    runs += 2;
    let b = conf_encode(&nodtx.join("T_INP/T21.INP"), &nodtx.join("T_MODE/T21.COD"), false, &|i| modes[i]);
    if b > 0 {
        failed.push(format!("enc T21: {b} frames"));
    }
    let b = conf_decode(&nodtx.join("T_MODE/T21.COD"), &nodtx.join("T_MODE/T21.OUT"));
    if b > 0 {
        failed.push(format!("dec T21: {b} frames"));
    }
    // DTX
    let dtx = root.join("TS_AMR_h01_DTX/DTX_h00/DTX");
    let mut files: Vec<_> = std::fs::read_dir(&dtx).unwrap().map(|e| e.unwrap().path()).collect();
    files.sort();
    for cod in files.iter().filter(|p| p.extension().is_some_and(|e| e == "COD")) {
        let stem = cod.file_stem().unwrap().to_str().unwrap().to_string();
        let m = names.iter().position(|n| *n == &stem[5..]).unwrap() as u8;
        runs += 2;
        let b = conf_encode(&dtx.join(format!("{}.INP", &stem[..4])), cod, true, &|_| m);
        if b > 0 {
            failed.push(format!("enc {stem}: {b} frames"));
        }
        let b = conf_decode(cod, &cod.with_extension("OUT"));
        if b > 0 {
            failed.push(format!("dec {stem}: {b} frames"));
        }
    }
    eprintln!("3GPP TS 26.074: {runs} runs, {} failed", failed.len());
    assert!(failed.is_empty(), "{failed:#?}");
}
