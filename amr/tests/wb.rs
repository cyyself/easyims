//! AMR-WB: bit-exactness against the reference C (vectors in tests/vectors/wb/) and robustness.

// ---- encoder tests ----

/// `enc_input.pcm` (500 frames of synthetic 16 kHz s16le: silence, low noise, speech-like
/// voiced/unvoiced syllables, tones and a chirp, full-scale squares, rails and noise, homing
/// frames, noisy speech) encoded by vo-amrwbenc's `E_IF_encode` into `enc_d{dtx}_*.bin`, and
/// `enc_input_dtx.pcm` (360 frames of background noises and talk spurts) encoded with DTX into
/// `enc_dtxin_*.bin`. Per frame: the frame type byte, then the storage-format bytes after the
/// header. `m{n}` is a fixed mode; `sw{seed}` changes mode every 1..4 frames (see `Switch`).
mod enc {
    use amr::wb::{bits, Encoder, SAMPLES};

    fn dir() -> &'static str {
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/wb/")
    }

    fn input(name: &str) -> Vec<[i16; SAMPLES]> {
        let raw = std::fs::read(format!("{}{name}", dir())).unwrap();
        raw.chunks_exact(2 * SAMPLES)
            .map(|c| std::array::from_fn(|i| i16::from_le_bytes([c[2 * i], c[2 * i + 1]])))
            .collect()
    }

    /// The mode sequence of enc_run.c: a random mode (with 9 and 15, which E_IF_encode
    /// ignores) held for 1..4 frames.
    struct Switch {
        rs: u32,
        cur: u8,
        left: i32,
    }

    impl Switch {
        fn next(&mut self) -> u8 {
            let l = self.left;
            self.left -= 1;
            if l <= 0 {
                self.rs ^= self.rs << 13;
                self.rs ^= self.rs >> 17;
                self.rs ^= self.rs << 5;
                let r = self.rs;
                self.cur = match r % 11 {
                    10 => 15,
                    m => m as u8,
                };
                self.left = ((r >> 8) % 4) as i32;
            }
            self.cur
        }
    }

    fn check(dtx: bool, name: &str, mode: impl FnMut() -> u8) {
        check_file("enc_input.pcm", &format!("enc_d{}_{name}", dtx as u8), dtx, mode);
    }

    fn check_file(input_name: &str, name: &str, dtx: bool, mut mode: impl FnMut() -> u8) {
        let pcm = input(input_name);
        let want = std::fs::read(format!("{}{name}.bin", dir())).unwrap();
        let mut enc = Encoder::new(dtx);
        let mut pos = 0;
        for (n, frame) in pcm.iter().enumerate() {
            let (ft, out) = enc.encode(mode(), frame);
            let len = bits(want[pos]).div_ceil(8);
            assert_eq!(ft, want[pos], "{name} dtx={dtx}: frame {n} type");
            assert_eq!(out, &want[pos + 1..pos + 1 + len], "{name} dtx={dtx}: frame {n} bits");
            pos += 1 + len;
        }
        assert_eq!(pos, want.len());
    }

    fn fixed(dtx: bool) {
        for m in 0..=8u8 {
            check(dtx, &format!("m{m}"), || m);
        }
    }

    fn switch(seed: u32) -> Switch {
        Switch { rs: seed.wrapping_mul(2654435761), cur: 0, left: 0 }
    }

    fn switching(dtx: bool) {
        for seed in [7u32, 12345] {
            let mut sw = switch(seed);
            check(dtx, &format!("sw{seed}"), || sw.next());
        }
    }

    #[test]
    fn modes() {
        fixed(false);
    }

    #[test]
    fn modes_dtx() {
        fixed(true);
    }

    #[test]
    fn mode_switching() {
        switching(false);
    }

    #[test]
    fn mode_switching_dtx() {
        switching(true);
    }

    /// Background noises and talk spurts with DTX: SID_FIRST, SID_UPDATE, NO_DATA, hangover.
    #[test]
    fn dtx_noise() {
        for m in 0..=8u8 {
            check_file("enc_input_dtx.pcm", &format!("enc_dtxin_m{m}"), true, || m);
        }
        let mut sw = switch(99);
        check_file("enc_input_dtx.pcm", "enc_dtxin_sw99", true, || sw.next());
    }

    /// Any PCM, any mode byte: no panic, and the output has the size of its frame type.
    #[test]
    fn robustness() {
        let mut seed: u32 = 0x9e37_79b9;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for dtx in [false, true] {
            let mut enc = Encoder::new(dtx);
            for n in 0..1500 {
                let kind = rnd() % 6;
                let pcm: [i16; SAMPLES] = std::array::from_fn(|i| match kind {
                    0 => rnd() as i16,
                    1 => if rnd() & 1 == 0 { i16::MAX } else { i16::MIN },
                    2 => if (i / 7) % 2 == 0 { i16::MIN } else { i16::MAX },
                    3 => (rnd() % 64) as i16 - 32,
                    4 => if n % 2 == 0 { 0x0008 } else { 0 },
                    _ => 0,
                });
                let mode = (rnd() % 20) as u8;
                let (ft, out) = enc.encode(mode, &pcm);
                assert!(ft <= 9 || ft == 15);
                assert_eq!(out.len(), bits(ft).div_ceil(8));
            }
        }
    }
}

// ---- end encoder tests ----

// ---- decoder tests ----

/// Decoder input streams (`dec_*.in`), made with vo-amrwbenc plus losses and corruption, and
/// the per-frame output of opencore-amr 0.1.6's `D_IF_decode` (`dec_*.hash`: FNV-1a 64 of the
/// 320 little-endian samples). A record of the input is 0xFF for a lost frame (`None`), else
/// the frame type byte, a length byte and that many bytes.
mod dec {
    use amr::wb::{Decoder, SAMPLES};

    fn fnv(pcm: &[i16; SAMPLES]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for s in pcm {
            for b in s.to_le_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100_0000_01b3);
            }
        }
        h
    }

    fn check(name: &str) {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/wb/");
        let input = std::fs::read(format!("{dir}{name}.in")).unwrap();
        let hashes = std::fs::read(format!("{dir}{name}.hash")).unwrap();
        let mut dec = Decoder::new();
        let mut pcm = [0i16; SAMPLES];
        let (mut pos, mut n) = (0, 0);
        while pos < input.len() {
            if input[pos] == 0xFF {
                pos += 1;
                dec.decode(None, &mut pcm);
            } else {
                let (ft, len) = (input[pos], input[pos + 1] as usize);
                dec.decode(Some((ft, &input[pos + 2..pos + 2 + len])), &mut pcm);
                pos += 2 + len;
            }
            let want = u64::from_le_bytes(hashes[n * 8..n * 8 + 8].try_into().unwrap());
            assert_eq!(fnv(&pcm), want, "{name}: frame {n} differs");
            n += 1;
        }
        assert_eq!(n * 8, hashes.len(), "{name}: frame count");
    }

    /// Every mode, clean.
    #[test]
    fn modes() {
        check("dec_modes");
    }

    /// Every mode with DTX: SID_FIRST, SID_UPDATE, NO_DATA, and some losses.
    #[test]
    fn dtx() {
        check("dec_dtx");
    }

    /// Mode changes every 1..4 frames, DTX toggling, later with losses and corrupted bits.
    #[test]
    fn mode_switching() {
        check("dec_switch");
    }

    /// Lost frames (`None`), SPEECH_LOST, NO_DATA, bursts, corrupted frames, homing frames.
    #[test]
    fn losses() {
        check("dec_loss");
    }

    /// Random bytes of random length with every frame type (and some > 15).
    #[test]
    fn garbage() {
        check("dec_garbage");
    }

    /// One minute of segments with random mode, signal, DTX and loss rate.
    #[test]
    fn long_session() {
        check("dec_long");
    }

    /// Any bytes, any frame type, any length: no panic.
    #[test]
    fn robustness() {
        let mut seed: u32 = 0x1234_5678;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        let mut pcm = [0i16; SAMPLES];
        for _ in 0..4 {
            let mut dec = Decoder::new();
            for _ in 0..3000 {
                let len = (rnd() % 80) as usize;
                let mut buf = vec![0u8; len];
                let fill = rnd() % 4;
                for b in buf.iter_mut() {
                    *b = match fill {
                        0 => 0xFF,
                        1 => 0,
                        _ => rnd() as u8,
                    };
                }
                let ft = match rnd() % 4 {
                    0 => (rnd() % 256) as u8,
                    1 => 9,
                    _ => (rnd() % 9) as u8,
                };
                if rnd() % 8 == 0 {
                    dec.decode(None, &mut pcm);
                } else {
                    dec.decode(Some((ft, &buf)), &mut pcm);
                }
            }
        }
    }
}

// ---- end decoder tests ----
