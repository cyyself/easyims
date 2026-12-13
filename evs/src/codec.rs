use std::os::raw::{c_int, c_short, c_uchar, c_void};

extern "C" {
    fn easyims_evs_enc_new(fs: c_int, brate: c_int, bw: c_int, dtx: c_int) -> *mut c_void;
    fn easyims_evs_enc_set_rate(h: *mut c_void, brate: c_int);
    fn easyims_evs_enc_frame(h: *mut c_void, pcm: *const c_short, out: *mut c_uchar) -> c_int;
    fn easyims_evs_enc_free(h: *mut c_void);
    fn easyims_evs_dec_new(fs: c_int) -> *mut c_void;
    fn easyims_evs_dec_frame(h: *mut c_void, data: *const c_uchar, bits: c_int, pcm: *mut c_short) -> c_int;
    fn easyims_evs_dec_free(h: *mut c_void);
}

/// The audio bandwidth coded: up to 4, 8, 14 or 20 kHz.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Bandwidth {
    Nb = 0,
    Wb = 1,
    Swb = 2,
    Fb = 3,
}

/// The EVS primary bit rates (bit/s), and their frame sizes in bits (a 20 ms frame: rate / 50).
pub const RATES: [u32; 12] = [5900, 7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000];

/// The largest frame, in bytes (128 kbit/s).
pub const MAX_FRAME: usize = 320;

/// Sampling rates the codec takes and gives.
fn valid_fs(fs: u32) -> bool {
    matches!(fs, 8000 | 16000 | 32000 | 48000)
}

/// The rates whose frames carry speech of this bandwidth (TS 26.445 Table 1): NB up to 24.4,
/// WB all but 5.9 VBR is fine too, SWB from 9.6, FB from 16.4.
pub fn supports(rate: u32, bw: Bandwidth) -> bool {
    RATES.contains(&rate)
        && match bw {
            Bandwidth::Nb => rate <= 24400,
            Bandwidth::Wb => true,
            Bandwidth::Swb => rate >= 9600,
            Bandwidth::Fb => rate >= 16400,
        }
}

/// 3GPP's fixed-point code keeps two flags of its basic arithmetic, Overflow and Carry, in
/// globals that every encoder and decoder writes and some of their decisions read. So calls into
/// it, from any instance on any thread, take turns: one at a time in the whole process.
static C_CODE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Runs a call into the C code alone. A panic elsewhere while holding the lock leaves nothing
/// half-done in the C state that matters, so a poisoned lock is taken anyway.
fn alone<R>(f: impl FnOnce() -> R) -> R {
    let _turn = C_CODE.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

pub struct Encoder {
    h: *mut c_void,
    frame: usize,
}

// SAFETY: the C state behind `h` belongs to this instance alone and is only used through
// &mut self; the globals it shares with other instances are behind C_CODE.
unsafe impl Send for Encoder {}

impl Encoder {
    /// Takes `fs` Hz sound, codes it at `rate` bit/s and no wider than `bw`; with `dtx`, sends
    /// SID frames and nothing in silence.
    pub fn new(fs: u32, rate: u32, bw: Bandwidth, dtx: bool) -> Option<Encoder> {
        if !valid_fs(fs) || !RATES.contains(&rate) || rate == 5900 {
            return None; // 5.9 is source-controlled VBR, which we don't run
        }
        // SAFETY: plain values in; a null pointer out is a failed allocation
        let h = alone(|| unsafe { easyims_evs_enc_new(fs as c_int, rate as c_int, bw as c_int, dtx as c_int) });
        (!h.is_null()).then_some(Encoder { h, frame: fs as usize / 50 })
    }

    pub fn set_rate(&mut self, rate: u32) {
        if RATES.contains(&rate) && rate != 5900 {
            // SAFETY: h is ours and alive
            alone(|| unsafe { easyims_evs_enc_set_rate(self.h, rate as c_int) })
        }
    }

    /// One 20 ms frame (fs / 50 samples) in; the frame's bytes and its size in bits out. No
    /// bits: nothing to send (DTX).
    pub fn encode(&mut self, pcm: &[i16]) -> (Vec<u8>, usize) {
        assert_eq!(pcm.len(), self.frame, "a 20 ms frame");
        let mut out = [0u8; MAX_FRAME];
        // SAFETY: pcm has frame samples, out has room for the largest frame
        let bits = alone(|| unsafe { easyims_evs_enc_frame(self.h, pcm.as_ptr(), out.as_mut_ptr()) }).max(0) as usize;
        (out[..bits.div_ceil(8)].to_vec(), bits)
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        // SAFETY: h is ours, and freed once
        alone(|| unsafe { easyims_evs_enc_free(self.h) })
    }
}

pub struct Decoder {
    h: *mut c_void,
    frame: usize,
}

unsafe impl Send for Decoder {}

impl Decoder {
    /// Gives `fs` Hz sound, whatever bandwidth was sent.
    pub fn new(fs: u32) -> Option<Decoder> {
        if !valid_fs(fs) {
            return None;
        }
        // SAFETY: a plain value in
        let h = alone(|| unsafe { easyims_evs_dec_new(fs as c_int) });
        (!h.is_null()).then_some(Decoder { h, frame: fs as usize / 50 })
    }

    /// One frame's bits (`bits` of them, MSB first), or None for a lost frame, which is
    /// concealed; fs / 50 samples out. False if the size isn't an EVS rate's (then concealed).
    pub fn decode(&mut self, frame: Option<(&[u8], usize)>, out: &mut [i16]) -> bool {
        assert_eq!(out.len(), self.frame, "a 20 ms frame");
        let (p, bits) = match frame {
            Some((d, bits)) if bits.div_ceil(8) <= d.len() && bits <= MAX_FRAME * 8 => (d.as_ptr(), bits as c_int),
            Some(_) => (std::ptr::null(), 0),
            None => (std::ptr::null(), 0),
        };
        // SAFETY: p has bits bits or is null, out has frame samples
        alone(|| unsafe { easyims_evs_dec_frame(self.h, p, bits, out.as_mut_ptr()) }) == 0
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        // SAFETY: h is ours, and freed once
        alone(|| unsafe { easyims_evs_dec_free(self.h) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(fs: u32, n: usize) -> Vec<i16> {
        (0..n).map(|i| ((i as f64 * 440.0 * std::f64::consts::TAU / fs as f64).sin() * 8000.0) as i16).collect()
    }

    /// A tone through the encoder and decoder at each wideband rate: frames of the rate's size,
    /// and the tone back.
    #[test]
    fn round_trip() {
        for rate in [7200, 13200, 24400] {
            let mut e = Encoder::new(16000, rate, Bandwidth::Wb, false).unwrap();
            let mut d = Decoder::new(16000).unwrap();
            let input = tone(16000, 320 * 50);
            let mut out = vec![];
            for f in input.chunks(320) {
                let (bytes, bits) = e.encode(f);
                assert_eq!(bits as u32, rate / 50);
                let mut o = [0i16; 320];
                assert!(d.decode(Some((&bytes, bits)), &mut o));
                out.extend(o);
            }
            let power = |s: &[i16]| s.iter().map(|x| (*x as f64).powi(2)).sum::<f64>() / s.len() as f64;
            let late = &out[out.len() / 2..];
            assert!(power(late) > power(&input) * 0.3, "rate {rate}: {} vs {}", power(late), power(&input));
            // a lost frame is concealed, not silence
            let mut o = [0i16; 320];
            d.decode(None, &mut o);
            assert!(power(&o) > 0.0);
        }
    }

    /// Coders on several threads at once give the same bits as one alone: the arithmetic flags
    /// the C code keeps in globals aren't shared mid-frame.
    #[test]
    fn threads_dont_disturb_each_other() {
        let run = || {
            let mut e = Encoder::new(32000, 24400, Bandwidth::Swb, false).unwrap();
            let mut d = Decoder::new(32000).unwrap();
            let mut out = vec![];
            for f in 0..100 {
                let pcm: Vec<i16> = (0..640).map(|k| (((f * 640 + k) as f32 * 0.07).sin() * 12000.0 + ((f * 640 + k) as f32 * 0.31).sin() * 6000.0) as i16).collect();
                let (bytes, bits) = e.encode(&pcm);
                let mut o = [0i16; 640];
                d.decode(Some((&bytes, bits)), &mut o);
                out.extend(bytes);
                out.extend(o.iter().flat_map(|x| x.to_le_bytes()));
            }
            out
        };
        let alone = run();
        let together: Vec<Vec<u8>> = (0..6).map(|_| std::thread::spawn(run)).collect::<Vec<_>>().into_iter().map(|t| t.join().unwrap()).collect();
        assert!(together.iter().all(|t| *t == alone));
    }
}