//! Open-loop pitch search (opencore `ol_ltp.cpp`, `pitch_ol.cpp`, `p_ol_wgh.cpp`,
//! `calc_cor.cpp`, `hp_max.cpp`).

use super::vad::Vad;
use crate::nb::basic::*;
use crate::nb::common::*;
use crate::nb::tables::*;

const THRESHOLD: i32 = 27853;
const PM: usize = PIT_MAX as usize;

/// `corr[pit_max - lag] = 2 * sum s[n] s[n-lag]`, for lags from `lag_max` down (in groups of 4,
/// so possibly past `lag_min`). `s[so]` is s[0].
fn comp_corr(s: &[i16], so: usize, l_frame: usize, lag_max: usize, lag_min: usize, pit_max: usize, corr: &mut [i32]) {
    let groups = ((lag_max - lag_min) >> 2) + 1;
    for k in 0..4 * groups {
        let lag = lag_max - k;
        let mut t: i32 = 0;
        let a = &s[so..so + l_frame];
        let b = &s[so - lag..so - lag + l_frame];
        for n in 0..l_frame {
            t = t.wrapping_add(a[n] as i32 * b[n] as i32);
        }
        corr[pit_max - lag] = t << 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn lag_max(
    vad: &mut Vad,
    corr: &[i32],
    pit_max: usize,
    s: &[i16],
    so: usize,
    scal_fac: i16,
    scal_flag: bool,
    l_frame: usize,
    lag_max: usize,
    lag_min: usize,
    cor_max: &mut i16,
    dtx: bool,
    o: &mut bool,
) -> usize {
    let mut max = MIN_32;
    let mut p_max = lag_max;
    let mut i = lag_max;
    while i >= lag_min {
        if corr[pit_max - i] >= max {
            max = corr[pit_max - i];
            p_max = i;
        }
        i -= 1;
    }
    let mut t0: i32 = 0;
    for n in 0..l_frame {
        let v = s[so + n - p_max] as i32;
        t0 = t0.wrapping_add(v * v);
    }
    t0 <<= 1;
    if dtx {
        vad.tone_detection(max, t0, o);
    }
    t0 = inv_sqrt(t0);
    if scal_flag {
        if t0 > 0x3fff_ffff {
            t0 = MAX_32;
        } else {
            t0 <<= 1;
        }
    }
    let max_h = (max >> 16) as i16;
    let max_l = ((max >> 1).wrapping_sub((max_h as i32) << 15)) as i16;
    let ener_h = (t0 >> 16) as i16;
    let ener_l = ((t0 >> 1).wrapping_sub((ener_h as i32) << 15)) as i16;
    t0 = mpy_32(max_h, max_l, ener_h, ener_l, o);
    if scal_flag {
        t0 = l_shr(t0, scal_fac, o);
        *cor_max = if t0 > 0xffff {
            MAX_16
        } else if t0 < -65536 {
            MIN_16
        } else {
            (t0 >> 1) as i16
        };
    } else {
        *cor_max = t0 as i16;
    }
    p_max
}

/// `sig[so]` is the first sample of the frame; `pit_max` samples of history come before it.
#[allow(clippy::too_many_arguments)]
fn pitch_ol(vad: &mut Vad, mode: Mode, sig: &[i16], so: usize, pit_min: usize, pit_max: usize, l_frame: usize, idx: usize, dtx: bool, o: &mut bool) -> i16 {
    if dtx {
        vad.tone_detection_update(mode == MR475 || mode == MR515, o);
    }
    let mut t0: i32 = 0;
    for i in so - pit_max..so + l_frame {
        t0 = t0.wrapping_add((sig[i] as i32 * sig[i] as i32) << 1);
        if t0 < 0 {
            t0 = MAX_32;
            break;
        }
    }
    let mut scaled = [0i16; L_FRAME + PM];
    let src = &sig[so - pit_max..so + l_frame];
    let n = pit_max + l_frame;
    let scal_fac: i16;
    if t0 == MAX_32 {
        for i in 0..n {
            scaled[i] = src[i] >> 3;
        }
        scal_fac = 3;
    } else if t0 < 1_048_576 {
        for i in 0..n {
            scaled[i] = ((src[i] as i32) << 3) as i16;
        }
        scal_fac = -3;
    } else {
        scaled[..n].copy_from_slice(src);
        scal_fac = 0;
    }
    let mut corr = [0i32; PM + 1];
    let ss = pit_max; // scaled[ss] is s[0]
    comp_corr(&scaled, ss, l_frame, pit_max, pit_min, pit_max, &mut corr);
    let scal_flag = mode == MR122;
    let j = pit_min << 2;
    let (mut max1, mut max2, mut max3) = (0i16, 0i16, 0i16);
    let mut p_max1 = lag_max(vad, &corr, pit_max, &scaled, ss, scal_fac, scal_flag, l_frame, pit_max, j, &mut max1, dtx, o);
    let i = j - 1;
    let j = pit_min << 1;
    let p_max2 = lag_max(vad, &corr, pit_max, &scaled, ss, scal_fac, scal_flag, l_frame, i, j, &mut max2, dtx, o);
    let i = j - 1;
    let p_max3 = lag_max(vad, &corr, pit_max, &scaled, ss, scal_fac, scal_flag, l_frame, i, pit_min, &mut max3, dtx, o);
    if dtx && idx == 1 {
        let hp = hp_max(&corr, pit_max, &scaled, ss, l_frame, pit_max, pit_min, o);
        vad.complex_detection_update(hp);
    }
    let i = ((max1 as i32 * THRESHOLD) >> 15) as i16;
    if i < max2 {
        max1 = max2;
        p_max1 = p_max2;
    }
    let i = ((max1 as i32 * THRESHOLD) >> 15) as i16;
    if i < max3 {
        p_max1 = p_max3;
    }
    p_max1 as i16
}

#[allow(clippy::too_many_arguments)]
fn hp_max(corr: &[i32], pit_max: usize, s: &[i16], so: usize, l_frame: usize, lag_max: usize, lag_min: usize, o: &mut bool) -> i16 {
    let c = |lag: usize| corr[pit_max - lag];
    let mut max = MIN_32;
    let mut i = lag_max - 1;
    while i > lag_min {
        let mut t0 = l_shl(c(i), 1, o);
        let l_temp = l_sub(t0, c(i + 1), o);
        t0 = l_sub(l_temp, c(i - 1), o);
        t0 = l_abs(t0);
        if t0 >= max {
            max = t0;
        }
        i -= 1;
    }
    let mut t0: i32 = 0;
    for n in 0..l_frame {
        t0 = l_mac(t0, s[so + n], s[so + n], o);
    }
    let mut t1: i32 = 0;
    for n in 0..l_frame {
        t1 = l_mac(t1, s[so + n], s[so + n - 1], o);
    }
    let l_temp = l_shl(t0, 1, o);
    t1 = l_shl(t1, 1, o);
    t0 = l_sub(l_temp, t1, o);
    t0 = l_abs(t0);
    let t016 = norm_l(max);
    let shift1 = t016 - 1;
    let max16 = (l_shl(max, shift1, o) >> 16) as i16;
    let shift2 = norm_l(t0);
    let t016 = (l_shl(t0, shift2, o) >> 16) as i16;
    let cor_max = if t016 != 0 { div_s(max16, t016) } else { 0 };
    let shift = shift1 - shift2;
    if shift >= 0 {
        shr(cor_max, shift, o)
    } else {
        shl(cor_max, negate(shift), o)
    }
}

#[derive(Clone)]
pub struct PitchOlWght {
    old_t0_med: i16,
    ada_w: i16,
    wght_flg: i16,
}

impl PitchOlWght {
    pub fn new() -> Self {
        PitchOlWght { old_t0_med: 40, ada_w: 0, wght_flg: 0 }
    }

    #[allow(clippy::too_many_arguments)]
    fn lag_max(&self, vad: &mut Vad, corr: &[i32], pit_max: usize, s: &[i16], so: usize, l_frame: usize, lag_max: usize, lag_min: usize, gain_flg: &mut i16, dtx: bool, o: &mut bool) -> usize {
        let mut ww = 250usize;
        let mut we = (123 + lag_max as isize - self.old_t0_med as isize) as usize;
        let mut max = MIN_32;
        let mut p_max = lag_max;
        let mut i = lag_max;
        while i >= lag_min {
            let (h, l) = l_extract(corr[pit_max - i]);
            let mut t0 = mpy_32_16(h, l, CORRWEIGHT[ww], o);
            ww -= 1;
            if self.wght_flg > 0 {
                let (h, l) = l_extract(t0);
                t0 = mpy_32_16(h, l, CORRWEIGHT[we], o);
                we = we.wrapping_sub(1);
            }
            if t0 >= max {
                max = t0;
                p_max = i;
            }
            i -= 1;
        }
        let mut t0: i32 = 0;
        let mut t1: i32 = 0;
        for n in 0..l_frame {
            let a = s[so + n];
            let b = s[so + n - p_max];
            t0 = l_mac(t0, a, b, o);
            t1 = l_mac(t1, b, b, o);
        }
        if dtx {
            vad.tone_detection_update(false, o);
            vad.tone_detection(t0, t1, o);
        }
        let temp = pv_round(t1, o);
        let t1 = l_msu(t0, temp, 13107, o);
        *gain_flg = pv_round(t1, o);
        p_max
    }

    #[allow(clippy::too_many_arguments)]
    fn pitch_ol_wgh(&mut self, vad: &mut Vad, sig: &[i16], so: usize, pit_min: usize, pit_max: usize, l_frame: usize, old_lags: &mut [i16; 5], ol_gain_flg: &mut [i16; 2], idx: usize, dtx: bool, o: &mut bool) -> i16 {
        let mut t0: i32 = 0;
        for i in so - pit_max..so + l_frame {
            t0 = l_mac(t0, sig[i], sig[i], o);
        }
        let mut scaled = [0i16; PM + L_FRAME];
        let src = &sig[so - pit_max..so + l_frame];
        let n = pit_max + l_frame;
        if l_sub(t0, MAX_32, o) == 0 {
            for i in 0..n {
                scaled[i] = shr(src[i], 3, o);
            }
        } else if l_sub(t0, 1_048_576, o) < 0 {
            for i in 0..n {
                scaled[i] = shl(src[i], 3, o);
            }
        } else {
            scaled[..n].copy_from_slice(src);
        }
        let ss = pit_max;
        let mut corr = [0i32; PM + 1];
        comp_corr(&scaled, ss, l_frame, pit_max, pit_min, pit_max, &mut corr);
        let p_max1 = self.lag_max(vad, &corr, pit_max, &scaled, ss, l_frame, pit_max, pit_min, &mut ol_gain_flg[idx], dtx, o);
        if ol_gain_flg[idx] > 0 {
            for i in (1..5).rev() {
                old_lags[i] = old_lags[i - 1];
            }
            old_lags[0] = p_max1 as i16;
            self.old_t0_med = gmed_n(&old_lags[..], 5);
            self.ada_w = 32767;
        } else {
            self.old_t0_med = p_max1 as i16;
            self.ada_w = ((self.ada_w as i32 * 29491) >> 15) as i16;
        }
        self.wght_flg = if sub(self.ada_w, 9830, o) < 0 { 0 } else { 1 };
        if dtx && idx == 1 {
            let hp = hp_max(&corr, pit_max, &scaled, ss, l_frame, pit_max, pit_min, o);
            vad.complex_detection_update(hp);
        }
        p_max1 as i16
    }
}

/// Open-loop pitch lag of a half frame (or the whole frame for MR475/MR515).
#[allow(clippy::too_many_arguments)]
pub fn ol_ltp(
    st: &mut PitchOlWght,
    vad: &mut Vad,
    mode: Mode,
    wsp: &[i16],
    so: usize,
    old_lags: &mut [i16; 5],
    ol_gain_flg: &mut [i16; 2],
    idx: usize,
    dtx: bool,
    o: &mut bool,
) -> i16 {
    if mode != MR102 {
        ol_gain_flg[0] = 0;
        ol_gain_flg[1] = 0;
    }
    let (pmin, pmax) = (PIT_MIN as usize, PIT_MAX as usize);
    if mode == MR475 || mode == MR515 {
        pitch_ol(vad, mode, wsp, so, pmin, pmax, L_FRAME, idx, dtx, o)
    } else if mode <= MR795 {
        pitch_ol(vad, mode, wsp, so, pmin, pmax, L_FRAME / 2, idx, dtx, o)
    } else if mode == MR102 {
        st.pitch_ol_wgh(vad, wsp, so, pmin, pmax, L_FRAME / 2, old_lags, ol_gain_flg, idx, dtx, o)
    } else {
        pitch_ol(vad, mode, wsp, so, PIT_MIN_MR122 as usize, pmax, L_FRAME / 2, idx, dtx, o)
    }
}
