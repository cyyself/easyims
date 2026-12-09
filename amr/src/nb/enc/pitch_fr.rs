//! Closed-loop (fractional) pitch search and adaptive codebook gain (opencore `cl_ltp.cpp`,
//! `pitch_fr.cpp`, `inter_36.cpp`, `enc_lag3.cpp`, `enc_lag6.cpp`, `convolve.cpp`,
//! `g_pitch.cpp`, `q_gain_p.cpp`).

use super::dtx::TonStab;
use crate::nb::basic::*;
use crate::nb::common::*;
use crate::nb::tables::*;

const L_INTER_SRCH: i16 = 4;
const UP_SAMP_MAX: i16 = 6;
pub const NB_QUA_PITCH: usize = 16;

/// `y[n] = (sum x[i] h[n-i]) >> 12`.
pub fn convolve(x: &[i16], h: &[i16], y: &mut [i16], l: usize) {
    for n in 0..l {
        let mut s: i32 = 0;
        for i in 0..=n {
            s = s.wrapping_add(x[i] as i32 * h[n - i] as i32);
        }
        y[n] = (s >> 12) as i16;
    }
}

/// Interpolates `x` (here: normalised correlations, `x[xo]` at the integer lag).
fn interpol_3or6(x: &[i16], xo: usize, frac: i16, flag3: bool) -> i16 {
    let mut frac = frac;
    let mut xo = xo as isize;
    if flag3 {
        frac <<= 1;
    }
    if frac < 0 {
        frac += UP_SAMP_MAX;
        xo -= 1;
    }
    let c1 = frac as usize;
    let c2 = (UP_SAMP_MAX - frac) as usize;
    let mut s: i32 = 0x4000;
    for t in 0..L_INTER_SRCH as usize {
        let ti = t as isize;
        s = s.wrapping_add(x[(xo - ti) as usize] as i32 * INTER_6[c1 + 6 * t] as i32);
        s = s.wrapping_add(x[(xo + 1 + ti) as usize] as i32 * INTER_6[c2 + 6 * t] as i32);
    }
    (s >> 15) as i16
}

struct ModeDep {
    max_frac_lag: i16,
    flag3: bool,
    first_frac: i16,
    last_frac: i16,
    delta_int_low: i16,
    delta_int_range: i16,
    delta_frc_low: i16,
    delta_frc_range: i16,
    pit_min: i16,
}

const fn md(max_frac_lag: i16, flag3: bool, first_frac: i16, last_frac: i16, dil: i16, dir: i16, dfl: i16, dfr: i16, pit_min: i16) -> ModeDep {
    ModeDep { max_frac_lag, flag3, first_frac, last_frac, delta_int_low: dil, delta_int_range: dir, delta_frc_low: dfl, delta_frc_range: dfr, pit_min }
}

static MODE_DEP: [ModeDep; 8] = [
    md(84, true, -2, 2, 5, 10, 5, 9, PIT_MIN),
    md(84, true, -2, 2, 5, 10, 5, 9, PIT_MIN),
    md(84, true, -2, 2, 3, 6, 5, 9, PIT_MIN),
    md(84, true, -2, 2, 3, 6, 5, 9, PIT_MIN),
    md(84, true, -2, 2, 3, 6, 5, 9, PIT_MIN),
    md(84, true, -2, 2, 3, 6, 10, 19, PIT_MIN),
    md(84, true, -2, 2, 3, 6, 5, 9, PIT_MIN),
    md(94, false, -3, 3, 3, 6, 5, 9, PIT_MIN_MR122),
];

/// Normalised correlations for lags `t_min..=t_max`, stored at `corr[lag - t_min]`.
/// `exc[eo]` is the current subframe's excitation (past excitation before it).
#[allow(clippy::too_many_arguments)]
fn norm_corr(exc: &[i16], eo: usize, xn: &[i16], h: &[i16], l_subfr: usize, t_min: i16, t_max: i16, corr: &mut [i16], o: &mut bool) {
    let mut k = eo - t_min as usize;
    let mut excf = [0i16; L_SUBFR];
    convolve(&exc[k..], h, &mut excf, l_subfr);
    let mut scaled = [0i16; L_SUBFR];
    let mut s: i32 = 0;
    for j in 0..l_subfr {
        let t = excf[j];
        scaled[j] = t >> 2;
        s = s.wrapping_add(t as i32 * t as i32);
    }
    let (sx, h_fac, scaling): (&mut [i16; L_SUBFR], i32, i32) = if s <= (67_108_864 >> 1) { (&mut excf, 12, 0) } else { (&mut scaled, 14, 2) };
    let mut i = t_min;
    while i <= t_max {
        let mut s: i32 = 0;
        let mut s2: i32 = 0;
        for j in 0..l_subfr {
            s = s.wrapping_add(xn[j] as i32 * sx[j] as i32);
            s2 = s2.wrapping_add(sx[j] as i32 * sx[j] as i32);
        }
        s2 <<= 1;
        s2 = inv_sqrt(s2);
        let norm_h = (s2 >> 16) as i16;
        let norm_l = ((s2 >> 1) - ((norm_h as i32) << 15)) as i16;
        let corr_h = (s >> 15) as i16;
        let corr_l = s.wrapping_sub((corr_h as i32) << 15) as i16;
        let r = mpy_32(corr_h, corr_l, norm_h, norm_l, o);
        corr[(i - t_min) as usize] = r as i16;
        if i != t_max {
            k -= 1;
            let temp = exc[k] as i32;
            for j in (1..l_subfr).rev() {
                let v = (temp * h[j] as i32) >> h_fac;
                sx[j] = ((v as i16) as i32 + sx[j - 1] as i32) as i16;
            }
            sx[0] = (temp >> scaling) as i16;
        }
        i += 1;
    }
}

fn search_frac(lag: &mut i16, frac: &mut i16, last_frac: i16, corr: &[i16], t_min: i16, flag3: bool) {
    let xo = (*lag - t_min) as usize;
    let mut max = interpol_3or6(corr, xo, *frac, flag3);
    let mut i = *frac + 1;
    while i <= last_frac {
        let c = interpol_3or6(corr, xo, i, flag3);
        if c > max {
            max = c;
            *frac = i;
        }
        i += 1;
    }
    if !flag3 {
        if *frac == -3 {
            *frac = 3;
            *lag -= 1;
        }
    } else {
        if *frac == -2 {
            *frac = 1;
            *lag -= 1;
        }
        if *frac == 2 {
            *frac = -1;
            *lag += 1;
        }
    }
}

fn get_range(t0: i16, delta_low: i16, delta_range: i16, pitmin: i16, pitmax: i16) -> (i16, i16) {
    let mut temp = t0 - delta_low;
    if temp < pitmin {
        temp = pitmin;
    }
    let mut t0_min = temp;
    temp += delta_range;
    if temp > pitmax {
        temp = pitmax;
        t0_min = pitmax - delta_range;
    }
    (t0_min, temp)
}

#[allow(clippy::too_many_arguments)]
fn enc_lag3(t0: i16, t0_frac: i16, t0_prev: i16, t0_min: i16, t0_max: i16, delta_flag: bool, flag4: bool) -> i16 {
    if !delta_flag {
        if t0 - 85 <= 0 {
            (t0 << 1) + t0 - 58 + t0_frac
        } else {
            t0 + 112
        }
    } else if !flag4 {
        let i = t0 - t0_min;
        i + (i << 1) + 2 + t0_frac
    } else {
        let mut tmp_lag = t0_prev;
        if tmp_lag - t0_min - 5 > 0 {
            tmp_lag = t0_min + 5;
        }
        if t0_max - tmp_lag - 4 > 0 {
            tmp_lag = t0_max - 4;
        }
        let uplag = t0 + (t0 << 1) + t0_frac;
        let i = tmp_lag - 2;
        let tmp_ind = i + (i << 1);
        if tmp_ind - uplag >= 0 {
            t0 - tmp_lag + 5
        } else {
            let mut i = tmp_lag + 1;
            i += i << 1;
            if i > uplag {
                uplag - tmp_ind + 3
            } else {
                t0 - tmp_lag + 11
            }
        }
    }
}

fn enc_lag6(t0: i16, t0_frac: i16, t0_min: i16, delta_flag: bool) -> i16 {
    if !delta_flag {
        if t0 <= 94 {
            (t0 << 3) - (t0 << 1) - 105 + t0_frac
        } else {
            t0 + 368
        }
    } else {
        let temp = t0 - t0_min;
        (temp << 3) - (temp << 1) + 3 + t0_frac
    }
}

#[derive(Clone)]
pub struct PitchFr {
    t0_prev_subframe: i16,
}

impl PitchFr {
    pub fn new() -> Self {
        PitchFr { t0_prev_subframe: 0 }
    }

    /// Returns (lag, frac, resu3, index).
    #[allow(clippy::too_many_arguments)]
    fn pitch_fr(&mut self, mode: Mode, t_op: &[i16; 2], exc: &[i16], eo: usize, xn: &[i16], h: &[i16], l_subfr: usize, i_subfr: usize, o: &mut bool) -> (i16, i16, bool, i16) {
        let p = &MODE_DEP[mode];
        let mut frac = p.first_frac;
        let mut last_frac = p.last_frac;
        let mut delta_search = true;
        let (t0_min, t0_max);
        if (i_subfr == 0 || i_subfr == L_FRAME / 2) && ((mode != MR475 && mode != MR515) || i_subfr != L_FRAME / 2) {
            delta_search = false;
            let frame_offset = if i_subfr == 0 { 0 } else { 1 };
            (t0_min, t0_max) = get_range(t_op[frame_offset], p.delta_int_low, p.delta_int_range, p.pit_min, PIT_MAX);
        } else {
            (t0_min, t0_max) = get_range(self.t0_prev_subframe, p.delta_frc_low, p.delta_frc_range, p.pit_min, PIT_MAX);
        }
        let t_min = t0_min - L_INTER_SRCH;
        let t_max = t0_max + L_INTER_SRCH;
        let mut corr = [0i16; 40];
        norm_corr(exc, eo, xn, h, l_subfr, t_min, t_max, &mut corr, o);
        let c = |lag: i16| corr[(lag - t_min) as usize];
        let mut max = c(t0_min);
        let mut lag = t0_min;
        for i in t0_min + 1..=t0_max {
            if c(i) >= max {
                max = c(i);
                lag = i;
            }
        }
        if !delta_search && lag > p.max_frac_lag {
            frac = 0;
        } else if delta_search && (mode == MR475 || mode == MR515 || mode == MR59 || mode == MR67) {
            let mut tmp_lag = self.t0_prev_subframe;
            if tmp_lag - t0_min > 5 {
                tmp_lag = t0_min + 5;
            }
            if t0_max - tmp_lag > 4 {
                tmp_lag = t0_max - 4;
            }
            if lag == tmp_lag || lag == tmp_lag - 1 {
                search_frac(&mut lag, &mut frac, last_frac, &corr, t_min, p.flag3);
            } else if lag == tmp_lag - 2 {
                frac = 0;
                search_frac(&mut lag, &mut frac, last_frac, &corr, t_min, p.flag3);
            } else if lag == tmp_lag + 1 {
                last_frac = 0;
                search_frac(&mut lag, &mut frac, last_frac, &corr, t_min, p.flag3);
            } else {
                frac = 0;
            }
        } else {
            search_frac(&mut lag, &mut frac, last_frac, &corr, t_min, p.flag3);
        }
        let index = if p.flag3 {
            let flag4 = mode == MR475 || mode == MR515 || mode == MR59 || mode == MR67;
            enc_lag3(lag, frac, self.t0_prev_subframe, t0_min, t0_max, delta_search, flag4)
        } else {
            enc_lag6(lag, frac, t0_min, delta_search)
        };
        self.t0_prev_subframe = lag;
        (lag, frac, p.flag3, index)
    }
}

/// Adaptive codebook gain; also fills `g_coeff[0..4]`.
pub fn g_pitch(mode: Mode, xn: &[i16], y1: &[i16], g_coeff: &mut [i16], l_subfr: usize, o: &mut bool) -> i16 {
    *o = false;
    let mut s: i32 = 0;
    for &v in &y1[..l_subfr] {
        s = s.wrapping_add(v as i32 * v as i32);
    }
    let (yy, exp_yy);
    if s >= 0 && s < 0x4000_0000 {
        s <<= 1;
        s += 1;
        let e = norm_l(s);
        yy = pv_round(s << e, o);
        exp_yy = e;
    } else {
        s = 0;
        for &v in &y1[..l_subfr] {
            let t = (v >> 2) as i32;
            s = s.wrapping_add(t * t);
        }
        s <<= 1;
        s = s.wrapping_add(1);
        let e = norm_l(s);
        yy = pv_round(s << e, o);
        exp_yy = e - 4;
    }
    let mut s: i32 = 0;
    *o = false;
    for i in 0..l_subfr {
        let t = xn[i] as i32 * y1[i] as i32;
        let s1 = s;
        s = s1.wrapping_add(t);
        if (s1 ^ t) > 0 && (s1 ^ s) < 0 {
            *o = true;
            break;
        }
    }
    let (xy, exp_xy);
    if !*o {
        s <<= 1;
        s = s.wrapping_add(1);
        let e = norm_l(s);
        xy = pv_round(s << e, o);
        exp_xy = e;
    } else {
        s = 0;
        for i in 0..l_subfr {
            s = s.wrapping_add(xn[i] as i32 * (y1[i] >> 2) as i32);
        }
        s <<= 1;
        s = s.wrapping_add(1);
        let e = norm_l(s);
        xy = pv_round(s << e, o);
        exp_xy = e - 4;
    }
    g_coeff[0] = yy;
    g_coeff[1] = 15 - exp_yy;
    g_coeff[2] = xy;
    g_coeff[3] = 15 - exp_xy;
    if xy < 4 {
        return 0;
    }
    let xy = xy >> 1;
    let mut gain = div_s(xy, yy);
    let i = exp_xy - exp_yy;
    gain = shr(gain, i, o);
    if gain > 19661 {
        gain = 19661;
    }
    if mode == MR122 {
        gain &= 0xfffc_u16 as i16;
    }
    gain
}

/// Scalar quantisation of the pitch gain; for MR795 also returns the 3 candidates.
pub fn q_gain_pitch(mode: Mode, gp_limit: i16, gain: &mut i16, gain_cand: Option<(&mut [i16; 3], &mut [i16; 3])>, o: &mut bool) -> i16 {
    let q = &QUA_GAIN_PITCH;
    let mut err_min = abs_s(sub(*gain, q[0], o));
    let mut index = 0usize;
    for i in 1..NB_QUA_PITCH {
        if q[i] <= gp_limit {
            let err = abs_s(sub(*gain, q[i], o));
            if err < err_min {
                err_min = err;
                index = i;
            }
        }
    }
    if mode == MR795 {
        let mut ii = if index == 0 {
            0
        } else if index == NB_QUA_PITCH - 1 || q[index + 1] > gp_limit {
            index - 2
        } else {
            index - 1
        };
        if let Some((cand, cind)) = gain_cand {
            for i in 0..3 {
                cind[i] = ii as i16;
                cand[i] = q[ii];
                ii += 1;
            }
        }
        *gain = q[index];
    } else if mode == MR122 {
        *gain = q[index] & 0xfffc_u16 as i16;
    } else {
        *gain = q[index];
    }
    index as i16
}

/// Closed-loop pitch search of one subframe. `exc[eo..]` is the subframe's excitation.
#[allow(clippy::too_many_arguments)]
pub fn cl_ltp(
    pitch: &mut PitchFr,
    ton: &mut TonStab,
    mode: Mode,
    frame_offset: usize,
    t_op: &[i16; 2],
    h1: &[i16],
    exc: &mut [i16],
    eo: usize,
    res2: &mut [i16],
    xn: &[i16],
    lsp_flag: bool,
    xn2: &mut [i16],
    yl: &mut [i16],
    t0: &mut i16,
    t0_frac: &mut i16,
    gain_pit: &mut i16,
    g_coeff: &mut [i16],
    prm: &mut [i16],
    anap: &mut usize,
    gp_limit: &mut i16,
    o: &mut bool,
) {
    let (lag, frac, resu3, index) = pitch.pitch_fr(mode, t_op, exc, eo, xn, h1, L_SUBFR, frame_offset, o);
    *t0 = lag;
    *t0_frac = frac;
    prm[*anap] = index;
    *anap += 1;
    pred_lt_3or6(exc, eo, *t0, *t0_frac, L_SUBFR, resu3);
    convolve(&exc[eo..], h1, yl, L_SUBFR);
    *gain_pit = g_pitch(mode, xn, yl, g_coeff, L_SUBFR, o);
    let mut gpc_flag = false;
    *gp_limit = MAX_16;
    if lsp_flag && *gain_pit > GP_CLIP {
        gpc_flag = ton.check_gp_clipping(*gain_pit, o);
    }
    if mode == MR475 || mode == MR515 {
        if *gain_pit > 13926 {
            *gain_pit = 13926;
        }
        if gpc_flag {
            *gp_limit = GP_CLIP;
        }
    } else {
        if gpc_flag {
            *gp_limit = GP_CLIP;
            *gain_pit = GP_CLIP;
        }
        if mode == MR122 {
            prm[*anap] = q_gain_pitch(MR122, *gp_limit, gain_pit, None, o);
            *anap += 1;
        }
    }
    let temp = *gain_pit as i32;
    for i in 0..L_SUBFR {
        let l = (yl[i] as i32 * temp) >> 14;
        xn2[i] = xn[i].wrapping_sub(l as i16);
        let l = (exc[eo + i] as i32 * temp) >> 14;
        res2[i] = res2[i].wrapping_sub(l as i16);
    }
}
