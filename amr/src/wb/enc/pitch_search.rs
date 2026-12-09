//! Open-loop (p_med_ol.c) and closed-loop fractional (pitch_f4.c) pitch search.

use super::basic::*;
use super::filters::{convolve, hp_wsp};
use super::tables::{CORRWEIGHT, INTER4_1};
use super::EncState;

/// Open-loop pitch lag of `buf[wo..wo+l_frame]` (`buf` holds 115 samples of history).
pub(crate) fn pitch_med_ol(buf: &[i16], wo: usize, st: &mut EncState, l_frame: usize) -> i16 {
    const L_MIN: i32 = 17;
    const L_MAX: i32 = 115;
    let l_0 = st.old_t0_med as i32;
    let wght_flg = st.ol_wght_flg;
    let mut ww: isize = 198;
    let mut we: isize = 98 + L_MAX as isize - l_0 as isize;
    let mut max = MIN_32;
    let mut tm: i32 = 0;
    let mut i = L_MAX;
    while i > L_MIN {
        let mut r0: i32 = 0;
        let o = wo - i as usize;
        for j in 0..l_frame {
            r0 = r0.wrapping_add((buf[wo + j] as i32 * buf[o + j] as i32) << 1);
        }
        let (hi, lo) = l_extract(r0);
        r0 = mpy_32_16(hi, lo, CORRWEIGHT[ww as usize]);
        ww -= 1;
        if l_0 > 0 && wght_flg > 0 {
            let (hi, lo) = l_extract(r0);
            let w = if we >= 0 && (we as usize) < CORRWEIGHT.len() { CORRWEIGHT[we as usize] } else { 0 };
            r0 = mpy_32_16(hi, lo, w);
            we -= 1;
        }
        if r0 >= max {
            max = r0;
            tm = i;
        }
        i -= 1;
    }

    // hp_wsp = old_hp_wsp + L_max
    let mut hp = [0i16; 128];
    hp_wsp(&buf[wo..], &mut hp, l_frame, &mut st.hp_wsp_mem);
    st.old_hp_wsp[115..115 + l_frame].copy_from_slice(&hp[..l_frame]);
    let (mut r0, mut r1, mut r2) = (0i32, 0i32, 0i32);
    let p1 = 115usize;
    let p2 = 115 - tm as usize;
    for j in 0..l_frame {
        let a = st.old_hp_wsp[p1 + j] as i32;
        let b = st.old_hp_wsp[p2 + j] as i32;
        r2 = r2.wrapping_add(a * a);
        r1 = r1.wrapping_add(b * b);
        r0 = r0.wrapping_add(a * b);
    }
    r0 = r0.wrapping_shl(1);
    r1 = r1.wrapping_shl(1).wrapping_add(1);
    r2 = r2.wrapping_shl(1).wrapping_add(1);
    let mut exp_r0 = norm_l(r0);
    r0 = r0.wrapping_shl(exp_r0 as u32);
    let mut exp_r1 = norm_l(r1);
    r1 = r1.wrapping_shl(exp_r1 as u32);
    let exp_r2 = norm_l(r2);
    r2 = r2.wrapping_shl(exp_r2 as u32);
    r1 = (vo_round(r1) as i32 * vo_round(r2) as i32) << 1;
    let i = norm_l(r1);
    r1 = r1.wrapping_shl(i as u32);
    exp_r1 += exp_r2;
    exp_r1 += i;
    exp_r1 = 62 - exp_r1;
    isqrt_n(&mut r1, &mut exp_r1);
    r0 = (voround(r0) as i32 * voround(r1) as i32) << 1;
    exp_r0 = 31 - exp_r0;
    exp_r0 += exp_r1;
    st.ol_gain = vo_round(l_shl(r0, exp_r0));
    st.old_hp_wsp.copy_within(l_frame..l_frame + 115, 0);
    tm as i16
}

fn median5(x: &[i16]) -> i16 {
    let (mut x1, mut x2, mut x3, mut x4, mut x5) = (x[0], x[1], x[2], x[3], x[4]);
    if x2 < x1 {
        std::mem::swap(&mut x1, &mut x2);
    }
    if x3 < x1 {
        std::mem::swap(&mut x1, &mut x3);
    }
    if x4 < x1 {
        std::mem::swap(&mut x1, &mut x4);
    }
    if x5 < x1 {
        x5 = x1;
    }
    if x3 < x2 {
        std::mem::swap(&mut x2, &mut x3);
    }
    if x4 < x2 {
        std::mem::swap(&mut x2, &mut x4);
    }
    if x5 < x2 {
        x5 = x2;
    }
    if x4 < x3 {
        x3 = x4;
    }
    if x5 < x3 {
        x3 = x5;
    }
    x3
}

pub(crate) fn med_olag(prev_ol_lag: i16, old_ol_lag: &mut [i16; 5]) -> i16 {
    for i in (1..5).rev() {
        old_ol_lag[i] = old_ol_lag[i - 1];
    }
    old_ol_lag[0] = prev_ol_lag;
    median5(&old_ol_lag[..])
}

fn interpol_4(corr: &[i16], c: usize, mut frac: i32) -> i16 {
    let mut x = c as isize;
    if frac < 0 {
        frac += 4;
        x -= 1;
    }
    x = x - 4 + 1;
    let k = (3 - frac) as usize;
    let t = &INTER4_1[k * 8..k * 8 + 8];
    let mut l: i32 = 0;
    for n in 0..8 {
        l = l.wrapping_add(corr[(x + n as isize) as usize] as i32 * t[n] as i32);
    }
    extract_h(l_add(l_shl2(l, 2), 0x8000))
}

/// Normalized correlations for lags `t_min..=t_max`; `corr_norm[t - t_min]`.
fn norm_corr(exc: &[i16], eo: usize, xn: &[i16], h: &[i16], t_min: i32, t_max: i32, corr_norm: &mut [i16]) {
    let mut excf = [0i16; 64];
    let k = eo as isize - t_min as isize;
    convolve(&exc[k as usize..], h, &mut excf);
    let mut l_tmp: i32 = 0;
    for i in 0..64 {
        l_tmp = l_tmp.wrapping_add(xn[i] as i32 * xn[i] as i32);
    }
    l_tmp = l_tmp.wrapping_shl(1).wrapping_add(1);
    let exp = 32 - norm_l(l_tmp) as i32;
    let scale = -(exp >> 1);
    for t in t_min..=t_max {
        let mut l_tmp: i32 = 0;
        let mut l_tmp1: i32 = 0;
        for i in 0..64 {
            l_tmp = l_tmp.wrapping_add(xn[i] as i32 * excf[i] as i32);
            l_tmp1 = l_tmp1.wrapping_add(excf[i] as i32 * excf[i] as i32);
        }
        l_tmp = l_tmp.wrapping_shl(1).wrapping_add(1);
        l_tmp1 = l_tmp1.wrapping_shl(1).wrapping_add(1);
        let exp = norm_l(l_tmp);
        l_tmp = l_tmp.wrapping_shl(exp as u32);
        let exp_corr = 30 - exp as i32;
        let corr = extract_h(l_tmp);
        let exp = norm_l(l_tmp1);
        let mut l_n = l_tmp1.wrapping_shl(exp as u32);
        let mut exp_norm = 30 - exp;
        isqrt_n(&mut l_n, &mut exp_norm);
        let norm = extract_h(l_n);
        let mut l = (corr as i32 * norm as i32) << 1;
        let l2 = exp_corr + exp_norm as i32 + scale;
        if l2 < 0 {
            l >>= (-l2) & 31;
        } else {
            l = l.wrapping_shl(l2 as u32);
        }
        corr_norm[(t - t_min) as usize] = vo_round(l);
        if t != t_max {
            let tmp = exc[(eo as isize - (t as isize + 1)) as usize] as i32;
            for i in (1..64).rev() {
                excf[i] = (((tmp * h[i] as i32) >> 15) + excf[i - 1] as i32) as i16;
            }
            excf[0] = ((tmp * h[0] as i32) >> 15) as i16;
        }
    }
}

/// Closed-loop fractional pitch search; returns (T0, frac).
#[allow(clippy::too_many_arguments)]
pub(crate) fn pitch_fr4(
    exc: &[i16],
    eo: usize,
    xn: &[i16],
    h: &[i16],
    t0_min: i16,
    t0_max: i16,
    i_subfr: usize,
    t0_fr2: i16,
    t0_fr1: i16,
) -> (i16, i16) {
    let t_min = t0_min as i32 - 4;
    let t_max = t0_max as i32 + 4;
    let mut corr_v = [0i16; 40];
    norm_corr(exc, eo, xn, h, t_min, t_max, &mut corr_v);
    let ci = |t: i32| (t - t_min) as usize;
    let mut max = corr_v[ci(t0_min as i32)];
    let mut t0 = t0_min as i32;
    for i in t0_min as i32 + 1..=t0_max as i32 {
        if corr_v[ci(i)] >= max {
            max = corr_v[ci(i)];
            t0 = i;
        }
    }
    if i_subfr == 0 && t0 >= t0_fr1 as i32 {
        return (t0 as i16, 0);
    }
    let mut step = 1;
    let mut fraction: i32 = -3;
    if t0_fr2 == super::PIT_MIN || (i_subfr == 0 && t0 >= t0_fr2 as i32) {
        step = 2;
        fraction = -2;
    }
    if t0 == t0_min as i32 {
        fraction = 0;
    }
    let mut max = interpol_4(&corr_v, ci(t0), fraction);
    let mut i = fraction + step;
    while i <= 3 {
        let temp = interpol_4(&corr_v, ci(t0), i);
        if temp > max {
            max = temp;
            fraction = i;
        }
        i += step;
    }
    if fraction < 0 {
        fraction += 4;
        t0 -= 1;
    }
    (t0 as i16, fraction as i16)
}
