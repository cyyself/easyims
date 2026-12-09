//! pit_shrp.c, updt_tar.c, g_pitch.c, voicefac.c, gpclip.c, cor_h_x.c, pred_lt4.c.

use super::basic::*;
use super::tables::INTER4_2;
use super::M;

pub(crate) fn pit_shrp(x: &mut [i16], pit_lag: i16, sharp: i16, l_subfr: usize) {
    let lag = pit_lag.max(0) as usize;
    for i in lag..l_subfr {
        let mut l = (x[i] as i32) << 15;
        l = l.wrapping_add(x[i - lag] as i32 * sharp as i32);
        x[i] = (l.wrapping_add(0x4000) >> 15) as i16;
    }
}

/// `x2 = x - gain * y` (x2 may be x: pass the same values through `x`).
pub(crate) fn updt_tar(x: &[i16], x2: &mut [i16], y: &[i16], gain: i16, l: usize) {
    for i in 0..l {
        let mut t = (x[i] as i32) << 15;
        t = t.wrapping_sub((y[i] as i32 * gain as i32) << 1);
        x2[i] = extract_h(l_shl2(t, 1));
    }
}

pub(crate) fn updt_tar_inplace(x: &mut [i16], y: &[i16], gain: i16, l: usize) {
    for i in 0..l {
        let mut t = (x[i] as i32) << 15;
        t = t.wrapping_sub((y[i] as i32 * gain as i32) << 1);
        x[i] = extract_h(l_shl2(t, 1));
    }
}

pub(crate) fn g_pitch(xn: &[i16], y1: &[i16], g_coeff: &mut [i16; 4], l_subfr: usize) -> i16 {
    let (mut exp_xy, mut exp_yy) = (0, 0);
    let mut xy = extract_h(dot_product12(xn, y1, l_subfr, &mut exp_xy));
    let yy = extract_h(dot_product12(y1, y1, l_subfr, &mut exp_yy));
    g_coeff[0] = yy;
    g_coeff[1] = exp_yy;
    g_coeff[2] = xy;
    g_coeff[3] = exp_xy;
    if xy < 0 {
        return 0;
    }
    xy >>= 1;
    let mut gain = div_s(xy, yy);
    gain = shl(gain, exp_xy - exp_yy);
    gain.min(19661)
}

pub(crate) fn voice_factor(exc: &[i16], q_exc: i16, gain_pit: i16, code: &[i16], gain_code: i16, l_subfr: usize) -> i16 {
    let (mut exp1, mut exp2) = (0i16, 0i16);
    let mut ener1 = extract_h(dot_product12(exc, exc, l_subfr, &mut exp1));
    exp1 = exp1.wrapping_sub(q_exc.wrapping_add(q_exc));
    let l_tmp = (gain_pit as i32 * gain_pit as i32) << 1;
    let exp = norm_l(l_tmp);
    let tmp = extract_h(l_tmp.wrapping_shl(exp as u32));
    ener1 = ((ener1 as i32 * tmp as i32) >> 15) as i16;
    exp1 = exp1.wrapping_sub(exp).wrapping_sub(10);
    let mut ener2 = extract_h(dot_product12(code, code, l_subfr, &mut exp2));
    let exp = norm_s(gain_code);
    let mut tmp = ((gain_code as i32) << exp) as i16;
    tmp = ((tmp as i32 * tmp as i32) >> 15) as i16;
    ener2 = ((ener2 as i32 * tmp as i32) >> 15) as i16;
    exp2 = exp2.wrapping_sub(exp + exp);
    let i = exp1 as i32 - exp2 as i32;
    if i >= 0 {
        ener1 >>= 1;
        // C shifts an int by a variable amount: the hardware takes it modulo 32.
        ener2 = ((ener2 as i32) >> ((i + 1) & 31)) as i16;
    } else {
        ener1 = ((ener1 as i32) >> ((1 - i) & 31)) as i16;
        ener2 >>= 1;
    }
    let tmp = ener1.wrapping_sub(ener2);
    let ener1 = ener1.wrapping_add(ener2).wrapping_add(1);
    if tmp >= 0 {
        div_s(tmp, ener1)
    } else {
        (div_s(tmp.wrapping_neg(), ener1) as i32).wrapping_neg() as i16
    }
}

pub(crate) const DIST_ISF_MAX: i16 = 307;
pub(crate) const GAIN_PIT_MIN: i16 = 9830;

pub(crate) fn init_gp_clip(mem: &mut [i16; 2]) {
    mem[0] = DIST_ISF_MAX;
    mem[1] = GAIN_PIT_MIN;
}

pub(crate) fn gp_clip_test_isf(isf: &[i16], mem: &mut [i16; 2]) {
    let mut dist_min = isf[1].wrapping_sub(isf[0]);
    for i in 2..M - 1 {
        let dist = isf[i].wrapping_sub(isf[i - 1]);
        if dist < dist_min {
            dist_min = dist;
        }
    }
    let dist = extract_h(l_mac((26214 * mem[0] as i32) << 1, 6554, dist_min));
    mem[0] = dist.min(DIST_ISF_MAX);
}

pub(crate) fn gp_clip_test_gain_pit(gain_pit: i16, mem: &mut [i16; 2]) {
    let mut l = (29491 * mem[1] as i32) << 1;
    l = l.wrapping_add((3277 * gain_pit as i32) << 1);
    mem[1] = extract_h(l).max(GAIN_PIT_MIN);
}

pub(crate) fn cor_h_x(h: &[i16], x: &[i16], dn: &mut [i16]) {
    let mut y32 = [0i32; 64];
    let mut lmax = [0i32; 4];
    for i in 0..64 {
        let mut l: i32 = 1;
        for j in i..64 {
            l = l.wrapping_add((x[j] as i32 * h[j - i] as i32) << 1);
        }
        y32[i] = l;
        let a = if l > 0 { l } else { l.wrapping_neg() };
        if a > lmax[i & 3] {
            lmax[i & 3] = a;
        }
    }
    let l_max = lmax[0].wrapping_add(lmax[1]).wrapping_add(lmax[2]).wrapping_add(lmax[3]) >> 2;
    let mut l_tot: i32 = 1;
    l_tot = l_tot.wrapping_add(l_max);
    l_tot = l_tot.wrapping_add(l_max >> 1);
    let j = norm_l(l_tot) - 4;
    for i in 0..64 {
        dn[i] = vo_round(l_shl(y32[i], j));
    }
}

/// Fractional pitch interpolation, in place: `exc[eo..eo+l_subfr]` from `exc[eo-T0..]`.
pub(crate) fn pred_lt4(exc: &mut [i16], eo: usize, t0: i16, frac: i16, l_subfr: usize) {
    let mut x = eo as isize - t0 as isize;
    let mut frac = -frac;
    if frac < 0 {
        frac += 4;
        x -= 1;
    }
    x -= 15;
    let k = (3 - frac) as usize;
    let tab = &INTER4_2[k * 32..k * 32 + 32];
    for j in 0..l_subfr {
        let mut l: i32 = 0;
        let base = x + j as isize;
        for (n, &c) in tab.iter().enumerate() {
            let idx = base + n as isize;
            let v = if idx >= 0 && (idx as usize) < exc.len() { exc[idx as usize] } else { 0 };
            l = l.wrapping_add(v as i32 * c as i32);
        }
        l = l_shl2(l, 2);
        exc[eo + j] = extract_h(l_add(l, 0x8000));
    }
}
