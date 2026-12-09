//! Gain quantization: q_gain2.c.

use super::basic::*;
use super::tables::{T_QUA_GAIN6B, T_QUA_GAIN7B};

const MEAN_ENER: i32 = 30;
const RANGE: usize = 64;
const PRED: [i32; 4] = [4096, 3277, 2458, 1638];

pub(crate) fn init_q_gain2(mem: &mut [i16; 4]) {
    *mem = [-14336; 4];
}

/// Returns the index; updates `gain_pit` and `gain_cod`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn q_gain2(
    xn: &[i16],
    y1: &[i16],
    q_xn: i16,
    y2: &[i16],
    code: &[i16],
    g_coeff: &[i16; 4],
    l_subfr: usize,
    nbits: i16,
    gain_pit: &mut i16,
    gain_cod: &mut i32,
    gp_clip: bool,
    past_qua_en: &mut [i16; 4],
) -> i16 {
    let _ = (xn, y1);
    let t_qua_gain: &[i16];
    let mut min_ind: usize = 0;
    let size: usize;
    if nbits == 6 {
        t_qua_gain = &T_QUA_GAIN6B;
        size = if gp_clip { RANGE - 16 } else { RANGE };
    } else {
        t_qua_gain = &T_QUA_GAIN7B;
        let mut j = 128 - RANGE;
        if gp_clip {
            j -= 27;
        }
        let g_pitch = *gain_pit;
        for i in 0..j {
            if g_pitch > T_QUA_GAIN7B[RANGE + 2 * i] {
                min_ind += 1;
            }
        }
        size = RANGE;
    }
    let mut coeff = [0i16; 5];
    let mut coeff_lo = [0i16; 5];
    let mut exp_coeff = [0i16; 5];
    let mut exp_max = [0i16; 5];
    coeff[0] = g_coeff[0];
    exp_coeff[0] = g_coeff[1];
    coeff[1] = negate(g_coeff[2]);
    exp_coeff[1] = g_coeff[3].wrapping_add(1);
    let mut exp = 0i16;
    coeff[2] = extract_h(dot_product12(y2, y2, l_subfr, &mut exp));
    exp_coeff[2] = (exp - 18).wrapping_add(q_xn << 1);
    coeff[3] = extract_h(l_negate(dot_product12(xn, y2, l_subfr, &mut exp)));
    exp_coeff[3] = (exp - 8).wrapping_add(q_xn);
    coeff[4] = extract_h(dot_product12(y1, y2, l_subfr, &mut exp));
    exp_coeff[4] = (exp - 8).wrapping_add(q_xn);
    let mut exp_code = 0i16;
    let l_tmp = dot_product12(code, code, l_subfr, &mut exp_code);
    exp_code -= 18 + 6 + 31;
    let mut frac = 0i16;
    log2(l_tmp, &mut exp, &mut frac);
    exp = exp.wrapping_add(exp_code);
    let mut l = mpy_32_16(exp, frac, -24660);
    l = l.wrapping_add((MEAN_ENER * 8192) << 1);
    l = l.wrapping_shl(10);
    for k in 0..4 {
        l = l.wrapping_add((PRED[k] * past_qua_en[k] as i32) << 1);
    }
    let mut gcode0 = extract_h(l);
    l = (gcode0 as i32 * 5443) << 1;
    l >>= 8;
    let (mut exp_gcode0, frac) = l_extract(l);
    gcode0 = pow2(14, frac) as i16;
    exp_gcode0 = exp_gcode0.wrapping_sub(14);
    let exp_code = exp_gcode0.wrapping_add(4);
    exp_max[0] = exp_coeff[0].wrapping_sub(13);
    exp_max[1] = exp_coeff[1].wrapping_sub(14);
    exp_max[2] = exp_coeff[2].wrapping_add(15i16.wrapping_add(exp_code << 1));
    exp_max[3] = exp_coeff[3].wrapping_add(exp_code);
    exp_max[4] = exp_coeff[4].wrapping_add(1i16.wrapping_add(exp_code));
    let mut e_max = exp_max[0];
    for &e in exp_max.iter().skip(1) {
        if e > e_max {
            e_max = e;
        }
    }
    for i in 0..5 {
        let j = e_max.wrapping_sub(exp_max[i]).wrapping_add(2);
        let l = l_shr(l_deposit_h(coeff[i]), j);
        let (h, lo) = l_extract(l);
        coeff[i] = h;
        coeff_lo[i] = lo >> 3;
    }
    let c: [i32; 5] = [coeff[0] as i32, coeff[1] as i32, coeff[2] as i32, coeff[3] as i32, coeff[4] as i32];
    let cl: [i32; 5] =
        [coeff_lo[0] as i32, coeff_lo[1] as i32, coeff_lo[2] as i32, coeff_lo[3] as i32, coeff_lo[4] as i32];
    let mut dist_min = MAX_32;
    let mut index: usize = 0;
    let gc0 = gcode0 as i32;
    for i in 0..size {
        let p = 2 * (min_ind + i);
        let g_pitch = t_qua_gain[p] as i32;
        let g_code = ((t_qua_gain[p + 1] as i32 * gc0 + 0x4000) >> 15) as i16 as i32;
        let g2_pitch = ((g_pitch * g_pitch + 0x4000) >> 15) as i16 as i32;
        let g_pit_cod = ((g_code * g_pitch + 0x4000) >> 15) as i16 as i32;
        let (g2_code, g2_code_lo) = l_extract((g_code * g_code) << 1);
        let (g2_code, g2_code_lo) = (g2_code as i32, g2_code_lo as i32);
        let mut l = (c[2] * g2_code_lo) << 1;
        l >>= 3;
        l = l.wrapping_add((cl[0] * g2_pitch) << 1);
        l = l.wrapping_add((cl[1] * g_pitch) << 1);
        l = l.wrapping_add((cl[2] * g2_code) << 1);
        l = l.wrapping_add((cl[3] * g_code) << 1);
        l = l.wrapping_add((cl[4] * g_pit_cod) << 1);
        l >>= 12;
        l = l.wrapping_add((c[0] * g2_pitch) << 1);
        l = l.wrapping_add((c[1] * g_pitch) << 1);
        l = l.wrapping_add((c[2] * g2_code) << 1);
        l = l.wrapping_add((c[3] * g_code) << 1);
        l = l.wrapping_add((c[4] * g_pit_cod) << 1);
        if l < dist_min {
            dist_min = l;
            index = i;
        }
    }
    index += min_ind;
    *gain_pit = t_qua_gain[2 * index];
    let g_code = t_qua_gain[2 * index + 1];
    let l = (g_code as i32 * gcode0 as i32) << 1;
    *gain_cod = l_shl(l, exp_gcode0.wrapping_add(4));
    let (mut exp, mut frac) = (0i16, 0i16);
    log2(g_code as i32, &mut exp, &mut frac);
    exp -= 11;
    let l = mpy_32_16(exp, frac, 24660);
    let qua_ener = (l >> 3) as i16;
    past_qua_en[3] = past_qua_en[2];
    past_qua_en[2] = past_qua_en[1];
    past_qua_en[1] = past_qua_en[0];
    past_qua_en[0] = qua_ener;
    index as i16
}
