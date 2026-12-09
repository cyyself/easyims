//! Gain quantisation (opencore `gain_q.cpp`, `qgain475.cpp`, `qgain795.cpp`, `qua_gain.cpp`,
//! `q_gain_c.cpp`, `g_code.cpp`, `g_adapt.cpp`, `calc_en.cpp`).

use super::pitch_fr::q_gain_pitch;
use crate::nb::basic::*;
use crate::nb::common::*;
use crate::nb::tables::*;

const NB_QUA_CODE: usize = 32;
const VQ_SIZE_HIGHRATES: usize = 128;
const VQ_SIZE_LOWRATES: usize = 64;
const MR475_VQ_SIZE: usize = 256;
const MIN_QUA_ENER: i16 = -5443;
const MIN_QUA_ENER_MR122: i16 = -32768;
const MAX_QUA_ENER: i16 = 3037;
const MAX_QUA_ENER_MR122: i16 = 18284;

// ---------------------------------------------------------------- energies

/// Returns ltpg.
#[allow(clippy::too_many_arguments)]
fn calc_unfilt_energies(res: &[i16], exc: &[i16], code: &[i16], gain_pit: i16, l_subfr: usize, frac_en: &mut [i16; 4], exp_en: &mut [i16; 4], o: &mut bool) -> i16 {
    let (mut s1, mut s2, mut s3, mut s4) = (0i32, 0i32, 0i32, 0i32);
    for i in 0..l_subfr {
        let tmp1 = res[i];
        let tmp2 = exc[i];
        s1 = s1.wrapping_add(tmp1 as i32 * tmp1 as i32);
        s2 = s2.wrapping_add(tmp2 as i32 * tmp2 as i32);
        s3 = s3.wrapping_add(tmp2 as i32 * code[i] as i32);
        let l = l_mult(tmp2, gain_pit, o);
        let l = l_shl(l, 1, o);
        let r = pv_round(l, o);
        let t = sub(tmp1, r, o);
        s4 = l_mac(s4, t, t, o);
    }
    s1 <<= 1;
    s2 <<= 1;
    s3 <<= 1;
    if s1 & MIN_32 != 0 {
        s1 = MAX_32;
        *o = true;
    }
    if s1 < 400 {
        frac_en[0] = 0;
        exp_en[0] = -15;
    } else {
        let exp = norm_l(s1);
        frac_en[0] = (l_shl(s1, exp, o) >> 16) as i16;
        exp_en[0] = 15 - exp;
    }
    if s2 & MIN_32 != 0 {
        s2 = MAX_32;
        *o = true;
    }
    let exp = norm_l(s2);
    frac_en[1] = (l_shl(s2, exp, o) >> 16) as i16;
    exp_en[1] = 15 - exp;
    let exp = norm_l(s3);
    frac_en[2] = (l_shl(s3, exp, o) >> 16) as i16;
    exp_en[2] = 2 - exp;
    let exp = norm_l(s4);
    let ltp_res_en = (l_shl(s4, exp, o) >> 16) as i16;
    let mut exp = 15 - exp;
    frac_en[3] = ltp_res_en;
    exp_en[3] = exp;
    if ltp_res_en > 0 && frac_en[0] != 0 {
        let h = shr(frac_en[0], 1, o);
        let pred_gain = div_s(h, ltp_res_en);
        exp = sub(exp, exp_en[0], o);
        let l = (pred_gain as i32) << 16;
        let l = l_shr(l, exp.wrapping_add(3), o);
        let (ltpg_exp, ltpg_frac) = log2(l);
        let l = l_comp(ltpg_exp - 27, ltpg_frac, o);
        let l = l_shl(l, 13, o);
        pv_round(l, o)
    } else {
        0
    }
}

/// Returns (cod_gain_frac, cod_gain_exp), which are only computed for MR795 and MR475.
#[allow(clippy::too_many_arguments)]
fn calc_filt_energies(mode: Mode, xn: &[i16], xn2: &[i16], y1: &[i16], y2: &[i16], g_coeff: &[i16], frac_coeff: &mut [i16; 5], exp_coeff: &mut [i16; 5], cod_gain: &mut (i16, i16), o: &mut bool) {
    let mut scaled_y2 = [0i16; L_SUBFR];
    frac_coeff[0] = g_coeff[0];
    exp_coeff[0] = g_coeff[1];
    frac_coeff[1] = negate(g_coeff[2]);
    exp_coeff[1] = g_coeff[3].wrapping_add(1);
    let init = if mode == MR795 || mode == MR475 { 0 } else { 1 };
    let (mut s1, mut s2, mut s3) = (init, init, init);
    for i in 0..L_SUBFR {
        let tmp = y2[i] >> 3;
        scaled_y2[i] = tmp;
        s1 = l_mac(s1, tmp, tmp, o);
        s2 = l_mac(s2, xn[i], tmp, o);
        s3 = l_mac(s3, y1[i], tmp, o);
    }
    let exp = norm_l(s1);
    frac_coeff[2] = (l_shl(s1, exp, o) >> 16) as i16;
    exp_coeff[2] = -3 - exp;
    let exp = norm_l(s2);
    frac_coeff[3] = negate((l_shl(s2, exp, o) >> 16) as i16);
    exp_coeff[3] = 7 - exp;
    let exp = norm_l(s3);
    frac_coeff[4] = (l_shl(s3, exp, o) >> 16) as i16;
    exp_coeff[4] = 7 - exp;
    if mode == MR795 || mode == MR475 {
        let mut s1: i32 = 0;
        for i in 0..L_SUBFR {
            s1 = s1.wrapping_add(xn2[i] as i32 * scaled_y2[i] as i32);
        }
        s1 <<= 1;
        let exp = norm_l(s1);
        let frac = (l_shl(s1, exp, o) >> 16) as i16;
        let exp = 6 - exp;
        if frac <= 0 {
            *cod_gain = (0, 0);
        } else {
            let h = shr(frac, 1, o);
            *cod_gain = (div_s(h, frac_coeff[2]), (exp - exp_coeff[2]) - 14);
        }
    }
}

/// Returns (en_exp, en_frac).
fn calc_target_energy(xn: &[i16], o: &mut bool) -> (i16, i16) {
    let mut s: i32 = 0;
    for &v in &xn[..L_SUBFR] {
        s = s.wrapping_add(v as i32 * v as i32);
    }
    if s < 0 {
        *o = true;
        s = MAX_32;
    }
    let exp = norm_l(s);
    let frac = (l_shl(s, exp, o) >> 16) as i16;
    (16 - exp, frac)
}

// ---------------------------------------------------------------- MR122 code gain

fn g_code(xn2: &[i16], y2: &[i16]) -> i16 {
    let mut s: i32 = 0;
    for i in 0..L_SUBFR {
        s = s.wrapping_add(xn2[i] as i32 * (y2[i] >> 1) as i32);
    }
    s <<= 1;
    let exp_xy = norm_l(s.wrapping_add(1));
    let xy = if exp_xy < 17 { (s >> (17 - exp_xy)) as i16 } else { (s << (exp_xy - 17)) as i16 };
    if xy <= 0 {
        return 0;
    }
    let mut s: i32 = 0;
    for &v in &y2[..L_SUBFR] {
        let t = (v >> 1) as i32;
        s = s.wrapping_add((t * t) >> 2);
    }
    s <<= 3;
    let exp_yy = norm_l(s);
    let yy = if exp_yy < 16 { (s >> (16 - exp_yy)) as i16 } else { (s << (exp_yy - 16)) as i16 };
    let mut gain = div_s(xy, yy);
    let i = exp_xy + 5 - exp_yy;
    if i > 1 {
        gain >>= (i - 1).min(15);
    } else {
        gain = ((gain as i32) << (1 - i).min(31)) as i16;
    }
    gain
}

/// Returns (index, qua_ener_MR122, qua_ener).
fn q_gain_code(mode: Mode, exp_gcode0: i16, frac_gcode0: i16, gain: &mut i16, o: &mut bool) -> (i16, i16, i16) {
    let q = &QUA_GAIN_CODE;
    let g_q0 = if mode == MR122 { *gain >> 1 } else { *gain };
    let mut gcode0 = pow2(exp_gcode0, frac_gcode0, o) as i16;
    gcode0 = if mode == MR122 { shl(gcode0, 4, o) } else { shl(gcode0, 5, o) };
    let err_of = |k: usize| {
        let e = ((gcode0 as i32 * q[3 * k] as i32) >> 15) as i16;
        let e = g_q0.wrapping_sub(e);
        if e < 0 {
            e.wrapping_neg()
        } else {
            e
        }
    };
    let mut err_min = err_of(0);
    let mut index = 0usize;
    for i in 1..NB_QUA_CODE {
        let err = err_of(i);
        if err < err_min {
            err_min = err;
            index = i;
        }
    }
    let p = 3 * index;
    let temp = (gcode0 as i32 * q[p] as i32) >> 15;
    *gain = if mode == MR122 { (temp << 1) as i16 } else { temp as i16 };
    (index as i16, q[p + 1], q[p + 2])
}

// ---------------------------------------------------------------- Qua_gain (MR515..MR102)

#[allow(clippy::too_many_arguments)]
fn qua_gain(mode: Mode, exp_gcode0: i16, frac_gcode0: i16, frac_coeff: &[i16; 5], exp_coeff: &[i16; 5], gp_limit: i16, gain_pit: &mut i16, gain_cod: &mut i16, o: &mut bool) -> (i16, i16, i16) {
    let (table_len, table): (usize, &[i16]) = if mode == MR102 || mode == MR74 || mode == MR67 {
        (VQ_SIZE_HIGHRATES, &TABLE_GAIN_HIGHRATES)
    } else {
        (VQ_SIZE_LOWRATES, &TABLE_GAIN_LOWRATES)
    };
    let gcode0 = pow2(14, frac_gcode0, o) as i16;
    let exp_code = exp_gcode0.wrapping_sub(11);
    let mut exp_max = [0i16; 5];
    exp_max[0] = exp_coeff[0].wrapping_sub(13);
    exp_max[1] = exp_coeff[1].wrapping_sub(14);
    let temp = shl(exp_code, 1, o).wrapping_add(15);
    exp_max[2] = add(exp_coeff[2], temp, o);
    exp_max[3] = add(exp_coeff[3], exp_code, o);
    let temp = exp_code.wrapping_add(1);
    exp_max[4] = add(exp_coeff[4], temp, o);
    let mut e_max = exp_max[0];
    for &e in &exp_max[1..] {
        if e > e_max {
            e_max = e;
        }
    }
    e_max = e_max.wrapping_add(1);
    let mut coeff = [0i16; 5];
    let mut coeff_lo = [0i16; 5];
    for i in 0..5 {
        let j = e_max.wrapping_sub(exp_max[i]);
        let l = l_shr((frac_coeff[i] as i32) << 16, j, o);
        (coeff[i], coeff_lo[i]) = l_extract(l);
    }
    let mut dist_min = MAX_32;
    let mut index = 0usize;
    for i in 0..table_len {
        let g_pitch = table[4 * i];
        let g_code = table[4 * i + 1];
        if g_pitch <= gp_limit {
            let g_code = mult(g_code, gcode0, o);
            let g2_pitch = mult(g_pitch, g_pitch, o);
            let g2_code = mult(g_code, g_code, o);
            let g_pit_cod = mult(g_code, g_pitch, o);
            let mut l = mpy_32_16(coeff[0], coeff_lo[0], g2_pitch, o);
            let l2 = mpy_32_16(coeff[1], coeff_lo[1], g_pitch, o);
            l = l_add(l, l2, o);
            let l2 = mpy_32_16(coeff[2], coeff_lo[2], g2_code, o);
            l = l_add(l, l2, o);
            let l2 = mpy_32_16(coeff[3], coeff_lo[3], g_code, o);
            l = l_add(l, l2, o);
            let l2 = mpy_32_16(coeff[4], coeff_lo[4], g_pit_cod, o);
            l = l_add(l, l2, o);
            if l < dist_min {
                dist_min = l;
                index = i;
            }
        }
    }
    let p = shl(index as i16, 2, o) as usize;
    *gain_pit = table[p];
    let g_code = table[p + 1];
    let l = l_mult(g_code, gcode0, o);
    let temp = 10i16.wrapping_sub(exp_gcode0);
    let l = l_shr(l, temp, o);
    *gain_cod = (l >> 16) as i16;
    (index as i16, table[p + 2], table[p + 3])
}

// ---------------------------------------------------------------- gain adaptation (MR795)

const LTPG_MEM_SIZE: usize = 5;

#[derive(Clone)]
pub struct GainAdapt {
    onset: i16,
    prev_alpha: i16,
    prev_gc: i16,
    ltpg_mem: [i16; LTPG_MEM_SIZE],
}

impl GainAdapt {
    fn new() -> Self {
        GainAdapt { onset: 0, prev_alpha: 0, prev_gc: 0, ltpg_mem: [0; LTPG_MEM_SIZE] }
    }

    fn adapt(&mut self, ltpg: i16, gain_cod: i16, o: &mut bool) -> i16 {
        let mut adapt = if ltpg <= 2721 {
            0
        } else if ltpg <= 5443 {
            1
        } else {
            2
        };
        let tmp = shr_r(gain_cod, 1, o);
        if tmp > self.prev_gc && gain_cod > 200 {
            self.onset = 8;
        } else if self.onset != 0 {
            self.onset -= 1;
        }
        if self.onset != 0 && adapt < 2 {
            adapt += 1;
        }
        self.ltpg_mem[0] = ltpg;
        let filt = gmed_n(&self.ltpg_mem, 5);
        let mut result: i16 = if adapt == 0 {
            if filt > 5443 {
                0
            } else if filt < 0 {
                16384
            } else {
                let f = shl(filt, 2, o);
                16384 - mult(24660, f, o)
            }
        } else {
            0
        };
        if self.prev_alpha == 0 {
            result = shr(result, 1, o);
        }
        self.prev_alpha = result;
        self.prev_gc = gain_cod;
        for i in (1..LTPG_MEM_SIZE).rev() {
            self.ltpg_mem[i] = self.ltpg_mem[i - 1];
        }
        result
    }
}

/// Returns (gain_pit, gain_pit_ind, gain_cod, gain_cod_ind, qua_ener_MR122, qua_ener).
#[allow(clippy::too_many_arguments)]
fn mr795_gain_code_quant3(exp_gcode0: i16, gcode0: i16, g_pitch_cand: &[i16; 3], g_pitch_cind: &[i16; 3], frac_coeff: &[i16; 5], exp_coeff: &[i16; 5], o: &mut bool) -> (i16, i16, i16, i16, i16, i16) {
    let q = &QUA_GAIN_CODE;
    let exp_code = exp_gcode0.wrapping_sub(10);
    let mut exp_max = [0i16; 5];
    exp_max[0] = exp_coeff[0].wrapping_sub(13);
    exp_max[1] = exp_coeff[1].wrapping_sub(14);
    exp_max[2] = (exp_coeff[2] as i32 + shl(exp_code, 1, o) as i32 + 15) as i16;
    exp_max[3] = exp_coeff[3].wrapping_add(exp_code);
    exp_max[4] = exp_coeff[4].wrapping_add(exp_code.wrapping_add(1));
    let mut e_max = exp_max[0];
    for &e in &exp_max[1..] {
        if e > e_max {
            e_max = e;
        }
    }
    e_max = add(e_max, 1, o);
    let mut coeff = [0i16; 5];
    let mut coeff_lo = [0i16; 5];
    for i in 0..5 {
        let j = e_max.wrapping_sub(exp_max[i]);
        let l = l_shr((frac_coeff[i] as i32) << 16, j, o);
        (coeff[i], coeff_lo[i]) = l_extract(l);
    }
    let mut dist_min = MAX_32;
    let mut cod_ind = 0usize;
    let mut pit_ind = 0usize;
    for j in 0..3 {
        let g_pitch = g_pitch_cand[j];
        let g2_pitch = mult(g_pitch, g_pitch, o);
        let mut l0 = mpy_32_16(coeff[0], coeff_lo[0], g2_pitch, o);
        l0 = mac_32_16(l0, coeff[1], coeff_lo[1], g_pitch, o);
        for i in 0..NB_QUA_CODE {
            let g_code = mult(q[3 * i], gcode0, o);
            let l = l_mult(g_code, g_code, o);
            let (g2h, g2l) = l_extract(l);
            let l = l_mult(g_code, g_pitch, o);
            let (gph, gpl) = l_extract(l);
            let mut l = mac_32(l0, coeff[2], coeff_lo[2], g2h, g2l, o);
            l = mac_32_16(l, coeff[3], coeff_lo[3], g_code, o);
            l = mac_32(l, coeff[4], coeff_lo[4], gph, gpl, o);
            if l < dist_min {
                dist_min = l;
                cod_ind = i;
                pit_ind = j;
            }
        }
    }
    let p = 3 * cod_ind;
    let g_code = q[p];
    let l = l_mult(g_code, gcode0, o);
    let l = l_shr(l, 9i16.wrapping_sub(exp_gcode0), o);
    (g_pitch_cand[pit_ind], g_pitch_cind[pit_ind], (l >> 16) as i16, cod_ind as i16, q[p + 1], q[p + 2])
}

/// Returns (index, gain_cod, qua_ener_MR122, qua_ener).
#[allow(clippy::too_many_arguments)]
fn mr795_gain_code_quant_mod(gain_pit: i16, exp_gcode0: i16, gcode0: i16, frac_en: &[i16; 4], exp_en: &[i16; 4], alpha: i16, gain_cod_unq: i16, gain_cod: i16, o: &mut bool) -> (i16, i16, i16, i16) {
    let q = &QUA_GAIN_CODE;
    let mut coeff = [0i16; 5];
    let mut coeff_lo = [0i16; 5];
    let mut exp_coeff = [0i16; 5];
    let gain_code = shl(gain_cod, 10i16.wrapping_sub(exp_gcode0), o);
    let g2_pitch = mult(gain_pit, gain_pit, o);
    let one_alpha = add(32767i16.wrapping_sub(alpha), 1, o);
    let l_t1 = l_mult(alpha, frac_en[1], o);
    let l_t1 = l_shl(l_t1, 1, o);
    let tmp = (l_t1 >> 16) as i16;
    let mut l_t1 = l_mult(tmp, g2_pitch, o);
    exp_coeff[1] = exp_en[1].wrapping_sub(15);
    let l = l_mult(alpha, frac_en[2], o);
    let tmp = (l_shl(l, 1, o) >> 16) as i16;
    coeff[2] = mult(tmp, gain_pit, o);
    let exp = exp_gcode0.wrapping_sub(10);
    exp_coeff[2] = add(exp_en[2], exp, o);
    let l = l_mult(alpha, frac_en[3], o);
    coeff[3] = (l_shl(l, 1, o) >> 16) as i16;
    let exp = shl(exp_gcode0, 1, o).wrapping_sub(7);
    exp_coeff[3] = add(exp_en[3], exp, o);
    coeff[4] = mult(one_alpha, frac_en[3], o);
    exp_coeff[4] = add(exp_coeff[3], 1, o);
    let l = l_mult(alpha, frac_en[0], o);
    let (mut l_t0, exp) = sqrt_l_exp(l, o);
    let exp = exp.wrapping_add(47);
    exp_coeff[0] = exp_en[0].wrapping_sub(exp);
    let mut e_max = exp_coeff[0].wrapping_add(31);
    for &e in &exp_coeff[1..=4] {
        if e > e_max {
            e_max = e;
        }
    }
    let tmp = e_max.wrapping_sub(exp_coeff[1]);
    l_t1 = l_shr(l_t1, tmp, o);
    for i in 2..=4 {
        let tmp = e_max.wrapping_sub(exp_coeff[i]);
        let l = l_shr((coeff[i] as i32) << 16, tmp, o);
        (coeff[i], coeff_lo[i]) = l_extract(l);
    }
    let exp = e_max.wrapping_sub(31);
    let tmp = exp.wrapping_sub(exp_coeff[0]);
    let s = shr(tmp, 1, o);
    l_t0 = l_shr(l_t0, s, o);
    if tmp & 1 != 0 {
        let (h, l) = l_extract(l_t0);
        l_t0 = mpy_32_16(h, l, 23170, o);
    }
    let mut dist_min = MAX_32;
    let mut index = 0usize;
    for i in 0..NB_QUA_CODE {
        let g_code = mult(q[3 * i], gcode0, o);
        if g_code >= gain_code {
            break;
        }
        let l = l_mult(g_code, g_code, o);
        let (g2h, g2l) = l_extract(l);
        let tmp = sub(g_code, gain_cod_unq, o);
        let l = l_mult(tmp, tmp, o);
        let (d2h, d2l) = l_extract(l);
        let mut l = mac_32_16(l_t1, coeff[2], coeff_lo[2], g_code, o);
        l = mac_32(l, coeff[3], coeff_lo[3], g2h, g2l, o);
        let (l, exp) = sqrt_l_exp(l, o);
        let s = shr(exp, 1, o);
        let l = l_shr(l, s, o);
        let d = l_sub(l, l_t0, o);
        let tmp = pv_round(d, o);
        let l = l_mult(tmp, tmp, o);
        let l = mac_32(l, coeff[4], coeff_lo[4], d2h, d2l, o);
        if l < dist_min {
            dist_min = l;
            index = i;
        }
    }
    let p = 3 * index;
    let g_code = q[p];
    let l = l_mult(g_code, gcode0, o);
    let l = l_shr(l, 9i16.wrapping_sub(exp_gcode0), o);
    (index as i16, (l >> 16) as i16, q[p + 1], q[p + 2])
}

// ---------------------------------------------------------------- MR475

/// Returns (gain_pit, gain_cod) and updates the predictor.
fn mr475_quant_store_results(pred: &mut GcPredState, p: usize, gcode0: i16, exp_gcode0: i16, o: &mut bool) -> (i16, i16) {
    let t = &TABLE_GAIN_MR475;
    let gain_pit = t[p];
    let g_code = t[p + 1];
    let l = (g_code as i32 * gcode0 as i32) << 1;
    let tmp = 10i16.wrapping_sub(exp_gcode0);
    let l = l_shr(l, tmp, o);
    let gain_cod = (l >> 16) as i16;
    let (exp, frac) = log2(g_code as i32);
    let exp = exp - 12;
    let tmp = shr_r(frac, 5, o);
    let qua_ener_mr122 = tmp.wrapping_add(exp << 10);
    let l = mpy_32_16(exp, frac, 24660, o);
    let l = l << 13;
    let qua_ener = (l.wrapping_add(0x8000) >> 16) as i16;
    pred.update(qua_ener_mr122, qua_ener);
    (gain_pit, gain_cod)
}

fn mr475_update_unq_pred(pred: &mut GcPredState, exp_gcode0: i16, frac_gcode0: i16, cod_gain_exp: i16, cod_gain_frac: i16, o: &mut bool) {
    let (qua_ener, qua_ener_mr122);
    if cod_gain_frac <= 0 {
        qua_ener = MIN_QUA_ENER;
        qua_ener_mr122 = MIN_QUA_ENER_MR122;
    } else {
        let frac_gcode0 = pow2(14, frac_gcode0, o) as i16;
        let (mut cgf, mut cge) = (cod_gain_frac, cod_gain_exp);
        if cgf >= frac_gcode0 {
            cgf >>= 1;
            cge = cge.wrapping_add(1);
        }
        let frac = div_s(cgf, frac_gcode0);
        let tmp = cge.wrapping_sub(exp_gcode0).wrapping_sub(1);
        let (exp, frac) = log2(frac as i32);
        let exp = exp.wrapping_add(tmp);
        let mut q122 = shr_r(frac, 5, o);
        q122 = q122.wrapping_add(exp << 10);
        if q122 > MAX_QUA_ENER_MR122 {
            qua_ener = MAX_QUA_ENER;
            qua_ener_mr122 = MAX_QUA_ENER_MR122;
        } else {
            let l = mpy_32_16(exp, frac, 24660, o);
            let l = l_shl(l, 13, o);
            qua_ener = pv_round(l, o);
            qua_ener_mr122 = q122;
        }
    }
    pred.update(qua_ener_mr122, qua_ener);
}

/// Joint quantisation of the gains of two subframes. Returns (index, sf0 gains, sf1 gains).
#[allow(clippy::too_many_arguments)]
fn mr475_gain_quant(
    pred: &mut GcPredState,
    sf0_exp_gcode0: i16,
    sf0_frac_gcode0: i16,
    sf0_exp_coeff: &[i16; 5],
    sf0_frac_coeff: &[i16; 5],
    sf0_exp_target_en: i16,
    sf0_frac_target_en: i16,
    sf1_code_nosharp: &[i16],
    sf1_exp_gcode0: i16,
    sf1_frac_gcode0: i16,
    sf1_exp_coeff: &[i16; 5],
    sf1_frac_coeff: &[i16; 5],
    sf1_exp_target_en: i16,
    sf1_frac_target_en: i16,
    gp_limit: i16,
    o: &mut bool,
) -> (i16, (i16, i16), (i16, i16)) {
    let t = &TABLE_GAIN_MR475;
    let sf0_gcode0 = pow2(14, sf0_frac_gcode0, o) as i16;
    let sf1_gcode0 = pow2(14, sf1_frac_gcode0, o) as i16;
    let mut exp_max = [0i16; 10];
    let exp = sf0_exp_gcode0.wrapping_sub(11);
    exp_max[0] = sf0_exp_coeff[0].wrapping_sub(13);
    exp_max[1] = sf0_exp_coeff[1].wrapping_sub(14);
    exp_max[2] = sf0_exp_coeff[2].wrapping_add(15i16.wrapping_add(exp << 1));
    exp_max[3] = sf0_exp_coeff[3].wrapping_add(exp);
    exp_max[4] = sf0_exp_coeff[4].wrapping_add(1i16.wrapping_add(exp));
    let exp = sf1_exp_gcode0.wrapping_sub(11);
    exp_max[5] = sf1_exp_coeff[0].wrapping_sub(13);
    exp_max[6] = sf1_exp_coeff[1].wrapping_sub(14);
    exp_max[7] = sf1_exp_coeff[2].wrapping_add(15i16.wrapping_add(exp << 1));
    exp_max[8] = sf1_exp_coeff[3].wrapping_add(exp);
    exp_max[9] = sf1_exp_coeff[4].wrapping_add(1i16.wrapping_add(exp));
    let (mut sf0_te, mut sf1_te) = (sf0_frac_target_en, sf1_frac_target_en);
    let exp = sf0_exp_target_en.wrapping_sub(sf1_exp_target_en);
    if exp > 0 {
        sf1_te >>= exp.min(15);
    } else {
        sf0_te >>= (exp.wrapping_neg() as i32).clamp(0, 15);
    }
    let mut exp: i16 = 0;
    let tmp = shr_r(sf1_te, 1, o);
    if tmp > sf0_te {
        exp = 1;
    } else {
        let tmp = ((sf0_te as i32 + 3) >> 2) as i16;
        if tmp > sf1_te {
            exp = -1;
        }
    }
    for e in exp_max.iter_mut().take(5) {
        *e = e.wrapping_add(exp);
    }
    let mut exp = exp_max[0];
    for i in (1..10).rev() {
        if exp_max[i] > exp {
            exp = exp_max[i];
        }
    }
    exp = exp.wrapping_add(1);
    let mut coeff = [0i16; 10];
    let mut coeff_lo = [0i16; 10];
    for i in 0..10 {
        let tmp = exp.wrapping_sub(exp_max[i]);
        let f = if i < 5 { sf0_frac_coeff[i] } else { sf1_frac_coeff[i - 5] };
        let l = l_shr((f as i32) << 16, tmp, o);
        coeff[i] = (l >> 16) as i16;
        coeff_lo[i] = ((l >> 1) - ((l >> 16) << 15)) as i16;
    }
    let m15 = |a: i16, b: i16| ((a as i32 * b as i32) >> 15) as i16;
    let mut dist_min = MAX_32;
    let mut index = 0usize;
    for i in 0..MR475_VQ_SIZE {
        let g_pitch = t[4 * i];
        let g_code = m15(t[4 * i + 1], sf0_gcode0);
        let g2_pitch = m15(g_pitch, g_pitch);
        let g2_code = m15(g_code, g_code);
        let g_pit_cod = m15(g_code, g_pitch);
        let mut l = mpy_32_16(coeff[0], coeff_lo[0], g2_pitch, o)
            .wrapping_add(mpy_32_16(coeff[1], coeff_lo[1], g_pitch, o))
            .wrapping_add(mpy_32_16(coeff[2], coeff_lo[2], g2_code, o))
            .wrapping_add(mpy_32_16(coeff[3], coeff_lo[3], g_code, o))
            .wrapping_add(mpy_32_16(coeff[4], coeff_lo[4], g_pit_cod, o));
        let tmp = g_pitch.wrapping_sub(gp_limit);
        let g_pitch = t[4 * i + 2];
        let g_code = t[4 * i + 3];
        if tmp <= 0 && g_pitch <= gp_limit {
            let g_code = m15(g_code, sf1_gcode0);
            let g2_pitch = m15(g_pitch, g_pitch);
            let g2_code = m15(g_code, g_code);
            let g_pit_cod = m15(g_code, g_pitch);
            l = l.wrapping_add(
                mpy_32_16(coeff[5], coeff_lo[5], g2_pitch, o)
                    .wrapping_add(mpy_32_16(coeff[6], coeff_lo[6], g_pitch, o))
                    .wrapping_add(mpy_32_16(coeff[7], coeff_lo[7], g2_code, o))
                    .wrapping_add(mpy_32_16(coeff[8], coeff_lo[8], g_code, o))
                    .wrapping_add(mpy_32_16(coeff[9], coeff_lo[9], g_pit_cod, o)),
            );
            if l < dist_min {
                dist_min = l;
                index = i;
            }
        }
    }
    let tmp = index << 2;
    let sf0 = mr475_quant_store_results(pred, tmp, sf0_gcode0, sf0_exp_gcode0, o);
    let mut e_unused = 0i16;
    let mut f_unused = 0i16;
    let (sf1_exp_gcode0, sf1_frac_gcode0) = pred.pred(MR475, sf1_code_nosharp, &mut e_unused, &mut f_unused, o);
    let sf1_gcode0 = pow2(14, sf1_frac_gcode0, o) as i16;
    let sf1 = mr475_quant_store_results(pred, tmp + 2, sf1_gcode0, sf1_exp_gcode0, o);
    (index as i16, sf0, sf1)
}

// ---------------------------------------------------------------- gainQuant

#[derive(Clone)]
pub struct GainQuant {
    sf0_exp_gcode0: i16,
    sf0_frac_gcode0: i16,
    sf0_exp_target_en: i16,
    sf0_frac_target_en: i16,
    sf0_exp_coeff: [i16; 5],
    sf0_frac_coeff: [i16; 5],
    gain_idx: usize,
    pub gc_pred: GcPredState,
    gc_pred_unq: GcPredState,
    adapt: GainAdapt,
}

pub struct GainOut {
    pub sf0_gain_pit: i16,
    pub sf0_gain_cod: i16,
    pub gain_pit: i16,
    pub gain_cod: i16,
}

impl GainQuant {
    pub fn new() -> Self {
        GainQuant {
            sf0_exp_gcode0: 0,
            sf0_frac_gcode0: 0,
            sf0_exp_target_en: 0,
            sf0_frac_target_en: 0,
            sf0_exp_coeff: [0; 5],
            sf0_frac_coeff: [0; 5],
            gain_idx: 0,
            gc_pred: GcPredState::default(),
            gc_pred_unq: GcPredState::default(),
            adapt: GainAdapt::new(),
        }
    }

    /// Quantises the gains of a subframe. `g` holds the in/out gains (`gain_pit` in, the
    /// quantised gains out); parameters go to `prm[*anap..]`.
    #[allow(clippy::too_many_arguments)]
    pub fn quant(
        &mut self,
        mode: Mode,
        res: &[i16],
        exc: &[i16],
        code: &[i16],
        xn: &[i16],
        xn2: &[i16],
        y1: &[i16],
        y2: &[i16],
        g_coeff: &[i16],
        even_subframe: bool,
        gp_limit: i16,
        g: &mut GainOut,
        prm: &mut [i16],
        anap: &mut usize,
        o: &mut bool,
    ) {
        let mut exp_en = 0i16;
        let mut frac_en = 0i16;
        let mut frac_coeff = [0i16; 5];
        let mut exp_coeff = [0i16; 5];
        let mut cod_gain = (0i16, 0i16);
        if mode == MR475 {
            if even_subframe {
                self.gain_idx = *anap;
                *anap += 1;
                self.gc_pred_unq = self.gc_pred;
                (self.sf0_exp_gcode0, self.sf0_frac_gcode0) = self.gc_pred_unq.pred(mode, code, &mut exp_en, &mut frac_en, o);
                calc_filt_energies(mode, xn, xn2, y1, y2, g_coeff, &mut self.sf0_frac_coeff, &mut self.sf0_exp_coeff, &mut cod_gain, o);
                let (cod_gain_frac, cod_gain_exp) = cod_gain;
                let temp = cod_gain_exp.wrapping_add(1);
                g.gain_cod = shl(cod_gain_frac, temp, o);
                (self.sf0_exp_target_en, self.sf0_frac_target_en) = calc_target_energy(xn, o);
                mr475_update_unq_pred(&mut self.gc_pred_unq, self.sf0_exp_gcode0, self.sf0_frac_gcode0, cod_gain_exp, cod_gain_frac, o);
            } else {
                let (exp_gcode0, frac_gcode0) = self.gc_pred_unq.pred(mode, code, &mut exp_en, &mut frac_en, o);
                calc_filt_energies(mode, xn, xn2, y1, y2, g_coeff, &mut frac_coeff, &mut exp_coeff, &mut cod_gain, o);
                let (exp_en, frac_en) = calc_target_energy(xn, o);
                let (index, sf0, sf1) = mr475_gain_quant(
                    &mut self.gc_pred,
                    self.sf0_exp_gcode0,
                    self.sf0_frac_gcode0,
                    &self.sf0_exp_coeff,
                    &self.sf0_frac_coeff,
                    self.sf0_exp_target_en,
                    self.sf0_frac_target_en,
                    code,
                    exp_gcode0,
                    frac_gcode0,
                    &exp_coeff,
                    &frac_coeff,
                    exp_en,
                    frac_en,
                    gp_limit,
                    o,
                );
                prm[self.gain_idx] = index;
                (g.sf0_gain_pit, g.sf0_gain_cod) = sf0;
                (g.gain_pit, g.gain_cod) = sf1;
            }
        } else {
            let (exp_gcode0, frac_gcode0) = self.gc_pred.pred(mode, code, &mut exp_en, &mut frac_en, o);
            let (qua_ener_mr122, qua_ener);
            if mode == MR122 {
                g.gain_cod = g_code(xn2, y2);
                let (idx, a, b) = q_gain_code(mode, exp_gcode0, frac_gcode0, &mut g.gain_cod, o);
                prm[*anap] = idx;
                *anap += 1;
                qua_ener_mr122 = a;
                qua_ener = b;
            } else {
                calc_filt_energies(mode, xn, xn2, y1, y2, g_coeff, &mut frac_coeff, &mut exp_coeff, &mut cod_gain, o);
                if mode == MR795 {
                    let (cod_gain_frac, cod_gain_exp) = cod_gain;
                    // MR795_gain_quant
                    let mut cand = [0i16; 3];
                    let mut cind = [0i16; 3];
                    let gain_pit_index0 = q_gain_pitch(MR795, gp_limit, &mut g.gain_pit, Some((&mut cand, &mut cind)), o);
                    let _ = gain_pit_index0;
                    let gcode0 = pow2(14, frac_gcode0, o) as i16;
                    let (gp, gpi, gc, mut gci, mut a, mut b) = mr795_gain_code_quant3(exp_gcode0, gcode0, &cand, &cind, &frac_coeff, &exp_coeff, o);
                    g.gain_pit = gp;
                    g.gain_cod = gc;
                    let mut fe = [0i16; 4];
                    let mut ee = [0i16; 4];
                    let ltpg = calc_unfilt_energies(res, exc, code, g.gain_pit, L_SUBFR, &mut fe, &mut ee, o);
                    let alpha = self.adapt.adapt(ltpg, g.gain_cod, o);
                    if fe[0] != 0 && alpha > 0 {
                        fe[3] = frac_en;
                        ee[3] = exp_en;
                        let exp = sub(cod_gain_exp, exp_gcode0, o).wrapping_add(10);
                        let gain_cod_unq = shl(cod_gain_frac, exp, o);
                        let (idx, gc2, a2, b2) = mr795_gain_code_quant_mod(g.gain_pit, exp_gcode0, gcode0, &fe, &ee, alpha, gain_cod_unq, g.gain_cod, o);
                        gci = idx;
                        g.gain_cod = gc2;
                        a = a2;
                        b = b2;
                    }
                    prm[*anap] = gpi;
                    prm[*anap + 1] = gci;
                    *anap += 2;
                    qua_ener_mr122 = a;
                    qua_ener = b;
                } else {
                    let (idx, a, b) = qua_gain(mode, exp_gcode0, frac_gcode0, &frac_coeff, &exp_coeff, gp_limit, &mut g.gain_pit, &mut g.gain_cod, o);
                    prm[*anap] = idx;
                    *anap += 1;
                    qua_ener_mr122 = a;
                    qua_ener = b;
                }
            }
            self.gc_pred.update(qua_ener_mr122, qua_ener);
        }
    }
}
