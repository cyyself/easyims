//! Decoder building blocks: LSF dequantisation, lags, pulse codebooks, gains, error
//! concealment, background noise detection, phase dispersion (opencore `amr_nb/dec`).

use super::super::basic::*;
use super::super::common::*;
use super::super::tables::*;

// ---------------------------------------------------------------- LSF (d_plsf*)

#[derive(Clone, Copy)]
pub struct DPlsfState {
    pub past_r_q: [i16; M],
    pub past_lsf_q: [i16; M],
}

impl DPlsfState {
    pub fn new() -> Self {
        DPlsfState { past_r_q: [0; M], past_lsf_q: MEAN_LSF_5 }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    pub fn init_3(&mut self, index: i16) {
        let i = (index as usize & 7) * M;
        self.past_r_q.copy_from_slice(&PAST_RQ_INIT[i..i + M]);
    }

    pub fn d_plsf_3(&mut self, mode: Mode, bfi: bool, indice: &[i16], lsp1_q: &mut [i16], o: &mut bool) {
        let mut lsf1_r = [0i16; M];
        let mut lsf1_q = [0i16; M];
        if bfi {
            for i in 0..M {
                let temp = mult(self.past_lsf_q[i], 29491, o);
                let index = mult(MEAN_LSF_3[i], 3277, o);
                lsf1_q[i] = add(index, temp, o);
            }
            if mode != MRDTX {
                for i in 0..M {
                    let temp = mult(self.past_r_q[i], PRED_FAC_3[i], o);
                    let temp = add(MEAN_LSF_3[i], temp, o);
                    self.past_r_q[i] = sub(lsf1_q[i], temp, o);
                }
            } else {
                for i in 0..M {
                    let temp = add(MEAN_LSF_3[i], self.past_r_q[i], o);
                    self.past_r_q[i] = sub(lsf1_q[i], temp, o);
                }
            }
        } else {
            let limit2 = (DICO2_SIZE as i32 - 1) * 3;
            let (cb1, cb3, limit1, limit3): (&[i16], &[i16], i32, i32) = if mode == MR475 || mode == MR515 {
                (&DICO1_LSF_3, &MR515_3_LSF, (DICO1_SIZE as i32 - 1) * 3, (MR515_3_SIZE as i32 - 1) * 4)
            } else if mode == MR795 {
                (&MR795_1_LSF, &DICO3_LSF_3, (MR795_1_SIZE as i32 - 1) * 3, (DICO3_SIZE as i32 - 1) * 4)
            } else {
                (&DICO1_LSF_3, &DICO3_LSF_3, (DICO1_SIZE as i32 - 1) * 3, (DICO3_SIZE as i32 - 1) * 4)
            };
            // indices are never negative from the bitstream; clamp at 0 for safety
            let idx = indice[0] as i32;
            let t = (idx * 3).clamp(0, limit1) as usize;
            lsf1_r[0..3].copy_from_slice(&cb1[t..t + 3]);
            let mut idx = indice[1] as i32;
            if mode == MR475 || mode == MR515 {
                idx <<= 1;
            }
            let t = (idx * 3).clamp(0, limit2) as usize;
            lsf1_r[3..6].copy_from_slice(&DICO2_LSF_3[t..t + 3]);
            let t = ((indice[2] as i32) << 2).clamp(0, limit3) as usize;
            lsf1_r[6..10].copy_from_slice(&cb3[t..t + 4]);
            if mode != MRDTX {
                for i in 0..M {
                    let temp = mult(self.past_r_q[i], PRED_FAC_3[i], o);
                    let temp = add(MEAN_LSF_3[i], temp, o);
                    lsf1_q[i] = add(lsf1_r[i], temp, o);
                    self.past_r_q[i] = lsf1_r[i];
                }
            } else {
                for i in 0..M {
                    let temp = add(MEAN_LSF_3[i], self.past_r_q[i], o);
                    lsf1_q[i] = add(lsf1_r[i], temp, o);
                    self.past_r_q[i] = lsf1_r[i];
                }
            }
        }
        reorder_lsf(&mut lsf1_q, LSF_GAP, M);
        self.past_lsf_q = lsf1_q;
        lsf_lsp(&lsf1_q, lsp1_q, M);
    }

    pub fn d_plsf_5(&mut self, bfi: bool, indice: &[i16], lsp1_q: &mut [i16], lsp2_q: &mut [i16], o: &mut bool) {
        let mut lsf1_r = [0i16; M];
        let mut lsf2_r = [0i16; M];
        let mut lsf1_q = [0i16; M];
        let mut lsf2_q = [0i16; M];
        if bfi {
            for i in 0..M {
                let temp = ((self.past_lsf_q[i] as i32 * 31128) >> 15) as i16;
                let sign = ((MEAN_LSF_5[i] as i32 * 1639) >> 15) as i16;
                lsf1_q[i] = add(sign, temp, o);
                lsf2_q[i] = lsf1_q[i];
                let temp = ((self.past_r_q[i] as i32 * LSP_PRED_FAC_MR122) >> 15) as i16;
                let temp = add(MEAN_LSF_5[i], temp, o);
                self.past_r_q[i] = sub(lsf2_q[i], temp, o);
            }
        } else {
            // the indices have exactly the bits of their tables; mask for safety
            let get = |tab: &[i16], idx: i16, o: &mut bool| -> [i16; 4] {
                let t = (shl(idx, 2, o) as usize).min(tab.len() - 4);
                [tab[t], tab[t + 1], tab[t + 2], tab[t + 3]]
            };
            let mut put = |k: usize, d: [i16; 4]| {
                lsf1_r[k] = d[0];
                lsf1_r[k + 1] = d[1];
                lsf2_r[k] = d[2];
                lsf2_r[k + 1] = d[3];
            };
            put(0, get(&DICO1_LSF_5, indice[0], o));
            put(2, get(&DICO2_LSF_5, indice[1], o));
            let sign = indice[2] & 1;
            let i = indice[2] >> 1;
            let mut d = get(&DICO3_LSF_5, i, o);
            if sign != 0 {
                for v in d.iter_mut() {
                    *v = negate(*v);
                }
            }
            put(4, d);
            put(6, get(&DICO4_LSF_5, indice[3], o));
            put(8, get(&DICO5_LSF_5, indice[4], o));
            for i in 0..M {
                let temp = mult(self.past_r_q[i], LSP_PRED_FAC_MR122 as i16, o);
                let temp = add(MEAN_LSF_5[i], temp, o);
                lsf1_q[i] = add(lsf1_r[i], temp, o);
                lsf2_q[i] = add(lsf2_r[i], temp, o);
                self.past_r_q[i] = lsf2_r[i];
            }
        }
        reorder_lsf(&mut lsf1_q, LSF_GAP, M);
        reorder_lsf(&mut lsf2_q, LSF_GAP, M);
        self.past_lsf_q = lsf2_q;
        lsf_lsp(&lsf1_q, lsp1_q, M);
        lsf_lsp(&lsf2_q, lsp2_q, M);
    }
}

pub fn int_lsf(lsf_old: &[i16], lsf_new: &[i16], i_subfr: usize, lsf_out: &mut [i16], o: &mut bool) {
    for i in 0..M {
        match i_subfr {
            0 => {
                let t1 = lsf_old[i] >> 2;
                let t2 = lsf_new[i] >> 2;
                lsf_out[i] = add(lsf_old[i].wrapping_sub(t1), t2, o);
            }
            40 => lsf_out[i] = (lsf_old[i] >> 1).wrapping_add(lsf_new[i] >> 1),
            80 => {
                let t1 = lsf_old[i] >> 2;
                let t2 = lsf_new[i] >> 2;
                lsf_out[i] = add(t1, lsf_new[i].wrapping_sub(t2), o);
            }
            _ => lsf_out[i] = lsf_new[i],
        }
    }
}

pub fn lsp_avg(mean: &mut [i16; M], lsp: &[i16], o: &mut bool) {
    for i in 0..M {
        let mut t = (mean[i] as i32) << 16;
        t = l_msu(t, 5243, mean[i], o);
        t = l_mac(t, 5243, lsp[i], o);
        mean[i] = pv_round(t, o);
    }
}

// ---------------------------------------------------------------- lags

/// Returns (T0, T0_frac).
#[allow(clippy::too_many_arguments)]
pub fn dec_lag3(index: i16, t0_min: i16, t0_max: i16, i_subfr: usize, t0_prev: i16, flag4: bool, o: &mut bool) -> (i16, i16) {
    let index = index as i32;
    let (t0_min, t0_max) = (t0_min as i32, t0_max as i32);
    let (t0, frac);
    if i_subfr == 0 {
        if index < 197 {
            let tmp = mult((index + 2) as i16, 10923, o) as i32;
            let i = tmp + 19;
            t0 = i;
            let i3 = i * 3;
            frac = index - i3 + 58;
        } else {
            t0 = index - 112;
            frac = 0;
        }
    } else if !flag4 {
        let mut i = ((index + 2) * 10923) >> 15;
        i -= 1;
        t0 = i + t0_min;
        let i3 = i * 3;
        frac = (index - 2) - i3;
    } else {
        let mut tmp_lag = t0_prev as i32;
        if sub(t0_prev, t0_min as i16, o) > 5 {
            tmp_lag = t0_min + 5;
        }
        if t0_max - tmp_lag > 4 {
            tmp_lag = t0_max - 4;
        }
        if index < 4 {
            t0 = tmp_lag - 5 + index;
            frac = 0;
        } else if index < 12 {
            let mut i = ((index - 5) * 10923) >> 15;
            i -= 1;
            t0 = i + tmp_lag;
            frac = (index - 9) - i * 3;
        } else {
            t0 = index - 12 + tmp_lag + 1;
            frac = 0;
        }
    }
    (t0 as i16, frac as i16)
}

/// `t0` is the previous subframe's lag for subframes 2 and 4. Returns (T0, T0_frac).
pub fn dec_lag6(index: i16, pit_min: i16, pit_max: i16, i_subfr: usize, t0: i16) -> (i16, i16) {
    let index = index as i32;
    if i_subfr == 0 {
        if index < 463 {
            let mut i = ((index + 5) * 5462) >> 15;
            i += 17;
            let t = i;
            frac_ret(t, index - t * 6 + 105)
        } else {
            frac_ret(index - 368, 0)
        }
    } else {
        let mut t0_min = t0 as i32 - 5;
        if t0_min < pit_min as i32 {
            t0_min = pit_min as i32;
        }
        let mut t0_max = t0_min + 9;
        if t0_max > pit_max as i32 {
            t0_max = pit_max as i32;
            t0_min = t0_max - 9;
        }
        let _ = t0_max;
        let mut i = ((index + 5) * 5462) >> 15;
        i -= 1;
        let t = i + t0_min;
        let i6 = i * 6;
        frac_ret(t, (index - 3) - i6)
    }
}

fn frac_ret(t0: i32, frac: i32) -> (i16, i16) {
    (t0 as i16, frac as i16)
}

// ---------------------------------------------------------------- algebraic codebooks

fn put_signs(cod: &mut [i16], pos: &[usize], mut sign: i16) {
    for &p in pos {
        let i = (sign & 1) as i32;
        cod[p] = (i * 16383 - 8192) as i16;
        sign >>= 1;
    }
}

pub fn decode_2i40_9bits(sub_nr: usize, sign: i16, index: i16, cod: &mut [i16]) {
    let j = ((index & 64) >> 3) as usize;
    let k = sub_nr * 2 + j;
    let i0 = (index & 7) as usize;
    let p0 = i0 * 5 + START_POS[k] as usize;
    let i1 = ((index >> 3) & 7) as usize;
    let p1 = i1 * 5 + START_POS[k + 1] as usize;
    cod[..L_SUBFR].fill(0);
    put_signs(cod, &[p0, p1], sign);
}

pub fn decode_2i40_11bits(sign: i16, index: i16, cod: &mut [i16]) {
    let mut index = index;
    let j = (index & 1) as usize;
    index >>= 1;
    let i = (index & 7) as usize;
    let p0 = i * 5 + j * 2 + 1;
    index >>= 3;
    let j = (index & 3) as usize;
    index >>= 2;
    let i = (index & 7) as usize;
    let p1 = if j == 3 { i * 5 + 4 } else { i * 5 + j };
    cod[..L_SUBFR].fill(0);
    put_signs(cod, &[p0, p1], sign);
}

pub fn decode_3i40_14bits(sign: i16, index: i16, cod: &mut [i16]) {
    let mut index = index;
    let i = (index & 7) as usize;
    let p0 = i * 5;
    index >>= 3;
    let j = (index & 1) as usize;
    index >>= 1;
    let i = (index & 7) as usize;
    let p1 = i * 5 + j * 2 + 1;
    index >>= 3;
    let j = (index & 1) as usize;
    index >>= 1;
    let i = (index & 7) as usize;
    let p2 = i * 5 + j * 2 + 2;
    cod[..L_SUBFR].fill(0);
    put_signs(cod, &[p0, p1, p2], sign);
}

pub fn decode_4i40_17bits(sign: i16, index: i16, cod: &mut [i16]) {
    let mut index = index;
    let p0 = DGRAY[(index & 7) as usize] as usize * 5;
    index >>= 3;
    let p1 = DGRAY[(index & 7) as usize] as usize * 5 + 1;
    index >>= 3;
    let p2 = DGRAY[(index & 7) as usize] as usize * 5 + 2;
    index >>= 3;
    let j = (index & 1) as usize;
    index >>= 1;
    let p3 = DGRAY[(index & 7) as usize] as usize * 5 + 3 + j;
    cod[..L_SUBFR].fill(0);
    put_signs(cod, &[p0, p1, p2, p3], sign);
}

fn decompress10(msbs: i16, lsbs: i16, i1: usize, i2: usize, i3: usize, pos: &mut [i16; 8], o: &mut bool) {
    let msbs = msbs.min(124);
    let ia = mult(msbs, 1311, o);
    let t = l_mult(ia, 25, o);
    let ia = (msbs as i32 - (t >> 1)) as i16;
    let ib = mult(ia, 6554, o);
    let t = l_mult(ib, 5, o);
    let ib = ia.wrapping_sub((t >> 1) as i16);
    let ib = shl(ib, 1, o);
    let ic = lsbs - ((lsbs >> 2) << 2);
    pos[i1] = ib.wrapping_add(ic & 1);
    let ib = mult(ia, 6554, o);
    let ib = shl(ib, 1, o);
    pos[i2] = ib.wrapping_add(ic >> 1);
    let ib = lsbs >> 2;
    let ic = mult(msbs, 1311, o);
    let ic = shl(ic, 1, o);
    pos[i3] = add(ib, ic, o);
}

pub fn dec_8i40_31bits(index: &[i16], cod: &mut [i16], o: &mut bool) {
    cod[..L_SUBFR].fill(0);
    let mut signs = [0i16; 4];
    let mut pos = [0i16; 8];
    signs.copy_from_slice(&index[..4]);
    decompress10(index[4] >> 3, index[4] & 7, 0, 4, 1, &mut pos, o);
    decompress10(index[5] >> 3, index[5] & 7, 2, 6, 5, &mut pos, o);
    let msbs = index[6] >> 2;
    let lsbs = index[6] & 3;
    let t = l_mult(msbs, 25, o);
    let mut ia = l_shr(t, 1, o) as i16;
    ia = ia.wrapping_add(12);
    let msbs0_24 = ia >> 5;
    let ia = mult(msbs0_24, 6554, o) & 1;
    let ib = mult(msbs0_24, 6554, o);
    let t = l_mult(ib, 5, o);
    let mut ib = msbs0_24.wrapping_sub((t >> 1) as i16);
    if ia == 1 {
        ib = 4i16.wrapping_sub(ib);
    }
    let ib = shl(ib, 1, o);
    pos[3] = add(ib, lsbs & 1, o);
    let ia = mult(msbs0_24, 6554, o);
    let ia = shl(ia, 1, o);
    pos[7] = ia.wrapping_add(lsbs >> 1);
    for j in 0..4 {
        let pos1 = ((pos[j] as i32) << 2) + j as i32;
        let mut sign: i16 = if signs[j] == 0 { 8191 } else { -8191 };
        // positions are in range for any 10/10/7-bit index; checked for safety
        if (0..L_SUBFR as i32).contains(&pos1) {
            cod[pos1 as usize] = sign;
        }
        let pos2 = ((pos[j + 4] as i32) << 2) + j as i32;
        if pos2 < pos1 {
            sign = negate(sign);
        }
        if (0..L_SUBFR as i32).contains(&pos2) {
            cod[pos2 as usize] = cod[pos2 as usize].wrapping_add(sign);
        }
    }
}

pub fn dec_10i40_35bits(index: &[i16], cod: &mut [i16]) {
    cod[..L_SUBFR].fill(0);
    for j in 0..5 {
        let tmp = index[j];
        let pos1 = DGRAY[(tmp & 7) as usize] as usize * 5 + j;
        let mut sign: i16 = if (tmp >> 3) & 1 == 0 { 4096 } else { -4096 };
        cod[pos1] = sign;
        let pos2 = DGRAY[(index[j + 5] & 7) as usize] as usize * 5 + j;
        if pos2 < pos1 {
            sign = negate(sign);
        }
        cod[pos2] = cod[pos2].wrapping_add(sign);
    }
}

// ---------------------------------------------------------------- gains

/// Returns (gain_pit, gain_cod).
pub fn dec_gain(pred: &mut GcPredState, mode: Mode, index: i16, code: &[i16], even_subfr: bool, o: &mut bool) -> (i16, i16) {
    let mut index = shl(index, 2, o) as i32;
    let gain_pit;
    let g_code;
    let qua_ener_mr122;
    let qua_ener;
    if mode == MR102 || mode == MR74 || mode == MR67 {
        let p = (index.max(0) as usize).min(TABLE_GAIN_HIGHRATES.len() - 4);
        gain_pit = TABLE_GAIN_HIGHRATES[p];
        g_code = TABLE_GAIN_HIGHRATES[p + 1];
        qua_ener_mr122 = TABLE_GAIN_HIGHRATES[p + 2];
        qua_ener = TABLE_GAIN_HIGHRATES[p + 3];
    } else if mode == MR475 {
        index += ((1 ^ even_subfr as i32) << 1) as i32;
        if index > 256 * 4 - 2 {
            index = 256 * 4 - 2;
        }
        let p = index.max(0) as usize;
        gain_pit = TABLE_GAIN_MR475[p];
        g_code = TABLE_GAIN_MR475[p + 1];
        let (exp, frac) = log2(g_code as i32);
        let exp = exp - 12;
        let t1 = shr_r(frac, 5, o);
        let t2 = shl(exp, 10, o);
        qua_ener_mr122 = add(t1, t2, o);
        let l = mpy_32_16(exp, frac, 24660, o);
        let l = l_shl(l, 13, o);
        qua_ener = pv_round(l, o);
    } else {
        let p = (index.max(0) as usize).min(TABLE_GAIN_LOWRATES.len() - 4);
        gain_pit = TABLE_GAIN_LOWRATES[p];
        g_code = TABLE_GAIN_LOWRATES[p + 1];
        qua_ener_mr122 = TABLE_GAIN_LOWRATES[p + 2];
        qua_ener = TABLE_GAIN_LOWRATES[p + 3];
    }
    let (mut e, mut f) = (0, 0);
    let (exp, frac) = pred.pred(mode, code, &mut e, &mut f, o);
    let gcode0 = pow2(14, frac, o) as i16;
    let l = l_mult(g_code, gcode0, o);
    let l = l_shr(l, 10i16.wrapping_sub(exp), o);
    let gain_cod = (l >> 16) as i16;
    pred.update(qua_ener_mr122, qua_ener);
    (gain_pit, gain_cod)
}

pub fn d_gain_code(pred: &mut GcPredState, mode: Mode, index: i16, code: &[i16], o: &mut bool) -> i16 {
    let (mut e, mut f) = (0, 0);
    let (exp, frac) = pred.pred(mode, code, &mut e, &mut f, o);
    let index = (index & 31) as usize;
    let p = index * 3;
    let gain_code;
    if mode == MR122 {
        let gcode0 = pow2(exp, frac, o) as i16;
        let gcode0 = shl(gcode0, 4, o);
        gain_code = shl(mult(gcode0, QUA_GAIN_CODE[p], o), 1, o);
    } else {
        let gcode0 = pow2(14, frac, o) as i16;
        let l = l_mult(QUA_GAIN_CODE[p], gcode0, o);
        let l = l_shr(l, sub(9, exp, o), o);
        gain_code = (l >> 16) as i16;
    }
    pred.update(QUA_GAIN_CODE[p + 1], QUA_GAIN_CODE[p + 2]);
    gain_code
}

pub fn d_gain_pitch(mode: Mode, index: i16) -> i16 {
    let mut g = QUA_GAIN_PITCH[(index & 15) as usize];
    if mode == MR122 {
        g &= -4i16; // 0xFFFC
    }
    g
}

#[derive(Clone, Copy)]
pub struct EcGainPitch {
    pbuf: [i16; 5],
    past_gain_pit: i16,
    prev_gp: i16,
}

impl EcGainPitch {
    pub fn new() -> Self {
        EcGainPitch { pbuf: [1640; 5], past_gain_pit: 0, prev_gp: 16384 }
    }

    pub fn conceal(&self, state: i16, o: &mut bool) -> i16 {
        const PDOWN: [i16; 7] = [32767, 32112, 32112, 26214, 9830, 6553, 6553];
        let mut tmp = gmed_n(&self.pbuf, 5);
        if sub(tmp, self.past_gain_pit, o) > 0 {
            tmp = self.past_gain_pit;
        }
        mult(tmp, PDOWN[state.clamp(0, 6) as usize], o)
    }

    pub fn update(&mut self, bfi: bool, prev_bf: bool, gain_pitch: &mut i16, o: &mut bool) {
        if !bfi {
            if prev_bf && sub(*gain_pitch, self.prev_gp, o) > 0 {
                *gain_pitch = self.prev_gp;
            }
            self.prev_gp = *gain_pitch;
        }
        self.past_gain_pit = *gain_pitch;
        if sub(self.past_gain_pit, 16384, o) > 0 {
            self.past_gain_pit = 16384;
        }
        self.pbuf.copy_within(1..5, 0);
        self.pbuf[4] = self.past_gain_pit;
    }
}

#[derive(Clone, Copy)]
pub struct EcGainCode {
    gbuf: [i16; 5],
    past_gain_code: i16,
    prev_gc: i16,
}

impl EcGainCode {
    pub fn new() -> Self {
        EcGainCode { gbuf: [1; 5], past_gain_code: 0, prev_gc: 1 }
    }

    pub fn conceal(&self, pred: &mut GcPredState, state: i16, o: &mut bool) -> i16 {
        const CDOWN: [i16; 7] = [32767, 32112, 32112, 32112, 32112, 32112, 22937];
        let mut tmp = gmed_n(&self.gbuf, 5);
        if sub(tmp, self.past_gain_code, o) > 0 {
            tmp = self.past_gain_code;
        }
        let g = mult(tmp, CDOWN[state.clamp(0, 6) as usize], o);
        let (a, b) = pred.average_limited(o);
        pred.update(a, b);
        g
    }

    pub fn update(&mut self, bfi: bool, prev_bf: bool, gain_code: &mut i16, o: &mut bool) {
        if !bfi {
            if prev_bf && sub(*gain_code, self.prev_gc, o) > 0 {
                *gain_code = self.prev_gc;
            }
            self.prev_gc = *gain_code;
        }
        self.past_gain_code = *gain_code;
        self.gbuf.copy_within(1..5, 0);
        self.gbuf[4] = *gain_code;
    }
}

// ---------------------------------------------------------------- codebook gain averaging

const L_CBGAINHIST: usize = 7;

#[derive(Clone, Copy, Default)]
pub struct CbGainAverage {
    hist: [i16; L_CBGAINHIST],
    pub hang_var: i16,
    pub hang_count: i16,
}

impl CbGainAverage {
    #[allow(clippy::too_many_arguments)]
    pub fn average(
        &mut self,
        mode: Mode,
        gain_code: i16,
        lsp: &[i16],
        lsp_aver: &[i16],
        bfi: bool,
        prev_bf: bool,
        pdfi: bool,
        prev_pdf: bool,
        in_bg_noise: bool,
        voiced_hangover: i16,
        o: &mut bool,
    ) -> i16 {
        let mut mix = gain_code;
        self.hist.copy_within(1..L_CBGAINHIST, 0);
        self.hist[L_CBGAINHIST - 1] = gain_code;
        let mut diff: i16 = 0;
        for i in 0..M {
            let tmp1 = abs_s(sub(lsp_aver[i], lsp[i], o));
            let shift1 = norm_s(tmp1) - 1;
            let tmp1 = shl(tmp1, shift1, o);
            let shift2 = norm_s(lsp_aver[i]);
            let tmp2 = shl(lsp_aver[i], shift2, o);
            let mut t = div_s(tmp1, tmp2);
            let shift = 2 + shift1 - shift2;
            if shift >= 0 {
                t = shr(t, shift, o);
            } else {
                t = shl(t, negate(shift), o);
            }
            diff = add(diff, t, o);
        }
        if diff > 5325 {
            self.hang_var = self.hang_var.wrapping_add(1);
        } else {
            self.hang_var = 0;
        }
        if self.hang_var > 10 {
            self.hang_count = 0;
        }
        if mode <= MR67 || mode == MR102 {
            let lowrate = mode == MR475 || mode == MR515 || mode == MR59;
            let tmp_diff = if ((pdfi && prev_pdf) || bfi || prev_bf) && voiced_hangover > 1 && in_bg_noise && lowrate {
                diff.wrapping_sub(4506)
            } else {
                diff.wrapping_sub(3277)
            };
            let tmp1 = tmp_diff.max(0);
            let mut bg_mix = if 2048 < tmp1 { 8192 } else { shl(tmp1, 2, o) };
            if self.hang_count < 40 || diff > 5325 {
                bg_mix = 8192;
            }
            let mut s = l_mult(6554, self.hist[2], o);
            for i in 3..L_CBGAINHIST {
                s = l_mac(s, 6554, self.hist[i], o);
            }
            let mut mean = pv_round(s, o);
            if (bfi || prev_bf) && in_bg_noise && lowrate {
                let mut s = l_mult(4681, self.hist[0], o);
                for i in 1..L_CBGAINHIST {
                    s = l_mac(s, 4681, self.hist[i], o);
                }
                mean = pv_round(s, o);
            }
            let mut s = l_mult(bg_mix, mix, o);
            s = l_mac(s, 8192, mean, o);
            s = l_msu(s, bg_mix, mean, o);
            mix = pv_round(l_shl(s, 2, o), o);
        }
        self.hang_count = self.hang_count.wrapping_add(1);
        mix
    }
}

// ---------------------------------------------------------------- background noise detection

const L_ENERGYHIST: usize = 60;

#[derive(Clone, Copy)]
pub struct BgnScd {
    hist: [i16; L_ENERGYHIST],
    bg_hangover: i16,
}

impl BgnScd {
    pub fn new() -> Self {
        BgnScd { hist: [0; L_ENERGYHIST], bg_hangover: 0 }
    }

    pub fn detect(&mut self, ltp_gain_hist: &[i16; 9], speech: &[i16], voiced_hangover: &mut i16, o: &mut bool) -> bool {
        let mut s: i32 = 0;
        for i in (0..L_FRAME).rev() {
            let mut t = speech[i] as i32 * speech[i] as i32;
            if t != 0x4000_0000 {
                t <<= 1;
            } else {
                t = MAX_32;
            }
            s = l_add(s, t, o);
        }
        let curr = if s > 0x1fff_ffff { MAX_16 } else { (s >> 14) as i16 };
        let mut emin = 32767;
        for &e in self.hist.iter() {
            if e < emin {
                emin = e;
            }
        }
        let t = (emin as i32) << 4;
        let noise_floor = if t != t as i16 as i32 {
            if t > 0 {
                MAX_16
            } else {
                MIN_16
            }
        } else {
            t as i16
        };
        let mut max_e = self.hist[0];
        for i in (1..=L_ENERGYHIST - 5).rev() {
            if max_e < self.hist[i] {
                max_e = self.hist[i];
            }
        }
        let mut max_last = self.hist[2 * L_ENERGYHIST / 3];
        for i in 2 * L_ENERGYHIST / 3 + 1..L_ENERGYHIST {
            if max_last < self.hist[i] {
                max_last = self.hist[i];
            }
        }
        if max_e > 20 && curr < 17578 && curr > 20 && (curr < noise_floor || max_last < 1953) {
            if self.bg_hangover + 1 > 30 {
                self.bg_hangover = 30;
            } else {
                self.bg_hangover += 1;
            }
        } else {
            self.bg_hangover = 0;
        }
        let inbg = self.bg_hangover > 1;
        self.hist.copy_within(1..L_ENERGYHIST, 0);
        self.hist[L_ENERGYHIST - 1] = curr;
        let ltp_limit = if self.bg_hangover > 15 {
            16383
        } else if self.bg_hangover > 8 {
            15565
        } else {
            13926
        };
        let mut prev_voiced = gmed_n(&ltp_gain_hist[4..], 5) > ltp_limit;
        if self.bg_hangover > 20 {
            prev_voiced = gmed_n(ltp_gain_hist, 9) > ltp_limit;
        }
        if prev_voiced {
            *voiced_hangover = 0;
        } else {
            let t = voiced_hangover.wrapping_add(1);
            *voiced_hangover = if t > 10 { 10 } else { t };
        }
        inbg
    }
}

// ---------------------------------------------------------------- excitation control

pub fn ex_ctrl(exc: &mut [i16], exc_energy: i16, hist: &[i16; 9], voiced_hangover: i16, prev_bfi: bool, careful: bool, o: &mut bool) {
    let mut avg = gmed_n(hist, 9);
    let mut prev = ((hist[7] as i32 + hist[8] as i32) >> 1) as i16;
    if hist[8] < prev {
        prev = hist[8];
    }
    if exc_energy < avg && exc_energy > 5 {
        let mut test = shl(prev, 2, o);
        if voiced_hangover < 7 || prev_bfi {
            test = sub(test, prev, o);
        }
        if avg > test {
            avg = test;
        }
        let exp = norm_s(exc_energy);
        let e = shl(exc_energy, exp, o);
        let e = div_s(16383, e);
        let mut t0 = l_mult(avg, e, o);
        t0 = l_shr(t0, sub(20, exp, o), o);
        if t0 > 32767 {
            t0 = 32767;
        }
        let mut scale = t0 as i16;
        if careful && scale > 3072 {
            scale = 3072;
        }
        for x in exc.iter_mut().take(L_SUBFR) {
            let t = l_mult(scale, *x, o);
            *x = l_shr(t, 11, o) as i16;
        }
    }
}

// ---------------------------------------------------------------- phase dispersion

#[derive(Clone, Copy, Default)]
pub struct PhDisp {
    gain_mem: [i16; 5],
    prev_state: i16,
    prev_cb_gain: i16,
    pub lock_full: bool,
    onset: i16,
}

impl PhDisp {
    #[allow(clippy::too_many_arguments)]
    pub fn disp(&mut self, mode: Mode, x: &mut [i16], cb_gain: i16, ltp_gain: i16, inno: &mut [i16], pitch_fac: i16, tmp_shift: i16, o: &mut bool) {
        self.gain_mem.copy_within(0..4, 1);
        self.gain_mem[0] = ltp_gain;
        let mut imp_nr: i16 = if ltp_gain < 14746 {
            if ltp_gain > 9830 {
                1
            } else {
                0
            }
        } else {
            2
        };
        let mut l = (self.prev_cb_gain as i32 * 16384) << 1;
        if l > 0x1fff_ffff {
            *o = true;
            l = MAX_32;
        } else if l < -536_870_912 {
            *o = true;
            l = MIN_32;
        } else {
            l <<= 2;
        }
        let tmp1 = pv_round(l, o);
        if cb_gain > tmp1 {
            self.onset = 2;
        } else if self.onset > 0 {
            self.onset -= 1;
        }
        if self.onset == 0 {
            let i1 = self.gain_mem.iter().filter(|&&g| g < 9830).count();
            if i1 > 2 {
                imp_nr = 0;
            }
        }
        if imp_nr as i32 > self.prev_state as i32 + 1 && self.onset == 0 {
            imp_nr -= 1;
        }
        if imp_nr < 2 && self.onset > 0 {
            imp_nr += 1;
        }
        if cb_gain < 10 {
            imp_nr = 2;
        }
        if self.lock_full {
            imp_nr = 0;
        }
        self.prev_state = imp_nr;
        self.prev_cb_gain = cb_gain;
        if mode != MR122 && mode != MR102 && mode != MR74 && imp_nr < 2 {
            let mut sav = [0i16; L_SUBFR];
            let mut poss = [0usize; L_SUBFR];
            let mut nze = 0;
            for i in 0..L_SUBFR {
                if inno[i] != 0 {
                    poss[nze] = i;
                    nze += 1;
                }
                sav[i] = inno[i];
                inno[i] = 0;
            }
            let imp: &[i16; 40] = if mode == MR795 {
                if imp_nr == 0 {
                    &PH_IMP_LOW_MR795
                } else {
                    &PH_IMP_MID_MR795
                }
            } else if imp_nr == 0 {
                &PH_IMP_LOW
            } else {
                &PH_IMP_MID
            };
            for &ppos in &poss[..nze] {
                let c = sav[ppos] as i32;
                for k in 0..L_SUBFR {
                    let i = (ppos + k) % L_SUBFR;
                    let t = ((c * imp[k] as i32) >> 15) as i16;
                    inno[i] = add(inno[i], t, o);
                }
            }
        }
        for i in 0..L_SUBFR {
            let mut l = l_mult(x[i], pitch_fac, o);
            let l2 = (inno[i] as i32 * cb_gain as i32) << 1;
            l = l_add(l, l2, o);
            l = l_shl(l, tmp_shift, o);
            x[i] = pv_round(l, o);
        }
    }
}
