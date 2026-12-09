//! Encoder DTX: dtx.c.

use super::basic::*;
use super::quant::qisf_ns;
use super::tables::EN_ADJUST;
use super::{parm_serial, M};

const DTX_HIST_SIZE: usize = 8;
const DTX_HIST_SIZE_MIN_ONE: i16 = 7;
const DTX_ELAPSED_FRAMES_THRESH: i16 = 24 + 7 - 1;
pub(crate) const DTX_HANG_CONST: i16 = 7;
const INV_MED_THRESH: i16 = 14564;
const GAIN_THR: i16 = 180;
const RANDOM_INITSEED: i16 = 21845;
pub(crate) const MRDTX: i16 = 9;

#[derive(Clone)]
pub(crate) struct DtxEncState {
    isf_hist: [i16; M * DTX_HIST_SIZE],
    log_en_hist: [i16; DTX_HIST_SIZE],
    hist_ptr: i16,
    log_en_index: i16,
    cng_seed: i16,
    pub(crate) dtx_hangover_count: i16,
    dec_ana_elapsed_count: i16,
    d: [i32; 28],
    sum_d: [i32; DTX_HIST_SIZE],
}

impl DtxEncState {
    pub(crate) fn new(isf_init: &[i16; M]) -> DtxEncState {
        let mut s = DtxEncState {
            isf_hist: [0; M * DTX_HIST_SIZE],
            log_en_hist: [0; DTX_HIST_SIZE],
            hist_ptr: 0,
            log_en_index: 0,
            cng_seed: 0,
            dtx_hangover_count: 0,
            dec_ana_elapsed_count: 0,
            d: [0; 28],
            sum_d: [0; DTX_HIST_SIZE],
        };
        s.reset(isf_init);
        s
    }

    pub(crate) fn reset(&mut self, isf_init: &[i16; M]) {
        self.hist_ptr = 0;
        self.log_en_index = 0;
        for i in 0..DTX_HIST_SIZE {
            self.isf_hist[i * M..(i + 1) * M].copy_from_slice(isf_init);
        }
        self.cng_seed = RANDOM_INITSEED;
        self.log_en_hist = [0; DTX_HIST_SIZE];
        self.dtx_hangover_count = DTX_HANG_CONST;
        self.dec_ana_elapsed_count = 32767;
        self.d = [0; 28];
        // As the reference: sumD[7] is not reset.
        for v in self.sum_d.iter_mut().take(DTX_HIST_SIZE - 1) {
            *v = 0;
        }
    }

    /// Comfort noise parameters and excitation.
    pub(crate) fn enc(&mut self, isf: &mut [i16; M], exc2: &mut [i16], prms: &mut Vec<i16>) {
        let mut log_en: i16 = 0;
        let mut l_isf = [0i32; M];
        for i in 0..DTX_HIST_SIZE {
            log_en = add(log_en, self.log_en_hist[i]);
        }
        let mut isf_order = [0i16; 3];
        self.find_frame_indices(&mut isf_order);
        aver_isf_history(&mut self.isf_hist, &isf_order, &mut l_isf);
        for j in 0..M {
            isf[j] = (l_isf[j] >> 3) as i16;
        }
        log_en >>= 2;
        log_en = add(log_en, 512);
        log_en = mult(log_en, 21504);
        self.log_en_index = shr(log_en, 6).clamp(0, 63);
        let mut indice = [0i16; 5];
        let isf_in = *isf;
        qisf_ns(&isf_in, isf, &mut indice);
        parm_serial(indice[0], 6, prms);
        parm_serial(indice[1], 6, prms);
        parm_serial(indice[2], 6, prms);
        parm_serial(indice[3], 5, prms);
        parm_serial(indice[4], 5, prms);
        parm_serial(self.log_en_index, 6, prms);
        let cn_dith = self.dithering_control();
        parm_serial(cn_dith, 1, prms);

        let mut log_en = shl(self.log_en_index, 15 - 6);
        log_en = mult(log_en, 12483);
        let mut log_en_int_e = log_en >> 10;
        let mut log_en_int_m = log_en & 0x3ff;
        log_en_int_m = shl(log_en_int_m, 5);
        log_en_int_e = add(log_en_int_e, 16 - 1);
        let mut level32 = pow2(log_en_int_e, log_en_int_m);
        let exp0 = norm_l(level32);
        level32 = level32.wrapping_shl(exp0 as u32);
        let exp0 = 15 - exp0;
        let level = extract_h(level32);
        for v in exc2.iter_mut().take(256) {
            *v = random(&mut self.cng_seed) >> 4;
        }
        let mut exp = 0i16;
        let mut ener32 = dot_product12(exc2, exc2, 256, &mut exp);
        isqrt_n(&mut ener32, &mut exp);
        let mut gain = extract_h(ener32);
        gain = mult(level, gain);
        exp = add(exp0, exp);
        exp = exp.wrapping_add(4);
        for v in exc2.iter_mut().take(256) {
            let tmp = mult(*v, gain);
            *v = shl(tmp, exp);
        }
    }

    pub(crate) fn buffer(&mut self, isf_new: &[i16; M], enr: i32, codec_mode: i16) {
        self.hist_ptr = add(self.hist_ptr, 1);
        if self.hist_ptr == DTX_HIST_SIZE as i16 {
            self.hist_ptr = 0;
        }
        let p = self.hist_ptr as usize * M;
        self.isf_hist[p..p + M].copy_from_slice(isf_new);
        let (mut e, mut m) = (0i16, 0i16);
        log2(enr, &mut e, &mut m);
        let mut log_en = shl(e, 7);
        log_en = add(log_en, shr(m, 15 - 7));
        log_en = sub(log_en, add(1024, EN_ADJUST[(codec_mode as usize).min(8)]));
        self.log_en_hist[self.hist_ptr as usize] = log_en;
    }

    pub(crate) fn tx_handler(&mut self, vad_flag: i16, used_mode: &mut i16) {
        self.dec_ana_elapsed_count = add(self.dec_ana_elapsed_count, 1);
        if vad_flag != 0 {
            self.dtx_hangover_count = DTX_HANG_CONST;
        } else if self.dtx_hangover_count == 0 {
            self.dec_ana_elapsed_count = 0;
            *used_mode = MRDTX;
        } else {
            self.dtx_hangover_count = sub(self.dtx_hangover_count, 1);
            if sub(add(self.dec_ana_elapsed_count, self.dtx_hangover_count), DTX_ELAPSED_FRAMES_THRESH) < 0 {
                *used_mode = MRDTX;
            }
        }
    }

    fn find_frame_indices(&mut self, indices: &mut [i16; 3]) {
        let mut tmp = DTX_HIST_SIZE_MIN_ONE;
        let mut j: i16 = -1;
        for i in 0..DTX_HIST_SIZE_MIN_ONE as usize {
            j = add(j, tmp);
            self.sum_d[i] = l_sub(self.sum_d[i], self.d[j as usize]);
            tmp = sub(tmp, 1);
        }
        for i in (1..DTX_HIST_SIZE).rev() {
            self.sum_d[i] = self.sum_d[i - 1];
        }
        self.sum_d[0] = 0;
        let mut tmp: i32 = 0;
        let mut i: i32 = 27;
        while i >= 12 {
            tmp += 1;
            let mut j = tmp;
            while j > 0 {
                self.d[(i - j + 1) as usize] = self.d[(i - j - tmp) as usize];
                j -= 1;
            }
            i -= tmp;
        }
        let hp = self.hist_ptr as usize;
        let mut ptr = self.hist_ptr;
        for i in 1..DTX_HIST_SIZE {
            ptr = sub(ptr, 1);
            if ptr < 0 {
                ptr = DTX_HIST_SIZE_MIN_ONE;
            }
            let mut l: i32 = 0;
            for j in 0..M {
                let t = sub(self.isf_hist[hp * M + j], self.isf_hist[ptr as usize * M + j]);
                l = l_mac(l, t, t);
            }
            self.d[i - 1] = l;
            self.sum_d[0] = l_add(self.sum_d[0], l);
            self.sum_d[i] = l_add(self.sum_d[i], l);
        }
        let mut summax = self.sum_d[0];
        let mut summin = self.sum_d[0];
        indices[0] = 0;
        indices[2] = 0;
        for i in 1..DTX_HIST_SIZE {
            if l_sub(self.sum_d[i], summax) > 0 {
                indices[0] = i as i16;
                summax = self.sum_d[i];
            }
            if l_sub(self.sum_d[i], summin) < 0 {
                indices[2] = i as i16;
                summin = self.sum_d[i];
            }
        }
        let mut summax2nd: i32 = -2147483647;
        indices[1] = -1;
        for i in 0..DTX_HIST_SIZE {
            if l_sub(self.sum_d[i], summax2nd) > 0 && i as i16 != indices[0] {
                indices[1] = i as i16;
                summax2nd = self.sum_d[i];
            }
        }
        for v in indices.iter_mut() {
            *v = sub(self.hist_ptr, *v);
            if *v < 0 {
                *v = add(*v, DTX_HIST_SIZE as i16);
            }
        }
        let tmp = norm_l(summax);
        summax = summax.wrapping_shl(tmp as u32);
        summin = summin.wrapping_shl(tmp as u32);
        let l = l_mult(voround(summax), INV_MED_THRESH);
        if l <= summin {
            indices[0] = -1;
        }
        summax2nd = l_shl(summax2nd, tmp);
        let l = l_mult(voround(summax2nd), INV_MED_THRESH);
        if l <= summin {
            indices[1] = -1;
        }
    }

    fn dithering_control(&self) -> i16 {
        let mut isf_diff: i32 = 0;
        for i in 0..8 {
            isf_diff = l_add(isf_diff, self.sum_d[i]);
        }
        let mut cn_dith = if (isf_diff >> 26) > 0 { 1 } else { 0 };
        let mut mean: i16 = 0;
        for i in 0..DTX_HIST_SIZE {
            mean = add(mean, self.log_en_hist[i]);
        }
        mean >>= 3;
        let mut gain_diff: i16 = 0;
        for i in 0..DTX_HIST_SIZE {
            let tmp = abs_s(sub(self.log_en_hist[i], mean));
            gain_diff = add(gain_diff, tmp);
        }
        if gain_diff > GAIN_THR {
            cn_dith = 1;
        }
        cn_dith
    }
}

fn aver_isf_history(isf_old: &mut [i16; M * DTX_HIST_SIZE], indices: &[i16; 3], isf_aver: &mut [i32; M]) {
    let mut isf_tmp = [0i16; 2 * M];
    let valid = |x: i16| (0..DTX_HIST_SIZE as i16).contains(&x);
    for k in 0..2 {
        if indices[k] + 1 != 0 && valid(indices[k]) && valid(indices[2]) {
            let a = indices[k] as usize * M;
            let b = indices[2] as usize * M;
            for i in 0..M {
                isf_tmp[k * M + i] = isf_old[a + i];
                isf_old[a + i] = isf_old[b + i];
            }
        }
    }
    for j in 0..M {
        let mut l: i32 = 0;
        for i in 0..DTX_HIST_SIZE {
            l = l_add(l, isf_old[i * M + j] as i32);
        }
        isf_aver[j] = l;
    }
    for k in 0..2 {
        if indices[k] + 1 != 0 && valid(indices[k]) && valid(indices[2]) {
            let a = indices[k] as usize * M;
            isf_old[a..a + M].copy_from_slice(&isf_tmp[k * M..k * M + M]);
        }
    }
}
