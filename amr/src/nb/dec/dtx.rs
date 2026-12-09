//! Decoder side of DTX: comfort noise generation (opencore `dtx_dec`, `b_cn_cod`, `a_refl`).

use super::super::basic::*;
use super::super::common::*;
use super::super::tables::*;
use super::parts::{CbGainAverage, DPlsfState};

pub const DTX_HIST_SIZE: usize = 8;
const DTX_MAX_EMPTY_THRESH: i16 = 50;
const DTX_ELAPSED_FRAMES_THRESH: i16 = 24 + 7 - 1;
const DTX_HANG_CONST: i16 = 7;
const PN_INITIAL_SEED: i32 = 0x7081_6958;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DtxState {
    Speech,
    Dtx,
    DtxMute,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RxType {
    SpeechGood,
    SidFirst,
    SidUpdate,
    NoData,
}

static LSF_HIST_MEAN_SCALE: [i16; M] = [20000, 20000, 20000, 20000, 20000, 18000, 16384, 8192, 0, 0];
static DTX_LOG_EN_ADJUST: [i16; 9] = [-1023, -878, -732, -586, -440, -294, -148, 0, 0];
const LSP_INIT: [i16; M] = [30000, 26000, 21000, 15000, 8000, 0, -8000, -15000, -21000, -26000];

pub fn pseudonoise(reg: &mut i32, no_bits: i16) -> i16 {
    let mut noise_bits: i16 = 0;
    for _ in 0..no_bits {
        let mut sn = (*reg & 1) as i16;
        if *reg & 0x1000_0000 != 0 {
            sn ^= 1;
        }
        noise_bits <<= 1;
        noise_bits |= (*reg & 1) as i16;
        *reg >>= 1;
        if sn & 1 != 0 {
            *reg |= 0x4000_0000;
        }
    }
    noise_bits
}

pub fn build_cn_code(seed: &mut i32, cod: &mut [i16], o: &mut bool) {
    cod[..L_SUBFR].fill(0);
    for k in 0..10i16 {
        let i = pseudonoise(seed, 2);
        let temp = l_mult(i, 10, o) as i16;
        let i = add(temp >> 1, k, o);
        let j = pseudonoise(seed, 1);
        cod[i as usize] = if j > 0 { 4096 } else { -4096 };
    }
}

pub fn build_cn_param(seed: &mut i16, n_param: usize, sizes: &[i16], parm: &mut [i16], o: &mut bool) {
    let t = l_mult(*seed, 31821, o) >> 1;
    *seed = l_add(t, 13849, o) as i16;
    let base = (*seed & 0x7f) as usize;
    for i in 0..n_param {
        let mask = !((0xffffi32 << sizes[i]) as i16);
        parm[i] = WINDOW_200_40[base + i] & mask;
    }
}

pub fn a_refl(a: &[i16], refl: &mut [i16; M], o: &mut bool) {
    let mut a_state = [0i16; M];
    // bState is uninitialised in C; only read after an (invalid-filter) early break
    let mut b_state = [0i16; M];
    a_state.copy_from_slice(&a[..M]);
    for i in (0..M).rev() {
        if abs_s(a_state[i]) >= 4096 {
            refl.fill(0);
            break;
        }
        refl[i] = shl(a_state[i], 3, o);
        let t = l_mult(refl[i], refl[i], o);
        let mut acc = l_sub(MAX_32, t, o);
        let norm_shift = norm_l(acc);
        let scale = 15 - norm_shift;
        acc = l_shl(acc, norm_shift, o);
        let norm_prod = pv_round(acc, o);
        let mlt = div_s(16384, norm_prod);
        for j in 0..i {
            let mut acc = (a_state[j] as i32) << 16;
            acc = l_msu(acc, refl[i], a_state[i - j - 1], o);
            let temp = pv_round(acc, o);
            let t = l_mult(mlt, temp, o);
            let t = l_shr_r(t, scale, o);
            if l_abs(t) > 32767 {
                refl.fill(0);
                break;
            }
            b_state[j] = t as i16;
        }
        a_state[..i].copy_from_slice(&b_state[..i]);
    }
}

#[derive(Clone)]
pub struct DtxDec {
    pub since_last_sid: i16,
    true_sid_period_inv: i16,
    log_en: i16,
    old_log_en: i16,
    l_pn_seed_rx: i32,
    lsp: [i16; M],
    lsp_old: [i16; M],
    lsf_hist: [i16; M * DTX_HIST_SIZE],
    lsf_hist_ptr: usize,
    lsf_hist_mean: [i16; M * DTX_HIST_SIZE],
    log_pg_mean: i16,
    log_en_hist: [i16; DTX_HIST_SIZE],
    log_en_hist_ptr: usize,
    log_en_adjust: i16,
    dtx_hangover_count: i16,
    dec_ana_elapsed_count: i16,
    sid_frame: bool,
    valid_data: bool,
    dtx_hangover_added: bool,
    pub global_state: DtxState,
    data_updated: bool,
}

impl DtxDec {
    pub fn new() -> Self {
        let first = [1384, 2077, 3420, 5108, 6742, 8122, 9863, 11092, 12714, 13701];
        let mut lsf_hist = [0i16; M * DTX_HIST_SIZE];
        for i in 0..DTX_HIST_SIZE {
            lsf_hist[i * M..i * M + M].copy_from_slice(&first);
        }
        DtxDec {
            since_last_sid: 0,
            true_sid_period_inv: 1 << 13,
            log_en: 3500,
            old_log_en: 3500,
            l_pn_seed_rx: PN_INITIAL_SEED,
            lsp: LSP_INIT,
            lsp_old: LSP_INIT,
            lsf_hist,
            lsf_hist_ptr: 0,
            lsf_hist_mean: [0; M * DTX_HIST_SIZE],
            log_pg_mean: 0,
            log_en_hist: [3500; DTX_HIST_SIZE],
            log_en_hist_ptr: 0,
            log_en_adjust: 0,
            dtx_hangover_count: DTX_HANG_CONST,
            dec_ana_elapsed_count: 32767,
            sid_frame: false,
            valid_data: false,
            dtx_hangover_added: false,
            global_state: DtxState::Dtx,
            data_updated: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn dtx_dec(
        &mut self,
        mem_syn: &mut [i16; M],
        lsf_state: &mut DPlsfState,
        pred: &mut GcPredState,
        aver: &mut CbGainAverage,
        new_state: DtxState,
        mode: Mode,
        parm: &[i16],
        synth: &mut [i16],
        a_t: &mut [i16],
        o: &mut bool,
    ) {
        let mode = mode.min(8);
        if self.dtx_hangover_added && self.sid_frame {
            self.log_en_adjust = DTX_LOG_EN_ADJUST[mode];
            let mut ptr = self.lsf_hist_ptr + M;
            if ptr == 80 {
                ptr = 0;
            }
            self.lsf_hist.copy_within(self.lsf_hist_ptr..self.lsf_hist_ptr + M, ptr);
            let mut ptr = self.log_en_hist_ptr + 1;
            if ptr == DTX_HIST_SIZE {
                ptr = 0;
            }
            self.log_en_hist[ptr] = self.log_en_hist[self.log_en_hist_ptr];
            self.log_en = 0;
            let mut l_lsf = [0i32; M];
            for i in (0..DTX_HIST_SIZE).rev() {
                let temp = self.log_en_hist[i] >> 3;
                self.log_en = add(self.log_en, temp, o);
                for j in (0..M).rev() {
                    l_lsf[j] = l_add(l_lsf[j], self.lsf_hist[i * M + j] as i32, o);
                }
            }
            let mut lsf = [0i16; M];
            for j in 0..M {
                lsf[j] = (l_lsf[j] >> 3) as i16;
            }
            lsf_lsp(&lsf, &mut self.lsp, M);
            self.log_en = sub(self.log_en, self.log_en_adjust, o);
            self.lsf_hist_mean = self.lsf_hist;
            for i in (0..M).rev() {
                let mut l_mean: i32 = 0;
                for j in (0..8).rev() {
                    l_mean = l_add(l_mean, self.lsf_hist_mean[i + j * M] as i32, o);
                }
                let lsf_mean = (l_mean >> 3) as i16;
                for j in (0..8).rev() {
                    let k = i + j * M;
                    let mut v = sub(self.lsf_hist_mean[k], lsf_mean, o);
                    v = mult(v, LSF_HIST_MEAN_SCALE[i], o);
                    let negative = v < 0;
                    v = abs_s(v);
                    if v > 655 {
                        v = 655 + ((v - 655) >> 2);
                    }
                    if v > 1310 {
                        v = 1310;
                    }
                    if negative {
                        v = -v;
                    }
                    self.lsf_hist_mean[k] = v;
                }
            }
        }
        if self.sid_frame {
            self.lsp_old = self.lsp;
            self.old_log_en = self.log_en;
            if self.valid_data {
                let mut tmp_int_length = self.since_last_sid;
                self.since_last_sid = 0;
                if tmp_int_length >= 32 {
                    tmp_int_length = 32;
                }
                let l = (tmp_int_length as i32) << 10;
                let temp = if l != l as i16 as i32 {
                    *o = true;
                    if tmp_int_length > 0 {
                        MAX_16
                    } else {
                        MIN_16
                    }
                } else {
                    l as i16
                };
                if tmp_int_length >= 2 {
                    self.true_sid_period_inv = div_s(1 << 10, temp);
                } else {
                    self.true_sid_period_inv = 1 << 14;
                }
                lsf_state.init_3(parm[0]);
                lsf_state.d_plsf_3(MRDTX, false, &parm[1..], &mut self.lsp, o);
                lsf_state.past_r_q = [0; M];
                let log_en_index = parm[4];
                if !(-64..=63).contains(&log_en_index) {
                    self.log_en = if log_en_index > 0 { MAX_16 } else { MIN_16 };
                } else {
                    self.log_en = log_en_index << (11 - 2);
                }
                self.log_en = self.log_en.wrapping_sub(2560 * 2);
                if log_en_index == 0 {
                    self.log_en = MIN_16;
                }
                if !self.data_updated || self.global_state == DtxState::Speech {
                    self.lsp_old = self.lsp;
                    self.old_log_en = self.log_en;
                }
            }
            let temp = self.log_en >> 1;
            let mut ma = temp.wrapping_sub(9000);
            if ma > 0 {
                ma = 0;
            } else if ma < -14436 {
                ma = -14436;
            }
            pred.past_qua_en = [ma; 4];
            let ma = ((ma as i32 * 5443) >> 15) as i16;
            pred.past_qua_en_mr122 = [ma; 4];
        }
        let adj = DTX_LOG_EN_ADJUST[mode];
        let mut temp: i16 = if adj > 1023 {
            MAX_16
        } else if adj < -1024 {
            MIN_16
        } else {
            (((adj as i32) << 5) * 3277 >> 15) as i16
        };
        temp >>= 5;
        self.log_en_adjust = add(((self.log_en_adjust as i32 * 29491) >> 15) as i16, temp, o);

        let mut int_fac = shl(self.since_last_sid.wrapping_add(1), 10, o);
        int_fac = mult(int_fac, self.true_sid_period_inv, o);
        if int_fac > 1024 {
            int_fac = 16384;
        } else if int_fac < -2048 {
            int_fac = MIN_16;
        } else {
            int_fac <<= 4;
        }
        let mut l_log_en_int = l_mult(int_fac, self.log_en, o);
        let mut lsp_int = [0i16; M];
        for i in (0..M).rev() {
            lsp_int[i] = mult(int_fac, self.lsp[i], o);
        }
        int_fac = 16384i16.wrapping_sub(int_fac);
        l_log_en_int = l_mac(l_log_en_int, int_fac, self.old_log_en, o);
        for i in (0..M).rev() {
            lsp_int[i] = add(lsp_int[i], mult(int_fac, self.lsp_old[i], o), o);
            let l = (lsp_int[i] as i32) << 1;
            lsp_int[i] = if l != l as i16 as i32 {
                *o = true;
                if lsp_int[i] > 0 {
                    MAX_16
                } else {
                    MIN_16
                }
            } else {
                l as i16
            };
        }
        let mut f = self.log_pg_mean.wrapping_sub(2457);
        f = 4096i16.wrapping_sub(mult(f, 9830, o));
        let lsf_variab_factor = if f > 4095 {
            MAX_16
        } else if f < 0 {
            0
        } else {
            f << 3
        };
        let lsf_variab_index = pseudonoise(&mut self.l_pn_seed_rx, 3) as usize;
        let mut lsf_int = [0i16; M];
        lsp_lsf(&lsp_int, &mut lsf_int, M);
        let mut lsf_int_variab = lsf_int;
        for i in (0..M).rev() {
            lsf_int_variab[i] = add(lsf_int_variab[i], mult(lsf_variab_factor, self.lsf_hist_mean[i + lsf_variab_index * M], o), o);
        }
        reorder_lsf(&mut lsf_int, LSF_GAP, M);
        reorder_lsf(&mut lsf_int_variab, LSF_GAP, M);
        lsf_state.past_lsf_q = lsf_int;
        let mut lsp_int_variab = [0i16; M];
        lsf_lsp(&lsf_int, &mut lsp_int, M);
        lsf_lsp(&lsf_int_variab, &mut lsp_int_variab, M);
        let mut acoeff = [0i16; MP1];
        let mut acoeff_variab = [0i16; MP1];
        lsp_az(&lsp_int, &mut acoeff);
        lsp_az(&lsp_int_variab, &mut acoeff_variab);
        for k in 0..4 {
            a_t[k * MP1..k * MP1 + MP1].copy_from_slice(&acoeff);
        }
        let mut refl = [0i16; M];
        a_refl(&acoeff[1..], &mut refl, o);
        let mut pred_err = MAX_16;
        for r in refl {
            let l = (r as i32 * r as i32) >> 15;
            let temp = if l <= 0x7fff {
                MAX_16 - l as i16
            } else {
                *o = true;
                0
            };
            pred_err = mult(pred_err, temp, o);
        }
        let (log_pg_e, log_pg_m) = log2(pred_err as i32);
        let mut log_pg = shl(log_pg_e.wrapping_sub(15), 12, o);
        log_pg = shr(sub(0, add(log_pg, shr(log_pg_m, 15 - 12, o), o), o), 1, o);
        self.log_pg_mean = add(mult(29491, self.log_pg_mean, o), mult(3277, log_pg, o), o);
        l_log_en_int = l_shr(l_log_en_int, 10, o);
        l_log_en_int = l_add(l_log_en_int, 4 * 65536, o);
        l_log_en_int = l_sub(l_log_en_int, l_shl(log_pg as i32, 4, o), o);
        l_log_en_int = l_add(l_log_en_int, l_shl(self.log_en_adjust as i32, 5, o), o);
        let log_en_int_e = (l_log_en_int >> 16) as i16;
        let log_en_int_m = l_shr(l_sub(l_log_en_int, (log_en_int_e as i32) << 16, o), 1, o) as i16;
        let level = pow2(log_en_int_e, log_en_int_m, o) as i16;
        let mut ex = [0i16; L_SUBFR];
        for i in 0..4 {
            build_cn_code(&mut self.l_pn_seed_rx, &mut ex, o);
            for e in ex.iter_mut() {
                *e = mult(level, *e, o);
            }
            syn_filt(&acoeff_variab, &ex, &mut synth[i * L_SUBFR..], L_SUBFR, mem_syn, true);
        }
        aver.hang_var = 20;
        aver.hang_count = 0;
        if new_state == DtxState::DtxMute {
            let mut tmp_int_length = self.since_last_sid;
            if tmp_int_length > 32 {
                tmp_int_length = 32;
            } else if tmp_int_length <= 0 {
                tmp_int_length = 8;
            }
            let l = (tmp_int_length as i32) << 10;
            let temp = if l != l as i16 as i32 {
                *o = true;
                MAX_16
            } else {
                l as i16
            };
            self.true_sid_period_inv = div_s(1 << 10, temp);
            self.since_last_sid = 0;
            self.lsp_old = self.lsp;
            self.old_log_en = self.log_en;
            self.log_en = self.log_en.wrapping_sub(256);
            if self.log_en < 0 {
                self.log_en = 0;
            }
        }
        if self.sid_frame && (self.valid_data || self.dtx_hangover_added) {
            self.since_last_sid = 0;
            self.data_updated = true;
        }
    }

    pub fn activity_update(&mut self, lsf: &[i16], frame: &[i16], o: &mut bool) {
        self.lsf_hist_ptr += M;
        if self.lsf_hist_ptr == 80 {
            self.lsf_hist_ptr = 0;
        }
        self.lsf_hist[self.lsf_hist_ptr..self.lsf_hist_ptr + M].copy_from_slice(&lsf[..M]);
        let mut en: i32 = 0;
        for i in (0..L_FRAME).rev() {
            let mut t = frame[i] as i32 * frame[i] as i32;
            if t != 0x4000_0000 {
                t <<= 1;
            } else {
                t = MAX_32;
            }
            en = l_add(en, t, o);
        }
        let (e, m) = log2(en);
        let l = (e as i32) << 10;
        let e = if l != l as i16 as i32 {
            *o = true;
            if e > 0 {
                MAX_16
            } else {
                MIN_16
            }
        } else {
            l as i16
        };
        let m = m >> 5;
        let mut log_en = e.wrapping_add(m);
        log_en = log_en.wrapping_sub(7497 + 1024);
        self.log_en_hist_ptr += 1;
        if self.log_en_hist_ptr == DTX_HIST_SIZE {
            self.log_en_hist_ptr = 0;
        }
        self.log_en_hist[self.log_en_hist_ptr] = log_en;
    }

    pub fn rx_handler(&mut self, ft: RxType, o: &mut bool) -> DtxState {
        use RxType::*;
        let in_dtx = self.global_state == DtxState::Dtx || self.global_state == DtxState::DtxMute;
        let mut new_state;
        if ft == SidFirst || ft == SidUpdate || (in_dtx && ft == NoData) {
            new_state = DtxState::Dtx;
            if self.global_state == DtxState::DtxMute && (ft == SidFirst || ft == NoData) {
                new_state = DtxState::DtxMute;
            }
            self.since_last_sid = self.since_last_sid.wrapping_add(1);
            if ft != SidUpdate && self.since_last_sid > DTX_MAX_EMPTY_THRESH {
                new_state = DtxState::DtxMute;
            }
        } else {
            new_state = DtxState::Speech;
            self.since_last_sid = 0;
        }
        if !self.data_updated && ft == SidUpdate {
            self.dec_ana_elapsed_count = 0;
        }
        self.dec_ana_elapsed_count = add(self.dec_ana_elapsed_count, 1, o);
        self.dtx_hangover_added = false;
        let enc_state = if ft == SidFirst || ft == SidUpdate || ft == NoData {
            if ft == NoData && new_state == DtxState::Speech {
                DtxState::Speech
            } else {
                DtxState::Dtx
            }
        } else {
            DtxState::Speech
        };
        if enc_state == DtxState::Speech {
            self.dtx_hangover_count = DTX_HANG_CONST;
        } else if self.dec_ana_elapsed_count > DTX_ELAPSED_FRAMES_THRESH {
            self.dtx_hangover_added = true;
            self.dec_ana_elapsed_count = 0;
            self.dtx_hangover_count = 0;
        } else if self.dtx_hangover_count == 0 {
            self.dec_ana_elapsed_count = 0;
        } else {
            self.dtx_hangover_count -= 1;
        }
        if new_state != DtxState::Speech {
            self.sid_frame = false;
            self.valid_data = false;
            if ft == SidFirst {
                self.sid_frame = true;
            } else if ft == SidUpdate {
                self.sid_frame = true;
                self.valid_data = true;
            }
        }
        new_state
    }
}
