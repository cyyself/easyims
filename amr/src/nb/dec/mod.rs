//! The AMR-NB decoder (opencore `amr_nb/dec`: `amrdecode`, `sp_dec`, `dec_amr`).

mod dtx;
mod parts;
mod post;

use super::basic::*;
use super::common::*;
use super::tables::*;
use dtx::{build_cn_param, DtxDec, DtxState, RxType};
use parts::*;
use post::{agc2, PostFilter, PostProcess};

const L_FRAME_BY2: usize = 80;
/// Zeros in front of the excitation history: invalid lags (garbage frames) may reach a sample
/// or two before it, which in C reads outside the array.
const EXC_PAD: usize = 8;
const EXC_HIST: usize = PIT_MAX as usize + L_INTERPOL;
const EXC: usize = EXC_PAD + EXC_HIST;

/// Bytes of speech data per frame type in the MIME/IETF storage format.
const BYTES: [usize; 16] = [12, 13, 15, 17, 19, 20, 26, 31, 5, 6, 5, 5, 0, 0, 0, 0];

#[derive(Clone)]
struct DecoderAmr {
    old_exc: [i16; EXC_PAD + L_SUBFR + EXC_HIST],
    lsp_old: [i16; M],
    mem_syn: [i16; M],
    sharp: i16,
    old_t0: i16,
    prev_bf: bool,
    prev_pdf: bool,
    state: i16,
    exc_energy_hist: [i16; 9],
    t0_lag_buff: i16,
    in_background_noise: bool,
    voiced_hangover: i16,
    ltp_gain_history: [i16; 9],
    background: BgnScd,
    nodata_seed: i16,
    cb_gain_aver: CbGainAverage,
    lsp_meansave: [i16; M],
    lsf_state: DPlsfState,
    ec_p: EcGainPitch,
    ec_c: EcGainCode,
    pred: GcPredState,
    ph_disp: PhDisp,
    dtx: DtxDec,
    overflow: bool,
}

const LSP_INIT: [i16; M] = [30000, 26000, 21000, 15000, 8000, 0, -8000, -15000, -21000, -26000];

impl DecoderAmr {
    fn new() -> Self {
        let mut s = DecoderAmr {
            old_exc: [0; EXC_PAD + L_SUBFR + EXC_HIST],
            lsp_old: LSP_INIT,
            mem_syn: [0; M],
            sharp: 0,
            old_t0: 40,
            prev_bf: false,
            prev_pdf: false,
            state: 0,
            exc_energy_hist: [0; 9],
            t0_lag_buff: 40,
            in_background_noise: false,
            voiced_hangover: 0,
            ltp_gain_history: [0; 9],
            background: BgnScd::new(),
            nodata_seed: 21845,
            cb_gain_aver: CbGainAverage::default(),
            lsp_meansave: MEAN_LSF_5,
            lsf_state: DPlsfState::new(),
            ec_p: EcGainPitch::new(),
            ec_c: EcGainCode::new(),
            pred: GcPredState::default(),
            ph_disp: PhDisp::default(),
            dtx: DtxDec::new(),
            overflow: false,
        };
        s.reset(MR475);
        s
    }

    fn reset(&mut self, mode: Mode) {
        let dtx = mode == MRDTX;
        self.old_exc[EXC_PAD..EXC].fill(0);
        if !dtx {
            self.mem_syn = [0; M];
        }
        self.sharp = SHARPMIN;
        self.old_t0 = 40;
        self.overflow = false;
        if !dtx {
            self.lsp_old = LSP_INIT;
        }
        self.prev_bf = false;
        self.prev_pdf = false;
        self.state = 0;
        self.t0_lag_buff = 40;
        self.in_background_noise = false;
        self.voiced_hangover = 0;
        if !dtx {
            self.exc_energy_hist = [0; 9];
        }
        self.ltp_gain_history = [0; 9];
        self.cb_gain_aver = CbGainAverage::default();
        if !dtx {
            self.lsp_meansave = MEAN_LSF_5;
        }
        self.lsf_state.reset();
        self.ec_p = EcGainPitch::new();
        self.ec_c = EcGainCode::new();
        if !dtx {
            self.pred.reset();
        }
        self.background = BgnScd::new();
        self.nodata_seed = 21845;
        self.ph_disp = PhDisp::default();
        if !dtx {
            self.dtx = DtxDec::new();
        }
    }

    fn decode(&mut self, mode: Mode, parm: &mut [i16], frame_type: RxType, synth: &mut [i16; L_FRAME], a_t: &mut [i16]) {
        let mut o = self.overflow;
        let new_state = self.dtx.rx_handler(frame_type, &mut o);
        if new_state != DtxState::Speech {
            self.reset(MRDTX);
            self.dtx.dtx_dec(
                &mut self.mem_syn,
                &mut self.lsf_state,
                &mut self.pred,
                &mut self.cb_gain_aver,
                new_state,
                mode,
                parm,
                synth,
                a_t,
                &mut o,
            );
            lsf_lsp(&self.lsf_state.past_lsf_q, &mut self.lsp_old, M);
            lsp_avg(&mut self.lsp_meansave, &self.lsf_state.past_lsf_q, &mut o);
            self.dtx.global_state = new_state;
            self.overflow = o;
            return;
        }
        let mut bfi = false;
        let pdfi = false;
        if frame_type == RxType::NoData {
            bfi = true;
            build_cn_param(&mut self.nodata_seed, PRMNO[mode], bitno(mode), parm, &mut o);
        }
        if bfi {
            self.state += 1;
        } else if self.state == 6 {
            self.state = 5;
        } else {
            self.state = 0;
        }
        if self.state > 6 {
            self.state = 6;
        }
        if self.dtx.global_state == DtxState::Dtx {
            self.state = 5;
            self.prev_bf = false;
        } else if self.dtx.global_state == DtxState::DtxMute {
            self.state = 5;
            self.prev_bf = true;
        }
        let prev_lsf = self.lsf_state.past_lsf_q;
        let mut lsp_new = [0i16; M];
        let mut lsp_mid = [0i16; M];
        let mut p = 0usize;
        if mode != MR122 {
            self.lsf_state.d_plsf_3(mode, bfi, &parm[0..], &mut lsp_new, &mut o);
            p += 3;
            int_lpc_1to3(&self.lsp_old, &lsp_new, a_t);
        } else {
            self.lsf_state.d_plsf_5(bfi, &parm[0..], &mut lsp_mid, &mut lsp_new, &mut o);
            p += 5;
            int_lpc_1and3(&self.lsp_old, &lsp_mid, &lsp_new, a_t);
        }
        self.lsp_old = lsp_new;

        let lowrate = mode == MR475 || mode == MR515 || mode == MR59;
        let mut even_subfr = false;
        let mut index_mr475: i16 = 0;
        let mut code = [0i16; L_SUBFR];
        let mut excp = [0i16; L_SUBFR];
        let mut exc_enhanced = [0i16; L_SUBFR];
        let mut lsf_i = [0i16; M];
        for (subfr_nr, i_subfr) in (0..L_FRAME).step_by(L_SUBFR).enumerate() {
            even_subfr = !even_subfr;
            let mut pit_flag = i_subfr;
            if i_subfr == L_FRAME_BY2 && mode != MR475 && mode != MR515 {
                pit_flag = 0;
            }
            let index = parm[p];
            p += 1;
            let (mut t0, mut t0_frac);
            if mode != MR122 {
                let flag4 = mode == MR475 || mode == MR515 || mode == MR59 || mode == MR67;
                let (delta_low, delta_range) = if mode == MR795 { (10, 19) } else { (5, 9) };
                let mut t0_min = self.old_t0 - delta_low;
                if t0_min < PIT_MIN {
                    t0_min = PIT_MIN;
                }
                let mut t0_max = t0_min + delta_range;
                if t0_max > PIT_MAX {
                    t0_max = PIT_MAX;
                    t0_min = t0_max - delta_range;
                }
                (t0, t0_frac) = dec_lag3(index, t0_min, t0_max, pit_flag, self.old_t0, flag4, &mut o);
                self.t0_lag_buff = t0;
                if bfi {
                    if self.old_t0 < PIT_MAX {
                        self.old_t0 += 1;
                    }
                    t0 = self.old_t0;
                    t0_frac = 0;
                    if self.in_background_noise && self.voiced_hangover > 4 && lowrate {
                        t0 = self.t0_lag_buff;
                    }
                }
                pred_lt_3or6(&mut self.old_exc, EXC, t0, t0_frac, L_SUBFR, true);
            } else {
                // for subframes 2 and 4, Dec_lag6 starts from the previous subframe's T0,
                // which is old_T0
                (t0, t0_frac) = dec_lag6(index, PIT_MIN_MR122, PIT_MAX, pit_flag, self.old_t0);
                if !(!bfi && (pit_flag == 0 || index < 61)) {
                    self.t0_lag_buff = t0;
                    t0 = self.old_t0;
                    t0_frac = 0;
                }
                pred_lt_3or6(&mut self.old_exc, EXC, t0, t0_frac, L_SUBFR, false);
            }
            let mut pit_sharp;
            let mut gain_pit: i16 = 0;
            let mut gain_code: i16;
            let sharp2 = |sharp: i16| -> i16 {
                let l = (sharp as i32) << 1;
                if l != l as i16 as i32 {
                    if sharp > 0 {
                        MAX_16
                    } else {
                        MIN_16
                    }
                } else {
                    l as i16
                }
            };
            if mode == MR475 || mode == MR515 {
                let index = parm[p];
                let i = parm[p + 1];
                p += 2;
                decode_2i40_9bits(subfr_nr, i, index, &mut code);
                pit_sharp = sharp2(self.sharp);
            } else if mode == MR59 {
                let index = parm[p];
                let i = parm[p + 1];
                p += 2;
                decode_2i40_11bits(i, index, &mut code);
                pit_sharp = sharp2(self.sharp);
            } else if mode == MR67 {
                let index = parm[p];
                let i = parm[p + 1];
                p += 2;
                decode_3i40_14bits(i, index, &mut code);
                pit_sharp = sharp2(self.sharp);
            } else if mode <= MR795 {
                let index = parm[p];
                let i = parm[p + 1];
                p += 2;
                decode_4i40_17bits(i, index, &mut code);
                pit_sharp = sharp2(self.sharp);
            } else if mode == MR102 {
                dec_8i40_31bits(&parm[p..], &mut code, &mut o);
                p += 7;
                pit_sharp = sharp2(self.sharp);
            } else {
                let index = parm[p];
                p += 1;
                if bfi {
                    gain_pit = self.ec_p.conceal(self.state, &mut o);
                } else {
                    gain_pit = d_gain_pitch(mode, index);
                }
                self.ec_p.update(bfi, self.prev_bf, &mut gain_pit, &mut o);
                dec_10i40_35bits(&parm[p..], &mut code);
                p += 10;
                pit_sharp = sharp2(gain_pit);
            }
            for i in (t0.max(0) as usize)..L_SUBFR {
                let temp = mult(code[i - t0 as usize], pit_sharp, &mut o);
                code[i] = add(code[i], temp, &mut o);
            }
            if mode == MR475 {
                if even_subfr {
                    index_mr475 = parm[p];
                    p += 1;
                }
                if !bfi {
                    (gain_pit, gain_code) = dec_gain(&mut self.pred, mode, index_mr475, &code, even_subfr, &mut o);
                } else {
                    gain_pit = self.ec_p.conceal(self.state, &mut o);
                    gain_code = self.ec_c.conceal(&mut self.pred, self.state, &mut o);
                }
                self.ec_p.update(bfi, self.prev_bf, &mut gain_pit, &mut o);
                self.ec_c.update(bfi, self.prev_bf, &mut gain_code, &mut o);
                pit_sharp = gain_pit.min(SHARPMAX);
            } else if mode <= MR74 || mode == MR102 {
                let index = parm[p];
                p += 1;
                if !bfi {
                    (gain_pit, gain_code) = dec_gain(&mut self.pred, mode, index, &code, even_subfr, &mut o);
                } else {
                    gain_pit = self.ec_p.conceal(self.state, &mut o);
                    gain_code = self.ec_c.conceal(&mut self.pred, self.state, &mut o);
                }
                self.ec_p.update(bfi, self.prev_bf, &mut gain_pit, &mut o);
                self.ec_c.update(bfi, self.prev_bf, &mut gain_code, &mut o);
                pit_sharp = gain_pit.min(SHARPMAX);
                if mode == MR102 && self.old_t0 > (L_SUBFR as i16 + 5) {
                    pit_sharp >>= 2;
                }
            } else {
                let mut index = parm[p];
                p += 1;
                if mode == MR795 {
                    if bfi {
                        gain_pit = self.ec_p.conceal(self.state, &mut o);
                    } else {
                        gain_pit = d_gain_pitch(mode, index);
                    }
                    self.ec_p.update(bfi, self.prev_bf, &mut gain_pit, &mut o);
                    index = parm[p];
                    p += 1;
                    if !bfi {
                        gain_code = d_gain_code(&mut self.pred, mode, index, &code, &mut o);
                    } else {
                        gain_code = self.ec_c.conceal(&mut self.pred, self.state, &mut o);
                    }
                    self.ec_c.update(bfi, self.prev_bf, &mut gain_code, &mut o);
                    pit_sharp = gain_pit.min(SHARPMAX);
                } else {
                    if !bfi {
                        gain_code = d_gain_code(&mut self.pred, mode, index, &code, &mut o);
                    } else {
                        gain_code = self.ec_c.conceal(&mut self.pred, self.state, &mut o);
                    }
                    self.ec_c.update(bfi, self.prev_bf, &mut gain_code, &mut o);
                    pit_sharp = gain_pit;
                }
            }
            if mode != MR475 || !even_subfr {
                self.sharp = gain_pit.min(SHARPMAX);
            }
            pit_sharp = shl(pit_sharp, 1, &mut o);
            if pit_sharp > 16384 {
                for i in 0..L_SUBFR {
                    let temp = mult(self.old_exc[EXC + i], pit_sharp, &mut o);
                    let mut l = l_mult(temp, gain_pit, &mut o);
                    if mode == MR122 {
                        l >>= 1;
                    }
                    excp[i] = pv_round(l, &mut o);
                }
            }
            if !bfi {
                self.ltp_gain_history.copy_within(1..9, 0);
                self.ltp_gain_history[8] = gain_pit;
            }
            if (self.prev_bf || bfi) && self.in_background_noise && lowrate {
                if gain_pit > 12288 {
                    gain_pit = ((gain_pit - 12288) >> 1) + 12288;
                }
                if gain_pit > 14745 {
                    gain_pit = 14745;
                }
            }
            int_lsf(&prev_lsf, &self.lsf_state.past_lsf_q, i_subfr, &mut lsf_i, &mut o);
            let mut gain_code_mix = self.cb_gain_aver.average(
                mode,
                gain_code,
                &lsf_i,
                &self.lsp_meansave,
                bfi,
                self.prev_bf,
                pdfi,
                self.prev_pdf,
                self.in_background_noise,
                self.voiced_hangover,
                &mut o,
            );
            if mode > MR67 && mode != MR102 {
                gain_code_mix = gain_code;
            }
            let (pitch_fac, tmp_shift) = if mode <= MR102 { (gain_pit, 1) } else { (gain_pit >> 1, 2) };
            for i in 0..L_SUBFR {
                let e = self.old_exc[EXC + i];
                exc_enhanced[i] = e;
                let mut l = l_mult(e, pitch_fac, &mut o);
                l = l_mac(l, code[i], gain_code, &mut o);
                l = l_shl(l, tmp_shift, &mut o);
                self.old_exc[EXC + i] = pv_round(l, &mut o);
            }
            self.ph_disp.lock_full = false;
            if lowrate && self.voiced_hangover > 3 && self.in_background_noise && bfi {
                self.ph_disp.lock_full = true;
            }
            self.ph_disp.disp(mode, &mut exc_enhanced, gain_code_mix, gain_pit, &mut code, pitch_fac, tmp_shift, &mut o);
            let mut l: i32 = 0;
            for &e in exc_enhanced.iter() {
                l = l_mac(l, e, e, &mut o);
            }
            l >>= 1;
            let (l, temp) = sqrt_l_exp(l, &mut o);
            let l = l_shr(l, (temp >> 1) + 15, &mut o);
            let exc_energy = (l >> 2) as i16;
            if lowrate
                && self.voiced_hangover > 5
                && self.in_background_noise
                && self.state < 4
                && ((pdfi && self.prev_pdf) || bfi || self.prev_bf)
            {
                let careful = pdfi && !bfi;
                ex_ctrl(&mut exc_enhanced, exc_energy, &self.exc_energy_hist, self.voiced_hangover, self.prev_bf, careful, &mut o);
            }
            if !(self.in_background_noise && (bfi || self.prev_bf) && self.state < 4) {
                self.exc_energy_hist.copy_within(1..9, 0);
                self.exc_energy_hist[8] = exc_energy;
            }
            let az = &a_t[subfr_nr * MP1..subfr_nr * MP1 + MP1];
            // Syn_filt never sets the overflow flag, so opencore's rescaling branch is dead.
            if pit_sharp > 16384 {
                for i in 0..L_SUBFR {
                    excp[i] = add(excp[i], exc_enhanced[i], &mut o);
                }
                agc2(&exc_enhanced, &mut excp, L_SUBFR, &mut o);
                syn_filt(az, &excp, &mut synth[i_subfr..], L_SUBFR, &mut self.mem_syn, false);
            } else {
                syn_filt(az, &exc_enhanced, &mut synth[i_subfr..], L_SUBFR, &mut self.mem_syn, false);
            }
            o = false;
            self.mem_syn.copy_from_slice(&synth[i_subfr + L_SUBFR - M..i_subfr + L_SUBFR]);
            self.old_exc.copy_within(EXC_PAD + L_SUBFR..EXC_PAD + L_SUBFR + EXC_HIST, EXC_PAD);
            self.old_t0 = t0;
        }
        let _ = even_subfr;
        self.in_background_noise = self.background.detect(&self.ltp_gain_history, synth, &mut self.voiced_hangover, &mut o);
        self.dtx.activity_update(&self.lsf_state.past_lsf_q, synth, &mut o);
        self.prev_bf = bfi;
        self.prev_pdf = pdfi;
        lsp_avg(&mut self.lsp_meansave, &self.lsf_state.past_lsf_q, &mut o);
        self.dtx.global_state = new_state;
        self.overflow = o;
    }
}

/// AMR-NB speech decoder with opencore's MIME/IETF frame interface.
pub struct SpeechDecoder {
    dec: DecoderAmr,
    post: PostFilter,
    post_hp: PostProcess,
    prev_mode: Mode,
}

impl SpeechDecoder {
    pub fn new() -> Self {
        SpeechDecoder { dec: DecoderAmr::new(), post: PostFilter::new(), post_hp: PostProcess::default(), prev_mode: MR475 }
    }

    pub fn reset(&mut self) {
        self.dec.reset(MR475);
        self.post = PostFilter::new();
        self.post_hp = PostProcess::default();
        self.prev_mode = MR475;
    }

    pub fn decode(&mut self, frame: Option<(u8, &[u8])>, pcm: &mut [i16; L_FRAME]) {
        let (ft, data) = match frame {
            Some((ft, d)) if ft <= 8 => (ft as usize, d),
            _ => (15, &[][..]),
        };
        let mut bytes = [0u8; 32];
        let n = data.len().min(BYTES[ft]);
        bytes[..n].copy_from_slice(&data[..n]);
        let bit = |i: usize| -> i16 { ((bytes[i >> 3] >> (7 - (i & 7))) & 1) as i16 };
        // wmf_to_ets
        let mut ets = [0i16; MAX_SERIAL_SIZE];
        let (mode, rx_type);
        if ft < 8 {
            let order = reorder_bits(ft);
            for (i, &k) in order.iter().enumerate() {
                ets[k as usize] = bit(i);
            }
            mode = ft;
            rx_type = RxType::SpeechGood;
        } else if ft == 8 {
            for (i, e) in ets.iter_mut().enumerate().take(NUM_OF_BITS[8]) {
                *e = bit(i);
            }
            mode = (ets[36] | (ets[37] << 1) | (ets[38] << 2)) as usize;
            rx_type = if ets[35] == 0 { RxType::SidFirst } else { RxType::SidUpdate };
        } else {
            mode = self.prev_mode;
            rx_type = RxType::NoData;
        }
        // Bits2prm (with uninitialised bits in C beyond those of the frame; they are only read
        // for SID_FIRST and NO_DATA frames, whose parameters are not used)
        let prm_mode = if rx_type == RxType::SidUpdate { MRDTX } else { mode };
        let mut parm = [0i16; MAX_PRM_SIZE + 1];
        let mut b = 0;
        for (i, &nb) in bitno(prm_mode).iter().enumerate() {
            let mut v: i16 = 0;
            for _ in 0..nb {
                v = (v << 1) | ets[b];
                b += 1;
            }
            parm[i] = v;
        }
        let mut az = [0i16; 4 * MP1];
        self.dec.decode(mode, &mut parm, rx_type, pcm, &mut az);
        let mut o = self.dec.overflow;
        self.post.filter(mode, pcm, &az, &mut o);
        self.post_hp.process(pcm, &mut o);
        self.dec.overflow = o;
        for s in pcm.iter_mut() {
            *s &= !7;
        }
        self.prev_mode = mode;
    }
}
