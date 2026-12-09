//! AMR-WB encoder, translated from vo-amrwbenc (amrwbenc/src, C only, without the ARM
//! assembly). Copyright 2003-2010, VisualOn, Inc., Apache License 2.0.
//!
//! The structure follows the C closely so the two can be compared function by function;
//! arithmetic that the C does in plain `int` is done with wrapping operations.

mod acelp;
mod basic;
mod dtx;
mod filters;
mod gain;
mod lpc;
mod pitch;
mod pitch_search;
mod quant;
mod tables;
mod vad;

use basic::*;
use dtx::{DtxEncState, MRDTX};
use filters::*;
use lpc::*;
use pitch::*;
use vad::VadState;

pub(crate) const M: usize = 16;
const L_FRAME: usize = 256;
const L_SUBFR16K: usize = 80;
const L_SUBFR: usize = 64;
const L_TOTAL: usize = 384;
const L_FILT16K: usize = 15;
const L_FILT: usize = 12;
const L_NEXT: usize = 64;
const PIT_MAX: usize = 231;
const L_INTERPOL: usize = 17;
const OPL_DECIM: usize = 2;
pub(crate) const PIT_MIN: i16 = 34;
const PIT_FR2: i16 = 128;
const PIT_FR1_9B: i16 = 160;
const PIT_FR1_8B: i16 = 92;
const GP_CLIP: i16 = 15565;
const PIT_SHARP: i16 = 27853;
const PREEMPH_FAC: i16 = 22282;
const GAMMA1: i16 = 30147;
const TILT_FAC: i16 = 22282;
const Q_MAX: i16 = 8;

const NBBITS_7K: i16 = 132;
const NBBITS_9K: i16 = 177;
const NBBITS_12K: i16 = 253;
const NBBITS_14K: i16 = 285;
const NBBITS_16K: i16 = 317;
const NBBITS_18K: i16 = 365;
const NBBITS_20K: i16 = 397;
const NBBITS_24K: i16 = 477;
const NB_OF_BITS: [i16; 10] = [132, 177, 253, 285, 317, 365, 397, 461, 477, 35];

const TX_SPEECH: i16 = 0;
const TX_SID_FIRST: i16 = 1;
const TX_SID_UPDATE: i16 = 2;
const TX_NO_DATA: i16 = 3;

const INTERPOL_FRAC: [i16; 4] = [14746, 26214, 31457, 32767];
const ISP_INIT: [i16; M] =
    [32138, 30274, 27246, 23170, 18205, 12540, 6393, 0, -6393, -12540, -18205, -23170, -27246, -30274, -32138, 1475];
const ISF_INIT: [i16; M] =
    [1024, 2048, 3072, 4096, 5120, 6144, 7168, 8192, 9216, 10240, 11264, 12288, 13312, 14336, 15360, 3840];
const HP_GAIN: [i16; 16] =
    [3624, 4673, 5597, 6479, 7425, 8378, 9324, 10264, 11210, 12206, 13391, 14844, 16770, 19655, 24289, 32728];

/// Appends `no_of_bits` bits of `value`, MSB first (`Parm_serial`).
pub(crate) fn parm_serial(value: i16, no_of_bits: usize, prms: &mut Vec<i16>) {
    for i in (0..no_of_bits).rev() {
        prms.push((value >> i) & 1);
    }
}

pub(crate) struct EncState {
    mem_decim: [i16; 2 * L_FILT16K],
    mem_sig_in: [i16; 6],
    mem_preemph: i16,
    old_speech: [i16; L_TOTAL - L_FRAME],
    old_wsp: [i16; PIT_MAX / OPL_DECIM],
    old_exc: [i16; PIT_MAX + L_INTERPOL],
    mem_levinson: [i16; M + 2],
    ispold: [i16; M],
    ispold_q: [i16; M],
    past_isfq: [i16; M],
    mem_wsp: i16,
    mem_decim2: [i16; 3],
    mem_w0: i16,
    mem_syn: [i16; M],
    tilt_code: i16,
    old_wsp_max: i16,
    old_wsp_shift: i16,
    q_old: i16,
    q_max: [i16; 2],
    gp_clip: [i16; 2],
    qua_gain: [i16; 4],
    pub(crate) old_t0_med: i16,
    pub(crate) ol_gain: i16,
    ada_w: i16,
    pub(crate) ol_wght_flg: i16,
    old_ol_lag: [i16; 5],
    pub(crate) hp_wsp_mem: [i16; 9],
    pub(crate) old_hp_wsp: [i16; L_FRAME / OPL_DECIM + PIT_MAX / OPL_DECIM],
    vad: VadState,
    dtx: DtxEncState,
    first_frame: i16,
    isfold: [i16; M],
    l_gc_thres: i32,
    mem_syn_hi: [i16; M],
    mem_syn_lo: [i16; M],
    mem_deemph: i16,
    mem_sig_out: [i16; 6],
    mem_hp400: [i16; 6],
    mem_syn_hf: [i16; M],
    mem_hf: [i16; 30],
    mem_hf2: [i16; 30],
    seed2: i16,
    vad_hist: i16,
    gain_alpha: i16,
    sid_update_counter: i16,
    sid_handover_debt: i16,
    prev_ft: i16,
    allow_dtx: bool,
    mode: i16,
}

impl EncState {
    pub(crate) fn new(dtx: bool) -> EncState {
        let mut st = EncState {
            mem_decim: [0; 30],
            mem_sig_in: [0; 6],
            mem_preemph: 0,
            old_speech: [0; L_TOTAL - L_FRAME],
            old_wsp: [0; PIT_MAX / OPL_DECIM],
            old_exc: [0; PIT_MAX + L_INTERPOL],
            mem_levinson: [0; M + 2],
            ispold: [0; M],
            ispold_q: [0; M],
            past_isfq: [0; M],
            mem_wsp: 0,
            mem_decim2: [0; 3],
            mem_w0: 0,
            mem_syn: [0; M],
            tilt_code: 0,
            old_wsp_max: 0,
            old_wsp_shift: 0,
            q_old: 0,
            q_max: [0; 2],
            gp_clip: [0; 2],
            qua_gain: [0; 4],
            old_t0_med: 0,
            ol_gain: 0,
            ada_w: 0,
            ol_wght_flg: 0,
            old_ol_lag: [0; 5],
            hp_wsp_mem: [0; 9],
            old_hp_wsp: [0; L_FRAME / OPL_DECIM + PIT_MAX / OPL_DECIM],
            vad: VadState::new(),
            dtx: DtxEncState::new(&ISF_INIT),
            first_frame: 0,
            isfold: [0; M],
            l_gc_thres: 0,
            mem_syn_hi: [0; M],
            mem_syn_lo: [0; M],
            mem_deemph: 0,
            mem_sig_out: [0; 6],
            mem_hp400: [0; 6],
            mem_syn_hf: [0; M],
            mem_hf: [0; 30],
            mem_hf2: [0; 30],
            seed2: 0,
            vad_hist: 0,
            gain_alpha: 0,
            sid_update_counter: 3,
            sid_handover_debt: 0,
            prev_ft: TX_SPEECH,
            allow_dtx: dtx,
            mode: 8,
        };
        st.reset(true);
        st
    }

    fn reset(&mut self, reset_all: bool) {
        self.old_exc = [0; PIT_MAX + L_INTERPOL];
        self.mem_syn = [0; M];
        self.past_isfq = [0; M];
        self.mem_w0 = 0;
        self.tilt_code = 0;
        self.first_frame = 1;
        init_gp_clip(&mut self.gp_clip);
        self.l_gc_thres = 0;
        if reset_all {
            self.old_speech = [0; L_TOTAL - L_FRAME];
            self.old_wsp = [0; PIT_MAX / OPL_DECIM];
            self.mem_decim2 = [0; 3];
            self.mem_decim = [0; 30];
            self.mem_sig_in = [0; 6];
            self.mem_levinson = [0; M + 2];
            gain::init_q_gain2(&mut self.qua_gain);
            self.hp_wsp_mem = [0; 9];
            self.ispold = ISP_INIT;
            self.ispold_q = ISP_INIT;
            self.mem_preemph = 0;
            self.mem_wsp = 0;
            self.q_old = 15;
            self.q_max = [15, 15];
            self.old_wsp_max = 0;
            self.old_wsp_shift = 0;
            self.old_t0_med = 40;
            self.ol_gain = 0;
            self.ada_w = 0;
            self.ol_wght_flg = 0;
            self.old_ol_lag = [40; 5];
            // As the reference, only the first (L_FRAME/2)/OPL_DECIM + PIT_MAX/OPL_DECIM.
            self.old_hp_wsp[..(L_FRAME / 2) / OPL_DECIM + PIT_MAX / OPL_DECIM].fill(0);
            self.mem_syn_hf = [0; M];
            self.mem_syn_hi = [0; M];
            self.mem_syn_lo = [0; M];
            self.mem_sig_out = [0; 6];
            self.mem_hf = [0; 30];
            self.mem_hp400 = [0; 6];
            self.isfold = ISF_INIT;
            self.mem_deemph = 0;
            self.seed2 = 21845;
            self.mem_hf2 = [0; 30];
            self.gain_alpha = 32767;
            self.vad_hist = 0;
            self.vad.reset();
            self.dtx.reset(&ISF_INIT);
        }
    }

    /// `AMR_Enc_Encode` plus the RFC 3267 (MIME storage) packing of vo-amrwbenc.
    pub(crate) fn encode(&mut self, mode: u8, pcm: &[i16; 320]) -> (u8, Vec<u8>) {
        // voAMRWB_SetParam ignores out-of-range modes.
        if mode <= 8 {
            self.mode = mode as i16;
        }
        let mode = self.mode;
        let mut coding_mode = mode;
        let mut signal = *pcm;
        let reset_flag = signal.iter().all(|&s| s == 0x0008);
        for s in signal.iter_mut() {
            *s &= !3;
        }
        let mut prms: Vec<i16> = Vec::with_capacity(477);
        self.coder(&mut coding_mode, &mut signal, &mut prms);
        let out = self.pack_bits(&mut prms, coding_mode, mode);
        if reset_flag {
            self.reset(true);
        }
        out
    }

    fn pack_bits(&mut self, prms: &mut [i16], coding_mode: i16, mode: i16) -> (u8, Vec<u8>) {
        let frame_type;
        if coding_mode == MRDTX {
            self.sid_update_counter -= 1;
            if self.prev_ft == TX_SPEECH {
                frame_type = TX_SID_FIRST;
                self.sid_update_counter = 3;
            } else if self.sid_handover_debt > 0 && self.sid_update_counter > 2 {
                frame_type = TX_SID_UPDATE;
                self.sid_handover_debt -= 1;
            } else if self.sid_update_counter == 0 {
                frame_type = TX_SID_UPDATE;
                self.sid_update_counter = 8;
            } else {
                frame_type = TX_NO_DATA;
            }
        } else {
            self.sid_update_counter = 8;
            frame_type = TX_SPEECH;
        }
        self.prev_ft = frame_type;

        let mut ft = coding_mode;
        if coding_mode == MRDTX {
            ft = 9;
            if frame_type == TX_SID_FIRST {
                for p in prms.iter_mut().take(35) {
                    *p = 0;
                }
            }
        }
        if !(0..=15).contains(&ft) || (ft > 9 && ft < 14) {
            ft = 15;
        }
        if ft == 9 && frame_type == TX_NO_DATA {
            ft = 15;
        }
        let sort: &[i16] = match ft {
            0 => &tables::SORT_660,
            1 => &tables::SORT_885,
            2 => &tables::SORT_1265,
            3 => &tables::SORT_1425,
            4 => &tables::SORT_1585,
            5 => &tables::SORT_1825,
            6 => &tables::SORT_1985,
            7 => &tables::SORT_2305,
            8 => &tables::SORT_2385,
            9 => &tables::SORT_SID,
            _ => &[],
        };
        let mut bits: Vec<u8> = sort.iter().map(|&k| prms.get(k as usize).map_or(0, |&b| (b & 1) as u8)).collect();
        if ft == 9 {
            bits.push((frame_type == TX_SID_UPDATE) as u8);
            for i in (0..4).rev() {
                bits.push(((mode >> i) & 1) as u8);
            }
        }
        let mut out = vec![0u8; bits.len().div_ceil(8)];
        for (i, &b) in bits.iter().enumerate() {
            out[i / 8] |= b << (7 - (i % 8));
        }
        (ft as u8, out)
    }

    fn coder(&mut self, mode: &mut i16, speech16k: &mut [i16; 320], prms: &mut Vec<i16>) {
        let mut ser_size = NB_OF_BITS[*mode as usize];
        let codec_mode = *mode;

        let mut old_speech = [0i16; L_TOTAL];
        const NEW_SPEECH: usize = L_TOTAL - L_FRAME - L_FILT;
        const SPEECH: usize = L_TOTAL - L_FRAME - L_NEXT;
        let mut old_wsp = [0i16; L_FRAME + PIT_MAX / OPL_DECIM];
        const WSP: usize = PIT_MAX / OPL_DECIM;
        let mut old_exc = [0i16; L_FRAME + 1 + PIT_MAX + L_INTERPOL];
        const EXC: usize = PIT_MAX + L_INTERPOL;

        let mut r_h = [0i16; M + 1];
        let mut r_l = [0i16; M + 1];
        let mut rc = [0i16; M];
        let mut ap = [0i16; M + 1];
        let mut ispnew = [0i16; M];
        let mut ispnew_q = [0i16; M];
        let mut isf = [0i16; M];
        let mut a = [0i16; 4 * (M + 1)];
        let mut aq = [0i16; 4 * (M + 1)];
        let mut xn = [0i16; L_SUBFR];
        let mut xn2 = [0i16; L_SUBFR];
        let mut dn = [0i16; L_SUBFR];
        let mut cn = [0i16; L_SUBFR];
        let mut h1 = [0i16; L_SUBFR];
        let mut code = [0i16; L_SUBFR];
        let mut y1 = [0i16; L_SUBFR];
        let mut y2 = [0i16; L_SUBFR];
        let mut error = [0i16; M + L_SUBFR];
        let mut synth = [0i16; L_SUBFR];
        let mut exc2 = [0i16; L_FRAME];
        let mut g_coeff = [0i16; 4];
        let mut g_coeff2 = [0i16; 4];
        let mut indice = [0i16; 8];
        let mut code2 = [0i16; L_SUBFR];

        old_speech[..L_TOTAL - L_FRAME].copy_from_slice(&self.old_speech);
        old_wsp[..PIT_MAX / OPL_DECIM].copy_from_slice(&self.old_wsp);
        old_exc[..PIT_MAX + L_INTERPOL].copy_from_slice(&self.old_exc);

        // Down sampling 16 kHz -> 12.8 kHz, extended by L_FILT samples.
        decim_12k8(&speech16k[..], &mut old_speech[NEW_SPEECH..NEW_SPEECH + L_FRAME], &mut self.mem_decim);
        let mut mem_tmp = self.mem_decim;
        let zero = [0i16; L_FILT16K];
        decim_12k8(&zero, &mut old_speech[NEW_SPEECH + L_FRAME..NEW_SPEECH + L_FRAME + L_FILT], &mut mem_tmp);

        // 50 Hz high pass.
        hp50_12k8(&mut old_speech[NEW_SPEECH..NEW_SPEECH + L_FRAME], &mut self.mem_sig_in);
        let mut mem6 = self.mem_sig_in;
        hp50_12k8(&mut old_speech[NEW_SPEECH + L_FRAME..NEW_SPEECH + L_FRAME + L_FILT], &mut mem6);

        // Preemphasis with scaling.
        let mu = (PREEMPH_FAC >> 1) as i32;
        let ns = |os: &[i16; L_TOTAL], i: usize| os[NEW_SPEECH + i] as i32;
        let mut l_tmp = ns(&old_speech, 0) << 15;
        l_tmp = l_tmp.wrapping_sub((self.mem_preemph as i32 * mu) << 1);
        let mut l_max = l_abs(l_tmp);
        for i in 1..L_FRAME + L_FILT {
            let mut l = ns(&old_speech, i) << 15;
            l = l.wrapping_sub((ns(&old_speech, i - 1) * mu) << 1);
            let l = l_abs(l);
            if l > l_max {
                l_max = l;
            }
        }
        let tmp = extract_h(l_max);
        let shift0 = if tmp == 0 { Q_MAX } else { (norm_s(tmp) - 1).clamp(0, Q_MAX) };
        let mut q_new = shift0;
        if q_new > self.q_max[0] {
            q_new = self.q_max[0];
        }
        if q_new > self.q_max[1] {
            q_new = self.q_max[1];
        }
        let mut exp = q_new - self.q_old;
        self.q_old = q_new;
        self.q_max[1] = self.q_max[0];
        self.q_max[0] = shift0;

        let tmp = old_speech[NEW_SPEECH + L_FRAME - 1];
        for i in (1..L_FRAME + L_FILT).rev() {
            let mut l = ns(&old_speech, i) << 15;
            l = l.wrapping_sub((ns(&old_speech, i - 1) * mu) << 1);
            l = l.wrapping_shl(q_new as u32);
            old_speech[NEW_SPEECH + i] = vo_round(l);
        }
        let mut l = ns(&old_speech, 0) << 15;
        l = l.wrapping_sub((self.mem_preemph as i32 * mu) << 1);
        l = l.wrapping_shl(q_new as u32);
        old_speech[NEW_SPEECH] = vo_round(l);
        self.mem_preemph = tmp;

        scale_sig(&mut old_speech[..L_TOTAL - L_FRAME - L_FILT], exp);
        scale_sig(&mut old_exc[..PIT_MAX + L_INTERPOL], exp);
        scale_sig(&mut self.mem_syn, exp);
        scale_sig(&mut self.mem_decim2, exp);
        scale_sig(std::slice::from_mut(&mut self.mem_wsp), exp);
        scale_sig(std::slice::from_mut(&mut self.mem_w0), exp);

        // VAD.
        let mut buf = [0i16; L_FRAME];
        buf.copy_from_slice(&old_speech[NEW_SPEECH..NEW_SPEECH + L_FRAME]);
        scale_sig(&mut buf, 1 - q_new);
        let vad_flag = self.vad.vad(&buf);
        if vad_flag == 0 {
            self.vad_hist = self.vad_hist.wrapping_add(1);
        } else {
            self.vad_hist = 0;
        }

        if self.allow_dtx {
            self.dtx.tx_handler(vad_flag, mode);
            ser_size = NB_OF_BITS[*mode as usize];
        }
        if *mode != MRDTX {
            parm_serial(vad_flag, 1, prms);
        }

        // LP analysis.
        autocorr(&old_speech[0..], &mut r_h, &mut r_l);
        lag_window(&mut r_h, &mut r_l);
        levinson(&r_h, &r_l, &mut a, &mut rc, &mut self.mem_levinson);
        az_isp(&a, &mut ispnew, &self.ispold);
        int_isp(&self.ispold, &ispnew, &INTERPOL_FRAC, &mut a);
        self.ispold = ispnew;
        isp_isf(&ispnew, &mut isf, M);
        gp_clip_test_isf(&isf, &mut self.gp_clip);

        // Open-loop pitch.
        for (k, i_subfr) in (0..L_FRAME).step_by(L_SUBFR).enumerate() {
            weight_a(&a[k * (M + 1)..], &mut ap, GAMMA1, M);
            residu(&ap, &old_speech, SPEECH + i_subfr, &mut old_wsp[WSP + i_subfr..], L_SUBFR);
        }
        deemph2(&mut old_wsp[WSP..WSP + L_FRAME], TILT_FAC, &mut self.mem_wsp);
        let mut max: i16 = 0;
        for &w in &old_wsp[WSP..WSP + L_FRAME] {
            let t = abs_s(w);
            if t > max {
                max = t;
            }
        }
        let mut tmp = self.old_wsp_max;
        if max > tmp {
            tmp = max;
        }
        self.old_wsp_max = max;
        let mut shift = norm_s(tmp) - 3;
        if shift > 0 {
            shift = 0;
        }
        lp_decim2(&mut old_wsp[WSP..], L_FRAME, &mut self.mem_decim2);
        scale_sig(&mut old_wsp[WSP..WSP + L_FRAME / OPL_DECIM], shift);
        exp = exp.wrapping_add(shift - self.old_wsp_shift);
        self.old_wsp_shift = shift;
        scale_sig(&mut old_wsp[..PIT_MAX / OPL_DECIM], exp);
        scale_sig(&mut self.old_hp_wsp[..PIT_MAX / OPL_DECIM], exp);
        scale_mem_hp_wsp(&mut self.hp_wsp_mem, exp);

        let mut t_op = if ser_size == NBBITS_7K {
            pitch_search::pitch_med_ol(&old_wsp, WSP, self, L_FRAME / OPL_DECIM)
        } else {
            pitch_search::pitch_med_ol(&old_wsp, WSP, self, (L_FRAME / 2) / OPL_DECIM)
        };
        if self.ol_gain > 19661 {
            self.old_t0_med = pitch_search::med_olag(t_op, &mut self.old_ol_lag);
            self.ada_w = 32767;
        } else {
            self.ada_w = ((self.ada_w as i32 * 29491) >> 15) as i16;
        }
        self.ol_wght_flg = if self.ada_w < 26214 { 0 } else { 1 };
        self.vad.tone_detection(self.ol_gain);
        t_op = t_op.wrapping_mul(OPL_DECIM as i16);
        let t_op2;
        if ser_size != NBBITS_7K {
            let mut t = pitch_search::pitch_med_ol(&old_wsp, WSP + (L_FRAME / 2) / OPL_DECIM, self, (L_FRAME / 2) / OPL_DECIM);
            if self.ol_gain > 19661 {
                self.old_t0_med = pitch_search::med_olag(t, &mut self.old_ol_lag);
                self.ada_w = 32767;
            } else {
                self.ada_w = mult(self.ada_w, 29491);
            }
            self.ol_wght_flg = if self.ada_w < 26214 { 0 } else { 1 };
            self.vad.tone_detection(self.ol_gain);
            t = t.wrapping_mul(OPL_DECIM as i16);
            t_op2 = t;
        } else {
            t_op2 = t_op;
        }

        // DTX-CNG.
        if *mode == MRDTX {
            residu(&a[3 * (M + 1)..], &old_speech, SPEECH, &mut old_exc[EXC..], L_FRAME);
            for i in 0..L_FRAME {
                exc2[i] = shr(old_exc[EXC + i], q_new);
            }
            let mut l: i32 = 0;
            for &e in exc2.iter() {
                l = l.wrapping_add((e as i32 * e as i32) << 1);
            }
            l >>= 1;
            self.dtx.buffer(&isf, l, codec_mode);
            self.dtx.enc(&mut isf, &mut exc2, prms);
            isf_isp(&isf, &mut ispnew_q, M);
            isp_az(&ispnew_q, &mut aq, M, false);
            for i_subfr in (0..L_FRAME).step_by(L_SUBFR) {
                let aq0: [i16; M + 1] = aq[..M + 1].try_into().unwrap();
                let s16: [i16; L_SUBFR16K] = speech16k[i_subfr * 5 / 4..i_subfr * 5 / 4 + L_SUBFR16K].try_into().unwrap();
                self.synthesis(&aq0, &mut exc2[i_subfr..i_subfr + L_SUBFR], 0, &s16);
            }
            self.isfold = isf;
            self.reset(false);
            self.old_speech.copy_from_slice(&old_speech[L_FRAME..]);
            self.old_wsp.copy_from_slice(&old_wsp[L_FRAME / OPL_DECIM..L_FRAME / OPL_DECIM + PIT_MAX / OPL_DECIM]);
            return;
        }

        // ACELP: quantize the ISFs.
        if ser_size <= NBBITS_7K {
            quant::qpisf_2s_36b(&mut isf, &mut self.past_isfq, &mut indice, 4);
            parm_serial(indice[0], 8, prms);
            parm_serial(indice[1], 8, prms);
            parm_serial(indice[2], 7, prms);
            parm_serial(indice[3], 7, prms);
            parm_serial(indice[4], 6, prms);
        } else {
            quant::qpisf_2s_46b(&mut isf, &mut self.past_isfq, &mut indice, 4);
            parm_serial(indice[0], 8, prms);
            parm_serial(indice[1], 8, prms);
            parm_serial(indice[2], 6, prms);
            parm_serial(indice[3], 7, prms);
            parm_serial(indice[4], 7, prms);
            parm_serial(indice[5], 5, prms);
            parm_serial(indice[6], 5, prms);
        }

        let mut l: i32 = 0;
        for i in 0..M - 1 {
            let t = isf[i].wrapping_sub(self.isfold[i]) as i32;
            l = l.wrapping_add((t * t) << 1);
        }
        let mut tmp = extract_h(l_shl2(l, 8));
        tmp = ((tmp as i32 * 26214) >> 15) as i16;
        tmp = 20480i16.wrapping_sub(tmp);
        let mut stab_fac = shl(tmp, 1);
        if stab_fac < 0 {
            stab_fac = 0;
        }
        self.isfold = isf;

        isf_isp(&isf, &mut ispnew_q, M);
        if self.first_frame != 0 {
            self.first_frame = 0;
            self.ispold_q = ispnew_q;
        }
        int_isp(&self.ispold_q, &ispnew_q, &INTERPOL_FRAC, &mut aq);
        self.ispold_q = ispnew_q;

        for (k, i_subfr) in (0..L_FRAME).step_by(L_SUBFR).enumerate() {
            residu(&aq[k * (M + 1)..], &old_speech, SPEECH + i_subfr, &mut old_exc[EXC + i_subfr..], L_SUBFR);
        }

        if vad_flag == 0 {
            for i in 0..L_FRAME {
                exc2[i] = old_exc[EXC + i] >> q_new;
            }
            let mut l: i32 = 0;
            for &e in exc2.iter() {
                l = l.wrapping_add((e as i32 * e as i32) << 1);
            }
            l >>= 1;
            self.dtx.buffer(&isf, l, codec_mode);
        }

        let mut t0_min = t_op - 8;
        if t0_min < PIT_MIN {
            t0_min = PIT_MIN;
        }
        let mut t0_max = t0_min + 15;
        if t0_max > PIT_MAX as i16 {
            t0_max = PIT_MAX as i16;
            t0_min = t0_max - 15;
        }

        for (k, i_subfr) in (0..L_FRAME).step_by(L_SUBFR).enumerate() {
            let pa = &a[k * (M + 1)..(k + 1) * (M + 1)];
            let paq: [i16; M + 1] = aq[k * (M + 1)..(k + 1) * (M + 1)].try_into().unwrap();
            let mut pit_flag = i_subfr;
            if i_subfr == 2 * L_SUBFR && ser_size > NBBITS_7K {
                pit_flag = 0;
                t0_min = t_op2 - 8;
                if t0_min < PIT_MIN {
                    t0_min = PIT_MIN;
                }
                t0_max = t0_min + 15;
                if t0_max > PIT_MAX as i16 {
                    t0_max = PIT_MAX as i16;
                    t0_min = t0_max - 15;
                }
            }

            // Target vector for pitch search.
            for i in 0..M {
                error[i] = old_speech[SPEECH + i + i_subfr - M].wrapping_sub(self.mem_syn[i]);
            }
            residu(&paq, &old_speech, SPEECH + i_subfr, &mut old_exc[EXC + i_subfr..], L_SUBFR);
            {
                let (mem, y) = error.split_at_mut(M);
                syn_filt(&paq, &old_exc[EXC + i_subfr..], y, L_SUBFR, mem, false);
            }
            weight_a(pa, &mut ap, GAMMA1, M);
            residu(&ap, &error, M, &mut xn, L_SUBFR);
            deemph2(&mut xn, TILT_FAC, &mut self.mem_w0);

            // Target in residual domain cn[].
            let mut codebuf = [0i16; M + L_SUBFR];
            codebuf[M..M + L_SUBFR / 2].copy_from_slice(&xn[..L_SUBFR / 2]);
            let mut t = 0;
            preemph2(&mut codebuf[M..M + L_SUBFR / 2], TILT_FAC, &mut t);
            weight_a(pa, &mut ap, GAMMA1, M);
            {
                let x: [i16; L_SUBFR / 2] = codebuf[M..M + L_SUBFR / 2].try_into().unwrap();
                let (mem, y) = codebuf.split_at_mut(M);
                syn_filt(&ap, &x, y, L_SUBFR / 2, mem, false);
            }
            residu(&paq, &codebuf, M, &mut cn, L_SUBFR / 2);
            cn[L_SUBFR / 2..].copy_from_slice(&old_exc[EXC + i_subfr + L_SUBFR / 2..EXC + i_subfr + L_SUBFR]);

            // Impulse response of the weighted synthesis filter.
            error = [0; M + L_SUBFR];
            weight_a(pa, &mut error[M..], GAMMA1, M);
            for i in 0..L_SUBFR {
                let mut l = (error[M + i] as i32) << 14;
                for kk in 1..=M {
                    l = l.wrapping_sub(paq[kk] as i32 * error[M + i - kk] as i32);
                }
                let v = vo_round(l.wrapping_shl(4));
                h1[i] = v;
                error[M + i] = v;
            }
            let mut t = 0;
            deemph2(&mut h1, TILT_FAC, &mut t);
            let mut h2 = h1;
            scale_sig(&mut h2, -2);
            scale_sig(&mut xn, shift);
            scale_sig(&mut h1, 1 + shift);

            // Closed-loop fractional pitch search.
            let (mut t0, t0_frac);
            if ser_size <= NBBITS_9K {
                (t0, t0_frac) = pitch_search::pitch_fr4(&old_exc, EXC + i_subfr, &xn, &h1, t0_min, t0_max, pit_flag, PIT_MIN, PIT_FR1_8B);
                if pit_flag == 0 {
                    let index = if t0 < PIT_FR1_8B {
                        (t0 << 1) + (t0_frac >> 1) - (PIT_MIN << 1)
                    } else {
                        (t0 - PIT_FR1_8B) + ((PIT_FR1_8B - PIT_MIN) * 2)
                    };
                    parm_serial(index, 8, prms);
                    t0_min = t0 - 8;
                    if t0_min < PIT_MIN {
                        t0_min = PIT_MIN;
                    }
                    t0_max = t0_min + 15;
                    if t0_max > PIT_MAX as i16 {
                        t0_max = PIT_MAX as i16;
                        t0_min = t0_max - 15;
                    }
                } else {
                    let i = t0 - t0_min;
                    let index = (i << 1) + (t0_frac >> 1);
                    parm_serial(index, 5, prms);
                }
            } else {
                (t0, t0_frac) = pitch_search::pitch_fr4(&old_exc, EXC + i_subfr, &xn, &h1, t0_min, t0_max, pit_flag, PIT_FR2, PIT_FR1_9B);
                if pit_flag == 0 {
                    let index = if t0 < PIT_FR2 {
                        ((t0 << 2) + t0_frac) - (PIT_MIN << 2)
                    } else if t0 < PIT_FR1_9B {
                        (((t0 << 1) + (t0_frac >> 1)) - (PIT_FR2 << 1)) + ((PIT_FR2 - PIT_MIN) << 2)
                    } else {
                        ((t0 - PIT_FR1_9B) + ((PIT_FR2 - PIT_MIN) << 2)) + ((PIT_FR1_9B - PIT_FR2) << 1)
                    };
                    parm_serial(index, 9, prms);
                    t0_min = t0 - 8;
                    if t0_min < PIT_MIN {
                        t0_min = PIT_MIN;
                    }
                    t0_max = t0_min + 15;
                    if t0_max > PIT_MAX as i16 {
                        t0_max = PIT_MAX as i16;
                        t0_min = t0_max - 15;
                    }
                } else {
                    let i = t0 - t0_min;
                    let index = (i << 2) + t0_frac;
                    parm_serial(index, 6, prms);
                }
            }

            let clip_gain = self.gp_clip[0] < 154 && self.gp_clip[1] > 14746;

            pred_lt4(&mut old_exc, EXC + i_subfr, t0, t0_frac, L_SUBFR + 1);
            let gain1;
            if ser_size > NBBITS_9K {
                convolve(&old_exc[EXC + i_subfr..], &h1, &mut y1);
                let mut g = g_pitch(&xn, &y1, &mut g_coeff, L_SUBFR);
                if clip_gain && g > GP_CLIP {
                    g = GP_CLIP;
                }
                gain1 = g;
                updt_tar(&xn, &mut dn, &y1, gain1, L_SUBFR);
            } else {
                gain1 = 0;
            }

            // Pitch excitation filtered by a 1st order LP filter.
            for i in 0..L_SUBFR / 2 {
                let s = EXC + i_subfr - 1 + 2 * i;
                let e = |j: usize| old_exc[s + j] as i32;
                let l0 = 5898 * e(0) + 20972 * e(1) + 5898 * e(2);
                let l1 = 5898 * e(1) + 20972 * e(2) + 5898 * e(3);
                code[2 * i] = ((l0 + 0x4000) >> 15) as i16;
                code[2 * i + 1] = ((l1 + 0x4000) >> 15) as i16;
            }
            convolve(&code, &h1, &mut y2);
            let mut gain2 = g_pitch(&xn, &y2, &mut g_coeff2, L_SUBFR);
            if clip_gain && gain2 > GP_CLIP {
                gain2 = GP_CLIP;
            }
            updt_tar(&xn, &mut xn2, &y2, gain2, L_SUBFR);

            let mut select = 0;
            if ser_size > NBBITS_9K {
                let mut l: i32 = 0;
                for i in 0..L_SUBFR {
                    l = l.wrapping_add(dn[i] as i32 * dn[i] as i32);
                    l = l.wrapping_sub(xn2[i] as i32 * xn2[i] as i32);
                }
                if l <= 0 {
                    select = 1;
                }
                parm_serial(select, 1, prms);
            }
            let mut gain_pit;
            if select == 0 {
                gain_pit = gain2;
                old_exc[EXC + i_subfr..EXC + i_subfr + L_SUBFR].copy_from_slice(&code);
                y1 = y2;
                g_coeff = g_coeff2;
            } else {
                gain_pit = gain1;
                xn2 = dn;
            }

            updt_tar_inplace(&mut cn, &old_exc[EXC + i_subfr..], gain_pit, L_SUBFR);
            scale_sig(&mut cn, shift);

            let mut t = 0;
            preemph(&mut h2, self.tilt_code, &mut t);
            if t0_frac > 2 {
                t0 += 1;
            }
            pit_shrp(&mut h2, t0, PIT_SHARP, L_SUBFR);

            // Innovative codebook search.
            cor_h_x(&h2, &xn2, &mut dn);
            if ser_size <= NBBITS_7K {
                let idx = acelp::acelp_2t64_fx(&mut dn, &cn, &h2, &mut code, &mut y2);
                parm_serial(idx, 12, prms);
            } else {
                let (nb, sizes): (i16, &[usize]) = if ser_size <= NBBITS_9K {
                    (20, &[5, 5, 5, 5])
                } else if ser_size <= NBBITS_12K {
                    (36, &[9, 9, 9, 9])
                } else if ser_size <= NBBITS_14K {
                    (44, &[13, 13, 9, 9])
                } else if ser_size <= NBBITS_16K {
                    (52, &[13, 13, 13, 13])
                } else if ser_size <= NBBITS_18K {
                    (64, &[2, 2, 2, 2, 14, 14, 14, 14])
                } else if ser_size <= NBBITS_20K {
                    (72, &[10, 10, 2, 2, 10, 10, 14, 14])
                } else {
                    (88, &[11, 11, 11, 11, 11, 11, 11, 11])
                };
                acelp::acelp_4t64_fx(&mut dn, &cn, &h2, &mut code, &mut y2, nb, ser_size, &mut indice);
                for (i, &n) in sizes.iter().enumerate() {
                    parm_serial(indice[i], n, prms);
                }
            }

            let mut t = 0;
            preemph(&mut code, self.tilt_code, &mut t);
            pit_shrp(&mut code, t0, PIT_SHARP, L_SUBFR);

            // Gains.
            let mut l_gain_code: i32 = 0;
            let nbits = if ser_size <= NBBITS_9K { 6 } else { 7 };
            let index = gain::q_gain2(
                &xn,
                &y1,
                q_new + shift,
                &y2,
                &code,
                &g_coeff,
                L_SUBFR,
                nbits,
                &mut gain_pit,
                &mut l_gain_code,
                clip_gain,
                &mut self.qua_gain,
            );
            parm_serial(index, nbits as usize, prms);
            gp_clip_test_gain_pit(gain_pit, &mut self.gp_clip);
            let l = l_shl(l_gain_code, q_new);
            let mut gain_code = extract_h(l_add(l, 0x8000));

            exc2[..L_SUBFR].copy_from_slice(&old_exc[EXC + i_subfr..EXC + i_subfr + L_SUBFR]);
            scale_sig(&mut exc2[..L_SUBFR], shift);
            let voice_fac = voice_factor(&exc2, shift, gain_pit, &code, gain_code, L_SUBFR);
            self.tilt_code = ((voice_fac >> 2) as i32 + 8192) as i16;

            let mut l = (gain_code as i32 * y2[L_SUBFR - 1] as i32) << 1;
            l = l_shl(l, 5 + shift);
            l = l_negate(l);
            l = l.wrapping_add((xn[L_SUBFR - 1] as i32 * 16384) << 1);
            l = l.wrapping_sub((y1[L_SUBFR - 1] as i32 * gain_pit as i32) << 1);
            l = l_shl(l, 1 - shift);
            self.mem_w0 = extract_h(l_add(l, 0x8000));

            if ser_size >= NBBITS_24K {
                exc2[..L_SUBFR].copy_from_slice(&old_exc[EXC + i_subfr..EXC + i_subfr + L_SUBFR]);
            }
            for i in 0..L_SUBFR {
                let mut l = (gain_code as i32 * code[i] as i32) << 1;
                l = l.wrapping_shl(5);
                l = l.wrapping_add((old_exc[EXC + i + i_subfr] as i32 * gain_pit as i32) << 1);
                l = l_shl2(l, 1);
                old_exc[EXC + i + i_subfr] = extract_h(l_add(l, 0x8000));
            }
            syn_filt(&paq, &old_exc[EXC + i_subfr..], &mut synth, L_SUBFR, &mut self.mem_syn, true);

            if ser_size >= NBBITS_24K {
                let (gc, gc_lo) = l_extract(l_gain_code);
                gain_code = gc;
                let gain_code_lo = gc_lo;
                // Noise enhancer.
                let tmp = (16384 - (voice_fac >> 1) as i32) as i16;
                let fac = ((stab_fac as i32 * tmp as i32) >> 15) as i16;
                let mut l = l_gain_code;
                if l < self.l_gc_thres {
                    l = l.wrapping_add(mpy_32_16(gain_code, gain_code_lo, 6226));
                    if l > self.l_gc_thres {
                        l = self.l_gc_thres;
                    }
                } else {
                    l = mpy_32_16(gain_code, gain_code_lo, 27536);
                    if l < self.l_gc_thres {
                        l = self.l_gc_thres;
                    }
                }
                self.l_gc_thres = l;
                l_gain_code = mpy_32_16(gain_code, gain_code_lo, (32767 - fac as i32) as i16);
                let (gc, gc_lo) = l_extract(l);
                l_gain_code = l_gain_code.wrapping_add(mpy_32_16(gc, gc_lo, fac));

                // Pitch enhancer.
                let tmp = ((voice_fac >> 3) as i32 + 4096) as i32;
                let mut l = l_deposit_h(code[0]);
                l = l.wrapping_sub((code[1] as i32 * tmp) << 1);
                code2[0] = vo_round(l);
                for i in 1..L_SUBFR - 1 {
                    let mut l = l_deposit_h(code[i]);
                    l = l.wrapping_sub((code[i + 1] as i32 * tmp) << 1);
                    l = l.wrapping_sub((code[i - 1] as i32 * tmp) << 1);
                    code2[i] = vo_round(l);
                }
                let mut l = l_deposit_h(code[L_SUBFR - 1]);
                l = l.wrapping_sub((code[L_SUBFR - 2] as i32 * tmp) << 1);
                code2[L_SUBFR - 1] = vo_round(l);

                let gain_code = vo_round(l_shl(l_gain_code, q_new));
                for i in 0..L_SUBFR {
                    let mut l = (code2[i] as i32 * gain_code as i32) << 1;
                    l = l.wrapping_shl(5);
                    l = l.wrapping_add((exc2[i] as i32 * gain_pit as i32) << 1);
                    l = l.wrapping_shl(1);
                    exc2[i] = vo_round(l);
                }
                let s16: [i16; L_SUBFR16K] = speech16k[i_subfr * 5 / 4..i_subfr * 5 / 4 + L_SUBFR16K].try_into().unwrap();
                let corr_gain = self.synthesis(&paq, &mut exc2[..L_SUBFR], q_new, &s16);
                parm_serial(corr_gain, 4, prms);
            }
        }

        self.old_speech.copy_from_slice(&old_speech[L_FRAME..]);
        self.old_wsp.copy_from_slice(&old_wsp[L_FRAME / OPL_DECIM..L_FRAME / OPL_DECIM + PIT_MAX / OPL_DECIM]);
        self.old_exc.copy_from_slice(&old_exc[L_FRAME..L_FRAME + PIT_MAX + L_INTERPOL]);
    }

    /// Synthesis at 16 kHz with HF extension; returns the HF gain index.
    fn synthesis(&mut self, aq: &[i16; M + 1], exc: &mut [i16], q_new: i16, synth16k: &[i16; L_SUBFR16K]) -> i16 {
        let mut synth_hi = [0i16; M + L_SUBFR];
        let mut synth_lo = [0i16; M + L_SUBFR];
        let mut synth = [0i16; L_SUBFR];
        let mut hf = [0i16; L_SUBFR16K];
        let mut ap = [0i16; M + 1];

        synth_hi[..M].copy_from_slice(&self.mem_syn_hi);
        synth_lo[..M].copy_from_slice(&self.mem_syn_lo);
        syn_filt_32(aq, exc, q_new, &mut synth_hi, &mut synth_lo, L_SUBFR);
        self.mem_syn_hi.copy_from_slice(&synth_hi[L_SUBFR..]);
        self.mem_syn_lo.copy_from_slice(&synth_lo[L_SUBFR..]);
        deemph_32(&synth_hi[M..], &synth_lo[M..], &mut synth, PREEMPH_FAC, L_SUBFR, &mut self.mem_deemph);
        hp50_12k8(&mut synth, &mut self.mem_sig_out);

        let mut hf_sp = *synth16k;

        // HF noise synthesis.
        for v in hf.iter_mut() {
            *v = random(&mut self.seed2) >> 3;
        }
        scale_sig(&mut exc[..L_SUBFR], -3);
        let q_new = q_new - 3;
        let mut exp_ener = 0i16;
        let ener = extract_h(dot_product12(exc, exc, L_SUBFR, &mut exp_ener));
        exp_ener = exp_ener.wrapping_sub(q_new.wrapping_add(q_new));
        let mut exp = 0i16;
        let mut tmp = extract_h(dot_product12(&hf, &hf, L_SUBFR16K, &mut exp));
        if tmp > ener {
            tmp >>= 1;
            exp += 1;
        }
        let mut l = l_deposit_h(div_s(tmp, ener));
        exp = exp.wrapping_sub(exp_ener);
        isqrt_n(&mut l, &mut exp);
        l = l_shl(l, exp.wrapping_add(1));
        let tmp = extract_h(l);
        for v in hf.iter_mut() {
            *v = ((*v as i32 * tmp as i32) >> 15) as i16;
        }

        hp400_12k8(&mut synth, &mut self.mem_hp400);
        let mut l: i32 = 1;
        for &s in synth.iter() {
            l = l.wrapping_add((s as i32 * s as i32) << 1);
        }
        let exp = norm_l(l);
        let ener = extract_h(l.wrapping_shl(exp as u32));
        let mut l: i32 = 1;
        for i in 1..L_SUBFR {
            l = l.wrapping_add((synth[i] as i32 * synth[i - 1] as i32) << 1);
        }
        let tmp = extract_h(l.wrapping_shl(exp as u32));
        let fac = if tmp > 0 { div_s(tmp, ener) } else { 0 };
        let gain1 = (32767 - fac as i32) as i16;
        let mut gain2 = ((gain1 as i32 * 20480) >> 15) as i16;
        gain2 = shl(gain2, 1);
        let (weight1, weight2): (i32, i32) = if self.vad_hist > 0 { (0, 32767) } else { (32767, 0) };
        let mut tmp = ((weight1 * gain1 as i32) >> 15) as i16;
        tmp = (tmp as i32 + ((weight2 * gain2 as i32) >> 15)) as i16;
        if tmp != 0 {
            tmp = tmp.wrapping_add(1);
        }
        let mut hp_est_gain = tmp;
        if hp_est_gain < 3277 {
            hp_est_gain = 3277;
        }

        weight_a(aq, &mut ap, 19661, M);
        let hf_in = hf;
        syn_filt(&ap, &hf_in, &mut hf, L_SUBFR16K, &mut self.mem_syn_hf, true);
        filt_6k_7k(&mut hf, &mut self.mem_hf);
        filt_6k_7k(&mut hf_sp, &mut self.mem_hf2);
        scale_sig(&mut hf_sp, -1);
        let mut exp_ener = 0i16;
        let ener = extract_h(dot_product12(&hf_sp, &hf_sp, L_SUBFR16K, &mut exp_ener));
        let mut exp = 0i16;
        let mut tmp = extract_h(dot_product12(&hf, &hf, L_SUBFR16K, &mut exp));
        if tmp > ener {
            tmp >>= 1;
            exp += 1;
        }
        let mut l = l_deposit_h(div_s(tmp, ener));
        exp = exp.wrapping_sub(exp_ener);
        isqrt_n(&mut l, &mut exp);
        l = l_shl(l, exp);
        let hp_calc_gain = extract_h(l);

        let l = ((self.dtx.dtx_hangover_count as i32 * 4681) << 1).wrapping_shl(15);
        self.gain_alpha = ((self.gain_alpha as i32 * extract_h(l) as i32) >> 15) as i16;
        if self.dtx.dtx_hangover_count > 6 {
            self.gain_alpha = 32767;
        }
        hp_est_gain >>= 1;
        let hp_corr_gain = (((hp_calc_gain as i32 * self.gain_alpha as i32) >> 15)
            + (((32767 - self.gain_alpha as i32) * hp_est_gain as i32) >> 15)) as i16;
        let mut dist_min: i16 = 32767;
        let mut hp_gain_ind = 0;
        for (i, &g) in HP_GAIN.iter().enumerate() {
            let d = hp_corr_gain as i32 - g as i32;
            let dist = ((d * d) >> 15) as i16;
            if dist_min > dist {
                dist_min = dist;
                hp_gain_ind = i as i16;
            }
        }
        hp_gain_ind
    }
}
