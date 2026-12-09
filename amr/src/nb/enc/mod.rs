//! The AMR-NB encoder (opencore `amr_nb/enc`: `sp_enc.cpp`, `cod_amr.cpp`, `pre_proc.cpp`,
//! `pre_big.cpp`, `spreproc.cpp`, `spstproc.cpp`, `prm2bits.cpp`, `sid_sync.cpp`,
//! `amrencode.cpp`, `ets_to_wmf.cpp`).

mod cbsearch;
mod dtx;
mod gain;
mod lpc;
mod pitch_fr;
mod pitch_ol;
mod vad;

use super::common::*;
use super::tables::*;
use cbsearch::cbsearch;
use dtx::{DtxEnc, TonStab};
use gain::{GainOut, GainQuant};
use lpc::Levinson;
use pitch_fr::{cl_ltp, convolve, PitchFr};
use pitch_ol::{ol_ltp, PitchOlWght};
use vad::Vad;

const L_TOTAL: usize = 320;
const L_WINDOW: usize = 240;
const L_NEXT: usize = 40;
const PM: usize = PIT_MAX as usize;

// offsets into the state buffers
const NEW_SPEECH: usize = L_TOTAL - L_FRAME; // in old_speech
const SPEECH: usize = NEW_SPEECH - L_NEXT;
const P_WINDOW: usize = L_TOTAL - L_WINDOW;
const P_WINDOW_12K2: usize = P_WINDOW - L_NEXT;
const WSP: usize = PM; // in old_wsp
const EXC: usize = PM + L_INTERPOL; // in old_exc
const ZERO: usize = MP1; // in ai_zero
const ERROR: usize = M; // in mem_err
const H1: usize = L_SUBFR; // in hvec

static GAMMA1: [i16; M] = [30802, 28954, 27217, 25584, 24049, 22606, 21250, 19975, 18777, 17650];
static GAMMA1_12K2: [i16; M] = [29491, 26542, 23888, 21499, 19349, 17414, 15672, 14105, 12694, 11425];
static GAMMA2: [i16; M] = [19661, 11797, 7078, 4247, 2548, 1529, 917, 550, 330, 198];

#[derive(Clone)]
struct PreProcess {
    y2_hi: i16,
    y2_lo: i16,
    y1_hi: i16,
    y1_lo: i16,
    x0: i16,
    x1: i16,
}

impl PreProcess {
    fn new() -> Self {
        PreProcess { y2_hi: 0, y2_lo: 0, y1_hi: 0, y1_lo: 0, x0: 0, x1: 0 }
    }

    /// High-pass filter and downscaling, in place.
    fn run(&mut self, signal: &mut [i16]) {
        let mut x_n_2 = self.x1;
        let mut x_n_1 = self.x0;
        for s in signal.iter_mut() {
            let mut l: i32 = self.y1_hi as i32 * 7807;
            l = l.wrapping_add((self.y1_lo as i32 * 7807) >> 15);
            l = l.wrapping_add(self.y2_hi as i32 * -3733);
            self.y2_hi = self.y1_hi;
            l = l.wrapping_add((self.y2_lo as i32 * -3733) >> 15);
            self.y2_lo = self.y1_lo;
            l = l.wrapping_add(x_n_2 as i32 * 1899);
            x_n_2 = x_n_1;
            l = l.wrapping_add(x_n_1 as i32 * -3798);
            x_n_1 = *s;
            l = l.wrapping_add(x_n_1 as i32 * 1899);
            *s = (l.wrapping_add(0x800) >> 12) as i16;
            self.y1_hi = (l >> 12) as i16;
            self.y1_lo = ((l << 3).wrapping_sub((self.y1_hi as i32) << 15)) as i16;
        }
        self.x1 = x_n_2;
        self.x0 = x_n_1;
    }
}

#[derive(Clone)]
struct SidSync {
    sid_update_rate: i16,
    sid_update_counter: i16,
    sid_handover_debt: i16,
    prev_ft: TxType,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TxType {
    SpeechGood,
    SidFirst,
    SidUpdate,
    NoData,
}

impl SidSync {
    fn new() -> Self {
        SidSync { sid_update_rate: 8, sid_update_counter: 3, sid_handover_debt: 0, prev_ft: TxType::SpeechGood }
    }

    fn sync(&mut self, mode: Mode) -> TxType {
        let t;
        if mode == MRDTX {
            self.sid_update_counter -= 1;
            if self.prev_ft == TxType::SpeechGood {
                t = TxType::SidFirst;
                self.sid_update_counter = 3;
            } else if self.sid_handover_debt > 0 && self.sid_update_counter > 2 {
                t = TxType::SidUpdate;
                self.sid_handover_debt -= 1;
            } else if self.sid_update_counter == 0 {
                t = TxType::SidUpdate;
                self.sid_update_counter = self.sid_update_rate;
            } else {
                t = TxType::NoData;
            }
        } else {
            self.sid_update_counter = self.sid_update_rate;
            t = TxType::SpeechGood;
        }
        self.prev_ft = t;
        t
    }
}

/// opencore `cod_amrState`, plus the pre-processing and SID sync states.
#[derive(Clone)]
pub struct SpeechEncoder {
    dtx: bool,
    pre: PreProcess,
    sid: SidSync,
    old_speech: [i16; L_TOTAL],
    old_wsp: [i16; L_FRAME + PM],
    old_lags: [i16; 5],
    ol_gain_flg: [i16; 2],
    old_exc: [i16; L_FRAME + PM + L_INTERPOL],
    ai_zero: [i16; L_SUBFR + MP1],
    hvec: [i16; L_SUBFR * 2],
    lev: Levinson,
    lsp: LspState,
    pitch: PitchFr,
    gain: GainQuant,
    ol_wght: PitchOlWght,
    ton: TonStab,
    vad: Vad,
    dtx_enc: DtxEnc,
    mem_syn: [i16; M],
    mem_w0: [i16; M],
    mem_w: [i16; M],
    mem_err: [i16; M + L_SUBFR],
    sharp: i16,
    overflow: bool,
}

#[allow(clippy::too_many_arguments)]
fn pre_big(mode: Mode, a_t: &[i16], frame_offset: usize, speech: &[i16], mem_w: &mut [i16; M], wsp: &mut [i16]) {
    let g1: &[i16] = if mode <= MR795 { &GAMMA1 } else { &GAMMA1_12K2 };
    let mut a_off = if frame_offset > 0 { MP1 << 1 } else { 0 };
    let mut off = frame_offset;
    let mut ap1 = [0i16; MP1];
    let mut ap2 = [0i16; MP1];
    for _ in 0..2 {
        weight_ai(&a_t[a_off..], g1, &mut ap1);
        weight_ai(&a_t[a_off..], &GAMMA2, &mut ap2);
        residu(&ap1, speech, SPEECH + off, &mut wsp[WSP + off..], L_SUBFR);
        syn_filt_inplace(&ap2, &mut wsp[WSP + off..], L_SUBFR, mem_w, true);
        a_off += MP1;
        off += L_SUBFR;
    }
}

/// opencore `subframePreProc`. `speech[so..]` is the subframe (history before it).
#[allow(clippy::too_many_arguments)]
fn subframe_pre_proc(
    mode: Mode,
    a: &[i16],
    aq: &[i16],
    speech: &[i16],
    so: usize,
    mem_err: &mut [i16; M + L_SUBFR],
    mem_w0: &mut [i16; M],
    ai_zero: &mut [i16; L_SUBFR + MP1],
    exc: &mut [i16],
    hvec: &mut [i16; 2 * L_SUBFR],
    xn: &mut [i16; L_SUBFR],
    res2: &mut [i16; L_SUBFR],
) {
    let g1: &[i16] = if mode == MR122 || mode == MR102 { &GAMMA1_12K2 } else { &GAMMA1 };
    let mut ap1 = [0i16; MP1];
    let mut ap2 = [0i16; MP1];
    weight_ai(a, g1, &mut ap1);
    weight_ai(a, &GAMMA2, &mut ap2);
    ai_zero[..MP1].copy_from_slice(&ap1);
    {
        let (x, zero) = ai_zero.split_at_mut(ZERO);
        let mut x40 = [0i16; L_SUBFR];
        x40[..MP1].copy_from_slice(&x[..MP1]);
        x40[MP1..].copy_from_slice(&zero[..L_SUBFR - MP1]);
        syn_filt(aq, &x40, &mut hvec[H1..], L_SUBFR, zero, false);
        syn_filt_inplace(&ap2, &mut hvec[H1..], L_SUBFR, zero, false);
    }
    residu(aq, speech, so, res2, L_SUBFR);
    exc[..L_SUBFR].copy_from_slice(res2);
    {
        let (mem, err) = mem_err.split_at_mut(ERROR);
        syn_filt(aq, exc, err, L_SUBFR, mem, false);
    }
    residu(&ap1, mem_err, ERROR, xn, L_SUBFR);
    syn_filt_inplace(&ap2, xn, L_SUBFR, mem_w0, false);
}

/// opencore `subframePostProc`.
#[allow(clippy::too_many_arguments)]
fn subframe_post_proc(
    speech: &[i16],
    mode: Mode,
    i_subfr: usize,
    gain_pit: i16,
    gain_code: i16,
    aq: &[i16],
    synth: &mut [i16; L_FRAME],
    xn: &[i16],
    code: &[i16],
    y1: &[i16],
    y2: &[i16],
    mem_syn: &mut [i16; M],
    mem_err: &mut [i16; M + L_SUBFR],
    mem_w0: &mut [i16; M],
    exc: &mut [i16],
    sharp: &mut i16,
) {
    let (temp_shift, k_shift, pitch_fac) = if mode != MR122 { (1, 16 - 2 - 1, gain_pit) } else { (2, 16 - 4 - 1, gain_pit >> 1) };
    *sharp = if gain_pit < SHARPMAX { gain_pit } else { SHARPMAX };
    for i in 0..L_SUBFR {
        let e = EXC + i_subfr + i;
        let mut l = (exc[e] as i32 * pitch_fac as i32) << 1;
        l = l.wrapping_add((code[i] as i32 * gain_code as i32) << 1);
        l <<= temp_shift;
        exc[e] = (l.wrapping_add(0x8000) >> 16) as i16;
    }
    syn_filt(aq, &exc[EXC + i_subfr..], &mut synth[i_subfr..], L_SUBFR, mem_syn, true);
    for (j, i) in (L_SUBFR - M..L_SUBFR).enumerate() {
        mem_err[j] = speech[SPEECH + i_subfr + i].wrapping_sub(synth[i_subfr + i]);
        let mut temp = ((y1[i] as i32 * gain_pit as i32) >> 14) as i16;
        temp = temp.wrapping_add(((y2[i] as i32 * gain_code as i32) >> k_shift) as i16);
        mem_w0[j] = xn[i].wrapping_sub(temp);
    }
}

impl SpeechEncoder {
    pub fn new(dtx: bool) -> Self {
        SpeechEncoder {
            dtx,
            pre: PreProcess::new(),
            sid: SidSync::new(),
            old_speech: [0; L_TOTAL],
            old_wsp: [0; L_FRAME + PM],
            old_lags: [40; 5],
            ol_gain_flg: [0; 2],
            old_exc: [0; L_FRAME + PM + L_INTERPOL],
            ai_zero: [0; L_SUBFR + MP1],
            hvec: [0; L_SUBFR * 2],
            lev: Levinson::new(),
            lsp: LspState::new(),
            pitch: PitchFr::new(),
            gain: GainQuant::new(),
            ol_wght: PitchOlWght::new(),
            ton: TonStab::new(),
            vad: Vad::new(),
            dtx_enc: DtxEnc::new(),
            mem_syn: [0; M],
            mem_w0: [0; M],
            mem_w: [0; M],
            mem_err: [0; M + L_SUBFR],
            sharp: SHARPMIN,
            overflow: false,
        }
    }

    pub fn reset(&mut self) {
        *self = SpeechEncoder::new(self.dtx);
    }

    /// AMREncode (MIME/IETF storage format): returns the frame type and its bits.
    pub fn encode(&mut self, mode: Mode, pcm: &[i16; L_FRAME]) -> (u8, Vec<u8>) {
        let mut speech = [0i16; L_FRAME];
        for (d, s) in speech.iter_mut().zip(pcm) {
            *d = s & !7;
        }
        self.pre.run(&mut speech);
        let mut prm = [0i16; MAX_PRM_SIZE];
        let used_mode = self.cod_amr(mode, &speech, &mut prm);
        let mut serial = [0i16; MAX_SERIAL_SIZE];
        prm2bits(used_mode, &prm, &mut serial);
        let tx = self.sid.sync(used_mode);
        let ft = if tx != TxType::NoData { used_mode } else { 15 };
        if ft == MRDTX {
            if tx == TxType::SidFirst {
                serial[35] = 0;
            } else if tx == TxType::SidUpdate {
                serial[35] |= 1;
            }
            for i in 0..3 {
                serial[36 + i] = ((mode >> i) & 1) as i16;
            }
        }
        let nbits = NUM_OF_BITS[ft];
        let mut out = vec![0u8; nbits.div_ceil(8)];
        for i in 0..nbits {
            let b = if ft < MRDTX { serial[reorder_bits(ft)[i] as usize] } else { serial[i] };
            out[i >> 3] |= ((b & 1) as u8) << (7 - (i & 7));
        }
        (ft as u8, out)
    }

    /// opencore `cod_amr`; returns the used mode.
    fn cod_amr(&mut self, mode: Mode, new_speech: &[i16; L_FRAME], ana: &mut [i16; MAX_PRM_SIZE]) -> Mode {
        let o = &mut self.overflow;
        let mut a_t = [0i16; MP1 * 4];
        let mut aq_t = [0i16; MP1 * 4];
        let mut lsp_new = [0i16; M];
        let mut anap = 0usize;
        self.old_speech[NEW_SPEECH..].copy_from_slice(new_speech);
        let mut used_mode = mode;
        let compute_sid = if self.dtx {
            let vad_flag = self.vad.vad1(&self.old_speech, NEW_SPEECH, o);
            self.dtx_enc.tx_dtx_handler(vad_flag != 0, &mut used_mode, o)
        } else {
            false
        };
        lpc::lpc(&mut self.lev, mode, &self.old_speech[P_WINDOW..], &self.old_speech[P_WINDOW_12K2..], &mut a_t, o);
        self.lsp.lsp(mode, used_mode, &mut a_t, &mut aq_t, &mut lsp_new, ana, &mut anap);
        self.dtx_enc.dtx_buffer(&lsp_new, &self.old_speech[NEW_SPEECH..], o);
        let mut lsp_flag = false;
        if used_mode == MRDTX {
            self.dtx_enc.dtx_enc(compute_sid, &mut self.lsp.q_st, &mut self.gain.gc_pred, ana, &mut anap, o);
            self.old_exc[..PM + L_INTERPOL].fill(0);
            self.mem_w0 = [0; M];
            self.mem_err[..M].fill(0);
            self.ai_zero[ZERO..].fill(0);
            self.hvec[..L_SUBFR].fill(0);
            self.lsp = LspState::new();
            self.lsp.lsp_old = lsp_new;
            self.lsp.lsp_old_q = lsp_new;
            self.pitch = PitchFr::new();
            self.sharp = SHARPMIN;
        } else {
            lsp_flag = self.ton.check_lsp(&self.lsp.lsp_old);
        }

        let mut t_op = [0i16; 2];
        for (sub_nr, i_subfr) in [(0usize, 0usize), (1, L_FRAME / 2)] {
            pre_big(mode, &a_t, i_subfr, &self.old_speech, &mut self.mem_w, &mut self.old_wsp);
            if mode != MR475 && mode != MR515 {
                t_op[sub_nr] = ol_ltp(&mut self.ol_wght, &mut self.vad, mode, &self.old_wsp, WSP + i_subfr, &mut self.old_lags, &mut self.ol_gain_flg, sub_nr, self.dtx, o);
            }
        }
        if mode == MR475 || mode == MR515 {
            t_op[0] = ol_ltp(&mut self.ol_wght, &mut self.vad, mode, &self.old_wsp, WSP, &mut self.old_lags, &mut self.ol_gain_flg, 1, self.dtx, o);
            t_op[1] = t_op[0];
        }
        if self.dtx {
            self.vad.pitch_detection(&t_op, o);
        }

        if used_mode != MRDTX {
            self.subframes(used_mode, &a_t, &aq_t, &t_op, lsp_flag, ana, &mut anap);
            self.old_exc.copy_within(L_FRAME.., 0);
        }
        self.old_wsp.copy_within(L_FRAME.., 0);
        self.old_speech.copy_within(L_FRAME.., 0);
        used_mode
    }

    #[allow(clippy::too_many_arguments)]
    fn subframes(&mut self, used_mode: Mode, a_t: &[i16], aq_t: &[i16], t_op: &[i16; 2], lsp_flag: bool, ana: &mut [i16; MAX_PRM_SIZE], anap: &mut usize) {
        let o = &mut self.overflow;
        let mut xn = [0i16; L_SUBFR];
        let mut xn2 = [0i16; L_SUBFR];
        let mut code = [0i16; L_SUBFR];
        let mut y1 = [0i16; L_SUBFR];
        let mut y2 = [0i16; L_SUBFR];
        let mut g_coeff = [0i16; 6];
        let mut res = [0i16; L_SUBFR];
        let mut xn_sf0 = [0i16; L_SUBFR];
        let mut y2_sf0 = [0i16; L_SUBFR];
        let mut code_sf0 = [0i16; L_SUBFR];
        let mut h1_sf0 = [0i16; L_SUBFR];
        let mut mem_syn_save = [0i16; M];
        let mut mem_w0_save = [0i16; M];
        let mut mem_err_save = [0i16; M];
        let mut sharp_save = 0i16;
        let mut synth = [0i16; L_FRAME];
        let (mut t0_sf0, mut t0_frac_sf0, mut i_subfr_sf0) = (0i16, 0i16, 0usize);
        let mut g = GainOut { sf0_gain_pit: 0, sf0_gain_cod: 0, gain_pit: 0, gain_cod: 0 };
        let mut even = false;
        for sub_nr in 0..4 {
            let i_subfr = sub_nr * L_SUBFR;
            let a = &a_t[sub_nr * MP1..];
            let aq = &aq_t[sub_nr * MP1..];
            even = !even;
            if even && used_mode == MR475 {
                mem_syn_save = self.mem_syn;
                mem_w0_save = self.mem_w0;
                mem_err_save.copy_from_slice(&self.mem_err[..M]);
                sharp_save = self.sharp;
            }
            {
                let mem_w0 = if used_mode != MR475 { &mut self.mem_w0 } else { &mut mem_w0_save };
                subframe_pre_proc(
                    used_mode,
                    a,
                    aq,
                    &self.old_speech,
                    SPEECH + i_subfr,
                    &mut self.mem_err,
                    mem_w0,
                    &mut self.ai_zero,
                    &mut self.old_exc[EXC + i_subfr..],
                    &mut self.hvec,
                    &mut xn,
                    &mut res,
                );
            }
            if used_mode == MR475 && even {
                h1_sf0.copy_from_slice(&self.hvec[H1..]);
            }
            let mut res2 = res;
            let (mut t0, mut t0_frac, mut gp_limit) = (0i16, 0i16, 0i16);
            cl_ltp(
                &mut self.pitch,
                &mut self.ton,
                used_mode,
                i_subfr,
                t_op,
                &self.hvec[H1..],
                &mut self.old_exc,
                EXC + i_subfr,
                &mut res2,
                &xn,
                lsp_flag,
                &mut xn2,
                &mut y1,
                &mut t0,
                &mut t0_frac,
                &mut g.gain_pit,
                &mut g_coeff,
                ana,
                anap,
                &mut gp_limit,
                o,
            );
            if sub_nr == 0 && self.ol_gain_flg[0] > 0 {
                self.old_lags[1] = t0;
            }
            if sub_nr == 3 && self.ol_gain_flg[1] > 0 {
                self.old_lags[0] = t0;
            }
            cbsearch(&xn2, &mut self.hvec, t0, self.sharp, g.gain_pit, &res2, &mut code, &mut y2, ana, anap, used_mode, sub_nr, o);
            self.gain.quant(
                used_mode,
                &res,
                &self.old_exc[EXC + i_subfr..],
                &code,
                &xn,
                &xn2,
                &y1,
                &y2,
                &g_coeff,
                even,
                gp_limit,
                &mut g,
                ana,
                anap,
                o,
            );
            self.ton.update_gp_clipping(g.gain_pit);
            if used_mode != MR475 {
                subframe_post_proc(
                    &self.old_speech,
                    used_mode,
                    i_subfr,
                    g.gain_pit,
                    g.gain_cod,
                    aq,
                    &mut synth,
                    &xn,
                    &code,
                    &y1,
                    &y2,
                    &mut self.mem_syn,
                    &mut self.mem_err,
                    &mut self.mem_w0,
                    &mut self.old_exc,
                    &mut self.sharp,
                );
            } else if even {
                i_subfr_sf0 = i_subfr;
                xn_sf0 = xn;
                y2_sf0 = y2;
                code_sf0 = code;
                t0_sf0 = t0;
                t0_frac_sf0 = t0_frac;
                subframe_post_proc(
                    &self.old_speech,
                    used_mode,
                    i_subfr,
                    g.gain_pit,
                    g.gain_cod,
                    aq,
                    &mut synth,
                    &xn,
                    &code,
                    &y1,
                    &y2,
                    &mut mem_syn_save,
                    &mut self.mem_err,
                    &mut mem_w0_save,
                    &mut self.old_exc,
                    &mut self.sharp,
                );
                self.sharp = sharp_save;
            } else {
                self.mem_err[..M].copy_from_slice(&mem_err_save);
                pred_lt_3or6(&mut self.old_exc, EXC + i_subfr_sf0, t0_sf0, t0_frac_sf0, L_SUBFR, true);
                convolve(&self.old_exc[EXC + i_subfr_sf0..], &h1_sf0, &mut y1, L_SUBFR);
                let aq_prev = &aq_t[(sub_nr - 1) * MP1..];
                subframe_post_proc(
                    &self.old_speech,
                    used_mode,
                    i_subfr_sf0,
                    g.sf0_gain_pit,
                    g.sf0_gain_cod,
                    aq_prev,
                    &mut synth,
                    &xn_sf0,
                    &code_sf0,
                    &y1,
                    &y2_sf0,
                    &mut self.mem_syn,
                    &mut self.mem_err,
                    &mut self.mem_w0,
                    &mut self.old_exc,
                    &mut sharp_save,
                );
                subframe_pre_proc(
                    used_mode,
                    a,
                    aq,
                    &self.old_speech,
                    SPEECH + i_subfr,
                    &mut self.mem_err,
                    &mut self.mem_w0,
                    &mut self.ai_zero,
                    &mut self.old_exc[EXC + i_subfr..],
                    &mut self.hvec,
                    &mut xn,
                    &mut res,
                );
                pred_lt_3or6(&mut self.old_exc, EXC + i_subfr, t0, t0_frac, L_SUBFR, true);
                convolve(&self.old_exc[EXC + i_subfr..], &self.hvec[H1..], &mut y1, L_SUBFR);
                subframe_post_proc(
                    &self.old_speech,
                    used_mode,
                    i_subfr,
                    g.gain_pit,
                    g.gain_cod,
                    aq,
                    &mut synth,
                    &xn,
                    &code,
                    &y1,
                    &y2,
                    &mut self.mem_syn,
                    &mut self.mem_err,
                    &mut self.mem_w0,
                    &mut self.old_exc,
                    &mut self.sharp,
                );
            }
        }
    }
}

fn prm2bits(mode: Mode, prm: &[i16], bits: &mut [i16]) {
    let nb = bitno(mode);
    let mut pos = 0;
    for (i, &n) in nb.iter().enumerate().take(PRMNO[mode]) {
        let n = n as usize;
        let mut v = prm[i];
        for k in (0..n).rev() {
            bits[pos + k] = v & 1;
            v >>= 1;
        }
        pos += n;
    }
}
