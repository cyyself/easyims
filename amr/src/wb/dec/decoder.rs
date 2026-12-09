//! The frame decoder (pvamrwbdecoder.cpp, synthesis_amr_wb.cpp).

use super::basic::*;
use super::bits::{Bits, MAX_BITS};
use super::dtx::*;
use super::exc::*;
use super::filt::*;
use super::lpc::*;
use super::{L_FRAME, L_INTERPOL, L_MEANBUF, L_SUBFR, L_SUBFR16K, M, M16K, PIT_MAX};

const NB_SUBFR: usize = 4;
const Q_MAX: i16 = 8;
const PIT_MIN: i16 = 34;
const PIT_FR2: i16 = 128;
const PIT_FR1_9B: i16 = 160;
const PIT_FR1_8B: i16 = 92;
const PIT_SHARP: i16 = 27853;
const PREEMPH_FAC: i16 = 22282;
const HIST: usize = PIT_MAX + L_INTERPOL; // 248

pub(super) const NBBITS_7K: i16 = 132;
pub(super) const NBBITS_9K: i16 = 177;
pub(super) const NBBITS_12K: i16 = 253;
pub(super) const NBBITS_14K: i16 = 285;
pub(super) const NBBITS_16K: i16 = 317;
pub(super) const NBBITS_18K: i16 = 365;
pub(super) const NBBITS_20K: i16 = 397;
pub(super) const NBBITS_24K: i16 = 477;
pub(super) const AMR_WB_COMPRESSED: [i16; 10] = [132, 177, 253, 285, 317, 365, 397, 461, 477, 35];

const INTERPOL_FRAC: [i16; NB_SUBFR] = [14746, 26214, 31457, 32767];
const ISP_INIT: [i16; M] = [
    32138, 30274, 27246, 23170, 18205, 12540, 6393, 0, -6393, -12540, -18205, -23170, -27246, -30274,
    -32138, 1475,
];
const ISF_INIT: [i16; M] = [
    1024, 2048, 3072, 4096, 5120, 6144, 7168, 8192, 9216, 10240, 11264, 12288, 13312, 14336, 15360,
    3840,
];
const HP_GAIN: [i16; 16] = [
    3624, 4673, 5597, 6479, 7425, 8378, 9324, 10264, 11210, 12206, 13391, 14844, 16770, 19655,
    24289, 32728,
];

pub(super) struct DecoderState {
    old_exc: [i16; HIST],
    ispold: [i16; M],
    isfold: [i16; M],
    isf_buf: [i16; L_MEANBUF * M],
    past_isfq: [i16; M],
    tilt_code: i16,
    q_old: i16,
    qsubfr: [i16; 4],
    l_gc_thres: i32,
    mem_syn_hi: [i16; M],
    mem_syn_lo: [i16; M],
    mem_deemph: i16,
    mem_sig_out: [i16; 6],
    mem_oversamp: [i16; 24],
    mem_syn_hf: [i16; M16K],
    mem_hf: [i16; 30],
    mem_hf3: [i16; 30],
    seed: i16,
    seed2: i16,
    old_t0: i16,
    old_t0_frac: i16,
    lag_hist: [i16; 5],
    dec_gain: [i16; 23],
    seed3: i16,
    disp_mem: [i16; 8],
    mem_hp400: [i16; 6],
    prev_bfi: i16,
    state: i16,
    first_frame: i16,
    dtx: DtxDecState,
    vad_hist: i16,
}

impl DecoderState {
    pub(super) fn new() -> Self {
        let mut st = DecoderState {
            old_exc: [0; HIST],
            ispold: [0; M],
            isfold: [0; M],
            isf_buf: [0; L_MEANBUF * M],
            past_isfq: [0; M],
            tilt_code: 0,
            q_old: 0,
            qsubfr: [0; 4],
            l_gc_thres: 0,
            mem_syn_hi: [0; M],
            mem_syn_lo: [0; M],
            mem_deemph: 0,
            mem_sig_out: [0; 6],
            mem_oversamp: [0; 24],
            mem_syn_hf: [0; M16K],
            mem_hf: [0; 30],
            mem_hf3: [0; 30],
            seed: 0,
            seed2: 0,
            old_t0: 0,
            old_t0_frac: 0,
            lag_hist: [0; 5],
            dec_gain: [0; 23],
            seed3: 0,
            disp_mem: [0; 8],
            mem_hp400: [0; 6],
            prev_bfi: 0,
            state: 0,
            first_frame: 0,
            dtx: DtxDecState::new(&ISF_INIT),
            vad_hist: 0,
        };
        st.reset(true);
        st
    }

    pub(super) fn reset(&mut self, reset_all: bool) {
        self.old_exc = [0; HIST];
        self.past_isfq = [0; M];
        self.old_t0_frac = 0;
        self.old_t0 = 64;
        self.first_frame = 1;
        self.l_gc_thres = 0;
        self.tilt_code = 0;
        self.disp_mem = [0; 8];
        self.q_old = Q_MAX;
        self.qsubfr = [Q_MAX; 4];
        if reset_all {
            dec_gain2_amr_wb_init(&mut self.dec_gain);
            self.mem_oversamp = [0; 24];
            self.mem_hf = [0; 30];
            self.mem_hf3 = [0; 30];
            self.mem_sig_out = [0; 6];
            self.mem_hp400 = [0; 6];
            init_lagconc(&mut self.lag_hist);
            self.ispold = ISP_INIT;
            self.isfold = ISF_INIT;
            for i in 0..L_MEANBUF {
                self.isf_buf[i * M..(i + 1) * M].copy_from_slice(&ISF_INIT);
            }
            self.mem_deemph = 0;
            self.seed = 21845;
            self.seed2 = 21845;
            self.seed3 = 21845;
            self.state = 0;
            self.prev_bfi = 0;
            self.mem_syn_hf = [0; M16K];
            self.mem_syn_hi = [0; M];
            self.mem_syn_lo = [0; M];
            self.dtx.reset(&ISF_INIT);
            self.vad_hist = 0;
        }
    }

    /// pvDecoder_AmrWb: `mode` is 0..=8.
    pub(super) fn decode(&mut self, mode: i16, bits: &[bool; MAX_BITS], synth16k: &mut [i16; 320], frame_type: i16) {
        let st = self;
        let mut prms = Bits::new(bits);
        let nb_bits = AMR_WB_COMPRESSED[(mode as usize).min(9)];
        let mut exc2 = [0i16; L_FRAME];
        let mut isf = [0i16; M];
        let mut ispnew = [0i16; M];
        let mut aq = [0i16; NB_SUBFR * (M + 1)];
        let mut hf_isf = [0i16; M16K];

        let new_dtx_state = st.dtx.rx_dtx_handler(frame_type);
        if new_dtx_state != SPEECH {
            st.dtx.dtx_dec(&mut exc2, new_dtx_state, &mut isf, &mut prms);
        }
        let (bfi, unusable_frame) = if frame_type == RX_SPEECH_BAD || frame_type == RX_SPEECH_PROBABLY_DEGRADED {
            (1i16, false)
        } else if frame_type == RX_NO_DATA || frame_type == RX_SPEECH_LOST {
            (1, true)
        } else {
            (0, false)
        };
        if bfi != 0 {
            st.state += 1;
            if st.state > 6 {
                st.state = 6;
            }
        } else {
            st.state >>= 1;
        }
        if st.dtx.dtx_global_state == DTX {
            st.state = 5;
            st.prev_bfi = 0;
        } else if st.dtx.dtx_global_state == DTX_MUTE {
            st.state = 5;
            st.prev_bfi = 1;
        }
        if new_dtx_state == SPEECH {
            let vad_flag = prms.bit();
            if bfi == 0 {
                if vad_flag == 0 {
                    st.vad_hist = add_int16(st.vad_hist, 1);
                } else {
                    st.vad_hist = 0;
                }
            }
        }

        if new_dtx_state != SPEECH {
            isf_isp(&isf, &mut ispnew, M);
            isp_az(&ispnew, &mut aq, M, true);
            for i_subfr in (0..L_FRAME).step_by(L_SUBFR) {
                let o = i_subfr * 5 / 4;
                st.synthesis(
                    &aq[..M + 1],
                    &mut exc2[i_subfr..i_subfr + L_SUBFR],
                    0,
                    &mut synth16k[o..o + L_SUBFR16K],
                    1,
                    &mut hf_isf,
                    nb_bits,
                    new_dtx_state,
                    bfi,
                );
            }
            st.reset(false);
            st.isfold = isf;
            st.prev_bfi = bfi;
            st.dtx.dtx_global_state = new_dtx_state;
            return;
        }

        // old_exc[0..HIST] is the past, exc == old_exc[HIST..]
        let mut old_exc = [0i16; L_FRAME + 1 + HIST];
        old_exc[..HIST].copy_from_slice(&st.old_exc);
        let mut ind = [0i16; 8];
        if nb_bits > NBBITS_7K {
            ind[0] = prms.parm(8);
            ind[1] = prms.parm(8);
            ind[2] = prms.parm(6);
            ind[3] = prms.parm(7);
            ind[4] = prms.parm(7);
            ind[5] = prms.parm(5);
            ind[6] = prms.parm(5);
            dpisf_2s_46b(&ind, &mut isf, &mut st.past_isfq, &st.isfold, &mut st.isf_buf, bfi != 0);
        } else {
            ind[0] = prms.parm(8);
            ind[1] = prms.parm(8);
            ind[2] = prms.parm(14);
            ind[3] = ind[2] & 0x7f;
            ind[2] >>= 7;
            ind[4] = prms.parm(6);
            dpisf_2s_36b(&ind, &mut isf, &mut st.past_isfq, &st.isfold, &mut st.isf_buf, bfi != 0);
        }
        isf_isp(&isf, &mut ispnew, M);
        if st.first_frame != 0 {
            st.first_frame = 0;
            st.ispold = ispnew;
        }
        interpolate_isp(&st.ispold, &ispnew, &INTERPOL_FRAC, &mut aq);
        st.ispold = ispnew;

        let mut l_tmp: i32 = 0;
        for i in 0..M - 1 {
            let tmp = sub_int16(isf[i], st.isfold[i]);
            l_tmp = mac_16by16_to_int32(l_tmp, tmp, tmp);
        }
        let mut tmp = extract_h(shl_int32(l_tmp, 8));
        tmp = mult_int16(tmp, 26214);
        tmp = 20480i16.wrapping_sub(tmp);
        let mut stab_fac = shl_int16(tmp, 1);
        if stab_fac < 0 {
            stab_fac = 0;
        }
        let isf_tmp = st.isfold;
        st.isfold = isf;

        let mut code = [0i16; L_SUBFR];
        let mut excp = [0i16; L_SUBFR];
        let mut t0_min: i16 = 0;
        let mut q_new: i16 = 0;
        for (sf, i_subfr) in (0..L_FRAME).step_by(L_SUBFR).enumerate() {
            let e = HIST + i_subfr; // exc[i_subfr] in old_exc
            let mut pit_flag = i_subfr;
            if i_subfr == 2 * L_SUBFR && nb_bits > NBBITS_7K {
                pit_flag = 0;
            }
            let mut t0: i16;
            let mut t0_frac: i16;
            if pit_flag == 0 {
                if nb_bits <= NBBITS_9K {
                    let index = prms.parm(8);
                    if index < (PIT_FR1_8B - PIT_MIN) * 2 {
                        t0 = PIT_MIN + (index >> 1);
                        t0_frac = sub_int16(index, shl_int16(sub_int16(t0, PIT_MIN), 1));
                        t0_frac = shl_int16(t0_frac, 1);
                    } else {
                        t0 = add_int16(index, PIT_FR1_8B - ((PIT_FR1_8B - PIT_MIN) * 2));
                        t0_frac = 0;
                    }
                } else {
                    let mut index = prms.parm(9);
                    if index < (PIT_FR2 - PIT_MIN) * 4 {
                        t0 = PIT_MIN + (index >> 2);
                        t0_frac = sub_int16(index, shl_int16(sub_int16(t0, PIT_MIN), 2));
                    } else if index < ((PIT_FR2 - PIT_MIN) << 2) + ((PIT_FR1_9B - PIT_FR2) << 1) {
                        index -= (PIT_FR2 - PIT_MIN) << 2;
                        t0 = PIT_FR2 + (index >> 1);
                        t0_frac = sub_int16(index, shl_int16(sub_int16(t0, PIT_FR2), 1));
                        t0_frac = shl_int16(t0_frac, 1);
                    } else {
                        t0 = add_int16(index, PIT_FR1_9B - ((PIT_FR2 - PIT_MIN) * 4) - ((PIT_FR1_9B - PIT_FR2) * 2));
                        t0_frac = 0;
                    }
                }
                t0_min = t0 - 8;
                if t0_min < PIT_MIN {
                    t0_min = PIT_MIN;
                }
                let t0_max = t0_min + 15;
                if t0_max > PIT_MAX as i16 {
                    t0_min = PIT_MAX as i16 - 15;
                }
            } else if nb_bits <= NBBITS_9K {
                let index = prms.parm(5);
                t0 = t0_min + (index >> 1);
                t0_frac = sub_int16(index, shl_int16(t0 - t0_min, 1));
                t0_frac = shl_int16(t0_frac, 1);
            } else {
                let index = prms.parm(6);
                t0 = t0_min + (index >> 2);
                t0_frac = sub_int16(index, shl_int16(t0 - t0_min, 2));
            }
            if bfi != 0 {
                lagconceal(&st.dec_gain[17..22], &st.lag_hist, &mut t0, st.old_t0, &mut st.seed3, unusable_frame);
                t0_frac = 0;
            }
            pred_lt4(&mut old_exc, e, t0, t0_frac, L_SUBFR + 1);
            let select = if unusable_frame {
                1
            } else if nb_bits <= NBBITS_9K {
                0
            } else {
                prms.bit()
            };
            if select == 0 {
                for i in 0..L_SUBFR {
                    let mut l = old_exc[e + i - 1] as i32 + old_exc[e + i + 1] as i32;
                    l *= 5898;
                    l += old_exc[e + i] as i32 * 20972;
                    code[i] = amr_wb_round(l << 1);
                }
                old_exc[e..e + L_SUBFR].copy_from_slice(&code);
            }
            if unusable_frame {
                for c in code.iter_mut() {
                    *c = noise_gen_amrwb(&mut st.seed) >> 3;
                }
            } else if nb_bits <= NBBITS_7K {
                let i0 = prms.parm(12);
                dec_acelp_2p_in_64(i0, &mut code);
            } else if nb_bits <= NBBITS_9K {
                for k in 0..4 {
                    ind[k] = prms.parm(5);
                }
                dec_acelp_4p_in_64(&ind, 20, &mut code);
            } else if nb_bits <= NBBITS_12K {
                for k in 0..4 {
                    ind[k] = prms.parm(9);
                }
                dec_acelp_4p_in_64(&ind, 36, &mut code);
            } else if nb_bits <= NBBITS_14K {
                ind[0] = prms.parm(13);
                ind[1] = prms.parm(13);
                ind[2] = prms.parm(9);
                ind[3] = prms.parm(9);
                dec_acelp_4p_in_64(&ind, 44, &mut code);
            } else if nb_bits <= NBBITS_16K {
                for k in 0..4 {
                    ind[k] = prms.parm(13);
                }
                dec_acelp_4p_in_64(&ind, 52, &mut code);
            } else if nb_bits <= NBBITS_18K {
                for k in 0..4 {
                    ind[k] = prms.parm(2);
                }
                for k in 4..8 {
                    ind[k] = prms.parm(14);
                }
                dec_acelp_4p_in_64(&ind, 64, &mut code);
            } else if nb_bits <= NBBITS_20K {
                ind[0] = prms.parm(10);
                ind[1] = prms.parm(10);
                ind[2] = prms.parm(2);
                ind[3] = prms.parm(2);
                ind[4] = prms.parm(10);
                ind[5] = prms.parm(10);
                ind[6] = prms.parm(14);
                ind[7] = prms.parm(14);
                dec_acelp_4p_in_64(&ind, 72, &mut code);
            } else {
                for k in 0..8 {
                    ind[k] = prms.parm(11);
                }
                dec_acelp_4p_in_64(&ind, 88, &mut code);
            }
            preemph_amrwb_dec(&mut code, st.tilt_code, L_SUBFR);
            let mut tmp = t0;
            if t0_frac > 2 {
                tmp += 1;
            }
            pit_shrp(&mut code, tmp, PIT_SHARP, L_SUBFR);
            let index = if nb_bits <= NBBITS_9K { prms.parm(6) } else { prms.parm(7) };
            let (gain_pit, mut l_gain_code) = dec_gain2_amr_wb(
                index,
                if nb_bits <= NBBITS_9K { 6 } else { 7 },
                &code,
                bfi != 0,
                st.prev_bfi,
                st.state,
                unusable_frame,
                st.vad_hist,
                &mut st.dec_gain,
            );
            let mut tmp = st.qsubfr[0];
            for &q in &st.qsubfr[1..] {
                if q < tmp {
                    tmp = q;
                }
            }
            if tmp > Q_MAX {
                tmp = Q_MAX;
            }
            q_new = 0;
            let mut l_tmp = l_gain_code;
            while l_tmp < 0x0800_0000 && q_new < tmp {
                l_tmp <<= 1;
                q_new += 1;
            }
            let mut gain_code = amr_wb_round(l_tmp);
            scale_signal(&mut old_exc[i_subfr..i_subfr + HIST + L_SUBFR], q_new.wrapping_sub(st.q_old));
            st.q_old = q_new;
            if bfi == 0 {
                for i in (1..5).rev() {
                    st.lag_hist[i] = st.lag_hist[i - 1];
                }
                st.lag_hist[0] = t0;
                st.old_t0 = t0;
                st.old_t0_frac = 0;
            }
            for i in 0..L_SUBFR {
                let x = old_exc[e + i] as i32;
                exc2[i] = ((x + 4 * (x != MAX_16 as i32) as i32) >> 3) as i16;
            }
            let pit_sharp;
            if nb_bits <= NBBITS_9K {
                pit_sharp = shl_int16(gain_pit, 1);
                if pit_sharp > 16384 {
                    for i in 0..L_SUBFR {
                        let t = mult_int16(exc2[i], pit_sharp);
                        let l = mul_16by16_to_int32(t, gain_pit) >> 1;
                        excp[i] = amr_wb_round(l);
                    }
                }
            } else {
                pit_sharp = 0;
            }
            let voice_fac = voice_factor(&exc2, -3, gain_pit, &code, gain_code, L_SUBFR);
            st.tilt_code = ((voice_fac >> 2) as i32 + 8192) as i16;
            exc2[..L_SUBFR].copy_from_slice(&old_exc[e..e + L_SUBFR]);
            let mut max: i32 = 1;
            for i in 0..L_SUBFR {
                let mut l = mul_16by16_to_int32(code[i], gain_code);
                l = shl_int32(l, 5);
                l = mac_16by16_to_int32(l, old_exc[e + i], gain_pit);
                l = shl_int32(l, 1);
                let t = amr_wb_round(l);
                old_exc[e + i] = t;
                let t = t.wrapping_sub((t < 0) as i16);
                max |= (t ^ (t >> 15)) as i32;
            }
            let tmp = add_int16(normalize_amr_wb(max) - 16, q_new).wrapping_sub(1);
            st.qsubfr[3] = st.qsubfr[2];
            st.qsubfr[2] = st.qsubfr[1];
            st.qsubfr[1] = st.qsubfr[0];
            st.qsubfr[0] = tmp;
            let j = if nb_bits <= NBBITS_7K {
                0
            } else if nb_bits <= NBBITS_9K {
                1
            } else {
                2
            };
            phase_dispersion((l_gain_code >> 16) as i16, gain_pit, &mut code, j, &mut st.disp_mem);

            let tmp = 16384i16.wrapping_sub(voice_fac >> 1);
            let fac = mult_int16(stab_fac, tmp);
            let mut l_tmp = l_gain_code;
            if l_tmp < st.l_gc_thres {
                l_tmp = l_tmp.wrapping_add(fxp_mul32_by_16b(l_gain_code, 6226) << 1);
                if l_tmp > st.l_gc_thres {
                    l_tmp = st.l_gc_thres;
                }
            } else {
                l_tmp = fxp_mul32_by_16b(l_gain_code, 27536) << 1;
                if l_tmp < st.l_gc_thres {
                    l_tmp = st.l_gc_thres;
                }
            }
            st.l_gc_thres = l_tmp;
            l_gain_code = fxp_mul32_by_16b(l_gain_code, 32767 - fac as i32) << 1;
            l_gain_code = add_int32(l_gain_code, fxp_mul32_by_16b(l_tmp, fac as i32) << 1);
            let tmp = ((voice_fac >> 3) as i32 + 4096) as i16;
            gain_code = amr_wb_round(shl_int32(l_gain_code, q_new));
            for i in 0..L_SUBFR {
                let neighbours = match i {
                    0 => code[1],
                    63 => code[62],
                    _ => code[i + 1].wrapping_add(code[i - 1]),
                };
                let mut l = (code[i] as i32) << 16;
                l = msu_16by16_from_int32(l, neighbours, tmp);
                l = mul_16by16_to_int32(amr_wb_round(l), gain_code);
                l = shl_int32(l, 5);
                l = mac_16by16_to_int32(l, exc2[i], gain_pit);
                l = shl_int32(l, 1);
                exc2[i] = amr_wb_round(l);
            }
            if nb_bits <= NBBITS_9K && pit_sharp > 16384 {
                for i in 0..L_SUBFR {
                    excp[i] = add_int16(excp[i], exc2[i]);
                }
                agc2_amr_wb(&exc2[..L_SUBFR], &mut excp, L_SUBFR);
                exc2[..L_SUBFR].copy_from_slice(&excp);
            }
            if nb_bits <= NBBITS_7K {
                let j = i_subfr >> 6;
                for i in 0..M {
                    let l = mul_16by16_to_int32(isf_tmp[i], sub_int16(32767, INTERPOL_FRAC[j]));
                    let l = mac_16by16_to_int32(l, isf[i], INTERPOL_FRAC[j]);
                    hf_isf[i] = amr_wb_round(l);
                }
            } else {
                st.mem_syn_hf[..M16K - M].fill(0);
            }
            let corr_gain = if nb_bits >= NBBITS_24K { prms.parm(4) } else { 0 };
            let o = i_subfr + (i_subfr >> 2);
            st.synthesis(
                &aq[sf * (M + 1)..(sf + 1) * (M + 1)],
                &mut exc2[..L_SUBFR],
                q_new,
                &mut synth16k[o..o + L_SUBFR16K],
                corr_gain,
                &mut hf_isf,
                nb_bits,
                new_dtx_state,
                bfi,
            );
        }
        st.old_exc.copy_from_slice(&old_exc[L_FRAME..L_FRAME + HIST]);
        scale_signal(&mut old_exc[HIST..HIST + L_FRAME], q_new.wrapping_neg());
        st.dtx.activity_update(&isf, &old_exc[HIST..HIST + L_FRAME]);
        st.dtx.dtx_global_state = new_dtx_state;
        st.prev_bfi = bfi;
    }

    #[allow(clippy::too_many_arguments)]
    fn synthesis(
        &mut self,
        aq: &[i16],
        exc: &mut [i16],
        q_new: i16,
        synth16k: &mut [i16],
        prms: i16,
        hf_isf: &mut [i16; M16K],
        nb_bits: i16,
        new_dtx_state: i16,
        bfi: i16,
    ) {
        let st = self;
        let mut synth_hi = [0i16; M + L_SUBFR];
        let mut synth_lo = [0i16; M + L_SUBFR];
        let mut synth = [0i16; L_SUBFR];
        let mut hf = [0i16; L_SUBFR16K];
        synth_hi[..M].copy_from_slice(&st.mem_syn_hi);
        synth_lo[..M].copy_from_slice(&st.mem_syn_lo);
        syn_filt_32(aq, M, exc, q_new, &mut synth_hi, &mut synth_lo, L_SUBFR);
        st.mem_syn_hi.copy_from_slice(&synth_hi[L_SUBFR..L_SUBFR + M]);
        st.mem_syn_lo.copy_from_slice(&synth_lo[L_SUBFR..L_SUBFR + M]);
        deemphasis_32(&synth_hi[M..], &synth_lo[M..], &mut synth, PREEMPH_FAC, L_SUBFR, &mut st.mem_deemph);
        highpass_50hz_at_12k8(&mut synth, L_SUBFR, &mut st.mem_sig_out);
        oversamp_12k8_to_16k(&synth, L_SUBFR, synth16k, &mut st.mem_oversamp);

        for h in hf.iter_mut() {
            *h = noise_gen_amrwb(&mut st.seed2) >> 3;
        }
        for x in exc[..L_SUBFR].iter_mut() {
            *x = add_int16(*x, 4) >> 3;
        }
        let q_new = q_new.wrapping_sub(3);
        let (l, mut exp_ener) = dot_product12(exc, exc, L_SUBFR);
        let ener = extract_h(l);
        exp_ener = exp_ener.wrapping_sub(q_new << 1);
        let (l, mut exp) = dot_product12(&hf, &hf, L_SUBFR16K);
        let mut tmp = extract_h(l);
        if tmp > ener {
            tmp >>= 1;
            exp += 1;
        }
        let mut l_tmp = l_deposit_h(div_16by16(tmp, ener));
        exp = exp.wrapping_sub(exp_ener);
        one_ov_sqrt_norm(&mut l_tmp, &mut exp);
        l_tmp = shl_int32(l_tmp, exp.wrapping_add(1));
        let tmp = (l_tmp >> 16) as i16;
        for h in hf.iter_mut() {
            *h = (fxp_mul_16by16(*h, tmp) >> 15) as i16;
        }

        highpass_400hz_at_12k8(&mut synth, L_SUBFR, &mut st.mem_hp400);
        let mut l1: i32 = 1;
        let mut l2: i32 = 1;
        l1 = mac_16by16_to_int32(l1, synth[0], synth[0]);
        for i in 1..L_SUBFR {
            l1 = mac_16by16_to_int32(l1, synth[i], synth[i]);
            l2 = mac_16by16_to_int32(l2, synth[i], synth[i - 1]);
        }
        let exp = normalize_amr_wb(l1);
        let ener = (l1.wrapping_shl(exp as u32) >> 16) as i16;
        let tmp = (l2.wrapping_shl(exp as u32) >> 16) as i16;
        let fac = if tmp > 0 { div_16by16(tmp, ener) } else { 0 };
        let gain1 = 32767i16.wrapping_sub(fac);
        let mut gain2 = mult_int16(gain1, 20480);
        gain2 = shl_int16(gain2, 1);
        let mut tmp = if st.vad_hist > 0 { gain2.wrapping_sub(1) } else { gain1.wrapping_sub(1) };
        if tmp != 0 {
            tmp = tmp.wrapping_add(1);
        }
        if tmp < 3277 {
            tmp = 3277;
        }
        if nb_bits >= NBBITS_24K && bfi == 0 {
            let g = HP_GAIN[(prms & 15) as usize];
            for h in hf.iter_mut() {
                *h = ((mult_int16(*h, g) as i32) << 1) as i16;
            }
        } else {
            for h in hf.iter_mut() {
                *h = mult_int16(*h, tmp);
            }
        }
        let mut ap = [0i16; M16K + 1];
        if nb_bits <= NBBITS_7K && new_dtx_state == SPEECH {
            let mut hf_a = [0i16; M16K + 1];
            isf_extrapolation(hf_isf);
            isp_az(hf_isf, &mut hf_a, M16K, false);
            weight_amrwb_lpc(&hf_a, &mut ap, 29491, M16K);
            wb_syn_filt(&ap, M16K, &mut hf, L_SUBFR16K, &mut st.mem_syn_hf);
        } else {
            weight_amrwb_lpc(aq, &mut ap, 19661, M);
            wb_syn_filt(&ap, M, &mut hf, L_SUBFR16K, &mut st.mem_syn_hf[M16K - M..]);
        }
        band_pass_6k_7k(&mut hf, L_SUBFR16K, &mut st.mem_hf);
        if nb_bits >= NBBITS_24K {
            low_pass_filt_7k(&mut hf, L_SUBFR16K, &mut st.mem_hf3);
        }
        for (s, &h) in synth16k[..L_SUBFR16K].iter_mut().zip(hf.iter()) {
            *s = add_int16(*s, h);
        }
    }
}
