//! Comfort noise generation (dtx_decoder_amr_wb.cpp).

use super::basic::*;
use super::bits::Bits;
use super::filt::noise_gen_amrwb;
use super::lpc::disf_ns;
use super::{L_FRAME, M};

pub(super) const DTX_HIST_SIZE: usize = 8;
const DTX_HANG_CONST: i16 = 7;
const DTX_MAX_EMPTY_THRESH: i16 = 50;
const DTX_ELAPSED_FRAMES_THRESH: i16 = 24 + 7 - 1;
const RANDOM_INITSEED: i16 = 21845;
const ISF_GAP: i16 = 128;
const ISF_DITH_GAP: i16 = 448;
const ISF_FACTOR_LOW: i16 = 256;
const ISF_FACTOR_STEP: i16 = 2;
const GAIN_FACTOR: i16 = 75;

pub(super) const SPEECH: i16 = 0;
pub(super) const DTX: i16 = 1;
pub(super) const DTX_MUTE: i16 = 2;

pub(super) const RX_SPEECH_GOOD: i16 = 0;
pub(super) const RX_SPEECH_PROBABLY_DEGRADED: i16 = 1;
pub(super) const RX_SPEECH_LOST: i16 = 2;
pub(super) const RX_SPEECH_BAD: i16 = 3;
pub(super) const RX_SID_FIRST: i16 = 4;
pub(super) const RX_SID_UPDATE: i16 = 5;
pub(super) const RX_SID_BAD: i16 = 6;
pub(super) const RX_NO_DATA: i16 = 7;

#[derive(Clone)]
pub(super) struct DtxDecState {
    since_last_sid: i16,
    true_sid_period_inv: i16,
    log_en: i16,
    old_log_en: i16,
    isf: [i16; M],
    isf_old: [i16; M],
    cng_seed: i16,
    isf_hist: [i16; M * DTX_HIST_SIZE],
    log_en_hist: [i16; DTX_HIST_SIZE],
    hist_ptr: i16,
    dtx_hangover_count: i16,
    dec_ana_elapsed_count: i16,
    sid_frame: i16,
    valid_data: i16,
    dtx_hangover_added: i16,
    pub(super) dtx_global_state: i16,
    data_updated: i16,
    dither_seed: i16,
    cn_dith: i16,
}

impl DtxDecState {
    pub(super) fn new(isf_init: &[i16; M]) -> Self {
        let mut s = DtxDecState {
            since_last_sid: 0,
            true_sid_period_inv: 0,
            log_en: 0,
            old_log_en: 0,
            isf: [0; M],
            isf_old: [0; M],
            cng_seed: 0,
            isf_hist: [0; M * DTX_HIST_SIZE],
            log_en_hist: [0; DTX_HIST_SIZE],
            hist_ptr: 0,
            dtx_hangover_count: 0,
            dec_ana_elapsed_count: 0,
            sid_frame: 0,
            valid_data: 0,
            dtx_hangover_added: 0,
            dtx_global_state: 0,
            data_updated: 0,
            dither_seed: 0,
            cn_dith: 0,
        };
        s.reset(isf_init);
        s
    }

    pub(super) fn reset(&mut self, isf_init: &[i16; M]) {
        self.since_last_sid = 0;
        self.true_sid_period_inv = 1 << 13;
        self.log_en = 3500;
        self.old_log_en = 3500;
        self.cng_seed = RANDOM_INITSEED;
        self.hist_ptr = 0;
        self.isf = *isf_init;
        self.isf_old = *isf_init;
        for i in 0..DTX_HIST_SIZE {
            self.isf_hist[i * M..(i + 1) * M].copy_from_slice(isf_init);
            self.log_en_hist[i] = self.log_en;
        }
        self.dtx_hangover_count = DTX_HANG_CONST;
        self.dec_ana_elapsed_count = 32767;
        self.sid_frame = 0;
        self.valid_data = 0;
        self.dtx_hangover_added = 0;
        self.dtx_global_state = SPEECH;
        self.data_updated = 0;
        self.dither_seed = RANDOM_INITSEED;
        self.cn_dith = 0;
    }

    /// Generates the comfort noise excitation `exc2` and the ISFs.
    pub(super) fn dtx_dec(&mut self, exc2: &mut [i16; L_FRAME], new_state: i16, isf: &mut [i16; M], prms: &mut Bits) {
        let st = self;
        if st.dtx_hangover_added != 0 && st.sid_frame != 0 {
            let mut ptr = st.hist_ptr as usize + 1;
            if ptr == DTX_HIST_SIZE {
                ptr = 0;
            }
            let hp = st.hist_ptr as usize;
            st.isf_hist.copy_within(hp * M..hp * M + M, ptr * M);
            st.log_en_hist[ptr] = st.log_en_hist[hp];
            st.log_en = 0;
            let mut l_isf = [0i32; M];
            for i in 0..DTX_HIST_SIZE {
                st.log_en = add_int16(st.log_en, st.log_en_hist[i]);
                for j in 0..M {
                    l_isf[j] = add_int32(l_isf[j], st.isf_hist[i * M + j] as i32);
                }
            }
            st.log_en >>= 1;
            st.log_en = st.log_en.wrapping_add(1024);
            if st.log_en < 0 {
                st.log_en = 0;
            }
            for j in 0..M {
                st.isf[j] = (l_isf[j] >> 3) as i16;
            }
        }
        if st.sid_frame != 0 {
            st.isf_old = st.isf;
            st.old_log_en = st.log_en;
            if st.valid_data != 0 {
                let mut len = st.since_last_sid;
                if len > 32 {
                    len = 32;
                }
                if len >= 2 {
                    st.true_sid_period_inv = div_16by16(1 << 10, shl_int16(len, 10));
                } else {
                    st.true_sid_period_inv = 1 << 14;
                }
                let mut ind = [0i16; 7];
                ind[0] = prms.parm(6);
                ind[1] = prms.parm(6);
                ind[2] = prms.parm(6);
                ind[3] = prms.parm(5);
                ind[4] = prms.parm(5);
                disf_ns(&ind, &mut st.isf);
                let log_en_index = prms.parm(6);
                st.cn_dith = prms.bit();
                st.log_en = shl_int16(log_en_index, 15 - 6);
                st.log_en = mult_int16(st.log_en, 12483);
                if st.data_updated == 0 || st.dtx_global_state == SPEECH {
                    st.isf_old = st.isf;
                    st.old_log_en = st.log_en;
                }
            }
        }
        if st.sid_frame != 0 && st.valid_data != 0 {
            st.since_last_sid = 0;
        }
        let mut int_fac = shl_int16(st.since_last_sid, 10);
        int_fac = mult_int16(int_fac, st.true_sid_period_inv);
        if int_fac > 1024 {
            int_fac = 1024;
        }
        int_fac = shl_int16(int_fac, 4);
        let mut l_log_en_int = mul_16by16_to_int32(int_fac, st.log_en);
        for i in 0..M {
            isf[i] = mult_int16(int_fac, st.isf[i]);
        }
        int_fac = 16384i16.wrapping_sub(int_fac);
        l_log_en_int = mac_16by16_to_int32(l_log_en_int, int_fac, st.old_log_en);
        for i in 0..M {
            isf[i] = add_int16(isf[i], mult_int16(int_fac, st.isf_old[i]));
            isf[i] = shl_int16(isf[i], 1);
        }
        if st.cn_dith != 0 {
            cn_dithering(isf, &mut l_log_en_int, &mut st.dither_seed);
        }
        l_log_en_int >>= 9;
        let mut log_en_int_e = extract_h(l_log_en_int);
        let log_en_int_m = (sub_int32(l_log_en_int, l_deposit_h(log_en_int_e)) >> 1) as i16;
        log_en_int_e = log_en_int_e.wrapping_add(15);
        let mut level32 = power_of_2(log_en_int_e, log_en_int_m);
        let exp0 = normalize_amr_wb(level32);
        level32 = level32.wrapping_shl(exp0 as u32);
        let exp0 = 15 - exp0;
        let level = (level32 >> 16) as i16;
        for v in exc2.iter_mut() {
            *v = noise_gen_amrwb(&mut st.cng_seed) >> 4;
        }
        let (mut ener32, mut exp) = dot_product12(exc2, exc2, L_FRAME);
        one_ov_sqrt_norm(&mut ener32, &mut exp);
        let mut gain = extract_h(ener32);
        gain = mult_int16(level, gain);
        exp = exp.wrapping_add(exp0).wrapping_add(4);
        for v in exc2.iter_mut() {
            let tmp = mult_int16(*v, gain);
            *v = shl_int16(tmp, exp);
        }
        if new_state == DTX_MUTE {
            let mut len = st.since_last_sid;
            if len > 32 {
                len = 32;
            }
            st.true_sid_period_inv = div_16by16(1 << 10, shl_int16(len, 10));
            st.since_last_sid = 0;
            st.old_log_en = st.log_en;
            st.log_en = st.log_en.wrapping_sub(64);
            if st.log_en < 0 {
                st.log_en = 0;
            }
        }
        if st.sid_frame != 0 && (st.valid_data != 0 || st.dtx_hangover_added != 0) {
            st.since_last_sid = 0;
            st.data_updated = 1;
        }
    }

    pub(super) fn activity_update(&mut self, isf: &[i16; M], exc: &[i16]) {
        self.hist_ptr += 1;
        if self.hist_ptr as usize == DTX_HIST_SIZE {
            self.hist_ptr = 0;
        }
        let hp = self.hist_ptr as usize;
        self.isf_hist[hp * M..hp * M + M].copy_from_slice(isf);
        let mut l: i32 = 0;
        for &v in &exc[..L_FRAME] {
            l = mac_16by16_to_int32(l, v, v);
        }
        l >>= 1;
        let (e, m) = amrwb_log_2(l);
        let mut log_en = shl_int16(e, 7);
        log_en = log_en.wrapping_add(m >> 8);
        log_en = log_en.wrapping_sub(1024);
        self.log_en_hist[hp] = log_en;
    }

    pub(super) fn rx_dtx_handler(&mut self, frame_type: i16) -> i16 {
        let st = self;
        let mut new_state;
        if frame_type == RX_SID_FIRST
            || frame_type == RX_SID_UPDATE
            || frame_type == RX_SID_BAD
            || ((st.dtx_global_state == DTX || st.dtx_global_state == DTX_MUTE)
                && (frame_type == RX_NO_DATA || frame_type == RX_SPEECH_BAD || frame_type == RX_SPEECH_LOST))
        {
            new_state = DTX;
            if st.dtx_global_state == DTX_MUTE
                && (frame_type == RX_SID_BAD
                    || frame_type == RX_SID_FIRST
                    || frame_type == RX_SPEECH_LOST
                    || frame_type == RX_NO_DATA)
            {
                new_state = DTX_MUTE;
            }
            st.since_last_sid = add_int16(st.since_last_sid, 1);
            if st.since_last_sid > DTX_MAX_EMPTY_THRESH {
                new_state = DTX_MUTE;
            }
        } else {
            new_state = SPEECH;
            st.since_last_sid = 0;
        }
        if st.data_updated == 0 && frame_type == RX_SID_UPDATE {
            st.dec_ana_elapsed_count = 0;
        }
        st.dec_ana_elapsed_count = add_int16(st.dec_ana_elapsed_count, 1);
        st.dtx_hangover_added = 0;
        let enc_dtx = frame_type == RX_SID_FIRST
            || frame_type == RX_SID_UPDATE
            || frame_type == RX_SID_BAD
            || frame_type == RX_NO_DATA;
        if !enc_dtx {
            st.dtx_hangover_count = DTX_HANG_CONST;
        } else if st.dec_ana_elapsed_count > DTX_ELAPSED_FRAMES_THRESH {
            st.dtx_hangover_added = 1;
            st.dec_ana_elapsed_count = 0;
            st.dtx_hangover_count = 0;
        } else if st.dtx_hangover_count == 0 {
            st.dec_ana_elapsed_count = 0;
        } else {
            st.dtx_hangover_count -= 1;
        }
        if new_state != SPEECH {
            st.sid_frame = 0;
            st.valid_data = 0;
            if frame_type == RX_SID_FIRST {
                st.sid_frame = 1;
            } else if frame_type == RX_SID_UPDATE {
                st.sid_frame = 1;
                st.valid_data = 1;
            } else if frame_type == RX_SID_BAD {
                st.sid_frame = 1;
                st.dtx_hangover_added = 0;
            }
        }
        new_state
    }
}

fn cn_dithering(isf: &mut [i16; M], l_log_en_int: &mut i32, dither_seed: &mut i16) {
    let rand2 = |seed: &mut i16| -> i16 {
        let a = noise_gen_amrwb(seed) >> 1;
        let b = noise_gen_amrwb(seed) >> 1;
        a.wrapping_add(b)
    };
    let rand_dith = rand2(dither_seed);
    *l_log_en_int = add_int32(*l_log_en_int, mul_16by16_to_int32(rand_dith, GAIN_FACTOR));
    if *l_log_en_int < 0 {
        *l_log_en_int = 0;
    }
    let mut dither_fac = ISF_FACTOR_LOW;
    let rand_dith = rand2(dither_seed);
    let temp = add_int16(isf[0], mult_int16_r(rand_dith, dither_fac));
    isf[0] = if temp < ISF_GAP { ISF_GAP } else { temp };
    for i in 1..M - 1 {
        dither_fac = add_int16(dither_fac, ISF_FACTOR_STEP);
        let rand_dith = rand2(dither_seed);
        let temp = add_int16(isf[i], mult_int16_r(rand_dith, dither_fac));
        let temp1 = sub_int16(temp, isf[i - 1]);
        if temp1 < ISF_DITH_GAP {
            isf[i] = isf[i - 1].wrapping_add(ISF_DITH_GAP);
        } else {
            isf[i] = temp;
        }
    }
    if isf[M - 2] > 16384 {
        isf[M - 2] = 16384;
    }
}
