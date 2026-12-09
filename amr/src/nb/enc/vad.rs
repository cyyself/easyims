//! Voice activity detector, option 1 (opencore `vad1.cpp`).

use crate::nb::basic::*;

const FRAME_LEN: usize = 160;
const COMPLEN: usize = 9;
const INV_COMPLEN: i16 = 3641;
const LOOKAHEAD: usize = 40;
const UNIRSHFT: i16 = 6;
const TONE_THR: i16 = 21298;
const ALPHA_UP1: i16 = 1638;
const ALPHA_DOWN1: i16 = 2097;
const ALPHA_UP2: i16 = 491;
const ALPHA_DOWN2: i16 = 1867;
const ALPHA3: i16 = 1638;
const ALPHA4: i16 = 3276;
const ALPHA5: i16 = 16383;
const VAD_THR_HIGH: i16 = 1260;
const VAD_THR_LOW: i16 = 720;
const VAD_P1: i16 = 0;
const VAD_SLOPE: i16 = -2808;
const STAT_COUNT: i16 = 20;
const CAD_MIN_STAT_COUNT: i16 = 5;
const STAT_THR_LEVEL: i16 = 184;
const STAT_THR: i16 = 1000;
const NOISE_MIN: i16 = 40;
const NOISE_MAX: i16 = 16000;
const NOISE_INIT: i16 = 150;
const HANG_NOISE_THR: i16 = 100;
const BURST_LEN_HIGH_NOISE: i16 = 4;
const HANG_LEN_HIGH_NOISE: i16 = 7;
const BURST_LEN_LOW_NOISE: i16 = 5;
const HANG_LEN_LOW_NOISE: i16 = 4;
const VAD_POW_LOW: i32 = 15000;
const POW_PITCH_THR: i32 = 343040;
const POW_COMPLEX_THR: i32 = 15000;
const COEFF3: i16 = 13363;
const COEFF5_1: i16 = 21955;
const COEFF5_2: i16 = 6390;
const LTHRESH: i16 = 4;
const NTHRESH: i16 = 4;
const CVAD_THRESH_ADAPT_HIGH: i16 = 19660;
const CVAD_THRESH_ADAPT_LOW: i16 = 16383;
const CVAD_THRESH_IN_NOISE: i16 = 21298;
const CVAD_THRESH_HANG: i16 = 22936;
const CVAD_HANG_LIMIT: i16 = 100;
const CVAD_HANG_LENGTH: i16 = 250;
const CVAD_LOWPOW_RESET: i16 = 13106;
const CVAD_MIN_CORR: i16 = 13106;
const CVAD_ADAPT_SLOW: i16 = 655;
const CVAD_ADAPT_FAST: i16 = 2621;
const CVAD_ADAPT_REALLY_FAST: i16 = 6553;

#[derive(Clone)]
pub struct Vad {
    bckr_est: [i16; COMPLEN],
    ave_level: [i16; COMPLEN],
    old_level: [i16; COMPLEN],
    sub_level: [i16; COMPLEN],
    a_data5: [[i16; 2]; 3],
    a_data3: [i16; 5],
    burst_count: i16,
    hang_count: i16,
    stat_count: i16,
    vadreg: i16,
    pitch: i16,
    tone: i16,
    complex_high: i16,
    complex_low: i16,
    oldlag_count: i16,
    oldlag: i16,
    complex_hang_count: i16,
    complex_hang_timer: i16,
    best_corr_hp: i16,
    speech_vad_decision: i16,
    complex_warning: i16,
    corr_hp_fast: i16,
}

#[inline(always)]
fn m15(a: i16, b: i16) -> i16 {
    ((a as i32 * b as i32) >> 15) as i16
}

fn first_filter_stage(inp: &[i16], out: &mut [i16], data: &mut [i16; 2], o: &mut bool) {
    let mut data0 = data[0];
    let mut data1 = data[1];
    for i in 0..FRAME_LEN / 4 {
        let mut temp0 = m15(COEFF5_1, data0);
        let mut temp1 = inp[4 * i] >> 2;
        temp0 = sub(temp1, temp0, o);
        temp1 = m15(COEFF5_1, temp0);
        temp1 = add(data0, temp1, o);
        let mut temp3 = m15(COEFF5_2, data1);
        let mut temp2 = inp[4 * i + 1] >> 2;
        temp3 = sub(temp2, temp3, o);
        temp2 = m15(COEFF5_2, temp3);
        temp2 = add(data1, temp2, o);
        out[4 * i] = add(temp1, temp2, o);
        out[4 * i + 1] = sub(temp1, temp2, o);
        temp1 = m15(COEFF5_1, temp0);
        temp2 = inp[4 * i + 2] >> 2;
        data0 = sub(temp2, temp1, o);
        temp1 = m15(COEFF5_1, data0);
        temp1 = add(temp0, temp1, o);
        data1 = m15(COEFF5_2, temp3);
        temp2 = inp[4 * i + 3] >> 2;
        data1 = sub(temp2, data1, o);
        temp2 = m15(COEFF5_2, data1);
        temp2 = add(temp3, temp2, o);
        out[4 * i + 2] = add(temp1, temp2, o);
        out[4 * i + 3] = sub(temp1, temp2, o);
    }
    data[0] = data0;
    data[1] = data1;
}

fn filter5(buf: &mut [i16], i0: usize, i1: usize, data: &mut [i16; 2], o: &mut bool) {
    let mut temp0 = mult(COEFF5_1, data[0], o);
    temp0 = sub(buf[i0], temp0, o);
    let mut temp1 = mult(COEFF5_1, temp0, o);
    temp1 = add(data[0], temp1, o);
    data[0] = temp0;
    temp0 = mult(COEFF5_2, data[1], o);
    temp0 = sub(buf[i1], temp0, o);
    let mut temp2 = mult(COEFF5_2, temp0, o);
    temp2 = add(data[1], temp2, o);
    data[1] = temp0;
    temp0 = add(temp1, temp2, o);
    buf[i0] = shr(temp0, 1, o);
    temp0 = sub(temp1, temp2, o);
    buf[i1] = shr(temp0, 1, o);
}

fn filter3(buf: &mut [i16], i0: usize, i1: usize, data: &mut i16, o: &mut bool) {
    let mut temp1 = mult(COEFF3, *data, o);
    temp1 = sub(buf[i1], temp1, o);
    let mut temp2 = mult(COEFF3, temp1, o);
    temp2 = add(*data, temp2, o);
    *data = temp1;
    temp1 = sub(buf[i0], temp2, o);
    buf[i1] = shr(temp1, 1, o);
    temp1 = add(buf[i0], temp2, o);
    buf[i0] = shr(temp1, 1, o);
}

#[allow(clippy::too_many_arguments)]
fn level_calculation(data: &[i16], sub_level: &mut i16, count1: usize, count2: usize, ind_m: usize, ind_a: usize, scale: i16, o: &mut bool) -> i16 {
    let mut l_temp1: i32 = 0;
    for i in count1..count2 {
        l_temp1 = l_mac(l_temp1, 1, abs_s(data[ind_m * i + ind_a]), o);
    }
    let s = sub(16, scale, o);
    let t = l_shl(*sub_level as i32, s, o);
    let mut l_temp2 = l_add(l_temp1, t, o);
    *sub_level = (l_shl(l_temp1, scale, o) >> 16) as i16;
    for i in 0..count1 {
        l_temp2 = l_mac(l_temp2, 1, abs_s(data[ind_m * i + ind_a]), o);
    }
    (l_shl(l_temp2, scale, o) >> 16) as i16
}

impl Vad {
    pub fn new() -> Self {
        Vad {
            bckr_est: [NOISE_INIT; COMPLEN],
            ave_level: [NOISE_INIT; COMPLEN],
            old_level: [NOISE_INIT; COMPLEN],
            sub_level: [0; COMPLEN],
            a_data5: [[0; 2]; 3],
            a_data3: [0; 5],
            burst_count: 0,
            hang_count: 0,
            stat_count: 0,
            vadreg: 0,
            pitch: 0,
            tone: 0,
            complex_high: 0,
            complex_low: 0,
            oldlag_count: 0,
            oldlag: 0,
            complex_hang_count: 0,
            complex_hang_timer: 0,
            best_corr_hp: CVAD_LOWPOW_RESET,
            speech_vad_decision: 0,
            complex_warning: 0,
            corr_hp_fast: CVAD_LOWPOW_RESET,
        }
    }

    fn filter_bank(&mut self, inp: &[i16], level: &mut [i16; COMPLEN], o: &mut bool) {
        let mut b = [0i16; FRAME_LEN];
        first_filter_stage(inp, &mut b, &mut self.a_data5[0], o);
        for i in 0..FRAME_LEN / 4 {
            filter5(&mut b, 4 * i, 4 * i + 2, &mut self.a_data5[1], o);
            filter5(&mut b, 4 * i + 1, 4 * i + 3, &mut self.a_data5[2], o);
        }
        for i in 0..FRAME_LEN / 8 {
            filter3(&mut b, 8 * i, 8 * i + 4, &mut self.a_data3[0], o);
            filter3(&mut b, 8 * i + 2, 8 * i + 6, &mut self.a_data3[1], o);
            filter3(&mut b, 8 * i + 3, 8 * i + 7, &mut self.a_data3[4], o);
        }
        for i in 0..FRAME_LEN / 16 {
            filter3(&mut b, 16 * i, 16 * i + 8, &mut self.a_data3[2], o);
            filter3(&mut b, 16 * i + 4, 16 * i + 12, &mut self.a_data3[3], o);
        }
        let sl = &mut self.sub_level;
        level[8] = level_calculation(&b, &mut sl[8], FRAME_LEN / 4 - 8, FRAME_LEN / 4, 4, 1, 15, o);
        level[7] = level_calculation(&b, &mut sl[7], FRAME_LEN / 8 - 4, FRAME_LEN / 8, 8, 7, 16, o);
        level[6] = level_calculation(&b, &mut sl[6], FRAME_LEN / 8 - 4, FRAME_LEN / 8, 8, 3, 16, o);
        level[5] = level_calculation(&b, &mut sl[5], FRAME_LEN / 8 - 4, FRAME_LEN / 8, 8, 2, 16, o);
        level[4] = level_calculation(&b, &mut sl[4], FRAME_LEN / 8 - 4, FRAME_LEN / 8, 8, 6, 16, o);
        level[3] = level_calculation(&b, &mut sl[3], FRAME_LEN / 16 - 2, FRAME_LEN / 16, 16, 4, 16, o);
        level[2] = level_calculation(&b, &mut sl[2], FRAME_LEN / 16 - 2, FRAME_LEN / 16, 16, 12, 16, o);
        level[1] = level_calculation(&b, &mut sl[1], FRAME_LEN / 16 - 2, FRAME_LEN / 16, 16, 8, 16, o);
        level[0] = level_calculation(&b, &mut sl[0], FRAME_LEN / 16 - 2, FRAME_LEN / 16, 16, 0, 16, o);
    }

    fn update_cntrl(&mut self, level: &[i16; COMPLEN], o: &mut bool) {
        if self.complex_warning != 0 && self.stat_count < CAD_MIN_STAT_COUNT {
            self.stat_count = CAD_MIN_STAT_COUNT;
        }
        if (self.pitch & 0x6000) == 0x6000 || (self.tone & 0x7c00) == 0x7c00 {
            self.stat_count = STAT_COUNT;
        } else if (self.vadreg & 0x7f80) == 0 {
            self.stat_count = STAT_COUNT;
        } else {
            let mut stat_rat: i16 = 0;
            for i in 0..COMPLEN {
                let (mut num, mut denom) = if level[i] > self.ave_level[i] {
                    (level[i], self.ave_level[i])
                } else {
                    (self.ave_level[i], level[i])
                };
                if num < STAT_THR_LEVEL {
                    num = STAT_THR_LEVEL;
                }
                if denom < STAT_THR_LEVEL {
                    denom = STAT_THR_LEVEL;
                }
                let exp = norm_s(denom);
                denom = shl(denom, exp, o);
                let mut temp = shr(num, 1, o);
                temp = div_s(temp, denom);
                let s = sub(8, exp, o);
                let t = shr(temp, s, o);
                stat_rat = add(stat_rat, t, o);
            }
            if stat_rat > STAT_THR {
                self.stat_count = STAT_COUNT;
            } else if (self.vadreg & 0x4000) != 0 && self.stat_count != 0 {
                self.stat_count = sub(self.stat_count, 1, o);
            }
        }
        let mut alpha = ALPHA4;
        if self.stat_count == STAT_COUNT {
            alpha = 32767;
        } else if (self.vadreg & 0x4000) == 0 {
            alpha = ALPHA5;
        }
        for i in 0..COMPLEN {
            let mut temp = sub(level[i], self.ave_level[i], o);
            temp = mult_r(alpha, temp, o);
            self.ave_level[i] = add(self.ave_level[i], temp, o);
        }
    }

    fn hangover_addition(&mut self, noise_level: i16, low_power: bool, o: &mut bool) -> i16 {
        let (burst_len, hang_len) = if noise_level > HANG_NOISE_THR {
            (BURST_LEN_HIGH_NOISE, HANG_LEN_HIGH_NOISE)
        } else {
            (BURST_LEN_LOW_NOISE, HANG_LEN_LOW_NOISE)
        };
        if low_power {
            self.burst_count = 0;
            self.hang_count = 0;
            self.complex_hang_count = 0;
            self.complex_hang_timer = 0;
            return 0;
        }
        if self.complex_hang_timer > CVAD_HANG_LIMIT && self.complex_hang_count < CVAD_HANG_LENGTH {
            self.complex_hang_count = CVAD_HANG_LENGTH;
        }
        if self.complex_hang_count != 0 {
            self.burst_count = BURST_LEN_HIGH_NOISE;
            self.complex_hang_count = sub(self.complex_hang_count, 1, o);
            return 1;
        } else if (self.vadreg & 0x3ff0) == 0 && self.corr_hp_fast > CVAD_THRESH_IN_NOISE {
            return 1;
        }
        if (self.vadreg & 0x4000) != 0 {
            self.burst_count = add(self.burst_count, 1, o);
            if self.burst_count >= burst_len {
                self.hang_count = hang_len;
            }
            1
        } else {
            self.burst_count = 0;
            if self.hang_count > 0 {
                self.hang_count = sub(self.hang_count, 1, o);
                1
            } else {
                0
            }
        }
    }

    fn noise_estimate_update(&mut self, level: &[i16; COMPLEN], o: &mut bool) {
        self.update_cntrl(level, o);
        let mut bckr_add = 2;
        let (alpha_up, alpha_down);
        if (0x7800 & self.vadreg) == 0 && (self.pitch & 0x7800) == 0 && self.complex_hang_count == 0 {
            alpha_up = ALPHA_UP1;
            alpha_down = ALPHA_DOWN1;
        } else if self.stat_count == 0 && self.complex_hang_count == 0 {
            alpha_up = ALPHA_UP2;
            alpha_down = ALPHA_DOWN2;
        } else {
            alpha_up = 0;
            alpha_down = ALPHA3;
            bckr_add = 0;
        }
        for i in 0..COMPLEN {
            let mut temp = sub(self.old_level[i], self.bckr_est[i], o);
            if temp < 0 {
                temp = mult_r(alpha_down, temp, o);
                temp = add(self.bckr_est[i], temp, o);
                self.bckr_est[i] = add(-2, temp, o);
                if self.bckr_est[i] < NOISE_MIN {
                    self.bckr_est[i] = NOISE_MIN;
                }
            } else {
                temp = mult_r(alpha_up, temp, o);
                temp = add(self.bckr_est[i], temp, o);
                self.bckr_est[i] = add(bckr_add, temp, o);
                if self.bckr_est[i] > NOISE_MAX {
                    self.bckr_est[i] = NOISE_MAX;
                }
            }
        }
        self.old_level = *level;
    }

    fn complex_estimate_adapt(&mut self, low_power: bool, o: &mut bool) {
        let alpha = if self.best_corr_hp < self.corr_hp_fast {
            if self.corr_hp_fast < CVAD_THRESH_ADAPT_HIGH {
                CVAD_ADAPT_FAST
            } else {
                CVAD_ADAPT_REALLY_FAST
            }
        } else if self.corr_hp_fast < CVAD_THRESH_ADAPT_HIGH {
            CVAD_ADAPT_FAST
        } else {
            CVAD_ADAPT_SLOW
        };
        let mut l_tmp = (self.corr_hp_fast as i32) << 16;
        l_tmp = l_msu(l_tmp, alpha, self.corr_hp_fast, o);
        l_tmp = l_mac(l_tmp, alpha, self.best_corr_hp, o);
        self.corr_hp_fast = pv_round(l_tmp, o);
        if self.corr_hp_fast < CVAD_MIN_CORR {
            self.corr_hp_fast = CVAD_MIN_CORR;
        }
        if low_power {
            self.corr_hp_fast = CVAD_MIN_CORR;
        }
    }

    fn complex_vad(&mut self, low_power: bool, o: &mut bool) -> i16 {
        self.complex_high = shr(self.complex_high, 1, o);
        self.complex_low = shr(self.complex_low, 1, o);
        if !low_power {
            if self.corr_hp_fast > CVAD_THRESH_ADAPT_HIGH {
                self.complex_high |= 0x4000;
            }
            if self.corr_hp_fast > CVAD_THRESH_ADAPT_LOW {
                self.complex_low |= 0x4000;
            }
        }
        if self.corr_hp_fast > CVAD_THRESH_HANG {
            self.complex_hang_timer = add(self.complex_hang_timer, 1, o);
        } else {
            self.complex_hang_timer = 0;
        }
        ((self.complex_high & 0x7f80) == 0x7f80 || (self.complex_low & 0x7fff) == 0x7fff) as i16
    }

    fn vad_decision(&mut self, level: &[i16; COMPLEN], pow_sum: i32, o: &mut bool) -> i16 {
        let mut l_temp: i32 = 0;
        for i in 0..COMPLEN {
            let exp = norm_s(self.bckr_est[i]);
            let mut temp = shl(self.bckr_est[i], exp, o);
            let h = shr(level[i], 1, o);
            temp = div_s(h, temp);
            let s = sub(exp, UNIRSHFT - 1, o);
            temp = shl(temp, s, o);
            l_temp = l_mac(l_temp, temp, temp, o);
        }
        let mut snr_sum = (l_shl(l_temp, 6, o) >> 16) as i16;
        snr_sum = mult(snr_sum, INV_COMPLEN, o);
        let mut l_temp: i32 = 0;
        for i in 0..COMPLEN {
            l_temp = l_add(l_temp, self.bckr_est[i] as i32, o);
        }
        let noise_level = (l_shl(l_temp, 13, o) >> 16) as i16;
        let mut temp1 = sub(noise_level, VAD_P1, o);
        temp1 = mult(VAD_SLOPE, temp1, o);
        let mut vad_thr = add(temp1, VAD_THR_HIGH, o);
        if vad_thr < VAD_THR_LOW {
            vad_thr = VAD_THR_LOW;
        }
        self.vadreg = shr(self.vadreg, 1, o);
        if snr_sum > vad_thr {
            self.vadreg |= 0x4000;
        }
        let low_power = l_sub(pow_sum, VAD_POW_LOW, o) < 0;
        self.complex_estimate_adapt(low_power, o);
        self.complex_warning = self.complex_vad(low_power, o);
        self.noise_estimate_update(level, o);
        self.speech_vad_decision = self.hangover_addition(noise_level, low_power, o);
        self.speech_vad_decision
    }

    pub fn complex_detection_update(&mut self, best_corr_hp: i16) {
        self.best_corr_hp = best_corr_hp;
    }

    pub fn tone_detection(&mut self, t0: i32, t1: i32, o: &mut bool) {
        let temp = pv_round(t1, o);
        if temp > 0 && l_msu(t0, temp, TONE_THR, o) > 0 {
            self.tone |= 0x4000;
        }
    }

    pub fn tone_detection_update(&mut self, one_lag_per_frame: bool, o: &mut bool) {
        self.tone = shr(self.tone, 1, o);
        if one_lag_per_frame {
            self.tone = shr(self.tone, 1, o);
            self.tone |= 0x2000;
        }
    }

    pub fn pitch_detection(&mut self, t_op: &[i16], o: &mut bool) {
        let mut lagcount: i16 = 0;
        for &t in t_op.iter().take(2) {
            let temp = abs_s(sub(self.oldlag, t, o));
            if temp < LTHRESH {
                lagcount += 1;
            }
            self.oldlag = t;
        }
        self.pitch = shr(self.pitch, 1, o);
        let temp = add(self.oldlag_count, lagcount, o);
        if temp >= NTHRESH {
            self.pitch |= 0x4000;
        }
        self.oldlag_count = lagcount;
    }

    /// `buf[off..off+160]` is the new frame; the 40 samples before it are the lookahead.
    pub fn vad1(&mut self, buf: &[i16], off: usize, o: &mut bool) -> i16 {
        let mut pow_sum: i32 = 0;
        for i in 0..FRAME_LEN {
            let s = buf[off + i - LOOKAHEAD];
            pow_sum = l_mac(pow_sum, s, s, o);
        }
        if l_sub(pow_sum, POW_PITCH_THR, o) < 0 {
            self.pitch &= 0x3fff;
        }
        if l_sub(pow_sum, POW_COMPLEX_THR, o) < 0 {
            self.complex_low &= 0x3fff;
        }
        let mut level = [0i16; COMPLEN];
        self.filter_bank(&buf[off..off + FRAME_LEN], &mut level, o);
        self.vad_decision(&level, pow_sum, o)
    }
}
