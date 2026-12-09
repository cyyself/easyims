//! Voice activity detection: wb_vad.c.

use super::basic::*;

const COMPLEN: usize = 12;
const UNIRSHFT: i16 = 7;
const TONE_THR: i16 = 21298;
const SP_EST_COUNT: i16 = 80;
const SP_ACTIVITY_COUNT: i16 = 25;
const ALPHA_SP_UP: i32 = 4915;
const ALPHA_SP_DOWN: i32 = 4915;
const NOM_LEVEL: i16 = 2050;
const MIN_SPEECH_LEVEL1: i16 = 129;
const MIN_SPEECH_LEVEL2: i16 = 410;
const MIN_SPEECH_SNR: i32 = 4096;
const ALPHA_UP1: i32 = 1638;
const ALPHA_DOWN1: i32 = 2097;
const ALPHA_UP2: i32 = 491;
const ALPHA_DOWN2: i32 = 1867;
const ALPHA3: i32 = 1638;
const ALPHA4: i32 = 3276;
const ALPHA5: i32 = 16383;
const THR_MIN: i16 = 204;
const THR_HIGH: i32 = 768;
const NO_P1: i32 = 31744;
const NO_SLOPE: i32 = 1509;
const SP_CH_MIN: i16 = -96;
const SP_CH_MAX: i16 = 96;
const SP_P1: i32 = 22527;
const SP_SLOPE: i32 = -1339;
const HANG_HIGH: i32 = 12;
const HANG_LOW: i16 = 2;
const HANG_P1: i32 = 217;
const HANG_SLOPE: i32 = -1110;
const BURST_HIGH: i32 = 8;
const BURST_P1: i32 = 768;
const BURST_SLOPE: i32 = 297;
const STAT_COUNT: i16 = 20;
const STAT_THR_LEVEL: i16 = 184;
const STAT_THR: i16 = 1000;
const NOISE_MIN: i16 = 40;
const NOISE_MAX: i16 = 20000;
const NOISE_INIT: i16 = 150;
const VAD_POW_LOW: i32 = 30000;
const POW_TONE_THR: i32 = 686080;
const COEFF3: i32 = 13363;
const COEFF5_1: i32 = 21955;
const COEFF5_2: i32 = 6390;

#[derive(Clone, Default)]
pub(crate) struct VadState {
    bckr_est: [i16; COMPLEN],
    ave_level: [i16; COMPLEN],
    old_level: [i16; COMPLEN],
    sub_level: [i16; COMPLEN],
    a_data5: [[i16; 2]; 5],
    a_data3: [i16; 6],
    burst_count: i16,
    hang_count: i16,
    stat_count: i16,
    vadreg: i16,
    tone_flag: i16,
    sp_est_cnt: i16,
    sp_max: i16,
    sp_max_cnt: i16,
    speech_level: i16,
    prev_pow_sum: i32,
}

#[inline(always)]
fn vo_mult(a: i32, b: i32) -> i32 {
    (a * b) >> 15
}

#[inline(always)]
fn vo_mult_r(a: i32, b: i32) -> i32 {
    (a * b + 0x4000) >> 15
}

fn ilog2(mant: i16) -> i16 {
    let mut mant = if mant <= 0 { 1 } else { mant };
    let ex = norm_s(mant);
    mant = ((mant as i32) << ex) as i16;
    for _ in 0..3 {
        mant = vo_mult(mant as i32, mant as i32) as i16;
    }
    let l_temp = (mant as i32 * mant as i32) << 1;
    let ex2 = norm_l(l_temp);
    mant = extract_h(l_temp.wrapping_shl(ex2 as u32));
    let mut res = ((ex as i32 + 16) << 10) as i16;
    res = (res as i32 + ((ex2 as i32) << 6)) as i16;
    ((res as i32 + 127) - (mant as i32 >> 8)) as i16
}

fn filter5(buf: &mut [i16], i0: usize, i1: usize, data: &mut [i16; 2]) {
    let temp0 = (buf[i0] as i32 - vo_mult(COEFF5_1, data[0] as i32)) as i16;
    let temp1 = (data[0] as i32 + vo_mult(COEFF5_1, temp0 as i32)) as i16;
    data[0] = temp0;
    let temp0 = (buf[i1] as i32 - vo_mult(COEFF5_2, data[1] as i32)) as i16;
    let temp2 = (data[1] as i32 + vo_mult(COEFF5_2, temp0 as i32)) as i16;
    data[1] = temp0;
    buf[i0] = extract_h((temp1 as i32 + temp2 as i32) << 15);
    buf[i1] = extract_h((temp1 as i32 - temp2 as i32) << 15);
}

fn filter3(buf: &mut [i16], i0: usize, i1: usize, data: &mut i16) {
    let temp1 = (buf[i1] as i32 - vo_mult(COEFF3, *data as i32)) as i16;
    let temp2 = (*data as i32 + vo_mult(COEFF3, temp1 as i32)) as i16;
    *data = temp1;
    let in0 = buf[i0] as i32;
    buf[i1] = extract_h((in0 - temp2 as i32) << 15);
    buf[i0] = extract_h((in0 + temp2 as i32) << 15);
}

fn level_calculation(data: &[i16], sub_level: &mut i16, count1: usize, count2: usize, ind_m: usize, ind_a: usize, scale: i16) -> i16 {
    let mut l1: i32 = 0;
    for i in count1..count2 {
        l1 = l1.wrapping_add((abs_s(data[ind_m * i + ind_a]) as i32) << 1);
    }
    let mut l2 = l1.wrapping_add(l_shl(*sub_level as i32, 16 - scale));
    *sub_level = extract_h(l_shl(l1, scale));
    for i in 0..count1 {
        l2 = l2.wrapping_add((abs_s(data[ind_m * i + ind_a]) as i32) << 1);
    }
    extract_h(l_shl2(l2, scale))
}

impl VadState {
    pub(crate) fn new() -> VadState {
        let mut s = VadState::default();
        s.reset();
        s
    }

    pub(crate) fn reset(&mut self) {
        self.tone_flag = 0;
        self.vadreg = 0;
        self.hang_count = 0;
        self.burst_count = 0;
        self.a_data5 = [[0; 2]; 5];
        self.a_data3 = [0; 6];
        self.bckr_est = [NOISE_INIT; COMPLEN];
        self.old_level = [NOISE_INIT; COMPLEN];
        self.ave_level = [NOISE_INIT; COMPLEN];
        self.sub_level = [0; COMPLEN];
        self.sp_est_cnt = 0;
        self.sp_max = 0;
        self.sp_max_cnt = 0;
        self.speech_level = NOM_LEVEL;
        self.prev_pow_sum = 0;
    }

    fn filter_bank(&mut self, inp: &[i16], level: &mut [i16; COMPLEN]) {
        let mut t = [0i16; 256];
        for i in 0..256 {
            t[i] = inp[i] >> 1;
        }
        for i in 0..128 {
            filter5(&mut t, 2 * i, 2 * i + 1, &mut self.a_data5[0]);
        }
        for i in 0..64 {
            filter5(&mut t, 4 * i, 4 * i + 2, &mut self.a_data5[1]);
            filter5(&mut t, 4 * i + 1, 4 * i + 3, &mut self.a_data5[2]);
        }
        for i in 0..32 {
            filter5(&mut t, 8 * i, 8 * i + 4, &mut self.a_data5[3]);
            filter5(&mut t, 8 * i + 2, 8 * i + 6, &mut self.a_data5[4]);
            filter3(&mut t, 8 * i + 3, 8 * i + 7, &mut self.a_data3[0]);
        }
        for i in 0..16 {
            filter3(&mut t, 16 * i, 16 * i + 8, &mut self.a_data3[1]);
            filter3(&mut t, 16 * i + 4, 16 * i + 12, &mut self.a_data3[2]);
            filter3(&mut t, 16 * i + 6, 16 * i + 14, &mut self.a_data3[3]);
        }
        for i in 0..8 {
            filter3(&mut t, 32 * i, 32 * i + 16, &mut self.a_data3[4]);
            filter3(&mut t, 32 * i + 8, 32 * i + 24, &mut self.a_data3[5]);
        }
        let sl = &mut self.sub_level;
        level[11] = level_calculation(&t, &mut sl[11], 16, 64, 4, 1, 14);
        level[10] = level_calculation(&t, &mut sl[10], 8, 32, 8, 7, 15);
        level[9] = level_calculation(&t, &mut sl[9], 8, 32, 8, 3, 15);
        level[8] = level_calculation(&t, &mut sl[8], 8, 32, 8, 2, 15);
        level[7] = level_calculation(&t, &mut sl[7], 4, 16, 16, 14, 16);
        level[6] = level_calculation(&t, &mut sl[6], 4, 16, 16, 6, 16);
        level[5] = level_calculation(&t, &mut sl[5], 4, 16, 16, 4, 16);
        level[4] = level_calculation(&t, &mut sl[4], 4, 16, 16, 12, 16);
        level[3] = level_calculation(&t, &mut sl[3], 2, 8, 32, 8, 17);
        level[2] = level_calculation(&t, &mut sl[2], 2, 8, 32, 24, 17);
        level[1] = level_calculation(&t, &mut sl[1], 2, 8, 32, 16, 17);
        level[0] = level_calculation(&t, &mut sl[0], 2, 8, 32, 0, 17);
    }

    fn update_cntrl(&mut self, level: &[i16; COMPLEN]) {
        if (self.tone_flag & 0x7c00) == 0x7c00 || (self.vadreg & 0x7f80) == 0 {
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
                denom = ((denom as i32) << exp) as i16;
                let temp = div_s(num >> 1, denom);
                stat_rat = stat_rat.wrapping_add(shr(temp, 8 - exp));
            }
            if stat_rat > STAT_THR {
                self.stat_count = STAT_COUNT;
            } else if (self.vadreg & 0x4000) != 0 && self.stat_count != 0 {
                self.stat_count -= 1;
            }
        }
        let mut alpha = ALPHA4;
        if self.stat_count == STAT_COUNT {
            alpha = 32767;
        } else if (self.vadreg & 0x4000) == 0 {
            alpha = ALPHA5;
        }
        for i in 0..COMPLEN {
            self.ave_level[i] =
                (self.ave_level[i] as i32 + vo_mult_r(alpha, level[i] as i32 - self.ave_level[i] as i32)) as i16;
        }
    }

    fn hangover_addition(&mut self, low_power: bool, hang_len: i16, burst_len: i16) -> i16 {
        if low_power {
            self.burst_count = 0;
            self.hang_count = 0;
            return 0;
        }
        if (self.vadreg & 0x4000) != 0 {
            self.burst_count = self.burst_count.wrapping_add(1);
            if self.burst_count >= burst_len {
                self.hang_count = hang_len;
            }
            return 1;
        }
        self.burst_count = 0;
        if self.hang_count > 0 {
            self.hang_count -= 1;
            return 1;
        }
        0
    }

    fn noise_estimate_update(&mut self, level: &[i16; COMPLEN]) {
        self.update_cntrl(level);
        let (alpha_up, alpha_down, bckr_add) = if (0x7800 & self.vadreg) == 0 {
            (ALPHA_UP1, ALPHA_DOWN1, 2)
        } else if self.stat_count == 0 {
            (ALPHA_UP2, ALPHA_DOWN2, 2)
        } else {
            (0, ALPHA3, 0)
        };
        for i in 0..COMPLEN {
            let temp = self.old_level[i].wrapping_sub(self.bckr_est[i]);
            if temp < 0 {
                let v = add(self.bckr_est[i], vo_mult_r(alpha_down, temp as i32) as i16);
                self.bckr_est[i] = (v as i32 - 2) as i16;
                if self.bckr_est[i] < NOISE_MIN {
                    self.bckr_est[i] = NOISE_MIN;
                }
            } else {
                let v = (self.bckr_est[i] as i32 + vo_mult_r(alpha_up, temp as i32)) as i16;
                self.bckr_est[i] = (v as i32 + bckr_add) as i16;
                if self.bckr_est[i] > NOISE_MAX {
                    self.bckr_est[i] = NOISE_MAX;
                }
            }
        }
        self.old_level = *level;
    }

    fn vad_decision(&mut self, level: &[i16; COMPLEN], pow_sum: i32) -> i16 {
        let mut l_snr_sum: i32 = 0;
        for i in 0..COMPLEN {
            let exp = norm_s(self.bckr_est[i]);
            let mut temp = ((self.bckr_est[i] as i32) << exp) as i16;
            temp = div_s(level[i] >> 1, temp);
            temp = shl(temp, exp - (UNIRSHFT - 1));
            l_snr_sum = l_mac(l_snr_sum, temp, temp);
        }
        let mut l_temp: i32 = 0;
        for i in 1..COMPLEN {
            l_temp = l_temp.wrapping_add(self.bckr_est[i] as i32);
        }
        let noise_level = extract_h(l_temp.wrapping_shl(12));
        let temp = (vo_mult(noise_level as i32, MIN_SPEECH_SNR) << 3) as i16;
        if self.speech_level < temp {
            self.speech_level = temp;
        }
        let ilog2_noise_level = ilog2(noise_level);
        let ilog2_speech_level = ilog2(self.speech_level.wrapping_sub(temp));
        let temp = (vo_mult(NO_SLOPE, ilog2_noise_level as i32 - NO_P1) + THR_HIGH) as i16;
        let mut temp2 = (SP_CH_MIN as i32 + vo_mult(SP_SLOPE, ilog2_speech_level as i32 - SP_P1)) as i16;
        temp2 = temp2.clamp(SP_CH_MIN, SP_CH_MAX);
        let mut vad_thr = temp.wrapping_add(temp2);
        if vad_thr < THR_MIN {
            vad_thr = THR_MIN;
        }
        self.vadreg >>= 1;
        if l_snr_sum > (vad_thr as i32 * (512 * COMPLEN as i32)) << 1 {
            self.vadreg |= 0x4000;
        }
        let low_power_flag = pow_sum < VAD_POW_LOW;
        self.noise_estimate_update(level);
        let mut hang_len = (vo_mult(HANG_SLOPE, vad_thr as i32 - HANG_P1) + HANG_HIGH) as i16;
        if hang_len < HANG_LOW {
            hang_len = HANG_LOW;
        }
        let burst_len = (vo_mult(BURST_SLOPE, vad_thr as i32 - BURST_P1) + BURST_HIGH) as i16;
        self.hangover_addition(low_power_flag, hang_len, burst_len)
    }

    fn estimate_speech(&mut self, in_level: i16) {
        if self.sp_est_cnt.wrapping_sub(self.sp_max_cnt) > SP_EST_COUNT - SP_ACTIVITY_COUNT {
            self.sp_est_cnt = 0;
            self.sp_max = 0;
            self.sp_max_cnt = 0;
        }
        self.sp_est_cnt = self.sp_est_cnt.wrapping_add(1);
        if ((self.vadreg & 0x4000) != 0 || in_level > self.speech_level) && in_level > MIN_SPEECH_LEVEL1 {
            if in_level > self.sp_max {
                self.sp_max = in_level;
            }
            self.sp_max_cnt = self.sp_max_cnt.wrapping_add(1);
            if self.sp_max_cnt >= SP_ACTIVITY_COUNT {
                let tmp = self.sp_max >> 1;
                let alpha = if tmp > self.speech_level { ALPHA_SP_UP } else { ALPHA_SP_DOWN };
                if tmp > MIN_SPEECH_LEVEL2 {
                    self.speech_level = (self.speech_level as i32
                        + vo_mult_r(alpha, tmp as i32 - self.speech_level as i32))
                        as i16;
                }
                self.sp_max = 0;
                self.sp_max_cnt = 0;
                self.sp_est_cnt = 0;
            }
        }
    }

    pub(crate) fn tone_detection(&mut self, p_gain: i16) {
        self.tone_flag >>= 1;
        if p_gain > TONE_THR {
            self.tone_flag |= 0x4000;
        }
    }

    /// VAD decision for the 256 samples of `in_buf`.
    pub(crate) fn vad(&mut self, in_buf: &[i16]) -> i16 {
        let mut level = [0i16; COMPLEN];
        let mut l_temp: i32 = 0;
        for &v in in_buf.iter().take(256) {
            l_temp = l_mac(l_temp, v, v);
        }
        let pow_sum = l_add(l_temp, self.prev_pow_sum);
        self.prev_pow_sum = l_temp;
        if pow_sum < POW_TONE_THR {
            self.tone_flag &= 0x1fff;
        }
        self.filter_bank(in_buf, &mut level);
        let flag = self.vad_decision(&level, pow_sum);
        let mut l_temp: i32 = 0;
        for &v in level.iter().skip(1) {
            l_temp = l_temp.wrapping_add(v as i32);
        }
        let temp = extract_h(l_temp.wrapping_shl(12));
        self.estimate_speech(temp);
        flag
    }
}
