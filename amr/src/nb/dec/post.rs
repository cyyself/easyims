//! Post-processing: formant post filter, AGC, high-pass output filter (opencore `pstfilt`,
//! `agc`, `preemph`, `post_pro`).

use super::super::basic::*;
use super::super::common::*;

fn energy_old(x: &[i16], o: &mut bool) -> i32 {
    let mut s = 0;
    for &v in x {
        let t = v >> 2;
        s = l_mac(s, t, t, o);
    }
    s
}

fn energy_new(x: &[i16], o: &mut bool) -> i32 {
    let ov_save = *o;
    let mut s = 0;
    for &v in x {
        s = l_mac(s, v, v, o);
    }
    if s != MAX_32 {
        s >> 4
    } else {
        *o = ov_save;
        energy_old(x, o)
    }
}

pub fn agc(past_gain: &mut i16, sig_in: &[i16], sig_out: &mut [i16], agc_fac: i16, l_trm: usize, o: &mut bool) {
    let s = energy_new(&sig_out[..l_trm], o);
    if s == 0 {
        *past_gain = 0;
        return;
    }
    let mut exp = norm_l(s) - 1;
    let gain_out = pv_round(l_shl(s, exp, o), o);
    let s = energy_new(&sig_in[..l_trm], o);
    let g0 = if s == 0 {
        0
    } else {
        let i = norm_l(s);
        let gain_in = pv_round(s << i, o);
        exp -= i;
        let temp = div_s(gain_out, gain_in);
        let s = (temp as i32) << 7;
        let s = l_shr(s, exp, o);
        let s = inv_sqrt(s);
        let l = s << 9;
        let i = (l.wrapping_add(0x8000) >> 16) as i16;
        let temp = 32767 - agc_fac;
        ((i as i32 * temp as i32) >> 15) as i16
    };
    let mut gain = *past_gain;
    for x in sig_out.iter_mut().take(l_trm) {
        gain = ((gain as i32 * agc_fac as i32) >> 15) as i16;
        gain = gain.wrapping_add(g0);
        let l = (*x as i32 * gain as i32) << 1;
        *x = (l >> 13) as i16;
    }
    *past_gain = gain;
}

pub fn agc2(sig_in: &[i16], sig_out: &mut [i16], l_trm: usize, o: &mut bool) {
    let s = energy_new(&sig_out[..l_trm], o);
    if s == 0 {
        return;
    }
    let mut exp = norm_l(s) - 1;
    let gain_out = pv_round(l_shl(s, exp, o), o);
    let s = energy_new(&sig_in[..l_trm], o);
    let g0 = if s == 0 {
        0
    } else {
        let i = norm_l(s);
        let gain_in = pv_round(l_shl(s, i, o), o);
        exp -= i;
        let temp = div_s(gain_out, gain_in);
        let mut s = temp as i32;
        if s > 0x00ff_ffff {
            s = MAX_32;
        } else if s < -16_777_216 {
            s = MIN_32;
        } else {
            s <<= 7;
        }
        let s = l_shr(s, exp, o);
        let s = inv_sqrt(s);
        let l = if s > 0x003f_ffff {
            MAX_32
        } else if s < -4_194_304 {
            MIN_32
        } else {
            s << 9
        };
        pv_round(l, o)
    };
    for i in (0..l_trm).rev() {
        let l = l_mult(sig_out[i], g0, o);
        sig_out[i] = if l > 0x0fff_ffff {
            MAX_16
        } else if l < -268_435_456 {
            MIN_16
        } else {
            (l >> 13) as i16
        };
    }
}

fn preemphasis(mem_pre: &mut i16, signal: &mut [i16], g: i16, l: usize, o: &mut bool) {
    let temp = signal[l - 1];
    for i in (1..l).rev() {
        let t2 = mult(g, signal[i - 1], o);
        signal[i] = sub(signal[i], t2, o);
    }
    let t2 = mult(g, *mem_pre, o);
    signal[0] = sub(signal[0], t2, o);
    *mem_pre = temp;
}

const L_H: usize = 22;
const MU: i32 = 26214;
const AGC_FAC: i16 = 29491;
static GAMMA3_MR122: [i16; M] = [22938, 16057, 11240, 7868, 5508, 3856, 2699, 1889, 1322, 925];
static GAMMA3: [i16; M] = [18022, 9912, 5451, 2998, 1649, 907, 499, 274, 151, 83];
static GAMMA4_MR122: [i16; M] = [24576, 18432, 13824, 10368, 7776, 5832, 4374, 3281, 2461, 1846];
static GAMMA4: [i16; M] = [22938, 16057, 11240, 7868, 5508, 3856, 2699, 1889, 1322, 925];

#[derive(Clone)]
pub struct PostFilter {
    res2: [i16; L_SUBFR],
    mem_syn_pst: [i16; M],
    mem_pre: i16,
    past_gain: i16,
    synth_buf: [i16; M + L_FRAME],
}

impl PostFilter {
    pub fn new() -> Self {
        PostFilter { res2: [0; L_SUBFR], mem_syn_pst: [0; M], mem_pre: 0, past_gain: 4096, synth_buf: [0; M + L_FRAME] }
    }

    pub fn filter(&mut self, mode: Mode, syn: &mut [i16; L_FRAME], az_4: &[i16], o: &mut bool) {
        self.synth_buf[M..].copy_from_slice(syn);
        let mut ap3 = [0i16; MP1];
        let mut ap4 = [0i16; MP1];
        for (sf, i_subfr) in (0..L_FRAME).step_by(L_SUBFR).enumerate() {
            let az = &az_4[sf * MP1..];
            if mode == MR122 || mode == MR102 {
                weight_ai(az, &GAMMA3_MR122, &mut ap3);
                weight_ai(az, &GAMMA4_MR122, &mut ap4);
            } else {
                weight_ai(az, &GAMMA3, &mut ap3);
                weight_ai(az, &GAMMA4, &mut ap4);
            }
            residu(&ap3, &self.synth_buf, M + i_subfr, &mut self.res2, L_SUBFR);
            let mut h = [0i16; L_H];
            h[..MP1].copy_from_slice(&ap3);
            let mut zmem = [0i16; M];
            syn_filt_inplace(&ap4, &mut h, L_H, &mut zmem, false);
            let mut l: i32 = 0;
            for i in (0..L_H).rev() {
                let mut t = h[i] as i32 * h[i] as i32;
                if t != 0x4000_0000 {
                    t <<= 1;
                } else {
                    *o = true;
                    break;
                }
                l = l_add(l, t, o);
            }
            let temp1 = (l >> 16) as i16;
            let mut l: i32 = 0;
            for i in (0..L_H - 1).rev() {
                let mut t = h[i] as i32 * h[i + 1] as i32;
                if t != 0x4000_0000 {
                    t <<= 1;
                } else {
                    *o = true;
                    break;
                }
                l = l_add(l, t, o);
            }
            let mut temp2 = (l >> 16) as i16;
            if temp2 <= 0 {
                temp2 = 0;
            } else {
                temp2 = ((temp2 as i32 * MU) >> 15) as i16;
                temp2 = div_s(temp2, temp1);
            }
            preemphasis(&mut self.mem_pre, &mut self.res2, temp2, L_SUBFR, o);
            syn_filt(&ap4, &self.res2, &mut syn[i_subfr..], L_SUBFR, &mut self.mem_syn_pst, true);
            agc(&mut self.past_gain, &self.synth_buf[M + i_subfr..], &mut syn[i_subfr..], AGC_FAC, L_SUBFR, o);
        }
        self.synth_buf.copy_within(L_FRAME..L_FRAME + M, 0);
    }
}

#[derive(Clone, Default)]
pub struct PostProcess {
    y2_hi: i16,
    y2_lo: i16,
    y1_hi: i16,
    y1_lo: i16,
    x0: i16,
    x1: i16,
}

impl PostProcess {
    pub fn process(&mut self, signal: &mut [i16], o: &mut bool) {
        const B: [i32; 3] = [7699, -15398, 7699];
        const A: [i32; 3] = [8192, 15836, -7667];
        for s in signal.iter_mut() {
            let x2 = self.x1;
            self.x1 = self.x0;
            self.x0 = *s;
            let mut l = self.y1_hi as i32 * A[1];
            l = l.wrapping_add((self.y1_lo as i32 * A[1]) >> 15);
            l = l.wrapping_add(self.y2_hi as i32 * A[2]);
            l = l.wrapping_add((self.y2_lo as i32 * A[2]) >> 15);
            l = l.wrapping_add(self.x0 as i32 * B[0]);
            l = l.wrapping_add(self.x1 as i32 * B[1]);
            l = l.wrapping_add(x2 as i32 * B[2]);
            l = l_shl(l, 3, o);
            *s = pv_round(l_shl(l, 1, o), o);
            self.y2_hi = self.y1_hi;
            self.y2_lo = self.y1_lo;
            self.y1_hi = (l >> 16) as i16;
            self.y1_lo = ((l >> 1) - ((self.y1_hi as i32) << 15)) as i16;
        }
    }
}
