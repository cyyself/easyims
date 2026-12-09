//! Excitation: adaptive and algebraic codebooks, gains, concealment, post-processing.

use super::basic::*;
use super::filt::noise_gen_amrwb;
use super::tables::{T_QUA_GAIN6B, T_QUA_GAIN7B};
use super::L_SUBFR;

const INTER4_2: [[i16; 32]; 4] = [
    [
        0, -2, 4, -2, -10, 38, -88, 165, -275, 424, -619, 871, -1207, 1699, -2598, 5531, 14031,
        -2147, 780, -249, -16, 153, -213, 226, -209, 175, -133, 91, -55, 28, -10, 2,
    ],
    [
        1, -7, 19, -33, 47, -52, 43, -9, -60, 175, -355, 626, -1044, 1749, -3267, 10359, 10359,
        -3267, 1749, -1044, 626, -355, 175, -60, -9, 43, -52, 47, -33, 19, -7, 1,
    ],
    [
        2, -10, 28, -55, 91, -133, 175, -209, 226, -213, 153, -16, -249, 780, -2147, 14031, 5531,
        -2598, 1699, -1207, 871, -619, 424, -275, 165, -88, 38, -10, -2, 4, -2, 0,
    ],
    [
        1, -7, 22, -49, 92, -153, 231, -325, 431, -544, 656, -762, 853, -923, 968, 15401, 968, -923,
        853, -762, 656, -544, 431, -325, 231, -153, 92, -49, 22, -7, 1, 0,
    ],
];

/// Adaptive codebook: interpolates `buf[pos - T0 ..]` into `buf[pos .. pos + l_subfr]`.
pub(super) fn pred_lt4(buf: &mut [i16], pos: usize, t0: i16, frac: i16, l_subfr: usize) {
    let mut start = pos as isize - t0 as isize;
    let mut frac = -frac;
    if frac < 0 {
        frac += 4;
        start -= 1;
    }
    start -= 15;
    let fir = &INTER4_2[(3 - frac) as usize & 3];
    let start = start.max(0) as usize;
    for j in 0..l_subfr {
        let mut sum: i32 = 0x2000;
        let x = &buf[start + j..start + j + 32];
        for k in 0..32 {
            sum = fxp_mac_16by16(x[k], fir[k], sum);
        }
        buf[pos + j] = (sum >> 14) as i16;
    }
}

pub(super) fn dec_acelp_2p_in_64(index: i16, code: &mut [i16; L_SUBFR]) {
    *code = [0; L_SUBFR];
    let i = ((index >> 5) & 0x3e) as usize;
    code[i] = if ((index >> 6) & 32) == 0 { 512 } else { -512 };
    let i = (((index & 0x1f) << 1) + 1) as usize;
    code[i] = if (index & 32) == 0 { 512 } else { -512 };
}

const NB_POS: i16 = 16;

fn dec_1p_n1(index: i32, n: i16, offset: i16, pos: &mut [i16]) {
    let mask = (1i32 << n) - 1;
    let mut pos1 = ((index & mask) + offset as i32) as i16;
    if ((index >> n) & 1) == 1 {
        pos1 = pos1.wrapping_add(NB_POS);
    }
    pos[0] = pos1;
}

fn dec_2p_2n1(index: i32, n: i16, offset: i16, pos: &mut [i16]) {
    let mask = sub_int16(shl_int16(1, n), 1) as i32;
    let mut pos1 = add_int32(shr_int32(index, n) & mask, offset as i32) as i16;
    let tmp = shl_int16(n, 1);
    let i = index.wrapping_shr(tmp as u32) & 1;
    let mut pos2 = add_int16((index & mask) as i16, offset);
    if pos2 < pos1 {
        if i == 1 {
            pos1 = pos1.wrapping_add(NB_POS);
        } else {
            pos2 = pos2.wrapping_add(NB_POS);
        }
    } else if i == 1 {
        pos1 = pos1.wrapping_add(NB_POS);
        pos2 = pos2.wrapping_add(NB_POS);
    }
    pos[0] = pos1;
    pos[1] = pos2;
}

fn dec_3p_3n1(index: i32, n: i16, offset: i16, pos: &mut [i16]) {
    let mask = (1i32 << ((2 * n) - 1)) - 1;
    let idx = index & mask;
    let mut j = offset;
    let tmp = (n << 1) - 1;
    if ((index >> tmp) & 1) != 0 {
        j = j.wrapping_add(1 << (n - 1));
    }
    dec_2p_2n1(idx, n - 1, j, pos);
    let mask = (1i32 << (n + 1)) - 1;
    let idx = (index >> (n << 1)) & mask;
    dec_1p_n1(idx, n, offset, &mut pos[2..]);
}

fn dec_4p_4n1(index: i32, n: i16, offset: i16, pos: &mut [i16]) {
    let tmp = (n << 1) - 1;
    let mask = (1i32 << tmp) - 1;
    let idx = index & mask;
    let mut j = offset;
    if ((index >> tmp) & 1) != 0 {
        j = j.wrapping_add(1 << (n - 1));
    }
    dec_2p_2n1(idx, n - 1, j, pos);
    let tmp = (n << 1) + 1;
    let mask = (1i32 << tmp) - 1;
    let idx = (index >> (n << 1)) & mask;
    dec_2p_2n1(idx, n, offset, &mut pos[2..]);
}

fn dec_4p_4n(index: i32, n: i16, offset: i16, pos: &mut [i16]) {
    let n_1 = n - 1;
    let j = offset + (1 << n_1);
    match (index >> ((n << 2) - 2)) & 3 {
        0 => {
            if (index >> ((n_1 << 2) + 1)) & 1 != 0 {
                dec_4p_4n1(index, n_1, j, pos);
            } else {
                dec_4p_4n1(index, n_1, offset, pos);
            }
        }
        1 => {
            dec_1p_n1(index >> ((3 * n_1) + 1), n_1, offset, pos);
            dec_3p_3n1(index, n_1, j, &mut pos[1..]);
        }
        2 => {
            dec_2p_2n1(index >> ((n_1 << 1) + 1), n_1, offset, pos);
            dec_2p_2n1(index, n_1, j, &mut pos[2..]);
        }
        _ => {
            dec_3p_3n1(index >> (n_1 + 1), n_1, offset, pos);
            dec_1p_n1(index, n_1, j, &mut pos[3..]);
        }
    }
}

fn dec_5p_5n(index: i32, n: i16, offset: i16, pos: &mut [i16]) {
    let n_1 = n - 1;
    let j = add_int16(offset, shl_int16(1, n_1));
    let idx = index >> ((n << 1) + 1);
    if (index >> ((5 * n) - 1)) & 1 != 0 {
        dec_3p_3n1(idx, n_1, j, pos);
    } else {
        dec_3p_3n1(idx, n_1, offset, pos);
    }
    dec_2p_2n1(index, n, offset, &mut pos[3..]);
}

fn dec_6p_6n_2(index: i32, n: i16, offset: i16, pos: &mut [i16]) {
    let n_1 = n - 1;
    let j = offset + (1 << n_1);
    let (mut offset_a, mut offset_b) = (j, j);
    if ((index >> (6 * n - 5)) & 1) == 0 {
        offset_a = offset;
    } else {
        offset_b = offset;
    }
    match (index >> (6 * n - 4)) & 3 {
        0 => {
            dec_5p_5n(index >> n, n_1, offset_a, pos);
            dec_1p_n1(index, n_1, offset_a, &mut pos[5..]);
        }
        1 => {
            dec_5p_5n(index >> n, n_1, offset_a, pos);
            dec_1p_n1(index, n_1, offset_b, &mut pos[5..]);
        }
        2 => {
            dec_4p_4n(index >> (2 * n_1 + 1), n_1, offset_a, pos);
            dec_2p_2n1(index, n_1, offset_b, &mut pos[4..]);
        }
        _ => {
            dec_3p_3n1(index >> (3 * n_1 + 1), n_1, offset, pos);
            dec_3p_3n1(index, n_1, j, &mut pos[3..]);
        }
    }
}

fn add_pulses(pos: &[i16], track: usize, code: &mut [i16; L_SUBFR]) {
    for &p in pos {
        let i = (((p & (NB_POS - 1)) as usize) << 2) + track;
        if (p & NB_POS) == 0 {
            code[i] = code[i].wrapping_add(512);
        } else {
            code[i] = code[i].wrapping_sub(512);
        }
    }
}

pub(super) fn dec_acelp_4p_in_64(index: &[i16; 8], nbbits: i16, code: &mut [i16; L_SUBFR]) {
    *code = [0; L_SUBFR];
    let mut pos = [0i16; 6];
    let ix = |k: usize| index[k] as i32;
    match nbbits {
        20 => {
            for k in 0..4 {
                dec_1p_n1(ix(k), 4, 0, &mut pos);
                add_pulses(&pos[..1], k, code);
            }
        }
        36 => {
            for k in 0..4 {
                dec_2p_2n1(ix(k), 4, 0, &mut pos);
                add_pulses(&pos[..2], k, code);
            }
        }
        44 => {
            for k in 0..2 {
                dec_3p_3n1(ix(k), 4, 0, &mut pos);
                add_pulses(&pos[..3], k, code);
            }
            for k in 2..4 {
                dec_2p_2n1(ix(k), 4, 0, &mut pos);
                add_pulses(&pos[..2], k, code);
            }
        }
        52 => {
            for k in 0..4 {
                dec_3p_3n1(ix(k), 4, 0, &mut pos);
                add_pulses(&pos[..3], k, code);
            }
        }
        64 => {
            for k in 0..4 {
                dec_4p_4n((ix(k) << 14) + ix(k + 4), 4, 0, &mut pos);
                add_pulses(&pos[..4], k, code);
            }
        }
        72 => {
            for k in 0..2 {
                dec_5p_5n((ix(k) << 10) + ix(k + 4), 4, 0, &mut pos);
                add_pulses(&pos[..5], k, code);
            }
            for k in 2..4 {
                dec_4p_4n((ix(k) << 14) + ix(k + 4), 4, 0, &mut pos);
                add_pulses(&pos[..4], k, code);
            }
        }
        88 => {
            for k in 0..4 {
                dec_6p_6n_2((ix(k) << 11) + ix(k + 4), 4, 0, &mut pos);
                add_pulses(&pos[..6], k, code);
            }
        }
        _ => {}
    }
}

pub(super) fn median5(x: &[i16]) -> i16 {
    let (mut x1, mut x2, mut x3, mut x4, mut x5) = (x[0], x[1], x[2], x[3], x[4]);
    if x2 < x1 {
        std::mem::swap(&mut x1, &mut x2);
    }
    if x3 < x1 {
        std::mem::swap(&mut x1, &mut x3);
    }
    if x4 < x1 {
        std::mem::swap(&mut x1, &mut x4);
    }
    if x5 < x1 {
        x5 = x1;
    }
    if x3 < x2 {
        std::mem::swap(&mut x2, &mut x3);
    }
    if x4 < x2 {
        std::mem::swap(&mut x2, &mut x4);
    }
    if x5 < x2 {
        x5 = x2;
    }
    if x4 < x3 {
        x3 = x4;
    }
    if x5 < x3 {
        x3 = x5;
    }
    x3
}

pub(super) fn dec_gain2_amr_wb_init(mem: &mut [i16; 23]) {
    *mem = [0; 23];
    mem[..4].fill(-14336);
    mem[22] = 21845;
}

const PDOWN_UNUSABLE: [i16; 7] = [32767, 31130, 29491, 24576, 7537, 1638, 328];
const CDOWN_UNUSABLE: [i16; 7] = [32767, 16384, 8192, 8192, 8192, 4915, 3277];
const PDOWN_USABLE: [i16; 7] = [32767, 32113, 31457, 24576, 7537, 1638, 328];
const CDOWN_USABLE: [i16; 7] = [32767, 32113, 32113, 32113, 32113, 32113, 22938];
const PRED: [i16; 4] = [4096, 3277, 2458, 1638];

/// Returns (gain_pit, gain_code).
#[allow(clippy::too_many_arguments)]
pub(super) fn dec_gain2_amr_wb(
    index: i16,
    nbits: i16,
    code: &[i16; L_SUBFR],
    bfi: bool,
    prev_bfi: i16,
    state: i16,
    unusable_frame: bool,
    vad_hist: i16,
    mem: &mut [i16; 23],
) -> (i16, i32) {
    // mem: past_qua_en[0..4], past_gain_pit[4], past_gain_code[5], prev_gc[6], pbuf[7..12],
    // gbuf[12..17], pbuf2[17..22]
    const PGP: usize = 4;
    const PGC: usize = 5;
    const PREV_GC: usize = 6;
    const PBUF: usize = 7;
    const GBUF: usize = 12;
    const PBUF2: usize = 17;
    let state = state.clamp(0, 6) as usize;

    let (l, exp) = dot_product12(code, code, L_SUBFR);
    let (mut l, mut exp) = (l, exp - 24);
    one_ov_sqrt_norm(&mut l, &mut exp);
    let gcode_inov = extract_h(shl_int32(l, exp - 3));

    if bfi {
        let tmp = median5(&mem[PBUF..PBUF + 5]);
        mem[PGP] = tmp.min(15565);
        let gain_pit = if unusable_frame {
            mult_int16(PDOWN_UNUSABLE[state], mem[PGP])
        } else {
            mult_int16(PDOWN_USABLE[state], mem[PGP])
        };
        let tmp = median5(&mem[GBUF..GBUF + 5]);
        mem[PGC] = if vad_hist > 2 {
            tmp
        } else if unusable_frame {
            mult_int16(CDOWN_UNUSABLE[state], tmp)
        } else {
            mult_int16(CDOWN_USABLE[state], tmp)
        };
        let l = mem[3] as i32 + mem[2] as i32 + mem[1] as i32 + mem[0] as i32;
        // past_qua_en[3] is kept as is (sic)
        mem[2] = mem[1];
        mem[1] = mem[0];
        let mut qua_ener = (l >> 3) as i16;
        qua_ener = qua_ener.wrapping_sub(3072);
        if qua_ener < -14336 {
            qua_ener = -14336;
        }
        mem[0] = qua_ener;
        for i in 1..5 {
            mem[GBUF + i - 1] = mem[GBUF + i];
            mem[PBUF + i - 1] = mem[PBUF + i];
        }
        mem[GBUF + 4] = mem[PGC];
        mem[PBUF + 4] = mem[PGP];
        return (gain_pit, mul_16by16_to_int32(mem[PGC], gcode_inov));
    }

    let mut l = l_deposit_h(30);
    l = shl_int32(l, 8);
    for k in 0..4 {
        l = mac_16by16_to_int32(l, PRED[k], mem[k]);
    }
    let gcode0 = extract_h(l);
    let l = (gcode0 as i32 * 5443) >> 7;
    let (exp_gcode0, frac) = int32_to_dpf(l);
    let gcode0 = power_of_2(14, frac) as i16;
    let exp_gcode0 = exp_gcode0.wrapping_sub(14);
    let idx = (index as usize) << 1;
    let (gain_pit, g_code) = if nbits == 6 {
        (T_QUA_GAIN6B[idx & 127], T_QUA_GAIN6B[(idx & 127) + 1])
    } else {
        (T_QUA_GAIN7B[idx & 255], T_QUA_GAIN7B[(idx & 255) + 1])
    };
    let l = mul_16by16_to_int32(g_code, gcode0);
    let mut gain_cod = shl_int32(l, exp_gcode0.wrapping_add(4));
    if prev_bfi == 1 {
        let l = mul_16by16_to_int32(mem[PREV_GC], 5120);
        if gain_cod > l && gain_cod > 6553600 {
            gain_cod = l;
        }
    }
    mem[PGC] = amr_wb_round(shl_int32(gain_cod, 3));
    mem[PGP] = gain_pit;
    mem[PREV_GC] = mem[PGC];
    // The C's "shift" of these buffers only moves the second entry to the first (sic).
    mem[GBUF] = mem[GBUF + 1];
    mem[PBUF] = mem[PBUF + 1];
    mem[PBUF2] = mem[PBUF2 + 1];
    mem[GBUF + 4] = mem[PGC];
    mem[PBUF + 4] = mem[PGP];
    mem[PBUF2 + 4] = mem[PGP];
    let (hi, lo) = int32_to_dpf(gain_cod);
    let l = mul_32by16(hi, lo, gcode_inov);
    gain_cod = shl_int32(l, 3);
    mem[3] = mem[2];
    mem[2] = mem[1];
    mem[1] = mem[0];
    let (exp, frac) = amrwb_log_2(g_code as i32);
    let exp = exp.wrapping_sub(11);
    let l = mul_32by16(exp, frac, 24660);
    mem[0] = (l >> 3) as i16;
    (gain_pit, gain_cod)
}

fn insertion_sort(a: &mut [i16; 5]) {
    for n in 0..5 {
        let x = a[n];
        let mut i = n as isize - 1;
        while i >= 0 {
            if x < a[i as usize] {
                a[i as usize + 1] = a[i as usize];
                i -= 1;
            } else {
                break;
            }
        }
        a[(i + 1) as usize] = x;
    }
}

pub(super) fn init_lagconc(lag_hist: &mut [i16; 5]) {
    *lag_hist = [64; 5];
}

pub(super) fn lagconceal(
    gain_hist: &[i16],
    lag_hist: &[i16; 5],
    t0: &mut i16,
    old_t0: i16,
    seed: &mut i16,
    unusable_frame: bool,
) {
    let last_gain = gain_hist[4];
    let sec_last_gain = gain_hist[3];
    let last_lag = lag_hist[0];
    let mut min_lag = lag_hist[0];
    let mut max_lag = lag_hist[0];
    for &v in &lag_hist[1..] {
        if v < min_lag {
            min_lag = v;
        }
        if v > max_lag {
            max_lag = v;
        }
    }
    let mut min_gain = gain_hist[0];
    for &g in &gain_hist[1..5] {
        if g < min_gain {
            min_gain = g;
        }
    }
    let lag_dif = sub_int16(max_lag, min_lag);
    let random_lag = |seed: &mut i16| -> i16 {
        let mut h = *lag_hist;
        insertion_sort(&mut h);
        let mut d = sub_int16(h[4], h[2]);
        if d > 40 {
            d = 40;
        }
        let dn = noise_gen_amrwb(seed);
        let d2 = mult_int16(d >> 1, dn);
        let tmp = add_int16(add_int16(h[2], h[3]), h[4]);
        add_int16(mult_int16(tmp, 10923), d2)
    };
    if unusable_frame {
        if min_gain > 8192 && lag_dif < 10 {
            *t0 = old_t0;
        } else if last_gain > 8192 && sec_last_gain > 8192 {
            *t0 = lag_hist[0];
        } else {
            *t0 = random_lag(seed);
        }
        if *t0 > max_lag {
            *t0 = max_lag;
        }
        if *t0 < min_lag {
            *t0 = min_lag;
        }
    } else {
        let mut mean_lag: i16 = 0;
        for &v in lag_hist {
            mean_lag = add_int16(mean_lag, v);
        }
        mean_lag = mult_int16(mean_lag, 6554);
        let t = *t0 as i32;
        let tmp = (t - max_lag as i32) as i16;
        let tmp2 = (t - last_lag as i32) as i16;
        let keep = (lag_dif < 10 && t > (min_lag as i32 - 5) && tmp < 5)
            || (last_gain > 8192 && sec_last_gain > 8192 && (tmp2 as i32 + 10) > 0 && tmp2 < 10)
            || (min_gain < 6554 && last_gain == min_gain && *t0 > min_lag && *t0 < max_lag)
            || (lag_dif < 70 && *t0 > min_lag && *t0 < max_lag)
            || (*t0 > mean_lag && *t0 < max_lag);
        if !keep {
            if (min_gain > 8192 && lag_dif < 10) || (last_gain > 8192 && sec_last_gain > 8192) {
                *t0 = lag_hist[0];
            } else {
                *t0 = random_lag(seed);
            }
            if *t0 > max_lag {
                *t0 = max_lag;
            }
            if *t0 < min_lag {
                *t0 = min_lag;
            }
        }
    }
}

const PH_IMP_LOW: [i16; L_SUBFR] = [
    20182, 9693, 3270, -3437, 2864, -5240, 1589, -1357, 600, 3893, -1497, -698, 1203, -5249, 1199,
    5371, -1488, -705, -2887, 1976, 898, 721, -3876, 4227, -5112, 6400, -1032, -4725, 4093, -4352,
    3205, 2130, -1996, -1835, 2648, -1786, -406, 573, 2484, -3608, 3139, -1363, -2566, 3808, -639,
    -2051, -541, 2376, 3932, -6262, 1432, -3601, 4889, 370, 567, -1163, -2854, 1914, 39, -2418,
    3454, 2975, -4021, 3431,
];
const PH_IMP_MID: [i16; L_SUBFR] = [
    24098, 10460, -5263, -763, 2048, -927, 1753, -3323, 2212, 652, -2146, 2487, -3539, 4109,
    -2107, -374, -626, 4270, -5485, 2235, 1858, -2769, 744, 1140, -763, -1615, 4060, -4574, 2982,
    -1163, 731, -1098, 803, 167, -714, 606, -560, 639, 43, -1766, 3228, -2782, 665, 763, 233,
    -2002, 1291, 1871, -3470, 1032, 2710, -4040, 3624, -4214, 5292, -4270, 1563, 108, -580, 1642,
    -2458, 957, 544, 2540,
];

pub(super) fn phase_dispersion(gain_code: i16, gain_pit: i16, code: &mut [i16; L_SUBFR], mode: i16, disp_mem: &mut [i16; 8]) {
    const PITCH_0_9: i16 = 14746;
    const PITCH_0_6: i16 = 9830;
    let mut code2 = [0i16; 2 * L_SUBFR];
    // disp_mem: prev_state[0], prev_gain_code[1], prev_gain_pit[2..8]
    let mut state: i16 = if gain_pit < PITCH_0_6 {
        0
    } else if gain_pit < PITCH_0_9 {
        1
    } else {
        2
    };
    for i in (1..6).rev() {
        disp_mem[2 + i] = disp_mem[2 + i - 1];
    }
    disp_mem[2] = gain_pit;
    if sub_int16(gain_code, disp_mem[1]) > shl_int16(disp_mem[1], 1) {
        if state < 2 {
            state += 1;
        }
    } else {
        let j = disp_mem[2..8].iter().filter(|&&g| g < PITCH_0_6).count();
        if j > 2 {
            state = 0;
        }
        if state as i32 > disp_mem[0] as i32 + 1 {
            state -= 1;
        }
    }
    disp_mem[1] = gain_code;
    disp_mem[0] = state;
    state += mode;
    let imp = match state {
        0 => Some(&PH_IMP_LOW),
        1 => Some(&PH_IMP_MID),
        _ => None,
    };
    if let Some(imp) = imp {
        for i in 0..L_SUBFR {
            if code[i] != 0 {
                for j in 0..L_SUBFR {
                    code2[i + j] = add_int16(code2[i + j], mult_int16_r(code[i], imp[j]));
                }
            }
        }
    }
    if state < 2 {
        for i in 0..L_SUBFR {
            code[i] = add_int16(code2[i], code2[i + L_SUBFR]);
        }
    }
}

pub(super) fn voice_factor(exc: &[i16], q_exc: i16, gain_pit: i16, code: &[i16], gain_code: i16, l_subfr: usize) -> i16 {
    let (l, exp1) = dot_product12(exc, exc, l_subfr);
    let mut ener1 = extract_h(l);
    let mut exp1 = sub_int16(exp1, q_exc << 1);
    let l = mul_16by16_to_int32(gain_pit, gain_pit);
    let exp = normalize_amr_wb(l);
    let tmp = (l.wrapping_shl(exp as u32) >> 16) as i16;
    ener1 = mult_int16(ener1, tmp);
    exp1 = exp1.wrapping_sub(exp + 10);
    let (l, exp2) = dot_product12(code, code, l_subfr);
    let mut ener2 = extract_h(l);
    let exp = norm_s(gain_code);
    let tmp = shl_int16(gain_code, exp);
    let tmp = mult_int16(tmp, tmp);
    ener2 = mult_int16(ener2, tmp);
    let exp2 = exp2.wrapping_sub(exp << 1);
    let i = exp1.wrapping_sub(exp2) as i32;
    if i >= 0 {
        ener1 >>= 1;
        ener2 = (ener2 as i32).wrapping_shr((i + 1) as u32) as i16;
    } else {
        ener1 = (ener1 as i32).wrapping_shr((1 - i) as u32) as i16;
        ener2 >>= 1;
    }
    let tmp = ener1.wrapping_sub(ener2);
    ener1 = ener1.wrapping_add(ener2).wrapping_add(1);
    if tmp >= 0 {
        div_16by16(tmp, ener1)
    } else {
        negate_int16(div_16by16(negate_int16(tmp), ener1))
    }
}

pub(super) fn agc2_amr_wb(sig_in: &[i16], sig_out: &mut [i16], l_trm: usize) {
    let temp = sig_out[0] >> 2;
    let mut s = fxp_mul_16by16(temp, temp) << 1;
    for &v in &sig_out[1..l_trm] {
        let t = v >> 2;
        s = mac_16by16_to_int32(s, t, t);
    }
    if s == 0 {
        return;
    }
    let mut exp = normalize_amr_wb(s) - 1;
    let gain_out = amr_wb_round(s.wrapping_shl(exp as u32));
    let temp = sig_in[0] >> 2;
    let mut s = mul_16by16_to_int32(temp, temp);
    for &v in &sig_in[1..l_trm] {
        let t = v >> 2;
        s = mac_16by16_to_int32(s, t, t);
    }
    let g0 = if s == 0 {
        0
    } else {
        let i = normalize_amr_wb(s);
        let gain_in = amr_wb_round(s.wrapping_shl(i as u32));
        exp -= i;
        let mut s = div_16by16(gain_out, gain_in) as i32;
        s = shl_int32(s, 7);
        s = shr_int32(s, exp);
        s = one_ov_sqrt(s);
        amr_wb_round(shl_int32(s, 9))
    };
    for v in sig_out[..l_trm].iter_mut() {
        *v = extract_h(shl_int32(fxp_mul_16by16(*v, g0), 3));
    }
}
