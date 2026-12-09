//! Filters of the decoder: synthesis, de-emphasis, high-pass, band-pass, low-pass, oversampling.

use super::basic::*;
use super::{L_SUBFR, L_SUBFR16K, M};

pub(super) fn noise_gen_amrwb(seed: &mut i16) -> i16 {
    *seed = fxp_mac_16by16(*seed, 31821, 13849) as i16;
    *seed
}

pub(super) fn preemph_amrwb_dec(x: &mut [i16], mu: i16, lg: usize) {
    for i in (1..lg).rev() {
        let l = msu_16by16_from_int32((x[i] as i32) << 16, x[i - 1], mu);
        x[i] = amr_wb_round(l);
    }
}

pub(super) fn pit_shrp(x: &mut [i16], pit_lag: i16, sharp: i16, l_subfr: usize) {
    let lag = pit_lag.max(0) as usize;
    for i in lag..l_subfr {
        let l = mac_16by16_to_int32((x[i] as i32) << 16, x[i - lag], sharp);
        x[i] = amr_wb_round(l);
    }
}

pub(super) fn scale_signal(x: &mut [i16], exp: i16) {
    if exp > 0 {
        for v in x.iter_mut() {
            let l = shl_int32((*v as i32) << 16, exp);
            *v = amr_wb_round(l);
        }
    } else if exp < 0 {
        let e = ((-(exp as i32)) & 0xf) as u32;
        let tmp = (0x8000i32 >> (16 - e)) as i16;
        let n = x.len() & !1;
        for v in x[..n].iter_mut() {
            *v = add_int16(*v, tmp) >> e;
        }
    }
}

pub(super) fn weight_amrwb_lpc(a: &[i16], ap: &mut [i16], gamma: i16, m: usize) {
    ap[0] = a[0];
    let mut fac = gamma;
    for i in 1..m {
        ap[i] = (fxp_mac_16by16(a[i], fac, 0x4000) >> 15) as i16;
        fac = (fxp_mac_16by16(fac, gamma, 0x4000) >> 15) as i16;
    }
    ap[m] = (fxp_mac_16by16(a[m], fac, 0x4000) >> 15) as i16;
}

/// `x` and `y` may be the same buffer in the C; here `sig` is filtered in place.
pub(super) fn wb_syn_filt(a: &[i16], m: usize, sig: &mut [i16], lg: usize, mem: &mut [i16]) {
    let mut ybuf = [0i16; 20 + 80];
    ybuf[..m].copy_from_slice(&mem[..m]);
    // yy[k] == ybuf[m + k]
    for i in 0..lg >> 2 {
        let b = (i << 2) + m;
        let yy = |k: isize, ybuf: &[i16; 100]| ybuf[(b as isize + k) as usize];
        let mut l1 = -((sig[i << 2] as i32) << 11);
        let mut l2 = -((sig[(i << 2) + 1] as i32) << 11);
        let mut l3 = -((sig[(i << 2) + 2] as i32) << 11);
        let mut l4 = -((sig[(i << 2) + 3] as i32) << 11);
        l1 = fxp_mac_16by16(yy(-3, &ybuf), a[3], l1);
        l2 = fxp_mac_16by16(yy(-2, &ybuf), a[3], l2);
        l1 = fxp_mac_16by16(yy(-2, &ybuf), a[2], l1);
        l2 = fxp_mac_16by16(yy(-1, &ybuf), a[2], l2);
        l1 = fxp_mac_16by16(yy(-1, &ybuf), a[1], l1);
        let mut j = 4usize;
        while j < m {
            let jj = j as isize;
            l1 = fxp_mac_16by16(yy(-1 - jj, &ybuf), a[j + 1], l1);
            l2 = fxp_mac_16by16(yy(-jj, &ybuf), a[j + 1], l2);
            l1 = fxp_mac_16by16(yy(-jj, &ybuf), a[j], l1);
            l2 = fxp_mac_16by16(yy(1 - jj, &ybuf), a[j], l2);
            l3 = fxp_mac_16by16(yy(1 - jj, &ybuf), a[j + 1], l3);
            l4 = fxp_mac_16by16(yy(2 - jj, &ybuf), a[j + 1], l4);
            l3 = fxp_mac_16by16(yy(2 - jj, &ybuf), a[j], l3);
            l4 = fxp_mac_16by16(yy(3 - jj, &ybuf), a[j], l4);
            j += 2;
        }
        let jj = j as isize;
        l1 = fxp_mac_16by16(yy(-jj, &ybuf), a[j], l1);
        l2 = fxp_mac_16by16(yy(1 - jj, &ybuf), a[j], l2);
        l3 = fxp_mac_16by16(yy(2 - jj, &ybuf), a[j], l3);
        l4 = fxp_mac_16by16(yy(3 - jj, &ybuf), a[j], l4);
        l1 = shl_int32(l1, 4);
        let v = amr_wb_round(l1.wrapping_neg());
        ybuf[b] = v;
        sig[i << 2] = v;
        l2 = fxp_mac_16by16(ybuf[b], a[1], l2);
        l2 = shl_int32(l2, 4);
        let v = amr_wb_round(l2.wrapping_neg());
        ybuf[b + 1] = v;
        sig[(i << 2) + 1] = v;
        l3 = fxp_mac_16by16(ybuf[b - 1], a[3], l3);
        l4 = fxp_mac_16by16(ybuf[b], a[3], l4);
        l3 = fxp_mac_16by16(ybuf[b], a[2], l3);
        l4 = fxp_mac_16by16(ybuf[b + 1], a[2], l4);
        l3 = fxp_mac_16by16(ybuf[b + 1], a[1], l3);
        l3 = shl_int32(l3, 4);
        let v = amr_wb_round(l3.wrapping_neg());
        ybuf[b + 2] = v;
        sig[(i << 2) + 2] = v;
        l4 = fxp_mac_16by16(ybuf[b + 2], a[1], l4);
        l4 = shl_int32(l4, 4);
        let v = amr_wb_round(l4.wrapping_neg());
        ybuf[b + 3] = v;
        sig[(i << 2) + 3] = v;
    }
    mem[..m].copy_from_slice(&sig[lg - m..lg]);
}

/// `sig_hi` and `sig_lo` hold `M` samples of memory followed by `lg` output samples.
pub(super) fn syn_filt_32(
    a: &[i16],
    m: usize,
    exc: &[i16],
    qnew: i16,
    sig_hi: &mut [i16],
    sig_lo: &mut [i16],
    lg: usize,
) {
    let a0 = (9 - qnew as i32) as u32;
    for i in 0..lg >> 1 {
        let b = (i << 1) + M; // index of sample (i<<1) in the buffers
        let mut l3: i32 = 0;
        let mut l4: i32 = 0;
        let mut l1 = fxp_mul_16by16(sig_lo[b - 1], a[1]);
        let mut l2 = fxp_mul_16by16(sig_hi[b - 1], a[1]);
        let mut k = 2usize;
        while k < m {
            l1 = fxp_mac_16by16(sig_lo[b - 1 - k], a[k + 1], l1);
            l2 = fxp_mac_16by16(sig_hi[b - 1 - k], a[k + 1], l2);
            l1 = fxp_mac_16by16(sig_lo[b - k], a[k], l1);
            l2 = fxp_mac_16by16(sig_hi[b - k], a[k], l2);
            l3 = fxp_mac_16by16(sig_lo[b - k], a[k + 1], l3);
            l4 = fxp_mac_16by16(sig_hi[b - k], a[k + 1], l4);
            l3 = fxp_mac_16by16(sig_lo[b + 1 - k], a[k], l3);
            l4 = fxp_mac_16by16(sig_hi[b + 1 - k], a[k], l4);
            k += 2;
        }
        l1 = fxp_mac_16by16(sig_lo[b - k], a[k], l1).wrapping_neg();
        l3 = fxp_mac_16by16(sig_lo[b + 1 - k], a[k], l3);
        l2 = fxp_mac_16by16(sig_hi[b - k], a[k], l2);
        l4 = fxp_mac_16by16(sig_hi[b + 1 - k], a[k], l4);
        l1 >>= 11;
        l1 = l1.wrapping_add((exc[i << 1] as i32).wrapping_shl(a0));
        l1 = l1.wrapping_sub(l2 << 1);
        l1 = shl_int32(l1, 3);
        sig_hi[b] = (l1 >> 16) as i16;
        l4 = fxp_mac_16by16((l1 >> 16) as i16, a[1], l4);
        sig_lo[b] = ((l1 >> 4) - ((l1 >> 16) << 12)) as i16;
        l3 = fxp_mac_16by16(sig_lo[b], a[1], l3);
        l3 = l3.wrapping_neg() >> 11;
        l3 = l3.wrapping_add((exc[(i << 1) + 1] as i32).wrapping_shl(a0));
        l3 = l3.wrapping_sub(l4 << 1);
        l3 = shl_int32(l3, 3);
        sig_hi[b + 1] = (l3 >> 16) as i16;
        sig_lo[b + 1] = ((l3 >> 4) - ((sig_hi[b + 1] as i32) << 12)) as i16;
    }
}

pub(super) fn deemphasis_32(x_hi: &[i16], x_lo: &[i16], y: &mut [i16], mu: i16, l: usize, mem: &mut i16) {
    let step = |hi: i16, lo: i16, prev: i16| -> i16 {
        let mut t = ((hi as i32) << 16).wrapping_add((lo as i32) << 4);
        t = shl_int32(t, 3);
        t = fxp_mac_16by16(prev, mu, t);
        t = shl_int32(t, 1);
        amr_wb_round(t)
    };
    y[0] = step(x_hi[0], x_lo[0], *mem);
    for i in 1..l {
        y[i] = step(x_hi[i], x_lo[i], y[i - 1]);
    }
    *mem = y[l - 1];
}

pub(super) fn highpass_50hz_at_12k8(signal: &mut [i16], lg: usize, mem: &mut [i16; 6]) {
    let (mut y2_hi, mut y2_lo, mut y1_hi, mut y1_lo, mut x0, mut x1) =
        (mem[0], mem[1], mem[2], mem[3], mem[4], mem[5]);
    for s in signal[..lg].iter_mut() {
        let mut l1 = fxp_mac_16by16(y1_lo, 16211, 8192);
        l1 = fxp_mac_16by16(y2_lo, -8021, l1);
        let mut l2 = fxp_mul_16by16(y1_hi, 32422);
        l2 = fxp_mac_16by16(y2_hi, -16042, l2);
        let x2 = x1;
        x1 = x0;
        x0 = *s;
        l2 = fxp_mac_16by16(x2, 8106, l2);
        l2 = fxp_mac_16by16(x1, -16212, l2);
        l2 = fxp_mac_16by16(x0, 8106, l2);
        l1 = ((l1 >> 14).wrapping_add(l2)) << 2;
        y2_hi = y1_hi;
        y2_lo = y1_lo;
        y1_hi = (l1 >> 16) as i16;
        y1_lo = (l1.wrapping_sub((y1_hi as i32) << 16) >> 1) as i16;
        *s = amr_wb_shl1_round(l1);
    }
    *mem = [y2_hi, y2_lo, y1_hi, y1_lo, x0, x1];
}

pub(super) fn highpass_400hz_at_12k8(signal: &mut [i16], lg: usize, mem: &mut [i16; 6]) {
    let (mut y2_hi, mut y2_lo, mut y1_hi, mut y1_lo, mut x0, mut x1) =
        (mem[0], mem[1], mem[2], mem[3], mem[4], mem[5]);
    for s in signal[..lg].iter_mut() {
        let mut l1 = fxp_mac_16by16(y1_lo, 29280, 8192);
        let mut l2 = fxp_mul_16by16(y1_hi, 29280);
        l1 = fxp_mac_16by16(y2_lo, -14160, l1);
        l2 = fxp_mac_16by16(y2_hi, -14160, l2);
        let x2 = x1;
        x1 = x0;
        x0 = *s;
        l2 = fxp_mac_16by16(x2, 915, l2);
        l2 = fxp_mac_16by16(x1, -1830, l2);
        l2 = fxp_mac_16by16(x0, 915, l2);
        l1 = (l1 >> 13).wrapping_add(l2 << 2);
        y2_hi = y1_hi;
        y2_lo = y1_lo;
        *s = (l1.wrapping_add(0x8000) >> 16) as i16;
        y1_hi = (l1 >> 16) as i16;
        y1_lo = (l1.wrapping_sub((y1_hi as i32) << 16) >> 1) as i16;
    }
    *mem = [y2_hi, y2_lo, y1_hi, y1_lo, x0, x1];
}

const L_FIR: usize = 30;

const FIR_6K_7K: [i16; L_FIR] = [
    -32, 47, 32, -27, -369, 1122, -1421, 0, 3798, -8880, 12349, -10984, 3548, 7766, -18001, 22118,
    -18001, 7766, 3548, -10984, 12349, -8880, 3798, 0, -1421, 1122, -369, -27, 32, 47,
];

pub(super) fn band_pass_6k_7k(signal: &mut [i16], lg: usize, mem: &mut [i16; L_FIR]) {
    let mut x = [0i16; L_FIR + L_SUBFR16K];
    x[..L_FIR].copy_from_slice(mem);
    let f = &FIR_6K_7K;
    for i in 0..lg >> 2 {
        let b = i << 2;
        for k in 0..4 {
            x[b + L_FIR + k] = signal[b + k] >> 2;
        }
        let mut l = [0x4000i32; 4];
        for k in 0..4 {
            l[k] -= (x[b + L_FIR + k] as i32) << 5;
            l[k] -= (x[b + k] as i32) << 5;
        }
        // sum of x[b + k + j] * f[j] for j = 1 .. L_FIR - 1, in the C's order
        let mut j = 1;
        while j < L_FIR - 1 {
            let t1 = x[b + j];
            let t2 = x[b + j + 1];
            let t3 = x[b + j + 2];
            l[0] = fxp_mac_16by16(t1, f[j], l[0]);
            l[1] = fxp_mac_16by16(t2, f[j], l[1]);
            l[0] = fxp_mac_16by16(t2, f[j + 1], l[0]);
            l[1] = fxp_mac_16by16(t3, f[j + 1], l[1]);
            l[2] = fxp_mac_16by16(t3, f[j], l[2]);
            l[0] = fxp_mac_16by16(t3, f[j + 2], l[0]);
            let t1 = x[b + j + 3];
            let t2 = x[b + j + 4];
            l[1] = fxp_mac_16by16(t1, f[j + 2], l[1]);
            l[3] = fxp_mac_16by16(t1, f[j], l[3]);
            l[2] = fxp_mac_16by16(t1, f[j + 1], l[2]);
            l[0] = fxp_mac_16by16(t1, f[j + 3], l[0]);
            l[1] = fxp_mac_16by16(t2, f[j + 3], l[1]);
            l[3] = fxp_mac_16by16(t2, f[j + 1], l[3]);
            l[2] = fxp_mac_16by16(t2, f[j + 2], l[2]);
            let t1 = x[b + j + 5];
            let t2 = x[b + j + 6];
            l[3] = fxp_mac_16by16(t1, f[j + 2], l[3]);
            l[2] = fxp_mac_16by16(t1, f[j + 3], l[2]);
            l[3] = fxp_mac_16by16(t2, f[j + 3], l[3]);
            j += 4;
        }
        for k in 0..4 {
            l[k] = fxp_mac_16by16(x[b + j + k], f[L_FIR - 1], l[k]);
            signal[b + k] = (l[k] >> 15) as i16;
        }
    }
    mem.copy_from_slice(&x[lg..lg + L_FIR]);
}

const FIR_7K: [i16; L_FIR + 1] = [
    -21, 47, -89, 146, -203, 229, -177, 0, 335, -839, 1485, -2211, 2931, -3542, 3953, 28682, 3953,
    -3542, 2931, -2211, 1485, -839, 335, 0, -177, 229, -203, 146, -89, 47, -21,
];

pub(super) fn low_pass_filt_7k(signal: &mut [i16], lg: usize, mem: &mut [i16; L_FIR]) {
    let mut x = [0i16; L_FIR + L_SUBFR16K];
    x[..L_FIR].copy_from_slice(mem);
    let f = &FIR_7K;
    for i in 0..lg >> 2 {
        let b = i << 2;
        for k in 0..4 {
            x[b + L_FIR + k] = signal[b + k];
        }
        let mut l = [0i32; 4];
        for k in 0..4 {
            l[k] = fxp_mac_16by16(x[b + k].wrapping_add(signal[b + k]), f[0], 0x4000);
        }
        let mut j = 1;
        while j < L_FIR - 1 {
            let t1 = x[b + j];
            let t2 = x[b + j + 1];
            let t3 = x[b + j + 2];
            l[0] = fxp_mac_16by16(t1, f[j], l[0]);
            l[1] = fxp_mac_16by16(t2, f[j], l[1]);
            l[0] = fxp_mac_16by16(t2, f[j + 1], l[0]);
            l[1] = fxp_mac_16by16(t3, f[j + 1], l[1]);
            l[2] = fxp_mac_16by16(t3, f[j], l[2]);
            l[0] = fxp_mac_16by16(t3, f[j + 2], l[0]);
            let t1 = x[b + j + 3];
            let t2 = x[b + j + 4];
            l[1] = fxp_mac_16by16(t1, f[j + 2], l[1]);
            l[3] = fxp_mac_16by16(t1, f[j], l[3]);
            l[2] = fxp_mac_16by16(t1, f[j + 1], l[2]);
            l[0] = fxp_mac_16by16(t1, f[j + 3], l[0]);
            l[1] = fxp_mac_16by16(t2, f[j + 3], l[1]);
            l[3] = fxp_mac_16by16(t2, f[j + 1], l[3]);
            l[2] = fxp_mac_16by16(t2, f[j + 2], l[2]);
            let t1 = x[b + j + 5];
            let t2 = x[b + j + 6];
            l[3] = fxp_mac_16by16(t1, f[j + 2], l[3]);
            l[2] = fxp_mac_16by16(t1, f[j + 3], l[2]);
            l[3] = fxp_mac_16by16(t2, f[j + 3], l[3]);
            j += 4;
        }
        for k in 0..4 {
            l[k] = fxp_mac_16by16(x[b + j + k], f[j], l[k]);
            signal[b + k] = (l[k] >> 15) as i16;
        }
    }
    mem.copy_from_slice(&x[lg..lg + L_FIR]);
}

const FIR_UP: [[i16; 24]; 4] = [
    [
        -1, 12, -33, 68, -119, 191, -291, 430, -634, 963, -1616, 3792, 15317, -2496, 1288, -809,
        542, -369, 247, -160, 96, -52, 23, -6,
    ],
    [
        -4, 24, -62, 124, -213, 338, -510, 752, -1111, 1708, -2974, 8219, 12368, -3432, 1881,
        -1204, 812, -552, 368, -235, 139, -73, 30, -7,
    ],
    [
        -7, 30, -73, 139, -235, 368, -552, 812, -1204, 1881, -3432, 12368, 8219, -2974, 1708,
        -1111, 752, -510, 338, -213, 124, -62, 24, -4,
    ],
    [
        -6, 23, -52, 96, -160, 247, -369, 542, -809, 1288, -2496, 15317, 3792, -1616, 963, -634,
        430, -291, 191, -119, 68, -33, 12, -1,
    ],
];

const NB_COEF_UP: usize = 12;

/// 64 samples at 12.8 kHz to 80 at 16 kHz.
pub(super) fn oversamp_12k8_to_16k(sig12k8: &[i16], lg: usize, sig16k: &mut [i16], mem: &mut [i16; 2 * NB_COEF_UP]) {
    let mut signal = [0i16; 2 * NB_COEF_UP + L_SUBFR];
    signal[..2 * NB_COEF_UP].copy_from_slice(mem);
    signal[2 * NB_COEF_UP..2 * NB_COEF_UP + lg].copy_from_slice(&sig12k8[..lg]);
    let lg_up = lg + (lg >> 2);
    // AmrWbUp_samp with sig_d = signal + NB_COEF_UP
    let mut frac: i16 = 1;
    for j in 0..lg_up {
        let i = ((j as i32 * 6554) >> 13) as usize;
        frac -= 1;
        if frac != 0 {
            let fir = &FIR_UP[(4 - frac) as usize];
            // pt_x = sig_d + i - 11
            let x = &signal[NB_COEF_UP + i - 11..NB_COEF_UP + i - 11 + 24];
            let mut sum: i32 = 0x2000;
            for k in 0..24 {
                sum = fxp_mac_16by16(x[k], fir[k], sum);
            }
            sum = shl_int32(sum, 2);
            sig16k[j] = (sum >> 16) as i16;
        } else {
            sig16k[j] = signal[NB_COEF_UP + i];
            frac = 5;
        }
    }
    mem.copy_from_slice(&signal[lg..lg + 2 * NB_COEF_UP]);
}

const _: () = assert!(M == 16 && L_SUBFR == 64);
