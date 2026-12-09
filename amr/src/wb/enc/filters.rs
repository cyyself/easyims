//! Filters: residu.c, syn_filt.c, convolve.c, deemph.c, preemph.c, hp50.c, hp400.c, hp6k.c,
//! hp_wsp.c, decim54.c, lp_dec2.c.

use super::basic::*;
use super::tables::{FIR_6K_7K, FIR_DOWN1};
use super::M;

/// `y[i] = sum a[k] x[xo+i-k]`, `x` holds at least 16 samples of history before `xo`.
pub(crate) fn residu(a: &[i16], x: &[i16], xo: usize, y: &mut [i16], lg: usize) {
    let a = &a[..=M];
    for (i, yv) in y[..lg].iter_mut().enumerate() {
        let xs = &x[xo + i - M..=xo + i];
        let mut s: i32 = 0;
        for (&ak, &xk) in a.iter().zip(xs.iter().rev()) {
            s = s.wrapping_add(ak as i32 * xk as i32);
        }
        s = l_shl2(s, 5);
        *yv = extract_h(l_add(s, 0x8000));
    }
}

/// Synthesis filter 1/A(z). `x` and `y` must not overlap (copy first where the reference
/// filters in place).
pub(crate) fn syn_filt(a: &[i16], x: &[i16], y: &mut [i16], lg: usize, mem: &mut [i16], update: bool) {
    let mut yy = [0i16; 80 + M];
    yy[..M].copy_from_slice(&mem[..M]);
    let a0 = (a[0] >> 1) as i32;
    let a1 = &a[1..=M];
    for i in 0..lg {
        let mut l: i32 = a0 * x[i] as i32;
        for (&ak, &yk) in a1.iter().zip(yy[i..M + i].iter().rev()) {
            l = l.wrapping_sub(ak as i32 * yk as i32);
        }
        l = l_shl2(l, 4);
        let v = extract_h(l_add(l, 0x8000));
        yy[M + i] = v;
        y[i] = v;
    }
    if update {
        mem[..M].copy_from_slice(&yy[lg..lg + M]);
    }
}

/// Synthesis filter in double precision. `sig_hi`/`sig_lo` hold 16 samples of history,
/// the output goes to `[16..16+lg]`.
pub(crate) fn syn_filt_32(a: &[i16], exc: &[i16], q_new: i16, sig_hi: &mut [i16], sig_lo: &mut [i16], lg: usize) {
    let a0 = (a[0] as i32) >> ((4 + q_new as i32) & 31);
    for i in 0..lg {
        let mut l_tmp: i32 = 0;
        let mut l_tmp1: i32 = 0;
        // vo-amrwbenc pairs sig[i-k] with a[k-1] (not a[k] as in TS 26.173); kept as is.
        for k in 1..=M {
            l_tmp = l_tmp.wrapping_sub(sig_lo[M + i - k] as i32 * a[k - 1] as i32);
            l_tmp1 = l_tmp1.wrapping_sub(sig_hi[M + i - k] as i32 * a[k - 1] as i32);
        }
        l_tmp >>= 11;
        l_tmp = l_tmp.wrapping_add((exc[i] as i32 * a0).wrapping_shl(1));
        l_tmp = l_tmp.wrapping_sub(l_tmp1.wrapping_shl(1));
        l_tmp >>= 3;
        let hi = extract_h(l_tmp);
        sig_hi[M + i] = hi;
        l_tmp >>= 4;
        sig_lo[M + i] = l_tmp.wrapping_sub((hi as i32) << 13) as i16;
    }
}

/// Convolution of `x` and `h` over 64 samples.
pub(crate) fn convolve(x: &[i16], h: &[i16], y: &mut [i16]) {
    for n in 0..64 {
        let mut s: i32 = 0;
        for k in 0..=n {
            s = s.wrapping_add(x[k] as i32 * h[n - k] as i32);
        }
        y[n] = (s.wrapping_shl(1).wrapping_add(0x8000) >> 16) as i16;
    }
}

pub(crate) fn deemph2(x: &mut [i16], mu: i16, mem: &mut i16) {
    let mut l = (x[0] as i32) << 15;
    l = l.wrapping_add((*mem as i32 * mu as i32) << 1);
    x[0] = (l.wrapping_add(0x8000) >> 16) as i16;
    for i in 1..x.len() {
        let mut l = (x[i] as i32) << 15;
        l = l.wrapping_add((x[i - 1] as i32 * mu as i32) << 1);
        x[i] = (l.wrapping_add(0x8000) >> 16) as i16;
    }
    *mem = x[x.len() - 1];
}

pub(crate) fn deemph_32(x_hi: &[i16], x_lo: &[i16], y: &mut [i16], mu: i16, lg: usize, mem: &mut i16) {
    let fac = (mu >> 1) as i32;
    let mut prev = *mem;
    for i in 0..lg {
        let mut l = l_deposit_h(x_hi[i]);
        l = l.wrapping_add((x_lo[i] as i32 * 8) << 1);
        l <<= 3;
        l = l.wrapping_add((prev as i32 * fac) << 1);
        l <<= 1;
        y[i] = (l.wrapping_add(0x8000) >> 16) as i16;
        prev = y[i];
    }
    *mem = y[lg - 1];
}

pub(crate) fn preemph(x: &mut [i16], mu: i16, mem: &mut i16) {
    let lg = x.len();
    let temp = x[lg - 1];
    for i in (1..lg).rev() {
        let mut l = l_deposit_h(x[i]);
        l = l.wrapping_sub((x[i - 1] as i32 * mu as i32) << 1);
        x[i] = (l.wrapping_add(0x8000) >> 16) as i16;
    }
    let mut l = l_deposit_h(x[0]);
    l = l.wrapping_sub((*mem as i32 * mu as i32) << 1);
    x[0] = (l.wrapping_add(0x8000) >> 16) as i16;
    *mem = temp;
}

pub(crate) fn preemph2(x: &mut [i16], mu: i16, mem: &mut i16) {
    let lg = x.len();
    let temp = x[lg - 1];
    for i in (1..lg).rev() {
        let mut l = l_deposit_h(x[i]);
        l = l.wrapping_sub((x[i - 1] as i32 * mu as i32) << 1);
        l <<= 1;
        x[i] = (l.wrapping_add(0x8000) >> 16) as i16;
    }
    let mut l = l_deposit_h(x[0]);
    l = l.wrapping_sub((*mem as i32 * mu as i32) << 1);
    l <<= 1;
    x[0] = (l.wrapping_add(0x8000) >> 16) as i16;
    *mem = temp;
}

/// 2nd order high pass at 50 Hz (12.8 kHz).
pub(crate) fn hp50_12k8(signal: &mut [i16], mem: &mut [i16; 6]) {
    const B: [i32; 3] = [4053, -8106, 4053];
    const A: [i32; 3] = [8192, 16211, -8021];
    let (mut y2_hi, mut y2_lo, mut y1_hi, mut y1_lo, mut x0, mut x1) =
        (mem[0] as i32, mem[1] as i32, mem[2] as i32, mem[3] as i32, mem[4] as i32, mem[5] as i32);
    for s in signal.iter_mut() {
        let x2 = x1;
        x1 = x0;
        x0 = *s as i32;
        let mut l: i32 = 8192;
        l = l.wrapping_add(y1_lo * A[1]);
        l = l.wrapping_add(y2_lo * A[2]);
        l = l_shr(l, 14);
        let t = (y1_hi * A[1])
            .wrapping_add(y2_hi * A[2])
            .wrapping_add((x0 + x2) * B[0])
            .wrapping_add(x1 * B[1]);
        l = l.wrapping_add(t.wrapping_shl(1));
        l = l_shl(l, 2);
        y2_hi = y1_hi;
        y2_lo = y1_lo;
        y1_hi = (l >> 16) as i16 as i32;
        y1_lo = ((l & 0xffff) >> 1) as i16 as i32;
        l = l_shl(l, 1);
        *s = extract_h(l_add(l, 0x8000));
    }
    *mem = [y2_hi as i16, y2_lo as i16, y1_hi as i16, y1_lo as i16, x0 as i16, x1 as i16];
}

/// 2nd order high pass at 400 Hz (12.8 kHz).
pub(crate) fn hp400_12k8(signal: &mut [i16], mem: &mut [i16; 6]) {
    const B: [i32; 3] = [915, -1830, 915];
    const A: [i32; 3] = [16384, 29280, -14160];
    let (mut y2_hi, mut y2_lo, mut y1_hi, mut y1_lo, mut x0, mut x1) =
        (mem[0] as i32, mem[1] as i32, mem[2] as i32, mem[3] as i32, mem[4] as i32, mem[5] as i32);
    for s in signal.iter_mut() {
        let x2 = x1;
        x1 = x0;
        x0 = *s as i32;
        let mut l: i32 = 8192;
        l = l.wrapping_add(y1_lo * A[1]);
        l = l.wrapping_add(y2_lo * A[2]);
        l >>= 14;
        let t = (y1_hi * A[1])
            .wrapping_add(y2_hi * A[2])
            .wrapping_add((x0 + x2) * B[0])
            .wrapping_add(x1 * B[1]);
        l = l.wrapping_add(t.wrapping_shl(1));
        l = l.wrapping_shl(1);
        y2_hi = y1_hi;
        y2_lo = y1_lo;
        y1_hi = (l >> 16) as i16 as i32;
        y1_lo = ((l & 0xffff) >> 1) as i16 as i32;
        *s = (l.wrapping_add(0x8000) >> 16) as i16;
    }
    *mem = [y2_hi as i16, y2_lo as i16, y1_hi as i16, y1_lo as i16, x0 as i16, x1 as i16];
}

/// 15th order band pass 6 kHz to 7 kHz FIR filter (16 kHz), `lg` <= 80.
pub(crate) fn filt_6k_7k(signal: &mut [i16], mem: &mut [i16; 30]) {
    let lg = signal.len();
    let mut x = [0i16; 80 + 30];
    x[..30].copy_from_slice(mem);
    for i in 0..lg {
        x[i + 30] = signal[i] >> 2;
    }
    for i in 0..lg {
        let mut l: i32 = 0;
        for k in 0..15 {
            l = l.wrapping_add((x[i + k] as i32 + x[i + 30 - k] as i32) * FIR_6K_7K[k] as i32);
        }
        l = l.wrapping_add(x[i + 15] as i32 * FIR_6K_7K[15] as i32);
        signal[i] = (l.wrapping_add(0x4000) >> 15) as i16;
    }
    mem.copy_from_slice(&x[lg..lg + 30]);
}

pub(crate) fn scale_mem_hp_wsp(mem: &mut [i16; 9], exp: i16) {
    for i in (0..6).step_by(2) {
        let mut l = ((mem[i] as i32) << 16).wrapping_add((mem[i + 1] as i32) << 1);
        l = l_shl(l, exp);
        mem[i] = (l >> 16) as i16;
        mem[i + 1] = ((l & 0xffff) >> 1) as i16;
    }
    for v in mem.iter_mut().skip(6) {
        let l = l_shl(l_deposit_h(*v), exp);
        *v = vo_round(l);
    }
}

/// 3rd order high pass of the weighted speech, for the open-loop pitch gain.
pub(crate) fn hp_wsp(wsp: &[i16], hp: &mut [i16], lg: usize, mem: &mut [i16; 9]) {
    const A: [i32; 4] = [8192, 21663, -19258, 5734];
    const B: [i32; 4] = [-3432, 10280, -10280, 3432];
    let (mut y3_hi, mut y3_lo, mut y2_hi, mut y2_lo, mut y1_hi, mut y1_lo) =
        (mem[0] as i32, mem[1] as i32, mem[2] as i32, mem[3] as i32, mem[4] as i32, mem[5] as i32);
    let (mut x0, mut x1, mut x2) = (mem[6] as i32, mem[7] as i32, mem[8] as i32);
    for i in 0..lg {
        let x3 = x2;
        x2 = x1;
        x1 = x0;
        x0 = wsp[i] as i32;
        let mut l: i32 = 16384;
        l = l.wrapping_add((y1_lo * A[1]) << 1);
        l = l.wrapping_add((y2_lo * A[2]) << 1);
        l = l.wrapping_add((y3_lo * A[3]) << 1);
        l >>= 15;
        l = l.wrapping_add((y1_hi * A[1]) << 1);
        l = l.wrapping_add((y2_hi * A[2]) << 1);
        l = l.wrapping_add((y3_hi * A[3]) << 1);
        l = l.wrapping_add((x0 * B[0]) << 1);
        l = l.wrapping_add((x1 * B[1]) << 1);
        l = l.wrapping_add((x2 * B[2]) << 1);
        l = l.wrapping_add((x3 * B[3]) << 1);
        l = l.wrapping_shl(2);
        y3_hi = y2_hi;
        y3_lo = y2_lo;
        y2_hi = y1_hi;
        y2_lo = y1_lo;
        y1_hi = (l >> 16) as i16 as i32;
        y1_lo = ((l & 0xffff) >> 1) as i16 as i32;
        hp[i] = (l.wrapping_add(0x4000) >> 15) as i16;
    }
    *mem = [
        y3_hi as i16, y3_lo as i16, y2_hi as i16, y2_lo as i16, y1_hi as i16, y1_lo as i16, x0 as i16, x1 as i16,
        x2 as i16,
    ];
}

/// Decimation from 16 kHz to 12.8 kHz of `sig16k` (`lg` samples).
pub(crate) fn decim_12k8(sig16k: &[i16], sig12k8: &mut [i16], mem: &mut [i16; 30]) {
    let lg = sig16k.len();
    let mut signal = [0i16; 320 + 30];
    signal[..30].copy_from_slice(mem);
    signal[30..30 + lg].copy_from_slice(sig16k);
    let lg_down = (lg * 26215) >> 15;
    // Down_samp(signal + 15, ...)
    let mut pos = 0usize;
    for j in 0..lg_down {
        let i = pos >> 2;
        let frac = pos & 3;
        let x0 = 15 + i - 15 + 1;
        let y = &FIR_DOWN1[frac * 30..frac * 30 + 30];
        let mut l: i32 = 0;
        for k in 0..30 {
            l = l.wrapping_add(signal[x0 + k] as i32 * y[k] as i32);
        }
        l = l_shl2(l, 2);
        sig12k8[j] = extract_h(l_add(l, 0x8000));
        pos += 5;
    }
    mem.copy_from_slice(&signal[lg..lg + 30]);
}

/// Decimation by 2 with a 5 tap FIR, in place: `x[0..l/2]` gets the result.
pub(crate) fn lp_decim2(x: &mut [i16], l: usize, mem: &mut [i16; 3]) {
    const H: [i32; 5] = [4260, 7536, 9175, 7536, 4260];
    let mut buf = [0i16; 256 + 3];
    for i in 0..3 {
        buf[i] = mem[i];
        mem[i] = x[l - 3 + i];
    }
    buf[3..3 + l].copy_from_slice(&x[..l]);
    let mut j = 0;
    let mut i = 0;
    while i < l {
        let mut t: i32 = 0;
        for k in 0..5 {
            t += buf[i + k] as i32 * H[k];
        }
        x[j] = ((t + 0x4000) >> 15) as i16;
        i += 2;
        j += 1;
    }
}
