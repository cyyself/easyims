//! LP analysis and ISP handling: autocorr.c, lag_wind.c, levinson.c, az_isp.c, isp_az.c,
//! isp_isf.c, int_lpc.c, weight_a.c.

use super::basic::*;
use super::tables::{GRID, ISP_ISF_SLOPE, ISP_ISF_TABLE, LAG_H, LAG_L, WINDOW};
use super::M;

const L_WINDOW: usize = 384;
const NC: usize = M / 2;
const GRID_POINTS: usize = 100;

#[inline(always)]
fn vo_mult_r(a: i16, b: i16) -> i16 {
    ((a as i32 * b as i32 + 0x4000) >> 15) as i16
}

#[inline(always)]
fn vo_shr_r(v: i16, n: i32) -> i16 {
    // ((var1 + (Word16)(1 << (n-1))) >> n), in int
    ((v as i32 + ((1i32 << (n - 1)) as i16) as i32) >> n) as i16
}

/// Autocorrelations of the windowed signal `x[0..384]`.
pub(crate) fn autocorr(x: &[i16], r_h: &mut [i16; M + 1], r_l: &mut [i16; M + 1]) {
    let mut y = [0i16; L_WINDOW];
    for i in 0..L_WINDOW {
        y[i] = vo_mult_r(x[i], WINDOW[i]);
    }
    let mut l_sum: i32 = 16 << 16;
    for &v in y.iter() {
        let l_tmp = ((v as i32 * v as i32) << 1) >> 8;
        l_sum = l_sum.wrapping_add(l_tmp);
    }
    let norm = norm_l(l_sum) as i32;
    let shift = 4 - (norm >> 1);
    if shift > 0 {
        for v in y.iter_mut() {
            *v = vo_shr_r(*v, shift);
        }
    }
    let mut l_sum: i32 = 1;
    for &v in y.iter() {
        l_sum = l_sum.wrapping_add((v as i32 * v as i32) << 1);
    }
    let norm = norm_l(l_sum) as u32;
    l_sum <<= norm;
    r_h[0] = (l_sum >> 16) as i16;
    r_l[0] = ((l_sum & 0xffff) >> 1) as i16;
    for i in 1..=8usize {
        let mut l_sum1: i32 = 0;
        let mut l_sum: i32 = 0;
        let f_len = L_WINDOW - 2 * i;
        let off = 2 * i - 1;
        for k in 0..f_len {
            l_sum1 = l_sum1.wrapping_add(y[k] as i32 * y[k + off] as i32);
            l_sum = l_sum.wrapping_add(y[k] as i32 * y[k + off + 1] as i32);
        }
        l_sum1 = l_sum1.wrapping_add(y[f_len] as i32 * y[f_len + off] as i32);
        l_sum1 <<= norm;
        l_sum <<= norm;
        r_h[2 * i - 1] = (l_sum1 >> 15) as i16;
        r_l[2 * i - 1] = (l_sum1 & 0x7fff) as i16;
        r_h[2 * i] = (l_sum >> 15) as i16;
        r_l[2 * i] = (l_sum & 0x7fff) as i16;
    }
}

pub(crate) fn lag_window(r_h: &mut [i16; M + 1], r_l: &mut [i16; M + 1]) {
    for i in 1..=M {
        let x = mpy_32(r_h[i], r_l[i], LAG_H[i - 1], LAG_L[i - 1]);
        r_h[i] = (x >> 16) as i16;
        r_l[i] = ((x & 0xffff) >> 1) as i16;
    }
}

#[inline(always)]
fn hilo(h: i16, l: i16) -> i32 {
    ((h as i32) << 16).wrapping_add((l as i32) << 1)
}

/// Levinson-Durbin; `mem` is 18 words (old A, old rc).
pub(crate) fn levinson(rh: &[i16; M + 1], rl: &[i16; M + 1], a: &mut [i16], rc: &mut [i16; M], mem: &mut [i16; 18]) {
    let mut ah = [0i16; M + 1];
    let mut al = [0i16; M + 1];
    let mut anh = [0i16; M + 1];
    let mut anl = [0i16; M + 1];

    let mut t1 = hilo(rh[1], rl[1]);
    let mut t2 = l_abs(t1);
    let mut t0 = div_32(t2, rh[0], rl[0]);
    if t1 > 0 {
        t0 = t0.wrapping_neg();
    }
    let mut kh = (t0 >> 16) as i16;
    let mut kl = ((t0 & 0xffff) >> 1) as i16;
    rc[0] = kh;
    t0 >>= 4;
    ah[1] = (t0 >> 16) as i16;
    al[1] = ((t0 & 0xffff) >> 1) as i16;
    t0 = mpy_32(kh, kl, kh, kl);
    t0 = l_abs(t0);
    t0 = 0x7fff_ffffi32.wrapping_sub(t0);
    let mut hi = (t0 >> 16) as i16;
    let mut lo = ((t0 & 0xffff) >> 1) as i16;
    t0 = mpy_32(rh[0], rl[0], hi, lo);
    let mut alp_exp = norm_l(t0);
    t0 = t0.wrapping_shl(alp_exp as u32);
    let mut alp_h = (t0 >> 16) as i16;
    let mut alp_l = ((t0 & 0xffff) >> 1) as i16;

    for i in 2..=M {
        t0 = 0;
        for j in 1..i {
            t0 = t0.wrapping_add(mpy_32(rh[j], rl[j], ah[i - j], al[i - j]));
        }
        t0 = t0.wrapping_shl(4);
        t1 = hilo(rh[i], rl[i]);
        t0 = t0.wrapping_add(t1);
        t1 = l_abs(t0);
        t2 = div_32(t1, alp_h, alp_l);
        if t0 > 0 {
            t2 = t2.wrapping_neg();
        }
        t2 = t2.wrapping_shl(alp_exp as u32 & 31);
        kh = (t2 >> 16) as i16;
        kl = ((t2 & 0xffff) >> 1) as i16;
        rc[i - 1] = kh;
        if abs_s(kh) > 32750 {
            a[0] = 4096;
            a[1..=M].copy_from_slice(&mem[0..M]);
            rc[0] = mem[M];
            rc[1] = mem[M + 1];
            return;
        }
        for j in 1..i {
            t0 = mpy_32(kh, kl, ah[i - j], al[i - j]);
            t0 = t0.wrapping_add(hilo(ah[j], al[j]));
            anh[j] = (t0 >> 16) as i16;
            anl[j] = ((t0 & 0xffff) >> 1) as i16;
        }
        t2 >>= 4;
        let (h, l) = l_extract(t2);
        anh[i] = h;
        anl[i] = l;
        t0 = mpy_32(kh, kl, kh, kl);
        t0 = l_abs(t0);
        t0 = 0x7fff_ffffi32.wrapping_sub(t0);
        hi = (t0 >> 16) as i16;
        lo = ((t0 & 0xffff) >> 1) as i16;
        t0 = mpy_32(alp_h, alp_l, hi, lo);
        let j = norm_l(t0);
        t0 = t0.wrapping_shl(j as u32);
        alp_h = (t0 >> 16) as i16;
        alp_l = ((t0 & 0xffff) >> 1) as i16;
        alp_exp += j;
        ah[1..=i].copy_from_slice(&anh[1..=i]);
        al[1..=i].copy_from_slice(&anl[1..=i]);
    }
    a[0] = 4096;
    for i in 1..=M {
        let t0 = hilo(ah[i], al[i]);
        let v = vo_round(t0.wrapping_shl(1));
        a[i] = v;
        mem[i - 1] = v;
    }
    mem[M] = rc[0];
    mem[M + 1] = rc[1];
}

fn chebps2(x: i16, f: &[i16], n: usize) -> i16 {
    let x = x as i32;
    let mut t0 = (f[0] as i32) << 13;
    let mut b2_h = (t0 >> 16) as i16 as i32;
    let mut b2_l = ((t0 & 0xffff) >> 1) as i16 as i32;
    t0 = ((b2_h * x) << 1).wrapping_add(((b2_l * x) >> 15) << 1);
    t0 <<= 1;
    t0 = t0.wrapping_add((f[1] as i32) << 13);
    let mut b1_h = (t0 >> 16) as i16 as i32;
    let mut b1_l = ((t0 & 0xffff) >> 1) as i16 as i32;
    for &fi in f.iter().take(n).skip(2) {
        t0 = ((b1_h * x) << 1).wrapping_add(((b1_l * x) >> 15) << 1);
        t0 = t0.wrapping_add((b2_h * -16384) << 1);
        t0 = t0.wrapping_add((fi as i32) << 12);
        t0 <<= 1;
        t0 = t0.wrapping_sub(b2_l << 1);
        let b0_h = (t0 >> 16) as i16 as i32;
        let b0_l = ((t0 & 0xffff) >> 1) as i16 as i32;
        b2_l = b1_l;
        b2_h = b1_h;
        b1_l = b0_l;
        b1_h = b0_h;
    }
    t0 = ((b1_h * x) << 1).wrapping_add(((b1_l * x) >> 15) << 1);
    t0 = t0.wrapping_add((b2_h * -32768) << 1);
    t0 = t0.wrapping_sub(b2_l << 1);
    t0 = t0.wrapping_add((f[n] as i32) << 12);
    t0 = l_shl2(t0, 6);
    let cheb = extract_h(t0);
    if cheb == -32768 {
        -32767
    } else {
        cheb
    }
}

pub(crate) fn az_isp(a: &[i16], isp: &mut [i16; M], old_isp: &[i16; M]) {
    let mut f1 = [0i16; NC + 1];
    let mut f2 = [0i16; NC + 1];
    for i in 0..NC {
        let t0 = (a[i] as i32) << 15;
        f1[i] = vo_round(t0.wrapping_add((a[M - i] as i32) << 15));
        f2[i] = vo_round(t0.wrapping_sub((a[M - i] as i32) << 15));
    }
    f1[NC] = a[NC];
    for i in 2..NC {
        f2[i] = f2[i].wrapping_add(f2[i - 2]);
    }
    let mut nf = 0usize;
    let mut ip = 0;
    let mut use_f2 = false;
    let mut order = NC;
    let mut xlow = GRID[0];
    let mut ylow = chebps2(xlow, &f1, order);
    let mut j = 0usize;
    while nf < M - 1 && j < GRID_POINTS {
        j += 1;
        let mut xhigh = xlow;
        let mut yhigh = ylow;
        xlow = GRID[j];
        let coef: &[i16] = if use_f2 { &f2 } else { &f1 };
        ylow = chebps2(xlow, coef, order);
        if ylow as i32 * yhigh as i32 <= 0 {
            for _ in 0..2 {
                let xmid = (xlow >> 1).wrapping_add(xhigh >> 1);
                let ymid = chebps2(xmid, coef, order);
                if ylow as i32 * ymid as i32 <= 0 {
                    yhigh = ymid;
                    xhigh = xmid;
                } else {
                    ylow = ymid;
                    xlow = xmid;
                }
            }
            let x = xhigh.wrapping_sub(xlow);
            let mut y = yhigh.wrapping_sub(ylow);
            let xint;
            if y == 0 {
                xint = xlow;
            } else {
                let sign = y;
                y = abs_s(y);
                let exp = norm_s(y);
                y = ((y as i32) << exp) as i16;
                y = div_s(16383, y);
                let mut t0 = x as i32 * y as i32;
                t0 >>= 19 - exp as i32;
                y = t0 as i16;
                if sign < 0 {
                    y = y.wrapping_neg();
                }
                t0 = ylow as i32 * y as i32;
                t0 >>= 10;
                xint = xlow.wrapping_sub(t0 as i16);
            }
            isp[nf] = xint;
            xlow = xint;
            nf += 1;
            if ip == 0 {
                ip = 1;
                use_f2 = true;
                order = NC - 1;
            } else {
                ip = 0;
                use_f2 = false;
                order = NC;
            }
            let coef: &[i16] = if use_f2 { &f2 } else { &f1 };
            ylow = chebps2(xlow, coef, order);
        }
    }
    if nf < M - 1 {
        isp.copy_from_slice(old_isp);
    } else {
        isp[M - 1] = ((a[M] as i32) << 3) as i16;
    }
}

fn get_isp_pol(isp: &[i16], f: &mut [i32], n: usize) {
    // isp is read at even offsets starting at isp[0].
    f[0] = (4096 * 1024) << 1;
    f[1] = (isp[0] as i32 * -256) << 1;
    for i in 2..=n {
        let ispv = isp[2 * (i - 1)];
        // f points at index i
        let mut fi = i;
        f[fi] = f[fi - 2];
        for _j in 1..i {
            let hi = (f[fi - 1] >> 16) as i16;
            let lo = ((f[fi - 1] & 0xffff) >> 1) as i16;
            let mut t0 = mpy_32_16(hi, lo, ispv);
            t0 = t0.wrapping_shl(1);
            f[fi] = f[fi].wrapping_sub(t0);
            f[fi] = f[fi].wrapping_add(f[fi - 2]);
            fi -= 1;
        }
        f[fi] = f[fi].wrapping_sub((ispv as i32) << 9);
    }
}

/// ISP to A(z), for `m` = 16 (the encoder never uses the 16 kHz variant).
pub(crate) fn isp_az(isp: &[i16], a: &mut [i16], m: usize, adaptive_scaling: bool) {
    let nc = m >> 1;
    let mut f1 = [0i32; NC + 1];
    let mut f2 = [0i32; NC + 1];
    get_isp_pol(&isp[0..], &mut f1, nc);
    get_isp_pol(&isp[1..], &mut f2, nc - 1);
    let mut i = nc - 1;
    while i > 1 {
        f2[i] = f2[i].wrapping_sub(f2[i - 2]);
        i -= 1;
    }
    for i in 0..nc {
        let hi = (f1[i] >> 16) as i16;
        let lo = ((f1[i] & 0xffff) >> 1) as i16;
        let t0 = mpy_32_16(hi, lo, isp[m - 1]);
        f1[i] = f1[i].wrapping_add(t0);
        let hi = (f2[i] >> 16) as i16;
        let lo = ((f2[i] & 0xffff) >> 1) as i16;
        let t0 = mpy_32_16(hi, lo, isp[m - 1]);
        f2[i] = f2[i].wrapping_sub(t0);
    }
    a[0] = 4096;
    let mut tmax: i32 = 1;
    let mut j = m - 1;
    for i in 1..nc {
        let t0 = f1[i].wrapping_add(f2[i]);
        tmax |= l_abs(t0);
        a[i] = vo_l_shr_r(t0, 12) as i16;
        let t0 = f1[i].wrapping_sub(f2[i]);
        tmax |= l_abs(t0);
        a[j] = vo_l_shr_r(t0, 12) as i16;
        j -= 1;
    }
    let mut q: i16 = if adaptive_scaling { 4 - norm_l(tmax) } else { 0 };
    let q_sug: i16;
    if q > 0 {
        q_sug = 12 + q;
        let mut j = m - 1;
        for i in 1..nc {
            let t0 = f1[i].wrapping_add(f2[i]);
            a[i] = vo_l_shr_r(t0, q_sug as i32) as i16;
            let t0 = f1[i].wrapping_sub(f2[i]);
            a[j] = vo_l_shr_r(t0, q_sug as i32) as i16;
            j -= 1;
        }
        a[0] = shr(a[0], q);
    } else {
        q_sug = 12;
        q = 0;
    }
    let hi = (f1[nc] >> 16) as i16;
    let lo = ((f1[nc] & 0xffff) >> 1) as i16;
    let t0 = mpy_32_16(hi, lo, isp[m - 1]);
    let t0 = f1[nc].wrapping_add(t0);
    a[nc] = l_shr_r(t0, q_sug) as i16;
    a[m] = vo_shr_r(isp[m - 1], 3 + q as i32);
}

pub(crate) fn isp_isf(isp: &[i16], isf: &mut [i16], m: usize) {
    let mut ind: i32 = 127;
    for i in (0..m).rev() {
        if i >= m - 2 {
            ind = 127;
        }
        while ind > 0 && ISP_ISF_TABLE[ind as usize] < isp[i] {
            ind -= 1;
        }
        let l_tmp = (isp[i].wrapping_sub(ISP_ISF_TABLE[ind as usize]) as i32 * ISP_ISF_SLOPE[ind as usize] as i32) << 1;
        let v = vo_round(l_tmp.wrapping_shl(4));
        isf[i] = v.wrapping_add((ind << 7) as i16);
    }
    isf[m - 1] >>= 1;
}

pub(crate) fn isf_isp(isf: &[i16], isp: &mut [i16], m: usize) {
    isp[..m - 1].copy_from_slice(&isf[..m - 1]);
    isp[m - 1] = ((isf[m - 1] as i32) << 1) as i16;
    for v in isp.iter_mut().take(m) {
        let ind = ((*v >> 7) as i32).clamp(0, 127) as usize;
        let offset = *v & 0x7f;
        let l_tmp = (ISP_ISF_TABLE[ind + 1].wrapping_sub(ISP_ISF_TABLE[ind]) as i32 * offset as i32) << 1;
        *v = ISP_ISF_TABLE[ind].wrapping_add((l_tmp >> 8) as i16);
    }
}

/// Interpolates the ISPs and converts them to A(z) for the 4 subframes (`az` is 4*17).
pub(crate) fn int_isp(isp_old: &[i16; M], isp_new: &[i16; M], frac: &[i16; 4], az: &mut [i16]) {
    let mut isp = [0i16; M];
    for k in 0..3 {
        let fac_new = frac[k] as i32;
        let fac_old = (32767 - fac_new) + 1;
        for i in 0..M {
            let mut l = (isp_old[i] as i32 * fac_old) << 1;
            l = l.wrapping_add((isp_new[i] as i32 * fac_new) << 1);
            isp[i] = (l.wrapping_add(0x8000) >> 16) as i16;
        }
        isp_az(&isp, &mut az[k * (M + 1)..], M, false);
    }
    isp_az(isp_new, &mut az[3 * (M + 1)..], M, false);
}

pub(crate) fn weight_a(a: &[i16], ap: &mut [i16], gamma: i16, m: usize) {
    ap[0] = a[0];
    let mut fac = gamma as i32;
    for i in 1..m {
        ap[i] = (((a[i] as i32 * fac) << 1).wrapping_add(0x8000) >> 16) as i16;
        fac = (((fac * gamma as i32) << 1) + 0x8000) >> 16;
    }
    ap[m] = (((a[m] as i32 * fac) << 1).wrapping_add(0x8000) >> 16) as i16;
}
