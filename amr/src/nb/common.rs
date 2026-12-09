//! Functions shared by the encoder and the decoder (opencore `amr_nb/common`).

use super::basic::*;
use super::tables::*;

pub const L_FRAME: usize = 160;
pub const L_SUBFR: usize = 40;
pub const M: usize = 10;
pub const MP1: usize = M + 1;
pub const LSF_GAP: i16 = 205;
pub const LSP_PRED_FAC_MR122: i32 = 21299;
pub const PIT_MIN_MR122: i16 = 18;
pub const PIT_MIN: i16 = 20;
pub const PIT_MAX: i16 = 143;
pub const L_INTERPOL: usize = 10 + 1;
pub const SHARPMAX: i16 = 13017;
pub const SHARPMIN: i16 = 0;
pub const GP_CLIP: i16 = 15565;
pub const MAX_PRM_SIZE: usize = 57;
pub const MAX_SERIAL_SIZE: usize = 244;

/// Codec modes; 8 is MRDTX.
pub type Mode = usize;
pub const MR475: Mode = 0;
pub const MR515: Mode = 1;
pub const MR59: Mode = 2;
pub const MR67: Mode = 3;
pub const MR74: Mode = 4;
pub const MR795: Mode = 5;
pub const MR102: Mode = 6;
pub const MR122: Mode = 7;
pub const MRDTX: Mode = 8;

// ---------------------------------------------------------------- math

pub fn pow2(exponent: i16, fraction: i16, o: &mut bool) -> i32 {
    let l_x = l_mult(fraction, 32, o);
    let i = ((l_x >> 16) as i16 & 31) as usize;
    let a = ((l_x >> 1) & 0x7fff) as i16;
    let l_x = (POW2_TBL[i] as i32) << 16;
    let tmp = POW2_TBL[i].wrapping_sub(POW2_TBL[i + 1]);
    let l_x = l_msu(l_x, tmp, a, o);
    let exp = 30i16.wrapping_sub(exponent);
    l_shr_r(l_x, exp, o)
}

pub fn log2_norm(l_x: i32, exp: i16) -> (i16, i16) {
    if l_x <= 0 {
        return (0, 0);
    }
    let exponent = 30 - exp;
    let l_x = l_x >> 10;
    let i = ((l_x >> 15) as i16 - 32) as usize;
    let a = (l_x & 0x7fff) as i32;
    let mut l_y = (LOG2_TBL[i] as i32) << 16;
    let tmp = LOG2_TBL[i].wrapping_sub(LOG2_TBL[i + 1]) as i32;
    l_y = l_y.wrapping_sub((tmp * a) << 1);
    (exponent, (l_y >> 16) as i16)
}

/// Returns (exponent, fraction).
pub fn log2(l_x: i32) -> (i16, i16) {
    let exp = norm_l(l_x);
    log2_norm(l_x << exp, exp)
}

pub fn inv_sqrt(l_x: i32) -> i32 {
    if l_x <= 0 {
        return 0x3fff_ffff;
    }
    let mut exp = norm_l(l_x);
    let mut l_x = l_x << exp;
    exp = 30 - exp;
    if exp & 1 == 0 {
        l_x >>= 1;
    }
    exp >>= 1;
    exp += 1;
    l_x >>= 9;
    let i = ((l_x >> 16) as i16 - 16) as usize;
    let a = ((l_x >> 1) as i16 & 0x7fff) as i32;
    let mut l_y = (INV_SQRT_TBL[i] as i32) << 16;
    let tmp = INV_SQRT_TBL[i].wrapping_sub(INV_SQRT_TBL[i + 1]) as i32;
    l_y = l_y.wrapping_sub((tmp * a) << 1);
    l_y >> exp
}

/// Returns (sqrt, exponent).
pub fn sqrt_l_exp(l_x: i32, o: &mut bool) -> (i32, i16) {
    if l_x <= 0 {
        return (0, 0);
    }
    let e = norm_l(l_x) & !1;
    let l_x = l_shl(l_x, e, o) >> 10;
    let mut i = ((l_x >> 15) as i16 & 63) as usize;
    let a = (l_x as i16) & 0x7fff;
    if i > 15 {
        i -= 16;
    }
    let l_y = (SQRT_L_TBL[i] as i32) << 16;
    let tmp = SQRT_L_TBL[i].wrapping_sub(SQRT_L_TBL[i + 1]);
    (l_msu(l_y, tmp, a, o), e)
}

pub fn gmed_n(ind: &[i16], n: usize) -> i16 {
    let mut tmp = [0usize; 9];
    let mut tmp2 = [0i16; 9];
    tmp2[..n].copy_from_slice(&ind[..n]);
    let mut ix = 0;
    for i in 0..n {
        let mut max = -32767;
        for j in 0..n {
            if tmp2[j] >= max {
                max = tmp2[j];
                ix = j;
            }
        }
        tmp2[ix] = -32768;
        tmp[i] = ix;
    }
    ind[tmp[n >> 1]]
}

pub fn reorder_lsf(lsf: &mut [i16], min_dist: i16, n: usize) {
    let mut lsf_min = min_dist;
    for x in lsf.iter_mut().take(n) {
        if *x < lsf_min {
            *x = lsf_min;
            lsf_min = lsf_min.wrapping_add(min_dist);
        } else {
            lsf_min = x.wrapping_add(min_dist);
        }
    }
}

pub fn weight_ai(a: &[i16], fac: &[i16], a_exp: &mut [i16]) {
    a_exp[0] = a[0];
    for i in 1..=M {
        a_exp[i] = ((a[i] as i32 * fac[i - 1] as i32 + 0x4000) >> 15) as i16;
    }
}

/// LP residual: `y[n] = sum a[k] x[n-k]`, where `x[xo]` is x[0] (`xo >= M`).
pub fn residu(a: &[i16], x: &[i16], xo: usize, y: &mut [i16], lg: usize) {
    for n in 0..lg {
        let mut s: i32 = 0x800;
        for k in 0..=M {
            s = s.wrapping_add(a[k] as i32 * x[xo + n - k] as i32);
        }
        y[n] = (s >> 12) as i16;
    }
}

#[inline(always)]
fn sat12(s: i32) -> i16 {
    if (s.wrapping_add(134_217_728) as u32) < 0x0fff_ffff {
        (s >> 12) as i16
    } else if s > 0x07ff_ffff {
        MAX_16
    } else {
        MIN_16
    }
}

/// LP synthesis filter, opencore style (saturating output, wrapping accumulation).
/// `x` and `y` must not alias; see `syn_filt_inplace`.
pub fn syn_filt(a: &[i16], x: &[i16], y: &mut [i16], lg: usize, mem: &mut [i16], update: bool) {
    let mut tmp = [0i16; M + L_FRAME];
    tmp[..M].copy_from_slice(&mem[..M]);
    for n in 0..lg {
        let mut s = (x[n] as i32).wrapping_mul(a[0] as i32).wrapping_add(0x800);
        for k in 1..=M {
            s = s.wrapping_sub(a[k] as i32 * tmp[M + n - k] as i32);
        }
        let v = sat12(s);
        tmp[M + n] = v;
        y[n] = v;
    }
    if update {
        mem[..M].copy_from_slice(&tmp[lg..lg + M]);
    }
}

/// `syn_filt` with the input taken from and the output written to `y`.
pub fn syn_filt_inplace(a: &[i16], y: &mut [i16], lg: usize, mem: &mut [i16], update: bool) {
    let mut x = [0i16; L_FRAME];
    x[..lg].copy_from_slice(&y[..lg]);
    syn_filt(a, &x, y, lg, mem, update);
}

// ---------------------------------------------------------------- LSP / LPC

fn chebps(x: i16, f: &[i16], n: usize) -> i16 {
    let x32 = x as i32;
    let mut l_temp: i32 = 0x0100_0000;
    let mut t0 = (x32 << 10).wrapping_add((f[1] as i32) << 14);
    let mut b1_h = (t0 >> 16) as i16;
    let mut b1_l = ((t0 >> 1) - ((b1_h as i32) << 15)) as i16;
    let mut p = 2;
    for _ in 2..n {
        t0 = b1_h as i32 * x32;
        t0 = t0.wrapping_add((b1_l as i32 * x32) >> 15);
        t0 <<= 2;
        t0 = t0.wrapping_sub(l_temp);
        t0 = t0.wrapping_add((f[p] as i32) << 14);
        p += 1;
        l_temp = ((b1_h as i32) << 16).wrapping_add((b1_l as i32) << 1);
        b1_h = (t0 >> 16) as i16;
        b1_l = ((t0 >> 1) - ((b1_h as i32) << 15)) as i16;
    }
    t0 = b1_h as i32 * x32;
    t0 = t0.wrapping_add((b1_l as i32 * x32) >> 15);
    t0 <<= 1;
    t0 = t0.wrapping_sub(l_temp);
    t0 = t0.wrapping_add((f[p] as i32) << 13);
    if (t0.wrapping_add(33_554_432) as u32) < 67_108_863 {
        (t0 >> 10) as i16
    } else if t0 > 0x01ff_ffff {
        MAX_16
    } else {
        MIN_16
    }
}

const NC: usize = M / 2;
const GRID_POINTS: usize = 60;

pub fn az_lsp(a: &[i16], lsp: &mut [i16], old_lsp: &[i16]) {
    let mut f1 = [0i16; NC + 1];
    let mut f2 = [0i16; NC + 1];
    f1[0] = 1024;
    f2[0] = 1024;
    for i in 0..NC {
        let t1 = a[i + 1] as i32;
        let t2 = a[M - i] as i32;
        let x = ((t1 + t2) >> 2) as i16;
        let y = ((t1 - t2) >> 2) as i16;
        f1[i + 1] = x.wrapping_sub(f1[i]);
        f2[i + 1] = y.wrapping_add(f2[i]);
    }
    let mut nf = 0;
    let mut ip = 0;
    let mut coef: &[i16] = &f1;
    let mut xlow = GRID[0];
    let mut ylow = chebps(xlow, coef, NC);
    let mut j = 0;
    while nf < M && j < GRID_POINTS {
        j += 1;
        let mut xhigh = xlow;
        let mut yhigh = ylow;
        xlow = GRID[j];
        ylow = chebps(xlow, coef, NC);
        if (ylow as i32 * yhigh as i32) <= 0 {
            for _ in 0..4 {
                let xmid = (xlow >> 1) + (xhigh >> 1);
                let ymid = chebps(xmid, coef, NC);
                if (ylow as i32 * ymid as i32) <= 0 {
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
                y <<= exp;
                y = div_s(16383, y);
                y = ((x as i32 * y as i32) >> (19 - exp)) as i16;
                if sign < 0 {
                    y = y.wrapping_neg();
                }
                xint = (xlow as i32 - ((ylow as i32 * y as i32) >> 10)) as i16;
            }
            lsp[nf] = xint;
            xlow = xint;
            nf += 1;
            if ip == 0 {
                ip = 1;
                coef = &f2;
            } else {
                ip = 0;
                coef = &f1;
            }
            ylow = chebps(xlow, coef, NC);
        }
    }
    if nf < M {
        lsp[..M].copy_from_slice(&old_lsp[..M]);
    }
}

fn get_lsp_pol(lsp: &[i16], off: usize, f: &mut [i32; 6]) {
    f[0] = 0x0100_0000;
    f[1] = (-(lsp[off] as i32)) << 10;
    let mut l = off + 2;
    for i in 2..=5 {
        f[i] = f[i - 2];
        let v = lsp[l] as i32;
        let mut k = i;
        for _ in 1..i {
            let hi = (f[k - 1] >> 16) as i16;
            let lo = ((f[k - 1] >> 1) - ((hi as i32) << 15)) as i16;
            let mut t0 = hi as i32 * v;
            t0 = t0.wrapping_add((lo as i32 * v) >> 15);
            f[k] = f[k].wrapping_add(f[k - 2]);
            f[k] = f[k].wrapping_sub(t0 << 2);
            k -= 1;
        }
        f[1] = f[1].wrapping_sub(v << 10);
        l += 2;
    }
}

pub fn lsp_az(lsp: &[i16], a: &mut [i16]) {
    let mut f1 = [0i32; 6];
    let mut f2 = [0i32; 6];
    get_lsp_pol(lsp, 0, &mut f1);
    get_lsp_pol(lsp, 1, &mut f2);
    for i in (1..=5).rev() {
        f1[i] = f1[i].wrapping_add(f1[i - 1]);
        f2[i] = f2[i].wrapping_sub(f2[i - 1]);
    }
    a[0] = 4096;
    for i in 1..=5 {
        let t0 = f1[i].wrapping_add(f2[i]).wrapping_add(1 << 12);
        let t1 = f1[i].wrapping_sub(f2[i]).wrapping_add(1 << 12);
        a[i] = (t0 >> 13) as i16;
        a[11 - i] = (t1 >> 13) as i16;
    }
}

pub fn lsf_lsp(lsf: &[i16], lsp: &mut [i16], m: usize) {
    for i in 0..m {
        // Indexes outside the table only happen for invalid input (undefined in C).
        let ind = ((lsf[i] >> 8) as i32).clamp(0, 63) as usize;
        let offset = (lsf[i] & 0xff) as i32;
        let l_tmp = ((LSP_LSF_TABLE[ind + 1] as i32 - LSP_LSF_TABLE[ind] as i32) * offset) >> 8;
        lsp[i] = (LSP_LSF_TABLE[ind] as i32 + l_tmp as i16 as i32) as i16;
    }
}

pub fn lsp_lsf(lsp: &[i16], lsf: &mut [i16], m: usize) {
    let mut ind = 63usize;
    for i in (0..m).rev() {
        let temp = lsp[i];
        while LSP_LSF_TABLE[ind] < temp {
            ind -= 1;
        }
        let mut l_tmp = (temp as i32 - LSP_LSF_TABLE[ind] as i32) * LSP_LSF_SLOPE[ind] as i32;
        l_tmp = l_tmp.wrapping_add(0x800) >> 12;
        lsf[i] = (l_tmp as i16).wrapping_add((ind as i16) << 8);
    }
}

pub fn int_lpc_1and3(lsp_old: &[i16], lsp_mid: &[i16], lsp_new: &[i16], az: &mut [i16]) {
    let mut lsp = [0i16; M];
    for i in 0..M {
        lsp[i] = (lsp_old[i] >> 1) + (lsp_mid[i] >> 1);
    }
    lsp_az(&lsp, &mut az[0..]);
    lsp_az(lsp_mid, &mut az[MP1..]);
    for i in 0..M {
        lsp[i] = (lsp_mid[i] >> 1) + (lsp_new[i] >> 1);
    }
    lsp_az(&lsp, &mut az[2 * MP1..]);
    lsp_az(lsp_new, &mut az[3 * MP1..]);
}

pub fn int_lpc_1and3_2(lsp_old: &[i16], lsp_mid: &[i16], lsp_new: &[i16], az: &mut [i16]) {
    let mut lsp = [0i16; M];
    for i in 0..M {
        lsp[i] = (lsp_old[i] >> 1) + (lsp_mid[i] >> 1);
    }
    lsp_az(&lsp, &mut az[0..]);
    for i in 0..M {
        lsp[i] = (lsp_mid[i] >> 1) + (lsp_new[i] >> 1);
    }
    lsp_az(&lsp, &mut az[2 * MP1..]);
}

pub fn int_lpc_1to3(lsp_old: &[i16], lsp_new: &[i16], az: &mut [i16]) {
    int_lpc_1to3_2(lsp_old, lsp_new, az);
    lsp_az(lsp_new, &mut az[3 * MP1..]);
}

pub fn int_lpc_1to3_2(lsp_old: &[i16], lsp_new: &[i16], az: &mut [i16]) {
    let mut lsp = [0i16; M];
    for i in 0..M {
        let temp = lsp_old[i].wrapping_sub(lsp_old[i] >> 2);
        lsp[i] = temp.wrapping_add(lsp_new[i] >> 2);
    }
    lsp_az(&lsp, &mut az[0..]);
    for i in 0..M {
        lsp[i] = (lsp_new[i] >> 1) + (lsp_old[i] >> 1);
    }
    lsp_az(&lsp, &mut az[MP1..]);
    for i in 0..M {
        let temp = lsp_new[i].wrapping_sub(lsp_new[i] >> 2);
        lsp[i] = temp.wrapping_add(lsp_old[i] >> 2);
    }
    lsp_az(&lsp, &mut az[2 * MP1..]);
}

pub fn lsf_wt(lsf: &[i16], wf: &mut [i16]) {
    wf[0] = lsf[1];
    for i in 1..9 {
        wf[i] = lsf[i + 1].wrapping_sub(lsf[i - 1]);
    }
    wf[9] = 16384i16.wrapping_sub(lsf[8]);
    for w in wf.iter_mut().take(10) {
        let mut wgt = *w;
        let temp = wgt.wrapping_sub(1843);
        if temp > 0 {
            let t = ((temp as i32 * 6242) >> 15) as i16;
            wgt = 1843 - t;
        } else {
            let t = ((wgt as i32 * 28160) >> 15) as i16;
            wgt = 3427i16.wrapping_sub(t);
        }
        *w = wgt << 3;
    }
}

// ---------------------------------------------------------------- LSF quantisation

pub const DICO1_SIZE: usize = 256;
pub const DICO2_SIZE: usize = 512;
pub const DICO3_SIZE: usize = 512;
pub const MR515_3_SIZE: usize = 128;
pub const MR795_1_SIZE: usize = 512;
pub const PAST_RQ_INIT_SIZE: usize = 8;
pub const DICO1_5_SIZE: usize = 128;
pub const DICO2_5_SIZE: usize = 256;
pub const DICO3_5_SIZE: usize = 256;
pub const DICO4_5_SIZE: usize = 256;
pub const DICO5_5_SIZE: usize = 64;

#[derive(Clone, Default)]
pub struct QPlsfState {
    pub past_rq: [i16; M],
}

fn vq_subvec4(lsf_r1: &mut [i16], dico: &[i16], wf1: &[i16], dico_size: usize) -> i16 {
    let mut dist_min = MAX_32;
    let mut index = 0;
    for i in 0..dico_size {
        let mut dist: i32 = 0;
        for k in 0..4 {
            let temp = lsf_r1[k].wrapping_sub(dico[4 * i + k]);
            let temp = ((wf1[k] as i32 * temp as i32) >> 15) as i16;
            dist = dist.wrapping_add(temp as i32 * temp as i32);
        }
        if dist < dist_min {
            dist_min = dist;
            index = i;
        }
    }
    lsf_r1[..4].copy_from_slice(&dico[4 * index..4 * index + 4]);
    index as i16
}

fn vq_subvec3(lsf_r1: &mut [i16], dico: &[i16], wf1: &[i16], dico_size: usize, use_half: bool) -> i16 {
    let stride = if use_half { 6 } else { 3 };
    let mut dist_min = MAX_32;
    let mut index = 0;
    for i in 0..dico_size {
        let mut dist: i32 = 0;
        for k in 0..3 {
            let temp = lsf_r1[k].wrapping_sub(dico[stride * i + k]);
            let temp = ((wf1[k] as i32 * temp as i32) >> 15) as i16;
            dist = dist.wrapping_add(temp as i32 * temp as i32);
        }
        if dist < dist_min {
            dist_min = dist;
            index = i;
        }
    }
    let p = stride * index;
    lsf_r1[..3].copy_from_slice(&dico[p..p + 3]);
    index as i16
}

pub fn q_plsf_3(
    st: &mut QPlsfState,
    mode: Mode,
    lsp1: &[i16],
    lsp1_q: &mut [i16],
    indice: &mut [i16],
    pred_init_i: &mut i16,
) {
    let mut lsf1 = [0i16; M];
    let mut wf1 = [0i16; M];
    let mut lsf_p = [0i16; M];
    let mut lsf_r1 = [0i16; M];
    let mut lsf1_q = [0i16; M];
    lsp_lsf(lsp1, &mut lsf1, M);
    lsf_wt(&lsf1, &mut wf1);
    if mode != MRDTX {
        for i in 0..M {
            let temp = ((st.past_rq[i] as i32 * PRED_FAC_3[i] as i32) >> 15) as i16;
            lsf_p[i] = MEAN_LSF_3[i].wrapping_add(temp);
            lsf_r1[i] = lsf1[i].wrapping_sub(lsf_p[i]);
        }
    } else {
        *pred_init_i = 0;
        let mut l_min = 0x7fff_ffffi32;
        let mut temp_p = [0i16; M];
        let mut temp_r1 = [0i16; M];
        for j in 0..PAST_RQ_INIT_SIZE {
            let mut err: i32 = 0;
            for i in 0..M {
                temp_p[i] = MEAN_LSF_3[i].wrapping_add(PAST_RQ_INIT[j * M + i]);
                temp_r1[i] = lsf1[i].wrapping_sub(temp_p[i]);
                let l = temp_r1[i] as i32 * temp_r1[i] as i32;
                err = err.wrapping_add(l << 1);
            }
            if err < l_min {
                l_min = err;
                lsf_r1 = temp_r1;
                lsf_p = temp_p;
                st.past_rq.copy_from_slice(&PAST_RQ_INIT[j * M..j * M + M]);
                *pred_init_i = j as i16;
            }
        }
    }
    if mode == MR475 || mode == MR515 {
        indice[0] = vq_subvec3(&mut lsf_r1[0..], &DICO1_LSF_3, &wf1[0..], DICO1_SIZE, false);
        indice[1] = vq_subvec3(&mut lsf_r1[3..], &DICO2_LSF_3, &wf1[3..], DICO2_SIZE / 2, true);
        indice[2] = vq_subvec4(&mut lsf_r1[6..], &MR515_3_LSF, &wf1[6..], MR515_3_SIZE);
    } else if mode == MR795 {
        indice[0] = vq_subvec3(&mut lsf_r1[0..], &MR795_1_LSF, &wf1[0..], MR795_1_SIZE, false);
        indice[1] = vq_subvec3(&mut lsf_r1[3..], &DICO2_LSF_3, &wf1[3..], DICO2_SIZE, false);
        indice[2] = vq_subvec4(&mut lsf_r1[6..], &DICO3_LSF_3, &wf1[6..], DICO3_SIZE);
    } else {
        indice[0] = vq_subvec3(&mut lsf_r1[0..], &DICO1_LSF_3, &wf1[0..], DICO1_SIZE, false);
        indice[1] = vq_subvec3(&mut lsf_r1[3..], &DICO2_LSF_3, &wf1[3..], DICO2_SIZE, false);
        indice[2] = vq_subvec4(&mut lsf_r1[6..], &DICO3_LSF_3, &wf1[6..], DICO3_SIZE);
    }
    for i in 0..M {
        lsf1_q[i] = lsf_r1[i].wrapping_add(lsf_p[i]);
        st.past_rq[i] = lsf_r1[i];
    }
    reorder_lsf(&mut lsf1_q, LSF_GAP, M);
    lsf_lsp(&lsf1_q, lsp1_q, M);
}

fn vq_subvec(lsf_r1: &mut [i16], lsf_r2: &mut [i16], dico: &[i16], wf1: &[i16], wf2: &[i16], dico_size: usize) -> i16 {
    let mut index = 0usize;
    let mut dist_min = MAX_32;
    let (w10, w11, w20, w21) = (wf1[0] as i32, wf1[1] as i32, wf2[0] as i32, wf2[1] as i32);
    let aux1 = lsf_r1[0] as i32 * w10;
    let aux2 = lsf_r1[1] as i32 * w11;
    let aux3 = lsf_r2[0] as i32 * w20;
    let aux4 = lsf_r2[1] as i32 * w21;
    for i in 0..dico_size {
        let d = &dico[4 * i..4 * i + 4];
        let temp = (aux1.wrapping_sub(w10 * d[0] as i32) >> 15) as i16 as i32;
        let mut dist = temp * temp;
        if dist >= dist_min {
            continue;
        }
        let temp = (aux2.wrapping_sub(w11 * d[1] as i32) >> 15) as i16 as i32;
        dist = dist.wrapping_add(temp * temp);
        if dist >= dist_min {
            continue;
        }
        let temp = (aux3.wrapping_sub(w20 * d[2] as i32) >> 15) as i16 as i32;
        dist = dist.wrapping_add(temp * temp);
        if dist >= dist_min {
            continue;
        }
        let temp = (aux4.wrapping_sub(w21 * d[3] as i32) >> 15) as i16 as i32;
        dist = dist.wrapping_add(temp * temp);
        if dist < dist_min {
            dist_min = dist;
            index = i;
        }
    }
    let d = &dico[4 * index..];
    lsf_r1[0] = d[0];
    lsf_r1[1] = d[1];
    lsf_r2[0] = d[2];
    lsf_r2[1] = d[3];
    index as i16
}

fn vq_subvec_s(lsf_r1: &mut [i16], lsf_r2: &mut [i16], dico: &[i16], wf1: &[i16], wf2: &[i16], dico_size: usize) -> i16 {
    let mut index = 0usize;
    let mut sign = false;
    let mut dist_min = MAX_32;
    let r = [lsf_r1[0], lsf_r1[1], lsf_r2[0], lsf_r2[1]];
    let w = [wf1[0] as i32, wf1[1] as i32, wf2[0] as i32, wf2[1] as i32];
    for i in 0..dico_size {
        let d = &dico[4 * i..4 * i + 4];
        let mut dist1: i32 = 0;
        let mut dist2: i32 = 0;
        for k in 0..2 {
            let t1 = r[k].wrapping_sub(d[k]);
            let t2 = r[k].wrapping_add(d[k]);
            let t1 = ((w[k] * t1 as i32) >> 15) as i16 as i32;
            let t2 = ((w[k] * t2 as i32) >> 15) as i16 as i32;
            dist1 = dist1.wrapping_add(t1 * t1);
            dist2 = dist2.wrapping_add(t2 * t2);
        }
        if dist1 >= dist_min && dist2 >= dist_min {
            continue;
        }
        for k in 2..4 {
            let t1 = r[k].wrapping_sub(d[k]);
            let t2 = r[k].wrapping_add(d[k]);
            let t1 = ((w[k] * t1 as i32) >> 15) as i16 as i32;
            let t2 = ((w[k] * t2 as i32) >> 15) as i16 as i32;
            dist1 = dist1.wrapping_add(t1 * t1);
            dist2 = dist2.wrapping_add(t2 * t2);
        }
        if dist1 < dist_min {
            dist_min = dist1;
            index = i;
            sign = false;
        }
        if dist2 < dist_min {
            dist_min = dist2;
            index = i;
            sign = true;
        }
    }
    let d = &dico[4 * index..];
    let mut idx = (index as i16) << 1;
    if sign {
        lsf_r1[0] = d[0].wrapping_neg();
        lsf_r1[1] = d[1].wrapping_neg();
        lsf_r2[0] = d[2].wrapping_neg();
        lsf_r2[1] = d[3].wrapping_neg();
        idx += 1;
    } else {
        lsf_r1[0] = d[0];
        lsf_r1[1] = d[1];
        lsf_r2[0] = d[2];
        lsf_r2[1] = d[3];
    }
    idx
}

pub fn q_plsf_5(
    st: &mut QPlsfState,
    lsp1: &[i16],
    lsp2: &[i16],
    lsp1_q: &mut [i16],
    lsp2_q: &mut [i16],
    indice: &mut [i16],
) {
    let mut lsf1 = [0i16; M];
    let mut lsf2 = [0i16; M];
    let mut wf1 = [0i16; M];
    let mut wf2 = [0i16; M];
    let mut lsf_p = [0i16; M];
    let mut lsf_r1 = [0i16; M];
    let mut lsf_r2 = [0i16; M];
    let mut lsf1_q = [0i16; M];
    let mut lsf2_q = [0i16; M];
    lsp_lsf(lsp1, &mut lsf1, M);
    lsp_lsf(lsp2, &mut lsf2, M);
    lsf_wt(&lsf1, &mut wf1);
    lsf_wt(&lsf2, &mut wf2);
    for i in 0..M {
        lsf_p[i] = (MEAN_LSF_5[i] as i32 + ((st.past_rq[i] as i32 * LSP_PRED_FAC_MR122) >> 15)) as i16;
        lsf_r1[i] = lsf1[i].wrapping_sub(lsf_p[i]);
        lsf_r2[i] = lsf2[i].wrapping_sub(lsf_p[i]);
    }
    {
        let (a1, b1) = (&mut lsf_r1, &mut lsf_r2);
        indice[0] = vq_subvec(&mut a1[0..], &mut b1[0..], &DICO1_LSF_5, &wf1[0..], &wf2[0..], DICO1_5_SIZE);
        indice[1] = vq_subvec(&mut a1[2..], &mut b1[2..], &DICO2_LSF_5, &wf1[2..], &wf2[2..], DICO2_5_SIZE);
        indice[2] = vq_subvec_s(&mut a1[4..], &mut b1[4..], &DICO3_LSF_5, &wf1[4..], &wf2[4..], DICO3_5_SIZE);
        indice[3] = vq_subvec(&mut a1[6..], &mut b1[6..], &DICO4_LSF_5, &wf1[6..], &wf2[6..], DICO4_5_SIZE);
        indice[4] = vq_subvec(&mut a1[8..], &mut b1[8..], &DICO5_LSF_5, &wf1[8..], &wf2[8..], DICO5_5_SIZE);
    }
    for i in 0..M {
        lsf1_q[i] = lsf_r1[i].wrapping_add(lsf_p[i]);
        lsf2_q[i] = lsf_r2[i].wrapping_add(lsf_p[i]);
        st.past_rq[i] = lsf_r2[i];
    }
    reorder_lsf(&mut lsf1_q, LSF_GAP, M);
    reorder_lsf(&mut lsf2_q, LSF_GAP, M);
    lsf_lsp(&lsf1_q, lsp1_q, M);
    lsf_lsp(&lsf2_q, lsp2_q, M);
}

/// LSP analysis + quantisation state of the encoder (opencore `lspState`).
#[derive(Clone)]
pub struct LspState {
    pub lsp_old: [i16; M],
    pub lsp_old_q: [i16; M],
    pub q_st: QPlsfState,
}

impl LspState {
    pub fn new() -> Self {
        LspState { lsp_old: LSP_INIT_DATA, lsp_old_q: LSP_INIT_DATA, q_st: QPlsfState::default() }
    }

    /// `anap` is the parameter cursor into `prm`.
    pub fn lsp(&mut self, req_mode: Mode, used_mode: Mode, az: &mut [i16], az_q: &mut [i16], lsp_new: &mut [i16], prm: &mut [i16], anap: &mut usize) {
        let mut lsp_new_q = [0i16; M];
        let mut lsp_mid = [0i16; M];
        let mut lsp_mid_q = [0i16; M];
        let mut pred_init_i = 0i16;
        if req_mode == MR122 {
            az_lsp(&az[MP1..], &mut lsp_mid, &self.lsp_old);
            az_lsp(&az[MP1 * 3..], lsp_new, &lsp_mid);
            int_lpc_1and3_2(&self.lsp_old, &lsp_mid, lsp_new, az);
            if used_mode != MRDTX {
                q_plsf_5(&mut self.q_st, &lsp_mid, lsp_new, &mut lsp_mid_q, &mut lsp_new_q, &mut prm[*anap..]);
                int_lpc_1and3(&self.lsp_old_q, &lsp_mid_q, &lsp_new_q, az_q);
                *anap += 5;
            }
        } else {
            az_lsp(&az[MP1 * 3..], lsp_new, &self.lsp_old);
            int_lpc_1to3_2(&self.lsp_old, lsp_new, az);
            if used_mode != MRDTX {
                q_plsf_3(&mut self.q_st, req_mode, lsp_new, &mut lsp_new_q, &mut prm[*anap..], &mut pred_init_i);
                int_lpc_1to3(&self.lsp_old_q, &lsp_new_q, az_q);
                *anap += 3;
            }
        }
        self.lsp_old.copy_from_slice(&lsp_new[..M]);
        if used_mode != MRDTX {
            self.lsp_old_q = lsp_new_q;
        }
    }
}

// ---------------------------------------------------------------- gain prediction

pub const NPRED: usize = 4;
const MEAN_ENER_MR122: i32 = 783741;
pub const MIN_ENERGY: i16 = -14336;
pub const MIN_ENERGY_MR122: i16 = -2381;
static PRED: [i16; NPRED] = [5571, 4751, 2785, 1556];
static PRED_MR122: [i16; NPRED] = [44, 37, 22, 12];

#[derive(Clone, Copy)]
pub struct GcPredState {
    pub past_qua_en: [i16; 4],
    pub past_qua_en_mr122: [i16; 4],
}

impl Default for GcPredState {
    fn default() -> Self {
        GcPredState { past_qua_en: [MIN_ENERGY; 4], past_qua_en_mr122: [MIN_ENERGY_MR122; 4] }
    }
}

impl GcPredState {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Returns (exp_gcode0, frac_gcode0); for MR795 also sets `exp_en`/`frac_en`.
    pub fn pred(&self, mode: Mode, code: &[i16], exp_en: &mut i16, frac_en: &mut i16, o: &mut bool) -> (i16, i16) {
        let mut ener_code: i32 = 0;
        for &t in code.iter().take(L_SUBFR) {
            ener_code = ener_code.wrapping_add((t as i32 * t as i32) >> 3);
        }
        ener_code <<= 4;
        if (ener_code >> 31) != 0 {
            ener_code = MAX_32;
        }
        if mode == MR122 {
            let ener_code = ((pv_round(ener_code, o) as i32) * 26214) << 1;
            let (exp, frac) = log2(ener_code);
            let ener_code = ((exp as i32 - 30) << 16).wrapping_add((frac as i32) << 1);
            let mut ener = MEAN_ENER_MR122;
            for i in 0..NPRED {
                let t = (self.past_qua_en_mr122[i] as i32 * PRED_MR122[i] as i32) << 1;
                ener = l_add(ener, t, o);
            }
            let mut t1 = l_sub(ener, ener_code, o);
            let exp_gcode0 = (t1 >> 17) as i16;
            let t2 = (exp_gcode0 as i32) << 15;
            t1 >>= 2;
            (exp_gcode0, t1.wrapping_sub(t2) as i16)
        } else {
            let exp_code = norm_l(ener_code);
            let ener_code = l_shl(ener_code, exp_code, o);
            let (exp, frac) = log2_norm(ener_code, exp_code);
            let t2 = (exp as i32 * -24660) << 1;
            let mut l_tmp = (frac as i32 * -24660) >> 15;
            if l_tmp & 0x0001_0000 != 0 {
                l_tmp |= 0xffff_0000u32 as i32;
            }
            l_tmp <<= 1;
            l_tmp = l_add(l_tmp, t2, o);
            let c = if mode == MR102 {
                16678 << 7
            } else if mode == MR795 {
                *frac_en = (ener_code >> 16) as i16;
                *exp_en = -11 - exp_code;
                17062 << 7
            } else if mode == MR74 {
                32588 << 6
            } else if mode == MR67 {
                32268 << 6
            } else {
                16678 << 7
            };
            l_tmp = l_add(l_tmp, c, o);
            if l_tmp > 0x001f_ffff {
                *o = true;
                l_tmp = MAX_32;
            } else if l_tmp < -2_097_152 {
                *o = true;
                l_tmp = MIN_32;
            } else {
                l_tmp <<= 10;
            }
            for i in 0..4 {
                let t = (PRED[i] as i32 * self.past_qua_en[i] as i32) << 1;
                l_tmp = l_add(l_tmp, t, o);
            }
            let gcode0 = (l_tmp >> 16) as i16;
            let mut l_tmp = if mode == MR74 { (gcode0 as i32 * 5439) << 1 } else { (gcode0 as i32 * 5443) << 1 };
            l_tmp >>= 8;
            let exp_gcode0 = (l_tmp >> 16) as i16;
            let t1 = l_tmp >> 1;
            let t2 = (exp_gcode0 as i32) << 15;
            (exp_gcode0, l_sub(t1, t2, o) as i16)
        }
    }

    pub fn update(&mut self, qua_ener_mr122: i16, qua_ener: i16) {
        for i in (1..4).rev() {
            self.past_qua_en[i] = self.past_qua_en[i - 1];
            self.past_qua_en_mr122[i] = self.past_qua_en_mr122[i - 1];
        }
        self.past_qua_en_mr122[0] = qua_ener_mr122;
        self.past_qua_en[0] = qua_ener;
    }

    /// Returns (ener_avg_MR122, ener_avg).
    pub fn average_limited(&self, o: &mut bool) -> (i16, i16) {
        let avg = |v: &[i16; 4], min: i16, o: &mut bool| {
            let mut av: i16 = 0;
            for &x in v {
                av = add(av, x, o);
            }
            if av < 0 {
                av = (((av >> 2) as i32) | 0xc000) as i16;
            } else {
                av >>= 2;
            }
            av.max(min)
        };
        let a = avg(&self.past_qua_en_mr122, MIN_ENERGY_MR122, o);
        let b = avg(&self.past_qua_en, MIN_ENERGY, o);
        (a, b)
    }
}

// ---------------------------------------------------------------- long-term prediction

const UP_SAMP_MAX: i16 = 6;
const L_INTER10: usize = L_INTERPOL - 1;

/// Long-term prediction with fractional delay; `exc[eo..eo+l_subfr]` is computed from the past
/// excitation before `eo`.
pub fn pred_lt_3or6(exc: &mut [i16], eo: usize, t0: i16, frac: i16, l_subfr: usize, flag3: bool) {
    let mut x0 = eo as isize - t0 as isize;
    let mut frac = frac.wrapping_neg();
    if flag3 {
        frac <<= 1;
    }
    if frac < 0 {
        frac += UP_SAMP_MAX;
        x0 -= 1;
    }
    let c1 = frac as usize;
    let c2 = (UP_SAMP_MAX - frac) as usize;
    let mut coef = [0i32; 2 * L_INTER10];
    for t in 0..L_INTER10 {
        coef[2 * t] = INTER_6_PRED_LT[c1 + 6 * t] as i32;
        coef[2 * t + 1] = INTER_6_PRED_LT[c2 + 6 * t] as i32;
    }
    let mut n = 0;
    while n < l_subfr {
        let b = x0 + n as isize;
        let mut s1: i32 = 0x4000;
        let mut s2: i32 = 0x4000;
        for t in 0..L_INTER10 {
            let ti = t as isize;
            s1 = s1.wrapping_add(exc[(b - ti) as usize] as i32 * coef[2 * t]);
            s1 = s1.wrapping_add(exc[(b + 1 + ti) as usize] as i32 * coef[2 * t + 1]);
            s2 = s2.wrapping_add(exc[(b + 1 - ti) as usize] as i32 * coef[2 * t]);
            s2 = s2.wrapping_add(exc[(b + 2 + ti) as usize] as i32 * coef[2 * t + 1]);
        }
        exc[eo + n] = (s1 >> 15) as i16;
        exc[eo + n + 1] = (s2 >> 15) as i16;
        n += 2;
    }
}
