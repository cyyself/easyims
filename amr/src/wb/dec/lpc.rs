//! ISF/ISP decoding and conversion to LP coefficients.

use super::basic::*;
use super::tables::*;
use super::{L_MEANBUF, M, M16K};

const ISF_GAP: i16 = 128;
const MU: i16 = 10923;
const ALPHA: i16 = 29491;
const ONE_ALPHA: i16 = (32768 - 29491) as i16;

pub(super) fn reorder_isf(isf: &mut [i16], min_dist: i16, n: usize) {
    let mut isf_min = min_dist;
    for v in isf[..n - 1].iter_mut() {
        if *v < isf_min {
            *v = isf_min;
        }
        isf_min = add_int16(*v, min_dist);
    }
}

/// Comfort noise ISFs.
pub(super) fn disf_ns(ind: &[i16; 7], isf_q: &mut [i16; M]) {
    let i0 = ind[0] as usize;
    isf_q[0] = DICO1_ISF_NOISE[i0 << 1];
    isf_q[1] = DICO1_ISF_NOISE[(i0 << 1) + 1];
    for i in 0..3 {
        isf_q[i + 2] = DICO2_ISF_NOISE[ind[1] as usize * 3 + i];
        isf_q[i + 5] = DICO3_ISF_NOISE[ind[2] as usize * 3 + i];
    }
    for i in 0..4 {
        isf_q[i + 8] = DICO4_ISF_NOISE[((ind[3] as usize) << 2) + i];
        isf_q[i + 12] = DICO5_ISF_NOISE[((ind[4] as usize) << 2) + i];
    }
    for i in 0..M {
        isf_q[i] = add_int16(isf_q[i], MEAN_ISF_NOISE[i]);
    }
    reorder_isf(isf_q, ISF_GAP, M);
}

fn dpisf_bfi(isf_q: &mut [i16; M], past_isfq: &mut [i16; M], isfold: &[i16; M], isf_buf: &[i16; L_MEANBUF * M]) {
    let mut ref_isf = [0i16; M];
    for i in 0..M {
        let mut l = mul_16by16_to_int32(MEAN_ISF[i], 8192);
        for j in 0..L_MEANBUF {
            l = mac_16by16_to_int32(l, isf_buf[j * M + i], 8192);
        }
        ref_isf[i] = amr_wb_round(l);
    }
    for i in 0..M {
        isf_q[i] = add_int16(mult_int16(ALPHA, isfold[i]), mult_int16(ONE_ALPHA, ref_isf[i]));
    }
    for i in 0..M {
        let tmp = add_int16(ref_isf[i], mult_int16(past_isfq[i], MU));
        past_isfq[i] = sub_int16(isf_q[i], tmp) >> 1;
    }
}

fn update_isf_buf(isf_q: &[i16; M], isf_buf: &mut [i16; L_MEANBUF * M]) {
    for i in 0..M {
        for j in (1..L_MEANBUF).rev() {
            isf_buf[j * M + i] = isf_buf[(j - 1) * M + i];
        }
        isf_buf[i] = isf_q[i];
    }
}

pub(super) fn dpisf_2s_46b(
    ind: &[i16; 8],
    isf_q: &mut [i16; M],
    past_isfq: &mut [i16; M],
    isfold: &[i16; M],
    isf_buf: &mut [i16; L_MEANBUF * M],
    bfi: bool,
) {
    if !bfi {
        let u = |k: usize| ind[k] as usize;
        for i in 0..9 {
            isf_q[i] = DICO1_ISF[u(0) * 9 + i];
        }
        for i in 0..7 {
            isf_q[i + 9] = DICO2_ISF[u(1) * 7 + i];
        }
        for i in 0..3 {
            isf_q[i] = isf_q[i].wrapping_add(DICO21_ISF[u(2) * 3 + i]);
            isf_q[i + 3] = isf_q[i + 3].wrapping_add(DICO22_ISF[u(3) * 3 + i]);
            isf_q[i + 6] = isf_q[i + 6].wrapping_add(DICO23_ISF[u(4) * 3 + i]);
            isf_q[i + 9] = isf_q[i + 9].wrapping_add(DICO24_ISF[u(5) * 3 + i]);
            isf_q[i + 12] = isf_q[i + 12].wrapping_add(DICO25_ISF[(u(6) << 2) + i]);
        }
        isf_q[15] = isf_q[15].wrapping_add(DICO25_ISF[(u(6) << 2) + 3]);
        for i in 0..M {
            let tmp = isf_q[i];
            isf_q[i] = tmp.wrapping_add(MEAN_ISF[i]);
            isf_q[i] = isf_q[i].wrapping_add(((MU as i32 * past_isfq[i] as i32) >> 15) as i16);
            past_isfq[i] = tmp;
        }
        update_isf_buf(isf_q, isf_buf);
    } else {
        dpisf_bfi(isf_q, past_isfq, isfold, isf_buf);
    }
    reorder_isf(isf_q, ISF_GAP, M);
}

pub(super) fn dpisf_2s_36b(
    ind: &[i16; 8],
    isf_q: &mut [i16; M],
    past_isfq: &mut [i16; M],
    isfold: &[i16; M],
    isf_buf: &mut [i16; L_MEANBUF * M],
    bfi: bool,
) {
    if !bfi {
        let u = |k: usize| ind[k] as usize;
        for i in 0..9 {
            isf_q[i] = DICO1_ISF[u(0) * 9 + i];
        }
        for i in 0..7 {
            isf_q[i + 9] = add_int16(DICO2_ISF[u(1) * 7 + i], DICO23_ISF_36B[u(4) * 7 + i]);
        }
        for i in 0..5 {
            isf_q[i] = add_int16(isf_q[i], DICO21_ISF_36B[u(2) * 5 + i]);
        }
        for i in 0..4 {
            isf_q[i + 5] = add_int16(isf_q[i + 5], DICO22_ISF_36B[(u(3) << 2) + i]);
        }
        for i in 0..M {
            let tmp = isf_q[i];
            isf_q[i] = add_int16(tmp, MEAN_ISF[i]);
            isf_q[i] = add_int16(isf_q[i], mult_int16(MU, past_isfq[i]));
            past_isfq[i] = tmp;
        }
        update_isf_buf(isf_q, isf_buf);
    } else {
        dpisf_bfi(isf_q, past_isfq, isfold, isf_buf);
    }
    reorder_isf(isf_q, ISF_GAP, M);
}

const COS_TABLE: [i16; 129] = [
    32767, 32758, 32729, 32679, 32610, 32522, 32413, 32286, 32138, 31972, 31786, 31581, 31357,
    31114, 30853, 30572, 30274, 29957, 29622, 29269, 28899, 28511, 28106, 27684, 27246, 26791,
    26320, 25833, 25330, 24812, 24279, 23732, 23170, 22595, 22006, 21403, 20788, 20160, 19520,
    18868, 18205, 17531, 16846, 16151, 15447, 14733, 14010, 13279, 12540, 11793, 11039, 10279,
    9512, 8740, 7962, 7180, 6393, 5602, 4808, 4011, 3212, 2411, 1608, 804, 0, -804, -1608, -2411,
    -3212, -4011, -4808, -5602, -6393, -7180, -7962, -8740, -9512, -10279, -11039, -11793, -12540,
    -13279, -14010, -14733, -15447, -16151, -16846, -17531, -18205, -18868, -19520, -20160, -20788,
    -21403, -22006, -22595, -23170, -23732, -24279, -24812, -25330, -25833, -26320, -26791,
    -27246, -27684, -28106, -28511, -28899, -29269, -29622, -29957, -30274, -30572, -30853,
    -31114, -31357, -31581, -31786, -31972, -32138, -32286, -32413, -32522, -32610, -32679,
    -32729, -32758, -32768,
];

/// ISF to ISP, in place (`isp` may start as a copy of `isf`).
pub(super) fn isf_isp_inplace(isp: &mut [i16], m: usize) {
    isp[m - 1] = shl_int16(isp[m - 1], 1);
    for v in isp[..m].iter_mut() {
        let ind = (*v >> 7) as i32;
        let offset = *v & 0x7f;
        let t0 = at(&COS_TABLE, ind);
        let l = mul_16by16_to_int32(at(&COS_TABLE, ind + 1).wrapping_sub(t0), offset);
        *v = add_int16(t0, (l >> 8) as i16);
    }
}

pub(super) fn isf_isp(isf: &[i16], isp: &mut [i16], m: usize) {
    isp[..m].copy_from_slice(&isf[..m]);
    isf_isp_inplace(isp, m);
}

fn get_isp_pol(isp: &[i16], off: usize, f: &mut [i32], n: usize) {
    // isp[off + 2k] are the coefficients used
    f[0] = 0x0080_0000;
    f[1] = -(isp[off] as i32) << 9;
    let mut fi = 2usize;
    let mut ii = off + 2;
    for i in 2..=n {
        f[fi] = f[fi - 2];
        for _ in 1..i {
            let t0 = shl_int32(fxp_mul32_by_16b(f[fi - 1], isp[ii] as i32), 2);
            f[fi] = f[fi].wrapping_sub(t0);
            f[fi] = f[fi].wrapping_add(f[fi - 2]);
            fi -= 1;
        }
        f[fi] = f[fi].wrapping_sub((isp[ii] as i32) << 9);
        fi += i;
        ii += 2;
    }
}

fn get_isp_pol_16khz(isp: &[i16], off: usize, f: &mut [i32], n: usize) {
    f[0] = 0x0020_0000;
    f[1] = -(isp[off] as i32) << 7;
    let mut fi = 2usize;
    let mut ii = off + 2;
    for i in 2..=n {
        f[fi] = f[fi - 2];
        for _ in 1..i {
            let t0 = shl_int32(fxp_mul32_by_16b(f[fi - 1], isp[ii] as i32), 2);
            f[fi] = f[fi].wrapping_sub(t0);
            f[fi] = f[fi].wrapping_add(f[fi - 2]);
            fi -= 1;
        }
        f[fi] = f[fi].wrapping_sub((isp[ii] as i32) << 7);
        fi += i;
        ii += 2;
    }
}

pub(super) fn isp_az(isp: &[i16], a: &mut [i16], m: usize, adaptive_scaling: bool) {
    let mut f1 = [0i32; M16K / 2 + 1];
    let mut f2 = [0i32; M16K / 2];
    let nc = m >> 1;
    if nc > 8 {
        get_isp_pol_16khz(isp, 0, &mut f1, nc);
        for v in f1[..=nc].iter_mut() {
            *v = shl_int32(*v, 2);
        }
        get_isp_pol_16khz(isp, 1, &mut f2, nc - 1);
        for v in f2[..nc].iter_mut() {
            *v = shl_int32(*v, 2);
        }
    } else {
        get_isp_pol(isp, 0, &mut f1, nc);
        get_isp_pol(isp, 1, &mut f2, nc - 1);
    }
    for i in (2..nc).rev() {
        f2[i] = f2[i].wrapping_sub(f2[i - 2]);
    }
    let last = isp[m - 1] as i32;
    for i in 0..nc {
        let t0 = fxp_mul32_by_16b(f1[i], last) << 1;
        let t1 = fxp_mul32_by_16b(f2[i], last) << 1;
        f1[i] = f1[i].wrapping_add(t0);
        f2[i] = f2[i].wrapping_sub(t1);
    }
    a[0] = 4096;
    let mut tmax: i32 = 1;
    let mut j = m - 1;
    for i in 1..nc {
        let t0 = add_int32(f1[i], f2[i]);
        let t1 = t0 - (t0 < 0) as i32;
        tmax |= t1 ^ (t1 >> 31);
        a[i] = ((t0 >> 12) + ((t0 >> 11) & 1)) as i16;
        let t0 = sub_int32(f1[i], f2[i]);
        let t1 = t0 - (t0 < 0) as i32;
        tmax |= t1 ^ (t1 >> 31);
        a[j] = ((t0 >> 12) + ((t0 >> 11) & 1)) as i16;
        j -= 1;
    }
    let mut q: i16 = if adaptive_scaling { 4 - normalize_amr_wb(tmax) } else { 0 };
    let q_sug: i16;
    if q > 0 {
        q_sug = 12 + q;
        let (s, s1) = (q_sug as u32, (q_sug - 1) as u32);
        let mut j = m - 1;
        for i in 1..nc {
            let t0 = add_int32(f1[i], f2[i]);
            a[i] = (t0.wrapping_shr(s) + (t0.wrapping_shr(s1) & 1)) as i16;
            let t0 = sub_int32(f1[i], f2[i]);
            a[j] = (t0.wrapping_shr(s) + (t0.wrapping_shr(s1) & 1)) as i16;
            j -= 1;
        }
        a[0] >>= q;
    } else {
        q_sug = 12;
        q = 0;
    }
    let t0 = (((f1[nc] as i64 * last as i64) >> 16) as i32) << 1;
    let t0 = add_int32(f1[nc], t0);
    let (s, s1) = (q_sug as u32, (q_sug - 1) as u32);
    a[nc] = (t0.wrapping_shr(s) + (t0.wrapping_shr(s1) & 1)) as i16;
    a[m] = shr_rnd(isp[m - 1], 3 + q);
}

pub(super) fn interpolate_isp(isp_old: &[i16; M], isp_new: &[i16; M], frac: &[i16; 4], az: &mut [i16]) {
    let mut isp = [0i16; M];
    for k in 0..3 {
        let fac_new = frac[k];
        let fac_old = add_int16(sub_int16(32767, fac_new), 1);
        for i in 0..M {
            let l = mul_16by16_to_int32(isp_old[i], fac_old);
            let l = mac_16by16_to_int32(l, isp_new[i], fac_new);
            isp[i] = amr_wb_round(l);
        }
        isp_az(&isp, &mut az[k * (M + 1)..], M, false);
    }
    isp_az(isp_new, &mut az[3 * (M + 1)..], M, false);
}

/// Extrapolates the 16 ISFs (in `hf_isf[..16]`) to 20, and converts them to ISPs.
pub(super) fn isf_extrapolation(hf_isf: &mut [i16; M16K]) {
    const INV_LENGTH: i16 = 2731;
    let mut isf_diff = [0i16; M - 2];
    let mut corr = [0i32; 3];
    hf_isf[M16K - 1] = hf_isf[M - 1];
    for i in 1..M - 1 {
        isf_diff[i - 1] = sub_int16(hf_isf[i], hf_isf[i - 1]);
    }
    let mut l: i32 = 0;
    for i in 3..M - 1 {
        l = mac_16by16_to_int32(l, isf_diff[i - 1], INV_LENGTH);
    }
    let mut mean = amr_wb_round(l);
    let mut tmp: i16 = 0;
    for &d in isf_diff.iter() {
        if d > tmp {
            tmp = d;
        }
    }
    let exp = norm_s(tmp);
    for d in isf_diff.iter_mut() {
        *d = shl_int16(*d, exp);
    }
    mean = shl_int16(mean, exp);
    for (k, c) in corr.iter_mut().enumerate() {
        for i in 7..M - 2 {
            let tmp2 = sub_int16(isf_diff[i], mean);
            let tmp3 = sub_int16(isf_diff[i - 2 - k], mean);
            let l = mul_16by16_to_int32(tmp2, tmp3);
            let (hi, lo) = int32_to_dpf(l);
            let l = mpy_dpf_32(hi, lo, hi, lo);
            *c = add_int32(*c, l);
        }
    }
    let mut max_corr = if corr[0] > corr[1] { 0 } else { 1 };
    if corr[2] > corr[max_corr] {
        max_corr = 2;
    }
    max_corr += 1;
    for i in M - 1..M16K - 1 {
        let tmp = sub_int16(hf_isf[i - 1 - max_corr], hf_isf[i - 2 - max_corr]);
        hf_isf[i] = add_int16(hf_isf[i - 1], tmp);
    }
    let mut tmp = add_int16(hf_isf[4], hf_isf[3]);
    tmp = sub_int16(hf_isf[2], tmp);
    tmp = mult_int16(tmp, 5461);
    tmp = tmp.wrapping_add(20390);
    if tmp > 19456 {
        tmp = 19456;
    }
    tmp = sub_int16(tmp, hf_isf[M - 2]);
    let mut tmp2 = sub_int16(hf_isf[M16K - 2], hf_isf[M - 2]);
    let exp2 = norm_s(tmp2);
    let mut exp = norm_s(tmp);
    exp -= 1;
    tmp = (tmp as i32).wrapping_shl(exp as u32) as i16;
    tmp2 = (tmp2 as i32).wrapping_shl(exp2 as u32) as i16;
    let coeff = div_16by16(tmp, tmp2);
    let exp = exp2 - exp;
    for i in M - 1..M16K - 1 {
        let t = mult_int16(sub_int16(hf_isf[i], hf_isf[i - 1]), coeff);
        isf_diff[i - (M - 1)] = shl_int16(t, exp);
    }
    for i in M..M16K - 1 {
        let t = (isf_diff[i - (M - 1)] as i32 + isf_diff[i - M] as i32 - 1280) as i16;
        if t < 0 {
            if isf_diff[i - (M - 1)] > isf_diff[i - M] {
                isf_diff[i - M] = (1280 - isf_diff[i - (M - 1)] as i32) as i16;
            } else {
                isf_diff[i - (M - 1)] = (1280 - isf_diff[i - M] as i32) as i16;
            }
        }
    }
    for i in M - 1..M16K - 1 {
        hf_isf[i] = add_int16(hf_isf[i - 1], isf_diff[i - (M - 1)]);
    }
    for v in hf_isf[..M16K - 1].iter_mut() {
        *v = mult_int16(*v, 26214);
    }
    isf_isp_inplace(hf_isf, M16K);
}
