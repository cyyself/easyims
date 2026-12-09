//! Algebraic codebook search: c2t64fx.c, c4t64fx.c, q_pulse.c.

use super::basic::*;
use super::tables::TIPOS;

const L_SUBFR: usize = 64;

// ---- q_pulse.c ----

const NB_POS_Q: i32 = 16;

fn quant_1p_n1(pos: i32, n: i32) -> i32 {
    let mask = (1 << n) - 1;
    let mut index = pos & mask;
    if pos & NB_POS_Q != 0 {
        index += 1 << n;
    }
    index
}

fn quant_2p_2n1(pos1: i32, pos2: i32, n: i32) -> i32 {
    let mask = (1 << n) - 1;
    let mut index;
    if ((pos2 ^ pos1) & NB_POS_Q) == 0 {
        if pos1 <= pos2 {
            index = ((pos1 & mask) << n) + (pos2 & mask);
        } else {
            index = ((pos2 & mask) << n) + (pos1 & mask);
        }
        if pos1 & NB_POS_Q != 0 {
            index += 1 << (n << 1);
        }
    } else if (pos1 & mask) - (pos2 & mask) <= 0 {
        index = ((pos2 & mask) << n) + (pos1 & mask);
        if pos2 & NB_POS_Q != 0 {
            index += 1 << (n << 1);
        }
    } else {
        index = ((pos1 & mask) << n) + (pos2 & mask);
        if pos1 & NB_POS_Q != 0 {
            index += 1 << (n << 1);
        }
    }
    index
}

fn quant_3p_3n1(pos1: i32, pos2: i32, pos3: i32, n: i32) -> i32 {
    let nb_pos = 1 << (n - 1);
    let (a, b, c) = if ((pos1 ^ pos2) & nb_pos) == 0 {
        (pos1, pos2, pos3)
    } else if ((pos1 ^ pos3) & nb_pos) == 0 {
        (pos1, pos3, pos2)
    } else {
        (pos2, pos3, pos1)
    };
    let mut index = quant_2p_2n1(a, b, n - 1);
    index += (a & nb_pos) << n;
    index += quant_1p_n1(c, n) << (n << 1);
    index
}

fn quant_4p_4n1(pos1: i32, pos2: i32, pos3: i32, pos4: i32, n: i32) -> i32 {
    let nb_pos = 1 << (n - 1);
    let (a, b, c, d) = if ((pos1 ^ pos2) & nb_pos) == 0 {
        (pos1, pos2, pos3, pos4)
    } else if ((pos1 ^ pos3) & nb_pos) == 0 {
        (pos1, pos3, pos2, pos4)
    } else {
        (pos2, pos3, pos1, pos4)
    };
    let mut index = quant_2p_2n1(a, b, n - 1);
    index += (a & nb_pos) << n;
    index += quant_2p_2n1(c, d, n) << (n << 1);
    index
}

fn split(pos: &[i32], nb_pos: i32) -> (Vec<i32>, Vec<i32>) {
    let mut a = Vec::with_capacity(pos.len());
    let mut b = Vec::with_capacity(pos.len());
    for &p in pos {
        if p & nb_pos == 0 {
            a.push(p);
        } else {
            b.push(p);
        }
    }
    (a, b)
}

fn quant_4p_4n(pos: &[i32], n: i32) -> i32 {
    let n_1 = n - 1;
    let nb_pos = 1 << n_1;
    let (pa, pb) = split(&pos[..4], nb_pos);
    let i = pa.len() as i32;
    let mut index = match i {
        0 => (1 << ((n << 2) - 3)) + quant_4p_4n1(pb[0], pb[1], pb[2], pb[3], n_1),
        1 => {
            let tmp = ((3 * n_1 * 2) >> 1) + 1;
            l_shl(quant_1p_n1(pa[0], n_1), tmp as i16) + quant_3p_3n1(pb[0], pb[1], pb[2], n_1)
        }
        2 => {
            let tmp = (n_1 << 1) + 1;
            l_shl(quant_2p_2n1(pa[0], pa[1], n_1), tmp as i16) + quant_2p_2n1(pb[0], pb[1], n_1)
        }
        3 => l_shl(quant_3p_3n1(pa[0], pa[1], pa[2], n_1), n as i16) + quant_1p_n1(pb[0], n_1),
        _ => quant_4p_4n1(pa[0], pa[1], pa[2], pa[3], n_1),
    };
    let tmp = (n << 2) - 2;
    index += l_shl(i & 3, tmp as i16);
    index
}

fn quant_5p_5n(pos: &[i32], n: i32) -> i32 {
    let n_1 = n - 1;
    let nb_pos = 1 << n_1;
    let (pa, pb) = split(&pos[..5], nb_pos);
    let tmp1 = ((5 * n * 2) >> 1) - 1;
    let tmp = (n << 1) + 1;
    match pa.len() {
        0 => {
            l_shl(1, tmp1 as i16)
                + l_shl(quant_3p_3n1(pb[0], pb[1], pb[2], n_1), tmp as i16)
                + quant_2p_2n1(pb[3], pb[4], n)
        }
        1 => {
            l_shl(1, tmp1 as i16)
                + l_shl(quant_3p_3n1(pb[0], pb[1], pb[2], n_1), tmp as i16)
                + quant_2p_2n1(pb[3], pa[0], n)
        }
        2 => {
            l_shl(1, tmp1 as i16)
                + l_shl(quant_3p_3n1(pb[0], pb[1], pb[2], n_1), tmp as i16)
                + quant_2p_2n1(pa[0], pa[1], n)
        }
        3 => l_shl(quant_3p_3n1(pa[0], pa[1], pa[2], n_1), tmp as i16) + quant_2p_2n1(pb[0], pb[1], n),
        4 => l_shl(quant_3p_3n1(pa[0], pa[1], pa[2], n_1), tmp as i16) + quant_2p_2n1(pa[3], pb[0], n),
        _ => l_shl(quant_3p_3n1(pa[0], pa[1], pa[2], n_1), tmp as i16) + quant_2p_2n1(pa[3], pa[4], n),
    }
}

fn quant_6p_6n_2(pos: &[i32], n: i32) -> i32 {
    let n_1 = n - 1;
    let nb_pos = 1 << n_1;
    let (pa, pb) = split(&pos[..6], nb_pos);
    let mut i = pa.len() as i32;
    let mut index = match i {
        0 => (1 << (6 * n - 5)) + (quant_5p_5n(&pb, n_1) << n) + quant_1p_n1(pb[5], n_1),
        1 => (1 << (6 * n - 5)) + (quant_5p_5n(&pb, n_1) << n) + quant_1p_n1(pa[0], n_1),
        2 => (1 << (6 * n - 5)) + (quant_4p_4n(&pb, n_1) << (2 * n_1 + 1)) + quant_2p_2n1(pa[0], pa[1], n_1),
        3 => (quant_3p_3n1(pa[0], pa[1], pa[2], n_1) << (3 * n_1 + 1)) + quant_3p_3n1(pb[0], pb[1], pb[2], n_1),
        4 => {
            i = 2;
            (quant_4p_4n(&pa, n_1) << (2 * n_1 + 1)) + quant_2p_2n1(pb[0], pb[1], n_1)
        }
        5 => {
            i = 1;
            (quant_5p_5n(&pa, n_1) << n) + quant_1p_n1(pb[0], n_1)
        }
        _ => {
            i = 0;
            (quant_5p_5n(&pa, n_1) << n) + quant_1p_n1(pa[5], n_1)
        }
    };
    index += (i & 3) << (6 * n - 4);
    index
}

// ---- shared ----

#[inline(always)]
fn vo_mult(a: i32, b: i32) -> i16 {
    ((a * b) >> 15) as i16
}

#[inline(always)]
fn vo_mult_r(a: i16, b: i16) -> i16 {
    ((a as i32 * b as i32 + 0x4000) >> 15) as i16
}

#[inline(always)]
fn vo_shr_r3(v: i32) -> i16 {
    ((v + 4) >> 3) as i16
}

/// Signs and the combined target dn2; returns k_cn, k_dn already applied in dn2.
fn dn2_sign(dn: &mut [i16], cn: &[i16], k_cn: i16, k_dn: i16, dn2: &mut [i16; 64], sign: &mut [i16; 64], vec: &mut [i16; 64], negate_dn2: bool) {
    for i in 0..L_SUBFR {
        let s = (k_cn as i32 * cn[i] as i32).wrapping_add(k_dn as i32 * dn[i] as i32);
        dn2[i] = (s >> 7) as i16;
    }
    for i in 0..L_SUBFR {
        let val = dn[i];
        let ps = dn2[i];
        if ps >= 0 {
            sign[i] = 32767;
            vec[i] = -32768;
        } else {
            sign[i] = -32768;
            vec[i] = 32767;
            dn[i] = val.wrapping_neg();
            if negate_dn2 {
                dn2[i] = ps.wrapping_neg();
            }
        }
    }
}

/// 12 bits algebraic codebook: 2 tracks x 32 positions, 1 pulse each.
pub(crate) fn acelp_2t64_fx(dn: &mut [i16], cn: &[i16], hh: &[i16], code: &mut [i16], y: &mut [i16]) -> i16 {
    const NB_POS: usize = 32;
    const MSIZE: usize = 1024;
    let alp: i16 = 8192;
    let mut exp = 0i16;
    let mut s = dot_product12(cn, cn, L_SUBFR, &mut exp);
    isqrt_n(&mut s, &mut exp);
    s = l_shl(s, exp.wrapping_add(5));
    let k_cn = vo_round(s);
    let mut s = dot_product12(dn, dn, L_SUBFR, &mut exp);
    isqrt_n(&mut s, &mut exp);
    let k_dn = vo_round(l_shl(s, exp.wrapping_add(8)));
    let k_dn = vo_mult_r(alp, k_dn);
    let mut dn2 = [0i16; 64];
    let mut sign = [0i16; 64];
    let mut vec = [0i16; 64];
    dn2_sign(dn, cn, k_cn, k_dn, &mut dn2, &mut sign, &mut vec, false);

    // h_buf: [0..64] zeros, h = [64..128], [128..192] zeros, h_inv = [192..256]
    let mut h_buf = [0i16; 4 * L_SUBFR];
    const H: usize = L_SUBFR;
    const HI: usize = 3 * L_SUBFR;
    for i in 0..L_SUBFR {
        h_buf[H + i] = hh[i];
        h_buf[HI + i] = (-(hh[i] as i32)) as i16;
    }
    let mut rrixix = [[0i16; NB_POS]; 2];
    let mut cor: i32 = 0x0001_0000;
    for i in 0..NB_POS {
        let a = h_buf[H + 2 * i] as i32;
        cor = cor.wrapping_add((a * a) << 1);
        rrixix[1][NB_POS - 1 - i] = extract_h(cor) >> 1;
        let b = h_buf[H + 2 * i + 1] as i32;
        cor = cor.wrapping_add((b * b) << 1);
        rrixix[0][NB_POS - 1 - i] = extract_h(cor) >> 1;
    }
    let mut rrixiy = [0i16; MSIZE];
    let mut pos: isize = MSIZE as isize - 1;
    let mut pos2: isize = MSIZE as isize - 2;
    let mut ptr_hf = H + 1;
    for k in 0..NB_POS {
        let mut p1 = pos;
        let mut p0 = pos2;
        let mut cor: i32 = 0x8000;
        let mut h1 = H;
        let mut h2 = ptr_hf;
        for _ in k + 1..NB_POS {
            cor = cor.wrapping_add((h_buf[h1] as i32 * h_buf[h2] as i32) << 1);
            h1 += 1;
            h2 += 1;
            rrixiy[p1 as usize] = extract_h(cor);
            cor = cor.wrapping_add((h_buf[h1] as i32 * h_buf[h2] as i32) << 1);
            h1 += 1;
            h2 += 1;
            rrixiy[p0 as usize] = extract_h(cor);
            p1 -= NB_POS as isize + 1;
            p0 -= NB_POS as isize + 1;
        }
        cor = cor.wrapping_add((h_buf[h1] as i32 * h_buf[h2] as i32) << 1);
        rrixiy[p1 as usize] = extract_h(cor);
        pos -= NB_POS as isize;
        pos2 -= 1;
        ptr_hf += 2;
    }
    let mut p0 = 0usize;
    for i in (0..L_SUBFR).step_by(2) {
        let psign = if sign[i] < 0 { &vec } else { &sign };
        for j in (1..L_SUBFR).step_by(2) {
            rrixiy[p0] = vo_mult(rrixiy[p0] as i32, psign[j] as i32);
            p0 += 1;
        }
    }
    let mut psk: i16 = -1;
    let mut alpk: i16 = 1;
    let mut ix = 0usize;
    let mut iy = 1usize;
    let mut p2 = 0usize;
    for (n0, i0) in (0..L_SUBFR).step_by(2).enumerate() {
        let ps1 = dn[i0];
        let alp1 = rrixix[0][n0];
        let mut pos: isize = -1;
        for (n1, i1) in (1..L_SUBFR).step_by(2).enumerate() {
            let ps2 = ps1.wrapping_add(dn[i1]);
            let alp2 = alp1.wrapping_add(rrixix[1][n1].wrapping_add(rrixiy[p2]));
            p2 += 1;
            let sq = vo_mult(ps2 as i32, ps2 as i32);
            let s = ((alpk as i32 * sq as i32) << 1).wrapping_sub((psk as i32 * alp2 as i32) << 1);
            if s > 0 {
                psk = sq;
                alpk = alp2;
                pos = i1 as isize;
            }
        }
        if pos >= 0 {
            ix = i0;
            iy = pos as usize;
        }
    }
    code[..L_SUBFR].fill(0);
    let mut i0 = (ix >> 1) as i32;
    let mut i1 = (iy >> 1) as i32;
    let p0: usize;
    let p1: usize;
    if sign[ix] > 0 {
        code[ix] = 512;
        p0 = H - ix;
    } else {
        code[ix] = -512;
        i0 += NB_POS as i32;
        p0 = HI - ix;
    }
    if sign[iy] > 0 {
        code[iy] = 512;
        p1 = H - iy;
    } else {
        code[iy] = -512;
        i1 += NB_POS as i32;
        p1 = HI - iy;
    }
    for i in 0..L_SUBFR {
        y[i] = vo_shr_r3(h_buf[p0 + i] as i32 + h_buf[p1 + i] as i32);
    }
    ((i0 << 6) + i1) as i16
}

const NB_TRACK: usize = 4;
const NB_POS: usize = 16;
const MSIZE: usize = 256;
const NB_MAX: i16 = 8;
const NPMAXPT: usize = 6;

/// Pulse positions in `h_buf`: h at 64, h_inv at 192 (zeros before each).
const H: usize = 64;
const HI: usize = 192;

#[allow(clippy::too_many_arguments)]
fn cor_h_vec_30(h_buf: &[i16], vec: &[i16; 64], track: usize, sign: &[i16; 64], rrixix: &[[i16; NB_POS]; 4], cor_x: &mut [i16; NB_POS], cor_y: &mut [i16; NB_POS]) {
    let mut pos = track;
    for i in 0..NB_POS {
        let mut l1: i32 = 0;
        let mut l2: i32 = 0;
        for m in 0..(64 - pos) {
            l1 = l1.wrapping_add(h_buf[H + m] as i32 * vec[pos + m] as i32);
        }
        for m in 0..(67 - pos) {
            l2 = l2.wrapping_add(h_buf[H + m] as i32 * vec[pos - 3 + m] as i32);
        }
        l1 = l1.wrapping_shl(2);
        l2 = l2.wrapping_shl(2);
        let corr = vo_round(l1) as i32;
        cor_x[i] = (vo_mult(corr, sign[pos] as i32) as i32 + rrixix[track][i] as i32) as i16;
        let corr = vo_round(l2) as i32;
        cor_y[i] = (vo_mult(corr, sign[pos - 3] as i32) as i32 + rrixix[0][i] as i32) as i16;
        pos += 4;
    }
}

#[allow(clippy::too_many_arguments)]
fn cor_h_vec_012(h_buf: &[i16], vec: &[i16; 64], track: usize, sign: &[i16; 64], rrixix: &[[i16; NB_POS]; 4], cor_x: &mut [i16; NB_POS], cor_y: &mut [i16; NB_POS]) {
    let mut pos = track;
    for i in 0..NB_POS {
        let mut l1: i32 = 0;
        let mut l2: i32 = 0;
        for m in 0..(63 - pos) {
            l1 = l1.wrapping_add(h_buf[H + m] as i32 * vec[pos + m] as i32);
            l2 = l2.wrapping_add(h_buf[H + m] as i32 * vec[pos + 1 + m] as i32);
        }
        l1 = l1.wrapping_add(h_buf[H + 63 - pos] as i32 * vec[63] as i32);
        l1 = l1.wrapping_shl(2);
        l2 = l2.wrapping_shl(2);
        let corr = l1.wrapping_add(0x8000) >> 16;
        cor_x[i] = (vo_mult(corr, sign[pos] as i32) as i32 + rrixix[track][i] as i32) as i16;
        let corr = l2.wrapping_add(0x8000) >> 16;
        cor_y[i] = (vo_mult(corr, sign[pos + 1] as i32) as i32 + rrixix[track + 1][i] as i32) as i16;
        pos += 4;
    }
}

#[allow(clippy::too_many_arguments)]
fn search_ixiy(
    nb_pos_ix: i16,
    track_x: usize,
    track_y: usize,
    ps: &mut i16,
    alp: &mut i16,
    ix: &mut usize,
    iy: &mut usize,
    dn: &[i16],
    dn2: &[i16; 64],
    cor_x: &[i16; NB_POS],
    cor_y: &[i16; NB_POS],
    rrixiy: &[i16; 4 * MSIZE],
) {
    let mut p0 = 0usize;
    let mut p2 = track_x * MSIZE;
    let thres_ix = nb_pos_ix as i32 - NB_MAX as i32;
    let alp0 = l_deposit_h(*alp).wrapping_add(0x8000);
    let mut sqk: i16 = -1;
    let mut alpk: i16 = 1;
    let mut x = track_x;
    while x < L_SUBFR {
        let ps1 = ps.wrapping_add(dn[x]);
        let alp1 = alp0.wrapping_add((cor_x[p0] as i32) << 13);
        p0 += 1;
        if (dn2[x] as i32) < thres_ix {
            let mut pos: isize = -1;
            let mut p1 = 0usize;
            let mut y = track_y;
            while y < L_SUBFR {
                let ps2 = ps1.wrapping_add(dn[y]);
                let mut alp2 = alp1.wrapping_add((cor_y[p1] as i32) << 13);
                p1 += 1;
                alp2 = alp2.wrapping_add((rrixiy[p2] as i32) << 14);
                p2 += 1;
                let alp_16 = extract_h(alp2);
                let sq = vo_mult(ps2 as i32, ps2 as i32);
                let s = ((alpk as i32 * sq as i32) << 1).wrapping_sub((sqk as i32 * alp_16 as i32) << 1);
                if s > 0 {
                    sqk = sq;
                    alpk = alp_16;
                    pos = y as isize;
                }
                y += 4;
            }
            if pos >= 0 {
                *ix = x;
                *iy = pos as usize;
            }
        } else {
            p2 += NB_POS;
        }
        x += 4;
    }
    *ps = ps.wrapping_add(dn[*ix].wrapping_add(dn[*iy]));
    *alp = alpk;
}

/// 20..88 bits algebraic codebook: 4 tracks x 16 positions.
#[allow(clippy::too_many_arguments)]
pub(crate) fn acelp_4t64_fx(
    dn: &mut [i16],
    cn: &[i16],
    hh: &[i16],
    code: &mut [i16],
    y: &mut [i16],
    nbbits: i16,
    ser_size: i16,
    out_index: &mut [i16; 8],
) {
    let mut nbpos = [0i16; 10];
    let (nbiter, alp_init, nb_pulse): (usize, i16, usize) = match nbbits {
        20 => {
            nbpos[..2].copy_from_slice(&[4, 8]);
            (4, 8192, 4)
        }
        36 => {
            nbpos[..3].copy_from_slice(&[4, 8, 8]);
            (4, 4096, 8)
        }
        44 => {
            nbpos[..4].copy_from_slice(&[4, 6, 8, 8]);
            (4, 4096, 10)
        }
        52 => {
            nbpos[..4].copy_from_slice(&[4, 6, 8, 8]);
            (4, 4096, 12)
        }
        64 => {
            nbpos[..6].copy_from_slice(&[4, 4, 6, 6, 8, 8]);
            (3, 3277, 16)
        }
        72 => {
            nbpos[..7].copy_from_slice(&[2, 3, 4, 5, 6, 7, 8]);
            (3, 3072, 18)
        }
        88 => {
            nbpos.copy_from_slice(&[2, 2, 3, 4, 5, 6, 7, 8, 8, 8]);
            (if ser_size > 462 { 1 } else { 2 }, 2048, 24)
        }
        _ => (0, 0, 0),
    };
    let mut codvec = [0usize; 24];
    for (i, c) in codvec.iter_mut().enumerate().take(nb_pulse) {
        *c = i;
    }
    let mut exp = 0i16;
    let mut s = dot_product12(cn, cn, L_SUBFR, &mut exp);
    isqrt_n(&mut s, &mut exp);
    s = l_shl(s, exp.wrapping_add(5));
    let k_cn = extract_h(l_add(s, 0x8000));
    let mut s = dot_product12(dn, dn, L_SUBFR, &mut exp);
    isqrt_n(&mut s, &mut exp);
    let k_dn = (l_shl(s, exp.wrapping_add(8)).wrapping_add(0x8000) >> 16) as i16;
    let k_dn = vo_mult_r(alp_init, k_dn);
    let mut dn2 = [0i16; 64];
    let mut sign = [0i16; 64];
    let mut vec = [0i16; 64];
    dn2_sign(dn, cn, k_cn, k_dn, &mut dn2, &mut sign, &mut vec, true);

    let mut pos: usize = 0;
    let mut pos_max = [0usize; NB_TRACK];
    for i in 0..NB_TRACK {
        for k in 0..NB_MAX {
            let mut ps: i16 = -1;
            let mut j = i;
            while j < L_SUBFR {
                if dn2[j] > ps {
                    ps = dn2[j];
                    pos = j;
                }
                j += 4;
            }
            dn2[pos] = k - NB_MAX;
            if k == 0 {
                pos_max[i] = pos;
            }
        }
    }

    let mut h_buf = [0i16; 4 * L_SUBFR];
    let mut l_tmp: i32 = 0;
    for &v in hh.iter().take(L_SUBFR) {
        l_tmp = l_tmp.wrapping_add((v as i32 * v as i32) << 1);
    }
    let val = extract_h(l_tmp);
    let h_shift = if nb_pulse >= 12 && val > 1024 { 1 } else { 0 };
    for i in 0..L_SUBFR {
        let v = hh[i] >> h_shift;
        h_buf[H + i] = v;
        h_buf[HI + i] = v.wrapping_neg();
    }

    let mut rrixix = [[0i16; NB_POS]; 4];
    let mut cor: i32 = 0x8000;
    let mut ph = H;
    for i in 0..NB_POS {
        for t in [3usize, 2, 1, 0] {
            let a = h_buf[ph] as i32;
            cor = cor.wrapping_add((a * a) << 1);
            ph += 1;
            rrixix[t][NB_POS - 1 - i] = extract_h(cor);
        }
    }

    let mut rrixiy = [0i16; 4 * MSIZE];
    let mut pos: isize = MSIZE as isize - 1;
    let mut ptr_hf = H + 1;
    for k in 0..NB_POS {
        let mut p3 = 2 * MSIZE as isize + pos;
        let mut p2 = MSIZE as isize + pos;
        let mut p1 = pos;
        let mut p0 = 3 * MSIZE as isize + pos - NB_POS as isize;
        let mut cor: i32 = 0x8000;
        let mut h1 = H;
        let mut h2 = ptr_hf;
        for _ in k + 1..NB_POS {
            for p in [&mut p3, &mut p2, &mut p1, &mut p0] {
                cor = cor.wrapping_add((h_buf[h1] as i32 * h_buf[h2] as i32) << 1);
                h1 += 1;
                h2 += 1;
                rrixiy[*p as usize] = extract_h(cor);
            }
            p3 -= NB_POS as isize + 1;
            p2 -= NB_POS as isize + 1;
            p1 -= NB_POS as isize + 1;
            p0 -= NB_POS as isize + 1;
        }
        for p in [p3, p2, p1] {
            cor = cor.wrapping_add((h_buf[h1] as i32 * h_buf[h2] as i32) << 1);
            h1 += 1;
            h2 += 1;
            rrixiy[p as usize] = extract_h(cor);
        }
        pos -= NB_POS as isize;
        ptr_hf += 4;
    }
    let mut pos: isize = MSIZE as isize - 1;
    let mut ptr_hf = H + 3;
    for k in 0..NB_POS {
        let mut p3 = 3 * MSIZE as isize + pos;
        let mut p2 = 2 * MSIZE as isize + pos - 1;
        let mut p1 = MSIZE as isize + pos - 1;
        let mut p0 = pos - 1;
        let mut cor: i32 = 0x8000;
        let mut h1 = H;
        let mut h2 = ptr_hf;
        for _ in k + 1..NB_POS {
            for p in [&mut p3, &mut p2, &mut p1, &mut p0] {
                cor = cor.wrapping_add((h_buf[h1] as i32 * h_buf[h2] as i32) << 1);
                h1 += 1;
                h2 += 1;
                rrixiy[*p as usize] = extract_h(cor);
            }
            p3 -= NB_POS as isize + 1;
            p2 -= NB_POS as isize + 1;
            p1 -= NB_POS as isize + 1;
            p0 -= NB_POS as isize + 1;
        }
        cor = cor.wrapping_add((h_buf[h1] as i32 * h_buf[h2] as i32) << 1);
        rrixiy[p3 as usize] = extract_h(cor);
        pos -= 1;
        ptr_hf += 4;
    }
    let mut p0 = 0usize;
    for k in 0..NB_TRACK {
        let j_temp = (k + 1) & 3;
        let mut i = k;
        while i < L_SUBFR {
            let psign = if sign[i] < 0 { &vec } else { &sign };
            let mut j = j_temp;
            while j < L_SUBFR {
                rrixiy[p0] = vo_mult(rrixiy[p0] as i32, psign[j] as i32);
                p0 += 1;
                j += 4;
            }
            i += 4;
        }
    }

    let mut psk: i16 = -1;
    let mut alpk: i16 = 1;
    let mut ind = [0i16; NPMAXPT * NB_TRACK];
    let mut indp = [0usize; 24];
    let mut ipos = [0usize; 24];
    let mut cor_x = [0i16; NB_POS];
    let mut cor_y = [0i16; NB_POS];
    let mut ix: usize = 0;
    let mut iy: usize = 0;
    for k in 0..nbiter {
        let j_temp = k << 2;
        for i in 0..nb_pulse {
            ipos[i] = TIPOS[j_temp + i] as usize;
        }
        let mut ps: i16;
        let mut alp: i16;
        let start: usize;
        if nbbits == 20 {
            start = 0;
            ps = 0;
            alp = 0;
            vec.fill(0);
        } else if nbbits == 36 || nbbits == 44 {
            start = 2;
            ix = pos_max[ipos[0]];
            iy = pos_max[ipos[1]];
            indp[0] = ix;
            indp[1] = iy;
            ps = dn[ix].wrapping_add(dn[iy]);
            let i = ix >> 2;
            let j = iy >> 2;
            let mut s = (rrixix[ipos[0]][i] as i32) << 13;
            s = s.wrapping_add((rrixix[ipos[1]][j] as i32) << 13);
            let i = (i << 4) + j;
            s = s.wrapping_add((rrixiy[ipos[0] * MSIZE + i] as i32) << 14);
            alp = (s.wrapping_add(0x8000) >> 16) as i16;
            let p0 = if sign[ix] < 0 { HI - ix } else { H - ix };
            let p1 = if sign[iy] < 0 { HI - iy } else { H - iy };
            for i in 0..L_SUBFR {
                vec[i] = h_buf[p0 + i].wrapping_add(h_buf[p1 + i]);
            }
            if nbbits == 44 {
                ipos[8] = 0;
                ipos[9] = 1;
            }
        } else {
            start = 4;
            ix = pos_max[ipos[0]];
            iy = pos_max[ipos[1]];
            let i2 = pos_max[ipos[2]];
            let j3 = pos_max[ipos[3]];
            indp[0] = ix;
            indp[1] = iy;
            indp[2] = i2;
            indp[3] = j3;
            ps = dn[ix].wrapping_add(dn[iy]).wrapping_add(dn[i2]).wrapping_add(dn[j3]);
            let pp = |x: usize| if sign[x] < 0 { HI - x } else { H - x };
            let (p0, p1, p2, p3) = (pp(ix), pp(iy), pp(i2), pp(j3));
            let mut l_tmp: i32 = 0;
            for i in 0..L_SUBFR {
                vec[i] = h_buf[p0 + i].wrapping_add(h_buf[p1 + i]).wrapping_add(h_buf[p2 + i]).wrapping_add(h_buf[p3 + i]);
                l_tmp = l_tmp.wrapping_add((vec[i] as i32 * vec[i] as i32) << 1);
            }
            alp = (((l_tmp >> 3) + 0x8000) >> 16) as i16;
            if nbbits == 72 {
                ipos[16] = 0;
                ipos[17] = 1;
            }
        }
        let mut j = start;
        let mut st = 0usize;
        while j < nb_pulse {
            if ipos[j] == 3 {
                cor_h_vec_30(&h_buf, &vec, ipos[j], &sign, &rrixix, &mut cor_x, &mut cor_y);
            } else {
                cor_h_vec_012(&h_buf, &vec, ipos[j], &sign, &rrixix, &mut cor_x, &mut cor_y);
            }
            search_ixiy(nbpos[st], ipos[j], ipos[j + 1], &mut ps, &mut alp, &mut ix, &mut iy, dn, &dn2, &cor_x, &cor_y, &rrixiy);
            indp[j] = ix;
            indp[j + 1] = iy;
            let p0 = if sign[ix] < 0 { HI - ix } else { H - ix };
            let p1 = if sign[iy] < 0 { HI - iy } else { H - iy };
            for i in 0..L_SUBFR {
                vec[i] = vec[i].wrapping_add(h_buf[p0 + i].wrapping_add(h_buf[p1 + i]));
            }
            j += 2;
            st += 1;
        }
        let ps = vo_mult(ps as i32, ps as i32);
        let s = ((alpk as i32 * ps as i32) << 1).wrapping_sub((psk as i32 * alp as i32) << 1);
        if s > 0 {
            psk = ps;
            alpk = alp;
            codvec[..nb_pulse].copy_from_slice(&indp[..nb_pulse]);
            y[..L_SUBFR].copy_from_slice(&vec);
        }
    }

    ind.fill(-1);
    for i in 0..L_SUBFR {
        code[i] = 0;
        y[i] = vo_shr_r3(y[i] as i32);
    }
    let val = 512 >> h_shift;
    for &i in codvec.iter().take(nb_pulse) {
        let mut index = (i >> 2) as i16;
        let track = i & 3;
        if sign[i] > 0 {
            code[i] = code[i].wrapping_add(val);
        } else {
            code[i] = code[i].wrapping_sub(val);
            index += NB_POS as i16;
        }
        let mut k = track * NPMAXPT;
        while k < ind.len() && ind[k] >= 0 {
            k += 1;
        }
        // When search_ixiy finds nothing (its 32-bit sums wrap on very loud input) pulses
        // pile up on one track and the C writes past ind[]; such pulses are dropped here.
        if k < ind.len() {
            ind[k] = index;
        }
    }
    let indv = |k: usize| ind[k] as i32;
    let indsl = |k: usize, n: usize| -> Vec<i32> { (k..k + n).map(|x| ind[x] as i32).collect() };
    let mut k = 0usize;
    match nbbits {
        20 => {
            for t in 0..NB_TRACK {
                out_index[t] = quant_1p_n1(indv(k), 4) as i16;
                k += NPMAXPT;
            }
        }
        36 => {
            for t in 0..NB_TRACK {
                out_index[t] = quant_2p_2n1(indv(k), indv(k + 1), 4) as i16;
                k += NPMAXPT;
            }
        }
        44 => {
            for t in 0..2 {
                out_index[t] = quant_3p_3n1(indv(k), indv(k + 1), indv(k + 2), 4) as i16;
                k += NPMAXPT;
            }
            for t in 2..NB_TRACK {
                out_index[t] = quant_2p_2n1(indv(k), indv(k + 1), 4) as i16;
                k += NPMAXPT;
            }
        }
        52 => {
            for t in 0..NB_TRACK {
                out_index[t] = quant_3p_3n1(indv(k), indv(k + 1), indv(k + 2), 4) as i16;
                k += NPMAXPT;
            }
        }
        64 => {
            for t in 0..NB_TRACK {
                let l = quant_4p_4n(&indsl(k, 4), 4);
                out_index[t] = ((l >> 14) & 3) as i16;
                out_index[t + NB_TRACK] = (l & 0x3fff) as i16;
                k += NPMAXPT;
            }
        }
        72 => {
            for t in 0..2 {
                let l = quant_5p_5n(&indsl(k, 5), 4);
                out_index[t] = ((l >> 10) & 0x3ff) as i16;
                out_index[t + NB_TRACK] = (l & 0x3ff) as i16;
                k += NPMAXPT;
            }
            for t in 2..NB_TRACK {
                let l = quant_4p_4n(&indsl(k, 4), 4);
                out_index[t] = ((l >> 14) & 3) as i16;
                out_index[t + NB_TRACK] = (l & 0x3fff) as i16;
                k += NPMAXPT;
            }
        }
        88 => {
            for t in 0..NB_TRACK {
                let l = quant_6p_6n_2(&indsl(k, 6), 4);
                out_index[t] = ((l >> 11) & 0x7ff) as i16;
                out_index[t + NB_TRACK] = (l & 0x7ff) as i16;
                k += NPMAXPT;
            }
        }
        _ => {}
    }
}
