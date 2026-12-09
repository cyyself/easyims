//! Algebraic (fixed) codebook search (opencore `cbsearch.cpp`, `c2_9pf.cpp`, `c2_11pf.cpp`,
//! `c3_14pf.cpp`, `c4_17pf.cpp`, `c8_31pf.cpp`, `c1035pf.cpp`, `s10_8pf.cpp`, `cor_h.cpp`,
//! `cor_h_x.cpp`, `cor_h_x2.cpp`, `set_sign.cpp`).
//!
//! The impulse response `h` is always passed as `hv`, 80 samples whose first 40 are zero and
//! whose last 40 are h (the encoder's `hvec`), because the reference reads `h[-k]`.

use crate::nb::basic::*;
use crate::nb::common::*;
use crate::nb::tables::*;

const L_CODE: usize = 40;
const NB_TRACK: usize = 5;
const STEP: usize = 5;
const NB_TRACK_MR102: usize = 4;
const STEP_MR102: usize = 4;
const H0: usize = 40;

type Rr = [[i16; L_CODE]; L_CODE];

fn cor_h_x(h: &[i16], x: &[i16], dn: &mut [i16], sf: i16, o: &mut bool) {
    let mut y32 = [0i32; L_CODE];
    let mut tot: i32 = 5;
    for k in 0..NB_TRACK {
        let mut max: i32 = 0;
        let mut i = k;
        while i < L_CODE {
            let mut s: i32 = 0;
            for j in i..L_CODE {
                s = s.wrapping_add((x[j] as i32 * h[j - i] as i32) << 1);
            }
            y32[i] = s;
            let a = if s < 0 { s.wrapping_neg() } else { s };
            if a > max {
                max = a;
            }
            i += STEP;
        }
        tot = tot.wrapping_add(max >> 1);
    }
    let j = norm_l(tot) - sf;
    for i in 0..L_CODE {
        let s = l_shl(y32[i], j, o);
        dn[i] = (s.wrapping_add(0x8000) >> 16) as i16;
    }
}

fn cor_h_x2(h: &[i16], x: &[i16], dn: &mut [i16], sf: i16, nb_track: usize, step: usize, o: &mut bool) {
    let mut y32 = [0i32; L_CODE];
    let mut tot: i32 = 5;
    for k in 0..nb_track {
        let mut max: i32 = 0;
        let mut i = k;
        while i < L_CODE {
            let mut s: i32 = 0;
            for j in i..L_CODE {
                s = s.wrapping_add(x[j] as i32 * h[j - i] as i32);
            }
            s <<= 1;
            y32[i] = s;
            let a = l_abs(s);
            if a > max {
                max = a;
            }
            i += step;
        }
        tot = tot.wrapping_add(max >> 1);
    }
    let j = norm_l(tot) - sf;
    for i in 0..L_CODE {
        let s = l_shl(y32[i], j, o);
        dn[i] = pv_round(s, o);
    }
}

fn cor_h(h: &[i16], sign: &[i16], rr: &mut Rr) {
    let mut h2 = [0i16; L_CODE];
    let mut s: i32 = 1;
    for &v in &h[..L_CODE] {
        s = s.wrapping_add(v as i32 * v as i32);
    }
    s <<= 1;
    if s & MIN_32 != 0 {
        for i in 0..L_CODE {
            h2[i] = h[i] >> 1;
        }
    } else {
        s >>= 1;
        s = inv_sqrt(s);
        let dec: i32 = if s < 0x00ff_ffff { ((s >> 9) * 32440) >> 15 } else { 32440 };
        let dec = dec as i16 as i32;
        for i in 0..L_CODE {
            h2[i] = ((h[i] as i32 * dec + 0x20) >> 6) as i16;
        }
    }
    let mut s: i32 = 0;
    for k in 0..L_CODE {
        s = s.wrapping_add(h2[k] as i32 * h2[k] as i32);
        rr[L_CODE - 1 - k][L_CODE - 1 - k] = (s.wrapping_add(0x4000) >> 15) as i16;
    }
    for d in 1..L_CODE {
        let mut s: i32 = 0;
        for t in 0..L_CODE - d {
            s = s.wrapping_add(h2[t] as i32 * h2[t + d] as i32);
            let tmp1 = (s.wrapping_add(0x4000) >> 15) as i16;
            let (i, j) = (L_CODE - 1 - d - t, L_CODE - 1 - t);
            let tmp2 = ((sign[j] as i32 * sign[i] as i32) >> 15) as i16;
            let v = ((tmp1 as i32 * tmp2 as i32) >> 15) as i16;
            rr[i][j] = v;
            rr[j][i] = v;
        }
    }
}

fn set_sign(dn: &mut [i16], sign: &mut [i16], dn2: &mut [i16], n: usize) {
    for i in (0..L_CODE).rev() {
        let mut val = dn[i];
        if val >= 0 {
            sign[i] = 32767;
        } else {
            sign[i] = -32767;
            val = negate(val);
            dn[i] = val;
        }
        dn2[i] = val;
    }
    let mut pos = 0;
    for i in 0..NB_TRACK {
        for _ in 0..(8 - n) {
            let mut min = 0x7fff;
            let mut j = i;
            while j < L_CODE {
                if dn2[j] >= 0 && dn2[j] < min {
                    min = dn2[j];
                    pos = j;
                }
                j += STEP;
            }
            dn2[pos] = -1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn set_sign12k2(dn: &mut [i16], cn: &[i16], sign: &mut [i16], pos_max: &mut [usize], nb_track: usize, ipos: &mut [usize], step: usize, o: &mut bool) {
    let mut en = [0i16; L_CODE];
    let mut s: i32 = 256;
    let mut t: i32 = 256;
    for i in 0..L_CODE {
        s = l_mac(s, cn[i], cn[i], o);
        t = t.wrapping_add((dn[i] as i32 * dn[i] as i32) << 1);
    }
    let s = inv_sqrt(s);
    let k_cn = (l_shl(s, 5, o) >> 16) as i16;
    let t = inv_sqrt(t);
    let k_dn = (t >> 11) as i16;
    for i in (0..L_CODE).rev() {
        let l_temp = (k_cn as i32 * cn[i] as i32) << 1;
        let val = dn[i];
        let s = l_mac(l_temp, k_dn, val, o);
        let l_temp = l_shl(s, 10, o);
        let mut cor = pv_round(l_temp, o);
        if cor >= 0 {
            sign[i] = 32767;
        } else {
            sign[i] = -32767;
            cor = negate(cor);
            dn[i] = negate(val);
        }
        en[i] = cor;
    }
    let mut max_of_all: i16 = -1;
    let mut pos = 0;
    for i in 0..nb_track {
        let mut max: i16 = -1;
        let mut j = i;
        while j < L_CODE {
            if en[j] > max {
                max = en[j];
                pos = j;
            }
            j += step;
        }
        pos_max[i] = pos;
        if max > max_of_all {
            max_of_all = max;
            ipos[0] = i;
        }
    }
    let mut pos = ipos[0];
    ipos[nb_track] = pos;
    for i in 1..nb_track {
        pos += 1;
        if pos >= nb_track {
            pos = 0;
        }
        ipos[i] = pos;
        ipos[i + nb_track] = pos;
    }
}

/// `y[i] = round(sum_k h[i - pos_k] * sign_k * 2)`.
fn filtered_code(hv: &[i16], codvec: &[usize], signs: &[i16], y: &mut [i16], o: &mut bool) {
    for i in 0..L_CODE {
        let mut s: i32 = 0;
        for (k, &p) in codvec.iter().enumerate() {
            s = l_mac(s, hv[H0 + i - p], signs[k], o);
        }
        y[i] = pv_round(s, o);
    }
}

#[inline(always)]
fn w(x: i32) -> i32 {
    x
}

/// Two-pulse search shared by the 9 and 11 bit codebooks; `sat` selects add_16 for ps1.
fn search_2_tracks(dn: &[i16], rr: &Rr, ipos0: usize, ipos1: usize, sat: bool, psk: &mut i16, alpk: &mut i16, codvec: &mut [usize], o: &mut bool) {
    let mut i0 = ipos0;
    while i0 < L_CODE {
        let ps0 = dn[i0];
        let alp0 = (rr[i0][i0] as i32) << 14;
        let mut sq: i16 = -1;
        let mut alp: i16 = 1;
        let mut ix = ipos1;
        let mut i1 = ipos1;
        while i1 < L_CODE {
            let ps1 = if sat { add(ps0, dn[i1], o) } else { ps0.wrapping_add(dn[i1]) };
            let mut alp1 = alp0.wrapping_add((rr[i1][i1] as i32) << 14);
            alp1 = alp1.wrapping_add((rr[i0][i1] as i32) << 15);
            let sq1 = ((ps1 as i32 * ps1 as i32) >> 15) as i16;
            let alp_16 = (alp1.wrapping_add(0x8000) >> 16) as i16;
            let s = w((alp as i32 * sq1 as i32) << 1).wrapping_sub((sq as i32 * alp_16 as i32) << 1);
            if s > 0 {
                sq = sq1;
                alp = alp_16;
                ix = i1;
            }
            i1 += STEP;
        }
        let s = w((*alpk as i32 * sq as i32) << 1).wrapping_sub((*psk as i32 * alp as i32) << 1);
        if s > 0 {
            *psk = sq;
            *alpk = alp;
            codvec[0] = i0;
            codvec[1] = ix;
        }
        i0 += STEP;
    }
}

static TRACK_TABLE: [i16; 20] = [0, 1, 0, 1, -1, 0, -1, 1, 0, 1, 0, 1, 0, -1, 1, 0, 1, -1, 0, 1];

/// MR475/MR515: 2 pulses, 9 bits.
#[allow(clippy::too_many_arguments)]
fn code_2i40_9bits(sub_nr: usize, x: &[i16], hv: &mut [i16], t0: i16, pitch_sharp: i16, code: &mut [i16], y: &mut [i16], sign: &mut i16, o: &mut bool) -> i16 {
    let l_temp = (pitch_sharp as i32) << 1;
    let sharp = if l_temp != (l_temp as i16) as i32 {
        *o = true;
        if pitch_sharp > 0 {
            MAX_16
        } else {
            MIN_16
        }
    } else {
        l_temp as i16
    };
    sharpen(&mut hv[H0..], t0, sharp, o);
    let mut dn = [0i16; L_CODE];
    let mut dn2 = [0i16; L_CODE];
    let mut dn_sign = [0i16; L_CODE];
    let mut rr = [[0i16; L_CODE]; L_CODE];
    cor_h_x(&hv[H0..], x, &mut dn, 1, o);
    set_sign(&mut dn, &mut dn_sign, &mut dn2, 8);
    cor_h(&hv[H0..], &dn_sign, &mut rr);
    let mut codvec = [0usize, 1];
    let mut psk: i16 = -1;
    let mut alpk: i16 = 1;
    for track1 in 0..2 {
        let i = (sub_nr << 1) + (track1 << 3);
        let ipos0 = START_POS[i] as usize;
        let ipos1 = START_POS[i + 1] as usize;
        search_2_tracks(&dn, &rr, ipos0, ipos1, false, &mut psk, &mut alpk, &mut codvec, o);
    }
    // build_code
    let pt = &TRACK_TABLE[sub_nr * 5..];
    for c in code.iter_mut().take(L_CODE) {
        *c = 0;
    }
    let mut indx: i16 = 0;
    let mut rsign: i16 = 0;
    let mut signs = [0i16; 2];
    for k in 0..2 {
        let i = codvec[k];
        let j = dn_sign[i];
        let mut index = ((i as i32 * 6554) >> 15) as i16;
        let mut track = i as i16 - 5 * index;
        let first = pt[track as usize];
        if k == 0 {
            track = 0;
            if first != 0 {
                index += 64;
            }
        } else {
            track = 1;
            index <<= 3;
        }
        if j > 0 {
            code[i] = 8191;
            signs[k] = 32767;
            rsign += 1 << track;
        } else {
            code[i] = -8192;
            signs[k] = -32768;
        }
        indx = indx.wrapping_add(index);
    }
    *sign = rsign;
    filtered_code(hv, &codvec, &signs, y, o);
    sharpen(code, t0, sharp, o);
    indx
}

/// `v[i] += mult(v[i - t0], sharp)` for `t0 <= i < 40` (pitch sharpening).
fn sharpen(v: &mut [i16], t0: i16, sharp: i16, o: &mut bool) {
    if (t0 as i32) < L_CODE as i32 {
        let t0 = t0.max(0) as usize;
        for i in t0..L_CODE {
            let t = mult(v[i - t0], sharp, o);
            v[i] = add(v[i], t, o);
        }
    }
}

static START_POS1: [usize; 2] = [1, 3];
static START_POS2: [usize; 4] = [0, 1, 2, 4];

/// MR59: 2 pulses, 11 bits.
#[allow(clippy::too_many_arguments)]
fn code_2i40_11bits(x: &[i16], hv: &mut [i16], t0: i16, pitch_sharp: i16, code: &mut [i16], y: &mut [i16], sign: &mut i16, o: &mut bool) -> i16 {
    let sharp = pitch_sharp << 1;
    sharpen(&mut hv[H0..], t0, sharp, o);
    let mut dn = [0i16; L_CODE];
    let mut dn2 = [0i16; L_CODE];
    let mut dn_sign = [0i16; L_CODE];
    let mut rr = [[0i16; L_CODE]; L_CODE];
    cor_h_x(&hv[H0..], x, &mut dn, 1, o);
    set_sign(&mut dn, &mut dn_sign, &mut dn2, 8);
    cor_h(&hv[H0..], &dn_sign, &mut rr);
    let mut codvec = [0usize, 1];
    let mut psk: i16 = -1;
    let mut alpk: i16 = 1;
    for &p1 in &START_POS1 {
        for &p2 in &START_POS2 {
            search_2_tracks(&dn, &rr, p1, p2, true, &mut psk, &mut alpk, &mut codvec, o);
        }
    }
    for c in code.iter_mut().take(L_CODE) {
        *c = 0;
    }
    let mut indx: i16 = 0;
    let mut rsign: i16 = 0;
    let mut signs = [0i16; 2];
    for k in 0..2 {
        let i = codvec[k];
        let j = dn_sign[i];
        let mut index = ((i as i32 * 6554) >> 15) as i16;
        let temp = ((index << 3) + (index << 1)) >> 1;
        let mut track = i as i16 - temp;
        if track == 0 {
            track = 1;
            index <<= 6;
        } else if track == 1 {
            if k == 0 {
                track = 0;
                index <<= 1;
            } else {
                track = 1;
                index = (index << 6) + 16;
            }
        } else if track == 2 {
            track = 1;
            index = (index << 6) + 32;
        } else if track == 3 {
            track = 0;
            index = (index << 1) + 1;
        } else if track == 4 {
            track = 1;
            index = (index << 6) + 48;
        }
        if j > 0 {
            code[i] = 8191;
            signs[k] = 32767;
            let t = shl(1, track, o);
            rsign = add(rsign, t, o);
        } else {
            code[i] = -8192;
            signs[k] = -32768;
        }
        indx = add(indx, index, o);
    }
    *sign = rsign;
    filtered_code(hv, &codvec, &signs, y, o);
    sharpen(code, t0, sharp, o);
    indx
}

/// One stage of the sequential multi-pulse search: best `i_n` on the track starting at
/// `start`, given the previous pulses. Returns (ix, sq, ps, alp).
#[inline(always)]
fn stage(dn: &[i16], rr: &Rr, start: usize, ps0: i16, alp0: i32, prev: &[usize], sh_diag: u32, sh_cross: u32) -> (usize, i16, i16, i16) {
    let mut sq: i16 = -1;
    let mut alp: i16 = 1;
    let mut ps: i16 = 0;
    let mut ix = start;
    let mut i = start;
    while i < L_CODE {
        let ps1 = ps0.wrapping_add(dn[i]);
        let mut alp1 = alp0.wrapping_add((rr[i][i] as i32) << sh_diag);
        for &p in prev.iter().rev() {
            alp1 = alp1.wrapping_add((rr[p][i] as i32) << sh_cross);
        }
        let sq1 = ((ps1 as i32 * ps1 as i32) >> 15) as i16;
        let alp_16 = (alp1.wrapping_add(0x8000) >> 16) as i16;
        let s = ((alp as i32 * sq1 as i32) << 1).wrapping_sub((sq as i32 * alp_16 as i32) << 1);
        if s > 0 {
            sq = sq1;
            ps = ps1;
            alp = alp_16;
            ix = i;
        }
        i += STEP;
    }
    (ix, sq, ps, alp)
}

/// MR67: 3 pulses, 14 bits.
#[allow(clippy::too_many_arguments)]
fn code_3i40_14bits(x: &[i16], hv: &mut [i16], t0: i16, pitch_sharp: i16, code: &mut [i16], y: &mut [i16], sign: &mut i16, o: &mut bool) -> i16 {
    let sharp = pitch_sharp << 1;
    sharpen(&mut hv[H0..], t0, sharp, o);
    let mut dn = [0i16; L_CODE];
    let mut dn2 = [0i16; L_CODE];
    let mut dn_sign = [0i16; L_CODE];
    let mut rr = [[0i16; L_CODE]; L_CODE];
    cor_h_x(&hv[H0..], x, &mut dn, 1, o);
    set_sign(&mut dn, &mut dn_sign, &mut dn2, 6);
    cor_h(&hv[H0..], &dn_sign, &mut rr);
    // search_3i40
    let mut codvec = [0usize, 1, 2];
    let mut psk: i16 = -1;
    let mut alpk: i16 = 1;
    let mut track1 = 1;
    while track1 < 4 {
        let mut track2 = 2;
        while track2 < 5 {
            let mut ipos = [0usize, track1, track2];
            for _ in 0..3 {
                let mut i0 = ipos[0];
                while i0 < L_CODE {
                    if dn2[i0] >= 0 {
                        let ps0 = dn[i0];
                        let alp0 = (rr[i0][i0] as i32) << 14;
                        let (i1, _sq, ps, alp) = stage(&dn, &rr, ipos[1], ps0, alp0, &[i0], 14, 15);
                        let alp0 = (alp as i32) << 14;
                        let (i2, sq, _ps, alp) = stage(&dn, &rr, ipos[2], ps, alp0, &[i0, i1], 12, 13);
                        let s = l_mult(alpk, sq, o);
                        let s = l_msu(s, psk, alp, o);
                        if s > 0 {
                            psk = sq;
                            alpk = alp;
                            codvec = [i0, i1, i2];
                        }
                    }
                    i0 += STEP;
                }
                let pos = ipos[2];
                ipos[2] = ipos[1];
                ipos[1] = ipos[0];
                ipos[0] = pos;
            }
            track2 += 2;
        }
        track1 += 2;
    }
    // build_code
    for c in code.iter_mut().take(L_CODE) {
        *c = 0;
    }
    let mut indx: i16 = 0;
    let mut rsign: i16 = 0;
    let mut signs = [0i16; 3];
    for k in 0..3 {
        let i = codvec[k];
        let j = dn_sign[i];
        let mut index = ((i as i32 * 6554) >> 15) as i16;
        let mut track = i as i16 - index * 5;
        if track == 1 {
            index <<= 4;
        } else if track == 2 {
            index <<= 8;
        } else if track == 3 {
            track = 1;
            index = (index << 4) + 8;
        } else if track == 4 {
            track = 2;
            index = (index << 8) + 128;
        }
        if j > 0 {
            code[i] = 8191;
            signs[k] = 32767;
            rsign = rsign.wrapping_add(1 << track);
        } else {
            code[i] = -8192;
            signs[k] = -32768;
        }
        indx = indx.wrapping_add(index);
    }
    *sign = rsign;
    filtered_code(hv, &codvec, &signs, y, o);
    sharpen(code, t0, sharp, o);
    indx
}

/// MR74/MR795: 4 pulses, 17 bits.
#[allow(clippy::too_many_arguments)]
fn code_4i40_17bits(x: &[i16], hv: &mut [i16], t0: i16, pitch_sharp: i16, code: &mut [i16], y: &mut [i16], sign: &mut i16, o: &mut bool) -> i16 {
    let sharp = pitch_sharp << 1;
    sharpen(&mut hv[H0..], t0, sharp, o);
    let mut dn = [0i16; L_CODE];
    let mut dn2 = [0i16; L_CODE];
    let mut dn_sign = [0i16; L_CODE];
    let mut rr = [[0i16; L_CODE]; L_CODE];
    cor_h_x(&hv[H0..], x, &mut dn, 1, o);
    set_sign(&mut dn, &mut dn_sign, &mut dn2, 4);
    cor_h(&hv[H0..], &dn_sign, &mut rr);
    // search_4i40
    let mut codvec = [0usize, 1, 2, 3];
    let mut psk: i16 = -1;
    let mut alpk: i16 = 1;
    for track in 3..5 {
        let mut ipos = [0usize, 1, 2, track];
        for _ in 0..4 {
            let mut i0 = ipos[0];
            while i0 < L_CODE {
                if dn2[i0] >= 0 {
                    let ps0 = dn[i0];
                    let alp0 = (rr[i0][i0] as i32) << 14;
                    let (i1, _, ps, alp) = stage(&dn, &rr, ipos[1], ps0, alp0, &[i0], 14, 15);
                    let alp0 = (alp as i32) << 14;
                    let (i2, _, ps, alp) = stage(&dn, &rr, ipos[2], ps, alp0, &[i0, i1], 12, 13);
                    let alp0 = (alp as i32) << 16;
                    let (ix, sq, _, alp) = stage(&dn, &rr, ipos[3], ps, alp0, &[i0, i1, i2], 12, 13);
                    let s = ((alpk as i32 * sq as i32) << 1).wrapping_sub((psk as i32 * alp as i32) << 1);
                    if s > 0 {
                        psk = sq;
                        alpk = alp;
                        codvec = [i0, i1, i2, ix];
                    }
                }
                i0 += STEP;
            }
            let pos = ipos[3];
            ipos[3] = ipos[2];
            ipos[2] = ipos[1];
            ipos[1] = ipos[0];
            ipos[0] = pos;
        }
    }
    // build_code
    for c in code.iter_mut().take(L_CODE) {
        *c = 0;
    }
    let mut indx: i16 = 0;
    let mut rsign: i16 = 0;
    let mut signs = [0i16; 4];
    for k in 0..4 {
        let i = codvec[k];
        let j = dn_sign[i];
        let index = ((i as i32 * 6554) >> 15) as i16;
        let mut track = i as i16 - index * 5;
        let mut index = GRAY[index as usize];
        if track == 1 {
            index <<= 3;
        } else if track == 2 {
            index <<= 6;
        } else if track == 3 {
            index <<= 10;
        } else if track == 4 {
            track = 3;
            index = (index << 10) + 512;
        }
        if j > 0 {
            code[i] = 8191;
            signs[k] = 32767;
            rsign = rsign.wrapping_add(1 << track);
        } else {
            code[i] = -8192;
            signs[k] = -32768;
        }
        indx = indx.wrapping_add(index);
    }
    *sign = rsign;
    filtered_code(hv, &codvec, &signs, y, o);
    sharpen(code, t0, sharp, o);
    indx
}

/// Search for 10 (MR122) or 8 (MR102) pulses, two per track.
#[allow(clippy::too_many_arguments)]
fn search_10and8i40(nb_pulse: usize, step: usize, nb_tracks: usize, dn: &[i16], rr: &Rr, ipos: &mut [usize], pos_max: &[usize], codvec: &mut [usize]) {
    let gsmefr = nb_pulse == 10;
    let i0 = pos_max[ipos[0]];
    let mut index = [0usize; 10];
    index[0] = i0;
    let mut psk: i16 = -1;
    let mut alpk: i16 = 1;
    for (i, c) in codvec.iter_mut().enumerate().take(nb_pulse) {
        *c = i;
    }
    let mut temp1 = [0i16; 2 * L_CODE];
    for _ in 1..nb_tracks {
        let i1 = pos_max[ipos[1]];
        index[1] = i1;
        let ps0 = (dn[i0] as i32 + dn[i1] as i32) as i16;
        let mut alp0 = (rr[i0][i0] as i32) << 12;
        alp0 = alp0.wrapping_add((rr[i1][i1] as i32) << 12);
        alp0 = alp0.wrapping_add((rr[i0][i1] as i32) << 13);
        alp0 = alp0.wrapping_add(0x8000);

        // pulses 2 and 3
        let mut n = 0;
        let mut i3 = ipos[3];
        while i3 < L_CODE {
            let r = &rr[i3];
            let mut s = (r[i3] as i32) >> 1;
            s += r[i0] as i32;
            s += r[i1] as i32;
            temp1[n] = ps0.wrapping_add(dn[i3]);
            temp1[n + 1] = ((s + 2) >> 2) as i16;
            n += 2;
            i3 += step;
        }
        let mut sq: i16 = -1;
        let mut alp: i16 = 1;
        let mut ps: i16 = 0;
        let mut ia = ipos[2];
        let mut ib = ipos[3];
        let s = alp0 >> 12;
        let mut j = ipos[2];
        while j < L_CODE {
            let r = &rr[j];
            let mut alp1 = (s + r[j] as i32) >> 1;
            alp1 += r[i0] as i32;
            alp1 += r[i1] as i32;
            let ps1 = dn[j];
            let mut n = 0;
            let mut i3 = ipos[3];
            while i3 < L_CODE {
                let ps2 = ps1.wrapping_add(temp1[n]);
                let sq2 = ((ps2 as i32 * ps2 as i32) >> 15) as i16;
                let mut alp2 = (alp1 + r[i3] as i32) >> 2;
                alp2 = (alp2 + temp1[n + 1] as i32) >> 1;
                if (sq2 as i32 * alp as i32) > (sq as i32).wrapping_mul(alp2) {
                    sq = sq2;
                    ps = ps2;
                    alp = alp2 as i16;
                    ia = j;
                    ib = i3;
                }
                n += 2;
                i3 += step;
            }
            j += step;
        }
        let (i2, i3) = (ia, ib);
        index[2] = ia;
        index[3] = ib;

        // pulses 4 and 5
        let alp0 = ((alp as i32) << 15).wrapping_add(0x8000);
        let mut n = 0;
        let mut i5 = ipos[5];
        while i5 < L_CODE {
            let r = &rr[i5];
            let mut s = (r[i5] as i32) >> 1;
            s += r[i0] as i32;
            s += r[i1] as i32;
            s += r[i2] as i32;
            s += r[i3] as i32;
            temp1[n] = ps.wrapping_add(dn[i5]);
            temp1[n + 1] = ((s + 2) >> 2) as i16;
            n += 2;
            i5 += step;
        }
        sq = -1;
        alp = 1;
        ps = 0;
        ia = ipos[4];
        ib = ipos[5];
        let mut j = ipos[4];
        while j < L_CODE {
            let r = &rr[j];
            let mut alp1 = alp0.wrapping_add((r[j] as i32) << 11);
            alp1 = alp1.wrapping_add((r[i0] as i32) << 12);
            alp1 = alp1.wrapping_add((r[i1] as i32) << 12);
            alp1 = alp1.wrapping_add((r[i2] as i32) << 12);
            alp1 = alp1.wrapping_add((r[i3] as i32) << 12);
            let ps1 = dn[j];
            let mut n = 0;
            let mut i5 = ipos[5];
            while i5 < L_CODE {
                let ps2 = ps1.wrapping_add(temp1[n]);
                let alp2 = alp1.wrapping_add((r[i5] as i32) << 12);
                let alp_16 = (alp2.wrapping_add((temp1[n + 1] as i32) << 14) >> 16) as i16;
                let sq2 = ((ps2 as i32 * ps2 as i32) >> 15) as i16;
                if (sq2 as i32 * alp as i32) > (sq as i32 * alp_16 as i32) {
                    sq = sq2;
                    ps = ps2;
                    alp = alp_16;
                    ia = j;
                    ib = i5;
                }
                n += 2;
                i5 += step;
            }
            j += step;
        }
        let (i4, i5) = (ia, ib);
        index[4] = ia;
        index[5] = ib;

        // pulses 6 and 7
        let alp0 = ((alp as i32) << 15).wrapping_add(0x8000);
        let mut n = 0;
        let mut i7 = ipos[7];
        while i7 < L_CODE {
            let mut s = (rr[i7][i7] as i32) >> 1;
            for &p in &[i0, i1, i2, i3, i4, i5] {
                s += rr[p][i7] as i32;
            }
            temp1[n] = ps.wrapping_add(dn[i7]);
            temp1[n + 1] = ((s + 4) >> 3) as i16;
            n += 2;
            i7 += step;
        }
        sq = -1;
        alp = 1;
        ps = 0;
        ia = ipos[6];
        ib = ipos[7];
        let mut j = ipos[6];
        while j < L_CODE {
            let r = &rr[j];
            let mut alp1 = alp0.wrapping_add((r[j] as i32) << 10);
            for &p in &[i0, i1, i2, i3, i4, i5] {
                alp1 = alp1.wrapping_add((r[p] as i32) << 11);
            }
            let ps1 = dn[j];
            let mut n = 0;
            let mut i7 = ipos[7];
            while i7 < L_CODE {
                let ps2 = ps1.wrapping_add(temp1[n]);
                let alp2 = alp1.wrapping_add((r[i7] as i32) << 11);
                let alp_16 = (alp2.wrapping_add((temp1[n + 1] as i32) << 14) >> 16) as i16;
                let sq2 = ((ps2 as i32 * ps2 as i32) >> 15) as i16;
                if (sq2 as i32 * alp as i32) > (sq as i32 * alp_16 as i32) {
                    sq = sq2;
                    ps = ps2;
                    alp = alp_16;
                    ia = j;
                    ib = i7;
                }
                n += 2;
                i7 += step;
            }
            j += step;
        }
        let (i6, i7) = (ia, ib);
        index[6] = ia;
        index[7] = ib;

        if gsmefr {
            let alp0 = ((alp as i32) << 15).wrapping_add(0x8000);
            let mut n = 0;
            let mut i9 = ipos[9];
            while i9 < L_CODE {
                let mut s = (rr[i9][i9] as i32) >> 1;
                for &p in &[i0, i1, i2, i3, i4, i5, i6, i7] {
                    s += rr[p][i9] as i32;
                }
                temp1[n] = ps.wrapping_add(dn[i9]);
                temp1[n + 1] = ((s + 4) >> 3) as i16;
                n += 2;
                i9 += step;
            }
            sq = -1;
            alp = 1;
            ia = ipos[8];
            ib = ipos[9];
            let mut j = ipos[8];
            while j < L_CODE {
                let r = &rr[j];
                let mut alp1 = alp0.wrapping_add((r[j] as i32) << 9);
                for &p in &[i0, i1, i2, i3, i4, i5, i6, i7] {
                    alp1 = alp1.wrapping_add((rr[p][j] as i32) << 10);
                }
                let ps1 = dn[j];
                let mut n = 0;
                let mut i9 = ipos[9];
                while i9 < L_CODE {
                    let ps2 = ps1.wrapping_add(temp1[n]);
                    let sq2 = ((ps2 as i32 * ps2 as i32) >> 15) as i16;
                    let alp2 = alp1.wrapping_add((r[i9] as i32) << 10);
                    let alp_16 = (alp2.wrapping_add((temp1[n + 1] as i32) << 13) >> 16) as i16;
                    if (sq2 as i32 * alp as i32) > (sq as i32 * alp_16 as i32) {
                        sq = sq2;
                        alp = alp_16;
                        ia = j;
                        ib = i9;
                    }
                    n += 2;
                    i9 += step;
                }
                j += step;
            }
            index[8] = ia;
            index[9] = ib;
        }
        if (alpk as i32 * sq as i32) > (psk as i32 * alp as i32) {
            psk = sq;
            alpk = alp;
            let n = if gsmefr { 2 * NB_TRACK } else { 2 * NB_TRACK_MR102 };
            codvec[..n].copy_from_slice(&index[..n]);
        }
        let pos = ipos[1];
        for k in 2..nb_pulse {
            ipos[k - 1] = ipos[k];
        }
        ipos[nb_pulse - 1] = pos;
    }
}

/// MR102: 8 pulses, 31 bits; writes 7 parameters.
fn code_8i40_31bits(x: &[i16], cn: &[i16], hv: &[i16], cod: &mut [i16], y: &mut [i16], indx: &mut [i16], o: &mut bool) {
    const NB_PULSE: usize = 8;
    let mut ipos = [0usize; NB_PULSE];
    let mut pos_max = [0usize; NB_TRACK_MR102];
    let mut codvec = [0usize; NB_PULSE];
    let mut dn = [0i16; L_CODE];
    let mut sign = [0i16; L_CODE];
    let mut rr = [[0i16; L_CODE]; L_CODE];
    cor_h_x2(&hv[H0..], x, &mut dn, 2, NB_TRACK_MR102, STEP_MR102, o);
    set_sign12k2(&mut dn, cn, &mut sign, &mut pos_max, NB_TRACK_MR102, &mut ipos, STEP_MR102, o);
    cor_h(&hv[H0..], &sign, &mut rr);
    search_10and8i40(NB_PULSE, STEP_MR102, NB_TRACK_MR102, &dn, &rr, &mut ipos, &pos_max, &mut codvec);
    // build_code
    for c in cod.iter_mut().take(L_CODE) {
        *c = 0;
    }
    let mut sign_indx = [-1i16; NB_TRACK_MR102];
    let mut pos_indx = [-1i16; NB_PULSE];
    let mut signs = [0i16; NB_PULSE];
    for k in 0..NB_PULSE {
        let i = codvec[k];
        let j = sign[i];
        let pos_index = (i >> 2) as i16;
        let track = i & 3;
        let sign_index: i16;
        if j > 0 {
            cod[i] = (cod[i] as i32 + 8191) as i16;
            signs[k] = 32767;
            sign_index = 0;
        } else {
            cod[i] = (cod[i] as i32 - 8191) as i16;
            signs[k] = -32768;
            sign_index = 1;
        }
        if pos_indx[track] < 0 {
            pos_indx[track] = pos_index;
            sign_indx[track] = sign_index;
        } else if ((sign_index ^ sign_indx[track]) & 1) == 0 {
            if pos_indx[track] <= pos_index {
                pos_indx[track + NB_TRACK_MR102] = pos_index;
            } else {
                pos_indx[track + NB_TRACK_MR102] = pos_indx[track];
                pos_indx[track] = pos_index;
                sign_indx[track] = sign_index;
            }
        } else if pos_indx[track] <= pos_index {
            pos_indx[track + NB_TRACK_MR102] = pos_indx[track];
            pos_indx[track] = pos_index;
            sign_indx[track] = sign_index;
        } else {
            pos_indx[track + NB_TRACK_MR102] = pos_index;
        }
    }
    filtered_code(hv, &codvec, &signs, y, o);
    // compress_code
    indx[..NB_TRACK_MR102].copy_from_slice(&sign_indx);
    indx[NB_TRACK_MR102] = compress10(pos_indx[0], pos_indx[4], pos_indx[1]);
    indx[NB_TRACK_MR102 + 1] = compress10(pos_indx[2], pos_indx[6], pos_indx[5]);
    let mut ib = (pos_indx[7] >> 1) & 1;
    let mut ia = pos_indx[3] >> 1;
    if ib == 1 {
        ia = 4 - ia;
    }
    ib = pos_indx[7] >> 1;
    ib = ((ib as i32 * 5) as i16).wrapping_add(ia);
    ib = (ib << 5).wrapping_add(12);
    let mut ic = ((ib as i32 * 1311) >> 15) as i16;
    ic <<= 2;
    let ia = pos_indx[3] & 1;
    let ib = ((pos_indx[7] & 1) << 1).wrapping_add(ic).wrapping_add(ia);
    indx[NB_TRACK_MR102 + 2] = ib;
}

fn compress10(a: i16, b: i16, c: i16) -> i16 {
    let ia = a >> 1;
    let ib = ((b >> 1) as i32 * 5) as i16;
    let ic = ((c >> 1) as i32 * 25) as i16;
    let indx = (ib.wrapping_add(ic).wrapping_add(ia)) << 3;
    let ia = a & 1;
    let ib = (b & 1) << 1;
    let ic = (c & 1) << 2;
    indx.wrapping_add(ib + ic + ia)
}

/// MR122: 10 pulses, 35 bits; writes 10 parameters.
fn code_10i40_35bits(x: &[i16], cn: &[i16], hv: &[i16], cod: &mut [i16], y: &mut [i16], indx: &mut [i16], o: &mut bool) {
    const NB_PULSE: usize = 10;
    let mut ipos = [0usize; NB_PULSE];
    let mut pos_max = [0usize; NB_TRACK];
    let mut codvec = [0usize; NB_PULSE];
    let mut dn = [0i16; L_CODE];
    let mut sign = [0i16; L_CODE];
    let mut rr = [[0i16; L_CODE]; L_CODE];
    cor_h_x(&hv[H0..], x, &mut dn, 2, o);
    set_sign12k2(&mut dn, cn, &mut sign, &mut pos_max, NB_TRACK, &mut ipos, STEP, o);
    cor_h(&hv[H0..], &sign, &mut rr);
    search_10and8i40(NB_PULSE, STEP, NB_TRACK, &dn, &rr, &mut ipos, &pos_max, &mut codvec);
    // build_code
    for c in cod.iter_mut().take(L_CODE) {
        *c = 0;
    }
    for v in indx.iter_mut().take(NB_TRACK) {
        *v = -1;
    }
    let mut signs = [0i32; NB_PULSE];
    for k in 0..NB_PULSE {
        let i = codvec[k];
        let mut index = ((i as i32 * 6554) >> 15) as i16;
        let track = (i as i16 - (index + (index << 2))) as usize;
        if sign[i] > 0 {
            cod[i] = cod[i].wrapping_add(4096);
            signs[k] = 8192;
        } else {
            cod[i] = cod[i].wrapping_sub(4096);
            signs[k] = -8192;
            index += 8;
        }
        let temp = indx[track];
        if temp < 0 {
            indx[track] = index;
        } else if ((index ^ temp) & 8) == 0 {
            if temp <= index {
                indx[track + 5] = index;
            } else {
                indx[track + 5] = temp;
                indx[track] = index;
            }
        } else if (temp & 7) <= (index & 7) {
            indx[track + 5] = temp;
            indx[track] = index;
        } else {
            indx[track + 5] = index;
        }
    }
    for i in 0..L_CODE {
        let mut s: i32 = 0;
        for k in 0..NB_PULSE {
            s += (hv[H0 + i - codvec[k]] as i32 * signs[k]) >> 7;
        }
        y[i] = ((s + 0x80) >> 8) as i16;
    }
    for (i, v) in indx.iter_mut().enumerate().take(10) {
        let tmp = *v;
        *v = if i < 5 { (tmp & 0x8) | GRAY[(tmp & 0x7) as usize] } else { GRAY[(tmp & 0x7) as usize] };
    }
}

/// Fixed codebook search of one subframe; writes its parameters at `prm[*anap..]`.
/// `hv` is the encoder's `hvec` (h at offset 40), modified by pitch sharpening as in C.
#[allow(clippy::too_many_arguments)]
pub fn cbsearch(
    x: &[i16],
    hv: &mut [i16],
    t0: i16,
    pitch_sharp: i16,
    gain_pit: i16,
    res2: &[i16],
    code: &mut [i16],
    y: &mut [i16],
    prm: &mut [i16],
    anap: &mut usize,
    mode: Mode,
    sub_nr: usize,
    o: &mut bool,
) {
    let mut index: i16 = 0;
    if mode == MR475 || mode == MR515 {
        prm[*anap] = code_2i40_9bits(sub_nr, x, hv, t0, pitch_sharp, code, y, &mut index, o);
        prm[*anap + 1] = index;
        *anap += 2;
    } else if mode == MR59 {
        prm[*anap] = code_2i40_11bits(x, hv, t0, pitch_sharp, code, y, &mut index, o);
        prm[*anap + 1] = index;
        *anap += 2;
    } else if mode == MR67 {
        prm[*anap] = code_3i40_14bits(x, hv, t0, pitch_sharp, code, y, &mut index, o);
        prm[*anap + 1] = index;
        *anap += 2;
    } else if mode == MR74 || mode == MR795 {
        prm[*anap] = code_4i40_17bits(x, hv, t0, pitch_sharp, code, y, &mut index, o);
        prm[*anap + 1] = index;
        *anap += 2;
    } else if mode == MR102 {
        let sharp = shl(pitch_sharp, 1, o);
        let t0u = t0.max(0) as usize;
        for i in t0u..L_SUBFR {
            let t = mult(hv[H0 + i - t0u], sharp, o);
            hv[H0 + i] = add(hv[H0 + i], t, o);
        }
        code_8i40_31bits(x, res2, hv, code, y, &mut prm[*anap..], o);
        *anap += 7;
        for i in t0u..L_SUBFR {
            let t = mult(code[i - t0u], sharp, o);
            code[i] = add(code[i], t, o);
        }
    } else {
        let sharp = shl(gain_pit, 1, o);
        let t0u = t0.max(0) as usize;
        for i in t0u..L_SUBFR {
            let t = ((hv[H0 + i - t0u] as i32 * sharp as i32) >> 15) as i16;
            hv[H0 + i] = add(hv[H0 + i], t, o);
        }
        code_10i40_35bits(x, res2, hv, code, y, &mut prm[*anap..], o);
        *anap += 10;
        for i in t0u..L_SUBFR {
            let t = mult(code[i - t0u], sharp, o);
            code[i] = add(code[i], t, o);
        }
    }
}
