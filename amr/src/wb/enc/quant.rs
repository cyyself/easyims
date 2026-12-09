//! ISF quantization: qpisf_2s.c (encoder side), qisf_ns.c.

use super::basic::*;
use super::tables::*;
use super::M;

const MU: i32 = 10923;
const ISF_GAP: i16 = 128;

#[inline(always)]
fn vo_mult(a: i32, b: i32) -> i16 {
    ((a * b) >> 15) as i16
}

pub(crate) fn reorder_isf(isf: &mut [i16], min_dist: i16, n: usize) {
    let mut isf_min = min_dist;
    for v in isf.iter_mut().take(n - 1) {
        if *v < isf_min {
            *v = isf_min;
        }
        isf_min = v.wrapping_add(min_dist);
    }
}

fn sub_vq(x: &mut [i16], dico: &[i16], dim: usize, dico_size: usize, distance: &mut i32) -> i16 {
    let mut dist_min = MAX_32;
    let mut index = 0usize;
    for i in 0..dico_size {
        let mut dist: i32 = 0;
        for j in 0..dim {
            let t = x[j].wrapping_sub(dico[i * dim + j]) as i32;
            dist = dist.wrapping_add((t * t) << 1);
        }
        if dist < dist_min {
            dist_min = dist;
            index = i;
        }
    }
    *distance = dist_min;
    x[..dim].copy_from_slice(&dico[index * dim..index * dim + dim]);
    index as i16
}

fn vq_stage1(x: &[i16], dico: &[i16], dim: usize, dico_size: usize, index: &mut [i16; 4], surv: usize) {
    let mut dist_min = [MAX_32; 4];
    *index = [0, 1, 2, 3];
    for i in 0..dico_size {
        let mut dist: i32 = 0;
        for j in 0..dim {
            let t = x[j].wrapping_sub(dico[i * dim + j]) as i32;
            dist = dist.wrapping_add((t * t) << 1);
        }
        for k in 0..surv {
            if dist < dist_min[k] {
                for l in (k + 1..surv).rev() {
                    dist_min[l] = dist_min[l - 1];
                    index[l] = index[l - 1];
                }
                dist_min[k] = dist;
                index[k] = i as i16;
                break;
            }
        }
    }
}

fn prepare(isf1: &[i16], past_isfq: &[i16; M]) -> [i16; M] {
    let mut isf = [0i16; M];
    for i in 0..M {
        isf[i] = isf1[i].wrapping_sub(MEAN_ISF[i]);
        isf[i] = isf[i].wrapping_sub(vo_mult(MU, past_isfq[i] as i32));
    }
    isf
}

fn finish(isf_q: &mut [i16], past_isfq: &mut [i16; M]) {
    for i in 0..M {
        let tmp = isf_q[i];
        isf_q[i] = tmp.wrapping_add(MEAN_ISF[i]);
        isf_q[i] = isf_q[i].wrapping_add(vo_mult(MU, past_isfq[i] as i32));
        past_isfq[i] = tmp;
    }
    reorder_isf(isf_q, ISF_GAP, M);
}

/// 46 bits ISF quantizer; `isf` in, quantized in place.
pub(crate) fn qpisf_2s_46b(isf_io: &mut [i16; M], past_isfq: &mut [i16; M], indice: &mut [i16; 8], nb_surv: usize) {
    let isf = prepare(isf_io, past_isfq);
    let mut surv1 = [0i16; 4];
    let mut st2 = [0i16; M];
    let mut tmp_ind = [0i16; 5];
    let mut min_err = 0i32;
    vq_stage1(&isf[0..], &DICO1_ISF, 9, 256, &mut surv1, nb_surv);
    let mut distance = MAX_32;
    for k in 0..nb_surv {
        let s = surv1[k] as usize;
        for i in 0..9 {
            st2[i] = isf[i].wrapping_sub(DICO1_ISF[i + s * 9]);
        }
        tmp_ind[0] = sub_vq(&mut st2[0..], &DICO21_ISF, 3, 64, &mut min_err);
        let mut temp = min_err;
        tmp_ind[1] = sub_vq(&mut st2[3..], &DICO22_ISF, 3, 128, &mut min_err);
        temp = temp.wrapping_add(min_err);
        tmp_ind[2] = sub_vq(&mut st2[6..], &DICO23_ISF, 3, 128, &mut min_err);
        temp = temp.wrapping_add(min_err);
        if temp < distance {
            distance = temp;
            indice[0] = surv1[k];
            indice[2..5].copy_from_slice(&tmp_ind[..3]);
        }
    }
    vq_stage1(&isf[9..], &DICO2_ISF, 7, 256, &mut surv1, nb_surv);
    distance = MAX_32;
    for k in 0..nb_surv {
        let s = surv1[k] as usize;
        for i in 0..7 {
            st2[i] = isf[9 + i].wrapping_sub(DICO2_ISF[i + s * 7]);
        }
        tmp_ind[0] = sub_vq(&mut st2[0..], &DICO24_ISF, 3, 32, &mut min_err);
        let mut temp = min_err;
        tmp_ind[1] = sub_vq(&mut st2[3..], &DICO25_ISF, 4, 32, &mut min_err);
        temp = temp.wrapping_add(min_err);
        if temp < distance {
            distance = temp;
            indice[1] = surv1[k];
            indice[5..7].copy_from_slice(&tmp_ind[..2]);
        }
    }
    // Dpisf_2s_46b, bfi = 0
    let q = isf_io;
    let ix = |k: usize| indice[k] as usize;
    for i in 0..9 {
        q[i] = DICO1_ISF[ix(0) * 9 + i];
    }
    for i in 0..7 {
        q[i + 9] = DICO2_ISF[ix(1) * 7 + i];
    }
    for i in 0..3 {
        q[i] = q[i].wrapping_add(DICO21_ISF[ix(2) * 3 + i]);
        q[i + 3] = q[i + 3].wrapping_add(DICO22_ISF[ix(3) * 3 + i]);
        q[i + 6] = q[i + 6].wrapping_add(DICO23_ISF[ix(4) * 3 + i]);
        q[i + 9] = q[i + 9].wrapping_add(DICO24_ISF[ix(5) * 3 + i]);
    }
    for i in 0..4 {
        q[i + 12] = q[i + 12].wrapping_add(DICO25_ISF[ix(6) * 4 + i]);
    }
    finish(q, past_isfq);
}

/// 36 bits ISF quantizer; `isf` in, quantized in place.
pub(crate) fn qpisf_2s_36b(isf_io: &mut [i16; M], past_isfq: &mut [i16; M], indice: &mut [i16; 8], nb_surv: usize) {
    let isf = prepare(isf_io, past_isfq);
    let mut surv1 = [0i16; 4];
    let mut st2 = [0i16; M];
    let mut tmp_ind = [0i16; 5];
    let mut min_err = 0i32;
    vq_stage1(&isf[0..], &DICO1_ISF, 9, 256, &mut surv1, nb_surv);
    let mut distance = MAX_32;
    for k in 0..nb_surv {
        let s = surv1[k] as usize;
        for i in 0..9 {
            st2[i] = isf[i].wrapping_sub(DICO1_ISF[i + s * 9]);
        }
        tmp_ind[0] = sub_vq(&mut st2[0..], &DICO21_ISF_36B, 5, 128, &mut min_err);
        let mut temp = min_err;
        tmp_ind[1] = sub_vq(&mut st2[5..], &DICO22_ISF_36B, 4, 128, &mut min_err);
        temp = temp.wrapping_add(min_err);
        if temp < distance {
            distance = temp;
            indice[0] = surv1[k];
            indice[2..4].copy_from_slice(&tmp_ind[..2]);
        }
    }
    vq_stage1(&isf[9..], &DICO2_ISF, 7, 256, &mut surv1, nb_surv);
    distance = MAX_32;
    for k in 0..nb_surv {
        let s = surv1[k] as usize;
        for i in 0..7 {
            st2[i] = isf[9 + i].wrapping_sub(DICO2_ISF[i + s * 7]);
        }
        tmp_ind[0] = sub_vq(&mut st2[0..], &DICO23_ISF_36B, 7, 64, &mut min_err);
        let temp = min_err;
        if temp < distance {
            distance = temp;
            indice[1] = surv1[k];
            indice[4] = tmp_ind[0];
        }
    }
    let q = isf_io;
    let ix = |k: usize| indice[k] as usize;
    for i in 0..9 {
        q[i] = DICO1_ISF[ix(0) * 9 + i];
    }
    for i in 0..7 {
        q[i + 9] = DICO2_ISF[ix(1) * 7 + i];
    }
    for i in 0..5 {
        q[i] = q[i].wrapping_add(DICO21_ISF_36B[ix(2) * 5 + i]);
    }
    for i in 0..4 {
        q[i + 5] = q[i + 5].wrapping_add(DICO22_ISF_36B[ix(3) * 4 + i]);
    }
    for i in 0..7 {
        q[i + 9] = q[i + 9].wrapping_add(DICO23_ISF_36B[ix(4) * 7 + i]);
    }
    finish(q, past_isfq);
}

/// Comfort noise ISF quantizer.
pub(crate) fn qisf_ns(isf1: &[i16], isf_q: &mut [i16; M], indice: &mut [i16; 5]) {
    for i in 0..M {
        isf_q[i] = sub(isf1[i], MEAN_ISF_NOISE[i]);
    }
    let mut tmp = 0i32;
    indice[0] = sub_vq(&mut isf_q[0..], &DICO1_ISF_NOISE, 2, 64, &mut tmp);
    indice[1] = sub_vq(&mut isf_q[2..], &DICO2_ISF_NOISE, 3, 64, &mut tmp);
    indice[2] = sub_vq(&mut isf_q[5..], &DICO3_ISF_NOISE, 3, 64, &mut tmp);
    indice[3] = sub_vq(&mut isf_q[8..], &DICO4_ISF_NOISE, 4, 32, &mut tmp);
    indice[4] = sub_vq(&mut isf_q[12..], &DICO5_ISF_NOISE, 4, 32, &mut tmp);
    disf_ns(indice, isf_q);
}

pub(crate) fn disf_ns(indice: &[i16; 5], isf_q: &mut [i16; M]) {
    let ix = |k: usize| indice[k] as usize;
    for i in 0..2 {
        isf_q[i] = DICO1_ISF_NOISE[ix(0) * 2 + i];
    }
    for i in 0..3 {
        isf_q[i + 2] = DICO2_ISF_NOISE[ix(1) * 3 + i];
    }
    for i in 0..3 {
        isf_q[i + 5] = DICO3_ISF_NOISE[ix(2) * 3 + i];
    }
    for i in 0..4 {
        isf_q[i + 8] = DICO4_ISF_NOISE[ix(3) * 4 + i];
    }
    for i in 0..4 {
        isf_q[i + 12] = DICO5_ISF_NOISE[ix(4) * 4 + i];
    }
    for i in 0..M {
        isf_q[i] = add(isf_q[i], MEAN_ISF_NOISE[i]);
    }
    reorder_isf(isf_q, ISF_GAP, M);
}
