//! LP analysis: autocorrelation, lag window, Levinson-Durbin (opencore `lpc.cpp`,
//! `autocorr.cpp`, `lag_wind.cpp`, `levinson.cpp`).

use crate::nb::basic::*;
use crate::nb::common::*;
use crate::nb::tables::*;

const L_WINDOW: usize = 240;

/// Returns the normalisation (as the reference, unused by callers).
pub fn autocorr(x: &[i16], m: usize, r_h: &mut [i16], r_l: &mut [i16], wind: &[i16]) -> i16 {
    let mut y = [0i16; L_WINDOW];
    let mut sum: i32 = 0;
    let mut overflow = false;
    let mut i = 0;
    while i < L_WINDOW {
        let temp = ((x[i] as i32 * wind[i] as i32 + 0x4000) >> 15) as i16;
        y[i] = temp;
        sum = sum.wrapping_add((temp as i32 * temp as i32) << 1);
        if sum < 0 {
            overflow = true;
            break;
        }
        i += 1;
    }
    if overflow {
        while i < L_WINDOW {
            y[i] = ((x[i] as i32 * wind[i] as i32 + 0x4000) >> 15) as i16;
            i += 1;
        }
    }
    let mut overfl_shft: i16 = 0;
    while overflow {
        overfl_shft += 4;
        sum = 0;
        for v in y.iter_mut() {
            *v >>= 2;
            sum = sum.wrapping_add((*v as i32 * *v as i32) << 1);
        }
        if sum > 0 {
            overflow = false;
        } else if overfl_shft > 64 {
            // all-zero (or degenerate) window: the reference would loop forever here
            break;
        }
    }
    sum = sum.wrapping_add(1);
    let norm = norm_l(sum);
    sum <<= norm;
    r_h[0] = (sum >> 16) as i16;
    r_l[0] = ((sum >> 1) - ((r_h[0] as i32) << 15)) as i16;
    for i in (1..=m).rev() {
        let mut s: i32 = 0;
        for n in 0..L_WINDOW - i {
            s = s.wrapping_add(y[n] as i32 * y[n + i] as i32);
        }
        s <<= norm + 1;
        r_h[i] = (s >> 16) as i16;
        r_l[i] = ((s >> 1) - ((r_h[i] as i32) << 15)) as i16;
    }
    norm - overfl_shft
}

pub fn lag_window(m: usize, r_h: &mut [i16], r_l: &mut [i16], o: &mut bool) {
    for i in 1..=m {
        let x = mpy_32(r_h[i], r_l[i], LAG_H[i - 1], LAG_L[i - 1], o);
        r_h[i] = (x >> 16) as i16;
        r_l[i] = ((x >> 1) - ((r_h[i] as i32) << 15)) as i16;
    }
}

#[derive(Clone)]
pub struct Levinson {
    old_a: [i16; M + 1],
}

impl Levinson {
    pub fn new() -> Self {
        let mut old_a = [0; M + 1];
        old_a[0] = 4096;
        Levinson { old_a }
    }

    pub fn levinson(&mut self, rh: &[i16], rl: &[i16], a: &mut [i16], rc: &mut [i16; 4], o: &mut bool) {
        let mut ah = [0i16; M + 1];
        let mut al = [0i16; M + 1];
        let mut anh = [0i16; M + 1];
        let mut anl = [0i16; M + 1];

        let mut t1 = (rh[1] as i32) << 16;
        t1 = t1.wrapping_add((rl[1] as i32) << 1);
        let t2 = l_abs(t1);
        let mut t0 = div_32(t2, rh[0], rl[0], o);
        if t1 > 0 {
            t0 = l_negate(t0);
        }
        let mut kh = (t0 >> 16) as i16;
        let mut kl = ((t0 >> 1) - ((kh as i32) << 15)) as i16;
        rc[0] = pv_round(t0, o);
        t0 >>= 4;
        ah[1] = (t0 >> 16) as i16;
        al[1] = ((t0 >> 1) - ((ah[1] as i32) << 15)) as i16;
        t0 = mpy_32(kh, kl, kh, kl, o);
        t0 = l_abs(t0);
        t0 = 0x7fff_ffffi32.wrapping_sub(t0);
        let mut hi = (t0 >> 16) as i16;
        let mut lo = ((t0 >> 1) - ((hi as i32) << 15)) as i16;
        t0 = mpy_32(rh[0], rl[0], hi, lo, o);
        let mut alp_exp = norm_l(t0);
        t0 <<= alp_exp;
        let mut alp_h = (t0 >> 16) as i16;
        let mut alp_l = ((t0 >> 1) - ((alp_h as i32) << 15)) as i16;

        for i in 2..=M {
            let mut t0: i32 = 0;
            for j in 1..i {
                let (h, l) = (ah[i - j] as i32, al[i - j] as i32);
                t0 = t0.wrapping_add((rh[j] as i32 * l) >> 15);
                t0 = t0.wrapping_add((rl[j] as i32 * h) >> 15);
                t0 = t0.wrapping_add(rh[j] as i32 * h);
            }
            t0 <<= 5;
            let t1 = ((rh[i] as i32) << 16).wrapping_add((rl[i] as i32) << 1);
            t0 = t0.wrapping_add(t1);
            let t1 = l_abs(t0);
            let mut t2 = div_32(t1, alp_h, alp_l, o);
            if t0 > 0 {
                t2 = l_negate(t2);
            }
            t2 = l_shl(t2, alp_exp, o);
            kh = (t2 >> 16) as i16;
            kl = ((t2 >> 1) - ((kh as i32) << 15)) as i16;
            if i < 5 {
                rc[i - 1] = (t2.wrapping_add(0x8000) >> 16) as i16;
            }
            if abs_s(kh) > 32750 {
                a[..M + 1].copy_from_slice(&self.old_a);
                *rc = [0; 4];
                return;
            }
            for j in 1..i {
                let (h, l) = (ah[i - j] as i32, al[i - j] as i32);
                let mut t0 = (kh as i32 * l) >> 15;
                t0 = t0.wrapping_add((kl as i32 * h) >> 15);
                t0 = t0.wrapping_add(kh as i32 * h);
                t0 = t0.wrapping_add(((ah[j] as i32) << 15).wrapping_add(al[j] as i32));
                anh[j] = (t0 >> 15) as i16;
                anl[j] = t0.wrapping_sub((anh[j] as i32) << 15) as i16;
            }
            anh[i] = (t2 >> 20) as i16;
            anl[i] = ((t2 >> 5) - ((anh[i] as i32) << 15)) as i16;
            let mut t0 = mpy_32(kh, kl, kh, kl, o);
            t0 = l_abs(t0);
            t0 = 0x7fff_ffffi32.wrapping_sub(t0);
            hi = (t0 >> 16) as i16;
            lo = ((t0 >> 1) - ((hi as i32) << 15)) as i16;
            t0 = (alp_h as i32 * lo as i32) >> 15;
            t0 = t0.wrapping_add((alp_l as i32 * hi as i32) >> 15);
            t0 = t0.wrapping_add(alp_h as i32 * hi as i32);
            t0 <<= 1;
            let j = norm_l(t0);
            t0 <<= j;
            alp_h = (t0 >> 16) as i16;
            alp_l = ((t0 >> 1) - ((alp_h as i32) << 15)) as i16;
            alp_exp = alp_exp.wrapping_add(j);
            ah[1..=i].copy_from_slice(&anh[1..=i]);
            al[1..=i].copy_from_slice(&anl[1..=i]);
        }
        a[0] = 4096;
        for i in 1..=M {
            let t0 = ((ah[i] as i32) << 15).wrapping_add(al[i] as i32);
            let v = (t0.wrapping_add(0x2000) >> 14) as i16;
            a[i] = v;
            self.old_a[i] = v;
        }
    }
}

/// LP analysis of a frame: fills `a` (4 subframes x MP1).
pub fn lpc(lev: &mut Levinson, mode: Mode, x: &[i16], x_12k2: &[i16], a: &mut [i16], o: &mut bool) {
    let mut rc = [0i16; 4];
    let mut r_low = [0i16; MP1];
    let mut r_high = [0i16; MP1];
    if mode == MR122 {
        autocorr(x_12k2, M, &mut r_high, &mut r_low, &WINDOW_160_80);
        lag_window(M, &mut r_high, &mut r_low, o);
        lev.levinson(&r_high, &r_low, &mut a[MP1..], &mut rc, o);
        autocorr(x_12k2, M, &mut r_high, &mut r_low, &WINDOW_232_8);
        lag_window(M, &mut r_high, &mut r_low, o);
        lev.levinson(&r_high, &r_low, &mut a[MP1 * 3..], &mut rc, o);
    } else {
        autocorr(x, M, &mut r_high, &mut r_low, &WINDOW_200_40);
        lag_window(M, &mut r_high, &mut r_low, o);
        lev.levinson(&r_high, &r_low, &mut a[MP1 * 3..], &mut rc, o);
    }
}
