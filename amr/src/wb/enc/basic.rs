//! Fixed-point basic operators, exactly as vo-amrwbenc's `basic_op.h`, `oper_32b.c`,
//! `math_op.c` and `log2.c` define them (some differ from the ETSI originals: `L_mac` and
//! `L_msu` don't saturate their product, `L_shl` with a negative shift doesn't round, ...).
//!
//! The `vo_*` macros of the reference are plain C `int` arithmetic; they are written inline
//! with wrapping operations where they are used.

#![allow(dead_code)]

use super::tables::{LOG2_TABLE, TABLE_ISQRT, TABLE_POW2};

pub(crate) const MAX_32: i32 = i32::MAX;
pub(crate) const MIN_32: i32 = i32::MIN;
pub(crate) const MAX_16: i16 = i16::MAX;
pub(crate) const MIN_16: i16 = i16::MIN;

#[inline(always)]
pub(crate) fn saturate(l: i32) -> i16 {
    if l > 0x7fff {
        MAX_16
    } else if l < -0x8000 {
        MIN_16
    } else {
        l as i16
    }
}

#[inline(always)]
pub(crate) fn abs_s(x: i16) -> i16 {
    if x == MIN_16 {
        MAX_16
    } else {
        x.abs()
    }
}

#[inline(always)]
pub(crate) fn l_abs(x: i32) -> i32 {
    if x == MIN_32 {
        MAX_32
    } else {
        x.abs()
    }
}

#[inline(always)]
pub(crate) fn negate(x: i16) -> i16 {
    if x == MIN_16 {
        MAX_16
    } else {
        -x
    }
}

#[inline(always)]
pub(crate) fn l_negate(x: i32) -> i32 {
    if x == MIN_32 {
        MAX_32
    } else {
        -x
    }
}

#[inline(always)]
pub(crate) fn extract_h(x: i32) -> i16 {
    (x >> 16) as i16
}

#[inline(always)]
pub(crate) fn extract_l(x: i32) -> i16 {
    x as i16
}

#[inline(always)]
pub(crate) fn l_deposit_h(x: i16) -> i32 {
    (x as i32) << 16
}

/// `vo_round`: `(a + 0x8000) >> 16`, as a 32-bit int (no saturation).
#[inline(always)]
pub(crate) fn vo_round(a: i32) -> i16 {
    (a.wrapping_add(0x8000) >> 16) as i16
}

#[inline(always)]
pub(crate) fn add(a: i16, b: i16) -> i16 {
    saturate(a as i32 + b as i32)
}

#[inline(always)]
pub(crate) fn sub(a: i16, b: i16) -> i16 {
    saturate(a as i32 - b as i32)
}

pub(crate) fn shl(var1: i16, var2: i16) -> i16 {
    if var2 < 0 {
        let v = (-(var2.max(-16))) as u32;
        ((var1 as i32) >> v) as i16
    } else {
        if var1 == 0 {
            return 0;
        }
        if var2 > 15 {
            return if var1 > 0 { MAX_16 } else { MIN_16 };
        }
        let result = (var1 as i32) << var2;
        if result != result as i16 as i32 {
            if var1 > 0 {
                MAX_16
            } else {
                MIN_16
            }
        } else {
            result as i16
        }
    }
}

pub(crate) fn shr(var1: i16, var2: i16) -> i16 {
    if var2 < 0 {
        shl(var1, -(var2.max(-16)))
    } else if var2 >= 15 {
        if var1 < 0 {
            -1
        } else {
            0
        }
    } else {
        var1 >> var2
    }
}

#[inline(always)]
pub(crate) fn mult(a: i16, b: i16) -> i16 {
    let mut p = (a as i32 * b as i32) & (0xffff8000u32 as i32);
    p >>= 15;
    if p & 0x10000 != 0 {
        p |= 0xffff0000u32 as i32;
    }
    saturate(p)
}

#[inline(always)]
pub(crate) fn l_mult(a: i16, b: i16) -> i32 {
    let p = a as i32 * b as i32;
    if p != 0x4000_0000 {
        p * 2
    } else {
        MAX_32
    }
}

#[inline(always)]
pub(crate) fn voround(l: i32) -> i16 {
    extract_h(l_add(l, 0x8000))
}

/// `L_mac` of vo-amrwbenc: the product is not saturated.
#[inline(always)]
pub(crate) fn l_mac(acc: i32, a: i16, b: i16) -> i32 {
    l_add(acc, (a as i32 * b as i32).wrapping_shl(1))
}

#[inline(always)]
pub(crate) fn l_msu(acc: i32, a: i16, b: i16) -> i32 {
    l_sub(acc, (a as i32 * b as i32).wrapping_shl(1))
}

#[inline(always)]
pub(crate) fn l_add(a: i32, b: i32) -> i32 {
    a.saturating_add(b)
}

#[inline(always)]
pub(crate) fn l_sub(a: i32, b: i32) -> i32 {
    a.saturating_sub(b)
}

#[inline(always)]
pub(crate) fn mult_r(a: i16, b: i16) -> i16 {
    let mut p = a as i32 * b as i32 + 0x4000;
    p &= 0xffff8000u32 as i32;
    p >>= 15;
    if p & 0x10000 != 0 {
        p |= 0xffff0000u32 as i32;
    }
    saturate(p)
}

pub(crate) fn l_shl(l: i32, var2: i16) -> i32 {
    if var2 <= 0 {
        let s = (-(var2.max(-32))) as u32;
        if s >= 32 {
            // C shifts by 32: undefined; the hardware (arm64/x86) shifts by 0.
            l
        } else {
            l >> s
        }
    } else {
        l_shl2(l, var2)
    }
}

/// Saturating left shift; like the reference's loop, a shift of 0 (or less) gives 0.
#[inline(always)]
pub(crate) fn l_shl2(l: i32, var2: i16) -> i32 {
    if var2 <= 0 {
        return 0;
    }
    let n = var2.min(31) as u32;
    if l > (MAX_32 >> n) {
        MAX_32
    } else if l < (MIN_32 >> n) {
        MIN_32
    } else {
        l << n
    }
}

pub(crate) fn l_shr(l: i32, var2: i16) -> i32 {
    if var2 < 0 {
        l_shl2(l, -(var2.max(-32)))
    } else if var2 >= 31 {
        if l < 0 {
            -1
        } else {
            0
        }
    } else {
        l >> var2
    }
}

pub(crate) fn l_shr_r(l: i32, var2: i16) -> i32 {
    if var2 > 31 {
        0
    } else {
        let mut out = l_shr(l, var2);
        if var2 > 0 && (l & (1i32 << (var2 - 1))) != 0 {
            out = out.wrapping_add(1);
        }
        out
    }
}

pub(crate) fn norm_s(v: i16) -> i16 {
    if v == 0 {
        0
    } else if v == -1 {
        15
    } else {
        let v = if v < 0 { !v } else { v };
        (v.leading_zeros() - 1) as i16
    }
}

pub(crate) fn norm_l(v: i32) -> i16 {
    if v == 0 {
        0
    } else if v == -1 {
        31
    } else {
        let v = v ^ (v >> 31);
        (v.leading_zeros() - 1) as i16
    }
}

pub(crate) fn div_s(var1: i16, var2: i16) -> i16 {
    if var1 < 0 || var2 < 0 || var2 == 0 {
        return MAX_16;
    }
    if var1 == 0 {
        return 0;
    }
    if var1 == var2 {
        return MAX_16;
    }
    let mut out: i16 = 0;
    let mut num = var1 as i32;
    let den = var2 as i32;
    for _ in 0..15 {
        out = out.wrapping_shl(1);
        num <<= 1;
        if num >= den {
            num -= den;
            out = out.wrapping_add(1);
        }
    }
    out
}

// ---- oper_32b.c ----

#[inline(always)]
pub(crate) fn l_extract(l: i32) -> (i16, i16) {
    ((l >> 16) as i16, ((l & 0xffff) >> 1) as i16)
}

#[inline(always)]
pub(crate) fn l_comp(hi: i16, lo: i16) -> i32 {
    l_mac(l_deposit_h(hi), lo, 1)
}

#[inline(always)]
pub(crate) fn mpy_32(hi1: i16, lo1: i16, hi2: i16, lo2: i16) -> i32 {
    let mut l = hi1 as i32 * hi2 as i32;
    l = l.wrapping_add((hi1 as i32 * lo2 as i32) >> 15);
    l = l.wrapping_add((lo1 as i32 * hi2 as i32) >> 15);
    l.wrapping_shl(1)
}

#[inline(always)]
pub(crate) fn mpy_32_16(hi: i16, lo: i16, n: i16) -> i32 {
    let l = (hi as i32 * n as i32).wrapping_shl(1);
    l.wrapping_add(((lo as i32 * n as i32) >> 15) << 1)
}

pub(crate) fn div_32(num: i32, denom_hi: i16, denom_lo: i16) -> i32 {
    let approx = div_s(0x3fff, denom_hi);
    let mut l = mpy_32_16(denom_hi, denom_lo, approx);
    l = l_sub(0x7fff_ffff, l);
    let hi = (l >> 16) as i16;
    let lo = ((l & 0xffff) >> 1) as i16;
    l = mpy_32_16(hi, lo, approx);
    let hi = (l >> 16) as i16;
    let lo = ((l & 0xffff) >> 1) as i16;
    let (n_hi, n_lo) = l_extract(num);
    l = mpy_32(n_hi, n_lo, hi, lo);
    l_shl2(l, 2)
}

// ---- math_op.c ----

#[inline(always)]
fn tab(t: &[i16], i: i32) -> i16 {
    // The reference reads out of bounds on non-normalized input; never panic instead.
    if i >= 0 && (i as usize) < t.len() {
        t[i as usize]
    } else {
        0
    }
}

pub(crate) fn isqrt(mut l_x: i32) -> i32 {
    let exp = norm_l(l_x);
    l_x = l_x.wrapping_shl(exp as u32);
    let mut exp = 31 - exp;
    isqrt_n(&mut l_x, &mut exp);
    l_x.wrapping_shl(exp as u32)
}

pub(crate) fn isqrt_n(frac: &mut i32, exp: &mut i16) {
    if *frac <= 0 {
        *exp = 0;
        *frac = 0x7fff_ffff;
        return;
    }
    if (*exp & 1) == 1 {
        *frac >>= 1;
    }
    *exp = negate(((*exp as i32 - 1) >> 1) as i16);
    *frac >>= 9;
    let mut i = extract_h(*frac) as i32;
    *frac >>= 1;
    let a = (*frac as i16) & 0x7fff;
    i -= 16;
    *frac = l_deposit_h(tab(&TABLE_ISQRT, i));
    let tmp = tab(&TABLE_ISQRT, i).wrapping_sub(tab(&TABLE_ISQRT, i + 1));
    *frac = frac.wrapping_sub((tmp as i32 * a as i32).wrapping_shl(1));
}

pub(crate) fn pow2(exponant: i16, fraction: i16) -> i32 {
    let mut l_x = (fraction as i32 * 32) << 1;
    let i = extract_h(l_x) as i32;
    l_x >>= 1;
    let a = (l_x as i16) & 0x7fff;
    l_x = l_deposit_h(tab(&TABLE_POW2, i));
    let tmp = tab(&TABLE_POW2, i).wrapping_sub(tab(&TABLE_POW2, i + 1));
    l_x = l_x.wrapping_sub((tmp as i32 * a as i32).wrapping_shl(1));
    let exp = 30i32 - exponant as i32;
    vo_l_shr_r(l_x, exp)
}

/// `vo_L_shr_r`: `(L + (1 << (n-1))) >> n` in C `long`/`int` arithmetic.
#[inline(always)]
pub(crate) fn vo_l_shr_r(l: i32, n: i32) -> i32 {
    // (Word32)(1L << (n-1)), a 64-bit shift, then int arithmetic. Out-of-range shift
    // counts are undefined in C; this does what the hardware does (count modulo the width).
    let round = 1i64.wrapping_shl((n - 1) as u32) as i32;
    l.wrapping_add(round).wrapping_shr(n as u32)
}

pub(crate) fn dot_product12(x: &[i16], y: &[i16], lg: usize, exp: &mut i16) -> i32 {
    let mut sum: i32 = 0;
    for i in 0..lg {
        sum = sum.wrapping_add(x[i] as i32 * y[i] as i32);
    }
    sum = sum.wrapping_shl(1).wrapping_add(1);
    let sft = norm_l(sum);
    sum = sum.wrapping_shl(sft as u32);
    *exp = 30 - sft;
    sum
}

// ---- log2.c ----

pub(crate) fn log2_norm(mut l_x: i32, exp: i16, exponent: &mut i16, fraction: &mut i16) {
    if l_x <= 0 {
        *exponent = 0;
        *fraction = 0;
        return;
    }
    *exponent = 30 - exp;
    l_x >>= 9;
    let mut i = extract_h(l_x) as i32;
    l_x >>= 1;
    let a = (l_x as i16) & 0x7fff;
    i -= 32;
    let mut l_y = l_deposit_h(tab(&LOG2_TABLE, i));
    let tmp = tab(&LOG2_TABLE, i).wrapping_sub(tab(&LOG2_TABLE, i + 1));
    l_y = l_y.wrapping_sub((tmp as i32 * a as i32).wrapping_shl(1));
    *fraction = extract_h(l_y);
}

pub(crate) fn log2(l_x: i32, exponent: &mut i16, fraction: &mut i16) {
    let exp = norm_l(l_x);
    log2_norm(l_x.wrapping_shl(exp as u32), exp, exponent, fraction);
}

// ---- random.c ----

#[inline(always)]
pub(crate) fn random(seed: &mut i16) -> i16 {
    *seed = l_add(l_mult(*seed, 31821) >> 1, 13849) as i16;
    *seed
}

// ---- scale.c ----

pub(crate) fn scale_sig(x: &mut [i16], exp: i16) {
    if exp > 0 {
        for v in x.iter_mut().rev() {
            let l = l_shl2(*v as i32, 16 + exp);
            *v = extract_h(l_add(l, 0x8000));
        }
    } else {
        let e = (-(exp as i32)) as u32;
        for v in x.iter_mut().rev() {
            let l = ((*v as i32) << 16) >> (e & 31);
            *v = (l.wrapping_add(0x8000) >> 16) as i16;
        }
    }
}
