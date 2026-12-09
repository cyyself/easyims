//! Fixed-point operators of the opencore AMR-WB decoder (pvamrwbdecoder_basic_op_cequivalent.h,
//! normalize_amr_wb.cpp, pvamrwb_math_op.cpp), with their exact saturation behaviour.
//!
//! Where the C relies on two's complement wrap-around (signed overflow, shifts by a register
//! count), the wrapping operations of Rust are used, which match what the compiled C does.

pub(super) const MAX_16: i16 = i16::MAX;
pub(super) const MIN_16: i16 = i16::MIN;
pub(super) const MAX_32: i32 = i32::MAX;
pub(super) const MIN_32: i32 = i32::MIN;

/// Table lookup that never panics: out of range (only reachable with corrupt state, where the
/// C reads outside the table) gives 0.
#[inline(always)]
pub(super) fn at(t: &[i16], i: i32) -> i16 {
    if i >= 0 && (i as usize) < t.len() {
        t[i as usize]
    } else {
        0
    }
}

#[inline(always)]
pub(super) fn normalize_amr_wb(x: i32) -> i16 {
    let mut i: i16 = if x > 0x0FFF_FFFF {
        0
    } else if x > 0x00FF_FFFF {
        3
    } else if x > 0x0000_FFFF {
        if x > 0x000F_FFFF {
            7
        } else {
            11
        }
    } else if x > 0x0000_00FF {
        if x > 0x0000_0FFF {
            15
        } else {
            19
        }
    } else if x > 0x0000_000F {
        23
    } else {
        27
    };
    let x = x.wrapping_shl(i as u32);
    match x & 0x7800_0000 {
        0x0800_0000 => i += 3,
        0x1800_0000 | 0x1000_0000 => i += 2,
        0x2800_0000 | 0x2000_0000 | 0x3800_0000 | 0x3000_0000 => i += 1,
        _ => {}
    }
    i
}

#[inline(always)]
pub(super) fn norm_s(x: i16) -> i16 {
    normalize_amr_wb(x as i32) - 16
}

#[inline(always)]
pub(super) fn extract_h(x: i32) -> i16 {
    (x >> 16) as i16
}

#[inline(always)]
pub(super) fn l_deposit_h(x: i16) -> i32 {
    (x as i32) << 16
}

#[inline(always)]
pub(super) fn negate_int16(v: i16) -> i16 {
    if v == MIN_16 {
        MAX_16
    } else {
        -v
    }
}

#[inline(always)]
pub(super) fn shl_int16(var1: i16, var2: i16) -> i16 {
    if var2 < 0 {
        let s = (-(var2 as i32)) & 0xf;
        var1 >> s
    } else {
        let s = (var2 & 0xf) as u32;
        let out = ((var1 as i32) << s) as i16;
        if ((out as i32) >> s) != var1 as i32 {
            (var1 >> 15) ^ MAX_16
        } else {
            out
        }
    }
}

#[inline(always)]
pub(super) fn shl_int32(l: i32, var2: i16) -> i32 {
    if var2 > 0 {
        let out = l.wrapping_shl(var2 as u32);
        if out.wrapping_shr(var2 as u32) != l {
            (l >> 31) ^ MAX_32
        } else {
            out
        }
    } else {
        let s = (-(var2 as i32)) & 0xf;
        l >> s
    }
}

#[inline(always)]
pub(super) fn shr_int32(l: i32, var2: i16) -> i32 {
    if var2 >= 0 {
        l >> (var2 & 0x1f)
    } else {
        let s = ((-(var2 as i32)) as i16 & 0x1f) as u32;
        let out = l << s;
        if (out >> s) != l {
            (l >> 31) ^ MAX_32
        } else {
            out
        }
    }
}

#[inline(always)]
pub(super) fn add_int16(a: i16, b: i16) -> i16 {
    let s = a as i32 + b as i32;
    if (s >> 15) != (s >> 31) {
        ((s >> 31) ^ MAX_16 as i32) as i16
    } else {
        s as i16
    }
}

#[inline(always)]
pub(super) fn sub_int16(a: i16, b: i16) -> i16 {
    let s = a as i32 - b as i32;
    if (s >> 15) != (s >> 31) {
        ((s >> 31) ^ MAX_16 as i32) as i16
    } else {
        s as i16
    }
}

#[inline(always)]
pub(super) fn mult_int16(a: i16, b: i16) -> i16 {
    let p = (a as i32 * b as i32) >> 15;
    if (p >> 15) != (p >> 31) {
        ((p >> 31) ^ MAX_16 as i32) as i16
    } else {
        p as i16
    }
}

#[inline(always)]
pub(super) fn add_int32(a: i32, b: i32) -> i32 {
    let out = a.wrapping_add(b);
    if ((a ^ b) & MIN_32) == 0 && ((out ^ a) & MIN_32) != 0 {
        (a >> 31) ^ MAX_32
    } else {
        out
    }
}

#[inline(always)]
pub(super) fn sub_int32(a: i32, b: i32) -> i32 {
    let out = a.wrapping_sub(b);
    if ((a ^ b) & MIN_32) != 0 && ((out ^ a) & MIN_32) != 0 {
        (a >> 31) ^ MAX_32
    } else {
        out
    }
}

#[inline(always)]
pub(super) fn mul_16by16_to_int32(a: i16, b: i16) -> i32 {
    let m = a as i32 * b as i32;
    if m != 0x4000_0000 {
        m << 1
    } else {
        MAX_32
    }
}

#[inline(always)]
pub(super) fn mac_16by16_to_int32(l3: i32, a: i16, b: i16) -> i32 {
    let m = mul_16by16_to_int32(a, b);
    let out = l3.wrapping_add(m);
    if ((m ^ l3) & MIN_32) == 0 && ((out ^ l3) & MIN_32) != 0 {
        (l3 >> 31) ^ MAX_32
    } else {
        out
    }
}

#[inline(always)]
pub(super) fn msu_16by16_from_int32(l3: i32, a: i16, b: i16) -> i32 {
    let m = mul_16by16_to_int32(a, b);
    let out = l3.wrapping_sub(m);
    if ((m ^ l3) & MIN_32) != 0 && ((out ^ l3) & MIN_32) != 0 {
        (l3 >> 31) ^ MAX_32
    } else {
        out
    }
}

#[inline(always)]
pub(super) fn amr_wb_round(l: i32) -> i16 {
    let l = if l != MAX_32 { l.wrapping_add(0x8000) } else { l };
    (l >> 16) as i16
}

#[inline(always)]
pub(super) fn amr_wb_shl1_round(l: i32) -> i16 {
    if (l << 1) >> 1 == l {
        (l.wrapping_add(0x4000) >> 15) as i16
    } else {
        (((l >> 31) ^ MAX_32) >> 16) as i16
    }
}

#[inline(always)]
pub(super) fn mul_32by16(hi: i16, lo: i16, n: i16) -> i32 {
    ((hi as i32 * n as i32).wrapping_add((lo as i32 * n as i32) >> 15)) << 1
}

#[inline(always)]
pub(super) fn fxp_mac_16by16(a: i16, b: i16, l: i32) -> i32 {
    l.wrapping_add(a as i32 * b as i32)
}

#[inline(always)]
pub(super) fn fxp_mul_16by16(a: i16, b: i16) -> i32 {
    a as i32 * b as i32
}

#[inline(always)]
pub(super) fn fxp_mul32_by_16b(l1: i32, l2: i32) -> i32 {
    ((l1 as i64 * (l2 << 16) as i64) >> 32) as i32
}

pub(super) fn mult_int16_r(a: i16, b: i16) -> i16 {
    let p = ((a as i32 * b as i32) + 0x4000) >> 15;
    if (p >> 15) != (p >> 31) {
        ((p >> 31) ^ MAX_16 as i32) as i16
    } else {
        p as i16
    }
}

pub(super) fn shr_rnd(var1: i16, var2: i16) -> i16 {
    let mut out = var1 >> (var2 & 0xf);
    if var2 != 0 && (var1 as i32 & 1i32.wrapping_shl((var2 - 1) as u32)) != 0 {
        out = out.wrapping_add(1);
    }
    out
}

pub(super) fn div_16by16(var1: i16, var2: i16) -> i16 {
    if var1 > var2 || var1 < 0 {
        return 0;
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
    let den2 = den << 1;
    let den4 = den << 2;
    for _ in 0..5 {
        out = out.wrapping_shl(3);
        num <<= 3;
        if num >= den4 {
            num -= den4;
            out |= 4;
        }
        if num >= den2 {
            num -= den2;
            out |= 2;
        }
        if num >= den {
            num -= den;
            out |= 1;
        }
    }
    out
}

const TABLE_ISQRT: [i16; 49] = [
    32767, 31790, 30894, 30070, 29309, 28602, 27945, 27330, 26755, 26214, 25705, 25225, 24770,
    24339, 23930, 23541, 23170, 22817, 22479, 22155, 21845, 21548, 21263, 20988, 20724, 20470,
    20225, 19988, 19760, 19539, 19326, 19119, 18919, 18725, 18536, 18354, 18176, 18004, 17837,
    17674, 17515, 17361, 17211, 17064, 16921, 16782, 16646, 16514, 16384,
];

pub(super) fn one_ov_sqrt(l_x: i32) -> i32 {
    let e = normalize_amr_wb(l_x);
    let mut x = l_x.wrapping_shl(e as u32);
    let mut exp = 31 - e;
    one_ov_sqrt_norm(&mut x, &mut exp);
    shl_int32(x, exp)
}

pub(super) fn one_ov_sqrt_norm(frac: &mut i32, exp: &mut i16) {
    if *frac <= 0 {
        *exp = 0;
        *frac = 0x7fff_ffff;
        return;
    }
    if (*exp & 1) == 1 {
        *frac >>= 1;
    }
    *exp = negate_int16(((*exp as i32 - 1) >> 1) as i16);
    *frac >>= 9;
    let mut i = extract_h(*frac) as i32;
    *frac >>= 1;
    let a = (*frac as i16) & 0x7fff;
    i -= 16;
    let t0 = at(&TABLE_ISQRT, i);
    *frac = l_deposit_h(t0);
    let tmp = t0.wrapping_sub(at(&TABLE_ISQRT, i + 1));
    *frac = msu_16by16_from_int32(*frac, tmp, a);
}

const TABLE_POW2: [i16; 33] = [
    16384, 16743, 17109, 17484, 17867, 18258, 18658, 19066, 19484, 19911, 20347, 20792, 21247,
    21713, 22188, 22674, 23170, 23678, 24196, 24726, 25268, 25821, 26386, 26964, 27554, 28158,
    28774, 29405, 30048, 30706, 31379, 32066, 32767,
];

pub(super) fn power_of_2(exponant: i16, fraction: i16) -> i32 {
    let l_x = (fraction as i32) << 5;
    let i = (fraction >> 10) as i32;
    let a = (l_x as i16) & 0x7fff;
    let t0 = at(&TABLE_POW2, i);
    let mut l_x = (t0 as i32) << 15;
    let tmp = t0.wrapping_sub(at(&TABLE_POW2, i + 1));
    l_x = l_x.wrapping_sub(tmp as i32 * a as i32);
    let exp = (29i32 - exponant as i32) as i16 as i32;
    if exp != 0 {
        l_x = l_x.wrapping_shr(exp as u32) + (l_x.wrapping_shr((exp - 1) as u32) & 1);
    }
    l_x
}

/// Returns the normalized sum and its exponent.
pub(super) fn dot_product12(x: &[i16], y: &[i16], lg: usize) -> (i32, i16) {
    let mut sum: i32 = 1;
    for i in 0..(lg & !7) {
        sum = mac_16by16_to_int32(sum, x[i], y[i]);
    }
    let sft = normalize_amr_wb(sum);
    (sum.wrapping_shl(sft as u32), 30 - sft)
}

const LOG2_NORM_TABLE: [i16; 33] = [
    0, 1455, 2866, 4236, 5568, 6863, 8124, 9352, 10549, 11716, 12855, 13967, 15054, 16117, 17156,
    18172, 19167, 20142, 21097, 22033, 22951, 23852, 24735, 25603, 26455, 27291, 28113, 28922,
    29716, 30497, 31266, 32023, 32767,
];

pub(super) fn lg2_normalized(l_x: i32, exp: i16) -> (i16, i16) {
    if l_x <= 0 {
        return (0, 0);
    }
    let exponent = 30 - exp;
    let l_x = l_x >> 9;
    let i = extract_h(l_x) as i32 - 32;
    let a = ((l_x >> 1) as i16) & 0x7fff;
    let t0 = at(&LOG2_NORM_TABLE, i);
    let l_y = l_deposit_h(t0);
    let tmp = t0.wrapping_sub(at(&LOG2_NORM_TABLE, i + 1));
    let l_y = msu_16by16_from_int32(l_y, tmp, a);
    (exponent, extract_h(l_y))
}

pub(super) fn amrwb_log_2(l_x: i32) -> (i16, i16) {
    let exp = normalize_amr_wb(l_x);
    lg2_normalized(shl_int32(l_x, exp), exp)
}

pub(super) fn int32_to_dpf(l: i32) -> (i16, i16) {
    let hi = (l >> 16) as i16;
    let lo = (l.wrapping_sub((hi as i32) << 16) >> 1) as i16;
    (hi, lo)
}

pub(super) fn mpy_dpf_32(hi1: i16, lo1: i16, hi2: i16, lo2: i16) -> i32 {
    let mut l = mul_16by16_to_int32(hi1, hi2);
    l = mac_16by16_to_int32(l, mult_int16(hi1, lo2), 1);
    mac_16by16_to_int32(l, mult_int16(lo1, hi2), 1)
}
