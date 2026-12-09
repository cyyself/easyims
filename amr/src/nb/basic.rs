//! Fixed-point basic operators, exactly as opencore-amr implements them (its C versions of the
//! ETSI/3GPP basic operators, quirks included). `o` is the overflow flag that some callers test.

pub const MAX_16: i16 = 0x7fff;
pub const MIN_16: i16 = -0x8000;
pub const MAX_32: i32 = 0x7fff_ffff;
pub const MIN_32: i32 = -0x8000_0000;

#[inline(always)]
pub fn add(a: i16, b: i16, o: &mut bool) -> i16 {
    let s = a as i32 + b as i32;
    if s > 0x7fff {
        *o = true;
        MAX_16
    } else if s < -32768 {
        *o = true;
        MIN_16
    } else {
        s as i16
    }
}

#[inline(always)]
pub fn sub(a: i16, b: i16, o: &mut bool) -> i16 {
    let d = a as i32 - b as i32;
    if d > 0x7fff {
        *o = true;
        MAX_16
    } else if d < -32768 {
        *o = true;
        MIN_16
    } else {
        d as i16
    }
}

#[inline(always)]
pub fn mult(a: i16, b: i16, o: &mut bool) -> i16 {
    let p = (a as i32 * b as i32) >> 15;
    if p > 0x7fff {
        *o = true;
        MAX_16
    } else {
        p as i16
    }
}

#[inline(always)]
pub fn mult_r(a: i16, b: i16, o: &mut bool) -> i16 {
    let mut p = a as i32 * b as i32;
    p += 0x4000;
    p >>= 15;
    p |= -(p & 0x10000);
    if p > 0x7fff {
        *o = true;
        MAX_16
    } else if p < -32768 {
        *o = true;
        MIN_16
    } else {
        p as i16
    }
}

#[inline(always)]
pub fn l_mult(a: i16, b: i16, o: &mut bool) -> i32 {
    let p = a as i32 * b as i32;
    if p != 0x4000_0000 {
        p << 1
    } else {
        *o = true;
        MAX_32
    }
}

#[inline(always)]
pub fn l_add(a: i32, b: i32, o: &mut bool) -> i32 {
    let s = a.wrapping_add(b);
    if (a ^ b) >= 0 && (s ^ a) < 0 {
        *o = true;
        if a < 0 {
            MIN_32
        } else {
            MAX_32
        }
    } else {
        s
    }
}

#[inline(always)]
pub fn l_sub(a: i32, b: i32, o: &mut bool) -> i32 {
    let d = a.wrapping_sub(b);
    if (a ^ b) < 0 && ((d ^ a) & MIN_32) != 0 {
        *o = true;
        if a < 0 {
            MIN_32
        } else {
            MAX_32
        }
    } else {
        d
    }
}

#[inline(always)]
pub fn l_mac(acc: i32, a: i16, b: i16, o: &mut bool) -> i32 {
    let r = a as i32 * b as i32;
    if r != 0x4000_0000 {
        let s = (r << 1).wrapping_add(acc);
        if (acc ^ r) > 0 && (s ^ acc) < 0 {
            *o = true;
            if acc < 0 {
                MIN_32
            } else {
                MAX_32
            }
        } else {
            s
        }
    } else {
        *o = true;
        MAX_32
    }
}

#[inline(always)]
pub fn l_msu(acc: i32, a: i16, b: i16, o: &mut bool) -> i32 {
    let r = l_mult(a, b, o);
    l_sub(acc, r, o)
}

/// Saturating 16-bit left shift (no overflow flag, as in opencore).
#[inline(always)]
pub fn shl(a: i16, n: i16, _o: &mut bool) -> i16 {
    if n < 0 {
        let n = -(n as i32);
        if n < 15 {
            a >> n
        } else {
            0
        }
    } else {
        let n = n as i32;
        let out = ((a as i64) << n.min(40)) as i16;
        if (out as i32) >> n.min(31) != a as i32 {
            (a >> 15) ^ MAX_16
        } else {
            out
        }
    }
}

#[inline(always)]
pub fn shr(a: i16, n: i16, o: &mut bool) -> i16 {
    if n == 0 {
        a
    } else if n > 0 {
        a >> n.min(15)
    } else {
        let n = (-(n as i32)).min(15);
        let r = ((a as i32) << n) as i16;
        if (r as i32) >> n != a as i32 {
            *o = true;
            if a > 0 {
                MAX_16
            } else {
                MIN_16
            }
        } else {
            r
        }
    }
}

#[inline(always)]
pub fn shr_r(a: i16, n: i16, o: &mut bool) -> i16 {
    if n > 15 {
        0
    } else {
        let mut r = shr(a, n, o);
        if n > 0 && (a as i32 & (1i32 << (n - 1))) != 0 {
            r = r.wrapping_add(1);
        }
        r
    }
}

#[inline(always)]
pub fn l_shl(a: i32, n: i16, _o: &mut bool) -> i32 {
    if n > 0 {
        let n = n as u32;
        let out = ((a as i64) << n.min(40)) as i32;
        if out >> n.min(31) != a {
            (a >> 31) ^ MAX_32
        } else {
            out
        }
    } else {
        let n = -(n as i32);
        if n < 31 {
            a >> n
        } else {
            0
        }
    }
}

#[inline(always)]
pub fn l_shr(a: i32, n: i16, _o: &mut bool) -> i32 {
    if n > 0 {
        if n < 31 {
            a >> n
        } else {
            0
        }
    } else {
        let n = (-(n as i32)) as u32;
        let out = ((a as i64) << n.min(40)) as i32;
        if out >> n.min(31) != a {
            (a >> 31) ^ MAX_32
        } else {
            out
        }
    }
}

#[inline(always)]
pub fn l_shr_r(a: i32, n: i16, o: &mut bool) -> i32 {
    if n > 31 {
        0
    } else {
        let mut r = l_shr(a, n, o);
        if n > 0 && (a & (1i32 << (n - 1))) != 0 {
            r = r.wrapping_add(1);
        }
        r
    }
}

#[inline(always)]
pub fn negate(a: i16) -> i16 {
    if a == MIN_16 {
        MAX_16
    } else {
        -a
    }
}

#[inline(always)]
pub fn l_negate(a: i32) -> i32 {
    if a == MIN_32 {
        MAX_32
    } else {
        -a
    }
}

#[inline(always)]
pub fn abs_s(a: i16) -> i16 {
    let y = a.wrapping_sub((a < 0) as i16);
    y ^ (y >> 15)
}

#[inline(always)]
pub fn l_abs(a: i32) -> i32 {
    let y = a.wrapping_sub((a < 0) as i32);
    y ^ (y >> 31)
}

/// opencore's norm_s: normalises |x| (so norm_s(-1) is 14, not 15).
#[inline(always)]
pub fn norm_s(a: i16) -> i16 {
    if a == 0 {
        return 0;
    }
    let y = a.wrapping_sub((a < 0) as i16);
    let v = (y ^ (y >> 15)) as i32;
    // number of shifts until bit 14 is set
    (v.leading_zeros() as i16) - 17
}

/// opencore's norm_l: normalises |x| (so norm_l(-1) is 30, not 31).
#[inline(always)]
pub fn norm_l(a: i32) -> i16 {
    if a == 0 {
        return 0;
    }
    let y = a.wrapping_sub((a < 0) as i32);
    let v = y ^ (y >> 31); // |a| (MAX_32 for MIN_32), never 0 here
    (v.leading_zeros() as i16) - 1
}

#[inline(always)]
pub fn div_s(var1: i16, var2: i16) -> i16 {
    if var1 > var2 || var1 < 0 {
        return 0;
    }
    if var1 == 0 {
        return 0;
    }
    if var1 == var2 {
        return MAX_16;
    }
    let mut out: i32 = 0;
    let mut num = var1 as i32;
    let den = var2 as i32;
    let den2 = den << 1;
    let den4 = den << 2;
    for _ in 0..5 {
        out <<= 3;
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
    out as i16
}

#[inline(always)]
pub fn pv_round(a: i32, o: &mut bool) -> i16 {
    (l_add(a, 0x8000, o) >> 16) as i16
}

#[inline(always)]
pub fn mpy_32(hi1: i16, lo1: i16, hi2: i16, lo2: i16, _o: &mut bool) -> i32 {
    let mut p = hi1 as i32 * hi2 as i32;
    if p != 0x4000_0000 {
        p <<= 1;
    } else {
        p = MAX_32;
    }
    let q = (hi1 as i32 * lo2 as i32) >> 15;
    let mut s = p.wrapping_add(q << 1);
    if (p ^ q) > 0 && (s ^ p) < 0 {
        s = if p < 0 { MIN_32 } else { MAX_32 };
    }
    let p = s;
    let q = (lo1 as i32 * hi2 as i32) >> 15;
    let mut s = p.wrapping_add(q << 1);
    if (p ^ q) > 0 && (s ^ p) < 0 {
        s = if p < 0 { MIN_32 } else { MAX_32 };
    }
    s
}

#[inline(always)]
pub fn mpy_32_16(hi: i16, lo: i16, n: i16, o: &mut bool) -> i32 {
    let mut p = hi as i32 * n as i32;
    if p != 0x4000_0000 {
        p <<= 1;
    } else {
        *o = true;
        p = MAX_32;
    }
    let r = (lo as i32 * n as i32) >> 15;
    let s = p.wrapping_add(r << 1);
    if (p ^ r) > 0 && (s ^ p) < 0 {
        *o = true;
        if p < 0 {
            MIN_32
        } else {
            MAX_32
        }
    } else {
        s
    }
}

#[inline(always)]
pub fn mac_32(acc: i32, hi1: i16, lo1: i16, hi2: i16, lo2: i16, o: &mut bool) -> i32 {
    let acc = l_mac(acc, hi1, hi2, o);
    let p = mult(hi1, lo2, o);
    let acc = l_mac(acc, p, 1, o);
    let p = mult(lo1, hi2, o);
    l_mac(acc, p, 1, o)
}

#[inline(always)]
pub fn mac_32_16(acc: i32, hi: i16, lo: i16, n: i16, o: &mut bool) -> i32 {
    let acc = l_mac(acc, hi, n, o);
    let p = mult(lo, n, o);
    l_mac(acc, p, 1, o)
}

/// Splits a 32-bit value into hi and lo (lo = 15 bits).
#[inline(always)]
pub fn l_extract(a: i32) -> (i16, i16) {
    let hi = a >> 16;
    (hi as i16, ((a >> 1).wrapping_sub(hi << 15)) as i16)
}

#[inline(always)]
pub fn l_comp(hi: i16, lo: i16, o: &mut bool) -> i32 {
    l_mac((hi as i32) << 16, lo, 1, o)
}

pub fn div_32(num: i32, den_hi: i16, den_lo: i16, o: &mut bool) -> i32 {
    let approx = div_s(0x3fff, den_hi);
    let r = mpy_32_16(den_hi, den_lo, approx, o);
    let r = 0x7fff_ffffi32.wrapping_sub(r);
    let hi = (r >> 16) as i16;
    let lo = ((r >> 1) - ((hi as i32) << 15)) as i16;
    let r = mpy_32_16(hi, lo, approx, o);
    let hi = (r >> 16) as i16;
    let lo = ((r >> 1) - ((hi as i32) << 15)) as i16;
    let n_hi = (num >> 16) as i16;
    let n_lo = ((num >> 1) - ((n_hi as i32) << 15)) as i16;
    let r = mpy_32(n_hi, n_lo, hi, lo, o);
    l_shl(r, 2, o)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm_l_ref(mut x: i32) -> i16 {
        let mut n = 0;
        if x != 0 {
            let y = x.wrapping_sub((x < 0) as i32);
            x = y ^ (y >> 31);
            while 0x4000_0000 & x == 0 {
                n += 1;
                if 0x2000_0000 & x != 0 {
                    break;
                }
                n += 1;
                if 0x1000_0000 & x != 0 {
                    break;
                }
                n += 1;
                if 0x0800_0000 & x != 0 {
                    break;
                }
                n += 1;
                x <<= 4;
            }
        }
        n
    }

    #[test]
    fn norms() {
        for &x in &[0, 1, -1, 2, -2, 3, 0x4000_0000, -0x4000_0000, MIN_32, MAX_32, 12345, -12345, 0x7f, -0x80] {
            assert_eq!(norm_l(x), norm_l_ref(x), "norm_l({x})");
        }
        for x in i16::MIN..=i16::MAX {
            assert_eq!(norm_s(x), norm_l_ref((x as i32) << 16), "norm_s({x})");
        }
    }
}
