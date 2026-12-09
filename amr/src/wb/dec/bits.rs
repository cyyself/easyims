//! Reading parameters from the unpacked bit array (get_amr_wb_bits.cpp). The C keeps each bit
//! as an int16 that is `BIT_1` (127) or 0; here as a bool.

pub(super) const MAX_BITS: usize = 477;

pub(super) struct Bits<'a> {
    bits: &'a [bool; MAX_BITS],
    pos: usize,
}

impl<'a> Bits<'a> {
    pub(super) fn new(bits: &'a [bool; MAX_BITS]) -> Self {
        Bits { bits, pos: 0 }
    }

    #[inline]
    pub(super) fn bit(&mut self) -> i16 {
        let b = self.bits.get(self.pos).copied().unwrap_or(false);
        self.pos += 1;
        b as i16
    }

    /// Serial_parm: `n` bits, MSB first.
    pub(super) fn parm(&mut self, n: u32) -> i16 {
        let mut v: i16 = 0;
        for _ in 0..n {
            v = (v << 1) | self.bit();
        }
        v
    }
}
