//! ESP (RFC 4303) for one direction of an SA. The outer tunnel and the inner transport-mode
//! SAs both use it; they differ only in what the payload is.

use crate::base::crypto::Keys;
use crate::base::util::Reader;

pub struct Outbound {
    pub spi: u32,
    pub keys: Keys,
    seq: u32,
}

impl Outbound {
    pub fn new(spi: u32, keys: Keys) -> Self {
        Outbound { spi, keys, seq: 0 }
    }
    /// Wraps a payload. None once the 32-bit sequence number is used up.
    pub fn seal(&mut self, next_header: u8, payload: &[u8]) -> Option<Vec<u8>> {
        self.seq = self.seq.checked_add(1)?;
        let mut p = payload.to_vec();
        let pad = self.keys.cipher.block().max(4);
        let n = (pad - (p.len() + 2) % pad) % pad;
        p.extend((1..=n).map(|i| i as u8));
        p.extend([n as u8, next_header]);
        let mut out = self.spi.to_be_bytes().to_vec();
        out.extend(self.seq.to_be_bytes());
        let body = self.keys.seal(&out, p, self.seq as u64);
        out.extend(body);
        Some(out)
    }
}

pub struct Inbound {
    pub spi: u32,
    pub keys: Keys,
    /// Replay window: the highest sequence number, and a bit for each of the 128 up to it.
    top: u32,
    seen: u128,
}

impl Inbound {
    pub fn new(spi: u32, keys: Keys) -> Self {
        Inbound { spi, keys, top: 0, seen: 0 }
    }
    fn fresh(&self, seq: u32) -> bool {
        seq != 0 && (seq > self.top || (self.top - seq < 128 && self.seen >> (self.top - seq) & 1 == 0))
    }
    /// Unwraps a packet. Returns the next header, the payload, and whether it's the newest so far.
    pub fn open(&mut self, packet: &[u8]) -> Option<(u8, Vec<u8>, bool)> {
        let mut r = Reader(packet);
        let (spi, seq) = (r.u32()?, r.u32()?);
        if spi != self.spi || !self.fresh(seq) {
            return None;
        }
        let mut p = self.keys.open(&packet[..8], r.0)?;
        // authentic from here on
        let newest = seq > self.top;
        if newest {
            self.seen = self.seen.checked_shl(seq - self.top).unwrap_or(0);
            self.top = seq;
        }
        self.seen |= 1 << (self.top - seq);
        let (next, pad) = (p.pop()?, p.pop()? as usize);
        p.truncate(p.len().checked_sub(pad)?);
        Some((next, p, newest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::crypto::{Cipher, Hash, Integ};

    #[test]
    fn replay() {
        let keys = Keys { cipher: Cipher::AesCbc(16), integ: Some(Integ { hash: Hash::Sha1, icv: 12 }), ek: vec![1; 16], ak: vec![2; 20] };
        let (mut o, mut i) = (Outbound::new(7, keys.clone()), Inbound::new(7, keys));
        let pkts: Vec<_> = (0..300).map(|n| o.seal(41, &vec![9; n]).unwrap()).collect();
        assert!(i.open(&pkts[1]).is_some());
        assert!(i.open(&pkts[0]).is_some(), "reordered");
        assert!(i.open(&pkts[0]).is_none(), "replayed");
        let (next, p, newest) = i.open(&pkts[299]).unwrap();
        assert_eq!((next, p.len(), newest), (41, 299, true));
        assert!(i.open(&pkts[10]).is_none(), "too old");
        assert!(i.open(&pkts[200]).is_some());
        assert!(i.open(&pkts[200]).is_none());
        for n in 0..20 {
            assert!(i.open(&pkts[250][..n]).is_none());
        }
    }
}
