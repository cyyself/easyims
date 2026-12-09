//! The virtual SIM: Milenage and the sequence number check of TS 33.102 annex C.

use crate::sim::milenage::milenage;

#[derive(Clone)]
pub struct Sim {
    pub imsi: String,
    ki: [u8; 16],
    opc: [u8; 16],
    /// The highest SQN accepted at each index (its low 5 bits).
    pub sqn: [u64; 32],
}

impl std::fmt::Debug for Sim {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Sim {{ imsi: {} }}", self.imsi) // never the keys
    }
}

#[derive(Debug, PartialEq)]
pub enum Answer {
    Ok { res: Vec<u8>, ck: [u8; 16], ik: [u8; 16] },
    /// The network's SQN is too old: resynchronise with this AUTS.
    Sync { auts: Vec<u8> },
    /// Not our network: the MAC in AUTN is wrong.
    BadMac,
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

/// SQN arrays are saved as 32 numbers joined by commas.
pub fn sqn_to_string(s: &[u64; 32]) -> String {
    s.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(",")
}

pub fn sqn_from_string(s: &str) -> [u64; 32] {
    let mut out = [0; 32];
    for (i, n) in s.split(',').take(32).enumerate() {
        out[i] = n.trim().parse().unwrap_or(0) & 0xffff_ffff_ffff;
    }
    out
}

impl Sim {
    pub fn new(imsi: &str, ki: &[u8], opc: &[u8]) -> Option<Sim> {
        if !(6..=15).contains(&imsi.len()) || !imsi.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(Sim { imsi: imsi.into(), ki: ki.try_into().ok()?, opc: opc.try_into().ok()?, sqn: [0; 32] })
    }

    /// Runs AUTHENTICATE. On success the SQN moves: save it before using the answer.
    pub fn authenticate(&mut self, rand: &[u8], autn: &[u8]) -> Answer {
        let (Ok(rand), Ok(autn)) = (<[u8; 16]>::try_from(rand), <[u8; 16]>::try_from(autn)) else { return Answer::BadMac };
        let ak = milenage(&self.ki, &self.opc, &rand, &[0; 6], &[0; 2]).ak;
        let sqn: [u8; 6] = xor(&autn[..6], &ak).try_into().unwrap();
        let o = milenage(&self.ki, &self.opc, &rand, &sqn, &autn[6..8].try_into().unwrap());
        if !crate::base::crypto::ct_eq(&o.mac_a, &autn[8..]) {
            return Answer::BadMac;
        }
        let n = sqn.iter().fold(0u64, |n, b| n << 8 | *b as u64);
        let ind = (n & 31) as usize;
        let highest = *self.sqn.iter().max().unwrap();
        // annex C.2: newer than the last one at this index, and not too far behind the newest
        if n <= self.sqn[ind] || (n >> 5) + (1 << 28) < highest >> 5 {
            let ms: [u8; 6] = highest.to_be_bytes()[2..].try_into().unwrap();
            // resynchronisation uses AMF 0000
            let r = milenage(&self.ki, &self.opc, &rand, &ms, &[0; 2]);
            return Answer::Sync { auts: [xor(&ms, &o.ak_star), r.mac_s.to_vec()].concat() };
        }
        self.sqn[ind] = n;
        Answer::Ok { res: o.res.to_vec(), ck: o.ck, ik: o.ik }
    }

    /// MCC and MNC, given the MNC's length (2 or 3).
    pub fn plmn(&self, mnc_len: usize) -> (String, String) {
        let l = if mnc_len == 3 { 3 } else { 2 };
        (self.imsi[..3].to_string(), self.imsi[3..3 + l].to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::milenage::{check_auts, vector};

    #[test]
    fn against_the_network_side() {
        let (k, opc) = (crate::base::crypto::random::<16>(), crate::base::crypto::random::<16>());
        let mut s = Sim::new("001010000000001", &k, &opc).unwrap();
        let v = vector(&k, &opc, 32);
        let Answer::Ok { res, ck, ik } = s.authenticate(&v.rand, &v.autn) else { panic!() };
        assert_eq!((res, ck, ik), (v.res.clone(), v.ck, v.ik));
        // the same again is a replay: AUTS tells the network our SQN
        let Answer::Sync { auts } = s.authenticate(&v.rand, &v.autn) else { panic!() };
        assert_eq!(check_auts(&k, &opc, &v.rand, &auts.try_into().unwrap()), Some(32));
        // another index is fine even if lower
        let x = vector(&k, &opc, 1);
        assert!(matches!(s.authenticate(&x.rand, &x.autn), Answer::Ok { .. }));
        let w = vector(&k, &opc, 33);
        assert!(matches!(s.authenticate(&w.rand, &w.autn), Answer::Ok { .. }));
        let mut bad = vector(&k, &opc, 64).autn;
        bad[15] ^= 1;
        assert_eq!(s.authenticate(&v.rand, &bad), Answer::BadMac);
        assert_eq!(s.authenticate(&v.rand, &bad[..3]), Answer::BadMac);
    }

    #[test]
    fn sqn_text() {
        let mut a = [0; 32];
        a[3] = 99;
        assert_eq!(sqn_from_string(&sqn_to_string(&a)), a);
        assert_eq!(sqn_from_string("x,7")[1], 7);
    }
}
