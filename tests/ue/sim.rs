//! The SIM card: Milenage and the SQN check.

use aes::cipher::{BlockCipherEncrypt, KeyInit};

#[derive(Clone)]
pub struct Sim {
    pub imsi: String,
    pub ki: Vec<u8>,
    pub opc: Vec<u8>,
    pub sqn: u64,
}

pub enum Answer {
    Ok { res: Vec<u8>, ck: Vec<u8>, ik: Vec<u8> },
    /// The network's SQN is too old.
    Sync { auts: Vec<u8> },
    /// Not our network.
    BadMac,
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

impl Sim {
    /// RUN GSM ALGORITHM on a USIM: SRES and Kc from RES, CK and IK (TS 33.102 6.8.1.2).
    pub fn gsm(&self, rand: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let res = &self.out(rand, 0, 1)[8..];
        let (ck, ik) = (self.out(rand, 4, 2), self.out(rand, 8, 4));
        let sres = (0..4).map(|i| res[i] ^ res[4 + i]).collect();
        let kc = (0..8).map(|i| ck[i] ^ ck[8 + i] ^ ik[i] ^ ik[8 + i]).collect();
        (sres, kc)
    }

    fn e(&self, x: &[u8]) -> Vec<u8> {
        let mut b = aes::cipher::Block::<aes::Aes128>::default();
        b.copy_from_slice(x);
        aes::Aes128::new_from_slice(&self.ki).unwrap().encrypt_block(&mut b);
        b.to_vec()
    }
    /// OUT2..OUT5 of TS 35.206 section 4.1
    fn out(&self, rand: &[u8], rot_bytes: usize, c: u8) -> Vec<u8> {
        let temp = self.e(&xor(rand, &self.opc));
        let t = xor(&temp, &self.opc);
        let mut r: Vec<u8> = (0..16).map(|i| t[(i + rot_bytes) % 16]).collect();
        r[15] ^= c;
        xor(&self.e(&r), &self.opc)
    }
    fn f1(&self, rand: &[u8], sqn: &[u8], amf: &[u8]) -> Vec<u8> {
        let temp = self.e(&xor(rand, &self.opc));
        let half = [sqn, amf].concat();
        let t = xor(&[&half[..], &half].concat(), &self.opc);
        let r: Vec<u8> = (0..16).map(|i| t[(i + 8) % 16]).collect();
        xor(&self.e(&xor(&r, &temp)), &self.opc)
    }
    /// The network's half: a challenge, its expected answer, CK and IK.
    pub fn challenge(&self, rand: &[u8], sqn: u64) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let (sqn, amf) = (sqn.to_be_bytes()[2..].to_vec(), [0x80, 0]);
        let o2 = self.out(rand, 0, 1);
        let autn = [&xor(&sqn, &o2[..6])[..], &amf, &self.f1(rand, &sqn, &amf)[..8]].concat();
        (autn, o2[8..].to_vec(), self.out(rand, 4, 2), self.out(rand, 8, 4))
    }
    pub fn sqn_from_auts(&self, rand: &[u8], auts: &[u8]) -> u64 {
        let ms = xor(&auts[..6], &self.out(rand, 12, 8)[..6]);
        assert_eq!(self.f1(rand, &ms, &[0, 0])[8..], auts[6..]);
        ms.iter().fold(0, |n, b| n * 256 + *b as u64)
    }
    pub fn authenticate(&mut self, rand: &[u8], autn: &[u8]) -> Answer {
        let o2 = self.out(rand, 0, 1);
        let sqn = xor(&autn[..6], &o2[..6]);
        if self.f1(rand, &sqn, &autn[6..8])[..8] != autn[8..16] {
            return Answer::BadMac;
        }
        let n = sqn.iter().fold(0u64, |n, b| n * 256 + *b as u64);
        // simplified TS 33.102 Annex C: SEQ must grow
        if n / 32 <= self.sqn / 32 {
            let ms = self.sqn.to_be_bytes()[2..].to_vec();
            let ak_star = &self.out(rand, 12, 8)[..6];
            let mac_s = &self.f1(rand, &ms, &[0, 0])[8..];
            return Answer::Sync { auts: [&xor(&ms, ak_star), mac_s].concat() };
        }
        self.sqn = n;
        Answer::Ok { res: o2[8..].to_vec(), ck: self.out(rand, 4, 2), ik: self.out(rand, 8, 4) }
    }
}
