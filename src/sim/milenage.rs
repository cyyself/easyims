//! Milenage (3GPP TS 35.206), the algorithm in test SIMs, and AKA vectors made with it.

use crate::base::crypto::{aes128_block, ct_eq, random};

pub struct Out {
    pub mac_a: [u8; 8],
    pub mac_s: [u8; 8],
    pub res: [u8; 8],
    pub ck: [u8; 16],
    pub ik: [u8; 16],
    pub ak: [u8; 6],
    pub ak_star: [u8; 6],
}

fn xor<const N: usize>(a: &[u8; N], b: &[u8; N]) -> [u8; N] {
    std::array::from_fn(|i| a[i] ^ b[i])
}

pub fn milenage(k: &[u8; 16], opc: &[u8; 16], rand: &[u8; 16], sqn: &[u8; 6], amf: &[u8; 2]) -> Out {
    let temp = aes128_block(k, &xor(rand, opc));
    // out = E(rot(x ^ opc, r) ^ c ^ extra) ^ opc
    let f = |x: [u8; 16], rot: usize, c: u8, extra: [u8; 16]| {
        let mut b = xor(&x, opc);
        b.rotate_left(rot / 8);
        b[15] ^= c;
        xor(&aes128_block(k, &xor(&b, &extra)), opc)
    };
    let mut in1 = [0; 16];
    in1[..6].copy_from_slice(sqn);
    in1[6..8].copy_from_slice(amf);
    in1.copy_within(..8, 8);
    let o1 = f(in1, 64, 0, temp);
    let o2 = f(temp, 0, 1, [0; 16]);
    let o5 = f(temp, 96, 8, [0; 16]);
    Out {
        mac_a: o1[..8].try_into().unwrap(),
        mac_s: o1[8..].try_into().unwrap(),
        res: o2[8..].try_into().unwrap(),
        ak: o2[..6].try_into().unwrap(),
        ck: f(temp, 32, 2, [0; 16]),
        ik: f(temp, 64, 4, [0; 16]),
        ak_star: o5[..6].try_into().unwrap(),
    }
}

/// An authentication vector: what the network needs to challenge a SIM once.
#[derive(Clone)]
pub struct Vector {
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub res: Vec<u8>,
    pub ck: [u8; 16],
    pub ik: [u8; 16],
}

pub const AMF: [u8; 2] = [0x80, 0];

pub fn vector(k: &[u8; 16], opc: &[u8; 16], sqn: u64) -> Vector {
    let rand = random();
    let sqn: [u8; 6] = sqn.to_be_bytes()[2..].try_into().unwrap();
    let o = milenage(k, opc, &rand, &sqn, &AMF);
    let mut autn = [0; 16];
    autn[..6].copy_from_slice(&xor(&sqn, &o.ak));
    autn[6..8].copy_from_slice(&AMF);
    autn[8..].copy_from_slice(&o.mac_a);
    Vector { rand, autn, res: o.res.to_vec(), ck: o.ck, ik: o.ik }
}

/// The SIM's own SQN from an AUTS, or None if the AUTS isn't from this SIM.
pub fn check_auts(k: &[u8; 16], opc: &[u8; 16], rand: &[u8; 16], auts: &[u8; 14]) -> Option<u64> {
    let hidden: [u8; 6] = auts[..6].try_into().unwrap();
    let ak_star = milenage(k, opc, rand, &[0; 6], &[0; 2]).ak_star;
    let sqn = xor(&hidden, &ak_star);
    // resynchronisation uses AMF 0000
    let o = milenage(k, opc, rand, &sqn, &[0; 2]);
    ct_eq(&o.mac_s, &auts[6..]).then(|| sqn.iter().fold(0, |n, b| n << 8 | *b as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::util::unhex;

    #[test]
    fn ts_35_208_test_set_1() {
        let a = |s| <[u8; 16]>::try_from(unhex(s).unwrap()).unwrap();
        let o = milenage(
            &a("465b5ce8b199b49faa5f0a2ee238a6bc"), &a("cd63cb71954a9f4e48a5994e37a02baf"),
            &a("23553cbe9637a89d218ae64dae47bf35"), &[0xff, 0x9b, 0xb4, 0xd0, 0xb6, 0x07], &[0xb9, 0xb9],
        );
        assert_eq!(o.mac_a[..], unhex("4a9ffac354dfafb3").unwrap());
        assert_eq!(o.mac_s[..], unhex("01cfaf9ec4e871e9").unwrap());
        assert_eq!(o.res[..], unhex("a54211d5e3ba50bf").unwrap());
        assert_eq!(o.ck[..], unhex("b40ba9a3c58b2a05bbf0d987b21bf8cb").unwrap());
        assert_eq!(o.ik[..], unhex("f769bcd751044604127672711c6d3441").unwrap());
        assert_eq!(o.ak[..], unhex("aa689c648370").unwrap());
        assert_eq!(o.ak_star[..], unhex("451e8beca43b").unwrap());
    }

    #[test]
    fn auts() {
        let (k, opc, rand) = (random(), random(), random());
        let sqn = [0, 0, 0, 1, 2, 3];
        let o = milenage(&k, &opc, &rand, &sqn, &[0; 2]);
        let mut auts = [0; 14];
        auts[..6].copy_from_slice(&xor(&sqn, &o.ak_star));
        auts[6..].copy_from_slice(&o.mac_s);
        assert_eq!(check_auts(&k, &opc, &rand, &auts), Some(0x010203));
        auts[13] ^= 1;
        assert_eq!(check_auts(&k, &opc, &rand, &auts), None);
    }
}
