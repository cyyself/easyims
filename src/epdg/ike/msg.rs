//! IKEv2 message encoding (RFC 7296) and algorithm negotiation.

use crate::base::crypto::{Cipher, Dh, Hash, Integ};
use crate::base::util::Reader;

pub const SA_INIT: u8 = 34;
pub const AUTH: u8 = 35;
pub const CREATE_CHILD: u8 = 36;
pub const INFORMATIONAL: u8 = 37;

pub const P_SA: u8 = 33;
pub const P_KE: u8 = 34;
pub const P_IDI: u8 = 35;
pub const P_IDR: u8 = 36;
pub const P_CERT: u8 = 37;
pub const P_AUTH: u8 = 39;
pub const P_NONCE: u8 = 40;
pub const P_NOTIFY: u8 = 41;
pub const P_DELETE: u8 = 42;
pub const P_TSI: u8 = 44;
pub const P_TSR: u8 = 45;
pub const P_SK: u8 = 46;
pub const P_CP: u8 = 47;
pub const P_EAP: u8 = 48;
pub const P_SKF: u8 = 53;

pub const N_INVALID_SYNTAX: u16 = 7;
pub const N_NO_PROPOSAL: u16 = 14;
pub const N_INVALID_KE: u16 = 17;
pub const N_AUTH_FAILED: u16 = 24;
pub const N_NO_ADDITIONAL_SAS: u16 = 35;
pub const N_ADDRESS_FAILURE: u16 = 36;
pub const N_TS_UNACCEPTABLE: u16 = 38;
pub const N_CHILD_SA_NOT_FOUND: u16 = 44;
pub const N_NATD_SRC: u16 = 16388;
pub const N_NATD_DST: u16 = 16389;
pub const N_COOKIE: u16 = 16390;
pub const N_REKEY_SA: u16 = 16393;
pub const N_MOBIKE: u16 = 16396;
pub const N_UPDATE_ADDRESSES: u16 = 16400;
pub const N_COOKIE2: u16 = 16401;
pub const N_FRAGMENTATION: u16 = 16430;
pub const N_SIGNATURE_HASH: u16 = 16431;

pub const PROTO_IKE: u8 = 1;
pub const PROTO_ESP: u8 = 3;

pub const INITIATOR: u8 = 0x08;
pub const RESPONSE: u8 = 0x20;

#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub spi_i: u64,
    pub spi_r: u64,
    pub next: u8,
    pub exchange: u8,
    pub flags: u8,
    pub id: u32,
}

impl Header {
    pub const LEN: usize = 28;
    /// Parses the header. The length field must match the datagram.
    pub fn parse(d: &[u8]) -> Option<Header> {
        let mut r = Reader(d);
        let (spi_i, spi_r, next, version) = (r.u64()?, r.u64()?, r.u8()?, r.u8()?);
        let h = Header { spi_i, spi_r, next, exchange: r.u8()?, flags: r.u8()?, id: r.u32()? };
        (version >> 4 == 2 && r.u32()? as usize == d.len()).then_some(h)
    }
    pub fn build(&self, body_len: usize) -> Vec<u8> {
        let mut v = self.spi_i.to_be_bytes().to_vec();
        v.extend(self.spi_r.to_be_bytes());
        v.extend([self.next, 0x20, self.exchange, self.flags]);
        v.extend(self.id.to_be_bytes());
        v.extend(((Self::LEN + body_len) as u32).to_be_bytes());
        v
    }
}

/// The payloads of a message: (type, body).
#[derive(Default)]
pub struct Payloads(pub Vec<(u8, Vec<u8>)>);

impl Payloads {
    pub fn parse(mut next: u8, body: &[u8]) -> Option<Payloads> {
        let mut r = Reader(body);
        let mut out = vec![];
        while next != 0 {
            if out.len() >= 64 {
                return None;
            }
            let (n, _critical, len) = (r.u8()?, r.u8()?, r.u16()? as usize);
            out.push((next, r.take(len.checked_sub(4)?)?.to_vec()));
            next = n;
        }
        Some(Payloads(out))
    }
    pub fn first(&self) -> u8 {
        self.0.first().map_or(0, |p| p.0)
    }
    pub fn build(&self) -> Vec<u8> {
        let mut out = vec![];
        for (i, (_, body)) in self.0.iter().enumerate() {
            out.extend([self.0.get(i + 1).map_or(0, |p| p.0), 0]);
            out.extend(((body.len() + 4) as u16).to_be_bytes());
            out.extend(body);
        }
        out
    }
    pub fn get(&self, t: u8) -> Option<&[u8]> {
        self.0.iter().find(|p| p.0 == t).map(|p| &p.1[..])
    }
    pub fn add(&mut self, t: u8, body: impl Into<Vec<u8>>) -> &mut Self {
        self.0.push((t, body.into()));
        self
    }
    pub fn notify(&mut self, t: u16, data: &[u8]) -> &mut Self {
        let mut b = vec![0, 0];
        b.extend(t.to_be_bytes());
        b.extend(data);
        self.add(P_NOTIFY, b)
    }
    /// Data of a notification: what follows the SPI.
    pub fn notification(&self, t: u16) -> Option<&[u8]> {
        self.notification_spi(t).map(|n| n.1)
    }
    pub fn notification_spi(&self, t: u16) -> Option<(&[u8], &[u8])> {
        self.0.iter().filter(|p| p.0 == P_NOTIFY).find_map(|(_, b)| {
            let mut r = Reader(b);
            let (_proto, spi_len) = (r.u8()?, r.u8()? as usize);
            (r.u16()? == t).then(|| r.take(spi_len).map(|s| (s, r.0)))?
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Transform {
    pub kind: u8,
    pub id: u16,
    pub key_bits: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct Proposal {
    pub num: u8,
    pub proto: u8,
    pub spi: Vec<u8>,
    pub transforms: Vec<Transform>,
}

pub fn parse_sa(body: &[u8]) -> Option<Vec<Proposal>> {
    let mut r = Reader(body);
    let mut out = vec![];
    while !r.is_empty() {
        let (_last, _) = (r.u8()?, r.u8()?);
        let len = r.u16()? as usize;
        let mut p = Reader(r.take(len.checked_sub(4)?)?);
        let (num, proto, spi_len, count) = (p.u8()?, p.u8()?, p.u8()? as usize, p.u8()?);
        let spi = p.take(spi_len)?.to_vec();
        let mut transforms = vec![];
        for _ in 0..count {
            let (_last, _) = (p.u8()?, p.u8()?);
            let len = p.u16()? as usize;
            let mut t = Reader(p.take(len.checked_sub(4)?)?);
            let (kind, _, id) = (t.u8()?, t.u8()?, t.u16()?);
            let mut key_bits = None;
            while !t.is_empty() {
                let (a, v) = (t.u16()?, t.u16()?);
                if a == 0x800e {
                    key_bits = Some(v);
                } else if a & 0x8000 == 0 {
                    t.take(v as usize)?;
                }
            }
            transforms.push(Transform { kind, id, key_bits });
        }
        out.push(Proposal { num, proto, spi, transforms });
    }
    Some(out)
}

pub fn build_sa(p: &Proposal) -> Vec<u8> {
    let mut ts = vec![];
    for (i, t) in p.transforms.iter().enumerate() {
        let last = if i + 1 == p.transforms.len() { 0 } else { 3 };
        ts.extend([last, 0, 0, if t.key_bits.is_some() { 12 } else { 8 }, t.kind, 0]);
        ts.extend(t.id.to_be_bytes());
        if let Some(k) = t.key_bits {
            ts.extend([0x80, 0x0e]);
            ts.extend(k.to_be_bytes());
        }
    }
    let mut out = vec![0, 0];
    out.extend(((8 + p.spi.len() + ts.len()) as u16).to_be_bytes());
    out.extend([p.num, p.proto, p.spi.len() as u8, p.transforms.len() as u8]);
    out.extend(&p.spi);
    out.extend(ts);
    out
}

const ENCR: u8 = 1;
const PRF: u8 = 2;
const INTEG: u8 = 3;
const DH: u8 = 4;
const ESN: u8 = 5;

fn cipher(t: &Transform) -> Option<Cipher> {
    let bytes = match t.key_bits {
        None | Some(128) => 16,
        Some(192) => 24,
        Some(256) => 32,
        _ => return None,
    };
    match t.id {
        3 => Some(Cipher::Des3),
        12 => Some(Cipher::AesCbc(bytes)),
        20 => Some(Cipher::AesGcm(bytes)),
        _ => None,
    }
}

fn integ(id: u16) -> Option<Integ> {
    let (hash, icv) = match id {
        1 => (Hash::Md5, 12),
        2 => (Hash::Sha1, 12),
        12 => (Hash::Sha256, 16),
        13 => (Hash::Sha384, 24),
        14 => (Hash::Sha512, 32),
        _ => return None,
    };
    Some(Integ { hash, icv })
}

fn prf(id: u16) -> Option<Hash> {
    Some(match id {
        1 => Hash::Md5,
        2 => Hash::Sha1,
        5 => Hash::Sha256,
        6 => Hash::Sha384,
        7 => Hash::Sha512,
        _ => return None,
    })
}

/// The algorithms both sides will use.
#[derive(Clone)]
pub struct Suite {
    pub cipher: Cipher,
    pub integ: Option<Integ>,
    /// Only for IKE.
    pub prf: Option<Hash>,
    pub group: Option<u16>,
    /// What to send back: the chosen transforms, with the phone's SPI still in it.
    pub reply: Proposal,
}

/// Picks the first proposal we support, and in it the first algorithm of each kind: the phone's
/// preference. If the phone already sent a key for group `ke`, that group goes first. `dh` is
/// whether this exchange can have Diffie-Hellman: not for the ESP SA of IKE_AUTH.
pub fn choose(offers: &[Proposal], proto: u8, ke: Option<u16>, dh: bool) -> Option<Suite> {
    offers.iter().filter(|p| p.proto == proto).find_map(|p| {
        let of = |kind| p.transforms.iter().filter(move |t| t.kind == kind);
        let has = |kind| of(kind).next().is_some();
        let mut reply = Proposal { transforms: vec![], ..p.clone() };
        let (e, cipher) = of(ENCR).find_map(|t| Some((t, cipher(t)?)))?;
        reply.transforms.push(e.clone());
        let mut suite_prf = None;
        if proto == PROTO_IKE {
            let (t, h) = of(PRF).find_map(|t| Some((t, prf(t.id)?)))?;
            reply.transforms.push(t.clone());
            suite_prf = Some(h);
        }
        let mut suite_integ = None;
        if !cipher.is_aead() {
            let (t, i) = of(INTEG).find_map(|t| Some((t, integ(t.id)?)))?;
            reply.transforms.push(t.clone());
            suite_integ = Some(i);
        }
        let mut group = None;
        if dh && (proto == PROTO_IKE || has(DH)) {
            let none = || of(DH).find(|t| t.id == 0 && proto == PROTO_ESP);
            let t = of(DH).find(|t| Some(t.id) == ke && Dh::supported(t.id))
                .or_else(|| none().filter(|_| ke.is_none()))
                .or_else(|| of(DH).find(|t| Dh::supported(t.id)))
                .or_else(none)?;
            reply.transforms.push(t.clone());
            group = Some(t.id).filter(|g| *g != 0);
        }
        if proto == PROTO_ESP && has(ESN) {
            reply.transforms.push(of(ESN).find(|t| t.id == 0)?.clone());
        }
        Some(Suite { cipher, integ: suite_integ, prf: suite_prf, group, reply })
    })
}

/// A traffic selector for IPv6.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Ts {
    /// 0 is all.
    pub proto: u8,
    pub ports: (u16, u16),
    pub addrs: (u128, u128),
}

impl Ts {
    pub const ALL: Ts = Ts { proto: 0, ports: (0, 0xffff), addrs: (0, u128::MAX) };

    fn covers(&self, o: &Ts) -> bool {
        (self.proto == 0 || self.proto == o.proto)
            && self.ports.0 <= o.ports.0 && o.ports.1 <= self.ports.1
            && self.addrs.0 <= o.addrs.0 && o.addrs.1 <= self.addrs.1
    }
}

/// What's left of the proposed selectors within a range of addresses.
pub fn narrow(proposed: &[Ts], from: u128, to: u128) -> Vec<Ts> {
    let mut out: Vec<Ts> = vec![];
    for t in proposed {
        let t = Ts { addrs: (from.max(t.addrs.0), to.min(t.addrs.1)), ..*t };
        // phones may put one for a particular packet before the one that includes it
        if t.addrs.0 <= t.addrs.1 && !out.iter().any(|o| o.covers(&t)) {
            out.retain(|o| !t.covers(o));
            out.push(t);
        }
    }
    out
}

pub fn build_ts(ts: &[Ts]) -> Vec<u8> {
    let mut v = vec![ts.len() as u8, 0, 0, 0];
    for t in ts {
        v.extend([8, t.proto, 0, 40]);
        v.extend(t.ports.0.to_be_bytes());
        v.extend(t.ports.1.to_be_bytes());
        v.extend(t.addrs.0.to_be_bytes());
        v.extend(t.addrs.1.to_be_bytes());
    }
    v
}

/// The IPv6 selectors in a traffic selector payload.
pub fn parse_ts(body: &[u8]) -> Option<Vec<Ts>> {
    let mut r = Reader(body);
    let n = r.u8()?;
    r.take(3)?;
    let mut out = vec![];
    for _ in 0..n {
        let (t, proto, len) = (r.u8()?, r.u8()?, r.u16()? as usize);
        let b = r.take(len.checked_sub(4)?)?;
        if t == 8 && b.len() == 36 {
            let a = |i: usize| u128::from_be_bytes(b[i..i + 16].try_into().unwrap());
            let port = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
            out.push(Ts { proto, ports: (port(0), port(2)), addrs: (a(4), a(20)) });
        }
    }
    Some(out)
}
