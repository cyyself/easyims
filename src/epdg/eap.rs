//! EAP-AKA (RFC 4187) and EAP-AKA' (RFC 9048), server side, full authentication only. For
//! RADIUS (Wi-Fi) also EAP-SIM (RFC 4186), with GSM triplets made from Milenage by the
//! conversion functions of TS 33.102 6.8.1.2. Never at the ePDG: 3GPP forbids it there, and it's
//! weak (64-bit keys, and the phone can't tell the network is real).

use crate::base::crypto::{ct_eq, Hash};
use crate::sim::milenage::Vector;
use crate::sim::store::{AuthSource, Service};
use crate::base::util::Reader;

const REQUEST: u8 = 1;
const RESPONSE: u8 = 2;
const SUCCESS: u8 = 3;
const FAILURE: u8 = 4;
const T_NAK: u8 = 3;
pub const T_AKA: u8 = 23;
pub const T_AKA_PRIME: u8 = 50;
pub const T_SIM: u8 = 18;
const S_SIM_START: u8 = 10;
const S_SIM_CHALLENGE: u8 = 11;
const AT_NONCE_MT: u8 = 7;
const AT_VERSION_LIST: u8 = 15;
const AT_SELECTED_VERSION: u8 = 16;
const S_CHALLENGE: u8 = 1;
const S_SYNC_FAILURE: u8 = 4;
const S_IDENTITY: u8 = 5;
const AT_RAND: u8 = 1;
const AT_AUTN: u8 = 2;
const AT_RES: u8 = 3;
const AT_AUTS: u8 = 4;
const AT_PERMANENT_ID_REQ: u8 = 10;
const AT_MAC: u8 = 11;
const AT_IDENTITY: u8 = 14;
const AT_KDF_INPUT: u8 = 23;
const AT_KDF: u8 = 24;

/// Name of the access network, from TS 24.302 for Wi-Fi. EAP-AKA' binds its keys to it.
const NETWORK: &[u8] = b"WLAN";

pub struct AkaKeys {
    pub k_aut: Vec<u8>,
    pub msk: Vec<u8>,
}

/// The FIPS 186-2 generator as RFC 4187 section 7 uses it: SHA-1's compression function, no padding.
fn fips186_prf(mk: &[u8], n: usize) -> Vec<u8> {
    use num_bigint::BigUint;
    let mut xkey = BigUint::from_bytes_be(mk);
    let modulus = BigUint::from(1u8) << 160u32;
    let mut out = Vec::new();
    while out.len() < n {
        let mut block = [0u8; 64];
        let x = xkey.to_bytes_be();
        block[20 - x.len()..20].copy_from_slice(&x);
        let mut h = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
        sha1::block_api::compress(&mut h, &[block]);
        let w: Vec<u8> = h.iter().flat_map(|v| v.to_be_bytes()).collect();
        xkey = (xkey + 1u8 + BigUint::from_bytes_be(&w)) % &modulus;
        out.extend(w);
    }
    out.truncate(n);
    out
}

pub fn aka_keys(identity: &[u8], v: &Vector) -> AkaKeys {
    let mk = crate::base::crypto::sha1(&[identity, &v.ik, &v.ck].concat());
    let k = fips186_prf(&mk, 16 + 16 + 64);
    AkaKeys { k_aut: k[16..32].to_vec(), msk: k[32..96].to_vec() }
}

pub fn aka_prime_keys(identity: &[u8], v: &Vector, network: &[u8]) -> AkaKeys {
    // TS 33.402 Annex A: CK' | IK' from CK, IK, the network name and SQN xor AK
    let key = [v.ck, v.ik].concat();
    let len = (network.len() as u16).to_be_bytes();
    let ck_ik = Hash::Sha256.hmac(&key, &[&[0x20], network, &len, &v.autn[..6], &[0, 6]]);
    let (ck, ik) = ck_ik.split_at(16);
    let mk = Hash::Sha256.prf_plus(&[ik, ck].concat(), &[b"EAP-AKA'", identity].concat(), 16 + 32 + 32 + 64);
    AkaKeys { k_aut: mk[16..48].to_vec(), msk: mk[80..144].to_vec() }
}

/// The IMSI in an identity such as 0001010000000001@nai.epc.mnc001.mcc001.3gppnetwork.org.
/// None for pseudonyms, which have other leading digits.
pub fn imsi(identity: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(identity).ok()?;
    let user = s.split('@').next()?;
    if !user.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match (user.len(), user.as_bytes().first()?) {
        (16, b'0' | b'1' | b'6') => Some(user[1..].to_string()),
        (15, _) => Some(user.to_string()),
        _ => None,
    }
}

pub enum Step {
    /// Send this EAP packet to the phone and wait for its answer.
    Send(Vec<u8>),
    /// The SIM is real: send EAP-Success. The MSK authenticates the IKE SA.
    Done { packet: Vec<u8>, imsi: String, msk: Vec<u8> },
    Fail { packet: Vec<u8>, reason: &'static str },
}

/// GSM's SRES and Kc from a UMTS vector (TS 33.102 6.8.1.2, c2 and c3).
pub fn gsm(v: &Vector) -> ([u8; 4], [u8; 8]) {
    let mut res = [0u8; 16];
    res[..v.res.len().min(16)].copy_from_slice(&v.res[..v.res.len().min(16)]);
    let sres = std::array::from_fn(|i| res[i] ^ res[4 + i] ^ res[8 + i] ^ res[12 + i]);
    let kc = std::array::from_fn(|i| v.ck[i] ^ v.ck[8 + i] ^ v.ik[i] ^ v.ik[8 + i]);
    (sres, kc)
}

/// EAP-SIM's keys (RFC 4186 section 7). Returns K_aut and MSK.
pub fn sim_keys(identity: &[u8], kcs: &[[u8; 8]], nonce_mt: &[u8], versions: &[u8], selected: &[u8]) -> AkaKeys {
    let kc: Vec<u8> = kcs.iter().flatten().copied().collect();
    let mk = crate::base::crypto::sha1(&[identity, &kc, nonce_mt, versions, selected].concat());
    let k = fips186_prf(&mk, 16 + 16 + 64);
    AkaKeys { k_aut: k[16..32].to_vec(), msk: k[32..96].to_vec() }
}

/// An EAP-SIM conversation, between Start and Challenge.
struct SimState {
    nonce_mt: Vec<u8>,
    imsi: String,
    keys: Option<AkaKeys>,
    sres: Vec<u8>,
}

pub struct Eap {
    identity: Vec<u8>,
    method: u8,
    /// EAP-SIM is allowed: over RADIUS, never at the ePDG.
    sim_ok: bool,
    /// What the SIM is logging in for: it must be allowed to.
    service: Service,
    sim: Option<SimState>,
    id: u8,
    sent: Option<Sent>,
    asked_identity: bool,
    switched: bool,
    challenges: u8,
}

struct Sent {
    v: Vector,
    keys: AkaKeys,
    imsi: String,
}

impl Eap {
    pub fn new(identity: &[u8]) -> Eap {
        let prime = matches!(identity.first(), Some(b'6' | b'7' | b'8'));
        Eap {
            identity: identity.to_vec(),
            method: if prime { T_AKA_PRIME } else { T_AKA },
            sim_ok: false,
            service: Service::VoWifi,
            sim: None,
            id: crate::base::crypto::random::<1>()[0],
            sent: None,
            asked_identity: false,
            switched: false,
            challenges: 0,
        }
    }

    /// Also EAP-SIM, for phones and Wi-Fi access points that ask for it: for RADIUS only.
    pub fn with_sim(identity: &[u8]) -> Eap {
        let mut e = Eap::new(identity);
        e.sim_ok = true;
        // 3GPP's EAP-SIM identities start with 1 (TS 23.003 19.3.2)
        if identity.first() == Some(&b'1') {
            e.method = T_SIM;
        }
        e
    }

    /// What the login is for: Wi-Fi Calling unless said otherwise.
    pub fn for_service(mut self, s: Service) -> Eap {
        self.service = s;
        self
    }

    /// Refuses a SIM whose switch for this service is off, before any challenge.
    fn refused(&self, auth: &mut dyn AuthSource, imsi: &str) -> Option<Step> {
        if auth.allowed(imsi, self.service) {
            return None;
        }
        Some(self.fail(match self.service {
            Service::Wifi => "Wi-Fi login is off for this SIM",
            Service::VoLte => "VoLTE is off for this SIM",
            Service::VoWifi => "Wi-Fi Calling is off for this SIM",
        }))
    }

    pub fn start(&mut self, auth: &mut dyn AuthSource) -> Step {
        if self.method == T_SIM {
            return self.sim_start(false);
        }
        match imsi(&self.identity) {
            Some(i) => self.challenge(auth, i),
            None => self.ask_identity(),
        }
    }

    fn packet(&mut self, subtype: u8, attrs: &[u8]) -> Vec<u8> {
        self.id = self.id.wrapping_add(1);
        let len = (8 + attrs.len()) as u16;
        let mut p = vec![REQUEST, self.id];
        p.extend(len.to_be_bytes());
        p.extend([self.method, subtype, 0, 0]);
        p.extend(attrs);
        p
    }

    fn fail(&self, reason: &'static str) -> Step {
        Step::Fail { packet: vec![FAILURE, self.id, 0, 4], reason }
    }

    fn ask_identity(&mut self) -> Step {
        if std::mem::replace(&mut self.asked_identity, true) {
            return self.fail("the phone didn't give its IMSI");
        }
        Step::Send(self.packet(S_IDENTITY, &[AT_PERMANENT_ID_REQ, 1, 0, 0]))
    }

    fn challenge(&mut self, auth: &mut dyn AuthSource, imsi: String) -> Step {
        self.challenges += 1;
        if self.challenges > 3 {
            return self.fail("the SIM rejected three challenges");
        }
        if let Some(r) = self.refused(auth, &imsi) {
            return r;
        }
        let Some(v) = auth.vector(&imsi) else {
            return self.fail("unknown IMSI: is this SIM in `easyims sim list`?");
        };
        let mut a = vec![AT_RAND, 5, 0, 0];
        a.extend(v.rand);
        a.extend([AT_AUTN, 5, 0, 0]);
        a.extend(v.autn);
        let keys = if self.method == T_AKA_PRIME {
            a.extend([AT_KDF, 1, 0, 1]);
            a.extend([AT_KDF_INPUT, 1 + NETWORK.len().div_ceil(4) as u8]);
            a.extend((NETWORK.len() as u16).to_be_bytes());
            a.extend(NETWORK);
            aka_prime_keys(&self.identity, &v, NETWORK)
        } else {
            aka_keys(&self.identity, &v)
        };
        a.extend([AT_MAC, 5, 0, 0]);
        a.extend([0; 16]);
        let mut p = self.packet(S_CHALLENGE, &a);
        let mac = self.mac(&keys.k_aut, &p);
        let at = p.len() - 16;
        p[at..].copy_from_slice(&mac);
        self.sent = Some(Sent { v, keys, imsi });
        Step::Send(p)
    }

    fn mac(&self, k_aut: &[u8], packet: &[u8]) -> Vec<u8> {
        let h = if self.method == T_AKA_PRIME { Hash::Sha256 } else { Hash::Sha1 };
        h.hmac(k_aut, &[packet])[..16].to_vec()
    }

    /// The IMSI the phone gave, once it has.
    pub fn imsi(&self) -> Option<&str> {
        self.sent.as_ref().map(|s| &s.imsi[..]).or(self.sim.as_ref().map(|s| &s.imsi[..])).filter(|i| !i.is_empty())
    }

    pub fn response(&mut self, auth: &mut dyn AuthSource, p: &[u8]) -> Step {
        self.parse(auth, p).unwrap_or_else(|| self.fail("malformed EAP packet"))
    }

    fn parse(&mut self, auth: &mut dyn AuthSource, p: &[u8]) -> Option<Step> {
        let mut r = Reader(p);
        let (code, id, len) = (r.u8()?, r.u8()?, r.u16()? as usize);
        if code != RESPONSE || id != self.id || len != p.len() {
            return None;
        }
        let typ = r.u8()?;
        if typ == T_NAK {
            // the phone wants another method: the strongest it has, of ours
            let ours: &[u8] = if self.sim_ok { &[T_AKA_PRIME, T_AKA, T_SIM] } else { &[T_AKA_PRIME, T_AKA] };
            let other = ours.iter().copied().find(|m| *m != self.method && r.0.contains(m));
            let Some(other) = other.filter(|_| !self.switched && self.challenges <= 1) else {
                return Some(self.fail(if self.sim_ok { "the phone doesn't support EAP-AKA, EAP-AKA' or EAP-SIM" } else { "the phone doesn't support EAP-AKA or EAP-AKA'" }));
            };
            // start over: what the other method asked doesn't count
            (self.method, self.switched, self.asked_identity, self.sent, self.sim) = (other, true, false, None, None);
            return Some(self.start(auth));
        }
        if typ != self.method {
            return None;
        }
        if typ == T_SIM {
            return self.sim_response(auth, p, r);
        }
        let subtype = r.u8()?;
        r.take(2)?;
        // attributes: type, length in words, value. Values below exclude type and length.
        let (mut res, mut auts, mut mac, mut identity) = (None, None, None, None);
        while !r.is_empty() {
            let (t, words) = (r.u8()?, r.u8()? as usize);
            let v = r.take((words * 4).checked_sub(2)?)?;
            match t {
                AT_RES => {
                    let bits = u16::from_be_bytes(v.get(..2)?.try_into().unwrap()) as usize;
                    res = Some(v.get(2..2 + bits.div_ceil(8))?);
                }
                AT_AUTS => auts = Some(<[u8; 14]>::try_from(v).ok()?),
                AT_MAC if v.len() == 18 => mac = Some(p.len() - r.0.len() - 16),
                AT_IDENTITY => {
                    let n = u16::from_be_bytes(v.get(..2)?.try_into().unwrap()) as usize;
                    identity = Some(v.get(2..2 + n)?);
                }
                _ => {}
            }
        }
        Some(match subtype {
            S_IDENTITY if self.asked_identity && self.sent.is_none() => {
                self.identity = identity?.to_vec();
                match imsi(&self.identity) {
                    Some(i) => self.challenge(auth, i),
                    None => self.fail("the phone didn't give its IMSI"),
                }
            }
            S_CHALLENGE => {
                let s = self.sent.as_ref()?;
                let at = mac?;
                let mut copy = p.to_vec();
                copy[at..at + 16].fill(0);
                let mac_ok = ct_eq(&self.mac(&s.keys.k_aut, &copy), &p[at..at + 16]);
                let res = res?;
                if !ct_eq(res, &s.v.res) {
                    // its length says something about the card's algorithm, and nothing about the keys
                    crate::log!("eap: {} answered with a {}-byte RES; Milenage's is {}", crate::epdg::ike::who(&s.imsi, auth), res.len(), s.v.res.len());
                    return Some(self.fail("wrong answer from the SIM (RES): Ki or OPc doesn't match, or the SIM doesn't use Milenage"));
                }
                if !mac_ok {
                    // the SIM is right, and the phone made other keys from its answer
                    return Some(self.fail(if self.method == T_AKA_PRIME {
                        "the SIM's answer (RES) is right, but the phone's EAP-AKA' keys differ (AT_MAC)"
                    } else {
                        "the SIM's answer (RES) is right, but the phone's EAP-AKA keys differ (AT_MAC)"
                    }));
                }
                Step::Done { packet: vec![SUCCESS, self.id, 0, 4], imsi: s.imsi.clone(), msk: s.keys.msk.clone() }
            }
            S_SYNC_FAILURE => {
                let s = self.sent.take()?;
                if !auth.resync(&s.imsi, &s.v.rand, &auts?) {
                    return Some(self.fail("bad AUTS: Ki or OPc doesn't match"));
                }
                self.challenge(auth, s.imsi)
            }
            2 => self.fail("the SIM rejected the network: Ki or OPc doesn't match (was OPc entered as OP?)"),
            _ => self.fail("the phone reported an EAP error"),
        })
    }
}

impl Eap {
    /// SIM/Start: our versions (only 1), and a request for its IMSI if we don't have it.
    fn sim_start(&mut self, ask: bool) -> Step {
        let mut a = vec![AT_VERSION_LIST, 2, 0, 2, 0, 1, 0, 0];
        if ask || imsi(&self.identity).is_none() {
            if std::mem::replace(&mut self.asked_identity, true) {
                return self.fail("the phone didn't give its IMSI");
            }
            a.extend([AT_PERMANENT_ID_REQ, 1, 0, 0]);
        }
        Step::Send(self.packet(S_SIM_START, &a))
    }

    fn sim_response(&mut self, auth: &mut dyn AuthSource, p: &[u8], mut r: Reader) -> Option<Step> {
        let subtype = r.u8()?;
        r.take(2)?;
        let (mut nonce, mut version, mut identity, mut mac) = (None, None, None, None);
        while !r.is_empty() {
            let (t, words) = (r.u8()?, r.u8()? as usize);
            let v = r.take((words * 4).checked_sub(2)?)?;
            match t {
                AT_NONCE_MT if v.len() == 18 => nonce = Some(v[2..].to_vec()),
                AT_SELECTED_VERSION if v.len() == 2 => version = Some(u16::from_be_bytes([v[0], v[1]])),
                AT_IDENTITY => {
                    let n = u16::from_be_bytes(v.get(..2)?.try_into().unwrap()) as usize;
                    identity = Some(v.get(2..2 + n)?.to_vec());
                }
                AT_MAC if v.len() == 18 => mac = Some(p.len() - r.0.len() - 16),
                _ => {}
            }
        }
        Some(match subtype {
            S_SIM_START if self.sim.as_ref().is_none_or(|s| s.keys.is_none()) => {
                if version != Some(1) {
                    return Some(self.fail("the phone wants an EAP-SIM version we don't have"));
                }
                if let Some(i) = identity {
                    self.identity = i;
                }
                let Some(imsi) = imsi(&self.identity) else { return Some(self.sim_start(true)) };
                if let Some(r) = self.refused(auth, &imsi) {
                    return Some(r);
                }
                let nonce = nonce?;
                // three triplets, from three Milenage vectors
                let mut vs = vec![];
                for _ in 0..3 {
                    let Some(v) = auth.vector(&imsi) else { return Some(self.fail("unknown IMSI: is this SIM in `easyims sim list`?")) };
                    vs.push(v);
                }
                let (sres, kcs): (Vec<[u8; 4]>, Vec<[u8; 8]>) = vs.iter().map(gsm).unzip();
                let keys = sim_keys(&self.identity, &kcs, &nonce, &[0, 1], &[0, 1]);
                let mut a = vec![AT_RAND, 13, 0, 0];
                for v in &vs {
                    a.extend(v.rand);
                }
                a.extend([AT_MAC, 5, 0, 0]);
                a.extend([0; 16]);
                let mut pkt = self.packet(S_SIM_CHALLENGE, &a);
                let m = Hash::Sha1.hmac(&keys.k_aut, &[&pkt, &nonce])[..16].to_vec();
                let at = pkt.len() - 16;
                pkt[at..].copy_from_slice(&m);
                self.sim = Some(SimState { nonce_mt: nonce, imsi, keys: Some(keys), sres: sres.concat() });
                Step::Send(pkt)
            }
            S_SIM_CHALLENGE => {
                let s = self.sim.as_ref()?;
                let keys = s.keys.as_ref()?;
                let at = mac?;
                let mut copy = p.to_vec();
                copy[at..at + 16].fill(0);
                if !ct_eq(&Hash::Sha1.hmac(&keys.k_aut, &[&copy, &s.sres])[..16], &p[at..at + 16]) {
                    return Some(self.fail("wrong answer from the SIM: Ki or OPc doesn't match"));
                }
                let _ = &s.nonce_mt;
                Step::Done { packet: vec![SUCCESS, self.id, 0, 4], imsi: s.imsi.clone(), msk: keys.msk.clone() }
            }
            _ => self.fail("the phone reported an EAP-SIM error"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::util::unhex;

    fn v(rand: &str, autn: &str, ik: &str, ck: &str) -> Vector {
        let a = |s| unhex(s).unwrap().try_into().unwrap();
        Vector { rand: a(rand), autn: a(autn), ik: a(ik), ck: a(ck), res: vec![] }
    }

    #[test]
    fn rfc9048_cases_1_and_2() {
        let v = v("81e92b6c0ee0e12ebceba8d92a99dfa5", "bb52e91c747ac3ab2a5c23d15ee351d5",
                  "9744871ad32bf9bbd1dd5ce54e3e2e5a", "5349fbe098649f948f5d2e973a81c00f");
        let k = aka_prime_keys(b"0555444333222111", &v, b"WLAN");
        assert_eq!(k.k_aut, unhex("0842ea722ff6835bfa2032499fc3ec23c2f0e388b4f07543ffc677f1696d71ea").unwrap());
        assert_eq!(k.msk, unhex("67c42d9aa56c1b79e295e3459fc3d187d42be0bf818d3070e362c5e967a4d544
            e8ecfe19358ab3039aff03b7c930588c055babee58a02650b067ec4e9347c75a").unwrap());
        let k = aka_prime_keys(b"0555444333222111", &v, b"HRPD");
        assert_eq!(k.k_aut, unhex("5b4acaef62c6ebb8882b2f3d534c4b35277337a00184f20ff25d224c04be2afd").unwrap());
    }

    #[test]
    fn fips186_vector() {
        // RFC 4186 Appendix B.4: MK from its EAP-SIM example, then K_encr | K_aut | MSK ...
        let mk = unhex("e576d5ca332e9930018bf1baee2763c795b3c712").unwrap();
        let out = fips186_prf(&mk, 48);
        assert_eq!(out[..16], unhex("536e5ebc4465582aa6a8ec9986ebb620").unwrap());
        assert_eq!(out[16..32], unhex("25af1942efcbf4bc72b3943421f2a974").unwrap());
        assert_eq!(out[32..48], unhex("39d45aeaf4e30601983e972b6cfd46d1").unwrap());
    }

    struct Nobody;
    impl AuthSource for Nobody {
        fn vector(&mut self, _: &str) -> Option<Vector> { None }
        fn resync(&mut self, _: &str, _: &[u8; 16], _: &[u8; 14]) -> bool { false }
        fn number(&mut self, _: &str) -> Option<String> { None }
        fn imsi(&mut self, _: &str) -> Option<String> { None }
        fn index(&mut self, _: &str) -> Option<u16> { None }
    }

    #[test]
    fn method_negotiation_ends() {
        let mut e = Eap::new(b"anonymous");
        let Step::Send(p) = e.start(&mut Nobody) else { panic!() };
        assert_eq!(p[4], T_AKA);
        let Step::Send(p) = e.response(&mut Nobody, &[2, p[1], 0, 6, 3, T_AKA_PRIME]) else { panic!() };
        assert_eq!((p[4], p[5]), (T_AKA_PRIME, S_IDENTITY));
        // and back again: no
        assert!(matches!(e.response(&mut Nobody, &[2, p[1], 0, 6, 3, T_AKA]), Step::Fail { .. }));
    }

    #[test]
    fn identities() {
        let i = |s: &str| imsi(s.as_bytes());
        assert_eq!(i("0001010000000001@nai.epc.mnc001.mcc001.3gppnetwork.org").as_deref(), Some("001010000000001"));
        assert_eq!(i("6001010000000001@x").as_deref(), Some("001010000000001"));
        assert_eq!(i("2001010000000001@x"), None);
        assert_eq!(i("@"), None);
        assert_eq!(i("0é01010000000001"), None);
    }

    /// The ePDG never does EAP-SIM, even when a phone asks; RADIUS starts with it for a
    /// 1... identity.
    #[test]
    fn eap_sim_only_for_radius() {
        let id = b"1001010000000001@nai.epc.mnc001.mcc001.3gppnetwork.org";
        let mut e = Eap::new(id);
        e.id = 9;
        assert!(matches!(e.response(&mut Nobody, &[2, 9, 0, 6, 3, T_SIM]), Step::Fail { .. }), "a NAK for EAP-SIM fails at the ePDG");
        let mut r = Eap::with_sim(id);
        let Step::Send(p) = r.start(&mut Nobody) else { panic!() };
        assert_eq!((p[4], p[5]), (T_SIM, S_SIM_START));
    }
}
