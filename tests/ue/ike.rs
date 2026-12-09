//! The phone's side of the ePDG tunnel: IKEv2, EAP-AKA and tunnel-mode ESP.

use super::sim::{Answer, Sim};
use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::{KeyInit, Mac};
use num_bigint::BigUint;

pub fn rnd(n: usize) -> Vec<u8> {
    let mut v = vec![0; n];
    getrandom::fill(&mut v).unwrap();
    v
}

pub fn hmac_sha1(k: &[u8], d: &[u8]) -> Vec<u8> {
    let mut m = hmac::Hmac::<sha1::Sha1>::new_from_slice(k).unwrap();
    m.update(d);
    m.finalize().into_bytes().to_vec()
}

pub fn hmac_sha256(k: &[u8], d: &[u8]) -> Vec<u8> {
    let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(k).unwrap();
    m.update(d);
    m.finalize().into_bytes().to_vec()
}

pub fn aes_cbc(key: &[u8], iv: &[u8], data: &[u8], enc: bool) -> Vec<u8> {
    macro_rules! go {
        ($c:ty) => {{
            let mut v = data.to_vec();
            let n = v.len();
            if enc {
                cbc::Encryptor::<$c>::new_from_slices(key, iv).unwrap().encrypt_padded::<NoPadding>(&mut v, n).unwrap();
            } else {
                cbc::Decryptor::<$c>::new_from_slices(key, iv).unwrap().decrypt_padded::<NoPadding>(&mut v).unwrap();
            }
            v
        }};
    }
    if key.len() == 16 { go!(aes::Aes128) } else { go!(aes::Aes256) }
}

fn pl(next: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![next, 0];
    v.extend(((body.len() + 4) as u16).to_be_bytes());
    v.extend(body);
    v
}

/// Chains payloads. Returns the first type and the bytes.
fn chain(ps: &[(u8, Vec<u8>)]) -> (u8, Vec<u8>) {
    let mut out = vec![];
    for i in 0..ps.len() {
        out.extend(pl(ps.get(i + 1).map_or(0, |p| p.0), &ps[i].1));
    }
    (ps.first().map_or(0, |p| p.0), out)
}

fn unchain(mut next: u8, mut b: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = vec![];
    while next != 0 {
        let len = u16::from_be_bytes([b[2], b[3]]) as usize;
        out.push((next, b[4..len].to_vec()));
        next = b[0];
        b = &b[len..];
    }
    assert!(b.is_empty(), "bytes after the last payload");
    out
}

fn notify(t: u16, data: &[u8]) -> (u8, Vec<u8>) {
    (41, [&[0, 0], &t.to_be_bytes()[..], data].concat())
}

fn transform(last: bool, kind: u8, id: u16, bits: u16) -> Vec<u8> {
    let mut v = vec![if last { 0 } else { 3 }, 0, 0, if bits > 0 { 12 } else { 8 }, kind, 0];
    v.extend(id.to_be_bytes());
    if bits > 0 {
        v.extend([0x80, 14]);
        v.extend(bits.to_be_bytes());
    }
    v
}

fn proposal(proto: u8, spi: &[u8], ts: &[(u8, u16, u16)]) -> Vec<u8> {
    let body: Vec<u8> = ts.iter().enumerate().flat_map(|(i, t)| transform(i + 1 == ts.len(), t.0, t.1, t.2)).collect();
    let mut v = vec![0, 0];
    v.extend(((8 + spi.len() + body.len()) as u16).to_be_bytes());
    v.extend([1, proto, spi.len() as u8, ts.len() as u8]);
    v.extend(spi);
    v.extend(body);
    v
}

pub fn find(ps: &[(u8, Vec<u8>)], t: u8) -> Option<&[u8]> {
    ps.iter().find(|p| p.0 == t).map(|p| &p.1[..])
}

pub fn find_notify(ps: &[(u8, Vec<u8>)], t: u16) -> Option<&[u8]> {
    ps.iter().find(|p| p.0 == 41 && p.1[2..4] == t.to_be_bytes()).map(|p| &p.1[4..])
}

/// RFC 3526 group 14, as printed there.
const P2048: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD\
EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F\
83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B\
E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510\
15728E5A8AACAA68FFFFFFFFFFFFFFFF";

#[derive(Clone)]
pub struct Options {
    /// EAP-AKA' instead of EAP-AKA.
    pub prime: bool,
    /// Offer RFC 7383 fragmentation and RFC 7427 signatures.
    pub modern: bool,
    /// AES key bits.
    pub bits: u16,
    /// SHA-256 instead of SHA-1.
    pub sha256: bool,
    /// Send a pseudonym instead of the IMSI first.
    pub pseudonym: bool,
    /// Don't say who we are at first, so that the server has to guess the EAP method.
    pub anonymous: bool,
    /// Traffic selectors to propose: ours, and the server's.
    pub ts: [Vec<u8>; 2],
    /// The APN, in IDr.
    pub apn: &'static str,
}

/// A traffic selector payload: (protocol, ports, addresses) each.
pub fn ts(list: &[(u8, u16, u16, &str, &str)]) -> Vec<u8> {
    let mut v = vec![list.len() as u8, 0, 0, 0];
    for (proto, p, q, from, to) in list {
        let a = |s: &str| match s.parse().unwrap() {
            std::net::IpAddr::V4(a) => a.octets().to_vec(),
            std::net::IpAddr::V6(a) => a.octets().to_vec(),
        };
        v.extend([if a(from).len() == 4 { 7 } else { 8 }, *proto, 0, 8 + 2 * a(from).len() as u8]);
        v.extend([p.to_be_bytes(), q.to_be_bytes()].concat());
        v.extend([a(from), a(to)].concat());
    }
    v
}

fn all_v6() -> Vec<u8> {
    ts(&[(0, 0, 65535, "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")])
}

/// Like a strict phone: the server may narrow what we proposed, not widen it.
fn check_ts(answer: &[u8], proposed: &[u8]) {
    let parse = |mut b: &[u8]| {
        let (n, mut out) = (b[0], vec![]);
        b = &b[4..];
        for _ in 0..n {
            let len = b[3] as usize;
            let half = (len - 8) / 2;
            out.push((b[0], b[1], b[4..6].to_vec(), b[6..8].to_vec(), b[8..8 + half].to_vec(), b[8 + half..len].to_vec()));
            b = &b[len..];
        }
        assert!(b.is_empty() && !out.is_empty());
        out
    };
    let p = parse(proposed);
    for a in parse(answer) {
        assert!(p.iter().any(|p| p.0 == a.0 && (p.1 == 0 || p.1 == a.1) && p.2 <= a.2 && a.3 <= p.3 && p.4 <= a.4 && a.5 <= p.5), "wider traffic selectors than proposed");
    }
}

impl Default for Options {
    fn default() -> Self {
        Options { prime: false, modern: true, bits: 128, sha256: false, pseudonym: false, anonymous: false, ts: [all_v6(), all_v6()], apn: "ims" }
    }
}

/// The phone's side of EAP-AKA.
pub struct EapPeer {
    pub sim: Sim,
    pub prime: bool,
    pub identity: String,
    pub permanent: String,
    pub msk: Vec<u8>,
    /// Let the server guess the wrong method, once.
    pub nak: bool,
    /// EAP-SIM instead (RFC 4186), as Wi-Fi does with old SIMs.
    pub gsm: bool,
    nonce_mt: Vec<u8>,
}

impl EapPeer {
    pub fn new(sim: &Sim, prime: bool) -> EapPeer {
        let id = format!("{}{}@nai.epc.mnc001.mcc001.3gppnetwork.org", if prime { 6 } else { 0 }, sim.imsi);
        EapPeer { sim: sim.clone(), prime, identity: id.clone(), permanent: id, msk: vec![], nak: false, gsm: false, nonce_mt: vec![] }
    }

    pub fn new_sim(sim: &Sim) -> EapPeer {
        let id = format!("1{}@nai.epc.mnc001.mcc001.3gppnetwork.org", sim.imsi);
        EapPeer { sim: sim.clone(), prime: false, identity: id.clone(), permanent: id, msk: vec![], nak: false, gsm: true, nonce_mt: vec![] }
    }

    /// EAP-SIM: Start, then Challenge.
    fn answer_sim(&mut self, eap: &[u8]) -> Vec<u8> {
        let mut at = std::collections::HashMap::new();
        let mut mac_at = 0;
        let mut i = 8;
        while i < eap.len() {
            let n = eap[i + 1] as usize * 4;
            if eap[i] == 11 {
                mac_at = i + 4;
            }
            at.insert(eap[i], eap[i + 2..i + n].to_vec());
            i += n;
        }
        match eap[5] {
            10 => {
                let versions = &at[&15];
                assert_eq!(versions[..2], [0, 2]);
                assert_eq!(versions[2..4], [0, 1], "version 1 offered");
                self.nonce_mt = rnd(16);
                let mut a = [&[7, 5, 0, 0][..], &self.nonce_mt].concat();
                a.extend([16, 1, 0, 1]);
                if at.contains_key(&10) {
                    let id = self.permanent.clone();
                    a.extend([14, 1 + id.len().div_ceil(4) as u8]);
                    a.extend((id.len() as u16).to_be_bytes());
                    a.extend(id.bytes());
                    a.resize(a.len().next_multiple_of(4), 0);
                    self.identity = id;
                }
                eap_response(eap[1], 18, 10, &a)
            }
            11 => {
                let rands = &at[&1][2..];
                assert!(rands.len() == 32 || rands.len() == 48, "two or three RANDs");
                let (mut sres, mut kc) = (vec![], vec![]);
                for r in rands.chunks(16) {
                    let (s, k) = self.sim.gsm(r);
                    sres.extend(s);
                    kc.extend(k);
                }
                use sha1::Digest;
                let mk = sha1::Sha1::digest([self.identity.as_bytes(), &kc, &self.nonce_mt, &[0, 1], &[0, 1]].concat());
                let (k_aut, msk) = fips_keys(&mk);
                let mut z = eap.to_vec();
                z[mac_at..mac_at + 16].fill(0);
                if hmac_sha1(&k_aut, &[&z[..], &self.nonce_mt].concat())[..16] != eap[mac_at..mac_at + 16] {
                    // not our network: a client error, "unable to process packet"
                    return eap_response(eap[1], 18, 14, &[22, 1, 0, 0]);
                }
                let mut m = eap_response(eap[1], 18, 11, &[11, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                let sig = hmac_sha1(&k_aut, &[&m[..], &sres].concat());
                let n = m.len();
                m[n - 16..].copy_from_slice(&sig[..16]);
                self.msk = msk;
                m
            }
            s => panic!("unexpected EAP-SIM subtype {s}"),
        }
    }

    /// Answers a request.
    pub fn answer(&mut self, eap: &[u8]) -> Vec<u8> {
            if self.gsm {
                if eap[4] != 18 {
                    // a NAK asking for EAP-SIM
                    return vec![2, eap[1], 0, 6, 3, 18];
                }
                return self.answer_sim(eap);
            }
            let typ = eap[4];
            let mine = if self.prime { 50 } else { 23 };
            if typ != mine {
                assert!(std::mem::take(&mut self.nak), "EAP method {typ}");
                return vec![2, eap[1], 0, 6, 3, mine];
            }
            match eap[5] {
                5 => {
                    self.identity = self.permanent.clone();
                    let mut a = vec![14, 1 + self.identity.len().div_ceil(4) as u8];
                    a.extend((self.identity.len() as u16).to_be_bytes());
                    a.extend(self.identity.bytes());
                    a.resize(a.len().next_multiple_of(4), 0);
                    eap_response(eap[1], typ, 5, &a)
                }
                1 => {
                    let mut at = std::collections::HashMap::new();
                    let mut i = 8;
                    let mut mac_at = 0;
                    while i < eap.len() {
                        let n = eap[i + 1] as usize * 4;
                        if eap[i] == 11 {
                            mac_at = i + 4;
                        }
                        at.insert(eap[i], eap[i + 2..i + n].to_vec());
                        i += n;
                    }
                    let (rand, autn) = (&at[&1][2..], &at[&2][2..]);
                    match self.sim.authenticate(rand, autn) {
                        Answer::BadMac => eap_response(eap[1], typ, 2, &[]),
                        Answer::Sync { auts } => eap_response(eap[1], typ, 4, &[&[4, 4], &auts[..]].concat()),
                        Answer::Ok { res, ck, ik } => {
                            let k_aut;
                            (k_aut, self.msk) = if self.prime {
                                assert_eq!(at[&24], [0, 1], "AT_KDF");
                                assert_eq!(at[&23], [&[0, 4], &b"WLAN"[..]].concat(), "AT_KDF_INPUT");
                                assert_eq!(autn[6] & 0x80, 0x80, "AMF separation bit");
                                prime_keys(&self.identity, &ck, &ik, &autn[..6])
                            } else {
                                aka_keys(&self.identity, &ck, &ik)
                            };
                            let mac = |m: &[u8]| if self.prime { hmac_sha256(&k_aut, m) } else { hmac_sha1(&k_aut, m) }[..16].to_vec();
                            let mut z = eap.to_vec();
                            z[mac_at..mac_at + 16].fill(0);
                            assert_eq!(mac(&z), eap[mac_at..mac_at + 16], "AT_MAC from the server");
                            let a = [&[3, 3, 0, 64], &res[..], &[11, 5, 0, 0], &[0; 16]].concat();
                            let mut m = eap_response(eap[1], typ, 1, &a);
                            let sig = mac(&m);
                            let n = m.len();
                            m[n - 16..].copy_from_slice(&sig);
                            m
                        }
                    }
                }
                s => panic!("unexpected EAP subtype {s}"),
            }
    }
}

/// Carries datagrams to the server and back: (port 4500?, data) -> answers.
pub type Link<'a> = &'a mut dyn FnMut(bool, Vec<u8>) -> Vec<(bool, Vec<u8>)>;

pub struct Esp {
    pub spi_in: u32,
    pub spi_out: u32,
    /// Encryption and integrity keys: phone to server, server to phone.
    pub ei: Vec<u8>,
    pub ai: Vec<u8>,
    pub er: Vec<u8>,
    pub ar: Vec<u8>,
    pub seq: u32,
}

pub struct Tunnel {
    pub sim: Sim,
    pub opt: Options,
    pub spi_i: Vec<u8>,
    pub spi_r: Vec<u8>,
    pub d: Vec<u8>,
    pub ai: Vec<u8>,
    pub ar: Vec<u8>,
    pub ei: Vec<u8>,
    pub er: Vec<u8>,
    pub msg_id: u32,
    pub esp: Vec<Esp>,
    pub cp: Vec<u8>,
    pub address: std::net::Ipv6Addr,
    /// The server's certificate.
    pub cert: Vec<u8>,
    pub fragments_seen: usize,
}

impl Options {
    fn prf(&self, k: &[u8], d: &[u8]) -> Vec<u8> {
        if self.sha256 { hmac_sha256(k, d) } else { hmac_sha1(k, d) }
    }
    fn prf_plus(&self, k: &[u8], s: &[u8], n: usize) -> Vec<u8> {
        let mut t: Vec<u8> = vec![];
        let mut out = vec![];
        for i in 1..=255u8 {
            t = self.prf(k, &[&t[..], s, &[i]].concat());
            out.extend(&t);
            if out.len() >= n {
                break;
            }
        }
        out[..n].to_vec()
    }
    pub fn icv(&self) -> usize {
        if self.sha256 { 16 } else { 12 }
    }
    fn hash_len(&self) -> usize {
        if self.sha256 { 32 } else { 20 }
    }
}

impl Tunnel {
    pub fn connect(sim: Sim, opt: Options, link: Link) -> Result<Tunnel, String> {
        Self::dial(sim, opt, link).map_err(|e| e.1)
    }

    /// On failure, also gives the SIM back: its SQN may have moved.
    pub fn dial(mut sim: Sim, opt: Options, link: Link) -> Result<Tunnel, (Sim, String)> {
        // ---- IKE_SA_INIT on port 500 ----
        let p = BigUint::parse_bytes(P2048.as_bytes(), 16).unwrap();
        let x = BigUint::from_bytes_be(&rnd(32));
        let y = BigUint::from(2u8).modpow(&x, &p).to_bytes_be();
        let y = [vec![0; 256 - y.len()], y].concat();
        let (spi_i, ni) = (rnd(8), rnd(32));
        let (prf, integ) = if opt.sha256 { (5, 12) } else { (2, 2) };
        let mut ps = vec![
            // an algorithm nobody has (Blowfish) first, like phones that offer many
            (33, proposal(1, &[], &[(1, 7, 448), (1, 12, opt.bits), (2, prf, 0), (3, integ, 0), (4, 14, 0)])),
            (34, [&[0, 14, 0, 0], &y[..]].concat()),
            (40, ni.clone()),
            notify(16388, &rnd(20)),
            notify(16389, &rnd(20)),
        ];
        if opt.modern {
            ps.push(notify(16430, &[]));
            ps.push(notify(16431, &[0, 2, 0, 3]));
        }
        let header = |next: u8, exch: u8, id: u32, spi_r: &[u8], len: usize| {
            let mut h = [&spi_i[..], spi_r, &[next, 0x20, exch, 0x08]].concat();
            h.extend(id.to_be_bytes());
            h.extend((len as u32).to_be_bytes());
            h
        };
        let init = |ps: &[(u8, Vec<u8>)]| {
            let (first, body) = chain(ps);
            [header(first, 34, 0, &[0; 8], 28 + body.len()), body].concat()
        };
        let mut msg1 = init(&ps);
        let mut reply = link(false, msg1.clone()).pop().ok_or_else(|| (sim.clone(), "no answer to IKE_SA_INIT".to_string()))?.1;
        let mut rp = unchain(reply[16], &reply[28..]);
        if let Some(c) = find_notify(&rp, 16390) {
            ps.insert(0, notify(16390, c));
            msg1 = init(&ps);
            reply = link(false, msg1.clone()).pop().ok_or_else(|| (sim.clone(), "no answer to a cookie".to_string()))?.1;
            rp = unchain(reply[16], &reply[28..]);
        }
        let msg2 = reply;
        let spi_r = msg2[8..16].to_vec();
        let Some(ke) = find(&rp, 34) else { return Err((sim, "IKE_SA_INIT refused".into())) };
        let nr = find(&rp, 40).unwrap().to_vec();
        // the server must look NATed, or we'd send it bare ESP
        let real = {
            use sha1::Digest;
            sha1::Sha1::digest([&spi_i[..], &spi_r, &[192, 0, 2, 1], &500u16.to_be_bytes()].concat()).to_vec()
        };
        assert_ne!(find_notify(&rp, 16388).expect("NAT detection"), &real[..]);
        let secret = BigUint::from_bytes_be(&ke[4..]).modpow(&x, &p).to_bytes_be();
        let secret = [vec![0; 256 - secret.len()], secret].concat();
        let seed = opt.prf(&[&ni[..], &nr].concat(), &secret);
        let (h, e) = (opt.hash_len(), opt.bits as usize / 8);
        let km = opt.prf_plus(&seed, &[&ni[..], &nr, &spi_i, &spi_r].concat(), 5 * h + 2 * e);
        let at = |i: usize, n: usize| km[i..i + n].to_vec();
        let (pi, pr) = (at(3 * h + 2 * e, h), at(4 * h + 2 * e, h));
        let mut t = Tunnel {
            opt: opt.clone(),
            sim: sim.clone(),
            d: at(0, h),
            ai: at(h, h),
            ar: at(2 * h, h),
            ei: at(3 * h, e),
            er: at(3 * h + e, e),
            spi_i: spi_i.clone(),
            spi_r,
            msg_id: 1,
            esp: vec![],
            cp: vec![],
            address: std::net::Ipv6Addr::UNSPECIFIED,
            cert: vec![],
            fragments_seen: 0,
        };

        // ---- IKE_AUTH ----
        let nai = |digit: char| format!("{digit}{}@nai.epc.mnc001.mcc001.3gppnetwork.org", sim.imsi);
        let permanent = nai(if opt.prime { '6' } else { '0' });
        let identity = if opt.anonymous { "anonymous@nai.epc.mnc001.mcc001.3gppnetwork.org".into() } else if opt.pseudonym { format!("{}oddname@x", if opt.prime { 7 } else { 2 }) } else { permanent.clone() };
        let idi = [&[3, 0, 0, 0], identity.as_bytes()].concat();
        let idr = [&b"\x02\0\0\0"[..], opt.apn.as_bytes()].concat();
        let spi_in = u32::from_be_bytes(rnd(4).try_into().unwrap()) | 0x10000;
        let mut ask = vec![
            (35, idi.clone()),
            (36, idr.clone()),
            (47, vec![1, 0, 0, 0, 0, 8, 0, 0, 0, 10, 0, 0, 0, 21, 0, 0]),
            (33, proposal(3, &spi_in.to_be_bytes(), &[(1, 12, opt.bits), (3, integ, 0), (5, 0, 0)])),
            (44, opt.ts[0].clone()),
            (45, opt.ts[1].clone()),
            notify(16396, &[]),
        ];
        let mut peer = EapPeer { sim: sim.clone(), prime: opt.prime, identity, permanent, msk: vec![], nak: opt.anonymous, gsm: false, nonce_mt: vec![] };
        let mut msk = vec![];
        let mut signed = false;
        loop {
            let r = t.exchange(35, &ask, link).ok_or_else(|| (sim.clone(), "no answer to IKE_AUTH".to_string()))?;
            if !signed {
                if let (Some(id), Some(cert), Some(auth)) = (find(&r, 36), find(&r, 37), find(&r, 39)) {
                    assert_eq!(id, &idr[..]);
                    assert_eq!(cert[0], 4);
                    t.cert = cert[1..].to_vec();
                    let octets = [&msg2[..], &ni, &opt.prf(&pr, id)].concat();
                    verify(&t.cert, auth, &octets, opt.modern);
                    signed = true;
                }
            }
            let failed = find_notify(&r, 24).is_some();
            let Some(eap) = find(&r, 48) else {
                let code = r.iter().find(|p| p.0 == 41).map(|p| u16::from_be_bytes([p.1[2], p.1[3]]));
                return Err((sim, format!("refused: notify {code:?}")));
            };
            assert_eq!(u16::from_be_bytes([eap[2], eap[3]]) as usize, eap.len());
            match eap[0] {
                3 => break, // success
                4 => {
                    assert!(failed);
                    return Err((sim, "EAP failure".into()));
                }
                _ => {}
            }
            let answer = peer.answer(eap);
            sim.sqn = peer.sim.sqn;
            msk = peer.msk.clone();
            ask = vec![(48, answer)];
        }
        assert!(signed, "the server never proved its identity");
        let key = opt.prf(&msk, b"Key Pad for IKEv2");
        let mine = opt.prf(&key, &[&msg1[..], &nr, &opt.prf(&pi, &idi)].concat());
        let r = t.exchange(35, &[(39, [&[2, 0, 0, 0], &mine[..]].concat())], link).ok_or_else(|| (sim.clone(), "no answer to AUTH".to_string()))?;
        let Some(sa) = find(&r, 33) else { return Err((sim, format!("no tunnel: {r:?}"))) };
        let theirs = opt.prf(&key, &[&msg2[..], &ni, &opt.prf(&pr, &idr)].concat());
        assert_eq!(find(&r, 39).unwrap()[4..], theirs[..], "AUTH from the server");
        t.add_child(sa, spi_in, &[&ni[..], &nr].concat());
        t.cp = find(&r, 47).unwrap().to_vec();
        assert_eq!(t.cp[0], 2);
        let a = t.attribute(8).expect("address");
        assert_eq!((a.len(), a[16]), (17, 64));
        t.address = <[u8; 16]>::try_from(&a[..16]).unwrap().into();
        // like a real phone, use our own interface ID in the /64; it must be within TSi
        let mut mine = t.address.octets();
        mine[8..].copy_from_slice(&rnd(8));
        let ts = find(&r, 44).unwrap();
        assert_eq!(ts[4], 8);
        check_ts(ts, &opt.ts[0]);
        check_ts(find(&r, 45).unwrap(), &opt.ts[1]);
        assert!(ts[12..28] <= mine[..] && mine[..] <= ts[28..44]);
        t.address = mine.into();
        t.sim = sim;
        Ok(t)
    }

    /// Not a tunnel of ours: someone else's strongSwan carries our packets.
    pub fn plain(sim: Sim, prefix: std::net::Ipv6Addr, pcscf: std::net::Ipv6Addr) -> Tunnel {
        let mut a = prefix.octets();
        a[8..].copy_from_slice(&rnd(8));
        Tunnel {
            sim, opt: Options::default(), spi_i: vec![], spi_r: vec![], d: vec![], ai: vec![], ar: vec![], ei: vec![], er: vec![],
            msg_id: 0, esp: vec![], cp: [&[2, 0, 0, 0, 0, 21, 0, 16], &pcscf.octets()[..]].concat(), address: a.into(), cert: vec![], fragments_seen: 0,
        }
    }

    pub fn attribute(&self, t: u16) -> Option<Vec<u8>> {
        let mut b = &self.cp[4..];
        while b.len() >= 4 {
            let n = u16::from_be_bytes([b[2], b[3]]) as usize;
            if b[..2] == t.to_be_bytes() {
                return Some(b[4..4 + n].to_vec());
            }
            b = &b[4 + n..];
        }
        None
    }

    pub fn pcscf(&self) -> std::net::Ipv6Addr {
        <[u8; 16]>::try_from(self.attribute(21).unwrap()).unwrap().into()
    }

    fn add_child(&mut self, sa: &[u8], spi_in: u32, seed: &[u8]) {
        assert_eq!((sa[5], sa[6]), (3, 4), "an ESP proposal");
        let (e, h) = (self.opt.bits as usize / 8, self.opt.hash_len());
        let km = self.opt.prf_plus(&self.d, seed, 2 * (e + h));
        let at = |i: usize, n: usize| km[i..i + n].to_vec();
        self.esp.push(Esp {
            spi_in,
            spi_out: u32::from_be_bytes(sa[8..12].try_into().unwrap()),
            ei: at(0, e),
            ai: at(e, h),
            er: at(e + h, e),
            ar: at(2 * e + h, h),
            seq: 0,
        });
    }

    /// Encrypts one IKE message.
    pub fn seal(&self, exch: u8, flags: u8, id: u32, ps: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let (first, mut body) = chain(ps);
        let pad = 15 - body.len() % 16;
        body.extend(vec![0xaa; pad]);
        body.push(pad as u8);
        let iv = rnd(16);
        let len = 28 + 4 + 16 + body.len() + self.opt.icv();
        let mut m = [&self.spi_i[..], &self.spi_r, &[46, 0x20, exch, flags]].concat();
        m.extend(id.to_be_bytes());
        m.extend((len as u32).to_be_bytes());
        m.extend([first, 0]);
        m.extend(((len - 28) as u16).to_be_bytes());
        m.extend(&iv);
        m.extend(aes_cbc(&self.ei, &iv, &body, true));
        let icv = self.opt.prf(&self.ai, &m);
        m.extend(&icv[..self.opt.icv()]);
        m
    }

    /// Encrypts one IKE message as fragments of this size.
    pub fn seal_parts(&self, exch: u8, id: u32, ps: &[(u8, Vec<u8>)], size: usize) -> Vec<Vec<u8>> {
        let (first, all) = chain(ps);
        let parts: Vec<&[u8]> = all.chunks(size).collect();
        parts.iter().enumerate().map(|(i, part)| {
            let mut body = part.to_vec();
            let pad = 15 - body.len() % 16;
            body.extend(vec![0xaa; pad]);
            body.push(pad as u8);
            let iv = rnd(16);
            let len = 28 + 8 + 16 + body.len() + self.opt.icv();
            let mut m = [&self.spi_i[..], &self.spi_r, &[53, 0x20, exch, 0x08]].concat();
            m.extend(id.to_be_bytes());
            m.extend((len as u32).to_be_bytes());
            m.extend([if i == 0 { first } else { 0 }, 0]);
            m.extend(((len - 28) as u16).to_be_bytes());
            m.extend((i as u16 + 1).to_be_bytes());
            m.extend((parts.len() as u16).to_be_bytes());
            m.extend(&iv);
            m.extend(aes_cbc(&self.ei, &iv, &body, true));
            let icv = self.opt.prf(&self.ai, &m);
            m.extend(&icv[..self.opt.icv()]);
            [&[0; 4], &m[..]].concat()
        }).collect()
    }

    /// Decrypts answers, joining fragments.
    pub fn open(&mut self, ms: &[Vec<u8>]) -> Option<Vec<(u8, Vec<u8>)>> {
        let mut parts = std::collections::BTreeMap::new();
        let (mut first, mut total) = (0, 1);
        for m in ms {
            assert_eq!(m[..16], [&self.spi_i[..], &self.spi_r].concat());
            assert_eq!(u32::from_be_bytes(m[24..28].try_into().unwrap()) as usize, m.len());
            assert!(!self.opt.modern || m.len() + 4 + 8 + 40 <= 1280, "IKE message of {} bytes", m.len());
            let n = m.len() - self.opt.icv();
            assert_eq!(self.opt.prf(&self.ar, &m[..n])[..self.opt.icv()], m[n..], "IKE integrity");
            let (frag, at) = match m[16] {
                46 => (1, 32),
                53 => {
                    self.fragments_seen += 1;
                    total = u16::from_be_bytes([m[34], m[35]]);
                    (u16::from_be_bytes([m[32], m[33]]), 36)
                }
                x => panic!("payload {x}"),
            };
            let plain = aes_cbc(&self.er, &m[at..at + 16], &m[at + 16..n], false);
            let pad = *plain.last().unwrap() as usize;
            if frag == 1 {
                first = m[28];
            }
            parts.insert(frag, plain[..plain.len() - 1 - pad].to_vec());
        }
        if parts.len() != total as usize {
            return None;
        }
        Some(unchain(first, &parts.into_values().flatten().collect::<Vec<_>>()))
    }

    /// One request and its response.
    pub fn exchange(&mut self, exch: u8, ps: &[(u8, Vec<u8>)], link: Link) -> Option<Vec<(u8, Vec<u8>)>> {
        let m = self.seal(exch, 0x08, self.msg_id, ps);
        let id = self.msg_id;
        self.msg_id += 1;
        let got: Vec<Vec<u8>> = link(true, [&[0; 4], &m[..]].concat()).into_iter()
            .filter(|(natt, d)| *natt && d[..4] == [0; 4]).map(|(_, d)| d[4..].to_vec())
            .filter(|d| d[19] & 0x20 != 0 && d[20..24] == id.to_be_bytes()).collect();
        if got.is_empty() { None } else { self.open(&got) }
    }

    /// Answers a request from the server, such as DPD.
    pub fn answer(&mut self, m: &[u8]) -> (Vec<(u8, Vec<u8>)>, Vec<u8>) {
        assert_eq!(m[19] & 0x28, 0, "a request from the responder");
        let id = u32::from_be_bytes(m[20..24].try_into().unwrap());
        let ps = self.open(&[m.to_vec()]).unwrap();
        let r = self.seal(m[18], 0x28, id, &[]);
        (ps, [&[0; 4], &r[..]].concat())
    }

    /// Wraps an IPv6 packet in ESP.
    pub fn wrap(&mut self, packet: &[u8]) -> Vec<u8> {
        let icv = self.opt.icv();
        let (opt, e) = (self.opt.clone(), self.esp.last_mut().unwrap());
        e.seq += 1;
        let mut p = packet.to_vec();
        let pad = 15 - (p.len() + 1) % 16;
        p.extend((1..=pad).map(|i| i as u8));
        p.extend([pad as u8, 41]);
        let iv = rnd(16);
        let mut m = [e.spi_out.to_be_bytes(), e.seq.to_be_bytes()].concat();
        m.extend(&iv);
        m.extend(aes_cbc(&e.ei, &iv, &p, true));
        let mac = opt.prf(&e.ai, &m);
        m.extend(&mac[..icv]);
        m
    }

    /// Unwraps an IPv6 packet. None if it's IKE.
    pub fn unwrap(&self, m: &[u8]) -> Option<Vec<u8>> {
        if m[..4] == [0; 4] {
            return None;
        }
        let e = self.esp.iter().find(|e| e.spi_in.to_be_bytes() == m[..4]).expect("unknown ESP SPI");
        let n = m.len() - self.opt.icv();
        assert_eq!(self.opt.prf(&e.ar, &m[..n])[..self.opt.icv()], m[n..], "ESP integrity");
        let p = aes_cbc(&e.er, &m[8..24], &m[24..n], false);
        let (next, pad) = (p[p.len() - 1], p[p.len() - 2] as usize);
        assert_eq!(next, 41);
        for (i, b) in p[p.len() - 2 - pad..p.len() - 2].iter().enumerate() {
            assert_eq!(*b as usize, i + 1, "ESP padding");
        }
        Some(p[..p.len() - 2 - pad].to_vec())
    }

    /// New ESP keys, then deletes the old ones.
    pub fn rekey_child(&mut self, link: Link) {
        self.rekey_child_with(false, link)
    }

    /// Asks for new ESP keys in a way that can't work. Returns the server's complaint.
    pub fn rekey_without_ke(&mut self, link: Link) -> Vec<(u8, Vec<u8>)> {
        let old = self.esp[0].spi_in.to_be_bytes();
        let integ = if self.opt.sha256 { 12 } else { 2 };
        self.exchange(36, &[
            (41, [&[3, 4], &16393u16.to_be_bytes()[..], &old].concat()),
            (33, proposal(3, &rnd(4), &[(1, 12, self.opt.bits), (3, integ, 0), (4, 14, 0), (5, 0, 0)])),
            (40, rnd(32)),
            (44, all_v6()),
            (45, all_v6()),
        ], link).unwrap()
    }

    /// With or without Diffie-Hellman.
    pub fn rekey_child_with(&mut self, dh: bool, link: Link) {
        let p = BigUint::parse_bytes(P2048.as_bytes(), 16).unwrap();
        let x = BigUint::from_bytes_be(&rnd(32));
        let pad = |v: BigUint| { let b = v.to_bytes_be(); [vec![0; 256 - b.len()], b].concat() };
        let ni = rnd(32);
        let spi_in = u32::from_be_bytes(rnd(4).try_into().unwrap()) | 0x10000;
        let old = self.esp[0].spi_in;
        let integ = if self.opt.sha256 { 12 } else { 2 };
        let mut kinds = vec![(1, 12, self.opt.bits), (3, integ, 0), (5, 0, 0)];
        if dh {
            kinds.push((4, 14, 0));
        }
        let mut ask = vec![
            (41, [&[3, 4], &16393u16.to_be_bytes()[..], &old.to_be_bytes()].concat()),
            (33, proposal(3, &spi_in.to_be_bytes(), &kinds)),
            (40, ni.clone()),
            (44, self.opt.ts[0].clone()),
            (45, self.opt.ts[1].clone()),
        ];
        if dh {
            ask.push((34, [&[0, 14, 0, 0], &pad(BigUint::from(2u8).modpow(&x, &p))[..]].concat()));
        }
        let r = self.exchange(36, &ask, link).unwrap();
        check_ts(find(&r, 44).unwrap(), &self.opt.ts[0]);
        check_ts(find(&r, 45).unwrap(), &self.opt.ts[1]);
        let nr = find(&r, 40).unwrap().to_vec();
        let secret = match find(&r, 34) {
            Some(ke) => pad(BigUint::from_bytes_be(&ke[4..]).modpow(&x, &p)),
            None => vec![],
        };
        assert_eq!(secret.is_empty(), !dh);
        self.add_child(find(&r, 33).unwrap(), spi_in, &[secret, ni, nr].concat());
        let d = [&[3, 4, 0, 1], &old.to_be_bytes()[..]].concat();
        let r = self.exchange(37, &[(42, d)], link).unwrap();
        assert_eq!(find(&r, 42).unwrap()[4..], self.esp[0].spi_out.to_be_bytes());
        self.esp.remove(0);
    }

    /// New IKE keys, then deletes the old SA.
    pub fn rekey_ike(&mut self, link: Link) {
        let p = BigUint::parse_bytes(P2048.as_bytes(), 16).unwrap();
        let x = BigUint::from_bytes_be(&rnd(32));
        let pad = |v: BigUint| { let b = v.to_bytes_be(); [vec![0; 256 - b.len()], b].concat() };
        let y = pad(BigUint::from(2u8).modpow(&x, &p));
        let (ni, spi) = (rnd(32), rnd(8));
        let (prf, integ) = if self.opt.sha256 { (5, 12) } else { (2, 2) };
        let r = self.exchange(36, &[
            (33, proposal(1, &spi, &[(1, 12, self.opt.bits), (2, prf, 0), (3, integ, 0), (4, 14, 0)])),
            (40, ni.clone()),
            (34, [&[0, 14, 0, 0], &y[..]].concat()),
        ], link).unwrap();
        let spi_r = find(&r, 33).unwrap()[8..16].to_vec();
        let nr = find(&r, 40).unwrap().to_vec();
        let secret = pad(BigUint::from_bytes_be(&find(&r, 34).unwrap()[4..]).modpow(&x, &p));
        assert!(self.exchange(37, &[(42, vec![1, 0, 0, 0])], link).is_some(), "delete of the old SA");
        let seed = self.opt.prf(&self.d, &[&secret[..], &ni, &nr].concat());
        let (h, e) = (self.opt.hash_len(), self.opt.bits as usize / 8);
        let km = self.opt.prf_plus(&seed, &[&ni[..], &nr, &spi, &spi_r].concat(), 5 * h + 2 * e);
        let at = |i: usize, n: usize| km[i..i + n].to_vec();
        (self.d, self.ai, self.ar, self.ei, self.er) = (at(0, h), at(h, h), at(2 * h, h), at(3 * h, e), at(3 * h + e, e));
        (self.spi_i, self.spi_r, self.msg_id) = (spi, spi_r, 0);
    }
}

fn eap_response(id: u8, typ: u8, sub: u8, attrs: &[u8]) -> Vec<u8> {
    let mut m = vec![2, id];
    m.extend(((8 + attrs.len()) as u16).to_be_bytes());
    m.extend([typ, sub, 0, 0]);
    m.extend(attrs);
    m
}

/// RFC 4187 section 7. Returns K_aut and MSK.
fn aka_keys(identity: &str, ck: &[u8], ik: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use sha1::Digest;
    fips_keys(&sha1::Sha1::digest([identity.as_bytes(), ik, ck].concat()))
}

/// K_aut and MSK from MK, by the FIPS 186-2 generator: EAP-AKA and EAP-SIM alike.
fn fips_keys(mk: &[u8]) -> (Vec<u8>, Vec<u8>) {
    // FIPS 186-2 change notice 1, q omitted: XKEY = (1 + XKEY + w) mod 2^160
    let mut xkey: [u8; 20] = mk.try_into().unwrap();
    let mut out = vec![];
    while out.len() < 160 {
        let mut block = [0u8; 64];
        block[..20].copy_from_slice(&xkey);
        let w = sha1_g(&block);
        out.extend(w);
        let mut carry = 1u16;
        for i in (0..20).rev() {
            let s = xkey[i] as u16 + w[i] as u16 + carry;
            xkey[i] = s as u8;
            carry = s >> 8;
        }
    }
    (out[16..32].to_vec(), out[32..96].to_vec())
}

/// SHA-1's compression function, written out: no library offers it without padding.
fn sha1_g(block: &[u8; 64]) -> [u8; 20] {
    let mut w: Vec<u32> = block.chunks(4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).collect();
    for i in 16..80 {
        w.push((w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1));
    }
    let h0 = [0x67452301u32, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let [mut a, mut b, mut c, mut d, mut e] = h0;
    for (i, wi) in w.iter().enumerate() {
        let (f, k) = match i / 20 {
            0 => ((b & c) | (!b & d), 0x5A827999),
            1 => (b ^ c ^ d, 0x6ED9EBA1),
            2 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
            _ => (b ^ c ^ d, 0xCA62C1D6u32),
        };
        let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
        (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
    }
    let mut out = [0; 20];
    for (i, v) in [a, b, c, d, e].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&h0[i].wrapping_add(*v).to_be_bytes());
    }
    out
}

/// RFC 9048 section 3. Returns K_aut and MSK.
fn prime_keys(identity: &str, ck: &[u8], ik: &[u8], sqn_ak: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let s = [&[0x20], &b"WLAN"[..], &[0, 4], sqn_ak, &[0, 6]].concat();
    let k = hmac_sha256(&[ck, ik].concat(), &s);
    let key = [&k[16..], &k[..16]].concat(); // IK' | CK'
    let s = [b"EAP-AKA'", identity.as_bytes()].concat();
    let (mut t, mut out) = (vec![], vec![]);
    for i in 1..=7u8 {
        t = hmac_sha256(&key, &[&t[..], &s, &[i]].concat());
        out.extend(&t);
    }
    (out[16..48].to_vec(), out[80..144].to_vec())
}

/// Checks the server's signature with the key in its certificate.
fn verify(cert: &[u8], auth: &[u8], octets: &[u8], modern: bool) {
    use rsa::pkcs8::DecodePublicKey;
    // the only SubjectPublicKeyInfo for a 2048-bit RSA key starts like this
    let start = [0x30, 0x82, 0x01, 0x22, 0x30, 0x0d];
    let i = cert.windows(6).position(|w| w == start).expect("RSA key in the certificate");
    let key = rsa::PublicKey::from_public_key_der(&cert[i..i + 294]).unwrap();
    use sha1::Digest;
    let r = if modern {
        assert_eq!(auth[0], 14, "RFC 7427 signature");
        let n = auth[4] as usize;
        key.verify(rsa::pkcs1v15::Pkcs1v15Sign::new::<sha2::Sha256>(), &sha2::Sha256::digest(octets), &auth[5 + n..])
    } else {
        assert_eq!(auth[0], 1, "RSA signature");
        key.verify(rsa::pkcs1v15::Pkcs1v15Sign::new::<sha1::Sha1>(), &sha1::Sha1::digest(octets), &auth[4..])
    };
    r.expect("signature from the server");
}
