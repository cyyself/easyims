//! The phone's tunnel to the ePDG: IKEv2 (RFC 7296) as initiator with EAP-AKA (RFC 4187) or
//! EAP-AKA' (RFC 9048), then ESP in UDP 4500 (RFC 3948).
//!
//! Message formats, algorithms, ESP and the AKA key derivations are the server's; only the
//! initiator's side is here. A bad message from the network is dropped, never a panic.

use super::sim::{Answer, Sim};
use crate::base::crypto::{ct_eq, random, random_spi, random_vec, Dh, Hash, Keys};
use crate::epdg::eap::{aka_keys, aka_prime_keys};
use crate::epdg::esp::{Inbound, Outbound};
use crate::epdg::ike::msg::*;
use crate::sim::milenage::Vector;
use crate::base::util::Reader;
use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv6Addr;

type Time = u64;

/// A NAT-T keepalive this often, when nothing else was sent.
const KEEPALIVE: Time = 20_000;
/// Silence after which we check that the ePDG is still there.
const DPD: Time = 120_000;

fn transform(kind: u8, id: u16, key_bits: Option<u16>) -> Transform {
    Transform { kind, id, key_bits }
}

/// What we offer for IKE: AES-CBC, SHA-256 or SHA-1, and three groups.
fn ike_offer() -> Proposal {
    let t = vec![
        transform(1, 12, Some(128)), transform(1, 12, Some(256)),
        transform(2, 5, None), transform(2, 2, None),
        transform(3, 12, None), transform(3, 2, None),
        transform(4, 19, None), transform(4, 14, None), transform(4, 31, None),
    ];
    Proposal { num: 1, proto: PROTO_IKE, spi: vec![], transforms: t }
}

fn esp_offer(spi: u32) -> Proposal {
    let t = vec![transform(1, 12, Some(128)), transform(1, 12, Some(256)), transform(3, 2, None), transform(3, 12, None), transform(5, 0, None)];
    Proposal { num: 1, proto: PROTO_ESP, spi: spi.to_be_bytes().to_vec(), transforms: t }
}

/// A traffic selector for all of IPv6.
fn all_v6() -> Vec<u8> {
    let mut v = vec![1, 0, 0, 0, 8, 0, 0, 40, 0, 0, 255, 255];
    v.extend([0; 16]);
    v.extend([0xff; 16]);
    v
}

/// The algorithms the ePDG chose from our offer: one proposal, every transform one of ours.
fn chosen(sa: &[u8], offer: &Proposal) -> Option<crate::epdg::ike::msg::Suite> {
    let ps = parse_sa(sa)?;
    let [p] = &ps[..] else { return None };
    if p.proto != offer.proto || !p.transforms.iter().all(|t| offer.transforms.contains(t)) {
        return None;
    }
    choose(&ps, offer.proto, None, offer.proto == PROTO_IKE)
}

// ---------------------------------------------------------------- EAP-AKA

enum EapResult {
    Reply(Vec<u8>),
    /// The network is not who it says: its AUTN is wrong. Tell it, then give up.
    Rejected(Vec<u8>),
    Fail(&'static str),
}

fn eap_response(id: u8, typ: u8, sub: u8, attrs: &[u8]) -> Vec<u8> {
    let mut m = vec![2, id];
    m.extend(((8 + attrs.len()) as u16).to_be_bytes());
    m.extend([typ, sub, 0, 0]);
    m.extend(attrs);
    m
}

/// Answers one EAP request. `msk` is set once a challenge succeeds; `sqn_moved` when the SIM's
/// SQN changed and must be saved.
fn eap_answer(sim: &mut Sim, identity: &str, eap: &[u8], msk: &mut Vec<u8>, sqn_moved: &mut bool) -> EapResult {
    if eap.len() < 5 || eap[0] != 1 || u16::from_be_bytes([eap[2], eap[3]]) as usize != eap.len() {
        return EapResult::Fail("a malformed EAP request");
    }
    let (id, typ) = (eap[1], eap[4]);
    if typ == 1 {
        let mut m = vec![2, id];
        m.extend(((5 + identity.len()) as u16).to_be_bytes());
        m.push(1);
        m.extend(identity.bytes());
        return EapResult::Reply(m);
    }
    if typ != crate::epdg::eap::T_AKA && typ != crate::epdg::eap::T_AKA_PRIME {
        // NAK: we only do AKA
        return EapResult::Reply(vec![2, id, 0, 6, 3, crate::epdg::eap::T_AKA]);
    }
    if eap.len() < 8 {
        return EapResult::Fail("a short EAP-AKA request");
    }
    let prime = typ == crate::epdg::eap::T_AKA_PRIME;
    let mut at = BTreeMap::new();
    let mut mac_at = None;
    let mut i = 8;
    while i + 2 <= eap.len() {
        let n = eap[i + 1] as usize * 4;
        if n < 4 || i + n > eap.len() {
            return EapResult::Fail("malformed EAP attributes");
        }
        if eap[i] == 11 && n == 20 {
            mac_at = Some(i + 4);
        }
        at.insert(eap[i], eap[i + 2..i + n].to_vec());
        i += n;
    }
    match eap[5] {
        5 => {
            // AKA-Identity: our permanent identity
            let mut a = vec![14, 1 + identity.len().div_ceil(4) as u8];
            a.extend((identity.len() as u16).to_be_bytes());
            a.extend(identity.bytes());
            a.resize(a.len().next_multiple_of(4), 0);
            EapResult::Reply(eap_response(id, typ, 5, &a))
        }
        1 => {
            let (Some(rand), Some(autn), Some(mac_at)) = (at.get(&1), at.get(&2), mac_at) else {
                return EapResult::Fail("a challenge without RAND, AUTN or MAC");
            };
            let (Ok(rand), Ok(autn)) = (<[u8; 16]>::try_from(rand.get(2..).unwrap_or(&[])), <[u8; 16]>::try_from(autn.get(2..).unwrap_or(&[]))) else {
                return EapResult::Fail("a bad RAND or AUTN");
            };
            match sim.authenticate(&rand, &autn) {
                Answer::BadMac => EapResult::Rejected(eap_response(id, typ, 2, &[])),
                Answer::Sync { auts } => EapResult::Reply(eap_response(id, typ, 4, &[&[4, 4], &auts[..]].concat())),
                Answer::Ok { res, ck, ik } => {
                    *sqn_moved = true;
                    let v = Vector { rand, autn, res: res.clone(), ck, ik };
                    let keys = if prime {
                        let Some(net) = at.get(&23).filter(|n| n.len() >= 2) else { return EapResult::Fail("AKA' without a network name") };
                        let name = &net[2..(2 + u16::from_be_bytes([net[0], net[1]]) as usize).min(net.len())];
                        if at.get(&24).map(|k| &k[..]) != Some(&[0, 1]) || autn[6] & 0x80 == 0 {
                            return EapResult::Fail("AKA' with an unknown KDF, or without the separation bit");
                        }
                        aka_prime_keys(identity.as_bytes(), &v, name)
                    } else {
                        aka_keys(identity.as_bytes(), &v)
                    };
                    let hash = if prime { Hash::Sha256 } else { Hash::Sha1 };
                    let mac = |m: &[u8]| hash.hmac(&keys.k_aut, &[m])[..16].to_vec();
                    let mut z = eap.to_vec();
                    z[mac_at..mac_at + 16].fill(0);
                    if !ct_eq(&mac(&z), &eap[mac_at..mac_at + 16]) {
                        return EapResult::Fail("a wrong AT_MAC from the ePDG");
                    }
                    let mut a = vec![3, 1 + res.len().div_ceil(4) as u8];
                    a.extend(((res.len() * 8) as u16).to_be_bytes());
                    a.extend(&res);
                    a.resize(a.len().next_multiple_of(4), 0);
                    a.extend([11, 5, 0, 0]);
                    a.extend([0; 16]);
                    let mut m = eap_response(id, typ, 1, &a);
                    let sig = mac(&m);
                    let n = m.len();
                    m[n - 16..].copy_from_slice(&sig);
                    *msk = keys.msk;
                    EapResult::Reply(m)
                }
            }
        }
        12 => EapResult::Reply(eap_response(id, typ, 12, &[])),
        // client error: unable to process
        _ => EapResult::Reply(eap_response(id, typ, 14, &[22, 1, 0, 0])),
    }
}

// ---------------------------------------------------------------- the IKE SA

struct SaKeys {
    prf: Hash,
    d: Vec<u8>,
    /// Ours (initiator) and theirs.
    tx: Keys,
    rx: Keys,
    pi: Vec<u8>,
    pr: Vec<u8>,
    counter: u64,
}

enum Stage {
    /// Waiting to connect, at this time. MAX: until told to.
    Idle(Time),
    Init { dh: Dh, group: u16, ni: Vec<u8>, msg1: Vec<u8>, cookie: bool },
    Auth { ni: Vec<u8>, nr: Vec<u8>, msg1: Vec<u8>, msg2: Vec<u8>, idi: Vec<u8>, spi_in: u32, msk: Vec<u8>, last: bool },
    Up,
}

/// A request of ours waiting for its answer.
struct Pending {
    id: u32,
    packets: Vec<Vec<u8>>,
    next: Time,
    tries: u32,
}

/// What the tunnel tells the phone.
#[derive(Debug, PartialEq)]
pub enum Event {
    Up { address: Ipv6Addr, pcscf: Vec<Ipv6Addr>, dns: Vec<Ipv6Addr> },
    Down { why: String },
    /// The SIM's SQN moved: save it.
    Sqn,
    /// An IPv6 packet from the tunnel.
    Packet(Vec<u8>),
}

pub struct Tunnel {
    identity: String,
    stage: Stage,
    spi_i: u64,
    spi_r: u64,
    keys: Option<SaKeys>,
    /// Our next message ID, and the ePDG's next.
    my_id: u32,
    their_id: u32,
    /// Our last answer, for retransmissions of the ePDG's request.
    last_answer: Vec<Vec<u8>>,
    pending: Option<Pending>,
    /// Fragments: message ID, total, number -> data, first payload type.
    frags: Option<(u32, u16, BTreeMap<u16, Vec<u8>>, u8)>,
    esp: Option<(Outbound, Inbound)>,
    natt: bool,
    heard: Time,
    sent: Time,
    backoff: Time,
    group: u16,
    /// Datagrams to the ePDG: (its port, data).
    pub out: VecDeque<(u16, Vec<u8>)>,
    pub events: VecDeque<Event>,
}

impl Tunnel {
    /// `identity` is the NAI, such as 0001010123456789@nai.epc.mnc001.mcc001.3gppnetwork.org.
    /// It connects at the first `poll`.
    pub fn new(identity: String, now: Time) -> Tunnel {
        Tunnel {
            identity, stage: Stage::Idle(now), spi_i: 0, spi_r: 0, keys: None, my_id: 0, their_id: 0, last_answer: vec![],
            pending: None, frags: None, esp: None, natt: false, heard: now, sent: now, backoff: 2_000, group: 19,
            out: VecDeque::new(), events: VecDeque::new(),
        }
    }

    pub fn is_up(&self) -> bool {
        matches!(self.stage, Stage::Up)
    }

    /// Closes the tunnel politely, and stays down until `reconnect`.
    pub fn close(&mut self) {
        if self.is_up() {
            let mut p = Payloads::default();
            p.add(P_DELETE, vec![1, 0, 0, 0]);
            let m = self.seal(INFORMATIONAL, INITIATOR, self.my_id, &p);
            self.send(m);
        }
        self.reset();
        self.stage = Stage::Idle(Time::MAX);
    }

    pub fn reconnect(&mut self, now: Time) {
        self.reset();
        self.backoff = 2_000;
        self.stage = Stage::Idle(now);
    }

    fn reset(&mut self) {
        (self.keys, self.esp, self.pending, self.frags) = (None, None, None, None);
        self.last_answer.clear();
        self.natt = false;
    }

    fn fail(&mut self, now: Time, why: impl Into<String>) {
        self.reset();
        self.stage = Stage::Idle(now + self.backoff);
        self.backoff = (self.backoff * 2).min(300_000);
        self.events.push_back(Event::Down { why: why.into() });
    }

    fn send(&mut self, m: Vec<u8>) {
        if self.natt {
            self.out.push_back((4500, [&[0; 4], &m[..]].concat()));
        } else {
            self.out.push_back((500, m));
        }
    }

    fn request(&mut self, now: Time, packets: Vec<Vec<u8>>) {
        for p in &packets {
            self.send(p.clone());
        }
        self.sent = now;
        self.pending = Some(Pending { id: self.my_id, packets, next: now + 1_000, tries: 0 });
        self.my_id += 1;
    }

    /// When `poll` next has something to do.
    pub fn deadline(&self) -> Time {
        match (&self.stage, &self.pending) {
            (Stage::Idle(at), _) => *at,
            (_, Some(p)) => p.next,
            (Stage::Up, None) => (self.heard + DPD).min(self.sent + KEEPALIVE),
            _ => Time::MAX,
        }
    }

    pub fn poll(&mut self, now: Time) {
        if let Stage::Idle(at) = self.stage {
            if now >= at {
                self.start(now, self.group);
            }
            return;
        }
        if let Some(p) = &mut self.pending {
            if now >= p.next {
                p.tries += 1;
                if p.tries > 6 {
                    return self.fail(now, "the ePDG stopped answering");
                }
                p.next = now + (1_000 << p.tries.min(5));
                for m in p.packets.clone() {
                    self.send(m);
                }
                self.sent = now;
            }
            return;
        }
        if self.is_up() {
            if now >= self.heard + DPD {
                let m = self.seal(INFORMATIONAL, INITIATOR, self.my_id, &Payloads::default());
                self.request(now, vec![m]);
            } else if now >= self.sent + KEEPALIVE {
                self.out.push_back((4500, vec![0xff]));
                self.sent = now;
            }
        }
    }

    fn start(&mut self, now: Time, group: u16) {
        self.reset();
        self.group = group;
        let Some(dh) = Dh::new(group) else { return self.fail(now, format!("no Diffie-Hellman group {group}")) };
        self.spi_i = u64::from_be_bytes(random());
        (self.spi_r, self.my_id, self.their_id) = (0, 0, 0);
        let ni = random_vec(32);
        let mut p = Payloads::default();
        p.add(P_SA, build_sa(&ike_offer()));
        p.add(P_KE, [&group.to_be_bytes()[..], &[0, 0], &dh.public].concat());
        p.add(P_NONCE, ni.clone());
        // random hashes: we look NATed, so ESP goes in UDP 4500 and needs no kernel
        p.notify(N_NATD_SRC, &random::<20>());
        p.notify(N_NATD_DST, &random::<20>());
        p.notify(N_FRAGMENTATION, &[]);
        let body = p.build();
        let mut m = Header { spi_i: self.spi_i, spi_r: 0, next: p.first(), exchange: SA_INIT, flags: INITIATOR, id: 0 }.build(body.len());
        m.extend(body);
        self.stage = Stage::Init { dh, group, ni, msg1: m.clone(), cookie: false };
        self.request(now, vec![m]);
    }

    /// The same IKE_SA_INIT again with the ePDG's cookie first (RFC 7296 2.6): the cookie
    /// covers our Ni, so nothing else may change.
    fn cookie_retry(&mut self, now: Time, c: &[u8]) {
        let Stage::Init { msg1, cookie, .. } = &mut self.stage else { return };
        let Some(mut p) = Header::parse(msg1).and_then(|h| Payloads::parse(h.next, &msg1[Header::LEN..])) else { return };
        let mut n = Payloads::default();
        n.notify(N_COOKIE, c);
        p.0.insert(0, n.0.remove(0));
        let body = p.build();
        let mut m = Header { spi_i: self.spi_i, spi_r: 0, next: p.first(), exchange: SA_INIT, flags: INITIATOR, id: 0 }.build(body.len());
        m.extend(body);
        (*msg1, *cookie) = (m.clone(), true);
        self.my_id = 0;
        self.request(now, vec![m]);
    }

    /// A datagram from the ePDG; `port` is the one it came from.
    pub fn receive(&mut self, now: Time, port: u16, d: &[u8], sim: &mut Sim) {
        if port != 4500 {
            return self.ike(now, d, sim);
        }
        if d == [0xff] {
            return;
        }
        if d.len() >= 4 && d[..4] == [0; 4] {
            return self.ike(now, &d[4..], sim);
        }
        let Some((_, inb)) = &mut self.esp else { return };
        if let Some((next, p, _)) = inb.open(d) {
            self.heard = now;
            if next == 41 {
                self.events.push_back(Event::Packet(p));
            }
        }
    }

    /// Sends an IPv6 packet through the tunnel.
    pub fn send_packet(&mut self, now: Time, p: &[u8]) {
        if let (Stage::Up, Some((out, _))) = (&self.stage, &mut self.esp) {
            if let Some(m) = out.seal(41, p) {
                self.out.push_back((4500, m));
                self.sent = now;
            }
        }
    }

    fn ike(&mut self, now: Time, m: &[u8], sim: &mut Sim) {
        let Some(h) = Header::parse(m) else { return };
        if h.spi_i != self.spi_i || h.flags & INITIATOR != 0 {
            return;
        }
        let response = h.flags & RESPONSE != 0;
        if h.exchange == SA_INIT {
            if response {
                self.init_answer(now, &h, m);
            }
            return;
        }
        if self.keys.is_none() || h.spi_r != self.spi_r {
            return;
        }
        if response && self.pending.as_ref().map(|p| p.id) != Some(h.id) {
            return;
        }
        if !response && h.id != self.their_id {
            if h.id.wrapping_add(1) == self.their_id {
                for p in self.last_answer.clone() {
                    self.send(p);
                }
            }
            return;
        }
        let Some(p) = self.open(&h, m) else { return };
        self.heard = now;
        if response {
            self.pending = None;
            if h.exchange == AUTH {
                self.auth_answer(now, sim, &p);
            }
        } else {
            self.their_id += 1;
            self.answer_request(now, &h, &p);
        }
    }

    /// Checks and decrypts an SK or SKF message; the payloads once all fragments are in.
    fn open(&mut self, h: &Header, m: &[u8]) -> Option<Payloads> {
        let k = self.keys.as_ref()?;
        let mut r = Reader(&m[Header::LEN..]);
        let (next, _, len) = (r.u8()?, r.u8()?, r.u16()? as usize);
        if len != m.len() - Header::LEN {
            return None;
        }
        let unpad = |mut p: Vec<u8>| {
            let n = p.pop()? as usize;
            p.truncate(p.len().checked_sub(n)?);
            Some(p)
        };
        match h.next {
            P_SK => {
                let at = Header::LEN + 4;
                Payloads::parse(next, &unpad(k.rx.open(&m[..at], &m[at..])?)?)
            }
            P_SKF => {
                let (n, total) = (r.u16()?, r.u16()?);
                let at = Header::LEN + 8;
                if n == 0 || n > total || total > 32 {
                    return None;
                }
                let plain = unpad(k.rx.open(&m[..at], &m[at..])?)?;
                let f = match &mut self.frags {
                    Some(f) if f.0 == h.id && f.1 == total => f,
                    f => f.insert((h.id, total, BTreeMap::new(), 0)),
                };
                if n == 1 {
                    f.3 = next;
                }
                f.2.insert(n, plain);
                if f.2.len() < total as usize {
                    return None;
                }
                let (_, _, parts, first) = self.frags.take()?;
                Payloads::parse(first, &parts.into_values().flatten().collect::<Vec<_>>())
            }
            _ => None,
        }
    }

    fn seal(&mut self, exchange: u8, flags: u8, id: u32, p: &Payloads) -> Vec<u8> {
        let (spi_i, spi_r) = (self.spi_i, self.spi_r);
        let k = self.keys.as_mut().expect("IKE keys");
        let body = p.build();
        let block = k.tx.cipher.block();
        let pad = (block - (body.len() + 1) % block) % block;
        let mut plain = body;
        plain.extend(vec![0; pad]);
        plain.push(pad as u8);
        let len = 4 + k.tx.cipher.iv_len() + plain.len() + k.tx.icv_len();
        let mut m = Header { spi_i, spi_r, next: P_SK, exchange, flags, id }.build(len);
        m.extend([p.first(), 0]);
        m.extend((len as u16).to_be_bytes());
        k.counter += 1;
        let sealed = k.tx.seal(&m, plain, k.counter);
        m.extend(sealed);
        m
    }

    fn init_answer(&mut self, now: Time, h: &Header, m: &[u8]) {
        let Stage::Init { dh, group, ni, msg1, cookie } = &self.stage else { return };
        if h.id != 0 || self.pending.as_ref().map(|p| p.id) != Some(0) {
            return;
        }
        let Some(p) = Payloads::parse(h.next, &m[Header::LEN..]) else { return };
        if let Some(c) = p.notification(N_COOKIE) {
            if c.len() <= 64 && !*cookie {
                let c = c.to_vec();
                self.cookie_retry(now, &c);
            }
            return;
        }
        if let Some(g) = p.notification(N_INVALID_KE) {
            let g = <[u8; 2]>::try_from(g).map_or(0, u16::from_be_bytes);
            if g != *group && ike_offer().transforms.iter().any(|t| t.kind == 4 && t.id == g) {
                return self.start(now, g);
            }
            return self.fail(now, "the ePDG wants a Diffie-Hellman group we don't have");
        }
        if p.notification(N_NO_PROPOSAL).is_some() {
            return self.fail(now, "the ePDG accepts none of our algorithms");
        }
        let (Some(sa), Some(ke), Some(nr)) = (p.get(P_SA), p.get(P_KE), p.get(P_NONCE)) else {
            return self.fail(now, "the ePDG refused to start");
        };
        let Some(s) = chosen(sa, &ike_offer()) else { return self.fail(now, "the ePDG chose algorithms we didn't offer") };
        let (Some(prf), Some(integ)) = (s.prf, s.integ) else { return self.fail(now, "the ePDG chose no PRF or integrity") };
        if s.group != Some(*group) || ke.len() < 4 || ke[..2] != group.to_be_bytes() || !(16..=256).contains(&nr.len()) {
            return self.fail(now, "a broken IKE_SA_INIT answer");
        }
        let Some(secret) = dh.shared(&ke[4..]) else { return self.fail(now, "a bad Diffie-Hellman value from the ePDG") };
        self.spi_r = h.spi_r;
        let (hl, el, al) = (prf.len(), s.cipher.key_len(), integ.hash.len());
        let seed = prf.hmac(&[&ni[..], nr].concat(), &[&secret]);
        let km = prf.prf_plus(&seed, &[&ni[..], nr, &self.spi_i.to_be_bytes(), &self.spi_r.to_be_bytes()].concat(), 3 * hl + 2 * al + 2 * el);
        let mut o = 0;
        let mut take = |n: usize| {
            o += n;
            km[o - n..o].to_vec()
        };
        let d = take(hl);
        let (ai, ar) = (take(al), take(al));
        let (ei, er) = (take(el), take(el));
        let (pi, pr) = (take(hl), take(hl));
        let keys = |ek, ak| Keys { cipher: s.cipher, integ: Some(integ), ek, ak };
        self.keys = Some(SaKeys { prf, d, tx: keys(ei, ai), rx: keys(er, ar), pi, pr, counter: 0 });
        self.pending = None;
        self.natt = true;

        // IKE_AUTH, first round: who we are and what we want, but no AUTH, which means EAP
        let idi = [&[3, 0, 0, 0], self.identity.as_bytes()].concat();
        let spi_in = random_spi();
        let mut a = Payloads::default();
        a.add(P_IDI, idi.clone());
        a.add(P_IDR, b"\x02\0\0\0ims".to_vec());
        // CFG_REQUEST: IPv6 address, DNS, P-CSCF
        a.add(P_CP, vec![1, 0, 0, 0, 0, 8, 0, 0, 0, 10, 0, 0, 0, 21, 0, 0]);
        a.add(P_SA, build_sa(&esp_offer(spi_in)));
        a.add(P_TSI, all_v6());
        a.add(P_TSR, all_v6());
        a.notify(16384, &[]); // INITIAL_CONTACT
        let (ni, msg1, msg2) = (ni.clone(), msg1.clone(), m.to_vec());
        let msg = self.seal(AUTH, INITIATOR, 1, &a);
        self.my_id = 1;
        self.stage = Stage::Auth { ni, nr: nr.to_vec(), msg1, msg2, idi, spi_in, msk: vec![], last: false };
        self.request(now, vec![msg]);
    }

    fn auth_answer(&mut self, now: Time, sim: &mut Sim, p: &Payloads) {
        let refused = |p: &Payloads| {
            p.0.iter().filter(|x| x.0 == P_NOTIFY && x.1.len() >= 4).map(|x| u16::from_be_bytes([x.1[2], x.1[3]])).find(|t| *t < 16384)
        };
        let Stage::Auth { last, .. } = &self.stage else { return };
        if *last {
            return self.auth_done(now, p);
        }
        let Some(eap) = p.get(P_EAP) else {
            return self.fail(now, match refused(p) {
                Some(N_AUTH_FAILED) => "the ePDG refused this SIM".into(),
                Some(e) => format!("the ePDG refused: notify {e}"),
                None => "no EAP from the ePDG".into(),
            });
        };
        let eap = eap.to_vec();
        match eap.first() {
            Some(3) => {
                // EAP success: our AUTH, from the MSK
                let Stage::Auth { nr, msg1, idi, msk, last, .. } = &mut self.stage else { return };
                if msk.is_empty() {
                    return self.fail(now, "EAP success without a challenge");
                }
                *last = true;
                let k = self.keys.as_ref().unwrap();
                let key = k.prf.hmac(msk, &[b"Key Pad for IKEv2"]);
                let mine = k.prf.hmac(&key, &[msg1, nr, &k.prf.hmac(&k.pi, &[idi])]);
                let mut a = Payloads::default();
                a.add(P_AUTH, [&[2, 0, 0, 0], &mine[..]].concat());
                let m = self.seal(AUTH, INITIATOR, self.my_id, &a);
                self.request(now, vec![m]);
            }
            Some(4) => self.fail(now, "EAP failure: the network refused this SIM"),
            _ => {
                let Stage::Auth { msk, .. } = &mut self.stage else { return };
                let mut moved = false;
                let r = eap_answer(sim, &self.identity, &eap, msk, &mut moved);
                if moved {
                    self.events.push_back(Event::Sqn);
                }
                match r {
                    EapResult::Reply(a) => {
                        let mut p = Payloads::default();
                        p.add(P_EAP, a);
                        let m = self.seal(AUTH, INITIATOR, self.my_id, &p);
                        self.request(now, vec![m]);
                    }
                    EapResult::Rejected(a) => {
                        let mut p = Payloads::default();
                        p.add(P_EAP, a);
                        let m = self.seal(AUTH, INITIATOR, self.my_id, &p);
                        self.send(m);
                        self.fail(now, "the network failed the SIM's check: is it the network of this SIM?");
                    }
                    EapResult::Fail(why) => self.fail(now, why),
                }
            }
        }
    }

    /// The last round: the ePDG's AUTH, our ESP SA, address and P-CSCF.
    fn auth_done(&mut self, now: Time, p: &Payloads) {
        let Stage::Auth { ni, nr, msg2, spi_in, msk, .. } = &self.stage else { return };
        let k = self.keys.as_ref().unwrap();
        let key = k.prf.hmac(msk, &[b"Key Pad for IKEv2"]);
        let idr = p.get(P_IDR).unwrap_or(b"\x02\0\0\0ims").to_vec();
        let theirs = k.prf.hmac(&key, &[msg2, ni, &k.prf.hmac(&k.pr, &[&idr])]);
        let Some(auth) = p.get(P_AUTH) else { return self.fail(now, "the ePDG refused our AUTH") };
        if auth.len() < 4 || !ct_eq(&auth[4..], &theirs) {
            return self.fail(now, "the ePDG's AUTH is wrong: it isn't the network of this SIM");
        }
        let (Some(sa), Some(cp)) = (p.get(P_SA), p.get(P_CP)) else { return self.fail(now, "the ePDG gave no tunnel") };
        let Some(s) = chosen(sa, &esp_offer(*spi_in)) else { return self.fail(now, "the ePDG chose ESP algorithms we didn't offer") };
        let (Ok(spi_out), Some(integ)) = (<[u8; 4]>::try_from(&s.reply.spi[..]), s.integ) else { return self.fail(now, "a bad ESP SA from the ePDG") };
        let (el, al) = (s.cipher.key_len(), integ.hash.len());
        let km = k.prf.prf_plus(&k.d, &[&ni[..], nr].concat(), 2 * (el + al));
        let at = |i: usize, n: usize| km[i..i + n].to_vec();
        let keys = |ek, ak| Keys { cipher: s.cipher, integ: Some(integ), ek, ak };
        let out = Outbound::new(u32::from_be_bytes(spi_out), keys(at(0, el), at(el, al)));
        let inb = Inbound::new(*spi_in, keys(at(el + al, el), at(2 * el + al, al)));
        let (mut addr, mut pcscf, mut dns) = (None, vec![], vec![]);
        let mut r = Reader(cp.get(4..).unwrap_or(&[]));
        while let (Some(t), Some(n)) = (r.u16(), r.u16()) {
            let Some(v) = r.take(n as usize) else { break };
            let a16 = |v: &[u8]| <[u8; 16]>::try_from(v.get(..16)?).ok().map(Ipv6Addr::from);
            match (t & 0x7fff, v.len()) {
                (8, 17) => addr = a16(v).map(|a| (a, v[16])),
                (10, 16) => dns.extend(a16(v)),
                (21, 16) => pcscf.extend(a16(v)),
                _ => {}
            }
        }
        let Some((a, plen)) = addr else { return self.fail(now, "no IPv6 address from the ePDG") };
        if pcscf.is_empty() {
            return self.fail(now, "no P-CSCF from the ePDG");
        }
        // like phones do: our own interface ID in the prefix we were given
        let mut mine = a.octets();
        if plen <= 64 {
            mine[8..].copy_from_slice(&random::<8>());
            mine[8] &= 0xfd;
        }
        let address = Ipv6Addr::from(mine);
        self.esp = Some((out, inb));
        self.stage = Stage::Up;
        self.backoff = 2_000;
        self.events.push_back(Event::Up { address, pcscf, dns });
    }

    fn answer_request(&mut self, now: Time, h: &Header, p: &Payloads) {
        let mut reply = Payloads::default();
        let mut down = false;
        match h.exchange {
            INFORMATIONAL => {
                for (t, d) in &p.0 {
                    if *t == P_DELETE && d.len() >= 4 {
                        if d[0] == PROTO_ESP {
                            if let Some((_, inb)) = &self.esp {
                                reply.add(P_DELETE, [&[3, 4, 0, 1], &inb.spi.to_be_bytes()[..]].concat());
                            }
                        }
                        down |= d[0] == PROTO_IKE || d[0] == PROTO_ESP;
                    }
                }
            }
            CREATE_CHILD => {
                reply.notify(N_NO_ADDITIONAL_SAS, &[]);
            }
            _ => {}
        }
        // I is the SA's original initiator, set on our answers too (RFC 7296 3.1)
        let m = self.seal(h.exchange, INITIATOR | RESPONSE, h.id, &reply);
        self.last_answer = vec![m.clone()];
        self.send(m);
        if down {
            self.fail(now, "the ePDG closed the tunnel");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card() -> Sim {
        Sim::new("001010000000001", &[1; 16], &[2; 16]).unwrap()
    }

    fn payloads(m: &[u8]) -> Payloads {
        Payloads::parse(Header::parse(m).unwrap().next, &m[Header::LEN..]).unwrap()
    }

    #[test]
    fn cookie_retry_keeps_the_first_message() {
        let mut t = Tunnel::new("0001010000000001@nai".into(), 0);
        t.poll(0);
        let (_, first) = t.out.pop_front().unwrap();
        let h = Header::parse(&first).unwrap();
        let mut p = Payloads::default();
        p.notify(N_COOKIE, &[7; 32]);
        let body = p.build();
        let mut r = Header { spi_i: h.spi_i, spi_r: 0, next: p.first(), exchange: SA_INIT, flags: RESPONSE, id: 0 }.build(body.len());
        r.extend(body);
        t.receive(1, 500, &r, &mut card());
        let (_, again) = t.out.pop_front().unwrap();
        assert_eq!(Header::parse(&again).unwrap().spi_i, h.spi_i);
        let (a, b) = (payloads(&first), payloads(&again));
        assert_eq!(b.0[0], p.0[0]);
        assert_eq!(&b.0[1..], &a.0[..]);
    }

    #[test]
    fn answers_carry_the_initiator_flag() {
        let mut t = Tunnel::new("0001010000000001@nai".into(), 0);
        let k = Keys { cipher: crate::base::crypto::Cipher::AesCbc(16), integ: Some(crate::base::crypto::Integ { hash: Hash::Sha256, icv: 16 }), ek: vec![3; 16], ak: vec![4; 32] };
        t.keys = Some(SaKeys { prf: Hash::Sha256, d: vec![], tx: k.clone(), rx: k, pi: vec![], pr: vec![], counter: 0 });
        (t.stage, t.spi_i, t.spi_r) = (Stage::Up, 1, 2);
        // a liveness check from the ePDG, the SA's responder: neither flag
        let dpd = t.seal(INFORMATIONAL, 0, 0, &Payloads::default());
        t.receive(1, 500, &dpd, &mut card());
        let (_, m) = t.out.pop_front().unwrap();
        let h = Header::parse(&m).unwrap();
        assert_eq!((h.flags, h.id), (INITIATOR | RESPONSE, 0));
    }
}
