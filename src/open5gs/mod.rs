//! Open5GS mode: its HSS checks SIMs, its SMF gives phones addresses, and its PCRF reserves
//! capacity for calls.

pub mod diameter;

use crate::open5gs::diameter::{self as dia, avp, avp32, find, Identity, Peer, VENDOR_3GPP};
use crate::epdg::ike::Time;
use crate::base::ip;
use crate::log;
use crate::sim::milenage::Vector;
use crate::sim::store::{AuthSource, Store};
use crate::base::util::Reader;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Our IPv4 address towards Open5GS.
    pub local: Ipv4Addr,
    /// Our address for phones, for SIP, sound and DNS. Any free IPv6 address.
    pub pcscf: Ipv6Addr,
    pub smf: Ipv4Addr,
    pub hss: Ipv4Addr,
    pub pcrf: Ipv4Addr,
    /// Our Diameter name.
    pub host: String,
    pub realm: String,
    pub apn: String,
    /// Network interface to create.
    pub tun: String,
    /// Ask the PCRF for a bearer for video (QCI 2), as for sound (QCI 1). Off, video goes on the
    /// IMS APN's default bearer: for eNBs that lose bursts of video on a QCI 2 bearer.
    pub video_bearer: bool,
}

impl Default for Settings {
    /// Matches the addresses in Open5GS's own sample configuration.
    fn default() -> Self {
        Settings {
            local: [127, 0, 0, 30].into(),
            pcscf: "fd00:ea51:1e55::1".parse().unwrap(),
            smf: [127, 0, 0, 4].into(),
            hss: [127, 0, 0, 8].into(),
            pcrf: [127, 0, 0, 9].into(),
            host: "easyims.localdomain".into(),
            realm: "localdomain".into(),
            apn: "ims".into(),
            tun: "easyims0".into(),
            video_bearer: true,
        }
    }
}

// ---- SIMs: the HSS, over SWx ----

/// Keys and SQN are in the HSS; phone numbers are ours.
pub struct Hss {
    pub store: Store,
    pub peer: Peer,
    /// A resynchronisation's answer is already the next challenge.
    ready: HashMap<String, Vector>,
}

const MULTIMEDIA_AUTH: u32 = 303;

impl Hss {
    pub fn connect(store: Store, addr: SocketAddr, id: Identity) -> Hss {
        Hss { store, peer: Peer::start("the HSS", addr, id, &[dia::SWX]), ready: HashMap::new() }
    }

    fn challenge(&self, imsi: &str, resync: Option<&[u8]>) -> Option<Vector> {
        let g = VENDOR_3GPP;
        let mut item = resync.map_or(vec![], |r| avp(610, g, r));
        item.extend(avp(608, g, b"EAP-AKA"));
        let more = [
            avp32(dia::AUTH_SESSION_STATE, 0, 1),
            avp(dia::USER_NAME, 0, imsi.as_bytes()),
            avp32(1032, g, 0), // RAT type: WLAN
            avp(612, g, &item),
            avp32(607, g, 1),
        ].concat();
        let Some(m) = self.peer.request(dia::SWX, MULTIMEDIA_AUTH, &more) else {
            log!("open5gs: no answer from the HSS");
            return None;
        };
        let code = dia::result(&m.avps);
        if code != dia::SUCCESS {
            log!("open5gs: the HSS refused {imsi}: {}", if code == 5001 { "unknown IMSI".into() } else { format!("error {code}") });
            return None;
        }
        let item = find(&m.avps, 612)?;
        let key = |c| find(item, c)?.try_into().ok();
        let authenticate = find(item, 609)?;
        Some(Vector {
            rand: authenticate.get(..16)?.try_into().ok()?,
            autn: authenticate.get(16..32)?.try_into().ok()?,
            res: find(item, 610)?.to_vec(),
            ck: key(625)?,
            ik: key(626)?,
        })
    }
}

impl AuthSource for Hss {
    fn vector(&mut self, imsi: &str) -> Option<Vector> {
        self.store.number(imsi)?; // a phone without a number isn't ours to serve
        self.ready.remove(imsi).or_else(|| self.challenge(imsi, None))
    }
    fn resync(&mut self, imsi: &str, rand: &[u8; 16], auts: &[u8; 14]) -> bool {
        let v = self.challenge(imsi, Some(&[&rand[..], auts].concat()));
        let ok = v.is_some();
        if let Some(v) = v {
            self.ready.insert(imsi.into(), v);
        }
        ok
    }
    fn number(&mut self, imsi: &str) -> Option<String> {
        self.store.number(imsi)
    }
    fn imsi(&mut self, number: &str) -> Option<String> {
        self.store.imsi(number)
    }
    fn index(&mut self, imsi: &str) -> Option<u16> {
        self.store.index(imsi)
    }
    fn allowed(&mut self, imsi: &str, s: crate::sim::store::Service) -> bool {
        self.store.allowed(imsi, s)
    }
}

// ---- call QoS: the PCRF, over Rx ----

/// The media of one side of a call.
#[derive(Clone, PartialEq, Debug)]
pub struct Flow {
    pub video: bool,
    /// Phone's and relay's ports, for RTP and RTCP.
    pub rtp: (u16, u16),
    pub rtcp: (u16, u16),
}

#[derive(Debug)]
pub enum Qos {
    Set { call: String, side: usize, ue: Ipv6Addr, flows: Vec<Flow> },
    End { call: String },
}

pub struct Pcrf {
    peer: Peer,
    relay: Ipv6Addr,
    sessions: HashMap<(String, usize), (String, Vec<Flow>)>,
    /// Answers to come, for the log: what was asked, and since when.
    asked: Vec<(String, std::time::Instant, std::sync::mpsc::Receiver<dia::Message>)>,
}

impl Pcrf {
    pub fn connect(addr: SocketAddr, id: Identity, relay: Ipv6Addr) -> Pcrf {
        Pcrf { peer: Peer::start("the PCRF", addr, id, &[dia::RX]), relay, sessions: HashMap::new(), asked: vec![] }
    }

    /// Nobody waits for the answers: a call without reserved capacity is still a call. They're
    /// logged when they come (`poll`): a phone on LTE may not send what has no bearer.
    pub fn handle(&mut self, q: Qos) {
        match q {
            Qos::Set { call, side, ue, flows } => {
                let s = self.sessions.entry((call, side)).or_insert_with(|| (self.peer.open_session(), vec![]));
                if s.1 == flows {
                    return;
                }
                s.1 = flows.clone();
                let mut more = avp(97, 0, &[&[0, 128], &ue.octets()[..]].concat()); // Framed-IPv6-Prefix
                for (i, f) in flows.iter().enumerate() {
                    more.extend(media(i as u32 + 1, f, ue, self.relay));
                }
                let what = flows.iter().map(|f| if f.video { "video" } else { "sound" }).collect::<Vec<_>>().join(" and ");
                if let Some(rx) = self.peer.send(dia::RX, 265, &s.0, &more) {
                    self.asked.push((format!("{what} for {ue}"), std::time::Instant::now(), rx));
                }
            }
            Qos::End { call } => {
                for side in 0..2 {
                    if let Some((s, _)) = self.sessions.remove(&(call.clone(), side)) {
                        self.end(&s, 1); // logged out
                    }
                }
            }
        }
    }

    fn end(&self, session: &str, cause: u32) {
        self.peer.close_session(session);
        self.peer.send(dia::RX, 275, session, &avp32(295, 0, cause));
    }

    /// Ends sessions that the PCRF wants ended. Their calls go on. Logs its answers.
    pub fn poll(&mut self) {
        self.asked.retain(|(what, since, rx)| match rx.try_recv() {
            Ok(m) => {
                match dia::result(&m.avps) {
                    2001 => log!("open5gs: the PCRF set up QoS: {what}"),
                    code => log!("open5gs: the PCRF refused QoS ({code}): {what}"),
                }
                false
            }
            Err(std::sync::mpsc::TryRecvError::Empty) if since.elapsed() < std::time::Duration::from_secs(10) => true,
            _ => {
                log!("open5gs: no answer from the PCRF: {what}");
                false
            }
        });
        for session in self.peer.take_aborted() {
            self.sessions.retain(|_, s| s.0 != session);
            self.end(&session, 4); // administrative
        }
    }
}

/// Media-Component-Description (TS 29.214).
fn media(n: u32, f: &Flow, ue: Ipv6Addr, relay: Ipv6Addr) -> Vec<u8> {
    let g = VENDOR_3GPP;
    // Video: twice the 960 kbit/s that our SDP allows (b=AS). A phone at its b=AS, with IP
    // headers, fills a 1 Mbit/s bearer: the eNB then holds its uplink back and the phone pauses
    // its video (a Xiaomi stopped 5 s into a call at 1.04 Mbit/s).
    let bits = if f.video { 2_000_000 } else { 128_000 };
    let sub = |n: u32, (phone, ours): (u16, u16), rtcp: bool| {
        let mut s = avp32(509, g, n);
        s.extend(avp(507, g, format!("permit out 17 from {relay} {ours} to {ue} {phone}").as_bytes()));
        s.extend(avp(507, g, format!("permit in 17 from {ue} {phone} to {relay} {ours}").as_bytes()));
        if rtcp {
            s.extend(avp32(512, g, 1));
        }
        avp(519, g, &s)
    };
    avp(517, g, &[
        avp32(518, g, n),
        sub(1, f.rtp, false),
        sub(2, f.rtcp, true),
        avp32(520, g, f.video as u32),
        avp32(515, g, bits),
        avp32(516, g, bits),
        avp32(511, g, 2), // enabled
    ].concat())
}

// ---- sessions: the SMF, over S2b (GTPv2-C, TS 29.274) and the UPF, over GTP-U ----

const ECHO: u8 = 1;
const CREATE_SESSION: u8 = 32;
const DELETE_SESSION: u8 = 36;
const CREATE_BEARER: u8 = 95;
const UPDATE_BEARER: u8 = 97;
const DELETE_BEARER: u8 = 99;

const IE_IMSI: u8 = 1;
const IE_CAUSE: u8 = 2;
const IE_RECOVERY: u8 = 3;
const IE_AMBR: u8 = 72;
const IE_EBI: u8 = 73;
const IE_APN: u8 = 71;
const IE_INDICATION: u8 = 77;
const IE_PAA: u8 = 79;
const IE_QOS: u8 = 80;
const IE_RAT: u8 = 82;
const IE_SERVING_NETWORK: u8 = 83;
const IE_TFT: u8 = 84;
const IE_FTEID: u8 = 87;
const IE_BEARER: u8 = 93;
const IE_PDN_TYPE: u8 = 99;
const IE_SELECTION_MODE: u8 = 128;

const ACCEPTED: u8 = 16;
const CONTEXT_NOT_FOUND: u8 = 64;
const NO_RESOURCES: u8 = 73;

const EPDG_C: u8 = 30;
const EPDG_U: u8 = 31;
const DEFAULT_EBI: u8 = 5;

/// How long a session outlives its tunnel, for a phone that's reconnecting or moving to LTE.
const GRACE: Time = 15_000;

fn ie(t: u8, instance: u8, v: &[u8]) -> Vec<u8> {
    [&[t], &(v.len() as u16).to_be_bytes()[..], &[instance], v].concat()
}

/// Information elements: type, instance, value.
fn parse_ies(b: &[u8]) -> Vec<(u8, u8, &[u8])> {
    let mut r = Reader(b);
    let mut out = vec![];
    while let (Some(t), Some(len), Some(i)) = (r.u8(), r.u16(), r.u8()) {
        let Some(v) = r.take(len as usize) else { break };
        out.push((t, i & 15, v));
    }
    out
}

fn get<'a>(ies: &[(u8, u8, &'a [u8])], t: u8) -> Option<&'a [u8]> {
    ies.iter().find(|x| x.0 == t).map(|x| x.2)
}

fn tbcd(digits: &str) -> Vec<u8> {
    let d: Vec<u8> = digits.bytes().map(|b| b - b'0').collect();
    d.chunks(2).map(|c| c[0] | c.get(1).unwrap_or(&15) << 4).collect()
}

fn fteid(kind: u8, teid: u32, ip: Ipv4Addr) -> Vec<u8> {
    [&[0x80 | kind], &teid.to_be_bytes()[..], &ip.octets()].concat()
}

fn parse_fteid(v: &[u8]) -> Option<(u32, Ipv4Addr)> {
    let mut r = Reader(v);
    let flags = r.u8()?;
    let teid = r.u32()?;
    let ip: [u8; 4] = r.take(4)?.try_into().ok()?;
    (flags & 0x80 != 0).then(|| (teid, ip.into()))
}

#[derive(Debug, PartialEq)]
pub enum Event {
    /// The SMF's answer for a phone that's connecting.
    Assigned { imsi: String, addr: Option<Ipv6Addr> },
    /// The session has moved to LTE, or ended: close the tunnel.
    Released { imsi: String },
    /// An IPv6 packet for a phone.
    Packet(Vec<u8>),
}

/// A packet for Open5GS.
#[derive(Debug, PartialEq)]
pub enum Out {
    Control(SocketAddr, Vec<u8>),
    User(SocketAddr, Vec<u8>),
}

struct Bearer {
    local: u32,
    remote: u32,
    upf: Ipv4Addr,
    /// Which packets from the phone belong on it.
    filters: Vec<Filter>,
}

/// A packet filter (TS 24.008 section 10.5.6.12).
#[derive(Debug, PartialEq)]
struct Filter {
    id: u8,
    /// Low ones go first.
    precedence: u8,
    uplink: bool,
    rule: Vec<u8>,
}

impl Filter {
    fn matches(&self, packet: &[u8]) -> bool {
        self.uplink && !self.rule.is_empty() && self.check(packet).unwrap_or(false)
    }

    /// None if there's something in the rule that we don't know, or not enough in the packet.
    fn check(&self, packet: &[u8]) -> Option<bool> {
        let p = ip::parse(packet)?;
        let (src, dst) = (u128::from(p.src), u128::from(p.dst));
        let class = packet[0] << 4 | packet[1] >> 4;
        let port = |i: usize| match p.next {
            ip::TCP | ip::UDP => Some(u16::from_be_bytes([*p.payload.get(i)?, *p.payload.get(i + 1)?])),
            _ => None,
        };
        let mut r = Reader(&self.rule);
        let prefix = |a: u128, r: &mut Reader| {
            let b = u128::from_be_bytes(r.take(16)?.try_into().ok()?);
            let mask = u128::MAX.checked_shl(128u32.checked_sub(r.u8()? as u32)?).unwrap_or(0);
            Some(a & mask == b & mask)
        };
        let mut ok = true;
        // remote is the far end, local is the phone
        while let Some(kind) = r.u8() {
            ok &= match kind {
                0x20 => {
                    let mut n = || Some(u128::from_be_bytes(r.take(16)?.try_into().ok()?));
                    let (b, mask) = (n()?, n()?);
                    dst & mask == b & mask
                }
                0x21 => prefix(dst, &mut r)?,
                0x23 => prefix(src, &mut r)?,
                0x30 => p.next == r.u8()?,
                0x40 => port(0)? == r.u16()?,
                0x41 => (r.u16()?..=r.u16()?).contains(&port(0)?),
                0x50 => port(2)? == r.u16()?,
                0x51 => (r.u16()?..=r.u16()?).contains(&port(2)?),
                0x60 => p.next == ip::ESP && p.payload.get(..4)? == r.take(4)?,
                0x70 => {
                    let (b, mask) = (r.u8()?, r.u8()?);
                    class & mask == b & mask
                }
                0x80 => {
                    let b = r.take(3)?;
                    [packet[1] & 15, packet[2], packet[3]] == [b[0] & 15, b[1], b[2]]
                }
                _ => return None,
            };
        }
        Some(ok)
    }
}

/// Changes a bearer's packet filters as a Traffic Flow Template says.
fn apply_tft(filters: &mut Vec<Filter>, tft: &[u8]) -> Option<()> {
    let mut r = Reader(tft);
    let first = r.u8()?;
    let (op, count) = (first >> 5, first & 15);
    let mut new = vec![];
    if matches!(op, 1 | 3 | 4) {
        for _ in 0..count {
            let (id, precedence, n) = (r.u8()?, r.u8()?, r.u8()?);
            let rule = r.take(n as usize)?.to_vec();
            new.push(Filter { id: id & 15, precedence, uplink: id >> 4 & 3 != 1, rule });
        }
    }
    match op {
        1 | 2 => *filters = new,
        3 | 4 => {
            filters.retain(|f| !new.iter().any(|n| n.id == f.id));
            filters.extend(new);
        }
        5 => {
            let gone = r.take(count as usize)?;
            filters.retain(|f| !gone.iter().any(|g| g & 15 == f.id));
        }
        _ => {}
    }
    Some(())
}

struct Session {
    local: u32,
    /// The SMF's TEID, once it has answered.
    remote: Option<u32>,
    addr: Option<Ipv6Addr>,
    bearers: BTreeMap<u8, Bearer>,
    /// When to end it, if its tunnel is down.
    end: Option<Time>,
}

struct Pending {
    imsi: String,
    local: u32,
    create: bool,
    data: Vec<u8>,
    next: Time,
    tries: u32,
}

pub struct S2b {
    s: Settings,
    plmn: [u8; 3],
    seq: u32,
    sessions: HashMap<String, Session>,
    pending: HashMap<u32, Pending>,
    /// Answers to the SMF's recent requests, for when it repeats one.
    answered: VecDeque<(u32, Vec<u8>)>,
    pub out: VecDeque<Out>,
    pub events: VecDeque<Event>,
}

impl S2b {
    pub fn new(s: Settings, mcc: &str, mnc: &str) -> S2b {
        let d: Vec<u8> = mcc.bytes().chain(mnc.bytes()).map(|b| b - b'0').collect();
        let third = *d.get(5).unwrap_or(&15);
        S2b {
            s,
            plmn: [d[1] << 4 | d[0], third << 4 | d[2], d[4] << 4 | d[3]],
            seq: u32::from_be_bytes(crate::base::crypto::random()) & 0x7f_ffff,
            sessions: HashMap::new(),
            pending: HashMap::new(),
            answered: VecDeque::new(),
            out: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    fn teid(&self) -> u32 {
        loop {
            let t = u32::from_be_bytes(crate::base::crypto::random());
            if t != 0 && self.sessions.values().all(|s| s.local != t && s.bearers.values().all(|b| b.local != t)) {
                return t;
            }
        }
    }

    fn control(&mut self, kind: u8, teid: u32, seq: u32, body: &[u8]) -> Vec<u8> {
        let mut m = vec![0x48, kind];
        m.extend(((8 + body.len()) as u16).to_be_bytes());
        m.extend(teid.to_be_bytes());
        m.extend(&seq.to_be_bytes()[1..]);
        m.push(0);
        m.extend(body);
        self.out.push_back(Out::Control((self.s.smf, 2123).into(), m.clone()));
        m
    }

    fn request(&mut self, now: Time, kind: u8, teid: u32, imsi: &str, local: u32, body: &[u8]) {
        self.seq = (self.seq + 1) & 0x7f_ffff;
        let seq = self.seq;
        let data = self.control(kind, teid, seq, body);
        let p = Pending { imsi: imsi.into(), local, create: kind == CREATE_SESSION, data, next: now + 2_000, tries: 1 };
        self.pending.insert(seq, p);
    }

    /// A phone has proved its SIM: get it an address.
    pub fn attach(&mut self, now: Time, imsi: &str) {
        if let Some(s) = self.sessions.get_mut(imsi) {
            // reconnecting: same session, same address
            s.end = None;
            if s.addr.is_some() {
                let addr = s.addr;
                self.events.push_back(Event::Assigned { imsi: imsi.into(), addr });
            }
            return;
        }
        let (c, u) = (self.teid(), self.teid());
        let ip = self.s.local;
        let bearer = [
            ie(IE_EBI, 0, &[DEFAULT_EBI]),
            ie(IE_FTEID, 5, &fteid(EPDG_U, u, ip)),
            ie(IE_QOS, 0, &[&[1 << 2, 5], &[0; 20][..]].concat()), // QCI 5: IMS signalling
        ].concat();
        let apn = [&[self.s.apn.len() as u8], self.s.apn.as_bytes()].concat();
        let body = [
            ie(IE_IMSI, 0, &tbcd(imsi)),
            ie(IE_RAT, 0, &[3]), // WLAN
            ie(IE_SERVING_NETWORK, 0, &self.plmn),
            // Handover Indication: keep the address of the same session on LTE, if there is one
            ie(IE_INDICATION, 0, &[0x20, 0, 0]),
            ie(IE_FTEID, 0, &fteid(EPDG_C, c, ip)),
            ie(IE_APN, 0, &apn),
            ie(IE_SELECTION_MODE, 0, &[0]),
            ie(IE_PDN_TYPE, 0, &[2]), // IPv6
            ie(IE_PAA, 0, &[&[2, 64], &[0; 16][..]].concat()),
            ie(IE_AMBR, 0, &[1_000_000u32.to_be_bytes(), 1_000_000u32.to_be_bytes()].concat()),
            ie(IE_BEARER, 0, &bearer),
            ie(IE_RECOVERY, 0, &[1]),
        ].concat();
        let b = Bearer { local: u, remote: 0, upf: Ipv4Addr::UNSPECIFIED, filters: vec![] };
        self.sessions.insert(imsi.into(), Session { local: c, remote: None, addr: None, bearers: [(DEFAULT_EBI, b)].into(), end: None });
        self.request(now, CREATE_SESSION, 0, imsi, c, &body);
    }

    pub fn tunnel_up(&mut self, imsi: &str) {
        if let Some(s) = self.sessions.get_mut(imsi) {
            s.end = None;
        }
    }

    pub fn tunnel_down(&mut self, now: Time, imsi: &str) {
        if let Some(s) = self.sessions.get_mut(imsi) {
            s.end = Some(now + GRACE);
        }
    }

    pub fn poll(&mut self, now: Time) {
        let due: Vec<String> = self.sessions.iter().filter(|s| s.1.end.is_some_and(|e| now >= e)).map(|s| s.0.clone()).collect();
        for imsi in due {
            let s = self.sessions.remove(&imsi).unwrap();
            if let Some(r) = s.remote {
                self.request(now, DELETE_SESSION, r, &imsi, s.local, &ie(IE_EBI, 0, &[DEFAULT_EBI]));
            }
        }
        let late: Vec<u32> = self.pending.iter().filter(|p| now >= p.1.next).map(|p| *p.0).collect();
        for seq in late {
            let p = self.pending.get_mut(&seq).unwrap();
            if p.tries < 3 {
                p.tries += 1;
                p.next = now + 2_000;
                let d = p.data.clone();
                self.out.push_back(Out::Control((self.s.smf, 2123).into(), d));
            } else {
                let p = self.pending.remove(&seq).unwrap();
                log!("open5gs: no answer from the SMF");
                if p.create {
                    self.failed(&p);
                }
            }
        }
    }

    fn failed(&mut self, p: &Pending) {
        if self.sessions.get(&p.imsi).is_some_and(|s| s.local == p.local) {
            self.sessions.remove(&p.imsi);
            self.events.push_back(Event::Assigned { imsi: p.imsi.clone(), addr: None });
        }
    }

    /// A GTPv2-C message from the SMF.
    pub fn receive_control(&mut self, from: SocketAddr, data: &[u8]) {
        if from.ip() == self.s.smf {
            self.control_message(data);
        }
    }

    fn control_message(&mut self, data: &[u8]) -> Option<()> {
        let mut r = Reader(data);
        let (flags, kind, len) = (r.u8()?, r.u8()?, r.u16()? as usize);
        if flags >> 5 != 2 {
            return None;
        }
        let mut r = Reader(r.take(len)?);
        let teid = if flags & 8 != 0 { r.u32()? } else { 0 };
        let seq = r.u32()? >> 8;
        let ies = parse_ies(r.0);
        match kind {
            ECHO => {
                let body = ie(IE_RECOVERY, 0, &[1]);
                let mut m = vec![0x40, ECHO + 1];
                m.extend(((4 + body.len()) as u16).to_be_bytes());
                m.extend(&seq.to_be_bytes()[1..]);
                m.push(0);
                m.extend(body);
                self.out.push_back(Out::Control((self.s.smf, 2123).into(), m));
            }
            k if k == CREATE_SESSION + 1 => {
                let p = self.pending.remove(&seq).filter(|p| p.create)?;
                if self.created(&p, &ies).is_none() {
                    let cause = get(&ies, IE_CAUSE).and_then(|c| c.first().copied());
                    log!("open5gs: the SMF refused {} (cause {}){}", p.imsi, cause.unwrap_or(0), match cause {
                        Some(100) => ": is easyims in the SMF's freeDiameter configuration?",
                        Some(126) => ": the phone has no other LTE session, such as internet",
                        _ => "",
                    });
                    self.failed(&p);
                }
            }
            k if k == DELETE_SESSION + 1 => drop(self.pending.remove(&seq)),
            CREATE_BEARER | UPDATE_BEARER | DELETE_BEARER => {
                if let Some((_, m)) = self.answered.iter().find(|a| a.0 == seq) {
                    let m = m.clone();
                    self.out.push_back(Out::Control((self.s.smf, 2123).into(), m));
                    return Some(());
                }
                let imsi = self.sessions.iter().find(|s| s.1.local == teid).map(|s| s.0.clone());
                let (remote, body) = match imsi {
                    Some(i) => (self.sessions[&i].remote.unwrap_or(0), self.bearers(kind, &i, &ies)),
                    None => (0, ie(IE_CAUSE, 0, &[CONTEXT_NOT_FOUND, 0])),
                };
                let m = self.control(kind + 1, remote, seq, &body);
                self.answered.push_back((seq, m));
                if self.answered.len() > 64 {
                    self.answered.pop_front();
                }
            }
            _ => {}
        }
        Some(())
    }

    fn created(&mut self, p: &Pending, ies: &[(u8, u8, &[u8])]) -> Option<()> {
        let cause = *get(ies, IE_CAUSE)?.first()?;
        if !(16..=19).contains(&cause) {
            return None;
        }
        // the control plane F-TEID is instance 1
        let (remote, _) = parse_fteid(ies.iter().find(|x| x.0 == IE_FTEID && x.1 == 1)?.2)?;
        let paa = get(ies, IE_PAA)?;
        if !matches!(paa.first()? & 7, 2 | 3) {
            return None; // no IPv6
        }
        let mut a: [u8; 16] = paa.get(2..18)?.try_into().ok()?;
        if a[8..] == [0; 8] {
            a[15] = 1;
        }
        let bearer = parse_ies(get(ies, IE_BEARER)?);
        let (teid, upf) = parse_fteid(get(&bearer, IE_FTEID)?)?;
        let s = self.sessions.get_mut(&p.imsi).filter(|s| s.local == p.local)?;
        s.remote = Some(remote);
        s.addr = Some(a.into());
        let b = s.bearers.get_mut(&DEFAULT_EBI)?;
        (b.remote, b.upf) = (teid, upf);
        self.events.push_back(Event::Assigned { imsi: p.imsi.clone(), addr: Some(a.into()) });
        Some(())
    }

    /// A request about bearers. Returns the answer.
    fn bearers(&mut self, kind: u8, imsi: &str, ies: &[(u8, u8, &[u8])]) -> Vec<u8> {
        let ok = ie(IE_CAUSE, 0, &[ACCEPTED, 0]);
        let mut out = ok.clone();
        let contexts = || ies.iter().filter(|x| x.0 == IE_BEARER).map(|x| parse_ies(x.2));
        match kind {
            CREATE_BEARER => {
                for c in contexts() {
                    let remote = c.iter().find(|x| x.0 == IE_FTEID);
                    let local = self.teid();
                    let used = &mut self.sessions.get_mut(imsi).unwrap().bearers;
                    let Some((ebi, (teid, upf))) = (6..16).find(|e| !used.contains_key(e))
                        .zip(remote.and_then(|r| parse_fteid(r.2)))
                    else {
                        out.extend(ie(IE_BEARER, 0, &[ie(IE_EBI, 0, &[0]), ie(IE_CAUSE, 0, &[NO_RESOURCES, 0])].concat()));
                        continue;
                    };
                    let mut filters = vec![];
                    apply_tft(&mut filters, get(&c, IE_TFT).unwrap_or(&[]));
                    used.insert(ebi, Bearer { local, remote: teid, upf, filters });
                    out.extend(ie(IE_BEARER, 0, &[
                        ie(IE_EBI, 0, &[ebi]),
                        ok.clone(),
                        ie(IE_FTEID, 8, &fteid(EPDG_U, local, self.s.local)),
                        ie(IE_FTEID, 9, remote.unwrap().2),
                    ].concat()));
                }
            }
            UPDATE_BEARER => {
                for c in contexts() {
                    let ebi = get(&c, IE_EBI).unwrap_or(&[0]);
                    let s = self.sessions.get_mut(imsi).unwrap();
                    if let (Some(b), Some(tft)) = (ebi.first().and_then(|e| s.bearers.get_mut(e)), get(&c, IE_TFT)) {
                        apply_tft(&mut b.filters, tft);
                    }
                    out.extend(ie(IE_BEARER, 0, &[ie(IE_EBI, 0, ebi), ok.clone()].concat()));
                }
            }
            _ => {
                if let Some(x) = ies.iter().find(|x| x.0 == IE_EBI && x.1 == 0) {
                    // the default bearer: the whole session
                    out.extend(ie(IE_EBI, 0, x.2));
                    log!("open5gs: {imsi}'s session moved to LTE or ended");
                    self.events.push_back(Event::Released { imsi: imsi.into() });
                }
                let gone: Vec<u8> = ies.iter().filter(|x| x.0 == IE_EBI && x.1 == 1).flat_map(|x| x.2.to_vec()).collect();
                let s = self.sessions.get_mut(imsi).unwrap();
                for ebi in gone {
                    if ebi != DEFAULT_EBI {
                        s.bearers.remove(&ebi);
                    }
                    out.extend(ie(IE_BEARER, 0, &[ie(IE_EBI, 0, &[ebi]), ok.clone()].concat()));
                }
                if ies.iter().any(|x| x.0 == IE_EBI && x.1 == 0) {
                    self.sessions.remove(imsi);
                }
            }
        }
        out
    }

    /// A GTP-U packet from the UPF.
    pub fn receive_user(&mut self, from: SocketAddr, data: &[u8]) {
        self.user_message(from, data);
    }

    fn user_message(&mut self, from: SocketAddr, data: &[u8]) -> Option<()> {
        let mut r = Reader(data);
        let (flags, kind, len, teid) = (r.u8()?, r.u8()?, r.u16()? as usize, r.u32()?);
        if flags >> 5 != 1 {
            return None;
        }
        let mut r = Reader(r.take(len)?);
        let mut seq = 0;
        if flags & 7 != 0 {
            seq = r.u16()?;
            r.u8()?;
            let mut next = r.u8()?;
            while next != 0 && flags & 4 != 0 {
                let n = r.u8()? as usize * 4;
                let x = r.take(n.checked_sub(1)?)?;
                next = *x.last()?;
            }
        }
        match kind {
            1 => {
                let mut m = vec![0x32, 2, 0, 6, 0, 0, 0, 0];
                m.extend(seq.to_be_bytes());
                m.extend([0, 0, 14, 0]);
                self.out.push_back(Out::User(from, m));
            }
            26 => {
                // Error Indication: the UPF doesn't know a tunnel, perhaps since it restarted
                let (t, gone) = (r.u8()?, r.u32()?);
                let dead = |s: &Session| s.bearers.get(&DEFAULT_EBI).is_some_and(|b| b.remote == gone && from.ip() == b.upf);
                let imsi = self.sessions.iter().find(|s| t == 16 && dead(s.1))?.0.clone();
                self.sessions.remove(&imsi);
                self.events.push_back(Event::Released { imsi });
            }
            255 => {
                let (s, b) = self.sessions.values().find_map(|s| Some((s, s.bearers.values().find(|b| b.local == teid)?)))?;
                let ours = s.addr.is_some_and(|a| r.0.get(24..32) == Some(&a.octets()[..8]));
                if from.ip() == b.upf && ours && r.0[0] >> 4 == 6 {
                    self.events.push_back(Event::Packet(r.0.to_vec()));
                }
            }
            _ => {}
        }
        Some(())
    }

    /// An IPv6 packet from a phone, for the UPF.
    pub fn uplink(&mut self, imsi: &str, packet: &[u8]) {
        let Some(s) = self.sessions.get(imsi) else { return };
        let matching = s.bearers.values().flat_map(|b| b.filters.iter().map(move |f| (f, b))).filter(|x| x.0.matches(packet));
        let dedicated = matching.min_by_key(|x| x.0.precedence).map(|x| x.1);
        let Some(b) = dedicated.or(s.bearers.get(&DEFAULT_EBI)).filter(|b| b.remote != 0) else { return };
        let mut m = vec![0x30, 255];
        m.extend((packet.len() as u16).to_be_bytes());
        m.extend(b.remote.to_be_bytes());
        m.extend(packet);
        self.out.push_back(Out::User((b.upf, 2152).into(), m));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_filters() {
        let (ue, far): (Ipv6Addr, Ipv6Addr) = ("2001:db8::5".parse().unwrap(), "fd00::1".parse().unwrap());
        let packet = ip::udp((ue, 5000), (far, 20000), b"x");
        let matches = |rule: &[u8]| Filter { id: 1, precedence: 0, uplink: true, rule: rule.into() }.matches(&packet);
        let remote = |len: u8, a: &str| [&[0x21], &a.parse::<Ipv6Addr>().unwrap().octets()[..], &[len]].concat();
        assert!(matches(&remote(128, "fd00::1")) && matches(&remote(64, "fd00::9")) && matches(&remote(0, "::")));
        assert!(!matches(&remote(128, "fd00::9")) && !matches(&remote(200, "fd00::1")));
        assert!(matches(&[&[0x20], &far.octets()[..], &[255; 16]].concat()));
        assert!(matches(&[0x30, 17, 0x40, 0x13, 0x88, 0x51, 0x4e, 0x00, 0x4e, 0x20]));
        for no in [&[0x30, 6][..], &[0x50, 0, 1], &[0x41, 0, 1, 0, 2], &[0x60, 0, 0, 0, 0], &[0x99], &[0x30], &[]] {
            assert!(!matches(no), "{no:?}");
        }
        let mut f = vec![];
        // two filters: for downlink only, and for both
        apply_tft(&mut f, &[0x22, 0x11, 9, 2, 0x30, 17, 0x32, 8, 2, 0x30, 17]).unwrap();
        assert_eq!(f.iter().map(|f| f.matches(&packet)).collect::<Vec<_>>(), [false, true]);
        apply_tft(&mut f, &[0x81, 0x32, 8, 2, 0x30, 6]).unwrap();
        assert!(f.len() == 2 && !f.iter().any(|f| f.matches(&packet)));
        apply_tft(&mut f, &[0xa1, 2]).unwrap();
        assert_eq!(f.len(), 1);
        for _ in 0..100_000 {
            let r = crate::base::crypto::random::<40>();
            apply_tft(&mut f, &r);
            for x in &f {
                (x.matches(&packet), x.matches(&r));
            }
            let rule = [&[[0x20, 0x21, 0x23, 0x41, 0x60, 0x70, 0x80][r[0] as usize % 7]], &r[..1 + r[1] as usize % 39]].concat();
            matches(&rule);
        }
    }
}
