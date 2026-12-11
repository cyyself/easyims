//! The ePDG: an IKEv2 responder (RFC 7296) that authenticates phones with EAP-AKA and carries
//! their packets in ESP. A state machine without I/O: packets and time in, packets and events out.

pub mod msg;

use crate::epdg::cert::Identity;
use crate::base::crypto::{ct_eq, random, random_spi, sha1, Dh, Hash, Keys};
use crate::epdg::eap::{Eap, Step};
use crate::epdg::esp;
use crate::log;
use crate::sim::store::AuthSource;
use msg::*;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Milliseconds since the server started.
pub type Time = u64;

/// How to reach a phone: our socket, and the phone's address.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Path {
    /// Index of our listening address.
    pub sock: usize,
    /// UDP port 4500 rather than 500.
    pub natt: bool,
    pub peer: SocketAddr,
    /// The address the phone sent to, and its interface, when we listen on `::`: answers must
    /// come from it, or the phone ignores them. (IPv4 as ::ffff:a.b.c.d.)
    pub local: Option<(std::net::Ipv6Addr, u32)>,
}

pub struct Datagram {
    pub path: Path,
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub enum Event {
    /// A phone authenticated and needs an address on this APN: call `assign`.
    NeedAddress { sa: u64, imsi: String, apn: String },
    Up { imsi: String, prefix: Ipv6Addr },
    /// The phone's last tunnel is gone.
    Down { imsi: String, prefix: Ipv6Addr },
    /// An IPv6 packet from the phone's own /64.
    Packet { imsi: String, data: Vec<u8> },
    /// A Router Solicitation from a link-local or unspecified address, as phones send them:
    /// it isn't from the phone's /64, so it's answered here and goes no further.
    Solicit { prefix: Ipv6Addr, from: Ipv6Addr },
}

/// What a phone is told about the network inside the tunnel.
pub struct Network {
    pub dns: Ipv6Addr,
    pub pcscf: Ipv6Addr,
}

struct SaKeys {
    prf: Hash,
    d: Vec<u8>,
    /// From the phone, and to the phone.
    rx: Keys,
    tx: Keys,
    pi: Vec<u8>,
    pr: Vec<u8>,
}

impl SaKeys {
    fn derive(s: &Suite, skeyseed: &[u8], ni: &[u8], nr: &[u8], spi_i: u64, spi_r: u64) -> SaKeys {
        let prf = s.prf.expect("IKE suite");
        let (p, a, e) = (prf.len(), s.integ.map_or(0, |i| i.hash.len()), s.cipher.key_len());
        let seed = [ni, nr, &spi_i.to_be_bytes(), &spi_r.to_be_bytes()].concat();
        let mut km = prf.prf_plus(skeyseed, &seed, 3 * p + 2 * a + 2 * e);
        let mut take = |n: usize| km.drain(..n).collect::<Vec<u8>>();
        let d = take(p);
        let (ai, ar, ei, er) = (take(a), take(a), take(e), take(e));
        let keys = |ak, ek| Keys { cipher: s.cipher, integ: s.integ, ek, ak };
        SaKeys { prf, d, rx: keys(ai, ei), tx: keys(ar, er), pi: take(p), pr: take(p) }
    }
}

struct Child {
    rx: esp::Inbound,
    tx: esp::Outbound,
    used: bool,
}

/// What the phone asked for in its first IKE_AUTH, kept until authentication ends.
struct Wanted {
    idi: Vec<u8>,
    idr: Vec<u8>,
    esp: Suite,
    tsi: Vec<Ts>,
    tsr: Vec<Ts>,
    mobike: bool,
}

enum State {
    /// IKE_SA_INIT done.
    Init,
    Eap(Eap, Wanted),
    /// The SIM is real; the phone must prove it's the one that did IKE_SA_INIT.
    Auth { msk: Vec<u8>, wanted: Wanted },
    /// Waiting for `assign`.
    Address { reply: Payloads, wanted: Wanted },
    Up { prefix: Ipv6Addr },
    Closing,
}

struct Request {
    id: u32,
    packets: Vec<Vec<u8>>,
    next: Time,
    tries: u32,
}

impl Sa {
    /// For the log.
    fn name(&self) -> &str {
        if !self.who.is_empty() { &self.who } else if !self.imsi.is_empty() { &self.imsi } else { "a phone" }
    }
}

/// A SIM as the log names it: "001010000000001 (MSISDN: 1001)", or just the IMSI if it has no number.
pub fn who(imsi: &str, auth: &mut dyn AuthSource) -> String {
    match auth.number(imsi) {
        Some(n) => format!("{imsi} (MSISDN: {n})"),
        None => imsi.to_string(),
    }
}

struct Sa {
    spi_i: u64,
    spi_r: u64,
    keys: SaKeys,
    path: Path,
    state: State,
    imsi: String,
    /// For the log: the IMSI and the SIM's number, once the phone has said who it is.
    who: String,
    /// What the phone asked for in IDr: "ims", or another APN such as "mms".
    apn: String,
    children: Vec<Child>,
    ni: Vec<u8>,
    nr: Vec<u8>,
    /// IKE_SA_INIT messages, for AUTH.
    msg1: Vec<u8>,
    msg2: Vec<u8>,
    fragmentation: bool,
    rfc7427: bool,
    /// Next request expected from the phone, and our answer to the last one.
    rx_id: u32,
    last_reply: Vec<Vec<u8>>,
    last_exchange: u8,
    frags: Option<Frags>,
    tx_id: u32,
    request: Option<Request>,
    /// Send a Delete when that request has been answered.
    delete_next: bool,
    counter: u64,
    heard: Time,
    deadline: Option<Time>,
}

struct Frags {
    id: u32,
    total: u16,
    next: u8,
    parts: BTreeMap<u16, Vec<u8>>,
}

const HALF_OPEN_TIMEOUT: Time = 30_000;
const DPD: Time = 60_000;
const COOKIES_FROM: usize = 16;
const MAX_HALF_OPEN: usize = 256;
const MAX_HALF_OPEN_PER_IP: usize = 8;
const MAX_INITS_PER_IP: u32 = 30; // each 10 s
const MAX_UDP: usize = 1232;

pub struct Ike {
    id: Identity,
    net: Network,
    sas: HashMap<u64, Sa>,
    /// Inbound ESP SPI -> IKE SA.
    esp: HashMap<u32, u64>,
    /// Phone's /64 -> IKE SA.
    routes: HashMap<[u8; 8], u64>,
    cookie_secret: [u8; 32],
    inits: HashMap<IpAddr, u32>,
    inits_reset: Time,
    pub out: VecDeque<Datagram>,
    pub events: VecDeque<Event>,
}

/// The APN in an IDr payload, in lower case. IMS when it names none.
pub fn apn_of(idr: &[u8]) -> String {
    let name = String::from_utf8_lossy(idr.get(4..).unwrap_or(b"")).to_ascii_lowercase();
    // some phones add the operator's domain: ims.mnc001.mcc001.gprs
    let name = name.split('.').next().unwrap_or("").to_string();
    if name.is_empty() { "ims".into() } else { name }
}

pub fn prefix_of(a: &Ipv6Addr) -> [u8; 8] {
    a.octets()[..8].try_into().unwrap()
}

impl Ike {
    pub fn new(id: Identity, net: Network) -> Ike {
        Ike {
            id,
            net,
            sas: HashMap::new(),
            esp: HashMap::new(),
            routes: HashMap::new(),
            cookie_secret: random(),
            inits: HashMap::new(),
            inits_reset: 0,
            out: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// A UDP datagram from the network.
    pub fn receive(&mut self, now: Time, path: Path, data: &[u8], auth: &mut dyn AuthSource) {
        let ike = match (path.natt, data) {
            (true, [0, 0, 0, 0, rest @ ..]) => rest,
            (true, [0xff]) => return, // NAT keepalive
            (true, _) => return self.receive_esp(now, path, data),
            (false, _) => data,
        };
        let Some(h) = Header::parse(ike) else { return };
        if h.exchange == SA_INIT {
            if h.flags & (INITIATOR | RESPONSE) == INITIATOR && h.id == 0 && h.spi_r == 0 && h.spi_i != 0 {
                self.sa_init(now, path, &h, ike);
            }
            return;
        }
        // taken out of the map while it's being worked on
        let Some(mut sa) = self.sas.remove(&h.spi_r) else { return };
        if sa.spi_i == h.spi_i && h.flags & INITIATOR != 0 {
            self.receive_sa(now, &mut sa, path, &h, ike, auth);
        }
        self.sas.insert(h.spi_r, sa);
        self.sweep(now);
    }

    /// Gives an authenticated phone its /64, or refuses.
    pub fn assign(&mut self, now: Time, sa: u64, prefix: Option<Ipv6Addr>) {
        let Some(mut s) = self.sas.remove(&sa) else { return };
        self.finish_auth(now, &mut s, prefix);
        self.sas.insert(sa, s);
        self.sweep(now);
    }

    /// Sends an IPv6 packet to the phone that owns its destination.
    pub fn send(&mut self, packet: &[u8]) {
        let Some(dst) = packet.get(24..32) else { return };
        self.send_via(&dst.to_vec(), packet);
    }

    /// Sends an IPv6 packet into the tunnel of the phone with this /64, whatever its
    /// destination: for link-local and multicast packets.
    pub fn send_via(&mut self, prefix: &[u8], packet: &[u8]) {
        let Some(sa) = self.routes.get(prefix).and_then(|s| self.sas.get_mut(s)) else { return };
        let path = sa.path;
        // after a rekey, the phone shows it's ready by using the new SA
        let i = sa.children.iter().rposition(|c| c.used).unwrap_or(0);
        let Some(c) = sa.children.get_mut(i) else { return };
        match c.tx.seal(41, packet) {
            Some(data) => self.out.push_back(Datagram { path, data }),
            None => sa.deadline = Some(0), // sequence numbers used up: the phone reconnects
        }
    }

    /// Whether a phone with this /64 is connected here.
    pub fn has(&self, prefix: &[u8]) -> bool {
        prefix.try_into().is_ok_and(|p: [u8; 8]| self.routes.contains_key(&p))
    }

    /// Closes a phone's tunnel, telling the phone.
    pub fn terminate(&mut self, now: Time, imsi: &str) {
        let ids: Vec<u64> = self.sas.values()
            .filter(|s| s.imsi == imsi && matches!(s.state, State::Up { .. })).map(|s| s.spi_r).collect();
        for id in ids {
            let mut sa = self.sas.remove(&id).unwrap();
            self.end(now, &mut sa);
            self.sas.insert(id, sa);
        }
    }

    fn end(&mut self, now: Time, sa: &mut Sa) {
        if sa.request.is_some() {
            sa.delete_next = true;
            self.close(now, sa, 30_000);
        } else {
            self.send_delete(now, sa);
        }
    }

    fn send_delete(&mut self, now: Time, sa: &mut Sa) {
        self.request(now, sa, Payloads::default().add(P_DELETE, [PROTO_IKE, 0, 0, 0]));
        self.close(now, sa, 5_000);
    }

    /// Tunnels that are up: IMSI, prefix and the phone's outer address.
    pub fn tunnels(&self) -> Vec<(String, Ipv6Addr, SocketAddr)> {
        self.sas.values().filter_map(|s| match s.state {
            State::Up { prefix } => Some((s.imsi.clone(), prefix, s.path.peer)),
            _ => None,
        }).collect()
    }

    /// Timers. Call a few times a second.
    pub fn poll(&mut self, now: Time) {
        if now >= self.inits_reset {
            self.inits.clear();
            self.inits_reset = now + 10_000;
        }
        let ids: Vec<u64> = self.sas.keys().copied().collect();
        for id in ids {
            let mut sa = self.sas.remove(&id).unwrap();
            if let Some(mut r) = sa.request.take() {
                if now < r.next {
                    sa.request = Some(r);
                } else if r.tries >= 5 {
                    if !matches!(sa.state, State::Closing) {
                        log!("ike: {} stopped answering", sa.name());
                        self.close(now, &mut sa, 0);
                    }
                } else {
                    self.transmit(&sa, &r.packets);
                    r.next = now + (2_000 << r.tries);
                    r.tries += 1;
                    sa.request = Some(r);
                }
            } else if matches!(sa.state, State::Up { .. }) && now >= sa.heard + DPD {
                sa.heard = now;
                self.request(now, &mut sa, &Payloads::default());
            }
            self.sas.insert(id, sa);
        }
        self.sweep(now);
    }

    /// Removes SAs whose time is up.
    fn sweep(&mut self, now: Time) {
        let dead: Vec<u64> = self.sas.values().filter(|s| s.deadline.is_some_and(|d| d <= now)).map(|s| s.spi_r).collect();
        for id in dead {
            let mut sa = self.sas.remove(&id).unwrap();
            self.close(now, &mut sa, 0);
        }
    }

    /// Stops using an SA. It lingers so that a retransmitted request still gets its answer.
    fn close(&mut self, now: Time, sa: &mut Sa, linger: Time) {
        for c in sa.children.drain(..) {
            self.esp.remove(&c.rx.spi);
        }
        sa.deadline = Some(now + linger);
        if let State::Up { prefix } = std::mem::replace(&mut sa.state, State::Closing) {
            let k = prefix_of(&prefix);
            if self.routes.get(&k) == Some(&sa.spi_r) {
                self.routes.remove(&k);
                self.events.push_back(Event::Down { imsi: sa.imsi.clone(), prefix });
            }
        }
    }

    // ---- ESP ----

    fn receive_esp(&mut self, now: Time, path: Path, data: &[u8]) {
        let Some(spi) = data.get(..4).map(|s| u32::from_be_bytes(s.try_into().unwrap())) else { return };
        let Some(sa) = self.esp.get(&spi).and_then(|s| self.sas.get_mut(s)) else { return };
        let State::Up { prefix } = sa.state else { return };
        if self.routes.get(&prefix_of(&prefix)) != Some(&sa.spi_r) {
            return;
        }
        let Some(c) = sa.children.iter_mut().find(|c| c.rx.spi == spi) else { return };
        let Some((next, packet, newest)) = c.rx.open(data) else { return };
        c.used = true;
        sa.heard = now;
        if newest {
            sa.path = path; // follow the phone through NAT changes
        }
        // only IPv6, and only from the phone's own /64
        if next == 41 && packet.len() >= 40 && packet[0] >> 4 == 6 && packet[8..16] == prefix_of(&prefix) {
            self.events.push_back(Event::Packet { imsi: sa.imsi.clone(), data: packet });
        } else if crate::base::ip::is_router_solicitation(&packet) {
            let from = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
            if from.is_unspecified() || from.is_unicast_link_local() {
                self.events.push_back(Event::Solicit { prefix, from });
            }
        }
    }

    // ---- IKE_SA_INIT ----

    fn reply_init(&mut self, path: Path, h: &Header, spi_r: u64, p: &Payloads) -> Vec<u8> {
        let body = p.build();
        let h = Header { spi_r, next: p.first(), flags: RESPONSE, ..*h };
        let m = [h.build(body.len()), body].concat();
        self.send_ike(path, &m);
        m
    }

    fn send_ike(&mut self, path: Path, m: &[u8]) {
        let data = if path.natt { [&[0; 4], m].concat() } else { m.to_vec() };
        self.out.push_back(Datagram { path, data });
    }

    fn sa_init(&mut self, now: Time, path: Path, h: &Header, m: &[u8]) {
        let half_open = |s: &&Sa| matches!(s.state, State::Init | State::Eap(..) | State::Auth { .. });
        // a retransmission
        if let Some(s) = self.sas.values().find(|s| s.spi_i == h.spi_i && s.msg1 == m) {
            if matches!(s.state, State::Init) && s.rx_id == 1 {
                let m2 = s.msg2.clone();
                self.send_ike(path, &m2);
            }
            return;
        }
        let ip = path.peer.ip();
        let half: Vec<IpAddr> = self.sas.values().filter(half_open).map(|s| s.path.peer.ip()).collect();
        if half.len() >= MAX_HALF_OPEN || half.iter().filter(|i| **i == ip).count() >= MAX_HALF_OPEN_PER_IP {
            return;
        }
        if self.inits.len() >= 10_000 && !self.inits.contains_key(&ip) {
            return;
        }
        let n = self.inits.entry(ip).or_default();
        *n += 1;
        if *n > MAX_INITS_PER_IP {
            return;
        }
        let Some(p) = Payloads::parse(h.next, &m[Header::LEN..]) else { return };
        let (Some(sa), Some(ke), Some(ni)) = (p.get(P_SA), p.get(P_KE), p.get(P_NONCE)) else { return };
        if !(16..=256).contains(&ni.len()) || ke.len() < 4 {
            return;
        }
        if half.len() >= COOKIES_FROM {
            let cookie = Hash::Sha256.hmac(&self.cookie_secret, &[ni, &h.spi_i.to_be_bytes(), ip.to_string().as_bytes()]);
            if !p.notification(N_COOKIE).is_some_and(|c| ct_eq(c, &cookie)) {
                let mut r = Payloads::default();
                r.notify(N_COOKIE, &cookie);
                self.reply_init(path, h, 0, &r);
                return;
            }
        }
        let Some(offers) = parse_sa(sa) else { return };
        let group = u16::from_be_bytes([ke[0], ke[1]]);
        let Some(suite) = choose(&offers, PROTO_IKE, Some(group), true) else {
            log!("ike: {ip} offers nothing we support: {offers:?}");
            self.reply_init(path, h, 0, Payloads::default().notify(N_NO_PROPOSAL, &[]));
            return;
        };
        let chosen = suite.group.unwrap();
        if chosen != group {
            self.reply_init(path, h, 0, Payloads::default().notify(N_INVALID_KE, &chosen.to_be_bytes()));
            return;
        }
        let dh = Dh::new(group).unwrap();
        let Some(secret) = dh.shared(&ke[4..]) else { return };
        let nr = random::<32>().to_vec();
        let spi_r = u64::from_be_bytes(random()) | 1;
        let fragmentation = p.notification(N_FRAGMENTATION).is_some();
        let hashes = p.notification(N_SIGNATURE_HASH).unwrap_or(&[]);
        let skeyseed = suite.prf.unwrap().hmac(&[ni, &nr].concat(), &[&secret]);
        let keys = SaKeys::derive(&suite, &skeyseed, ni, &nr, h.spi_i, spi_r);

        let mut r = Payloads::default();
        r.add(P_SA, build_sa(&suite.reply)).add(P_KE, [&[ke[0], ke[1], 0, 0], &dh.public[..]].concat()).add(P_NONCE, nr.clone());
        self.nat_detection(&mut r, h.spi_i, spi_r, path.peer);
        if fragmentation {
            r.notify(N_FRAGMENTATION, &[]);
        }
        let msg2 = self.reply_init(path, h, spi_r, &r);
        self.sas.insert(spi_r, Sa {
            spi_i: h.spi_i,
            spi_r,
            keys,
            path,
            state: State::Init,
            imsi: String::new(),
            who: String::new(),
            apn: String::new(),
            children: vec![],
            rfc7427: hashes.chunks(2).any(|c| c == [0, 2]),
            ni: ni.to_vec(),
            nr,
            msg1: m.to_vec(),
            msg2,
            fragmentation,
            rx_id: 1,
            last_reply: vec![],
            last_exchange: 0,
            frags: None,
            tx_id: 0,
            request: None,
            delete_next: false,
            counter: 0,
            heard: now,
            deadline: Some(now + HALF_OPEN_TIMEOUT),
        });
    }

    /// Claims that we're behind a NAT, so that the phone uses ESP in UDP: we can't send bare ESP.
    fn nat_detection(&self, r: &mut Payloads, spi_i: u64, spi_r: u64, peer: SocketAddr) {
        let mut d = [spi_i.to_be_bytes(), spi_r.to_be_bytes()].concat();
        match peer.ip().to_canonical() {
            IpAddr::V4(a) => d.extend(a.octets()),
            IpAddr::V6(a) => d.extend(a.octets()),
        }
        d.extend(peer.port().to_be_bytes());
        r.notify(N_NATD_SRC, &random::<20>()).notify(N_NATD_DST, &sha1(&d));
    }

    // ---- encrypted exchanges ----

    fn seal(sa: &mut Sa, exchange: u8, flags: u8, id: u32, p: &Payloads) -> Vec<Vec<u8>> {
        let body = p.build();
        let k = sa.keys.tx.clone();
        let mut one = |part: &[u8], frag: Option<(u16, u16)>| {
            let block = k.cipher.block();
            let pad = (block - (part.len() + 1) % block) % block;
            let mut plain = part.to_vec();
            plain.extend(vec![0; pad]);
            plain.push(pad as u8);
            let extra = if frag.is_some() { 4 } else { 0 };
            let len = 4 + extra + k.cipher.iv_len() + plain.len() + k.icv_len();
            let h = Header { spi_i: sa.spi_i, spi_r: sa.spi_r, next: if frag.is_some() { P_SKF } else { P_SK }, exchange, flags, id };
            let mut m = h.build(len);
            m.extend([if frag.is_none_or(|f| f.0 == 1) { p.first() } else { 0 }, 0]);
            m.extend((len as u16).to_be_bytes());
            if let Some((n, total)) = frag {
                m.extend(n.to_be_bytes());
                m.extend(total.to_be_bytes());
            }
            sa.counter += 1;
            let sealed = k.seal(&m, plain, sa.counter);
            m.extend(sealed);
            m
        };
        let max = MAX_UDP - 4 - Header::LEN - 8 - 16 - 16 - 32;
        if !sa.fragmentation || body.len() <= max {
            return vec![one(&body, None)];
        }
        let parts: Vec<&[u8]> = body.chunks(max).collect();
        parts.iter().enumerate().map(|(i, c)| one(c, Some((i as u16 + 1, parts.len() as u16)))).collect()
    }

    fn transmit(&mut self, sa: &Sa, packets: &[Vec<u8>]) {
        for m in packets {
            self.send_ike(sa.path, m);
        }
    }

    fn reply(&mut self, sa: &mut Sa, p: &Payloads) {
        sa.last_reply = Self::seal(sa, sa.last_exchange, RESPONSE, sa.rx_id - 1, p);
        let packets = sa.last_reply.clone();
        self.transmit(sa, &packets);
    }

    /// Sends a request of our own. One at a time.
    fn request(&mut self, now: Time, sa: &mut Sa, p: &Payloads) {
        let id = sa.tx_id;
        sa.tx_id += 1;
        let packets = Self::seal(sa, INFORMATIONAL, 0, id, p);
        self.transmit(sa, &packets);
        sa.request = Some(Request { id, packets, next: now + 2_000, tries: 1 });
    }

    /// Decrypts a message. None if it isn't authentic, or more fragments are to come.
    fn decrypt(sa: &mut Sa, h: &Header, m: &[u8]) -> Option<(Payloads, bool)> {
        let mut r = crate::base::util::Reader(&m[Header::LEN..]);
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
                let plain = unpad(sa.keys.rx.open(&m[..at], &m[at..])?)?;
                Some((Payloads::parse(next, &plain)?, true))
            }
            P_SKF => {
                let (n, total) = (r.u16()?, r.u16()?);
                let at = Header::LEN + 8;
                if n == 0 || n > total || total > 32 {
                    return None;
                }
                let plain = unpad(sa.keys.rx.open(&m[..at], &m[at..])?)?;
                if h.id.wrapping_add(1) == sa.rx_id && h.flags & RESPONSE == 0 {
                    // retransmitted fragments: one of them triggers our answer
                    return Some((Payloads::default(), n == 1));
                }
                if h.id != sa.rx_id && h.flags & RESPONSE == 0 {
                    return None;
                }
                let f = match &mut sa.frags {
                    // left over from an earlier attempt: phones retry with more, smaller fragments
                    Some(f) if f.id == h.id && f.total > total => return None,
                    Some(f) if f.id == h.id && f.total == total => f,
                    f => f.insert(Frags { id: h.id, total, next: 0, parts: BTreeMap::new() }),
                };
                if n == 1 {
                    f.next = next;
                }
                f.parts.insert(n, plain);
                if f.parts.len() < total as usize {
                    return None;
                }
                let f = sa.frags.take().unwrap();
                let all: Vec<u8> = f.parts.into_values().flatten().collect();
                Some((Payloads::parse(f.next, &all)?, true))
            }
            _ => None,
        }
    }

    fn receive_sa(&mut self, now: Time, sa: &mut Sa, path: Path, h: &Header, m: &[u8], auth: &mut dyn AuthSource) {
        let Some((p, complete)) = Self::decrypt(sa, h, m) else { return };
        // authentic from here on
        if h.flags & RESPONSE != 0 {
            if sa.request.as_ref().is_some_and(|r| r.id == h.id) {
                sa.request = None;
                sa.heard = now;
                if std::mem::take(&mut sa.delete_next) {
                    self.send_delete(now, sa);
                }
            }
            return;
        }
        if h.id.wrapping_add(1) == sa.rx_id {
            // a repeated request. It may be an attacker's copy, so the tunnel stays where it is.
            if complete {
                for m in &sa.last_reply {
                    self.send_ike(path, m);
                }
            }
            return;
        }
        if h.id != sa.rx_id {
            return;
        }
        sa.rx_id += 1;
        sa.last_exchange = h.exchange;
        sa.last_reply.clear();
        sa.path = path;
        sa.heard = now;
        match (h.exchange, &sa.state) {
            (AUTH, State::Init) => self.auth_first(now, sa, &p, auth),
            (AUTH, State::Eap(..)) => self.auth_eap(now, sa, &p, auth),
            (AUTH, State::Auth { .. }) => self.auth_last(now, sa, &p),
            (CREATE_CHILD, State::Up { .. }) => self.create_child(now, sa, &p),
            (INFORMATIONAL, State::Up { .. } | State::Closing) => self.informational(now, sa, &p),
            _ => {}
        }
    }

    /// Answers with an error and gives up on this SA.
    fn refuse(&mut self, now: Time, sa: &mut Sa, mut p: Payloads, code: u16, why: &str) {
        log!("ike: refused {} from {}: {why}", sa.name(), sa.path.peer);
        p.notify(code, &[]);
        self.reply(sa, &p);
        self.close(now, sa, 10_000);
    }

    // ---- IKE_AUTH ----

    /// What AUTH signs: our or the phone's first message, the other's nonce, and the ID.
    fn auth_octets(sa: &Sa, ours: bool, id: &[u8]) -> Vec<u8> {
        let (m, nonce, key) = if ours { (&sa.msg2, &sa.ni, &sa.keys.pr) } else { (&sa.msg1, &sa.nr, &sa.keys.pi) };
        [&m[..], nonce, &sa.keys.prf.hmac(key, &[id])].concat()
    }

    fn auth_first(&mut self, now: Time, sa: &mut Sa, p: &Payloads, auth: &mut dyn AuthSource) {
        let none = Payloads::default;
        let (Some(idi), Some(offers), Some(tsi)) = (p.get(P_IDI), p.get(P_SA).and_then(parse_sa), p.get(P_TSI).and_then(parse_ts))
        else { return self.refuse(now, sa, none(), N_INVALID_SYNTAX, "malformed IKE_AUTH") };
        if idi.len() < 5 || p.get(P_AUTH).is_some() {
            return self.refuse(now, sa, none(), N_AUTH_FAILED, "it isn't using EAP");
        }
        // phones ask for the APN by name
        let idr = p.get(P_IDR).filter(|i| i.len() > 4).map_or(b"\x02\0\0\0ims".to_vec(), |i| i.to_vec());
        if idr[4..].starts_with(b"sos") {
            return self.refuse(now, sa, none(), N_AUTH_FAILED, "emergency calls aren't supported");
        }
        let Some(esp) = choose(&offers, PROTO_ESP, None, false).filter(|s| s.reply.spi.len() == 4) else {
            log!("ike: ESP offers: {offers:?}");
            return self.refuse(now, sa, none(), N_NO_PROPOSAL, "no ESP algorithms in common");
        };
        let (false, Some(tsr)) = (tsi.is_empty(), remote_ts(p)) else {
            return self.refuse(now, sa, none(), N_TS_UNACCEPTABLE, "it doesn't want IPv6");
        };
        let (method, sig) = self.id.ike_auth(&Self::auth_octets(sa, true, &idr), sa.rfc7427);
        let mut r = none();
        r.add(P_IDR, idr.clone())
            .add(P_CERT, [&[4], &self.id.cert[..]].concat())
            .add(P_AUTH, [&[method, 0, 0, 0], &sig[..]].concat());
        let wanted = Wanted { idi: idi.to_vec(), idr, esp, tsi, tsr, mobike: p.notification(N_MOBIKE).is_some() };
        let mut eap = Eap::new(&idi[4..]);
        let step = eap.start(auth);
        if let Some(imsi) = eap.imsi() {
            sa.who = who(imsi, auth);
        }
        sa.state = State::Eap(eap, wanted);
        self.eap_step(now, sa, step, r);
    }

    fn auth_eap(&mut self, now: Time, sa: &mut Sa, p: &Payloads, auth: &mut dyn AuthSource) {
        let State::Eap(eap, _) = &mut sa.state else { return };
        let step = eap.response(auth, p.get(P_EAP).unwrap_or(&[]));
        if let Some(imsi) = eap.imsi().filter(|_| sa.who.is_empty()) {
            sa.who = who(imsi, auth);
        }
        self.eap_step(now, sa, step, Payloads::default());
    }

    fn eap_step(&mut self, now: Time, sa: &mut Sa, step: Step, mut r: Payloads) {
        match step {
            Step::Send(packet) => {
                r.add(P_EAP, packet);
                self.reply(sa, &r);
            }
            Step::Done { packet, imsi, msk } => {
                sa.imsi = imsi;
                if let State::Eap(_, wanted) = std::mem::replace(&mut sa.state, State::Closing) {
                    sa.state = State::Auth { msk, wanted };
                }
                r.add(P_EAP, packet);
                self.reply(sa, &r);
            }
            Step::Fail { packet, reason } => {
                r.add(P_EAP, packet);
                self.refuse(now, sa, r, N_AUTH_FAILED, reason);
            }
        }
    }

    fn auth_last(&mut self, now: Time, sa: &mut Sa, p: &Payloads) {
        let State::Auth { msk, wanted } = std::mem::replace(&mut sa.state, State::Closing) else { return };
        let prf = sa.keys.prf;
        let key = prf.hmac(&msk, &[b"Key Pad for IKEv2"]);
        let theirs = prf.hmac(&key, &[&Self::auth_octets(sa, false, &wanted.idi)]);
        if !p.get(P_AUTH).is_some_and(|a| a.len() > 4 && a[0] == 2 && ct_eq(&a[4..], &theirs)) {
            return self.refuse(now, sa, Payloads::default(), N_AUTH_FAILED, "wrong AUTH after EAP");
        }
        let ours = prf.hmac(&key, &[&Self::auth_octets(sa, true, &wanted.idr)]);
        let mut reply = Payloads::default();
        reply.add(P_AUTH, [&[2, 0, 0, 0], &ours[..]].concat());
        sa.apn = apn_of(&wanted.idr);
        sa.state = State::Address { reply, wanted };
        sa.deadline = Some(now + HALF_OPEN_TIMEOUT);
        self.events.push_back(Event::NeedAddress { sa: sa.spi_r, imsi: sa.imsi.clone(), apn: sa.apn.clone() });
    }

    fn finish_auth(&mut self, now: Time, sa: &mut Sa, prefix: Option<Ipv6Addr>) {
        if !matches!(sa.state, State::Address { .. }) {
            return;
        }
        let State::Address { mut reply, wanted } = std::mem::replace(&mut sa.state, State::Closing) else { return };
        let Some(prefix) = prefix else {
            return self.refuse(now, sa, reply, N_ADDRESS_FAILURE, "no address for it");
        };
        let Some(ts) = ts_for(&prefix, &wanted.tsi) else {
            return self.refuse(now, sa, reply, N_TS_UNACCEPTABLE, "its traffic selectors exclude its address");
        };
        // the same phone reconnecting: its old tunnels for this APN are dead. Its tunnels for
        // other APNs stay: phones have one for each. The route moves first, so that it doesn't
        // look as if the phone went away.
        let k = prefix_of(&prefix);
        // a SIM replaced while connected: its address went to another IMSI, whose tunnel ends
        if let Some(id) = self.routes.get(&k).copied().filter(|id| self.sas.get(id).is_some_and(|s| s.imsi != sa.imsi)) {
            let mut s = self.sas.remove(&id).unwrap();
            log!("ike: {} lost its address to {}", s.name(), sa.name());
            self.end(now, &mut s);
            self.sas.insert(id, s);
        }
        self.routes.insert(k, sa.spi_r);
        let old: Vec<u64> = self.sas.values().filter(|s| s.imsi == sa.imsi && s.apn == sa.apn).map(|s| s.spi_r).collect();
        for id in old {
            let mut s = self.sas.remove(&id).unwrap();
            self.close(now, &mut s, 0);
        }
        let mut cp = vec![2, 0, 0, 0]; // CFG_REPLY
        cp.extend([0, 8, 0, 17]); // INTERNAL_IP6_ADDRESS
        cp.extend(prefix.octets());
        cp.push(64);
        for (attr, a) in [(10u8, self.net.dns), (21, self.net.pcscf)] {
            cp.extend([0, attr, 0, 16]);
            cp.extend(a.octets());
        }
        let nonces = [&sa.ni[..], &sa.nr].concat();
        let sa_body = self.new_child(sa, &wanted.esp, None, &nonces);
        reply.add(P_CP, cp).add(P_SA, sa_body).add(P_TSI, build_ts(&ts)).add(P_TSR, build_ts(&wanted.tsr));
        if wanted.mobike {
            reply.notify(N_MOBIKE, &[]);
        }
        // the first tunnel is ready as soon as the phone has our answer
        sa.children[0].used = true;
        sa.state = State::Up { prefix };
        sa.deadline = None;
        sa.msg1 = vec![];
        sa.msg2 = vec![];
        self.reply(sa, &reply);
        log!("ike: tunnel up for {} at {}", sa.name(), sa.path.peer);
        self.events.push_back(Event::Up { imsi: sa.imsi.clone(), prefix });
    }

    /// Creates an ESP SA pair. Returns the SA payload for the phone.
    fn new_child(&mut self, sa: &mut Sa, s: &Suite, secret: Option<&[u8]>, nonces: &[u8]) -> Vec<u8> {
        let spi = loop {
            let spi = random_spi();
            if !self.esp.contains_key(&spi) {
                break spi;
            }
        };
        let (e, a) = (s.cipher.key_len(), s.integ.map_or(0, |i| i.hash.len()));
        let seed = [secret.unwrap_or(&[]), nonces].concat();
        let km = sa.keys.prf.prf_plus(&sa.keys.d, &seed, 2 * (e + a));
        let keys = |at: usize| Keys { cipher: s.cipher, integ: s.integ, ek: km[at..at + e].to_vec(), ak: km[at + e..at + e + a].to_vec() };
        let peer_spi = u32::from_be_bytes(s.reply.spi[..].try_into().expect("checked by the caller"));
        sa.children.push(Child {
            rx: esp::Inbound::new(spi, keys(0)),
            tx: esp::Outbound::new(peer_spi, keys(e + a)),
            used: false,
        });
        self.esp.insert(spi, sa.spi_r);
        build_sa(&Proposal { spi: spi.to_be_bytes().to_vec(), ..s.reply.clone() })
    }

    // ---- CREATE_CHILD_SA: the phone changes keys ----

    fn create_child(&mut self, now: Time, sa: &mut Sa, p: &Payloads) {
        let error = |code: u16, data: &[u8]| {
            let mut e = Payloads::default();
            e.notify(code, data);
            e
        };
        let r = self.create_child_reply(now, sa, p).unwrap_or_else(|(code, data)| error(code, &data));
        self.reply(sa, &r);
    }

    fn create_child_reply(&mut self, now: Time, sa: &mut Sa, p: &Payloads) -> Result<Payloads, (u16, Vec<u8>)> {
        let bad = || (N_INVALID_SYNTAX, vec![]);
        let offers = p.get(P_SA).and_then(parse_sa).ok_or_else(bad)?;
        let ni = p.get(P_NONCE).filter(|n| (16..=256).contains(&n.len())).ok_or_else(bad)?;
        let ke = p.get(P_KE).filter(|k| k.len() > 4);
        let group = ke.map(|k| u16::from_be_bytes([k[0], k[1]]));
        let proto = offers.first().ok_or_else(bad)?.proto;
        let suite = choose(&offers, proto, group, true).ok_or((N_NO_PROPOSAL, vec![]))?;
        if suite.group.is_some() && suite.group != group {
            return Err((N_INVALID_KE, suite.group.unwrap().to_be_bytes().to_vec()));
        }
        let nr = random::<32>();
        let nonces = [ni, &nr].concat();
        let mut r = Payloads::default();
        let mut secret = None;
        let mut ke_reply = None;
        if let (Some(g), Some(k)) = (suite.group, ke) {
            let dh = Dh::new(g).ok_or_else(bad)?;
            secret = Some(dh.shared(&k[4..]).ok_or_else(bad)?);
            ke_reply = Some([&[k[0], k[1], 0, 0], &dh.public[..]].concat());
        }
        if proto == PROTO_IKE {
            let spi_i = u64::from_be_bytes(suite.reply.spi[..].try_into().map_err(|_| bad())?);
            let spi_r = u64::from_be_bytes(random()) | 1;
            let secret = secret.ok_or_else(bad)?;
            let skeyseed = sa.keys.prf.hmac(&sa.keys.d, &[&secret, &nonces]);
            let State::Up { prefix } = std::mem::replace(&mut sa.state, State::Closing) else { return Err(bad()) };
            let new = Sa {
                spi_i,
                spi_r,
                keys: SaKeys::derive(&suite, &skeyseed, ni, &nr, spi_i, spi_r),
                path: sa.path,
                state: State::Up { prefix },
                imsi: sa.imsi.clone(),
                who: sa.who.clone(),
                apn: sa.apn.clone(),
                children: std::mem::take(&mut sa.children),
                ni: vec![],
                nr: vec![],
                msg1: vec![],
                msg2: vec![],
                fragmentation: sa.fragmentation,
                rfc7427: sa.rfc7427,
                rx_id: 0,
                last_reply: vec![],
                last_exchange: 0,
                frags: None,
                tx_id: 0,
                request: None,
                delete_next: false,
                counter: 0,
                heard: now,
                deadline: None,
            };
            for c in &new.children {
                self.esp.insert(c.rx.spi, spi_r);
            }
            self.routes.insert(prefix_of(&prefix), spi_r);
            self.sas.insert(spi_r, new);
            sa.deadline = Some(now + 60_000); // the phone deletes it
            let reply = Proposal { spi: spi_r.to_be_bytes().to_vec(), ..suite.reply };
            r.add(P_SA, build_sa(&reply)).add(P_NONCE, nr);
        } else {
            let State::Up { prefix } = sa.state else { return Err(bad()) };
            let Some((spi, _)) = p.notification_spi(N_REKEY_SA) else {
                return Err((N_NO_ADDITIONAL_SAS, vec![]));
            };
            if !sa.children.iter().any(|c| c.tx.spi.to_be_bytes() == spi) {
                return Err((N_CHILD_SA_NOT_FOUND, vec![]));
            }
            if suite.reply.spi.len() != 4 || sa.children.len() >= 4 {
                return Err((N_NO_ADDITIONAL_SAS, vec![]));
            }
            let tsi = p.get(P_TSI).and_then(parse_ts).ok_or_else(bad)?;
            let ts = ts_for(&prefix, &tsi).ok_or((N_TS_UNACCEPTABLE, vec![]))?;
            let tsr = remote_ts(p).ok_or((N_TS_UNACCEPTABLE, vec![]))?;
            let body = self.new_child(sa, &suite, secret.as_deref(), &nonces);
            r.add(P_SA, body).add(P_NONCE, nr);
            r.add(P_TSI, build_ts(&ts)).add(P_TSR, build_ts(&tsr));
        }
        if let Some(k) = ke_reply {
            r.0.insert(2, (P_KE, k));
        }
        Ok(r)
    }

    // ---- INFORMATIONAL: deletes, address changes, liveness ----

    fn informational(&mut self, now: Time, sa: &mut Sa, p: &Payloads) {
        let mut r = Payloads::default();
        let mut gone = false;
        for (_, d) in p.0.iter().filter(|p| p.0 == P_DELETE) {
            match d[..] {
                [PROTO_IKE, ..] => gone = true,
                [PROTO_ESP, 4, _, _, ref spis @ ..] => {
                    let mut ours = vec![];
                    for spi in spis.chunks_exact(4) {
                        if let Some(i) = sa.children.iter().position(|c| c.tx.spi.to_be_bytes() == spi) {
                            let c = sa.children.remove(i);
                            self.esp.remove(&c.rx.spi);
                            ours.extend(c.rx.spi.to_be_bytes());
                        }
                    }
                    if let [c] = &mut sa.children[..] {
                        c.used = true;
                    }
                    let n = (ours.len() / 4) as u16;
                    r.add(P_DELETE, [&[PROTO_ESP, 4], &n.to_be_bytes()[..], &ours].concat());
                }
                _ => {}
            }
        }
        if p.notification(N_UPDATE_ADDRESSES).is_some() {
            // the new path was taken from this message's source
            self.nat_detection(&mut r, sa.spi_i, sa.spi_r, sa.path.peer);
        }
        if let Some(c) = p.notification(N_COOKIE2) {
            r.notify(N_COOKIE2, c);
        }
        self.reply(sa, &r);
        if gone {
            if matches!(sa.state, State::Up { .. }) {
                log!("ike: {} closed its tunnel", sa.name());
            }
            self.close(now, sa, 5_000);
        }
    }
}

/// The phone's /64, narrowed to what it proposed.
fn ts_for(prefix: &Ipv6Addr, proposed: &[Ts]) -> Option<Vec<Ts>> {
    let base = u128::from(*prefix) & !(u64::MAX as u128);
    Some(narrow(proposed, base, base | u64::MAX as u128)).filter(|t| !t.is_empty())
}

/// What the phone wants to reach: anything, as far as we're concerned. None if it names no
/// IPv6 selector: anything else would widen what it asked for.
fn remote_ts(p: &Payloads) -> Option<Vec<Ts>> {
    let Some(tsr) = p.get(P_TSR) else { return Some(vec![Ts::ALL]) };
    Some(narrow(&parse_ts(tsr)?, 0, u128::MAX)).filter(|t| !t.is_empty())
}
