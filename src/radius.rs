//! A RADIUS server (RFC 2865, 2866, 3579, 5176) that lets strongSwan use easyims to check SIMs
//! and to get phones' addresses. A state machine without I/O, like the rest.

use crate::base::crypto::{ct_eq, md5, random, Hash};
use crate::epdg::eap::{self, Eap, Step};
use crate::epdg::ike::{prefix_of, Time};
use crate::log;
use crate::sim::store::AuthSource;
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub listen: IpAddr,
    /// UDP ports for authentication and accounting.
    pub ports: [u16; 2],
    pub clients: Vec<Client>,
    /// Network interface to create, for phones that arrive through strongSwan.
    pub tun: String,
    /// Open5GS mode: the network namespace strongSwan runs in.
    pub netns: String,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            listen: [127, 0, 0, 1].into(),
            ports: [1812, 1813],
            clients: vec![],
            tun: "easyims0".into(),
            netns: "epdg".into(),
        }
    }
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub address: IpAddr,
    pub secret: String,
    /// Where it takes Disconnect-Requests.
    #[serde(default = "dae_port")]
    pub disconnect_port: u16,
}

fn dae_port() -> u16 {
    3799
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        for c in &self.clients {
            if c.secret.len() < 16 {
                return Err(format!("radius: the secret of {} must have at least 16 characters", c.address));
            }
            if self.clients.iter().filter(|d| d.address == c.address).count() > 1 {
                return Err(format!("radius: {} is listed twice", c.address));
            }
        }
        if self.clients.is_empty() { Err("radius: no clients".into()) } else { Ok(()) }
    }
}

const ACCESS_REQUEST: u8 = 1;
const ACCESS_ACCEPT: u8 = 2;
const ACCESS_REJECT: u8 = 3;
const ACCOUNTING_REQUEST: u8 = 4;
const ACCOUNTING_RESPONSE: u8 = 5;
const ACCESS_CHALLENGE: u8 = 11;
const DISCONNECT_REQUEST: u8 = 40;
const DISCONNECT_ACK: u8 = 41;
const DISCONNECT_NAK: u8 = 42;

const USER_NAME: u8 = 1;
const STATE: u8 = 24;
const VENDOR: u8 = 26;
const PROXY_STATE: u8 = 33;
const ACCT_STATUS_TYPE: u8 = 40;
const ACCT_SESSION_ID: u8 = 44;
const NAS_PORT_TYPE: u8 = 61;
const EAP_MESSAGE: u8 = 79;
const MESSAGE_AUTHENTICATOR: u8 = 80;
const ACCT_INTERIM_INTERVAL: u8 = 85;
const ERROR_CAUSE: u8 = 101;
const FRAMED_IPV6_ADDRESS: u8 = 168;
const FRAMED_IPV6_DNS: u8 = 169;

const WIRELESS_802_11: [u8; 4] = [0, 0, 0, 19];
/// Seconds between accounting updates.
const INTERIM: u32 = 60;
/// Without accounting for this long, a phone is gone.
const SILENT: Time = 200_000;
const NEVER_STARTED: Time = 60_000;
const CONVERSATION: Time = 30_000;
const MAX_CONVERSATIONS: usize = 500;
const MAX_SEEN: usize = 2000;
const MAX_PAST: usize = 16;

struct Packet<'a> {
    code: u8,
    id: u8,
    authenticator: [u8; 16],
    attrs: Vec<(u8, &'a [u8])>,
}

impl<'a> Packet<'a> {
    fn parse(d: &'a [u8]) -> Option<Packet<'a>> {
        let len = u16::from_be_bytes([*d.get(2)?, *d.get(3)?]) as usize;
        if !(20..=4096).contains(&len) {
            return None;
        }
        let d = d.get(..len)?; // anything after it is padding
        let mut r = crate::base::util::Reader(&d[20..]);
        let mut attrs = vec![];
        while !r.is_empty() {
            let (t, n) = (r.u8()?, r.u8()? as usize);
            attrs.push((t, r.take(n.checked_sub(2)?)?));
        }
        Some(Packet { code: d[0], id: d[1], authenticator: d[4..20].try_into().unwrap(), attrs })
    }
    fn get(&self, t: u8) -> Option<&'a [u8]> {
        self.attrs.iter().find(|a| a.0 == t).map(|a| a.1)
    }
    /// An attribute that may be spread over several.
    fn joined(&self, t: u8) -> Vec<u8> {
        self.attrs.iter().filter(|a| a.0 == t).flat_map(|a| a.1.to_vec()).collect()
    }
}

fn header(code: u8, id: u8, authenticator: &[u8], attrs: &[u8]) -> Vec<u8> {
    let mut p = vec![code, id];
    p.extend(((20 + attrs.len()) as u16).to_be_bytes());
    p.extend(authenticator);
    p.extend(attrs);
    p
}

fn attr(t: u8, v: &[u8]) -> Vec<u8> {
    // long values continue in more attributes
    let chunks: Vec<&[u8]> = if v.is_empty() { vec![v] } else { v.chunks(253).collect() };
    chunks.iter().flat_map(|c| [&[t, c.len() as u8 + 2], *c].concat()).collect()
}

/// Where the 16 bytes of the Message-Authenticator are. None unless there's exactly one.
fn message_authenticator(d: &[u8]) -> Option<usize> {
    let len = u16::from_be_bytes([*d.get(2)?, *d.get(3)?]) as usize;
    let (mut i, mut found) = (20, None);
    while i + 2 <= len.min(d.len()) {
        if d[i] == MESSAGE_AUTHENTICATOR {
            if found.is_some() || d[i + 1] != 18 || i + 18 > len.min(d.len()) {
                return None;
            }
            found = Some(i + 2);
        }
        i += (d[i + 1] as usize).max(2);
    }
    found
}

/// Whether an Access-Request is from someone who knows the secret.
fn authentic(d: &[u8], secret: &[u8]) -> bool {
    let Some(at) = message_authenticator(d) else { return false };
    let len = u16::from_be_bytes([d[2], d[3]]) as usize;
    let mut copy = d[..len].to_vec();
    copy[at..at + 16].fill(0);
    ct_eq(&Hash::Md5.hmac(secret, &[&copy]), &d[at..at + 16])
}

/// A response: signed, with the Message-Authenticator first (against CVE-2024-3596).
fn respond(code: u8, id: u8, request: &[u8; 16], attrs: &[u8], secret: &[u8]) -> Vec<u8> {
    let attrs = [&attr(MESSAGE_AUTHENTICATOR, &[0; 16]), attrs].concat();
    let mut p = header(code, id, request, &attrs);
    let mac = Hash::Md5.hmac(secret, &[&p]);
    p[22..38].copy_from_slice(&mac);
    sign(p, secret)
}

/// Replaces the authenticator with MD5 over the packet and the secret.
fn sign(mut p: Vec<u8>, secret: &[u8]) -> Vec<u8> {
    let a = md5(&[&p, secret].concat());
    p[4..20].copy_from_slice(&a);
    p
}

/// MS-MPPE-Send-Key (16) or MS-MPPE-Recv-Key (17), RFC 2548.
fn mppe_key(kind: u8, key: &[u8], request: &[u8; 16], secret: &[u8], salt: [u8; 2]) -> Vec<u8> {
    let mut plain = vec![key.len() as u8];
    plain.extend(key);
    plain.resize(plain.len().next_multiple_of(16), 0);
    let mut prev = [&request[..], &salt].concat();
    let mut out = salt.to_vec();
    for block in plain.chunks(16) {
        let pad = md5(&[secret, &prev].concat());
        prev = block.iter().zip(&pad).map(|(a, b)| a ^ b).collect();
        out.extend(&prev);
    }
    let vendor = [&[0, 0, 1, 0x37, kind, out.len() as u8 + 2], &out[..]].concat(); // Microsoft
    attr(VENDOR, &vendor)
}

#[derive(Debug, PartialEq)]
pub enum Event {
    /// A SIM is real and its phone needs an address: call `assign`.
    NeedAddress { token: u64, imsi: String },
    Up { imsi: String, prefix: Ipv6Addr },
    Down { imsi: String, prefix: Ipv6Addr },
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Socket {
    Auth,
    Accounting,
}

/// A request we'll answer, perhaps later.
#[derive(Clone)]
struct Request {
    from: SocketAddr,
    id: u8,
    authenticator: [u8; 16],
    client: usize,
    proxy_state: Vec<u8>,
    user: Vec<u8>,
    acct: Option<Vec<u8>>,
    wifi: bool,
}

struct Conversation {
    eap: Eap,
    client: usize,
    /// The service its first request asked for, which the SIM was checked for.
    wifi: bool,
    deadline: Time,
}

struct Waiting {
    req: Request,
    imsi: String,
    eap: Vec<u8>,
    msk: Vec<u8>,
    deadline: Time,
}

struct Session {
    client: usize,
    user: Vec<u8>,
    acct: Option<Vec<u8>>,
    prefix: Ipv6Addr,
    started: bool,
    heard: Time,
}

/// A request we've had, so that a repeated one gets the same answer.
struct Seen {
    from: SocketAddr,
    id: u8,
    authenticator: [u8; 16],
    at: Time,
    answer: Option<Vec<u8>>,
}

struct Disconnect {
    to: SocketAddr,
    data: Vec<u8>,
    next: Time,
    tries: u32,
}

pub struct Radius {
    clients: Vec<Client>,
    dns: Ipv6Addr,
    conversations: HashMap<[u8; 16], Conversation>,
    waiting: HashMap<u64, Waiting>,
    /// Phones that are connected, by IMSI.
    sessions: HashMap<String, Session>,
    /// Earlier connections of each phone, by client and Acct-Session-Id.
    past: HashMap<String, VecDeque<(usize, Vec<u8>)>>,
    seen: VecDeque<Seen>,
    disconnects: HashMap<u8, Disconnect>,
    next: u64,
    pub out: VecDeque<(Socket, SocketAddr, Vec<u8>)>,
    pub events: VecDeque<Event>,
}

impl Radius {
    pub fn new(clients: Vec<Client>, dns: Ipv6Addr) -> Radius {
        Radius {
            clients,
            dns,
            conversations: HashMap::new(),
            waiting: HashMap::new(),
            sessions: HashMap::new(),
            past: HashMap::new(),
            seen: VecDeque::new(),
            disconnects: HashMap::new(),
            next: 0,
            out: VecDeque::new(),
            events: VecDeque::new(),
        }
    }

    /// The phone that has this /64.
    pub fn owner(&self, prefix: &[u8]) -> Option<&str> {
        self.sessions.iter().find(|s| prefix_of(&s.1.prefix) == prefix).map(|s| &s.0[..])
    }

    pub fn receive(&mut self, now: Time, sock: Socket, from: SocketAddr, data: &[u8], auth: &mut dyn AuthSource) {
        let ip = from.ip().to_canonical();
        let Some(client) = self.clients.iter().position(|c| c.address == ip) else { return };
        let Some(p) = Packet::parse(data) else { return };
        let secret = self.clients[client].secret.clone().into_bytes();
        match (sock, p.code) {
            (Socket::Auth, ACCESS_REQUEST) if authentic(data, &secret) => {}
            (Socket::Accounting, ACCOUNTING_REQUEST) if check_accounting(data, &p, &secret) => {}
            (_, DISCONNECT_ACK | DISCONNECT_NAK) => return self.disconnected(from, &p, data),
            (_, ACCESS_REQUEST | ACCOUNTING_REQUEST) => {
                return log!("radius: ignored a request from {ip}: wrong secret, or no Message-Authenticator");
            }
            _ => return,
        }
        // authentic from here on
        let same = |s: &&Seen| s.from == from && s.id == p.id && s.authenticator == p.authenticator;
        if let Some(s) = self.seen.iter().find(same) {
            if let Some(a) = s.answer.clone() {
                self.out.push_back((sock, from, a));
            }
            return;
        }
        self.seen.push_back(Seen { from, id: p.id, authenticator: p.authenticator, at: now, answer: None });
        if self.seen.len() > MAX_SEEN {
            self.seen.pop_front();
        }
        let req = Request {
            from,
            id: p.id,
            authenticator: p.authenticator,
            client,
            proxy_state: p.attrs.iter().filter(|a| a.0 == PROXY_STATE).flat_map(|a| attr(PROXY_STATE, a.1)).collect(),
            user: p.get(USER_NAME).unwrap_or(&[]).to_vec(),
            acct: p.get(ACCT_SESSION_ID).map(|a| a.to_vec()),
            wifi: p.get(NAS_PORT_TYPE) == Some(&WIRELESS_802_11),
        };
        match sock {
            Socket::Auth => self.access(now, req, &p, auth),
            Socket::Accounting => {
                self.accounting(now, &req, &p);
                let a = sign(header(ACCOUNTING_RESPONSE, p.id, &p.authenticator, &req.proxy_state), &secret);
                self.send(sock, &req, a);
            }
        }
    }

    fn send(&mut self, sock: Socket, req: &Request, data: Vec<u8>) {
        let same = |s: &&mut Seen| s.from == req.from && s.id == req.id && s.authenticator == req.authenticator;
        if let Some(s) = self.seen.iter_mut().find(same) {
            s.answer = Some(data.clone());
        }
        self.out.push_back((sock, req.from, data));
    }

    fn answer(&mut self, req: &Request, code: u8, eap: &[u8], more: &[u8]) {
        let secret = self.clients[req.client].secret.clone();
        // the NAS uses it for accounting, and proxies need it
        let user = if code == ACCESS_ACCEPT && !req.user.is_empty() { attr(USER_NAME, &req.user) } else { vec![] };
        let attrs = [&attr(EAP_MESSAGE, eap)[..], more, &user, &req.proxy_state].concat();
        let a = respond(code, req.id, &req.authenticator, &attrs, secret.as_bytes());
        self.send(Socket::Auth, req, a);
    }

    // ---- login ----

    fn access(&mut self, now: Time, mut req: Request, p: &Packet, auth: &mut dyn AuthSource) {
        let packet = p.joined(EAP_MESSAGE);
        let reject = |id: u8| [4, id, 0, 4];
        let mut c;
        let step = match p.get(STATE) {
            Some(state) => {
                let known = <[u8; 16]>::try_from(state).ok().and_then(|s| self.conversations.remove(&s));
                c = match known.filter(|c| c.client == req.client) {
                    Some(c) => c,
                    None => return self.answer(&req, ACCESS_REJECT, &reject(*packet.get(1).unwrap_or(&0)), &[]),
                };
                // later requests may leave NAS-Port-Type out: the first one decides
                req.wifi = c.wifi;
                c.eap.response(auth, &packet)
            }
            None => {
                // it begins with who the phone says it is: EAP-Response/Identity
                let well_formed = packet.len() > 5 && packet[0] == 2 && packet[4] == 1
                    && u16::from_be_bytes([packet[2], packet[3]]) as usize == packet.len();
                if !well_formed || self.conversations.len() >= MAX_CONVERSATIONS {
                    return self.answer(&req, ACCESS_REJECT, &reject(*packet.get(1).unwrap_or(&0)), &[]);
                }
                // from an access point it's a Wi-Fi login; from strongSwan, Wi-Fi Calling
                let service = if req.wifi { crate::sim::store::Service::Wifi } else { crate::sim::store::Service::VoWifi };
                c = Conversation { eap: Eap::with_sim(&packet[5..]).for_service(service), client: req.client, wifi: req.wifi, deadline: now + CONVERSATION };
                c.eap.start(auth)
            }
        };
        match step {
            Step::Send(packet) => {
                let state = random();
                self.conversations.insert(state, c);
                self.answer(&req, ACCESS_CHALLENGE, &packet, &attr(STATE, &state));
            }
            Step::Fail { packet, reason } => {
                match c.eap.imsi() {
                    Some(imsi) => log!("radius: refused {}: {reason}", crate::epdg::ike::who(imsi, auth)),
                    None => log!("radius: refused a phone: {reason}"),
                }
                self.answer(&req, ACCESS_REJECT, &packet, &[]);
            }
            Step::Done { packet, imsi, msk } if req.wifi => {
                log!("radius: {} joined Wi-Fi", crate::epdg::ike::who(&imsi, auth));
                let keys = self.keys(&req, &msk);
                self.answer(&req, ACCESS_ACCEPT, &packet, &keys);
            }
            Step::Done { packet, imsi, msk } => {
                self.next += 1;
                let token = self.next;
                self.waiting.insert(token, Waiting { req, imsi: imsi.clone(), eap: packet, msk, deadline: now + CONVERSATION });
                self.events.push_back(Event::NeedAddress { token, imsi });
            }
        }
    }

    fn keys(&self, req: &Request, msk: &[u8]) -> Vec<u8> {
        let secret = self.clients[req.client].secret.as_bytes();
        // two different salts, each with the top bit set
        let mut s: [u8; 2] = random();
        s[0] |= 0x80;
        let t = [s[0], s[1] ^ 1];
        [mppe_key(17, &msk[..32], &req.authenticator, secret, s), mppe_key(16, &msk[32..64], &req.authenticator, secret, t)].concat()
    }

    /// Gives a phone its /64, or refuses.
    pub fn assign(&mut self, now: Time, token: u64, addr: Option<Ipv6Addr>) {
        let Some(w) = self.waiting.remove(&token) else { return };
        let Some(addr) = addr else {
            log!("radius: no address for {}", w.imsi);
            return self.answer(&w.req, ACCESS_REJECT, &[4, w.eap[1], 0, 4], &[]);
        };
        let mut o = addr.octets();
        o[8..].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]); // what the updown script expects
        let prefix = Ipv6Addr::from(o);
        let mut more = attr(FRAMED_IPV6_ADDRESS, &o);
        more.extend(attr(FRAMED_IPV6_DNS, &self.dns.octets()));
        more.extend(attr(ACCT_INTERIM_INTERVAL, &INTERIM.to_be_bytes()));
        more.extend(self.keys(&w.req, &w.msk));
        self.answer(&w.req, ACCESS_ACCEPT, &w.eap, &more);
        if let Some(old) = self.sessions.remove(&w.imsi) {
            self.ended(&w.imsi, &old);
            if old.prefix != prefix {
                self.events.push_back(Event::Down { imsi: w.imsi.clone(), prefix: old.prefix });
            }
        }
        if let (Some(past), Some(acct)) = (self.past.get_mut(&w.imsi), &w.req.acct) {
            past.retain(|p| p.1 != *acct);
        }
        log!("radius: {} logged in", w.imsi);
        let s = Session { client: w.req.client, user: w.req.user, acct: w.req.acct, prefix, started: false, heard: now };
        self.sessions.insert(w.imsi.clone(), s);
        self.events.push_back(Event::Up { imsi: w.imsi, prefix });
    }

    // ---- coming and going ----

    fn accounting(&mut self, now: Time, req: &Request, p: &Packet) {
        let status = p.get(ACCT_STATUS_TYPE).and_then(|s| s.last().copied()).unwrap_or(0);
        if matches!(status, 7 | 8) {
            // the client (re)started: none of its phones are connected
            let gone: Vec<String> = self.sessions.iter().filter(|s| s.1.client == req.client).map(|s| s.0.clone()).collect();
            for imsi in gone {
                self.down(&imsi, "strongSwan restarted");
            }
            // it may count from the beginning again
            self.past.values_mut().for_each(|p| p.retain(|p| p.0 != req.client));
            return;
        }
        let Some(imsi) = eap::imsi(&req.user).or_else(|| {
            let mine = |s: &Session| s.client == req.client && s.user == req.user;
            self.sessions.iter().find(|s| mine(s.1)).map(|s| s.0.clone())
        }) else { return };
        let Some(s) = self.sessions.get_mut(&imsi).filter(|s| s.client == req.client) else { return };
        // about an earlier connection of the same phone?
        let past = |a: &Vec<u8>| self.past.get(&imsi).is_some_and(|p| p.contains(&(req.client, a.clone())));
        // (a Start is never old news)
        if status != 1 && req.acct.as_ref().is_some_and(past) {
            return;
        }
        if s.acct.is_some() && req.acct.is_some() && s.acct != req.acct {
            return;
        }
        match status {
            1 | 3 => {
                s.started = true;
                s.heard = now;
                s.acct = req.acct.clone().or(s.acct.take());
                if let (Some(past), Some(acct)) = (self.past.get_mut(&imsi), &s.acct) {
                    past.retain(|p| p.1 != *acct);
                }
            }
            2 => drop(self.down(&imsi, "it disconnected")),
            _ => {}
        }
    }

    fn down(&mut self, imsi: &str, why: &str) -> Option<Session> {
        let s = self.sessions.remove(imsi)?;
        self.ended(imsi, &s);
        log!("radius: {imsi} is gone: {why}");
        self.events.push_back(Event::Down { imsi: imsi.into(), prefix: s.prefix });
        Some(s)
    }

    /// Remembers a connection, so that late news about it isn't taken for news about the next one.
    fn ended(&mut self, imsi: &str, s: &Session) {
        let Some(acct) = &s.acct else { return };
        let past = self.past.entry(imsi.into()).or_default();
        past.push_back((s.client, acct.clone()));
        if past.len() > MAX_PAST {
            past.pop_front();
        }
    }

    /// Makes the client drop a phone.
    pub fn disconnect(&mut self, now: Time, imsi: &str) {
        if let Some(s) = self.down(imsi, "we dropped it") {
            self.send_disconnect(now, &s);
        }
    }

    fn send_disconnect(&mut self, now: Time, s: &Session) {
        let c = &self.clients[s.client];
        let Some(id) = (0..=255u8).find(|i| !self.disconnects.contains_key(i)) else { return };
        let mut attrs = attr(USER_NAME, &s.user);
        if let Some(a) = &s.acct {
            attrs.extend(attr(ACCT_SESSION_ID, a));
        }
        let data = sign(header(DISCONNECT_REQUEST, id, &[0; 16], &attrs), c.secret.as_bytes());
        let to = (c.address, c.disconnect_port).into();
        self.out.push_back((Socket::Accounting, to, data.clone()));
        self.disconnects.insert(id, Disconnect { to, data, next: now + 2_000, tries: 1 });
    }

    fn disconnected(&mut self, from: SocketAddr, p: &Packet, data: &[u8]) {
        let Some(d) = self.disconnects.get(&p.id) else { return };
        let Some(c) = self.clients.iter().find(|c| (c.address, c.disconnect_port) == (from.ip().to_canonical(), from.port())) else { return };
        if check_response(data, &d.data[4..20], c.secret.as_bytes()) {
            // 503: it's gone already
            let cause = p.get(ERROR_CAUSE).and_then(|c| <[u8; 4]>::try_from(c).ok()).map_or(0, u32::from_be_bytes);
            if p.code == DISCONNECT_NAK && cause != 503 {
                log!("radius: {} refused to drop a phone (error {cause})", d.to);
            }
            self.disconnects.remove(&p.id);
        }
    }

    pub fn poll(&mut self, now: Time) {
        self.conversations.retain(|_, c| now < c.deadline);
        self.waiting.retain(|_, w| now < w.deadline);
        while self.seen.front().is_some_and(|s| now >= s.at + CONVERSATION) {
            self.seen.pop_front();
        }
        let silent = |s: &Session| now >= s.heard + if s.started { SILENT } else { NEVER_STARTED };
        let gone: Vec<String> = self.sessions.iter().filter(|s| silent(s.1)).map(|s| s.0.clone()).collect();
        for imsi in gone {
            if let Some(s) = self.down(&imsi, "no accounting (is `accounting = yes` set in eap-radius.conf?)") {
                self.send_disconnect(now, &s);
            }
        }
        let mut again = vec![];
        self.disconnects.retain(|_, d| {
            if now >= d.next {
                if d.tries >= 3 {
                    log!("radius: no answer to a Disconnect-Request from {}", d.to);
                    return false;
                }
                d.tries += 1;
                d.next = now + 2_000;
                again.push((Socket::Accounting, d.to, d.data.clone()));
            }
            true
        });
        self.out.extend(again);
    }
}

/// An Accounting-Request's authenticator (RFC 2866).
fn check_accounting(d: &[u8], p: &Packet, secret: &[u8]) -> bool {
    let len = u16::from_be_bytes([d[2], d[3]]) as usize;
    ct_eq(&md5(&[&d[..4], &[0; 16], &d[20..len], secret].concat()), &p.authenticator)
}

fn check_response(d: &[u8], request: &[u8], secret: &[u8]) -> bool {
    let len = u16::from_be_bytes([d[2], d[3]]) as usize;
    ct_eq(&md5(&[&d[..4], request, &d[20..len], secret].concat()), &d[4..20])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base::util::unhex;

    #[test]
    fn rfc2865_response_authenticator() {
        // section 7.1: an Access-Accept to user nemo
        let request = unhex("0f403f9473978057bd83d5cb98f4227a").unwrap();
        let accept = unhex("0200002686fe220e7624ba2a1005f6bf9b55e0b206060000000 10f06000000000e06c0a80103").unwrap();
        assert!(check_response(&accept, &request, b"xyzzy5461"));
        let unsigned = header(2, 0, &request, &accept[20..]);
        assert_eq!(sign(unsigned, b"xyzzy5461"), accept);
        assert!(!check_response(&accept, &request, b"xyzzy5462"));
    }
}
