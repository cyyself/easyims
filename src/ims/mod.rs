//! The IMS core: P-CSCF, S-CSCF and registrar in one. This file has SIP transactions; the
//! others have what they're for.

mod call;
pub mod capture;
pub mod dns;
pub mod net;
mod peers;
mod register;
pub(crate) mod sms;
pub mod sip;

use crate::epdg::ike::{prefix_of, Time};
use crate::ims::net::{ConnId, Flow, In, Net, Proto, SetId, PS, SIP};
use sip::{Msg, Start};
use crate::sim::store::AuthSource;
use crate::base::util::hex;
use crate::base::crypto;
use crate::log;
use std::collections::HashMap;
use std::net::Ipv6Addr;

const T1: Time = 500;
const T2: Time = 4_000;
const TIMEOUT: Time = 32_000;
/// Timer C: more than three minutes since the phone last said that it's ringing.
const RINGING: Time = 200_000;
/// Enough for any lab; stops one phone from using up memory.
const MAX_TRANSACTIONS: usize = 2_000;

/// A registered phone.
pub struct Reg {
    pub imsi: String,
    pub number: String,
    /// The URI in its Contact, and the parameters after it.
    contact: String,
    params: String,
    /// Where it takes requests.
    peer: (Ipv6Addr, u16),
    /// The port we send them from.
    port: u16,
    tcp: bool,
    sec: Option<SetId>,
    expires: Time,
    subs: Vec<register::Subscription>,
}

/// A request from a phone that we answer.
struct ServerTx {
    flow: Flow,
    req: Msg,
    last: Option<(u16, Vec<u8>)>,
    /// The request we sent on because of it.
    forwarded: Option<String>,
    /// Retransmitting a final answer to an INVITE until ACK.
    next: Option<Time>,
    interval: Time,
    deadline: Time,
    /// From another server: its name, and the phone there that sent it.
    remote: Option<(String, String)>,
}

/// A request we sent to a phone.
struct ClientTx {
    msg: Msg,
    data: Vec<u8>,
    imsi: String,
    peer: (Ipv6Addr, u16),
    port: u16,
    sec: Option<SetId>,
    conn: Option<ConnId>,
    owner: Owner,
    provisional: bool,
    done: bool,
    /// To be cancelled.
    cancel: bool,
    next: Time,
    interval: Time,
    deadline: Time,
    /// Sent to another server, which delivers it: its name.
    remote: Option<String>,
}

/// Who wants the answer to a request.
#[derive(Clone, Debug)]
enum Owner {
    Nobody,
    /// The phone whose request it was: a key in `server`.
    Phone(String),
    /// The SMS centre: a message's id.
    Sms(u64),
    /// Our own UPDATE that switches a call's sound on: the call, and the side it went to.
    Update(String, usize),
    /// A conference's UPDATE: the conference, and the call (or its own dialog's Call-ID).
    Conf(String, String),
}

pub struct Ims {
    domain: String,
    addr: Ipv6Addr,
    log_sip: bool,
    /// Phones also arrive over LTE, where we can't see whether they're connected.
    pub lte: bool,
    /// Ask for a video bearer as well as a sound one (Open5GS's `video_bearer`).
    pub video_bearer: bool,
    /// Phones are to send SIP over TCP, and we send to them over TCP (sip_transport = "tcp").
    pub tcp_only: bool,
    /// Capacity that calls need.
    pub qos: std::collections::VecDeque<crate::open5gs::Qos>,
    pub net: Net,
    pub regs: HashMap<String, Reg>,
    pending: HashMap<String, register::Pending>,
    /// Which phone has which /64.
    tunnels: HashMap<[u8; 8], String>,
    /// Old SAs and when to forget them.
    stale: Vec<(Time, SetId)>,
    sms: sms::Sms,
    /// Texts and the subscribers' log.
    pub db: crate::db::Db,
    /// Wireshark files of what's in the tunnels, when asked for.
    capture: Option<capture::Capture>,
    capture_names: HashMap<[u8; 8], String>,
    /// Calls by Call-ID.
    calls: HashMap<String, call::Call>,
    /// Conferences by ID (conf-...).
    confs: HashMap<String, call::conf::Conf>,
    server: HashMap<String, ServerTx>,
    client: HashMap<String, ClientTx>,
    /// Phones registered with other servers, by IMSI.
    remote: HashMap<String, peers::Remote>,
    /// For other servers: (which one, or all), what.
    pub peer_out: std::collections::VecDeque<(Option<String>, crate::cluster::Msg)>,
    /// Media for other servers.
    pub media_out: std::collections::VecDeque<(String, Vec<u8>)>,
}

fn token(n: usize) -> String {
    hex(&crypto::random_vec(n))
}

/// Port in a Via header, and whether it asks for `rport`.
fn via_port(via: &str) -> (u16, bool) {
    let sent_by = via.split_whitespace().nth(1).unwrap_or("").split(';').next().unwrap_or("");
    let after = sent_by.rsplit_once(']').map_or(sent_by, |x| x.1);
    let port = after.rsplit_once(':').and_then(|x| x.1.parse().ok()).unwrap_or(5060);
    (port, sip::param(via, "rport").is_some())
}

fn branch(m: &Msg) -> Option<&str> {
    sip::param(m.values("Via").first()?, "branch").filter(|b| !b.is_empty())
}

/// A transaction's key. Includes the phone, so that phones can't touch each other's.
fn server_key(flow: &Flow, m: &Msg, method: &str) -> Option<String> {
    key_from(&flow.peer.0.to_string(), m, method)
}

/// The same for a request from another server.
fn key_from(origin: &str, m: &Msg, method: &str) -> Option<String> {
    let method = if method == "ACK" { "INVITE" } else { method };
    let call = m.get("Call-ID")?;
    Some(format!("{origin} {} {call} {} {method}", branch(m)?, m.cseq()?.0))
}

impl Ims {
    pub fn new(domain: String, addr: Ipv6Addr, log_sip: bool, db: crate::db::Db) -> Ims {
        Ims {
            domain,
            addr,
            log_sip,
            lte: false,
            video_bearer: true,
            tcp_only: false,
            qos: Default::default(),
            net: Net::new(addr),
            regs: HashMap::new(),
            pending: HashMap::new(),
            tunnels: HashMap::new(),
            stale: vec![],
            sms: sms::Sms::open(db.clone()),
            db,
            capture: None,
            capture_names: HashMap::new(),
            calls: HashMap::new(),
            confs: HashMap::new(),
            server: HashMap::new(),
            client: HashMap::new(),
            remote: HashMap::new(),
            peer_out: Default::default(),
            media_out: Default::default(),
        }
    }

    /// Copies each phone's traffic for Wireshark.
    pub fn capture(&mut self, cfg: &crate::config::Capture) {
        self.capture = Some(capture::Capture::new(cfg));
        self.net.tap = Some(Default::default());
    }

    fn write_capture(&mut self) {
        let Some(tap) = &mut self.net.tap else { return };
        let packets: Vec<_> = tap.drain(..).collect();
        for (phone, p) in packets {
            let k = prefix_of(&phone);
            // over Wi-Fi Calling, its tunnel; over LTE, its registration
            let reg = self.regs.values().find(|r| prefix_of(&r.peer.0) == k);
            let imsi = self.tunnels.get(&k).cloned().or_else(|| reg.map(|r| r.imsi.clone()));
            let name = self.capture_names.get(&k).cloned().or_else(|| reg.map(|r| r.number.clone()))
                .unwrap_or_else(|| format!("unknown-{}", crate::base::util::hex(&k)));
            if let Some(c) = self.capture.as_mut().filter(|c| c.wants(imsi.as_deref())) {
                c.write(&name, &p);
            }
        }
    }

    pub fn tunnel_up(&mut self, now: Time, imsi: &str, prefix: Ipv6Addr, number: &str) {
        if let Some(r) = self.regs.get(imsi) {
            self.sms.wake(now, &r.number);
        }
        self.tunnels.insert(prefix_of(&prefix), imsi.into());
        if self.capture.is_some() {
            self.capture_names.insert(prefix_of(&prefix), if number.is_empty() { imsi.into() } else { number.into() });
        }
        self.db.log(imsi, number, "connected", "", &format!("{prefix}/64"));
    }

    pub fn tunnel_down(&mut self, prefix: Ipv6Addr, number: &str) {
        if let Some(imsi) = self.tunnels.remove(&prefix_of(&prefix)) {
            self.db.log(&imsi, number, "disconnected", "", &format!("{prefix}/64"));
        }
    }

    /// For our URIs that phones route by (Service-Route, Record-Route).
    fn transport_param(&self) -> &'static str {
        if self.tcp_only { ";transport=tcp" } else { "" }
    }

    fn trace(&self, what: &str, peer: Ipv6Addr, data: &[u8]) {
        if self.log_sip {
            log!("sip: {what} {peer}\n{}", String::from_utf8_lossy(data));
        }
    }

    /// Handles everything that arrived.
    pub fn work(&mut self, now: Time, auth: &mut dyn AuthSource) {
        self.write_capture();
        while let Some(e) = self.net.events.pop_front() {
            match e {
                In::Dns { from, data } => {
                    if let Some(a) = dns::answer(&data, self.addr) {
                        self.net.send_udp(53, from, None, &a);
                    }
                }
                In::Sip { flow, data } => {
                    self.trace("from", flow.peer.0, &data);
                    let Some(m) = Msg::parse(&data) else { continue };
                    match m.start {
                        Start::Request { .. } => self.request(now, flow, m, auth),
                        Start::Response { .. } => self.response(now, flow, m),
                    }
                }
                In::Closed(c) => self.closed(now, c),
                In::Rtp { from, port, data } => self.media(now, from, port, &data),
            }
        }
    }

    // ---- requests from phones ----

    fn request(&mut self, now: Time, flow: Flow, m: Msg, auth: &mut dyn AuthSource) {
        let method = m.method().to_string();
        let Some(key) = server_key(&flow, &m, &method) else { return };
        if let Some(tx) = self.server.get_mut(&key) {
            if method == "ACK" {
                tx.next = None;
            } else if let Some((_, data)) = tx.last.clone() {
                let via = m.values("Via")[0].to_string();
                self.transmit_reply(now, flow, &via, &data);
            }
            return;
        }
        if method == "ACK" {
            // of a 2xx: end to end
            if let Some(imsi) = self.sender(&flow) {
                self.in_call(now, None, &imsi, m);
            }
            return;
        }
        if self.server.len() >= MAX_TRANSACTIONS {
            return;
        }
        let invite_key = server_key(&flow, &m, "INVITE").unwrap();
        let in_dialog = m.tag("To").is_some();
        let tx = ServerTx { flow, req: m, last: None, forwarded: None, next: None, interval: T1, deadline: now + RINGING + 3 * TIMEOUT, remote: None };
        self.server.insert(key.clone(), tx);
        if method == "REGISTER" {
            return self.register(now, &key, auth);
        }
        let Some(imsi) = self.sender(&flow) else {
            return self.reply(now, &key, 403, "Not Registered");
        };
        match &method[..] {
            "CANCEL" => self.cancel(now, &key, &invite_key),
            "SUBSCRIBE" if !in_dialog || !self.calls.contains_key(self.server[&key].req.get("Call-ID").unwrap()) || Self::conference_event(&self.server[&key].req) => {
                self.subscribe(now, &key, &imsi)
            }
            "MESSAGE" if Self::is_sms(&self.server[&key].req) => self.sms(now, &key, &imsi, auth),
            _ if in_dialog => {
                let m = self.server[&key].req.clone();
                self.in_call(now, Some(&key), &imsi, m);
            }
            "INVITE" => self.invite(now, &key, &imsi, auth),
            "OPTIONS" => self.reply(now, &key, 200, "OK"),
            "REFER" => self.conf_refer_out(now, &key, &imsi),
            _ => self.reply(now, &key, 405, "Method Not Allowed"),
        }
    }

    /// A SUBSCRIBE to a conference's event package: ours, whatever dialog it's in.
    fn conference_event(m: &Msg) -> bool {
        m.get("Event").and_then(|e| e.split(';').next()).is_some_and(|e| e.trim().eq_ignore_ascii_case("conference"))
    }

    /// The registered phone a message came from, judged by its SA or its tunnel, never by what it says.
    fn sender(&self, flow: &Flow) -> Option<String> {
        let imsi = match flow.sec {
            Some(id) => &self.net.set(id)?.imsi,
            None => self.tunnels.get(&prefix_of(&flow.peer.0))?,
        };
        let r = self.regs.get(imsi)?;
        // a phone that has SAs must use them, or for a while the ones before
        let old = r.sec.is_some() && self.stale.iter().any(|s| Some(s.1) == flow.sec);
        (r.sec == flow.sec || old).then(|| imsi.clone())
    }

    fn reply(&mut self, now: Time, key: &str, code: u16, reason: &str) {
        self.reply_with(now, key, code, reason, |_| {});
    }

    fn reply_with(&mut self, now: Time, key: &str, code: u16, reason: &str, f: impl FnOnce(&mut Msg)) {
        let Some(tx) = self.server.get(key) else { return };
        let mut r = Msg::response(&tx.req, code, reason);
        if code > 100 && r.tag("To").is_none() {
            let to = format!("{};tag={}", r.get("To").unwrap_or(""), token(6));
            r.set("To", to);
        }
        f(&mut r);
        self.answer(now, key, r);
    }

    /// Sends a complete response.
    fn answer(&mut self, now: Time, key: &str, r: Msg) {
        let Some(tx) = self.server.get_mut(key) else { return };
        let data = r.build();
        let code = r.code();
        tx.last = Some((code, data.clone()));
        if code >= 200 {
            tx.deadline = now + TIMEOUT;
        }
        if let Some((peer, imsi)) = tx.remote.clone() {
            // the other server's link is reliable: no retransmissions
            let from = self.calls.get(tx.req.get("Call-ID").unwrap_or("")).and_then(|c| c.other(&imsi));
            self.peer_out.push_back((Some(peer), crate::cluster::Msg::Sip { from: from.unwrap_or_default(), to: imsi, data: String::from_utf8_lossy(&data).into() }));
            return;
        }
        if code >= 200 {
            if code >= 300 && tx.req.method() == "INVITE" && tx.flow.proto == Proto::Udp {
                (tx.next, tx.interval) = (Some(now + T1), T1);
            }
        }
        let flow = tx.flow;
        let via = tx.req.values("Via")[0].to_string();
        self.transmit_reply(now, flow, &via, &data);
    }

    /// TS 33.203 section 7.1: over TCP, on the connection the request came on. Over UDP, from our
    /// client port to the phone's server port, unless its Via names its client port.
    fn transmit_reply(&mut self, now: Time, flow: Flow, via: &str, data: &[u8]) {
        self.trace("to", flow.peer.0, data);
        if let Proto::Tcp(c) = flow.proto {
            if self.net.alive(c) {
                self.net.send_tcp(c, data);
                return self.net.poll(now);
            }
        }
        let (port, rport) = via_port(via);
        if let Some(id) = flow.sec {
            let Some(s) = self.net.set(id) else { return };
            let (from, to) = if port == s.port_uc { (PS, s.port_uc) } else { (s.port_pc, s.port_us) };
            let ue = s.ue;
            self.net.send_udp(from, (ue, to), flow.sec, data);
        } else {
            let to = if rport { flow.peer.1 } else { port };
            self.net.send_udp(SIP, (flow.peer.0, to), None, data);
        }
    }

    // ---- requests to phones ----

    /// Sends a request to a registered phone. Adds Via. Returns its branch.
    fn send(&mut self, now: Time, imsi: &str, mut msg: Msg, owner: Owner) -> Option<String> {
        if self.client.len() >= MAX_TRANSACTIONS {
            return None;
        }
        if !self.regs.contains_key(imsi) {
            return self.send_peer(now, imsi, msg, owner);
        }
        let r = self.regs.get(imsi)?;
        let (peer, port, tcp, sec) = (r.peer, r.port, r.tcp || self.tcp_only, r.sec);
        let mut conn = None;
        if tcp {
            conn = self.net.find_conn(port, peer, sec);
            if conn.is_none() {
                conn = self.net.connect(now, port, peer, sec);
            }
        }
        // an ACK is sent once, so not on a connection that may yet fail
        if msg.method() == "ACK" {
            conn = conn.filter(|c| self.net.alive(*c));
        }
        let branch = format!("z9hG4bK{}", token(12));
        let proto = if conn.is_some() { "TCP" } else { "UDP" };
        // phones answer to our server port
        let ours = if sec.is_some() { PS } else { SIP };
        msg.headers.insert(0, ("Via".into(), format!("SIP/2.0/{proto} [{}]:{ours};branch={branch}", self.addr)));
        let data = msg.build();
        let ack = msg.method() == "ACK";
        self.trace("to", peer.0, &data);
        match conn {
            Some(c) => {
                self.net.send_tcp(c, &data);
                self.net.poll(now);
            }
            None => self.net.send_udp(port, peer, sec, &data),
        }
        if !ack {
            self.client.insert(branch.clone(), ClientTx {
                msg,
                data,
                imsi: imsi.into(),
                peer,
                port,
                sec,
                conn,
                owner,
                provisional: false,
                done: false,
                cancel: false,
                next: now + T1,
                interval: T1,
                deadline: now + TIMEOUT,
                remote: None,
            });
        }
        Some(branch)
    }

    /// Sends a CANCEL, which belongs to the INVITE's branch and connection.
    fn send_as(&mut self, now: Time, imsi: &str, msg: Msg, branch: &str, conn: Option<ConnId>) {
        let Some(t) = self.client.get(branch) else { return };
        if let Some(peer) = t.remote.clone() {
            return self.cancel_peer(now, &peer, imsi, msg, branch);
        }
        let (peer, port, sec, data) = (t.peer, t.port, t.sec, msg.build());
        self.trace("to", peer.0, &data);
        match conn {
            Some(c) => {
                self.net.send_tcp(c, &data);
                self.net.poll(now);
            }
            None => self.net.send_udp(port, peer, sec, &data),
        }
        self.client.insert(format!("{branch} CANCEL"), ClientTx {
            msg, data, imsi: imsi.into(), peer, port, sec, conn, owner: Owner::Nobody, provisional: false, done: false,
            cancel: false, next: now + T1, interval: T1, deadline: now + TIMEOUT, remote: None,
        });
    }

    /// A TCP connection is gone. What was waiting on it goes over UDP instead.
    fn closed(&mut self, now: Time, c: ConnId) {
        let mut again = vec![];
        for t in self.client.values_mut().filter(|t| t.conn == Some(c) && !t.done && !t.provisional) {
            t.conn = None;
            if let Some(v) = t.msg.headers.first_mut() {
                v.1 = v.1.replacen("/TCP ", "/UDP ", 1);
            }
            t.data = t.msg.build();
            (t.next, t.interval) = (now + T1, T1);
            again.push((t.port, t.peer, t.sec, t.data.clone()));
        }
        for (port, peer, sec, data) in again {
            self.net.send_udp(port, peer, sec, &data);
        }
    }

    fn response(&mut self, now: Time, flow: Flow, m: Msg) {
        let Some(mut b) = branch(&m).map(String::from) else { return };
        if m.method() == "CANCEL" {
            b += " CANCEL";
        }
        let Some(t) = self.client.get(&b) else { return };
        if t.remote.is_some() || t.peer.0 != flow.peer.0 || t.sec != flow.sec || m.method() != t.msg.method() {
            return;
        }
        self.client_answer(now, &b, m);
    }

    /// An answer to a request of ours, from a phone or another server.
    fn client_answer(&mut self, now: Time, b: &str, m: Msg) {
        let b = b.to_string();
        let Some(t) = self.client.get_mut(&b) else { return };
        let (code, invite) = (m.code(), t.msg.method() == "INVITE");
        let repeated = t.done;
        if code < 200 {
            if repeated {
                return;
            }
            t.provisional = true;
            if invite && !t.cancel {
                t.deadline = now + RINGING;
                // the caller waits for as long as we do
                if let Owner::Phone(key) = &t.owner {
                    if let Some(s) = self.server.get_mut(key) {
                        s.deadline = now + RINGING + 3 * TIMEOUT;
                    }
                }
            } else if invite && t.deadline > now + TIMEOUT {
                t.deadline = now + TIMEOUT;
            }
            if t.cancel && !self.client.contains_key(&format!("{b} CANCEL")) {
                self.cancel_client(now, &b);
            }
        } else {
            t.done = true;
            t.deadline = now + TIMEOUT;
            if invite && code >= 300 && t.remote.is_none() {
                // hop by hop: ours to acknowledge, in the same transaction
                let mut ack = Msg::request("ACK", t.msg.uri());
                for h in ["Via", "From", "Call-ID", "Max-Forwards"] {
                    if let Some(v) = t.msg.get(h) {
                        ack.add(h, v);
                    }
                }
                ack.add("To", m.get("To").unwrap_or(""));
                ack.add("CSeq", format!("{} ACK", t.msg.cseq().map_or(1, |c| c.0)));
                let (port, peer, sec, conn) = (t.port, t.peer, t.sec, t.conn);
                match conn {
                    Some(c) => self.net.send_tcp(c, &ack.build()),
                    None => self.net.send_udp(port, peer, sec, &ack.build()),
                }
                self.net.poll(now);
            }
            // a repeated 2xx to INVITE means that the ACK was lost, so it's passed on
            if repeated && !(invite && code < 300) {
                return;
            }
        }
        let owner = self.client[&b].owner.clone();
        self.owner_response(now, owner, m);
    }

    /// The answer to a request, or a 408 that stands for no answer.
    fn owner_response(&mut self, now: Time, owner: Owner, m: Msg) {
        match owner {
            Owner::Nobody => {}
            Owner::Sms(id) => self.sms_response(now, id, m.code()),
            Owner::Phone(key) => self.call_response(now, &key, m),
            Owner::Update(call, side) => self.update_response(call, side, m),
            Owner::Conf(conf, call) => self.conf_response(now, conf, call, m),
        }
    }

    // ---- time ----

    pub fn poll(&mut self, now: Time) {
        self.net.poll(now);
        // unanswered requests
        let mut again = vec![];
        let mut expired = vec![];
        for (b, t) in &mut self.client {
            if now >= t.deadline {
                expired.push(b.clone());
            } else if !t.done && t.conn.is_none() && t.remote.is_none() && now >= t.next {
                let invite = t.msg.method() == "INVITE";
                if invite && t.provisional {
                    continue;
                }
                t.interval *= 2;
                if !invite {
                    t.interval = t.interval.min(T2);
                }
                t.next = now + t.interval;
                again.push((t.port, t.peer, t.sec, t.data.clone()));
            }
        }
        for (port, peer, sec, data) in again {
            self.net.send_udp(port, peer, sec, &data);
        }
        for b in expired {
            let t = &self.client[&b];
            if t.msg.method() == "INVITE" && t.provisional && !t.cancel && !t.done {
                // it rang for too long. Its answer to this decides: it may have just been picked up.
                self.cancel_client(now, &b);
                continue;
            }
            let t = self.client.remove(&b).unwrap();
            if !t.done {
                let m = Msg::response(&t.msg, 408, "Request Timeout");
                self.owner_response(now, t.owner, m);
            }
        }
        // unacknowledged answers
        let mut again = vec![];
        self.server.retain(|_, t| now < t.deadline);
        for t in self.server.values_mut() {
            if t.next.is_some_and(|n| now >= n) {
                t.interval = (t.interval * 2).min(T2);
                t.next = Some(now + t.interval);
                if let Some((_, d)) = &t.last {
                    again.push((t.flow, t.req.values("Via")[0].to_string(), d.clone()));
                }
            }
        }
        for (flow, via, data) in again {
            self.transmit_reply(now, flow, &via, &data);
        }
        self.expire_registrations(now);
        self.expire_remote(now);
        self.poll_calls(now);
        self.poll_confs(now);
        self.poll_sms(now);
        self.write_capture();
        let due: Vec<SetId> = self.stale.iter().filter(|s| now >= s.0).map(|s| s.1).collect();
        self.stale.retain(|s| now < s.0);
        for id in due {
            self.net.remove_set(id);
        }
    }
}
