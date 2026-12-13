//! Calls. SIP passes end to end between two phones; we route it, vouch for who's calling, and
//! relay the sound.

use super::{Ims, Owner};
use crate::base::crypto::random;
use crate::epdg::ike::{prefix_of, Time};
use crate::log;
use crate::ims::net::{PS, RTP, SIP};
use crate::open5gs::{Flow, Qos};
use crate::ims::sip::{self, Msg};
use crate::sim::store::{is_emergency, AuthSource};
use std::net::Ipv6Addr;

pub(super) mod conf;

const MAX_CALLS: usize = 100;
const MAX_STREAMS: usize = 4;
/// How long a call survives one side's tunnel being down.
const LOST: Time = 30_000;
const FORGOTTEN: Time = 3 * 3600 * 1000;

/// One side of a call: 0 is the caller.
#[derive(Default)]
struct Side {
    imsi: String,
    /// From or To, with its tag, and Contact: enough to hang up on its behalf.
    id: String,
    contact: String,
    cseq: u32,
    lost: Option<Time>,
    /// The server it's registered with, if not this one.
    peer: Option<String>,
}

/// What one side says about an m= line: where it wants RTP and RTCP.
struct Media {
    video: bool,
    rtp: Option<(Ipv6Addr, u16)>,
    rtcp: Option<(Ipv6Addr, u16)>,
}

/// The last session description that a side proposed. It counts once the other side agrees.
struct Offer {
    /// The transaction it was in.
    method: String,
    cseq: u32,
    /// In an answer to a request that had none.
    in_response: bool,
    /// None once agreed.
    media: Option<Vec<Media>>,
}

impl Offer {
    fn is(&self, method: &str, cseq: u32, in_response: bool) -> bool {
        self.method == method && self.cseq == cseq && self.in_response == in_response
    }
}

/// One m= line, as agreed.
#[derive(Default, Clone)]
struct Stream {
    video: bool,
    /// The relay port each side sends to. RTCP uses the next one.
    port: [u16; 2],
    /// Where each side wants RTP and RTCP.
    rtp: [Option<(Ipv6Addr, u16)>; 2],
    rtcp: [Option<(Ipv6Addr, u16)>; 2],
    /// What each side sent, for the log.
    sent: [Sent; 2],
}

/// Counts of what a phone sent on one stream.
#[derive(Default, Clone)]
struct Sent {
    rtp: u64,
    bytes: u64,
    /// H.264 keyframe starts (an SPS, or the first piece of an IDR slice).
    keys: u64,
    rtcp: u64,
    /// RTCP sender reports, and keyframe requests (PLI, FIR).
    reports: u64,
    asks: u64,
}

impl Sent {
    fn count(&mut self, rtcp: bool, d: &[u8]) {
        if rtcp {
            self.rtcp += 1;
            let mut i = 0;
            while i + 4 <= d.len() && d[i] >> 6 == 2 {
                match (d[i + 1], d[i] & 31) {
                    (200, _) => self.reports += 1,
                    (206, 1 | 4) => self.asks += 1,
                    _ => {}
                }
                i += 4 + u16::from_be_bytes([d[i + 2], d[i + 3]]) as usize * 4;
            }
            return;
        }
        self.rtp += 1;
        self.bytes += d.len() as u64;
        if d.len() < 13 {
            return;
        }
        let mut at = 12 + (d[0] & 15) as usize * 4;
        if d[0] & 0x10 != 0 && d.len() >= at + 4 {
            at += 4 + u16::from_be_bytes([d[at + 2], d[at + 3]]) as usize * 4;
        }
        let key = match d.get(at..).unwrap_or(&[]) {
            [b, ..] if b & 0x1f == 7 => true,
            [b, rest @ ..] if b & 0x1f == 24 => rest.get(2).is_some_and(|n| n & 0x1f == 7 || n & 0x1f == 5),
            [b, h, ..] if b & 0x1f == 28 => h & 0x80 != 0 && h & 0x1f == 5,
            _ => false,
        };
        self.keys += key as u64;
    }

    fn describe(&self, video: bool) -> String {
        if self.rtp == 0 && self.rtcp == 0 {
            return "nothing".into();
        }
        let keys = if video { format!(", {} keyframes", self.keys) } else { String::new() };
        let asks = if video { format!(", {} keyframe requests", self.asks) } else { String::new() };
        format!("{} packets ({} KB){keys}; RTCP {} ({} sender reports{asks})", self.rtp, self.bytes / 1024, self.rtcp, self.reports)
    }
}

pub struct Call {
    sides: [Side; 2],
    streams: Vec<Stream>,
    /// By side.
    offers: [Option<Offer>; 2],
    /// What was agreed before a change that isn't final yet, and the transaction it's in.
    before: Option<(String, u32, Vec<Stream>)>,
    answered: bool,
    /// When it was answered, for how long it lasted.
    answered_at: Option<Time>,
    seen: Time,
    /// The session description each side was last given (as we passed it on).
    sent: [Option<String>; 2],
    /// Requests we sent in each side's name (our UPDATEs): its later CSeqs move up by as many,
    /// and the versions in its o= lines.
    shift: [u32; 2],
    /// Each side's last re-INVITE: its CSeq, and as we passed it on. Its ACK goes on with the
    /// same number, whatever we sent in its name since.
    invites: [Option<(u32, u32)>; 2],
    /// Whether the sound was checked once the call was answered.
    checked: bool,
    /// Taken over by this conference: its far end's sound goes to the mixer, its SIP to us.
    conf: Option<String>,
}

impl Call {
    /// The phone at the other end from this one.
    pub(super) fn other(&self, imsi: &str) -> Option<String> {
        self.sides.iter().find(|s| s.imsi != imsi).map(|s| s.imsi.clone())
    }

    fn agree(&mut self, side: usize, media: Vec<Media>) {
        for (s, m) in self.streams.iter_mut().zip(media) {
            (s.video, s.rtp[side], s.rtcp[side]) = (m.video, m.rtp, m.rtcp);
        }
    }

    /// Follows which session descriptions the two sides agree on (RFC 3264). `m` is from side
    /// `from`, with `media` if it has a session description. `asked`: it answers a request that
    /// had one. Returns whether what's agreed has changed.
    fn negotiate(&mut self, from: usize, m: &Msg, media: Option<Vec<Media>>, asked: bool) -> bool {
        let other = 1 - from;
        let Some((cseq, method)) = m.cseq() else { return false };
        let code = m.code();
        if code == 0 {
            let Some(media) = media else { return false };
            let pending = |o: &Offer| o.media.is_some() && o.in_response;
            if method != "ACK" && !(method == "PRACK" && self.offers[other].as_ref().is_some_and(pending)) {
                self.offers[from] = Some(Offer { method: method.into(), cseq, in_response: false, media: Some(media) });
                return false;
            }
            let Some(offer) = self.offers[other].as_mut().filter(|o| o.in_response).and_then(|o| o.media.take()) else { return false };
            self.before = None;
            self.agree(other, offer);
            self.agree(from, media);
            return true;
        }
        let ours = self.before.as_ref().is_some_and(|b| b.0 == method && b.1 == cseq);
        if code >= 300 {
            // refused: everything stays as it was
            for (side, in_response) in [(other, false), (from, true)] {
                self.offers[side].take_if(|o| o.is(method, cseq, in_response));
            }
            let Some((_, _, old)) = self.before.take_if(|_| ours) else { return false };
            for (s, o) in self.streams.iter_mut().zip(old) {
                *s = o;
            }
            return true;
        }
        if !asked {
            let Some(media) = media else { return false };
            if !self.offers[from].as_ref().is_some_and(|o| o.is(method, cseq, true) && o.media.is_none()) {
                self.offers[from] = Some(Offer { method: method.into(), cseq, in_response: true, media: Some(media) });
            }
            return false;
        }
        // an answer; not if it's about an offer that has since been replaced
        let Some(offer) = self.offers[other].as_mut().filter(|o| o.is(method, cseq, false)) else { return false };
        if media.is_none() && (code < 200 || offer.media.is_none()) {
            if code >= 200 && ours {
                self.before = None;
            }
            return false;
        }
        let offer = offer.media.take();
        if code >= 200 || (offer.is_some() && !ours) {
            self.before = (code < 200 && self.answered).then(|| (method.into(), cseq, self.streams.clone()));
        }
        if let Some(o) = offer {
            self.agree(other, o);
        }
        if let Some(a) = media {
            self.agree(from, a);
        }
        true
    }
}

/// Where in a message's body its session description is.
fn find_sdp(m: &Msg) -> Option<std::ops::Range<usize>> {
    let sdp = |t: &str| t.trim().get(..15).is_some_and(|t| t.eq_ignore_ascii_case("application/sdp"));
    let kind = m.get("Content-Type")?;
    let b = &m.body[..];
    if sdp(kind) {
        return Some(0..b.len()).filter(|r| !r.is_empty());
    }
    let boundary = kind.get(..10).filter(|k| k.eq_ignore_ascii_case("multipart/")).and_then(|_| sip::param(kind, "boundary"))?;
    let delimiter = format!("\r\n--{boundary}");
    let find = |from: usize, what: &[u8]| Some(from + b.get(from..)?.windows(what.len()).position(|w| w == what)?);
    // the first delimiter may be at the very start
    let mut at = if b.starts_with(&delimiter.as_bytes()[2..]) { delimiter.len() - 2 } else { find(0, delimiter.as_bytes())? + delimiter.len() };
    loop {
        let end = find(at, delimiter.as_bytes())?;
        if let Some(body) = find(at, b"\r\n\r\n").map(|i| i + 4).filter(|i| *i < end) {
            let head = String::from_utf8_lossy(&b[at..body]);
            let is = |l: &str| l.split_once(':').is_some_and(|(n, v)| n.trim().eq_ignore_ascii_case("Content-Type") && sdp(v));
            if head.split("\r\n").any(is) {
                return Some(body..end);
            }
        }
        at = end + delimiter.len();
    }
}

/// Removes an option tag, such as sec-agree, from a header that lists them.
fn drop_tag(m: &mut Msg, header: &str, tag: &str) {
    let keep: Vec<String> = m.values(header).iter().filter(|v| !v.eq_ignore_ascii_case(tag)).map(|v| v.to_string()).collect();
    m.remove(header);
    if !keep.is_empty() {
        m.add(header, keep.join(", "));
    }
}

/// Moves a request's CSeq (and a PRACK's RAck) up by `by`: the requests we sent in its
/// sender's name took the numbers in between.
fn shift_cseq(m: &mut Msg, by: u32) {
    if by == 0 {
        return;
    }
    if let Some((n, method)) = m.cseq().map(|(n, x)| (n, x.to_string())) {
        m.set("CSeq", format!("{} {method}", n.wrapping_add(by)));
    }
    let rack: Option<Vec<String>> = m.get("RAck").map(|r| r.split_whitespace().map(String::from).collect());
    if let Some([rseq, n, method]) = rack.as_deref() {
        if let Ok(n) = n.parse::<u32>() {
            m.set("RAck", format!("{rseq} {} {method}", n.wrapping_add(by)));
        }
    }
}

/// Whether a session description leaves any stream's sound off. One way (sendonly, recvonly)
/// is a choice, such as hold, and stays as it is.
fn silent(sdp: &str) -> bool {
    let mut session = "sendrecv";
    let mut streams: Vec<(bool, &str)> = vec![];
    for l in sdp.lines().map(str::trim) {
        if let Some(rest) = l.strip_prefix("m=") {
            let live = rest.split(' ').nth(1).is_some_and(|p| p != "0");
            streams.push((live, session));
        } else if let Some(d) = l.strip_prefix("a=").filter(|d| matches!(*d, "sendrecv" | "sendonly" | "recvonly" | "inactive")) {
            match streams.last_mut() {
                Some(s) => s.1 = d,
                None => session = d,
            }
        }
    }
    streams.iter().any(|(live, d)| *live && *d == "inactive")
}

/// A new offer of the same media with the sound on: inactive becomes sendrecv (one way stays one
/// way), both ends' resources ready, and the next version.
fn sound_on(sdp: &str) -> String {
    let mut out = String::new();
    let mut said = false;
    for l in sdp.lines().map(|l| l.trim_end_matches('\r')) {
        if l.starts_with("m=") {
            said = false;
        }
        if let Some(o) = l.strip_prefix("o=") {
            let mut w: Vec<String> = o.split(' ').map(String::from).collect();
            if let Some(v) = w.get_mut(2) {
                *v = v.parse::<u64>().map_or(v.clone(), |n| n.saturating_add(1).to_string());
            }
            out += &format!("o={}\r\n", w.join(" "));
        } else if l == "a=inactive" {
            out += "a=sendrecv\r\n";
        } else if l.starts_with("a=curr:qos") {
            if !said {
                out += "a=curr:qos local sendrecv\r\na=curr:qos remote sendrecv\r\n";
                said = true;
            }
        } else if !l.starts_with("a=conf:qos") && !l.is_empty() {
            out += &format!("{l}\r\n");
        }
    }
    out
}

impl Ims {
    /// A request that starts a call.
    pub(super) fn invite(&mut self, now: Time, key: &str, imsi: &str, auth: &mut dyn AuthSource) {
        let req = self.server[key].req.clone();
        let number = sip::number(req.uri());
        if req.uri().to_ascii_lowercase().starts_with("urn:service:sos") || number.as_deref().is_some_and(is_emergency) {
            log!("ims: refused an emergency call: easyims can't make them");
            self.note(imsi, "emergency call refused", number.as_deref().unwrap_or(req.uri()), "");
            return self.reply(now, key, 403, "Emergency Calls Not Supported");
        }
        if Self::is_factory(req.uri()) {
            return self.create_conf(now, key, imsi);
        }
        let Some(number) = number else { return self.reply(now, key, 404, "Not A Number") };
        let Some(callee) = auth.imsi(&number) else {
            log!("ims: nobody has the number {number}");
            return self.reply(now, key, 404, "No Such Number");
        };
        let call_id = req.get("Call-ID").unwrap().to_string();
        if self.calls.contains_key(&call_id) {
            return self.reply(now, key, 482, "Loop Detected");
        }
        if callee == imsi {
            return self.reply(now, key, 486, "Busy Here");
        }
        if !self.reachable(&callee) {
            return self.reply(now, key, 480, "Not Registered");
        }
        // a call from another server is for a phone here: never passed on to a third
        if self.server[key].remote.is_some() && !self.regs.contains_key(&callee) {
            return self.reply(now, key, 480, "Not Registered Here");
        }
        if self.calls.len() >= MAX_CALLS {
            return self.reply(now, key, 503, "Too Many Calls");
        }
        self.reply(now, key, 100, "Trying");
        let side = |imsi: &str, peer: Option<String>| Side { imsi: imsi.into(), peer, ..Side::default() };
        let sides = [side(imsi, self.peer_of(imsi)), side(&callee, self.peer_of(&callee))];
        let first = req.cseq().map(|c| (c.0, c.0));
        self.calls.insert(call_id.clone(), Call { sides, streams: vec![], offers: [None, None], before: None, answered: false, answered_at: None, seen: now, sent: [None, None], shift: [0, 0], invites: [first, None], checked: false, conf: None });
        let contact = self.regs.get(&callee).map(|r| r.contact.clone());
        let hop = |i: &str| self.regs.get(i).map(|r| format!("<sip:[{}]:{}{};lr>", self.addr, if r.sec.is_some() { PS } else { SIP }, self.transport_param()));
        let (ours, theirs) = (hop(imsi), hop(&callee));
        let Some(mut m) = self.pass_on(now, &call_id, 0, req, false) else {
            self.drop_call(now, &call_id, "can't agree on media");
            return self.reply(now, key, 488, "Not Acceptable Here");
        };
        // to another server, the number stays: it finds the phone itself
        if let (sip::Start::Request { uri, .. }, Some(c)) = (&mut m.start, contact) {
            *uri = c;
        }
        if let Some(o) = ours.clone().filter(|o| Some(o) != theirs.as_ref()) {
            m.push_front("Record-Route", o);
        }
        if let Some(t) = theirs {
            m.push_front("Record-Route", t);
        }
        if !m.get("P-Called-Party-ID").is_some() {
            m.add("P-Called-Party-ID", format!("<sip:{number}@{}>", self.domain));
        }
        log!("ims: {} calls {number}", self.number_of(imsi).unwrap_or_default());
        let caller = self.number_of(imsi).unwrap_or_default();
        if self.regs.contains_key(imsi) {
            self.note(imsi, "call", &number, "outgoing");
        }
        if self.regs.contains_key(&callee) {
            self.note(&callee, "call", &caller, "incoming");
        }
        let b = self.send(now, &callee, m, Owner::Phone(key.into()));
        self.server.get_mut(key).unwrap().forwarded = b;
    }

    /// A request within a call. `key` is None for ACK.
    pub(super) fn in_call(&mut self, now: Time, key: Option<&str>, imsi: &str, req: Msg) {
        if self.conf_request(now, key, imsi, &req) {
            return;
        }
        let call_id = req.get("Call-ID").unwrap().to_string();
        let from = self.calls.get(&call_id).and_then(|c| c.sides.iter().position(|s| s.imsi == imsi));
        let Some(from) = from else {
            if let Some(k) = key {
                self.reply(now, k, 481, "Call Does Not Exist");
            }
            return;
        };
        let to = self.calls[&call_id].sides[1 - from].imsi.clone();
        let mut req = req;
        let c = self.calls.get_mut(&call_id).unwrap();
        let mut by = c.shift[from];
        match (req.method(), req.cseq().map(|x| x.0)) {
            ("INVITE", Some(n)) => c.invites[from] = Some((n, n.wrapping_add(by))),
            ("ACK", Some(n)) => {
                if let Some((sent, passed)) = c.invites[from].filter(|i| i.0 == n) {
                    by = passed.wrapping_sub(sent);
                }
            }
            _ => {}
        }
        shift_cseq(&mut req, by);
        if !self.reachable(&to) {
            if let Some(k) = key {
                self.reply(now, k, 480, "Not Registered");
            }
            if req.method() == "BYE" {
                self.drop_call(now, &call_id, "hung up");
            }
            return;
        }
        let Some(m) = self.pass_on(now, &call_id, from, req, false) else {
            if let Some(k) = key {
                self.reply(now, k, 488, "Not Acceptable Here");
            }
            return;
        };
        let ack = m.method() == "ACK";
        let b = self.send(now, &to, m, key.map_or(Owner::Nobody, |k| Owner::Phone(k.into())));
        if let Some(tx) = key.and_then(|k| self.server.get_mut(k)) {
            tx.forwarded = b;
        }
        if ack {
            self.switch_sound_on(now, &call_id);
        }
    }

    /// Once a call is answered (its ACK passed on), if the sound agreed is still off only because
    /// of preconditions, switches it on with an UPDATE to each side.
    ///
    /// iPhones offer a=inactive until their resources are ready, and a callee on LTE says "not
    /// ready" in all its answers. Then nothing obliges either phone to offer sendrecv (TS 24.229
    /// 6.1.2, 6.1.3; RFC 3312 sections 6 and 7): the callee rings once it's ready, the call is
    /// answered, and there's no sound. So we do it: each side gets an UPDATE in the other's name,
    /// with what it was last given, sendrecv, and both ends' resources ready.
    fn switch_sound_on(&mut self, now: Time, call_id: &str) {
        let Some(c) = self.calls.get_mut(call_id).filter(|c| c.answered && !c.checked) else { return };
        c.checked = true;
        let [Some(a), Some(b)] = &c.sent else { return };
        if !(a.contains("a=curr:qos") || b.contains("a=curr:qos")) || !(silent(a) || silent(b)) {
            return;
        }
        // phones on other servers: those servers pass on what they send
        if c.sides.iter().any(|s| s.peer.is_some()) {
            return;
        }
        log!("ims: the call was answered without sound: switching it on");
        for k in 0..2 {
            let j = 1 - k;
            let c = self.calls.get_mut(call_id).unwrap();
            let Some(body) = c.sent[k].as_deref().map(sound_on) else { continue };
            c.sides[j].cseq = c.sides[j].cseq.wrapping_add(1);
            c.shift[j] = c.shift[j].wrapping_add(1);
            let (to, me) = (&c.sides[k], &c.sides[j]);
            let mut m = Msg::request("UPDATE", &to.contact);
            m.add("Max-Forwards", "70").add("From", me.id.clone()).add("To", to.id.clone()).add("Call-ID", call_id);
            m.add("CSeq", format!("{} UPDATE", me.cseq)).add("Contact", format!("<{}>", me.contact));
            m.add("Content-Type", "application/sdp");
            m.body = body.clone().into_bytes();
            c.sent[k] = Some(body);
            let imsi = to.imsi.clone();
            self.send(now, &imsi, m, Owner::Update(call_id.into(), k));
        }
    }

    /// A phone's answer to our UPDATE. Not passed on: the other side has its own.
    pub(super) fn update_response(&mut self, call_id: String, side: usize, m: Msg) {
        let code = m.code();
        let who = self.calls.get(&call_id).map(|c| c.sides[side].imsi.clone()).unwrap_or_default();
        let number = self.number_of(&who).unwrap_or(who);
        if code >= 300 {
            log!("ims: {number} refused our UPDATE ({code}); the call goes on");
            return;
        }
        if code < 200 {
            return;
        }
        // where it wants its sound now
        if let Some(r) = find_sdp(&m) {
            if let Some((_, media)) = self.sdp(&call_id, side, &m.body[r]) {
                if let Some(c) = self.calls.get_mut(&call_id) {
                    c.agree(side, media);
                }
                self.reserve(&call_id);
            }
        }
        log!("ims: sound switched on for {number}");
    }

    pub(super) fn cancel(&mut self, now: Time, key: &str, invite_key: &str) {
        let Some(b) = self.server.get(invite_key).map(|t| t.forwarded.clone()) else {
            return self.reply(now, key, 481, "Nothing To Cancel");
        };
        self.reply(now, key, 200, "OK");
        if let Some(b) = b {
            self.cancel_client(now, &b);
        }
    }

    /// Cancels an INVITE we sent, now or as soon as the phone has reacted to it.
    pub(super) fn cancel_client(&mut self, now: Time, branch: &str) {
        let Some(t) = self.client.get_mut(branch) else { return };
        if t.done {
            return;
        }
        t.cancel = true;
        if !t.provisional {
            return;
        }
        t.deadline = now + super::TIMEOUT;
        let mut c = Msg::request("CANCEL", t.msg.uri());
        for h in ["Via", "Max-Forwards", "From", "To", "Call-ID"] {
            c.add(h, t.msg.get(h).unwrap_or("70"));
        }
        c.add("CSeq", format!("{} CANCEL", t.msg.cseq().map_or(1, |c| c.0)));
        let (imsi, conn) = (t.imsi.clone(), t.conn);
        self.send_as(now, &imsi, c, branch, conn);
    }

    /// Prepares a message from one side for the other: hides what's between a phone and us, says
    /// who sent it, and points the media at the relay. `asked` is for `negotiate`.
    fn pass_on(&mut self, now: Time, call_id: &str, from: usize, mut m: Msg, asked: bool) -> Option<Msg> {
        for h in ["Route", "Security-Client", "Security-Verify", "Authorization", "Proxy-Authorization",
                  "P-Access-Network-Info", "P-Asserted-Identity", "P-Preferred-Identity", "P-Asserted-Service",
                  "P-Called-Party-ID", "P-Charging-Vector", "P-Visited-Network-ID", "Path", "Service-Route"] {
            m.remove(h);
        }
        for h in ["Require", "Proxy-Require"] {
            drop_tag(&mut m, h, "sec-agree");
        }
        if let Some(s) = m.get("P-Preferred-Service").map(String::from) {
            m.remove("P-Preferred-Service");
            m.add("P-Asserted-Service", s);
        }
        let request = matches!(m.start, sip::Start::Request { .. });
        if request {
            let hops: u32 = m.get("Max-Forwards").and_then(|h| h.parse().ok()).unwrap_or(70);
            if hops == 0 {
                return None;
            }
            m.set("Max-Forwards", (hops - 1).to_string());
        }
        let call = self.calls.get_mut(call_id)?;
        call.seen = now;
        let imsi = call.sides[from].imsi.clone();
        // remember enough to hang up for this phone if it disappears
        if request {
            let (local, peer) = (m.get("From").unwrap_or("").to_string(), m.get("To").unwrap_or("").to_string());
            let s = &mut call.sides[from];
            s.id = local;
            s.cseq = s.cseq.max(m.cseq().map_or(0, |c| c.0));
            if m.tag("To").is_some() {
                call.sides[1 - from].id = peer;
            }
        } else if m.tag("To").is_some() {
            call.sides[from].id = m.get("To").unwrap_or("").into();
        }
        if let Some(c) = m.values("Contact").first() {
            call.sides[from].contact = sip::uri_of(c).into();
        }
        if !m.get("Privacy").is_some_and(|p| p.to_ascii_lowercase().split([';', ',', ' ']).any(|p| p == "id")) {
            let n = self.number_of(&imsi);
            if let Some(n) = n {
                m.add("P-Asserted-Identity", format!("<sip:{n}@{}>, <tel:{n}>", self.domain));
            }
        }
        let mut media = None;
        if let Some(r) = find_sdp(&m) {
            let (text, streams) = self.sdp(call_id, from, &m.body[r.clone()])?;
            self.calls.get_mut(call_id)?.sent[1 - from] = Some(String::from_utf8_lossy(&text).into());
            m.body.splice(r, text);
            media = Some(streams);
        }
        if self.calls.get_mut(call_id)?.negotiate(from, &m, media, asked) {
            self.reserve(call_id);
        }
        Some(m)
    }

    /// A phone's answer to a request we passed on.
    pub(super) fn call_response(&mut self, now: Time, key: &str, m: Msg) {
        let Some(tx) = self.server.get(key) else { return };
        let code = m.code();
        if code == 100 {
            return;
        }
        let (method, call_id) = (tx.req.method().to_string(), tx.req.get("Call-ID").unwrap().to_string());
        let asked = find_sdp(&tx.req).is_some();
        let caller = match &tx.remote {
            Some((_, imsi)) => Some(imsi.clone()),
            None => self.sender(&tx.flow),
        };
        let from = match self.calls.get(&call_id) {
            Some(c) => c.sides.iter().position(|s| Some(&s.imsi) != caller.as_ref()).unwrap_or(1),
            None => return self.reply(now, key, 481, "Call Does Not Exist"),
        };
        let vias: Vec<String> = m.values("Via").iter().skip(1).map(|v| v.to_string()).collect();
        let theirs = tx.req.get("CSeq").map(String::from);
        let Some(mut m) = self.pass_on(now, &call_id, from, m, asked) else {
            return self.reply(now, key, 500, "Bad Answer");
        };
        m.set_values("Via", &vias);
        // as the phone numbered it, before any shift
        if let Some(c) = theirs {
            m.set("CSeq", c);
        }
        self.answer(now, key, m);
        let Some(call) = self.calls.get_mut(&call_id) else { return };
        match &method[..] {
            "INVITE" if code >= 300 && !call.answered => {
                log!("ims: call ended: {code}");
                let why = match code {
                    486 | 600 => "busy".to_string(),
                    487 => "cancelled".to_string(),
                    480 | 408 => "not answered".to_string(),
                    603 => "declined".to_string(),
                    c => format!("failed ({c})"),
                };
                self.drop_call(now, &call_id, &why);
            }
            "INVITE" if (200..300).contains(&code) && !call.answered => {
                log!("ims: call answered");
                (call.answered, call.answered_at) = (true, Some(now));
                let sides: Vec<String> = call.sides.iter().map(|s| s.imsi.clone()).collect();
                for (i, imsi) in sides.iter().enumerate() {
                    if self.regs.contains_key(imsi) {
                        let other = self.number_of(&sides[1 - i]).unwrap_or_default();
                        self.note(imsi, "call answered", &other, "");
                    }
                }
            }
            "BYE" if code >= 200 => {
                log!("ims: call ended");
                self.drop_call(now, &call_id, "hung up");
            }
            _ => {}
        }
    }

    /// A call is over: the log says why, and how long it lasted.
    fn drop_call(&mut self, now: Time, id: &str, why: &str) -> Option<Call> {
        let c = self.calls.remove(id);
        if self.lte && c.is_some() {
            self.qos.push_back(Qos::End { call: id.into() });
        }
        if let Some(c) = &c {
            let detail = match c.answered_at {
                Some(t) => format!("{why}, {} s", (now.saturating_sub(t) + 500) / 1000),
                None => why.to_string(),
            };
            for (i, side) in c.sides.iter().enumerate() {
                if side.peer.is_none() {
                    let other = self.number_of(&c.sides[1 - i].imsi).unwrap_or_default();
                    self.note(&side.imsi, "call ended", &other, &detail);
                }
            }
            // what each phone sent: enough to tell a silent phone from one we didn't pass on
            let name = |i: usize| self.number_of(&c.sides[i].imsi).unwrap_or_default();
            for s in c.streams.iter().filter(|s| s.port[0] != 0 || s.port[1] != 0) {
                let kind = if s.video { "video" } else { "sound" };
                for side in 0..2 {
                    if c.sides[side].peer.is_none() {
                        log!("ims: {kind} {} -> {}: {}", name(side), name(1 - side), s.sent[side].describe(s.video));
                    }
                }
            }
        }
        c
    }

    /// Once both sides have said where they want sound, asks for capacity for it.
    fn reserve(&mut self, id: &str) {
        let Some(c) = self.calls.get(id).filter(|_| self.lte) else { return };
        for side in 0..2 {
            let mut flows = vec![];
            let mut ue = None;
            for s in c.streams.iter().filter(|s| !s.video || self.video_bearer) {
                let (Some(rtp), Some(rtcp), Some(_)) = (s.rtp[side], s.rtcp[side], s.rtp[1 - side]) else { continue };
                ue = Some(rtp.0);
                flows.push(Flow { video: s.video, rtp: (rtp.1, s.port[side]), rtcp: (rtcp.1, s.port[side] + 1) });
            }
            if let Some(ue) = ue {
                self.qos.push_back(Qos::Set { call: id.into(), side, ue, flows });
            }
        }
    }

    /// Registered, and its tunnel is up; or registered with another server that we can reach.
    pub(super) fn reachable(&self, imsi: &str) -> bool {
        match self.regs.get(imsi) {
            Some(r) => self.lte || self.tunnels.contains_key(&prefix_of(&r.peer.0)),
            None => self.peer_of(imsi).is_some(),
        }
    }

    /// Ends calls whose other side is gone.
    pub(super) fn poll_calls(&mut self, now: Time) {
        let mut dead = vec![];
        let ids: Vec<String> = self.calls.keys().cloned().collect();
        for id in ids {
            let up = [0, 1].map(|i| self.reachable(&self.calls[&id].sides[i].imsi));
            let c = self.calls.get_mut(&id).unwrap();
            // a conference's: it looks after them
            if c.conf.is_some() {
                continue;
            }
            for i in 0..2 {
                if up[i] {
                    c.sides[i].lost = None;
                } else {
                    c.sides[i].lost.get_or_insert(now);
                }
                if c.sides[i].lost.is_some_and(|t| now >= t + LOST) {
                    dead.push((id.clone(), Some(1 - i)));
                }
            }
            if now >= c.seen + FORGOTTEN {
                dead.push((id, None));
            }
        }
        for (id, tell) in dead {
            let why = if tell.is_some() { "a phone disappeared" } else { "forgotten" };
            let Some(c) = self.drop_call(now, &id, why) else { continue };
            let Some(i) = tell.filter(|_| c.answered) else { continue };
            log!("ims: call ended: a phone disappeared");
            let (gone, left) = (&c.sides[1 - i], &c.sides[i]);
            let mut m = Msg::request("BYE", &left.contact);
            m.add("Max-Forwards", "70").add("From", gone.id.clone()).add("To", left.id.clone()).add("Call-ID", id);
            m.add("CSeq", format!("{} BYE", gone.cseq.wrapping_add(1)));
            m.add("Reason", "SIP;cause=503;text=\"Connection lost\"");
            let imsi = left.imsi.clone();
            self.send(now, &imsi, m, Owner::Nobody);
        }
    }

    // ---- sound ----

    fn free_port(&self) -> Option<u16> {
        let n = (RTP.end - RTP.start) / 2;
        let start = u16::from_be_bytes(random()) % n;
        let confs = self.conf_ports();
        (0..n).map(|i| RTP.start + 2 * ((start + i) % n))
            .find(|p| self.calls.values().all(|c| c.streams.iter().all(|s| !s.port.contains(p))) && !confs.contains(p))
    }

    /// Rewrites a session description from one side so that the other sends to the relay.
    /// Also returns where that side wants its media.
    fn sdp(&mut self, call_id: &str, from: usize, body: &[u8]) -> Option<(Vec<u8>, Vec<Media>)> {
        let text = std::str::from_utf8(body).ok()?;
        let lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches('\r')).filter(|l| !l.is_empty()).collect();
        let count = lines.iter().filter(|l| l.starts_with("m=")).count();
        if count > MAX_STREAMS {
            return None;
        }
        while self.calls.get(call_id)?.streams.len() < count {
            let a = self.free_port()?;
            let c = self.calls.get_mut(call_id)?;
            c.streams.push(Stream { port: [a, 0], ..Stream::default() });
            let b = self.free_port()?;
            self.calls.get_mut(call_id)?.streams.last_mut()?.port[1] = b;
        }
        let me = self.addr;
        // a phone on another server sends its media over the link: no addresses from it
        let home = self.regs.get(&self.calls[call_id].sides[from].imsi).map(|r| prefix_of(&r.peer.0));
        if home.is_none() && self.calls[call_id].sides[from].peer.is_none() {
            return None;
        }
        // only the phone's own addresses: the relay isn't for sending things elsewhere
        let own = |a: &str| a.split('/').next()?.parse::<Ipv6Addr>().ok().filter(|a| Some(prefix_of(a)) == home);
        let address = |l: &&str| l.strip_prefix("c=IN IP6 ").map(own);
        let first = lines.iter().position(|l| l.starts_with("m=")).unwrap_or(lines.len());
        let session = lines[..first].iter().find_map(address).flatten();
        let call = self.calls.get(call_id)?;
        let mut media = vec![];
        let mut out = String::new();
        let mut i = None;
        for (n, l) in lines.iter().enumerate() {
            if let Some(rest) = l.strip_prefix("m=") {
                let k = i.map_or(0, |x: usize| x + 1);
                i = Some(k);
                let mut w: Vec<String> = rest.split(' ').map(String::from).collect();
                let port: u16 = w.get(1)?.split('/').next()?.parse().ok()?;
                let block: Vec<&str> = lines[n + 1..].iter().take_while(|l| !l.starts_with("m=")).copied().collect();
                let a = block.iter().find_map(address).unwrap_or(session).filter(|_| port != 0);
                // a=rtcp:port, or with an address: a=rtcp:port IN IP6 address
                let rtcp: Option<Vec<&str>> = block.iter().find_map(|l| Some(l.strip_prefix("a=rtcp:")?.split(' ').collect()));
                let rtcp_port = rtcp.as_ref().and_then(|r| r[0].parse().ok()).or(port.checked_add(1));
                let rtcp_addr = match rtcp.as_ref().and_then(|r| r.get(3)) {
                    Some(x) => own(x),
                    None => a,
                };
                media.push(Media { video: w[0] == "video", rtp: a.map(|a| (a, port)), rtcp: a.and(rtcp_addr).zip(rtcp_port) });
                if port != 0 {
                    w[1] = call.streams[k].port[1 - from].to_string();
                }
                out += &format!("m={}\r\n", w.join(" "));
            } else if l.starts_with("c=") {
                out += &format!("c=IN IP6 {me}\r\n");
            } else if l.starts_with("o=") {
                let w: Vec<&str> = l.split(' ').collect();
                // later than any we sent in its name
                let version = w.get(2)?.parse::<u64>().ok()?.saturating_add(call.shift[from] as u64);
                out += &format!("{} {} {version} IN IP6 {me}\r\n", w.first()?, w.get(1)?);
            } else if l.starts_with("a=rtcp:") {
                out += &format!("a=rtcp:{}\r\n", call.streams[i?].port[1 - from] + 1);
            } else if !l.starts_with("a=candidate:") {
                out += &format!("{l}\r\n");
            }
        }
        Some((out.into_bytes(), media))
    }

    /// Passes on a media packet.
    pub(super) fn media(&mut self, now: Time, from: (Ipv6Addr, u16), port: u16, data: &[u8]) {
        if self.conf_media(now, from, port, data) {
            return;
        }
        let base = port & !1;
        let mut started = None;
        for (id, c) in self.calls.iter_mut() {
            for (k, s) in c.streams.iter_mut().enumerate() {
                let Some(side) = s.port.iter().position(|p| *p == base) else { continue };
                // a call a conference took over: only its mixer takes sound, and nothing else is
                // relayed (its video, the host's old stream)
                if c.conf.is_some() {
                    return;
                }
                let phone = self.regs.get(&c.sides[side].imsi).map(|r| prefix_of(&r.peer.0));
                if phone != Some(prefix_of(&from.0)) {
                    return;
                }
                c.seen = now;
                if port == base && s.sent[side].rtp == 0 {
                    started = Some((c.sides[side].imsi.clone(), c.sides[1 - side].imsi.clone(), s.video));
                }
                s.sent[side].count(port != base, data);
                if let Some((from, to, video)) = started.take() {
                    let name = |imsi: &str| self.regs.get(imsi).map(|r| r.number.clone()).unwrap_or_default();
                    log!("ims: {} {} -> {} started", if video { "video" } else { "sound" }, name(&from), name(&to));
                }
                let s = &c.streams[k];
                if let Some(peer) = &c.sides[1 - side].peer {
                    let m = crate::cluster::media(crate::cluster::call_key(id), k as u8, port != base, data);
                    self.media_out.push_back((peer.clone(), m));
                    return;
                }
                let dst = if port == base { s.rtp[1 - side] } else { s.rtcp[1 - side] };
                let src = s.port[1 - side] + (port - base);
                if let Some(d) = dst {
                    self.net.send_udp(src, d, None, data);
                }
                return;
            }
        }
    }

    /// Media from another server, for a phone here.
    pub fn peer_media(&mut self, now: Time, peer: &str, d: &[u8]) {
        let Some((key, k, rtcp, data)) = crate::cluster::parse_media(d) else { return };
        for (id, c) in self.calls.iter_mut() {
            let Some(remote) = c.sides.iter().position(|s| s.peer.as_deref() == Some(peer)) else { continue };
            if crate::cluster::call_key(id) != key {
                continue;
            }
            let Some(s) = c.streams.get(k as usize) else { return };
            let local = 1 - remote;
            let dst = if rtcp { s.rtcp[local] } else { s.rtp[local] };
            let src = s.port[remote] + rtcp as u16;
            c.seen = now;
            if let Some(d) = dst {
                self.net.send_udp(src, d, None, data);
            }
            return;
        }
    }
}
