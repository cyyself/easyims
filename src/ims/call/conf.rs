//! Conferences: merging calls (TS 24.147, TS 24.605). A phone with calls on hold INVITEs the
//! conference factory; we answer as the conference's focus, and it REFERs its calls to us, each
//! naming one with Replaces. We're in the middle of every call already, so we take over the far
//! end of each: the other phone gets an UPDATE in the merging phone's name that points its sound
//! at our mixer, and the merging phone a BYE in the other's name, as if the other had joined with
//! Replaces and hung up on it. Phones in the conference need nothing special.
//!
//! The mixer decodes everyone's sound and sends each phone the others', in that phone's own
//! codec: AMR, AMR-WB, or EVS when easyims is built with it. Conferences have sound only: video
//! is refused (port 0), when joining and later (TS 24.147 allows video, but mixing pictures is
//! another matter).

use super::super::{token, Ims, Owner, T1, TIMEOUT};
use crate::epdg::ike::{prefix_of, Time};
use crate::ims::net::{PS, SIP};
use crate::ims::sip::{self, Msg};
use crate::log;
use crate::open5gs::{Flow, Qos};
use crate::phone::rtp::{Stream as Voice, FRAME};
use crate::phone::sdp::{Audio, Codec, Ours, Remote};
use std::net::Ipv6Addr;

const MAX_CONFS: usize = 20;
/// The host and five others.
const MAX_MEMBERS: usize = 6;
/// How long a member's tunnel may be down before it's let go.
const LOST: Time = 30_000;
/// A conference nobody has said or sent anything in for this long is over.
const IDLE: Time = 3 * 3600 * 1000;
const ALLOW: &str = "INVITE,ACK,CANCEL,BYE,UPDATE,REFER,NOTIFY,SUBSCRIBE,OPTIONS,INFO,PRACK";
/// A call that hasn't come into the conference by then (after glare, again and again) stays out.
const JOIN: Time = 60_000;
/// A conference event subscription lasts at most this long (s).
const MAX_EXPIRES: u64 = 3600;
const MAX_SUBS: usize = 8;

/// A dialog that we're one end of: enough to send requests in it.
#[derive(Clone)]
struct Dialog {
    imsi: String,
    call_id: String,
    /// Our From (with our tag), theirs, and where they take requests.
    local: String,
    remote: String,
    contact: String,
    cseq: u32,
}

impl Dialog {
    fn request(&mut self, method: &str) -> Msg {
        self.cseq = self.cseq.wrapping_add(1);
        let mut m = Msg::request(method, &self.contact);
        m.add("Max-Forwards", "70").add("From", self.local.clone()).add("To", self.remote.clone()).add("Call-ID", self.call_id.clone());
        m.add("CSeq", format!("{} {method}", self.cseq));
        m
    }
}

/// A dialog that a REFER's progress, or a subscription's NOTIFYs, go in: the conference's own;
/// one of their own, kept in Conf::dialogs by Call-ID; or a call of ours (in the name of the
/// side that isn't `to`).
#[derive(Clone, PartialEq)]
enum In {
    Conf,
    Own(String),
    Call { call: String, to: String },
}

struct Member {
    imsi: String,
    /// The call we took over; None for the host, whose dialog is the conference's.
    call: Option<String>,
    /// Ours: they send to it, we send from it. A taken-over call keeps its relay port, so an LTE
    /// phone's bearer still fits.
    port: u16,
    target: Option<(Ipv6Addr, u16)>,
    voice: Option<Voice>,
    /// We send them sound (they haven't put the conference on hold), and they send us theirs.
    send: bool,
    take_in: bool,
    /// The last session description we gave them, which our next offer starts from.
    last: String,
    /// Our offer had no answer yet in a 2xx to an offerless re-INVITE: it comes in the ACK.
    answer_in_ack: bool,
    /// They took our offer. Until then the REFER that brought them waits (where its NOTIFYs go,
    /// and its CSeq), our offer may need sending again (glare), and the join may run out.
    joined: bool,
    /// The host hung up its old call with them while they were joining: if they don't join,
    /// that call is over too.
    host_gone: bool,
    refer: Option<(In, u32)>,
    retry: Option<Time>,
    since: Time,
    lost: Option<Time>,
}

/// Makes room for a dialog: the oldest that no subscription goes in.
fn evict(c: &mut Conf) {
    let used = |d: &Dialog| c.subs.iter().any(|s| s.1 == In::Own(d.call_id.clone()));
    if let Some(i) = c.dialogs.iter().position(|d| !used(d)) {
        c.dialogs.remove(i);
    }
}

impl Member {
    /// Takes what they said about their sound, an offer or an answer, if it's sound we can mix
    /// at one of their own addresses (`home`, their /64).
    fn take(&mut self, r: &Remote, home: Option<[u8; 8]>) -> Option<Codec> {
        let codec = r.choose_among(Audio::ALL)?;
        let target = r.target().filter(|t| t.1 != 0 && Some(prefix_of(&t.0)) == home)?;
        if self.voice.as_ref().is_none_or(|v| v.codec != codec) {
            self.voice = Some(Voice::new(codec.clone()));
        }
        self.target = Some(target);
        self.send = matches!(r.direction.as_str(), "sendrecv" | "recvonly");
        self.take_in = matches!(r.direction.as_str(), "sendrecv" | "sendonly");
        Some(codec)
    }

    /// Our answer to their offer: their codec, our port, the direction that mirrors theirs.
    fn answer(&mut self, addr: Ipv6Addr, r: &Remote, codec: &Codec) -> String {
        let (user, session, version) = origin_of(&self.last).unwrap_or(("-".into(), 1, 0));
        let text = Ours {
            addr, port: self.port, session, version: version.saturating_add(1), chosen: Some(codec), audio: Audio::ALL,
            preconditions: r.preconditions.then_some(true), direction: mirror(&r.direction), video: None, lines: &r.lines,
        }.text();
        self.last = with_origin(&text, &user, session, version.saturating_add(1), addr);
        self.last.clone()
    }

    /// Our offer: the session as they have it from us, with sound both ways.
    fn offer(&mut self) -> String {
        self.last = reoffer(&self.last);
        self.last.clone()
    }
}

pub struct Conf {
    id: String,
    host: String,
    /// The host's dialog with us.
    dialog: Dialog,
    /// The server transaction of the host's INVITE: our 200 goes again until the ACK.
    invite: String,
    acked: bool,
    created: Time,
    seen: Time,
    /// The host first.
    members: Vec<Member>,
    /// When the next 20 ms are mixed.
    next: Time,
    /// Conference event subscribers (RFC 4575): who, where its NOTIFYs go, until when.
    subs: Vec<(String, In, Time)>,
    /// Other dialogs that REFERs' progress or NOTIFYs go in.
    dialogs: Vec<Dialog>,
    version: u32,
    /// The host offered no sound until its resources were ready: once it ACKs, an UPDATE.
    wake: bool,
}

/// Our direction for theirs.
fn mirror(theirs: &str) -> &'static str {
    match theirs {
        "sendonly" => "recvonly",
        "recvonly" => "sendonly",
        "inactive" => "inactive",
        _ => "sendrecv",
    }
}

/// An o= line's user, session ID and version.
fn origin_of(sdp: &str) -> Option<(String, u64, u64)> {
    let o = sdp.lines().find_map(|l| l.trim().strip_prefix("o="))?;
    let w: Vec<&str> = o.split(' ').collect();
    Some((w.first()?.to_string(), w.get(1)?.parse().ok()?, w.get(2)?.parse().ok()?))
}

/// A session description with this o= line.
fn with_origin(sdp: &str, user: &str, session: u64, version: u64, addr: Ipv6Addr) -> String {
    let o = format!("o={user} {session} {version} IN IP6 {addr}");
    sdp.split("\r\n").map(|l| if l.starts_with("o=") { o.as_str() } else { l }).collect::<Vec<_>>().join("\r\n")
}

/// A new offer of a session as it stands: the next version, the same codecs and payload types
/// (RFC 3264 8.3.2), sound both ways with both ends' resources ready, and anything but the first
/// sound stream refused (port 0).
fn reoffer(sdp: &str) -> String {
    let mut out = String::new();
    let mut seen_audio = false;
    let mut skip = false;
    let mut qos_said = false;
    for l in sdp.split('\n').map(|l| l.trim_end_matches('\r')).filter(|l| !l.is_empty()) {
        if let Some(rest) = l.strip_prefix("m=") {
            let mut w: Vec<&str> = rest.split(' ').collect();
            let keep = w[0] == "audio" && !seen_audio;
            seen_audio |= keep;
            skip = !keep;
            qos_said = false;
            if !keep && w.len() > 1 {
                w[1] = "0";
            }
            out += &format!("m={}\r\n", w.join(" "));
            continue;
        }
        if skip {
            continue;
        }
        if let Some(o) = l.strip_prefix("o=") {
            let mut w: Vec<String> = o.split(' ').map(String::from).collect();
            if let Some(v) = w.get_mut(2) {
                *v = v.parse::<u64>().map_or(v.clone(), |n| n.saturating_add(1).to_string());
            }
            out += &format!("o={}\r\n", w.join(" "));
        } else if matches!(l, "a=sendonly" | "a=recvonly" | "a=inactive") {
            out += "a=sendrecv\r\n";
        } else if l.starts_with("a=curr:qos") {
            if !qos_said {
                out += "a=curr:qos local sendrecv\r\na=curr:qos remote sendrecv\r\n";
                qos_said = true;
            }
        } else if !l.starts_with("a=conf:qos") {
            out += &format!("{l}\r\n");
        }
    }
    out
}

/// %-escapes undone, as in a Refer-To's headers.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into()
}

/// A header's tag.
fn tag_of(h: &str) -> Option<&str> {
    h.split(';').find_map(|p| p.trim().strip_prefix("tag="))
}

/// The conference's ID in a URI of ours: sip:conf-...@...
fn conf_id_in(uri: &str) -> Option<String> {
    let u = sip::uri_of(uri);
    let user = u.strip_prefix("sip:")?.split(['@', ';', '?']).next()?;
    user.starts_with("conf-").then(|| user.to_string())
}

impl Ims {
    /// The conference factory's URI (TS 24.147 5.3.1.3.2): phones are told none, and use
    /// sip:mmtel@conf-factory.<home domain>.
    pub(in crate::ims) fn is_factory(uri: &str) -> bool {
        let u = sip::uri_of(uri).to_ascii_lowercase();
        u.strip_prefix("sip:").and_then(|u| u.split_once('@')).is_some_and(|(_, host)| host.starts_with("conf-factory"))
    }

    /// The conference's URI as our Contact, for this phone: where its requests reach us.
    fn conf_contact(&self, imsi: &str, id: &str) -> String {
        let port = if self.regs.get(imsi).is_some_and(|r| r.sec.is_some()) { PS } else { SIP };
        format!("<sip:{id}@[{}]:{port}{}>;isfocus", self.addr, self.transport_param())
    }

    /// A phone's /64: where its sound may go.
    fn home(&self, imsi: &str) -> Option<[u8; 8]> {
        self.regs.get(imsi).map(|r| prefix_of(&r.peer.0))
    }

    /// A request in one of our calls, in the name of side `from` to the other: numbered as
    /// `from`'s next, and its later requests shifted past it (as our sound-on UPDATEs are).
    fn call_request(&mut self, call_id: &str, from: &str, method: &str) -> Option<(Msg, String)> {
        let c = self.calls.get_mut(call_id)?;
        let f = c.sides.iter().position(|s| s.imsi == from)?;
        c.sides[f].cseq = c.sides[f].cseq.wrapping_add(1);
        c.shift[f] = c.shift[f].wrapping_add(1);
        let (me, them) = (&c.sides[f], &c.sides[1 - f]);
        let mut m = Msg::request(method, &them.contact);
        m.add("Max-Forwards", "70").add("From", me.id.clone()).add("To", them.id.clone()).add("Call-ID", call_id);
        m.add("CSeq", format!("{} {method}", me.cseq));
        Some((m, them.imsi.clone()))
    }

    /// A request in a dialog that something of a conference's goes in.
    fn request_in(&mut self, id: &str, how: &In, method: &str) -> Option<(Msg, String)> {
        match how {
            In::Conf => {
                let c = self.confs.get_mut(id)?;
                Some((c.dialog.request(method), c.host.clone()))
            }
            In::Own(cid) => {
                let d = self.confs.get_mut(id)?.dialogs.iter_mut().find(|d| d.call_id == *cid)?;
                Some((d.request(method), d.imsi.clone()))
            }
            In::Call { call, to } => {
                let from = self.calls.get(call)?.sides.iter().find(|s| s.imsi != *to)?.imsi.clone();
                self.call_request(call, &from, method)
            }
        }
    }

    /// An INVITE to the conference factory: a new conference, with its host's sound in it.
    pub(in crate::ims) fn create_conf(&mut self, now: Time, key: &str, imsi: &str) {
        let req = self.server[key].req.clone();
        if !self.regs.contains_key(imsi) {
            return self.reply(now, key, 403, "Conferences Only Here");
        }
        if self.confs.len() >= MAX_CONFS {
            return self.reply(now, key, 503, "Too Many Conferences");
        }
        let ct = req.get("Content-Type").unwrap_or("").to_ascii_lowercase();
        let Some(remote) = Remote::parse(&req.body, &ct) else { return self.reply(now, key, 488, "Not Acceptable Here") };
        let Some(port) = self.free_port() else { return self.reply(now, key, 503, "No Ports") };
        let id = format!("conf-{}", token(10));
        let local = format!("{};tag={}", req.get("To").unwrap_or(""), token(8));
        let dialog = Dialog {
            imsi: imsi.into(), call_id: req.get("Call-ID").unwrap_or("").into(), local: local.clone(), remote: req.get("From").unwrap_or("").into(),
            contact: req.values("Contact").first().map_or(String::new(), |c| sip::uri_of(c).into()), cseq: 0,
        };
        let session = u64::from(u32::from_be_bytes(crate::base::crypto::random()));
        let mut host = Member {
            imsi: imsi.into(), call: None, port, target: None, voice: None, send: false, take_in: false,
            last: format!("v=0\r\no=- {session} 0 IN IP6 {}\r\n", self.addr), answer_in_ack: false, joined: true, host_gone: false, refer: None, retry: None, since: now, lost: None,
        };
        let Some(codec) = host.take(&remote, self.home(imsi)) else { return self.reply(now, key, 488, "Not Acceptable Here") };
        // a host that isn't ready says so (curr:qos local none); our end is
        let body = {
            let (user, session, version) = origin_of(&host.last).unwrap();
            let text = Ours {
                addr: self.addr, port, session, version: version + 1, chosen: Some(&codec), audio: Audio::ALL,
                preconditions: remote.preconditions.then_some(remote.ready), direction: mirror(&remote.direction), video: None, lines: &remote.lines,
            }.text();
            host.last = with_origin(&text, &user, session, version + 1, self.addr);
            host.last.clone()
        };
        let contact = self.conf_contact(imsi, &id);
        self.reply_with(now, key, 200, "OK", |r| {
            r.set("To", local);
            r.add("Contact", contact.clone()).add("Allow", ALLOW).add("Supported", "replaces").add("Content-Type", "application/sdp");
            r.body = body.into_bytes();
        });
        // our 2xx goes again until the ACK (RFC 3261 13.3.1.4)
        if let Some(tx) = self.server.get_mut(key) {
            (tx.next, tx.interval) = (Some(now + T1), T1);
        }
        if self.lte {
            if let Some(t) = host.target {
                let rtcp = remote.rtcp_target().map(|r| r.1).or(t.1.checked_add(1)).unwrap_or(t.1);
                self.qos.push_back(Qos::Set { call: dialog.call_id.clone(), side: 0, ue: t.0, flows: vec![Flow { video: false, rtp: (t.1, port), rtcp: (rtcp, port + 1) }] });
            }
        }
        let wake = remote.direction == "inactive";
        let number = self.number_of(imsi).unwrap_or_default();
        log!("ims: {number} started a conference ({id}, {})", codec.name());
        self.note(imsi, "conference", "", "started");
        let conf = Conf {
            id: id.clone(), host: imsi.into(), dialog, invite: key.into(), acked: false, created: now, seen: now, members: vec![host], next: now,
            subs: vec![], dialogs: vec![], version: 0, wake,
        };
        self.confs.insert(id, conf);
    }

    /// A request in a conference's dialog, or in a call it took over, or a REFER of a call to a
    /// conference. False if it's none of those: an ordinary call's.
    pub(in crate::ims) fn conf_request(&mut self, now: Time, key: Option<&str>, imsi: &str, req: &Msg) -> bool {
        let call_id = req.get("Call-ID").unwrap_or("").to_string();
        if let Some(id) = self.confs.values().find(|c| c.dialog.call_id == call_id && c.host == imsi).map(|c| c.id.clone()) {
            self.confs.get_mut(&id).unwrap().seen = now;
            self.host_request(now, key, &id, req);
            return true;
        }
        if let Some(id) = self.calls.get(&call_id).and_then(|c| c.conf.clone()) {
            let host = self.confs.get(&id).map(|c| c.host.clone()).unwrap_or_default();
            let joining = self.confs.get(&id).and_then(|c| c.members.iter().find(|m| m.call.as_deref() == Some(call_id.as_str()))).is_some_and(|m| !m.joined);
            // the host's ACK on its old call (of a re-INVITE that was going on) goes through, and
            // until the phone has joined, so does the phone's, and the host's requests but BYE
            if key.is_none() && (imsi == host || joining) {
                return false;
            }
            if joining && imsi == host && req.method() != "BYE" {
                return false;
            }
            self.member_request(now, key, &id, &call_id, imsi, req);
            return true;
        }
        // in a call: "join the conference" (Refer-To is the conference)
        if let (Some(k), "REFER") = (key, req.method()) {
            let to = req.get("Refer-To").and_then(conf_id_in);
            if let Some(id) = to.filter(|id| self.confs.get(id).is_some_and(|c| c.host == imsi)) {
                if let Err((code, why)) = self.admit(&id, &call_id, imsi) {
                    self.reply(now, k, code, why);
                    return true;
                }
                let cseq = req.cseq().map_or(0, |c| c.0);
                self.reply(now, k, 202, "Accepted");
                self.start_join(now, &id, &call_id, imsi, (In::Call { call: call_id.clone(), to: imsi.into() }, cseq));
                return true;
            }
        }
        false
    }

    /// The host, in the conference's dialog.
    fn host_request(&mut self, now: Time, key: Option<&str>, id: &str, req: &Msg) {
        let Some(k) = key else { return self.host_ack(now, id, req) };
        // a new Contact is where its requests go now (RFC 3261 12.2.2)
        if matches!(req.method(), "INVITE" | "UPDATE") {
            if let (Some(c), Some(t)) = (self.confs.get_mut(id), req.values("Contact").first()) {
                c.dialog.contact = sip::uri_of(t).into();
            }
        }
        match req.method() {
            "BYE" => {
                self.reply(now, k, 200, "OK");
                self.end_conf(now, id, "the host left", false);
            }
            "INVITE" | "UPDATE" => self.renegotiate(now, k, id, 0, req),
            "REFER" => {
                let cseq = req.cseq().map_or(0, |c| c.0);
                self.conf_refer(now, k, id, (In::Conf, cseq));
            }
            _ => self.reply(now, k, 200, "OK"),
        }
    }

    /// The host's ACK: our 200 stops, an answer in it counts, and a host that waited for its
    /// resources gets its sound switched on.
    fn host_ack(&mut self, now: Time, id: &str, req: &Msg) {
        let home = self.home(&self.confs[id].host);
        let Some(c) = self.confs.get_mut(id) else { return };
        if !c.acked {
            c.acked = true;
            let key = c.invite.clone();
            if let Some(tx) = self.server.get_mut(&key) {
                tx.next = None;
            }
        }
        let c = self.confs.get_mut(id).unwrap();
        ack_answer(&mut c.members[0], req, home);
        if !c.wake {
            return;
        }
        c.wake = false;
        let body = c.members[0].offer();
        let (mut m, imsi) = (c.dialog.request("UPDATE"), c.host.clone());
        let contact = self.conf_contact(&imsi, id);
        m.add("Contact", contact).add("Content-Type", "application/sdp");
        m.body = body.into_bytes();
        let call = self.confs[id].dialog.call_id.clone();
        self.send(now, &imsi, m, Owner::Conf(id.into(), call));
    }

    /// A phone in a call we took over: a member, or the host on the old call.
    fn member_request(&mut self, now: Time, key: Option<&str>, id: &str, call_id: &str, imsi: &str, req: &Msg) {
        let i = self.confs.get(id).and_then(|c| c.members.iter().position(|m| m.call.as_deref() == Some(call_id) && m.imsi == imsi));
        let Some(k) = key else {
            // an ACK: of our 2xx to its offerless re-INVITE, with its answer
            let home = self.home(imsi);
            if let (Some(i), Some(c)) = (i, self.confs.get_mut(id)) {
                ack_answer(&mut c.members[i], req, home);
            }
            return;
        };
        let Some(i) = i else {
            // the host on its old call with this phone: it may hang it up itself
            if req.method() != "BYE" {
                return self.reply(now, k, 481, "Call Does Not Exist");
            }
            if let Some(m) = self.confs.get_mut(id).and_then(|c| c.members.iter_mut().find(|m| m.call.as_deref() == Some(call_id))) {
                m.host_gone = true;
            }
            return self.reply(now, k, 200, "OK");
        };
        // our offer to join is out: theirs waits (RFC 3311 5.2, RFC 3261 14.2)
        if matches!(req.method(), "INVITE" | "UPDATE") && !self.confs[id].members[i].joined {
            return self.reply_with(now, k, 491, "Request Pending", |r| {
                r.add("Retry-After", "1");
            });
        }
        if let Some(c) = self.confs.get_mut(id) {
            c.seen = now;
        }
        // its new Contact, for what we send it in the host's name
        if matches!(req.method(), "INVITE" | "UPDATE") {
            if let (Some(call), Some(t)) = (self.calls.get_mut(call_id), req.values("Contact").first()) {
                if let Some(s) = call.sides.iter_mut().find(|s| s.imsi == imsi) {
                    s.contact = sip::uri_of(t).into();
                }
            }
        }
        match req.method() {
            "BYE" => {
                self.reply(now, k, 200, "OK");
                self.leave(now, id, i, "left the conference", true);
            }
            "INVITE" | "UPDATE" => self.renegotiate(now, k, id, i, req),
            _ => self.reply(now, k, 200, "OK"),
        }
    }

    /// A member's new offer (hold, resume, another codec): our answer. Without one: an UPDATE
    /// changes nothing (RFC 3311 5.2), a re-INVITE gets our offer, answered in the ACK.
    fn renegotiate(&mut self, now: Time, key: &str, id: &str, i: usize, req: &Msg) {
        let addr = self.addr;
        let imsi = self.confs[id].members[i].imsi.clone();
        let (home, contact) = (self.home(&imsi), self.conf_contact(&imsi, id));
        let invite = req.method() == "INVITE";
        let c = self.confs.get_mut(id).unwrap();
        let m = &mut c.members[i];
        let body = if req.body.is_empty() {
            if !invite {
                return self.reply_with(now, key, 200, "OK", |r| {
                    r.add("Contact", contact);
                });
            }
            m.answer_in_ack = true;
            Some(m.offer())
        } else {
            let ct = req.get("Content-Type").unwrap_or("").to_ascii_lowercase();
            Remote::parse(&req.body, &ct).and_then(|r| {
                let codec = m.take(&r, home)?;
                Some(m.answer(addr, &r, &codec))
            })
        };
        match body {
            Some(b) => self.reply_with(now, key, 200, "OK", |r| {
                r.add("Contact", contact).add("Content-Type", "application/sdp");
                r.body = b.into_bytes();
            }),
            None => self.reply(now, key, 488, "Not Acceptable Here"),
        }
    }

    /// A REFER from outside any dialog, to a conference's URI.
    pub(in crate::ims) fn conf_refer_out(&mut self, now: Time, key: &str, imsi: &str) {
        let req = self.server[key].req.clone();
        let Some(id) = conf_id_in(req.uri()).filter(|id| self.confs.get(id).is_some_and(|c| c.host == imsi)) else {
            return self.reply(now, key, 404, "No Such Conference");
        };
        let call_id = req.get("Call-ID").unwrap_or("").to_string();
        let local = format!("{};tag={}", req.get("To").unwrap_or(""), token(8));
        let d = Dialog {
            imsi: imsi.into(), call_id: call_id.clone(), local, remote: req.get("From").unwrap_or("").into(),
            contact: req.values("Contact").first().map_or(String::new(), |c| sip::uri_of(c).into()), cseq: 0,
        };
        let c = self.confs.get_mut(&id).unwrap();
        if !c.dialogs.iter().any(|x| x.call_id == call_id) {
            if c.dialogs.len() >= 16 {
                evict(c);
            }
            c.dialogs.push(d);
        }
        let cseq = req.cseq().map_or(0, |c| c.0);
        self.conf_refer(now, key, &id, (In::Own(call_id), cseq));
    }

    /// Whether a call can join a conference: the host's, answered, both phones here, not in
    /// one already, and room for it.
    fn admit(&self, id: &str, call_id: &str, host: &str) -> Result<(), (u16, &'static str)> {
        let c = self.calls.get(call_id).ok_or((403, "No Such Call To Merge"))?;
        if !c.answered || c.conf.is_some() || !c.sides.iter().any(|s| s.imsi == host) || c.sides.iter().any(|s| s.peer.is_some() || !self.regs.contains_key(&s.imsi)) {
            return Err((403, "Call Can't Be Merged"));
        }
        if self.confs[id].members.len() >= MAX_MEMBERS {
            return Err((486, "Conference Full"));
        }
        Ok(())
    }

    /// The call a Refer-To names: by Replaces (RFC 3891: its Call-ID and both tags), else by
    /// number, if exactly one of the host's calls is with that number.
    fn referred_call(&self, host: &str, refer_to: &str) -> Option<String> {
        let to = sip::uri_of(refer_to);
        let (base, headers) = to.split_once('?').unwrap_or((to, ""));
        let replaces = headers.split('&').find_map(|h| {
            let (n, v) = h.split_once('=')?;
            n.eq_ignore_ascii_case("replaces").then(|| unescape(v))
        });
        if let Some(r) = replaces {
            let mut parts = r.split(';');
            let call_id = parts.next()?.trim().to_string();
            let mut tags = vec![];
            for p in parts {
                let (n, v) = p.split_once('=')?;
                if n.trim().eq_ignore_ascii_case("to-tag") || n.trim().eq_ignore_ascii_case("from-tag") {
                    tags.push(v.trim().to_string());
                }
            }
            let c = self.calls.get(&call_id)?;
            let ours: Vec<&str> = c.sides.iter().filter_map(|s| tag_of(&s.id)).collect();
            if tags.len() != 2 || !tags.iter().all(|t| ours.contains(&t.as_str())) {
                return None;
            }
            return Some(call_id);
        }
        let number = sip::number(base)?;
        let found: Vec<&String> = self.calls.iter()
            .filter(|(_, c)| c.conf.is_none() && c.sides.iter().any(|s| s.imsi == host) && c.sides.iter().any(|s| s.imsi != host && self.number_of(&s.imsi).as_deref() == Some(number.as_str())))
            .map(|(k, _)| k).collect();
        (found.len() == 1).then(|| found[0].clone())
    }

    /// The host REFERs a call of its to the conference.
    fn conf_refer(&mut self, now: Time, key: &str, id: &str, refer: (In, u32)) {
        let req = self.server[key].req.clone();
        let host = self.confs[id].host.clone();
        let Some(call_id) = req.get("Refer-To").and_then(|t| self.referred_call(&host, t)) else {
            log!("ims: a REFER to conference {id} names no call of its host's");
            return self.reply(now, key, 403, "No Such Call To Merge");
        };
        if let Err((code, why)) = self.admit(id, &call_id, &host) {
            return self.reply(now, key, code, why);
        }
        let tag = match &refer.0 {
            In::Own(cid) => self.confs[id].dialogs.iter().find(|d| d.call_id == *cid).map(|d| d.local.clone()),
            _ => None,
        };
        self.reply_with(now, key, 202, "Accepted", |r| {
            if let Some(t) = tag {
                r.set("To", t);
            }
        });
        self.start_join(now, id, &call_id, &host, refer);
    }

    /// Takes over the far end of one of the host's calls: an UPDATE in the host's name that
    /// offers the session the other phone has, pointed at our mixer. The REFER hears how it
    /// went once the phone answers.
    fn start_join(&mut self, now: Time, id: &str, call_id: &str, host: &str, refer: (In, u32)) {
        self.refer_progress(now, id, &refer, "100 Trying", false);
        let fail = |s: &mut Ims, why: &str| {
            log!("ims: can't bring a call into conference {id}: {why}");
            s.refer_progress(now, id, &refer, "488 Not Acceptable Here", true);
        };
        let Some(c) = self.calls.get_mut(call_id) else { return fail(self, "no such call") };
        let Some(h) = c.sides.iter().position(|s| s.imsi == host) else { return fail(self, "not the host's") };
        let p = 1 - h;
        let Some(k) = c.streams.iter().position(|s| !s.video) else { return fail(self, "no sound in it") };
        let Some(sent) = c.sent[p].clone() else { return fail(self, "no session description yet") };
        if Remote::parse(sent.as_bytes(), "application/sdp").and_then(|r| r.choose_among(Audio::ALL)).is_none() || origin_of(&sent).is_none() {
            return fail(self, "a session description we can't mix");
        }
        let s = &c.streams[k];
        let mut m = Member {
            imsi: c.sides[p].imsi.clone(), call: Some(call_id.into()), port: s.port[p], target: None, voice: None, send: false, take_in: false,
            last: sent, answer_in_ack: false, joined: false, host_gone: false, refer: Some(refer), retry: None, since: now, lost: None,
        };
        let offer = m.offer();
        // later SDPs in the host's name are numbered past ours, should this one fail
        c.sent[p] = Some(offer.clone());
        c.conf = Some(id.into());
        let imsi = m.imsi.clone();
        self.confs.get_mut(id).unwrap().members.push(m);
        self.send_join(now, id, call_id, &imsi, offer);
    }

    /// Our UPDATE that takes over a call (again, after glare).
    fn send_join(&mut self, now: Time, id: &str, call_id: &str, imsi: &str, offer: String) {
        let host = self.confs[id].host.clone();
        let contact = self.conf_contact(imsi, id);
        let sent = self.call_request(call_id, &host, "UPDATE").and_then(|(mut u, to)| {
            u.add("Contact", contact).add("Content-Type", "application/sdp");
            u.body = offer.into_bytes();
            self.send(now, &to, u, Owner::Conf(id.into(), call_id.into()))
        });
        if sent.is_none() {
            self.join_failed(now, id, call_id, "503 Service Unavailable");
        }
    }

    /// A NOTIFY with a REFER's progress (RFC 3515): a status line as message/sipfrag.
    fn refer_progress(&mut self, now: Time, id: &str, refer: &(In, u32), status: &str, last: bool) {
        let to = match &refer.0 {
            In::Call { to, .. } => to.clone(),
            _ => self.confs.get(id).map(|c| c.host.clone()).unwrap_or_default(),
        };
        let contact = self.conf_contact(&to, id);
        let Some((mut m, imsi)) = self.request_in(id, &refer.0, "NOTIFY") else { return };
        m.add("Contact", contact).add("Event", format!("refer;id={}", refer.1));
        m.add("Subscription-State", if last { "terminated;reason=noresource" } else { "active;expires=60" });
        m.add("Content-Type", "message/sipfrag;version=2.0");
        m.body = format!("SIP/2.0 {status}\r\n").into_bytes();
        self.send(now, &imsi, m, Owner::Nobody);
    }

    /// The answer to one of our UPDATEs: a member taking our offer, or the host switching its
    /// sound on.
    pub(in crate::ims) fn conf_response(&mut self, now: Time, id: String, call_id: String, m: Msg) {
        let code = m.code();
        if code < 200 {
            return;
        }
        let Some(c) = self.confs.get(&id) else { return };
        let i = if call_id == c.dialog.call_id { Some(0) } else { c.members.iter().position(|x| x.call.as_deref() == Some(&call_id)) };
        let Some(i) = i else { return };
        let home = self.home(&c.members[i].imsi);
        let c = self.confs.get_mut(&id).unwrap();
        if code == 491 && !c.members[i].joined {
            // its own offer crossed ours (RFC 3261 14.1): ours again in a while
            c.members[i].retry = Some(now + 1_000 + u64::from(crate::base::crypto::random::<1>()[0]) * 8);
            return;
        }
        let ct = m.get("Content-Type").unwrap_or("").to_ascii_lowercase();
        let taken = code < 300 && Remote::parse(&m.body, &ct).and_then(|r| c.members[i].take(&r, home)).is_some();
        if i == 0 || c.members[i].joined {
            return;
        }
        if !taken {
            let status = if code < 300 { "488 Not Acceptable Here".to_string() } else { format!("{code} Not Joined") };
            return self.join_failed(now, &id, &call_id, &status);
        }
        c.members[i].joined = true;
        let refer = c.members[i].refer.take();
        let who = c.members[i].imsi.clone();
        let told = c.members[i].host_gone;
        let number = self.number_of(&who).unwrap_or_default();
        if let Some(r) = refer {
            self.refer_progress(now, &id, &r, "200 OK", true);
        }
        // the host's call with it is over, as if it had joined with Replaces and hung up
        if let Some((mut bye, to)) = self.call_request(&call_id, &who, "BYE").filter(|_| !told) {
            bye.add("Reason", "SIP;cause=200;text=\"Call completed elsewhere\"");
            self.send(now, &to, bye, Owner::Nobody);
        }
        let host = self.confs[&id].host.clone();
        log!("ims: {number} joined conference {id}");
        self.note(&host, "conference", &number, "joined");
        self.notify_conf(now, &id, false);
    }

    /// A call that didn't come into the conference goes on as it was, and the REFER hears why.
    fn join_failed(&mut self, now: Time, id: &str, call_id: &str, status: &str) {
        let Some(c) = self.confs.get_mut(id) else { return };
        let Some(i) = c.members.iter().position(|m| m.call.as_deref() == Some(call_id) && !m.joined) else { return };
        let m = c.members.remove(i);
        if let Some(call) = self.calls.get_mut(call_id) {
            call.conf = None;
        }
        if m.host_gone {
            // the host hung up meanwhile: the call is over
            let host = self.confs[id].host.clone();
            if let Some((bye, to)) = self.call_request(call_id, &host, "BYE") {
                self.send(now, &to, bye, Owner::Nobody);
            }
            self.drop_call(now, call_id, "hung up");
        }
        let number = self.number_of(&m.imsi).unwrap_or_default();
        log!("ims: {number} didn't come into conference {id} ({status}): its call goes on as it was");
        if let Some(r) = m.refer {
            self.refer_progress(now, id, &r, status, true);
        }
    }

    /// A member goes, and its call ends. One that hadn't joined yet ends the host's old call
    /// with it too.
    fn leave(&mut self, now: Time, id: &str, i: usize, why: &str, hung_up: bool) {
        let Some(c) = self.confs.get_mut(id) else { return };
        let m = c.members.remove(i);
        // what it subscribed to ends with it, while its dialogs are still there
        let (subs, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut c.subs).into_iter().partition(|s| s.0 == m.imsi);
        c.subs = kept;
        for s in subs {
            self.send_info(now, id, &s.1, &s.0, 0, true);
        }
        if let Some(c) = self.confs.get_mut(id) {
            c.dialogs.retain(|d| d.imsi != m.imsi);
        }
        if let Some(call) = &m.call {
            if !m.joined {
                if let Some(r) = &m.refer {
                    self.refer_progress(now, id, r, "487 Request Terminated", true);
                }
                if let Some((bye, to)) = self.call_request(call, &m.imsi, "BYE") {
                    self.send(now, &to, bye, Owner::Nobody);
                }
            }
            if !hung_up {
                let host = self.confs[id].host.clone();
                if let Some((bye, to)) = self.call_request(call, &host, "BYE") {
                    self.send(now, &to, bye, Owner::Nobody);
                }
            }
            self.drop_call(now, call, why);
        }
        let number = self.number_of(&m.imsi).unwrap_or_default();
        log!("ims: {number} {why} ({id})");
        self.notify_conf(now, id, false);
    }

    /// The conference is over: everyone in it is hung up on (the host too, unless it went).
    fn end_conf(&mut self, now: Time, id: &str, why: &str, tell_host: bool) {
        if !self.confs.contains_key(id) {
            return;
        }
        log!("ims: conference {id} ended: {why}");
        self.notify_conf(now, id, true);
        while self.confs[id].members.len() > 1 {
            let n = self.confs[id].members.len() - 1;
            self.leave(now, id, n, why, false);
        }
        let Some(mut c) = self.confs.remove(id) else { return };
        if tell_host {
            let m = c.dialog.request("BYE");
            self.send(now, &c.host, m, Owner::Nobody);
        }
        if let Some(tx) = self.server.get_mut(&c.invite) {
            tx.next = None;
        }
        if self.lte {
            self.qos.push_back(Qos::End { call: c.dialog.call_id.clone() });
        }
        self.note(&c.host, "conference", "", "ended");
    }

    /// Conference event subscriptions (RFC 4575): who is in it. Only for those in it.
    pub(in crate::ims) fn conf_subscribe(&mut self, now: Time, key: &str) {
        let req = self.server[key].req.clone();
        let Some(imsi) = self.sender(&self.server[key].flow) else { return };
        let call_id = req.get("Call-ID").unwrap_or("").to_string();
        let id = conf_id_in(req.uri()).filter(|i| self.confs.contains_key(i))
            .or_else(|| self.confs.values().find(|c| c.dialog.call_id == call_id).map(|c| c.id.clone()))
            .or_else(|| self.calls.get(&call_id).and_then(|c| c.conf.clone()));
        let Some(id) = id else { return self.reply(now, key, 404, "No Such Conference") };
        if !self.confs[&id].members.iter().any(|m| m.imsi == imsi) {
            return self.reply(now, key, 403, "Not In The Conference");
        }
        let expires: u64 = req.get("Expires").and_then(|e| e.trim().parse().ok()).unwrap_or(MAX_EXPIRES).min(MAX_EXPIRES);
        let c = self.confs.get_mut(&id).unwrap();
        // where its NOTIFYs go: the conference's dialog, the member's call, or a dialog of its own
        let how = if c.dialog.call_id == call_id && c.host == imsi {
            In::Conf
        } else if c.members.iter().any(|m| m.imsi == imsi && m.call.as_deref() == Some(call_id.as_str())) {
            In::Call { call: call_id.clone(), to: imsi.clone() }
        } else {
            if !c.dialogs.iter().any(|d| d.call_id == call_id) {
                if c.dialogs.len() >= 16 {
                    evict(c);
                }
                c.dialogs.push(Dialog {
                    imsi: imsi.clone(), call_id: call_id.clone(), local: format!("{};tag={}", req.get("To").unwrap_or(""), token(8)),
                    remote: req.get("From").unwrap_or("").into(), contact: req.values("Contact").first().map_or(String::new(), |c| sip::uri_of(c).into()), cseq: 0,
                });
            }
            In::Own(call_id.clone())
        };
        let known = c.subs.iter().position(|s| s.0 == imsi && s.1 == how);
        if known.is_none() && expires > 0 && c.subs.len() >= MAX_SUBS {
            return self.reply(now, key, 503, "Too Many Subscriptions");
        }
        let local = match &how {
            In::Own(cid) => c.dialogs.iter().find(|d| d.call_id == *cid).map(|d| d.local.clone()),
            _ => None,
        };
        let contact = self.conf_contact(&imsi, &id);
        self.reply_with(now, key, 200, "OK", |r| {
            if let Some(l) = local {
                r.set("To", l);
            }
            r.add("Contact", contact).add("Expires", expires.to_string());
        });
        let c = self.confs.get_mut(&id).unwrap();
        match known {
            // a refresh: the same dialog, its CSeq going on
            Some(i) => c.subs[i].2 = now + expires * 1000,
            None => c.subs.push((imsi.clone(), how.clone(), now + expires * 1000)),
        }
        let i = c.subs.iter().position(|s| s.0 == imsi && s.1 == how).unwrap();
        if expires == 0 {
            // unsubscribed: one last NOTIFY says so
            let s = c.subs.remove(i);
            self.send_info(now, &id, &s.1, &s.0, 0, true);
        } else {
            let s = c.subs[i].clone();
            self.send_info(now, &id, &s.1, &s.0, expires, false);
        }
    }

    /// conference-info: who is in the conference now (RFC 4575).
    fn conf_info(&self, id: &str) -> String {
        let Some(c) = self.confs.get(id) else { return String::new() };
        let numbers: Vec<String> = c.members.iter().filter(|m| m.joined).map(|m| self.number_of(&m.imsi).unwrap_or_default()).collect();
        let domain = &self.domain;
        let mut xml = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<conference-info xmlns=\"urn:ietf:params:xml:ns:conference-info\" entity=\"sip:{id}@{domain}\" state=\"full\" version=\"{}\">\r\n", c.version);
        xml += &format!("<conference-description><maximum-user-count>{MAX_MEMBERS}</maximum-user-count></conference-description>\r\n<conference-state><user-count>{}</user-count><active>true</active></conference-state>\r\n<users>\r\n", numbers.len());
        for n in &numbers {
            xml += &format!("<user entity=\"tel:{n}\" state=\"full\"><display-text>{n}</display-text><endpoint entity=\"sip:{n}@{domain}\"><status>connected</status><media id=\"1\"><type>audio</type><status>sendrecv</status></media></endpoint></user>\r\n");
        }
        xml + "</users>\r\n</conference-info>\r\n"
    }

    fn send_info(&mut self, now: Time, id: &str, how: &In, to: &str, left: u64, last: bool) {
        let xml = self.conf_info(id);
        let contact = self.conf_contact(to, id);
        let Some((mut m, imsi)) = self.request_in(id, how, "NOTIFY") else { return };
        m.add("Contact", contact).add("Event", "conference");
        m.add("Subscription-State", if last { "terminated;reason=noresource".to_string() } else { format!("active;expires={left}") });
        m.add("Content-Type", "application/conference-info+xml");
        m.body = xml.into_bytes();
        self.send(now, &imsi, m, Owner::Nobody);
    }

    /// Tells every subscriber who is in the conference now; `last`: it's over.
    fn notify_conf(&mut self, now: Time, id: &str, last: bool) {
        let Some(c) = self.confs.get_mut(id) else { return };
        c.subs.retain(|s| now < s.2);
        c.version += 1;
        let subs = if last { std::mem::take(&mut c.subs) } else { c.subs.clone() };
        for (who, how, until) in subs {
            self.send_info(now, id, &how, &who, until.saturating_sub(now) / 1000, last);
        }
    }

    /// A packet for a conference's mixer. False if it isn't one.
    pub(in crate::ims) fn conf_media(&mut self, now: Time, from: (Ipv6Addr, u16), port: u16, data: &[u8]) -> bool {
        let base = port & !1;
        for c in self.confs.values_mut() {
            let Some(m) = c.members.iter_mut().find(|m| m.port == base) else { continue };
            // only from the member's own phone, and only what it sends us
            let home = self.regs.get(&m.imsi).map(|r| prefix_of(&r.peer.0));
            if home == Some(prefix_of(&from.0)) && port == base && m.take_in {
                c.seen = now;
                if let Some(v) = &mut m.voice {
                    v.receive(data);
                }
            }
            return true;
        }
        false
    }

    /// Every 20 ms, each member gets the others' sound; members whose tunnels are gone go;
    /// joins that crossed another offer go again; unacknowledged and idle conferences end.
    pub(in crate::ims) fn poll_confs(&mut self, now: Time) {
        let ids: Vec<String> = self.confs.keys().cloned().collect();
        for id in ids {
            let c = &self.confs[&id];
            if !c.acked && now >= c.created + TIMEOUT {
                self.end_conf(now, &id, "its host never acknowledged it", true);
                continue;
            }
            if now >= c.seen + IDLE {
                self.end_conf(now, &id, "nothing happened in it for hours", true);
                continue;
            }
            let up: Vec<bool> = c.members.iter().map(|m| self.reachable(&m.imsi)).collect();
            let c = self.confs.get_mut(&id).unwrap();
            let mut gone = None;
            let mut again = vec![];
            let late: Vec<String> = c.members.iter().filter(|m| !m.joined && now >= m.since + JOIN).filter_map(|m| m.call.clone()).collect();
            for (i, (m, up)) in c.members.iter_mut().zip(up).enumerate() {
                if up {
                    m.lost = None;
                } else if now >= *m.lost.get_or_insert(now) + LOST {
                    gone = Some(i);
                }
                if m.retry.is_some_and(|t| now >= t) {
                    m.retry = None;
                    again.push((m.call.clone().unwrap_or_default(), m.imsi.clone(), m.offer()));
                }
            }
            match gone {
                Some(0) => {
                    self.end_conf(now, &id, "the host disappeared", false);
                    continue;
                }
                Some(i) => {
                    self.leave(now, &id, i, "disappeared", true);
                    continue;
                }
                None => {}
            }
            for call in late {
                self.join_failed(now, &id, &call, "408 Request Timeout");
            }
            for (call, imsi, offer) in again {
                // not if it just ran out
                if !self.confs[&id].members.iter().any(|m| m.call.as_deref() == Some(call.as_str()) && !m.joined) {
                    continue;
                }
                if let Some(c) = self.calls.get_mut(&call) {
                    if let Some(p) = c.sides.iter().position(|s| s.imsi == imsi) {
                        c.sent[p] = Some(offer.clone());
                    }
                }
                self.send_join(now, &id, &call, &imsi, offer);
            }
            let Some(c) = self.confs.get_mut(&id) else { continue };
            if now > c.next + 200 {
                c.next = now; // we stalled: start again rather than catch up
            }
            let mut out = vec![];
            while now >= c.next {
                c.next += 20;
                // everyone's next 20 ms; only from those who send to the conference
                let frames: Vec<Option<[i16; FRAME]>> = c.members.iter_mut().map(|m| {
                    let f = m.voice.as_mut().filter(|_| m.joined).map(|v| v.next());
                    f.filter(|_| m.take_in)
                }).collect();
                let mut sum = [0i32; FRAME];
                for f in frames.iter().flatten() {
                    for (s, x) in sum.iter_mut().zip(f) {
                        *s += *x as i32;
                    }
                }
                for (m, own) in c.members.iter_mut().zip(&frames) {
                    let (Some(v), Some(t)) = (&mut m.voice, m.target) else { continue };
                    if !m.joined || !m.send {
                        continue;
                    }
                    let mut pcm = [0i16; FRAME];
                    for (k, x) in pcm.iter_mut().enumerate() {
                        *x = (sum[k] - own.map_or(0, |f| f[k] as i32)).clamp(-32768, 32767) as i16;
                    }
                    out.push((m.port, t, v.encode(&pcm)));
                }
            }
            for (port, to, p) in out {
                self.net.send_udp(port, to, None, &p);
            }
        }
    }

    /// Ports the conferences use, which calls mustn't take.
    pub(in crate::ims) fn conf_ports(&self) -> Vec<u16> {
        self.confs.values().flat_map(|c| c.members.iter().map(|m| m.port)).collect()
    }
}

/// An ACK with the answer to the offer in our 2xx to an offerless re-INVITE.
fn ack_answer(m: &mut Member, req: &Msg, home: Option<[u8; 8]>) {
    if !m.answer_in_ack || req.body.is_empty() {
        return;
    }
    m.answer_in_ack = false;
    let ct = req.get("Content-Type").unwrap_or("").to_ascii_lowercase();
    if let Some(r) = Remote::parse(&req.body, &ct) {
        m.take(&r, home);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reoffers_the_session_as_it_is() {
        let sdp = "v=0\r\no=sip:1002@x 7 9 IN IP6 fd00::1\r\ns=-\r\nc=IN IP6 fd00::1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 116 99\r\na=rtpmap:116 EVS/16000\r\na=rtpmap:99 AMR-WB/16000\r\na=curr:qos local none\r\na=curr:qos remote none\r\na=des:qos mandatory local sendrecv\r\na=conf:qos remote sendrecv\r\na=sendonly\r\nm=video 4002 RTP/AVP 112\r\na=rtpmap:112 H264/90000\r\na=sendrecv\r\n";
        let o = reoffer(sdp);
        assert!(o.contains("o=sip:1002@x 7 10 IN IP6 fd00::1\r\n"), "{o}");
        assert!(o.contains("m=audio 4000 RTP/AVP 116 99\r\na=rtpmap:116 EVS/16000\r\na=rtpmap:99 AMR-WB/16000\r\n"), "the same payload types: {o}");
        assert!(o.contains("a=curr:qos local sendrecv\r\na=curr:qos remote sendrecv\r\n") && !o.contains("conf:qos") && !o.contains("none"), "{o}");
        assert!(o.contains("a=sendrecv") && !o.contains("sendonly"), "{o}");
        assert!(o.ends_with("m=video 0 RTP/AVP 112\r\n"), "video refused: {o}");
    }

    #[test]
    fn unescapes() {
        assert_eq!(unescape("a%3Bto-tag%3Db%3bfrom-tag%3Dc"), "a;to-tag=b;from-tag=c");
        assert_eq!(unescape("50%"), "50%");
        assert_eq!(unescape("%zz%4"), "%zz%4");
    }
}
