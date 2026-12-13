//! The phone: tunnel, IMS registration, calls and texts, as one state machine.
//!
//! Datagrams and time go in (`receive`, `poll`), datagrams and events come out (`take_output`,
//! `events`). Commands (`dial`, `answer`, `hang_up`, `send_text`, `set_camera`), sound
//! (`send_audio`, `take_audio`) and pictures (`send_video`, `take_video`) come from the program
//! around it.

use super::ike::{self, Tunnel};
use super::net::{Net, Offer, Origin};
use super::rtp::{Stream, FRAME};
use super::sdp::{Codec, Line, Ours, OursVideo, Remote, VideoCodec};
use super::video::{self, Depacketizer, Packetizer};
use super::sim::{Answer, Sim};
use super::sms;
use crate::ims::sip::{self, Msg};
use base64::prelude::{Engine as _, BASE64_STANDARD as B64};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv6Addr;

type Time = u64;

/// Calls at once: one in front, the others on hold or ringing.
const MAX_CALLS: usize = 4;
const T1: Time = 500;
const T2: Time = 4_000;
const TIMEOUT: Time = 32_000;
/// How long we ring before giving up, as the network would.
const RING: Time = 180_000;
/// How long a sent text may wait for its RP-ACK.
const TEXT_TIMEOUT: Time = 60_000;
const EXPIRES: u64 = 3600;

/// Numbers that are refused before anything is sent: easyims is not for emergencies.
const EMERGENCY: [&str; 14] = ["112", "911", "999", "000", "110", "119", "118", "120", "122", "100", "101", "102", "15", "17"];

pub fn is_emergency(number: &str) -> bool {
    let n: String = number.chars().filter(|c| c.is_ascii_digit()).collect();
    EMERGENCY.contains(&&n[..]) || number.to_ascii_lowercase().contains("sos") || n == "18" || n == "08"
}

/// What the phone needs to know.
#[derive(Clone)]
pub struct Config {
    pub imsi: String,
    pub ki: [u8; 16],
    pub opc: [u8; 16],
    /// 2 or 3: how many IMSI digits after the MCC are the MNC.
    pub mnc_len: usize,
    pub sqn: [u64; 32],
    /// The SMS centre's international number, without the +.
    pub smsc: String,
    /// The most video we take, in kbit/s (our SDP's b=AS); 0 for the usual.
    pub video_kbps: u32,
    /// Leave report blocks out of our RTCP.
    pub no_report_blocks: bool,
    /// The H.264 level we take and send at most (sdp::video_level); 0 for the usual.
    pub video_level: u8,
    /// The audio codecs we offer and take.
    pub audio: super::sdp::Audio,
}

pub type CallId = u32;

#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    /// Something to show: what the phone is doing.
    Status(String),
    Registered { number: String },
    Unregistered { why: String },
    /// The SIM's SQN moved: save it before anything else.
    Sqn([u64; 32]),
    /// `video`: they want a video call.
    Incoming { call: CallId, from: String, video: bool },
    Ringing { call: CallId },
    Answered { call: CallId, codec: String },
    Ended { call: CallId, why: String },
    /// What the call's video does now: whether we send our camera's pictures and get theirs,
    /// whether our camera is wanted, and the picture size and bit rate to send.
    Video { call: CallId, send: bool, receive: bool, camera: bool, width: u16, height: u16, bitrate: u32, level: u8 },
    /// The call in front, with the sound, if any: the others are on hold or ringing.
    Focus { call: Option<CallId> },
    /// Who has the call on hold: we (`ours`), they (`theirs`), both or neither.
    Hold { call: CallId, ours: bool, theirs: bool },
    Text { from: String, text: String, time: Option<u64> },
    /// A text was taken by the centre (or not).
    TextSent { id: u32, ok: bool, why: String },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CallState {
    /// We called; nothing back yet, or it's ringing.
    Calling,
    /// It's ringing here.
    Incoming,
    Talking,
}

/// One side's view of a dialog (RFC 3261 section 12).
#[derive(Clone, Default)]
struct Dialog {
    call_id: String,
    local_tag: String,
    remote_tag: String,
    /// From and To as we write them.
    local: String,
    remote: String,
    cseq: u32,
    target: String,
    routes: Vec<String>,
}

struct Call {
    id: CallId,
    state: CallState,
    outgoing: bool,
    d: Dialog,
    /// The INVITE: ours (to CANCEL it), or theirs (to answer it).
    invite: Msg,
    invite_origin: Option<Origin>,
    rtp_port: u16,
    session: u64,
    version: u64,
    codec: Option<Codec>,
    target: Option<(Ipv6Addr, u16)>,
    /// Our direction, the mirror of theirs: on hold we don't send.
    direction: &'static str,
    stream: Option<Stream>,
    /// An answer of ours has gone out in a reliable provisional response.
    answered_early: bool,
    preconditions: bool,
    remote_ready: bool,
    rseq: u32,
    /// Our 2xx to their INVITE, resent until ACK: data, to, next, interval, deadline.
    ok: Option<(Vec<u8>, Origin, Time, Time, Time)>,
    since: Time,
    cancelled: bool,
    /// RSeq values we've PRACKed.
    pracked: Vec<u32>,
    ringing_sent: bool,
    /// The session's m= lines, in order.
    lines: Vec<Line>,
    v: Video,
    /// A re-INVITE of ours is wanted (the camera went on or off), not before this time.
    reinvite_due: Option<Time>,
    /// Our re-INVITE in progress, as sent, for ACKing a failure.
    reinviting: Option<Msg>,
    /// We hold the call: our sound and pictures go no further, and theirs aren't wanted
    /// (TS 24.610: the sound sendonly, or inactive if they hold it too).
    held: bool,
    /// Hold as in our re-INVITE in progress, and as last agreed.
    hold_sent: bool,
    hold_agreed: bool,
    /// As last reported (Event::Hold).
    hold_shown: Option<(bool, bool)>,
    /// A conference of ours (TS 24.147): the calls to bring into it (REFER) once it's answered
    /// and they're settled on hold, and when it was answered.
    conference: bool,
    merge: Vec<CallId>,
    merge_from: Option<Time>,
}

/// A call's video.
#[derive(Default)]
struct Video {
    port: u16,
    /// The H.264 level we offer and accept at most.
    cap: u8,
    /// As agreed. None: no video.
    codec: Option<VideoCodec>,
    target: Option<(Ipv6Addr, u16)>,
    rtcp: Option<(Ipv6Addr, u16)>,
    /// Ours, as we last said it.
    dir: &'static str,
    /// The call is to have video: what our offers say.
    want: bool,
    /// Our camera is to send.
    camera: bool,
    tx: Option<Packetizer>,
    rx: Option<Depacketizer>,
    /// Keyframe requests from the other side, for the page.
    out: VecDeque<video::Out>,
    last_pli: Option<Time>,
    /// As last reported (Event::Video).
    shown: Option<(bool, bool, bool)>,
    /// For the log: frames and packets sent, keyframe requests got and sent, and when it was
    /// last logged.
    sent_frames: u64,
    sent_keys: u64,
    sent_packets: u64,
    asked: u64,
    plis: u64,
    logged: Time,
    /// When our last RTCP reports went, for sound and video.
    reported: Time,
    /// What we receive, for our report blocks: their sound, and their video.
    sound_in: video::Reception,
    video_in: video::Reception,
    /// Our SSRC in reports while we send nothing.
    quiet_ssrc: u32,
}

impl Video {
    fn log_end(&self) {
        if self.rx.is_some() || self.sent_frames > 0 || self.asked > 0 {
            crate::log!("call ended: {}", self.stats());
        }
    }

    /// A line for the log: what came and went.
    fn stats(&self) -> String {
        let got = match &self.rx {
            Some(r) => format!("{} packets, {} frames ({} keyframes), {} thrown away waiting for a keyframe", r.packets, r.frames, r.keys, r.dropped),
            None => "nothing".into(),
        };
        format!(
            "video in: {got}; {} keyframe requests sent. Out: {} frames ({} keyframes), {} packets; {} keyframe requests got",
            self.plis, self.sent_frames, self.sent_keys, self.sent_packets, self.asked,
        )
    }
}

impl Video {
    fn new(port: u16, want: bool) -> Video {
        Video { port, want, camera: want, ..Default::default() }
    }

    fn stop(&mut self) {
        (self.codec, self.target, self.rtcp, self.dir, self.tx, self.rx) = (None, None, None, "", None, None);
    }

    fn sending(&self) -> bool {
        self.codec.is_some() && self.camera && sends(self.dir)
    }

    fn receiving(&self) -> bool {
        self.codec.is_some() && matches!(self.dir, "sendrecv" | "recvonly")
    }

    /// Takes the video part of their offer or answer. Offers are taken as asked: video they
    /// add is received at once, and sent when our camera is on.
    fn take(&mut self, r: &Remote, offer: bool) {
        let v = r.video.as_deref().filter(|v| v.port != 0);
        let cap = if self.cap == 0 { super::sdp::VIDEO_LEVEL } else { self.cap };
        match v.and_then(|v| Some((v, v.choose_video_at(cap)?))) {
            Some((v, k)) if offer || self.want => {
                self.want = true;
                if self.codec.as_ref() != Some(&k) {
                    (self.tx, self.rx) = (None, None);
                }
                self.codec = Some(k);
                (self.target, self.rtcp) = (v.target(), v.rtcp_target());
                self.dir = video_dir(&v.direction, self.camera);
            }
            _ => {
                (self.want, self.camera) = (false, false);
                self.stop();
            }
        }
    }
}

fn sends(d: &str) -> bool {
    matches!(d, "sendrecv" | "sendonly")
}

/// Our video direction for theirs: what they allow, sending only with the camera on.
fn video_dir(theirs: &str, camera: bool) -> &'static str {
    let m = mirror(theirs);
    match (sends(m) && camera, matches!(m, "sendrecv" | "recvonly")) {
        (true, true) => "sendrecv",
        (true, false) => "sendonly",
        (false, true) => "recvonly",
        _ => "inactive",
    }
}

const MMTEL: &str = "+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"";

/// A request of ours: resent over UDP until answered.
struct ClientTx {
    branch: String,
    method: String,
    data: Vec<u8>,
    next: Time,
    interval: Time,
    deadline: Time,
    /// A provisional answer stops resending (for INVITE).
    proceeding: bool,
    purpose: Purpose,
}

#[derive(Clone, Debug, PartialEq)]
enum Purpose {
    Register,
    Invite(CallId),
    /// A re-INVITE of ours.
    Reinvite(CallId),
    Cancel,
    InDialog,
    Text(u32),
    RpAck,
}

enum Reg {
    None,
    Done { until: Time, refresh: Time },
    /// After a failure, try again at this time.
    Wait(Time),
}

/// A REGISTER in progress: what we offer, and what we'll say next.
struct Flow {
    offer: Offer,
    auth: String,
    /// Security-Server of the SAs it would use, repeated as Security-Verify.
    verify: Option<String>,
    expires: u64,
    tries: u32,
}

/// A text being sent: its parts' RP references, and those still unconfirmed.
struct Sending {
    id: u32,
    waiting: Vec<u8>,
    deadline: Time,
}

pub struct Phone {
    cfg: Config,
    sim: Sim,
    tunnel: Tunnel,
    net: Option<Net>,
    domain: String,
    impu: String,
    number: String,
    service_route: Vec<String>,
    reg: Reg,
    flow: Option<Flow>,
    /// Security-Server of the SAs in use.
    verify: Option<String>,
    reg_call_id: String,
    reg_cseq: u32,
    reg_tag: String,
    /// The call in front: it has the sound, and what's done to "the call" is done to it.
    call: Option<Call>,
    /// The others: on hold, or waiting to be answered. Whatever concerns one of them is done
    /// with it in front for the while (on_call).
    parked: Vec<Call>,
    /// The call in front as last reported (Event::Focus); and as it is outside on_call, which
    /// brings others forward only for the while.
    focus_shown: Option<Option<CallId>>,
    front: Option<CallId>,
    /// RTP ports of calls set aside by on_call and aside meanwhile: not free for a new call.
    hidden: Vec<u16>,
    next_call: CallId,
    txs: Vec<ClientTx>,
    /// Answers we gave, by branch and method, for retransmitted requests.
    answered: VecDeque<(String, String, Vec<u8>, Origin)>,
    sending: Vec<Sending>,
    next_text: u32,
    rp_ref: u8,
    tp_mr: u8,
    concat_ref: u8,
    /// Parts of long texts: (from, reference) -> parts.
    parts: HashMap<(String, u16), (Time, u8, HashMap<u8, String>)>,
    pub events: VecDeque<Event>,
    now: Time,
}

fn uri_in(v: &str) -> String {
    sip::uri_of(v).to_string()
}

/// A URI header's value, %-escaped (RFC 3261 25.1).
fn escape(v: &str) -> String {
    v.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.!~*'()@:+$/".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Our direction while we hold a call: we take nothing (TS 24.610 4.5.2.1).
fn holding(d: &'static str) -> &'static str {
    match d {
        "sendrecv" | "sendonly" => "sendonly",
        _ => "inactive",
    }
}

/// Our direction for theirs (RFC 3264 6.1).
fn mirror(theirs: &str) -> &'static str {
    match theirs {
        "sendonly" => "recvonly",
        "recvonly" => "sendonly",
        "inactive" => "inactive",
        _ => "sendrecv",
    }
}

impl Phone {
    pub fn new(cfg: Config, now: Time) -> Phone {
        let mut sim = Sim::new(&cfg.imsi, &cfg.ki, &cfg.opc).expect("a valid SIM");
        sim.sqn = cfg.sqn;
        let (mcc, mnc) = sim.plmn(cfg.mnc_len);
        let mnc3 = format!("{mnc:0>3}");
        let nai = format!("0{}@nai.epc.mnc{mnc3}.mcc{mcc}.3gppnetwork.org", cfg.imsi);
        let domain = format!("ims.mnc{mnc3}.mcc{mcc}.3gppnetwork.org");
        Phone {
            impu: format!("sip:{}@{domain}", cfg.imsi),
            tunnel: Tunnel::new(nai, now), cfg, sim, net: None, domain, number: String::new(), service_route: vec![],
            reg: Reg::None, flow: None, verify: None, reg_call_id: sip_token(), reg_cseq: 0, reg_tag: sip_token(), call: None, parked: vec![], focus_shown: None, front: None, hidden: vec![], next_call: 1, txs: vec![],
            answered: VecDeque::new(), sending: vec![], next_text: 1, rp_ref: crate::base::crypto::random::<1>()[0], tp_mr: 0,
            concat_ref: crate::base::crypto::random::<1>()[0], parts: HashMap::new(), events: VecDeque::new(), now,
        }
    }

    pub fn registered(&self) -> bool {
        matches!(self.reg, Reg::Done { .. })
    }

    pub fn number(&self) -> &str {
        &self.number
    }

    /// The call in front.
    pub fn call_state(&self) -> Option<(CallId, CallState)> {
        self.call.as_ref().map(|c| (c.id, c.state))
    }

    /// Every call, the one in front first.
    pub fn calls(&self) -> Vec<(CallId, CallState)> {
        self.call.iter().chain(&self.parked).filter(|c| !c.cancelled).map(|c| (c.id, c.state)).collect()
    }

    /// Runs `f` with call `id` in front, and puts back the one that was; None if there's no such
    /// call. What `f` does to "the call" is done to that one (it may end it).
    fn on_call<R>(&mut self, id: CallId, f: impl FnOnce(&mut Phone) -> R) -> Option<R> {
        if self.call.as_ref().is_some_and(|c| c.id == id) {
            return Some(f(self));
        }
        let i = self.parked.iter().position(|c| c.id == id)?;
        let before = self.call.replace(self.parked.remove(i));
        let hid = before.as_ref().map(|c| c.rtp_port);
        self.hidden.extend(hid);
        let r = f(self);
        if hid.is_some() {
            self.hidden.pop();
        }
        // back where it was among the others, so their order means something
        if let Some(c) = std::mem::replace(&mut self.call, before) {
            let at = i.min(self.parked.len());
            self.parked.insert(at, c);
        }
        Some(r)
    }

    /// Runs `f` with no call in front: a call it starts is parked.
    fn aside<R>(&mut self, f: impl FnOnce(&mut Phone) -> R) -> R {
        let before = self.call.take();
        let hid = before.as_ref().map(|c| c.rtp_port);
        self.hidden.extend(hid);
        let r = f(self);
        if hid.is_some() {
            self.hidden.pop();
        }
        if let Some(c) = std::mem::replace(&mut self.call, before) {
            self.parked.push(c);
        }
        r
    }

    fn ids(&self) -> Vec<CallId> {
        self.call.iter().chain(&self.parked).map(|c| c.id).collect()
    }

    /// Brings call `id` to the front; the one there is parked.
    fn bring(&mut self, id: CallId) -> bool {
        if self.call.as_ref().is_some_and(|c| c.id == id) {
            return true;
        }
        let Some(i) = self.parked.iter().position(|c| c.id == id) else { return false };
        let c = self.parked.remove(i);
        if let Some(old) = self.call.replace(c) {
            self.parked.insert(i, old);
        }
        self.front = Some(id);
        true
    }

    /// Our RTP port for a new call: its sound, RTCP, video and video RTCP take four in a row,
    /// none of them another call's.
    fn free_port(&self) -> u16 {
        loop {
            let p = 30000 + 4 * (crate::base::crypto::random_spi() % 5000) as u16;
            if self.call.iter().chain(&self.parked).all(|c| c.rtp_port != p) && !self.hidden.contains(&p) {
                return p;
            }
        }
    }

    /// Puts the call in front on hold if it's up and not held already, for another.
    fn hold_front(&mut self) {
        if self.call.as_ref().is_some_and(|c| c.state == CallState::Talking && !c.held) {
            let _ = self.set_hold(true);
        }
    }

    /// For another call: the one in front goes on hold, or if we're still dialling it, it's
    /// cancelled (else it could be answered behind our back, and not on hold).
    fn leave_front(&mut self) {
        if self.call.as_ref().is_some_and(|c| c.state == CallState::Calling) {
            self.hang_up();
        } else {
            self.hold_front();
        }
    }

    /// Answers a ringing call: the one in front, or one waiting while we're in another call,
    /// which is put on hold.
    pub fn answer_call(&mut self, id: CallId, video: bool) -> Result<(), String> {
        if !self.calls().iter().any(|c| c.0 == id && c.1 == CallState::Incoming) {
            return Err("no such call ringing".into());
        }
        if self.call.as_ref().is_some_and(|c| c.id != id) {
            self.leave_front();
        }
        self.bring(id);
        self.answer_with(video)
    }

    /// Ends one call, whichever it is.
    pub fn hang_up_call(&mut self, id: CallId) {
        self.on_call(id, |p| p.hang_up());
    }

    /// Brings a call to the front and off hold; the one there goes on hold.
    pub fn swap_to(&mut self, id: CallId) -> Result<(), String> {
        if !self.calls().iter().any(|c| c.0 == id && c.1 == CallState::Talking) {
            return Err("no such call".into());
        }
        if self.call.as_ref().is_some_and(|c| c.id != id) {
            self.leave_front();
        }
        self.bring(id);
        self.set_hold(false)
    }

    /// Once the call in front has ended, the next one comes forward (still on hold, if it is),
    /// one that's up before one ringing; and the page hears which is in front.
    fn refocus(&mut self) {
        if self.call.is_none() {
            let up = self.parked.iter().position(|c| c.state == CallState::Talking && !c.cancelled);
            if let Some(i) = up.or_else(|| self.parked.iter().position(|c| !c.cancelled)) {
                self.call = Some(self.parked.remove(i));
            }
        }
        let now = self.call.as_ref().map(|c| c.id);
        self.front = now;
        if self.focus_shown != Some(now) {
            self.focus_shown = Some(now);
            self.events.push_back(Event::Focus { call: now });
        }
    }

    /// A datagram for the ePDG: its port (500 or 4500) and the data.
    pub fn take_output(&mut self) -> Option<(u16, Vec<u8>)> {
        self.flush();
        self.tunnel.out.pop_front()
    }

    /// Puts what the inner network wants to send into the tunnel.
    fn flush(&mut self) {
        if let Some(n) = &mut self.net {
            n.poll(self.now);
            for p in n.out.drain(..) {
                self.tunnel.send_packet(self.now, &p);
            }
        }
    }

    /// Goes offline: deregisters if it can, and closes the tunnel.
    pub fn shut_down(&mut self) {
        // hang-ups first, while we're still registered, and out before the tunnel closes
        for id in self.ids() {
            self.hang_up_call(id);
        }
        self.flush();
        if self.registered() {
            self.register(0);
            self.flush();
        }
        self.tunnel.close();
        self.net = None;
        (self.reg, self.flow, self.verify) = (Reg::None, None, None);
    }

    pub fn reconnect(&mut self, now: Time) {
        self.now = now;
        self.tunnel.reconnect(now);
    }

    // ---------------------------------------------------------------- input

    pub fn receive(&mut self, now: Time, port: u16, d: &[u8]) {
        self.now = now;
        self.tunnel.receive(now, port, d, &mut self.sim);
        self.tunnel_events();
    }

    pub fn poll(&mut self, now: Time) {
        self.now = now;
        self.tunnel.poll(now);
        self.tunnel_events();
        if let Some(n) = &mut self.net {
            n.poll(now);
        }
        self.inner();
        self.timers();
        for id in self.ids() {
            self.on_call(id, |p| {
                p.call_timers();
                p.settle();
                p.video_tick();
            });
        }
        self.merge_now();
        self.refocus();
        self.flush();
    }

    fn tunnel_events(&mut self) {
        while let Some(e) = self.tunnel.events.pop_front() {
            match e {
                ike::Event::Sqn => self.events.push_back(Event::Sqn(self.sim.sqn)),
                ike::Event::Up { address, pcscf, .. } => {
                    self.events.push_back(Event::Status(format!("connected, address {address}")));
                    self.net = Some(Net::new(address, pcscf[0], self.now));
                    (self.reg, self.flow, self.verify) = (Reg::None, None, None);
                    self.register(EXPIRES);
                }
                ike::Event::Down { why } => {
                    self.events.push_back(Event::Status(format!("disconnected: {why}")));
                    self.lost(&why);
                }
                ike::Event::Packet(p) => {
                    if let Some(n) = &mut self.net {
                        n.receive(self.now, p);
                    }
                }
            }
        }
        self.inner();
    }

    /// The tunnel is gone: so are the registration, the call and the transactions.
    fn lost(&mut self, why: &str) {
        if self.registered() || self.flow.is_some() {
            self.events.push_back(Event::Unregistered { why: why.into() });
        }
        for c in self.call.take().into_iter().chain(self.parked.drain(..)) {
            c.v.log_end();
            self.events.push_back(Event::Ended { call: c.id, why: "the connection was lost".into() });
        }
        for s in self.sending.drain(..) {
            self.events.push_back(Event::TextSent { id: s.id, ok: false, why: "the connection was lost".into() });
        }
        self.net = None;
        self.txs.clear();
        self.reg = Reg::None;
        (self.flow, self.verify) = (None, None);
    }

    fn inner(&mut self) {
        loop {
            let Some(n) = &mut self.net else { return };
            if let Some((o, d)) = n.sip.pop_front() {
                if let Some(m) = Msg::parse(&d) {
                    self.sip(m, o);
                }
                continue;
            }
            if let Some((port, _, _, d)) = n.udp.pop_front() {
                let owner = self.call.iter().chain(&self.parked).find(|c| (c.rtp_port..c.rtp_port + 4).contains(&port)).map(|c| c.id);
                if let Some(id) = owner {
                    self.on_call(id, |p| p.media_in(port, &d));
                }
                continue;
            }
            return;
        }
    }

    /// A packet for the call in front's sound or video, or their RTCP.
    fn media_in(&mut self, port: u16, d: &[u8]) {
        {
            {
                if let Some(c) = &mut self.call {
                    if port == c.rtp_port {
                        let rate = c.codec.as_ref().map_or(16000, |k| k.rate());
                        c.v.sound_in.packet(&d, self.now, rate);
                        if let (Some(codec), None) = (&c.codec, &c.stream) {
                            c.stream = Some(Stream::new(codec.clone()));
                        }
                        if let Some(s) = &mut c.stream {
                            s.receive(&d);
                        }
                    } else if port == c.rtp_port + 1 {
                        c.v.sound_in.rtcp(&d, self.now);
                    } else if port == c.v.port {
                        if let Some(k) = &c.v.codec {
                            c.v.video_in.packet(&d, self.now, 90_000);
                            c.v.rx.get_or_insert_with(|| Depacketizer::new(k.pt, k.cvo)).receive(&d);
                        }
                    } else if port == c.v.port + 1 && {
                        c.v.video_in.rtcp(&d, self.now);
                        video::wants_key(&d)
                    } {
                        c.v.asked += 1;
                        if c.v.sending() && c.v.out.len() < 8 {
                            c.v.out.push_back(video::Out::KeyFrame);
                        }
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------------- sending SIP

    fn via(&self, tcp: bool) -> (String, String) {
        let branch = format!("z9hG4bK{}", sip_token());
        let n = self.net.as_ref().unwrap();
        let port = n.sec().map_or(5060, |s| s.us);
        (format!("SIP/2.0/{} [{}]:{port};branch={branch};rport", if tcp { "TCP" } else { "UDP" }, n.me), branch)
    }

    fn contact(&self) -> String {
        let n = self.net.as_ref().unwrap();
        format!("<sip:{}@[{}]:{}>", self.cfg.imsi, n.me, n.sec().map_or(5060, |s| s.us))
    }

    /// Our Contact in a call: MMTel, and video (RFC 3840), always: phones offer to add video to a
    /// call only when the other side's Contact says it can (GSMA IR.94 2.2.1).
    fn call_contact(&self) -> String {
        format!("{};{MMTEL};video", self.contact())
    }

    fn outbound_route(&self) -> Vec<String> {
        let n = self.net.as_ref().unwrap();
        let mut r = vec![format!("<sip:[{}]:{};lr>", n.pcscf, n.sec().map_or(5060, |s| s.ps))];
        r.extend(self.service_route.iter().cloned());
        r
    }

    /// Sends a request and keeps it until it's answered.
    fn send(&mut self, mut m: Msg, purpose: Purpose) -> String {
        let Some(_) = &self.net else { return String::new() };
        // RFC 3261 18.1.1: TCP when it's within 200 bytes of the MTU
        let big = m.build().len() + 120 > 1300;
        let (via, branch) = self.via(big);
        m.headers.insert(0, ("Via".into(), via));
        let data = m.build();
        let method = m.method().to_string();
        let invite = method == "INVITE";
        self.net.as_mut().unwrap().send_request(self.now, &data, big);
        let interval = if big { Time::MAX / 4 } else { T1 };
        self.txs.push(ClientTx {
            branch: branch.clone(), method, data, next: self.now.saturating_add(interval), interval, deadline: self.now + TIMEOUT,
            proceeding: false, purpose,
        });
        let _ = invite;
        branch
    }

    fn respond(&mut self, req: &Msg, o: &Origin, code: u16, reason: &str, tag: Option<&str>, extra: &[(&str, String)], body: Option<(&str, Vec<u8>)>) {
        let mut r = Msg::response(req, code, reason);
        if let Some(t) = tag {
            if code > 100 && req.tag("To").is_none() {
                if let Some(h) = r.headers.iter_mut().find(|h| h.0.eq_ignore_ascii_case("To")) {
                    h.1 = format!("{};tag={t}", h.1);
                }
            }
        }
        if (101..300).contains(&code) {
            for rr in req.values("Record-Route") {
                r.add("Record-Route", rr.to_string());
            }
        }
        for (n, v) in extra {
            r.add(n, v.clone());
        }
        if let Some((ct, b)) = body {
            r.add("Content-Type", ct);
            r.body = b;
        }
        let data = r.build();
        if let Some(n) = &mut self.net {
            n.send_response(self.now, o, &data);
        }
        self.remember(req, data, o);
    }

    /// Keeps our latest answer to a request, for when it comes again.
    fn remember(&mut self, req: &Msg, data: Vec<u8>, o: &Origin) {
        if req.method() == "ACK" {
            return;
        }
        let branch = req.get("Via").and_then(|v| sip::param(v, "branch")).unwrap_or("").to_string();
        self.answered.retain(|a| !(a.0 == branch && a.1 == req.method()));
        self.answered.push_back((branch, req.method().to_string(), data, o.clone()));
        if self.answered.len() > 64 {
            self.answered.pop_front();
        }
    }

    fn request(&self, method: &str, uri: &str, to: &str, call_id: &str, cseq: u32, from_tag: &str) -> Msg {
        let mut m = Msg::request(method, uri);
        m.add("Max-Forwards", "70");
        for r in self.outbound_route() {
            m.add("Route", r);
        }
        m.add("From", format!("<{}>;tag={from_tag}", self.impu));
        m.add("To", to.to_string());
        m.add("Call-ID", call_id.to_string());
        m.add("CSeq", format!("{cseq} {method}"));
        m.add("P-Preferred-Identity", format!("<{}>", self.impu));
        m.add("P-Access-Network-Info", "IEEE-802.11");
        m.add("User-Agent", "easyims-phone");
        m
    }

    fn in_dialog(&self, d: &mut Dialog, method: &str) -> Msg {
        if method != "ACK" && method != "CANCEL" {
            d.cseq += 1;
        }
        let mut m = Msg::request(method, &d.target);
        m.add("Max-Forwards", "70");
        for r in &d.routes {
            m.add("Route", r.clone());
        }
        m.add("From", format!("{};tag={}", d.local, d.local_tag));
        m.add("To", if d.remote_tag.is_empty() { d.remote.clone() } else { format!("{};tag={}", d.remote, d.remote_tag) });
        m.add("Call-ID", d.call_id.clone());
        m.add("CSeq", format!("{} {method}", d.cseq));
        m.add("User-Agent", "easyims-phone");
        m
    }

    // ---------------------------------------------------------------- registration

    fn empty_auth(&self) -> String {
        format!("Digest username=\"{}@{}\",realm=\"{}\",uri=\"sip:{}\",nonce=\"\",response=\"\"", self.cfg.imsi, self.domain, self.domain, self.domain)
    }

    /// Sends a REGISTER: the first, a refresh, or the answer to a challenge.
    fn register(&mut self, expires: u64) {
        if self.net.is_none() {
            return;
        }
        let empty = self.empty_auth();
        let verify = self.verify.clone();
        let f = self.flow.get_or_insert_with(|| Flow { offer: Offer::new(), auth: empty, verify, expires, tries: 0 });
        f.tries += 1;
        f.expires = expires;
        if f.tries > 4 {
            self.flow = None;
            self.reg = Reg::Wait(self.now + 60_000);
            self.events.push_back(Event::Unregistered { why: "registration keeps failing".into() });
            return;
        }
        let (auth, client, verify) = (f.auth.clone(), f.offer.header(), f.verify.clone());
        self.reg_cseq += 1;
        let n = self.net.as_ref().unwrap();
        let mut m = Msg::request("REGISTER", &format!("sip:{}", self.domain));
        m.add("Max-Forwards", "70");
        m.add("Route", format!("<sip:[{}]:{};lr>", n.pcscf, n.sec().map_or(5060, |s| s.ps)));
        m.add("From", format!("<sip:{}@{}>;tag={}", self.cfg.imsi, self.domain, self.reg_tag));
        m.add("To", format!("<sip:{}@{}>", self.cfg.imsi, self.domain));
        m.add("Call-ID", self.reg_call_id.clone());
        m.add("CSeq", format!("{} REGISTER", self.reg_cseq));
        m.add("Contact", format!("{};{MMTEL};+g.3gpp.smsip;video", self.contact()));
        m.add("Expires", expires.to_string());
        m.add("Authorization", auth);
        m.add("Supported", "path,sec-agree");
        m.add("Require", "sec-agree");
        m.add("Proxy-Require", "sec-agree");
        m.add("Security-Client", client);
        if let Some(v) = verify {
            m.add("Security-Verify", v);
        }
        m.add("Allow", "INVITE,ACK,CANCEL,BYE,PRACK,UPDATE,MESSAGE,OPTIONS,NOTIFY,INFO");
        m.add("P-Access-Network-Info", "IEEE-802.11");
        m.add("User-Agent", "easyims-phone");
        self.send(m, Purpose::Register);
    }

    fn register_answer(&mut self, r: &Msg) {
        match r.code() {
            100..=199 => {}
            200..=299 => {
                let expires = self.flow.as_ref().map_or(EXPIRES, |f| f.expires);
                let granted = r.values("Contact").iter().find_map(|c| sip::param(sip::after_uri(c), "expires").and_then(|e| e.parse::<u64>().ok()))
                    .or_else(|| r.get("Expires").and_then(|e| e.parse().ok())).unwrap_or(expires)
                    // never longer than we asked for
                    .min(expires);
                if let Some(f) = self.flow.take() {
                    if f.verify.is_some() {
                        self.verify = f.verify;
                    }
                }
                if expires == 0 || granted == 0 {
                    self.reg = Reg::None;
                    self.events.push_back(Event::Unregistered { why: "signed out".into() });
                    return;
                }
                self.service_route = r.values("Service-Route").iter().map(|s| s.to_string()).collect();
                let uris: Vec<String> = r.values("P-Associated-URI").iter().map(|u| uri_in(u)).collect();
                if let Some(sip_uri) = uris.iter().find(|u| u.starts_with("sip:")) {
                    self.impu = sip_uri.clone();
                }
                if let Some(u) = uris.iter().find(|u| u.starts_with("tel:")).or(uris.first()) {
                    self.number = sip::user(u).to_string();
                }
                let was = self.registered();
                self.reg = Reg::Done { until: self.now + granted * 1000, refresh: self.now + granted * 500 };
                if !was {
                    self.events.push_back(Event::Registered { number: self.number.clone() });
                }
            }
            401 => self.challenge(r),
            code => {
                self.flow = None;
                self.reg = Reg::Wait(self.now + 30_000);
                self.events.push_back(Event::Unregistered { why: format!("registration refused: {code}") });
            }
        }
    }

    fn challenge(&mut self, r: &Msg) {
        let Some(f) = &self.flow else { return };
        let offer = f.offer.clone();
        let www = r.get("WWW-Authenticate").unwrap_or("").to_string();
        let raw = sip::digest(&www, "nonce").map(|n| n.to_string()).and_then(|n| Some((B64.decode(&n).ok()?, n)));
        let Some((raw, nonce)) = raw.filter(|r| r.0.len() >= 32) else {
            self.flow = None;
            self.reg = Reg::Wait(self.now + 30_000);
            self.events.push_back(Event::Unregistered { why: "a challenge we can't read".into() });
            return;
        };
        let realm = sip::digest(&www, "realm").unwrap_or(&self.domain).to_string();
        let user = format!("{}@{}", self.cfg.imsi, self.domain);
        let uri = format!("sip:{}", self.domain);
        let head = format!("Digest username=\"{user}\",realm=\"{realm}\",uri=\"{uri}\",nonce=\"{nonce}\",algorithm=AKAv1-MD5");
        match self.sim.authenticate(&raw[..16], &raw[16..32]) {
            Answer::BadMac => {
                self.flow = None;
                self.reg = Reg::Wait(self.now + 60_000);
                self.events.push_back(Event::Unregistered { why: "the IMS network failed the SIM's check".into() });
            }
            Answer::Sync { auts } => {
                // the same offer again, with AUTS: the network will challenge once more
                self.flow.as_mut().unwrap().auth = format!("{head},response=\"\",auts=\"{}\"", B64.encode(auts));
                self.register(self.flow.as_ref().unwrap().expires);
            }
            Answer::Ok { res, ck, ik } => {
                self.events.push_back(Event::Sqn(self.sim.sqn));
                let md5 = |s: &[u8]| crate::base::util::hex(&crate::base::crypto::md5(s));
                let a1 = md5(&[format!("{user}:{realm}:").as_bytes(), &res].concat());
                let a2 = md5(format!("REGISTER:{uri}").as_bytes());
                let cnonce = sip_token();
                let auth = if sip::digest(&www, "qop").is_some() {
                    let d = md5(format!("{a1}:{nonce}:00000001:{cnonce}:auth:{a2}").as_bytes());
                    format!("{head},qop=auth,nc=00000001,cnonce=\"{cnonce}\",response=\"{d}\"")
                } else {
                    format!("{head},response=\"{}\"", md5(format!("{a1}:{nonce}:{a2}").as_bytes()))
                };
                let servers: Vec<String> = r.values("Security-Server").iter().map(|s| s.to_string()).collect();
                let Some(sa) = servers.iter().find_map(|s| offer.agree(s, &ck, &ik)) else {
                    self.flow = None;
                    self.reg = Reg::Wait(self.now + 60_000);
                    self.events.push_back(Event::Unregistered { why: "the P-CSCF chose IPsec algorithms we don't have".into() });
                    return;
                };
                self.net.as_mut().unwrap().add_sec(sa);
                let f = self.flow.as_mut().unwrap();
                f.auth = auth;
                f.verify = Some(servers.join(", "));
                let e = f.expires;
                self.register(e);
            }
        }
    }

    // ---------------------------------------------------------------- incoming SIP

    fn sip(&mut self, m: Msg, o: Origin) {
        // about a call that isn't in front: with it in front for the while
        let call_id = m.get("Call-ID").unwrap_or("");
        if let Some(id) = self.parked.iter().find(|c| c.d.call_id == call_id).map(|c| c.id) {
            self.on_call(id, |p| p.sip_here(m, o));
            return;
        }
        self.sip_here(m, o)
    }

    fn sip_here(&mut self, m: Msg, o: Origin) {
        // the other side's video SDP, for the log: what it asked for is often the answer
        let body = String::from_utf8_lossy(&m.body);
        if let Some(at) = body.find("m=video") {
            let what = if m.code() > 0 { format!("{} to {}", m.code(), m.cseq().map_or(String::new(), |c| c.1.to_string())) } else { m.method().to_string() };
            let start = body[..at].rfind("m=audio").unwrap_or(at);
            crate::log!("their SDP ({what}): {}", body[start..].trim_end().replace("\r\n", " | "));
        }
        if m.code() > 0 {
            return self.response(m);
        }
        // a request we already answered: answer it again
        let branch = m.get("Via").and_then(|v| sip::param(v, "branch")).unwrap_or("").to_string();
        if m.method() != "ACK" {
            if let Some(a) = self.answered.iter().find(|a| a.0 == branch && a.1 == m.method()) {
                let (data, o) = (a.2.clone(), a.3.clone());
                if let Some(n) = &mut self.net {
                    n.send_response(self.now, &o, &data);
                }
                return;
            }
        }
        match m.method() {
            "INVITE" => self.invite(m, o),
            "ACK" => self.ack(&m),
            "CANCEL" => self.cancel(&m, &o),
            "BYE" => self.bye(&m, &o),
            "PRACK" => self.respond(&m, &o, 200, "OK", None, &[], None),
            "UPDATE" => self.update(&m, &o),
            "MESSAGE" => self.message(&m, &o),
            "OPTIONS" | "NOTIFY" | "INFO" => self.respond(&m, &o, 200, "OK", Some(&sip_token()), &[], None),
            _ => self.respond(&m, &o, 405, "Method Not Allowed", Some(&sip_token()), &[("Allow", "INVITE,ACK,CANCEL,BYE,PRACK,UPDATE,MESSAGE,OPTIONS,NOTIFY,INFO".into())], None),
        }
    }

    fn ours(&self, m: &Msg) -> bool {
        self.call.as_ref().is_some_and(|c| c.d.call_id == m.get("Call-ID").unwrap_or(""))
    }

    fn response(&mut self, r: Msg) {
        let branch = r.get("Via").and_then(|v| sip::param(v, "branch")).unwrap_or("").to_string();
        let Some(i) = self.txs.iter().position(|t| t.branch == branch && t.method == r.method()) else {
            // a 2xx to our INVITE again: ACK it again
            if r.method() == "INVITE" && (200..300).contains(&r.code()) && self.ours(&r) {
                self.send_ack(&r);
            }
            return;
        };
        let code = r.code();
        let purpose = Some(self.txs[i].purpose.clone());
        if code < 200 {
            let t = &mut self.txs[i];
            if !t.proceeding && t.method == "INVITE" {
                // it rings: give it as long as the network would, and a little more
                t.deadline = self.now + RING + TIMEOUT;
            }
            t.proceeding = true;
            t.next = Time::MAX;
        } else {
            self.txs.remove(i);
        }
        match purpose {
            Some(Purpose::Register) => self.register_answer(&r),
            Some(Purpose::Invite(id)) => self.invite_answer(id, &r),
            Some(Purpose::Reinvite(id)) => self.reinvite_answer(id, &r),
            Some(Purpose::Text(id)) => {
                if code >= 300 {
                    self.text_failed(id, &format!("refused: {code}"));
                }
            }
            _ => {}
        }
    }

    // ---------------------------------------------------------------- calls: outgoing

    /// Calls a number. Emergency numbers are refused.
    pub fn dial(&mut self, number: &str) -> Result<CallId, String> {
        self.dial_with(number, false)
    }

    /// Calls a number, with video or without.
    pub fn dial_with(&mut self, number: &str, video: bool) -> Result<CallId, String> {
        let number = number.trim();
        if is_emergency(number) {
            return Err("emergency calls are not possible with easyims".into());
        }
        if !number.chars().all(|c| c.is_ascii_digit() || "+*#".contains(c)) || number.is_empty() || number.len() > 20 {
            return Err("not a phone number".into());
        }
        let uri = if number.starts_with('+') { format!("tel:{number}") } else { format!("sip:{number}@{};user=phone", self.domain) };
        self.start_call(uri, video, vec![])
    }

    /// Merges the calls that are up into a conference (TS 24.147): a call to the conference
    /// factory, which the calls are then REFERred to. The network ends them as they join.
    /// With a conference of ours up already, the other calls join it instead.
    pub fn merge(&mut self) -> Result<CallId, String> {
        let all: Vec<&Call> = self.call.iter().chain(&self.parked).filter(|c| !c.cancelled && c.state == CallState::Talking).collect();
        let conf = all.iter().find(|c| c.conference).map(|c| c.id);
        let up: Vec<CallId> = all.iter().filter(|c| !c.conference).map(|c| c.id).collect();
        match conf {
            Some(id) if !up.is_empty() => {
                // the others go on hold (one still ringing out is cancelled), the conference
                // comes forward
                if self.call.as_ref().is_some_and(|c| c.id != id) {
                    self.leave_front();
                }
                self.bring(id);
                let _ = self.set_hold(false);
                let c = self.call.as_mut().unwrap();
                c.merge = up;
                c.merge_from = Some(self.now);
                Ok(id)
            }
            None if up.len() >= 2 => {
                let uri = format!("sip:mmtel@conf-factory.{}", self.domain);
                self.start_call(uri, false, up)
            }
            _ => Err("merging needs two calls".into()),
        }
    }

    /// REFERs the calls a conference of ours is waiting for, once each is settled: no
    /// re-INVITE of its own going on (its hold), else the network's UPDATE could cross it. Not
    /// in on_call: all calls are where they belong.
    fn merge_now(&mut self) {
        let now = self.now;
        let all: Vec<&Call> = self.call.iter().chain(&self.parked).collect();
        let busy = |id: CallId| all.iter().find(|c| c.id == id).is_some_and(|c| c.reinviting.is_some() || c.reinvite_due.is_some() || c.ok.is_some());
        let ready: Vec<(CallId, Vec<String>)> = all.iter()
            .filter(|c| c.conference && c.state == CallState::Talking && !c.merge.is_empty())
            .filter(|c| c.merge.iter().all(|i| !busy(*i)) || c.merge_from.is_some_and(|t| now >= t + 10_000))
            .map(|c| (c.id, c.merge.iter().filter_map(|i| all.iter().find(|o| o.id == *i && o.state == CallState::Talking && !o.cancelled)).map(|o| self.refer_to(o)).collect()))
            .collect();
        for (id, targets) in ready {
            self.on_call(id, |p| {
                p.call.as_mut().unwrap().merge.clear();
                for to in targets {
                    let mut d = p.call.as_ref().unwrap().d.clone();
                    let mut m = p.in_dialog(&mut d, "REFER");
                    m.add("Refer-To", to).add("Referred-By", format!("<{}>", p.impu)).add("Contact", p.call_contact());
                    p.call.as_mut().unwrap().d = d;
                    p.send(m, Purpose::InDialog);
                }
            });
        }
    }

    /// Refer-To for one of our calls: the other phone's SIP URI with Replaces naming the call
    /// (RFC 3891: its tags as the other phone has them). A tel: URI can't carry headers, so it
    /// becomes sip:...;user=phone.
    fn refer_to(&self, o: &Call) -> String {
        let replaces = format!("{};to-tag={};from-tag={}", o.d.call_id, o.d.remote_tag, o.d.local_tag);
        let uri = uri_in(&o.d.remote);
        let uri = match uri.strip_prefix("tel:") {
            Some(n) => format!("sip:{}@{};user=phone", n.split(';').next().unwrap_or(n), self.domain),
            None => uri.split('?').next().unwrap_or(&uri).to_string(),
        };
        format!("<{uri}?Replaces={}>", escape(&replaces))
    }

    /// Calls a URI; the call we're in waits on hold.
    fn start_call(&mut self, uri: String, video: bool, merge: Vec<CallId>) -> Result<CallId, String> {
        if !self.registered() {
            return Err("not registered".into());
        }
        if self.call.as_ref().is_some_and(|c| c.state != CallState::Talking) || self.parked.iter().any(|c| c.state == CallState::Calling && !c.cancelled) {
            return Err("already calling".into());
        }
        // a conference takes the place of the calls it merges
        if self.calls().len() >= MAX_CALLS + usize::from(!merge.is_empty()) {
            return Err("too many calls".into());
        }
        // the call we're in waits on hold
        self.hold_front();
        if let Some(c) = self.call.take() {
            self.parked.push(c);
        }
        let id = self.next_call;
        self.next_call += 1;
        let d = Dialog {
            call_id: sip_token(), local_tag: sip_token(), remote_tag: String::new(), local: format!("<{}>", self.impu),
            remote: format!("<{uri}>"), cseq: 1, target: uri.clone(), routes: self.outbound_route(),
        };
        let rtp_port = self.free_port();
        let c = Call {
            id, state: CallState::Calling, outgoing: true, d, invite: Msg::request("INVITE", &uri), invite_origin: None, rtp_port,
            session: u64::from(crate::base::crypto::random_spi()), version: 1, codec: None, target: None, direction: "sendrecv", stream: None,
            answered_early: false, preconditions: false, remote_ready: true, rseq: 0, ok: None, since: self.now, cancelled: false,
            pracked: vec![], ringing_sent: false, lines: vec![], v: Video { cap: self.cfg.video_level, ..Video::new(rtp_port + 2, video) }, reinvite_due: None, reinviting: None, held: false, hold_sent: false, hold_agreed: false, hold_shown: None, conference: false, merge, merge_from: None,
        };
        let mut m = self.request("INVITE", &uri, &c.d.remote, &c.d.call_id, 1, &c.d.local_tag);
        m.add("Contact", self.call_contact());
        m.add("Supported", "100rel");
        m.add("Allow", "INVITE,ACK,CANCEL,BYE,PRACK,UPDATE,MESSAGE,OPTIONS,NOTIFY,INFO");
        m.add("Accept-Contact", "*;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"");
        m.add("P-Preferred-Service", "urn:urn-7:3gpp-service.ims.icsi.mmtel");
        m.add("Content-Type", "application/sdp");
        self.call = Some(c);
        self.front = Some(id);
        m.body = self.our_sdp(false);
        self.call.as_mut().unwrap().invite = m.clone();
        let branch = self.send(m, Purpose::Invite(id));
        // keep the INVITE as sent, with its Via, for CANCEL
        if let Some(t) = self.txs.iter().find(|t| t.branch == branch) {
            if let (Some(c), Some(sent)) = (&mut self.call, Msg::parse(&t.data)) {
                c.invite = sent;
            }
        }
        Ok(id)
    }

    fn invite_answer(&mut self, id: CallId, r: &Msg) {
        let Some(c) = self.call.as_mut().filter(|c| c.id == id) else {
            if (200..300).contains(&r.code()) {
                self.send_ack(r);
            }
            return;
        };
        let code = r.code();
        if code > 100 && c.d.remote_tag.is_empty() {
            c.d.remote_tag = r.tag("To").unwrap_or("").to_string();
            if let Some(t) = r.get("Contact") {
                c.d.target = uri_in(t);
            }
            let mut rr: Vec<String> = r.values("Record-Route").iter().map(|s| s.to_string()).collect();
            rr.reverse();
            if !rr.is_empty() {
                c.d.routes = rr;
            }
        }
        if !r.body.is_empty() {
            let ct = r.get("Content-Type").unwrap_or("").to_ascii_lowercase();
            if let Some(remote) = Remote::parse(&r.body, &ct) {
                if c.codec.is_none() {
                    c.codec = remote.choose_among(self.cfg.audio);
                    c.stream = None;
                }
                c.target = remote.target().or(c.target);
                c.direction = mirror(&remote.direction);
                c.lines = remote.lines.clone();
                c.v.take(&remote, false);
            }
        }
        match code {
            100 => {}
            101..=199 => {
                if code == 180 || code == 183 {
                    self.events.push_back(Event::Ringing { call: id });
                }
                // reliable provisional responses get a PRACK
                let rseq = r.get("RSeq").and_then(|v| v.trim().parse::<u32>().ok());
                let c = self.call.as_mut().unwrap();
                if let (Some(rseq), true) = (rseq, r.values("Require").iter().any(|v| v.eq_ignore_ascii_case("100rel"))) {
                    if !c.pracked.contains(&rseq) {
                        c.pracked.push(rseq);
                        let mut d = c.d.clone();
                        let cseq = r.cseq().map_or(1, |x| x.0);
                        let mut m = self.in_dialog(&mut d, "PRACK");
                        m.add("RAck", format!("{rseq} {cseq} INVITE"));
                        self.call.as_mut().unwrap().d = d;
                        self.send(m, Purpose::InDialog);
                    }
                }
            }
            200..=299 => {
                self.send_ack(r);
                let c = self.call.as_mut().unwrap();
                if c.cancelled {
                    // answered while we were hanging up
                    let mut d = c.d.clone();
                    let m = self.in_dialog(&mut d, "BYE");
                    self.send(m, Purpose::InDialog);
                    self.call = None;
                    self.events.push_back(Event::Ended { call: id, why: "hung up".into() });
                    return;
                }
                if c.state != CallState::Talking {
                    c.state = CallState::Talking;
                    let codec = c.codec.as_ref().map_or("no common codec".into(), |x| x.name().to_string());
                    self.events.push_back(Event::Answered { call: id, codec });
                    if !c.merge.is_empty() {
                        (c.conference, c.merge_from) = (true, Some(self.now));
                    }
                }
            }
            _ => {
                // the transaction layer ACKs failures
                self.send_ack_failure(r);
                let why = match code {
                    486 | 600 => "busy".to_string(),
                    480 => "not available".to_string(),
                    404 | 604 => "no such number".to_string(),
                    487 => "cancelled".to_string(),
                    408 => "no answer".to_string(),
                    603 => "declined".to_string(),
                    c => format!("failed: {c}"),
                };
                self.call = None;
                self.events.push_back(Event::Ended { call: id, why });
            }
        }
    }

    /// ACK to a 2xx: a new transaction, in the dialog.
    fn send_ack(&mut self, r: &Msg) {
        let Some(c) = &mut self.call else { return };
        let mut d = c.d.clone();
        if d.remote_tag.is_empty() {
            d.remote_tag = r.tag("To").unwrap_or("").to_string();
        }
        let cseq = r.cseq().map_or(1, |x| x.0);
        let saved = d.cseq;
        d.cseq = cseq;
        let mut m = self.in_dialog(&mut d, "ACK");
        d.cseq = saved;
        let (via, _) = self.via(false);
        m.headers.insert(0, ("Via".into(), via));
        if let Some(n) = &mut self.net {
            n.send_request(self.now, &m.build(), false);
        }
    }

    /// ACK to a failure: same branch as the INVITE.
    fn send_ack_failure(&mut self, r: &Msg) {
        let Some(c) = &self.call else { return };
        let inv = c.invite.clone();
        self.ack_failure(&inv, r);
    }

    fn ack_failure(&mut self, inv: &Msg, r: &Msg) {
        let mut m = Msg::request("ACK", inv.uri());
        if let Some(v) = inv.get("Via") {
            m.add("Via", v.to_string());
        }
        m.add("Max-Forwards", "70");
        for rt in inv.values("Route") {
            m.add("Route", rt.to_string());
        }
        m.add("From", inv.get("From").unwrap_or("").to_string());
        m.add("To", r.get("To").unwrap_or("").to_string());
        m.add("Call-ID", inv.get("Call-ID").unwrap_or("").to_string());
        m.add("CSeq", format!("{} ACK", inv.cseq().map_or(1, |x| x.0)));
        if let Some(n) = &mut self.net {
            n.send_request(self.now, &m.build(), false);
        }
    }

    // ---------------------------------------------------------------- calls: incoming

    fn invite(&mut self, m: Msg, o: Origin) {
        let tag = sip_token();
        if self.ours(&m) {
            return self.reinvite(&m, &o);
        }
        if m.tag("To").is_some() {
            return self.respond(&m, &o, 481, "Call/Transaction Does Not Exist", None, &[], None);
        }
        if self.call.is_some() {
            // call waiting: it rings beside the call we're in
            if self.calls().len() >= MAX_CALLS {
                return self.respond(&m, &o, 486, "Busy Here", Some(&tag), &[], None);
            }
            return self.aside(|p| p.invite(m, o));
        }
        let ct = m.get("Content-Type").unwrap_or("").to_ascii_lowercase();
        let offer = if m.body.is_empty() { None } else { Remote::parse(&m.body, &ct) };
        let codec = offer.as_ref().and_then(|r| r.choose_among(self.cfg.audio));
        if offer.is_some() && codec.is_none() {
            return self.respond(&m, &o, 488, "Not Acceptable Here", Some(&tag), &[("Warning", "305 easyims-phone \"AMR or AMR-WB only\"".into())], None);
        }
        let id = self.next_call;
        self.next_call += 1;
        let from = m.get("From").unwrap_or("").to_string();
        // the network's word over the caller's: P-Asserted-Identity, tel: first, else From
        let pai = m.values("P-Asserted-Identity");
        let who = pai.iter().find(|v| sip::uri_of(v).starts_with("tel:")).or(pai.first()).copied().unwrap_or(&from);
        let caller = sip::number(sip::uri_of(who)).unwrap_or_else(|| sip::uri_of(who).to_string());
        let d = Dialog {
            call_id: m.get("Call-ID").unwrap_or("").to_string(), local_tag: tag.clone(), remote_tag: m.tag("From").unwrap_or("").to_string(),
            local: sip::split(m.get("To").unwrap_or(""), ';').first().map(|s| s.to_string()).unwrap_or_default(),
            remote: sip::split(&from, ';').first().map(|s| s.to_string()).unwrap_or_default(),
            cseq: crate::base::crypto::random_spi() % 10000, target: m.get("Contact").map(uri_in).unwrap_or_default(),
            routes: m.values("Record-Route").iter().map(|s| s.to_string()).collect(),
        };
        let preconditions = offer.as_ref().is_some_and(|r| r.preconditions)
            && (m.values("Supported").iter().chain(m.values("Require").iter()).any(|v| v.eq_ignore_ascii_case("precondition")));
        let mut c = Call {
            id, state: CallState::Incoming, outgoing: false, d, invite: m.clone(), invite_origin: Some(o.clone()),
            rtp_port: self.free_port(), session: u64::from(crate::base::crypto::random_spi()), version: 1,
            target: offer.as_ref().and_then(|r| r.target()), direction: mirror(offer.as_ref().map_or("", |r| &r.direction)), codec, stream: None, remote_ready: !preconditions || offer.as_ref().is_some_and(|r| r.ready),
            answered_early: false, preconditions, rseq: 0, ok: None, since: self.now, cancelled: false, pracked: vec![], ringing_sent: false,
            lines: vec![], v: Video::default(), reinvite_due: None, reinviting: None, held: false, hold_sent: false, hold_agreed: false, hold_shown: None, conference: false, merge: vec![], merge_from: None,
        };
        (c.v.port, c.v.cap) = (c.rtp_port + 2, self.cfg.video_level);
        if let Some(r) = &offer {
            // until they're answered, as if with the camera: an early answer then needn't change
            c.v.camera = true;
            c.lines = r.lines.clone();
            c.v.take(r, true);
        }
        let video = c.v.codec.is_some();
        self.call = Some(c);
        self.respond(&m, &o, 100, "Trying", None, &[], None);
        if preconditions {
            // our side is ready at once over Wi-Fi: say so in a reliable 183 with our answer
            let sdp = self.our_sdp(true);
            let rseq = self.next_rseq();
            self.respond(&m, &o, 183, "Session Progress", Some(&tag), &[
                ("Require", "100rel".into()), ("Require", "precondition".into()), ("RSeq", rseq.to_string()), ("Contact", self.call_contact()),
                ("Allow", "INVITE,ACK,CANCEL,BYE,PRACK,UPDATE,MESSAGE,OPTIONS,NOTIFY,INFO".into()),
            ], Some(("application/sdp", sdp)));
            self.call.as_mut().unwrap().answered_early = true;
        }
        self.ring_if_ready();
        self.events.push_back(Event::Incoming { call: id, from: caller, video });
    }

    fn next_rseq(&mut self) -> u32 {
        let c = self.call.as_mut().unwrap();
        c.rseq = if c.rseq == 0 { 1 + crate::base::crypto::random_spi() % 1000 } else { c.rseq + 1 };
        c.rseq
    }

    /// Our SDP: an answer if we have a codec, else an offer. Offers in a call keep its codecs.
    fn our_sdp(&mut self, answer: bool) -> Vec<u8> {
        let me = self.net.as_ref().unwrap().me;
        let c = self.call.as_mut().unwrap();
        let chosen = c.codec.clone().filter(|_| answer || c.state == CallState::Talking);
        let pre = if c.preconditions { Some(c.remote_ready) } else { None };
        let direction = match (answer, c.held) {
            (true, false) => c.direction,
            (true, true) => holding(c.direction),
            (false, false) => "sendrecv",
            (false, true) => "sendonly",
        };
        let (vcodec, lines) = (c.v.codec.clone(), c.lines.clone());
        let kbps = if self.cfg.video_kbps == 0 { super::sdp::VIDEO_KBPS } else { self.cfg.video_kbps };
        let level = if c.v.cap == 0 { super::sdp::VIDEO_LEVEL } else { c.v.cap };
        let video = match answer {
            // on hold, no pictures either way
            true => vcodec.as_ref().filter(|_| c.v.want).map(|k| OursVideo { port: c.v.port, level, kbps, chosen: Some(k), direction: if c.held { "inactive" } else { c.v.dir } }),
            false => c.v.want.then_some(OursVideo { port: c.v.port, level, kbps, chosen: vcodec.as_ref(), direction: if c.held { "inactive" } else if c.v.camera { "sendrecv" } else { "recvonly" } }),
        };
        let s = Ours { addr: me, port: c.rtp_port, session: c.session, version: c.version, chosen: chosen.as_ref(), audio: self.cfg.audio, preconditions: pre, direction, video, lines: &lines }.text();
        c.version += 1;
        s.into_bytes()
    }

    /// Sends 180 once preconditions are met.
    fn ring_if_ready(&mut self) {
        let Some(c) = &self.call else { return };
        if c.state != CallState::Incoming || c.ringing_sent || !c.remote_ready {
            return;
        }
        let (m, o, tag) = (c.invite.clone(), c.invite_origin.clone().unwrap(), c.d.local_tag.clone());
        self.call.as_mut().unwrap().ringing_sent = true;
        self.respond(&m, &o, 180, "Ringing", Some(&tag), &[("Contact", self.call_contact())], None);
    }

    /// Picks up a ringing call, without video.
    pub fn answer(&mut self) -> Result<(), String> {
        self.answer_with(false)
    }

    /// Picks up a ringing call. Without video, a video call's video is refused: in the answer,
    /// or if that went early, in a re-INVITE once the call is up.
    pub fn answer_with(&mut self, video: bool) -> Result<(), String> {
        // a call waiting while we're in another
        if self.call.as_ref().is_none_or(|c| c.state != CallState::Incoming) {
            if let Some(id) = self.parked.iter().find(|c| c.state == CallState::Incoming).map(|c| c.id) {
                return self.answer_call(id, video);
            }
        }
        let Some(c) = &mut self.call else { return Err("no call".into()) };
        if c.state != CallState::Incoming {
            return Err("not ringing".into());
        }
        if !video && c.v.want {
            (c.v.camera, c.v.want) = (false, false);
            if c.answered_early {
                c.reinvite_due = Some(0);
            } else {
                c.v.stop();
            }
        }
        let c = &*c;
        let (m, o, tag, early) = (c.invite.clone(), c.invite_origin.clone().unwrap(), c.d.local_tag.clone(), c.answered_early);
        // the answer if it hasn't gone yet; an offer if they didn't make one
        let body = if early { None } else { Some(("application/sdp", self.our_sdp(self.call.as_ref().unwrap().codec.is_some()))) };
        let mut r = Msg::response(&m, 200, "OK");
        if let Some(h) = r.headers.iter_mut().find(|h| h.0.eq_ignore_ascii_case("To")) {
            if !h.1.contains("tag=") {
                h.1 = format!("{};tag={tag}", h.1);
            }
        }
        for rr in m.values("Record-Route") {
            r.add("Record-Route", rr.to_string());
        }
        r.add("Contact", self.call_contact());
        r.add("Supported", "100rel");
        if let Some((ct, b)) = body {
            r.add("Content-Type", ct);
            r.body = b;
        }
        let data = r.build();
        if let Some(n) = &mut self.net {
            n.send_response(self.now, &o, &data);
        }
        self.remember(&m, data.clone(), &o);
        let c = self.call.as_mut().unwrap();
        c.ok = Some((data, o, self.now + T1, T1, self.now + TIMEOUT));
        c.state = CallState::Talking;
        let (id, codec) = (c.id, c.codec.as_ref().map_or("".into(), |x| x.name().to_string()));
        self.events.push_back(Event::Answered { call: id, codec });
        Ok(())
    }

    fn ack(&mut self, m: &Msg) {
        if !self.ours(m) {
            return;
        }
        let c = self.call.as_mut().unwrap();
        c.ok = None;
        // a late offer: the answer is in the ACK
        if !m.body.is_empty() {
            let ct = m.get("Content-Type").unwrap_or("").to_ascii_lowercase();
            if let Some(r) = Remote::parse(&m.body, &ct) {
                c.codec = r.choose_among(self.cfg.audio);
                c.target = r.target();
                c.direction = mirror(&r.direction);
                c.stream = None;
                c.lines = r.lines.clone();
                c.v.take(&r, false);
            }
        }
    }

    fn cancel(&mut self, m: &Msg, o: &Origin) {
        let tag = sip_token();
        if !self.ours(m) || self.call.as_ref().is_some_and(|c| c.state != CallState::Incoming) {
            return self.respond(m, o, 481, "Call/Transaction Does Not Exist", Some(&tag), &[], None);
        }
        self.respond(m, o, 200, "OK", Some(&tag), &[], None);
        let c = self.call.take().unwrap();
        self.respond(&c.invite, c.invite_origin.as_ref().unwrap(), 487, "Request Terminated", Some(&c.d.local_tag), &[], None);
        self.events.push_back(Event::Ended { call: c.id, why: "missed call".into() });
    }

    fn bye(&mut self, m: &Msg, o: &Origin) {
        if !self.ours(m) {
            return self.respond(m, o, 481, "Call/Transaction Does Not Exist", None, &[], None);
        }
        self.respond(m, o, 200, "OK", None, &[], None);
        let c = self.call.take().unwrap();
        c.v.log_end();
        self.events.push_back(Event::Ended { call: c.id, why: "the other side hung up".into() });
    }

    /// A new offer in the dialog: answer it, with the same or a new codec.
    fn renegotiate(&mut self, m: &Msg) -> Option<Vec<u8>> {
        let c = self.call.as_mut()?;
        if m.body.is_empty() {
            // they want our offer
            return Some(self.our_sdp(false));
        }
        let ct = m.get("Content-Type").unwrap_or("").to_ascii_lowercase();
        let r = Remote::parse(&m.body, &ct)?;
        let codec = r.choose_among(self.cfg.audio)?;
        if r.ready {
            c.remote_ready = true;
        }
        if c.codec.as_ref() != Some(&codec) {
            c.codec = Some(codec);
            c.stream = None;
        }
        // port 0 or no address: no media to send
        c.target = r.target();
        c.direction = mirror(&r.direction);
        c.lines = r.lines.clone();
        c.v.take(&r, true);
        Some(self.our_sdp(true))
    }

    fn reinvite(&mut self, m: &Msg, o: &Origin) {
        let tag = self.call.as_ref().unwrap().d.local_tag.clone();
        if self.call.as_ref().unwrap().reinviting.is_some() {
            // both at once (RFC 3261 14.2): ours goes first, theirs comes again
            return self.respond(m, o, 491, "Request Pending", Some(&tag), &[], None);
        }
        match self.renegotiate(m) {
            Some(sdp) => self.respond(m, o, 200, "OK", Some(&tag), &[("Contact", self.call_contact())], Some(("application/sdp", sdp))),
            None => self.respond(m, o, 488, "Not Acceptable Here", Some(&tag), &[], None),
        }
    }

    fn update(&mut self, m: &Msg, o: &Origin) {
        if !self.ours(m) {
            return self.respond(m, o, 481, "Call/Transaction Does Not Exist", None, &[], None);
        }
        let tag = self.call.as_ref().unwrap().d.local_tag.clone();
        if m.body.is_empty() {
            return self.respond(m, o, 200, "OK", Some(&tag), &[("Contact", self.call_contact())], None);
        }
        if self.call.as_ref().unwrap().reinviting.is_some() {
            return self.respond(m, o, 491, "Request Pending", Some(&tag), &[], None);
        }
        match self.renegotiate(m) {
            Some(sdp) => {
                self.respond(m, o, 200, "OK", Some(&tag), &[("Contact", self.call_contact())], Some(("application/sdp", sdp)));
                self.ring_if_ready();
            }
            None => self.respond(m, o, 488, "Not Acceptable Here", Some(&tag), &[], None),
        }
    }

    /// Ends the call: CANCEL, decline or BYE, whichever fits.
    pub fn hang_up(&mut self) {
        let Some(c) = &mut self.call else { return };
        let id = c.id;
        match (c.state, c.outgoing) {
            (CallState::Calling, _) => {
                if c.cancelled {
                    return;
                }
                self.send_cancel();
                // give the far end a while to say 487; then it's over anyway. Meanwhile it's
                // out of the way: another call can come to the front
                self.events.push_back(Event::Ended { call: id, why: "hung up".into() });
                if let Some(c) = self.call.take() {
                    self.parked.push(c);
                }
            }
            (CallState::Incoming, _) => {
                let (m, o, tag) = (c.invite.clone(), c.invite_origin.clone().unwrap(), c.d.local_tag.clone());
                self.call = None;
                self.respond(&m, &o, 603, "Decline", Some(&tag), &[], None);
                self.events.push_back(Event::Ended { call: id, why: "declined".into() });
            }
            (CallState::Talking, _) => self.send_bye("hung up"),
        }
    }

    /// Ends a call that was answered: BYE.
    fn send_bye(&mut self, why: &str) {
        let Some(c) = self.call.take() else { return };
        let mut d = c.d.clone();
        let m = self.in_dialog(&mut d, "BYE");
        self.send(m, Purpose::InDialog);
        c.v.log_end();
        self.events.push_back(Event::Ended { call: c.id, why: why.into() });
    }

    /// CANCELs our INVITE; the call stays until the 487, or a while.
    fn send_cancel(&mut self) {
        let Some(c) = &mut self.call else { return };
        c.cancelled = true;
        c.since = self.now;
        let inv = c.invite.clone();
        let mut m = Msg::request("CANCEL", inv.uri());
        if let Some(v) = inv.get("Via") {
            m.add("Via", v.to_string());
        }
        m.add("Max-Forwards", "70");
        for r in inv.values("Route") {
            m.add("Route", r.to_string());
        }
        for h in ["From", "To", "Call-ID"] {
            m.add(h, inv.get(h).unwrap_or("").to_string());
        }
        m.add("CSeq", format!("{} CANCEL", inv.cseq().map_or(1, |x| x.0)));
        let data = m.build();
        if let Some(n) = &mut self.net {
            n.send_request(self.now, &data, false);
        }
        let branch = inv.get("Via").and_then(|v| sip::param(v, "branch")).unwrap_or("").to_string();
        self.txs.push(ClientTx { branch, method: "CANCEL".into(), data, next: self.now + T1, interval: T1, deadline: self.now + TIMEOUT, proceeding: false, purpose: Purpose::Cancel });
    }

    // ---------------------------------------------------------------- video

    /// Turns our camera on or off in a call. On adds video if the call has none; both say so
    /// to the other side in a re-INVITE (sending, or only receiving).
    pub fn set_camera(&mut self, on: bool) -> Result<(), String> {
        let c = self.call.as_mut().filter(|c| c.state == CallState::Talking).ok_or("not in a call")?;
        if on == c.v.camera && (c.v.codec.is_some() || !on) {
            return Ok(());
        }
        c.v.camera = on;
        c.v.want |= on;
        c.reinvite_due = Some(0);
        Ok(())
    }

    /// Puts the call on hold, or takes it off, with a re-INVITE (TS 24.610).
    pub fn set_hold(&mut self, on: bool) -> Result<(), String> {
        let c = self.call.as_mut().filter(|c| c.state == CallState::Talking).ok_or("not in a call")?;
        if c.held != on {
            c.held = on;
            c.reinvite_due = Some(0);
        }
        Ok(())
    }

    /// Sends a re-INVITE that's due, when no other INVITE is going on.
    fn settle(&mut self) {
        let now = self.now;
        let Some(c) = &self.call else { return };
        if c.state != CallState::Talking || c.reinviting.is_some() || c.ok.is_some() || c.reinvite_due.is_none_or(|t| now < t) || self.net.is_none() {
            return;
        }
        // one INVITE at a time in a dialog (RFC 3261 14.1): another call's may go on
        let id = c.id;
        if self.txs.iter().any(|t| t.method == "INVITE" && matches!(t.purpose, Purpose::Invite(i) | Purpose::Reinvite(i) if i == id)) {
            return;
        }
        let sdp = self.our_sdp(false);
        let c = self.call.as_mut().unwrap();
        c.reinvite_due = None;
        c.hold_sent = c.held;
        let (id, mut d) = (c.id, c.d.clone());
        let mut m = self.in_dialog(&mut d, "INVITE");
        m.add("Contact", self.call_contact());
        m.add("Allow", "INVITE,ACK,CANCEL,BYE,PRACK,UPDATE,MESSAGE,OPTIONS,NOTIFY,INFO");
        m.add("Content-Type", "application/sdp");
        m.body = sdp;
        self.call.as_mut().unwrap().d = d;
        let branch = self.send(m.clone(), Purpose::Reinvite(id));
        let sent = self.txs.iter().find(|t| t.branch == branch).and_then(|t| Msg::parse(&t.data)).unwrap_or(m);
        self.call.as_mut().unwrap().reinviting = Some(sent);
    }

    fn reinvite_answer(&mut self, id: CallId, r: &Msg) {
        let code = r.code();
        let Some(c) = self.call.as_mut().filter(|c| c.id == id) else { return };
        if code < 200 {
            return;
        }
        let sent = c.reinviting.take();
        if code >= 300 {
            if code == 491 {
                // they sent one too: try again in a while (RFC 3261 14.1)
                c.reinvite_due = Some(self.now + 1_000 + u64::from(crate::base::crypto::random_spi() % 1_000));
            } else {
                // refused: as before, but our camera follows what was agreed, and so does hold
                c.v.camera = c.v.camera && sends(c.v.dir);
                // a call in the background stays held on our side, whatever they said
                c.held = c.hold_agreed || self.front.is_some_and(|f| f != c.id);
            }
            if let Some(inv) = sent {
                self.ack_failure(&inv, r);
            }
            return;
        }
        let ct = r.get("Content-Type").unwrap_or("").to_ascii_lowercase();
        if let Some(remote) = Remote::parse(&r.body, &ct) {
            if let Some(codec) = remote.choose_among(self.cfg.audio).filter(|k| c.codec.as_ref() != Some(k)) {
                c.codec = Some(codec);
                c.stream = None;
            }
            c.target = remote.target();
            c.direction = mirror(&remote.direction);
            c.lines = remote.lines.clone();
            c.v.take(&remote, false);
        }
        c.hold_agreed = c.hold_sent;
        self.send_ack(r);
    }

    /// Our picture: an H.264 access unit in Annex B form, taken at `micros`. Sent when the
    /// call's video is agreed and our camera is on.
    pub fn send_video(&mut self, au: &[u8], micros: u64) {
        let Some(c) = &mut self.call else { return };
        if c.state != CallState::Talking || !c.v.sending() || c.held {
            return;
        }
        let (Some(k), Some(target)) = (&c.v.codec, c.v.target) else { return };
        let now = self.now;
        let tx = c.v.tx.get_or_insert_with(|| Packetizer::new(k.pt));
        let packets = tx.packets(au, micros);
        tx.sent_at(micros, now);
        c.v.sent_frames += 1;
        c.v.sent_keys += video::is_key(au) as u64;
        c.v.sent_packets += packets.len() as u64;
        let port = c.v.port;
        if let Some(n) = &mut self.net {
            for p in packets {
                n.send_udp(port, target, &p);
            }
        }
    }

    /// The next of their pictures to show, or a request for a keyframe of ours.
    pub fn take_video(&mut self) -> Option<video::Out> {
        let c = self.call.as_mut()?;
        if let Some(o) = c.v.out.pop_front() {
            return Some(o);
        }
        let rx = c.v.rx.as_mut().filter(|_| c.state == CallState::Talking)?;
        rx.out.pop_front()
    }

    /// Asks the other side for a keyframe: our decoder lost track.
    pub fn request_keyframe(&mut self) {
        if let Some(rx) = self.call.as_mut().and_then(|c| c.v.rx.as_mut()) {
            rx.lost = true;
        }
    }

    /// Keyframe requests for losses, at most twice a second; and what the page should show.
    fn video_tick(&mut self) {
        let now = self.now;
        let Some(c) = &mut self.call else { return };
        let lost = c.v.rx.as_ref().is_some_and(|r| r.lost);
        if lost && c.v.last_pli.is_none_or(|t| now >= t + 500) {
            if let (Some(rtcp), Some(k)) = (c.v.rtcp, &c.v.codec) {
                let ours = c.v.tx.get_or_insert_with(|| Packetizer::new(k.pt)).ssrc;
                let rx = c.v.rx.as_mut().unwrap();
                let p = video::pli(ours, rx.ssrc.unwrap_or(0));
                rx.lost = false;
                c.v.last_pli = Some(now);
                c.v.plis += 1;
                let port = c.v.port + 1;
                if let Some(n) = &mut self.net {
                    n.send_udp(port, rtcp, &p);
                }
            }
        }
        let blocks_too = !self.cfg.no_report_blocks;
        let Some(c) = &mut self.call else { return };
        let talking = c.state == CallState::Talking;
        // RTCP every 2 s (RFC 3550 6.2): sender reports for what we send, which phones line
        // video up with sound by, and report blocks on what we get, which they set their
        // bitrate by
        if talking && now >= c.v.reported + 2_000 {
            c.v.reported = now;
            let unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
            if c.v.quiet_ssrc == 0 {
                c.v.quiet_ssrc = crate::base::crypto::random_spi() | 1;
            }
            let quiet = c.v.quiet_ssrc;
            let mut out = vec![];
            let sound = c.stream.as_ref().and_then(|s| s.report());
            let blocks: Vec<Vec<u8>> = c.v.sound_in.block(now).into_iter().filter(|_| blocks_too).collect();
            if let Some(t) = c.target.filter(|_| sound.is_some() || !blocks.is_empty()) {
                let (ssrc, sending) = sound.map_or((quiet, None), |(ssrc, rtp, n, b)| (ssrc, Some((rtp, n, b))));
                // the relay's RTCP port is always the next one
                out.push((c.rtp_port + 1, (t.0, t.1.wrapping_add(1)), video::report(ssrc, sending, &blocks, unix)));
            }
            let picture = c.v.tx.as_ref().and_then(|x| x.report(now)).filter(|_| c.v.sending());
            let blocks: Vec<Vec<u8>> = c.v.video_in.block(now).into_iter().filter(|_| blocks_too).collect();
            if let Some(t) = c.v.rtcp.filter(|_| picture.is_some() || !blocks.is_empty()) {
                let (ssrc, sending) = picture.map_or((quiet, None), |(ssrc, rtp, n, b)| (ssrc, Some((rtp, n, b))));
                out.push((c.v.port + 1, t, video::report(ssrc, sending, &blocks, unix)));
            }
            if let Some(n) = &mut self.net {
                for (port, to, p) in out {
                    n.send_udp(port, to, &p);
                }
            }
        }
        let Some(c) = &mut self.call else { return };
        let talking = c.state == CallState::Talking;
        // they hold it: they don't send, or send nothing at all
        let hold = (talking && c.held, talking && matches!(c.direction, "recvonly" | "inactive"));
        if c.hold_shown != Some(hold) {
            c.hold_shown = Some(hold);
            if hold != (false, false) || talking {
                crate::log!("hold: ours {}, theirs {}", hold.0, hold.1);
            }
            self.events.push_back(Event::Hold { call: c.id, ours: hold.0, theirs: hold.1 });
        }
        let shown = (talking && c.v.sending() && !c.held, talking && c.v.receiving() && !c.held, c.v.camera);
        if talking && c.v.codec.is_some() && now >= c.v.logged + 5_000 {
            c.v.logged = now;
            crate::log!("{}", c.v.stats());
        }
        if c.v.shown != Some(shown) {
            c.v.shown = Some(shown);
            let (width, height, bitrate) = c.v.codec.as_ref().map_or((0, 0, 0), |k| k.picture());
            let level = c.v.codec.as_ref().map_or(0, |k| k.level);
            match &c.v.codec {
                Some(k) => crate::log!(
                    "video: {}sending, {}receiving, our camera {}; H.264 payload type {} level {level:#x}, {width}x{height}; theirs to {:?}, RTCP {:?}, orientation {}; their RTCP feedback: {}",
                    if shown.0 { "" } else { "not " }, if shown.1 { "" } else { "not " }, if shown.2 { "on" } else { "off" },
                    k.pt, c.v.target, c.v.rtcp, k.cvo.map_or("not used".into(), |i| format!("extension {i}")),
                    if k.fb.is_empty() { "none".into() } else { k.fb.join(", ") },
                ),
                None if talking => crate::log!("video: none in this call"),
                None => {}
            }
            self.events.push_back(Event::Video { call: c.id, send: shown.0, receive: shown.1, camera: shown.2, width, height, bitrate, level });
        }
    }

    // ---------------------------------------------------------------- sound

    /// 20 ms of what we say (32 kHz). Sent if a call has media.
    pub fn send_audio(&mut self, pcm: &[i16; FRAME]) {
        let Some(c) = &mut self.call else { return };
        let (Some(codec), Some(target)) = (&c.codec, c.target) else { return };
        if c.state != CallState::Talking && !(c.outgoing && c.target.is_some()) || !matches!(c.direction, "sendrecv" | "sendonly") || c.held || c.cancelled {
            return;
        }
        let s = c.stream.get_or_insert_with(|| Stream::new(codec.clone()));
        let p = s.encode(pcm);
        let port = c.rtp_port;
        if let Some(n) = &mut self.net {
            n.send_udp(port, target, &p);
        }
    }

    /// Sends a key (0-9, * or #) as a tone in the call, as RFC 4733 events.
    pub fn press(&mut self, key: char) -> Result<(), String> {
        let event = super::rtp::event(key).ok_or("only 0-9, * and #")?;
        let c = self.call.as_mut().filter(|c| c.state == CallState::Talking).ok_or("not in a call")?;
        let codec = c.codec.clone().ok_or("the call has no sound yet")?;
        let s = c.stream.get_or_insert_with(|| Stream::new(codec));
        if s.press(event) { Ok(()) } else { Err("the other phone doesn't take keypad tones".into()) }
    }

    /// The next 20 ms to play (32 kHz): silence when there's nothing.
    pub fn take_audio(&mut self) -> [i16; FRAME] {
        match self.call.as_mut().and_then(|c| Some((c.held, c.stream.as_mut()?))) {
            // what still comes while we hold it is kept from the speaker
            Some((true, s)) => {
                s.next();
                [0; FRAME]
            }
            Some((false, s)) => s.next(),
            None => [0; FRAME],
        }
    }

    // ---------------------------------------------------------------- texts

    /// Sends a text. Its result comes as `Event::TextSent` with this ID.
    pub fn send_text(&mut self, to: &str, text: &str) -> Result<u32, String> {
        let to = to.trim();
        if to.is_empty() || !to.chars().all(|c| c.is_ascii_digit() || c == '+') || to.len() > 20 {
            return Err("not a phone number".into());
        }
        if !self.registered() {
            return Err("not registered".into());
        }
        if text.is_empty() {
            return Err("empty".into());
        }
        let parts = sms::encode(text, self.concat_ref.wrapping_add(1));
        if parts.is_empty() {
            return Err("too long for one text".into());
        }
        let id = self.next_text;
        self.next_text += 1;
        self.concat_ref = self.concat_ref.wrapping_add(1);
        let mut waiting = vec![];
        for p in parts {
            self.tp_mr = self.tp_mr.wrapping_add(1);
            self.rp_ref = self.rp_ref.wrapping_add(1);
            let rp = sms::rp_data(self.rp_ref, &self.cfg.smsc, &sms::submit(self.tp_mr, to, &p, false));
            waiting.push(self.rp_ref);
            self.send_rp(rp, Purpose::Text(id));
        }
        self.sending.push(Sending { id, waiting, deadline: self.now + TEXT_TIMEOUT });
        Ok(id)
    }

    fn send_rp(&mut self, rp: Vec<u8>, purpose: Purpose) {
        let uri = format!("tel:+{}", self.cfg.smsc);
        let call_id = sip_token();
        let mut m = self.request("MESSAGE", &uri, &format!("<{uri}>"), &call_id, 1, &sip_token());
        m.add("Request-Disposition", "no-fork");
        m.add("Accept-Contact", "*;+g.3gpp.smsip");
        m.add("Content-Type", sms::CONTENT_TYPE);
        m.body = rp;
        self.send(m, purpose);
    }

    fn text_failed(&mut self, id: u32, why: &str) {
        if let Some(i) = self.sending.iter().position(|s| s.id == id) {
            self.sending.remove(i);
            self.events.push_back(Event::TextSent { id, ok: false, why: why.into() });
        }
    }

    fn message(&mut self, m: &Msg, o: &Origin) {
        let tag = sip_token();
        if !m.get("Content-Type").unwrap_or("").to_ascii_lowercase().starts_with(sms::CONTENT_TYPE) {
            // a plain text page: show it
            if m.get("Content-Type").unwrap_or("").to_ascii_lowercase().starts_with("text/plain") {
                self.respond(m, o, 200, "OK", Some(&tag), &[], None);
                let from = sip::number(sip::uri_of(m.get("From").unwrap_or(""))).unwrap_or_default();
                self.events.push_back(Event::Text { from, text: String::from_utf8_lossy(&m.body).into(), time: None });
                return;
            }
            return self.respond(m, o, 415, "Unsupported Media Type", Some(&tag), &[("Accept", sms::CONTENT_TYPE.into())], None);
        }
        self.respond(m, o, 200, "OK", Some(&tag), &[], None);
        match sms::parse(&m.body) {
            Some(sms::Rp::Deliver { reference, from, time, text, part }) => {
                match part {
                    None => self.events.push_back(Event::Text { from, text, time }),
                    Some((r, n, k)) => {
                        let e = self.parts.entry((from.clone(), r)).or_insert((self.now, n, HashMap::new()));
                        e.2.insert(k, text);
                        if e.2.len() >= e.1 as usize {
                            let (_, n, ps) = self.parts.remove(&(from.clone(), r)).unwrap();
                            let whole: String = (1..=n).filter_map(|k| ps.get(&k).cloned()).collect();
                            self.events.push_back(Event::Text { from, text: whole, time });
                        }
                    }
                }
                self.send_rp(sms::rp_ack(reference), Purpose::RpAck);
            }
            Some(sms::Rp::Report { reference, .. }) => self.send_rp(sms::rp_ack(reference), Purpose::RpAck),
            Some(sms::Rp::Bad { reference }) => self.send_rp(sms::rp_error(reference, 111), Purpose::RpAck),
            Some(sms::Rp::Ack { reference }) => {
                if let Some(i) = self.sending.iter().position(|s| s.waiting.contains(&reference)) {
                    let s = &mut self.sending[i];
                    s.waiting.retain(|r| *r != reference);
                    if s.waiting.is_empty() {
                        let id = s.id;
                        self.sending.remove(i);
                        self.events.push_back(Event::TextSent { id, ok: true, why: String::new() });
                    }
                }
            }
            Some(sms::Rp::Error { reference, cause }) => {
                if let Some(s) = self.sending.iter().find(|s| s.waiting.contains(&reference)) {
                    let id = s.id;
                    let why = match cause {
                        1 => "no such number".to_string(),
                        42 => "the network is busy".to_string(),
                        c => format!("refused (cause {c})"),
                    };
                    self.text_failed(id, &why);
                }
            }
            None => {}
        }
    }

    // ---------------------------------------------------------------- timers

    fn timers(&mut self) {
        let now = self.now;
        // resend unanswered requests; give up on silent ones
        let mut gone = vec![];
        let mut resend = vec![];
        let mut ring_out = vec![];
        for t in &mut self.txs {
            if now >= t.deadline && t.proceeding && t.method == "INVITE" {
                // rang too long with no final answer: CANCEL it, and wait a while for the 487
                ring_out.push(t.purpose.clone());
                t.proceeding = false;
                t.deadline = now + TIMEOUT;
            } else if now >= t.deadline {
                gone.push((t.branch.clone(), t.purpose.clone()));
            } else if now >= t.next {
                resend.push(t.data.clone());
                t.interval = if t.method == "INVITE" { t.interval * 2 } else { (t.interval * 2).min(T2) };
                t.next = now + t.interval;
            }
        }
        for d in resend {
            if let Some(n) = &mut self.net {
                n.send_request(now, &d, false);
            }
        }
        self.txs.retain(|t| !gone.iter().any(|g| g.0 == t.branch));
        for p in ring_out {
            if let Purpose::Invite(id) = p {
                self.on_call(id, |p| {
                    let c = p.call.as_ref().unwrap();
                    if !c.cancelled && c.state == CallState::Calling {
                        p.send_cancel();
                        p.events.push_back(Event::Ended { call: id, why: "no answer".into() });
                        // out of the way until the 487, as when hung up
                        if let Some(c) = p.call.take() {
                            p.parked.push(c);
                        }
                    }
                });
            }
        }
        for (_, p) in gone {
            match p {
                Purpose::Register => {
                    self.flow = None;
                    self.reg = Reg::Wait(now + 30_000);
                    self.events.push_back(Event::Unregistered { why: "the P-CSCF doesn't answer".into() });
                }
                Purpose::Invite(id) => {
                    self.on_call(id, |p| {
                        let cancelled = p.call.take().unwrap().cancelled;
                        if !cancelled {
                            p.events.push_back(Event::Ended { call: id, why: "no answer from the network".into() });
                        }
                    });
                }
                Purpose::Text(id) => self.text_failed(id, "no answer from the network"),
                Purpose::Reinvite(id) => {
                    // as if refused: hold stays as it was agreed
                    let front = self.front;
                    self.on_call(id, |p| {
                        let c = p.call.as_mut().unwrap();
                        c.reinviting = None;
                        c.held = c.hold_agreed || front.is_some_and(|f| f != c.id);
                    });
                }
                _ => {}
            }
        }
        // registration
        self.reg_timers();
        // texts
        let late: Vec<u32> = self.sending.iter().filter(|s| now >= s.deadline).map(|s| s.id).collect();
        for id in late {
            self.text_failed(id, "the centre never confirmed it");
        }
        self.parts.retain(|_, v| now < v.0 + 600_000);
    }

    /// The call in front's own timers.
    fn call_timers(&mut self) {
        let now = self.now;
        // our 200 to an INVITE, until ACK
        let mut ok_resend = None;
        let mut no_ack = false;
        if let Some(c) = &mut self.call {
            if let Some((data, o, next, interval, deadline)) = &mut c.ok {
                if now >= *deadline {
                    // RFC 3261 13.3.1.4: no ACK, so end the call
                    c.ok = None;
                    no_ack = true;
                } else if now >= *next {
                    ok_resend = Some((data.clone(), o.clone()));
                    *interval = (*interval * 2).min(T2);
                    *next = now + *interval;
                }
            }
            // ringing too long, or a cancelled call whose 487 never came
            let id = c.id;
            if c.state == CallState::Incoming && now > c.since + RING {
                self.hang_up();
                let _ = id;
            } else if c.cancelled && now > c.since + TIMEOUT {
                self.call = None;
            } else if c.state == CallState::Incoming && !c.ringing_sent && now > c.since + 5_000 {
                // preconditions that never came: ring anyway
                c.remote_ready = true;
                self.ring_if_ready();
            }
        }
        if no_ack {
            self.send_bye("the call didn't connect");
        }
        if let Some((d, o)) = ok_resend {
            if let Some(n) = &mut self.net {
                n.send_response(now, &o, &d);
            }
        }
    }

    fn reg_timers(&mut self) {
        let now = self.now;
        match self.reg {
            Reg::Done { refresh, .. } if now >= refresh && self.flow.is_none() => {
                if let Reg::Done { until, .. } = self.reg {
                    self.reg = Reg::Done { until, refresh: now + 60_000 };
                }
                self.register(EXPIRES);
            }
            Reg::Done { until, .. } if now >= until => {
                self.reg = Reg::None;
                self.events.push_back(Event::Unregistered { why: "the registration ran out".into() });
            }
            Reg::Wait(at) if now >= at && self.net.is_some() => {
                self.reg = Reg::None;
                self.register(EXPIRES);
            }
            _ => {}
        }
    }
}

fn sip_token() -> String {
    crate::base::util::hex(&crate::base::crypto::random::<8>())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The phone's timers and each call's, as poll runs them.
    fn tick(p: &mut Phone) {
        p.timers();
        for id in p.ids() {
            p.on_call(id, |p| p.call_timers());
        }
    }

    fn phone() -> Phone {
        let cfg = Config { imsi: "001010000000001".into(), ki: [1; 16], opc: [2; 16], mnc_len: 2, sqn: [0; 32], smsc: "1000".into(), video_kbps: 0, no_report_blocks: false, video_level: 0, audio: crate::phone::sdp::Audio::ALL };
        Phone::new(cfg, 0)
    }

    fn call(state: CallState, outgoing: bool) -> Call {
        let mut invite = Msg::request("INVITE", "sip:1002@x");
        invite.add("Via", "SIP/2.0/UDP [::1]:5060;branch=z9hG4bKinv").add("Call-ID", "c").add("CSeq", "1 INVITE");
        Call {
            id: 1, state, outgoing, d: Dialog { call_id: "c".into(), target: "sip:1002@x".into(), ..Default::default() }, invite,
            invite_origin: Some(Origin { tcp: None, local: 5060, remote: 5060 }), rtp_port: 30000, session: 1, version: 1, codec: None,
            target: None, direction: "sendrecv", stream: None, answered_early: false, preconditions: false, remote_ready: true, rseq: 0,
            ok: None, since: 0, cancelled: false, pracked: vec![], ringing_sent: false, lines: vec![], v: Video::new(30002, false),
            reinvite_due: None, reinviting: None, held: false, hold_sent: false, hold_agreed: false, hold_shown: None, conference: false, merge: vec![], merge_from: None,
        }
    }

    #[test]
    fn directions() {
        assert_eq!([mirror("sendrecv"), mirror("sendonly"), mirror("recvonly"), mirror("inactive")], ["sendrecv", "recvonly", "sendonly", "inactive"]);
    }

    #[test]
    fn only_the_latest_answer_is_kept() {
        let mut p = phone();
        let req = call(CallState::Incoming, false).invite;
        let o = Origin { tcp: None, local: 5060, remote: 5060 };
        p.remember(&req, b"100".to_vec(), &o);
        p.remember(&req, b"603".to_vec(), &o);
        assert_eq!(p.answered.len(), 1);
        assert_eq!(p.answered[0].2, b"603");
    }

    #[test]
    fn a_huge_expiry_is_cut_to_what_we_asked() {
        let mut p = phone();
        let r = Msg::parse(b"SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP [::1]:5060;branch=z9hG4bKr\r\nFrom: <sip:a@x>;tag=f\r\nTo: <sip:a@x>\r\nCall-ID: r\r\nCSeq: 1 REGISTER\r\nExpires: 18446744073709551615\r\nContent-Length: 0\r\n\r\n").unwrap();
        p.register_answer(&r);
        assert!(matches!(p.reg, Reg::Done { until: 3_600_000, refresh: 1_800_000 }));
    }

    #[test]
    fn no_ack_ends_the_call() {
        let mut p = phone();
        let mut c = call(CallState::Talking, false);
        c.ok = Some((vec![], c.invite_origin.clone().unwrap(), T1, T1, TIMEOUT));
        p.call = Some(c);
        for t in (0..TIMEOUT).step_by(100) {
            p.now = t;
            tick(&mut p);
        }
        assert!(p.call.is_some());
        p.now = TIMEOUT;
        tick(&mut p);
        assert!(p.call.is_none());
        assert!(p.events.iter().any(|e| matches!(e, Event::Ended { .. })));
    }

    #[test]
    fn endless_ringing_is_cancelled() {
        let mut p = phone();
        p.call = Some(call(CallState::Calling, true));
        p.txs.push(ClientTx {
            branch: "z9hG4bKinv".into(), method: "INVITE".into(), data: vec![], next: Time::MAX, interval: T1, deadline: TIMEOUT,
            proceeding: false, purpose: Purpose::Invite(1),
        });
        let ringing = Msg::parse(b"SIP/2.0 180 Ringing\r\nVia: SIP/2.0/UDP [::1]:5060;branch=z9hG4bKinv\r\nFrom: <sip:a@x>;tag=f\r\nCall-ID: c\r\nCSeq: 1 INVITE\r\nTo: <sip:1002@x>;tag=t\r\nContent-Length: 0\r\n\r\n").unwrap();
        p.response(ringing);
        p.now = RING;
        tick(&mut p);
        assert!(!p.call.as_ref().unwrap().cancelled);
        p.now = RING + TIMEOUT;
        tick(&mut p);
        // out of the way, as when hung up, until it's over
        assert!(p.call.is_none());
        assert!(p.parked.iter().any(|c| c.id == 1 && c.cancelled));
        assert!(p.events.iter().any(|e| matches!(e, Event::Ended { why, .. } if why == "no answer")));
        assert!(p.txs.iter().any(|t| t.method == "CANCEL"));
        p.now += TIMEOUT + 1;
        tick(&mut p);
        assert!(p.call.is_none() && p.parked.is_empty());
    }
}
