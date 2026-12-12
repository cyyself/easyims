//! SDP offers and answers (RFC 3264): one audio stream, with AMR-WB and AMR (RFC 4867) and
//! telephone-event, and optionally one H.264 video stream (RFC 6184); with the precondition
//! attributes of RFC 3312 when the other side uses them.

use std::net::{IpAddr, Ipv6Addr};

/// The codec of a call, as both sides agreed.
#[derive(Clone, Debug, PartialEq)]
pub struct Codec {
    pub wb: bool,
    pub pt: u8,
    pub octet_align: bool,
    /// The highest mode we may send.
    pub mode: u8,
    pub dtmf: Option<u8>,
    /// Their fmtp, echoed in our answer (RFC 4867 8.3.1: mode-set and octet-align must match).
    pub fmtp: String,
    /// EVS instead of AMR (wb is then true: its RTP clock is 16 kHz).
    pub evs: Option<Evs>,
}

/// The audio codecs a phone may use: each one on unless its settings turn it off.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Audio {
    /// Only in a phone built with EVS.
    pub evs: bool,
    pub amr_wb: bool,
    pub amr: bool,
}

impl Audio {
    pub const ALL: Audio = Audio { evs: cfg!(feature = "evs"), amr_wb: true, amr: true };
    /// The names a phone may have (EVS only when built with it), best first.
    pub const NAMES: &'static [&'static str] = if cfg!(feature = "evs") { &["EVS", "AMR-WB", "AMR"] } else { &["AMR-WB", "AMR"] };

    /// All but those named ("EVS", "AMR-WB", "AMR").
    pub fn without(off: &[String]) -> Audio {
        let on = |n: &str| !off.iter().any(|o| o.eq_ignore_ascii_case(n));
        Audio { evs: Audio::ALL.evs && on("EVS"), amr_wb: on("AMR-WB"), amr: on("AMR") }
    }

    pub fn any(&self) -> bool {
        self.evs || self.amr_wb || self.amr
    }
}

/// How we send EVS, within what the other side allows (TS 26.445 A.3).
#[derive(Clone, Debug, PartialEq)]
pub struct Evs {
    /// Bit rate (bit/s).
    pub rate: u32,
    /// Bandwidth: 0 NB, 1 WB, 2 SWB, 3 FB.
    pub bw: u8,
    /// They take header-full payloads only (hf-only=1).
    pub hf_only: bool,
}

impl Codec {
    pub fn rate(&self) -> u32 {
        if self.wb { 16000 } else { 8000 }
    }
    pub fn name(&self) -> &'static str {
        match (&self.evs, self.wb) {
            (Some(_), _) => "EVS",
            (None, true) => "AMR-WB",
            (None, false) => "AMR",
        }
    }
}

/// The EVS primary rates we send at (5.9 is source-controlled VBR, which we don't run).
const EVS_RATES: [u32; 11] = [7200, 8000, 9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000];
/// The payload type we offer EVS on.
const EVS_PT: u8 = 106;
/// Up to super-wideband: our sound is 32 kHz.
const EVS_MAX_BW: u8 = 2;

/// Whether an EVS rate carries a bandwidth (TS 26.445 Table 1).
fn evs_supports(rate: u32, bw: u8) -> bool {
    match bw {
        0 => rate <= 24400,
        1 => true,
        2 => rate >= 9600,
        _ => rate >= 16400,
    }
}

/// A bandwidth or range of them ("wb", "nb-swb") as numbers.
fn evs_bw_range(v: &str) -> Option<(u8, u8)> {
    let one = |s: &str| ["nb", "wb", "swb", "fb"].iter().position(|b| *b == s.trim()).map(|i| i as u8);
    match v.split_once('-') {
        Some((a, b)) => Some((one(a)?, one(b)?)),
        None => one(v).map(|x| (x, x)),
    }
}

/// A bit rate or range of them in kbit/s ("13.2", "5.9-24.4") as bit/s.
fn evs_br_range(v: &str) -> Option<(u32, u32)> {
    let one = |s: &str| s.trim().parse::<f64>().ok().map(|k| (k * 1000.0).round() as u32);
    match v.split_once('-') {
        Some((a, b)) => Some((one(a)?, one(b)?)),
        None => one(v).map(|x| (x, x)),
    }
}

/// How to send EVS to someone with this fmtp: 13.2 kbit/s if they take it (what phones use),
/// else the best they allow up to 24.4, else the least; as wide as they take, up to SWB.
fn evs_choice(fmtp: &str) -> Option<Evs> {
    let p = |n: &str| fmtp.split(';').find_map(|x| x.trim().strip_prefix(n).map(|v| v.trim().to_string()));
    let (lo, hi) = match p("br-recv=").or_else(|| p("br=")) {
        Some(v) => evs_br_range(&v)?,
        None => (5900, 128000),
    };
    let allowed: Vec<u32> = EVS_RATES.iter().copied().filter(|r| (lo..=hi).contains(r)).collect();
    let rate = if allowed.contains(&13200) {
        13200
    } else {
        allowed.iter().copied().filter(|r| *r <= 24400).max().or(allowed.first().copied())?
    };
    let (bw_lo, bw_hi) = match p("bw-recv=").or_else(|| p("bw=")) {
        Some(v) => evs_bw_range(&v)?,
        None => (0, 3),
    };
    let bw = (bw_lo..=bw_hi.min(EVS_MAX_BW)).rev().find(|b| evs_supports(rate, *b))?;
    Some(Evs { rate, bw, hf_only: p("hf-only=").as_deref() == Some("1") })
}

/// An m= line as it was offered: answers keep every one, in order (RFC 3264 6).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Line {
    pub kind: String,
    pub proto: String,
    /// Its first format, for refusing it.
    pub fmt: String,
}

/// H.264 video (RFC 6184) as both sides agreed. Only non-interleaved mode
/// (packetization-mode=1): the browser's encoder can't keep NAL units to a packet's size.
#[derive(Clone, Debug, PartialEq)]
pub struct VideoCodec {
    pub pt: u8,
    /// Their fmtp without sprop-* (those describe their stream, not ours), echoed in answers.
    pub fmtp: String,
    /// level_idc from profile-level-id: how big a picture they can take.
    pub level: u8,
    /// RTCP feedback they offered for it: "nack pli", "ccm fir".
    pub fb: Vec<String>,
    /// The ID of the video orientation header extension, when they use it.
    pub cvo: Option<u8>,
}

impl VideoCodec {
    /// What we send, within their level (H.264 Annex A frame sizes and rates):
    /// width, height, bits per second.
    pub fn picture(&self) -> (u16, u16, u32) {
        match self.level {
            0..=10 => (176, 144, 64_000),
            11 => (320, 240, 150_000),
            12 => (320, 240, 300_000),
            13 | 20 => (320, 240, 500_000),
            21 => (480, 360, 600_000),
            22..=30 => (640, 480, 800_000),
            _ => (1280, 720, 900_000),
        }
    }
}

/// One media description of someone else's SDP: the first audio one, with the first video one
/// beside it.
#[derive(Clone, Debug, Default)]
pub struct Remote {
    pub addr: Option<IpAddr>,
    pub port: u16,
    /// Payload types in order, with encoding name, clock rate and fmtp.
    pub formats: Vec<(u8, String, u32, String)>,
    /// sendrecv, sendonly, recvonly or inactive.
    pub direction: String,
    /// Uses preconditions (a=des:qos ...).
    pub preconditions: bool,
    /// Its a=curr:qos local line says its resources are ready.
    pub ready: bool,
    /// a=rtcp: the port for RTCP, when it isn't the next one.
    pub rtcp: Option<u16>,
    /// a=rtcp-fb values: payload type (or *) and the feedback.
    pub fb: Vec<String>,
    /// a=extmap ID of urn:3gpp:video-orientation.
    pub cvo: Option<u8>,
    pub video: Option<Box<Remote>>,
    /// Every m= line.
    pub lines: Vec<Line>,
}

impl Remote {
    pub fn parse(body: &[u8], content_type: &str) -> Option<Remote> {
        let text = String::from_utf8_lossy(body);
        let text = if content_type.starts_with("multipart/") { sdp_part(&text, content_type)? } else { text.to_string() };
        let mut session = vec![];
        // each m= line: what it is, its port and formats (if it makes sense), and its lines
        type Section<'a> = (Line, Option<(u16, Vec<u8>)>, Vec<&'a str>);
        let mut sections: Vec<Section> = vec![];
        for line in text.lines() {
            let line = line.trim();
            if let Some(m) = line.strip_prefix("m=") {
                let f: Vec<&str> = m.split_whitespace().collect();
                let head = Line { kind: f.first().unwrap_or(&"").to_string(), proto: f.get(2).unwrap_or(&"RTP/AVP").to_string(), fmt: f.get(3).unwrap_or(&"0").to_string() };
                let port = f.get(1).and_then(|p| p.split('/').next()?.parse::<u16>().ok());
                let ports = port.map(|p| (p, f.iter().skip(3).filter_map(|p| p.parse::<u8>().ok()).collect()));
                sections.push((head, ports, vec![]));
            } else if let Some(s) = sections.last_mut() {
                s.2.push(line);
            } else {
                session.push(line);
            }
        }
        let session_addr = session.iter().find_map(|l| addr(l.strip_prefix("c=")?));
        let session_dir = session.iter().find_map(|l| direction(l.strip_prefix("a=")?)).unwrap_or("sendrecv");
        let mut audio = None;
        let mut video = None;
        for (head, ports, lines) in &sections {
            let slot = match head.kind.as_str() {
                "audio" => &mut audio,
                "video" => &mut video,
                _ => continue,
            };
            if slot.is_none() {
                // a broken audio line spoils the lot, as before; a broken video line is just left out
                *slot = Some(ports.as_ref().and_then(|(port, pts)| section(*port, pts, lines, session_addr, session_dir)));
            }
        }
        let mut r = audio??;
        r.video = video.flatten().map(Box::new);
        r.lines = sections.into_iter().map(|s| s.0).collect();
        Some(r)
    }

    pub fn target(&self) -> Option<(Ipv6Addr, u16)> {
        match self.addr? {
            IpAddr::V6(a) if self.port != 0 => Some((a, self.port)),
            _ => None,
        }
    }

    /// Where RTCP goes: a=rtcp, or the next port.
    pub fn rtcp_target(&self) -> Option<(Ipv6Addr, u16)> {
        let (a, p) = self.target()?;
        Some((a, self.rtcp.unwrap_or(p.wrapping_add(1))))
    }

    /// The first format of theirs that we can speak.
    pub fn choose(&self) -> Option<Codec> {
        self.choose_among(Audio::ALL)
    }

    /// The first format of theirs that we can speak and is turned on.
    pub fn choose_among(&self, audio: Audio) -> Option<Codec> {
        let dtmf = |rate: u32| self.formats.iter().find(|f| f.1.eq_ignore_ascii_case("telephone-event") && f.2 == rate).map(|f| f.0);
        for (pt, name, rate, fmtp) in &self.formats {
            if audio.evs && name.eq_ignore_ascii_case("EVS") && *rate == 16000 {
                match evs_choice(fmtp) {
                    Some(evs) => return Some(Codec { wb: true, pt: *pt, octet_align: false, mode: 0, dtmf: dtmf(16000), fmtp: fmtp.clone(), evs: Some(evs) }),
                    None => continue,
                }
            }
            let wb = name.eq_ignore_ascii_case("AMR-WB") && *rate == 16000;
            let nb = name.eq_ignore_ascii_case("AMR") && *rate == 8000;
            if !(wb && audio.amr_wb || nb && audio.amr) {
                continue;
            }
            let p = |n: &str| param(fmtp, n);
            // we don't do interleaving, CRC or robust sorting
            if p("interleaving=").is_some() || p("crc=").as_deref() == Some("1") || p("robust-sorting=").as_deref() == Some("1") {
                continue;
            }
            let octet_align = p("octet-align=").as_deref() == Some("1");
            // our default: AMR-WB 12.65 or AMR 12.2, within their mode-set
            let want = if wb { 2 } else { 7 };
            let mode = match p("mode-set=") {
                Some(set) => {
                    let modes: Vec<u8> = set.split(',').filter_map(|m| m.trim().parse().ok()).filter(|m| *m <= if wb { 8 } else { 7 }).collect();
                    match modes.iter().filter(|m| **m <= want).max().or(modes.iter().min()) {
                        Some(m) => *m,
                        None => continue,
                    }
                }
                None => want,
            };
            return Some(Codec { wb, pt: *pt, octet_align, mode, dtmf: dtmf(*rate), fmtp: fmtp.clone(), evs: None });
        }
        None
    }

    /// The H.264 format of theirs to use, Constrained Baseline first (what browsers encode).
    pub fn choose_video(&self) -> Option<VideoCodec> {
        self.choose_video_at(VIDEO_LEVEL)
    }

    /// The same, at level `cap` at most (H.264 level_idc, such as 30 for 3.0).
    pub fn choose_video_at(&self, cap: u8) -> Option<VideoCodec> {
        let h264 = self.formats.iter().filter(|f| {
            f.1.eq_ignore_ascii_case("H264") && f.2 == 90000 && param(&f.3, "packetization-mode=").as_deref() == Some("1")
        });
        // RFC 6184 8.1: without one, it's Baseline level 1
        let profile = |fmtp: &str| param(fmtp, "profile-level-id=").unwrap_or_else(|| "42000a".into()).to_ascii_lowercase();
        let (pt, _, _, fmtp) = h264.clone().find(|f| profile(&f.3).starts_with("42")).or(h264.clone().next())?;
        let theirs = u8::from_str_radix(profile(fmtp).get(4..6)?, 16).ok()?;
        // no higher than we offer: in an answer, the level both sides use (RFC 6184 8.2.2)
        let level = theirs.min(cap);
        let fb = self.fb.iter().filter_map(|v| {
            let (p, what) = v.split_once(' ')?;
            (p == "*" || p.parse() == Ok(*pt)).then(|| what.trim().to_string())
        }).collect();
        let fmtp = fmtp.split(';').map(str::trim).filter(|x| !x.is_empty() && !x.starts_with("sprop-")).map(|x| match x.strip_prefix("profile-level-id=") {
            Some(p) if level < theirs && p.len() == 6 => format!("profile-level-id={}{level:02X}", &p[..4]),
            _ => x.to_string(),
        }).collect::<Vec<_>>().join(";");
        Some(VideoCodec { pt: *pt, fmtp, level, fb, cvo: self.cvo })
    }
}

fn param(fmtp: &str, n: &str) -> Option<String> {
    fmtp.split(';').find_map(|x| x.trim().strip_prefix(n).map(|v| v.trim().to_string()))
}

fn addr(c: &str) -> Option<IpAddr> {
    c.split_whitespace().nth(2)?.split('/').next()?.parse().ok()
}

fn direction(a: &str) -> Option<&'static str> {
    ["sendrecv", "sendonly", "recvonly", "inactive"].into_iter().find(|d| *d == a)
}

/// One media section, from its m= line's port and formats and its other lines.
fn section(port: u16, pts: &[u8], lines: &[&str], session_addr: Option<IpAddr>, session_dir: &str) -> Option<Remote> {
    let mut r = Remote { port, direction: session_dir.into(), ..Default::default() };
    let mut rtpmap = std::collections::HashMap::new();
    let mut fmtp = std::collections::HashMap::new();
    for line in lines {
        if let Some(c) = line.strip_prefix("c=") {
            r.addr = addr(c);
            continue;
        }
        let Some(a) = line.strip_prefix("a=") else { continue };
        if let Some(d) = direction(a) {
            r.direction = d.into();
        } else if let Some(v) = a.strip_prefix("rtpmap:") {
            let (pt, enc) = v.split_once(' ')?;
            let mut e = enc.split('/');
            let pt: u8 = pt.parse().ok()?;
            rtpmap.insert(pt, (e.next()?.to_string(), e.next().and_then(|x| x.parse().ok()).unwrap_or(8000)));
        } else if let Some(v) = a.strip_prefix("fmtp:") {
            if let Some((pt, p)) = v.split_once(' ') {
                if let Ok(pt) = pt.parse::<u8>() {
                    fmtp.insert(pt, p.to_string());
                }
            }
        } else if a.starts_with("des:qos") {
            r.preconditions = true;
        } else if let Some(v) = a.strip_prefix("curr:qos local ") {
            r.ready = v.trim() == "sendrecv";
        } else if let Some(v) = a.strip_prefix("rtcp:") {
            r.rtcp = v.split_whitespace().next().and_then(|p| p.parse().ok());
        } else if let Some(v) = a.strip_prefix("rtcp-fb:") {
            r.fb.push(v.split_whitespace().collect::<Vec<_>>().join(" "));
        } else if let Some(v) = a.strip_prefix("extmap:") {
            if let Some((id, uri)) = v.split_once(' ') {
                if uri.trim() == "urn:3gpp:video-orientation" {
                    r.cvo = id.split('/').next().and_then(|i| i.parse().ok()).filter(|i| (1..=14).contains(i));
                }
            }
        }
    }
    r.addr = r.addr.or(session_addr);
    for pt in pts {
        let (name, rate) = rtpmap.get(pt).cloned().unwrap_or_else(|| (match pt { 0 => "PCMU", 8 => "PCMA", _ => "" }.into(), 8000));
        r.formats.push((*pt, name, rate, fmtp.get(pt).cloned().unwrap_or_default()));
    }
    Some(r)
}

fn sdp_part(text: &str, content_type: &str) -> Option<String> {
    let b = content_type.split(';').find_map(|p| p.trim().strip_prefix("boundary="))?.trim_matches('"');
    for part in text.split(&format!("--{b}")) {
        let Some((head, body)) = part.split_once("\r\n\r\n").or_else(|| part.split_once("\n\n")) else { continue };
        if head.to_ascii_lowercase().contains("application/sdp") {
            return Some(body.to_string());
        }
    }
    None
}

/// The H.264 level we offer and answer with at most: 3.0, at most 720x576. With 3.1 a Xiaomi
/// (Snapdragon 8 Gen 2) sent 1280x720 at 30 fps, its camera dropped frames now and then, each
/// drop leaked a slot in its encoder, and after 16 its video stopped for good, 20 to 60 s into
/// each call. At 640x480 it has less than half the work.
pub const VIDEO_LEVEL: u8 = 0x1e;

/// The most video we take by default, in kbit/s.
pub const VIDEO_KBPS: u32 = 960;

/// The H.264 level for the largest picture a phone is set to take ("1280x720", "640x480" or
/// "320x240"; anything else, the usual).
pub fn video_level(size: &str) -> u8 {
    match size {
        "1280x720" => 31,
        "320x240" => 13,
        _ => VIDEO_LEVEL,
    }
}

/// Our video stream in an offer or answer.
pub struct OursVideo<'a> {
    pub port: u16,
    /// The H.264 level we offer (an answer has the chosen one).
    pub level: u8,
    /// The most we take, in kbit/s (b=AS): the other side sends no more.
    pub kbps: u32,
    /// None in an offer.
    pub chosen: Option<&'a VideoCodec>,
    pub direction: &'a str,
}

/// The payload type and orientation extension ID we offer for video.
pub const VIDEO_PT: u8 = 112;
pub const CVO_ID: u8 = 7;

/// What we write: an offer with everything, or an answer with what was chosen.
pub struct Ours<'a> {
    pub addr: Ipv6Addr,
    pub port: u16,
    pub session: u64,
    pub version: u64,
    /// None in an offer.
    pub chosen: Option<&'a Codec>,
    /// The codecs an offer has.
    pub audio: Audio,
    /// Preconditions, when the offer used them. Over Wi-Fi ours are always ready.
    pub preconditions: Option<bool>,
    pub direction: &'a str,
    /// Video, if we want it; refused (port 0) if the session has a video line and this is None.
    pub video: Option<OursVideo<'a>>,
    /// The session's m= lines so far, kept in order: an answer has the offer's, and a later
    /// offer may not drop any (RFC 3264 8). Empty for a first offer.
    pub lines: &'a [Line],
}

impl Ours<'_> {
    pub fn text(&self) -> String {
        let mut s = format!("v=0\r\no=- {} {} IN IP6 {}\r\ns=-\r\nc=IN IP6 {}\r\nt=0 0\r\n", self.session, self.version, self.addr, self.addr);
        let mut lines = self.lines.to_vec();
        if !lines.iter().any(|l| l.kind == "audio") {
            lines.insert(0, Line { kind: "audio".into(), proto: "RTP/AVP".into(), fmt: "0".into() });
        }
        if self.video.is_some() && !lines.iter().any(|l| l.kind == "video") {
            lines.push(Line { kind: "video".into(), proto: "RTP/AVP".into(), fmt: VIDEO_PT.to_string() });
        }
        let (mut audio_done, mut video_done) = (false, false);
        for l in &lines {
            if l.kind == "audio" && !audio_done {
                audio_done = true;
                s += &self.audio();
            } else if l.kind == "video" && !video_done && self.video.is_some() {
                video_done = true;
                s += &self.video();
            } else {
                video_done |= l.kind == "video";
                s += &format!("m={} 0 {} {}\r\n", l.kind, l.proto, l.fmt);
            }
        }
        s
    }

    fn qos(&self) -> String {
        let mut s = String::new();
        if let Some(remote_ready) = self.preconditions {
            s += "a=curr:qos local sendrecv\r\n";
            s += &format!("a=curr:qos remote {}\r\n", if remote_ready { "sendrecv" } else { "none" });
            s += "a=des:qos mandatory local sendrecv\r\na=des:qos mandatory remote sendrecv\r\n";
            if !remote_ready {
                s += "a=conf:qos remote sendrecv\r\n";
            }
        }
        s
    }

    fn audio(&self) -> String {
        let mut s = String::new();
        let fmt = |pt: u8, wb: bool, oa: bool, mode: Option<u8>| {
            let mut f = format!("a=rtpmap:{pt} {}/{}/1\r\na=fmtp:{pt} ", if wb { "AMR-WB" } else { "AMR" }, if wb { 16000 } else { 8000 });
            if oa {
                f += "octet-align=1;";
            }
            if let Some(m) = mode {
                f += &format!("mode-set={};", (0..=m).map(|x| x.to_string()).collect::<Vec<_>>().join(","));
            }
            f += "max-red=0\r\n";
            f
        };
        match self.chosen {
            None => {
                // what's turned on, best first: EVS, AMR-WB, AMR; keys at each clock rate
                let a = self.audio;
                let (mut pts, mut maps) = (vec![], String::new());
                if a.evs {
                    pts.push(EVS_PT);
                    maps += &format!("a=rtpmap:{EVS_PT} EVS/16000\r\na=fmtp:{EVS_PT} br=5.9-24.4;bw=nb-swb;max-red=0\r\n");
                }
                if a.amr_wb {
                    pts.extend([104, 102]);
                    maps += &fmt(104, true, false, None);
                    maps += &fmt(102, true, true, None);
                }
                if a.amr {
                    pts.extend([110, 108]);
                    maps += &fmt(110, false, false, None);
                    maps += &fmt(108, false, true, None);
                }
                if a.evs || a.amr_wb {
                    pts.push(105);
                    maps += "a=rtpmap:105 telephone-event/16000\r\na=fmtp:105 0-15\r\n";
                }
                if a.amr {
                    pts.push(100);
                    maps += "a=rtpmap:100 telephone-event/8000\r\na=fmtp:100 0-15\r\n";
                }
                let pts: Vec<String> = pts.iter().map(|p| p.to_string()).collect();
                // EVS up to 24.4 kbit/s with RTP, UDP and IPv6: 42
                s += &format!("m=audio {} RTP/AVP {}\r\nb=AS:{}\r\n{maps}", self.port, pts.join(" "), if a.evs { 42 } else { 41 });
            }
            Some(c) => {
                let dtmf = c.dtmf.map(|d| format!(" {d}")).unwrap_or_default();
                s += &format!("m=audio {} RTP/AVP {}{dtmf}\r\nb=AS:{}\r\n", self.port, c.pt, if c.evs.is_some() { 42 } else { 41 });
                if c.evs.is_some() {
                    s += &format!("a=rtpmap:{} EVS/16000\r\n", c.pt);
                    if !c.fmtp.is_empty() {
                        s += &format!("a=fmtp:{} {}\r\n", c.pt, c.fmtp);
                    }
                } else if c.fmtp.is_empty() {
                    s += &fmt(c.pt, c.wb, c.octet_align, None);
                } else {
                    s += &format!("a=rtpmap:{} {}/{}/1\r\na=fmtp:{} {}\r\n", c.pt, c.name(), c.rate(), c.pt, c.fmtp);
                }
                if let Some(d) = c.dtmf {
                    s += &format!("a=rtpmap:{d} telephone-event/{}\r\na=fmtp:{d} 0-15\r\n", c.rate());
                }
            }
        }
        s += &self.qos();
        s += &format!("a=ptime:20\r\na=maxptime:240\r\na={}\r\n", self.direction);
        s
    }

    fn video(&self) -> String {
        let Some(v) = &self.video else { return String::new() };
        let mut s;
        match v.chosen {
            None => {
                let pt = VIDEO_PT;
                s = format!("m=video {} RTP/AVP {pt}\r\nb=AS:{}\r\n", v.port, v.kbps);
                s += &format!("a=rtpmap:{pt} H264/90000\r\na=fmtp:{pt} profile-level-id=42C0{:02X};packetization-mode=1\r\n", v.level);
                s += &format!("a=rtcp-fb:{pt} nack pli\r\na=rtcp-fb:{pt} ccm fir\r\n");
                s += &format!("a=extmap:{CVO_ID} urn:3gpp:video-orientation\r\n");
            }
            Some(c) => {
                s = format!("m=video {} RTP/AVP {}\r\nb=AS:{}\r\n", v.port, c.pt, v.kbps);
                s += &format!("a=rtpmap:{} H264/90000\r\na=fmtp:{} {}\r\n", c.pt, c.pt, c.fmtp);
                for f in c.fb.iter().filter(|f| *f == "nack pli" || *f == "ccm fir") {
                    s += &format!("a=rtcp-fb:{} {f}\r\n", c.pt);
                }
                if let Some(id) = c.cvo {
                    s += &format!("a=extmap:{id} urn:3gpp:video-orientation\r\n");
                }
            }
        }
        s += &self.qos();
        s += &format!("a={}\r\n", v.direction);
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHONE: &str = "v=0\r\no=- 1 1 IN IP6 2001:db8::1\r\ns=-\r\nc=IN IP6 2001:db8::1\r\nt=0 0\r\nm=audio 30000 RTP/AVP 116 107 118 96 111 110\r\nb=AS:49\r\na=rtpmap:116 AMR-WB/16000/1\r\na=fmtp:116 mode-change-capability=2;max-red=0\r\na=rtpmap:107 AMR-WB/16000/1\r\na=fmtp:107 octet-align=1;mode-change-capability=2;max-red=0\r\na=rtpmap:118 AMR/8000/1\r\na=fmtp:118 mode-set=0,2,4,7\r\na=rtpmap:96 AMR/8000/1\r\na=rtpmap:111 telephone-event/16000\r\na=rtpmap:110 telephone-event/8000\r\na=curr:qos local none\r\na=curr:qos remote none\r\na=des:qos mandatory local sendrecv\r\na=des:qos optional remote sendrecv\r\na=sendrecv\r\n";

    #[test]
    fn answers_a_phone() {
        let r = Remote::parse(PHONE.as_bytes(), "application/sdp").unwrap();
        assert!(r.preconditions && !r.ready);
        assert_eq!(r.target().unwrap().1, 30000);
        let c = r.choose().unwrap();
        assert_eq!((c.wb, c.pt, c.octet_align, c.mode, c.dtmf), (true, 116, false, 2, Some(111)));
        let ours = Ours { addr: "2001:db8::2".parse().unwrap(), port: 4000, session: 1, version: 1, chosen: Some(&c), audio: Audio::ALL, preconditions: Some(false), direction: "sendrecv", video: None, lines: &r.lines };
        let back = Remote::parse(ours.text().as_bytes(), "application/sdp").unwrap();
        assert_eq!(back.choose().unwrap().pt, 116);
        assert!(back.ready);
    }

    /// What an Android phone offers for a video call, roughly.
    const VIDEO: &str = "m=video 40000 RTP/AVP 105 104 103\r\nb=AS:640\r\na=rtpmap:105 H265/90000\r\na=fmtp:105 profile-id=1;level-id=93\r\na=rtpmap:104 H264/90000\r\na=fmtp:104 profile-level-id=42C00C;packetization-mode=0\r\na=rtpmap:103 H264/90000\r\na=fmtp:103 profile-level-id=42C01E;packetization-mode=1;sprop-parameter-sets=Z0LAHtoCgL0g,aM4G4g==\r\na=rtcp-fb:* nack pli\r\na=rtcp-fb:103 ccm fir\r\na=rtcp-fb:103 ccm tmmbr\r\na=rtcp:40003\r\na=extmap:4 urn:3gpp:video-orientation\r\na=curr:qos local none\r\na=des:qos mandatory local sendrecv\r\na=sendrecv\r\n";

    #[test]
    fn answers_a_video_call() {
        let offer = format!("{PHONE}{VIDEO}m=text 41000 RTP/AVP 98\r\n");
        let r = Remote::parse(offer.as_bytes(), "application/sdp").unwrap();
        assert_eq!(r.lines.iter().map(|l| &l.kind[..]).collect::<Vec<_>>(), ["audio", "video", "text"]);
        let v = r.video.as_ref().unwrap();
        assert_eq!(v.rtcp_target().unwrap().1, 40003);
        let k = v.choose_video().unwrap();
        assert_eq!(k, VideoCodec { pt: 103, fmtp: "profile-level-id=42C01E;packetization-mode=1".into(), level: 30, fb: vec!["nack pli".into(), "ccm fir".into(), "ccm tmmbr".into()], cvo: Some(4) });
        assert_eq!(k.picture().0, 640);
        let c = r.choose().unwrap();
        let answer = |video: Option<OursVideo>| Ours { addr: "2001:db8::2".parse().unwrap(), port: 4000, session: 1, version: 1, chosen: Some(&c), audio: Audio::ALL, preconditions: Some(true), direction: "sendrecv", video, lines: &r.lines }.text();
        let yes = answer(Some(OursVideo { port: 4002, level: VIDEO_LEVEL, kbps: VIDEO_KBPS, chosen: Some(&k), direction: "recvonly" }));
        let m: Vec<&str> = yes.lines().filter(|l| l.starts_with("m=")).collect();
        assert_eq!(m, ["m=audio 4000 RTP/AVP 116 111", "m=video 4002 RTP/AVP 103", "m=text 0 RTP/AVP 98"]);
        assert!(yes.contains("a=rtcp-fb:103 nack pli\r\na=rtcp-fb:103 ccm fir\r\na=extmap:4 urn:3gpp:video-orientation\r\na=curr:qos local sendrecv"));
        assert!(!yes.contains("tmmbr") && !yes.contains("sprop") && yes.contains("a=recvonly\r\nm=text"));
        let back = Remote::parse(yes.as_bytes(), "application/sdp").unwrap();
        let bv = back.video.unwrap();
        assert_eq!((bv.direction.as_str(), bv.choose_video().unwrap().pt), ("recvonly", 103));
        // refused: port 0, in its place
        let no = answer(None);
        assert_eq!(no.lines().filter(|l| l.starts_with("m=")).collect::<Vec<_>>(), ["m=audio 4000 RTP/AVP 116 111", "m=video 0 RTP/AVP 105", "m=text 0 RTP/AVP 98"]);
        // only packetization-mode=0, or no H.264: nothing to choose
        let narrow = VIDEO.replace("packetization-mode=1", "packetization-mode=0");
        let r = Remote::parse(format!("{PHONE}{narrow}").as_bytes(), "application/sdp").unwrap();
        assert!(r.video.unwrap().choose_video().is_none());
    }

    #[test]
    fn evs_rates_and_bandwidths() {
        let e = |f: &str| evs_choice(f).map(|e| (e.rate, e.bw, e.hf_only));
        // what phones offer: 13.2 at the widest we have
        assert_eq!(e("br=5.9-24.4;bw=nb-swb;max-red=0"), Some((13200, 2, false)));
        assert_eq!(e(""), Some((13200, 2, false)));
        assert_eq!(e("br=13.2-24.4;bw=wb-fb;hf-only=1"), Some((13200, 2, true)));
        assert_eq!(e("bw=wb"), Some((13200, 1, false)));
        // what they receive, over what both send
        assert_eq!(e("br=5.9-24.4;br-recv=9.6;bw=swb;bw-recv=wb"), Some((9600, 1, false)));
        // 13.2 not allowed: the best up to 24.4, else the least
        assert_eq!(e("br=16.4-24.4"), Some((24400, 2, false)));
        assert_eq!(e("br=32-64"), Some((32000, 2, false)));
        // narrowband can't go past 24.4, nor SWB below 9.6
        assert_eq!(e("br=32;bw=nb"), None);
        assert_eq!(e("br=7.2;bw=nb-swb"), Some((7200, 1, false)));
        assert_eq!(e("br=5.9"), None, "VBR only");
        assert_eq!(e("bw=fb"), None, "full band only");
        assert_eq!(e("br=x"), None);
    }

    /// Codecs turned off are neither offered nor taken.
    #[test]
    fn codecs_turned_off() {
        let offer = |a: Audio| {
            let t = Ours { addr: "2001:db8::2".parse().unwrap(), port: 4000, session: 1, version: 1, chosen: None, audio: a, preconditions: None, direction: "sendrecv", video: None, lines: &[] }.text();
            t.lines().find(|l| l.starts_with("m=audio")).unwrap().to_string()
        };
        let all = if cfg!(feature = "evs") { "m=audio 4000 RTP/AVP 106 104 102 110 108 105 100" } else { "m=audio 4000 RTP/AVP 104 102 110 108 105 100" };
        assert_eq!(offer(Audio::ALL), all);
        assert_eq!(offer(Audio::without(&["evs".into(), "AMR-WB".into()])), "m=audio 4000 RTP/AVP 110 108 100");
        assert_eq!(offer(Audio::without(&["AMR".into()])), all.replace(" 110 108", "").replace(" 100", ""));
        assert!(!Audio::without(&["EVS".into(), "AMR-WB".into(), "AMR".into()]).any());
        assert_eq!(Audio::without(&["EVS".into()]).any(), true);
        // their AMR-WB and AMR: what we take
        let theirs = "v=0\r\no=- 1 1 IN IP6 2001:db8::9\r\ns=-\r\nc=IN IP6 2001:db8::9\r\nt=0 0\r\nm=audio 5000 RTP/AVP 116 118 97\r\na=rtpmap:116 EVS/16000\r\na=rtpmap:118 AMR-WB/16000\r\na=rtpmap:97 AMR/8000\r\n";
        let r = Remote::parse(theirs.as_bytes(), "application/sdp").unwrap();
        let pick = |off: &[&str]| r.choose_among(Audio::without(&off.iter().map(|x| x.to_string()).collect::<Vec<_>>())).map(|c| c.pt);
        assert_eq!(pick(&[]), Some(if cfg!(feature = "evs") { 116 } else { 118 }));
        assert_eq!(pick(&["EVS"]), Some(118));
        assert_eq!(pick(&["EVS", "AMR-WB"]), Some(97));
        assert_eq!(pick(&["EVS", "AMR"]), Some(118));
        assert_eq!(pick(&["EVS", "AMR-WB", "AMR"]), None);
    }

    /// An EVS offer gets EVS back, with its fmtp, when the phone has it; else AMR-WB.
    #[test]
    fn answers_evs() {
        let offer = "v=0\r\no=- 1 1 IN IP6 2001:db8::9\r\ns=-\r\nc=IN IP6 2001:db8::9\r\nt=0 0\r\nm=audio 5000 RTP/AVP 116 118 100\r\na=rtpmap:116 EVS/16000\r\na=fmtp:116 br=5.9-24.4;bw=nb-swb;max-red=0\r\na=rtpmap:118 AMR-WB/16000\r\na=fmtp:118 mode-change-capability=2;max-red=0\r\na=rtpmap:100 telephone-event/16000\r\n";
        let c = Remote::parse(offer.as_bytes(), "application/sdp").unwrap().choose().unwrap();
        if !cfg!(feature = "evs") {
            assert_eq!((c.pt, c.name()), (118, "AMR-WB"));
            return;
        }
        assert_eq!((c.pt, c.name(), c.evs.clone().unwrap().rate, c.dtmf), (116, "EVS", 13200, Some(100)));
        let ours = Ours { addr: "2001:db8::2".parse().unwrap(), port: 4000, session: 1, version: 1, chosen: Some(&c), audio: Audio::ALL, preconditions: None, direction: "sendrecv", video: None, lines: &[] };
        let t = ours.text();
        assert!(t.contains("m=audio 4000 RTP/AVP 116 100\r\nb=AS:42\r\na=rtpmap:116 EVS/16000\r\na=fmtp:116 br=5.9-24.4;bw=nb-swb;max-red=0\r\n"), "{t}");
    }

    #[test]
    fn offers_video() {
        let ours = Ours { addr: "2001:db8::2".parse().unwrap(), port: 4000, session: 1, version: 1, chosen: None, audio: Audio::ALL, preconditions: None, direction: "sendrecv", video: Some(OursVideo { port: 4002, level: VIDEO_LEVEL, kbps: 512, chosen: None, direction: "sendrecv" }), lines: &[] };
        assert!(ours.text().contains("m=video 4002 RTP/AVP 112\r\nb=AS:512\r\n"), "the most video we take");
        let r = Remote::parse(ours.text().as_bytes(), "application/sdp").unwrap();
        assert_eq!(r.choose().unwrap().pt, if cfg!(feature = "evs") { EVS_PT } else { 104 });
        let v = r.video.unwrap();
        assert_eq!((v.port, v.choose_video().unwrap().level, v.cvo), (4002, 0x1e, Some(CVO_ID)));
        // a higher level from them is answered with ours, both in the fmtp and as what we send
        let high = VIDEO.replace("42C01E", "42C01F");
        let k = Remote::parse(format!("{PHONE}{high}").as_bytes(), "application/sdp").unwrap().video.unwrap().choose_video().unwrap();
        assert_eq!((k.level, k.fmtp.as_str()), (0x1e, "profile-level-id=42C01E;packetization-mode=1"));
        // a phone set for 1280x720 takes their 3.1, and sends that size itself
        let r = Remote::parse(format!("{PHONE}{high}").as_bytes(), "application/sdp").unwrap();
        let k = r.video.unwrap().choose_video_at(video_level("1280x720")).unwrap();
        assert_eq!((k.level, k.picture().0), (31, 1280));
        assert_eq!((video_level("320x240"), video_level("nonsense")), (13, VIDEO_LEVEL));
        // a later offer keeps a refused video line
        let lines = [Line { kind: "audio".into(), proto: "RTP/AVP".into(), fmt: "104".into() }, Line { kind: "video".into(), proto: "RTP/AVP".into(), fmt: "103".into() }];
        let later = Ours { video: None, lines: &lines, ..ours };
        assert!(later.text().contains("m=video 0 RTP/AVP 103\r\n"));
    }

    #[test]
    fn mode_sets_and_what_we_cant_do() {
        let only = |f: &str| format!("v=0\r\nc=IN IP6 ::1\r\nm=audio 1 RTP/AVP 97\r\na=rtpmap:97 AMR/8000\r\na=fmtp:97 {f}\r\n");
        let c = |f: &str| Remote::parse(only(f).as_bytes(), "application/sdp").unwrap().choose();
        assert_eq!(c("mode-set=0,2,4,7").unwrap().mode, 7);
        assert_eq!(c("mode-set=0,2,4").unwrap().mode, 4);
        assert!(c("interleaving=4").is_none());
        assert!(c("crc=1").is_none());
        assert!(c("mode-set=9").is_none());
        assert!(Remote::parse(b"v=0\r\nm=audio 1 RTP/AVP 0\r\n", "application/sdp").unwrap().choose().is_none());
    }

    #[test]
    fn inside_multipart() {
        let body = format!("--b1\r\nContent-Type: application/vnd.3gpp.foo\r\n\r\nx\r\n--b1\r\nContent-Type: application/sdp\r\n\r\n{PHONE}\r\n--b1--\r\n");
        assert!(Remote::parse(body.as_bytes(), "multipart/mixed;boundary=b1").unwrap().choose().is_some());
    }

    #[test]
    fn garbage() {
        for s in ["", "m=", "m=audio", "m=audio x RTP/AVP", "m=audio 1 RTP/AVP 1\r\na=rtpmap:", "c=IN IP6\r\nm=audio 9 RTP/AVP 5\r\na=fmtp:5"] {
            let _ = Remote::parse(s.as_bytes(), "application/sdp").map(|r| r.choose());
        }
    }
}
