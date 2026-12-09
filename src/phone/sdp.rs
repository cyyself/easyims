//! SDP offers and answers (RFC 3264) for one audio stream, with AMR-WB and AMR (RFC 4867),
//! telephone-event, and the precondition attributes of RFC 3312 when the other side uses them.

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
}

impl Codec {
    pub fn rate(&self) -> u32 {
        if self.wb { 16000 } else { 8000 }
    }
    pub fn name(&self) -> &'static str {
        if self.wb { "AMR-WB" } else { "AMR" }
    }
}

/// One media description of someone else's SDP.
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
}

impl Remote {
    pub fn parse(body: &[u8], content_type: &str) -> Option<Remote> {
        let text = String::from_utf8_lossy(body);
        let text = if content_type.starts_with("multipart/") { sdp_part(&text, content_type)? } else { text.to_string() };
        let mut r = Remote { direction: "sendrecv".into(), ..Default::default() };
        let (mut in_audio, mut seen_audio) = (false, false);
        let mut session_addr = None;
        let mut rtpmap = std::collections::HashMap::new();
        let mut fmtp = std::collections::HashMap::new();
        let mut pts = vec![];
        for line in text.lines() {
            let line = line.trim();
            if let Some(m) = line.strip_prefix("m=") {
                in_audio = m.starts_with("audio ") && !seen_audio;
                if in_audio {
                    seen_audio = true;
                    let f: Vec<&str> = m.split_whitespace().collect();
                    r.port = f.get(1)?.split('/').next()?.parse().ok()?;
                    pts = f.iter().skip(3).filter_map(|p| p.parse::<u8>().ok()).collect();
                }
                continue;
            }
            if let Some(c) = line.strip_prefix("c=") {
                let a = c.split_whitespace().nth(2).and_then(|a| a.split('/').next()?.parse::<IpAddr>().ok());
                if in_audio { r.addr = a } else if !seen_audio { session_addr = a }
                continue;
            }
            if !in_audio && seen_audio {
                continue;
            }
            let Some(a) = line.strip_prefix("a=") else { continue };
            if ["sendrecv", "sendonly", "recvonly", "inactive"].contains(&a) {
                r.direction = a.into();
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
            }
        }
        if !seen_audio {
            return None;
        }
        r.addr = r.addr.or(session_addr);
        for pt in pts {
            let (name, rate) = rtpmap.get(&pt).cloned().unwrap_or_else(|| (match pt { 0 => "PCMU", 8 => "PCMA", _ => "" }.into(), 8000));
            r.formats.push((pt, name, rate, fmtp.get(&pt).cloned().unwrap_or_default()));
        }
        Some(r)
    }

    pub fn target(&self) -> Option<(Ipv6Addr, u16)> {
        match self.addr? {
            IpAddr::V6(a) if self.port != 0 => Some((a, self.port)),
            _ => None,
        }
    }

    /// The first format of theirs that we can speak.
    pub fn choose(&self) -> Option<Codec> {
        let dtmf = |rate: u32| self.formats.iter().find(|f| f.1.eq_ignore_ascii_case("telephone-event") && f.2 == rate).map(|f| f.0);
        for (pt, name, rate, fmtp) in &self.formats {
            let wb = name.eq_ignore_ascii_case("AMR-WB") && *rate == 16000;
            if !wb && !(name.eq_ignore_ascii_case("AMR") && *rate == 8000) {
                continue;
            }
            let p = |n: &str| fmtp.split(';').find_map(|x| x.trim().strip_prefix(n).map(|v| v.trim().to_string()));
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
            return Some(Codec { wb, pt: *pt, octet_align, mode, dtmf: dtmf(*rate), fmtp: fmtp.clone() });
        }
        None
    }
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

/// What we write: an offer with everything, or an answer with what was chosen.
pub struct Ours<'a> {
    pub addr: Ipv6Addr,
    pub port: u16,
    pub session: u64,
    pub version: u64,
    /// None in an offer.
    pub chosen: Option<&'a Codec>,
    /// Preconditions, when the offer used them. Over Wi-Fi ours are always ready.
    pub preconditions: Option<bool>,
    pub direction: &'a str,
}

impl Ours<'_> {
    pub fn text(&self) -> String {
        let mut s = format!("v=0\r\no=- {} {} IN IP6 {}\r\ns=-\r\nc=IN IP6 {}\r\nt=0 0\r\n", self.session, self.version, self.addr, self.addr);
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
                s += &format!("m=audio {} RTP/AVP 104 102 110 108 105 100\r\nb=AS:41\r\n", self.port);
                s += &fmt(104, true, false, None);
                s += &fmt(102, true, true, None);
                s += &fmt(110, false, false, None);
                s += &fmt(108, false, true, None);
                s += "a=rtpmap:105 telephone-event/16000\r\na=fmtp:105 0-15\r\na=rtpmap:100 telephone-event/8000\r\na=fmtp:100 0-15\r\n";
            }
            Some(c) => {
                let dtmf = c.dtmf.map(|d| format!(" {d}")).unwrap_or_default();
                s += &format!("m=audio {} RTP/AVP {}{dtmf}\r\nb=AS:41\r\n", self.port, c.pt);
                if c.fmtp.is_empty() {
                    s += &fmt(c.pt, c.wb, c.octet_align, None);
                } else {
                    s += &format!("a=rtpmap:{} {}/{}/1\r\na=fmtp:{} {}\r\n", c.pt, c.name(), c.rate(), c.pt, c.fmtp);
                }
                if let Some(d) = c.dtmf {
                    s += &format!("a=rtpmap:{d} telephone-event/{}\r\na=fmtp:{d} 0-15\r\n", c.rate());
                }
            }
        }
        if let Some(remote_ready) = self.preconditions {
            s += "a=curr:qos local sendrecv\r\n";
            s += &format!("a=curr:qos remote {}\r\n", if remote_ready { "sendrecv" } else { "none" });
            s += "a=des:qos mandatory local sendrecv\r\na=des:qos mandatory remote sendrecv\r\n";
            if !remote_ready {
                s += "a=conf:qos remote sendrecv\r\n";
            }
        }
        s += &format!("a=ptime:20\r\na=maxptime:240\r\na={}\r\n", self.direction);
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
        let ours = Ours { addr: "2001:db8::2".parse().unwrap(), port: 4000, session: 1, version: 1, chosen: Some(&c), preconditions: Some(false), direction: "sendrecv" };
        let back = Remote::parse(ours.text().as_bytes(), "application/sdp").unwrap();
        assert_eq!(back.choose().unwrap().pt, 116);
        assert!(back.ready);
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
