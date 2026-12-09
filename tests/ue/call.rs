//! Making calls.

use super::ims::{token, Phone, Sip, DOMAIN};
use crate::lab::Lab;
use std::net::Ipv6Addr;

/// A dialog as one phone sees it.
pub struct Dialog {
    pub call_id: String,
    pub local: String,
    pub remote: String,
    pub target: String,
    pub cseq: u32,
}

impl Dialog {
    pub fn send(&mut self, lab: &mut Lab, p: &mut Phone, method: &str, extra: &str, body: &[u8]) {
        if method != "ACK" {
            self.cseq += 1;
        }
        let m = format!(
            "{method} {} SIP/2.0\r\nVia: {}\r\nMax-Forwards: 70\r\nRoute: <sip:[{}]:6100;lr>\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: {} {method}\r\n{extra}Content-Length: {}\r\n\r\n",
            self.target, p.via(p.style.tcp), p.t.pcscf(), self.local, self.remote, self.call_id, self.cseq, body.len()
        );
        p.send_sip(lab, &m, body);
    }
}

pub fn sdp(addr: Ipv6Addr, port: u16, extra: &str) -> String {
    format!("v=0\r\no=- 1 1 IN IP6 {addr}\r\ns=-\r\nc=IN IP6 {addr}\r\nt=0 0\r\nm=audio {port} RTP/AVP 98 99\r\na=rtpmap:98 AMR-WB/16000\r\na=rtpmap:99 telephone-event/16000\r\na=curr:qos local none\r\na=des:qos mandatory local sendrecv\r\na=rtcp:{}\r\n{extra}", port + 1)
}

pub fn sdp_target(m: &Sip) -> (Ipv6Addr, u16) {
    let s = String::from_utf8(m.body.clone()).unwrap();
    let a = s.lines().find_map(|l| l.strip_prefix("c=IN IP6 ")).unwrap().parse().unwrap();
    let p = s.lines().find_map(|l| l.strip_prefix("m=audio ")).unwrap().split(' ').next().unwrap().parse().unwrap();
    assert!(s.contains("a=rtpmap:98 AMR-WB/16000") && s.contains("RTP/AVP 98 99"), "codecs untouched");
    assert!(s.contains(&format!("a=rtcp:{}", p + 1)) && !s.contains("candidate"));
    assert!(s.lines().any(|l| l.starts_with("o=") && l.ends_with(&format!("IN IP6 {a}"))));
    (a, p)
}

pub const SDP: &str = "Content-Type: application/sdp\r\n";

pub fn invite(lab: &mut Lab, a: &mut Phone, uri: &str, body: &str) -> Dialog {
    let mut d = Dialog { call_id: token(), local: format!("<sip:1001@{DOMAIN}>;tag={}", token()), remote: format!("<{uri}>"), target: uri.into(), cseq: 0 };
    let extra = format!("{SDP}Contact: {};+g.3gpp.icsi-ref=\"x\"\r\nSupported: 100rel,precondition\r\nRequire: sec-agree\r\nProxy-Require: sec-agree\r\nSecurity-Verify: ipsec-3gpp;secret=1\r\nP-Preferred-Identity: <sip:9999@x>\r\nP-Asserted-Identity: <sip:9999@x>\r\nP-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel\r\nAccept-Contact: *;+g.3gpp.icsi-ref=\"x\"\r\nP-Access-Network-Info: IEEE-802.11;i-wlan-node-id=ffffffffffff\r\n", a.contact());
    d.send(lab, a, "INVITE", &extra, body.as_bytes());
    d
}

/// A complete call, up to both having sound. Returns both dialogs.
pub fn talk(lab: &mut Lab, a: &mut Phone, b: &mut Phone, uri: &str) -> (Dialog, Dialog) {
    let candidate = "a=candidate:1 1 UDP 1 2001:db8::1 4000 typ host\r\n";
    let body = sdp(a.me(), 5000, candidate);
    let mut da = invite(lab, a, uri, &body);
    assert_eq!(a.next(lab).code(), 100);
    let inv = b.next(lab);
    assert_eq!(inv.method(), "INVITE");
    assert_eq!(format!("<{}>", inv.uri()), b.contact());
    let text = format!("{inv:?}");
    for bad in ["sec-agree", "Security", "sip:9999@", "ffffffffffff", "Require"] {
        assert!(!text.contains(bad), "{bad} leaked to the other phone");
    }
    assert_eq!(inv.get("P-Asserted-Identity"), format!("<sip:1001@{DOMAIN}>, <tel:1001>"));
    assert_eq!(inv.get("P-Asserted-Service"), "urn:urn-7:3gpp-service.ims.icsi.mmtel");
    assert_eq!(inv.get("Max-Forwards"), "69");
    assert_eq!(inv.get("Supported"), "100rel,precondition");
    assert!(inv.get("Contact").contains(&a.me().to_string()) && inv.get("Contact").contains("+g.3gpp"));
    assert!(inv.all("Record-Route").iter().all(|r| r.contains(&a.t.pcscf().to_string())));
    let to_a = sdp_target(&inv);
    assert_eq!(to_a.0, b.t.pcscf());

    // 183 with preconditions, PRACK, UPDATE
    let rel = format!("{SDP}Contact: {}\r\nRequire: 100rel\r\nRSeq: 1\r\nP-Access-Network-Info: x\r\n", b.contact());
    b.respond(lab, &inv, 183, "Session Progress", &rel, sdp(b.me(), 6000, "").as_bytes());
    let r = a.next(lab);
    assert_eq!(r.code(), 183);
    assert_eq!(r.all("Via").len(), 1);
    assert_eq!((r.get("RSeq"), r.get("Require")), ("1", "100rel"));
    assert!(r.find("P-Access-Network-Info").is_none());
    let to_b = sdp_target(&r);
    assert_ne!(to_a.1, to_b.1);
    da.remote = r.get("To").into();
    da.target = r.get("Contact").trim_matches(['<', '>']).into();
    da.send(lab, a, "PRACK", "RAck: 1 1 INVITE\r\n", &[]);
    let m = b.next(lab);
    assert_eq!((m.method(), m.get("RAck")), ("PRACK", "1 1 INVITE"));
    b.respond(lab, &m, 200, "OK", "", &[]);
    assert_eq!(a.next(lab).get("CSeq"), "2 PRACK");
    let offer = sdp(a.me(), 5000, "");
    da.send(lab, a, "UPDATE", SDP, offer.as_bytes());
    let m = b.next(lab);
    assert_eq!(m.method(), "UPDATE");
    assert_eq!(sdp_target(&m), to_a, "the same ports for the whole call");
    b.respond(lab, &m, 200, "OK", SDP, sdp(b.me(), 6000, "").as_bytes());
    assert_eq!(sdp_target(&a.next(lab)), to_b);

    b.respond(lab, &inv, 180, "Ringing", &format!("Contact: {}\r\n", b.contact()), &[]);
    assert_eq!(a.next(lab).code(), 180);
    b.respond(lab, &inv, 200, "OK", &format!("Contact: {}\r\n", b.contact()), &[]);
    let ok = a.next(lab);
    assert_eq!((ok.code(), ok.get("CSeq")), (200, "1 INVITE"));
    assert_eq!(ok.get("P-Asserted-Identity"), format!("<sip:1002@{DOMAIN}>, <tel:1002>"));
    let last = std::mem::replace(&mut da.cseq, 1);
    da.send(lab, a, "ACK", "", &[]);
    da.cseq = last;
    assert_eq!(b.next(lab).method(), "ACK");

    sound(lab, a, b, to_a, to_b);
    let db = Dialog { call_id: da.call_id.clone(), local: da.remote.clone(), remote: da.local.clone(), target: a.contact().trim_matches(['<', '>']).into(), cseq: 100 };
    (da, db)
}

pub fn sound(lab: &mut Lab, a: &mut Phone, b: &mut Phone, to_a: (Ipv6Addr, u16), to_b: (Ipv6Addr, u16)) {
    for (i, off) in [(0u8, 0u16), (1, 1)] {
        a.send_rtp(lab, 5000 + off, (to_b.0, to_b.1 + off), &[i, 1, 2]);
        b.pump(lab);
        assert_eq!(b.rtp.pop_front().unwrap(), (to_a.1 + off, 6000 + off, vec![i, 1, 2]), "symmetric ports");
        b.send_rtp(lab, 6000 + off, (to_a.0, to_a.1 + off), &[i, 9]);
        a.pump(lab);
        assert_eq!(a.rtp.pop_front().unwrap(), (to_b.1 + off, 5000 + off, vec![i, 9]));
    }
}

