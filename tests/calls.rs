mod lab;
mod ue;

use lab::Lab;
use std::net::Ipv6Addr;
use ue::call::{invite, sdp, sdp_target, sound, talk, Dialog, SDP};
use ue::ims::{token, Phone, Style, DOMAIN};

fn pair(styles: [Style; 2]) -> (Lab, Phone, Phone) {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let [sa, sb] = styles;
    let a = Phone::ready(&mut lab, &sims[0], 1, "1001", sa);
    let b = Phone::ready(&mut lab, &sims[1], 2, "1002", sb);
    (lab, a, b)
}

/// As `pair`, with phones free to keep SIP on UDP (sip_transport = "any").
fn pair_any(styles: [Style; 2]) -> (Lab, Phone, Phone) {
    let (mut lab, sims) = Lab::with(&["1001", "1002"], |c| c.sip_transport = easyims::config::SipTransport::Any);
    let [sa, sb] = styles;
    let a = Phone::ready(&mut lab, &sims[0], 1, "1001", sa);
    let b = Phone::ready(&mut lab, &sims[1], 2, "1002", sb);
    (lab, a, b)
}

fn udp() -> Style {
    Style::default()
}

#[test]
fn calls_between_all_kinds_of_phones() {
    let styles = [udp(), Style { tcp: true, ..udp() }, Style { sec: false, ..udp() }, Style { ealg: "null", alg: "hmac-md5-96", tcp: true, ..udp() }];
    for sa in &styles {
        for sb in &styles {
            let (mut lab, mut a, mut b) = pair([sa.clone(), sb.clone()]);
            let (mut da, _) = talk(&mut lab, &mut a, &mut b, "tel:1002;phone-context=ims.mnc001.mcc001.3gppnetwork.org");
            da.send(&mut lab, &mut a, "BYE", "", &[]);
            let m = b.next(&mut lab);
            assert_eq!(m.method(), "BYE");
            b.respond(&mut lab, &m, 200, "OK", "", &[]);
            assert_eq!(a.next(&mut lab).code(), 200);
            lab.advance(60_000);
            assert!(a.quiet(&mut lab) && b.quiet(&mut lab), "{:?} {:?}", a.got, b.got);
            // the relay is closed
            a.send_rtp(&mut lab, 5000, (a.t.pcscf(), 20000), &[1]);
            b.pump(&mut lab);
            assert!(b.rtp.is_empty());
        }
    }
}

#[test]
fn ways_to_dial() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    for uri in ["sip:1002@ims.mnc001.mcc001.3gppnetwork.org;user=phone", "tel:1002", "tel:+1002", "sip:+1002@x"] {
        let (_, mut db) = talk(&mut lab, &mut a, &mut b, uri);
        // this time the callee hangs up
        db.send(&mut lab, &mut b, "BYE", "", &[]);
        let m = a.next(&mut lab);
        assert_eq!(m.method(), "BYE");
        a.respond(&mut lab, &m, 200, "OK", "", &[]);
        assert_eq!(b.next(&mut lab).code(), 200);
    }
}

fn result(lab: &mut Lab, a: &mut Phone, uri: &str) -> u16 {
    let body = sdp(a.me(), 5000, "");
    invite(lab, a, uri, &body);
    let mut r = a.next(lab);
    if r.code() == 100 {
        r = a.next(lab);
    }
    r.code()
}

#[test]
fn calls_that_cannot_work() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", udp());
    assert_eq!(result(&mut lab, &mut a, "tel:1002"), 480);
    assert_eq!(result(&mut lab, &mut a, "tel:5555"), 404);
    assert_eq!(result(&mut lab, &mut a, "sip:bob@example.com"), 404);
    assert_eq!(result(&mut lab, &mut a, "tel:1001"), 486);
    for sos in ["urn:service:sos", "urn:service:sos.police", "tel:112", "tel:911", "sip:110@x"] {
        assert_eq!(result(&mut lab, &mut a, sos), 403);
    }
    // registered, but its tunnel is gone
    let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", udp());
    b.t.exchange(37, &[(42, vec![1, 0, 0, 0])], &mut |n, d| lab.send(lab::phone_addr(2), n, d)).unwrap();
    assert_eq!(result(&mut lab, &mut a, "tel:1002"), 480);
}

#[test]
fn busy() {
    for tcp in [false, true] {
        // repeated answers are for UDP
        let (mut lab, mut a, mut b) = pair_any([udp(), Style { tcp, ..udp() }]);
        let body = sdp(a.me(), 5000, "");
        let d = invite(&mut lab, &mut a, "tel:1002", &body);
        assert_eq!(a.next(&mut lab).code(), 100);
        let inv = b.next(&mut lab);
        b.respond(&mut lab, &inv, 486, "Busy Here", "", &[]);
        assert_eq!(b.next(&mut lab).method(), "ACK");
        let r = a.next(&mut lab);
        assert_eq!(r.code(), 486);
        // until the caller acknowledges it, it's repeated
        lab.advance(600);
        assert_eq!(a.next(&mut lab).code(), 486);
        let m = format!("ACK tel:1002 SIP/2.0\r\nVia: {}\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 1 ACK\r\nContent-Length: 0\r\n\r\n", r.get("Via"), d.local, r.get("To"), d.call_id);
        a.send_sip(&mut lab, &m, &[]);
        lab.advance(40_000);
        assert!(a.quiet(&mut lab) && b.quiet(&mut lab));
    }
}

#[test]
fn caller_gives_up() {
    for early in [false, true] {
        let (mut lab, mut a, mut b) = pair([udp(), udp()]);
        let body = sdp(a.me(), 5000, "");
        let d = invite(&mut lab, &mut a, "tel:1002", &body);
        let trying = a.next(&mut lab);
        let inv = b.next(&mut lab);
        let cancel = format!("CANCEL tel:1002 SIP/2.0\r\nVia: {}\r\nFrom: {}\r\nTo: <tel:1002>\r\nCall-ID: {}\r\nCSeq: 1 CANCEL\r\nContent-Length: 0\r\n\r\n", trying.get("Via"), d.local, d.call_id);
        if early {
            a.send_sip(&mut lab, &cancel, &[]);
            assert!(b.quiet(&mut lab), "not before the phone has reacted");
        }
        b.respond(&mut lab, &inv, 180, "Ringing", "", &[]);
        if early {
            assert_eq!(a.next(&mut lab).get("CSeq"), "1 CANCEL");
            assert_eq!(a.next(&mut lab).code(), 180);
        } else {
            assert_eq!(a.next(&mut lab).code(), 180);
            a.send_sip(&mut lab, &cancel, &[]);
            assert_eq!(a.next(&mut lab).get("CSeq"), "1 CANCEL");
        }
        let c = b.next(&mut lab);
        assert_eq!((c.method(), c.get("Via"), c.uri()), ("CANCEL", inv.all("Via")[0].as_str(), inv.uri()));
        b.respond(&mut lab, &c, 200, "OK", "", &[]);
        b.respond(&mut lab, &inv, 487, "Request Terminated", "", &[]);
        assert_eq!(b.next(&mut lab).method(), "ACK");
        assert_eq!(a.next(&mut lab).code(), 487);
        lab.advance(1000);
        assert!(b.quiet(&mut lab));
    }
}

#[test]
fn nobody_answers() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    let body = sdp(a.me(), 5000, "");
    invite(&mut lab, &mut a, "tel:1002", &body);
    a.next(&mut lab);
    // the phone never reacts: the INVITE is repeated, then given up
    lab.advance(33_000);
    b.pump(&mut lab);
    assert!((5..9).contains(&b.got.len()), "{} INVITEs", b.got.len());
    b.got.clear();
    assert_eq!(a.next(&mut lab).code(), 408);
}

fn wait(lab: &mut Lab, a: &mut Phone, b: &mut Phone, seconds: usize) {
    for _ in 0..seconds {
        lab.advance(1_000);
        a.pump(lab);
        b.pump(lab);
    }
}

#[test]
fn rings_forever() {
    for end in [None, Some(487), Some(200)] {
        let (mut lab, mut a, mut b) = pair([udp(), udp()]);
        let body = sdp(a.me(), 5000, "");
        invite(&mut lab, &mut a, "tel:1002", &body);
        a.next(&mut lab);
        let inv = b.next(&mut lab);
        b.respond(&mut lab, &inv, 180, "Ringing", "", &[]);
        assert_eq!(a.next(&mut lab).code(), 180);
        wait(&mut lab, &mut a, &mut b, 181);
        assert!(a.got.is_empty() && b.got.is_empty(), "three minutes aren't too long");
        wait(&mut lab, &mut a, &mut b, 20);
        assert!(a.got.is_empty(), "the callee decides what happened: {:?}", a.got);
        let c = b.next(&mut lab);
        assert_eq!(c.method(), "CANCEL");
        b.respond(&mut lab, &c, 200, "OK", "", &[]);
        b.got.clear();
        if let Some(code) = end {
            // refused, or picked up at that moment
            b.respond(&mut lab, &inv, code, "x", &format!("Contact: {}\r\n", b.contact()), &[]);
            assert_eq!(a.next(&mut lab).code(), code);
        } else {
            wait(&mut lab, &mut a, &mut b, 33);
            assert_eq!(a.next(&mut lab).code(), 408);
        }
        assert_eq!(b.got.pop_front().map(|m| m.method().to_string()), (end == Some(487)).then(|| "ACK".to_string()));
    }
}

#[test]
fn rings_for_long_and_says_so() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    let body = sdp(a.me(), 5000, "");
    invite(&mut lab, &mut a, "tel:1002", &body);
    a.next(&mut lab);
    let inv = b.next(&mut lab);
    for _ in 0..8 {
        b.respond(&mut lab, &inv, 180, "Ringing", "", &[]);
        assert_eq!(a.next(&mut lab).code(), 180);
        wait(&mut lab, &mut a, &mut b, 60);
    }
    b.respond(&mut lab, &inv, 200, "OK", &format!("Contact: {}\r\n", b.contact()), &[]);
    assert_eq!(a.next(&mut lab).code(), 200);
}

#[test]
fn lost_messages() {
    // UDP's: TCP loses nothing
    let (mut lab, mut a, mut b) = pair_any([udp(), udp()]);
    let body = sdp(a.me(), 5000, "");
    b.lose = 1;
    invite(&mut lab, &mut a, "tel:1002", &body);
    a.next(&mut lab);
    assert!(b.quiet(&mut lab));
    lab.advance(600);
    let inv = b.next(&mut lab);
    assert_eq!(inv.method(), "INVITE");
    // a lost 200 is repeated by the phone, and must get through again
    a.lose = 1;
    b.respond(&mut lab, &inv, 200, "OK", &format!("Contact: {}\r\n", b.contact()), &[]);
    assert!(a.quiet(&mut lab));
    b.respond(&mut lab, &inv, 200, "OK", &format!("Contact: {}\r\n", b.contact()), &[]);
    assert_eq!(a.next(&mut lab).code(), 200);
}

#[test]
fn a_phone_disappears() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    let (da, _) = talk(&mut lab, &mut a, &mut b, "tel:1002");
    a.t.exchange(37, &[(42, vec![1, 0, 0, 0])], &mut |n, d| lab.send(lab::phone_addr(1), n, d)).unwrap();
    lab.advance(20_000);
    assert!(b.quiet(&mut lab), "it may come back");
    lab.advance(10_100);
    let m = b.next(&mut lab);
    assert_eq!((m.method(), m.get("From"), m.get("To")), ("BYE", &da.local[..], &da.remote[..]));
    assert!(m.get("CSeq").split(' ').next().unwrap().parse::<u32>().unwrap() > da.cseq);
    b.respond(&mut lab, &m, 200, "OK", "", &[]);
    lab.advance(5000);
    assert!(b.quiet(&mut lab));
}

#[test]
fn strangers() {
    let (mut lab, sims) = Lab::new(&["1001", "1002", "1003"]);
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", udp());
    let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", udp());
    let mut c = Phone::ready(&mut lab, &sims[2], 3, "1003", udp());
    let (da, _) = talk(&mut lab, &mut a, &mut b, "tel:1002");
    // C knows everything about the call, and can't touch it
    let mut dc = Dialog { call_id: da.call_id.clone(), local: da.local.clone(), remote: da.remote.clone(), target: da.target.clone(), cseq: 50 };
    dc.send(&mut lab, &mut c, "BYE", "", &[]);
    assert_eq!(c.next(&mut lab).code(), 481);
    let body = sdp(c.me(), 5000, "");
    (dc.remote, dc.target) = ("<tel:1002>".into(), "tel:1002".into());
    dc.send(&mut lab, &mut c, "INVITE", SDP, body.as_bytes());
    assert_eq!(c.next(&mut lab).code(), 482);
    for port in (20000..60000).step_by(200) {
        c.send_rtp(&mut lab, 5000, (c.t.pcscf(), port), b"listen to me");
    }
    a.pump(&mut lab);
    b.pump(&mut lab);
    assert!(a.quiet(&mut lab) && b.quiet(&mut lab) && a.rtp.is_empty() && b.rtp.is_empty());
    // the relay doesn't send to third parties
    let body = sdp(c.me(), 5000, "");
    invite(&mut lab, &mut a, "tel:1002", &body);
    a.next(&mut lab);
    let inv = b.next(&mut lab);
    let (addr, port) = sdp_target(&inv);
    b.send_rtp(&mut lab, 6000, (addr, port), b"for A, not C");
    c.pump(&mut lab);
    assert!(c.rtp.is_empty());
}

#[test]
fn hold_and_resume() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    let (mut da, _) = talk(&mut lab, &mut a, &mut b, "tel:1002");
    for attr in ["a=sendonly\r\n", "a=sendrecv\r\n"] {
        let (head, body) = (format!("{SDP}Contact: {}\r\n", a.contact()), sdp(a.me(), 5000, attr));
        da.send(&mut lab, &mut a, "INVITE", &head, body.as_bytes());
        let m = b.next(&mut lab);
        assert_eq!(m.method(), "INVITE");
        assert!(String::from_utf8(m.body.clone()).unwrap().contains(attr));
        // a refused change doesn't end the call
        b.respond(&mut lab, &m, if attr.contains("only") { 200 } else { 491 }, "x", "", &[]);
        let r = a.next(&mut lab);
        assert!(r.code() == 200 || r.code() == 491);
        b.pump(&mut lab);
        b.got.clear();
    }
    da.send(&mut lab, &mut a, "BYE", "", &[]);
    assert_eq!(b.next(&mut lab).method(), "BYE");
}

/// Changes the media of a call. Returns the relay's addresses, for B and for A.
fn change(lab: &mut Lab, a: &mut Phone, b: &mut Phone, d: &mut Dialog, ports: [u16; 2]) -> [(Ipv6Addr, u16); 2] {
    let (head, offer) = (format!("{SDP}Contact: {}\r\n", a.contact()), sdp(a.me(), ports[0], ""));
    d.send(lab, a, "INVITE", &head, offer.as_bytes());
    let m = b.next(lab);
    let to_a = sdp_target(&m);
    let answer = sdp(b.me(), ports[1], "");
    b.respond(lab, &m, 200, "OK", SDP, answer.as_bytes());
    let to_b = sdp_target(&a.next(lab));
    d.send(lab, a, "ACK", "", &[]);
    assert_eq!(b.next(lab).method(), "ACK");
    [to_a, to_b]
}

#[test]
fn refused_changes_change_nothing() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    let (mut da, _) = talk(&mut lab, &mut a, &mut b, "tel:1002");
    let [to_a, to_b] = change(&mut lab, &mut a, &mut b, &mut da, [5000, 6000]);
    for method in ["INVITE", "UPDATE"] {
        for port in [5500, 0] {
            for progress in [false, true] {
                let offer = sdp(a.me(), port, "");
                da.send(&mut lab, &mut a, method, SDP, offer.as_bytes());
                let m = b.next(&mut lab);
                assert_eq!(m.method(), method);
                sound(&mut lab, &mut a, &mut b, to_a, to_b);
                if progress && method == "INVITE" {
                    let answer = sdp(b.me(), 6500, "");
                    b.respond(&mut lab, &m, 183, "Progress", SDP, answer.as_bytes());
                    assert_eq!(a.next(&mut lab).code(), 183);
                }
                b.respond(&mut lab, &m, 488, "No", "", &[]);
                assert_eq!(a.next(&mut lab).code(), 488);
                b.pump(&mut lab);
                b.got.clear(); // ACK
                sound(&mut lab, &mut a, &mut b, to_a, to_b);
                lab.advance(40_000);
                a.pump(&mut lab);
                a.got.clear(); // our 488 again: this phone doesn't acknowledge it
            }
        }
    }
    // accepted, they do
    assert_eq!(change(&mut lab, &mut a, &mut b, &mut da, [5500, 6500]), [to_a, to_b]);
    a.send_rtp(&mut lab, 5500, to_b, b"a");
    b.send_rtp(&mut lab, 6500, to_a, b"b");
    a.pump(&mut lab);
    b.pump(&mut lab);
    assert_eq!((a.rtp.pop_front().unwrap().1, b.rtp.pop_front().unwrap().1), (5500, 6500));
}

#[test]
fn offer_in_the_answer() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    let (mut da, _) = talk(&mut lab, &mut a, &mut b, "tel:1002");
    // no session description: the callee proposes one, and the caller's is in the ACK
    let head = format!("Contact: {}\r\n", a.contact());
    da.send(&mut lab, &mut a, "INVITE", &head, &[]);
    let m = b.next(&mut lab);
    let offer = sdp(b.me(), 6500, "");
    b.respond(&mut lab, &m, 200, "OK", SDP, offer.as_bytes());
    let to_b = sdp_target(&a.next(&mut lab));
    let answer = sdp(a.me(), 5500, "");
    da.send(&mut lab, &mut a, "ACK", SDP, answer.as_bytes());
    let to_a = sdp_target(&b.next(&mut lab));
    a.send_rtp(&mut lab, 5500, to_b, b"a");
    b.send_rtp(&mut lab, 6500, to_a, b"b");
    a.pump(&mut lab);
    b.pump(&mut lab);
    assert_eq!((a.rtp.pop_front().unwrap().1, b.rtp.pop_front().unwrap().1), (5500, 6500));
}

#[test]
fn session_description_among_other_parts() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    let body = format!(
        "--x y\r\nContent-Type: text/plain\r\n\r\nc=IN IP6 ::1\r\n--x y\r\nContent-ID: <1>\r\ncontent-type: application/sdp\r\n\r\n{}\r\n--x y--\r\n",
        sdp(a.me(), 5000, "")
    );
    let mut d = Dialog { call_id: token(), local: format!("<sip:1001@{DOMAIN}>;tag=1"), remote: "<tel:1002>".into(), target: "tel:1002".into(), cseq: 0 };
    let head = format!("Content-Type: multipart/mixed;boundary=\"x y\"\r\nContact: {}\r\n", a.contact());
    d.send(&mut lab, &mut a, "INVITE", &head, body.as_bytes());
    assert_eq!(a.next(&mut lab).code(), 100);
    let mut inv = b.next(&mut lab);
    let text = String::from_utf8(inv.body.clone()).unwrap();
    assert!(text.starts_with("--x y\r\nContent-Type: text/plain\r\n\r\nc=IN IP6 ::1\r\n--x y\r\n") && text.ends_with("\r\n--x y--\r\n"));
    inv.body = text.split("\r\n\r\n").nth(2).unwrap().into();
    let to_a = sdp_target(&inv);
    assert_eq!(to_a.0, a.t.pcscf());
    let answer = sdp(b.me(), 6000, "");
    b.respond(&mut lab, &inv, 200, "OK", &format!("{SDP}Contact: {}\r\n", b.contact()), answer.as_bytes());
    let to_b = sdp_target(&a.next(&mut lab));
    sound(&mut lab, &mut a, &mut b, to_a, to_b);
}

#[test]
fn rtcp_elsewhere() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    // RTP at another of its addresses, RTCP at the one it's reachable at here
    let mut o = a.me().octets();
    o[15] ^= 1;
    let body = sdp(a.me(), 5000, "").replace("\r\nc=IN IP6 ", "\r\nc=").replace(&format!("\r\nc={}", a.me()), &format!("\r\nc=IN IP6 {}", Ipv6Addr::from(o)))
        .replace("a=rtcp:5001", &format!("a=rtcp:7001 IN IP6 {}", a.me()));
    invite(&mut lab, &mut a, "tel:1002", &body);
    a.next(&mut lab);
    let inv = b.next(&mut lab);
    let (addr, port) = sdp_target(&inv);
    let answer = sdp(b.me(), 6000, "");
    b.respond(&mut lab, &inv, 200, "OK", &format!("{SDP}Contact: {}\r\n", b.contact()), answer.as_bytes());
    a.next(&mut lab);
    b.send_rtp(&mut lab, 6001, (addr, port + 1), b"rtcp");
    a.pump(&mut lab);
    assert_eq!(a.rtp.pop_front().unwrap().1, 7001);
}

/// An SDP with preconditions and the sound off, as iPhones send until they're ready.
fn inactive(addr: Ipv6Addr, port: u16, version: u32, local: &str, remote: &str, more: &str) -> String {
    format!("v=0\r\no=- 7 {version} IN IP6 {addr}\r\ns=-\r\nc=IN IP6 {addr}\r\nt=0 0\r\nm=audio {port} RTP/AVP 98 99\r\na=rtpmap:98 AMR-WB/16000\r\na=rtpmap:99 telephone-event/16000\r\na=curr:qos local {local}\r\na=curr:qos remote {remote}\r\na=des:qos mandatory local sendrecv\r\na=des:qos mandatory remote sendrecv\r\n{more}a=rtcp:{}\r\na=inactive\r\n", port + 1)
}

fn sound_is_on(m: &ue::ims::Sip, version: u32) {
    let body = String::from_utf8(m.body.clone()).unwrap();
    assert!(body.contains("a=sendrecv") && !body.contains("a=inactive") && !body.contains("conf:qos"), "{body}");
    assert!(body.contains("a=curr:qos local sendrecv\r\na=curr:qos remote sendrecv\r\n") && body.contains("a=des:qos mandatory remote sendrecv"), "{body}");
    assert!(body.contains(&format!("o=- 7 {version} IN IP6 ")), "{body}");
}

/// Seen with two iPhones, a Wi-Fi caller and an LTE callee: both offer a=inactive until ready,
/// the caller says it's ready in its PRACK, the callee never says so, and the 200 OK has no SDP.
/// Nobody offers sendrecv, so easyims does, to each side.
#[test]
fn sound_switched_on_when_nobody_does() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    let offer = inactive(a.me(), 5000, 1, "none", "none", "");
    let mut da = invite(&mut lab, &mut a, "tel:1002", &offer);
    assert_eq!(a.next(&mut lab).code(), 100);
    let inv = b.next(&mut lab);
    let rel = format!("{SDP}Contact: {}\r\nRequire: 100rel\r\nRSeq: 1\r\n", b.contact());
    b.respond(&mut lab, &inv, 183, "Session Progress", &rel, inactive(b.me(), 6000, 1, "none", "none", "a=conf:qos remote sendrecv\r\n").as_bytes());
    let r = a.next(&mut lab);
    assert_eq!(r.code(), 183);
    da.remote = r.get("To").into();
    da.target = r.get("Contact").trim_matches(['<', '>']).into();
    // the caller is ready: it says so in its PRACK, still inactive
    let ready = inactive(a.me(), 5000, 2, "sendrecv", "none", "");
    da.send(&mut lab, &mut a, "PRACK", &format!("RAck: 1 1 INVITE\r\n{SDP}"), ready.as_bytes());
    let m = b.next(&mut lab);
    assert_eq!((m.method(), m.get("CSeq")), ("PRACK", "2 PRACK"));
    b.respond(&mut lab, &m, 200, "OK", SDP, inactive(b.me(), 6000, 2, "none", "sendrecv", "").as_bytes());
    assert_eq!(a.next(&mut lab).get("CSeq"), "2 PRACK");
    b.respond(&mut lab, &inv, 180, "Ringing", &format!("Contact: {}\r\n", b.contact()), &[]);
    assert_eq!(a.next(&mut lab).code(), 180);
    b.respond(&mut lab, &inv, 200, "OK", &format!("Contact: {}\r\n", b.contact()), &[]);
    assert_eq!(a.next(&mut lab).code(), 200);
    let last = std::mem::replace(&mut da.cseq, 1);
    da.send(&mut lab, &mut a, "ACK", "", &[]);
    da.cseq = last;
    assert_eq!(b.next(&mut lab).method(), "ACK");

    // an UPDATE to each, in the other's name
    let ub = b.next(&mut lab);
    assert_eq!((ub.method(), ub.get("CSeq"), ub.get("From")), ("UPDATE", "3 UPDATE", da.local.as_str()));
    assert_eq!(ub.get("To"), da.remote);
    sound_is_on(&ub, 3);
    let ua = a.next(&mut lab);
    assert_eq!((ua.method(), ua.get("CSeq"), ua.get("From"), ua.get("To")), ("UPDATE", "1 UPDATE", da.remote.as_str(), da.local.as_str()));
    sound_is_on(&ua, 3);
    let (to_a, to_b) = (sdp_target(&ub), sdp_target(&ua));
    let on = |addr, port| inactive(addr, port, 3, "sendrecv", "sendrecv", "").replace("a=inactive", "a=sendrecv");
    b.respond(&mut lab, &ub, 200, "OK", SDP, on(b.me(), 6000).as_bytes());
    a.respond(&mut lab, &ua, 200, "OK", SDP, on(a.me(), 5000).as_bytes());
    assert!(a.quiet(&mut lab) && b.quiet(&mut lab), "the answers aren't passed on");
    sound(&mut lab, &mut a, &mut b, to_a, to_b);

    // the caller ACKs the 200 again (as when its first ACK was lost): still its INVITE's number,
    // though our UPDATE in its name took the next
    let last = std::mem::replace(&mut da.cseq, 1);
    da.send(&mut lab, &mut a, "ACK", "", &[]);
    da.cseq = last;
    let ack = b.next(&mut lab);
    assert_eq!((ack.method(), ack.get("CSeq")), ("ACK", "1 ACK"));

    // the caller's next request comes after our UPDATE in its name; its answer, as it numbered it
    da.send(&mut lab, &mut a, "BYE", "", &[]);
    let bye = b.next(&mut lab);
    assert_eq!(bye.get("CSeq"), "4 BYE");
    b.respond(&mut lab, &bye, 200, "OK", "", &[]);
    assert_eq!(a.next(&mut lab).get("CSeq"), "3 BYE");
}

/// One way is a choice, as on hold: a call that starts sendonly with preconditions met late
/// gets no UPDATE either.
#[test]
fn no_update_for_one_way_sound() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    let send = |s: String| s.replace("a=inactive", "a=sendonly");
    let recv = |s: String| s.replace("a=inactive", "a=recvonly");
    let offer = send(inactive(a.me(), 5000, 1, "none", "none", ""));
    let mut da = invite(&mut lab, &mut a, "tel:1002", &offer);
    assert_eq!(a.next(&mut lab).code(), 100);
    let inv = b.next(&mut lab);
    let rel = format!("{SDP}Contact: {}\r\nRequire: 100rel\r\nRSeq: 1\r\n", b.contact());
    b.respond(&mut lab, &inv, 183, "Session Progress", &rel, recv(inactive(b.me(), 6000, 1, "none", "none", "a=conf:qos remote sendrecv\r\n")).as_bytes());
    let r = a.next(&mut lab);
    assert_eq!(r.code(), 183);
    da.remote = r.get("To").into();
    da.target = r.get("Contact").trim_matches(['<', '>']).into();
    let ready = send(inactive(a.me(), 5000, 2, "sendrecv", "none", ""));
    da.send(&mut lab, &mut a, "PRACK", &format!("RAck: 1 1 INVITE\r\n{SDP}"), ready.as_bytes());
    let m = b.next(&mut lab);
    b.respond(&mut lab, &m, 200, "OK", SDP, recv(inactive(b.me(), 6000, 2, "none", "sendrecv", "")).as_bytes());
    assert_eq!(a.next(&mut lab).get("CSeq"), "2 PRACK");
    b.respond(&mut lab, &inv, 200, "OK", &format!("Contact: {}\r\n", b.contact()), &[]);
    assert_eq!(a.next(&mut lab).code(), 200);
    let last = std::mem::replace(&mut da.cseq, 1);
    da.send(&mut lab, &mut a, "ACK", "", &[]);
    da.cseq = last;
    assert_eq!(b.next(&mut lab).method(), "ACK");
    assert!(a.quiet(&mut lab) && b.quiet(&mut lab), "no UPDATE");
}

/// Only when the sound would stay off: a call that agreed on sendrecv gets no UPDATE.
#[test]
fn no_update_when_the_sound_is_on() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    let (mut da, _) = talk(&mut lab, &mut a, &mut b, "tel:1002");
    assert!(a.quiet(&mut lab) && b.quiet(&mut lab));
    da.send(&mut lab, &mut a, "BYE", "", &[]);
    assert_eq!(b.next(&mut lab).get("CSeq"), "4 BYE", "as the phone numbered it");
}

/// By default, everything in a call goes over TCP: the phones are asked to (Record-Route), and we
/// send to them over TCP whatever they registered with.
#[test]
fn calls_go_over_tcp() {
    let (mut lab, mut a, mut b) = pair([udp(), udp()]);
    assert!(a.style.tcp && b.style.tcp, "after registering, as Service-Route says");
    let body = sdp(a.me(), 5000, "");
    invite(&mut lab, &mut a, "tel:1002", &body);
    assert_eq!(a.next(&mut lab).code(), 100);
    let inv = b.next(&mut lab);
    assert!(inv.tcp, "sent over TCP");
    assert!(inv.all("Record-Route").iter().all(|r| r.contains(";transport=tcp;lr")), "{:?}", inv.all("Record-Route"));
}

/// The first message waiting at a phone that `f` picks; the others stay.
fn take(lab: &mut Lab, p: &mut Phone, what: &str, f: impl Fn(&ue::ims::Sip) -> bool) -> ue::ims::Sip {
    for _ in 0..50 {
        p.pump(lab);
        if let Some(i) = p.got.iter().position(&f) {
            return p.got.remove(i).unwrap();
        }
        lab.advance(20);
    }
    panic!("phone {} never got {what}; it has {:?}", p.number, p.got.iter().map(|m| m.first.clone()).collect::<Vec<_>>());
}

/// Merging as an iPhone does (TS 24.147): an INVITE to the conference factory that offers no
/// sound until its resources are ready, then a REFER of its call with Replaces. The server
/// answers as the focus, switches the sound on, takes over the other phone's end of the call,
/// says how the REFER went, hangs up the old call, and tells subscribers who's in it.
#[test]
fn merging_like_an_iphone() {
    let (mut lab, sims) = Lab::new(&["1001", "1002", "1003"]);
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", udp());
    let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", udp());
    let mut c = Phone::ready(&mut lab, &sims[2], 3, "1003", udp());
    let (da, _) = talk(&mut lab, &mut a, &mut b, &format!("sip:1002@{DOMAIN}"));
    let factory = format!("sip:mmtel@conf-factory.{DOMAIN}");
    let offer = sdp(a.me(), 5010, "a=inactive\r\n");
    let mut dc = invite(&mut lab, &mut a, &factory, &offer);
    let ok = take(&mut lab, &mut a, "the focus's 200", |m| m.code() >= 200);
    assert_eq!(ok.code(), 200, "{:?}", ok.first);
    let contact = ok.get("Contact").to_string();
    assert!(contact.contains(";isfocus") && contact.contains("sip:conf-"), "{contact}");
    let body = String::from_utf8_lossy(&ok.body).to_string();
    assert!(body.contains("a=inactive") && body.contains("AMR-WB/16000"), "{body}");
    dc.remote = ok.get("To").into();
    dc.target = contact.split('>').next().unwrap().trim_start_matches('<').into();
    let last = std::mem::replace(&mut dc.cseq, 1);
    dc.send(&mut lab, &mut a, "ACK", "", &[]);
    dc.cseq = last;
    // now the sound goes on: an UPDATE, sendrecv, both ends ready
    let up = take(&mut lab, &mut a, "an UPDATE", |m| m.method() == "UPDATE");
    let offer = String::from_utf8_lossy(&up.body).to_string();
    assert!(offer.contains("a=sendrecv") && offer.contains("a=curr:qos local sendrecv"), "{offer}");
    a.respond(&mut lab, &up, 200, "OK", SDP, sdp(a.me(), 5010, "a=sendrecv\r\n").as_bytes());

    // the call with b, REFERred to the conference: not with tags that aren't the call's
    let tag = |h: &str| h.split("tag=").nth(1).unwrap().split(';').next().unwrap().to_string();
    let wrong = format!("<sip:1002@{DOMAIN}?replaces={}%3Bto-tag%3Dnope%3Bfrom-tag%3D{}>", da.call_id, tag(&da.local));
    let extra = format!("Refer-To: {wrong}\r\nContact: {}\r\n", a.contact());
    dc.send(&mut lab, &mut a, "REFER", &extra, &[]);
    assert_eq!(take(&mut lab, &mut a, "403", |m| m.get("CSeq").ends_with("REFER")).code(), 403);
    assert!(b.quiet(&mut lab), "b hears nothing of it");
    let to = format!("<sip:1002@{DOMAIN}?Replaces={}%3Bto-tag%3D{}%3Bfrom-tag%3D{}>", da.call_id, tag(&da.remote), tag(&da.local));
    let extra = format!("Refer-To: {to}\r\nContact: {}\r\n", a.contact());
    dc.send(&mut lab, &mut a, "REFER", &extra, &[]);
    assert_eq!(take(&mut lab, &mut a, "202", |m| m.get("CSeq").ends_with("REFER")).code(), 202);
    let trying = take(&mut lab, &mut a, "a NOTIFY", |m| m.method() == "NOTIFY");
    assert!(String::from_utf8_lossy(&trying.body).starts_with("SIP/2.0 100"));
    assert!(trying.get("Event").starts_with("refer"));
    a.respond(&mut lab, &trying, 200, "OK", "", &[]);
    // b's end is taken over: its sound now goes to the mixer
    let u = take(&mut lab, &mut b, "an UPDATE", |m| m.method() == "UPDATE");
    assert_eq!(u.get("Call-ID"), da.call_id);
    assert!(u.get("Contact").contains("isfocus"));
    let to_mixer = sdp_target_any(&u);
    // the session b has, its payload types unchanged (RFC 3264 8.3.2), sound both ways
    let reoffer = String::from_utf8_lossy(&u.body).to_string();
    assert!(reoffer.contains("RTP/AVP 98 99") && reoffer.contains("a=rtpmap:98 AMR-WB/16000") && !reoffer.contains("a=inactive"), "{reoffer}");
    b.respond(&mut lab, &u, 200, "OK", SDP, sdp(b.me(), 6000, "").as_bytes());
    let done = take(&mut lab, &mut a, "the last NOTIFY", |m| m.method() == "NOTIFY");
    assert!(String::from_utf8_lossy(&done.body).starts_with("SIP/2.0 200"), "{:?}", String::from_utf8_lossy(&done.body));
    assert!(done.get("Subscription-State").starts_with("terminated"));
    a.respond(&mut lab, &done, 200, "OK", "", &[]);
    // a's old call with b is over
    let bye = take(&mut lab, &mut a, "a BYE", |m| m.method() == "BYE");
    assert_eq!(bye.get("Call-ID"), da.call_id);
    a.respond(&mut lab, &bye, 200, "OK", "", &[]);
    assert!(b.got.iter().all(|m| m.method() != "BYE"), "b stays in its call");
    // b gets the conference's sound, in its codec
    lab.advance(200);
    b.pump(&mut lab);
    let from_mixer: Vec<_> = b.rtp.iter().filter(|(_, to, d)| *to == 6000 && d.len() > 12 && d[1] & 0x7f == 98).collect();
    assert!(from_mixer.len() >= 5, "{} packets", from_mixer.len());
    assert_eq!(to_mixer.0, b.t.pcscf());

    // who's in it (RFC 4575): not for someone outside it
    let conf_uri = dc.target.clone();
    let sub = c.request("SUBSCRIBE", &conf_uri, &format!("<{conf_uri}>"));
    let text = format!("{sub}Event: conference\r\nExpires: 600\r\nContact: {}\r\nContent-Length: 0\r\n\r\n", c.contact());
    c.send_sip(&mut lab, &text, &[]);
    assert_eq!(take(&mut lab, &mut c, "403", |m| m.get("CSeq").ends_with("SUBSCRIBE")).code(), 403);
    // in the conference's own dialog
    let extra = format!("Event: conference\r\nExpires: 600\r\nContact: {}\r\n", a.contact());
    dc.send(&mut lab, &mut a, "SUBSCRIBE", &extra, &[]);
    assert_eq!(take(&mut lab, &mut a, "200 to SUBSCRIBE", |m| m.get("CSeq").ends_with("SUBSCRIBE")).code(), 200);
    let info = take(&mut lab, &mut a, "conference info", |m| m.method() == "NOTIFY" && m.get("Event") == "conference");
    let xml = String::from_utf8_lossy(&info.body).to_string();
    assert!(xml.contains("tel:1001") && xml.contains("tel:1002") && xml.contains("<user-count>2</user-count>"), "{xml}");
    a.respond(&mut lab, &info, 200, "OK", "", &[]);

    // a hangs up the conference: b's call ends too
    dc.send(&mut lab, &mut a, "BYE", "", &[]);
    assert_eq!(take(&mut lab, &mut a, "200 to BYE", |m| m.get("CSeq").ends_with("BYE")).code(), 200);
    let gone = take(&mut lab, &mut b, "a BYE", |m| m.method() == "BYE");
    assert_eq!(gone.get("Call-ID"), da.call_id);
}

/// Where an SDP says to send sound, whatever its codecs.
fn sdp_target_any(m: &ue::ims::Sip) -> (Ipv6Addr, u16) {
    let s = String::from_utf8_lossy(&m.body);
    let a = s.lines().find_map(|l| l.strip_prefix("c=IN IP6 ")).unwrap().parse().unwrap();
    let p = s.lines().find_map(|l| l.strip_prefix("m=audio ")).unwrap().split(' ').next().unwrap().parse().unwrap();
    (a, p)
}
