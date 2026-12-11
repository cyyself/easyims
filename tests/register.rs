mod lab;
mod ue;

use lab::{phone_addr, Lab};
use ue::ims::{Phone, Style, DOMAIN};

#[test]
fn every_kind_of_security() {
    for tcp in [false, true] {
        for (alg, ealg) in [("hmac-sha-1-96", "aes-cbc"), ("hmac-sha-1-96", "null"), ("hmac-md5-96", "aes-cbc"), ("hmac-md5-96", "des-ede3-cbc")] {
            let (mut lab, sims) = Lab::new(&["1001"]);
            let style = Style { tcp, alg, ealg, ..Style::default() };
            let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", style);
            assert!(p.associated.contains("<tel:1001>") && p.associated.contains(&format!("<sip:1001@{DOMAIN}>")));
            assert_eq!(lab.core.ims.regs.len(), 1);
            // refreshing needs no new challenge
            let r = p.refresh(&mut lab, 600000);
            assert_eq!(r.code(), 200);
            assert!(r.get("Contact").contains("expires=3600"));
            assert!(r.get("Contact").contains("+g.3gpp.smsip"));
            assert_eq!(p.refresh(&mut lab, 0).code(), 200);
            assert!(lab.core.ims.regs.is_empty());
        }
    }
}

#[test]
fn other_styles() {
    // answers to the client port, and no IPsec at all
    for style in [Style { via_uc: true, ..Style::default() }, Style { sec: false, ..Style::default() }, Style { sec: false, tcp: true, ..Style::default() }] {
        let (mut lab, sims) = Lab::new(&["1001"]);
        Phone::ready(&mut lab, &sims[0], 1, "1001", style);
    }
}

#[test]
fn sim_ahead_of_the_server() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut p = Phone::new(&mut lab, &sims[0], 1, "1001", Style::default());
    p.t.sim.sqn += 5000;
    assert_eq!(p.register(&mut lab).code(), 200);
}

#[test]
fn impostors() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    // the right SIM for the tunnel, someone else's for IMS
    let mut p = Phone::new(&mut lab, &sims[0], 1, "1002", Style::default());
    p.t.sim = sims[1].clone();
    assert_eq!(p.register(&mut lab).code(), 403);
    // a SIM nobody knows
    p.t.sim.imsi = "001019999999999".into();
    assert_eq!(p.register(&mut lab).code(), 403);
    // the right SIM with the wrong answer
    let mut p = Phone::new(&mut lab, &sims[0], 1, "1001", Style { sec: false, ..Style::default() });
    let m = p.register_text(3600, "Digest username=\"x\"", "");
    p.send_sip(&mut lab, &m, &[]);
    assert_eq!(p.next(&mut lab).code(), 403);
    assert!(lab.core.ims.regs.is_empty());
    // not registered: no service
    let m = p.request("SUBSCRIBE", "sip:1001@x", "<sip:1001@x>") + "Event: reg\r\nContent-Length: 0\r\n\r\n";
    p.send_sip(&mut lab, &m, &[]);
    assert_eq!(p.next(&mut lab).code(), 403);
}

#[test]
fn protection_cannot_be_skipped() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    let m = p.request("OPTIONS", "sip:x", "<sip:x>") + "Content-Length: 0\r\n\r\n";
    // plain UDP to the protected port: dropped
    let plain = p.udp(p.inner[0].uc, (p.t.pcscf(), p.inner[0].ps), m.as_bytes());
    p.send_ip(&mut lab, &plain);
    assert!(p.quiet(&mut lab));
    // plain UDP to the normal port: refused
    let plain = p.udp(5060, (p.t.pcscf(), 5060), m.replace("z9hG4bK", "z9hG4bKx").as_bytes());
    p.send_ip(&mut lab, &plain);
    assert_eq!(p.next(&mut lab).code(), 403);
}

#[test]
fn registration_event() {
    // by default phones are asked to use TCP, and we send over TCP; UDP only if they may keep it
    for (tcp, any) in [(true, false), (false, true), (true, true)] {
        let (mut lab, sims) = Lab::with(&["1001"], |c| if any { c.sip_transport = easyims::config::SipTransport::Any });
        let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style { tcp: tcp && any, ..Style::default() });
        // phones are asked to use TCP from now on
        assert_eq!(p.service_route.contains(";transport=tcp;lr"), !any, "{}", p.service_route);
        let uri = format!("sip:1001@{DOMAIN}");
        let m = p.request("SUBSCRIBE", &uri, &format!("<{uri}>")) + &format!("Event: reg\r\nExpires: 600000\r\nContact: {}\r\nAccept: application/reginfo+xml\r\nContent-Length: 0\r\n\r\n", p.contact());
        p.send_sip(&mut lab, &m, &[]);
        let ok = p.next(&mut lab);
        assert_eq!(ok.code(), 200);
        let n = p.next(&mut lab);
        assert_eq!((n.method(), n.tcp), ("NOTIFY", tcp));
        assert_eq!(n.get("From"), ok.get("To"));
        assert_eq!(n.get("To"), ok.get("From"));
        assert_eq!(n.get("Call-ID"), ok.get("Call-ID"));
        let xml = String::from_utf8(n.body.clone()).unwrap();
        assert!(xml.contains("aor=\"tel:1001\"") && xml.contains("state=\"active\"") && xml.contains(&p.me().to_string()));
        // unanswered, it's sent again; answered, it isn't
        lab.advance(600);
        if tcp {
            assert!(p.quiet(&mut lab));
        } else {
            assert_eq!(p.next(&mut lab).method(), "NOTIFY");
        }
        p.respond(&mut lab, &n, 200, "OK", "", &[]);
        lab.advance(10_000);
        assert!(p.quiet(&mut lab));
        // other events aren't offered
        let m = p.request("SUBSCRIBE", &uri, &format!("<{uri}>")) + "Event: presence\r\nContent-Length: 0\r\n\r\n";
        p.send_sip(&mut lab, &m, &[]);
        assert_eq!(p.next(&mut lab).code(), 489);
    }
}

#[test]
fn again_and_again() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    for tcp in [false, true] {
        let mut sim = sims[0].clone();
        sim.sqn = 0;
        let mut p = Phone::new(&mut lab, &sim, 1, "1001", Style { tcp, ..Style::default() });
        for _ in 0..12 {
            assert_eq!(p.register(&mut lab).code(), 200);
            lab.advance(500);
            p.pump(&mut lab);
        }
        assert_eq!(p.refresh(&mut lab, 3600).code(), 200);
    }
}

#[test]
fn expiry() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut p = Phone::new(&mut lab, &sims[0], 1, "1001", Style::default());
    assert_eq!(p.register(&mut lab).code(), 200);
    assert_eq!(p.refresh(&mut lab, 60).code(), 200);
    lab.advance(50_000);
    assert_eq!(lab.core.ims.regs.len(), 1);
    lab.advance(30_000);
    assert_eq!(lab.core.ims.regs.len(), 0);
}

#[test]
fn large_messages() {
    for tcp in [false, true] {
        let (mut lab, sims) = Lab::new(&["1001"]);
        let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style { tcp, ..Style::default() });
        // both ways: To comes back in the answer
        let to = format!("<sip:x@x;pad={}>", "y".repeat(5000));
        let m = p.request("OPTIONS", "sip:x", &to) + "Content-Length: 0\r\n\r\n";
        p.send_sip(&mut lab, &m, &[]);
        let r = p.next(&mut lab);
        assert_eq!(r.code(), 200);
        assert!(r.get("To").starts_with(&to));
    }
}

#[test]
fn dns() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut p = Phone::new(&mut lab, &sims[0], 1, "1001", Style::default());
    let mut q = vec![9, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in DOMAIN.split('.') {
        q.push(l.len() as u8);
        q.extend(l.bytes());
    }
    q.extend([0, 0, 28, 0, 1]);
    let u = p.udp(5353, (p.t.pcscf(), 53), &q);
    p.send_ip(&mut lab, &u);
    p.pump(&mut lab);
    let (_, _, a) = p.rtp.pop_front().unwrap();
    assert!(a[..2] == [9, 9] && a.ends_with(&p.t.pcscf().octets()));
}

#[test]
fn garbage_is_harmless() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style { ealg: "null", ..Style::default() });
    let good = p.register_text(3600, "Digest username=\"a@b\",nonce=\"x\",response=\"y\"", "Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;spi-c=1;spi-s=2;port-c=3;port-s=4\r\n");
    for i in 0..5000usize {
        let mut d = good.clone().into_bytes();
        for _ in 0..3 {
            let r = ue::ike::rnd(3);
            let n = (r[0] as usize * 256 + r[1] as usize) % d.len();
            d[n] = r[2];
        }
        let (s, port) = (&p.inner[0], if i % 2 == 0 { 5060 } else { 53 });
        let _ = s;
        let u = p.udp(5060, (p.t.pcscf(), port), &d);
        let m = p.t.wrap(&u);
        lab.send(phone_addr(1), true, m);
        // and raw garbage as every kind of packet
        let mut ip = u[..40].to_vec();
        let body = ue::ike::rnd(i % 120);
        ip[6] = [6, 17, 44, 50, 58, 0][i % 6];
        ip[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
        ip.extend(body);
        let m = p.t.wrap(&ip);
        lab.send(phone_addr(1), true, m);
    }
    assert_eq!(p.refresh(&mut lab, 3600).code(), 200, "still works");
}

#[test]
fn idle_connections_stay() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style { tcp: true, ..Style::default() });
    let uri = format!("sip:1001@{DOMAIN}");
    let subscribe = |p: &mut Phone| p.request("SUBSCRIBE", &uri, &format!("<{uri}>")) + &format!("Event: reg\r\nContact: {}\r\nContent-Length: 0\r\n\r\n", p.contact());
    let m = subscribe(&mut p);
    p.send_sip(&mut lab, &m, &[]);
    let (_, n) = (p.next(&mut lab), p.next(&mut lab));
    p.respond(&mut lab, &n, 200, "OK", "", &[]);
    for _ in 0..40 {
        lab.advance(15_000);
        p.pump(&mut lab);
    }
    // ten minutes later, on the same connections
    p.no_new_connections = true;
    let m = subscribe(&mut p);
    p.send_sip(&mut lab, &m, &[]);
    assert_eq!(p.next(&mut lab).code(), 200);
    assert_eq!(p.next(&mut lab).method(), "NOTIFY");
}

#[test]
fn asking_what_is_registered() {
    for tcp in [false, true] {
        let (mut lab, sims) = Lab::new(&["1001"]);
        let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style { tcp, ..Style::default() });
        let query = |p: &mut Phone, lab: &mut Lab| {
            let m = p.register_text(3600, &format!("Digest username=\"{}@{DOMAIN}\",realm=\"{DOMAIN}\",uri=\"sip:{DOMAIN}\",nonce=\"\",response=\"\"", p.t.sim.imsi), "");
            let m: String = m.split("\r\n").filter(|l| !l.starts_with("Contact") && !l.starts_with("Expires")).collect::<Vec<_>>().join("\r\n");
            p.send_sip(lab, &m, &[]);
            p.next(lab)
        };
        lab.advance(5_000);
        let r = query(&mut p, &mut lab);
        assert_eq!(r.code(), 200);
        assert!(r.get("Contact").contains(&p.me().to_string()) && r.get("Contact").contains(";+g.3gpp.smsip;expires=3595"), "{r:?}");
        assert_eq!(lab.core.ims.regs.len(), 1);
        // still reachable
        assert_eq!(p.refresh(&mut lab, 3600).code(), 200);
    }
}

#[test]
fn headers_over_several_lines() {
    for tcp in [false, true] {
        let (mut lab, sims) = Lab::new(&["1001"]);
        let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style { tcp, ..Style::default() });
        for fold in ["\r\n ", "\r\n\t", " "] {
            let m = p.request("OPTIONS", "sip:x", "<sip:x>").replace("CSeq:", "CSeq:\r\n") + &format!("Content-Length:{fold}4\r\n\r\n");
            p.send_sip(&mut lab, &m, b"body");
            assert_eq!(p.next(&mut lab).code(), 200);
        }
    }
}

#[test]
fn new_sas_on_the_same_ports() {
    for tcp in [false, true] {
        for confirmed in [false, true] {
            let (mut lab, sims) = Lab::new(&["1001"]);
            let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style { tcp, ..Style::default() });
            p.same_ports = true;
            if confirmed {
                // a new registration, on new SAs. Over TCP, that takes a new connection.
                p.hang_up();
                assert_eq!(p.register(&mut lab).code(), 200);
            } else {
                // only asked for; until it's done, the old SAs are the ones in use
                let s = &p.inner[0];
                let (c, s) = (s.uc, s.us);
                let m = p.register_text(3600, &format!("Digest username=\"{}@{DOMAIN}\",nonce=\"\"", sims[0].imsi),
                    &format!("Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=7777;spi-s=8888;port-c={c};port-s={s}\r\n"));
                let u = p.udp(5060, (p.t.pcscf(), 5060), m.replace(&format!("]:{s};branch"), "]:5060;branch").as_bytes());
                p.send_ip(&mut lab, &u);
                assert_eq!(p.next(&mut lab).code(), 401);
            }
            assert_eq!(p.refresh(&mut lab, 3600).code(), 200);
            // and a request to the phone
            let uri = format!("sip:1001@{DOMAIN}");
            let m = p.request("SUBSCRIBE", &uri, &format!("<{uri}>")) + &format!("Event: reg\r\nContact: {}\r\nContent-Length: 0\r\n\r\n", p.contact());
            p.send_sip(&mut lab, &m, &[]);
            assert_eq!(p.next(&mut lab).code(), 200);
            let n = p.next(&mut lab);
            assert_eq!(n.method(), "NOTIFY");
            p.respond(&mut lab, &n, 200, "OK", "", &[]);
            lab.advance(5_000);
            assert!(p.quiet(&mut lab));
        }
    }
}
