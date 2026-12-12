//! Open5GS mode, against a pretend Open5GS.
mod lab;
mod ue;

use easyims::epdg::cert::Identity;
use easyims::server::core::Core;
use easyims::open5gs::diameter;
use easyims::open5gs::{Flow, Hss, Pcrf, Qos, Settings};
use easyims::sim::store::{AuthSource, Store};
use lab::epc::{self, avp, avps, get, Epc, Log};
use lab::{phone_addr, Lab};
use std::time::{Duration, Instant};
use ue::call::{sdp_target, talk, SDP};
use ue::ike::{ts, Options, Tunnel};
use ue::ims::{Phone, Style};
use ue::sim::Sim;

fn id() -> diameter::Identity {
    diameter::Identity { host: "easyims.localdomain".into(), realm: "localdomain".into() }
}

fn wait<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(x) = f() {
            return x;
        }
        assert!(start.elapsed() < Duration::from_secs(10), "waited for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A lab whose SIMs' keys only the HSS knows.
fn lab(numbers: &[&str]) -> (Lab, Vec<Sim>, Log) {
    lab_with(numbers, None)
}

fn lab_with(numbers: &[&str], capture: Option<easyims::config::Capture>) -> (Lab, Vec<Sim>, Log) {
    let (mut lab, sims) = Lab::with(numbers, |c| c.capture = capture.clone());
    let mut store = Store::open(&lab.dir).unwrap();
    for (n, s) in numbers.iter().zip(&sims) {
        store.remove(n).unwrap();
        store.link(("001", "01"), n, &s.imsi).unwrap();
    }
    assert!(store.sims().iter().all(|s| s.ki.is_empty() && s.opc.is_empty()), "keys only in the HSS");
    let mut hss = Hss::connect(store, epc::hss(sims.clone()).0, id());
    // costs one SQN
    wait("the HSS", || hss.vector(&sims[0].imsi));
    let (pcrf, log) = epc::serve(None, |code, _| {
        assert!(code == 265 || code == 275);
        epc::ok()
    });
    lab.cfg.open5gs = Some(Settings::default());
    lab.core = Core::new(lab.cfg.clone(), Identity::load(&lab.dir, "").unwrap(), Box::new(hss), easyims::db::Db::open(&lab.dir).unwrap());
    lab.core.set_pcrf(Pcrf::connect(pcrf, id(), Settings::default().pcscf));
    lab.epc = Some(Epc::default());
    std::thread::sleep(Duration::from_millis(100));
    (lab, sims, log)
}

fn styles() -> [Style; 2] {
    [Style::default(), Style { tcp: true, ..Style::default() }]
}

fn creates(lab: &Lab) -> usize {
    lab.epc.as_ref().unwrap().log.iter().filter(|m| m[1] == 32).count()
}

fn deletes(lab: &Lab) -> usize {
    lab.epc.as_ref().unwrap().log.iter().filter(|m| m[1] == 36).count()
}

fn move_to_lte(lab: &mut Lab, p: &mut Phone) {
    let mut e = lab.epc.take().unwrap();
    e.move_to_lte(&mut lab.core, lab.now, &p.t.sim.imsi.clone());
    lab.epc = Some(e);
    // the server closes the tunnel
    p.pump(lab);
    assert!(!lab.core.ike.tunnels().iter().any(|t| t.0 == p.t.sim.imsi));
    p.lte = true;
}

fn move_to_wifi(lab: &mut Lab, p: &mut Phone) {
    let n = p.n;
    let mut t = Tunnel::connect(p.t.sim.clone(), Options::default(), &mut |natt, d| lab.send(phone_addr(n), natt, d)).unwrap();
    assert_eq!(t.address.octets()[..8], p.t.address.octets()[..8], "the same address on Wi-Fi");
    t.address = p.t.address;
    p.t = t;
    p.lte = false;
}

#[test]
fn calls_and_qos() {
    let (mut lab, sims, log) = lab(&["1001", "1002"]);
    let [sa, sb] = styles();
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", sa);
    let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", sb);
    assert_eq!(a.me().octets()[..4], [0x20, 1, 0x0d, 0xb8], "the SMF's address");
    let (mut da, _) = talk(&mut lab, &mut a, &mut b, "tel:1002");
    let aar: Vec<Vec<u8>> = wait("two AARs", || {
        let l = log.lock().unwrap();
        let v: Vec<_> = l.iter().filter(|m| m.0 == 265).map(|m| m.1.clone()).collect();
        (v.len() >= 2).then_some(v)
    });
    for (p, port) in [(&a, 5000u16), (&b, 6000)] {
        let m = aar.iter().find(|m| get(m, 97).unwrap()[2..] == p.me().octets()).expect("an AAR for each phone");
        assert_eq!(get(m, 97).unwrap()[..2], [0, 128]);
        let media = get(m, 517).unwrap();
        assert_eq!(get(&media, 520).unwrap(), [0; 4], "audio");
        let rules: Vec<String> = avps(&media).iter().filter(|x| x.0 == 519)
            .flat_map(|s| avps(&s.2)).filter(|x| x.0 == 507).map(|x| String::from_utf8(x.2).unwrap()).collect();
        assert_eq!(rules.len(), 4, "RTP and RTCP, both ways");
        assert!(rules[0].starts_with("permit out 17 from fd00:ea51:1e55::1 ") && rules[0].ends_with(&format!("to {} {port}", p.me())));
        assert!(rules[3].starts_with(&format!("permit in 17 from {} {}", p.me(), port + 1)));
    }
    da.send(&mut lab, &mut a, "BYE", "", &[]);
    let m = b.next(&mut lab);
    b.respond(&mut lab, &m, 200, "OK", "", &[]);
    assert_eq!(a.next(&mut lab).code(), 200);
    let ends = wait("two STRs", || {
        let l = log.lock().unwrap();
        let v: Vec<_> = l.iter().filter(|m| m.0 == 275).map(|m| get(&m.1, 263).unwrap()).collect();
        (v.len() == 2).then_some(v)
    });
    assert!(aar.iter().all(|m| ends.contains(&get(m, 263).unwrap())));
}

#[test]
fn handover_during_a_call() {
    for style in styles() {
        let (mut lab, sims, _) = lab(&["1001", "1002"]);
        let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", style.clone());
        let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", style);
        let (mut da, _) = talk(&mut lab, &mut a, &mut b, "tel:1002");
        // a re-INVITE tells us the relay's ports again
        let mut ports = |lab: &mut Lab, a: &mut Phone, b: &mut Phone| {
            let offer = ue::call::sdp(a.me(), 5000, "");
            let head = format!("{SDP}Contact: {}\r\n", a.contact());
            da.send(lab, a, "INVITE", &head, offer.as_bytes());
            let m = b.next(lab);
            let to_a = sdp_target(&m);
            let answer = ue::call::sdp(b.me(), 6000, "");
            b.respond(lab, &m, 200, "OK", SDP, answer.as_bytes());
            let to_b = sdp_target(&a.next(lab));
            da.send(lab, a, "ACK", "", &[]);
            assert_eq!(b.next(lab).method(), "ACK");
            (to_a, to_b)
        };
        for step in 0..4 {
            match step {
                0 => move_to_lte(&mut lab, &mut a),
                1 => move_to_lte(&mut lab, &mut b),
                2 => move_to_wifi(&mut lab, &mut a),
                _ => move_to_wifi(&mut lab, &mut b),
            }
            let (to_a, to_b) = ports(&mut lab, &mut a, &mut b);
            ue::call::sound(&mut lab, &mut a, &mut b, to_a, to_b);
            lab.advance(40_000);
            a.pump(&mut lab);
            b.pump(&mut lab);
            assert!(a.got.is_empty() && b.got.is_empty(), "the call goes on: {:?} {:?}", a.got, b.got);
        }
        // no new registration was needed, and no session was deleted by us
        assert_eq!(deletes(&lab), 0);
        assert_eq!(a.refresh(&mut lab, 3600).code(), 200);
    }
}

#[test]
fn registered_on_lte_first() {
    let (mut lab, sims, _) = lab(&["1001"]);
    // only to learn the address; it then goes to LTE without ever registering
    let mut p = Phone::new(&mut lab, &sims[0], 1, "1001", Style::default());
    move_to_lte(&mut lab, &mut p);
    assert_eq!(p.register(&mut lab).code(), 200);
    // on LTE there's no tunnel to vouch for a phone, so IPsec isn't optional
    p.style.sec = false;
    p.inner.clear();
    assert_eq!(p.register(&mut lab).code(), 494);
}

#[test]
fn nobody_can_pose_as_another_phone() {
    for tcp in [false, true] {
        let (mut lab, sims, _) = lab(&["1001", "1002", "1003"]);
        let style = Style { tcp, ..Style::default() };
        let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", style.clone());
        let _b = Phone::ready(&mut lab, &sims[1], 2, "1002", style.clone());
        let mut c = Phone::ready(&mut lab, &sims[2], 3, "1003", style);
        move_to_lte(&mut lab, &mut a);
        // 1001 starts registering as 1002, for the ports of its own SAs. It can't finish that.
        let (uc, us) = (a.inner[0].uc, a.inner[0].us);
        let m = a.register_text(3600, &format!("Digest username=\"{}@x\",nonce=\"\"", sims[1].imsi),
            &format!("Security-Client: ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=7777;spi-s=8888;port-c={uc};port-s={us}\r\n"));
        let u = a.udp(5060, (a.t.pcscf(), 5060), m.replace(&format!("]:{us};branch"), "]:5060;branch").as_bytes());
        a.send_ip(&mut lab, &u);
        assert_eq!(a.next(&mut lab).code(), 401);
        a.evil = true;
        // whatever it sends now is still from 1001
        let body = ue::call::sdp(a.me(), 5000, "");
        ue::call::invite(&mut lab, &mut a, "tel:1003", &body);
        let inv = c.next(&mut lab);
        assert!(inv.get("P-Asserted-Identity").starts_with("<sip:1001@"), "{inv:?}");
    }
}

#[test]
fn brief_and_long_disconnections() {
    let (mut lab, sims, _) = lab(&["1001"]);
    let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    let close = |lab: &mut Lab, p: &mut Phone| {
        p.t.exchange(37, &[(42, vec![1, 0, 0, 0])], &mut |n, d| lab.send(phone_addr(1), n, d)).unwrap();
    };
    close(&mut lab, &mut p);
    lab.advance(10_000);
    move_to_wifi(&mut lab, &mut p);
    lab.advance(60_000);
    p.pump(&mut lab);
    assert_eq!((creates(&lab), deletes(&lab)), (1, 0), "the session survived");
    assert_eq!(p.refresh(&mut lab, 3600).code(), 200);
    close(&mut lab, &mut p);
    lab.advance(16_000);
    assert_eq!(deletes(&lab), 1);
    assert!(lab.epc.as_ref().unwrap().sessions.is_empty());
}

#[test]
fn sims() {
    let (mut lab, sims, _) = lab(&["1001"]);
    let try_sim = |lab: &mut Lab, s: &Sim, prime| Tunnel::connect(s.clone(), Options { prime, ..Options::default() }, &mut |n, d| lab.send(phone_addr(1), n, d));
    // ahead of the HSS, for both kinds of EAP
    for prime in [false, true] {
        let s = Sim { sqn: 70_000 * (1 + prime as u64), ..sims[0].clone() };
        assert!(try_sim(&mut lab, &s, prime).is_ok());
    }
    let s = Sim { ki: vec![1; 16], ..sims[0].clone() };
    assert!(try_sim(&mut lab, &s, false).is_err());
    // in the HSS, but without a number; and the other way round
    let s = Sim { imsi: "001019999999999".into(), ..sims[0].clone() };
    assert!(try_sim(&mut lab, &s, false).is_err());
    Store::open(&lab.dir).unwrap().link(("001", "01"), "1009", &s.imsi).unwrap();
    assert!(try_sim(&mut lab, &s, false).is_err());
}

#[test]
fn smf_refuses_or_is_down() {
    let (mut lab, sims, _) = lab(&["1001"]);
    let connect = |lab: &mut Lab| Tunnel::connect(sims[0].clone(), Options::default(), &mut |n, d| {
        let mut r = lab.send(phone_addr(1), n, d);
        if r.is_empty() {
            lab.advance(7_000);
            r = lab.drain(phone_addr(1));
        }
        r
    });
    lab.epc.as_mut().unwrap().refuse = Some(100);
    assert!(connect(&mut lab).err().unwrap().contains("no tunnel"));
    lab.epc.as_mut().unwrap().refuse = None;
    lab.epc.as_mut().unwrap().dead = true;
    let before = creates(&lab);
    assert!(connect(&mut lab).err().unwrap().contains("no tunnel"));
    assert_eq!(creates(&lab) - before, 3, "three tries");
    lab.epc.as_mut().unwrap().dead = false;
    // the test SIM isn't updated by a failed connection, so it's behind now; that's fine
    assert!(connect(&mut lab).is_ok());
}

#[test]
fn bearers() {
    let (mut lab, sims, _) = lab(&["1001"]);
    let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    let mut e = lab.epc.take().unwrap();
    let imsi = &sims[0].imsi;
    let a = e.ask(&mut lab.core, lab.now, imsi, 95, &[Epc::raw_ie(73, 0, &[5]), Epc::bearer_ie(0x1234)].concat());
    assert_eq!(a[&(2, 0)], [16, 0]);
    let b = epc::ies(&a[&(93, 0)]);
    assert_eq!((&b[&(73, 0)][..], &b[&(2, 0)][..]), (&[6][..], &[16, 0][..]));
    assert_eq!(b[&(87, 8)][0], 0x80 | 31);
    assert_eq!(b[&(87, 9)][1..5], 0x1234u32.to_be_bytes());
    // sound arrives on the new bearer
    let teid: [u8; 4] = b[&(87, 8)][1..5].try_into().unwrap();
    let pkt = { let mut v = p.udp(1, (p.me(), 7777), b"voice"); let (s, d) = (p.t.pcscf().octets(), p.me().octets()); v[8..24].copy_from_slice(&s); v[24..40].copy_from_slice(&d); v[46..48].fill(0);
        let c = ue::ims::csum(&p.t.pcscf(), &p.me(), 17, &v[40..]); v[46..48].copy_from_slice(&c.to_be_bytes()); v };
    let m = [&[0x30, 255][..], &(pkt.len() as u16).to_be_bytes(), &teid, &pkt].concat();
    lab.core.receive_gtp(lab.now, true, (epc::UPF, 2152).into(), &m);
    // not from a stranger
    lab.core.receive_gtp(lab.now, true, ([127, 0, 0, 99], 2152).into(), &m);
    let a = e.ask(&mut lab.core, lab.now, imsi, 97, &Epc::bearer_ie(1));
    assert_eq!(a[&(2, 0)], [16, 0]);
    let a = e.ask(&mut lab.core, lab.now, imsi, 99, &Epc::raw_ie(73, 1, &[6]));
    assert_eq!(epc::ies(&a[&(93, 0)])[&(73, 0)], [6]);
    lab.epc = Some(e);
    p.pump(&mut lab);
    assert_eq!(p.rtp.len(), 1);
    assert_eq!(p.refresh(&mut lab, 3600).code(), 200);
    // the UPF restarted: start over
    let up = lab.epc.as_ref().unwrap().sessions[imsi].c ^ 0xffff;
    let m = [&[0x30, 26, 0, 5, 0, 0, 0, 0, 16][..], &up.to_be_bytes()].concat();
    lab.core.receive_gtp(lab.now, true, (epc::UPF, 2152).into(), &m);
    assert!(lab.core.ike.tunnels().is_empty());
}

#[test]
fn voice_goes_out_on_its_own_bearer() {
    let (mut lab, sims, _) = lab(&["1001"]);
    let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    let imsi = &sims[0].imsi;
    let ask = |lab: &mut Lab, t: u8, body: Vec<u8>| {
        let mut e = lab.epc.take().unwrap();
        let a = e.ask(&mut lab.core, lab.now, imsi, t, &body);
        assert_eq!(a[&(2, 0)], [16, 0]);
        e.sessions.get_mut(imsi).unwrap().dedicated = vec![0x1234, 0x5678];
        lab.epc = Some(e);
    };
    // from a port of the phone, to our address
    let pcscf = p.t.pcscf();
    let rule = |precedence: u8, port: u16| {
        let r = [&[0x30, 17, 0x40], &port.to_be_bytes()[..], &[0x21], &pcscf.octets(), &[128]].concat();
        [&[0x21, 0x31, precedence, r.len() as u8], &r[..]].concat()
    };
    let default = lab.epc.as_ref().unwrap().sessions[imsi].c ^ 0xffff;
    let mut used = |lab: &mut Lab, port: u16| {
        lab.epc.as_mut().unwrap().uplink.clear();
        p.send_rtp(lab, port, (pcscf, 20000), b"voice");
        lab.epc.as_ref().unwrap().uplink.clone()
    };
    assert_eq!(used(&mut lab, 5000), [default]);
    ask(&mut lab, 95, [Epc::raw_ie(73, 0, &[5]), Epc::bearer_tft(0, 0x1234, &rule(20, 5000))].concat());
    assert_eq!((used(&mut lab, 5000), used(&mut lab, 5002)), (vec![0x1234], vec![default]));
    // another that matches too, and goes first
    ask(&mut lab, 95, [Epc::raw_ie(73, 0, &[5]), Epc::bearer_tft(0, 0x5678, &rule(10, 5000))].concat());
    assert_eq!(used(&mut lab, 5000), [0x5678]);
    // Update Bearer: now for another port
    ask(&mut lab, 97, Epc::bearer_tft(7, 0x5678, &rule(10, 5002)));
    assert_eq!((used(&mut lab, 5000), used(&mut lab, 5002)), (vec![0x1234], vec![0x5678]));
    ask(&mut lab, 99, Epc::raw_ie(73, 1, &[6]));
    assert_eq!(used(&mut lab, 5000), [default]);
}

#[test]
fn unused_sessions_are_released() {
    let (mut lab, sims, _) = lab(&["1001"]);
    // the SMF gives it an address that it doesn't want
    let opt = Options { ts: [ts(&[(0, 0, 65535, "fd77::", "fd77::ffff")]), Options::default().ts[1].clone()], ..Options::default() };
    assert!(Tunnel::connect(sims[0].clone(), opt, &mut |n, d| lab.send(phone_addr(1), n, d)).is_err());
    assert_eq!(creates(&lab), 1);
    lab.advance(16_000);
    assert_eq!(deletes(&lab), 1);
    assert!(lab.epc.as_ref().unwrap().sessions.is_empty());
    // not if it tries again and succeeds
    let mut s = sims[0].clone();
    s.sqn += 10_000;
    Tunnel::connect(s, Options::default(), &mut |n, d| lab.send(phone_addr(1), n, d)).unwrap();
    lab.advance(30_000);
    assert_eq!(deletes(&lab), 1);
}

#[test]
fn pcrf_ends_a_session() {
    let abort = |session: &[u8]| (16777236, 274, [avp(263, false, session), epc::origin(), avp(258, false, &16777236u32.to_be_bytes())].concat());
    let (addr, log) = epc::serve_then(None, |_, _| epc::ok(), move |code, body| match code {
        265 => vec![abort(b"never;heard;of"), abort(&get(body, 263).unwrap())],
        _ => vec![],
    });
    let mut pcrf = Pcrf::connect(addr, id(), Settings::default().pcscf);
    wait("a connection", || (!log.lock().unwrap().is_empty()).then_some(()));
    let flow = Flow { video: false, rtp: (5000, 20000), rtcp: (5001, 20001) };
    let video = Flow { video: true, rtp: (5002, 20002), rtcp: (5003, 20003) };
    pcrf.handle(Qos::Set { call: "x".into(), side: 0, ue: "2001:db8::1".parse().unwrap(), flows: vec![flow, video] });
    let end = wait("an STR", || {
        pcrf.poll();
        log.lock().unwrap().iter().find(|m| m.0 == 275).map(|m| m.1.clone())
    });
    let l = log.lock().unwrap();
    let of = |code| l.iter().filter(|m| m.0 == code).map(|m| &m.1).collect::<Vec<_>>();
    assert_eq!(of(274).iter().map(|m| get(m, 268).unwrap()).collect::<Vec<_>>(), [5002u32.to_be_bytes(), 2001u32.to_be_bytes()]);
    assert_eq!(get(&end, 263), get(of(265)[0], 263));
    assert_eq!(get(&end, 295).unwrap(), 4u32.to_be_bytes());
    // bandwidth both ways: 128 kbit/s for sound; for video twice what our SDP lets a phone send
    // (960 kbit/s), as a phone at its limit fills a bearer of just that and pauses its video
    let media: Vec<Vec<u8>> = avps(of(265)[0]).into_iter().filter(|a| a.0 == 517).map(|a| a.2).collect();
    let bw = |m: &[u8]| (get(m, 520).unwrap(), get(m, 515).unwrap(), get(m, 516).unwrap());
    assert_eq!(bw(&media[0]), (0u32.to_be_bytes().to_vec(), 128_000u32.to_be_bytes().to_vec(), 128_000u32.to_be_bytes().to_vec()));
    assert_eq!(bw(&media[1]), (1u32.to_be_bytes().to_vec(), 2_000_000u32.to_be_bytes().to_vec(), 2_000_000u32.to_be_bytes().to_vec()));
}

#[test]
fn garbage_is_harmless() {
    let (mut lab, sims, _) = lab(&["1001"]);
    let mut p = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    let mut e = lab.epc.take().unwrap();
    let c = e.sessions[&sims[0].imsi].c;
    for i in 0..30_000usize {
        let mut m = ue::ike::rnd(12 + i % 80);
        let user = i % 2 == 0;
        m[0] = if user { 0x30 | m[0] & 7 } else { 0x48 };
        m[1] = if user { [1, 26, 255][i % 3] } else { [1, 33, 37, 95, 97][i % 5] };
        let n = (m.len() - if user { 8 } else { 4 }) as u16;
        m[2..4].copy_from_slice(&n.to_be_bytes());
        m[4..8].copy_from_slice(&c.to_be_bytes());
        lab.core.receive_gtp(lab.now, user, (if user { epc::UPF } else { epc::SMF }, 2123).into(), &m);
        while lab.core.take_gtp().is_some() {}
    }
    e.log.clear();
    lab.epc = Some(e);
    assert_eq!(p.refresh(&mut lab, 3600).code(), 200);
}

#[test]
fn smf_asks_about_a_phone() {
    // S6b: without an answer, the SMF refuses every phone on Wi-Fi
    let ask = [avp(263, false, b"smf.localdomain;1;2"), epc::origin(), avp(258, false, &16777272u32.to_be_bytes())].concat();
    let (addr, log) = epc::serve(Some((16777272, 265, ask)), |_, _| vec![]);
    diameter::Peer::start("a test", addr, id(), &[diameter::S6B]);
    wait("answers", || (log.lock().unwrap().len() >= 2).then_some(()));
    let l = log.lock().unwrap();
    assert_eq!(l[0].0, 280);
    assert_eq!(get(&l[0].1, 268).unwrap(), 2001u32.to_be_bytes());
    let (code, body) = &l[1];
    assert_eq!((*code, get(body, 268).unwrap(), get(body, 263).unwrap()), (265, 2001u32.to_be_bytes().to_vec(), b"smf.localdomain;1;2".to_vec()));
    assert_eq!(get(body, 264).unwrap(), b"easyims.localdomain");
}

/// VoLTE is captured too: a phone registering over LTE, with no tunnel, lands in its file.
#[test]
fn captured_on_lte() {
    let dir = std::env::temp_dir().join(format!("easyims-cap-lte-{}", easyims::base::util::hex(&easyims::base::crypto::random::<6>())));
    let cap = easyims::config::Capture { dir: Some(dir.clone()), ..Default::default() };
    let (mut lab, sims, _) = lab_with(&["1001"], Some(cap));
    let mut p = Phone::new(&mut lab, &sims[0], 1, "1001", Style::default());
    move_to_lte(&mut lab, &mut p);
    assert_eq!(p.register(&mut lab).code(), 200);
    let d = std::fs::read(dir.join("1001.pcap")).unwrap();
    assert!(String::from_utf8_lossy(&d).contains("REGISTER sip:"), "the LTE registration, without IPsec");
    let _ = std::fs::remove_dir_all(dir);
}

/// With VoLTE off, a phone can't register over LTE; over Wi-Fi Calling it still can.
#[test]
fn volte_off() {
    let (mut lab, sims, _) = lab(&["1001"]);
    let mut p = Phone::new(&mut lab, &sims[0], 1, "1001", Style::default());
    easyims::sim::store::Store::open(&lab.dir).unwrap().set_services("1001", &["volte=off"]).unwrap();
    assert_eq!(p.register(&mut lab).code(), 200, "over the tunnel");
    move_to_lte(&mut lab, &mut p);
    assert_eq!(p.register(&mut lab).code(), 403, "over LTE");
}

/// On LTE a packet bigger than our tunnels' 1280 bytes gets no Packet Too Big: LTE's MTU is the
/// SMF's, and a phone that heeded one would split its call video, which Open5GS's UPF drops
/// (see big_video_from_lte).
#[test]
fn no_packet_too_big_on_lte() {
    let (mut lab, sims, _) = lab(&["1001"]);
    let mut p = Phone::new(&mut lab, &sims[0], 1, "1001", Style::default());
    move_to_lte(&mut lab, &mut p);
    let (me, pcscf) = (p.t.address, p.t.pcscf());
    let mut big = vec![0x60, 0, 0, 0];
    big.extend(1408u16.to_be_bytes());
    big.extend([17, 64]);
    big.extend(me.octets());
    big.extend(pcscf.octets());
    big.extend([0x13, 0xc4, 0x13, 0xc4, 0x05, 0x80, 0, 0]);
    big.extend([b'x'; 1400]);
    lab.from_lte(&big);
    let back = lab.to_lte(me);
    assert!(!back.iter().any(|q| q[6] == 58 && q[40] == 2), "no Packet Too Big");
}

/// Where an SDP wants video: its address and m=video port.
fn video_target(m: &ue::ims::Sip) -> (std::net::Ipv6Addr, u16) {
    let s = String::from_utf8(m.body.clone()).unwrap();
    let a = s.lines().find_map(|l| l.strip_prefix("c=IN IP6 ")).unwrap().parse().unwrap();
    let p = s.lines().find_map(|l| l.strip_prefix("m=video ")).unwrap().split(' ').next().unwrap().parse().unwrap();
    (a, p)
}

/// A phone on LTE sends video in packets as big as its network allows (the SMF's MTU, 1450
/// here): they reach the other phone, split to fit its tunnel, and the LTE phone gets no Packet
/// Too Big. Heeding one, a phone would split its video, and Open5GS's UPF drops all but the
/// first piece of each on the call's bearer, as only that piece has the ports its filter wants.
#[test]
fn big_video_from_lte() {
    let (mut lab, sims, _) = lab(&["1001", "1002"]);
    let [sa, sb] = styles();
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", sa);
    let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", sb);
    let (mut da, _) = talk(&mut lab, &mut a, &mut b, "tel:1002");
    move_to_lte(&mut lab, &mut a);
    let video = |port: u16| format!("m=video {port} RTP/AVP 103\r\na=rtpmap:103 H264/90000\r\na=fmtp:103 packetization-mode=1\r\na=sendrecv\r\n");
    let offer = ue::call::sdp(a.me(), 5000, "") + &video(5002);
    let head = format!("{SDP}Contact: {}\r\n", a.contact());
    da.send(&mut lab, &mut a, "INVITE", &head, offer.as_bytes());
    let m = b.next(&mut lab);
    let to_a = video_target(&m);
    let answer = ue::call::sdp(b.me(), 6000, "") + &video(6002);
    b.respond(&mut lab, &m, 200, "OK", SDP, answer.as_bytes());
    let to_b = video_target(&a.next(&mut lab));
    da.send(&mut lab, &mut a, "ACK", "", &[]);
    assert_eq!(b.next(&mut lab).method(), "ACK");
    let rtp = |seq: u8, n: usize| [&[0x80, 103, 0, seq, 0, 0, 0, 0, 0, 0, 0, 7, 0x7c, 0x85][..], &vec![seq; n]].concat();
    for seq in 0..3 {
        a.send_rtp(&mut lab, 5002, to_b, &rtp(seq, 1330)); // 1400 bytes in all, whole on LTE
        b.send_rtp(&mut lab, 6002, to_a, &rtp(seq, 600));
    }
    a.pump(&mut lab);
    b.pump(&mut lab);
    assert!(a.too_big.is_empty(), "{:?}", a.too_big);
    let got: Vec<&Vec<u8>> = b.rtp.iter().filter(|r| r.1 == 6002).map(|r| &r.2).collect();
    assert_eq!(got, (0..3).map(|s| rtp(s, 1330)).collect::<Vec<_>>().iter().collect::<Vec<_>>(), "a's video reached b whole");
    assert_eq!(a.rtp.iter().filter(|r| r.1 == 5002).count(), 3, "and b's reached a");
}
