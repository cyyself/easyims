mod lab;
mod ue;

use easyims::epdg::cert::Identity;
use easyims::server::core::Core;
use easyims::sim::store::Store;
use lab::{unhex, Lab};
use ue::ims::{token, Phone, Sip, Style, DOMAIN};

const SMS: &str = "application/vnd.3gpp.sms";

fn message(lab: &mut Lab, p: &mut Phone, body: &[u8]) -> String {
    let id = token();
    let m = format!(
        "MESSAGE tel:+447700900000 SIP/2.0\r\nVia: {}\r\nMax-Forwards: 70\r\nFrom: <sip:{}@{DOMAIN}>;tag={}\r\nTo: <tel:+447700900000>\r\nCall-ID: {id}\r\nCSeq: 1 MESSAGE\r\nContent-Type: {SMS}\r\nContent-Length: {}\r\n\r\n",
        p.via(p.style.tcp), p.number, token(), body.len()
    );
    p.send_sip(lab, &m, body);
    id
}

/// TPDU of an SMS-SUBMIT: first octet, reference, number (as BCD hex), dcs, UDL and UD.
fn submit(first: u8, mr: u8, to: &str, dcs: u8, udl: u8, ud: &[u8]) -> Vec<u8> {
    let bcd = unhex(&to.as_bytes().chunks(2).map(|c| format!("{}{}", c[1] as char, c[0] as char)).collect::<String>());
    [&[first, mr, to.len() as u8, 0x81], &bcd[..], &[0, dcs, udl], ud].concat()
}

/// RP-DATA from a phone, naming some SMS centre.
fn rp(reference: u8, tpdu: &[u8]) -> Vec<u8> {
    [&[0, reference, 0, 4, 0x91, 0x21, 0x43, 0x65, tpdu.len() as u8], tpdu].concat()
}

/// Sends and returns the centre's RP answer.
fn send(lab: &mut Lab, p: &mut Phone, reference: u8, tpdu: &[u8]) -> Vec<u8> {
    let id = message(lab, p, &rp(reference, tpdu));
    assert_eq!(p.next(lab).code(), 202);
    let m = p.next(lab);
    assert_eq!((m.method(), m.get("Content-Type"), m.get("In-Reply-To")), ("MESSAGE", SMS, &id[..]));
    p.respond(lab, &m, 200, "OK", "", &[]);
    m.body
}

/// Receives a delivery: returns the MESSAGE, RP reference and TPDU.
fn receive(lab: &mut Lab, p: &mut Phone) -> (Sip, u8, Vec<u8>) {
    lab.advance(100);
    let m = p.next(lab);
    assert_eq!((m.method(), m.get("Content-Type")), ("MESSAGE", SMS));
    assert!(m.uri().contains(&p.me().to_string()));
    let b = &m.body;
    assert_eq!(b[0], 1, "RP-DATA from the network");
    let oa = b[2] as usize;
    assert_eq!(b[3 + oa], 0, "no destination address");
    let len = b[4 + oa] as usize;
    let tpdu = b[5 + oa..].to_vec();
    assert_eq!(tpdu.len(), len);
    let r = b[1];
    (m, r, tpdu)
}

fn ack(lab: &mut Lab, p: &mut Phone, m: &Sip, reference: u8) {
    p.respond(lab, m, 200, "OK", "", &[]);
    message(lab, p, &[2, reference]);
    assert_eq!(p.next(lab).code(), 202);
}

const HELLO: &[u8] = &[0xE8, 0x32, 0x9B, 0xFD, 0x06];

fn files(lab: &Lab) -> usize {
    easyims::db::Db::read(&lab.dir).unwrap().sms_count()
}

#[test]
fn texts_between_all_kinds_of_phones() {
    for (ta, tb, sec) in [(false, false, true), (true, true, true), (false, true, true), (true, false, true), (false, false, false)] {
        let (mut lab, sims) = Lab::new(&["1001", "1002"]);
        let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", Style { tcp: ta, sec, ..Style::default() });
        let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", Style { tcp: tb, sec, ..Style::default() });
        // 7-bit, with each kind of validity period; UCS-2; a part of a long message; a full one
        let vp = |n: usize| vec![0x42; n];
        let hello = |first: u8, n: usize| {
            let t = submit(first, 1, "1002", 0, 5, HELLO);
            [&t[..t.len() - 6], &vp(n)[..], &t[t.len() - 6..]].concat()
        };
        let cases: Vec<(Vec<u8>, u8, u8, Vec<u8>)> = vec![
            (hello(0x01, 0), 0, 5, HELLO.to_vec()),
            (submit(0x01, 2, "1002", 8, 4, &[0x4f, 0x60, 0x59, 0x7d]), 8, 4, vec![0x4f, 0x60, 0x59, 0x7d]),
            (submit(0x41, 3, "1002", 8, 8, &[5, 0, 3, 7, 2, 1, 0x4f, 0x60]), 8, 8, vec![5, 0, 3, 7, 2, 1, 0x4f, 0x60]),
            (submit(0x01, 4, "1002", 4, 140, &[0xaa; 140]), 4, 140, vec![0xaa; 140]),
            (submit(0x01, 5, "1002", 0, 160, &[0x55; 140]), 0, 160, vec![0x55; 140]),
        ];
        for (i, (tpdu, dcs, udl, ud)) in cases.iter().enumerate() {
            let reference = 10 + i as u8;
            assert_eq!(send(&mut lab, &mut a, reference, tpdu), [3, reference], "RP-ACK");
            let (m, r, t) = receive(&mut lab, &mut b);
            assert_eq!(t[0], if i == 2 { 0x44 } else { 0x04 });
            assert_eq!(t[1..5], [4, 0x81, 0x01, 0x10], "from 1001");
            assert_eq!(t[5..7], [0, *dcs]);
            assert_eq!(t[14], *udl);
            assert_eq!(t[15..], ud[..]);
            ack(&mut lab, &mut b, &m, r);
            assert_eq!(files(&lab), 0);
        }
        lab.advance(120_000);
        assert!(a.quiet(&mut lab) && b.quiet(&mut lab));
    }
}

#[test]
fn validity_periods() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    // relative (1 byte), enhanced and absolute (7 bytes); to oneself, which is allowed
    for (i, (first, n)) in [(0x11u8, 1usize), (0x09, 7), (0x19, 7)].into_iter().enumerate() {
        let t = submit(first, i as u8, "1001", 0, 5, HELLO);
        let t = [&t[..t.len() - 6], &vec![0x42; n][..], &t[t.len() - 6..]].concat();
        assert_eq!(send(&mut lab, &mut a, 1, &t), [3, 1]);
        let (m, r, t) = receive(&mut lab, &mut a);
        assert_eq!(t[14..], [&[5], HELLO].concat());
        ack(&mut lab, &mut a, &m, r);
    }
}

#[test]
fn stored_until_the_phone_is_back() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    for i in 0..3 {
        assert_eq!(send(&mut lab, &mut a, i, &submit(1, i, "1002", 4, 1, &[i])), [3, i]);
    }
    assert_eq!(files(&lab), 3);
    // the server restarts
    let store = Store::open(&lab.dir).unwrap();
    lab.core = Core::new(lab.cfg.clone(), Identity::load(&lab.dir, "").unwrap(), Box::new(store), easyims::db::Db::open(&lab.dir).unwrap());
    let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", Style::default());
    lab.advance(2_000);
    for i in 0..3 {
        // in order, one at a time
        let (m, r, t) = receive(&mut lab, &mut b);
        assert_eq!(t[15..], [i]);
        assert!(b.quiet(&mut lab));
        ack(&mut lab, &mut b, &m, r);
    }
    assert_eq!(files(&lab), 0);
}

#[test]
fn refused_then_accepted() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", Style::default());
    send(&mut lab, &mut a, 1, &submit(1, 1, "1002", 0, 5, HELLO));
    // SIP refuses
    let (m, _, _) = receive(&mut lab, &mut b);
    b.respond(&mut lab, &m, 500, "Oops", "", &[]);
    lab.advance(59_000);
    assert!(b.quiet(&mut lab));
    lab.advance(2_000);
    // then the SMS layer: memory full
    let (m, r, _) = receive(&mut lab, &mut b);
    b.got.clear();
    b.respond(&mut lab, &m, 200, "OK", "", &[]);
    message(&mut lab, &mut b, &[4, r, 1, 22]);
    assert_eq!(b.next(&mut lab).code(), 202);
    // "I have room again": RP-SMMA
    message(&mut lab, &mut b, &[6, 77]);
    assert_eq!(b.next(&mut lab).code(), 202);
    let m = b.next(&mut lab);
    assert_eq!(m.body, [3, 77]);
    b.respond(&mut lab, &m, 200, "OK", "", &[]);
    lab.advance(2_100);
    let (m, r, _) = receive(&mut lab, &mut b);
    ack(&mut lab, &mut b, &m, r);
    assert_eq!(files(&lab), 0);
}

#[test]
fn repeated_and_identical_texts() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", Style::default());
    // the same text twice, from a phone that doesn't count its messages
    for r in [1, 2] {
        assert_eq!(send(&mut lab, &mut a, r, &submit(1, 9, "1002", 0, 5, HELLO)), [3, r]);
        let (m, r, _) = receive(&mut lab, &mut b);
        ack(&mut lab, &mut b, &m, r);
    }
    // the phone says that it's repeating itself (TP-RD)
    assert_eq!(send(&mut lab, &mut a, 3, &submit(5, 9, "1002", 0, 5, HELLO)), [3, 3]);
    // what it says is true only of a message we have
    assert_eq!(send(&mut lab, &mut a, 4, &submit(5, 10, "1002", 0, 5, HELLO)), [3, 4]);
    let (m, r, _) = receive(&mut lab, &mut b);
    ack(&mut lab, &mut b, &m, r);
    wait(&mut lab, &mut a, &mut b, 120);
    assert!(b.quiet(&mut lab));
    assert_eq!(files(&lab), 0);
}

/// Lets time pass, with both phones alive.
fn wait(lab: &mut Lab, a: &mut Phone, b: &mut Phone, seconds: usize) {
    for _ in 0..seconds {
        lab.advance(1_000);
        a.pump(lab);
        b.pump(lab);
    }
}

#[test]
fn taken_but_never_acknowledged() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", Style::default());
    send(&mut lab, &mut a, 1, &submit(0x21, 42, "1002", 0, 5, HELLO));
    let mut first = None;
    for n in 0..3 {
        let (m, _, t) = receive(&mut lab, &mut b);
        // every time exactly the same, so that the phone can tell
        assert_eq!(first.get_or_insert(t.clone()), &t);
        b.respond(&mut lab, &m, 200, "OK", "", &[]);
        for _ in 0..130 {
            lab.advance(1_000);
            b.pump(&mut lab);
            assert!(a.quiet(&mut lab) || n == 2, "nothing is certain yet");
            if !b.got.is_empty() || !a.got.is_empty() {
                break;
            }
        }
    }
    let (m, r, t) = receive(&mut lab, &mut a);
    assert_eq!((t[0], t[1], t[20]), (6, 42, 0x62), "a report, but not of success");
    ack(&mut lab, &mut a, &m, r);
    wait(&mut lab, &mut a, &mut b, 300);
    assert!(b.quiet(&mut lab), "enough");
    assert_eq!(files(&lab), 0);

    // the acknowledgement comes late
    send(&mut lab, &mut a, 2, &submit(0x21, 43, "1002", 0, 5, HELLO));
    let (m, r, _) = receive(&mut lab, &mut b);
    b.respond(&mut lab, &m, 200, "OK", "", &[]);
    wait(&mut lab, &mut a, &mut b, 61);
    message(&mut lab, &mut b, &[2, r]);
    assert_eq!(b.next(&mut lab).code(), 202);
    let (m, r, t) = receive(&mut lab, &mut a);
    assert_eq!((t[1], t[20]), (43, 0));
    ack(&mut lab, &mut a, &m, r);
    wait(&mut lab, &mut a, &mut b, 300);
    assert!(b.quiet(&mut lab));
}

#[test]
fn too_late() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    // valid for one second, with a report
    let t = submit(0x29, 7, "1002", 0, 5, HELLO);
    let t = [&t[..t.len() - 6], &[2, 1, 0, 0, 0, 0, 0], &t[t.len() - 6..]].concat();
    assert_eq!(send(&mut lab, &mut a, 1, &t), [3, 1]);
    // the calendar isn't simulated
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let (m, r, t) = receive(&mut lab, &mut a);
    assert_eq!((t[0], t[1], t[20]), (6, 7, 0x46), "expired");
    ack(&mut lab, &mut a, &m, r);
    let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", Style::default());
    lab.advance(10_000);
    assert!(b.quiet(&mut lab));
    assert_eq!(files(&lab), 0);
}

#[test]
fn delivery_reports() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", Style::default());
    send(&mut lab, &mut a, 1, &submit(0x21, 42, "1002", 0, 5, HELLO));
    let (m, r, _) = receive(&mut lab, &mut b);
    assert!(a.quiet(&mut lab));
    ack(&mut lab, &mut b, &m, r);
    let (m, r, t) = receive(&mut lab, &mut a);
    assert_eq!(t[..6], [0x06, 42, 4, 0x81, 0x01, 0x20], "status report about 1002");
    assert_eq!((t.len(), t[20]), (21, 0));
    ack(&mut lab, &mut a, &m, r);
    lab.advance(10_000);
    assert!(a.quiet(&mut lab) && b.quiet(&mut lab));
}

#[test]
fn impossible_messages() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = Phone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    assert_eq!(send(&mut lab, &mut a, 5, &submit(1, 1, "5555", 0, 5, HELLO)), [5, 5, 1, 1], "nobody has that number");
    assert_eq!(send(&mut lab, &mut a, 6, &[1, 2, 3]), [5, 6, 1, 95]);
    // someone else's acknowledgement changes nothing
    let mut c = Phone::ready(&mut lab, &sims[1], 2, "1002", Style::default());
    send(&mut lab, &mut a, 1, &submit(1, 1, "1001", 0, 5, HELLO));
    let (m, r, _) = receive(&mut lab, &mut a);
    message(&mut lab, &mut c, &[2, r]);
    assert_eq!(files(&lab), 1);
    ack(&mut lab, &mut a, &m, r);
    for i in 0..3000usize {
        message(&mut lab, &mut a, &ue::ike::rnd(i % 50));
        if i % 100 == 0 {
            lab.advance(1000);
        }
        a.pump(&mut lab);
        a.got.clear();
    }
}
