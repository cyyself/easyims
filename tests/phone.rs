//! The easyims-phone engine against the server, in-process with a fake clock.

mod lab;
mod ue;

use easyims::phone::ike::{Event, Tunnel};
use easyims::phone::sim::Sim as Card;
use lab::{phone_addr, Lab};

fn card(s: &ue::sim::Sim) -> Card {
    Card::new(&s.imsi, &s.ki, &s.opc).unwrap()
}

fn nai(imsi: &str) -> String {
    format!("0{imsi}@nai.epc.mnc001.mcc001.3gppnetwork.org")
}

/// Carries the tunnel's datagrams to the server and back until both are quiet.
fn pump(lab: &mut Lab, t: &mut Tunnel, sim: &mut Card, n: u8) {
    for _ in 0..50 {
        t.poll(lab.now);
        let out: Vec<_> = t.out.drain(..).collect();
        let mut back = lab.drain(phone_addr(n));
        for (port, d) in out {
            back.extend(lab.send(phone_addr(n), port == 4500, d));
        }
        if back.is_empty() {
            return;
        }
        for (natt, d) in back {
            t.receive(lab.now, if natt { 4500 } else { 500 }, &d, sim);
        }
    }
}

#[test]
fn tunnel_comes_up() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut sim = card(&sims[0]);
    let mut t = Tunnel::new(nai(&sims[0].imsi), lab.now);
    pump(&mut lab, &mut t, &mut sim, 1);
    let ev: Vec<_> = t.events.drain(..).collect();
    assert!(ev.contains(&Event::Sqn), "{ev:?}");
    assert!(ev.iter().any(|e| matches!(e, Event::Up { pcscf, .. } if !pcscf.is_empty())), "{ev:?}");
    assert!(t.is_up());
    assert_eq!(lab.core.ike.tunnels().len(), 1);
}

use easyims::phone::engine::{CallState, Config, Event as Ev, Phone};

struct Dev {
    p: Phone,
    n: u8,
    seen: Vec<Ev>,
}

fn dev(lab: &Lab, s: &ue::sim::Sim, n: u8) -> Dev {
    let cfg = Config {
        imsi: s.imsi.clone(), ki: s.ki.clone().try_into().unwrap(), opc: s.opc.clone().try_into().unwrap(),
        mnc_len: 2, sqn: [0; 32], smsc: easyims::config::SMS_CENTRE.into(), video_kbps: 0, no_report_blocks: false, video_level: 0, audio: easyims::phone::sdp::Audio::ALL,
    };
    Dev { p: Phone::new(cfg, lab.now), n, seen: vec![] }
}

/// A phone that speaks only these codecs.
fn dev_with(lab: &Lab, s: &ue::sim::Sim, n: u8, audio: easyims::phone::sdp::Audio) -> Dev {
    let mut d = dev(lab, s, n);
    let cfg = Config {
        imsi: s.imsi.clone(), ki: s.ki.clone().try_into().unwrap(), opc: s.opc.clone().try_into().unwrap(),
        mnc_len: 2, sqn: [0; 32], smsc: easyims::config::SMS_CENTRE.into(), video_kbps: 0, no_report_blocks: false, video_level: 0, audio,
    };
    d.p = Phone::new(cfg, lab.now);
    d
}

/// Runs the lab and phones for `ms` milliseconds.
fn run(lab: &mut Lab, devs: &mut [&mut Dev], ms: u64) {
    let end = lab.now + ms;
    loop {
        for _ in 0..20 {
            let mut busy = false;
            for d in devs.iter_mut() {
                d.p.poll(lab.now);
                let mut back = lab.drain(phone_addr(d.n));
                while let Some((port, data)) = d.p.take_output() {
                    busy = true;
                    back.extend(lab.send(phone_addr(d.n), port == 4500, data));
                }
                for (natt, data) in back {
                    busy = true;
                    d.p.receive(lab.now, if natt { 4500 } else { 500 }, &data);
                }
                d.seen.extend(d.p.events.drain(..));
            }
            if !busy {
                break;
            }
        }
        if lab.now >= end {
            return;
        }
        lab.advance(20);
    }
}

fn registered(d: &Dev) -> bool {
    d.seen.iter().any(|e| matches!(e, Ev::Registered { .. }))
}

fn pair() -> (Lab, Dev, Dev) {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let (mut a, mut b) = (dev(&lab, &sims[0], 1), dev(&lab, &sims[1], 2));
    run(&mut lab, &mut [&mut a, &mut b], 2_000);
    assert!(registered(&a) && registered(&b), "{:?} {:?}", a.seen, b.seen);
    (lab, a, b)
}

#[test]
fn registers_with_its_number() {
    let (_lab, a, b) = pair();
    assert!(a.seen.contains(&Ev::Registered { number: "1001".into() }), "{:?}", a.seen);
    assert_eq!(b.p.number(), "1002");
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Sqn(_))));
}

#[test]
fn texts_both_ways() {
    let (mut lab, mut a, mut b) = pair();
    let long = "Grüße! ".repeat(30);
    let id = a.p.send_text("1002", "hello there").unwrap();
    let id2 = b.p.send_text("1001", &long).unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 3_000);
    assert!(a.seen.contains(&Ev::TextSent { id, ok: true, why: String::new() }), "{:?}", a.seen);
    assert!(b.seen.contains(&Ev::TextSent { id: id2, ok: true, why: String::new() }), "{:?}", b.seen);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Text { from, text, .. } if from == "1001" && text == "hello there")), "{:?}", b.seen);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Text { from, text, .. } if from == "1002" && *text == long)), "{:?}", a.seen);
    // nothing comes twice: every part was acknowledged
    run(&mut lab, &mut [&mut a, &mut b], 200_000);
    assert_eq!(a.seen.iter().filter(|e| matches!(e, Ev::Text { .. })).count(), 1);
    assert_eq!(b.seen.iter().filter(|e| matches!(e, Ev::Text { .. })).count(), 1);
}

#[test]
fn a_call_answered_and_hung_up() {
    let (mut lab, mut a, mut b) = pair();
    let call = a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    let Some(Ev::Incoming { call: theirs, from, .. }) = b.seen.iter().find(|e| matches!(e, Ev::Incoming { .. })).cloned() else { panic!("{:?}", b.seen) };
    assert_eq!(from, "1001");
    assert!(a.seen.contains(&Ev::Ringing { call }), "{:?}", a.seen);
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Answered { call: c, codec } if *c == call && codec == if cfg!(feature = "evs") { "EVS" } else { "AMR-WB" })), "{:?}", a.seen);
    assert_eq!(a.p.call_state(), Some((call, CallState::Talking)));
    assert_eq!(b.p.call_state(), Some((theirs, CallState::Talking)));
    b.p.hang_up();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Ended { call: c, .. } if *c == call)), "{:?}", a.seen);
    assert_eq!((a.p.call_state(), b.p.call_state()), (None, None));
}

#[test]
fn cancelled_and_declined_calls() {
    let (mut lab, mut a, mut b) = pair();
    a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    a.p.hang_up();
    run(&mut lab, &mut [&mut a, &mut b], 2_000);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Ended { why, .. } if why == "missed call")), "{:?}", b.seen);
    assert_eq!((a.p.call_state(), b.p.call_state()), (None, None));
    let call = a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    b.p.hang_up();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Ended { call: c, why } if *c == call && why == "declined")), "{:?}", a.seen);
}

#[test]
fn no_emergency_calls() {
    let (_lab, mut a, _b) = pair();
    for n in ["112", "911", "999", "+911"] {
        assert!(a.p.dial(n).is_err(), "{n}");
    }
}

use ue::call::{invite, sdp, SDP};
use ue::ims::{Phone as UePhone, Style};
use easyims::phone::sdp::Remote;

/// A phone like a real one (the test phone) calls ours with preconditions and 100rel.
#[test]
fn answers_a_phone_that_wants_preconditions() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = UePhone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    let mut b = dev(&lab, &sims[1], 2);
    run(&mut lab, &mut [&mut b], 2_000);
    assert!(registered(&b));

    let offer = sdp(a.me(), 5000, "");
    let mut da = invite(&mut lab, &mut a, "tel:1002", &offer);
    assert_eq!(a.next(&mut lab).code(), 100);
    run(&mut lab, &mut [&mut b], 500);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Incoming { from, .. } if from == "1001")), "{:?}", b.seen);
    let r = a.next(&mut lab);
    assert_eq!(r.code(), 183, "{r:?}");
    assert!(r.all("Require").iter().any(|v| v.contains("100rel")));
    // a voice call, but phones offer to add video only if our Contact says we can
    assert!(r.get("Contact").ends_with(";video"), "{}", r.get("Contact"));
    let body = String::from_utf8_lossy(&r.body).to_string();
    assert!(body.contains("a=rtpmap:98 AMR-WB/16000") && body.contains("a=curr:qos local sendrecv"), "{body}");
    da.remote = r.get("To").into();
    da.target = r.get("Contact").trim_matches(['<', '>']).into();
    da.send(&mut lab, &mut a, "PRACK", &format!("RAck: {} 1 INVITE\r\n", r.get("RSeq")), &[]);
    run(&mut lab, &mut [&mut b], 500);
    assert_eq!(a.next(&mut lab).code(), 200);
    // our resources are ready too: now it rings
    let update = sdp(a.me(), 5000, "a=curr:qos local sendrecv\r\n");
    da.send(&mut lab, &mut a, "UPDATE", SDP, update.as_bytes());
    run(&mut lab, &mut [&mut b], 500);
    let u = a.next(&mut lab);
    assert_eq!((u.code(), u.get("CSeq")), (200, "3 UPDATE"));
    assert!(String::from_utf8_lossy(&u.body).contains("a=curr:qos remote sendrecv"));
    assert_eq!(a.next(&mut lab).code(), 180);
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut b], 100);
    let ok = a.next(&mut lab);
    assert_eq!((ok.code(), ok.get("CSeq")), (200, "1 INVITE"));
    let last = std::mem::replace(&mut da.cseq, 1);
    da.send(&mut lab, &mut a, "ACK", "", &[]);
    da.cseq = last;
    run(&mut lab, &mut [&mut b], 3_000);
    assert!(matches!(b.p.call_state(), Some((_, CallState::Talking))));
    assert!(a.quiet(&mut lab), "no 200 again after the ACK: {:?}", a.got);
    // the phone hangs up
    da.send(&mut lab, &mut a, "BYE", "", &[]);
    run(&mut lab, &mut [&mut b], 500);
    assert_eq!(a.next(&mut lab).code(), 200);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Ended { why, .. } if why == "the other side hung up")));
}

/// Ours calls a phone that answers with a reliable 180 and an SDP answer in it.
#[test]
fn calls_a_phone_with_reliable_ringing() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = dev(&lab, &sims[0], 1);
    let mut b = UePhone::ready(&mut lab, &sims[1], 2, "1002", Style { tcp: true, ..Style::default() });
    run(&mut lab, &mut [&mut a], 2_000);
    let call = a.p.dial("+1002").unwrap();
    run(&mut lab, &mut [&mut a], 500);
    let inv = b.next(&mut lab);
    assert_eq!(inv.method(), "INVITE");
    let offer = String::from_utf8_lossy(&inv.body).to_string();
    assert!(offer.contains("AMR-WB/16000") && offer.contains("AMR/8000"), "{offer}");
    let answer = format!("v=0\r\no=- 1 1 IN IP6 {0}\r\ns=-\r\nc=IN IP6 {0}\r\nt=0 0\r\nm=audio 6000 RTP/AVP 110\r\na=rtpmap:110 AMR/8000/1\r\na=fmtp:110 mode-set=0,2,5,7\r\n", b.me());
    b.respond(&mut lab, &inv, 180, "Ringing", &format!("{SDP}Contact: {}\r\nRequire: 100rel\r\nRSeq: 7\r\n", b.contact()), answer.as_bytes());
    run(&mut lab, &mut [&mut a], 500);
    assert!(a.seen.contains(&Ev::Ringing { call }));
    let prack = b.next(&mut lab);
    assert_eq!((prack.method(), prack.get("RAck")), ("PRACK", "7 1 INVITE"));
    b.respond(&mut lab, &prack, 200, "OK", "", &[]);
    b.respond(&mut lab, &inv, 200, "OK", &format!("Contact: {}\r\n", b.contact()), &[]);
    run(&mut lab, &mut [&mut a], 500);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Answered { codec, .. } if codec == "AMR")), "{:?}", a.seen);
    assert_eq!(b.next(&mut lab).method(), "ACK");
    a.p.hang_up();
    run(&mut lab, &mut [&mut a], 200);
    let bye = b.next(&mut lab);
    assert_eq!(bye.method(), "BYE");
    b.respond(&mut lab, &bye, 200, "OK", "", &[]);
    run(&mut lab, &mut [&mut a], 200);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Ended { .. })));
}

/// Sound in both directions: a tone through AMR-WB, the server's relay and back.
#[test]
fn sound_both_ways() {
    let (mut lab, mut a, mut b) = pair();
    a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    let tone = |f: f32, i: usize| -> [i16; 640] { std::array::from_fn(|k| ((((i * 640 + k) as f32) * f * std::f32::consts::TAU / 32000.0).sin() * 8000.0) as i16) };
    let (mut heard_a, mut heard_b) = (vec![], vec![]);
    for i in 0..150 {
        a.p.send_audio(&tone(440.0, i));
        b.p.send_audio(&tone(1000.0, i));
        run(&mut lab, &mut [&mut a, &mut b], 20);
        heard_b.extend(b.p.take_audio());
        heard_a.extend(a.p.take_audio());
    }
    // the strongest of a few frequencies in the last second: the other side's tone
    let strongest = |s: &[i16]| {
        let s = &s[s.len() - 32000..];
        [300.0f32, 440.0, 700.0, 1000.0, 1500.0].into_iter().max_by_key(|f| {
            let (mut re, mut im) = (0f64, 0f64);
            for (k, x) in s.iter().enumerate() {
                let w = (k as f32 * f * std::f32::consts::TAU / 32000.0) as f64;
                re += *x as f64 * w.cos();
                im += *x as f64 * w.sin();
            }
            (re * re + im * im) as u64
        }).unwrap()
    };
    let loud = |s: &[i16]| s[s.len() - 32000..].iter().map(|x| (*x as i64).abs()).sum::<i64>() / 32000;
    assert!(loud(&heard_b) > 1000 && loud(&heard_a) > 1000, "{} {}", loud(&heard_b), loud(&heard_a));
    assert_eq!(strongest(&heard_b), 440.0);
    assert_eq!(strongest(&heard_a), 1000.0);
}

/// Hold and resume (TS 24.610): on hold no sound goes either way, both phones know who holds
/// it, and resuming brings the sound back.
#[test]
fn hold_and_resume() {
    let (mut lab, mut a, mut b) = pair();
    a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    let tone = |f: f32, i: usize| -> [i16; 640] { std::array::from_fn(|k| ((((i * 640 + k) as f32) * f * std::f32::consts::TAU / 32000.0).sin() * 8000.0) as i16) };
    let loud = |s: &[i16]| s.iter().map(|x| (*x as i64).abs()).sum::<i64>() / s.len().max(1) as i64;
    // a second of talking both ways; what each heard in its last half
    let talk = |lab: &mut Lab, a: &mut Dev, b: &mut Dev| {
        let (mut heard_a, mut heard_b) = (vec![], vec![]);
        for i in 0..50 {
            a.p.send_audio(&tone(440.0, i));
            b.p.send_audio(&tone(1000.0, i));
            run(lab, &mut [a, b], 20);
            heard_b.extend(b.p.take_audio());
            heard_a.extend(a.p.take_audio());
        }
        (loud(&heard_a[heard_a.len() / 2..]), loud(&heard_b[heard_b.len() / 2..]))
    };
    let hold = |d: &Dev| d.seen.iter().rev().find_map(|e| match e {
        Ev::Hold { ours, theirs, .. } => Some((*ours, *theirs)),
        _ => None,
    });
    let (ha, hb) = talk(&mut lab, &mut a, &mut b);
    assert!(ha > 1000 && hb > 1000, "talking: {ha} {hb}");
    assert_eq!((hold(&a), hold(&b)), (Some((false, false)), Some((false, false))));
    a.p.set_hold(true).unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    assert_eq!((hold(&a), hold(&b)), (Some((true, false)), Some((false, true))), "a holds");
    let (ha, hb) = talk(&mut lab, &mut a, &mut b);
    assert!(ha < 50 && hb < 50, "on hold, silence both ways: {ha} {hb}");
    // both hold it, then a lets go: still held by b
    b.p.set_hold(true).unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    assert_eq!((hold(&a), hold(&b)), (Some((true, true)), Some((true, true))), "both hold");
    a.p.set_hold(false).unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    assert_eq!((hold(&a), hold(&b)), (Some((false, true)), Some((true, false))), "b holds");
    let (ha, hb) = talk(&mut lab, &mut a, &mut b);
    assert!(ha < 50 && hb < 50, "still on hold: {ha} {hb}");
    b.p.set_hold(false).unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    assert_eq!((hold(&a), hold(&b)), (Some((false, false)), Some((false, false))), "resumed");
    let (ha, hb) = talk(&mut lab, &mut a, &mut b);
    assert!(ha > 1000 && hb > 1000, "resumed: {ha} {hb}");
    assert_eq!(a.p.call_state().map(|c| c.1), Some(CallState::Talking));
}

/// A second of each phone sending a tone; how loud each heard what came in its last half.
fn talk(lab: &mut Lab, devs: &mut [&mut Dev]) -> Vec<i64> {
    let tone = |n: usize, i: usize| -> [i16; 640] {
        let f = 300.0 + 350.0 * n as f32;
        std::array::from_fn(|k| ((((i * 640 + k) as f32) * f * std::f32::consts::TAU / 32000.0).sin() * 8000.0) as i16)
    };
    let mut heard = vec![vec![]; devs.len()];
    for i in 0..50 {
        for (n, d) in devs.iter_mut().enumerate() {
            d.p.send_audio(&tone(n, i));
        }
        run(lab, devs, 20);
        for (n, d) in devs.iter_mut().enumerate() {
            heard[n].extend(d.p.take_audio());
        }
    }
    heard.iter().map(|h| h[h.len() / 2..].iter().map(|x| (*x as i64).abs()).sum::<i64>() / (h.len() / 2) as i64).collect()
}

/// A call while in a call: it rings beside the first, answering it holds the first, and swapping
/// goes between them; hanging up one leaves the other.
#[test]
fn call_waiting_and_swap() {
    let (mut lab, sims) = Lab::new(&["1001", "1002", "1003"]);
    let (mut a, mut b, mut c) = (dev(&lab, &sims[0], 1), dev(&lab, &sims[1], 2), dev(&lab, &sims[2], 3));
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 2_000);
    let ab = a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 500);
    let l = talk(&mut lab, &mut [&mut a, &mut b, &mut c]);
    assert!(l[0] > 1000 && l[1] > 1000 && l[2] < 50, "a and b: {l:?}");
    // c calls a: it rings at a beside the call with b
    c.p.dial("1001").unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    let Some(Ev::Incoming { call: ac, from, .. }) = a.seen.iter().rev().find(|e| matches!(e, Ev::Incoming { .. })).cloned() else { panic!("{:?}", a.seen) };
    assert_eq!(from, "1003");
    assert!(c.seen.iter().any(|e| matches!(e, Ev::Ringing { .. })), "{:?}", c.seen);
    assert_eq!(a.p.call_state(), Some((ab, CallState::Talking)), "b's call stays in front while c's rings");
    // answering puts b on hold
    a.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    assert_eq!(a.p.call_state(), Some((ac, CallState::Talking)));
    assert!(b.seen.iter().rev().find_map(|e| match e { Ev::Hold { theirs, .. } => Some(*theirs), _ => None }) == Some(true), "b is held");
    let l = talk(&mut lab, &mut [&mut a, &mut b, &mut c]);
    assert!(l[0] > 1000 && l[2] > 1000 && l[1] < 50, "a and c, b on hold: {l:?}");
    // back to b: c on hold
    a.p.swap_to(ab).unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    assert_eq!(a.p.call_state(), Some((ab, CallState::Talking)));
    let l = talk(&mut lab, &mut [&mut a, &mut b, &mut c]);
    assert!(l[0] > 1000 && l[1] > 1000 && l[2] < 50, "a and b again: {l:?}");
    // a hangs up on b: c's call comes to the front, still on hold until resumed
    a.p.hang_up_call(ab);
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Ended { .. })), "{:?}", b.seen);
    assert_eq!(a.p.calls(), vec![(ac, CallState::Talking)]);
    assert!(a.seen.contains(&Ev::Focus { call: Some(ac) }));
    a.p.set_hold(false).unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    let l = talk(&mut lab, &mut [&mut a, &mut b, &mut c]);
    assert!(l[0] > 1000 && l[2] > 1000, "a and c again: {l:?}");
    // dialling in a call holds it; the new call rings
    let ab2 = a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    assert!(c.seen.iter().rev().find_map(|e| match e { Ev::Hold { theirs, .. } => Some(*theirs), _ => None }) == Some(true), "c is held");
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    assert_eq!(a.p.call_state(), Some((ab2, CallState::Talking)));
    assert_eq!(a.p.calls().len(), 2);
}

/// What each phone heard in the last half of a second of each sending its own tone
/// (300 Hz, 650 Hz, 1000 Hz...).
fn listen(lab: &mut Lab, devs: &mut [&mut Dev]) -> Vec<Vec<i16>> {
    let tone = |n: usize, i: usize| -> [i16; 640] {
        let f = 300.0 + 350.0 * n as f32;
        std::array::from_fn(|k| ((((i * 640 + k) as f32) * f * std::f32::consts::TAU / 32000.0).sin() * 6000.0) as i16)
    };
    let mut heard = vec![vec![]; devs.len()];
    for i in 0..50 {
        for (n, d) in devs.iter_mut().enumerate() {
            d.p.send_audio(&tone(n, i));
        }
        run(lab, devs, 20);
        for (n, d) in devs.iter_mut().enumerate() {
            heard[n].extend(d.p.take_audio());
        }
    }
    heard.into_iter().map(|h| h[h.len() / 2..].to_vec()).collect()
}

/// How strong a frequency is in a sound.
fn power(s: &[i16], f: f32) -> f64 {
    let (mut re, mut im) = (0f64, 0f64);
    for (k, x) in s.iter().enumerate() {
        let w = (k as f32 * f * std::f32::consts::TAU / 32000.0) as f64;
        re += *x as f64 * w.cos();
        im += *x as f64 * w.sin();
    }
    (re * re + im * im) / (s.len() as f64 * s.len() as f64)
}

/// Merging two calls into a conference, between phones with different codecs (AMR, AMR-WB,
/// and EVS when built with it): each hears the other two and not itself; members leave.
#[test]
fn merged_into_a_conference() {
    use easyims::phone::sdp::Audio;
    let (mut lab, sims) = Lab::new(&["1001", "1002", "1003", "1004"]);
    let mut a = dev(&lab, &sims[0], 1);
    let mut b = dev_with(&lab, &sims[1], 2, Audio { evs: false, amr_wb: false, amr: true });
    let mut c = dev_with(&lab, &sims[2], 3, Audio { evs: false, amr_wb: true, amr: false });
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 2_000);
    a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 500);
    a.p.dial("1003").unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    c.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Answered { codec, .. } if codec == "AMR")), "{:?}", a.seen);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Answered { codec, .. } if codec == "AMR-WB")), "{:?}", a.seen);
    let conf = a.p.merge().unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 2_000);
    // a's two calls are over, the conference is all it has; b and c are still in their calls
    assert_eq!(a.p.calls(), vec![(conf, CallState::Talking)], "{:?}", a.seen);
    assert_eq!(a.seen.iter().filter(|e| matches!(e, Ev::Ended { .. })).count(), 2, "{:?}", a.seen);
    assert_eq!(b.p.call_state().map(|c| c.1), Some(CallState::Talking));
    assert_eq!(c.p.call_state().map(|c| c.1), Some(CallState::Talking));
    let h = listen(&mut lab, &mut [&mut a, &mut b, &mut c]);
    let tones = [300.0, 650.0, 1000.0];
    for (n, heard) in h.iter().enumerate() {
        let p: Vec<f64> = tones.iter().map(|f| power(heard, *f)).collect();
        for (k, pk) in p.iter().enumerate() {
            if k == n {
                assert!(*pk < 1000.0, "phone {n} hears itself: {p:?}");
            } else {
                assert!(*pk > 20_000.0, "phone {n} doesn't hear phone {k}: {p:?}");
            }
        }
    }
    // a fourth call, merged: it joins the same conference
    let mut d = dev(&lab, &sims[3], 4);
    run(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d], 2_000);
    a.p.dial("1004").unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d], 1_000);
    d.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d], 1_000);
    assert_eq!(a.p.merge().unwrap(), conf, "the conference we have");
    run(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d], 2_000);
    assert_eq!(a.p.calls(), vec![(conf, CallState::Talking)], "{:?}", a.seen);
    let h = listen(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d]);
    let p: Vec<f64> = [300.0, 650.0, 1000.0].iter().map(|f| power(&h[3], *f)).collect();
    assert!(p.iter().all(|x| *x > 20_000.0), "d hears a, b and c: {p:?}");
    assert!(power(&h[1], 1350.0) > 20_000.0, "b hears d");
    d.p.hang_up();
    run(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d], 1_000);
    // b leaves: a and c go on
    b.p.hang_up();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    let h = listen(&mut lab, &mut [&mut a, &mut b, &mut c]);
    assert!(power(&h[0], 1000.0) > 20_000.0 && power(&h[2], 300.0) > 20_000.0, "a and c after b left");
    assert!(power(&h[1], 300.0) < 1000.0, "b hears nothing");
    // the host leaves: the conference ends
    a.p.hang_up();
    run(&mut lab, &mut [&mut a, &mut b, &mut c], 1_000);
    assert!(c.p.call_state().is_none(), "{:?}", c.seen);
}

/// Two calls waiting: answering one answers that one, whatever order they're kept in.
#[test]
fn answers_the_waiting_call_asked_for() {
    let (mut lab, sims) = Lab::new(&["1001", "1002", "1003", "1004"]);
    let (mut a, mut b, mut c, mut d) = (dev(&lab, &sims[0], 1), dev(&lab, &sims[1], 2), dev(&lab, &sims[2], 3), dev(&lab, &sims[3], 4));
    run(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d], 2_000);
    b.p.dial("1001").unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d], 1_000);
    a.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d], 500);
    c.p.dial("1001").unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d], 500);
    d.p.dial("1001").unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d], 1_000);
    let incoming: Vec<(u32, String)> = a.seen.iter().filter_map(|e| match e { Ev::Incoming { call, from, .. } => Some((*call, from.clone())), _ => None }).collect();
    let from_d = incoming.iter().find(|i| i.1 == "1004").unwrap().0;
    a.p.answer_call(from_d, false).unwrap();
    run(&mut lab, &mut [&mut a, &mut b, &mut c, &mut d], 1_000);
    assert_eq!(a.p.call_state(), Some((from_d, CallState::Talking)));
    assert!(d.seen.iter().any(|e| matches!(e, Ev::Answered { .. })), "d is answered");
    assert!(!c.seen.iter().any(|e| matches!(e, Ev::Answered { .. })), "c still rings");
}

/// AMR (narrowband) when the other phone has nothing else: a tone survives 32 -> 8 -> 32 kHz.
#[test]
fn sound_over_amr_narrowband() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = dev(&lab, &sims[0], 1);
    let mut b = UePhone::ready(&mut lab, &sims[1], 2, "1002", Style::default());
    run(&mut lab, &mut [&mut a], 2_000);
    a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a], 500);
    let inv = b.next(&mut lab);
    let relay = Remote::parse(&inv.body, "application/sdp").unwrap().target().unwrap();
    let answer = format!("v=0\r\no=- 1 1 IN IP6 {0}\r\ns=-\r\nc=IN IP6 {0}\r\nt=0 0\r\nm=audio 6000 RTP/AVP 97\r\na=rtpmap:97 AMR/8000/1\r\na=fmtp:97 octet-align=1\r\n", b.me());
    b.respond(&mut lab, &inv, 200, "OK", &format!("{SDP}Contact: {}\r\n", b.contact()), answer.as_bytes());
    run(&mut lab, &mut [&mut a], 300);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Answered { codec, .. } if codec == "AMR")), "{:?}", a.seen);
    // the test phone sends back whatever it gets: an echo through the relay
    let mut heard = vec![];
    for i in 0..100 {
        let tone: [i16; 640] = std::array::from_fn(|k| ((((i * 640 + k) as f32) * 500.0 * std::f32::consts::TAU / 32000.0).sin() * 8000.0) as i16);
        a.p.send_audio(&tone);
        run(&mut lab, &mut [&mut a], 20);
        b.pump(&mut lab);
        while let Some((_, to, d)) = b.rtp.pop_front() {
            if (200..=206).contains(&d[1]) {
                continue; // our RTCP sender reports
            }
            assert_eq!(d[1] & 0x7f, 97);
            b.send_rtp(&mut lab, to, relay, &d);
        }
        run(&mut lab, &mut [&mut a], 0);
        heard.extend(a.p.take_audio());
    }
    let last = &heard[heard.len() - 16000..];
    let power = |f: f32| {
        let (mut re, mut im) = (0f64, 0f64);
        for (k, x) in last.iter().enumerate() {
            let w = (k as f32 * f * std::f32::consts::TAU / 32000.0) as f64;
            re += *x as f64 * w.cos();
            im += *x as f64 * w.sin();
        }
        re * re + im * im
    };
    assert!(power(500.0) > 20.0 * power(1500.0) && power(500.0) > 20.0 * power(300.0), "{} {} {}", power(500.0), power(1500.0), power(300.0));
}

/// What each subscriber did ends up in the log, in order; what a text says doesn't.
#[test]
fn the_log() {
    let (mut lab, mut a, mut b) = pair();
    a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 4_000);
    a.p.hang_up();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    a.p.send_text("1002", "a secret").unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 3_000);
    let db = easyims::db::Db::read(&lab.dir).unwrap();
    let mine: Vec<(String, String, String)> = db.entries(Some("1001"), 100).unwrap().into_iter()
        .filter(|e| e.number == "1001").map(|e| (e.event, e.peer, e.detail)).collect();
    let t = |a: &str, b: &str, c: &str| (a.to_string(), b.to_string(), c.to_string());
    assert_eq!(mine, [
        t("connected", "", "fd00:ea51:1e55:1::1/64"),
        t("registered", "", "TCP, IPsec"),
        t("call", "1002", "outgoing"),
        t("call answered", "1002", ""),
        t("call ended", "1002", "hung up, 4 s"),
        t("text sent", "1002", ""),
    ], "{mine:#?}");
    let theirs: Vec<String> = db.entries(Some("1002"), 100).unwrap().into_iter().filter(|e| e.number == "1002").map(|e| e.event).collect();
    assert!(theirs.ends_with(&["call".into(), "call answered".into(), "call ended".into(), "text received".into()]), "{theirs:?}");
    let all = serde_json::to_string(&db.entries(None, 1000).unwrap()).unwrap();
    assert!(!all.contains("secret"));
}

/// With `capture`, each phone's tunnel traffic lands in its own pcap, inner IPsec removed, and
/// Wireshark reads it.
#[test]
fn wireshark_captures() {
    let cap = std::env::temp_dir().join(format!("easyims-cap-{}", easyims::base::util::hex(&easyims::base::crypto::random::<6>())));
    let (mut lab, sims) = Lab::with(&["1001", "1002"], |c| c.capture = Some(easyims::config::Capture { dir: Some(cap.clone()), ..Default::default() }));
    let (mut a, mut b) = (dev(&lab, &sims[0], 1), dev(&lab, &sims[1], 2));
    run(&mut lab, &mut [&mut a, &mut b], 2_000);
    a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    a.p.hang_up();
    a.p.send_text("1002", "hi").unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 2_000);
    for n in ["1001", "1002"] {
        let f = cap.join(format!("{n}.pcap"));
        let d = std::fs::read(&f).unwrap();
        assert_eq!(&d[..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
        assert_eq!(u32::from_le_bytes(d[20..24].try_into().unwrap()), 229, "raw IPv6");
        let text = String::from_utf8_lossy(&d);
        // after registration, SIP goes protected: plain here means inner IPsec came off
        for m in ["REGISTER sip:", "INVITE ", "BYE ", "MESSAGE "] {
            assert!(text.contains(m), "{n}: {m}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let tshark = ["/Applications/Wireshark.app/Contents/MacOS/tshark", "/usr/bin/tshark"].into_iter().find(|p| std::path::Path::new(p).exists());
        if let Some(t) = tshark {
            let out = std::process::Command::new(t)
                .args(["-r", f.to_str().unwrap(), "-d", "udp.port==6100,sip", "-d", "tcp.port==6100,sip", "-Y", "sip.Method", "-T", "fields", "-e", "sip.Method"])
                .output().unwrap();
            let methods = String::from_utf8_lossy(&out.stdout);
            assert!(methods.contains("REGISTER") && methods.contains("INVITE") && methods.contains("MESSAGE"), "tshark: {methods}");
        }
    }
    let _ = std::fs::remove_dir_all(cap);
}

/// Live to Wireshark's udpdump: one IPv6 packet in each datagram, and only the SIMs asked for.
#[test]
fn wireshark_live_for_one_sim() {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(200))).unwrap();
    let to = sock.local_addr().unwrap();
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    lab.core.ims.capture(&easyims::config::Capture { udp: Some(to), imsi: vec![sims[0].imsi.clone()], ..Default::default() });
    let (mut a, mut b) = (dev(&lab, &sims[0], 1), dev(&lab, &sims[1], 2));
    run(&mut lab, &mut [&mut a, &mut b], 2_000);
    a.p.send_text("1002", "hi").unwrap();
    b.p.send_text("1001", "hi").unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 2_000);
    let mut buf = [0u8; 65536];
    let (mut n, mut prefixes) = (0, std::collections::HashSet::new());
    while let Ok(len) = sock.recv(&mut buf) {
        let p = &buf[..len];
        assert_eq!(p[0] >> 4, 6, "IPv6");
        // the phone's end: the side that isn't the server
        let (src, dst) = (&p[8..16], &p[24..32]);
        let server = [0xfd, 0x00, 0xea, 0x51, 0x1e, 0x55, 0, 0];
        prefixes.insert(if src == server { dst.to_vec() } else { src.to_vec() });
        n += 1;
    }
    assert!(n > 5, "{n} packets");
    assert_eq!(prefixes.len(), 1, "only the SIM asked for");
}

// ---- video

/// A picture as a browser's H.264 encoder gives it: SPS, PPS and an IDR slice, or a P slice.
fn picture(n: u8, key: bool) -> Vec<u8> {
    let mut v = vec![];
    if key {
        v.extend([0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, n, 0, 0, 0, 1, 0x68, 0xce, n]);
    }
    v.extend([0, 0, 0, 1, if key { 0x65 } else { 0x41 }]);
    v.extend((0..3000u32).map(|i| (i as u8).wrapping_mul(n) | 1));
    v
}

fn pictures(d: &mut Dev) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| d.p.take_video()).filter_map(|o| match o {
        easyims::phone::video::Out::Frame { data, .. } => Some(data),
        _ => None,
    }).collect()
}

/// The last thing said about the call's video: sending, receiving, camera on.
fn video(d: &Dev) -> Option<(bool, bool, bool)> {
    d.seen.iter().rev().find_map(|e| match e {
        Ev::Video { send, receive, camera, .. } => Some((*send, *receive, *camera)),
        _ => None,
    })
}

#[test]
fn a_video_call() {
    let (mut lab, mut a, mut b) = pair();
    a.p.dial_with("1002", true).unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Incoming { video: true, .. })), "{:?}", b.seen);
    b.p.answer_with(true).unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    assert_eq!((video(&a), video(&b)), (Some((true, true, true)), Some((true, true, true))));
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Video { width: 640, height: 480, .. })), "{:?}", a.seen);
    // pictures both ways, through the server's relay
    let sent = [picture(1, true), picture(2, false)];
    for (i, p) in sent.iter().enumerate() {
        a.p.send_video(p, i as u64 * 66_666);
    }
    b.p.send_video(&picture(3, true), 0);
    run(&mut lab, &mut [&mut a, &mut b], 200);
    assert_eq!(pictures(&mut b), sent);
    assert_eq!(pictures(&mut a), [picture(3, true)]);
    // b can't decode: a is asked for a keyframe
    b.p.request_keyframe();
    run(&mut lab, &mut [&mut a, &mut b], 200);
    assert_eq!(a.p.take_video(), Some(easyims::phone::video::Out::KeyFrame));
}

#[test]
fn video_added_to_a_call_and_taken_away() {
    let (mut lab, mut a, mut b) = pair();
    a.p.dial("1002").unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Incoming { video: false, .. })), "{:?}", b.seen);
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    assert_eq!((video(&a), video(&b)), (Some((false, false, false)), Some((false, false, false))));
    // a's camera on: b sees, but its own camera stays off until it says so
    a.p.set_camera(true).unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    assert_eq!((video(&a), video(&b)), (Some((true, false, true)), Some((false, true, false))));
    a.p.send_video(&picture(4, true), 0);
    run(&mut lab, &mut [&mut a, &mut b], 200);
    assert_eq!(pictures(&mut b), [picture(4, true)]);
    b.p.set_camera(true).unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    assert_eq!((video(&a), video(&b)), (Some((true, true, true)), Some((true, true, true))));
    a.p.set_camera(false).unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    assert_eq!((video(&a), video(&b)), (Some((false, true, false)), Some((true, false, true))));
    // the sound went on all along
    assert_eq!((a.p.call_state().unwrap().1, b.p.call_state().unwrap().1), (CallState::Talking, CallState::Talking));
}

#[test]
fn a_video_call_answered_without_video() {
    let (mut lab, mut a, mut b) = pair();
    a.p.dial_with("1002", true).unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 1_000);
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut a, &mut b], 500);
    assert_eq!((video(&a), video(&b)), (Some((false, false, false)), Some((false, false, false))));
    a.p.send_video(&picture(5, true), 0);
    run(&mut lab, &mut [&mut a, &mut b], 200);
    assert!(pictures(&mut b).is_empty());
}

/// A phone like a real one calls with video and preconditions; ours answers early (183), so
/// answering without video takes it away in a re-INVITE once the call is up.
#[test]
fn a_phones_video_call_answered_without_video() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = UePhone::ready(&mut lab, &sims[0], 1, "1001", Style::default());
    let mut b = dev(&lab, &sims[1], 2);
    run(&mut lab, &mut [&mut b], 2_000);
    let video_sdp = |ready: &str| format!("m=video 5002 RTP/AVP 103\r\na=rtpmap:103 H264/90000\r\na=fmtp:103 profile-level-id=42C01E;packetization-mode=1\r\na=curr:qos local {ready}\r\na=des:qos mandatory local sendrecv\r\na=sendrecv\r\n");
    let offer = sdp(a.me(), 5000, "") + &video_sdp("none");
    let mut da = invite(&mut lab, &mut a, "tel:1002", &offer);
    assert_eq!(a.next(&mut lab).code(), 100);
    run(&mut lab, &mut [&mut b], 500);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Incoming { video: true, .. })), "{:?}", b.seen);
    let r = a.next(&mut lab);
    assert_eq!(r.code(), 183, "{r:?}");
    let body = String::from_utf8_lossy(&r.body).to_string();
    assert!(body.contains("a=rtpmap:103 H264/90000") && !body.contains("m=video 0 "), "{body}");
    da.remote = r.get("To").into();
    da.target = r.get("Contact").trim_matches(['<', '>']).into();
    da.send(&mut lab, &mut a, "PRACK", &format!("RAck: {} 1 INVITE\r\n", r.get("RSeq")), &[]);
    run(&mut lab, &mut [&mut b], 500);
    assert_eq!(a.next(&mut lab).code(), 200);
    let update = sdp(a.me(), 5000, "a=curr:qos local sendrecv\r\n") + &video_sdp("sendrecv");
    da.send(&mut lab, &mut a, "UPDATE", SDP, update.as_bytes());
    run(&mut lab, &mut [&mut b], 500);
    assert_eq!(a.next(&mut lab).code(), 200);
    assert_eq!(a.next(&mut lab).code(), 180);
    b.p.answer().unwrap();
    run(&mut lab, &mut [&mut b], 100);
    assert_eq!(a.next(&mut lab).code(), 200);
    let last = std::mem::replace(&mut da.cseq, 1);
    da.send(&mut lab, &mut a, "ACK", "", &[]);
    da.cseq = last;
    run(&mut lab, &mut [&mut b], 500);
    let re = a.next(&mut lab);
    assert_eq!(re.method(), "INVITE");
    let body = String::from_utf8_lossy(&re.body).to_string();
    assert!(body.contains("m=video 0 ") && body.contains("m=audio "), "{body}");
    let answer = sdp(a.me(), 5000, "a=curr:qos local sendrecv\r\n") + "m=video 0 RTP/AVP 103\r\n";
    a.respond(&mut lab, &re, 200, "OK", &format!("{SDP}Contact: {}\r\n", a.contact()), answer.as_bytes());
    run(&mut lab, &mut [&mut b], 500);
    assert_eq!(a.next(&mut lab).method(), "ACK");
    assert_eq!(video(&b), Some((false, false, false)));
    assert!(matches!(b.p.call_state(), Some((_, CallState::Talking))));
}
