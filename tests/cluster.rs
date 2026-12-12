//! Two easyims servers as peers, in-process, with a link between them that can be cut.

mod lab;
mod ue;

use easyims::cluster::Settings;
use easyims::phone::engine::{CallState, Config, Event as Ev, Phone};
use lab::{phone_addr, Lab};

const NAMES: [&str; 2] = ["east", "west"];

fn settings(i: usize) -> Settings {
    Settings {
        name: NAMES[i].into(), index: i as u8 + 1, listen: "127.0.0.1:7100".parse().unwrap(), secret: "a long shared secret".into(),
        peers: vec![easyims::cluster::Peer { name: NAMES[1 - i].into(), address: "127.0.0.1:7101".into() }],
    }
}

struct World {
    labs: [Lab; 2],
    up: bool,
}

struct Dev {
    p: Phone,
    lab: usize,
    n: u8,
    seen: Vec<Ev>,
}

impl World {
    /// East has the SIMs; west learns them over the link.
    fn new(numbers: &[&str]) -> (World, Vec<ue::sim::Sim>) {
        let (a, sims) = Lab::with(numbers, |c| c.cluster = Some(settings(0)));
        let (b, _) = Lab::with(&[], |c| c.cluster = Some(settings(1)));
        let mut w = World { labs: [a, b], up: false };
        w.connect();
        (w, sims)
    }

    fn connect(&mut self) {
        self.up = true;
        let now = self.labs[0].now;
        self.labs[0].core.peer_up(now, NAMES[1]);
        self.labs[1].core.peer_up(now, NAMES[0]);
        self.exchange();
    }

    fn cut(&mut self) {
        self.up = false;
        for i in 0..2 {
            let now = self.labs[i].now;
            self.labs[i].core.peer_down(now, NAMES[1 - i]);
            while self.labs[i].core.take_peer().is_some() {}
            while self.labs[i].core.take_peer_media().is_some() {}
        }
    }

    /// Carries what each server says to the other. Returns whether anything moved.
    fn exchange(&mut self) -> bool {
        let mut moved = false;
        for _ in 0..50 {
            let mut any = false;
            for i in 0..2 {
                let now = self.labs[i].now;
                let out: Vec<_> = std::iter::from_fn(|| self.labs[i].core.take_peer()).collect();
                let media: Vec<_> = std::iter::from_fn(|| self.labs[i].core.take_peer_media()).collect();
                if !self.up {
                    continue;
                }
                for (to, m) in out {
                    assert!(to.as_deref().is_none_or(|t| t == NAMES[1 - i]));
                    // over the wire as the real link would carry it
                    let m = serde_json::from_slice(&serde_json::to_vec(&m).unwrap()).unwrap();
                    self.labs[1 - i].core.receive_peer(now, NAMES[i], m);
                    any = true;
                }
                for (to, d) in media {
                    assert_eq!(to, NAMES[1 - i]);
                    self.labs[1 - i].core.receive_peer_media(now, NAMES[i], &d);
                    any = true;
                }
            }
            moved |= any;
            if !any {
                break;
            }
        }
        moved
    }

    fn dev(&self, lab: usize, s: &ue::sim::Sim, n: u8) -> Dev {
        let cfg = Config { imsi: s.imsi.clone(), ki: s.ki.clone().try_into().unwrap(), opc: s.opc.clone().try_into().unwrap(), mnc_len: 2, sqn: [0; 32], smsc: easyims::config::SMS_CENTRE.into(), video_kbps: 0, no_report_blocks: false, video_level: 0, audio: easyims::phone::sdp::Audio::ALL };
        Dev { p: Phone::new(cfg, self.labs[lab].now), lab, n, seen: vec![] }
    }

    fn run(&mut self, devs: &mut [&mut Dev], ms: u64) {
        let end = self.labs[0].now + ms;
        loop {
            for _ in 0..20 {
                let mut busy = false;
                for d in devs.iter_mut() {
                    let lab = &mut self.labs[d.lab];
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
                busy |= self.exchange();
                if !busy {
                    break;
                }
            }
            if self.labs[0].now >= end {
                return;
            }
            for l in &mut self.labs {
                l.advance(20);
            }
        }
    }
}

fn registered(d: &Dev) -> bool {
    d.seen.iter().any(|e| matches!(e, Ev::Registered { .. }))
}

/// 1001 on east, 1002 on west.
fn pair() -> (World, Dev, Dev) {
    let (mut w, sims) = World::new(&["1001", "1002"]);
    let (mut a, mut b) = (w.dev(0, &sims[0], 1), w.dev(1, &sims[1], 2));
    w.run(&mut [&mut a, &mut b], 2_000);
    assert!(registered(&a) && registered(&b), "{:?} {:?}", a.seen, b.seen);
    (w, a, b)
}

#[test]
fn sims_spread_and_phones_register_anywhere() {
    let (w, a, b) = pair();
    assert_eq!((a.p.number(), b.p.number()), ("1001", "1002"));
    // each server signs its own challenges: SQN index 1 on east, 2 on west
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Sqn(s) if s[1] > 0)), "{:?}", a.seen);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Sqn(s) if s[2] > 0)), "{:?}", b.seen);
    let _ = w;
}

#[test]
fn calls_between_servers_with_sound() {
    let (mut w, mut a, mut b) = pair();
    let call = a.p.dial("1002").unwrap();
    w.run(&mut [&mut a, &mut b], 1_000);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Incoming { from, .. } if from == "1001")), "{:?}", b.seen);
    assert!(a.seen.contains(&Ev::Ringing { call }), "{:?}", a.seen);
    b.p.answer().unwrap();
    w.run(&mut [&mut a, &mut b], 500);
    assert_eq!(a.p.call_state(), Some((call, CallState::Talking)));
    let tone = |f: f32, i: usize| -> [i16; 640] { std::array::from_fn(|k| ((((i * 640 + k) as f32) * f * std::f32::consts::TAU / 32000.0).sin() * 8000.0) as i16) };
    let (mut heard_a, mut heard_b) = (vec![], vec![]);
    for i in 0..100 {
        a.p.send_audio(&tone(440.0, i));
        b.p.send_audio(&tone(1000.0, i));
        w.run(&mut [&mut a, &mut b], 20);
        heard_b.extend(b.p.take_audio());
        heard_a.extend(a.p.take_audio());
    }
    let power = |s: &[i16], f: f32| {
        let s = &s[s.len() - 16000..];
        let (mut re, mut im) = (0f64, 0f64);
        for (k, x) in s.iter().enumerate() {
            let w = (k as f32 * f * std::f32::consts::TAU / 32000.0) as f64;
            re += *x as f64 * w.cos();
            im += *x as f64 * w.sin();
        }
        re * re + im * im
    };
    assert!(power(&heard_b, 440.0) > 20.0 * power(&heard_b, 1000.0), "west hears east");
    assert!(power(&heard_a, 1000.0) > 20.0 * power(&heard_a, 440.0), "east hears west");
    b.p.hang_up();
    w.run(&mut [&mut a, &mut b], 500);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Ended { call: c, .. } if *c == call)), "{:?}", a.seen);
}

#[test]
fn cancelled_across() {
    let (mut w, mut a, mut b) = pair();
    b.p.dial("1001").unwrap();
    w.run(&mut [&mut a, &mut b], 1_000);
    b.p.hang_up();
    w.run(&mut [&mut a, &mut b], 1_000);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Ended { why, .. } if why == "missed call")), "{:?}", a.seen);
    assert_eq!((a.p.call_state(), b.p.call_state()), (None, None));
}

#[test]
fn texts_between_servers() {
    let (mut w, mut a, mut b) = pair();
    let id = a.p.send_text("1002", "across the link").unwrap();
    b.p.send_text("1001", &"long ".repeat(60)).unwrap();
    w.run(&mut [&mut a, &mut b], 3_000);
    assert!(a.seen.contains(&Ev::TextSent { id, ok: true, why: String::new() }), "{:?}", a.seen);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Text { from, text, .. } if from == "1001" && text == "across the link")), "{:?}", b.seen);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Text { from, text, .. } if from == "1002" && text.len() == 300)), "{:?}", a.seen);
    // and nothing twice
    w.run(&mut [&mut a, &mut b], 200_000);
    assert_eq!(b.seen.iter().filter(|e| matches!(e, Ev::Text { .. })).count(), 1);
}

/// West goes away; texts for its phone wait on east, and arrive when it's back. A SIM removed
/// meanwhile stays removed on both.
#[test]
fn a_server_away_and_back() {
    let (mut w, mut a, mut b) = pair();
    w.cut();
    // east forgets west's phones: calls to them can't work
    assert!(a.p.dial("1002").is_ok());
    w.run(&mut [&mut a, &mut b], 500);
    assert!(a.seen.iter().any(|e| matches!(e, Ev::Ended { why, .. } if why == "not available")), "{:?}", a.seen);
    // a text waits on east
    a.p.send_text("1002", "while you were away").unwrap();
    w.run(&mut [&mut a, &mut b], 5_000);
    assert!(!b.seen.iter().any(|e| matches!(e, Ev::Text { .. })));
    // a SIM added on east, and one removed, while west is away
    let mut store = easyims::sim::store::Store::open(&w.labs[0].dir).unwrap();
    store.add(("001", "01"), "1003").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2));
    store.remove("1001").ok();
    drop(store);
    w.connect();
    w.run(&mut [&mut a, &mut b], 70_000);
    assert!(b.seen.iter().any(|e| matches!(e, Ev::Text { text, .. } if text == "while you were away")), "{:?}", b.seen);
    let mut west = easyims::sim::store::Store::open(&w.labs[1].dir).unwrap();
    use easyims::sim::store::AuthSource;
    assert!(west.imsi("1003").is_some(), "added while away");
    assert!(west.imsi("1001").is_none(), "removed while away");
}

/// 1001 leaves east and turns up on west: calls from east follow it there.
#[test]
fn a_phone_moves_between_servers() {
    let (mut w, sims) = World::new(&["1001", "1002", "1003"]);
    let (mut a, mut c) = (w.dev(0, &sims[0], 1), w.dev(0, &sims[2], 3));
    w.run(&mut [&mut a, &mut c], 2_000);
    assert!(registered(&a) && registered(&c));
    // it goes without a word (out of Wi-Fi range), and comes back on west with its SIM
    let Some(Ev::Sqn(sqn)) = a.seen.iter().rev().find(|e| matches!(e, Ev::Sqn(_))).cloned() else { panic!() };
    let s = &sims[0];
    let cfg = Config { imsi: s.imsi.clone(), ki: s.ki.clone().try_into().unwrap(), opc: s.opc.clone().try_into().unwrap(), mnc_len: 2, sqn, smsc: easyims::config::SMS_CENTRE.into(), video_kbps: 0, no_report_blocks: false, video_level: 0, audio: easyims::phone::sdp::Audio::ALL };
    let mut moved = Dev { p: Phone::new(cfg, w.labs[1].now), lab: 1, n: 1, seen: vec![] };
    w.run(&mut [&mut c], 200_000); // east's tunnel for the old one times out
    w.run(&mut [&mut moved, &mut c], 3_000);
    assert!(registered(&moved), "{:?}", moved.seen);
    c.p.dial("1001").unwrap();
    w.run(&mut [&mut moved, &mut c], 1_000);
    assert!(moved.seen.iter().any(|e| matches!(e, Ev::Incoming { from, .. } if from == "1003")), "{:?} {:?}", moved.seen, c.seen);
}
