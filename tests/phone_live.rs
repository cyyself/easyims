//! easyims-phone's runner on real UDP sockets, against a real easyims on localhost.

use easyims::config::Config;
use easyims::phone::engine::Event;
use easyims::phone::runner::{start, Command, Handle, Report};
use easyims::phone::settings::Settings;
use easyims::sim::store::Store;
use std::time::{Duration, Instant};

fn wait(h: &Handle, seen: &mut Vec<Event>, what: impl Fn(&Event) -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end {
        if let Ok(Report::Event(e)) = h.reports.recv_timeout(Duration::from_millis(100)) {
            let hit = what(&e);
            seen.push(e);
            if hit {
                return true;
            }
        }
    }
    false
}

#[test]
fn two_phones_over_real_sockets() {
    let dir = std::env::temp_dir().join(format!("easyims-live-{}", easyims::base::util::hex(&easyims::base::crypto::random::<6>())));
    let port = 20000 + (easyims::base::crypto::random_spi() % 20000) as u16;
    let cfg = Config { data_dir: dir.clone(), listen: vec!["127.0.0.1".parse().unwrap()], ports: [port, port + 1], ..Config::default() };
    let mut store = Store::open(&dir).unwrap();
    let sims: Vec<_> = ["1001", "1002"].iter().map(|n| store.add(("001", "01"), n).unwrap()).collect();
    drop(store);
    std::thread::spawn(move || easyims::server::serve(cfg));
    std::thread::sleep(Duration::from_millis(1500)); // a certificate is made at the first start

    let phones: Vec<Handle> = sims.iter().map(|s| {
        let mut st = Settings::new();
        (st.imsi, st.ki, st.opc, st.epdg) = (s.imsi.clone(), s.ki.clone(), s.opc.clone(), "127.0.0.1".into());
        start(st.config().unwrap(), &st.epdg, (port, port + 1), || {}).unwrap()
    }).collect();
    let (mut a, mut b) = (vec![], vec![]);
    assert!(wait(&phones[0], &mut a, |e| matches!(e, Event::Registered { .. })), "{a:?}");
    assert!(wait(&phones[1], &mut b, |e| matches!(e, Event::Registered { .. })), "{b:?}");
    phones[0].commands.send(Command::Text { to: "1002".into(), text: "over the wire".into() }).unwrap();
    assert!(wait(&phones[1], &mut b, |e| matches!(e, Event::Text { text, .. } if text == "over the wire")), "{b:?}");
    assert!(wait(&phones[0], &mut a, |e| matches!(e, Event::TextSent { ok: true, .. })), "{a:?}");
    phones[0].commands.send(Command::Dial("1002".into())).unwrap();
    assert!(wait(&phones[1], &mut b, |e| matches!(e, Event::Incoming { .. })), "{b:?}");
    phones[1].commands.send(Command::Answer).unwrap();
    assert!(wait(&phones[0], &mut a, |e| matches!(e, Event::Answered { .. })), "{a:?}");
    phones[0].commands.send(Command::HangUp).unwrap();
    assert!(wait(&phones[1], &mut b, |e| matches!(e, Event::Ended { .. })), "{b:?}");
    for p in &phones {
        p.commands.send(Command::Quit).unwrap();
    }
    for p in phones {
        p.thread.join().unwrap();
    }
    let _ = std::fs::remove_dir_all(dir);
}
