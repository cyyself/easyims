//! Two real easyims servers on localhost, linked, with a phone on each; then one goes away and
//! comes back.

use easyims::phone::engine::Event;
use easyims::phone::runner::{start, Command, Handle, Report};
use easyims::phone::settings::Settings;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as Run};
use std::time::{Duration, Instant};

fn wait(h: &Handle, seen: &mut Vec<Event>, secs: u64, what: impl Fn(&Event) -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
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

struct Server {
    child: Child,
    file: PathBuf,
}

impl Server {
    fn start(file: &Path) -> Server {
        let child = Run::new(env!("CARGO_BIN_EXE_easyims")).args(["-c", file.to_str().unwrap(), "serve"])
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
        Server { child, file: file.into() }
    }
    fn restart(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        *self = Server::start(&self.file.clone());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn two_servers_for_real() {
    let base = std::env::temp_dir().join(format!("easyims-cluster-{}", easyims::base::util::hex(&easyims::base::crypto::random::<6>())));
    let port = 21000 + (easyims::base::crypto::random_spi() % 20000) as u16;
    let names = ["east", "west"];
    let files: Vec<PathBuf> = (0..2).map(|i| {
        let dir = base.join(names[i]);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("easyims.toml");
        let p = port + 10 * i as u16;
        let other = port + 10 * (1 - i) as u16;
        let text = format!(
            "data_dir = {:?}\nlisten = [\"127.0.0.1\"]\nports = [{p}, {}]\n\n[cluster]\nname = \"{}\"\nindex = {}\nlisten = \"127.0.0.1:{}\"\nsecret = \"a long shared secret for tests\"\npeers = [{{ name = \"{}\", address = \"127.0.0.1:{}\" }}]\n",
            dir.join("data"), p + 1, names[i], i + 1, p + 2, names[1 - i], other + 2
        );
        easyims::sim::store::write_private(&file, text.as_bytes()).unwrap();
        file
    }).collect();
    // the SIMs are made on east only
    let mut sims = vec![];
    for n in ["1001", "1002"] {
        let out = Run::new(env!("CARGO_BIN_EXE_easyims")).args(["-c", files[0].to_str().unwrap(), "sim", "add", n]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let field = |f: &str| text.lines().find_map(|l| l.trim().strip_prefix(f)).unwrap().split_whitespace().next().unwrap().to_string();
        sims.push((field("IMSI"), field("Ki"), field("OPc")));
    }
    let _east = Server::start(&files[0]);
    let mut west = Server::start(&files[1]);
    std::thread::sleep(Duration::from_secs(3));

    let phone = |i: usize| {
        let mut st = Settings::new();
        (st.imsi, st.ki, st.opc, st.epdg) = (sims[i].0.clone(), sims[i].1.clone(), sims[i].2.clone(), "127.0.0.1".into());
        let p = port + 10 * i as u16;
        start(st.config().unwrap(), "127.0.0.1", (p, p + 1), || {}).unwrap()
    };
    let (a, b) = (phone(0), phone(1));
    let (mut sa, mut sb) = (vec![], vec![]);
    assert!(wait(&a, &mut sa, 20, |e| matches!(e, Event::Registered { .. })), "{sa:?}");
    assert!(wait(&b, &mut sb, 20, |e| matches!(e, Event::Registered { .. })), "west knows east's SIMs: {sb:?}");
    std::thread::sleep(Duration::from_millis(500));

    a.commands.send(Command::Text { to: "1002".into(), text: "east to west".into() }).unwrap();
    assert!(wait(&b, &mut sb, 20, |e| matches!(e, Event::Text { text, .. } if text == "east to west")), "{sb:?}");
    a.commands.send(Command::Dial("1002".into())).unwrap();
    assert!(wait(&b, &mut sb, 20, |e| matches!(e, Event::Incoming { .. })), "{sb:?}");
    b.commands.send(Command::Answer).unwrap();
    assert!(wait(&a, &mut sa, 20, |e| matches!(e, Event::Answered { .. })), "{sa:?}");
    a.commands.send(Command::HangUp).unwrap();
    assert!(wait(&b, &mut sb, 20, |e| matches!(e, Event::Ended { .. })), "{sb:?}");

    // west goes down and comes back; a text sent meanwhile waits on east
    west.restart();
    std::thread::sleep(Duration::from_millis(500));
    a.commands.send(Command::Text { to: "1002".into(), text: "while west was down".into() }).unwrap();
    b.commands.send(Command::Reconnect).unwrap();
    assert!(wait(&b, &mut sb, 40, |e| matches!(e, Event::Text { text, .. } if text == "while west was down")), "{sb:?}");

    for p in [&a, &b] {
        p.commands.send(Command::Quit).unwrap();
    }
    a.thread.join().unwrap();
    b.thread.join().unwrap();
    let _ = std::fs::remove_dir_all(base);
}
