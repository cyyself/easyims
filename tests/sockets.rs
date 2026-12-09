//! The real program with real UDP sockets on loopback.
mod lab;
mod ue;

use std::net::UdpSocket;
use std::process::{Child, Command};
use std::time::Duration;
use ue::ike::{Options, Tunnel};
use ue::sim::Sim;

struct Kill(Child, std::path::PathBuf);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

#[test]
fn the_real_program() {
    let bin = env!("CARGO_BIN_EXE_easyims");
    let dir = std::env::temp_dir().join(format!("easyims-bin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let free = || UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let ports = [free(), free()];
    std::fs::write(dir.join("easyims.toml"), format!("listen = [\"127.0.0.1\"]\nports = {ports:?}\n")).unwrap();
    let run = |args: &[&str]| Command::new(bin).args(args).current_dir(&dir).output().unwrap();
    let shown = String::from_utf8(run(&["sim", "add", "1001"]).stdout).unwrap();
    let field = |n: &str| shown.lines().find(|l| l.trim().starts_with(n)).unwrap().split_whitespace().nth(1).unwrap().to_string();
    let sim = Sim { imsi: field("IMSI"), ki: lab::unhex(&field("Ki")), opc: lab::unhex(&field("OPc")), sqn: 0 };
    let child = Command::new(bin).arg("serve").current_dir(&dir).stdout(std::process::Stdio::null()).spawn().unwrap();
    let _kill = Kill(child, dir.clone());
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut send = |natt: bool, d: Vec<u8>| {
        let mut out = vec![];
        let mut buf = [0; 4096];
        // the first answer may take a while: the program is still making its key
        sock.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        for _ in 0..60 {
            sock.send_to(&d, ("127.0.0.1", ports[natt as usize])).unwrap();
            while let Ok(n) = sock.recv(&mut buf) {
                out.push((natt, buf[..n].to_vec()));
                sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
            }
            if !out.is_empty() {
                break;
            }
        }
        out
    };
    let t = Tunnel::connect(sim, Options::default(), &mut send).unwrap();
    assert_eq!(t.pcscf(), "fd00:ea51:1e55::1".parse::<std::net::Ipv6Addr>().unwrap());
}
