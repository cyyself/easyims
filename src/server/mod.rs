//! Real sockets and a real clock around `Core`.

pub mod core;

use crate::epdg::cert::Identity;
use crate::config::Config;
use crate::server::core::Core;
use crate::open5gs::diameter;
use crate::epdg::ike::Path;
use crate::open5gs::{Hss, Out, Pcrf};
use crate::radius::Socket;
use crate::sim::store::{AuthSource, Store};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};

enum In {
    Phone(Path, Vec<u8>),
    Gtp(bool, SocketAddr, Vec<u8>),
    Tun(Vec<u8>),
    Epdg(Vec<u8>),
    Radius(Socket, SocketAddr, Vec<u8>),
    Peer(crate::cluster::links::Event),
}

fn bind(ip: IpAddr, port: u16) -> Result<UdpSocket, String> {
    UdpSocket::bind((ip, port)).map_err(|e| {
        let hint = match e.kind() {
            std::io::ErrorKind::PermissionDenied => "\nLow ports need root, or on Linux: sudo setcap cap_net_bind_service=+ep easyims",
            std::io::ErrorKind::AddrInUse if port == 500 || port == 4500 => "\nAnother IPsec program, such as strongSwan, is running.",
            _ => "",
        };
        format!("can't listen on {ip} UDP port {port}: {e}{hint}")
    })
}

/// Passes on what a socket receives.
fn listen(s: &UdpSocket, tx: &SyncSender<In>, wrap: impl Fn(SocketAddr, Vec<u8>) -> In + Send + 'static) -> Result<(), String> {
    let (s, tx) = (s.try_clone().map_err(|e| e.to_string())?, tx.clone());
    std::thread::spawn(move || {
        let mut buf = vec![0; 65536];
        loop {
            match s.recv_from(&mut buf) {
                // under overload, packets are dropped here
                Ok((n, peer)) => drop(tx.try_send(wrap(peer, buf[..n].to_vec()))),
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    Ok(())
}

fn ip(args: &[&str]) -> Result<(), String> {
    let ok = std::process::Command::new("ip").args(args).status().is_ok_and(|s| s.success());
    if ok { Ok(()) } else { Err(format!("`ip {}` failed", args.join(" "))) }
}

/// Creates a network interface.
#[cfg(target_os = "linux")]
fn open_tun(name: &str) -> Result<std::fs::File, String> {
    use std::os::fd::AsRawFd;
    let e = |e: std::io::Error| format!("can't create the network interface {name}: {e}. It needs root.");
    if name.is_empty() || name.len() > 15 {
        return Err("a network interface's name must be 1 to 15 characters".into());
    }
    let f = std::fs::File::options().read(true).write(true).open("/dev/net/tun").map_err(e)?;
    let mut req = [0u8; 40]; // struct ifreq
    req[..name.len()].copy_from_slice(name.as_bytes());
    req[16..18].copy_from_slice(&0x1001u16.to_ne_bytes()); // IFF_TUN | IFF_NO_PI
    // SAFETY: the kernel reads and writes at most an ifreq, which `req` holds
    if unsafe { libc::ioctl(f.as_raw_fd(), 0x400454ca, req.as_mut_ptr()) } < 0 {
        return Err(e(std::io::Error::last_os_error()));
    }
    Ok(f)
}

#[cfg(not(target_os = "linux"))]
fn open_tun(_: &str) -> Result<std::fs::File, String> {
    Err("working with Open5GS or strongSwan needs Linux".into())
}

/// The interface through which other programs' phones reach the IMS.
fn ims_tun(name: &str, addr: std::net::Ipv6Addr) -> Result<std::fs::File, String> {
    let f = open_tun(name)?;
    ip(&["link", "set", name, "mtu", "1500", "up"])?;
    ip(&["-6", "route", "replace", &format!("{addr}/128"), "dev", name])?;
    Ok(f)
}

/// The interface in strongSwan's namespace through which its phones reach the UPF.
fn epdg_tun(netns: &str) -> Result<std::fs::File, String> {
    let name = "easyims-epdg";
    let f = open_tun(name)?;
    ip(&["link", "set", name, "netns", netns])?;
    let inside = |args: &[&str]| ip(&[&["-n", netns], args].concat());
    inside(&["link", "set", name, "mtu", "1500", "up"])?;
    inside(&["-6", "route", "replace", "default", "dev", name, "table", "230"])?;
    // what strongSwan decrypted goes to the UPF; what came from the UPF goes to strongSwan's routes
    for rule in [&["pref", "101", "iif", name, "lookup", "220"][..], &["pref", "102", "iif", name, "lookup", "main"],
                 &["pref", "103", "not", "iif", "lo", "lookup", "230"]] {
        let del = [&["-n", netns, "-6", "rule", "del"], rule].concat();
        let _ = std::process::Command::new("ip").args(del).stderr(std::process::Stdio::null()).status();
        inside(&[&["-6", "rule", "add"], rule].concat())?;
    }
    Ok(f)
}

fn read_tun(f: &std::fs::File, tx: &SyncSender<In>, wrap: fn(Vec<u8>) -> In) -> Result<(), String> {
    let (mut r, tx) = (f.try_clone().map_err(|e| e.to_string())?, tx.clone());
    std::thread::spawn(move || {
        let mut buf = vec![0; 65536];
        loop {
            match std::io::Read::read(&mut r, &mut buf) {
                Ok(n) => drop(tx.try_send(wrap(buf[..n].to_vec()))),
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    Ok(())
}

pub fn serve(cfg: Config) -> Result<(), String> {
    let mut store = Store::open(&cfg.data_dir)?;
    if store.sims().is_empty() {
        println!("No SIMs yet. Add one with: easyims sim {}", if cfg.open5gs.is_some() { "link 1001 IMSI" } else { "add 1001" });
    }
    println!("Preparing the server's certificate...");
    let id = Identity::load(&cfg.data_dir, &cfg.epdg_name())?;
    let (tx, rx) = mpsc::sync_channel::<In>(1024);
    let mut socks: Vec<[UdpSocket; 2]> = vec![];
    for (sock, ip) in cfg.listen.iter().enumerate() {
        let pair = [bind(*ip, cfg.ports[0])?, bind(*ip, cfg.ports[1])?];
        for (i, s) in pair.iter().enumerate() {
            listen(s, &tx, move |peer, d| In::Phone(Path { sock, natt: i == 1, peer }, d))?;
        }
        socks.push(pair);
    }
    let mut auth: Option<Box<dyn AuthSource>> = None;
    let mut gtp = None;
    let mut tun = None;
    let mut pcrf = None;
    if let Some(o) = &cfg.open5gs {
        let pair = [bind(o.local.into(), 2123)?, bind(o.local.into(), 2152)?];
        for (i, s) in pair.iter().enumerate() {
            listen(s, &tx, move |peer, d| In::Gtp(i == 1, peer, d))?;
        }
        gtp = Some(pair);
        let f = ims_tun(&o.tun, o.pcscf)?;
        read_tun(&f, &tx, In::Tun)?;
        tun = Some(f);
        let id = diameter::Identity { host: o.host.clone(), realm: o.realm.clone() };
        // the SMF asks us about phones over S6b; it's enough to be connected
        diameter::Peer::start("the SMF", (o.smf, 3868).into(), id.clone(), &[diameter::S6B]);
        pcrf = Some(Pcrf::connect((o.pcrf, 3868).into(), id.clone(), o.pcscf));
        auth = Some(Box::new(Hss::connect(Store::open(&cfg.data_dir)?, (o.hss, 3868).into(), id)));
    }
    let mut links = None;
    if let Some(c) = &cfg.cluster {
        let (ptx, prx) = mpsc::sync_channel(1024);
        links = Some(crate::cluster::links::Links::start(c.clone(), ptx)?);
        let tx = tx.clone();
        std::thread::spawn(move || {
            while let Ok(e) = prx.recv() {
                if tx.send(In::Peer(e)).is_err() {
                    return;
                }
            }
        });
    }
    let mut radius = None;
    let mut epdg = None;
    if let Some(r) = &cfg.radius {
        let pair = [bind(r.listen, r.ports[0])?, bind(r.listen, r.ports[1])?];
        for (s, kind) in pair.iter().zip([Socket::Auth, Socket::Accounting]) {
            listen(s, &tx, move |peer, d| In::Radius(kind, peer, d))?;
        }
        radius = Some(pair);
        println!("RADIUS on {}, UDP ports {:?}.", r.listen, r.ports);
        if !cfg!(target_os = "linux") {
            println!("Wi-Fi login only: strongSwan needs easyims on Linux.");
        } else if cfg.open5gs.is_some() {
            if std::path::Path::new("/run/netns").join(&r.netns).exists() {
                let f = epdg_tun(&r.netns)?;
                read_tun(&f, &tx, In::Epdg)?;
                epdg = Some(f);
            } else {
                println!("No network namespace {:?}: Wi-Fi login only. See docs/strongswan.md.", r.netns);
            }
        } else {
            let f = ims_tun(&r.tun, cfg.server_addr())?;
            read_tun(&f, &tx, In::Tun)?;
            tun = Some(f);
        }
    }
    if cfg.listen.is_empty() {
        println!("Not listening for phones: that's left to strongSwan.");
    } else {
        println!("Listening on {:?}, UDP ports {:?}.", cfg.listen, cfg.ports);
    }
    println!("Phones look for this server as {}", cfg.epdg_name());
    let db = crate::db::Db::open(&cfg.data_dir)?;
    let mut core = Core::new(cfg, id, auth.unwrap_or(Box::new(store)), db);
    if let Some(p) = pcrf {
        core.set_pcrf(p);
    }
    let start = Instant::now();
    let tick = Duration::from_millis(20);
    let mut next = start;
    loop {
        let wait = next.saturating_duration_since(Instant::now());
        let packet = rx.recv_timeout(wait);
        let now = start.elapsed().as_millis() as u64;
        match packet {
            Ok(In::Phone(path, data)) => core.receive(now, path, &data),
            Ok(In::Gtp(user, from, data)) => core.receive_gtp(now, user, from, &data),
            Ok(In::Tun(data)) => core.receive_tun(now, data),
            Ok(In::Epdg(data)) => core.receive_epdg(now, &data),
            Ok(In::Radius(sock, from, data)) => core.receive_radius(now, sock, from, &data),
            Ok(In::Peer(e)) => match e {
                crate::cluster::links::Event::Up(n) => core.peer_up(now, &n),
                crate::cluster::links::Event::Down(n) => core.peer_down(now, &n),
                crate::cluster::links::Event::Message(n, m) => core.receive_peer(now, &n, m),
                crate::cluster::links::Event::Media(n, d) => core.receive_peer_media(now, &n, &d),
            },
            Err(_) => {}
        }
        if Instant::now() >= next {
            core.poll(start.elapsed().as_millis() as u64);
            next = Instant::now() + tick;
        }
        // nothing to do about a failed send: UDP may lose packets anyway
        while let Some(d) = core.take_output() {
            let _ = socks[d.path.sock][d.path.natt as usize].send_to(&d.data, d.path.peer);
        }
        while let (Some(p), Some(g)) = (core.take_gtp(), &gtp) {
            let _ = match p {
                Out::Control(to, d) => g[0].send_to(&d, to),
                Out::User(to, d) => g[1].send_to(&d, to),
            };
        }
        while let Some((to, m)) = core.take_peer() {
            if let Some(l) = &links {
                l.send(to.as_deref(), &m);
            }
        }
        while let Some((to, d)) = core.take_peer_media() {
            if let Some(l) = &links {
                l.send_media(&to, &d);
            }
        }
        while let (Some((sock, to, d)), Some(r)) = (core.take_radius(), &radius) {
            let _ = r[(sock == Socket::Accounting) as usize].send_to(&d, to);
        }
        for (queue, tun) in [(&mut core.tun_out, &mut tun), (&mut core.epdg_out, &mut epdg)] {
            for p in queue.drain(..) {
                if let Some(t) = tun {
                    let _ = std::io::Write::write(t, &p);
                }
            }
        }
    }
}
