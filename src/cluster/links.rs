//! Sockets for the links between easyims servers: TCP for messages, UDP beside it for media.
//! Each pair has one link; the server whose name sorts first dials, and dials again whenever
//! the link drops.

use crate::cluster::{frame, unframe, Msg, Session, Settings};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Connections still proving themselves, at most; and how long they have, in all.
const MAX_PENDING: usize = 16;
const HANDSHAKE: Duration = Duration::from_secs(10);
/// Hellos and proofs are small.
const MAX_HANDSHAKE_FRAME: usize = 1024;

/// Counts a connection as pending until dropped or done.
struct Pending(Option<Arc<AtomicUsize>>);

impl Pending {
    fn done(&mut self) {
        if let Some(n) = self.0.take() {
            n.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.done();
    }
}

/// What the links tell the server.
pub enum Event {
    Up(String),
    Down(String),
    Message(String, Msg),
    Media(String, Vec<u8>),
}

struct Link {
    id: u64,
    stream: TcpStream,
    session: Arc<Mutex<Session>>,
    media: Option<SocketAddr>,
}

#[derive(Clone)]
pub struct Links {
    cfg: Arc<Settings>,
    open: Arc<Mutex<HashMap<String, Link>>>,
    udp: Arc<UdpSocket>,
}

/// Reads a frame. Before the link is open, a small one, by `deadline`.
fn read_frame(s: &mut TcpStream, buf: &mut Vec<u8>, deadline: Option<Instant>) -> Result<Vec<u8>, String> {
    loop {
        if deadline.is_some() && buf.len() >= 4 && u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize > MAX_HANDSHAKE_FRAME {
            return Err("a frame too big".into());
        }
        if let Some(f) = unframe(buf).map_err(|_| "a frame too big")? {
            return Ok(f);
        }
        if let Some(d) = deadline {
            let left = d.saturating_duration_since(Instant::now());
            if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
                return Err("too slow to say hello".into());
            }
        }
        let mut chunk = [0u8; 16384];
        let n = s.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("closed".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

impl Links {
    /// Listens, dials, and reports to `tx`.
    pub fn start(cfg: Settings, tx: SyncSender<Event>) -> Result<Links, String> {
        let listener = TcpListener::bind(cfg.listen).map_err(|e| format!("can't listen for other servers on TCP {}: {e}", cfg.listen))?;
        let udp = UdpSocket::bind(cfg.listen).map_err(|e| format!("can't listen for other servers on UDP {}: {e}", cfg.listen))?;
        let links = Links { cfg: Arc::new(cfg), open: Default::default(), udp: Arc::new(udp) };
        let (l, t) = (links.clone(), tx.clone());
        std::thread::spawn(move || {
            let pending = Arc::new(AtomicUsize::new(0));
            for s in listener.incoming().flatten() {
                if pending.fetch_add(1, Ordering::Relaxed) >= MAX_PENDING {
                    pending.fetch_sub(1, Ordering::Relaxed);
                    continue; // dropped: too many strangers at once
                }
                let (l, t, p) = (l.clone(), t.clone(), Pending(Some(pending.clone())));
                std::thread::spawn(move || l.run(s, None, &t, p));
            }
        });
        for p in links.cfg.peers.iter().filter(|p| links.cfg.name < p.name) {
            let (l, t, p) = (links.clone(), tx.clone(), p.clone());
            std::thread::spawn(move || loop {
                if !l.open.lock().unwrap().contains_key(&p.name) {
                    let addr = p.address.to_socket_addrs().ok().and_then(|mut a| a.next());
                    if let Some(s) = addr.and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(5)).ok()) {
                        l.run(s, Some(&p.name), &t, Pending(None));
                    }
                }
                std::thread::sleep(Duration::from_secs(3));
            });
        }
        let (l, t) = (links.clone(), tx);
        std::thread::spawn(move || l.media_in(&t));
        println!("Cluster: {} on {}, with {}.", links.cfg.name, links.cfg.listen, links.cfg.peers.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", "));
        Ok(links)
    }

    /// One link, from hello to its end.
    fn run(&self, mut s: TcpStream, expect: Option<&str>, tx: &SyncSender<Event>, mut pending: Pending) {
        let deadline = Instant::now() + HANDSHAKE;
        let _ = s.set_nodelay(true);
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
        let (session, hello) = Session::new(&self.cfg.name, &self.cfg.secret, expect);
        let session = Arc::new(Mutex::new(session));
        if s.write_all(&frame(&hello)).is_err() {
            return;
        }
        let cfg = self.cfg.clone();
        let allowed = move |n: &str| cfg.knows(n);
        let mut buf = vec![];
        let mut name: Option<(String, u64)> = None;
        let why = loop {
            let f = match read_frame(&mut s, &mut buf, name.is_none().then_some(deadline)) {
                Ok(f) => f,
                Err(e) => break e,
            };
            let r = session.lock().unwrap().receive(&f, &allowed);
            let (replies, msg) = match r {
                Ok(x) => x,
                Err(e) => break e,
            };
            if replies.iter().any(|r| s.write_all(&frame(r)).is_err()) {
                break "can't write".into();
            }
            if name.is_none() && session.lock().unwrap().is_open() {
                let n = session.lock().unwrap().peer.clone().unwrap_or_default();
                let id = u64::from_be_bytes(crate::base::crypto::random());
                let media = self.cfg.peers.iter().find(|p| p.name == n).and_then(|p| p.address.to_socket_addrs().ok()?.next());
                let Ok(w) = s.try_clone() else { break "can't share the connection".into() };
                // a newer link replaces an older one
                if let Some(old) = self.open.lock().unwrap().insert(n.clone(), Link { id, stream: w, session: session.clone(), media }) {
                    let _ = old.stream.shutdown(std::net::Shutdown::Both);
                }
                let _ = s.set_read_timeout(Some(Duration::from_secs(180)));
                pending.done();
                crate::log!("cluster: linked with {n}");
                let _ = tx.send(Event::Up(n.clone()));
                name = Some((n, id));
            }
            if let (Some(m), Some((n, _))) = (msg, &name) {
                let _ = tx.send(Event::Message(n.clone(), m));
            }
        };
        let _ = s.shutdown(std::net::Shutdown::Both);
        match name {
            Some((n, id)) => {
                let mut open = self.open.lock().unwrap();
                if open.get(&n).is_some_and(|l| l.id == id) {
                    open.remove(&n);
                    drop(open);
                    crate::log!("cluster: lost {n}: {why}");
                    let _ = tx.send(Event::Down(n));
                }
            }
            None => crate::log!("cluster: refused a link: {why}"),
        }
    }

    fn media_in(&self, tx: &SyncSender<Event>) {
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok((n, _)) = self.udp.recv_from(&mut buf) else { continue };
            let d = &buf[..n];
            let open = self.open.lock().unwrap();
            for (name, l) in open.iter() {
                let mut s = l.session.lock().unwrap();
                if s.owns_media(d) {
                    if let Some(p) = s.open_media(d) {
                        // under load, media is what's dropped
                        let _ = tx.try_send(Event::Media(name.clone(), p));
                    }
                    break;
                }
            }
        }
    }

    /// Sends a message to one server, or all.
    pub fn send(&self, to: Option<&str>, m: &Msg) {
        if let Some(parts) = m.split() {
            return parts.iter().for_each(|p| self.send(to, p));
        }
        let open = self.open.lock().unwrap();
        for (name, l) in open.iter().filter(|(n, _)| to.is_none_or(|t| t == *n)) {
            let f = l.session.lock().unwrap().seal(m);
            let ok = f.is_some_and(|f| (&l.stream).write_all(&frame(&f)).is_ok());
            if !ok {
                crate::log!("cluster: can't write to {name}");
                let _ = l.stream.shutdown(std::net::Shutdown::Both);
            }
        }
    }

    pub fn send_media(&self, to: &str, data: &[u8]) {
        let open = self.open.lock().unwrap();
        if let Some(l) = open.get(to) {
            if let (Some(p), Some(addr)) = (l.session.lock().unwrap().seal_media(data), l.media) {
                let _ = self.udp.send_to(&p, addr);
            }
        }
    }
}
