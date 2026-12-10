//! A small Diameter client (RFC 6733), for Open5GS. Each peer has a thread that keeps a
//! connection up, answers the peer's requests, and matches answers to ours.

use crate::log;
use crate::base::util::Reader;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

pub const SWX: u32 = 16777265;
pub const S6B: u32 = 16777272;
pub const RX: u32 = 16777236;
pub const VENDOR_3GPP: u32 = 10415;

pub const SESSION_ID: u32 = 263;
pub const ORIGIN_HOST: u32 = 264;
pub const ORIGIN_REALM: u32 = 296;
pub const DESTINATION_REALM: u32 = 283;
pub const RESULT_CODE: u32 = 268;
pub const EXPERIMENTAL_RESULT: u32 = 297;
pub const EXPERIMENTAL_RESULT_CODE: u32 = 298;
pub const AUTH_APPLICATION_ID: u32 = 258;
pub const AUTH_SESSION_STATE: u32 = 277;
pub const AUTH_REQUEST_TYPE: u32 = 274;
pub const VENDOR_SPECIFIC_APPLICATION_ID: u32 = 260;
pub const VENDOR_ID: u32 = 266;
pub const USER_NAME: u32 = 1;

const CAPABILITIES: u32 = 257;
const WATCHDOG: u32 = 280;
const DISCONNECT: u32 = 282;
pub const SUCCESS: u32 = 2001;
const UNSUPPORTED: u32 = 3001;
const UNKNOWN_SESSION: u32 = 5002;

/// One attribute. Vendor 0 is none.
pub fn avp(code: u32, vendor: u32, data: &[u8]) -> Vec<u8> {
    let head = if vendor != 0 { 12 } else { 8 };
    let mut v = code.to_be_bytes().to_vec();
    v.push(if vendor != 0 { 0xc0 } else { 0x40 });
    v.extend(&((head + data.len()) as u32).to_be_bytes()[1..]);
    if vendor != 0 {
        v.extend(vendor.to_be_bytes());
    }
    v.extend(data);
    v.resize(v.len().next_multiple_of(4), 0);
    v
}

pub fn avp32(code: u32, vendor: u32, n: u32) -> Vec<u8> {
    avp(code, vendor, &n.to_be_bytes())
}

/// The first attribute with this code.
pub fn find(avps: &[u8], code: u32) -> Option<&[u8]> {
    let mut r = Reader(avps);
    while !r.is_empty() {
        let (c, x) = (r.u32()?, r.u32()?);
        let (vendor, len) = (x >> 31 == 1, (x & 0xff_ffff) as usize);
        let mut left = len.checked_sub(8)?;
        if vendor {
            r.u32()?;
            left = left.checked_sub(4)?;
        }
        let data = r.take(left)?;
        let _ = r.take(left.next_multiple_of(4) - left);
        if c == code {
            return Some(data);
        }
    }
    None
}

pub fn find32(avps: &[u8], code: u32) -> Option<u32> {
    Some(u32::from_be_bytes(find(avps, code)?.try_into().ok()?))
}

/// Result-Code, or the 3GPP kind.
pub fn result(avps: &[u8]) -> u32 {
    find32(avps, RESULT_CODE)
        .or_else(|| find32(find(avps, EXPERIMENTAL_RESULT)?, EXPERIMENTAL_RESULT_CODE)).unwrap_or(0)
}

#[derive(Clone, Debug)]
pub struct Message {
    pub request: bool,
    pub code: u32,
    pub app: u32,
    pub hop: u32,
    pub end: u32,
    pub avps: Vec<u8>,
}

impl Message {
    pub fn build(&self) -> Vec<u8> {
        let mut v = vec![1];
        v.extend(&((20 + self.avps.len()) as u32).to_be_bytes()[1..]);
        // connection management isn't proxiable
        let proxiable = if self.app == 0 { 0 } else { 0x40 };
        v.push(if self.request { 0x80 } else { 0 } | proxiable);
        v.extend(&self.code.to_be_bytes()[1..]);
        for n in [self.app, self.hop, self.end] {
            v.extend(n.to_be_bytes());
        }
        v.extend(&self.avps);
        v
    }
    pub fn read(s: &mut impl Read) -> std::io::Result<Message> {
        let bad = || std::io::Error::from(std::io::ErrorKind::InvalidData);
        let mut h = [0; 20];
        s.read_exact(&mut h)?;
        let n = |i: usize| u32::from_be_bytes(h[i..i + 4].try_into().unwrap());
        let len = (n(0) & 0xff_ffff) as usize;
        if h[0] != 1 || !(20..=65536).contains(&len) {
            return Err(bad());
        }
        let mut avps = vec![0; len - 20];
        s.read_exact(&mut avps)?;
        Ok(Message { request: h[4] & 0x80 != 0, code: n(4) & 0xff_ffff, app: n(8), hop: n(12), end: n(16), avps })
    }
}

/// Our own name.
#[derive(Clone)]
pub struct Identity {
    pub host: String,
    pub realm: String,
}

impl Identity {
    fn origin(&self) -> Vec<u8> {
        [avp(ORIGIN_HOST, 0, self.host.as_bytes()), avp(ORIGIN_REALM, 0, self.realm.as_bytes())].concat()
    }
}

struct Shared {
    stream: Option<TcpStream>,
    waiting: HashMap<u32, mpsc::Sender<Message>>,
    /// Sessions that the peer may end, and those it wants to.
    open: HashSet<String>,
    aborted: Vec<String>,
}

#[derive(Clone)]
pub struct Peer {
    name: &'static str,
    id: Identity,
    shared: Arc<Mutex<Shared>>,
    next: Arc<AtomicU32>,
}

impl Peer {
    pub fn start(name: &'static str, addr: SocketAddr, id: Identity, apps: &'static [u32]) -> Peer {
        let p = Peer {
            name,
            id,
            shared: Arc::new(Mutex::new(Shared { stream: None, waiting: HashMap::new(), open: HashSet::new(), aborted: vec![] })),
            next: Arc::new(AtomicU32::new(u32::from_be_bytes(crate::base::crypto::random()))),
        };
        let me = p.clone();
        std::thread::spawn(move || {
            let mut complained = false;
            loop {
                match me.connection(addr, apps, &mut complained) {
                    Ok(()) => {}
                    Err(e) if !complained => {
                        log!("diameter: {name} at {addr}: {e}. Is easyims in its freeDiameter configuration? Retrying.");
                        complained = true;
                    }
                    Err(_) => {}
                }
                let mut s = me.shared.lock().unwrap();
                s.stream = None;
                s.waiting.clear();
                drop(s);
                std::thread::sleep(Duration::from_secs(5));
            }
        });
        p
    }

    fn connection(&self, addr: SocketAddr, apps: &[u32], complained: &mut bool) -> std::io::Result<()> {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
        s.set_nodelay(true)?;
        s.set_write_timeout(Some(Duration::from_secs(3)))?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut avps = self.id.origin();
        let ip = match s.local_addr()?.ip() {
            IpAddr::V4(a) => [&[0, 1], &a.octets()[..]].concat(),
            IpAddr::V6(a) => [&[0, 2], &a.octets()[..]].concat(),
        };
        avps.extend(avp(257, 0, &ip));
        avps.extend(avp32(VENDOR_ID, 0, 0));
        let mut product = avp(269, 0, b"easyims");
        product[4] = 0; // must not be mandatory
        avps.extend(product);
        avps.extend(avp32(265, 0, VENDOR_3GPP));
        avps.extend(avp32(299, 0, 0)); // no TLS
        for app in apps {
            avps.extend(vendor_app(*app));
        }
        let id = self.id();
        s.write_all(&Message { request: true, code: CAPABILITIES, app: 0, hop: id, end: id, avps }.build())?;
        let a = Message::read(&mut s)?;
        if a.code != CAPABILITIES || result(&a.avps) != SUCCESS {
            return Err(std::io::Error::other(format!("refused us (result {})", result(&a.avps))));
        }
        log!("diameter: connected to {}", self.name);
        *complained = false;
        // the peer sends a watchdog at least this often
        s.set_read_timeout(Some(Duration::from_secs(120)))?;
        self.shared.lock().unwrap().stream = Some(s.try_clone()?);
        loop {
            let m = Message::read(&mut s)?;
            if !m.request {
                if let Some(w) = self.shared.lock().unwrap().waiting.remove(&m.hop) {
                    let _ = w.send(m);
                }
                continue;
            }
            let bye = m.code == DISCONNECT;
            self.write(&self.answer(m))?;
            if bye {
                return Ok(());
            }
        }
    }

    /// Our answer to a peer's request.
    fn answer(&self, m: Message) -> Message {
        let code = match (m.app, m.code) {
            (0, WATCHDOG | DISCONNECT) => SUCCESS,
            // S6b: the SMF asks whether a phone may use Wi-Fi. We've just checked its SIM.
            (S6B, 265 | 275) => SUCCESS,
            // Rx: the PCRF tells us that something changed
            (RX, 258) => SUCCESS,
            // or that it wants to end a session
            (RX, 274) => {
                let session = find(&m.avps, SESSION_ID).map(String::from_utf8_lossy).unwrap_or_default();
                let mut s = self.shared.lock().unwrap();
                match s.open.take(&*session) {
                    Some(x) => {
                        s.aborted.push(x);
                        SUCCESS
                    }
                    None => UNKNOWN_SESSION,
                }
            }
            _ => UNSUPPORTED,
        };
        let mut avps = vec![];
        if let Some(s) = find(&m.avps, SESSION_ID) {
            avps.extend(avp(SESSION_ID, 0, s)); // always first
        }
        avps.extend(avp32(RESULT_CODE, 0, code));
        avps.extend(self.id.origin());
        if (m.app, m.code) == (S6B, 265) {
            avps.extend(avp32(AUTH_APPLICATION_ID, 0, S6B));
            avps.extend(avp32(AUTH_REQUEST_TYPE, 0, 2));
        }
        Message { request: false, avps, ..m }
    }

    fn id(&self) -> u32 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    fn write(&self, m: &Message) -> std::io::Result<()> {
        match &mut self.shared.lock().unwrap().stream {
            Some(s) => s.write_all(&m.build()),
            None => Err(std::io::ErrorKind::NotConnected.into()),
        }
    }

    pub fn new_session(&self) -> String {
        format!("{};{};{}", self.id.host, u32::from_be_bytes(crate::base::crypto::random()), self.id())
    }

    /// A session that the peer may end.
    pub fn open_session(&self) -> String {
        let s = self.new_session();
        self.shared.lock().unwrap().open.insert(s.clone());
        s
    }

    pub fn close_session(&self, s: &str) {
        self.shared.lock().unwrap().open.remove(s);
    }

    pub fn take_aborted(&self) -> Vec<String> {
        std::mem::take(&mut self.shared.lock().unwrap().aborted)
    }

    /// Sends a request. Adds the attributes every request has.
    pub fn send(&self, app: u32, code: u32, session: &str, more: &[u8]) -> Option<mpsc::Receiver<Message>> {
        let mut avps = avp(SESSION_ID, 0, session.as_bytes());
        avps.extend(if app == RX { avp32(AUTH_APPLICATION_ID, 0, RX) } else { vendor_app(app) });
        avps.extend(self.id.origin());
        avps.extend(avp(DESTINATION_REALM, 0, self.id.realm.as_bytes()));
        avps.extend(more);
        let hop = self.id();
        let (tx, rx) = mpsc::channel();
        let mut s = self.shared.lock().unwrap();
        // never answered, or the caller stopped caring
        if s.waiting.len() > 1000 {
            s.waiting.clear();
        }
        s.waiting.insert(hop, tx);
        drop(s);
        let m = Message { request: true, code, app, hop, end: hop, avps };
        if self.write(&m).is_err() {
            self.shared.lock().unwrap().waiting.remove(&hop);
            return None;
        }
        Some(rx)
    }

    /// Sends a request and waits for its answer, not for long: everything else on the server
    /// waits too.
    pub fn request(&self, app: u32, code: u32, more: &[u8]) -> Option<Message> {
        let session = self.new_session();
        self.send(app, code, &session, more)?.recv_timeout(Duration::from_secs(1)).ok()
    }
}

fn vendor_app(app: u32) -> Vec<u8> {
    avp(VENDOR_SPECIFIC_APPLICATION_ID, 0, &[avp32(VENDOR_ID, 0, VENDOR_3GPP), avp32(AUTH_APPLICATION_ID, 0, app)].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes() {
        let a = [avp(1, 0, b"abc"), avp(2, 10415, b"defg"), avp32(3, 0, 7)].concat();
        assert_eq!(a.len(), 12 + 16 + 12);
        assert_eq!((find(&a, 1), find(&a, 2), find32(&a, 3), find(&a, 4)), (Some(&b"abc"[..]), Some(&b"defg"[..]), Some(7), None));
        for i in 0..50_000usize {
            let r = crate::base::crypto::random_vec(i % 50);
            find(&r, 1);
            let _ = Message::read(&mut &r[..]);
        }
    }
}
