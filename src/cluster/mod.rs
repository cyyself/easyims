//! Several easyims servers as equal peers: each tells the others which phones are registered
//! with it and which SIMs exist, and passes them calls and texts for their phones.
//!
//! Links are TCP, one per pair of servers, with media beside them over UDP on the same port.
//! Both sides prove they know the shared secret before anything else is said, and everything
//! after that is encrypted (AES-256-GCM, with keys for each direction and connection).
//! Every time a link comes up, both sides send everything they know, so a server that was away
//! catches up.

pub mod links;

use crate::base::crypto::{ct_eq, random, Hash};
use crate::sim::store::Record;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use serde::{Deserialize, Serialize};

/// The [cluster] section of easyims.toml.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// This server's name: unique among them.
    pub name: String,
    /// Its SQN index, 1-31, different on each server.
    pub index: u8,
    /// TCP and UDP port for the other servers.
    pub listen: std::net::SocketAddr,
    /// Shared by all servers. At least 16 characters.
    pub secret: String,
    #[serde(default)]
    pub peers: Vec<Peer>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub name: String,
    /// Address and port, such as 192.0.2.7:7100.
    pub address: String,
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        let good = |n: &str| !n.is_empty() && n.len() <= 32 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !good(&self.name) || self.peers.iter().any(|p| !good(&p.name)) {
            return Err("cluster names are letters, digits and -, up to 32".into());
        }
        if !(1..=31).contains(&self.index) {
            return Err("cluster index must be 1 to 31, different on each server".into());
        }
        if self.secret.len() < 16 {
            return Err("cluster secret must be at least 16 characters".into());
        }
        if self.peers.iter().any(|p| p.name == self.name) {
            return Err("a cluster peer has this server's own name".into());
        }
        Ok(())
    }

    pub fn knows(&self, name: &str) -> bool {
        self.peers.iter().any(|p| p.name == name)
    }
}

/// A phone registered with the sender.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Reg {
    pub imsi: String,
    pub number: String,
    /// Seconds until it runs out.
    pub expires: u64,
}

/// A text handed to another server, which takes over delivering it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Text {
    pub id: u64,
    pub from: String,
    pub to: String,
    /// TP-DELIVER or TP-STATUS-REPORT, hex.
    pub tpdu: String,
    pub created: u64,
    pub expires: Option<u64>,
    pub report: Option<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum Msg {
    /// SIMs, and removed ones.
    Sims(Vec<Record>),
    /// Registrations at the sender: all of them (`full`), or what changed.
    Regs { full: bool, up: Vec<Reg>, down: Vec<String> },
    /// A SIP message of a call between a phone at the sender and one at the receiver, by IMSI.
    Sip { from: String, to: String, data: String },
    Text(Text),
    /// The text with this ID is ours now.
    TextTaken(u64),
}

/// SIMs in one message at most. A SIM is about 250 bytes, so this is well under MAX_FRAME.
const SIMS_PER_MSG: usize = 1000;

impl Msg {
    /// A message too big for one frame, in parts: SIMs, which merge part by part.
    pub fn split(&self) -> Option<Vec<Msg>> {
        match self {
            Msg::Sims(r) if r.len() > SIMS_PER_MSG => Some(r.chunks(SIMS_PER_MSG).map(|c| Msg::Sims(c.to_vec())).collect()),
            _ => None,
        }
    }
}

/// Key of a call in media packets: the first 8 bytes of SHA-256 of its Call-ID.
pub fn call_key(call_id: &str) -> [u8; 8] {
    crate::base::crypto::sha256(call_id.as_bytes())[..8].try_into().unwrap()
}

/// Media in a packet between servers: call, m= line, RTCP or not, and the RTP or RTCP.
pub fn media(call: [u8; 8], stream: u8, rtcp: bool, data: &[u8]) -> Vec<u8> {
    [&call[..], &[stream, rtcp as u8], data].concat()
}

pub fn parse_media(d: &[u8]) -> Option<([u8; 8], u8, bool, &[u8])> {
    (d.len() >= 10).then(|| (d[..8].try_into().unwrap(), d[8], d[9] == 1, &d[10..]))
}

#[derive(Serialize, Deserialize)]
struct Hello {
    v: u32,
    name: String,
    nonce: String,
}

enum State {
    /// Sent our hello; waiting for theirs.
    Hello,
    /// Sent our proof; waiting for theirs.
    Proof { expected: Vec<u8>, keys: Keys },
    Open,
    Failed,
}

#[derive(Clone)]
struct Keys {
    tx: [u8; 32],
    rx: [u8; 32],
    /// Media packets carry these to say which link they belong to.
    tx_id: [u8; 8],
    rx_id: [u8; 8],
}

/// One side of a link, without sockets: frames in, frames out.
pub struct Session {
    me: String,
    secret: Vec<u8>,
    dialer: bool,
    /// Who we expect, when we dialed.
    expect: Option<String>,
    nonce: [u8; 32],
    state: State,
    keys: Option<Keys>,
    pub peer: Option<String>,
    tx: u64,
    rx: u64,
    media_tx: u64,
    /// Highest media counter received, and the 64 before it.
    media_top: u64,
    media_seen: u64,
}

/// The largest frame.
pub const MAX_FRAME: usize = 1 << 20;

fn gcm(key: &[u8; 32], counter: u64, media: bool, aad: &[u8], data: &[u8], enc: bool) -> Option<Vec<u8>> {
    let c = aes_gcm::Aes256Gcm::new_from_slice(key).ok()?;
    let mut nonce = [0u8; 12];
    nonce[3] = media as u8;
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    let p = Payload { msg: data, aad };
    if enc { c.encrypt((&nonce).into(), p).ok() } else { c.decrypt((&nonce).into(), p).ok() }
}

impl Session {
    /// Starts a link. Returns the session and its first frame (our hello).
    pub fn new(me: &str, secret: &str, expect: Option<&str>) -> (Session, Vec<u8>) {
        let nonce = random::<32>();
        let s = Session {
            me: me.into(), secret: secret.as_bytes().to_vec(), dialer: expect.is_some(), expect: expect.map(String::from), nonce,
            state: State::Hello, keys: None, peer: None, tx: 0, rx: 0, media_tx: 0, media_top: 0, media_seen: 0,
        };
        let hello = serde_json::to_vec(&Hello { v: 1, name: me.into(), nonce: crate::base::util::hex(&nonce) }).unwrap();
        (s, hello)
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Open)
    }

    fn mac(&self, parts: &[&[u8]]) -> Vec<u8> {
        Hash::Sha256.hmac(&self.secret, parts)
    }

    /// A frame from the other side. Returns frames to send back and messages that arrived.
    /// An error means the link must close. `allowed` says which names may connect.
    pub fn receive(&mut self, frame: &[u8], allowed: &dyn Fn(&str) -> bool) -> Result<(Vec<Vec<u8>>, Option<Msg>), String> {
        match std::mem::replace(&mut self.state, State::Failed) {
            State::Hello => {
                let h: Hello = serde_json::from_slice(frame).map_err(|_| "not an easyims server")?;
                let theirs = crate::base::util::unhex(&h.nonce).filter(|n| n.len() == 32).ok_or("a bad hello")?;
                if h.v != 1 || !allowed(&h.name) || h.name == self.me {
                    return Err(format!("{:?} isn't one of our peers", h.name));
                }
                if self.expect.as_ref().is_some_and(|e| *e != h.name) {
                    return Err(format!("expected {:?}, but {:?} answered", self.expect.as_ref().unwrap(), h.name));
                }
                let (dn, dnonce, an, anonce) = if self.dialer {
                    (self.me.as_bytes(), &self.nonce[..], h.name.as_bytes(), &theirs[..])
                } else {
                    (h.name.as_bytes(), &theirs[..], self.me.as_bytes(), &self.nonce[..])
                };
                let t = [b"easyims-cluster-1 ", dn, b" ", dnonce, b" ", an, b" ", anonce].concat();
                let part = |label: &[u8]| self.mac(&[&t, label]);
                let key = |label: &[u8]| -> [u8; 32] { part(label).try_into().unwrap() };
                let id = |label: &[u8]| -> [u8; 8] { part(label)[..8].try_into().unwrap() };
                let (d, a) = (key(b"dialer key"), key(b"acceptor key"));
                let (di, ai) = (id(b"dialer media"), id(b"acceptor media"));
                let keys = if self.dialer { Keys { tx: d, rx: a, tx_id: di, rx_id: ai } } else { Keys { tx: a, rx: d, tx_id: ai, rx_id: di } };
                let (mine, expected) = if self.dialer { (part(b"dialer proof"), part(b"acceptor proof")) } else { (part(b"acceptor proof"), part(b"dialer proof")) };
                self.peer = Some(h.name);
                self.state = State::Proof { expected, keys };
                Ok((vec![mine], None))
            }
            State::Proof { expected, keys } => {
                if !ct_eq(frame, &expected) {
                    return Err("the other server doesn't know our secret".into());
                }
                self.keys = Some(keys);
                self.state = State::Open;
                Ok((vec![], None))
            }
            State::Open => {
                let k = self.keys.as_ref().unwrap();
                let plain = gcm(&k.rx, self.rx, false, b"", frame, false).ok_or("a frame that doesn't decrypt")?;
                self.rx += 1;
                let m = serde_json::from_slice(&plain).map_err(|e| format!("a bad message: {e}"))?;
                self.state = State::Open;
                Ok((vec![], Some(m)))
            }
            State::Failed => Err("closed".into()),
        }
    }

    /// Encrypts a message. None until the link is open.
    pub fn seal(&mut self, m: &Msg) -> Option<Vec<u8>> {
        let k = self.keys.as_ref().filter(|_| self.is_open())?;
        let f = gcm(&k.tx, self.tx, false, b"", &serde_json::to_vec(m).ok()?, true)?;
        self.tx += 1;
        Some(f)
    }

    /// A media datagram for the peer.
    pub fn seal_media(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let k = self.keys.as_ref().filter(|_| self.is_open())?;
        self.media_tx += 1;
        let head = [&k.tx_id[..], &self.media_tx.to_be_bytes()].concat();
        let ct = gcm(&k.tx, self.media_tx, true, &head, data, true)?;
        Some([head, ct].concat())
    }

    /// Whether a media datagram is for this link (by its first 8 bytes).
    pub fn owns_media(&self, d: &[u8]) -> bool {
        self.keys.as_ref().is_some_and(|k| d.len() >= 16 && d[..8] == k.rx_id)
    }

    /// Opens a media datagram. None if it's not authentic or a replay.
    pub fn open_media(&mut self, d: &[u8]) -> Option<Vec<u8>> {
        let k = self.keys.as_ref().filter(|_| self.is_open() && self.owns_media(d))?;
        let n = u64::from_be_bytes(d[8..16].try_into().unwrap());
        let fresh = n > self.media_top || (self.media_top - n < 64 && n != self.media_top && self.media_seen & (1 << (self.media_top - n - 1)) == 0);
        if n == 0 || !fresh {
            return None;
        }
        let plain = gcm(&k.rx, n, true, &d[..16], &d[16..], false)?;
        if n > self.media_top {
            let shift = n - self.media_top;
            self.media_seen = if shift >= 64 { 0 } else { (self.media_seen << 1 | 1) << (shift - 1) };
            if self.media_top == 0 {
                self.media_seen = 0;
            }
            self.media_top = n;
        } else {
            self.media_seen |= 1 << (self.media_top - n - 1);
        }
        Some(plain)
    }
}

/// TCP framing: a 4-byte length, then the frame.
pub fn frame(data: &[u8]) -> Vec<u8> {
    [&(data.len() as u32).to_be_bytes()[..], data].concat()
}

/// Takes one frame off the front of a stream. Err if the stream is broken.
pub fn unframe(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, ()> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let n = u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize;
    if n > MAX_FRAME {
        return Err(());
    }
    if buf.len() < 4 + n {
        return Ok(None);
    }
    let f = buf[4..4 + n].to_vec();
    buf.drain(..4 + n);
    Ok(Some(f))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(secret_b: &str) -> Result<(Session, Session), String> {
        let any = |_: &str| true;
        let (mut a, ha) = Session::new("east", "a long shared secret", Some("west"));
        let (mut b, hb) = Session::new("west", secret_b, None);
        let (pa, _) = a.receive(&hb, &any)?;
        let (pb, _) = b.receive(&ha, &any)?;
        b.receive(&pa[0], &any)?;
        a.receive(&pb[0], &any)?;
        Ok((a, b))
    }

    #[test]
    fn handshake_and_messages() {
        let (mut a, mut b) = link("a long shared secret").unwrap();
        assert!(a.is_open() && b.is_open());
        assert_eq!(b.peer.as_deref(), Some("east"));
        let m = Msg::TextTaken(7);
        let f = a.seal(&m).unwrap();
        let any = |_: &str| true;
        assert_eq!(b.receive(&f, &any).unwrap().1, Some(m.clone()));
        // a replayed frame no longer decrypts: the counter moved on
        assert!(b.receive(&f, &any).is_err());
        // media, and its replay
        let (mut a, mut b) = link("a long shared secret").unwrap();
        let p = a.seal_media(b"rtp").unwrap();
        let q = a.seal_media(b"rtp2").unwrap();
        assert!(b.owns_media(&p) && !a.owns_media(&p));
        assert_eq!(b.open_media(&q).unwrap(), b"rtp2");
        assert_eq!(b.open_media(&p).unwrap(), b"rtp", "late but within the window");
        assert!(b.open_media(&p).is_none());
        let mut bad = q.clone();
        bad[20] ^= 1;
        assert!(b.open_media(&bad).is_none());
    }

    #[test]
    fn strangers_are_refused() {
        assert!(link("another secret entirely").is_err());
        let (mut b, _) = Session::new("west", "a long shared secret", None);
        let (_, ha) = Session::new("mallory", "a long shared secret", Some("west"));
        assert!(b.receive(&ha, &|n| n == "east").is_err(), "not a configured peer");
        let (mut a, _) = Session::new("east", "a long shared secret", Some("west"));
        let (_, hb) = Session::new("north", "a long shared secret", None);
        assert!(a.receive(&hb, &|_| true).is_err(), "not the server we dialed");
        let mut seed = 5u32;
        for _ in 0..2000 {
            let n = (seed >> 24) as usize % 100;
            let d: Vec<u8> = (0..n).map(|_| { seed = seed.wrapping_mul(1103515245).wrapping_add(12345); (seed >> 16) as u8 }).collect();
            let (mut s, _) = Session::new("x", "a long shared secret", None);
            let _ = s.receive(&d, &|_| true);
            let _ = parse_media(&d);
            let mut buf = d.clone();
            let _ = unframe(&mut buf);
        }
    }

    #[test]
    fn many_sims_fit() {
        let rec = |i: usize| Record {
            imsi: format!("{:015}", 1_010_000_000_000u64 + i as u64), number: format!("+1555{i:010}"), iccid: format!("{:020}", i),
            ki: "0".repeat(32), opc: "0".repeat(32), updated: u64::MAX, removed: false, services: Default::default(),
        };
        let all: Vec<Record> = (0..2500).map(rec).collect();
        let parts = Msg::Sims(all.clone()).split().unwrap();
        assert_eq!(parts.len(), 3);
        let (mut a, _) = link("a long shared secret").unwrap();
        let mut back = vec![];
        for p in &parts {
            assert!(a.seal(p).unwrap().len() <= MAX_FRAME);
            if let Msg::Sims(r) = p {
                back.extend(r.iter().cloned());
            }
        }
        assert_eq!(back, all);
        assert!(Msg::Sims(all[..10].to_vec()).split().is_none());
    }

    #[test]
    fn framing() {
        let mut b = [frame(b"one"), frame(b"two")].concat();
        b.truncate(b.len() - 1);
        assert_eq!(unframe(&mut b), Ok(Some(b"one".to_vec())));
        assert_eq!(unframe(&mut b), Ok(None));
        assert_eq!(unframe(&mut vec![0xff, 0xff, 0xff, 0xff]), Err(()));
    }
}
