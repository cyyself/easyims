//! A pretend Open5GS: an SMF and UPF that only exist in memory, and Diameter servers on loopback.

use crate::ue::ike::rnd;
use crate::ue::sim::Sim;
use easyims::server::core::Core;
use easyims::open5gs::Out;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

pub const SMF: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
pub const UPF: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 7);

fn ie(t: u8, inst: u8, v: &[u8]) -> Vec<u8> {
    let mut o = vec![t];
    o.extend((v.len() as u16).to_be_bytes());
    o.push(inst);
    o.extend(v);
    o
}

/// (type, instance) -> value
pub fn ies(mut b: &[u8]) -> HashMap<(u8, u8), Vec<u8>> {
    let mut m = HashMap::new();
    while !b.is_empty() {
        let n = u16::from_be_bytes([b[1], b[2]]) as usize;
        m.insert((b[0], b[3]), b[4..4 + n].to_vec());
        b = &b[4 + n..];
    }
    m
}

fn msg(t: u8, teid: u32, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut m = vec![0x48, t];
    m.extend((body.len() as u16 + 8).to_be_bytes());
    m.extend(teid.to_be_bytes());
    m.extend(&seq.to_be_bytes()[1..]);
    m.push(0);
    m.extend(body);
    m
}

pub struct Sess {
    /// The ePDG's TEIDs.
    pub c: u32,
    pub u: u32,
    pub prefix: [u8; 8],
    pub on_lte: bool,
    /// The UPF's TEIDs of other bearers.
    pub dedicated: Vec<u32>,
}

#[derive(Default)]
pub struct Epc {
    pub sessions: HashMap<String, Sess>,
    /// Every control message from the ePDG.
    pub log: Vec<Vec<u8>>,
    /// Packets for phones on LTE, by prefix.
    pub lte: HashMap<Vec<u8>, Vec<Vec<u8>>>,
    /// The TEIDs that packets to the UPF had.
    pub uplink: Vec<u32>,
    /// Answer Create Session with this cause.
    pub refuse: Option<u8>,
    /// Don't answer.
    pub dead: bool,
    next: u16,
    seq: u32,
}

impl Epc {
    pub fn run(&mut self, core: &mut Core, now: u64) {
        loop {
            let mut idle = true;
            while let Some(o) = core.take_gtp() {
                idle = false;
                match o {
                    Out::Control(to, m) => {
                        assert_eq!(to, SocketAddr::from((SMF, 2123)));
                        self.log.push(m.clone());
                        if !self.dead {
                            self.control(core, now, &m);
                        }
                    }
                    Out::User(to, m) => {
                        assert_eq!(to, SocketAddr::from((UPF, 2152)));
                        assert_eq!(m[..2], [0x30, 255]);
                        assert_eq!(u16::from_be_bytes([m[2], m[3]]) as usize, m.len() - 8);
                        let teid = u32::from_be_bytes(m[4..8].try_into().unwrap());
                        let s = self.sessions.values().find(|s| s.c ^ 0xffff == teid || s.dedicated.contains(&teid)).expect("uplink TEID");
                        self.uplink.push(teid);
                        assert_eq!(m[16..24], s.prefix, "source address");
                        core.receive_tun(now, m[8..].to_vec());
                    }
                }
            }
            while let Some(p) = core.tun_out.pop_front() {
                idle = false;
                let Some(s) = self.sessions.values().find(|s| s.prefix == p[24..32]) else { continue };
                if s.on_lte {
                    self.lte.entry(s.prefix.to_vec()).or_default().push(p);
                } else {
                    let m = [&[0x30, 255][..], &(p.len() as u16).to_be_bytes(), &s.u.to_be_bytes(), &p].concat();
                    core.receive_gtp(now, true, (UPF, 2152).into(), &m);
                }
            }
            if idle {
                break;
            }
        }
    }

    fn control(&mut self, core: &mut Core, now: u64, m: &[u8]) {
        let teid = u32::from_be_bytes(m[4..8].try_into().unwrap());
        let seq = u32::from_be_bytes([0, m[8], m[9], m[10]]);
        let mut reply = |t, teid, body: &[u8]| core.receive_gtp(now, false, (SMF, 2123).into(), &msg(t, teid, seq, body));
        match m[1] {
            32 => {
                let i = ies(&m[12..]);
                assert_eq!(teid, 0);
                assert_eq!(i[&(82, 0)], [3], "RAT type WLAN");
                assert_eq!(i[&(83, 0)], [0x00, 0xf1, 0x10], "PLMN 001/01");
                assert_eq!(i[&(71, 0)], b"\x03ims");
                assert_eq!(i[&(77, 0)][0] & 0x20, 0x20, "handover indication");
                assert_eq!(i[&(99, 0)], [2]);
                let f = &i[&(87, 0)];
                assert_eq!((f[0], &f[5..]), (0x80 | 30, &[127, 0, 0, 30][..]));
                let c = u32::from_be_bytes(f[1..5].try_into().unwrap());
                if let Some(cause) = self.refuse {
                    return reply(33, c, &ie(2, 0, &[cause, 0]));
                }
                let b = ies(&i[&(93, 0)]);
                assert_eq!((&b[&(73, 0)][..], b[&(80, 0)].len()), (&[5][..], 22));
                let f = &b[&(87, 5)];
                assert_eq!(f[0], 0x80 | 31);
                let u = u32::from_be_bytes(f[1..5].try_into().unwrap());
                let imsi: String = i[&(1, 0)].iter().flat_map(|b| [b & 15, b >> 4]).filter(|d| *d < 10).map(|d| (b'0' + d) as char).collect();
                // the same address as on LTE, if it was there
                let prefix = self.sessions.get(&imsi).map(|s| s.prefix).unwrap_or_else(|| {
                    self.next += 1;
                    [0x20, 1, 0x0d, 0xb8, 0, 0, (self.next >> 8) as u8, self.next as u8]
                });
                self.sessions.insert(imsi, Sess { c, u, prefix, on_lte: false, dedicated: vec![] });
                let up = c ^ 0xffff;
                let bearer = [ie(73, 0, &[5]), ie(2, 0, &[16, 0]), ie(87, 5, &[&[0x80 | 33], &up.to_be_bytes()[..], &UPF.octets()].concat())].concat();
                reply(33, c, &[
                    ie(2, 0, &[16, 0]),
                    ie(87, 1, &[&[0x80 | 32], &(c ^ 0xff).to_be_bytes()[..], &SMF.octets()].concat()),
                    ie(79, 0, &[&[2, 64], &prefix[..], &[0; 8]].concat()),
                    ie(93, 0, &bearer),
                ].concat());
            }
            36 => {
                let imsi = self.sessions.iter().find(|s| s.1.c ^ 0xff == teid).expect("Delete Session TEID").0.clone();
                let s = self.sessions.remove(&imsi).unwrap();
                reply(37, s.c, &ie(2, 0, &[16, 0]));
            }
            _ => {}
        }
    }

    /// Sends the ePDG a request about a session. Returns the information elements of its answer.
    pub fn ask(&mut self, core: &mut Core, now: u64, imsi: &str, t: u8, body: &[u8]) -> HashMap<(u8, u8), Vec<u8>> {
        self.seq += 1;
        let m = msg(t, self.sessions[imsi].c, self.seq, body);
        core.receive_gtp(now, false, (SMF, 2123).into(), &m);
        // asked again, it must answer the same
        core.receive_gtp(now, false, (SMF, 2123).into(), &m);
        let mut answers = vec![];
        while let Some(o) = core.take_gtp() {
            if let Out::Control(_, m) = o {
                answers.push(m);
            }
        }
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0], answers[1]);
        let a = &answers[0];
        assert_eq!((a[1], u32::from_be_bytes([0, a[8], a[9], a[10]])), (t + 1, self.seq));
        assert_eq!(u32::from_be_bytes(a[4..8].try_into().unwrap()), self.sessions[imsi].c ^ 0xff);
        ies(&a[12..])
    }

    /// The phone has set up the same session on LTE: the one on Wi-Fi ends.
    pub fn move_to_lte(&mut self, core: &mut Core, now: u64, imsi: &str) {
        let a = self.ask(core, now, imsi, 99, &ie(73, 0, &[5]));
        assert_eq!((&a[&(2, 0)][..], &a[&(73, 0)][..]), (&[16, 0][..], &[5][..]));
        self.sessions.get_mut(imsi).unwrap().on_lte = true;
    }

    pub fn bearer_ie(teid: u32) -> Vec<u8> {
        ie(93, 0, &[ie(73, 0, &[0]), ie(87, 5, &[&[0x80 | 33], &teid.to_be_bytes()[..], &UPF.octets()].concat()), ie(80, 0, &[&[0x3c, 1], &[0; 20][..]].concat())].concat())
    }

    /// The same, for this bearer, with a Traffic Flow Template.
    pub fn bearer_tft(ebi: u8, teid: u32, tft: &[u8]) -> Vec<u8> {
        ie(93, 0, &[ie(73, 0, &[ebi]), ie(84, 0, tft), ie(87, 5, &[&[0x80 | 33], &teid.to_be_bytes()[..], &UPF.octets()].concat())].concat())
    }

    pub fn raw_ie(t: u8, inst: u8, v: &[u8]) -> Vec<u8> {
        ie(t, inst, v)
    }
}

// ---- Diameter ----

pub fn avp(code: u32, vendor: bool, d: &[u8]) -> Vec<u8> {
    let mut v = code.to_be_bytes().to_vec();
    let len = d.len() as u32 + if vendor { 12 } else { 8 };
    v.extend((len | if vendor { 0xc0 } else { 0x40 } << 24).to_be_bytes());
    if vendor {
        v.extend(10415u32.to_be_bytes());
    }
    v.extend(d);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

/// All attributes: (code, vendor, data).
pub fn avps(mut b: &[u8]) -> Vec<(u32, u32, Vec<u8>)> {
    let mut out = vec![];
    while !b.is_empty() {
        let w = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().unwrap());
        let len = (w(4) & 0xffffff) as usize;
        let (vendor, at) = if b[4] & 0x80 != 0 { (w(8), 12) } else { (0, 8) };
        out.push((w(0), vendor, b[at..len].to_vec()));
        b = &b[len.next_multiple_of(4).min(b.len())..];
    }
    out
}

pub fn get(b: &[u8], code: u32) -> Option<Vec<u8>> {
    avps(b).into_iter().find(|a| a.0 == code).map(|a| a.2)
}

pub struct Dia {
    pub request: bool,
    pub code: u32,
    pub app: u32,
    ids: [u8; 8],
    pub body: Vec<u8>,
}

pub fn read(s: &mut TcpStream) -> Option<Dia> {
    let mut h = [0; 20];
    s.read_exact(&mut h).ok()?;
    let w = |i: usize| u32::from_be_bytes(h[i..i + 4].try_into().unwrap());
    let mut body = vec![0; (w(0) & 0xffffff) as usize - 20];
    s.read_exact(&mut body).ok()?;
    Some(Dia { request: h[4] & 0x80 != 0, code: w(4) & 0xffffff, app: w(8), ids: h[12..20].try_into().unwrap(), body })
}

pub fn write(s: &mut TcpStream, d: &Dia, request: bool, body: &[u8]) {
    let mut m = (0x01000000 | (20 + body.len() as u32)).to_be_bytes().to_vec();
    m.extend((d.code | if request { 0xc0 } else { 0x40 } << 24).to_be_bytes());
    m.extend(d.app.to_be_bytes());
    m.extend(d.ids);
    m.extend(body);
    s.write_all(&m).unwrap();
}

pub fn origin() -> Vec<u8> {
    [avp(264, false, b"fake.localdomain"), avp(296, false, b"localdomain")].concat()
}

pub fn ok() -> Vec<u8> {
    [avp(268, false, &2001u32.to_be_bytes()), origin()].concat()
}

pub type Log = Arc<Mutex<Vec<(u32, Vec<u8>)>>>;

/// Starts a Diameter server. `f` answers requests: (code, attributes) -> attributes.
/// It begins by asking what `ask` says, and logs the answer too.
pub fn serve(ask: Option<(u32, u32, Vec<u8>)>, f: impl FnMut(u32, &[u8]) -> Vec<u8> + Send + 'static) -> (SocketAddr, Log) {
    serve_then(ask, f, |_, _| vec![])
}

/// After each answer, sends the requests that `then` returns: (application, code, attributes).
pub fn serve_then(
    ask: Option<(u32, u32, Vec<u8>)>,
    mut f: impl FnMut(u32, &[u8]) -> Vec<u8> + Send + 'static,
    then: impl Fn(u32, &[u8]) -> Vec<(u32, u32, Vec<u8>)> + Send + 'static,
) -> (SocketAddr, Log) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let log: Log = Default::default();
    let seen = log.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let Some(cer) = read(&mut s) else { continue };
            assert_eq!((cer.code, cer.app, cer.request), (257, 0, true));
            assert_eq!(get(&cer.body, 299).unwrap(), [0; 4], "no TLS");
            write(&mut s, &cer, false, &ok());
            // a watchdog first: unanswered, freeDiameter would hang up
            write(&mut s, &Dia { request: true, code: 280, app: 0, ids: [7; 8], body: vec![] }, true, &origin());
            if let Some((app, code, body)) = &ask {
                write(&mut s, &Dia { request: true, code: *code, app: *app, ids: [9; 8], body: vec![] }, true, body);
            }
            while let Some(m) = read(&mut s) {
                seen.lock().unwrap().push((m.code, m.body.clone()));
                if m.request {
                    assert_eq!(avps(&m.body)[0].0, 263, "Session-Id comes first");
                    let a = f(m.code, &m.body);
                    let sid = avp(263, false, &get(&m.body, 263).unwrap());
                    write(&mut s, &m, false, &[sid, a].concat());
                    for (app, code, body) in then(m.code, &m.body) {
                        write(&mut s, &Dia { request: true, code, app, ids: [8; 8], body: vec![] }, true, &body);
                    }
                }
            }
        }
    });
    (addr, log)
}

/// An HSS that knows these SIMs.
pub fn hss(sims: Vec<Sim>) -> (SocketAddr, Log) {
    let mut sqn: HashMap<String, u64> = HashMap::new();
    serve(None, move |code, body| {
        assert_eq!(code, 303);
        let imsi = String::from_utf8(get(body, 1).unwrap()).unwrap();
        let item = get(body, 612).unwrap();
        assert_eq!(get(&item, 608).unwrap(), b"EAP-AKA");
        let Some(sim) = sims.iter().find(|s| s.imsi == imsi) else {
            let e = [avp(266, false, &10415u32.to_be_bytes()), avp(298, false, &5001u32.to_be_bytes())].concat();
            return [avp(297, false, &e), origin()].concat();
        };
        let n = sqn.entry(imsi).or_insert(0);
        if let Some(r) = get(&item, 610) {
            *n = sim.sqn_from_auts(&r[..16], &r[16..]);
        }
        *n += 32;
        let rand = rnd(16);
        let (autn, res, ck, ik) = sim.challenge(&rand, *n);
        let item = [avp(609, true, &[rand, autn].concat()), avp(610, true, &res), avp(625, true, &ck), avp(626, true, &ik)].concat();
        [ok(), avp(612, true, &item)].concat()
    })
}
