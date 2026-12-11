//! RADIUS, with a client written separately from the server.
mod lab;
mod ue;

use easyims::epdg::cert::Identity;
use easyims::server::core::Core;
use easyims::open5gs::diameter;
use easyims::open5gs::{self, Hss};
use easyims::radius::{Client, Settings, Socket};
use easyims::sim::store::{AuthSource, Store};
use lab::epc::{self, Epc};
use lab::Lab;
use std::net::{Ipv6Addr, SocketAddr};
use ue::call::talk;
use ue::ike::{rnd, EapPeer, Tunnel};
use ue::ims::{Phone, Style};
use ue::sim::Sim;

const SECRET: &[u8] = b"a long enough secret";

fn md5(d: &[u8]) -> Vec<u8> {
    use md5::Digest;
    md5::Md5::digest(d).to_vec()
}

fn hmac_md5(d: &[u8]) -> Vec<u8> {
    use hmac::{KeyInit, Mac};
    let mut m = hmac::Hmac::<md5::Md5>::new_from_slice(SECRET).unwrap();
    m.update(d);
    m.finalize().into_bytes().to_vec()
}

fn a(t: u8, v: &[u8]) -> Vec<u8> {
    [&[t, v.len() as u8 + 2], v].concat()
}

fn packet(code: u8, id: u8, auth: &[u8], attrs: &[u8]) -> Vec<u8> {
    [&[code, id], &(20 + attrs.len() as u16).to_be_bytes()[..], auth, attrs].concat()
}

/// Attributes, in order.
fn attrs(p: &[u8]) -> Vec<(u8, Vec<u8>)> {
    assert_eq!(u16::from_be_bytes([p[2], p[3]]) as usize, p.len());
    let mut b = &p[20..];
    let mut out = vec![];
    while !b.is_empty() {
        out.push((b[0], b[2..b[1] as usize].to_vec()));
        b = &b[b[1] as usize..];
    }
    out
}

fn all(p: &[u8], t: u8) -> Vec<u8> {
    attrs(p).into_iter().filter(|x| x.0 == t).flat_map(|x| x.1).collect()
}

/// A strongSwan, or a Wi-Fi access point.
struct Nas {
    addr: SocketAddr,
    id: u8,
    wifi: bool,
    /// Split EAP over attributes this small.
    chunk: usize,
    acct: Vec<u8>,
    /// Doesn't give Acct-Session-Id when logging in, only in accounting.
    secretive: bool,
}

impl Nas {
    fn new() -> Nas {
        Nas { addr: ([192, 0, 2, 9], 33333).into(), id: 0, wifi: false, chunk: 253, acct: ue::ims::token().into_bytes(), secretive: false }
    }

    fn exchange(&mut self, lab: &mut Lab, sock: Socket, p: &[u8]) -> Option<Vec<u8>> {
        lab.core.receive_radius(lab.now, sock, self.addr, p);
        lab.drain(([0, 0, 0, 0], 0).into());
        let mut got = None;
        while let Some((s, to, d)) = lab.core.take_radius() {
            assert_eq!((s, to), (sock, self.addr));
            assert!(got.replace(d).is_none());
        }
        got
    }

    fn access_packet(&mut self, user: &str, eap: &[u8], state: Option<&[u8]>) -> (Vec<u8>, Vec<u8>) {
        self.id = self.id.wrapping_add(1);
        let auth = rnd(16);
        let mut at = [a(1, user.as_bytes()), a(61, &[0, 0, 0, if self.wifi { 19 } else { 5 }]), if self.secretive { vec![] } else { a(44, &self.acct) }, a(33, b"p1"), a(33, b"p2")].concat();
        for c in eap.chunks(self.chunk) {
            at.extend(a(79, c));
        }
        if let Some(s) = state {
            at.extend(a(24, s));
        }
        at.extend(a(80, &[0; 16]));
        let mut p = packet(1, self.id, &auth, &at);
        let mac = hmac_md5(&p);
        let n = p.len();
        p[n - 16..].copy_from_slice(&mac);
        (p, auth)
    }

    /// Sends an Access-Request, twice. Both answers must be the same, and authentic.
    fn access(&mut self, lab: &mut Lab, user: &str, eap: &[u8], state: Option<&[u8]>) -> (Vec<u8>, Vec<u8>) {
        let (p, auth) = self.access_packet(user, eap, state);
        let r = self.exchange(lab, Socket::Auth, &p).expect("an answer");
        assert_eq!(self.exchange(lab, Socket::Auth, &p).as_ref(), Some(&r), "a repeated request gets the same answer");
        assert_eq!(r[1], self.id);
        assert_eq!(md5(&[&r[..4], &auth, &r[20..], SECRET].concat()), r[4..20], "Response Authenticator");
        let list = attrs(&r);
        assert_eq!(list[0].0, 80, "Message-Authenticator comes first");
        let mut z = [&r[..4], &auth, &r[20..]].concat();
        z[22..38].fill(0);
        assert_eq!(hmac_md5(&z), list[0].1);
        assert_eq!(list.iter().filter(|x| x.0 == 33).map(|x| &x.1[..]).collect::<Vec<_>>(), [b"p1", b"p2"], "Proxy-State");
        (r, auth)
    }

    /// Logs a phone in. Returns the Access-Accept's attributes.
    fn login(&mut self, lab: &mut Lab, sim: &mut Sim, prime: bool) -> Result<Vec<(u8, Vec<u8>)>, u8> {
        let peer = EapPeer::new(sim, prime);
        self.login_with(lab, sim, peer)
    }

    fn login_with(&mut self, lab: &mut Lab, sim: &mut Sim, mut peer: EapPeer) -> Result<Vec<(u8, Vec<u8>)>, u8> {
        let user = peer.identity.clone();
        let mut eap = [&[2, 7], &(5 + user.len() as u16).to_be_bytes()[..], &[1], user.as_bytes()].concat();
        let mut state: Option<Vec<u8>> = None;
        for _ in 0..6 {
            let (r, auth) = self.access(lab, &user, &eap, state.as_deref());
            let m = all(&r, 79);
            assert_eq!(u16::from_be_bytes([m[2], m[3]]) as usize, m.len());
            match r[0] {
                11 => {
                    state = Some(all(&r, 24));
                    eap = peer.answer(&m);
                    sim.sqn = peer.sim.sqn;
                }
                2 => {
                    assert_eq!(m[0], 3, "EAP-Success");
                    assert_eq!(all(&r, 1), user.as_bytes(), "User-Name");
                    let vendor: Vec<Vec<u8>> = attrs(&r).into_iter().filter(|x| x.0 == 26).map(|x| x.1).collect();
                    let key = |kind: u8| {
                        let v = vendor.iter().find(|v| v[..5] == [0, 0, 1, 0x37, kind]).unwrap();
                        assert_eq!(v[5] as usize, v.len() - 4);
                        assert_eq!(v[6] & 0x80, 0x80, "salt");
                        let (mut prev, mut plain) = ([&auth[..], &v[6..8]].concat(), vec![]);
                        for c in v[8..].chunks(16) {
                            plain.extend(md5(&[SECRET, &prev].concat()).iter().zip(c).map(|(x, y)| x ^ y));
                            prev = c.to_vec();
                        }
                        plain[1..1 + plain[0] as usize].to_vec()
                    };
                    // the MSK is the receive key, then the send key
                    assert_eq!([key(17), key(16)].concat(), peer.msk);
                    assert_ne!(vendor[0][6..8], vendor[1][6..8], "different salts");
                    return Ok(attrs(&r));
                }
                c => {
                    assert_eq!(m[0], 4, "EAP-Failure");
                    return Err(c);
                }
            }
        }
        panic!("login never ended");
    }

    fn account(&mut self, lab: &mut Lab, user: &str, status: u8) -> bool {
        self.id = self.id.wrapping_add(1);
        let at = [a(1, user.as_bytes()), a(40, &[0, 0, 0, status]), a(44, &self.acct)].concat();
        let mut p = packet(4, self.id, &[0; 16], &at);
        let auth = md5(&[&p, SECRET].concat());
        p[4..20].copy_from_slice(&auth);
        let Some(r) = self.exchange(lab, Socket::Accounting, &p) else { return false };
        assert_eq!((r[0], r[1]), (5, self.id));
        assert_eq!(md5(&[&r[..4], &auth, &r[20..], SECRET].concat()), r[4..20]);
        true
    }
}

fn user(s: &Sim) -> String {
    EapPeer::new(s, false).identity
}

fn settings() -> Settings {
    let client = Client { address: [192, 0, 2, 9].into(), secret: String::from_utf8(SECRET.to_vec()).unwrap(), disconnect_port: 3799 };
    Settings { clients: vec![client], ..Settings::default() }
}

fn standalone(numbers: &[&str]) -> (Lab, Vec<Sim>) {
    Lab::with(numbers, |c| c.radius = Some(settings()))
}

fn framed(at: &[(u8, Vec<u8>)]) -> Ipv6Addr {
    let x = &at.iter().find(|x| x.0 == 168).expect("Framed-IPv6-Address").1;
    <[u8; 16]>::try_from(&x[..]).unwrap().into()
}

/// A phone that came through strongSwan.
fn phone(lab: &mut Lab, nas: &mut Nas, sim: &Sim, n: u8, number: &str, style: Style) -> Phone {
    let mut sim = sim.clone();
    let at = nas.login(lab, &mut sim, false).unwrap();
    let addr = framed(&at);
    let dns = &at.iter().find(|x| x.0 == 169).unwrap().1;
    let server = Ipv6Addr::from(<[u8; 16]>::try_from(&dns[..]).unwrap());
    assert!(nas.account(lab, &user(&sim), 1));
    lab.swan.push(addr.octets()[..8].to_vec());
    let mut p = Phone::over(Tunnel::plain(sim, addr, server), n, number, style);
    p.lte = true;
    p
}

/// EAP-SIM, for Wi-Fi: GSM triplets from Milenage, and the same MSK on both sides. Also a
/// phone that starts with an AKA identity and asks for EAP-SIM instead.
#[test]
fn eap_sim_logins() {
    let (mut lab, mut sims) = standalone(&["1001"]);
    let mut nas = Nas::new();
    let peer = EapPeer::new_sim(&sims[0]);
    let at = nas.login_with(&mut lab, &mut sims[0], peer).unwrap();
    assert_eq!(framed(&at), "fd00:ea51:1e55:1::1".parse::<Ipv6Addr>().unwrap());
    let mut nak = EapPeer::new_sim(&sims[0]);
    (nak.identity, nak.permanent) = (format!("0{}@nai.epc.mnc001.mcc001.3gppnetwork.org", sims[0].imsi), format!("1{}@nai.epc.mnc001.mcc001.3gppnetwork.org", sims[0].imsi));
    assert!(nas.login_with(&mut lab, &mut sims[0], nak).is_ok());
    let wrong = EapPeer::new_sim(&Sim { ki: vec![9; 16], ..sims[0].clone() });
    assert_eq!(nas.login_with(&mut lab, &mut Sim { ki: vec![9; 16], ..sims[0].clone() }, wrong), Err(3));
}

#[test]
fn logins() {
    for prime in [false, true] {
        for chunk in [253, 100, 7] {
            let (mut lab, mut sims) = standalone(&["1001"]);
            let mut nas = Nas { chunk, ..Nas::new() };
            let at = nas.login(&mut lab, &mut sims[0], prime).unwrap();
            assert_eq!(framed(&at), "fd00:ea51:1e55:1::1".parse::<Ipv6Addr>().unwrap());
            assert_eq!(at.iter().find(|x| x.0 == 85).unwrap().1, [0, 0, 0, 60], "asks for accounting updates");
            // a SIM that's ahead
            sims[0].sqn += 100_000;
            assert!(nas.login(&mut lab, &mut sims[0], prime).is_ok());
            // a wrong SIM, and an unknown one
            assert_eq!(nas.login(&mut lab, &mut Sim { ki: vec![9; 16], ..sims[0].clone() }, prime), Err(3));
            assert_eq!(nas.login(&mut lab, &mut Sim { imsi: "001019999999999".into(), ..sims[0].clone() }, prime), Err(3));
        }
    }
}

#[test]
fn shares_the_sqn_with_the_built_in_epdg() {
    let (mut lab, mut sims) = standalone(&["1001"]);
    let before = sims[0].sqn;
    Nas::new().login(&mut lab, &mut sims[0], true).unwrap();
    assert_eq!(sims[0].sqn, before + 32);
    let t = Tunnel::connect(sims[0].clone(), Default::default(), &mut |n, d| lab.send(lab::phone_addr(1), n, d)).unwrap();
    assert_eq!(t.sim.sqn, sims[0].sqn + 32, "no resynchronisation");
}

#[test]
fn wifi_login_gets_no_address() {
    let (mut lab, mut sims) = standalone(&["1001"]);
    let mut nas = Nas { wifi: true, ..Nas::new() };
    let at = nas.login(&mut lab, &mut sims[0], true).unwrap();
    assert!(at.iter().all(|x| x.0 != 168));
}

#[test]
fn strangers_and_bad_secrets() {
    let (mut lab, sims) = standalone(&["1001"]);
    let id = EapPeer::new(&sims[0], false).identity;
    let eap = [&[2, 7], &(5 + id.len() as u16).to_be_bytes()[..], &[1], id.as_bytes()].concat();
    let mut nas = Nas::new();
    let (good, _) = nas.access_packet(&id, &eap, None);
    // not a listed client
    let mut stranger = Nas { addr: ([192, 0, 2, 10], 33333).into(), ..Nas::new() };
    assert!(stranger.exchange(&mut lab, Socket::Auth, &good).is_none());
    // any changed byte
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0x40;
        assert!(nas.exchange(&mut lab, Socket::Auth, &bad).is_none(), "byte {i}");
        assert!(nas.exchange(&mut lab, Socket::Auth, &good[..i]).is_none());
    }
    // no Message-Authenticator, or two
    let bare = packet(1, 5, &rnd(16), &a(79, &eap));
    assert!(nas.exchange(&mut lab, Socket::Auth, &bare).is_none());
    let at = [&good[20..], &a(80, &[0; 16])[..]].concat();
    assert!(nas.exchange(&mut lab, Socket::Auth, &packet(1, 6, &good[4..20], &at)).is_none());
    // the wrong port
    assert!(nas.exchange(&mut lab, Socket::Accounting, &good).is_none());
    // a State that isn't ours, and no EAP at all
    let (r, _) = nas.access(&mut lab, &id, &eap, Some(&[1; 16]));
    assert_eq!(r[0], 3);
    let (r, _) = nas.access(&mut lab, &id, &[], None);
    assert_eq!(r[0], 3);
    // forged accounting
    let mut p = packet(4, 9, &[0; 16], &a(40, &[0, 0, 0, 2]));
    p[4] = 1;
    assert!(nas.exchange(&mut lab, Socket::Accounting, &p).is_none());
    assert!(nas.exchange(&mut lab, Socket::Auth, &good).is_some(), "still works");
    for i in 0..20_000usize {
        let mut d = if i % 2 == 0 { good.clone() } else { rnd(20 + i % 60) };
        let n = d.len();
        d[i % n] = rnd(1)[0];
        lab.core.receive_radius(lab.now, if i % 3 == 0 { Socket::Accounting } else { Socket::Auth }, nas.addr, &d);
        while lab.core.take_radius().is_some() {}
    }
}

#[test]
fn calls_between_strongswan_and_built_in() {
    for tcp in [false, true] {
        let (mut lab, sims) = standalone(&["1001", "1002"]);
        let mut nas = Nas::new();
        let style = Style { tcp, ..Style::default() };
        let mut a = phone(&mut lab, &mut nas, &sims[0], 1, "1001", style.clone());
        assert_eq!(a.register(&mut lab).code(), 200);
        let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", style);
        talk(&mut lab, &mut a, &mut b, "tel:1002");
    }
}

#[test]
fn only_known_phones_on_the_interface() {
    let (mut lab, sims) = standalone(&["1001", "1002"]);
    let mut nas = Nas::new();
    let mut a = phone(&mut lab, &mut nas, &sims[0], 1, "1001", Style::default());
    assert_eq!(a.register(&mut lab).code(), 200);
    // someone who never logged in, with an address we'd give to 1002
    let t = Tunnel::plain(sims[1].clone(), lab.cfg.addr(2, 1), a.t.pcscf());
    let mut x = Phone::over(t, 3, "1002", Style::default());
    x.lte = true;
    let m = x.register_text(3600, "Digest username=\"\"", "");
    x.send_sip(&mut lab, &m, &[]);
    assert!(x.quiet(&mut lab));
    // a phone can't register as another
    a.t.sim = sims[1].clone();
    a.inner.clear();
    assert_eq!(a.register(&mut lab).code(), 403);
}

fn connected(lab: &mut Lab, p: &mut Phone) -> bool {
    let m = p.request("OPTIONS", "sip:x", "<sip:x>") + "Content-Length: 0\r\n\r\n";
    p.send_sip(lab, &m, &[]);
    // over TCP, what was lost while it wasn't connected is sent again first
    for _ in 0..20 {
        p.pump(lab);
        if !p.got.is_empty() {
            break;
        }
        lab.advance(500);
    }
    !std::mem::take(&mut p.got).is_empty()
}

#[test]
fn coming_and_going() {
    let (mut lab, sims) = standalone(&["1001"]);
    let mut nas = Nas::new();
    let mut p = phone(&mut lab, &mut nas, &sims[0], 1, "1001", Style::default());
    assert_eq!(p.register(&mut lab).code(), 200);
    let u = user(&sims[0]);
    // updates keep it
    for _ in 0..10 {
        lab.advance(60_000);
        assert!(nas.account(&mut lab, &u, 3));
    }
    assert!(connected(&mut lab, &mut p));
    // it reconnects; the Stop for its old connection comes late
    let old = std::mem::replace(&mut nas.acct, b"newer".to_vec());
    nas.login(&mut lab, &mut p.t.sim, false).unwrap();
    assert!(nas.account(&mut lab, &u, 1));
    nas.acct = old;
    assert!(nas.account(&mut lab, &u, 2));
    assert!(connected(&mut lab, &mut p), "the new connection stays");
    nas.acct = b"newer".to_vec();
    assert!(nas.account(&mut lab, &u, 2));
    assert!(!connected(&mut lab, &mut p));
    // strongSwan restarts
    nas.login(&mut lab, &mut p.t.sim, false).unwrap();
    nas.account(&mut lab, &u, 1);
    assert!(connected(&mut lab, &mut p));
    nas.account(&mut lab, "", 7);
    assert!(!connected(&mut lab, &mut p));
}

#[test]
fn old_connections_end_late() {
    let (mut lab, sims) = standalone(&["1001"]);
    let mut nas = Nas { secretive: true, ..Nas::new() };
    let mut p = phone(&mut lab, &mut nas, &sims[0], 1, "1001", Style::default());
    assert_eq!(p.register(&mut lab).code(), 200);
    let u = user(&sims[0]);
    // it reconnects, and the old connection's Stop comes before the new one's Start
    let old = std::mem::replace(&mut nas.acct, b"newer".to_vec());
    nas.login(&mut lab, &mut p.t.sim, false).unwrap();
    let new = std::mem::replace(&mut nas.acct, old);
    assert!(nas.account(&mut lab, &u, 2));
    assert!(connected(&mut lab, &mut p), "the new connection stays");
    nas.acct = new;
    assert!(nas.account(&mut lab, &u, 1));
    assert!(connected(&mut lab, &mut p));
    assert!(nas.account(&mut lab, &u, 2));
    assert!(!connected(&mut lab, &mut p));
}

/// Takes a Disconnect-Request, checks it, and returns (its id, user, session, authenticator).
fn disconnect(lab: &mut Lab) -> Option<(u8, String, Vec<u8>, Vec<u8>)> {
    let (s, to, d) = lab.core.take_radius()?;
    assert_eq!((s, to), (Socket::Accounting, ([192, 0, 2, 9], 3799).into()));
    assert_eq!(d[0], 40);
    assert_eq!(md5(&[&d[..4], &[0; 16], &d[20..], SECRET].concat()), d[4..20], "as strongSwan checks it");
    Some((d[1], String::from_utf8(all(&d, 1)).unwrap(), all(&d, 44), d[4..20].to_vec()))
}

fn acknowledge(lab: &mut Lab, id: u8, auth: &[u8]) {
    let mut r = packet(41, id, auth, &[]);
    let x = md5(&[&r, SECRET].concat());
    r[4..20].copy_from_slice(&x);
    lab.core.receive_radius(lab.now, Socket::Accounting, ([192, 0, 2, 9], 3799).into(), &r);
}

#[test]
fn silence() {
    let (mut lab, sims) = standalone(&["1001"]);
    let mut nas = Nas::new();
    phone(&mut lab, &mut nas, &sims[0], 1, "1001", Style::default());
    lab.advance(199_000);
    assert!(disconnect(&mut lab).is_none());
    lab.advance(2_000);
    let (id, u, acct, auth) = disconnect(&mut lab).unwrap();
    assert_eq!((u, acct), (user(&sims[0]), nas.acct.clone()));
    // unanswered, it's repeated; a forged answer doesn't count
    let r = packet(41, id, &auth, &[]);
    lab.core.receive_radius(lab.now, Socket::Accounting, ([192, 0, 2, 9], 3799).into(), &r);
    lab.advance(2_100);
    assert_eq!(disconnect(&mut lab).unwrap().0, id);
    acknowledge(&mut lab, id, &auth);
    lab.advance(10_000);
    assert!(disconnect(&mut lab).is_none());
    // logged in, but no accounting at all
    let mut sim = sims[0].clone();
    sim.sqn += 10_000;
    nas.login(&mut lab, &mut sim, false).unwrap();
    lab.advance(61_000);
    assert!(disconnect(&mut lab).is_some());
}

#[test]
fn handover_with_open5gs() {
    for tcp in [false, true] {
        let (mut lab, sims) = Lab::new(&["1001", "1002"]);
        let mut store = Store::open(&lab.dir).unwrap();
        for (n, s) in ["1001", "1002"].iter().zip(&sims) {
            store.remove(n).unwrap();
            store.link(("001", "01"), n, &s.imsi).unwrap();
        }
        let id = diameter::Identity { host: "easyims.localdomain".into(), realm: "localdomain".into() };
        let mut hss = Hss::connect(store, epc::hss(sims.clone()).0, id);
        let start = std::time::Instant::now();
        while hss.vector(&sims[0].imsi).is_none() {
            assert!(start.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        lab.cfg.open5gs = Some(open5gs::Settings::default());
        lab.cfg.radius = Some(settings());
        lab.core = Core::new(lab.cfg.clone(), Identity::load(&lab.dir, "").unwrap(), Box::new(hss), easyims::db::Db::open(&lab.dir).unwrap());
        lab.epc = Some(Epc::default());

        let mut nas = Nas::new();
        let style = Style { tcp, ..Style::default() };
        let mut a = phone(&mut lab, &mut nas, &sims[0], 1, "1001", style.clone());
        assert_eq!(a.me().octets()[..4], [0x20, 1, 0x0d, 0xb8], "the SMF's address");
        assert_eq!(a.register(&mut lab).code(), 200);
        let mut b = Phone::ready(&mut lab, &sims[1], 2, "1002", style);
        let (mut da, _) = talk(&mut lab, &mut a, &mut b, "tel:1002");
        let prefix = a.me().octets()[..8].to_vec();

        // to LTE: strongSwan is told to drop the phone
        let mut e = lab.epc.take().unwrap();
        e.move_to_lte(&mut lab.core, lab.now, &sims[0].imsi);
        lab.epc = Some(e);
        let (id, u, _, auth) = disconnect(&mut lab).expect("a Disconnect-Request");
        assert_eq!(u, user(&sims[0]));
        acknowledge(&mut lab, id, &auth);
        lab.swan.clear();
        let update = |lab: &mut Lab, a: &mut Phone, b: &mut Phone, da: &mut ue::call::Dialog| {
            da.send(lab, a, "UPDATE", "", &[]);
            let m = b.next(lab);
            assert_eq!(m.method(), "UPDATE");
            b.respond(lab, &m, 200, "OK", "", &[]);
            assert_eq!(a.next(lab).code(), 200);
        };
        update(&mut lab, &mut a, &mut b, &mut da);
        // strongSwan's late Stop changes nothing
        nas.account(&mut lab, &u, 2);
        lab.advance(30_000);
        update(&mut lab, &mut a, &mut b, &mut da);

        // and back to Wi-Fi, with the same address
        nas.acct = b"second".to_vec();
        let at = nas.login(&mut lab, &mut a.t.sim, false).unwrap();
        assert_eq!(framed(&at).octets()[..8], prefix);
        nas.account(&mut lab, &u, 1);
        lab.swan.push(prefix);
        update(&mut lab, &mut a, &mut b, &mut da);

        // leaving for good ends the session, after a while
        nas.account(&mut lab, &u, 2);
        lab.advance(14_000);
        assert!(lab.epc.as_ref().unwrap().sessions.contains_key(&sims[0].imsi));
        lab.advance(2_000);
        assert!(!lab.epc.as_ref().unwrap().sessions.contains_key(&sims[0].imsi));
        // the SMF refusing is a rejection
        lab.epc.as_mut().unwrap().refuse = Some(100);
        assert_eq!(nas.login(&mut lab, &mut a.t.sim, false), Err(3));
    }
}

/// Each SIM's switches: Wi-Fi login and Wi-Fi Calling separately, changed while running.
#[test]
fn services_per_sim() {
    let (mut lab, mut sims) = standalone(&["1001"]);
    let set = |lab: &Lab, c: &str| {
        std::thread::sleep(std::time::Duration::from_millis(5)); // a new file time
        easyims::sim::store::Store::open(&lab.dir).unwrap().set_services("1001", &[c]).unwrap();
    };
    let (mut wifi, mut swan) = (Nas { wifi: true, ..Nas::new() }, Nas::new());
    set(&lab, "wifi=off");
    assert_eq!(wifi.login(&mut lab, &mut sims[0], true), Err(3), "Wi-Fi login refused");
    assert!(swan.login(&mut lab, &mut sims[0], true).is_ok(), "Wi-Fi Calling still allowed");
    let sim = EapPeer::new_sim(&sims[0]);
    assert_eq!(wifi.login_with(&mut lab, &mut sims[0], sim), Err(3), "EAP-SIM too");
    set(&lab, "vowifi=off");
    set(&lab, "wifi=on");
    assert!(wifi.login(&mut lab, &mut sims[0], false).is_ok());
    assert_eq!(swan.login(&mut lab, &mut sims[0], true), Err(3), "Wi-Fi Calling refused");
}

/// strongSwan for Wi-Fi Calling and Open5GS for LTE, with VoLTE off: the phone registers
/// through strongSwan, and is refused once it's on LTE.
#[test]
fn volte_off_with_strongswan() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut store = Store::open(&lab.dir).unwrap();
    store.remove("1001").unwrap();
    store.link(("001", "01"), "1001", &sims[0].imsi).unwrap();
    store.set_services("1001", &["volte=off"]).unwrap();
    let id = diameter::Identity { host: "easyims.localdomain".into(), realm: "localdomain".into() };
    let mut hss = Hss::connect(store, epc::hss(sims.clone()).0, id);
    let start = std::time::Instant::now();
    while hss.vector(&sims[0].imsi).is_none() {
        assert!(start.elapsed().as_secs() < 10);
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    lab.cfg.open5gs = Some(open5gs::Settings::default());
    lab.cfg.radius = Some(settings());
    lab.core = Core::new(lab.cfg.clone(), Identity::load(&lab.dir, "").unwrap(), Box::new(hss), easyims::db::Db::open(&lab.dir).unwrap());
    lab.epc = Some(Epc::default());
    let mut nas = Nas::new();
    let mut a = phone(&mut lab, &mut nas, &sims[0], 1, "1001", Style::default());
    assert_eq!(a.register(&mut lab).code(), 200, "through strongSwan: Wi-Fi Calling is on");
    let mut e = lab.epc.take().unwrap();
    e.move_to_lte(&mut lab.core, lab.now, &sims[0].imsi);
    lab.epc = Some(e);
    let (id, _, _, auth) = disconnect(&mut lab).expect("a Disconnect-Request");
    acknowledge(&mut lab, id, &auth);
    lab.swan.clear();
    assert_eq!(a.refresh(&mut lab, 600).code(), 403, "on LTE: VoLTE is off");
}
