//! The phone's IMS client: registration with IMS-AKA and inner IPsec, over UDP or TCP.
//! Strict where real phones are: anything on the wrong SA or port is a test failure.

use super::ike::{hmac_sha1, rnd, Options, Tunnel};
use super::sim::{Answer, Sim};
use crate::lab::{phone_addr, Lab};
use base64::prelude::{Engine, BASE64_STANDARD as B64};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv6Addr;

pub const DOMAIN: &str = "ims.mnc001.mcc001.3gppnetwork.org";

#[derive(Clone)]
pub struct Style {
    pub tcp: bool,
    pub alg: &'static str,
    pub ealg: &'static str,
    /// Use sec-agree at all.
    pub sec: bool,
    /// Via asks for answers at the client port.
    pub via_uc: bool,
}

impl Default for Style {
    fn default() -> Self {
        Style { tcp: false, alg: "hmac-sha-1-96", ealg: "aes-cbc", sec: true, via_uc: false }
    }
}

/// One direction of an inner SA.
struct Half {
    spi: u32,
    seq: u32,
}

pub struct Inner {
    ck: Vec<u8>,
    ik: Vec<u8>,
    pub uc: u16,
    pub us: u16,
    pub pc: u16,
    pub ps: u16,
    spi_uc: u32,
    spi_us: u32,
    to_ps: Half,
    to_pc: Half,
    active: bool,
}

/// A SIP message, taken apart naively.
#[derive(Clone, Debug)]
pub struct Sip {
    pub first: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub tcp: bool,
}

impl Sip {
    pub fn parse(d: &[u8], tcp: bool) -> Sip {
        let i = d.windows(4).position(|w| w == b"\r\n\r\n").expect("end of SIP headers");
        let head = String::from_utf8(d[..i].to_vec()).unwrap();
        let mut l = head.split("\r\n");
        let first = l.next().unwrap().to_string();
        let headers = l.map(|h| { let (n, v) = h.split_once(": ").expect(h); (n.to_string(), v.to_string()) }).collect();
        let s = Sip { first, headers, body: d[i + 4..].to_vec(), tcp };
        assert_eq!(s.get("Content-Length").parse::<usize>().unwrap(), s.body.len());
        s
    }
    pub fn find(&self, n: &str) -> Option<&str> {
        self.headers.iter().find(|h| h.0.eq_ignore_ascii_case(n)).map(|h| &h.1[..])
    }
    pub fn get(&self, n: &str) -> &str {
        self.find(n).unwrap_or_else(|| panic!("no {n} in {self:?}"))
    }
    pub fn all(&self, n: &str) -> Vec<String> {
        self.headers.iter().filter(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1.clone()).collect()
    }
    pub fn code(&self) -> u16 {
        self.first.strip_prefix("SIP/2.0 ").map_or(0, |r| r[..3].parse().unwrap())
    }
    pub fn method(&self) -> &str {
        self.first.split(' ').next().unwrap()
    }
    pub fn uri(&self) -> &str {
        self.first.split(' ').nth(1).unwrap()
    }
}

struct Tcp {
    dev: Wire,
    iface: Interface,
    socks: SocketSet<'static>,
    client: Option<SocketHandle>,
    listener: Option<SocketHandle>,
    buf: HashMap<SocketHandle, Vec<u8>>,
}

fn sock() -> tcp::Socket<'static> {
    let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 16384]), tcp::SocketBuffer::new(vec![0; 16384]));
    s.set_ack_delay(None);
    s
}

pub struct Phone {
    pub t: Tunnel,
    /// Its place on the outer network.
    pub n: u8,
    pub number: String,
    pub style: Style,
    pub inner: Vec<Inner>,
    tcp: Tcp,
    /// SIP messages received and not yet looked at.
    pub got: VecDeque<Sip>,
    /// RTP received: (source port, destination port, data).
    pub rtp: VecDeque<(u16, u16, Vec<u8>)>,
    frags: HashMap<[u8; 4], Vec<(usize, bool, Vec<u8>)>>,
    /// Packet Too Big messages we got: the MTU, and the UDP ports of the packet they quote.
    pub too_big: Vec<(u32, u16, u16)>,
    cseq: u32,
    pub call_id: String,
    pub associated: String,
    pub service_route: String,
    /// Fail if a TCP connection has to be made.
    pub no_new_connections: bool,
    /// Register again with the same ports.
    pub same_ports: bool,
    /// Not a real phone: it ignores what it can't decrypt.
    pub evil: bool,
    /// On LTE rather than Wi-Fi.
    pub lte: bool,
    /// Ignore the next n SIP messages, as if lost.
    pub lose: usize,
}

pub fn csum(src: &Ipv6Addr, dst: &Ipv6Addr, next: u8, d: &[u8]) -> u16 {
    let all = [&src.octets()[..], &dst.octets(), &(d.len() as u32).to_be_bytes(), &[0, 0, 0, next], d].concat();
    let mut s: u32 = all.chunks(2).map(|c| c[0] as u32 * 256 + *c.get(1).unwrap_or(&0) as u32).sum();
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !s as u16
}

fn ipv6(src: &Ipv6Addr, dst: &Ipv6Addr, next: u8, d: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0];
    p.extend((d.len() as u16).to_be_bytes());
    p.extend([next, 64]);
    p.extend(src.octets());
    p.extend(dst.octets());
    p.extend(d);
    p
}

fn des3(key: &[u8], iv: &[u8], data: &[u8], enc: bool) -> Vec<u8> {
    use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
    let mut v = data.to_vec();
    let n = v.len();
    if enc {
        cbc::Encryptor::<des::TdesEde3>::new_from_slices(key, iv).unwrap().encrypt_padded::<NoPadding>(&mut v, n).unwrap();
    } else {
        cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, iv).unwrap().decrypt_padded::<NoPadding>(&mut v).unwrap();
    }
    v
}

fn hmac_md5(k: &[u8], d: &[u8]) -> Vec<u8> {
    use hmac::{KeyInit, Mac};
    let mut m = hmac::Hmac::<md5::Md5>::new_from_slice(k).unwrap();
    m.update(d);
    m.finalize().into_bytes().to_vec()
}

pub fn md5hex(d: &[u8]) -> String {
    use md5::Digest;
    md5::Md5::digest(d).iter().map(|b| format!("{b:02x}")).collect()
}

impl Phone {
    pub fn new(lab: &mut Lab, sim: &Sim, n: u8, number: &str, style: Style) -> Phone {
        let t = Tunnel::connect(sim.clone(), Options::default(), &mut |natt, d| lab.send(phone_addr(n), natt, d)).unwrap();
        Self::over(t, n, number, style)
    }

    pub fn over(t: Tunnel, n: u8, number: &str, style: Style) -> Phone {
        let mut dev = Wire::default();
        let mut c = Config::new(HardwareAddress::Ip);
        c.random_seed = u64::from_be_bytes(rnd(8).try_into().unwrap());
        let mut iface = Interface::new(c, &mut dev, Instant::from_millis(0));
        iface.update_ip_addrs(|a| a.push(IpCidr::new(IpAddress::Ipv6(t.address), 64)).unwrap());
        iface.routes_mut().add_default_ipv6_route(t.address).unwrap();
        let tcp = Tcp { dev, iface, socks: SocketSet::new(vec![]), client: None, listener: None, buf: HashMap::new() };
        Phone {
            t, n, number: number.into(), style, inner: vec![], tcp, got: VecDeque::new(), rtp: VecDeque::new(), frags: HashMap::new(), too_big: vec![],
            cseq: 0, call_id: super::ike::rnd(8).iter().map(|b| format!("{b:02x}")).collect(), associated: String::new(),
            service_route: String::new(), lose: 0, lte: false, no_new_connections: false, same_ports: false, evil: false,
        }
    }

    /// Connects and registers.
    pub fn ready(lab: &mut Lab, sim: &Sim, n: u8, number: &str, style: Style) -> Phone {
        let mut p = Phone::new(lab, sim, n, number, style);
        assert_eq!(p.register(lab).first, "SIP/2.0 200 OK");
        p
    }

    pub fn me(&self) -> Ipv6Addr {
        self.t.address
    }

    // ---- inner ESP ----

    fn mac(&self, ik: &[u8], d: &[u8]) -> Vec<u8> {
        match self.style.alg {
            "hmac-md5-96" => hmac_md5(ik, d)[..12].to_vec(),
            _ => hmac_sha1(&[ik, &[0; 4]].concat(), d)[..12].to_vec(),
        }
    }

    fn ck3(ck: &[u8]) -> Vec<u8> {
        [ck, &ck[..8]].concat()
    }

    /// Sends TCP or UDP on the SA for its ports.
    fn protect(&mut self, next: u8, d: &[u8]) -> Vec<u8> {
        let (from, to) = (u16::from_be_bytes([d[0], d[1]]), u16::from_be_bytes([d[2], d[3]]));
        let i = self.inner.iter().rposition(|s| (from, to) == (s.uc, s.ps) || (from, to) == (s.us, s.pc)).expect("no SA for these ports");
        let s = &mut self.inner[i];
        let h = if to == s.ps { &mut s.to_ps } else { &mut s.to_pc };
        h.seq += 1;
        let mut m = [h.spi.to_be_bytes(), h.seq.to_be_bytes()].concat();
        let (block, ck) = (match self.style.ealg { "aes-cbc" => 16, "des-ede3-cbc" => 8, _ => 4 }, s.ck.clone());
        let mut p = d.to_vec();
        let pad = (block - (p.len() + 2) % block) % block;
        p.extend((1..=pad).map(|x| x as u8));
        p.extend([pad as u8, next]);
        match self.style.ealg {
            "aes-cbc" => { let iv = rnd(16); m.extend(&iv); m.extend(super::ike::aes_cbc(&ck, &iv, &p, true)) }
            "des-ede3-cbc" => { let iv = rnd(8); m.extend(&iv); m.extend(des3(&Self::ck3(&ck), &iv, &p, true)) }
            _ => m.extend(p),
        }
        let ik = self.inner[i].ik.clone();
        let mac = self.mac(&ik, &m);
        m.extend(mac);
        ipv6(&self.t.address, &self.t.pcscf(), 50, &m)
    }

    /// Returns next header and payload.
    fn unprotect(&mut self, m: &[u8]) -> (u8, Vec<u8>) {
        let spi = u32::from_be_bytes(m[..4].try_into().unwrap());
        let i = self.inner.iter().position(|s| s.spi_uc == spi || s.spi_us == spi).expect("inner ESP with an unknown SPI");
        let (ik, ck) = (self.inner[i].ik.clone(), self.inner[i].ck.clone());
        let n = m.len() - 12;
        assert_eq!(self.mac(&ik, &m[..n]), m[n..], "inner ESP integrity");
        let p = match self.style.ealg {
            "aes-cbc" => super::ike::aes_cbc(&ck, &m[8..24], &m[24..n], false),
            "des-ede3-cbc" => des3(&Self::ck3(&ck), &m[8..16], &m[16..n], false),
            _ => m[8..n].to_vec(),
        };
        let (next, pad) = (p[p.len() - 1], p[p.len() - 2] as usize);
        let d = p[..p.len() - 2 - pad].to_vec();
        let s = &self.inner[i];
        let ports = (u16::from_be_bytes([d[0], d[1]]), u16::from_be_bytes([d[2], d[3]]));
        let right = if spi == s.spi_uc { (s.ps, s.uc) } else { (s.pc, s.us) };
        assert_eq!(ports, right, "a message on the wrong SA: a real phone would drop it");
        (next, d)
    }

    // ---- packets ----

    pub fn send_ip(&mut self, lab: &mut Lab, packet: &[u8]) {
        let mut parts = vec![packet.to_vec()];
        // the tunnel's MTU, or on LTE the network's (the SMF's mtu)
        if packet.len() > if self.lte { 1450 } else { 1280 } {
            let id = rnd(4);
            let n = packet[40..].len().div_ceil(1200);
            parts = packet[40..].chunks(1200).enumerate().map(|(i, c)| {
                let f = [&[packet[6], 0], &((i * 1200) as u16 | (i + 1 < n) as u16).to_be_bytes()[..], &id, c].concat();
                ipv6(&self.t.address, &self.t.pcscf(), 44, &f)
            }).collect();
        }
        for p in parts {
            self.transmit(lab, &p);
        }
    }

    /// Sends one packet over whichever network we're on.
    fn transmit(&mut self, lab: &mut Lab, p: &[u8]) {
        if self.lte {
            lab.from_lte(p);
            return self.from_lte(lab);
        }
        let m = self.t.wrap(p);
        for g in lab.send(phone_addr(self.n), true, m) {
            self.incoming(lab, vec![g]);
        }
    }

    fn from_lte(&mut self, lab: &mut Lab) {
        for p in lab.to_lte(self.t.address) {
            self.packet(lab, p);
        }
    }

    pub fn udp(&self, from: u16, to: (Ipv6Addr, u16), data: &[u8]) -> Vec<u8> {
        let mut u = [from.to_be_bytes(), to.1.to_be_bytes(), ((8 + data.len()) as u16).to_be_bytes(), [0, 0]].concat();
        u.extend(data);
        let c = csum(&self.t.address, &to.0, 17, &u);
        u[6..8].copy_from_slice(&if c == 0 { 0xffff } else { c }.to_be_bytes());
        ipv6(&self.t.address, &to.0, 17, &u)
    }

    pub fn send_rtp(&mut self, lab: &mut Lab, from: u16, to: (Ipv6Addr, u16), data: &[u8]) {
        let p = self.udp(from, to, data);
        self.send_ip(lab, &p);
    }

    /// Takes in whatever the server sent.
    pub fn pump(&mut self, lab: &mut Lab) {
        for _ in 0..10 {
            let got = lab.drain(phone_addr(self.n));
            if got.is_empty() {
                break;
            }
            self.incoming(lab, got);
        }
        self.from_lte(lab);
        self.run_tcp(lab);
    }

    fn incoming(&mut self, lab: &mut Lab, got: Vec<(bool, Vec<u8>)>) {
        for (_, d) in got {
            if d[..4] == [0; 4] {
                let (_, reply) = self.t.answer(&d[4..]);
                lab.send(phone_addr(self.n), true, reply);
                continue;
            }
            let p = self.t.unwrap(&d).unwrap();
            self.packet(lab, p);
        }
    }

    /// An IPv6 packet for us.
    fn packet(&mut self, lab: &mut Lab, p: Vec<u8>) {
        assert!(p.len() <= 1280, "an inner packet of {} bytes", p.len());
        if p[6] == 58 && p.get(40) == Some(&134) {
            return; // a Router Advertisement: only the MTU, which we keep to anyway
        }
        if p[6] == 58 && p.get(40) == Some(&2) && p.len() >= 40 + 8 + 48 {
            assert_eq!(csum(&Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).unwrap()), &self.t.address, 58, &p[40..]), 0, "checksum");
            let mtu = u32::from_be_bytes(p[44..48].try_into().unwrap());
            let q = &p[48..];
            self.too_big.push((mtu, u16::from_be_bytes([q[40], q[41]]), u16::from_be_bytes([q[42], q[43]])));
            return;
        }
        assert_eq!(u16::from_be_bytes([p[4], p[5]]) as usize, p.len() - 40);
        assert_eq!(p[8..24], self.t.pcscf().octets());
        assert_eq!(p[24..40], self.t.address.octets());
        let (mut next, mut d) = (p[6], p[40..].to_vec());
        if next == 44 {
            let off = u16::from_be_bytes([d[2], d[3]]);
            let list = self.frags.entry(d[4..8].try_into().unwrap()).or_default();
            list.push(((off & !7) as usize, off & 1 == 1, d[8..].to_vec()));
            list.sort();
            let mut all = vec![];
            let mut whole = false;
            for (o, more, part) in list.iter() {
                if *o == all.len() {
                    all.extend(part);
                    whole = !more;
                }
            }
            if !whole {
                return;
            }
            (next, d) = (d[0], all);
        }
        let protected = next == 50;
        if protected {
            if self.evil && !self.inner.iter().any(|s| d[..4] == s.spi_uc.to_be_bytes() || d[..4] == s.spi_us.to_be_bytes()) {
                return;
            }
            (next, d) = self.unprotect(&d);
        }
        assert_eq!(csum(&self.t.pcscf(), &self.t.address, next, &d), 0, "checksum");
        let (from, to) = (u16::from_be_bytes([d[0], d[1]]), u16::from_be_bytes([d[2], d[3]]));
        match next {
            6 => {
                self.tcp.dev.rx.push_back(ipv6(&self.t.pcscf(), &self.t.address, 6, &d));
                self.run_tcp(lab);
            }
            17 if protected || from == 5060 => {
                if self.lose > 0 {
                    self.lose -= 1;
                    return;
                }
                self.got.push_back(Sip::parse(&d[8..], false));
            }
            17 => self.rtp.push_back((from, to, d[8..].to_vec())),
            x => panic!("protocol {x}"),
        }
    }

    fn run_tcp(&mut self, lab: &mut Lab) {
        // keep listening on the server port
        let us = self.sec().map(|s| s.us);
        if let (Some(h), Some(us)) = (self.tcp.listener, us) {
            if !self.tcp.socks.get::<tcp::Socket>(h).is_listening() {
                let mut l = sock();
                l.listen(us).unwrap();
                self.tcp.listener = Some(self.tcp.socks.add(l));
            }
        }
        let now = Instant::from_millis(lab.now as i64);
        for _ in 0..50 {
            self.tcp.iface.poll(now, &mut self.tcp.dev, &mut self.tcp.socks);
            let out: Vec<Vec<u8>> = self.tcp.dev.tx.drain(..).collect();
            if out.is_empty() {
                break;
            }
            for p in out {
                let d = p[40..].to_vec();
                let to = u16::from_be_bytes([d[2], d[3]]);
                let p = if to == 5060 { p } else { self.protect(6, &d) };
                self.transmit(lab, &p);
            }
        }
        let handles: Vec<SocketHandle> = self.tcp.socks.iter().map(|x| x.0).collect();
        for h in handles {
            let s = self.tcp.socks.get_mut::<tcp::Socket>(h);
            let buf = self.tcp.buf.entry(h).or_default();
            while s.can_recv() {
                buf.extend(s.recv(|b| (b.len(), b.to_vec())).unwrap());
            }
            while let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..i]).to_string();
                let n: usize = head.split("\r\n").find_map(|l| l.strip_prefix("Content-Length: ")).unwrap().parse().unwrap();
                if buf.len() < i + 4 + n {
                    break;
                }
                let m: Vec<u8> = buf.drain(..i + 4 + n).collect();
                self.got.push_back(Sip::parse(&m, true));
            }
        }
    }

    // ---- SIP ----

    fn sec(&self) -> Option<&Inner> {
        self.inner.iter().rev().find(|s| s.active)
    }

    pub fn via(&self, tcp: bool) -> String {
        let port = match self.sec() {
            Some(s) if self.style.via_uc => s.uc,
            Some(s) => s.us,
            None => 5060,
        };
        format!("SIP/2.0/{} [{}]:{port};branch=z9hG4bK{}", if tcp { "TCP" } else { "UDP" }, self.me(), token())
    }

    pub fn contact(&self) -> String {
        let port = self.sec().map_or(5060, |s| s.us);
        format!("<sip:{}@[{}]:{port}>", self.t.sim.imsi, self.me())
    }

    /// Sends a SIP message the way this phone sends requests.
    pub fn send_sip(&mut self, lab: &mut Lab, m: &str, body: &[u8]) {
        let data = [m.as_bytes(), body].concat();
        let Some((uc, ps)) = self.sec().map(|s| (s.uc, s.ps)).or(Some((5060, 5060))) else { return };
        if self.style.tcp {
            return self.send_tcp(lab, uc, ps, &data);
        }
        let p = self.udp(uc, (self.t.pcscf(), ps), &data);
        let p = if ps == 5060 { p } else { self.protect(17, &p[40..]) };
        self.send_ip(lab, &p);
        self.pump(lab);
    }

    fn send_tcp(&mut self, lab: &mut Lab, from: u16, to: u16, data: &[u8]) {
        let dst = self.t.pcscf();
        let ok = self.tcp.client.is_some_and(|h| {
            let s = self.tcp.socks.get::<tcp::Socket>(h);
            s.may_send() && s.remote_endpoint().unwrap().port == to && s.local_endpoint().unwrap().port == from
        });
        if !ok {
            assert!(!self.no_new_connections, "the connection was closed");
            let mut s = sock();
            let from = if to == 5060 { 40000 + u16::from_be_bytes(rnd(2).try_into().unwrap()) % 20000 } else { from };
            s.connect(self.tcp.iface.context(), (IpAddress::Ipv6(dst), to), from).unwrap();
            self.tcp.client = Some(self.tcp.socks.add(s));
            self.run_tcp(lab);
        }
        let s = self.tcp.socks.get_mut::<tcp::Socket>(self.tcp.client.unwrap());
        assert!(s.may_send(), "TCP connection to port {to}: {}", s.state());
        assert_eq!(s.send_slice(data).unwrap(), data.len());
        self.run_tcp(lab);
        self.pump(lab);
    }

    /// Answers a request: over TCP on the connection it came on, over UDP to its Via.
    pub fn respond(&mut self, lab: &mut Lab, req: &Sip, code: u16, reason: &str, extra: &str, body: &[u8]) {
        let mut m = format!("SIP/2.0 {code} {reason}\r\n");
        for (n, v) in &req.headers {
            let tagged = n == "To" && code > 100 && !v.contains(";tag=");
            if ["Via", "From", "To", "Call-ID", "CSeq", "Record-Route"].contains(&&n[..]) {
                m += &format!("{n}: {v}{}\r\n", if tagged { format!(";tag=ue{}", self.n) } else { String::new() });
            }
        }
        m += &format!("{extra}Content-Length: {}\r\n\r\n", body.len());
        let data = [m.as_bytes(), body].concat();
        if req.tcp {
            let hs: Vec<SocketHandle> = self.tcp.socks.iter().map(|x| x.0).collect();
            let us = self.sec().map_or(5060, |s| s.us);
            let h = hs.into_iter().find(|h| {
                let s = self.tcp.socks.get::<tcp::Socket>(*h);
                s.may_send() && s.local_endpoint().is_some_and(|e| e.port == us)
            }).or(self.tcp.client).unwrap();
            self.tcp.socks.get_mut::<tcp::Socket>(h).send_slice(&data).unwrap();
            self.run_tcp(lab);
        } else if let Some((uc, ps)) = self.sec().map(|s| (s.uc, s.ps)) {
            let via = req.get("Via");
            assert!(via.contains(&format!("]:{ps};")), "Via has our server port: {via}");
            let p = self.udp(uc, (self.t.pcscf(), ps), &data);
            let p = self.protect(17, &p[40..]);
            self.send_ip(lab, &p);
        } else {
            let p = self.udp(5060, (self.t.pcscf(), 5060), &data);
            self.send_ip(lab, &p);
        }
        self.pump(lab);
    }

    /// The next message, which must exist.
    pub fn next(&mut self, lab: &mut Lab) -> Sip {
        self.pump(lab);
        self.got.pop_front().unwrap_or_else(|| panic!("phone {} got nothing", self.number))
    }

    pub fn quiet(&mut self, lab: &mut Lab) -> bool {
        self.pump(lab);
        self.got.is_empty()
    }

    /// Text of a request up to and without Content-Length.
    pub fn request(&mut self, method: &str, uri: &str, to: &str) -> String {
        self.cseq += 1;
        let route = match self.service_route.is_empty() {
            true => String::new(),
            false => format!("Route: <sip:[{}]:{};lr>,{}\r\n", self.t.pcscf(), self.sec().map_or(5060, |s| s.ps), self.service_route),
        };
        format!(
            "{method} {uri} SIP/2.0\r\nVia: {}\r\nMax-Forwards: 70\r\n{route}From: <sip:{}@{DOMAIN}>;tag=t{}\r\nTo: {to}\r\nCall-ID: {}\r\nCSeq: {} {method}\r\nP-Preferred-Identity: <sip:{}@{DOMAIN}>\r\n",
            self.via(self.style.tcp), self.number, self.n, self.call_id, self.cseq, self.number
        )
    }

    /// REGISTER until it succeeds or fails for good.
    pub fn register(&mut self, lab: &mut Lab) -> Sip {
        self.inner.iter_mut().for_each(|s| s.active = false);
        let mut authz = format!("Digest username=\"{}@{DOMAIN}\",realm=\"{DOMAIN}\",uri=\"sip:{DOMAIN}\",nonce=\"\",response=\"\"", self.t.sim.imsi);
        let mut verify = String::new();
        for _ in 0..4 {
            let port = |p: &[u8]| 30000 + u16::from_be_bytes([p[0], p[1]]) % 20000;
            let pending = self.inner.last().filter(|s| s.active).is_some();
            let (spi_uc, spi_us, uc, us) = match self.inner.last().filter(|_| pending) {
                Some(s) => (s.spi_uc, s.spi_us, s.uc, s.us),
                None if self.same_ports => {
                    let s = self.inner.last().unwrap();
                    (s.spi_uc ^ 1 << 20, s.spi_us ^ 1 << 20, s.uc, s.us)
                }
                None => (u32::from_be_bytes(rnd(4).try_into().unwrap()) | 256, u32::from_be_bytes(rnd(4).try_into().unwrap()) | 256, port(&rnd(2)), port(&rnd(2))),
            };
            let m = self.register_text(3600, &authz, &if self.style.sec {
                format!("Require: sec-agree\r\nProxy-Require: sec-agree\r\nSecurity-Client: ipsec-3gpp;alg=hmac-sha-2-512;ealg=aes-gmac;prot=esp;mod=trans;spi-c=1;spi-s=2;port-c=3;port-s=4,ipsec-3gpp;alg={};ealg={};prot=esp;mod=trans;spi-c={spi_uc};spi-s={spi_us};port-c={uc};port-s={us}\r\n{verify}", self.style.alg, self.style.ealg)
            } else { String::new() });
            self.send_sip(lab, &m, &[]);
            let r = self.next(lab);
            if r.code() != 401 {
                if r.code() == 200 {
                    self.associated = r.get("P-Associated-URI").into();
                    self.service_route = r.get("Service-Route").into();
                    // as phones do: the route says how to reach the network from now on
                    if self.service_route.contains(";transport=tcp") {
                        self.style.tcp = true;
                    }
                }
                return r;
            }
            let www = r.get("WWW-Authenticate").to_string();
            assert!(www.contains("algorithm=AKAv1-MD5") && !www.contains(",ck=") && !www.contains(",ik="));
            let nonce = www.split("nonce=\"").nth(1).unwrap().split('"').next().unwrap();
            let raw = B64.decode(nonce).unwrap();
            let head = format!("Digest username=\"{}@{DOMAIN}\",realm=\"{DOMAIN}\",uri=\"sip:{DOMAIN}\",nonce=\"{nonce}\",algorithm=AKAv1-MD5", self.t.sim.imsi);
            match self.t.sim.authenticate(&raw[..16], &raw[16..32]) {
                Answer::BadMac => panic!("bad MAC in AUTN"),
                Answer::Sync { auts } => {
                    authz = format!("{head},response=\"\",auts=\"{}\"", B64.encode(auts));
                }
                Answer::Ok { res, ck, ik } => {
                    let a1 = md5hex(&[format!("{}@{DOMAIN}:{DOMAIN}:", self.t.sim.imsi).as_bytes(), &res].concat());
                    let a2 = md5hex(format!("REGISTER:sip:{DOMAIN}").as_bytes());
                    let d = md5hex(format!("{a1}:{nonce}:00000001:abcdef:auth:{a2}").as_bytes());
                    authz = format!("{head},qop=auth,nc=00000001,cnonce=\"abcdef\",response=\"{d}\"");
                    if self.style.sec {
                        let sec = r.get("Security-Server").to_string();
                        verify = format!("Security-Verify: {sec}\r\n");
                        let f = |n: &str| sec.split(';').find_map(|p| p.trim().strip_prefix(n)).unwrap().parse::<u32>().unwrap();
                        assert!(sec.contains(&format!("alg={}", self.style.alg)) && sec.contains(&format!("ealg={}", self.style.ealg)));
                        self.inner.push(Inner {
                            ck, ik, uc, us, pc: f("port-c=") as u16, ps: f("port-s=") as u16, spi_uc, spi_us,
                            to_ps: Half { spi: f("spi-s="), seq: 0 }, to_pc: Half { spi: f("spi-c="), seq: 0 }, active: true,
                        });
                        let mut l = sock();
                        l.listen(us).unwrap();
                        self.tcp.listener = Some(self.tcp.socks.add(l));
                    }
                }
            }
        }
        panic!("never registered");
    }

    pub fn register_text(&mut self, expires: u32, authz: &str, extra: &str) -> String {
        let to = format!("<sip:{}@{DOMAIN}>", self.t.sim.imsi);
        let route = std::mem::take(&mut self.service_route);
        let mut m = self.request("REGISTER", &format!("sip:{DOMAIN}"), &to);
        self.service_route = route;
        m = m.lines().filter(|l| !l.starts_with("P-Preferred")).map(|l| format!("{l}\r\n")).collect();
        m += &format!("Contact: {};+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\";+g.3gpp.smsip\r\nExpires: {expires}\r\nAuthorization: {authz}\r\nSupported: path,sec-agree\r\n{extra}Content-Length: 0\r\n\r\n", self.contact());
        m
    }

    /// Forgets its TCP connections without a word.
    pub fn hang_up(&mut self) {
        let handles: Vec<SocketHandle> = self.tcp.socks.iter().map(|x| x.0).collect();
        for h in handles {
            self.tcp.socks.remove(h);
        }
        (self.tcp.client, self.tcp.listener) = (None, None);
        self.tcp.buf.clear();
    }

    /// Like `register`, but over the SA it already has, with no challenge expected.
    pub fn refresh(&mut self, lab: &mut Lab, expires: u32) -> Sip {
        let m = self.register_text(expires, &format!("Digest username=\"{}@{DOMAIN}\",realm=\"{DOMAIN}\",uri=\"sip:{DOMAIN}\",nonce=\"\",response=\"\"", self.t.sim.imsi), "");
        self.send_sip(lab, &m, &[]);
        self.next(lab)
    }
}

pub fn token() -> String {
    rnd(8).iter().map(|b| format!("{b:02x}")).collect()
}

/// The network card of the phone's TCP.
#[derive(Default)]
struct Wire {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl smoltcp::phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl smoltcp::phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}

impl Device for Wire {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        self.rx.pop_front().map(|p| (Rx(p), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1200;
        c
    }
}
