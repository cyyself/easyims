//! The phone's network inside the tunnel: IPv6, UDP, TCP (smoltcp), fragments, and the
//! transport-mode ESP of sec-agree (TS 33.203) between the phone and the P-CSCF.

use crate::epdg::esp::{Inbound, Outbound};
use crate::base::ip;
use crate::ims::net::{take_message, Frame, SecOffer};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv6Addr;

type Time = u64;

/// Our half of Security-Client, chosen before the network answers.
#[derive(Clone, Debug)]
pub struct Offer {
    pub spi_uc: u32,
    pub spi_us: u32,
    pub uc: u16,
    pub us: u16,
}

/// What we offer, best first.
const ALGS: [(&str, &str); 4] = [("hmac-sha-1-96", "aes-cbc"), ("hmac-sha-1-96", "null"), ("hmac-md5-96", "aes-cbc"), ("hmac-md5-96", "null")];

impl Offer {
    pub fn new() -> Offer {
        let port = || 20000 + (crate::base::crypto::random_spi() % 40000) as u16;
        let uc = port();
        let mut us = port();
        while us == uc {
            us = port();
        }
        Offer { spi_uc: crate::base::crypto::random_spi(), spi_us: crate::base::crypto::random_spi(), uc, us }
    }

    pub fn header(&self) -> String {
        ALGS.iter().map(|(alg, ealg)| {
            format!("ipsec-3gpp;alg={alg};ealg={ealg};prot=esp;mod=trans;spi-c={};spi-s={};port-c={};port-s={}", self.spi_uc, self.spi_us, self.uc, self.us)
        }).collect::<Vec<_>>().join(", ")
    }

    /// The SAs for what the P-CSCF chose (its Security-Server). None if it isn't something we
    /// offered.
    pub fn agree(&self, server: &str, ck: &[u8; 16], ik: &[u8; 16]) -> Option<SecAgree> {
        let p = |n: &str| crate::ims::sip::param(server, n).map(|v| v.to_string());
        let num = |n: &str| p(n).and_then(|v| v.parse::<u32>().ok());
        let (spi_pc, spi_ps) = (num("spi-c")?, num("spi-s")?);
        let (pc, ps) = (u16::try_from(num("port-c")?).ok()?, u16::try_from(num("port-s")?).ok()?);
        let (alg, ealg) = (p("alg")?, p("ealg").unwrap_or_else(|| "null".into()));
        if !ALGS.contains(&(&alg[..], &ealg[..])) {
            return None;
        }
        let o = SecOffer { alg, ealg, spi_uc: self.spi_uc, spi_us: self.spi_us, port_uc: self.uc, port_us: self.us };
        let keys = o.keys(ck, ik)?;
        Some(SecAgree {
            uc: self.uc, us: self.us, pc, ps,
            to_ps: Outbound::new(spi_ps, keys.clone()),
            to_pc: Outbound::new(spi_pc, keys.clone()),
            at_uc: Inbound::new(self.spi_uc, keys.clone()),
            at_us: Inbound::new(self.spi_us, keys),
        })
    }
}

/// One sec-agree set: four SAs between our ports (uc, us) and the P-CSCF's (pc, ps).
pub struct SecAgree {
    pub uc: u16,
    pub us: u16,
    pub pc: u16,
    pub ps: u16,
    to_ps: Outbound,
    to_pc: Outbound,
    at_uc: Inbound,
    at_us: Inbound,
}

/// Where a SIP message came from, so an answer can go back the same way.
#[derive(Clone, Debug, PartialEq)]
pub struct Origin {
    pub tcp: Option<SocketHandle>,
    /// Our port and theirs.
    pub local: u16,
    pub remote: u16,
}

pub struct Net {
    pub me: Ipv6Addr,
    pub pcscf: Ipv6Addr,
    /// Sec-agree sets, newest last. The one before stays, so late messages still work.
    sec: Vec<SecAgree>,
    dev: Wire,
    iface: Interface,
    socks: SocketSet<'static>,
    /// TCP connections and what they've received that isn't a whole message yet.
    conns: HashMap<SocketHandle, Vec<u8>>,
    /// What waits to be sent on a connection that isn't open yet, or is full.
    pending: HashMap<SocketHandle, Vec<u8>>,
    listener: Option<(SocketHandle, u16)>,
    frags: ip::Reassembler,
    /// IPv6 packets for the tunnel.
    pub out: VecDeque<Vec<u8>>,
    pub sip: VecDeque<(Origin, Vec<u8>)>,
    /// UDP that isn't SIP: (our port, their address and port, data).
    pub udp: VecDeque<(u16, Ipv6Addr, u16, Vec<u8>)>,
}

fn sock() -> tcp::Socket<'static> {
    let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 65536]), tcp::SocketBuffer::new(vec![0; 65536]));
    s.set_ack_delay(None);
    s.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
    s
}

impl Net {
    pub fn new(me: Ipv6Addr, pcscf: Ipv6Addr, now: Time) -> Net {
        let mut dev = Wire::default();
        let mut c = Config::new(HardwareAddress::Ip);
        c.random_seed = u64::from_be_bytes(crate::base::crypto::random());
        let mut iface = Interface::new(c, &mut dev, Instant::from_millis(now as i64));
        iface.update_ip_addrs(|a| a.push(IpCidr::new(IpAddress::Ipv6(me), 64)).unwrap());
        iface.routes_mut().add_default_ipv6_route(me).unwrap();
        Net {
            me, pcscf, sec: vec![], dev, iface, socks: SocketSet::new(vec![]), conns: HashMap::new(), pending: HashMap::new(), listener: None,
            frags: ip::Reassembler::default(), out: VecDeque::new(), sip: VecDeque::new(), udp: VecDeque::new(),
        }
    }

    pub fn sec(&self) -> Option<&SecAgree> {
        self.sec.last()
    }

    /// Starts using a new sec-agree set, and listens for TCP on its server port.
    pub fn add_sec(&mut self, s: SecAgree) {
        let us = s.us;
        self.sec.push(s);
        if self.sec.len() > 2 {
            self.sec.remove(0);
        }
        if let Some((h, _)) = self.listener.take() {
            self.socks.remove(h);
            self.conns.remove(&h);
        }
        self.listen(us);
    }

    /// A port of ours that sec-agree protects: what reaches it from the P-CSCF must be ESP.
    fn protected(&self, port: u16) -> bool {
        self.sec.iter().any(|s| port == s.uc || port == s.us)
    }

    fn listen(&mut self, port: u16) {
        let mut l = sock();
        if l.listen(port).is_ok() {
            let h = self.socks.add(l);
            self.conns.insert(h, vec![]);
            self.listener = Some((h, port));
        }
    }

    // ---- sending

    fn emit(&mut self, dst: Ipv6Addr, next: u8, payload: &[u8]) {
        self.out.extend(ip::fragment(ip::build(self.me, dst, next, payload)));
    }

    /// Sends a UDP or TCP segment to the P-CSCF, protected if its ports belong to a set.
    fn to_pcscf(&mut self, next: u8, seg: &[u8]) {
        let (from, to) = (u16::from_be_bytes([seg[0], seg[1]]), u16::from_be_bytes([seg[2], seg[3]]));
        let dst = self.pcscf;
        let sa = self.sec.iter_mut().rev().find_map(|s| match (from, to) {
            (f, t) if (f, t) == (s.uc, s.ps) => Some(&mut s.to_ps),
            (f, t) if (f, t) == (s.us, s.pc) => Some(&mut s.to_pc),
            _ => None,
        });
        match sa {
            Some(sa) => {
                if let Some(m) = sa.seal(next, seg) {
                    self.emit(dst, ip::ESP, &m);
                }
            }
            None => self.emit(dst, next, seg),
        }
    }

    pub fn send_udp(&mut self, from: u16, to: (Ipv6Addr, u16), data: &[u8]) {
        let p = ip::udp((self.me, from), to, data);
        if to.0 == self.pcscf {
            self.to_pcscf(ip::UDP, &p[40..]);
        } else {
            self.out.extend(ip::fragment(p));
        }
    }

    /// Sends a SIP request to the P-CSCF on the client SA, over TCP or UDP.
    pub fn send_request(&mut self, now: Time, data: &[u8], tcp: bool) {
        let (from, to) = self.sec().map_or((5060, 5060), |s| (s.uc, s.ps));
        if tcp {
            self.send_tcp(now, from, to, data);
        } else {
            self.send_udp(from, (self.pcscf, to), data);
        }
    }

    /// Answers on the connection a request came on, or to its ports over UDP.
    pub fn send_response(&mut self, now: Time, o: &Origin, data: &[u8]) {
        if let Some(h) = o.tcp.filter(|h| self.conns.contains_key(h)) {
            if self.socks.get::<tcp::Socket>(h).may_send() {
                self.pending.entry(h).or_default().extend_from_slice(data);
                return self.poll(now);
            }
        }
        if o.tcp.is_some() || data.len() > 1300 {
            return self.send_tcp(now, o.local, o.remote, data);
        }
        self.send_udp(o.local, (self.pcscf, o.remote), data);
    }

    fn send_tcp(&mut self, now: Time, from: u16, to: u16, data: &[u8]) {
        let existing = self.conns.keys().copied().find(|h| {
            let s = self.socks.get::<tcp::Socket>(*h);
            s.may_send() && s.local_endpoint().is_some_and(|e| e.port == from) && s.remote_endpoint().is_some_and(|e| e.port == to)
        });
        let h = match existing {
            Some(h) => h,
            None => {
                let from = if from == 5060 { 40000 + (crate::base::crypto::random_spi() % 20000) as u16 } else { from };
                let mut s = sock();
                if s.connect(self.iface.context(), (IpAddress::Ipv6(self.pcscf), to), from).is_err() {
                    return;
                }
                let h = self.socks.add(s);
                self.conns.insert(h, vec![]);
                h
            }
        };
        self.pending.entry(h).or_default().extend_from_slice(data);
        self.poll(now);
    }

    // ---- receiving

    /// An IPv6 packet from the tunnel.
    pub fn receive(&mut self, now: Time, packet: Vec<u8>) {
        let Some(packet) = self.frags.receive(now, packet) else { return };
        let Some(p) = ip::parse(&packet) else { return };
        if p.dst != self.me {
            return;
        }
        let (src, mut next, mut d) = (p.src, p.next, p.payload.to_vec());
        if next == ip::ESP {
            if src != self.pcscf {
                return;
            }
            let Some((n, inner)) = self.sec.iter_mut().rev().find_map(|s| s.at_uc.open(&d).or_else(|| s.at_us.open(&d))).map(|x| (x.0, x.1)) else { return };
            (next, d) = (n, inner);
        }
        // once there are SAs, SIP from the P-CSCF in the clear is refused
        let clear = src == self.pcscf && p.next != ip::ESP && !self.sec.is_empty();
        match next {
            ip::UDP => {
                let q = ip::Packet { src, dst: self.me, next, payload: &d };
                let Some((from, to, data)) = ip::parse_udp(&q) else { return };
                let sip = src == self.pcscf && (p.next == ip::ESP || from == 5060 || to == 5060);
                if sip && clear {
                    return;
                }
                if sip {
                    self.sip.push_back((Origin { tcp: None, local: to, remote: from }, data.to_vec()));
                } else {
                    self.udp.push_back((to, src, from, data.to_vec()));
                }
            }
            ip::TCP => {
                if clear && d.len() >= 4 && self.protected(u16::from_be_bytes([d[2], d[3]])) {
                    return;
                }
                // smoltcp checks the TCP checksum
                self.dev.rx.push_back(ip::build(src, self.me, ip::TCP, &d));
                self.poll(now);
            }
            ip::ICMP6 => {
                if let Some(r) = ip::echo_reply(&ip::Packet { src, dst: self.me, next, payload: &d }) {
                    self.out.extend(ip::fragment(r));
                }
            }
            _ => {}
        }
    }

    /// Runs TCP: sends what it has to, collects whole SIP messages.
    pub fn poll(&mut self, now: Time) {
        let t = Instant::from_millis(now as i64);
        for _ in 0..64 {
            for (h, data) in self.pending.iter_mut() {
                let s = self.socks.get_mut::<tcp::Socket>(*h);
                if s.may_send() && !data.is_empty() {
                    if let Ok(n) = s.send_slice(data) {
                        data.drain(..n);
                    }
                }
            }
            self.pending.retain(|_, d| !d.is_empty());
            self.iface.poll(t, &mut self.dev, &mut self.socks);
            let out: Vec<Vec<u8>> = self.dev.tx.drain(..).collect();
            if out.is_empty() {
                break;
            }
            for p in out {
                let Some(q) = ip::parse(&p) else { continue };
                if q.dst == self.pcscf && q.payload.len() >= 4 {
                    let seg = q.payload.to_vec();
                    self.to_pcscf(q.next, &seg);
                } else {
                    self.out.extend(ip::fragment(p.clone()));
                }
            }
        }
        let listener = self.listener.map(|l| l.0);
        let hs: Vec<SocketHandle> = self.conns.keys().copied().collect();
        for h in hs {
            let s = self.socks.get_mut::<tcp::Socket>(h);
            let (local, remote) = (s.local_endpoint().map_or(0, |e| e.port), s.remote_endpoint().map_or(0, |e| e.port));
            // a connection in the clear carries no SIP once there are SAs
            let clear = !self.sec.is_empty() && !self.sec.iter().any(|x| local == x.uc || local == x.us);
            let buf = self.conns.get_mut(&h).unwrap();
            while s.can_recv() {
                let _ = s.recv(|b| {
                    buf.extend_from_slice(b);
                    (b.len(), ())
                });
            }
            let mut got = false;
            loop {
                match take_message(buf) {
                    Frame::Message(_) if clear => {}
                    Frame::Message(m) => {
                        got = true;
                        self.sip.push_back((Origin { tcp: Some(h), local, remote }, m));
                    }
                    Frame::Ping => {}
                    Frame::Partial => break,
                    Frame::Bad => {
                        buf.clear();
                        s.abort();
                        break;
                    }
                }
            }
            // the P-CSCF closed its side: close ours once our answers are out
            if s.state() == tcp::State::CloseWait && !got && s.send_queue() == 0 && !self.pending.contains_key(&h) {
                s.close();
            }
            if !s.is_open() && Some(h) != listener {
                self.socks.remove(h);
                self.conns.remove(&h);
                self.pending.remove(&h);
            }
        }
        // a listener that took a connection is that connection now: listen again
        if let Some((h, port)) = self.listener {
            if !self.socks.get::<tcp::Socket>(h).is_listening() {
                self.listen(port);
            }
        }
    }
}

/// The network card under smoltcp.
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
        // room for inner ESP inside the 1280 of the tunnel
        c.max_transmission_unit = 1200;
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1);
    const PCSCF: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

    fn sa() -> SecAgree {
        let server = "ipsec-3gpp;alg=hmac-sha-1-96;ealg=null;prot=esp;mod=trans;spi-c=1001;spi-s=1002;port-c=5100;port-s=5101";
        Offer::new().agree(server, &[1; 16], &[2; 16]).unwrap()
    }

    #[test]
    fn clear_sip_refused_once_protected() {
        let mut n = Net::new(ME, PCSCF, 0);
        let clear = ip::udp((PCSCF, 5060), (ME, 5060), b"SIP/2.0 401 Unauthorized\r\n\r\n");
        n.receive(0, clear.clone());
        assert_eq!(n.sip.drain(..).count(), 1);
        n.add_sec(sa());
        n.receive(1, clear);
        assert!(n.sip.is_empty());
    }

    /// Carries packets both ways until both are quiet.
    fn pump(a: &mut Net, b: &mut Net, now: &mut u64) {
        for _ in 0..50 {
            *now += 10;
            a.poll(*now);
            b.poll(*now);
            let (x, y): (Vec<_>, Vec<_>) = (a.out.drain(..).collect(), b.out.drain(..).collect());
            if x.is_empty() && y.is_empty() {
                return;
            }
            x.into_iter().for_each(|p| b.receive(*now, p));
            y.into_iter().for_each(|p| a.receive(*now, p));
        }
    }

    #[test]
    fn closed_by_the_peer_closes_here() {
        let mut now = 0;
        let (mut a, mut b) = (Net::new(ME, PCSCF, now), Net::new(PCSCF, ME, now));
        b.listen(5060);
        a.send_request(now, b"OPTIONS sip:x SIP/2.0\r\nContent-Length: 0\r\n\r\n", true);
        pump(&mut a, &mut b, &mut now);
        assert_eq!((a.sip.len(), b.sip.len(), a.conns.len()), (0, 1, 1));
        let h = b.sip[0].0.tcp.unwrap();
        b.socks.get_mut::<tcp::Socket>(h).close();
        pump(&mut a, &mut b, &mut now);
        assert!(a.conns.is_empty());
    }
}
