//! The network inside the tunnels, where our only host is the server. Applies transport-mode
//! ESP (3GPP TS 33.203) between phones and the P-CSCF, and splits traffic into SIP messages,
//! DNS and RTP. UDP is handled here; TCP by smoltcp.

use crate::base::crypto::{Cipher, Hash, Integ, Keys};
use crate::epdg::esp;
use crate::epdg::ike::Time;
use crate::base::ip;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv6Addr;

pub const SIP: u16 = 5060;
/// Our protected server port: phones send requests to it.
pub const PS: u16 = 6100;
/// Our protected client ports: we send requests from one of them. Each registration of a phone
/// gets the next one, so that old and new SAs don't have the same ports.
pub const PC: u16 = 5100;
pub const PC_COUNT: u16 = 8;
pub const RTP: std::ops::Range<u16> = 20000..60000;

const MAX_MESSAGE: usize = 65_000;
const MAX_CONNS: usize = 256;
const MAX_CONNS_PER_PHONE: usize = 8;

pub type SetId = u32;
pub type ConnId = u32;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Proto {
    Udp,
    Tcp(ConnId),
}

/// Where a SIP message came from, or goes to.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Flow {
    pub proto: Proto,
    pub peer: (Ipv6Addr, u16),
    pub port: u16,
    /// The security association that protected it.
    pub sec: Option<SetId>,
}

pub enum In {
    Sip { flow: Flow, data: Vec<u8> },
    Closed(ConnId),
    Dns { from: (Ipv6Addr, u16), data: Vec<u8> },
    Rtp { from: (Ipv6Addr, u16), port: u16, data: Vec<u8> },
}

/// The four SAs of one IMS registration. Names as in TS 33.203: u = UE, p = P-CSCF,
/// c = client port, s = server port.
pub struct SecSet {
    pub id: SetId,
    pub imsi: String,
    pub ue: Ipv6Addr,
    pub port_uc: u16,
    pub port_us: u16,
    pub port_pc: u16,
    pub spi_pc: u32,
    pub spi_ps: u32,
    rx_pc: esp::Inbound,
    rx_ps: esp::Inbound,
    tx_uc: esp::Outbound,
    tx_us: esp::Outbound,
}

/// What a phone offers in Security-Client.
pub struct SecOffer {
    pub alg: String,
    pub ealg: String,
    pub spi_uc: u32,
    pub spi_us: u32,
    pub port_uc: u16,
    pub port_us: u16,
}

impl SecOffer {
    /// Keys from CK and IK, as in TS 33.203 Annex I. None if the algorithms are unknown.
    pub fn keys(&self, ck: &[u8; 16], ik: &[u8; 16]) -> Option<Keys> {
        let (hash, ak) = match &self.alg[..] {
            "hmac-sha-1-96" => (Hash::Sha1, [&ik[..], &[0; 4]].concat()),
            "hmac-md5-96" => (Hash::Md5, ik.to_vec()),
            _ => return None,
        };
        let (cipher, ek) = match &self.ealg[..] {
            "null" => (Cipher::Null, vec![]),
            "aes-cbc" => (Cipher::AesCbc(16), ck.to_vec()),
            "des-ede3-cbc" => (Cipher::Des3, [&ck[..], &ck[..8]].concat()),
            _ => return None,
        };
        Some(Keys { cipher, integ: Some(Integ { hash, icv: 12 }), ek, ak })
    }
}

struct Conn {
    handle: SocketHandle,
    peer: (Ipv6Addr, u16),
    port: u16,
    /// The SAs it began on, and stays on.
    sec: Option<SetId>,
    rx: Vec<u8>,
    tx: VecDeque<u8>,
    last: Time,
    /// Since when it has data that the phone hasn't acknowledged.
    stuck: Option<Time>,
}

struct Queue {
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

impl Device for Queue {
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
        // smoltcp announces this less 60 bytes as its MSS, and sends no bigger segments
        c.max_transmission_unit = MSS + 40 + 20;
        c
    }
}

/// The most ESP adds to a packet with the algorithms we agree to (TS 33.203): SPI and sequence
/// number 8, AES-CBC's IV 16, padding up to 15, pad length and next header 2, HMAC-SHA-1-96 or
/// HMAC-MD5-96 12.
const ESP_MAX: usize = 8 + 16 + 15 + 2 + 12;

/// The MSS we announce for SIP over TCP: a full segment from a phone, with TCP timestamps (12)
/// and its ESP, fits in ip::MTU. Routers can't clamp it for us: the TCP header is inside ESP.
/// A phone may not allow for the ESP itself; with a bigger MSS it would split its TCP packets
/// into IP fragments too. It's fixed when the connection starts and holds after a move from
/// Wi-Fi to LTE.
pub const MSS: usize = ip::MTU - 40 - 20 - ESP_MAX - 12;
const _: () = assert!(MSS + 40 + 20 + 12 + ESP_MAX <= ip::MTU);

pub struct Net {
    server: Ipv6Addr,
    sets: Vec<SecSet>,
    next_id: u32,
    reassembler: ip::Reassembler,
    dev: Queue,
    iface: Interface,
    socks: SocketSet<'static>,
    listeners: Vec<(u16, SocketHandle)>,
    conns: HashMap<ConnId, Conn>,
    /// The SAs of the TCP packet being handled.
    current: Option<SetId>,
    pub events: VecDeque<In>,
    /// IPv6 packets for phones.
    pub out: VecDeque<Vec<u8>>,
    /// When capturing: (the phone, a packet as it would be without inner IPsec).
    pub tap: Option<VecDeque<(Ipv6Addr, Vec<u8>)>>,
    /// When each phone (by /64) was last sent a Packet Too Big.
    too_big: HashMap<[u8; 8], Time>,
}

/// At most one Packet Too Big a second for each phone: they can't be used for a flood.
const TOO_BIG_EVERY: Time = 1000;

fn at(now: Time) -> Instant {
    Instant::from_millis(now as i64)
}

fn new_socket() -> tcp::Socket<'static> {
    let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; 16384]), tcp::SocketBuffer::new(vec![0; 16384]));
    s.set_timeout(Some(Duration::from_secs(30)));
    s.set_nagle_enabled(false);
    s.set_ack_delay(None);
    s
}

impl Net {
    pub fn new(server: Ipv6Addr) -> Net {
        let mut dev = Queue { rx: VecDeque::new(), tx: VecDeque::new() };
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = u64::from_be_bytes(crate::base::crypto::random());
        let mut iface = Interface::new(cfg, &mut dev, at(0));
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv6(server), 64));
        });
        // everything goes to the tunnels; the gateway's address doesn't matter
        let _ = iface.routes_mut().add_default_ipv6_route(server);
        Net {
            server,
            sets: vec![],
            next_id: 1,
            reassembler: Default::default(),
            dev,
            iface,
            socks: SocketSet::new(vec![]),
            listeners: vec![],
            conns: HashMap::new(),
            current: None,
            events: VecDeque::new(),
            out: VecDeque::new(),
            tap: None,
            too_big: HashMap::new(),
        }
    }

    fn id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id
    }

    // ---- security associations ----

    /// SPIs of ours that aren't in use.
    fn new_spi(&self) -> u32 {
        loop {
            let s = crate::base::crypto::random_spi();
            if self.sets.iter().all(|x| x.spi_pc != s && x.spi_ps != s) {
                return s;
            }
        }
    }

    pub fn add_set(&mut self, imsi: &str, ue: Ipv6Addr, o: &SecOffer, keys: Keys) -> SetId {
        // a few per phone: the one in use, and new ones during re-registration
        let of_phone: Vec<SetId> = self.sets.iter().filter(|s| s.imsi == imsi).map(|s| s.id).collect();
        if of_phone.len() >= 4 {
            self.remove_set(of_phone[0]);
        }
        let port_pc = (PC..PC + PC_COUNT).find(|p| self.sets.iter().all(|s| s.imsi != imsi || s.port_pc != *p)).unwrap();
        let (id, spi_pc, spi_ps) = (self.id(), self.new_spi(), self.new_spi());
        self.sets.push(SecSet {
            id,
            imsi: imsi.into(),
            ue,
            port_uc: o.port_uc,
            port_us: o.port_us,
            port_pc,
            spi_pc,
            spi_ps,
            rx_pc: esp::Inbound::new(spi_pc, keys.clone()),
            rx_ps: esp::Inbound::new(spi_ps, keys.clone()),
            tx_uc: esp::Outbound::new(o.spi_uc, keys.clone()),
            tx_us: esp::Outbound::new(o.spi_us, keys),
        });
        id
    }

    pub fn remove_set(&mut self, id: SetId) {
        self.sets.retain(|s| s.id != id);
    }

    pub fn set(&self, id: SetId) -> Option<&SecSet> {
        self.sets.iter().find(|s| s.id == id)
    }

    fn protected(port: u16) -> bool {
        port == PS || (PC..PC + PC_COUNT).contains(&port)
    }

    // ---- packets ----

    /// An IPv6 packet from a phone in one of our tunnels, whose MTU is ip::MTU. Its source has
    /// been checked.
    pub fn receive(&mut self, now: Time, packet: Vec<u8>) {
        self.receive_from(now, packet, true);
    }

    /// An IPv6 packet from a phone on LTE, through the UPF. Its network's MTU is its own (the
    /// SMF's), so it gets no Packet Too Big: a phone that heeded one would split its video, and
    /// the UPF drops all but the first piece of each, which alone carry the ports that the
    /// call's bearer filter wants.
    pub fn receive_lte(&mut self, now: Time, packet: Vec<u8>) {
        self.receive_from(now, packet, false);
    }

    fn receive_from(&mut self, now: Time, packet: Vec<u8>, tunnel: bool) {
        let to_us = tunnel && packet.get(24..40) == Some(&self.server.octets()[..]);
        if to_us && packet.len() > ip::MTU {
            self.too_big(now, &packet, ip::packet_too_big);
        } else if to_us && ip::lost_first_fragment(&packet).is_some_and(|k| !self.reassembler.has_any(k)) {
            self.too_big(now, &packet, ip::too_big_reply);
        }
        let Some(packet) = self.reassembler.receive(now, packet) else { return };
        let Some(p) = ip::parse(&packet) else { return };
        if p.dst != self.server {
            return;
        }
        if let Some(t) = self.tap.as_mut().filter(|_| p.next != ip::ESP) {
            t.push_back((p.src, packet.clone()));
        }
        match p.next {
            ip::ESP => {
                let Some(spi) = p.payload.get(..4).map(|s| u32::from_be_bytes(s.try_into().unwrap())) else { return };
                let Some(s) = self.sets.iter_mut().find(|s| s.ue == p.src && (s.spi_pc == spi || s.spi_ps == spi)) else { return };
                let rx = if spi == s.spi_pc { &mut s.rx_pc } else { &mut s.rx_ps };
                let Some((next, payload, _)) = rx.open(p.payload) else { return };
                let Some((from, to)) = ports(&payload) else { return };
                if (from != s.port_uc && from != s.port_us) || (to != PS && to != s.port_pc) {
                    return;
                }
                let id = s.id;
                let inner = ip::build(p.src, p.dst, next, &payload);
                if let Some(t) = &mut self.tap {
                    t.push_back((p.src, inner.clone()));
                }
                self.transport(now, &inner, Some(id));
            }
            // protected ports are only for ESP
            ip::TCP | ip::UDP if ports(p.payload).is_some_and(|(_, to)| Self::protected(to)) => {}
            ip::ICMP6 => {
                if let (Some(r), Some(t)) = (ip::echo_reply(&p), &mut self.tap) {
                    t.push_back((p.src, r));
                }
                self.out.extend(ip::echo_reply(&p));
            }
            _ => self.transport(now, &packet, None),
        }
    }

    /// Tells a phone that sent more than ip::MTU at once to send less. The packet is still
    /// handled: this is for the next ones, which may have to cross a smaller link (LTE). Also
    /// when only the last fragment of a packet came: the others were too big for the way.
    fn too_big(&mut self, now: Time, packet: &[u8], reply: fn(&[u8]) -> Option<Vec<u8>>) {
        let phone: [u8; 8] = packet[8..16].try_into().unwrap();
        if self.too_big.get(&phone).is_some_and(|t| now < t + TOO_BIG_EVERY) {
            return;
        }
        let Some(r) = reply(packet) else { return };
        if self.too_big.len() >= 4096 {
            self.too_big.retain(|_, t| now < *t + TOO_BIG_EVERY);
        }
        self.too_big.insert(phone, now);
        if let Some(t) = &mut self.tap {
            t.push_back((ip::parse(&r).unwrap().dst, r.clone()));
        }
        self.out.push_back(r);
    }

    fn transport(&mut self, now: Time, packet: &[u8], sec: Option<SetId>) {
        let Some(p) = ip::parse(packet) else { return };
        match p.next {
            ip::TCP => {
                let Some((from, port)) = ports(p.payload) else { return };
                let same = self.conns.iter().find(|(_, c)| c.port == port && c.peer == (p.src, from));
                if let Some((id, c)) = same.map(|(id, c)| (*id, c)).filter(|(_, c)| c.sec != sec) {
                    // ports may be used again with new SAs, but for a new connection
                    if p.payload.get(13).is_none_or(|flags| flags & 0x12 != 2) {
                        return;
                    }
                    let handle = c.handle;
                    self.socks.remove(handle);
                    self.conns.remove(&id);
                    self.events.push_back(In::Closed(id));
                }
                // listening sockets are used up by connections, so keep some spare
                self.listen();
                self.dev.rx.push_back(packet.to_vec());
                self.current = sec;
                self.poll(now);
                self.current = None;
            }
            ip::UDP => {
                let Some((from, port, data)) = ip::parse_udp(&p) else { return };
                let (from, data) = ((p.src, from), data.to_vec());
                self.events.push_back(match port {
                    53 => In::Dns { from, data },
                    p if RTP.contains(&p) => In::Rtp { from, port, data },
                    p if p == SIP || Self::protected(p) => In::Sip { flow: Flow { proto: Proto::Udp, peer: from, port, sec }, data },
                    _ => return,
                });
            }
            _ => {}
        }
    }

    /// Sends a packet to a phone, through one of these SAs if the port is a protected one.
    fn emit(&mut self, packet: Vec<u8>, sec: Option<SetId>) {
        let Some(p) = ip::parse(&packet) else { return };
        if let Some(t) = &mut self.tap {
            t.push_back((p.dst, packet.clone()));
        }
        let Some((from, to)) = ports(p.payload) else { return };
        if !Self::protected(from) {
            return self.out.extend(ip::fragment(packet));
        }
        let (src, dst) = (p.src, p.dst);
        let Some(s) = self.sets.iter_mut().find(|s| Some(s.id) == sec && s.ue == dst) else { return };
        if (to != s.port_uc && to != s.port_us) || (from != PS && from != s.port_pc) {
            return;
        }
        let tx = if from == PS { &mut s.tx_uc } else { &mut s.tx_us };
        if let Some(e) = tx.seal(p.next, p.payload) {
            self.out.extend(ip::fragment(ip::build(src, dst, ip::ESP, &e)));
        }
    }

    /// Protected ports need `sec`.
    pub fn send_udp(&mut self, port: u16, to: (Ipv6Addr, u16), sec: Option<SetId>, data: &[u8]) {
        if data.len() <= MAX_MESSAGE {
            self.emit(ip::udp((self.server, port), to, data), sec);
        }
    }

    // ---- TCP ----

    fn listen(&mut self) {
        for port in std::iter::once(SIP).chain([PS]).chain(PC..PC + PC_COUNT) {
            let spare = if port == SIP || port == PS { 4 } else { 1 };
            let have = self.listeners.iter().filter(|l| l.0 == port).count();
            for _ in have..spare {
                let mut s = new_socket();
                let _ = s.listen(IpListenEndpoint { addr: None, port });
                let h = self.socks.add(s);
                self.listeners.push((port, h));
            }
        }
    }

    /// A connection that can carry messages to this peer.
    pub fn find_conn(&self, port: u16, peer: (Ipv6Addr, u16), sec: Option<SetId>) -> Option<ConnId> {
        self.conns.iter().find(|(_, c)| {
            c.port == port && c.peer == peer && c.sec == sec && {
                let s = self.socks.get::<tcp::Socket>(c.handle);
                s.may_send() || s.state() == tcp::State::SynSent
            }
        }).map(|c| *c.0)
    }

    pub fn connect(&mut self, now: Time, port: u16, peer: (Ipv6Addr, u16), sec: Option<SetId>) -> Option<ConnId> {
        if self.conns.len() >= MAX_CONNS {
            return None;
        }
        let mut s = new_socket();
        s.set_timeout(Some(Duration::from_secs(5)));
        s.connect(self.iface.context(), (IpAddress::Ipv6(peer.0), peer.1), (IpAddress::Ipv6(self.server), port)).ok()?;
        let (id, handle) = (self.id(), self.socks.add(s));
        self.conns.insert(id, Conn { handle, peer, port, sec, rx: vec![], tx: VecDeque::new(), last: now, stuck: None });
        Some(id)
    }

    pub fn alive(&self, id: ConnId) -> bool {
        self.conns.get(&id).is_some_and(|c| self.socks.get::<tcp::Socket>(c.handle).may_send())
    }

    pub fn send_tcp(&mut self, id: ConnId, data: &[u8]) {
        if let Some(c) = self.conns.get_mut(&id) {
            if c.tx.len() < 4 * MAX_MESSAGE {
                c.tx.extend(data);
            }
        }
    }

    /// Runs TCP. Call after queueing data, and a few times a second.
    pub fn poll(&mut self, now: Time) {
        loop {
            self.iface.poll(at(now), &mut self.dev, &mut self.socks);
            self.accept(now);
            self.streams(now);
            self.iface.poll(at(now), &mut self.dev, &mut self.socks);
            if self.dev.tx.is_empty() {
                break;
            }
            self.flush();
        }
    }

    /// Sends what TCP has for phones.
    fn flush(&mut self) {
        while let Some(packet) = self.dev.tx.pop_front() {
            let Some(p) = ip::parse(&packet) else { continue };
            let Some((from, to)) = ports(p.payload) else { continue };
            let conn = self.conns.values().find(|c| c.port == from && c.peer == (p.dst, to));
            // a refusal has no connection
            let sec = conn.map_or(self.current, |c| c.sec);
            self.emit(packet, sec);
        }
    }

    fn accept(&mut self, now: Time) {
        for (port, handle) in std::mem::take(&mut self.listeners) {
            let s = self.socks.get_mut::<tcp::Socket>(handle);
            if s.is_listening() {
                self.listeners.push((port, handle));
                continue;
            }
            let Some(peer) = s.remote_endpoint() else {
                self.socks.remove(handle);
                continue;
            };
            let IpAddress::Ipv6(addr) = peer.addr;
            let mine = self.conns.values().filter(|c| c.peer.0 == addr).count();
            if self.conns.len() >= MAX_CONNS {
                s.abort();
            } else if mine >= MAX_CONNS_PER_PHONE {
                // phones abandon connections: the one unused for longest goes
                let oldest = self.conns.values().filter(|c| c.peer.0 == addr).min_by_key(|c| c.last).unwrap().handle;
                self.socks.get_mut::<tcp::Socket>(oldest).abort();
            }
            let id = self.id();
            self.conns.insert(id, Conn { handle, peer: (addr, peer.port), port, sec: self.current, rx: vec![], tx: VecDeque::new(), last: now, stuck: None });
        }
    }

    fn streams(&mut self, now: Time) {
        let ids: Vec<ConnId> = self.conns.keys().copied().collect();
        for id in ids {
            let c = self.conns.get_mut(&id).unwrap();
            let s = self.socks.get_mut::<tcp::Socket>(c.handle);
            if s.state() == tcp::State::Established {
                // smoltcp's timeout is good for connecting, but would also close idle connections
                s.set_timeout(None);
            }
            // sent but never acknowledged: the phone is gone
            match s.send_queue() {
                0 => c.stuck = None,
                _ if now >= *c.stuck.get_or_insert(now) + 30_000 => s.abort(),
                _ => {}
            }
            while s.can_recv() {
                let got = s.recv(|b| (b.len(), b.to_vec())).unwrap_or_default();
                if got.is_empty() {
                    break;
                }
                c.rx.extend(got);
                c.last = now;
            }
            while s.can_send() && !c.tx.is_empty() {
                let (a, _) = c.tx.as_slices();
                match s.send_slice(a) {
                    Ok(n) if n > 0 => drop(c.tx.drain(..n)),
                    _ => break,
                }
            }
            let mut bad = false;
            let (mut messages, mut pong) = (vec![], false);
            loop {
                match take_message(&mut c.rx) {
                    Frame::Message(m) => messages.push(m),
                    Frame::Ping => pong = true,
                    Frame::Partial => break,
                    Frame::Bad => {
                        bad = true;
                        break;
                    }
                }
            }
            if pong {
                let _ = s.send_slice(b"\r\n"); // RFC 5626 keepalive
            }
            let idle = now > c.last + if Self::protected(c.port) { 2 * 3600_000 } else { 120_000 };
            if bad || idle {
                s.abort();
            }
            if s.state() == tcp::State::CloseWait && c.tx.is_empty() {
                s.close();
            }
            let dead = !s.is_open() || s.state() == tcp::State::TimeWait;
            let (peer, port, sec, handle) = (c.peer, c.port, c.sec, c.handle);
            for data in messages {
                self.events.push_back(In::Sip { flow: Flow { proto: Proto::Tcp(id), peer, port, sec }, data });
            }
            if dead {
                // let an abort's RST out first
                self.iface.poll(at(now), &mut self.dev, &mut self.socks);
                self.flush();
                self.conns.remove(&id);
                self.socks.remove(handle);
                self.events.push_back(In::Closed(id));
            }
        }
    }
}

fn ports(payload: &[u8]) -> Option<(u16, u16)> {
    match payload {
        [a, b, c, d, ..] => Some((u16::from_be_bytes([*a, *b]), u16::from_be_bytes([*c, *d]))),
        _ => None,
    }
}

pub enum Frame {
    Message(Vec<u8>),
    Ping,
    Partial,
    Bad,
}

/// Cuts one SIP message off a stream.
pub fn take_message(b: &mut Vec<u8>) -> Frame {
    if b.starts_with(b"\r\n\r\n") {
        b.drain(..4);
        return Frame::Ping;
    }
    if b.starts_with(b"\r\n") && b.len() > 2 && b[2] != b'\r' {
        b.drain(..2);
    }
    let Some(head) = b.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if b.len() > MAX_MESSAGE { Frame::Bad } else { Frame::Partial };
    };
    // a header may continue on the next line
    let text = String::from_utf8_lossy(&b[..head]).replace("\r\n ", " ").replace("\r\n\t", " ");
    let mut len = 0usize;
    for l in text.split("\r\n").skip(1) {
        let Some((k, v)) = l.split_once(':') else { continue };
        let k = k.trim().to_ascii_lowercase();
        if k == "content-length" || k == "l" {
            match v.trim().parse() {
                Ok(n) => len = n,
                Err(_) => return Frame::Bad,
            }
        }
    }
    let Some(total) = head.checked_add(4).and_then(|h| h.checked_add(len)).filter(|t| *t <= MAX_MESSAGE) else { return Frame::Bad };
    if b.len() < total {
        return Frame::Partial;
    }
    Frame::Message(b.drain(..total).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn too_bigs(n: &mut Net) -> usize {
        n.out.drain(..).filter(|p| ip::parse(p).is_some_and(|p| p.next == ip::ICMP6 && p.payload[0] == 2)).count()
    }

    /// The MSS we announce for SIP over TCP: a phone's full segment, with timestamps and the
    /// worst ESP we agree to, fits in 1280 bytes; so do ours.
    #[test]
    fn small_mss() {
        assert_eq!(MSS, 1155);
        let server: Ipv6Addr = "fd00:ea51:1e55::1".parse().unwrap();
        let phone: Ipv6Addr = "fd00:ea51:1e55:1::5".parse().unwrap();
        let mut n = Net::new(server);
        n.poll(0);
        // a SYN with MSS 1440, as a phone on a 1500-byte link would send
        let mut syn = vec![0x9c, 0x40, 0x13, 0xc4, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, 0x02, 0xff, 0xff, 0, 0, 0, 0, 2, 4, 0x05, 0xa0];
        let c = ip::checksum(phone, server, ip::TCP, &syn);
        syn[16..18].copy_from_slice(&c.to_be_bytes());
        n.receive(10, ip::build(phone, server, ip::TCP, &syn));
        n.poll(20);
        let out: Vec<_> = n.out.drain(..).collect();
        let reply = out.iter().filter_map(|p| ip::parse(p)).find(|p| p.next == ip::TCP && p.payload[13] == 0x12).expect("a SYN-ACK");
        let options = &reply.payload[20..(reply.payload[12] >> 4) as usize * 4];
        let mss = options.windows(4).find(|o| o[..2] == [2, 4]).map(|o| u16::from_be_bytes([o[2], o[3]])).expect("an MSS option");
        assert_eq!(mss as usize, MSS);
    }

    /// Too much at once from a phone: it's still taken, and the phone is told, once a second.
    #[test]
    fn packet_too_big_now_and_then() {
        let server: Ipv6Addr = "fd00:ea51:1e55::1".parse().unwrap();
        let (a, b): (Ipv6Addr, Ipv6Addr) = ("fd00:ea51:1e55:1::5".parse().unwrap(), "fd00:ea51:1e55:2::5".parse().unwrap());
        let mut n = Net::new(server);
        let big = |from| ip::udp((from, 5060), (server, 5060), &[b'x'; 1400]);
        n.receive(0, big(a));
        let out: Vec<_> = n.out.drain(..).collect();
        assert_eq!(out.len(), 1);
        let p = ip::parse(&out[0]).unwrap();
        assert_eq!((p.src, p.dst, p.payload[0]), (server, a, 2));
        n.receive(500, big(a));
        n.receive(600, ip::udp((a, 5060), (server, 5060), b"small"));
        assert_eq!(too_bigs(&mut n), 0, "not again so soon");
        n.receive(600, big(b));
        assert_eq!(too_bigs(&mut n), 1, "another phone");
        n.receive(1000, big(a));
        assert_eq!(too_bigs(&mut n), 1);
        // only for what's sent to us
        n.receive(5000, ip::udp((a, 5060), (b, 5060), &[0; 1400]));
        assert_eq!(too_bigs(&mut n), 0);
    }

    /// On LTE every fragment but the last of a packet sized for 1500 bytes is lost: the phone is
    /// told when the last comes alone, quoting that. Not when an earlier one came: then they fit,
    /// and the rest were lost for some other reason.
    #[test]
    fn packet_too_big_for_a_lost_first_fragment() {
        let server: Ipv6Addr = "fd00:ea51:1e55::1".parse().unwrap();
        let phone: Ipv6Addr = "2406:840:f993:201::5".parse().unwrap();
        // as the phone splits 2000 bytes for a 1450-byte link: 1400 + the rest
        let whole = ip::udp((phone, 5060), (server, 5060), &[b'x'; 1980]);
        let p = ip::parse(&whole).unwrap();
        let piece = |off: usize, data: &[u8], more: bool| {
            let mut f = vec![p.next, 0];
            f.extend(((off as u16) | more as u16).to_be_bytes());
            f.extend([9, 9, 9, 9]);
            f.extend(data);
            ip::build(phone, server, ip::FRAGMENT, &f)
        };
        let (head, tail) = (piece(0, &p.payload[..1400], true), piece(1400, &p.payload[1400..], false));
        let mut n = Net::new(server);
        n.receive(0, tail.clone());
        let out: Vec<_> = n.out.drain(..).collect();
        assert_eq!(out.len(), 1);
        let r = ip::parse(&out[0]).unwrap();
        assert_eq!((r.src, r.dst, r.payload[0]), (server, phone, 2));
        assert_eq!(r.payload[4..8], (ip::MTU as u32).to_be_bytes());
        assert_eq!(&r.payload[8..], &tail[..], "all of what came");
        // the first came first: nothing more to say about it
        let mut n = Net::new(server);
        n.receive(0, head);
        n.out.clear();
        n.receive(10, tail);
        assert_eq!(too_bigs(&mut n), 0);
        // nor for a small packet's pieces
        let mut n = Net::new(server);
        n.receive(0, piece(1000, &[0; 100], false));
        assert_eq!(too_bigs(&mut n), 0);
        // three pieces that fit (1232 each): the first lost, the others come
        let mut n = Net::new(server);
        n.receive(0, piece(1232, &[0; 1232], true));
        n.receive(1, piece(2464, &[0; 100], false));
        assert_eq!(too_bigs(&mut n), 0, "a far offset alone says nothing");
        // three pieces of 1400: only the last comes
        let mut n = Net::new(server);
        n.receive(0, piece(2800, &[0; 100], false));
        assert_eq!(too_bigs(&mut n), 1);
        // a middle piece alone isn't the last: wait for it
        let mut n = Net::new(server);
        n.receive(0, piece(1400, &[0; 1000], true));
        assert_eq!(too_bigs(&mut n), 0);
    }
}
