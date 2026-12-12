//! The whole server as a state machine: packets and time in, packets out.

use crate::base::ip;
use crate::epdg::cert::Identity;
use crate::config::Config;
use crate::epdg::ike::{prefix_of, Datagram, Event, Ike, Network, Path, Time};
use crate::ims::Ims;
use crate::open5gs::{self, Pcrf, S2b};
use crate::radius::{self, Radius};
use crate::sim::store::AuthSource;
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv6Addr, SocketAddr};

pub struct Core {
    cfg: Config,
    auth: Box<dyn AuthSource>,
    pub ike: Ike,
    pub ims: Ims,
    /// Only in Open5GS mode.
    s2b: Option<S2b>,
    pcrf: Option<Pcrf>,
    radius: Option<Radius>,
    /// Phones waiting for an address from the SMF.
    waiting: HashMap<String, Waiting>,
    /// The address each tunnel's phone was last told its MTU at.
    advertised: HashMap<[u8; 8], Ipv6Addr>,
    /// IPv6 packets for phones, for our network interface.
    pub tun_out: VecDeque<Vec<u8>>,
    /// The same, from the UPF, for strongSwan's network namespace.
    pub epdg_out: VecDeque<Vec<u8>>,
    /// When we last told the other servers everything.
    synced: Time,
}

/// How often servers tell each other everything, in case something was missed.
const SYNC: Time = 60_000;

#[derive(Clone, Copy)]
enum Waiting {
    Ike(u64),
    Radius(u64),
}

impl Core {
    pub fn new(cfg: Config, id: Identity, mut auth: Box<dyn AuthSource>, db: crate::db::Db) -> Core {
        if let Some(c) = &cfg.cluster {
            auth.set_sqn_index(c.index);
        }
        let a = cfg.server_addr();
        let mut ims = Ims::new(cfg.ims_domain(), a, cfg.log_sip, db);
        if let Some(c) = &cfg.capture {
            let to: Vec<String> = c.dir.iter().map(|d| d.display().to_string()).chain(c.udp.map(|u| format!("udpdump at {u}"))).collect();
            let who = if c.imsi.is_empty() { "every phone".to_string() } else { c.imsi.join(", ") };
            crate::log!("capturing {who} for Wireshark to {}: it includes calls and texts", to.join(" and "));
            ims.capture(c);
        }
        ims.lte = cfg.open5gs.is_some();
        ims.video_bearer = cfg.open5gs.as_ref().is_none_or(|o| o.video_bearer);
        ims.tcp_only = cfg.sip_transport == crate::config::SipTransport::Tcp;
        Core {
            ike: Ike::new(id, Network { dns: a, pcscf: a }),
            ims,
            s2b: cfg.open5gs.clone().map(|o| S2b::new(o, &cfg.mcc, &cfg.mnc)),
            pcrf: None,
            radius: cfg.radius.clone().map(|r| Radius::new(r.clients, a)),
            waiting: HashMap::new(),
            advertised: HashMap::new(),
            tun_out: VecDeque::new(),
            epdg_out: VecDeque::new(),
            synced: 0,
            cfg,
            auth,
        }
    }

    pub fn set_pcrf(&mut self, p: Pcrf) {
        self.pcrf = Some(p);
    }

    /// A datagram from a phone, on UDP port 500 or 4500.
    pub fn receive(&mut self, now: Time, path: Path, data: &[u8]) {
        self.ike.receive(now, path, data, &mut *self.auth);
        self.work(now);
    }

    /// A datagram from Open5GS, on UDP port 2123 or 2152.
    pub fn receive_gtp(&mut self, now: Time, user: bool, from: SocketAddr, data: &[u8]) {
        if let Some(s) = &mut self.s2b {
            match user {
                true => s.receive_user(from, data),
                false => s.receive_control(from, data),
            }
        }
        self.work(now);
    }

    /// An IPv6 packet from our network interface.
    pub fn receive_tun(&mut self, now: Time, packet: Vec<u8>) {
        // alone, only phones that came through strongSwan; in Open5GS mode, the UPF has checked
        let known = self.s2b.is_some()
            || packet.get(8..16).is_some_and(|p| self.radius.as_ref().is_some_and(|r| r.owner(p).is_some()));
        if known {
            // in Open5GS mode our own tunnels' phones come this way too, through the UPF
            let lte = self.s2b.is_some() && packet.get(8..16).is_some_and(|p| !self.ike.has(p));
            if lte {
                self.ims.net.receive_lte(now, packet);
            } else {
                self.ims.net.receive(now, packet);
            }
            self.work(now);
        }
    }

    /// An IPv6 packet from a phone, through strongSwan, for the UPF.
    pub fn receive_epdg(&mut self, now: Time, packet: &[u8]) {
        if packet.len() < 40 || packet[0] >> 4 != 6 {
            return;
        }
        if let (Some(r), Some(s)) = (&self.radius, &mut self.s2b) {
            if let Some(imsi) = r.owner(&packet[8..16]) {
                s.uplink(imsi, packet);
            }
        }
        self.work(now);
    }

    pub fn receive_radius(&mut self, now: Time, sock: radius::Socket, from: SocketAddr, data: &[u8]) {
        if let Some(r) = &mut self.radius {
            r.receive(now, sock, from, data, &mut *self.auth);
        }
        self.work(now);
    }

    pub fn take_radius(&mut self) -> Option<(radius::Socket, SocketAddr, Vec<u8>)> {
        self.radius.as_mut()?.out.pop_front()
    }

    // ---- other servers ----

    /// A link to another server is up: tell it everything.
    pub fn peer_up(&mut self, now: Time, name: &str) {
        let sims = crate::cluster::Msg::Sims(self.auth.export());
        let regs = self.ims.all_regs(now);
        self.ims.peer_out.push_back((Some(name.into()), sims));
        self.ims.peer_out.push_back((Some(name.into()), regs));
    }

    pub fn peer_down(&mut self, now: Time, name: &str) {
        self.ims.peer_down(now, name);
        self.work(now);
    }

    pub fn receive_peer(&mut self, now: Time, name: &str, m: crate::cluster::Msg) {
        use crate::cluster::Msg;
        match m {
            Msg::Sims(records) => {
                if self.auth.merge(&records) {
                    crate::log!("cluster: SIMs changed by {name}");
                    // so that servers without a link to it learn too
                    let sims = Msg::Sims(self.auth.export());
                    self.ims.peer_out.push_back((None, sims));
                }
            }
            Msg::Regs { full, up, down } => self.ims.peer_regs(now, name, full, up, down),
            Msg::Sip { from, to, data } => self.ims.peer_sip(now, name, &from, &to, data.as_bytes(), &mut *self.auth),
            Msg::Text(t) => self.ims.peer_text(now, name, t),
            Msg::TextTaken(id) => self.ims.text_taken(id),
        }
        self.work(now);
    }

    pub fn receive_peer_media(&mut self, now: Time, name: &str, data: &[u8]) {
        self.ims.peer_media(now, name, data);
    }

    /// What to send to other servers: (to whom, or all), what.
    pub fn take_peer(&mut self) -> Option<(Option<String>, crate::cluster::Msg)> {
        self.ims.peer_out.pop_front()
    }

    pub fn take_peer_media(&mut self) -> Option<(String, Vec<u8>)> {
        self.ims.media_out.pop_front()
    }

    pub fn poll(&mut self, now: Time) {
        if self.cfg.cluster.is_some() && now >= self.synced + SYNC {
            self.synced = now;
            let sims = crate::cluster::Msg::Sims(self.auth.export());
            let regs = self.ims.all_regs(now);
            self.ims.peer_out.push_back((None, sims));
            self.ims.peer_out.push_back((None, regs));
        }
        if self.cfg.cluster.is_none() {
            self.ims.peer_out.clear();
            self.ims.media_out.clear();
        }
        self.ike.poll(now);
        self.ims.poll(now);
        if let Some(s) = &mut self.s2b {
            s.poll(now);
        }
        if let Some(p) = &mut self.pcrf {
            p.poll();
        }
        if let Some(r) = &mut self.radius {
            r.poll(now);
        }
        self.work(now);
    }

    pub fn take_output(&mut self) -> Option<Datagram> {
        self.ike.out.pop_front()
    }

    pub fn take_gtp(&mut self) -> Option<open5gs::Out> {
        self.s2b.as_mut()?.out.pop_front()
    }

    fn work(&mut self, now: Time) {
        loop {
            let mut idle = true;
            while let Some(e) = self.ike.events.pop_front() {
                idle = false;
                self.advertise(&e);
                self.phone_event(now, e);
            }
            while let Some(e) = self.radius.as_mut().and_then(|r| r.events.pop_front()) {
                idle = false;
                match e {
                    radius::Event::NeedAddress { token, imsi } => self.need_address(now, imsi, "ims", Waiting::Radius(token)),
                    radius::Event::Up { imsi, prefix } => self.phone_event(now, Event::Up { imsi, prefix }),
                    radius::Event::Down { imsi, prefix } => self.phone_event(now, Event::Down { imsi, prefix }),
                }
            }
            while let Some(e) = self.s2b.as_mut().and_then(|s| s.events.pop_front()) {
                idle = false;
                match e {
                    open5gs::Event::Assigned { imsi, addr } => {
                        if let Some(w) = self.waiting.remove(&imsi) {
                            self.assign(now, w, addr);
                        }
                        // the phone didn't get it after all: the SMF needn't keep it
                        let unused = addr.is_some_and(|a| !self.connected(&prefix_of(&a)));
                        if let Some(s) = self.s2b.as_mut().filter(|_| unused) {
                            s.tunnel_down(now, &imsi);
                        }
                    }
                    open5gs::Event::Released { imsi } => {
                        self.ike.terminate(now, &imsi);
                        if let Some(r) = &mut self.radius {
                            r.disconnect(now, &imsi);
                        }
                    }
                    open5gs::Event::Packet(p) if self.ike.has(&p[24..32]) => self.ike.send(&p),
                    open5gs::Event::Packet(p) => self.epdg_out.push_back(p),
                }
            }
            self.ims.work(now, &mut *self.auth);
            while let Some(p) = self.ims.net.out.pop_front() {
                match self.s2b.is_none() && self.ike.has(&p[24..32]) {
                    true => self.ike.send(&p),
                    false if self.s2b.is_some() || self.radius.is_some() => self.tun_out.push_back(p),
                    false => {}
                }
            }
            while let Some(q) = self.ims.qos.pop_front() {
                if let Some(p) = &mut self.pcrf {
                    p.handle(q);
                }
            }
            if idle {
                break;
            }
        }
    }

    /// Tells a phone in one of our tunnels its MTU: when the tunnel comes up (it may be too soon
    /// for the phone to take it), when it asks, and at each new address it sends from. The phone
    /// picks its own address in its /64, so the one it got over IKEv2 may never be used; and its
    /// traffic selectors cover only that /64, so an RA to all nodes or to a link-local address
    /// may not get through. In Open5GS mode a solicitation from the /64 still goes to the SMF too.
    fn advertise(&mut self, e: &Event) {
        let all = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
        let (prefix, to) = match e {
            Event::Up { prefix, .. } => {
                self.advertised.remove(&prefix_of(prefix));
                (*prefix, all)
            }
            Event::Down { prefix, .. } => {
                self.advertised.remove(&prefix_of(prefix));
                return;
            }
            Event::Solicit { prefix, from } => (*prefix, if from.is_unspecified() { all } else { *from }),
            Event::Packet { data, .. } => {
                let from = Ipv6Addr::from(<[u8; 16]>::try_from(&data[8..24]).unwrap());
                let new = self.advertised.insert(prefix_of(&from), from) != Some(from);
                if !new && !ip::is_router_solicitation(data) {
                    return;
                }
                (from, from)
            }
            _ => return,
        };
        self.ike.send_via(&prefix_of(&prefix), &ip::router_advertisement(to));
    }

    fn connected(&self, prefix: &[u8]) -> bool {
        self.ike.has(prefix) || self.radius.as_ref().is_some_and(|r| r.owner(prefix).is_some())
    }

    fn need_address(&mut self, now: Time, imsi: String, apn: &str, w: Waiting) {
        match &mut self.s2b {
            // the SMF has a session for IMS only: another APN would replace it
            Some(_) if apn != "ims" => self.assign(now, w, None),
            Some(s) => {
                s.attach(now, &imsi);
                self.waiting.insert(imsi, w);
            }
            None => {
                let a = self.auth.index(&imsi).and_then(|i| self.cfg.addr_for(i, apn));
                self.assign(now, w, a);
            }
        }
    }

    fn assign(&mut self, now: Time, w: Waiting, addr: Option<std::net::Ipv6Addr>) {
        match (w, &mut self.radius) {
            (Waiting::Ike(sa), _) => self.ike.assign(now, sa, addr),
            (Waiting::Radius(token), Some(r)) => r.assign(now, token, addr),
            _ => {}
        }
    }

    fn phone_event(&mut self, now: Time, e: Event) {
        match e {
            Event::NeedAddress { sa, imsi, apn } => self.need_address(now, imsi, &apn, Waiting::Ike(sa)),
            Event::Up { imsi, prefix } => {
                if let Some(s) = &mut self.s2b {
                    s.tunnel_up(&imsi);
                }
                let number = self.auth.number(&imsi).unwrap_or_default();
                self.ims.tunnel_up(now, &imsi, prefix, &number);
            }
            // it may have moved between us and strongSwan
            Event::Down { prefix, .. } if self.connected(&prefix_of(&prefix)) => {}
            Event::Down { imsi, prefix } => {
                if let Some(s) = &mut self.s2b {
                    s.tunnel_down(now, &imsi);
                }
                let number = self.auth.number(&imsi).unwrap_or_default();
                self.ims.tunnel_down(prefix, &number);
            }
            Event::Packet { imsi, data } => match &mut self.s2b {
                Some(s) => s.uplink(&imsi, &data),
                None => self.ims.net.receive(now, data),
            },
            Event::Solicit { .. } => {}
        }
    }
}
