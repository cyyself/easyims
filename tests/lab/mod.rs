//! A server and its network, without sockets or a real clock.
#![allow(dead_code)]

pub mod epc;

use crate::ue::sim::Sim;
use easyims::epdg::cert::Identity;
use easyims::config::Config;
use easyims::server::core::Core;
use easyims::epdg::ike::Path;
use easyims::sim::store::Store;
use std::net::SocketAddr;

pub struct Lab {
    pub core: Core,
    pub now: u64,
    pub dir: std::path::PathBuf,
    pub cfg: Config,
    /// Every datagram: (from the phone?, port 4500?, data).
    pub trace: Vec<(bool, bool, Vec<u8>)>,
    /// Datagrams on their way to phones.
    pub epc: Option<epc::Epc>,
    /// Prefixes of phones behind strongSwan.
    pub swan: Vec<Vec<u8>>,
    inbox: std::collections::HashMap<SocketAddr, Vec<(bool, Vec<u8>)>>,
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

pub fn phone_addr(n: u8) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, n], 40000))
}

impl Lab {
    pub fn new(numbers: &[&str]) -> (Lab, Vec<Sim>) {
        Self::with(numbers, |_| {})
    }

    pub fn with(numbers: &[&str], tweak: impl Fn(&mut Config)) -> (Lab, Vec<Sim>) {
        let id = u64::from_be_bytes(crate::ue::ike::rnd(8).try_into().unwrap());
        let dir = std::env::temp_dir().join(format!("easyims-test-{id:x}"));
        let mut cfg = Config { data_dir: dir.clone(), log_sip: std::env::var("SIP").is_ok(), ..Config::default() };
        tweak(&mut cfg);
        let mut store = Store::open(&dir).unwrap();
        let sims = numbers.iter().map(|n| {
            let s = store.add(("001", "01"), n).unwrap();
            Sim { imsi: s.imsi, ki: unhex(&s.ki), opc: unhex(&s.opc), sqn: 0 }
        }).collect();
        let core = Core::new(cfg.clone(), Identity::load(&dir, &cfg.epdg_name()).unwrap(), Box::new(store), easyims::db::Db::open(&dir).unwrap());
        (Lab { core, now: 1000, dir, cfg, trace: vec![], epc: None, swan: vec![], inbox: Default::default() }, sims)
    }

    pub fn drain(&mut self, addr: SocketAddr) -> Vec<(bool, Vec<u8>)> {
        self.run_epc();
        while let Some(d) = self.core.take_output() {
            self.trace.push((false, d.path.natt, d.data.clone()));
            self.inbox.entry(d.path.peer).or_default().push((d.path.natt, d.data));
        }
        self.inbox.remove(&addr).unwrap_or_default()
    }

    /// Sends a datagram from a phone and collects the answers to it.
    pub fn send(&mut self, addr: SocketAddr, natt: bool, data: Vec<u8>) -> Vec<(bool, Vec<u8>)> {
        self.trace.push((true, natt, data.clone()));
        self.core.receive(self.now, Path { sock: 0, natt, peer: addr, local: None }, &data);
        self.drain(addr)
    }

    pub fn advance(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.now < end {
            self.now += 20.min(end - self.now);
            self.core.poll(self.now);
            self.run_epc();
        }
    }

    fn run_epc(&mut self) {
        if let Some(mut e) = self.epc.take() {
            e.run(&mut self.core, self.now);
            self.epc = Some(e);
        }
    }

    /// A packet from a phone on LTE, or behind strongSwan.
    pub fn from_lte(&mut self, p: &[u8]) {
        match self.epc.is_some() && self.swan.iter().any(|s| s[..] == p[8..16]) {
            true => self.core.receive_epdg(self.now, p),
            false => self.core.receive_tun(self.now, p.to_vec()),
        }
        self.run_epc();
    }

    /// Packets for a phone on LTE, or behind strongSwan.
    pub fn to_lte(&mut self, addr: std::net::Ipv6Addr) -> Vec<Vec<u8>> {
        self.run_epc();
        let prefix = addr.octets()[..8].to_vec();
        let mut out = vec![];
        if let Some(e) = &mut self.epc {
            out.extend(e.lte.remove(&prefix).unwrap_or_default());
        }
        let core = &mut self.core;
        for q in [&mut core.epdg_out, &mut core.tun_out] {
            let (mine, rest): (Vec<_>, Vec<_>) = q.drain(..).partition(|p| p[24..32] == prefix);
            q.extend(rest);
            out.extend(mine);
        }
        out
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
