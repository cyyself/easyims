//! Other easyims servers: phones registered there, and SIP for calls between their phones and
//! ours. Calls go from server to server as SIP over the link; each server relays the sound for
//! its own phone, and the two relays talk over the link too.

use super::{key_from, Ims, Owner, ServerTx, ClientTx, T1, TIMEOUT, RINGING};
use crate::cluster::{self, Msg as Cl};
use crate::epdg::ike::Time;
use crate::log;
use crate::ims::net::{Flow, Proto};
use crate::ims::sip::{Msg, Start};
use crate::sim::store::AuthSource;
use std::net::Ipv6Addr;

/// A phone registered with another server.
pub struct Remote {
    pub peer: String,
    pub number: String,
    pub expires: Time,
}

impl Ims {
    /// The server a phone is registered with, if it's another one.
    pub(super) fn peer_of(&self, imsi: &str) -> Option<String> {
        if self.regs.contains_key(imsi) {
            return None;
        }
        self.remote.get(imsi).map(|r| r.peer.clone())
    }

    /// Notes what a subscriber did, in the database's log.
    pub(super) fn note(&self, imsi: &str, event: &str, peer: &str, detail: &str) {
        let number = self.number_of(imsi).unwrap_or_default();
        self.db.log(imsi, &number, event, peer, detail);
    }

    pub(super) fn number_of(&self, imsi: &str) -> Option<String> {
        self.regs.get(imsi).map(|r| r.number.clone()).or_else(|| self.remote.get(imsi).map(|r| r.number.clone()))
    }

    fn reg_of(&self, now: Time, imsi: &str) -> Option<cluster::Reg> {
        let r = self.regs.get(imsi)?;
        Some(cluster::Reg { imsi: imsi.into(), number: r.number.clone(), expires: r.expires.saturating_sub(now) / 1000 })
    }

    /// Tells the other servers that a phone registered here, or left.
    pub(super) fn announce(&mut self, now: Time, imsi: &str) {
        let m = match self.reg_of(now, imsi) {
            Some(r) => Cl::Regs { full: false, up: vec![r], down: vec![] },
            None => Cl::Regs { full: false, up: vec![], down: vec![imsi.into()] },
        };
        self.peer_out.push_back((None, m));
    }

    /// Every phone registered here, for a server that just connected.
    pub fn all_regs(&self, now: Time) -> Cl {
        let up = self.regs.keys().filter_map(|i| self.reg_of(now, i)).collect();
        Cl::Regs { full: true, up, down: vec![] }
    }

    /// What another server says about its phones.
    pub fn peer_regs(&mut self, now: Time, peer: &str, full: bool, up: Vec<cluster::Reg>, down: Vec<String>) {
        if full {
            self.remote.retain(|_, r| r.peer != peer);
        }
        for i in down {
            if self.remote.get(&i).is_some_and(|r| r.peer == peer) {
                self.remote.remove(&i);
            }
        }
        for r in up.into_iter().take(100_000) {
            // a phone that's here now is ours; one whose tunnel here is gone has moved there
            if let Some(local) = self.regs.get(&r.imsi) {
                if self.tunnels.contains_key(&crate::epdg::ike::prefix_of(&local.peer.0)) {
                    continue;
                }
                log!("ims: {} moved to {peer}", local.number);
                self.db.log(&r.imsi, &local.number, "moved", "", &format!("to server {peer}"));
                if let Some(id) = self.regs.remove(&r.imsi).and_then(|l| l.sec) {
                    self.net.remove_set(id);
                }
            }
            self.sms.wake(now, &r.number);
            self.remote.insert(r.imsi, Remote { peer: peer.into(), number: r.number, expires: now + r.expires.min(7200) * 1000 + 10_000 });
        }
    }

    pub(super) fn expire_remote(&mut self, now: Time) {
        self.remote.retain(|_, r| now < r.expires);
    }

    /// The link to another server is down: its phones are gone, and so is what waits on it.
    pub fn peer_down(&mut self, now: Time, peer: &str) {
        self.remote.retain(|_, r| r.peer != peer);
        let waiting: Vec<String> = self.client.iter().filter(|(_, t)| t.remote.as_deref() == Some(peer) && !t.done).map(|(b, _)| b.clone()).collect();
        for b in waiting {
            let t = self.client.remove(&b).unwrap();
            let m = Msg::response(&t.msg, 408, "Request Timeout");
            self.owner_response(now, t.owner, m);
        }
        self.server.retain(|_, t| t.remote.as_ref().is_none_or(|r| r.0 != peer));
        self.sms_peer_down(peer);
    }

    /// Sends a request to a phone registered with another server.
    pub(super) fn send_peer(&mut self, now: Time, imsi: &str, mut msg: Msg, owner: Owner) -> Option<String> {
        let peer = self.peer_of(imsi)?;
        let branch = format!("z9hG4bK{}", super::token(12));
        msg.headers.insert(0, ("Via".into(), format!("SIP/2.0/TCP [{}]:{};branch={branch}", self.addr, crate::ims::net::SIP)));
        let data = msg.build();
        let from = self.calls.get(msg.get("Call-ID").unwrap_or("")).and_then(|c| c.other(imsi));
        self.peer_out.push_back((Some(peer.clone()), Cl::Sip { from: from.unwrap_or_default(), to: imsi.into(), data: String::from_utf8_lossy(&data).into() }));
        if msg.method() != "ACK" {
            self.client.insert(branch.clone(), ClientTx {
                msg, data, imsi: imsi.into(), peer: (Ipv6Addr::UNSPECIFIED, 0), port: 0, sec: None, conn: None, owner,
                provisional: false, done: false, cancel: false, next: Time::MAX, interval: T1, deadline: now + TIMEOUT, remote: Some(peer),
            });
        }
        Some(branch)
    }

    /// A CANCEL for an INVITE we sent to another server.
    pub(super) fn cancel_peer(&mut self, now: Time, peer: &str, imsi: &str, msg: Msg, branch: &str) {
        let data = msg.build();
        let from = self.calls.get(msg.get("Call-ID").unwrap_or("")).and_then(|c| c.other(imsi)).unwrap_or_default();
        self.peer_out.push_back((Some(peer.into()), Cl::Sip { from, to: imsi.into(), data: String::from_utf8_lossy(&data).into() }));
        self.client.insert(format!("{branch} CANCEL"), ClientTx {
            msg, data, imsi: imsi.into(), peer: (Ipv6Addr::UNSPECIFIED, 0), port: 0, sec: None, conn: None, owner: Owner::Nobody,
            provisional: false, done: false, cancel: false, next: Time::MAX, interval: T1, deadline: now + TIMEOUT, remote: Some(peer.into()),
        });
    }

    /// SIP from another server. `from` is the phone at its end, `to` the one here.
    pub fn peer_sip(&mut self, now: Time, peer: &str, from: &str, to: &str, data: &[u8], auth: &mut dyn AuthSource) {
        let Some(m) = Msg::parse(data) else { return };
        if self.log_sip {
            log!("sip: from server {peer}\n{}", String::from_utf8_lossy(data));
        }
        match m.start {
            Start::Response { .. } => {
                let Some(mut b) = super::branch(&m).map(String::from) else { return };
                if m.method() == "CANCEL" {
                    b += " CANCEL";
                }
                let ok = self.client.get(&b).is_some_and(|t| t.remote.as_deref() == Some(peer) && t.msg.method() == m.method());
                if ok {
                    self.client_answer(now, &b, m);
                }
            }
            Start::Request { .. } => self.peer_request(now, peer, from, to, m, auth),
        }
    }

    fn peer_request(&mut self, now: Time, peer: &str, from: &str, to: &str, m: Msg, auth: &mut dyn AuthSource) {
        // the phone must be registered where the request comes from
        if self.remote.get(from).is_none_or(|r| r.peer != peer) {
            log!("cluster: {peer} sent a request for a phone that isn't registered there");
            return;
        }
        let method = m.method().to_string();
        let origin = format!("server:{peer}");
        let Some(key) = key_from(&origin, &m, &method) else { return };
        if method == "ACK" {
            return self.in_call(now, None, from, m);
        }
        if self.server.contains_key(&key) || self.server.len() >= super::MAX_TRANSACTIONS {
            return;
        }
        let invite_key = key_from(&origin, &m, "INVITE").unwrap();
        let in_dialog = m.tag("To").is_some();
        let flow = Flow { proto: Proto::Udp, peer: (Ipv6Addr::UNSPECIFIED, 0), port: 0, sec: None };
        let tx = ServerTx { flow, req: m, last: None, forwarded: None, next: None, interval: T1, deadline: now + RINGING + 3 * TIMEOUT, remote: Some((peer.into(), from.into())) };
        self.server.insert(key.clone(), tx);
        let _ = to;
        match &method[..] {
            "CANCEL" => self.cancel(now, &key, &invite_key),
            _ if in_dialog => {
                let m = self.server[&key].req.clone();
                self.in_call(now, Some(&key), from, m);
            }
            "INVITE" => self.invite(now, &key, from, auth),
            "OPTIONS" => self.reply(now, &key, 200, "OK"),
            _ => self.reply(now, &key, 405, "Method Not Allowed"),
        }
    }
}
