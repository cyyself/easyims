//! Registration: IMS-AKA (RFC 3310), security agreement (RFC 3329, TS 33.203), reg event (RFC 3680).

use super::{token, Ims, Owner, Reg};
use crate::base::crypto::{ct_eq, md5};
use crate::epdg::ike::{prefix_of, Time};
use crate::log;
use crate::sim::milenage::Vector;
use crate::ims::net::{Flow, Proto, SecOffer, SetId, PS, SIP};
use crate::ims::sip::{self, Msg};
use crate::sim::store::AuthSource;
use crate::base::util::hex;
use base64::prelude::{Engine, BASE64_STANDARD as B64};

const MAX_EXPIRES: u64 = 3600;
const CHALLENGE_TIMEOUT: Time = 60_000;

/// A challenge we sent.
pub struct Pending {
    nonce: String,
    vector: Vector,
    set: Option<SetId>,
    deadline: Time,
}

/// A phone's subscription to its own registration state.
pub struct Subscription {
    call_id: String,
    /// The phone's From, and ours.
    remote: String,
    local: String,
    contact: String,
    cseq: u32,
}

/// The best of a phone's Security-Client offers.
fn choose_offer(values: &[&str]) -> Option<SecOffer> {
    const ALGS: [&str; 2] = ["hmac-sha-1-96", "hmac-md5-96"];
    const EALGS: [&str; 3] = ["aes-cbc", "null", "des-ede3-cbc"];
    values.iter().filter_map(|v| {
        let p = |n| sip::param(v, n).map(|s| s.to_ascii_lowercase());
        if !v.trim().get(..10)?.eq_ignore_ascii_case("ipsec-3gpp") {
            return None;
        }
        if p("prot").is_some_and(|x| x != "esp") || p("mod").is_some_and(|x| x != "trans") {
            return None;
        }
        let o = SecOffer {
            alg: p("alg")?,
            ealg: p("ealg").unwrap_or("null".into()),
            spi_uc: p("spi-c")?.parse().ok()?,
            spi_us: p("spi-s")?.parse().ok()?,
            port_uc: p("port-c")?.parse().ok()?,
            port_us: p("port-s")?.parse().ok()?,
        };
        let rank = (EALGS.iter().position(|e| *e == o.ealg)?, ALGS.iter().position(|a| *a == o.alg)?);
        Some((rank, o))
    }).min_by_key(|x| x.0).map(|x| x.1)
}

/// The digest of RFC 3310: like a password's, but the password is RES.
fn digest_response(authz: &str, method: &str, res: &[u8]) -> Option<String> {
    let d = |n| sip::digest(authz, n);
    let a1 = [d("username")?.as_bytes(), b":", d("realm")?.as_bytes(), b":", res].concat();
    let (ha1, ha2) = (hex(&md5(&a1)), hex(&md5(format!("{method}:{}", d("uri")?).as_bytes())));
    let nonce = d("nonce")?;
    let s = match d("qop") {
        Some(q) if !q.is_empty() => format!("{ha1}:{nonce}:{}:{}:{q}:{ha2}", d("nc")?, d("cnonce")?),
        _ => format!("{ha1}:{nonce}:{ha2}"),
    };
    Some(hex(&md5(s.as_bytes())))
}

impl Ims {
    pub(super) fn register(&mut self, now: Time, key: &str, auth: &mut dyn AuthSource) {
        let tx = &self.server[key];
        let (req, flow) = (tx.req.clone(), tx.flow);
        let authz = req.get("Authorization").unwrap_or("").to_string();
        let name = sip::digest(&authz, "username").filter(|u| !u.is_empty())
            .unwrap_or_else(|| sip::user(sip::uri_of(req.get("To").unwrap_or(""))));
        let imsi = name.split('@').next().unwrap_or("").to_string();
        let Some(number) = auth.number(&imsi) else {
            log!("ims: unknown subscriber {imsi:?}");
            return self.reply(now, key, 403, "Unknown Subscriber");
        };
        // the SIM that registers must be the SIM that opened the tunnel
        let tunnel = self.tunnels.get(&prefix_of(&flow.peer.0));
        if tunnel.is_some_and(|t| *t != imsi) {
            return self.reply(now, key, 403, "Wrong SIM");
        }
        let tunnelled = tunnel.is_some();
        // over Wi-Fi the tunnel was allowed already; over LTE it's VoLTE
        if !tunnelled && self.lte && !auth.allowed(&imsi, crate::sim::store::Service::VoLte) {
            log!("ims: {number} isn't allowed VoLTE");
            self.db.log(&imsi, &number, "refused", "", "VoLTE is off for this SIM");
            return self.reply(now, key, 403, "VoLTE Not Allowed");
        }
        // without a Contact, it only asks what's registered
        let query = req.values("Contact").is_empty();
        // already authenticated: it came through the SA of a registration
        if flow.sec.is_some() && self.regs.get(&imsi).is_some_and(|r| r.sec == flow.sec) {
            if query {
                return self.bindings(now, key, &imsi);
            }
            return self.accept(now, key, &imsi, &number, &req, flow);
        }
        let nonce = sip::digest(&authz, "nonce").unwrap_or("");
        if let Some(p) = self.pending.get(&imsi).filter(|p| p.nonce == nonce && !nonce.is_empty()) {
            if let Some(auts) = sip::digest(&authz, "auts") {
                let auts = B64.decode(auts).ok().and_then(|a| <[u8; 14]>::try_from(a).ok());
                let rand = p.vector.rand;
                if !auts.is_some_and(|a| auth.resync(&imsi, &rand, &a)) {
                    self.forget_pending(&imsi);
                    return self.reply(now, key, 403, "Bad AUTS");
                }
                return self.challenge(now, key, &imsi, &req, flow, tunnelled, auth);
            }
            let given = sip::digest(&authz, "response").unwrap_or("");
            let right = digest_response(&authz, "REGISTER", &p.vector.res);
            let ok = right.is_some_and(|r| ct_eq(r.as_bytes(), given.as_bytes()));
            let (set, protected) = (p.set, p.set == flow.sec);
            if !ok || !protected {
                log!("ims: {number} failed registration: {}", if ok { "it didn't use IPsec" } else { "wrong answer from the SIM" });
                self.forget_pending(&imsi);
                return self.reply(now, key, 403, "Authentication Failed");
            }
            self.pending.remove(&imsi);
            if query {
                // the SAs were for this question only
                self.stale.extend(set.map(|s| (now + 60_000, s)));
                return self.bindings(now, key, &imsi);
            }
            let old = self.regs.get(&imsi).and_then(|r| r.sec);
            if let Some(old) = old.filter(|o| Some(*o) != set) {
                self.stale.push((now + 60_000, old));
            }
            return self.accept(now, key, &imsi, &number, &req, flow);
        }
        self.challenge(now, key, &imsi, &req, flow, tunnelled, auth);
    }

    fn forget_pending(&mut self, imsi: &str) {
        if let Some(id) = self.pending.remove(imsi).and_then(|p| p.set) {
            self.net.remove_set(id);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn challenge(&mut self, now: Time, key: &str, imsi: &str, req: &Msg, flow: Flow, tunnelled: bool, auth: &mut dyn AuthSource) {
        let offers = req.values("Security-Client");
        let offer = choose_offer(&offers);
        if offer.is_none() && (!offers.is_empty() || !tunnelled) {
            // without IPsec, only the tunnel says who a phone is
            log!("ims: no IPsec algorithms in common: {offers:?}");
            return self.reply(now, key, 494, "Security Agreement Required");
        }
        let Some(vector) = auth.vector(imsi) else {
            return self.reply(now, key, 403, "Unknown Subscriber");
        };
        self.forget_pending(imsi);
        let mut set = None;
        let mut security = None;
        if let Some((o, keys)) = offer.and_then(|o| o.keys(&vector.ck, &vector.ik).map(|k| (o, k))) {
            let id = self.net.add_set(imsi, flow.peer.0, &o, keys);
            let s = self.net.set(id).unwrap();
            security = Some(format!(
                "ipsec-3gpp;q=0.1;prot=esp;mod=trans;spi-c={};spi-s={};port-c={};port-s={PS};alg={};ealg={}",
                s.spi_pc, s.spi_ps, s.port_pc, o.alg, o.ealg
            ));
            set = Some(id);
        }
        let nonce = B64.encode([vector.rand, vector.autn].concat());
        let www = format!("Digest realm=\"{}\",nonce=\"{nonce}\",algorithm=AKAv1-MD5,qop=\"auth\"", self.domain);
        self.pending.insert(imsi.into(), Pending { nonce, vector, set, deadline: now + CHALLENGE_TIMEOUT });
        self.reply_with(now, key, 401, "Unauthorized", |r| {
            r.add("WWW-Authenticate", www);
            if let Some(s) = security {
                r.add("Security-Server", s);
            }
        });
    }

    fn accept(&mut self, now: Time, key: &str, imsi: &str, number: &str, req: &Msg, flow: Flow) {
        let contact = req.values("Contact").first().map(|c| c.to_string()).unwrap_or_default();
        let asked = sip::param(sip::after_uri(&contact), "expires").or(req.get("Expires"))
            .and_then(|e| e.trim().parse().ok()).unwrap_or(MAX_EXPIRES);
        if asked == 0 || contact == "*" {
            if let Some(id) = self.regs.remove(imsi).and_then(|r| r.sec) {
                self.stale.push((now + 60_000, id));
            }
            self.announce(now, imsi);
            self.db.log(imsi, number, "unregistered", "", "");
            log!("ims: {number} unregistered");
            return self.reply(now, key, 200, "OK");
        }
        let expires = asked.min(MAX_EXPIRES);
        let uri = sip::uri_of(&contact).to_string();
        let (peer, port) = match flow.sec.and_then(|id| self.net.set(id)) {
            Some(s) => ((s.ue, s.port_us), s.port_pc),
            // the address is where it came from; only the port is taken from the Contact
            None => ((flow.peer.0, sip::host_port(&uri).map_or(flow.peer.1, |h| h.1)), SIP),
        };
        let params: Vec<String> = sip::split(sip::after_uri(&contact), ';').iter()
            .filter(|p| !p.to_ascii_lowercase().starts_with("expires")).map(|p| format!(";{p}")).collect();
        let params = params.concat();
        let contact = format!("<{uri}>{params};expires={expires}");
        let old = self.regs.remove(imsi);
        if old.is_none() {
            log!("ims: {number} registered");
            let how = format!("{}{}", if flow.proto == Proto::Udp { "UDP" } else { "TCP" }, if flow.sec.is_some() { ", IPsec" } else { "" });
            self.db.log(imsi, number, "registered", "", &how);
        }
        self.regs.insert(imsi.into(), Reg {
            imsi: imsi.into(),
            number: number.into(),
            contact: uri,
            params,
            peer,
            port,
            tcp: flow.proto != Proto::Udp,
            sec: flow.sec,
            expires: now + expires * 1000 + 10_000,
            subs: old.map(|o| o.subs).unwrap_or_default(),
        });
        self.remote.remove(imsi);
        self.announce(now, imsi);
        self.sms.wake(now, number);
        let ids = self.identities(imsi, number).iter().map(|i| format!("<{i}>")).collect::<Vec<_>>().join(", ");
        let route = format!("<sip:orig@[{}]:{}{};lr>", self.addr, if flow.sec.is_some() { PS } else { SIP }, self.transport_param());
        self.reply_with(now, key, 200, "OK", |r| {
            r.add("Contact", contact).add("Service-Route", route).add("P-Associated-URI", ids);
        });
    }

    /// Says what a phone has registered.
    fn bindings(&mut self, now: Time, key: &str, imsi: &str) {
        let contact = self.regs.get(imsi).map(|r| {
            format!("<{}>{};expires={}", r.contact, r.params, r.expires.saturating_sub(now + 10_000) / 1000)
        });
        self.reply_with(now, key, 200, "OK", |r| {
            if let Some(c) = contact {
                r.add("Contact", c);
            }
        });
    }

    /// A subscriber's public identities, the default one first.
    fn identities(&self, imsi: &str, number: &str) -> [String; 3] {
        [format!("sip:{number}@{}", self.domain), format!("tel:{number}"), format!("sip:{imsi}@{}", self.domain)]
    }

    pub(super) fn expire_registrations(&mut self, now: Time) {
        let gone: Vec<String> = self.regs.values().filter(|r| now >= r.expires).map(|r| r.imsi.clone()).collect();
        for imsi in gone {
            let r = self.regs.remove(&imsi).unwrap();
            self.announce(now, &imsi);
            self.db.log(&imsi, &r.number, "registration expired", "", "");
            log!("ims: {}'s registration expired", r.number);
            if let Some(id) = r.sec {
                self.net.remove_set(id);
            }
        }
        let late: Vec<String> = self.pending.iter().filter(|p| now >= p.1.deadline).map(|p| p.0.clone()).collect();
        for imsi in late {
            self.forget_pending(&imsi);
        }
    }

    // ---- reg event ----

    pub(super) fn subscribe(&mut self, now: Time, key: &str, imsi: &str) {
        let req = self.server[key].req.clone();
        let event = req.get("Event").unwrap_or("").split(';').next().unwrap_or("").trim();
        if event.eq_ignore_ascii_case("conference") {
            return self.conf_subscribe(now, key);
        }
        if !event.eq_ignore_ascii_case("reg") {
            return self.reply(now, key, 489, "Bad Event");
        }
        let expires: u64 = req.get("Expires").and_then(|e| e.trim().parse().ok()).unwrap_or(MAX_EXPIRES).min(MAX_EXPIRES);
        let call_id = req.get("Call-ID").unwrap_or("").to_string();
        let contact = req.values("Contact").first().map_or(String::new(), |c| sip::uri_of(c).into());
        let me = self.us();
        let Some(reg) = self.regs.get_mut(imsi) else { return };
        if !reg.subs.iter().any(|s| s.call_id == call_id) {
            if reg.subs.len() >= 4 {
                reg.subs.remove(0);
            }
            let to = req.get("To").unwrap_or("");
            let local = if req.tag("To").is_some() { to.into() } else { format!("{to};tag={}", token(6)) };
            reg.subs.push(Subscription { call_id: call_id.clone(), remote: req.get("From").unwrap_or("").into(), local, contact, cseq: 0 });
        }
        let i = reg.subs.iter().position(|s| s.call_id == call_id).unwrap();
        let local = reg.subs[i].local.clone();
        self.reply_with(now, key, 200, "OK", |r| {
            r.set("To", local);
            r.add("Contact", me).add("Expires", expires.to_string());
        });
        self.notify(now, imsi, i, expires);
        if expires == 0 {
            self.regs.get_mut(imsi).unwrap().subs.remove(i);
        }
    }

    /// Our own Contact.
    pub(super) fn us(&self) -> String {
        format!("<sip:[{}]:{PS}>", self.addr)
    }

    fn notify(&mut self, now: Time, imsi: &str, i: usize, expires: u64) {
        let me = self.us();
        let reg = &self.regs[imsi];
        let left = reg.expires.saturating_sub(now + 10_000) / 1000;
        let mut xml = String::from("<?xml version=\"1.0\"?>\r\n");
        xml += &format!("<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"{}\" state=\"full\">\r\n", reg.subs[i].cseq);
        for (n, id) in self.identities(imsi, &reg.number).iter().enumerate() {
            xml += &format!(
                "<registration aor=\"{id}\" id=\"r{n}\" state=\"active\"><contact id=\"c{n}\" state=\"active\" event=\"registered\" expires=\"{left}\"><uri>{}</uri></contact></registration>\r\n",
                escape(&reg.contact)
            );
        }
        xml += "</reginfo>\r\n";
        let s = &mut self.regs.get_mut(imsi).unwrap().subs[i];
        s.cseq += 1;
        let mut m = Msg::request("NOTIFY", &s.contact);
        m.add("Max-Forwards", "70").add("From", s.local.clone()).add("To", s.remote.clone()).add("Call-ID", s.call_id.clone());
        m.add("CSeq", format!("{} NOTIFY", s.cseq)).add("Contact", me).add("Event", "reg");
        m.add("Subscription-State", if expires > 0 { format!("active;expires={expires}") } else { "terminated;reason=timeout".into() });
        m.add("Content-Type", "application/reginfo+xml");
        m.body = xml.into_bytes();
        self.send(now, imsi, m, Owner::Nobody);
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2617_digest() {
        // RFC 2617 section 3.5: the same arithmetic, with a password
        let h = r#"Digest username="Mufasa", realm="testrealm@host.com", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", uri="/dir/index.html", qop=auth, nc=00000001, cnonce="0a4f113b""#;
        assert_eq!(digest_response(h, "GET", b"Circle Of Life").unwrap(), "6629fae49393a05397450978507c4ef1");
    }

    #[test]
    fn offers() {
        let v = [
            "ipsec-3gpp; alg=hmac-md5-96; ealg=null; spi-c=1; spi-s=2; port-c=3; port-s=4",
            "ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-gcm; spi-c=1; spi-s=2; port-c=3; port-s=4",
            "ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; prot=esp; mod=trans; spi-c=11; spi-s=22; port-c=33; port-s=44",
            "tls;q=0.1",
        ];
        let o = choose_offer(&v).unwrap();
        assert_eq!((&o.alg[..], &o.ealg[..], o.spi_uc, o.spi_us, o.port_uc, o.port_us), ("hmac-sha-1-96", "aes-cbc", 11, 22, 33, 44));
        assert!(choose_offer(&["é", "ipsec-3gpp"]).is_none());
    }
}
