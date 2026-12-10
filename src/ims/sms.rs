//! SMS over IMS (TS 24.341): an SMS centre that stores each message until its phone takes it.
//! Two layers travel in a SIP MESSAGE: RP (TS 24.011) between phone and centre, and in it
//! TP (TS 23.040), the message itself.

use super::{token, Ims, Owner};
use crate::epdg::ike::Time;
use crate::log;
use crate::ims::sip::Msg;
use crate::sim::store::AuthSource;
use crate::base::util::{hex, unhex, Reader};
use std::time::{SystemTime, UNIX_EPOCH};

const CONTENT_TYPE: &str = "application/vnd.3gpp.sms";
use crate::config::SMS_CENTRE as CENTRE;
const MAX_QUEUE: usize = 2000;
const MAX_PER_PHONE: usize = 200;
const KEEP: u64 = 7 * 24 * 3600;
const MAX_TRIES: u32 = 20;
/// How often to deliver a message that the phone takes but doesn't acknowledge. Once more may
/// show it twice; not doing so may lose it.
const MAX_UNCONFIRMED: u32 = 3;
const RETRY: Time = 60_000;
/// For how long a phone may repeat a message because it didn't get our acknowledgement.
const DUPLICATES: Time = 600_000;

// TP-Status, for the sender
const DELIVERED: u8 = 0;
const EXPIRED: u8 = 0x46;
/// No response from the recipient, and we've stopped trying.
const NO_RESPONSE: u8 = 0x62;

// RP causes
const UNKNOWN_NUMBER: u8 = 1;
const CONGESTION: u8 = 42;
const INVALID: u8 = 95;

type Stored = crate::db::Sms;

struct Queued {
    m: Stored,
    next: Time,
    state: State,
    /// The RP reference it was last sent with. Its acknowledgement may come late.
    reference: Option<u8>,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Waiting,
    Sent,
    /// The phone's SIP said yes; its SMS layer hasn't yet.
    Taken,
    /// Handed to the server the phone is registered with, which hasn't said it has it.
    Handed,
}

pub struct Sms {
    db: crate::db::Db,
    queue: Vec<Queued>,
    reference: u8,
    /// Recently accepted messages, to recognize a repeated one.
    recent: Vec<(Time, Vec<u8>)>,
    /// Texts other servers handed us lately, by server and their ID: a repeat is no new text.
    taken: Vec<(String, u64)>,
}

fn unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

// ---- encoding ----

/// Digits, two to a byte, the first in the low half.
pub(crate) fn bcd(digits: &str) -> Vec<u8> {
    let d: Vec<u8> = digits.bytes().map(|b| b.wrapping_sub(b'0') & 15).collect();
    d.chunks(2).map(|c| c[0] | c.get(1).unwrap_or(&15) << 4).collect()
}

pub(crate) fn unbcd(b: &[u8], n: usize) -> Option<String> {
    let mut s = String::new();
    for d in b.iter().flat_map(|b| [b & 15, b >> 4]).take(n) {
        s.push(char::from_digit(d as u32, 10)?);
    }
    Some(s)
}

pub(crate) fn tp_address(number: &str) -> Vec<u8> {
    [&[number.len() as u8, 0x81], &bcd(number)[..]].concat()
}

/// A service centre time stamp, in UTC.
fn timestamp(t: u64) -> Vec<u8> {
    let (days, s) = (t / 86400, t % 86400);
    // civil date from days: Howard Hinnant's algorithm
    let z = days as i64 + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let year = yoe + era * 400 + (month <= 2) as i64;
    [year % 100, month, day, (s / 3600) as i64, (s / 60 % 60) as i64, (s % 60) as i64, 0].iter()
        .map(|v| (v % 10 << 4 | v / 10) as u8).collect()
}

#[derive(Debug, PartialEq)]
struct Submit {
    reference: u8,
    to: String,
    pid: u8,
    dcs: u8,
    udhi: bool,
    report: bool,
    /// The phone isn't sure that we don't have it already.
    repeated: bool,
    /// Unix time.
    expires: Option<u64>,
    udl: u8,
    ud: Vec<u8>,
}

/// The inverse of `timestamp`, with a time zone.
pub(crate) fn parse_timestamp(b: &[u8]) -> Option<u64> {
    let digits = |b: u8| (b & 15 < 10 && b >> 4 < 10).then_some((b & 15) as i64 * 10 + (b >> 4) as i64);
    let [year, month, day, h, m, s]: [i64; 6] = b.get(..6)?.iter().map(|b| digits(*b)).collect::<Option<Vec<_>>>()?.try_into().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || h > 23 || m > 59 || s > 59 {
        return None;
    }
    // quarters of an hour, with a sign
    let zone = digits(b.get(6)? & !8)? * 900 * if b[6] & 8 != 0 { -1 } else { 1 };
    let y = 2000 + year - (month <= 2) as i64;
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    u64::try_from(days * 86400 + h * 3600 + m * 60 + s - zone).ok()
}

/// When a validity period ends (TS 23.040 section 9.2.3.12).
fn validity(format: u8, v: &[u8], now: u64) -> Option<u64> {
    let relative = |v: u8| {
        let v = v as u64;
        60 * match v {
            0..=143 => (v + 1) * 5,
            144..=167 => 12 * 60 + (v - 143) * 30,
            168..=196 => (v - 166) * 24 * 60,
            _ => (v - 192) * 7 * 24 * 60,
        }
    };
    let digits = |b: u8| (b & 15) as u64 * 10 + (b >> 4) as u64;
    match (format, v) {
        (2, [v]) => Some(now + relative(*v)),
        // one in the past means that the phone's clock is wrong
        (3, v) => parse_timestamp(v).filter(|t| *t > now),
        (1, [kind, v @ ..]) => match kind & 7 {
            1 => Some(now + relative(v[0])),
            2 => Some(now + v[0] as u64),
            3 => Some(now + digits(v[0]) * 3600 + digits(v[1]) * 60 + digits(v[2])),
            _ => None,
        },
        _ => None,
    }
}

fn parse_submit(tp: &[u8], now: u64) -> Option<Submit> {
    let mut r = Reader(tp);
    let first = r.u8()?;
    if first & 3 != 1 {
        return None;
    }
    let reference = r.u8()?;
    let (n, kind) = (r.u8()? as usize, r.u8()?);
    if n == 0 || n > 20 || kind & 0x70 == 0x50 {
        return None; // not a number
    }
    let to = unbcd(r.take(n.div_ceil(2))?, n)?;
    let (pid, dcs) = (r.u8()?, r.u8()?);
    let format = first >> 3 & 3;
    let expires = validity(format, r.take([0, 7, 1, 7][format as usize])?, now);
    let udl = r.u8()?;
    // septets or bytes, by the alphabet
    let alphabet8 = match dcs >> 4 {
        0..=7 => dcs & 0x20 != 0 || dcs & 0x0c == 4 || dcs & 0x0c == 8,
        14 => true,
        15 => dcs & 4 != 0,
        _ => false,
    };
    let len = if alphabet8 { udl as usize } else { (udl as usize * 7).div_ceil(8) };
    if len > 140 {
        return None;
    }
    let ud = r.take(len)?.to_vec();
    let flag = |bit: u8| first & bit != 0;
    Some(Submit { reference, to, pid, dcs, udhi: flag(0x40), report: flag(0x20), repeated: flag(4), expires, udl, ud })
}

fn deliver(from: &str, s: &Submit, now: u64) -> Vec<u8> {
    let mut v = vec![0x04 | if s.udhi { 0x40 } else { 0 }];
    v.extend(tp_address(from));
    v.extend([s.pid, s.dcs]);
    v.extend(timestamp(now));
    v.push(s.udl);
    v.extend(&s.ud);
    v
}

/// Tells a sender what became of its message.
fn status_report(reference: u8, to: &str, sent: u64, now: u64, status: u8) -> Vec<u8> {
    let mut v = vec![0x06, reference];
    v.extend(tp_address(to));
    v.extend(timestamp(sent));
    v.extend(timestamp(now));
    v.push(status);
    v
}

/// The TPDU in an RP-DATA from a phone, after its type and reference.
fn rp_data(r: &mut Reader) -> Option<Vec<u8>> {
    let n = r.u8()? as usize;
    r.take(n)?; // originator: empty
    let n = r.u8()? as usize;
    r.take(n)?; // the SMS centre the SIM names: it's us, whatever it says
    let n = r.u8()? as usize;
    Some(r.take(n)?.to_vec())
}

impl Sms {
    pub fn open(db: crate::db::Db) -> Sms {
        let queue = db.load_sms().into_iter().map(|m| Queued { m, next: 0, state: State::Waiting, reference: None }).collect();
        Sms { db, queue, reference: 0, recent: vec![], taken: vec![] }
    }

    fn save(&self, m: &Stored) -> bool {
        self.db.save_sms(m)
    }

    /// Stores a message. False if there's no room.
    fn add(&mut self, from: &str, to: &str, tpdu: &[u8], report: Option<u8>, expires: Option<u64>) -> bool {
        if self.queue.len() >= MAX_QUEUE || self.queue.iter().filter(|q| q.m.to == to).count() >= MAX_PER_PHONE {
            return false;
        }
        let last = self.queue.iter().map(|q| q.m.id).max().unwrap_or(0);
        let micros = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_micros() as u64);
        let m = Stored { id: micros.max(last + 1), from: from.into(), to: to.into(), tpdu: hex(tpdu), created: unix(), tries: 0, unconfirmed: 0, expires, report };
        if !self.save(&m) {
            return false;
        }
        self.queue.push(Queued { m, next: 0, state: State::Waiting, reference: None });
        true
    }

    fn remove(&mut self, id: u64) -> Option<Stored> {
        self.db.delete_sms(id);
        let i = self.queue.iter().position(|q| q.m.id == id)?;
        Some(self.queue.remove(i).m)
    }

    fn retry(&mut self, now: Time, id: u64) {
        let Some(q) = self.queue.iter_mut().find(|q| q.m.id == id) else { return };
        (q.state, q.next) = (State::Waiting, now + RETRY);
        if q.m.tries >= MAX_TRIES || q.m.unconfirmed >= MAX_UNCONFIRMED {
            log!("sms: gave up on a message to {}", q.m.to);
            self.end(id, NO_RESPONSE);
        }
    }

    /// A message has been delivered, or never will be. Its sender may want to know.
    fn end(&mut self, id: u64, status: u8) {
        let Some(m) = self.remove(id) else { return };
        // status reports are texts too, from the phone a text went to: not worth a line
        let report = unhex(&m.tpdu).is_some_and(|t| t.first().is_some_and(|b| b & 3 == 2));
        if !report {
            match status {
                DELIVERED => self.db.log("", &m.to, "text received", &m.from, ""),
                EXPIRED => self.db.log("", &m.from, "text not delivered", &m.to, "it expired"),
                _ => self.db.log("", &m.from, "text not delivered", &m.to, "the phone never confirmed it"),
            }
        }
        if let Some(reference) = m.report {
            self.add(&m.to, &m.from, &status_report(reference, &m.to, m.created, unix(), status), None, None);
        }
    }

    /// A phone is back: try its messages soon, once it has settled.
    pub(super) fn wake(&mut self, now: Time, number: &str) {
        for q in self.queue.iter_mut().filter(|q| q.m.to == number && q.state == State::Waiting) {
            q.next = now + 2_000;
        }
    }
}

impl Ims {
    /// A text another server hands us, for a phone registered here.
    pub fn peer_text(&mut self, now: Time, peer: &str, t: crate::cluster::Text) {
        let tpdu = unhex(&t.tpdu).unwrap_or_default();
        let seen = self.sms.taken.iter().any(|x| x.0 == peer && x.1 == t.id);
        if !seen {
            if tpdu.is_empty() || t.to.len() > 20 || t.from.len() > 20 || !self.sms.add(&t.from, &t.to, &tpdu, t.report, t.expires) {
                return; // it keeps trying, or gives up and tells the sender
            }
            self.sms.taken.push((peer.into(), t.id));
            if self.sms.taken.len() > MAX_QUEUE {
                self.sms.taken.remove(0);
            }
            self.sms.wake(now, &t.to);
        }
        self.peer_out.push_back((Some(peer.into()), crate::cluster::Msg::TextTaken(t.id)));
    }

    /// Another server has a text we handed it: it's no longer ours.
    pub fn text_taken(&mut self, id: u64) {
        if self.sms.queue.iter().any(|q| q.m.id == id && q.state == State::Handed) {
            self.sms.remove(id);
        }
    }

    pub(super) fn sms_peer_down(&mut self, _peer: &str) {
        for q in self.sms.queue.iter_mut().filter(|q| q.state == State::Handed) {
            q.state = State::Waiting;
        }
    }

    pub(super) fn is_sms(m: &Msg) -> bool {
        m.method() == "MESSAGE" && m.get("Content-Type").is_some_and(|c| c.to_ascii_lowercase().starts_with(CONTENT_TYPE))
    }

    /// A MESSAGE from a phone.
    pub(super) fn sms(&mut self, now: Time, key: &str, imsi: &str, auth: &mut dyn AuthSource) {
        let req = self.server[key].req.clone();
        self.reply(now, key, 202, "Accepted");
        let mut r = Reader(&req.body);
        let (Some(kind), Some(reference)) = (r.u8(), r.u8()) else { return };
        let call_id = req.get("Call-ID").unwrap().to_string();
        let number = self.regs[imsi].number.clone();
        match kind & 7 {
            0 => {
                let result = match rp_data(&mut r).and_then(|t| parse_submit(&t, unix())) {
                    Some(s) => {
                        let to = s.to.clone();
                        let r = self.submit(now, &number, s, auth);
                        let what = if r.is_ok() { "text sent" } else { "text refused" };
                        self.note(imsi, what, &to, &r.err().map(|c| format!("cause {c}")).unwrap_or_default());
                        r
                    }
                    None => Err(INVALID),
                };
                let answer = match result {
                    Ok(()) => vec![3, reference],
                    Err(cause) => vec![5, reference, 1, cause],
                };
                self.send_sms(now, imsi, answer, Some(&call_id), Owner::Nobody);
            }
            kind @ (2 | 4) => {
                // RP-ACK or RP-ERROR for a message we delivered
                let q = self.sms.queue.iter()
                    .find(|q| q.m.to == number && q.reference == Some(reference));
                let Some((id, state)) = q.map(|q| (q.m.id, q.state)) else { return };
                if kind == 2 {
                    log!("sms: delivered to {number}");
                    self.sms.end(id, DELIVERED);
                } else if state != State::Waiting {
                    log!("sms: {number} refused a message (cause {})", r.0.get(1).unwrap_or(&0));
                    self.sms.retry(now, id);
                }
            }
            6 => {
                // the phone has room again
                self.sms.wake(now, &number);
                self.send_sms(now, imsi, vec![3, reference], Some(&call_id), Owner::Nobody);
            }
            _ => {}
        }
    }

    fn submit(&mut self, now: Time, from: &str, s: Submit, auth: &mut dyn AuthSource) -> Result<(), u8> {
        if auth.imsi(&s.to).is_none() {
            log!("sms: {from} sent a message to {}, which nobody has", s.to);
            return Err(UNKNOWN_NUMBER);
        }
        // a phone may repeat a message when our acknowledgement is lost, and says so. Otherwise
        // it's a new one, even if it looks the same: some phones always use the same reference.
        let print = [from.as_bytes(), b" ", s.to.as_bytes(), &[s.reference], &s.ud].concat();
        self.sms.recent.retain(|x| now < x.0 + DUPLICATES);
        if s.repeated && self.sms.recent.iter().any(|x| x.1 == print) {
            return Ok(());
        }
        if !self.sms.add(from, &s.to, &deliver(from, &s, unix()), s.report.then_some(s.reference), s.expires) {
            return Err(CONGESTION);
        }
        self.sms.recent.push((now, print));
        if self.sms.recent.len() > MAX_QUEUE {
            self.sms.recent.remove(0);
        }
        log!("sms: {from} to {}", s.to);
        Ok(())
    }

    /// Whether it went: false if there's no room for another transaction.
    fn send_sms(&mut self, now: Time, imsi: &str, body: Vec<u8>, answers: Option<&str>, owner: Owner) -> bool {
        let Some(r) = self.regs.get(imsi) else { return false };
        let me = format!("<sip:+{CENTRE}@{};user=phone>", self.domain);
        let mut m = Msg::request("MESSAGE", &r.contact);
        m.add("Max-Forwards", "70").add("From", format!("{me};tag={}", token(6)));
        m.add("To", format!("<sip:{}@{}>", r.number, self.domain));
        m.add("Call-ID", token(12)).add("CSeq", "1 MESSAGE").add("P-Asserted-Identity", me);
        m.add("P-Called-Party-ID", format!("<sip:{}@{}>", r.number, self.domain));
        m.add("Request-Disposition", "no-fork").add("Accept-Contact", "*;+g.3gpp.smsip");
        if let Some(id) = answers {
            m.add("In-Reply-To", id);
        }
        m.add("Content-Type", CONTENT_TYPE);
        m.body = body;
        self.send(now, imsi, m, owner).is_some()
    }

    /// The SIP answer to a message we delivered.
    pub(super) fn sms_response(&mut self, now: Time, id: u64, code: u16) {
        let Some(q) = self.sms.queue.iter_mut().find(|q| q.m.id == id) else { return };
        match (code, q.state) {
            (200..=299, State::Sent) => (q.state, q.next) = (State::Taken, now + RETRY),
            (300.., State::Sent) => self.sms.retry(now, id),
            _ => {}
        }
    }

    pub(super) fn poll_sms(&mut self, now: Time) {
        if self.sms.queue.is_empty() {
            return;
        }
        let today = unix();
        let old = |m: &Stored| today >= (m.created + KEEP).min(m.expires.unwrap_or(u64::MAX));
        let gone: Vec<u64> = self.sms.queue.iter().filter(|q| old(&q.m) && q.state == State::Waiting).map(|q| q.m.id).collect();
        for id in gone {
            self.sms.end(id, EXPIRED);
        }
        // taken, but never acknowledged
        let late: Vec<u64> = self.sms.queue.iter().filter(|q| q.state == State::Taken && now >= q.next).map(|q| q.m.id).collect();
        for id in late {
            let q = self.sms.queue.iter_mut().find(|q| q.m.id == id).unwrap();
            q.m.unconfirmed += 1;
            let m = q.m.clone();
            self.sms.save(&m);
            self.sms.retry(now, id);
        }
        // handed to another server, which never said it has it: try again
        for q in self.sms.queue.iter_mut().filter(|q| q.state == State::Handed && now >= q.next) {
            (q.state, q.next) = (State::Waiting, now);
        }
        // one at a time for each phone, oldest first
        let mut busy: Vec<String> = self.sms.queue.iter().filter(|q| q.state != State::Waiting).map(|q| q.m.to.clone()).collect();
        for i in 0..self.sms.queue.len() {
            let q = &self.sms.queue[i];
            let to = q.m.to.clone();
            if q.state != State::Waiting || busy.contains(&to) {
                continue;
            }
            busy.push(to.clone());
            if now < q.next {
                continue;
            }
            let Some(imsi) = self.regs.values().find(|r| r.number == to).map(|r| r.imsi.clone()) else {
                // registered with another server: it takes over
                let Some(peer) = self.remote.values().find(|r| r.number == to).map(|r| r.peer.clone()) else { continue };
                let q = &mut self.sms.queue[i];
                (q.state, q.next) = (State::Handed, now + RETRY);
                let m = &q.m;
                let t = crate::cluster::Text { id: m.id, from: m.from.clone(), to: m.to.clone(), tpdu: m.tpdu.clone(), created: m.created, expires: m.expires, report: m.report };
                self.peer_out.push_back((Some(peer), crate::cluster::Msg::Text(t)));
                continue;
            };
            if !self.reachable(&imsi) {
                continue;
            }
            self.sms.reference = self.sms.reference.wrapping_add(1);
            let reference = self.sms.reference;
            for q in self.sms.queue.iter_mut().filter(|q| q.reference == Some(reference)) {
                q.reference = None; // used again
            }
            let q = &mut self.sms.queue[i];
            (q.state, q.reference) = (State::Sent, Some(reference));
            q.m.tries += 1;
            let m = q.m.clone();
            self.sms.save(&m);
            let tpdu = unhex(&m.tpdu).unwrap_or_default();
            let centre = [&[0x91], &bcd(CENTRE)[..]].concat();
            let body = [&[1, reference, centre.len() as u8], &centre[..], &[0, tpdu.len() as u8], &tpdu].concat();
            // nothing would answer or time out, and the queue for this phone would be stuck
            if !self.send_sms(now, &imsi, body, None, Owner::Sms(m.id)) {
                self.sms.retry(now, m.id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding() {
        assert_eq!(bcd("10025"), [0x01, 0x20, 0xf5]);
        assert_eq!(unbcd(&[0x01, 0x20, 0xf5], 5).unwrap(), "10025");
        assert_eq!(unbcd(&[0xab], 2), None);
        // 2024-02-29 23:59:58 UTC
        assert_eq!(timestamp(1709251198), [0x42, 0x20, 0x92, 0x32, 0x95, 0x85, 0]);
        assert_eq!(timestamp(0), [0x07, 0x10, 0x10, 0, 0, 0, 0]);
    }

    #[test]
    fn validity_periods() {
        let (min, hour, day) = (60, 3600, 86400);
        for (v, t) in [(0, 5 * min), (143, 12 * hour), (144, 12 * hour + 30 * min), (167, 24 * hour), (168, 2 * day), (196, 30 * day), (197, 35 * day), (255, 441 * day)] {
            assert_eq!(validity(2, &[v], 100), Some(100 + t), "{v}");
        }
        assert_eq!(validity(1, &[1, 0, 0, 0, 0, 0, 0], 0), Some(300));
        assert_eq!(validity(1, &[2, 9, 0, 0, 0, 0, 0], 0), Some(9));
        assert_eq!(validity(1, &[3, 0x10, 0x20, 0x30, 0, 0, 0], 0), Some(hour + 2 * min + 3));
        assert_eq!(validity(1, &[0; 7], 0), None);
        for t in [1709251198, 1735689599, 1740787200, 4102444799] {
            assert_eq!(parse_timestamp(&timestamp(t)), Some(t));
            assert_eq!(validity(3, &timestamp(t), t), None, "already over");
        }
        // two hours east, and west, of Greenwich
        let mut v = timestamp(1709251198);
        v[6] = 0x80;
        assert_eq!(parse_timestamp(&v), Some(1709251198 - 2 * hour));
        v[6] = 0x88;
        assert_eq!(parse_timestamp(&v), Some(1709251198 + 2 * hour));
        assert_eq!(parse_timestamp(&[0x42; 7]), None);
    }

    #[test]
    fn submit_survives_garbage() {
        // "hellohello" to 1002, from the usual example of 7-bit packing
        let good = unhex("01070481012000000AE8329BFD4697D9EC37").unwrap();
        let s = parse_submit(&good, 0).unwrap();
        assert_eq!((&s.to[..], s.udl, s.ud.len()), ("1002", 10, 9));
        for i in 0..good.len() {
            assert_eq!(parse_submit(&good[..i], 0), None);
        }
        for _ in 0..100_000 {
            let r = crate::base::crypto::random::<24>();
            parse_submit(&r, 0);
            parse_timestamp(&r);
            validity(r[0] & 3, &r[1..8], 0);
            rp_data(&mut Reader(&r));
        }
    }
}
