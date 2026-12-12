//! Video calls: H.264 over RTP (RFC 6184), with RTCP keyframe requests (RFC 4585 PLI, RFC 5104
//! FIR) and the 3GPP video orientation (CVO, TS 26.114).
//!
//! The phone doesn't encode or decode pictures: the browser does, with WebCodecs. The phone gets
//! whole access units in Annex B form (start codes before each NAL unit) and gives them back the
//! same way, so here it's only cutting them into packets and putting them together again.

use std::collections::VecDeque;

/// The most H.264 payload in one packet: with RTP, UDP, IPv6 and ESP it stays well inside the
/// tunnel's 1280.
pub const MAX_PAYLOAD: usize = 1100;
/// An access unit bigger than this is dropped: no sensible call sends one.
const MAX_FRAME: usize = 2 << 20;

/// What the video path hands to the page.
#[derive(Debug, Clone, PartialEq)]
pub enum Out {
    /// An access unit in Annex B form. `rotation` is clockwise degrees to show it upright.
    Frame { data: Vec<u8>, key: bool, rotation: u16 },
    /// The other side wants a keyframe.
    KeyFrame,
}

/// The NAL units of an Annex B access unit.
pub fn nal_units(au: &[u8]) -> Vec<&[u8]> {
    let mut starts = vec![];
    let mut i = 0;
    while i + 3 <= au.len() {
        if au[i] == 0 && au[i + 1] == 0 && au[i + 2] == 1 {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut out = vec![];
    for (k, &s) in starts.iter().enumerate() {
        let mut end = starts.get(k + 1).map_or(au.len(), |n| n - 3);
        // a four-byte start code leaves a zero behind
        while end > s && au[end - 1] == 0 && k + 1 < starts.len() {
            end -= 1;
        }
        if end > s {
            out.push(&au[s..end]);
        }
    }
    out
}

/// Whether an access unit can be decoded on its own: it has an IDR slice.
pub fn is_key(au: &[u8]) -> bool {
    nal_units(au).iter().any(|n| n[0] & 0x1f == 5)
}

/// Cuts access units into RTP packets.
pub struct Packetizer {
    pub pt: u8,
    seq: u16,
    ts: u32,
    pub ssrc: u32,
    /// The last access unit's time (µs) and when it was sent (ms), to say what RTP time it is.
    last: Option<(u64, u64)>,
    /// Packets and payload bytes sent.
    sent: (u32, u32),
}

impl Packetizer {
    pub fn new(pt: u8) -> Packetizer {
        let r = crate::base::crypto::random::<10>();
        Packetizer {
            pt, seq: u16::from_be_bytes([r[0], r[1]]), ts: u32::from_be_bytes(r[2..6].try_into().unwrap()),
            ssrc: u32::from_be_bytes(r[6..10].try_into().unwrap()), last: None, sent: (0, 0),
        }
    }

    /// Notes when an access unit taken at `micros` went out (`now`, in ms).
    pub fn sent_at(&mut self, micros: u64, now: u64) {
        self.last = Some((micros, now));
    }

    /// What a sender report says at `now` (ms): SSRC, RTP time, packets and bytes sent.
    pub fn report(&self, now: u64) -> Option<(u32, u32, u32, u32)> {
        let (micros, at) = self.last?;
        let rtp = self.ts.wrapping_add(((micros + now.saturating_sub(at) * 1000) * 9 / 100) as u32);
        Some((self.ssrc, rtp, self.sent.0, self.sent.1))
    }

    /// One access unit, taken at `micros` (any clock that only goes forward). Single NAL unit
    /// packets when they fit, FU-A fragments when they don't; the last packet is marked.
    pub fn packets(&mut self, au: &[u8], micros: u64) -> Vec<Vec<u8>> {
        let ts = self.ts.wrapping_add((micros * 9 / 100) as u32);
        let mut payloads: Vec<Vec<u8>> = vec![];
        for nal in nal_units(au) {
            // access unit delimiters say nothing that the marker bit doesn't
            if nal[0] & 0x1f == 9 {
                continue;
            }
            if nal.len() <= MAX_PAYLOAD {
                payloads.push(nal.to_vec());
                continue;
            }
            let (head, body) = (nal[0], &nal[1..]);
            let chunks: Vec<&[u8]> = body.chunks(MAX_PAYLOAD - 2).collect();
            for (i, c) in chunks.iter().enumerate() {
                let mut p = vec![(head & 0xe0) | 28, head & 0x1f];
                if i == 0 {
                    p[1] |= 0x80;
                }
                if i + 1 == chunks.len() {
                    p[1] |= 0x40;
                }
                p.extend_from_slice(c);
                payloads.push(p);
            }
        }
        let n = payloads.len();
        payloads.into_iter().enumerate().map(|(i, p)| {
            let packet = super::rtp::build(self.pt, i + 1 == n, self.seq, ts, self.ssrc, &p);
            self.seq = self.seq.wrapping_add(1);
            self.sent = (self.sent.0.wrapping_add(1), self.sent.1.wrapping_add(p.len() as u32));
            packet
        }).collect()
    }
}

/// The parts of an RTP packet that video needs.
struct Packet<'a> {
    pt: u8,
    marker: bool,
    seq: u16,
    ts: u32,
    ssrc: u32,
    /// The value of the CVO element, if the packet has one.
    cvo: Option<u8>,
    payload: &'a [u8],
}

fn parse(d: &[u8], cvo_id: Option<u8>) -> Option<Packet<'_>> {
    if d.len() < 12 || d[0] >> 6 != 2 {
        return None;
    }
    let mut at = 12 + (d[0] & 15) as usize * 4;
    let mut cvo = None;
    if d[0] & 0x10 != 0 {
        let profile = u16::from_be_bytes([*d.get(at)?, *d.get(at + 1)?]);
        let n = u16::from_be_bytes([*d.get(at + 2)?, *d.get(at + 3)?]) as usize * 4;
        let ext = d.get(at + 4..at + 4 + n)?;
        // one-byte elements (RFC 8285): ID and length-1 in a byte, then the data
        if let (0xbede, Some(want)) = (profile, cvo_id) {
            let mut i = 0;
            while i < ext.len() {
                let (id, len) = (ext[i] >> 4, (ext[i] & 15) as usize + 1);
                if id == 0 {
                    i += 1;
                    continue;
                }
                if id == 15 {
                    break;
                }
                if id == want {
                    cvo = ext.get(i + 1).copied();
                }
                i += 1 + len;
            }
        }
        at += 4 + n;
    }
    let mut end = d.len();
    if d[0] & 0x20 != 0 {
        end = end.checked_sub(*d.last()? as usize)?;
    }
    Some(Packet {
        pt: d[1] & 0x7f,
        marker: d[1] & 0x80 != 0,
        seq: u16::from_be_bytes([d[2], d[3]]),
        ts: u32::from_be_bytes(d[4..8].try_into().unwrap()),
        ssrc: u32::from_be_bytes(d[8..12].try_into().unwrap()),
        cvo,
        payload: d.get(at..end)?,
    })
}

/// Clockwise degrees for a CVO value: rotation in its two low bits, as WebRTC reads it.
fn rotation(cvo: u8) -> u16 {
    (cvo & 3) as u16 * 90
}

/// Puts received packets back into access units. After a loss, nothing comes out until a
/// keyframe, and the caller is told to ask for one.
pub struct Depacketizer {
    pub pt: u8,
    pub cvo_id: Option<u8>,
    frame: Vec<u8>,
    ts: Option<u32>,
    last_seq: Option<u16>,
    /// A packet of this frame is missing.
    broken: bool,
    /// A FU-A unit is being put together.
    in_fu: bool,
    need_key: bool,
    /// Parameter sets (and SEI) that came as a frame of their own: some phones send SPS and PPS
    /// on a timestamp of their own, marked, before the keyframe. They go in front of the next
    /// frame, which can't be decoded without them.
    prefix: Vec<u8>,
    rotation: u16,
    /// The sender's SSRC, for our keyframe requests.
    pub ssrc: Option<u32>,
    pub out: VecDeque<Out>,
    /// Losses since the last keyframe request.
    pub lost: bool,
    /// For the log: packets taken, frames put together (and keyframes), frames thrown away.
    pub packets: u64,
    pub frames: u64,
    pub keys: u64,
    pub dropped: u64,
}

impl Depacketizer {
    pub fn new(pt: u8, cvo_id: Option<u8>) -> Depacketizer {
        Depacketizer {
            pt, cvo_id, frame: vec![], ts: None, last_seq: None, broken: false, in_fu: false, need_key: true, prefix: vec![], rotation: 0, ssrc: None,
            out: VecDeque::new(), lost: false, packets: 0, frames: 0, keys: 0, dropped: 0,
        }
    }

    pub fn receive(&mut self, d: &[u8]) {
        let Some(p) = parse(d, self.cvo_id) else { return };
        if p.pt != self.pt || p.payload.is_empty() {
            return;
        }
        self.packets += 1;
        if self.ssrc != Some(p.ssrc) {
            // a new sender: start again
            (self.ssrc, self.last_seq, self.ts, self.need_key) = (Some(p.ssrc), None, None, true);
            self.frame.clear();
        }
        if let Some(last) = self.last_seq {
            let ahead = p.seq.wrapping_sub(last);
            if ahead == 0 || ahead > 0x8000 {
                return; // repeated, or late: its frame is gone
            }
            if ahead != 1 {
                self.broken = true;
                self.lost = true;
            }
        }
        self.last_seq = Some(p.seq);
        if self.ts != Some(p.ts) {
            self.flush();
            self.ts = Some(p.ts);
        }
        if let Some(c) = p.cvo {
            self.rotation = rotation(c);
        }
        let b = p.payload;
        match b[0] & 0x1f {
            1..=23 => {
                self.in_fu = false;
                self.push(b);
            }
            // STAP-A: sizes and units
            24 => {
                let mut i = 1;
                while i + 2 <= b.len() {
                    let n = u16::from_be_bytes([b[i], b[i + 1]]) as usize;
                    let Some(u) = b.get(i + 2..i + 2 + n).filter(|u| !u.is_empty()) else {
                        self.broken = true;
                        break;
                    };
                    self.push(u);
                    i += 2 + n;
                }
            }
            // FU-A
            28 if b.len() > 2 => {
                let (start, end) = (b[1] & 0x80 != 0, b[1] & 0x40 != 0);
                if start {
                    self.frame.extend([0, 0, 0, 1, (b[0] & 0xe0) | (b[1] & 0x1f)]);
                    self.in_fu = true;
                } else if !self.in_fu {
                    self.broken = true;
                }
                if self.in_fu {
                    self.frame.extend_from_slice(&b[2..]);
                }
                if end {
                    self.in_fu = false;
                }
            }
            _ => self.broken = true, // STAP-B, MTAP, FU-B: interleaved modes we didn't agree to
        }
        if self.frame.len() > MAX_FRAME {
            self.frame.clear();
            self.broken = true;
        }
        if p.marker {
            self.flush();
            self.ts = None;
        }
    }

    fn push(&mut self, nal: &[u8]) {
        self.frame.extend([0, 0, 0, 1]);
        self.frame.extend_from_slice(nal);
    }

    fn flush(&mut self) {
        let frame = std::mem::take(&mut self.frame);
        let broken = std::mem::replace(&mut self.broken, false);
        self.in_fu = false;
        if frame.is_empty() {
            return;
        }
        if broken {
            self.need_key = true;
            self.dropped += 1;
            return;
        }
        // no slice in it: keep it for the next frame
        if !nal_units(&frame).iter().any(|n| (1..=5).contains(&(n[0] & 0x1f))) {
            if self.prefix.len() + frame.len() <= 64 << 10 {
                self.prefix.extend(frame);
            }
            return;
        }
        let frame = if self.prefix.is_empty() { frame } else { [std::mem::take(&mut self.prefix), frame].concat() };
        let key = is_key(&frame);
        if self.need_key && !key {
            self.lost = true;
            self.dropped += 1;
            return;
        }
        self.need_key = false;
        self.frames += 1;
        self.keys += key as u64;
        self.out.push_back(Out::Frame { data: frame, key, rotation: self.rotation });
    }
}

/// What we know of a stream we receive, for the report blocks of our RTCP (RFC 3550 6.4.1 and
/// A.3, A.8): phones set their bitrate by them, and without them a phone's video slows to the
/// odd keyframe.
#[derive(Default)]
pub struct Reception {
    ssrc: Option<u32>,
    /// Sequence numbers: the first, and the highest, extended to 32 bits.
    base: u32,
    max: u32,
    received: u32,
    /// As of the last report.
    expected_prior: u32,
    received_prior: u32,
    /// Interarrival jitter, in the stream's clock units, and the last transit time.
    jitter: f64,
    transit: Option<i64>,
    /// The middle of the NTP time of their last sender report, and when it came (ms).
    lsr: u32,
    sr_at: Option<u64>,
}

impl Reception {
    /// An RTP packet of theirs came at `now` (ms); `rate` is its clock rate.
    pub fn packet(&mut self, d: &[u8], now: u64, rate: u32) {
        if d.len() < 12 || d[0] >> 6 != 2 {
            return;
        }
        let (seq, ts) = (u16::from_be_bytes([d[2], d[3]]), u32::from_be_bytes(d[4..8].try_into().unwrap()));
        let ssrc = u32::from_be_bytes(d[8..12].try_into().unwrap());
        if self.ssrc != Some(ssrc) {
            *self = Reception { ssrc: Some(ssrc), base: seq as u32, max: seq as u32, ..Default::default() };
        }
        let ahead = seq.wrapping_sub(self.max as u16);
        if ahead != 0 && ahead < 0x8000 {
            self.max = self.max.wrapping_add(ahead as u32);
        }
        self.received = self.received.wrapping_add(1);
        let arrival = now as i64 * rate as i64 / 1000;
        let transit = arrival - ts as i64;
        if let Some(t) = self.transit {
            let d = (transit - t).abs() as f64;
            if d < rate as f64 * 10.0 {
                self.jitter += (d - self.jitter) / 16.0;
            }
        }
        self.transit = Some(transit);
    }

    /// Notes their sender report, if a compound RTCP packet has one from this stream.
    pub fn rtcp(&mut self, d: &[u8], now: u64) {
        let mut i = 0;
        while i + 20 <= d.len() && d[i] >> 6 == 2 {
            if d[i + 1] == 200 && Some(u32::from_be_bytes(d[i + 4..i + 8].try_into().unwrap())) == self.ssrc {
                self.lsr = u32::from_be_bytes(d[i + 10..i + 14].try_into().unwrap());
                self.sr_at = Some(now);
            }
            i += 4 + u16::from_be_bytes([d[i + 2], d[i + 3]]) as usize * 4;
        }
    }

    /// A report block about their stream, at `now` (ms).
    pub fn block(&mut self, now: u64) -> Option<Vec<u8>> {
        let ssrc = self.ssrc?;
        let expected = self.max.wrapping_sub(self.base).wrapping_add(1);
        let lost = (expected as i64 - self.received as i64).clamp(-0x80_0000, 0x7f_ffff);
        let (ei, ri) = (expected.wrapping_sub(self.expected_prior), self.received.wrapping_sub(self.received_prior));
        (self.expected_prior, self.received_prior) = (expected, self.received);
        let lost_interval = ei as i64 - ri as i64;
        let fraction = if ei == 0 || lost_interval <= 0 { 0 } else { ((lost_interval << 8) / ei as i64).min(255) as u8 };
        let mut b = ssrc.to_be_bytes().to_vec();
        b.push(fraction);
        b.extend(&(lost as i32).to_be_bytes()[1..]);
        b.extend(self.max.to_be_bytes());
        b.extend((self.jitter as u32).to_be_bytes());
        b.extend(self.lsr.to_be_bytes());
        let dlsr = self.sr_at.map_or(0, |t| (now.saturating_sub(t) * 65536 / 1000) as u32);
        b.extend(dlsr.to_be_bytes());
        Some(b)
    }
}

/// A compound RTCP packet (RFC 3550 6.4): a sender report if we send (SSRC, the RTP time of
/// now, packets and bytes sent), else a receiver report; with report blocks about what we
/// receive, and the CNAME every compound packet needs. `unix_ms` is the wall clock; phones use
/// its pairing with the RTP time to line video up with sound.
pub fn report(ssrc: u32, sending: Option<(u32, u32, u32)>, blocks: &[Vec<u8>], unix_ms: u64) -> Vec<u8> {
    let secs = unix_ms / 1000 + 2_208_988_800; // NTP counts from 1900
    let frac = ((unix_ms % 1000) << 32) / 1000;
    let n = blocks.len().min(31);
    let mut p = vec![0x80 | n as u8, if sending.is_some() { 200 } else { 201 }, 0, 0];
    p.extend(ssrc.to_be_bytes());
    if let Some((rtp, packets, octets)) = sending {
        p.extend((secs as u32).to_be_bytes());
        p.extend((frac as u32).to_be_bytes());
        p.extend(rtp.to_be_bytes());
        p.extend(packets.to_be_bytes());
        p.extend(octets.to_be_bytes());
    }
    for b in &blocks[..n] {
        p.extend(b);
    }
    let words = (p.len() / 4 - 1) as u16;
    p[2..4].copy_from_slice(&words.to_be_bytes());
    // SDES: one chunk, CNAME, then the end (zeros to a 32-bit boundary)
    let name = b"easyims-phone";
    let mut chunk = ssrc.to_be_bytes().to_vec();
    chunk.extend([1, name.len() as u8]);
    chunk.extend(name);
    chunk.push(0);
    while !chunk.len().is_multiple_of(4) {
        chunk.push(0);
    }
    p.extend([0x81, 202]);
    p.extend(((chunk.len() / 4) as u16).to_be_bytes());
    p.extend(chunk);
    p
}

/// An RTCP receiver report with no blocks, then a PLI (RFC 4585 6.3.1): a compound packet
/// asking `media` for a keyframe.
pub fn pli(ours: u32, media: u32) -> Vec<u8> {
    let mut p = vec![0x80, 201, 0, 1];
    p.extend(ours.to_be_bytes());
    p.extend([0x81, 206, 0, 2]);
    p.extend(ours.to_be_bytes());
    p.extend(media.to_be_bytes());
    p
}

/// Whether an RTCP compound packet asks us for a keyframe: a PLI or FIR (RFC 5104 4.3.1).
pub fn wants_key(d: &[u8]) -> bool {
    let mut i = 0;
    while i + 4 <= d.len() {
        if d[i] >> 6 != 2 {
            return false;
        }
        let (fmt, pt) = (d[i] & 31, d[i + 1]);
        if pt == 206 && (fmt == 1 || fmt == 4) {
            return true;
        }
        i += 4 + u16::from_be_bytes([d[i + 2], d[i + 3]]) as usize * 4;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn au(sizes: &[(u8, usize)]) -> Vec<u8> {
        let mut v = vec![];
        for (k, (t, n)) in sizes.iter().enumerate() {
            v.extend(if k == 0 { &[0u8, 0, 0, 1][..] } else { &[0, 0, 1][..] });
            v.push(0x60 | t);
            v.extend((0..*n).map(|i| (i * 7 + 1) as u8 | 1));
        }
        v
    }

    /// Re-adds four-byte start codes, as the depacketizer writes them.
    fn normal(a: &[u8]) -> Vec<u8> {
        nal_units(a).iter().flat_map(|n| [&[0u8, 0, 0, 1][..], n].concat()).collect()
    }

    #[test]
    fn round_trip() {
        let mut tx = Packetizer::new(112);
        let mut rx = Depacketizer::new(112, None);
        let key = au(&[(9, 1), (7, 10), (8, 4), (5, 5000)]);
        let delta = au(&[(1, 300)]);
        let packets = tx.packets(&key, 0);
        assert!(packets.len() >= 6 && packets.iter().all(|p| p.len() <= 12 + MAX_PAYLOAD));
        // only the last is marked; one timestamp
        assert!(packets.iter().enumerate().all(|(i, p)| (p[1] & 0x80 != 0) == (i + 1 == packets.len())));
        for p in &packets {
            rx.receive(p);
        }
        for p in tx.packets(&delta, 66_666) {
            rx.receive(&p);
        }
        let want_key = normal(&au(&[(7, 10), (8, 4), (5, 5000)])); // the AUD is left out
        assert_eq!(rx.out.pop_front(), Some(Out::Frame { data: want_key, key: true, rotation: 0 }));
        assert_eq!(rx.out.pop_front(), Some(Out::Frame { data: normal(&delta), key: false, rotation: 0 }));
        assert!(!rx.lost);
    }

    #[test]
    fn a_loss_waits_for_a_keyframe() {
        let mut tx = Packetizer::new(112);
        let mut rx = Depacketizer::new(112, None);
        let key = au(&[(5, 3000)]);
        let delta = au(&[(1, 3000)]);
        for p in tx.packets(&key, 0) {
            rx.receive(&p);
        }
        let mut lossy = tx.packets(&delta, 1000);
        lossy.remove(1);
        for p in lossy {
            rx.receive(&p);
        }
        for p in tx.packets(&delta, 2000) {
            rx.receive(&p);
        }
        assert_eq!(rx.out.len(), 1);
        assert!(rx.lost);
        for p in tx.packets(&key, 3000) {
            rx.receive(&p);
        }
        assert!(matches!(rx.out.back(), Some(Out::Frame { key: true, .. })) && rx.out.len() == 2);
    }

    /// SPS and PPS on a timestamp of their own, marked, then the IDR: one keyframe, with them.
    #[test]
    fn parameter_sets_sent_apart() {
        let mut rx = Depacketizer::new(99, None);
        let p = |seq: u16, ts: u32, marker: bool, nal: &[u8]| super::super::rtp::build(99, marker, seq, ts, 5, nal);
        rx.receive(&p(1, 100, true, &[0x67, 0x42, 0xc0, 0x1e]));
        rx.receive(&p(2, 100, true, &[0x68, 0xce]));
        rx.receive(&p(3, 3100, true, &[0x65, 1, 2]));
        rx.receive(&p(4, 6100, true, &[0x41, 3]));
        assert!(!rx.lost && rx.dropped == 0, "{} {}", rx.lost, rx.dropped);
        assert_eq!(rx.out.pop_front(), Some(Out::Frame { data: vec![0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1e, 0, 0, 0, 1, 0x68, 0xce, 0, 0, 0, 1, 0x65, 1, 2], key: true, rotation: 0 }));
        assert_eq!(rx.out.pop_front(), Some(Out::Frame { data: vec![0, 0, 0, 1, 0x41, 3], key: false, rotation: 0 }));
    }

    #[test]
    fn stap_a_and_orientation() {
        // SPS and PPS together, then an IDR, with CVO (ID 7: 90 degrees) in the last packet
        let mut stap = vec![0x18];
        for n in [&[0x67u8, 1, 2][..], &[0x68, 3]] {
            stap.extend((n.len() as u16).to_be_bytes());
            stap.extend(n);
        }
        let mut rx = Depacketizer::new(99, Some(7));
        rx.receive(&super::super::rtp::build(99, false, 1, 10, 5, &stap));
        let mut last = vec![0x90, 0x80 | 99, 0, 2, 0, 0, 0, 10, 0, 0, 0, 5, 0xbe, 0xde, 0, 1, 0x70, 1, 0, 0];
        last.extend([0x65, 9, 9]);
        rx.receive(&last);
        assert_eq!(rx.out.pop_front(), Some(Out::Frame { data: vec![0, 0, 0, 1, 0x67, 1, 2, 0, 0, 0, 1, 0x68, 3, 0, 0, 0, 1, 0x65, 9, 9], key: true, rotation: 90 }));
    }

    #[test]
    fn sender_reports() {
        let p = report(7, Some((90_000, 3, 300)), &[], 1_700_000_000_500);
        assert_eq!(&p[..4], &[0x80, 200, 0, 6]);
        assert_eq!(u32::from_be_bytes(p[8..12].try_into().unwrap()), 1_700_000_000 + 2_208_988_800u64 as u32);
        assert_eq!(u32::from_be_bytes(p[12..16].try_into().unwrap()), 1 << 31);
        assert_eq!(u32::from_be_bytes(p[16..20].try_into().unwrap()), 90_000);
        // the SDES that follows: its length field covers it exactly
        let sdes = &p[28..];
        assert_eq!((sdes[0], sdes[1], (u16::from_be_bytes([sdes[2], sdes[3]]) as usize + 1) * 4), (0x81, 202, sdes.len()));
        assert!(!wants_key(&p));
        // a packetizer's RTP time moves on with the clock between pictures
        let mut tx = Packetizer::new(96);
        assert!(tx.report(0).is_none());
        tx.packets(&[0, 0, 1, 0x65, 1], 1_000_000);
        tx.sent_at(1_000_000, 5_000);
        // with a block about what we receive: 10 packets, the 4th lost, then their report
        let mut rx = Reception::default();
        for seq in [100u16, 101, 102, 104, 105, 106, 107, 108, 109, 110] {
            rx.packet(&super::super::rtp::build(96, false, seq, seq as u32 * 3000, 9, &[]), seq as u64 * 33, 90_000);
        }
        let mut sr = vec![0x80, 200, 0, 6, 0, 0, 0, 9, 0, 0, 0x12, 0x34, 0x56, 0x78, 0, 0];
        sr.extend([0; 12]);
        rx.rtcp(&sr, 4_000);
        let b = rx.block(4_500).unwrap();
        assert_eq!(&b[..4], &9u32.to_be_bytes());
        assert_eq!((b[4], &b[5..8], u32::from_be_bytes(b[8..12].try_into().unwrap())), (23, &[0, 0, 1][..], 110));
        assert_eq!(u32::from_be_bytes(b[16..20].try_into().unwrap()), 0x1234_5678);
        assert_eq!(u32::from_be_bytes(b[20..24].try_into().unwrap()), 32768);
        let r = report(7, None, &[b], 0);
        assert_eq!((r[0], r[1], u16::from_be_bytes([r[2], r[3]])), (0x81, 201, 7));
        // the next report counts only what's new
        assert_eq!(rx.block(5_000).unwrap()[4], 0);
        let (_, a, n, _) = tx.report(5_000).unwrap();
        let (_, b, _, _) = tx.report(6_000).unwrap();
        assert_eq!((b.wrapping_sub(a), n), (90_000, 1));
    }

    #[test]
    fn keyframe_requests() {
        let p = pli(1, 2);
        assert!(wants_key(&p));
        assert!(!wants_key(&p[..8]));
        // a FIR after a sender report
        let mut f = vec![0x80, 200, 0, 6];
        f.extend([0; 24]);
        f.extend([0x84, 206, 0, 4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0]);
        assert!(wants_key(&f));
    }

    #[test]
    fn garbage() {
        let mut seed = 7u32;
        let mut rx = Depacketizer::new(96, Some(1));
        for _ in 0..20000 {
            let n = (seed >> 24) as usize % 60;
            let mut d: Vec<u8> = (0..n).map(|_| { seed = seed.wrapping_mul(1103515245).wrapping_add(12345); (seed >> 16) as u8 }).collect();
            if d.len() > 1 {
                d[0] = 0x80 | (d[0] & 0x3f);
                d[1] = 96 | (d[1] & 0x80);
            }
            rx.receive(&d);
            let _ = wants_key(&d);
            let _ = nal_units(&d);
        }
    }
}
