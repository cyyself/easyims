//! RTP (RFC 3550) carrying AMR and AMR-WB (RFC 4867) or EVS (TS 26.445), a jitter buffer, and
//! the codecs.
//!
//! Sound inside the phone is always 32 kHz, 20 ms frames of 640 samples: EVS takes and gives
//! that (up to super-wideband); AMR-WB (16 kHz) and AMR (8 kHz) are resampled at the edge.

use super::sdp::Codec;
use std::collections::BTreeMap;

/// Frames of delay beyond the jitter buffer's depth that make it skip ahead: 200 ms.
const LATE: u64 = 10;

/// The phone's sound: samples a second, and samples in 20 ms.
pub const RATE: u32 = 32000;
pub const FRAME: usize = 640;

/// Speech bits per frame type.
fn bits(wb: bool, ft: u8) -> usize {
    if wb { amr::wb::bits(ft) } else { amr::nb::bits(ft) }
}

/// Packs one frame (CMR 15: no request) in either payload format.
pub fn pack(octet_align: bool, wb: bool, ft: u8, speech: &[u8]) -> Vec<u8> {
    let n = bits(wb, ft);
    if octet_align {
        let mut out = vec![0xf0, ft << 3 | 0x04];
        out.extend(&speech[..n.div_ceil(8).min(speech.len())]);
        return out;
    }
    // bandwidth-efficient: CMR(4) F(1) FT(4) Q(1), then the bits
    let mut w = BitWriter::default();
    w.put(15, 4);
    w.put(0, 1);
    w.put(ft as u32, 4);
    w.put(1, 1);
    for i in 0..n {
        w.put((speech.get(i / 8).copied().unwrap_or(0) >> (7 - i % 8)) as u32 & 1, 1);
    }
    w.out
}

/// Frames in a payload: (frame type, good, speech bits). None if it's malformed.
pub fn unpack(octet_align: bool, wb: bool, p: &[u8]) -> Option<Vec<(u8, bool, Vec<u8>)>> {
    let mut toc = vec![];
    let mut frames = vec![];
    if octet_align {
        let mut i = 1;
        loop {
            let t = *p.get(i)?;
            i += 1;
            toc.push(((t >> 3) & 15, t & 4 != 0));
            if t & 0x80 == 0 || toc.len() > 12 {
                break;
            }
        }
        for (ft, q) in toc {
            let n = bits(wb, ft).div_ceil(8);
            frames.push((ft, q, p.get(i..i + n)?.to_vec()));
            i += n;
        }
        return Some(frames);
    }
    let mut r = BitReader { d: p, at: 0 };
    r.get(4)?;
    loop {
        let (f, ft, q) = (r.get(1)?, r.get(4)? as u8, r.get(1)? == 1);
        toc.push((ft, q));
        if f == 0 || toc.len() > 12 {
            break;
        }
    }
    for (ft, q) in toc {
        let n = bits(wb, ft);
        let mut w = BitWriter::default();
        for _ in 0..n {
            w.put(r.get(1)?, 1);
        }
        frames.push((ft, q, w.out));
    }
    Some(frames)
}

#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    n: usize,
}

impl BitWriter {
    fn put(&mut self, v: u32, bits: usize) {
        for i in (0..bits).rev() {
            if self.n % 8 == 0 {
                self.out.push(0);
            }
            if v >> i & 1 == 1 {
                *self.out.last_mut().unwrap() |= 0x80 >> (self.n % 8);
            }
            self.n += 1;
        }
    }
}

struct BitReader<'a> {
    d: &'a [u8],
    at: usize,
}

impl BitReader<'_> {
    fn get(&mut self, bits: usize) -> Option<u32> {
        let mut v = 0;
        for _ in 0..bits {
            let b = self.d.get(self.at / 8)? >> (7 - self.at % 8) & 1;
            v = v << 1 | b as u32;
            self.at += 1;
        }
        Some(v)
    }
}

/// Fields of an RTP packet that we use.
pub struct Rtp<'a> {
    pub pt: u8,
    pub seq: u16,
    pub ts: u32,
    pub ssrc: u32,
    pub payload: &'a [u8],
}

pub fn parse(d: &[u8]) -> Option<Rtp<'_>> {
    if d.len() < 12 || d[0] >> 6 != 2 {
        return None;
    }
    let mut at = 12 + (d[0] & 15) as usize * 4;
    if d[0] & 0x10 != 0 {
        let n = u16::from_be_bytes([*d.get(at + 2)?, *d.get(at + 3)?]) as usize;
        at += 4 + n * 4;
    }
    let mut end = d.len();
    if d[0] & 0x20 != 0 {
        end = end.checked_sub(*d.last()? as usize)?;
    }
    Some(Rtp {
        pt: d[1] & 0x7f,
        seq: u16::from_be_bytes([d[2], d[3]]),
        ts: u32::from_be_bytes(d[4..8].try_into().unwrap()),
        ssrc: u32::from_be_bytes(d[8..12].try_into().unwrap()),
        payload: d.get(at..end)?,
    })
}

pub fn build(pt: u8, marker: bool, seq: u16, ts: u32, ssrc: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80, pt | if marker { 0x80 } else { 0 }];
    v.extend(seq.to_be_bytes());
    v.extend(ts.to_be_bytes());
    v.extend(ssrc.to_be_bytes());
    v.extend(payload);
    v
}

enum Enc {
    /// AMR, at 8 kHz: two halvings from ours.
    Nb(amr::nb::Encoder, [Half; 2]),
    /// AMR-WB, at 16 kHz.
    Wb(amr::wb::Encoder, Half),
    #[cfg(feature = "evs")]
    Evs(evs::Encoder),
}

enum Dec {
    Nb(amr::nb::Decoder, [Half; 2]),
    Wb(amr::wb::Decoder, Half),
    #[cfg(feature = "evs")]
    Evs(evs::Decoder),
}

/// Taps of the half-band low-pass filter that halves and doubles sampling rates.
const TAPS: usize = 47;

/// Halves or doubles a sampling rate. A windowed-sinc half-band low-pass filter (Blackman,
/// 47 taps) keeps what's above the lower rate's Nyquist out: no aliasing either way.
struct Half {
    h: [f32; TAPS],
    /// The last TAPS - 1 input samples (at the higher rate; for doubling, zero-stuffed).
    hist: Vec<f32>,
}

impl Half {
    fn new() -> Half {
        let mut h = [0f32; TAPS];
        let m = (TAPS - 1) as f64;
        for (n, x) in h.iter_mut().enumerate() {
            let t = n as f64 - m / 2.0;
            let sinc = if t == 0.0 { 0.5 } else { (std::f64::consts::PI * t / 2.0).sin() / (std::f64::consts::PI * t) };
            let w = 0.42 - 0.5 * (2.0 * std::f64::consts::PI * n as f64 / m).cos() + 0.08 * (4.0 * std::f64::consts::PI * n as f64 / m).cos();
            *x = (sinc * w) as f32;
        }
        let sum: f32 = h.iter().sum();
        h.iter_mut().for_each(|x| *x /= sum);
        Half { h, hist: vec![0.0; TAPS - 1] }
    }

    fn filter(&mut self, x: f32) -> f32 {
        self.hist.push(x);
        let n = self.hist.len();
        let y = self.h.iter().zip(self.hist[n - TAPS..].iter().rev()).map(|(h, x)| h * x).sum();
        self.hist.drain(..n - (TAPS - 1));
        y
    }

    fn down(&mut self, x: &[i16]) -> Vec<i16> {
        let mut out = Vec::with_capacity(x.len() / 2);
        for pair in x.chunks_exact(2) {
            self.filter(pair[0] as f32);
            out.push(clip(self.filter(pair[1] as f32)));
        }
        out
    }

    fn up(&mut self, x: &[i16]) -> Vec<i16> {
        let mut out = Vec::with_capacity(x.len() * 2);
        for s in x {
            out.push(clip(2.0 * self.filter(*s as f32)));
            out.push(clip(2.0 * self.filter(0.0)));
        }
        out
    }
}

fn clip(x: f32) -> i16 {
    x.round().clamp(-32768.0, 32767.0) as i16
}

/// One call's audio: encodes what we say, buffers and decodes what we hear.
pub struct Stream {
    pub codec: Codec,
    enc: Enc,
    dec: Dec,
    seq: u16,
    ts: u32,
    ssrc: u32,
    /// Received frames by their timestamp in frames: (type, good, bits); for EVS, the frame's
    /// bytes (every EVS frame is whole bytes)
    buffer: BTreeMap<u64, (u8, bool, Vec<u8>)>,
    /// Their timestamp, unwrapped to 64 bits, as of the last packet.
    last_ts: Option<(u32, u64)>,
    /// The next frame to play, once playing.
    play: Option<u64>,
    /// Frames to keep before playing: 3 (60 ms), growing to 10 when packets come late.
    depth: u64,
    pub received: u64,
    pub lost: u64,
    /// Keys pressed, waiting to be sent as tones (RFC 4733 events 0-11).
    keys: std::collections::VecDeque<u8>,
    /// The tone being sent: its event, the timestamp it started at, and packets sent so far.
    tone: Option<(u8, u32, u16)>,
    /// Frames of speech to send before the next tone.
    rest: u8,
    /// Packets and payload bytes sent, for RTCP sender reports.
    sent: (u32, u32),
}

/// A tone lasts 5 frames (100 ms); its end is sent 3 times; then 3 frames (60 ms) of speech.
const TONE: u16 = 5;
const ENDS: u16 = 3;
const REST: u8 = 3;

/// The RFC 4733 event for a key.
pub fn event(key: char) -> Option<u8> {
    match key {
        '0'..='9' => Some(key as u8 - b'0'),
        '*' => Some(10),
        '#' => Some(11),
        _ => None,
    }
}

impl Stream {
    pub fn new(codec: Codec) -> Stream {
        let (enc, dec) = match &codec.evs {
            #[cfg(feature = "evs")]
            Some(e) => {
                let bw = [evs::Bandwidth::Nb, evs::Bandwidth::Wb, evs::Bandwidth::Swb, evs::Bandwidth::Fb][e.bw.min(3) as usize];
                // the rate and bandwidth were chosen among EVS's: no failure but memory
                (Enc::Evs(evs::Encoder::new(RATE, e.rate, bw, false).expect("an EVS encoder")), Dec::Evs(evs::Decoder::new(RATE).expect("an EVS decoder")))
            }
            _ if codec.wb => (Enc::Wb(amr::wb::Encoder::new(false), Half::new()), Dec::Wb(amr::wb::Decoder::new(), Half::new())),
            _ => (Enc::Nb(amr::nb::Encoder::new(false), [Half::new(), Half::new()]), Dec::Nb(amr::nb::Decoder::new(), [Half::new(), Half::new()])),
        };
        let r = crate::base::crypto::random::<10>();
        Stream {
            codec, enc, dec, seq: u16::from_be_bytes([r[0], r[1]]), ts: u32::from_be_bytes(r[2..6].try_into().unwrap()),
            ssrc: u32::from_be_bytes(r[6..10].try_into().unwrap()), buffer: BTreeMap::new(),
            last_ts: None, play: None, depth: 3, received: 0, lost: 0,
            keys: Default::default(), tone: None, rest: 0, sent: (0, 0),
        }
    }

    fn samples(&self) -> u32 {
        if self.codec.wb { 320 } else { 160 }
    }

    /// What a sender report says (SSRC, the RTP time of now, packets and bytes sent), once
    /// something has been sent.
    pub fn report(&self) -> Option<(u32, u32, u32, u32)> {
        (self.sent.0 > 0).then_some((self.ssrc, self.ts, self.sent.0, self.sent.1))
    }

    /// Queues a key's tone, sent in place of speech. False without telephone-event.
    pub fn press(&mut self, event: u8) -> bool {
        if self.codec.dtmf.is_none() || event > 15 || self.keys.len() >= 32 {
            return false;
        }
        self.keys.push_back(event);
        true
    }

    /// A telephone-event packet in place of this frame's speech, while a tone is due.
    fn tone(&mut self) -> Option<Vec<u8>> {
        let pt = self.codec.dtmf?;
        if self.tone.is_none() {
            if self.rest > 0 {
                self.rest -= 1;
                return None;
            }
            self.tone = Some((self.keys.pop_front()?, self.ts, 0));
        }
        let samples = self.samples();
        let (event, start, sent) = self.tone.as_mut()?;
        *sent += 1;
        let (n, event, start) = (*sent, *event, *start);
        // the duration so far, in the codec's clock; the end packet says the whole length
        let duration = (n.min(TONE) as u32 * samples) as u16;
        let end = n >= TONE;
        let payload = [event, if end { 0x80 } else { 0 } | 10, (duration >> 8) as u8, duration as u8];
        let p = build(pt, n == 1, self.seq, start, self.ssrc, &payload);
        self.seq = self.seq.wrapping_add(1);
        self.sent = (self.sent.0.wrapping_add(1), self.sent.1.wrapping_add(payload.len() as u32));
        self.ts = self.ts.wrapping_add(samples);
        if n >= TONE + ENDS - 1 {
            (self.tone, self.rest) = (None, REST);
        }
        Some(p)
    }

    /// One RTP packet for 20 ms of sound: speech, or a key's tone.
    pub fn encode(&mut self, pcm: &[i16; FRAME]) -> Vec<u8> {
        if let Some(p) = self.tone() {
            return p;
        }
        let payload = match &mut self.enc {
            #[cfg(feature = "evs")]
            Enc::Evs(e) => {
                let (frame, _) = e.encode(pcm);
                super::evs_rtp::pack(&frame, self.codec.evs.as_ref().is_some_and(|x| x.hf_only))
            }
            Enc::Wb(e, half) => {
                let wb: [i16; 320] = half.down(pcm).try_into().unwrap();
                let (ft, bits) = e.encode(self.codec.mode, &wb);
                pack(self.codec.octet_align, true, ft, &bits)
            }
            Enc::Nb(e, halves) => {
                let wb = halves[0].down(pcm);
                let nb: [i16; 160] = halves[1].down(&wb).try_into().unwrap();
                let (ft, bits) = e.encode(self.codec.mode, &nb);
                pack(self.codec.octet_align, false, ft, &bits)
            }
        };
        let p = build(self.codec.pt, self.seq == 0, self.seq, self.ts, self.ssrc, &payload);
        self.seq = self.seq.wrapping_add(1);
        self.sent = (self.sent.0.wrapping_add(1), self.sent.1.wrapping_add((p.len() - 12) as u32));
        self.ts = self.ts.wrapping_add(self.samples());
        p
    }

    /// Takes a received RTP packet.
    pub fn receive(&mut self, d: &[u8]) {
        let Some(r) = parse(d) else { return };
        if r.pt != self.codec.pt {
            return; // telephone-event, comfort noise of another kind: not for the speaker
        }
        let frames = match &self.codec.evs {
            Some(e) => match super::evs_rtp::frames(r.payload, e.hf_only) {
                Some(f) => f.into_iter().map(|f| (0, f.is_some(), f.unwrap_or_default())).collect(),
                None => return,
            },
            None => match unpack(self.codec.octet_align, self.codec.wb, r.payload) {
                Some(f) => f,
                None => return,
            },
        };
        let step = self.samples() as u64;
        let ts = match self.last_ts {
            None => r.ts as u64 + (1 << 32),
            Some((last, at)) => (at as i64 + (r.ts.wrapping_sub(last) as i32) as i64) as u64,
        };
        self.last_ts = Some((r.ts, ts));
        let first = ts / step;
        if self.play.is_some_and(|p| first + frames.len() as u64 <= p) {
            // too late: next time, keep more
            self.depth = (self.depth + 1).min(10);
            return;
        }
        for (i, f) in frames.into_iter().enumerate() {
            // full: the oldest goes, not the newest (else after a pause it'd play the old)
            if self.buffer.len() >= 50 {
                self.buffer.pop_first();
            }
            self.buffer.insert(first + i as u64, f);
            self.received += 1;
        }
    }

    /// The next 20 ms to play, every 20 ms. Silence until enough has arrived.
    pub fn next(&mut self) -> [i16; FRAME] {
        let mut out = [0; FRAME];
        let next = match self.play {
            Some(p) => p,
            None => {
                let (Some(lo), Some(hi)) = (self.buffer.keys().next(), self.buffer.keys().last()) else { return out };
                if hi - lo + 1 < self.depth {
                    return out;
                }
                *lo
            }
        };
        // far behind (the other side restarted, or we stalled): start again
        if self.buffer.keys().next().is_some_and(|k| *k > next + 50) || self.buffer.keys().last().is_some_and(|k| *k + 100 < next) {
            self.play = None;
            self.buffer.clear();
            return out;
        }
        // well more than we keep waiting (nobody played it for a while, or it came in a burst):
        // skip to the newest, `depth` behind, rather than stay late for the rest of the call
        let next = match self.buffer.keys().last() {
            Some(hi) if *hi >= next + self.depth + LATE => {
                let start = hi + 1 - self.depth;
                self.buffer.retain(|k, _| *k >= start);
                start
            }
            _ => next,
        };
        self.play = Some(next + 1);
        let frame = self.buffer.remove(&next);
        if frame.is_none() {
            if self.buffer.is_empty() {
                // nothing at all: let it fill up again
                self.play = None;
            }
            self.lost += 1;
        }
        let f = frame.as_ref().filter(|f| f.1).map(|f| (f.0, &f.2[..]));
        match &mut self.dec {
            #[cfg(feature = "evs")]
            Dec::Evs(d) => {
                d.decode(f.map(|(_, b)| (b, b.len() * 8)), &mut out);
            }
            Dec::Wb(d, half) => {
                let mut wb = [0; 320];
                d.decode(f, &mut wb);
                out.copy_from_slice(&half.up(&wb));
            }
            Dec::Nb(d, halves) => {
                let mut nb = [0; 160];
                d.decode(f, &mut nb);
                let wb = halves[0].up(&nb);
                out.copy_from_slice(&halves[1].up(&wb));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keys go as RFC 4733 events in place of speech: 100 ms each, the end sent three times.
    #[test]
    fn keys_as_tones() {
        let codec = crate::phone::sdp::Codec { wb: true, pt: 116, octet_align: false, mode: 8, dtmf: Some(105), fmtp: String::new(), evs: None };
        let mut s = Stream::new(codec.clone());
        assert!(s.press(event('5').unwrap()) && s.press(event('#').unwrap()));
        assert!(!s.press(16));
        let packets: Vec<Vec<u8>> = (0..20).map(|_| s.encode(&[0; FRAME])).collect();
        let p: Vec<Rtp> = packets.iter().map(|d| parse(d).unwrap()).collect();
        let tone = |i: usize| (p[i].pt, p[i].payload[0], p[i].payload[1] & 0x80 != 0, u16::from_be_bytes([p[i].payload[2], p[i].payload[3]]));
        // '5': seven packets on one timestamp, the first marked, the duration growing to 100 ms
        for i in 0..7 {
            assert_eq!(p[i].ts, p[0].ts);
            assert_eq!(p[i].seq, p[0].seq.wrapping_add(i as u16));
        }
        let marked = |i: usize| packets[i][1] & 0x80 != 0;
        assert!(marked(0) && !marked(1));
        assert_eq!(tone(0), (105, 5, false, 320));
        assert_eq!(tone(3), (105, 5, false, 1280));
        for i in 4..7 {
            assert_eq!(tone(i), (105, 5, true, 1600));
        }
        // then speech, then '#' on a later timestamp
        for i in 7..10 {
            assert_eq!(p[i].pt, 116);
        }
        assert_eq!(tone(10), (105, 11, false, 320));
        assert_eq!(p[10].ts, p[0].ts.wrapping_add(10 * 320));
        assert!(marked(10));
        assert_eq!(p[17].pt, 116);
        // without telephone-event, no tones
        let mut plain = Stream::new(crate::phone::sdp::Codec { dtmf: None, ..codec });
        assert!(!plain.press(1));
        assert_eq!(event('A'), None);
    }

    #[test]
    fn both_payload_formats() {
        for wb in [false, true] {
            for oa in [false, true] {
                for ft in 0..if wb { 9 } else { 8 } {
                    let n = bits(wb, ft);
                    let speech: Vec<u8> = (0..n.div_ceil(8)).map(|i| (i * 37 + 11) as u8).collect();
                    let mut speech = speech;
                    if n % 8 != 0 {
                        let last = speech.len() - 1;
                        speech[last] &= 0xff << (8 - n % 8);
                    }
                    let p = pack(oa, wb, ft, &speech);
                    assert_eq!(unpack(oa, wb, &p).unwrap(), [(ft, true, speech.clone())], "wb {wb} oa {oa} ft {ft}");
                }
            }
        }
    }

    #[test]
    fn payload_garbage() {
        let mut seed = 3u32;
        for _ in 0..20000 {
            let n = (seed >> 24) as usize % 80;
            let d: Vec<u8> = (0..n).map(|_| { seed = seed.wrapping_mul(1103515245).wrapping_add(12345); (seed >> 16) as u8 }).collect();
            let _ = unpack(false, true, &d);
            let _ = unpack(true, false, &d);
            let _ = parse(&d);
        }
    }

    #[test]
    fn rtp_round_trip() {
        let p = build(104, true, 7, 320, 9, b"abc");
        let r = parse(&p).unwrap();
        assert_eq!((r.pt, r.seq, r.ts, r.ssrc, r.payload), (104, 7, 320, 9, &b"abc"[..]));
    }
}
