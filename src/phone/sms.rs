//! Texts as a phone sends and receives them over IMS (TS 24.341, 24.011, 23.040): RP and TP
//! layers, the GSM 7-bit alphabet and UCS-2, and long texts in parts.

use crate::ims::sms::{bcd, parse_timestamp, tp_address, unbcd};
use crate::base::util::Reader;

pub const CONTENT_TYPE: &str = "application/vnd.3gpp.sms";

/// The GSM 7-bit default alphabet (TS 23.038 6.2.1). Escape is 0x1b.
const GSM: &str = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\u{1b}ÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";
/// The extension table: after escape.
const EXT: [(u8, char); 10] = [(0x0a, '\u{c}'), (0x14, '^'), (0x28, '{'), (0x29, '}'), (0x2f, '\\'), (0x3c, '['), (0x3d, '~'), (0x3e, ']'), (0x40, '|'), (0x65, '€')];

/// Septets of a text, if it fits the GSM alphabet.
fn to_gsm(text: &str) -> Option<Vec<u8>> {
    let mut out = vec![];
    for c in text.chars() {
        if let Some(i) = GSM.chars().position(|g| g == c).filter(|_| c != '\u{1b}') {
            out.push(i as u8);
        } else {
            out.push(0x1b);
            out.push(EXT.iter().find(|e| e.1 == c)?.0);
        }
    }
    Some(out)
}

fn from_gsm(septets: &[u8]) -> String {
    let table: Vec<char> = GSM.chars().collect();
    let mut s = String::new();
    let mut esc = false;
    for &x in septets {
        let x = x & 0x7f;
        if esc {
            s.push(EXT.iter().find(|e| e.0 == x).map_or(' ', |e| e.1));
            esc = false;
        } else if x == 0x1b {
            esc = true;
        } else {
            s.push(table.get(x as usize).copied().unwrap_or('?'));
        }
    }
    s
}

/// Packs septets after `fill` bits of padding (which follow a user data header).
fn pack(septets: &[u8], fill: usize) -> Vec<u8> {
    let mut out = vec![0u8; (fill + septets.len() * 7).div_ceil(8)];
    for (i, s) in septets.iter().enumerate() {
        let bit = fill + i * 7;
        let v = (*s as u16 & 0x7f) << (bit % 8);
        out[bit / 8] |= v as u8;
        if bit / 8 + 1 < out.len() {
            out[bit / 8 + 1] |= (v >> 8) as u8;
        }
    }
    out
}

fn unpack(b: &[u8], fill: usize, n: usize) -> Vec<u8> {
    (0..n).filter_map(|i| {
        let bit = fill + i * 7;
        let lo = *b.get(bit / 8)? as u16;
        let hi = *b.get(bit / 8 + 1).unwrap_or(&0) as u16;
        Some(((lo | hi << 8) >> (bit % 8)) as u8 & 0x7f)
    }).collect()
}

/// One part of a text, ready for an SMS-SUBMIT: DCS, UDL and UD (with any header).
#[derive(Debug, PartialEq)]
pub struct Part {
    pub dcs: u8,
    pub udl: u8,
    pub ud: Vec<u8>,
    pub udhi: bool,
}

/// Splits a text into as few parts as it needs, or none if it needs more than 255.
/// `reference` ties the parts together.
pub fn encode(text: &str, reference: u8) -> Vec<Part> {
    if let Some(g) = to_gsm(text) {
        if g.len() <= 160 {
            return vec![Part { dcs: 0, udl: g.len() as u8, ud: pack(&g, 0), udhi: false }];
        }
        // 153 septets per part, not splitting an escape from its character
        let mut chunks = vec![];
        let mut i = 0;
        while i < g.len() {
            let mut end = (i + 153).min(g.len());
            if end < g.len() && g[end - 1] == 0x1b {
                end -= 1;
            }
            chunks.push(&g[i..end]);
            i = end;
        }
        if chunks.len() > 255 {
            return vec![];
        }
        let n = chunks.len();
        return chunks.iter().enumerate().map(|(k, c)| {
            let udh = [5, 0, 3, reference, n as u8, k as u8 + 1];
            // 6 bytes of header are 48 bits; one fill bit makes 49, seven septets
            Part { dcs: 0, udl: (7 + c.len()) as u8, ud: [&udh[..], &pack(c, 1)].concat(), udhi: true }
        }).collect();
    }
    let u: Vec<u16> = text.encode_utf16().collect();
    if u.len() <= 70 {
        return vec![Part { dcs: 8, udl: (u.len() * 2) as u8, ud: u.iter().flat_map(|x| x.to_be_bytes()).collect(), udhi: false }];
    }
    let mut chunks = vec![];
    let mut i = 0;
    while i < u.len() {
        let mut end = (i + 67).min(u.len());
        // don't split a surrogate pair
        if end < u.len() && (0xd800..0xdc00).contains(&u[end - 1]) {
            end -= 1;
        }
        chunks.push(&u[i..end]);
        i = end;
    }
    if chunks.len() > 255 {
        return vec![];
    }
    let n = chunks.len();
    chunks.iter().enumerate().map(|(k, c)| {
        let udh = [5, 0, 3, reference, n as u8, k as u8 + 1];
        let body: Vec<u8> = c.iter().flat_map(|x| x.to_be_bytes()).collect();
        Part { dcs: 8, udl: (6 + body.len()) as u8, ud: [&udh[..], &body].concat(), udhi: true }
    }).collect()
}

/// SMS-SUBMIT (TS 23.040 9.2.2.2), without a validity period. `report` asks for a status report.
pub fn submit(mr: u8, to: &str, p: &Part, report: bool) -> Vec<u8> {
    let first = 0x01 | if p.udhi { 0x40 } else { 0 } | if report { 0x20 } else { 0 };
    let digits: String = to.chars().filter(|c| c.is_ascii_digit()).collect();
    let mut da = tp_address(&digits);
    if to.starts_with('+') {
        da[1] = 0x91;
    }
    [&[first, mr][..], &da, &[0, p.dcs, p.udl], &p.ud].concat()
}

/// RP-DATA from the phone (TS 24.011 7.3.1.2) to the service centre `centre`.
pub fn rp_data(reference: u8, centre: &str, tpdu: &[u8]) -> Vec<u8> {
    let c = bcd(centre);
    [&[0, reference, 0, c.len() as u8 + 1, 0x91][..], &c, &[tpdu.len() as u8], tpdu].concat()
}

pub fn rp_ack(reference: u8) -> Vec<u8> {
    vec![2, reference]
}

/// RP-ERROR with a cause, such as 22 (memory capacity exceeded).
pub fn rp_error(reference: u8, cause: u8) -> Vec<u8> {
    vec![4, reference, 1, cause]
}

/// What the network sent.
#[derive(Debug, PartialEq)]
pub enum Rp {
    /// A text, or part of one.
    Deliver { reference: u8, from: String, time: Option<u64>, text: String, part: Option<(u16, u8, u8)> },
    /// A status report about one of ours: its TP-MR, and whether it arrived.
    Report { reference: u8, mr: u8, delivered: bool },
    /// The centre took our RP-DATA with this reference.
    Ack { reference: u8 },
    /// The centre refused it, with a cause.
    Error { reference: u8, cause: u8 },
    /// A message we can't use; answer it with RP-ERROR.
    Bad { reference: u8 },
}

/// Parses RP from the network. None if it can't be answered at all.
pub fn parse(b: &[u8]) -> Option<Rp> {
    let mut r = Reader(b);
    let (mti, reference) = (r.u8()? & 7, r.u8()?);
    match mti {
        3 => Some(Rp::Ack { reference }),
        5 => {
            let n = r.u8()?;
            Some(Rp::Error { reference, cause: r.take(n as usize)?.first().copied().unwrap_or(0) & 0x7f })
        }
        1 => {
            let tpdu = (|| {
                let oa = r.u8()? as usize;
                r.take(oa)?;
                let da = r.u8()? as usize;
                r.take(da)?;
                let n = r.u8()? as usize;
                r.take(n)
            })();
            Some(tpdu.and_then(|t| tp(reference, t)).unwrap_or(Rp::Bad { reference }))
        }
        _ => None,
    }
}

fn address(r: &mut Reader) -> Option<String> {
    let (n, ton) = (r.u8()? as usize, r.u8()?);
    let b = r.take(n.div_ceil(2))?;
    if ton & 0x70 == 0x50 {
        // alphanumeric: GSM septets
        return Some(from_gsm(&unpack(b, 0, n * 4 / 7)));
    }
    let digits = unbcd(b, n)?;
    Some(if ton & 0x70 == 0x10 { format!("+{digits}") } else { digits })
}

fn tp(reference: u8, t: &[u8]) -> Option<Rp> {
    let mut r = Reader(t);
    let first = r.u8()?;
    match first & 3 {
        0 => {
            let from = address(&mut r)?;
            let (_pid, dcs) = (r.u8()?, r.u8()?);
            let time = parse_timestamp(r.take(7)?);
            let udl = r.u8()? as usize;
            let ud = r.0;
            let (mut header, mut body_at) = (&[][..], 0);
            if first & 0x40 != 0 {
                let n = *ud.first()? as usize;
                header = ud.get(1..1 + n)?;
                body_at = 1 + n;
            }
            let mut part = None;
            let mut h = Reader(header);
            while let (Some(iei), Some(len)) = (h.u8(), h.u8()) {
                let v = h.take(len as usize)?;
                match (iei, v) {
                    (0, [r, n, k]) => part = Some((*r as u16, *n, *k)),
                    (8, [a, b, n, k]) => part = Some((u16::from_be_bytes([*a, *b]), *n, *k)),
                    _ => {}
                }
            }
            let text = match dcs & 0x0c {
                // GSM 7-bit (also covers general data coding groups we don't otherwise know)
                0 if dcs & 0xc0 == 0 || dcs & 0xf0 == 0xf0 && dcs & 4 == 0 => {
                    let fill = (7 - body_at * 8 % 7) % 7;
                    let n = udl.checked_sub((body_at * 8).div_ceil(7))?;
                    from_gsm(&unpack(ud.get(body_at..)?, fill, n))
                }
                8 => {
                    let b = ud.get(body_at..udl.min(ud.len()))?;
                    String::from_utf16_lossy(&b.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])).collect::<Vec<_>>())
                }
                _ => "(binary message)".into(),
            };
            Some(Rp::Deliver { reference, from, time, text, part })
        }
        2 => {
            let mr = r.u8()?;
            address(&mut r)?;
            r.take(14)?;
            let st = r.u8()?;
            Some(Rp::Report { reference, mr, delivered: st < 0x20 })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gsm_and_ucs2() {
        let parts = encode("hello", 1);
        assert_eq!(parts, [Part { dcs: 0, udl: 5, ud: vec![0xE8, 0x32, 0x9B, 0xFD, 0x06], udhi: false }]);
        assert_eq!(from_gsm(&unpack(&parts[0].ud, 0, 5)), "hello");
        let euro = encode("5€ [x]", 1);
        assert_eq!(euro[0].udl, 9);
        assert_eq!(from_gsm(&unpack(&euro[0].ud, 0, 9)), "5€ [x]");
        assert_eq!(encode("你好", 1)[0].dcs, 8);
    }

    /// Builds an SMS-DELIVER the way the server does, from an SMS-SUBMIT's fields.
    fn deliver(p: &Part) -> Vec<u8> {
        let tp = [&[if p.udhi { 0x44 } else { 4 }][..], &tp_address("1001"), &[0, p.dcs], &[0x62, 0x21, 0x90, 0, 0, 0, 0], &[p.udl], &p.ud].concat();
        [&[1, 9, 2, 0x91, 0x01, 0][..], &[tp.len() as u8], &tp].concat()
    }

    #[test]
    fn long_texts_both_ways() {
        for text in ["x".repeat(400), "ü€".repeat(100), "汉".repeat(150), "😀".repeat(40)] {
            let parts = encode(&text, 7);
            assert!(parts.len() > 1);
            let mut whole = String::new();
            for (i, p) in parts.iter().enumerate() {
                let Some(Rp::Deliver { from, text, part: Some((7, n, k)), .. }) = parse(&deliver(p)) else { panic!() };
                assert_eq!((from.as_str(), n as usize, k as usize), ("1001", parts.len(), i + 1));
                whole += &text;
            }
            assert_eq!(whole, text);
        }
        // 255 parts at most: longer ones aren't cut short, they're refused
        assert_eq!(encode(&"x".repeat(153 * 255), 1).len(), 255);
        assert!(encode(&"x".repeat(153 * 255 + 1), 1).is_empty());
        assert!(encode(&"汉".repeat(67 * 255 + 1), 1).is_empty());
    }

    #[test]
    fn rp_and_garbage() {
        assert_eq!(parse(&[3, 5]), Some(Rp::Ack { reference: 5 }));
        assert_eq!(parse(&[5, 5, 1, 0x95]), Some(Rp::Error { reference: 5, cause: 0x15 }));
        assert_eq!(parse(&[1, 5, 0]), Some(Rp::Bad { reference: 5 }));
        let good = deliver(&encode("hi", 1)[0]);
        let mut seed = 7u32;
        for _ in 0..20000 {
            let mut d = good.clone();
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            let i = (seed >> 8) as usize % d.len();
            d[i] = (seed >> 20) as u8;
            d.truncate((seed >> 3) as usize % (d.len() + 1));
            let _ = parse(&d);
        }
        let s = submit(1, "+1002", &encode("hi", 1)[0], false);
        assert_eq!(s[..5], [1, 1, 4, 0x91, 0x01]);
        assert_eq!(rp_data(2, crate::config::SMS_CENTRE, &s)[..5], [0, 2, 0, 7, 0x91]);
    }
}
