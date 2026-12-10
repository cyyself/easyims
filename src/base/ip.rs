//! Just enough IPv6 for packets inside the tunnel.

use std::net::Ipv6Addr;

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const FRAGMENT: u8 = 44;
pub const ESP: u8 = 50;
pub const ICMP6: u8 = 58;

pub struct Packet<'a> {
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub next: u8,
    pub payload: &'a [u8],
}

fn addr(b: &[u8]) -> Ipv6Addr {
    <[u8; 16]>::try_from(b).unwrap().into()
}

/// Parses a packet without extension headers, other than a leading fragment or ESP header,
/// which count as payload.
pub fn parse(p: &[u8]) -> Option<Packet<'_>> {
    if p.len() < 40 || p[0] >> 4 != 6 {
        return None;
    }
    let len = u16::from_be_bytes([p[4], p[5]]) as usize;
    Some(Packet { src: addr(&p[8..24]), dst: addr(&p[24..40]), next: p[6], payload: p.get(40..40 + len)? })
}

pub fn build(src: Ipv6Addr, dst: Ipv6Addr, next: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0x60, 0, 0, 0];
    v.extend((payload.len() as u16).to_be_bytes());
    v.extend([next, 64]);
    v.extend(src.octets());
    v.extend(dst.octets());
    v.extend(payload);
    v
}

/// The checksum of TCP, UDP and ICMPv6. Over a valid packet it's zero.
pub fn checksum(src: Ipv6Addr, dst: Ipv6Addr, next: u8, payload: &[u8]) -> u16 {
    let mut head = [src.octets(), dst.octets()].concat();
    head.extend((payload.len() as u32).to_be_bytes());
    head.extend([0, 0, 0, next]);
    let mut sum: u64 = 0;
    for b in [&head[..], payload] {
        for c in b.chunks(2) {
            sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u64;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn udp(src: (Ipv6Addr, u16), dst: (Ipv6Addr, u16), data: &[u8]) -> Vec<u8> {
    let mut u = [src.1.to_be_bytes(), dst.1.to_be_bytes()].concat();
    u.extend(((8 + data.len()) as u16).to_be_bytes());
    u.extend([0, 0]);
    u.extend(data);
    let c = match checksum(src.0, dst.0, UDP, &u) {
        0 => 0xffff,
        c => c,
    };
    u[6..8].copy_from_slice(&c.to_be_bytes());
    build(src.0, dst.0, UDP, &u)
}

/// Source port, destination port and data of a UDP payload.
pub fn parse_udp<'a>(p: &Packet<'a>) -> Option<(u16, u16, &'a [u8])> {
    let u = p.payload;
    if u.len() < 8 || u16::from_be_bytes([u[4], u[5]]) as usize != u.len() || checksum(p.src, p.dst, UDP, u) != 0 {
        return None;
    }
    Some((u16::from_be_bytes([u[0], u[1]]), u16::from_be_bytes([u[2], u[3]]), &u[8..]))
}

/// The answer to a ping.
pub fn echo_reply(p: &Packet) -> Option<Vec<u8>> {
    if p.next != ICMP6 || p.payload.len() < 8 || p.payload[0] != 128 || checksum(p.src, p.dst, ICMP6, p.payload) != 0 {
        return None;
    }
    let mut r = p.payload.to_vec();
    r[0] = 129;
    r[2..4].fill(0);
    let c = checksum(p.dst, p.src, ICMP6, &r);
    r[2..4].copy_from_slice(&c.to_be_bytes());
    Some(build(p.dst, p.src, ICMP6, &r))
}

/// Largest packet to put in a tunnel: every IPv6 link carries this much.
pub const MTU: usize = 1280;

/// Splits a packet that's larger than the MTU.
pub fn fragment(packet: Vec<u8>) -> Vec<Vec<u8>> {
    if packet.len() <= MTU {
        return vec![packet];
    }
    let Some(p) = parse(&packet) else { return vec![] };
    let id = crate::base::crypto::random::<4>();
    let size = (MTU - 48) / 8 * 8;
    let n = p.payload.len().div_ceil(size);
    p.payload.chunks(size).enumerate().map(|(i, c)| {
        let off = (i * size) as u16 | (i + 1 < n) as u16;
        let mut f = vec![p.next, 0];
        f.extend(off.to_be_bytes());
        f.extend(id);
        f.extend(c);
        build(p.src, p.dst, FRAGMENT, &f)
    }).collect()
}

/// Puts fragments back together.
#[derive(Default)]
pub struct Reassembler {
    partial: Vec<Partial>,
}

struct Partial {
    key: (Ipv6Addr, [u8; 4]),
    next: u8,
    deadline: u64,
    /// Offset -> data.
    parts: std::collections::BTreeMap<usize, Vec<u8>>,
    total: Option<usize>,
}

impl Reassembler {
    /// Takes a packet. Returns a whole one, when there is one.
    pub fn receive(&mut self, now: u64, packet: Vec<u8>) -> Option<Vec<u8>> {
        let p = parse(&packet)?;
        if p.next != FRAGMENT {
            return Some(packet);
        }
        self.partial.retain(|x| x.deadline > now);
        let f = p.payload;
        if f.len() <= 8 {
            return None;
        }
        let off = u16::from_be_bytes([f[2], f[3]]);
        let (start, more, data) = ((off & !7) as usize, off & 1 == 1, f[8..].to_vec());
        if start + data.len() > 65_000 || (more && data.len() % 8 != 0) {
            return None;
        }
        let key = (p.src, f[4..8].try_into().unwrap());
        let i = match self.partial.iter().position(|x| x.key == key) {
            Some(i) => i,
            None => {
                // no phone can crowd out the others
                if self.partial.iter().filter(|x| x.key.0 == p.src).count() >= 4 || self.partial.len() >= 256 {
                    return None;
                }
                self.partial.push(Partial { key, next: f[0], deadline: now + 5_000, parts: Default::default(), total: None });
                self.partial.len() - 1
            }
        };
        let x = &mut self.partial[i];
        let end = start + data.len();
        // RFC 5722: overlaps drop the whole packet, which also bounds what it holds
        let overlap = x.parts.range(..end).next_back().is_some_and(|(o, d)| o + d.len() > start && (*o, d.len()) != (start, data.len()));
        let total = if more { x.total } else { Some(end) };
        if overlap || total.is_some_and(|t| t != x.total.unwrap_or(t) || x.parts.iter().any(|(o, d)| o + d.len() > t) || end > t) {
            self.partial.remove(i);
            return None;
        }
        x.total = total;
        x.parts.insert(start, data);
        let mut all = vec![];
        for (o, d) in &x.parts {
            if *o != all.len() {
                return None; // a gap, or an overlap, which never completes
            }
            all.extend(d);
        }
        if x.total != Some(all.len()) {
            return None;
        }
        let next = x.next;
        self.partial.remove(i);
        Some(build(p.src, p.dst, next, &all))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments() {
        let (a, b) = ("fd00::1".parse().unwrap(), "fd00::2".parse().unwrap());
        let data: Vec<u8> = (0..5000).map(|i| i as u8).collect();
        let whole = udp((a, 1), (b, 2), &data);
        let mut f = fragment(whole.clone());
        assert!(f.len() == 5 && f.iter().all(|p| p.len() <= MTU));
        f.reverse();
        let mut r = Reassembler::default();
        let out: Vec<_> = f.into_iter().filter_map(|p| r.receive(0, p)).collect();
        assert_eq!(out, [whole]);
        assert!(r.partial.is_empty());
    }

    #[test]
    fn overlapping_fragments() {
        let (a, b) = ("fd00::1".parse().unwrap(), "fd00::2".parse().unwrap());
        let frag = |off: u16, more: bool, len: usize| {
            let mut f = vec![17, 0];
            f.extend((off | more as u16).to_be_bytes());
            f.extend([1, 2, 3, 4]);
            f.extend(vec![0; len]);
            build(a, b, FRAGMENT, &f)
        };
        let mut r = Reassembler::default();
        assert!(r.receive(0, frag(0, true, 64)).is_none());
        assert!(r.receive(0, frag(0, true, 64)).is_none()); // a duplicate is fine
        assert_eq!(r.partial[0].parts.len(), 1);
        assert!(r.receive(0, frag(8, true, 64)).is_none());
        assert!(r.partial.is_empty());
        // a last fragment that ends before what came already
        assert!(r.receive(0, frag(64, true, 64)).is_none());
        assert!(r.receive(0, frag(0, false, 16)).is_none());
        assert!(r.partial.is_empty());
    }
}
