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

/// Largest packet to put in a tunnel: every IPv6 link carries this much. Phones are told to
/// keep to it too (Packet Too Big, Router Advertisements): a phone that moves from Wi-Fi to LTE
/// may otherwise keep a size that only fitted Wi-Fi.
pub const MTU: usize = 1280;

/// The ICMPv6 Packet Too Big (RFC 4443) for a packet larger than MTU, from the address it was
/// sent to. None for packets that must not get one: ICMPv6 errors, and from no or a multicast
/// address.
pub fn packet_too_big(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() <= MTU {
        return None;
    }
    too_big_reply(packet)
}

/// The last fragment of a packet whose others may all have been too big for the way: on LTE,
/// every fragment but the last of a packet sized for 1500 bytes is lost, and the last is all we
/// get to quote. Only if its offset leaves room for fragments bigger than MTU before it; the
/// caller checks that none of them came (see Reassembler::has_any).
pub fn lost_first_fragment(packet: &[u8]) -> Option<(Ipv6Addr, [u8; 4])> {
    let p = parse(packet)?;
    let f = p.payload;
    if p.next != FRAGMENT || f.len() <= 8 {
        return None;
    }
    let off = u16::from_be_bytes([f[2], f[3]]);
    let (start, more) = ((off & !7) as usize, off & 1 == 1);
    (!more && 48 + start > MTU).then(|| (p.src, f[4..8].try_into().unwrap()))
}

/// A Packet Too Big for any packet, however small: see lost_first_fragment.
pub fn too_big_reply(packet: &[u8]) -> Option<Vec<u8>> {
    let p = parse(packet)?;
    if p.src.is_unspecified() || p.src.is_multicast() || p.dst.is_multicast() {
        return None;
    }
    let error = |next: u8, icmp: &[u8]| next == ICMP6 && icmp.first().is_some_and(|t| *t < 128);
    let first = p.next == FRAGMENT && p.payload.get(2..4).is_some_and(|o| u16::from_be_bytes([o[0], o[1]]) & !7 == 0);
    if error(p.next, p.payload) || (first && error(p.payload[0], p.payload.get(8..).unwrap_or(&[]))) {
        return None;
    }
    let mut icmp = vec![2, 0, 0, 0];
    icmp.extend((MTU as u32).to_be_bytes());
    // as much of it as fits
    icmp.extend(&packet[..packet.len().min(MTU - 48)]);
    let c = checksum(p.dst, p.src, ICMP6, &icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    Some(build(p.dst, p.src, ICMP6, &icmp))
}

/// Where Router Advertisements come from inside a tunnel: a link-local address that no
/// Open5GS UPF uses, so that ours never stand in for its.
pub const ROUTER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0xea51, 0x1e55);

/// Whether this is a Router Solicitation (RFC 4861 6.1.1).
pub fn is_router_solicitation(packet: &[u8]) -> bool {
    parse(packet).is_some_and(|p| {
        p.next == ICMP6 && packet[7] == 255 && p.payload.len() >= 8 && p.payload[..2] == [133, 0]
            && checksum(p.src, p.dst, ICMP6, p.payload) == 0
    })
}

/// A Router Advertisement that only sets the MTU. Router Lifetime 0: we're not a default router,
/// so the phone's routes stay as they are (it routes by its traffic selectors). No prefix
/// either: the phone's address came over IKEv2, and a prefix would add an on-link route.
pub fn router_advertisement(dst: Ipv6Addr) -> Vec<u8> {
    // hop limit, flags, router lifetime, reachable time, retransmit timer: all "unspecified"
    let mut icmp = vec![134, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    icmp.extend([5, 1, 0, 0]);
    icmp.extend((MTU as u32).to_be_bytes());
    let c = checksum(ROUTER, dst, ICMP6, &icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut p = build(ROUTER, dst, ICMP6, &icmp);
    p[7] = 255; // so the phone knows it's from its own link
    p
}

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

/// Packets one source may have half put together. On LTE a packet's first fragment (with the
/// UDP ports) goes on the call's bearer and the rest on the default bearer, so a burst of video
/// packets arrives as many first fragments before their other halves.
const PARTIAL_PER_SOURCE: usize = 64;
/// And from all sources together: in packets, and in bytes held.
const PARTIAL_MAX: usize = 1024;
const PARTIAL_BYTES: usize = 16 << 20;

/// Puts fragments back together.
#[derive(Default)]
pub struct Reassembler {
    partial: Vec<Partial>,
    /// Bytes held in `partial`.
    held: usize,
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
    /// Whether any fragment of this packet has come.
    pub fn has_any(&self, (src, id): (Ipv6Addr, [u8; 4])) -> bool {
        self.partial.iter().any(|x| x.key == (src, id) && !x.parts.is_empty())
    }

    /// Takes a packet. Returns a whole one, when there is one.
    pub fn receive(&mut self, now: u64, packet: Vec<u8>) -> Option<Vec<u8>> {
        let p = parse(&packet)?;
        if p.next != FRAGMENT {
            return Some(packet);
        }
        if self.partial.iter().any(|x| x.deadline <= now) {
            self.partial.retain(|x| x.deadline > now);
            self.held = self.partial.iter().map(|x| x.parts.values().map(Vec::len).sum::<usize>()).sum();
        }
        let f = p.payload;
        if f.len() <= 8 {
            return None;
        }
        let off = u16::from_be_bytes([f[2], f[3]]);
        let (start, more, data) = ((off & !7) as usize, off & 1 == 1, f[8..].to_vec());
        if start + data.len() > 65_000 || (more && data.len() % 8 != 0) || self.held + data.len() > PARTIAL_BYTES {
            return None;
        }
        let key = (p.src, f[4..8].try_into().unwrap());
        let i = match self.partial.iter().position(|x| x.key == key) {
            Some(i) => i,
            None => {
                // no phone can crowd out the others
                if self.partial.iter().filter(|x| x.key.0 == p.src).count() >= PARTIAL_PER_SOURCE || self.partial.len() >= PARTIAL_MAX {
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
            let gone = self.partial.remove(i);
            self.held -= gone.parts.values().map(Vec::len).sum::<usize>();
            return None;
        }
        x.total = total;
        let (n, before) = (data.len(), x.parts.insert(start, data));
        self.held = self.held + n - before.map_or(0, |b| b.len());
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
        self.held -= all.len();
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
        assert!(r.partial.is_empty() && r.held == 0);
    }

    /// A burst of video on LTE: every packet's first fragment, then all the second ones.
    #[test]
    fn first_fragments_ahead_of_the_rest() {
        let (a, b) = ("fd00::1".parse().unwrap(), "fd00::2".parse().unwrap());
        let whole: Vec<Vec<u8>> = (0..40u16).map(|n| udp((a, 1), (b, 2), &vec![n as u8; 1300])).collect();
        let pieces: Vec<Vec<Vec<u8>>> = whole.iter().map(|w| fragment(w.clone())).collect();
        assert!(pieces.iter().all(|p| p.len() == 2));
        let mut r = Reassembler::default();
        let mut out = vec![];
        for k in 0..2 {
            out.extend(pieces.iter().filter_map(|p| r.receive(0, p[k].clone())));
        }
        assert_eq!(out, whole);
        assert!(r.partial.is_empty() && r.held == 0);
        // but no source holds more than its share, and nothing more than the limit overall
        for n in 0..PARTIAL_PER_SOURCE + 5 {
            r.receive(0, fragment(udp((a, 1), (b, 2), &vec![n as u8; 1300])).remove(0));
        }
        assert_eq!(r.partial.len(), PARTIAL_PER_SOURCE);
        r.receive(10_000, fragment(udp((a, 1), (b, 2), &[1; 1300])).remove(1));
        assert!(r.partial.len() <= 1);
    }

    #[test]
    fn too_big() {
        let (a, b): (Ipv6Addr, Ipv6Addr) = ("fd00::2".parse().unwrap(), "fd00::1".parse().unwrap());
        let big = udp((a, 5060), (b, 5060), &[7; 2000]);
        let r = packet_too_big(&big).unwrap();
        let q = parse(&r).unwrap();
        assert_eq!((q.src, q.dst, q.next, r.len()), (b, a, ICMP6, MTU));
        assert_eq!((q.payload[0], &q.payload[4..8]), (2, &(MTU as u32).to_be_bytes()[..]));
        assert_eq!(&q.payload[8..], &big[..MTU - 48]);
        assert_eq!(checksum(q.src, q.dst, ICMP6, q.payload), 0);
        // each fragment of it, too
        let parts = fragment(big.clone());
        assert!(parts.iter().all(|f| f.len() <= MTU && packet_too_big(f).is_none()));
        let mut f = parts[0].clone();
        f.extend([0; 100]);
        let len = (f.len() - 40) as u16;
        f[4..6].copy_from_slice(&len.to_be_bytes());
        assert!(packet_too_big(&f).is_some());
        // never for an error, nor for small packets
        assert!(packet_too_big(&udp((a, 1), (b, 2), &[0; 100])).is_none());
        assert!(packet_too_big(&r.iter().copied().chain([0; 100]).collect::<Vec<_>>()).is_none());
    }

    #[test]
    fn router_advertisement_sets_only_the_mtu() {
        let phone: Ipv6Addr = "fd00:ea51:1e55:1::5".parse().unwrap();
        let r = router_advertisement(phone);
        let p = parse(&r).unwrap();
        assert_eq!((p.src, p.dst, p.next, r[7]), (ROUTER, phone, ICMP6, 255));
        assert!(p.src.is_unicast_link_local());
        assert_eq!(checksum(p.src, p.dst, ICMP6, p.payload), 0);
        assert_eq!(&p.payload[..2], &[134, 0]);
        assert_eq!(&p.payload[6..8], &[0, 0], "router lifetime");
        // one option, the MTU
        assert_eq!(&p.payload[16..], &[[5, 1, 0, 0], (MTU as u32).to_be_bytes()].concat()[..]);
        let mut rs = vec![133, 0, 0, 0, 0, 0, 0, 0];
        let c = checksum(phone, "ff02::2".parse().unwrap(), ICMP6, &rs);
        rs[2..4].copy_from_slice(&c.to_be_bytes());
        let mut rs = build(phone, "ff02::2".parse().unwrap(), ICMP6, &rs);
        assert!(!is_router_solicitation(&rs), "hop limit 64");
        rs[7] = 255;
        assert!(is_router_solicitation(&rs) && !is_router_solicitation(&r));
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
