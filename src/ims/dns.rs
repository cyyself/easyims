//! DNS for phones. Only names of this network exist, and all of them are us.

use crate::base::util::Reader;
use std::net::Ipv6Addr;

pub fn answer(query: &[u8], server: Ipv6Addr) -> Option<Vec<u8>> {
    let mut r = Reader(query);
    let (id, flags, questions) = (r.u16()?, r.u16()?, r.u16()?);
    r.take(6)?;
    if flags & 0xf800 != 0 || questions != 1 {
        return None; // not a plain query
    }
    let mut name = String::new();
    loop {
        match r.u8()? as usize {
            0 => break,
            n @ 1..=63 => {
                name += &String::from_utf8_lossy(r.take(n)?).to_ascii_lowercase();
                name.push('.');
            }
            _ => return None,
        }
        if name.len() > 300 {
            return None;
        }
    }
    let (kind, _class) = (r.u16()?, r.u16()?);
    let question = &query[12..query.len() - r.0.len()];
    let ours = name.ends_with(".3gppnetwork.org.");
    let found = ours && kind == 28; // AAAA
    let mut a = id.to_be_bytes().to_vec();
    a.extend((0x8480 | flags & 0x0100 | if ours { 0 } else { 3 }).to_be_bytes());
    a.extend([0, 1, 0, found as u8, 0, 0, 0, 0]);
    a.extend(question);
    if found {
        a.extend([0xc0, 12, 0, 28, 0, 1, 0, 0, 0x0e, 0x10, 0, 16]);
        a.extend(server.octets());
    }
    Some(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers() {
        let s = "fd00::1".parse().unwrap();
        let q = |n: &str, t: u8| {
            let mut v = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for l in n.split('.') {
                v.push(l.len() as u8);
                v.extend(l.bytes());
            }
            v.extend([0, 0, t, 0, 1]);
            v
        };
        let a = answer(&q("ims.mnc001.mcc001.3gppnetwork.org", 28), s).unwrap();
        assert!(a.ends_with(&s.octets()) && a[3] & 15 == 0 && a[7] == 1);
        assert_eq!(answer(&q("ims.mnc001.mcc001.3gppnetwork.org", 1), s).unwrap()[7], 0);
        assert_eq!(answer(&q("example.com", 28), s).unwrap()[3] & 15, 3);
        for i in 0..20_000usize {
            let r = crate::base::crypto::random_vec(i % 60);
            let _ = answer(&r, s);
        }
    }
}
