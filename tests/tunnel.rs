mod lab;
mod ue;

use lab::{phone_addr, Lab};
use std::net::Ipv6Addr;
use ue::ike::{find, find_notify, rnd, ts, Options, Tunnel};
use ue::sim::Sim;

fn connect(lab: &mut Lab, sim: &Sim, opt: Options, n: u8) -> Result<Tunnel, String> {
    Tunnel::connect(sim.clone(), opt, &mut |natt, d| lab.send(phone_addr(n), natt, d))
}

fn sum(src: Ipv6Addr, dst: Ipv6Addr, icmp: &[u8]) -> u16 {
    let all = [&src.octets()[..], &dst.octets(), &(icmp.len() as u32).to_be_bytes(), &[0, 0, 0, 58], icmp].concat();
    let s: u32 = all.chunks(2).map(|c| c[0] as u32 * 256 + *c.get(1).unwrap_or(&0) as u32).sum();
    !((s & 0xffff) + (s >> 16)) as u16
}

fn ping_packet(src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
    let mut icmp = vec![128, 0, 0, 0, 1, 2, 0, 1];
    icmp.extend(b"are you there?");
    let c = sum(src, dst, &icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut p = vec![0x60, 0, 0, 0, 0, icmp.len() as u8, 58, 64];
    p.extend(src.octets());
    p.extend(dst.octets());
    p.extend(icmp);
    p
}

/// Pings the server through the tunnel.
fn ping(lab: &mut Lab, t: &mut Tunnel, n: u8) -> bool {
    let (src, dst) = (t.address, t.pcscf());
    let m = t.wrap(&ping_packet(src, dst));
    let got = lab.send(phone_addr(n), true, m);
    // the first packet from an address is also answered with the MTU
    let mut got = got.into_iter().filter(|(natt, d)| !*natt || t.unwrap(d).is_none_or(|p| p.get(40) != Some(&134)));
    let Some((true, d)) = got.next() else { return false };
    let p = t.unwrap(&d).unwrap();
    assert_eq!(p[8..24], dst.octets());
    assert_eq!(p[24..40], src.octets());
    assert_eq!(p[40], 129);
    assert_eq!(&p[48..], b"are you there?");
    true
}

#[test]
fn all_kinds_of_phones() {
    for prime in [false, true] {
        for modern in [false, true] {
            for (bits, sha256) in [(128, false), (256, false), (128, true), (256, true)] {
                for pseudonym in [false, true] {
                    let opt = Options { prime, modern, bits, sha256, pseudonym, ..Options::default() };
                    let (mut lab, sims) = Lab::new(&["1001"]);
                    let mut t = connect(&mut lab, &sims[0], opt, 1).unwrap();
                    if !pseudonym {
                        assert_eq!(t.fragments_seen > 0, modern, "the certificate needs fragments");
                    }
                    assert!(ping(&mut lab, &mut t, 1));
                    assert_eq!(t.attribute(10).unwrap(), t.attribute(21).unwrap(), "DNS and P-CSCF");
                }
            }
        }
    }
}

#[test]
fn anonymous_at_first() {
    for prime in [false, true] {
        let (mut lab, sims) = Lab::new(&["1001"]);
        let mut t = connect(&mut lab, &sims[0], Options { prime, anonymous: true, ..Options::default() }, 1).unwrap();
        assert!(ping(&mut lab, &mut t, 1));
    }
}

#[test]
fn wrong_sims() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let bad = |f: fn(&mut Sim)| { let mut s = sims[0].clone(); f(&mut s); s };
    for prime in [false, true] {
        let opt = || Options { prime, ..Options::default() };
        for s in [bad(|s| s.ki[0] ^= 1), bad(|s| s.opc[0] ^= 1), bad(|s| s.imsi = "001019999999999".into())] {
            assert_eq!(connect(&mut lab, &s, opt(), 1).err().unwrap(), "EAP failure");
            lab.advance(20_000);
        }
        assert!(connect(&mut lab, &sims[0], opt(), 1).is_ok());
    }
}

#[test]
fn sim_ahead_of_the_server() {
    for prime in [false, true] {
        let (mut lab, mut sims) = Lab::new(&["1001"]);
        sims[0].sqn = 1_000_000;
        let t = connect(&mut lab, &sims[0], Options { prime, ..Options::default() }, 1).unwrap();
        assert!(t.sim.sqn > 1_000_000);
        // in step now: no second resynchronisation
        let t2 = connect(&mut lab, &t.sim, Options::default(), 1).unwrap();
        assert_eq!(t2.sim.sqn, t.sim.sqn + 32);
    }
}

#[test]
fn two_phones_and_isolation() {
    let (mut lab, sims) = Lab::new(&["1001", "1002"]);
    let mut a = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
    let mut b = connect(&mut lab, &sims[1], Options { prime: true, ..Options::default() }, 2).unwrap();
    assert_ne!(a.address.octets()[..8], b.address.octets()[..8]);
    assert!(ping(&mut lab, &mut a, 1) && ping(&mut lab, &mut b, 2));
    // A can't pretend to be B
    let m = a.wrap(&ping_packet(b.address, a.pcscf()));
    assert!(lab.send(phone_addr(1), true, m).is_empty());
    // a replayed packet is ignored
    let m = a.wrap(&ping_packet(a.address, a.pcscf()));
    assert_eq!(lab.send(phone_addr(1), true, m.clone()).len(), 1);
    assert!(lab.send(phone_addr(1), true, m).is_empty());
}

#[test]
fn rekeys() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut t = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
    for _ in 0..2 {
        t.rekey_child(&mut |natt, d| lab.send(phone_addr(1), natt, d));
        assert!(ping(&mut lab, &mut t, 1));
        t.rekey_ike(&mut |natt, d| lab.send(phone_addr(1), natt, d));
        assert!(ping(&mut lab, &mut t, 1));
        assert!(t.exchange(37, &[], &mut |natt, d| lab.send(phone_addr(1), natt, d)).is_some());
    }
    lab.advance(30_000);
    assert!(ping(&mut lab, &mut t, 1));
}

#[test]
fn narrow_traffic_selectors() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let all = (0, 0, 65535, "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
    let v4 = (0, 0, 65535, "0.0.0.0", "255.255.255.255");
    // one for a particular packet first, and IPv4 too
    let mine = ts(&[v4, (17, 5060, 5060, "fd00::", "fdff::"), all]);
    let theirs = ts(&[v4, (0, 0, 65535, "fd00::", "fdff:ffff::")]);
    let mut t = connect(&mut lab, &sims[0], Options { ts: [mine, theirs], ..Options::default() }, 1).unwrap();
    assert!(ping(&mut lab, &mut t, 1));
    t.rekey_child(&mut |natt, d| lab.send(phone_addr(1), natt, d));
    assert!(ping(&mut lab, &mut t, 1));
    // only some protocols and ports
    let opt = Options { ts: [ts(&[all]), ts(&[(17, 0, 65535, all.3, all.4), (6, 5060, 6100, all.3, all.4)])], ..Options::default() };
    connect(&mut lab, &t.sim, opt, 1).unwrap();
}

#[test]
fn rekey_with_diffie_hellman() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut t = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
    // asked for, but the key is missing: the phone is told to send it
    let r = t.rekey_without_ke(&mut |natt, d| lab.send(phone_addr(1), natt, d));
    assert_eq!(find_notify(&r, 17), Some(&[0, 14][..]));
    t.rekey_child_with(true, &mut |natt, d| lab.send(phone_addr(1), natt, d));
    assert!(ping(&mut lab, &mut t, 1));
}

#[test]
fn fragments_of_two_sizes() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut t = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
    let cookie = rnd(64);
    let ps = [(41, [&[0, 0, 0x40, 0x11], &cookie[..]].concat())];
    let (big, small) = (t.seal_parts(37, t.msg_id, &ps, 40), t.seal_parts(37, t.msg_id, &ps, 20));
    assert!(big.len() == 2 && small.len() == 4);
    let mut send = |m: &Vec<u8>| lab.send(phone_addr(1), true, m.clone());
    // the phone tries smaller ones; one of its first attempt is late
    assert!(send(&small[0]).is_empty() && send(&small[1]).is_empty() && send(&big[0]).is_empty() && send(&small[2]).is_empty());
    let got = send(&small[3]);
    assert_eq!(got.len(), 1, "an answer");
    assert_eq!(find_notify(&t.open(&[got[0].1[4..].to_vec()]).unwrap(), 16401).unwrap(), cookie);
}

#[test]
fn moving_between_networks() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut t = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
    // MOBIKE: the phone announces its new address
    let cookie = rnd(16);
    let ps = [(41, vec![0, 0, 0x40, 0x10]), (41, [&[0, 0, 0x40, 0x11], &cookie[..]].concat())];
    let r = t.exchange(37, &ps, &mut |natt, d| lab.send(phone_addr(9), natt, d)).unwrap();
    assert_eq!(find_notify(&r, 16401).unwrap(), cookie);
    assert!(find_notify(&r, 16389).is_some());
    assert!(ping(&mut lab, &mut t, 9));
    // NAT rebinding: packets just start coming from elsewhere
    assert!(ping(&mut lab, &mut t, 8));
}

#[test]
fn lost_packets() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    // every request arrives twice; both times it must get the same answer (the Router
    // Advertisement in ESP comes once, when the tunnel comes up)
    let ike = |got: Vec<(bool, Vec<u8>)>| got.into_iter().filter(|(natt, d)| !natt || d[..4] == [0; 4]).collect::<Vec<_>>();
    let t = Tunnel::connect(sims[0].clone(), Options::default(), &mut |natt, d| {
        let first = ike(lab.send(phone_addr(1), natt, d.clone()));
        let again = ike(lab.send(phone_addr(1), natt, d));
        assert_eq!(first, again);
        again
    });
    assert!(ping(&mut lab, &mut t.unwrap(), 1));
}

#[test]
fn liveness() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut t = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
    lab.advance(61_000);
    let got = lab.drain(phone_addr(1));
    assert_eq!(got.len(), 1, "a liveness check");
    let (ps, reply) = t.answer(&got[0].1[4..]);
    assert!(ps.is_empty());
    lab.send(phone_addr(1), true, reply);
    lab.advance(50_000);
    assert!(lab.drain(phone_addr(1)).is_empty(), "no retransmissions after an answer");
    assert_eq!(lab.core.ike.tunnels().len(), 1);
    lab.advance(150_000);
    assert_eq!(lab.core.ike.tunnels().len(), 0, "a dead phone is forgotten");
}

#[test]
fn copied_packets_do_not_move_a_tunnel() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut t = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
    let mut copy = vec![];
    t.exchange(37, &[], &mut |natt, d| { copy = d.clone(); lab.send(phone_addr(1), natt, d) }).unwrap();
    // answered, in case it's the phone after all
    assert_eq!(lab.send(phone_addr(66), true, copy).len(), 1);
    assert_eq!(lab.core.ike.tunnels()[0].2, phone_addr(1));
}

#[test]
fn one_request_at_a_time() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut t = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
    lab.advance(61_000);
    let check = lab.drain(phone_addr(1));
    assert_eq!(check.len(), 1, "a liveness check");
    lab.core.ike.terminate(lab.now, &sims[0].imsi);
    assert!(lab.drain(phone_addr(1)).is_empty(), "no Delete while another request is unanswered");
    assert!(lab.core.ike.tunnels().is_empty());
    let (_, reply) = t.answer(&check[0].1[4..]);
    let got = lab.send(phone_addr(1), true, reply);
    let (ps, reply) = t.answer(&got[0].1[4..]);
    assert_eq!(find(&ps, 42).unwrap(), [1, 0, 0, 0]);
    lab.send(phone_addr(1), true, reply);
    lab.advance(40_000);
    assert!(lab.drain(phone_addr(1)).is_empty());
}

#[test]
fn reconnect_and_delete() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut old = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
    let mut new = connect(&mut lab, &old.sim, Options::default(), 1).unwrap();
    assert_eq!(lab.core.ike.tunnels().len(), 1);
    assert!(!ping(&mut lab, &mut old, 1));
    assert!(ping(&mut lab, &mut new, 1));
    let r = new.exchange(37, &[(42, vec![1, 0, 0, 0])], &mut |natt, d| lab.send(phone_addr(1), natt, d));
    assert_eq!(r.unwrap(), []);
    assert_eq!(lab.core.ike.tunnels().len(), 0);
    assert!(!ping(&mut lab, &mut new, 1));
}

#[test]
fn floods() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut init = vec![];
    let _ = Tunnel::connect(sims[0].clone(), Options::default(), &mut |_, d| { init.push(d); vec![] });
    let (mut sas, mut cookies) = (0, 0);
    for i in 0..2000u32 {
        let mut m = init[0].clone();
        m[..4].copy_from_slice(&i.to_be_bytes());
        for (_, d) in lab.send(phone_addr((i % 200) as u8), false, m) {
            if d[8..16] == [0; 8] { cookies += 1 } else { sas += 1 }
        }
    }
    assert!(sas <= 16 && cookies > 100, "{sas} half-open SAs, {cookies} cookies");
    // a real phone still gets in, with a cookie
    let mut t = connect(&mut lab, &sims[0], Options::default(), 250).unwrap();
    assert!(ping(&mut lab, &mut t, 250));
}

#[test]
fn garbage_is_harmless() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let t = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
    let real: Vec<_> = lab.trace.iter().filter(|x| x.0).cloned().collect();
    for i in 0..20_000usize {
        let (_, natt, mut d) = real[i % real.len()].clone();
        let r = rnd(6);
        match r[0] % 3 {
            0 => d.truncate(r[1] as usize * d.len() / 256),
            1 => { let n = (r[1] as usize * 256 + r[2] as usize) % d.len(); d[n] = r[3] }
            _ => d = rnd(r[1] as usize),
        }
        lab.core.receive(lab.now, easyims::epdg::ike::Path { sock: 0, natt, peer: phone_addr(3), local: None }, &d);
        while lab.core.take_output().is_some() {}
        if i % 10 == 0 { lab.advance(1000); while lab.core.take_output().is_some() {} }
        if i % 500 == 0 {
            // authentic but nonsensical messages
            for ps in [vec![(33u8, rnd(40))], vec![(42, rnd(7)), (41, rnd(3))], vec![(44, rnd(9)), (33, rnd(60)), (40, rnd(32))]] {
                let (mut lab, sims) = Lab::new(&["1001"]);
                let mut t = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
                for exch in [35, 36, 37] {
                    t.exchange(exch, &ps, &mut |natt, d| lab.send(phone_addr(1), natt, d));
                }
            }
        }
    }
    drop(t);
}

/// Wireshark as a third implementation: it must decrypt and verify everything with our keys.
#[test]
fn wireshark_agrees() {
    let tshark = ["/Applications/Wireshark.app/Contents/MacOS/tshark", "/usr/bin/tshark"].into_iter().find(|p| std::path::Path::new(p).exists());
    let Some(tshark) = tshark else { return eprintln!("skipped: no tshark") };
    for sha256 in [false, true] {
        let opt = Options { sha256, prime: sha256, modern: false, ..Options::default() };
        let (mut lab, sims) = Lab::new(&["1001"]);
        let mut t = connect(&mut lab, &sims[0], opt, 1).unwrap();
        assert!(ping(&mut lab, &mut t, 1));
        let mut pcap = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 101, 0, 0, 0];
        let (phone, server) = ([198, 51, 100, 1], [192, 0, 2, 1]);
        for (i, (up, natt, d)) in lab.trace.iter().enumerate() {
            let port: u16 = if *natt { 4500 } else { 500 };
            let (s, r, sp, dp) = if *up { (phone, server, 40000, port) } else { (server, phone, port, 40000) };
            let mut ip = vec![0x45, 0];
            ip.extend(((28 + d.len()) as u16).to_be_bytes());
            ip.extend([0, 0, 0, 0, 64, 17, 0, 0]);
            ip.extend(s);
            ip.extend(r);
            ip.extend([sp.to_be_bytes(), dp.to_be_bytes(), ((8 + d.len()) as u16).to_be_bytes(), [0, 0]].concat());
            ip.extend(d);
            for v in [i as u32, 0, ip.len() as u32, ip.len() as u32] {
                pcap.extend(v.to_le_bytes());
            }
            pcap.extend(ip);
        }
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let file = lab.dir.join("t.pcap");
        std::fs::write(&file, pcap).unwrap();
        let e = &t.esp[0];
        let (ike_integ, esp_integ) = if sha256 { ("HMAC_SHA2_256_128 [RFC4868]", "HMAC-SHA-256-128 [RFC4868]") } else { ("HMAC_SHA1_96 [RFC2404]", "HMAC-SHA-1-96 [RFC2404]") };
        let ike = format!("uat:ikev2_decryption_table:{},{},{},{},\"AES-CBC-128 [RFC3602]\",{},{},\"{ike_integ}\"",
            hex(&t.spi_i), hex(&t.spi_r), hex(&t.ei), hex(&t.er), hex(&t.ai), hex(&t.ar));
        let esp = |spi: u32, ek: &[u8], ak: &[u8], src: &str, dst: &str| format!(
            "uat:esp_sa:\"IPv4\",\"{src}\",\"{dst}\",\"0x{spi:08x}\",\"AES-CBC [RFC3602]\",\"0x{}\",\"{esp_integ}\",\"0x{}\",\"32-bit\"", hex(ek), hex(ak));
        let out = std::process::Command::new(tshark).env("HOME", &lab.dir).args(["-r", file.to_str().unwrap(), "-V"])
            .args(["-o", &ike, "-o", "esp.enable_encryption_decode:TRUE", "-o", "esp.enable_authentication_check:TRUE"])
            .args(["-o", &esp(e.spi_out, &e.ei, &e.ai, "198.51.100.1", "192.0.2.1")])
            .args(["-o", &esp(e.spi_in, &e.er, &e.ar, "192.0.2.1", "198.51.100.1")])
            .output().unwrap();
        let s = String::from_utf8_lossy(&out.stdout);
        let err = String::from_utf8_lossy(&out.stderr);
        std::fs::write(std::env::temp_dir().join("easyims-tshark.txt"), format!("{s}\n{err}")).unwrap();
        assert!(!s.contains("Malformed") && !s.contains("[incorrect"), "see easyims-tshark.txt");
        assert!(s.contains("Echo (ping) reply"), "ESP decrypted: {err}");
        assert!(s.contains("P_CSCF") || s.contains("P-CSCF"), "IKE decrypted: {err}");
        let _ = find(&[], 0);
    }
}

/// Phones open a tunnel for each APN: one for MMS must leave the one for IMS alone.
#[test]
fn a_tunnel_for_each_apn() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut ims = ue::ims::Phone::ready(&mut lab, &sims[0], 1, "1001", ue::ims::Style::default());
    let mut mms = connect(&mut lab, &ims.t.sim.clone(), Options { apn: "mms", ..Options::default() }, 1).unwrap();
    assert_ne!(mms.address.octets()[..8], ims.t.address.octets()[..8], "a /64 of its own");
    assert!(ping(&mut lab, &mut mms, 1));
    assert_eq!(ims.refresh(&mut lab, 600).code(), 200, "IMS still registered, over its own tunnel");
    // the same APN again replaces only that one
    let mut again = connect(&mut lab, &mms.sim.clone(), Options { apn: "mms", ..Options::default() }, 1).unwrap();
    assert_eq!(again.address.octets()[..8], mms.address.octets()[..8]);
    assert!(ping(&mut lab, &mut again, 1));
    assert_eq!(ims.refresh(&mut lab, 600).code(), 200);
}

/// A SIM with Wi-Fi Calling off gets no tunnel, and no challenge is spent on it.
#[test]
fn wifi_calling_off() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    easyims::sim::store::Store::open(&lab.dir).unwrap().set_services("1001", &["vowifi=off"]).unwrap();
    let (dir, imsi) = (lab.dir.clone(), sims[0].imsi.clone());
    let sqn = || easyims::sim::store::Store::open(&dir).unwrap().sqn(&imsi);
    let before = sqn();
    assert!(connect(&mut lab, &sims[0], Options::default(), 1).is_err());
    assert_eq!(sqn(), before, "no SQN used");
    std::thread::sleep(std::time::Duration::from_millis(5));
    easyims::sim::store::Store::open(&lab.dir).unwrap().set_services("1001", &["vowifi=on"]).unwrap();
    assert!(connect(&mut lab, &sims[0], Options::default(), 1).is_ok());
}

fn icmp_packet(src: Ipv6Addr, dst: Ipv6Addr, hops: u8, mut icmp: Vec<u8>) -> Vec<u8> {
    let c = sum(src, dst, &icmp);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let mut p = vec![0x60, 0, 0, 0];
    p.extend((icmp.len() as u16).to_be_bytes());
    p.extend([58, hops]);
    p.extend(src.octets());
    p.extend(dst.octets());
    p.extend(icmp);
    p
}

/// A phone that asks is told the tunnel's MTU, and nothing that would change its routes.
#[test]
fn router_advertisement_on_solicitation() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    // one comes as soon as the tunnel is up
    let mut esp = vec![];
    let mut t = Tunnel::connect(sims[0].clone(), Options::default(), &mut |natt, d| {
        let got = lab.send(phone_addr(1), natt, d);
        esp.extend(got.iter().filter(|(natt, d)| *natt && d[..4] != [0; 4]).map(|(_, d)| d.clone()));
        got
    }).unwrap();
    assert_eq!(esp.len(), 1);
    let first = t.unwrap(&esp[0]).unwrap();
    assert_eq!(first[24..40], "ff02::1".parse::<Ipv6Addr>().unwrap().octets(), "to all nodes: the phone picks its own address");
    assert_eq!(first[56..], [5, 1, 0, 0, 0, 0, 5, 0]);
    let rs = icmp_packet(t.address, "ff02::2".parse().unwrap(), 255, vec![133, 0, 0, 0, 0, 0, 0, 0]);
    let m = t.wrap(&rs);
    let got = lab.send(phone_addr(1), true, m);
    assert_eq!(got.len(), 1);
    let ra = t.unwrap(&got[0].1).unwrap();
    // asking again is answered again
    let m = t.wrap(&rs);
    assert_eq!(lab.send(phone_addr(1), true, m).len(), 1);
    assert_eq!((ra[6], ra[7], ra[40]), (58, 255, 134));
    assert_eq!(ra[8..10], [0xfe, 0x80], "from a link-local address");
    assert_eq!(ra[24..40], t.address.octets());
    assert_eq!(ra[46..48], [0, 0], "router lifetime");
    assert_eq!(ra[56..], [5, 1, 0, 0, 0, 0, 5, 0], "only an MTU option: 1280");
    // as phones really ask: from a link-local address, or from none yet
    for from in ["fe80::1234:5678", "::"] {
        let from: Ipv6Addr = from.parse().unwrap();
        let rs = icmp_packet(from, "ff02::2".parse().unwrap(), 255, vec![133, 0, 0, 0, 0, 0, 0, 0]);
        let m = t.wrap(&rs);
        let got = lab.send(phone_addr(1), true, m);
        assert_eq!(got.len(), 1, "an answer to {from}");
        let ra = t.unwrap(&got[0].1).unwrap();
        let to = if from.is_unspecified() { "ff02::1".parse().unwrap() } else { from };
        assert_eq!((ra[40], &ra[24..40]), (134, &to.octets()[..]));
    }
    // the phone sends from an address of its own choosing: it's told there too, once
    let mut own = t.address.octets();
    own[8..].copy_from_slice(&[2, 5, 0xf6, 0x11, 0, 0, 0, 7]);
    let own = Ipv6Addr::from(own);
    for n in [1, 0] {
        let ping = icmp_packet(own, t.pcscf(), 64, vec![128, 0, 0, 0, 1, 2, 0, 1]);
        let m = t.wrap(&ping);
        let ras: Vec<Vec<u8>> = lab.send(phone_addr(1), true, m).iter()
            .map(|(_, d)| t.unwrap(d).unwrap()).filter(|p| p[40] == 134).collect();
        assert_eq!(ras.len(), n);
        assert!(ras.iter().all(|ra| ra[24..40] == own.octets()));
    }
    // anything else from outside the phone's /64 is still dropped
    let ping = icmp_packet("fe80::1234:5678".parse().unwrap(), t.pcscf(), 64, vec![128, 0, 0, 0, 1, 2, 0, 1]);
    let m = t.wrap(&ping);
    assert!(lab.send(phone_addr(1), true, m).is_empty());
}

/// Too big for the tunnel: the packet is still answered, and the phone told to send less.
#[test]
fn packet_too_big_through_the_tunnel() {
    let (mut lab, sims) = Lab::new(&["1001"]);
    let mut t = connect(&mut lab, &sims[0], Options::default(), 1).unwrap();
    let (src, dst) = (t.address, t.pcscf());
    let mut icmp = vec![128, 0, 0, 0, 1, 2, 0, 1];
    icmp.extend([b'x'; 1400]);
    let big = icmp_packet(src, dst, 64, icmp);
    let m = t.wrap(&big);
    let got: Vec<Vec<u8>> = lab.send(phone_addr(1), true, m).iter().map(|(_, d)| t.unwrap(d).unwrap()).collect();
    let too_big = got.iter().find(|p| p[40] == 2).expect("a Packet Too Big");
    assert_eq!((too_big.len(), &too_big[8..24], &too_big[24..40]), (1280, &dst.octets()[..], &src.octets()[..]));
    assert_eq!(too_big[44..48], 1280u32.to_be_bytes());
    assert_eq!(too_big[48..], big[..1232]);
    assert!(got.iter().any(|p| p[40] == 129), "the echo reply too");
}
