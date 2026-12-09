//! Wireshark captures of what phones send and get inside the IMS network: over Wi-Fi Calling
//! (the IPsec tunnel) and over LTE alike, with the inner IPsec of SIP already removed. A pcap
//! file per phone, live to Wireshark's udpdump, or both; for all SIMs or the ones listed. They
//! hold calls and texts, so files are private (0600).

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// pcap's link type for raw IPv6.
const IPV6: u32 = 229;
/// A file stops growing at this size.
const MAX_FILE: u64 = 200 << 20;

pub struct Capture {
    dir: Option<PathBuf>,
    files: HashMap<String, (std::fs::File, u64)>,
    udp: Option<(std::net::UdpSocket, std::net::SocketAddr)>,
    imsis: Vec<String>,
}

impl Capture {
    pub fn new(cfg: &crate::config::Capture) -> Capture {
        if let Some(dir) = &cfg.dir {
            if let Err(e) = crate::sim::store::private_dir(dir) {
                crate::log!("capture: {}: {e}", dir.display());
            }
        }
        let udp = cfg.udp.and_then(|to| {
            let from = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
            let s = std::net::UdpSocket::bind(from).ok()?;
            s.set_nonblocking(true).ok()?;
            Some((s, to))
        });
        Capture { dir: cfg.dir.clone(), files: HashMap::new(), udp, imsis: cfg.imsi.clone() }
    }

    /// Whether this SIM's traffic is wanted. Unknown phones only when all are.
    pub fn wants(&self, imsi: Option<&str>) -> bool {
        self.imsis.is_empty() || imsi.is_some_and(|i| self.imsis.iter().any(|x| x == i))
    }

    /// Passes on a packet: to udpdump, and to the phone's file. `name` is its number, or IMSI.
    pub fn write(&mut self, name: &str, packet: &[u8]) {
        if let Some((s, to)) = &self.udp {
            // one packet in each datagram; an over-long one is cut
            let _ = s.send_to(&packet[..packet.len().min(65507)], to);
        }
        let Some(dir) = self.dir.clone() else { return };
        let name: String = name.chars().filter(|c| c.is_ascii_alphanumeric()).take(20).collect();
        let name = if name.is_empty() { "unknown".to_string() } else { name };
        if !self.files.contains_key(&name) {
            let path = dir.join(format!("{name}.pcap"));
            let mut o = std::fs::OpenOptions::new();
            o.create(true).append(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            let Ok(mut f) = o.open(&path) else {
                crate::log!("capture: can't write {}", path.display());
                return;
            };
            let mut size = f.metadata().map_or(0, |m| m.len());
            if size == 0 {
                // pcap header: version 2.4, no time zone, 64 kB, raw IPv6
                let mut h = vec![];
                for v in [0xa1b2c3d4u32] {
                    h.extend(v.to_le_bytes());
                }
                h.extend(2u16.to_le_bytes());
                h.extend(4u16.to_le_bytes());
                h.extend([0u8; 8]);
                h.extend(65535u32.to_le_bytes());
                h.extend(IPV6.to_le_bytes());
                if f.write_all(&h).is_err() {
                    return;
                }
                size = h.len() as u64;
            }
            self.files.insert(name.clone(), (f, size));
        }
        let (f, size) = self.files.get_mut(&name).unwrap();
        if *size >= MAX_FILE {
            return;
        }
        let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let mut r = Vec::with_capacity(16 + packet.len());
        for v in [t.as_secs() as u32, t.subsec_micros(), packet.len() as u32, packet.len() as u32] {
            r.extend(v.to_le_bytes());
        }
        r.extend(packet);
        if f.write_all(&r).is_ok() {
            *size += r.len() as u64;
        }
    }
}
