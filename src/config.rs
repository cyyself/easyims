use crate::open5gs::Settings;
use serde::Deserialize;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// easyims's number as an SMS centre, in international form without the +. It's from the
/// range Ofcom keeps for drama (+44 7700 900000 to 900999), so it's nobody's number. Nobody
/// dials it, but texts name it, and a tel: URI needs a full international number.
pub const SMS_CENTRE: &str = "447700900000";

/// easyims.toml. Every setting has a default, so the file is optional.
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Where subscribers, keys and messages are kept.
    pub data_dir: PathBuf,
    pub mcc: String,
    pub mnc: String,
    /// Addresses to listen on.
    pub listen: Vec<IpAddr>,
    /// UDP ports for IKE and NAT traversal. Phones always use 500 and 4500: change these only
    /// behind a router that forwards those ports here.
    pub ports: [u16; 2],
    /// A /48 used only inside the tunnels. Each phone gets a /64 of it.
    pub prefix: Ipv6Addr,
    /// Log every SIP message (they include phone numbers and SMS contents).
    pub log_sip: bool,
    /// How phones send SIP to us once registered.
    pub sip_transport: SipTransport,
    /// Copies of what phones send and get, for Wireshark. They hold calls and texts.
    pub capture: Option<Capture>,
    /// Work with Open5GS instead of alone.
    pub open5gs: Option<Settings>,
    /// Check SIMs for strongSwan or Wi-Fi access points.
    pub radius: Option<crate::radius::Settings>,
    /// Work with other easyims servers as equals.
    pub cluster: Option<crate::cluster::Settings>,
}

/// SIP over TCP keeps every packet small: big messages over UDP get split into IP fragments,
/// and after a move from Wi-Fi to LTE a phone may keep sending fragments too big for LTE.
#[derive(Deserialize, Clone, Copy, PartialEq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum SipTransport {
    /// Phones are asked to use TCP (in Service-Route and Record-Route), and we send to them
    /// over TCP.
    #[default]
    Tcp,
    /// Whatever the phone chooses.
    Any,
}

/// The [capture] section.
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    /// A pcap file per phone, in this folder.
    pub dir: Option<PathBuf>,
    /// Live, to Wireshark's udpdump listening here (payload type ipv6).
    pub udp: Option<std::net::SocketAddr>,
    /// Only these SIMs. All when empty.
    #[serde(default)]
    pub imsi: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            data_dir: "easyims-data".into(),
            mcc: "001".into(),
            mnc: "01".into(),
            listen: vec![std::net::Ipv6Addr::UNSPECIFIED.into()],
            ports: [500, 4500],
            prefix: "fd00:ea51:1e55::".parse().unwrap(),
            log_sip: false,
            sip_transport: SipTransport::Tcp,
            capture: None,
            open5gs: None,
            radius: None,
            cluster: None,
        }
    }
}

impl Config {
    /// Reads the file. A missing file means defaults, unless the user named it.
    pub fn load(path: &Path, required: bool) -> Result<Config, String> {
        let c: Config = match std::fs::read_to_string(path) {
            Ok(s) => toml::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => Config::default(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let digits = |s: &str, n: &[usize]| n.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
        if !digits(&c.mcc, &[3]) || !digits(&c.mnc, &[2, 3]) {
            return Err("mcc must be 3 digits and mnc 2 or 3, in quotes".into());
        }
        if let Some(r) = &c.radius {
            r.check()?;
        }
        if let Some(k) = &c.cluster {
            k.check()?;
            if c.open5gs.is_some() {
                return Err("a cluster works without Open5GS: there, the HSS already shares the SIMs".into());
            }
        }
        if c.radius.is_some() || c.cluster.is_some() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(path).map_err(|e| e.to_string())?.permissions().mode();
                if mode & 0o077 != 0 {
                    return Err(format!("{} holds secrets, and others can read it. Run: chmod 600 {0}", path.display()));
                }
            }
        }
        Ok(c)
    }
    fn plmn(&self) -> String {
        format!("mnc{:0>3}.mcc{}", self.mnc, self.mcc)
    }
    pub fn ims_domain(&self) -> String {
        format!("ims.{}.3gppnetwork.org", self.plmn())
    }
    pub fn epdg_name(&self) -> String {
        format!("epdg.epc.{}.pub.3gppnetwork.org", self.plmn())
    }
    /// Address `host` in the /64 numbered `net`. Net 0 is ours; net n is phone n.
    /// A phone's address on an APN: IMS gets the /64 of its SIM's index; other APNs get one
    /// of three more, so that their tunnels never share a /64 with the IMS one.
    pub fn addr_for(&self, index: u16, apn: &str) -> Option<Ipv6Addr> {
        if apn == "ims" {
            return Some(self.addr(index, 1));
        }
        if index >= 1 << 13 {
            return None;
        }
        let slot = 1 + apn.bytes().fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32)) % 3;
        Some(self.addr(index | (slot as u16) << 13, 1))
    }

    pub fn addr(&self, net: u16, host: u64) -> Ipv6Addr {
        let mut s = self.prefix.segments();
        s[3] = net;
        let h = host.to_be_bytes();
        for i in 0..4 {
            s[4 + i] = u16::from_be_bytes([h[2 * i], h[2 * i + 1]]);
        }
        s.into()
    }
    /// Our P-CSCF and DNS address inside the tunnels.
    pub fn server_addr(&self) -> Ipv6Addr {
        self.open5gs.as_ref().map_or_else(|| self.addr(0, 1), |o| o.pcscf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_is_the_default() {
        let text: String = include_str!("../easyims.example.toml").lines()
            .filter_map(|l| l.strip_prefix("# ").filter(|l| l.contains(" = ") || l.starts_with('[')))
            .map(|l| format!("{l}\n")).collect();
        let (c, d) = (toml::from_str::<Config>(&text).unwrap(), Config::default());
        assert_eq!((c.data_dir, c.mcc, c.mnc, c.listen, c.ports, c.prefix), (d.data_dir, d.mcc, d.mnc, d.listen, d.ports, d.prefix));
        let (o, d) = (c.open5gs.unwrap(), Settings::default());
        assert_eq!((o.local, o.pcscf, o.smf, o.hss, o.pcrf), (d.local, d.pcscf, d.smf, d.hss, d.pcrf));
        assert_eq!((o.host, o.realm, o.apn, o.tun), (d.host, d.realm, d.apn, d.tun));
        let (r, d) = (c.radius.unwrap(), crate::radius::Settings::default());
        r.check().unwrap();
        assert_eq!((r.listen, r.ports, r.tun, r.netns), (d.listen, d.ports, d.tun, d.netns));
        let short = "[[radius.clients]]\naddress = \"127.0.0.1\"\nsecret = \"short\"";
        assert!(toml::from_str::<Config>(short).unwrap().radius.unwrap().check().is_err());
        assert!(toml::from_str::<Config>("[open5gs]").unwrap().open5gs.is_some());
        assert!(toml::from_str::<Config>("typo = 1").is_err());
    }
}
