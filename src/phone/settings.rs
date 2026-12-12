//! The phone's settings file: the SIM, the ePDG and the SQN. It holds Ki and OPc, so it's
//! written mode 0600 on Unix, in a directory of mode 0700.

use super::engine::Config;
use super::sim::{sqn_from_string, sqn_to_string};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Default, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub imsi: String,
    pub ki: String,
    pub opc: String,
    /// The ePDG: a name or address. Empty: the home network's, by name (epdg_host).
    pub epdg: String,
    /// Its IKE and NAT-T ports: 500 and 4500 unless a lab moved them.
    pub ike_port: u16,
    pub natt_port: u16,
    pub mnc_len: usize,
    pub smsc: String,
    /// The SIM's sequence numbers, as a real SIM keeps them.
    pub sqn: String,
    /// The most video to take in a call, in kbit/s (b=AS: the other phone sends no more).
    /// 0 or missing: 960.
    pub video_kbps: u32,
    /// Leave report blocks (what we receive) out of our RTCP: to find out whether a phone
    /// reacts to them. Sender reports go on.
    pub no_report_blocks: bool,
    /// The largest video picture to take and send: "1280x720", "640x480" (the usual) or
    /// "320x240".
    pub video_size: String,
    /// Audio codecs turned off ("EVS", "AMR-WB", "AMR"): the rest are offered, best first,
    /// and the other phone picks. Empty: all of them.
    pub codecs_off: Vec<String>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Settings {{ imsi: {}, epdg: {} }}", self.imsi, self.epdg) // never the keys
    }
}

impl Settings {
    pub fn new() -> Settings {
        Settings { ike_port: 500, natt_port: 4500, mnc_len: 2, smsc: format!("+{}", crate::config::SMS_CENTRE), ..Default::default() }
    }

    /// Why these settings can't work, if they can't.
    pub fn problem(&self) -> Option<&'static str> {
        let hex16 = |s: &str| crate::base::util::unhex(s).is_some_and(|b| b.len() == 16);
        if !(6..=15).contains(&self.imsi.len()) || !self.imsi.bytes().all(|b| b.is_ascii_digit()) {
            return Some("the IMSI must be 6 to 15 digits");
        }
        if !hex16(&self.ki) {
            return Some("Ki must be 32 hex digits");
        }
        if !hex16(&self.opc) {
            return Some("OPc must be 32 hex digits");
        }
        if self.mnc_len != 2 && self.mnc_len != 3 {
            return Some("the MNC has 2 or 3 digits");
        }
        if !super::sdp::Audio::without(&self.codecs_off).any() {
            return Some("turn on at least one audio codec");
        }
        let c = self.smsc.trim();
        let digits = c.strip_prefix('+').unwrap_or(c);
        if !c.is_empty() && (!(3..=15).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit())) {
            return Some("the SMS centre is an international number, such as +447700900000");
        }
        None
    }

    /// The SMS centre's international number, without the +. Empty, or 10000 (easyims's
    /// before it took a real-looking number), mean easyims's.
    fn centre(&self) -> String {
        let c = self.smsc.trim();
        let c = c.strip_prefix('+').unwrap_or(c);
        if c.is_empty() || c == "10000" { crate::config::SMS_CENTRE.into() } else { c.into() }
    }

    /// The ePDG to connect to: as set, or else the name every phone uses for its home network's
    /// (TS 23.003 19.4.2.9), from the IMSI: epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org, the
    /// MNC in three digits. Empty without an IMSI to build it from.
    pub fn epdg_host(&self) -> String {
        let set = self.epdg.trim();
        if !set.is_empty() {
            return set.into();
        }
        let l = if self.mnc_len == 3 { 3 } else { 2 };
        match (self.imsi.get(..3), self.imsi.get(3..3 + l)) {
            (Some(mcc), Some(mnc)) if self.imsi.bytes().all(|b| b.is_ascii_digit()) => {
                format!("epdg.epc.mnc{mnc:0>3}.mcc{mcc}.pub.3gppnetwork.org")
            }
            _ => String::new(),
        }
    }

    pub fn config(&self) -> Option<Config> {
        self.problem().is_none().then(|| Config {
            imsi: self.imsi.clone(),
            ki: crate::base::util::unhex(&self.ki).unwrap().try_into().unwrap(),
            opc: crate::base::util::unhex(&self.opc).unwrap().try_into().unwrap(),
            mnc_len: self.mnc_len,
            sqn: sqn_from_string(&self.sqn),
            smsc: self.centre(),
            video_kbps: self.video_kbps,
            no_report_blocks: self.no_report_blocks,
            video_level: super::sdp::video_level(&self.video_size),
            audio: super::sdp::Audio::without(&self.codecs_off),
        })
    }

    pub fn set_sqn(&mut self, sqn: &[u64; 32]) {
        self.sqn = sqn_to_string(sqn);
    }

    pub fn load(path: &Path) -> Result<Option<Settings>, String> {
        match std::fs::read_to_string(path) {
            Ok(s) => {
                let mut x: Settings = toml::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?;
                if x.ike_port == 0 {
                    x.ike_port = 500;
                }
                if x.natt_port == 0 {
                    x.natt_port = 4500;
                }
                Ok(Some(x))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Writes the file privately, replacing it in one step.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = toml::to_string(self).map_err(|e| e.to_string())?;
        write_private(path, text.as_bytes())
    }
}

/// Writes a file only its owner can read, in a private directory.
pub fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty() && !d.exists()) {
        crate::sim::store::private_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    crate::sim::store::write_private(path, data).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_privately() {
        let dir = std::env::temp_dir().join(format!("easyims-phone-{}", crate::base::util::hex(&crate::base::crypto::random::<6>())));
        let path = dir.join("settings.toml");
        let mut s = Settings::new();
        (s.imsi, s.ki, s.opc, s.epdg) = ("001010000000001".into(), "00".repeat(16), "11".repeat(16), "epdg.example".into());
        assert!(s.problem().is_none());
        assert_eq!(s.epdg_host(), "epdg.example");
        // without one, the home network's by name: the MNC in three digits
        let mut home = s.clone();
        home.epdg = " ".into();
        assert!(home.problem().is_none());
        assert_eq!(home.epdg_host(), "epdg.epc.mnc001.mcc001.pub.3gppnetwork.org");
        (home.imsi, home.mnc_len) = ("310260123456789".into(), 3);
        assert_eq!(home.epdg_host(), "epdg.epc.mnc260.mcc310.pub.3gppnetwork.org");
        let mut sqn = [0; 32];
        sqn[1] = 33;
        s.set_sqn(&sqn);
        s.save(&path).unwrap();
        let back = Settings::load(&path).unwrap().unwrap();
        assert!(back == s);
        assert_eq!(back.config().unwrap().sqn, sqn);
        assert!(!format!("{back:?}").contains(&"11".repeat(16)), "keys never in Debug");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(dir).unwrap();
        s.ki = "zz".into();
        assert!(s.problem().is_some() && s.config().is_none());
    }
}
