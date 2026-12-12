//! Subscribers and their SQN counters, in easyims.db (SQLite) in the data folder.

use crate::base::crypto::random;
use crate::sim::milenage::{check_auts, vector, Vector};
use crate::base::util::{hex, unhex};
use serde::{Deserialize, Serialize};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::time::SystemTime;

/// Where subscribers come from: our own files, or Open5GS.
pub trait AuthSource {
    /// A fresh challenge for this SIM, or None if it's unknown.
    fn vector(&mut self, imsi: &str) -> Option<Vector>;
    /// The SIM says our SQN is out of step. Returns false if the AUTS is not from that SIM.
    fn resync(&mut self, imsi: &str, rand: &[u8; 16], auts: &[u8; 14]) -> bool;
    fn number(&mut self, imsi: &str) -> Option<String>;
    fn imsi(&mut self, number: &str) -> Option<String>;
    /// A stable small number (1-65534) for each SIM, which picks its /64.
    fn index(&mut self, imsi: &str) -> Option<u16>;
    /// Every SIM and every removal, to share with other servers. Empty if SIMs live elsewhere.
    fn export(&mut self) -> Vec<Record> {
        vec![]
    }
    /// Takes in what another server knows. Returns whether anything changed here.
    fn merge(&mut self, _records: &[Record]) -> bool {
        false
    }
    /// The SQN index (IND, 0-31) this server uses, so that servers sharing SIMs never reuse a
    /// sequence number.
    fn set_sqn_index(&mut self, _ind: u8) {}
    /// Whether this SIM may use this service. Unknown SIMs are refused elsewhere.
    fn allowed(&mut self, _imsi: &str, _s: Service) -> bool {
        true
    }
}

/// What a SIM may do.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Service {
    /// Wi-Fi Calling: a tunnel to our ePDG, or to strongSwan over RADIUS.
    VoWifi,
    /// IMS over LTE, in Open5GS mode.
    VoLte,
    /// Logging in to Wi-Fi with the SIM (EAP over RADIUS from an access point).
    Wifi,
}

fn yes() -> bool {
    true
}

/// A SIM's switches. All on unless turned off.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Services {
    #[serde(default = "yes")]
    pub vowifi: bool,
    #[serde(default = "yes")]
    pub volte: bool,
    #[serde(default = "yes")]
    pub wifi: bool,
}

impl Default for Services {
    fn default() -> Self {
        Services { vowifi: true, volte: true, wifi: true }
    }
}

impl Services {
    pub fn allows(&self, s: Service) -> bool {
        match s {
            Service::VoWifi => self.vowifi,
            Service::VoLte => self.volte,
            Service::Wifi => self.wifi,
        }
    }

    /// Changes from words such as `volte=off` or `wifi=on`.
    pub fn set(&mut self, change: &str) -> Result<(), String> {
        let (k, v) = change.split_once('=').ok_or(format!("{change}: say name=on or name=off"))?;
        let on = match v.to_ascii_lowercase().as_str() {
            "on" | "yes" | "true" | "1" => true,
            "off" | "no" | "false" | "0" => false,
            _ => return Err(format!("{change}: on or off")),
        };
        match k.to_ascii_lowercase().as_str() {
            "vowifi" => self.vowifi = on,
            "volte" => self.volte = on,
            "wifi" => self.wifi = on,
            _ => return Err(format!("{k}: the services are vowifi, volte and wifi")),
        }
        Ok(())
    }

    pub fn describe(&self) -> String {
        let w = |b: bool| if b { "on" } else { "off" };
        format!("vowifi {}, volte {}, wifi {}", w(self.vowifi), w(self.volte), w(self.wifi))
    }
}

/// A SIM as servers share it: newest wins, and removals are remembered.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Record {
    pub imsi: String,
    pub number: String,
    pub iccid: String,
    pub ki: String,
    pub opc: String,
    /// Unix time in milliseconds of the last change.
    pub updated: u64,
    pub removed: bool,
    #[serde(default)]
    pub services: Services,
}

fn unix_ms() -> u64 {
    SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Sim {
    pub number: String,
    pub imsi: String,
    pub iccid: String,
    pub ki: String,
    pub opc: String,
    pub index: u16,
    /// Unix time in milliseconds of the last change: the newest wins among servers.
    #[serde(default)]
    pub updated: u64,
    #[serde(default)]
    pub services: Services,
}

/// The SIMs, as last read from the database: `easyims sim` changes them while the server runs.
pub struct Store {
    db: Connection,
    sims: Vec<Sim>,
    /// The version of the SIM tables that `sims` and `removed` are.
    seen: Option<i64>,
    /// Removed SIMs, by IMSI, and when: so a server that was away doesn't bring them back.
    removed: BTreeMap<String, u64>,
    ind: u64,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS sims (
    imsi TEXT PRIMARY KEY,
    number TEXT NOT NULL,
    iccid TEXT NOT NULL,
    -- empty when the keys are in Open5GS, or the SIM was removed
    ki TEXT NOT NULL,
    opc TEXT NOT NULL,
    -- picks the SIM's /64
    idx INTEGER NOT NULL,
    -- Unix milliseconds of the last change, or of the removal
    updated INTEGER NOT NULL,
    vowifi INTEGER NOT NULL,
    volte INTEGER NOT NULL,
    wifi INTEGER NOT NULL,
    -- 1: removed, and kept so that a server that was away doesn't bring it back
    removed INTEGER NOT NULL DEFAULT 0,
    -- the next SQN, without IND: this server's own, never shared with others
    sqn INTEGER
);
-- a number belongs to one SIM; a removed SIM's can be given again
CREATE UNIQUE INDEX IF NOT EXISTS sims_number ON sims (number) WHERE removed = 0;
-- counts changes to sims (not SQN), for other processes to notice them
CREATE TABLE IF NOT EXISTS version (name TEXT PRIMARY KEY, n INTEGER NOT NULL);
";

/// Before removed and sqn were columns, they were tables.
const FROM_TABLES: &str = "
CREATE TABLE sims_new (
    imsi TEXT PRIMARY KEY, number TEXT NOT NULL, iccid TEXT NOT NULL, ki TEXT NOT NULL, opc TEXT NOT NULL,
    idx INTEGER NOT NULL, updated INTEGER NOT NULL, vowifi INTEGER NOT NULL, volte INTEGER NOT NULL,
    wifi INTEGER NOT NULL, removed INTEGER NOT NULL DEFAULT 0, sqn INTEGER
);
INSERT INTO sims_new SELECT s.imsi, s.number, s.iccid, s.ki, s.opc, s.idx, s.updated, s.vowifi, s.volte, s.wifi, 0, q.next
    FROM sims s LEFT JOIN sqn q ON q.imsi = s.imsi;
INSERT OR IGNORE INTO sims_new SELECT r.imsi, '', '', '', '', 0, r.time, 1, 1, 1, 1, q.next
    FROM removed r LEFT JOIN sqn q ON q.imsi = r.imsi;
DROP TABLE sims;
DROP TABLE removed;
DROP TABLE sqn;
ALTER TABLE sims_new RENAME TO sims;
";

const SQN_STEP: u64 = 32; // 5 bits of IND
const SQN_MASK: u64 = (1 << 48) - 1;

/// Replaces a file in one step, readable only by us. On Windows, the files of a user's
/// profile are private to them already.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

pub fn private_dir(path: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(path)
}

fn read_json<T: serde::de::DeserializeOwned + Default>(path: &Path) -> Result<T, String> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn digits(n: usize) -> String {
    let mut s = String::new();
    while s.len() < n {
        let b = random::<1>()[0];
        if b < 250 {
            s.push((b'0' + b % 10) as char);
        }
    }
    s
}

/// An ICCID as eSIMs have it: 89, 17 or 18 digits, then a Luhn check digit.
pub fn check_iccid(iccid: &str) -> Result<(), String> {
    let ok = matches!(iccid.len(), 19 | 20) && iccid.starts_with("89") && iccid.bytes().all(|b| b.is_ascii_digit());
    if !ok || luhn(&iccid[..iccid.len() - 1]) != iccid.chars().last().unwrap() {
        return Err("the ICCID must be 89, then 17 or 18 digits, then a Luhn check digit".into());
    }
    Ok(())
}

pub fn luhn(s: &str) -> char {
    let sum: u32 = s.bytes().rev().enumerate().map(|(i, b)| {
        let d = (b - b'0') as u32 * if i % 2 == 0 { 2 } else { 1 };
        if d > 9 { d - 9 } else { d }
    }).sum();
    char::from(b'0' + ((10 - sum % 10) % 10) as u8)
}

impl Store {
    /// Takes in one record from another server. Returns whether it changed anything.
    fn take(&mut self, r: &Record) -> bool {
        let ok = r.imsi.len() <= 15 && r.imsi.bytes().all(|b| b.is_ascii_digit()) && !r.imsi.is_empty();
        let keys = [&r.ki, &r.opc].iter().all(|k| k.is_empty() || unhex(k).is_some_and(|k| k.len() == 16));
        let number = r.removed || ((3..=15).contains(&r.number.len()) && r.number.bytes().all(|b| b.is_ascii_digit()));
        if !ok || !keys || !number {
            return false;
        }
        let ours = self.sims.iter().find(|s| s.imsi == r.imsi).map(|s| s.updated).or(self.removed.get(&r.imsi).copied());
        if ours.is_some_and(|t| t >= r.updated) {
            return false;
        }
        self.sims.retain(|s| s.imsi != r.imsi);
        if r.removed {
            self.removed.insert(r.imsi.clone(), r.updated);
            return true;
        }
        self.removed.remove(&r.imsi);
        // a number belongs to one SIM: the newer claim wins
        self.sims.retain(|s| s.number != r.number || s.updated > r.updated);
        if self.sims.iter().any(|s| s.number == r.number) {
            return true;
        }
        let Some(index) = self.free_index() else { return true };
        self.sims.push(Sim { number: r.number.clone(), imsi: r.imsi.clone(), iccid: r.iccid.clone(), ki: r.ki.clone(), opc: r.opc.clone(), index, updated: r.updated, services: r.services });
        true
    }

    pub fn open(dir: &Path) -> Result<Store, String> {
        let path = dir.join("easyims.db");
        let e = |e: rusqlite::Error| format!("{}: {e}", path.display());
        let db = crate::db::connect(dir)?;
        // on disk before a challenge uses it: otherwise each SIM would need a resync after a power cut
        db.pragma_update(None, "synchronous", "FULL").map_err(e)?;
        let old: bool = db.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'removed'", [], |r| r.get::<_, i64>(0)).map_err(e)? > 0;
        if old {
            db.execute_batch(&format!("BEGIN IMMEDIATE; {FROM_TABLES} COMMIT;")).map_err(e)?;
        }
        db.execute_batch(SCHEMA).map_err(e)?;
        let mut s = Store { db, sims: vec![], seen: None, removed: BTreeMap::new(), ind: 0 };
        s.import_files(dir)?;
        s.reload()?;
        Ok(s)
    }

    /// Moves in the files of an older easyims: subscribers.json, removed.json and sqn.json.
    fn import_files(&mut self, dir: &Path) -> Result<(), String> {
        let files = ["subscribers.json", "removed.json", "sqn.json"].map(|f| dir.join(f));
        if !files.iter().any(|f| f.exists()) {
            return Ok(());
        }
        let sims: Vec<Sim> = read_json(&files[0])?;
        let removed: BTreeMap<String, u64> = read_json(&files[1])?;
        let sqn: BTreeMap<String, u64> = read_json(&files[2])?;
        self.change(|s| {
            for sim in sims {
                if !s.sims.iter().any(|x| x.imsi == sim.imsi || x.number == sim.number) {
                    s.sims.push(sim);
                }
            }
            for (imsi, t) in removed {
                if !s.sims.iter().any(|x| x.imsi == imsi) {
                    s.removed.entry(imsi).or_insert(t);
                }
            }
            Ok(())
        })?;
        for (imsi, next) in sqn {
            // never backwards
            self.db.execute("UPDATE sims SET sqn = max(coalesce(sqn, 0), ?2) WHERE imsi = ?1", params![imsi, next as i64]).map_err(|e| e.to_string())?;
        }
        for f in files {
            let _ = std::fs::remove_file(f);
        }
        crate::log!("moved the SIMs into {}", dir.join("easyims.db").display());
        Ok(())
    }

    fn version(&self) -> Result<i64, String> {
        self.db.query_row("SELECT n FROM version WHERE name = 'sims'", [], |r| r.get(0)).optional()
            .map(|n| n.unwrap_or(0)).map_err(|e| e.to_string())
    }

    /// Picks up `easyims sim add` while the server runs.
    fn reload(&mut self) -> Result<(), String> {
        let v = self.version()?;
        if self.seen == Some(v) {
            return Ok(());
        }
        let e = |e: rusqlite::Error| e.to_string();
        let mut q = self.db.prepare("SELECT number, imsi, iccid, ki, opc, idx, updated, vowifi, volte, wifi FROM sims WHERE removed = 0 ORDER BY rowid").map_err(e)?;
        let sims = q.query_map([], |r| Ok(Sim {
            number: r.get(0)?, imsi: r.get(1)?, iccid: r.get(2)?, ki: r.get(3)?, opc: r.get(4)?, index: r.get(5)?,
            updated: r.get::<_, i64>(6)? as u64,
            services: Services { vowifi: r.get(7)?, volte: r.get(8)?, wifi: r.get(9)? },
        })).map_err(e)?.collect::<Result<Vec<_>, _>>().map_err(e)?;
        let mut q = self.db.prepare("SELECT imsi, updated FROM sims WHERE removed = 1").map_err(e)?;
        let removed = q.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64))).map_err(e)?.collect::<Result<_, _>>().map_err(e)?;
        (self.sims, self.removed, self.seen) = (sims, removed, Some(v));
        Ok(())
    }

    pub fn sims(&mut self) -> &[Sim] {
        if let Err(e) = self.reload() {
            crate::log!("{e}");
        }
        &self.sims
    }

    fn find(&mut self, imsi: &str) -> Option<Sim> {
        self.sims().iter().find(|s| s.imsi == imsi).cloned()
    }

    /// Changes the SIMs in one transaction: read afresh, changed by `f`, written back. Another
    /// process changing them at the same time waits.
    fn change<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, String>) -> Result<T, String> {
        self.db.execute_batch("BEGIN IMMEDIATE").map_err(|e| e.to_string())?;
        let r = (|| {
            self.seen = None;
            self.reload()?;
            let out = f(self)?;
            self.write()?;
            Ok(out)
        })();
        let end = if r.is_ok() { "COMMIT" } else { "ROLLBACK" };
        if let Err(e) = self.db.execute_batch(end) {
            self.seen = None;
            return Err(e.to_string());
        }
        if r.is_err() {
            self.seen = None; // what's in memory may be half changed
        }
        r
    }

    fn write(&mut self) -> Result<(), String> {
        let e = |e: rusqlite::Error| e.to_string();
        // rows are updated in place, never deleted and added again: that would lose their SQN.
        // Marked 2 meanwhile, outside the number index, so numbers can move between SIMs.
        self.db.execute("UPDATE sims SET removed = 2", []).map_err(e)?;
        for s in &self.sims {
            self.db.execute("INSERT INTO sims (imsi, number, iccid, ki, opc, idx, updated, vowifi, volte, wifi, removed)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)
                ON CONFLICT (imsi) DO UPDATE SET number = ?2, iccid = ?3, ki = ?4, opc = ?5, idx = ?6, updated = ?7,
                    vowifi = ?8, volte = ?9, wifi = ?10, removed = 0", params![
                s.imsi, s.number, s.iccid, s.ki, s.opc, s.index, s.updated as i64, s.services.vowifi, s.services.volte, s.services.wifi,
            ]).map_err(e)?;
        }
        for (imsi, t) in &self.removed {
            // the keys go; the SQN stays, for if it comes back
            self.db.execute("INSERT INTO sims (imsi, number, iccid, ki, opc, idx, updated, vowifi, volte, wifi, removed)
                VALUES (?1, '', '', '', '', 0, ?2, 1, 1, 1, 1)
                ON CONFLICT (imsi) DO UPDATE SET number = '', iccid = '', ki = '', opc = '', idx = 0, updated = ?2, removed = 1",
                params![imsi, *t as i64]).map_err(e)?;
        }
        // a SIM that lost its number to a newer one elsewhere, with no removal
        self.db.execute("DELETE FROM sims WHERE removed = 2", []).map_err(e)?;
        self.db.execute("INSERT INTO version VALUES ('sims', 1) ON CONFLICT (name) DO UPDATE SET n = n + 1", []).map_err(e)?;
        self.seen = Some(self.version()?);
        Ok(())
    }

    /// The next SQN for this SIM, without our index.
    pub fn sqn(&self, imsi: &str) -> Option<u64> {
        self.db.query_row("SELECT sqn FROM sims WHERE imsi = ?1", [imsi], |r| r.get::<_, Option<i64>>(0)).optional().ok().flatten().flatten().map(|n| n as u64)
    }

    /// Creates a SIM with random keys.
    pub fn add(&mut self, plmn: (&str, &str), number: &str) -> Result<Sim, String> {
        self.change(|s| s.new_sim(plmn, number))
    }

    fn new_sim(&mut self, plmn: (&str, &str), number: &str) -> Result<Sim, String> {
        if !(3..=15).contains(&number.len()) || !number.bytes().all(|b| b.is_ascii_digit()) {
            return Err("the number must be 3 to 15 digits, for example 1001".into());
        }
        if is_emergency(number) {
            return Err(format!("{number} is an emergency number"));
        }
        if self.sims.iter().any(|s| s.number == number) {
            return Err(format!("{number} already exists"));
        }
        let (imsi, iccid, ki, opc) = self.fresh(plmn);
        let sim = Sim {
            number: number.into(),
            imsi,
            iccid,
            ki,
            opc,
            index: self.free_index().ok_or("too many SIMs")?,
            updated: unix_ms(),
            services: Services::default(),
        };
        self.sims.push(sim.clone());
        Ok(sim)
    }

    /// A new IMSI, ICCID, Ki and OPc, all random. The IMSI is one no SIM here has.
    fn fresh(&self, plmn: (&str, &str)) -> (String, String, String, String) {
        let (mcc, mnc) = plmn;
        let imsi = loop {
            let imsi = format!("{mcc}{mnc}{}", digits(15 - mcc.len() - mnc.len()));
            if !self.sims.iter().any(|s| s.imsi == imsi) && !self.removed.contains_key(&imsi) {
                break imsi;
            }
        };
        let body = format!("89{mcc}{mnc}");
        // 20 digits with the check digit, as most eSIMs have: some tools check 19 wrongly
        let body = format!("{body}{}", digits(19 - body.len()));
        (imsi, format!("{body}{}", luhn(&body)), hex(&random::<16>()), hex(&random::<16>()))
    }

    /// Adds a SIM that already exists elsewhere.
    /// Adds an existing SIM: its IMSI, Ki and OPc, and its ICCID if known.
    pub fn import(&mut self, plmn: (&str, &str), number: &str, imsi: &str, ki: &str, opc: &str, iccid: Option<&str>) -> Result<(), String> {
        if [ki, opc].iter().any(|k| unhex(k).map(|k| k.len()) != Some(16)) {
            return Err("Ki and OPc must be 32 hex digits".into());
        }
        if let Some(c) = iccid {
            check_iccid(c)?;
        }
        self.change(|s| s.existing(plmn, number, imsi, &ki.to_lowercase(), &opc.to_lowercase(), iccid.unwrap_or("")))
    }

    fn existing(&mut self, plmn: (&str, &str), number: &str, imsi: &str, ki: &str, opc: &str, iccid: &str) -> Result<(), String> {
        if imsi.len() != 15 || !imsi.bytes().all(|b| b.is_ascii_digit()) {
            return Err("the IMSI must be 15 digits".into());
        }
        if self.sims.iter().any(|s| s.imsi == imsi) {
            return Err("that IMSI already exists".into());
        }
        self.new_sim(plmn, number)?;
        let s = self.sims.last_mut().unwrap();
        (s.imsi, s.ki, s.opc, s.iccid) = (imsi.into(), ki.into(), opc.into(), iccid.into());
        self.removed.remove(imsi);
        Ok(())
    }

    /// Puts a new SIM behind a number, with a random IMSI, ICCID, Ki and OPc, as `add` makes
    /// them. The number and its services stay; the old IMSI is removed.
    pub fn replace(&mut self, plmn: (&str, &str), number: &str) -> Result<Sim, String> {
        self.sims(); // fresh() looks at the current SIMs; edit() checks the IMSI again
        let (imsi, iccid, ki, opc) = self.fresh(plmn);
        self.edit(number, &imsi, Some(&iccid), &ki, &opc)
    }

    /// Changes a number's IMSI, ICCID, Ki and OPc; its number and services stay. A new IMSI
    /// counts as a new SIM: the old one is removed, and other servers learn that too. Without an
    /// ICCID the old one stays if the IMSI does, and is cleared if not. The SQN stays if the IMSI
    /// does.
    pub fn edit(&mut self, number: &str, imsi: &str, iccid: Option<&str>, ki: &str, opc: &str) -> Result<Sim, String> {
        if imsi.len() != 15 || !imsi.bytes().all(|b| b.is_ascii_digit()) {
            return Err("the IMSI must be 15 digits".into());
        }
        if [ki, opc].iter().any(|k| unhex(k).map(|k| k.len()) != Some(16)) {
            return Err("Ki and OPc must be 32 hex digits".into());
        }
        if let Some(c) = iccid {
            check_iccid(c)?;
        }
        self.change(|st| {
            if st.sims.iter().any(|s| s.imsi == imsi && s.number != number) {
                return Err("another number has that IMSI".into());
            }
            let s = st.sims.iter_mut().find(|s| s.number == number).ok_or(format!("no SIM has the number {number}"))?;
            let old = std::mem::replace(&mut s.imsi, imsi.into());
            let moved = old != imsi;
            if let Some(c) = iccid {
                s.iccid = c.into();
            } else if moved {
                s.iccid.clear();
            }
            (s.ki, s.opc, s.updated) = (ki.to_lowercase(), opc.to_lowercase(), unix_ms());
            let sim = s.clone();
            if moved {
                st.removed.insert(old, sim.updated);
                st.removed.remove(imsi);
            }
            Ok(sim)
        })
    }

    /// Below 8192: the bits above pick the /64 of other APNs (see Config::addr_for).
    fn free_index(&self) -> Option<u16> {
        (1..1 << 13).find(|i| self.sims.iter().all(|s| s.index != *i))
    }

    fn record(s: &Sim) -> Record {
        Record { imsi: s.imsi.clone(), number: s.number.clone(), iccid: s.iccid.clone(), ki: s.ki.clone(), opc: s.opc.clone(), updated: s.updated, removed: false, services: s.services }
    }

    /// Gives a number to a SIM whose keys are in Open5GS.
    pub fn link(&mut self, plmn: (&str, &str), number: &str, imsi: &str) -> Result<(), String> {
        self.change(|s| s.existing(plmn, number, imsi, "", "", ""))
    }

    /// Turns a SIM's services on or off, with changes such as `volte=off`.
    pub fn set_services(&mut self, number: &str, changes: &[&str]) -> Result<Services, String> {
        self.change(|st| {
            let s = st.sims.iter_mut().find(|s| s.number == number).ok_or(format!("no SIM has the number {number}"))?;
            let mut new = s.services;
            for c in changes {
                new.set(c)?;
            }
            s.services = new;
            s.updated = unix_ms();
            Ok(new)
        })
    }

    pub fn remove(&mut self, number: &str) -> Result<(), String> {
        self.change(|st| {
            let i = st.sims.iter().position(|s| s.number == number).ok_or(format!("no SIM has the number {number}"))?;
            let s = st.sims.remove(i);
            st.removed.insert(s.imsi, unix_ms());
            Ok(())
        })
    }

    fn save_sqn(&self, imsi: &str, next: u64) -> bool {
        // not a change to the SIMs: the version stays, and nobody reloads
        match self.db.execute("UPDATE sims SET sqn = ?2 WHERE imsi = ?1", params![imsi, next as i64]) {
            Ok(1) => true,
            Ok(_) => false, // removed meanwhile
            Err(e) => {
                crate::log!("can't save SQN, refusing to authenticate: {e}");
                false
            }
        }
    }
}

/// Numbers phones treat as emergency calls somewhere. Never routed.
pub fn is_emergency(number: &str) -> bool {
    matches!(number, "000" | "08" | "110" | "112" | "118" | "119" | "120" | "122" | "911" | "933" | "988" | "995" | "997" | "998" | "999")
}

fn key(s: &str) -> Option<[u8; 16]> {
    unhex(s)?.try_into().ok()
}

impl AuthSource for Store {
    fn vector(&mut self, imsi: &str) -> Option<Vector> {
        let s = self.find(imsi)?;
        // SEQ above, our index (IND) in the low 5 bits
        let sqn = (self.sqn(imsi).unwrap_or(SQN_STEP) & !(SQN_STEP - 1)) | self.ind;
        // saved before use, so a crash can't make us reuse it
        if !self.save_sqn(imsi, (sqn + SQN_STEP) & SQN_MASK) {
            return None;
        }
        Some(vector(&key(&s.ki)?, &key(&s.opc)?, sqn))
    }
    fn resync(&mut self, imsi: &str, rand: &[u8; 16], auts: &[u8; 14]) -> bool {
        let Some(s) = self.find(imsi) else { return false };
        let (Some(k), Some(opc)) = (key(&s.ki), key(&s.opc)) else { return false };
        let Some(sqn) = check_auts(&k, &opc, rand, auts) else { return false };
        self.save_sqn(imsi, ((sqn & !(SQN_STEP - 1)) + SQN_STEP) & SQN_MASK)
    }
    fn number(&mut self, imsi: &str) -> Option<String> {
        Some(self.find(imsi)?.number)
    }
    fn imsi(&mut self, number: &str) -> Option<String> {
        self.sims().iter().find(|s| s.number == number).map(|s| s.imsi.clone())
    }
    fn index(&mut self, imsi: &str) -> Option<u16> {
        Some(self.find(imsi)?.index)
    }

    fn export(&mut self) -> Vec<Record> {
        let mut out: Vec<Record> = self.sims().iter().map(Self::record).collect();
        for (imsi, t) in &self.removed {
            out.push(Record { imsi: imsi.clone(), number: String::new(), iccid: String::new(), ki: String::new(), opc: String::new(), updated: *t, removed: true, services: Services::default() });
        }
        out
    }

    fn merge(&mut self, records: &[Record]) -> bool {
        let r = self.change(|st| {
            let mut changed = false;
            for r in records {
                changed |= st.take(r);
            }
            // nothing to write: leave the version as it is
            if changed { Ok(true) } else { Err(String::new()) }
        });
        match r {
            Ok(changed) => changed,
            Err(e) if e.is_empty() => false,
            Err(e) => {
                crate::log!("can't save SIMs from another server: {e}");
                false
            }
        }
    }

    fn set_sqn_index(&mut self, ind: u8) {
        self.ind = (ind & 31) as u64;
    }

    fn allowed(&mut self, imsi: &str, s: Service) -> bool {
        self.find(imsi).is_none_or(|sim| sim.services.allows(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn store() {
        let dir = std::env::temp_dir().join(format!("easyims-store-{}", hex(&random::<4>())));
        let mut s = Store::open(&dir).unwrap();
        let sim = s.add(("001", "01"), "1001").unwrap();
        assert!(sim.imsi.starts_with("00101") && sim.imsi.len() == 15 && sim.iccid.len() == 20);
        assert_eq!(luhn(&sim.iccid[..19]), sim.iccid.chars().last().unwrap());
        assert!(s.add(("001", "01"), "1001").is_err());
        assert!(s.add(("001", "01"), "112").is_err());
        s.vector(&sim.imsi).unwrap();
        assert!(s.vector("001019999999999").is_none());
        // a second process adds a SIM; SQN survives a restart
        let mut t = Store::open(&dir).unwrap();
        t.add(("001", "01"), "1002").unwrap();
        assert_eq!(t.sqn(&sim.imsi), Some(64));
        t.remove("1002").unwrap();
        for f in std::fs::read_dir(&dir).unwrap() {
            assert_eq!(f.unwrap().metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(luhn("7992739871"), '3');
    }

    /// A number gets another SIM: the old IMSI is gone, the number and its settings stay.
    #[test]
    fn replaces_and_edits() {
        let dir = std::env::temp_dir().join(format!("easyims-replace-{}", hex(&random::<4>())));
        let mut s = Store::open(&dir).unwrap();
        let old = s.add(("001", "01"), "1001").unwrap();
        let other = s.add(("001", "01"), "1002").unwrap();
        s.set_services("1001", &["volte=off"]).unwrap();
        let (ki, opc) = ("000102030405060708090A0B0C0D0E0F", "f0e0d0c0b0a090807060504030201000");
        assert!(s.edit("1001", &other.imsi, None, ki, opc).is_err());
        assert!(s.edit("1001", "001010000000001", Some("8900000000000000001"), ki, opc).is_err());
        assert!(s.edit("1003", "001010000000001", None, ki, opc).is_err());
        let iccid = "89001010000000000018";
        check_iccid(iccid).unwrap();
        let new = s.edit("1001", "001010000000001", Some(iccid), ki, opc).unwrap();
        assert_eq!((new.number.as_str(), new.iccid.as_str(), new.ki.as_str()), ("1001", iccid, "000102030405060708090a0b0c0d0e0f"));
        assert_eq!((new.index, new.services.volte), (old.index, false));
        assert!(s.vector(&old.imsi).is_none() && s.vector(&new.imsi).is_some());
        assert!(s.export().iter().any(|r| r.imsi == old.imsi && r.removed));
        // the same IMSI with new keys keeps its ICCID and SQN
        let sqn = s.sqn(&new.imsi);
        let again = s.edit("1001", &new.imsi, None, opc, ki).unwrap();
        assert_eq!((again.iccid.as_str(), again.ki.as_str()), (iccid, "f0e0d0c0b0a090807060504030201000"));
        assert_eq!(Store::open(&dir).unwrap().sqn(&new.imsi), sqn);
        // replace: all four new and random
        let r = s.replace(("001", "01"), "1001").unwrap();
        assert!(r.imsi != new.imsi && r.iccid != iccid && r.ki != again.ki && r.opc != again.opc);
        assert!(r.imsi.starts_with("00101") && r.iccid.len() == 20 && r.index == old.index && !r.services.volte);
        assert!(s.vector(&new.imsi).is_none() && s.vector(&r.imsi).is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// SQN is a column of sims, and no change to the SIMs loses it.
    #[test]
    fn sqn_stays() {
        let dir = std::env::temp_dir().join(format!("easyims-sqn-{}", hex(&random::<4>())));
        let mut s = Store::open(&dir).unwrap();
        let sim = s.add(("001", "01"), "1001").unwrap();
        s.vector(&sim.imsi).unwrap();
        s.vector(&sim.imsi).unwrap();
        assert_eq!(s.sqn(&sim.imsi), Some(96));
        s.set_services("1001", &["volte=off"]).unwrap();
        s.add(("001", "01"), "1002").unwrap();
        assert_eq!(s.sqn(&sim.imsi), Some(96));
        // removed: the keys go, the row and its SQN stay, and the number is free
        s.remove("1001").unwrap();
        let (ki, removed): (String, i64) = s.db.query_row("SELECT ki, removed FROM sims WHERE imsi = ?1", [&sim.imsi], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!((ki.as_str(), removed), ("", 1));
        assert!(s.vector(&sim.imsi).is_none());
        let other = s.add(("001", "01"), "1001").unwrap();
        assert_ne!(other.imsi, sim.imsi);
        s.remove("1001").unwrap();
        // the same SIM back: no resync needed
        assert!(s.import(("001", "01"), "1001", &sim.imsi, &sim.ki, &sim.opc, Some("8901")).is_err(), "a bad ICCID");
        s.import(("001", "01"), "1001", &sim.imsi, &sim.ki, &sim.opc, Some(&sim.iccid)).unwrap();
        assert_eq!(s.sqn(&sim.imsi), Some(96));
        assert_eq!(s.sims().iter().find(|x| x.imsi == sim.imsi).unwrap().iccid, sim.iccid);
        // what another server sends doesn't touch it
        let mut rec = Store::record(&s.sims().iter().find(|x| x.imsi == sim.imsi).unwrap().clone());
        rec.updated += 1000;
        rec.services.wifi = false;
        assert!(s.merge(&[rec]));
        assert_eq!(s.sqn(&sim.imsi), Some(96));
        // numbers can swap between SIMs in one change
        let (a, b) = (s.imsi("1001").unwrap(), s.imsi("1002").unwrap());
        s.change(|st| {
            for x in st.sims.iter_mut() {
                x.number = if x.imsi == a { "1002".into() } else { "1001".into() };
            }
            Ok(())
        }).unwrap();
        assert_eq!((s.imsi("1001"), s.imsi("1002")), (Some(b), Some(a)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Before removed and sqn were columns, they were tables.
    #[test]
    fn from_tables() {
        let dir = std::env::temp_dir().join(format!("easyims-tables-{}", hex(&random::<4>())));
        let db = crate::db::connect(&dir).unwrap();
        db.execute_batch("
            CREATE TABLE sims (imsi TEXT PRIMARY KEY, number TEXT NOT NULL UNIQUE, iccid TEXT NOT NULL, ki TEXT NOT NULL,
                opc TEXT NOT NULL, idx INTEGER NOT NULL, updated INTEGER NOT NULL, vowifi INTEGER NOT NULL,
                volte INTEGER NOT NULL, wifi INTEGER NOT NULL);
            CREATE TABLE removed (imsi TEXT PRIMARY KEY, time INTEGER NOT NULL);
            CREATE TABLE sqn (imsi TEXT PRIMARY KEY, next INTEGER NOT NULL);
            CREATE TABLE version (name TEXT PRIMARY KEY, n INTEGER NOT NULL);
            INSERT INTO sims VALUES ('001010000000001', '1001', '', '000102030405060708090a0b0c0d0e0f',
                '000102030405060708090a0b0c0d0e0f', 3, 5, 1, 0, 1);
            INSERT INTO removed VALUES ('001010000000002', 9);
            INSERT INTO sqn VALUES ('001010000000001', 640), ('001010000000002', 64);
        ").unwrap();
        drop(db);
        let mut s = Store::open(&dir).unwrap();
        assert_eq!((s.number("001010000000001").as_deref(), s.index("001010000000001")), (Some("1001"), Some(3)));
        assert!(!s.allowed("001010000000001", Service::VoLte));
        assert_eq!((s.sqn("001010000000001"), s.sqn("001010000000002")), (Some(640), Some(64)));
        assert!(s.export().iter().any(|r| r.removed && r.imsi == "001010000000002" && r.updated == 9));
        let tables: i64 = s.db.query_row("SELECT count(*) FROM sqlite_master WHERE name IN ('removed', 'sqn')", [], |r| r.get(0)).unwrap();
        assert_eq!(tables, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// An older easyims kept the SIMs in files: they move into the database, and the files go.
    #[test]
    fn moves_files_in() {
        let dir = std::env::temp_dir().join(format!("easyims-files-{}", hex(&random::<4>())));
        private_dir(&dir).unwrap();
        let sim = r#"[{"number": "1001", "imsi": "001010000000001", "iccid": "", "ki": "000102030405060708090a0b0c0d0e0f",
            "opc": "000102030405060708090a0b0c0d0e0f", "index": 7, "updated": 5}]"#;
        write_private(&dir.join("subscribers.json"), sim.as_bytes()).unwrap();
        write_private(&dir.join("removed.json"), br#"{"001010000000002": 9}"#).unwrap();
        write_private(&dir.join("sqn.json"), br#"{"001010000000001": 4096}"#).unwrap();
        let mut s = Store::open(&dir).unwrap();
        assert_eq!(s.number("001010000000001").as_deref(), Some("1001"));
        assert_eq!((s.index("001010000000001"), s.sqn("001010000000001")), (Some(7), Some(4096)));
        // switches missing from old files are on
        assert!(s.allowed("001010000000001", Service::VoLte));
        assert!(s.export().iter().any(|r| r.removed && r.imsi == "001010000000002"));
        for f in ["subscribers.json", "removed.json", "sqn.json"] {
            assert!(!dir.join(f).exists(), "{f}");
        }
        // and the next challenge carries on from the old SQN
        s.vector("001010000000001").unwrap();
        assert_eq!(Store::open(&dir).unwrap().sqn("001010000000001"), Some(4096 + 32));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn servers_share_sims() {
        let dirs: Vec<std::path::PathBuf> = (0..2).map(|_| std::env::temp_dir().join(format!("easyims-merge-{}", hex(&random::<4>())))).collect();
        let (mut a, mut b) = (Store::open(&dirs[0]).unwrap(), Store::open(&dirs[1]).unwrap());
        let one = a.add(("001", "01"), "1001").unwrap();
        b.add(("001", "01"), "2001").unwrap();
        assert!(b.merge(&a.export()) && a.merge(&b.export()));
        assert_eq!(b.imsi("1001"), Some(one.imsi.clone()));
        assert!(a.imsi("2001").is_some());
        assert!(!b.merge(&a.export()), "nothing new");
        // switches travel with the SIM
        std::thread::sleep(std::time::Duration::from_millis(2));
        a.set_services("1001", &["volte=off"]).unwrap();
        assert!(b.merge(&a.export()));
        assert!(!b.allowed(&one.imsi, Service::VoLte) && b.allowed(&one.imsi, Service::Wifi));
        // removed on one, while the other still has it: it stays removed on both
        let old = b.export();
        std::thread::sleep(std::time::Duration::from_millis(2));
        a.remove("1001").unwrap();
        assert!(!a.merge(&old));
        assert!(a.imsi("1001").is_none());
        assert!(b.merge(&a.export()));
        assert!(b.imsi("1001").is_none());
        // and survives a restart
        assert!(Store::open(&dirs[1]).unwrap().imsi("1001").is_none());
        // garbage is ignored
        let bad = Record { imsi: "x".into(), number: "1".into(), iccid: String::new(), ki: "zz".into(), opc: String::new(), updated: u64::MAX, removed: false, services: Services::default() };
        assert!(!a.merge(&[bad]));
        // servers count SQN on their own index
        a.set_sqn_index(3);
        let imsi = a.imsi("2001").unwrap();
        for _ in 0..3 {
            a.vector(&imsi).unwrap();
        }
        assert_eq!(a.sqn(&imsi).unwrap() & 31, 3);
        for d in dirs {
            std::fs::remove_dir_all(d).unwrap();
        }
    }
}
