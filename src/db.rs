//! easyims.db, in the data folder: texts waiting for their phones, and a log of what each
//! subscriber did (tunnels, registrations, calls, texts; never what a text says). The SIMs
//! are in it too, in tables of their own (see sim::store).
//!
//! SQLite, so it can be read while the server runs (`easyims log`, or the sqlite3 tool). The
//! file holds people's messages and the SIMs' keys: it's created mode 0600, and SQLite gives its journal files the
//! same mode.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

/// A text in the SMS centre.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Sms {
    pub id: u64,
    pub from: String,
    pub to: String,
    /// TP-DELIVER or TP-STATUS-REPORT, hex.
    pub tpdu: String,
    /// Unix time.
    pub created: u64,
    pub tries: u32,
    /// How often the phone took it without acknowledging it.
    #[serde(default)]
    pub unconfirmed: u32,
    /// Unix time after which the sender doesn't want it delivered.
    #[serde(default)]
    pub expires: Option<u64>,
    /// The sender's reference, if it wants to know about delivery.
    pub report: Option<u8>,
}

/// One line of a subscriber's log.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Entry {
    /// Unix milliseconds.
    pub time: u64,
    pub imsi: String,
    pub number: String,
    pub event: String,
    /// The other phone's number, if any.
    pub peer: String,
    pub detail: String,
}

/// A handle on the database. Cheap to clone; the server uses it from one thread.
#[derive(Clone)]
pub struct Db(Rc<Connection>);

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS sms (
    id INTEGER PRIMARY KEY,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    tpdu TEXT NOT NULL,
    created INTEGER NOT NULL,
    tries INTEGER NOT NULL,
    unconfirmed INTEGER NOT NULL,
    expires INTEGER,
    report INTEGER
);
CREATE TABLE IF NOT EXISTS log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    time INTEGER NOT NULL,
    imsi TEXT NOT NULL,
    number TEXT NOT NULL,
    event TEXT NOT NULL,
    peer TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS log_number ON log (number, time);
CREATE INDEX IF NOT EXISTS log_imsi ON log (imsi, time);
";

/// Opens (or creates) easyims.db in `dir`, readable only by us, for the SMS centre and the
/// log (Db) or the SIMs (Store).
pub fn connect(dir: &Path) -> Result<Connection, String> {
    crate::sim::store::private_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join("easyims.db");
    let e = |e: rusqlite::Error| format!("{}: {e}", path.display());
    // private from the start: SQLite would create it with the umask. Never replaced, as
    // another process may have just created and opened it.
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    match o.open(&path) {
        Ok(_) => {}
        Err(x) if x.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(x) => return Err(format!("{}: {x}", path.display())),
    }
    let c = Connection::open(&path).map_err(e)?;
    // other processes (easyims sim, easyims log) use it while the server runs
    c.busy_timeout(std::time::Duration::from_secs(5)).map_err(e)?;
    c.pragma_update(None, "journal_mode", "WAL").map_err(e)?;
    Ok(c)
}

/// The log keeps this many days.
const KEEP_DAYS: u64 = 90;

impl Db {
    /// Opens (or creates) easyims.db in `dir`. Texts left as files by an older easyims are
    /// moved in.
    pub fn open(dir: &Path) -> Result<Db, String> {
        let c = connect(dir)?;
        let e = |e: rusqlite::Error| format!("{}: {e}", dir.join("easyims.db").display());
        c.pragma_update(None, "synchronous", "NORMAL").map_err(e)?;
        c.execute_batch(SCHEMA).map_err(e)?;
        let db = Db(Rc::new(c));
        db.import_files(&dir.join("sms"));
        let cutoff = now_ms().saturating_sub(KEEP_DAYS * 86_400_000);
        let _ = db.0.execute("DELETE FROM log WHERE time < ?1", params![cutoff as i64]);
        Ok(db)
    }

    /// A database that's lost when the program ends, for tests.
    pub fn memory() -> Db {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        Db(Rc::new(c))
    }

    /// Opens it to read, while a server may be running.
    pub fn read(dir: &Path) -> Result<Db, String> {
        let path = dir.join("easyims.db");
        if !path.exists() {
            return Err(format!("{} doesn't exist yet: start the server once", path.display()));
        }
        let c = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| format!("{}: {e}", path.display()))?;
        c.busy_timeout(std::time::Duration::from_secs(2)).map_err(|e| e.to_string())?;
        Ok(Db(Rc::new(c)))
    }

    fn import_files(&self, dir: &Path) {
        let Ok(files) = std::fs::read_dir(dir) else { return };
        for f in files.flatten() {
            let p = f.path();
            if p.extension().is_none_or(|x| x != "json") {
                continue;
            }
            if let Some(m) = std::fs::read(&p).ok().and_then(|b| serde_json::from_slice::<Sms>(&b).ok()) {
                if self.save_sms(&m) {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
        let _ = std::fs::remove_dir(dir); // only if it's empty now
    }

    // ---- texts

    pub fn load_sms(&self) -> Vec<Sms> {
        let r = (|| {
            let mut s = self.0.prepare("SELECT id, sender, recipient, tpdu, created, tries, unconfirmed, expires, report FROM sms ORDER BY id")?;
            let rows = s.query_map([], |r| {
                Ok(Sms {
                    id: r.get::<_, i64>(0)? as u64, from: r.get(1)?, to: r.get(2)?, tpdu: r.get(3)?, created: r.get::<_, i64>(4)? as u64,
                    tries: r.get(5)?, unconfirmed: r.get(6)?, expires: r.get::<_, Option<i64>>(7)?.map(|x| x as u64), report: r.get(8)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()
        })();
        r.unwrap_or_else(|e| {
            crate::log!("db: can't read the texts: {e}");
            vec![]
        })
    }

    /// Stores a text, or its new state. False if it couldn't.
    pub fn save_sms(&self, m: &Sms) -> bool {
        let r = self.0.execute(
            "INSERT OR REPLACE INTO sms (id, sender, recipient, tpdu, created, tries, unconfirmed, expires, report) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![m.id as i64, m.from, m.to, m.tpdu, m.created as i64, m.tries, m.unconfirmed, m.expires.map(|x| x as i64), m.report],
        );
        if let Err(e) = &r {
            crate::log!("db: can't save a text: {e}");
        }
        r.is_ok()
    }

    pub fn delete_sms(&self, id: u64) {
        if let Err(e) = self.0.execute("DELETE FROM sms WHERE id = ?1", params![id as i64]) {
            crate::log!("db: can't delete a text: {e}");
        }
    }

    pub fn sms_count(&self) -> usize {
        self.0.query_row("SELECT COUNT(*) FROM sms", [], |r| r.get::<_, i64>(0)).optional().ok().flatten().unwrap_or(0) as usize
    }

    // ---- the log

    /// Notes something a subscriber did. `peer` is the other phone's number, or "".
    pub fn log(&self, imsi: &str, number: &str, event: &str, peer: &str, detail: &str) {
        let r = self.0.execute(
            "INSERT INTO log (time, imsi, number, event, peer, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![now_ms() as i64, imsi, number, event, peer, detail],
        );
        if let Err(e) = r {
            crate::log!("db: can't log: {e}");
        }
    }

    /// The newest entries, oldest first: of one number or IMSI, or of everyone.
    pub fn entries(&self, who: Option<&str>, limit: usize) -> Result<Vec<Entry>, String> {
        let mut s = self.0.prepare(
            "SELECT time, imsi, number, event, peer, detail FROM log WHERE ?1 IS NULL OR number = ?1 OR imsi = ?1 OR peer = ?1 ORDER BY id DESC LIMIT ?2",
        ).map_err(|e| e.to_string())?;
        let rows = s.query_map(params![who, limit as i64], |r| {
            Ok(Entry { time: r.get::<_, i64>(0)? as u64, imsi: r.get(1)?, number: r.get(2)?, event: r.get(3)?, peer: r.get(4)?, detail: r.get(5)? })
        }).map_err(|e| e.to_string())?;
        let mut v = rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?;
        v.reverse();
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_and_log() {
        let dir = std::env::temp_dir().join(format!("easyims-db-{}", crate::base::util::hex(&crate::base::crypto::random::<6>())));
        // a text left as a file by an older easyims
        std::fs::create_dir_all(dir.join("sms")).unwrap();
        let old = Sms { id: 7, from: "1001".into(), to: "1002".into(), tpdu: "00".into(), created: 1, tries: 0, unconfirmed: 0, expires: None, report: Some(3) };
        std::fs::write(dir.join("sms/7.json"), serde_json::to_vec(&old).unwrap()).unwrap();
        let db = Db::open(&dir).unwrap();
        assert_eq!(db.load_sms(), [old.clone()]);
        assert!(!dir.join("sms").exists(), "moved in");
        let newer = Sms { id: 8, tries: 2, ..old.clone() };
        assert!(db.save_sms(&newer) && db.save_sms(&Sms { tries: 3, ..newer.clone() }));
        db.delete_sms(7);
        assert_eq!(db.load_sms().iter().map(|m| (m.id, m.tries)).collect::<Vec<_>>(), [(8, 3)]);
        db.log("001010000000001", "1001", "registered", "", "");
        db.log("001010000000002", "1002", "call", "1001", "answered");
        assert_eq!(db.entries(Some("1001"), 10).unwrap().len(), 2, "as the subscriber and as the peer");
        assert_eq!(db.entries(Some("001010000000002"), 10).unwrap()[0].event, "call");
        assert_eq!(db.entries(None, 1).unwrap()[0].number, "1002", "the newest");
        // readable from another process while open
        assert_eq!(Db::read(&dir).unwrap().entries(None, 10).unwrap().len(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.join("easyims.db")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
