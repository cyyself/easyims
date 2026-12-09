//! What the page shows, kept up to date from the phone's reports by one thread. The web server
//! reads it and sends commands; sound runs in the same thread as the reports.

use easyims::phone::engine::Event;
use easyims::phone::runner::{self, Command, Handle, Report};
use easyims::phone::settings::{write_private, Settings};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use easyims::phone::rtp::FRAME;
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};

pub type Media = (SyncSender<[i16; FRAME]>, Arc<Mutex<Receiver<[i16; FRAME]>>>);
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Text {
    /// Unix milliseconds.
    pub time: u64,
    pub incoming: bool,
    pub text: String,
    /// "", "sending", "sent", or why it failed.
    pub state: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CallLog {
    pub time: u64,
    pub number: String,
    pub incoming: bool,
    /// How it ended, and how long it lasted (0 if never answered).
    pub result: String,
    pub seconds: u64,
}

/// Texts and calls, kept beside the settings, privately.
#[derive(Serialize, Deserialize, Default)]
pub struct History {
    pub texts: BTreeMap<String, Vec<Text>>,
    #[serde(default)]
    pub calls: Vec<CallLog>,
    /// Conversations read up to this many messages.
    #[serde(default)]
    pub read: BTreeMap<String, usize>,
}

#[derive(Serialize, Clone)]
pub struct Call {
    pub state: &'static str,
    pub number: String,
    pub incoming: bool,
    /// When it was answered, Unix milliseconds.
    pub answered: Option<u64>,
    pub codec: String,
}

/// Settings without the keys: what the page may see.
#[derive(Serialize)]
pub struct Visible {
    pub imsi: String,
    pub epdg: String,
    pub ike_port: u16,
    pub natt_port: u16,
    pub mnc_len: usize,
    pub smsc: String,
    pub has_keys: bool,
}

pub struct State {
    pub dir: PathBuf,
    pub settings: Settings,
    pub version: u64,
    pub status: String,
    pub registered: bool,
    pub number: String,
    pub call: Option<Call>,
    pub history: History,
    /// The call's sound: microphone frames in, speaker frames out, for the page's audio.
    pub media: Option<Media>,
    /// Counts pages that connected for audio: only the newest is heard.
    pub listener: u64,
    /// Texts handed to the phone, waiting for an ID, then for a result.
    handed: Vec<(String, usize)>,
    sending: BTreeMap<u32, (String, usize)>,
    pub commands: Option<std::sync::mpsc::Sender<Command>>,
    pub quit: bool,
}

pub type Shared = Arc<(Mutex<State>, Condvar)>;

impl State {
    pub fn view(&self) -> serde_json::Value {
        let s = &self.settings;
        let unread: BTreeMap<&String, usize> = self.history.texts.iter()
            .map(|(n, v)| (n, v.iter().filter(|t| t.incoming).count().saturating_sub(*self.history.read.get(n).unwrap_or(&0)))).collect();
        serde_json::json!({
            "version": self.version,
            "status": self.status,
            "registered": self.registered,
            "number": self.number,
            "configured": s.problem().is_none(),
            "settings": Visible { imsi: s.imsi.clone(), epdg: s.epdg.clone(), ike_port: s.ike_port, natt_port: s.natt_port, mnc_len: s.mnc_len, smsc: s.smsc.clone(), has_keys: !s.ki.is_empty() },
            "call": self.call,
            "texts": self.history.texts,
            "unread": unread,
            "calls": self.history.calls.iter().rev().take(100).collect::<Vec<_>>(),
            "now": unix_ms(),
        })
    }

    fn changed(&mut self) {
        self.version += 1;
    }

    pub fn save_history(&self) {
        if let Ok(d) = serde_json::to_vec(&self.history) {
            let _ = write_private(&self.dir.join("history.json"), &d);
        }
    }

    pub fn save_settings(&mut self) {
        if let Err(e) = self.settings.save(&self.dir.join("settings.toml")) {
            self.status = format!("can't save settings: {e}");
        }
    }

    pub fn send(&self, c: Command) -> bool {
        self.commands.as_ref().is_some_and(|t| t.send(c).is_ok())
    }

    /// A text typed on the page.
    pub fn text(&mut self, to: &str, text: &str) {
        let v = self.history.texts.entry(to.to_string()).or_default();
        v.push(Text { time: unix_ms(), incoming: false, text: text.into(), state: "sending".into() });
        self.handed.push((to.to_string(), v.len() - 1));
        self.save_history();
        if !self.send(Command::Text { to: to.into(), text: text.into() }) {
            self.mark_last("not connected");
        }
        self.changed();
    }

    fn mark_last(&mut self, why: &str) {
        if let Some((n, i)) = self.handed.pop() {
            self.mark(&n, i, why);
        }
    }

    fn mark(&mut self, number: &str, i: usize, state: &str) {
        if let Some(t) = self.history.texts.get_mut(number).and_then(|v| v.get_mut(i)) {
            t.state = state.into();
        }
        self.save_history();
    }

    pub fn dial(&mut self, number: &str) {
        self.call = Some(Call { state: "calling", number: number.into(), incoming: false, answered: None, codec: String::new() });
        if !self.send(Command::Dial(number.into())) {
            self.call = None;
            self.status = "not connected".into();
        }
        self.changed();
    }

    pub fn read(&mut self, number: &str) {
        let n = self.history.texts.get(number).map_or(0, |v| v.iter().filter(|t| t.incoming).count());
        self.history.read.insert(number.into(), n);
        self.save_history();
        self.changed();
    }

    fn log_call(&mut self, result: &str) {
        if let Some(c) = self.call.take() {
            let seconds = c.answered.map_or(0, |a| unix_ms().saturating_sub(a) / 1000);
            self.history.calls.push(CallLog { time: unix_ms(), number: c.number, incoming: c.incoming, result: result.into(), seconds });
            if self.history.calls.len() > 500 {
                self.history.calls.remove(0);
            }
            self.save_history();
        }
    }

    fn report(&mut self, r: Report) {
        match r {
            Report::Event(e) => self.event(e),
            Report::Refused(why) => {
                if self.call.as_ref().is_some_and(|c| c.state == "calling") {
                    self.call = None;
                } else if !self.handed.is_empty() {
                    self.mark_last(&why);
                }
                self.status = why;
            }
            Report::TextId { id, .. } => {
                if !self.handed.is_empty() {
                    let h = self.handed.remove(0);
                    self.sending.insert(id, h);
                }
            }
            Report::Stopped => {}
        }
        self.changed();
    }

    fn event(&mut self, e: Event) {
        match e {
            Event::Status(s) => self.status = s,
            Event::Registered { number } => {
                (self.registered, self.number) = (true, number.clone());
                self.status = "ready".into();
            }
            Event::Unregistered { why } => {
                self.registered = false;
                self.status = why;
            }
            Event::Sqn(sqn) => {
                // before anything else, as a SIM would
                self.settings.set_sqn(&sqn);
                self.save_settings();
            }
            Event::Incoming { from, .. } => {
                self.call = Some(Call { state: "ringing", number: from, incoming: true, answered: None, codec: String::new() });
            }
            Event::Ringing { .. } => {
                if let Some(c) = &mut self.call {
                    c.state = "ringing";
                }
            }
            Event::Answered { codec, .. } => {
                if let Some(c) = &mut self.call {
                    (c.state, c.answered, c.codec) = ("talking", Some(unix_ms()), codec);
                }
            }
            Event::Ended { why, .. } => self.log_call(&why),
            Event::Text { from, text, time } => {
                let t = Text { time: time.map_or_else(unix_ms, |t| t * 1000), incoming: true, text, state: String::new() };
                self.history.texts.entry(from).or_default().push(t);
                self.save_history();
            }
            Event::TextSent { id, ok, why } => {
                if let Some((n, i)) = self.sending.remove(&id) {
                    self.mark(&n, i, if ok { "sent" } else { &why });
                }
            }
        }
    }
}

pub fn load(dir: PathBuf) -> Shared {
    let settings = Settings::load(&dir.join("settings.toml")).ok().flatten().unwrap_or_else(Settings::new);
    let history = std::fs::read(dir.join("history.json")).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default();
    let s = State {
        dir, settings, version: 1, status: "not set up yet".into(), registered: false, number: String::new(), call: None, history,
        media: None, listener: 0, handed: vec![], sending: BTreeMap::new(), commands: None, quit: false,
    };
    Arc::new((Mutex::new(s), Condvar::new()))
}

/// Starts (or restarts) the phone with the current settings; runs its reports until it stops.
pub fn connect(shared: &Shared) {
    let (lock, cv) = &**shared;
    let mut s = lock.lock().unwrap();
    if let Some(c) = s.commands.take() {
        let _ = c.send(Command::Quit);
    }
    (s.registered, s.call) = (false, None);
    let Some(cfg) = s.settings.config() else { return };
    let sh = shared.clone();
    let wake = move || sh.1.notify_all();
    match runner::start(cfg, &s.settings.epdg, (s.settings.ike_port, s.settings.natt_port), wake) {
        Ok(h) => {
            s.status = format!("connecting to {}", s.settings.epdg);
            s.commands = Some(h.commands.clone());
            s.media = Some((h.mic.clone(), h.speaker.clone()));
            s.changed();
            cv.notify_all();
            drop(s);
            let sh = shared.clone();
            std::thread::spawn(move || pump(sh, h));
        }
        Err(e) => s.status = format!("can't start: {e}"),
    }
}

/// Takes the phone's reports.
fn pump(shared: Shared, h: Handle) {
    let (lock, cv) = &*shared;
    loop {
        let r = h.reports.recv_timeout(Duration::from_millis(200));
        let mut s = lock.lock().unwrap();
        match r {
            Ok(Report::Stopped) => return,
            Ok(r) => s.report(r),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => return,
        }
        while let Ok(r) = h.reports.try_recv() {
            s.report(r);
        }
        cv.notify_all();
    }
}
