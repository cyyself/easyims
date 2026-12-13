//! What the page shows, kept up to date from the phone's reports by one thread. The web server
//! reads it and sends commands; sound runs in the same thread as the reports.

use easyims::phone::engine::{CallId, Event};
use easyims::phone::sdp::Audio;
use easyims::phone::runner::{self, Command, Handle, Report};
use easyims::phone::settings::{write_private, Settings};
use easyims::phone::sim::sqn_from_string;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use easyims::phone::rtp::FRAME;
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};

pub type Media = (SyncSender<[i16; FRAME]>, Arc<Mutex<Receiver<[i16; FRAME]>>>);
/// The call's pictures: ours to the phone, theirs (and keyframe requests) to the page.
pub type VideoMedia = (SyncSender<(Vec<u8>, u64)>, Arc<Mutex<Receiver<easyims::phone::video::Out>>>);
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
    /// The phone's ID for it; none for one we've just dialled, until the phone says.
    pub id: Option<CallId>,
    /// For those without an ID yet: the order they were asked for in.
    #[serde(skip)]
    pub asked: u64,
    pub state: &'static str,
    pub number: String,
    pub incoming: bool,
    /// When it was answered, Unix milliseconds.
    pub answered: Option<u64>,
    pub codec: String,
    /// They called with video.
    pub offered_video: bool,
    pub video: VideoView,
    /// We hold the call; they hold it.
    pub held: bool,
    pub held_by_them: bool,
}

/// What the call's video does, for the page.
#[derive(Serialize, Clone, Default)]
pub struct VideoView {
    pub send: bool,
    pub receive: bool,
    pub camera: bool,
    pub width: u16,
    pub height: u16,
    pub bitrate: u32,
    /// H.264 level_idc to encode at.
    pub level: u8,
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
    pub video_size: String,
    /// The audio codecs this phone has, best first, and whether each is on.
    pub codecs: Vec<(&'static str, bool)>,
    /// The ePDG used when none is set: the home network's, by name.
    pub epdg_home: String,
}

pub struct State {
    pub dir: PathBuf,
    pub settings: Settings,
    pub version: u64,
    pub status: String,
    pub registered: bool,
    pub number: String,
    /// The call in front, and the others (on hold, or ringing).
    pub call: Option<Call>,
    pub others: Vec<Call>,
    /// Dials and merges asked for, numbered.
    pub asked: u64,
    pub history: History,
    /// The call's sound: microphone frames in, speaker frames out, for the page's audio.
    pub media: Option<Media>,
    /// Counts pages that connected for audio: only the newest is heard.
    pub listener: u64,
    pub video: Option<VideoMedia>,
    /// Counts pages that connected for video: only the newest is used.
    pub viewer: u64,
    /// Texts handed to the phone, waiting for an ID, then for a result.
    handed: Vec<(String, usize)>,
    sending: BTreeMap<u32, (String, usize)>,
    pub commands: Option<std::sync::mpsc::Sender<Command>>,
    /// Counts phones started: a replaced one's reports are mostly ignored.
    runner: u64,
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
            "settings": Visible { imsi: s.imsi.clone(), epdg: s.epdg.clone(), ike_port: s.ike_port, natt_port: s.natt_port, mnc_len: s.mnc_len, smsc: s.smsc.clone(), has_keys: !s.ki.is_empty(), video_size: s.video_size.clone(), codecs: Audio::NAMES.iter().map(|k| (*k, !s.codecs_off.iter().any(|c| c.eq_ignore_ascii_case(k)))).collect(), epdg_home: Settings { epdg: String::new(), ..s.clone() }.epdg_host() },
            "call": self.call,
            "others": self.others,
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

    pub fn dial(&mut self, number: &str, video: bool) {
        let c = Call {
            id: None, asked: { self.asked += 1; self.asked }, state: "calling", number: number.into(), incoming: false, answered: None, codec: String::new(), offered_video: false,
            video: VideoView { camera: video, ..Default::default() }, held: false, held_by_them: false,
        };
        // in a call, the new one comes to the front when the phone says so (Focus)
        let front = self.call.is_none();
        if front {
            self.call = Some(c);
        } else {
            self.others.push(c);
        }
        if !self.send(if video { Command::DialVideo(number.into()) } else { Command::Dial(number.into()) }) {
            self.drop_dialled();
            self.status = "not connected".into();
        }
        self.changed();
    }

    /// Merges the calls that are up into a conference: a call of its own, which comes to the
    /// front; the others end as they join.
    pub fn merge(&mut self) {
        let c = Call {
            id: None, asked: { self.asked += 1; self.asked }, state: "calling", number: "Conference".into(), incoming: false, answered: None, codec: String::new(), offered_video: false,
            video: VideoView::default(), held: false, held_by_them: false,
        };
        self.others.push(c);
        if !self.send(Command::Merge) {
            self.drop_dialled();
            self.status = "not connected".into();
        }
        self.changed();
    }

    /// The first dial still waiting for its ID: the phone answers them in order.
    fn first_dialled(&mut self) -> Option<&mut Call> {
        let first = self.call.iter().chain(&self.others).filter(|c| c.id.is_none()).map(|c| c.asked).min()?;
        self.call.iter_mut().chain(self.others.iter_mut()).find(|c| c.id.is_none() && c.asked == first)
    }

    /// Forgets the first dial still waiting: the phone couldn't start it.
    fn drop_dialled(&mut self) {
        let Some(first) = self.first_dialled().map(|c| c.asked) else { return };
        if self.call.as_ref().is_some_and(|c| c.id.is_none() && c.asked == first) {
            self.call = None;
            if !self.others.is_empty() {
                self.call = Some(self.others.remove(0));
            }
        }
        self.others.retain(|c| !(c.id.is_none() && c.asked == first));
    }

    /// A call by the phone's ID.
    fn call_mut(&mut self, id: CallId) -> Option<&mut Call> {
        self.call.iter_mut().chain(self.others.iter_mut()).find(|c| c.id == Some(id))
    }

    /// Brings a call to the front; the one there joins the others.
    fn bring(&mut self, id: CallId) {
        if self.call_mut(id).is_none() || self.call.as_ref().is_some_and(|c| c.id == Some(id)) {
            return;
        }
        let i = self.others.iter().position(|c| c.id == Some(id)).unwrap();
        let c = self.others.remove(i);
        if let Some(old) = self.call.replace(c) {
            self.others.insert(0, old);
        }
    }

    /// Takes a call that's over out, for the call log.
    fn take_call(&mut self, id: CallId) -> Option<Call> {
        self.call_mut(id)?;
        if self.call.as_ref().is_some_and(|c| c.id == Some(id)) {
            let c = self.call.take();
            // the next comes forward until the phone says which (Focus)
            if !self.others.is_empty() {
                self.call = Some(self.others.remove(0));
            }
            return c;
        }
        let i = self.others.iter().position(|c| c.id == Some(id))?;
        Some(self.others.remove(i))
    }

    pub fn read(&mut self, number: &str) {
        let n = self.history.texts.get(number).map_or(0, |v| v.iter().filter(|t| t.incoming).count());
        self.history.read.insert(number.into(), n);
        self.save_history();
        self.changed();
    }

    fn log_call(&mut self, id: CallId, result: &str) {
        if let Some(c) = self.take_call(id) {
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
                if !self.handed.is_empty() {
                    self.mark_last(&why);
                }
                self.status = why;
            }
            Report::Started(id) => {
                // a merge into the conference that's up: no new call after all
                if self.call.iter().chain(&self.others).any(|c| c.id == Some(id)) {
                    self.drop_dialled();
                } else if let Some(c) = self.first_dialled() {
                    c.id = Some(id);
                }
            }
            Report::DialRefused(why) => {
                self.drop_dialled();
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

    /// A report from the phone started as `runner`, for this SIM. One since replaced may only
    /// save its SIM's SQN and its incoming texts.
    fn report_from(&mut self, runner: u64, imsi: &str, r: Report) {
        if let Report::Event(Event::Sqn(sqn)) = &r {
            // before anything else, as a SIM would; never to another SIM, never backwards
            if imsi == self.settings.imsi {
                let mut v = sqn_from_string(&self.settings.sqn);
                v.iter_mut().zip(sqn).for_each(|(a, b)| *a = (*a).max(*b));
                self.settings.set_sqn(&v);
                self.save_settings();
            }
            return;
        }
        if runner == self.runner || matches!(r, Report::Event(Event::Text { .. })) {
            self.report(r);
        }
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
            Event::Sqn(_) => {}
            Event::Focus { call } => {
                if let Some(id) = call {
                    self.bring(id);
                }
            }
            Event::Incoming { call, from, video } => {
                let c = Call {
                    id: Some(call), asked: 0, state: "ringing", number: from, incoming: true, answered: None, codec: String::new(), offered_video: video,
                    video: VideoView::default(), held: false, held_by_them: false,
                };
                if self.call.is_none() {
                    self.call = Some(c);
                } else {
                    self.others.push(c);
                }
            }
            Event::Hold { call, ours, theirs } => {
                if let Some(c) = self.call_mut(call) {
                    (c.held, c.held_by_them) = (ours, theirs);
                }
            }
            Event::Video { call, send, receive, camera, width, height, bitrate, level } => {
                if let Some(c) = self.call_mut(call) {
                    c.video = VideoView { send, receive, camera, width, height, bitrate, level };
                }
            }
            Event::Ringing { call } => {
                if let Some(c) = self.call_mut(call) {
                    c.state = "ringing";
                }
            }
            Event::Answered { call, codec } => {
                if let Some(c) = self.call_mut(call) {
                    (c.state, c.answered, c.codec) = ("talking", Some(unix_ms()), codec);
                }
            }
            Event::Ended { call, why } => self.log_call(call, &why),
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
        dir, settings, version: 1, status: "not set up yet".into(), registered: false, number: String::new(), call: None, others: vec![], asked: 0, history,
        media: None, listener: 0, video: None, viewer: 0, handed: vec![], sending: BTreeMap::new(), commands: None, runner: 0, quit: false,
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
    s.others.clear();
    s.runner += 1;
    // the old phone's texts get no result now
    let lost: Vec<_> = std::mem::take(&mut s.handed).into_iter().chain(std::mem::take(&mut s.sending).into_values()).collect();
    for (n, i) in lost {
        s.mark(&n, i, "the phone restarted");
    }
    let Some(cfg) = s.settings.config() else { return };
    let (runner, imsi) = (s.runner, cfg.imsi.clone());
    let sh = shared.clone();
    let wake = move || sh.1.notify_all();
    let epdg = s.settings.epdg_host();
    match runner::start(cfg, &epdg, (s.settings.ike_port, s.settings.natt_port), wake) {
        Ok(h) => {
            s.status = format!("connecting to {epdg}");
            s.commands = Some(h.commands.clone());
            s.media = Some((h.mic.clone(), h.speaker.clone()));
            s.video = Some((h.camera.clone(), h.screen.clone()));
            s.changed();
            cv.notify_all();
            drop(s);
            let sh = shared.clone();
            std::thread::spawn(move || pump(sh, h, runner, imsi));
        }
        Err(e) => s.status = format!("can't start: {e}"),
    }
}

/// Takes the phone's reports.
fn pump(shared: Shared, h: Handle, runner: u64, imsi: String) {
    let (lock, cv) = &*shared;
    loop {
        let r = h.reports.recv_timeout(Duration::from_millis(200));
        let mut s = lock.lock().unwrap();
        match r {
            Ok(Report::Stopped) => return,
            Ok(r) => s.report_from(runner, &imsi, r),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => return,
        }
        while let Ok(r) = h.reports.try_recv() {
            s.report_from(runner, &imsi, r);
        }
        cv.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replaced_phone_is_mostly_ignored() {
        let dir = std::env::temp_dir().join(format!("easyims-phone-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sh = load(dir.clone());
        let mut s = sh.0.lock().unwrap();
        (s.settings.imsi, s.runner) = ("001010000000002".into(), 2);
        let mut sqn = [0; 32];
        sqn[1] = 64;
        // the old phone was another SIM: its SQN isn't this one's
        s.report_from(1, "001010000000001", Report::Event(Event::Sqn(sqn)));
        assert_eq!(sqn_from_string(&s.settings.sqn)[1], 0);
        s.report_from(1, "001010000000001", Report::Event(Event::Registered { number: "1".into() }));
        assert!(!s.registered);
        s.report_from(2, "001010000000002", Report::Event(Event::Sqn(sqn)));
        // a late, older SQN never takes it back
        s.report_from(1, "001010000000002", Report::Event(Event::Sqn([0; 32])));
        assert_eq!(sqn_from_string(&s.settings.sqn)[1], 64);
        s.report_from(2, "001010000000002", Report::Event(Event::Registered { number: "2".into() }));
        assert!(s.registered);
        drop(s);
        let _ = std::fs::remove_dir_all(dir);
    }
}
