//! Runs a phone on a real UDP socket and clock, in its own thread. The program around it
//! sends commands, sound and pictures, and gets events, sound and pictures back.

use super::engine::{Config, Event, Phone};
use super::rtp::FRAME;
use super::video::Out;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub enum Command {
    Dial(String),
    DialVideo(String),
    Answer,
    AnswerVideo,
    /// Answers one call of several that ring, with video or without.
    AnswerCall(super::engine::CallId, bool),
    /// Our camera on or off in a call.
    Camera(bool),
    /// The call on hold, or off it.
    Hold(bool),
    /// The page couldn't decode their pictures: ask for a keyframe.
    KeyFrame,
    HangUp,
    /// Ends one call of several.
    HangUpCall(super::engine::CallId),
    /// Brings a call on hold to the front, off hold; the one there goes on hold.
    Swap(super::engine::CallId),
    /// The calls that are up, merged into a conference.
    Merge,
    /// A key pressed during a call: 0-9, * or #.
    Press(char),
    Text { to: String, text: String },
    Reconnect,
    /// Signs out and stops.
    Quit,
}

/// What the runner reports, besides the phone's own events.
pub enum Report {
    Event(Event),
    /// A command failed at once, such as dialling an emergency number.
    Refused(String),
    /// A call we dialled (or a conference we started) has this ID; or it couldn't start. In the
    /// order they were asked for.
    Started(super::engine::CallId),
    DialRefused(String),
    /// A text got this ID; its result comes as `Event::TextSent`.
    TextId { to: String, id: u32 },
    Stopped,
}

pub struct Handle {
    pub commands: Sender<Command>,
    pub reports: Receiver<Report>,
    /// 20 ms of microphone sound at 32 kHz.
    pub mic: SyncSender<[i16; FRAME]>,
    /// 20 ms to play at 32 kHz, while in a call. Shared, so a sound thread can take it.
    pub speaker: Arc<Mutex<Receiver<[i16; FRAME]>>>,
    /// Our camera's pictures: H.264 access units (Annex B) and when they were taken, in µs.
    pub camera: SyncSender<(Vec<u8>, u64)>,
    /// Their pictures to show, and requests for keyframes of ours.
    pub screen: Arc<Mutex<Receiver<Out>>>,
    pub thread: std::thread::JoinHandle<()>,
}

/// Starts the phone. `epdg` is a name or address; `ports` are its IKE and NAT-T ports.
/// `wake` is called whenever there's a report, so a window can redraw.
pub fn start(cfg: Config, epdg: &str, ports: (u16, u16), wake: impl Fn() + Send + 'static) -> Result<Handle, String> {
    let host = epdg.trim();
    let addr = (host, ports.0).to_socket_addrs().map_err(|e| format!("{host}: {e}"))?.next().ok_or(format!("{host}: no address"))?;
    let sock = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).map_err(|e| e.to_string())?;
    sock.set_read_timeout(Some(Duration::from_millis(5))).map_err(|e| e.to_string())?;
    let (cmd_tx, cmd_rx) = channel();
    let (rep_tx, rep_rx) = channel();
    let (mic_tx, mic_rx) = sync_channel(10);
    let (spk_tx, spk_rx) = sync_channel(10);
    let (cam_tx, cam_rx) = sync_channel(30);
    let (scr_tx, scr_rx) = sync_channel(60);
    let thread = std::thread::Builder::new().name("phone".into()).spawn(move || {
        run(cfg, sock, addr, ports, cmd_rx, rep_tx, (mic_rx, spk_tx), (cam_rx, scr_tx), wake);
    }).map_err(|e| e.to_string())?;
    Ok(Handle {
        commands: cmd_tx, reports: rep_rx, mic: mic_tx, speaker: Arc::new(Mutex::new(spk_rx)), camera: cam_tx,
        screen: Arc::new(Mutex::new(scr_rx)), thread,
    })
}

#[allow(clippy::too_many_arguments)]
fn run(
    cfg: Config, sock: UdpSocket, epdg: SocketAddr, ports: (u16, u16), commands: Receiver<Command>, reports: Sender<Report>,
    (mic, speaker): (Receiver<[i16; FRAME]>, SyncSender<[i16; FRAME]>), (camera, screen): (Receiver<(Vec<u8>, u64)>, SyncSender<Out>),
    wake: impl Fn(),
) {
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut p = Phone::new(cfg, now());
    let mut buf = vec![0u8; 65536];
    let mut next_frame = now();
    let mut quitting: Option<u64> = None;
    // the page fell behind and pictures were dropped: none until a keyframe
    let mut skipping = false;
    // the last error sending to the ePDG, reported once
    let mut send_error: Option<String> = None;
    let report = |r: Report| {
        let _ = reports.send(r);
        wake();
    };
    loop {
        // the network
        match sock.recv_from(&mut buf) {
            Ok((n, from)) if from.ip() == epdg.ip() => {
                let port = if from.port() == ports.1 { 4500 } else { 500 };
                p.receive(now(), port, &buf[..n]);
            }
            _ => {}
        }
        // commands
        loop {
            match commands.try_recv() {
                Ok(c @ (Command::Dial(_) | Command::DialVideo(_))) => {
                    let (Command::Dial(n) | Command::DialVideo(n)) = &c else { unreachable!() };
                    match p.dial_with(n, matches!(c, Command::DialVideo(_))) {
                        Ok(id) => report(Report::Started(id)),
                        Err(e) => report(Report::DialRefused(e)),
                    }
                }
                Ok(c @ (Command::Answer | Command::AnswerVideo)) => {
                    if let Err(e) = p.answer_with(matches!(c, Command::AnswerVideo)) {
                        report(Report::Refused(e));
                    }
                }
                Ok(Command::Camera(on)) => {
                    if let Err(e) = p.set_camera(on) {
                        report(Report::Refused(e));
                    }
                }
                Ok(Command::Hold(on)) => {
                    if let Err(e) = p.set_hold(on) {
                        report(Report::Refused(e));
                    }
                }
                Ok(Command::KeyFrame) => p.request_keyframe(),
                Ok(Command::HangUp) => p.hang_up(),
                Ok(Command::HangUpCall(id)) => p.hang_up_call(id),
                Ok(Command::Merge) => match p.merge() {
                    Ok(id) => report(Report::Started(id)),
                    Err(e) => report(Report::DialRefused(e)),
                },
                Ok(Command::AnswerCall(id, video)) => {
                    if let Err(e) = p.answer_call(id, video) {
                        report(Report::Refused(e));
                    }
                }
                Ok(Command::Swap(id)) => {
                    if let Err(e) = p.swap_to(id) {
                        report(Report::Refused(e));
                    }
                }
                Ok(Command::Press(k)) => {
                    if let Err(e) = p.press(k) {
                        report(Report::Refused(e));
                    }
                }
                Ok(Command::Text { to, text }) => match p.send_text(&to, &text) {
                    Ok(id) => report(Report::TextId { to, id }),
                    Err(e) => report(Report::Refused(e)),
                },
                Ok(Command::Reconnect) => p.reconnect(now()),
                Ok(Command::Quit) | Err(TryRecvError::Disconnected) => {
                    if quitting.is_none() {
                        p.shut_down();
                        quitting = Some(now() + 300);
                    }
                    break;
                }
                Err(TryRecvError::Empty) => break,
            }
        }
        p.poll(now());
        // sound, every 20 ms while in a call
        let t = now();
        if t >= next_frame {
            next_frame = (next_frame + 20).max(t.saturating_sub(100));
            while let Ok(f) = mic.try_recv() {
                p.send_audio(&f);
            }
            if p.call_state().is_some() {
                let _ = speaker.try_send(p.take_audio());
            }
        }
        // pictures, as they come
        while let Ok((au, micros)) = camera.try_recv() {
            p.send_video(&au, micros);
        }
        while let Some(o) = p.take_video() {
            if let Out::Frame { key, .. } = &o {
                skipping &= !key;
                if skipping {
                    continue;
                }
            }
            if screen.try_send(o).is_err() {
                skipping = true;
                p.request_keyframe();
            }
        }
        while let Some((port, d)) = p.take_output() {
            let to = SocketAddr::new(epdg.ip(), if port == 4500 { ports.1 } else { ports.0 });
            match sock.send_to(&d, to) {
                Ok(_) => send_error = None,
                Err(e) => {
                    // say so once, not for every packet
                    let why = e.to_string();
                    if send_error.as_deref() != Some(why.as_str()) {
                        #[cfg(target_os = "macos")]
                        let hint = if e.raw_os_error() == Some(libc::EHOSTUNREACH) {
                            " (on macOS, the app it was started from may need Local Network permission: System Settings, Privacy & Security, Local Network)"
                        } else {
                            ""
                        };
                        #[cfg(not(target_os = "macos"))]
                        let hint = "";
                        report(Report::Event(Event::Status(format!("can't send to {to}: {why}{hint}"))));
                        send_error = Some(why);
                    }
                }
            }
        }
        while let Some(e) = p.events.pop_front() {
            report(Report::Event(e));
        }
        if quitting.is_some_and(|q| now() >= q) {
            report(Report::Stopped);
            return;
        }
    }
}
