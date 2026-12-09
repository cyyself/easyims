//! Runs a phone on a real UDP socket and clock, in its own thread. The program around it
//! sends commands and sound, and gets events and sound back.

use super::engine::{Config, Event, Phone};
use super::rtp::FRAME;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub enum Command {
    Dial(String),
    Answer,
    HangUp,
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
    /// A text got this ID; its result comes as `Event::TextSent`.
    TextId { to: String, id: u32 },
    Stopped,
}

pub struct Handle {
    pub commands: Sender<Command>,
    pub reports: Receiver<Report>,
    /// 20 ms of microphone sound at 16 kHz.
    pub mic: SyncSender<[i16; FRAME]>,
    /// 20 ms to play at 16 kHz, while in a call. Shared, so a sound thread can take it.
    pub speaker: Arc<Mutex<Receiver<[i16; FRAME]>>>,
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
    let thread = std::thread::Builder::new().name("phone".into()).spawn(move || {
        run(cfg, sock, addr, ports, cmd_rx, rep_tx, mic_rx, spk_tx, wake);
    }).map_err(|e| e.to_string())?;
    Ok(Handle { commands: cmd_tx, reports: rep_rx, mic: mic_tx, speaker: Arc::new(Mutex::new(spk_rx)), thread })
}

#[allow(clippy::too_many_arguments)]
fn run(
    cfg: Config, sock: UdpSocket, epdg: SocketAddr, ports: (u16, u16), commands: Receiver<Command>, reports: Sender<Report>,
    mic: Receiver<[i16; FRAME]>, speaker: SyncSender<[i16; FRAME]>, wake: impl Fn(),
) {
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut p = Phone::new(cfg, now());
    let mut buf = vec![0u8; 65536];
    let mut next_frame = now();
    let mut quitting: Option<u64> = None;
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
                Ok(Command::Dial(n)) => {
                    if let Err(e) = p.dial(&n) {
                        report(Report::Refused(e));
                    }
                }
                Ok(Command::Answer) => {
                    if let Err(e) = p.answer() {
                        report(Report::Refused(e));
                    }
                }
                Ok(Command::HangUp) => p.hang_up(),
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
        while let Some((port, d)) = p.take_output() {
            let to = SocketAddr::new(epdg.ip(), if port == 4500 { ports.1 } else { ports.0 });
            let _ = sock.send_to(&d, to);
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
