//! The page and its API, on 127.0.0.1 unless `--listen` says otherwise.
//!
//! Every API call needs the token from the address the program prints, in an `X-Token`
//! header. On 127.0.0.1, hosts other than 127.0.0.1 and localhost are refused (against DNS
//! rebinding); listening for other computers, any name will do, and the token is the lock. And
//! writes must be JSON, which other sites can't send without asking first. The page never sees
//! Ki or OPc. Call audio and video are WebSockets (see audio.rs and video.rs), with the token in
//! their addresses.

use crate::state::{self, Shared};
use easyims::phone::runner::Command;
use easyims::phone::sdp::Audio;
use serde::Deserialize;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

const INDEX: &str = include_str!("web/index.html");
const CSS: &str = include_str!("web/app.css");
const JS: &str = include_str!("web/app.js");
const ICON: &str = include_str!("web/icon.svg");
const WORKLET: &str = include_str!("web/worklet.js");

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, n: &str) -> Option<&str> {
        self.headers.iter().find(|h| h.0.eq_ignore_ascii_case(n)).map(|h| h.1.as_str())
    }
}

/// The most a request may be, head and body.
const MAX_REQUEST: u64 = 16384 + 65536;
/// Connections served at once.
const MAX_CONNS: usize = 32;

/// Reads one request. None if it's not HTTP, or too big.
pub fn read_request(s: &mut TcpStream) -> Option<Request> {
    let mut r = BufReader::new(s.try_clone().ok()?.take(MAX_REQUEST));
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let mut w = line.split_whitespace();
    let (method, target) = (w.next()?.to_string(), w.next()?.to_string());
    let mut headers = vec![];
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).ok()? == 0 || headers.len() > 64 {
            return None;
        }
        let l = l.trim_end();
        if l.is_empty() {
            break;
        }
        let (n, v) = l.split_once(':')?;
        headers.push((n.trim().to_string(), v.trim().to_string()));
    }
    let len: usize = headers.iter().find(|h| h.0.eq_ignore_ascii_case("content-length")).and_then(|h| h.1.parse().ok()).unwrap_or(0);
    if len > 65536 {
        return None;
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).ok()?;
    let (path, query) = target.split_once('?').map_or((target.clone(), String::new()), |(p, q)| (p.into(), q.into()));
    Some(Request { method, path, query, headers, body })
}

thread_local! {
    /// The Host of the request this thread answers, for the page's WebSockets in its CSP.
    static HOST: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

fn respond(s: &mut TcpStream, code: u16, kind: &str, body: &[u8]) {
    let host = HOST.with(|h| h.borrow().clone());
    // the page's own WebSockets only; the host was checked, or is a name of ours by the token
    let ws: String = host.chars().filter(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(*c)).collect();
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; img-src 'self' data:; connect-src 'self' ws://{ws}; frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body);
}

fn json(s: &mut TcpStream, v: &serde_json::Value) {
    respond(s, 200, "application/json", v.to_string().as_bytes());
}

fn error(s: &mut TcpStream, code: u16, why: &str) {
    respond(s, code, "application/json", serde_json::json!({ "error": why }).to_string().as_bytes());
}

/// `remote`: listening for other computers too, so any Host will do.
pub fn serve(listener: TcpListener, port: u16, remote: bool, token: String, shared: Shared) {
    let busy = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for s in listener.incoming().flatten() {
        use std::sync::atomic::Ordering::SeqCst;
        if busy.fetch_add(1, SeqCst) >= MAX_CONNS {
            busy.fetch_sub(1, SeqCst);
            continue;
        }
        let (token, shared, busy) = (token.clone(), shared.clone(), busy.clone());
        std::thread::spawn(move || {
            handle(s, port, remote, &token, &shared);
            busy.fetch_sub(1, SeqCst);
        });
    }
}

#[derive(Deserialize)]
struct Dial {
    number: String,
    #[serde(default)]
    video: bool,
}

#[derive(Deserialize, Default)]
struct Answer {
    #[serde(default)]
    video: bool,
    /// One call of several that ring; else whichever rings.
    #[serde(default)]
    id: Option<u32>,
}

/// One call of several.
#[derive(Deserialize)]
struct Id {
    #[serde(default)]
    id: Option<u32>,
}

/// On or off: the camera, or hold.
#[derive(Deserialize)]
struct Camera {
    on: bool,
}

#[derive(Deserialize)]
struct Key {
    key: String,
}

#[derive(Deserialize)]
struct Send {
    to: String,
    text: String,
}

#[derive(Deserialize)]
struct Form {
    imsi: String,
    #[serde(default)]
    ki: String,
    #[serde(default)]
    opc: String,
    epdg: String,
    ike_port: u16,
    natt_port: u16,
    mnc_len: usize,
    smsc: String,
    #[serde(default)]
    video_size: String,
    /// The audio codecs turned on; missing: leave them as they are.
    #[serde(default)]
    codecs: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Profile {
    /// The .der file, in base64.
    der: String,
}

/// Takes the SIM of a profile package into the settings, and saves them. Returns whether
/// they're complete enough to connect (the ePDG may still be missing).
fn load_profile(st: &mut state::State, body: &[u8]) -> Result<bool, String> {
    use base64::prelude::{Engine, BASE64_STANDARD as B64};
    let p: Profile = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let der = B64.decode(p.der.trim()).map_err(|_| "that isn't a file".to_string())?;
    let card = easyims::sim::esim::read(&der)?;
    let mut n = st.settings.clone();
    if card.imsi != n.imsi {
        n.sqn.clear(); // another SIM
    }
    (n.imsi, n.ki, n.opc) = (card.imsi, card.ki, card.opc);
    if let Some(l) = card.mnc_len {
        n.mnc_len = l;
    }
    let ready = n.problem().is_none();
    st.settings = n;
    st.save_settings();
    Ok(ready)
}

fn handle(mut s: TcpStream, port: u16, remote: bool, token: &str, shared: &Shared) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let Some(req) = read_request(&mut s) else { return };
    // only this machine, by name too: a page elsewhere can't rebind its name to us. Listening
    // for other computers, they reach us by any name; the token keeps the phone ours.
    let host = req.header("Host").unwrap_or("").to_string();
    HOST.with(|h| *h.borrow_mut() = host.clone());
    if !remote && host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}") {
        return error(&mut s, 403, "wrong host");
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => return respond(&mut s, 200, "text/html; charset=utf-8", INDEX.as_bytes()),
        ("GET", "/app.css") => return respond(&mut s, 200, "text/css; charset=utf-8", CSS.as_bytes()),
        ("GET", "/app.js") => return respond(&mut s, 200, "text/javascript; charset=utf-8", JS.as_bytes()),
        ("GET", "/icon.svg") => return respond(&mut s, 200, "image/svg+xml", ICON.as_bytes()),
        ("GET", "/worklet.js") => return respond(&mut s, 200, "text/javascript; charset=utf-8", WORKLET.as_bytes()),
        _ => {}
    }
    if !req.path.starts_with("/api/") {
        return error(&mut s, 404, "no such page");
    }
    // call audio and video: a WebSocket can't carry X-Token, so the token is in the address,
    // and only this phone's page may open it
    if req.path == "/api/audio" || req.path == "/api/video" {
        let t = req.query.split('&').find_map(|p| p.strip_prefix("t=")).unwrap_or("");
        let origin = req.header("Origin").unwrap_or("");
        // the page's own origin: the Host it was asked for (checked above, unless remote)
        let ours = !host.is_empty() && origin == format!("http://{host}");
        let upgrade = req.header("Upgrade").is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
        let Some(key) = req.header("Sec-WebSocket-Key").filter(|_| upgrade && ours) else {
            return error(&mut s, 400, "a WebSocket from this phone's page only");
        };
        if !easyims::base::crypto::ct_eq(t.as_bytes(), token.as_bytes()) {
            return error(&mut s, 403, "open the address easyims-phone printed: it has the key");
        }
        let key = key.to_string();
        if req.path == "/api/video" {
            return crate::video::serve(s, &key, shared.clone());
        }
        return crate::audio::serve(s, &key, shared.clone());
    }
    let ok = req.header("X-Token").is_some_and(|t| easyims::base::crypto::ct_eq(t.as_bytes(), token.as_bytes()));
    if !ok {
        return error(&mut s, 403, "open the address easyims-phone printed: it has the key");
    }
    if req.method == "POST" && !req.header("Content-Type").unwrap_or("").starts_with("application/json") {
        return error(&mut s, 400, "JSON only");
    }
    let (lock, cv) = &**shared;
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/state") => {
            // waits up to 25 s for something new
            let since: u64 = req.query.split('&').find_map(|p| p.strip_prefix("since=")).and_then(|v| v.parse().ok()).unwrap_or(0);
            let st = lock.lock().unwrap();
            let (st, _) = cv.wait_timeout_while(st, Duration::from_secs(25), |st| st.version <= since).unwrap();
            let v = st.view();
            drop(st);
            json(&mut s, &v)
        }
        ("POST", path) => {
            let mut st = lock.lock().unwrap();
            let r: Result<(), String> = match path {
                "/api/dial" => serde_json::from_slice::<Dial>(&req.body).map_err(|e| e.to_string()).and_then(|d| {
                    if easyims::phone::engine::is_emergency(&d.number) {
                        return Err("emergency calls are not possible with easyims".into());
                    }
                    if !st.registered {
                        return Err("not registered yet".into());
                    }
                    st.dial(d.number.trim(), d.video);
                    Ok(())
                }),
                "/api/answer" => {
                    let a = serde_json::from_slice::<Answer>(&req.body).unwrap_or_default();
                    let c = match a.id {
                        Some(id) => Command::AnswerCall(id, a.video),
                        None if a.video => Command::AnswerVideo,
                        None => Command::Answer,
                    };
                    if st.send(c) { Ok(()) } else { Err("not connected".into()) }
                }
                "/api/camera" => serde_json::from_slice::<Camera>(&req.body).map_err(|e| e.to_string()).and_then(|c| {
                    if st.send(Command::Camera(c.on)) { Ok(()) } else { Err("not connected".into()) }
                }),
                "/api/hold" => serde_json::from_slice::<Camera>(&req.body).map_err(|e| e.to_string()).and_then(|c| {
                    if st.send(Command::Hold(c.on)) { Ok(()) } else { Err("not connected".into()) }
                }),
                "/api/key" => serde_json::from_slice::<Key>(&req.body).map_err(|e| e.to_string()).and_then(|k| {
                    let key = k.key.chars().next().filter(|c| k.key.len() == 1 && easyims::phone::rtp::event(*c).is_some()).ok_or("only 0-9, * and #")?;
                    if st.send(Command::Press(key)) { Ok(()) } else { Err("not connected".into()) }
                }),
                "/api/hangup" => {
                    // one call of several, or the one in front
                    let id = serde_json::from_slice::<Id>(&req.body).ok().and_then(|i| i.id);
                    if st.send(id.map_or(Command::HangUp, Command::HangUpCall)) { Ok(()) } else { Err("not connected".into()) }
                }
                "/api/merge" => {
                    st.merge();
                    Ok(())
                }
                "/api/swap" => serde_json::from_slice::<Id>(&req.body).map_err(|e| e.to_string()).and_then(|i| {
                    let id = i.id.ok_or("which call?")?;
                    if st.send(Command::Swap(id)) { Ok(()) } else { Err("not connected".into()) }
                }),
                "/api/text" => serde_json::from_slice::<Send>(&req.body).map_err(|e| e.to_string()).and_then(|t| {
                    let to = t.to.trim();
                    if to.is_empty() || t.text.trim().is_empty() {
                        return Err("a number and a text, please".into());
                    }
                    st.text(to, t.text.trim_end());
                    Ok(())
                }),
                "/api/read" => serde_json::from_slice::<Dial>(&req.body).map_err(|e| e.to_string()).map(|d| st.read(&d.number)),
                "/api/forget" => serde_json::from_slice::<Dial>(&req.body).map_err(|e| e.to_string()).map(|d| {
                    st.history.texts.remove(&d.number);
                    st.history.read.remove(&d.number);
                    st.save_history();
                }),
                "/api/reconnect" => if st.send(Command::Reconnect) { Ok(()) } else { Err("not connected".into()) },
                "/api/quit" => {
                    st.send(Command::Quit);
                    st.quit = true;
                    Ok(())
                }
                // an eSIM profile package: its SIM replaces ours, keys and all, never sent back
                "/api/profile" => match load_profile(&mut st, &req.body) {
                    Ok(true) => {
                        drop(st);
                        state::connect(shared);
                        st = lock.lock().unwrap();
                        Ok(())
                    }
                    Ok(false) => Ok(()),
                    Err(e) => Err(e),
                },
                "/api/settings" => {
                    match serde_json::from_slice::<Form>(&req.body) {
                        Err(e) => Err(e.to_string()),
                        Ok(f) => {
                            let mut n = st.settings.clone();
                            if f.imsi.trim() != n.imsi {
                                n.sqn.clear(); // another SIM
                            }
                            n.imsi = f.imsi.trim().into();
                            if !f.ki.trim().is_empty() {
                                n.ki = f.ki.trim().to_lowercase();
                            }
                            if !f.opc.trim().is_empty() {
                                n.opc = f.opc.trim().to_lowercase();
                            }
                            (n.epdg, n.ike_port, n.natt_port, n.mnc_len, n.smsc) = (f.epdg.trim().into(), f.ike_port, f.natt_port, f.mnc_len, f.smsc.trim().into());
                            if ["1280x720", "640x480", "320x240"].contains(&f.video_size.as_str()) {
                                n.video_size = f.video_size;
                            }
                            if let Some(on) = f.codecs {
                                // off: what this phone has that isn't on (a codec of another build stays as it was)
                                let others = n.codecs_off.iter().filter(|c| !Audio::NAMES.iter().any(|k| k.eq_ignore_ascii_case(c))).cloned();
                                n.codecs_off = others.chain(Audio::NAMES.iter().filter(|k| !on.iter().any(|c| c.eq_ignore_ascii_case(k))).map(|k| k.to_string())).collect();
                            }
                            match n.problem() {
                                Some(p) => Err(p.into()),
                                None => {
                                    st.settings = n;
                                    st.save_settings();
                                    drop(st);
                                    state::connect(shared);
                                    st = lock.lock().unwrap();
                                    Ok(())
                                }
                            }
                        }
                    }
                }
                _ => Err("no such command".into()),
            };
            st.version += 1;
            let v = st.view();
            drop(st);
            cv.notify_all();
            match r {
                Ok(()) => json(&mut s, &v),
                Err(e) => error(&mut s, 400, &e),
            }
        }
        _ => error(&mut s, 404, "no such command"),
    }
}
