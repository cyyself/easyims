//! easyims-phone: a Wi-Fi Calling phone with a virtual SIM. It runs in the background and is
//! used from a web browser on the same computer, or from the command line.
//! Not for emergency calls.

mod audio;
mod state;
mod video;
mod web;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

const HELP: &str = "easyims-phone - a Wi-Fi Calling phone with a virtual SIM

  easyims-phone                 start, and open it in the browser
  easyims-phone start [OPTIONS]
      --imsi IMSI --ki KI --opc OPC     the SIM (Ki and OPc: 32 hex digits)
      --der FILE                        or the SIM of an eSIM profile package,
                                        such as easyims sim esim writes
      --epdg HOST                       the ePDG's name or address; without one,
                                        epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org
                                        from the IMSI, as phones look it up
      --ike-port N --natt-port N        if not 500 and 4500
      --mnc-len 2|3 --smsc NUMBER
      --port N                          the page's port on 127.0.0.1
      --listen ADDR                     the page's address instead: :: or 0.0.0.0 for
                                        other computers too (anyone with the link can
                                        use the phone; plain HTTP, so their browser
                                        needs this address marked secure for sound
                                        and video)
      --no-browser                      don't open the page
    The SIM and network options are saved, as in the page's settings.
    Careful: other users of this computer can see a command line while it
    runs, and your shell keeps it in its history.
  easyims-phone open            open the running phone in the browser
  easyims-phone status
  easyims-phone call NUMBER [--video]
  easyims-phone answer [--video]
  easyims-phone camera on|off   in a video call (on adds video to a call)
  easyims-phone hold on|off     puts the call on hold, or takes it off
  easyims-phone swap            to the call on hold; the one in front goes on hold
  easyims-phone merge           the calls that are up, into a conference
  easyims-phone hangup
  easyims-phone text NUMBER MESSAGE
  easyims-phone quit
  easyims-phone list            the phones on this computer, and which run

  --phone NAME                  with any command: another phone, with its own
                                SIM, settings, history and page. Without it,
                                the first phone. For example:
                                  easyims-phone --phone b start --imsi ...
                                  easyims-phone --phone b call 1001

Set it up (SIM and ePDG) in the browser, or with start's options.
For your own lab network only.
Not for emergency calls.";

/// How the command line finds the running phone. Private: the token controls the phone.
#[derive(serde::Serialize, serde::Deserialize)]
struct Running {
    port: u16,
    token: String,
    /// Where the command line finds it, when that isn't 127.0.0.1 (--listen).
    #[serde(default)]
    host: Option<std::net::IpAddr>,
}

impl Running {
    /// The address the command line connects to.
    fn addr(&self) -> std::net::SocketAddr {
        (self.host.unwrap_or([127, 0, 0, 1].into()), self.port).into()
    }
}

fn base() -> Result<PathBuf, String> {
    let d = directories::ProjectDirs::from("org", "easyims", "easyims-phone").ok_or("no home directory")?;
    Ok(d.config_dir().to_path_buf())
}

/// A phone's folder: the first phone's is the base, named ones are under phones/.
fn dir(name: Option<&str>) -> Result<PathBuf, String> {
    let Some(n) = name else { return base() };
    if n.is_empty() || n.len() > 32 || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("a phone's name is up to 32 letters, digits, - and _".into());
    }
    Ok(base()?.join("phones").join(n))
}

/// Every phone that has a folder, the first one as "".
fn phones() -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = vec![(String::new(), base()?)];
    if let Ok(rd) = std::fs::read_dir(base()?.join("phones")) {
        let mut named: Vec<_> = rd.flatten().filter(|e| e.path().is_dir()).map(|e| (e.file_name().to_string_lossy().into_owned(), e.path())).collect();
        named.sort();
        out.extend(named);
    }
    Ok(out)
}

fn running(dir: &Path) -> Option<Running> {
    serde_json::from_slice(&std::fs::read(dir.join("running.json")).ok()?).ok()
}

/// One API call to the running phone.
fn call_api(r: &Running, method: &str, path: &str, body: &serde_json::Value) -> Result<serde_json::Value, String> {
    let mut s = TcpStream::connect_timeout(&r.addr(), Duration::from_secs(2)).map_err(|_| "easyims-phone isn't running".to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(30))).ok();
    let b = if method == "POST" { body.to_string() } else { String::new() };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nX-Token: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
        r.addr(), r.token, b.len()
    );
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut out = String::new();
    s.read_to_string(&mut out).map_err(|e| e.to_string())?;
    let (head, body) = out.split_once("\r\n\r\n").ok_or("a broken answer")?;
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
    if !head.starts_with("HTTP/1.1 200") {
        return Err(v["error"].as_str().unwrap_or("refused").to_string());
    }
    Ok(v)
}

fn open_browser(url: &str) {
    let r = if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else if cfg!(windows) {
        std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", url]).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if r.is_err() {
        println!("Open this in a browser: {url}");
    }
}

fn url(r: &Running) -> String {
    format!("http://{}/#{}", r.addr(), r.token)
}

/// This computer's address towards others, for the link to give them: the one a socket would
/// use to reach `towards` (nothing is sent).
fn lan_address(towards: std::net::IpAddr) -> Option<std::net::IpAddr> {
    let probe: std::net::SocketAddr = if towards.is_ipv4() { "192.0.2.1:9".parse().unwrap() } else { "[2001:db8::1]:9".parse().unwrap() };
    let s = std::net::UdpSocket::bind(if towards.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    s.connect(probe).ok()?;
    Some(s.local_addr().ok()?.ip())
}

/// Applies SIM and network options to the saved settings, checked as the page checks them.
fn configure(dir: &Path, opts: &[(String, String)]) -> Result<(), String> {
    use easyims::phone::settings::Settings;
    let file = dir.join("settings.toml");
    let mut s = Settings::load(&file)?.unwrap_or_else(Settings::new);
    let port = |v: &str| v.parse::<u16>().ok().filter(|p| *p > 0).ok_or(format!("{v} isn't a port"));
    for (k, v) in opts {
        match k.as_str() {
            "--imsi" => {
                if *v != s.imsi {
                    s.sqn.clear(); // another SIM
                }
                s.imsi = v.trim().into();
            }
            "--ki" => s.ki = v.trim().to_lowercase(),
            "--opc" => s.opc = v.trim().to_lowercase(),
            "--epdg" => s.epdg = v.trim().into(),
            "--ike-port" => s.ike_port = port(v)?,
            "--natt-port" => s.natt_port = port(v)?,
            "--mnc-len" => s.mnc_len = v.parse().map_err(|_| "--mnc-len is 2 or 3")?,
            "--smsc" => s.smsc = v.trim().into(),
            _ => unreachable!(),
        }
    }
    if let Some(p) = s.problem() {
        return Err(p.into());
    }
    s.save(&file)
}

fn start(dir: PathBuf, named: bool, port: Option<u16>, listen: std::net::IpAddr, browser: bool, opts: &[(String, String)]) -> Result<(), String> {
    if let Some(r) = running(&dir).filter(|r| call_api(r, "GET", "/api/state?since=0", &serde_json::json!({})).is_ok()) {
        if !opts.is_empty() {
            return Err("it's already running: stop it with `easyims-phone quit` first, or change its settings in the page".into());
        }
        println!("easyims-phone is already running: {}", url(&r));
        if browser {
            open_browser(&url(&r));
        }
        return Ok(());
    }
    // the first phone tries to keep its page's address; the others take any free port
    let listener = TcpListener::bind((listen, port.unwrap_or(if named { 0 } else { 7464 })))
        .or_else(|e| if port.is_some() { Err(e) } else { TcpListener::bind((listen, 0)) })
        .map_err(|e| format!("can't listen on {listen}: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let remote = !listen.is_loopback();
    // the command line comes in by loopback, of the same kind when listening on all addresses
    let host = match listen {
        a if a == std::net::IpAddr::from([127, 0, 0, 1]) => None,
        std::net::IpAddr::V4(a) if a.is_unspecified() => None,
        std::net::IpAddr::V6(a) if a.is_unspecified() => Some(std::net::Ipv6Addr::LOCALHOST.into()),
        a => Some(a),
    };
    if !opts.is_empty() {
        configure(&dir, opts)?;
    }
    let r = Running { port, token: easyims::base::util::hex(&easyims::base::crypto::random::<16>()), host };
    easyims::phone::settings::write_private(&dir.join("running.json"), &serde_json::to_vec(&r).unwrap())?;
    let shared = state::load(dir.clone());
    state::connect(&shared);
    let (token, sh) = (r.token.clone(), shared.clone());
    std::thread::spawn(move || web::serve(listener, port, remote, token, sh));
    println!("easyims-phone is running: {}", url(&r));
    if remote {
        // on all addresses: this computer's IPv4 one, and IPv6 too when listening on ::
        let mine: Vec<std::net::IpAddr> = match listen {
            std::net::IpAddr::V6(a) if a.is_unspecified() => [lan_address([0, 0, 0, 0].into()), lan_address(listen)].into_iter().flatten().collect(),
            a if a.is_unspecified() => lan_address(a).into_iter().collect(),
            a => vec![a],
        };
        if mine.is_empty() {
            println!("From other computers: http://THIS-COMPUTER:{port}/#{}", r.token);
        }
        for a in mine {
            println!("From other computers: http://{}/#{}", std::net::SocketAddr::from((a, port)), r.token);
        }
        println!("Anyone with that link can use this phone, and plain HTTP crosses the network unencrypted.");
        println!("Browsers allow the microphone and camera only on secure pages: for call sound and video from");
        println!("another computer, mark this address as secure there, or use an SSH tunnel to 127.0.0.1 instead.");
    }
    println!("Not for emergency calls. Stop it with: easyims-phone quit");
    if browser {
        open_browser(&url(&r));
    }
    // until someone says quit
    let (lock, cv) = &*shared;
    let mut st = lock.lock().unwrap();
    while !st.quit {
        st = cv.wait_timeout(st, Duration::from_secs(1)).unwrap().0;
    }
    drop(st);
    std::thread::sleep(Duration::from_millis(800)); // time to sign out
    let _ = std::fs::remove_file(dir.join("running.json"));
    Ok(())
}

fn start_with(dir: PathBuf, named: bool, rest: &[&str]) -> Result<(), String> {
    const SIM: [&str; 8] = ["--imsi", "--ki", "--opc", "--epdg", "--ike-port", "--natt-port", "--mnc-len", "--smsc"];
    let (mut port, mut browser, mut opts) = (None, true, vec![]);
    let mut listen: std::net::IpAddr = [127, 0, 0, 1].into();
    let mut i = 0;
    while i < rest.len() {
        // --name value, or --name=value
        let (name, inline) = match rest[i].split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (rest[i], None),
        };
        let mut value = || -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            i += 1;
            rest.get(i).map(|v| v.to_string()).ok_or(format!("{name} needs a value"))
        };
        match name {
            "--no-browser" => browser = false,
            "--port" => port = Some(value()?.parse().map_err(|_| "--port needs a number")?),
            "--listen" => listen = value()?.trim_matches(['[', ']']).parse().map_err(|_| "--listen needs an address, such as :: or 0.0.0.0")?,
            n if SIM.contains(&n) => opts.push((n.to_string(), value()?)),
            "--der" => {
                let file = value()?;
                let der = std::fs::read(&file).map_err(|e| format!("{file}: {e}"))?;
                let card = easyims::sim::esim::read(&der).map_err(|e| format!("{file}: {e}"))?;
                opts.extend([("--imsi", card.imsi), ("--ki", card.ki), ("--opc", card.opc)].map(|(k, v)| (k.to_string(), v)));
                if let Some(l) = card.mnc_len {
                    opts.push(("--mnc-len".into(), l.to_string()));
                }
            }
            x => return Err(format!("unknown option {x}; see `easyims-phone help`")),
        }
        i += 1;
    }
    start(dir, named, port, listen, browser, &opts)
}

fn run(args: &[String]) -> Result<(), String> {
    let mut a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let mut name = None;
    if let Some(i) = a.iter().position(|x| *x == "--phone" || x.starts_with("--phone=")) {
        let v = match a[i].split_once('=') {
            Some((_, v)) => v,
            None => *a.get(i + 1).ok_or("--phone needs a name")?,
        };
        name = Some(v.to_string());
        a.drain(i..if a[i].contains('=') { i + 1 } else { i + 2 });
    }
    let named = name.is_some();
    let dir = dir(name.as_deref())?;
    let again = name.as_ref().map(|n| format!("easyims-phone --phone {n}")).unwrap_or("easyims-phone".into());
    let need = || running(&dir).ok_or(format!("that phone isn't running: start it with `{again}`"));
    let post = |path: &str, body: serde_json::Value| -> Result<serde_json::Value, String> { call_api(&need()?, "POST", path, &body) };
    match a[..] {
        [] => start(dir, named, None, [127, 0, 0, 1].into(), true, &[]),
        ["start", ref rest @ ..] => start_with(dir, named, rest),
        // options alone mean start
        [first, ..] if first.starts_with("--") && first != "--help" => start_with(dir, named, &a),
        ["list"] => {
            for (n, d) in phones()? {
                let n = if n.is_empty() { "(first)".to_string() } else { n };
                let state = running(&d).and_then(|r| call_api(&r, "GET", "/api/state?since=0", &serde_json::json!({})).ok());
                match state {
                    Some(v) => {
                        let number = v["number"].as_str().filter(|n| !n.is_empty()).map(|n| format!(", number {n}")).unwrap_or_default();
                        println!("{n:<12} {}{number}", v["status"].as_str().unwrap_or(""));
                    }
                    None => println!("{n:<12} not running"),
                }
            }
            Ok(())
        }
        ["open"] => {
            open_browser(&url(&need()?));
            Ok(())
        }
        ["status"] => {
            let v = call_api(&need()?, "GET", "/api/state?since=0", &serde_json::json!({}))?;
            let number = v["number"].as_str().filter(|n| !n.is_empty()).map(|n| format!(", number {n}")).unwrap_or_default();
            println!("{}{number}", v["status"].as_str().unwrap_or(""));
            if let Some(c) = v["call"].as_object() {
                println!("call: {} {}", c["state"].as_str().unwrap_or(""), c["number"].as_str().unwrap_or(""));
            }
            Ok(())
        }
        ["call", n] | ["call", n, "--video"] | ["call", "--video", n] => {
            let video = args.iter().any(|a| a == "--video");
            post("/api/dial", serde_json::json!({ "number": n, "video": video })).map(|_| println!("calling {n}"))
        }
        ["answer"] => post("/api/answer", serde_json::json!({})).map(|_| ()),
        ["answer", "--video"] => post("/api/answer", serde_json::json!({ "video": true })).map(|_| ()),
        ["camera", on @ ("on" | "off")] => post("/api/camera", serde_json::json!({ "on": on == "on" })).map(|_| ()),
        ["hold", on @ ("on" | "off")] => post("/api/hold", serde_json::json!({ "on": on == "on" })).map(|_| ()),
        ["hangup"] => post("/api/hangup", serde_json::json!({})).map(|_| ()),
        ["merge"] => post("/api/merge", serde_json::json!({})).map(|_| ()),
        ["swap"] => {
            // to the first call waiting on hold
            let view = call_api(&need()?, "GET", "/api/state?since=0", &serde_json::json!({}))?;
            let id = view["others"].as_array().into_iter().flatten().find(|c| c["state"] == "talking").and_then(|c| c["id"].as_u64()).ok_or("no call on hold")?;
            post("/api/swap", serde_json::json!({ "id": id })).map(|_| ())
        }
        ["text", n, ref words @ ..] if !words.is_empty() => {
            post("/api/text", serde_json::json!({ "to": n, "text": words.join(" ") })).map(|_| println!("sending"))
        }
        ["quit"] => post("/api/quit", serde_json::json!({})).map(|_| println!("stopping")),
        _ => {
            println!("{HELP}");
            Ok(())
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("easyims-phone: {e}");
        std::process::exit(1);
    }
}
