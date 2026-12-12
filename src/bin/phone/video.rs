//! Call video through the page. The browser has the camera, the screen and the codec
//! (WebCodecs): it sends H.264 access units and gets theirs back, over a WebSocket of its own.
//! Binary messages:
//!
//! - page to phone: 1, when the picture was taken (µs, u64 little-endian), then the access unit
//!   (Annex B); 2: decoding failed, ask the other side for a keyframe; or 3 and a line of text
//!   for the log (the codecs it chose, errors, how many pictures it showed).
//! - phone to page: 1, keyframe or not (1 or 0), the rotation to show it upright (clockwise
//!   degrees, u16 little-endian), then the access unit; or 2: send a keyframe.
//!
//! The newest page to connect is the one that's used; an older one is let go.

use crate::audio::{accept, read_frame, write_frame};
use crate::state::Shared;
use easyims::phone::runner::Command;
use easyims::phone::video::Out;
use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;

/// The biggest picture the page may send.
const MAX: usize = 4 << 20;

pub fn serve(mut s: TcpStream, key: &str, shared: Shared) {
    let head = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept(key)
    );
    if s.write_all(head.as_bytes()).is_err() {
        return;
    }
    let me = {
        let mut st = shared.0.lock().unwrap();
        st.viewer += 1;
        st.viewer
    };
    let Ok(mut reader) = s.try_clone() else { return };
    let sh = shared.clone();
    // the camera: pictures from the page, to the call
    let camera = std::thread::spawn(move || {
        while let Some((op, data)) = read_frame(&mut reader, MAX) {
            match op {
                2 => {
                    let st = sh.0.lock().unwrap();
                    if st.viewer != me {
                        return;
                    }
                    match data.first() {
                        Some(1) if data.len() > 9 => {
                            let micros = u64::from_le_bytes(data[1..9].try_into().unwrap());
                            if let Some((tx, _)) = &st.video {
                                let _ = tx.try_send((data[9..].to_vec(), micros));
                            }
                        }
                        Some(2) => {
                            st.send(Command::KeyFrame);
                        }
                        Some(3) => {
                            let text: String = String::from_utf8_lossy(&data[1..]).chars().filter(|c| !c.is_control()).take(300).collect();
                            easyims::log!("page: {text}");
                        }
                        _ => {}
                    }
                }
                8 => return,
                _ => {}
            }
        }
    });
    // the screen: their pictures, to the page
    s.set_write_timeout(Some(Duration::from_secs(2))).ok();
    while !camera.is_finished() {
        let rx = {
            let st = shared.0.lock().unwrap();
            if st.viewer != me {
                break;
            }
            st.video.as_ref().map(|m| m.1.clone())
        };
        let Some(rx) = rx else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let o = rx.lock().unwrap().recv_timeout(Duration::from_millis(100));
        let msg = match o {
            Ok(Out::Frame { data, key, rotation }) => [&[1, key as u8][..], &rotation.to_le_bytes(), &data].concat(),
            Ok(Out::KeyFrame) => vec![2],
            Err(_) => continue,
        };
        if write_frame(&mut s, 2, &msg).is_err() {
            break;
        }
    }
    let _ = write_frame(&mut s, 8, &[]);
    let _ = s.shutdown(std::net::Shutdown::Both);
}
