//! Call audio through the page. The browser has the microphone and the speaker: it copes with
//! headsets coming and going, and cancels echo. It sends 20 ms frames of 16 kHz sound (320
//! samples, little-endian i16) over a WebSocket, and plays the frames that come back. The
//! newest page to connect is the one that's heard; an older one is let go.

use crate::state::Shared;
use base64::prelude::{Engine, BASE64_STANDARD as B64};
use easyims::phone::rtp::FRAME;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// The answer to a WebSocket handshake's key (RFC 6455).
pub fn accept(key: &str) -> String {
    B64.encode(easyims::base::crypto::sha1(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes()))
}

/// Runs one page's audio until it goes, or a newer page takes over.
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
        st.listener += 1;
        st.listener
    };
    let Ok(mut reader) = s.try_clone() else { return };
    let sh = shared.clone();
    // the microphone: frames from the page, to the call
    let mic = std::thread::spawn(move || {
        while let Some((op, data)) = read_frame(&mut reader, 4096) {
            match op {
                2 => {
                    let Some(f) = frame(&data) else { continue };
                    let st = sh.0.lock().unwrap();
                    if st.listener != me {
                        return;
                    }
                    if let Some((tx, _)) = &st.media {
                        let _ = tx.try_send(f);
                    }
                }
                8 => return,
                _ => {}
            }
        }
    });
    // the speaker: the call's frames, to the page
    s.set_write_timeout(Some(Duration::from_secs(2))).ok();
    while !mic.is_finished() {
        let rx = {
            let st = shared.0.lock().unwrap();
            if st.listener != me {
                break;
            }
            st.media.as_ref().map(|m| m.1.clone())
        };
        let Some(rx) = rx else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let f = rx.lock().unwrap().recv_timeout(Duration::from_millis(100));
        if let Ok(f) = f {
            let bytes: Vec<u8> = f.iter().flat_map(|x| x.to_le_bytes()).collect();
            if write_frame(&mut s, 2, &bytes).is_err() {
                break;
            }
        }
    }
    let _ = write_frame(&mut s, 8, &[]);
    let _ = s.shutdown(std::net::Shutdown::Both);
}

/// 20 ms of sound from the page's bytes.
fn frame(data: &[u8]) -> Option<[i16; FRAME]> {
    if data.len() != FRAME * 2 {
        return None;
    }
    let mut f = [0i16; FRAME];
    for (s, c) in f.iter_mut().zip(data.chunks(2)) {
        *s = i16::from_le_bytes([c[0], c[1]]);
    }
    Some(f)
}

/// One message from the browser: opcode and payload. None when it's gone, or sends what a
/// browser wouldn't (unmasked or fragmented frames), or more than `max` bytes.
pub fn read_frame(r: &mut impl Read, max: usize) -> Option<(u8, Vec<u8>)> {
    let mut h = [0u8; 2];
    r.read_exact(&mut h).ok()?;
    let len = match h[1] & 0x7f {
        126 => {
            let mut b = [0u8; 2];
            r.read_exact(&mut b).ok()?;
            u16::from_be_bytes(b) as usize
        }
        127 => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b).ok()?;
            usize::try_from(u64::from_be_bytes(b)).ok()?
        }
        n => n as usize,
    };
    if h[0] & 0x80 == 0 || h[1] & 0x80 == 0 || len > max {
        return None;
    }
    let mut mask = [0u8; 4];
    r.read_exact(&mut mask).ok()?;
    let mut data = vec![0; len];
    r.read_exact(&mut data).ok()?;
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Some((h[0] & 15, data))
}

pub fn write_frame(w: &mut impl Write, op: u8, data: &[u8]) -> std::io::Result<()> {
    let mut f = vec![0x80 | op];
    if data.len() < 126 {
        f.push(data.len() as u8);
    } else if data.len() <= 0xffff {
        f.push(126);
        f.extend((data.len() as u16).to_be_bytes());
    } else {
        f.push(127);
        f.extend((data.len() as u64).to_be_bytes());
    }
    f.extend(data);
    w.write_all(&f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake() {
        // RFC 6455's example
        assert_eq!(accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn frames() {
        let samples: Vec<u8> = (0..FRAME as i16).flat_map(|x| (x * 3).to_le_bytes()).collect();
        // as a browser sends it: masked
        let mask = [1, 2, 3, 4];
        let mut wire = vec![0x82, 0x80 | 126];
        wire.extend((samples.len() as u16).to_be_bytes());
        wire.extend(mask);
        wire.extend(samples.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        let (op, data) = read_frame(&mut &wire[..], 4096).unwrap();
        assert_eq!(op, 2);
        assert_eq!(frame(&data).unwrap()[5], 15);
        // unmasked, too big, or cut short: refused
        let mut plain = vec![0x82, 126];
        plain.extend((samples.len() as u16).to_be_bytes());
        plain.extend(&samples);
        assert!(read_frame(&mut &plain[..], 4096).is_none());
        assert!(read_frame(&mut &[0x82u8, 0xff, 0, 0, 0, 0, 0, 0, 0x10, 1][..], 4096).is_none());
        assert!(read_frame(&mut &wire[..], 100).is_none());
        for n in 0..wire.len() {
            assert!(read_frame(&mut &wire[..n], 4096).is_none());
        }
        assert!(frame(&[0; 10]).is_none());
        // and what we send
        let mut out = vec![];
        write_frame(&mut out, 2, &samples).unwrap();
        assert_eq!((out[0], out[1], out.len()), (0x82, 126, 4 + samples.len()));
        // a big picture: 64-bit length, both ways
        let big = vec![7u8; 70000];
        let mut out = vec![];
        write_frame(&mut out, 2, &big).unwrap();
        assert_eq!((out[1], out.len()), (127, 10 + big.len()));
        let mut wire = vec![0x82, 0x80 | 127];
        wire.extend((big.len() as u64).to_be_bytes());
        wire.extend([0; 4]);
        wire.extend(&big);
        assert_eq!(read_frame(&mut &wire[..], 1 << 20).unwrap().1, big);
    }
}
