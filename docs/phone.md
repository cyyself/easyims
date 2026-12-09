# easyims-phone design

A desktop Wi-Fi Calling phone for Windows, macOS and Linux. You give it a virtual SIM (IMSI, Ki, OPc) and an ePDG address. It connects over IKEv2, registers to IMS, and then works as a phone in the background: it makes and takes calls and sends and receives texts. It is meant for your own lab network, such as easyims.

## Pieces

```
browser page (127.0.0.1)  +  command line   src/bin/phone/web/, main.rs
   |  JSON API, long polling
web server, call sound, history             src/bin/phone/
   |  commands, events, 20 ms frames
runner thread                               src/phone/runner.rs   UDP socket, clock
   |  datagrams, time
Phone (sans-IO state machine)               src/phone/engine.rs   registration, calls, texts
   |- SIM: SQN check (Milenage is the server's)        sim.rs
   |- IKEv2 initiator + EAP-AKA                        ike.rs
   |- inner IPv6, TCP (smoltcp), sec-agree             net.rs
   |- SDP, RTP with AMR and AMR-WB (crate amr)         sdp.rs, rtp.rs
   '- SMS: RP, TP, GSM 7-bit and UCS-2                 sms.rs
```

**Same shape as the server.** The phone is a state machine (`datagram in, time -> datagrams out, events out`); the runner is a thin shell with one UDP socket. Tests drive the same state machine against the easyims core with a fake clock, and a real-socket test runs it against a real easyims on localhost.

**Part of easyims.** The phone is a second program in the same crate (`easyims-phone`, built with `--features phone`) and uses the server's IKE messages, crypto, ESP, IP, SIP parser and SMS helpers. Its only extra libraries (sound, and finding the settings folder) are optional, so the server build doesn't change.

**A program in the background, used from a browser.** `easyims-phone` keeps the phone and the sound running and serves a page on 127.0.0.1. Closing the tab doesn't hang up or sign out. The same API serves the command line (`easyims-phone call 1002`, `text`, `answer`, `hangup`, `status`, `quit`). A web page looks the same everywhere and needs no window toolkit, which is why there's no native window.

**The page is locked to this computer and to its link.** The server listens on 127.0.0.1 only and refuses other Host names, so a website can't reach it by pointing its own name at 127.0.0.1. Every API call needs the token in the link that `easyims-phone` prints and opens (`running.json`, mode 0600, is how the command line finds it). Writes must be JSON, which other sites can't send without permission. The page can't read Ki or OPc back. Everything shown from the network is inserted as text, never as HTML. The test phone in `tests/ue/` still shares nothing with either: a bug in shared code shows up there.

**All IPsec in userspace.** ESP goes in UDP 4500 from the start (the phone pretends to be behind a NAT), so no kernel IPsec, TUN device or administrator rights are needed on any system.

**Codecs in Rust.** easyims doesn't transcode, and real phones speak AMR-WB and AMR, so the phone does too, with the `amr` crate: a port of opencore-amr and vo-amrwbenc, bit-exact with them. Offers: AMR-WB then AMR, each bandwidth-efficient and octet-aligned, plus telephone-event.

## Behaviour

- **Tunnel:** IKEv2 with EAP-AKA, DH group 19 first (14 and 31 if asked), AES-CBC with HMAC-SHA1/SHA-256, RFC 7383 fragments. NAT-T keepalives every 20 s; a DPD of our own when the ePDG has been silent for 2 minutes. If the tunnel fails, it reconnects with backoff: 2 s, doubling to 5 minutes.
- **Trust:** the ePDG proves itself through EAP-AKA (the MSK-based AUTH), like any phone with a lab SIM. Its certificate is not checked against a CA; that is fine for a lab and wrong for anything else.
- **Registration:** IMS-AKA (AKAv1-MD5) with sec-agree (hmac-sha-1-96 with aes-cbc or null). Refreshed at half the granted time; a 401 starts a new challenge and new inner SAs. The phone number comes from P-Associated-URI.
- **SIP transport:** UDP, or TCP for messages over 1300 bytes (RFC 3261 18.1.1); requests from the network are accepted on both.
- **Calls:** one at a time; another incoming call is busy (486). PRACK for reliable provisional responses. As callee it supports preconditions (RFC 3312), because IMS phones often require them: on Wi-Fi our local resources are always ready. As caller it doesn't offer them. Re-INVITE and UPDATE get the same media. CANCEL and BYE both ways. In a call, **Mute** silences the microphone (packets still flow, so the call doesn't look dead), and **Keypad** sends 0-9, * and # as RFC 4733 telephone-events in place of speech, 100 ms each, when the other side offered telephone-event; typing digits does the same.
- **Audio:** 20 ms frames, a jitter buffer of 60 ms that grows to 200 ms when packets are late, loss concealment by the codec. Microphone and speaker are the browser's: the page sends 20 ms frames of 16 kHz sound over a WebSocket and plays what comes back, resampled in an AudioWorklet. So the browser follows headsets and default devices changing mid-call, and cancels echo. A call has sound only while the phone's page is open; with it open in several tabs, the newest one has the sound. A call that starts without a click in the page (from the command line, say) may need a tap on **Tap here for sound**, since browsers play sound only after one.
- **Texts:** SMS over IP (TS 24.341): RP-DATA with SMS-SUBMIT, GSM 7-bit or UCS-2, long texts split and joined with concatenation headers. Incoming texts are acknowledged with RP-ACK after they are saved.
- **Not supported:** emergency calls and numbers (refused before anything is sent), video, conference, supplementary services, MMS and RCS (they would need an MMSC and RCS support in easyims too).

## Settings and secrets

`settings.toml` in the user's config directory (`~/Library/Application Support/easyims-phone`, `$XDG_CONFIG_HOME/easyims-phone`, `%APPDATA%\easyims-phone`). It holds Ki and OPc, so it is created mode 0600 on Unix; on Windows it relies on the per-user profile directory's permissions. The SIM's SQN is saved there too, before each answer, as a real SIM would keep it. Keys are never logged or shown again after they are entered. Texts and the call log live beside it, also 0600.

Each phone named with `--phone NAME` has a folder of its own in `phones/NAME` under that directory, with its own settings, SIM, SQN, texts and call log. It runs as a separate process with its own page on its own port: the first phone's page tries port 7464, and named phones take any free port. `running.json` in each folder tells the command line where that phone's page is. Each phone's sound goes through its own page.

## Building

```
cargo build --release --features phone --bin easyims-phone
```

No sound libraries are needed on any system: the browser asks for the microphone the first time a call starts.

`easyims-phone start --no-browser` starts it without opening a page, for starting at login.

The SIM and ePDG can be given on the command line instead of in the page, and are saved like the page's settings:

```
easyims-phone start --imsi 001010000000001 --ki KI --opc OPC --epdg 192.0.2.10
```

Or take the SIM from an eSIM profile package, such as `easyims sim esim` writes: `--der 1001.der` in place of `--imsi`, `--ki` and `--opc` (it must use Milenage). The settings page can load one too, with **Load an eSIM profile (.der)**: the phone reads the IMSI, Ki, OPc and MNC length from it and keeps them, and the keys never go back to the page. Also `--ike-port`, `--natt-port`, `--mnc-len` and `--smsc`. Keys on a command line are visible to other users of the computer while it runs, and stay in the shell's history.

## Testing

- The engine against the easyims core in-process: register, call both ways, sound in both directions through AMR-WB and AMR, hang-ups, texts both ways (long and Unicode), lost packets, tunnel restart.
- Against the test phone in `tests/ue/`, which behaves like an IMS phone: preconditions, PRACK, UPDATE, reliable 180 with an answer.
- The real runner against a real easyims on localhost.
- The codecs against vectors from the C reference.
- Parsers (SIP, SDP, RTP, SMS, IKE) with random input: never panic.

The page was checked in headless Chrome, light and dark, wide and narrow. Call sound was checked with headless Chrome's fake microphone: its beeps reached the other phone through the page's WebSocket, the network and the server. Hearing the other side in a real browser can only be tried by hand.
