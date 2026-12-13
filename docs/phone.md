# easyims-phone design

A desktop Wi-Fi Calling phone for Windows, macOS and Linux. You give it a virtual SIM (IMSI, Ki, OPc) and an ePDG address. It connects over IKEv2, registers to IMS, and then works as a phone in the background: it makes and takes calls and sends and receives texts. It is meant for your own lab network, such as easyims.

## Pieces

```
browser page (127.0.0.1)  +  command line   src/bin/phone/web/, main.rs
   |  JSON API, long polling
web server, call sound, history             src/bin/phone/
   |  commands, events, 20 ms frames, H.264 pictures
runner thread                               src/phone/runner.rs   UDP socket, clock
   |  datagrams, time
Phone (sans-IO state machine)               src/phone/engine.rs   registration, calls, texts
   |- SIM: SQN check (Milenage is the server's)        sim.rs
   |- IKEv2 initiator + EAP-AKA                        ike.rs
   |- inner IPv6, TCP (smoltcp), sec-agree             net.rs
   |- SDP, RTP with AMR and AMR-WB (crate amr)         sdp.rs, rtp.rs
   |- H.264 in RTP, keyframe requests                  video.rs
   '- SMS: RP, TP, GSM 7-bit and UCS-2                 sms.rs
```

**Same shape as the server.** The phone is a state machine (`datagram in, time -> datagrams out, events out`); the runner is a thin shell with one UDP socket. Tests drive the same state machine against the easyims core with a fake clock, and a real-socket test runs it against a real easyims on localhost.

**Part of easyims.** The phone is a second program in the same crate (`easyims-phone`, built with `--features phone`) and uses the server's IKE messages, crypto, ESP, IP, SIP parser and SMS helpers. Its only extra libraries (sound, and finding the settings folder) are optional, so the server build doesn't change.

**A program in the background, used from a browser.** `easyims-phone` keeps the phone and the sound running and serves a page on 127.0.0.1. Closing the tab doesn't hang up or sign out. The same API serves the command line (`easyims-phone call 1002`, `text`, `answer`, `hangup`, `status`, `quit`). A web page looks the same everywhere and needs no window toolkit, which is why there's no native window.

**The page is locked to this computer and to its link.** The server listens on 127.0.0.1 only and refuses other Host names, so a website can't reach it by pointing its own name at 127.0.0.1. `easyims-phone start --listen ::` (or `0.0.0.0`, or one address) lets browsers on other computers in: it prints the links to give them, takes any Host name, since they reach it by whatever name they have, and the token is then the only lock, over plain HTTP. The WebSockets still take only the page's own origin. Browsers allow the microphone, camera and WebCodecs on secure pages only, which an `http://` address on the network isn't: for call sound and video from another computer, mark the address as secure in that browser (Chrome: `chrome://flags/#unsafely-treat-insecure-origin-as-secure`), or skip `--listen` and use an SSH tunnel to 127.0.0.1, which is secure as it is. Every API call needs the token in the link that `easyims-phone` prints and opens (`running.json`, mode 0600, is how the command line finds it). Writes must be JSON, which other sites can't send without permission. The page can't read Ki or OPc back. Everything shown from the network is inserted as text, never as HTML. The test phone in `tests/ue/` still shares nothing with either: a bug in shared code shows up there.

**All IPsec in userspace.** ESP goes in UDP 4500 from the start (the phone pretends to be behind a NAT), so no kernel IPsec, TUN device or administrator rights are needed on any system.

**Codecs in Rust.** easyims doesn't transcode, and real phones speak AMR-WB and AMR, so the phone does too, with the `amr` crate: a port of opencore-amr and vo-amrwbenc, bit-exact with them. Offers: AMR-WB then AMR, each bandwidth-efficient and octet-aligned, plus telephone-event.

## Behaviour

- **ePDG:** as set, or, left empty, the home network's by name, as phones find it (TS 23.003 19.4.2.9): `epdg.epc.mnc<MNC>.mcc<MCC>.pub.3gppnetwork.org` from the IMSI, the MNC in three digits (`epdg.epc.mnc001.mcc001.pub.3gppnetwork.org` for 001/01). The name has to resolve to easyims: easyims prints the name it expects when it starts.
- **Tunnel:** IKEv2 with EAP-AKA, DH group 19 first (14 and 31 if asked), AES-CBC with HMAC-SHA1/SHA-256, RFC 7383 fragments. NAT-T keepalives every 20 s; a DPD of our own when the ePDG has been silent for 2 minutes. If the tunnel fails, it reconnects with backoff: 2 s, doubling to 5 minutes.
- **Trust:** the ePDG proves itself through EAP-AKA (the MSK-based AUTH), like any phone with a lab SIM. Its certificate is not checked against a CA; that is fine for a lab and wrong for anything else.
- **Registration:** IMS-AKA (AKAv1-MD5) with sec-agree (hmac-sha-1-96 with aes-cbc or null). Refreshed at half the granted time; a 401 starts a new challenge and new inner SAs. The phone number comes from P-Associated-URI.
- **SIP transport:** UDP, or TCP for messages over 1300 bytes (RFC 3261 18.1.1); requests from the network are accepted on both.
- **Calls:** up to four at once, one in front with the sound; the others are on hold or ringing. A call that comes in during another rings beside it (call waiting): answering it puts the one in front on hold. Dialling during a call puts it on hold first. **Swap** brings a call on hold to the front and holds the other; **End** ends one call of several. When the call in front ends, the next comes forward, still on hold until **Resume**. On the command line, `easyims-phone swap`. A fifth call is busy (486). **Merge**, with two calls up or more, makes them one conference (TS 24.147): the phone calls the conference factory (`sip:mmtel@conf-factory.<home domain>`), and REFERs each call to the conference with Replaces; easyims ends the old calls as they join. `easyims-phone merge` on the command line. PRACK for reliable provisional responses. As callee it supports preconditions (RFC 3312), because IMS phones often require them: on Wi-Fi our local resources are always ready. As caller it doesn't offer them. Re-INVITE and UPDATE get the same media. CANCEL and BYE both ways. In a call, **Mute** silences the microphone (packets still flow, so the call doesn't look dead), and **Keypad** sends 0-9, * and # as RFC 4733 telephone-events in place of speech, 100 ms each, when the other side offered telephone-event; typing digits does the same. **Hold** puts the call on hold with a re-INVITE (TS 24.610: our sound `sendonly`, or `inactive` when they hold it too, and no video either way) and **Resume** takes it off; on hold our microphone and camera go nowhere and nothing is played. When the other phone holds the call, the screen says so; `easyims-phone hold on|off` does the same from the command line. **Music** plays a sound file into the call in place of the microphone (and quietly on our own speaker), until it ends or **Stop music** is tapped: whatever the browser can decode, such as MP3, AAC, WAV, FLAC or Ogg. The browser mixes it to mono and resamples it to 32 kHz itself, so it's a way to hear what a codec does to music; **Mute** doesn't stop it, and the microphone stays muted when it ends.
- **Codecs:** EVS (in a phone built with it, below), AMR-WB and AMR, offered in that order; the other phone picks. Answering, the phone takes the first of the other phone's that it has. Settings, **Voice**, turns each off: with only AMR on, a call is narrowband, as with a phone that has nothing else. EVS (TS 26.445): compact payloads, header-full when the other side asks for `hf-only=1` or sends them; 13.2 kbit/s when the other side allows it (else the best it allows up to 24.4), and as wide as it takes, up to super-wideband; no DTX, no channel-aware mode. AMR-WB at 12.65 kbit/s and AMR at 12.2, within their `mode-set`.
- **Audio:** 20 ms frames, a jitter buffer of 60 ms that grows to 200 ms when packets are late, loss concealment by the codec. Sound inside the phone is 32 kHz, which EVS takes as it is; for AMR-WB (16 kHz) and AMR (8 kHz) it's halved and doubled through a half-band filter. Microphone and speaker are the browser's: the page sends 20 ms frames of 32 kHz sound over a WebSocket and plays what comes back, resampled in an AudioWorklet. So the browser follows headsets and default devices changing mid-call, and cancels echo. A call has sound only while the phone's page is open; with it open in several tabs, the newest one has the sound. A call that starts without a click in the page (from the command line, say) may need a tap on **Tap here for sound**, since browsers play sound only after one.
- **Video:** H.264 (RFC 6184, packetization-mode 1), one video stream beside the audio. The browser does the pictures: it takes the camera, encodes and decodes with WebCodecs, and swaps access units with the phone over a second WebSocket. The phone only cuts them into packets of at most 1100 bytes (well inside the tunnel's 1280) and puts theirs back together. It offers Constrained Baseline at level 3.0, and answers with no more than that, so the other phone sends at most 720x576; at 3.1 a Xiaomi (Snapdragon 8 Gen 2) sent 1280x720 at 30 fps, and its encoder jammed for good after 16 dropped camera frames, 20 to 60 s into each call. It sends within the level the other side asks for: 640x480 at 15 frames a second, less at lower levels. A lost packet means no pictures until the next keyframe, which it asks for with an RTCP PLI; when the other side asks (PLI or FIR) the page sends one, and one every 4 seconds anyway. It takes the 3GPP orientation extension (CVO) and turns their pictures upright.
  - **Video calls:** **Video call** on the keypad offers video. An incoming video call can be answered with video or without; without, the video is refused, in the answer or, if an answer went early with preconditions, in a re-INVITE once the call is up.
  - **In a call:** **Video** and **Stop video** turn our camera on and off with a re-INVITE (sending, or only receiving). On adds video to a voice call. When the other side adds video, its pictures are shown at once, but our camera stays off until **Video** is tapped.
  - On the command line: `easyims-phone call NUMBER --video`, `answer --video`, `camera on|off`.
  - **On the screen:** the other side's picture fills the window, letterboxed, with ours in a corner; in the top left, each side's size, frames a second and bit rate. After 4 seconds without the mouse, a touch or a key, the buttons and text fade out and only the video is left; any of those brings them back.
  - **Picture size:** Settings, **Largest picture**: 640 × 480 (the usual), 1280 × 720 or 320 × 240. It's the most the other phone may send us (the H.264 level we offer and answer with: 3.0, 3.1 or 1.3) and the most we send. HD needs both phones to allow it, and some phones stall at HD (above).
  - **How much video to take:** 960 kbit/s (`b=AS` in our SDP: the other phone sends no more). `video_kbps = 512` in `settings.toml`, with the phone stopped, asks for less, for a phone whose uplink can't keep up. `no_report_blocks = true` leaves the report blocks (what we receive: loss, jitter, timing) out of our RTCP, to see whether a phone reacts to them.
- **Conferences (easyims):** easyims is the conference focus for merged calls, from easyims-phone or any phone that merges the IMS way (iPhones do; others may need a carrier setting for the conference factory URI). Each call REFERred to it is taken over in the middle: the other phone gets an UPDATE that points its sound at easyims's mixer, on the port it already used, so it needs nothing special and an LTE phone's bearer still fits; the merging phone's old call ends with a BYE, as if the other phone had joined with Replaces. The mixer sends each member the others' sound in that member's own codec: AMR, AMR-WB, or EVS when easyims is built with it (`--features evs`). Up to six in a conference. It has sound only: video is refused (TS 24.147 allows video conferences, but mixing pictures is out of scope). Who is in it goes to conference event subscribers (RFC 4575). When the host hangs up, the conference ends.
- **Texts:** SMS over IP (TS 24.341): RP-DATA with SMS-SUBMIT, GSM 7-bit or UCS-2, long texts split and joined with concatenation headers. Incoming texts are acknowledged with RP-ACK after they are saved.
- **Not supported:** emergency calls and numbers (refused before anything is sent), video codecs other than H.264, conference, supplementary services, MMS and RCS (they would need an MMSC and RCS support in easyims too).

## Settings and secrets

`settings.toml` in the user's config directory (`~/Library/Application Support/easyims-phone`, `$XDG_CONFIG_HOME/easyims-phone`, `%APPDATA%\easyims-phone`). It holds Ki and OPc, so it is created mode 0600 on Unix; on Windows it relies on the per-user profile directory's permissions. The SIM's SQN is saved there too, before each answer, as a real SIM would keep it. Keys are never logged or shown again after they are entered. Texts and the call log live beside it, also 0600.

Each phone named with `--phone NAME` has a folder of its own in `phones/NAME` under that directory, with its own settings, SIM, SQN, texts and call log. It runs as a separate process with its own page on its own port: the first phone's page tries port 7464, and named phones take any free port. `running.json` in each folder tells the command line where that phone's page is. Each phone's sound goes through its own page.

## Building

```
cargo build --release --features phone --bin easyims-phone
```

No sound or video libraries are needed on any system: the browser asks for the microphone the first time a call starts, and for the camera the first time it's to send video. Video needs a browser with WebCodecs and an H.264 encoder, such as a current Chrome, Edge, Safari or Firefox.

### EVS

EVS is off unless it's asked for. easyims doesn't include it: its code is 3GPP's reference code (TS 26.442, ETSI's copyright, and EVS is covered by patents), so check its licence before giving builds to anyone. `evs/fetch.sh` downloads a pinned release from 3GPP (checking its SHA-256) into `evs/3gpp`, which git ignores; the build compiles it with a C compiler:

```
evs/fetch.sh
cargo build --release --features evs --bin easyims-phone
```

`EVS_SRC=/path/to/c-code` uses a copy of your own instead. Without either, `--features evs` stops with a message saying so; builds without it, and the releases, have no EVS. `cargo test -p evs` checks the codec; its encoder and decoder give the same bits and samples as 3GPP's own `EVS_cod` and `EVS_dec` at 7.2 to 64 kbit/s, wideband and super-wideband.

`easyims-phone start --no-browser` starts it without opening a page, for starting at login.

The SIM and ePDG can be given on the command line instead of in the page, and are saved like the page's settings:

```
easyims-phone start --imsi 001010000000001 --ki KI --opc OPC --epdg 192.0.2.10
```

Or take the SIM from an eSIM profile package, such as `easyims sim esim` writes: `--der 1001.der` in place of `--imsi`, `--ki` and `--opc` (it must use Milenage). The settings page can load one too, with **Load an eSIM profile (.der)**: the phone reads the IMSI, Ki, OPc and MNC length from it and keeps them, and the keys never go back to the page. Also `--ike-port`, `--natt-port`, `--mnc-len` and `--smsc`. Keys on a command line are visible to other users of the computer while it runs, and stay in the shell's history.

## Testing

- The engine against the easyims core in-process: register, call both ways, sound in both directions through AMR-WB and AMR (and EVS, built with it), hang-ups, texts both ways (long and Unicode), lost packets, tunnel restart. Video calls: pictures both ways through the server's relay, keyframe requests, video added to a voice call and taken away, a video call answered without video (also after an early answer, against the test phone).
- Against the test phone in `tests/ue/`, which behaves like an IMS phone: preconditions, PRACK, UPDATE, reliable 180 with an answer.
- The real runner against a real easyims on localhost.
- The codecs against vectors from the C reference.
- Parsers (SIP, SDP, RTP, SMS, IKE) with random input: never panic.

The page was checked in headless Chrome, light and dark, wide and narrow. Call sound was checked with headless Chrome's fake microphone: its beeps reached the other phone through the page's WebSocket, the network and the server. Hearing the other side in a real browser can only be tried by hand. Video was checked the same way, with headless Chrome's fake camera on two phones' pages: a video call, the camera off and on again, and a voice call turned into a video call, each page showing the other's pictures.
