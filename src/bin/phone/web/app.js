// easyims phone: the page. Everything from the network is put in with textContent, never as HTML.
"use strict";

const token = location.hash.slice(1);
const $ = (id) => document.getElementById(id);
let state = null;
const query = new URLSearchParams(location.search);
let tab = query.get("tab") || localStorage.getItem("tab") || "keypad";
let chat = query.get("chat"); // the open conversation's number, or "" for a new one
let formFilled = false;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

async function api(path, body) {
  const r = await fetch("/api/" + path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "X-Token": token, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({ error: "no answer" }));
  if (r.status === 403) $("locked").hidden = false;
  if (!r.ok) throw new Error(j.error || "failed");
  return j;
}

function toast(text) {
  const t = $("toast");
  t.textContent = text;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), 3500);
}

async function act(path, body) {
  try {
    show(await api(path, body || {}));
  } catch (e) {
    toast(e.message);
  }
}

// the other calls, beside the one in front: on hold (swap to it, or end it), or ringing
// (answering puts the one in front on hold)
function renderOthers() {
  const box = $("call-others");
  const others = state.others || [];
  box.hidden = others.length === 0;
  box.replaceChildren(...others.map((o) => {
    const row = el("div", "other");
    const what = o.incoming && o.state === "ringing" ? "is calling you" : o.state !== "talking" ? "calling…" : o.held_by_them && !o.held ? "holds the call" : "on hold";
    row.append(el("span", "who", o.number), el("span", "what", what));
    const button = (label, cls, f) => {
      const b = el("button", "small " + cls, label);
      b.addEventListener("click", f);
      row.append(b);
    };
    if (o.incoming && o.state === "ringing") {
      button("Answer", "go", () => { audioContext(); act("answer", { video: false, id: o.id }); });
      button("Decline", "stop", () => act("hangup", { id: o.id }));
    } else {
      if (o.state === "talking" && o.id != null) button("Swap", "go", () => act("swap", { id: o.id }));
      if (o.id != null) button("End", "stop", () => act("hangup", { id: o.id }));
    }
    return row;
  }));
}

// ---- small helpers

const palette = ["#1f7aff", "#22b363", "#f59e0b", "#ef4444", "#8b5cf6", "#06b6d4", "#ec4899", "#14b8a6"];
function avatar(e, number) {
  let h = 0;
  for (const c of number) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  e.style.background = palette[h % palette.length];
  e.textContent = number.replace(/\D/g, "").slice(-2) || "#";
}

function when(ms) {
  const d = new Date(ms), now = new Date();
  const time = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  if (d.toDateString() === now.toDateString()) return time;
  const y = new Date(now); y.setDate(now.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return "Yesterday";
  return d.toLocaleDateString([], { month: "short", day: "numeric" });
}

function day(ms) {
  const d = new Date(ms);
  return d.toDateString() === new Date().toDateString() ? "Today" : d.toLocaleDateString([], { weekday: "long", month: "long", day: "numeric" });
}

function clock(s) {
  s = Math.max(0, Math.floor(s));
  return String(Math.floor(s / 60)).padStart(2, "0") + ":" + String(s % 60).padStart(2, "0");
}

const ICON_IN = '<svg viewBox="0 0 24 24"><path d="M20 5.4 18.6 4 7 15.6V9H5v10h10v-2H8.4z"/></svg>';
const ICON_OUT = '<svg viewBox="0 0 24 24"><path d="M9 5v2h6.6L4 18.6 5.4 20 17 8.4V15h2V5z"/></svg>';

// ---- tabs

function setTab(t) {
  tab = t;
  localStorage.setItem("tab", t);
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === t));
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === t));
  if (t === "keypad") $("number").focus();
  if (t === "messages" && chat) markRead();
}
document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => setTab(b.dataset.tab)));

// ---- keypad

const KEYS = [["1", ""], ["2", "ABC"], ["3", "DEF"], ["4", "GHI"], ["5", "JKL"], ["6", "MNO"], ["7", "PQRS"], ["8", "TUV"], ["9", "WXYZ"], ["*", ""], ["0", "+"], ["#", ""]];
for (const [k, letters] of KEYS) {
  const b = el("button", "key");
  b.append(el("b", "", k), el("small", "", letters));
  let held;
  b.addEventListener("pointerdown", () => { held = setTimeout(() => { held = null; if (k === "0") type("+"); }, 600); });
  b.addEventListener("click", () => { if (held !== null) type(k); clearTimeout(held); });
  $("keys").append(b);
}
function type(k) {
  $("number").value += k;
  $("number").focus();
}
$("back").addEventListener("click", () => { $("number").value = $("number").value.slice(0, -1); });
$("number").addEventListener("keydown", (e) => { if (e.key === "Enter") dial($("number").value); });
$("call").addEventListener("click", () => dial($("number").value));
$("video-call").addEventListener("click", () => dial($("number").value, true));

function dial(n, video) {
  n = n.trim();
  if (!n) return;
  audioContext(); // a click: the browser lets sound start now
  act("dial", { number: n, video: !!video });
}

// ---- call sound: the browser has the microphone and speaker, and the phone gets and gives
// 20 ms frames over a WebSocket. The browser follows headsets coming and going, and cancels echo.

let ctx = null, sound = null, soundStarting = false, soundError = "";

// made or woken on a click: browsers play sound only after one
function audioContext() {
  if (!ctx) {
    ctx = new AudioContext();
    ctx.onstatechange = () => state && renderCall();
  }
  if (ctx.state === "suspended") ctx.resume();
  return ctx;
}

async function startSound() {
  soundStarting = true;
  try {
    const c = audioContext();
    if (!c.audioWorklet) throw new Error("this browser can't process sound");
    if (!c.easyims) {
      await c.audioWorklet.addModule("/worklet.js");
      c.easyims = true;
    }
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
    });
    const src = c.createMediaStreamSource(stream);
    const mic = new AudioWorkletNode(c, "mic");
    // a node runs only when it leads somewhere: to the speakers, silently
    const silent = c.createGain();
    silent.gain.value = 0;
    src.connect(mic).connect(silent).connect(c.destination);
    const spk = new AudioWorkletNode(c, "speaker", { numberOfInputs: 0, outputChannelCount: [1] });
    spk.connect(c.destination);
    const ws = new WebSocket(`ws://${location.host}/api/audio?t=${encodeURIComponent(token)}`);
    ws.binaryType = "arraybuffer";
    mic.port.onmessage = (e) => { if (ws.readyState === 1) ws.send(e.data); };
    ws.onmessage = (e) => spk.port.postMessage(e.data, [e.data]);
    ws.onclose = () => {
      if (sound && sound.ws === ws) {
        stopSound();
        soundError = "the sound connection closed (is the phone open in another tab?)";
        if (state) renderCall();
      }
    };
    sound = { stream, src, mic, silent, spk, ws };
    applyMute();
    soundError = "";
    // the call may have ended while the microphone was coming
    if (!wantSound()) stopSound();
  } catch (err) {
    soundError = err.name === "NotAllowedError" ? "allow the microphone for this page" : err.message;
  }
  soundStarting = false;
  if (state) renderCall();
}

function stopSound() {
  if (!sound) return;
  stopMusic();
  const s = sound;
  sound = null;
  s.ws.onclose = null;
  s.ws.close();
  s.stream.getTracks().forEach((t) => t.stop());
  for (const n of [s.src, s.mic, s.silent, s.spk]) n.disconnect();
}

// sound while talking, and while our call rings at the other end (to hear it ring)
function wantSound() {
  const c = state && state.call;
  return !!c && (c.state === "talking" || (!c.incoming && c.state === "ringing"));
}

function syncSound() {
  const c = state.call;
  const want = wantSound();
  if (!want) {
    stopSound();
    soundError = "";
  }
  if (!c) {
    // the next call starts unmuted, without the keypad
    muted = false;
    padOpen = false;
    $("call-typed").textContent = "";
  } else if (want && !sound && !soundStarting && !soundError) {
    startSound();
  }
}

// mute: the microphone track gives silence, so the other side still gets packets
let muted = false, padOpen = false;
function applyMute() {
  // music, while it plays, goes in place of the microphone
  if (sound) sound.stream.getAudioTracks().forEach((t) => (t.enabled = !muted && !music));
}

// music into the call: a file the browser decodes, mixed down to mono at 32 kHz (the
// phone's rate) by the browser's own resampler, so nothing above 16 kHz folds back in.
// It plays in place of the microphone, muted or not, and quietly here too.
let music = null, musicLoading = false;
async function playMusic(file) {
  if (!sound) return;
  musicLoading = true;
  renderCall();
  try {
    const data = await file.arrayBuffer();
    const decoded = await new OfflineAudioContext(1, 1, 32000).decodeAudioData(data);
    const mix = new OfflineAudioContext(1, decoded.length, 32000);
    const m = mix.createBufferSource();
    m.buffer = decoded;
    m.connect(mix.destination);
    m.start();
    const mono = await mix.startRendering();
    if (!sound) return; // the call ended meanwhile
    stopMusic();
    const c = audioContext();
    const src = c.createBufferSource();
    src.buffer = mono;
    const send = c.createGain(), hear = c.createGain();
    send.gain.value = 0.8;
    hear.gain.value = 0.3;
    src.connect(send).connect(sound.mic);
    src.connect(hear).connect(c.destination);
    music = { src, send, hear, name: file.name };
    src.onended = () => {
      if (music && music.src === src) {
        stopMusic();
        renderCall();
      }
    };
    applyMute();
    src.start();
  } catch (err) {
    toast("Can't play " + file.name + ": " + (err.message || "not a sound file this browser knows"));
  } finally {
    musicLoading = false;
    renderCall();
  }
}
function stopMusic() {
  if (!music) return;
  const m = music;
  music = null;
  m.src.onended = null;
  try { m.src.stop(); } catch (_) {}
  for (const n of [m.src, m.send, m.hear]) n.disconnect();
  applyMute();
}
$("music").addEventListener("click", () => {
  if (music) {
    stopMusic();
    renderCall();
  } else if (sound && !musicLoading) {
    $("music-file").click();
  }
});
$("music-file").addEventListener("change", (e) => {
  const f = e.target.files[0];
  e.target.value = "";
  if (f) playMusic(f);
});
$("mute").addEventListener("click", () => {
  muted = !muted;
  applyMute();
  renderCall();
});

// the keypad in a call: each key goes as a tone (RFC 4733)
$("pad").addEventListener("click", () => {
  padOpen = !padOpen;
  renderCall();
});
function press(k) {
  const t = $("call-typed");
  t.textContent = (t.textContent + k).slice(-24);
  act("key", { key: k });
}
for (const [k, letters] of KEYS) {
  const b = el("button", "key");
  b.append(el("b", "", k), el("small", "", letters));
  b.addEventListener("click", () => press(k));
  $("call-keys").append(b);
}
document.addEventListener("keydown", (e) => {
  const c = state && state.call;
  if (!c || c.state !== "talking" || e.ctrlKey || e.metaKey || e.altKey) return;
  // the call screen covers the page: typed digits are tones
  if (/^[0-9*#]$/.test(e.key)) {
    e.preventDefault();
    press(e.key);
  }
});

$("call-audio").addEventListener("click", () => {
  soundError = "";
  audioContext();
  renderCall();
});

// ---- call video: the browser has the camera, the screen and the codec (WebCodecs, H.264).
// The phone only cuts our pictures into packets and puts theirs back together; they go back and
// forth over a WebSocket of their own (see video.rs).

let vid = null, vidError = "";

function wantVideo() {
  const c = state && state.call;
  return !!c && c.state === "talking" && (c.video.send || c.video.receive);
}

function syncVideo() {
  const c = state.call;
  if (!wantVideo()) {
    stopVideo();
    vidError = "";
    return;
  }
  if (!vid && !vidError) startVideo();
  if (!vid) return;
  if (c.video.send && !vid.cam && !vid.camStarting && !vid.camError) startCamera(vid, c.video);
  if (!c.video.send) stopCamera(vid);
}

function startVideo() {
  if (!("VideoDecoder" in window)) {
    vidError = "this browser can't show video (it has no WebCodecs)";
    return;
  }
  const ws = new WebSocket(`ws://${location.host}/api/video?t=${encodeURIComponent(token)}`);
  ws.binaryType = "arraybuffer";
  const v = { ws, dec: null, t: 0, rotation: 0, seen: false, asked: 0, forceKey: true, cam: null, camStarting: false, camError: "",
    got: 0, gotKeys: 0, shown: 0, errors: 0, encoded: 0, rxBytes: 0, txBytes: 0, theirSize: "", ourSize: "",
    last: { at: performance.now(), rx: 0, tx: 0, shown: 0, encoded: 0 } };
  v.statsTimer = setInterval(() => stats(v), 1000);
  ws.onmessage = (e) => theirs(v, new Uint8Array(e.data));
  ws.onopen = () => note(v, `video opened; WebCodecs decoder ${"VideoDecoder" in window}, encoder ${"VideoEncoder" in window}`);
  v.counts = setInterval(() => note(v, `pictures got ${v.got} (${v.gotKeys} keyframes), shown ${v.shown}, decoder errors ${v.errors}; ours encoded ${v.encoded}`), 5000);
  ws.onclose = () => {
    if (vid === v) {
      stopVideo();
      vidError = "the video connection closed (is the phone open in another tab?)";
      if (state) renderCall();
    }
  };
  vid = v;
}

// a line for easyims-phone's log
function note(v, text) {
  if (v.ws.readyState === 1) v.ws.send(new Uint8Array([3, ...new TextEncoder().encode(text)]));
}

function stopVideo() {
  if (!vid) return;
  const v = vid;
  vid = null;
  clearInterval(v.counts);
  clearInterval(v.statsTimer);
  $("stats-them").textContent = $("stats-us").textContent = "";
  chip();
  v.ws.onclose = null;
  v.ws.close();
  stopCamera(v);
  if (v.dec && v.dec.state !== "closed") v.dec.close();
  const cv = $("remote");
  cv.width = cv.height = 0;
}

// a keyframe from them, at most once a second
function askKey(v) {
  if (Date.now() - v.asked < 1000 || v.ws.readyState !== 1) return;
  v.asked = Date.now();
  v.ws.send(new Uint8Array([2]));
}

// the decoder's codec, from the stream's SPS: profile, constraints and level
function avcCodec(d) {
  for (let i = 0; i + 6 < d.length; i++) {
    if (d[i] === 0 && d[i + 1] === 0 && d[i + 2] === 1 && (d[i + 3] & 0x1f) === 7) {
      return "avc1." + [d[i + 4], d[i + 5], d[i + 6]].map((x) => x.toString(16).padStart(2, "0")).join("");
    }
  }
  return null;
}

function theirs(v, b) {
  if (vid !== v) return;
  if (b[0] === 2) {
    v.forceKey = true;
    return;
  }
  if (b[0] !== 1 || b.length < 5) return;
  const key = b[1] === 1, data = b.subarray(4);
  v.got++;
  v.gotKeys += key;
  v.rxBytes += data.length;
  v.rotation = b[2] | (b[3] << 8);
  if (v.dec && (v.dec.state === "closed" || v.dec.decodeQueueSize > 20)) {
    // broken, or far behind: start again from a keyframe
    if (v.dec.state !== "closed") v.dec.close();
    v.dec = null;
  }
  if (!v.dec) {
    if (!key) return askKey(v);
    const dec = new VideoDecoder({
      output: (f) => draw(v, f),
      error: (err) => {
        v.errors++;
        note(v, "decoder error: " + err.message);
        if (v.dec === dec) v.dec = null;
        askKey(v);
      },
    });
    const codec = avcCodec(data) || "avc1.42e01f";
    try {
      dec.configure({ codec, optimizeForLatency: true });
      note(v, "decoding their video as " + codec);
    } catch (err) {
      vidError = "can't show their video: " + err.message;
      note(v, `decoder ${codec}: ${err.message}`);
      return renderCall();
    }
    v.dec = dec;
  }
  v.dec.decode(new EncodedVideoChunk({ type: key ? "key" : "delta", timestamp: (v.t += 66666), data }));
}

// their picture, turned upright
function draw(v, f) {
  if (vid !== v) return f.close();
  const cv = $("remote"), r = v.rotation % 360, side = r === 90 || r === 270;
  const w = f.displayWidth, h = f.displayHeight, W = side ? h : w, H = side ? w : h;
  if (cv.width !== W || cv.height !== H) {
    cv.width = W;
    cv.height = H;
  }
  const g = cv.getContext("2d");
  g.setTransform(1, 0, 0, 1, W / 2, H / 2);
  g.rotate((r * Math.PI) / 180);
  g.drawImage(f, -w / 2, -h / 2, w, h);
  f.close();
  v.shown++;
  v.theirSize = `${W} × ${H}`;
  if (!v.seen) {
    v.seen = true;
    renderCall();
  }
}

// an H.264 encoder that this browser has, within the level they can take
async function encoderConfig({ width, height, bitrate, level }) {
  const l = Math.max(level, 0x0b).toString(16).padStart(2, "0");
  for (const codec of [`avc1.42e0${l}`, `avc1.4200${l}`, "avc1.42e01f", "avc1.42001f"]) {
    const config = { codec, width, height, bitrate, framerate: 15, latencyMode: "realtime", avc: { format: "annexb" } };
    try {
      if ((await VideoEncoder.isConfigSupported(config)).supported) return config;
    } catch (e) { /* the next one */ }
  }
  throw new Error("this browser can't encode H.264 video");
}

async function startCamera(v, want) {
  v.camStarting = true;
  try {
    if (!("VideoEncoder" in window)) throw new Error("this browser can't send video (it has no WebCodecs)");
    const config = await encoderConfig(want);
    const stream = await navigator.mediaDevices.getUserMedia({
      video: { width: { ideal: want.width }, height: { ideal: want.height }, frameRate: { ideal: 15 } },
    });
    if (vid !== v || !wantVideo() || !state.call.video.send) {
      stream.getTracks().forEach((t) => t.stop());
      v.camStarting = false;
      return;
    }
    const enc = new VideoEncoder({
      output: (chunk) => {
        if (vid !== v || v.ws.readyState !== 1) return;
        const b = new Uint8Array(9 + chunk.byteLength);
        b[0] = 1;
        new DataView(b.buffer).setBigUint64(1, BigInt(Math.max(0, Math.round(chunk.timestamp))), true);
        chunk.copyTo(b.subarray(9));
        v.ws.send(b);
        v.encoded++;
        v.txBytes += chunk.byteLength;
      },
      error: (err) => {
        note(v, "encoder error: " + err.message);
        v.camError = "the video encoder stopped: " + err.message;
        stopCamera(v);
        renderCall();
      },
    });
    enc.configure(config);
    const track = stream.getVideoTracks()[0].getSettings();
    note(v, `camera ${track.width}x${track.height}; encoding ${config.codec} ${config.width}x${config.height} at ${config.bitrate} bit/s`);
    const canvas = document.createElement("canvas");
    canvas.width = config.width;
    canvas.height = config.height;
    const self = $("self-view");
    self.srcObject = stream;
    self.play().catch(() => {});
    const cam = { stream, enc, canvas, n: 0 };
    v.ourSize = `${config.width} × ${config.height}`;
    cam.timer = setInterval(() => grab(v, cam), 1000 / 15);
    v.cam = cam;
  } catch (err) {
    v.camError = err.name === "NotAllowedError" ? "allow the camera for this page" : err.message;
    note(v, "camera: " + v.camError);
  }
  v.camStarting = false;
  renderCall();
}

// one picture from the camera: cropped to the size we send, encoded; a keyframe when they
// ask, and every 4 seconds anyway
function grab(v, cam) {
  const el = $("self-view");
  if (v.cam !== cam || el.readyState < 2 || cam.enc.encodeQueueSize > 2) return;
  const { width: W, height: H } = cam.canvas, sw = el.videoWidth, sh = el.videoHeight;
  const k = Math.max(W / sw, H / sh);
  cam.canvas.getContext("2d").drawImage(el, (W - sw * k) / 2, (H - sh * k) / 2, sw * k, sh * k);
  const f = new VideoFrame(cam.canvas, { timestamp: Math.round(performance.now() * 1000) });
  const key = v.forceKey || cam.n % 60 === 0;
  v.forceKey = false;
  cam.n++;
  cam.enc.encode(f, { keyFrame: key });
  f.close();
}

function stopCamera(v) {
  if (!v || !v.cam) return;
  const cam = v.cam;
  v.cam = null;
  clearInterval(cam.timer);
  cam.stream.getTracks().forEach((t) => t.stop());
  if (cam.enc.state !== "closed") cam.enc.close();
  $("self-view").srcObject = null;
}

// the call's chip: the codec, then each side's video, the lines there are
function chip() {
  const lines = ["call-codec", "stats-them", "stats-us"].map($);
  $("call-chip").hidden = lines.every((l) => !l.textContent);
}

// what the video does, once a second: their picture and ours, size, frames and bit rate
function stats(v) {
  const now = performance.now(), l = v.last, secs = (now - l.at) / 1000;
  const line = (who, size, frames, bytes) => size ? `${who}: ${size} · ${Math.round(frames / secs)} fps · ${Math.round((bytes * 8) / secs / 1000)} kbit/s` : "";
  $("stats-them").textContent = line("Them", v.theirSize, v.shown - l.shown, v.rxBytes - l.rx);
  $("stats-us").textContent = v.cam ? line("You", v.ourSize, v.encoded - l.encoded, v.txBytes - l.tx) : "";
  chip();
  v.last = { at: now, rx: v.rxBytes, tx: v.txBytes, shown: v.shown, encoded: v.encoded };
}

// in a video call, the buttons and text fade out after a few seconds without the mouse, a
// touch or a key, leaving the video; any of those brings them back
let idleTimer = null;
function wake() {
  const s = $("call-screen");
  s.classList.remove("idle");
  clearTimeout(idleTimer);
  idleTimer = setTimeout(() => {
    if (s.classList.contains("video-on") && !padOpen) s.classList.add("idle");
  }, 4000);
}
for (const e of ["pointermove", "pointerdown", "touchstart"]) $("call-screen").addEventListener(e, wake, { passive: true });
document.addEventListener("keydown", wake);

$("camera").addEventListener("click", () => act("camera", { on: !state.call.video.camera }));
$("hold").addEventListener("click", () => act("hold", { on: !state.call.held }));
$("merge").addEventListener("click", () => act("merge"));
$("stage-note").addEventListener("click", () => {
  vidError = "";
  if (vid) vid.camError = "";
  renderCall();
});

// ---- calls

$("answer").addEventListener("click", () => {
  audioContext();
  act("answer");
});
$("answer-video").addEventListener("click", () => {
  audioContext();
  act("answer", { video: true });
});
$("hangup").addEventListener("click", () => act("hangup"));

function renderCall() {
  const c = state.call, s = $("call-screen");
  syncSound();
  syncVideo();
  s.hidden = !c;
  if (!c) return;
  renderOthers();
  avatar($("call-avatar"), c.number);
  $("call-number").textContent = c.number;
  const ringing = c.incoming && c.state === "ringing";
  s.classList.toggle("ringing", ringing);
  $("answer").hidden = !ringing;
  $("answer-video").hidden = !(ringing && c.offered_video);
  const talking = c.state === "talking";
  $("call-tools").hidden = !(talking || (!c.incoming && c.state === "ringing"));
  $("pad").hidden = !talking;
  $("call-pad").hidden = !(talking && padOpen);
  s.classList.toggle("pad-open", talking && padOpen);
  $("mute").classList.toggle("on", muted);
  $("mute-label").textContent = muted ? "Unmute" : "Mute";
  $("pad").classList.toggle("on", padOpen);
  $("music").hidden = !talking || !sound;
  $("music").classList.toggle("on", !!music);
  $("music").title = music ? "Playing " + music.name : "Play a music file into the call";
  $("music-label").textContent = musicLoading ? "Loading…" : music ? "Stop music" : "Music";
  renderVideo(c, talking);
  $("call-codec").textContent = c.codec ? "HD voice · " + c.codec : "";
  chip();
  const asleep = sound && ctx && ctx.state === "suspended";
  $("call-audio").hidden = !soundError && !asleep;
  $("call-audio").textContent = soundError ? "No sound: " + soundError + ". Tap to try again." : asleep ? "Tap here for sound" : "";
  tickCall();
}

function renderVideo(c, talking) {
  const v = c.video, on = wantVideo();
  const screen = $("call-screen");
  if (on && !screen.classList.contains("video-on")) wake();
  if (!on || padOpen) screen.classList.remove("idle");
  screen.classList.toggle("video-on", on);
  $("stage").hidden = !on;
  $("remote").hidden = !(v.receive && vid && vid.seen);
  $("self-view").hidden = !(vid && vid.cam);
  const problem = vidError || (vid && vid.camError);
  $("stage-note").textContent = problem ? "Video: " + problem + ". Tap to try again."
    : v.receive ? (vid && vid.seen ? "" : "Waiting for their picture…") : "Their camera is off";
  $("camera").hidden = !talking;
  $("hold").hidden = !talking;
  // two calls up or more: they can become one conference
  const up = (talking ? 1 : 0) + (state.others || []).filter((o) => o.state === "talking").length;
  $("merge").hidden = up < 2;
  $("hold").classList.toggle("on", !!c.held);
  $("hold-label").textContent = c.held ? "Resume" : "Hold";
  $("camera").classList.toggle("on", !v.camera);
  $("camera-label").textContent = v.camera ? "Stop video" : "Video";
}

function tickCall() {
  const c = state && state.call;
  if (!c) return;
  let t;
  if (c.state === "talking" && c.held) t = "On hold";
  else if (c.state === "talking" && c.held_by_them) t = "They put you on hold";
  else if (c.state === "talking" && c.answered) t = clock((Date.now() - c.answered) / 1000);
  else if (c.incoming) t = "is calling you…";
  else t = c.state === "ringing" ? "Ringing…" : "Calling…";
  $("call-state").textContent = t;
}
setInterval(tickCall, 500);

function renderRecents() {
  const ul = $("calls");
  ul.replaceChildren();
  $("calls-empty").hidden = state.calls.length > 0;
  for (const c of state.calls) {
    const li = el("li", c.incoming && !c.seconds ? "missed" : "");
    const a = el("div", "avatar");
    avatar(a, c.number);
    const g = el("div", "grow");
    const l1 = el("div", "line1");
    l1.append(el("span", "", c.number), el("span", "time", when(c.time)));
    const l2 = el("div", "line2");
    l2.innerHTML = c.incoming ? ICON_IN : ICON_OUT; // our own icons, no data
    l2.append(el("span", "", c.seconds ? clock(c.seconds) : c.result));
    g.append(l1, l2);
    const msg = el("button", "icon-btn");
    msg.title = "Message";
    msg.innerHTML = '<svg viewBox="0 0 24 24"><path d="M3 4h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H7l-4 4z"/></svg>';
    msg.addEventListener("click", (e) => { e.stopPropagation(); openChat(c.number); setTab("messages"); });
    li.append(a, g, msg);
    li.addEventListener("click", () => dial(c.number));
    ul.append(li);
  }
}

// ---- messages

function conversations() {
  return Object.entries(state.texts)
    .filter(([, v]) => v.length)
    .sort((a, b) => b[1][b[1].length - 1].time - a[1][a[1].length - 1].time);
}

function renderConversations() {
  const ul = $("conv-list");
  ul.replaceChildren();
  const list = conversations();
  $("convs-empty").hidden = list.length > 0;
  let total = 0;
  for (const [number, texts] of list) {
    const unread = state.unread[number] || 0;
    total += unread;
    const last = texts[texts.length - 1];
    const li = el("li", number === chat ? "active" : "");
    const a = el("div", "avatar");
    avatar(a, number);
    const g = el("div", "grow");
    const l1 = el("div", "line1");
    l1.append(el("span", "", number), el("span", "time", when(last.time)));
    const l2 = el("div", "line2", (last.incoming ? "" : "You: ") + last.text);
    g.append(l1, l2);
    li.append(a, g);
    if (unread) li.append(el("span", "unread"));
    li.addEventListener("click", () => openChat(number));
    ul.append(li);
  }
  $("badge").hidden = !total;
  $("badge").textContent = total;
  // with several phones open, each tab says which it is
  const me = state && state.number ? ` ${state.number}` : "";
  document.title = (total ? `(${total}) ` : "") + `easyims phone${me}`;
}

function openChat(number) {
  chat = number;
  $("messages").classList.add("open");
  renderChat();
  renderConversations();
  if (number) markRead();
  (number ? $("compose") : $("chat-to")).focus();
}

function markRead() {
  if (state && chat && state.unread[chat]) api("read", { number: chat }).catch(() => {});
}

$("new-chat").addEventListener("click", () => openChat(""));
$("chat-back").addEventListener("click", () => { chat = null; $("messages").classList.remove("open"); renderConversations(); });
$("chat-call").addEventListener("click", () => dial(chat || $("chat-to").value));

function renderChat() {
  if (!state) return;
  const fresh = chat === "";
  $("chat-to").hidden = !fresh;
  $("chat-name").hidden = fresh;
  $("chat-avatar").hidden = fresh || chat === null;
  $("chat-call").hidden = chat === null;
  $("composer").hidden = chat === null;
  $("chat-empty").hidden = chat !== null;
  $("bubbles").hidden = chat === null;
  if (chat === null) return;
  if (!fresh) {
    $("chat-name").textContent = chat;
    avatar($("chat-avatar"), chat);
  }
  const box = $("bubbles");
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  box.replaceChildren();
  let lastDay = "";
  const texts = state.texts[chat] || [];
  texts.forEach((t, i) => {
    const d = day(t.time);
    if (d !== lastDay) box.append(el("div", "day", d));
    lastDay = d;
    box.append(el("div", "bubble " + (t.incoming ? "theirs" : "mine"), t.text));
    const next = texts[i + 1];
    const lastOfMine = !t.incoming && (!next || next.incoming);
    if (!t.incoming && (lastOfMine || (t.state && t.state !== "sent"))) {
      const failed = t.state && t.state !== "sent" && t.state !== "sending";
      const label = t.state === "sending" ? "Sending…" : t.state === "sent" ? "Delivered to the network · " + when(t.time) : "Not sent: " + t.state;
      box.append(el("div", "meta mine" + (failed ? " fail" : ""), label));
    }
  });
  if (atBottom || box.dataset.chat !== chat) box.scrollTop = box.scrollHeight;
  box.dataset.chat = chat;
}

const compose = $("compose");
compose.addEventListener("input", () => {
  compose.style.height = "auto";
  compose.style.height = compose.scrollHeight + "px";
});
compose.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
    e.preventDefault();
    $("composer").requestSubmit();
  }
});
$("composer").addEventListener("submit", async (e) => {
  e.preventDefault();
  const to = chat || $("chat-to").value.trim();
  const text = compose.value.trim();
  if (!to || !text) return;
  compose.value = "";
  compose.style.height = "auto";
  chat = to;
  await act("text", { to, text });
  renderChat();
});

// ---- settings

const form = $("settings-form");
function fillForm() {
  const s = state.settings;
  for (const k of ["imsi", "epdg", "ike_port", "natt_port", "smsc"]) form.elements[k].value = s[k];
  form.elements.mnc_len.value = String(s.mnc_len);
  form.elements.video_size.value = s.video_size || "640x480";
  const box = $("codecs");
  box.replaceChildren(...(s.codecs || []).map(([name, on]) => {
    const l = document.createElement("label");
    l.className = "check";
    const c = document.createElement("input");
    c.type = "checkbox";
    c.name = "codec";
    c.value = name;
    c.checked = on;
    l.append(c, " " + name);
    return l;
  }));
  form.elements.epdg.placeholder = s.epdg_home || "name or address";
  $("epdg-home").textContent = s.epdg_home ? `Leave it empty for ${s.epdg_home}, the home network's by name (from the IMSI).` : "Leave it empty for the home network's: its name comes from the IMSI.";
  form.elements.ki.placeholder = s.has_keys ? "Saved · type to replace" : "32 hex digits";
  form.elements.opc.placeholder = s.has_keys ? "Saved · type to replace" : "32 hex digits";
  formFilled = true;
}
form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = form.elements;
  const body = {
    imsi: f.imsi.value, ki: f.ki.value, opc: f.opc.value, epdg: f.epdg.value, smsc: f.smsc.value,
    ike_port: +f.ike_port.value, natt_port: +f.natt_port.value, mnc_len: +f.mnc_len.value,
    video_size: f.video_size.value,
    codecs: [...form.querySelectorAll('input[name="codec"]')].filter((c) => c.checked).map((c) => c.value),
  };
  try {
    show(await api("settings", body));
    f.ki.value = f.opc.value = "";
    fillForm();
    toast("Saved. Connecting…");
    setTab("keypad");
  } catch (err) {
    toast(err.message);
  }
});
// an eSIM profile: read here, its SIM taken in by the phone, which keeps the keys
$("der").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  if (file.size > 40000) return toast("That's too big for an eSIM profile.");
  const bytes = new Uint8Array(await file.arrayBuffer());
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  try {
    const s = await api("profile", { der: btoa(bin) });
    show(s);
    fillForm();
    toast(s.configured ? "SIM loaded. Connecting…" : "SIM loaded. Now enter the ePDG, and save.");
  } catch (err) {
    toast(err.message);
  }
});
$("reconnect").addEventListener("click", () => act("reconnect"));
$("quit").addEventListener("click", async () => {
  if (!confirm("Stop easyims phone? It won't take calls or texts until started again.")) return;
  await act("quit");
  document.body.replaceChildren(el("div", "locked", "easyims phone has stopped. Start it again with: easyims-phone"));
});

// ---- the whole page

function show(s) {
  const first = !state;
  state = s;
  $("me-number").textContent = s.number || "—";
  $("status").textContent = s.status;
  $("dot").className = "dot" + (s.registered ? " on" : s.configured ? " busy" : "");
  $("call").disabled = !s.registered;
  renderCall();
  renderRecents();
  renderConversations();
  renderChat();
  if (!formFilled) fillForm();
  if (first && !s.configured) setTab("settings");
  if (tab === "messages" && chat && document.hasFocus()) markRead();
}

async function loop() {
  let since = 0;
  for (;;) {
    try {
      const s = await api("state?since=" + since);
      since = s.version;
      show(s);
    } catch (e) {
      $("status").textContent = "easyims-phone isn't running";
      $("dot").className = "dot";
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
}

if (!token) $("locked").hidden = false;
else {
  setTab(tab);
  renderChat();
  loop();
}
