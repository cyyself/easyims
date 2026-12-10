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

function dial(n) {
  n = n.trim();
  if (!n) return;
  audioContext(); // a click: the browser lets sound start now
  act("dial", { number: n });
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
  if (sound) sound.stream.getAudioTracks().forEach((t) => (t.enabled = !muted));
}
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

// ---- calls

$("answer").addEventListener("click", () => {
  audioContext();
  act("answer");
});
$("hangup").addEventListener("click", () => act("hangup"));

function renderCall() {
  const c = state.call, s = $("call-screen");
  syncSound();
  s.hidden = !c;
  if (!c) return;
  avatar($("call-avatar"), c.number);
  $("call-number").textContent = c.number;
  const ringing = c.incoming && c.state === "ringing";
  s.classList.toggle("ringing", ringing);
  $("answer").hidden = !ringing;
  const talking = c.state === "talking";
  $("call-tools").hidden = !(talking || (!c.incoming && c.state === "ringing"));
  $("pad").hidden = !talking;
  $("call-pad").hidden = !(talking && padOpen);
  s.classList.toggle("pad-open", talking && padOpen);
  $("mute").classList.toggle("on", muted);
  $("mute-label").textContent = muted ? "Unmute" : "Mute";
  $("pad").classList.toggle("on", padOpen);
  $("call-codec").hidden = !c.codec;
  $("call-codec").textContent = c.codec ? "HD voice · " + c.codec : "";
  const asleep = sound && ctx && ctx.state === "suspended";
  $("call-audio").hidden = !soundError && !asleep;
  $("call-audio").textContent = soundError ? "No sound: " + soundError + ". Tap to try again." : asleep ? "Tap here for sound" : "";
  tickCall();
}

function tickCall() {
  const c = state && state.call;
  if (!c) return;
  let t;
  if (c.state === "talking" && c.answered) t = clock((Date.now() - c.answered) / 1000);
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
