// easyims phone: call sound, in the browser's audio thread. The phone wants 20 ms frames of
// 16 kHz sound (320 samples of 16 bits); the browser runs at its own rate (often 48 kHz), so
// both ways are resampled, by linear interpolation: enough for speech.
"use strict";

const RATE = 16000;
const FRAME = 320;

// microphone: the browser's samples, as frames for the phone
class Mic extends AudioWorkletProcessor {
  constructor() {
    super();
    this.step = sampleRate / RATE;
    this.pos = 0;
    this.last = 0;
    this.frame = new Int16Array(FRAME);
    this.n = 0;
  }
  process(inputs) {
    const ch = inputs[0] && inputs[0][0];
    if (!ch) return true;
    for (const x of ch) {
      // positions between `last` (at 0) and `x` (at 1)
      while (this.pos < 1) {
        const v = this.last + (x - this.last) * this.pos;
        this.frame[this.n++] = Math.max(-1, Math.min(1, v)) * 32767;
        if (this.n === FRAME) {
          const out = this.frame.slice().buffer;
          this.port.postMessage(out, [out]);
          this.n = 0;
        }
        this.pos += this.step;
      }
      this.pos -= 1;
      this.last = x;
    }
    return true;
  }
}

// speaker: the phone's frames, at the browser's rate
class Speaker extends AudioWorkletProcessor {
  constructor() {
    super();
    this.step = RATE / sampleRate;
    this.t = 0;
    this.a = 0;
    this.b = 0;
    this.queue = [];
    this.cur = null;
    this.i = 0;
    this.port.onmessage = (e) => {
      this.queue.push(new Int16Array(e.data));
      // keep the delay short: drop what piled up
      if (this.queue.length > 10) this.queue.splice(0, this.queue.length - 3);
    };
  }
  next() {
    if (!this.cur || this.i >= this.cur.length) {
      this.cur = this.queue.shift() || null;
      this.i = 0;
      if (!this.cur) return 0;
    }
    return this.cur[this.i++] / 32768;
  }
  process(inputs, outputs) {
    const out = outputs[0][0];
    for (let k = 0; k < out.length; k++) {
      out[k] = this.a + (this.b - this.a) * this.t;
      this.t += this.step;
      while (this.t >= 1) {
        this.a = this.b;
        this.b = this.next();
        this.t -= 1;
      }
    }
    return true;
  }
}

registerProcessor("mic", Mic);
registerProcessor("speaker", Speaker);
