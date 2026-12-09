//! AMR-WB (TS 26.171, 26.173): 16 kHz, 320 samples per 20 ms frame.
//!
//! Frame types: 0..=8 are the modes 6.60 .. 23.85 kbit/s, 9 is SID, 14 is SPEECH_LOST, 15 is NO_DATA.
//!
//! # Origin and license
//!
//! This is a translation to Rust of two Apache-2.0 licensed C/C++ implementations,
//! themselves derived from the 3GPP fixed-point reference (TS 26.173):
//!
//! - the encoder from vo-amrwbenc (amrwbenc/src, wrapper.c): "These files are Copyright
//!   2003-2010 VisualOn, but released under the Apache2 License." (Copyright 2003-2010,
//!   VisualOn, Inc.)
//! - the decoder from opencore-amr 0.1.6 (opencore/codecs_v2/audio/gsm_amr/amr_wb/dec and
//!   amrwb/wrapper.cpp): Copyright (C) 1998-2009 PacketVideo. "Portions of this file are
//!   derived from the following 3GPP standard: 3GPP TS 26.173 ANSI-C code for the Adaptive
//!   Multi-Rate - Wideband (AMR-WB) speech codec. (C) 2007, 3GPP Organizational Partners
//!   (ARIB, ATIS, CCSA, ETSI, TTA, TTC). Permission to distribute, modify and use this file
//!   under the standard license terms listed above has been obtained from the copyright
//!   holder."
//!
//! The output is bit-exact with those two implementations (`E_IF_encode` in RFC 3267
//! storage format, `D_IF_decode`), which is not always bit-exact with the 3GPP reference:
//! both use wrapping instead of saturating arithmetic in places, which shows on loud input.
//!
//! Licensed under the Apache License, Version 2.0 (the "License"); you may not use this
//! file except in compliance with the License. You may obtain a copy of the License at
//! <http://www.apache.org/licenses/LICENSE-2.0>. Unless required by applicable law or
//! agreed to in writing, software distributed under the License is distributed on an
//! "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
//! The files were modified: translated from C to Rust.

mod dec;
mod enc;

/// Samples per frame.
pub const SAMPLES: usize = 320;

/// Speech bits in a frame of this type (0 if none).
pub fn bits(ft: u8) -> usize {
    [132, 177, 253, 285, 317, 365, 397, 461, 477, 40, 0, 0, 0, 0, 0, 0][ft as usize & 15]
}

pub struct Encoder {
    st: Box<enc::EncState>,
}

impl Encoder {
    /// With `dtx`, silence is sent as SID and NO_DATA frames.
    pub fn new(dtx: bool) -> Encoder {
        Encoder { st: Box::new(enc::EncState::new(dtx)) }
    }

    /// Encodes one frame in `mode` (0..=8). Returns the frame type and its bits.
    pub fn encode(&mut self, mode: u8, pcm: &[i16; SAMPLES]) -> (u8, Vec<u8>) {
        self.st.encode(mode, pcm)
    }
}

pub struct Decoder {
    st: Box<dec::DecState>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    pub fn new() -> Decoder {
        Decoder { st: Box::new(dec::DecState::new()) }
    }

    /// Decodes one frame; `None` means it was lost, and is concealed. Bits of a damaged or
    /// short frame must never panic.
    pub fn decode(&mut self, frame: Option<(u8, &[u8])>, pcm: &mut [i16; SAMPLES]) {
        self.st.decode(frame, pcm)
    }
}
