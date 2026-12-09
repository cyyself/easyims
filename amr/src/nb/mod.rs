//! AMR narrowband (TS 26.071, 26.073): 8 kHz, 160 samples per 20 ms frame.
//!
//! Frame types: 0..=7 are the modes 4.75 .. 12.2 kbit/s, 8 is SID, 15 is NO_DATA.
//!
//! This is a pure Rust port of the fixed-point AMR-NB codec of opencore-amr 0.1.6
//! (`opencore/codecs_v2/audio/gsm_amr/amr_nb` and the `amrnb` interface wrapper), and is
//! bit-exact with it (built with wrapping signed arithmetic, `-fwrapv`), which in turn is
//! bit-exact with the 3GPP TS 26.073 reference on the TS 26.074 test sequences.
//! Speech frame bits use the RFC 4867 storage-format (sensitivity) order, as the
//! reference's MIME/IETF storage output does after its 1-byte header.
//!
//! # Origin and license
//!
//! Ported from opencore-amr, which carries this notice:
//!
//! ```text
//! Copyright (C) 1998-2009 PacketVideo
//! Copyright (C) 2009 Martin Storsjo
//!
//! Licensed under the Apache License, Version 2.0 (the "License");
//! you may not use this file except in compliance with the License.
//! You may obtain a copy of the License at
//!
//!      http://www.apache.org/licenses/LICENSE-2.0
//!
//! Unless required by applicable law or agreed to in writing, software
//! distributed under the License is distributed on an "AS IS" BASIS,
//! WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
//! express or implied.
//! See the License for the specific language governing permissions
//! and limitations under the License.
//!
//! Portions of this file are derived from the following 3GPP standard:
//!
//!     3GPP TS 26.073
//!     ANSI-C code for the Adaptive Multi-Rate (AMR) speech codec
//!     Available from http://www.3gpp.org
//!
//! (C) 2004, 3GPP Organizational Partners (ARIB, ATIS, CCSA, ETSI, TTA, TTC)
//! Permission to distribute, modify and use this file under the standard license
//! terms listed above has been obtained from the copyright holder.
//! ```
//!
//! This port is distributed under the same Apache License, Version 2.0.

mod basic;
mod common;
mod dec;
mod enc;
mod tables;

/// Samples per frame.
pub const SAMPLES: usize = 160;

/// Speech bits in a frame of this type (0 if none).
pub fn bits(ft: u8) -> usize {
    [95, 103, 118, 134, 148, 159, 204, 244, 39, 0, 0, 0, 0, 0, 0, 0][ft as usize & 15]
}

/// For speech frame type `ft` (0..=7): bit `i` of the frame is bit `storage_order(ft)[i]` in
/// the codec's parameter order (the TS 26.073 "serial" order of the 3GPP test sequences).
#[doc(hidden)]
pub fn storage_order(ft: u8) -> &'static [i16] {
    tables::reorder_bits(ft as usize & 7)
}

/// AMR-NB encoder.
pub struct Encoder {
    st: Box<enc::SpeechEncoder>,
}

impl Encoder {
    /// With `dtx`, silence is sent as SID and NO_DATA frames.
    pub fn new(dtx: bool) -> Encoder {
        Encoder { st: Box::new(enc::SpeechEncoder::new(dtx)) }
    }

    /// Encodes one frame in `mode` (0..=7; larger values are taken as 7). Returns the frame
    /// type and its bits.
    pub fn encode(&mut self, mode: u8, pcm: &[i16; SAMPLES]) -> (u8, Vec<u8>) {
        self.st.encode(mode.min(7) as usize, pcm)
    }

    /// Returns the encoder to its initial state (as after `new`), keeping the DTX setting.
    pub fn reset(&mut self) {
        self.st.reset();
    }
}

/// AMR-NB decoder.
pub struct Decoder {
    st: Box<dec::SpeechDecoder>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    pub fn new() -> Decoder {
        Decoder { st: Box::new(dec::SpeechDecoder::new()) }
    }

    /// Decodes one frame; `None` means it was lost, and is concealed. Bits of a damaged or
    /// short frame must never panic.
    ///
    /// A short frame is taken as zero padded; extra bytes are ignored. Frame types 9..=14
    /// (other systems' SIDs, reserved) and anything above 15 are treated like NO_DATA.
    pub fn decode(&mut self, frame: Option<(u8, &[u8])>, pcm: &mut [i16; SAMPLES]) {
        self.st.decode(frame, pcm);
    }

    /// Returns the decoder to its initial state.
    pub fn reset(&mut self) {
        self.st.reset();
    }
}
