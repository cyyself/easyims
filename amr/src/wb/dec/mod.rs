//! AMR-WB decoder, from opencore-amr 0.1.6 (amrwb/wrapper.cpp and
//! opencore/codecs_v2/audio/gsm_amr/amr_wb/dec), Copyright (C) 1998-2009 PacketVideo,
//! Apache-2.0, itself derived from the 3GPP TS 26.173 fixed-point reference.
//!
//! Bit-exact with that implementation (`D_IF_decode`), including its quirks: the output has the
//! two least significant bits cleared, decoder homing frames are honoured, and lost frames
//! (`None`) are decoded like NO_DATA.

mod basic;
mod bits;
mod decoder;
mod dtx;
mod exc;
mod filt;
mod lpc;
mod tables;

use bits::MAX_BITS;
use decoder::{DecoderState, AMR_WB_COMPRESSED};
use dtx::{RX_NO_DATA, RX_SID_FIRST, RX_SID_UPDATE, RX_SPEECH_GOOD, RX_SPEECH_LOST};

const L_FRAME: usize = 256;
const L_SUBFR: usize = 64;
const L_SUBFR16K: usize = 80;
const M: usize = 16;
const M16K: usize = 20;
const PIT_MAX: usize = 231;
const L_INTERPOL: usize = 17;
const L_MEANBUF: usize = 3;

const EHF_MASK: i16 = 0x0008;

pub(crate) struct DecState {
    st: DecoderState,
    /// The unpacked bits of the last frames: the C does not clear what a frame does not cover.
    bits: [bool; MAX_BITS],
    prev_mode: i16,
    mode_old: i16,
    reset_flag: i16,
    reset_flag_old: i16,
}

impl DecState {
    pub(crate) fn new() -> DecState {
        DecState {
            st: DecoderState::new(),
            bits: [false; MAX_BITS],
            prev_mode: 0,
            mode_old: 0,
            reset_flag: 0,
            reset_flag_old: 1,
        }
    }

    /// Same as opencore's `D_IF_decode` (amrwb/wrapper.cpp): `None` is `bfi = 1`.
    pub(crate) fn decode(&mut self, frame: Option<(u8, &[u8])>, pcm: &mut [i16; 320]) {
        // The storage-format frame without its header byte; the C reads up to 60 bytes of it.
        let mut packet = [0u8; 64];
        let mut mode = match frame {
            None => 15,
            Some((ft, bytes)) => {
                let n = bytes.len().min(packet.len());
                packet[..n].copy_from_slice(&bytes[..n]);
                (((ft as u32) << 3) as u8 >> 3) as i16 & 0x0f
            }
        };
        let frame_type = self.mime_unsorting(&packet, &mut mode);

        if frame_type == RX_NO_DATA || frame_type == RX_SPEECH_LOST {
            mode = self.mode_old;
            self.reset_flag = 0;
        } else {
            self.mode_old = mode;
            if self.reset_flag_old == 1 {
                self.reset_flag = homing_frame_test(&self.bits, mode, true);
            }
        }
        if self.reset_flag != 0 && self.reset_flag_old != 0 {
            pcm.fill(EHF_MASK);
        } else {
            self.st.decode(mode, &self.bits, pcm, frame_type);
        }
        for s in pcm.iter_mut() {
            *s &= !3;
        }
        if self.reset_flag_old == 0 {
            self.reset_flag = homing_frame_test(&self.bits, mode, false);
        }
        if self.reset_flag != 0 {
            self.st.reset(true);
        }
        self.reset_flag_old = self.reset_flag;
    }

    /// mime_unsorting (mime_io.cpp, quality = 1): unpacks the bits into codec order and
    /// returns the RX frame type; `mode` becomes the speech mode to decode with.
    fn mime_unsorting(&mut self, packet: &[u8; 64], mode: &mut i16) -> i16 {
        use tables::*;
        let table: &[i16] = match *mode {
            0 => &SORT_660,
            1 => &SORT_885,
            2 => &SORT_1265,
            3 => &SORT_1425,
            4 => &SORT_1585,
            5 => &SORT_1825,
            6 => &SORT_1985,
            7 => &SORT_2305,
            8 => &SORT_2385,
            9 => &SORT_SID,
            _ => &[],
        };
        let n = table.len();
        self.bits[..n].fill(false);
        for (k, &dst) in table.iter().enumerate() {
            if packet[k >> 3] & (0x80 >> (k & 7)) != 0 {
                self.bits[dst as usize] = true;
            }
        }
        // the bit after the last one (SID: the STI bit)
        let next = packet[n >> 3] & (0x80 >> (n & 7)) != 0;
        let frame_type = match *mode {
            0..=8 => RX_SPEECH_GOOD,
            9 => {
                *mode = self.prev_mode;
                if next {
                    RX_SID_UPDATE
                } else {
                    RX_SID_FIRST
                }
            }
            14 => {
                *mode = self.prev_mode;
                RX_SPEECH_LOST
            }
            _ => {
                *mode = self.prev_mode;
                RX_NO_DATA
            }
        };
        self.prev_mode = *mode;
        frame_type
    }
}

const DFH_M7K: [i16; 9] = [3168, 29954, 29213, 16121, 64, 13440, 30624, 16430, 19008];
const DFH_M9K: [i16; 12] = [3168, 31665, 9943, 9123, 15599, 4358, 20248, 2048, 17040, 27787, 16816, 13888];
const DFH_M12K: [i16; 17] = [
    3168, 31665, 9943, 9128, 3647, 8129, 30930, 27926, 18880, 12319, 496, 1042, 4061, 20446, 25629,
    28069, 13948,
];
const DFH_M14K: [i16; 19] = [
    3168, 31665, 9943, 9131, 24815, 655, 26616, 26764, 7238, 19136, 6144, 88, 4158, 25733, 30567,
    30494, 221, 20321, 17823,
];
const DFH_M16K: [i16; 22] = [
    3168, 31665, 9943, 9131, 24815, 700, 3824, 7271, 26400, 9528, 6594, 26112, 108, 2068, 12867,
    16317, 23035, 24632, 7528, 1752, 6759, 24576,
];
const DFH_M18K: [i16; 25] = [
    3168, 31665, 9943, 9135, 14787, 14423, 30477, 24927, 25345, 30154, 916, 5728, 18978, 2048, 528,
    16449, 2436, 3581, 23527, 29479, 8237, 16810, 27091, 19052, 0,
];
const DFH_M20K: [i16; 27] = [
    3168, 31665, 9943, 9129, 8637, 31807, 24646, 736, 28643, 2977, 2566, 25564, 12930, 13960, 2048,
    834, 3270, 4100, 26920, 16237, 31227, 17667, 15059, 20589, 30249, 29123, 0,
];
const DFH_M23K: [i16; 31] = [
    3168, 31665, 9943, 9132, 16748, 3202, 28179, 16317, 30590, 15857, 19960, 8818, 21711, 21538,
    4260, 16690, 20224, 3666, 4194, 9497, 16320, 15388, 5755, 31551, 14080, 3574, 15932, 50, 23392,
    26053, 31216,
];
const DFH_M24K: [i16; 32] = [
    3168, 31665, 9943, 9134, 24776, 5857, 18475, 28535, 29662, 14321, 16725, 4396, 29353, 10003,
    17068, 20504, 720, 0, 8465, 12581, 28863, 24774, 9709, 26043, 7941, 27649, 13965, 15236, 18026,
    22047, 16681, 3968,
];
/// Bits in the first subframe, for the homing test of the first frame after a reset.
const PRMNOFSF: [i16; 9] = [63, 81, 100, 108, 116, 128, 136, 152, 156];

/// dhf_test (homing_amr_wb_dec.cpp): 1 if the frame is a decoder homing frame.
fn homing_frame_test(bits: &[bool; MAX_BITS], mode: i16, first: bool) -> i16 {
    use basic::shl_int16;
    let dhf: &[i16] = match mode {
        0 => &DFH_M7K,
        1 => &DFH_M9K,
        2 => &DFH_M12K,
        3 => &DFH_M14K,
        4 => &DFH_M16K,
        5 => &DFH_M18K,
        6 => &DFH_M20K,
        7 => &DFH_M23K,
        8 => &DFH_M24K,
        _ => return 0,
    };
    let nparms = if first { PRMNOFSF[mode as usize] } else { AMR_WB_COMPRESSED[mode as usize] };
    let mut prms = bits::Bits::new(bits);
    let mut param = [0i16; 32];
    let mut i: usize = 0;
    let shift: i16;
    if mode != 8 {
        let tmp = nparms - 15;
        let mut j: i16 = 0;
        while tmp > j {
            param[i] = prms.parm(15);
            j += 15;
            i += 1;
        }
        let tmp = nparms - j;
        param[i] = prms.parm(tmp as u32);
        shift = 15 - tmp;
        param[i] = shl_int16(param[i], shift);
    } else {
        for p in param[..10].iter_mut() {
            *p = prms.parm(15);
        }
        param[10] = prms.parm(15) & 0x61FF;
        for p in param[11..17].iter_mut() {
            *p = prms.parm(15);
        }
        param[17] = prms.parm(15) & 0xE0FFu16 as i16;
        for p in param[18..24].iter_mut() {
            *p = prms.parm(15);
        }
        param[24] = prms.parm(15) & 0x7F0F;
        for p in param[25..31].iter_mut() {
            *p = prms.parm(15);
        }
        param[31] = shl_int16(prms.parm(8), 7);
        i = 31;
        shift = 0;
    }
    let n = i;
    let mut j: i16 = 0;
    let mut i = 0;
    while i < n {
        j = param[i] ^ dhf[i];
        if j != 0 {
            break;
        }
        i += 1;
    }
    let mask = shl_int16(0x7fff >> shift, shift);
    let tmp = param[i] ^ (dhf[i] & mask);
    j |= tmp;
    (j == 0) as i16
}
