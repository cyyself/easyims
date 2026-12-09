//! DTX (SID) encoding and tone stabilisation (opencore `dtx_enc.cpp`, `ton_stab.cpp`).

use crate::nb::basic::*;
use crate::nb::common::*;
use crate::nb::tables::*;

pub const DTX_HIST_SIZE: usize = 8;
const DTX_ELAPSED_FRAMES_THRESH: i16 = 24 + 7 - 1;
const DTX_HANG_CONST: i16 = 7;

#[derive(Clone)]
pub struct DtxEnc {
    lsp_hist: [i16; M * DTX_HIST_SIZE],
    log_en_hist: [i16; DTX_HIST_SIZE],
    hist_ptr: i16,
    log_en_index: i16,
    init_lsf_vq_index: i16,
    lsp_index: [i16; 3],
    dtx_hangover_count: i16,
    dec_ana_elapsed_count: i16,
}

impl DtxEnc {
    pub fn new() -> Self {
        let mut lsp_hist = [0; M * DTX_HIST_SIZE];
        for i in 0..DTX_HIST_SIZE {
            lsp_hist[i * M..i * M + M].copy_from_slice(&LSP_INIT_DATA);
        }
        DtxEnc {
            lsp_hist,
            log_en_hist: [0; DTX_HIST_SIZE],
            hist_ptr: 0,
            log_en_index: 0,
            init_lsf_vq_index: 0,
            lsp_index: [0; 3],
            dtx_hangover_count: DTX_HANG_CONST,
            dec_ana_elapsed_count: 32767,
        }
    }

    /// Writes the 5 SID parameters at `prm[*anap..]`.
    pub fn dtx_enc(&mut self, compute_sid: bool, q_st: &mut QPlsfState, pred: &mut GcPredState, prm: &mut [i16], anap: &mut usize, o: &mut bool) {
        if compute_sid || self.log_en_index == 0 {
            let mut log_en: i16 = 0;
            let mut l_lsp = [0i32; M];
            for i in (0..DTX_HIST_SIZE).rev() {
                let temp = self.log_en_hist[i] >> 2;
                log_en = add(log_en, temp, o);
                for j in (0..M).rev() {
                    l_lsp[j] = l_add(l_lsp[j], self.lsp_hist[i * M + j] as i32, o);
                }
            }
            log_en >>= 1;
            let mut lsp = [0i16; M];
            for j in 0..M {
                lsp[j] = (l_lsp[j] >> 3) as i16;
            }
            self.log_en_index = log_en.wrapping_add(2560).wrapping_add(128);
            self.log_en_index >>= 8;
            if self.log_en_index > 63 {
                self.log_en_index = 63;
            } else if self.log_en_index < 0 {
                self.log_en_index = 0;
            }
            let mut log_en = ((self.log_en_index as i32) << 8) as i16;
            log_en = sub(log_en, 11560, o);
            if log_en > 0 {
                log_en = 0;
            } else if log_en < -14436 {
                log_en = -14436;
            }
            pred.past_qua_en = [log_en; 4];
            let log_en = ((5443 * log_en as i32) >> 15) as i16;
            pred.past_qua_en_mr122 = [log_en; 4];
            let mut lsf = [0i16; M];
            lsp_lsf(&lsp, &mut lsf, M);
            reorder_lsf(&mut lsf, LSF_GAP, M);
            lsf_lsp(&lsf, &mut lsp, M);
            let mut lsp_q = [0i16; M];
            q_plsf_3(q_st, MRDTX, &lsp, &mut lsp_q, &mut self.lsp_index, &mut self.init_lsf_vq_index);
        }
        prm[*anap] = self.init_lsf_vq_index;
        prm[*anap + 1] = self.lsp_index[0];
        prm[*anap + 2] = self.lsp_index[1];
        prm[*anap + 3] = self.lsp_index[2];
        prm[*anap + 4] = self.log_en_index;
        *anap += 5;
    }

    pub fn dtx_buffer(&mut self, lsp_new: &[i16], speech: &[i16], o: &mut bool) {
        self.hist_ptr += 1;
        if self.hist_ptr as usize == DTX_HIST_SIZE {
            self.hist_ptr = 0;
        }
        let hp = self.hist_ptr as usize;
        self.lsp_hist[hp * M..hp * M + M].copy_from_slice(&lsp_new[..M]);
        let mut l_frame_en: i32 = 0;
        for &s in speech.iter().take(L_FRAME) {
            l_frame_en = l_frame_en.wrapping_add((s as i32 * s as i32) << 1);
            if l_frame_en < 0 {
                l_frame_en = MAX_32;
                break;
            }
        }
        let (log_en_e, log_en_m) = log2(l_frame_en);
        let l_temp = (log_en_e as i32) << 10;
        let mut log_en = if l_temp != (l_temp as i16) as i32 {
            *o = true;
            if log_en_e > 0 {
                MAX_16
            } else {
                MIN_16
            }
        } else {
            l_temp as i16
        };
        log_en = log_en.wrapping_add(log_en_m >> 5);
        log_en = log_en.wrapping_sub(8521);
        self.log_en_hist[hp] = log_en >> 1;
    }

    /// Returns whether a new SID may be computed; may switch `used_mode` to MRDTX.
    pub fn tx_dtx_handler(&mut self, vad_flag: bool, used_mode: &mut Mode, o: &mut bool) -> bool {
        self.dec_ana_elapsed_count = add(self.dec_ana_elapsed_count, 1, o);
        let mut compute_new_sid_possible = false;
        if vad_flag {
            self.dtx_hangover_count = DTX_HANG_CONST;
        } else if self.dtx_hangover_count == 0 {
            self.dec_ana_elapsed_count = 0;
            *used_mode = MRDTX;
            compute_new_sid_possible = true;
        } else {
            self.dtx_hangover_count -= 1;
            let count = add(self.dec_ana_elapsed_count, self.dtx_hangover_count, o);
            if count < DTX_ELAPSED_FRAMES_THRESH {
                *used_mode = MRDTX;
            }
        }
        compute_new_sid_possible
    }
}

const N_FRAME: usize = 7;

#[derive(Clone)]
pub struct TonStab {
    count: i16,
    gp: [i16; N_FRAME],
}

impl TonStab {
    pub fn new() -> Self {
        TonStab { count: 0, gp: [0; N_FRAME] }
    }

    pub fn check_lsp(&mut self, lsp: &[i16]) -> bool {
        let mut dist_min1 = MAX_16;
        for i in 3..M - 2 {
            let dist = lsp[i].wrapping_sub(lsp[i + 1]);
            if dist < dist_min1 {
                dist_min1 = dist;
            }
        }
        let mut dist_min2 = MAX_16;
        for i in 1..3 {
            let dist = lsp[i].wrapping_sub(lsp[i + 1]);
            if dist < dist_min2 {
                dist_min2 = dist;
            }
        }
        let dist_th = if lsp[1] > 32000 {
            600
        } else if lsp[1] > 30500 {
            800
        } else {
            1100
        };
        if dist_min1 < 1500 || dist_min2 < dist_th {
            self.count = self.count.wrapping_add(1);
        } else {
            self.count = 0;
        }
        if self.count >= 12 {
            self.count = 12;
            true
        } else {
            false
        }
    }

    pub fn check_gp_clipping(&self, g_pitch: i16, o: &mut bool) -> bool {
        let mut sum = shr(g_pitch, 3, o);
        for &g in &self.gp {
            sum = add(sum, g, o);
        }
        sum > GP_CLIP
    }

    pub fn update_gp_clipping(&mut self, g_pitch: i16) {
        self.gp.copy_within(1.., 0);
        self.gp[N_FRAME - 1] = g_pitch >> 3;
    }
}
