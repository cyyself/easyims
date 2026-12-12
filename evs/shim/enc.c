/*
 * easyims's glue to the EVS encoder of 3GPP's reference code (TS 26.442), which is compiled
 * from a copy given at build time (EVS_SRC) and is not part of easyims. This file sets the
 * encoder up as EVS_cod's command line would, without files, and encodes one 20 ms frame at a
 * time into the bits of the RTP payload (TS 26.445 A.2: most significant bit first).
 */
#include <stdlib.h>
#include <string.h>
#include "options.h"
#include "stl.h"
#include "stat_enc_fx.h"
#include "prot_fx.h"

typedef struct
{
    Encoder_State_fx st;
    Indice_fx ind_list[MAX_NUM_INDICES];
} easyims_evs_enc;

/* EVS_cod's mode for a bit rate: some rates are coded in mode 1, others in mode 2 */
static Word16 mode_of(Word32 brate)
{
    switch (brate)
    {
    case 9600:
    case 16400:
    case 24400:
    case 48000:
    case 96000:
    case 128000:
        return MODE2;
    default:
        return MODE1;
    }
}

/* fs: 8000, 16000, 32000 or 48000; brate: an EVS primary rate; bw: 0 NB, 1 WB, 2 SWB, 3 FB;
   dtx: 1 to send SID and NO_DATA frames in silence */
void *easyims_evs_enc_new(int fs, int brate, int bw, int dtx)
{
    easyims_evs_enc *e = (easyims_evs_enc *)calloc(1, sizeof(easyims_evs_enc));
    Encoder_State_fx *st;
    if (e == NULL)
    {
        return NULL;
    }
    st = &e->st;
    st->input_Fs_fx = fs;
    st->total_brate_fx = brate;
    st->Opt_AMR_WB_fx = 0;
    st->Opt_RF_ON = 0;
    st->rf_fec_offset = 0;
    st->rf_fec_indicator = 1;
    st->max_bwidth_fx = (Word16)bw;
    /* no wider than the sampling rate allows */
    if (fs == 8000 && st->max_bwidth_fx > NB) st->max_bwidth_fx = NB;
    if (fs == 16000 && st->max_bwidth_fx > WB) st->max_bwidth_fx = WB;
    if (fs == 32000 && st->max_bwidth_fx > SWB) st->max_bwidth_fx = SWB;
    st->interval_SID_fx = FIXED_SID_RATE;
    st->var_SID_rate_flag_fx = 1;
    st->Opt_HE_SAD_ON_fx = 0;
    st->Opt_SC_VBR_fx = 0;
    st->last_Opt_SC_VBR_fx = 0;
    st->Opt_DTX_ON_fx = (Word16)(dtx != 0);
    st->bitstreamformat = MIME;
    st->codec_mode = mode_of(brate);
    st->last_codec_mode = st->codec_mode;
    st->input_frame_fx = (Word16)(fs / 50);
    st->ind_list_fx = e->ind_list;
    init_encoder_fx(st);
    return e;
}

/* Changes the bit rate, as a codec mode request asks */
void easyims_evs_enc_set_rate(void *h, int brate)
{
    easyims_evs_enc *e = (easyims_evs_enc *)h;
    e->st.total_brate_fx = brate;
    e->st.codec_mode = mode_of(brate);
}

/* One 20 ms frame of fs/50 samples in; its bits, packed MSB first, out (at most 320 bytes).
   Returns the number of bits: 0 for NO_DATA (DTX). */
int easyims_evs_enc_frame(void *h, const short *pcm, unsigned char *out)
{
    easyims_evs_enc *e = (easyims_evs_enc *)h;
    Encoder_State_fx *st = &e->st;
    Word16 data[L_FRAME48k];
    Word16 bits = 0;
    memcpy(data, pcm, sizeof(Word16) * st->input_frame_fx);
    evs_enc_fx(st, data, st->input_frame_fx);
    indices_to_serial(st, out, &bits);
    reset_indices_enc_fx(st);
    return bits;
}

void easyims_evs_enc_free(void *h)
{
    easyims_evs_enc *e = (easyims_evs_enc *)h;
    if (e != NULL)
    {
        destroy_encoder_fx(&e->st);
        free(e);
    }
}
