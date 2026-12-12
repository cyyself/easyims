/*
 * easyims's glue to the EVS decoder of 3GPP's reference code (TS 26.442), which is compiled
 * from a copy given at build time (EVS_SRC) and is not part of easyims. It decodes one frame
 * at a time from the bits of an RTP payload, as EvsRXlib.c does after its jitter buffer: the
 * decoder is set up by the first frame that comes, and a lost frame is concealed.
 */
#include <stdlib.h>
#include <string.h>
#include "options.h"
#include "stl.h"
#include "stat_dec_fx.h"
#include "prot_fx.h"

typedef struct
{
    Decoder_State_fx st;
    UWord16 bit_stream[MAX_BITS_PER_FRAME + 16];
} easyims_evs_dec;

/* The frame type of an EVS primary frame of so many bits (TS 26.445 Table A.1) */
static Word16 type_of(int bits)
{
    switch (bits * 50)
    {
    case 0: return NO_DATA_TYPE;
    case SID_2k40: return PRIMARY_SID;
    case PPP_NELP_2k80: return PRIMARY_2800;
    case ACELP_7k20: return PRIMARY_7200;
    case ACELP_8k00: return PRIMARY_8000;
    case ACELP_9k60: return PRIMARY_9600;
    case ACELP_13k20: return PRIMARY_13200;
    case ACELP_16k40: return PRIMARY_16400;
    case ACELP_24k40: return PRIMARY_24400;
    case ACELP_32k: return PRIMARY_32000;
    case ACELP_48k: return PRIMARY_48000;
    case ACELP_64k: return PRIMARY_64000;
    case HQ_96k: return PRIMARY_96000;
    case HQ_128k: return PRIMARY_128000;
    default: return -1;
    }
}

/* fs: the output rate, 8000, 16000, 32000 or 48000 */
void *easyims_evs_dec_new(int fs)
{
    easyims_evs_dec *d = (easyims_evs_dec *)calloc(1, sizeof(easyims_evs_dec));
    Decoder_State_fx *st;
    if (d == NULL)
    {
        return NULL;
    }
    st = &d->st;
    st->bit_stream_fx = d->bit_stream;
    st->output_Fs_fx = fs;
    st->Opt_AMR_WB_fx = 0;
    st->Opt_VOIP_fx = 1;
    st->bitstreamformat = VOIP_RTPDUMP;
    st->amrwb_rfc4867_flag = -1;
    st->output_frame_fx = (Word16)(fs / 50);
    reset_indices_dec_fx(st);
    st->codec_mode = 0; /* not known until the first frame */
    return d;
}

/* One frame's bits (MSB first), or data NULL for a lost frame; fs/50 samples out.
   Returns 0, or -1 for a frame size that isn't an EVS primary rate (then it's concealed). */
int easyims_evs_dec_frame(void *h, const unsigned char *data, int bits, short *pcm)
{
    easyims_evs_dec *d = (easyims_evs_dec *)h;
    Decoder_State_fx *st = &d->st;
    Word16 type = data != NULL ? type_of(bits) : -1;
    int bad = data != NULL && type < 0;
    UWord8 *p = (UWord8 *)data;
    if (data != NULL && !bad)
    {
        if (st->codec_mode != 0)
        {
            read_indices_from_djb_fx(st, p, (Word16)bits, 0, type, 1, 0, 0);
        }
        else
        {
            /* set up by the first frame; parse it again, as init_decoder_fx() resets the rate */
            st->ini_frame_fx = 0;
            st->prev_use_partial_copy = 0;
            init_decoder_fx(st);
            read_indices_from_djb_fx(st, p, (Word16)bits, 0, type, 1, 0, 0);
        }
    }
    else if (st->codec_mode != 0)
    {
        read_indices_from_djb_fx(st, NULL, 0, 0, 0, 0, 0, 0);
    }
    if (st->codec_mode == MODE1)
    {
        evs_dec_fx(st, pcm, FRAMEMODE_NORMAL);
    }
    else if (st->codec_mode == MODE2)
    {
        evs_dec_fx(st, pcm, st->bfi_fx == 0 ? FRAMEMODE_NORMAL : FRAMEMODE_MISSING);
    }
    if (st->codec_mode == MODE1 || st->codec_mode == MODE2)
    {
        if (st->ini_frame_fx < MAX_FRAME_COUNTER)
        {
            st->ini_frame_fx++;
        }
    }
    else
    {
        memset(pcm, 0, sizeof(short) * st->output_frame_fx);
    }
    return bad ? -1 : 0;
}

void easyims_evs_dec_free(void *h)
{
    easyims_evs_dec *d = (easyims_evs_dec *)h;
    if (d != NULL)
    {
        destroy_decoder(&d->st);
        free(d);
    }
}
