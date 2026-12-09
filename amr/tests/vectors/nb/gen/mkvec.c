/* Generates AMR-NB test vectors with the opencore-amr reference.
 * usage: mkvec input.pcm outdir */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <interf_enc.h>
#include <interf_dec.h>

static const int BITS[16] = {95, 103, 118, 134, 148, 159, 204, 244, 39, 0, 0, 0, 0, 0, 0, 0};
static int nbytes(int ft) { return (BITS[ft & 15] + 7) / 8; }

static uint32_t rng = 777;
static uint32_t rnd(void) { rng = rng * 1664525u + 1013904223u; return rng >> 8; }

static uint64_t fnv(const short *pcm) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (int i = 0; i < 160; i++) {
        uint8_t b[2] = {(uint8_t)pcm[i], (uint8_t)((uint16_t)pcm[i] >> 8)};
        for (int k = 0; k < 2; k++) { h ^= b[k]; h *= 0x100000001b3ULL; }
    }
    return h;
}
static void put64(FILE *f, uint64_t h) { for (int i = 0; i < 8; i++) fputc((int)(h >> (8 * i)) & 255, f); }

static short *pcm; static int nframes;
static char *dir;
static FILE *fop(const char *name) {
    char p[1024]; snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "wb"); if (!f) { perror(p); exit(1); } return f;
}

/* frame store */
typedef struct { int ft; int len; uint8_t b[64]; } Fr;
static Fr *frames;

/* encode all frames; modes[i] is the mode for frame i. writes frames[] */
static void encode(int dtx, const int *modes) {
    void *e = Encoder_Interface_init(dtx);
    for (int i = 0; i < nframes; i++) {
        uint8_t out[64];
        short frame[160]; /* the encoder high-pass filters its input in place */
        memcpy(frame, pcm + 160 * i, sizeof frame);
        int n = Encoder_Interface_Encode(e, (enum Mode)modes[i], frame, out, 0);
        int ft = (out[0] >> 3) & 15;
        frames[i].ft = ft;
        frames[i].len = nbytes(ft);
        if (n != 1 + frames[i].len) { fprintf(stderr, "len mismatch ft %d n %d\n", ft, n); exit(1); }
        memcpy(frames[i].b, out + 1, frames[i].len);
    }
    Encoder_Interface_exit(e);
}

/* decode frames[] (len may differ from nbytes; ft 0xFF = lost); write hashes and/or pcm */
static void decode(FILE *hash, FILE *raw) {
    void *d = Decoder_Interface_init();
    short out[160];
    for (int i = 0; i < nframes; i++) {
        uint8_t in[64];
        memset(in, 0, sizeof in);
        int ft = frames[i].ft;
        int bfi = 0;
        if (ft == 0xFF || (ft >= 9 && ft <= 14)) { bfi = 1; ft = 15; }
        in[0] = (uint8_t)(ft << 3 | 4);
        int n = frames[i].len; if (n > nbytes(ft)) n = nbytes(ft);
        if (!bfi) memcpy(in + 1, frames[i].b, n);
        memset(out, 0x55, sizeof out);
        Decoder_Interface_Decode(d, in, out, bfi);
        if (hash) put64(hash, fnv(out));
        if (raw) fwrite(out, 2, 160, raw);
    }
    Decoder_Interface_exit(d);
}

int main(int argc, char **argv) {
    FILE *f = fopen(argv[1], "rb");
    dir = argv[2];
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    nframes = sz / 320;
    pcm = malloc(sz); fread(pcm, 2, sz / 2, f); fclose(f);
    frames = calloc(nframes, sizeof(Fr));
    int *modes = malloc(sizeof(int) * nframes);
    char name[256];

    for (int dtx = 0; dtx < 2; dtx++) {
        for (int m = 0; m < 8; m++) {
            for (int i = 0; i < nframes; i++) modes[i] = m;
            encode(dtx, modes);
            snprintf(name, sizeof name, "enc_m%d_dtx%d.bin", m, dtx);
            FILE *o = fop(name);
            for (int i = 0; i < nframes; i++) { fputc(frames[i].ft, o); fwrite(frames[i].b, 1, frames[i].len, o); }
            fclose(o);
            snprintf(name, sizeof name, "dec_m%d_dtx%d.hash", m, dtx);
            o = fop(name); decode(o, NULL); fclose(o);
        }
        /* mode switching: a new random mode every 1..12 frames */
        int m = 0, left = 0;
        for (int i = 0; i < nframes; i++) {
            if (left-- <= 0) { m = rnd() % 8; left = rnd() % 12; }
            modes[i] = m;
        }
        encode(dtx, modes);
        snprintf(name, sizeof name, "enc_switch_dtx%d.bin", dtx);
        FILE *o = fop(name);
        for (int i = 0; i < nframes; i++) { fputc(modes[i], o); fputc(frames[i].ft, o); fwrite(frames[i].b, 1, frames[i].len, o); }
        fclose(o);
        snprintf(name, sizeof name, "dec_switch_dtx%d.hash", dtx);
        o = fop(name); decode(o, NULL); fclose(o);
    }

    /* damaged stream, built from the DTX mode switching stream (still in frames[]) */
    int burst = 0;
    for (int i = 0; i < nframes; i++) {
        Fr *fr = &frames[i];
        uint32_t r = rnd() % 1000;
        if (burst > 0) { burst--; fr->ft = 0xFF; fr->len = 0; continue; }
        if (r < 10) { burst = 2 + rnd() % 8; fr->ft = 0xFF; fr->len = 0; }
        else if (r < 90) { fr->ft = 0xFF; fr->len = 0; }                                   /* lost */
        else if (r < 150) { int k = 1 + rnd() % 5;                                         /* bit errors */
            for (int j = 0; j < k && fr->len; j++) { int b = rnd() % (fr->len * 8); fr->b[b / 8] ^= 0x80 >> (b % 8); } }
        else if (r < 175) { fr->len = fr->len ? rnd() % fr->len : 0; }                      /* truncated */
        else if (r < 200) { fr->ft = rnd() % 16; fr->len = rnd() % 40;                     /* garbage */
            for (int j = 0; j < fr->len; j++) fr->b[j] = rnd(); }
        else if (r < 215) { fr->ft = 8; fr->len = 5; for (int j = 0; j < 5; j++) fr->b[j] = rnd(); } /* garbage SID */
        else if (r < 225) { fr->ft = 15; fr->len = 0; }                                    /* NO_DATA */
        else if (r < 235) { int k = rnd() % 20; for (int j = 0; j < k; j++) fr->b[fr->len + j] = rnd(); fr->len += k; } /* long */
        /* zero unused bytes past the frame's length so the stored frame is what's decoded */
        for (int j = fr->len; j < 64; j++) fr->b[j] = 0;
    }
    FILE *o = fop("dec_damaged.bin");
    for (int i = 0; i < nframes; i++) { fputc(frames[i].ft, o); fputc(frames[i].len, o); fwrite(frames[i].b, 1, frames[i].len, o); }
    fclose(o);
    o = fop("dec_damaged.pcm"); decode(NULL, o); fclose(o);
    return 0;
}
