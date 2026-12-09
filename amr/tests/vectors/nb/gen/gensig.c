/* Generates the synthetic 8 kHz test input (16-bit LE PCM) used for the AMR-NB vectors. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <math.h>

static uint32_t rng = 12345;
static double urand(void) { rng = rng * 1664525u + 1013904223u; return (rng >> 8) / 16777216.0; }
static double nrand(void) { double s = 0; for (int i = 0; i < 6; i++) s += urand(); return (s - 3.0) * 1.41; }

#define FS 8000.0
typedef struct { double b0, a1, a2, y1, y2; } Res;
static void res_set(Res *r, double f, double bw) {
    double R = exp(-M_PI * bw / FS), th = 2 * M_PI * f / FS;
    r->a1 = 2 * R * cos(th); r->a2 = -R * R; r->b0 = (1 - R) * 2;
}
static double res_run(Res *r, double x) { double y = r->b0 * x + r->a1 * r->y1 + r->a2 * r->y2; r->y2 = r->y1; r->y1 = y; return y; }

static int16_t clip(double v) { if (v > 32767) return 32767; if (v < -32768) return -32768; return (int16_t)lrint(v); }

static FILE *out; static long nsamp = 0;
static void put(double v) { int16_t s = clip(v); fwrite(&s, 2, 1, out); nsamp++; }

static Res f1, f2, f3; static double phase = 0;
/* one "syllable" of voiced speech: n samples, f0 start/end, formants, peak amplitude */
static void voiced(int n, double f0a, double f0b, double F1, double F2, double F3, double amp, double noise) {
    res_set(&f1, F1, 80); res_set(&f2, F2, 120); res_set(&f3, F3, 160);
    for (int i = 0; i < n; i++) {
        double t = (double)i / n;
        double f0 = f0a + (f0b - f0a) * t;
        double env = sin(M_PI * t); env = env * env;
        phase += f0 / FS;
        double ex = 0;
        if (phase >= 1) { phase -= 1; ex = 1.0; }
        ex = ex * 60 + nrand() * 0.02 * 60;
        double y = res_run(&f1, ex) * 1.0 + res_run(&f2, ex) * 0.5 + res_run(&f3, ex) * 0.25;
        put(y * amp * env / 30 + nrand() * noise);
    }
}
static Res hp;
static void unvoiced(int n, double fc, double amp, double noise) {
    res_set(&hp, fc, 1500);
    for (int i = 0; i < n; i++) {
        double t = (double)i / n, env = sin(M_PI * t);
        put(res_run(&hp, nrand()) * amp * env + nrand() * noise);
    }
}
static void tone(int n, double f, double amp) { for (int i = 0; i < n; i++) put(amp * sin(2 * M_PI * f * i / FS)); }
static void chirp(int n, double fa, double fb, double amp) {
    double ph = 0; for (int i = 0; i < n; i++) { double f = fa + (fb - fa) * i / n; ph += 2 * M_PI * f / FS; put(amp * sin(ph)); }
}
static void noise(int n, double amp) { for (int i = 0; i < n; i++) put(nrand() * amp); }
static void silence(int n) { for (int i = 0; i < n; i++) put(0); }
static void speech(int nsyl, double amp, double bg) {
    static const double F[][3] = {{730,1090,2440},{270,2290,3010},{300,870,2240},{530,1840,2480},{660,1720,2410},{570,840,2410},{440,1020,2240}};
    for (int k = 0; k < nsyl; k++) {
        int v = (int)(urand() * 7);
        double f0 = 90 + urand() * 180;
        if (urand() < 0.4) unvoiced(400 + (int)(urand() * 1200), 2500 + urand() * 1200, amp * 0.15, bg);
        voiced(1200 + (int)(urand() * 2400), f0, f0 * (0.7 + urand() * 0.6), F[v][0], F[v][1], F[v][2], amp, bg);
        if (urand() < 0.3) noise(160 + (int)(urand() * 800), bg);
    }
}

int main(int argc, char **argv) {
    out = fopen(argv[1], "wb");
    int F = 160;
    silence(30 * F);
    speech(12, 9000, 2);              /* clean speech */
    noise(40 * F, 25);                /* low background noise: DTX */
    speech(10, 4000, 200);            /* speech in noise */
    noise(60 * F, 200);               /* background noise: DTX/SID */
    silence(40 * F);
    tone(20 * F, 440, 8000);
    tone(15 * F, 1000, 16000);
    tone(10 * F, 3400, 12000);
    chirp(30 * F, 100, 3900, 10000);
    tone(10 * F, 200, 32767);         /* full-scale low tone */
    noise(20 * F, 6000);              /* loud white noise */
    for (int i = 0; i < 15 * F; i++) put((i / 20) % 2 ? 32767 : -32768); /* square wave at clip level */
    speech(6, 60000, 0);              /* heavily clipped speech */
    for (int i = 0; i < 10 * F; i++) put(i % 97 == 0 ? 32767 : (i % 97 == 50 ? -32768 : 0)); /* impulses */
    for (int i = 0; i < 10 * F; i++) put(12000);                 /* DC */
    for (int i = 0; i < 10 * F; i++) put((i % 160) * 400 - 32000); /* sawtooth */
    speech(8, 300, 1);                /* very quiet speech */
    silence(20 * F);
    speech(10, 15000, 50);            /* loud speech */
    noise(50 * F, 60);
    speech(6, 7000, 60);
    silence(25 * F);
    while (nsamp % F) put(0);
    fclose(out);
    fprintf(stderr, "%ld frames\n", nsamp / F);
    return 0;
}
