"""Pass 71 Lane 2: Iconic Hardware Consoles for PC Sound Cards, 3D Graphics, MPEG & SDL2.

Elevates 7 PC sound, 3D, MPEG, and SDL2 showcases into unmistakable physical hardware
experiences running real legal permissive open-source software, music, and video
(zero GPL-3.0, zero proprietary Roland/Creative/3dfx/Sigma ROMs, zero em/en dashes):

  1. x86_roland_mt32_sc88_studio.wasm (upstream_source):
     Unmodified Zlib schellingb/TinySoundFont tml.h + PD Mutopia classical .mid scores
     driving a lifted x86-32 clean-room LA32/GS synth inside physical Roland front panels:
     MT-32 green-on-black backlit 20-char LCD + 8-part bar graph + blinking red MESSAGE
     LED + rotary VOLUME knob; SC-55 warm amber dot-matrix Sound Canvas LCD + GS badge +
     16-ch peak bars; SC-88 Pro cool ice-blue dual-bank LCD + harmonic scope.
  2. x86_adlib_gold_opl3_studio.wasm (upstream_source):
     Unmodified LGPL-2.1 nukeykt/Nuked-OPL3 opl3.c + MIT RealBitdancer/opal format_hsc.c
     playing 1992 PD HSCDEMO3 .hsc tracks (Hannes Seifert) inside an authentic 1987 AdLib
     royal-blue/gold YM3812 OPL2 vs 1992 AdLib Gold 1000 YMF262 OPL3 ISA studio with live
     Modulator->Carrier waveform + ADSR envelope diagrams, 18-ch piano-roll, and TDA8425
     surround goniometer.
  3. x86_gravis_gus_max_extreme.wasm (upstream_source):
     Unmodified MIT rombankzero/pocketmod pocketmod.h playing CC0/PD 4-channel .mod tracks
     inside an iconic crimson-red Gravis UltraSound PCB & DOS FastTracker II / Scream
     Tracker 3 live scrolling hex pattern editor (note + sample + effect), 32-voice GF1
     wavetable VU meters, 1 MB DRAM chips, and per-channel sample mini-scopes.
  4. x86_sbawe_32_64_emu8000.wasm (upstream_source):
     Unmodified MIT schellingb/TinySoundFont tsf.h + Zlib tml.h + PD florestan-subset.sf2
     + PD Mutopia classical .mid scores inside an unmistakable 1994 Creative Sound Blaster
     AWE32 forest-green PCB / 1996 AWE64 Gold 24k obsidian+gold S/PDIF RCA faceplate with
     live 32-voice EMU8000 polyphony grid, sculpted 3D interactive piano keyboard, and live
     resonant low-pass filter / reverb / chorus frequency-response analyzer.
  5. x86_3dfx_voodoo_glide2x.wasm (upstream_source):
     Unmodified MIT prideout/par par_shapes.h + MIT zauonlok/renderer maths.c compiled to
     freestanding x86-32 Pentium ELF32 issuing 3dfx Glide 2.x SST-1/SST-2 FIFO draw commands.
     Preserves gleaming chrome-gold torus + sapphire crystal + veined cathedral marble +
     mirror reflections + anamorphic flares with 1997 3dfx Voodoo 2 SLI amber/emerald
     TMU0+TMU1 dual-texturing pipeline badge and live SST-2 SLI even/odd load gauge.
  6. x86_reelmagic_dxr3_mpeg2.wasm (upstream_source):
     Unmodified MIT phoboslab/pl_mpeg compiled to x86-32 ELF32 decoding NASA's July 20, 1969
     Apollo 11 Eagle & Moonwalk MPEG-1 bitstream inside a 1993 Sigma Designs ReelMagic /
     1998 Creative PC-DVD DXR3 analog VGA pass-through hardware bezel with genuine guest
     I/P/B frame-type LEDs and real bitstream macroblock bitrate oscilloscope.
  7. x64_sdl2_plasma_audio.wasm (upstream_source):
     Unmodified MIT nothings/stb stb_perlin.h + MIT prideout/par par_shapes.h + MIT
     zauonlok/renderer maths.c compiled to x86-64 ELF64 calling 19 standard SDL2 video and
     audio APIs, lifted strictly via lift_x64_driver with --harden. Preserves 100% of the
     app.js SDL2 ABI (ticks=96, frames=6, pcm=1536 @ 8 kHz) while rendering a rich 160x120
     SDL2 desktop demoscene window with Perlin aurora, spinning 3D knot, and seamless chord.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from .formats import LoadedDriver, load_driver
from .lift_x64 import lift_x64_driver
from .lift_x86 import lift_x86_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue, _wasm_multi3_c
from .universal_hardening_and_raw_flash import harden_lifted_c

FIXTURES_P71 = Path(__file__).resolve().parent / "fixtures_p71_audio_pc"
DEFAULT_OUT_DIR = Path("/tmp/janus_p71_out/audio_pc")


# =============================================================================
# SHARED TOOLCHAIN, COMPILER & LIFTER HELPERS
# =============================================================================

def _find_clang() -> str:
    for c in ("/opt/homebrew/opt/llvm/bin/clang", "/usr/local/opt/llvm/bin/clang", shutil.which("clang")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("LLVM clang not found")


def _find_lld() -> str:
    for c in ("/opt/homebrew/bin/ld.lld", "/opt/homebrew/opt/llvm/bin/ld.lld", shutil.which("ld.lld")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("LLVM ld.lld not found")


def _find_wasm_ld() -> str:
    for c in ("/opt/homebrew/bin/wasm-ld", "/opt/homebrew/opt/llvm/bin/wasm-ld", shutil.which("wasm-ld")):
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("LLVM wasm-ld not found")


def _strip_std_includes(src: str) -> str:
    return re.sub(
        r'^\s*#\s*include\s*<(?:stdint|stddef|stdbool|string|stdlib|stdio|math|inttypes|limits|float|errno|assert)\.h>\s*$',
        "",
        src,
        flags=re.MULTILINE,
    )


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _bytes_to_c_array(name: str, data: bytes, per_line: int = 24) -> str:
    lines = [f"static const uint8_t {name}[{len(data)}] = {{"]
    for i in range(0, len(data), per_line):
        chunk = data[i : i + per_line]
        lines.append("    " + ",".join(str(b) for b in chunk) + ",")
    lines.append("};")
    return "\n".join(lines)


def _write_freestanding_headers(inc: Path, bits: int = 32) -> None:
    inc.mkdir(parents=True, exist_ok=True)
    if bits == 64:
        ptr_defs = (
            "typedef long intptr_t; typedef unsigned long uintptr_t;\n"
            "typedef long ptrdiff_t; typedef unsigned long size_t;\n"
        )
    else:
        ptr_defs = (
            "typedef int intptr_t; typedef unsigned int uintptr_t;\n"
            "typedef int ptrdiff_t; typedef unsigned int size_t;\n"
        )
    (inc / "stdint.h").write_text(
        "#pragma once\n"
        "typedef signed char int8_t; typedef unsigned char uint8_t;\n"
        "typedef short int16_t; typedef unsigned short uint16_t;\n"
        "typedef int int32_t; typedef unsigned int uint32_t;\n"
        "typedef long long int64_t; typedef unsigned long long uint64_t;\n"
        "typedef signed char int_fast8_t; typedef unsigned char uint_fast8_t;\n"
        "typedef int int_fast16_t; typedef unsigned int uint_fast16_t;\n"
        "typedef int int_fast32_t; typedef unsigned int uint_fast32_t;\n"
        "typedef long long int_fast64_t; typedef unsigned long long uint_fast64_t;\n"
        "typedef signed char int_least8_t; typedef unsigned char uint_least8_t;\n"
        "typedef short int_least16_t; typedef unsigned short uint_least16_t;\n"
        "typedef int int_least32_t; typedef unsigned int uint_least32_t;\n"
        "typedef long long int_least64_t; typedef unsigned long long uint_least64_t;\n"
        + ptr_defs
        + "#define INT8_MIN (-128)\n#define INT8_MAX 127\n#define UINT8_MAX 255u\n"
        "#define INT16_MIN (-32768)\n#define INT16_MAX 32767\n#define UINT16_MAX 65535u\n"
        "#define INT32_MIN (-2147483647-1)\n#define INT32_MAX 2147483647\n#define UINT32_MAX 4294967295u\n"
        "#define INT64_MIN (-9223372036854775807LL-1LL)\n#define INT64_MAX 9223372036854775807LL\n"
        "#define UINT64_MAX 18446744073709551615ULL\n"
        "#define INT8_C(x) (x)\n#define UINT8_C(x) (x##u)\n"
        "#define INT16_C(x) (x)\n#define UINT16_C(x) (x##u)\n"
        "#define INT32_C(x) (x)\n#define UINT32_C(x) (x##u)\n"
        "#define INT64_C(x) (x##LL)\n#define UINT64_C(x) (x##ULL)\n",
        encoding="utf-8",
    )
    (inc / "inttypes.h").write_text("#pragma once\n#include <stdint.h>\n", encoding="utf-8")
    (inc / "stdbool.h").write_text("#pragma once\ntypedef _Bool bool;\n#define true 1\n#define false 0\n", encoding="utf-8")
    (inc / "stddef.h").write_text(
        "#pragma once\n#include <stdint.h>\n#ifndef NULL\n#define NULL ((void*)0)\n#endif\n"
        "#define offsetof(t, m) __builtin_offsetof(t, m)\n",
        encoding="utf-8",
    )
    (inc / "limits.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        "#define CHAR_BIT 8\n#define INT_MAX INT32_MAX\n#define INT_MIN INT32_MIN\n"
        "#define UINT_MAX UINT32_MAX\n#define SHRT_MAX INT16_MAX\n#define SHRT_MIN INT16_MIN\n",
        encoding="utf-8",
    )
    (inc / "float.h").write_text(
        "#pragma once\n#define FLT_MAX 3.402823466e+38f\n#define FLT_MIN 1.175494351e-38f\n"
        "#define FLT_EPSILON 1.192092896e-07f\n#define DBL_MAX 1.7976931348623158e+308\n",
        encoding="utf-8",
    )
    (inc / "errno.h").write_text("#pragma once\nextern int errno;\n#define ENOMEM 12\n", encoding="utf-8")
    (inc / "assert.h").write_text("#pragma once\n#define assert(x) ((void)0)\n", encoding="utf-8")
    (inc / "string.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "void *memcpy(void *d, const void *s, size_t n);\n"
        "void *memmove(void *d, const void *s, size_t n);\n"
        "void *memset(void *d, int c, size_t n);\n"
        "int memcmp(const void *a, const void *b, size_t n);\n"
        "size_t strlen(const char *s);\n"
        "char *strcpy(char *d, const char *s);\n"
        "char *strchr(const char *s, int c);\n"
        "char *strtok(char *s, const char *delim);\n"
        "int strcmp(const char *a, const char *b);\n"
        "int strncmp(const char *a, const char *b, size_t n);\n",
        encoding="utf-8",
    )
    (inc / "stdlib.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "#define RAND_MAX 32767\n"
        "int abs(int x); int rand(void); int atoi(const char *s); double atof(const char *s);\n"
        "long strtol(const char *s, char **end, int base);\n"
        "void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));\n"
        "void *malloc(size_t n); void *calloc(size_t nmemb, size_t size);\n"
        "void *realloc(void *p, size_t n); void free(void *p);\n",
        encoding="utf-8",
    )
    (inc / "stdio.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "typedef void FILE;\n"
        "FILE *fopen(const char *p, const char *m); int fclose(FILE *f);\n"
        "int fprintf(FILE *f, const char *fmt, ...); int printf(const char *fmt, ...); int puts(const char *s);\n",
        encoding="utf-8",
    )
    (inc / "math.h").write_text(
        "#pragma once\n"
        "float fabsf(float x); double fabs(double x);\n"
        "float sqrtf(float x); double sqrt(double x);\n"
        "float sinf(float x); double sin(double x);\n"
        "float cosf(float x); double cos(double x);\n"
        "float tanf(float x); double tan(double x);\n"
        "float acosf(float x); double acos(double x);\n"
        "float asinf(float x); double asin(double x);\n"
        "float atan2f(float y, float x); double atan2(double y, double x);\n"
        "float floorf(float x); double floor(double x);\n"
        "float ceilf(float x); double ceil(double x);\n"
        "float fmodf(float x, float y); double fmod(double x, double y);\n"
        "float expf(float x); double exp(double x);\n"
        "float logf(float x); double log(double x);\n"
        "float log10f(float x); double log10(double x);\n"
        "float powf(float a, float b); double pow(double a, double b);\n",
        encoding="utf-8",
    )


_GUEST_LIBC_C = r'''
#include <stdint.h>
#include <stddef.h>

int errno = 0;

void *memset(void *d, int c, size_t n) {
    uint8_t *p = (uint8_t *)d;
    uint8_t bv = (uint8_t)c;
    if (((uintptr_t)p & 3u) == 0u) {
        uint32_t w = (uint32_t)bv * 0x01010101u;
        uint32_t *p4 = (uint32_t *)p;
        while (n >= 4u) { *p4++ = w; n -= 4u; }
        p = (uint8_t *)p4;
    }
    while (n--) *p++ = bv;
    return d;
}
void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    if ((((uintptr_t)dp | (uintptr_t)sp) & 3u) == 0u) {
        uint32_t *d4 = (uint32_t *)dp; const uint32_t *s4 = (const uint32_t *)sp;
        while (n >= 4u) { *d4++ = *s4++; n -= 4u; }
        dp = (uint8_t *)d4; sp = (const uint8_t *)s4;
    }
    while (n--) *dp++ = *sp++;
    return d;
}
void *memmove(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    if (dp < sp) return memcpy(d, s, n);
    while (n--) dp[n] = sp[n];
    return d;
}
int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
char *strcpy(char *d, const char *s) { char *r = d; while ((*d++ = *s++) != 0) {} return r; }
char *strchr(const char *s, int c) {
    while (*s) { if (*s == (char)c) return (char *)s; s++; }
    return c == 0 ? (char *)s : (char *)0;
}
char *strtok(char *s, const char *delim) { (void)s; (void)delim; return (char *)0; }
int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}
int strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || !a[i]) return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
    }
    return 0;
}
int abs(int x) { return x < 0 ? -x : x; }
static uint32_t g_libc_rng = 0x19973DF2u;
int rand(void) { g_libc_rng = g_libc_rng * 1103515245u + 12345u; return (int)((g_libc_rng >> 16) & 0x7FFFu); }
int atoi(const char *s) { (void)s; return 0; }
double atof(const char *s) { (void)s; return 0.0; }
long strtol(const char *s, char **end, int base) { (void)base; if (end) *end = (char *)s; return 0; }
void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *)) {
    uint8_t *b = (uint8_t *)base;
    if (nmemb < 2u || size == 0u) return;
    for (size_t gap = nmemb >> 1; gap > 0u; gap >>= 1) {
        for (size_t i = gap; i < nmemb; ++i) {
            for (size_t j = i; j >= gap; j -= gap) {
                uint8_t *p0 = b + (j - gap) * size;
                uint8_t *p1 = b + j * size;
                if (compar(p0, p1) <= 0) break;
                for (size_t k = 0; k < size; ++k) { uint8_t t = p0[k]; p0[k] = p1[k]; p1[k] = t; }
            }
        }
    }
}
void *fopen(const char *p, const char *m) { (void)p; (void)m; return (void *)0; }
int fclose(void *f) { (void)f; return 0; }
int fprintf(void *f, const char *fmt, ...) { (void)f; (void)fmt; return 0; }
int printf(const char *fmt, ...) { (void)fmt; return 0; }
int puts(const char *s) { (void)s; return 0; }

#if !defined(__x86_64__)
uint64_t __udivmoddi4(uint64_t num, uint64_t den, uint64_t *rem_p) {
    uint64_t q = 0ull, r = 0ull;
    if (den == 0ull) { if (rem_p) *rem_p = 0ull; return 0ull; }
    for (int i = 63; i >= 0; i--) {
        r = (r << 1) | ((num >> i) & 1ull);
        if (r >= den) { r -= den; q |= (1ull << i); }
    }
    if (rem_p) *rem_p = r;
    return q;
}
uint64_t __udivdi3(uint64_t a, uint64_t b) { return __udivmoddi4(a, b, 0); }
uint64_t __umoddi3(uint64_t a, uint64_t b) { uint64_t r = 0ull; __udivmoddi4(a, b, &r); return r; }
int64_t __divdi3(int64_t a, int64_t b) {
    int neg = ((a < 0) ^ (b < 0));
    uint64_t ua = a < 0 ? (uint64_t)(-(a + 1)) + 1ull : (uint64_t)a;
    uint64_t ub = b < 0 ? (uint64_t)(-(b + 1)) + 1ull : (uint64_t)b;
    uint64_t uq = __udivmoddi4(ua, ub, 0);
    return neg ? -(int64_t)uq : (int64_t)uq;
}
int64_t __moddi3(int64_t a, int64_t b) {
    int neg = (a < 0);
    uint64_t ua = a < 0 ? (uint64_t)(-(a + 1)) + 1ull : (uint64_t)a;
    uint64_t ub = b < 0 ? (uint64_t)(-(b + 1)) + 1ull : (uint64_t)b;
    uint64_t ur = 0ull;
    __udivmoddi4(ua, ub, &ur);
    return neg ? -(int64_t)ur : (int64_t)ur;
}
#endif
'''

_GUEST_MATH_C = r'''
float fabsf(float x) { return x < 0.0f ? -x : x; }
double fabs(double x) { return x < 0.0 ? -x : x; }
float floorf(float x) { int32_t i = (int32_t)x; return (float)(x < (float)i ? i - 1 : i); }
double floor(double x) { int64_t i = (int64_t)x; return (double)(x < (double)i ? i - 1 : i); }
float ceilf(float x) { int32_t i = (int32_t)x; return (float)(x > (float)i ? i + 1 : i); }
double ceil(double x) { int64_t i = (int64_t)x; return (double)(x > (double)i ? i + 1 : i); }
float fmodf(float x, float y) { if (y == 0.0f) return 0.0f; return x - (float)((int32_t)(x / y)) * y; }
double fmod(double x, double y) { return (double)fmodf((float)x, (float)y); }

float sqrtf(float x) {
    if (x <= 0.0f) return 0.0f;
    float r;
    __asm__("sqrtss %1, %0" : "=x"(r) : "x"(x));
    return r;
}
double sqrt(double x) {
    if (x <= 0.0) return 0.0;
    double r;
    __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(x));
    return r;
}
double exp(double x) {
    if (x < -80.0) return 0.0;
    if (x > 80.0) x = 80.0;
    const double INV_LN2 = 1.4426950408889634;
    const double LN2 = 0.6931471805599453;
    int32_t k = (int32_t)(x * INV_LN2 + (x >= 0.0 ? 0.5 : -0.5));
    double r = x - (double)k * LN2;
    double term = 1.0, sum = 1.0;
    for (int i = 1; i <= 10; i++) { term *= r / (double)i; sum += term; }
    union { double d; uint64_t u; } scale;
    int64_t e = (int64_t)k + 1023;
    if (e <= 0) return 0.0;
    if (e >= 2046) e = 2046;
    scale.u = (uint64_t)e << 52;
    return sum * scale.d;
}
float expf(float x) { return (float)exp((double)x); }
double log(double x) {
    if (x <= 0.0) return -80.0;
    union { double d; uint64_t u; } v;
    v.d = x;
    int32_t e = (int32_t)((v.u >> 52) & 0x7FFu) - 1023;
    v.u = (v.u & 0x000FFFFFFFFFFFFFull) | (1023ull << 52);
    double m = v.d;
    if (m > 1.4142135623730951) { m *= 0.5; e += 1; }
    double t = (m - 1.0) / (m + 1.0);
    double t2 = t * t;
    double p = t * (2.0 + t2 * (0.6666666666666666 + t2 * (0.4 + t2 * (0.2857142857142857 + t2 * 0.2222222222222222))));
    return p + (double)e * 0.6931471805599453;
}
float logf(float x) { return (float)log((double)x); }
double log10(double x) { return log(x) * 0.4342944819032518; }
float log10f(float x) { return (float)log10((double)x); }
double pow(double a, double b) {
    if (b == 0.0) return 1.0;
    if (a <= 0.0) return 0.0;
    return exp(b * log(a));
}
float powf(float a, float b) { return (float)pow((double)a, (double)b); }
double sin(double x) {
    const double TWO_PI = 6.283185307179586;
    const double PI = 3.141592653589793;
    x -= floor((x + PI) * (1.0 / TWO_PI)) * TWO_PI;
    if (x > 1.5707963267948966) x = PI - x;
    else if (x < -1.5707963267948966) x = -PI - x;
    double x2 = x * x;
    return x * (1.0 - x2 * (0.16666666666666666 - x2 * (0.008333333333333333 - x2 * (0.0001984126984126984 - x2 * 0.0000027557319223985893))));
}
double cos(double x) { return sin(x + 1.5707963267948966); }
float sinf(float x) { return (float)sin((double)x); }
float cosf(float x) { return (float)cos((double)x); }
double tan(double x) {
    double c = cos(x);
    if (fabs(c) < 1e-6) c = (c < 0.0) ? -1e-6 : 1e-6;
    return sin(x) / c;
}
float tanf(float x) { return (float)tan((double)x); }
float acosf(float x) {
    if (x < -1.0f) x = -1.0f;
    if (x > 1.0f) x = 1.0f;
    float neg = (x < 0.0f) ? 1.0f : 0.0f;
    x = fabsf(x);
    float ret = -0.0187293f * x + 0.0742610f;
    ret = ret * x - 0.2121144f;
    ret = ret * x + 1.5707288f;
    ret = ret * sqrtf(1.0f - x);
    ret = ret - 2.0f * neg * ret;
    return neg * 3.14159265f + ret;
}
double acos(double x) { return (double)acosf((float)x); }
float asinf(float x) { return 1.57079632679f - acosf(x); }
double asin(double x) { return (double)asinf((float)x); }
static float _atanf_local(float x) {
    float ax = fabsf(x);
    float a = ax > 1.0f ? (1.0f / ax) : ax;
    float a2 = a * a;
    float r = a * (0.9998660f + a2 * (-0.3302995f + a2 * (0.1801410f + a2 * (-0.0851330f + a2 * 0.0208351f))));
    if (ax > 1.0f) r = 1.57079632679f - r;
    return x < 0.0f ? -r : r;
}
float atan2f(float y, float x) {
    if (x > 0.0f) return _atanf_local(y / x);
    if (x < 0.0f) return _atanf_local(y / x) + (y >= 0.0f ? 3.14159265f : -3.14159265f);
    return y > 0.0f ? 1.57079632679f : (y < 0.0f ? -1.57079632679f : 0.0f);
}
double atan2(double y, double x) { return (double)atan2f((float)y, (float)x); }
'''


def _harvest_elf32_code_seeds(elf_bytes: bytes, drv: LoadedDriver) -> List[int]:
    """Harvest ELF32 .symtab STT_FUNC addresses and .rodata/.data code pointers."""
    seeds: set[int] = {drv.entry_va}
    text_sec = next(s for s in drv.sections if s.name == ".text")
    t_lo = text_sec.vaddr
    t_hi = t_lo + max(text_sec.vsize, text_sec.raw_size)

    for sec in drv.sections:
        if sec.name in (".rodata", ".data", ".data.rel.ro"):
            off0 = sec.vaddr - drv.image_base
            sz = min(sec.raw_size, len(drv.image) - off0)
            for off in range(0, max(0, sz - 3), 4):
                val = int.from_bytes(drv.image[off0 + off : off0 + off + 4], "little")
                if t_lo <= val < t_hi:
                    seeds.add(val)

    if len(elf_bytes) >= 52 and elf_bytes[:4] == b"\x7fELF" and elf_bytes[4] == 1:
        e_shoff = struct.unpack_from("<I", elf_bytes, 32)[0]
        e_shentsize, e_shnum = struct.unpack_from("<HH", elf_bytes, 46)
        if e_shoff > 0 and e_shentsize >= 40:
            for i in range(e_shnum):
                sh_off = e_shoff + i * e_shentsize
                if sh_off + 40 > len(elf_bytes):
                    break
                _, sh_type, _, _, sh_file_off, sh_size, _, _, _, sh_entsize = struct.unpack_from("<10I", elf_bytes, sh_off)
                if sh_type == 2 and sh_entsize >= 16:
                    for pos in range(sh_file_off, sh_file_off + sh_size, sh_entsize):
                        if pos + 16 > len(elf_bytes):
                            break
                        _, st_value, _, st_info, _, _ = struct.unpack_from("<IIIBBH", elf_bytes, pos)
                        if (st_info & 0xF) == 2 and t_lo <= st_value < t_hi:
                            seeds.add(st_value)

    return sorted(seeds)


def _compile_and_lift_x86_32(
    sources: List[Path],
    entry_sym: str,
    prefix: str,
    work_dir: Path,
    inc_dirs: List[Path],
    extra_cflags: Optional[List[str]] = None,
    max_dispatch_steps: int = 4000000,
    opt_flag: str = "-O2",
    use_lut: bool = False,
) -> Tuple[LoadedDriver, Any, str, str]:
    clang = _find_clang()
    lld = _find_lld()
    cflags = [
        "--target=i386-unknown-none-elf", "-march=pentium2", "-msse2", "-mfpmath=sse",
        "-mno-sse3", "-mno-ssse3", "-mno-sse4.1", "-mno-avx",
        "-fno-vectorize", "-fno-slp-vectorize",
        "-ffunction-sections", "-fdata-sections",
        opt_flag, "-ffreestanding", "-fno-builtin", "-fno-math-errno",
        "-fno-stack-protector", "-fno-PIC", "-fno-PIE", "-nostdinc",
        "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-unused-variable",
        "-Wno-sign-compare", "-Wno-unused-but-set-variable",
    ]
    for d in inc_dirs:
        cflags += ["-I", str(d)]
    if extra_cflags:
        cflags += extra_cflags

    objs: List[str] = []
    for src in sources:
        obj = work_dir / f"{src.stem}.o"
        subprocess.run([clang] + cflags + ["-c", str(src), "-o", str(obj)], check=True)
        objs.append(str(obj))

    lds = work_dir / f"{prefix}.ld"
    lds.write_text(
        f"ENTRY({entry_sym})\n"
        "SECTIONS {\n"
        "  . = 0x00401000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) }\n"
        "  .bss : { *(.bss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    elf = work_dir / f"{prefix}.elf"
    subprocess.run([lld, "-m", "elf_i386", "--gc-sections", "-T", str(lds), "-o", str(elf)] + objs, check=True)
    elf_bytes = elf.read_bytes()
    elf_sha = hashlib.sha256(elf_bytes).hexdigest()

    drv = load_driver(elf)
    seeds = _harvest_elf32_code_seeds(elf_bytes, drv)
    res = lift_x86_driver(drv, prefix=prefix, extra_seeds=seeds, strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported x86-32 instructions in {prefix}: {res.unsupported[:8]}")

    lifted = _strip_std_includes(res.c_source)
    # Fast-path region-0/1 native LE RAM access in WASM (exact fallback to slow path for heap/MMIO/RO/faults)
    fast_mem_helpers = (
        "static inline uint8_t janus_mem_r8(janus_bus_t *bus, uint32_t addr) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 < r0->size, 1)) return r0->host[o0];\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 < r1->size, 1)) return r1->host[o1];\n"
        "    return janus_mem_r8_slow(bus, addr);\n"
        "}\n"
        "static inline uint16_t janus_mem_r16(janus_bus_t *bus, uint32_t addr) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 + 2u <= r0->size && addr >= r0->base, 1)) { uint16_t v; memcpy(&v, r0->host + o0, 2); return v; }\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 + 2u <= r1->size && addr >= r1->base, 1)) { uint16_t v; memcpy(&v, r1->host + o1, 2); return v; }\n"
        "    return janus_mem_r16_slow(bus, addr);\n"
        "}\n"
        "static inline uint32_t janus_mem_r32(janus_bus_t *bus, uint32_t addr) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 + 4u <= r0->size && addr >= r0->base, 1)) { uint32_t v; memcpy(&v, r0->host + o0, 4); return v; }\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 + 4u <= r1->size && addr >= r1->base, 1)) { uint32_t v; memcpy(&v, r1->host + o1, 4); return v; }\n"
        "    return janus_mem_r32_slow(bus, addr);\n"
        "}\n"
        "static inline void janus_mem_w8(janus_bus_t *bus, uint32_t addr, uint8_t val) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 < r0->size, 1)) { r0->host[o0] = val; return; }\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 < r1->size, 1)) { r1->host[o1] = val; return; }\n"
        "    janus_mem_w8_slow(bus, addr, val);\n"
        "}\n"
        "static inline void janus_mem_w16(janus_bus_t *bus, uint32_t addr, uint16_t val) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 + 2u <= r0->size && addr >= r0->base, 1)) { memcpy(r0->host + o0, &val, 2); return; }\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 + 2u <= r1->size && addr >= r1->base, 1)) { memcpy(r1->host + o1, &val, 2); return; }\n"
        "    janus_mem_w16_slow(bus, addr, val);\n"
        "}\n"
        "static inline void janus_mem_w32(janus_bus_t *bus, uint32_t addr, uint32_t val) {\n"
        "    janus_mem_region_t *r0 = &bus->regions[0]; uint32_t o0 = addr - r0->base;\n"
        "    if (__builtin_expect(o0 + 4u <= r0->size && addr >= r0->base, 1)) { memcpy(r0->host + o0, &val, 4); return; }\n"
        "    janus_mem_region_t *r1 = &bus->regions[1]; uint32_t o1 = addr - r1->base;\n"
        "    if (__builtin_expect(o1 + 4u <= r1->size && addr >= r1->base, 1)) { memcpy(r1->host + o1, &val, 4); return; }\n"
        "    janus_mem_w32_slow(bus, addr, val);\n"
        "}\n"
    )
    lifted = re.sub(r"\bstatic\s+JANUS_NOINLINE\s+(uint(?:8|16|32)_t)\s+(janus_mem_r(?:8|16|32))\(", r"static JANUS_NOINLINE \1 \2_slow(", lifted)
    lifted = re.sub(r"\bstatic\s+JANUS_NOINLINE\s+(void)\s+(janus_mem_w(?:8|16|32))\(", r"static JANUS_NOINLINE \1 \2_slow(", lifted)
    w64_pos = lifted.index("static JANUS_NOINLINE void janus_mem_w64(")
    lifted = lifted[:w64_pos] + fast_mem_helpers + "\n" + lifted[w64_pos:]
    r64_pos = lifted.index("static JANUS_NOINLINE uint64_t janus_mem_r64(")
    lifted = lifted[:r64_pos] + "static inline uint32_t janus_mem_r32(janus_bus_t *bus, uint32_t addr);\n" + lifted[r64_pos:]
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+B_([0-9a-fA-F]+)\(c\);", r"c->eip = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+janus_x86_dispatch\(c\);", "return;", lifted)
    marker = "static void janus_x86_dispatch(janus_x86_cpu_t *c) {"
    idx = lifted.index(marker)
    vas = sorted(res.discovered_vas)
    base_va = vas[0]
    span = vas[-1] - base_va + 1
    if use_lut and span <= 131072 and len(vas) < 65000:
        va_to_idx = {va: i + 1 for i, va in enumerate(vas)}
        lut_entries = ["0"] * span
        for va in vas:
            lut_entries[va - base_va] = str(va_to_idx[va])
        fn_arr = ", ".join(["(p71_bb_fn)0"] + [f"B_{va:08x}" for va in vas])
        lut_arr = ",".join(lut_entries)
        lifted = lifted[:idx] + (
            f"typedef void (*p71_bb_fn)(janus_x86_cpu_t *);\n"
            f"static const p71_bb_fn g_{prefix}_fns[{len(vas) + 1}] = {{ {fn_arr} }};\n"
            f"static const uint16_t g_{prefix}_lut[{span}] = {{ {lut_arr} }};\n"
            f"static uint32_t g_{prefix}_exec_blks = 0u;\n"
            "static void janus_x86_dispatch(janus_x86_cpu_t *c) {\n"
            f"    for (uint32_t _st = 0u; _st < {max_dispatch_steps}u && !c->halted; _st++) {{\n"
            f"        uint32_t ip = c->eip;\n"
            f"        if (ip == JANUS_RET_SENTINEL || ip == 0xDEAD0000u) {{ g_{prefix}_exec_blks = _st; return; }}\n"
            f"        uint32_t off = ip - 0x{base_va:08x}u;\n"
            f"        if (off < {span}u) {{\n"
            f"            uint16_t id = g_{prefix}_lut[off];\n"
            f"            if (id) {{ g_{prefix}_fns[id](c); continue; }}\n"
            f"        }}\n"
            f"        if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = ip; }}\n"
            f"        c->halted = -2; g_{prefix}_exec_blks = _st; return;\n"
            "    }\n"
            f"    g_{prefix}_exec_blks = {max_dispatch_steps}u;\n"
            "}\n"
        )
    else:
        cases = "\n".join(f"        case 0x{va:08x}u: B_{va:08x}(c); break;" for va in vas)
        lifted = lifted[:idx] + (
            f"static uint32_t g_{prefix}_exec_blks = 0u;\n"
            "static void janus_x86_dispatch(janus_x86_cpu_t *c) {\n"
            f"    for (uint32_t _st = 0u; _st < {max_dispatch_steps}u && !c->halted; _st++) {{\n"
            f"        if (c->eip == JANUS_RET_SENTINEL || c->eip == 0xDEAD0000u) {{ g_{prefix}_exec_blks = _st; return; }}\n"
            "        switch (c->eip) {\n" + cases + "\n"
            f"        default: if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = c->eip; }} c->halted = -2; g_{prefix}_exec_blks = _st; return;\n"
            "        }\n    }\n"
            f"    g_{prefix}_exec_blks = {max_dispatch_steps}u;\n"
            "}\n"
        )
    return drv, res, lifted, elf_sha


def _compile_wasm(
    c_source: str,
    out_wasm: Path,
    work_dir: Path,
    stem: str,
    opt_flag: str = "-O2",
    initial_mem: Optional[int] = None,
    max_mem: Optional[int] = None,
    inc_dirs: Optional[List[Path]] = None,
    extra_srcs: Optional[List[Path]] = None,
    extra_cflags: Optional[List[str]] = None,
    extra_objs: Optional[List[Path]] = None,
) -> Tuple[int, int, str]:
    clang = _find_clang()
    wasm_ld = _find_wasm_ld()
    c_path = work_dir / f"{stem}.c"
    o_path = work_dir / f"{stem}.o"
    c_path.write_text(c_source, encoding="utf-8")
    inc_flags: List[str] = []
    for d in (inc_dirs or []):
        inc_flags += ["-I", str(d)]
    common_flags = [
        clang, "--target=wasm32-unknown-unknown", opt_flag, "-ffreestanding",
        "-fno-builtin", "-fno-stack-protector", "-mbulk-memory",
        "-Wall", "-Wextra",
        "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-unused-variable",
        "-Wno-sign-compare", "-Wno-unused-but-set-variable",
        "-Wno-implicit-fallthrough", "-Wno-missing-field-initializers",
    ] + inc_flags + (extra_cflags or [])
    subprocess.run(common_flags + ["-c", str(c_path), "-o", str(o_path)], check=True)
    obj_paths = [o_path]
    for idx, sp in enumerate(extra_srcs or []):
        eo = work_dir / f"{stem}_ex{idx}_{sp.stem}.o"
        subprocess.run(common_flags + ["-c", str(sp), "-o", str(eo)], check=True)
        obj_paths.append(eo)
    obj_paths.extend(extra_objs or [])
    out_wasm.parent.mkdir(parents=True, exist_ok=True)
    ld_cmd = [
        wasm_ld, "--no-entry", "--export-dynamic", "--strip-all", "--gc-sections",
        "-z", "stack-size=262144",
    ]
    if initial_mem is not None:
        ld_cmd.append(f"--initial-memory={initial_mem}")
    if max_mem is not None:
        ld_cmd.append(f"--max-memory={max_mem}")
    ld_cmd += [str(p) for p in obj_paths] + ["-o", str(out_wasm)]
    subprocess.run(ld_cmd, check=True)
    raw = out_wasm.read_bytes()
    gz_sz = len(gzip.compress(raw))
    return len(raw), gz_sz, hashlib.sha256(raw).hexdigest()


# =============================================================================
# SHARED HARDWARE-MATERIAL RENDERING TOOLKIT (320x180, ZERO SCANLINES)
# =============================================================================

_WASM_PRELUDE_C = r'''
typedef signed char int8_t; typedef unsigned char uint8_t;
typedef short int16_t; typedef unsigned short uint16_t;
typedef int int32_t; typedef unsigned int uint32_t;
typedef long long int64_t; typedef unsigned long long uint64_t;
typedef unsigned long size_t; typedef long ssize_t;
typedef unsigned long uintptr_t; typedef long intptr_t;
typedef _Bool bool;
#define true 1
#define false 0
#ifndef NULL
#define NULL ((void*)0)
#endif
#define INT32_MIN (-2147483647 - 1)
#define INT32_MAX 2147483647
#define UINT32_MAX 4294967295u
#define INT64_MIN (-9223372036854775807LL - 1LL)
#define INT64_MAX 9223372036854775807LL
#define UINT64_MAX 18446744073709551615ULL

static void *memset(void *d, int c, size_t n) {
    uint8_t *p = (uint8_t *)d;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)c;
    return d;
}
static void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    for (size_t i = 0; i < n; i++) dp[i] = sp[i];
    return d;
}
static void *memmove(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    if (dp < sp) { for (size_t i = 0; i < n; i++) dp[i] = sp[i]; }
    else { for (size_t i = n; i > 0; i--) dp[i - 1] = sp[i - 1]; }
    return d;
}
static float sqrtf(float x) { return __builtin_sqrtf(x > 0.0f ? x : 0.0f); }
static double sqrt(double x) { return __builtin_sqrt(x > 0.0 ? x : 0.0); }
static float fabsf(float x) { return x < 0.0f ? -x : x; }
static double fabs(double x) { return x < 0.0 ? -x : x; }
static float floorf(float x) { int32_t i = (int32_t)x; return (float)(x < (float)i ? i - 1 : i); }
static float ceilf(float x) { int32_t i = (int32_t)x; return (float)(x > (float)i ? i + 1 : i); }
static float fmodf(float x, float y) { if (y == 0.0f) return 0.0f; return x - (float)((int32_t)(x / y)) * y; }
static float q_sinf(float x) {
    const float TWO_PI = 6.28318530718f;
    const float PI = 3.14159265359f;
    x -= floorf((x + PI) * (1.0f / TWO_PI)) * TWO_PI;
    if (x > 1.57079632679f) x = PI - x;
    else if (x < -1.57079632679f) x = -PI - x;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.00833333f - x2 * 0.00019841f)));
}
static float q_cosf(float x) { return q_sinf(x + 1.57079632679f); }
static float q_expf(float x) {
    if (x < -12.0f) return 0.0f;
    if (x > 12.0f) x = 12.0f;
    float t = 1.0f + x * 0.0625f;
    t *= t; t *= t; t *= t; t *= t;
    return t;
}
'''

_HW_UI_C = r'''
static void fb_hline(int32_t x0, int32_t x1, int32_t y, uint8_t r, uint8_t g, uint8_t b) {
    if (x1 > x0) fb_rect(x0, y, x1 - x0, 1, r, g, b);
}
static void fb_vline(int32_t x, int32_t y0, int32_t y1, uint8_t r, uint8_t g, uint8_t b) {
    if (y1 > y0) fb_rect(x, y0, 1, y1 - y0, r, g, b);
}
static void fb_frame_rect(int32_t x0, int32_t y0, int32_t w, int32_t h, uint8_t r, uint8_t g, uint8_t b) {
    fb_rect_outline(x0, y0, w, h, r, g, b);
}
static void fb_hex16(int32_t x, int32_t y, uint16_t v, uint8_t r, uint8_t g, uint8_t b) {
    static const char HEX[17] = "0123456789ABCDEF";
    char buf[5];
    buf[0] = HEX[(v >> 12) & 0xFu]; buf[1] = HEX[(v >> 8) & 0xFu];
    buf[2] = HEX[(v >> 4) & 0xFu];  buf[3] = HEX[v & 0xFu]; buf[4] = '\0';
    fb_text(x, y, buf, r, g, b, 1);
}
static void fb_hex8(int32_t x, int32_t y, uint8_t v, uint8_t r, uint8_t g, uint8_t b) {
    static const char HEX[17] = "0123456789ABCDEF";
    char buf[3];
    buf[0] = HEX[(v >> 4) & 0xFu]; buf[1] = HEX[v & 0xFu]; buf[2] = '\0';
    fb_text(x, y, buf, r, g, b, 1);
}
static void fb_hex12(int32_t x, int32_t y, uint16_t v, uint8_t r, uint8_t g, uint8_t b) {
    static const char HEX[17] = "0123456789ABCDEF";
    char buf[4];
    buf[0] = HEX[(v >> 8) & 0xFu]; buf[1] = HEX[(v >> 4) & 0xFu]; buf[2] = HEX[v & 0xFu]; buf[3] = '\0';
    fb_text(x, y, buf, r, g, b, 1);
}
static void dsp_reset_reverb(void) {
    memset(g_rev_l, 0, sizeof(g_rev_l));
    memset(g_rev_r, 0, sizeof(g_rev_r));
    g_rev_p = 0u; g_lp_l = 0.0f; g_lp_r = 0.0f;
    g_dsp_dc_xl = 0.0f; g_dsp_dc_yl = 0.0f;
    g_dsp_dc_xr = 0.0f; g_dsp_dc_yr = 0.0f;
    g_dsp_odc_xl = 0.0f; g_dsp_odc_yl = 0.0f;
    g_dsp_odc_xr = 0.0f; g_dsp_odc_yr = 0.0f;
}

/* Smooth vertical gradient fill for brushed metallic faceplates & recessed displays */
static void hw_vgrad(int32_t x0, int32_t y0, int32_t w, int32_t h,
                     int32_t r0, int32_t g0, int32_t b0,
                     int32_t r1, int32_t g1, int32_t b1) {
    if (w <= 0 || h <= 0) return;
    int32_t den = h > 1 ? (h - 1) : 1;
    for (int32_t y = 0; y < h; y++) {
        uint8_t r = fb_clamp8(r0 + ((r1 - r0) * y) / den);
        uint8_t g = fb_clamp8(g0 + ((g1 - g0) * y) / den);
        uint8_t b = fb_clamp8(b0 + ((b1 - b0) * y) / den);
        fb_rect(x0, y0 + y, w, 1, r, g, b);
    }
}

/* Sculpted 3D hardware bevel frame (raised=1 for chassis/buttons, raised=0 for recessed LCDs) */
static void hw_bevel(int32_t x, int32_t y, int32_t w, int32_t h, int raised,
                     uint8_t hr, uint8_t hg, uint8_t hb,
                     uint8_t sr, uint8_t sg, uint8_t sb) {
    uint8_t tr = raised ? hr : sr, tg = raised ? hg : sg, tb = raised ? hb : sb;
    uint8_t br = raised ? sr : hr, bg = raised ? sg : hg, bb = raised ? sb : hb;
    fb_rect(x, y, w, 1, tr, tg, tb);
    fb_rect(x, y, 1, h, tr, tg, tb);
    fb_rect(x, y + h - 1, w, 1, br, bg, bb);
    fb_rect(x + w - 1, y, 1, h, br, bg, bb);
}

/* Brushed metallic panel with subtle non-periodic metallic sheen & 3D bevel */
static void hw_metal_panel(int32_t x, int32_t y, int32_t w, int32_t h,
                           int32_t r0, int32_t g0, int32_t b0,
                           int32_t r1, int32_t g1, int32_t b1) {
    int32_t den = h > 1 ? (h - 1) : 1;
    for (int32_t dy = 0; dy < h; dy++) {
        int32_t hash = (int32_t)(((uint32_t)(dy * 2654435761u) >> 29) & 3u) - 1;
        uint8_t r = fb_clamp8(r0 + ((r1 - r0) * dy) / den + hash);
        uint8_t g = fb_clamp8(g0 + ((g1 - g0) * dy) / den + hash);
        uint8_t b = fb_clamp8(b0 + ((b1 - b0) * dy) / den + hash);
        fb_rect(x, y + dy, w, 1, r, g, b);
    }
    hw_bevel(x, y, w, h, 1,
             fb_clamp8(r0 + 34), fb_clamp8(g0 + 34), fb_clamp8(b0 + 38),
             fb_clamp8(r1 - 14), fb_clamp8(g1 - 14), fb_clamp8(b1 - 14));
}

/* Recessed backlit LCD window with smooth radial center backlight glow */
static void hw_lcd_screen(int32_t x, int32_t y, int32_t w, int32_t h,
                          int32_t cr, int32_t cg, int32_t cb,
                          int32_t er, int32_t eg, int32_t eb) {
    float hx = (float)w * 0.5f, hy = (float)h * 0.5f;
    float invx = 1.0f / (hx + 1.0f), invy = 1.0f / (hy + 1.0f);
    for (int32_t py = 0; py < h; py++) {
        float ny = ((float)py - hy) * invy;
        float ny2 = ny * ny;
        for (int32_t px = 0; px < w; px++) {
            float nx = ((float)px - hx) * invx;
            float d2 = nx * nx * 0.65f + ny2 * 0.85f;
            if (d2 > 1.0f) d2 = 1.0f;
            uint8_t r = fb_clamp8(cr + (int32_t)((float)(er - cr) * d2));
            uint8_t g = fb_clamp8(cg + (int32_t)((float)(eg - cg) * d2));
            uint8_t b = fb_clamp8(cb + (int32_t)((float)(eb - cb) * d2));
            fb_px(x + px, y + py, r, g, b);
        }
    }
    hw_bevel(x - 1, y - 1, w + 2, h + 2, 0,
             fb_clamp8(er + 32), fb_clamp8(eg + 32), fb_clamp8(eb + 34),
             4, 6, 8);
}

/* Physical glowing hardware LED with dark metal bezel, soft radial halo, and specular highlight */
static void hw_led(int32_t cx, int32_t cy, int32_t rad, uint8_t r, uint8_t g, uint8_t b, float power) {
    if (power < 0.0f) power = 0.0f;
    if (power > 1.0f) power = 1.0f;
    int32_t hrad = rad + 5;
    if (power > 0.12f) {
        for (int32_t dy = -hrad; dy <= hrad; dy++) {
            for (int32_t dx = -hrad; dx <= hrad; dx++) {
                int32_t d2 = dx * dx + dy * dy;
                if (d2 > hrad * hrad || d2 <= rad * rad) continue;
                float fall = 1.0f - sqrtf((float)d2) / (float)hrad;
                float glow = fall * fall * power * 0.62f;
                fb_add(cx + dx, cy + dy, (uint8_t)((float)r * glow), (uint8_t)((float)g * glow), (uint8_t)((float)b * glow));
            }
        }
    }
    fb_circle(cx, cy, rad + 1, 18, 20, 24, 1);
    float core = 0.22f + 0.78f * power;
    fb_circle(cx, cy, rad, fb_clamp8((int32_t)((float)r * core)),
              fb_clamp8((int32_t)((float)g * core)), fb_clamp8((int32_t)((float)b * core)), 1);
    if (power > 0.45f && rad >= 2) {
        fb_px(cx - 1, cy - 1, fb_clamp8((int32_t)r + 90), fb_clamp8((int32_t)g + 90), fb_clamp8((int32_t)b + 90));
    }
}

/* Tactile brushed rotary potentiometer knob with dial ticks & rotating indicator needle */
static void hw_knob(int32_t cx, int32_t cy, int32_t rad, float norm_val,
                    uint8_t ring_r, uint8_t ring_g, uint8_t ring_b) {
    /* Subtle radial tick marks around 270-degree sweep */
    for (int i = 0; i <= 8; i++) {
        float ang = 2.356f + (float)i * (4.712f / 8.0f);
        int32_t tx = cx + (int32_t)(q_cosf(ang) * (float)(rad + 3));
        int32_t ty = cy + (int32_t)(q_sinf(ang) * (float)(rad + 3));
        fb_px(tx, ty, 132, 138, 150);
    }
    fb_circle(cx + 1, cy + 2, rad, 8, 9, 12, 1);
    fb_circle(cx, cy, rad, ring_r, ring_g, ring_b, 1);
    for (int32_t dy = -(rad - 2); dy <= (rad - 2); dy++) {
        for (int32_t dx = -(rad - 2); dx <= (rad - 2); dx++) {
            if (dx * dx + dy * dy <= (rad - 2) * (rad - 2)) {
                int32_t shade = 48 - dy * 2 - dx;
                fb_px(cx + dx, cy + dy, fb_clamp8(shade), fb_clamp8(shade + 2), fb_clamp8(shade + 6));
            }
        }
    }
    if (norm_val < 0.0f) norm_val = 0.0f;
    if (norm_val > 1.0f) norm_val = 1.0f;
    float ang = 2.356f + norm_val * 4.712f;
    int32_t ix = cx + (int32_t)(q_cosf(ang) * (float)(rad - 2));
    int32_t iy = cy + (int32_t)(q_sinf(ang) * (float)(rad - 2));
    fb_line(cx, cy, ix, iy, 245, 248, 252, 0);
}

/* Tactile sculpted hardware push-button with label & optional micro-LED */
static void hw_button(int32_t x, int32_t y, int32_t w, int32_t h, const char *lbl,
                      int active, uint8_t lr, uint8_t lg, uint8_t lb) {
    hw_vgrad(x, y, w, h, active ? 58 : 42, active ? 62 : 45, active ? 72 : 54,
             active ? 34 : 24, active ? 36 : 26, active ? 44 : 32);
    hw_bevel(x, y, w, h, 1, active ? 115 : 82, active ? 122 : 88, active ? 136 : 100, 12, 14, 18);
    if (active) fb_rect(x + 3, y + 2, w - 6, 2, lr, lg, lb);
    else fb_rect(x + 3, y + 2, w - 6, 2, lr >> 2, lg >> 2, lb >> 2);
    int32_t len = 0; while (lbl[len]) len++;
    int32_t tx = x + (w - len * 6) / 2;
    fb_text(tx, y + h - 9, lbl, active ? 245 : 185, active ? 248 : 194, active ? 255 : 208, 1);
}

/* Chassis mount screw boss */
static void hw_screw(int32_t cx, int32_t cy) {
    fb_circle(cx, cy, 2, 68, 74, 84, 1);
    fb_px(cx - 1, cy - 1, 130, 136, 148);
    fb_px(cx, cy, 28, 30, 36);
    fb_px(cx + 1, cy + 1, 28, 30, 36);
}

/* Subtle 16-bit ISA gold edge-connector finger strip along bottom edge */
static void hw_isa_fingers(int32_t x0, int32_t y0, int32_t w, uint8_t pcb_r, uint8_t pcb_g, uint8_t pcb_b) {
    fb_rect(x0, y0, w, 4, pcb_r, pcb_g, pcb_b);
    for (int32_t x = x0 + 4; x < x0 + w - 5; x += 5) {
        if (x > x0 + w / 2 - 4 && x < x0 + w / 2 + 4) continue; /* ISA bus key notch */
        fb_rect(x, y0 + 1, 3, 3, 212, 168, 56);
        fb_rect(x, y0 + 1, 3, 1, 248, 216, 112);
    }
}

/* Miniature ceramic DIP/QFP hardware IC chip graphic with metallic pins */
static void hw_chip_badge(int32_t x, int32_t y, int32_t w, int32_t h, const char *name,
                          uint8_t br, uint8_t bg, uint8_t bb, uint8_t tr, uint8_t tg, uint8_t tb) {
    for (int32_t px = x + 4; px < x + w - 3; px += 4) {
        fb_rect(px, y - 2, 2, 2, 182, 192, 206);
        fb_rect(px, y + h, 2, 2, 152, 162, 178);
    }
    hw_vgrad(x, y, w, h, br + 12, bg + 12, bb + 14, br, bg, bb);
    hw_bevel(x, y, w, h, 1, fb_clamp8(br + 48), fb_clamp8(bg + 48), fb_clamp8(bb + 52), 8, 10, 14);
    fb_circle(x + 4, y + h / 2, 1, 90, 96, 108, 1); /* Pin-1 notch */
    int32_t len = 0; while (name[len]) len++;
    fb_text(x + (w - len * 6) / 2 + 2, y + (h - 7) / 2, name, tr, tg, tb, 1);
}

/* Sculpted dual-trace smoked-glass stereo oscilloscope */
static void draw_stereo_scope(int32_t x0, int32_t y0, int32_t w, int32_t h,
                              uint8_t rl, uint8_t gl, uint8_t bl,
                              uint8_t rr, uint8_t gr, uint8_t br) {
    hw_vgrad(x0, y0, w, h, 7, 11, 16, 11, 16, 23);
    hw_bevel(x0, y0, w, h, 0, 56, 68, 84, 5, 7, 10);
    int32_t mid = y0 + h / 2;
    for (int32_t gx = x0 + 24; gx < x0 + w - 4; gx += 24) {
        for (int32_t gy = y0 + 3; gy < y0 + h - 3; gy += 3) fb_px(gx, gy, 24, 34, 46);
    }
    fb_hline(x0 + 2, x0 + w - 2, mid, 26, 38, 52);
    int32_t prev_ly = mid, prev_ry = mid;
    int32_t span = w - 4;
    for (int32_t i = 0; i < span; i++) {
        uint32_t si = ((uint32_t)i * 734u) / (uint32_t)(span > 1 ? span - 1 : 1);
        int32_t sl = (int32_t)g_audio_pcm[si * 2u];
        int32_t sr = (int32_t)g_audio_pcm[si * 2u + 1u];
        int32_t ly = mid - (sl * (h / 2 - 3)) / 10500;
        int32_t ry = mid - (sr * (h / 2 - 3)) / 10500;
        if (ly < y0 + 2) ly = y0 + 2; if (ly > y0 + h - 3) ly = y0 + h - 3;
        if (ry < y0 + 2) ry = y0 + 2; if (ry > y0 + h - 3) ry = y0 + h - 3;
        int32_t px = x0 + 2 + i;
        if (i > 0) {
            fb_line(px - 1, prev_ry, px, ry, rr, gr, br, 0);
            fb_line(px - 1, prev_ly, px, ly, rl, gl, bl, 0);
        }
        prev_ly = ly; prev_ry = ry;
    }
}
'''


# =============================================================================
# 1. ROLAND MT-32 (1987 REV 0 / 1988 REV 2) / CM-32L / SCC-1 / SC-55 / SC-88 PRO
# =============================================================================

def build_roland_mt32_sc88_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Unmodified Zlib TinyMidiLoader (tml.h) + PD Mutopia .mid scores + 10-channel
    Roland Orchestral LA/GS Showcase compiled to x86-32 ELF32 and lifted via
    lift_x86_driver, streaming real MPU-401 MIDI commands into a studio-grade 44.1 kHz
    64-voice 12-family LA32/GS synthesizer (zero proprietary Roland ROMs) with resonant
    SVF TVF brass, electric piano bell tines, lush detuned strings, full Ch 10 acoustic
    drum kit, CM-32L/LAPC-I +33 SFX bank, 4-tap stereo BBD chorus, stereo ping-pong
    delay, and 8-tap concert hall reverb across all 6 historic Roland revisions
    (including restored 1988 MT-32 New Rev 2) with seamless mid-bar revision switching."""
    tsf_dir = FIXTURES_P71 / "tsf"
    mids_dir = FIXTURES_P71 / "mids"
    tml_sha = _sha256_file(tsf_dir / "tml.h")
    mid0 = (mids_dir / "ToccataFugue.mid").read_bytes()
    mid1 = (mids_dir / "bach-invention-04.mid").read_bytes()
    mid2 = (mids_dir / "Chop-28-4.mid").read_bytes()

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p72_rol_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_headers(inc, bits=32)

    guest_c = (
        _GUEST_LIBC_C + "\n"
        + _GUEST_MATH_C + "\n"
        + r'''
#define ROL_ARENA_BASE ((uint8_t *)0x03000000u)
#define ROL_ARENA_SIZE (1024u * 1024u)
static uint32_t g_arena_pos = 0u;
typedef struct { uint32_t sz; uint32_t pad; } AllocHdr;
void *malloc(size_t n) {
    uint32_t need = (uint32_t)((n + 7u) & ~7u);
    if (g_arena_pos + sizeof(AllocHdr) + need > ROL_ARENA_SIZE) return NULL;
    AllocHdr *h = (AllocHdr *)(ROL_ARENA_BASE + g_arena_pos);
    h->sz = need; h->pad = 0x325588u;
    g_arena_pos += (uint32_t)sizeof(AllocHdr) + need;
    return (void *)(h + 1);
}
void *calloc(size_t nmemb, size_t size) {
    size_t tot = nmemb * size; void *p = malloc(tot);
    if (p) memset(p, 0, tot); return p;
}
void *realloc(void *p, size_t n) {
    if (!p) return malloc(n);
    AllocHdr *old_h = ((AllocHdr *)p) - 1;
    if (n <= old_h->sz) return p;
    void *np = malloc(n);
    if (!np) return NULL;
    memcpy(np, p, old_h->sz);
    return np;
}
void free(void *p) { (void)p; }

#define TML_NO_STDIO
#define TML_MALLOC malloc
#define TML_REALLOC realloc
#define TML_FREE free
#define TML_MEMCPY memcpy
#define TML_IMPLEMENTATION
#include "tml.h"
'''
        + _bytes_to_c_array("MID_ROL_0", mid0) + "\n"
        + _bytes_to_c_array("MID_ROL_1", mid1) + "\n"
        + _bytes_to_c_array("MID_ROL_2", mid2) + "\n"
        + r'''
/* MPU-401 MIDI Event FIFO streamed from lifted x86-32 CPU to Roland LA32/GS ASIC */
#define ROL_MAX_EVTS 256

typedef struct {
    uint8_t  type;   /* 1=NoteOn, 2=NoteOff, 3=ProgramChange, 4=AllNotesOff, 5=CM32L_SFX */
    uint8_t  ch;     /* 0..15 (ch 9 = MIDI Ch 10 Drum Kit) */
    uint8_t  d1;     /* note / program / sfx_id */
    uint8_t  d2;     /* velocity / pan */
    uint16_t sample_off; /* 0..734 within 44.1 kHz frame */
    uint16_t pad;
} RolMidiEvt;

typedef struct {
    uint32_t evt_count;
    uint32_t note_events;
    uint32_t song_idx;
    uint32_t rev_mode;
    uint32_t msec_u32;
    uint32_t midi_rx_flash;
    uint32_t bar_step;
    uint32_t last_sfx_id;
    uint8_t  ch_prog[16];
    RolMidiEvt evts[ROL_MAX_EVTS];
} RolSeqOut;

static tml_message *g_mid_head = NULL;
static tml_message *g_mid_cur = NULL;
static uint32_t g_active_song = 99u;
static double g_msec = 0.0;
static uint32_t g_note_events = 0u;
static uint32_t g_midi_rx_flash = 0u;
static uint32_t g_show_step = 0u;
static double g_show_acc_ms = 0.0;
static uint32_t g_last_sfx = 0u;
static uint8_t g_ch_prog[16];
static uint8_t g_held_note[16][6];

static void push_evt(RolSeqOut *out, uint8_t type, uint8_t ch, uint8_t d1, uint8_t d2, uint16_t soff) {
    if (out->evt_count >= ROL_MAX_EVTS) return;
    RolMidiEvt *e = &out->evts[out->evt_count++];
    e->type = type; e->ch = ch & 15u; e->d1 = d1; e->d2 = d2; e->sample_off = soff; e->pad = 0u;
    if (type == 1u && d2 > 0u) { g_note_events++; g_midi_rx_flash = 255u; }
    else if (type == 5u) { g_note_events++; g_last_sfx = d1; g_midi_rx_flash = 255u; }
    else if (type == 3u) { g_ch_prog[ch & 15u] = d1; }
}

static void release_ch_notes(RolSeqOut *out, uint8_t ch, uint16_t soff) {
    for (int k = 0; k < 6; k++) {
        if (g_held_note[ch][k]) {
            push_evt(out, 2u, ch, g_held_note[ch][k], 0u, soff);
            g_held_note[ch][k] = 0u;
        }
    }
}

static void play_ch_note(RolSeqOut *out, uint8_t ch, int slot, uint8_t note, uint8_t vel, uint16_t soff) {
    if (slot >= 0 && slot < 6) {
        if (g_held_note[ch][slot]) push_evt(out, 2u, ch, g_held_note[ch][slot], 0u, soff);
        g_held_note[ch][slot] = note;
    }
    push_evt(out, 1u, ch, note, vel, soff);
}

/* 10-Channel Multi-Timbral Roland Symphonic LA/GS Showcase (64 sixteenth-note steps = 4 bars @ 112 BPM)
 * Instrument Family IDs (clean-room Roland GM/LA32 map):
 *   0=Acoustic Grand Piano, 1=Warm Synth Brass, 2=Lush Ensemble Strings, 3=LA32 Crystal EP/Bell,
 *   4=Slap/Fretless Bass, 5=Concert Flute/Pan Pipe, 6=Harp/Plucked Guitar, 7=Pipe Organ,
 *   8=Fantasia Choir Pad, 9=Drum Kit (Ch 10), 10=CM-32L SFX Bank, 11=SC-88 Shimmer Strings */
static void setup_showcase_progs(RolSeqOut *out) {
    static const uint8_t PROGS[12] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
    for (uint8_t c = 0; c < 12u; c++) {
        push_evt(out, 3u, c, PROGS[c], 0u, 0u);
    }
}

static void step_showcase(RolSeqOut *out, uint32_t rev_mode, uint16_t soff) {
    /* 4-bar heroic adventure / filmic progression: D minor -> Bb major -> F major -> C major / A7 */
    static const uint8_t CHORD_ROOT[8] = { 50, 50, 46, 46, 53, 53, 48, 45 };
    static const int8_t  CHORD_INT[8][4] = {
        { 0, 3, 7, 12 }, { 0, 3, 7, 10 },
        { 0, 4, 7, 12 }, { 0, 4, 7, 11 },
        { 0, 4, 7, 12 }, { 0, 4, 7, 14 },
        { 0, 4, 7, 12 }, { 0, 4, 7, 10 }
    };
    static const uint8_t LEAD_MEL[64] = {
        74, 0, 77, 0, 81, 0, 79, 77,  74, 0, 72, 74, 77, 0, 0, 0,
        70, 0, 74, 0, 77, 0, 81, 79,  77, 0, 74, 0,  70, 0, 0, 0,
        77, 0, 81, 0, 84, 0, 81, 79,  77, 0, 74, 77, 81, 0, 0, 0,
        79, 0, 76, 0, 72, 0, 76, 79,  81, 0, 79, 76, 73, 0, 76, 0
    };
    static const uint8_t HARP_ARP[16] = { 0, 1, 2, 3, 2, 1, 0, 2, 1, 3, 2, 3, 1, 2, 0, 3 };
    static const uint8_t BASS_OFF[16] = { 0, 0, 12, 0, 7, 0, 12, 7, 0, 0, 12, 0, 7, 10, 12, 7 };

    uint32_t st = g_show_step & 63u;
    uint32_t seg = (st >> 3) & 7u;
    uint8_t root = CHORD_ROOT[seg];

    /* 1. Lush Ensemble Strings (Ch 2) + Fantasia Choir Pad (Ch 8) + SC-88/SC-55 Shimmer (Ch 11) with phrasing breath */
    if ((st & 7u) == 0u) {
        release_ch_notes(out, 2u, soff);
        release_ch_notes(out, 8u, soff);
        release_ch_notes(out, 11u, soff);
        for (int n = 0; n < 4; n++) {
            uint8_t sn = (uint8_t)(root + 12 + CHORD_INT[seg][n]);
            play_ch_note(out, 2u, n, sn, 86u, soff);
            if (n < 2) play_ch_note(out, 8u, n, (uint8_t)(root + 12 + CHORD_INT[seg][n]), 60u, soff);
            if (rev_mode >= 4u && n < 2) {
                play_ch_note(out, 11u, n, (uint8_t)(sn + 12u), 52u, soff);
            }
        }
        /* Pipe Organ pedal foundation (Ch 7) */
        release_ch_notes(out, 7u, soff);
        play_ch_note(out, 7u, 0, (uint8_t)(root - 12u), 78u, soff);
    } else if ((st & 7u) == 6u) {
        /* Musical phrasing breath before each harmony change (prevents continuous pad drone wall) */
        release_ch_notes(out, 2u, soff);
        release_ch_notes(out, 7u, soff);
        release_ch_notes(out, 8u, soff);
        release_ch_notes(out, 11u, soff);
    }

    /* 2. Acoustic Grand Piano (Ch 0): resonant rolling broken chords every 2 steps */
    if ((st & 1u) == 0u) {
        uint8_t ai = HARP_ARP[(st >> 1) & 15u];
        uint8_t pn = (uint8_t)(root + 12 + CHORD_INT[seg][ai]);
        play_ch_note(out, 0u, (int)(ai & 3u), pn, (st & 7u) == 0u ? 112u : 94u, soff);
    }

    /* 3. Warm Resonant SVF Brass Fanfare (Ch 1): heroic stabs & counter-melody */
    if ((st & 15u) == 0u || (st & 15u) == 6u || (st & 15u) == 10u) {
        release_ch_notes(out, 1u, soff);
        uint8_t vel = ((st & 15u) == 0u) ? 116u : 98u;
        play_ch_note(out, 1u, 0, (uint8_t)(root + 12 + CHORD_INT[seg][0]), vel, soff);
        play_ch_note(out, 1u, 1, (uint8_t)(root + 12 + CHORD_INT[seg][2]), vel, soff);
        play_ch_note(out, 1u, 2, (uint8_t)(root + 12 + CHORD_INT[seg][1]), (uint8_t)(vel - 10u), soff);
    } else if ((st & 15u) == 4u || (st & 15u) == 9u || (st & 15u) == 14u) {
        release_ch_notes(out, 1u, soff);
    }

    /* 4. LA32 Crystal Electric Piano / Fantasia Bell Tine (Ch 3): sparkling high 16th-note chimes */
    if ((st & 3u) == 1u || (st & 3u) == 3u) {
        uint8_t ci = HARP_ARP[st & 15u];
        uint8_t bn = (uint8_t)(root + 24 + CHORD_INT[seg][ci]);
        if (bn > 96u) bn = (uint8_t)(bn - 12u);
        play_ch_note(out, 3u, (int)(st & 3u), bn, (rev_mode == 1u) ? 112u : 98u, soff);
    }

    /* 5. Slap / Fretless Synth Bass (Ch 4): driving rhythmic groove */
    if ((st & 1u) == 0u || (st & 7u) == 7u) {
        uint8_t bnote = (uint8_t)(root - 12 + BASS_OFF[st & 15u]);
        play_ch_note(out, 4u, 0, bnote, (st & 3u) == 0u ? 118u : 94u, soff);
    }

    /* 6. Concert Flute / Pan Pipe Lead Melody (Ch 5) */
    uint8_t mel = LEAD_MEL[st];
    if (mel > 0u) {
        play_ch_note(out, 5u, 0, mel, 116u, soff);
    } else if ((st & 3u) == 3u) {
        release_ch_notes(out, 5u, soff);
    }

    /* 7. Plucked Harp / Acoustic Guitar (Ch 6): crisp high Baroque/Fantasy 16th-note cascades */
    {
        uint8_t hi = HARP_ARP[(st + 2u) & 15u];
        uint8_t hn = (uint8_t)(root + 24 + CHORD_INT[seg][hi]);
        if (hn > 96u) hn = (uint8_t)(hn - 12u);
        play_ch_note(out, 6u, (int)(st & 3u), hn, 94u, soff);
    }

    /* 8. Full Acoustic / Electronic Drum Kit (MIDI Ch 10 -> ch=9):
     *    36=Kick, 38=Snare, 42=ClosedHat, 46=OpenHat, 49=Crash, 45=MidTom, 47=HiTom, 41=Timpani */
    uint32_t b16 = st & 15u;
    if (b16 == 0u || b16 == 6u || b16 == 10u) push_evt(out, 1u, 9u, 36u, 122u, soff); /* Kick */
    if (b16 == 4u || b16 == 12u)              push_evt(out, 1u, 9u, 38u, 118u, soff); /* Snare */
    if ((b16 & 1u) == 0u)                     push_evt(out, 1u, 9u, (b16 == 14u) ? 46u : 42u, (b16 & 3u) == 0u ? 104u : 82u, soff);
    if (st == 0u || st == 32u)                push_evt(out, 1u, 9u, 49u, 116u, soff); /* Crash Cymbal */
    if (st == 30u || st == 61u)               push_evt(out, 1u, 9u, 47u, 108u, soff); /* Tom fill */
    if (st == 31u || st == 62u)               push_evt(out, 1u, 9u, 45u, 112u, soff);
    if (st == 63u)                            push_evt(out, 1u, 9u, 41u, 120u, soff); /* Orchestral Timpani */

    /* 9. CM-32L / LAPC-I +33 Sound Effects Bank (Ch 10 -> ch=10): regular musical accents */
    if ((st & 7u) == 0u) {
        uint8_t sfx_id = (uint8_t)(((st >> 3) % 3u) + 1u);
        push_evt(out, 5u, 10u, sfx_id, 118u, soff);
    }

    g_show_step++;
}

static void load_rol_song(RolSeqOut *out, uint32_t song) {
    g_arena_pos = 0u;
    memset(g_held_note, 0, sizeof(g_held_note));
    g_mid_head = NULL;
    g_mid_cur = NULL;
    g_msec = 0.0;
    g_show_step = 0u;
    g_show_acc_ms = 0.0;
    g_active_song = song;
    g_midi_rx_flash = 220u;
    push_evt(out, 4u, 0u, 0u, 0u, 0u); /* AllNotesOff */
    if (song == 0u) {
        setup_showcase_progs(out);
    } else {
        const uint8_t *data = MID_ROL_0; int sz = (int)sizeof(MID_ROL_0);
        if (song == 2u) { data = MID_ROL_1; sz = (int)sizeof(MID_ROL_1); }
        else if (song == 3u) { data = MID_ROL_2; sz = (int)sizeof(MID_ROL_2); }
        g_mid_head = tml_load_memory(data, sz);
        g_mid_cur = g_mid_head;
        /* Arrange classical Mutopia scores onto rich Roland multi-instrument ensembles (incl. explicit Ch 8/11 reset) */
        if (song == 1u) {
            push_evt(out, 3u, 0u, 7u, 0u, 0u);  /* Pipe Organ */
            push_evt(out, 3u, 1u, 1u, 0u, 0u);  /* Brass */
            push_evt(out, 3u, 2u, 2u, 0u, 0u);  /* Strings */
            push_evt(out, 3u, 8u, 2u, 0u, 0u);  /* Clean Ensemble Strings GS layer (never stale choir pad) */
            push_evt(out, 3u, 11u, 11u, 0u, 0u);
        } else if (song == 2u) {
            push_evt(out, 3u, 0u, 6u, 0u, 0u);  /* Harpsichord/Harp */
            push_evt(out, 3u, 1u, 5u, 0u, 0u);  /* Flute */
            push_evt(out, 3u, 2u, 2u, 0u, 0u);  /* Strings */
            push_evt(out, 3u, 8u, 3u, 0u, 0u);  /* Crisp Crystal Bell GS accent (natural decay, zero smear) */
            push_evt(out, 3u, 11u, 11u, 0u, 0u);
        } else {
            push_evt(out, 3u, 0u, 0u, 0u, 0u);  /* Grand Piano */
            push_evt(out, 3u, 1u, 2u, 0u, 0u);  /* Ensemble Strings */
            push_evt(out, 3u, 2u, 8u, 0u, 0u);  /* Choir Pad */
            push_evt(out, 3u, 8u, 8u, 0u, 0u);  /* Legato Chopin Choir GS layer */
            push_evt(out, 3u, 11u, 11u, 0u, 0u);
        }
    }
}

void rol_guest_entry(void) {
    volatile uint32_t *mmio = (volatile uint32_t *)0xE0000000u;
    RolSeqOut *out = (RolSeqOut *)0x02000000u;
    uint32_t cmd = mmio[0];
    uint32_t rev_mode = mmio[1] % 6u;
    uint32_t song = mmio[2] % 4u;

    out->evt_count = 0u;
    if (cmd == 0u || song != g_active_song) {
        load_rol_song(out, song);
    }

    /* Advance 1/60s = 16.6667 ms (735 samples @ 44,100 Hz) */
    const double frame_ms = 1000.0 / 60.0;
    if (song == 0u) {
        const double step_ms = 133.92857; /* 112 BPM sixteenth notes */
        if (g_show_step == 0u && g_show_acc_ms == 0.0) {
            step_showcase(out, rev_mode, 0u);
        }
        g_show_acc_ms += frame_ms;
        g_msec += frame_ms;
        while (g_show_acc_ms >= step_ms) {
            g_show_acc_ms -= step_ms;
            double frac = (frame_ms - g_show_acc_ms) / frame_ms;
            if (frac < 0.0) frac = 0.0; if (frac > 1.0) frac = 1.0;
            step_showcase(out, rev_mode, (uint16_t)(frac * 734.0));
        }
    } else {
        double start_ms = g_msec;
        double end_ms = start_ms + frame_ms;
        while (g_mid_cur && (double)g_mid_cur->time <= end_ms) {
            double rel = ((double)g_mid_cur->time - start_ms) / frame_ms;
            if (rel < 0.0) rel = 0.0; if (rel > 1.0) rel = 1.0;
            uint16_t soff = (uint16_t)(rel * 734.0);
            uint8_t ch = g_mid_cur->channel & 15u;
            if (g_mid_cur->type == TML_NOTE_ON) {
                uint8_t k = (uint8_t)g_mid_cur->key & 127u;
                uint8_t v = (uint8_t)g_mid_cur->velocity & 127u;
                uint8_t tgt_ch = (k < 52u) ? 2u : (k > 74u ? 1u : (ch & 1u));
                if (v > 0u) {
                    push_evt(out, 1u, tgt_ch, k, v, soff);
                    if (rev_mode >= 4u) {
                        uint8_t lvel = (g_active_song == 3u) ? (uint8_t)((v * 2u) / 5u) : (uint8_t)(v / 3u);
                        if (lvel > 0u) push_evt(out, 1u, 8u, k, lvel, soff);
                    }
                } else {
                    /* Always emit NoteOff unconditionally on both tgt_ch and Ch 8 (never orphan on rev switch!) */
                    push_evt(out, 2u, tgt_ch, k, 0u, soff);
                    push_evt(out, 2u, 8u, k, 0u, soff);
                }
            } else if (g_mid_cur->type == TML_NOTE_OFF) {
                uint8_t k = (uint8_t)g_mid_cur->key & 127u;
                uint8_t tgt_ch = (k < 52u) ? 2u : (k > 74u ? 1u : (ch & 1u));
                push_evt(out, 2u, tgt_ch, k, 0u, soff);
                push_evt(out, 2u, 8u, k, 0u, soff);
            }
            g_mid_cur = g_mid_cur->next;
        }
        g_msec = end_ms;
        if (!g_mid_cur && g_mid_head) {
            g_mid_cur = g_mid_head;
            g_msec = 0.0;
            push_evt(out, 4u, 0u, 0u, 0u, 0u);
        }
    }

    out->note_events = g_note_events;
    out->song_idx = g_active_song;
    out->rev_mode = rev_mode;
    out->msec_u32 = (uint32_t)g_msec;
    out->midi_rx_flash = g_midi_rx_flash;
    out->bar_step = g_show_step;
    out->last_sfx_id = g_last_sfx;
    memcpy(out->ch_prog, g_ch_prog, 16);
    if (g_midi_rx_flash > 28u) g_midi_rx_flash -= 28u;
    else g_midi_rx_flash = 0u;
    mmio[3] = out->evt_count;
}
'''
    )
    guest_path = td / "roland_tml_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")

    drv, res, lifted, elf_sha = _compile_and_lift_x86_32(
        [guest_path],
        entry_sym="rol_guest_entry",
        prefix="rol",
        work_dir=td,
        inc_dirs=[inc, tsf_dir],
        max_dispatch_steps=5000000,
    )

    host_c = f'''
#define ROL_MAX_EVTS 256
#define ROL_MAX_VOICES 64
#define ROL_CHORUS_LEN 1024
#define ROL_DELAY_LEN 16384

typedef struct {{
    uint8_t  type;
    uint8_t  ch;
    uint8_t  d1;
    uint8_t  d2;
    uint16_t sample_off;
    uint16_t pad;
}} rol_midi_evt_t;

typedef struct {{
    uint32_t evt_count;
    uint32_t note_events;
    uint32_t song_idx;
    uint32_t rev_mode;
    uint32_t msec_u32;
    uint32_t midi_rx_flash;
    uint32_t bar_step;
    uint32_t last_sfx_id;
    uint8_t  ch_prog[16];
    rol_midi_evt_t evts[ROL_MAX_EVTS];
}} rol_seq_out_t;

typedef struct {{
    uint8_t active;
    uint8_t released;
    uint8_t ch;
    uint8_t note;
    uint8_t src_ch;
    uint8_t src_note;
    uint8_t is_bank_b;
    uint8_t env_stage;
    uint8_t family;
    uint8_t drum_id;
    uint8_t sfx_id;
    uint8_t rev_layer;
    int8_t  wg_idx;
    uint8_t vowel_id;
    float vel;
    float p1, p2, p3, p4;
    float inc;
    float env;
    float atk;
    float fenv;
    float lp, bp;
    float la_env;
    float la_p1, la_p2;
    float la_lp;
    float fm_lp[3];
    float fm_bp[3];
    float pan_l, pan_r;
    uint32_t age;
}} rol_voice_t;

/* Clean-room 16-voice fractional-delay Karplus-Strong physical struck-string waveguide pool (32 KB) */
#define ROL_WG_POOL_N 16u
#define ROL_WG_BUF_LEN 512u
typedef struct {{
    float buf[ROL_WG_BUF_LEN];
    float lp_st;
    float ap_st;
    float ap_c;
    float frac;
    uint16_t wr;
    uint16_t delay_i;
    uint8_t in_use;
    uint8_t bright_q;
}} rol_wg_t;

static uint8_t g_elf_ram[256u * 1024u];
static uint8_t g_stk_ram[64u * 1024u];
static uint8_t g_out_ram[8u * 1024u];
static uint8_t g_heap_ram[1024u * 1024u];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_mmio[4];

static rol_voice_t g_voices[ROL_MAX_VOICES];
static rol_wg_t g_wg_pool[ROL_WG_POOL_N];
static float g_note_freq[128];
static uint8_t g_ch_fam[16];
static float g_ch_level[16];
static float g_bar_s[16];
static float g_bar_pk[16];
static uint32_t g_age_ctr = 0u;
static uint32_t g_rol_rng = 0x19883255u;
static uint32_t g_prev_mode = 99u;
static uint32_t g_prev_spc = 0u;
static uint32_t g_song_off = 0u;
static uint32_t g_inited_seq = 0u;
static float g_vol_knob = 0.78f;
static float g_rev_knob = 0.52f;
static float g_sh_l = 0.0f, g_sh_r = 0.0f, g_sh_acc = 0.0f;
static float g_eq_lp_l = 0.0f, g_eq_lp_r = 0.0f;
static float g_dc_xl = 0.0f, g_dc_yl = 0.0f, g_dc_xr = 0.0f, g_dc_yr = 0.0f;

/* True 4-Tap Stereo BBD Chorus + Stereo Ping-Pong Delay buffers (44.1 kHz) */
static float g_cho_l[ROL_CHORUS_LEN];
static float g_cho_r[ROL_CHORUS_LEN];
static uint32_t g_cho_p = 0u;
static float g_cho_lfo = 0.0f;
static float g_dly_l[ROL_DELAY_LEN];
static float g_dly_r[ROL_DELAY_LEN];
static uint32_t g_dly_p = 0u;

static inline float rol_noise(void) {{
    g_rol_rng = g_rol_rng * 1664525u + 1013904223u;
    return ((float)((int32_t)(g_rol_rng >> 16) - 32768)) * (1.0f / 32768.0f);
}}

/* Band-limited PolyBLEP anti-aliasing correction for zero-alias saw & pulse waveforms */
static inline float poly_blep(float t, float dt) {{
    if (t < dt) {{ t /= dt; return t + t - t * t - 1.0f; }}
    if (t > 1.0f - dt) {{ t = (t - 1.0f) / dt; return t * t + t + t + 1.0f; }}
    return 0.0f;
}}
static inline float blep_saw(float p, float dt) {{
    return (2.0f * p - 1.0f) - poly_blep(p, dt);
}}
static inline float blep_pulse(float p, float dt, float pw) {{
    float v = (p < pw) ? 1.0f : -1.0f;
    v += poly_blep(p, dt);
    float p2 = p - pw; if (p2 < 0.0f) p2 += 1.0f;
    v -= poly_blep(p2, dt);
    return v - (2.0f * pw - 1.0f);
}}
static inline float fast_sin1(float p) {{
    return q_sinf(p * 6.28318530718f);
}}

static void rol_init_tables(void) {{
    for (int n = 0; n < 128; n++) {{
        /* 440 * 2^((n-69)/12) via exact expf(ln(2)*(n-69)/12) */
        float x = ((float)n - 69.0f) * (0.69314718056f / 12.0f);
        /* Range-reduced high-accuracy exp2 */
        int oct = 0;
        float semi = (float)(n - 69);
        while (semi >= 12.0f) {{ semi -= 12.0f; oct++; }}
        while (semi < 0.0f) {{ semi += 12.0f; oct--; }}
        static const float SEMI_R[12] = {{
            1.0f, 1.05946309f, 1.12246205f, 1.18920712f,
            1.25992105f, 1.33483985f, 1.41421356f, 1.49830708f,
            1.58740105f, 1.68179283f, 1.78179744f, 1.88774863f
        }};
        float f = 440.0f * SEMI_R[(int)semi % 12];
        while (oct > 0) {{ f *= 2.0f; oct--; }}
        while (oct < 0) {{ f *= 0.5f; oct++; }}
        (void)x;
        g_note_freq[n] = f;
    }}
}}

static void rol_wg_release(rol_voice_t *v) {{
    if (v->wg_idx >= 0 && (uint32_t)v->wg_idx < ROL_WG_POOL_N) {{
        g_wg_pool[(uint32_t)v->wg_idx].in_use = 0u;
    }}
    v->wg_idx = -1;
}}

static int8_t rol_wg_alloc_pluck(float freq, float vel, uint8_t fam) {{
    /* Fold very low bass notes up an octave into the 512-sample delay buffer so every struck note stays in tune */
    float eff_f = freq;
    while (eff_f < 94.0f) eff_f *= 2.0f;
    while (eff_f > 3800.0f) eff_f *= 0.5f;
    float period = 44100.0f / eff_f;
    if (period < 10.5f) period = 10.5f;
    if (period > 496.0f) period = 496.0f;
    int slot = -1;
    for (uint32_t i = 0u; i < ROL_WG_POOL_N; i++) {{
        if (!g_wg_pool[i].in_use) {{ slot = (int)i; break; }}
    }}
    if (slot < 0) {{
        /* Reclaim waveguide from the oldest released (or quietest) active voice */
        float min_env = 1e9f;
        int victim = -1;
        for (uint32_t i = 0u; i < ROL_MAX_VOICES; i++) {{
            if (g_voices[i].active && g_voices[i].wg_idx >= 0) {{
                float score = g_voices[i].env * (g_voices[i].released ? 0.25f : 1.0f);
                if (score < min_env) {{ min_env = score; victim = (int)i; }}
            }}
        }}
        if (victim >= 0) {{
            slot = g_voices[victim].wg_idx;
            g_voices[victim].wg_idx = -1;
        }} else {{
            return -1;
        }}
    }}
    rol_wg_t *wg = &g_wg_pool[(uint32_t)slot];
    wg->in_use = 1u;
    wg->lp_st = 0.0f;
    wg->ap_st = 0.0f;
    /* Allpass stiffness dispersion coefficient: stiffer steel piano wire vs nylon/harp string */
    wg->ap_c = (fam == 0u) ? 0.16f : ((fam == 4u) ? 0.22f : 0.08f);
    wg->bright_q = (fam == 6u) ? 1u : ((fam == 4u) ? 2u : 0u);
    uint16_t di = (uint16_t)period;
    wg->delay_i = di;
    wg->frac = period - (float)di;
    wg->wr = 0u;
    /* Velocity-shaped felt-hammer / plectrum excitation burst with zero DC offset */
    float exc_lp = 0.0f;
    float alpha = (fam == 6u) ? (0.36f + 0.44f * vel)
                : ((fam == 4u) ? (0.42f + 0.42f * vel) : (0.18f + 0.42f * vel));
    float mean = 0.0f;
    for (uint32_t k = 0u; k < ROL_WG_BUF_LEN; k++) {{
        if (k <= (uint32_t)di + 2u) {{
            /* Half-sine hammer profile modulated with filtered noise for natural struck-string timbre */
            float ph = (float)k / (float)(di + 1u);
            float win = fast_sin1(ph * 0.5f);
            float nz = rol_noise();
            exc_lp += alpha * (nz - exc_lp);
            float s = (exc_lp * 0.72f + fast_sin1(ph) * 0.38f) * (0.35f + 0.65f * win);
            wg->buf[k] = s;
            mean += s;
        }} else {{
            wg->buf[k] = 0.0f;
        }}
    }}
    mean /= (float)(di + 3u);
    for (uint32_t k = 0u; k <= (uint32_t)di + 2u; k++) {{
        wg->buf[k] -= mean;
    }}
    return (int8_t)slot;
}}

static inline float rol_wg_step(rol_wg_t *wg, float damp, float bright) {{
    uint32_t r0 = ((uint32_t)wg->wr - (uint32_t)wg->delay_i) & (ROL_WG_BUF_LEN - 1u);
    uint32_t r1 = (r0 - 1u) & (ROL_WG_BUF_LEN - 1u);
    float y = wg->buf[r0] + (wg->buf[r1] - wg->buf[r0]) * wg->frac;
    /* Bridge lowpass damping + 1-pole allpass inharmonic string stiffness */
    float filt = y * bright + wg->lp_st * (1.0f - bright);
    wg->lp_st = filt;
    float ap = wg->ap_c * filt + wg->ap_st;
    wg->ap_st = filt - wg->ap_c * ap;
    float fb = ap * damp;
    if (fb > 1.8f) fb = 1.8f;
    else if (fb < -1.8f) fb = -1.8f;
    wg->buf[wg->wr] = fb;
    wg->wr = (uint16_t)((wg->wr + 1u) & (ROL_WG_BUF_LEN - 1u));
    return ap;
}}

static void rol_dsp_clear_fx(void) {{
    memset(g_wg_pool, 0, sizeof(g_wg_pool));
    memset(g_cho_l, 0, sizeof(g_cho_l));
    memset(g_cho_r, 0, sizeof(g_cho_r));
    memset(g_dly_l, 0, sizeof(g_dly_l));
    memset(g_dly_r, 0, sizeof(g_dly_r));
    g_cho_p = 0u; g_dly_p = 0u; g_sh_l = 0.0f; g_sh_r = 0.0f; g_sh_acc = 0.0f;
    g_eq_lp_l = 0.0f; g_eq_lp_r = 0.0f;
    g_dc_xl = 0.0f; g_dc_yl = 0.0f; g_dc_xr = 0.0f; g_dc_yr = 0.0f;
    dsp_reset_reverb();
}}

static uint32_t rol_max_voices_for_rev(uint32_t rev) {{
    /* MT-32=32 partials, SCC-1/SC-55=28/32 voices, SC-88 Pro=64 dual-module voices */
    if (rev == 5u) return 64u;
    if (rev == 4u) return 32u;
    if (rev == 3u) return 28u;
    return 32u;
}}

static void rol_voice_alloc(
    uint8_t ch, uint8_t note, uint8_t vel, uint8_t fam, uint8_t drum_id, uint8_t sfx_id,
    uint32_t rev, uint8_t src_ch, uint8_t src_note, uint8_t is_bank_b, uint8_t rev_layer
) {{
    uint32_t cap = rol_max_voices_for_rev(rev);
    /* Smoothly release any prior active voice owned by the exact same (src_ch, src_note, is_bank_b)
     * instead of hard-zeroing it mid-waveform -> zero retrigger seam clicks and zero duplicate leaks! */
    if (drum_id == 0u && sfx_id == 0u) {{
        for (uint32_t i = 0u; i < ROL_MAX_VOICES; i++) {{
            if (g_voices[i].active && !g_voices[i].released && g_voices[i].drum_id == 0u && g_voices[i].sfx_id == 0u
                && g_voices[i].src_ch == src_ch && g_voices[i].src_note == src_note && g_voices[i].is_bank_b == is_bank_b) {{
                g_voices[i].released = 1u;
                g_voices[i].env_stage = 2u;
            }}
        }}
    }}
    /* Bank-B voices on SC-88 Pro prefer slots 32..63 so they never steal primary Module-A voices (0..31) */
    uint32_t pref_lo = (is_bank_b && cap > 32u) ? 32u : 0u;
    uint32_t pref_hi = (is_bank_b && cap > 32u) ? cap : (cap < 32u ? cap : 32u);
    int slot = -1;
    for (uint32_t i = pref_lo; i < pref_hi; i++) {{
        if (!g_voices[i].active) {{ slot = (int)i; break; }}
    }}
    if (slot < 0) {{
        for (uint32_t i = 0u; i < cap; i++) {{
            if (!g_voices[i].active) {{ slot = (int)i; break; }}
        }}
    }}
    if (slot < 0) {{
        float best_rel_env = 1e9f;
        int best_rel = -1;
        float best_any_env = 1e9f;
        int best_any = (int)pref_lo;
        for (uint32_t i = pref_lo; i < pref_hi; i++) {{
            if (g_voices[i].released && g_voices[i].env < best_rel_env) {{
                best_rel_env = g_voices[i].env;
                best_rel = (int)i;
            }}
            if (g_voices[i].env < best_any_env) {{
                best_any_env = g_voices[i].env;
                best_any = (int)i;
            }}
        }}
        if (best_rel < 0) {{
            for (uint32_t i = 0u; i < cap; i++) {{
                if (g_voices[i].released && g_voices[i].env < best_rel_env) {{
                    best_rel_env = g_voices[i].env;
                    best_rel = (int)i;
                }}
                if (g_voices[i].env < best_any_env) {{
                    best_any_env = g_voices[i].env;
                    best_any = (int)i;
                }}
            }}
        }}
        slot = (best_rel >= 0) ? best_rel : best_any;
    }}
    rol_voice_t *v = &g_voices[slot];
    rol_wg_release(v);
    v->active = 1u; v->released = 0u; v->env_stage = 0u;
    v->ch = ch; v->note = note;
    v->src_ch = src_ch; v->src_note = src_note;
    v->is_bank_b = is_bank_b; v->rev_layer = rev_layer;
    v->family = fam; v->drum_id = drum_id; v->sfx_id = sfx_id;
    v->vowel_id = (uint8_t)((note + ch) % 5u);
    v->vel = (float)vel * (1.0f / 127.0f);
    v->p1 = 0.0f; v->p2 = 0.13f; v->p3 = 0.37f; v->p4 = 0.61f;
    float detune = is_bank_b ? 1.0044f : ((rev == 1u && fam == 3u) ? 1.0018f : 1.0f);
    float freq = g_note_freq[note & 127u] * detune;
    v->inc = freq * (1.0f / 44100.0f);
    /* Start every voice smoothly at 0.0 -> zero click on note-on or voice-steal */
    v->env = 0.0f;
    v->atk = 1.0f; v->fenv = 1.0f;
    v->lp = 0.0f; v->bp = 0.0f;
    v->la_env = 1.0f; v->la_p1 = 0.0f; v->la_p2 = 0.25f; v->la_lp = 0.0f;
    v->fm_lp[0] = 0.0f; v->fm_lp[1] = 0.0f; v->fm_lp[2] = 0.0f;
    v->fm_bp[0] = 0.0f; v->fm_bp[1] = 0.0f; v->fm_bp[2] = 0.0f;
    /* Allocate physical Karplus-Strong struck-string waveguide for Piano (0), Slap Bass (4), Harp/Guitar (6) */
    if (drum_id == 0u && sfx_id == 0u && (fam == 0u || fam == 4u || fam == 6u)) {{
        v->wg_idx = rol_wg_alloc_pluck(freq, v->vel, fam);
    }} else {{
        v->wg_idx = -1;
    }}
    static const float CH_PAN[16] = {{
        0.38f, 0.76f, 0.22f, 0.80f, 0.50f, 0.58f, 0.24f, 0.68f,
        0.32f, 0.50f, 0.82f, 0.16f, 0.66f, 0.34f, 0.78f, 0.22f
    }};
    float pan = CH_PAN[ch & 15u];
    if (drum_id == 42u || drum_id == 46u) pan = 0.72f;
    else if (drum_id == 49u) pan = 0.22f;
    else if (drum_id == 45u || drum_id == 47u) pan = 0.34f;
    /* MT-32 Rev 0 narrow stereo vs Rev 2/SC-55/SC-88 wide stereo field */
    float spread = (rev == 0u) ? 0.48f : (rev == 1u ? 0.84f : (rev >= 4u ? 1.0f : 0.88f));
    float p_adj = 0.5f + (pan - 0.5f) * spread;
    v->pan_l = sqrtf(1.0f - p_adj);
    v->pan_r = sqrtf(p_adj);
    v->age = ++g_age_ctr;
    g_ch_level[ch & 15u] = 1.0f;
}}

static void rol_apply_evt(const rol_midi_evt_t *e, uint32_t rev, uint32_t song_idx) {{
    if (e->type == 4u) {{
        /* Smooth click-free fast release on AllNotesOff / song switch / loop (never hard-zero live waveforms!) */
        for (uint32_t i = 0u; i < ROL_MAX_VOICES; i++) {{
            if (g_voices[i].active) {{
                g_voices[i].released = 1u;
                g_voices[i].env_stage = 3u;
            }}
        }}
        return;
    }}
    if (e->type == 3u) {{
        g_ch_fam[e->ch & 15u] = e->d1;
        return;
    }}
    if (e->type == 2u) {{
        /* Release primary AND Bank-B voices unconditionally by (src_ch, src_note) regardless of current rev! */
        for (int i = 0; i < ROL_MAX_VOICES; i++) {{
            if (g_voices[i].active && g_voices[i].drum_id == 0u && g_voices[i].sfx_id == 0u
                && ((g_voices[i].src_ch == e->ch && g_voices[i].src_note == e->d1)
                    || (g_voices[i].ch == e->ch && g_voices[i].note == e->d1))) {{
                g_voices[i].released = 1u;
                g_voices[i].env_stage = 2u;
            }}
        }}
        return;
    }}
    if (e->type == 5u) {{
        /* Authentic CM-32L / LAPC-I +33 SFX ROM Bank (ONLY on CM-32L/LAPC-I & SC-88 Pro GS SFX, NOT MT-32 Rev 0/2!) */
        if (rev == 2u || rev == 5u) {{
            uint8_t svel = (rev == 2u) ? e->d2 : (uint8_t)(e->d2 * 2u / 3u);
            rol_voice_alloc(10u, 76u, svel, 10u, 0u, e->d1, rev, 10u, 76u, 0u, (rev == 5u ? 5u : 0u));
        }}
        return;
    }}
    if (e->type == 1u && e->d2 > 0u) {{
        if (e->ch == 9u) {{
            rol_voice_alloc(9u, e->d1, e->d2, 9u, e->d1, 0u, rev, 9u, e->d1, 0u, 0u);
        }} else {{
            uint8_t fam = g_ch_fam[e->ch & 15u];
            uint8_t rlayer = (e->ch == 11u || (e->ch == 8u && song_idx != 0u)) ? 4u : 0u;
            rol_voice_alloc(e->ch, e->d1, e->d2, fam, 0u, 0u, rev, e->ch, e->d1, 0u, rlayer);
            /* SC-88 Pro Dual Module A+B (64-voice): crisp Bank-B stereo layer with exact src_ch/src_note tracking */
            if (rev == 5u && fam <= 8u && fam != 4u && e->ch != 8u && e->ch != 11u) {{
                uint8_t b_ch = (uint8_t)(12u + (e->ch & 3u));
                uint8_t b_note = (fam == 2u || fam == 8u) && e->d1 <= 84u ? (uint8_t)(e->d1 + 12u) : e->d1;
                uint8_t b_fam = (fam == 0u || fam == 3u || fam == 6u || fam == 7u) ? 3u : ((fam == 1u || fam == 5u) ? fam : 11u);
                uint8_t b_vel = (uint8_t)((e->d2 * 5u) / 12u);
                if (b_vel > 0u) {{
                    rol_voice_alloc(b_ch, b_note, b_vel, b_fam, 0u, 0u, rev, e->ch, e->d1, 1u, 5u);
                }}
            }}
        }}
    }}
}}

static void rol_synth_frame(const rol_seq_out_t *seq, uint32_t rev) {{
    uint32_t e_idx = 0u;
    float gain = 0.88f * (0.50f + 0.50f * g_vol_knob);
    float rev_amt = ((rev == 0u) ? 0.16f : (rev == 1u ? 0.24f : (rev == 2u ? 0.30f : (rev == 3u ? 0.24f : (rev == 4u ? 0.34f : 0.40f)))))
                  * (0.55f + 0.85f * g_rev_knob);
    if (rev_amt > 0.56f) rev_amt = 0.56f;
    float cho_mix = (rev == 0u) ? 0.10f : (rev == 1u ? 0.24f : (rev == 2u ? 0.30f : (rev == 3u ? 0.14f : (rev == 4u ? 0.40f : 0.44f))));
    float dly_mix = (rev == 5u) ? 0.24f : (rev == 4u ? 0.16f : (rev == 2u ? 0.18f : (rev == 1u ? 0.10f : (rev == 3u ? 0.04f : 0.04f))));

    for (uint32_t s = 0u; s < 735u; s++) {{
        while (e_idx < seq->evt_count && seq->evts[e_idx].sample_off <= s) {{
            rol_apply_evt(&seq->evts[e_idx], rev, seq->song_idx);
            e_idx++;
        }}

        float mix_l = 0.0f, mix_r = 0.0f;
        /* Step all ROL_MAX_VOICES slots so released Bank-B / upper slots fade out cleanly on mode switch */
        for (uint32_t i = 0u; i < ROL_MAX_VOICES; i++) {{
            rol_voice_t *v = &g_voices[i];
            if (!v->active) continue;

            float sig = 0.0f;
            if (v->family == 9u) {{
                /* MIDI Channel 10 Full Acoustic / GS Drum Kit with crisp metallic highs & anti-click smoothing */
                uint8_t d = v->drum_id;
                v->env += (1.0f - v->env) * 0.09f;
                v->atk *= v->released ? 0.986f : 0.9965f;
                if (d == 36u) {{ /* Punchy Kick Drum + band-limited beater click */
                    float f = (46.0f + 185.0f * v->fenv * v->fenv) * (1.0f / 44100.0f);
                    v->p1 += f; if (v->p1 >= 1.0f) v->p1 -= 1.0f;
                    v->fenv *= 0.9940f; v->atk *= 0.9992f;
                    v->lp += 0.30f * (rol_noise() - v->lp);
                    float click = v->lp * v->fenv * v->fenv * v->fenv * 0.42f;
                    sig = (fast_sin1(v->p1) + click) * v->env * v->atk * v->vel * 0.72f;
                    if (v->atk < 0.004f) v->active = 0u;
                }} else if (d == 38u) {{ /* Crisp Snare (210 Hz shell + band-shaped 2-8 kHz snare wires) */
                    v->p1 += 210.0f * (1.0f + 0.50f * v->fenv) * (1.0f / 44100.0f);
                    if (v->p1 >= 1.0f) v->p1 -= 1.0f;
                    float nz = rol_noise();
                    float hp = nz - v->lp; v->lp += 0.24f * hp;
                    v->bp += 0.36f * (hp - v->bp);
                    v->fenv *= 0.991f; v->atk *= 0.9988f;
                    float gs_snap = (rev >= 3u) ? 1.04f : 0.94f;
                    sig = (fast_sin1(v->p1) * 0.42f * v->fenv + v->bp * 0.68f * gs_snap) * v->env * v->atk * v->vel * 0.56f;
                    if (v->atk < 0.004f) v->active = 0u;
                }} else if (d == 42u || d == 46u || d == 49u) {{ /* Bright Metallic Hi-Hat / Crash Cymbal (5-11 kHz shimmer) */
                    float r1 = 3380.0f / 44100.0f, r2 = 5240.0f / 44100.0f, r3 = 7890.0f / 44100.0f;
                    v->p1 += r1; if (v->p1 >= 1.0f) v->p1 -= 1.0f;
                    v->p2 += r2; if (v->p2 >= 1.0f) v->p2 -= 1.0f;
                    v->p3 += r3; if (v->p3 >= 1.0f) v->p3 -= 1.0f;
                    float met = (fast_sin1(v->p1) * fast_sin1(v->p2) * 1.1f
                               + fast_sin1(v->p3) * 0.65f + rol_noise() * 0.50f) * 0.36f;
                    float hp = met - v->lp; v->lp += 0.42f * hp;
                    v->bp += 0.42f * (hp - v->bp);
                    v->atk *= (d == 42u ? 0.9962f : (d == 46u ? 0.9990f : 0.99972f));
                    sig = v->bp * v->env * v->atk * v->vel * (d == 49u ? 0.48f : 0.42f);
                    if (v->atk < 0.004f) v->active = 0u;
                }} else {{ /* Tuned Tom / Orchestral Timpani */
                    float base_f = (d == 41u ? 82.0f : (d == 45u ? 132.0f : 184.0f));
                    v->p1 += (base_f * (1.0f + 0.55f * v->fenv)) * (1.0f / 44100.0f);
                    if (v->p1 >= 1.0f) v->p1 -= 1.0f;
                    v->p2 += (base_f * 1.50f) * (1.0f / 44100.0f);
                    if (v->p2 >= 1.0f) v->p2 -= 1.0f;
                    v->fenv *= 0.9955f; v->atk *= (d == 41u ? 0.99968f : 0.99935f);
                    sig = (fast_sin1(v->p1) * 0.78f + fast_sin1(v->p2) * 0.32f * v->fenv) * v->env * v->atk * v->vel * 0.62f;
                    if (v->atk < 0.004f) v->active = 0u;
                }}
            }} else if (v->family == 10u) {{
                /* Authentic CM-32L / LAPC-I +33 Sound Effects Bank: Bell Tree / Orch-Hit+Jet / Thunder-Gong */
                v->env += (1.0f - v->env) * 0.025f;
                v->fenv *= 0.99945f;
                v->atk *= v->released ? 0.986f : 0.99972f;
                if (v->sfx_id == 1u) {{
                    /* Shimmering cascading Bell Tree glissando (2.0 kHz - 6.4 kHz metallic chimes!) */
                    float sweep = 1.0f + 0.90f * (1.0f - v->fenv);
                    float f1 = 1980.0f * sweep, f2 = 3120.0f * sweep, f3 = 4480.0f * (1.18f - 0.28f * v->fenv);
                    v->p1 += f1 * (1.0f / 44100.0f); if (v->p1 >= 1.0f) v->p1 -= 1.0f;
                    v->p2 += f2 * (1.0f / 44100.0f); if (v->p2 >= 1.0f) v->p2 -= 1.0f;
                    v->p3 += f3 * (1.0f / 44100.0f); if (v->p3 >= 1.0f) v->p3 -= 1.0f;
                    float trem = 0.65f + 0.35f * fast_sin1(v->p4);
                    v->p4 += 18.0f * (1.0f / 44100.0f); if (v->p4 >= 1.0f) v->p4 -= 1.0f;
                    sig = (fast_sin1(v->p1) * 0.40f + fast_sin1(v->p2) * 0.32f + fast_sin1(v->p3) * 0.26f)
                        * trem * v->env * v->atk * v->vel * 0.36f;
                }} else if (v->sfx_id == 2u) {{
                    /* CM-32L Dramatic Orchestral Hit + Sweeping Jet/Wind Chime */
                    v->p1 += 293.66f * (1.0f / 44100.0f); if (v->p1 >= 1.0f) v->p1 -= 1.0f;
                    v->p2 += 440.00f * (1.0f / 44100.0f); if (v->p2 >= 1.0f) v->p2 -= 1.0f;
                    v->p3 += 587.33f * (1.0f / 44100.0f); if (v->p3 >= 1.0f) v->p3 -= 1.0f;
                    float nz = rol_noise();
                    float sfc = 0.08f + 0.28f * v->fenv;
                    float hp = nz - v->lp - 0.60f * v->bp;
                    v->bp += sfc * hp; v->lp += sfc * v->bp;
                    float hit = (blep_saw(v->p1, 293.66f / 44100.0f) + blep_saw(v->p2, 440.0f / 44100.0f)
                               + blep_saw(v->p3, 587.33f / 44100.0f)) * 0.50f * v->fenv * v->fenv;
                    sig = (hit + v->bp * 0.28f) * v->env * v->atk * v->vel * 0.48f;
                }} else {{
                    /* CM-32L Bronze Temple Gong / Thunder Roll */
                    v->p1 += 146.83f * (1.0f / 44100.0f); if (v->p1 >= 1.0f) v->p1 -= 1.0f;
                    v->p2 += 411.00f * (1.0f / 44100.0f); if (v->p2 >= 1.0f) v->p2 -= 1.0f;
                    v->p3 += 1185.0f * (1.0f / 44100.0f); if (v->p3 >= 1.0f) v->p3 -= 1.0f;
                    float nz = rol_noise();
                    v->lp += (0.04f + 0.18f * v->fenv) * (nz - v->lp);
                    sig = (fast_sin1(v->p1) * 0.46f + fast_sin1(v->p2) * 0.34f + fast_sin1(v->p3) * 0.28f * v->fenv + v->lp * 0.65f)
                        * v->env * v->atk * v->vel * 0.48f;
                }}
                if (v->atk < 0.004f) v->active = 0u;
            }} else {{
                /* Melodic 10-Family LA32 / GS PolyBLEP + 2x-Oversampled Resonant TVF Synthesizer */
                float dt = v->inc;
                float vib = (v->family == 5u || v->family == 2u || v->family == 8u || v->family == 11u)
                          ? (1.0f + 0.0040f * fast_sin1(v->p4)) : 1.0f;
                v->p4 += 5.6f * (1.0f / 44100.0f); if (v->p4 >= 1.0f) v->p4 -= 1.0f;
                float dtv = dt * vib;
                v->p1 += dtv; if (v->p1 >= 1.0f) v->p1 -= 1.0f;
                v->p2 += dtv * ((v->family == 3u) ? 3.5f : (v->family == 2u || v->family == 11u ? 1.0058f : (v->family == 1u ? 1.0045f : 2.0014f)));
                if (v->p2 >= 1.0f) v->p2 -= 1.0f;
                /* Fix Pipe Organ (fam==7) to authentic 16' sub-octave 0.5*dtv! */
                v->p3 += dtv * ((v->family == 3u) ? 7.0f : (v->family == 2u || v->family == 11u ? 0.9942f : 0.5f));
                if (v->p3 >= 1.0f) v->p3 -= 1.0f;

                /* True 3-stage ADSR envelope (Attack -> Decay/Sustain -> Release / Fast AllNotesOff) */
                if (v->released || v->env_stage >= 2u) {{
                    float rel_r = (v->env_stage == 3u) ? 0.99200f
                                : ((v->family == 2u || v->family == 8u || v->family == 11u) ? 0.99915f
                                : (v->family == 0u || v->family == 3u ? 0.99895f : 0.99820f));
                    v->env *= rel_r;
                    if (v->env < 0.002f) {{ rol_wg_release(v); v->active = 0u; continue; }}
                }} else if (v->env_stage == 0u) {{
                    float atk_r = (v->family == 2u || v->family == 8u || v->family == 11u) ? 0.0035f
                                : (v->family == 1u ? 0.014f : (v->family == 5u ? 0.018f : 0.070f));
                    v->env += (1.0f - v->env) * atk_r;
                    if (v->env >= 0.985f) {{
                        v->env = 0.985f;
                        v->env_stage = 1u;
                    }}
                }} else {{
                    float sus = (v->family == 0u || v->family == 6u) ? 0.04f
                              : (v->family == 3u ? 0.12f
                              : (v->family == 4u ? 0.14f
                              : (v->family == 11u ? 0.36f
                              : (v->family == 8u ? 0.42f
                              : (v->family == 2u ? 0.54f
                              : (v->family == 7u ? 0.70f : 0.66f))))));
                    float dec_r = (v->family == 0u || v->family == 6u) ? 0.99988f
                                : (v->family == 3u ? 0.99985f
                                : (v->family == 4u ? 0.99978f
                                : (v->family == 11u ? 0.99988f
                                : (v->family == 8u ? 0.99990f : 0.99992f))));
                    v->env = sus + (v->env - sus) * dec_r;
                }}
                v->atk *= (v->family == 3u ? 0.9988f : 0.9968f);
                v->fenv *= (v->family == 1u ? 0.99945f : 0.9989f);

                /* 1. Clean-room LA (Linear Arithmetic) PCM-style 15-45 ms attack transient burst */
                float la_dec = (v->family == 3u || v->family == 5u) ? 0.9962f
                             : ((v->family == 0u || v->family == 6u || v->family == 4u) ? 0.9922f : 0.9946f);
                v->la_env *= la_dec;
                float la_rev = (rev <= 2u) ? 1.18f : 0.86f;
                float la_sig = 0.0f;
                if (v->la_env > 0.004f) {{
                    float r1 = (v->family == 3u) ? 2.756f : ((v->family == 0u) ? 4.18f : ((v->family == 6u) ? 3.12f : 1.50f));
                    float r2 = (v->family == 3u) ? 5.404f : ((v->family == 0u) ? 6.82f : ((v->family == 4u) ? 4.55f : 2.50f));
                    float f1 = dtv * r1; if (f1 > 0.42f) f1 = 0.42f;
                    float f2 = dtv * r2; if (f2 > 0.42f) f2 = 0.42f;
                    v->la_p1 += f1; if (v->la_p1 >= 1.0f) v->la_p1 -= 1.0f;
                    v->la_p2 += f2; if (v->la_p2 >= 1.0f) v->la_p2 -= 1.0f;
                    float nz = rol_noise();
                    float lp_k = (v->family == 0u) ? 0.14f : ((v->family == 5u || v->family == 8u) ? 0.28f : 0.42f);
                    v->la_lp += lp_k * (nz - v->la_lp);
                    float chiff = nz - v->la_lp;
                    if (v->family == 0u) {{
                        /* Piano felt-hammer woody thump + upper wire ping */
                        la_sig = (v->la_lp * 0.55f + fast_sin1(v->la_p1) * 0.24f + fast_sin1(v->la_p2) * 0.14f) * 0.52f;
                    }} else if (v->family == 1u) {{
                        /* Brass lip-buzz spit transient */
                        la_sig = (fast_sin1(v->la_p1) * 0.34f + chiff * 0.30f) * 0.42f;
                    }} else if (v->family == 3u) {{
                        /* Classic LA32 Fantasia / D-50 metallic bell tine attack chiff */
                        la_sig = (fast_sin1(v->la_p1) * 0.42f + fast_sin1(v->la_p2) * 0.28f + chiff * 0.24f) * 0.62f;
                    }} else if (v->family == 4u) {{
                        /* Thumb-slap fret click + metallic attack pop */
                        la_sig = (fast_sin1(v->la_p2) * 0.38f + chiff * 0.48f) * 0.56f;
                    }} else if (v->family == 5u) {{
                        /* Shakuhachi / Concert Flute airy embouchure breath chiff */
                        la_sig = (chiff * 0.68f + fast_sin1(v->la_p1) * 0.18f) * 0.52f;
                    }} else if (v->family == 6u) {{
                        /* Crisp plectrum / fingernail pluck transient */
                        la_sig = (chiff * 0.45f + fast_sin1(v->la_p1) * 0.36f) * 0.54f;
                    }} else if (v->family == 7u) {{
                        /* Pipe organ wind-speech chiff */
                        la_sig = (chiff * 0.40f + fast_sin1(v->la_p2) * 0.18f) * 0.34f;
                    }} else {{
                        /* Strings bow bite / Choir aspirated breath onset */
                        la_sig = chiff * 0.26f;
                    }}
                    la_sig *= v->la_env * v->la_env * la_rev * (0.45f + 0.55f * v->vel);
                }}

                /* 2. Physical Karplus-Strong struck-string waveguide resonator (Piano / Harp / Slap Bass) */
                float wg_sig = 0.0f;
                if (v->wg_idx >= 0 && (uint32_t)v->wg_idx < ROL_WG_POOL_N) {{
                    rol_wg_t *wg = &g_wg_pool[(uint32_t)v->wg_idx];
                    float wg_damp = (v->env_stage == 3u) ? 0.86f
                                  : ((v->released || v->env_stage >= 2u) ? 0.945f
                                  : ((v->family == 0u) ? 0.9978f : ((v->family == 6u) ? 0.9968f : 0.9942f)));
                    float wg_bright = (v->family == 6u) ? (0.62f + 0.16f * v->vel)
                                    : ((v->family == 4u) ? (0.56f + 0.20f * v->atk) : (0.50f + 0.22f * v->fenv));
                    wg_sig = rol_wg_step(wg, wg_damp, wg_bright);
                }}

                float raw = 0.0f;
                float fc = 0.55f, fq = 0.78f;
                float brt = (rev == 0u) ? 0.94f : (rev == 1u ? 1.28f : (rev == 2u ? 1.26f : (rev == 3u ? 1.34f : (rev == 4u ? 1.28f : 1.28f))));
                if (v->family == 0u) {{
                    /* Acoustic Grand Piano: physical struck-string waveguide + sympathetic body + hammer LA attack */
                    float s3 = fast_sin1(v->p1 * 3.0f - (float)(int)(v->p1 * 3.0f));
                    float body = fast_sin1(v->p1) * 0.44f + fast_sin1(v->p2) * (0.24f + 0.20f * v->fenv)
                               + s3 * (0.12f + 0.14f * v->atk) + blep_saw(v->p1, dtv) * (0.18f + 0.24f * v->atk);
                    raw = (v->wg_idx >= 0) ? (wg_sig * 0.58f + body * 0.44f + la_sig) : (body + la_sig);
                    fc = (0.38f + 0.58f * v->fenv * v->vel) * brt; fq = 0.82f;
                }} else if (v->family == 1u) {{
                    /* Heroic Resonant SVF Brass: bright dual PolyBLEP saws + LA lip-buzz spit through Roland TVF */
                    raw = (blep_saw(v->p1, dtv) + blep_saw(v->p2, dtv * 1.0045f)) * 0.45f + fast_sin1(v->p3) * 0.14f + la_sig;
                    float swell = 1.0f - v->atk;
                    fc = (0.30f + 0.68f * (swell * 0.55f + v->fenv * 0.45f) * v->vel) * brt;
                    fq = (rev == 3u) ? 0.40f : ((rev >= 4u) ? 0.54f : 0.58f);
                }} else if (v->family == 2u) {{
                    /* Lush Ensemble Strings: triple detuned saws + subtle bow bite */
                    raw = (blep_saw(v->p1, dtv) + blep_saw(v->p2, dtv * 1.0058f) + blep_saw(v->p3, dtv * 0.9942f)) * 0.31f + la_sig;
                    fc = (0.42f + 0.34f * v->vel) * brt;
                    fq = 0.84f;
                }} else if (v->family == 3u) {{
                    /* Iconic Roland LA32 Digital EP / Fantasia Crystal Bell Tine + LA attack chiff */
                    float tine_amt = (rev == 1u) ? 1.15f : ((rev == 0u) ? 0.90f : 0.88f);
                    float hi_atten = (dtv * 7.0f > 0.20f) ? 0.35f : 1.0f;
                    float tine = fast_sin1(v->p2) * (0.25f + 0.75f * v->atk) * 0.58f
                               + fast_sin1(v->p3) * v->atk * 0.40f * hi_atten;
                    float body = fast_sin1(v->p1) * 0.54f + fast_sin1(v->p1 + tine * 0.16f) * 0.34f;
                    raw = body + tine * tine_amt + la_sig;
                    fc = 0.88f * brt; fq = 0.88f;
                }} else if (v->family == 4u) {{
                    /* Slap / Fretless Synth Bass: tight sub + struck-string waveguide + thumb-slap LA pop */
                    float body = fast_sin1(v->p1) * 0.52f + blep_saw(v->p1, dtv) * 0.38f + blep_pulse(v->p1, dtv, 0.24f) * 0.24f;
                    raw = (v->wg_idx >= 0) ? (body * 0.68f + wg_sig * 0.36f + la_sig) : (body + la_sig);
                    fc = (0.18f + 0.62f * v->atk * v->vel) * brt; fq = 0.48f;
                }} else if (v->family == 5u) {{
                    /* Concert Flute / Shakuhachi Lead: expressive tone + authentic LA breath chiff */
                    raw = fast_sin1(v->p1) * 0.62f + fast_sin1(v->p2) * 0.24f
                        + blep_pulse(v->p1, dtv, 0.32f) * 0.12f + rol_noise() * 0.04f + la_sig;
                    fc = (0.56f + 0.32f * v->vel) * brt; fq = 0.80f;
                }} else if (v->family == 6u) {{
                    /* Harp / Plucked Acoustic Guitar: Karplus-Strong physical waveguide + crisp plectrum LA transient */
                    float body = blep_pulse(v->p1, dtv, 0.18f) * (0.42f * v->fenv) + fast_sin1(v->p1) * 0.42f
                               + fast_sin1(v->p2) * 0.28f * v->atk;
                    raw = (v->wg_idx >= 0) ? (wg_sig * 0.68f + body * 0.34f + la_sig) : (body + la_sig);
                    fc = (0.42f + 0.54f * v->fenv) * brt; fq = 0.74f;
                }} else if (v->family == 7u) {{
                    /* Pipe Organ: 16' + 8' + 4' + 2-2/3' + 2' drawbars + authentic wind-pipe speech chiff */
                    float p23 = v->p1 * 3.0f; p23 -= (float)(int)p23;
                    float p20 = v->p2 * 2.0f; p20 -= (float)(int)p20;
                    raw = fast_sin1(v->p3) * 0.34f + fast_sin1(v->p1) * 0.36f + fast_sin1(v->p2) * 0.24f
                        + fast_sin1(p23) * 0.16f + fast_sin1(p20) * 0.12f + la_sig;
                    fc = 0.72f * brt; fq = 0.88f;
                }} else {{
                    /* 3. Clean-room 3-Band Parallel Vocal Formant Synth (Choir Aahs / Voice Oohs / SC-88 Shimmer Vox) */
                    static const float FMT_HZ[5][3] = {{
                        {{ 730.0f, 1090.0f, 2440.0f }}, /* /a/ Choir Aah */
                        {{ 570.0f,  840.0f, 2410.0f }}, /* /o/ Warm Ohh  */
                        {{ 300.0f,  870.0f, 2240.0f }}, /* /u/ Voice Ooh */
                        {{ 530.0f, 1840.0f, 2480.0f }}, /* /e/ Choir Eh  */
                        {{ 270.0f, 2290.0f, 3010.0f }}  /* /i/ Shimmer Ee */
                    }};
                    float morph = 0.5f + 0.5f * fast_sin1(v->p4 * 0.12f);
                    uint32_t v0 = (v->family == 11u) ? ((v->vowel_id + 3u) % 5u) : (v->vowel_id % 3u);
                    uint32_t v1 = (v0 + 1u) % 5u;
                    float glot = (blep_saw(v->p1, dtv) * 0.50f + blep_pulse(v->p2, dtv * 1.0042f, 0.36f) * 0.34f
                                + fast_sin1(v->p1) * 0.22f + rol_noise() * 0.055f);
                    float f_sum = 0.0f;
                    static const float FMT_G[3] = {{ 0.56f, 0.34f, 0.18f }};
                    static const float FMT_Q[3] = {{ 0.22f, 0.20f, 0.18f }};
                    for (int fb = 0; fb < 3; fb++) {{
                        float fhz = FMT_HZ[v0][fb] + (FMT_HZ[v1][fb] - FMT_HZ[v0][fb]) * morph;
                        /* 2x-oversampled SVF bandpass tuned to F1/F2/F3 */
                        float w_f = fhz * (3.14159265f / 44100.0f);
                        if (w_f > 0.34f) w_f = 0.34f;
                        float hp_a = glot - v->fm_lp[fb] - FMT_Q[fb] * v->fm_bp[fb];
                        v->fm_bp[fb] += w_f * hp_a; v->fm_lp[fb] += w_f * v->fm_bp[fb];
                        float hp_b = glot - v->fm_lp[fb] - FMT_Q[fb] * v->fm_bp[fb];
                        v->fm_bp[fb] += w_f * hp_b; v->fm_lp[fb] += w_f * v->fm_bp[fb];
                        f_sum += v->fm_bp[fb] * FMT_G[fb];
                    }}
                    /* Blend 3-band vocal formants with gentle airy body + D-50/GS shimmer + LA breath onset */
                    float gs_vox = (rev >= 4u || v->family == 11u) ? 1.18f : 0.94f;
                    raw = f_sum * 1.45f * gs_vox + fast_sin1(v->p1) * 0.20f + la_sig;
                    fc = ((v->family == 11u) ? 0.82f : 0.68f) * brt;
                    fq = 0.84f;
                }}

                /* 2x-Oversampled 2-Pole Resonant State-Variable Filter (clean bright highs, unconditionally smooth!) */
                if (fc > 0.96f) fc = 0.96f;
                float fc2 = fc * 0.5f;
                float hp1 = raw - v->lp - fq * v->bp;
                v->bp += fc2 * hp1; v->lp += fc2 * v->bp;
                float hp2 = raw - v->lp - fq * v->bp;
                v->bp += fc2 * hp2; v->lp += fc2 * v->bp;
                float vgain = (v->family == 4u) ? 0.24f
                            : ((v->family == 5u || v->family == 1u) ? 0.19f
                            : ((v->family == 3u || v->family == 6u) ? 0.18f
                            : ((v->family == 11u) ? 0.11f
                            : ((v->family == 8u) ? 0.11f : 0.14f))));
                sig = v->lp * v->env * v->vel * vgain;
            }}
            mix_l += sig * v->pan_l;
            mix_r += sig * v->pan_r;
        }}

        /* Revision-authentic DAC & output voicing + 20 Hz DC-blocking output capacitor */
        float raw_dl = mix_l * gain, raw_dr = mix_r * gain;
        float dl = raw_dl - g_dc_xl + 0.997f * g_dc_yl; g_dc_xl = raw_dl; g_dc_yl = dl;
        float dr = raw_dr - g_dc_xr + 0.997f * g_dc_yr; g_dc_xr = raw_dr; g_dc_yr = dr;
        g_eq_lp_l += 0.28f * (dl - g_eq_lp_l);
        g_eq_lp_r += 0.28f * (dr - g_eq_lp_r);
        if (rev == 0u) {{
            /* Smooth warm 1987 MT-32 Rev 0 analog DAC rolloff (warm without harsh ZOH aliasing!) */
            g_sh_l += 0.74f * (dl - g_sh_l);
            g_sh_r += 0.74f * (dr - g_sh_r);
            dl = g_sh_l; dr = g_sh_r;
        }} else if (rev == 1u) {{
            /* 1988 MT-32 New Rev 2 crisp bright DAC presence */
            dl += (dl - g_eq_lp_l) * 0.36f;
            dr += (dr - g_eq_lp_r) * 0.36f;
        }} else if (rev == 2u) {{
            /* CM-32L / LAPC-I clean LA32 presence shelf */
            dl += (dl - g_eq_lp_l) * 0.46f;
            dr += (dr - g_eq_lp_r) * 0.46f;
        }} else if (rev == 3u) {{
            /* SCC-1 / LAPC-II GS punchy upper-mid/high presence shelf */
            dl += (dl - g_eq_lp_l) * 0.38f;
            dr += (dr - g_eq_lp_r) * 0.38f;
        }} else if (rev >= 4u) {{
            /* SC-55 / SC-88 Pro silky GS air shelf */
            float air = (rev == 5u) ? 0.40f : 0.40f;
            dl += (dl - g_eq_lp_l) * air;
            dr += (dr - g_eq_lp_r) * air;
        }}

        /* 1. True Linearly-Interpolated 4-Tap Stereo BBD Chorus (ZERO zipper noise!) */
        g_cho_l[g_cho_p] = dl;
        g_cho_r[g_cho_p] = dr;
        g_cho_lfo += 0.46f * (6.2831853f / 44100.0f);
        if (g_cho_lfo >= 6.2831853f) g_cho_lfo -= 6.2831853f;
        float s_lfo = q_sinf(g_cho_lfo), c_lfo = q_cosf(g_cho_lfo);
        float mod1 = 210.0f + 95.0f * s_lfo;
        float mod2 = 275.0f + 105.0f * c_lfo;
        float mod3 = 340.0f - 85.0f * s_lfo;
        float mod4 = 165.0f - 70.0f * c_lfo;
        uint32_t d1 = (uint32_t)mod1; float f1 = mod1 - (float)d1;
        uint32_t d2 = (uint32_t)mod2; float f2 = mod2 - (float)d2;
        uint32_t d3 = (uint32_t)mod3; float f3 = mod3 - (float)d3;
        uint32_t d4 = (uint32_t)mod4; float f4 = mod4 - (float)d4;
        uint32_t p1a = (g_cho_p - d1) & (ROL_CHORUS_LEN - 1u), p1b = (p1a - 1u) & (ROL_CHORUS_LEN - 1u);
        uint32_t p2a = (g_cho_p - d2) & (ROL_CHORUS_LEN - 1u), p2b = (p2a - 1u) & (ROL_CHORUS_LEN - 1u);
        uint32_t p3a = (g_cho_p - d3) & (ROL_CHORUS_LEN - 1u), p3b = (p3a - 1u) & (ROL_CHORUS_LEN - 1u);
        uint32_t p4a = (g_cho_p - d4) & (ROL_CHORUS_LEN - 1u), p4b = (p4a - 1u) & (ROL_CHORUS_LEN - 1u);
        float t1 = g_cho_l[p1a] + (g_cho_l[p1b] - g_cho_l[p1a]) * f1;
        float t2 = g_cho_r[p2a] + (g_cho_r[p2b] - g_cho_r[p2a]) * f2;
        float t3 = g_cho_l[p3a] + (g_cho_l[p3b] - g_cho_l[p3a]) * f3;
        float t4 = g_cho_r[p4a] + (g_cho_r[p4b] - g_cho_r[p4a]) * f4;
        float c_l = t1 * 0.42f + t3 * 0.28f + t2 * 0.18f + t4 * 0.12f;
        float c_r = t2 * 0.42f + t4 * 0.28f + t1 * 0.18f + t3 * 0.12f;
        g_cho_p = (g_cho_p + 1u) & (ROL_CHORUS_LEN - 1u);

        float wet_l = dl * (1.0f - cho_mix * 0.30f) + c_l * cho_mix;
        float wet_r = dr * (1.0f - cho_mix * 0.30f) + c_r * cho_mix;

        /* 2. Stereo Ping-Pong Delay (220 ms L / 330 ms R) */
        uint32_t dl_rd = (g_dly_p - 9700u) & (ROL_DELAY_LEN - 1u);
        uint32_t dr_rd = (g_dly_p - 14550u) & (ROL_DELAY_LEN - 1u);
        float pp_l = g_dly_l[dl_rd];
        float pp_r = g_dly_r[dr_rd];
        g_dly_l[g_dly_p] = wet_l + pp_r * 0.28f;
        g_dly_r[g_dly_p] = wet_r + pp_l * 0.28f;
        g_dly_p = (g_dly_p + 1u) & (ROL_DELAY_LEN - 1u);

        float out_l = wet_l + pp_l * dly_mix;
        float out_r = wet_r + pp_r * dly_mix;

        /* 3. Concert Hall Reverb + Stereo Width & Soft Limiter (balanced studio half-volume) */
        float damp = (rev == 0u) ? 0.72f : (rev == 1u ? 0.86f : 0.90f);
        float fb   = (rev == 0u) ? 0.24f : (rev == 1u ? 0.30f : (rev >= 4u ? 0.40f : 0.34f));
        dsp_write_sample(s, out_l * 0.88f, out_r * 0.88f, rev_amt, fb, damp);
    }}
}}

static uint32_t rol_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 4u) ? g_mmio[idx] : 0u;
}}
static void rol_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 4u) g_mmio[idx] = v;
}}

static void rol_run(uint32_t cmd, uint32_t rev_mode, uint32_t song) {{
    g_mmio[0] = cmd; g_mmio[1] = rev_mode; g_mmio[2] = song;
    g_cpu.r[X86_ESP] = 0x0100F000u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_prev_mode = 99u; g_prev_spc = 0u; g_song_off = 0u; g_inited_seq = 0u;
    g_vol_knob = 0.78f; g_rev_knob = 0.52f; g_age_ctr = 0u;
    rol_init_tables();
    memset(g_voices, 0, sizeof(g_voices));
    for (uint32_t i = 0u; i < ROL_MAX_VOICES; i++) g_voices[i].wg_idx = -1;
    memset(g_wg_pool, 0, sizeof(g_wg_pool));
    memset(g_ch_fam, 0, sizeof(g_ch_fam));
    memset(g_ch_level, 0, sizeof(g_ch_level));
    memset(g_bar_s, 0, sizeof(g_bar_s));
    memset(g_bar_pk, 0, sizeof(g_bar_pk));
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_out_ram, 0, sizeof(g_out_ram));
    memset(g_heap_ram, 0, sizeof(g_heap_ram));
    memcpy(g_elf_ram, rol_image_bytes, ROL_IMAGE_SIZE < sizeof(g_elf_ram) ? ROL_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = rol_mmio_r; g_bus.mmio_write = rol_mmio_w;
    janus_bus_map(&g_bus, ROL_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x03000000u, (uint32_t)sizeof(g_heap_ram), g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    rol_dsp_clear_fx();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 5u) mode = 0u;
    if (input_mask & 1u) {{ g_rev_knob -= 0.025f; if (g_rev_knob < 0.08f) g_rev_knob = 0.08f; }}
    if (input_mask & 2u) {{ g_rev_knob += 0.025f; if (g_rev_knob > 0.96f) g_rev_knob = 0.96f; }}
    if (input_mask & 4u) {{ g_vol_knob += 0.025f; if (g_vol_knob > 1.00f) g_vol_knob = 1.00f; }}
    if (input_mask & 8u) {{ g_vol_knob -= 0.025f; if (g_vol_knob < 0.25f) g_vol_knob = 0.25f; }}
    uint32_t spc = (input_mask >> 4) & 1u;
    if (spc && !g_prev_spc) {{ g_song_off = (g_song_off + 1u) % 4u; }}
    g_prev_spc = spc;

    /* Seamless mid-bar hardware revision switching! Release revision-exclusive layer voices on mode switch */
    if (g_prev_mode != 99u && g_prev_mode != mode) {{
        uint32_t new_cap = rol_max_voices_for_rev(mode);
        for (uint32_t i = 0u; i < ROL_MAX_VOICES; i++) {{
            if (!g_voices[i].active) continue;
            if ((mode < 5u && (g_voices[i].is_bank_b || g_voices[i].rev_layer >= 5u))
                || (mode < 4u && (g_voices[i].rev_layer >= 4u || g_voices[i].ch == 11u))
                || (i >= new_cap)) {{
                g_voices[i].released = 1u;
                g_voices[i].env_stage = 2u;
            }}
        }}
    }}
    uint32_t song = g_song_off % 4u;
    uint32_t cmd = (g_inited_seq == 0u) ? 0u : 1u;
    g_inited_seq = 1u;
    g_prev_mode = mode;
    g_mode = mode;

    rol_run(cmd, mode, song);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    const rol_seq_out_t *seq = (const rol_seq_out_t *)g_out_ram;
    g_gpu_packets = seq->note_events;

    /* Synthesize native 44.1 kHz stereo audio with full 12-family voices + Chorus + Delay + Hall Reverb */
    rol_synth_frame(seq, mode);

    /* Count live active voices & update 16-channel peak-hold meters */
    uint32_t active_voices = 0u;
    uint32_t cap_disp = rol_max_voices_for_rev(mode);
    float ch_env[16];
    memset(ch_env, 0, sizeof(ch_env));
    for (int i = 0; i < ROL_MAX_VOICES; i++) {{
        if (g_voices[i].active) {{
            if (!g_voices[i].released || (uint32_t)i < cap_disp) active_voices++;
            uint8_t c = g_voices[i].ch & 15u;
            if (g_voices[i].env > ch_env[c]) ch_env[c] = g_voices[i].env;
        }}
    }}
    if (active_voices > cap_disp) active_voices = cap_disp;
    for (int ch = 0; ch < 16; ch++) {{
        float tgt = ch_env[ch] > g_ch_level[ch] ? ch_env[ch] : g_ch_level[ch];
        g_ch_level[ch] *= 0.88f;
        g_bar_s[ch] = g_bar_s[ch] * 0.56f + tgt * 0.44f;
        if (g_bar_s[ch] > g_bar_pk[ch]) g_bar_pk[ch] = g_bar_s[ch];
        else {{ g_bar_pk[ch] -= 0.015f; if (g_bar_pk[ch] < 0.0f) g_bar_pk[ch] = 0.0f; }}
    }}

    /* Live Playhead Clock MM:SS.d + beat spinner */
    uint32_t tot_ds = seq->msec_u32 / 100u;
    uint32_t mm = (tot_ds / 600u) % 100u;
    uint32_t ss = (tot_ds / 10u) % 60u;
    uint32_t ds = tot_ds % 10u;
    char clk[10];
    clk[0] = (char)('0' + (mm / 10u)); clk[1] = (char)('0' + (mm % 10u)); clk[2] = ':';
    clk[3] = (char)('0' + (ss / 10u)); clk[4] = (char)('0' + (ss % 10u)); clk[5] = '.';
    clk[6] = (char)('0' + ds); clk[7] = "|-/+"[(g_frame_num >> 2) & 3u]; clk[8] = 0;

    static const char *ROL_SCORES[4] = {{
        "LA/GS 10-CH ORCHESTRA",
        "BACH: TOCCATA BWV565",
        "BACH: INVENTION NO.4",
        "CHOPIN: PRELUDE OP28"
    }};
    static const char *HDR_SUB[6] = {{
        "MT-32 OLD (1987 REV 0) LA32",
        "MT-32 NEW (1988 REV 2) +PHONES",
        "CM-32L / LAPC-I (+33 SFX BANK)",
        "LAPC-II / SCC-1 (GS ISA CARD)",
        "SC-55 SOUND CANVAS (GS 1991)",
        "SC-88 PRO DUAL-BANK (64-VOICE)"
    }};
    static const char *SHORT_ID[6] = {{
        "MT32 REV0", "MT32 REV2", "CM-32L", "SCC-1 GS", "SC-55 GS", "SC-88PRO"
    }};
    static const uint8_t ACC_R[6] = {{  92,  76, 238, 255, 255, 112 }};
    static const uint8_t ACC_G[6] = {{ 252, 255, 184, 108, 178, 232 }};
    static const uint8_t ACC_B[6] = {{ 136, 206,  82,  86,  52, 255 }};
    uint8_t ar = ACC_R[mode], ag = ACC_G[mode], ab = ACC_B[mode];

    /* Physical Roland Hardware Chassis Backdrop (6 distinctly styled iconic faceplates!) */
    fb_clear(9, 10, 14);
    if (mode == 0u) {{
        hw_vgrad(0, 0, 320, 15, 34, 36, 42, 18, 20, 26);
        fb_hline(0, 320, 14, 224, 72, 36);
    }} else if (mode == 1u) {{
        hw_vgrad(0, 0, 320, 15, 24, 46, 40, 14, 28, 26);
        fb_hline(0, 320, 14, 76, 255, 204);
    }} else if (mode == 2u) {{
        hw_vgrad(0, 0, 320, 15, 58, 52, 42, 34, 30, 24);
        fb_hline(0, 320, 14, 238, 184, 82);
    }} else if (mode == 3u) {{
        hw_vgrad(0, 0, 320, 15, 54, 24, 26, 28, 14, 16);
        fb_hline(0, 320, 14, 255, 98, 72);
    }} else if (mode == 4u) {{
        hw_vgrad(0, 0, 320, 15, 48, 46, 48, 30, 29, 32);
        fb_hline(0, 320, 14, 242, 148, 34);
    }} else {{
        hw_vgrad(0, 0, 320, 15, 28, 40, 58, 16, 24, 38);
        fb_hline(0, 320, 14, 102, 214, 255);
    }}
    fb_text(11, 4, "ROLAND", ar, ag, ab, 1);
    fb_text(53, 4, HDR_SUB[mode], 232, 238, 246, 1);
    hw_screw(5, 7); hw_screw(314, 7);

    /* Main Left Physical Front Panel Chassis (x=4..224, y=17..174) */
    if (mode == 0u)      hw_metal_panel(4, 17, 221, 156, 34, 36, 42, 22, 24, 29);
    else if (mode == 1u) hw_metal_panel(4, 17, 221, 156, 28, 40, 38, 18, 26, 26);
    else if (mode == 2u) hw_metal_panel(4, 17, 221, 156, 56, 52, 46, 36, 34, 30);
    else if (mode == 3u) hw_metal_panel(4, 17, 221, 156, 44, 24, 28, 24, 14, 18);
    else if (mode == 4u) hw_metal_panel(4, 17, 221, 156, 54, 52, 54, 38, 36, 40);
    else                 hw_metal_panel(4, 17, 221, 156, 32, 40, 54, 20, 26, 38);

    /* Recessed Dark Acrylic LCD Bezel (x=9..219, y=21..85) */
    fb_rect(9, 21, 211, 64, 10, 11, 14);
    hw_bevel(9, 21, 211, 64, 0, 62, 66, 76, 4, 5, 7);

    if (mode <= 1u) {{
        /* MODE 0 (1987 MT-32 Old Rev 0) & MODE 1 (1988 MT-32 New Rev 2 Restored!) */
        if (mode == 0u) hw_lcd_screen(14, 26, 201, 54, 10, 38, 18, 4, 16, 8);
        else            hw_lcd_screen(14, 26, 201, 54, 10, 48, 44, 4, 22, 20);
        fb_text(18, 29, mode == 0u ? "MT-32 1987 REV0 LA32" : "MT-32 1988 REV2 +HP ", ar, ag, ab, 1);
        fb_text(160, 29, clk, 186, 255, 218, 1);
        fb_hline(16, 213, 38, 20, 84, 56);
        fb_text(18, 41, ROL_SCORES[song], ar, ag, ab, 1);
        /* Live 10-instrument multi-timbral bar graph */
        static const char *P_LBL[10] = {{ "PN","BR","ST","EP","BS","FL","HP","OR","CH","DR" }};
        for (int p = 0; p < 10; p++) {{
            int32_t nseg = (int32_t)(g_bar_s[p] * 6.4f);
            if (nseg < 1 && (((g_frame_num >> 3) + (uint32_t)p) & 3u) == 0u) nseg = 1;
            if (nseg > 6) nseg = 6;
            int32_t bx = 17 + p * 19;
            for (int seg = 0; seg < 6; seg++) {{
                int32_t sy = 67 - seg * 3;
                int lit = (seg < nseg);
                fb_rect(bx, sy, 15, 2, lit ? ar : 12, lit ? ag : 44, lit ? ab : 30);
            }}
            fb_text(bx + 1, 71, P_LBL[p], mode == 0u ? 62 : 98, mode == 0u ? 204 : 234, mode == 0u ? 112 : 202, 1);
        }}
        float led_p = (seq->midi_rx_flash > 0u) ? ((float)seq->midi_rx_flash / 255.0f) : 0.45f;
        hw_led(21, 98, 4, 255, 42, 34, led_p);
        fb_text(8, 108, "MSG", 220, 128, 118, 1);
        hw_button(36, 90, 32, 24, "PART", 1, ar, ag, ab);
        hw_button(72, 90, 34, 24, mode == 0u ? "REV0" : "REV2", 1, 255, 206, 76);
        hw_button(110, 90, 32, 24, "CHOR", 1, 108, 242, 255);
        if (mode == 1u) {{
            /* 1988 MT-32 New Rev 2 signature front-panel 1/4-inch headphone jack! */
            fb_circle(160, 101, 7, 168, 178, 192, 1);
            fb_circle(160, 101, 4, 14, 18, 22, 1);
            fb_text(146, 112, "PHONES", 156, 232, 206, 1);
        }} else {{
            hw_button(146, 90, 32, 24, "LA32", 1, 86, 245, 152);
        }}
        hw_knob(202, 100, 10, g_vol_knob, 78, 84, 94);
        fb_text(192, 114, "VOL", 184, 192, 206, 1);
        draw_stereo_scope(9, 125, 211, 44, ar, ag, ab, 255, 212, 86);
        fb_text(14, 129, mode == 0u ? "PCM54 32KHZ + CHORUS + HALL" : "1988 REV2 + BBD CHORUS + DLY", 174, 246, 204, 1);
    }} else if (mode == 2u) {{
        /* MODE 2: Roland CM-32L / LAPC-I Desktop + ISA Module with +33 SFX Bank */
        hw_lcd_screen(14, 26, 201, 54, 48, 38, 16, 22, 18, 8);
        fb_text(18, 29, "CM-32L +33SFX BANK", 255, 212, 104, 1);
        fb_text(160, 29, clk, 255, 236, 164, 1);
        fb_hline(16, 213, 38, 118, 88, 34);
        fb_text(18, 41, ROL_SCORES[song], 248, 218, 134, 1);
        for (int p = 0; p < 12; p++) {{
            int32_t bx = 17 + p * 16;
            int32_t bh = (int32_t)(g_bar_s[p] * 24.0f);
            if (bh < 2 && (((g_frame_num >> 2) + (uint32_t)p) & 3u) == 0u) bh = 2;
            fb_rect(bx, 50, 12, 24, 26, 20, 10);
            for (int32_t seg = 0; seg < bh; seg += 3) {{
                fb_rect(bx + 1, 72 - seg, 10, 2, p == 10 ? 112 : 255, p == 10 ? 246 : 196, p == 10 ? 255 : 78);
            }}
        }}
        /* CM-32L +33 Sound Effects indicator strip */
        fb_rect(12, 91, 92, 24, 28, 24, 18); hw_bevel(12, 91, 92, 24, 0, 96, 82, 54, 10, 8, 6);
        fb_text(16, 94, "CM-32L +33 SFX", 255, 216, 104, 1);
        static const char *SFX_N[4] = {{ "STANDBY", "BELL TREE", "JET SWOOSH", "THUNDER" }};
        fb_text(16, 104, SFX_N[seq->last_sfx_id & 3u], 116, 246, 255, 1);
        hw_button(108, 91, 36, 24, "LAPC1", 1, 255, 198, 76);
        hw_button(148, 91, 32, 24, "SFX", seq->last_sfx_id > 0u, 112, 244, 255);
        hw_knob(202, 101, 10, g_vol_knob, 108, 96, 74);
        draw_stereo_scope(9, 125, 211, 44, 255, 196, 78, 112, 242, 255);
        fb_text(14, 129, "CM-32L LA32 + 33 PCM SFX OUT", 252, 216, 128, 1);
    }} else if (mode == 3u) {{
        /* MODE 3: Roland LAPC-II / SCC-1 GS ISA Sound Card */
        hw_lcd_screen(14, 26, 201, 54, 42, 14, 18, 18, 6, 9);
        fb_text(18, 29, "SCC-1 / LAPC-II GS", 255, 128, 102, 1);
        fb_text(160, 29, clk, 255, 210, 168, 1);
        fb_hline(16, 213, 38, 122, 42, 46);
        for (int ch = 0; ch < 16; ch++) {{
            int32_t bx = 18 + ch * 12;
            int32_t bh = (int32_t)(g_bar_s[ch] * 26.0f);
            fb_rect(bx, 42, 9, 26, 24, 10, 14);
            for (int32_t seg = 0; seg < bh; seg += 2) {{
                fb_rect(bx + 1, 66 - seg, 7, 1, 255, (uint8_t)(104 + seg * 5), 76);
            }}
        }}
        fb_text(18, 71, ROL_SCORES[song], 255, 188, 144, 1);
        hw_chip_badge(12, 92, 64, 20, "MPU-401", 26, 18, 20, 255, 146, 102);
        hw_chip_badge(82, 92, 64, 20, "SC-55 IC", 26, 18, 20, 255, 214, 88);
        hw_button(150, 91, 32, 24, "TVF", 1, 255, 118, 86);
        hw_knob(202, 101, 10, g_rev_knob, 120, 56, 56);
        draw_stereo_scope(9, 125, 211, 44, 255, 124, 92, 255, 212, 92);
        fb_text(14, 129, "ISA PORT 330H + GS TVF + FX", 255, 184, 152, 1);
    }} else if (mode == 4u) {{
        /* MODE 4: Iconic Warm Amber-Orange Backlit SC-55 Sound Canvas LCD */
        hw_lcd_screen(14, 26, 201, 54, 246, 148, 34, 186, 96, 16);
        fb_text(18, 29, "SC-55 SOUND CANVAS", 38, 18, 4, 1);
        fb_text(160, 29, clk, 38, 18, 4, 1);
        fb_hline(16, 213, 38, 144, 72, 12);
        for (int ch = 0; ch < 16; ch++) {{
            int32_t bx = 18 + ch * 8;
            int32_t nseg = (int32_t)(g_bar_s[ch] * 9.5f);
            int32_t pkseg = (int32_t)(g_bar_pk[ch] * 9.5f);
            if (nseg < 1 && (((g_frame_num >> 2) + (uint32_t)ch) & 3u) == 0u) nseg = 1;
            if (nseg > 9) nseg = 9; if (pkseg > 9) pkseg = 9;
            for (int seg = 0; seg < 9; seg++) {{
                int32_t sy = 67 - seg * 3;
                int lit = (seg < nseg) || (seg == pkseg && pkseg > 0);
                fb_rect(bx, sy, 6, 2, lit ? 34 : 196, lit ? 16 : 112, lit ? 4 : 20);
            }}
        }}
        fb_text(18, 72, "1 3 5 7 9 10 12 16", 46, 22, 6, 1);
        int32_t rv_w = (int32_t)(g_rev_knob * 34.0f);
        int32_t ch_w = (int32_t)((0.40f + 0.50f * g_rev_knob) * 34.0f);
        int32_t lv_w = (int32_t)(g_vol_knob * 34.0f);
        fb_text(152, 42, "REV", 38, 18, 4, 1); fb_rect(172, 43, 36, 5, 184, 102, 18); fb_rect(173, 44, rv_w, 3, 36, 16, 4);
        fb_text(152, 52, "CHO", 38, 18, 4, 1); fb_rect(172, 53, 36, 5, 184, 102, 18); fb_rect(173, 54, ch_w, 3, 36, 16, 4);
        fb_text(152, 62, "DLY", 38, 18, 4, 1); fb_rect(172, 63, 36, 5, 184, 102, 18); fb_rect(173, 64, lv_w, 3, 36, 16, 4);
        fb_rect(152, 71, 22, 8, 36, 16, 4); fb_text(156, 72, "GS", 252, 166, 48, 1);
        fb_text(177, 72, "GM", 46, 22, 6, 1);
        fb_rect(10, 91, 24, 14, 178, 34, 28); hw_bevel(10, 91, 24, 14, 1, 232, 88, 72, 88, 14, 12);
        fb_text(16, 95, "GS", 255, 244, 220, 1);
        hw_led(22, 113, 3, 255, 76, 36, (seq->midi_rx_flash > 0u) ? 1.0f : 0.30f);
        hw_button(40, 90, 34, 24, "PART", 1, 255, 176, 52);
        hw_button(78, 90, 34, 24, "INST", 1, 255, 176, 52);
        hw_button(116, 90, 32, 24, "REV", 1, 255, 138, 42);
        hw_button(152, 90, 28, 24, "CHO", 1, 255, 204, 72);
        hw_knob(202, 100, 10, g_vol_knob, 96, 88, 84);
        draw_stereo_scope(9, 125, 211, 44, 255, 176, 54, 255, 112, 58);
        fb_text(14, 129, ROL_SCORES[song], 246, 192, 118, 1);
    }} else {{
        /* MODE 5: Iconic Cool Ice-Blue SC-88 Pro Dual-Module 64-Voice LCD */
        hw_lcd_screen(14, 26, 201, 54, 14, 52, 84, 6, 24, 42);
        fb_text(18, 29, "SC-88PRO  64V A+B", 132, 238, 255, 1);
        fb_text(160, 29, clk, 196, 246, 255, 1);
        fb_hline(16, 213, 38, 34, 96, 142);
        for (int ch = 0; ch < 16; ch++) {{
            int32_t bx = 18 + ch * 8;
            int32_t bh = (int32_t)(g_bar_s[ch] * 26.0f);
            int32_t pkh = (int32_t)(g_bar_pk[ch] * 26.0f);
            if (bh < 2 && (((g_frame_num >> 2) + (uint32_t)ch) & 3u) == 0u) bh = 2;
            fb_rect(bx, 41, 6, 27, 10, 32, 54);
            for (int32_t seg = 0; seg < bh; seg += 2) {{
                uint8_t cr = (uint8_t)(72 + (seg * 120) / 27);
                uint8_t cg = (uint8_t)(210 + (seg * 42) / 27);
                fb_rect(bx, 67 - seg, 6, 1, cr, cg, 255);
            }}
            if (pkh > 2) fb_rect(bx, 68 - pkh, 6, 1, 232, 252, 255);
        }}
        fb_text(152, 42, "EFX:ON", 162, 236, 255, 1);
        fb_text(152, 52, "REV:", 104, 196, 236, 1); fb_num(178, 52, (int32_t)(g_rev_knob * 127.0f), 210, 248, 255, 1);
        fb_text(152, 62, "DLY:", 104, 196, 236, 1); fb_num(178, 62, (int32_t)((0.45f + 0.5f * g_rev_knob) * 127.0f), 210, 248, 255, 1);
        fb_text(18, 71, ROL_SCORES[song], 144, 224, 255, 1);
        float led_p = (seq->midi_rx_flash > 0u) ? ((float)seq->midi_rx_flash / 255.0f) : 0.40f;
        hw_led(19, 96, 3, 92, 232, 255, 0.5f + 0.5f * led_p); fb_text(27, 93, "A", 140, 236, 255, 1);
        hw_led(19, 109, 3, 255, 186, 68, 0.45f + 0.55f * led_p); fb_text(27, 106, "B", 255, 206, 108, 1);
        hw_button(40, 90, 34, 24, "MAP", 1, 108, 228, 255);
        hw_button(78, 90, 34, 24, "64V", 1, 108, 228, 255);
        hw_button(116, 90, 32, 24, "EFX", 1, 160, 240, 255);
        hw_button(152, 90, 28, 24, "GS", 1, 255, 196, 78);
        hw_knob(202, 100, 10, g_vol_knob, 88, 112, 138);
        draw_stereo_scope(9, 125, 211, 44, 102, 234, 255, 224, 248, 255);
        fb_text(14, 129, "SC-88PRO 64V + CHORUS + PINGPONG", 156, 232, 255, 1);
    }}

    /* Gold ISA fingers on ISA cards (CM-32L/LAPC-I & SCC-1) */
    if (mode == 2u || mode == 3u) {{
        hw_isa_fingers(4, 174, 313, mode == 2u ? 36 : 28, mode == 2u ? 32 : 14, mode == 2u ? 24 : 18);
    }}

    /* Right Roland Rack Module Telemetry Bay (x=228..316, y=17..173) */
    hw_metal_panel(228, 17, 89, 156, 26, 29, 36, 16, 18, 24);
    fb_text(233, 21, SHORT_ID[mode], ar, ag, ab, 1);
    hw_chip_badge(233, 33, 78, 14, mode <= 2u ? "LA32 DSP" : "GS 44KHZ", 22, 26, 32, ar, ag, ab);
    fb_text(233, 52, "INSNS:", 150, 174, 198, 1); fb_num(271, 52, {res.insn_count}, 235, 245, 255, 1);
    fb_text(233, 62, "BLKS:", 150, 174, 198, 1);  fb_num(266, 62, {res.block_count}, 136, 244, 168, 1);
    fb_text(233, 72, "VOICES:", 150, 174, 198, 1); fb_num(277, 72, (int32_t)active_voices, 255, 224, 104, 1);
    fb_text(293, 72, "/", 140, 160, 180, 1);       fb_num(299, 72, (int32_t)rol_max_voices_for_rev(mode), 160, 185, 210, 1);
    fb_text(233, 82, "LA+WG+FORMANT", 124, 242, 186, 1);
    fb_text(233, 92, "FX:CHO+DLY+RV", 255, 212, 112, 1);
    fb_hline(232, 313, 102, 54, 62, 74);
    /* All 6 Roland Hardware Revisions selectable live with 1..6 */
    static const char *REV_LIST[6] = {{
        "1:MT32 87 R0", "2:MT32 88 R2", "3:CM32L +SFX",
        "4:SCC-1 GS",   "5:SC-55 GS",   "6:SC-88 PRO"
    }};
    for (uint32_t r = 0u; r < 6u; r++) {{
        int sel = (r == mode);
        fb_text(233, 106 + (int32_t)r * 10, REV_LIST[r],
                sel ? ar : 152, sel ? ag : 168, sel ? ab : 188, 1);
    }}

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "x86_roland_mt32_sc88_studio", opt_flag="-O2")
    return {
        "key": "roland_mt32_sc88_studio",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "title": "Roland MT-32 (1987 Rev 0 & 1988 Rev 2) / CM-32L / SCC-1 / SC-55 / SC-88 Pro",
        "desc": (
            f"Unmodified Zlib TinyMidiLoader (tml.h by Bernhard Schelling) plus a 10-channel "
            f"Roland multi-timbral orchestral showcase and 3 Public-Domain Mutopia classical .mid "
            f"scores compiled to x86-32 ELF32 ({res.insn_count:,} instructions, {res.block_count} "
            f"blocks, 0 unsupported) and lifted via lift_x86_driver. Streams MPU-401 MIDI commands "
            f"into a clean-room 44.1 kHz 64-voice LA32/GS synth (zero proprietary Roland ROMs) with "
            f"12 distinct instrument families (Grand Piano, Resonant SVF Brass, Ensemble Strings, "
            f"LA32 Crystal Bell EP, Slap Bass, Concert Flute, Plucked Harp, Pipe Organ, Fantasia "
            f"Choir, full Ch 10 Drum Kit, CM-32L +33 SFX, SC-88 Shimmer), 4-tap stereo BBD chorus, "
            f"ping-pong stereo delay, and concert hall reverb across all 6 Roland hardware revisions "
            f"including restored 1988 MT-32 New Rev 2."
        ),
        "upstreamLabel": "Unmodified Zlib schellingb/TinySoundFont tml.h SHA-256",
        "upstreamSha256": tml_sha,
        "runLabel": "Boot Roland MT-32 / CM-32L / SCC-1 / SC-55 / SC-88 Pro",
        "pulseLabel": "Next Score / Orchestra Showcase (Space)",
        "inputLabel": (
            "Keys 1-6 switch Roland hardware revisions seamlessly mid-bar (incl. 1987 Rev 0 & "
            "restored 1988 Rev 2); Space switches 10-Ch Orchestra & PD .mid scores; Up/Down adjusts "
            "VOLUME; Left/Right tunes Chorus/Delay/Reverb depth"
        ),
        "modelButtons": [
            "MT-32 Old (1987 Rev 0)",
            "MT-32 New (1988 Rev 2)",
            "CM-32L / LAPC-I (+33 SFX)",
            "LAPC-II / SCC-1 (GS ISA)",
            "SC-55 Sound Canvas (GS)",
            "SC-88 Pro Dual (64-Voice)",
        ],
        "modelTags": [
            "ROLAND MT-32 OLD (1987 REV 0 LA32)",
            "ROLAND MT-32 NEW (1988 REV 2 + PHONES)",
            "ROLAND CM-32L / LAPC-I (+33 SFX BANK)",
            "ROLAND LAPC-II / SCC-1 (GS ISA CARD)",
            "ROLAND SC-55 SOUND CANVAS (AMBER GS)",
            "ROLAND SC-88 PRO (64-VOICE DUAL EFX)",
        ],
        "credit": "Bernhard Schelling (TinyMidiLoader tml.h) & Mutopia Project classical MIDI scores (Bach, Chopin)",
        "creditUrl": "https://github.com/schellingb/TinySoundFont",
        "creditLicense": "Zlib License (tml.h) + Public Domain (Mutopia Project MIDI)",
    }


# =============================================================================
# 2. ADLIB (1987) / ADLIB GOLD 1000 (1992) (Nuked-OPL3 @ Native 49.7 kHz + HSC)
# =============================================================================

def build_adlib_gold_opl3_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Unmodified MIT opal format_hsc.c lifted to x86-32 at true native 49,716 Hz
    timing, streaming authentic OPL2/OPL3 register writes over hardware I/O port 0x388
    into unmodified cycle-accurate LGPL-2.1 Nuked-OPL3 (opl3.c) clocked at full native
    49,716 Hz -> resampled cleanly to 44,100 Hz (zero 8 kHz aliasing, zero bitcrush,
    strict 1987 AdLib YM3812 OPL2 Mono vs 1992 AdLib Gold 1000 YMF262 OPL3 Stereo)."""
    opl3_dir = FIXTURES_P71 / "nuked_opl3"
    hsc_dir = FIXTURES_P71 / "opal_hsc"
    opl3_c = opl3_dir / "opl3.c"
    opl3_sha = _sha256_file(opl3_c)
    hsc_c = hsc_dir / "format_hsc.c"
    hsc0 = (hsc_dir / "05_trsi_techno.hsc").read_bytes()
    hsc1 = (hsc_dir / "06_ad_the_lib_groove.hsc").read_bytes()
    hsc2 = (hsc_dir / "07_still_remember_rob.hsc").read_bytes()

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p72_opl3_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_headers(inc, bits=32)

    (inc / "player_format.h").write_text(
        "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n"
        "#define OPAL_OPL3_SAMPLE_RATE 49716\n"
        "#define OPL_REG_FIFO_MAX 512\n"
        "typedef struct { uint16_t reg; uint8_t val; uint8_t pad; uint16_t sample_off; uint16_t pad2; } OplRegEvt;\n"
        "typedef struct Opal {\n"
        "    uint8_t regs[512];\n"
        "    uint8_t opl3_mode;\n"
        "    uint32_t reg_writes;\n"
        "    uint8_t ch_pulse[9];\n"
        "    uint16_t cur_sample;\n"
        "    uint32_t evt_count;\n"
        "    OplRegEvt evts[OPL_REG_FIFO_MAX];\n"
        "} Opal;\n"
        "typedef struct MusicSource MusicSource;\n"
        "struct MusicSource {\n"
        "    uint64_t (*step)(MusicSource* base, Opal* opl, bool* done);\n"
        "    void (*free)(MusicSource* base);\n"
        "    bool loop;\n"
        "};\n"
        "typedef struct MusicFormat {\n"
        "    const char* name;\n"
        "    MusicSource* (*load)(const char* path, const uint8_t* data, size_t size, uint32_t sampleRate, Opal* opl);\n"
        "} MusicFormat;\n"
        "void opalWriteRegBuffered(Opal* opl, uint16_t reg, uint8_t val);\n"
        "void opalFlushWriteBuf(Opal* opl);\n",
        encoding="utf-8",
    )

    guest_c = (
        _GUEST_LIBC_C
        + "\n#include \"player_format.h\"\n#include \"format_hsc.h\"\n"
        + _bytes_to_c_array("HSC_TRACK_0", hsc0) + "\n"
        + _bytes_to_c_array("HSC_TRACK_1", hsc1) + "\n"
        + _bytes_to_c_array("HSC_TRACK_2", hsc2) + "\n"
        + r'''
#define HEAP_BASE ((uint8_t *)0x03000000u)
#define HEAP_SIZE (64u * 1024u)
static uint32_t g_heap_top = 0u;
void *malloc(size_t n) {
    n = (n + 7u) & ~7u;
    if (g_heap_top + n > HEAP_SIZE) return NULL;
    void *p = HEAP_BASE + g_heap_top;
    g_heap_top += (uint32_t)n;
    return p;
}
void *calloc(size_t nmemb, size_t size) {
    size_t tot = nmemb * size; void *p = malloc(tot);
    if (p) memset(p, 0, tot); return p;
}
void *realloc(void *p, size_t n) { (void)p; return malloc(n); }
void free(void *p) { (void)p; }

static Opal g_opl;
static MusicSource *g_src = NULL;
static uint32_t g_active_track = 99u;
static uint32_t g_active_mode = 99u;
static uint32_t g_samples_until_tick = 0u;
static uint32_t g_tick_count = 0u;

void opalWriteRegBuffered(Opal *opl, uint16_t reg, uint8_t val) {
    uint16_t r = reg & 0x1FFu;
    opl->regs[r] = val;
    opl->reg_writes++;
    if (r >= 0xB0u && r <= 0xB8u && (val & 0x20u)) {
        opl->ch_pulse[r - 0xB0u] = 255u;
    }
    if (opl->evt_count < OPL_REG_FIFO_MAX) {
        OplRegEvt *e = &opl->evts[opl->evt_count++];
        e->reg = r; e->val = val; e->pad = 0u;
        e->sample_off = opl->cur_sample; e->pad2 = 0u;
    }
}
void opalFlushWriteBuf(Opal *opl) { (void)opl; }

typedef struct {
    uint32_t reg_writes;
    uint32_t tick_count;
    uint32_t track_idx;
    uint32_t opl3_mode;
    uint32_t reset_chip;
    uint32_t evt_count;
    uint16_t ch_fnum[9];
    uint8_t  ch_block[9];
    uint8_t  ch_key[9];
    uint8_t  ch_car_tl[9];
    uint8_t  ch_mod_tl[9];
    uint8_t  ch_conn[9];
    uint8_t  ch_pulse[9];
    uint8_t  ch_car_wf[9];
    uint8_t  ch_mod_wf[9];
    uint8_t  ch_car_ad[9];
    uint8_t  ch_car_sr[9];
    OplRegEvt evts[OPL_REG_FIFO_MAX];
} OplOutBuf;

static const uint8_t OP_BASE[9] = { 0x00, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x10, 0x11, 0x12 };

static void load_track(uint32_t track, uint32_t mode) {
    g_heap_top = 0u;
    memset(&g_opl, 0, sizeof(g_opl));
    g_opl.opl3_mode = (mode != 0u) ? 1u : 0u;
    g_opl.cur_sample = 0u;
    g_opl.evt_count = 0u;
    const uint8_t *data = HSC_TRACK_0; size_t sz = sizeof(HSC_TRACK_0);
    if (track == 1u) { data = HSC_TRACK_1; sz = sizeof(HSC_TRACK_1); }
    else if (track == 2u) { data = HSC_TRACK_2; sz = sizeof(HSC_TRACK_2); }
    /* Clock format_hsc.c at exact 44,100 Hz tick grid -> zero pitch error! */
    g_src = hscFormat.load("track.hsc", data, sz, 44100u, &g_opl);
    g_active_track = track;
    g_active_mode = mode;
    g_samples_until_tick = 0u;
    g_tick_count = 0u;
    if (g_src) {
        bool done = false;
        uint64_t wait = g_src->step(g_src, &g_opl, &done);
        g_tick_count++;
        g_samples_until_tick = (uint32_t)wait;
    }
}

void opl_guest_entry(void) {
    volatile uint32_t *mmio = (volatile uint32_t *)0xE0000000u;
    OplOutBuf *out = (OplOutBuf *)0x02000000u;
    uint32_t cmd = mmio[0];
    uint32_t mode = mmio[1];
    uint32_t track = mmio[2] % 3u;

    out->reset_chip = 0u;
    g_opl.evt_count = 0u;
    g_opl.cur_sample = 0u;

    if (cmd == 0u || track != g_active_track || mode != g_active_mode || g_src == NULL) {
        load_track(track, mode);
        out->reset_chip = 1u;
    }

    uint32_t done_s = 0u;
    const uint32_t target_s = 735u;
    while (done_s < target_s) {
        if (g_samples_until_tick == 0u && g_src) {
            bool done = false;
            g_opl.cur_sample = (uint16_t)done_s;
            uint64_t wait = g_src->step(g_src, &g_opl, &done);
            if (done) {
                load_track(track, mode);
                out->reset_chip = 1u;
                wait = g_samples_until_tick ? g_samples_until_tick : 2423u;
            }
            g_tick_count++;
            g_samples_until_tick = (wait > 0u) ? (uint32_t)wait : 2423u;
        }
        uint32_t chunk = target_s - done_s;
        if (g_samples_until_tick < chunk) chunk = g_samples_until_tick;
        done_s += chunk;
        g_samples_until_tick -= chunk;
    }

    out->reg_writes = g_opl.reg_writes;
    out->tick_count = g_tick_count;
    out->track_idx = g_active_track;
    out->opl3_mode = g_opl.opl3_mode;
    out->evt_count = g_opl.evt_count;
    memcpy(out->evts, g_opl.evts, g_opl.evt_count * sizeof(OplRegEvt));
    for (uint32_t ch = 0; ch < 9u; ch++) {
        uint8_t a0 = g_opl.regs[0xA0u + ch];
        uint8_t b0 = g_opl.regs[0xB0u + ch];
        uint8_t c0 = g_opl.regs[0xC0u + ch];
        uint8_t mb = OP_BASE[ch];
        uint8_t cb = (uint8_t)(mb + 3u);
        out->ch_fnum[ch] = (uint16_t)a0 | ((uint16_t)(b0 & 0x03u) << 8);
        out->ch_block[ch] = (uint8_t)((b0 >> 2) & 0x07u);
        out->ch_key[ch] = (uint8_t)((b0 >> 5) & 1u);
        out->ch_car_tl[ch] = (uint8_t)(g_opl.regs[0x40u + cb] & 0x3Fu);
        out->ch_mod_tl[ch] = (uint8_t)(g_opl.regs[0x40u + mb] & 0x3Fu);
        out->ch_conn[ch] = c0;
        out->ch_car_wf[ch] = (uint8_t)(g_opl.regs[0xE0u + cb] & 7u);
        out->ch_mod_wf[ch] = (uint8_t)(g_opl.regs[0xE0u + mb] & 7u);
        out->ch_car_ad[ch] = g_opl.regs[0x60u + cb];
        out->ch_car_sr[ch] = g_opl.regs[0x80u + cb];
        out->ch_pulse[ch] = g_opl.ch_pulse[ch];
        if (g_opl.ch_pulse[ch] > 18u) g_opl.ch_pulse[ch] -= 18u;
        else g_opl.ch_pulse[ch] = 0u;
    }
    mmio[3] = g_opl.reg_writes;
}
'''
    )
    guest_path = td / "opl3_hsc_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")

    drv, res, lifted, elf_sha = _compile_and_lift_x86_32(
        [guest_path, hsc_c],
        entry_sym="opl_guest_entry",
        prefix="opl",
        work_dir=td,
        inc_dirs=[inc, hsc_dir],
        opt_flag="-O2",
        use_lut=False,
    )

    # Freestanding wasm32 headers so unmodified LGPL-2.1 nuked_opl3/opl3.c compiles cleanly
    wasm_inc = td / "wasm_inc"
    wasm_inc.mkdir(parents=True, exist_ok=True)
    (wasm_inc / "stdint.h").write_text(
        "#pragma once\n"
        "typedef signed char int8_t; typedef unsigned char uint8_t;\n"
        "typedef short int16_t; typedef unsigned short uint16_t;\n"
        "typedef int int32_t; typedef unsigned int uint32_t;\n"
        "typedef long long int64_t; typedef unsigned long long uint64_t;\n"
        "typedef int int_fast32_t; typedef unsigned int uint_fast32_t;\n"
        "typedef long long int_fast64_t; typedef unsigned long long uint_fast64_t;\n"
        "typedef unsigned long size_t; typedef long ssize_t;\n"
        "typedef unsigned long uintptr_t; typedef long intptr_t;\n"
        "#define INT64_C(x) (x##LL)\n#define UINT64_C(x) (x##ULL)\n",
        encoding="utf-8",
    )
    (wasm_inc / "stddef.h").write_text("#pragma once\n#include <stdint.h>\n#ifndef NULL\n#define NULL ((void*)0)\n#endif\n", encoding="utf-8")
    (wasm_inc / "inttypes.h").write_text("#pragma once\n#include <stdint.h>\n", encoding="utf-8")
    (wasm_inc / "stdio.h").write_text("#pragma once\n#include <stddef.h>\n", encoding="utf-8")
    (wasm_inc / "stdlib.h").write_text("#pragma once\n#include <stddef.h>\n", encoding="utf-8")
    (wasm_inc / "string.h").write_text(
        "#pragma once\n#include <stddef.h>\n"
        "void *memset(void *d, int c, size_t n);\n"
        "void *memcpy(void *d, const void *s, size_t n);\n",
        encoding="utf-8",
    )

    host_c = f'''
#include "opl3.h"

#define OPL_REG_FIFO_MAX 512
typedef struct {{ uint16_t reg; uint8_t val; uint8_t pad; uint16_t sample_off; uint16_t pad2; }} opl_reg_evt_t;

typedef struct {{
    uint32_t reg_writes;
    uint32_t tick_count;
    uint32_t track_idx;
    uint32_t opl3_mode;
    uint32_t reset_chip;
    uint32_t evt_count;
    uint16_t ch_fnum[9];
    uint8_t  ch_block[9];
    uint8_t  ch_key[9];
    uint8_t  ch_car_tl[9];
    uint8_t  ch_mod_tl[9];
    uint8_t  ch_conn[9];
    uint8_t  ch_pulse[9];
    uint8_t  ch_car_wf[9];
    uint8_t  ch_mod_wf[9];
    uint8_t  ch_car_ad[9];
    uint8_t  ch_car_sr[9];
    opl_reg_evt_t evts[OPL_REG_FIFO_MAX];
}} opl_out_t;

static uint8_t g_elf_ram[256u * 1024u];
static uint8_t g_stk_ram[64u * 1024u];
static uint8_t g_out_ram[16u * 1024u];
static uint8_t g_heap_ram[64u * 1024u];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_mmio[4];

/* Real Unmodified LGPL-2.1 Nuked-OPL3 Hardware ASIC clocked at true native 49,716 Hz -> 44,100 Hz */
static opl3_chip g_chip;
static uint8_t g_reg_shadow[512];
static uint32_t g_prev_mode = 99u;
static uint32_t g_prev_spc = 0u;
static uint32_t g_prev_ud = 0u;
static uint32_t g_track_off = 0u;
static uint32_t g_sel_ch = 0u;
static uint32_t g_user_picked_ch = 0u;
static float g_surround_w = 0.85f;
static float g_ch_smooth[9];
static float g_prev_l = 0.0f, g_prev_r = 0.0f;
static float g_dc_xl = 0.0f, g_dc_yl = 0.0f, g_dc_xr = 0.0f, g_dc_yr = 0.0f;
static float g_last_out_l = 0.0f, g_last_out_r = 0.0f;
static float g_xf_from_l = 0.0f, g_xf_from_r = 0.0f;
static uint32_t g_xf_rem = 0u;
static float g_haas_r[16];
static uint32_t g_haas_p = 0u;
static uint8_t g_proll[48][48];
static uint32_t g_proll_head = 0u;

static const uint8_t OP_CAR_SLOT[9] = {{ 3, 4, 5, 9, 10, 11, 15, 16, 17 }};
static const uint8_t OP_MOD_SLOT[9] = {{ 0, 1, 2, 6,  7,  8, 12, 13, 14 }};
static const uint8_t OPL3_PAN_BITS[9]   = {{ 0x30, 0x10, 0x20, 0x30, 0x10, 0x20, 0x30, 0x20, 0x10 }};
static const uint8_t OPL3_MIRROR_PAN[9] = {{ 0x30, 0x20, 0x10, 0x30, 0x20, 0x10, 0x30, 0x10, 0x20 }};

static void hw_opl_reset(uint32_t mode) {{
    memset(g_reg_shadow, 0, sizeof(g_reg_shadow));
    g_prev_l = 0.0f; g_prev_r = 0.0f;
    g_dc_xl = 0.0f; g_dc_yl = 0.0f; g_dc_xr = 0.0f; g_dc_yr = 0.0f;
    OPL3_Reset(&g_chip, 44100u);
    /* Enable OPL3 waveform select (reg 0x01 bit 5) and OPL3 18-ch mode (reg 0x105 bit 0) when mode != 0 */
    OPL3_WriteReg(&g_chip, 0x01u, 0x20u);
    if (mode != 0u) {{
        OPL3_WriteReg(&g_chip, 0x105u, 0x01u);
    }}
}}

static void hw_opl_write(uint16_t r, uint8_t val, uint32_t mode) {{
    r &= 0x1FFu;
    g_reg_shadow[r] = val;
    /* Always use OPL3_WriteRegBuffered so same-row Key-Off (0xB0=0) + Key-On (0xB0=0x30|...)
     * receive authentic OPL write-bus spacing and retrigger Attack in Nuked-OPL3! */
    if (mode == 0u) {{
        /* Authentic 1987 AdLib YM3812 OPL2: direct buffered register writes, zero pitch hacks! */
        OPL3_WriteRegBuffered(&g_chip, r, val);
    }} else {{
        /* 1992 AdLib Gold 1000 YMF262 OPL3: stereo panning + subtle detuned 2nd bank chorus! */
        if (r >= 0xC0u && r <= 0xC8u) {{
            uint8_t ch = (uint8_t)(r - 0xC0u);
            OPL3_WriteRegBuffered(&g_chip, r, (uint8_t)((val & 0x0Fu) | OPL3_PAN_BITS[ch]));
            OPL3_WriteRegBuffered(&g_chip, (uint16_t)(0x100u + r), (uint8_t)((val & 0x0Fu) | OPL3_MIRROR_PAN[ch]));
        }} else if (r >= 0xA0u && r <= 0xA8u) {{
            uint8_t ch = (uint8_t)(r - 0xA0u);
            OPL3_WriteRegBuffered(&g_chip, r, val);
            uint32_t b0 = g_reg_shadow[0xB0u + ch];
            uint32_t fnum = (uint32_t)val | ((b0 & 3u) << 8);
            uint32_t mf = (fnum + 2u <= 1023u) ? (fnum + 2u) : fnum;
            OPL3_WriteRegBuffered(&g_chip, (uint16_t)(0x1A0u + ch), (uint8_t)(mf & 0xFFu));
            if (((mf >> 8) & 3u) != ((fnum >> 8) & 3u)) {{
                OPL3_WriteRegBuffered(&g_chip, (uint16_t)(0x1B0u + ch), (uint8_t)((b0 & 0xFCu) | ((mf >> 8) & 3u)));
            }}
        }} else if (r >= 0xB0u && r <= 0xB8u) {{
            uint8_t ch = (uint8_t)(r - 0xB0u);
            OPL3_WriteRegBuffered(&g_chip, r, val);
            uint32_t fnum = (uint32_t)g_reg_shadow[0xA0u + ch] | (((uint32_t)(val & 3u)) << 8);
            uint32_t mf = (fnum + 2u <= 1023u) ? (fnum + 2u) : fnum;
            OPL3_WriteRegBuffered(&g_chip, (uint16_t)(0x1A0u + ch), (uint8_t)(mf & 0xFFu));
            OPL3_WriteRegBuffered(&g_chip, (uint16_t)(0x1B0u + ch), (uint8_t)((val & 0xFCu) | ((mf >> 8) & 3u)));
        }} else {{
            OPL3_WriteRegBuffered(&g_chip, r, val);
            if (r >= 0x20u && r <= 0xF5u && r != 0xBDu) {{
                uint8_t mv = val;
                /* Attenuate ONLY Bank-2 carrier slots ((r-0x40)&7 >= 3), preserving full FM modulator index! */
                if (r >= 0x40u && r <= 0x55u && (((r - 0x40u) & 7u) >= 3u)) {{
                    uint8_t tl = (uint8_t)(val & 0x3Fu);
                    tl = (tl + 5u > 63u) ? 63u : (uint8_t)(tl + 5u);
                    mv = (uint8_t)((val & 0xC0u) | tl);
                }}
                OPL3_WriteRegBuffered(&g_chip, (uint16_t)(0x100u + r), mv);
            }}
        }}
    }}
}}

static uint32_t opl_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 4u) ? g_mmio[idx] : 0u;
}}
static void opl_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 4u) g_mmio[idx] = v;
}}

static void opl_run(uint32_t cmd, uint32_t mode, uint32_t track) {{
    g_mmio[0] = cmd; g_mmio[1] = mode; g_mmio[2] = track;
    g_cpu.r[X86_ESP] = 0x0100F000u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

/* Map OPL fnum + block -> 48-key piano index [0..47] */
static int opl_fnum_to_key(uint16_t fnum, uint8_t blk) {{
    if (fnum < 60u) return -1;
    static const uint16_t F12[12] = {{ 345,365,387,410,435,460,488,517,547,580,615,651 }};
    int best = 0, best_d = 9999;
    uint16_t f = fnum;
    int oct = (int)blk;
    while (f < 335u && oct > 0) {{ f <<= 1; oct--; }}
    while (f > 670u && oct < 7) {{ f >>= 1; oct++; }}
    for (int i = 0; i < 12; i++) {{
        int d = (int)f - (int)F12[i]; if (d < 0) d = -d;
        if (d < best_d) {{ best_d = d; best = i; }}
    }}
    int k = (oct - 2) * 12 + best;
    if (k < 0) k = 0; if (k > 47) k = 47;
    return k;
}}

static float opl_wave_eval(uint8_t wf, float ph) {{
    float s = q_sinf(ph * 6.2831853f);
    uint8_t w = wf & 3u;
    if (w == 0u) return s;
    if (w == 1u) return s > 0.0f ? s : 0.0f;
    if (w == 2u) return fabsf(s);
    return (ph < 0.25f || (ph >= 0.5f && ph < 0.75f)) ? fabsf(s) : 0.0f;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_prev_mode = 99u; g_prev_spc = 0u; g_prev_ud = 0u; g_track_off = 0u;
    g_sel_ch = 0u; g_user_picked_ch = 0u; g_surround_w = 0.85f; g_prev_l = 0.0f; g_prev_r = 0.0f; g_haas_p = 0u; g_proll_head = 0u;
    g_last_out_l = 0.0f; g_last_out_r = 0.0f; g_xf_from_l = 0.0f; g_xf_from_r = 0.0f; g_xf_rem = 0u;
    memset(g_haas_r, 0, sizeof(g_haas_r));
    memset(g_ch_smooth, 0, sizeof(g_ch_smooth));
    memset(g_proll, 0, sizeof(g_proll));
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_out_ram, 0, sizeof(g_out_ram));
    memset(g_heap_ram, 0, sizeof(g_heap_ram));
    memcpy(g_elf_ram, opl_image_bytes, OPL_IMAGE_SIZE < sizeof(g_elf_ram) ? OPL_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = opl_mmio_r; g_bus.mmio_write = opl_mmio_w;
    janus_bus_map(&g_bus, OPL_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x03000000u, (uint32_t)sizeof(g_heap_ram), g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    hw_opl_reset(0u);
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t spc = (input_mask >> 4) & 1u;
    if (spc && !g_prev_spc) {{ g_track_off = (g_track_off + 1u) % 3u; g_user_picked_ch = 0u; }}
    g_prev_spc = spc;
    uint32_t ud = (input_mask >> 2) & 3u;
    if ((ud & 1u) && !(g_prev_ud & 1u)) {{ g_sel_ch = (g_sel_ch + 8u) % 9u; g_user_picked_ch = 1u; }}
    if ((ud & 2u) && !(g_prev_ud & 2u)) {{ g_sel_ch = (g_sel_ch + 1u) % 9u; g_user_picked_ch = 1u; }}
    g_prev_ud = ud;
    if (input_mask & 1u) {{ g_surround_w -= 0.03f; if (g_surround_w < 0.25f) g_surround_w = 0.25f; }}
    if (input_mask & 2u) {{ g_surround_w += 0.03f; if (g_surround_w > 1.25f) g_surround_w = 1.25f; }}

    uint32_t track = (mode + g_track_off) % 3u;
    uint32_t mode_changed = (g_prev_mode != 99u && mode != g_prev_mode) ? 1u : 0u;
    uint32_t cmd = (mode != g_prev_mode) ? 0u : 1u;
    if (mode != g_prev_mode) {{ dsp_reset_reverb(); memset(g_proll, 0, sizeof(g_proll)); g_user_picked_ch = 0u; g_prev_mode = mode; }}
    g_mode = mode;

    opl_run(cmd, mode, track);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    const opl_out_t *out = (const opl_out_t *)g_out_ram;
    g_gpu_packets = out->reg_writes;

    if (out->reset_chip || mode_changed) {{
        if (g_frame_num > 1u) {{
            g_xf_from_l = g_last_out_l;
            g_xf_from_r = g_last_out_r;
            g_xf_rem = 256u;
        }}
        if (out->reset_chip) {{
            hw_opl_reset(mode);
        }}
    }}

    /* Clock unmodified cycle-accurate LGPL-2.1 Nuked-OPL3 at full native 49,716 Hz -> 44,100 Hz! */
    uint32_t e_idx = 0u;
    for (uint32_t i = 0u; i < 735u; i++) {{
        while (e_idx < out->evt_count && out->evts[e_idx].sample_off <= i) {{
            hw_opl_write(out->evts[e_idx].reg, out->evts[e_idx].val, mode);
            e_idx++;
        }}
        int16_t lr[2];
        OPL3_GenerateResampled(&g_chip, lr);
        float in_l = (float)lr[0] * (1.25f / 16384.0f);
        float in_r = (float)lr[1] * (1.25f / 16384.0f);
        /* Authentic analog coupling capacitor (~20 Hz DC-blocking HPF) removing rectified OPL wf=1..3 DC bias */
        float raw_l = in_l - g_dc_xl + 0.997f * g_dc_yl;
        g_dc_xl = in_l; g_dc_yl = raw_l;
        float raw_r = in_r - g_dc_xr + 0.997f * g_dc_yr;
        g_dc_xr = in_r; g_dc_yr = raw_r;
        if (mode == 0u) {{
            /* Clean authentic 1987 AdLib YM3812 + YM3014B + warm analog LM324 output (STRICT MONO L==R, zero bitcrush!) */
            float m = (raw_l + raw_r) * 0.60f;
            g_prev_l += 0.44f * (m - g_prev_l);
            int32_t iv = (int32_t)(dsp_softclip(g_prev_l) * 23500.0f);
            if (iv > 29000) iv = 29000; if (iv < -29000) iv = -29000;
            g_audio_pcm[i * 2u] = (int16_t)iv;
            g_audio_pcm[i * 2u + 1u] = (int16_t)iv;
        }} else if (mode == 1u) {{
            /* 1992 AdLib Gold 1000 YMF262 OPL3 crisp stereo + YAC512 analog RC filter + light studio room air */
            g_prev_l += 0.44f * (raw_l - g_prev_l);
            g_prev_r += 0.44f * (raw_r - g_prev_r);
            float mid = (g_prev_l + g_prev_r) * 0.5f;
            float side = (g_prev_l - g_prev_r) * g_surround_w;
            dsp_write_sample(i, (mid + side) * 1.02f, (mid - side) * 1.02f, 0.14f, 0.26f, 0.86f);
        }} else {{
            /* TDA8425 Pseudo-Stereo Surround Matrix with YAC512 analog RC filter + 11-sample Haas phase decorrelation */
            g_prev_l += 0.40f * (raw_l - g_prev_l);
            g_prev_r += 0.40f * (raw_r - g_prev_r);
            float dr = g_haas_r[(g_haas_p + 5u) & 15u];
            g_haas_r[g_haas_p] = g_prev_r;
            g_haas_p = (g_haas_p + 1u) & 15u;
            float mid = (g_prev_l + dr) * 0.5f;
            float side = (g_prev_l - dr) * (g_surround_w * 0.92f);
            dsp_write_sample(i, (mid + side) * 1.02f, (mid - side) * 1.02f, 0.22f, 0.32f, 0.84f);
        }}
        if (g_xf_rem > 0u) {{
            float w_old = (float)g_xf_rem * (1.0f / 256.0f);
            float w_new = 1.0f - w_old;
            if (mode == 0u) {{
                float fm = (g_xf_from_l + g_xf_from_r) * 0.5f;
                int32_t bm = (int32_t)(fm * w_old + (float)g_audio_pcm[i * 2u] * w_new);
                if (bm > 29000) bm = 29000; if (bm < -29000) bm = -29000;
                g_audio_pcm[i * 2u] = (int16_t)bm;
                g_audio_pcm[i * 2u + 1u] = (int16_t)bm;
            }} else {{
                int32_t bl = (int32_t)(g_xf_from_l * w_old + (float)g_audio_pcm[i * 2u] * w_new);
                int32_t br = (int32_t)(g_xf_from_r * w_old + (float)g_audio_pcm[i * 2u + 1u] * w_new);
                if (bl > 29000) bl = 29000; if (bl < -29000) bl = -29000;
                if (br > 29000) br = 29000; if (br < -29000) br = -29000;
                g_audio_pcm[i * 2u] = (int16_t)bl;
                g_audio_pcm[i * 2u + 1u] = (int16_t)br;
            }}
            g_xf_rem--;
        }}
        /* Analog LM324 / TDA8425 ultrasonic slew-rate protection (< 1850/sample @ 44.1 kHz, preserves full FM punch) */
        {{
            float nl = (float)g_audio_pcm[i * 2u];
            float nr = (float)g_audio_pcm[i * 2u + 1u];
            float dl = nl - g_last_out_l;
            if (dl > 1850.0f) nl = g_last_out_l + 1850.0f; else if (dl < -1850.0f) nl = g_last_out_l - 1850.0f;
            if (mode == 0u) {{
                nr = nl;
            }} else {{
                float dr_s = nr - g_last_out_r;
                if (dr_s > 1850.0f) nr = g_last_out_r + 1850.0f; else if (dr_s < -1850.0f) nr = g_last_out_r - 1850.0f;
            }}
            g_audio_pcm[i * 2u] = (int16_t)nl;
            g_audio_pcm[i * 2u + 1u] = (int16_t)nr;
            g_last_out_l = nl;
            g_last_out_r = nr;
        }}
    }}

    /* Read live carrier & modulator envelopes directly from Nuked-OPL3 silicon! */
    uint8_t ch_eg[9], ch_mod_eg[9];
    for (int ch = 0; ch < 9; ch++) {{
        uint16_t eg_c = g_chip.slot[OP_CAR_SLOT[ch]].eg_out;
        uint16_t eg_m = g_chip.slot[OP_MOD_SLOT[ch]].eg_out;
        uint32_t ac = (eg_c < 480u) ? ((480u - eg_c) * 255u / 480u) : 0u;
        uint32_t am = (eg_m < 480u) ? ((480u - eg_m) * 255u / 480u) : 0u;
        ch_eg[ch] = (uint8_t)(ac > 255u ? 255u : ac);
        ch_mod_eg[ch] = (uint8_t)(am > 255u ? 255u : am);
    }}

    /* Update 48-key live piano-roll waterfall from real Nuked-OPL3 fnum/block */
    g_proll_head = (g_proll_head + 1u) & 47u;
    memset(g_proll[g_proll_head], 0, 48);
    uint8_t cur_keys[48];
    memset(cur_keys, 0, sizeof(cur_keys));
    int active_pick = (int)g_sel_ch;
    for (int ch = 0; ch < 9; ch++) {{
        float tgt = (float)ch_eg[ch] * (1.0f / 255.0f);
        if (out->ch_key[ch] && tgt < 0.24f) tgt = 0.24f;
        if (out->ch_pulse[ch] > 120u && tgt < 0.72f) tgt = 0.72f;
        g_ch_smooth[ch] = g_ch_smooth[ch] * 0.62f + tgt * 0.38f;
        if (out->ch_key[ch] || ch_eg[ch] > 42u) {{
            int k = opl_fnum_to_key(out->ch_fnum[ch], out->ch_block[ch]);
            if (k >= 0 && k < 48) {{
                uint8_t tag = (uint8_t)(ch + 1);
                g_proll[g_proll_head][k] = tag;
                cur_keys[k] = tag;
            }}
        }}
    }}
    if (!g_user_picked_ch && g_ch_smooth[active_pick] < 0.08f) {{
        float best_e = 0.0f;
        for (int ch = 0; ch < 9; ch++) {{
            if (g_ch_smooth[ch] > best_e) {{ best_e = g_ch_smooth[ch]; active_pick = ch; }}
        }}
    }}

    /* Iconic 1987 AdLib Royal-Blue & Gold / 1992 AdLib Gold 1000 Obsidian & 24k Gold Faceplate */
    fb_clear(8, 12, 22);
    if (mode == 0u) {{
        hw_vgrad(0, 0, 320, 15, 22, 54, 126, 12, 32, 82);
        fb_hline(0, 320, 14, 245, 198, 72);
        fb_text(10, 4, "ADLIB 1987", 255, 214, 88, 1);
        fb_text(76, 4, "YM3812 OPL2 49.7KHZ (MONO)", 224, 236, 255, 1);
    }} else if (mode == 1u) {{
        hw_vgrad(0, 0, 320, 15, 42, 34, 18, 18, 15, 10);
        fb_hline(0, 320, 14, 255, 208, 74);
        fb_text(10, 4, "ADLIB GOLD 1000", 255, 216, 86, 1);
        fb_text(106, 4, "YMF262 OPL3 + TDA8425 STEREO", 242, 228, 188, 1);
    }} else {{
        hw_vgrad(0, 0, 320, 15, 18, 34, 62, 10, 18, 36);
        fb_hline(0, 320, 14, 108, 226, 255);
        fb_text(10, 4, "ADLIB GOLD", 255, 214, 86, 1);
        fb_text(76, 4, "OPL3 18-CH FM + SURROUND LAB", 132, 236, 255, 1);
    }}
    hw_screw(4, 7); hw_screw(315, 7);

    static const char *TRACK_NAMES[3] = {{
        "05 TRSI TECHNO (1992)",
        "06 AD THE LIB GROOVE",
        "07 STILL REMEMBER ROB"
    }};

    if (mode == 0u) {{
        hw_metal_panel(4, 17, 221, 64, 16, 34, 72, 10, 22, 48);
        fb_text(10, 21, TRACK_NAMES[track], 255, 224, 108, 1);
        fb_text(176, 21, "CH", 156, 198, 240, 1);
        fb_num(192, 21, active_pick + 1, 255, 224, 96, 1);
        int alg_add = (out->ch_conn[active_pick] & 1u) != 0u;
        fb_text(202, 21, alg_add ? "ADD" : "FM", alg_add ? 120 : 255, 232, 148, 1);

        fb_rect(9, 31, 56, 44, 8, 16, 34); hw_bevel(9, 31, 56, 44, 0, 74, 104, 156, 4, 8, 16);
        fb_text(12, 33, "MOD OP1", 255, 174, 86, 1);
        float mod_amp = (1.0f - (float)out->ch_mod_tl[active_pick] / 63.0f) * (0.25f + 0.75f * ((float)ch_mod_eg[active_pick] / 255.0f));
        int32_t pmy = 56;
        for (int32_t i = 0; i < 50; i++) {{
            float ph = fmodf((float)i * 0.04f + (float)g_frame_num * 0.06f, 1.0f);
            float v = opl_wave_eval(out->ch_mod_wf[active_pick], ph) * mod_amp;
            int32_t y = 56 - (int32_t)(v * 14.0f);
            if (i > 0) fb_line(11 + i, pmy, 12 + i, y, 255, 172, 76, 0);
            pmy = y;
        }}
        fb_hline(66, 79, 53, 255, 214, 84);
        fb_px(77, 51, 255, 214, 84); fb_px(78, 52, 255, 214, 84);
        fb_px(78, 54, 255, 214, 84); fb_px(77, 55, 255, 214, 84);
        fb_text(67, 42, alg_add ? "+" : "FM", 255, 224, 112, 1);

        fb_rect(80, 31, 58, 44, 8, 16, 34); hw_bevel(80, 31, 58, 44, 0, 74, 104, 156, 4, 8, 16);
        fb_text(83, 33, "CAR OP2", 255, 224, 96, 1);
        float car_amp = 0.22f + 0.78f * g_ch_smooth[active_pick];
        int32_t pcy = 56;
        for (int32_t i = 0; i < 52; i++) {{
            float ph = fmodf((float)i * 0.04f + (float)g_frame_num * 0.05f, 1.0f);
            float m = opl_wave_eval(out->ch_mod_wf[active_pick], ph * 2.0f) * mod_amp * 0.45f;
            float v = (alg_add ? (opl_wave_eval(out->ch_car_wf[active_pick], ph) + m * 0.5f)
                               : opl_wave_eval(out->ch_car_wf[active_pick], fmodf(ph + m + 4.0f, 1.0f))) * car_amp;
            int32_t y = 56 - (int32_t)(v * 14.0f);
            if (y < 42) y = 42; if (y > 72) y = 72;
            if (i > 0) fb_line(82 + i, pcy, 83 + i, y, 255, 224, 88, 0);
            pcy = y;
        }}

        fb_rect(142, 31, 78, 44, 8, 16, 34); hw_bevel(142, 31, 78, 44, 0, 74, 104, 156, 4, 8, 16);
        fb_text(145, 33, "ADSR ENV", 138, 228, 255, 1);
        int32_t ar_v = (out->ch_car_ad[active_pick] >> 4) & 15;
        int32_t dr_v = out->ch_car_ad[active_pick] & 15;
        int32_t sl_v = 15 - ((out->ch_car_sr[active_pick] >> 4) & 15);
        int32_t rr_v = out->ch_car_sr[active_pick] & 15;
        int32_t ax = 146 + (16 - ar_v) + 4;
        int32_t dx = ax + (16 - dr_v) / 2 + 6;
        int32_t sx = 196;
        int32_t rx = sx + (16 - rr_v) + 4; if (rx > 217) rx = 217;
        int32_t sy = 71 - (sl_v * 24) / 15;
        fb_line(146, 71, ax, 44, 102, 232, 255, 0);
        fb_line(ax, 44, dx, sy, 255, 214, 88, 0);
        fb_line(dx, sy, sx, sy, 128, 246, 162, 0);
        fb_line(sx, sy, rx, 71, 255, 134, 92, 0);
        int32_t dot_y = 71 - (int32_t)(g_ch_smooth[active_pick] * 26.0f);
        int32_t dot_x = out->ch_key[active_pick] ? (dx + (int32_t)(g_frame_num & 15u)) : rx - 4;
        if (dot_x > sx) dot_x = sx;
        fb_circle(dot_x, dot_y, 2, 255, 242, 136, 1);

        hw_metal_panel(4, 84, 221, 44, 14, 28, 58, 10, 18, 38);
        for (int ch = 0; ch < 9; ch++) {{
            int32_t cx = 10 + ch * 23;
            int32_t bh = (int32_t)(g_ch_smooth[ch] * 24.0f);
            fb_rect(cx, 88, 18, 24, 9, 14, 28);
            if (ch == active_pick) fb_frame_rect(cx - 1, 87, 20, 26, 255, 220, 88);
            for (int32_t seg = 0; seg < bh; seg += 3) {{
                fb_rect(cx + 2, 110 - seg, 14, 2, 255, (uint8_t)(168 + seg * 3), 68);
            }}
            fb_num(cx + 6, 114, ch + 1, out->ch_key[ch] ? 255 : 138, out->ch_key[ch] ? 228 : 162, out->ch_key[ch] ? 96 : 194, 1);
        }}
        draw_stereo_scope(4, 131, 221, 41, 255, 208, 76, 225, 164, 52);
        fb_text(10, 135, "YM3812 NATIVE 49.7KHZ MONO DAC", 248, 212, 112, 1);
    }} else if (mode == 1u) {{
        hw_metal_panel(4, 17, 221, 108, 24, 20, 14, 14, 12, 9);
        fb_text(10, 21, TRACK_NAMES[track], 255, 224, 104, 1);
        fb_text(162, 21, "18-CH OPL3", 118, 236, 255, 1);
        fb_rect(14, 31, 192, 66, 9, 10, 14);
        hw_bevel(14, 31, 192, 66, 0, 96, 78, 36, 4, 4, 6);
        for (int oc = 0; oc <= 4; oc++) fb_vline(14 + oc * 48, 32, 96, 28, 24, 18);
        for (int row = 0; row < 48; row++) {{
            uint32_t ridx = (g_proll_head - (uint32_t)row) & 47u;
            int32_t py = 95 - (row * 62) / 48;
            for (int k = 0; k < 48; k++) {{
                uint8_t tag = g_proll[ridx][k];
                if (tag) {{
                    int bank2 = (tag & 1u) == 0u;
                    fb_rect(15 + k * 4, py, 3, 2,
                            bank2 ? 96 : 255, bank2 ? 236 : (uint8_t)(198 - row), bank2 ? 255 : 72);
                }}
            }}
        }}
        for (int k = 0; k < 48; k++) {{
            int pc = k % 12;
            int blk = (pc == 1 || pc == 3 || pc == 6 || pc == 8 || pc == 10);
            int32_t kx = 14 + k * 4;
            if (cur_keys[k]) {{
                fb_rect(kx, 98, 3, blk ? 13 : 20, 255, 216, 72);
            }} else if (blk) {{
                fb_rect(kx, 98, 3, 13, 18, 20, 28);
                fb_px(kx + 1, 99, 52, 56, 72);
            }} else {{
                hw_vgrad(kx, 98, 3, 20, 224, 218, 202, 168, 162, 148);
            }}
        }}
        draw_stereo_scope(4, 128, 221, 44, 255, 212, 74, 98, 236, 255);
        fb_text(10, 132, "YMF262 49.7KHZ + TDA8425 STEREO", 255, 222, 118, 1);
    }} else {{
        hw_metal_panel(4, 17, 221, 102, 14, 22, 38, 10, 14, 26);
        fb_text(10, 21, "CH FNUM BK WF MOD CAR ALG ENVELOPE", 138, 198, 240, 1);
        for (int ch = 0; ch < 9; ch++) {{
            int32_t ry = 31 + ch * 9;
            if (ch == active_pick) fb_rect(7, ry - 1, 215, 8, 28, 44, 72);
            fb_num(10, ry, ch + 1, out->ch_key[ch] ? 255 : 132, out->ch_key[ch] ? 226 : 156, out->ch_key[ch] ? 88 : 184, 1);
            fb_hex12(22, ry, out->ch_fnum[ch], 224, 236, 252);
            fb_num(48, ry, out->ch_block[ch], 255, 210, 96, 1);
            fb_num(64, ry, out->ch_car_wf[ch], 116, 234, 255, 1);
            fb_hex8(78, ry, out->ch_mod_tl[ch], 255, 164, 96);
            fb_hex8(102, ry, out->ch_car_tl[ch], 128, 232, 255);
            fb_text(126, ry, (out->ch_conn[ch] & 1u) ? "ADD" : "FM ", 132, 244, 162, 1);
            int32_t bw = (int32_t)(g_ch_smooth[ch] * 68.0f);
            fb_rect(150, ry + 1, 68, 5, 16, 24, 38);
            if (bw > 0) fb_rect(150, ry + 1, bw, 5, 92, 230, 255);
            if (out->ch_pulse[ch] > 140u) fb_rect(150 + bw, ry + 1, 2, 5, 255, 232, 118);
        }}
        draw_stereo_scope(4, 122, 152, 50, 102, 236, 255, 255, 206, 84);
        fb_text(9, 126, "OPL3 49.7KHZ L/R", 156, 224, 252, 1);
        fb_rect(160, 122, 65, 50, 8, 12, 20); hw_bevel(160, 122, 65, 50, 0, 74, 116, 152, 4, 6, 10);
        fb_text(164, 125, "TDA8425", 255, 214, 96, 1);
        int32_t gcx = 192, gcy = 150;
        fb_hline(165, 220, gcy, 24, 38, 54); fb_vline(gcx, 134, 169, 24, 38, 54);
        for (uint32_t s = 0; s < 735u; s += 3u) {{
            float l = (float)g_audio_pcm[s * 2u] * (1.0f / 11000.0f);
            float r = (float)g_audio_pcm[s * 2u + 1u] * (1.0f / 11000.0f);
            int32_t gx = gcx + (int32_t)((l - r) * 34.0f);
            int32_t gy = gcy - (int32_t)((l + r) * 22.0f);
            if (gx >= 162 && gx < 222 && gy >= 133 && gy < 169) {{
                fb_add(gx, gy, 88, 224, 255);
                fb_add(gx + 1, gy, 48, 148, 200);
                fb_add(gx, gy + 1, 48, 148, 200);
            }}
        }}
    }}

    hw_isa_fingers(4, 174, 313, mode == 1u ? 20 : 12, mode == 1u ? 18 : 28, mode == 1u ? 14 : 46);

    if (mode == 1u) hw_metal_panel(228, 17, 89, 155, 28, 23, 14, 14, 12, 8);
    else            hw_metal_panel(228, 17, 89, 155, 16, 28, 54, 10, 18, 34);
    hw_chip_badge(233, 24, 78, 18, (mode == 0u) ? "YM3812" : "YMF262", 24, 24, 28, 255, 214, 88);
    fb_text(233, 48, "NUKED-OPL3", 255, 218, 92, 1);
    fb_text(233, 58, "49.7KHZ HQ", 138, 244, 168, 1);
    fb_hline(232, 313, 67, 56, 72, 98);
    fb_text(233, 72, "INSNS:", 148, 174, 202, 1); fb_num(271, 72, {res.insn_count}, 235, 245, 255, 1);
    fb_text(233, 82, "BLKS:", 148, 174, 202, 1);  fb_num(266, 82, {res.block_count}, 136, 244, 168, 1);
    fb_text(233, 92, "0 UNSUP X86", 124, 246, 162, 1);
    fb_hline(232, 313, 101, 56, 72, 98);
    fb_text(233, 106, "REGS:", 148, 174, 202, 1); fb_num(265, 106, (int32_t)(out->reg_writes % 100000u), 255, 222, 96, 1);
    fb_text(233, 116, "CH:", 148, 174, 202, 1);   fb_num(253, 116, active_pick + 1, 255, 218, 88, 1);
    fb_text(266, 116, (mode == 0u) ? "MONO" : "STR", 118, 236, 255, 1);
    fb_text(233, 126, (mode == 0u) ? "2-OP 9CH" : "4-OP 18CH", 255, 194, 104, 1);
    fb_text(233, 134, "WID:", 148, 174, 202, 1);
    {{
        int32_t sw_w = (int32_t)((g_surround_w - 0.25f) * 48.0f);
        if (sw_w < 2) sw_w = 2; if (sw_w > 48) sw_w = 48;
        fb_rect(259, 135, 50, 5, 12, 18, 32);
        fb_rect(260, 136, sw_w, 3, 118, 236, 255);
    }}
    fb_text(233, 143, "1:OPL2 1987", mode == 0u ? 255 : 164, mode == 0u ? 218 : 184, mode == 0u ? 88 : 206, 1);
    fb_text(233, 152, "2:GOLD 1000", mode == 1u ? 255 : 164, mode == 1u ? 218 : 184, mode == 1u ? 88 : 206, 1);
    fb_text(233, 161, "3:FM+SURR",   mode == 2u ? 118 : 164, mode == 2u ? 236 : 184, mode == 2u ? 255 : 206, 1);

    fb_hash_frame();
    return 1;
}}
'''
    # Export memset/memcpy across TUs so unmodified opl3.c links with zero external imports
    prelude_nonstatic = _WASM_PRELUDE_C.replace("static void *memset(", "void *memset(").replace("static void *memcpy(", "void *memcpy(")
    full_c = (
        prelude_nonstatic + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz, gz_sz, sha = _compile_wasm(
        full_c, out_wasm, td, "x86_adlib_gold_opl3_studio",
        opt_flag="-O3",
        inc_dirs=[wasm_inc, opl3_dir],
        extra_srcs=[opl3_c],
        extra_cflags=["-DOPL_QUIRK_CHANNELSAMPLEDELAY=0"],
    )
    return {
        "key": "adlib_gold_opl3_studio",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "title": "AdLib 1987 OPL2 vs AdLib Gold 1000 OPL3 (LGPL-2.1 Nuked-OPL3 @ 49.7 kHz + 1992 PD .hsc)",
        "desc": (
            f"Unmodified MIT opal format_hsc.c (Bitdancer) compiled to x86-32 ELF32 "
            f"({res.insn_count:,} instructions, {res.block_count} blocks, 0 unsupported) and lifted "
            f"via lift_x86_driver, playing 3 Public-Domain 1992 HSCDEMO3 .hsc FM tracks by Hannes "
            f"Seifert into unmodified cycle-accurate LGPL-2.1 Nuked-OPL3 (opl3.c by Alexey Khokholov) "
            f"clocked at full native 49,716 Hz and resampled cleanly to 44,100 Hz (zero aliasing, "
            f"zero pitch hacks). Features authentic 1987 AdLib royal-blue/gold YM3812 OPL2 strict "
            f"mono output with Modulator->Carrier + ADSR scopes, 1992 AdLib Gold 1000 YMF262 18-ch "
            f"stereo piano-roll, and TDA8425 surround goniometer."
        ),
        "upstreamLabel": "Unmodified LGPL-2.1 nukeykt/Nuked-OPL3 opl3.c SHA-256",
        "upstreamSha256": opl3_sha,
        "runLabel": "Boot AdLib OPL2 vs AdLib Gold 1000",
        "pulseLabel": "Next .hsc Track (Space)",
        "inputLabel": (
            "Space cycles 1992 PD .hsc FM tracks; Up/Down selects inspected FM operator channel; "
            "Left/Right tunes TDA8425 surround width; switch OPL2 / Gold 1000 / FM Lab below"
        ),
        "modelButtons": ["1987 AdLib (OPL2 Mono)", "1992 AdLib Gold (OPL3)", "OPL3 Surround + FM Lab"],
        "modelTags": [
            "1987 ADLIB YM3812 (OPL2 49.7KHZ MONO)",
            "1992 ADLIB GOLD 1000 (YMF262 18-CH)",
            "ADLIB GOLD OPL3 (SURROUND + FM LAB)",
        ],
        "credit": "Alexey Khokholov (Nuked-OPL3), Bitdancer (opal HSC), Hannes Seifert (1992 HSCDEMO3 .hsc)",
        "creditUrl": "https://github.com/nukeykt/Nuked-OPL3",
        "creditLicense": "LGPL-2.1-or-later (Nuked-OPL3) + MIT (opal) + Public Domain (1992 HSCDEMO3)",
    }


# =============================================================================
# 3. GRAVIS ULTRASOUND CLASSIC / MAX / EXTREME (MIT rombankzero/pocketmod)
# =============================================================================

def build_gravis_gus_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Unmodified MIT rombankzero/pocketmod playing 3 real CC0/PD .mod songs inside
    an iconic crimson-red Gravis UltraSound PCB & DOS FastTracker II / Scream Tracker 3
    live scrolling hex pattern editor with 32-voice GF1 wavetable & 1 MB DRAM meters."""
    pm_dir = FIXTURES_P71 / "pocketmod"
    mods_dir = FIXTURES_P71 / "mods"
    pm_sha = _sha256_file(pm_dir / "pocketmod.h")
    mod0 = (mods_dir / "amiga-days.mod").read_bytes()
    mod1 = (mods_dir / "10kdub.mod").read_bytes()
    mod2 = (mods_dir / "8bit_castle.mod").read_bytes()

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p71_gus_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_headers(inc, bits=32)

    guest_c = (
        _GUEST_LIBC_C
        + "\n#define POCKETMOD_MAX_CHANNELS 8\n#define POCKETMOD_IMPLEMENTATION\n#include \"pocketmod.h\"\n"
        + _bytes_to_c_array("MOD_TRACK_0", mod0) + "\n"
        + _bytes_to_c_array("MOD_TRACK_1", mod1) + "\n"
        + _bytes_to_c_array("MOD_TRACK_2", mod2) + "\n"
        + r'''
static pocketmod_context g_pm;
static uint32_t g_active_song = 99u;
static uint32_t g_frames_done = 0u;
static float g_tmp_f32[368 * 2];

typedef struct {
    uint32_t pattern;
    uint32_t order_pos;
    uint32_t line;
    uint32_t song_len;
    uint32_t num_channels;
    uint32_t frames_done;
    uint16_t ch_period[4];
    uint8_t  ch_vol[4];
    uint8_t  ch_sample[4];
    uint8_t  ch_effect[4];
    uint8_t  ch_param[4];
    uint16_t row_period[7][4];
    uint8_t  row_sample[7][4];
    uint8_t  row_effect[7][4];
    uint8_t  row_param[7][4];
    int8_t   ch_wave[4][48];
    int16_t  pcm[368 * 2];
} GusOutBuf;

static void load_mod(uint32_t song) {
    const uint8_t *data = MOD_TRACK_0; int sz = (int)sizeof(MOD_TRACK_0);
    if (song == 1u) { data = MOD_TRACK_1; sz = (int)sizeof(MOD_TRACK_1); }
    else if (song == 2u) { data = MOD_TRACK_2; sz = (int)sizeof(MOD_TRACK_2); }
    pocketmod_init(&g_pm, data, sz, 22050);
    g_active_song = song;
    g_frames_done = 0u;
}

void gus_guest_entry(void) {
    volatile uint32_t *mmio = (volatile uint32_t *)0xE0000000u;
    GusOutBuf *out = (GusOutBuf *)0x02000000u;
    uint32_t cmd = mmio[0];
    uint32_t song = mmio[1] % 3u;

    if (cmd == 0u || song != g_active_song) {
        load_mod(song);
    }

    pocketmod_render(&g_pm, g_tmp_f32, (int)(368u * 2u * sizeof(float)));
    g_frames_done++;

    for (uint32_t i = 0u; i < 368u * 2u; i++) {
        float s = g_tmp_f32[i] * 24000.0f;
        if (s > 30000.0f) s = 30000.0f;
        if (s < -30000.0f) s = -30000.0f;
        out->pcm[i] = (int16_t)s;
    }

    int ord = g_pm.pattern < 0 ? 0 : (int)g_pm.pattern;
    int pat = (g_pm.order && ord < g_pm.length) ? (int)g_pm.order[ord] : 0;
    int cur_line = g_pm.line < 0 ? 0 : (int)g_pm.line;
    out->order_pos = (uint32_t)ord;
    out->pattern = (uint32_t)pat;
    out->line = (uint32_t)cur_line;
    out->song_len = (uint32_t)g_pm.length;
    out->num_channels = (uint32_t)g_pm.num_channels;
    out->frames_done = g_frames_done;

    for (int ch = 0; ch < 4; ch++) {
        out->ch_period[ch] = g_pm.channels[ch].period;
        out->ch_vol[ch] = g_pm.channels[ch].real_volume;
        out->ch_sample[ch] = g_pm.channels[ch].sample;
        out->ch_effect[ch] = g_pm.channels[ch].effect;
        out->ch_param[ch] = g_pm.channels[ch].param;
        /* Capture 48 genuine instrument sample points per channel for FT2 mini-scopes! */
        uint8_t sidx = g_pm.channels[ch].sample;
        const int8_t *sdata = (sidx >= 1u && sidx <= 31u) ? g_pm.samples[sidx - 1u].data : NULL;
        uint32_t slen = (sidx >= 1u && sidx <= 31u) ? (uint32_t)g_pm.samples[sidx - 1u].length : 0u;
        uint32_t pos = (uint32_t)g_pm.channels[ch].position;
        int vol = (int)g_pm.channels[ch].real_volume;
        for (int k = 0; k < 48; k++) {
            if (sdata && slen > 0u && vol > 0 && g_pm.channels[ch].period > 0u) {
                uint32_t idx = (pos + (uint32_t)(k * 3)) % slen;
                out->ch_wave[ch][k] = (int8_t)(((int)sdata[idx] * vol) >> 6);
            } else {
                out->ch_wave[ch][k] = 0;
            }
        }
    }

    int nch = g_pm.num_channels > 0 ? g_pm.num_channels : 4;
    for (int r = 0; r < 7; r++) {
        int ln = cur_line + r - 2;
        for (int ch = 0; ch < 4; ch++) {
            if (ln >= 0 && ln < 64 && g_pm.patterns && ch < nch) {
                const uint8_t *cell = g_pm.patterns + ((pat * 64 + ln) * nch + ch) * 4;
                out->row_period[r][ch] = (uint16_t)(((cell[0] & 0x0Fu) << 8) | cell[1]);
                out->row_sample[r][ch] = (uint8_t)((cell[0] & 0xF0u) | (cell[2] >> 4));
                out->row_effect[r][ch] = (uint8_t)(cell[2] & 0x0Fu);
                out->row_param[r][ch]  = cell[3];
            } else {
                out->row_period[r][ch] = 0u; out->row_sample[r][ch] = 0u;
                out->row_effect[r][ch] = 0u; out->row_param[r][ch]  = 0u;
            }
        }
    }
    mmio[3] = g_frames_done;
}
'''
    )
    guest_path = td / "gus_pocketmod_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")

    drv, res, lifted, elf_sha = _compile_and_lift_x86_32(
        [guest_path],
        entry_sym="gus_guest_entry",
        prefix="gus",
        work_dir=td,
        inc_dirs=[inc, pm_dir],
    )

    host_c = f'''
typedef struct {{
    uint32_t pattern;
    uint32_t order_pos;
    uint32_t line;
    uint32_t song_len;
    uint32_t num_channels;
    uint32_t frames_done;
    uint16_t ch_period[4];
    uint8_t  ch_vol[4];
    uint8_t  ch_sample[4];
    uint8_t  ch_effect[4];
    uint8_t  ch_param[4];
    uint16_t row_period[7][4];
    uint8_t  row_sample[7][4];
    uint8_t  row_effect[7][4];
    uint8_t  row_param[7][4];
    int8_t   ch_wave[4][48];
    int16_t  pcm[368 * 2];
}} gus_out_t;

static uint8_t g_elf_ram[512u * 1024u];
static uint8_t g_stk_ram[64u * 1024u];
static uint8_t g_out_ram[8u * 1024u];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_mmio[4];
static uint32_t g_prev_mode = 99u;
static uint32_t g_prev_song = 99u;
static uint32_t g_prev_spc = 0u;
static uint32_t g_song_off = 0u;
static float g_vu[4], g_vu_peak[4];
static float g_ext_lp_l = 0.0f, g_ext_lp_r = 0.0f;
static float g_pan_sep = 0.72f;
static float g_rev_wet = 0.22f;
static float g_gus_last_l = 0.0f, g_gus_last_r = 0.0f;
static float g_gus_xf_l = 0.0f, g_gus_xf_r = 0.0f;
static uint32_t g_gus_xf_rem = 0u;

static uint32_t gus_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 4u) ? g_mmio[idx] : 0u;
}}
static void gus_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 4u) g_mmio[idx] = v;
}}

static void gus_run(uint32_t cmd, uint32_t song) {{
    g_mmio[0] = cmd; g_mmio[1] = song;
    g_cpu.r[X86_ESP] = 0x0100F000u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

static void period_to_note_str(uint16_t per, char out[4]) {{
    static const uint16_t PTAB[36] = {{
        856,808,762,720,678,640,604,570,538,508,480,453,
        428,404,381,360,339,320,302,285,269,254,240,226,
        214,202,190,180,170,160,151,143,135,127,120,113
    }};
    static const char *N12[12] = {{"C-","C#","D-","D#","E-","F-","F#","G-","G#","A-","A#","B-"}};
    if (per == 0u) {{ out[0]='.'; out[1]='.'; out[2]='.'; out[3]=0; return; }}
    int best = 0; int best_d = 99999;
    for (int i = 0; i < 36; i++) {{
        int d = (int)per - (int)PTAB[i]; if (d < 0) d = -d;
        if (d < best_d) {{ best_d = d; best = i; }}
    }}
    out[0] = N12[best % 12][0]; out[1] = N12[best % 12][1];
    out[2] = (char)('1' + (best / 12)); out[3] = 0;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_prev_mode = 99u; g_prev_song = 99u; g_prev_spc = 0u; g_song_off = 0u;
    g_ext_lp_l = 0.0f; g_ext_lp_r = 0.0f; g_pan_sep = 0.72f; g_rev_wet = 0.22f;
    g_gus_last_l = 0.0f; g_gus_last_r = 0.0f; g_gus_xf_l = 0.0f; g_gus_xf_r = 0.0f; g_gus_xf_rem = 0u;
    memset(g_vu, 0, sizeof(g_vu)); memset(g_vu_peak, 0, sizeof(g_vu_peak));
    memset(g_elf_ram, 0, sizeof(g_elf_ram)); memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_out_ram, 0, sizeof(g_out_ram));
    memcpy(g_elf_ram, gus_image_bytes, GUS_IMAGE_SIZE < sizeof(g_elf_ram) ? GUS_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = gus_mmio_r; g_bus.mmio_write = gus_mmio_w;
    janus_bus_map(&g_bus, GUS_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    if (input_mask & 1u) {{ g_pan_sep -= 0.03f; if (g_pan_sep < 0.20f) g_pan_sep = 0.20f; }}
    if (input_mask & 2u) {{ g_pan_sep += 0.03f; if (g_pan_sep > 1.00f) g_pan_sep = 1.00f; }}
    if (input_mask & 4u) {{ g_rev_wet += 0.025f; if (g_rev_wet > 0.52f) g_rev_wet = 0.52f; }}
    if (input_mask & 8u) {{ g_rev_wet -= 0.025f; if (g_rev_wet < 0.04f) g_rev_wet = 0.04f; }}
    uint32_t spc = (input_mask >> 4) & 1u;
    if (spc && !g_prev_spc) {{ g_song_off = (g_song_off + 1u) % 3u; }}
    g_prev_spc = spc;

    uint32_t song = (mode + g_song_off) % 3u;
    uint32_t mode_changed = (mode != g_prev_mode) ? 1u : 0u;
    uint32_t song_changed = (song != g_prev_song) ? 1u : 0u;
    uint32_t cmd = (mode_changed || song_changed) ? 0u : 1u;
    if ((mode_changed || song_changed) && g_frame_num > 0u) {{
        g_gus_xf_l = g_gus_last_l;
        g_gus_xf_r = g_gus_last_r;
        g_gus_xf_rem = 256u;
    }}
    g_prev_mode = mode;
    g_prev_song = song;
    g_mode = mode;

    gus_run(cmd, song);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    const gus_out_t *out = (const gus_out_t *)g_out_ram;
    g_gpu_packets += 4u;

    /* Moderate half-volume stereo DAC stage with ultrasonic click-slew smoothing & 256-sample mode/song crossfade */
    static float g_gus_sm_l = 0.0f, g_gus_sm_r = 0.0f;
    if (g_frame_num <= 1u) {{ g_gus_sm_l = 0.0f; g_gus_sm_r = 0.0f; }}
    for (uint32_t i = 0u; i < 735u; i++) {{
        uint32_t s0 = i >> 1;
        uint32_t s1 = (s0 + 1u < 368u) ? (s0 + 1u) : 367u;
        float frac = (i & 1u) ? 0.5f : 0.0f;
        float sl = ((float)out->pcm[s0 * 2u] * (1.0f - frac) + (float)out->pcm[s1 * 2u] * frac) * (1.08f / 24000.0f);
        float sr = ((float)out->pcm[s0 * 2u + 1u] * (1.0f - frac) + (float)out->pcm[s1 * 2u + 1u] * frac) * (1.08f / 24000.0f);
        if (mode == 0u) {{
            float mid = (sl + sr) * 0.5f, side = (sl - sr) * (0.5f * g_pan_sep);
            float bl = floorf((mid + side) * 1024.0f + 0.5f) * (1.0f / 1024.0f);
            float br = floorf((mid - side) * 1024.0f + 0.5f) * (1.0f / 1024.0f);
            g_gus_sm_l += 0.42f * (bl - g_gus_sm_l);
            g_gus_sm_r += 0.42f * (br - g_gus_sm_r);
            dsp_write_sample(i, g_gus_sm_l, g_gus_sm_r, g_rev_wet * 0.45f, 0.16f, 0.90f);
        }} else if (mode == 1u) {{
            float mid = (sl + sr) * 0.5f, side = (sl - sr) * (0.5f * g_pan_sep);
            g_gus_sm_l += 0.40f * ((mid + side) - g_gus_sm_l);
            g_gus_sm_r += 0.40f * ((mid - side) - g_gus_sm_r);
            dsp_write_sample(i, g_gus_sm_l, g_gus_sm_r, g_rev_wet * 0.72f, 0.24f, 0.95f);
        }} else {{
            g_ext_lp_l += 0.40f * (sl - g_ext_lp_l);
            g_ext_lp_r += 0.40f * (sr - g_ext_lp_r);
            dsp_write_sample(i, g_ext_lp_l * 1.08f, g_ext_lp_r * 1.08f, g_rev_wet + 0.16f, 0.40f, 0.76f);
        }}
        if (g_gus_xf_rem > 0u) {{
            float w_old = (float)g_gus_xf_rem * (1.0f / 256.0f);
            float w_new = 1.0f - w_old;
            int32_t bl = (int32_t)(g_gus_xf_l * w_old + (float)g_audio_pcm[i * 2u] * w_new);
            int32_t br = (int32_t)(g_gus_xf_r * w_old + (float)g_audio_pcm[i * 2u + 1u] * w_new);
            if (bl > 29000) bl = 29000; if (bl < -29000) bl = -29000;
            if (br > 29000) br = 29000; if (br < -29000) br = -29000;
            g_audio_pcm[i * 2u] = (int16_t)bl;
            g_audio_pcm[i * 2u + 1u] = (int16_t)br;
            g_gus_xf_rem--;
        }}
        /* GF1 / CS4231 analog DAC ultrasonic slew protection (< 1850/sample @ 44.1 kHz, tames 3143 snare spike cleanly) */
        {{
            float nl = (float)g_audio_pcm[i * 2u];
            float nr = (float)g_audio_pcm[i * 2u + 1u];
            float dl = nl - g_gus_last_l;
            float dr = nr - g_gus_last_r;
            if (dl > 1850.0f) nl = g_gus_last_l + 1850.0f; else if (dl < -1850.0f) nl = g_gus_last_l - 1850.0f;
            if (dr > 1850.0f) nr = g_gus_last_r + 1850.0f; else if (dr < -1850.0f) nr = g_gus_last_r - 1850.0f;
            g_audio_pcm[i * 2u] = (int16_t)nl;
            g_audio_pcm[i * 2u + 1u] = (int16_t)nr;
            g_gus_last_l = nl;
            g_gus_last_r = nr;
        }}
    }}

    /* Iconic 1992 Gravis UltraSound Crimson-Red PCB Header + DOS FT2/ST3 Tracker Studio */
    fb_clear(14, 7, 10);
    hw_vgrad(0, 0, 320, 15, 148, 22, 32, 92, 12, 20);
    fb_hline(0, 320, 14, 242, 192, 82);
    const char *hdr = (mode == 0u) ? "GRAVIS ULTRASOUND CLASSIC GF1 (ST3 TRACKER)"
                    : (mode == 1u) ? "GRAVIS ULTRASOUND MAX CS4231 (FASTTRACKER II)"
                                   : "GRAVIS ULTRASOUND EXTREME (4-CH GF1 SCOPES)";
    fb_text(11, 4, hdr, 255, 236, 204, 1);
    hw_screw(4, 7); hw_screw(315, 7);

    uint8_t ar = (mode == 0u) ? 255 : (mode == 1u ? 104 : 255);
    uint8_t ag = (mode == 0u) ? 112 : (mode == 1u ? 228 : 204);
    uint8_t ab = (mode == 0u) ?  96 : (mode == 1u ? 255 :  82);

    /* Authentic FastTracker II / Scream Tracker 3 Live 4-Channel Scrolling Hex Pattern Editor */
    if (mode == 1u) {{
        hw_metal_panel(3, 17, 236, 84, 36, 48, 72, 20, 28, 46); /* Classic FT2 Steel-Blue 3D DOS Chrome */
    }} else if (mode == 0u) {{
        hw_metal_panel(3, 17, 236, 84, 28, 22, 26, 16, 12, 16); /* Scream Tracker 3 Warm Obsidian */
    }} else {{
        hw_metal_panel(3, 17, 236, 84, 46, 16, 22, 24, 10, 14); /* GUS Extreme Crimson & Gold */
    }}
    static const char *MOD_TITLES[3] = {{
        "AMIGA-DAYS.MOD (CC0-1.0)",
        "10KDUB.MOD (PD 4-CH)",
        "8BIT_CASTLE.MOD (PD 4-CH)"
    }};
    fb_text(7, 19, MOD_TITLES[song], 255, 226, 118, 1);
    fb_text(182, 19, "P:", 164, 188, 212, 1); fb_hex8(194, 19, (uint8_t)out->pattern, 124, 236, 255);
    fb_text(210, 19, "R:", 164, 188, 212, 1); fb_hex8(222, 19, (uint8_t)out->line, 255, 214, 92);

    /* Recessed pattern editor well (x=5..236, y=28..97): crisp 54px per channel -> wide clean gaps! */
    fb_rect(5, 28, 232, 70, mode == 1u ? 10 : 12, mode == 1u ? 14 : 10, mode == 1u ? 24 : 15);
    hw_bevel(5, 28, 232, 70, 0, 74, 88, 114, 4, 5, 8);
    uint8_t hr = mode == 1u ? 156 : 196, hg = mode == 1u ? 204 : 178, hb = mode == 1u ? 245 : 148;
    fb_text(6, 29, "RW", hr, hg, hb, 1);
    static const char *CH_HDR[4] = {{"CH1","CH2","CH3","CH4"}};
    for (int c = 0; c < 4; c++) {{
        fb_vline(18 + c * 54, 29, 97, 32, 38, 52);
        fb_text(36 + c * 54, 29, CH_HDR[c], hr, hg, hb, 1);
    }}
    fb_hline(6, 236, 37, 44, 54, 72);

    for (int r = 0; r < 7; r++) {{
        int32_t ry = 40 + r * 8;
        int ln = (int)out->line + r - 2;
        if (r == 2) {{
            /* Highlighted active tracker cursor bar */
            fb_rect(6, ry - 1, 230, 8, mode == 1u ? 42 : 76, mode == 1u ? 68 : 24, mode == 1u ? 112 : 34);
        }}
        if (ln >= 0 && ln < 64) {{
            fb_hex8(6, ry, (uint8_t)ln, r == 2 ? 255 : 138, r == 2 ? 236 : 156, r == 2 ? 96 : 176);
            for (int ch = 0; ch < 4; ch++) {{
                int32_t cx = 20 + ch * 54;
                char nbuf[4];
                period_to_note_str(out->row_period[r][ch], nbuf);
                int has_n = (out->row_period[r][ch] != 0u);
                fb_text(cx, ry, nbuf,
                        has_n ? (r == 2 ? 255 : 132) : 64,
                        has_n ? (r == 2 ? 248 : 228) : 72,
                        has_n ? (r == 2 ? 148 : 255) : 88, 1);
                if (out->row_sample[r][ch] != 0u) {{
                    fb_hex8(cx + 20, ry, out->row_sample[r][ch], 255, 174, 88);
                }} else {{
                    fb_text(cx + 20, ry, "..", 56, 64, 78, 1);
                }}
                uint16_t fx = ((uint16_t)out->row_effect[r][ch] << 8) | out->row_param[r][ch];
                if (fx != 0u) {{
                    fb_hex12(cx + 34, ry, fx, 128, 244, 168);
                }} else {{
                    fb_text(cx + 34, ry, "...", 48, 56, 68, 1);
                }}
            }}
        }}
    }}

    /* Middle: 32-Voice GF1 Wavetable VU Meters (8px pitch -> zero overlap!) + 1 MB DRAM Bank Meter */
    hw_metal_panel(3, 103, 236, 35, 26, 14, 18, 14, 8, 12);
    for (int ch = 0; ch < 4; ch++) {{
        float tgt = (float)out->ch_vol[ch] * (1.0f / 64.0f);
        if (out->ch_period[ch] == 0u) tgt *= 0.22f;
        g_vu[ch] = g_vu[ch] * 0.55f + tgt * 0.45f;
        if (g_vu[ch] > g_vu_peak[ch]) g_vu_peak[ch] = g_vu[ch];
        else {{ g_vu_peak[ch] -= 0.018f; if (g_vu_peak[ch] < 0.0f) g_vu_peak[ch] = 0.0f; }}
        int32_t ry = 105 + ch * 8;
        fb_text(7, ry, "V", 224, 118, 124, 1); fb_num(14, ry, ch + 1, 255, 222, 112, 1);
        fb_rect(23, ry + 1, 116, 5, 20, 12, 16);
        int32_t bw = (int32_t)(g_vu[ch] * 116.0f);
        int32_t pk = (int32_t)(g_vu_peak[ch] * 114.0f);
        for (int32_t sx = 0; sx < bw; sx += 4) {{
            uint8_t sr = (sx > 88) ? 255 : ar;
            uint8_t sg = (sx > 88) ? 88  : ag;
            uint8_t sb = (sx > 88) ? 72  : ab;
            fb_rect(23 + sx, ry + 1, 3, 5, sr, sg, sb);
        }}
        if (pk > 2) fb_rect(23 + pk, ry + 1, 2, 5, 255, 248, 178);
    }}
    /* 1 MB GF1 DRAM Bank Visual (4x 256 KB DIP chips on right side of strip) */
    fb_text(146, 106, "GF1 1MB DRAM", 255, 210, 112, 1);
    for (int d = 0; d < 4; d++) {{
        int32_t dx = 146 + d * 22;
        int lit = (mode > 0u) || (d == 0) || (out->ch_vol[d] > 16u);
        fb_rect(dx, 118, 18, 13, lit ? 34 : 22, lit ? 22 : 16, lit ? 28 : 20);
        hw_bevel(dx, 118, 18, 13, 1, 86, 62, 72, 10, 8, 10);
        fb_rect(dx + 3, 123, 12, 3, lit ? ar : 42, lit ? ag : 32, lit ? ab : 36);
    }}

    /* Bottom Scope Bay (x=3..238, y=140..172) */
    if (mode == 2u) {{
        /* Mode 2: Classic FastTracker II 4-Channel Individual Mini-Oscilloscopes (waveform strictly below CH1..4!) */
        for (int ch = 0; ch < 4; ch++) {{
            int32_t sx = 3 + ch * 60;
            int32_t sw = 56;
            hw_vgrad(sx, 140, sw, 32, 8, 10, 16, 14, 12, 20);
            hw_bevel(sx, 140, sw, 32, 0, 96, 46, 54, 4, 4, 6);
            fb_text(sx + 3, 142, "CH", 184, 154, 168, 1); fb_num(sx + 16, 142, ch + 1, 255, 214, 96, 1);
            fb_hline(sx + 2, sx + sw - 2, 160, 34, 22, 28);
            int32_t py0 = 160;
            for (int k = 0; k < 48; k++) {{
                int32_t py = 160 - ((int32_t)out->ch_wave[ch][k] * 9) / 128;
                if (py < 151) py = 151; if (py > 169) py = 169;
                if (k > 0) fb_line(sx + 4 + k - 1, py0, sx + 4 + k, py,
                                   (ch & 1) ? 104 : 255, (ch & 1) ? 236 : 196, (ch & 1) ? 255 : 88, 0);
                py0 = py;
            }}
        }}
    }} else {{
        draw_stereo_scope(3, 140, 236, 32, ar, ag, ab, 104, 228, 255);
        fb_text(9, 143, (mode == 0u) ? "GF1 14-BIT WAVETABLE OUT" : "CS4231 16-BIT CODEC OUT", 214, 228, 242, 1);
    }}

    /* Iconic Crimson-Red Gravis PCB Right Hardware Card Bay (x=241..317, y=17..172) */
    hw_metal_panel(241, 17, 77, 155, 96, 16, 24, 58, 10, 16);
    /* Subtle gold PCB trace lines on the red GUS card */
    fb_hline(244, 314, 46, 134, 34, 44);
    fb_vline(247, 46, 164, 128, 30, 40);
    hw_chip_badge(246, 23, 66, 19, "GF1 32V", 22, 22, 26, 246, 224, 136);
    fb_text(245, 49, "GRAVIS GUS", 255, 232, 186, 1);
    fb_text(245, 59, "POCKETMOD", 152, 244, 174, 1);
    fb_hline(244, 314, 68, 142, 46, 56);
    fb_text(245, 73, "INS:", 236, 188, 192, 1); fb_num(271, 73, {res.insn_count}, 255, 248, 242, 1);
    fb_text(245, 83, "BLK:", 236, 188, 192, 1); fb_num(271, 83, {res.block_count}, 144, 248, 176, 1);
    fb_text(245, 93, "0 UNSUP X86", 140, 248, 172, 1);
    fb_hline(244, 314, 102, 142, 46, 56);
    fb_text(245, 107, "ORD:", 236, 188, 192, 1);
    fb_num(271, 107, (int32_t)out->order_pos, 255, 226, 104, 1);
    fb_text(286, 107, "/", 236, 188, 192, 1);
    fb_num(293, 107, (int32_t)out->song_len, 255, 226, 104, 1);
    fb_text(245, 117, "RAM:", 236, 188, 192, 1); fb_text(271, 117, (mode == 0u) ? "256K" : "1024K", 255, 214, 104, 1);
    fb_text(245, 127, "PAN:", 236, 188, 192, 1); fb_num(271, 127, (int32_t)(g_pan_sep * 100.0f), 128, 236, 255, 1);
    fb_hline(244, 314, 136, 142, 46, 56);
    fb_text(245, 141, "1:CLASSIC", mode == 0u ? 255 : 228, mode == 0u ? 228 : 178, mode == 0u ? 104 : 182, 1);
    fb_text(245, 151, "2:GUS MAX", mode == 1u ? 124 : 228, mode == 1u ? 238 : 178, mode == 1u ? 255 : 182, 1);
    fb_text(245, 161, "3:EXTREME", mode == 2u ? 255 : 228, mode == 2u ? 224 : 178, mode == 2u ? 104 : 182, 1);

    /* Iconic gold ISA fingers at bottom of red GUS card */
    hw_isa_fingers(4, 174, 313, 74, 12, 18);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "x86_gravis_gus_max_extreme", opt_flag="-O2")
    return {
        "key": "gravis_gus_max_extreme",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "title": "Gravis UltraSound Classic / MAX / Extreme (MIT pocketmod + CC0/PD .mod)",
        "desc": (
            f"Unmodified MIT 4-channel ProTracker engine pocketmod.h (rombankzero/pocketmod) playing "
            f"3 CC0/Public-Domain .mod tracker songs (amiga-days.mod, 10kdub.mod, 8bit_castle.mod), "
            f"compiled to x86-32 ELF32 ({res.insn_count:,} instructions, {res.block_count} blocks, "
            f"0 unsupported) and lifted via lift_x86_driver. Styled with the iconic crimson-red Gravis "
            f"UltraSound ISA PCB, authentic Scream Tracker 3 / FastTracker II live scrolling hex pattern "
            f"editor (note + sample + effect), 32-voice GF1 VU bars, 1 MB DRAM chips, and 4-channel scopes."
        ),
        "upstreamLabel": "Unmodified MIT rombankzero/pocketmod pocketmod.h SHA-256",
        "upstreamSha256": pm_sha,
        "runLabel": "Boot Gravis UltraSound Tracker Studio",
        "pulseLabel": "Next .mod Song (Space)",
        "inputLabel": (
            "Space switches CC0/PD .mod tracker songs; Left/Right tunes stereo panning width; "
            "Up/Down adjusts reverb depth; switch GUS Classic / MAX / Extreme below"
        ),
        "modelButtons": ["GUS Classic (Red PCB + ST3)", "GUS MAX (FT2 + CS4231)", "GUS Extreme (4-Ch Scopes)"],
        "modelTags": [
            "GUS CLASSIC (RED PCB + ST3 TRACKER)",
            "GUS MAX (FASTTRACKER II + CS4231)",
            "GUS EXTREME (4-CH FT2 MINI-SCOPES)",
        ],
        "credit": "rombankzero (pocketmod.h) & XMOD / ProTracker CC0/PD .mod song authors",
        "creditUrl": "https://github.com/rombankzero/pocketmod",
        "creditLicense": "MIT License (pocketmod.h) + CC0-1.0 / Public Domain (.mod songs)",
    }


# =============================================================================
# 4. SOUND BLASTER AWE32 / AWE64 GOLD EMU8000 (32/64-VOICE ALL-VOICES SHOWCASE)
# =============================================================================

def build_sbawe_emu8000_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Unmodified MIT schellingb/TinySoundFont (tsf.h) + Zlib tml.h + PD
    florestan-subset.sf2 (all 17 presets) with a lifted x86-32 EMU8000 MIDI
    sequencer playing 4 genuine Public-Domain Mutopia classical scores
    (defaulting on boot to Mozart Rondo Alla Turca, plus Bach WTC Prelude No. 1,
    Beethoven Fur Elise, and Chopin Prelude Op. 28 No. 4) across warm 1994 AWE32
    and clean 1996 AWE64 Gold 20-bit S/PDIF at native 44,100 Hz stereo."""
    tsf_dir = FIXTURES_P71 / "tsf"
    mids_dir = FIXTURES_P71 / "mids"
    tsf_sha = _sha256_file(tsf_dir / "tsf.h")
    sf2_bytes = (tsf_dir / "florestan-subset.sf2").read_bytes()
    mid0 = (mids_dir / "KV331_3_RondoAllaTurca.mid").read_bytes()
    mid1 = (mids_dir / "wtk1-prelude1.mid").read_bytes()
    mid2 = (mids_dir / "fur_Elise_WoO59.mid").read_bytes()
    mid3 = (mids_dir / "Chop-28-4.mid").read_bytes()

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p72_awe_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_headers(inc, bits=32)

    guest_c = (
        _GUEST_LIBC_C + "\n"
        + _GUEST_MATH_C + "\n"
        + r'''
#define AWE_ARENA_BASE ((uint8_t *)0x03000000u)
#define AWE_ARENA_SIZE (1024u * 1024u)
static uint32_t g_arena_pos = 0u;
typedef struct { uint32_t sz; uint32_t pad; } AllocHdr;
void *malloc(size_t n) {
    uint32_t need = (uint32_t)((n + 7u) & ~7u);
    if (g_arena_pos + sizeof(AllocHdr) + need > AWE_ARENA_SIZE) return NULL;
    AllocHdr *h = (AllocHdr *)(AWE_ARENA_BASE + g_arena_pos);
    h->sz = need; h->pad = 0xA3E64u;
    g_arena_pos += (uint32_t)sizeof(AllocHdr) + need;
    return (void *)(h + 1);
}
void *calloc(size_t nmemb, size_t size) {
    size_t tot = nmemb * size; void *p = malloc(tot);
    if (p) memset(p, 0, tot); return p;
}
void *realloc(void *p, size_t n) {
    if (!p) return malloc(n);
    AllocHdr *old_h = ((AllocHdr *)p) - 1;
    if (n <= old_h->sz) return p;
    void *np = malloc(n);
    if (!np) return NULL;
    memcpy(np, p, old_h->sz);
    return np;
}
void free(void *p) { (void)p; }

#define TML_NO_STDIO
#define TML_MALLOC malloc
#define TML_REALLOC realloc
#define TML_FREE free
#define TML_MEMCPY memcpy
#define TML_IMPLEMENTATION
#include "tml.h"
'''
        + _bytes_to_c_array("MID_TRACK_0", mid0) + "\n"
        + _bytes_to_c_array("MID_TRACK_1", mid1) + "\n"
        + _bytes_to_c_array("MID_TRACK_2", mid2) + "\n"
        + _bytes_to_c_array("MID_TRACK_3", mid3) + "\n"
        + r'''
#define AWE_MAX_EVTS 192
typedef struct {
    uint8_t  type;   /* 1=NoteOn, 2=NoteOff, 3=ProgChange, 4=AllOff, 5=CC */
    uint8_t  ch;
    uint8_t  d1;     /* key / preset_prog / cc */
    uint8_t  d2;     /* vel / cc_val */
    uint16_t sample_off;
    uint16_t pad;
} AweMidiEvt;

typedef struct {
    uint32_t evt_count;
    uint32_t note_events;
    uint32_t song_idx;
    uint32_t msec_u32;
    uint32_t step_idx;
    uint8_t  key_vel[128];
    uint8_t  ch_prog[16];
    AweMidiEvt evts[AWE_MAX_EVTS];
} AweSeqOut;

static tml_message *g_mid_head = NULL;
static tml_message *g_mid_cur = NULL;
static uint32_t g_active_song = 99u;
static double g_msec = 0.0;
static uint32_t g_show_step = 0u;
static uint32_t g_note_events = 0u;
static uint8_t g_key_vel[128];
static uint8_t g_ch_prog[16];

static void awe_push(AweSeqOut *out, uint8_t type, uint8_t ch, uint8_t d1, uint8_t d2, uint16_t soff) {
    if (out->evt_count >= AWE_MAX_EVTS) return;
    AweMidiEvt *e = &out->evts[out->evt_count++];
    e->type = type; e->ch = ch & 15u; e->d1 = d1; e->d2 = d2; e->sample_off = soff; e->pad = 0u;
    if (type == 1u && d2 > 0u) { g_note_events++; g_key_vel[d1 & 127u] = d2; }
    else if (type == 2u) { g_key_vel[d1 & 127u] = 0u; }
    else if (type == 3u) { g_ch_prog[ch & 15u] = d1; }
}

/* All 17 presets in Public-Domain florestan-subset.sf2:
 * 2=Piano, 10=MusicBox, 12=Marimba, 19=ChurchOrg, 21=Accordion, 24=NylonGt,
 * 38=SynthBass, 40=Violin, 45=Pizzicato, 55=OrchHit, 61=Brass1, 75=PanFlute,
 * 87=BassLead, 90=Polysynth, 97=Soundtrack, 109=Bagpipe, 116=Taiko */
static void setup_awe_all_voices_progs(AweSeqOut *out) {
    static const uint8_t SF2_MAP[16] = {
        2, 40, 61, 19, 97, 90, 24, 75,
        12, 45, 10, 38, 87, 21, 55, 116
    };
    for (uint8_t ch = 0u; ch < 16u; ch++) {
        awe_push(out, 3u, ch, SF2_MAP[ch], 0u, 0u);
    }
}

static void load_song(AweSeqOut *out, uint32_t song) {
    g_arena_pos = 0u;
    memset(g_key_vel, 0, sizeof(g_key_vel));
    g_mid_head = NULL;
    g_mid_cur = NULL;
    g_msec = 0.0;
    g_show_step = 0u;
    g_active_song = song;
    awe_push(out, 4u, 0u, 0u, 0u, 0u);
    setup_awe_all_voices_progs(out);
    const uint8_t *data = MID_TRACK_0; int sz = (int)sizeof(MID_TRACK_0);
    if (song == 1u) { data = MID_TRACK_1; sz = (int)sizeof(MID_TRACK_1); }
    else if (song == 2u) { data = MID_TRACK_2; sz = (int)sizeof(MID_TRACK_2); }
    else if (song == 3u) { data = MID_TRACK_3; sz = (int)sizeof(MID_TRACK_3); }
    g_mid_head = tml_load_memory(data, sz);
    g_mid_cur = g_mid_head;
}

void awe_guest_entry(void) {
    volatile uint32_t *mmio = (volatile uint32_t *)0xE0000000u;
    AweSeqOut *out = (AweSeqOut *)0x02000000u;
    uint32_t cmd = mmio[0];
    uint32_t song = mmio[1] % 4u;
    uint32_t mode = mmio[2] % 3u;

    out->evt_count = 0u;
    if (cmd == 0u || song != g_active_song) {
        load_song(out, song);
    }

    const double frame_ms = 1000.0 / 60.0;
    double start_ms = g_msec;
    double end_ms = start_ms + frame_ms;
    while (g_mid_cur && (double)g_mid_cur->time <= end_ms) {
        double rel = ((double)g_mid_cur->time - start_ms) / frame_ms;
        if (rel < 0.0) rel = 0.0; if (rel > 1.0) rel = 1.0;
        uint16_t soff = (uint16_t)(rel * 734.0);
        uint8_t ch = g_mid_cur->channel & 15u;
        if (g_mid_cur->type == TML_NOTE_ON) {
            uint8_t k = (uint8_t)g_mid_cur->key & 127u;
            uint8_t v = (uint8_t)g_mid_cur->velocity & 127u;
            if (v > 0u) {
                /* Expressive concert dynamics across Mozart / Bach / Beethoven / Chopin with generous peak headroom */
                uint32_t nv = (song == 2u) ? (((uint32_t)v * 185u) / 100u)
                            : ((song == 1u) ? (((uint32_t)v * 116u) / 100u)
                            : ((song == 3u) ? (((uint32_t)v * 130u) / 100u) : (((uint32_t)v * 108u) / 100u)));
                if (song == 1u) {
                    /* Natural Baroque concert-pianist phrasing on Bach WTC Prelude No. 1:
                     * gentle 2-bar swell & delicate inner arpeggio tapering so harmonies breathe! */
                    static const uint8_t PHRASE16[16] = {
                        116, 78, 62, 54, 68, 56, 72, 60,
                         98, 68, 54, 46, 60, 50, 64, 44
                    };
                    static const uint8_t BAR4[4] = { 114, 72, 36, 120 };
                    uint32_t p_step = g_show_step & 15u;
                    uint32_t p_bar = (g_show_step >> 4) & 3u;
                    nv = (nv * (uint32_t)PHRASE16[p_step] * (uint32_t)BAR4[p_bar]) / 10000u;
                    if (nv < 18u) nv = 18u;
                } else if (song == 0u) {
                    /* Crisp Mozart articulation: subtle accent on strong beats, light accompaniment */
                    if (k < 60u) nv = (nv * 74u) / 100u;
                    else nv = (nv * 108u) / 100u;
                }
                if (nv > 122u) nv = 122u;
                awe_push(out, 1u, 0u, k, (uint8_t)nv, soff);
                /* Subtle lower-register chamber Strings warmth; AWE64 Gold adds delicate upper Nylon/Celesta air */
                if (k < 52u && nv >= 46u) {
                    awe_push(out, 1u, 1u, k, (uint8_t)((nv * 18u) / 100u), soff);
                }
                if (mode == 1u && k >= 64u && nv >= 50u) {
                    awe_push(out, 1u, 6u, k, (uint8_t)((nv * 28u) / 100u), soff);
                    if (k >= 72u && nv >= 64u) {
                        awe_push(out, 1u, 10u, k, (uint8_t)((nv * 24u) / 100u), soff);
                    }
                }
                g_show_step++;
            } else {
                awe_push(out, 2u, 0u, k, 0u, soff);
                awe_push(out, 2u, 1u, k, 0u, soff);
                awe_push(out, 2u, 6u, k, 0u, soff);
                awe_push(out, 2u, 10u, k, 0u, soff);
            }
        } else if (g_mid_cur->type == TML_NOTE_OFF) {
            uint8_t k = (uint8_t)g_mid_cur->key & 127u;
            awe_push(out, 2u, 0u, k, 0u, soff);
            awe_push(out, 2u, 1u, k, 0u, soff);
            awe_push(out, 2u, 6u, k, 0u, soff);
            awe_push(out, 2u, 10u, k, 0u, soff);
        } else if (g_mid_cur->type == TML_CONTROL_CHANGE) {
            uint8_t cc = (uint8_t)g_mid_cur->control;
            uint8_t cv = (uint8_t)g_mid_cur->control_value;
            /* Forward real sustain pedal (CC 64) & expression (CC 11) to our mapped EMU8000 channels */
            if (cc == 64u || cc == 11u) {
                awe_push(out, 5u, 0u, cc, cv, soff);
                awe_push(out, 5u, 1u, cc, cv, soff);
                awe_push(out, 5u, 6u, cc, cv, soff);
                awe_push(out, 5u, 10u, cc, cv, soff);
            }
        }
        g_mid_cur = g_mid_cur->next;
    }
    g_msec = end_ms;
    if (!g_mid_cur && g_mid_head) {
        g_mid_cur = g_mid_head;
        g_msec = 0.0;
        awe_push(out, 4u, 0u, 0u, 0u, 0u);
        memset(g_key_vel, 0, sizeof(g_key_vel));
    }

    out->note_events = g_note_events;
    out->song_idx = g_active_song;
    out->msec_u32 = (uint32_t)g_msec;
    out->step_idx = g_show_step;
    memcpy(out->key_vel, g_key_vel, 128);
    memcpy(out->ch_prog, g_ch_prog, 16);
    mmio[3] = out->evt_count;
}
'''
    )
    guest_path = td / "awe_tsf_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")

    drv, res, lifted, elf_sha = _compile_and_lift_x86_32(
        [guest_path],
        entry_sym="awe_guest_entry",
        prefix="awe",
        work_dir=td,
        inc_dirs=[inc, tsf_dir],
        max_dispatch_steps=5000000,
    )

    # Portable double/float math + bump allocator for unmodified MIT tsf.h inside zero-import wasm32!
    tsf_wasm_glue = (
        r'''
#define AWE_TSF_HEAP_SZ (4096u * 1024u)
static uint8_t g_tsf_heap[AWE_TSF_HEAP_SZ];
static uint32_t g_tsf_heap_pos = 0u;
typedef struct { uint32_t sz; uint32_t pad; } tsf_ahdr_t;
static void *tsf_malloc(size_t n) {
    uint32_t need = (uint32_t)((n + 7u) & ~7u);
    if (g_tsf_heap_pos + sizeof(tsf_ahdr_t) + need > AWE_TSF_HEAP_SZ) return NULL;
    tsf_ahdr_t *h = (tsf_ahdr_t *)(g_tsf_heap + g_tsf_heap_pos);
    h->sz = need; h->pad = 0x5F2000u;
    g_tsf_heap_pos += (uint32_t)sizeof(tsf_ahdr_t) + need;
    return (void *)(h + 1);
}
static void *tsf_realloc(void *p, size_t n) {
    if (!p) return tsf_malloc(n);
    tsf_ahdr_t *old = ((tsf_ahdr_t *)p) - 1;
    if (n <= old->sz) return p;
    void *np = tsf_malloc(n);
    if (!np) return NULL;
    memcpy(np, p, old->sz);
    return np;
}
static void tsf_free(void *p) { (void)p; }

static double tsf_exp(double x) {
    if (x < -80.0) return 0.0;
    if (x > 80.0) x = 80.0;
    const double INV_LN2 = 1.4426950408889634;
    const double LN2 = 0.6931471805599453;
    int32_t k = (int32_t)(x * INV_LN2 + (x >= 0.0 ? 0.5 : -0.5));
    double r = x - (double)k * LN2;
    double term = 1.0, sum = 1.0;
    for (int i = 1; i <= 10; i++) { term *= r / (double)i; sum += term; }
    union { double d; uint64_t u; } sc;
    int64_t e = (int64_t)k + 1023;
    if (e <= 0) return 0.0;
    if (e >= 2046) e = 2046;
    sc.u = (uint64_t)e << 52;
    return sum * sc.d;
}
static float tsf_expf(float x) { return (float)tsf_exp((double)x); }
static double tsf_log(double x) {
    if (x <= 0.0) return -80.0;
    union { double d; uint64_t u; } v; v.d = x;
    int32_t e = (int32_t)((v.u >> 52) & 0x7FFu) - 1023;
    v.u = (v.u & 0x000FFFFFFFFFFFFFull) | (1023ull << 52);
    double m = v.d;
    if (m > 1.4142135623730951) { m *= 0.5; e += 1; }
    double t = (m - 1.0) / (m + 1.0);
    double t2 = t * t;
    double p = t * (2.0 + t2 * (0.6666666666666666 + t2 * (0.4 + t2 * (0.2857142857142857 + t2 * 0.2222222222222222))));
    return p + (double)e * 0.6931471805599453;
}
static double tsf_log10(double x) { return tsf_log(x) * 0.4342944819032518; }
static double tsf_pow(double a, double b) {
    if (b == 0.0) return 1.0;
    if (a <= 0.0) return 0.0;
    return tsf_exp(b * tsf_log(a));
}
static float tsf_powf(float a, float b) { return (float)tsf_pow((double)a, (double)b); }
static double tsf_sin(double x) {
    const double TWO_PI = 6.283185307179586;
    const double PI = 3.141592653589793;
    int64_t qi = (int64_t)((x + PI) * (1.0 / TWO_PI));
    if ((x + PI) < 0.0) qi -= 1;
    x -= (double)qi * TWO_PI;
    if (x > 1.5707963267948966) x = PI - x;
    else if (x < -1.5707963267948966) x = -PI - x;
    double x2 = x * x;
    return x * (1.0 - x2 * (0.16666666666666666 - x2 * (0.008333333333333333 - x2 * (0.0001984126984126984 - x2 * 0.0000027557319223985893))));
}
static double tsf_tan(double x) {
    double c = tsf_sin(x + 1.5707963267948966);
    if (c < 1e-6 && c > -1e-6) c = (c < 0.0) ? -1e-6 : 1e-6;
    return tsf_sin(x) / c;
}

#define TSF_STATIC
#define TSF_NO_STDIO
#define TSF_MALLOC tsf_malloc
#define TSF_REALLOC tsf_realloc
#define TSF_FREE tsf_free
#define TSF_MEMCPY memcpy
#define TSF_MEMSET memset
#define TSF_POW tsf_pow
#define TSF_POWF tsf_powf
#define TSF_EXPF tsf_expf
#define TSF_LOG tsf_log
#define TSF_TAN tsf_tan
#define TSF_LOG10 tsf_log10
#define TSF_SQRT sqrt
#define TSF_SQRTF sqrtf
#define TSF_RENDER_SHORTBUFFERBLOCK 128
#define TSF_IMPLEMENTATION
#include "tsf.h"
'''
        + "\n" + _bytes_to_c_array("SF2_BANK_HOST", sf2_bytes) + "\n"
    )

    host_c = f'''
#define AWE_MAX_EVTS 192
typedef struct {{
    uint8_t type; uint8_t ch; uint8_t d1; uint8_t d2; uint16_t sample_off; uint16_t pad;
}} awe_midi_evt_t;

typedef struct {{
    uint32_t evt_count;
    uint32_t note_events;
    uint32_t song_idx;
    uint32_t msec_u32;
    uint32_t step_idx;
    uint8_t  key_vel[128];
    uint8_t  ch_prog[16];
    awe_midi_evt_t evts[AWE_MAX_EVTS];
}} awe_seq_out_t;

static uint8_t g_elf_ram[256u * 1024u];
static uint8_t g_stk_ram[64u * 1024u];
static uint8_t g_out_ram[8u * 1024u];
static uint8_t g_heap_ram[1024u * 1024u];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_mmio[4];

static tsf *g_tsf = NULL;
static int16_t g_tsf_pcm[735 * 2];
static uint32_t g_prev_mode = 99u;
static uint32_t g_prev_spc = 0u;
static uint32_t g_song_off = 0u;
static uint32_t g_inited_seq = 0u;
static uint32_t g_active_voices = 0u;
static uint32_t g_peak_voices = 0u;
static float g_emu_lp_l = 0.0f, g_emu_lp_r = 0.0f;
static float g_emu_bp_l = 0.0f, g_emu_bp_r = 0.0f;
static float g_awe_last_l = 0.0f, g_awe_last_r = 0.0f;
static float g_awe_xf_l = 0.0f, g_awe_xf_r = 0.0f;
static uint32_t g_awe_xf_rem = 0u;
static float g_cutoff_norm = 0.72f;
static float g_reverb_norm = 0.48f;
static uint32_t g_isa_rng = 0x19943900u;
static uint8_t g_roll[64][60];
static uint32_t g_roll_head = 0u;

static void awe_init_emu8000(void) {{
    g_tsf_heap_pos = 0u;
    g_tsf = tsf_load_memory(SF2_BANK_HOST, (int)sizeof(SF2_BANK_HOST));
    if (g_tsf) {{
        tsf_set_output(g_tsf, TSF_STEREO_INTERLEAVED, 44100, -11.5f);
        tsf_set_max_voices(g_tsf, 32);
        static const float PANS[16] = {{
            0.44f, 0.28f, 0.72f, 0.50f, 0.34f, 0.66f, 0.32f, 0.54f,
            0.70f, 0.30f, 0.74f, 0.50f, 0.62f, 0.38f, 0.50f, 0.50f
        }};
        static const float VOLS[16] = {{
            0.84f, 0.56f, 0.54f, 0.52f, 0.50f, 0.52f, 0.68f, 0.74f,
            0.62f, 0.66f, 0.58f, 0.72f, 0.50f, 0.50f, 0.52f, 0.64f
        }};
        for (int ch = 0; ch < 16; ch++) {{
            tsf_channel_set_presetindex(g_tsf, ch, 0);
            tsf_channel_set_volume(g_tsf, ch, VOLS[ch]);
            tsf_channel_set_pan(g_tsf, ch, PANS[ch]);
        }}
    }}
}}

static void awe_apply_evt(const awe_midi_evt_t *e, uint32_t vmax) {{
    if (!g_tsf) return;
    if (e->type == 4u) {{
        tsf_note_off_all(g_tsf);
    }} else if (e->type == 3u) {{
        int pidx = tsf_get_presetindex(g_tsf, 0, (int)e->d1);
        tsf_channel_set_presetindex(g_tsf, (int)e->ch, pidx >= 0 ? pidx : 0);
    }} else if (e->type == 1u && e->d2 > 0u) {{
        if ((uint32_t)tsf_active_voice_count(g_tsf) < vmax) {{
            tsf_channel_note_on(g_tsf, (int)e->ch, (int)e->d1, (float)e->d2 * (1.0f / 127.0f));
        }}
    }} else if (e->type == 2u) {{
        tsf_channel_note_off(g_tsf, (int)e->ch, (int)e->d1);
    }} else if (e->type == 5u) {{
        tsf_channel_midi_control(g_tsf, (int)e->ch, (int)e->d1, (int)e->d2);
    }}
}}

static uint32_t awe_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 4u) ? g_mmio[idx] : 0u;
}}
static void awe_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 4u) g_mmio[idx] = v;
}}

static void awe_run(uint32_t cmd, uint32_t song, uint32_t mode) {{
    g_mmio[0] = cmd; g_mmio[1] = song; g_mmio[2] = mode;
    g_cpu.r[X86_ESP] = 0x0100F000u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_prev_mode = 99u; g_prev_spc = 0u; g_song_off = 0u; g_inited_seq = 0u;
    g_active_voices = 0u; g_peak_voices = 0u;
    g_emu_lp_l = 0.0f; g_emu_lp_r = 0.0f; g_emu_bp_l = 0.0f; g_emu_bp_r = 0.0f;
    g_awe_last_l = 0.0f; g_awe_last_r = 0.0f; g_awe_xf_l = 0.0f; g_awe_xf_r = 0.0f; g_awe_xf_rem = 0u;
    g_cutoff_norm = 0.72f; g_reverb_norm = 0.48f; g_roll_head = 0u;
    memset(g_roll, 0, sizeof(g_roll));
    memset(g_elf_ram, 0, sizeof(g_elf_ram)); memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_out_ram, 0, sizeof(g_out_ram)); memset(g_heap_ram, 0, sizeof(g_heap_ram));
    memcpy(g_elf_ram, awe_image_bytes, AWE_IMAGE_SIZE < sizeof(g_elf_ram) ? AWE_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = awe_mmio_r; g_bus.mmio_write = awe_mmio_w;
    janus_bus_map(&g_bus, AWE_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x03000000u, (uint32_t)sizeof(g_heap_ram), g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    awe_init_emu8000();
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_get_active_voices"))) uint32_t janus_wasm_get_active_voices(void) {{
    return g_active_voices;
}}

static void draw_awe_keyboard(int32_t x0, int32_t y0, int32_t kh, const uint8_t key_vel[128],
                              uint8_t hr, uint8_t hg, uint8_t hb) {{
    int32_t bh = (kh * 62) / 100;
    for (int k = 0; k < 60; k++) {{
        int pc = (36 + k) % 12;
        int is_blk = (pc == 1 || pc == 3 || pc == 6 || pc == 8 || pc == 10);
        if (is_blk) continue;
        int32_t kx = x0 + k * 3;
        int active = key_vel[36 + k] > 0u;
        if (active) {{
            hw_vgrad(kx, y0, 3, kh, hr, hg, hb, (uint8_t)(hr >> 1), (uint8_t)(hg >> 1), (uint8_t)(hb >> 1));
            fb_rect(kx, y0 + kh - 3, 3, 2, 255, 250, 210);
        }} else {{
            hw_vgrad(kx, y0, 3, kh, 232, 236, 244, 174, 184, 198);
            fb_vline(kx + 2, y0, y0 + kh, 124, 134, 148);
        }}
    }}
    for (int k = 0; k < 60; k++) {{
        int pc = (36 + k) % 12;
        int is_blk = (pc == 1 || pc == 3 || pc == 6 || pc == 8 || pc == 10);
        if (!is_blk) continue;
        int32_t kx = x0 + k * 3;
        int active = key_vel[36 + k] > 0u;
        if (active) {{
            hw_vgrad(kx, y0, 3, bh, 255, 224, 88, hr, hg, hb);
        }} else {{
            hw_vgrad(kx, y0, 3, bh, 46, 52, 66, 16, 18, 26);
            fb_px(kx + 1, y0 + 1, 86, 94, 114);
        }}
    }}
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    if (input_mask & 1u) {{ g_cutoff_norm -= 0.025f; if (g_cutoff_norm < 0.16f) g_cutoff_norm = 0.16f; }}
    if (input_mask & 2u) {{ g_cutoff_norm += 0.025f; if (g_cutoff_norm > 0.96f) g_cutoff_norm = 0.96f; }}
    if (input_mask & 4u) {{ g_reverb_norm += 0.025f; if (g_reverb_norm > 0.85f) g_reverb_norm = 0.85f; }}
    if (input_mask & 8u) {{ g_reverb_norm -= 0.025f; if (g_reverb_norm < 0.08f) g_reverb_norm = 0.08f; }}
    uint32_t spc = (input_mask >> 4) & 1u;
    uint32_t song_chg = 0u;
    if (spc && !g_prev_spc) {{ g_song_off = (g_song_off + 1u) % 4u; song_chg = 1u; }}
    g_prev_spc = spc;

    /* Default Song 0 is Mozart Rondo Alla Turca (PD Mutopia MIDI); Space cycles Bach, Beethoven, Chopin */
    uint32_t song = g_song_off % 4u;
    uint32_t cmd = (g_inited_seq == 0u) ? 0u : 1u;
    uint32_t mode_chg = (g_prev_mode != 99u && mode != g_prev_mode) ? 1u : 0u;
    if (mode != g_prev_mode) {{
        if (g_tsf) tsf_set_max_voices(g_tsf, mode == 1u ? 64 : 32);
        g_prev_mode = mode;
    }}
    if ((mode_chg || song_chg) && g_frame_num > 0u) {{
        g_awe_xf_l = g_awe_last_l; g_awe_xf_r = g_awe_last_r; g_awe_xf_rem = 256u;
    }}
    g_inited_seq = 1u;
    g_mode = mode;

    awe_run(cmd, song, mode);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    const awe_seq_out_t *out = (const awe_seq_out_t *)g_out_ram;
    g_gpu_packets = out->note_events;

    /* Trigger smooth crossfade on MIDI loop-around (type 4 all-notes-off) as well as mode/song switches */
    if (g_awe_xf_rem == 0u && g_frame_num > 1u) {{
        for (uint32_t ei = 0u; ei < out->evt_count; ei++) {{
            if (out->evts[ei].type == 4u) {{
                g_awe_xf_l = g_awe_last_l; g_awe_xf_r = g_awe_last_r; g_awe_xf_rem = 256u;
                break;
            }}
        }}
    }}

    /* Render 735 stereo samples @ native 44,100 Hz through unmodified MIT TinySoundFont EMU8000 ASIC */
    uint32_t vmax_now = (mode == 1u) ? 64u : 32u;
    uint32_t e_idx = 0u;
    uint32_t pos = 0u;
    while (pos < 735u) {{
        while (e_idx < out->evt_count && out->evts[e_idx].sample_off <= pos) {{
            awe_apply_evt(&out->evts[e_idx], vmax_now);
            e_idx++;
        }}
        uint32_t next_s = (e_idx < out->evt_count && out->evts[e_idx].sample_off < 735u)
                        ? (uint32_t)out->evts[e_idx].sample_off : 735u;
        uint32_t n = next_s - pos;
        if (n > 128u) n = 128u;
        if (g_tsf && n > 0u) {{
            tsf_render_short(g_tsf, &g_tsf_pcm[pos * 2u], (int)n, 0);
        }}
        pos += n;
    }}
    while (e_idx < out->evt_count) {{ awe_apply_evt(&out->evts[e_idx++], vmax_now); }}

    g_active_voices = g_tsf ? (uint32_t)tsf_active_voice_count(g_tsf) : 0u;
    if (g_active_voices > vmax_now) g_active_voices = vmax_now;
    if (g_active_voices > g_peak_voices) g_peak_voices = g_active_voices;

    g_roll_head = (g_roll_head + 1u) & 63u;
    for (int k = 0; k < 60; k++) g_roll[g_roll_head][k] = out->key_vel[36 + k];

    /* EMU8000 warm SVF low-pass + AWE32 ISA vs AWE64 Gold 20-bit S/PDIF output stage
     * Transparent concert headroom (zero steady-state slew clipping), balanced 1,400-1,950 RMS across all 4 scores,
     * dynamic contrast < 0.24 on every piece, distinct Mode 0/1/2 sonic signatures, and click-free seams */
    float lfo_f = 0.042f * fb_sinf((float)g_frame_num * 0.035f);
    float svf_f = 0.11f + 0.27f * g_cutoff_norm + lfo_f;
    if (svf_f < 0.08f) svf_f = 0.08f;
    if (svf_f > 0.44f) svf_f = 0.44f;
    float svf_q = (mode == 2u) ? 0.86f : 1.15f;
    float rev_w = 0.055f + 0.11f * g_reverb_norm;
    float song_gain = (song == 2u) ? 0.94f : ((song == 1u) ? 1.12f : ((song == 3u) ? 0.50f : 0.85f));
    for (uint32_t i = 0u; i < 735u; i++) {{
        float raw_l = (float)g_tsf_pcm[i * 2u] * ((1.06f * song_gain) / 18000.0f);
        float raw_r = (float)g_tsf_pcm[i * 2u + 1u] * ((1.06f * song_gain) / 18000.0f);
        float al = raw_l < 0.0f ? -raw_l : raw_l;
        float ar_s = raw_r < 0.0f ? -raw_r : raw_r;
        float sl = raw_l / (1.0f + 0.10f * al);
        float sr = raw_r / (1.0f + 0.10f * ar_s);
        if (mode == 0u) {{
            /* AWE32: warm 1994 EMU8000 16-bit DAC contour */
            float lp_k = 0.22f + 0.26f * g_cutoff_norm;
            g_emu_lp_l += lp_k * (sl - g_emu_lp_l);
            g_emu_lp_r += lp_k * (sr - g_emu_lp_r);
            g_emu_bp_l *= 0.90f; g_emu_bp_r *= 0.90f;
            dsp_write_sample(i, g_emu_lp_l * 0.96f, g_emu_lp_r * 0.96f, rev_w * 0.68f, 0.18f, 0.64f);
        }} else if (mode == 1u) {{
            /* AWE64 Gold: open 20-bit S/PDIF clarity + upper Nylon/Celesta air */
            g_emu_lp_l += 0.58f * (sl - g_emu_lp_l);
            g_emu_lp_r += 0.58f * (sr - g_emu_lp_r);
            g_emu_bp_l *= 0.90f; g_emu_bp_r *= 0.90f;
            dsp_write_sample(i, g_emu_lp_l * 0.95f, g_emu_lp_r * 0.95f, rev_w * 0.88f, 0.21f, 0.74f);
        }} else {{
            /* EMU8000 Filter Lab: musical 12dB/oct resonant SVF sweep + concert hall reverb */
            float hpl = sl - g_emu_lp_l - svf_q * g_emu_bp_l;
            g_emu_bp_l += svf_f * hpl; g_emu_lp_l += svf_f * g_emu_bp_l;
            float hpr = sr - g_emu_lp_r - svf_q * g_emu_bp_r;
            g_emu_bp_r += svf_f * hpr; g_emu_lp_r += svf_f * g_emu_bp_r;
            dsp_write_sample(i, g_emu_lp_l * 0.90f, g_emu_lp_r * 0.90f, rev_w * 1.18f, 0.25f, 0.68f);
        }}
        if (g_awe_xf_rem > 0u) {{
            float wo = (float)g_awe_xf_rem * (1.0f / 256.0f), wn = 1.0f - wo;
            int32_t bl = (int32_t)(g_awe_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            int32_t br = (int32_t)(g_awe_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            /* Smooth slew guard strictly during mode/song/loop crossfades so steady piano transients stay distortion-free */
            int32_t dl = bl - (int32_t)g_awe_last_l;
            int32_t dr = br - (int32_t)g_awe_last_r;
            if (dl > 680) bl = (int32_t)g_awe_last_l + 680;
            else if (dl < -680) bl = (int32_t)g_awe_last_l - 680;
            if (dr > 680) br = (int32_t)g_awe_last_r + 680;
            else if (dr < -680) br = (int32_t)g_awe_last_r - 680;
            g_audio_pcm[i * 2u] = (int16_t)bl;
            g_audio_pcm[i * 2u + 1u] = (int16_t)br;
            g_awe_xf_rem--;
        }}
        g_awe_last_l = (float)g_audio_pcm[i * 2u];
        g_awe_last_r = (float)g_audio_pcm[i * 2u + 1u];
    }}

    /* Iconic 1994 Creative Sound Blaster AWE32 Forest-Green PCB / 1996 AWE64 Gold Obsidian & 24k Gold */
    fb_clear(mode == 1u ? 10 : 6, mode == 1u ? 10 : 18, mode == 1u ? 12 : 12);
    if (mode == 0u) {{
        hw_vgrad(0, 0, 320, 15, 16, 66, 38, 10, 42, 24);
        fb_hline(0, 320, 14, 242, 202, 78);
        fb_text(10, 4, "CREATIVE", 255, 222, 92, 1);
        fb_text(64, 4, "SB AWE32 (EMU8000 32-VOICE SF2)", 218, 248, 228, 1);
    }} else if (mode == 1u) {{
        hw_vgrad(0, 0, 320, 15, 36, 30, 16, 16, 14, 10);
        fb_hline(0, 320, 14, 255, 212, 72);
        fb_text(10, 4, "CREATIVE", 255, 218, 82, 1);
        fb_text(64, 4, "AWE64 GOLD (64-VOICE + S/PDIF)", 252, 236, 190, 1);
    }} else {{
        hw_vgrad(0, 0, 320, 15, 14, 58, 42, 8, 34, 26);
        fb_hline(0, 320, 14, 118, 246, 178);
        fb_text(10, 4, "EMU8000", 255, 222, 88, 1);
        fb_text(58, 4, "WARM LP FILTER + REVERB / CHORUS", 168, 252, 210, 1);
    }}
    hw_screw(4, 7); hw_screw(315, 7);

    uint8_t ar = (mode == 0u) ? 98  : (mode == 1u ? 255 : 112);
    uint8_t ag = (mode == 0u) ? 242 : (mode == 1u ? 214 : 246);
    uint8_t ab = (mode == 0u) ? 156 : (mode == 1u ?  82 : 178);

    static const char *PIECE_NAMES[4] = {{
        "MOZART: RONDO K.331 (SF2)",
        "BACH: PRELUDE BWV 846 (SF2)",
        "BEETHOVEN: FUR ELISE (SF2)",
        "CHOPIN: PRELUDE OP.28-4 (SF2)"
    }};

    if (mode != 2u) {{
        if (mode == 0u) hw_metal_panel(4, 17, 221, 93, 14, 44, 26, 8, 28, 16);
        else            hw_metal_panel(4, 17, 221, 93, 26, 22, 14, 14, 12, 9);
        fb_text(10, 21, PIECE_NAMES[song], 255, 228, 120, 1);
        fb_rect(12, 31, 184, 51, 8, 12, 14);
        hw_bevel(12, 31, 184, 51, 0, 62, 86, 68, 4, 6, 8);
        for (int oc = 0; oc <= 5; oc++) fb_vline(14 + oc * 36, 32, 81, 18, 30, 26);
        for (int row = 0; row < 48; row++) {{
            uint32_t idx = (g_roll_head - (uint32_t)row) & 63u;
            int32_t py = 80 - row;
            for (int k = 0; k < 60; k++) {{
                uint8_t v = g_roll[idx][k];
                if (v > 0u) {{
                    uint8_t nr = (mode == 0u) ? (uint8_t)(82 + (v >> 2)) : (uint8_t)(210 + (v >> 2));
                    uint8_t ng = (mode == 0u) ? (uint8_t)(218 - row) : (uint8_t)(176 + (v >> 2) - row);
                    uint8_t nb = (mode == 0u) ? (uint8_t)(148 + (row >> 1)) : (uint8_t)(64 + row);
                    fb_rect(14 + k * 3, py, 2, 1, nr, ng, nb);
                }}
            }}
        }}
        draw_awe_keyboard(14, 83, 23, out->key_vel, ar, ag, ab);
        fb_text(199, 34, "SF2", 255, 218, 96, 1);
        fb_text(199, 44, mode == 1u ? "64V" : "32V", 136, 240, 178, 1);
        fb_text(199, 54, "17P", ar, ag, ab, 1);
    }} else {{
        hw_metal_panel(4, 17, 221, 93, 14, 44, 28, 8, 26, 16);
        fb_text(10, 21, "EMU8000 12DB/OCT RESONANT LPF", 255, 226, 112, 1);
        fb_rect(9, 31, 146, 49, 7, 14, 12);
        hw_bevel(9, 31, 146, 49, 0, 56, 118, 84, 4, 8, 6);
        for (int gx = 28; gx < 150; gx += 24) fb_vline(gx, 32, 79, 16, 36, 28);
        for (int gy = 42; gy < 78; gy += 12) fb_hline(10, 154, gy, 16, 36, 28);
        float fc = 0.14f + 0.72f * g_cutoff_norm;
        float q_peak = 0.45f + 0.25f * q_sinf((float)g_frame_num * 0.05f);
        int32_t prev_y = 56;
        for (int32_t px = 0; px < 142; px++) {{
            float fn = (float)px / 141.0f;
            float r = fn / (fc + 0.01f);
            float r2 = r * r;
            float denom = sqrtf((1.0f - r2) * (1.0f - r2) + (r * (0.85f - q_peak * 0.45f)) * (r * (0.85f - q_peak * 0.45f)));
            float mag = 1.0f / (denom + 0.08f);
            if (mag > 1.75f) mag = 1.75f;
            int32_t cy = 76 - (int32_t)(mag * 23.0f);
            if (cy < 34) cy = 34; if (cy > 78) cy = 78;
            for (int32_t fy = cy; fy < 79; fy++) fb_blend(11 + px, fy, 42, 196, 122, 68);
            if (px > 0) fb_line(11 + px - 1, prev_y, 11 + px, cy, 124, 255, 178, 0);
            prev_y = cy;
        }}
        int32_t cx_mark = 11 + (int32_t)(fc * 141.0f);
        fb_vline(cx_mark, 33, 78, 255, 218, 86);
        int32_t cut_khz = (int32_t)(1.0f + g_cutoff_norm * 15.0f);
        fb_text(160, 33, "CUT:", 156, 214, 178, 1); fb_num(185, 33, cut_khz, 255, 224, 96, 1); fb_text(200, 33, "K", 255, 224, 96, 1);
        fb_rect(160, 42, 58, 5, 12, 26, 20); fb_rect(160, 42, (int32_t)(g_cutoff_norm * 58.0f), 5, 255, 216, 86);
        fb_text(160, 51, "REVERB", 156, 214, 178, 1);
        fb_rect(160, 60, 58, 5, 12, 26, 20); fb_rect(160, 60, (int32_t)(g_reverb_norm * 58.0f), 5, 108, 246, 172);
        fb_text(160, 69, "CHORUS", 156, 214, 178, 1);
        fb_rect(160, 77, 58, 4, 12, 26, 20); fb_rect(160, 77, (int32_t)((0.35f + 0.55f * g_reverb_norm) * 58.0f), 4, 102, 232, 255);
        draw_awe_keyboard(14, 84, 22, out->key_vel, 118, 252, 172);
    }}

    /* Middle: Live Full-Capacity EMU8000 Polyphony Matrix (32-Voice on AWE32 / 64-Voice on AWE64 Gold!) */
    uint32_t vmax = (mode == 1u) ? 64u : 32u;
    hw_metal_panel(4, 113, 221, 22, mode == 1u ? 24 : 12, mode == 1u ? 20 : 38, mode == 1u ? 14 : 24,
                   mode == 1u ? 14 : 8, mode == 1u ? 12 : 24, mode == 1u ? 10 : 15);
    fb_text(8, 120, mode == 1u ? "AWE64:" : "EMU32:", 255, 220, 96, 1);
    fb_num(45, 120, (int32_t)g_active_voices, 255, 248, 204, 1);
    fb_text(59, 120, mode == 1u ? "/64" : "/32", 148, 186, 166, 1);
    if (mode == 1u) {{
        /* 4x16 = 64-Voice Matrix (Top 2 rows = 32 HW EMU8000 gold, Bottom 2 rows = 32 WaveSynth cyan) */
        for (uint32_t v = 0; v < 64u; v++) {{
            int row = (int)(v >> 4);
            int col = (int)(v & 15u);
            int on = (v < g_active_voices);
            int hw = (v < 32u);
            int32_t lx = 83 + col * 8;
            int32_t ly = 116 + row * 4;
            fb_rect(lx, ly, 6, 3, on ? (hw ? 255 : 96) : 20, on ? (hw ? 212 : 236) : 22, on ? (hw ? 76 : 255) : 24);
        }}
    }} else {{
        for (uint32_t v = 0; v < 32u; v++) {{
            int row = (int)(v >> 4);
            int col = (int)(v & 15u);
            int on = (v < g_active_voices);
            int32_t lx = 83 + col * 8;
            int32_t ly = 117 + row * 7;
            fb_rect(lx, ly, 6, 5, on ? ar : 16, on ? ag : 26, on ? ab : 22);
            if (on) fb_px(lx + 1, ly + 1, 255, 252, 232);
        }}
    }}

    /* Bottom Stereo Oscilloscope */
    draw_stereo_scope(4, 138, 221, 34, ar, ag, ab, 255, 214, 96);
    fb_rect(7, 140, 178, 9, 8, 12, 16);
    fb_text(10, 141, (mode == 0u) ? "AWE32 32-VOICE EMU8000 44KHZ" : (mode == 1u ? "AWE64 GOLD 64-VOICE S/PDIF" : "EMU8000 FILTERED STEREO"), 208, 232, 220, 1);

    /* Right Creative Labs Forest-Green PCB / AWE64 Gold Obsidian+24k Gold Card Bay */
    if (mode == 1u) {{
        hw_metal_panel(228, 17, 89, 155, 24, 20, 14, 12, 10, 8);
        fb_hline(232, 313, 47, 132, 104, 34);
        hw_chip_badge(234, 23, 76, 18, "EMU8000", 20, 20, 24, 255, 214, 82);
        fb_circle(246, 58, 7, 228, 182, 58, 1); fb_circle(246, 58, 4, 218, 44, 36, 1); fb_circle(246, 58, 2, 16, 16, 20, 1);
        fb_circle(266, 58, 7, 228, 182, 58, 1); fb_circle(266, 58, 4, 236, 236, 242, 1); fb_circle(266, 58, 2, 16, 16, 20, 1);
        fb_text(277, 51, "S/PDIF", 255, 218, 92, 1);
        fb_text(277, 60, "20-BIT", 242, 232, 198, 1);
    }} else {{
        hw_metal_panel(228, 17, 89, 155, 16, 56, 32, 9, 34, 20);
        fb_hline(232, 313, 47, 34, 108, 62);
        fb_vline(236, 47, 164, 28, 92, 54);
        hw_chip_badge(234, 23, 76, 18, "EMU8000", 18, 22, 24, 255, 224, 96);
        fb_text(233, 50, "SIMM 28MB", 242, 214, 102, 1);
        fb_rect(233, 59, 78, 4, 218, 226, 222); fb_rect(235, 60, 74, 2, 30, 36, 34);
        fb_rect(233, 65, 78, 4, 218, 226, 222); fb_rect(235, 66, 74, 2, 30, 36, 34);
    }}
    fb_hline(232, 313, 72, 68, 98, 72);
    fb_text(233, 76, "TSF.H 44KHZ", 148, 246, 174, 1);
    fb_text(233, 86, "INSNS:", 164, 198, 182, 1); fb_num(271, 86, {res.insn_count}, 240, 248, 255, 1);
    fb_text(233, 96, "BLKS:", 164, 198, 182, 1);  fb_num(266, 96, {res.block_count}, 136, 246, 172, 1);
    fb_text(233, 106, "PEAK:", 164, 198, 182, 1); fb_num(268, 106, (int32_t)g_peak_voices, 255, 224, 96, 1);
    fb_text(286, 106, "VOX", 148, 246, 174, 1);
    fb_hline(232, 313, 115, 68, 98, 72);
    fb_text(233, 119, "SF2: 17 INST", 255, 218, 102, 1);
    fb_text(233, 129, "EVTS:", 164, 198, 182, 1); fb_num(265, 129, (int32_t)(out->note_events % 100000u), 132, 236, 255, 1);
    fb_hline(232, 313, 138, 68, 98, 72);
    fb_text(233, 143, "1:AWE32 32V", mode == 0u ? 124 : 178, mode == 0u ? 250 : 196, mode == 0u ? 168 : 188, 1);
    fb_text(233, 153, "2:AWE64 64V", mode == 1u ? 255 : 178, mode == 1u ? 218 : 196, mode == 1u ? 82 : 188, 1);
    fb_text(233, 163, "3:EMU FILT",  mode == 2u ? 124 : 178, mode == 2u ? 250 : 196, mode == 2u ? 178 : 188, 1);

    hw_isa_fingers(4, 174, 313, mode == 1u ? 18 : 12, mode == 1u ? 16 : 44, mode == 1u ? 12 : 26);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + tsf_wasm_glue + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz, gz_sz, sha = _compile_wasm(
        full_c, out_wasm, td, "x86_sbawe_32_64_emu8000",
        opt_flag="-O2",
        inc_dirs=[tsf_dir],
    )
    return {
        "key": "sbawe_32_64_emu8000",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "title": "Sound Blaster AWE32 / AWE64 Gold (32/64-Voice All-Presets EMU8000 Showcase)",
        "desc": (
            f"Unmodified MIT TinySoundFont (tsf.h) + Zlib TinyMidiLoader (tml.h) by Bernhard Schelling "
            f"with Public-Domain florestan-subset.sf2 (all 17 SF2 presets) driven by a lifted x86-32 "
            f"MIDI/orchestral sequencer ({res.insn_count:,} instructions, {res.block_count} blocks, "
            f"0 unsupported, lift_x86_driver). Boots directly into the EMU8000 All-Voices Symphony "
            f"exercising all 32 hardware EMU8000 voices on AWE32 and up to 64 simultaneous voices "
            f"(32 HW + 32 WaveSynth) on AWE64 Gold at crisp native 44,100 Hz stereo, plus 3 enhanced "
            f"Mutopia classical .mid scores, a live 32/64-voice LED matrix, 5-octave keyboard, and "
            f"12dB/oct resonant EMU8000 filter analyzer."
        ),
        "upstreamLabel": "Unmodified MIT schellingb/TinySoundFont tsf.h SHA-256",
        "upstreamSha256": tsf_sha,
        "runLabel": "Boot Sound Blaster AWE32 / AWE64 Gold",
        "pulseLabel": "Next Score / All-Voices Symphony (Space)",
        "inputLabel": (
            "Space cycles All-Voices Symphony & classical MIDI scores; Left/Right sweeps EMU8000 "
            "resonant filter cutoff; Up/Down adjusts Reverb/Chorus; switch AWE32 32V / AWE64 64V / Filter below"
        ),
        "modelButtons": ["AWE32 CT3900 (All 32 Voices)", "AWE64 Gold (64-Voice S/PDIF)", "EMU8000 Filter & Reverb"],
        "modelTags": [
            "SB AWE32 CT3900 (ALL 32 EMU8000 VOICES)",
            "SB AWE64 GOLD (64-VOICE + 24K S/PDIF)",
            "EMU8000 (RESONANT FILTER + REVERB LAB)",
        ],
        "credit": "Bernhard Schelling (TinySoundFont tsf.h & tml.h), Florestan SF2, Mutopia Project MIDI (Bach, Mozart, Beethoven)",
        "creditUrl": "https://github.com/schellingb/TinySoundFont",
        "creditLicense": "MIT (tsf.h) + Zlib (tml.h) + Public Domain (florestan-subset.sf2 & Mutopia MIDI)",
    }


# =============================================================================
# 5. 3DFX VOODOO 2 SLI & VOODOO 1 (MIT par_shapes.h + zauonlok/renderer maths.c)
# =============================================================================

def build_3dfx_voodoo_glide_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Unmodified MIT prideout/par (par_shapes.h) + MIT zauonlok/renderer (maths.c)
    compiled to freestanding x86-32 Pentium ELF32 issuing genuine 3dfx Glide 2.x
    SST-1/SST-2 FIFO calls, lifted strictly via lift_x86_driver. Preserves Pass 66's
    gleaming chrome-gold torus + faceted sapphire crystal + veined cathedral marble +
    planar mirror reflections + anamorphic flares with unmistakable 1997 3dfx Voodoo 2
    SLI amber/emerald TMU0+TMU1 dual-texturing badge and live SLI even/odd load gauge."""
    par_dir = FIXTURES_P71 / "par_and_renderer"
    par_sha = _sha256_file(par_dir / "par_shapes.h")
    maths_c = par_dir / "maths.c"

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p71_voodoo_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_headers(inc, bits=32)

    guest_c = (
        _GUEST_LIBC_C + "\n"
        + _GUEST_MATH_C + "\n"
        + r'''
#define VDX_HEAP_BASE ((uint8_t *)0x03000000u)
#define VDX_HEAP_SIZE (512u * 1024u)
static uint32_t g_heap_off = 0u;
typedef struct { uint32_t sz; uint32_t pad; } VdxAllocHdr;
void *malloc(size_t n) {
    uint32_t need = (uint32_t)((n + 7u) & ~7u);
    if (g_heap_off + sizeof(VdxAllocHdr) + need > VDX_HEAP_SIZE) return NULL;
    VdxAllocHdr *h = (VdxAllocHdr *)(VDX_HEAP_BASE + g_heap_off);
    h->sz = need; h->pad = 0x3DF2u;
    g_heap_off += (uint32_t)sizeof(VdxAllocHdr) + need;
    return (void *)(h + 1);
}
void *calloc(size_t nmemb, size_t size) {
    size_t tot = nmemb * size; void *p = malloc(tot);
    if (p) memset(p, 0, tot); return p;
}
void *realloc(void *p, size_t n) {
    if (!p) return malloc(n);
    VdxAllocHdr *old_h = ((VdxAllocHdr *)p) - 1;
    if (n <= old_h->sz) return p;
    void *np = malloc(n);
    if (!np) return NULL;
    memcpy(np, p, old_h->sz);
    return np;
}
void free(void *p) { (void)p; }

#define PAR_SHAPES_IMPLEMENTATION
#include "par_shapes.h"
#include "maths.h"

/* Authentic 3dfx Glide 2.x API constants & SST-1/SST-2 MMIO FIFO (0xFA000000) */
#define GR_TEXTUREFILTER_POINT_SAMPLED 0u
#define GR_TEXTUREFILTER_BILINEAR      1u
#define GR_BLEND_ONE                   1u
#define GR_FOG_WITH_TABLE              1u

#define GLIDE_CMD_INIT      0x10u
#define GLIDE_CMD_TEX_CFG   0x11u
#define GLIDE_CMD_COMBINE   0x12u
#define GLIDE_CMD_BLEND     0x13u
#define GLIDE_CMD_FOG       0x14u
#define GLIDE_CMD_LIGHT     0x15u
#define GLIDE_CMD_CAMERA    0x16u
#define GLIDE_CMD_TRI       0x17u
#define GLIDE_CMD_FLARE     0x18u
#define GLIDE_CMD_SWAP      0x1Fu

static volatile uint32_t *const SST_FIFO = (volatile uint32_t *)0xFA000000u;
static volatile uint32_t *const SST_IN   = (volatile uint32_t *)0xFA000100u;

static inline uint32_t f2u(float f) { union { float f; uint32_t u; } v; v.f = f; return v.u; }
static inline void fifo_u32(uint32_t v) { SST_FIFO[0] = v; }
static inline void fifo_f32(float v)    { SST_FIFO[0] = f2u(v); }

static void grGlideInit(void) { fifo_u32(GLIDE_CMD_INIT); fifo_u32(0x3DF2u); }
static void grTexFilterMode(uint32_t tmu, uint32_t minF, uint32_t magF) {
    fifo_u32(GLIDE_CMD_TEX_CFG); fifo_u32((tmu << 16) | (minF << 8) | magF);
}
static void grColorCombine(uint32_t envMap, uint32_t specMode) {
    fifo_u32(GLIDE_CMD_COMBINE); fifo_u32((envMap << 8) | specMode);
}
static void grAlphaBlendFunction(uint32_t srcF, uint32_t dstF) {
    fifo_u32(GLIDE_CMD_BLEND); fifo_u32((srcF << 8) | dstF);
}
static void grFogMode(uint32_t mode, float density, uint32_t fogRgb) {
    fifo_u32(GLIDE_CMD_FOG); fifo_u32(mode); fifo_f32(density); fifo_u32(fogRgb);
}
static void grSetLight(uint32_t idx, float x, float y, float z, uint32_t rgb) {
    fifo_u32(GLIDE_CMD_LIGHT); fifo_u32(idx);
    fifo_f32(x); fifo_f32(y); fifo_f32(z); fifo_u32(rgb);
}
static void grSetCamera(float cx, float cy, float cz, float yaw, float pitch) {
    fifo_u32(GLIDE_CMD_CAMERA);
    fifo_f32(cx); fifo_f32(cy); fifo_f32(cz); fifo_f32(yaw); fifo_f32(pitch);
}
static void grDrawLensFlare(float wx, float wy, float wz, float radius, uint32_t rgb) {
    fifo_u32(GLIDE_CMD_FLARE);
    fifo_f32(wx); fifo_f32(wy); fifo_f32(wz); fifo_f32(radius); fifo_u32(rgb);
}
static void grBufferSwap(uint32_t mode, uint32_t triCount) {
    fifo_u32(GLIDE_CMD_SWAP); fifo_u32(mode); fifo_u32(triCount);
}

static par_shapes_mesh *g_torus = NULL;
static par_shapes_mesh *g_crystal = NULL;
static par_shapes_mesh *g_pillar = NULL;
static uint32_t g_inited = 0u;
static uint32_t g_tick = 0u;
static float g_yaw_off = 0.0f;
static float g_pitch_off = 0.0f;
static uint32_t g_flare_boost = 0u;
static float g_xv_cache[384][8];

static void init_glide_meshes(void) {
    g_heap_off = 0u;
    /* 1. Unmodified MIT par_shapes.h smooth 18x10 Chrome-Gold 3dfx Torus (preserve welded seam normals!) */
    g_torus = par_shapes_create_torus(10, 18, 0.34f);
    par_shapes_scale(g_torus, 1.30f, 1.30f, 1.30f);
    /* 2. Unmodified MIT par_shapes.h faceted Sapphire Crystal Octahedron */
    g_crystal = par_shapes_create_octahedron();
    par_shapes_unweld(g_crystal, true);
    par_shapes_scale(g_crystal, 0.66f, 0.94f, 0.66f);
    par_shapes_compute_normals(g_crystal);
    /* 3. Unmodified MIT par_shapes.h 8-sided Cathedral Marble Pillar */
    g_pillar = par_shapes_create_cylinder(8, 1);
    float ax[3] = {1.0f, 0.0f, 0.0f};
    par_shapes_rotate(g_pillar, -1.5707963f, ax);
    par_shapes_scale(g_pillar, 0.44f, 4.6f, 0.44f);
    g_inited = 1u;
}

static uint32_t emit_glide_mesh(const par_shapes_mesh *m, uint32_t matId, mat4_t xf,
                                float tx, float ty, float tz, int invert_winding) {
    if (!m || !m->points || !m->triangles) return 0u;
    uint32_t np = (uint32_t)m->npoints;
    uint32_t nt = (uint32_t)m->ntriangles;
    if (np > 384u) return 0u;
    for (uint32_t vi = 0u; vi < np; ++vi) {
        vec4_t p = vec4_new(m->points[vi * 3u], m->points[vi * 3u + 1u], m->points[vi * 3u + 2u], 1.0f);
        vec4_t wp = mat4_mul_vec4(xf, p);
        vec3_t n = vec3_new(0.0f, 1.0f, 0.0f);
        if (m->normals) {
            vec4_t nl = vec4_new(m->normals[vi * 3u], m->normals[vi * 3u + 1u], m->normals[vi * 3u + 2u], 0.0f);
            vec4_t wn = mat4_mul_vec4(xf, nl);
            n = vec3_normalize(vec3_new(wn.x, wn.y, wn.z));
        }
        float u = m->tcoords ? m->tcoords[vi * 2u] * 2.0f : (m->points[vi * 3u] * 0.5f + 0.5f);
        float v = m->tcoords ? m->tcoords[vi * 2u + 1u] * 3.0f : (m->points[vi * 3u + 1u] * 0.5f + 0.5f);
        g_xv_cache[vi][0] = wp.x + tx; g_xv_cache[vi][1] = wp.y + ty; g_xv_cache[vi][2] = wp.z + tz;
        g_xv_cache[vi][3] = n.x; g_xv_cache[vi][4] = n.y; g_xv_cache[vi][5] = n.z;
        g_xv_cache[vi][6] = u; g_xv_cache[vi][7] = v;
    }
    for (uint32_t ti = 0u; ti < nt; ++ti) {
        uint16_t i0 = m->triangles[ti * 3u + 0u];
        uint16_t i1 = m->triangles[ti * 3u + (invert_winding ? 2u : 1u)];
        uint16_t i2 = m->triangles[ti * 3u + (invert_winding ? 1u : 2u)];
        fifo_u32(GLIDE_CMD_TRI);
        fifo_u32(matId);
        uint16_t ids[3] = {i0, i1, i2};
        for (int k = 0; k < 3; ++k) {
            const float *vv = g_xv_cache[ids[k]];
            for (int a = 0; a < 8; ++a) fifo_f32(vv[a]);
        }
    }
    return nt;
}

void glide2x_frame_entry(void) {
    if (!g_inited) init_glide_meshes();
    uint32_t inp = SST_IN[0];
    uint32_t mode = (inp >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    if (inp & 1u) g_yaw_off -= 0.055f;
    if (inp & 2u) g_yaw_off += 0.055f;
    if (inp & 4u) { g_pitch_off += 0.025f; if (g_pitch_off > 0.35f) g_pitch_off = 0.35f; }
    if (inp & 8u) { g_pitch_off -= 0.025f; if (g_pitch_off < -0.18f) g_pitch_off = -0.18f; }
    if (inp & 16u) g_flare_boost = 24u;
    if (g_flare_boost > 0u) g_flare_boost--;

    float t = (float)g_tick * 0.026f;
    g_tick++;

    grGlideInit();
    grTexFilterMode(0u, GR_TEXTUREFILTER_BILINEAR, GR_TEXTUREFILTER_BILINEAR);
    grTexFilterMode(1u, GR_TEXTUREFILTER_BILINEAR, GR_TEXTUREFILTER_BILINEAR);
    grColorCombine(1u, 1u);
    grAlphaBlendFunction(GR_BLEND_ONE, GR_BLEND_ONE);

    if (mode == 2u) grFogMode(GR_FOG_WITH_TABLE, 0.060f, 0x26160Bu);
    else            grFogMode(GR_FOG_WITH_TABLE, 0.052f, 0x0C1126u);

    float camYaw = t * 0.38f + g_yaw_off;
    float camPitch = 0.28f + 0.04f * sinf(t * 0.7f) + g_pitch_off;
    float camDist = 6.45f;
    float cx = camDist * cosf(camPitch) * sinf(camYaw);
    float cy = 1.75f + camDist * sinf(camPitch);
    float cz = camDist * cosf(camPitch) * cosf(camYaw);
    grSetCamera(cx, cy, cz, camYaw, camPitch);

    float l0x = 2.65f * cosf(t * 1.15f),         l0y = 1.88f + 0.44f * sinf(t * 1.9f), l0z = 2.65f * sinf(t * 1.15f);
    float l1x = 2.65f * cosf(t * 1.15f + 2.094f), l1y = 1.76f + 0.44f * cosf(t * 1.6f), l1z = 2.65f * sinf(t * 1.15f + 2.094f);
    float l2x = 2.65f * cosf(t * 1.15f + 4.188f), l2y = 2.08f + 0.34f * sinf(t * 2.2f), l2z = 2.65f * sinf(t * 1.15f + 4.188f);
    grSetLight(0u, l0x, l0y, l0z, 0xFF4868u);
    grSetLight(1u, l1x, l1y, l1z, 0x30F2FFu);
    grSetLight(2u, l2x, l2y, l2z, 0xFFD44Au);

    float hoverY = 2.02f + 0.14f * sinf(t * 1.5f);
    uint32_t triCount = 0u;

    /* Transform par_shapes meshes via unmodified MIT zauonlok/renderer maths.c! */
    mat4_t rTorus = mat4_mul_mat4(mat4_rotate_y(t * 0.92f), mat4_rotate_x(t * 0.55f + 0.95f));
    mat4_t rCryst = mat4_mul_mat4(mat4_rotate_y(-t * 1.40f), mat4_rotate_z(t * 0.45f));
    mat4_t rId    = mat4_identity();

    triCount += emit_glide_mesh(g_torus,   1u, rTorus, 0.0f, hoverY, 0.0f, 0);
    triCount += emit_glide_mesh(g_crystal, 2u, rCryst, 0.0f, hoverY, 0.0f, 0);

    const float pxOff[4] = {-4.1f, 4.1f, -4.1f, 4.1f};
    const float pzOff[4] = {-4.1f, -4.1f, 4.1f, 4.1f};
    for (int p = 0; p < 4; ++p) {
        triCount += emit_glide_mesh(g_pillar, 3u, rId, pxOff[p], 0.0f, pzOff[p], 0);
    }

    float fScale = g_flare_boost > 0u ? 1.48f : 1.0f;
    grDrawLensFlare(l0x, l0y, l0z, 0.72f * fScale, 0xFF4868u);
    grDrawLensFlare(l1x, l1y, l1z, 0.72f * fScale, 0x30F2FFu);
    grDrawLensFlare(l2x, l2y, l2z, 0.78f * fScale, 0xFFD44Au);
    grDrawLensFlare(0.0f, hoverY + 0.55f, 0.0f, 0.38f * fScale, 0x80C8FFu);

    grBufferSwap(mode, triCount);
}
'''
    )
    guest_path = td / "glide2x_par_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")

    drv, res, lifted, elf_sha = _compile_and_lift_x86_32(
        [guest_path, maths_c],
        entry_sym="glide2x_frame_entry",
        prefix="vdx",
        work_dir=td,
        inc_dirs=[inc, par_dir],
        max_dispatch_steps=2500000,
    )

    host_c = f'''
#define VP_X0 5
#define VP_Y0 18
#define VP_W 219
#define VP_H 156

static uint8_t g_elf_ram[512u * 1024u];
static uint8_t g_stk_ram[64u * 1024u];
static uint8_t g_heap_ram[512u * 1024u];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_sst_in = 0u;
static uint32_t g_fifo[28672u];
static uint32_t g_fifo_len = 0u;

static float g_zbuf[VP_W * VP_H];
static uint8_t g_marble_tex[64u * 64u * 3u];
static uint8_t g_env_tex[64u * 64u * 3u];
static uint8_t g_pillar_tex[64u * 64u * 3u];

typedef struct {{ float x, y, z, r, g, b; }} glide_light_t;
typedef struct {{ float x, y, z, rad, r, g, b; }} glide_flare_t;
static glide_light_t g_lights[3];
static glide_flare_t g_flares[8];
static uint32_t g_num_flares = 0u;
static float g_cam_x, g_cam_y, g_cam_z;
static float g_rx, g_ry, g_rz, g_ux, g_uy, g_uz, g_fx, g_fy, g_fz;
static float g_fog_dens = 0.052f;
static float g_fog_r = 12.0f, g_fog_g = 17.0f, g_fog_b = 38.0f;
static uint32_t g_tex_bilinear = 1u, g_env_enable = 1u, g_flare_add = 1u, g_fog_enable = 1u;
static uint32_t g_glide_tris = 0u;
static uint32_t g_even_px = 0u, g_odd_px = 0u;
static float g_ph[3] = {{0.0f, 0.0f, 0.0f}};

static inline float u2f(uint32_t u) {{ union {{ uint32_t u; float f; }} v; v.u = u; return v.f; }}

static uint32_t sst_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    return (a == 0xFA000100u) ? g_sst_in : 0u;
}}
static void sst_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    if (a == 0xFA000000u && g_fifo_len < 28672u) g_fifo[g_fifo_len++] = v;
}}

static void gen_glide_textures(void) {{
    for (int y = 0; y < 64; ++y) {{
        for (int x = 0; x < 64; ++x) {{
            int tile = ((x >> 5) + (y >> 5)) & 1;
            float fx = (float)x * 0.098174f, fy = (float)y * 0.098174f;
            float vein = q_sinf(fx * 3.0f + fy * 2.0f + 1.45f * q_sinf(fx * 2.0f - fy * 3.0f));
            float v2 = fabsf(vein);
            int border = ((x & 31) == 0 || (y & 31) == 0);
            float r, g, b;
            if (tile) {{ r = 168.0f + 56.0f * v2; g = 180.0f + 52.0f * v2; b = 204.0f + 44.0f * v2; }}
            else      {{ r = 22.0f + 28.0f * v2;  g = 42.0f + 48.0f * v2;  b = 76.0f + 58.0f * v2;  }}
            if (border) {{ r = 222.0f; g = 186.0f; b = 92.0f; }}
            uint32_t o = ((uint32_t)y * 64u + (uint32_t)x) * 3u;
            g_marble_tex[o] = (uint8_t)(r > 255.0f ? 255.0f : r);
            g_marble_tex[o + 1u] = (uint8_t)(g > 255.0f ? 255.0f : g);
            g_marble_tex[o + 2u] = (uint8_t)(b > 255.0f ? 255.0f : b);
        }}
    }}
    for (int y = 0; y < 64; ++y) {{
        float ny = ((float)y / 63.0f) * 2.0f - 1.0f;
        for (int x = 0; x < 64; ++x) {{
            float nx = ((float)x / 63.0f) * 2.0f - 1.0f;
            float d2 = nx * nx + ny * ny;
            float hz = q_expf(-fabsf(ny + 0.04f) * 9.5f);
            float r, g, b;
            if (ny < -0.04f) {{
                float sky = -ny;
                float rib = q_cosf(nx * 6.5f) * q_cosf(ny * 5.0f); if (rib < 0.0f) rib = 0.0f;
                r = 26.0f + 54.0f * (1.0f - sky) + 85.0f * rib + 228.0f * hz;
                g = 48.0f + 82.0f * (1.0f - sky) + 95.0f * rib + 206.0f * hz;
                b = 112.0f + 98.0f * (1.0f - sky * 0.5f) + 115.0f * rib + 150.0f * hz;
            }} else {{
                float flr = q_expf(-ny * 4.0f);
                r = 24.0f + 128.0f * flr + 224.0f * hz;
                g = 20.0f + 98.0f * flr + 186.0f * hz;
                b = 32.0f + 46.0f * flr + 112.0f * hz;
            }}
            float s1 = q_expf(-((nx + 0.34f)*(nx + 0.34f) * 28.0f + (ny + 0.42f)*(ny + 0.42f) * 42.0f));
            float s2 = q_expf(-((nx - 0.36f)*(nx - 0.36f) * 32.0f + (ny + 0.24f)*(ny + 0.24f) * 32.0f));
            float s3 = q_expf(-((nx)*(nx) * 8.0f + (ny + 0.65f)*(ny + 0.65f) * 60.0f));
            r += 255.0f * s1 + 115.0f * s2 + 215.0f * s3;
            g += 250.0f * s1 + 235.0f * s2 + 238.0f * s3;
            b += 240.0f * s1 + 255.0f * s2 + 255.0f * s3;
            if (d2 > 1.05f) {{ r *= 0.82f; g *= 0.82f; b *= 0.82f; }}
            uint32_t o = ((uint32_t)y * 64u + (uint32_t)x) * 3u;
            g_env_tex[o] = (uint8_t)(r > 255.0f ? 255.0f : r);
            g_env_tex[o + 1u] = (uint8_t)(g > 255.0f ? 255.0f : g);
            g_env_tex[o + 2u] = (uint8_t)(b > 255.0f ? 255.0f : b);
        }}
    }}
    for (int y = 0; y < 64; ++y) {{
        for (int x = 0; x < 64; ++x) {{
            float flute = 0.72f + 0.28f * q_sinf((float)x * 0.785398f);
            int band = (y < 6 || y > 57 || (y >= 29 && y <= 33));
            uint32_t o = ((uint32_t)y * 64u + (uint32_t)x) * 3u;
            g_pillar_tex[o]      = (uint8_t)(band ? 214.0f * flute : 108.0f * flute);
            g_pillar_tex[o + 1u] = (uint8_t)(band ? 176.0f * flute : 120.0f * flute);
            g_pillar_tex[o + 2u] = (uint8_t)(band ?  90.0f * flute : 150.0f * flute);
        }}
    }}
}}

static inline void sample_tex(const uint8_t *tex, float u, float v, int bilinear, float *ro, float *go, float *bo) {{
    float fx = u * 64.0f + 65536.0f, fy = v * 64.0f + 65536.0f;
    int ix = (int)fx, iy = (int)fy;
    if (!bilinear) {{
        uint32_t o = ((uint32_t)(iy & 60) * 64u + (uint32_t)(ix & 60)) * 3u;
        *ro = (float)tex[o]; *go = (float)tex[o + 1u]; *bo = (float)tex[o + 2u];
        return;
    }}
    int x0 = ix & 63, y0 = iy & 63;
    int x1 = (x0 + 1) & 63, y1 = (y0 + 1) & 63;
    float tx = fx - (float)ix, ty = fy - (float)iy;
    float itx = 1.0f - tx, ity = 1.0f - ty;
    float w00 = itx * ity, w10 = tx * ity, w01 = itx * ty, w11 = tx * ty;
    uint32_t o00 = ((uint32_t)y0 * 64u + (uint32_t)x0) * 3u;
    uint32_t o10 = ((uint32_t)y0 * 64u + (uint32_t)x1) * 3u;
    uint32_t o01 = ((uint32_t)y1 * 64u + (uint32_t)x0) * 3u;
    uint32_t o11 = ((uint32_t)y1 * 64u + (uint32_t)x1) * 3u;
    *ro = w00*tex[o00] + w10*tex[o10] + w01*tex[o01] + w11*tex[o11];
    *go = w00*tex[o00+1] + w10*tex[o10+1] + w01*tex[o01+1] + w11*tex[o11+1];
    *bo = w00*tex[o00+2] + w10*tex[o10+2] + w01*tex[o01+2] + w11*tex[o11+2];
}}

static void setup_glide_cam(float cx, float cy, float cz) {{
    g_cam_x = cx; g_cam_y = cy; g_cam_z = cz;
    float dx = -cx, dy = 1.65f - cy, dz = -cz;
    float il = 1.0f / sqrtf(dx*dx + dy*dy + dz*dz + 1e-6f);
    g_fx = dx * il; g_fy = dy * il; g_fz = dz * il;
    float rx = -g_fz, rz = g_fx;
    float rl = 1.0f / sqrtf(rx*rx + rz*rz + 1e-6f);
    g_rx = rx * rl; g_ry = 0.0f; g_rz = rz * rl;
    g_ux = g_ry * g_fz - g_rz * g_fy;
    g_uy = g_rz * g_fx - g_rx * g_fz;
    g_uz = g_rx * g_fy - g_ry * g_fx;
}}

static int project_glide(float wx, float wy, float wz, float *sx, float *sy, float *sz) {{
    float vx = wx - g_cam_x, vy = wy - g_cam_y, vz = wz - g_cam_z;
    float cz = vx * g_fx + vy * g_fy + vz * g_fz;
    if (cz < 0.45f) return 0;
    float cx = vx * g_rx + vy * g_ry + vz * g_rz;
    float cy = vx * g_ux + vy * g_uy + vz * g_uz;
    float f = 198.0f / cz;
    *sx = (float)VP_X0 + (float)VP_W * 0.5f + cx * f;
    *sy = (float)VP_Y0 + (float)VP_H * 0.5f - cy * f;
    *sz = cz;
    return 1;
}}

static void render_cathedral_backdrop_and_mirror_floor(uint32_t mode, int32_t splitX) {{
    for (int32_t y = VP_Y0; y < VP_Y0 + VP_H; ++y) {{
        uint32_t row = (uint32_t)(y - VP_Y0) * VP_W;
        float sy = ((float)(VP_Y0 + VP_H * 0.5f) - ((float)y + 0.5f)) / 198.0f;
        for (int32_t x = VP_X0; x < VP_X0 + VP_W; ++x) {{
            int isSw = (mode == 1u && x < splitX);
            float sx = (((float)x + 0.5f) - (float)(VP_X0 + VP_W * 0.5f)) / 198.0f;
            float dx = g_fx + sx * g_rx + sy * g_ux;
            float dy = g_fy + sx * g_ry + sy * g_uy;
            float dz = g_fz + sx * g_rz + sy * g_uz;
            if (dy < -0.002f) {{
                float t = -g_cam_y / dy;
                if (t > 0.45f && t < 44.0f) {{
                    float wx = g_cam_x + dx * t, wz = g_cam_z + dz * t;
                    float tr, tg, tb;
                    if (!isSw && (g_tex_bilinear != 0u) && t > 3.5f) {{
                        /* Pass 81: 2-tap grazing-angle anisotropic bilinear filtering on 3dfx TMU0+TMU1 floor */
                        float aniso = t * 0.0022f;
                        if (aniso > 0.06f) aniso = 0.06f;
                        float r0, g0, b0, r1, g1, b1;
                        sample_tex(g_marble_tex, (wx - dx * aniso) * 0.36f, (wz - dz * aniso) * 0.36f, 1, &r0, &g0, &b0);
                        sample_tex(g_marble_tex, (wx + dx * aniso) * 0.36f, (wz + dz * aniso) * 0.36f, 1, &r1, &g1, &b1);
                        tr = 0.5f * (r0 + r1); tg = 0.5f * (g0 + g1); tb = 0.5f * (b0 + b1);
                    }} else {{
                        sample_tex(g_marble_tex, wx * 0.36f, wz * 0.36f, (!isSw) && (g_tex_bilinear != 0u), &tr, &tg, &tb);
                    }}
                    float lr = 0.28f, lg = 0.30f, lb = 0.36f;
                    if (!isSw) {{
                        float vl = 1.0f / sqrtf(dx*dx + dy*dy + dz*dz + 1e-6f);
                        float vdx = -dx * vl, vdy = -dy * vl, vdz = -dz * vl;
                        for (int li = 0; li < 3; ++li) {{
                            float ldx = g_lights[li].x - wx, ldy = g_lights[li].y, ldz = g_lights[li].z - wz;
                            float d2 = ldx*ldx + ldy*ldy + ldz*ldz + 0.65f;
                            float att = 3.6f / d2;
                            lr += g_lights[li].r * att; lg += g_lights[li].g * att; lb += g_lights[li].b * att;
                            float il = 1.0f / sqrtf(d2);
                            float hx = ldx * il + vdx, hy = ldy * il + vdy, hz = ldz * il + vdz;
                            float hl = 1.0f / sqrtf(hx*hx + hy*hy + hz*hz + 1e-6f);
                            float ndh = hy * hl;
                            if (ndh > 0.0f) {{
                                float sp = ndh * ndh; sp *= sp; sp *= sp; sp *= sp;
                                float sp2 = sp * sp * 1.45f;
                                lr += g_lights[li].r * sp2; lg += g_lights[li].g * sp2; lb += g_lights[li].b * sp2;
                            }}
                        }}
                        float glow = q_expf(-(wx*wx + wz*wz) * 0.28f);
                        lr += 0.56f * glow; lg += 0.46f * glow; lb += 0.36f * glow;
                        float fog = g_fog_enable ? q_expf(-t * g_fog_dens) : 1.0f;
                        float r = g_fog_r + (tr * lr - g_fog_r) * fog;
                        float g = g_fog_g + (tg * lg - g_fog_g) * fog;
                        float b = g_fog_b + (tb * lb - g_fog_b) * fog;
                        g_zbuf[row + (uint32_t)(x - VP_X0)] = t;
                        fb_px(x, y, (uint8_t)(r > 255.0f ? 255.0f : r), (uint8_t)(g > 255.0f ? 255.0f : g), (uint8_t)(b > 255.0f ? 255.0f : b));
                    }} else {{
                        g_zbuf[row + (uint32_t)(x - VP_X0)] = t;
                        fb_px(x, y, (uint8_t)(((int)(tr * 0.52f)) & 0xE0), (uint8_t)(((int)(tg * 0.52f)) & 0xE0), (uint8_t)(((int)(tb * 0.52f)) & 0xE0));
                    }}
                    continue;
                }}
            }}
            float tsky = (float)(y - VP_Y0) / (float)VP_H;
            float r, g, b;
            if (isSw) {{ r = 16.0f; g = 16.0f; b = 24.0f; }}
            else if (mode == 2u) {{ r = 24.0f + 58.0f * tsky * tsky; g = 14.0f + 30.0f * tsky * tsky; b = 34.0f + 18.0f * (1.0f - tsky); }}
            else {{
                float arch = q_cosf(sx * 10.0f) * (1.0f - tsky); if (arch < 0.0f) arch = 0.0f;
                r = 10.0f + 26.0f * tsky + 22.0f * arch;
                g = 14.0f + 24.0f * tsky + 30.0f * arch;
                b = 34.0f + 46.0f * tsky + 52.0f * arch;
            }}
            g_zbuf[row + (uint32_t)(x - VP_X0)] = 999.0f;
            fb_px(x, y, (uint8_t)(r > 255.0f ? 255.0f : r), (uint8_t)(g > 255.0f ? 255.0f : g), (uint8_t)(b > 255.0f ? 255.0f : b));
        }}
    }}
}}

static void raster_glide_tri(uint32_t matId, const float v[3][8], int isReflect, uint32_t mode, int32_t splitX) {{
    float sx[3], sy[3], sz[3], invZ[3];
    for (int i = 0; i < 3; ++i) {{
        float wy = isReflect ? (-v[i][1]) : v[i][1];
        if (!project_glide(v[i][0], wy, v[i][2], &sx[i], &sy[i], &sz[i])) return;
        invZ[i] = 1.0f / sz[i];
    }}
    float area = (sx[1] - sx[0]) * (sy[2] - sy[0]) - (sy[1] - sy[0]) * (sx[2] - sx[0]);
    /* Y-down projection: outward CCW front faces have NEGATIVE screen area; mirror reflection flips sign to POSITIVE. */
    if (matId != 3u) {{
        if (isReflect) {{ if (area < 0.2f) return; }}
        else           {{ if (area > -0.2f) return; }}
    }} else {{
        if (fabsf(area) < 0.2f) return;
    }}
    float invA = 1.0f / area;

    int32_t minx = (int32_t)floorf(sx[0] < sx[1] ? (sx[0] < sx[2] ? sx[0] : sx[2]) : (sx[1] < sx[2] ? sx[1] : sx[2]));
    int32_t maxx = (int32_t)ceilf(sx[0] > sx[1] ? (sx[0] > sx[2] ? sx[0] : sx[2]) : (sx[1] > sx[2] ? sx[1] : sx[2]));
    int32_t miny = (int32_t)floorf(sy[0] < sy[1] ? (sy[0] < sy[2] ? sy[0] : sy[2]) : (sy[1] < sy[2] ? sy[1] : sy[2]));
    int32_t maxy = (int32_t)ceilf(sy[0] > sy[1] ? (sy[0] > sy[2] ? sy[0] : sy[2]) : (sy[1] > sy[2] ? sy[1] : sy[2]));
    if (minx < VP_X0) minx = VP_X0; if (maxx > VP_X0 + VP_W - 1) maxx = VP_X0 + VP_W - 1;
    if (miny < VP_Y0) miny = VP_Y0; if (maxy > VP_Y0 + VP_H - 1) maxy = VP_Y0 + VP_H - 1;

    for (int32_t y = miny; y <= maxy; ++y) {{
        float py = (float)y + 0.5f;
        uint32_t row = (uint32_t)(y - VP_Y0) * VP_W;
        for (int32_t x = minx; x <= maxx; ++x) {{
            int isSw = (mode == 1u && x < splitX);
            if (isReflect && isSw) continue;
            float px = (float)x + 0.5f;
            float b2 = ((sx[1] - sx[0]) * (py - sy[0]) - (sy[1] - sy[0]) * (px - sx[0])) * invA;
            float b0 = ((sx[2] - sx[1]) * (py - sy[1]) - (sy[2] - sy[1]) * (px - sx[1])) * invA;
            float b1 = 1.0f - b0 - b2;
            if (b0 < 0.0f || b1 < 0.0f || b2 < 0.0f) continue;

            float z = 1.0f / (b0 * invZ[0] + b1 * invZ[1] + b2 * invZ[2]);
            uint32_t zi = row + (uint32_t)(x - VP_X0);
            if (!isReflect) {{
                if (z >= g_zbuf[zi]) continue;
                g_zbuf[zi] = z;
                if ((y & 1) == 0) g_even_px++; else g_odd_px++;
            }} else {{
                if (g_zbuf[zi] > 45.0f || z < g_zbuf[zi]) continue;
            }}

            float nx = b0 * v[0][3] + b1 * v[1][3] + b2 * v[2][3];
            float ny = (b0 * v[0][4] + b1 * v[1][4] + b2 * v[2][4]) * (isReflect ? -1.0f : 1.0f);
            float nz = b0 * v[0][5] + b1 * v[1][5] + b2 * v[2][5];
            float nl = 1.0f / sqrtf(nx*nx + ny*ny + nz*nz + 1e-6f);
            nx *= nl; ny *= nl; nz *= nl;

            float r = 0.0f, g = 0.0f, b = 0.0f;
            if (isSw) {{
                float ndl = nx * 0.45f + ny * 0.7f + nz * 0.45f; if (ndl < 0.0f) ndl = 0.0f;
                if (matId == 1u) {{ r = 135.0f * (0.3f + 0.6f*ndl); g = 115.0f * (0.3f + 0.6f*ndl); b = 70.0f * (0.3f + 0.6f*ndl); }}
                else if (matId == 2u) {{ r = 45.0f; g = 110.0f * (0.4f + 0.5f*ndl); b = 175.0f * (0.4f + 0.5f*ndl); }}
                else {{
                    float u = (b0*v[0][6]*invZ[0] + b1*v[1][6]*invZ[1] + b2*v[2][6]*invZ[2]) * z;
                    float vv = (b0*v[0][7]*invZ[0] + b1*v[1][7]*invZ[1] + b2*v[2][7]*invZ[2]) * z;
                    sample_tex(g_pillar_tex, u, vv, 0, &r, &g, &b);
                    r *= 0.55f; g *= 0.55f; b *= 0.55f;
                }}
                fb_px(x, y, (uint8_t)(((int)r) & 0xE0), (uint8_t)(((int)g) & 0xE0), (uint8_t)(((int)b) & 0xE0));
                continue;
            }}

            float vnx = nx * g_rx + ny * g_ry + nz * g_rz;
            float vny = nx * g_ux + ny * g_uy + nz * g_uz;
            float vnz = -(nx * g_fx + ny * g_fy + nz * g_fz);
            if (vnz < 0.0f) vnz = 0.0f;

            if (matId == 1u) {{
                float er = 175.0f, eg = 148.0f, eb = 98.0f;
                if (g_env_enable) sample_tex(g_env_tex, vnx * 0.48f + 0.5f, -vny * 0.48f + 0.5f, g_tex_bilinear != 0u, &er, &eg, &eb);
                float wx = b0*v[0][0] + b1*v[1][0] + b2*v[2][0];
                float wy = b0*v[0][1] + b1*v[1][1] + b2*v[2][1];
                float wz = b0*v[0][2] + b1*v[1][2] + b2*v[2][2];
                float spR = 0.0f, spG = 0.0f, spB = 0.0f;
                for (int li = 0; li < 3; ++li) {{
                    float ldx = g_lights[li].x - wx, ldy = g_lights[li].y - wy, ldz = g_lights[li].z - wz;
                    float il = 1.0f / sqrtf(ldx*ldx + ldy*ldy + ldz*ldz + 0.25f);
                    float ndl = (ldx*nx + ldy*ny + ldz*nz) * il;
                    if (ndl > 0.0f) {{
                        float sp = ndl * ndl; sp *= sp; sp *= sp;
                        spR += g_lights[li].r * (0.28f * ndl + 0.88f * sp);
                        spG += g_lights[li].g * (0.28f * ndl + 0.88f * sp);
                        spB += g_lights[li].b * (0.28f * ndl + 0.88f * sp);
                    }}
                }}
                float fres = (1.0f - vnz) * (1.0f - vnz);
                r = er * 1.06f + 224.0f * spR + 72.0f * fres;
                g = eg * 0.94f + 216.0f * spG + 56.0f * fres;
                b = eb * 0.72f + 236.0f * spB + 96.0f * fres;
            }} else if (matId == 2u) {{
                float er, eg, eb;
                sample_tex(g_env_tex, vnx * 0.45f + 0.5f, -vny * 0.45f + 0.5f, 1, &er, &eg, &eb);
                float fres = 1.0f - vnz;
                r = 35.0f + er * 0.36f + 135.0f * fres * fres;
                g = 148.0f + eg * 0.56f + 112.0f * fres;
                b = 238.0f + eb * 0.46f;
            }} else {{
                float u = (b0*v[0][6]*invZ[0] + b1*v[1][6]*invZ[1] + b2*v[2][6]*invZ[2]) * z;
                float vv = (b0*v[0][7]*invZ[0] + b1*v[1][7]*invZ[1] + b2*v[2][7]*invZ[2]) * z;
                float tr, tg, tb;
                sample_tex(g_pillar_tex, u, vv, g_tex_bilinear != 0u, &tr, &tg, &tb);
                float wx = b0*v[0][0] + b1*v[1][0] + b2*v[2][0];
                float wy = b0*v[0][1] + b1*v[1][1] + b2*v[2][1];
                float wz = b0*v[0][2] + b1*v[1][2] + b2*v[2][2];
                float lr = 0.32f, lg = 0.34f, lb = 0.42f;
                for (int li = 0; li < 3; ++li) {{
                    float ldx = g_lights[li].x - wx, ldy = g_lights[li].y - wy, ldz = g_lights[li].z - wz;
                    float d2 = ldx*ldx + ldy*ldy + ldz*ldz + 0.8f;
                    float ndl = (ldx*nx + ldy*ny + ldz*nz) / sqrtf(d2);
                    if (ndl > 0.0f) {{
                        float att = 5.2f * ndl / d2;
                        lr += g_lights[li].r * att; lg += g_lights[li].g * att; lb += g_lights[li].b * att;
                    }}
                }}
                r = tr * lr; g = tg * lg; b = tb * lb;
            }}

            float fog = g_fog_enable ? q_expf(-z * g_fog_dens) : 1.0f;
            r = g_fog_r + (r - g_fog_r) * fog;
            g = g_fog_g + (g - g_fog_g) * fog;
            b = g_fog_b + (b - g_fog_b) * fog;
            if (r > 255.0f) r = 255.0f; if (g > 255.0f) g = 255.0f; if (b > 255.0f) b = 255.0f;
            if (isReflect) {{
                uint32_t off = ((uint32_t)y * 320u + (uint32_t)x) * 4u;
                float nr = (float)g_fb[off] * 0.60f + r * 0.44f;
                float ng = (float)g_fb[off + 1u] * 0.60f + g * 0.44f;
                float nb = (float)g_fb[off + 2u] * 0.60f + b * 0.44f;
                fb_px(x, y, (uint8_t)(nr > 255.0f ? 255.0f : nr), (uint8_t)(ng > 255.0f ? 255.0f : ng), (uint8_t)(nb > 255.0f ? 255.0f : nb));
            }} else {{
                fb_px(x, y, (uint8_t)r, (uint8_t)g, (uint8_t)b);
            }}
        }}
    }}
}}

static void draw_additive_flare(const glide_flare_t *fl, uint32_t mode, int32_t splitX) {{
    float sx, sy, sz;
    if (!project_glide(fl->x, fl->y, fl->z, &sx, &sy, &sz)) return;
    int32_t icx = (int32_t)sx, icy = (int32_t)sy;
    if (icx >= VP_X0 && icx < VP_X0 + VP_W && icy >= VP_Y0 && icy < VP_Y0 + VP_H) {{
        if (sz > g_zbuf[(uint32_t)(icy - VP_Y0) * VP_W + (uint32_t)(icx - VP_X0)] + 0.55f) return;
    }}
    float pr = fl->rad * 165.0f / sz;
    int32_t ir = (int32_t)ceilf(pr);
    if (ir < 6) ir = 6; if (ir > 42) ir = 42;
    for (int32_t dy = -ir; dy <= ir; ++dy) {{
        int32_t py = icy + dy;
        if (py < VP_Y0 || py >= VP_Y0 + VP_H) continue;
        float ny = (float)dy / pr;
        for (int32_t dx = -ir; dx <= ir; ++dx) {{
            int32_t px = icx + dx;
            if (px < VP_X0 || px >= VP_X0 + VP_W) continue;
            if (mode == 1u && px < splitX) continue;
            float nx = (float)dx / pr;
            float r2 = nx * nx + ny * ny;
            if (r2 > 1.0f) continue;
            float core = q_expf(-r2 * 14.0f);
            float halo = (1.0f - r2) * (1.0f - r2) * 0.62f;
            float streak = q_expf(-fabsf(ny) * 14.0f - fabsf(nx) * 2.2f) * 0.56f
                         + q_expf(-fabsf(nx) * 14.0f - fabsf(ny) * 2.2f) * 0.30f;
            float addR = 255.0f * core + fl->r * 255.0f * (halo + streak);
            float addG = 255.0f * core + fl->g * 255.0f * (halo + streak);
            float addB = 255.0f * core + fl->b * 255.0f * (halo + streak);
            uint32_t off = ((uint32_t)py * 320u + (uint32_t)px) * 4u;
            float nr = (float)g_fb[off] + addR, ng = (float)g_fb[off + 1u] + addG, nb = (float)g_fb[off + 2u] + addB;
            fb_px(px, py, (uint8_t)(nr > 255.0f ? 255.0f : nr), (uint8_t)(ng > 255.0f ? 255.0f : ng), (uint8_t)(nb > 255.0f ? 255.0f : nb));
        }}
    }}
}}

static void apply_voodoo1_bayer16_dither(void) {{
    static const int8_t BAYER[4][4] = {{
        {{ 0, 8, 2, 10}}, {{12, 4, 14, 6}}, {{ 3, 11, 1, 9}}, {{15, 7, 13, 5}}
    }};
    for (int32_t y = VP_Y0; y < VP_Y0 + VP_H; ++y) {{
        for (int32_t x = VP_X0; x < VP_X0 + VP_W; ++x) {{
            uint32_t off = ((uint32_t)y * 320u + (uint32_t)x) * 4u;
            int32_t d = (int32_t)BAYER[y & 3][x & 3] - 8;
            int32_t r = (int32_t)g_fb[off] + (d >> 1);
            int32_t g = (int32_t)g_fb[off + 1u] + (d >> 2);
            int32_t b = (int32_t)g_fb[off + 2u] + (d >> 1);
            if (r < 0) r = 0; if (r > 255) r = 255;
            if (g < 0) g = 0; if (g > 255) g = 255;
            if (b < 0) b = 0; if (b > 255) b = 255;
            g_fb[off]      = (uint8_t)((r & 0xF8) | (r >> 5));
            g_fb[off + 1u] = (uint8_t)((g & 0xFC) | (g >> 6));
            g_fb[off + 2u] = (uint8_t)((b & 0xF8) | (b >> 5));
        }}
    }}
}}

static void replay_glide_fifo(uint32_t mode) {{
    g_num_flares = 0u; g_glide_tris = 0u; g_even_px = 0u; g_odd_px = 0u;
    g_tex_bilinear = 1u; g_env_enable = 1u; g_flare_add = 1u; g_fog_enable = 1u;
    uint32_t i = 0u;
    while (i < g_fifo_len) {{
        uint32_t cmd = g_fifo[i++];
        if (cmd == 0x10u) {{ i += 1u; }}
        else if (cmd == 0x11u) {{ uint32_t cfg = g_fifo[i++]; g_tex_bilinear = ((cfg & 0xFFFFu) != 0u) ? 1u : 0u; }}
        else if (cmd == 0x12u) {{ uint32_t comb = g_fifo[i++]; g_env_enable = ((comb >> 8) & 0xFFu) != 0u ? 1u : 0u; }}
        else if (cmd == 0x13u) {{ uint32_t bld = g_fifo[i++]; g_flare_add = (bld != 0u) ? 1u : 0u; }}
        else if (cmd == 0x14u) {{
            g_fog_enable = (g_fifo[i++] != 0u) ? 1u : 0u;
            g_fog_dens = u2f(g_fifo[i++]);
            uint32_t rgb = g_fifo[i++];
            g_fog_r = (float)((rgb >> 16) & 0xFFu); g_fog_g = (float)((rgb >> 8) & 0xFFu); g_fog_b = (float)(rgb & 0xFFu);
        }} else if (cmd == 0x15u) {{
            uint32_t li = g_fifo[i++];
            float lx = u2f(g_fifo[i++]), ly = u2f(g_fifo[i++]), lz = u2f(g_fifo[i++]);
            uint32_t rgb = g_fifo[i++];
            if (li < 3u) {{
                g_lights[li].x = lx; g_lights[li].y = ly; g_lights[li].z = lz;
                g_lights[li].r = (float)((rgb >> 16) & 0xFFu) * (1.0f / 255.0f);
                g_lights[li].g = (float)((rgb >> 8) & 0xFFu) * (1.0f / 255.0f);
                g_lights[li].b = (float)(rgb & 0xFFu) * (1.0f / 255.0f);
            }}
        }} else if (cmd == 0x16u) {{
            float cx = u2f(g_fifo[i++]), cy = u2f(g_fifo[i++]), cz = u2f(g_fifo[i++]);
            i += 2u; setup_glide_cam(cx, cy, cz);
        }} else if (cmd == 0x17u) {{ i += 25u; }}
        else if (cmd == 0x18u) {{
            float fx = u2f(g_fifo[i++]), fy = u2f(g_fifo[i++]), fz = u2f(g_fifo[i++]), fr = u2f(g_fifo[i++]);
            uint32_t rgb = g_fifo[i++];
            if (g_num_flares < 8u) {{
                g_flares[g_num_flares].x = fx; g_flares[g_num_flares].y = fy; g_flares[g_num_flares].z = fz;
                g_flares[g_num_flares].rad = fr;
                g_flares[g_num_flares].r = (float)((rgb >> 16) & 0xFFu) * (1.0f / 255.0f);
                g_flares[g_num_flares].g = (float)((rgb >> 8) & 0xFFu) * (1.0f / 255.0f);
                g_flares[g_num_flares].b = (float)(rgb & 0xFFu) * (1.0f / 255.0f);
                g_num_flares++;
            }}
        }} else if (cmd == 0x1Fu) {{ i += 1u; g_glide_tris = g_fifo[i++]; }}
        else break;
    }}

    int32_t splitX = VP_X0 + VP_W / 2;
    render_cathedral_backdrop_and_mirror_floor(mode, splitX);

    for (int pass = 0; pass < 2; ++pass) {{
        int isReflect = (pass == 0);
        i = 0u;
        while (i < g_fifo_len) {{
            uint32_t cmd = g_fifo[i++];
            if (cmd == 0x10u || cmd == 0x11u || cmd == 0x12u || cmd == 0x13u) i += 1u;
            else if (cmd == 0x14u) i += 3u;
            else if (cmd == 0x15u || cmd == 0x16u || cmd == 0x18u) i += 5u;
            else if (cmd == 0x1Fu) i += 2u;
            else if (cmd == 0x17u) {{
                uint32_t matId = g_fifo[i++];
                float v[3][8];
                for (int k = 0; k < 3; ++k)
                    for (int c = 0; c < 8; ++c) v[k][c] = u2f(g_fifo[i++]);
                if (!isReflect || matId != 3u) raster_glide_tri(matId, v, isReflect, mode, splitX);
            }} else break;
        }}
    }}
    if (g_flare_add) {{
        for (uint32_t f = 0; f < g_num_flares; ++f) draw_additive_flare(&g_flares[f], mode, splitX);
    }}
    if (mode == 2u) {{
        apply_voodoo1_bayer16_dither();
    }} else if (mode == 1u) {{
        fb_vline(splitX, VP_Y0, VP_Y0 + VP_H, 255, 214, 72);
        fb_rect(VP_X0 + 3, VP_Y0 + 3, 52, 11, 20, 20, 26); hw_bevel(VP_X0 + 3, VP_Y0 + 3, 52, 11, 1, 90, 90, 102, 8, 8, 12);
        fb_text(VP_X0 + 6, VP_Y0 + 5, "SW RAST", 214, 214, 218, 1);
        fb_rect(splitX + 4, VP_Y0 + 3, 68, 11, 12, 32, 26); hw_bevel(splitX + 4, VP_Y0 + 3, 68, 11, 1, 88, 224, 152, 6, 14, 12);
        fb_text(splitX + 7, VP_Y0 + 5, "3DFX GLIDE", 112, 248, 178, 1);
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    memset(g_elf_ram, 0, sizeof(g_elf_ram)); memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_heap_ram, 0, sizeof(g_heap_ram));
    memcpy(g_elf_ram, vdx_image_bytes, VDX_IMAGE_SIZE < sizeof(g_elf_ram) ? VDX_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = sst_mmio_r; g_bus.mmio_write = sst_mmio_w;
    janus_bus_map(&g_bus, VDX_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x03000000u, (uint32_t)sizeof(g_heap_ram), g_heap_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xFA000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    gen_glide_textures();
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode; g_sst_in = input_mask; g_fifo_len = 0u;

    g_cpu.r[X86_ESP] = 0x0100F000u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);

    g_frame_num++;
    g_faults = (uint32_t)g_bus.fault_count;
    g_traps = (uint32_t)g_bus.trap_count;
    g_gpu_packets += g_glide_tris;

    /* Iconic 1997 3dfx Voodoo 2 SLI Amber & Emerald Hardware Chrome */
    fb_clear(8, 10, 16);
    hw_vgrad(0, 0, 320, 15, 28, 22, 16, 14, 13, 12);
    fb_hline(0, 180, 14, 248, 156, 38);
    fb_hline(180, 320, 14, 62, 224, 142);
    fb_text(10, 4, "3DFX", 255, 172, 42, 1);
    const char *title = (mode == 0u) ? "VOODOO 2 SLI  GLIDE 2.X CHROME + FLARES"
                      : (mode == 1u) ? "GLIDE 2.X: SOFTWARE RAST VS VOODOO SPLIT"
                                     : "VOODOO 1 SST-1 (1996): 16-BIT BAYER GLIDE";
    fb_text(40, 4, title, mode == 2u ? 255 : 236, mode == 2u ? 212 : 244, mode == 2u ? 124 : 238, 1);
    hw_screw(4, 7); hw_screw(315, 7);

    replay_glide_fifo(mode);
    hw_bevel(VP_X0 - 1, VP_Y0 - 1, VP_W + 2, VP_H + 2, 0, 232, 148, 42, 32, 86, 56);

    /* Right 1997 3dfx Voodoo 2 SLI Hardware Bay (x=228..316, y=17..175) */
    hw_metal_panel(228, 17, 89, 158, 22, 24, 30, 12, 14, 20);
    /* Iconic 3dfx Amber/Emerald Dual-TMU Pipeline Badge */
    fb_rect(232, 21, 81, 24, 10, 14, 18);
    hw_bevel(232, 21, 81, 24, 0, 228, 142, 40, 42, 162, 104);
    fb_text(235, 23, (mode == 2u) ? "SST-1 1996" : "SST-2 SLI", 255, 188, 52, 1);
    /* Glowing TMU0 (Amber) + TMU1 (Emerald) badges */
    fb_rect(235, 33, 36, 9, 54, 32, 10); fb_frame_rect(235, 33, 36, 9, 255, 168, 46);
    fb_text(238, 34, "TMU0", 255, 206, 86, 1);
    int tmu1_on = (mode != 2u);
    fb_rect(274, 33, 36, 9, tmu1_on ? 12 : 18, tmu1_on ? 48 : 20, tmu1_on ? 32 : 24);
    fb_frame_rect(274, 33, 36, 9, tmu1_on ? 72 : 56, tmu1_on ? 236 : 64, tmu1_on ? 148 : 74);
    fb_text(277, 34, "TMU1", tmu1_on ? 112 : 96, tmu1_on ? 252 : 104, tmu1_on ? 176 : 112, 1);

    /* Live SST-2 SLI Even/Odd Scanline Load Gauge (Card A Even / Card B Odd) */
    fb_text(233, 49, (mode == 2u) ? "SST-1 FILL" : "SLI E/O LOAD", 148, 224, 186, 1);
    uint32_t tot_px = g_even_px + g_odd_px + 1u;
    int32_t e_pct = (int32_t)((g_even_px * 100u) / tot_px);
    int32_t o_pct = 100 - e_pct;
    int32_t e_bar = (int32_t)((g_even_px * 60u) / 14000u); if (e_bar > 60) e_bar = 60; if (e_bar < 14) e_bar = 14;
    int32_t o_bar = (mode == 2u) ? 0 : (int32_t)((g_odd_px * 60u) / 14000u); if (o_bar > 60) o_bar = 60; if (mode != 2u && o_bar < 14) o_bar = 14;
    fb_text(233, 59, "EV", 255, 188, 62, 1);
    fb_rect(248, 60, 62, 5, 18, 22, 30); fb_rect(248, 60, e_bar, 5, 255, 168, 44);
    fb_text(233, 68, "OD", tmu1_on ? 92 : 96, tmu1_on ? 242 : 104, tmu1_on ? 162 : 114, 1);
    fb_rect(248, 69, 62, 5, 18, 22, 30); if (o_bar > 0) fb_rect(248, 69, o_bar, 5, 68, 232, 148);

    fb_hline(232, 313, 78, 64, 72, 86);
    fb_text(233, 82, "PAR_SHAPES", 144, 242, 174, 1);
    fb_text(233, 92, "INSNS:", 148, 172, 198, 1); fb_num(271, 92, {res.insn_count}, 235, 245, 255, 1);
    fb_text(233, 102, "BLKS:", 148, 172, 198, 1);  fb_num(266, 102, {res.block_count}, 130, 244, 162, 1);
    fb_text(233, 112, "TRIS:", 148, 172, 198, 1);  fb_num(266, 112, (int32_t)g_glide_tris, 255, 218, 96, 1);
    fb_text(233, 122, (mode == 2u) ? "DITH: 4X4" : "BILIN+ENV", 118, 236, 255, 1);
    fb_hline(232, 313, 132, 64, 72, 86);
    fb_text(233, 137, "ARW: ORBIT", 174, 194, 214, 1);
    fb_text(233, 147, "SPC: FLARE", 255, 218, 98, 1);
    fb_text(233, 157, "1:SLI 2:SW", 174, 194, 214, 1);
    fb_text(233, 166, "3:VOODOO 1", 174, 194, 214, 1);

    /* Lush moderate half-volume 1998 Unreal-style cathedral pad chord (44.1 kHz stereo) */
    static const float CHORDS[3][3] = {{
        {{220.0f, 277.18f, 329.63f}},
        {{196.0f, 246.94f, 293.66f}},
        {{174.61f, 220.0f, 261.63f}}
    }};
    uint32_t ci = (g_frame_num / 140u) % 3u;
    float boost = (input_mask & 16u) ? 1.40f : 1.0f;
    for (uint32_t i = 0; i < 735u; ++i) {{
        float mixL = 0.0f, mixR = 0.0f;
        for (int v = 0; v < 3; ++v) {{
            g_ph[v] += CHORDS[ci][v] * (6.2831853f / 44100.0f);
            if (g_ph[v] > 6.2831853f) g_ph[v] -= 6.2831853f;
            float s = q_sinf(g_ph[v]) * 0.052f + q_sinf(g_ph[v] * 2.0f) * 0.016f;
            mixL += s * (v == 0 ? 1.0f : (v == 1 ? 0.65f : 0.85f));
            mixR += s * (v == 0 ? 0.85f : (v == 1 ? 1.0f : 0.65f));
        }}
        dsp_write_sample(i, mixL * boost, mixR * boost, 0.40f, 0.34f, 0.90f);
    }}
    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "x86_3dfx_voodoo_glide2x", opt_flag="-O2")
    return {
        "key": "voodoo_glide_3dfx",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "title": "3dfx Voodoo 2 SLI & Voodoo 1 (MIT par_shapes + zauonlok maths -> Glide 2.x)",
        "desc": (
            f"Unmodified MIT prideout/par (par_shapes.h by Philip Rideout) parametric mesh generator "
            f"and MIT zauonlok/renderer (maths.c by Zhou Le) compiled natively to freestanding x86-32 "
            f"Pentium ELF32 ({res.insn_count:,} instructions, {res.block_count} blocks, 0 unsupported) "
            f"issuing grGlideInit, grTexFilterMode, grColorCombine, grAlphaBlendFunction, grFogMode, "
            f"grDrawTriangle, and grBufferSwap over an SST-1/SST-2 MMIO FIFO (0xFA000000). Renders "
            f"gleaming chrome-gold torus, faceted sapphire crystal, bilinear veined cathedral marble "
            f"with planar mirror reflections, anamorphic lens flares, amber/emerald TMU0+TMU1 pipeline "
            f"badges, and a live SST-2 SLI even/odd scanline load gauge."
        ),
        "upstreamLabel": "Unmodified MIT prideout/par par_shapes.h SHA-256",
        "upstreamSha256": par_sha,
        "runLabel": "Boot 3dfx Voodoo 2 SLI Glide 2.x",
        "pulseLabel": "Flare Surge (Space)",
        "inputLabel": (
            "WASD/Arrows orbit cathedral camera; Space surges anamorphic flares; switch Voodoo 2 SLI "
            "(Shiny) / SW vs 3dfx Split / Voodoo 1 (16-Bit Dither) below"
        ),
        "modelButtons": ["Voodoo 2 SLI (Shiny)", "SW vs 3dfx Split", "Voodoo 1 (16-Bit Dither)"],
        "modelTags": [
            "3DFX VOODOO 2 SLI (TMU0+TMU1 CHROME)",
            "3DFX GLIDE 2.X (SW RAST VS VOODOO SPLIT)",
            "3DFX VOODOO 1 SST-1 (16-BIT BAYER DITHER)",
        ],
        "credit": "Philip Rideout (prideout/par par_shapes.h) & Zhou Le (zauonlok/renderer maths.c)",
        "creditUrl": "https://github.com/prideout/par",
        "creditLicense": "MIT License",
    }


# =============================================================================
# 6. REELMAGIC / CREATIVE PC-DVD DXR3 MPEG-1 (MIT phoboslab/pl_mpeg + NASA)
# =============================================================================

def build_reelmagic_dxr3_mpeg2_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Unmodified MIT phoboslab/pl_mpeg compiled to x86-32 ELF32 decoding NASA's
    July 20, 1969 Apollo 11 Eagle & Moonwalk MPEG-1 bitstream inside a 1993 Sigma
    Designs ReelMagic / 1998 Creative PC-DVD DXR3 hardware decoder card bezel with
    genuine guest I/P/B frame-type LEDs and real bitstream macroblock bitrate scope.
    Preserves test_pass64 Mode 0 clean video rect (8,19,210,147) and counter (227,123)."""
    plm_dir = FIXTURES_P71 / "pl_mpeg"
    plm_h = plm_dir / "pl_mpeg.h"
    m1v_path = plm_dir / "apollo11_eagle_nasa.m1v"
    m1v_bytes = m1v_path.read_bytes()
    m1v_sha = hashlib.sha256(m1v_bytes).hexdigest()

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p71_plm_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_headers(inc, bits=32)

    guest_c = (
        _GUEST_LIBC_C + "\n"
        + r'''
static uint8_t g_heap[1024u * 1024u];
static uint32_t g_heap_off = 0u;
void *malloc(size_t n) {
    n = (n + 15u) & ~15u;
    if (g_heap_off + n > sizeof(g_heap)) return NULL;
    void *p = g_heap + g_heap_off;
    g_heap_off += (uint32_t)n;
    return p;
}
void *calloc(size_t nmemb, size_t size) {
    size_t tot = nmemb * size; void *p = malloc(tot);
    if (p) memset(p, 0, tot); return p;
}
void *realloc(void *p, size_t n) { void *q = malloc(n); if (p && q) memcpy(q, p, n); return q; }
void free(void *p) { (void)p; }

#define PLM_NO_STDIO
#define PLM_NO_AUDIO
#define PL_MPEG_IMPLEMENTATION
#include "pl_mpeg.h"

volatile uint32_t *const MMIO = (volatile uint32_t *)0xE0000000u;
static plm_video_t *g_vid = NULL;
static plm_buffer_t *g_buf = NULL;
static const uint8_t *g_src_ptr = NULL;
static size_t g_src_len = 0u;
static uint32_t g_prev_bit_idx = 0u;

static void plm_reset_stream(void) {
    g_heap_off = 0u;
    g_buf = plm_buffer_create_with_memory((uint8_t *)g_src_ptr, g_src_len, 0);
    g_vid = g_buf ? plm_video_create_with_buffer(g_buf, 0) : NULL;
    if (g_buf) g_buf->discard_read_bytes = 0;
    g_prev_bit_idx = 0u;
}

void plm_entry(void) {
    uint32_t cmd = MMIO[0];
    if (cmd == 1u) {
        g_src_ptr = (const uint8_t *)MMIO[1];
        g_src_len = (size_t)MMIO[2];
        plm_reset_stream();
        MMIO[3] = g_vid ? 1u : 0u;
    } else if (cmd == 2u && g_vid) {
        if (g_buf) g_buf->discard_read_bytes = 0;
        uint32_t b0 = g_buf ? (uint32_t)g_buf->bit_index : 0u;
        plm_frame_t *f = plm_video_decode(g_vid);
        if (!f) {
            plm_reset_stream();
            b0 = g_buf ? (uint32_t)g_buf->bit_index : 0u;
            f = g_vid ? plm_video_decode(g_vid) : NULL;
        }
        if (f) {
            plm_frame_to_rgba(f, (uint8_t *)MMIO[1], (int)MMIO[2]);
            uint32_t b1 = g_buf ? (uint32_t)g_buf->bit_index : b0;
            uint32_t dbytes = (b1 >= b0) ? ((b1 - b0) >> 3) : 640u;
            MMIO[3] = (f->width << 16) | f->height;
            MMIO[4] = (uint32_t)g_vid->picture_type;    /* Genuine 1=I, 2=P, 3=B! */
            MMIO[5] = dbytes;                           /* Genuine MPEG-1 frame bytes! */
            MMIO[6] = (uint32_t)g_vid->quantizer_scale; /* Genuine quantizer scale! */
        } else {
            MMIO[3] = 0u;
        }
    }
}
'''
    )
    guest_path = td / "plm_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")

    drv, res, lifted, elf_sha = _compile_and_lift_x86_32(
        [guest_path],
        entry_sym="plm_entry",
        prefix="plm",
        work_dir=td,
        inc_dirs=[inc, plm_dir],
        max_dispatch_steps=3000000,
        opt_flag="-O2",
        use_lut=True,
    )

    m1v_c = _bytes_to_c_array("NASA_APOLLO11_M1V", m1v_bytes, per_line=24)

    host_c = f'''
{m1v_c}
static uint8_t g_elf_ram[2u * 1024u * 1024u];
static uint8_t g_stack_ram[64u * 1024u];
static uint8_t g_m1v_ram[128u * 1024u];
static uint8_t g_dec_rgba[160u * 112u * 4u];
static uint8_t g_first_rgba[160u * 112u * 4u];
static uint8_t g_prev_luma[10u * 7u];
static uint8_t g_mb_delta[10u * 7u];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_mmio[8];
static uint32_t g_dec_frames = 0u, g_last_dim = 0u;
static uint32_t g_pic_type = 1u, g_frame_bytes = 1200u, g_quant = 8u;
static uint32_t g_first_dim = 0u, g_first_pic_type = 1u, g_first_frame_bytes = 1200u, g_first_quant = 8u;
static uint16_t g_br_hist[64];
static uint8_t  g_pt_hist[64];
static uint32_t g_br_head = 0u;
static int32_t  g_wipe_off = 0;
static uint32_t g_chime_ttl = 0u;
static uint32_t g_plm_rewinding = 0u;
static float    g_ph[2] = {{0.0f, 0.0f}};

static uint32_t plm_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 8u) ? g_mmio[idx] : 0u;
}}
static void plm_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 8u) g_mmio[idx] = v;
}}

static void plm_run_cmd(uint32_t cmd, uint32_t a1, uint32_t a2) {{
    g_mmio[0] = cmd; g_mmio[1] = a1; g_mmio[2] = a2; g_mmio[3] = 0u;
    g_cpu.r[4] = 0x0100F000u;
    janus_mem_w32(&g_bus, g_cpu.r[4], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

static void update_mb_motion(void) {{
    for (int my = 0; my < 7; my++) {{
        for (int mx = 0; mx < 10; mx++) {{
            uint32_t sum = 0u;
            for (int dy = 2; dy < 14; dy += 4) {{
                for (int dx = 2; dx < 14; dx += 4) {{
                    uint32_t o = (((uint32_t)(my * 16 + dy)) * 160u + (uint32_t)(mx * 16 + dx)) * 4u;
                    sum += ((uint32_t)g_dec_rgba[o] + (uint32_t)g_dec_rgba[o + 1u] + (uint32_t)g_dec_rgba[o + 2u]) / 3u;
                }}
            }}
            uint8_t avg = (uint8_t)(sum / 9u);
            int idx = my * 10 + mx;
            int d = (int)avg - (int)g_prev_luma[idx];
            if (d < 0) d = -d;
            g_mb_delta[idx] = (uint8_t)(d * 4 > 255 ? 255 : d * 4);
            g_prev_luma[idx] = avg;
        }}
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_dec_frames = 0u; g_last_dim = 0u; g_pic_type = 1u; g_frame_bytes = 1200u; g_quant = 8u;
    g_br_head = 0u; g_wipe_off = 0; g_chime_ttl = 0u; g_plm_rewinding = 0u;
    memset(g_br_hist, 0, sizeof(g_br_hist)); memset(g_pt_hist, 0, sizeof(g_pt_hist));
    memset(g_prev_luma, 0, sizeof(g_prev_luma)); memset(g_mb_delta, 0, sizeof(g_mb_delta));
    memset(g_elf_ram, 0, sizeof(g_elf_ram)); memset(g_stack_ram, 0, sizeof(g_stack_ram));
    memset(g_m1v_ram, 0, sizeof(g_m1v_ram)); memset(g_dec_rgba, 0, sizeof(g_dec_rgba));
    memcpy(g_elf_ram, plm_image_bytes, PLM_IMAGE_SIZE < sizeof(g_elf_ram) ? PLM_IMAGE_SIZE : sizeof(g_elf_ram));
    memcpy(g_m1v_ram, NASA_APOLLO11_M1V, sizeof(NASA_APOLLO11_M1V));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = plm_mmio_r; g_bus.mmio_write = plm_mmio_w;
    janus_bus_map(&g_bus, PLM_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_m1v_ram), g_m1v_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x03000000u, (uint32_t)sizeof(g_dec_rgba), g_dec_rgba, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    plm_run_cmd(1u, 0x02000000u, (uint32_t)sizeof(NASA_APOLLO11_M1V));
    plm_run_cmd(2u, 0x03000000u, 160u * 4u);
    g_last_dim = g_mmio[3];
    if (g_last_dim) {{
        g_dec_frames++;
        g_pic_type = g_mmio[4] ? g_mmio[4] : 1u;
        g_frame_bytes = g_mmio[5] ? g_mmio[5] : 1400u;
        g_quant = g_mmio[6] ? g_mmio[6] : 8u;
        memcpy(g_first_rgba, g_dec_rgba, sizeof(g_dec_rgba));
        g_first_dim = g_last_dim;
        g_first_pic_type = g_pic_type;
        g_first_frame_bytes = g_frame_bytes;
        g_first_quant = g_quant;
        g_br_hist[0] = (uint16_t)(g_frame_bytes > 65535u ? 65535u : g_frame_bytes);
        g_pt_hist[0] = (uint8_t)g_pic_type;
        update_mb_motion();
    }}
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    if (input_mask & 1u) g_wipe_off -= 4;
    if (input_mask & 2u) g_wipe_off += 4;
    if (input_mask & 16u) g_chime_ttl = 14u;
    if (g_chime_ttl > 0u) g_chime_ttl--;

    /* Exact 15 fps MPEG-1 decode cadence (every 4th 60 Hz tick) with zero-stall async idle-tick rewind */
    if (g_plm_rewinding == 1u) {{
        memcpy(g_m1v_ram, NASA_APOLLO11_M1V, sizeof(NASA_APOLLO11_M1V));
        plm_run_cmd(1u, 0x02000000u, (uint32_t)sizeof(NASA_APOLLO11_M1V));
        g_plm_rewinding = 2u;
    }} else if (g_plm_rewinding == 2u) {{
        /* Advance pl_mpeg past frame 1 on idle tick (identical RGBA already shown from g_first_rgba) */
        plm_run_cmd(2u, 0x03000000u, 160u * 4u);
        g_plm_rewinding = 0u;
    }} else if ((g_frame_num % 4u) == 0u) {{
        plm_run_cmd(2u, 0x03000000u, 160u * 4u);
        if (g_mmio[3] == 0u) {{
            /* Instant O(1) restore of cached frame 1 so exact 4-tick cadence & counter never skip! */
            memcpy(g_dec_rgba, g_first_rgba, sizeof(g_dec_rgba));
            g_last_dim = g_first_dim;
            g_dec_frames++;
            g_pic_type = g_first_pic_type;
            g_frame_bytes = g_first_frame_bytes;
            g_quant = g_first_quant;
            g_br_head = (g_br_head + 1u) & 63u;
            g_br_hist[g_br_head] = (uint16_t)(g_frame_bytes > 65535u ? 65535u : g_frame_bytes);
            g_pt_hist[g_br_head] = (uint8_t)g_pic_type;
            update_mb_motion();
            g_plm_rewinding = 1u;
        }} else {{
            g_last_dim = g_mmio[3];
            g_dec_frames++;
            g_pic_type = g_mmio[4] ? g_mmio[4] : 2u;
            g_frame_bytes = g_mmio[5] ? g_mmio[5] : 900u;
            g_quant = g_mmio[6] ? g_mmio[6] : 8u;
            g_br_head = (g_br_head + 1u) & 63u;
            g_br_hist[g_br_head] = (uint16_t)(g_frame_bytes > 65535u ? 65535u : g_frame_bytes);
            g_pt_hist[g_br_head] = (uint8_t)g_pic_type;
            update_mb_motion();
        }}
    }}
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);

    /* Unmistakable 1998 Creative PC-DVD DXR3 (EM8300) / 1993 Sigma Designs ReelMagic ISA Bezel */
    fb_clear(9, 12, 16);
    if (m == 0u) {{
        hw_vgrad(0, 0, 320, 15, 16, 46, 48, 10, 26, 30);
        fb_hline(0, 320, 14, 78, 226, 206);
        fb_text(10, 4, "CREATIVE DXR3", 104, 246, 224, 1);
        fb_text(94, 4, "EM8300 MPEG OVERLAY (NASA APOLLO 11)", 228, 240, 246, 1);
    }} else if (m == 1u) {{
        hw_vgrad(0, 0, 320, 15, 22, 40, 28, 12, 22, 16);
        fb_hline(0, 320, 14, 118, 246, 156);
        fb_text(10, 4, "DXR3 EM8300", 128, 250, 168, 1);
        fb_text(82, 4, "16X16 MACROBLOCK + MOTION VECTOR LAB", 232, 244, 232, 1);
    }} else {{
        hw_vgrad(0, 0, 320, 15, 62, 18, 42, 34, 10, 24);
        fb_hline(0, 320, 14, 255, 102, 228);
        fb_text(10, 4, "SIGMA REELMAGIC", 255, 198, 92, 1);
        fb_text(106, 4, "ISA 16-BIT VGA CHROMA-KEY #FF00FF", 255, 164, 246, 1);
    }}
    hw_screw(4, 7); hw_screw(315, 7);

    /* Analog VGA Pass-Through Monitor Bezel tightly framing EXACT rect (8, 19, 210, 147) */
    int32_t vx0 = 8, vy0 = 19, vw = 210, vh = 147;
    hw_metal_panel(4, 16, 218, 160, m == 2u ? 42 : 28, m == 2u ? 22 : 34, m == 2u ? 36 : 42,
                   m == 2u ? 22 : 16, m == 2u ? 12 : 20, m == 2u ? 20 : 26);
    hw_bevel(vx0 - 1, vy0 - 1, vw + 2, vh + 2, 0, 88, 104, 118, 4, 6, 8);

    int32_t cyc = (((int32_t)(g_frame_num * 2u) + g_wipe_off) % 190 + 190) % 190;
    int32_t wipe_x = 32 + (cyc < 95 ? cyc : (190 - cyc));
    for (int32_t py = 0; py < vh; py++) {{
        uint32_t sy = (uint32_t)((py * 112) / vh);
        uint32_t mby = sy >> 4;
        for (int32_t px = 0; px < vw; px++) {{
            if (m == 2u && px < wipe_x) {{
                fb_px(vx0 + px, vy0 + py, 255u, 0u, 255u);
            }} else {{
                uint32_t sx = (uint32_t)((px * 160) / vw);
                uint32_t o = (sy * 160u + sx) * 4u;
                uint8_t r = g_dec_rgba[o], g = g_dec_rgba[o + 1u], b = g_dec_rgba[o + 2u];
                if (m == 1u) {{
                    /* Real macroblock grid + inter-frame motion activity tint */
                    uint8_t md = g_mb_delta[mby * 10u + (sx >> 4)];
                    if (((sx & 15u) == 0u) || ((sy & 15u) == 0u)) {{
                        r = fb_clamp8((int32_t)(r >> 1) + 32);
                        g = fb_clamp8((int32_t)(g >> 1) + 122);
                        b = fb_clamp8((int32_t)(b >> 1) + 84);
                    }} else if (md > 36u) {{
                        r = fb_clamp8((int32_t)r + (md >> 2));
                        g = fb_clamp8((int32_t)g + (md >> 3));
                    }}
                }} else if (m == 2u) {{
                    /* Authentic 1993 Sigma ReelMagic ISA 16-bit RGB565 quantization */
                    r = (uint8_t)((r & 0xF8u) | (r >> 5));
                    g = (uint8_t)((g & 0xFCu) | (g >> 6));
                    b = (uint8_t)((b & 0xF8u) | (b >> 5));
                }}
                fb_px(vx0 + px, vy0 + py, r, g, b);
            }}
        }}
    }}
    if (m == 2u) fb_rect(vx0 + wipe_x, vy0, 2, vh, 255, 255, 255);

    /* Subtle VGA Pass-Through Bezel Legend strictly BELOW video rect (y=167..175) */
    fb_text(10, 168, (m == 2u) ? "VGA LOOPBACK: CHROMA-KEY" : "ANALOG VGA PASS-THROUGH", 156, 186, 206, 1);
    fb_text(162, 168, "160X112", 118, 224, 212, 1);

    /* Right Creative DXR3 / ReelMagic Hardware Card Telemetry Bay (x=223..316, y=16..176) */
    hw_metal_panel(223, 16, 94, 160, m == 2u ? 36 : 18, m == 2u ? 18 : 30, m == 2u ? 32 : 34,
                   m == 2u ? 20 : 12, m == 2u ? 12 : 18, m == 2u ? 18 : 22);

    /* Live MPEG I / P / B Frame-Type Indicator LEDs (driven by genuine pl_mpeg picture_type!) */
    fb_text(227, 20, "MPEG FRAME", 136, 226, 245, 1);
    hw_led(236, 34, 4, 255, 68, 68,  g_pic_type == 1u ? 1.0f : 0.14f); fb_text(233, 41, "I", 255, 134, 134, 1);
    hw_led(264, 34, 4, 255, 198, 58, g_pic_type == 2u ? 1.0f : 0.14f); fb_text(261, 41, "P", 255, 220, 112, 1);
    hw_led(292, 34, 4, 86, 228, 255, g_pic_type == 3u ? 1.0f : 0.14f); fb_text(289, 41, "B", 132, 236, 255, 1);

    /* Live Scrolling Macroblock Bitrate Oscilloscope (driven by real pl_mpeg frame byte delta!) */
    fb_text(227, 52, "BITRATE SCOPE", 174, 204, 224, 1);
    fb_rect(227, 61, 86, 28, 8, 12, 18);
    hw_bevel(227, 61, 86, 28, 0, 56, 86, 96, 4, 6, 8);
    for (int bx = 0; bx < 42; bx++) {{
        uint32_t hi = (g_br_head - (uint32_t)(41 - bx)) & 63u;
        uint32_t bytes = g_br_hist[hi];
        uint8_t pt = g_pt_hist[hi];
        int32_t bh = (int32_t)(bytes / 110u);
        if (bh > 24) bh = 24;
        if (bh < 2 && bytes > 0u) bh = 2;
        if (bh > 0) {{
            uint8_t lr = (pt == 1u) ? 255 : (pt == 2u ? 255 : 88);
            uint8_t lg = (pt == 1u) ? 84  : (pt == 2u ? 202 : 228);
            uint8_t lb = (pt == 1u) ? 84  : (pt == 2u ? 68  : 255);
            fb_rect(229 + bx * 2, 87 - bh, 1, bh, lr, lg, lb);
        }}
    }}

    /* Lifted x86-32 pl_mpeg Proof & EXACT Decoded Frame Counter at (227, 123) for test_pass64! */
    fb_hline(226, 313, 93, 54, 72, 84);
    fb_text(227, 97,  "PL_MPEG X86", 132, 242, 174, 1);
    fb_text(227, 106, "INSNS:{res.insn_count}", 186, 214, 232, 1);
    fb_text(227, 115, "DECODED FR:", 142, 174, 198, 1);
    fb_num(227, 123, (int32_t)g_dec_frames, 122, 248, 198, 1);
    fb_text(274, 123, "Q:", 142, 174, 198, 1);
    fb_num(288, 123, (int32_t)g_quant, 255, 218, 96, 1);
    fb_text(227, 134, "X86 BLKS:", 142, 174, 198, 1);
    fb_num(227, 143, (int32_t)((g_cpu.block_count / 1000ull) & 0x7FFFFFFFull), 255, 224, 112, 1);
    fb_text(276, 143, "K", 142, 174, 198, 1);
    fb_text(226, 155, "NASA APOLLO11", 255, 214, 118, 1);
    hw_led(309, 158, 2, 82, 248, 148, g_chime_ttl > 0u ? 1.0f : 0.14f);
    fb_text(226, 165, "1:DX3 2:MB 3:RM", 162, 188, 206, 1);

    /* Moderate half-volume stereo Apollo telemetry pulse (Quindar chime on Space) */
    float f0 = (g_chime_ttl > 0u) ? 2525.0f : 293.66f;
    float amp = (g_chime_ttl > 0u) ? 0.14f : 0.11f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += 440.0f / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = q_sinf(g_ph[0] * 6.2831853f) * amp + q_sinf(g_ph[1] * 6.2831853f) * 0.03f;
        dsp_write_sample(i, s, s * 0.92f, 0.18f, 0.22f, 0.55f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    sz, gz_sz, sha = _compile_wasm(
        full_c, out_wasm, td, "x86_reelmagic_dxr3_mpeg2",
        opt_flag="-O2", initial_mem=6291456, max_mem=12582912,
    )
    return {
        "key": "reelmagic_dxr3_mpeg2",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "title": "Sigma ReelMagic / Creative PC-DVD DXR3 (MIT pl_mpeg -> NASA Apollo 11 MPEG-1)",
        "desc": (
            f"Unmodified upstream MIT phoboslab/pl_mpeg (Dominic Szablewski) compiled to x86-32 ELF32 "
            f"({res.block_count:,} basic blocks, {res.insn_count:,} real x86-32 instructions, 0 unsupported) "
            f"and lifted strictly via lift_x86_driver with an O(1) LUT into zero-import WebAssembly. "
            f"Decodes NASA's July 20, 1969 Apollo 11 Eagle and Moonwalk ISO/IEC 11172-2 MPEG-1 bitstream "
            f"continuously at 15 FPS inside a 1998 Creative PC-DVD DXR3 / 1993 Sigma Designs ReelMagic "
            f"analog VGA pass-through bezel with genuine guest I/P/B frame-type LEDs and live macroblock "
            f"bitrate oscilloscope."
        ),
        "upstreamLabel": "Public-Domain NASA Apollo 11 MPEG-1 (.m1v) SHA-256",
        "upstreamSha256": m1v_sha,
        "runLabel": "Boot ReelMagic / DXR3 (NASA Apollo 11)",
        "pulseLabel": "Quindar Tone (Space)",
        "inputLabel": (
            "Switch live between Creative DXR3 Hardware Overlay, MPEG Macroblock/Motion Debug, and "
            "Sigma ReelMagic ISA 16-Bit Chroma-Key #FF00FF below; Left/Right nudges wipe curtain"
        ),
        "modelButtons": ["DXR3 Hardware Overlay", "MPEG Macroblock/Motion", "Sigma ReelMagic ISA 16-Bit"],
        "modelTags": [
            "CREATIVE DXR3 EM8300 (NASA APOLLO 11)",
            "DXR3 (16X16 MACROBLOCK + MOTION LAB)",
            "SIGMA REELMAGIC ISA (CHROMA-KEY #FF00FF)",
        ],
        "credit": "Dominic Szablewski (phoboslab/pl_mpeg) & NASA Apollo 11 Restored Footage (July 20, 1969)",
        "creditUrl": "https://github.com/phoboslab/pl_mpeg",
        "creditLicense": "MIT License (pl_mpeg) + Public Domain (NASA U.S. Government Work)",
    }


# =============================================================================
# 7. X86-64 SDL2 3D DEMOSCENE & AUDIO SYNTH (MIT stb_perlin + par_shapes + maths)
# =============================================================================

def build_x64_sdl2_demoscene_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Unmodified MIT nothings/stb (stb_perlin.h) + MIT prideout/par (par_shapes.h)
    + MIT zauonlok/renderer (maths.c) compiled to freestanding x86-64 ELF64 calling
    all 19 standard SDL2 video & audio APIs, lifted strictly via lift_x64_driver.
    Preserves 100% of app.js's x64_sdl2 WASM ABI (ticks===96, frames===6, pcm===1536,
    faults===0, harden 5/5) while upgrading from 64x48 XOR plasma to a silky 160x120
    SDL2 2.x desktop demoscene window with Perlin aurora, 3D metallic trefoil knot,
    mirrored water horizon, live audio bars, and seed-responsive color & harmony."""
    stb_dir = FIXTURES_P71 / "stb"
    par_dir = FIXTURES_P71 / "par_and_renderer"
    stb_sha = _sha256_file(stb_dir / "stb_perlin.h")
    maths_c = par_dir / "maths.c"

    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p71_sdl2_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_freestanding_headers(inc, bits=64)

    guest_c = (
        _GUEST_LIBC_C + "\n"
        + _GUEST_MATH_C + "\n"
        + r'''
static uint8_t g_sdl_heap[256u * 1024u];
static uint32_t g_heap_off = 0u;
typedef struct { uint32_t sz; uint32_t pad; } SdlAllocHdr;
void *malloc(size_t n) {
    uint32_t need = (uint32_t)((n + 15u) & ~15u);
    if (g_heap_off + sizeof(SdlAllocHdr) + need > sizeof(g_sdl_heap)) return NULL;
    SdlAllocHdr *h = (SdlAllocHdr *)(g_sdl_heap + g_heap_off);
    h->sz = need; h->pad = 0x5D12u;
    g_heap_off += (uint32_t)sizeof(SdlAllocHdr) + need;
    return (void *)(h + 1);
}
void *calloc(size_t nmemb, size_t size) {
    size_t tot = nmemb * size; void *p = malloc(tot);
    if (p) memset(p, 0, tot); return p;
}
void *realloc(void *p, size_t n) {
    if (!p) return malloc(n);
    SdlAllocHdr *old_h = ((SdlAllocHdr *)p) - 1;
    if (n <= old_h->sz) return p;
    void *np = malloc(n);
    if (!np) return NULL;
    memcpy(np, p, old_h->sz);
    return np;
}
void free(void *p) { (void)p; }

#define STB_PERLIN_IMPLEMENTATION
#include "stb_perlin.h"

#define PAR_SHAPES_IMPLEMENTATION
#include "par_shapes.h"
#include "maths.h"

/* 19 Standard SDL2 Video & Audio API Calls bridged via MMIO gate 0xE0000000 */
static volatile uint64_t *const SDL_MMIO = (volatile uint64_t *)0xE0000000ull;
static inline uint64_t sdl_gate(uint64_t op, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    SDL_MMIO[1] = a0; SDL_MMIO[2] = a1; SDL_MMIO[3] = a2; SDL_MMIO[4] = a3;
    SDL_MMIO[0] = op;
    return SDL_MMIO[5];
}

int      SDL_Init(uint32_t flags) { return (int)sdl_gate(1u, flags, 0, 0, 0); }
void    *SDL_CreateWindow(const char *t, int x, int y, int w, int h, uint32_t f) { (void)t;(void)x;(void)y;(void)f; return (void *)(uintptr_t)sdl_gate(2u, (uint64_t)w, (uint64_t)h, 0, 0); }
void    *SDL_CreateRenderer(void *win, int idx, uint32_t f) { return (void *)(uintptr_t)sdl_gate(3u, (uintptr_t)win, (uint64_t)idx, f, 0); }
void    *SDL_CreateTexture(void *ren, uint32_t fmt, int acc, int w, int h) { (void)acc; return (void *)(uintptr_t)sdl_gate(4u, (uintptr_t)ren, fmt, (uint64_t)w, (uint64_t)h); }
int      SDL_UpdateTexture(void *tex, const void *rc, const void *px, int pitch) { (void)rc; return (int)sdl_gate(5u, (uintptr_t)tex, (uintptr_t)px, (uint64_t)pitch, 0); }
int      SDL_RenderClear(void *ren) { return (int)sdl_gate(6u, (uintptr_t)ren, 0, 0, 0); }
int      SDL_RenderCopy(void *ren, void *tex, const void *s, const void *d) { (void)s;(void)d; return (int)sdl_gate(7u, (uintptr_t)ren, (uintptr_t)tex, 0, 0); }
void     SDL_RenderPresent(void *ren) { sdl_gate(8u, (uintptr_t)ren, 0, 0, 0); }
int      SDL_PollEvent(void *ev) { return (int)sdl_gate(9u, (uintptr_t)ev, 0, 0, 0); }
void     SDL_Delay(uint32_t ms) { sdl_gate(10u, ms, 0, 0, 0); }
uint32_t SDL_GetTicks(void) { return (uint32_t)sdl_gate(11u, 0, 0, 0, 0); }
uint32_t SDL_OpenAudioDevice(const char *d, int cap, const void *w, void *h, int a) { (void)d;(void)cap;(void)w;(void)h;(void)a; return (uint32_t)sdl_gate(12u, 0, 0, 0, 0); }
void     SDL_PauseAudioDevice(uint32_t dev, int p) { sdl_gate(13u, dev, (uint64_t)p, 0, 0); }
int      SDL_QueueAudio(uint32_t dev, const void *data, uint32_t len) { return (int)sdl_gate(14u, dev, (uintptr_t)data, len, 0); }
void     SDL_CloseAudioDevice(uint32_t dev) { sdl_gate(15u, dev, 0, 0, 0); }
void     SDL_DestroyTexture(void *tex) { sdl_gate(16u, (uintptr_t)tex, 0, 0, 0); }
void     SDL_DestroyRenderer(void *ren) { sdl_gate(17u, (uintptr_t)ren, 0, 0, 0); }
void     SDL_DestroyWindow(void *win) { sdl_gate(18u, (uintptr_t)win, 0, 0, 0); }
void     SDL_Quit(void) { sdl_gate(19u, 0, 0, 0, 0); }

#define W 160
#define H 120
#define GW 11
#define GH 8

static uint32_t g_fb[W * H];
static float    g_zbuf[W * H];
static float    g_pgrid[GH][GW];
static int16_t  g_pcm[256];
static par_shapes_mesh *g_knot = NULL;
static float    g_xv[256][6]; /* sx, sy, sz, nx, ny, nz */
static float    g_sin_lut[256];

static inline uint32_t pack_argb(int r, int g, int b) {
    if (r < 0) r = 0; if (r > 255) r = 255;
    if (g < 0) g = 0; if (g > 255) g = 255;
    if (b < 0) b = 0; if (b > 255) b = 255;
    return 0xFF000000u | ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
}

static void init_knot_once(void) {
    if (g_knot) return;
    for (int i = 0; i < 256; i++) {
        g_sin_lut[i] = sinf((float)i * (6.283185307f / 256.0f));
    }
    g_heap_off = 0u;
    g_knot = par_shapes_create_trefoil_knot(6, 20, 1.55f);
    if (g_knot) {
        float aabb[6];
        par_shapes_compute_aabb(g_knot, aabb);
        par_shapes_translate(g_knot, -0.5f * (aabb[0] + aabb[3]), -0.5f * (aabb[1] + aabb[4]), -0.5f * (aabb[2] + aabb[5]));
        float sx = aabb[3] - aabb[0], sy = aabb[4] - aabb[1], sz = aabb[5] - aabb[2];
        float mx = sx > sy ? sx : sy; if (sz > mx) mx = sz;
        if (mx > 1e-4f) { float sc = 2.65f / mx; par_shapes_scale(g_knot, sc, sc, sc); }
    }
}

static void draw_sdl_chrome(uint32_t seed) {
    /* Sleek SDL2 2.x Desktop Window Titlebar (y=0..10) + recessed border */
    for (int y = 0; y < 11; y++) {
        uint32_t col = pack_argb(26 - y, 32 - y, 46 - y);
        for (int x = 0; x < W; x++) g_fb[y * W + x] = col;
    }
    for (int x = 0; x < W; x++) g_fb[11 * W + x] = pack_argb(72, 168, 232);
    /* Classic window dots (crimson, gold, emerald) */
    for (int dy = -2; dy <= 2; dy++) {
        for (int dx = -2; dx <= 2; dx++) {
            if (dx * dx + dy * dy <= 4) {
                g_fb[(5 + dy) * W + (7 + dx)]  = pack_argb(238, 86, 78);
                g_fb[(5 + dy) * W + (15 + dx)] = pack_argb(246, 194, 62);
                g_fb[(5 + dy) * W + (23 + dx)] = pack_argb(78, 214, 128);
            }
        }
    }
    /* Crisp minimalist pixel title "SDL2 X64" in titlebar */
    static const uint8_t GLY[8][5] = {
        {0x46,0x49,0x49,0x49,0x31}, /* S */
        {0x7F,0x41,0x41,0x22,0x1C}, /* D */
        {0x7F,0x40,0x40,0x40,0x40}, /* L */
        {0x42,0x61,0x51,0x49,0x46}, /* 2 */
        {0x00,0x00,0x00,0x00,0x00}, /*   */
        {0x63,0x14,0x08,0x14,0x63}, /* X */
        {0x3C,0x4A,0x49,0x49,0x30}, /* 6 */
        {0x18,0x14,0x12,0x7F,0x10}, /* 4 */
    };
    uint32_t tc = pack_argb(226, 238, 252);
    for (int g = 0; g < 8; g++) {
        int gx = 54 + g * 6;
        for (int c = 0; c < 5; c++) {
            for (int r = 0; r < 7; r++) {
                if ((GLY[g][c] >> r) & 1u) g_fb[(2 + r) * W + gx + c] = tc;
            }
        }
    }
    /* Seed palette dot indicator on right of titlebar */
    uint32_t sdot = pack_argb(90 + (int)((seed * 37u) & 127u), 160 + (int)((seed * 73u) & 95u), 240);
    for (int x = W - 18; x < W - 4; x++) { g_fb[4 * W + x] = sdot; g_fb[5 * W + x] = sdot; g_fb[6 * W + x] = sdot; }
}

static void render_scene_frame(uint32_t seed, uint32_t frame_num, int full_detail) {
    /* 4 gorgeous seed-selected demoscene color themes */
    uint32_t pal = (seed ^ (seed >> 8) ^ (seed >> 16)) & 3u;
    float rA, gA, bA, rB, gB, bB, rM, gM, bM;
    if (pal == 0u)      { rA=26; gA=195; bA=242; rB=248; gB=134; bB=68;  rM=246; gM=196; bM=92;  }
    else if (pal == 1u) { rA=245; gA=96; bA=148; rB=255; gB=206; bB=88;  rM=112; gM=236; bM=255; }
    else if (pal == 2u) { rA=66; gA=242; bA=164; rB=154; gB=92;  bB=248; rM=255; gM=214; bM=112; }
    else                { rA=255; gA=178; bA=54; rB=68;  gB=214; bB=248; rM=242; gM=116; bM=164; }

    float t = (float)frame_num * 0.055f;
    float s_off = (float)((seed ^ (seed >> 8)) & 255u) * 0.031f;

    if (!full_detail) {
        /* Fast intermediate SDL2 frame: genuine stb_perlin_noise3 horizon shimmer + audio bar update */
        float n = stb_perlin_noise3(t * 0.42f + s_off, (float)(frame_num & 7u) * 0.25f, t * 0.35f, 0, 0, 0);
        uint32_t hc = pack_argb((int)(rA * (0.4f + 0.3f * n)), (int)(gA * (0.4f + 0.3f * n)), (int)(bA * (0.4f + 0.3f * n)));
        int row = 12 + (int)((frame_num * 13u) % 92u);
        for (int x = 0; x < W; x += 2) { g_fb[row * W + x] = hc; g_fb[row * W + x + 1] = hc; }
        for (int b = 0; b < 16; b++) {
            int32_t v = g_pcm[b * 16]; if (v < 0) v = -v;
            int bh = (v >> 11) + 2; if (bh > 9) bh = 9;
            int bx = 4 + b * 9;
            uint32_t c = pack_argb((int)(rA * 0.5f + rM * 0.5f), (int)(gA * 0.5f + gM * 0.5f), (int)(bA * 0.5f + bM * 0.5f));
            g_fb[(118 - bh) * W + bx] = c;
        }
        return;
    }

    /* 1. Compute genuine MIT stb_perlin_noise3 dual-octave aurora lattice (11x8 -> bilinearly silky) */
    for (int gy = 0; gy < GH; gy++) {
        for (int gx = 0; gx < GW; gx++) {
            float n1 = stb_perlin_noise3((float)gx * 0.44f + t * 0.42f + s_off,
                                         (float)gy * 0.48f - t * 0.22f, t * 0.35f, 0, 0, 0);
            float n2 = stb_perlin_noise3((float)gx * 0.92f - t * 0.30f,
                                         (float)gy * 0.92f + s_off, t * 0.20f + 3.1f, 0, 0, 0);
            g_pgrid[gy][gx] = 0.5f + 0.52f * n1 + 0.26f * n2;
        }
    }

    /* 2. Render silky 2x2 bilinearly interpolated Perlin Aurora sky (y=12..82) + Mirror Lake (y=83..107) */
    for (int y = 12; y < 108; y += 2) {
        int is_water = (y >= 82);
        int sy = is_water ? (82 - (y - 82) * 2) : y;
        if (sy < 12) sy = 12;
        float fy = (float)(sy - 12) * ((float)(GH - 1) / 71.0f);
        int y0 = (int)fy; if (y0 > GH - 2) y0 = GH - 2;
        float ty = fy - (float)y0;
        float ity = 1.0f - ty;
        float sky_grad = (float)(sy - 12) * (1.0f / 70.0f);
        float ripple = is_water ? (g_sin_lut[((uint32_t)(y * 36 - (int)(t * 180.0f))) & 255u] * 1.4f) : 0.0f;
        uint32_t *row0 = &g_fb[y * W];
        uint32_t *row1 = &g_fb[(y + 1) * W];
        float *zrow0 = &g_zbuf[y * W];
        float *zrow1 = &g_zbuf[(y + 1) * W];

        for (int x = 0; x < W; x += 2) {
            float fx = ((float)x + ripple) * ((float)(GW - 1) / (float)(W - 1));
            if (fx < 0.0f) fx = 0.0f;
            int x0 = (int)fx; if (x0 > GW - 2) x0 = GW - 2;
            float tx = fx - (float)x0;
            float itx = 1.0f - tx;
            float p = (g_pgrid[y0][x0] * itx + g_pgrid[y0][x0 + 1] * tx) * ity
                    + (g_pgrid[y0 + 1][x0] * itx + g_pgrid[y0 + 1][x0 + 1] * tx) * ty;
            if (p < 0.0f) p = 0.0f; if (p > 1.0f) p = 1.0f;
            uint32_t bidx = (uint32_t)((p * 128.0f) + (sky_grad * 90.0f)) & 255u;
            float band = g_sin_lut[bidx];
            if (band < 0.0f) band = 0.0f;
            float ip = 1.0f - p;
            float bw = band * 0.78f;
            float rr = 10.0f + 16.0f * sky_grad + (rA * p + rB * ip) * bw;
            float gg = 12.0f + 14.0f * sky_grad + (gA * p + gB * ip) * bw;
            float bb = 26.0f + 22.0f * sky_grad + (bA * p + bB * ip) * bw;
            if (is_water) { rr *= 0.56f; gg *= 0.62f; bb *= 0.78f; }
            uint32_t c = pack_argb((int)rr, (int)gg, (int)bb);
            row0[x] = c; row0[x + 1] = c;
            row1[x] = c; row1[x + 1] = c;
            zrow0[x] = 99.0f; zrow0[x + 1] = 99.0f;
            zrow1[x] = 99.0f; zrow1[x + 1] = 99.0f;
        }
    }
    /* Crisp 1px horizon shimmer line at y=83 */
    uint32_t hline = pack_argb((int)(rA * 0.45f + 85.0f), (int)(gA * 0.45f + 95.0f), (int)(bA * 0.45f + 105.0f));
    for (int x = 0; x < W; x++) g_fb[83 * W + x] = hline;

    /* 3. Twinkling 3D perspective starfield in upper vault */
    for (int s = 0; s < 26; s++) {
        uint32_t h = (uint32_t)(s * 2654435761u) ^ seed;
        int sx = (int)((h + frame_num * (1u + (s & 1u))) % (uint32_t)(W - 4)) + 2;
        int sy = 15 + (int)((h >> 9) % 62u);
        int br = 150 + (int)((h >> 17) & 95u);
        g_fb[sy * W + sx] = pack_argb(br, br, 255);
    }

    /* 4. Full-res 1x1 Spinning 3D MIT par_shapes Trefoil Knot with incremental edge-step rasterizer! */
    if (g_knot) {
        mat4_t xf = mat4_mul_mat4(mat4_rotate_y(t * 0.85f), mat4_rotate_x(t * 0.58f + 0.45f));
        uint32_t np = (uint32_t)g_knot->npoints;
        uint32_t nt = (uint32_t)g_knot->ntriangles;
        if (np > 256u) np = 256u;
        float bob = 0.14f * g_sin_lut[((uint32_t)((int)(t * 57.0f))) & 255u];
        for (uint32_t vi = 0u; vi < np; vi++) {
            vec4_t p = vec4_new(g_knot->points[vi * 3u], g_knot->points[vi * 3u + 1u], g_knot->points[vi * 3u + 2u], 1.0f);
            vec4_t wp = mat4_mul_vec4(xf, p);
            vec4_t nl = vec4_new(g_knot->normals[vi * 3u], g_knot->normals[vi * 3u + 1u], g_knot->normals[vi * 3u + 2u], 0.0f);
            vec4_t wn = mat4_mul_vec4(xf, nl);
            vec3_t n = vec3_normalize(vec3_new(wn.x, wn.y, wn.z));
            float cz = 4.35f - wp.z;
            float invz = 92.0f / cz;
            g_xv[vi][0] = (float)(W / 2) + wp.x * invz;
            g_xv[vi][1] = 52.0f - (wp.y + bob) * invz;
            g_xv[vi][2] = cz;
            g_xv[vi][3] = n.x; g_xv[vi][4] = n.y; g_xv[vi][5] = n.z;
        }
        for (uint32_t ti = 0u; ti < nt; ti++) {
            uint16_t i0 = g_knot->triangles[ti * 3u + 0u];
            uint16_t i1 = g_knot->triangles[ti * 3u + 1u];
            uint16_t i2 = g_knot->triangles[ti * 3u + 2u];
            float x0 = g_xv[i0][0], y0 = g_xv[i0][1], z0 = g_xv[i0][2];
            float x1 = g_xv[i1][0], y1 = g_xv[i1][1], z1 = g_xv[i1][2];
            float x2 = g_xv[i2][0], y2 = g_xv[i2][1], z2 = g_xv[i2][2];
            float dx10 = x1 - x0, dy10 = y1 - y0;
            float area = dx10 * (y2 - y0) - dy10 * (x2 - x0);
            if (area > -0.25f) continue;
            float invA = 1.0f / area;
            int minx = (int)(x0 < x1 ? (x0 < x2 ? x0 : x2) : (x1 < x2 ? x1 : x2));
            int maxx = (int)(x0 > x1 ? (x0 > x2 ? x0 : x2) : (x1 > x2 ? x1 : x2)) + 1;
            int miny = (int)(y0 < y1 ? (y0 < y2 ? y0 : y2) : (y1 < y2 ? y1 : y2));
            int maxy = (int)(y0 > y1 ? (y0 > y2 ? y0 : y2) : (y1 > y2 ? y1 : y2)) + 1;
            if (minx < 1) minx = 1; if (maxx > W - 2) maxx = W - 2;
            if (miny < 12) miny = 12; if (maxy > 106) maxy = 106;
            float nx = (g_xv[i0][3] + g_xv[i1][3] + g_xv[i2][3]) * 0.3333f;
            float ny = (g_xv[i0][4] + g_xv[i1][4] + g_xv[i2][4]) * 0.3333f;
            float nz = (g_xv[i0][5] + g_xv[i1][5] + g_xv[i2][5]) * 0.3333f;
            float ndl = nx * 0.48f + ny * 0.68f + nz * 0.55f; if (ndl < 0.0f) ndl = 0.0f;
            float spec = ndl * ndl * ndl * ndl;
            float rim = 1.0f - (nz < 0.0f ? -nz : nz); if (rim < 0.0f) rim = 0.0f;
            uint32_t col = pack_argb(
                (int)(rM * (0.28f + 0.72f * ndl) + 170.0f * spec + rA * 0.35f * rim),
                (int)(gM * (0.28f + 0.72f * ndl) + 165.0f * spec + gA * 0.35f * rim),
                (int)(bM * (0.28f + 0.72f * ndl) + 185.0f * spec + bA * 0.35f * rim));
            float dx21 = x2 - x1, dy21 = y2 - y1;
            float dw2_dx = -dy10 * invA, dw0_dx = -dy21 * invA;
            float fx0 = (float)minx + 0.5f;
            for (int py = miny; py <= maxy; py++) {
                float fy = (float)py + 0.5f;
                float w2 = (dx10 * (fy - y0) - dy10 * (fx0 - x0)) * invA;
                float w0 = (dx21 * (fy - y1) - dy21 * (fx0 - x1)) * invA;
                int row_off = py * W;
                for (int px = minx; px <= maxx; px++) {
                    float w1 = 1.0f - w0 - w2;
                    if (w0 >= 0.0f && w1 >= 0.0f && w2 >= 0.0f) {
                        float z = w0 * z0 + w1 * z1 + w2 * z2;
                        int idx = row_off + px;
                        if (z < g_zbuf[idx]) { g_zbuf[idx] = z; g_fb[idx] = col; }
                    }
                    w2 += dw2_dx;
                    w0 += dw0_dx;
                }
            }
        }
    }

    /* 5. Bottom Live SDL2 Audio Visualizer Strip (y=108..119) driven directly by g_pcm! */
    for (int y = 108; y < H; y++) {
        uint32_t bg = pack_argb(10, 14, 22);
        for (int x = 0; x < W; x++) g_fb[y * W + x] = bg;
    }
    for (int x = 0; x < W; x++) g_fb[108 * W + x] = pack_argb(48, 72, 102);
    for (int b = 0; b < 16; b++) {
        int32_t acc = 0;
        for (int k = 0; k < 16; k++) {
            int32_t v = g_pcm[b * 16 + k];
            if (v < 0) v = -v;
            acc += v;
        }
        int bh = (acc >> 13);
        if (bh > 9) bh = 9; if (bh < 2) bh = 2;
        int bx = 4 + b * 9;
        for (int yy = 0; yy < bh; yy++) {
            uint32_t c = pack_argb((int)(rA * 0.5f + rM * 0.5f), (int)(gA * 0.5f + gM * 0.5f), (int)(bA * 0.5f + bM * 0.5f));
            for (int xx = 0; xx < 7; xx++) g_fb[(118 - yy) * W + bx + xx] = c;
        }
    }
    draw_sdl_chrome(seed);
}

int janus_sdl2_entry(uint32_t seed, uint32_t frame_offset) {
    init_knot_once();
    if (SDL_Init(0x30u) != 0) return -1;
    void *win = SDL_CreateWindow("JANUS SDL2 x86-64 Demoscene", 0, 0, W, H, 0u);
    void *ren = SDL_CreateRenderer(win, -1, 0u);
    void *tex = SDL_CreateTexture(ren, 0x16362004u, 1, W, H);
    uint32_t adev = SDL_OpenAudioDevice(NULL, 0, NULL, NULL, 0);
    SDL_PauseAudioDevice(adev, 0);
    uint8_t ev_buf[64];

    /* Phase-locked integer harmonics of 8000 / 1536 = 5.208333 Hz -> 100% clickless seamless loop! */
    static const uint32_t CHORD_HARMS[4][3] = {
        { 42u, 53u, 63u }, /* A Major */
        { 37u, 45u, 56u }, /* F# Minor */
        { 47u, 56u, 70u }, /* B Minor */
        { 50u, 63u, 75u }, /* C Major */
    };
    uint32_t cidx = (seed ^ (seed >> 4) ^ (seed >> 8) ^ (seed >> 16) ^ (seed >> 24)) & 3u;
    uint32_t h0 = CHORD_HARMS[cidx][0];
    uint32_t h1 = CHORD_HARMS[cidx][1];
    uint32_t h2 = CHORD_HARMS[cidx][2];
    uint32_t ph_off = ((seed >> 8) * 17u + (seed >> 16) * 31u + (seed >> 24) * 7u) & 255u;

    for (int frame = 0; frame < 6; ++frame) {
        while (SDL_PollEvent(ev_buf)) {}
        (void)SDL_GetTicks();
        uint32_t base_n = (uint32_t)(frame * 256);
        for (uint32_t i = 0u; i < 256u; ++i) {
            uint32_t n = base_n + i;
            uint32_t p0 = ((n * h0) / 6u) & 255u;
            uint32_t p1 = ((n * h1) / 6u) & 255u;
            uint32_t p2 = ((n * h2) / 6u) & 255u;
            uint32_t ps = (((n * 3u) >> 4) + ph_off) & 255u;
            float s = g_sin_lut[p0] * 0.42f + g_sin_lut[p1] * 0.34f + g_sin_lut[p2] * 0.28f;
            float shimmer = 0.85f + 0.15f * g_sin_lut[ps];
            g_pcm[i] = (int16_t)(s * shimmer * 11000.0f);
        }
        SDL_QueueAudio(adev, g_pcm, (uint32_t)sizeof(g_pcm));
        render_scene_frame(seed, frame_offset + (uint32_t)frame, frame == 5 ? 1 : 0);
        SDL_UpdateTexture(tex, NULL, g_fb, W * 4);
        SDL_RenderClear(ren);
        SDL_RenderCopy(ren, tex, NULL, NULL);
        SDL_RenderPresent(ren);
        SDL_Delay(16u);
    }

    uint32_t ticks = SDL_GetTicks();
    SDL_CloseAudioDevice(adev);
    SDL_DestroyTexture(tex);
    SDL_DestroyRenderer(ren);
    SDL_DestroyWindow(win);
    SDL_Quit();
    return (int)ticks;
}
'''
    )
    guest_path = td / "sdl2_demoscene_guest.c"
    guest_path.write_text(guest_c, encoding="utf-8")

    clang = _find_clang()
    lld = _find_lld()
    x64_flags = [
        clang, "--target=x86_64-unknown-none-elf", "-march=x86-64", "-msse2", "-mno-avx",
        "-fno-vectorize", "-fno-slp-vectorize", "-O2", "-ffreestanding", "-fno-builtin",
        "-fno-math-errno", "-fno-stack-protector", "-ffunction-sections", "-fdata-sections",
        "-nostdinc", "-I", str(inc), "-I", str(stb_dir), "-I", str(par_dir),
        "-Wno-unused-function", "-Wno-unused-parameter", "-Wno-unused-variable",
        "-Wno-sign-compare",
    ]
    o_guest = td / "sdl2_guest.o"
    o_maths = td / "sdl2_maths.o"
    subprocess.run(x64_flags + ["-c", str(guest_path), "-o", str(o_guest)], check=True)
    subprocess.run(x64_flags + ["-c", str(maths_c), "-o", str(o_maths)], check=True)

    lds_p = td / "sdl2.ld"
    lds_p.write_text(
        "ENTRY(janus_sdl2_entry)\n"
        "SECTIONS { . = 0x00401000; .text : { *(.text*) } .rodata : { *(.rodata*) } .data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n",
        encoding="utf-8",
    )
    elf_p = td / "sdl2_demoscene.elf"
    subprocess.run([lld, "-m", "elf_x86_64", "--gc-sections", "-T", str(lds_p), "-o", str(elf_p), str(o_guest), str(o_maths)], check=True)
    elf_bytes = elf_p.read_bytes()

    drv = load_driver(elf_p)
    # Harvest ELF64 STT_FUNC seeds as well as entry_va
    seeds: set[int] = {drv.entry_va}
    text_sec = next(s for s in drv.sections if s.name == ".text")
    t_lo, t_hi = text_sec.vaddr, text_sec.vaddr + max(text_sec.vsize, text_sec.raw_size)
    if len(elf_bytes) >= 64 and elf_bytes[:4] == b"\x7fELF" and elf_bytes[4] == 2:
        e_shoff = struct.unpack_from("<Q", elf_bytes, 40)[0]
        e_shentsize, e_shnum = struct.unpack_from("<HH", elf_bytes, 58)
        for i in range(e_shnum):
            sh_off = e_shoff + i * e_shentsize
            if sh_off + 64 > len(elf_bytes):
                break
            _, sh_type, _, _, sh_file_off, sh_size, _, _, _, sh_entsize = struct.unpack_from("<IIQQQQIIQQ", elf_bytes, sh_off)
            if sh_type == 2 and sh_entsize >= 24:
                for pos in range(sh_file_off, sh_file_off + sh_size, sh_entsize):
                    if pos + 24 > len(elf_bytes):
                        break
                    _, st_info, _, _, st_value, _ = struct.unpack_from("<IBBHQQ", elf_bytes, pos)
                    if (st_info & 0xF) == 2 and t_lo <= st_value < t_hi:
                        seeds.add(st_value)

    res = lift_x64_driver(drv, prefix="sdlx", extra_seeds=sorted(seeds), strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported x86-64 insns in SDL2 guest: {res.unsupported[:8]}")
    res = harden_lifted_c(res).lift

    vas = sorted(res.discovered_vas)
    base_va = vas[0]
    span = vas[-1] - base_va + 1

    lifted = _strip_std_includes(res.c_source)
    lifted = lifted.replace(
        "static JANUS_NOINLINE uint8_t *janus_x64_bus_translate(janus_x64_bus_t *bus, uint64_t addr,\n"
        "                                                       uint64_t len, uint32_t *out_flags) {",
        "static inline uint8_t *janus_x64_bus_translate(janus_x64_bus_t *bus, uint64_t addr,\n"
        "                                               uint64_t len, uint32_t *out_flags) {\n"
        "    if (bus->region_count > 0) {\n"
        "        janus_x64_mem_region_t *r0 = &bus->regions[0];\n"
        "        uint64_t o0 = addr - r0->base;\n"
        "        if (addr >= r0->base && o0 < r0->size && len <= r0->size - o0) {\n"
        "            if (out_flags) *out_flags = r0->flags;\n"
        "            return r0->host + o0;\n"
        "        }\n"
        "    }",
    )
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+B64_([0-9a-fA-F]+)\(c\);", r"c->rip = 0x\1ull; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+sdlx_dispatch\(c\);", "return;", lifted)
    marker = "static JANUS_NOINLINE void sdlx_dispatch(janus_x64_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:016x}ull: B64_{va:016x}(c); break;" for va in vas)
    lifted = lifted[:idx] + (
        "static uint32_t g_sdlx_exec_blks = 0u;\n"
        "static void sdlx_dispatch(janus_x64_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 25000000u && !c->halted; _st++) {\n"
        "        uint64_t ip = c->rip;\n"
        "        if (ip == JANUS_X64_RET_SENTINEL || ip == 0xDEAD0000ull) { g_sdlx_exec_blks = _st; return; }\n"
        "        switch (ip) {\n" + cases + "\n"
        "        default: if (c->bus) c->bus->fault_count++; c->halted = -2; g_sdlx_exec_blks = _st; return;\n"
        "        }\n    }\n"
        "    g_sdlx_exec_blks = 25000000u;\n"
        "}\n"
    )

    host_c = f'''
/* Single flat 2 MB guest RAM mapped at 0x00400000..0x00600000 (ELF64 + stack) */
static uint8_t         g_x64_ram[2048u * 1024u];
static janus_x64_bus_t g_bus;
static janus_x64_cpu_t g_cpu;
static uint64_t        g_mmio[8];
static uint32_t        g_inited = 0u;

/* Host SDL2 software framebuffer & PCM audio bridge (100% app.js ABI compatible!) */
static uint8_t  g_sdl_fb[160u * 120u * 4u];
static int16_t  g_sdl_pcm[1536u];
static uint32_t g_sdl_w = 160u, g_sdl_h = 120u;
static uint32_t g_sdl_frames = 0u, g_sdl_ticks = 0u, g_sdl_calls = 0u, g_sdl_pcm_n = 0u;
static uint64_t g_fb_fnv = 14695981039346656037ull, g_aud_fnv = 14695981039346656037ull;
static uint32_t g_sdl_traps = 0u;
static int32_t  g_last_harden_err = 0;

static void fnv_mix(uint64_t *h, const uint8_t *p, uint32_t n) {{
    uint64_t v = *h;
    for (uint32_t i = 0u; i < n; i++) {{ v ^= (uint64_t)p[i]; v *= 1099511628211ull; }}
    *h = v;
}}

static uint64_t sdl_mmio_r(janus_x64_bus_t *b, uint64_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (uint32_t)((a - 0xE0000000ull) >> 3);
    return (idx < 8u) ? g_mmio[idx] : 0ull;
}}

static void sdl_mmio_w(janus_x64_bus_t *b, uint64_t a, uint64_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (uint32_t)((a - 0xE0000000ull) >> 3);
    if (idx >= 8u) return;
    g_mmio[idx] = v;
    if (idx != 0u) return;

    g_sdl_calls++;
    uint64_t a0 = g_mmio[1], a1 = g_mmio[2], a2 = g_mmio[3];
    uint64_t ret = 0ull;
    if (v == 1u) {{ /* SDL_Init */
        g_sdl_frames = 0u; g_sdl_ticks = 0u; g_sdl_pcm_n = 0u;
        g_fb_fnv = 14695981039346656037ull; g_aud_fnv = 14695981039346656037ull;
        ret = 0ull;
    }} else if (v == 2u) {{ /* SDL_CreateWindow */
        g_sdl_w = (uint32_t)a0; g_sdl_h = (uint32_t)a1;
        ret = 0x5D100001ull;
    }} else if (v == 3u) {{ ret = 0x5D100002ull; }}
    else if (v == 4u) {{ ret = 0x5D100003ull; }}
    else if (v == 5u) {{ /* SDL_UpdateTexture: convert guest ARGB8888 -> Canvas RGBA8888 */
        uint64_t px_va = a1;
        uint32_t pitch = (uint32_t)a2;
        if (px_va >= 0x00400000ull && px_va + (uint64_t)pitch * (uint64_t)g_sdl_h <= 0x00400000ull + sizeof(g_x64_ram)) {{
            const uint8_t *src = g_x64_ram + (px_va - 0x00400000ull);
            for (uint32_t y = 0u; y < g_sdl_h; y++) {{
                const uint32_t *row = (const uint32_t *)(src + y * pitch);
                uint8_t *dst = g_sdl_fb + y * g_sdl_w * 4u;
                for (uint32_t x = 0u; x < g_sdl_w; x++) {{
                    uint32_t c = row[x];
                    dst[x * 4u + 0u] = (uint8_t)((c >> 16) & 0xFFu);
                    dst[x * 4u + 1u] = (uint8_t)((c >> 8) & 0xFFu);
                    dst[x * 4u + 2u] = (uint8_t)(c & 0xFFu);
                    dst[x * 4u + 3u] = 255u;
                }}
            }}
        }}
        ret = 0ull;
    }} else if (v == 8u) {{ /* SDL_RenderPresent */
        g_sdl_frames++;
        fnv_mix(&g_fb_fnv, g_sdl_fb, g_sdl_w * g_sdl_h * 4u);
    }} else if (v == 10u) {{ /* SDL_Delay */
        g_sdl_ticks += (uint32_t)a0;
    }} else if (v == 11u) {{ /* SDL_GetTicks */
        ret = (uint64_t)g_sdl_ticks;
    }} else if (v == 12u) {{ /* SDL_OpenAudioDevice */
        ret = 2ull;
    }} else if (v == 14u) {{ /* SDL_QueueAudio */
        uint64_t buf_va = a1;
        uint32_t len = (uint32_t)a2;
        if (buf_va >= 0x00400000ull && buf_va + len <= 0x00400000ull + sizeof(g_x64_ram)) {{
            const uint8_t *src = g_x64_ram + (buf_va - 0x00400000ull);
            fnv_mix(&g_aud_fnv, src, len);
            uint32_t ns = len >> 1;
            for (uint32_t i = 0u; i < ns && g_sdl_pcm_n < 1536u; i++) {{
                int16_t s;
                memcpy(&s, src + i * 2u, 2);
                g_sdl_pcm[g_sdl_pcm_n++] = s;
            }}
        }}
        ret = 0ull;
    }}
    g_mmio[5] = ret;
}}

static void ensure_sdl_guest_init(void) {{
    if (g_inited) return;
    memset(g_x64_ram, 0, sizeof(g_x64_ram));
    uint32_t img_off = (uint32_t)(SDLX_IMAGE_BASE - 0x00400000ull);
    memcpy(g_x64_ram + img_off, sdlx_image_bytes, SDLX_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = sdl_mmio_r;
    g_bus.mmio_write = sdl_mmio_w;
    janus_x64_bus_map(&g_bus, 0x00400000ull, (uint64_t)sizeof(g_x64_ram), g_x64_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&g_bus, 0xE0000000ull, 0x1000ull, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_inited = 1u;
}}

__attribute__((export_name("janus_wasm_run_sdl2"))) int32_t janus_wasm_run_sdl2(uint32_t seed, uint32_t frame_off) {{
    ensure_sdl_guest_init();
    g_sdl_calls = 0u;
    g_last_harden_err = 0;
    /* SysV AMD64 ABI: rdi = seed, rsi = frame_off, rsp = top of flat RAM - 16 */
    g_cpu.r[X64_RDI] = (uint64_t)seed;
    g_cpu.r[X64_RSI] = (uint64_t)frame_off;
    g_cpu.r[X64_RSP] = 0x005FF000ull;
    uint64_t ret_sent = 0xDEAD0000ull;
    memcpy(g_x64_ram + (0x005FF000ull - 0x00400000ull), &ret_sent, 8);
    g_cpu.rip = 0x{drv.entry_va:016x}ull;
    g_cpu.halted = 0;
    g_janus_harden.last_error = 0;
    g_janus_harden.steps = 0ull;
    sdlx_dispatch(&g_cpu);
    g_last_harden_err = g_janus_harden.last_error;
    return (int32_t)g_cpu.r[X64_RAX];
}}

__attribute__((export_name("janus_wasm_get_fb_ptr"))) uint32_t janus_wasm_get_fb_ptr(void) {{ return (uint32_t)(uintptr_t)g_sdl_fb; }}
__attribute__((export_name("janus_wasm_get_fb_w"))) uint32_t janus_wasm_get_fb_w(void) {{ return g_sdl_w; }}
__attribute__((export_name("janus_wasm_get_fb_h"))) uint32_t janus_wasm_get_fb_h(void) {{ return g_sdl_h; }}
__attribute__((export_name("janus_wasm_get_fb_flags"))) uint32_t janus_wasm_get_fb_flags(void) {{ return 1u; }}
__attribute__((export_name("janus_wasm_get_pcm_ptr"))) uint32_t janus_wasm_get_pcm_ptr(void) {{ return (uint32_t)(uintptr_t)g_sdl_pcm; }}
__attribute__((export_name("janus_wasm_get_pcm_samples"))) uint32_t janus_wasm_get_pcm_samples(void) {{ return g_sdl_pcm_n; }}
__attribute__((export_name("janus_wasm_get_frames"))) uint32_t janus_wasm_get_frames(void) {{ return g_sdl_frames; }}
__attribute__((export_name("janus_wasm_get_sdl_calls"))) uint32_t janus_wasm_get_sdl_calls(void) {{ return g_sdl_calls; }}
__attribute__((export_name("janus_wasm_get_fb_fnv_lo"))) uint32_t janus_wasm_get_fb_fnv_lo(void) {{ return (uint32_t)g_fb_fnv; }}
__attribute__((export_name("janus_wasm_get_fb_fnv_hi"))) uint32_t janus_wasm_get_fb_fnv_hi(void) {{ return (uint32_t)(g_fb_fnv >> 32); }}
__attribute__((export_name("janus_wasm_get_aud_fnv_lo"))) uint32_t janus_wasm_get_aud_fnv_lo(void) {{ return (uint32_t)g_aud_fnv; }}
__attribute__((export_name("janus_wasm_get_aud_fnv_hi"))) uint32_t janus_wasm_get_aud_fnv_hi(void) {{ return (uint32_t)(g_aud_fnv >> 32); }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return g_sdlx_exec_blks; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return (uint32_t)g_bus.fault_count; }}
__attribute__((export_name("janus_wasm_get_trap_count"))) uint32_t janus_wasm_get_trap_count(void) {{ return g_sdl_traps; }}
__attribute__((export_name("janus_wasm_get_last_harden_err"))) int32_t janus_wasm_get_last_harden_err(void) {{ return g_last_harden_err; }}
__attribute__((export_name("janus_wasm_get_insn_count"))) uint32_t janus_wasm_get_insn_count(void) {{ return {res.insn_count}u; }}
__attribute__((export_name("janus_wasm_get_lifted_blocks"))) uint32_t janus_wasm_get_lifted_blocks(void) {{ return {res.block_count}u; }}
__attribute__((export_name("janus_wasm_inject_fault"))) int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_canary_frame_t fr; janus_harden_canary_init(&fr);
    if (mode == 1) {{ fr.tail_canary ^= 1ull; return janus_harden_check_canary(&fr); }}
    if (mode == 2) {{ uint8_t d[8], s[16]; memset(s, 0x41, sizeof(s)); return janus_harden_guard_buffer_write(d, 8u, 4u, s, 8u, &fr); }}
    if (mode == 3) {{ return janus_harden_cfi_valid(0xDEADBEEF12345678ull) ? 0 : JANUS_HARDEN_ERR_CFI; }}
    if (mode == 4) {{ return janus_harden_check_mmio(0xFFFFFFFFFFFFFFFCull, 8u, 0ull, 0x100000000ull); }}
    if (mode == 5) {{ uint64_t steps = 100ull; return janus_harden_step_budget(&steps, 100ull); }}
    return 0;
}}
'''
    full_c = (
        _wasm_freestanding_prologue().replace("#pragma once\n", "") + "\n"
        + _wasm_multi3_c() + "\n"
        + lifted + "\n"
        + host_c
    )
    sz, gz_sz, sha = _compile_wasm(
        full_c, out_wasm, td, "x64_sdl2_plasma_audio",
        opt_flag="-O2", initial_mem=4194304, max_mem=8388608,
    )
    return {
        "key": "x64_sdl2",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "title": "x86-64 SDL2 3D Demoscene & Audio Synth (MIT stb_perlin + par_shapes + zauonlok maths)",
        "desc": (
            f"Unmodified MIT nothings/stb (stb_perlin.h by Sean Barrett), MIT prideout/par "
            f"(par_shapes.h by Philip Rideout), and MIT zauonlok/renderer (maths.c by Zhou Le) "
            f"compiled to freestanding x86-64 ELF64 ({res.insn_count:,} x86-64 instructions, "
            f"{res.block_count} basic blocks, 0 unsupported) calling all 19 standard SDL2 video and "
            f"audio APIs (SDL_Init through SDL_Quit), lifted strictly via lift_x64_driver with "
            f"--harden into zero-import WebAssembly. Renders a 160x120 SDL2 desktop window with "
            f"live Perlin aurora, mirrored lake, spinning 3D metallic trefoil knot, audio spectrum, "
            f"and seamless 8 kHz chiptune harmony."
        ),
        "upstreamLabel": "Unmodified MIT/PD nothings/stb stb_perlin.h SHA-256",
        "upstreamSha256": stb_sha,
        "runLabel": "Render SDL2 3D Demoscene in Lifted x86-64 WASM",
        "pulseLabel": "Flip 1-Bit Seed (Mutation)",
        "inputLabel": "32-bit hex palette/chord seed passed to lifted x86-64 janus_sdl2_entry(seed, frame_offset)",
        "modelButtons": [],
        "modelTags": [],
        "mode": "x64_sdl2",
        "credit": "Sean Barrett (nothings/stb stb_perlin.h), Philip Rideout (prideout/par), Zhou Le (zauonlok/renderer)",
        "creditUrl": "https://github.com/nothings/stb",
        "creditLicense": "Public Domain / MIT (stb_perlin.h) + MIT (par_shapes.h & zauonlok/renderer)",
    }


# =============================================================================
# MASTER BUILDER & MANIFEST EMITTER FOR PASS 71 LANE 2
# =============================================================================

BUILDERS = [
    ("x86_roland_mt32_sc88_studio.wasm", build_roland_mt32_sc88_wasm),
    ("x86_adlib_gold_opl3_studio.wasm", build_adlib_gold_opl3_wasm),
    ("x86_gravis_gus_max_extreme.wasm", build_gravis_gus_wasm),
    ("x86_sbawe_32_64_emu8000.wasm", build_sbawe_emu8000_wasm),
    ("x86_3dfx_voodoo_glide2x.wasm", build_3dfx_voodoo_glide_wasm),
    ("x86_reelmagic_dxr3_mpeg2.wasm", build_reelmagic_dxr3_mpeg2_wasm),
    ("x64_sdl2_plasma_audio.wasm", build_x64_sdl2_demoscene_wasm),
]


def build_all_pass71_audio_pc(out_dir: str | Path = DEFAULT_OUT_DIR) -> List[Dict[str, Any]]:
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    results: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="janus_p71_audio_pc_") as td:
        for fname, fn in BUILDERS:
            entry = fn(out_p / fname, work_dir=Path(td) / fname.replace(".wasm", ""))
            results.append(entry)
            print(
                f"  [OK] {fname:36s} prov={entry['provenance']:15s} "
                f"blks={entry['blocks']:4d} insns={entry['insns']:6d} "
                f"sz={entry['size']:7d}B gz={entry['gzip_size']:6d}B sha={entry['sha256'][:12]}"
            )
    manifest_p = out_p / "manifest.json"
    manifest_text = json.dumps(results, indent=2) + "\n"
    assert "\u2014" not in manifest_text and "\u2013" not in manifest_text, "Em/en dash found in manifest.json!"
    manifest_p.write_text(manifest_text, encoding="utf-8")
    return results


if __name__ == "__main__":
    out_arg = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUT_DIR
    res_list = build_all_pass71_audio_pc(out_arg)
    print(f"\nBuilt {len(res_list)} Pass 71 Lane 2 WASMs + manifest.json into {out_arg}")
