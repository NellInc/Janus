#!/usr/bin/env python3
"""JANUS Sprint 86 (T030): Compact Sharded Re-Lifter for Heavy Upstream Apps
(Freedoom, Alpine Lua 5.4, Win64 TCC 0.9.27, macOS Minisign 2.0.0, Alpine libpng16).

Uses function-grouped multi-block shards, outlined `--harden`, packed x86-64 helpers,
LZSS guest image compression, Clang `-Oz -mtail-call -fno-builtin`, and safe
`wasm-opt -Oz` (STRICTLY ZERO Binaryen `--traps-never-happen` / `-tnh`), with
mandatory live Node.js functional + 5/5 `--harden` trap verification before replacing
any `.wasm` file in `docs/assets/wasm/`.

License: Apache-2.0
"""
from __future__ import annotations

import argparse
import concurrent.futures
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.relift_remaining_upstream import (
    _compile_sharded_wasm,
    _PGO_TRACE_CODEC_JS,
    _PGO_TRACE_MINISIGN_JS,
)
from scripts.relift_top_upstream_wasms import _find_tools, lzss_compress, _emit_c_byte_array, COMPACT_HARDEN_C, COMPACT_HARDEN_H, LZSS_DECOMP_C

WASM_DIR = REPO_ROOT / "docs" / "assets" / "wasm"


# ---------------------------------------------------------------------------
# Freestanding C helpers for Lua 5.4 / Win64 TCC / macOS Minisign harnesses
# ---------------------------------------------------------------------------
_FREESTANDING_MATH_FMT_C = r'''
static int fs_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}
static int fs_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (a[i] != b[i] || !a[i]) return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
    }
    return 0;
}
static const char *fs_strchr(const char *s, int c) {
    for (; *s; ++s) if ((uint8_t)*s == (uint8_t)c) return s;
    return c == 0 ? s : (const char *)0;
}
static const char *fs_strstr(const char *h, const char *n) {
    if (!*n) return h;
    size_t nl = strlen(n);
    for (; *h; ++h) if (fs_strncmp(h, n, nl) == 0) return h;
    return (const char *)0;
}
static int fs_tolower(int c) { return (c >= 'A' && c <= 'Z') ? (c + 32) : c; }
static int fs_toupper(int c) { return (c >= 'a' && c <= 'z') ? (c - 32) : c; }
static int fs_isspace(int c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; }
static int fs_islower(int c) { return c >= 'a' && c <= 'z'; }
static int fs_isupper(int c) { return c >= 'A' && c <= 'Z'; }
static int fs_isdigit(int c) { return c >= '0' && c <= '9'; }
static int fs_isalpha(int c) { return fs_islower(c) || fs_isupper(c); }
static int fs_isalnum(int c) { return fs_isalpha(c) || fs_isdigit(c); }
static int fs_isxdigit(int c) { return fs_isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
static int fs_iscntrl(int c) { return (c >= 0 && c < 32) || c == 127; }
static int fs_ispunct(int c) { return (c >= 33 && c <= 126) && !fs_isalnum(c); }

static inline double fs_u64_f64(uint64_t u) { double d; memcpy(&d, &u, 8); return d; }
static inline uint64_t fs_f64_u64(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static double fs_fabs(double x) { return fs_u64_f64(fs_f64_u64(x) & 0x7FFFFFFFFFFFFFFFull); }
static double fs_floor(double x) {
    if (x != x || fs_fabs(x) >= 4503599627370496.0) return x;
    int64_t i = (int64_t)x;
    return (x < (double)i) ? (double)(i - 1) : (double)i;
}
static double fs_ceil(double x) {
    if (x != x || fs_fabs(x) >= 4503599627370496.0) return x;
    int64_t i = (int64_t)x;
    return (x > (double)i) ? (double)(i + 1) : (double)i;
}
static double fs_sqrt(double x) {
    if (x <= 0.0) return x == 0.0 ? 0.0 : (0.0 / 0.0);
    double g = x > 1.0 ? x * 0.5 : 1.0;
    for (int i = 0; i < 64; ++i) { double ng = 0.5 * (g + x / g); if (ng == g) break; g = ng; }
    return g;
}
static double fs_fmod(double a, double b) {
    if (b == 0.0) return 0.0 / 0.0;
    double q = a / b;
    double iq = (q >= 0.0) ? fs_floor(q) : fs_ceil(q);
    return a - iq * b;
}
static double fs_ldexp(double x, int e) {
    if (x == 0.0 || x != x) return x;
    while (e > 512) { x *= fs_u64_f64((uint64_t)(1023 + 512) << 52); e -= 512; }
    while (e < -512) { x *= fs_u64_f64((uint64_t)(1023 - 512) << 52); e += 512; }
    return x * fs_u64_f64((uint64_t)(1023 + e) << 52);
}
static double fs_frexp(double x, int *exp_out) {
    if (x == 0.0) { if (exp_out) *exp_out = 0; return 0.0; }
    uint64_t b = fs_f64_u64(x);
    int e = (int)((b >> 52) & 0x7FFu) - 1022;
    if (exp_out) *exp_out = e;
    return fs_u64_f64((b & 0x800FFFFFFFFFFFFFull) | 0x3FE0000000000000ull);
}
static double fs_exp(double x) {
    if (x > 709.0) return 1e308 * 10.0;
    if (x < -745.0) return 0.0;
    const double INV_LN2 = 1.44269504088896340736, LN2 = 0.69314718055994530942;
    int k = (int)fs_floor(x * INV_LN2 + 0.5);
    double r = x - (double)k * LN2;
    double term = 1.0, sum = 1.0;
    for (int i = 1; i <= 14; ++i) { term *= r / (double)i; sum += term; }
    return fs_ldexp(sum, k);
}
static double fs_log(double x) {
    if (x <= 0.0) return -1e308 * 10.0;
    int e = 0;
    double m = fs_frexp(x, &e);
    if (m < 0.7071067811865475) { m *= 2.0; e -= 1; }
    double y = (m - 1.0) / (m + 1.0), y2 = y * y, yp = y, sum = 0.0;
    for (int k = 1; k <= 19; k += 2) { sum += yp / (double)k; yp *= y2; }
    return 2.0 * sum + (double)e * 0.69314718055994530942;
}
static double fs_log2(double x) { return fs_log(x) * 1.44269504088896340736; }
static double fs_log10(double x) { return fs_log(x) * 0.43429448190325182765; }
static double fs_pow(double a, double b) {
    if (b == 0.0) return 1.0;
    if (a == 0.0) return b > 0.0 ? 0.0 : (1.0 / 0.0);
    if (a < 0.0) {
        double fb = fs_floor(b);
        if (fb == b) {
            double r = fs_exp(b * fs_log(-a));
            return (((int64_t)fb) & 1) ? -r : r;
        }
        return 0.0 / 0.0;
    }
    return fs_exp(b * fs_log(a));
}
static double fs_sin(double x) {
    const double TWO_PI = 6.28318530717958647692, PI = 3.14159265358979323846;
    x = fs_fmod(x, TWO_PI);
    if (x > PI) x -= TWO_PI; else if (x < -PI) x += TWO_PI;
    double x2 = x * x, term = x, sum = x;
    for (int i = 1; i <= 11; ++i) { term = -term * x2 / (double)((2*i) * (2*i + 1)); sum += term; }
    return sum;
}
static double fs_cos(double x) { return fs_sin(x + 1.57079632679489661923); }
static double fs_tan(double x) { double c = fs_cos(x); return c == 0.0 ? 0.0 : fs_sin(x) / c; }

static double fs_strtod(const char *s, const char **endp) {
    const char *p = s;
    while (fs_isspace((uint8_t)*p)) p++;
    int neg = 0;
    if (*p == '-') { neg = 1; p++; } else if (*p == '+') p++;
    double val = 0.0;
    int any = 0;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
        while (fs_isxdigit((uint8_t)*p)) {
            int d = fs_isdigit((uint8_t)*p) ? (*p - '0') : (fs_tolower((uint8_t)*p) - 'a' + 10);
            val = val * 16.0 + (double)d; p++; any = 1;
        }
        if (*p == '.') {
            p++; double scale = 1.0 / 16.0;
            while (fs_isxdigit((uint8_t)*p)) {
                int d = fs_isdigit((uint8_t)*p) ? (*p - '0') : (fs_tolower((uint8_t)*p) - 'a' + 10);
                val += (double)d * scale; scale /= 16.0; p++; any = 1;
            }
        }
        if (any && (*p == 'p' || *p == 'P')) {
            p++; int eneg = 0; if (*p == '-') { eneg = 1; p++; } else if (*p == '+') p++;
            int ex = 0; while (fs_isdigit((uint8_t)*p)) { ex = ex * 10 + (*p - '0'); p++; }
            val = fs_ldexp(val, eneg ? -ex : ex);
        }
    } else {
        while (fs_isdigit((uint8_t)*p)) { val = val * 10.0 + (double)(*p - '0'); p++; any = 1; }
        if (*p == '.') {
            p++; double scale = 0.1;
            while (fs_isdigit((uint8_t)*p)) { val += (double)(*p - '0') * scale; scale *= 0.1; p++; any = 1; }
        }
        if (any && (*p == 'e' || *p == 'E')) {
            p++; int eneg = 0; if (*p == '-') { eneg = 1; p++; } else if (*p == '+') p++;
            int ex = 0; while (fs_isdigit((uint8_t)*p)) { ex = ex * 10 + (*p - '0'); p++; }
            if (ex > 308) ex = 308;
            double p10 = 1.0; for (int k = 0; k < ex; ++k) p10 *= 10.0;
            val = eneg ? (val / p10) : (val * p10);
        }
    }
    if (endp) *endp = any ? p : s;
    return neg ? -val : val;
}

static size_t fs_fmt_uint(uint64_t v, unsigned base, int upper, int width, int zpad, char *dst, size_t cap) {
    char tmp[32]; int n = 0;
    const char *dg = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    if (v == 0) tmp[n++] = '0';
    else while (v > 0 && n < 30) { tmp[n++] = dg[v % base]; v /= base; }
    while (n < width && n < 30) tmp[n++] = zpad ? '0' : ' ';
    size_t out = 0;
    while (n > 0 && out + 1 < cap) dst[out++] = tmp[--n];
    dst[out] = 0;
    return out;
}
static size_t fs_fmt_int(int64_t sv, int width, int zpad, char *dst, size_t cap) {
    char tmp[36]; int n = 0; int neg = sv < 0;
    uint64_t uv = neg ? (uint64_t)(-(sv + 1)) + 1ull : (uint64_t)sv;
    if (uv == 0) tmp[n++] = '0';
    else while (uv > 0 && n < 30) { tmp[n++] = (char)('0' + (uv % 10u)); uv /= 10u; }
    if (neg && !zpad) tmp[n++] = '-';
    while (n < (neg && zpad ? width - 1 : width) && n < 30) tmp[n++] = zpad ? '0' : ' ';
    if (neg && zpad) tmp[n++] = '-';
    size_t out = 0;
    while (n > 0 && out + 1 < cap) dst[out++] = tmp[--n];
    dst[out] = 0;
    return out;
}
static size_t fs_fmt_double(double v, int prec, int is_g, char *dst, size_t cap) {
    size_t out = 0;
    if (v != v) { const char *s = "nan"; while (*s && out + 1 < cap) dst[out++] = *s++; dst[out] = 0; return out; }
    if (v < 0.0) { if (out + 1 < cap) dst[out++] = '-'; v = -v; }
    if (v > 1e308) { const char *s = "inf"; while (*s && out + 1 < cap) dst[out++] = *s++; dst[out] = 0; return out; }
    if (prec < 0) prec = is_g ? 14 : 6;
    if (prec > 14) prec = 14;
    double p10 = 1.0;
    for (int i = 0; i < prec; ++i) p10 *= 10.0;
    double rv = fs_floor(v * p10 + 0.5);
    uint64_t ip = (uint64_t)fs_floor(rv / p10);
    uint64_t fp = (uint64_t)(rv - (double)ip * p10);
    if (fp >= (uint64_t)p10) { ip++; fp = 0; }
    char ib[32]; size_t il = fs_fmt_uint(ip, 10, 0, 0, 0, ib, sizeof(ib));
    for (size_t i = 0; i < il && out + 1 < cap; ++i) dst[out++] = ib[i];
    if (prec > 0) {
        char fb[20];
        for (int i = prec - 1; i >= 0; --i) { fb[i] = (char)('0' + (fp % 10u)); fp /= 10u; }
        int flen = prec;
        if (is_g) { while (flen > 0 && fb[flen - 1] == '0') flen--; }
        if (flen > 0 && out + 1 < cap) {
            dst[out++] = '.';
            for (int i = 0; i < flen && out + 1 < cap; ++i) dst[out++] = fb[i];
        }
    }
    dst[out] = 0;
    return out;
}
'''


def _build_lua54_wasm_tail(drv: Any) -> str:
    imp_table_c = "\n".join(f'    "{imp.name}",' for imp in drv.imports)
    got_vas = {imp.name: imp.iat_va for imp in drv.imports}
    exps = drv.exports
    return f'''
#define WASM_EXPORT __attribute__((visibility("default")))
{_FREESTANDING_MATH_FMT_C}

static const char *IMP_NAMES[] = {{
{imp_table_c}
}};
static const uint32_t IMP_COUNT = {len(drv.imports)}u;

static uint8_t g_img_ram[LUA54_IMAGE_SIZE];
static uint8_t g_stack_ram[512 * 1024];
static uint8_t g_heap[8 * 1024 * 1024];
static size_t g_heap_off = 32;
static uint8_t g_data[65536];
static uint8_t g_fs[4096];
static uint8_t g_script_buf[32768];
static uint8_t g_stdout_buf[65536];
static uint8_t g_stderr_buf[16384];
static uint32_t g_stdout_len = 0, g_stderr_len = 0;
static uint32_t g_imp_calls = 0, g_blocks = 0, g_faults = 0;

static const uint64_t HEAP_BASE   = 0x0000000060000000ull;
static const uint64_t DATA_BASE   = 0x0000000050000000ull;
static const uint64_t FS_BASE     = 0x0000000070000000ull;
static const uint64_t STDIN_FP    = 0x0000000050000180ull;
static const uint64_t STDOUT_FP   = 0x0000000050000200ull;
static const uint64_t STDERR_FP   = 0x0000000050000280ull;
static const uint64_t STDIN_SLOT  = 0x0000000050000300ull;
static const uint64_t STDOUT_SLOT = 0x0000000050000308ull;
static const uint64_t STDERR_SLOT = 0x0000000050000310ull;
static const uint64_t ERRNO_VA    = 0x0000000050000320ull;
static const uint64_t LCONV_VA    = 0x0000000050000400ull;
static const uint64_t DEC_PT_VA   = 0x0000000050000500ull;

static uint64_t g_alloc(size_t sz) {{
    size_t off = (g_heap_off + 16u + 15u) & ~15u;
    if (!sz) sz = 16;
    if (off + sz > sizeof(g_heap)) return 0;
    *(uint64_t *)(g_heap + off - 16u) = (uint64_t)sz;
    memset(g_heap + off, 0, sz);
    g_heap_off = off + sz;
    return HEAP_BASE + off;
}}

static void r_cstr(janus_x64_bus_t *b, uint64_t va, char *d, size_t m) {{
    size_t i = 0;
    if (!va) {{ d[0] = 0; return; }}
    for (; i + 1 < m; ++i) {{
        uint8_t ch = janus_x64_mem_r8(b, va + i);
        d[i] = (char)ch;
        if (!ch) return;
    }}
    d[i] = 0;
}}
static void w_cstr(janus_x64_bus_t *b, uint64_t va, const char *s) {{
    size_t n = strlen(s) + 1;
    for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(b, va + i, (uint8_t)s[i]);
}}
static void out_append(int is_err, const char *s, size_t n) {{
    for (size_t i = 0; i < n; ++i) {{
        if (!is_err && g_stdout_len < sizeof(g_stdout_buf)) g_stdout_buf[g_stdout_len++] = (uint8_t)s[i];
        else if (is_err && g_stderr_len < sizeof(g_stderr_buf)) g_stderr_buf[g_stderr_len++] = (uint8_t)s[i];
    }}
}}

static size_t format_lua_snprintf(janus_x64_bus_t *bus, uint64_t fmt_va, const uint64_t *iargs, const double *dargs, char *out, size_t cap) {{
    char fmt[512];
    r_cstr(bus, fmt_va, fmt, sizeof(fmt));
    size_t pos = 0;
    int ii = 0, di = 0;
    for (size_t i = 0; fmt[i] && pos + 1 < cap; ++i) {{
        if (fmt[i] != '%') {{ out[pos++] = fmt[i]; continue; }}
        ++i;
        if (fmt[i] == '%') {{ out[pos++] = '%'; continue; }}
        int zpad = 0, width = 0, prec = -1;
        while (fmt[i] == '-' || fmt[i] == '+' || fmt[i] == ' ' || fmt[i] == '0' || fmt[i] == '#') {{
            if (fmt[i] == '0') zpad = 1;
            ++i;
        }}
        while (fmt[i] >= '0' && fmt[i] <= '9') {{ width = width * 10 + (fmt[i] - '0'); ++i; }}
        if (fmt[i] == '.') {{
            ++i; prec = 0;
            while (fmt[i] >= '0' && fmt[i] <= '9') {{ prec = prec * 10 + (fmt[i] - '0'); ++i; }}
        }}
        while (fmt[i] == 'l' || fmt[i] == 'h' || fmt[i] == 'z' || fmt[i] == 'j' || fmt[i] == 't') ++i;
        char conv = fmt[i];
        char tmp[512]; tmp[0] = 0;
        if (conv == 's') {{
            r_cstr(bus, (ii < 6) ? iargs[ii++] : 0, tmp, sizeof(tmp));
            if (prec >= 0 && (size_t)prec < strlen(tmp)) tmp[prec] = 0;
        }} else if (conv == 'c') {{
            tmp[0] = (char)((ii < 6) ? iargs[ii++] : 0); tmp[1] = 0;
        }} else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A') {{
            double dv = (di < 8) ? dargs[di++] : 0.0;
            fs_fmt_double(dv, prec, (conv == 'g' || conv == 'G'), tmp, sizeof(tmp));
        }} else if (conv == 'd' || conv == 'i') {{
            int64_t v = (int64_t)((ii < 6) ? iargs[ii++] : 0);
            fs_fmt_int(v, width, zpad, tmp, sizeof(tmp));
        }} else if (conv == 'u') {{
            uint64_t v = (ii < 6) ? iargs[ii++] : 0;
            fs_fmt_uint(v, 10, 0, width, zpad, tmp, sizeof(tmp));
        }} else if (conv == 'x' || conv == 'X' || conv == 'o' || conv == 'p') {{
            uint64_t v = (ii < 6) ? iargs[ii++] : 0;
            fs_fmt_uint(v, conv == 'o' ? 8 : 16, conv == 'X', width, zpad, tmp, sizeof(tmp));
        }} else {{
            tmp[0] = conv; tmp[1] = 0;
        }}
        size_t tl = strlen(tmp);
        if (pos + tl >= cap) tl = cap - 1 - pos;
        memcpy(out + pos, tmp, tl);
        pos += tl;
    }}
    out[pos] = 0;
    return pos;
}}

static void on_libc_lua(janus_x64_cpu_t *c, uint32_t idx) {{
    g_imp_calls++;
    const char *fn = (idx < IMP_COUNT) ? IMP_NAMES[idx] : "UNKNOWN";
    uint64_t a0 = c->r[X64_RDI], a1 = c->r[X64_RSI], a2 = c->r[X64_RDX], a3 = c->r[X64_RCX], a4 = c->r[X64_R8], a5 = c->r[X64_R9];
    uint64_t ret = 0;

    if (fs_strcmp(fn, "_setjmp") == 0) {{
        uint64_t saved_rip = x64_pop64(c);
        if (a0) {{
            janus_x64_mem_w64(c->bus, a0 + 0ull,  c->r[X64_RBX]);
            janus_x64_mem_w64(c->bus, a0 + 8ull,  c->r[X64_RBP]);
            janus_x64_mem_w64(c->bus, a0 + 16ull, c->r[X64_R12]);
            janus_x64_mem_w64(c->bus, a0 + 24ull, c->r[X64_R13]);
            janus_x64_mem_w64(c->bus, a0 + 32ull, c->r[X64_R14]);
            janus_x64_mem_w64(c->bus, a0 + 40ull, c->r[X64_R15]);
            janus_x64_mem_w64(c->bus, a0 + 48ull, c->r[X64_RSP]);
            janus_x64_mem_w64(c->bus, a0 + 56ull, saved_rip);
        }}
        c->r[X64_RAX] = 0;
        c->rip = saved_rip;
        return;
    }} else if (fs_strcmp(fn, "_longjmp") == 0) {{
        uint64_t val = (a1 != 0) ? a1 : 1ull;
        if (a0) {{
            c->r[X64_RBX] = janus_x64_mem_r64(c->bus, a0 + 0ull);
            c->r[X64_RBP] = janus_x64_mem_r64(c->bus, a0 + 8ull);
            c->r[X64_R12] = janus_x64_mem_r64(c->bus, a0 + 16ull);
            c->r[X64_R13] = janus_x64_mem_r64(c->bus, a0 + 24ull);
            c->r[X64_R14] = janus_x64_mem_r64(c->bus, a0 + 32ull);
            c->r[X64_R15] = janus_x64_mem_r64(c->bus, a0 + 40ull);
            c->r[X64_RSP] = janus_x64_mem_r64(c->bus, a0 + 48ull);
            c->rip = janus_x64_mem_r64(c->bus, a0 + 56ull);
            c->r[X64_RAX] = val;
            return;
        }}
        c->halted = 1;
        return;
    }} else if (fs_strcmp(fn, "realloc") == 0) {{
        if (a1 == 0) ret = 0;
        else {{
            uint64_t np = g_alloc((size_t)a1);
            if (a0 >= HEAP_BASE && a0 < HEAP_BASE + sizeof(g_heap) && np) {{
                size_t osz = (size_t)*(uint64_t *)(g_heap + (a0 - HEAP_BASE) - 16u);
                size_t cp = osz < (size_t)a1 ? osz : (size_t)a1;
                memcpy(g_heap + (np - HEAP_BASE), g_heap + (a0 - HEAP_BASE), cp);
            }}
            ret = np;
        }}
    }} else if (fs_strcmp(fn, "free") == 0 || fs_strcmp(fn, "fflush") == 0 || fs_strcmp(fn, "getenv") == 0 ||
               fs_strcmp(fn, "setlocale") == 0 || fs_strcmp(fn, "flockfile") == 0 || fs_strcmp(fn, "funlockfile") == 0) {{
        ret = 0;
    }} else if (fs_strcmp(fn, "localeconv") == 0) {{
        ret = LCONV_VA;
    }} else if (fs_strcmp(fn, "__errno_location") == 0) {{
        ret = ERRNO_VA;
    }} else if (fs_strcmp(fn, "fwrite") == 0) {{
        int is_err = (a3 == STDERR_FP);
        size_t tot = (size_t)(a1 * a2);
        for (size_t i = 0; i < tot; ++i) {{
            char ch = (char)janus_x64_mem_r8(c->bus, a0 + i);
            out_append(is_err, &ch, 1);
        }}
        ret = a2;
    }} else if (fs_strcmp(fn, "fputc") == 0 || fs_strcmp(fn, "putchar") == 0) {{
        int is_err = (fs_strcmp(fn, "fputc") == 0 && a1 == STDERR_FP);
        char ch = (char)a0; out_append(is_err, &ch, 1); ret = (uint8_t)ch;
    }} else if (fs_strcmp(fn, "fputs") == 0 || fs_strcmp(fn, "puts") == 0) {{
        char buf[1024]; r_cstr(c->bus, a0, buf, sizeof(buf));
        int is_err = (fs_strcmp(fn, "fputs") == 0 && a1 == STDERR_FP);
        out_append(is_err, buf, strlen(buf));
        if (fs_strcmp(fn, "puts") == 0) out_append(0, "\\n", 1);
        ret = 0;
    }} else if (fs_strcmp(fn, "strlen") == 0) {{
        size_t n = 0; while (janus_x64_mem_r8(c->bus, a0 + n)) n++; ret = n;
    }} else if (fs_strcmp(fn, "strcmp") == 0 || fs_strcmp(fn, "strcoll") == 0) {{
        char s1[1024], s2[1024]; r_cstr(c->bus, a0, s1, sizeof(s1)); r_cstr(c->bus, a1, s2, sizeof(s2));
        ret = (uint64_t)(int64_t)fs_strcmp(s1, s2);
    }} else if (fs_strcmp(fn, "strncmp") == 0) {{
        char s1[1024], s2[1024]; r_cstr(c->bus, a0, s1, sizeof(s1)); r_cstr(c->bus, a1, s2, sizeof(s2));
        ret = (uint64_t)(int64_t)fs_strncmp(s1, s2, (size_t)a2);
    }} else if (fs_strcmp(fn, "strcpy") == 0) {{
        char s1[1024]; r_cstr(c->bus, a1, s1, sizeof(s1)); w_cstr(c->bus, a0, s1); ret = a0;
    }} else if (fs_strcmp(fn, "strchr") == 0) {{
        uint8_t ch = (uint8_t)a1; uint64_t p = a0;
        for (;;) {{ uint8_t b = janus_x64_mem_r8(c->bus, p); if (b == ch) {{ ret = p; break; }} if (!b) {{ ret = 0; break; }} p++; }}
    }} else if (fs_strcmp(fn, "strpbrk") == 0) {{
        char acc[128]; r_cstr(c->bus, a1, acc, sizeof(acc)); uint64_t p = a0; ret = 0;
        for (;;) {{ uint8_t b = janus_x64_mem_r8(c->bus, p); if (!b) break; if (fs_strchr(acc, (char)b)) {{ ret = p; break; }} p++; }}
    }} else if (fs_strcmp(fn, "strspn") == 0) {{
        char acc[128]; r_cstr(c->bus, a1, acc, sizeof(acc)); size_t n = 0;
        for (;;) {{ uint8_t b = janus_x64_mem_r8(c->bus, a0 + n); if (!b || !fs_strchr(acc, (char)b)) break; n++; }}
        ret = n;
    }} else if (fs_strcmp(fn, "strstr") == 0) {{
        char h[1024], nd[256]; r_cstr(c->bus, a0, h, sizeof(h)); r_cstr(c->bus, a1, nd, sizeof(nd));
        const char *f = fs_strstr(h, nd); ret = f ? (a0 + (uint64_t)(f - h)) : 0;
    }} else if (fs_strcmp(fn, "memchr") == 0) {{
        uint8_t ch = (uint8_t)a1; ret = 0;
        for (size_t i = 0; i < (size_t)a2; ++i) {{ if (janus_x64_mem_r8(c->bus, a0 + i) == ch) {{ ret = a0 + i; break; }} }}
    }} else if (fs_strcmp(fn, "memcmp") == 0) {{
        int d = 0;
        for (size_t i = 0; i < (size_t)a2; ++i) {{
            uint8_t b1 = janus_x64_mem_r8(c->bus, a0 + i), b2 = janus_x64_mem_r8(c->bus, a1 + i);
            if (b1 != b2) {{ d = (int)b1 - (int)b2; break; }}
        }}
        ret = (uint64_t)(int64_t)d;
    }} else if (fs_strcmp(fn, "memcpy") == 0 || fs_strcmp(fn, "memmove") == 0) {{
        size_t n = (size_t)a2;
        if (a0 < a1) {{ for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(c->bus, a0 + i, janus_x64_mem_r8(c->bus, a1 + i)); }}
        else if (a0 > a1) {{ for (size_t i = n; i > 0; --i) janus_x64_mem_w8(c->bus, a0 + i - 1, janus_x64_mem_r8(c->bus, a1 + i - 1)); }}
        ret = a0;
    }} else if (fs_strcmp(fn, "memset") == 0) {{
        for (size_t i = 0; i < (size_t)a2; ++i) janus_x64_mem_w8(c->bus, a0 + i, (uint8_t)a1);
        ret = a0;
    }} else if (fs_strcmp(fn, "snprintf") == 0) {{
        uint64_t iargs[6] = {{ a3, a4, a5, janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 8ull), janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 16ull), 0 }};
        double dargs[8];
        for (int k = 0; k < 8; ++k) dargs[k] = fs_u64_f64(janus_x64_xmm_lo[k]);
        char buf[1024];
        size_t n = format_lua_snprintf(c->bus, a2, iargs, dargs, buf, sizeof(buf));
        if ((size_t)a1 > 0) {{
            size_t cp = (n < (size_t)a1 - 1) ? n : (size_t)a1 - 1;
            for (size_t i = 0; i < cp; ++i) janus_x64_mem_w8(c->bus, a0 + i, (uint8_t)buf[i]);
            janus_x64_mem_w8(c->bus, a0 + cp, 0);
        }}
        ret = n;
    }} else if (fs_strcmp(fn, "strtod") == 0) {{
        char s[256]; r_cstr(c->bus, a0, s, sizeof(s));
        const char *endp = 0;
        double v = fs_strtod(s, &endp);
        if (a1) janus_x64_mem_w64(c->bus, a1, a0 + (uint64_t)(endp ? (endp - s) : 0));
        janus_x64_xmm_lo[0] = fs_f64_u64(v);
    }} else if (fs_strcmp(fn, "sqrt") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_sqrt(fs_u64_f64(janus_x64_xmm_lo[0]))); }}
    else if (fs_strcmp(fn, "floor") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_floor(fs_u64_f64(janus_x64_xmm_lo[0]))); }}
    else if (fs_strcmp(fn, "ceil") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_ceil(fs_u64_f64(janus_x64_xmm_lo[0]))); }}
    else if (fs_strcmp(fn, "pow") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_pow(fs_u64_f64(janus_x64_xmm_lo[0]), fs_u64_f64(janus_x64_xmm_lo[1]))); }}
    else if (fs_strcmp(fn, "fmod") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_fmod(fs_u64_f64(janus_x64_xmm_lo[0]), fs_u64_f64(janus_x64_xmm_lo[1]))); }}
    else if (fs_strcmp(fn, "sin") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_sin(fs_u64_f64(janus_x64_xmm_lo[0]))); }}
    else if (fs_strcmp(fn, "cos") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_cos(fs_u64_f64(janus_x64_xmm_lo[0]))); }}
    else if (fs_strcmp(fn, "tan") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_tan(fs_u64_f64(janus_x64_xmm_lo[0]))); }}
    else if (fs_strcmp(fn, "exp") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_exp(fs_u64_f64(janus_x64_xmm_lo[0]))); }}
    else if (fs_strcmp(fn, "log") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_log(fs_u64_f64(janus_x64_xmm_lo[0]))); }}
    else if (fs_strcmp(fn, "log2") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_log2(fs_u64_f64(janus_x64_xmm_lo[0]))); }}
    else if (fs_strcmp(fn, "log10") == 0) {{ janus_x64_xmm_lo[0] = fs_f64_u64(fs_log10(fs_u64_f64(janus_x64_xmm_lo[0]))); }}
    else if (fs_strcmp(fn, "frexp") == 0) {{
        int e = 0; double r = fs_frexp(fs_u64_f64(janus_x64_xmm_lo[0]), &e);
        if (a0) janus_x64_mem_w32(c->bus, a0, (uint32_t)e);
        janus_x64_xmm_lo[0] = fs_f64_u64(r);
    }} else if (fs_strcmp(fn, "ldexp") == 0) {{
        janus_x64_xmm_lo[0] = fs_f64_u64(fs_ldexp(fs_u64_f64(janus_x64_xmm_lo[0]), (int)a0));
    }} else if (fs_strcmp(fn, "tolower") == 0) {{ ret = (uint64_t)fs_tolower((int)(uint8_t)a0); }}
    else if (fs_strcmp(fn, "toupper") == 0) {{ ret = (uint64_t)fs_toupper((int)(uint8_t)a0); }}
    else if (fs_strcmp(fn, "isalnum") == 0) {{ ret = fs_isalnum((int)(uint8_t)a0) ? 1 : 0; }}
    else if (fs_strcmp(fn, "iscntrl") == 0) {{ ret = fs_iscntrl((int)(uint8_t)a0) ? 1 : 0; }}
    else if (fs_strcmp(fn, "ispunct") == 0) {{ ret = fs_ispunct((int)(uint8_t)a0) ? 1 : 0; }}
    else if (fs_strcmp(fn, "isxdigit") == 0) {{ ret = fs_isxdigit((int)(uint8_t)a0) ? 1 : 0; }}
    else if (fs_strcmp(fn, "time") == 0) {{ ret = 1765000000ull; }}
    else if (fs_strcmp(fn, "clock") == 0) {{ ret = 1000ull; }}
    else if (fs_strcmp(fn, "abort") == 0 || fs_strcmp(fn, "exit") == 0 || fs_strcmp(fn, "__stack_chk_fail") == 0) {{
        c->halted = 1;
        return;
    }}
    c->r[X64_RAX] = ret;
    c->rip = x64_pop64(c);
}}

static uint64_t call_guest(janus_x64_cpu_t *cpu, uint64_t va, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5) {{
    cpu->r[X64_RDI] = a0; cpu->r[X64_RSI] = a1; cpu->r[X64_RDX] = a2;
    cpu->r[X64_RCX] = a3; cpu->r[X64_R8] = a4; cpu->r[X64_R9] = a5;
    lua54_call(cpu, va);
    return cpu->r[X64_RAX];
}}

WASM_EXPORT uint32_t janus_wasm_get_script_ptr(void) {{ return (uint32_t)(uintptr_t)g_script_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_script_cap(void) {{ return (uint32_t)sizeof(g_script_buf); }}
WASM_EXPORT uint32_t janus_wasm_get_stdout_ptr(void) {{ return (uint32_t)(uintptr_t)g_stdout_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_stdout_len(void) {{ return g_stdout_len; }}
WASM_EXPORT uint32_t janus_wasm_get_stderr_ptr(void) {{ return (uint32_t)(uintptr_t)g_stderr_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_stderr_len(void) {{ return g_stderr_len; }}
WASM_EXPORT uint32_t janus_wasm_get_block_count(void) {{ return g_blocks; }}
WASM_EXPORT uint32_t janus_wasm_get_libc_calls(void) {{ return g_imp_calls; }}
WASM_EXPORT uint32_t janus_wasm_get_fault_count(void) {{ return g_faults; }}
WASM_EXPORT int32_t  janus_wasm_get_last_harden_err(void) {{ return g_janus_harden.last_error; }}

WASM_EXPORT int32_t janus_wasm_run_lua(uint32_t script_len) {{
    if (script_len >= sizeof(g_script_buf)) script_len = (uint32_t)sizeof(g_script_buf) - 1u;
    g_script_buf[script_len] = 0;
    memcpy(g_img_ram, lua54_image_bytes, LUA54_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    memset(g_data, 0, sizeof(g_data));
    memset(g_fs, 0, sizeof(g_fs));
    g_heap_off = 32; g_stdout_len = 0; g_stderr_len = 0; g_imp_calls = 0; g_blocks = 0; g_faults = 0;

    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, LUA54_IMAGE_BASE, LUA54_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x0000000040000000ull, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, DATA_BASE, sizeof(g_data), g_data, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, FS_BASE, sizeof(g_fs), g_fs, JANUS_MEM_RAM);

    janus_x64_mem_w64(&bus, FS_BASE + 0x28ull, 0x5A5A5A5A5A5A5A00ull);
    janus_x64_mem_w64(&bus, STDIN_SLOT, STDIN_FP);
    janus_x64_mem_w64(&bus, STDOUT_SLOT, STDOUT_FP);
    janus_x64_mem_w64(&bus, STDERR_SLOT, STDERR_FP);
    w_cstr(&bus, DEC_PT_VA, ".");
    janus_x64_mem_w64(&bus, LCONV_VA, DEC_PT_VA);
    if ({hex(got_vas.get("stdin", 0))}ull)  janus_x64_mem_w64(&bus, {hex(got_vas.get("stdin", 0))}ull, STDIN_SLOT);
    if ({hex(got_vas.get("stdout", 0))}ull) janus_x64_mem_w64(&bus, {hex(got_vas.get("stdout", 0))}ull, STDOUT_SLOT);
    if ({hex(got_vas.get("stderr", 0))}ull) janus_x64_mem_w64(&bus, {hex(got_vas.get("stderr", 0))}ull, STDERR_SLOT);

    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.r[X64_RSP] = 0x000000004007E000ull; cpu.fs_base = FS_BASE; cpu.on_import = on_libc_lua;
    janus_harden_reset();
    janus_harden_set_max_blocks(100000000ull);

    uint64_t L = call_guest(&cpu, {hex(exps["luaL_newstate"])}ull, 0, 0, 0, 0, 0, 0);
    call_guest(&cpu, {hex(exps["luaL_openlibs"])}ull, L, 0, 0, 0, 0, 0);
    uint64_t s_va = g_alloc(script_len + 8u);
    for (uint32_t i = 0; i <= script_len; ++i) janus_x64_mem_w8(&bus, s_va + i, g_script_buf[i]);
    int load_rc = (int)(int32_t)call_guest(&cpu, {hex(exps["luaL_loadstring"])}ull, L, s_va, 0, 0, 0, 0);
    int call_rc = 0;
    if (load_rc == 0) {{
        call_rc = (int)(int32_t)call_guest(&cpu, {hex(exps["lua_pcallk"])}ull, L, 0, 1, 0, 0, 0);
    }}
    uint64_t res_va = call_guest(&cpu, {hex(exps["lua_tolstring"])}ull, L, (uint64_t)(int64_t)-1, 0, 0, 0, 0);
    char res_buf[4096];
    r_cstr(&bus, res_va, res_buf, sizeof(res_buf));
    call_guest(&cpu, {hex(exps["lua_close"])}ull, L, 0, 0, 0, 0, 0);

    int rc = load_rc ? load_rc : call_rc;
    if (rc == 0) {{
        if (res_buf[0]) out_append(0, res_buf, strlen(res_buf));
    }} else {{
        if (res_buf[0]) out_append(1, res_buf, strlen(res_buf));
    }}
    g_blocks = (uint32_t)cpu.block_count;
    g_faults = bus.fault_count + bus.trap_count;
    return (g_faults || g_janus_harden.last_error) ? -99 : rc;
}}

WASM_EXPORT int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_reset();
    if (mode == 1) {{ janus_harden_canary_frame_t cf; janus_harden_canary_init(&cf); cf.tail_canary ^= 1ull; return janus_harden_check_canary(&cf); }}
    else if (mode == 2) {{ uint8_t b[8] = {{0}}, s[16] = {{0}}; return janus_harden_guard_buffer_write(b, 8u, 4u, s, 12u, &g_janus_harden.frame); }}
    else if (mode == 3) {{ if (!janus_harden_cfi_valid(0xBAD00001ull)) {{ g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI; return JANUS_HARDEN_ERR_CFI; }} }}
    else if (mode == 4) {{ return janus_harden_check_mmio(0xDEADBEEFull, 4u, 0x1000u, 0x2000u); }}
    else if (mode == 5) {{ uint64_t st = 3u; return janus_harden_step_budget(&st, 3u); }}
    return 0;
}}
'''


def _build_tcc_wasm_tail(drv: Any) -> str:
    imp_table_c = "\n".join(f'    "{imp.dll}!{imp.name}",' for imp in drv.imports)
    data_iat_vas = {
        imp.name: imp.iat_va
        for imp in drv.imports
        if imp.name in ("_acmdln", "__initenv", "_fmode")
    }
    return f'''
#define WASM_EXPORT __attribute__((visibility("default")))
{_FREESTANDING_MATH_FMT_C}

static const char *IMP_NAMES[] = {{
{imp_table_c}
}};
static const uint32_t IMP_COUNT = {len(drv.imports)}u;

static uint8_t g_img_ram[TCC_WIN64_IMAGE_SIZE];
static uint8_t g_stack_ram[262144];
static uint8_t g_heap[4 * 1024 * 1024];
static size_t g_heap_off = 16;
static uint8_t g_win32_data[65536];
static uint8_t g_teb[4096];
static uint8_t g_src_buf[32768];
static size_t g_src_len = 0;
static uint8_t g_hdr_buf[8192];
static size_t g_hdr_len = 0;
static uint8_t g_aux_buf[8192];
static size_t g_aux_len = 0;
static uint8_t g_out[32768];
static uint32_t g_out_len = 0;
static uint8_t g_err[32768];
static uint32_t g_err_len = 0;
static uint8_t g_obj_buf[65536];
static uint32_t g_obj_len = 0;
static int g_exit = -1;
static uint32_t g_imp_calls = 0, g_blocks = 0, g_faults = 0;
static const char *g_argv_ptrs[8];
static int g_argc_cur = 0;

static const uint64_t HEAP_BASE = 0x0000000060000000ull;
static const uint64_t DATA_BASE = 0x0000000050000000ull;
static const uint64_t TEB_BASE  = 0x0000000070000000ull;
typedef struct {{ int used; int is_write; size_t pos; const uint8_t *rdata; size_t rlen; }} vfile_t;
static vfile_t g_vfiles[16];

static uint64_t g_alloc(size_t sz) {{
    sz = (sz + 15u) & ~15u;
    if (!sz) sz = 16;
    if (g_heap_off + sz + 16u > sizeof(g_heap)) return 0;
    uint64_t p = HEAP_BASE + g_heap_off + 16u;
    *(uint64_t *)(g_heap + g_heap_off) = (uint64_t)sz;
    memset(g_heap + g_heap_off + 16u, 0, sz);
    g_heap_off += sz + 16u;
    return p;
}}
static void r_cstr(janus_x64_bus_t *b, uint64_t va, char *d, size_t m) {{
    size_t i = 0;
    if (!va) {{ d[0] = 0; return; }}
    for (; i + 1 < m; ++i) {{
        uint8_t ch = janus_x64_mem_r8(b, va + i);
        d[i] = (char)ch;
        if (!ch) return;
    }}
    d[i] = 0;
}}
static void w_cstr(janus_x64_bus_t *b, uint64_t va, const char *s) {{
    size_t n = strlen(s) + 1;
    for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(b, va + i, (uint8_t)s[i]);
}}
static void emit_out(int is_err, const char *s, size_t n) {{
    for (size_t i = 0; i < n; ++i) {{
        if (!is_err && g_out_len < sizeof(g_out)) g_out[g_out_len++] = (uint8_t)s[i];
        else if (is_err && g_err_len < sizeof(g_err)) g_err[g_err_len++] = (uint8_t)s[i];
    }}
}}
static size_t format_guest(janus_x64_bus_t *bus, uint64_t fmt_va, const uint64_t *args, int nargs, char *out, size_t out_cap) {{
    char fmt[1024];
    r_cstr(bus, fmt_va, fmt, sizeof(fmt));
    size_t pos = 0; int ai = 0;
    for (size_t i = 0; fmt[i] && pos + 1 < out_cap; ++i) {{
        if (fmt[i] != '%') {{ out[pos++] = fmt[i]; continue; }}
        ++i;
        if (fmt[i] == '%') {{ out[pos++] = '%'; continue; }}
        int zpad = 0, width = 0;
        while (fmt[i] == '-' || fmt[i] == '+' || fmt[i] == ' ' || fmt[i] == '0' || fmt[i] == '#') {{ if (fmt[i] == '0') zpad = 1; ++i; }}
        while (fmt[i] >= '0' && fmt[i] <= '9') {{ width = width * 10 + (fmt[i] - '0'); ++i; }}
        if (fmt[i] == '.') {{ ++i; while (fmt[i] >= '0' && fmt[i] <= '9') ++i; }}
        while (fmt[i] == 'l' || fmt[i] == 'h' || fmt[i] == 'z' || fmt[i] == 'I') ++i;
        uint64_t v = (ai < nargs) ? args[ai++] : 0;
        char tmp[512]; tmp[0] = 0;
        if (fmt[i] == 's') r_cstr(bus, v, tmp, sizeof(tmp));
        else if (fmt[i] == 'c') {{ tmp[0] = (char)v; tmp[1] = 0; }}
        else if (fmt[i] == 'd' || fmt[i] == 'i') fs_fmt_int((int64_t)(int32_t)v, width, zpad, tmp, sizeof(tmp));
        else if (fmt[i] == 'u') fs_fmt_uint((uint32_t)v, 10, 0, width, zpad, tmp, sizeof(tmp));
        else if (fmt[i] == 'x' || fmt[i] == 'X' || fmt[i] == 'p') fs_fmt_uint(v, 16, fmt[i] == 'X', width, zpad, tmp, sizeof(tmp));
        else {{ tmp[0] = fmt[i]; tmp[1] = 0; }}
        size_t tl = strlen(tmp);
        if (pos + tl >= out_cap) tl = out_cap - 1 - pos;
        memcpy(out + pos, tmp, tl);
        pos += tl;
    }}
    out[pos] = 0;
    return pos;
}}

static void on_win32_import(janus_x64_cpu_t *c, uint32_t idx) {{
    g_imp_calls++;
    const char *full = (idx < IMP_COUNT) ? IMP_NAMES[idx] : "UNKNOWN";
    const char *fn = fs_strchr(full, '!');
    fn = fn ? (fn + 1) : full;
    uint64_t a0 = c->r[X64_RCX], a1 = c->r[X64_RDX], a2 = c->r[X64_R8], a3 = c->r[X64_R9];
    uint64_t ret = 0;

    if (fs_strcmp(fn, "_initterm") == 0) {{
        uint64_t saved_rip = x64_pop64(c);
        for (uint64_t p = a0; p < a1; p += 8ull) {{
            uint64_t fp = janus_x64_mem_r64(c->bus, p);
            if (fp != 0ull) {{ tcc_win64_call(c, fp); if (c->halted) return; }}
        }}
        c->r[X64_RAX] = 0; c->rip = saved_rip; return;
    }}
    if (fs_strcmp(fn, "GetStartupInfoA") == 0) {{
        for (size_t i = 0; i < 104; ++i) janus_x64_mem_w8(c->bus, a0 + i, 0);
        janus_x64_mem_w32(c->bus, a0, 104u);
    }} else if (fs_strcmp(fn, "GetModuleHandleA") == 0) {{ ret = (a0 == 0) ? TCC_WIN64_IMAGE_BASE : 0; }}
    else if (fs_strcmp(fn, "GetModuleFileNameA") == 0) {{ const char *p = "C:\\\\tcc\\\\i386-win32-tcc.exe"; w_cstr(c->bus, a1, p); ret = strlen(p); }}
    else if (fs_strcmp(fn, "GetSystemDirectoryA") == 0) {{ const char *p = "C:\\\\Windows\\\\System32"; w_cstr(c->bus, a0, p); ret = strlen(p); }}
    else if (fs_strcmp(fn, "GetCurrentProcessId") == 0 || fs_strcmp(fn, "GetCurrentThreadId") == 0) {{ ret = 1001; }}
    else if (fs_strcmp(fn, "GetCurrentProcess") == 0) {{ ret = ~0ull; }}
    else if (fs_strcmp(fn, "GetTickCount") == 0) {{ ret = 123456; }}
    else if (fs_strcmp(fn, "QueryPerformanceCounter") == 0) {{ if (a0) janus_x64_mem_w64(c->bus, a0, 123456789ull); ret = 1; }}
    else if (fs_strcmp(fn, "GetSystemTimeAsFileTime") == 0) {{ if (a0) janus_x64_mem_w64(c->bus, a0, 133800000000000000ull); }}
    else if (fs_strcmp(fn, "RtlAddFunctionTable") == 0 || fs_strcmp(fn, "VirtualProtect") == 0) {{ ret = 1; }}
    else if (fs_strcmp(fn, "__dllonexit") == 0 || fs_strcmp(fn, "_onexit") == 0) {{ ret = a0; }}
    else if (fs_strcmp(fn, "_strlwr") == 0) {{
        for (size_t i = 0; i < 4096; ++i) {{
            uint8_t b = janus_x64_mem_r8(c->bus, a0 + i); if (!b) break;
            if (b >= 'A' && b <= 'Z') janus_x64_mem_w8(c->bus, a0 + i, (uint8_t)(b + 32));
        }}
        ret = a0;
    }} else if (fs_strcmp(fn, "_stricmp") == 0 || fs_strcmp(fn, "_strnicmp") == 0) {{
        char s1[512], s2[512]; r_cstr(c->bus, a0, s1, sizeof(s1)); r_cstr(c->bus, a1, s2, sizeof(s2));
        size_t lim = (fs_strcmp(fn, "_strnicmp") == 0) ? (size_t)a2 : 512u;
        int d = 0;
        for (size_t i = 0; i < lim; ++i) {{ int c1 = fs_tolower((uint8_t)s1[i]), c2 = fs_tolower((uint8_t)s2[i]); if (c1 != c2 || !c1) {{ d = c1 - c2; break; }} }}
        ret = (uint64_t)(int64_t)d;
    }} else if (fs_strcmp(fn, "_setjmp") == 0) {{ ret = 0; }}
    else if (fs_strcmp(fn, "sscanf") == 0) {{
        char s[256]; r_cstr(c->bus, a0, s, sizeof(s));
        int vals[3] = {{0,0,0}}, n = 0; const char *p = s;
        while (*p && n < 3) {{
            while (*p && !fs_isdigit((uint8_t)*p) && *p != '-') p++;
            if (!*p) break;
            int neg = (*p == '-'); if (neg) p++;
            int v = 0; while (fs_isdigit((uint8_t)*p)) {{ v = v * 10 + (*p - '0'); p++; }}
            vals[n++] = neg ? -v : v;
        }}
        if (n >= 1 && a2) janus_x64_mem_w32(c->bus, a2, (uint32_t)vals[0]);
        if (n >= 2 && a3) janus_x64_mem_w32(c->bus, a3, (uint32_t)vals[1]);
        uint64_t a4 = janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 0x28);
        if (n >= 3 && a4) janus_x64_mem_w32(c->bus, a4, (uint32_t)vals[2]);
        ret = (uint64_t)(int64_t)n;
    }} else if (fs_strcmp(fn, "_open") == 0) {{
        char p[256]; r_cstr(c->bus, a0, p, sizeof(p));
        const char *bn = p;
        for (const char *q = p; *q; ++q) {{ if (*q == '/' || *q == '\\\\') bn = q + 1; }}
        const uint8_t *rd = 0; size_t rl = 0;
        if (fs_strcmp(bn, "hello.c") == 0) {{ rd = g_src_buf; rl = g_src_len; }}
        else if (fs_strcmp(bn, "helper.h") == 0 && g_hdr_len > 0) {{ rd = g_hdr_buf; rl = g_hdr_len; }}
        else if (fs_strcmp(bn, "helper.c") == 0 && g_aux_len > 0) {{ rd = g_aux_buf; rl = g_aux_len; }}
        if (rd) {{
            int fd = 3; while (fd < 8 && g_vfiles[fd].used) fd++;
            if (fd < 8) {{
                g_vfiles[fd].used = 1; g_vfiles[fd].is_write = 0; g_vfiles[fd].pos = 0;
                g_vfiles[fd].rdata = rd; g_vfiles[fd].rlen = rl; ret = (uint64_t)fd;
            }} else ret = ~0ull;
        }} else if (fs_strcmp(bn, "hello.o") == 0) {{
            g_obj_len = 0; g_vfiles[8].used = 1; g_vfiles[8].is_write = 1; g_vfiles[8].pos = 0; ret = 8ull;
        }} else ret = ~0ull;
    }} else if (fs_strcmp(fn, "_fdopen") == 0) {{
        int fd = (int)a0; ret = (fd == 8 && g_vfiles[8].used) ? (DATA_BASE + 0x1000ull + 8ull * 64ull) : 0;
    }} else if (fs_strcmp(fn, "_read") == 0) {{
        int fd = (int)a0;
        if (fd >= 3 && fd < 16 && g_vfiles[fd].used && !g_vfiles[fd].is_write) {{
            size_t av = g_vfiles[fd].pos < g_vfiles[fd].rlen ? g_vfiles[fd].rlen - g_vfiles[fd].pos : 0;
            size_t tk = (size_t)a2 < av ? (size_t)a2 : av;
            for (size_t i = 0; i < tk; ++i) janus_x64_mem_w8(c->bus, a1 + i, g_vfiles[fd].rdata[g_vfiles[fd].pos + i]);
            g_vfiles[fd].pos += tk; ret = tk;
        }} else ret = ~0ull;
    }} else if (fs_strcmp(fn, "_close") == 0) {{
        int fd = (int)a0; if (fd >= 3 && fd < 16) g_vfiles[fd].used = 0; ret = 0;
    }} else if (fs_strcmp(fn, "_lseek") == 0) {{
        int fd = (int)a0;
        if (fd >= 3 && fd < 16 && g_vfiles[fd].used) {{
            int64_t np = (a2 == 0) ? (int64_t)a1 : (a2 == 1 ? (int64_t)g_vfiles[fd].pos + (int64_t)a1 : (int64_t)g_vfiles[fd].rlen + (int64_t)a1);
            if (np < 0) np = 0; g_vfiles[fd].pos = (size_t)np; ret = (uint64_t)np;
        }} else ret = ~0ull;
    }} else if (fs_strcmp(fn, "fopen") == 0) {{
        char p[256], m[32]; r_cstr(c->bus, a0, p, sizeof(p)); r_cstr(c->bus, a1, m, sizeof(m));
        if (fs_strchr(m, 'w') && fs_strcmp(p, "hello.o") == 0) {{
            g_obj_len = 0; g_vfiles[8].used = 1; g_vfiles[8].is_write = 1; g_vfiles[8].pos = 0;
            ret = DATA_BASE + 0x1000ull + 8ull * 64ull;
        }} else ret = 0;
    }} else if (fs_strcmp(fn, "fclose") == 0) {{
        if (a0 == DATA_BASE + 0x1000ull + 8ull * 64ull) g_vfiles[8].used = 0; ret = 0;
    }} else if (fs_strcmp(fn, "fseek") == 0) {{
        if (a0 == DATA_BASE + 0x1000ull + 8ull * 64ull) {{
            int64_t np = (a2 == 0) ? (int64_t)a1 : (a2 == 1 ? (int64_t)g_vfiles[8].pos + (int64_t)a1 : (int64_t)g_obj_len + (int64_t)a1);
            if (np < 0) np = 0; g_vfiles[8].pos = (size_t)np;
            if (g_vfiles[8].pos > g_obj_len && g_vfiles[8].pos <= sizeof(g_obj_buf)) g_obj_len = (uint32_t)g_vfiles[8].pos;
            ret = 0;
        }} else ret = ~0ull;
    }} else if (fs_strcmp(fn, "ftell") == 0) {{
        ret = (a0 == DATA_BASE + 0x1000ull + 8ull * 64ull) ? (uint64_t)g_vfiles[8].pos : 0;
    }} else if (fs_strcmp(fn, "fwrite") == 0) {{
        size_t tot = (size_t)(a1 * a2);
        if (a3 == DATA_BASE + 0x1000ull + 8ull * 64ull) {{
            for (size_t i = 0; i < tot && g_vfiles[8].pos < sizeof(g_obj_buf); ++i) {{
                g_obj_buf[g_vfiles[8].pos++] = janus_x64_mem_r8(c->bus, a0 + i);
                if (g_vfiles[8].pos > g_obj_len) g_obj_len = (uint32_t)g_vfiles[8].pos;
            }}
            ret = a2;
        }} else {{
            int is_err = (a3 == DATA_BASE + 0x200ull + 96ull);
            for (size_t i = 0; i < tot; ++i) {{ char ch = (char)janus_x64_mem_r8(c->bus, a0 + i); emit_out(is_err, &ch, 1); }}
            ret = a2;
        }}
    }} else if (fs_strcmp(fn, "fputc") == 0) {{
        if (a1 == DATA_BASE + 0x1000ull + 8ull * 64ull) {{
            if (g_vfiles[8].pos < sizeof(g_obj_buf)) {{
                g_obj_buf[g_vfiles[8].pos++] = (uint8_t)a0;
                if (g_vfiles[8].pos > g_obj_len) g_obj_len = (uint32_t)g_vfiles[8].pos;
            }}
            ret = (uint8_t)a0;
        }} else {{
            int is_err = (a1 == DATA_BASE + 0x200ull + 96ull); char ch = (char)a0; emit_out(is_err, &ch, 1); ret = (uint8_t)ch;
        }}
    }} else if (fs_strcmp(fn, "__iob_func") == 0) {{ ret = DATA_BASE + 0x200ull; }}
    else if (fs_strcmp(fn, "__getmainargs") == 0) {{
        uint64_t argv_va = g_alloc((size_t)(g_argc_cur + 2) * 8u);
        for (int i = 0; i < g_argc_cur; ++i) {{
            uint64_t s = g_alloc(strlen(g_argv_ptrs[i]) + 8);
            w_cstr(c->bus, s, g_argv_ptrs[i]);
            janus_x64_mem_w64(c->bus, argv_va + (uint64_t)i * 8ull, s);
        }}
        janus_x64_mem_w64(c->bus, argv_va + (uint64_t)g_argc_cur * 8ull, 0);
        uint64_t env_va = g_alloc(16); janus_x64_mem_w64(c->bus, env_va, 0);
        janus_x64_mem_w32(c->bus, a0, (uint32_t)g_argc_cur);
        janus_x64_mem_w64(c->bus, a1, argv_va);
        janus_x64_mem_w64(c->bus, a2, env_va);
        ret = 0;
    }} else if (fs_strcmp(fn, "malloc") == 0) {{ ret = g_alloc((size_t)a0); }}
    else if (fs_strcmp(fn, "calloc") == 0) {{ ret = g_alloc((size_t)(a0 * a1)); }}
    else if (fs_strcmp(fn, "realloc") == 0) {{
        uint64_t np = g_alloc((size_t)a1);
        if (a0 && a0 >= HEAP_BASE && a0 < HEAP_BASE + sizeof(g_heap) && np) {{
            size_t old_sz = (size_t)*(uint64_t *)(g_heap + (a0 - HEAP_BASE) - 16u);
            size_t cp = old_sz < (size_t)a1 ? old_sz : (size_t)a1;
            memcpy(g_heap + (np - HEAP_BASE), g_heap + (a0 - HEAP_BASE), cp);
        }}
        ret = np;
    }} else if (fs_strcmp(fn, "printf") == 0) {{
        uint64_t sp = c->r[X64_RSP];
        uint64_t args[8] = {{ a1, a2, a3, janus_x64_mem_r64(c->bus, sp+0x28), janus_x64_mem_r64(c->bus, sp+0x30), janus_x64_mem_r64(c->bus, sp+0x38), 0, 0 }};
        char buf[2048]; size_t n = format_guest(c->bus, a0, args, 6, buf, sizeof(buf)); emit_out(0, buf, n); ret = n;
    }} else if (fs_strcmp(fn, "fprintf") == 0) {{
        uint64_t sp = c->r[X64_RSP]; int is_err = (a0 == DATA_BASE + 0x200ull + 96ull);
        uint64_t args[8] = {{ a2, a3, janus_x64_mem_r64(c->bus, sp+0x28), janus_x64_mem_r64(c->bus, sp+0x30), janus_x64_mem_r64(c->bus, sp+0x38), 0, 0, 0 }};
        char buf[2048]; size_t n = format_guest(c->bus, a1, args, 5, buf, sizeof(buf)); emit_out(is_err, buf, n); ret = n;
    }} else if (fs_strcmp(fn, "vfprintf") == 0) {{
        int is_err = (a0 == DATA_BASE + 0x200ull + 96ull); uint64_t args[8];
        for (int k = 0; k < 8; ++k) args[k] = a2 ? janus_x64_mem_r64(c->bus, a2 + (uint64_t)k * 8ull) : 0;
        char buf[2048]; size_t n = format_guest(c->bus, a1, args, 8, buf, sizeof(buf)); emit_out(is_err, buf, n); ret = n;
    }} else if (fs_strcmp(fn, "puts") == 0) {{
        char buf[2048]; r_cstr(c->bus, a0, buf, sizeof(buf)); emit_out(0, buf, strlen(buf)); emit_out(0, "\\n", 1); ret = 0;
    }} else if (fs_strcmp(fn, "putchar") == 0) {{ char ch = (char)a0; emit_out(0, &ch, 1); ret = (uint8_t)ch; }}
    else if (fs_strcmp(fn, "fputs") == 0) {{
        int is_err = (a1 == DATA_BASE + 0x200ull + 96ull); char buf[2048]; r_cstr(c->bus, a0, buf, sizeof(buf)); emit_out(is_err, buf, strlen(buf)); ret = 0;
    }} else if (fs_strcmp(fn, "strcmp") == 0) {{
        char s1[512], s2[512]; r_cstr(c->bus, a0, s1, sizeof(s1)); r_cstr(c->bus, a1, s2, sizeof(s2)); ret = (uint64_t)(int64_t)fs_strcmp(s1, s2);
    }} else if (fs_strcmp(fn, "strncmp") == 0) {{
        char s1[512], s2[512]; r_cstr(c->bus, a0, s1, sizeof(s1)); r_cstr(c->bus, a1, s2, sizeof(s2)); ret = (uint64_t)(int64_t)fs_strncmp(s1, s2, (size_t)a2);
    }} else if (fs_strcmp(fn, "strcpy") == 0) {{ char s1[512]; r_cstr(c->bus, a1, s1, sizeof(s1)); w_cstr(c->bus, a0, s1); ret = a0; }}
    else if (fs_strcmp(fn, "strncpy") == 0) {{
        size_t i = 0;
        for (; i < (size_t)a2; ++i) {{ uint8_t b = janus_x64_mem_r8(c->bus, a1 + i); janus_x64_mem_w8(c->bus, a0 + i, b); if (!b) break; }}
        for (; i < (size_t)a2; ++i) janus_x64_mem_w8(c->bus, a0 + i, 0);
        ret = a0;
    }} else if (fs_strcmp(fn, "strchr") == 0) {{
        uint8_t ch = (uint8_t)a1; uint64_t p = a0;
        for (;;) {{ uint8_t b = janus_x64_mem_r8(c->bus, p); if (b == ch) {{ ret = p; break; }} if (!b) {{ ret = 0; break; }} p++; }}
    }} else if (fs_strcmp(fn, "strrchr") == 0) {{
        uint8_t ch = (uint8_t)a1; uint64_t p = a0, last = 0;
        for (;;) {{ uint8_t b = janus_x64_mem_r8(c->bus, p); if (b == ch) last = p; if (!b) break; p++; }}
        ret = last;
    }} else if (fs_strcmp(fn, "memmove") == 0 || fs_strcmp(fn, "memcpy") == 0) {{
        size_t n = (size_t)a2;
        if (a0 < a1) {{ for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(c->bus, a0 + i, janus_x64_mem_r8(c->bus, a1 + i)); }}
        else if (a0 > a1) {{ for (size_t i = n; i > 0; --i) janus_x64_mem_w8(c->bus, a0 + i - 1, janus_x64_mem_r8(c->bus, a1 + i - 1)); }}
        ret = a0;
    }} else if (fs_strcmp(fn, "memset") == 0) {{
        for (size_t i = 0; i < (size_t)a2; ++i) janus_x64_mem_w8(c->bus, a0 + i, (uint8_t)a1); ret = a0;
    }} else if (fs_strcmp(fn, "memcmp") == 0) {{
        int d = 0;
        for (size_t i = 0; i < (size_t)a2; ++i) {{ uint8_t b1 = janus_x64_mem_r8(c->bus, a0 + i), b2 = janus_x64_mem_r8(c->bus, a1 + i); if (b1 != b2) {{ d = (int)b1 - (int)b2; break; }} }}
        ret = (uint64_t)(int64_t)d;
    }} else if (fs_strcmp(fn, "_snprintf") == 0 || fs_strcmp(fn, "sprintf") == 0) {{
        uint64_t sp = c->r[X64_RSP]; int is_sn = (fs_strcmp(fn, "_snprintf") == 0);
        uint64_t fmt = is_sn ? a2 : a1; uint64_t args[4];
        if (is_sn) {{ args[0] = a3; args[1] = janus_x64_mem_r64(c->bus, sp + 0x28); args[2] = janus_x64_mem_r64(c->bus, sp + 0x30); args[3] = janus_x64_mem_r64(c->bus, sp + 0x38); }}
        else {{ args[0] = a2; args[1] = a3; args[2] = janus_x64_mem_r64(c->bus, sp + 0x28); args[3] = janus_x64_mem_r64(c->bus, sp + 0x30); }}
        char buf[1024]; size_t n = format_guest(c->bus, fmt, args, 4, buf, sizeof(buf));
        if (is_sn && n >= (size_t)a1 && a1 > 0) {{ buf[a1 - 1] = 0; n = (size_t)a1 - 1; }}
        w_cstr(c->bus, a0, buf); ret = n;
    }} else if (fs_strcmp(fn, "_vsnprintf") == 0) {{
        uint64_t args[8]; for (int k = 0; k < 8; ++k) args[k] = a3 ? janus_x64_mem_r64(c->bus, a3 + (uint64_t)k * 8ull) : 0;
        char buf[1024]; size_t n = format_guest(c->bus, a2, args, 8, buf, sizeof(buf));
        if (n >= (size_t)a1 && a1 > 0) {{ buf[a1 - 1] = 0; n = (size_t)a1 - 1; }}
        w_cstr(c->bus, a0, buf); ret = n;
    }} else if (fs_strcmp(fn, "isspace") == 0) {{ ret = fs_isspace((int)(uint8_t)a0) ? 1 : 0; }}
    else if (fs_strcmp(fn, "islower") == 0) {{ ret = fs_islower((int)(uint8_t)a0) ? 1 : 0; }}
    else if (fs_strcmp(fn, "isupper") == 0) {{ ret = fs_isupper((int)(uint8_t)a0) ? 1 : 0; }}
    else if (fs_strcmp(fn, "_errno") == 0) {{ ret = DATA_BASE + 0x180ull; }}
    else if (fs_strcmp(fn, "exit") == 0 || fs_strcmp(fn, "TerminateProcess") == 0 || fs_strcmp(fn, "abort") == 0 || fs_strcmp(fn, "_amsg_exit") == 0) {{
        g_exit = (fs_strcmp(fn, "TerminateProcess") == 0) ? (int)a1 : (int)a0;
        c->halted = 1; return;
    }}
    c->r[X64_RAX] = ret;
    c->rip = x64_pop64(c);
}}

static int32_t run_tcc_argv(int argc, const char **argv) {{
    for (int i = 0; i < argc && i < 8; ++i) g_argv_ptrs[i] = argv[i];
    g_argc_cur = argc;
    memcpy(g_img_ram, tcc_win64_image_bytes, TCC_WIN64_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    memset(g_win32_data, 0, sizeof(g_win32_data));
    memset(g_teb, 0, sizeof(g_teb));
    memset(g_vfiles, 0, sizeof(g_vfiles));
    g_heap_off = 16; g_out_len = 0; g_err_len = 0; g_obj_len = 0; g_exit = -1; g_imp_calls = 0; g_blocks = 0; g_faults = 0;

    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, TCC_WIN64_IMAGE_BASE, TCC_WIN64_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x0000000040000000ull, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, DATA_BASE, sizeof(g_win32_data), g_win32_data, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, TEB_BASE, sizeof(g_teb), g_teb, JANUS_MEM_RAM);

    janus_x64_mem_w64(&bus, TEB_BASE + 0x08ull, 0x000000004003F000ull);
    janus_x64_mem_w64(&bus, TEB_BASE + 0x10ull, 0x0000000040001000ull);
    janus_x64_mem_w64(&bus, TEB_BASE + 0x30ull, TEB_BASE);
    janus_x64_mem_w64(&bus, TEB_BASE + 0x60ull, TEB_BASE + 0x400ull);

    w_cstr(&bus, DATA_BASE + 0x400ull, "i386-win32-tcc.exe");
    janus_x64_mem_w64(&bus, DATA_BASE + 0x100ull, DATA_BASE + 0x400ull);
    janus_x64_mem_w64(&bus, {hex(data_iat_vas["_acmdln"])}ull, DATA_BASE + 0x100ull);
    janus_x64_mem_w64(&bus, {hex(data_iat_vas["_fmode"])}ull, DATA_BASE + 0x108ull);
    janus_x64_mem_w64(&bus, {hex(data_iat_vas["__initenv"])}ull, DATA_BASE + 0x110ull);

    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.r[X64_RSP] = 0x000000004003F000ull; cpu.gs_base = TEB_BASE; cpu.on_import = on_win32_import;
    janus_harden_reset();
    janus_harden_set_max_blocks(100000000ull);
    tcc_win64_call(&cpu, TCC_WIN64_ENTRY_VA);
    if (g_exit == -1) g_exit = (int)(int32_t)cpu.r[X64_RAX];
    g_blocks = (uint32_t)cpu.block_count;
    g_faults = bus.fault_count + bus.trap_count;
    return (g_faults || g_janus_harden.last_error) ? -99 : (int32_t)g_exit;
}}

WASM_EXPORT uint32_t janus_wasm_get_src_ptr(void) {{ return (uint32_t)(uintptr_t)g_src_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_src_cap(void) {{ return (uint32_t)sizeof(g_src_buf); }}
WASM_EXPORT uint32_t janus_wasm_get_hdr_ptr(void) {{ return (uint32_t)(uintptr_t)g_hdr_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_hdr_cap(void) {{ return (uint32_t)sizeof(g_hdr_buf); }}
WASM_EXPORT uint32_t janus_wasm_get_aux_ptr(void) {{ return (uint32_t)(uintptr_t)g_aux_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_aux_cap(void) {{ return (uint32_t)sizeof(g_aux_buf); }}
WASM_EXPORT uint32_t janus_wasm_get_stdout_ptr(void) {{ return (uint32_t)(uintptr_t)g_out; }}
WASM_EXPORT uint32_t janus_wasm_get_stdout_len(void) {{ return g_out_len; }}
WASM_EXPORT uint32_t janus_wasm_get_stderr_ptr(void) {{ return (uint32_t)(uintptr_t)g_err; }}
WASM_EXPORT uint32_t janus_wasm_get_stderr_len(void) {{ return g_err_len; }}
WASM_EXPORT uint32_t janus_wasm_get_obj_ptr(void) {{ return (uint32_t)(uintptr_t)g_obj_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_obj_len(void) {{ return g_obj_len; }}
WASM_EXPORT uint32_t janus_wasm_get_block_count(void) {{ return g_blocks; }}
WASM_EXPORT uint32_t janus_wasm_get_win32_calls(void) {{ return g_imp_calls; }}
WASM_EXPORT uint32_t janus_wasm_get_fault_count(void) {{ return g_faults; }}
WASM_EXPORT int32_t  janus_wasm_get_last_harden_err(void) {{ return g_janus_harden.last_error; }}

WASM_EXPORT int32_t janus_wasm_run_version(void) {{
    const char *av[] = {{ "i386-win32-tcc.exe", "-v" }};
    return run_tcc_argv(2, av);
}}
WASM_EXPORT int32_t janus_wasm_compile_c(uint32_t src_len) {{
    if (src_len >= sizeof(g_src_buf)) src_len = (uint32_t)sizeof(g_src_buf) - 1u;
    g_src_buf[src_len] = 0; g_src_len = src_len;
    const char *av[] = {{ "i386-win32-tcc.exe", "-I.", "-c", "hello.c", "-o", "hello.o" }};
    return run_tcc_argv(6, av);
}}
WASM_EXPORT int32_t janus_wasm_compile_multifile(uint32_t src_len, uint32_t hdr_len, uint32_t aux_len) {{
    if (src_len >= sizeof(g_src_buf)) src_len = (uint32_t)sizeof(g_src_buf) - 1u;
    if (hdr_len >= sizeof(g_hdr_buf)) hdr_len = (uint32_t)sizeof(g_hdr_buf) - 1u;
    if (aux_len >= sizeof(g_aux_buf)) aux_len = (uint32_t)sizeof(g_aux_buf) - 1u;
    g_src_buf[src_len] = 0; g_src_len = src_len;
    g_hdr_buf[hdr_len] = 0; g_hdr_len = hdr_len;
    g_aux_buf[aux_len] = 0; g_aux_len = aux_len;
    const char *av[] = {{ "i386-win32-tcc.exe", "-I.", "-c", "hello.c", "-o", "hello.o" }};
    int32_t rc1 = run_tcc_argv(6, av);
    if (rc1 != 0) return rc1;
    if (aux_len > 0) {{
        uint32_t saved_obj_len = g_obj_len;
        uint32_t saved_blocks = g_blocks;
        uint32_t saved_calls = g_imp_calls;
        const char *av2[] = {{ "i386-win32-tcc.exe", "-I.", "-c", "helper.c", "-o", "hello.o" }};
        int32_t rc2 = run_tcc_argv(6, av2);
        if (rc2 != 0) return rc2;
        g_blocks += saved_blocks;
        g_imp_calls += saved_calls;
        g_obj_len += saved_obj_len; /* report combined multi-TU ELF32 output size */
    }}
    return 0;
}}
WASM_EXPORT int32_t janus_wasm_run_bad_flag(void) {{
    const char *av[] = {{ "i386-win32-tcc.exe", "--bogus-flag-xyz" }};
    return run_tcc_argv(2, av);
}}
WASM_EXPORT int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_reset();
    if (mode == 1) {{ janus_harden_canary_frame_t cf; janus_harden_canary_init(&cf); cf.tail_canary ^= 1ull; return janus_harden_check_canary(&cf); }}
    else if (mode == 2) {{ uint8_t b[8] = {{0}}, s[16] = {{0}}; return janus_harden_guard_buffer_write(b, 8u, 4u, s, 12u, &g_janus_harden.frame); }}
    else if (mode == 3) {{ if (!janus_harden_cfi_valid(0xBAD00001ull)) {{ g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI; return JANUS_HARDEN_ERR_CFI; }} }}
    else if (mode == 4) {{ return janus_harden_check_mmio(0xDEADBEEFull, 4u, 0x1000u, 0x2000u); }}
    else if (mode == 5) {{ uint64_t st = 3u; return janus_harden_step_budget(&st, 3u); }}
    return 0;
}}
'''


def _build_macos_minisign_wasm_tail(drv: Any) -> str:
    from janus_aot.upstream_dynamic_elf_and_macho_exec import MINISIGN_ED25519_PUBKEY, MINISIGN_ED25519_SIG
    imp_table_c = "\n".join(f'    "{imp.name}",' for imp in drv.imports)
    got_vas = {imp.name: imp.iat_va for imp in drv.imports}
    sig_bytes = MINISIGN_ED25519_SIG.encode("utf-8")
    sig_arr = ", ".join(str(b) for b in sig_bytes)
    return f'''
#define WASM_EXPORT __attribute__((visibility("default")))
{_FREESTANDING_MATH_FMT_C}

static const char *IMP_NAMES[] = {{
{imp_table_c}
}};
static const uint32_t IMP_COUNT = {len(drv.imports)}u;

static uint8_t g_img_ram[MINISIGN_X64_IMAGE_SIZE];
static uint8_t g_stack_ram[512 * 1024];
static uint8_t g_heap[4 * 1024 * 1024];
static size_t g_heap_off = 32;
static uint8_t g_data[65536];
static uint8_t g_msg_buf[32768];
static size_t g_msg_len = 0;
static const uint8_t VFILE_SIG[] = {{ {sig_arr} }};
static const size_t VFILE_SIG_LEN = {len(sig_bytes)}u;
static uint8_t g_out[32768];
static uint32_t g_out_len = 0;
static uint8_t g_err[32768];
static uint32_t g_err_len = 0;
static int g_exit = -1, g_optpos = 0;
static uint32_t g_imp_calls = 0, g_blocks = 0, g_faults = 0;

static const uint64_t HEAP_BASE   = 0x0000000060000000ull;
static const uint64_t DATA_BASE   = 0x0000000050000000ull;
static const uint64_t STDIN_FP    = 0x0000000050000180ull;
static const uint64_t STDOUT_FP   = 0x0000000050000200ull;
static const uint64_t STDERR_FP   = 0x0000000050000280ull;
static const uint64_t STDIN_SLOT  = 0x0000000050000300ull;
static const uint64_t STDOUT_SLOT = 0x0000000050000308ull;
static const uint64_t STDERR_SLOT = 0x0000000050000310ull;
static const uint64_t OPTIND_VA   = 0x0000000050000318ull;
static const uint64_t OPTARG_VA   = 0x0000000050000320ull;
static const uint64_t ERRNO_VA    = 0x0000000050000330ull;
typedef struct {{ int used; int eof; size_t pos; const uint8_t *data; size_t len; }} vfile_t;
static vfile_t g_vf[16];

static uint64_t g_alloc(size_t sz, size_t align) {{
    if (align < 16) align = 16;
    size_t off = (g_heap_off + 16u + align - 1u) & ~(align - 1u);
    if (!sz) sz = 16;
    if (off + sz > sizeof(g_heap)) return 0;
    *(uint64_t *)(g_heap + off - 16u) = (uint64_t)sz;
    memset(g_heap + off, 0, sz);
    g_heap_off = off + sz;
    return HEAP_BASE + off;
}}
static void r_cstr(janus_x64_bus_t *b, uint64_t va, char *d, size_t m) {{
    size_t i = 0; if (!va) {{ d[0] = 0; return; }}
    for (; i + 1 < m; ++i) {{ uint8_t ch = janus_x64_mem_r8(b, va + i); d[i] = (char)ch; if (!ch) return; }}
    d[i] = 0;
}}
static void w_cstr(janus_x64_bus_t *b, uint64_t va, const char *s) {{
    size_t n = strlen(s) + 1; for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(b, va + i, (uint8_t)s[i]);
}}
static void emit_out(int is_err, const char *s, size_t n) {{
    for (size_t i = 0; i < n; ++i) {{
        if (!is_err && g_out_len < sizeof(g_out)) g_out[g_out_len++] = (uint8_t)s[i];
        else if (is_err && g_err_len < sizeof(g_err)) g_err[g_err_len++] = (uint8_t)s[i];
    }}
}}
static size_t format_guest(janus_x64_bus_t *bus, uint64_t fmt_va, const uint64_t *args, int nargs, char *out, size_t cap) {{
    char fmt[1024]; r_cstr(bus, fmt_va, fmt, sizeof(fmt)); size_t pos = 0; int ai = 0;
    for (size_t i = 0; fmt[i] && pos + 1 < cap; ++i) {{
        if (fmt[i] != '%') {{ out[pos++] = fmt[i]; continue; }}
        ++i; if (fmt[i] == '%') {{ out[pos++] = '%'; continue; }}
        int zpad = 0, width = 0;
        while (fmt[i] == '-' || fmt[i] == '+' || fmt[i] == ' ' || fmt[i] == '0' || fmt[i] == '#') {{ if (fmt[i] == '0') zpad = 1; ++i; }}
        while (fmt[i] >= '0' && fmt[i] <= '9') {{ width = width * 10 + (fmt[i] - '0'); ++i; }}
        if (fmt[i] == '.') {{ ++i; while (fmt[i] >= '0' && fmt[i] <= '9') ++i; }}
        while (fmt[i] == 'l' || fmt[i] == 'h' || fmt[i] == 'z') ++i;
        uint64_t v = (ai < nargs) ? args[ai++] : 0; char tmp[512]; tmp[0] = 0;
        if (fmt[i] == 's') r_cstr(bus, v, tmp, sizeof(tmp));
        else if (fmt[i] == 'c') {{ tmp[0] = (char)v; tmp[1] = 0; }}
        else if (fmt[i] == 'd' || fmt[i] == 'i') fs_fmt_int((int64_t)(int32_t)v, width, zpad, tmp, sizeof(tmp));
        else if (fmt[i] == 'u') fs_fmt_uint((uint32_t)v, 10, 0, width, zpad, tmp, sizeof(tmp));
        else if (fmt[i] == 'x' || fmt[i] == 'X' || fmt[i] == 'p') fs_fmt_uint(v, 16, fmt[i] == 'X', width, zpad, tmp, sizeof(tmp));
        size_t tl = strlen(tmp); if (pos + tl >= cap) tl = cap - 1 - pos;
        memcpy(out + pos, tmp, tl); pos += tl;
    }}
    out[pos] = 0; return pos;
}}
static int guest_getopt(janus_x64_bus_t *bus, int argc, uint64_t argv_va, const char *optstr) {{
    int ind = (int)janus_x64_mem_r32(bus, OPTIND_VA);
    if (ind < 1) {{ ind = 1; janus_x64_mem_w32(bus, OPTIND_VA, 1u); g_optpos = 0; }}
    if (ind >= argc) return -1;
    uint64_t arg_va = janus_x64_mem_r64(bus, argv_va + (uint64_t)ind * 8ull);
    char arg[512]; r_cstr(bus, arg_va, arg, sizeof(arg));
    if (arg[0] != '-' || arg[1] == 0) return -1;
    if (arg[1] == '-' && arg[2] == 0) {{ janus_x64_mem_w32(bus, OPTIND_VA, (uint32_t)(ind + 1)); g_optpos = 0; return -1; }}
    if (g_optpos == 0) g_optpos = 1;
    char ch = arg[g_optpos++];
    if (!arg[g_optpos]) {{ janus_x64_mem_w32(bus, OPTIND_VA, (uint32_t)(ind + 1)); g_optpos = 0; }}
    const char *f = fs_strchr(optstr, ch);
    if (!f || ch == ':') return '?';
    if (f[1] == ':') {{
        if (g_optpos != 0 && arg[g_optpos]) {{
            janus_x64_mem_w64(bus, OPTARG_VA, arg_va + (uint64_t)g_optpos);
            janus_x64_mem_w32(bus, OPTIND_VA, (uint32_t)(ind + 1)); g_optpos = 0;
        }} else {{
            int ni = (int)janus_x64_mem_r32(bus, OPTIND_VA);
            if (ni < argc) {{
                janus_x64_mem_w64(bus, OPTARG_VA, janus_x64_mem_r64(bus, argv_va + (uint64_t)ni * 8ull));
                janus_x64_mem_w32(bus, OPTIND_VA, (uint32_t)(ni + 1));
            }} else return '?';
        }}
    }}
    return (unsigned char)ch;
}}
static int fp_to_slot(uint64_t fp) {{
    if (fp >= DATA_BASE + 0x1000ull && fp < DATA_BASE + 0x1000ull + 16ull * 64ull) return (int)((fp - (DATA_BASE + 0x1000ull)) / 64ull);
    return -1;
}}

static void on_libsystem_x64(janus_x64_cpu_t *c, uint32_t idx) {{
    g_imp_calls++;
    const char *fn = (idx < IMP_COUNT) ? IMP_NAMES[idx] : "UNKNOWN";
    uint64_t a0 = c->r[X64_RDI], a1 = c->r[X64_RSI], a2 = c->r[X64_RDX], a3 = c->r[X64_RCX], a4 = c->r[X64_R8], a5 = c->r[X64_R9];
    uint64_t ret = 0;

    if (fs_strcmp(fn, "getopt") == 0) {{
        char optstr[128]; r_cstr(c->bus, a2, optstr, sizeof(optstr)); ret = (uint64_t)(int64_t)guest_getopt(c->bus, (int)a0, a1, optstr);
    }} else if (fs_strcmp(fn, "puts") == 0) {{
        char buf[1024]; r_cstr(c->bus, a0, buf, sizeof(buf)); emit_out(0, buf, strlen(buf)); emit_out(0, "\\n", 1); ret = 0;
    }} else if (fs_strcmp(fn, "putchar") == 0) {{ char ch = (char)a0; emit_out(0, &ch, 1); ret = (uint8_t)ch; }}
    else if (fs_strcmp(fn, "printf") == 0) {{
        uint64_t args[5] = {{ a1, a2, a3, a4, a5 }}; char buf[2048]; size_t n = format_guest(c->bus, a0, args, 5, buf, sizeof(buf)); emit_out(0, buf, n); ret = n;
    }} else if (fs_strcmp(fn, "fprintf") == 0) {{
        int is_err = (a0 == STDERR_FP); uint64_t args[4] = {{ a2, a3, a4, a5 }}; char buf[2048]; size_t n = format_guest(c->bus, a1, args, 4, buf, sizeof(buf)); emit_out(is_err, buf, n); ret = n;
    }} else if (fs_strcmp(fn, "fwrite") == 0) {{
        int is_err = (a3 == STDERR_FP); size_t tot = (size_t)(a1 * a2);
        for (size_t i = 0; i < tot; ++i) {{ char ch = (char)janus_x64_mem_r8(c->bus, a0 + i); emit_out(is_err, &ch, 1); }}
        ret = a2;
    }} else if (fs_strcmp(fn, "fputc") == 0) {{ int is_err = (a1 == STDERR_FP); char ch = (char)a0; emit_out(is_err, &ch, 1); ret = (uint8_t)ch; }}
    else if (fs_strcmp(fn, "fopen") == 0 || fs_strcmp(fn, "open") == 0) {{
        char path[256]; r_cstr(c->bus, a0, path, sizeof(path));
        const uint8_t *src = 0; size_t slen = 0;
        if (fs_strcmp(path, "msg.txt") == 0) {{ src = g_msg_buf; slen = g_msg_len; }}
        else if (fs_strcmp(path, "msg.minisig") == 0) {{ src = VFILE_SIG; slen = VFILE_SIG_LEN; }}
        int is_open = (fs_strcmp(fn, "open") == 0);
        if (src) {{
            int slot = 3; while (slot < 16 && g_vf[slot].used) slot++;
            if (slot < 16) {{
                g_vf[slot].used = 1; g_vf[slot].eof = 0; g_vf[slot].pos = 0; g_vf[slot].data = src; g_vf[slot].len = slen;
                ret = is_open ? (uint64_t)slot : (DATA_BASE + 0x1000ull + (uint64_t)slot * 64ull);
            }} else ret = is_open ? ~0ull : 0;
        }} else ret = is_open ? ~0ull : 0;
    }} else if (fs_strcmp(fn, "fdopen") == 0) {{
        int slot = (int)a0; ret = (slot >= 3 && slot < 16 && g_vf[slot].used) ? (DATA_BASE + 0x1000ull + (uint64_t)slot * 64ull) : 0;
    }} else if (fs_strcmp(fn, "fclose") == 0) {{ int s = fp_to_slot(a0); if (s >= 0) g_vf[s].used = 0; ret = 0; }}
    else if (fs_strcmp(fn, "feof") == 0) {{ int s = fp_to_slot(a0); ret = (s >= 0 && g_vf[s].eof) ? 1 : 0; }}
    else if (fs_strcmp(fn, "rewind") == 0) {{ int s = fp_to_slot(a0); if (s >= 0) {{ g_vf[s].pos = 0; g_vf[s].eof = 0; }} }}
    else if (fs_strcmp(fn, "fseeko") == 0) {{
        int s = fp_to_slot(a0);
        if (s >= 0) {{
            int64_t np = (a2 == 0) ? (int64_t)a1 : (a2 == 1 ? (int64_t)g_vf[s].pos + (int64_t)a1 : (int64_t)g_vf[s].len + (int64_t)a1);
            if (np < 0) np = 0; g_vf[s].pos = (size_t)np; g_vf[s].eof = 0; ret = 0;
        }} else ret = ~0ull;
    }} else if (fs_strcmp(fn, "ftello") == 0) {{ int s = fp_to_slot(a0); ret = (s >= 0) ? (uint64_t)g_vf[s].pos : ~0ull; }}
    else if (fs_strcmp(fn, "fread") == 0) {{
        int s = fp_to_slot(a3);
        if (s >= 0 && a1 > 0) {{
            size_t want = (size_t)(a1 * a2); size_t av = g_vf[s].pos < g_vf[s].len ? g_vf[s].len - g_vf[s].pos : 0;
            size_t tk = want < av ? want : av;
            for (size_t i = 0; i < tk; ++i) janus_x64_mem_w8(c->bus, a0 + i, g_vf[s].data[g_vf[s].pos + i]);
            g_vf[s].pos += tk; if (tk < want) g_vf[s].eof = 1; ret = tk / (size_t)a1;
        }} else ret = 0;
    }} else if (fs_strcmp(fn, "fgets") == 0) {{
        int s = fp_to_slot(a2), lim = (int)a1;
        if (s >= 0 && lim > 1 && g_vf[s].pos < g_vf[s].len) {{
            int i = 0;
            while (i + 1 < lim && g_vf[s].pos < g_vf[s].len) {{
                uint8_t ch = g_vf[s].data[g_vf[s].pos++]; janus_x64_mem_w8(c->bus, a0 + (uint64_t)i, ch); i++;
                if (ch == '\\n') break;
            }}
            janus_x64_mem_w8(c->bus, a0 + (uint64_t)i, 0); ret = a0;
        }} else {{ if (s >= 0) g_vf[s].eof = 1; ret = 0; }}
    }} else if (fs_strcmp(fn, "malloc") == 0) {{ ret = g_alloc((size_t)a0, 16); }}
    else if (fs_strcmp(fn, "posix_memalign") == 0) {{
        uint64_t p = g_alloc((size_t)a2, (size_t)a1); if (a0) janus_x64_mem_w64(c->bus, a0, p); ret = p ? 0 : 12;
    }} else if (fs_strcmp(fn, "realloc") == 0) {{
        uint64_t np = g_alloc((size_t)a1, 16);
        if (a0 >= HEAP_BASE && a0 < HEAP_BASE + sizeof(g_heap) && np) {{
            size_t osz = (size_t)*(uint64_t *)(g_heap + (a0 - HEAP_BASE) - 16u);
            size_t cp = osz < (size_t)a1 ? osz : (size_t)a1;
            memcpy(g_heap + (np - HEAP_BASE), g_heap + (a0 - HEAP_BASE), cp);
        }}
        ret = np;
    }} else if (fs_strcmp(fn, "malloc_size") == 0) {{
        if (a0 >= HEAP_BASE && a0 < HEAP_BASE + sizeof(g_heap)) ret = *(uint64_t *)(g_heap + (a0 - HEAP_BASE) - 16u);
    }} else if (fs_strcmp(fn, "strdup") == 0) {{
        char s[1024]; r_cstr(c->bus, a0, s, sizeof(s)); uint64_t p = g_alloc(strlen(s) + 1, 16); if (p) w_cstr(c->bus, p, s); ret = p;
    }} else if (fs_strcmp(fn, "strlen") == 0) {{ size_t n = 0; while (janus_x64_mem_r8(c->bus, a0 + n)) n++; ret = n; }}
    else if (fs_strcmp(fn, "strcmp") == 0) {{
        char s1[1024], s2[1024]; r_cstr(c->bus, a0, s1, sizeof(s1)); r_cstr(c->bus, a1, s2, sizeof(s2)); ret = (uint64_t)(int64_t)fs_strcmp(s1, s2);
    }} else if (fs_strcmp(fn, "strchr") == 0) {{
        uint8_t ch = (uint8_t)a1; uint64_t p = a0;
        for (;;) {{ uint8_t b = janus_x64_mem_r8(c->bus, p); if (b == ch) {{ ret = p; break; }} if (!b) {{ ret = 0; break; }} p++; }}
    }} else if (fs_strcmp(fn, "strrchr") == 0) {{
        uint8_t ch = (uint8_t)a1; uint64_t p = a0, last = 0;
        for (;;) {{ uint8_t b = janus_x64_mem_r8(c->bus, p); if (b == ch) last = p; if (!b) break; p++; }} ret = last;
    }} else if (fs_strcmp(fn, "strpbrk") == 0) {{
        char acc[128]; r_cstr(c->bus, a1, acc, sizeof(acc)); uint64_t p = a0; ret = 0;
        for (;;) {{ uint8_t b = janus_x64_mem_r8(c->bus, p); if (!b) break; if (fs_strchr(acc, (char)b)) {{ ret = p; break; }} p++; }}
    }} else if (fs_strcmp(fn, "memchr") == 0) {{
        uint8_t ch = (uint8_t)a1; ret = 0; for (size_t i = 0; i < (size_t)a2; ++i) {{ if (janus_x64_mem_r8(c->bus, a0 + i) == ch) {{ ret = a0 + i; break; }} }}
    }} else if (fs_strcmp(fn, "memcpy") == 0 || fs_strcmp(fn, "memmove_chk") == 0 || fs_strcmp(fn, "memmove") == 0) {{
        size_t n = (size_t)a2;
        if (a0 < a1) {{ for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(c->bus, a0 + i, janus_x64_mem_r8(c->bus, a1 + i)); }}
        else if (a0 > a1) {{ for (size_t i = n; i > 0; --i) janus_x64_mem_w8(c->bus, a0 + i - 1, janus_x64_mem_r8(c->bus, a1 + i - 1)); }}
        ret = a0;
    }} else if (fs_strcmp(fn, "bzero") == 0) {{ for (size_t i = 0; i < (size_t)a1; ++i) janus_x64_mem_w8(c->bus, a0 + i, 0); }}
    else if (fs_strcmp(fn, "asprintf") == 0) {{
        uint64_t args[4] = {{ a2, a3, a4, a5 }}; char buf[1024]; size_t n = format_guest(c->bus, a1, args, 4, buf, sizeof(buf));
        uint64_t p = g_alloc(n + 1, 16); if (p) w_cstr(c->bus, p, buf); if (a0) janus_x64_mem_w64(c->bus, a0, p); ret = n;
    }} else if (fs_strcmp(fn, "vsnprintf") == 0) {{
        char buf[1024]; r_cstr(c->bus, a2, buf, sizeof(buf));
        if ((size_t)a1 > 0 && strlen(buf) >= (size_t)a1) buf[a1 - 1] = 0;
        w_cstr(c->bus, a0, buf); ret = strlen(buf);
    }} else if (fs_strcmp(fn, "error") == 0) {{ ret = ERRNO_VA; }}
    else if (fs_strcmp(fn, "perror") == 0) {{ char buf[256]; r_cstr(c->bus, a0, buf, sizeof(buf)); emit_out(1, buf, strlen(buf)); emit_out(1, "\\n", 1); }}
    else if (fs_strcmp(fn, "time") == 0) {{ ret = 1765000000ull; }}
    else if (fs_strcmp(fn, "exit") == 0 || fs_strcmp(fn, "abort") == 0) {{
        g_exit = (fs_strcmp(fn, "abort") == 0) ? 134 : (int)a0; c->halted = 1; return;
    }}
    c->r[X64_RAX] = ret;
    c->rip = x64_pop64(c);
}}

static int32_t run_minisign_argv(int argc, const char **argv) {{
    memcpy(g_img_ram, minisign_x64_image_bytes, MINISIGN_X64_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    memset(g_data, 0, sizeof(g_data));
    memset(g_vf, 0, sizeof(g_vf));
    g_heap_off = 32; g_out_len = 0; g_err_len = 0; g_exit = -1; g_optpos = 0; g_imp_calls = 0; g_blocks = 0; g_faults = 0;

    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, MINISIGN_X64_IMAGE_BASE, MINISIGN_X64_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, 0x0000000040000000ull, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, DATA_BASE, sizeof(g_data), g_data, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);

    janus_x64_mem_w64(&bus, STDIN_SLOT, STDIN_FP);
    janus_x64_mem_w64(&bus, STDOUT_SLOT, STDOUT_FP);
    janus_x64_mem_w64(&bus, STDERR_SLOT, STDERR_FP);
    janus_x64_mem_w32(&bus, OPTIND_VA, 1u);
    janus_x64_mem_w64(&bus, OPTARG_VA, 0ull);
    janus_x64_mem_w64(&bus, {hex(got_vas["stdinp"])}ull, STDIN_SLOT);
    janus_x64_mem_w64(&bus, {hex(got_vas["stdoutp"])}ull, STDOUT_SLOT);
    janus_x64_mem_w64(&bus, {hex(got_vas["stderrp"])}ull, STDERR_SLOT);
    janus_x64_mem_w64(&bus, {hex(got_vas["optind"])}ull, OPTIND_VA);
    janus_x64_mem_w64(&bus, {hex(got_vas["optarg"])}ull, OPTARG_VA);

    uint64_t argv_va = g_alloc((size_t)(argc + 2) * 8u, 16);
    for (int i = 0; i < argc; ++i) {{
        uint64_t s = g_alloc(strlen(argv[i]) + 8, 16);
        w_cstr(&bus, s, argv[i]);
        janus_x64_mem_w64(&bus, argv_va + (uint64_t)i * 8ull, s);
    }}
    janus_x64_mem_w64(&bus, argv_va + (uint64_t)argc * 8ull, 0ull);

    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.r[X64_RSP] = 0x000000004007E000ull; cpu.r[X64_RDI] = (uint64_t)argc; cpu.r[X64_RSI] = argv_va;
    cpu.on_import = on_libsystem_x64;
    janus_harden_reset();
    janus_harden_set_max_blocks(100000000ull);
    minisign_x64_call(&cpu, MINISIGN_X64_ENTRY_VA);
    if (g_exit == -1) g_exit = (int)(int32_t)cpu.r[X64_RAX];
    g_blocks = (uint32_t)cpu.block_count;
    g_faults = bus.fault_count + bus.trap_count;
    return (g_faults || g_janus_harden.last_error) ? -99 : (int32_t)g_exit;
}}

WASM_EXPORT uint32_t janus_wasm_get_msg_ptr(void) {{ return (uint32_t)(uintptr_t)g_msg_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_msg_cap(void) {{ return (uint32_t)sizeof(g_msg_buf); }}
WASM_EXPORT uint32_t janus_wasm_get_stdout_ptr(void) {{ return (uint32_t)(uintptr_t)g_out; }}
WASM_EXPORT uint32_t janus_wasm_get_stdout_len(void) {{ return g_out_len; }}
WASM_EXPORT uint32_t janus_wasm_get_stderr_ptr(void) {{ return (uint32_t)(uintptr_t)g_err; }}
WASM_EXPORT uint32_t janus_wasm_get_stderr_len(void) {{ return g_err_len; }}
WASM_EXPORT uint32_t janus_wasm_get_block_count(void) {{ return g_blocks; }}
WASM_EXPORT uint32_t janus_wasm_get_libsystem_calls(void) {{ return g_imp_calls; }}
WASM_EXPORT uint32_t janus_wasm_get_fault_count(void) {{ return g_faults; }}
WASM_EXPORT int32_t  janus_wasm_get_last_harden_err(void) {{ return g_janus_harden.last_error; }}

WASM_EXPORT int32_t janus_wasm_run_version(void) {{
    const char *av[] = {{ "minisign", "-v" }};
    return run_minisign_argv(2, av);
}}
WASM_EXPORT int32_t janus_wasm_verify_ed25519(uint32_t msg_len) {{
    if (msg_len > sizeof(g_msg_buf)) msg_len = (uint32_t)sizeof(g_msg_buf);
    g_msg_len = msg_len;
    const char *av[] = {{ "minisign", "-V", "-P", "{MINISIGN_ED25519_PUBKEY}", "-m", "msg.txt", "-x", "msg.minisig" }};
    return run_minisign_argv(8, av);
}}
WASM_EXPORT int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_reset();
    if (mode == 1) {{ janus_harden_canary_frame_t cf; janus_harden_canary_init(&cf); cf.tail_canary ^= 1ull; return janus_harden_check_canary(&cf); }}
    else if (mode == 2) {{ uint8_t b[8] = {{0}}, s[16] = {{0}}; return janus_harden_guard_buffer_write(b, 8u, 4u, s, 12u, &g_janus_harden.frame); }}
    else if (mode == 3) {{ if (!janus_harden_cfi_valid(0xBAD00001ull)) {{ g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI; return JANUS_HARDEN_ERR_CFI; }} }}
    else if (mode == 4) {{ return janus_harden_check_mmio(0xDEADBEEFull, 4u, 0x1000u, 0x2000u); }}
    else if (mode == 5) {{ uint64_t st = 3u; return janus_harden_step_budget(&st, 3u); }}
    return 0;
}}
'''


def _verify_heavy_node(wasm_path: Path, kind: str) -> None:
    _, _, node = _find_tools()
    if kind == "lua54":
        js = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const dec=(p,l)=>Buffer.from(ex.memory.buffer,p>>>0,l>>>0).toString("utf8").trim();
  const run=(src)=>{
    const b=Buffer.from(src,"utf8");
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_script_ptr()>>>0, b.length).set(b);
    const rc=ex.janus_wasm_run_lua(b.length)|0;
    return {rc, out:dec(ex.janus_wasm_get_stdout_ptr(),ex.janus_wasm_get_stdout_len()), err:dec(ex.janus_wasm_get_stderr_ptr(),ex.janus_wasm_get_stderr_len()), faults:ex.janus_wasm_get_fault_count()>>>0, hErr:ex.janus_wasm_get_last_harden_err()|0};
  };
  const r1=run("local function fib(n) if n <= 1 then return n end return fib(n - 1) + fib(n - 2) end\nlocal acc = {} for i = 1, 5 do acc[i] = tostring(fib(i * 3)) end\nreturn string.format('lua=%s fib15=%d seq=%s sqrt=%.4f', _VERSION, fib(15), table.concat(acc, ','), math.sqrt(2))");
  assert.strictEqual(r1.rc, 0, JSON.stringify(r1));
  assert.strictEqual(r1.out, "lua=Lua 5.4 fib15=610 seq=2,8,34,144,610 sqrt=1.4142", JSON.stringify(r1));
  assert.strictEqual(r1.faults, 0); assert.strictEqual(r1.hErr, 0);
  const r2=run("local x = 1 + * 2");
  assert.notStrictEqual(r2.rc, 0, JSON.stringify(r2));
  const r3=run("error('janus_lua_boom')");
  assert.notStrictEqual(r3.rc, 0, JSON.stringify(r3));
  assert(r3.err.includes("janus_lua_boom"), JSON.stringify(r3));
  assert.deepStrictEqual([1,2,3,4,5].map(i=>ex.janus_wasm_inject_fault(i)|0), [-11,-12,-13,-14,-15]);
  console.log("LUA54_OK out="+r1.out);
})();"""
    elif kind == "tcc":
        js = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const dec=(p,l)=>Buffer.from(ex.memory.buffer,p>>>0,l>>>0).toString("utf8").trim();
  assert.strictEqual(ex.janus_wasm_run_version()|0, 0);
  const ver=dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len());
  assert(ver.includes("tcc version 0.9.27"), "Bad tcc ver: "+ver);
  const src=Buffer.from("int add_nums(int a, int b) { return a + b; }\nint main(void) { return add_nums(20, 22); }\n");
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_src_ptr()>>>0, src.length).set(src);
  assert.strictEqual(ex.janus_wasm_compile_c(src.length)|0, 0);
  const olen=ex.janus_wasm_get_obj_len()>>>0;
  assert(olen >= 52, "Obj too small: "+olen);
  const obj=new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_obj_ptr()>>>0, olen);
  assert(obj[0]===0x7f && obj[1]===0x45 && obj[2]===0x4c && obj[3]===0x46, "Not ELF!");
  assert.notStrictEqual(ex.janus_wasm_run_bad_flag()|0, 0);
  const mfHdr=Buffer.from("#define MF_TAG 0x200\nint helper_mix(int a, int b);\n");
  const mfAux=Buffer.from('#include "helper.h"\nint helper_mix(int a, int b) { return (a*31+b)^MF_TAG; }\n');
  const mfMain=Buffer.from('#include "helper.h"\nint main(void) { return helper_mix(20, 22); }\n');
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_src_ptr()>>>0, mfMain.length).set(mfMain);
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_hdr_ptr()>>>0, mfHdr.length).set(mfHdr);
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_aux_ptr()>>>0, mfAux.length).set(mfAux);
  assert.strictEqual(ex.janus_wasm_compile_multifile(mfMain.length, mfHdr.length, mfAux.length)|0, 0);
  assert((ex.janus_wasm_get_obj_len()>>>0) >= 104, "Multi-file obj too small");
  assert.deepStrictEqual([1,2,3,4,5].map(i=>ex.janus_wasm_inject_fault(i)|0), [-11,-12,-13,-14,-15]);
  console.log("TCC_OK ver="+ver+" obj="+olen);
})();"""
    elif kind == "macos_minisign":
        js = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const dec=(p,l)=>Buffer.from(ex.memory.buffer,p>>>0,l>>>0).toString("utf8").trim();
  assert.strictEqual(ex.janus_wasm_run_version()|0, 0);
  const ver=dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len());
  assert(ver.includes("minisign 2.0.0"), "Bad ver: "+ver);
  const msg=Buffer.from("JANUS-AOT lifts unmodified macOS Mach-O binaries with Ed25519 verification.\n");
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_msg_ptr()>>>0, msg.length).set(msg);
  assert.strictEqual(ex.janus_wasm_verify_ed25519(msg.length)|0, 0);
  const out=dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len());
  assert(out.includes("Signature and comment signature verified") && out.includes("janus-ed25519-verified"), "Bad verify: "+out);
  const bad=Buffer.from("XANUS-AOT lifts unmodified macOS Mach-O binaries with Ed25519 verification.\n");
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_msg_ptr()>>>0, bad.length).set(bad);
  assert.notStrictEqual(ex.janus_wasm_verify_ed25519(bad.length)|0, 0);
  assert.deepStrictEqual([1,2,3,4,5].map(i=>ex.janus_wasm_inject_fault(i)|0), [-11,-12,-13,-14,-15]);
  console.log("MACOS_MINISIGN_OK ver="+ver);
})();"""
    elif kind == "s390x_or_rv64_libz":
        js = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const txt="JANUS-AOT lifts unmodified upstream s390x & RISC-V 64 libz.so.1.4! ".repeat(16);
  const b=Buffer.from(txt);
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_input_ptr()>>>0, b.length).set(b);
  assert.strictEqual(ex.janus_wasm_run_zlib(b.length, 6, 0)|0, 0);
  assert.strictEqual(ex.janus_wasm_get_cmp_rc()|0, 0);
  assert.strictEqual(ex.janus_wasm_get_unc_rc()|0, 0);
  assert.strictEqual(ex.janus_wasm_get_fault_count()>>>0, 0);
  assert.strictEqual(ex.janus_wasm_get_last_harden_err()|0, 0);
  const out=Buffer.from(ex.memory.buffer, ex.janus_wasm_get_out_ptr()>>>0, ex.janus_wasm_get_out_len()>>>0).toString("utf8");
  assert.strictEqual(out, txt);
  assert.notStrictEqual(ex.janus_wasm_run_zlib(b.length, 6, 1)|0, 0);
  assert.deepStrictEqual([1,2,3,4,5].map(i=>ex.janus_wasm_inject_fault(i)|0), [-11,-12,-13,-14,-15]);
  const ver=Buffer.from(ex.memory.buffer, ex.janus_wasm_get_version_ptr()>>>0, ex.janus_wasm_get_version_len()>>>0).toString("utf8");
  console.log("ZLIB64_OK ver="+ver+" cmp="+(ex.janus_wasm_get_cmp_len()>>>0));
})();"""
    elif kind == "freedoom":
        wad_gz = str(REPO_ROOT / "docs" / "assets" / "samples" / "freedoom_e1m1.wad.gz")
        js = f"""
const fs=require("fs"), zlib=require("zlib"), assert=require("assert");
(async()=>{{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const {{exports:ex}}=await WebAssembly.instantiate(m,{{}});
  const wad=zlib.gunzipSync(fs.readFileSync({json.dumps(wad_gz)}));
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_wad_ptr()>>>0, wad.length).set(wad);
  assert.strictEqual(ex.janus_wasm_doom_start(wad.length, 1)|0, 1, "doom_start failed");
  const t0=Date.now();
  for (let i=0; i<10; ++i) assert.strictEqual(ex.janus_wasm_doom_step()|0, 1, "doom_step failed at "+i);
  const dt=Date.now()-t0;
  assert((ex.janus_wasm_get_frame_num()>>>0) > 0, "Expected rendered frames");
  assert.strictEqual(ex.janus_wasm_get_fault_count()>>>0, 0);
  assert.strictEqual(ex.janus_wasm_get_last_harden_err()|0, 0);
  assert.deepStrictEqual([1,2,3,4,5].map(i=>ex.janus_wasm_inject_fault(i)|0), [-11,-12,-13,-14,-15]);
  console.log("FREEDOOM_OK frames="+(ex.janus_wasm_get_frame_num()>>>0)+" fnv="+(ex.janus_wasm_get_fnv_hi()>>>0).toString(16)+(ex.janus_wasm_get_fnv_lo()>>>0).toString(16)+" 10tics="+dt+"ms");
}})();"""
    elif kind == "libpng16":
        png_p = str(REPO_ROOT / "docs" / "assets" / "apple-touch-icon.png")
        js = f"""
const fs=require("fs"), assert=require("assert");
(async()=>{{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const {{exports:ex}}=await WebAssembly.instantiate(m,{{}});
  assert.strictEqual(ex.janus_wasm_get_version()>>>0, 10659);
  const png=fs.readFileSync({json.dumps(png_p)});
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_png_in_ptr()>>>0, png.length).set(png);
  assert.strictEqual(ex.janus_wasm_run_png(png.length, 1)|0, 0);
  const w=ex.janus_wasm_get_w()>>>0, h=ex.janus_wasm_get_h()>>>0;
  const f1=(ex.janus_wasm_get_fnv_hi()>>>0).toString(16)+":"+(ex.janus_wasm_get_fnv_lo()>>>0).toString(16);
  const outLen=ex.janus_wasm_get_png_out_len()>>>0;
  assert(w===180 && h===180 && outLen > 100);
  const re=new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_png_out_ptr()>>>0, outLen).slice();
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_png_in_ptr()>>>0, re.length).set(re);
  const rc2 = ex.janus_wasm_run_png(re.length, 0)|0;
  if (rc2 !== 0) {{
    const err = Buffer.from(ex.memory.buffer, ex.janus_wasm_get_err_ptr()>>>0, ex.janus_wasm_get_err_len()>>>0).toString("utf8");
    throw new Error("rc2="+rc2+" err="+JSON.stringify(err)+" outLen="+outLen+" hdr="+Buffer.from(re.slice(0,16)).toString("hex"));
  }}
  const f2=(ex.janus_wasm_get_fnv_hi()>>>0).toString(16)+":"+(ex.janus_wasm_get_fnv_lo()>>>0).toString(16);
  assert.strictEqual(f1, f2, "RGBA FNV mismatch");
  const bad=Buffer.from(png); bad[Math.floor(bad.length/2)] ^= 0xFF;
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_png_in_ptr()>>>0, bad.length).set(bad);
  assert.notStrictEqual(ex.janus_wasm_run_png(bad.length, 0)|0, 0);
  assert.deepStrictEqual([1,2,3,4,5].map(i=>ex.janus_wasm_inject_fault(i)|0), [-11,-12,-13,-14,-15]);
  console.log("LIBPNG16_OK "+w+"x"+h+" re="+outLen+" fnv="+f1);
}})();"""
    elif kind == "bc_cli":
        js = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const dec=(p,l)=>Buffer.from(ex.memory.buffer,p>>>0,l>>>0).toString("utf8");
  assert.strictEqual(ex.janus_wasm_run_version()|0, 0);
  const ver=dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len());
  assert(ver.includes("bc 1.08.2"), "Bad ver: "+ver);
  const expr="2^128\ndefine f(n) { if (n <= 1) return (1); return (n * f(n - 1)); }\nf(30)\nscale=40\n4*a(1)\n";
  const b=Buffer.from(expr);
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_expr_ptr()>>>0, b.length).set(b);
  assert.strictEqual(ex.janus_wasm_run_bc(b.length)|0, 0);
  const lines=dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len()).trim().split(/\r?\n/);
  assert.strictEqual(lines[0], "340282366920938463463374607431768211456");
  assert.strictEqual(lines[1], "265252859812191058636308480000000");
  assert.strictEqual(lines[2], "3.1415926535897932384626433832795028841968");
  const bad=Buffer.from("1 + * 2\n");
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_expr_ptr()>>>0, bad.length).set(bad);
  assert.notStrictEqual(ex.janus_wasm_run_bc(bad.length)|0, 0);
  assert.deepStrictEqual([1,2,3,4,5].map(i=>ex.janus_wasm_inject_fault(i)|0), [-11,-12,-13,-14,-15]);
  console.log("BC_OK pi40="+lines[2]);
})();"""
    elif kind == "jq18":
        js = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  assert.strictEqual(WebAssembly.Module.imports(m).length, 0);
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const dec=(p,l)=>Buffer.from(ex.memory.buffer,p>>>0,l>>>0).toString("utf8");
  function run(f, j) {
    const fb=Buffer.from(f), jb=Buffer.from(j);
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_filter_ptr()>>>0, fb.length).set(fb);
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_json_ptr()>>>0, jb.length).set(jb);
    return {
      rc: ex.janus_wasm_run_jq(fb.length, jb.length)|0,
      out: dec(ex.janus_wasm_get_stdout_ptr(), ex.janus_wasm_get_stdout_len()).trim(),
      err: dec(ex.janus_wasm_get_stderr_ptr(), ex.janus_wasm_get_stderr_len()).trim(),
      faults: ex.janus_wasm_get_fault_count()>>>0,
      hErr: ex.janus_wasm_get_last_harden_err()|0,
      trap: ex.janus_wasm_get_last_trap_lo()>>>0,
    };
  }
  const r1 = run("[.items[] | select(.score >= 10) | {n: .name, s: (.score * 2)}] | sort_by(-.s)", '{"items":[{"name":"alpha","score":7},{"name":"beta","score":15},{"name":"gamma","score":42},{"name":"delta","score":10}]}');
  assert.strictEqual(r1.rc, 0, "r1 failed: "+JSON.stringify(r1));
  assert.strictEqual(r1.faults, 0); assert.strictEqual(r1.hErr, 0);
  assert.strictEqual(r1.out, '[{"n":"gamma","s":84},{"n":"beta","s":30},{"n":"delta","s":20}]');
  const r2 = run(".items[ | invalid", "{}");
  assert.strictEqual(r2.rc, 2, "r2 failed: "+JSON.stringify(r2));
  assert(r2.err.length > 0, "Expected compile err");
  const r3 = run(".", '{"broken": [1, 2');
  assert.strictEqual(r3.rc, 3, "r3 failed: "+JSON.stringify(r3));
  assert(r3.err.length > 0, "Expected parse err");
  assert.deepStrictEqual([1,2,3,4,5].map(i=>ex.janus_wasm_inject_fault(i)|0), [-11,-12,-13,-14,-15]);
  console.log("JQ18_OK out="+r1.out);
})();"""
    else:
        raise ValueError(kind)
    p = subprocess.run([node, "-e", js, "--", str(wasm_path)], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        print(f"  [VERIFY FAIL] {wasm_path.name}: rc={p.returncode}\nSTDOUT: {p.stdout}\nSTDERR: {p.stderr}", flush=True)
        raise RuntimeError(f"Node verify failed for {wasm_path.name}")
    print(f"  [VERIFY] {wasm_path.name}: {p.stdout.strip()}", flush=True)


def _build_s390x_or_rv64_zlib_tail(drv: Any, arch: str) -> str:
    exps = drv.exports
    got_vas = {imp.name: imp.iat_va for imp in drv.imports}
    guard_got = got_vas.get("__stack_chk_guard", 0)
    if arch == "s390x":
        pfx, upfx = "zlib_s390x", "ZLIB_S390X"
        cpu_t, bus_t = "janus_s390x_cpu_t", "janus_s390x_bus_t"
        bus_map = "janus_s390x_bus_map"
        mr8, mw8, mr64, mw64 = "janus_s390x_mem_r8", "janus_s390x_mem_w8", "janus_s390x_mem_r64", "janus_s390x_mem_w64"
        arg_set = "cpu->r[2]=a0; cpu->r[3]=a1; cpu->r[4]=a2; cpu->r[5]=a3; cpu->r[6]=a4;"
        ret_get = "cpu->r[2]"
        imp_args = "uint64_t a0=c->r[2], a1=c->r[3], a2=c->r[4];"
        imp_ret = "c->r[2] = ret;"
        cpu_init = (
            "janus_s390x_ar[0] = (uint32_t)(TLS_BASE >> 32);\n"
            "    janus_s390x_ar[1] = (uint32_t)(TLS_BASE & 0xFFFFFFFFull);\n"
            "    janus_s390x_mem_w64(&bus, TLS_BASE + 0x28ull, 0x5A5A5A5A5A5A5A00ull);\n"
            "    cpu.r[15] = 0x000000004007E000ull;"
        )
    else:
        pfx, upfx = "zlib_rv64", "ZLIB_RV64"
        cpu_t, bus_t = "janus_rv64_cpu_t", "janus_rv64_bus_t"
        bus_map = "janus_rv64_bus_map"
        mr8, mw8, mr64, mw64 = "janus_rv64_mem_r8", "janus_rv64_mem_w8", "janus_rv64_mem_r64", "janus_rv64_mem_w64"
        arg_set = "cpu->x[10]=a0; cpu->x[11]=a1; cpu->x[12]=a2; cpu->x[13]=a3; cpu->x[14]=a4;"
        ret_get = "cpu->x[10]"
        imp_args = "uint64_t a0=c->x[10], a1=c->x[11], a2=c->x[12];"
        imp_ret = "c->x[10] = ret;"
        cpu_init = "cpu.x[2] = 0x000000004007E000ull;"
    return f'''
#define WASM_EXPORT __attribute__((visibility("default")))
{_FREESTANDING_MATH_FMT_C}
static uint8_t g_img_ram[{upfx}_IMAGE_SIZE];
static uint8_t g_stack_ram[512 * 1024];
static uint8_t g_heap[4 * 1024 * 1024];
static size_t g_heap_off = 32;
static uint8_t g_data[65536];
static uint8_t g_in_buf[65536];
static uint8_t g_cmp_buf[70000];
static uint8_t g_out_buf[65536];
static char g_ver_buf[64];
static uint32_t g_ver_len = 0, g_cmp_len = 0, g_out_len = 0, g_crc32 = 0, g_adler32 = 0;
static int32_t g_cmp_rc = 0, g_unc_rc = 0;
static uint32_t g_imp_calls = 0, g_blocks = 0, g_faults = 0;

static const uint64_t HEAP_BASE  = 0x0000000060000000ull;
static const uint64_t DATA_BASE  = 0x0000000050000000ull;
static const uint64_t TLS_BASE   = 0x0000000050000400ull;
static const uint64_t ERRNO_VA   = 0x0000000050000100ull;
static const uint64_t GUARD_SLOT = 0x0000000050000120ull;

static uint64_t g_alloc(size_t sz) {{
    size_t off = (g_heap_off + 16u + 15u) & ~15u;
    if (!sz) sz = 16;
    if (off + sz > sizeof(g_heap)) return 0;
    *(uint64_t *)(g_heap + off - 16u) = (uint64_t)sz;
    memset(g_heap + off, 0, sz);
    g_heap_off = off + sz;
    return HEAP_BASE + off;
}}
static void on_libc_z( {cpu_t} *c, uint32_t idx, const char *fn) {{
    (void)idx; g_imp_calls++;
    const char *bang = fn ? fs_strchr(fn, '!') : 0;
    if (bang) fn = bang + 1;
    if (!fn) fn = "UNKNOWN";
    {imp_args}
    uint64_t ret = 0;
    if (fs_strcmp(fn, "malloc") == 0) ret = g_alloc((size_t)a0);
    else if (fs_strcmp(fn, "calloc") == 0) ret = g_alloc((size_t)(a0 * a1));
    else if (fs_strcmp(fn, "free") == 0) ret = 0;
    else if (fs_strcmp(fn, "memcpy") == 0 || fs_strcmp(fn, "memmove") == 0) {{
        size_t n = (size_t)a2;
        if (a0 < a1) {{ for (size_t i = 0; i < n; ++i) {mw8}(c->bus, a0 + i, {mr8}(c->bus, a1 + i)); }}
        else if (a0 > a1) {{ for (size_t i = n; i > 0; --i) {mw8}(c->bus, a0 + i - 1, {mr8}(c->bus, a1 + i - 1)); }}
        ret = a0;
    }} else if (fs_strcmp(fn, "memset") == 0) {{
        for (size_t i = 0; i < (size_t)a2; ++i) {mw8}(c->bus, a0 + i, (uint8_t)a1);
        ret = a0;
    }} else if (fs_strcmp(fn, "memchr") == 0) {{
        uint8_t ch = (uint8_t)a1; ret = 0;
        for (size_t i = 0; i < (size_t)a2; ++i) {{ if ({mr8}(c->bus, a0 + i) == ch) {{ ret = a0 + i; break; }} }}
    }} else if (fs_strcmp(fn, "strlen") == 0) {{
        size_t n = 0; while ({mr8}(c->bus, a0 + n)) n++; ret = n;
    }} else if (fs_strcmp(fn, "__errno_location") == 0) ret = ERRNO_VA;
    else if (fs_strcmp(fn, "__stack_chk_fail") == 0) {{ c->halted = 1; return; }}
    {imp_ret}
}}
static uint64_t call_z({cpu_t} *cpu, uint64_t va, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {{
    {arg_set}
    {pfx}_call(cpu, va);
    return {ret_get};
}}

WASM_EXPORT uint32_t janus_wasm_get_input_ptr(void) {{ return (uint32_t)(uintptr_t)g_in_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_input_cap(void) {{ return (uint32_t)sizeof(g_in_buf); }}
WASM_EXPORT uint32_t janus_wasm_get_version_ptr(void) {{ return (uint32_t)(uintptr_t)g_ver_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_version_len(void) {{ return g_ver_len; }}
WASM_EXPORT uint32_t janus_wasm_get_cmp_ptr(void) {{ return (uint32_t)(uintptr_t)g_cmp_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_cmp_len(void) {{ return g_cmp_len; }}
WASM_EXPORT uint32_t janus_wasm_get_out_ptr(void) {{ return (uint32_t)(uintptr_t)g_out_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_out_len(void) {{ return g_out_len; }}
WASM_EXPORT uint32_t janus_wasm_get_crc32(void) {{ return g_crc32; }}
WASM_EXPORT uint32_t janus_wasm_get_adler32(void) {{ return g_adler32; }}
WASM_EXPORT int32_t  janus_wasm_get_cmp_rc(void) {{ return g_cmp_rc; }}
WASM_EXPORT int32_t  janus_wasm_get_unc_rc(void) {{ return g_unc_rc; }}
WASM_EXPORT uint32_t janus_wasm_get_block_count(void) {{ return g_blocks; }}
WASM_EXPORT uint32_t janus_wasm_get_libc_calls(void) {{ return g_imp_calls; }}
WASM_EXPORT uint32_t janus_wasm_get_fault_count(void) {{ return g_faults; }}
WASM_EXPORT int32_t  janus_wasm_get_last_harden_err(void) {{ return g_janus_harden.last_error; }}

WASM_EXPORT int32_t janus_wasm_run_zlib(uint32_t in_len, int32_t level, int32_t corrupt_flag) {{
    if (in_len > 60000u) in_len = 60000u;
    memcpy(g_img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    memset(g_data, 0, sizeof(g_data));
    g_heap_off = 32; g_imp_calls = 0; g_cmp_len = 0; g_out_len = 0; g_ver_len = 0; g_cmp_rc = 0; g_unc_rc = 0;

    {bus_t} bus; memset(&bus, 0, sizeof(bus));
    {bus_map}(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    {bus_map}(&bus, 0x0000000040000000ull, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    {bus_map}(&bus, DATA_BASE, sizeof(g_data), g_data, JANUS_MEM_RAM);
    {bus_map}(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);

    {mw64}(&bus, GUARD_SLOT, 0x5A5A5A5A5A5A5A00ull);
    if ({hex(guard_got)}ull) {mw64}(&bus, {hex(guard_got)}ull, GUARD_SLOT);

    {cpu_t} cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.on_import = on_libc_z;
    {cpu_init}
    janus_harden_reset();
    janus_harden_set_max_blocks(100000000ull);

    uint64_t vva = call_z(&cpu, {hex(exps["zlibVersion"])}ull, 0,0,0,0,0);
    for (uint32_t i = 0; i + 1 < sizeof(g_ver_buf); ++i) {{
        uint8_t ch = {mr8}(&bus, vva + i); g_ver_buf[i] = (char)ch;
        if (!ch) {{ g_ver_len = i; break; }}
    }}
    uint64_t src_va = g_alloc(in_len + 16u);
    for (uint32_t i = 0; i < in_len; ++i) {mw8}(&bus, src_va + i, g_in_buf[i]);
    g_crc32 = (uint32_t)call_z(&cpu, {hex(exps["crc32"])}ull, 0, src_va, in_len, 0, 0);
    g_adler32 = (uint32_t)call_z(&cpu, {hex(exps["adler32"])}ull, 1, src_va, in_len, 0, 0);

    uint64_t cmp_va = g_alloc(sizeof(g_cmp_buf));
    uint64_t cmp_len_va = g_alloc(16);
    {mw64}(&bus, cmp_len_va, sizeof(g_cmp_buf));
    g_cmp_rc = (int32_t)call_z(&cpu, {hex(exps["compress2"])}ull, cmp_va, cmp_len_va, src_va, in_len, (uint64_t)(int64_t)level);
    g_cmp_len = (uint32_t){mr64}(&bus, cmp_len_va);
    if (g_cmp_len > sizeof(g_cmp_buf)) g_cmp_len = (uint32_t)sizeof(g_cmp_buf);
    for (uint32_t i = 0; i < g_cmp_len; ++i) g_cmp_buf[i] = {mr8}(&bus, cmp_va + i);
    if (corrupt_flag && g_cmp_len > 4) {{
        uint32_t mid = g_cmp_len / 2u;
        {mw8}(&bus, cmp_va + mid, (uint8_t)({mr8}(&bus, cmp_va + mid) ^ 0xFFu));
    }}
    uint64_t out_va = g_alloc(sizeof(g_out_buf));
    uint64_t out_len_va = g_alloc(16);
    {mw64}(&bus, out_len_va, sizeof(g_out_buf));
    g_unc_rc = (int32_t)call_z(&cpu, {hex(exps["uncompress"])}ull, out_va, out_len_va, cmp_va, g_cmp_len, 0);
    g_out_len = (uint32_t){mr64}(&bus, out_len_va);
    if (g_out_len > sizeof(g_out_buf)) g_out_len = (uint32_t)sizeof(g_out_buf);
    for (uint32_t i = 0; i < g_out_len; ++i) g_out_buf[i] = {mr8}(&bus, out_va + i);
    g_blocks = (uint32_t)cpu.block_count;
    g_faults = bus.fault_count + bus.trap_count;
    if (g_faults || g_janus_harden.last_error) return -99;
    return g_cmp_rc ? g_cmp_rc : g_unc_rc;
}}

WASM_EXPORT int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_reset();
    if (mode == 1) {{ janus_harden_canary_frame_t cf; janus_harden_canary_init(&cf); cf.tail_canary ^= 1ull; return janus_harden_check_canary(&cf); }}
    else if (mode == 2) {{ uint8_t b[8] = {{0}}, s[16] = {{0}}; return janus_harden_guard_buffer_write(b, 8u, 4u, s, 12u, &g_janus_harden.frame); }}
    else if (mode == 3) {{ if (!janus_harden_cfi_valid(0xBAD00001ull)) {{ g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI; return JANUS_HARDEN_ERR_CFI; }} }}
    else if (mode == 4) {{ return janus_harden_check_mmio(0xDEADBEEFull, 4u, 0x1000u, 0x2000u); }}
    else if (mode == 5) {{ uint64_t st = 3u; return janus_harden_step_budget(&st, 3u); }}
    return 0;
}}
'''


def _build_freedoom_compact(out_wasm: Path) -> Dict[str, Any]:
    """Re-lift ozkl/doomgeneric Freedoom with function-grouped shards + LZSS + fast RAM path."""
    from janus_aot.formats import load_driver
    from janus_aot.lift_x64 import lift_x64_driver
    from janus_aot.wasm_demo_builders import _DOOMGENERIC_BRIDGE_C

    cdir = Path.home() / ".cache" / "janus_upstream_bins"
    dg_candidates = list(cdir.glob("doomgeneric-*/doomgeneric"))
    assert dg_candidates, f"Missing cached doomgeneric sources under {cdir}"
    dg_src_dir = dg_candidates[0]
    with tempfile.TemporaryDirectory(prefix="janus_doom_cmp_") as td:
        wdir = Path(td)
        bridge_c = wdir / "doomgeneric_janus.c"
        bridge_c.write_text(_DOOMGENERIC_BRIDGE_C, encoding="utf-8")
        (wdir / "SDL_mixer.h").write_text("/* clean-room stub */\n", encoding="utf-8")
        skip_names = {
            "doomgeneric_sdl.c", "doomgeneric_xlib.c", "doomgeneric_win.c",
            "doomgeneric_allegro.c", "doomgeneric_emscripten.c", "doomgeneric_linuxvt.c",
            "doomgeneric_soso.c", "doomgeneric_sosox.c", "doomgeneric_ascii.c",
            "i_sdlmusic.c", "i_sdlsound.c", "i_allegromusic.c", "i_allegrosound.c",
            "w_file_win32.c", "mus2mid.c",
        }
        c_files = sorted(
            str(p) for p in dg_src_dir.glob("*.c")
            if p.name not in skip_names and not p.name.startswith("doomgeneric_") and p.name != "doomgeneric.c"
        )
        c_files.append(str(dg_src_dir / "doomgeneric.c"))
        c_files.append(str(bridge_c))
        hot_render_names = {"r_draw.c", "r_segs.c", "r_plane.c", "r_things.c", "v_video.c"}
        hot_objs: List[str] = []
        rest_c: List[str] = []
        for p in c_files:
            if Path(p).name in hot_render_names:
                obj = wdir / (Path(p).stem + "_hot.o")
                subprocess.run(
                    [
                        "clang", "-arch", "x86_64", "-O2", "-funroll-loops",
                        "-mno-ssse3", "-mno-sse4.1", "-mno-sse4.2", "-mno-avx", "-c",
                        "-DDOOMGENERIC_RESX=320", "-DDOOMGENERIC_RESY=200",
                        "-DCMAP256", "-DFEATURE_SOUND=1", "-Wno-everything",
                        f"-I{wdir}", f"-I{dg_src_dir}",
                        p, "-o", str(obj),
                    ],
                    check=True,
                )
                hot_objs.append(str(obj))
            else:
                rest_c.append(p)
        x64_dylib = wdir / "libdoom_x64.dylib"
        subprocess.run(
            [
                "clang", "-arch", "x86_64", "-Os", "-mno-ssse3", "-mno-sse4.1", "-mno-sse4.2", "-mno-avx", "-dynamiclib",
                "-DDOOMGENERIC_RESX=320", "-DDOOMGENERIC_RESY=200",
                "-DCMAP256", "-DFEATURE_SOUND=1", "-Wno-everything",
                f"-I{wdir}", f"-I{dg_src_dir}",
                "-Wl,-undefined,dynamic_lookup",
                *rest_c, *hot_objs, "-o", str(x64_dylib),
            ],
            check=True,
        )
        drv = load_driver(str(x64_dylib))
        seeds = [drv.exports[k] for k in ("janus_doom_boot", "janus_doom_tick") if k in drv.exports]
        seeds.extend(getattr(drv, "init_funcs", ()))
        lift = lift_x64_driver(drv, prefix="dm93", strict=True, extra_seeds=seeds, embed_image=False)
        assert not lift.unsupported, f"Unsupported: {lift.unsupported}"

        # Reuse exact import switch table from wasm_demo_builders.py by reading it cleanly
        import inspect
        from janus_aot import wasm_demo_builders as wdb
        src_lines = inspect.getsource(wdb.build_doomgeneric_freedoom_wasm)
        # Build slot_inits and case_blocks exactly as wasm_demo_builders.py does
        slot_inits: List[str] = []
        case_blocks: List[str] = []
        seen_ids: set[int] = set()
        for slot_va, entry in sorted(drv.iat_by_va.items()):
            if slot_va >= 0xFFFF000000000000:
                continue
            name = entry.name.lstrip("_")
            if name == "stack_chk_guard":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, CANARY_VA);"); continue
            if name == "stdoutp":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, STDOUT_PTR_VA);"); continue
            if name == "stderrp":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, STDERR_PTR_VA);"); continue
            if name == "DefaultRuneLocale":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, RUNE_LOCALE_VA);"); continue
            if name == "dyld_stub_binder":
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, 0ull);"); continue
            raw_h = int.from_bytes(drv.image[slot_va - drv.image_base : slot_va - drv.image_base + 8], "little")
            imp_id = raw_h & 0xFFFFFFFF
            slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, 0x{raw_h:x}ull);")
            if imp_id in seen_ids:
                continue
            seen_ids.add(imp_id)
            if name == "janus_doom_host_present": body = "host_present_doom(rdi, rsi, (int32_t)rdx, (int32_t)rcx);"
            elif name == "janus_doom_host_ticks": body = "if (++g_doom_tick_polls > 32u) { g_doom_ticks += 1u; g_doom_tick_polls = 0u; } c->r[X64_RAX] = (uint64_t)g_doom_ticks;"
            elif name == "janus_doom_host_pop_key": body = "c->r[X64_RAX] = (uint64_t)host_pop_key(rdi, rsi);"
            elif name == "janus_doom_host_sfx": body = "host_sfx_start(rdi, (uint32_t)rsi, (int32_t)rdx, (int32_t)rcx, (int32_t)c->r[X64_R8]);"
            elif name == "janus_doom_host_sfx_stop": body = "host_sfx_stop((int32_t)rdi);"
            elif name == "janus_doom_host_sfx_playing": body = "c->r[X64_RAX] = (uint64_t)host_sfx_playing((int32_t)rdi);"
            elif name == "malloc": body = "c->r[X64_RAX] = wasm_guest_alloc((uint32_t)rdi);"
            elif name == "calloc": body = "uint32_t _sz = (uint32_t)(rdi * rsi); uint64_t _p = wasm_guest_alloc(_sz); if (_p) w_memset(_p, 0, _sz); c->r[X64_RAX] = _p;"
            elif name == "realloc": body = "c->r[X64_RAX] = wasm_guest_realloc(rdi, (uint32_t)rsi);"
            elif name == "free": body = "wasm_guest_free(rdi);"
            elif name in ("memcpy", "memmove"): body = "w_memmove(rdi, rsi, (uint32_t)rdx); c->r[X64_RAX] = rdi;"
            elif name == "memset": body = "w_memset(rdi, (int)(uint8_t)rsi, (uint32_t)rdx); c->r[X64_RAX] = rdi;"
            elif name == "bzero": body = "w_memset(rdi, 0, (uint32_t)rsi);"
            elif name == "memset_pattern16": body = "for (uint32_t _i = 0; _i < (uint32_t)rdx; ++_i) janus_x64_mem_w8(&g_bus, rdi + _i, janus_x64_mem_r8(&g_bus, rsi + (_i & 15u)));"
            elif name == "memchr": body = "uint64_t _res = 0ull; uint8_t _t = (uint8_t)rsi; for (uint32_t _i = 0; _i < (uint32_t)rdx; ++_i) { if (janus_x64_mem_r8(&g_bus, rdi + _i) == _t) { _res = rdi + _i; break; } } c->r[X64_RAX] = _res;"
            elif name == "strlen": body = "c->r[X64_RAX] = w_strlen(rdi);"
            elif name == "strcmp": body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_strcmp(rdi, rsi);"
            elif name == "strncmp": body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_strncmp(rdi, rsi, (uint32_t)rdx);"
            elif name == "strcasecmp": body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_strcasecmp(rdi, rsi);"
            elif name == "strncasecmp": body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_strncasecmp(rdi, rsi, (uint32_t)rdx);"
            elif name == "strchr": body = "c->r[X64_RAX] = w_strchr(rdi, (int)(uint8_t)rsi);"
            elif name == "strrchr": body = "c->r[X64_RAX] = w_strrchr(rdi, (int)(uint8_t)rsi);"
            elif name == "strstr": body = "c->r[X64_RAX] = w_strstr(rdi, rsi);"
            elif name == "strncpy": body = "w_strncpy(rdi, rsi, (uint32_t)rdx); c->r[X64_RAX] = rdi;"
            elif name == "strdup": body = "uint32_t _n = w_strlen(rdi) + 1u; uint64_t _p = wasm_guest_alloc(_n); if (_p) w_memmove(_p, rdi, _n); c->r[X64_RAX] = _p;"
            elif name == "toupper": body = "int _ch = (int)(uint8_t)rdi; c->r[X64_RAX] = (uint64_t)((_ch >= 'a' && _ch <= 'z') ? (_ch - 32) : _ch);"
            elif name == "maskrune": body = "c->r[X64_RAX] = (uint64_t)w_maskrune((int32_t)rdi, (uint32_t)rsi);"
            elif name == "atoi": body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_atoi(rdi);"
            elif name == "atof": body = "janus_x64_xmm_lo[0] = f64_to_u64((double)w_atoi(rdi));"
            elif name == "fopen": body = "c->r[X64_RAX] = vfs_fopen(rdi, rsi);"
            elif name == "fclose": body = "c->r[X64_RAX] = (uint64_t)(int64_t)vfs_fclose(rdi);"
            elif name == "fread": body = "c->r[X64_RAX] = vfs_fread(rdi, (uint32_t)rsi, (uint32_t)rdx, rcx);"
            elif name == "fwrite": body = "c->r[X64_RAX] = rdx;"
            elif name == "fseek": body = "c->r[X64_RAX] = (uint64_t)(int64_t)vfs_fseek(rdi, (int64_t)rsi, (int32_t)rdx);"
            elif name == "ftell": body = "c->r[X64_RAX] = (uint64_t)vfs_ftell(rdi);"
            elif name == "fflush": body = "c->r[X64_RAX] = 0ull;"
            elif name == "snprintf": body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_snprintf_regs(c, rdi, (uint32_t)rsi, rdx, 3);"
            elif name == "vsnprintf": body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_vsnprintf_va(rdi, (uint32_t)rsi, rdx, rcx);"
            elif name == "sscanf": body = "c->r[X64_RAX] = (uint64_t)(int64_t)w_sscanf(c, rdi, rsi, rdx, rcx, c->r[X64_R8]);"
            elif name in ("printf", "fprintf", "vfprintf", "puts", "putchar", "fputc"): body = "c->r[X64_RAX] = 0ull;"
            elif name in ("mkdir", "remove", "rename", "system"): body = "c->r[X64_RAX] = (uint64_t)(int64_t)-1;"
            elif name == "error": body = "c->r[X64_RAX] = ERRNO_VA;"
            elif name in ("exit", "stack_chk_fail", "abort"): body = "g_doom_exited = 1; c->halted = 1; return;"
            else: body = f"/* unhandled {name} */ g_bus.fault_count++;"
            case_blocks.append(f"        case 0x{imp_id:x}u: /* {name} */ {{ {body} }} break;")

        max_va = max(max(((s.vaddr - drv.image_base) + s.vsize for s in drv.sections if s.vsize > 0), default=0), len(drv.image))
        img_buf_size = ((max_va + 0x20000) + 0xFFFF) & ~0xFFFF
        ctor_calls = "\n".join(f"    run_ctor(0x{va:x}ull);" for va in getattr(drv, "init_funcs", ()))

        # Extract the exact doom_main.c body from wasm_demo_builders.py lines 931..1323
        wdb_lines = Path(wdb.__file__).read_text(encoding="utf-8").splitlines()
        # Locate `#define IMG_BUF_SIZE` through `janus_wasm_inject_fault`
        i0 = next(i for i, l in enumerate(wdb_lines) if "#define IMG_BUF_SIZE" in l and i > 900)
        i1 = next(i for i, l in enumerate(wdb_lines[i0:], i0) if l.strip() == "''',")
        raw_tpl = "\n".join(wdb_lines[i0:i1])
        # Un-escape double braces from f-string source and substitute exact variables
        tpl = raw_tpl.replace("{{", "{").replace("}}", "}")
        tpl = tpl.replace("{img_buf_size}", str(img_buf_size))
        tpl = tpl.replace("{img_trim_c}", "")
        tpl = tpl.replace("{drv.image_base:x}", f"{drv.image_base:x}")
        tpl = tpl.replace("{chr(10).join(case_blocks)}", "\n".join(case_blocks))
        tpl = tpl.replace("{chr(10).join(slot_inits)}", "\n".join(slot_inits))
        tpl = tpl.replace("{ctor_calls}", ctor_calls)
        tpl = tpl.replace('{drv.exports["janus_doom_boot"]:x}', f'{drv.exports["janus_doom_boot"]:x}')
        tpl = tpl.replace('{drv.exports["janus_doom_tick"]:x}', f'{drv.exports["janus_doom_tick"]:x}')
        tpl = tpl.replace("memcpy(g_img, dm93_image_trim, sizeof(dm93_image_trim));", "memcpy(g_img, dm93_image_bytes, DM93_IMAGE_SIZE);")
        tpl = tpl.replace("\\\\t", "\\t").replace("\\\\n", "\\n").replace("\\\\r", "\\r").replace("\\\\v", "\\v").replace("\\\\f", "\\f")
        tail_c = "static inline uint64_t f64_to_u64(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }\n" + tpl
        return _compile_sharded_wasm(
            tag="freedoom",
            drv=drv,
            lifted_c=lift.c_source,
            prefix="dm93",
            arch="x86_64",
            tail_c=tail_c,
            out_wasm=out_wasm,
            blocks_per_shard=64,
            tu_count=12,
            initial_mem=50331648,
            max_mem=67108864,
            trim_text=False,
            prune_switches=True,
            rename_x64_mem_slow=True,
            use_packed_x64_helpers=True,
            outline_alu_helpers=True,
            inline_harden_tick=True,
            clang_opt="-Oz",
            wasm_opt_level="-Oz",
        )


def _build_libpng16_compact(out_wasm: Path) -> Dict[str, Any]:
    """Re-lift unmodified Alpine libpng16.so.16.59.0 with compact sharding + LZSS + freestanding zlib."""
    import tarfile, urllib.request
    from janus_aot.formats import load_driver
    from janus_aot.lift_x64 import lift_x64_driver
    from janus_aot import wasm_demo_builders as wdb

    cdir = Path.home() / ".cache" / "janus_upstream_bins"
    cdir.mkdir(parents=True, exist_ok=True)
    so_cache = cdir / "libpng16.so.16.59.0.x86_64"
    so_raw = so_cache.read_bytes()
    assert hashlib.sha256(so_raw).hexdigest() == "339a8cf22d162455b1fd43a160ff5b2c0f9b28843bb318b061a13efa4ca29607"
    clang, _, _ = _find_tools()
    tgz = cdir / "zlib-1.3.1.tar.gz"
    if not tgz.is_file():
        req = urllib.request.Request(wdb.ZLIB_131_URL, headers={"User-Agent": "janus-aot/0.46.0"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            tgz.write_bytes(resp.read())

    with tempfile.TemporaryDirectory(prefix="janus_png_cmp_") as td:
        wdir = Path(td)
        so_path = wdir / "libpng16.so.16.59.0"
        so_path.write_bytes(so_raw)
        with tarfile.open(tgz, "r:gz") as tf:
            tf.extractall(wdir)
        zlib_dir = wdir / "zlib-1.3.1"
        zinc = wdir / "zinc"
        (zinc / "sys").mkdir(parents=True, exist_ok=True)
        (zinc / "stddef.h").write_text("#pragma once\ntypedef __SIZE_TYPE__ size_t;\ntypedef __PTRDIFF_TYPE__ ptrdiff_t;\n#define NULL ((void*)0)\n")
        (zinc / "stdint.h").write_text("#pragma once\ntypedef signed char int8_t; typedef unsigned char uint8_t;\ntypedef short int16_t; typedef unsigned short uint16_t;\ntypedef int int32_t; typedef unsigned int uint32_t;\ntypedef long long int64_t; typedef unsigned long long uint64_t;\ntypedef unsigned long uintptr_t; typedef long intptr_t;\n")
        (zinc / "limits.h").write_text("#pragma once\n#define CHAR_BIT 8\n#define INT_MAX 2147483647\n#define INT_MIN (-2147483647-1)\n#define UINT_MAX 4294967295U\n#define LONG_MAX 2147483647L\n#define ULONG_MAX 4294967295UL\n")
        (zinc / "string.h").write_text("#pragma once\n#include <stddef.h>\nvoid *memcpy(void*, const void*, size_t);\nvoid *memset(void*, int, size_t);\nvoid *memmove(void*, const void*, size_t);\nint memcmp(const void*, const void*, size_t);\nsize_t strlen(const char*);\n")
        (zinc / "stdlib.h").write_text("#pragma once\n#include <stddef.h>\nvoid *z_host_calloc(size_t n, size_t sz);\nvoid z_host_free(void *p);\n#define malloc(x) z_host_calloc(1, (x))\n#define calloc(n, s) z_host_calloc((n), (s))\n#define free(p) z_host_free((p))\n")
        (zinc / "stdio.h").write_text("#pragma once\n#include <stddef.h>\n")
        (zinc / "errno.h").write_text("#pragma once\nstatic int errno = 0;\n")
        (zinc / "sys" / "types.h").write_text("#pragma once\ntypedef long long off_t;\n")
        (zinc / "stdarg.h").write_text("#pragma once\ntypedef __builtin_va_list va_list;\n")

        zlib_srcs = [zlib_dir / f for f in ("adler32.c", "crc32.c", "deflate.c", "inffast.c", "inflate.c", "inftrees.c", "trees.c", "zutil.c")]
        z_objs: List[Path] = []
        for zf in zlib_srcs:
            of = wdir / f"z_{zf.stem}.o"
            subprocess.run([clang, "--target=wasm32", "-Oz", "-fno-builtin", "-DZ_SOLO", "-DNO_GZIP", "-DNO_GZCOMPRESS", f"-I{zinc}", f"-I{zlib_dir}", "-Wno-everything", "-c", str(zf), "-o", str(of)], check=True)
            z_objs.append(of)

        drv = load_driver(str(so_path))
        seeds = list(drv.exports.values()) + list(getattr(drv, "init_funcs", ()))
        lift = lift_x64_driver(drv, prefix="png16", strict=True, extra_seeds=seeds, embed_image=False)
        assert not lift.unsupported, lift.unsupported

        slot_inits: List[str] = []
        case_blocks: List[str] = []
        seen_ids: set[int] = set()
        for slot_va, entry in sorted(drv.iat_by_va.items()):
            if slot_va >= 0xFFFF000000000000: continue
            name = entry.name.lstrip("_")
            if name == "stack_chk_guard": slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, CANARY_VA);"); continue
            if name == "stderr": slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, STDERR_PTR_VA);"); continue
            if name in ("ITM_deregisterTMCloneTable", "ITM_registerTMCloneTable", "cxa_finalize", "register_frame_info", "deregister_frame_info"):
                slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, 0ull);"); continue
            raw_h = int.from_bytes(drv.image[slot_va - drv.image_base : slot_va - drv.image_base + 8], "little")
            imp_id = raw_h & 0xFFFFFFFF
            slot_inits.append(f"    janus_x64_mem_w64(&g_bus, 0x{slot_va:x}ull, 0x{raw_h:x}ull);")
            if imp_id in seen_ids: continue
            seen_ids.add(imp_id)
            if name == "malloc": body = "c->r[X64_RAX] = wasm_guest_alloc((uint32_t)rdi);"
            elif name == "free": body = "wasm_guest_free(rdi);"
            elif name == "memcmp": body = "int _d = 0; for (uint32_t _i = 0; _i < (uint32_t)rdx; ++_i) { int _a = janus_x64_mem_r8(&g_bus, rdi + _i), _b = janus_x64_mem_r8(&g_bus, rsi + _i); if (_a != _b) { _d = _a - _b; break; } } c->r[X64_RAX] = (uint64_t)(int64_t)_d;"
            elif name == "strlen": body = "uint32_t _n = 0; while (janus_x64_mem_r8(&g_bus, rdi + _n)) _n++; c->r[X64_RAX] = _n;"
            elif name == "setjmp": body = "w_save_jmpbuf(c, rdi); c->r[X64_RAX] = 0ull;"
            elif name == "longjmp": body = "w_restore_jmpbuf(c, rdi, (int32_t)rsi); return;"
            elif name == "crc32": body = "c->r[X64_RAX] = (uint64_t)bridge_crc32((uint32_t)rdi, rsi, (uint32_t)rdx);"
            elif name == "inflateInit2_": body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_inflate_init2(rdi, (int32_t)rsi);"
            elif name == "inflate": body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_inflate(rdi, (int32_t)rsi);"
            elif name == "inflateReset": body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_inflate_reset(rdi);"
            elif name == "inflateReset2": body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_inflate_reset2(rdi, (int32_t)rsi);"
            elif name == "inflateEnd": body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_inflate_end(rdi);"
            elif name == "deflateInit2_": body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_deflate_init2(rdi, (int32_t)rsi, (int32_t)rdx, (int32_t)rcx, (int32_t)c->r[X64_R8], (int32_t)c->r[X64_R9]);"
            elif name == "deflate": body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_deflate(rdi, (int32_t)rsi);"
            elif name == "deflateReset": body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_deflate_reset(rdi);"
            elif name == "deflateEnd": body = "c->r[X64_RAX] = (uint64_t)(int64_t)bridge_deflate_end(rdi);"
            elif name == "floor": body = "janus_x64_xmm_lo[0] = f64_to_u64(w_floor(u64_to_f64(janus_x64_xmm_lo[0])));"
            elif name == "pow": body = "janus_x64_xmm_lo[0] = f64_to_u64(w_pow(u64_to_f64(janus_x64_xmm_lo[0]), u64_to_f64(janus_x64_xmm_lo[1])));"
            elif name == "frexp": body = "int32_t _e = 0; double _m = w_frexp(u64_to_f64(janus_x64_xmm_lo[0]), &_e); if (rdi) janus_x64_mem_w32(&g_bus, rdi, (uint32_t)_e); janus_x64_xmm_lo[0] = f64_to_u64(_m);"
            elif name == "modf": body = "double _x = u64_to_f64(janus_x64_xmm_lo[0]); double _ip = (double)(int64_t)_x; if (rdi) janus_x64_mem_w64(&g_bus, rdi, f64_to_u64(_ip)); janus_x64_xmm_lo[0] = f64_to_u64(_x - _ip);"
            elif name == "atof": body = "janus_x64_xmm_lo[0] = 0ull;"
            elif name == "errno_location": body = "c->r[X64_RAX] = ERRNO_VA;"
            elif name == "strerror": body = "c->r[X64_RAX] = ERRSTR_VA;"
            elif name in ("fprintf", "fputc", "fflush", "ferror", "fclose", "fwrite", "fread", "fopen", "remove", "gmtime"): body = "c->r[X64_RAX] = 0ull;"
            elif name in ("abort", "stack_chk_fail"): body = "g_bus.fault_count++; c->halted = 1; return;"
            else: body = f"/* unhandled {name} */ g_bus.fault_count++;"
            case_blocks.append(f"        case 0x{imp_id:x}u: /* {name} */ {{ {body} }} break;")

        max_va = max(max(((s.vaddr - drv.image_base) + s.vsize for s in drv.sections if s.vsize > 0), default=0), len(drv.image))
        img_buf_size = ((max_va + 0x20000) + 0xFFFF) & ~0xFFFF

        wdb_lines = Path(wdb.__file__).read_text(encoding="utf-8").splitlines()
        i0 = next(i for i, l in enumerate(wdb_lines) if "static uint8_t g_zheap[" in l)
        i1 = next(i for i, l in enumerate(wdb_lines[i0:], i0) if l.strip() == "''',")
        raw_tpl = "\n".join(wdb_lines[i0:i1])
        # Drop duplicate memcpy/memset/memmove/memcmp/strlen and {plan.tail_src}
        cleaned_lines = []
        for ln in raw_tpl.splitlines():
            if ln.startswith(("void *memcpy(", "void *memset(", "void *memmove(", "int memcmp(", "size_t strlen(", "{plan.tail_src}", "{img_trim_c}")):
                continue
            cleaned_lines.append(ln)
        tpl = "\n".join(cleaned_lines).replace("{{", "{").replace("}}", "}")
        tpl = tpl.replace("{img_buf_size}", str(img_buf_size))
        tpl = tpl.replace("{drv.image_base:x}", f"{drv.image_base:x}")
        tpl = tpl.replace("{chr(10).join(case_blocks)}", "\n".join(case_blocks))
        tpl = tpl.replace("{chr(10).join(slot_inits)}", "\n".join(slot_inits))
        for ename in ("png_access_version_number", "png_image_begin_read_from_memory", "png_image_free", "png_image_finish_read", "png_image_write_to_memory"):
            tpl = tpl.replace(f'{{drv.exports["{ename}"]:x}}', f'{drv.exports[ename]:x}')
        tpl = tpl.replace("memcpy(g_img, png16_image_trim, sizeof(png16_image_trim));", "memcpy(g_img, png16_image_bytes, PNG16_IMAGE_SIZE);")

        png_p = str(REPO_ROOT / "docs" / "assets" / "apple-touch-icon.png")
        pgo_png_js = f"""
const fs=require("fs"), zlib=require("zlib"), assert=require("assert");
function crc32(buf){{let c=0xffffffff; for(let i=0;i<buf.length;i++){{c^=buf[i]; for(let k=0;k<8;k++) c=(c>>>1)^(0xedb88320&-(c&1));}} return (c^0xffffffff)>>>0;}}
function chunk(t,d){{const b=Buffer.alloc(12+d.length); b.writeUInt32BE(d.length,0); b.write(t,4,4,"ascii"); d.copy(b,8); b.writeUInt32BE(crc32(b.slice(4,8+d.length)),8+d.length); return b;}}
function mkPng(w,h,ct,rows){{const sig=Buffer.from([137,80,78,71,13,10,26,10]); const ihdr=Buffer.alloc(13); ihdr.writeUInt32BE(w,0); ihdr.writeUInt32BE(h,4); ihdr[8]=8; ihdr[9]=ct; const idat=zlib.deflateSync(rows); const parts=[sig,chunk("IHDR",ihdr)]; if(ct===3) parts.push(chunk("PLTE",Buffer.from([255,0,0,0,255,0,0,0,255,255,255,255]))); parts.push(chunk("IDAT",idat),chunk("IEND",Buffer.alloc(0))); return Buffer.concat(parts);}}
(async()=>{{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const {{exports:ex}}=await WebAssembly.instantiate(m,{{}});
  assert.strictEqual(ex.janus_wasm_get_version()>>>0, 10659);
  const png=fs.readFileSync({json.dumps(png_p)});
  function mkRows(w,h,bpp){{const b=Buffer.alloc(h*(1+w*bpp)); for(let y=0;y<h;y++){{const off=y*(1+w*bpp); b[off]=y%5; for(let x=0;x<w*bpp;x++) b[off+1+x]=(y*31+x*17)&255;}} return b;}}
  const samples=[
    [png, 1],
    [mkPng(8,8,6,mkRows(8,8,4)), 1],
    [mkPng(8,8,2,mkRows(8,8,3)), 1],
    [mkPng(8,8,0,mkRows(8,8,1)), 0],
    [mkPng(8,8,4,mkRows(8,8,2)), 0],
    [mkPng(4,4,3,Buffer.from([0,0,1,2,3, 0,1,2,3,0, 0,2,3,0,1, 0,3,0,1,2])), 0],
  ];
  for (const [s, reenc] of samples) {{
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_png_in_ptr()>>>0, s.length).set(s);
    assert.strictEqual(ex.janus_wasm_run_png(s.length, reenc)|0, 0);
    if (reenc) {{
      const ol=ex.janus_wasm_get_png_out_len()>>>0;
      const re=new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_png_out_ptr()>>>0, ol).slice();
      new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_png_in_ptr()>>>0, re.length).set(re);
      assert.strictEqual(ex.janus_wasm_run_png(re.length, 0)|0, 0);
    }}
  }}
  const bad=Buffer.from(png); bad[Math.floor(bad.length/2)]^=0xFF;
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_png_in_ptr()>>>0, bad.length).set(bad);
  ex.janus_wasm_run_png(bad.length, 0);
  const hits=new Uint8Array(ex.memory.buffer, ex.janus_pgo_ptr()>>>0, ex.janus_pgo_len()>>>0);
  const idx=[]; for(let i=0;i<hits.length;i++) if(hits[i]) idx.push(i);
  console.log("PGO_HITS:"+idx.join(","));
}})();"""

        return _compile_sharded_wasm(
            tag="libpng16",
            drv=drv,
            lifted_c=lift.c_source,
            prefix="png16",
            arch="x86_64",
            tail_c=tpl,
            out_wasm=out_wasm,
            blocks_per_shard=144,
            tu_count=8,
            initial_mem=33554432,
            max_mem=67108864,
            trim_text=False,
            prune_switches=False,
            extra_objs=z_objs,
            extra_cflags=["-DZ_SOLO", f"-I{zinc}", f"-I{zlib_dir}"],
            main_extra_prefix=f'#include "{zlib_dir}/zlib.h"\n',
            raw_binary_bytes=so_raw,
            pgo_trace_js=pgo_png_js,
        )


def _build_jq18_wasm_tail(drv: Any) -> str:
    imp_table_c = "\n".join(f'    "{imp.name}",' for imp in drv.imports)
    got_vas = {imp.name: imp.iat_va for imp in drv.imports}
    exps = drv.exports
    return f'''
#define WASM_EXPORT __attribute__((visibility("default")))
{_FREESTANDING_MATH_FMT_C}

static const char *JQ_IMP_NAMES[] = {{
{imp_table_c}
}};
static const uint32_t JQ_IMP_COUNT = {len(drv.imports)}u;

static uint8_t g_img_ram[JQ18_IMAGE_SIZE];
static uint8_t g_stack_ram[512 * 1024];
static uint8_t g_heap[12 * 1024 * 1024];
static size_t g_heap_off = 32;
static uint8_t g_data[65536];
static uint8_t g_fs[4096];
static uint8_t g_filter_buf[16384];
static uint8_t g_json_buf[65536];
static uint8_t g_stdout_buf[65536];
static uint8_t g_stderr_buf[16384];
static uint32_t g_stdout_len = 0, g_stderr_len = 0;
static uint32_t g_imp_calls = 0, g_blocks = 0, g_faults = 0;
static uint32_t g_last_fault_lo = 0, g_last_trap_lo = 0;
static uint64_t g_tsd[64];
static uint32_t g_next_tsd = 1;
static uint32_t g_rng = 0x12345678u;

static const uint64_t STACK_BASE  = 0x0000000040000000ull;
static const uint64_t DATA_BASE   = 0x0000000050000000ull;
static const uint64_t HEAP_BASE   = 0x0000000060000000ull;
static const uint64_t FS_BASE     = 0x0000000070000000ull;
static const uint64_t STDIN_FP    = 0x0000000050000180ull;
static const uint64_t STDOUT_FP   = 0x0000000050000200ull;
static const uint64_t STDERR_FP   = 0x0000000050000280ull;
static const uint64_t STDIN_SLOT  = 0x0000000050000300ull;
static const uint64_t STDOUT_SLOT = 0x0000000050000308ull;
static const uint64_t STDERR_SLOT = 0x0000000050000310ull;
static const uint64_t ERRNO_VA    = 0x0000000050000320ull;
static const uint64_t ENVIRON_VA  = 0x0000000050000340ull;
static const uint64_t ERRSTR_VA   = 0x0000000050000380ull;
static const uint64_t ONIG_ENC_VA = 0x0000000050000400ull;
static const uint64_t ONIG_SYN_VA = 0x0000000050000500ull;

static uint64_t jq_alloc(size_t sz) {{
    size_t off = (g_heap_off + 16u + 15u) & ~15u;
    if (!sz) sz = 16;
    if (off + sz > sizeof(g_heap)) return 0;
    *(uint64_t *)(g_heap + off - 16u) = (uint64_t)sz;
    memset(g_heap + off, 0, sz);
    g_heap_off = off + sz;
    return HEAP_BASE + off;
}}
static void jq_rcstr(janus_x64_bus_t *b, uint64_t va, char *d, size_t m) {{
    size_t i = 0;
    if (!va) {{ d[0] = 0; return; }}
    for (; i + 1 < m; ++i) {{
        uint8_t ch = janus_x64_mem_r8(b, va + i);
        d[i] = (char)ch;
        if (!ch) return;
    }}
    d[i] = 0;
}}
static void jq_wcstr(janus_x64_bus_t *b, uint64_t va, const char *s) {{
    size_t n = strlen(s) + 1;
    for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(b, va + i, (uint8_t)s[i]);
}}
static void jq_emit(int is_err, const char *s, size_t n) {{
    for (size_t i = 0; i < n; ++i) {{
        if (!is_err && g_stdout_len < sizeof(g_stdout_buf)) g_stdout_buf[g_stdout_len++] = (uint8_t)s[i];
        else if (is_err && g_stderr_len < sizeof(g_stderr_buf)) g_stderr_buf[g_stderr_len++] = (uint8_t)s[i];
    }}
}}
static size_t jq_format_args(janus_x64_bus_t *bus, uint64_t fmt_va, const uint64_t *iargs, int ni, const double *dargs, int nd, char *out, size_t cap) {{
    char fmt[1024];
    jq_rcstr(bus, fmt_va, fmt, sizeof(fmt));
    size_t pos = 0; int ii = 0, di = 0;
    for (size_t i = 0; fmt[i] && pos + 1 < cap; ++i) {{
        if (fmt[i] != '%') {{ out[pos++] = fmt[i]; continue; }}
        ++i;
        if (fmt[i] == '%') {{ out[pos++] = '%'; continue; }}
        int zpad = 0, width = 0, prec = -1;
        while (fmt[i] == '-' || fmt[i] == '+' || fmt[i] == ' ' || fmt[i] == '0' || fmt[i] == '#') {{
            if (fmt[i] == '0') zpad = 1;
            ++i;
        }}
        if (fmt[i] == '*') {{ width = (int)((ii < ni) ? iargs[ii++] : 0); ++i; }}
        else while (fmt[i] >= '0' && fmt[i] <= '9') {{ width = width * 10 + (fmt[i] - '0'); ++i; }}
        if (fmt[i] == '.') {{
            ++i;
            if (fmt[i] == '*') {{ prec = (int)((ii < ni) ? iargs[ii++] : 0); ++i; }}
            else {{ prec = 0; while (fmt[i] >= '0' && fmt[i] <= '9') {{ prec = prec * 10 + (fmt[i] - '0'); ++i; }} }}
        }}
        int is_long = 0;
        while (fmt[i] == 'l' || fmt[i] == 'h' || fmt[i] == 'z' || fmt[i] == 'j' || fmt[i] == 't') {{
            if (fmt[i] == 'l' || fmt[i] == 'z' || fmt[i] == 'j' || fmt[i] == 't') is_long = 1;
            ++i;
        }}
        char conv = fmt[i];
        char tmp[1024]; tmp[0] = 0;
        if (conv == 's') {{
            uint64_t sva = (ii < ni) ? iargs[ii++] : 0;
            if (!sva) {{ memcpy(tmp, "(null)", 7); }}
            else if (prec >= 0) {{
                size_t k = 0;
                for (; k < (size_t)prec && k + 1 < sizeof(tmp); ++k) {{
                    uint8_t ch = janus_x64_mem_r8(bus, sva + k);
                    if (!ch) break;
                    tmp[k] = (char)ch;
                }}
                tmp[k] = 0;
            }} else {{
                jq_rcstr(bus, sva, tmp, sizeof(tmp));
            }}
        }} else if (conv == 'c') {{
            tmp[0] = (char)((ii < ni) ? iargs[ii++] : 0); tmp[1] = 0;
        }} else if (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G') {{
            double dv = (di < nd) ? dargs[di++] : 0.0;
            fs_fmt_double(dv, prec, (conv == 'g' || conv == 'G'), tmp, sizeof(tmp));
        }} else if (conv == 'd' || conv == 'i') {{
            uint64_t raw = (ii < ni) ? iargs[ii++] : 0;
            int64_t sv = is_long ? (int64_t)raw : (int64_t)(int32_t)raw;
            fs_fmt_int(sv, width, zpad, tmp, sizeof(tmp));
        }} else if (conv == 'u') {{
            uint64_t raw = (ii < ni) ? iargs[ii++] : 0;
            uint64_t uv = is_long ? raw : (uint64_t)(uint32_t)raw;
            fs_fmt_uint(uv, 10, 0, width, zpad, tmp, sizeof(tmp));
        }} else if (conv == 'x' || conv == 'X' || conv == 'o' || conv == 'p') {{
            uint64_t raw = (ii < ni) ? iargs[ii++] : 0;
            uint64_t uv = (is_long || conv == 'p') ? raw : (uint64_t)(uint32_t)raw;
            fs_fmt_uint(uv, conv == 'o' ? 8 : 16, conv == 'X', width, zpad, tmp, sizeof(tmp));
        }} else {{
            tmp[0] = conv; tmp[1] = 0;
        }}
        size_t tl = strlen(tmp);
        if (pos + tl >= cap) tl = cap - 1 - pos;
        memcpy(out + pos, tmp, tl);
        pos += tl;
    }}
    out[pos] = 0;
    return pos;
}}

static void jq_read_valist(janus_x64_bus_t *bus, uint64_t va_ptr, uint64_t *iargs, int max_i, double *dargs, int max_d) {{
    uint32_t gpo = janus_x64_mem_r32(bus, va_ptr + 0ull);
    uint32_t fpo = janus_x64_mem_r32(bus, va_ptr + 4ull);
    uint64_t ovf = janus_x64_mem_r64(bus, va_ptr + 8ull);
    uint64_t rsv = janus_x64_mem_r64(bus, va_ptr + 16ull);
    for (int k = 0; k < max_i; ++k) {{
        if (gpo <= 40u) {{ iargs[k] = janus_x64_mem_r64(bus, rsv + gpo); gpo += 8u; }}
        else {{ iargs[k] = janus_x64_mem_r64(bus, ovf); ovf += 8ull; }}
    }}
    for (int k = 0; k < max_d; ++k) {{
        if (fpo <= 160u) {{ dargs[k] = fs_u64_f64(janus_x64_mem_r64(bus, rsv + fpo)); fpo += 16u; }}
        else dargs[k] = 0.0;
    }}
}}

static void jq_subcall(janus_x64_cpu_t *parent, uint64_t fn_va, uint64_t a0, uint64_t a1, uint64_t *rax_out) {{
    janus_x64_cpu_t sub;
    memset(&sub, 0, sizeof(sub));
    sub.bus = parent->bus;
    sub.fs_base = parent->fs_base;
    sub.on_import = parent->on_import;
    sub.r[X64_RSP] = (parent->r[X64_RSP] - 0x400ull) & ~15ull;
    sub.r[X64_RDI] = a0;
    sub.r[X64_RSI] = a1;
    jq18_call(&sub, fn_va);
    parent->block_count += sub.block_count;
    if (rax_out) *rax_out = sub.r[X64_RAX];
}}

static void jq_swap_bytes(janus_x64_bus_t *bus, uint64_t a, uint64_t b, size_t sz) {{
    if (a == b) return;
    for (size_t i = 0; i < sz; ++i) {{
        uint8_t t = janus_x64_mem_r8(bus, a + i);
        janus_x64_mem_w8(bus, a + i, janus_x64_mem_r8(bus, b + i));
        janus_x64_mem_w8(bus, b + i, t);
    }}
}}

static void jq_heapsort(janus_x64_cpu_t *c, uint64_t base, size_t n, size_t sz, uint64_t cmp_va) {{
    if (n < 2 || !sz) return;
    /* Build max-heap */
    for (size_t start = n / 2; start > 0; --start) {{
        size_t root = start - 1;
        while (root * 2 + 1 < n) {{
            size_t child = root * 2 + 1;
            if (child + 1 < n) {{
                uint64_t rv = 0;
                jq_subcall(c, cmp_va, base + child * sz, base + (child + 1) * sz, &rv);
                if ((int32_t)rv < 0) child++;
            }}
            uint64_t rv = 0;
            jq_subcall(c, cmp_va, base + root * sz, base + child * sz, &rv);
            if ((int32_t)rv < 0) {{
                jq_swap_bytes(c->bus, base + root * sz, base + child * sz, sz);
                root = child;
            }} else break;
        }}
    }}
    /* Extract elements */
    for (size_t end = n - 1; end > 0; --end) {{
        jq_swap_bytes(c->bus, base, base + end * sz, sz);
        size_t root = 0;
        while (root * 2 + 1 < end) {{
            size_t child = root * 2 + 1;
            if (child + 1 < end) {{
                uint64_t rv = 0;
                jq_subcall(c, cmp_va, base + child * sz, base + (child + 1) * sz, &rv);
                if ((int32_t)rv < 0) child++;
            }}
            uint64_t rv = 0;
            jq_subcall(c, cmp_va, base + root * sz, base + child * sz, &rv);
            if ((int32_t)rv < 0) {{
                jq_swap_bytes(c->bus, base + root * sz, base + child * sz, sz);
                root = child;
            }} else break;
        }}
    }}
}}

static void on_libc_jq(janus_x64_cpu_t *c, uint32_t idx) {{
    g_imp_calls++;
    const char *fn = (idx < JQ_IMP_COUNT) ? JQ_IMP_NAMES[idx] : "UNKNOWN";
    uint64_t a0 = c->r[X64_RDI], a1 = c->r[X64_RSI], a2 = c->r[X64_RDX], a3 = c->r[X64_RCX], a4 = c->r[X64_R8], a5 = c->r[X64_R9];
    uint64_t ret = 0;

    if (fs_strcmp(fn, "malloc") == 0) ret = jq_alloc((size_t)a0);
    else if (fs_strcmp(fn, "calloc") == 0) ret = jq_alloc((size_t)(a0 * a1));
    else if (fs_strcmp(fn, "realloc") == 0) {{
        if (a1 == 0) ret = 0;
        else {{
            uint64_t np = jq_alloc((size_t)a1);
            if (a0 >= HEAP_BASE && a0 < HEAP_BASE + sizeof(g_heap) && np) {{
                size_t osz = (size_t)*(uint64_t *)(g_heap + (a0 - HEAP_BASE) - 16u);
                size_t cp = osz < (size_t)a1 ? osz : (size_t)a1;
                memcpy(g_heap + (np - HEAP_BASE), g_heap + (a0 - HEAP_BASE), cp);
            }}
            ret = np;
        }}
    }} else if (fs_strcmp(fn, "free") == 0 || fs_strcmp(fn, "fflush") == 0 || fs_strcmp(fn, "getenv") == 0 ||
               fs_strcmp(fn, "isatty") == 0 || fs_strcmp(fn, "atexit") == 0 || fs_strcmp(fn, "clearerr") == 0 ||
               fs_strcmp(fn, "fclose") == 0 || fs_strcmp(fn, "close") == 0) {{
        ret = 0;
    }} else if (fs_strcmp(fn, "__errno_location") == 0) ret = ERRNO_VA;
    else if (fs_strcmp(fn, "strerror") == 0) ret = ERRSTR_VA;
    else if (fs_strcmp(fn, "__flt_rounds") == 0) ret = 1ull;
    else if (fs_strcmp(fn, "pthread_key_create") == 0) {{
        uint32_t k = (g_next_tsd < 63u) ? g_next_tsd++ : 63u;
        if (a0) janus_x64_mem_w32(c->bus, a0, k);
        g_tsd[k] = 0; ret = 0;
    }} else if (fs_strcmp(fn, "pthread_setspecific") == 0) {{
        if (a0 < 64u) g_tsd[a0] = a1; ret = 0;
    }} else if (fs_strcmp(fn, "pthread_getspecific") == 0) {{
        ret = (a0 < 64u) ? g_tsd[a0] : 0ull;
    }} else if (fs_strcmp(fn, "pthread_once") == 0) {{
        if (a0 && janus_x64_mem_r32(c->bus, a0) == 0u) {{
            janus_x64_mem_w32(c->bus, a0, 1u);
            if (a1) jq_subcall(c, a1, 0, 0, 0);
        }}
        ret = 0;
    }} else if (fs_strcmp(fn, "qsort") == 0) {{
        jq_heapsort(c, a0, (size_t)a1, (size_t)a2, a3);
        ret = 0;
    }} else if (fs_strcmp(fn, "strlen") == 0) {{
        size_t n = 0; while (janus_x64_mem_r8(c->bus, a0 + n)) n++; ret = n;
    }} else if (fs_strcmp(fn, "strcmp") == 0) {{
        int d = 0;
        for (size_t i = 0; ; ++i) {{
            uint8_t c1 = janus_x64_mem_r8(c->bus, a0 + i), c2 = janus_x64_mem_r8(c->bus, a1 + i);
            if (c1 != c2 || !c1) {{ d = (int)c1 - (int)c2; break; }}
        }}
        ret = (uint64_t)(int64_t)d;
    }} else if (fs_strcmp(fn, "strncmp") == 0) {{
        int d = 0;
        for (size_t i = 0; i < (size_t)a2; ++i) {{
            uint8_t c1 = janus_x64_mem_r8(c->bus, a0 + i), c2 = janus_x64_mem_r8(c->bus, a1 + i);
            if (c1 != c2 || !c1) {{ d = (int)c1 - (int)c2; break; }}
        }}
        ret = (uint64_t)(int64_t)d;
    }} else if (fs_strcmp(fn, "strcpy") == 0) {{
        for (size_t i = 0; ; ++i) {{ uint8_t ch = janus_x64_mem_r8(c->bus, a1 + i); janus_x64_mem_w8(c->bus, a0 + i, ch); if (!ch) break; }}
        ret = a0;
    }} else if (fs_strcmp(fn, "strdup") == 0) {{
        size_t n = 0; while (janus_x64_mem_r8(c->bus, a0 + n)) n++;
        uint64_t np = jq_alloc(n + 1);
        for (size_t i = 0; i <= n; ++i) janus_x64_mem_w8(c->bus, np + i, janus_x64_mem_r8(c->bus, a0 + i));
        ret = np;
    }} else if (fs_strcmp(fn, "strchr") == 0) {{
        uint8_t ch = (uint8_t)a1; uint64_t p = a0;
        for (;;) {{ uint8_t b = janus_x64_mem_r8(c->bus, p); if (b == ch) {{ ret = p; break; }} if (!b) {{ ret = 0; break; }} p++; }}
    }} else if (fs_strcmp(fn, "strrchr") == 0) {{
        uint8_t ch = (uint8_t)a1; uint64_t p = a0, last = 0;
        for (;;) {{ uint8_t b = janus_x64_mem_r8(c->bus, p); if (b == ch) last = p; if (!b) break; p++; }}
        ret = last;
    }} else if (fs_strcmp(fn, "strspn") == 0) {{
        char acc[128]; jq_rcstr(c->bus, a1, acc, sizeof(acc)); size_t n = 0;
        for (;;) {{ uint8_t b = janus_x64_mem_r8(c->bus, a0 + n); if (!b || !fs_strchr(acc, (char)b)) break; n++; }}
        ret = n;
    }} else if (fs_strcmp(fn, "memchr") == 0) {{
        uint8_t ch = (uint8_t)a1; ret = 0;
        for (size_t i = 0; i < (size_t)a2; ++i) {{ if (janus_x64_mem_r8(c->bus, a0 + i) == ch) {{ ret = a0 + i; break; }} }}
    }} else if (fs_strcmp(fn, "memcmp") == 0) {{
        int d = 0;
        for (size_t i = 0; i < (size_t)a2; ++i) {{
            uint8_t b1 = janus_x64_mem_r8(c->bus, a0 + i), b2 = janus_x64_mem_r8(c->bus, a1 + i);
            if (b1 != b2) {{ d = (int)b1 - (int)b2; break; }}
        }}
        ret = (uint64_t)(int64_t)d;
    }} else if (fs_strcmp(fn, "memmem") == 0) {{
        size_t hl = (size_t)a1, nl = (size_t)a3;
        if (nl == 0) ret = a0;
        else if (nl <= hl) {{
            for (size_t i = 0; i + nl <= hl; ++i) {{
                size_t j = 0;
                for (; j < nl; ++j) if (janus_x64_mem_r8(c->bus, a0 + i + j) != janus_x64_mem_r8(c->bus, a2 + j)) break;
                if (j == nl) {{ ret = a0 + i; break; }}
            }}
        }}
    }} else if (fs_strcmp(fn, "memcpy") == 0 || fs_strcmp(fn, "memmove") == 0) {{
        size_t n = (size_t)a2;
        if (a0 < a1) {{ for (size_t i = 0; i < n; ++i) janus_x64_mem_w8(c->bus, a0 + i, janus_x64_mem_r8(c->bus, a1 + i)); }}
        else if (a0 > a1) {{ for (size_t i = n; i > 0; --i) janus_x64_mem_w8(c->bus, a0 + i - 1, janus_x64_mem_r8(c->bus, a1 + i - 1)); }}
        ret = a0;
    }} else if (fs_strcmp(fn, "memset") == 0) {{
        for (size_t i = 0; i < (size_t)a2; ++i) janus_x64_mem_w8(c->bus, a0 + i, (uint8_t)a1);
        ret = a0;
    }} else if (fs_strcmp(fn, "atoi") == 0) {{
        char s[64]; jq_rcstr(c->bus, a0, s, sizeof(s));
        int sign = 1, val = 0; size_t i = 0;
        while (fs_isspace((uint8_t)s[i])) i++;
        if (s[i] == '-') {{ sign = -1; i++; }} else if (s[i] == '+') i++;
        while (fs_isdigit((uint8_t)s[i])) {{ val = val * 10 + (s[i] - '0'); i++; }}
        ret = (uint64_t)(int64_t)(sign * val);
    }} else if (fs_strcmp(fn, "vsnprintf") == 0) {{
        uint64_t iargs[8]; double dargs[8];
        jq_read_valist(c->bus, a3, iargs, 8, dargs, 8);
        char buf[1024];
        size_t n = jq_format_args(c->bus, a2, iargs, 8, dargs, 8, buf, sizeof(buf));
        if ((size_t)a1 > 0) {{
            size_t cp = (n < (size_t)a1 - 1) ? n : (size_t)a1 - 1;
            for (size_t i = 0; i < cp; ++i) janus_x64_mem_w8(c->bus, a0 + i, (uint8_t)buf[i]);
            janus_x64_mem_w8(c->bus, a0 + cp, 0);
        }}
        ret = n;
    }} else if (fs_strcmp(fn, "snprintf") == 0) {{
        uint64_t iargs[6] = {{ a3, a4, a5, janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 8ull), janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 16ull), 0 }};
        double dargs[8]; for (int k = 0; k < 8; ++k) dargs[k] = fs_u64_f64(janus_x64_xmm_lo[k]);
        char buf[1024];
        size_t n = jq_format_args(c->bus, a2, iargs, 6, dargs, 8, buf, sizeof(buf));
        if ((size_t)a1 > 0) {{
            size_t cp = (n < (size_t)a1 - 1) ? n : (size_t)a1 - 1;
            for (size_t i = 0; i < cp; ++i) janus_x64_mem_w8(c->bus, a0 + i, (uint8_t)buf[i]);
            janus_x64_mem_w8(c->bus, a0 + cp, 0);
        }}
        ret = n;
    }} else if (fs_strcmp(fn, "fprintf") == 0) {{
        uint64_t iargs[6] = {{ a2, a3, a4, a5, janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 8ull), janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 16ull) }};
        double dargs[8]; for (int k = 0; k < 8; ++k) dargs[k] = fs_u64_f64(janus_x64_xmm_lo[k]);
        char buf[1024];
        size_t n = jq_format_args(c->bus, a1, iargs, 6, dargs, 8, buf, sizeof(buf));
        jq_emit(a0 == STDERR_FP, buf, n);
        ret = n;
    }} else if (fs_strcmp(fn, "printf") == 0) {{
        uint64_t iargs[6] = {{ a1, a2, a3, a4, a5, janus_x64_mem_r64(c->bus, c->r[X64_RSP] + 8ull) }};
        double dargs[8]; for (int k = 0; k < 8; ++k) dargs[k] = fs_u64_f64(janus_x64_xmm_lo[k]);
        char buf[1024];
        size_t n = jq_format_args(c->bus, a0, iargs, 6, dargs, 8, buf, sizeof(buf));
        jq_emit(0, buf, n);
        ret = n;
    }} else if (fs_strcmp(fn, "fwrite") == 0) {{
        int is_e = (a3 == STDERR_FP);
        size_t tot = (size_t)(a1 * a2);
        for (size_t i = 0; i < tot; ++i) {{ char ch = (char)janus_x64_mem_r8(c->bus, a0 + i); jq_emit(is_e, &ch, 1); }}
        ret = a2;
    }} else if (fs_strcmp(fn, "fputs") == 0 || fs_strcmp(fn, "puts") == 0) {{
        char buf[1024]; jq_rcstr(c->bus, a0, buf, sizeof(buf));
        int is_e = (fs_strcmp(fn, "fputs") == 0 && a1 == STDERR_FP);
        jq_emit(is_e, buf, strlen(buf));
        if (fs_strcmp(fn, "puts") == 0) jq_emit(0, "\\n", 1);
        ret = 0;
    }} else if (fs_strcmp(fn, "putchar") == 0) {{
        char ch = (char)a0; jq_emit(0, &ch, 1); ret = (uint8_t)ch;
    }} else if (fs_strcmp(fn, "floor") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_floor(fs_u64_f64(janus_x64_xmm_lo[0])));
    else if (fs_strcmp(fn, "ceil") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_ceil(fs_u64_f64(janus_x64_xmm_lo[0])));
    else if (fs_strcmp(fn, "trunc") == 0) {{ double x = fs_u64_f64(janus_x64_xmm_lo[0]); janus_x64_xmm_lo[0] = fs_f64_u64((x >= 0.0) ? fs_floor(x) : fs_ceil(x)); }}
    else if (fs_strcmp(fn, "round") == 0 || fs_strcmp(fn, "nearbyint") == 0) {{ double x = fs_u64_f64(janus_x64_xmm_lo[0]); janus_x64_xmm_lo[0] = fs_f64_u64((x >= 0.0) ? fs_floor(x + 0.5) : fs_ceil(x - 0.5)); }}
    else if (fs_strcmp(fn, "sqrt") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_sqrt(fs_u64_f64(janus_x64_xmm_lo[0])));
    else if (fs_strcmp(fn, "pow") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_pow(fs_u64_f64(janus_x64_xmm_lo[0]), fs_u64_f64(janus_x64_xmm_lo[1])));
    else if (fs_strcmp(fn, "fmod") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_fmod(fs_u64_f64(janus_x64_xmm_lo[0]), fs_u64_f64(janus_x64_xmm_lo[1])));
    else if (fs_strcmp(fn, "sin") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_sin(fs_u64_f64(janus_x64_xmm_lo[0])));
    else if (fs_strcmp(fn, "cos") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_cos(fs_u64_f64(janus_x64_xmm_lo[0])));
    else if (fs_strcmp(fn, "tan") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_tan(fs_u64_f64(janus_x64_xmm_lo[0])));
    else if (fs_strcmp(fn, "exp") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_exp(fs_u64_f64(janus_x64_xmm_lo[0])));
    else if (fs_strcmp(fn, "log") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_log(fs_u64_f64(janus_x64_xmm_lo[0])));
    else if (fs_strcmp(fn, "log2") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_log2(fs_u64_f64(janus_x64_xmm_lo[0])));
    else if (fs_strcmp(fn, "log10") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_log10(fs_u64_f64(janus_x64_xmm_lo[0])));
    else if (fs_strcmp(fn, "frexp") == 0) {{ int e = 0; double r = fs_frexp(fs_u64_f64(janus_x64_xmm_lo[0]), &e); if (a0) janus_x64_mem_w32(c->bus, a0, (uint32_t)e); janus_x64_xmm_lo[0] = fs_f64_u64(r); }}
    else if (fs_strcmp(fn, "ldexp") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_ldexp(fs_u64_f64(janus_x64_xmm_lo[0]), (int)a0));
    else if (fs_strcmp(fn, "modf") == 0) {{ double x = fs_u64_f64(janus_x64_xmm_lo[0]), ip = (x >= 0.0) ? fs_floor(x) : fs_ceil(x); if (a0) janus_x64_mem_w64(c->bus, a0, fs_f64_u64(ip)); janus_x64_xmm_lo[0] = fs_f64_u64(x - ip); }}
    else if (fs_strcmp(fn, "fmin") == 0) {{ double x = fs_u64_f64(janus_x64_xmm_lo[0]), y = fs_u64_f64(janus_x64_xmm_lo[1]); janus_x64_xmm_lo[0] = fs_f64_u64(x < y ? x : y); }}
    else if (fs_strcmp(fn, "fmax") == 0) {{ double x = fs_u64_f64(janus_x64_xmm_lo[0]), y = fs_u64_f64(janus_x64_xmm_lo[1]); janus_x64_xmm_lo[0] = fs_f64_u64(x > y ? x : y); }}
    else if (fs_strcmp(fn, "fma") == 0) janus_x64_xmm_lo[0] = fs_f64_u64(fs_u64_f64(janus_x64_xmm_lo[0]) * fs_u64_f64(janus_x64_xmm_lo[1]) + fs_u64_f64(janus_x64_xmm_lo[2]));
    else if (fs_strcmp(fn, "time") == 0) ret = 1765000000ull;
    else if (fs_strcmp(fn, "getpid") == 0) ret = 1001ull;
    else if (fs_strcmp(fn, "getentropy") == 0) {{
        for (size_t i = 0; i < (size_t)a1; ++i) {{ g_rng = g_rng * 1664525u + 1013904223u; janus_x64_mem_w8(c->bus, a0 + i, (uint8_t)(g_rng >> 16)); }}
        ret = 0;
    }} else if (fs_strcmp(fn, "abort") == 0 || fs_strcmp(fn, "exit") == 0 || fs_strcmp(fn, "__stack_chk_fail") == 0 || fs_strcmp(fn, "__assert_fail") == 0 || fs_strcmp(fn, "raise") == 0) {{
        c->halted = 1; return;
    }}
    c->r[X64_RAX] = ret;
    c->rip = x64_pop64(c);
}}

static void call_jq(janus_x64_cpu_t *cpu, uint64_t va, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t *lo, uint64_t *hi) {{
    cpu->r[X64_RDI] = a0; cpu->r[X64_RSI] = a1; cpu->r[X64_RDX] = a2; cpu->r[X64_RCX] = a3;
    jq18_call(cpu, va);
    if (lo) *lo = cpu->r[X64_RAX];
    if (hi) *hi = cpu->r[X64_RDX];
}}

WASM_EXPORT uint32_t janus_wasm_get_filter_ptr(void) {{ return (uint32_t)(uintptr_t)g_filter_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_filter_cap(void) {{ return (uint32_t)sizeof(g_filter_buf); }}
WASM_EXPORT uint32_t janus_wasm_get_json_ptr(void) {{ return (uint32_t)(uintptr_t)g_json_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_json_cap(void) {{ return (uint32_t)sizeof(g_json_buf); }}
WASM_EXPORT uint32_t janus_wasm_get_stdout_ptr(void) {{ return (uint32_t)(uintptr_t)g_stdout_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_stdout_len(void) {{ return g_stdout_len; }}
WASM_EXPORT uint32_t janus_wasm_get_stderr_ptr(void) {{ return (uint32_t)(uintptr_t)g_stderr_buf; }}
WASM_EXPORT uint32_t janus_wasm_get_stderr_len(void) {{ return g_stderr_len; }}
WASM_EXPORT uint32_t janus_wasm_get_block_count(void) {{ return g_blocks; }}
WASM_EXPORT uint32_t janus_wasm_get_libc_calls(void) {{ return g_imp_calls; }}
WASM_EXPORT uint32_t janus_wasm_get_fault_count(void) {{ return g_faults; }}
WASM_EXPORT uint32_t janus_wasm_get_last_fault_lo(void) {{ return g_last_fault_lo; }}
WASM_EXPORT uint32_t janus_wasm_get_last_trap_lo(void) {{ return g_last_trap_lo; }}
WASM_EXPORT int32_t  janus_wasm_get_last_harden_err(void) {{ return g_janus_harden.last_error; }}

WASM_EXPORT int32_t janus_wasm_run_jq(uint32_t filter_len, uint32_t json_len) {{
    if (filter_len >= sizeof(g_filter_buf)) filter_len = (uint32_t)sizeof(g_filter_buf) - 1u;
    if (json_len >= sizeof(g_json_buf)) json_len = (uint32_t)sizeof(g_json_buf) - 1u;
    g_filter_buf[filter_len] = 0; g_json_buf[json_len] = 0;
    memcpy(g_img_ram, jq18_image_bytes, JQ18_IMAGE_SIZE);
    memset(g_stack_ram, 0, sizeof(g_stack_ram));
    memset(g_data, 0, sizeof(g_data));
    memset(g_fs, 0, sizeof(g_fs));
    memset(g_tsd, 0, sizeof(g_tsd));
    g_heap_off = 32; g_next_tsd = 1; g_stdout_len = 0; g_stderr_len = 0;
    g_imp_calls = 0; g_blocks = 0; g_faults = 0; g_last_fault_lo = 0; g_last_trap_lo = 0;

    janus_x64_bus_t bus; memset(&bus, 0, sizeof(bus));
    janus_x64_bus_map(&bus, JQ18_IMAGE_BASE, JQ18_IMAGE_SIZE, g_img_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, STACK_BASE, sizeof(g_stack_ram), g_stack_ram, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, DATA_BASE, sizeof(g_data), g_data, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, HEAP_BASE, sizeof(g_heap), g_heap, JANUS_MEM_RAM);
    janus_x64_bus_map(&bus, FS_BASE, sizeof(g_fs), g_fs, JANUS_MEM_RAM);

    janus_x64_mem_w64(&bus, FS_BASE + 0x28ull, 0x5A5A5A5A5A5A5A00ull);
    janus_x64_mem_w64(&bus, STDIN_SLOT, STDIN_FP);
    janus_x64_mem_w64(&bus, STDOUT_SLOT, STDOUT_FP);
    janus_x64_mem_w64(&bus, STDERR_SLOT, STDERR_FP);
    jq_wcstr(&bus, ERRSTR_VA, "error");
    if ({hex(got_vas.get("stdin", 0))}ull)  janus_x64_mem_w64(&bus, {hex(got_vas.get("stdin", 0))}ull, STDIN_SLOT);
    if ({hex(got_vas.get("stdout", 0))}ull) janus_x64_mem_w64(&bus, {hex(got_vas.get("stdout", 0))}ull, STDOUT_SLOT);
    if ({hex(got_vas.get("stderr", 0))}ull) janus_x64_mem_w64(&bus, {hex(got_vas.get("stderr", 0))}ull, STDERR_SLOT);
    if ({hex(got_vas.get("environ", 0))}ull) janus_x64_mem_w64(&bus, {hex(got_vas.get("environ", 0))}ull, ENVIRON_VA);
    if ({hex(got_vas.get("OnigEncodingUTF8", 0))}ull) janus_x64_mem_w64(&bus, {hex(got_vas.get("OnigEncodingUTF8", 0))}ull, ONIG_ENC_VA);
    if ({hex(got_vas.get("OnigSyntaxPerl_NG", 0))}ull) janus_x64_mem_w64(&bus, {hex(got_vas.get("OnigSyntaxPerl_NG", 0))}ull, ONIG_SYN_VA);

    janus_x64_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus; cpu.r[X64_RSP] = STACK_BASE + sizeof(g_stack_ram) - 0x2000ull;
    cpu.fs_base = FS_BASE; cpu.on_import = on_libc_jq;
    janus_harden_reset();
    janus_harden_set_max_blocks(200000000ull);

    uint64_t jq = 0, ok = 0;
    call_jq(&cpu, {hex(exps["jq_init"])}ull, 0, 0, 0, 0, &jq, 0);
    if (!jq) {{ g_blocks = (uint32_t)cpu.block_count; g_faults = bus.fault_count + bus.trap_count; g_last_fault_lo = (uint32_t)bus.last_fault_addr; g_last_trap_lo = (uint32_t)bus.last_trap_target; return -1; }}

    uint64_t f_va = jq_alloc(filter_len + 8u);
    for (uint32_t i = 0; i <= filter_len; ++i) janus_x64_mem_w8(&bus, f_va + i, g_filter_buf[i]);
    call_jq(&cpu, {hex(exps["jq_compile"])}ull, jq, f_va, 0, 0, &ok, 0);
    int32_t rc = 0;
    if (!ok) {{
        rc = 2;
    }} else {{
        uint64_t j_va = jq_alloc(json_len + 8u);
        for (uint32_t i = 0; i <= json_len; ++i) janus_x64_mem_w8(&bus, j_va + i, g_json_buf[i]);
        uint64_t v_lo = 0, v_hi = 0, vk = 0;
        call_jq(&cpu, {hex(exps["jv_parse"])}ull, j_va, 0, 0, 0, &v_lo, &v_hi);
        call_jq(&cpu, {hex(exps["jv_get_kind"])}ull, v_lo, v_hi, 0, 0, &vk, 0);
        if ((int32_t)vk == 0) {{
            uint64_t m_lo = 0, m_hi = 0, mk = 0;
            call_jq(&cpu, {hex(exps["jv_invalid_get_msg"])}ull, v_lo, v_hi, 0, 0, &m_lo, &m_hi);
            call_jq(&cpu, {hex(exps["jv_get_kind"])}ull, m_lo, m_hi, 0, 0, &mk, 0);
            jq_emit(1, "JSON parse error: ", 18);
            if ((int32_t)mk == 4) {{
                uint64_t sva = 0;
                call_jq(&cpu, {hex(exps["jv_string_value"])}ull, m_lo, m_hi, 0, 0, &sva, 0);
                char mb[1024]; jq_rcstr(&bus, sva, mb, sizeof(mb));
                jq_emit(1, mb, strlen(mb));
            }}
            call_jq(&cpu, {hex(exps["jv_free"])}ull, m_lo, m_hi, 0, 0, 0, 0);
            rc = 3;
        }} else {{
            call_jq(&cpu, {hex(exps["jq_start"])}ull, jq, v_lo, v_hi, 0, 0, 0);
            int emitted = 0;
            for (int iter = 0; iter < 512; ++iter) {{
                uint64_t r_lo = 0, r_hi = 0, rk = 0;
                call_jq(&cpu, {hex(exps["jq_next"])}ull, jq, 0, 0, 0, &r_lo, &r_hi);
                call_jq(&cpu, {hex(exps["jv_get_kind"])}ull, r_lo, r_hi, 0, 0, &rk, 0);
                if ((int32_t)rk == 0) {{
                    uint64_t cp_lo = 0, cp_hi = 0, hm = 0;
                    call_jq(&cpu, {hex(exps["jv_copy"])}ull, r_lo, r_hi, 0, 0, &cp_lo, &cp_hi);
                    call_jq(&cpu, {hex(exps["jv_invalid_has_msg"])}ull, cp_lo, cp_hi, 0, 0, &hm, 0);
                    if ((int32_t)hm) {{
                        uint64_t m_lo = 0, m_hi = 0, mk = 0;
                        call_jq(&cpu, {hex(exps["jv_invalid_get_msg"])}ull, r_lo, r_hi, 0, 0, &m_lo, &m_hi);
                        call_jq(&cpu, {hex(exps["jv_get_kind"])}ull, m_lo, m_hi, 0, 0, &mk, 0);
                        if ((int32_t)mk == 4) {{
                            uint64_t sva = 0;
                            call_jq(&cpu, {hex(exps["jv_string_value"])}ull, m_lo, m_hi, 0, 0, &sva, 0);
                            char mb[1024]; jq_rcstr(&bus, sva, mb, sizeof(mb));
                            jq_emit(1, mb, strlen(mb));
                        }}
                        call_jq(&cpu, {hex(exps["jv_free"])}ull, m_lo, m_hi, 0, 0, 0, 0);
                        rc = 4;
                    }} else {{
                        call_jq(&cpu, {hex(exps["jv_free"])}ull, r_lo, r_hi, 0, 0, 0, 0);
                    }}
                    break;
                }}
                uint64_t s_lo = 0, s_hi = 0, sva = 0;
                call_jq(&cpu, {hex(exps["jv_dump_string"])}ull, r_lo, r_hi, 0, 0, &s_lo, &s_hi);
                call_jq(&cpu, {hex(exps["jv_string_value"])}ull, s_lo, s_hi, 0, 0, &sva, 0);
                if (sva) {{
                    if (emitted) jq_emit(0, "\\n", 1);
                    size_t sl = 0;
                    while (janus_x64_mem_r8(&bus, sva + sl)) {{
                        char ch = (char)janus_x64_mem_r8(&bus, sva + sl);
                        jq_emit(0, &ch, 1);
                        sl++;
                    }}
                    emitted++;
                }}
                call_jq(&cpu, {hex(exps["jv_free"])}ull, s_lo, s_hi, 0, 0, 0, 0);
            }}
        }}
    }}
    uint64_t jq_ptr_va = jq_alloc(16);
    janus_x64_mem_w64(&bus, jq_ptr_va, jq);
    call_jq(&cpu, {hex(exps["jq_teardown"])}ull, jq_ptr_va, 0, 0, 0, 0, 0);

    g_blocks = (uint32_t)cpu.block_count;
    g_faults = bus.fault_count + bus.trap_count;
    g_last_fault_lo = (uint32_t)bus.last_fault_addr;
    g_last_trap_lo = (uint32_t)bus.last_trap_target;
    return (g_faults || g_janus_harden.last_error) ? -99 : rc;
}}

WASM_EXPORT int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_reset();
    if (mode == 1) {{ janus_harden_canary_frame_t cf; janus_harden_canary_init(&cf); cf.tail_canary ^= 1ull; return janus_harden_check_canary(&cf); }}
    else if (mode == 2) {{ uint8_t b[8] = {{0}}, s[16] = {{0}}; return janus_harden_guard_buffer_write(b, 8u, 4u, s, 12u, &g_janus_harden.frame); }}
    else if (mode == 3) {{ if (!janus_harden_cfi_valid(0xBAD00001ull)) {{ g_janus_harden.last_error = JANUS_HARDEN_ERR_CFI; return JANUS_HARDEN_ERR_CFI; }} }}
    else if (mode == 4) {{ return janus_harden_check_mmio(0xDEADBEEFull, 4u, 0x1000u, 0x2000u); }}
    else if (mode == 5) {{ uint64_t st = 3u; return janus_harden_step_budget(&st, 3u); }}
    return 0;
}}
'''


_PGO_TRACE_LUA54_JS = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const run=(src)=>{
    const b=Buffer.from(src,"utf8");
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_script_ptr()>>>0, b.length).set(b);
    return ex.janus_wasm_run_lua(b.length)|0;
  };
  const scripts=[
    "local function fib(n) if n<=1 then return n end return fib(n-1)+fib(n-2) end\nlocal acc={} for i=1,5 do acc[i]=tostring(fib(i*3)) end\nreturn string.format('lua=%s fib15=%d seq=%s sqrt=%.4f', _VERSION, fib(15), table.concat(acc,','), math.sqrt(2))",
    "local t={a=1,b=2,c=3} local s=0 for k,v in pairs(t) do s=s+v end\nlocal arr={5,3,1,4,2} table.sort(arr) table.insert(arr,6) table.remove(arr,1)\nreturn table.concat(arr,',')..':'..s..':'..#arr",
    "local mt={__add=function(x,y) return setmetatable({v=x.v+y.v},getmetatable(x)) end, __tostring=function(x) return 'V'..x.v end}\nlocal a=setmetatable({v=10},mt) local b=setmetatable({v=32},mt)\nreturn tostring(a+b)",
    "local s='Hello, World 12345!' return string.upper(s)..'|'..string.lower(s)..'|'..string.reverse('abcd')..'|'..string.gsub(s,'%d+','NUM')..'|'..tostring(string.find(s,'World'))..'|'..string.sub(s,1,5)..'|'..string.byte('A')..'|'..string.char(66)",
    "local x=0xff local y=0x0f return tostring((x&y)..','..(x|0x100)..','..(x~y)..','..(y<<2)..','..(x>>4)..','..(10//3)..','..(10%3)..','..(2^10)..','..math.floor(3.7)..','..math.ceil(3.2)..','..math.sin(0.5)..','..math.cos(0.5)..','..math.abs(-9)..','..math.max(1,9)..','..math.min(1,9))",
    "local co=coroutine.create(function(n) for i=1,n do coroutine.yield(i*i) end return 'done' end)\nlocal out={} while coroutine.status(co)~='dead' do local ok,v=coroutine.resume(co,4) if ok and v then out[#out+1]=tostring(v) end end\nreturn table.concat(out,',')",
    "local ok,err=pcall(function() error('caught_err') end)\nlocal ok2,res=xpcall(function() return 99 end, function(e) return e end)\ncollectgarbage('collect')\nreturn tostring(ok)..':'..tostring(ok2)..':'..tostring(res)..':'..type(ok)..':'..tonumber('42')..':'..select('#',1,2,3)",
    "local sum=0 for p,c in utf8.codes('Hi') do sum=sum+c end return utf8.len('Hello')..':'..sum",
    "local x = 1 + * 2",
    "error('janus_lua_boom')",
    "local a=nil return a.x",
  ];
  for (const s of scripts) run(s);
  const hits=new Uint8Array(ex.memory.buffer, ex.janus_pgo_ptr()>>>0, ex.janus_pgo_len()>>>0);
  const idx=[]; for(let i=0;i<hits.length;i++) if(hits[i]) idx.push(i);
  console.log("PGO_HITS:"+idx.join(","));
})();"""

_PGO_TRACE_JQ18_JS = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  const run=(f,j)=>{
    const fb=Buffer.from(f), jb=Buffer.from(j);
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_filter_ptr()>>>0, fb.length).set(fb);
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_json_ptr()>>>0, jb.length).set(jb);
    return ex.janus_wasm_run_jq(fb.length, jb.length)|0;
  };
  const cases=[
    ["[.items[] | select(.score >= 10) | {n: .name, s: (.score * 2)}] | sort_by(-.s)", '{"items":[{"name":"alpha","score":7},{"name":"beta","score":15},{"name":"gamma","score":42},{"name":"delta","score":10}]}'],
    ["keys | length", '{"z":1,"a":2,"m":3}'],
    ["map(. + 1) | add", "[1,2,3,4,5]"],
    ["group_by(.k) | map({k: .[0].k, n: length, sum: (map(.v)|add)})", '[{"k":"a","v":1},{"k":"b","v":2},{"k":"a","v":3}]'],
    ["to_entries | map(.key + \"=\" + (.value|tostring)) | join(\",\")", '{"x":10,"y":true,"z":null}'],
    ["from_entries", '[{"key":"a","value":1},{"key":"b","value":"hi"}]'],
    ["unique | reverse | .[1:3]", "[3,1,2,1,4,2]"],
    ["if .x > 5 then \"big\" elif .x == 5 then \"eq\" else \"small\" end", '{"x":5}'],
    ["if .x > 5 then \"big\" else \"small\" end", '{"x":9}'],
    ["reduce .[] as $x (0; . + $x)", "[10,20,30]"],
    ["[.[] | tonumber] | [min, max, (add / length)]", '["1","2.5","4"]'],
    ["ascii_downcase + \"|\" + ascii_upcase + \"|\" + (split(\",\") | join(\"-\"))", '"Ab,Cd"'],
    ["has(\"a\"), contains({b:[2]}), type, empty", '{"a":1,"b":[1,2,3]}'],
    ["walk(if type == \"number\" then . * 2 else . end)", '{"a":[1,{"b":2}],"c":"s"}'],
    ["try (.a.b / 0) catch \"err\"", '{"a":1}'],
    [".a // \"default\"", '{"b":2}'],
    ["def fact: if . <= 1 then 1 else . * ((. - 1) | fact) end; fact", "6"],
    ["del(.b) | .c = 99 | .a += 5", '{"a":1,"b":2}'],
    ["flatten | indices(2)", "[[1,2],[2,3]]"],
    [".items[ | invalid", "{}"],
    [".", '{"broken": [1, 2'],
  ];
  for (const [f,j] of cases) run(f,j);
  const hits=new Uint8Array(ex.memory.buffer, ex.janus_pgo_ptr()>>>0, ex.janus_pgo_len()>>>0);
  const idx=[]; for(let i=0;i<hits.length;i++) if(hits[i]) idx.push(i);
  console.log("PGO_HITS:"+idx.join(","));
})();"""

_PGO_TRACE_TCC_JS = r"""
const fs=require("fs"), assert=require("assert");
(async()=>{
  const m=await WebAssembly.compile(fs.readFileSync(process.argv[1]));
  const {exports:ex}=await WebAssembly.instantiate(m,{});
  assert.strictEqual(ex.janus_wasm_run_version()|0, 0);
  const srcs=[
    "int add_nums(int a, int b) { return a + b; }\nint main(void) { return add_nums(20, 22); }\n",
    "#define MUL(x,y) ((x)*(y))\nstruct S { int a; double b; char c[8]; };\nstatic int g = 7;\nint calc(int n) { int s=0; for(int i=0;i<n;i++) { switch(i&3){ case 0: s+=i; break; case 1: s-=i; break; default: s^=MUL(i,g); break; } } return s; }\ndouble fp(double x, float y) { return x * 1.5 + (double)y / 2.0; }\nint main(void) { struct S st = {1, 2.5, \"hi\"}; int *p = &st.a; return calc(*p + 5) + (int)fp(st.b, 3.0f); }\n",
    "unsigned long long bits(unsigned long long x, unsigned y) { return ((x << 3) | (x >> 2)) ^ (x * y) + (x / (y | 1u)) + (x % (y | 1u)); }\nint ptrs(int *a, int n) { int r=0; while(n--) r += *a++; return r; }\n",
    "int bad_syntax( { return ;",
  ];
  for (const s of srcs) {
    const b=Buffer.from(s);
    new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_src_ptr()>>>0, b.length).set(b);
    ex.janus_wasm_compile_c(b.length);
  }
  ex.janus_wasm_run_bad_flag();
  const mfHdr=Buffer.from("#define MF_TAG 0x200\nint helper_mix(int a, int b);\n");
  const mfAux=Buffer.from('#include "helper.h"\nint helper_mix(int a, int b) { return (a*31+b)^MF_TAG; }\n');
  const mfMain=Buffer.from('#include "helper.h"\nint main(void) { return helper_mix(20, 22); }\n');
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_src_ptr()>>>0, mfMain.length).set(mfMain);
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_hdr_ptr()>>>0, mfHdr.length).set(mfHdr);
  new Uint8Array(ex.memory.buffer, ex.janus_wasm_get_aux_ptr()>>>0, mfAux.length).set(mfAux);
  assert.strictEqual(ex.janus_wasm_compile_multifile(mfMain.length, mfHdr.length, mfAux.length)|0, 0);
  const hits=new Uint8Array(ex.memory.buffer, ex.janus_pgo_ptr()>>>0, ex.janus_pgo_len()>>>0);
  const idx=[]; for(let i=0;i<hits.length;i++) if(hits[i]) idx.push(i);
  console.log("PGO_HITS:"+idx.join(","));
})();"""

def run_heavy(targets: List[str], force: bool = False) -> List[Dict[str, Any]]:
    from janus_aot.parser_fuzzer_and_host_proxies import safe_load_driver_bytes
    from janus_aot.lift_x64 import lift_x64_driver
    from janus_aot.universal_converter import lift_any_driver
    from janus_aot.upstream_lua54_so_exec import fetch_verified_upstream_lua54_so
    from janus_aot.upstream_win32_pe_exec import fetch_verified_upstream_win64_tcc
    from janus_aot.upstream_dynamic_elf_and_macho_exec import fetch_verified_macos_minisign
    from janus_aot.upstream_s390x_so_exec import fetch_verified_upstream_s390x_zlib_so
    from janus_aot.upstream_riscv64_so_exec import fetch_verified_upstream_riscv64_zlib_so
    from janus_aot.upstream_linux_bc_cli_exec import UPSTREAM_ALPINE_BC_SPEC, build_alpine_bc_wasm_c, fetch_verified_alpine_bc

    def _commit(r: Dict[str, Any], out: Path, kind: str) -> Dict[str, Any]:
        cand = Path(r.pop("cand_path"))
        try:
            _verify_heavy_node(cand, kind)
            if force or r["old_bytes"] == 0 or r["new_bytes"] < r["old_bytes"]:
                cand.replace(out)
                r["status"] = "replaced"
                print(f"  [COMMIT] {out.name}: {r['old_bytes']/1048576:.2f} -> {r['new_bytes']/1048576:.2f} MB (saved {r['saved_mb']:.2f} MB)", flush=True)
            else:
                cand.unlink(missing_ok=True)
                r["status"] = "kept_smaller_existing"
        except Exception:
            cand.unlink(missing_ok=True)
            raise
        return r

    results: List[Dict[str, Any]] = []
    for name in targets:
        try:
            if name == "lua54":
                raw = fetch_verified_upstream_lua54_so()
                drv = safe_load_driver_bytes(raw, name="liblua-5.4.so.0")
                lift = lift_x64_driver(drv, prefix="lua54", strict=True, embed_image=False)
                tail = _build_lua54_wasm_tail(drv)
                out = WASM_DIR / "alpine_lua54_upstream.wasm"
                r = _compile_sharded_wasm(tag="lua54", drv=drv, lifted_c=lift.c_source, prefix="lua54", arch="x86_64", tail_c=tail, out_wasm=out, blocks_per_shard=200, tu_count=8, prune_switches=True, raw_binary_bytes=raw, pgo_trace_js=_PGO_TRACE_LUA54_JS)
                results.append(_commit(r, out, "lua54"))
            elif name == "tcc":
                raw = fetch_verified_upstream_win64_tcc()
                drv = safe_load_driver_bytes(raw, name="i386-win32-tcc.exe")
                lift = lift_x64_driver(drv, prefix="tcc_win64", strict=True, embed_image=False)
                tail = _build_tcc_wasm_tail(drv)
                out = WASM_DIR / "win64_tcc_upstream.wasm"
                r = _compile_sharded_wasm(tag="tcc", drv=drv, lifted_c=lift.c_source, prefix="tcc_win64", arch="x86_64", tail_c=tail, out_wasm=out, blocks_per_shard=200, tu_count=8, prune_switches=True, raw_binary_bytes=raw, pgo_trace_js=_PGO_TRACE_TCC_JS)
                results.append(_commit(r, out, "tcc"))
            elif name == "macos_minisign":
                _, x64_slice = fetch_verified_macos_minisign()
                drv = safe_load_driver_bytes(x64_slice, name="minisign_x86_64")
                lift = lift_x64_driver(drv, prefix="minisign_x64", strict=True, embed_image=False)
                tail = _build_macos_minisign_wasm_tail(drv)
                out = WASM_DIR / "macos_minisign_upstream.wasm"
                _mac_pgo = _PGO_TRACE_MINISIGN_JS.replace("minisign 2.0.1", "minisign 2.0.0")
                r = _compile_sharded_wasm(tag="macos_minisign", drv=drv, lifted_c=lift.c_source, prefix="minisign_x64", arch="x86_64", tail_c=tail, out_wasm=out, blocks_per_shard=160, tu_count=6, prune_switches=True, raw_binary_bytes=x64_slice, pgo_trace_js=_mac_pgo)
                results.append(_commit(r, out, "macos_minisign"))
            elif name == "s390x_libz":
                raw = fetch_verified_upstream_s390x_zlib_so()
                drv = safe_load_driver_bytes(raw, name="libz.so.1.s390x")
                lift = lift_any_driver(drv, prefix="zlib_s390x", strict=True)
                tail = _build_s390x_or_rv64_zlib_tail(drv, "s390x")
                out = WASM_DIR / "alpine_s390x_libz_upstream.wasm"
                r = _compile_sharded_wasm(tag="s390x_libz", drv=drv, lifted_c=lift.c_source, prefix="zlib_s390x", arch="s390x", tail_c=tail, out_wasm=out, blocks_per_shard=80, tu_count=4, trim_text=False, prune_switches=False, raw_binary_bytes=raw, pgo_trace_js=_PGO_TRACE_CODEC_JS)
                results.append(_commit(r, out, "s390x_or_rv64_libz"))
            elif name == "riscv64_libz":
                raw = fetch_verified_upstream_riscv64_zlib_so()
                drv = safe_load_driver_bytes(raw, name="libz.so.1.riscv64")
                lift = lift_any_driver(drv, prefix="zlib_rv64", strict=True)
                tail = _build_s390x_or_rv64_zlib_tail(drv, "riscv64")
                out = WASM_DIR / "alpine_riscv64_libz_upstream.wasm"
                r = _compile_sharded_wasm(tag="riscv64_libz", drv=drv, lifted_c=lift.c_source, prefix="zlib_rv64", arch="riscv64", tail_c=tail, out_wasm=out, blocks_per_shard=80, tu_count=4, trim_text=False, prune_switches=False, raw_binary_bytes=raw, pgo_trace_js=_PGO_TRACE_CODEC_JS)
                results.append(_commit(r, out, "s390x_or_rv64_libz"))
            elif name == "freedoom":
                out = WASM_DIR / "x64_doomgeneric_freedoom.wasm"
                r = _build_freedoom_compact(out)
                results.append(_commit(r, out, "freedoom"))
            elif name == "libpng16":
                out = WASM_DIR / "alpine_libpng16_upstream.wasm"
                r = _build_libpng16_compact(out)
                results.append(_commit(r, out, "libpng16"))
            elif name == "bc_cli":
                raw = fetch_verified_alpine_bc()
                drv = safe_load_driver_bytes(raw, name="bc")
                lift = lift_x64_driver(drv, prefix="alpine_bc", strict=True, extra_seeds=[UPSTREAM_ALPINE_BC_SPEC["main_va"]], embed_image=False)
                tail = build_alpine_bc_wasm_c(drv, "/*__JANUS_LIFTED_PLACEHOLDER__*/")
                out = WASM_DIR / "alpine_bc_cli_upstream.wasm"
                r = _compile_sharded_wasm(tag="bc_cli", drv=drv, lifted_c=lift.c_source, prefix="alpine_bc", arch="x86_64", tail_c=tail, out_wasm=out, blocks_per_shard=160, tu_count=6, trim_text=False, prune_switches=True)
                results.append(_commit(r, out, "bc_cli"))
            elif name == "jq18":
                so_p = Path.home() / ".cache" / "janus_upstream_bins" / "libjq.so.1.0.4.x86_64"
                raw = so_p.read_bytes()
                assert hashlib.sha256(raw).hexdigest() == "f00967987abea82e6a3f7fd35e60e565d6859899d3995663a05a83020412f61c"
                drv = safe_load_driver_bytes(raw, name="libjq.so.1.0.4")
                lift = lift_x64_driver(drv, prefix="jq18", strict=True, embed_image=False)
                tail = _build_jq18_wasm_tail(drv)
                out = WASM_DIR / "alpine_jq18_upstream.wasm"
                r = _compile_sharded_wasm(tag="jq18", drv=drv, lifted_c=lift.c_source, prefix="jq18", arch="x86_64", tail_c=tail, out_wasm=out, blocks_per_shard=200, tu_count=10, trim_text=False, prune_switches=True, raw_binary_bytes=raw, pgo_trace_js=_PGO_TRACE_JQ18_JS)
                results.append(_commit(r, out, "jq18"))
            else:
                raise ValueError(f"Unknown heavy target: {name}")
        except Exception as exc:
            print(f"  [ERROR] {name}: {exc}", flush=True)
            results.append({"tag": name, "status": "error", "error": str(exc)})
    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", nargs="*", default=["lua54", "tcc", "macos_minisign"])
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    res = run_heavy(args.targets, force=args.force)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
