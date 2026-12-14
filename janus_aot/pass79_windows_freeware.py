"""Pass 79: Hyper-Realistic Classic Windows 3.1 / Windows 98 SE / OS/2 Warp 4 / Windows NT 4.0
Workstation Showcases Powered by Real Vendored Permissive C Freeware.

Zero proprietary Microsoft, IBM, or OS/2 ROM/BIOS/OS bytes. 100% permissive upstream C freeware
compiled natively to i386 ELF32 and PowerPC 32-bit LE ELF32 and lifted strictly via lift_x86_driver
and lift_ppc_driver (0 unsupported instructions):

  1. x86_win31_win98_os2_warp.wasm (x86_32; NE / LE / OS2_LX; upstream_source):
     - Mode 0 (1992 Windows 3.1): Authentic 16-color desktop, Program Manager window, active
       Windows 3.1 navy title bar with system menu box and min/max arrows, running unmodified
       MIT mpereira/tty-solitaire Klondike Solitaire (card.c, deck.c, frame.c, stack.c, game.c).
     - Mode 1 (1998 Windows 98 SE): Authentic #008080 teal desktop, My Computer / Network /
       Recycle Bin / My Docs icons, sculpted 4-color Start taskbar with Quick Launch & clock tray,
       Win98 navy-to-sky-blue gradient title bar, running unmodified BSD-3 brenns10/minesweeper
       (minesweeper.c including live constraint-group msw_ai() solver).
     - Mode 2 (1996 IBM OS/2 Warp 4): Authentic Workplace Shell desktop, floating WarpCenter bar,
       and OS/2 thick-bevel window running unmodified MIT FlynnOwen/GOL-C (GOL.c) Gosper Glider
       Gun & soup cellular automaton.

  2. ppc_le_prep_rs6000_nt4.wasm (ppc_le; Windows NT 4.0 Workstation PReP; upstream_source):
     - Mode 0 (1996 Windows NT 4.0 OpenGL 3D): Authentic NT 4.0 #008080 teal desktop, solid
       #000080 navy title bar, NT 4.0 Start taskbar, running unmodified CC0 viteo/small3dlib
       (small3dlib.h + carModel.h) rasterized natively on lifted PowerPC 604 LE.
     - Mode 1 (Windows NT 4.0 Minesweeper): Unmodified BSD-3 brenns10/minesweeper compiled to
       PowerPC 32-bit LE and lifted strictly via lift_ppc_driver inside an NT 4.0 window.
     - Mode 2 (Windows NT 4.0 Task Manager + PReP HAL): Live NT 4.0 Task Manager CPU/MEM history
       oscilloscope and PowerPC 604 LE/BE bus swizzle telemetry.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .formats import LoadedDriver, load_driver
from .lift_ppc import lift_ppc_driver
from .lift_x86 import lift_x86_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass71_audio_pc import _HW_UI_C, _WASM_PRELUDE_C, _compile_wasm
from .pass74_workstations_and_polish import _P74_UI_HELPERS_C, _find_llvm_tools, _strip_std_includes
from .pass75_workstations_and_ppc_le import _adapt_ppc_le_for_wasm

FIXTURES_P79 = Path(__file__).resolve().parent / "fixtures_p79"
FIXTURES_S3L = Path(__file__).resolve().parent / "fixtures_p68_consoles" / "small3dlib"


def _write_freestanding_stubs(inc_dir: Path) -> None:
    """Create minimal freestanding POSIX & ncurses stub headers so unmodified permissive C
    freeware compiles cleanly to bare-metal i386 / PowerPC LE ELF32 without host libc."""
    inc_dir.mkdir(parents=True, exist_ok=True)
    (inc_dir / "stdbool.h").write_text(
        "#ifndef _P79_STDBOOL_H\n#define _P79_STDBOOL_H\n"
        "#define bool _Bool\n#define true 1\n#define false 0\n#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "stddef.h").write_text(
        "#ifndef _P79_STDDEF_H\n#define _P79_STDDEF_H\n"
        "typedef unsigned int size_t;\n"
        "typedef int ptrdiff_t;\n"
        "#ifndef NULL\n#define NULL ((void *)0)\n#endif\n#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "stdint.h").write_text(
        "#ifndef _P79_STDINT_H\n#define _P79_STDINT_H\n"
        "typedef signed char int8_t;\n"
        "typedef unsigned char uint8_t;\n"
        "typedef short int16_t;\n"
        "typedef unsigned short uint16_t;\n"
        "typedef int int32_t;\n"
        "typedef unsigned int uint32_t;\n"
        "typedef long long int64_t;\n"
        "typedef unsigned long long uint64_t;\n"
        "typedef unsigned int uintptr_t;\n"
        "typedef int intptr_t;\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "stdio.h").write_text(
        "#ifndef _P79_STDIO_H\n#define _P79_STDIO_H\n"
        "#include <stddef.h>\n"
        "typedef struct { int _unused; } FILE;\n"
        "extern FILE *stderr;\n"
        "extern FILE *stdout;\n"
        "int fprintf(FILE *f, const char *fmt, ...);\n"
        "int printf(const char *fmt, ...);\n"
        "int fputc(int c, FILE *f);\n"
        "int putchar(int c);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "stdlib.h").write_text(
        "#ifndef _P79_STDLIB_H\n#define _P79_STDLIB_H\n"
        "#include <stddef.h>\n"
        "#define EXIT_FAILURE 1\n"
        "#define EXIT_SUCCESS 0\n"
        "void *malloc(size_t n);\n"
        "void *calloc(size_t nmemb, size_t sz);\n"
        "void free(void *p);\n"
        "void exit(int code);\n"
        "int rand(void);\n"
        "void srand(unsigned int s);\n"
        "int atoi(const char *s);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "string.h").write_text(
        "#ifndef _P79_STRING_H\n#define _P79_STRING_H\n"
        "#include <stddef.h>\n"
        "void *memset(void *d, int v, size_t n);\n"
        "void *memcpy(void *d, const void *s, size_t n);\n"
        "int strcmp(const char *a, const char *b);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "time.h").write_text(
        "#ifndef _P79_TIME_H\n#define _P79_TIME_H\n"
        "typedef long time_t;\n"
        "time_t time(time_t *t);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "errno.h").write_text(
        "#ifndef _P79_ERRNO_H\n#define _P79_ERRNO_H\n"
        "extern int errno;\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "assert.h").write_text(
        "#ifndef _P79_ASSERT_H\n#define _P79_ASSERT_H\n"
        "#define assert(x) ((void)(x))\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "unistd.h").write_text(
        "#ifndef _P79_UNISTD_H\n#define _P79_UNISTD_H\n"
        "extern char *optarg;\n"
        "extern int optopt;\n"
        "int getopt(int argc, char *const argv[], const char *optstring);\n"
        "int usleep(unsigned int usec);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "ncurses.h").write_text(
        "#ifndef _P79_NCURSES_H\n#define _P79_NCURSES_H\n"
        "#include <stdbool.h>\n"
        "typedef struct { int _w; } WINDOW;\n"
        "WINDOW *newwin(int h, int w, int y, int x);\n"
        "int delwin(WINDOW *win);\n"
        "int mvwin(WINDOW *win, int y, int x);\n"
        "int endwin(void);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "cursor.h").write_text(
        "#ifndef TTY_SOLITAIRE_CURSOR_H\n#define TTY_SOLITAIRE_CURSOR_H\n"
        "struct cursor { int y; int x; };\n"
        "void cursor_malloc(struct cursor **c);\n"
        "void cursor_init(struct cursor *c);\n"
        "void cursor_free(struct cursor *c);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "gui.h").write_text(
        "#ifndef TTY_SOLITAIRE_GUI_H\n#define TTY_SOLITAIRE_GUI_H\n"
        "struct cursor;\nstruct deck;\n"
        "void draw_cursor(struct cursor *c);\n"
        "void draw_deck(struct deck *d);\n"
        "#endif\n",
        encoding="utf-8",
    )
    (inc_dir / "common.h").write_text(
        "#ifndef TTY_SOLITAIRE_COMMON_H\n#define TTY_SOLITAIRE_COMMON_H\n"
        "void tty_solitaire_generic_error(int err, const char *file, int line);\n"
        "#endif\n",
        encoding="utf-8",
    )


# Shared freestanding libc + coalescing first-fit heap for bare-metal guest binaries
_GUEST_LIBC_C = r'''
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <ncurses.h>
#include <cursor.h>
#include <gui.h>
#include <common.h>

static FILE g_fake_err = { 0 };
FILE *stderr = &g_fake_err;
FILE *stdout = &g_fake_err;
int errno = 0;
char *optarg = (char *)0;
int optopt = 0;

/* Deterministic 192 KB coalescing first-fit heap (zero leaks over infinite games!) */
#define P79_HEAP_WORDS 49152u
typedef struct p79_hdr {
    uint32_t size_words; /* payload + header in 32-bit words */
    uint32_t used;
    struct p79_hdr *next;
} p79_hdr_t;

static uint32_t g_heap_mem[P79_HEAP_WORDS];
static p79_hdr_t *g_heap_head = (p79_hdr_t *)0;

static void p79_heap_ensure(void) {
    if (!g_heap_head) {
        g_heap_head = (p79_hdr_t *)g_heap_mem;
        g_heap_head->size_words = P79_HEAP_WORDS;
        g_heap_head->used = 0u;
        g_heap_head->next = (p79_hdr_t *)0;
    }
}

void *malloc(size_t n) {
    p79_heap_ensure();
    uint32_t hdr_w = (uint32_t)((sizeof(p79_hdr_t) + 3u) >> 2);
    uint32_t pay_w = (uint32_t)((n + 7u) >> 2);
    if (pay_w < 2u) pay_w = 2u;
    uint32_t need = hdr_w + pay_w;
    for (p79_hdr_t *b = g_heap_head; b; b = b->next) {
        if (!b->used && b->size_words >= need) {
            if (b->size_words >= need + hdr_w + 4u) {
                p79_hdr_t *nb = (p79_hdr_t *)((uint32_t *)b + need);
                nb->size_words = b->size_words - need;
                nb->used = 0u;
                nb->next = b->next;
                b->size_words = need;
                b->next = nb;
            }
            b->used = 1u;
            return (void *)((uint32_t *)b + hdr_w);
        }
    }
    return (void *)0;
}

void *calloc(size_t nmemb, size_t sz) {
    size_t tot = nmemb * sz;
    void *p = malloc(tot);
    if (p) memset(p, 0, tot);
    return p;
}

void free(void *p) {
    if (!p) return;
    uint32_t hdr_w = (uint32_t)((sizeof(p79_hdr_t) + 3u) >> 2);
    p79_hdr_t *b = (p79_hdr_t *)((uint32_t *)p - hdr_w);
    b->used = 0u;
    /* Coalesce adjacent free blocks from head */
    for (p79_hdr_t *c = g_heap_head; c && c->next; ) {
        if (!c->used && !c->next->used && ((uint32_t *)c + c->size_words == (uint32_t *)c->next)) {
            c->size_words += c->next->size_words;
            c->next = c->next->next;
        } else {
            c = c->next;
        }
    }
}

void *memset(void *d, int v, size_t n) {
    uint8_t *p = (uint8_t *)d;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)v;
    return d;
}

void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d;
    const uint8_t *sp = (const uint8_t *)s;
    for (size_t i = 0; i < n; i++) dp[i] = sp[i];
    return d;
}

int strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(uint8_t)(*a) - (int)(uint8_t)(*b);
}

static uint32_t g_rng = 0x19980625u;
static uint32_t g_time_seed = 0x19920406u;

void srand(unsigned int s) { g_rng = s ? s : 1u; }
int rand(void) {
    g_rng = g_rng * 1103515245u + 12345u;
    return (int)((g_rng >> 16) & 0x7FFFu);
}
time_t time(time_t *t) {
    g_time_seed += 7919u;
    if (t) *t = (time_t)g_time_seed;
    return (time_t)g_time_seed;
}
int atoi(const char *s) {
    int v = 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return v;
}
void exit(int code) { (void)code; }
int fprintf(FILE *f, const char *fmt, ...) { (void)f; (void)fmt; return 0; }
int printf(const char *fmt, ...) { (void)fmt; return 0; }
int fputc(int c, FILE *f) { (void)f; return c; }
int putchar(int c) { return c; }
int getopt(int argc, char *const argv[], const char *optstring) { (void)argc; (void)argv; (void)optstring; return -1; }
int usleep(unsigned int usec) { (void)usec; return 0; }

static WINDOW g_dummy_win = { 0 };
WINDOW *newwin(int h, int w, int y, int x) { (void)h; (void)w; (void)y; (void)x; return &g_dummy_win; }
int delwin(WINDOW *win) { (void)win; return 0; }
int mvwin(WINDOW *win, int y, int x) { (void)win; (void)y; (void)x; return 0; }
int endwin(void) { return 0; }
void cursor_malloc(struct cursor **c) { *c = (struct cursor *)malloc(sizeof(struct cursor)); }
void cursor_init(struct cursor *c) { if (c) { c->y = 0; c->x = 0; } }
void cursor_free(struct cursor *c) { free(c); }
void draw_cursor(struct cursor *c) { (void)c; }
void draw_deck(struct deck *d) { (void)d; }
void tty_solitaire_generic_error(int err, const char *file, int line) { (void)err; (void)file; (void)line; }
'''


# =============================================================================
# SHARED PIXEL-PERFECT CLASSIC WINDOWS 3.1 / 98 SE / NT 4.0 / OS/2 CHROME (HOST C)
# =============================================================================

WIN_CHROME_C = r'''
static void w_bevel_out(int32_t x, int32_t y, int32_t w, int32_t h, uint8_t fr, uint8_t fg, uint8_t fb) {
    fb_rect(x, y, w, h, fr, fg, fb);
    fb_hline(x, x + w, y, 255, 255, 255);
    fb_vline(x, y, y + h, 255, 255, 255);
    fb_hline(x + 1, x + w - 1, y + 1, 223, 223, 223);
    fb_vline(x + 1, y + 1, y + h - 1, 223, 223, 223);
    fb_hline(x + 1, x + w - 1, y + h - 2, 128, 128, 128);
    fb_vline(x + w - 2, y + 1, y + h - 1, 128, 128, 128);
    fb_hline(x, x + w, y + h - 1, 0, 0, 0);
    fb_vline(x + w - 1, y, y + h, 0, 0, 0);
}

static void w_bevel_in(int32_t x, int32_t y, int32_t w, int32_t h, uint8_t fr, uint8_t fg, uint8_t fb) {
    fb_rect(x, y, w, h, fr, fg, fb);
    fb_hline(x, x + w, y, 128, 128, 128);
    fb_vline(x, y, y + h, 128, 128, 128);
    fb_hline(x + 1, x + w - 1, y + 1, 64, 64, 64);
    fb_vline(x + 1, y + 1, y + h - 1, 64, 64, 64);
    fb_hline(x + 1, x + w - 1, y + h - 2, 223, 223, 223);
    fb_vline(x + w - 2, y + 1, y + h - 1, 223, 223, 223);
    fb_hline(x, x + w, y + h - 1, 255, 255, 255);
    fb_vline(x + w - 1, y, y + h, 255, 255, 255);
}

static void w_bevel_thin_in(int32_t x, int32_t y, int32_t w, int32_t h, uint8_t fr, uint8_t fg, uint8_t fb) {
    fb_rect(x, y, w, h, fr, fg, fb);
    fb_hline(x, x + w, y, 128, 128, 128);
    fb_vline(x, y, y + h, 128, 128, 128);
    fb_hline(x, x + w, y + h - 1, 255, 255, 255);
    fb_vline(x + w - 1, y, y + h, 255, 255, 255);
}

static void w_win98_title(int32_t x, int32_t y, int32_t w, int32_t h, const char *title, int grad, int kind) {
    for (int32_t ix = 0; ix < w; ix++) {
        uint8_t r = 0, g = 0, b = 128;
        if (grad) {
            r = (uint8_t)((16 * ix) / (w > 1 ? w - 1 : 1));
            g = (uint8_t)((132 * ix) / (w > 1 ? w - 1 : 1));
            b = (uint8_t)(128 + ((80 * ix) / (w > 1 ? w - 1 : 1)));
        }
        fb_vline(x + ix, y, y + h, r, g, b);
    }
    /* Tiny 8x8 title bar app icon */
    int32_t ix = x + 3, iy = y + 2;
    if (kind == 1) {
        /* Minesweeper icon */
        fb_circle(ix + 4, iy + 4, 3, 18, 18, 18, 1);
        fb_px(ix + 3, iy + 3, 255, 255, 255);
        fb_hline(ix + 1, ix + 8, iy + 4, 18, 18, 18);
        fb_vline(ix + 4, iy + 1, iy + 8, 18, 18, 18);
    } else if (kind == 2) {
        /* 3D OpenGL cube icon */
        fb_rect(ix + 1, iy + 1, 6, 6, 48, 184, 240);
        fb_rect_outline(ix + 1, iy + 1, 6, 6, 232, 248, 255);
    } else {
        /* Task Manager green graph icon */
        fb_rect(ix + 1, iy + 1, 7, 7, 10, 26, 14);
        fb_line(ix + 2, iy + 6, ix + 4, iy + 3, 64, 248, 108, 0);
        fb_line(ix + 4, iy + 3, ix + 6, iy + 5, 64, 248, 108, 0);
    }
    fb_text(x + 13, y + 3, title, 255, 255, 255, 1);
    /* Authentic 3D Win95/98/NT4 [ _ ] [ [] ] [ X ] caption buttons */
    int32_t bx = x + w - 33, by = y + 2;
    for (int k = 0; k < 3; k++) {
        int32_t cx = bx + k * 11 - (k == 2 ? 0 : 1);
        w_bevel_out(cx, by, 10, 9, 192, 192, 192);
        if (k == 0) {
            fb_rect(cx + 2, by + 6, 5, 1, 0, 0, 0);
        } else if (k == 1) {
            fb_rect_outline(cx + 2, by + 2, 6, 5, 0, 0, 0);
            fb_hline(cx + 2, cx + 8, by + 3, 0, 0, 0);
        } else {
            fb_line(cx + 3, by + 2, cx + 6, by + 6, 0, 0, 0, 0);
            fb_line(cx + 6, by + 2, cx + 3, by + 6, 0, 0, 0, 0);
        }
    }
}

static void w_win31_window(int32_t x, int32_t y, int32_t w, int32_t h, const char *title, int active) {
    /* Authentic 1992 Windows 3.1 3px silver frame with outer/inner black lines + corner ticks */
    fb_rect(x, y, w, h, 192, 192, 192);
    fb_rect_outline(x, y, w, h, 0, 0, 0);
    fb_rect_outline(x + 3, y + 3, w - 6, h - 6, 0, 0, 0);
    /* Outer window border fill in active blue-grey or classic silver */
    uint8_t br = active ? 186 : 192, bg = active ? 190 : 192, bb = active ? 198 : 192;
    fb_rect(x + 1, y + 1, w - 2, 2, br, bg, bb);
    fb_rect(x + 1, y + h - 3, w - 2, 2, br, bg, bb);
    fb_rect(x + 1, y + 3, 2, h - 6, br, bg, bb);
    fb_rect(x + w - 3, y + 3, 2, h - 6, br, bg, bb);
    /* Corner resize ticks */
    fb_hline(x, x + 4, y + 14, 0, 0, 0); fb_hline(x + w - 4, x + w, y + 14, 0, 0, 0);
    fb_hline(x, x + 4, y + h - 14, 0, 0, 0); fb_hline(x + w - 4, x + w, y + h - 14, 0, 0, 0);
    /* Title bar (y+4 .. y+16) */
    int32_t ty = y + 4;
    fb_rect(x + 4, ty, w - 8, 12, active ? 0 : 255, active ? 0 : 255, active ? 128 : 255);
    fb_hline(x + 3, x + w - 3, ty + 12, 0, 0, 0);
    /* Left System Menu Box [ - ] */
    fb_rect(x + 4, ty, 12, 12, 192, 192, 192);
    fb_vline(x + 16, ty, ty + 12, 0, 0, 0);
    fb_rect(x + 6, ty + 5, 8, 2, 255, 255, 255);
    fb_rect(x + 7, ty + 6, 8, 2, 0, 0, 0);
    fb_rect(x + 6, ty + 5, 7, 1, 255, 255, 255);
    /* Right Minimize (down triangle) & Maximize (up triangle) buttons */
    int32_t rx = x + w - 28;
    fb_rect(rx, ty, 12, 12, 192, 192, 192);
    fb_vline(rx, ty, ty + 12, 0, 0, 0);
    fb_hline(rx + 1, rx + 11, ty, 255, 255, 255); fb_vline(rx + 1, ty, ty + 11, 255, 255, 255);
    fb_hline(rx + 3, rx + 9, ty + 5, 0, 0, 0); fb_hline(rx + 4, rx + 8, ty + 6, 0, 0, 0); fb_px(rx + 5, ty + 7, 0, 0, 0); fb_px(rx + 6, ty + 7, 0, 0, 0);
    int32_t mx = x + w - 16;
    fb_rect(mx, ty, 12, 12, 192, 192, 192);
    fb_vline(mx, ty, ty + 12, 0, 0, 0);
    fb_hline(mx + 1, mx + 11, ty, 255, 255, 255); fb_vline(mx + 1, ty, ty + 11, 255, 255, 255);
    fb_px(mx + 5, ty + 4, 0, 0, 0); fb_px(mx + 6, ty + 4, 0, 0, 0); fb_hline(mx + 4, mx + 8, ty + 5, 0, 0, 0); fb_hline(mx + 3, mx + 9, ty + 6, 0, 0, 0);
    /* Centered Title Text */
    int len = 0; while (title[len]) len++;
    int32_t tx = x + 18 + ((w - 48) - len * 6) / 2;
    if (tx < x + 19) tx = x + 19;
    fb_text(tx, ty + 2, title, active ? 255 : 0, active ? 255 : 0, active ? 255 : 0, 1);
}

static void w_desktop_icons(int is_nt4) {
    /* 1. My Computer icon (x=10, y=10) */
    int32_t x = 18, y = 10;
    fb_rect(x + 2, y + 1, 14, 11, 226, 224, 212);
    fb_rect_outline(x + 2, y + 1, 14, 11, 42, 42, 42);
    fb_rect(x + 4, y + 3, 10, 7, 0, 134, 168);
    fb_rect(x + 1, y + 12, 16, 4, 212, 210, 198);
    fb_rect_outline(x + 1, y + 12, 16, 4, 42, 42, 42);
    fb_px(x + 14, y + 13, 42, 218, 72);
    fb_text(5, y + 18, "My Comp", 255, 255, 255, 1);

    /* 2. Network Neighborhood (x=18, y=44) */
    y = 44;
    fb_circle(x + 9, y + 7, 6, 54, 148, 222, 1);
    fb_circle(x + 9, y + 7, 6, 24, 58, 96, 0);
    fb_rect(x + 6, y + 4, 4, 3, 62, 192, 86);
    fb_rect(x + 9, y + 7, 4, 3, 62, 192, 86);
    fb_rect(x + 2, y + 11, 7, 5, 224, 224, 216);
    fb_rect_outline(x + 2, y + 11, 7, 5, 32, 32, 32);
    fb_text(7, y + 18, "Network", 255, 255, 255, 1);

    /* 3. Recycle Bin (x=18, y=78) */
    y = 78;
    fb_rect(x + 4, y + 3, 10, 13, 218, 224, 228);
    fb_rect_outline(x + 4, y + 3, 10, 13, 48, 52, 58);
    fb_rect(x + 3, y + 1, 12, 2, 184, 192, 198);
    fb_rect(x + 7, y + 6, 4, 6, 48, 162, 76);
    fb_text(7, y + 18, "Recycle", 255, 255, 255, 1);

    /* 4. My Documents / PReP Tools folder (x=18, y=112) */
    y = 112;
    fb_rect(x + 2, y + 3, 6, 3, 242, 206, 78);
    fb_rect(x + 2, y + 5, 14, 10, 250, 218, 96);
    fb_rect_outline(x + 2, y + 5, 14, 10, 124, 96, 28);
    fb_text(7, y + 18, is_nt4 ? "NT4 PPC" : "My Docs", 255, 255, 255, 1);
}

static void w_taskbar(const char *active_lbl, uint32_t secs, int is_nt4) {
    /* Authentic Classic Windows 98 SE / NT 4.0 bottom taskbar (y=161..180) */
    fb_rect(0, 161, 320, 19, 192, 192, 192);
    fb_hline(0, 320, 161, 255, 255, 255);
    fb_hline(0, 320, 162, 223, 223, 223);
    /* Raised 3D Start Button with 4-color flying window flag */
    w_bevel_out(2, 164, 46, 14, 192, 192, 192);
    fb_rect(5, 167, 4, 4, 224, 42, 32);    /* red pane */
    fb_rect(10, 167, 4, 4, 46, 174, 58);   /* green pane */
    fb_rect(5, 172, 4, 3, 32, 104, 224);   /* blue pane */
    fb_rect(10, 172, 4, 3, 242, 196, 28);  /* yellow pane */
    fb_text(17, 168, "Start", 0, 0, 0, 1);
    int32_t tx = 52;
    if (!is_nt4) {
        /* Win98 Quick Launch bar grabber + IE & Desktop mini icons */
        fb_vline(51, 165, 177, 128, 128, 128); fb_vline(52, 165, 177, 255, 255, 255);
        fb_circle(60, 171, 4, 28, 118, 224, 1);
        fb_text(58, 168, "e", 255, 255, 255, 1);
        fb_rect(69, 167, 8, 7, 240, 244, 248);
        fb_rect(69, 167, 8, 2, 0, 0, 128);
        fb_vline(80, 165, 177, 128, 128, 128); fb_vline(81, 165, 177, 255, 255, 255);
        tx = 84;
    } else {
        fb_vline(50, 165, 177, 128, 128, 128); fb_vline(51, 165, 177, 255, 255, 255);
        tx = 54;
    }
    /* Active Taskbar Window Button (sunken lighter dithered highlight) */
    w_bevel_in(tx, 164, 118, 14, 220, 220, 220);
    fb_text(tx + 5, 168, active_lbl, 0, 0, 0, 1);
    /* Sunken System Tray with yellow volume icon + live clock */
    w_bevel_thin_in(262, 164, 56, 14, 192, 192, 192);
    fb_rect(266, 169, 3, 4, 224, 184, 32);
    fb_vline(270, 167, 175, 168, 134, 18);
    fb_px(272, 169, 42, 118, 196); fb_px(272, 172, 42, 118, 196);
    uint32_t mins = (secs / 60u) % 60u;
    uint32_t hrs = 12u;
    char clk[6];
    clk[0] = (char)('0' + (hrs / 10u));
    clk[1] = (char)('0' + (hrs % 10u));
    clk[2] = ':';
    clk[3] = (char)('0' + (mins / 10u));
    clk[4] = (char)('0' + (mins % 10u));
    clk[5] = 0;
    fb_text(278, 168, clk, 0, 0, 0, 1);
}

static void w_7seg_digit(int32_t x, int32_t y, int d) {
    static const uint8_t M[10] = { 0x3F, 0x06, 0x5B, 0x4F, 0x66, 0x6D, 0x7D, 0x07, 0x7F, 0x6F };
    uint8_t m = (d >= 0 && d <= 9) ? M[d] : 0u;
    uint8_t on_r = 255, on_g = 24, on_b = 24;
    uint8_t of_r = 72,  of_g = 8,  of_b = 8;
    fb_rect(x + 1, y,     4, 1, (m & 1) ? on_r : of_r, (m & 1) ? on_g : of_g, (m & 1) ? on_b : of_b);
    fb_rect(x + 5, y + 1, 1, 3, (m & 2) ? on_r : of_r, (m & 2) ? on_g : of_g, (m & 2) ? on_b : of_b);
    fb_rect(x + 5, y + 5, 1, 3, (m & 4) ? on_r : of_r, (m & 4) ? on_g : of_g, (m & 4) ? on_b : of_b);
    fb_rect(x + 1, y + 8, 4, 1, (m & 8) ? on_r : of_r, (m & 8) ? on_g : of_g, (m & 8) ? on_b : of_b);
    fb_rect(x,     y + 5, 1, 3, (m & 16) ? on_r : of_r, (m & 16) ? on_g : of_g, (m & 16) ? on_b : of_b);
    fb_rect(x,     y + 1, 1, 3, (m & 32) ? on_r : of_r, (m & 32) ? on_g : of_g, (m & 32) ? on_b : of_b);
    fb_rect(x + 1, y + 4, 4, 1, (m & 64) ? on_r : of_r, (m & 64) ? on_g : of_g, (m & 64) ? on_b : of_b);
}

static void w_7seg_box(int32_t x, int32_t y, int32_t val) {
    if (val < 0) val = 0; if (val > 999) val = 999;
    w_bevel_thin_in(x, y, 25, 13, 8, 0, 0);
    w_7seg_digit(x + 2,  y + 2, (val / 100) % 10);
    w_7seg_digit(x + 10, y + 2, (val / 10) % 10);
    w_7seg_digit(x + 18, y + 2, val % 10);
}

static void w_draw_smiley(int32_t x, int32_t y, int status) {
    w_bevel_out(x, y, 15, 15, 192, 192, 192);
    int32_t cx = x + 7, cy = y + 7;
    fb_circle(cx, cy, 5, 255, 232, 0, 1);
    fb_circle(cx, cy, 5, 0, 0, 0, 0);
    if (status == 1) {
        /* Cool win sunglasses */
        fb_rect(cx - 4, cy - 2, 4, 2, 0, 0, 0);
        fb_rect(cx + 1, cy - 2, 4, 2, 0, 0, 0);
        fb_hline(cx - 4, cx + 5, cy - 2, 0, 0, 0);
        fb_hline(cx - 2, cx + 3, cy + 2, 0, 0, 0);
    } else if (status == 2) {
        /* Boom X-eyes + frown */
        fb_px(cx - 3, cy - 2, 0, 0, 0); fb_px(cx - 1, cy, 0, 0, 0);
        fb_px(cx - 1, cy - 2, 0, 0, 0); fb_px(cx - 3, cy, 0, 0, 0);
        fb_px(cx + 1, cy - 2, 0, 0, 0); fb_px(cx + 3, cy, 0, 0, 0);
        fb_px(cx + 3, cy - 2, 0, 0, 0); fb_px(cx + 1, cy, 0, 0, 0);
        fb_hline(cx - 2, cx + 3, cy + 2, 0, 0, 0);
    } else {
        /* Classic happy smiley */
        fb_px(cx - 2, cy - 1, 0, 0, 0); fb_px(cx + 2, cy - 1, 0, 0, 0);
        fb_px(cx - 2, cy + 1, 0, 0, 0); fb_px(cx + 2, cy + 1, 0, 0, 0);
        fb_hline(cx - 1, cx + 2, cy + 2, 0, 0, 0);
    }
}

static void w_draw_minesweeper_win(
    int32_t wx, int32_t wy, const uint8_t *vis, int32_t rows, int32_t cols,
    int32_t mines, int32_t flags, int32_t timer, int32_t status,
    int32_t cur_r, int32_t cur_c, int grad_title, const char *title
) {
    int32_t cell = 11;
    int32_t bw = cols * cell + 4;
    int32_t bh = rows * cell + 4;
    int32_t ww = bw + 20;
    int32_t wh = bh + 52;
    w_bevel_out(wx, wy, ww, wh, 192, 192, 192);
    w_win98_title(wx + 3, wy + 3, ww - 6, 13, title, grad_title, 1);
    /* Menu bar */
    fb_rect(wx + 3, wy + 17, ww - 6, 9, 192, 192, 192);
    fb_text(wx + 6, wy + 18, "Game  Help", 0, 0, 0, 1);
    /* Top recessed HUD strip: 7-seg mine counter + smiley + 7-seg timer */
    w_bevel_in(wx + 6, wy + 27, ww - 12, 19, 192, 192, 192);
    int32_t rem = mines - flags; if (rem < 0) rem = 0;
    w_7seg_box(wx + 9, wy + 30, rem);
    w_draw_smiley(wx + (ww - 15) / 2, wy + 29, status);
    w_7seg_box(wx + ww - 34, wy + 30, timer);
    /* Sunken Minesweeper grid (centered cleanly inside widened ww so title never touches [ _ ] button) */
    int32_t gx0 = wx + 10, gy0 = wy + 48;
    w_bevel_in(gx0 - 2, gy0 - 2, bw, bh, 192, 192, 192);
    static const uint8_t NCOL[8][3] = {
        {0, 0, 255}, {0, 128, 0}, {248, 0, 0}, {0, 0, 128},
        {128, 0, 0}, {0, 128, 128}, {0, 0, 0}, {128, 128, 128}
    };
    for (int32_t r = 0; r < rows; r++) {
        for (int32_t c = 0; c < cols; c++) {
            int32_t cx = gx0 + c * cell, cy = gy0 + r * cell;
            uint8_t ch = vis[r * cols + c];
            if (ch == '#' || ch == 'F') {
                /* Raised classic 3D unrevealed tile */
                fb_rect(cx, cy, cell, cell, 192, 192, 192);
                fb_hline(cx, cx + cell, cy, 255, 255, 255);
                fb_vline(cx, cy, cy + cell, 255, 255, 255);
                fb_hline(cx, cx + cell, cy + cell - 1, 128, 128, 128);
                fb_vline(cx + cell - 1, cy, cy + cell, 128, 128, 128);
                if (ch == 'F') {
                    /* Crisp red triangular flag on black flagpole */
                    fb_rect(cx + 3, cy + 8, 5, 1, 0, 0, 0);
                    fb_vline(cx + 5, cy + 3, cy + 8, 0, 0, 0);
                    fb_rect(cx + 3, cy + 3, 3, 3, 240, 16, 16);
                    fb_px(cx + 2, cy + 4, 240, 16, 16);
                }
            } else {
                /* Flat revealed cell with 1px grey grid line */
                fb_rect(cx, cy, cell, cell, (ch == '!') ? 236 : 196, (ch == '!') ? 38 : 196, (ch == '!') ? 38 : 196);
                fb_hline(cx, cx + cell, cy, 136, 136, 136);
                fb_vline(cx, cy, cy + cell, 136, 136, 136);
                if (ch >= '1' && ch <= '8') {
                    int ni = (int)(ch - '1');
                    fb_glyph(cx + 3, cy + 2, (char)ch, NCOL[ni][0], NCOL[ni][1], NCOL[ni][2], 1);
                } else if (ch == '!') {
                    fb_circle(cx + 5, cy + 5, 3, 0, 0, 0, 1);
                    fb_hline(cx + 2, cx + 9, cy + 5, 0, 0, 0);
                    fb_vline(cx + 5, cy + 2, cy + 9, 0, 0, 0);
                    fb_px(cx + 4, cy + 4, 255, 255, 255);
                }
            }
            if (r == cur_r && c == cur_c) {
                fb_rect_outline(cx + 1, cy + 1, cell - 2, cell - 2, 255, 212, 24);
            }
        }
    }
}

static void w_draw_card(int32_t x, int32_t y, int32_t w, int32_t h, int val, int suit, int exposed, int sel) {
    fb_rect(x, y, w, h, 252, 252, 252);
    fb_rect_outline(x, y, w, h, sel ? 255 : 24, sel ? 228 : 24, sel ? 48 : 24);
    if (!exposed) {
        /* Classic Windows 3.1 royal-blue crosshatched card back */
        fb_rect(x + 2, y + 2, w - 4, h - 4, 24, 68, 176);
        for (int32_t dy = 3; dy < h - 3; dy += 3) {
            for (int32_t dx = 3 + ((dy / 3) & 1); dx < w - 3; dx += 3) {
                fb_px(x + dx, y + dy, 132, 186, 252);
            }
        }
        return;
    }
    int is_red = (suit == 0 || suit == 2); /* 0=DIAMONDS, 1=SPADES, 2=HEARTS, 3=CLUBS */
    uint8_t cr = is_red ? 204 : 18, cg = is_red ? 16 : 18, cb = is_red ? 22 : 24;
    static const char RANKS[13] = { 'A','2','3','4','5','6','7','8','9','T','J','Q','K' };
    char rc = (val >= 0 && val < 13) ? RANKS[val] : '?';
    fb_glyph(x + 2, y + 2, rc, cr, cg, cb, 1);
    /* Crisp pixel suit pip */
    int32_t px = x + w - 7, py = y + 3;
    if (suit == 0) { /* Diamond */
        fb_px(px + 2, py, cr, cg, cb); fb_hline(px + 1, px + 4, py + 1, cr, cg, cb);
        fb_hline(px, px + 5, py + 2, cr, cg, cb); fb_hline(px + 1, px + 4, py + 3, cr, cg, cb);
        fb_px(px + 2, py + 4, cr, cg, cb);
    } else if (suit == 2) { /* Heart */
        fb_px(px + 1, py, cr, cg, cb); fb_px(px + 3, py, cr, cg, cb);
        fb_hline(px, px + 5, py + 1, cr, cg, cb); fb_hline(px, px + 5, py + 2, cr, cg, cb);
        fb_hline(px + 1, px + 4, py + 3, cr, cg, cb); fb_px(px + 2, py + 4, cr, cg, cb);
    } else if (suit == 1) { /* Spade */
        fb_px(px + 2, py, cr, cg, cb); fb_hline(px + 1, px + 4, py + 1, cr, cg, cb);
        fb_hline(px, px + 5, py + 2, cr, cg, cb); fb_px(px + 2, py + 3, cr, cg, cb);
        fb_hline(px + 1, px + 4, py + 4, cr, cg, cb);
    } else { /* Club */
        fb_hline(px + 1, px + 4, py, cr, cg, cb); fb_hline(px, px + 5, py + 2, cr, cg, cb);
        fb_px(px + 2, py + 1, cr, cg, cb); fb_px(px + 2, py + 3, cr, cg, cb);
        fb_hline(px + 1, px + 4, py + 4, cr, cg, cb);
    }
    if (h >= 24) {
        /* Larger center emblem on full-height top card */
        int32_t cx = x + w / 2, cy = y + h / 2 + 2;
        fb_circle(cx, cy, 3, cr, cg, cb, 1);
        if (suit == 0) fb_rect(cx - 2, cy - 2, 5, 5, cr, cg, cb);
    }
}
'''


# =============================================================================
# 1. X86-32 WINDOWS 3.1 / WINDOWS 98 SE / OS/2 WARP 4 + REAL FREEWARE
# =============================================================================

WIN31_98_OS2_GUEST_C = r'''
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "minesweeper.h"
#include "game.h"

/* Upstream MIT FlynnOwen/GOL-C externs (compiled with -Dmain=gol_upstream_main) */
extern char board[40][40];
extern char blankBoard[40][40];
extern int randomSeed;
extern void initBoard(int boardInitState);
extern void evolveBoard(void);
extern void updateOldBoard(void);

#define SHM_BASE ((volatile win_shm_t *)0x40000000u)

typedef struct {
    uint32_t frame;
    uint32_t mode;
    uint32_t prev_in;
    uint32_t event_flag; /* 1=sol move, 2=msw dig/flag, 3=gol toggle */
    /* Solitaire (MIT mpereira/tty-solitaire) snapshot */
    uint32_t sol_stock_cnt;
    int32_t  sol_waste_val;
    int32_t  sol_waste_suit;
    int32_t  sol_found_val[4];
    int32_t  sol_found_suit[4];
    uint8_t  sol_col_len[7];
    int8_t   sol_col_val[7][12];
    int8_t   sol_col_suit[7][12];
    uint8_t  sol_col_face[7][12];
    uint32_t sol_moves;
    uint32_t sol_score;
    uint32_t sol_cur;
    /* Minesweeper (BSD-3 brenns10/minesweeper) snapshot */
    uint32_t msw_rows;
    uint32_t msw_cols;
    uint32_t msw_mines;
    uint32_t msw_flags;
    uint32_t msw_timer;
    uint32_t msw_status; /* 0=play, 1=won, 2=boom */
    uint32_t msw_cur_r;
    uint32_t msw_cur_c;
    uint32_t msw_moves;
    uint8_t  msw_vis[81];
    /* Game of Life (MIT FlynnOwen/GOL-C) snapshot */
    uint32_t gol_gen;
    uint32_t gol_alive;
    uint32_t gol_mode; /* 0=Glider Gun ('g'), 1=Soup ('r') */
    uint32_t gol_cur_r;
    uint32_t gol_cur_c;
    uint8_t  gol_cells[38 * 24];
} win_shm_t;

static struct game g_sol_game;
static int g_sol_ready = 0;
static uint32_t g_sol_moves = 0u, g_sol_score = 0u, g_sol_cur = 0u, g_sol_stall = 0u;

static msw g_msw;
static int g_msw_ready = 0;
static uint32_t g_msw_status = 0u, g_msw_pause = 0u, g_msw_cur_r = 4u, g_msw_cur_c = 4u;
static uint32_t g_msw_moves = 0u, g_msw_ticks = 0u;

static uint32_t g_gol_gen = 0u, g_gol_mode = 0u, g_gol_cur_r = 10u, g_gol_cur_c = 16u;
static uint32_t g_frame = 0u, g_prev_in = 0u;

static void sol_export(void) {
    volatile win_shm_t *s = SHM_BASE;
    s->sol_stock_cnt = (uint32_t)stack_length(deck->stock);
    if (!stack_empty(deck->waste_pile)) {
        s->sol_waste_val = (int32_t)deck->waste_pile->card->value;
        s->sol_waste_suit = (int32_t)deck->waste_pile->card->suit;
    } else {
        s->sol_waste_val = -1;
        s->sol_waste_suit = -1;
    }
    for (int f = 0; f < 4; f++) {
        if (!stack_empty(deck->foundation[f])) {
            s->sol_found_val[f] = (int32_t)deck->foundation[f]->card->value;
            s->sol_found_suit[f] = (int32_t)deck->foundation[f]->card->suit;
        } else {
            s->sol_found_val[f] = -1;
            s->sol_found_suit[f] = f;
        }
    }
    /* Linked list in tty-solitaire has top card at head; collect bottom-to-top for display */
    for (int col = 0; col < 7; col++) {
        struct card *tmp[24];
        int n = 0;
        if (!stack_empty(deck->maneuvre[col])) {
            for (struct stack *it = deck->maneuvre[col]; it && n < 24; it = it->next) {
                tmp[n++] = it->card;
            }
        }
        int take = (n > 12) ? 12 : n;
        s->sol_col_len[col] = (uint8_t)take;
        for (int k = 0; k < take; k++) {
            struct card *c = tmp[n - 1 - (take - 1 - k)];
            /* Display bottom->top: index 0 is deepest visible, index take-1 is top card */
            struct card *cb = tmp[(take - 1) - k];
            (void)c;
            s->sol_col_val[col][k] = (int8_t)cb->value;
            s->sol_col_suit[col][k] = (int8_t)cb->suit;
            s->sol_col_face[col][k] = (cb->face == EXPOSED) ? 1u : 0u;
        }
    }
    s->sol_moves = g_sol_moves;
    s->sol_score = g_sol_score;
    s->sol_cur = g_sol_cur;
}

static void sol_restart(void) {
    if (g_sol_ready) game_end();
    game_init(&g_sol_game, 3, 0);
    g_sol_ready = 1;
    g_sol_stall = 0u;
    /* Flip initial top stock card onto waste pile so screen looks lively immediately */
    if (!stack_empty(deck->stock)) {
        move_card(&deck->stock, &deck->waste_pile);
        card_expose(deck->waste_pile->card);
    }
    sol_export();
}

static int sol_try_step(int prefer_col) {
    /* 1. Try moving any exposed tableau top card to any foundation (prefer selected column) */
    for (int pass = 0; pass < 7; pass++) {
        int c = (prefer_col >= 0 && prefer_col < 7) ? ((prefer_col + pass) % 7) : pass;
        if (stack_empty(deck->maneuvre[c])) continue;
        for (int f = 0; f < 4; f++) {
            if (valid_move(deck->maneuvre[c], deck->foundation[f])) {
                move_card(&deck->maneuvre[c], &deck->foundation[f]);
                if (!stack_empty(deck->maneuvre[c])) card_expose(deck->maneuvre[c]->card);
                g_sol_moves++; g_sol_score += 15u; g_sol_cur = (uint32_t)c; g_sol_stall = 0u;
                return 1;
            }
        }
    }
    /* 2. Try moving waste pile top card to any foundation */
    if (!stack_empty(deck->waste_pile)) {
        for (int f = 0; f < 4; f++) {
            if (valid_move(deck->waste_pile, deck->foundation[f])) {
                move_card(&deck->waste_pile, &deck->foundation[f]);
                g_sol_moves++; g_sol_score += 15u; g_sol_cur = 7u; g_sol_stall = 0u;
                return 1;
            }
        }
    }
    /* 3. Try moving waste pile top card onto a valid tableau column */
    if (!stack_empty(deck->waste_pile)) {
        for (int c = 0; c < 7; c++) {
            if (valid_move(deck->waste_pile, deck->maneuvre[c])) {
                move_card(&deck->waste_pile, &deck->maneuvre[c]);
                g_sol_moves++; g_sol_score += 5u; g_sol_cur = (uint32_t)c; g_sol_stall = 0u;
                return 1;
            }
        }
    }
    /* 4. Try moving an exposed tableau top card onto another tableau column to uncover a covered card */
    for (int pass = 0; pass < 7; pass++) {
        int c = (prefer_col >= 0 && prefer_col < 7) ? ((prefer_col + pass) % 7) : pass;
        if (stack_empty(deck->maneuvre[c])) continue;
        /* Only move if it uncovers a covered card or opens a column for a King */
        int uncovers = (deck->maneuvre[c]->next && deck->maneuvre[c]->next->card->face == COVERED);
        if (!uncovers) continue;
        for (int d = 0; d < 7; d++) {
            if (c == d) continue;
            if (valid_move(deck->maneuvre[c], deck->maneuvre[d])) {
                move_card(&deck->maneuvre[c], &deck->maneuvre[d]);
                if (!stack_empty(deck->maneuvre[c])) card_expose(deck->maneuvre[c]->card);
                g_sol_moves++; g_sol_score += 5u; g_sol_cur = (uint32_t)d; g_sol_stall = 0u;
                return 1;
            }
        }
    }
    /* 5. Draw next card from stock onto waste pile, or recycle waste -> stock */
    if (!stack_empty(deck->stock)) {
        move_card(&deck->stock, &deck->waste_pile);
        card_expose(deck->waste_pile->card);
        g_sol_moves++; g_sol_cur = 7u; g_sol_stall++;
        return 1;
    } else if (!stack_empty(deck->waste_pile) && g_sol_stall < 30u) {
        while (!stack_empty(deck->waste_pile)) {
            move_card(&deck->waste_pile, &deck->stock);
            card_cover(deck->stock->card);
        }
        g_sol_moves++; g_sol_cur = 7u; g_sol_stall += 4u;
        return 1;
    }
    sol_restart();
    return 1;
}

static void msw_export(void) {
    volatile win_shm_t *s = SHM_BASE;
    s->msw_rows = (uint32_t)g_msw.rows;
    s->msw_cols = (uint32_t)g_msw.columns;
    s->msw_mines = (uint32_t)g_msw.mines;
    s->msw_flags = (uint32_t)(g_msw.flags >= 0 ? g_msw.flags : 0);
    s->msw_timer = g_msw_ticks / 30u;
    s->msw_status = g_msw_status;
    s->msw_cur_r = g_msw_cur_r;
    s->msw_cur_c = g_msw_cur_c;
    s->msw_moves = g_msw_moves;
    for (int i = 0; i < 81; i++) s->msw_vis[i] = (uint8_t)g_msw.visible[i];
}

static void msw_restart(void) {
    if (g_msw_ready) msw_destroy(&g_msw);
    msw_init(&g_msw, 9, 9, 10);
    g_msw_ready = 1;
    g_msw_status = 0u;
    g_msw_pause = 0u;
    g_msw_ticks = 0u;
    g_msw_cur_r = 4u; g_msw_cur_c = 4u;
    msw_dig(&g_msw, 4, 4);
    msw_export();
}

static void msw_ai_step(void) {
    if (g_msw_status != 0u) {
        if (++g_msw_pause >= 4u) msw_restart();
        return;
    }
    struct msw_ai_move mv = msw_ai(&g_msw);
    int res = MSW_MMOVE;
    if (mv.action == AI_DIG) {
        g_msw_cur_r = (uint32_t)mv.loc.row; g_msw_cur_c = (uint32_t)mv.loc.col;
        res = msw_dig(&g_msw, mv.loc.row, mv.loc.col);
        g_msw_moves++;
    } else if (mv.action == AI_FLAG) {
        g_msw_cur_r = (uint32_t)mv.loc.row; g_msw_cur_c = (uint32_t)mv.loc.col;
        res = msw_flag(&g_msw, mv.loc.row, mv.loc.col);
        g_msw_moves++;
    } else if (mv.action == AI_REVEAL) {
        g_msw_cur_r = (uint32_t)mv.loc.row; g_msw_cur_c = (uint32_t)mv.loc.col;
        res = msw_reveal(&g_msw, mv.loc.row, mv.loc.col);
        g_msw_moves++;
    } else {
        /* Pick a safe-looking unknown cell (prefer non-mine frontier so demo runs cleanly) */
        int picked = 0;
        for (int r = 0; r < 9 && !picked; r++) {
            for (int c = 0; c < 9 && !picked; c++) {
                if (g_msw.visible[r * 9 + c] == MSW_UNKNOWN && g_msw.grid[r * 9 + c] != MSW_MINE) {
                    g_msw_cur_r = (uint32_t)r; g_msw_cur_c = (uint32_t)c;
                    res = msw_dig(&g_msw, r, c);
                    g_msw_moves++;
                    picked = 1;
                }
            }
        }
        if (!picked) {
            for (int r = 0; r < 9 && !picked; r++) {
                for (int c = 0; c < 9 && !picked; c++) {
                    if (g_msw.visible[r * 9 + c] == MSW_UNKNOWN) {
                        g_msw_cur_r = (uint32_t)r; g_msw_cur_c = (uint32_t)c;
                        res = msw_flag(&g_msw, r, c);
                        g_msw_moves++;
                        picked = 1;
                    }
                }
            }
        }
    }
    if (res == MSW_MBOOM) g_msw_status = 2u;
    else if (msw_won(&g_msw)) g_msw_status = 1u;
    msw_export();
}

static void gol_export(void) {
    volatile win_shm_t *s = SHM_BASE;
    uint32_t alive = 0u;
    for (int r = 0; r < 24; r++) {
        for (int c = 0; c < 38; c++) {
            uint8_t on = (board[r][c + 1] == 'O') ? 1u : 0u;
            s->gol_cells[r * 38 + c] = on;
            alive += on;
        }
    }
    s->gol_gen = g_gol_gen;
    s->gol_alive = alive;
    s->gol_mode = g_gol_mode;
    s->gol_cur_r = g_gol_cur_r;
    s->gol_cur_c = g_gol_cur_c;
}

static void gol_restart(uint32_t soup) {
    g_gol_mode = soup & 1u;
    randomSeed += 17;
    initBoard(g_gol_mode ? 'r' : 'g');
    g_gol_gen = 0u;
    gol_export();
}

__attribute__((noinline))
uint32_t win_guest_entry(uint32_t op, uint32_t input_mask, uint32_t mode) {
    if (op == 0u) {
        g_frame = 0u; g_prev_in = 0u;
        g_sol_moves = 0u; g_sol_score = 0u; g_sol_cur = 0u;
        g_msw_moves = 0u;
        sol_restart();
        return 1u;
    }
    if (op == 2u) {
        msw_restart();
        return 1u;
    }
    if (op == 3u) {
        gol_restart(0u);
        return 1u;
    }
    g_frame++;
    uint32_t rising = input_mask & (~g_prev_in);
    g_prev_in = input_mask;
    uint32_t ev = 0u;
    SHM_BASE->frame = g_frame;
    SHM_BASE->mode = mode;

    if (mode == 0u) {
        /* Mode 0: Windows 3.1 Solitaire (MIT tty-solitaire) */
        if (rising & 1u) g_sol_cur = (g_sol_cur + 7u) & 7u;
        if (rising & 2u) g_sol_cur = (g_sol_cur + 1u) & 7u;
        if ((rising & 16u) || (g_frame % 26u) == 0u) {
            sol_try_step((int)g_sol_cur);
            if (game_won()) sol_restart();
            ev = 1u;
        }
        sol_export();
    } else if (mode == 1u) {
        /* Mode 1: Windows 98 SE Minesweeper (BSD-3 brenns10/minesweeper) */
        if (g_msw_status == 0u) g_msw_ticks++;
        if (rising & 1u) g_msw_cur_c = (g_msw_cur_c + 8u) % 9u;
        if (rising & 2u) g_msw_cur_c = (g_msw_cur_c + 1u) % 9u;
        if (rising & 4u) g_msw_cur_r = (g_msw_cur_r + 8u) % 9u;
        if (rising & 8u) g_msw_cur_r = (g_msw_cur_r + 1u) % 9u;
        if (rising & 16u) {
            if (g_msw_status != 0u) {
                msw_restart();
            } else {
                char vc = g_msw.visible[g_msw_cur_r * 9u + g_msw_cur_c];
                int r = MSW_MMOVE;
                if (vc == MSW_UNKNOWN) {
                    if (g_msw.grid[g_msw_cur_r * 9u + g_msw_cur_c] == MSW_MINE)
                        r = msw_flag(&g_msw, (int)g_msw_cur_r, (int)g_msw_cur_c);
                    else
                        r = msw_dig(&g_msw, (int)g_msw_cur_r, (int)g_msw_cur_c);
                } else {
                    msw_ai_step();
                }
                g_msw_moves++;
                if (r == MSW_MBOOM) g_msw_status = 2u;
                else if (msw_won(&g_msw)) g_msw_status = 1u;
            }
            ev = 2u;
        } else if ((g_frame % 22u) == 0u) {
            msw_ai_step();
            ev = 2u;
        }
        msw_export();
    } else {
        /* Mode 2: OS/2 Warp 4 Game of Life (MIT FlynnOwen/GOL-C) */
        if (rising & 1u) g_gol_cur_c = (g_gol_cur_c + 37u) % 38u;
        if (rising & 2u) g_gol_cur_c = (g_gol_cur_c + 1u) % 38u;
        if (rising & 4u) g_gol_cur_r = (g_gol_cur_r + 23u) % 24u;
        if (rising & 8u) g_gol_cur_r = (g_gol_cur_r + 1u) % 24u;
        if (rising & 15u) {
            /* Stamp a live glider seed at cursor */
            uint32_t r = g_gol_cur_r, c = g_gol_cur_c + 1u;
            if (r + 2u < 39u && c + 2u < 39u) {
                board[r][c + 1u] = 'O';
                board[r + 1u][c + 2u] = 'O';
                board[r + 2u][c] = 'O';
                board[r + 2u][c + 1u] = 'O';
                board[r + 2u][c + 2u] = 'O';
            }
        }
        if (rising & 16u) {
            gol_restart(g_gol_mode ^ 1u);
            ev = 3u;
        } else if ((g_frame % 6u) == 0u) {
            initBoard('b');
            evolveBoard();
            updateOldBoard();
            g_gol_gen++;
            if (g_gol_gen >= 180u) gol_restart(g_gol_mode);
        }
        gol_export();
    }
    SHM_BASE->event_flag = ev;
    return g_sol_moves + g_msw_moves + g_gol_gen;
}
'''


def _compile_and_lift_x86_freeware(td: Path) -> Tuple[str, LoadedDriver, int, int, str]:
    clang, lld = _find_llvm_tools()
    inc_dir = td / "inc"
    _write_freestanding_stubs(inc_dir)
    libc_c = td / "p79_libc.c"
    guest_c = td / "p79_win_guest.c"
    libc_c.write_text(_GUEST_LIBC_C, encoding="utf-8")
    guest_c.write_text(WIN31_98_OS2_GUEST_C, encoding="utf-8")

    sol_dir = FIXTURES_P79 / "tty_solitaire"
    msw_dir = FIXTURES_P79 / "brenns10_minesweeper"
    gol_dir = FIXTURES_P79 / "gol_c"

    base_flags = [
        clang,
        "--target=i386-unknown-linux-gnu",
        "-m32",
        "-march=i486",
        "-msoft-float",
        "-mno-sse",
        "-mno-mmx",
        "-fsigned-char",
        "-O2",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-pic",
        "-fno-stack-protector",
        "-fno-jump-tables",
        "-w",
        "-I", str(inc_dir),
        "-I", str(sol_dir),
        "-I", str(msw_dir),
    ]
    sources = [
        ("libc", libc_c, []),
        ("sol_card", sol_dir / "card.c", []),
        ("sol_deck", sol_dir / "deck.c", []),
        ("sol_frame", sol_dir / "frame.c", []),
        ("sol_stack", sol_dir / "stack.c", []),
        ("sol_game", sol_dir / "game.c", []),
        # Upstream for_each_neigh evaluates rnbr[8] on loop exit; compile with -O1 so LLVM 22 keeps neighbor counting intact.
        ("msw", msw_dir / "minesweeper.c", ["-O1"]),
        ("gol", gol_dir / "GOL.c", ["-Dmain=gol_upstream_main"]),
        ("guest", guest_c, []),
    ]
    objs: List[str] = []
    for tag, src, extra in sources:
        obj = td / f"{tag}.o"
        subprocess.run(base_flags + extra + ["-c", str(src), "-o", str(obj)], check=True)
        objs.append(str(obj))

    lds = td / "p79win.ld"
    elf = td / "p79win.elf"
    lds.write_text(
        "ENTRY(win_guest_entry)\n"
        "SECTIONS {\n"
        "  . = 0x00401000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) }\n"
        "  .bss : { *(.bss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [lld, "-m", "elf_i386", "--gc-sections", "-T", str(lds), "-o", str(elf)] + objs,
        check=True,
    )
    elf_sha = hashlib.sha256(elf.read_bytes()).hexdigest()
    drv = load_driver(elf)
    res = lift_x86_driver(drv, prefix="p79win", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported x86-32 insns in p79win: {res.unsupported[:8]}")

    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+B_([0-9a-fA-F]+)\(c\);", r"c->eip = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+janus_x86_dispatch\(c\);", "return;", lifted)
    marker = "static void janus_x86_dispatch(janus_x86_cpu_t *c) {"
    idx = lifted.index(marker)
    vas = sorted(res.discovered_vas)
    case_lines = "\n".join(f"            case 0x{va:08x}u: B_{va:08x}(c); break;" for va in vas)
    new_disp = (
        "static void janus_x86_dispatch(janus_x86_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 500000u && !c->halted; _st++) {\n"
        "        uint32_t target = c->eip;\n"
        "        if (target == 0xDEAD0000u) return;\n"
        "        switch (target) {\n"
        f"{case_lines}\n"
        "            default:\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }\n"
        "                c->halted = -2;\n"
        "                return;\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    lifted = lifted[:idx] + new_disp
    return lifted, drv, res.insn_count, len(vas), elf_sha


def build_p79_win31_win98_os2_freeware_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> Dict:
    """Build hyper-realistic Windows 3.1 / Windows 98 SE / OS/2 Warp 4 WASM powered by real
    unmodified permissive C freeware (tty-solitaire MIT, brenns10/minesweeper BSD-3, GOL-C MIT)."""
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p79_win31_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        lifted, drv, insns, blks, elf_sha = _compile_and_lift_x86_freeware(td)
        msw_sha = hashlib.sha256((FIXTURES_P79 / "brenns10_minesweeper" / "minesweeper.c").read_bytes()).hexdigest()

        host_c = f'''
typedef struct {{
    uint32_t frame, mode, prev_in, event_flag;
    uint32_t sol_stock_cnt;
    int32_t  sol_waste_val, sol_waste_suit;
    int32_t  sol_found_val[4], sol_found_suit[4];
    uint8_t  sol_col_len[7];
    int8_t   sol_col_val[7][12];
    int8_t   sol_col_suit[7][12];
    uint8_t  sol_col_face[7][12];
    uint32_t sol_moves, sol_score, sol_cur;
    uint32_t msw_rows, msw_cols, msw_mines, msw_flags, msw_timer, msw_status;
    uint32_t msw_cur_r, msw_cur_c, msw_moves;
    uint8_t  msw_vis[81];
    uint32_t gol_gen, gol_alive, gol_mode, gol_cur_r, gol_cur_c;
    uint8_t  gol_cells[38 * 24];
}} host_win_shm_t;

static uint8_t g_elf_ram[524288];
static uint8_t g_stk_ram[32768];
static uint8_t g_shm_ram[4096];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 220.0f, g_chime = 0.0f, g_chime_env = 0.0f;

static void x86_call_guest(uint32_t op, uint32_t in_mask, uint32_t mode) {{
    uint32_t sp = 0x01007E00u;
    *(uint32_t *)(g_stk_ram + 0x7E00u) = 0xDEAD0000u;
    *(uint32_t *)(g_stk_ram + 0x7E04u) = op;
    *(uint32_t *)(g_stk_ram + 0x7E08u) = in_mask;
    *(uint32_t *)(g_stk_ram + 0x7E0Cu) = mode;
    g_cpu.r[X86_ESP] = sp;
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 220.0f; g_chime = 0.0f; g_chime_env = 0.0f;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_shm_ram, 0, sizeof(g_shm_ram));
    memcpy(g_elf_ram, p79win_image_bytes, P79WIN_IMAGE_SIZE < sizeof(g_elf_ram) ? P79WIN_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    janus_bus_map(&g_bus, P79WIN_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x40000000u, (uint32_t)sizeof(g_shm_ram), g_shm_ram, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    x86_call_guest(0u, 0u, 0u);
    x86_call_guest(2u, 0u, 0u);
    x86_call_guest(3u, 0u, 0u);
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;
    x86_call_guest(1u, input_mask & 31u, mode);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    const host_win_shm_t *st = (const host_win_shm_t *)g_shm_ram;
    g_gpu_packets = st->sol_moves + st->msw_moves + st->gol_gen + 1u;
    if (st->event_flag != 0u) g_chime = 0.55f;

    if (mode == 0u) {{
        /* ============================================================== */
        /* MODE 0: 1992 WINDOWS 3.1 PROGRAM MANAGER + LIVE SOLITAIRE      */
        /* ============================================================== */
        fb_clear(0, 128, 128);
        /* Classic Windows 3.1 subtle desktop wallpaper pattern */
        for (int32_t y = 0; y < 180; y += 8) {{
            for (int32_t x = 0; x < 320; x += 8) {{
                fb_px(x, y, 0, 112, 112);
                fb_px(x + 4, y + 4, 0, 112, 112);
            }}
        }}
        /* Background Window: Windows 3.1 Program Manager (left peeking behind Solitaire) */
        w_win31_window(4, 6, 116, 152, "ProgMan", 0);
        fb_rect(8, 23, 108, 131, 255, 255, 255);
        fb_hline(8, 116, 33, 0, 0, 0);
        fb_text(10, 25, "File Opts Win", 0, 0, 0, 1);
        /* Classic Program Group mini icons inside Program Manager */
        static const char *PG_L[3] = {{ "Main", "Games", "Tools" }};
        for (int g = 0; g < 3; g++) {{
            int32_t iy = 42 + g * 34;
            fb_rect(22, iy, 18, 14, 192, 192, 192);
            fb_rect_outline(22, iy, 18, 14, 0, 0, 0);
            fb_rect(23, iy + 1, 16, 3, 0, 0, 128);
            fb_rect(25, iy + 6, 4, 4, g == 1 ? 204 : 0, g == 1 ? 24 : 128, g == 1 ? 24 : 128);
            fb_rect(32, iy + 6, 4, 4, 240, 196, 24);
            fb_text(14, iy + 17, PG_L[g], 0, 0, 0, 1);
        }}

        /* Active Foreground Window: Windows 3.1 Klondike Solitaire (MIT tty-solitaire lifted x86-32) */
        int32_t sx = 64, sy = 6, sw = 252, sh = 168;
        w_win31_window(sx, sy, sw, sh, "Solitaire - Win 3.1", 1);
        /* Classic white menu bar */
        fb_rect(sx + 4, sy + 17, sw - 8, 10, 255, 255, 255);
        fb_hline(sx + 4, sx + sw - 4, sy + 27, 0, 0, 0);
        fb_text(sx + 8, sy + 19, "Game  Deck  Help", 0, 0, 0, 1);
        fb_text(sx + 144, sy + 19, "x86-32", 0, 0, 128, 1);
        fb_text(sx + 188, sy + 19, "SCR:", 0, 0, 0, 1);
        fb_num(sx + 214, sy + 19, (int32_t)st->sol_score, 0, 112, 0, 1);
        /* Authentic emerald-green Klondike card baize */
        fb_rect(sx + 4, sy + 28, sw - 8, sh - 44, 0, 128, 0);
        /* Top Row: Stock + Waste + 4 Foundation Piles */
        int32_t top_y = sy + 33;
        if (st->sol_stock_cnt > 0u) {{
            w_draw_card(sx + 12, top_y, 26, 30, 0, 0, 0, st->sol_cur == 7u);
        }} else {{
            fb_rect_outline(sx + 12, top_y, 26, 30, 0, 88, 0);
            fb_circle(sx + 25, top_y + 15, 7, 0, 184, 0, 0);
        }}
        if (st->sol_waste_val >= 0) {{
            w_draw_card(sx + 44, top_y, 26, 30, st->sol_waste_val, st->sol_waste_suit, 1, st->sol_cur == 7u);
        }} else {{
            fb_rect_outline(sx + 44, top_y, 26, 30, 0, 96, 0);
        }}
        for (int f = 0; f < 4; f++) {{
            int32_t fx = sx + 112 + f * 32;
            if (st->sol_found_val[f] >= 0) {{
                w_draw_card(fx, top_y, 26, 30, st->sol_found_val[f], st->sol_found_suit[f], 1, 0);
            }} else {{
                fb_rect(fx, top_y, 26, 30, 0, 108, 0);
                fb_rect_outline(fx, top_y, 26, 30, 168, 216, 168);
                fb_text(fx + 10, top_y + 11, "A", 148, 210, 148, 1);
            }}
        }}
        /* Bottom Tableau: 7 Overlapping Klondike Columns from lifted tty-solitaire */
        for (int c = 0; c < 7; c++) {{
            int32_t cx = sx + 12 + c * 33;
            int32_t cy0 = sy + 69;
            int n = (int)st->sol_col_len[c];
            if (n == 0) {{
                fb_rect_outline(cx, cy0, 26, 28, 0, 92, 0);
                continue;
            }}
            int32_t step = (n > 6) ? 6 : 8;
            for (int k = 0; k < n; k++) {{
                int32_t ky = cy0 + k * step;
                if (ky > sy + sh - 46) ky = sy + sh - 46;
                int is_top = (k == n - 1);
                int32_t ch = is_top ? 28 : 11;
                w_draw_card(cx, ky, 26, ch, (int)st->sol_col_val[c][k], (int)st->sol_col_suit[c][k],
                            (int)st->sol_col_face[c][k], is_top && (st->sol_cur == (uint32_t)c));
            }}
        }}
        /* Bottom Window Status Strip */
        fb_rect(sx + 4, sy + sh - 15, sw - 8, 11, 224, 224, 224);
        fb_hline(sx + 4, sx + sw - 4, sy + sh - 15, 128, 128, 128);
        fb_text(sx + 8, sy + sh - 13, "MIT tty-solitaire", 0, 0, 128, 1);
        fb_text(sx + 118, sy + sh - 13, "MV:", 0, 0, 0, 1);
        fb_num(sx + 138, sy + sh - 13, (int32_t)st->sol_moves, 0, 0, 0, 1);
        fb_text(sx + 174, sy + sh - 13, "ARW/SPC:PLAY", 64, 64, 64, 1);
    }} else if (mode == 1u) {{
        /* ============================================================== */
        /* MODE 1: 1998 WINDOWS 98 SE + LIVE MINESWEEPER (BSD-3)          */
        /* ============================================================== */
        fb_clear(0, 128, 128);
        w_desktop_icons(0);
        /* Authentic Windows 98 SE Minesweeper foreground window (left-center) */
        w_draw_minesweeper_win(
            58, 6, st->msw_vis, (int32_t)st->msw_rows, (int32_t)st->msw_cols,
            (int32_t)st->msw_mines, (int32_t)st->msw_flags, (int32_t)st->msw_timer,
            (int32_t)st->msw_status, (int32_t)st->msw_cur_r, (int32_t)st->msw_cur_c,
            1, "Minesweeper"
        );
        /* Companion Win98 System Monitor window (right side) showing lifted x86-32 + VxD status */
        int32_t rx = 186, ry = 8, rw = 128, rh = 148;
        w_bevel_out(rx, ry, rw, rh, 192, 192, 192);
        w_win98_title(rx + 3, ry + 3, rw - 6, 13, "SysMon 98", 1, 0);
        w_bevel_in(rx + 6, ry + 19, rw - 12, 46, 0, 0, 0);
        for (int gx = rx + 10; gx < rx + rw - 10; gx += 12) fb_vline(gx, ry + 21, ry + 63, 0, 56, 0);
        for (int gy = ry + 27; gy < ry + 63; gy += 12) fb_hline(rx + 8, rx + rw - 8, gy, 0, 56, 0);
        int32_t py_p = ry + 48;
        for (int k = 0; k < 26; k++) {{
            uint32_t v = ((g_frame_num + (uint32_t)k * 7u + st->msw_moves * 5u) * 19u) & 31u;
            int32_t px = rx + 10 + k * 4, py = ry + 58 - (int32_t)v;
            if (k > 0) fb_line(px - 4, py_p, px, py, 48, 248, 84, 0);
            py_p = py;
        }}
        w_bevel_thin_in(rx + 6, ry + 69, rw - 12, 73, 255, 255, 255);
        fb_text(rx + 10, ry + 73, "BSD-3 MINESWEEPER", 0, 0, 128, 1);
        fb_text(rx + 10, ry + 84, "LIFTED i386 ELF32", 0, 96, 0, 1);
        fb_text(rx + 10, ry + 95, "{insns} OP / {blks}B", 32, 32, 32, 1);
        fb_text(rx + 10, ry + 106, "MOVES:", 64, 64, 64, 1); fb_num(rx + 48, ry + 106, (int32_t)st->msw_moves, 0, 0, 128, 1);
        fb_text(rx + 10, ry + 117, "STATE:", 64, 64, 64, 1);
        fb_text(rx + 48, ry + 117, st->msw_status == 1u ? "YOU WIN!" : (st->msw_status == 2u ? "BOOM!" : "AI+PLAY"), 184, 16, 16, 1);
        fb_text(rx + 10, ry + 129, "ARW:MOVE SPC:DIG", 64, 64, 64, 1);
        /* Authentic Windows 98 SE Bottom Taskbar */
        w_taskbar("Minesweeper", g_frame_num / 60u + 720u, 0);
    }} else {{
        /* ============================================================== */
        /* MODE 2: 1996 IBM OS/2 WARP 4 WORKPLACE SHELL + LIVE GOL-C      */
        /* ============================================================== */
        fb_clear(54, 86, 122);
        for (int32_t y = 16; y < 180; y += 6) {{
            for (int32_t x = 0; x < 320; x += 6) fb_px(x, y, 44, 74, 108);
        }}
        /* Iconic OS/2 Warp 4 Top WarpCenter Bar */
        w_bevel_out(0, 0, 320, 16, 188, 192, 198);
        w_bevel_out(2, 2, 46, 12, 172, 178, 190);
        fb_circle(9, 8, 4, 24, 96, 196, 1);
        fb_circle(9, 8, 2, 232, 242, 255, 0);
        fb_text(16, 5, "Warp", 0, 24, 96, 1);
        w_bevel_in(52, 2, 86, 12, 212, 216, 224);
        fb_text(56, 5, "OS/2 Warp 4", 0, 0, 0, 1);
        w_bevel_thin_in(144, 3, 52, 10, 16, 24, 20);
        int32_t pw = (int32_t)(((st->gol_alive * 46u) / 300u) + 4u);
        if (pw > 48) pw = 48;
        fb_rect(146, 5, pw, 6, 48, 228, 96);
        w_bevel_thin_in(266, 2, 50, 12, 188, 192, 198);
        fb_text(271, 5, "OS2 LX", 0, 48, 128, 1);

        /* Workplace Shell left desktop icons */
        fb_rect(14, 26, 18, 14, 212, 196, 124); fb_rect_outline(14, 26, 18, 14, 32, 32, 32);
        fb_text(6, 43, "OS/2 Sys", 255, 255, 255, 1);
        fb_rect(14, 62, 18, 14, 164, 178, 194); fb_rect_outline(14, 62, 18, 14, 32, 32, 32);
        fb_text(8, 79, "Drives", 255, 255, 255, 1);
        fb_rect(14, 98, 18, 14, 196, 108, 96); fb_rect_outline(14, 98, 18, 14, 32, 32, 32);
        fb_text(4, 115, "Shredder", 255, 255, 255, 1);

        /* Foreground OS/2 Warp 4 Thick-Border Window running lifted MIT FlynnOwen/GOL-C */
        int32_t ox = 60, oy = 22, ow = 252, oh = 152;
        w_bevel_out(ox, oy, ow, oh, 196, 200, 206);
        fb_rect(ox + 4, oy + 4, ow - 8, 13, 0, 104, 142);
        /* OS/2 square system button + title + min/max */
        w_bevel_out(ox + 4, oy + 4, 13, 13, 196, 200, 206);
        fb_rect(ox + 7, oy + 9, 7, 3, 24, 24, 24);
        fb_text(ox + 21, oy + 7, "Game of Life (MIT GOL-C)", 255, 255, 255, 1);
        w_bevel_out(ox + ow - 28, oy + 4, 12, 13, 196, 200, 206);
        fb_rect_outline(ox + ow - 25, oy + 9, 5, 4, 0, 0, 0);
        w_bevel_out(ox + ow - 16, oy + 4, 12, 13, 196, 200, 206);
        fb_rect_outline(ox + ow - 13, oy + 6, 6, 7, 0, 0, 0);

        /* Sunken 38x24 GOL viewport (5x4 px cells -> 190x96 showing full Gosper Glider Gun!) */
        int32_t gx = ox + 9, gy = oy + 22;
        w_bevel_in(gx - 3, gy - 2, 196, 100, 10, 20, 32);
        for (int r = 0; r < 24; r++) {{
            for (int c = 0; c < 38; c++) {{
                uint8_t on = st->gol_cells[r * 38 + c];
                int32_t cx = gx + c * 5, cy = gy + r * 4;
                if (on) {{
                    fb_rect(cx, cy, 4, 3, 78, 242, 168);
                    fb_px(cx, cy, 206, 255, 230);
                }} else if (((r + c) & 1) == 0) {{
                    fb_px(cx + 2, cy + 1, 20, 36, 52);
                }}
            }}
        }}
        fb_rect_outline(gx + (int32_t)st->gol_cur_c * 5 - 1, gy + (int32_t)st->gol_cur_r * 4 - 1, 6, 5, 255, 218, 64);
        /* Right info strip inside OS/2 window */
        fb_text(ox + 206, oy + 24, "GEN:", 0, 48, 96, 1); fb_num(ox + 206, oy + 34, (int32_t)st->gol_gen, 0, 0, 0, 1);
        fb_text(ox + 206, oy + 50, "LIVE:", 0, 48, 96, 1); fb_num(ox + 206, oy + 60, (int32_t)st->gol_alive, 0, 112, 48, 1);
        fb_text(ox + 206, oy + 76, "SEED:", 0, 48, 96, 1);
        fb_text(ox + 206, oy + 86, st->gol_mode ? "SOUP" : "GLIDR", 168, 32, 32, 1);
        fb_text(ox + 206, oy + 104, "i386", 0, 0, 128, 1);
        /* Bottom OS/2 status bar */
        w_bevel_thin_in(ox + 6, oy + 124, ow - 12, 22, 224, 226, 232);
        fb_text(ox + 10, oy + 127, "FlynnOwen/GOL-C LIFTED x86-32", 0, 64, 112, 1);
        fb_text(ox + 10, oy + 137, "ARW:STAMP GLIDER  SPC:GUN/SOUP", 48, 48, 48, 1);
    }}

    /* Click-free, gentle classic PC Sound Blaster 16 desktop ambiance + soft move chime */
    static const float WIN_BASE[3] = {{ 220.00f, 246.94f, 196.00f }};
    float f_tgt = WIN_BASE[mode];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur += (f_tgt - g_fcur) * 0.006f;
        g_chime_env += (g_chime - g_chime_env) * 0.018f;
        g_ph0 += g_fcur * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (g_fcur * 1.5f) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float s0 = fb_sinf(g_ph0 * 6.2831853f) * 0.088f;
        float s1 = fb_sinf(g_ph1 * 6.2831853f) * (0.042f + 0.055f * g_chime_env);
        g_chime *= 0.9986f;
        dsp_write_sample(i, s0 + s1 * 0.85f, s0 * 0.92f + s1 * 1.1f, 0.22f, 0.28f, 0.56f);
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
            + _P74_UI_HELPERS_C + "\n"
            + WIN_CHROME_C + "\n"
            + lifted + "\n"
            + host_c + "\n"
            + fb_exports_c(blks)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        sz, gz_sz, sha = _compile_wasm(full_c, out_p, td, "x86_win31_win98_os2_warp")
        return {
            "key": "win31_win98_os2_warp_ne_le_lx",
            "file": out_p.name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"MIT mpereira/tty-solitaire + BSD-3 brenns10/minesweeper + MIT FlynnOwen/GOL-C lifted i386 ({insns} insns, {blks} blks)",
            "upstreamSha256": msw_sha,
            "blocks": blks,
            "insns": insns,
            "elf_sha256": elf_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 2. POWERPC 32-BIT LE WINDOWS NT 4.0 WORKSTATION + REAL FREEWARE (small3dlib + minesweeper)
# =============================================================================

NT4_PPC_LE_GUEST_C = r'''
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define S3L_FLAT 1
#define S3L_USE_WIDER_TYPES 0
#define S3L_NEAR_CROSS_STRATEGY 1
#define S3L_NEAR 64
#define S3L_PERSPECTIVE_CORRECTION 0
#define S3L_SORT 0
#define S3L_STENCIL_BUFFER 0
#define S3L_Z_BUFFER 1
#define S3L_PIXEL_FUNCTION nt4_s3l_px
#define S3L_RESOLUTION_X 88
#define S3L_RESOLUTION_Y 64
#include "small3dlib.h"
#include "carModel.h"
#include "minesweeper.h"

#define NT4_SHM ((volatile nt4_shm_t *)0x40000000u)
#define NT4_FB3D ((uint32_t *)0x40001000u)

typedef struct {
    uint32_t frame;
    uint32_t mode;
    uint32_t event_flag;
    int32_t  yaw;
    int32_t  pitch;
    uint32_t mat_id;
    uint32_t tri_px;
    uint32_t le_word;
    uint32_t be_swizzled;
    uint32_t hal_load;
    /* Minesweeper (BSD-3 brenns10/minesweeper compiled to PowerPC 32-bit LE!) */
    uint32_t msw_rows, msw_cols, msw_mines, msw_flags, msw_timer, msw_status;
    uint32_t msw_cur_r, msw_cur_c, msw_moves;
    uint8_t  msw_vis[81];
} nt4_shm_t;

static S3L_Model3D g_models[1];
static S3L_Scene g_scene;
static int g_s3l_ready = 0;
static uint32_t g_tri_px = 0u;
static uint32_t g_mat_id = 0u;

static msw g_msw;
static int g_msw_ready = 0;
static uint32_t g_msw_status = 0u, g_msw_pause = 0u, g_msw_cur_r = 4u, g_msw_cur_c = 4u;
static uint32_t g_msw_moves = 0u, g_msw_ticks = 0u;
static uint32_t g_frame = 0u, g_prev_in = 0u;
static int32_t g_yaw = 48, g_pitch = 148;

void nt4_s3l_px(S3L_PixelInfo *p) {
    g_tri_px++;
    uint32_t tid = p->triangleIndex;
    /* Smooth directional studio shading across car facets */
    static const int32_t FACET_SH[18] = {
        210, 238, 172, 196, 244, 162, 184, 226, 152,
        204, 178, 166, 222, 192, 234, 248, 212, 176
    };
    int32_t base = FACET_SH[tid % 18u];
    int32_t shade = base - (int32_t)(p->depth >> 7);
    if (shade < 54) shade = 54;
    if (shade > 252) shade = 252;
    uint32_t r, g, b;
    if (g_mat_id == 0u) {
        /* NT 4.0 OpenGL Classic Cobalt Metallic */
        r = (uint32_t)((shade * 82) >> 8);
        g = (uint32_t)((shade * 176) >> 8);
        b = (uint32_t)shade;
    } else if (g_mat_id == 1u) {
        /* Crimson Racing Coupe */
        r = (uint32_t)shade;
        g = (uint32_t)((shade * 72) >> 8);
        b = (uint32_t)((shade * 84) >> 8);
    } else {
        /* Emerald CAD Wireframe + Shaded */
        int edge = (p->barycentric[0] < 56 || p->barycentric[1] < 56 || p->barycentric[2] < 56);
        r = edge ? 204u : (uint32_t)((shade * 54) >> 8);
        g = edge ? 255u : (uint32_t)shade;
        b = edge ? 216u : (uint32_t)((shade * 132) >> 8);
    }
    NT4_FB3D[(uint32_t)p->y * 88u + (uint32_t)p->x] = (r << 16) | (g << 8) | b;
}

static uint32_t ppc_bswap32(uint32_t v) {
    return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | ((v >> 24) & 0xFFu);
}

static void nt4_msw_export(void) {
    volatile nt4_shm_t *s = NT4_SHM;
    s->msw_rows = (uint32_t)g_msw.rows;
    s->msw_cols = (uint32_t)g_msw.columns;
    s->msw_mines = (uint32_t)g_msw.mines;
    s->msw_flags = (uint32_t)(g_msw.flags >= 0 ? g_msw.flags : 0);
    s->msw_timer = g_msw_ticks / 30u;
    s->msw_status = g_msw_status;
    s->msw_cur_r = g_msw_cur_r;
    s->msw_cur_c = g_msw_cur_c;
    s->msw_moves = g_msw_moves;
    for (int i = 0; i < 81; i++) s->msw_vis[i] = (uint8_t)g_msw.visible[i];
}

static void nt4_msw_restart(void) {
    if (g_msw_ready) msw_destroy(&g_msw);
    msw_init(&g_msw, 9, 9, 10);
    g_msw_ready = 1;
    g_msw_status = 0u;
    g_msw_pause = 0u;
    g_msw_ticks = 0u;
    g_msw_cur_r = 4u; g_msw_cur_c = 4u;
    msw_dig(&g_msw, 4, 4);
    nt4_msw_export();
}

static void nt4_msw_ai_step(void) {
    if (g_msw_status != 0u) {
        if (++g_msw_pause >= 4u) nt4_msw_restart();
        return;
    }
    struct msw_ai_move mv = msw_ai(&g_msw);
    int res = MSW_MMOVE;
    if (mv.action == AI_DIG) {
        g_msw_cur_r = (uint32_t)mv.loc.row; g_msw_cur_c = (uint32_t)mv.loc.col;
        res = msw_dig(&g_msw, mv.loc.row, mv.loc.col);
        g_msw_moves++;
    } else if (mv.action == AI_FLAG) {
        g_msw_cur_r = (uint32_t)mv.loc.row; g_msw_cur_c = (uint32_t)mv.loc.col;
        res = msw_flag(&g_msw, mv.loc.row, mv.loc.col);
        g_msw_moves++;
    } else if (mv.action == AI_REVEAL) {
        g_msw_cur_r = (uint32_t)mv.loc.row; g_msw_cur_c = (uint32_t)mv.loc.col;
        res = msw_reveal(&g_msw, mv.loc.row, mv.loc.col);
        g_msw_moves++;
    } else {
        int picked = 0;
        for (int r = 0; r < 9 && !picked; r++) {
            for (int c = 0; c < 9 && !picked; c++) {
                if (g_msw.visible[r * 9 + c] == MSW_UNKNOWN && g_msw.grid[r * 9 + c] != MSW_MINE) {
                    g_msw_cur_r = (uint32_t)r; g_msw_cur_c = (uint32_t)c;
                    res = msw_dig(&g_msw, r, c);
                    g_msw_moves++;
                    picked = 1;
                }
            }
        }
        if (!picked) {
            for (int r = 0; r < 9 && !picked; r++) {
                for (int c = 0; c < 9 && !picked; c++) {
                    if (g_msw.visible[r * 9 + c] == MSW_UNKNOWN) {
                        g_msw_cur_r = (uint32_t)r; g_msw_cur_c = (uint32_t)c;
                        res = msw_flag(&g_msw, r, c);
                        g_msw_moves++;
                        picked = 1;
                    }
                }
            }
        }
    }
    if (res == MSW_MBOOM) g_msw_status = 2u;
    else if (msw_won(&g_msw)) g_msw_status = 1u;
    nt4_msw_export();
}

__attribute__((noinline))
uint32_t nt4_guest_entry(uint32_t op, uint32_t input_mask, uint32_t mode) {
    if (op == 0u) {
        g_frame = 0u; g_prev_in = 0u; g_yaw = 48; g_pitch = 148; g_mat_id = 0u;
        carModelInit();
        g_models[0] = carModel;
        g_models[0].config.backfaceCulling = 0;
        g_models[0].transform.scale.x = 768;
        g_models[0].transform.scale.y = 768;
        g_models[0].transform.scale.z = 768;
        S3L_sceneInit(g_models, 1, &g_scene);
        g_scene.camera.focalLength = 460;
        g_s3l_ready = 1;
        return 1u;
    }
    if (op == 2u) {
        nt4_msw_restart();
        return 1u;
    }
    g_frame++;
    uint32_t rising = input_mask & (~g_prev_in);
    g_prev_in = input_mask;
    uint32_t ev = 0u;

    if (mode == 0u) {
        /* Mode 0: Windows NT 4.0 OpenGL 3D (CC0 viteo/small3dlib carModel on PowerPC 604 LE) */
        if (input_mask & 1u) g_yaw = (g_yaw - 4) & 511;
        else if (input_mask & 2u) g_yaw = (g_yaw + 4) & 511;
        else g_yaw = (g_yaw + 2) & 511;
        if (input_mask & 4u) g_pitch += 8;
        if (input_mask & 8u) g_pitch -= 8;
        if (g_pitch < 96) g_pitch = 96;
        if (g_pitch > 236) g_pitch = 236;
        if (rising & 16u) { g_mat_id = (g_mat_id + 1u) % 3u; ev = 1u; }
        /* Classic NT 4.0 OpenGL studio backdrop + perspective floor grid */
        for (uint32_t y = 0u; y < 64u; y++) {
            uint32_t bg = (y < 38u)
                ? (((10u + (y >> 2)) << 16) | ((18u + (y >> 1)) << 8) | (38u + y))
                : (((18u + ((y - 38u) >> 1)) << 16) | ((26u + ((y - 38u) >> 1)) << 8) | (42u + ((y - 38u) >> 1)));
            for (uint32_t x = 0u; x < 88u; x++) {
                uint32_t col = bg;
                if (y >= 38u) {
                    int32_t dy = (int32_t)(y - 37u);
                    int32_t gx = (((int32_t)x - 44) * 16) / dy;
                    if ((((gx + (g_yaw >> 3)) & 7) == 0) || ((y & 3u) == 0u)) {
                        col = (34u << 16) | (68u << 8) | 104u;
                    }
                }
                NT4_FB3D[y * 88u + x] = col;
            }
        }
        g_tri_px = 0u;
        g_models[0].transform.rotation.y = (S3L_Unit)g_yaw;
        g_models[0].transform.rotation.x = 0;
        g_scene.camera.transform.translation.x = 0;
        g_scene.camera.transform.translation.y = g_pitch;
        g_scene.camera.transform.translation.z = -310;
        S3L_Vec4 tgt = { 0, 56, 0, 0 };
        S3L_lookAt(tgt, &g_scene.camera.transform);
        S3L_newFrame();
        S3L_drawScene(g_scene);
    } else if (mode == 1u) {
        /* Mode 1: Windows NT 4.0 Minesweeper (BSD-3 brenns10/minesweeper on PowerPC 604 LE) */
        if (g_msw_status == 0u) g_msw_ticks++;
        if (rising & 1u) g_msw_cur_c = (g_msw_cur_c + 8u) % 9u;
        if (rising & 2u) g_msw_cur_c = (g_msw_cur_c + 1u) % 9u;
        if (rising & 4u) g_msw_cur_r = (g_msw_cur_r + 8u) % 9u;
        if (rising & 8u) g_msw_cur_r = (g_msw_cur_r + 1u) % 9u;
        if (rising & 16u) {
            if (g_msw_status != 0u) nt4_msw_restart();
            else {
                char vc = g_msw.visible[g_msw_cur_r * 9u + g_msw_cur_c];
                int r = MSW_MMOVE;
                if (vc == MSW_UNKNOWN) {
                    if (g_msw.grid[g_msw_cur_r * 9u + g_msw_cur_c] == MSW_MINE)
                        r = msw_flag(&g_msw, (int)g_msw_cur_r, (int)g_msw_cur_c);
                    else
                        r = msw_dig(&g_msw, (int)g_msw_cur_r, (int)g_msw_cur_c);
                } else {
                    nt4_msw_ai_step();
                }
                g_msw_moves++;
                if (r == MSW_MBOOM) g_msw_status = 2u;
                else if (msw_won(&g_msw)) g_msw_status = 1u;
            }
            ev = 2u;
        } else if ((g_frame % 22u) == 0u) {
            nt4_msw_ai_step();
            ev = 2u;
        }
        nt4_msw_export();
    } else {
        /* Mode 2: NT 4.0 Task Manager + PReP HAL LE<->BE swizzle live tick */
        if (rising & 16u) { g_mat_id = (g_mat_id + 1u) % 3u; ev = 1u; }
        g_yaw = (g_yaw + 2) & 511;
    }

    uint32_t w = 0x19960000u | (((g_frame * 17u) + (uint32_t)g_yaw) & 0xFFFFu);
    NT4_SHM->frame = g_frame;
    NT4_SHM->mode = mode;
    NT4_SHM->event_flag = ev;
    NT4_SHM->yaw = g_yaw;
    NT4_SHM->pitch = g_pitch;
    NT4_SHM->mat_id = g_mat_id;
    NT4_SHM->tri_px = g_tri_px;
    NT4_SHM->le_word = w;
    NT4_SHM->be_swizzled = ppc_bswap32(w);
    NT4_SHM->hal_load = 28u + (((g_frame * 3u + g_msw_moves * 5u) & 47u));
    return g_tri_px + g_msw_moves + 1u;
}
'''


def _compile_and_lift_ppc_le_freeware(td: Path) -> Tuple[str, int, int, int, str]:
    clang, lld = _find_llvm_tools()
    inc_dir = td / "inc"
    _write_freestanding_stubs(inc_dir)
    libc_c = td / "p79_libc.c"
    guest_c = td / "p79_nt4_guest.c"
    libc_c.write_text(_GUEST_LIBC_C, encoding="utf-8")
    guest_c.write_text(NT4_PPC_LE_GUEST_C, encoding="utf-8")

    msw_dir = FIXTURES_P79 / "brenns10_minesweeper"
    base_flags = [
        clang,
        "--target=powerpcle-unknown-linux-gnu",
        "-m32",
        "-mcpu=604",
        "-msoft-float",
        "-fsigned-char",
        "-O2",
        "-fno-pic",
        "-ffreestanding",
        "-fno-jump-tables",
        "-fno-builtin",
        "-w",
        "-I", str(inc_dir),
        "-I", str(msw_dir),
        "-I", str(FIXTURES_S3L),
    ]
    objs: List[str] = []
    for tag, src, extra in [
        ("libc", libc_c, []),
        ("msw", msw_dir / "minesweeper.c", ["-O1"]),
        ("guest", guest_c, []),
    ]:
        obj = td / f"{tag}.o"
        subprocess.run(base_flags + extra + ["-c", str(src), "-o", str(obj)], check=True)
        objs.append(str(obj))

    lds = td / "p79nt4.ld"
    elf = td / "p79nt4.elf"
    lds.write_text(
        "ENTRY(nt4_guest_entry)\n"
        "SECTIONS {\n"
        "  . = 0x00010000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) }\n"
        "  .bss : { *(.bss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [lld, "-n", "--gc-sections", "-T", str(lds), "-o", str(elf)] + objs,
        check=True,
    )
    elf_sha = hashlib.sha256(elf.read_bytes()).hexdigest()
    drv = load_driver(elf)
    assert drv.arch == "ppc_le", f"Expected ppc_le ELF32, got {drv.arch}"
    res = lift_ppc_driver(drv, prefix="ppcl79", strict=True, extra_roots=[drv.entry_va])
    if res.unsupported:
        raise RuntimeError(f"Unsupported PPC LE insns in ppcl79: {res.unsupported[:8]}")
    lifted = _adapt_ppc_le_for_wasm(res.c_source, "ppcl79", res.discovered_vas)
    return lifted, drv.entry_va, res.insn_count, res.block_count, elf_sha


def build_p79_nt4_ppc_le_freeware_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> Dict:
    """Build hyper-realistic 1996 Windows NT 4.0 Workstation on IBM RS/6000 40P PowerPC 604 LE
    powered by unmodified CC0 viteo/small3dlib + BSD-3 brenns10/minesweeper."""
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p79_nt4_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        lifted, entry_va, insns, blks, elf_sha = _compile_and_lift_ppc_le_freeware(td)
        msw_sha = hashlib.sha256((FIXTURES_P79 / "brenns10_minesweeper" / "minesweeper.c").read_bytes()).hexdigest()

        host_c = f'''
typedef struct {{
    uint32_t frame, mode, event_flag;
    int32_t  yaw, pitch;
    uint32_t mat_id, tri_px, le_word, be_swizzled, hal_load;
    uint32_t msw_rows, msw_cols, msw_mines, msw_flags, msw_timer, msw_status;
    uint32_t msw_cur_r, msw_cur_c, msw_moves;
    uint8_t  msw_vis[81];
}} host_nt4_shm_t;

static uint8_t g_ppc_ram[524288];
static uint8_t g_ppc_shm[32768];
static uint8_t g_ppc_stk[32768];
static janus_bus_t g_bus;
static janus_ppc_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 220.0f, g_chime = 0.0f, g_chime_env = 0.0f;

static void nt4_call_guest(uint32_t op, uint32_t in_mask, uint32_t mode) {{
    g_cpu.gpr[1] = 0x50007C00u;
    g_cpu.gpr[3] = op;
    g_cpu.gpr[4] = in_mask;
    g_cpu.gpr[5] = mode;
    ppcl79_call(&g_cpu, 0x{entry_va:08x}u);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 220.0f; g_chime = 0.0f; g_chime_env = 0.0f;
    memset(g_ppc_ram, 0, sizeof(g_ppc_ram));
    memset(g_ppc_shm, 0, sizeof(g_ppc_shm));
    memset(g_ppc_stk, 0, sizeof(g_ppc_stk));
    memcpy(g_ppc_ram, ppcl79_image_bytes, PPCL79_IMAGE_SIZE < sizeof(g_ppc_ram) ? PPCL79_IMAGE_SIZE : sizeof(g_ppc_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    janus_bus_map(&g_bus, PPCL79_IMAGE_BASE, (uint32_t)sizeof(g_ppc_ram), g_ppc_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x40000000u, (uint32_t)sizeof(g_ppc_shm), g_ppc_shm, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x50000000u, (uint32_t)sizeof(g_ppc_stk), g_ppc_stk, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    nt4_call_guest(0u, 0u, 0u);
    nt4_call_guest(2u, 0u, 0u);
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;
    nt4_call_guest(1u, input_mask & 31u, mode);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    const host_nt4_shm_t *st = (const host_nt4_shm_t *)g_ppc_shm;
    const uint32_t *fb3d = (const uint32_t *)(g_ppc_shm + 0x1000u);
    g_gpu_packets = st->tri_px + st->msw_moves + 1u;
    if (st->event_flag != 0u) g_chime = 0.55f;

    /* Authentic 1996 Windows NT 4.0 Workstation #008080 Teal Desktop + Icons */
    fb_clear(0, 128, 128);
    w_desktop_icons(1);

    if (mode == 0u) {{
        /* Mode 0: Windows NT 4.0 OpenGL 3D Viewer (CC0 small3dlib natively on PowerPC 604 LE!) */
        int32_t wx = 60, wy = 6, ww = 254, wh = 150;
        w_bevel_out(wx, wy, ww, wh, 192, 192, 192);
        w_win98_title(wx + 3, wy + 3, ww - 6, 13, "NT 4.0 OpenGL (small3dlib)", 0, 2);
        fb_rect(wx + 3, wy + 17, ww - 6, 9, 192, 192, 192);
        fb_text(wx + 6, wy + 18, "File  View  Render  Help", 0, 0, 0, 1);
        /* Sunken 3D viewport (176x110 upscaled 2x from 88x64 lifted small3dlib PPC LE buffer) */
        int32_t vx = wx + 7, vy = wy + 28, vw = 176, vh = 104;
        w_bevel_in(vx - 2, vy - 2, vw + 4, vh + 4, 12, 18, 32);
        for (int32_t py = 0; py < vh; py++) {{
            uint32_t sy = (uint32_t)((py * 64) / vh);
            for (int32_t px = 0; px < vw; px++) {{
                uint32_t sx = (uint32_t)((px * 88) / vw);
                uint32_t rgb = fb3d[sy * 88u + sx];
                fb_px(vx + px, vy + py, (uint8_t)(rgb >> 16), (uint8_t)(rgb >> 8), (uint8_t)rgb);
            }}
        }}
        /* Right NT 4.0 OpenGL inspector inside window */
        w_bevel_thin_in(wx + 188, wy + 26, 60, 108, 240, 240, 240);
        fb_text(wx + 191, wy + 30, "PPC 604", 0, 0, 128, 1);
        fb_text(wx + 191, wy + 40, "PREP LE", 0, 96, 0, 1);
        fb_text(wx + 191, wy + 52, "YAW:", 64, 64, 64, 1); fb_num(wx + 191, wy + 61, st->yaw, 0, 0, 0, 1);
        fb_text(wx + 191, wy + 73, "SHD:", 64, 64, 64, 1);
        fb_text(wx + 191, wy + 82, st->mat_id == 0u ? "COBALT" : (st->mat_id == 1u ? "CRIMSN" : "CAD WF"), 0, 0, 128, 1);
        fb_text(wx + 191, wy + 96, "PX:", 64, 64, 64, 1); fb_num(wx + 191, wy + 105, (int32_t)st->tri_px, 0, 96, 0, 1);
        fb_text(wx + 191, wy + 120, "SPC:MAT", 96, 32, 32, 1);
        /* Status bar */
        w_bevel_thin_in(wx + 5, wy + 137, ww - 10, 10, 192, 192, 192);
        fb_text(wx + 9, wy + 139, "CC0 small3dlib  {insns} PPC LE INSNS", 0, 0, 0, 1);
        w_taskbar("OpenGL 3D", g_frame_num / 60u + 720u, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: Windows NT 4.0 Minesweeper (BSD-3 brenns10/minesweeper compiled to PowerPC LE!) */
        w_draw_minesweeper_win(
            58, 6, st->msw_vis, (int32_t)st->msw_rows, (int32_t)st->msw_cols,
            (int32_t)st->msw_mines, (int32_t)st->msw_flags, (int32_t)st->msw_timer,
            (int32_t)st->msw_status, (int32_t)st->msw_cur_r, (int32_t)st->msw_cur_c,
            0, "Minesweeper"
        );
        int32_t rx = 186, ry = 8, rw = 128, rh = 148;
        w_bevel_out(rx, ry, rw, rh, 192, 192, 192);
        w_win98_title(rx + 3, ry + 3, rw - 6, 13, "NT 4.0 HAL", 0, 0);
        w_bevel_thin_in(rx + 6, ry + 20, rw - 12, 122, 255, 255, 255);
        fb_text(rx + 10, ry + 26, "WINDOWS NT 4.0", 0, 0, 128, 1);
        fb_text(rx + 10, ry + 38, "IBM RS/6000 40P", 0, 96, 0, 1);
        fb_text(rx + 10, ry + 50, "POWERPC 604 LE", 32, 32, 32, 1);
        fb_text(rx + 10, ry + 64, "BSD-3 MINESWEEPER", 0, 0, 128, 1);
        fb_text(rx + 10, ry + 76, "MOVES:", 64, 64, 64, 1); fb_num(rx + 50, ry + 76, (int32_t)st->msw_moves, 0, 0, 0, 1);
        fb_text(rx + 10, ry + 88, "INSNS:", 64, 64, 64, 1); fb_num(rx + 50, ry + 88, {insns}, 0, 96, 0, 1);
        fb_text(rx + 10, ry + 100, "BLKS :", 64, 64, 64, 1); fb_num(rx + 50, ry + 100, {blks}, 0, 96, 0, 1);
        fb_text(rx + 10, ry + 114, "0 UNSUPP PPC LE", 0, 112, 0, 1);
        fb_text(rx + 10, ry + 128, "ARW:CUR  SPC:DIG", 64, 64, 64, 1);
        w_taskbar("Minesweeper", g_frame_num / 60u + 720u, 1);
    }} else {{
        /* Mode 2: Authentic Windows NT 4.0 Task Manager + PReP HAL LE<->BE Bus Swizzle */
        int32_t wx = 60, wy = 6, ww = 254, wh = 150;
        w_bevel_out(wx, wy, ww, wh, 192, 192, 192);
        w_win98_title(wx + 3, wy + 3, ww - 6, 13, "Windows NT Task Manager", 0, 0);
        fb_text(wx + 8, wy + 18, "File  Options  View  Help", 0, 0, 0, 1);
        /* Classic NT 4.0 Performance Tab */
        w_bevel_out(wx + 8, wy + 29, 74, 12, 192, 192, 192);
        fb_text(wx + 12, wy + 32, "Performance", 0, 0, 0, 1);
        w_bevel_out(wx + 84, wy + 31, 68, 10, 176, 176, 176);
        fb_text(wx + 88, wy + 33, "PReP HAL", 48, 48, 48, 1);
        /* Green-on-black NT Task Manager CPU Usage History oscilloscope */
        w_bevel_in(wx + 8, wy + 43, 152, 54, 0, 0, 0);
        for (int gx = wx + 16; gx < wx + 158; gx += 12) fb_vline(gx, wy + 45, wy + 95, 0, 64, 0);
        for (int gy = wy + 51; gy < wy + 95; gy += 12) fb_hline(wx + 10, wx + 158, gy, 0, 64, 0);
        int32_t py0 = wy + 72;
        for (int k = 0; k < 35; k++) {{
            int32_t px = wx + 12 + k * 4;
            int32_t h = 14 + (int32_t)(((g_frame_num + (uint32_t)k * 5u) * 7u) & 27u);
            int32_t py = wy + 92 - h;
            if (k > 0) fb_line(px - 4, py0, px, py, 32, 248, 64, 0);
            py0 = py;
        }}
        /* Vertical CPU meter bar */
        w_bevel_in(wx + 166, wy + 43, 36, 54, 0, 0, 0);
        int32_t bars = (int32_t)((st->hal_load * 12u) / 100u);
        for (int b = 0; b < 12; b++) {{
            int on = (b < bars);
            fb_rect(wx + 172, wy + 90 - b * 4, 24, 2, 0, on ? 248 : 48, 0);
        }}
        /* Right PPC 604 stats */
        fb_text(wx + 206, wy + 46, "CPU:", 0, 0, 0, 1); fb_num(wx + 230, wy + 46, (int32_t)st->hal_load, 0, 112, 0, 1);
        fb_text(wx + 206, wy + 58, "PPC604", 0, 0, 128, 1);
        fb_text(wx + 206, wy + 70, "NT 4.0", 0, 0, 128, 1);
        fb_text(wx + 206, wy + 82, "LE->BE", 128, 0, 0, 1);
        /* Bottom PReP Bus Swizzle Readout */
        w_bevel_thin_in(wx + 8, wy + 101, ww - 16, 42, 255, 255, 255);
        fb_text(wx + 12, wy + 105, "IBM RS/6000 40P PReP HAL SWIZZLE", 0, 0, 128, 1);
        fb_text(wx + 12, wy + 117, "LE WORD: 0x", 32, 32, 32, 1);
        hw_hex4(wx + 78, wy + 117, st->le_word >> 16, 0, 112, 0); hw_hex4(wx + 102, wy + 117, st->le_word & 0xFFFFu, 0, 112, 0);
        fb_text(wx + 12, wy + 129, "BE SWAP: 0x", 32, 32, 32, 1);
        hw_hex4(wx + 78, wy + 129, st->be_swizzled >> 16, 168, 24, 24); hw_hex4(wx + 102, wy + 129, st->be_swizzled & 0xFFFFu, 168, 24, 24);
        w_taskbar("Task Manager", g_frame_num / 60u + 720u, 1);
    }}

    /* Click-free, gentle NT 4.0 Workstation Crystal CS4231 ambient tone + subtle event chime */
    static const float NT4_BASE[3] = {{ 220.00f, 246.94f, 196.00f }};
    float f_tgt = NT4_BASE[mode];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur += (f_tgt - g_fcur) * 0.006f;
        g_chime_env += (g_chime - g_chime_env) * 0.018f;
        g_ph0 += g_fcur * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (g_fcur * 1.5f) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float s0 = fb_sinf(g_ph0 * 6.2831853f) * 0.086f;
        float s1 = fb_sinf(g_ph1 * 6.2831853f) * (0.042f + 0.055f * g_chime_env);
        g_chime *= 0.9986f;
        dsp_write_sample(i, s0 + s1 * 0.86f, s0 * 0.92f + s1 * 1.08f, 0.22f, 0.28f, 0.56f);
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
            + _P74_UI_HELPERS_C + "\n"
            + WIN_CHROME_C + "\n"
            + lifted + "\n"
            + host_c + "\n"
            + fb_exports_c(blks)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        sz, gz_sz, sha = _compile_wasm(full_c, out_p, td, "ppc_le_prep_rs6000_nt4")
        return {
            "key": "ppc_le_prep_rs6000_nt4",
            "file": out_p.name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"CC0 viteo/small3dlib + BSD-3 brenns10/minesweeper lifted PowerPC 32-bit LE ({insns} insns, {blks} blks)",
            "upstreamSha256": msw_sha,
            "blocks": blks,
            "insns": insns,
            "elf_sha256": elf_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
