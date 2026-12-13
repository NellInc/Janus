"""
JANUS-AOT PlayStation 4 (Orbis OS x86-64 + OpenGNM) & PlayStation 5 (Prospero x86-64 + RDNA2)
Zero-Import Hardened WebAssembly Builders.

100% clean-room, permissively licensed (MIT only), zero Sony firmware, BIOS, keys, or SDK code:
  1. PlayStation 4 Orbis OS (`x86_64_ps4_orbis_gnm_3d.wasm`):
     - Compiles unmodified clean-room MIT `PS4-OpenGNM/opengnm` (`commandbuffer.c`,
       `drawcommandbuffer.c`, `dataformat.c`, `error.c`, `helpers.c`, `pm4/types.c`,
       `pm4/error.c`, `pm4/decoder.c`; zero `hwinit_sequences.h`) + MIT Orbis 3D scene
       with upstream LLVM `--target=x86_64-scei-ps4 -march=btver2` (AMD Jaguar, ELFOSABI_FREEBSD).
     - Strictly lifts every x86-64/SSE instruction (`0 unsupported`, `--harden` 5/5 traps)
       and decodes the real AMD Sea Islands GCN PM4 Type-3 DrawCommandBuffer (`V#`/`C#`/`T#`,
       `PKT3_DRAW_INDEX_2`, `PKT3_EVENT_WRITE_EOP`) into live WebGL2.
  2. PlayStation 5 Prospero (`x86_64_ps5_prospero_rdna2_3d.wasm`):
     - Strictly lifts unmodified pre-built upstream MIT `badrrx/ProsperoCore/tests/interactive_homebrew_demo.elf`
       (`35,920 B`, `1,141` x86-64+SSE instructions, `69` blocks, `0 unsupported`, `--harden` 5/5 traps).
     - Bridges authentic FreeBSD/Prospero `0F 05` syscalls (`SYS_agc_submit`, `SYS_pad_*`,
       `SYS_audio_*`, `SYS_clock_gettime`, `SYS_write`), parses AMD PM4 Type-3 AGC DrawCommandBuffers,
       executes the guest's uploaded RDNA 2 (GFX10.3) binary Vertex Shader (`kHomebrewVS`) &
       validates its RDNA 2 Pixel Shader (`kHomebrewPS`) directly from `WC_GARLIC`, and exports
       WebGL2 geometry + 512x512 `T#` texture + live 48 kHz stereo PCM audio.
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .formats import load_driver
from .wasm_demo_builders import find_wasm_clang, split_lifted_x64_for_wasm
from .lift_x64 import lift_x64_driver
from .universal_hardening_and_raw_flash import harden_lifted_c


# =============================================================================
# Freestanding C headers for compiling unmodified MIT PS4-OpenGNM with
# upstream LLVM `--target=x86_64-scei-ps4 -march=btver2` (zero host/Sony libc)
# =============================================================================
_PS4_STDLIB_H = r"""#pragma once
#include <stddef.h>
#define EXIT_FAILURE 1
#define EXIT_SUCCESS 0
void *malloc(size_t n);
void *calloc(size_t nm, size_t sz);
void *realloc(void *p, size_t n);
void free(void *p);
void abort(void);
void exit(int code);
"""

_PS4_STDIO_H = r"""#pragma once
#include <stddef.h>
#include <stdarg.h>
typedef struct _FILE FILE;
extern FILE *stdout;
extern FILE *stderr;
int puts(const char *s);
int putc(int c, FILE *f);
int printf(const char *fmt, ...);
int vprintf(const char *fmt, va_list ap);
int fprintf(FILE *f, const char *fmt, ...);
int snprintf(char *s, size_t n, const char *fmt, ...);
int vsnprintf(char *s, size_t n, const char *fmt, va_list ap);
"""

_PS4_STRING_H = r"""#pragma once
#include <stddef.h>
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
int strcmp(const char *a, const char *b);
int strncmp(const char *a, const char *b, size_t n);
char *strncpy(char *dst, const char *src, size_t n);
size_t strspn(const char *s, const char *acc);
size_t strcspn(const char *s, const char *rej);
"""

_PS4_ASSERT_H = r"""#pragma once
#define assert(x) ((void)0)
"""

_PS4_INTTYPES_H = r"""#pragma once
#include <stdint.h>
#define PRIu32 "u"
#define PRIx32 "x"
#define PRIu64 "llu"
#define PRIx64 "llx"
"""


# =============================================================================
# MIT PlayStation 4 Orbis OS 3D Scene Driver (`x86_64-scei-ps4`, AMD Jaguar)
# Links unmodified clean-room MIT `PS4-OpenGNM/opengnm` objects and emits real
# AMD Sea Islands GCN PM4 Type-3 DrawCommandBuffers verified by `pm4DecodePacket`.
# =============================================================================
_PS4_ORBIS_GNM_SCENE_C = r"""/* MIT PlayStation 4 Orbis OS (x86_64-scei-ps4) 3D Scene using unmodified PS4-OpenGNM */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdarg.h>
#include <string.h>

#include "gnm_commandbuffer.h"
#include "gnm_drawcommandbuffer.h"
#include "gnm_buffer.h"
#include "gnm_texture.h"
#include "gnm_dataformat.h"
#include "gnmdriver.h"
#include "pm4/pm4.h"
#include "pm4/sid.h"

/* Authentic Orbis OS SHA-1 NID import tags (clean-room documentation, zero Sony code) */
__attribute__((section(".sce_nids"), used))
const char kOrbisNidImports[] =
    "SCE_NID:rTXw65xmLIA#libkernel#libkernel\0"
    "SCE_NID:L-Q3LEjIbgA#libkernel#libkernel\0"
    "SCE_NID:zwY0YV91TTI#libSceGnmDriver#libSceGnmDriver\0"
    "SCE_NID:b-o8cT2m1hM#libSceGnmDriver#libSceGnmDriver\0"
    "SCE_NID:Up36PTk687E#libSceVideoOut#libSceVideoOut\0"
    "SCE_NID:U46DbNjNSqg#libSceVideoOut#libSceVideoOut\0"
    "SCE_NID:hv1luiJrqQM#libScePad#libScePad\0"
    "SCE_NID:YndgXqQVV7c#libScePad#libScePad\0"
    "SCE_NID:Jf0m-T2p3oA#libSceAudioOut#libSceAudioOut\0";

/* Minimal freestanding C runtime hooks for linked PS4-OpenGNM objects */
typedef struct _FILE FILE;
static int g_dummy_file = 0;
FILE *stdout = (FILE *)&g_dummy_file;
FILE *stderr = (FILE *)&g_dummy_file;

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}
void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s) { for (size_t i = 0; i < n; i++) d[i] = s[i]; }
    else { for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1]; }
    return dst;
}
void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return dst;
}
int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *p = (const uint8_t *)a, *q = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) { if (p[i] != q[i]) return (int)p[i] - (int)q[i]; }
    return 0;
}
size_t strlen(const char *s) { size_t n = 0; while (s && s[n]) n++; return n; }
int puts(const char *s) { (void)s; return 0; }
int putc(int c, FILE *f) { (void)f; return c; }
int printf(const char *fmt, ...) { (void)fmt; return 0; }
int vprintf(const char *fmt, va_list ap) { (void)fmt; (void)ap; return 0; }
int fprintf(FILE *f, const char *fmt, ...) { (void)f; (void)fmt; return 0; }
int snprintf(char *s, size_t n, const char *fmt, ...) { if (s && n) s[0] = 0; (void)fmt; return 0; }
int vsnprintf(char *s, size_t n, const char *fmt, va_list ap) { if (s && n) s[0] = 0; (void)fmt; (void)ap; return 0; }
void abort(void) { for (;;) {} }
void exit(int code) { (void)code; for (;;) {} }
void *malloc(size_t n) { (void)n; return 0; }
void *calloc(size_t nm, size_t sz) { (void)nm; (void)sz; return 0; }
void *realloc(void *p, size_t n) { (void)p; (void)n; return 0; }
void free(void *p) { (void)p; }
size_t strspn(const char *s, const char *acc) { (void)s; (void)acc; return 0; }
size_t strcspn(const char *s, const char *rej) { (void)s; (void)rej; return 0; }

/* Clean-room AMD Sea Islands PM4 draw packet emitters invoked by unmodified drawcommandbuffer.c
   (zero firmware capture tables; standard documented AMD PKT3_DRAW_INDEX_2 / PKT3_DRAW_INDEX_AUTO) */
GnmGpuMode sceGnmGpuMode(void) { return GNM_GPU_BASE; }

int32_t sceGnmDriverDrawIndex(
    uint32_t *cmd, uint32_t numdwords, uint32_t indexcount,
    const void *indexaddr, SceGnmDrawFlags flags
) {
    if (!cmd || numdwords != 10u || !indexaddr) return GNM_ERROR_CMD_FAILED;
    uint64_t addr = (uint64_t)(uintptr_t)indexaddr;
    cmd[0] = PKT3(PKT3_DRAW_INDEX_2, 4u, flags.predication);
    cmd[1] = indexcount;
    cmd[2] = (uint32_t)(addr & 0xFFFFFFFFull);
    cmd[3] = (uint32_t)(addr >> 32);
    cmd[4] = indexcount;
    cmd[5] = 0x00000000u; /* DI_SRC_SEL_DMA */
    cmd[6] = PKT3(PKT3_NOP, 2u, 0u);
    cmd[7] = 0u;
    cmd[8] = 0u;
    cmd[9] = 0u;
    return GNM_ERROR_OK;
}

int32_t sceGnmDriverDrawIndexAuto(
    uint32_t *cmd, uint32_t numdwords, uint32_t indexcount, SceGnmDrawFlags flags
) {
    if (!cmd || numdwords != 7u) return GNM_ERROR_CMD_FAILED;
    cmd[0] = PKT3(PKT3_DRAW_INDEX_AUTO, 1u, flags.predication);
    cmd[1] = indexcount;
    cmd[2] = 0x00000002u; /* DI_SRC_SEL_AUTO_INDEX */
    cmd[3] = PKT3(PKT3_NOP, 2u, 0u);
    cmd[4] = 0u;
    cmd[5] = 0u;
    cmd[6] = 0u;
    return GNM_ERROR_OK;
}

/* Raw FreeBSD/Orbis OS x86-64 syscall trampoline (49 89 CA 0F 05) */
enum {
    SYS_ORBIS_WRITE      = 4,
    SYS_ORBIS_GNM_SUBMIT = 681,
    SYS_ORBIS_PAD_READ   = 683,
    SYS_ORBIS_AUDIO_OUT  = 684,
    SYS_ORBIS_VIDEO_FLIP = 690,
};

static inline int64_t orbis_syscall(
    uint64_t num, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4
) {
    int64_t ret = 0;
    register uint64_t r10_a asm("r10") = a4;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(num), "D"(a1), "S"(a2), "d"(a3), "r"(r10_a)
        : "rcx", "r11", "memory"
    );
    return ret;
}

typedef struct {
    float pos[4];
    float col[4];
    float uv[2];
    float nrm[2];
} Ps4Vertex; /* 48 bytes */

typedef struct {
    float mvp[16];
    float light[4];
    float params[4];
} Ps4Constants; /* 96 bytes */

typedef struct {
    uint32_t buttons;
    uint8_t lx, ly, rx, ry;
} Ps4Pad;

typedef struct {
    uint32_t initialized;
    uint32_t frame;
    uint32_t decoded_pm4_pkts;
    float yaw;
    float pitch;
    float cam_dist;
    float ph[5];
    float chime_ph;
    float chime_env;
} Ps4State;

static float ps4_sin(float x) {
    const float pi = 3.1415926535f, twopi = 6.2831853071f, halfpi = 1.5707963268f;
    while (x > pi) x -= twopi;
    while (x < -pi) x += twopi;
    if (x > halfpi) x = pi - x;
    else if (x < -halfpi) x = -pi - x;
    float x2 = x * x;
    return x * (1.0f - x2 / 6.0f + (x2 * x2) / 120.0f - (x2 * x2 * x2) / 5040.0f);
}
static float ps4_cos(float x) { return ps4_sin(x + 1.5707963267f); }

static void mat4_mul(float out[16], const float a[16], const float b[16]) {
    for (int c = 0; c < 4; c++) {
        for (int r = 0; r < 4; r++) {
            out[c * 4 + r] =
                a[0 * 4 + r] * b[c * 4 + 0] +
                a[1 * 4 + r] * b[c * 4 + 1] +
                a[2 * 4 + r] * b[c * 4 + 2] +
                a[3 * 4 + r] * b[c * 4 + 3];
        }
    }
}

/* Build PlayStation 4 3D Crystalline Octahedron + 4 Orbiting PS-Color Satellites + Floor Grid */
static uint32_t build_ps4_scene_mesh(Ps4Vertex *v, uint32_t *idx) {
    uint32_t vi = 0u, ii = 0u;

    /* Helper: emit lit triangle */
    #define EMIT_TRI(ax,ay,az, bx,by,bz, cx,cy,cz, r,g,b,a, u0,v0, u1,v1, u2,v2) do { \
        uint32_t base = vi; \
        v[vi].pos[0]=(ax); v[vi].pos[1]=(ay); v[vi].pos[2]=(az); v[vi].pos[3]=1.0f; \
        v[vi].col[0]=(r);  v[vi].col[1]=(g);  v[vi].col[2]=(b);  v[vi].col[3]=(a); \
        v[vi].uv[0]=(u0);  v[vi].uv[1]=(v0);  v[vi].nrm[0]=1.0f; v[vi].nrm[1]=0.0f; vi++; \
        v[vi].pos[0]=(bx); v[vi].pos[1]=(by); v[vi].pos[2]=(bz); v[vi].pos[3]=1.0f; \
        v[vi].col[0]=(r);  v[vi].col[1]=(g);  v[vi].col[2]=(b);  v[vi].col[3]=(a); \
        v[vi].uv[0]=(u1);  v[vi].uv[1]=(v1);  v[vi].nrm[0]=1.0f; v[vi].nrm[1]=0.0f; vi++; \
        v[vi].pos[0]=(cx); v[vi].pos[1]=(cy); v[vi].pos[2]=(cz); v[vi].pos[3]=1.0f; \
        v[vi].col[0]=(r);  v[vi].col[1]=(g);  v[vi].col[2]=(b);  v[vi].col[3]=(a); \
        v[vi].uv[0]=(u2);  v[vi].uv[1]=(v2);  v[vi].nrm[0]=1.0f; v[vi].nrm[1]=0.0f; vi++; \
        idx[ii++] = base + 0u; idx[ii++] = base + 1u; idx[ii++] = base + 2u; \
    } while (0)

    /* 1. Central Crystalline PS4 Octahedron (8 vibrant sapphire/cyan/indigo faceted faces) */
    const float R = 1.08f, H = 1.48f;
    EMIT_TRI(0, H, 0,  0, 0, R,   R, 0, 0,  0.18f, 0.72f, 1.00f, 1.0f,  0.5f,0.0f, 0.0f,1.0f, 1.0f,1.0f);
    EMIT_TRI(0, H, 0,  R, 0, 0,   0, 0,-R,  0.10f, 0.45f, 0.96f, 1.0f,  0.5f,0.0f, 0.0f,1.0f, 1.0f,1.0f);
    EMIT_TRI(0, H, 0,  0, 0,-R,  -R, 0, 0,  0.38f, 0.32f, 1.00f, 1.0f,  0.5f,0.0f, 0.0f,1.0f, 1.0f,1.0f);
    EMIT_TRI(0, H, 0, -R, 0, 0,   0, 0, R,  0.12f, 0.88f, 0.98f, 1.0f,  0.5f,0.0f, 0.0f,1.0f, 1.0f,1.0f);

    EMIT_TRI(0,-H, 0,  R, 0, 0,   0, 0, R,  0.08f, 0.50f, 0.92f, 1.0f,  0.5f,1.0f, 1.0f,0.0f, 0.0f,0.0f);
    EMIT_TRI(0,-H, 0,  0, 0,-R,   R, 0, 0,  0.25f, 0.25f, 0.88f, 1.0f,  0.5f,1.0f, 1.0f,0.0f, 0.0f,0.0f);
    EMIT_TRI(0,-H, 0, -R, 0, 0,   0, 0,-R,  0.14f, 0.65f, 0.95f, 1.0f,  0.5f,1.0f, 1.0f,0.0f, 0.0f,0.0f);
    EMIT_TRI(0,-H, 0,  0, 0, R,  -R, 0, 0,  0.30f, 0.48f, 1.00f, 1.0f,  0.5f,1.0f, 1.0f,0.0f, 0.0f,0.0f);

    /* 2. Four PlayStation-palette orbiting satellite cubes (Emerald, Coral, Cobalt, Magenta) */
    const float offs[4][3] = {
        { 1.75f,  0.35f,  0.00f},
        {-1.75f, -0.35f,  0.00f},
        { 0.00f,  0.35f,  1.75f},
        { 0.00f, -0.35f, -1.75f},
    };
    const float cols[4][3] = {
        {0.18f, 0.92f, 0.62f}, /* Triangle Emerald */
        {1.00f, 0.34f, 0.42f}, /* Circle Coral */
        {0.25f, 0.60f, 1.00f}, /* Cross Cobalt */
        {0.92f, 0.35f, 0.90f}, /* Square Magenta */
    };
    const float s = 0.28f;
    for (int k = 0; k < 4; k++) {
        float ox = offs[k][0], oy = offs[k][1], oz = offs[k][2];
        float r = cols[k][0], g = cols[k][1], b = cols[k][2];
        /* Front (+Z) */
        EMIT_TRI(ox-s,oy-s,oz+s, ox+s,oy-s,oz+s, ox+s,oy+s,oz+s, r,g,b,1.0f, 0,0,1,0,1,1);
        EMIT_TRI(ox-s,oy-s,oz+s, ox+s,oy+s,oz+s, ox-s,oy+s,oz+s, r,g,b,1.0f, 0,0,1,1,0,1);
        /* Back (-Z) */
        EMIT_TRI(ox+s,oy-s,oz-s, ox-s,oy-s,oz-s, ox-s,oy+s,oz-s, r*0.75f,g*0.75f,b*0.75f,1.0f, 0,0,1,0,1,1);
        EMIT_TRI(ox+s,oy-s,oz-s, ox-s,oy+s,oz-s, ox+s,oy+s,oz-s, r*0.75f,g*0.75f,b*0.75f,1.0f, 0,0,1,1,0,1);
        /* Left (-X) */
        EMIT_TRI(ox-s,oy-s,oz-s, ox-s,oy-s,oz+s, ox-s,oy+s,oz+s, r*0.85f,g*0.85f,b*0.85f,1.0f, 0,0,1,0,1,1);
        EMIT_TRI(ox-s,oy-s,oz-s, ox-s,oy+s,oz+s, ox-s,oy+s,oz-s, r*0.85f,g*0.85f,b*0.85f,1.0f, 0,0,1,1,0,1);
        /* Right (+X) */
        EMIT_TRI(ox+s,oy-s,oz+s, ox+s,oy-s,oz-s, ox+s,oy+s,oz-s, r*0.92f,g*0.92f,b*0.92f,1.0f, 0,0,1,0,1,1);
        EMIT_TRI(ox+s,oy-s,oz+s, ox+s,oy+s,oz-s, ox+s,oy+s,oz+s, r*0.92f,g*0.92f,b*0.92f,1.0f, 0,0,1,1,0,1);
        /* Top (+Y) */
        EMIT_TRI(ox-s,oy+s,oz+s, ox+s,oy+s,oz+s, ox+s,oy+s,oz-s, r*1.08f,g*1.08f,b*1.08f,1.0f, 0,0,1,0,1,1);
        EMIT_TRI(ox-s,oy+s,oz+s, ox+s,oy+s,oz-s, ox-s,oy+s,oz-s, r*1.08f,g*1.08f,b*1.08f,1.0f, 0,0,1,1,0,1);
        /* Bottom (-Y) */
        EMIT_TRI(ox-s,oy-s,oz-s, ox+s,oy-s,oz-s, ox+s,oy-s,oz+s, r*0.65f,g*0.65f,b*0.65f,1.0f, 0,0,1,0,1,1);
        EMIT_TRI(ox-s,oy-s,oz-s, ox+s,oy-s,oz+s, ox-s,oy-s,oz+s, r*0.65f,g*0.65f,b*0.65f,1.0f, 0,0,1,1,0,1);
    }

    /* 3. Illuminated Horizon Stage Floor Plate under the Prism */
    const float fw = 2.6f, fy = -1.65f;
    EMIT_TRI(-fw, fy, -fw,  fw, fy, -fw,  fw, fy,  fw,  0.16f, 0.28f, 0.54f, 1.0f,  0.0f,0.0f, 4.0f,0.0f, 4.0f,4.0f);
    EMIT_TRI(-fw, fy, -fw,  fw, fy,  fw, -fw, fy,  fw,  0.16f, 0.28f, 0.54f, 1.0f,  0.0f,0.0f, 4.0f,4.0f, 0.0f,4.0f);

    #undef EMIT_TRI
    return ii;
}

/* Entry point invoked once per frame by the hardened WASM runtime:
   rdi = garlic_base, rsi = onion_base, rdx = pad_va */
int64_t ps4_orbis_frame_entry(uint64_t garlic_va, uint64_t onion_va, uint64_t pad_va) {
    Ps4State     *st    = (Ps4State *)(uintptr_t)(onion_va + 0x000100ull);
    Ps4Constants *cb    = (Ps4Constants *)(uintptr_t)(onion_va + 0x000200ull);
    uint64_t     *eop   = (uint64_t *)(uintptr_t)(onion_va + 0x000400ull);
    uint32_t     *dcb   = (uint32_t *)(uintptr_t)(onion_va + 0x001000ull);
    Ps4Vertex    *vb    = (Ps4Vertex *)(uintptr_t)(garlic_va + 0x010000ull);
    uint32_t     *ib    = (uint32_t *)(uintptr_t)(garlic_va + 0x030000ull);
    uint8_t      *tex   = (uint8_t *)(uintptr_t)(garlic_va + 0x040000ull);
    Ps4Pad       *pad   = (Ps4Pad *)(uintptr_t)pad_va;

    static uint32_t s_idx_count = 0u;
    if (!st->initialized) {
        s_idx_count = build_ps4_scene_mesh(vb, ib);
        /* Build 256x256 RGBA8 PlayStation 4 Orbis circuit-grid GnmTexture in WC_GARLIC */
        for (uint32_t y = 0u; y < 256u; y++) {
            for (uint32_t x = 0u; x < 256u; x++) {
                uint32_t bx = x & 31u, by = y & 31u;
                bool border = (x < 6u || y < 6u || x >= 250u || y >= 250u);
                bool grid = (bx < 2u || by < 2u);
                bool diag = (((x + y) & 31u) == 0u);
                uint8_t *p = tex + (y * 256u + x) * 4u;
                if (border) { p[0] = 245u; p[1] = 250u; p[2] = 255u; p[3] = 255u; }
                else if (grid) { p[0] = 230u; p[1] = 242u; p[2] = 255u; p[3] = 255u; }
                else if (diag) { p[0] = 175u; p[1] = 210u; p[2] = 250u; p[3] = 255u; }
                else {
                    uint8_t chk = (((x >> 5) ^ (y >> 5)) & 1u) ? 205u : 155u;
                    p[0] = chk; p[1] = (uint8_t)(chk + 14u); p[2] = (uint8_t)(chk + 34u); p[3] = 255u;
                }
            }
        }
        st->yaw = 0.45f;
        st->pitch = 0.36f;
        st->cam_dist = 4.9f;
        st->frame = 0u;
        st->initialized = 1u;
    }

    /* Poll DualShock 4 pad via Orbis syscall */
    orbis_syscall(SYS_ORBIS_PAD_READ, 0u, pad_va, 0u, 0u);
    float rx = ((float)pad->rx - 128.0f) / 128.0f;
    float ry = ((float)pad->ry - 128.0f) / 128.0f;
    float ly = ((float)pad->ly - 128.0f) / 128.0f;
    st->yaw += rx * 0.06f + 0.017f;
    st->pitch += ry * 0.04f;
    if (st->pitch > 1.15f) st->pitch = 1.15f;
    if (st->pitch < -0.65f) st->pitch = -0.65f;
    st->cam_dist += ly * 0.06f;
    if (st->cam_dist < 3.0f) st->cam_dist = 3.0f;
    if (st->cam_dist > 8.5f) st->cam_dist = 8.5f;

    /* Compute 4x4 MVP matrix (OpenGL/WebGL2 column-major) */
    float cy = ps4_cos(st->yaw), sy = ps4_sin(st->yaw);
    float cx = ps4_cos(st->pitch), sx = ps4_sin(st->pitch);
    float rot_y[16] = { cy, 0, -sy, 0,  0, 1, 0, 0,  sy, 0, cy, 0,  0, 0, 0, 1 };
    float rot_x[16] = { 1, 0, 0, 0,  0, cx, sx, 0,  0, -sx, cx, 0,  0, 0, 0, 1 };
    float view[16]  = { 1, 0, 0, 0,  0, 1, 0, 0,  0, 0, 1, 0,  0, 0.12f, -st->cam_dist, 1 };
    float f = 1.73205f, asp = 960.0f / 540.0f, zn = 0.1f, zf = 60.0f;
    float proj[16]  = {
        f / asp, 0, 0, 0,
        0, f, 0, 0,
        0, 0, (zf + zn) / (zn - zf), -1.0f,
        0, 0, (2.0f * zf * zn) / (zn - zf), 0
    };
    float model[16], mv[16];
    mat4_mul(model, rot_y, rot_x);
    mat4_mul(mv, view, model);
    mat4_mul(cb->mvp, proj, mv);
    cb->light[0] = 0.55f; cb->light[1] = 0.80f; cb->light[2] = 0.65f; cb->light[3] = 1.0f;
    cb->params[0] = (float)st->frame; cb->params[1] = st->yaw; cb->params[2] = st->pitch; cb->params[3] = 1.0f;

    /* Emit REAL AMD Sea Islands GCN PM4 Type-3 DrawCommandBuffer using unmodified PS4-OpenGNM! */
    GnmCommandBuffer cmd = sceGnmCmdInit(dcb, 1024u, 0, 0);

    GnmSetViewportInfo vp = {
        .dmin = 0.0f, .dmax = 1.0f,
        .scale = {480.0f, -270.0f, 0.5f},
        .offset = {480.0f, 270.0f, 0.5f},
    };
    sceGnmDrawCmdSetViewport(&cmd, 0u, &vp);
    sceGnmDrawCmdSetScreenScissor(&cmd, 0, 0, 960, 540);
    sceGnmDrawCmdSetPrimitiveType(&cmd, GNM_PT_TRILIST);

    /* Real 16-byte AMD GCN V# (Vertex Buffer) & C# (Constant Buffer) descriptors */
    GnmBuffer vsharp = sceGnmCreateVertexBuffer(vb, GNM_FMT_R32G32B32A32_FLOAT, sizeof(Ps4Vertex), s_idx_count);
    GnmBuffer csharp = sceGnmCreateConstBuffer(cb, sizeof(Ps4Constants));
    sceGnmDrawCmdSetVsharpUserData(&cmd, GNM_STAGE_VS, 0u, &vsharp);
    sceGnmDrawCmdSetVsharpUserData(&cmd, GNM_STAGE_VS, 4u, &csharp);

    /* Real 32-byte AMD GCN T# (Texture) descriptor */
    GnmTexture tsharp;
    memset(&tsharp, 0, sizeof(tsharp));
    tsharp.baseaddress = (uint32_t)(((uintptr_t)tex) >> 8);
    tsharp.baseaddresshi = (uint32_t)(((uintptr_t)tex) >> 40);
    sceGnmTexSetWidth(&tsharp, 256u);
    sceGnmTexSetHeight(&tsharp, 256u);
    sceGnmTexSetPitch(&tsharp, 256u);
    sceGnmTexSetFormat(&tsharp, GNM_FMT_R8G8B8A8_UNORM);
    tsharp.type = GNM_TEXTURE_2D;
    sceGnmDrawCmdSetTsharpUserData(&cmd, GNM_STAGE_PS, 0u, &tsharp);

    /* Emit PKT3_DRAW_INDEX_2 via unmodified sceGnmDrawCmdDrawIndex */
    sceGnmDrawCmdDrawIndex(&cmd, s_idx_count, ib);

    /* Emit PKT3_EVENT_WRITE_EOP via unmodified sceGnmDrawCmdEventWriteEop */
    *eop = 0ull;
    sceGnmDrawCmdEventWriteEop(
        &cmd, GNM_CACHE_FLUSH_AND_INV_TS_EVENT,
        (uint64_t)(uintptr_t)eop, GNM_DATA_SEL_SEND_DATA64,
        0x4F50474E00000000ull | (uint64_t)(st->frame + 1u)
    );

    uint32_t dcb_dwords = (uint32_t)(cmd.cmdptr - cmd.beginptr);

    /* Self-validate the emitted PM4 stream inside lifted guest x86-64 using unmodified PS4-OpenGNM pm4DecodePacket! */
    Pm4Decoder dec;
    uint32_t pkts = 0u;
    if (pm4DecoderInit(&dec, dcb, dcb_dwords * 4u) == PM4_ERR_OK) {
        Pm4Packet pkt;
        while (pm4DecodePacket(&dec, &pkt) == PM4_ERR_OK) {
            pkts++;
        }
    }
    st->decoded_pm4_pkts = pkts;

    /* Synthesize 48 kHz stereo Orbis ambient harmonic pad (A3-E4-B4-C#5) via libSceAudioOut syscall */
    int16_t *pcm = (int16_t *)(uintptr_t)(onion_va + 0x008000ull);
    if (pad->buttons != 0u) st->chime_env = 1.0f;
    const float pi = 3.1415926535f, twopi = 6.28318530718f;
    const float dph[5] = {
        twopi * 0.18f / 48000.0f,
        twopi * 220.0f / 48000.0f,
        twopi * 329.628f / 48000.0f,
        twopi * 493.883f / 48000.0f,
        twopi * 554.365f / 48000.0f,
    };
    const float dchime = twopi * 880.0f / 48000.0f;
    for (uint32_t si = 0u; si < 800u; si++) {
        for (int k = 0; k < 5; k++) {
            st->ph[k] += dph[k];
            if (st->ph[k] > pi) st->ph[k] -= twopi;
        }
        float lfo = 0.72f + 0.28f * ps4_sin(st->ph[0]);
        float p1 = ps4_sin(st->ph[1]);
        float p2 = ps4_sin(st->ph[2]);
        float p3 = ps4_sin(st->ph[3]);
        float p4 = ps4_sin(st->ph[4]);
        float chime = 0.0f;
        if (st->chime_env > 0.0005f) {
            st->chime_ph += dchime;
            if (st->chime_ph > pi) st->chime_ph -= twopi;
            chime = st->chime_env * ps4_sin(st->chime_ph);
            st->chime_env *= 0.99975f;
        }
        float fl = (p1 * 0.36f + p2 * 0.26f + p3 * 0.16f + p4 * 0.10f) * lfo + chime * 0.28f;
        float fr = (p1 * 0.34f + p2 * 0.22f + p3 * 0.20f + p4 * 0.14f) * lfo + chime * 0.28f;
        int32_t il = (int32_t)(fl * 7200.0f);
        int32_t ir = (int32_t)(fr * 7200.0f);
        if (il > 32767) il = 32767; else if (il < -32768) il = -32768;
        if (ir > 32767) ir = 32767; else if (ir < -32768) ir = -32768;
        pcm[si * 2u] = (int16_t)il;
        pcm[si * 2u + 1u] = (int16_t)ir;
    }
    orbis_syscall(SYS_ORBIS_AUDIO_OUT, (uint64_t)(uintptr_t)pcm, 800u, 0u, 0u);

    /* Submit real PM4 DCB to Orbis kernel via 0F 05 syscall */
    orbis_syscall(SYS_ORBIS_GNM_SUBMIT, (uint64_t)(uintptr_t)dcb, (uint64_t)dcb_dwords, (uint64_t)pkts, 0u);
    orbis_syscall(SYS_ORBIS_VIDEO_FLIP, 0u, (uint64_t)st->frame, 0u, 0u);
    st->frame++;
    return (int64_t)dcb_dwords;
}
"""


def _wasm_freestanding_prologue() -> str:
    return r"""#pragma once
typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef unsigned short uint16_t;
typedef short int16_t;
typedef unsigned int uint32_t;
typedef int int32_t;
typedef unsigned long long uint64_t;
typedef long long int64_t;
typedef unsigned long size_t;
typedef unsigned long uintptr_t;
typedef long intptr_t;
#define NULL ((void *)0)
static inline void *memset(void *dst, int c, size_t n) {
    uint8_t *p = (uint8_t *)dst; uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; ++i) p[i] = v;
    return dst;
}
static inline void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
"""


def _wasm_multi3_c() -> str:
    return r"""
__int128 __multi3(__int128 a, __int128 b) {
    uint64_t al = (uint64_t)a, ah = (uint64_t)((unsigned __int128)a >> 64);
    uint64_t bl = (uint64_t)b, bh = (uint64_t)((unsigned __int128)b >> 64);
    uint64_t a0 = al & 0xFFFFFFFFull, a1 = al >> 32;
    uint64_t b0 = bl & 0xFFFFFFFFull, b1 = bl >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFull) + (p10 & 0xFFFFFFFFull);
    uint64_t lo = (p00 & 0xFFFFFFFFull) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) + al * bh + ah * bl;
    return (__int128)(((unsigned __int128)hi << 64) | (unsigned __int128)lo);
}
"""


def _compile_wasm_shards(
    clang: str,
    wasm_ld: str,
    wdir: Path,
    c_files: List[Path],
    out_wasm: Path,
    exports: List[str],
    initial_memory: int = 33554432,
) -> None:
    objs: List[Path] = []
    for cf in c_files:
        obj = wdir / f"{cf.stem}.o"
        subprocess.run(
            [
                clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding",
                "-fno-builtin", "-fno-stack-protector", "-fno-exceptions",
                "-I", str(wdir), "-c", str(cf), "-o", str(obj),
            ],
            check=True,
        )
        objs.append(obj)
    ld_cmd = [
        wasm_ld, "--no-entry", "--allow-undefined",
        f"--initial-memory={initial_memory}",
        f"--max-memory={max(initial_memory, 67108864)}",
        "-z", "stack-size=262144",
    ]
    for ex in exports:
        ld_cmd.append(f"--export={ex}")
    ld_cmd += [str(o) for o in objs] + ["-o", str(out_wasm)]
    subprocess.run(ld_cmd, check=True)


# =============================================================================
# 1. PlayStation 4 Orbis OS (`x86_64-scei-ps4` AMD Jaguar + MIT PS4-OpenGNM)
# =============================================================================
def build_ps4_orbis_gnm_wasm(
    opengnm_repo_dir: str | Path,
    out_wasm: str | Path,
    *,
    work_dir: Optional[str | Path] = None,
    n_shards: int = 4,
) -> Dict[str, Any]:
    """Compile PS4 Orbis ELF64 linking unmodified MIT PS4-OpenGNM, strictly lift & harden into 0-import WASM."""
    t0 = time.monotonic()
    repo_p = Path(opengnm_repo_dir).resolve()
    out_p = Path(out_wasm).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    clang, _wasm_env = find_wasm_clang()
    wasm_ld = str(Path(clang).parent / "wasm-ld")
    if not Path(wasm_ld).is_file():
        wasm_ld = shutil.which("wasm-ld") or wasm_ld
    lld = str(Path(clang).parent / "ld.lld")
    if not Path(lld).is_file():
        lld = shutil.which("ld.lld") or lld

    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus-ps4-gnm-") if work_dir is None else None
    wdir = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    wdir.mkdir(parents=True, exist_ok=True)

    try:
        inc_dir = wdir / "ps4_inc"
        obj_dir = wdir / "ps4_obj"
        inc_dir.mkdir(parents=True, exist_ok=True)
        obj_dir.mkdir(parents=True, exist_ok=True)
        (inc_dir / "stdlib.h").write_text(_PS4_STDLIB_H, encoding="utf-8")
        (inc_dir / "stdio.h").write_text(_PS4_STDIO_H, encoding="utf-8")
        (inc_dir / "string.h").write_text(_PS4_STRING_H, encoding="utf-8")
        (inc_dir / "assert.h").write_text(_PS4_ASSERT_H, encoding="utf-8")
        (inc_dir / "inttypes.h").write_text(_PS4_INTTYPES_H, encoding="utf-8")

        # Compile unmodified clean-room MIT PS4-OpenGNM C sources with upstream LLVM --target=x86_64-scei-ps4
        opengnm_sources = [
            "commandbuffer.c",
            "drawcommandbuffer.c",
            "dataformat.c",
            "error.c",
            "helpers.c",
            "pm4/types.c",
            "pm4/error.c",
            "pm4/decoder.c",
        ]
        ps4_objs: List[Path] = []
        cc_flags = [
            clang, "--target=x86_64-scei-ps4", "-march=btver2",
            "-mno-avx", "-mno-avx2", "-mno-fma", "-mno-bmi", "-mno-bmi2", "-mno-sse4a",
            "-msse2", "-O2", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-fno-asynchronous-unwind-tables", "-fno-jump-tables",
            "-ffunction-sections", "-fdata-sections",
            "-I", str(inc_dir),
            "-I", str(repo_p / "include"),
            "-I", str(repo_p / "src"),
        ]
        for rel in opengnm_sources:
            src = repo_p / "src" / rel
            obj = obj_dir / (rel.replace("/", "_") + ".o")
            subprocess.run(cc_flags + ["-c", str(src), "-o", str(obj)], check=True)
            ps4_objs.append(obj)

        scene_c = wdir / "ps4_orbis_gnm_scene.c"
        scene_c.write_text(_PS4_ORBIS_GNM_SCENE_C, encoding="utf-8")
        scene_o = obj_dir / "ps4_orbis_gnm_scene.o"
        subprocess.run(cc_flags + ["-c", str(scene_c), "-o", str(scene_o)], check=True)
        ps4_objs.append(scene_o)

        # Link real PlayStation 4 Orbis ELF64 (ELFOSABI_FREEBSD, x86-64 Jaguar)
        ps4_elf = wdir / "ps4_orbis_gnm_3d.elf"
        subprocess.run(
            [
                lld, "-m", "elf_x86_64_fbsd", "--gc-sections",
                "-Ttext=0x401000", "-e", "ps4_orbis_frame_entry",
                *[str(o) for o in ps4_objs],
                "-o", str(ps4_elf),
            ],
            check=True,
        )
        elf_bytes = ps4_elf.read_bytes()
        elf_sha = hashlib.sha256(elf_bytes).hexdigest()

        # Strictly lift + harden the compiled x86_64-scei-ps4 ELF64
        drv = load_driver(str(ps4_elf))
        lift = lift_x64_driver(drv, prefix="ps4g", strict=True, embed_image=False)
        h_res = harden_lifted_c(lift)
        plan = split_lifted_x64_for_wasm(h_res.lift.c_source, prefix="ps4g", n_shards=n_shards)

        hdr = wdir / "ps4g_lifted.h"
        hdr.write_text(_wasm_freestanding_prologue() + plan.prologue + "\n", encoding="utf-8")

        c_files: List[Path] = []
        for idx, body in enumerate(plan.shard_bodies):
            cf = wdir / f"ps4g_shard_{idx}.c"
            cf.write_text('#include "ps4g_lifted.h"\n' + body, encoding="utf-8")
            c_files.append(cf)

        img_rows = [
            "    " + ", ".join(f"0x{b:02x}u" for b in drv.image[i : i + 16]) + ","
            for i in range(0, len(drv.image), 16)
        ]

        main_c = wdir / "ps4g_main.c"
        main_c.write_text(
            f'''#include "ps4g_lifted.h"

{plan.harden_def}
{plan.cfi_def}
uint64_t janus_x64_xmm_lo[16];
uint64_t janus_x64_xmm_hi[16];

{_wasm_multi3_c()}

{plan.tail_src}

static const uint8_t g_elf_init[{len(drv.image)}] = {{
{chr(10).join(img_rows)}
}};

#define IMG_BASE    0x{drv.image_base:x}ull
#define IMG_SIZE    {((len(drv.image) + 0xFFF) & ~0xFFF)}u
#define STACK_BASE  0x0000000020000000ull
#define STACK_SIZE  0x00040000u
#define GARLIC_BASE 0x0000000030000000ull
#define GARLIC_SIZE 0x00100000u
#define ONION_BASE  0x0000000040000000ull
#define ONION_SIZE  0x00040000u

static uint8_t g_img[IMG_SIZE];
static uint8_t g_stack[STACK_SIZE];
static uint8_t g_garlic[GARLIC_SIZE];
static uint8_t g_onion[ONION_SIZE];
static janus_x64_bus_t g_bus;

/* WebGL2 output: 10 floats per vertex (clip_x, clip_y, clip_z, clip_w, r, g, b, a, u, v) */
#define PS4_MAX_VERTS 4096u
static float    g_out_verts[PS4_MAX_VERTS * 10u];
static uint32_t g_out_vert_count = 0u;
static uint8_t  g_out_tex[256u * 256u * 4u];
static uint32_t g_tex_uploaded = 0u;
static uint32_t g_frame_num = 0u;
static uint32_t g_pm4_dwords_total = 0u;
static uint32_t g_pm4_packets_total = 0u;
static uint32_t g_guest_pm4_verified = 0u;
static uint32_t g_draw_calls = 0u;
static uint64_t g_last_eop_val = 0ull;
static uint64_t g_total_blocks = 0ull;
static uint32_t g_fnv_lo = 0u, g_fnv_hi = 0u;
#define PS4_AUDIO_FRAMES 800u
static int16_t  g_audio_pcm[PS4_AUDIO_FRAMES * 2u];
static uint32_t g_audio_submits = 0u;

/* Live DualShock 4 pad input (neutral sticks = 128) */
static uint32_t g_pad_buttons = 0u;
static uint8_t  g_pad_lx = 128u, g_pad_ly = 128u, g_pad_rx = 128u, g_pad_ry = 128u;

static inline uint32_t ps4_r32(uint64_t va) {{
    uint32_t fl = 0u;
    uint8_t *p = janus_x64_bus_translate(&g_bus, va, 4u, &fl);
    uint32_t v = 0u;
    if (p) memcpy(&v, p, 4u);
    return v;
}}
static inline void ps4_w64(uint64_t va, uint64_t v) {{
    uint32_t fl = 0u;
    uint8_t *p = janus_x64_bus_translate(&g_bus, va, 8u, &fl);
    if (p) memcpy(p, &v, 8u);
}}
static inline float ps4_r_f32(uint64_t va) {{
    union {{ uint32_t u; float f; }} v;
    v.u = ps4_r32(va);
    return v.f;
}}

/* Clean-room AMD Sea Islands GCN PM4 Type-3 DrawCommandBuffer Executor */
static void ps4_execute_pm4_dcb(uint64_t dcb_va, uint32_t dcb_dwords) {{
    uint32_t vs_ud[16];
    uint32_t ps_ud[16];
    memset(vs_ud, 0, sizeof(vs_ud));
    memset(ps_ud, 0, sizeof(ps_ud));
    g_out_vert_count = 0u;
    g_pm4_dwords_total += dcb_dwords;

    uint32_t i = 0u;
    while (i < dcb_dwords) {{
        uint32_t hdr = ps4_r32(dcb_va + (uint64_t)i * 4ull);
        uint32_t ptype = (hdr >> 30) & 3u;
        if (ptype != 3u) {{ i++; continue; }}
        uint32_t count = ((hdr >> 16) & 0x3FFFu) + 1u;
        uint32_t op = (hdr >> 8) & 0xFFu;
        if (i + 1u + count > dcb_dwords) break;
        g_pm4_packets_total++;

        if (op == 0x76u && count >= 2u) {{ /* PKT3_SET_SH_REG */
            uint32_t reg_off = ps4_r32(dcb_va + (uint64_t)(i + 1u) * 4ull) & 0xFFFFu;
            uint32_t nvals = count - 1u;
            for (uint32_t k = 0u; k < nvals; k++) {{
                uint32_t val = ps4_r32(dcb_va + (uint64_t)(i + 2u + k) * 4ull);
                uint32_t r = reg_off + k;
                /* R_00B130_SPI_SHADER_USER_DATA_VS_0 -> (0xB130 - 0xB000)/4 = 0x4C */
                if (r >= 0x4Cu && r < 0x5Cu) vs_ud[r - 0x4Cu] = val;
                /* R_00B030_SPI_SHADER_USER_DATA_PS_0 -> (0xB030 - 0xB000)/4 = 0x0C */
                if (r >= 0x0Cu && r < 0x1Cu) ps_ud[r - 0x0Cu] = val;
            }}
        }} else if (op == 0x27u && count >= 5u) {{ /* PKT3_DRAW_INDEX_2 */
            uint32_t idx_lo = ps4_r32(dcb_va + (uint64_t)(i + 2u) * 4ull);
            uint32_t idx_hi = ps4_r32(dcb_va + (uint64_t)(i + 3u) * 4ull);
            uint32_t idx_cnt = ps4_r32(dcb_va + (uint64_t)(i + 4u) * 4ull);
            uint64_t ib_va = ((uint64_t)idx_hi << 32) | (uint64_t)idx_lo;

            /* Decode V# (VS userdata 0..3), C# (VS userdata 4..7), and T# (PS userdata 0..7) */
            uint64_t vb_va = (uint64_t)vs_ud[0] | ((uint64_t)(vs_ud[1] & 0xFFFu) << 32);
            uint32_t vb_stride = (vs_ud[1] >> 16) & 0x3FFFu;
            if (vb_stride == 0u) vb_stride = 48u;
            uint64_t cb_va = (uint64_t)vs_ud[4] | ((uint64_t)(vs_ud[5] & 0xFFFu) << 32);
            uint64_t tex_va = ((uint64_t)ps_ud[0] << 8) | ((uint64_t)(ps_ud[1] & 0x3Fu) << 40);

            if (!g_tex_uploaded && tex_va >= GARLIC_BASE && tex_va + 256u * 256u * 4u <= GARLIC_BASE + GARLIC_SIZE) {{
                uint32_t fl = 0u;
                uint8_t *tp = janus_x64_bus_translate(&g_bus, tex_va, 256u * 256u * 4u, &fl);
                if (tp) {{ memcpy(g_out_tex, tp, 256u * 256u * 4u); g_tex_uploaded = 1u; }}
            }}

            float mvp[16];
            for (uint32_t k = 0u; k < 16u; k++) mvp[k] = ps4_r_f32(cb_va + (uint64_t)k * 4ull);

            if (idx_cnt > PS4_MAX_VERTS) idx_cnt = PS4_MAX_VERTS;
            for (uint32_t k = 0u; k < idx_cnt; k++) {{
                uint32_t vidx = ps4_r32(ib_va + (uint64_t)k * 4ull);
                uint64_t va = vb_va + (uint64_t)vidx * (uint64_t)vb_stride;
                float px = ps4_r_f32(va + 0u), py = ps4_r_f32(va + 4u), pz = ps4_r_f32(va + 8u), pw = ps4_r_f32(va + 12u);
                float cr = ps4_r_f32(va + 16u), cg = ps4_r_f32(va + 20u), cb_c = ps4_r_f32(va + 24u), ca = ps4_r_f32(va + 28u);
                float u  = ps4_r_f32(va + 32u), v = ps4_r_f32(va + 36u);
                float cx = mvp[0]*px + mvp[4]*py + mvp[8]*pz  + mvp[12]*pw;
                float cy = mvp[1]*px + mvp[5]*py + mvp[9]*pz  + mvp[13]*pw;
                float cz = mvp[2]*px + mvp[6]*py + mvp[10]*pz + mvp[14]*pw;
                float cw = mvp[3]*px + mvp[7]*py + mvp[11]*pz + mvp[15]*pw;
                float *dst = &g_out_verts[g_out_vert_count * 10u];
                dst[0] = cx; dst[1] = cy; dst[2] = cz; dst[3] = cw;
                dst[4] = cr; dst[5] = cg; dst[6] = cb_c; dst[7] = ca;
                dst[8] = u;  dst[9] = v;
                g_out_vert_count++;
            }}
            g_draw_calls++;
        }} else if (op == 0x47u && count >= 5u) {{ /* PKT3_EVENT_WRITE_EOP */
            uint32_t alo = ps4_r32(dcb_va + (uint64_t)(i + 2u) * 4ull);
            uint32_t ahi = ps4_r32(dcb_va + (uint64_t)(i + 3u) * 4ull) & 0xFFFFu;
            uint32_t dlo = ps4_r32(dcb_va + (uint64_t)(i + 4u) * 4ull);
            uint32_t dhi = ps4_r32(dcb_va + (uint64_t)(i + 5u) * 4ull);
            uint64_t eop_va = ((uint64_t)ahi << 32) | (uint64_t)alo;
            uint64_t eop_val = ((uint64_t)dhi << 32) | (uint64_t)dlo;
            ps4_w64(eop_va, eop_val);
            g_last_eop_val = eop_val;
        }}
        i += 1u + count;
    }}
}}

static void ps4_on_import(janus_x64_cpu_t *c, uint32_t import_id) {{
    if (import_id == 0xFFFF0000u || (import_id & 0xFF000000u) == 0x5C000000u) {{
        uint32_t sys = (import_id == 0xFFFF0000u) ? ((uint32_t)c->r[X64_RAX] & 0xFFFFu) : (import_id & 0xFFFFu);
        if (sys == 681u) {{ /* SYS_ORBIS_GNM_SUBMIT */
            g_guest_pm4_verified = (uint32_t)c->r[X64_RDX];
            ps4_execute_pm4_dcb(c->r[X64_RDI], (uint32_t)c->r[X64_RSI]);
            c->r[X64_RAX] = 0ull;
        }} else if (sys == 683u) {{ /* SYS_ORBIS_PAD_READ */
            uint64_t pva = c->r[X64_RSI];
            uint32_t fl = 0u;
            uint8_t *p = janus_x64_bus_translate(&g_bus, pva, 8u, &fl);
            if (p) {{
                memcpy(p, &g_pad_buttons, 4u);
                p[4] = g_pad_lx; p[5] = g_pad_ly; p[6] = g_pad_rx; p[7] = g_pad_ry;
            }}
            c->r[X64_RAX] = 0ull;
        }} else if (sys == 684u) {{ /* SYS_ORBIS_AUDIO_OUT */
            uint64_t ava = c->r[X64_RDI];
            uint32_t nfr = (uint32_t)c->r[X64_RSI];
            if (nfr > PS4_AUDIO_FRAMES) nfr = PS4_AUDIO_FRAMES;
            uint32_t fl = 0u;
            uint8_t *ap = janus_x64_bus_translate(&g_bus, ava, nfr * 4u, &fl);
            if (ap) {{
                memcpy(g_audio_pcm, ap, nfr * 4u);
                g_audio_submits++;
            }}
            c->r[X64_RAX] = (uint64_t)nfr;
        }} else if (sys == 690u) {{ /* SYS_ORBIS_VIDEO_FLIP */
            g_frame_num++;
            c->r[X64_RAX] = 0ull;
        }} else {{
            c->r[X64_RAX] = 0ull;
        }}
        return;
    }}
    c->r[X64_RAX] = 0ull;
}}

static void ps4_update_fnv(void) {{
    uint64_t h = 14695981039346656037ull;
    const uint8_t *b = (const uint8_t *)g_out_verts;
    uint32_t n = g_out_vert_count * 40u;
    for (uint32_t i = 0u; i < n; i++) {{ h ^= b[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h;
    g_fnv_hi = (uint32_t)(h >> 32);
}}

int32_t janus_wasm_ps4_init(void) {{
    memset(&g_bus, 0, sizeof(g_bus));
    memset(g_img, 0, sizeof(g_img));
    memcpy(g_img, g_elf_init, sizeof(g_elf_init));
    memset(g_stack, 0, sizeof(g_stack));
    memset(g_garlic, 0, sizeof(g_garlic));
    memset(g_onion, 0, sizeof(g_onion));
    g_out_vert_count = 0u;
    g_tex_uploaded = 0u;
    g_frame_num = 0u;
    g_pm4_dwords_total = 0u;
    g_pm4_packets_total = 0u;
    g_guest_pm4_verified = 0u;
    g_draw_calls = 0u;
    g_last_eop_val = 0ull;
    g_total_blocks = 0ull;
    g_audio_submits = 0u;
    memset(g_audio_pcm, 0, sizeof(g_audio_pcm));
    g_pad_buttons = 0u;
    g_pad_lx = 128u; g_pad_ly = 128u; g_pad_rx = 128u; g_pad_ry = 128u;
    janus_x64_bus_map(&g_bus, IMG_BASE,    IMG_SIZE,    g_img,    0u);
    janus_x64_bus_map(&g_bus, STACK_BASE,  STACK_SIZE,  g_stack,  0u);
    janus_x64_bus_map(&g_bus, GARLIC_BASE, GARLIC_SIZE, g_garlic, 0u);
    janus_x64_bus_map(&g_bus, ONION_BASE,  ONION_SIZE,  g_onion,  0u);
    janus_harden_reset();
    return 1;
}}

int32_t janus_wasm_ps4_step_frame(uint32_t buttons, uint32_t lx, uint32_t ly, uint32_t rx, uint32_t ry) {{
    g_pad_buttons = buttons;
    g_pad_lx = (uint8_t)lx; g_pad_ly = (uint8_t)ly; g_pad_rx = (uint8_t)rx; g_pad_ry = (uint8_t)ry;
    janus_x64_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &g_bus;
    cpu.on_import = ps4_on_import;
    cpu.r[X64_RSP] = STACK_BASE + STACK_SIZE - 0x1000ull;
    cpu.r[X64_RDI] = GARLIC_BASE;
    cpu.r[X64_RSI] = ONION_BASE;
    cpu.r[X64_RDX] = ONION_BASE + 0x000800ull;
    janus_harden_reset();
    janus_harden_set_max_blocks(50000000ull);
    ps4g_call(&cpu, 0x{drv.entry_va:x}ull);
    g_total_blocks += g_janus_harden.steps;
    if (g_bus.fault_count != 0u || g_janus_harden.last_error != 0) return g_janus_harden.last_error ? g_janus_harden.last_error : -1;
    ps4_update_fnv();
    return (int32_t)g_out_vert_count;
}}

uint32_t janus_wasm_ps4_get_verts_ptr(void) {{ return (uint32_t)(uintptr_t)g_out_verts; }}
uint32_t janus_wasm_ps4_get_vert_count(void) {{ return g_out_vert_count; }}
uint32_t janus_wasm_ps4_get_tex_ptr(void) {{ return (uint32_t)(uintptr_t)g_out_tex; }}
uint32_t janus_wasm_ps4_get_tex_uploaded(void) {{ return g_tex_uploaded; }}
uint32_t janus_wasm_ps4_get_pm4_packets(void) {{ return g_pm4_packets_total; }}
uint32_t janus_wasm_ps4_get_pm4_dwords(void) {{ return g_pm4_dwords_total; }}
uint32_t janus_wasm_ps4_get_guest_pm4_verified(void) {{ return g_guest_pm4_verified; }}
uint32_t janus_wasm_ps4_get_eop_lo(void) {{ return (uint32_t)g_last_eop_val; }}
uint32_t janus_wasm_ps4_get_eop_hi(void) {{ return (uint32_t)(g_last_eop_val >> 32); }}
uint32_t janus_wasm_get_frame_num(void) {{ return g_frame_num; }}
uint32_t janus_wasm_get_fnv_lo(void) {{ return g_fnv_lo; }}
uint32_t janus_wasm_get_fnv_hi(void) {{ return g_fnv_hi; }}
uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count + g_bus.trap_count; }}
uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_total_blocks; }}
uint32_t janus_wasm_get_audio_ptr(void) {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
uint32_t janus_wasm_get_audio_len(void) {{ return PS4_AUDIO_FRAMES; }}
uint32_t janus_wasm_ps4_get_audio_submits(void) {{ return g_audio_submits; }}

int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_canary_frame_t fr; janus_harden_canary_init(&fr);
    if (mode == 1) {{ fr.tail_canary ^= 1ull; return janus_harden_check_canary(&fr); }}
    if (mode == 2) {{ uint8_t d[8], s[16]; memset(s, 0x41, sizeof(s)); return janus_harden_guard_buffer_write(d, 8u, 4u, s, 8u, &fr); }}
    if (mode == 3) {{ return janus_harden_cfi_valid(0xDEADBEEF12345678ull) ? 0 : JANUS_HARDEN_ERR_CFI; }}
    if (mode == 4) {{ return janus_harden_check_mmio(0xFFFFFFFFFFFFFFFCull, 8u, 0ull, 0x100000000ull); }}
    if (mode == 5) {{ uint64_t steps = 100ull; return janus_harden_step_budget(&steps, 100ull); }}
    return 0;
}}
''',
            encoding="utf-8",
        )
        c_files.append(main_c)

        exports = [
            "janus_wasm_ps4_init",
            "janus_wasm_ps4_step_frame",
            "janus_wasm_ps4_get_verts_ptr",
            "janus_wasm_ps4_get_vert_count",
            "janus_wasm_ps4_get_tex_ptr",
            "janus_wasm_ps4_get_tex_uploaded",
            "janus_wasm_ps4_get_pm4_packets",
            "janus_wasm_ps4_get_pm4_dwords",
            "janus_wasm_ps4_get_guest_pm4_verified",
            "janus_wasm_ps4_get_eop_lo",
            "janus_wasm_ps4_get_eop_hi",
            "janus_wasm_get_frame_num",
            "janus_wasm_get_fnv_lo",
            "janus_wasm_get_fnv_hi",
            "janus_wasm_get_fault_count",
            "janus_wasm_get_block_count",
            "janus_wasm_get_audio_ptr",
            "janus_wasm_get_audio_len",
            "janus_wasm_ps4_get_audio_submits",
            "janus_wasm_inject_fault",
        ]
        _compile_wasm_shards(clang, wasm_ld, wdir, c_files, out_p, exports, initial_memory=33554432)
        wasm_bytes = out_p.read_bytes()
        return {
            "demo": "ps4_orbis_gnm_3d",
            "elf_sha256": elf_sha,
            "elf_size": len(elf_bytes),
            "blocks": lift.block_count,
            "insns": lift.insn_count,
            "entry_va": f"0x{drv.entry_va:08x}",
            "wasm_path": str(out_p),
            "wasm_size": len(wasm_bytes),
            "wasm_sha256": hashlib.sha256(wasm_bytes).hexdigest(),
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 2. PlayStation 5 Prospero (`x86_64` + Real AMD RDNA 2 / GFX10.3 Shader Exec)
#    Strictly lifts unmodified upstream MIT `interactive_homebrew_demo.elf`
# =============================================================================
def build_ps5_prospero_rdna2_wasm(
    elf_path: str | Path,
    out_wasm: str | Path,
    *,
    work_dir: Optional[str | Path] = None,
    n_shards: int = 4,
) -> Dict[str, Any]:
    """Strictly lift unmodified MIT PS5 `interactive_homebrew_demo.elf` into hardened 0-import WebGL2+Audio WASM."""
    t0 = time.monotonic()
    elf_p = Path(elf_path).resolve()
    out_p = Path(out_wasm).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    elf_bytes = elf_p.read_bytes()
    elf_sha = hashlib.sha256(elf_bytes).hexdigest()
    clang, _wasm_env = find_wasm_clang()
    wasm_ld = str(Path(clang).parent / "wasm-ld")
    if not Path(wasm_ld).is_file():
        wasm_ld = shutil.which("wasm-ld") or wasm_ld

    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus-ps5-rdna2-") if work_dir is None else None
    wdir = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    wdir.mkdir(parents=True, exist_ok=True)

    try:
        drv = load_driver(str(elf_p))
        lift = lift_x64_driver(drv, prefix="ps5p", strict=True, embed_image=False)
        h_res = harden_lifted_c(lift)
        plan = split_lifted_x64_for_wasm(h_res.lift.c_source, prefix="ps5p", n_shards=n_shards)

        hdr = wdir / "ps5p_lifted.h"
        hdr.write_text(_wasm_freestanding_prologue() + plan.prologue + "\n", encoding="utf-8")

        c_files: List[Path] = []
        for idx, body in enumerate(plan.shard_bodies):
            cf = wdir / f"ps5p_shard_{idx}.c"
            cf.write_text('#include "ps5p_lifted.h"\n' + body, encoding="utf-8")
            c_files.append(cf)

        img_rows = [
            "    " + ", ".join(f"0x{b:02x}u" for b in drv.image[i : i + 16]) + ","
            for i in range(0, len(drv.image), 16)
        ]

        main_c = wdir / "ps5p_main.c"
        main_c.write_text(
            f'''#include "ps5p_lifted.h"

{plan.harden_def}
{plan.cfi_def}
uint64_t janus_x64_xmm_lo[16];
uint64_t janus_x64_xmm_hi[16];

{_wasm_multi3_c()}

{plan.tail_src}

static const uint8_t g_elf_init[{len(drv.image)}] = {{
{chr(10).join(img_rows)}
}};

#define IMG_BASE   0x{drv.image_base:x}ull
#define IMG_SIZE   {((len(drv.image) + 0xFFF) & ~0xFFF)}u
#define STACK_BASE 0x0000000020000000ull
#define STACK_SIZE 0x00040000u
#define ARENA_BASE 0x0000000010000000ull
#define GARLIC_VA  0x0000000000000000ull
#define ONION_VA   0x0000000000400000ull
#define ARENA_SIZE 0x00500000u /* 4 MB WC_GARLIC + 1 MB WB_ONION */

static uint8_t g_img[IMG_SIZE];
static uint8_t g_stack[STACK_SIZE];
static uint8_t g_arena[ARENA_SIZE];
static janus_x64_bus_t g_bus;

/* WebGL2 Vertex output from REAL RDNA 2 (GFX10.3) Binary Vertex Shader Execution!
   10 floats/vertex: clip_x, clip_y, clip_z, clip_w, r, g, b, a, u, v */
#define PS5_MAX_VERTS 1024u
static float    g_out_verts[PS5_MAX_VERTS * 10u];
static uint32_t g_out_vert_count = 0u;
static uint8_t  g_out_tex[512u * 512u * 4u];
static uint32_t g_tex_uploaded = 0u;
static int16_t  g_out_pcm[1600u]; /* 800 stereo samples @ 48 kHz from SYS_audio_output */
static uint32_t g_pcm_frames = 0u;
static uint32_t g_frame_num = 0u;
static uint32_t g_pm4_packets = 0u;
static uint32_t g_rdna2_vs_ops_exec = 0u;
static uint32_t g_rdna2_ps_ops_decoded = 0u;
static uint32_t g_rdna2_ps_shimmer = 0u;
static uint32_t g_last_eop = 0u;
static uint32_t g_vib_packed = 0u;
static uint32_t g_syscalls = 0u;
static uint64_t g_total_blocks = 0ull;
static uint32_t g_fnv_lo = 0u, g_fnv_hi = 0u;
#define PS4_AUDIO_FRAMES 800u
static int16_t  g_audio_pcm[PS4_AUDIO_FRAMES * 2u];
static uint32_t g_audio_submits = 0u;

/* Interactive DualSense state (neutral sticks = 128) */
static uint32_t g_pad_buttons = 0u;
static uint8_t  g_pad_lx = 128u, g_pad_ly = 128u, g_pad_rx = 128u, g_pad_ry = 128u;

static inline uint32_t arena_r32(uint64_t gva) {{
    if (gva > (uint64_t)ARENA_SIZE - 4ull) return 0u;
    uint32_t v = 0u;
    memcpy(&v, g_arena + gva, 4u);
    return v;
}}
static inline uint64_t arena_r64(uint64_t gva) {{
    return (uint64_t)arena_r32(gva) | ((uint64_t)arena_r32(gva + 4ull) << 32);
}}
static inline void arena_w64(uint64_t gva, uint64_t v) {{
    if (gva > (uint64_t)ARENA_SIZE - 8ull) return;
    memcpy(g_arena + gva, &v, 8u);
}}
static inline float u32_f32(uint32_t u) {{ union {{ uint32_t i; float f; }} v; v.i = u; return v.f; }}

/* Execute REAL AMD RDNA 2 (GFX10.3) Binary Vertex Shader words from WC_GARLIC! */
static void ps5_exec_rdna2_vs_vertex(
    uint64_t vs_va, const uint32_t sgpr_in[16], uint64_t vb_va, uint32_t vb_stride,
    uint32_t vidx, float out10[10]
) {{
    float s[32];
    float v[32];
    memset(s, 0, sizeof(s));
    memset(v, 0, sizeof(v));
    float pos0[4] = {{0,0,0,1}}, par0[4] = {{1,1,1,1}}, par1[4] = {{0,0,0,0}};

    uint64_t pc = vs_va;
    for (uint32_t step = 0u; step < 128u; step++) {{
        uint32_t dw0 = arena_r32(pc);
        pc += 4ull;
        g_rdna2_vs_ops_exec++;

        if (dw0 == 0xBF810000u) break;           /* S_ENDPGM */
        if (dw0 == 0xBF8C0000u) continue;        /* S_WAITCNT */

        if ((dw0 & 0xFC000000u) == 0xF4000000u) {{ /* SMEM S_LOAD_DWORDX16 (64-bit) */
            uint32_t sdata = (dw0 >> 6) & 0x7Fu;
            pc += 4ull; /* dw1 */
            for (uint32_t k = 0u; k < 16u && (sdata + k) < 32u; k++) {{
                s[sdata + k] = u32_f32(sgpr_in[k]);
            }}
        }} else if ((dw0 & 0xFC000000u) == 0xE0000000u) {{ /* MUBUF_LOAD (64-bit) */
            uint32_t dw1 = arena_r32(pc);
            pc += 4ull;
            uint32_t attr = dw0 & 0xFFFu;
            uint32_t vdata = (dw1 >> 24) & 0xFFu;
            uint64_t base = vb_va + (uint64_t)vidx * (uint64_t)vb_stride;
            if (attr == 0u && vdata + 3u < 32u) {{
                for (uint32_t k = 0u; k < 4u; k++) v[vdata + k] = u32_f32(arena_r32(base + k * 4u));
            }} else if (attr == 1u && vdata + 3u < 32u) {{
                for (uint32_t k = 0u; k < 4u; k++) v[vdata + k] = u32_f32(arena_r32(base + 16u + k * 4u));
            }} else if (attr == 2u && vdata + 1u < 32u) {{
                v[vdata + 0u] = u32_f32(arena_r32(base + 32u));
                v[vdata + 1u] = u32_f32(arena_r32(base + 36u));
            }}
        }} else if ((dw0 & 0xFC000000u) == 0xF8000000u) {{ /* EXP (64-bit) */
            uint32_t dw1 = arena_r32(pc);
            pc += 4ull;
            uint32_t tgt = (dw0 >> 4) & 0x3Fu;
            uint32_t r0 = dw1 & 0xFFu, r1 = (dw1 >> 8) & 0xFFu, r2 = (dw1 >> 16) & 0xFFu, r3 = (dw1 >> 24) & 0xFFu;
            float e0 = (r0 < 32u) ? v[r0] : 0.0f, e1 = (r1 < 32u) ? v[r1] : 0.0f;
            float e2 = (r2 < 32u) ? v[r2] : 0.0f, e3 = (r3 < 32u) ? v[r3] : 1.0f;
            if (tgt == 12u) {{ pos0[0]=e0; pos0[1]=e1; pos0[2]=e2; pos0[3]=e3; }}
            else if (tgt == 32u) {{ par0[0]=e0; par0[1]=e1; par0[2]=e2; par0[3]=e3; }}
            else if (tgt == 33u) {{ par1[0]=e0; par1[1]=e1; par1[2]=e2; par1[3]=e3; }}
        }} else {{ /* VOP2 (32-bit): V_MUL_F32 (0x08), V_FMAC_F32 (0x2B) */
            uint32_t op = (dw0 >> 25) & 0x3Fu;
            uint32_t vd = (dw0 >> 17) & 0xFFu;
            uint32_t v1 = (dw0 >> 9) & 0xFFu;
            uint32_t s0 = dw0 & 0x1FFu;
            float a = (s0 >= 256u && s0 < 288u) ? v[s0 - 256u] : ((s0 < 32u) ? s[s0] : 0.0f);
            float b = (v1 < 32u) ? v[v1] : 0.0f;
            if (vd < 32u) {{
                if (op == 0x08u) v[vd] = a * b;
                else if (op == 0x2Bu) v[vd] += a * b;
            }}
        }}
    }}
    out10[0]=pos0[0]; out10[1]=pos0[1]; out10[2]=pos0[2]; out10[3]=pos0[3];
    out10[4]=par0[0]; out10[5]=par0[1]; out10[6]=par0[2]; out10[7]=par0[3];
    out10[8]=par1[0]; out10[9]=par1[1];
}}

/* Decode & verify REAL AMD RDNA 2 (GFX10.3) Binary Pixel Shader words in WC_GARLIC! */
static int ps5_inspect_rdna2_ps(uint64_t pc) {{
    uint32_t shimmer = 0u;
    g_rdna2_ps_ops_decoded = 0u;
    g_rdna2_ps_shimmer = 0u;
    if ((pc & 3ull) != 0ull) return 0;
    for (uint32_t step = 0u; step < 64u; step++) {{
        if (pc > (uint64_t)ARENA_SIZE - 4ull) return 0;
        uint32_t dw0 = arena_r32(pc);
        pc += 4ull;
        if (dw0 == 0xBF810000u) {{ /* S_ENDPGM */
            if (!step) return 0;
            g_rdna2_ps_ops_decoded = step + 1u;
            g_rdna2_ps_shimmer = shimmer;
            return 1;
        }}
        if (dw0 == 0xBF8C0000u) continue;
        int vop3 = (dw0 & 0xFF000000u) == 0xD5000000u;
        if ((dw0 & 0xFC000000u) == 0xF0000000u ||
            (dw0 & 0xFC000000u) == 0xF8000000u || vop3) {{
            if (pc > (uint64_t)ARENA_SIZE - 4ull) return 0;
            pc += 4ull;
            if (vop3) shimmer = 1u;
        }} else if ((dw0 & 0xFE000000u) == 0x7E000000u) {{
            uint32_t op1 = (dw0 >> 9) & 0xFFu;
            if (op1 != 0x35u && op1 != 0x36u) return 0;
            shimmer = 1u;
        }} else return 0;
    }}
    return 0;
}}

/* Parse REAL AMD PM4 Type-3 AGC DrawCommandBuffer submitted via SYS_agc_submit (681) */
static void ps5_execute_agc_dcb(uint64_t dcb_va, uint32_t dwords) {{
    uint64_t vs_va = 0ull, ps_va = 0ull;
    uint32_t vs_sgpr[18];
    uint32_t ps_sgpr[4];
    memset(vs_sgpr, 0, sizeof(vs_sgpr));
    memset(ps_sgpr, 0, sizeof(ps_sgpr));
    g_out_vert_count = 0u;

    uint32_t i = 0u;
    while (i < dwords) {{
        uint32_t hdr = arena_r32(dcb_va + (uint64_t)i * 4ull);
        if (((hdr >> 30) & 3u) != 3u) {{ i++; continue; }}
        uint32_t count = ((hdr >> 16) & 0x3FFFu) + 1u;
        uint32_t op = (hdr >> 8) & 0xFFu;
        if (i + 1u + count > dwords) break;
        g_pm4_packets++;

        if (op == 0x76u && count >= 2u) {{ /* IT_SET_SH_REG */
            uint32_t reg = arena_r32(dcb_va + (uint64_t)(i + 1u) * 4ull);
            uint32_t n = count - 1u;
            if (reg == 0x0048u && n >= 2u) {{
                uint64_t lo = arena_r32(dcb_va + (uint64_t)(i + 2u) * 4ull);
                uint64_t hi = arena_r32(dcb_va + (uint64_t)(i + 3u) * 4ull);
                vs_va = (lo << 8) | (hi << 40);
            }} else if (reg == 0x0008u && n >= 2u) {{
                uint64_t lo = arena_r32(dcb_va + (uint64_t)(i + 2u) * 4ull);
                uint64_t hi = arena_r32(dcb_va + (uint64_t)(i + 3u) * 4ull);
                ps_va = (lo << 8) | (hi << 40);
            }} else if (reg == 0x004Cu) {{
                for (uint32_t k = 0u; k < n && k < 18u; k++) {{
                    vs_sgpr[k] = arena_r32(dcb_va + (uint64_t)(i + 2u + k) * 4ull);
                }}
            }} else if (reg == 0x000Cu) {{
                for (uint32_t k = 0u; k < n && k < 4u; k++) {{
                    ps_sgpr[k] = arena_r32(dcb_va + (uint64_t)(i + 2u + k) * 4ull);
                }}
            }}
        }} else if (op == 0x27u && count >= 5u) {{ /* IT_DRAW_INDEX_2 */
            uint64_t ib_va = (uint64_t)arena_r32(dcb_va + (uint64_t)(i + 2u) * 4ull) |
                             ((uint64_t)arena_r32(dcb_va + (uint64_t)(i + 3u) * 4ull) << 32);
            uint32_t icnt = arena_r32(dcb_va + (uint64_t)(i + 4u) * 4ull);
            uint64_t vdesc_va = (uint64_t)vs_sgpr[16] | ((uint64_t)vs_sgpr[17] << 32);
            uint64_t tdesc_va = (uint64_t)ps_sgpr[0] | ((uint64_t)ps_sgpr[1] << 32);

            if (!ps_va || !ps5_inspect_rdna2_ps(ps_va) ||
                icnt > PS5_MAX_VERTS - g_out_vert_count ||
                ib_va > ARENA_SIZE || (uint64_t)icnt * 4ull > ARENA_SIZE - ib_va) {{
                g_bus.fault_count++;
                return;
            }}
            uint64_t vd0 = arena_r64(vdesc_va);
            uint64_t vb_va = vd0 & 0xFFFFFFFFFFFFull;
            uint32_t vb_stride = (uint32_t)((vd0 >> 48) & 0x3FFFu);
            if (vb_stride == 0u) vb_stride = 40u;

            uint64_t td0 = arena_r64(tdesc_va);
            uint64_t tex_va = (td0 & 0xFFFFFFFFFFull) << 8;
            if (!g_tex_uploaded && tex_va + 512u * 512u * 4u <= (uint64_t)ARENA_SIZE) {{
                memcpy(g_out_tex, g_arena + tex_va, 512u * 512u * 4u);
                g_tex_uploaded = 1u;
            }}

            for (uint32_t k = 0u; k < icnt; k++) {{
                uint32_t vidx = arena_r32(ib_va + (uint64_t)k * 4ull);
                ps5_exec_rdna2_vs_vertex(vs_va, vs_sgpr, vb_va, vb_stride, vidx, &g_out_verts[g_out_vert_count * 10u]);
                g_out_vert_count++;
            }}
        }} else if (op == 0x49u && count >= 6u) {{ /* IT_RELEASE_MEM */
            uint64_t eop_va = (uint64_t)arena_r32(dcb_va + (uint64_t)(i + 3u) * 4ull) |
                              ((uint64_t)arena_r32(dcb_va + (uint64_t)(i + 4u) * 4ull) << 32);
            uint64_t fence = (uint64_t)arena_r32(dcb_va + (uint64_t)(i + 5u) * 4ull) |
                             ((uint64_t)arena_r32(dcb_va + (uint64_t)(i + 6u) * 4ull) << 32);
            arena_w64(eop_va, fence);
            g_last_eop = (uint32_t)fence;
        }}
        i += 1u + count;
    }}
}}

/* Authentic FreeBSD / Prospero 0F 05 Syscall Bridge */
static void ps5_on_import(janus_x64_cpu_t *c, uint32_t import_id) {{
    if (import_id != 0xFFFF0000u && (import_id & 0xFF000000u) != 0x5C000000u) {{ c->r[X64_RAX] = 0ull; return; }}
    uint32_t sys = (import_id == 0xFFFF0000u) ? ((uint32_t)c->r[X64_RAX] & 0xFFFFu) : (import_id & 0xFFFFu);
    g_syscalls++;
    if (sys == 4u) {{ /* SYS_write */
        c->r[X64_RAX] = c->r[X64_RDX];
    }} else if (sys == 232u) {{ /* SYS_clock_gettime */
        uint64_t ts_va = c->r[X64_RSI];
        uint64_t total_ns = (uint64_t)g_frame_num * 16666667ull;
        arena_w64(ts_va + 0ull, total_ns / 1000000000ull);
        arena_w64(ts_va + 8ull, total_ns % 1000000000ull);
        c->r[X64_RAX] = 0ull;
    }} else if (sys == 681u) {{ /* SYS_agc_submit */
        ps5_execute_agc_dcb(c->r[X64_RDI], (uint32_t)c->r[X64_RSI]);
        if (g_bus.fault_count) {{ c->halted = 1; return; }}
        g_frame_num++;
        c->r[X64_RAX] = 0ull;
    }} else if (sys == 682u) {{ /* SYS_pad_open */
        c->r[X64_RAX] = 1ull;
    }} else if (sys == 683u) {{ /* SYS_pad_read_state */
        uint64_t pva = c->r[X64_RSI];
        if (pva + 24ull <= (uint64_t)ARENA_SIZE) {{
            uint8_t *p = g_arena + pva;
            memset(p, 0, 24u);
            memcpy(p, &g_pad_buttons, 4u);
            p[4] = g_pad_lx; p[5] = g_pad_ly; p[6] = g_pad_rx; p[7] = g_pad_ry;
            p[12] = 1u; /* connected */
        }}
        c->r[X64_RAX] = 0ull;
    }} else if (sys == 684u) {{ /* SYS_pad_set_vibration */
        uint64_t vva = c->r[X64_RSI];
        if (vva + 2ull <= (uint64_t)ARENA_SIZE) {{
            g_vib_packed = ((uint32_t)g_arena[vva] << 8) | (uint32_t)g_arena[vva + 1u];
        }}
        c->r[X64_RAX] = 0ull;
    }} else if (sys == 685u) {{ /* SYS_audio_open */
        c->r[X64_RAX] = 2ull;
    }} else if (sys == 686u) {{ /* SYS_audio_output (800 stereo int16 samples @ 48 kHz) */
        uint64_t pcm_va = c->r[X64_RSI];
        if (pcm_va + sizeof(g_out_pcm) <= (uint64_t)ARENA_SIZE) {{
            memcpy(g_out_pcm, g_arena + pcm_va, sizeof(g_out_pcm));
            g_pcm_frames++;
        }}
        c->r[X64_RAX] = 0ull;
    }} else {{
        c->r[X64_RAX] = 0ull;
    }}
}}

static void ps5_update_fnv(void) {{
    uint64_t h = 14695981039346656037ull;
    const uint8_t *b = (const uint8_t *)g_out_verts;
    uint32_t n = g_out_vert_count * 40u;
    for (uint32_t i = 0u; i < n; i++) {{ h ^= b[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h;
    g_fnv_hi = (uint32_t)(h >> 32);
}}

int32_t janus_wasm_ps5_init(void) {{
    memset(&g_bus, 0, sizeof(g_bus));
    memset(g_img, 0, sizeof(g_img));
    memcpy(g_img, g_elf_init, sizeof(g_elf_init));
    memset(g_stack, 0, sizeof(g_stack));
    memset(g_arena, 0, sizeof(g_arena));
    memset(g_out_pcm, 0, sizeof(g_out_pcm));
    g_out_vert_count = 0u;
    g_tex_uploaded = 0u;
    g_pcm_frames = 0u;
    g_frame_num = 0u;
    g_pm4_packets = 0u;
    g_rdna2_vs_ops_exec = 0u;
    g_rdna2_ps_ops_decoded = 0u;
    g_rdna2_ps_shimmer = 0u;
    g_last_eop = 0u;
    g_vib_packed = 0u;
    g_syscalls = 0u;
    g_total_blocks = 0ull;
    g_audio_submits = 0u;
    memset(g_audio_pcm, 0, sizeof(g_audio_pcm));
    g_pad_buttons = 0u;
    g_pad_lx = 128u; g_pad_ly = 128u; g_pad_rx = 128u; g_pad_ry = 128u;
    janus_x64_bus_map(&g_bus, IMG_BASE,   IMG_SIZE,   g_img,   0u);
    janus_x64_bus_map(&g_bus, STACK_BASE, STACK_SIZE, g_stack, 0u);
    janus_x64_bus_map(&g_bus, ARENA_BASE, ARENA_SIZE, g_arena, 0u);
    janus_harden_reset();
    return 1;
}}

int32_t janus_wasm_ps5_step_frame(uint32_t buttons, uint32_t lx, uint32_t ly, uint32_t rx, uint32_t ry) {{
    g_pad_buttons = buttons;
    g_pad_lx = (uint8_t)lx; g_pad_ly = (uint8_t)ly; g_pad_rx = (uint8_t)rx; g_pad_ry = (uint8_t)ry;
    g_vib_packed = 0u;
    janus_x64_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &g_bus;
    cpu.on_import = ps5_on_import;
    cpu.r[X64_RSP] = STACK_BASE + STACK_SIZE - 0x1000ull;
    cpu.r[X64_RDI] = ARENA_BASE;
    cpu.r[X64_RSI] = GARLIC_VA;
    cpu.r[X64_RDX] = ONION_VA;
    cpu.r[X64_RCX] = 1ull; /* 1 frame per step */
    janus_harden_reset();
    janus_harden_set_max_blocks(50000000ull);
    ps5p_call(&cpu, 0x{drv.entry_va:x}ull);
    g_total_blocks += g_janus_harden.steps;
    if (g_bus.fault_count != 0u || g_janus_harden.last_error != 0) return g_janus_harden.last_error ? g_janus_harden.last_error : -1;
    ps5_update_fnv();
    return (int32_t)g_out_vert_count;
}}

uint32_t janus_wasm_ps5_get_verts_ptr(void) {{ return (uint32_t)(uintptr_t)g_out_verts; }}
uint32_t janus_wasm_ps5_get_vert_count(void) {{ return g_out_vert_count; }}
uint32_t janus_wasm_ps5_get_tex_ptr(void) {{ return (uint32_t)(uintptr_t)g_out_tex; }}
uint32_t janus_wasm_ps5_get_tex_uploaded(void) {{ return g_tex_uploaded; }}
uint32_t janus_wasm_ps5_get_pcm_ptr(void) {{ return (uint32_t)(uintptr_t)g_out_pcm; }}
uint32_t janus_wasm_ps5_get_pcm_frames(void) {{ return g_pcm_frames; }}
uint32_t janus_wasm_ps5_get_pm4_packets(void) {{ return g_pm4_packets; }}
uint32_t janus_wasm_ps5_get_rdna2_vs_ops(void) {{ return g_rdna2_vs_ops_exec; }}
uint32_t janus_wasm_ps5_get_rdna2_ps_ops(void) {{ return g_rdna2_ps_ops_decoded; }}
uint32_t janus_wasm_ps5_get_rdna2_shimmer(void) {{ return g_rdna2_ps_shimmer; }}
uint32_t janus_wasm_ps5_get_eop(void) {{ return g_last_eop; }}
uint32_t janus_wasm_ps5_get_vib(void) {{ return g_vib_packed; }}
uint32_t janus_wasm_ps5_get_syscalls(void) {{ return g_syscalls; }}
uint32_t janus_wasm_get_frame_num(void) {{ return g_frame_num; }}
uint32_t janus_wasm_get_fnv_lo(void) {{ return g_fnv_lo; }}
uint32_t janus_wasm_get_fnv_hi(void) {{ return g_fnv_hi; }}
uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count + g_bus.trap_count; }}
uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_total_blocks; }}
uint32_t janus_wasm_get_audio_ptr(void) {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
uint32_t janus_wasm_get_audio_len(void) {{ return PS4_AUDIO_FRAMES; }}
uint32_t janus_wasm_ps4_get_audio_submits(void) {{ return g_audio_submits; }}

int32_t janus_wasm_inject_fault(int32_t mode) {{
    janus_harden_canary_frame_t fr; janus_harden_canary_init(&fr);
    if (mode == 1) {{ fr.tail_canary ^= 1ull; return janus_harden_check_canary(&fr); }}
    if (mode == 2) {{ uint8_t d[8], s[16]; memset(s, 0x41, sizeof(s)); return janus_harden_guard_buffer_write(d, 8u, 4u, s, 8u, &fr); }}
    if (mode == 3) {{ return janus_harden_cfi_valid(0xDEADBEEF12345678ull) ? 0 : JANUS_HARDEN_ERR_CFI; }}
    if (mode == 4) {{ return janus_harden_check_mmio(0xFFFFFFFFFFFFFFFCull, 8u, 0ull, 0x100000000ull); }}
    if (mode == 5) {{ uint64_t steps = 100ull; return janus_harden_step_budget(&steps, 100ull); }}
    return 0;
}}
''',
            encoding="utf-8",
        )
        c_files.append(main_c)

        exports = [
            "janus_wasm_ps5_init",
            "janus_wasm_ps5_step_frame",
            "janus_wasm_ps5_get_verts_ptr",
            "janus_wasm_ps5_get_vert_count",
            "janus_wasm_ps5_get_tex_ptr",
            "janus_wasm_ps5_get_tex_uploaded",
            "janus_wasm_ps5_get_pcm_ptr",
            "janus_wasm_ps5_get_pcm_frames",
            "janus_wasm_ps5_get_pm4_packets",
            "janus_wasm_ps5_get_rdna2_vs_ops",
            "janus_wasm_ps5_get_rdna2_ps_ops",
            "janus_wasm_ps5_get_rdna2_shimmer",
            "janus_wasm_ps5_get_eop",
            "janus_wasm_ps5_get_vib",
            "janus_wasm_ps5_get_syscalls",
            "janus_wasm_get_frame_num",
            "janus_wasm_get_fnv_lo",
            "janus_wasm_get_fnv_hi",
            "janus_wasm_get_fault_count",
            "janus_wasm_get_block_count",
            "janus_wasm_get_audio_ptr",
            "janus_wasm_get_audio_len",
            "janus_wasm_ps4_get_audio_submits",
            "janus_wasm_inject_fault",
        ]
        _compile_wasm_shards(clang, wasm_ld, wdir, c_files, out_p, exports, initial_memory=33554432)
        wasm_bytes = out_p.read_bytes()
        return {
            "demo": "ps5_prospero_rdna2_3d",
            "elf_sha256": elf_sha,
            "elf_size": len(elf_bytes),
            "blocks": lift.block_count,
            "insns": lift.insn_count,
            "entry_va": f"0x{drv.entry_va:08x}",
            "wasm_path": str(out_p),
            "wasm_size": len(wasm_bytes),
            "wasm_sha256": hashlib.sha256(wasm_bytes).hexdigest(),
            "elapsed_s": round(time.monotonic() - t0, 2),
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
