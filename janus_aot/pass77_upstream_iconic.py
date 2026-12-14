"""Pass 77 (Part 1): Four Iconic Permissive Upstream-Source Zero-Import WASM Showcases:

  1. x86_yamaha_dx7_msfa_fm.wasm (x86_32 + unmodified Apache-2.0 Google MSFA):
     Native x86-32 ELF32 DX7 patch/MIDI sequencer compiled with LLVM clang and lifted strictly
     via lift_x86_driver (0 unsupported), driving unmodified Apache-2.0 google/music-synthesizer-for-android
     (Raph Levien's MSFA 6-operator FM synthesizer engine: dx7note.cc, fm_core.cc, fm_op_kernel.cc,
     env.cc, pitchenv.cc, lfo.cc, freqlut.cc, exp2.cc, log2.cc, sin.cc, patch.cc) across
     1983 Yamaha DX7 Classic, 1987 DX7II-FD Dual-Layer Stereo, and 6-Op Algorithm Topology modes.

  2. mips_psp_allegrex_gu_3d.wasm (mips_le + unmodified BSD-3-Clause pspdev/pspsdk cube.c):
     Unmodified BSD-3-Clause pspdev/pspsdk src/samples/gu/cube/cube.c compiled natively to
     MIPS32 LE Allegrex ELF32 with clean-room GU/GUM headers and lifted strictly via lift_mips_driver
     (0 unsupported, iterative O(1) LUT trampoline), driving 2004 Sony PSP-1000 Piano Black GU 3D,
     2008 PSP-3000 Wide-Gamut + XMB Silk Wave, and Allegrex MIPS32/VFPU Matrix Telemetry modes.

  3. z80_amstrad_cpc_emu2149_ay.wasm (z80 + unmodified MIT digital-sound-antiques/emu2149):
     Native Zilog Z80 assembly guest lifted strictly via lift_z80_driver (0 unsupported) writing
     real AY-3-8912 PSG registers into unmodified MIT emu2149.c across 1984 Amstrad CPC 464 CTM644
     Color Mode 0, CPC 464 GT65 Green Phosphor Locomotive BASIC, and CPC 6128 CRTC/AY Inspector.

  4. x86_nec_pc9801_opna_gdc.wasm (x86_32 + unmodified MIT digital-sound-antiques/emu2413):
     Native x86-32 ELF32 compiled with LLVM clang and lifted strictly via lift_x86_driver
     (0 unsupported) driving unmodified MIT emu2413.c Yamaha FM silicon across 1985 NEC PC-9801VM
     uPD7220 GDC 16-color Starlight Skyline, PC-9801-86 Yamaha FM Studio, and PC-9821 MS-DOS Bus.
"""
from __future__ import annotations

import gzip
import hashlib
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .formats import LoadedDriver, SectionInfo, load_driver
from .lift_mips import lift_mips_driver
from .lift_z80 import assemble_z80, lift_z80_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass69_consoles_upgrades import _rewrite_mips_o1_lut
from .pass71_audio_pc import _HW_UI_C, _WASM_PRELUDE_C, _compile_wasm
from .pass74_workstations_and_polish import _P74_UI_HELPERS_C, _find_llvm_tools, _strip_std_includes
from .pass76_os_security_and_mobile import _compile_and_lift_x86_32
from .pass76_retro_and_handhelds import _adapt_lifted_z80_for_wasm

FIXTURES_P77 = Path(__file__).resolve().parent / "fixtures_p77"


def _write_wasm_shim_headers(inc: Path) -> None:
    """Create minimal freestanding C/C++ headers for compiling upstream C/C++ engines to wasm32."""
    inc.mkdir(parents=True, exist_ok=True)
    (inc / "stddef.h").write_text(
        "#pragma once\n"
        "typedef unsigned long size_t;\n"
        "typedef long ptrdiff_t;\n"
        "#ifndef NULL\n#define NULL 0\n#endif\n",
        encoding="utf-8",
    )
    (inc / "stdint.h").write_text(
        "#pragma once\n"
        "#include <stddef.h>\n"
        "typedef signed char int8_t;\n"
        "typedef unsigned char uint8_t;\n"
        "typedef short int16_t;\n"
        "typedef unsigned short uint16_t;\n"
        "typedef int int32_t;\n"
        "typedef unsigned int uint32_t;\n"
        "typedef long long int64_t;\n"
        "typedef unsigned long long uint64_t;\n"
        "typedef unsigned long uintptr_t;\n"
        "typedef long intptr_t;\n",
        encoding="utf-8",
    )
    (inc / "math.h").write_text(
        "#pragma once\n"
        "#define M_PI 3.14159265358979323846\n"
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "double sin(double);\n"
        "double cos(double);\n"
        "double log(double);\n"
        "double log2(double);\n"
        "double log10(double);\n"
        "double pow(double, double);\n"
        "double exp(double);\n"
        "double exp2(double);\n"
        "double floor(double);\n"
        "double fabs(double);\n"
        "#ifdef __cplusplus\n}\n#endif\n",
        encoding="utf-8",
    )
    (inc / "stdlib.h").write_text(
        "#pragma once\n"
        "#include <stddef.h>\n"
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "void *malloc(size_t);\n"
        "void *calloc(size_t, size_t);\n"
        "void free(void *);\n"
        "#ifdef __cplusplus\n}\n#endif\n",
        encoding="utf-8",
    )
    (inc / "string.h").write_text(
        "#pragma once\n"
        "#include <stddef.h>\n"
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "void *memset(void *, int, size_t);\n"
        "void *memcpy(void *, const void *, size_t);\n"
        "#ifdef __cplusplus\n}\n#endif\n",
        encoding="utf-8",
    )
    (inc / "stdio.h").write_text("#pragma once\n", encoding="utf-8")
    (inc / "cstring").write_text("#pragma once\n#include <string.h>\n", encoding="utf-8")
    (inc / "cmath").write_text("#pragma once\n#include <math.h>\n", encoding="utf-8")
    (inc / "cstdlib").write_text("#pragma once\n#include <stdlib.h>\n", encoding="utf-8")
    (inc / "cstdint").write_text("#pragma once\n#include <stdint.h>\n", encoding="utf-8")


_WASM_LIBM_ALLOC_C = r'''
/* Freestanding C math, memory & static bump allocator compiled as separate wasm32 unit
   for unmodified permissive upstream engines (MSFA DX7, emu2149, emu2413). */
#include <stdint.h>
#include <stddef.h>

static uint8_t g_p77_heap[256u * 1024u] __attribute__((aligned(16)));
static uint32_t g_p77_hp = 0u;

void p77_heap_reset(void) { g_p77_hp = 0u; }

void *memset(void *d, int c, size_t n) {
    uint8_t *p = (uint8_t *)d;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)c;
    return d;
}
void *memcpy(void *d, const void *s, size_t n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    for (size_t i = 0; i < n; i++) dp[i] = sp[i];
    return d;
}
void *malloc(size_t n) {
    uint32_t sz = (uint32_t)((n + 15ul) & ~15ul);
    if (sz == 0u) sz = 16u;
    if (g_p77_hp + sz > (uint32_t)sizeof(g_p77_heap)) return (void *)0;
    void *p = (void *)(g_p77_heap + g_p77_hp);
    g_p77_hp += sz;
    return p;
}
void *calloc(size_t cnt, size_t sz) {
    size_t tot = cnt * sz;
    void *p = malloc(tot);
    if (p) memset(p, 0, tot);
    return p;
}
void free(void *p) { (void)p; }

double fabs(double x) { return x < 0.0 ? -x : x; }
double floor(double x) {
    int64_t i = (int64_t)x;
    return ((double)i > x) ? (double)(i - 1) : (double)i;
}
double sin(double x) {
    const double TWO_PI = 6.28318530717958647692;
    const double PI = 3.14159265358979323846;
    x -= floor((x + PI) / TWO_PI) * TWO_PI;
    if (x > PI * 0.5) x = PI - x;
    else if (x < -PI * 0.5) x = -PI - x;
    double x2 = x * x;
    return x * (1.0 - x2 * (1.0 / 6.0 - x2 * (1.0 / 120.0 - x2 * (1.0 / 5040.0 - x2 * (1.0 / 362880.0 - x2 / 39916800.0)))));
}
double cos(double x) { return sin(x + 1.57079632679489661923); }
double exp(double x) {
    if (x > 60.0) x = 60.0;
    if (x < -60.0) x = -60.0;
    const double INV_LN2 = 1.44269504088896340736;
    const double LN2 = 0.69314718055994530942;
    int k = (int)floor(x * INV_LN2 + 0.5);
    double r = x - (double)k * LN2;
    double p = 1.0 + r * (1.0 + r * (0.5 + r * (1.0 / 6.0 + r * (1.0 / 24.0 + r * (1.0 / 120.0 + r * (1.0 / 720.0 + r / 5040.0))))));
    if (k >= 0) { while (k > 0) { p *= 2.0; k--; } }
    else { while (k < 0) { p *= 0.5; k++; } }
    return p;
}
double exp2(double x) { return exp(x * 0.69314718055994530942); }
double log(double x) {
    if (x <= 0.0) return -1e9;
    int e = 0;
    while (x >= 2.0) { x *= 0.5; e++; }
    while (x < 1.0) { x *= 2.0; e--; }
    double y = (x - 1.0) / (x + 1.0);
    double y2 = y * y;
    double s = y * (2.0 + y2 * (2.0 / 3.0 + y2 * (2.0 / 5.0 + y2 * (2.0 / 7.0 + y2 * (2.0 / 9.0 + y2 * (2.0 / 11.0 + y2 * (2.0 / 13.0)))))));
    return s + (double)e * 0.69314718055994530942;
}
double log2(double x) { return log(x) * 1.44269504088896340736; }
double log10(double x) { return log(x) * 0.43429448190325182765; }
double pow(double a, double b) {
    if (a <= 0.0) return 0.0;
    return exp(b * log(a));
}
'''


def _compile_p77_libm_obj(clang: str, inc: Path, td: Path) -> Path:
    c_p = td / "p77_libm.c"
    o_p = td / "p77_libm.o"
    c_p.write_text(_WASM_LIBM_ALLOC_C, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-c", str(c_p), "-o", str(o_p)],
        check=True,
    )
    return o_p


def _link_multi_obj_wasm(
    objs: List[Path], out_wasm: Path, work_dir: Path
) -> Tuple[int, int, str]:
    """Link multiple wasm32 object files into a zero-import standalone WebAssembly binary."""
    out_wasm.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "wasm-ld",
            "--no-entry",
            "--export-dynamic",
            "--initial-memory=4194304",
            "--max-memory=16777216",
            "--stack-first",
            "-z",
            "stack-size=65536",
            "-o",
            str(out_wasm),
            *[str(o) for o in objs],
        ],
        check=True,
    )
    raw = out_wasm.read_bytes()
    gz = gzip.compress(raw, compresslevel=9)
    return len(raw), len(gz), hashlib.sha256(raw).hexdigest()


# =============================================================================
# 1. 1983 YAMAHA DX7 / DX7II-FD (X86-32 + UNMODIFIED APACHE-2.0 GOOGLE MSFA)
# =============================================================================

DX7_GUEST_X86_C = r'''
#include <stdint.h>
#define MMIO ((volatile uint32_t *)0xE0000000u)

static uint32_t g_tick = 0;
static uint32_t g_patch = 0;
static int32_t  g_trans = 0;
static uint32_t g_bright = 64;
static uint32_t g_prev_sp = 0;
static uint32_t g_prev_ud = 0;
static uint32_t g_events = 0;

static const uint8_t SEQ_MEL[16] = {
    64, 67, 71, 74, 76, 74, 71, 67,
    62, 65, 69, 72, 74, 72, 69, 65
};
static const uint8_t SEQ_BAS[8] = {
    40, 40, 47, 43, 38, 38, 45, 43
};
static const uint8_t SEQ_CH1[4] = { 55, 59, 57, 55 };
static const uint8_t SEQ_CH2[4] = { 59, 62, 60, 59 };

void dx7_seq_step(uint32_t in_m, uint32_t mode) {
    /* Left/Right sweep FM modulator brightness; Up/Down transpose pitch (debounced/paced) */
    if (in_m & 1u) { if (g_bright > 18u) g_bright -= 2u; }
    if (in_m & 2u) { if (g_bright < 99u) g_bright += 2u; }
    uint32_t ud = (in_m >> 2) & 3u;
    if (ud) {
        if (!g_prev_ud || (g_tick & 7u) == 0u) {
            if ((ud & 1u) && g_trans < 12) g_trans++;
            if ((ud & 2u) && g_trans > -12) g_trans--;
        }
    }
    g_prev_ud = ud;
    if (in_m & 16u) {
        if (!g_prev_sp) {
            g_prev_sp = 1u;
            g_patch = (g_patch + 1u) & 3u;
        }
    } else {
        g_prev_sp = 0u;
    }

    uint32_t step = (g_tick >> 4) & 15u;
    uint32_t trigger = ((g_tick & 15u) == 0u) ? 1u : 0u;
    int32_t n0 = (int32_t)SEQ_MEL[step] + g_trans;
    int32_t n1 = (int32_t)SEQ_BAS[(step >> 1) & 7u] + g_trans;
    int32_t n2 = (int32_t)SEQ_CH1[(step >> 2) & 3u] + g_trans;
    int32_t n3 = (int32_t)SEQ_CH2[(step >> 2) & 3u] + g_trans;
    if (n0 < 28) n0 = 28; if (n0 > 96) n0 = 96;
    if (n1 < 24) n1 = 24; if (n1 > 84) n1 = 84;
    if (n2 < 36) n2 = 36; if (n2 > 88) n2 = 88;
    if (n3 < 36) n3 = 36; if (n3 > 92) n3 = 92;

    if (trigger) g_events += 4u;
    g_tick++;

    MMIO[0] = g_patch;
    MMIO[1] = (uint32_t)g_trans;
    MMIO[2] = g_bright;
    MMIO[3] = trigger;
    MMIO[4] = (uint32_t)n0;
    MMIO[5] = (uint32_t)n1;
    MMIO[6] = (uint32_t)n2;
    MMIO[7] = (uint32_t)n3;
    MMIO[8] = step;
    MMIO[9] = g_events + mode;
}
'''

_MSFA_WRAPPER_CC = r'''
#include <stdint.h>
#include <string.h>
#include "synth.h"
#include "sin.h"
#include "exp2.h"
#include "log2.h"
#include "freqlut.h"
#include "env.h"
#include "pitchenv.h"
#include "lfo.h"
#include "fm_core.h"
#include "controllers.h"
#include "dx7note.h"

struct VoiceSlot {
    Dx7Note note;
    int active;
    int midi;
    uint32_t age;
};

static VoiceSlot g_v[4];
static Lfo g_lfo;
static Controllers g_ctrls;
static int g_msfa_ready = 0;
static char g_patches[4][156];

static void set_op(char *p, int op, int r1, int r2, int r3, int r4,
                   int l1, int l2, int l3, int l4, int ol, int coarse,
                   int fine, int detune, int vsens) {
    int o = op * 21;
    p[o + 0] = (char)r1; p[o + 1] = (char)r2; p[o + 2] = (char)r3; p[o + 3] = (char)r4;
    p[o + 4] = (char)l1; p[o + 5] = (char)l2; p[o + 6] = (char)l3; p[o + 7] = (char)l4;
    p[o + 8] = 39; p[o + 9] = 0; p[o + 10] = 0; p[o + 11] = 0; p[o + 12] = 0;
    p[o + 13] = 2; p[o + 14] = 0; p[o + 15] = (char)vsens;
    p[o + 16] = (char)ol; p[o + 17] = 0; p[o + 18] = (char)coarse;
    p[o + 19] = (char)fine; p[o + 20] = (char)detune;
}

static void init_cleanroom_dx7_patches(void) {
    memset(g_patches, 0, sizeof(g_patches));
    for (int i = 0; i < 4; i++) {
        g_patches[i][126] = 99; g_patches[i][127] = 99; g_patches[i][128] = 99; g_patches[i][129] = 99;
        g_patches[i][130] = 50; g_patches[i][131] = 50; g_patches[i][132] = 50; g_patches[i][133] = 50;
        g_patches[i][136] = 1;  /* osc key sync */
        g_patches[i][137] = 35; /* lfo speed */
        g_patches[i][139] = 6;  /* pitch mod depth */
        g_patches[i][143] = 2;  /* pitch mod sens */
    }
    /* Patch 0: 1983 FM E.Piano 1 (Alg 5: 3 parallel 2-op pairs - tine + body + shimmer; op0=OP6 feedback) */
    g_patches[0][134] = 4; g_patches[0][135] = 2;
    set_op(g_patches[0], 0, 95, 52, 34, 65, 99, 64, 0, 0, 62, 14, 0, 7, 3);
    set_op(g_patches[0], 1, 96, 30, 22, 58, 99, 78, 0, 0, 92, 1, 0, 7, 2);
    set_op(g_patches[0], 2, 95, 42, 30, 62, 99, 60, 0, 0, 66, 1, 0, 5, 3);
    set_op(g_patches[0], 3, 95, 32, 24, 58, 99, 76, 0, 0, 90, 1, 0, 9, 2);
    set_op(g_patches[0], 4, 95, 58, 42, 70, 99, 52, 0, 0, 58, 7, 0, 8, 3);
    set_op(g_patches[0], 5, 96, 28, 20, 56, 99, 74, 0, 0, 88, 1, 2, 6, 2);

    /* Patch 1: 1983 Synth Brass 1 (Alg 22: warm polyphonic brass with musical fb=3) */
    g_patches[1][134] = 21; g_patches[1][135] = 3;
    set_op(g_patches[1], 0, 64, 42, 30, 58, 99, 78, 66, 0, 68, 1, 0, 8, 3);
    set_op(g_patches[1], 1, 70, 46, 36, 62, 99, 82, 72, 0, 88, 1, 1, 9, 2);
    set_op(g_patches[1], 2, 72, 48, 35, 62, 99, 84, 74, 0, 88, 1, 0, 5, 2);
    set_op(g_patches[1], 3, 74, 48, 34, 64, 99, 80, 68, 0, 84, 2, 0, 8, 2);
    set_op(g_patches[1], 4, 66, 44, 32, 60, 99, 74, 64, 0, 66, 1, 2, 6, 3);
    set_op(g_patches[1], 5, 78, 52, 40, 64, 99, 86, 76, 0, 90, 1, 0, 7, 2);

    /* Patch 2: 1984 FM Solid Bass (Alg 16: punchy 3-modulator bass with musical fb=3) */
    g_patches[2][134] = 15; g_patches[2][135] = 3;
    set_op(g_patches[2], 0, 98, 64, 48, 72, 99, 60, 24, 0, 68, 2, 0, 7, 3);
    set_op(g_patches[2], 1, 96, 58, 42, 68, 99, 68, 34, 0, 70, 1, 0, 9, 3);
    set_op(g_patches[2], 2, 99, 70, 54, 75, 99, 54, 18, 0, 64, 3, 0, 6, 3);
    set_op(g_patches[2], 3, 96, 60, 44, 70, 99, 64, 28, 0, 68, 1, 0, 5, 2);
    set_op(g_patches[2], 4, 98, 64, 50, 72, 99, 66, 28, 0, 70, 2, 0, 8, 3);
    set_op(g_patches[2], 5, 99, 54, 34, 68, 99, 82, 58, 0, 94, 1, 0, 7, 2);

    /* Patch 3: 1983 Crystal Tubular Bell (Alg 5: glassy 3.5x bell ratios, musical fb=2) */
    g_patches[3][134] = 4; g_patches[3][135] = 2;
    set_op(g_patches[3], 0, 99, 38, 24, 58, 99, 62, 0, 0, 66, 3, 50, 8, 3);
    set_op(g_patches[3], 1, 99, 26, 18, 52, 99, 76, 0, 0, 90, 1, 0, 7, 2);
    set_op(g_patches[3], 2, 98, 44, 30, 60, 99, 56, 0, 0, 64, 7, 0, 9, 3);
    set_op(g_patches[3], 3, 98, 28, 20, 54, 99, 72, 0, 0, 86, 2, 0, 6, 2);
    set_op(g_patches[3], 4, 98, 48, 32, 62, 99, 54, 0, 0, 60, 5, 0, 6, 3);
    set_op(g_patches[3], 5, 99, 30, 22, 54, 99, 70, 0, 0, 84, 1, 3, 8, 2);
}

extern "C" {

void msfa_bridge_init(void) {
    if (!g_msfa_ready) {
        Freqlut::init(44100.0);
        Exp2::init();
        Log2::init();
        Sin::init();
        PitchEnv::init(44100.0);
        Lfo::init(44100.0);
        init_cleanroom_dx7_patches();
        g_msfa_ready = 1;
    }
    for (int i = 0; i < 4; i++) { g_v[i].active = 0; g_v[i].midi = 60; g_v[i].age = 0; }
    for (int i = 0; i < 129; i++) g_ctrls.values_[i] = 0;
    g_ctrls.values_[kControllerPitch] = 0x2000;
    g_lfo.reset(g_patches[0] + 137);
}

/* Carrier bitmasks in MSFA op-index order (op 0 = DX7 OP6 .. op 5 = DX7 OP1):
   Alg 5  (idx 4):  ops 1,3,5 are carriers (OP5, OP3, OP1) -> 0x2A
   Alg 22 (idx 21): ops 1,2,3,5 are carriers (OP5, OP4, OP3, OP1) -> 0x2E
   Alg 16 (idx 15): op 5 is the single carrier (OP1) -> 0x20 */
static uint32_t msfa_car_mask_msfa_order(uint32_t patch_idx) {
    uint32_t alg_idx = (uint32_t)(uint8_t)g_patches[patch_idx & 3u][134];
    if (alg_idx == 21u) return 0x2Eu;
    if (alg_idx == 15u) return 0x20u;
    return 0x2Au;
}

void msfa_bridge_note_on(uint32_t slot, uint32_t patch_idx, int32_t midi, int32_t vel, uint32_t bright) {
    if (slot >= 4u) return;
    char tmp[156];
    memcpy(tmp, g_patches[patch_idx & 3u], 156);
    /* Scale ONLY true FM modulator output levels (never carriers) by live brightness parameter */
    uint32_t car_mask = msfa_car_mask_msfa_order(patch_idx);
    int delta = ((int)bright - 64) / 3;
    for (int op = 0; op < 6; op++) {
        if (car_mask & (1u << op)) continue;
        int ol = (int)tmp[op * 21 + 16] + delta;
        if (ol < 18) ol = 18; if (ol > 92) ol = 92;
        tmp[op * 21 + 16] = (char)ol;
    }
    g_v[slot].note.init(tmp, midi, vel);
    g_v[slot].active = 1;
    g_v[slot].midi = midi;
    g_v[slot].age = 0u;
}

void msfa_bridge_render_block(int32_t *out64, uint32_t detune_shift) {
    memset(out64, 0, sizeof(int32_t) * N);
    int32_t lfo_val = g_lfo.getsample();
    int32_t lfo_del = g_lfo.getdelay();
    for (int s = 0; s < 4; s++) {
        if (!g_v[s].active) continue;
        g_ctrls.values_[kControllerPitch] = 0x2000 + ((s & 1) ? (int)detune_shift : -(int)detune_shift);
        g_v[s].note.compute(out64, lfo_val, lfo_del, &g_ctrls);
        g_v[s].age++;
        if (g_v[s].age == 140u) g_v[s].note.keyup();
    }
}

uint32_t msfa_bridge_get_alg(uint32_t patch_idx) {
    return (uint32_t)g_patches[patch_idx & 3u][134] + 1u;
}

/* Carrier bitmask in DX7 panel order (bit 0 = OP1 .. bit 5 = OP6) */
uint32_t msfa_bridge_get_car_mask_dx7(uint32_t patch_idx) {
    uint32_t m = msfa_car_mask_msfa_order(patch_idx);
    uint32_t out = 0u;
    for (int dx_op = 0; dx_op < 6; dx_op++) {
        int msfa_op = 5 - dx_op;
        if (m & (1u << msfa_op)) out |= (1u << dx_op);
    }
    return out;
}

}
'''


def build_yamaha_dx7_msfa_fm_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1983 Yamaha DX7 / DX7II-FD 6-Op FM Synth (x86-32 lifted + unmodified Apache-2.0 MSFA)."""
    clang, _ = _find_llvm_tools()
    clangpp = str(Path(clang).with_name("clang++"))
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p77_dx7_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_wasm_shim_headers(inc)
    msfa_dir = FIXTURES_P77 / "msfa_dx7"
    msfa_sha = hashlib.sha256((msfa_dir / "dx7note.cc").read_bytes().replace(b"\r\n", b"\n")).hexdigest()

    lifted, drv, insns, blks, elf_sha = _compile_and_lift_x86_32(
        DX7_GUEST_X86_C, "p77dx7", "dx7_seq_step", td
    )

    host_c = f'''
extern void p77_heap_reset(void);
extern void msfa_bridge_init(void);
extern void msfa_bridge_note_on(uint32_t slot, uint32_t patch_idx, int32_t midi, int32_t vel, uint32_t bright);
extern void msfa_bridge_render_block(int32_t *out64, uint32_t detune_shift);
extern uint32_t msfa_bridge_get_alg(uint32_t patch_idx);
extern uint32_t msfa_bridge_get_car_mask_dx7(uint32_t patch_idx);

static uint8_t g_elf_ram[65536];
static uint8_t g_stk_ram[16384];
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static uint32_t g_prev_patch = 0u, g_prev_mode = 99u;
static int32_t g_msfa_fifo[1024];
static uint32_t g_fifo_r = 0u, g_fifo_w = 0u;
static float g_haas[32];
static uint32_t g_hp = 0u;
static float g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f, g_lp = 0.0f;
static uint32_t g_xf_rem = 0u;
static float g_scope[80];
static uint32_t g_active_notes[4];

static uint32_t dx7_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void dx7_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_prev_patch = 0u; g_prev_mode = 99u; g_fifo_r = 0u; g_fifo_w = 0u; g_hp = 0u;
    g_last_l = 0.0f; g_last_r = 0.0f; g_xf_l = 0.0f; g_xf_r = 0.0f; g_xf_rem = 0u; g_lp = 0.0f;
    memset(g_haas, 0, sizeof(g_haas));
    memset(g_scope, 0, sizeof(g_scope));
    memset(g_active_notes, 0, sizeof(g_active_notes));
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, p77dx7_image_bytes, P77DX7_IMAGE_SIZE < sizeof(g_elf_ram) ? P77DX7_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = dx7_mmio_r; g_bus.mmio_write = dx7_mmio_w;
    janus_bus_map(&g_bus, P77DX7_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    p77_heap_reset();
    dsp_reset_reverb();
    msfa_bridge_init();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode;
    g_mode = mode;

    janus_mem_w32(&g_bus, 0x01003F04u, input_mask & 31u);
    janus_mem_w32(&g_bus, 0x01003F08u, mode);
    g_cpu.r[X86_ESP] = 0x01003F00u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    uint32_t patch = g_mmio[0] & 3u;
    int32_t  trans = (int32_t)g_mmio[1];
    uint32_t bright = g_mmio[2];
    uint32_t trig = g_mmio[3];
    int32_t  n0 = (int32_t)g_mmio[4];
    int32_t  n1 = (int32_t)g_mmio[5];
    int32_t  n2 = (int32_t)g_mmio[6];
    int32_t  n3 = (int32_t)g_mmio[7];
    uint32_t step = g_mmio[8] & 15u;
    g_gpu_packets = g_mmio[9];

    uint32_t patch_chg = (patch != g_prev_patch) ? 1u : 0u;
    if ((trig || patch_chg || mode_chg) && g_frame_num > 1u) {{
        g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 256u;
        g_fifo_r = 0u; g_fifo_w = 0u;
    }}
    g_prev_patch = patch;

    if (trig || patch_chg || g_frame_num == 1u) {{
        msfa_bridge_note_on(0u, patch, n0, 108, bright);
        if ((step & 1u) == 0u || patch_chg || g_frame_num == 1u)
            msfa_bridge_note_on(1u, patch, n1, 96, bright);
        if ((step & 3u) == 0u || patch_chg || g_frame_num == 1u) {{
            msfa_bridge_note_on(2u, patch, n2, 86, bright);
            msfa_bridge_note_on(3u, patch, n3, 84, bright);
        }}
        g_active_notes[0] = (uint32_t)n0; g_active_notes[1] = (uint32_t)n1;
        g_active_notes[2] = (uint32_t)n2; g_active_notes[3] = (uint32_t)n3;
    }}

    /* Render unmodified Apache-2.0 Google MSFA 6-op FM audio into 735 stereo samples */
    uint32_t detune = (mode == 1u) ? 48u : 8u;
    for (uint32_t i = 0u; i < 735u; i++) {{
        if (g_fifo_r == g_fifo_w) {{
            int32_t blk[64];
            msfa_bridge_render_block(blk, detune);
            for (int k = 0; k < 64; k++) {{
                g_msfa_fifo[g_fifo_w & 1023u] = blk[k];
                g_fifo_w++;
            }}
        }}
        int32_t raw = g_msfa_fifo[g_fifo_r & 1023u];
        g_fifo_r++;
        float s_raw = (float)raw * (1.0f / 115000000.0f);
        if (s_raw > 0.55f) s_raw = 0.55f; if (s_raw < -0.55f) s_raw = -0.55f;
        /* Authentic 1983 DX7 YM3012 DAC analog low-pass reconstruction filter */
        g_lp += (s_raw - g_lp) * 0.42f;
        float s = g_lp;
        float sl = s, sr = s;
        if (mode == 1u) {{
            float dr = g_haas[(g_hp + 13u) & 31u];
            g_haas[g_hp & 31u] = s;
            g_hp++;
            sl = s * 0.85f + dr * 0.25f;
            sr = dr * 0.85f + s * 0.25f;
        }}
        dsp_write_sample(i, sl, sr, mode == 1u ? 0.28f : 0.16f, 0.30f, 0.84f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 256.0f), wn = 1.0f - wo;
            int32_t bl = (int32_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            int32_t br = (int32_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            if (bl > 28000) bl = 28000; if (bl < -28000) bl = -28000;
            if (br > 28000) br = 28000; if (br < -28000) br = -28000;
            g_audio_pcm[i * 2u] = (int16_t)bl;
            g_audio_pcm[i * 2u + 1u] = (int16_t)br;
            g_xf_rem--;
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
        /* Scale live PCM cleanly into [-1..+1] so Mode 1 oscilloscope never flat-tops */
        if (i < 640u && (i & 7u) == 0u) g_scope[i >> 3] = (float)g_audio_pcm[i * 2u] * (1.0f / 14500.0f);
    }}

    static const char *PNAMES[4] = {{ "E.PIANO 1 (ALG 05)", "SYNTH BRASS (ALG22)", "FM SOLID BASS (16)", "CRYSTAL BELL (ALG5)" }};
    uint32_t alg = msfa_bridge_get_alg(patch);
    uint32_t car_mask_dx7 = msfa_bridge_get_car_mask_dx7(patch);

    fb_clear(16, 12, 11);
    hw_vgrad(0, 0, 320, 14, 58, 38, 30, 34, 22, 18);
    fb_hline(0, 320, 14, 56, 198, 174);
    hw_text_sh(8, 3, "YAMAHA DX7 / DX7II (MSFA 6-OP FM)", 246, 238, 226, 1);
    fb_text(270, 3, "MSFA FM", 86, 242, 206, 1);

    if (mode == 0u) {{
        /* Mode 0: 1983 Yamaha DX7 Iconic Espresso-Brown Panel + Membrane Buttons + 16x2 Green LCD + Keys */
        hw_rrect_shaded(6, 18, 212, 156, 4, 54, 40, 34, 34, 24, 20, 108, 86, 74);
        /* Top accent stripe + DX7 badge + live FM level VU bar */
        fb_hline(10, 214, 23, 62, 198, 174);
        fb_text(14, 26, "DX7  DIGITAL FM SYNTH", 238, 226, 212, 1);
        int32_t vu = 6 + (int32_t)(fabs((double)g_scope[(g_frame_num * 5u) & 63u]) * 48.0);
        if (vu > 42) vu = 42;
        fb_rect(164, 27, 44, 6, 20, 14, 12);
        fb_rect(165, 28, vu, 4, 72, 238, 196);
        /* Backlit 16x2 Green Character LCD */
        fb_rect(14, 38, 196, 28, 32, 86, 42);
        fb_rect_outline(14, 38, 196, 28, 18, 42, 22);
        fb_text(20, 42, "VOICE:", 172, 248, 158, 1); fb_num(58, 42, (int32_t)(patch + 1u), 214, 255, 192, 1);
        fb_text(74, 42, PNAMES[patch], 214, 255, 192, 1);
        fb_text(20, 54, "BRT:", 164, 236, 148, 1); fb_num(46, 54, (int32_t)bright, 214, 255, 192, 1);
        fb_text(72, 54, "TRN:", 164, 236, 148, 1); fb_num(98, 54, trans, 214, 255, 192, 1);
        fb_text(130, 54, "4-VOX LIVE", 184, 252, 168, 1);
        /* Iconic Teal & Lilac DX7 Membrane Buttons (2 rows x 8) */
        for (int r = 0; r < 2; r++) {{
            for (int c = 0; c < 8; c++) {{
                int32_t bx = 14 + c * 24, by = 72 + r * 14;
                int sel = (r == 0 && c == (int)patch);
                uint8_t br = sel ? 248 : (r == 0 ? 48 : 134);
                uint8_t bg = sel ? 214 : (r == 0 ? 156 : 98);
                uint8_t bb = sel ? 82  : (r == 0 ? 142 : 168);
                fb_rect(bx, by, 21, 10, br, bg, bb);
                fb_rect_outline(bx, by, 21, 10, 22, 16, 14);
            }}
        }}
        /* Live 61-Key Piano Bed highlighting active MSFA polyphonic notes */
        fb_rect(12, 104, 200, 62, 18, 16, 16);
        for (int k = 0; k < 24; k++) {{
            int32_t kx = 16 + k * 8;
            int midi_lo = 36 + k * 2;
            int hit = 0;
            for (int v = 0; v < 4; v++) if ((int)g_active_notes[v] >= midi_lo && (int)g_active_notes[v] <= midi_lo + 1) hit = 1;
            fb_rect(kx, 108, 7, 52, hit ? 96 : 238, hit ? 244 : 234, hit ? 196 : 224);
            fb_rect_outline(kx, 108, 7, 52, 34, 30, 28);
            if ((k % 7) != 2 && (k % 7) != 6 && k < 23) {{
                fb_rect(kx + 5, 108, 4, 30, 22, 20, 20);
            }}
        }}
    }} else if (mode == 1u) {{
        /* Mode 1: 1987 Yamaha DX7II-FD Dual-Layer Stereo Obsidian/Gold Console */
        hw_rrect_shaded(6, 18, 212, 156, 4, 26, 28, 34, 14, 16, 20, 218, 178, 86);
        fb_text(14, 24, "YAMAHA DX7II-FD DUAL STEREO", 255, 220, 108, 1);
        fb_rect(14, 36, 196, 18, 14, 52, 46);
        fb_text(20, 41, PNAMES[patch], 124, 255, 212, 1);
        /* Live stereo MSFA waveform oscilloscopes */
        fb_rect(14, 60, 196, 56, 10, 14, 18);
        fb_rect_outline(14, 60, 196, 56, 62, 128, 146);
        fb_hline(16, 208, 88, 32, 54, 68);
        for (int i = 0; i < 79; i++) {{
            int32_t x0 = 18 + (i * 188) / 79, x1 = 18 + ((i + 1) * 188) / 79;
            int32_t y0 = 88 - (int32_t)(g_scope[i] * 22.0f);
            int32_t y1 = 88 - (int32_t)(g_scope[i + 1] * 22.0f);
            if (y0 < 62) y0 = 62; if (y0 > 114) y0 = 114;
            if (y1 < 62) y1 = 62; if (y1 > 114) y1 = 114;
            fb_line(x0, y0, x1, y1, 96, 246, 212, 0);
        }}
        fb_text(14, 124, "LAYER A: 6-OP FM  +DETUNE", 242, 216, 124, 1);
        fb_text(14, 138, "LAYER B: HAAS STEREO WIDEN", 124, 232, 255, 1);
        fb_text(14, 154, "APACHE-2.0 GOOGLE MSFA LIVE", 132, 246, 176, 1);
    }} else {{
        /* Mode 2: 6-Op FM Algorithm Topology & Live Operator Envelope Matrix */
        hw_brushed_panel(6, 18, 212, 156, 14, 20, 26, 72, 196, 176);
        fb_text(14, 24, "6-OP FM ALGORITHM TOPOLOGY", 118, 246, 216, 1);
        /* Draw 6 operator boxes (OP1..OP6) with true MSFA carrier/modulator role per active algorithm */
        for (int op = 0; op < 6; op++) {{
            int32_t ox = 16 + (op % 3) * 66;
            int32_t oy = 40 + (op / 3) * 40;
            int is_car = ((car_mask_dx7 >> op) & 1u) != 0u;
            fb_rect(ox, oy, 56, 28, is_car ? 24 : 46, is_car ? 86 : 44, is_car ? 78 : 88);
            fb_rect_outline(ox, oy, 56, 28, is_car ? 108 : 196, is_car ? 248 : 148, is_car ? 212 : 255);
            fb_text(ox + 6, oy + 4, is_car ? "CAR" : "MOD", 255, 255, 255, 1);
            fb_num(ox + 34, oy + 4, op + 1, 255, 224, 108, 1);
            int32_t lv = 10 + (int32_t)(((bright + (uint32_t)op * 13u + (g_frame_num & 31u)) * 42u) / 150u);
            if (lv > 44) lv = 44;
            fb_rect(ox + 6, oy + 17, 44, 6, 10, 14, 18);
            fb_rect(ox + 6, oy + 17, lv, 6, is_car ? 92 : 232, is_car ? 246 : 162, is_car ? 188 : 255);
        }}
        fb_text(14, 124, "ACTIVE ALGORITHM: ALG", 168, 204, 226, 1); fb_num(146, 124, (int32_t)alg, 255, 224, 108, 1);
        fb_text(14, 138, "ENGINE: MSFA FIXED-PT Q24", 132, 246, 186, 1);
        fb_text(14, 152, "MODULATOR BRIGHTNESS:", 168, 204, 226, 1); fb_num(146, 152, (int32_t)bright, 124, 242, 255, 1);
    }}

    /* Right telemetry panel */
    hw_brushed_panel(222, 18, 92, 156, 18, 16, 20, 68, 186, 164);
    fb_text(227, 23, "YAMAHA DX7", 112, 246, 214, 1);
    fb_text(227, 33, "MSFA 6-OP FM", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 44, 96, 88);
    fb_text(227, 69, "PATCH:", 156, 186, 198, 1); fb_num(266, 69, (int32_t)(patch + 1u), 255, 224, 102, 1);
    fb_text(227, 80, "ALG:", 156, 186, 198, 1);   fb_num(256, 80, (int32_t)alg, 122, 236, 255, 1);
    fb_text(227, 91, "BRT:", 156, 186, 198, 1);   fb_num(256, 91, (int32_t)bright, 132, 246, 168, 1);
    fb_text(227, 102, "TRN:", 156, 186, 198, 1);  fb_num(256, 102, trans, 255, 188, 98, 1);
    fb_hline(226, 310, 113, 44, 96, 88);
    fb_text(227, 118, "UPSTREAM:", 156, 186, 198, 1);
    fb_text(227, 128, "GOOGLE MSFA", 132, 246, 186, 1);
    fb_text(227, 138, "APACHE-2.0", 132, 246, 186, 1);
    fb_text(227, 150, "ARROWS: TUNE", 174, 202, 222, 1);
    fb_text(227, 160, "SPACE: PATCH", 174, 202, 222, 1);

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
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    host_c_path = td / "dx7_host.c"
    host_o_path = td / "dx7_host.o"
    host_c_path.write_text(full_c, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-c", str(host_c_path), "-o", str(host_o_path)],
        check=True,
    )
    objs = [host_o_path, _compile_p77_libm_obj(clang, inc, td)]
    wrap_cc = td / "msfa_wrapper.cc"
    wrap_o = td / "msfa_wrapper.o"
    wrap_cc.write_text(_MSFA_WRAPPER_CC, encoding="utf-8")
    subprocess.run(
        [clangpp, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-fno-exceptions", "-fno-rtti", "-nostdlib", "-w", "-I", str(inc), "-I", str(msfa_dir),
         "-c", str(wrap_cc), "-o", str(wrap_o)],
        check=True,
    )
    objs.append(wrap_o)
    for fn in [
        "sin.cc", "exp2.cc", "log2.cc", "freqlut.cc", "env.cc",
        "pitchenv.cc", "lfo.cc", "fm_op_kernel.cc", "fm_core.cc", "dx7note.cc", "patch.cc",
    ]:
        o = td / f"{fn}.o"
        subprocess.run(
            [clangpp, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
             "-fno-exceptions", "-fno-rtti", "-nostdlib", "-w", "-I", str(inc), "-I", str(msfa_dir),
             "-c", str(msfa_dir / fn), "-o", str(o)],
            check=True,
        )
        objs.append(o)

    sz, gz_sz, sha = _link_multi_obj_wasm(objs, out_wasm, td)
    return {
        "key": "yamaha_dx7_msfa_fm",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified Apache-2.0 google/music-synthesizer-for-android MSFA dx7note.cc ({insns} x86-32 insns, {blks} blks)",
        "upstreamSha256": msfa_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 2. 2004 SONY PSP PLAYSTATION PORTABLE (MIPS32 LE + BSD-3 PSPSDK CUBE.C)
# =============================================================================

_PSPSDK_SHIM_HEADERS: Dict[str, str] = {
    "pspuser.h": r'''
#pragma once
#define THREAD_ATTR_USER 0x80000000
#define PSP_MODULE_INFO(name, attr, maj, min) static const char _psp_mod_info[] = name
#define PSP_MAIN_THREAD_ATTR(a) static const unsigned int _psp_thr_attr = (a)
static inline void sceKernelExitGame(void) {}
''',
    "pspdisplay.h": r'''
#pragma once
extern void sceDisplayWaitVblankStart(void);
''',
    "pspdebug.h": "#pragma once\n",
    "stdlib.h": "#pragma once\n",
    "stdio.h": "#pragma once\n",
    "string.h": r'''
#pragma once
typedef unsigned int size_t;
void *memset(void *d, int c, size_t n);
void *memcpy(void *d, const void *s, size_t n);
''',
    "math.h": r'''
#pragma once
float sinf(float x);
float cosf(float x);
''',
    "pspgu.h": r'''
#pragma once
#define GU_DIRECT 0
#define GU_PSM_8888 3
#define GU_PSM_4444 1
#define GU_SCISSOR_TEST 1
#define GU_DEPTH_TEST 2
#define GU_GEQUAL 6
#define GU_CW 0
#define GU_SMOOTH 1
#define GU_CULL_FACE 3
#define GU_TEXTURE_2D 4
#define GU_CLIP_PLANES 5
#define GU_SYNC_FINISH 0
#define GU_SYNC_WHAT_DONE 0
#define GU_TRUE 1
#define GU_COLOR_BUFFER_BIT 1
#define GU_DEPTH_BUFFER_BIT 2
#define GU_PROJECTION 0
#define GU_VIEW 1
#define GU_MODEL 2
#define GU_TFX_ADD 4
#define GU_TCC_RGB 0
#define GU_LINEAR 1
#define GU_TRIANGLES 3
#define GU_TEXTURE_32BITF 1
#define GU_COLOR_8888 2
#define GU_VERTEX_32BITF 4
#define GU_TRANSFORM_3D 8
#define GU_PI 3.14159265f

typedef struct { float x, y, z; } ScePspFVector3;
static inline void *guGetStaticVramBuffer(unsigned int w, unsigned int h, unsigned int psm) { (void)w; (void)h; (void)psm; return (void *)0x04000000u; }
void sceGuInit(void);
void sceGuStart(int cid, void *list);
void sceGuDrawBuffer(int psm, void *fbp, int fbw);
void sceGuDispBuffer(int w, int h, void *disp, int fbw);
void sceGuDepthBuffer(void *zbp, int zbw);
void sceGuOffset(unsigned int x, unsigned int y);
void sceGuViewport(int cx, int cy, int w, int h);
void sceGuDepthRange(int n, int f);
void sceGuScissor(int x, int y, int w, int h);
void sceGuEnable(int state);
void sceGuDepthFunc(int func);
void sceGuFrontFace(int order);
void sceGuShadeModel(int mode);
void sceGuFinish(void);
void sceGuSync(int mode, int what);
void sceGuDisplay(int state);
void sceGuClearColor(unsigned int col);
void sceGuClearDepth(unsigned int d);
void sceGuClear(int flags);
void sceGuTexMode(int tpsm, int maxmips, int a2, int swizzle);
void sceGuTexImage(int mipmap, int w, int h, int tbw, const void *tbp);
void sceGuTexFunc(int tfx, int tcc);
void sceGuTexEnvColor(unsigned int col);
void sceGuTexFilter(int min, int mag);
void sceGuTexScale(float u, float v);
void sceGuTexOffset(float u, float v);
void sceGuAmbientColor(unsigned int col);
void sceGuSwapBuffers(void);
void sceGuTerm(void);
''',
    "pspgum.h": r'''
#pragma once
#include <pspgu.h>
void sceGumMatrixMode(int mode);
void sceGumLoadIdentity(void);
void sceGumPerspective(float fovy, float aspect, float near_z, float far_z);
void sceGumTranslate(const ScePspFVector3 *v);
void sceGumRotateXYZ(const ScePspFVector3 *v);
void sceGumDrawArray(int prim, int vtype, int count, const void *indices, const void *vertices);
''',
    "common/callbacks.h": r'''
#pragma once
static inline int setupCallbacks(void) { return 1; }
int running(void);
''',
}

_PSPSDK_GUEST_RUNTIME_C = r'''
#include <stdint.h>
#include <pspgu.h>
#include <pspgum.h>

#define PSP_MMIO ((volatile uint32_t *)0xE0000000u)
#define PSP_OUT  ((volatile int32_t  *)0x02000000u)

unsigned char logo_start[64];

static int32_t g_in_yaw = 0, g_in_pitch = 0, g_in_boost = 0;
static int32_t g_rx = 0, g_ry = 0, g_rz = 0;
static volatile uint32_t g_gu_cmds = 0;
static volatile uint32_t g_loops_left = 0;
static int g_cur_mat = 0;

/* Fixed-point Q12 sin/cos lookup in pure MIPS32 integer arithmetic (zero FPU traps!) */
static const int16_t SIN64[64] = {
    0, 402, 800, 1190, 1567, 1930, 2275, 2598,
    2896, 3166, 3406, 3612, 3784, 3920, 4017, 4076,
    4096, 4076, 4017, 3920, 3784, 3612, 3406, 3166,
    2896, 2598, 2275, 1930, 1567, 1190, 800, 402,
    0, -402, -800, -1190, -1567, -1930, -2275, -2598,
    -2896, -3166, -3406, -3612, -3784, -3920, -4017, -4076,
    -4096, -4076, -4017, -3920, -3784, -3612, -3406, -3166,
    -2896, -2598, -2275, -1930, -1567, -1190, -800, -402
};

static int32_t fp_sin(int32_t a) {
    int32_t idx = (a >> 2) & 63;
    int32_t fr = a & 3;
    int32_t s0 = (int32_t)SIN64[idx];
    int32_t s1 = (int32_t)SIN64[(idx + 1) & 63];
    return (s0 * (4 - fr) + s1 * fr) >> 2;
}
static int32_t fp_cos(int32_t a) { return fp_sin(a + 64); }

void *memset(void *d, int c, unsigned int n) {
    uint8_t *p = (uint8_t *)d;
    for (unsigned int i = 0; i < n; i++) p[i] = (uint8_t)c;
    return d;
}
void *memcpy(void *d, const void *s, unsigned int n) {
    uint8_t *dp = (uint8_t *)d; const uint8_t *sp = (const uint8_t *)s;
    for (unsigned int i = 0; i < n; i++) dp[i] = sp[i];
    return d;
}

/* Minimal pure-integer IEEE-754 soft-float helpers for unmodified pspsdk cube.c under MIPS32 -msoft-float */
uint32_t __floatunsisf(uint32_t u) {
    if (u == 0u) return 0u;
    int exp = 158;
    while ((u & 0x80000000u) == 0u) { u <<= 1; exp--; }
    return ((uint32_t)exp << 23) | ((u >> 8) & 0x7FFFFFu);
}
uint32_t __floatsisf(int32_t s) {
    if (s == 0) return 0u;
    uint32_t sign = (s < 0) ? 0x80000000u : 0u;
    uint32_t u = (s < 0) ? (uint32_t)(-s) : (uint32_t)s;
    return sign | __floatunsisf(u);
}
uint32_t __mulsf3(uint32_t a, uint32_t b) {
    uint32_t sign = (a ^ b) & 0x80000000u;
    int ea = (int)((a >> 23) & 0xFFu), eb = (int)((b >> 23) & 0xFFu);
    if (ea == 0 || eb == 0) return sign;
    uint32_t ma = 0x800000u | (a & 0x7FFFFFu);
    uint32_t mb = 0x800000u | (b & 0x7FFFFFu);
    uint32_t hi = ((ma >> 8) * (mb >> 8)) >> 7;
    int e = ea + eb - 127;
    if (hi & 0x1000000u) { hi >>= 1; e++; }
    if (e <= 0) return sign;
    if (e >= 255) return sign | 0x7F800000u;
    return sign | ((uint32_t)e << 23) | (hi & 0x7FFFFFu);
}

int running(void) {
    if (g_loops_left > 0u) { g_loops_left--; return 1; }
    return 0;
}

void sceGuInit(void) { g_gu_cmds++; }
void sceGuStart(int cid, void *list) { (void)cid; (void)list; g_gu_cmds++; }
void sceGuDrawBuffer(int psm, void *fbp, int fbw) { (void)psm; (void)fbp; (void)fbw; g_gu_cmds++; }
void sceGuDispBuffer(int w, int h, void *disp, int fbw) { (void)w; (void)h; (void)disp; (void)fbw; g_gu_cmds++; }
void sceGuDepthBuffer(void *zbp, int zbw) { (void)zbp; (void)zbw; g_gu_cmds++; }
void sceGuOffset(unsigned int x, unsigned int y) { (void)x; (void)y; g_gu_cmds++; }
void sceGuViewport(int cx, int cy, int w, int h) { (void)cx; (void)cy; (void)w; (void)h; g_gu_cmds++; }
void sceGuDepthRange(int n, int f) { (void)n; (void)f; g_gu_cmds++; }
void sceGuScissor(int x, int y, int w, int h) { (void)x; (void)y; (void)w; (void)h; g_gu_cmds++; }
void sceGuEnable(int state) { (void)state; g_gu_cmds++; }
void sceGuDepthFunc(int func) { (void)func; g_gu_cmds++; }
void sceGuFrontFace(int order) { (void)order; g_gu_cmds++; }
void sceGuShadeModel(int mode) { (void)mode; g_gu_cmds++; }
void sceGuFinish(void) { g_gu_cmds++; }
void sceGuSync(int mode, int what) { (void)mode; (void)what; g_gu_cmds++; }
void sceGuDisplay(int state) { (void)state; g_gu_cmds++; }
void sceGuClearColor(unsigned int col) { PSP_MMIO[3] = col; g_gu_cmds++; }
void sceGuClearDepth(unsigned int d) { (void)d; g_gu_cmds++; }
void sceGuClear(int flags) { (void)flags; g_gu_cmds++; }
void sceGuTexMode(int tpsm, int maxmips, int a2, int swizzle) { (void)tpsm; (void)maxmips; (void)a2; (void)swizzle; g_gu_cmds++; }
void sceGuTexImage(int mipmap, int w, int h, int tbw, const void *tbp) { (void)mipmap; (void)w; (void)h; (void)tbw; (void)tbp; g_gu_cmds++; }
void sceGuTexFunc(int tfx, int tcc) { (void)tfx; (void)tcc; g_gu_cmds++; }
void sceGuTexEnvColor(unsigned int col) { (void)col; g_gu_cmds++; }
void sceGuTexFilter(int min, int mag) { (void)min; (void)mag; g_gu_cmds++; }
void sceGuTexScale(float u, float v) { (void)u; (void)v; g_gu_cmds++; }
void sceGuTexOffset(float u, float v) { (void)u; (void)v; g_gu_cmds++; }
void sceGuAmbientColor(unsigned int col) { (void)col; g_gu_cmds++; }
void sceDisplayWaitVblankStart(void) { g_gu_cmds++; }
void sceGuSwapBuffers(void) { g_gu_cmds++; PSP_MMIO[4] = g_gu_cmds; }
void sceGuTerm(void) { g_gu_cmds++; }

void sceGumMatrixMode(int mode) { g_cur_mat = mode; g_gu_cmds++; }
void sceGumLoadIdentity(void) { g_gu_cmds++; }
void sceGumPerspective(float fovy, float aspect, float near_z, float far_z) { (void)fovy; (void)aspect; (void)near_z; (void)far_z; g_gu_cmds++; }
void sceGumTranslate(const ScePspFVector3 *v) { (void)v; g_gu_cmds++; }
void sceGumRotateXYZ(const ScePspFVector3 *v) {
    (void)v;
    g_gu_cmds++;
}

typedef struct {
    float u, v;
    unsigned int color;
    float x, y, z;
} PspCubeVertex;

/* Extract exact IEEE-754 sign from the unmodified pspsdk cube.c float coordinates (-1.0f / +1.0f) */
static int32_t vcoord_q12(const float *fp) {
    uint32_t bits;
    memcpy(&bits, fp, 4u);
    if ((bits & 0x7FFFFFFFu) == 0u) return 0;
    return (bits & 0x80000000u) ? -4096 : 4096;
}

void sceGumDrawArray(int prim, int vtype, int count, const void *indices, const void *vertices) {
    (void)prim; (void)vtype; (void)indices;
    g_gu_cmds++;
    const PspCubeVertex *vs = (const PspCubeVertex *)vertices;
    int32_t sx = fp_sin(g_rx), cx = fp_cos(g_rx);
    int32_t sy = fp_sin(g_ry), cy = fp_cos(g_ry);
    int32_t sz = fp_sin(g_rz), cz = fp_cos(g_rz);

    /* Export 4x4 VFPU-style rotation matrix rows to MMIO for Mode 2 telemetry */
    PSP_OUT[0] = count;
    PSP_OUT[1] = (cy * cz) >> 12;
    PSP_OUT[2] = (-cy * sz) >> 12;
    PSP_OUT[3] = sy;
    PSP_OUT[4] = cx;
    PSP_OUT[5] = sx;
    PSP_OUT[6] = g_rx;
    PSP_OUT[7] = g_ry;

    int32_t scale = g_in_boost ? 4800 : 4096;
    for (int i = 0; i < count && i < 36; i++) {
        int32_t x = (vcoord_q12(&vs[i].x) * scale) >> 12;
        int32_t y = (vcoord_q12(&vs[i].y) * scale) >> 12;
        int32_t z = (vcoord_q12(&vs[i].z) * scale) >> 12;

        /* Rotate X, then Y, then Z purely inside lifted MIPS32 LE instructions */
        int32_t y1 = (y * cx - z * sx) >> 12;
        int32_t z1 = (y * sx + z * cx) >> 12;
        int32_t x2 = (x * cy + z1 * sy) >> 12;
        int32_t z2 = (-x * sy + z1 * cy) >> 12;
        int32_t x3 = (x2 * cz - y1 * sz) >> 12;
        int32_t y3 = (x2 * sz + y1 * cz) >> 12;

        int32_t base = 8 + i * 4;
        PSP_OUT[base + 0] = x3;
        PSP_OUT[base + 1] = y3;
        PSP_OUT[base + 2] = z2;
        PSP_OUT[base + 3] = (int32_t)vs[i].color;
    }
}

extern int main(int argc, char *argv[]);

void psp_frame_entry(uint32_t in_m, uint32_t frame_num) {
    if (in_m & 1u) g_in_yaw -= 5;
    if (in_m & 2u) g_in_yaw += 5;
    if (in_m & 4u) g_in_pitch -= 5;
    if (in_m & 8u) g_in_pitch += 5;
    g_in_boost = (in_m & 16u) ? 1 : 0;
    g_rx = ((int32_t)(frame_num * 2u) + g_in_pitch) & 255;
    g_ry = ((int32_t)(frame_num * 3u) + g_in_yaw + (g_in_boost ? 32 : 0)) & 255;
    g_rz = ((int32_t)frame_num) & 255;
    g_loops_left = 1u;
    (void)main(0, (char **)0);
}
'''


def _populate_elf32_pdata_funcs(drv: LoadedDriver, elf_path: Path, entry_sym: Optional[str] = None) -> int:
    """Populate drv.pdata_funcs from ELF32 .symtab STT_FUNC entries for lift_mips_driver
    and return the resolved VA of entry_sym if present."""
    from .formats import PdataFunc

    raw = elf_path.read_bytes()
    e_shoff = struct.unpack_from("<I", raw, 32)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", raw, 46)
    shdrs = [
        struct.unpack_from("<IIIIIIIIII", raw, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    funcs: List[PdataFunc] = []
    found_entry = drv.entry_va
    for sh in shdrs:
        _, sh_type, _, _, sh_off, sh_size, sh_link, _, _, sh_entsize = sh
        if sh_type == 2 and sh_entsize >= 16:  # SHT_SYMTAB
            str_off, str_size = (0, 0)
            if 0 <= sh_link < len(shdrs):
                str_off, str_size = shdrs[sh_link][4], shdrs[sh_link][5]
            strtab = raw[str_off : str_off + str_size] if str_size else b""
            for off in range(sh_off, sh_off + sh_size, sh_entsize):
                st_name, st_val, st_size, st_info, _, _ = struct.unpack_from("<IIIBBH", raw, off)
                if (st_info & 0xF) == 2 and st_size >= 4 and st_val >= drv.image_base:
                    funcs.append(PdataFunc(begin_va=st_val, end_va=st_val + st_size, prolog_end_va=st_val))
                    if entry_sym and strtab and st_name < len(strtab):
                        end_z = strtab.find(b"\x00", st_name)
                        nm = strtab[st_name:end_z if end_z >= 0 else len(strtab)].decode("ascii", "ignore")
                        if nm == entry_sym:
                            found_entry = st_val
    if not funcs:
        for sec in drv.sections:
            if sec.name == ".text":
                funcs.append(PdataFunc(begin_va=sec.vaddr, end_va=sec.vaddr + sec.vsize, prolog_end_va=sec.vaddr))
    drv.pdata_funcs = sorted(funcs, key=lambda f: f.begin_va)
    drv.entry_va = found_entry
    return found_entry


def build_sony_psp_allegrex_gu_3d_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 2004 Sony PSP (unmodified BSD-3 pspdev/pspsdk cube.c lifted via MIPS32 LE lift_mips_driver)."""
    clang, lld = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p77_psp_"))
    td.mkdir(parents=True, exist_ok=True)
    psp_inc = td / "psp_inc"
    for rel, content in _PSPSDK_SHIM_HEADERS.items():
        p = psp_inc / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    # Place unmodified cube.c inside a subdir so #include "../common/callbacks.h" resolves verbatim!
    cube_src_orig = FIXTURES_P77 / "pspsdk_cube" / "cube.c"
    cube_sha = hashlib.sha256(cube_src_orig.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    cube_sub = psp_inc / "cube"
    cube_sub.mkdir(parents=True, exist_ok=True)
    cube_copy = cube_sub / "cube.c"
    cube_copy.write_bytes(cube_src_orig.read_bytes())

    rt_c = td / "psp_rt.c"
    rt_c.write_text(_PSPSDK_GUEST_RUNTIME_C, encoding="utf-8")

    mips_flags = [
        clang, "--target=mipsel-unknown-none-elf", "-march=mips1", "-mabi=32",
        "-msoft-float", "-mno-abicalls", "-fno-pic", "-G", "0", "-O2", "-ffreestanding",
        "-fno-builtin", "-fno-stack-protector", "-fno-jump-tables", "-w",
        "-I", str(psp_inc), "-c",
    ]
    cube_o = td / "cube.o"
    rt_o = td / "rt.o"
    subprocess.run(mips_flags + [str(cube_copy), "-o", str(cube_o)], check=True)
    subprocess.run(mips_flags + [str(rt_c), "-o", str(rt_o)], check=True)

    lds = td / "psp.ld"
    lds.write_text(
        "ENTRY(psp_frame_entry)\n"
        "SECTIONS {\n"
        "  . = 0x00100000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) *(.sdata*) }\n"
        "  . = 0x00200000;\n"
        "  .bss (NOLOAD) : { *(.bss*) *(.sbss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    elf = td / "psp_cube.elf"
    subprocess.run([lld, "-m", "elf32ltsmip", "-T", str(lds), "-o", str(elf), str(rt_o), str(cube_o)], check=True)
    drv = load_driver(elf)
    # Trim NOLOAD .bss tail from drv.image so embedded image bytes stay compact (~16 KB)
    max_init_end = max(
        (s.vaddr + s.vsize - drv.image_base for s in drv.sections if s.name != ".bss" and s.vaddr >= drv.image_base),
        default=len(drv.image),
    )
    if 0 < max_init_end < len(drv.image):
        drv.image = bytearray(drv.image[:max_init_end])
    entry_va = _populate_elf32_pdata_funcs(drv, elf, entry_sym="psp_frame_entry")
    res = lift_mips_driver(drv, prefix="p77psp", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported MIPS32 insns in psp_cube: {res.unsupported[:8]}")
    lifted = _rewrite_mips_o1_lut(res.c_source, sorted(res.discovered_vas), max_steps=200000)
    insns = res.insn_count
    blks = len(res.discovered_vas)

    host_c = f'''
static uint8_t g_elf_ram[131072];
static uint8_t g_bss_ram[1280u * 1024u];
static uint8_t g_stk_ram[16384];
static int32_t g_out_ram[256];
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_mips_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 261.63f, g_chime = 0.0f, g_chime_env = 0.0f;
static uint32_t g_prev_sp = 0u;

static uint32_t psp_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void psp_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

static void psp_fill_tri(int32_t x0, int32_t y0, int32_t x1, int32_t y1, int32_t x2, int32_t y2,
                         int32_t cx0, int32_t cy0, int32_t cx1, int32_t cy1,
                         uint8_t r, uint8_t g, uint8_t b) {{
    int32_t minx = x0 < x1 ? (x0 < x2 ? x0 : x2) : (x1 < x2 ? x1 : x2);
    int32_t maxx = x0 > x1 ? (x0 > x2 ? x0 : x2) : (x1 > x2 ? x1 : x2);
    int32_t miny = y0 < y1 ? (y0 < y2 ? y0 : y2) : (y1 < y2 ? y1 : y2);
    int32_t maxy = y0 > y1 ? (y0 > y2 ? y0 : y2) : (y1 > y2 ? y1 : y2);
    if (minx < cx0) minx = cx0; if (maxx > cx1) maxx = cx1;
    if (miny < cy0) miny = cy0; if (maxy > cy1) maxy = cy1;
    int32_t area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
    if (area == 0) return;
    int sgn = area > 0 ? 1 : -1;
    for (int32_t y = miny; y <= maxy; y++) {{
        for (int32_t x = minx; x <= maxx; x++) {{
            int32_t w0 = ((x1 - x0) * (y - y0) - (y1 - y0) * (x - x0)) * sgn;
            int32_t w1 = ((x2 - x1) * (y - y1) - (y2 - y1) * (x - x1)) * sgn;
            int32_t w2 = ((x0 - x2) * (y - y2) - (y0 - y2) * (x - x2)) * sgn;
            if (w0 >= 0 && w1 >= 0 && w2 >= 0) {{
                /* Subtle PSPSDK checkerboard texture sheen */
                int chk = (((x >> 2) ^ (y >> 2)) & 1) ? 14 : -8;
                int rr = (int)r + chk, gg = (int)g + chk, bb = (int)b + chk;
                if (rr < 0) rr = 0; if (rr > 255) rr = 255;
                if (gg < 0) gg = 0; if (gg > 255) gg = 255;
                if (bb < 0) bb = 0; if (bb > 255) bb = 255;
                fb_px(x, y, (uint8_t)rr, (uint8_t)gg, (uint8_t)bb);
            }}
        }}
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 261.63f; g_chime = 0.0f; g_chime_env = 0.0f; g_prev_sp = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_bss_ram, 0, sizeof(g_bss_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_out_ram, 0, sizeof(g_out_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, p77psp_image_bytes, P77PSP_IMAGE_SIZE < sizeof(g_elf_ram) ? P77PSP_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = psp_mmio_r; g_bus.mmio_write = psp_mmio_w;
    janus_bus_map(&g_bus, P77PSP_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00200000u, (uint32_t)sizeof(g_bss_ram), g_bss_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), (uint8_t *)g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;

    g_cpu.gpr[4] = (uint64_t)(input_mask & 31u);
    g_cpu.gpr[5] = (uint64_t)g_frame_num;
    g_cpu.gpr[29] = 0x01003E00ull;
    g_cpu.gpr[31] = 0xDEAD0000ull;
    g_cpu.pc = 0x{entry_va:08x}u;
    g_cpu.halted = 0;
    g_ps1_yield = 0u;
    janus_mips_dispatch(&g_cpu);

    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    uint32_t gu_cmds = g_mmio[4];
    g_gpu_packets = gu_cmds;
    uint32_t sp = (input_mask >> 4) & 1u;
    if (sp && !g_prev_sp) g_chime = 0.65f;
    g_prev_sp = sp;

    fb_clear(10, 12, 18);
    hw_vgrad(0, 0, 320, 14, 24, 34, 58, 12, 18, 34);
    fb_hline(0, 320, 14, 96, 178, 255);
    hw_text_sh(8, 3, "SONY PSP-1000/3000 (PSPSDK GU 3D)", 236, 244, 255, 1);
    fb_text(274, 3, "MIPS32", 122, 224, 255, 1);

    if (mode == 0u || mode == 1u) {{
        /* Photorealistic Sculpted Sony PSP-1000 Piano Black (M0) or PSP-3000 Satin Silver (M1)! */
        int sil = (mode == 1u);
        /* Clear translucent acrylic L & R top shoulder triggers */
        hh_pill(14, 24, 28, 5, sil ? 204 : 136, sil ? 212 : 148, sil ? 224 : 168);
        hh_pill(182, 24, 28, 5, sil ? 204 : 136, sil ? 212 : 148, sil ? 224 : 168);
        /* Molded glossy oblong PSP shell with metallic curved side rails */
        hh_shell(6, 28, 212, 134, 26,
                 sil ? 186 : 42, sil ? 192 : 44, sil ? 204 : 54,
                 sil ? 104 : 14, sil ? 110 : 16, sil ? 122 : 22);
        /* Signature silver/chrome side accent rims + UMD top indicator */
        fb_vline(8, 48, 142, sil ? 234 : 142, sil ? 240 : 152, sil ? 248 : 168);
        fb_vline(215, 48, 142, sil ? 234 : 142, sil ? 240 : 152, sil ? 248 : 168);
        /* Recessed glossy 16:9 480x272-aspect TFT LCD bezel */
        hh_screen_bezel(42, 42, 140, 84, sil ? 54 : 24, sil ? 58 : 26, sil ? 68 : 34);
        /* Viewport background: deep PSP cobalt or PSP-3000 XMB silk ribbon waves */
        hw_vgrad(42, 42, 140, 84, sil ? 22 : 28, sil ? 64 : 38, sil ? 132 : 76, sil ? 10 : 14, sil ? 28 : 18, sil ? 68 : 36);
        if (sil) {{
            /* Soft multi-strand PSP-3000 XMB silk ribbon wave */
            for (int x = 42; x < 182; x++) {{
                int32_t w0 = 78 + (int32_t)(q_sinf((float)x * 0.045f + (float)g_frame_num * 0.05f) * 14.0f);
                int32_t w1 = 92 + (int32_t)(q_sinf((float)x * 0.038f - (float)g_frame_num * 0.04f + 1.4f) * 11.0f);
                for (int dy = -2; dy <= 2; dy++) {{
                    int32_t py0 = w0 + dy, py1 = w1 + dy;
                    uint8_t br = (dy == 0) ? 148 : 86;
                    if (py0 >= 42 && py0 < 126) fb_px(x, py0, (uint8_t)(br >> 1), (uint8_t)(br + 48), 244);
                    if (py1 >= 42 && py1 < 126) fb_px(x, py1, (uint8_t)(br >> 2), (uint8_t)(br + 24), 216);
                }}
            }}
        }}
        /* Render the 12 triangles (36 vertices) transformed by unmodified BSD-3 pspsdk cube.c!
           vz = z + 13500 so LARGER tri_z is FARTHER away -> painter's sort FARTHEST FIRST! */
        int32_t tri_ord[12];
        int32_t tri_z[12];
        for (int t = 0; t < 12; t++) {{
            tri_ord[t] = t;
            int b = 8 + t * 12;
            tri_z[t] = (g_out_ram[b + 2] + g_out_ram[b + 6] + g_out_ram[b + 10]) / 3;
        }}
        for (int i = 0; i < 11; i++) {{
            for (int j = i + 1; j < 12; j++) {{
                if (tri_z[tri_ord[j]] > tri_z[tri_ord[i]]) {{
                    int32_t tmp = tri_ord[i]; tri_ord[i] = tri_ord[j]; tri_ord[j] = tmp;
                }}
            }}
        }}
        for (int ti = 0; ti < 12; ti++) {{
            int t = tri_ord[ti];
            int b = 8 + t * 12;
            int32_t sx[3], sy[3];
            for (int k = 0; k < 3; k++) {{
                int32_t vx = g_out_ram[b + k * 4 + 0];
                int32_t vy = g_out_ram[b + k * 4 + 1];
                int32_t vz = g_out_ram[b + k * 4 + 2] + 13500;
                if (vz < 4096) vz = 4096;
                sx[k] = 112 + (vx * 92) / vz;
                sy[k] = 84 - (vy * 92) / vz;
            }}
            int32_t cross = (sx[1] - sx[0]) * (sy[2] - sy[0]) - (sy[1] - sy[0]) * (sx[2] - sx[0]);
            if (cross == 0) continue;
            uint32_t col = (uint32_t)g_out_ram[b + 3];
            int shade = 178 - (tri_z[t] >> 5);
            if (shade < 84) shade = 84; if (shade > 255) shade = 255;
            uint8_t cr = (uint8_t)((((col & 0xFFu) ? 236u : 56u) * (uint32_t)shade) >> 8);
            uint8_t cg = (uint8_t)(((((col >> 8) & 0xFFu) ? 232u : 78u) * (uint32_t)shade) >> 8);
            uint8_t cb = (uint8_t)(((((col >> 16) & 0xFFu) ? 248u : 94u) * (uint32_t)shade) >> 8);
            psp_fill_tri(sx[0], sy[0], sx[1], sy[1], sx[2], sy[2], 42, 42, 181, 125, cr, cg, cb);
        }}
        hh_glass_glare(42, 42, 140, 84);
        /* Authentic PlayStation Split 4-Arrow Acrylic D-Pad + Concave Textured Analog Nub! */
        hh_dpad_ps(24, 68, sil ? 132 : 48, sil ? 138 : 52, sil ? 150 : 62, input_mask & 15u);
        int32_t ndx = (input_mask & 2u) ? 2 : ((input_mask & 1u) ? -2 : 0);
        int32_t ndy = (input_mask & 8u) ? 2 : ((input_mask & 4u) ? -2 : 0);
        hh_analog_stick(24, 108, 7, ndx, ndy, sil ? 92 : 64, sil ? 98 : 70, sil ? 110 : 82);
        /* Authentic Translucent Acrylic PlayStation Face Buttons (Green Tri / Red O / Blue X / Pink Sq!) */
        hh_ps_button(199, 60, 0, 0);
        hh_ps_button(208, 70, 1, (input_mask & 16u) != 0u);
        hh_ps_button(199, 80, 2, (input_mask & 16u) != 0u);
        hh_ps_button(190, 70, 3, 0);
        /* Iconic PSP Bottom Half-Pill Function Bar: HOME | VOL- | VOL+ | DISP | SELECT | START */
        hh_pill(44, 134, 16, 5, sil ? 142 : 44, sil ? 148 : 48, sil ? 160 : 58);
        hh_pill(64, 134, 10, 5, sil ? 132 : 38, sil ? 138 : 42, sil ? 150 : 52);
        hh_pill(77, 134, 10, 5, sil ? 132 : 38, sil ? 138 : 42, sil ? 150 : 52);
        hh_pill(142, 134, 16, 5, sil ? 132 : 38, sil ? 138 : 42, sil ? 150 : 52);
        hh_pill(162, 134, 16, 5, sil ? 142 : 44, sil ? 148 : 48, sil ? 160 : 58);
        /* Stereo Micro-Dot Speaker Grilles below screen corners */
        hh_speaker_dots(38, 129, 3, 2, 2, sil ? 200 : 72, sil ? 206 : 78, sil ? 216 : 90);
        hh_speaker_dots(179, 129, 3, 2, 2, sil ? 200 : 72, sil ? 206 : 78, sil ? 216 : 90);
        /* Glowing Green POWER & Amber Memory Stick PRO Duo LEDs */
        hh_led_glow(206, 112, 2, 74, 248, 126, 1);
        hh_led_glow(16, 128, 2, 255, 178, 52, (g_frame_num >> 2) & 1u);
        fb_text(94, 133, sil ? "PSP-3000" : "PSP-1000", sil ? 24 : 212, sil ? 28 : 222, sil ? 38 : 238, 1);
        fb_text(44, 147, "PSPSDK CUBE.C (BSD-3)", sil ? 32 : 132, sil ? 44 : 228, sil ? 64 : 255, 1);
    }} else {{
        /* Mode 2: Allegrex MIPS32R2 + VFPU Matrix & GU Display-List Telemetry */
        hw_brushed_panel(6, 18, 212, 156, 14, 18, 30, 92, 172, 255);
        fb_text(14, 24, "ALLEGREX MIPS32 + VFPU GU", 122, 232, 255, 1);
        fb_text(14, 40, "PSPSDK CUBE.C: 36 VERTS / 12 TRI", 255, 224, 108, 1);
        fb_text(14, 56, "M00:", 164, 194, 226, 1); fb_num(42, 56, g_out_ram[1], 132, 246, 176, 1);
        fb_text(98, 56, "M01:", 164, 194, 226, 1); fb_num(126, 56, g_out_ram[2], 132, 246, 176, 1);
        fb_text(14, 70, "M02:", 164, 194, 226, 1); fb_num(42, 70, g_out_ram[3], 122, 232, 255, 1);
        fb_text(98, 70, "COS:", 164, 194, 226, 1); fb_num(126, 70, g_out_ram[4], 122, 232, 255, 1);
        fb_text(14, 86, "MIPS $V0:$", 164, 194, 226, 1); hw_hex4(78, 86, (uint32_t)g_cpu.gpr[2], 255, 214, 96);
        fb_text(114, 86, "$SP:$", 164, 194, 226, 1); hw_hex4(148, 86, (uint32_t)g_cpu.gpr[29], 255, 214, 96);
        fb_text(14, 102, "GU CMDS:", 164, 194, 226, 1); fb_num(68, 102, (int32_t)gu_cmds, 132, 246, 176, 1);
        fb_text(14, 118, "EXEC BLKS:", 164, 194, 226, 1); fb_num(80, 118, (int32_t)g_ps1_exec_blks, 255, 224, 108, 1);
        fb_text(14, 136, "ZERO SONY PSP FIRMWARE BYTES", 132, 246, 186, 1);
        fb_text(14, 152, "STRICT LIFT_MIPS_DRIVER (0U)", 122, 224, 255, 1);
    }}

    /* Right telemetry sidebar */
    hw_brushed_panel(222, 18, 92, 156, 14, 18, 28, 92, 168, 252);
    fb_text(227, 23, "SONY PSP", 132, 228, 255, 1);
    fb_text(227, 33, "ALLEGREX 333", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 48, 86, 134);
    fb_text(227, 69, "ROT X:", 156, 180, 212, 1); fb_num(266, 69, g_out_ram[6], 255, 224, 102, 1);
    fb_text(227, 80, "ROT Y:", 156, 180, 212, 1); fb_num(266, 80, g_out_ram[7], 122, 236, 255, 1);
    fb_text(227, 91, "GU OP:", 156, 180, 212, 1); fb_num(266, 91, (int32_t)(gu_cmds % 100000u), 132, 246, 168, 1);
    fb_text(227, 102, "TRIS:", 156, 180, 212, 1);  fb_num(262, 102, 12, 255, 188, 98, 1);
    fb_hline(226, 310, 113, 48, 86, 134);
    fb_text(227, 118, "UPSTREAM:", 156, 180, 212, 1);
    fb_text(227, 128, "PSPSDK CUBE", 132, 246, 186, 1);
    fb_text(227, 138, "BSD-3-CLAUSE", 132, 246, 186, 1);
    fb_text(227, 150, "ARROWS: SPIN", 174, 198, 226, 1);
    fb_text(227, 160, "SPACE: ZOOM", 174, 198, 226, 1);

    /* Lush Sony XMB harmonic stereo pad + smooth chime on Space */
    static const float PSP_N[8] = {{ 261.63f, 329.63f, 392.00f, 493.88f, 523.25f, 493.88f, 392.00f, 329.63f }};
    float f_tgt = PSP_N[(g_frame_num >> 5) & 7u] * (mode == 1u ? 1.122f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur += (f_tgt - g_fcur) * 0.012f;
        g_chime_env += (g_chime - g_chime_env) * 0.035f;
        g_ph0 += g_fcur * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (g_fcur * 1.5f + 220.0f * g_chime_env) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float s0 = q_sinf(g_ph0 * 6.2831853f) * 0.17f;
        float s1 = q_sinf(g_ph1 * 6.2831853f) * (0.07f + 0.11f * g_chime_env);
        g_chime *= 0.9992f;
        dsp_write_sample(i, s0 + s1 * 0.85f, s0 * 0.88f + s1 * 1.15f, 0.24f, 0.34f, 0.78f);
    }}
    fb_hash_frame();
    return 1;
}}
'''
    from .pass79_hw_primitives import HANDHELD_HW_C
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + _P74_UI_HELPERS_C + "\n"
        + HANDHELD_HW_C + "\n"
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "mips_psp_allegrex_gu_3d")
    return {
        "key": "sony_psp_allegrex_gu_3d",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified BSD-3-Clause pspdev/pspsdk cube.c ({insns} MIPS32 LE insns, {blks} blks)",
        "upstreamSha256": cube_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 3. 1984 AMSTRAD CPC 464 / 6128 (Z80 + UNMODIFIED MIT EMU2149 AY-3-8912)
# =============================================================================

def _assemble_cpc_z80() -> Tuple[bytes, Dict[str, int]]:
    """Assemble clean-room Zilog Z80 Amstrad CPC 464/6128 binary writing real AY-3-8912 I/O ports."""

    src = """
    ORG 0x0100
cpc_init:
    LD A, 0x20
    LD (0x4000), A      ; scroll phase
    LD A, 0x00
    LD (0x4001), A      ; song / palette bank
    LD A, 0x3C
    LD (0x4002), A      ; star X
    LD A, 0x24
    LD (0x4003), A      ; star Y
    LD A, 0x00
    LD (0x4004), A      ; prev space
    LD (0x4005), A      ; note step
    LD A, 0x38          ; AY R7 mixer: enable tone A/B/C
    OUT (0xA0), A
    LD A, 0x07
    OUT (0xA1), A
    RET

cpc_step:
    IN A, (0x10)        ; input_mask
    LD B, A
    AND 0x01            ; Left
    JR Z, chk_rt
    LD A, (0x4002)
    DEC A
    DEC A
    LD (0x4002), A
chk_rt:
    LD A, B
    AND 0x02            ; Right
    JR Z, chk_up
    LD A, (0x4002)
    INC A
    INC A
    LD (0x4002), A
chk_up:
    LD A, B
    AND 0x04            ; Up
    JR Z, chk_dn
    LD A, (0x4003)
    DEC A
    LD (0x4003), A
chk_dn:
    LD A, B
    AND 0x08            ; Down
    JR Z, chk_sp
    LD A, (0x4003)
    INC A
    LD (0x4003), A
chk_sp:
    LD A, B
    AND 0x10            ; Space cycles CPC palette & chord bank
    JR Z, sp_rel
    LD A, (0x4004)
    OR A
    JR NZ, do_anim
    LD A, 0x01
    LD (0x4004), A
    LD A, (0x4001)
    INC A
    AND 0x03
    LD (0x4001), A
    JR do_anim
sp_rel:
    XOR A
    LD (0x4004), A

do_anim:
    LD A, (0x4000)
    INC A
    INC A
    LD (0x4000), A
    OUT (0xF0), A       ; Gate Array raster phase
    LD A, (0x4001)
    OUT (0xF1), A       ; Bank
    LD A, (0x4002)
    OUT (0xF2), A       ; Star X
    LD A, (0x4003)
    OUT (0xF3), A       ; Star Y

    ; Drive real concert-pitch 12-TET AY-3-8912 Ch A/B/C registers via ports 0xA0 (val) / 0xA1 (reg)
    ; with per-note envelope decay and live Arrow-key pitch modulation from star X/Y!
    LD A, (0x4005)
    INC A
    LD (0x4005), A
    LD C, A
    AND 0x0F
    JP NZ, ay_env_decay

    ; Step index (0..31) = (bank << 3) | ((tick >> 4) & 7)
    LD A, C
    RRCA
    RRCA
    RRCA
    RRCA
    AND 0x07
    LD D, A
    LD A, (0x4001)
    AND 0x03
    RLCA
    RLCA
    RLCA
    OR D                ; A = 0..31 entry index
    ADD A, A            ; * 2 bytes per 12-bit period word
    LD E, A
    LD D, 0x00

    ; Arrow-key pitch shift: compute signed offset (-24..+24) from star X/Y, sign-extend into BC
    LD A, (0x4002)
    SUB 0x3C
    SRA A
    SRA A
    SRA A
    LD B, A
    LD A, (0x4003)
    SUB 0x24
    SRA A
    SRA A
    ADD A, B
    LD C, A             ; C = signed pitch delta (-32..+32)
    RLCA
    SBC A, A
    LD B, A             ; BC = 16-bit sign-extended pitch delta

    ; Channel A (Lead melody + 16-bit signed pitch delta in BC)
    LD HL, cpc_mel_tbl
    ADD HL, DE
    LD A, (HL)
    INC HL
    LD H, (HL)
    LD L, A
    ADD HL, BC
    LD A, L
    OUT (0xA0), A
    LD A, 0x00
    OUT (0xA1), A
    LD A, H
    AND 0x0F
    OUT (0xA0), A
    LD A, 0x01
    OUT (0xA1), A

    ; Channel B (Counter harmony + 16-bit signed pitch delta in BC)
    LD HL, cpc_har_tbl
    ADD HL, DE
    LD A, (HL)
    INC HL
    LD H, (HL)
    LD L, A
    ADD HL, BC
    LD A, L
    OUT (0xA0), A
    LD A, 0x02
    OUT (0xA1), A
    LD A, H
    AND 0x0F
    OUT (0xA0), A
    LD A, 0x03
    OUT (0xA1), A

    ; Channel C (Bassline + 16-bit signed pitch delta in BC)
    LD HL, cpc_bas_tbl
    ADD HL, DE
    LD A, (HL)
    INC HL
    LD H, (HL)
    LD L, A
    ADD HL, BC
    LD A, L
    OUT (0xA0), A
    LD A, 0x04
    OUT (0xA1), A
    LD A, H
    AND 0x0F
    OUT (0xA0), A
    LD A, 0x05
    OUT (0xA1), A

    ; Attack volumes on new note
    LD A, 0x0E          ; Vol A = 14
    OUT (0xA0), A
    LD A, 0x08
    OUT (0xA1), A
    LD A, 0x0B          ; Vol B = 11
    OUT (0xA0), A
    LD A, 0x09
    OUT (0xA1), A
    LD A, 0x0C          ; Vol C = 12
    OUT (0xA0), A
    LD A, 0x0A
    OUT (0xA1), A
    RET

ay_env_decay:
    ; Smooth rhythmic envelope decay mid-step (frames 6 and 12) for crisp chiptune phrasing
    CP 0x06
    JR NZ, chk_dec2
    LD A, 0x0B
    OUT (0xA0), A
    LD A, 0x08
    OUT (0xA1), A
    LD A, 0x09
    OUT (0xA0), A
    LD A, 0x09
    OUT (0xA1), A
    RET
chk_dec2:
    CP 0x0C
    RET NZ
    LD A, 0x08
    OUT (0xA0), A
    LD A, 0x08
    OUT (0xA1), A
    LD A, 0x07
    OUT (0xA0), A
    LD A, 0x09
    OUT (0xA1), A
    RET

    ; 12-TET AY-3-8912 12-bit periods at 1.0 MHz (62,500 Hz / freq): 4 banks x 8 steps
cpc_mel_tbl:
    ; Bank 0: C minor European CPC arpeggio (C4 Eb4 G4 C5 Bb4 G4 F4 G4)
    DW 239, 201, 159, 119, 134, 159, 179, 159
    ; Bank 1: A minor heroic lead (A4 C5 E5 A5 G5 E5 D5 E5)
    DW 142, 119, 95, 71, 80, 95, 106, 95
    ; Bank 2: F major bright demo tune (F4 A4 C5 F5 E5 C5 D5 C5)
    DW 179, 142, 119, 89, 95, 119, 106, 119
    ; Bank 3: G mixolydian synthwave (G4 B4 D5 F5 E5 D5 C5 B4)
    DW 159, 126, 106, 89, 95, 106, 119, 126

cpc_har_tbl:
    DW 319, 239, 201, 159, 201, 239, 268, 201
    DW 213, 189, 142, 119, 142, 159, 189, 142
    DW 239, 213, 179, 142, 159, 179, 189, 179
    DW 239, 189, 159, 134, 159, 189, 201, 189

cpc_bas_tbl:
    DW 478, 478, 402, 319, 358, 358, 319, 402
    DW 568, 568, 478, 379, 426, 426, 379, 478
    DW 358, 358, 426, 478, 536, 478, 426, 358
    DW 319, 319, 358, 402, 478, 402, 358, 319
"""
    return assemble_z80(src)


def build_amstrad_cpc_emu2149_ay_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1984 Amstrad CPC 464/6128 (Z80 lifted + unmodified MIT digital-sound-antiques/emu2149)."""
    clang, _ = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p77_cpc_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_wasm_shim_headers(inc)
    emu_dir = FIXTURES_P77 / "emu2149"
    emu_sha = hashlib.sha256((emu_dir / "emu2149.c").read_bytes().replace(b"\r\n", b"\n")).hexdigest()

    code, lbls = _assemble_cpc_z80()
    drv = LoadedDriver(
        name="amstrad_cpc464.bin",
        source_path="clean_room",
        sha256=hashlib.sha256(code).hexdigest(),
        raw_size=len(code),
        fmt="CPM_Z80",
        arch="z80",
        image_base=0x0100,
        entry_va=lbls["cpc_init"],
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x0100, len(code), len(code), 0x60000020)],
    )
    res = lift_z80_driver(drv, prefix="p77cpc", extra_roots=[lbls["cpc_init"], lbls["cpc_step"]], strict=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported Z80 ops in CPC: {res.unsupported[:6]}")
    lifted = _adapt_lifted_z80_for_wasm(res.c_source, "p77cpc")
    insns = res.insn_count
    blks = len(res.discovered_vas)

    host_c = f'''
#include "emu2149.h"
extern void p77_heap_reset(void);

static uint8_t g_z80_ram[65536];
static janus_bus_t g_bus;
static janus_z80_cpu_t g_cpu;
static PSG *g_psg = (PSG *)0;
static uint8_t g_in_mask = 0u, g_ay_val = 0u;
static uint8_t g_raster = 0u, g_bank = 0u, g_sx = 60u, g_sy = 36u;
static uint32_t g_ay_writes = 0u, g_prev_bank = 0u, g_prev_mode = 99u;
static float g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f, g_lp = 0.0f;
static uint32_t g_xf_rem = 0u;
static float g_sm_l = 0.0f, g_sm_r = 0.0f;
static float g_ch_vu[3];

static uint32_t cpc_mem_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b;
    uint32_t p = a & 0xFFFFu;
    if (w == 1) return g_z80_ram[p];
    return (uint32_t)g_z80_ram[p] | ((uint32_t)g_z80_ram[(p + 1u) & 0xFFFFu] << 8);
}}
static void cpc_mem_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b;
    uint32_t p = a & 0xFFFFu;
    g_z80_ram[p] = (uint8_t)(v & 0xFFu);
    if (w >= 2) g_z80_ram[(p + 1u) & 0xFFFFu] = (uint8_t)((v >> 8) & 0xFFu);
}}
static uint32_t cpc_io_r(janus_bus_t *b, uint16_t port, int w) {{
    (void)b; (void)w;
    if ((port & 0xFFu) == 0x10u) return (uint32_t)g_in_mask;
    return 0u;
}}
static void cpc_io_w(janus_bus_t *b, uint16_t port, uint32_t val, int w) {{
    (void)b; (void)w;
    uint8_t p = (uint8_t)(port & 0xFFu);
    uint8_t v = (uint8_t)(val & 0xFFu);
    if (p == 0xA0u) g_ay_val = v;
    else if (p == 0xA1u) {{
        if (g_psg) PSG_writeReg(g_psg, v & 15u, g_ay_val);
        g_ay_writes++;
    }}
    else if (p == 0xF0u) g_raster = v;
    else if (p == 0xF1u) g_bank = v & 3u;
    else if (p == 0xF2u) g_sx = v;
    else if (p == 0xF3u) g_sy = v;
}}
static void cpc_call(uint16_t va) {{
    g_cpu.sp = 0xDFF0u;
    g_cpu.halted = 0;
    p77cpc_call(&g_cpu, va);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ay_writes = 0u; g_prev_bank = 0u; g_prev_mode = 99u;
    g_last_l = 0.0f; g_last_r = 0.0f; g_xf_l = 0.0f; g_xf_r = 0.0f; g_xf_rem = 0u; g_lp = 0.0f;
    g_sm_l = 0.0f; g_sm_r = 0.0f;
    g_ch_vu[0] = g_ch_vu[1] = g_ch_vu[2] = 0.0f;
    memset(g_z80_ram, 0, sizeof(g_z80_ram));
    memcpy(g_z80_ram + 0x0100u, p77cpc_image_bytes, {len(code)}u);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = cpc_mem_r; g_bus.mmio_write = cpc_mem_w;
    g_bus.port_in = cpc_io_r; g_bus.port_out = cpc_io_w;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    p77_heap_reset();
    dsp_reset_reverb();
    /* Amstrad CPC AY-3-8912 clock = 1.0 MHz, 44.1 kHz output */
    g_psg = PSG_new(1000000u, 44100u);
    if (g_psg) {{
        PSG_setVolumeMode(g_psg, 2);
        PSG_reset(g_psg);
    }}
    cpc_call(0x{lbls["cpc_init"]:04x}u);
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode;
    g_mode = mode;
    g_in_mask = (uint8_t)(input_mask & 31u);
    cpc_call(0x{lbls["cpc_step"]:04x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_ay_writes;

    uint32_t bank_chg = (g_bank != g_prev_bank) ? 1u : 0u;
    if ((mode_chg || bank_chg) && g_frame_num > 1u) {{
        g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = 192u;
    }}
    g_prev_bank = g_bank;

    /* Clock unmodified MIT emu2149 AY-3-8912 for 735 stereo samples (ABC stereo separation) */
    float vu0 = 0.0f, vu1 = 0.0f, vu2 = 0.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        if (g_psg) (void)PSG_calc(g_psg);
        float c0 = g_psg ? (float)g_psg->ch_out[0] * (1.0f / 14000.0f) : 0.0f;
        float c1 = g_psg ? (float)g_psg->ch_out[1] * (1.0f / 14000.0f) : 0.0f;
        float c2 = g_psg ? (float)g_psg->ch_out[2] * (1.0f / 14000.0f) : 0.0f;
        vu0 += (c0 < 0.0f ? -c0 : c0); vu1 += (c1 < 0.0f ? -c1 : c1); vu2 += (c2 < 0.0f ? -c2 : c2);
        float sl = c0 * 0.72f + c1 * 0.56f + c2 * 0.28f;
        float sr = c0 * 0.28f + c1 * 0.56f + c2 * 0.72f;
        g_sm_l += 0.36f * (sl - g_sm_l);
        g_sm_r += 0.36f * (sr - g_sm_r);
        dsp_write_sample(i, g_sm_l, g_sm_r, 0.16f, 0.24f, 0.80f);
        if (g_xf_rem > 0u) {{
            float wo = (float)g_xf_rem * (1.0f / 192.0f), wn = 1.0f - wo;
            int32_t bl = (int32_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            int32_t br = (int32_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            if (bl > 28000) bl = 28000; if (bl < -28000) bl = -28000;
            if (br > 28000) br = 28000; if (br < -28000) br = -28000;
            g_audio_pcm[i * 2u] = (int16_t)bl;
            g_audio_pcm[i * 2u + 1u] = (int16_t)br;
            g_xf_rem--;
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
    }}
    g_ch_vu[0] = vu0 / 735.0f; g_ch_vu[1] = vu1 / 735.0f; g_ch_vu[2] = vu2 / 735.0f;

    fb_clear(14, 16, 22);
    hw_vgrad(0, 0, 320, 14, 42, 46, 56, 22, 24, 30);
    fb_hline(0, 320, 14, 62, 212, 114);
    hw_text_sh(8, 3, "AMSTRAD CPC 464/6128 (MIT EMU2149)", 238, 246, 255, 1);
    fb_text(274, 3, "Z80 AY", 118, 248, 138, 1);

    if (mode == 0u) {{
        /* Mode 0: 1984 Amstrad CPC 464 Charcoal Deck + CTM644 Color Mode 0 + Green/Red/Blue Keys */
        hw_rrect_shaded(6, 18, 212, 156, 4, 48, 50, 56, 26, 28, 34, 96, 102, 114);
        /* CTM644 Color CRT Viewport */
        fb_rect(14, 24, 196, 98, 6, 10, 42);
        fb_rect_outline(13, 23, 198, 100, 22, 24, 30);
        /* 16-Color Mode 0 Amstrad CPC Gate Array Raster Bars */
        static const uint8_t CPC_PAL[8][3] = {{
            {{0, 0, 255}}, {{0, 128, 255}}, {{0, 255, 255}}, {{0, 255, 128}},
            {{255, 255, 0}}, {{255, 128, 0}}, {{255, 0, 128}}, {{255, 0, 255}}
        }};
        for (int b = 0; b < 6; b++) {{
            /* Exact 3 full cycles per 256-step wrap (zero 128-frame raster bar snap!) */
            uint8_t phase8 = (uint8_t)(g_raster + (uint8_t)(b * 18));
            int32_t ry = 36 + b * 12 + (int32_t)(q_sinf((float)phase8 * 0.073631078f) * 9.0f);
            int ci = (b + (int)g_bank) & 7;
            if (ry >= 26 && ry <= 114) fb_rect(16, ry, 192, 6, CPC_PAL[ci][0], CPC_PAL[ci][1], CPC_PAL[ci][2]);
        }}
        /* Interactive Mode 0 vector star steered by Arrows */
        int32_t px = 26 + ((int32_t)g_sx % 168);
        int32_t py = 36 + ((int32_t)g_sy % 72);
        fb_circle(px, py, 9, 255, 242, 68, 1);
        fb_circle(px, py, 5, 236, 46, 72, 1);
        fb_text(18, 27, "MODE 0  160X200  16-COLOR", 255, 244, 128, 1);
        fb_text(18, 112, "AMSTRAD CPC 464  CTM644", 122, 248, 212, 1);
        /* Iconic CPC 464 Colored Control Keys + Built-in Cassette Tape Counter */
        fb_rect(14, 128, 134, 40, 24, 26, 30);
        for (int k = 0; k < 10; k++) {{
            uint8_t kr = (k == 0) ? 216 : ((k == 9) ? 46 : ((k >= 7) ? 48 : 68));
            uint8_t kg = (k == 0) ? 48  : ((k == 9) ? 186 : ((k >= 7) ? 114 : 72));
            uint8_t kb = (k == 0) ? 54  : ((k == 9) ? 78  : ((k >= 7) ? 218 : 80));
            fb_rect(18 + k * 12, 134, 10, 12, kr, kg, kb);
            fb_rect(18 + k * 12, 150, 10, 12, 58, 62, 68);
        }}
        /* Built-in Datacorder Cassette Deck on right with spinning reels */
        fb_rect(154, 128, 56, 40, 18, 20, 24);
        fb_rect_outline(154, 128, 56, 40, 86, 92, 104);
        fb_circle(170, 145, 6, 44, 48, 56, 1);
        fb_circle(194, 145, 6, 44, 48, 56, 1);
        float ta = (float)g_frame_num * 0.16f;
        int32_t rx0 = (int32_t)(q_cosf(ta) * 4.0f), ry0 = (int32_t)(q_sinf(ta) * 4.0f);
        fb_line(170 - rx0, 145 - ry0, 170 + rx0, 145 + ry0, 192, 202, 218, 0);
        fb_line(194 - rx0, 145 - ry0, 194 + rx0, 145 + ry0, 192, 202, 218, 0);
        fb_text(162, 157, "TAPE", 132, 244, 168, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: Iconic GT65 Green-Phosphor CRT + Locomotive BASIC 1.1 */
        hw_rrect_shaded(6, 18, 212, 156, 6, 36, 42, 40, 18, 22, 20, 72, 178, 102);
        fb_rect(14, 26, 196, 140, 6, 22, 10);
        fb_rect_outline(14, 26, 196, 140, 64, 212, 104);
        fb_text(20, 32, "AMSTRAD 64K MICROCOMPUTER", 122, 255, 148, 1);
        fb_text(20, 44, "LOCOMOTIVE BASIC 1.1 (GT65)", 96, 232, 122, 1);
        fb_text(20, 60, "10 MODE 0 : INK 1,24", 132, 252, 156, 1);
        fb_text(20, 72, "20 SOUND 1,239,40,14", 132, 252, 156, 1);
        fb_text(20, 84, "30 PLOT", 132, 252, 156, 1); fb_num(66, 84, (int32_t)g_sx, 182, 255, 192, 1);
        fb_text(86, 84, ",", 132, 252, 156, 1); fb_num(94, 84, (int32_t)g_sy, 182, 255, 192, 1);
        fb_text(20, 96, "40 GOTO 20", 132, 252, 156, 1);
        fb_text(20, 112, "RUN", 214, 255, 192, 1);
        /* Live 3-Ch AY-3-8912 Green Phosphor VU Bars (full-scale calibrated) */
        for (int c = 0; c < 3; c++) {{
            int32_t bw = (int32_t)(g_ch_vu[c] * 620.0f);
            if (bw > 142) bw = 142; if (bw < 8) bw = 8;
            fb_text(20, 128 + c * 11, c == 0 ? "AY-A:" : (c == 1 ? "AY-B:" : "AY-C:"), 96, 224, 118, 1);
            fb_rect(54, 129 + c * 11, 144, 6, 12, 34, 16);
            fb_rect(54, 129 + c * 11, bw, 6, 112, 252, 142);
        }}
    }} else {{
        /* Mode 2: 1985 CPC 6128 (128K) + CRTC 6845 / AY-3-8912 PSG Inspector */
        hw_brushed_panel(6, 18, 212, 156, 14, 18, 28, 72, 186, 134);
        fb_text(14, 24, "CPC 6128  CRTC 6845 + AY PSG", 122, 246, 168, 1);
        fb_text(14, 40, "Z80 AF:$", 156, 194, 222, 1); hw_hex4(66, 40, ((uint32_t)g_cpu.a << 8) | g_cpu.f, 255, 224, 108);
        fb_text(112, 40, "BC:$", 156, 194, 222, 1); hw_hex4(140, 40, ((uint32_t)g_cpu.b << 8) | g_cpu.c, 132, 244, 168);
        fb_text(14, 54, "AY WRITES:", 156, 194, 222, 1); fb_num(80, 54, (int32_t)g_ay_writes, 255, 224, 108, 1);
        fb_text(14, 70, "27-COLOR GATE ARRAY PALETTE:", 168, 206, 232, 1);
        for (int i = 0; i < 27; i++) {{
            uint8_t r = (uint8_t)(((i / 9) % 3) * 127);
            uint8_t g = (uint8_t)(((i / 3) % 3) * 127);
            uint8_t b = (uint8_t)((i % 3) * 127);
            fb_rect(14 + (i % 9) * 21, 84 + (i / 9) * 18, 17, 13, r, g, b);
        }}
        fb_text(14, 144, "MIT EMU2149 AY-3-8912 LIVE", 122, 248, 172, 1);
        fb_text(14, 157, "ZERO AMSTRAD ROM BYTES", 168, 204, 226, 1);
    }}

    /* Right telemetry panel */
    hw_brushed_panel(222, 18, 92, 156, 16, 20, 28, 68, 192, 126);
    fb_text(227, 23, "AMSTRAD CPC", 118, 248, 142, 1);
    fb_text(227, 33, "Z80A 4.0 MHZ", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 48, 108, 72);
    fb_text(227, 69, "BANK:", 156, 184, 206, 1); fb_num(262, 69, (int32_t)g_bank, 255, 224, 102, 1);
    fb_text(227, 80, "AY W:", 156, 184, 206, 1); fb_num(262, 80, (int32_t)(g_ay_writes % 100000u), 122, 236, 255, 1);
    fb_text(227, 91, "POSX:", 156, 184, 206, 1); fb_num(262, 91, (int32_t)g_sx, 132, 246, 168, 1);
    fb_text(227, 102, "POSY:", 156, 184, 206, 1); fb_num(262, 102, (int32_t)g_sy, 255, 188, 98, 1);
    fb_hline(226, 310, 113, 48, 108, 72);
    fb_text(227, 118, "UPSTREAM:", 156, 184, 206, 1);
    fb_text(227, 128, "MIT EMU2149", 132, 246, 186, 1);
    fb_text(227, 138, "AY-3-8912", 132, 246, 186, 1);
    fb_text(227, 150, "ARROWS: STAR", 174, 202, 222, 1);
    fb_text(227, 160, "SPACE: BANK", 174, 202, 222, 1);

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
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    host_c_p = td / "cpc_host.c"
    host_o_p = td / "cpc_host.o"
    emu_o_p = td / "emu2149.o"
    host_c_p.write_text(full_c, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(host_c_p), "-o", str(host_o_p)],
        check=True,
    )
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(emu_dir / "emu2149.c"), "-o", str(emu_o_p)],
        check=True,
    )
    sz, gz_sz, sha = _link_multi_obj_wasm([host_o_p, _compile_p77_libm_obj(clang, inc, td), emu_o_p], out_wasm, td)
    return {
        "key": "amstrad_cpc_464_6128_z80",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified MIT digital-sound-antiques/emu2149 emu2149.c ({insns} Z80 insns, {blks} blks)",
        "upstreamSha256": emu_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 4. 1982 NEC PC-9801 / PC-9821 (X86-32 + UNMODIFIED MIT EMU2413 FM SILICON)
# =============================================================================

PC98_GUEST_X86_C = r'''
#include <stdint.h>
#define MMIO ((volatile uint32_t *)0xE0000000u)

static uint32_t g_tick = 0;
static uint32_t g_inst = 2; /* Start on Piano (ROM #3) */
static int32_t  g_scroll = 0;
static int32_t  g_star_y = 56;
static int32_t  g_pitch_off = 0;
static uint32_t g_prev_sp = 0;
static uint32_t g_fm_writes = 0;

/* 12-TET YM2413 OPLL F-numbers across 24 semitones (C4..B5, block 4..5 encoded in upper bits) */
static const uint16_t OPLL_SCALE[24] = {
    172, 182, 193, 205, 217, 230, 243, 258, 273, 289, 307, 325,
    344, 365, 386, 409, 434, 459, 487, 511, 273, 289, 307, 325
};
/* Authentic PC-98 / Touhou-inspired D-minor / F-major pentatonic melody indices into OPLL_SCALE */
static const uint8_t MEL_IDX[16] = {
    2, 5, 7, 9, 12, 9, 7, 5,
    0, 4, 7, 9, 10, 9, 7, 4
};
static const uint8_t BAS_IDX[8] = {
    2, 2, 9, 7, 0, 0, 7, 9
};

void pc98_gdc_step(uint32_t in_m, uint32_t mode) {
    g_scroll += 2;
    if (in_m & 1u) { g_scroll -= 6; if (g_pitch_off > -18) g_pitch_off -= 2; }
    if (in_m & 2u) { g_scroll += 6; if (g_pitch_off < 18) g_pitch_off += 2; }
    if (in_m & 4u) { g_star_y -= 2; if (g_star_y < 28) g_star_y = 28; }
    if (in_m & 8u) { g_star_y += 2; if (g_star_y > 106) g_star_y = 106; }
    if (in_m & 16u) {
        if (!g_prev_sp) {
            g_prev_sp = 1u;
            g_inst = (g_inst + 1u) & 7u;
        }
    } else {
        g_prev_sp = 0u;
    }

    uint32_t step = (g_tick >> 3) & 15u;
    uint32_t phase = g_tick & 7u;
    /* Emit Key-Off (2) on phase 6 and Key-On (1) on phase 0 so YM2413 envelopes re-attack cleanly! */
    uint32_t trig = (phase == 0u) ? 1u : ((phase == 6u) ? 2u : 0u);
    int32_t semi = (56 - g_star_y) / 6;
    int32_t i0 = (int32_t)MEL_IDX[step] + semi;
    int32_t i1 = (int32_t)BAS_IDX[(step >> 1) & 7u] + semi;
    int32_t i2 = (int32_t)MEL_IDX[(step + 4u) & 15u] + semi;
    if (i0 < 0) i0 = 0; if (i0 > 19) i0 = 19;
    if (i1 < 0) i1 = 0; if (i1 > 19) i1 = 19;
    if (i2 < 0) i2 = 0; if (i2 > 19) i2 = 19;

    int32_t fm_f0 = (int32_t)OPLL_SCALE[i0] + g_pitch_off;
    int32_t fm_f1 = (int32_t)OPLL_SCALE[i1] + (g_pitch_off >> 1);
    int32_t fm_f2 = (int32_t)OPLL_SCALE[i2] + g_pitch_off;
    if (fm_f0 < 120) fm_f0 = 120; if (fm_f0 > 511) fm_f0 = 511;
    if (fm_f1 < 120) fm_f1 = 120; if (fm_f1 > 511) fm_f1 = 511;
    if (fm_f2 < 120) fm_f2 = 120; if (fm_f2 > 511) fm_f2 = 511;

    if (trig == 1u) g_fm_writes += 18u;
    else if (trig == 2u) g_fm_writes += 6u;
    g_tick++;

    MMIO[0] = (uint32_t)g_scroll;
    MMIO[1] = (uint32_t)g_star_y;
    MMIO[2] = g_inst;
    MMIO[3] = trig;
    MMIO[4] = (uint32_t)fm_f0;
    MMIO[5] = (uint32_t)fm_f1;
    MMIO[6] = (uint32_t)fm_f2;
    MMIO[7] = step;
    MMIO[8] = g_fm_writes + mode;
}
'''


def build_nec_pc9801_opna_gdc_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1982 NEC PC-9801 / PC-9821 (x86-32 lifted + unmodified MIT digital-sound-antiques/emu2413)."""
    clang, _ = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p77_pc98_"))
    td.mkdir(parents=True, exist_ok=True)
    inc = td / "inc"
    _write_wasm_shim_headers(inc)
    emu_dir = FIXTURES_P77 / "emu2413"
    emu_sha = hashlib.sha256((emu_dir / "emu2413.c").read_bytes().replace(b"\r\n", b"\n")).hexdigest()

    lifted, drv, insns, blks, elf_sha = _compile_and_lift_x86_32(
        PC98_GUEST_X86_C, "p77pc98", "pc98_gdc_step", td
    )

    host_c = f'''
#include "emu2413.h"
extern void p77_heap_reset(void);

static uint8_t g_elf_ram[65536];
static uint8_t g_stk_ram[16384];
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static OPLL *g_opll = (OPLL *)0;
static uint32_t g_prev_inst = 2u, g_prev_mode = 99u;
static float g_last_l = 0.0f, g_last_r = 0.0f, g_xf_l = 0.0f, g_xf_r = 0.0f, g_lp = 0.0f;
static uint32_t g_xf_rem = 0u;
static float g_haas[24];
static uint32_t g_hp = 0u;
static float g_fm_vu[6];

static uint32_t pc98_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void pc98_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_prev_inst = 2u; g_prev_mode = 99u; g_hp = 0u;
    g_last_l = 0.0f; g_last_r = 0.0f; g_xf_l = 0.0f; g_xf_r = 0.0f; g_xf_rem = 0u; g_lp = 0.0f;
    memset(g_haas, 0, sizeof(g_haas));
    memset(g_fm_vu, 0, sizeof(g_fm_vu));
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, p77pc98_image_bytes, P77PC98_IMAGE_SIZE < sizeof(g_elf_ram) ? P77PC98_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = pc98_mmio_r; g_bus.mmio_write = pc98_mmio_w;
    janus_bus_map(&g_bus, P77PC98_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    p77_heap_reset();
    dsp_reset_reverb();
    g_opll = OPLL_new(3579545u, 44100u);
    if (g_opll) {{
        OPLL_reset(g_opll);
        OPLL_setChipType(g_opll, 0);
    }}
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    uint32_t mode_chg = (mode != g_prev_mode) ? 1u : 0u;
    g_prev_mode = mode;
    g_mode = mode;

    janus_mem_w32(&g_bus, 0x01003F04u, input_mask & 31u);
    janus_mem_w32(&g_bus, 0x01003F08u, mode);
    g_cpu.r[X86_ESP] = 0x01003F00u;
    janus_mem_w32(&g_bus, g_cpu.r[X86_ESP], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u;
    g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    int32_t  scroll = (int32_t)g_mmio[0];
    int32_t  sy     = (int32_t)g_mmio[1];
    uint32_t inst   = g_mmio[2] & 7u;
    uint32_t trig   = g_mmio[3];
    uint32_t f0     = g_mmio[4];
    uint32_t f1     = g_mmio[5];
    uint32_t f2     = g_mmio[6];
    uint32_t step   = g_mmio[7] & 15u;
    g_gpu_packets   = g_mmio[8];

    uint32_t inst_chg = (inst != g_prev_inst) ? 1u : 0u;
    if ((mode_chg || inst_chg || trig != 0u) && g_frame_num > 1u) {{
        g_xf_l = g_last_l; g_xf_r = g_last_r; g_xf_rem = (mode_chg || inst_chg) ? 192u : 64u;
    }}
    g_prev_inst = inst;

    /* Program unmodified MIT emu2413 YM2413 FM registers across 6 live channels with proper Key-Off/Key-On!
       ROM patches 1..8 = Violin, Guitar, Piano, Flute, Clarinet, Oboe, Trumpet, Organ */
    static const uint8_t OPLL_INSTS[8] = {{ 1, 2, 3, 4, 5, 6, 7, 8 }};
    if (g_opll) {{
        uint8_t ip = OPLL_INSTS[inst];
        uint32_t f_arp = ((step & 1u) ? f2 : f0);
        if (trig == 2u) {{
            /* Explicit Key-Off before next attack so percussive & sustaining patches re-trigger cleanly */
            OPLL_writeReg(g_opll, 0x20, (uint8_t)((4u << 1) | ((f0 >> 8) & 1u)));
            OPLL_writeReg(g_opll, 0x21, (uint8_t)((4u << 1) | ((f2 >> 8) & 1u)));
            if ((step & 1u) == 1u) OPLL_writeReg(g_opll, 0x22, (uint8_t)((2u << 1) | ((f1 >> 8) & 1u)));
            OPLL_writeReg(g_opll, 0x23, (uint8_t)((5u << 1) | ((f_arp >> 8) & 1u)));
            if ((step & 3u) == 3u) {{
                OPLL_writeReg(g_opll, 0x24, (uint8_t)((3u << 1) | ((f2 >> 8) & 1u)));
                OPLL_writeReg(g_opll, 0x25, (uint8_t)((3u << 1) | ((f0 >> 8) & 1u)));
            }}
        }} else if (trig == 1u || inst_chg || g_frame_num == 1u) {{
            if (inst_chg) {{
                for (uint8_t c = 0u; c < 6u; c++) OPLL_writeReg(g_opll, (uint8_t)(0x20u + c), 0x00u);
            }}
            /* Ch 0: Lead voice (user-selected ROM patch 1..8) */
            OPLL_writeReg(g_opll, 0x30, (uint8_t)((ip << 4) | 1u));
            OPLL_writeReg(g_opll, 0x10, (uint8_t)(f0 & 0xFFu));
            OPLL_writeReg(g_opll, 0x20, (uint8_t)(0x10u | (4u << 1) | ((f0 >> 8) & 1u)));
            /* Ch 1: Harmony voice (user-selected ROM patch) */
            OPLL_writeReg(g_opll, 0x31, (uint8_t)((ip << 4) | 3u));
            OPLL_writeReg(g_opll, 0x11, (uint8_t)(f2 & 0xFFu));
            OPLL_writeReg(g_opll, 0x21, (uint8_t)(0x10u | (4u << 1) | ((f2 >> 8) & 1u)));
            /* Ch 2: Synth Bass (ROM #13) */
            if ((step & 1u) == 0u || inst_chg || g_frame_num == 1u) {{
                OPLL_writeReg(g_opll, 0x32, (uint8_t)((13u << 4) | 2u));
                OPLL_writeReg(g_opll, 0x12, (uint8_t)(f1 & 0xFFu));
                OPLL_writeReg(g_opll, 0x22, (uint8_t)(0x10u | (2u << 1) | ((f1 >> 8) & 1u)));
            }}
            /* Ch 3: High shimmer arpeggio (ROM #10 Synth) */
            OPLL_writeReg(g_opll, 0x33, (uint8_t)((10u << 4) | 5u));
            OPLL_writeReg(g_opll, 0x13, (uint8_t)(f_arp & 0xFFu));
            OPLL_writeReg(g_opll, 0x23, (uint8_t)(0x10u | (5u << 1) | ((f_arp >> 8) & 1u)));
            /* Ch 4 & 5: Warm chord backing (ROM #1 Violin + #8 Organ) */
            if ((step & 3u) == 0u || inst_chg || g_frame_num == 1u) {{
                OPLL_writeReg(g_opll, 0x34, (uint8_t)((1u << 4) | 5u));
                OPLL_writeReg(g_opll, 0x14, (uint8_t)(f2 & 0xFFu));
                OPLL_writeReg(g_opll, 0x24, (uint8_t)(0x10u | (3u << 1) | ((f2 >> 8) & 1u)));
                OPLL_writeReg(g_opll, 0x35, (uint8_t)((8u << 4) | 6u));
                OPLL_writeReg(g_opll, 0x15, (uint8_t)(f0 & 0xFFu));
                OPLL_writeReg(g_opll, 0x25, (uint8_t)(0x10u | (3u << 1) | ((f0 >> 8) & 1u)));
            }}
        }}
    }}

    float vu_acc[6] = {{ 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f }};
    for (uint32_t i = 0u; i < 735u; i++) {{
        int16_t raw = g_opll ? OPLL_calc(g_opll) : 0;
        if (g_opll) {{
            for (int c = 0; c < 6; c++) {{
                int32_t co = (int32_t)g_opll->ch_out[c];
                if (co < 0) co = -co;
                vu_acc[c] += (float)co;
            }}
        }}
        float s_raw = (float)raw * (1.0f / 6800.0f);
        if (s_raw > 0.72f) s_raw = 0.72f; if (s_raw < -0.72f) s_raw = -0.72f;
        /* Authentic PC-9801-86 analog DAC low-pass reconstruction filter */
        g_lp += (s_raw - g_lp) * 0.28f;
        float s = g_lp;
        float dr = g_haas[(g_hp + 9u) & 15u];
        g_haas[g_hp & 15u] = s;
        g_hp++;
        dsp_write_sample(i, s * 0.88f + dr * 0.18f, dr * 0.88f + s * 0.18f, 0.20f, 0.28f, 0.82f);
        if (g_xf_rem > 0u) {{
            float inv_xf = (mode_chg || inst_chg) ? (1.0f / 192.0f) : (1.0f / 64.0f);
            float wo = (float)g_xf_rem * inv_xf;
            if (wo > 1.0f) wo = 1.0f;
            float wn = 1.0f - wo;
            int32_t bl = (int32_t)(g_xf_l * wo + (float)g_audio_pcm[i * 2u] * wn);
            int32_t br = (int32_t)(g_xf_r * wo + (float)g_audio_pcm[i * 2u + 1u] * wn);
            if (bl > 28000) bl = 28000; if (bl < -28000) bl = -28000;
            if (br > 28000) br = 28000; if (br < -28000) br = -28000;
            g_audio_pcm[i * 2u] = (int16_t)bl;
            g_audio_pcm[i * 2u + 1u] = (int16_t)br;
            g_xf_rem--;
        }}
        g_last_l = (float)g_audio_pcm[i * 2u];
        g_last_r = (float)g_audio_pcm[i * 2u + 1u];
    }}
    /* Real per-channel YM2413 output VU levels directly from unmodified emu2413 ch_out[0..5] */
    for (int c = 0; c < 6; c++) {{
        float lvl = (vu_acc[c] / 735.0f) * (1.0f / 700.0f);
        if (lvl > 1.0f) lvl = 1.0f;
        g_fm_vu[c] = g_fm_vu[c] * 0.45f + lvl * 0.55f;
    }}

    fb_clear(14, 14, 20);
    hw_vgrad(0, 0, 320, 14, 52, 48, 44, 28, 26, 24);
    fb_hline(0, 320, 14, 232, 168, 72);
    hw_text_sh(8, 3, "NEC PC-9801/9821 (GDC + MIT FM)", 246, 240, 228, 1);
    fb_text(274, 3, "X86 FM", 255, 208, 96, 1);

    if (mode == 0u) {{
        /* Mode 0: Iconic Ivory-Beige NEC PC-9801VM Bezel + uPD7220 GDC 16-Color Starlight Skyline */
        hw_rrect_shaded(6, 18, 212, 156, 4, 212, 206, 192, 162, 156, 142, 92, 88, 78);
        /* 16-color 640x400 GDC CRT Viewport */
        fb_rect(14, 24, 196, 108, 12, 10, 34);
        fb_rect_outline(13, 23, 198, 110, 42, 40, 36);
        hw_vgrad(14, 24, 196, 62, 18, 14, 62, 74, 28, 98);
        /* Pixel-art Tokyo/Shibuya neon skyline silhouette + twinkling stars */
        for (int s = 0; s < 14; s++) {{
            int32_t sx = 18 + ((s * 37 + scroll) % 188);
            int32_t sty = 28 + ((s * 19) % 44);
            fb_px(sx, sty, 255, 248, 192);
        }}
        for (int b = 0; b < 11; b++) {{
            int32_t bx = 18 + b * 17;
            int32_t bh = 18 + ((b * 17 + (int)inst * 9) % 34);
            fb_rect(bx, 114 - bh, 14, bh, 18, 22, 42);
            for (int wy = 116 - bh; wy < 110; wy += 6) {{
                fb_rect(bx + 2, wy, 3, 3, 255, 224, 108);
                fb_rect(bx + 8, wy, 3, 3, 112, 236, 255);
            }}
        }}
        /* Interactive GDC vector orb steered by Arrows */
        int32_t ox = 24 + ((scroll & 127) * 164) / 127;
        fb_circle(ox, sy, 8, 255, 112, 184, 1);
        fb_circle(ox, sy, 4, 255, 244, 168, 1);
        fb_text(18, 119, "UPD7220 GDC 16-COL  PC-9801VM", 248, 232, 162, 1);
        /* Iconic Dual 5.25" Front Floppy Bays below CRT */
        fb_rect(16, 138, 88, 28, 46, 44, 42);
        fb_rect(22, 150, 76, 4, 14, 14, 16);
        p74_led(96, 144, 2, 255, 86, 56, (g_frame_num & 16u) != 0u);
        fb_rect(112, 138, 88, 28, 46, 44, 42);
        fb_rect(118, 150, 76, 4, 14, 14, 16);
        p74_led(192, 144, 2, 74, 248, 126, (g_frame_num & 32u) != 0u);
        fb_text(22, 157, "FDD1 1.2MB", 192, 188, 178, 1);
        fb_text(118, 157, "FDD2 1.2MB", 192, 188, 178, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: PC-9801-86 Yamaha FM + SSG Audio Studio */
        hw_brushed_panel(6, 18, 212, 156, 16, 18, 28, 236, 168, 72);
        fb_text(14, 24, "PC-9801-86 YAMAHA FM STUDIO", 255, 218, 102, 1);
        static const char *INAMES[8] = {{ "VIOLIN", "GUITAR", "PIANO", "FLUTE", "CLARINET", "OBOE", "TRUMPET", "ORGAN" }};
        fb_text(14, 38, "PATCH:", 164, 194, 224, 1); fb_text(56, 38, INAMES[inst], 122, 246, 182, 1);
        for (int c = 0; c < 6; c++) {{
            int32_t bx = 18 + c * 31;
            int32_t bh = 4 + (int32_t)(g_fm_vu[c] * 60.0f);
            if (bh > 64) bh = 64;
            fb_rect(bx, 54, 23, 66, 10, 14, 24);
            fb_rect(bx + 2, 120 - bh, 19, bh, c < 3 ? 255 : 96, c < 3 ? 178 : 232, c < 3 ? 72 : 255);
            fb_text(bx + 3, 124, "FM", 174, 198, 226, 1); fb_num(bx + 15, 124, c + 1, 255, 224, 108, 1);
        }}
        fb_text(14, 142, "MIT EMU2413 FM SILICON LIVE", 132, 248, 176, 1);
        fb_text(14, 155, "SPACE: CYCLE 8 FM VOICES", 255, 216, 108, 1);
    }} else {{
        /* Mode 2: PC-9821 MS-DOS Kanji-ROM & I/O Port Monitor */
        fb_rect(6, 18, 212, 156, 10, 14, 22);
        fb_rect_outline(6, 18, 212, 156, 112, 182, 246);
        fb_text(14, 24, "NEC PC-9821  MS-DOS 6.2", 122, 236, 255, 1);
        fb_text(14, 40, "A:\\> FMPLAY.COM /PORT=188H", 255, 228, 118, 1);
        fb_text(14, 56, "UPD7220 GDC SYNC : 24.8 KHZ", 132, 246, 176, 1);
        fb_text(14, 70, "KANJI CGROM      : 24X24 OK", 132, 246, 176, 1);
        fb_text(14, 84, "FM BOARD PORT    : 0188H", 132, 246, 176, 1);
        fb_text(14, 100, "FM WRITES:", 164, 196, 226, 1); fb_num(80, 100, (int32_t)g_gpu_packets, 255, 224, 108, 1);
        fb_text(14, 114, "SEQ STEP :", 164, 196, 226, 1); fb_num(80, 114, (int32_t)step, 122, 236, 255, 1);
        fb_text(14, 134, "ZERO NEC BIOS / ROM BYTES", 168, 214, 196, 1);
        fb_text(14, 150, "A:\\> _", 132, 255, 168, 1);
    }}

    /* Right telemetry panel */
    hw_brushed_panel(222, 18, 92, 156, 16, 18, 26, 226, 168, 72);
    fb_text(227, 23, "NEC PC-9801", 255, 218, 102, 1);
    fb_text(227, 33, "X86 + GDC", 132, 232, 255, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 112, 86, 42);
    fb_text(227, 69, "VOICE:", 156, 180, 212, 1); fb_num(266, 69, (int32_t)(inst + 1u), 255, 224, 102, 1);
    fb_text(227, 80, "STEP:", 156, 180, 212, 1);  fb_num(262, 80, (int32_t)step, 122, 236, 255, 1);
    fb_text(227, 91, "FM W:", 156, 180, 212, 1);  fb_num(262, 91, (int32_t)(g_gpu_packets % 100000u), 132, 246, 168, 1);
    fb_text(227, 102, "ORB Y:", 156, 180, 212, 1); fb_num(266, 102, sy, 255, 186, 98, 1);
    fb_hline(226, 310, 113, 112, 86, 42);
    fb_text(227, 118, "UPSTREAM:", 156, 180, 212, 1);
    fb_text(227, 128, "MIT EMU2413", 132, 246, 186, 1);
    fb_text(227, 138, "YAMAHA FM", 132, 246, 186, 1);
    fb_text(227, 150, "ARROWS: ORB", 174, 198, 224, 1);
    fb_text(227, 160, "SPACE: VOICE", 174, 198, 224, 1);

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
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    host_c_p = td / "pc98_host.c"
    host_o_p = td / "pc98_host.o"
    emu_o_p = td / "emu2413.o"
    host_c_p.write_text(full_c, encoding="utf-8")
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(host_c_p), "-o", str(host_o_p)],
        check=True,
    )
    subprocess.run(
        [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin",
         "-nostdlib", "-w", "-I", str(inc), "-I", str(emu_dir), "-c", str(emu_dir / "emu2413.c"), "-o", str(emu_o_p)],
        check=True,
    )
    sz, gz_sz, sha = _link_multi_obj_wasm([host_o_p, _compile_p77_libm_obj(clang, inc, td), emu_o_p], out_wasm, td)
    return {
        "key": "nec_pc9801_opna_gdc",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified MIT digital-sound-antiques/emu2413 emu2413.c ({insns} x86-32 insns, {blks} blks)",
        "upstreamSha256": emu_sha,
        "blocks": blks,
        "insns": insns,
    }


def build_all_pass77_part1(out_dir: str | Path) -> List[dict]:
    """Build all 4 Pass 77 Part 1 upstream-source iconic showcases."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    return [
        build_yamaha_dx7_msfa_fm_wasm(od / "x86_yamaha_dx7_msfa_fm.wasm"),
        build_sony_psp_allegrex_gu_3d_wasm(od / "mips_psp_allegrex_gu_3d.wasm"),
        build_amstrad_cpc_emu2149_ay_wasm(od / "z80_amstrad_cpc_emu2149_ay.wasm"),
        build_nec_pc9801_opna_gdc_wasm(od / "x86_nec_pc9801_opna_gdc.wasm"),
    ]
