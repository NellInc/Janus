"""Pass 74: Three Iconic Bare-Metal UNIX & 3D Graphics Workstations
(1993 Silicon Graphics Indy MIPS BE, 1988 NeXTcube M68030 / 1990 CERN WWW, 1989 Sun SPARCstation SPARC V8).

100% clean-room Apache-2.0 bare-metal guest binaries with zero proprietary SGI/IRIX,
NeXTSTEP, or SunOS/Solaris ROMs or OS bytes and zero retail assets:

  1. mips_be_sgi_indy_iris_gl.wasm (clean_room):
     Real 32-bit Big-Endian MIPS R4400 ELF32 compiled with LLVM clang
     (--target=mips-unknown-linux-gnu -msoft-float -O2 -mno-abicalls -fno-pic)
     and lifted strictly via lift_mips_be_driver (0 unsupported), executing
     live fixed-point 3D Torus & Icosahedron projection, Lambert/Phong lighting,
     Z-buffer raster commands, and IRIX gr_osview telemetry inside a sculpted
     1993 Silicon Graphics Indy cobalt-indigo chassis with ribbed intake louvers,
     emerald power LED, interlocking 3D SGI Cube emblem, and IndyCam top lens:
       - Mode 0: IRIS GL 3D Shaded Torus & Crystal Studio
       - Mode 1: RealityEngine Wireframe CAD & Z-Buffer Inspector
       - Mode 2: IRIX Indigo Magic 4Dwm gr_osview & R4400 Register Lab

  2. m68k_nextcube_dps_dsp56k.wasm (clean_room):
     Real Motorola 68000/68030 Big-Endian bare-metal binary assembled via _M68kAsm
     and lifted strictly via lift_m68k_driver (0 unsupported), driving MegaPixel
     2-bit 4-shade Display PostScript registers ($0B000000), interactive 1990 CERN
     WorldWideWeb hypertext navigation, and Motorola DSP56001 24-bit audio registers
     ($02008000) inside Hartmut Esslinger's matte-black magnesium 1-foot NeXTcube
     with diagonal acoustic grille, green optical LED, and 4-color Paul Rand badge:
       - Mode 0: MegaPixel 2-Bit Display PostScript 3D Cube & Clean-Room Dock
       - Mode 1: 1990 CERN WorldWideWeb Interactive Hypertext Browser Homage
       - Mode 2: Motorola DSP56001 24-Bit Acoustic Synth & M68030 Register Lab

  3. sparc_sun_sparcstation_gx.wasm (clean_room):
     Real 32-bit Big-Endian Sun SPARC V8 ELF32 compiled with LLVM clang
     (--target=sparc-unknown-linux-gnu -mcpu=v8 -msoft-float -O2 -fno-pic)
     and lifted strictly via lift_sparc_driver (0 unsupported), exercising real
     SPARC V8 register windows (SAVE/RESTORE CWP rotation) and branch delay slots
     to drive a Sun GX 8-bit PseudoColor 3D Torus + Julia fractal, OPEN LOOK
     DeskSet perfmeter + live tracking eyes, and animated CWP Register Window Ring
     inside a 1989 platinum-grey Sun SPARCstation pizza-box chassis with purple
     diamond-braid Sun logo:
       - Mode 0: Sun GX 8-Bit PseudoColor 3D Torus & Julia Studio
       - Mode 1: OPEN LOOK DeskSet perfmeter & Live Tracking Eyes
       - Mode 2: SPARC V8 Register Window Ring (CWP %i/%l/%o) & Delay-Slot Lab
"""
from __future__ import annotations

import hashlib
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .formats import LoadedDriver, SectionInfo, load_driver
from .lift_m68k import lift_m68k_driver
from .lift_mips_be import lift_mips_be_driver
from .lift_sparc import lift_sparc_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass71_audio_pc import _HW_UI_C, _WASM_PRELUDE_C, _compile_wasm
from .pass84_wave1_upstream import compile_wave1_with_upstream
from .victory_lap_consoles_wasm import _M68kAsm, _rewrite_m68k_to_trampoline


_P74_UI_HELPERS_C = r'''
static void hw_text_sh(int32_t x, int32_t y, const char *s, uint8_t r, uint8_t g, uint8_t b, int sc) {
    fb_text(x + 1, y + 1, s, 8, 10, 16, sc);
    fb_text(x, y, s, r, g, b, sc);
}
static void hw_rrect(int32_t x, int32_t y, int32_t w, int32_t h, int32_t rad, uint8_t r, uint8_t g, uint8_t b) {
    if (rad < 1) { fb_rect(x, y, w, h, r, g, b); return; }
    for (int32_t dy = 0; dy < h; dy++) {
        int32_t inset = 0;
        if (dy < rad) { int32_t d = rad - dy; inset = (d * d) / (rad + 1); }
        else if (dy >= h - rad) { int32_t d = dy - (h - 1 - rad); inset = (d * d) / (rad + 1); }
        if (w - inset * 2 > 0) fb_rect(x + inset, y + dy, w - inset * 2, 1, r, g, b);
    }
}
static void hw_rrect_shaded(
    int32_t x, int32_t y, int32_t w, int32_t h, int32_t rad,
    int32_t r0, int32_t g0, int32_t b0, int32_t r1, int32_t g1, int32_t b1,
    uint8_t br, uint8_t bg, uint8_t bb
) {
    int32_t den = h > 1 ? (h - 1) : 1;
    for (int32_t dy = 0; dy < h; dy++) {
        int32_t inset = 0;
        if (dy < rad) { int32_t d = rad - dy; inset = (d * d) / (rad + 1); }
        else if (dy >= h - rad) { int32_t d = dy - (h - 1 - rad); inset = (d * d) / (rad + 1); }
        int32_t x0 = x + inset, rw = w - inset * 2;
        if (rw <= 0) continue;
        uint8_t cr = fb_clamp8(r0 + ((r1 - r0) * dy) / den);
        uint8_t cg = fb_clamp8(g0 + ((g1 - g0) * dy) / den);
        uint8_t cb = fb_clamp8(b0 + ((b1 - b0) * dy) / den);
        if (dy == 0 || dy == h - 1) fb_rect(x0, y + dy, rw, 1, br, bg, bb);
        else { fb_rect(x0, y + dy, rw, 1, cr, cg, cb); fb_px(x0, y + dy, br, bg, bb); fb_px(x0 + rw - 1, y + dy, br, bg, bb); }
    }
}
static void hw_brushed_panel(
    int32_t x, int32_t y, int32_t w, int32_t h,
    int32_t r0, int32_t g0, int32_t b0, uint8_t br, uint8_t bg, uint8_t bb
) {
    hw_metal_panel(x, y, w, h, r0 + 6, g0 + 6, b0 + 8, r0 > 6 ? r0 - 6 : 0, g0 > 6 ? g0 - 6 : 0, b0 > 6 ? b0 - 6 : 0);
    fb_rect_outline(x, y, w, h, br, bg, bb);
}
static void p74_led(int32_t cx, int32_t cy, int32_t rad, uint8_t r, uint8_t g, uint8_t b, int on) {
    if (on) {
        fb_circle(cx, cy, rad + 1, r >> 2, g >> 2, b >> 2, 1);
        fb_circle(cx, cy, rad, r, g, b, 1);
        fb_px(cx - 1, cy - 1, 255, 255, 255);
    } else {
        fb_circle(cx, cy, rad, r >> 3, g >> 3, b >> 3, 1);
    }
}
static void hw_hex4(int32_t x, int32_t y, uint32_t v, uint8_t r, uint8_t g, uint8_t b) {
    fb_hex16(x, y, (uint16_t)(v & 0xFFFFu), r, g, b);
}
static void hw_hex2(int32_t x, int32_t y, uint32_t v, uint8_t r, uint8_t g, uint8_t b) {
    fb_hex8(x, y, (uint8_t)(v & 0xFFu), r, g, b);
}
'''


def _find_llvm_tools() -> Tuple[str, str]:
    clang = "/opt/homebrew/opt/llvm/bin/clang"
    if not Path(clang).exists():
        clang = shutil.which("clang") or "clang"
    lld = shutil.which("ld.lld") or "/opt/homebrew/bin/ld.lld"
    return clang, lld


def _strip_std_includes(src: str) -> str:
    return re.sub(
        r'^\s*#\s*include\s*<(?:stdint|stddef|stdbool|string|stdlib|stdio|math|inttypes)\.h>\s*$',
        "",
        src,
        flags=re.M,
    )


def _adapt_lifted_mips_be_for_wasm(c_source: str, prefix: str, vas: List[int]) -> str:
    """Convert lifted MIPS32 Big-Endian tail-call dispatch into an O(1) LUT trampoline."""
    lifted = _strip_std_includes(c_source)
    lifted = lifted.replace(
        "static JANUS_NOINLINE uint8_t *janus_bus_translate(janus_bus_t *bus, uint32_t addr,\n"
        "                                                   uint32_t len, uint32_t *out_flags) {",
        "static inline uint8_t *janus_bus_translate(janus_bus_t *bus, uint32_t addr,\n"
        "                                           uint32_t len, uint32_t *out_flags) {\n"
        "    if (bus->region_count >= 2) {\n"
        "        janus_mem_region_t *r0 = &bus->regions[0];\n"
        "        uint32_t o0 = addr - r0->base;\n"
        "        if (addr >= r0->base && o0 < r0->size && len <= r0->size - o0) { if (out_flags) *out_flags = r0->flags; return r0->host + o0; }\n"
        "        janus_mem_region_t *r1 = &bus->regions[1];\n"
        "        uint32_t o1 = addr - r1->base;\n"
        "        if (addr >= r1->base && o1 < r1->size && len <= r1->size - o1) { if (out_flags) *out_flags = r1->flags; return r1->host + o1; }\n"
        "    }",
    )
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_bb_([0-9a-fA-F]+)\(c\);",
        r"c->pc = 0x\1u; return;",
        lifted,
    )
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_dispatch_pc\(c\);",
        "return;",
        lifted,
    )
    marker = f"static JANUS_NOINLINE void {prefix}_dispatch_pc(janus_mips_cpu_t *c) {{"
    idx = lifted.index(marker)
    sorted_vas = sorted(vas)
    min_va, max_va = sorted_vas[0], sorted_vas[-1]
    span = ((max_va - min_va) >> 2) + 1
    va_to_idx = {va: i + 1 for i, va in enumerate(sorted_vas)}
    lut_vals = [str(va_to_idx.get(min_va + (w << 2), 0)) for w in range(span)]
    fn_arr = ", ".join([f"({prefix}_bb_fn)0"] + [f"{prefix}_bb_{va:08x}" for va in sorted_vas])
    lut_arr = ",".join(lut_vals)
    upfx = prefix.upper()
    trampoline = (
        f"typedef void (*{prefix}_bb_fn)(janus_mips_cpu_t *);\n"
        f"static const {prefix}_bb_fn {upfx}_FNS[{len(sorted_vas) + 1}] = {{ {fn_arr} }};\n"
        f"static const uint16_t {upfx}_LUT[{span}] = {{ {lut_arr} }};\n"
        f"static void {prefix}_dispatch_pc(janus_mips_cpu_t *c) {{\n"
        f"    for (uint32_t _st = 0u; _st < 2000000u && !c->halted; _st++) {{\n"
        f"        uint32_t pc = c->pc;\n"
        f"        if (pc == 0xDEAD0000u || pc == JANUS_RET_SENTINEL) return;\n"
        f"        if (pc >= 0x{min_va:08x}u && pc <= 0x{max_va:08x}u && ((pc & 3u) == 0u)) {{\n"
        f"            uint16_t bi = {upfx}_LUT[(pc - 0x{min_va:08x}u) >> 2];\n"
        f"            if (bi) {{ {upfx}_FNS[bi](c); continue; }}\n"
        f"        }}\n"
        f"        if (c->bus) {{ c->bus->trap_count++; c->bus->fault_count++; }}\n"
        f"        c->halted = -2;\n"
        f"        return;\n"
        f"    }}\n"
        f"}}\n"
        f"static void {prefix}_call(janus_mips_cpu_t *c, uint32_t entry_va) {{\n"
        f"    c->gpr[0] = 0ull;\n"
        f"    c->gpr[31] = JANUS_RET_SENTINEL;\n"
        f"    c->pc = entry_va;\n"
        f"    c->halted = 0;\n"
        f"    {prefix}_dispatch_pc(c);\n"
        f"}}\n"
    )
    return lifted[:idx] + trampoline


def _adapt_lifted_sparc_for_wasm(c_source: str, prefix: str, vas: List[int]) -> str:
    """Convert lifted SPARC V8 tail-call dispatch into an O(1) LUT trampoline."""
    lifted = _strip_std_includes(c_source)
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_bb_([0-9a-fA-F]+)\(c\);",
        r"c->pc = 0x\1ull; return;",
        lifted,
    )
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_dispatch_pc\(c\);",
        "return;",
        lifted,
    )
    marker = f"static JANUS_NOINLINE void {prefix}_dispatch_pc(janus_sparc_cpu_t *c) {{"
    idx = lifted.index(marker)
    sorted_vas = sorted(vas)
    min_va, max_va = sorted_vas[0], sorted_vas[-1]
    span = ((max_va - min_va) >> 2) + 1
    va_to_idx = {va: i + 1 for i, va in enumerate(sorted_vas)}
    lut_vals = [str(va_to_idx.get(min_va + (w << 2), 0)) for w in range(span)]
    fn_arr = ", ".join([f"({prefix}_bb_fn)0"] + [f"{prefix}_bb_{va:08x}" for va in sorted_vas])
    lut_arr = ",".join(lut_vals)
    upfx = prefix.upper()
    trampoline = (
        f"typedef void (*{prefix}_bb_fn)(janus_sparc_cpu_t *);\n"
        f"static const {prefix}_bb_fn {upfx}_FNS[{len(sorted_vas) + 1}] = {{ {fn_arr} }};\n"
        f"static const uint16_t {upfx}_LUT[{span}] = {{ {lut_arr} }};\n"
        f"static uint32_t {prefix}_window_hops = 0u;\n"
        f"static void {prefix}_dispatch_pc(janus_sparc_cpu_t *c) {{\n"
        f"    uint32_t prev_cwp = c->cwp;\n"
        f"    for (uint32_t _st = 0u; _st < 2000000u && !c->halted; _st++) {{\n"
        f"        uint64_t target = c->pc & {upfx}_ADDR_MASK;\n"
        f"        if (target == {upfx}_RET_SENTINEL) return;\n"
        f"        if (c->cwp != prev_cwp) {{ {prefix}_window_hops++; prev_cwp = c->cwp; }}\n"
        f"        if (target >= 0x{min_va:08x}ull && target <= 0x{max_va:08x}ull && ((target & 3ull) == 0ull)) {{\n"
        f"            uint16_t bi = {upfx}_LUT[(uint32_t)((target - 0x{min_va:08x}ull) >> 2)];\n"
        f"            if (bi) {{ {upfx}_FNS[bi](c); continue; }}\n"
        f"        }}\n"
        f"        if (c->bus) {{ c->bus->trap_count++; c->bus->fault_count++; }}\n"
        f"        c->pc = target; c->halted = 1;\n"
        f"        return;\n"
        f"    }}\n"
        f"}}\n"
        f"static void {prefix}_call(janus_sparc_cpu_t *c, uint64_t entry_va) {{\n"
        f"    c->is64 = 0;\n"
        f"    c->g[0] = 0ull;\n"
        f"    sparc_w(c, 15, ({upfx}_RET_SENTINEL - 8ull) & {upfx}_ADDR_MASK);\n"
        f"    c->pc = entry_va & {upfx}_ADDR_MASK;\n"
        f"    c->halted = 0;\n"
        f"    {prefix}_dispatch_pc(c);\n"
        f"}}\n"
    )
    return lifted[:idx] + trampoline


# =============================================================================
# 1. 1993 SILICON GRAPHICS INDY / INDIGO2 (MIPS R4400 BIG-ENDIAN + IRIS GL 3D)
# =============================================================================

SGI_INDY_MIPS_C = r'''
#include <stdint.h>

/* Shared SGI Indy / Newport / RealityEngine Command & Framebuffer RAM @ 0x40000000
 * Pure integer fixed-point MIPS32 Big-Endian IRIS GL 3D pipeline (zero soft-float calls). */
#define SGI_SHM_BASE 0x40000000u
#define SGI_FB_W     188
#define SGI_FB_H     114
#define SGI_MAX_QUADS 144

typedef struct {
    int32_t frame;
    int32_t mode;
    int32_t yaw;       /* 0..255 angle units */
    int32_t pitch;     /* -48..+48 */
    int32_t mat_id;    /* 0=Jade, 1=Sapphire, 2=Gold, 3=Ruby */
    int32_t pulse;     /* spin boost timer */
    int32_t quad_cnt;
    int32_t tri_total;
    int32_t os_cpu;    /* gr_osview meters 0..100 */
    int32_t os_fpu;
    int32_t os_gfx;
    int32_t os_mem;
    int32_t synth_note;
    int32_t prev_spc;
    int32_t man_pitch; /* countdown >0 holds manual pitch after arrow release */
} sgi_state_t;

typedef struct {
    int16_t x0, y0, x1, y1, x2, y2, x3, y3;
    int16_t zavg;
    uint16_t lum;     /* 0..255 diffuse */
    uint16_t spec;    /* 0..255 Phong specular */
    uint16_t kind;    /* 0=torus, 1=icosahedron */
} sgi_quad_t;

static volatile sgi_state_t *const G_ST = (volatile sgi_state_t *)(uintptr_t)SGI_SHM_BASE;
static volatile sgi_quad_t  *const G_QD = (volatile sgi_quad_t *)(uintptr_t)(SGI_SHM_BASE + 0x100u);

/* 64-entry quarter-period Q10 sine table (0..1024) */
static const int16_t SIN64[64] = {
       0,   25,   50,   75,  100,  125,  150,  175,
     200,  224,  249,  273,  297,  321,  345,  368,
     392,  415,  438,  460,  482,  504,  526,  547,
     568,  589,  609,  629,  648,  667,  686,  704,
     722,  739,  756,  772,  788,  803,  818,  832,
     846,  859,  872,  884,  896,  907,  918,  928,
     937,  946,  954,  962,  969,  976,  982,  988,
     993,  998, 1002, 1005, 1008, 1011, 1013, 1015
};

static int32_t qsin(int32_t a) {
    uint32_t u = (uint32_t)a & 255u;
    if (u < 64u) return (int32_t)SIN64[u];
    if (u == 64u) return 1024;
    if (u < 128u) return (int32_t)SIN64[128u - u];
    if (u < 192u) return -(int32_t)SIN64[u - 128u];
    if (u == 192u) return -1024;
    return -(int32_t)SIN64[256u - u];
}

static int32_t qcos(int32_t a) { return qsin(a + 64); }

static void proj_pt(
    int32_t x, int32_t y, int32_t z,
    int32_t cy, int32_t sy, int32_t cp, int32_t sp,
    int32_t *ox, int32_t *oy, int32_t *oz
) {
    /* Rotate Y then X (Q10) */
    int32_t x1 = (x * cy + z * sy) >> 10;
    int32_t z1 = (-x * sy + z * cy) >> 10;
    int32_t y2 = (y * cp - z1 * sp) >> 10;
    int32_t z2 = (y * sp + z1 * cp) >> 10;
    int32_t dist = z2 + 390;
    if (dist < 120) dist = 120;
    *ox = (SGI_FB_W / 2) + (x1 * 210) / dist;
    *oy = (SGI_FB_H / 2) - (y2 * 210) / dist;
    *oz = dist;
}

__attribute__((noinline))
static void sort_quads(int32_t n) {
    /* Simple back-to-front painter insertion sort executed natively on lifted MIPS32 BE */
    for (int32_t i = 1; i < n; i++) {
        sgi_quad_t key = G_QD[i];
        int32_t j = i - 1;
        while (j >= 0 && G_QD[j].zavg < key.zavg) {
            G_QD[j + 1] = G_QD[j];
            j--;
        }
        G_QD[j + 1] = key;
    }
}

__attribute__((noinline))
uint32_t sgi_indy_init(void) {
    G_ST->frame = 0;
    G_ST->mode = 0;
    G_ST->yaw = 18;
    G_ST->pitch = 22;
    G_ST->mat_id = 0;
    G_ST->pulse = 0;
    G_ST->quad_cnt = 0;
    G_ST->tri_total = 0;
    G_ST->os_cpu = 42;
    G_ST->os_fpu = 68;
    G_ST->os_gfx = 76;
    G_ST->os_mem = 38;
    G_ST->synth_note = 0;
    G_ST->prev_spc = 0;
    G_ST->man_pitch = 0;
    return 1u;
}

__attribute__((noinline))
uint32_t sgi_indy_step(uint32_t input_mask) {
    int32_t f = G_ST->frame + 1;
    G_ST->frame = f;
    int32_t m = (int32_t)((input_mask >> 5) & 7u) % 3;
    G_ST->mode = m;

    int32_t yaw = G_ST->yaw;
    int32_t pitch = G_ST->pitch;
    int32_t pulse = G_ST->pulse;
    int32_t spc = (input_mask & 16u) ? 1 : 0;
    if (spc && !G_ST->prev_spc) {
        G_ST->mat_id = (G_ST->mat_id + 1) & 3;
        pulse = 36;
    }
    G_ST->prev_spc = spc;
    if (pulse > 0) pulse--;
    G_ST->pulse = pulse;

    if (input_mask & 1u) yaw -= 4;
    else if (input_mask & 2u) yaw += 4;
    else yaw += (pulse > 0) ? 5 : 2;
    int32_t mp = G_ST->man_pitch;
    if (input_mask & 4u) { pitch -= 3; mp = 180; }
    else if (input_mask & 8u) { pitch += 3; mp = 180; }
    else if (mp > 0) { mp--; }
    else {
        int32_t tgt_p = 20 + (qsin(f * 2) >> 6);
        if (pitch < tgt_p) pitch++;
        else if (pitch > tgt_p) pitch--;
    }
    G_ST->man_pitch = mp;
    if (pitch < -48) pitch = -48;
    if (pitch > 48) pitch = 48;
    yaw &= 255;
    G_ST->yaw = yaw;
    G_ST->pitch = pitch;

    int32_t cy = qcos(yaw), sy = qsin(yaw);
    int32_t cp = qcos(pitch), sp = qsin(pitch);

    /* Build IRIS GL 12x8 parametric 3D Torus (96 quads = 192 triangles) in MIPS32 BE! */
    int32_t qc = 0;
    const int32_t R = 82;
    const int32_t r = 34;
    for (int32_t i = 0; i < 12; i++) {
        int32_t u0 = (i * 256) / 12;
        int32_t u1 = ((i + 1) * 256) / 12;
        int32_t cu0 = qcos(u0), su0 = qsin(u0);
        int32_t cu1 = qcos(u1), su1 = qsin(u1);
        for (int32_t j = 0; j < 8; j++) {
            int32_t v0 = (j * 256) / 8;
            int32_t v1 = ((j + 1) * 256) / 8;
            int32_t cv0 = qcos(v0), sv0 = qsin(v0);
            int32_t cv1 = qcos(v1), sv1 = qsin(v1);

            int32_t rr0 = R + ((r * cv0) >> 10);
            int32_t rr1 = R + ((r * cv1) >> 10);
            int32_t y0 = (r * sv0) >> 10;
            int32_t y1 = (r * sv1) >> 10;

            int32_t px0, py0, pz0, px1, py1, pz1, px2, py2, pz2, px3, py3, pz3;
            proj_pt((rr0 * cu0) >> 10, y0, (rr0 * su0) >> 10, cy, sy, cp, sp, &px0, &py0, &pz0);
            proj_pt((rr0 * cu1) >> 10, y0, (rr0 * su1) >> 10, cy, sy, cp, sp, &px1, &py1, &pz1);
            proj_pt((rr1 * cu1) >> 10, y1, (rr1 * su1) >> 10, cy, sy, cp, sp, &px2, &py2, &pz2);
            proj_pt((rr1 * cu0) >> 10, y1, (rr1 * su0) >> 10, cy, sy, cp, sp, &px3, &py3, &pz3);

            /* Backface cull in screen space */
            int32_t cross = (px1 - px0) * (py2 - py0) - (py1 - py0) * (px2 - px0);
            if (cross <= 0 && m != 1) continue;

            /* Compute rotated surface normal for Lambert + Phong specular lighting */
            int32_t um = (u0 + u1) >> 1;
            int32_t vm = (v0 + v1) >> 1;
            int32_t cvm = qcos(vm), svm = qsin(vm);
            int32_t nx0 = (cvm * qcos(um)) >> 10;
            int32_t ny0 = svm;
            int32_t nz0 = (cvm * qsin(um)) >> 10;
            int32_t nx1 = (nx0 * cy + nz0 * sy) >> 10;
            int32_t nz1 = (-nx0 * sy + nz0 * cy) >> 10;
            int32_t ny2 = (ny0 * cp - nz1 * sp) >> 10;
            int32_t nz2 = (ny0 * sp + nz1 * cp) >> 10;

            /* Directional key light (-0.45, 0.72, -0.52) in Q10 */
            int32_t dot = (-460 * nx1 + 738 * ny2 - 532 * nz2) >> 10;
            if (dot < 0) dot = -dot >> 2;
            int32_t lum = 48 + ((dot * 205) >> 10);
            if (lum > 255) lum = 255;

            /* Blinn-Phong highlight */
            int32_t hdot = (-290 * nx1 + 490 * ny2 - 820 * nz2) >> 10;
            int32_t spec = 0;
            if (hdot > 520) {
                int32_t t = (hdot - 520) >> 2;
                spec = (t * t) >> 6;
                if (spec > 255) spec = 255;
            }

            if (qc < SGI_MAX_QUADS) {
                G_QD[qc].x0 = (int16_t)px0; G_QD[qc].y0 = (int16_t)py0;
                G_QD[qc].x1 = (int16_t)px1; G_QD[qc].y1 = (int16_t)py1;
                G_QD[qc].x2 = (int16_t)px2; G_QD[qc].y2 = (int16_t)py2;
                G_QD[qc].x3 = (int16_t)px3; G_QD[qc].y3 = (int16_t)py3;
                G_QD[qc].zavg = (int16_t)((pz0 + pz1 + pz2 + pz3) >> 2);
                G_QD[qc].lum = (uint16_t)lum;
                G_QD[qc].spec = (uint16_t)spec;
                G_QD[qc].kind = 0u;
                qc++;
            }
        }
    }

    /* Orbiting glowing SGI Octahedron Crystal inside the torus hole */
    int32_t ocx = (qcos(f * 3) * 20) >> 10;
    int32_t ocy = (qsin(f * 4) * 14) >> 10;
    static const int16_t OV[6][3] = {
        {0, 26, 0}, {0, -26, 0}, {26, 0, 0}, {-26, 0, 0}, {0, 0, 26}, {0, 0, -26}
    };
    static const uint8_t OF[8][3] = {
        {0,2,4}, {0,4,3}, {0,3,5}, {0,5,2}, {1,4,2}, {1,3,4}, {1,5,3}, {1,2,5}
    };
    static const int8_t ON[8][3] = {
        { 59,  59,  59}, {-59,  59,  59}, {-59,  59, -59}, { 59,  59, -59},
        { 59, -59,  59}, {-59, -59,  59}, {-59, -59, -59}, { 59, -59, -59}
    };
    int32_t cy2 = qcos((yaw * 2) & 255), sy2 = qsin((yaw * 2) & 255);
    for (int32_t fi = 0; fi < 8 && qc < SGI_MAX_QUADS; fi++) {
        int32_t a = OF[fi][0], b = OF[fi][1], c = OF[fi][2];
        int32_t px0, py0, pz0, px1, py1, pz1, px2, py2, pz2;
        proj_pt(OV[a][0] + ocx, OV[a][1] + ocy, OV[a][2], cy2, sy2, cp, sp, &px0, &py0, &pz0);
        proj_pt(OV[b][0] + ocx, OV[b][1] + ocy, OV[b][2], cy2, sy2, cp, sp, &px1, &py1, &pz1);
        proj_pt(OV[c][0] + ocx, OV[c][1] + ocy, OV[c][2], cy2, sy2, cp, sp, &px2, &py2, &pz2);
        int32_t ccr = (px1 - px0) * (py2 - py0) - (py1 - py0) * (px2 - px0);
        if (ccr <= 0 && m != 1) continue;
        int32_t fnx = ((int32_t)ON[fi][0] * cy2 + (int32_t)ON[fi][2] * sy2) >> 10;
        int32_t fnz = (-(int32_t)ON[fi][0] * sy2 + (int32_t)ON[fi][2] * cy2) >> 10;
        int32_t fny = ((int32_t)ON[fi][1] * cp - fnz * sp) >> 10;
        int32_t fnz2 = ((int32_t)ON[fi][1] * sp + fnz * cp) >> 10;
        int32_t fdot = (-460 * fnx + 738 * fny - 532 * fnz2) >> 6;
        if (fdot < 0) fdot = -fdot >> 2;
        int32_t clum = 72 + (fdot >> 3) + ((fi & 1) ? 26 : 0);
        if (clum > 245) clum = 245;
        int32_t cspec = (fdot > 480) ? ((fdot - 480) >> 3) : 0;
        if (cspec > 110) cspec = 110;
        G_QD[qc].x0 = (int16_t)px0; G_QD[qc].y0 = (int16_t)py0;
        G_QD[qc].x1 = (int16_t)px1; G_QD[qc].y1 = (int16_t)py1;
        G_QD[qc].x2 = (int16_t)px2; G_QD[qc].y2 = (int16_t)py2;
        G_QD[qc].x3 = (int16_t)px2; G_QD[qc].y3 = (int16_t)py2;
        G_QD[qc].zavg = (int16_t)((pz0 + pz1 + pz2) / 3);
        G_QD[qc].lum = (uint16_t)clum;
        G_QD[qc].spec = (uint16_t)(cspec + ((pulse > 0) ? 28 : 0));
        G_QD[qc].kind = 1u;
        qc++;
    }

    sort_quads(qc);
    G_ST->quad_cnt = qc;
    G_ST->tri_total += qc * 2;
    G_ST->os_cpu = 28 + ((qc * 45) / 100) + ((qsin(f * 3) + 1024) >> 7);
    G_ST->os_fpu = 54 + ((qcos(f * 5) + 1024) >> 6) + (pulse > 0 ? 18 : 0);
    G_ST->os_gfx = 62 + ((qc * 32) / 100);
    G_ST->os_mem = 36 + ((f >> 3) & 15);
    if (G_ST->os_cpu > 96) G_ST->os_cpu = 96;
    if (G_ST->os_fpu > 98) G_ST->os_fpu = 98;
    if (G_ST->os_gfx > 98) G_ST->os_gfx = 98;
    G_ST->synth_note = (f >> 5) & 7;
    return (uint32_t)qc;
}
'''


def _compile_sgi_indy_mips_be(td: Path) -> Tuple[Path, bytes]:
    clang, lld = _find_llvm_tools()
    c_p = td / "sgi_indy_r4400.c"
    o_p = td / "sgi_indy_r4400.o"
    elf_p = td / "sgi_indy_r4400.elf"
    ld_p = td / "sgi_indy.ld"
    c_p.write_text(SGI_INDY_MIPS_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "-x", "c", "-target", "mips-unknown-linux-gnu",
            "-O2", "-mno-abicalls", "-fno-pic", "-fno-jump-tables",
            "-msoft-float", "-ffreestanding", "-fno-builtin",
            "-fno-stack-protector", "-c", str(c_p), "-o", str(o_p),
        ],
        check=True,
    )
    ld_p.write_text(
        "ENTRY(sgi_indy_init)\n"
        "SECTIONS { . = 0x80001000; .text : { *(.text*) } .rodata : { *(.rodata*) } "
        ".data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n",
        encoding="utf-8",
    )
    subprocess.run([lld, "-m", "elf32btsmip", "-T", str(ld_p), "-o", str(elf_p), str(o_p)], check=True)
    return elf_p, elf_p.read_bytes()


def build_sgi_indy_iris_gl_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build Bare-Metal 1993 Silicon Graphics Indy (MIPS R4400 BE + IRIS GL 3D) WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p74_sgi_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        elf_p, elf_bytes = _compile_sgi_indy_mips_be(td)
        elf_sha = hashlib.sha256(elf_bytes).hexdigest()
        drv = load_driver(elf_p, name="sgi_indy_r4400.elf")
        init_va = drv.exports["sgi_indy_init"]
        step_va = drv.exports["sgi_indy_step"]
        res = lift_mips_be_driver(drv, prefix="sgi74", extra_roots=[init_va, step_va], strict=True, embed_image=True)
        lifted = _adapt_lifted_mips_be_for_wasm(res.c_source, "sgi74", res.discovered_vas)

        host_c = f'''
/* Bare-Metal 1993 Silicon Graphics Indy (MIPS R4400 Big-Endian + IRIS GL 3D Studio)
 * Real LLVM-compiled MIPS32 BE ELF32 ({res.insn_count} insns, {res.block_count} blks, 0 unsup). Zero IRIX ROM! */
static uint8_t g_sgi_img[65536];
static uint8_t g_sgi_shm[16384];   /* 0x40000000: SGI state + IRIS GL sorted quad queue */
static uint8_t g_sgi_stk[16384];   /* 0x40010000: MIPS R4400 stack */
static janus_bus_t g_bus;
static janus_mips_cpu_t g_cpu;
static float g_sgi_ph[4] = {{0.0f, 0.0f, 0.0f, 0.0f}};
static float g_sgi_fcur[3] = {{220.0f, 277.18f, 329.63f}};
static float g_sgi_chime_env = 1.0f;

static int32_t sgi_be32(const uint8_t *p) {{
    return (int32_t)(((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3]);
}}
static int16_t sgi_be16(const uint8_t *p) {{
    return (int16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}}

/* Clip-safe flat/Gouraud filled triangle inside SGI viewport [vx0..vx1, vy0..vy1] */
static void sgi_fill_tri(
    int32_t vx0, int32_t vy0, int32_t vx1, int32_t vy1,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1, int32_t x2, int32_t y2,
    uint8_t r, uint8_t g, uint8_t b
) {{
    int32_t minx = x0; if (x1 < minx) minx = x1; if (x2 < minx) minx = x2;
    int32_t maxx = x0; if (x1 > maxx) maxx = x1; if (x2 > maxx) maxx = x2;
    int32_t miny = y0; if (y1 < miny) miny = y1; if (y2 < miny) miny = y2;
    int32_t maxy = y0; if (y1 > maxy) maxy = y1; if (y2 > maxy) maxy = y2;
    if (minx < vx0) minx = vx0; if (maxx > vx1) maxx = vx1;
    if (miny < vy0) miny = vy0; if (maxy > vy1) maxy = vy1;
    int32_t area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
    if (area == 0) return;
    int32_t sgn = (area > 0) ? 1 : -1;
    for (int32_t y = miny; y <= maxy; y++) {{
        for (int32_t x = minx; x <= maxx; x++) {{
            int32_t e0 = ((x1 - x0) * (y - y0) - (y1 - y0) * (x - x0)) * sgn;
            int32_t e1 = ((x2 - x1) * (y - y1) - (y2 - y1) * (x - x1)) * sgn;
            int32_t e2 = ((x0 - x2) * (y - y2) - (y0 - y2) * (x - x2)) * sgn;
            if (e0 >= 0 && e1 >= 0 && e2 >= 0) fb_px(x, y, r, g, b);
        }}
    }}
}}

static void sgi_line_clip(
    int32_t vx0, int32_t vy0, int32_t vx1, int32_t vy1,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1,
    uint8_t r, uint8_t g, uint8_t b
) {{
    /* Pass 81: Clipped Xiaolin Wu antialiased 3D wireframe line */
    float fx0 = (float)x0, fy0 = (float)y0, fx1 = (float)x1, fy1 = (float)y1;
    float dx = fx1 - fx0, dy = fy1 - fy0;
    float adx = dx < 0.0f ? -dx : dx, ady = dy < 0.0f ? -dy : dy;
    int steep = ady > adx;
    if (steep) {{ float t = fx0; fx0 = fy0; fy0 = t; t = fx1; fx1 = fy1; fy1 = t; }}
    if (fx0 > fx1) {{ float t = fx0; fx0 = fx1; fx1 = t; t = fy0; fy0 = fy1; fy1 = t; }}
    dx = fx1 - fx0; dy = fy1 - fy0;
    float grad = (dx < 0.0001f) ? 1.0f : (dy / dx);
    int32_t ix0 = (int32_t)(fx0 + 0.5f), ix1 = (int32_t)(fx1 + 0.5f);
    if (ix1 - ix0 > 260) ix1 = ix0 + 260;
    float iy_f = fy0 + grad * ((float)ix0 - fx0);
    for (int32_t x = ix0; x <= ix1; x++) {{
        int32_t iy = (int32_t)(iy_f < 0.0f ? (iy_f - 1.0f) : iy_f);
        float f = iy_f - (float)iy;
        uint8_t a0 = (uint8_t)((1.0f - f) * 255.0f), a1 = (uint8_t)(f * 255.0f);
        if (steep) {{
            if (iy >= vx0 && iy <= vx1 && x >= vy0 && x <= vy1) fb_blend(iy, x, r, g, b, a0);
            if (iy + 1 >= vx0 && iy + 1 <= vx1 && x >= vy0 && x <= vy1) fb_blend(iy + 1, x, r, g, b, a1);
        }} else {{
            if (x >= vx0 && x <= vx1 && iy >= vy0 && iy <= vy1) fb_blend(x, iy, r, g, b, a0);
            if (x >= vx0 && x <= vx1 && iy + 1 >= vy0 && iy + 1 <= vy1) fb_blend(x, iy + 1, r, g, b, a1);
        }}
        iy_f += grad;
    }}
}}

/* Iconic geometric interlocking SGI 3D Cube emblem */
static void sgi_draw_cube_logo(int32_t cx, int32_t cy) {{
    /* Clean geometric hexagonal ribbon cube outline in SGI silver-white */
    sgi_line_clip(0, 0, 319, 179, cx, cy - 5, cx + 5, cy - 2, 224, 240, 255);
    sgi_line_clip(0, 0, 319, 179, cx + 5, cy - 2, cx + 5, cy + 3, 168, 212, 245);
    sgi_line_clip(0, 0, 319, 179, cx + 5, cy + 3, cx, cy + 6, 130, 188, 232);
    sgi_line_clip(0, 0, 319, 179, cx, cy + 6, cx - 5, cy + 3, 130, 188, 232);
    sgi_line_clip(0, 0, 319, 179, cx - 5, cy + 3, cx - 5, cy - 2, 188, 225, 250);
    sgi_line_clip(0, 0, 319, 179, cx - 5, cy - 2, cx, cy - 5, 238, 246, 255);
    sgi_line_clip(0, 0, 319, 179, cx, cy, cx, cy + 5, 118, 238, 218);
    sgi_line_clip(0, 0, 319, 179, cx, cy, cx - 4, cy - 2, 118, 238, 218);
    sgi_line_clip(0, 0, 319, 179, cx, cy, cx + 4, cy - 2, 118, 238, 218);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    memset(g_sgi_img, 0, sizeof(g_sgi_img));
    memset(g_sgi_shm, 0, sizeof(g_sgi_shm));
    memset(g_sgi_stk, 0, sizeof(g_sgi_stk));
    uint32_t cpy = (SGI74_IMAGE_SIZE < sizeof(g_sgi_img)) ? SGI74_IMAGE_SIZE : (uint32_t)sizeof(g_sgi_img);
    memcpy(g_sgi_img, sgi74_image_bytes, cpy);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    janus_bus_map(&g_bus, SGI74_IMAGE_BASE, (uint32_t)sizeof(g_sgi_img), g_sgi_img, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x40000000u, (uint32_t)sizeof(g_sgi_shm), g_sgi_shm, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x40010000u, (uint32_t)sizeof(g_sgi_stk), g_sgi_stk, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    g_cpu.gpr[29] = 0x40013800ull;
    sgi74_call(&g_cpu, 0x{init_va:08x}u);
    g_sgi_ph[0] = g_sgi_ph[1] = g_sgi_ph[2] = g_sgi_ph[3] = 0.0f;
    g_sgi_chime_env = 1.0f;
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u && g_cpu.halted == 0) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;

    g_cpu.gpr[29] = 0x40013800ull;
    g_cpu.gpr[4] = (uint64_t)input_mask;
    sgi74_call(&g_cpu, 0x{step_va:08x}u);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    int32_t yaw     = sgi_be32(g_sgi_shm + 8);
    int32_t pitch   = sgi_be32(g_sgi_shm + 12);
    int32_t mat_id  = sgi_be32(g_sgi_shm + 16) & 3;
    int32_t pulse   = sgi_be32(g_sgi_shm + 20);
    int32_t qcnt    = sgi_be32(g_sgi_shm + 24);
    int32_t tr_tot  = sgi_be32(g_sgi_shm + 28);
    int32_t os_cpu  = sgi_be32(g_sgi_shm + 32);
    int32_t os_fpu  = sgi_be32(g_sgi_shm + 36);
    int32_t os_gfx  = sgi_be32(g_sgi_shm + 40);
    int32_t os_mem  = sgi_be32(g_sgi_shm + 44);
    int32_t s_note  = sgi_be32(g_sgi_shm + 48) & 7;
    if (qcnt < 0) qcnt = 0; if (qcnt > 144) qcnt = 144;
    g_gpu_packets = (uint32_t)tr_tot;

    /* 1993 Silicon Graphics Indy Cobalt-Teal / Indigo Chassis Backdrop */
    hw_vgrad(0, 0, 320, 180, 24, 34, 56, 12, 18, 32);
    /* Top SGI Indy Bar with Iconic Geometric 3D Cube Emblem + IndyCam Eye */
    hw_vgrad(0, 0, 320, 14, 42, 74, 118, 28, 48, 84);
    fb_rect(0, 14, 320, 1, 92, 224, 214);
    sgi_draw_cube_logo(12, 7);
    const char *hdr = (m == 0u)
        ? "SGI INDY R4400 (1993): IRIS GL 3D STUDIO"
        : ((m == 1u)
            ? "SGI INDIGO2 (1993): REALITYENGINE WIRE/Z"
            : "SGI IRIX 5.3 4DWM: GR_OSVIEW + R4400 LAB");
    hw_text_sh(24, 4, hdr, 232, 246, 255, 1);

    /* Sculpted Cobalt-Indigo SGI Indy Monitor + Perched IndyCam Top Module (x=4..206, y=17..175) */
    hw_rrect_shaded(4, 17, 202, 158, 7, 54, 92, 144, 32, 54, 94, 98, 148, 202);
    /* Perched IndyCam Lens Bar centered on upper bezel */
    hw_rrect(82, 16, 46, 7, 2, 34, 46, 68);
    fb_circle(105, 19, 2, 16, 22, 34, 1);
    fb_px(104, 18, 130, 210, 255);
    fb_circle(118, 19, 1, 255, 182, 64, 1);
    /* Ribbed SGI Side Intake Louvers along left & right bezel */
    for (int ly = 32; ly <= 140; ly += 6) {{
        fb_rect(6, ly, 3, 2, 20, 34, 62);
        fb_rect(201, ly, 3, 2, 20, 34, 62);
    }}

    /* IRIX Indigo Magic 4Dwm Window Frame inside Trinitron CRT (x=11..199, y=25..151) */
    int32_t vx = 11, vy = 37, vw = 188, vh = 114;
    fb_rect_outline(vx - 1, vy - 13, vw + 2, vh + 14, 152, 188, 218);
    /* Classic Indigo Magic Slate-Teal Title Bar with Motif Window Controls */
    hw_vgrad(vx, vy - 12, vw, 11, 84, 132, 168, 56, 94, 128);
    fb_rect(vx + 2, vy - 10, 8, 7, 132, 172, 202);
    fb_rect(vx + 4, vy - 7, 4, 1, 24, 38, 54);
    fb_text(vx + 14, vy - 10, (m == 0u) ? "IRIS GL 3D" : ((m == 1u) ? "REALITY Z-BUF" : "GR_OSVIEW"), 238, 248, 255, 1);
    fb_text(vx + 118, vy - 10, (m == 2u) ? "IRIX 5.3" : ((mat_id == 0) ? "JADE" : ((mat_id == 1) ? "SAPPHIRE" : ((mat_id == 2) ? "GOLD" : "RUBY"))), 160, 248, 224, 1);
    fb_rect(vx + vw - 10, vy - 10, 8, 7, 132, 172, 202);
    fb_rect_outline(vx + vw - 9, vy - 9, 6, 5, 24, 38, 54);

    if (m == 2u) {{
        /* Mode 2: Iconic SGI IRIX Indigo Magic gr_osview Desktop & R4400 System Meters */
        hw_vgrad(vx, vy, vw, vh, 44, 64, 88, 26, 40, 58);
        /* Classic Indigo Magic grid floor pattern */
        for (int gx = vx; gx < vx + vw; gx += 16) fb_rect(gx, vy, 1, vh, 54, 78, 106);
        for (int gy = vy; gy < vy + vh; gy += 16) fb_rect(vx, gy, vw, 1, 54, 78, 106);
        fb_text(vx + 6, vy + 5, "IRIX 5.3 GR_OSVIEW (R4400 BE)", 216, 244, 255, 1);
        const char *mlbl[4] = {{ "CPU USER/SYS", "R4400 FPU", "NEWPORT GFX", "DRAM 64MB" }};
        int32_t mval[4] = {{ os_cpu, os_fpu, os_gfx, os_mem }};
        const uint8_t mc[4][3] = {{ {{74,232,168}}, {{94,202,255}}, {{246,184,74}}, {{192,132,255}} }};
        for (int k = 0; k < 4; k++) {{
            int32_t by = vy + 18 + k * 21;
            fb_text(vx + 6, by, mlbl[k], 196, 218, 238, 1);
            fb_num(vx + 156, by, mval[k], mc[k][0], mc[k][1], mc[k][2], 1);
            fb_text(vx + 172, by, "%", 160, 186, 212, 1);
            fb_rect(vx + 6, by + 9, 174, 8, 14, 22, 34);
            fb_rect_outline(vx + 6, by + 9, 174, 8, 72, 106, 138);
            int32_t bw = (mval[k] * 170) / 100;
            if (bw < 2) bw = 2;
            fb_rect(vx + 8, by + 11, bw, 4, mc[k][0], mc[k][1], mc[k][2]);
        }}
        fb_text(vx + 6, vy + 102, "SPACE: MAT / ARROWS: ORBIT", 142, 230, 216, 1);
    }} else {{
        /* Mode 0 (Shaded IRIS GL Studio) & Mode 1 (RealityEngine Wireframe + Z-Depth) */
        if (m == 0u) {{
            hw_vgrad(vx, vy, vw, vh, 16, 26, 46, 36, 56, 86);
            /* Pass 81: Anisotropic-filtered SGI Studio Checker Floor (zero horizon shimmer) */
            for (int32_t fy = vy + 84; fy < vy + vh; fy++) {{
                float depth = (float)(fy - (vy + 83));
                float inv_d = 1.0f / (depth + 5.0f);
                float gz = 70.0f * inv_d + (float)g_frame_num * 0.125f;
                float dv = 70.0f * inv_d * inv_d;
                float du = 4.0f * inv_d;
                for (int32_t fx = vx; fx < vx + vw; fx++) {{
                    float gx = ((float)(fx - (vx + vw / 2)) * 4.0f) * inv_d;
                    float chk = fb_aniso_checker(gx, gz, du, dv);
                    fb_px(fx, fy, (uint8_t)(18.0f + 16.0f * chk), (uint8_t)(28.0f + 24.0f * chk), (uint8_t)(48.0f + 34.0f * chk));
                }}
            }}
        }} else {{
            hw_vgrad(vx, vy, vw, vh, 8, 14, 24, 14, 24, 42);
            for (int gx = vx; gx < vx + vw; gx += 12) fb_rect(gx, vy, 1, vh, 18, 32, 52);
            for (int gy = vy; gy < vy + vh; gy += 12) fb_rect(vx, gy, vw, 1, 18, 32, 52);
        }}

        /* Material Base RGB (Jade / Sapphire / Gold / Ruby) with bright RealityEngine studio sheen */
        static const uint8_t MAT[4][3] = {{
            {{58, 232, 196}}, {{86, 174, 255}}, {{255, 206, 78}}, {{255, 96, 144}}
        }};
        uint8_t br = MAT[mat_id][0], bg = MAT[mat_id][1], bb = MAT[mat_id][2];

        for (int32_t q = 0; q < qcnt; q++) {{
            const uint8_t *qp = g_sgi_shm + 0x100u + (uint32_t)q * 24u;
            int32_t x0 = vx + sgi_be16(qp + 0),  y0 = vy + sgi_be16(qp + 2);
            int32_t x1 = vx + sgi_be16(qp + 4),  y1 = vy + sgi_be16(qp + 6);
            int32_t x2 = vx + sgi_be16(qp + 8),  y2 = vy + sgi_be16(qp + 10);
            int32_t x3 = vx + sgi_be16(qp + 12), y3 = vy + sgi_be16(qp + 14);
            int32_t zavg = sgi_be16(qp + 16);
            int32_t lum  = (int32_t)(uint16_t)sgi_be16(qp + 18);
            int32_t spec = (int32_t)(uint16_t)sgi_be16(qp + 20);
            int32_t kind = (int32_t)(uint16_t)sgi_be16(qp + 22);
            int32_t lboost = 68 + ((lum * 195) >> 8);
            if (lboost > 255) lboost = 255;

            if (m == 0u) {{
                uint8_t cr, cg, cb;
                if (kind == 1) {{
                    /* Inner Faceted Glowing Crystal Jewel in Rich Amber-Gold (distinct facet contrast, zero white blowout) */
                    cr = fb_clamp8((242 * lum) / 255 + (spec >> 1));
                    cg = fb_clamp8((166 * lum) / 255 + (spec >> 1));
                    cb = fb_clamp8((54 * lum) / 255 + spec);
                    sgi_fill_tri(vx, vy, vx + vw - 1, vy + vh - 1, x0, y0, x1, y1, x2, y2, cr, cg, cb);
                }} else {{
                    cr = fb_clamp8((br * lboost) / 255 + spec);
                    cg = fb_clamp8((bg * lboost) / 255 + spec);
                    cb = fb_clamp8((bb * lboost) / 255 + spec);
                    sgi_fill_tri(vx, vy, vx + vw - 1, vy + vh - 1, x0, y0, x1, y1, x2, y2, cr, cg, cb);
                    sgi_fill_tri(vx, vy, vx + vw - 1, vy + vh - 1, x0, y0, x2, y2, x3, y3, cr, cg, cb);
                }}
            }} else {{
                /* Mode 1: RealityEngine Z-Depth Heat-Colored Wireframe CAD */
                int32_t zn = 255 - ((zavg - 250) * 255) / 260;
                if (zn < 45) zn = 45; if (zn > 255) zn = 255;
                uint8_t wr = (kind == 1) ? 255u : fb_clamp8(60 + (zn >> 1));
                uint8_t wg = (kind == 1) ? 210u : fb_clamp8(zn);
                uint8_t wb = (kind == 1) ? 90u  : 255u;
                sgi_line_clip(vx, vy, vx + vw - 1, vy + vh - 1, x0, y0, x1, y1, wr, wg, wb);
                sgi_line_clip(vx, vy, vx + vw - 1, vy + vh - 1, x1, y1, x2, y2, wr, wg, wb);
                if (kind == 0) {{
                    sgi_line_clip(vx, vy, vx + vw - 1, vy + vh - 1, x2, y2, x3, y3, wr, wg, wb);
                    sgi_line_clip(vx, vy, vx + vw - 1, vy + vh - 1, x3, y3, x0, y0, wr, wg, wb);
                }} else {{
                    sgi_line_clip(vx, vy, vx + vw - 1, vy + vh - 1, x2, y2, x0, y0, wr, wg, wb);
                }}
            }}
        }}
        if (m == 1u) {{
            fb_rect(vx + 3, vy + vh - 12, 134, 10, 10, 18, 32);
            fb_text(vx + 6, vy + vh - 10, "Z-BUF DEPTH + WIRE", 120, 240, 255, 1);
        }}
    }}

    /* Iconic SGI Indy Front Chassis Lower Strip: Emerald Power LED + Floppy/Audio + Badge */
    hw_rrect(12, 155, 186, 16, 3, 30, 50, 86);
    fb_rect_outline(12, 155, 186, 16, 86, 134, 186);
    p74_led(22, 163, 2, 72, 255, 148, 1);
    fb_text(30, 160, "SILICON GRAPHICS", 224, 240, 255, 1);
    fb_text(146, 160, "INDY R4K", 112, 236, 218, 1);

    /* Right Telemetry Panel: Lifted MIPS R4400 BE Live Proof (x=212..315) */
    hw_brushed_panel(212, 17, 104, 158, 18, 26, 42, 76, 118, 168);
    hw_text_sh(217, 22, "MIPS R4400 BE", 112, 238, 220, 1);
    fb_rect(216, 31, 96, 1, 72, 118, 164);
    fb_text(217, 35, "BIG-ENDIAN ELF", 224, 236, 248, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "YAW:", 148, 176, 206, 1);   fb_num(243, 68, yaw, 255, 228, 112, 1);
    fb_text(271, 68, "P:", 148, 176, 206, 1);     fb_num(285, 68, pitch, 255, 228, 112, 1);
    fb_text(217, 80, "QUADS:", 148, 176, 206, 1); fb_num(255, 80, qcnt, 118, 242, 255, 1);
    fb_text(217, 92, "CPU:", 148, 176, 206, 1);   fb_num(243, 92, os_cpu, 120, 245, 175, 1);
    fb_text(267, 92, "FPU:", 148, 176, 206, 1);   fb_num(293, 92, os_fpu, 120, 218, 255, 1);
    fb_text(217, 105, "R4K $V0:", 148, 176, 206, 1); hw_hex4(267, 105, (uint32_t)g_cpu.gpr[2], 255, 228, 112);
    fb_text(217, 117, "R4K $SP:", 148, 176, 206, 1); hw_hex4(267, 117, (uint32_t)g_cpu.gpr[29], 130, 232, 255);
    fb_text(217, 132, "ARROWS: ORBIT", 168, 194, 218, 1);
    fb_text(217, 142, "SPACE: MATERIAL", 168, 194, 218, 1);
    fb_text(217, 154, "1-3: IRIX MODE", 168, 194, 218, 1);
    fb_text(217, 165, "0 IRIX ROM", 128, 238, 184, 1);

    /* Iconic Warm Crystalline SGI Indy Startup Triad & Ambient Pad (44.1 kHz stereo, zero seam) */
    static const float SGI_CHORD[8][3] = {{
        {{220.00f, 277.18f, 329.63f}}, {{246.94f, 329.63f, 392.00f}},
        {{261.63f, 329.63f, 392.00f}}, {{293.66f, 369.99f, 440.00f}},
        {{220.00f, 329.63f, 440.00f}}, {{196.00f, 293.66f, 392.00f}},
        {{174.61f, 261.63f, 349.23f}}, {{220.00f, 277.18f, 440.00f}}
    }};
    float tf0 = SGI_CHORD[s_note][0] * (m == 1u ? 1.122f : 1.0f);
    float tf1 = SGI_CHORD[s_note][1] * (m == 1u ? 1.122f : 1.0f);
    float tf2 = SGI_CHORD[s_note][2] * (m == 2u ? 1.25f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_sgi_fcur[0] += (tf0 - g_sgi_fcur[0]) * 0.0025f;
        g_sgi_fcur[1] += (tf1 - g_sgi_fcur[1]) * 0.0025f;
        g_sgi_fcur[2] += (tf2 - g_sgi_fcur[2]) * 0.0025f;
        if (pulse > 30) {{
            g_sgi_chime_env += 0.006f;
            if (g_sgi_chime_env > 1.0f) g_sgi_chime_env = 1.0f;
        }} else {{
            g_sgi_chime_env *= 0.99993f;
            if (g_sgi_chime_env < 0.25f) g_sgi_chime_env = 0.25f;
        }}
        g_sgi_ph[0] += g_sgi_fcur[0] / 44100.0f; if (g_sgi_ph[0] >= 1.0f) g_sgi_ph[0] -= 1.0f;
        g_sgi_ph[1] += g_sgi_fcur[1] / 44100.0f; if (g_sgi_ph[1] >= 1.0f) g_sgi_ph[1] -= 1.0f;
        g_sgi_ph[2] += g_sgi_fcur[2] / 44100.0f; if (g_sgi_ph[2] >= 1.0f) g_sgi_ph[2] -= 1.0f;
        g_sgi_ph[3] += (g_sgi_fcur[2] * 2.0f) / 44100.0f; if (g_sgi_ph[3] >= 1.0f) g_sgi_ph[3] -= 1.0f;
        float v0 = fb_sinf(g_sgi_ph[0] * 6.2831853f) * 0.068f;
        float v1 = fb_sinf(g_sgi_ph[1] * 6.2831853f) * 0.056f;
        float v2 = fb_sinf(g_sgi_ph[2] * 6.2831853f) * 0.052f;
        float bell = fb_sinf(g_sgi_ph[3] * 6.2831853f) * 0.044f * g_sgi_chime_env;
        dsp_write_sample(i, v0 + v1 * 0.92f + v2 * 0.78f + bell, v0 * 0.85f + v1 + v2 * 1.05f + bell * 0.88f, 0.36f, 0.36f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n" + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        assert "\u2014" not in full_c and "\u2013" not in full_c, "Dash found in SGI Indy C"
        sz, gz_sz, sha = compile_wave1_with_upstream("sgi_indy_mips_iris_gl", full_c, Path(out_wasm), td, "p74_sgi_indy")
        return {
            "key": "sgi_indy_mips_iris_gl",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room MIPS32 BE SGI Indy R4400 ELF32 ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": elf_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "1993 Silicon Graphics Indy (MIPS R4400 Big-Endian + IRIS GL 3D & IRIX 4Dwm)",
            "desc": (
                f"Bare-metal clean-room 32-bit big-endian MIPS R4400 ELF32 ({res.insn_count} MIPS32 BE "
                f"instructions, {res.block_count} basic blocks, 0 unsupported, zero IRIX ROM) lifted strictly "
                f"via lift_mips_be_driver with O(1) LUT trampoline dispatch into zero-import WebAssembly. "
                f"Computes fixed-point 3D Torus & Crystal projection, backface culling, Blinn-Phong lighting, "
                f"and IRIX gr_osview telemetry inside a sculpted cobalt-indigo SGI Indy chassis with perched IndyCam."
            ),
            "history": (
                "Launched by Silicon Graphics in July 1993 with a MIPS R4000/R4400 big-endian RISC CPU, "
                "IndyCam video camera, and Newport graphics, the cobalt-indigo SGI Indy brought IRIS GL and "
                "early OpenGL 3D workstations into animation studios, universities, and game developers worldwide. "
                "SGI workstations hosted Jurassic Park visual effects, Toy Story production tools, and the original Nintendo 64 SDK."
            ),
            "instructions": (
                "Use Arrow keys or WASD to orbit the 3D Torus and Crystal, press Space to cycle Jade / Sapphire / Gold / Ruby "
                "materials and trigger the SGI startup chime, or press keys 1-3 (or click the buttons below) to switch "
                "IRIS GL 3D Studio, RealityEngine Wireframe/Z-Buf, and IRIX 4Dwm gr_osview."
            ),
            "runLabel": "Boot SGI Indy MIPS R4400",
            "pulseLabel": "Cycle Material / Chime (Space)",
            "modelButtons": ["IRIS GL 3D Studio", "RealityEngine Wire/Z", "IRIX 4Dwm gr_osview"],
            "modelTags": ["SGI INDY (IRIS GL 3D STUDIO)", "SGI INDIGO2 (REALITYENGINE WIRE)", "SGI IRIX (4DWM GR_OSVIEW)"],
            "credit": "JANUS-AOT Clean-Room Implementation (1993 Silicon Graphics Indy R4400 MIPS BE)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "SGI INDY R4400 (MIPS32 BE)",
            "gpuTag": "IRIS GL 3D + Newport / 4Dwm",
            "audioTag": "SGI Startup Triad 44.1 kHz",
            "defaultInput": "SGI_INDY",
            "inputLabel": "Arrows/WASD orbit 3D Torus, Space cycles material & chimes, keys 1-3 switch IRIS GL / RealityEngine / gr_osview",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 2. 1988 NeXTcube (MOTOROLA 68030 BE + 2-BIT MEGAPIXEL DPS + 1990 CERN WWW)
# =============================================================================

def _assemble_nextcube_m68k() -> bytes:
    """Assemble clean-room Motorola 68000/68030 Big-Endian bare-metal NeXTcube driver.
    Entry: D0 = input_mask, D1 = frame_num, D2 = mode (0..2).
    Writes MegaPixel Display PostScript MMIO ($0B000000) and Motorola DSP56001 Host
    Interface registers ($02008000) plus NeXTcube state RAM ($00020000)."""
    a = _M68kAsm()

    # NeXTcube State RAM @ 0x00020000:
    #   [0]=yaw, [4]=pitch, [8]=www_page (0..3), [12]=www_link (0..3),
    #   [16]=dsp_cutoff (20..120), [20]=pluck_ttl, [24]=prev_in, [28]=dps_ops, [32]=mode
    a.label("nx_step")
    a.movel_imm_a(0x00020000, 5)   # A5 = NeXTcube state RAM
    a.movel_imm_a(0x0B000000, 6)   # A6 = MegaPixel 2-bit Display PostScript MMIO
    a.movel_imm_a(0x02008000, 4)   # A4 = Motorola DSP56001 Host Interface MMIO

    a.movel_d_disp(2, 32, 5)

    # Edge-detect Space (bit4) and Up/Down (bits 2/3) using prev_in ([24])
    a.movel_disp_d(24, 5, 7)
    a.movel_d_disp(0, 24, 5)       # store current input_mask as prev_in

    # 1. Update 3D Paul Rand Cube yaw/pitch ([0], [4]); Space pluck gives spin boost in Mode 0!
    a.movel_disp_d(0, 5, 3)
    a.movel_disp_d(4, 5, 4)
    a.movel_d_d(0, 6); a.andl_imm_d(1, 6); a.beq_w("nx_no_l"); a.addl_imm_d(-4 & 0xFFFFFFFF, 3); a.bra_w("nx_yaw_ok")
    a.label("nx_no_l")
    a.movel_d_d(0, 6); a.andl_imm_d(2, 6); a.beq_w("nx_yaw_auto"); a.addl_imm_d(4, 3); a.bra_w("nx_yaw_ok")
    a.label("nx_yaw_auto")
    a.addl_imm_d(2, 3)
    a.movel_disp_d(20, 5, 6); a.cmpl_imm_d(0, 6); a.beq_w("nx_yaw_ok")
    a.addl_imm_d(5, 3)
    a.label("nx_yaw_ok")
    a.andl_imm_d(255, 3)
    a.movel_d_disp(3, 0, 5)

    a.movel_d_d(0, 6); a.andl_imm_d(4, 6); a.beq_w("nx_no_u"); a.addl_imm_d(-3 & 0xFFFFFFFF, 4); a.label("nx_no_u")
    a.movel_d_d(0, 6); a.andl_imm_d(8, 6); a.beq_w("nx_no_d"); a.addl_imm_d(3, 4);               a.label("nx_no_d")
    a.cmpl_imm_d(-45 & 0xFFFFFFFF, 4); a.bcc_w(0xC, "nx_p_lo"); a.movel_imm_d(-45 & 0xFFFFFFFF, 4); a.label("nx_p_lo")
    a.cmpl_imm_d(45, 4); a.bcc_w(0xF, "nx_p_hi"); a.movel_imm_d(45, 4); a.label("nx_p_hi")
    a.movel_d_disp(4, 4, 5)

    # 2. Mode 1 only: 1990 CERN WorldWideWeb Hypertext Link Selection & Follow (Arrows + Space)
    a.movel_disp_d(12, 5, 3)       # D3 = www_link (0..3)
    a.cmpl_imm_d(1, 2); a.bne_w("nx_w_spc")
    # Rising edge on Up (bit2) -> link--
    a.movel_d_d(0, 6); a.andl_imm_d(4, 6); a.beq_w("nx_w_dn")
    a.movel_d_d(7, 6); a.andl_imm_d(4, 6); a.bne_w("nx_w_dn")
    a.addl_imm_d(-1 & 0xFFFFFFFF, 3); a.andl_imm_d(3, 3)
    a.label("nx_w_dn")
    # Rising edge on Down (bit3) -> link++
    a.movel_d_d(0, 6); a.andl_imm_d(8, 6); a.beq_w("nx_w_spc")
    a.movel_d_d(7, 6); a.andl_imm_d(8, 6); a.bne_w("nx_w_spc")
    a.addl_imm_d(1, 3); a.andl_imm_d(3, 3)
    a.label("nx_w_spc")
    a.movel_d_disp(3, 12, 5)

    # Rising edge on Space (bit4) -> trigger DSP56001 pluck & Mode 0 cube spin boost; in Mode 1 follow WWW link!
    a.movel_disp_d(20, 5, 4)       # D4 = pluck_ttl
    a.cmpl_imm_d(0, 4); a.beq_w("nx_chk_spc")
    a.addl_imm_d(-1 & 0xFFFFFFFF, 4)
    a.label("nx_chk_spc")
    a.movel_d_d(0, 6); a.andl_imm_d(16, 6); a.beq_w("nx_no_spc")
    a.movel_d_d(7, 6); a.andl_imm_d(16, 6); a.bne_w("nx_no_spc")
    a.moveq(28, 4)                 # pluck_ttl = 28 frames (also boosts Mode 0 3D cube spin!)
    a.cmpl_imm_d(1, 2); a.bne_w("nx_no_spc")
    # Mode 1: Advance www_page (if already on www_link, cycle to next page so every click visibly navigates!)
    a.movel_disp_d(8, 5, 6)
    a.subl_d_d(3, 6); a.bne_w("nx_go_lnk")
    a.addl_imm_d(1, 3); a.andl_imm_d(3, 3); a.movel_d_disp(3, 12, 5)
    a.label("nx_go_lnk")
    a.movel_d_disp(3, 8, 5)        # www_page = selected link
    a.label("nx_no_spc")
    a.movel_d_disp(4, 20, 5)

    # 3. Update DSP56001 Filter Cutoff ([16]) from Left/Right or smooth autonomous LFO
    a.movel_disp_d(16, 5, 3)
    a.movel_d_d(0, 6); a.andl_imm_d(1, 6); a.beq_w("nx_c_r"); a.addl_imm_d(-2 & 0xFFFFFFFF, 3); a.label("nx_c_r")
    a.movel_d_d(0, 6); a.andl_imm_d(2, 6); a.beq_w("nx_c_cl"); a.addl_imm_d(2, 3);              a.label("nx_c_cl")
    a.cmpl_imm_d(24, 3); a.bcc_w(0xC, "nx_c_lo"); a.moveq(24, 3); a.label("nx_c_lo")
    a.cmpl_imm_d(120, 3); a.bcc_w(0xF, "nx_c_hi"); a.moveq(120, 3); a.label("nx_c_hi")
    a.movel_d_disp(3, 16, 5)

    # 4. Write live MegaPixel Display PostScript command words to $0B000000+
    a.movel_disp_d(28, 5, 6); a.addl_imm_d(12, 6); a.movel_d_disp(6, 28, 5)
    a.movel_disp_d(0, 5, 3);  a.movel_d_disp(3, 0, 6)    # $0B000000: DPS yaw
    a.movel_disp_d(4, 5, 3);  a.movel_d_disp(3, 4, 6)    # $0B000004: DPS pitch
    a.movel_disp_d(8, 5, 3);  a.movel_d_disp(3, 8, 6)    # $0B000008: WWW page
    a.movel_disp_d(12, 5, 3); a.movel_d_disp(3, 12, 6)   # $0B00000C: WWW active link

    # 5. Drive Motorola DSP56001 Host Interface ($02008000): select concert-pitch chord note via MULS.W!
    a.movel_d_d(1, 3); a.lsrl_imm(5, 3); a.andl_imm_d(7, 3)  # D3 = bar (0..7)
    a.movel_d_d(3, 6); a.moveq(4, 7); a.mulsw_d_d(7, 6)
    a.lea_pc("nx_dsp_tbl", 3); a.addal_d_a(6, 3); a.movel_an_d(3, 6)
    a.movel_d_disp(6, 0, 4)        # $02008000: DSP56001 fundamental Hz * 10
    a.movel_disp_d(16, 5, 6); a.movel_d_disp(6, 4, 4)    # $02008004: DSP56001 filter cutoff
    a.movel_disp_d(20, 5, 6); a.movel_d_disp(6, 8, 4)    # $02008008: DSP56001 pluck trigger
    a.rts()

    # Big-Endian 8-entry DSP56001 fundamental frequencies (Hz * 10, serene D minor9 / F maj7 progression)
    a.label("nx_dsp_tbl")
    for hz10 in (2937, 3492, 4400, 3296, 2616, 3296, 3920, 2937):
        a.w32(hz10)
    return a.finalize()


def build_nextcube_dps_dsp56k_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build Bare-Metal 1988 NeXTcube (Motorola 68030 + MegaPixel DPS + 1990 CERN WWW + DSP56001) WASM."""
    code = _assemble_nextcube_m68k()
    code_sha = hashlib.sha256(code).hexdigest()
    drv = LoadedDriver(
        name="nextcube_dps_68k.bin",
        source_path="clean_room_nextcube",
        sha256=code_sha,
        raw_size=len(code),
        fmt="NEXTCUBE_68K",
        arch="m68k",
        image_base=0x00010000,
        entry_va=0x00010000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x00010000, len(code), len(code), 0x60000020)],
    )
    res = lift_m68k_driver(drv, prefix="nx74", strict=True, embed_image=True)
    lifted = _rewrite_m68k_to_trampoline(res.c_source, "nx74", res.discovered_vas)

    host_c = f'''
/* Bare-Metal 1988 NeXTcube (Motorola 68030 BE + 2-Bit MegaPixel DPS + 1990 CERN WWW + DSP56001)
 * Real Motorola 68000/68030 code ({res.insn_count} insns, {len(res.discovered_vas)} blks, 0 unsup). Zero NeXTSTEP ROM! */
static uint8_t  g_nx_rom[4096];
static uint8_t  g_nx_ram[65536];
static uint32_t g_dps_reg[8];
static uint32_t g_dsp_reg[8];
static uint32_t g_mmio_ops = 0u;
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static float    g_nx_ph[3] = {{0.0f, 0.0f, 0.0f}};
static float    g_nx_fcur = 293.7f;
static float    g_nx_pluck = 0.0f;
static float    g_nx_scope[48];

static uint32_t nx_r32_ram(uint32_t off) {{
    return ((uint32_t)g_nx_ram[off] << 24) | ((uint32_t)g_nx_ram[off+1u] << 16)
         | ((uint32_t)g_nx_ram[off+2u] << 8) | (uint32_t)g_nx_ram[off+3u];
}}
static void nx_w32_ram(uint32_t off, uint32_t v) {{
    g_nx_ram[off] = (uint8_t)(v >> 24); g_nx_ram[off+1u] = (uint8_t)(v >> 16);
    g_nx_ram[off+2u] = (uint8_t)(v >> 8); g_nx_ram[off+3u] = (uint8_t)v;
}}

static uint32_t nx_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b;
    uint32_t val = 0u;
    if (a >= 0x0B000000u && a < 0x0B000020u) val = g_dps_reg[(a - 0x0B000000u) >> 2];
    else if (a >= 0x02008000u && a < 0x02008020u) val = g_dsp_reg[(a - 0x02008000u) >> 2];
    if (w == 1) return (val >> ((3u - (a & 3u)) * 8u)) & 0xFFu;
    if (w == 2) return (val >> ((2u - (a & 2u)) * 8u)) & 0xFFFFu;
    return val;
}}
static void nx_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b;
    g_mmio_ops++;
    uint32_t *slot = (uint32_t *)0;
    if (a >= 0x0B000000u && a < 0x0B000020u) slot = &g_dps_reg[(a - 0x0B000000u) >> 2];
    else if (a >= 0x02008000u && a < 0x02008020u) slot = &g_dsp_reg[(a - 0x02008000u) >> 2];
    if (!slot) return;
    if (w == 1) {{
        uint32_t sh = (3u - (a & 3u)) * 8u;
        *slot = (*slot & ~(0xFFu << sh)) | ((v & 0xFFu) << sh);
    }} else if (w == 2) {{
        uint32_t sh = (2u - (a & 2u)) * 8u;
        *slot = (*slot & ~(0xFFFFu << sh)) | ((v & 0xFFFFu) << sh);
    }} else {{
        *slot = v;
    }}
}}

/* Authentic 2-bit 4-shade MegaPixel Greyscale Quantizer with 2x2 Ordered Bayer Dither */
static void nx_mp_px(int32_t x, int32_t y, int32_t lum) {{
    static const int32_t B2[4] = {{ -18, 18, 30, -6 }};
    int32_t q = lum + B2[((y & 1) << 1) | (x & 1)];
    uint8_t v = (q > 192) ? 242u : ((q > 122) ? 168u : ((q > 56) ? 88u : 18u));
    fb_px(x, y, v, v, fb_clamp8((int32_t)v + 4));
}}

static void nx_fill_tri_2bit(
    int32_t vx0, int32_t vy0, int32_t vx1, int32_t vy1,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1, int32_t x2, int32_t y2,
    int32_t lum
) {{
    int32_t minx = x0; if (x1 < minx) minx = x1; if (x2 < minx) minx = x2;
    int32_t maxx = x0; if (x1 > maxx) maxx = x1; if (x2 > maxx) maxx = x2;
    int32_t miny = y0; if (y1 < miny) miny = y1; if (y2 < miny) miny = y2;
    int32_t maxy = y0; if (y1 > maxy) maxy = y1; if (y2 > maxy) maxy = y2;
    if (minx < vx0) minx = vx0; if (maxx > vx1) maxx = vx1;
    if (miny < vy0) miny = vy0; if (maxy > vy1) maxy = vy1;
    int32_t area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
    if (area <= 0) return;
    for (int32_t y = miny; y <= maxy; y++) {{
        for (int32_t x = minx; x <= maxx; x++) {{
            int32_t e0 = (x1 - x0) * (y - y0) - (y1 - y0) * (x - x0);
            int32_t e1 = (x2 - x1) * (y - y1) - (y2 - y1) * (x - x1);
            int32_t e2 = (x0 - x2) * (y - y2) - (y0 - y2) * (x - x2);
            if (e0 >= 0 && e1 >= 0 && e2 >= 0) nx_mp_px(x, y, lum);
        }}
    }}
}}

static void nx_line_clip(
    int32_t vx0, int32_t vy0, int32_t vx1, int32_t vy1,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1,
    uint8_t r, uint8_t g, uint8_t b
) {{
    int32_t dx = x1 > x0 ? (x1 - x0) : (x0 - x1), sx = x0 < x1 ? 1 : -1;
    int32_t dy = -(y1 > y0 ? (y1 - y0) : (y0 - y1)), sy = y0 < y1 ? 1 : -1;
    int32_t err = dx + dy;
    for (int32_t st = 0; st < 220; st++) {{
        if (x0 >= vx0 && x0 <= vx1 && y0 >= vy0 && y0 <= vy1) fb_px(x0, y0, r, g, b);
        if (x0 == x1 && y0 == y1) break;
        int32_t e2 = 2 * err;
        if (e2 >= dy) {{ err += dy; x0 += sx; }}
        if (e2 <= dx) {{ err += dx; y0 += sy; }}
    }}
}}

/* Iconic Paul Rand 4-Color NeXT Emblem (black square with green N, gold e, magenta X, crimson T) */
static void nx_draw_paul_rand_badge(int32_t bx, int32_t by) {{
    fb_rect(bx, by, 20, 18, 10, 10, 14);
    fb_rect_outline(bx, by, 20, 18, 76, 80, 90);
    fb_text(bx + 3,  by + 2,  "N", 84, 224, 118, 1);
    fb_text(bx + 11, by + 2,  "E", 252, 212, 68, 1);
    fb_text(bx + 3,  by + 10, "X", 222, 106, 226, 1);
    fb_text(bx + 11, by + 10, "T", 244, 78, 86, 1);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_mmio_ops = 0u;
    memset(g_nx_rom, 0, sizeof(g_nx_rom));
    memset(g_nx_ram, 0, sizeof(g_nx_ram));
    memset(g_dps_reg, 0, sizeof(g_dps_reg));
    memset(g_dsp_reg, 0, sizeof(g_dsp_reg));
    memcpy(g_nx_rom, nx74_image_bytes, NX74_IMAGE_SIZE);
    nx_w32_ram(0, 22u);      /* yaw */
    nx_w32_ram(4, 18u);      /* pitch */
    nx_w32_ram(8, 0u);       /* www_page */
    nx_w32_ram(12, 1u);      /* www_link */
    nx_w32_ram(16, 72u);     /* dsp_cutoff */
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = nx_mmio_r;
    g_bus.mmio_write = nx_mmio_w;
    janus_bus_map(&g_bus, 0x00010000u, (uint32_t)sizeof(g_nx_rom), g_nx_rom, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00020000u, (uint32_t)sizeof(g_nx_ram), g_nx_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x0B000000u, 0x00001000u, (void *)0, JANUS_MEM_MMIO);
    janus_bus_map(&g_bus, 0x02008000u, 0x00001000u, (void *)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_nx_ph[0] = g_nx_ph[1] = g_nx_ph[2] = 0.0f;
    g_nx_fcur = 293.7f;
    g_nx_pluck = 0.7f;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;

    g_cpu.d[0] = input_mask & 31u;
    g_cpu.d[1] = g_frame_num;
    g_cpu.d[2] = m;
    g_cpu.a[7] = 0x0002F000u;
    g_cpu.halted = 0;
    nx74_call(&g_cpu, 0x00010000u);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_mmio_ops;

    int32_t yaw      = (int32_t)g_dps_reg[0];
    int32_t pitch    = (int32_t)g_dps_reg[1];
    uint32_t www_pg  = g_dps_reg[2] & 3u;
    uint32_t www_lnk = g_dps_reg[3] & 3u;
    uint32_t dsp_hz10 = g_dsp_reg[0] ? g_dsp_reg[0] : 2937u;
    uint32_t dsp_cut  = g_dsp_reg[1] ? g_dsp_reg[1] : 72u;
    uint32_t pluck_t  = g_dsp_reg[2];

    /* Matte-Black Architectural Studio Backdrop */
    hw_vgrad(0, 0, 320, 180, 26, 28, 34, 12, 14, 18);
    hw_vgrad(0, 0, 320, 14, 24, 26, 30, 14, 16, 20);
    fb_rect(0, 14, 320, 1, 132, 138, 150);
    const char *hdr = (m == 0u)
        ? "NEXTCUBE 68030 (1988): MEGAPIXEL 2-BIT DPS"
        : ((m == 1u)
            ? "NEXTCUBE (1990): CERN WORLDWIDEWEB HOMAGE"
            : "NEXTCUBE: MOTOROLA DSP56001 24-BIT AUDIO");
    hw_text_sh(8, 4, hdr, 238, 240, 246, 1);

    /* Sculpted 1988 Hartmut Esslinger Matte-Black Magnesium MegaPixel Display + Cube Strip */
    hw_rrect_shaded(4, 17, 202, 158, 5, 38, 40, 46, 18, 20, 24, 72, 76, 86);
    /* Crisp 17-inch MegaPixel 2-Bit 4-Shade Display (x=10..198, y=22..148) */
    int32_t vx = 10, vy = 22, vw = 188, vh = 126;
    fb_rect(vx, vy, vw, vh, 86, 90, 96); /* Iconic NeXT #555555 dark-grey workspace */
    fb_rect_outline(vx - 1, vy - 1, vw + 2, vh + 2, 16, 18, 22);

    /* Iconic NeXT Right-Side Square Beveled Dock Tiles (x=176..196) */
    const char *dock_lbl[4] = {{ "3D", "WW", "DS", "TM" }};
    for (int d = 0; d < 4; d++) {{
        int32_t dy = vy + 4 + d * 24;
        int active = ((int)m == d);
        fb_rect(176, dy, 20, 20, active ? 242 : 168, active ? 242 : 170, active ? 246 : 176);
        fb_rect(176, dy, 20, 1, 246, 248, 252);
        fb_rect(176, dy, 1, 20, 246, 248, 252);
        fb_rect(176, dy + 19, 20, 1, 26, 28, 32);
        fb_rect(195, dy, 1, 20, 26, 28, 32);
        fb_text(180, dy + 7, dock_lbl[d], 18, 20, 24, 1);
    }}

    /* Main Beveled NeXT Clean-Room Window (x=14..172, y=26..144) */
    int32_t wx = 14, wy = 26, ww = 158, wh = 118;
    fb_rect(wx + 2, wy + 2, ww, wh, 22, 24, 28); /* crisp drop shadow */
    fb_rect(wx, wy, ww, wh, 236, 238, 242);
    fb_rect_outline(wx, wy, ww, wh, 18, 20, 24);
    /* Signature Black NeXT Window Title Bar */
    fb_rect(wx + 1, wy + 1, ww - 2, 12, 18, 20, 24);
    fb_rect(wx + 4, wy + 4, 6, 6, 168, 172, 178);
    fb_rect(wx + ww - 10, wy + 4, 6, 6, 168, 172, 178);
    const char *wtitle = (m == 0u) ? "DISPLAY POSTSCRIPT" : ((m == 1u) ? "WORLDWIDEWEB 1990" : "DSP56001 SYNTH LAB");
    fb_text(wx + 20, wy + 4, wtitle, 242, 244, 248, 1);

    if (m == 0u) {{
        /* Mode 0: Rotating 2-Bit Bayer-Dithered 3D Magnesium Cube cleanly framed inside Display PostScript Canvas */
        int32_t cx = wx + ww / 2, cy = wy + 60;
        float ay = (float)yaw * 0.0245437f;
        float ap = (float)pitch * 0.020f;
        float cyf = fb_cosf(ay), syf = fb_sinf(ay), cpf = fb_cosf(ap), spf = fb_sinf(ap);
        static const float CV[8][3] = {{
            {{-1,-1,-1}}, {{1,-1,-1}}, {{1,1,-1}}, {{-1,1,-1}},
            {{-1,-1,1}},  {{1,-1,1}},  {{1,1,1}},  {{-1,1,1}}
        }};
        static const uint8_t CF[6][4] = {{
            {{0,1,2,3}}, {{5,4,7,6}}, {{4,0,3,7}}, {{1,5,6,2}}, {{3,2,6,7}}, {{4,5,1,0}}
        }};
        int32_t px[8], py[8];
        for (int i = 0; i < 8; i++) {{
            float x1 = CV[i][0] * cyf + CV[i][2] * syf;
            float z1 = -CV[i][0] * syf + CV[i][2] * cyf;
            float y2 = CV[i][1] * cpf - z1 * spf;
            float z2 = CV[i][1] * spf + z1 * cpf;
            float sc = 92.0f / (z2 + 4.0f);
            px[i] = cx + (int32_t)(x1 * sc);
            py[i] = cy - (int32_t)(y2 * sc);
        }}
        int32_t cvx0 = wx + 2, cvy0 = wy + 14, cvx1 = wx + ww - 3, cvy1 = wy + wh - 14;
        for (int f = 0; f < 6; f++) {{
            int a = CF[f][0], b = CF[f][1], c = CF[f][2], d = CF[f][3];
            int32_t cr = (px[b] - px[a]) * (py[c] - py[a]) - (py[b] - py[a]) * (px[c] - px[a]);
            if (cr <= 0) continue;
            int32_t lum = 68 + ((f * 31 + (cr / 12)) & 159);
            if (lum > 240) lum = 240;
            nx_fill_tri_2bit(cvx0, cvy0, cvx1, cvy1, px[a], py[a], px[b], py[b], px[c], py[c], lum);
            nx_fill_tri_2bit(cvx0, cvy0, cvx1, cvy1, px[a], py[a], px[c], py[c], px[d], py[d], lum);
            nx_line_clip(cvx0, cvy0, cvx1, cvy1, px[a], py[a], px[b], py[b], 18, 20, 24);
            nx_line_clip(cvx0, cvy0, cvx1, cvy1, px[b], py[b], px[c], py[c], 18, 20, 24);
            nx_line_clip(cvx0, cvy0, cvx1, cvy1, px[c], py[c], px[d], py[d], 18, 20, 24);
            nx_line_clip(cvx0, cvy0, cvx1, cvy1, px[d], py[d], px[a], py[a], 18, 20, 24);
        }}
        fb_rect(wx + 2, wy + wh - 12, ww - 4, 10, 168, 172, 178);
        fb_text(wx + 6, wy + wh - 10, "2-BIT 4-SHADE DPS BEZIER", 18, 20, 24, 1);
    }} else if (m == 1u) {{
        /* Mode 1: 1990 CERN WorldWideWeb Clean-Room Hypertext Browser Homage */
        static const char *PG_TITLES[4] = {{
            "WORLDWIDEWEB (CERN 1990)",
            "HYPERTEXT & ANCHORS",
            "HTTP/0.9 & HTML TAGS",
            "NEXTCUBE: DO NOT POWER!"
        }};
        static const char *PG_BODY[4][3] = {{
            {{ "TIM BERNERS-LEE BUILT", "THE FIRST WEB BROWSER", "ON A NEXTCUBE AT CERN." }},
            {{ "SELECT LINKS WITH UP/DN", "AND PRESS SPACE TO JUMP", "ACROSS HYPERTEXT NODES." }},
            {{ "GET /INDEX.HTML SENT", "OVER TCP PORT 80 IN 1990", "RETURNING PLAIN HTML." }},
            {{ "STICKER ON CERN SERVER:", "THIS MACHINE IS A SERVER.", "DO NOT POWER IT DOWN!" }}
        }};
        static const char *LINKS[4] = {{
            "[1] WORLDWIDEWEB HOME",
            "[2] HYPERTEXT CONCEPT",
            "[3] HTTP/0.9 PROTOCOL",
            "[4] CERN NEXTCUBE NOTE"
        }};
        fb_text(wx + 5, wy + 17, PG_TITLES[www_pg], 18, 20, 24, 1);
        fb_rect(wx + 5, wy + 26, ww - 10, 1, 88, 92, 98);
        for (int li = 0; li < 3; li++) {{
            fb_text(wx + 5, wy + 31 + li * 10, PG_BODY[www_pg][li], 34, 38, 44, 1);
        }}
        fb_rect(wx + 5, wy + 64, ww - 10, 1, 168, 172, 178);
        for (uint32_t k = 0u; k < 4u; k++) {{
            int32_t ly = wy + 68 + (int32_t)k * 11;
            int sel = (k == www_lnk);
            if (sel) fb_rect(wx + 4, ly - 1, ww - 8, 10, 20, 22, 26);
            fb_text(wx + 7, ly + 1, LINKS[k], sel ? 242 : 24, sel ? 244 : 26, sel ? 248 : 30, 1);
        }}
    }} else {{
        /* Mode 2: Motorola DSP56001 24-Bit Acoustic Oscilloscope & Filter Spectrum */
        fb_rect(wx + 3, wy + 15, ww - 6, 56, 18, 20, 24);
        fb_rect_outline(wx + 3, wy + 15, ww - 6, 56, 88, 92, 98);
        for (int i = 0; i < 47; i++) {{
            int32_t x0 = wx + 7 + i * 3, x1 = x0 + 3;
            int32_t y0 = wy + 43 - (int32_t)(g_nx_scope[i] * 20.0f);
            int32_t y1 = wy + 43 - (int32_t)(g_nx_scope[i + 1] * 20.0f);
            if (y0 < wy + 18) y0 = wy + 18; if (y0 > wy + 68) y0 = wy + 68;
            if (y1 < wy + 18) y1 = wy + 18; if (y1 > wy + 68) y1 = wy + 68;
            fb_line(x0, y0, x1, y1, 236, 240, 246, 0);
        }}
        fb_text(wx + 6, wy + 76, "DSP56001 24-BIT HZ:", 22, 24, 28, 1);
        fb_num(wx + 122, wy + 76, (int32_t)(dsp_hz10 / 10u), 18, 20, 24, 1);
        fb_text(wx + 6, wy + 88, "CUTOFF:", 22, 24, 28, 1);
        fb_rect(wx + 52, wy + 88, 96, 7, 168, 172, 178);
        fb_rect(wx + 53, wy + 89, (int32_t)((dsp_cut * 94u) / 120u), 5, 20, 22, 26);
        fb_text(wx + 6, wy + 102, "SPACE:PLUCK L/R:FILTER", 56, 60, 68, 1);
    }}

    /* Matte-Black Magnesium NeXTcube Lower Bezel with Diagonal Grille, Green Optical LED & Paul Rand Badge */
    fb_rect(10, 151, 188, 21, 14, 15, 18);
    fb_rect_outline(10, 151, 188, 21, 56, 60, 68);
    nx_draw_paul_rand_badge(13, 153);
    /* Iconic Hartmut Esslinger Slotted Magnesium Acoustic Grille */
    for (int gx = 38; gx <= 122; gx += 4) {{
        fb_rect(gx, 155, 2, 13, 32, 34, 40);
    }}
    p74_led(134, 161, 2, 72, 248, 136, (g_frame_num & 31u) < 22u);
    fb_text(142, 158, "NEXTCUBE", 214, 218, 226, 1);

    /* Right Panel: Motorola 68030 + DSP56001 Live Proof (x=212..315) */
    hw_brushed_panel(212, 17, 104, 158, 18, 20, 24, 92, 98, 112);
    hw_text_sh(217, 22, "M68030 + DSP56K", 240, 242, 248, 1);
    fb_rect(216, 31, 96, 1, 86, 92, 106);
    fb_text(217, 35, "1988 MAGNESIUM", 204, 210, 222, 1);
    fb_text(217, 45, "{res.insn_count} 68K INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{len(res.discovered_vas)} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(216, 68, "D0:", 148, 166, 188, 1); hw_hex4(235, 68, g_cpu.d[0], 246, 214, 92);
    fb_text(266, 68, "D1:", 148, 166, 188, 1); hw_hex4(285, 68, g_cpu.d[1] & 0xFFFFu, 224, 232, 244);
    fb_text(216, 80, "A5:", 148, 166, 188, 1); hw_hex4(235, 80, g_cpu.a[5] >> 16, 136, 228, 255);
    fb_text(266, 80, "SR:", 148, 166, 188, 1); hw_hex4(285, 80, g_cpu.sr, 136, 228, 255);
    fb_text(217, 94, "DPS MMIO OPS:", 148, 166, 188, 1);
    fb_num(217, 104, (int32_t)(g_mmio_ops & 0x7FFFFFFFu), 124, 245, 178, 1);
    fb_text(217, 118, "WWW NODE:", 148, 166, 188, 1); fb_num(277, 118, (int32_t)(www_pg + 1u), 246, 214, 92, 1);
    fb_text(217, 132, "ARROWS: MOVE", 168, 182, 198, 1);
    fb_text(217, 142, "SPACE: LINK/PLK", 168, 182, 198, 1);
    fb_text(217, 153, "1-3: NEXT MODE", 168, 182, 198, 1);
    fb_text(217, 165, "0 NEXT ROM", 128, 238, 184, 1);

    /* Motorola DSP56001 24-Bit Acoustic Harp & Warm Pad (driven by $02008000 writes, zero seam) */
    float tgt_f = (float)dsp_hz10 * 0.1f;
    float bright = (float)dsp_cut / 120.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_nx_fcur += (tgt_f - g_nx_fcur) * 0.0022f;
        if (pluck_t >= 26u) {{
            g_nx_pluck += 0.008f;
            if (g_nx_pluck > 1.0f) g_nx_pluck = 1.0f;
        }} else {{
            g_nx_pluck *= 0.99975f;
            if (g_nx_pluck < 0.18f) g_nx_pluck = 0.18f;
        }}
        g_nx_ph[0] += g_nx_fcur / 44100.0f; if (g_nx_ph[0] >= 1.0f) g_nx_ph[0] -= 1.0f;
        g_nx_ph[1] += (g_nx_fcur * 1.4983f) / 44100.0f; if (g_nx_ph[1] >= 1.0f) g_nx_ph[1] -= 1.0f;
        g_nx_ph[2] += (g_nx_fcur * 2.0f) / 44100.0f; if (g_nx_ph[2] >= 1.0f) g_nx_ph[2] -= 1.0f;
        float sig = fb_sinf(g_nx_ph[0] * 6.2831853f) * 0.110f
                  + fb_sinf(g_nx_ph[1] * 6.2831853f) * (0.062f * bright)
                  + fb_sinf(g_nx_ph[2] * 6.2831853f) * (0.058f * g_nx_pluck * bright);
        if ((i & 15u) == 0u && (i >> 4) < 48u) g_nx_scope[i >> 4] = sig * 4.2f;
        dsp_write_sample(i, sig, sig * 0.92f + fb_sinf(g_nx_ph[1] * 6.2831853f) * 0.030f, 0.34f, 0.34f, 0.40f + 0.20f * bright);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n" + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(len(res.discovered_vas))
    assert "\u2014" not in full_c and "\u2013" not in full_c, "Dash found in NeXTcube C"
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p74_next_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        sz, gz_sz, sha = compile_wave1_with_upstream("nextcube_m68k_dps_www", full_c, Path(out_wasm), td, "p74_nextcube")
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
    return {
        "key": "nextcube_m68k_dps_www",
        "file": Path(out_wasm).name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Clean-room Motorola 68030 BE NeXTcube bare-metal binary ({res.insn_count} insns, {len(res.discovered_vas)} blks)",
        "upstreamSha256": code_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "title": "1988 NeXTcube (Motorola 68030 + 2-Bit MegaPixel DPS + 1990 CERN WorldWideWeb)",
        "desc": (
            f"Bare-metal clean-room Motorola 68000/68030 big-endian binary ({res.insn_count} M68k instructions "
            f"including MULS.W, {len(res.discovered_vas)} basic blocks, 0 unsupported, zero NeXTSTEP ROM) "
            f"lifted strictly via lift_m68k_driver into zero-import WebAssembly. Drives MegaPixel 2-bit "
            f"4-shade Display PostScript registers ($0B000000), a navigable 1990 CERN WorldWideWeb homage, "
            f"and Motorola DSP56001 24-bit audio registers ($02008000) inside a matte-black magnesium NeXTcube."
        ),
        "history": (
            "Unveiled by Steve Jobs and NeXT in October 1988 inside Hartmut Esslinger's matte-black one-foot "
            "magnesium cube with Paul Rand's four-color logo, the NeXTcube paired a 25 MHz Motorola 68030, "
            "Motorola DSP56001 signal processor, and a razor-sharp 2-bit 4-shade MegaPixel Display PostScript "
            "screen. In December 1990 at CERN, Tim Berners-Lee wrote the world's first web browser and HTTP server on a NeXTcube."
        ),
        "instructions": (
            "Use Arrow keys or WASD to orbit the 2-bit Display PostScript cube, select links in the 1990 CERN "
            "WorldWideWeb browser, or sweep the DSP56001 filter; press Space to follow links or pluck the DSP56001 synth; "
            "press keys 1-3 (or click below) to switch modes."
        ),
        "runLabel": "Boot 1988 NeXTcube 68030",
        "pulseLabel": "Follow Link / DSP Pluck (Space)",
        "modelButtons": ["MegaPixel 2-Bit DPS", "1990 CERN WorldWideWeb", "Motorola DSP56001 Lab"],
        "modelTags": ["NEXTCUBE (2-BIT MEGAPIXEL DPS)", "NEXTCUBE (1990 CERN WWW)", "NEXTCUBE (DSP56001 SYNTH)"],
        "credit": "JANUS-AOT Clean-Room Implementation (1988 NeXTcube M68030 + 1990 CERN WWW Homage)",
        "creditUrl": "https://github.com/NellInc/Janus",
        "creditLicense": "Apache-2.0",
        "mode": "six_console_3d",
        "consoleTag": "NEXTCUBE M68030 (1988)",
        "gpuTag": "2-Bit MegaPixel DPS + CERN WWW",
        "audioTag": "Motorola DSP56001 44.1 kHz",
        "defaultInput": "NEXTCUBE",
        "inputLabel": "Arrows/WASD orbit or select WWW links, Space follows link & plucks DSP56001, keys 1-3 switch modes",
    }


# =============================================================================
# 3. 1989 SUN SPARCSTATION 1 / 20 (32-BIT BIG-ENDIAN SPARC V8 + GX + OPEN LOOK)
# =============================================================================

SUN_SPARC_V8_C = r'''
#include <stdint.h>

/* Shared Sun SPARCstation GX State & Geometry RAM @ 0x40000000
 * Compiled directly by LLVM to 32-bit Big-Endian SPARC V8 (EM_SPARC) with
 * genuine SAVE/RESTORE register windows and branch delay slots! */
#define SUN_SHM_BASE 0x40000000u

typedef struct {
    int32_t frame;
    int32_t mode;
    int32_t yaw;
    int32_t pitch;
    int32_t julia_idx;
    int32_t blit_burst;
    int32_t prev_spc;
    int32_t eye_x;
    int32_t eye_y;
    int32_t perf_cpu;
    int32_t perf_pkt;
    int32_t perf_pg;
    int32_t perf_ld;
    int32_t win_depth;
    int32_t seg_cnt;
    int32_t audio_step;
    int32_t man_steer; /* countdown >0 preserves steered torus pitch & xeyes after arrow release */
} sun_state_t;

typedef struct {
    int16_t x0, y0, x1, y1;
    int16_t z;
    uint16_t col;
} sun_seg_t;

static volatile sun_state_t *const G_SUN = (volatile sun_state_t *)(uintptr_t)SUN_SHM_BASE;
static volatile sun_seg_t   *const G_SEG = (volatile sun_seg_t *)(uintptr_t)(SUN_SHM_BASE + 0x100u);
/* 48x32 compact 8-bit PseudoColor Julia tile computed natively on SPARC V8 @ 0x40001000 */
static volatile uint8_t     *const G_JUL = (volatile uint8_t *)(uintptr_t)(SUN_SHM_BASE + 0x1000u);

static const int16_t SP_SIN[64] = {
       0,   25,   50,   75,  100,  125,  150,  175,
     200,  224,  249,  273,  297,  321,  345,  368,
     392,  415,  438,  460,  482,  504,  526,  547,
     568,  589,  609,  629,  648,  667,  686,  704,
     722,  739,  756,  772,  788,  803,  818,  832,
     846,  859,  872,  884,  896,  907,  918,  928,
     937,  946,  954,  962,  969,  976,  982,  988,
     993,  998, 1002, 1005, 1008, 1011, 1013, 1015
};

static int32_t sp_sin(int32_t a) {
    uint32_t u = (uint32_t)a & 255u;
    if (u < 64u) return (int32_t)SP_SIN[u];
    if (u == 64u) return 1024;
    if (u < 128u) return (int32_t)SP_SIN[128u - u];
    if (u < 192u) return -(int32_t)SP_SIN[u - 128u];
    if (u == 192u) return -1024;
    return -(int32_t)SP_SIN[256u - u];
}
static int32_t sp_cos(int32_t a) { return sp_sin(a + 64); }

/* Genuine recursive SPARC V8 function exercising hardware SAVE/RESTORE register windows! */
__attribute__((noinline))
static int32_t sparc_win_bench(int32_t depth, int32_t acc) {
    if (depth <= 0) return acc ^ 0x5A3Cu;
    int32_t nxt = sparc_win_bench(depth - 1, (acc * 33) + depth * 17);
    return nxt ^ (depth << 4);
}

__attribute__((noinline))
static void sparc_compute_julia(int32_t frame, int32_t preset) {
    static const int32_t CR[4] = { -195, -102,  72, -206 };
    static const int32_t CI[4] = {   42,  168, 148,   18 };
    int32_t cr = CR[preset & 3] + (sp_sin(frame * 2) >> 6);
    int32_t ci = CI[preset & 3] + (sp_cos(frame * 3) >> 6);
    for (int32_t py = 0; py < 32; py++) {
        int32_t zi0 = ((py - 16) * 24);
        for (int32_t px = 0; px < 48; px++) {
            int32_t zr = ((px - 24) * 20);
            int32_t zi = zi0;
            uint32_t it = 0u;
            while (it < 15u) {
                int32_t zr2 = (zr * zr) >> 8;
                int32_t zi2 = (zi * zi) >> 8;
                if (zr2 + zi2 > 1024) break;
                int32_t nzi = ((zr * zi) >> 7) + ci;
                zr = zr2 - zi2 + cr;
                zi = nzi;
                it++;
            }
            G_JUL[py * 48 + px] = (uint8_t)it;
        }
    }
}

__attribute__((noinline))
static void sparc_project_torus(int32_t yaw, int32_t pitch, int32_t burst) {
    int32_t cy = sp_cos(yaw), sy = sp_sin(yaw);
    int32_t cp = sp_cos(pitch), sp = sp_sin(pitch);
    int32_t vx[96], vy[96], vz[96];
    const int32_t R = 74 + (burst > 0 ? 6 : 0);
    const int32_t r = 30;
    for (int32_t i = 0; i < 12; i++) {
        int32_t u = (i * 256) / 12;
        int32_t cu = sp_cos(u), su = sp_sin(u);
        for (int32_t j = 0; j < 8; j++) {
            int32_t v = (j * 256) / 8;
            int32_t rr = R + ((r * sp_cos(v)) >> 10);
            int32_t x = (rr * cu) >> 10;
            int32_t y = (r * sp_sin(v)) >> 10;
            int32_t z = (rr * su) >> 10;
            int32_t x1 = (x * cy + z * sy) >> 10;
            int32_t z1 = (-x * sy + z * cy) >> 10;
            int32_t y2 = (y * cp - z1 * sp) >> 10;
            int32_t z2 = (y * sp + z1 * cp) >> 10;
            int32_t d = z2 + 340;
            if (d < 120) d = 120;
            int32_t idx = i * 8 + j;
            vx[idx] = 94 + (x1 * 185) / d;
            vy[idx] = 56 - (y2 * 185) / d;
            vz[idx] = d;
        }
    }
    int32_t sc = 0;
    for (int32_t i = 0; i < 12; i++) {
        int32_t ni = (i + 1) % 12;
        for (int32_t j = 0; j < 8; j++) {
            int32_t nj = (j + 1) % 8;
            int32_t a = i * 8 + j, b = ni * 8 + j, c = i * 8 + nj;
            G_SEG[sc].x0 = (int16_t)vx[a]; G_SEG[sc].y0 = (int16_t)vy[a];
            G_SEG[sc].x1 = (int16_t)vx[b]; G_SEG[sc].y1 = (int16_t)vy[b];
            G_SEG[sc].z  = (int16_t)((vz[a] + vz[b]) >> 1);
            G_SEG[sc].col = (uint16_t)(i & 3);
            sc++;
            G_SEG[sc].x0 = (int16_t)vx[a]; G_SEG[sc].y0 = (int16_t)vy[a];
            G_SEG[sc].x1 = (int16_t)vx[c]; G_SEG[sc].y1 = (int16_t)vy[c];
            G_SEG[sc].z  = (int16_t)((vz[a] + vz[c]) >> 1);
            G_SEG[sc].col = (uint16_t)(4 + (j & 3));
            sc++;
        }
    }
    G_SUN->seg_cnt = sc;
}

__attribute__((noinline))
uint32_t sun_sparc_entry(uint32_t cmd, uint32_t input_mask) {
    if (cmd == 0u) {
        G_SUN->frame = 0;
        G_SUN->mode = 0;
        G_SUN->yaw = 14;
        G_SUN->pitch = 26;
        G_SUN->julia_idx = 0;
        G_SUN->blit_burst = 0;
        G_SUN->prev_spc = 0;
        G_SUN->eye_x = 94;
        G_SUN->eye_y = 62;
        G_SUN->perf_cpu = 44;
        G_SUN->perf_pkt = 32;
        G_SUN->perf_pg = 28;
        G_SUN->perf_ld = 50;
        G_SUN->win_depth = 5;
        G_SUN->seg_cnt = 0;
        G_SUN->audio_step = 0;
        G_SUN->man_steer = 0;
        return 1u;
    }

    int32_t f = G_SUN->frame + 1;
    G_SUN->frame = f;
    int32_t m = (int32_t)((input_mask >> 5) & 7u) % 3;
    G_SUN->mode = m;

    int32_t spc = (input_mask & 16u) ? 1 : 0;
    int32_t burst = G_SUN->blit_burst;
    if (spc && !G_SUN->prev_spc) {
        G_SUN->julia_idx = (G_SUN->julia_idx + 1) & 3;
        burst = 28;
    }
    G_SUN->prev_spc = spc;
    if (burst > 0) burst--;
    G_SUN->blit_burst = burst;

    int32_t yaw = G_SUN->yaw;
    int32_t pitch = G_SUN->pitch;
    int32_t ex = G_SUN->eye_x, ey = G_SUN->eye_y;
    int32_t ms = G_SUN->man_steer;
    if (input_mask & 15u) ms = 180;
    else if (ms > 0) ms--;
    G_SUN->man_steer = ms;

    if (input_mask & 1u) { yaw -= 4; ex -= 4; }
    else if (input_mask & 2u) { yaw += 4; ex += 4; }
    else {
        yaw += (burst > 0 ? 5 : 2);
        if (ms == 0) {
            int32_t tx = 94 + (sp_cos(f * 3) >> 4);
            if (ex < tx) ex += (tx - ex > 2) ? 2 : 1;
            else if (ex > tx) ex -= (ex - tx > 2) ? 2 : 1;
        }
    }
    if (input_mask & 4u) { pitch -= 3; ey -= 4; }
    else if (input_mask & 8u) { pitch += 3; ey += 4; }
    else if (ms == 0) {
        int32_t tp = 24 + (sp_sin(f * 2) >> 6);
        int32_t ty = 62 + (sp_sin(f * 4) >> 5);
        if (pitch < tp) pitch++;
        else if (pitch > tp) pitch--;
        if (ey < ty) ey += (ty - ey > 2) ? 2 : 1;
        else if (ey > ty) ey -= (ey - ty > 2) ? 2 : 1;
    }
    if (pitch < -48) pitch = -48; if (pitch > 48) pitch = 48;
    if (ex < 16) ex = 16; if (ex > 172) ex = 172;
    if (ey < 14) ey = 14; if (ey > 106) ey = 106;
    yaw &= 255;
    G_SUN->yaw = yaw; G_SUN->pitch = pitch;
    G_SUN->eye_x = ex; G_SUN->eye_y = ey;

    /* Run genuine nested SPARC V8 SAVE/RESTORE register-window rotation! */
    int32_t d = 3 + (f & 3);
    int32_t chk = sparc_win_bench(d, f + yaw);
    G_SUN->win_depth = d;

    sparc_compute_julia(f, G_SUN->julia_idx);
    sparc_project_torus(yaw, pitch, burst);

    G_SUN->perf_cpu = 32 + ((chk & 31) + (burst > 0 ? 22 : 0));
    G_SUN->perf_pkt = 24 + (((f * 5 + yaw) & 63));
    G_SUN->perf_pg  = 20 + (((f * 3 + (chk >> 4)) & 47));
    G_SUN->perf_ld  = 38 + ((sp_sin(f * 2) + 1024) >> 6);
    G_SUN->audio_step = (f >> 5) & 7;
    return (uint32_t)G_SUN->seg_cnt;
}
'''


def _compile_sun_sparc_v8(td: Path) -> Tuple[Path, bytes]:
    clang, _ = _find_llvm_tools()
    c_p = td / "sun_sparc_gx.c"
    o_p = td / "sun_sparc_gx.o"
    c_p.write_text(SUN_SPARC_V8_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "-x", "c", "-target", "sparc-unknown-linux-gnu", "-mcpu=v8",
            "-msoft-float", "-O2", "-fno-pic", "-fno-jump-tables",
            "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-c", str(c_p), "-o", str(o_p),
        ],
        check=True,
    )
    return o_p, o_p.read_bytes()


def build_sun_sparcstation_gx_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build Bare-Metal 1989 Sun SPARCstation 1 / 20 (SPARC V8 ELF32 + GX + OPEN LOOK) WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p74_sparc_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        o_p, obj_bytes = _compile_sun_sparc_v8(td)
        obj_sha = hashlib.sha256(obj_bytes).hexdigest()
        drv = load_driver(o_p, name="sun_sparc_gx.o")
        entry_va = drv.exports["sun_sparc_entry"]
        extra = [va for va in drv.exports.values() if va != entry_va]
        res = lift_sparc_driver(drv, prefix="sp74", extra_roots=extra, strict=True, embed_image=True)
        lifted = _adapt_lifted_sparc_for_wasm(res.c_source, "sp74", res.discovered_vas)

        host_c = f'''
/* Bare-Metal 1989 Sun SPARCstation 1 / 20 (32-Bit Big-Endian SPARC V8 + GX + OPEN LOOK)
 * Real LLVM-compiled SPARC V8 ELF32 ({res.insn_count} insns, {res.block_count} blks, 0 unsup). Zero SunOS ROM! */
static uint8_t g_sp_img[65536];
static uint8_t g_sp_shm[16384];   /* 0x40000000: Sun GX state + 3D segments + 48x32 Julia tile */
static uint8_t g_sp_stk[16384];   /* 0x40010000: SPARC V8 stack + register window spill */
static uint8_t g_perf_hist[4][32];
static uint32_t g_perf_pos = 0u;
static janus_sparc_bus_t g_bus;
static janus_sparc_cpu_t g_cpu;
static float g_sp_ph[3] = {{0.0f, 0.0f, 0.0f}};
static float g_sp_fcur[2] = {{261.63f, 392.00f}};
static float g_sp_chime = 0.0f;

static int32_t sp_be32(const uint8_t *p) {{
    return (int32_t)(((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3]);
}}
static int16_t sp_be16(const uint8_t *p) {{
    return (int16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}}

static void sp_line_clip(
    int32_t vx0, int32_t vy0, int32_t vx1, int32_t vy1,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1,
    uint8_t r, uint8_t g, uint8_t b
) {{
    /* Pass 81: Clipped Xiaolin Wu antialiased 3D wireframe line */
    float fx0 = (float)x0, fy0 = (float)y0, fx1 = (float)x1, fy1 = (float)y1;
    float dx = fx1 - fx0, dy = fy1 - fy0;
    float adx = dx < 0.0f ? -dx : dx, ady = dy < 0.0f ? -dy : dy;
    int steep = ady > adx;
    if (steep) {{ float t = fx0; fx0 = fy0; fy0 = t; t = fx1; fx1 = fy1; fy1 = t; }}
    if (fx0 > fx1) {{ float t = fx0; fx0 = fx1; fx1 = t; t = fy0; fy0 = fy1; fy1 = t; }}
    dx = fx1 - fx0; dy = fy1 - fy0;
    float grad = (dx < 0.0001f) ? 1.0f : (dy / dx);
    int32_t ix0 = (int32_t)(fx0 + 0.5f), ix1 = (int32_t)(fx1 + 0.5f);
    if (ix1 - ix0 > 260) ix1 = ix0 + 260;
    float iy_f = fy0 + grad * ((float)ix0 - fx0);
    for (int32_t x = ix0; x <= ix1; x++) {{
        int32_t iy = (int32_t)(iy_f < 0.0f ? (iy_f - 1.0f) : iy_f);
        float f = iy_f - (float)iy;
        uint8_t a0 = (uint8_t)((1.0f - f) * 255.0f), a1 = (uint8_t)(f * 255.0f);
        if (steep) {{
            if (iy >= vx0 && iy <= vx1 && x >= vy0 && x <= vy1) fb_blend(iy, x, r, g, b, a0);
            if (iy + 1 >= vx0 && iy + 1 <= vx1 && x >= vy0 && x <= vy1) fb_blend(iy + 1, x, r, g, b, a1);
        }} else {{
            if (x >= vx0 && x <= vx1 && iy >= vy0 && iy <= vy1) fb_blend(x, iy, r, g, b, a0);
            if (x >= vx0 && x <= vx1 && iy + 1 >= vy0 && iy + 1 <= vy1) fb_blend(x, iy + 1, r, g, b, a1);
        }}
        iy_f += grad;
    }}
}}

/* Iconic Sun Microsystems Violet Diamond-Braid Emblem */
static void sp_draw_sun_diamond(int32_t cx, int32_t cy) {{
    for (int32_t dy = -6; dy <= 6; dy++) {{
        int32_t span = 6 - (dy < 0 ? -dy : dy);
        fb_rect(cx - span, cy + dy, span * 2 + 1, 1, 98, 72, 168);
    }}
    /* Interlocking U-braid highlights */
    sp_line_clip(0, 0, 319, 179, cx - 3, cy - 1, cx, cy - 4, 224, 214, 255);
    sp_line_clip(0, 0, 319, 179, cx, cy - 4, cx + 3, cy - 1, 224, 214, 255);
    sp_line_clip(0, 0, 319, 179, cx - 3, cy + 1, cx, cy + 4, 224, 214, 255);
    sp_line_clip(0, 0, 319, 179, cx, cy + 4, cx + 3, cy + 1, 224, 214, 255);
    fb_px(cx, cy, 255, 228, 120);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    sp74_window_hops = 0u; g_perf_pos = 0u;
    memset(g_sp_img, 0, sizeof(g_sp_img));
    memset(g_sp_shm, 0, sizeof(g_sp_shm));
    memset(g_sp_stk, 0, sizeof(g_sp_stk));
    memset(g_perf_hist, 24, sizeof(g_perf_hist));
    uint32_t cpy = (SP74_IMAGE_SIZE < sizeof(g_sp_img)) ? SP74_IMAGE_SIZE : (uint32_t)sizeof(g_sp_img);
    memcpy(g_sp_img, sp74_image_bytes, cpy);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    janus_sparc_bus_map(&g_bus, SP74_IMAGE_BASE, (uint64_t)sizeof(g_sp_img), g_sp_img, JANUS_MEM_RAM);
    janus_sparc_bus_map(&g_bus, 0x40000000ull, (uint64_t)sizeof(g_sp_shm), g_sp_shm, JANUS_MEM_RAM);
    janus_sparc_bus_map(&g_bus, 0x40010000ull, (uint64_t)sizeof(g_sp_stk), g_sp_stk, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    sparc_w(&g_cpu, 14, 0x40013400ull); /* %sp = %o6 */
    sparc_w(&g_cpu, 8, 0ull);           /* %o0 = cmd 0 (init) */
    sparc_w(&g_cpu, 9, 0ull);           /* %o1 = input_mask */
    sp74_call(&g_cpu, 0x{entry_va:08x}ull);
    g_sp_ph[0] = g_sp_ph[1] = g_sp_ph[2] = 0.0f;
    g_sp_chime = 0.8f;
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u && g_cpu.halted == 0) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;

    sparc_w(&g_cpu, 14, 0x40013400ull);
    sparc_w(&g_cpu, 8, 1ull);
    sparc_w(&g_cpu, 9, (uint64_t)input_mask);
    sp74_call(&g_cpu, 0x{entry_va:08x}ull);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    int32_t yaw      = sp_be32(g_sp_shm + 8);
    int32_t j_idx    = sp_be32(g_sp_shm + 16) & 3;
    int32_t burst    = sp_be32(g_sp_shm + 20);
    int32_t eye_x    = sp_be32(g_sp_shm + 28);
    int32_t eye_y    = sp_be32(g_sp_shm + 32);
    int32_t p_cpu    = sp_be32(g_sp_shm + 36);
    int32_t p_pkt    = sp_be32(g_sp_shm + 40);
    int32_t p_pg     = sp_be32(g_sp_shm + 44);
    int32_t p_ld     = sp_be32(g_sp_shm + 48);
    int32_t w_depth  = sp_be32(g_sp_shm + 52);
    int32_t seg_cnt  = sp_be32(g_sp_shm + 56);
    int32_t a_step   = sp_be32(g_sp_shm + 60) & 7;
    if (seg_cnt < 0) seg_cnt = 0; if (seg_cnt > 192) seg_cnt = 192;
    g_gpu_packets = sp74_window_hops + (uint32_t)seg_cnt;

    if ((g_frame_num & 1u) == 0u) {{
        g_perf_hist[0][g_perf_pos] = (uint8_t)(p_cpu > 95 ? 95 : p_cpu);
        g_perf_hist[1][g_perf_pos] = (uint8_t)(p_pkt > 95 ? 95 : p_pkt);
        g_perf_hist[2][g_perf_pos] = (uint8_t)(p_pg > 95 ? 95 : p_pg);
        g_perf_hist[3][g_perf_pos] = (uint8_t)(p_ld > 95 ? 95 : p_ld);
        g_perf_pos = (g_perf_pos + 1u) & 31u;
    }}

    /* 1989 Sun SPARCstation Platinum-Grey & Royal-Violet Backdrop */
    hw_vgrad(0, 0, 320, 180, 30, 28, 44, 14, 14, 24);
    hw_vgrad(0, 0, 320, 14, 72, 62, 118, 46, 38, 82);
    fb_rect(0, 14, 320, 1, 186, 162, 246);
    sp_draw_sun_diamond(12, 7);
    const char *hdr = (m == 0u)
        ? "SUN SPARCSTATION (1989): GX 3D + JULIA"
        : ((m == 1u)
            ? "SUN OPEN LOOK: PERFMETER + UNIX EYES"
            : "SPARC V8: CWP REGISTER WINDOW RING");
    hw_text_sh(24, 4, hdr, 244, 240, 255, 1);

    /* Sculpted Platinum-Grey Sun SPARCstation Pizza-Box Bezel (x=4..206, y=17..175) */
    hw_rrect_shaded(4, 17, 202, 158, 6, 198, 200, 208, 146, 150, 160, 102, 106, 120);
    int32_t vx = 11, vy = 25, vw = 188, vh = 122;
    fb_rect_outline(vx - 1, vy - 1, vw + 2, vh + 2, 64, 68, 80);

    if (m == 0u) {{
        /* Mode 0: Sun GX 8-Bit PseudoColor Smooth-Interpolated Julia Backdrop + Accelerated 3D Wireframe Torus */
        for (int32_t py = 0; py < vh; py++) {{
            int32_t fy = (py * 31 * 16) / vh;
            int32_t y0 = fy >> 4, wy = fy & 15;
            int32_t y1 = (y0 < 31) ? (y0 + 1) : 31;
            for (int32_t px = 0; px < vw; px++) {{
                int32_t fx = (px * 47 * 16) / vw;
                int32_t x0 = fx >> 4, wx = fx & 15;
                int32_t x1 = (x0 < 47) ? (x0 + 1) : 47;
                int32_t c00 = g_sp_shm[0x1000u + (uint32_t)(y0 * 48 + x0)];
                int32_t c10 = g_sp_shm[0x1000u + (uint32_t)(y0 * 48 + x1)];
                int32_t c01 = g_sp_shm[0x1000u + (uint32_t)(y1 * 48 + x0)];
                int32_t c11 = g_sp_shm[0x1000u + (uint32_t)(y1 * 48 + x1)];
                int32_t top = c00 * (16 - wx) + c10 * wx;
                int32_t bot = c01 * (16 - wx) + c11 * wx;
                int32_t it = (top * (16 - wy) + bot * wy) >> 8;
                uint8_t r = (it >= 14) ? 14u : fb_clamp8(28 + it * 11);
                uint8_t g = (it >= 14) ? 12u : fb_clamp8(20 + it * 8);
                uint8_t b = (it >= 14) ? 32u : fb_clamp8(62 + it * 13);
                fb_px(vx + px, vy + py, r, g, b);
            }}
        }}
        for (int32_t s = 0; s < seg_cnt; s++) {{
            const uint8_t *sp = g_sp_shm + 0x100u + (uint32_t)s * 12u;
            int32_t x0 = vx + sp_be16(sp + 0), y0 = vy + sp_be16(sp + 2);
            int32_t x1 = vx + sp_be16(sp + 4), y1 = vy + sp_be16(sp + 6);
            int32_t z  = sp_be16(sp + 8);
            int32_t c  = (int32_t)(uint16_t)sp_be16(sp + 10);
            int32_t br = 255 - ((z - 220) * 180) / 260;
            if (br < 80) br = 80; if (br > 255) br = 255;
            uint8_t r = (c < 4) ? fb_clamp8(br) : fb_clamp8((br * 3) >> 2);
            uint8_t g = (c < 4) ? fb_clamp8((br * 7) >> 3) : fb_clamp8(br);
            uint8_t b = (c < 4) ? fb_clamp8((br * 2) >> 2) : 255u;
            sp_line_clip(vx, vy, vx + vw - 1, vy + vh - 1, x0, y0, x1, y1, r, g, b);
        }}
        fb_rect(vx + 3, vy + 3, 126, 11, 18, 16, 36);
        fb_text(vx + 6, vy + 5, "GX CLUT8 + 3D TORUS", 248, 224, 124, 1);
    }} else if (m == 1u) {{
        /* Mode 1: Clean-Room OPEN LOOK DeskSet Desktop: 4-Chart perfmeter + Live Unix Tracking Eyes! */
        hw_vgrad(vx, vy, vw, vh, 86, 102, 126, 62, 76, 98);
        /* Left Window: perfmeter strip charts */
        fb_rect(vx + 4, vy + 4, 114, 112, 226, 228, 232);
        fb_rect_outline(vx + 4, vy + 4, 114, 112, 34, 38, 48);
        fb_rect(vx + 5, vy + 5, 112, 10, 94, 76, 152);
        fb_text(vx + 10, vy + 7, "PERFMETER V8", 244, 240, 255, 1);
        const char *plbl[4] = {{ "CPU", "PKT", "PAG", "LD" }};
        const uint8_t pc[4][3] = {{ {{118,76,196}}, {{42,148,196}}, {{46,168,118}}, {{212,118,46}} }};
        for (int k = 0; k < 4; k++) {{
            int32_t cy = vy + 18 + k * 24;
            fb_text(vx + 8, cy + 5, plbl[k], 32, 36, 46, 1);
            fb_rect(vx + 30, cy, 82, 19, 24, 28, 36);
            fb_rect_outline(vx + 30, cy, 82, 19, 112, 118, 132);
            for (int t = 0; t < 32; t++) {{
                uint8_t v = g_perf_hist[k][(g_perf_pos + (uint32_t)t) & 31u];
                int32_t h = (v * 16) / 100;
                if (h < 1) h = 1;
                fb_rect(vx + 32 + t * 2, cy + 18 - h, 2, h, pc[k][0], pc[k][1], pc[k][2]);
            }}
        }}
        /* Right Window: Classic Unix Tracking Eyes following Arrows / cursor */
        fb_rect(vx + 122, vy + 4, 62, 68, 226, 228, 232);
        fb_rect_outline(vx + 122, vy + 4, 62, 68, 34, 38, 48);
        fb_rect(vx + 123, vy + 5, 60, 10, 94, 76, 152);
        fb_text(vx + 132, vy + 7, "XEYES", 244, 240, 255, 1);
        int32_t e1x = vx + 139, e2x = vx + 167, ecy = vy + 42;
        fb_circle(e1x, ecy, 11, 252, 252, 255, 1); fb_circle(e1x, ecy, 11, 28, 30, 38, 0);
        fb_circle(e2x, ecy, 11, 252, 252, 255, 1); fb_circle(e2x, ecy, 11, 28, 30, 38, 0);
        int32_t dx = (eye_x - 94) / 14, dy = (eye_y - 62) / 10;
        if (dx < -5) dx = -5; if (dx > 5) dx = 5;
        if (dy < -5) dy = -5; if (dy > 5) dy = 5;
        fb_circle(e1x + dx, ecy + dy, 4, 24, 26, 36, 1);
        fb_circle(e2x + dx, ecy + dy, 4, 24, 26, 36, 1);
        /* Cursor crosshair indicator window below eyes */
        fb_rect(vx + 122, vy + 76, 62, 40, 28, 32, 46);
        fb_rect_outline(vx + 122, vy + 76, 62, 40, 134, 114, 198);
        fb_text(vx + 126, vy + 82, "TYPE 4", 196, 182, 248, 1);
        fb_text(vx + 126, vy + 94, "CTRL=A", 136, 232, 196, 1);
        fb_text(vx + 126, vy + 104, "SUNOS", 242, 212, 112, 1);
    }} else {{
        /* Mode 2: Animated Circular SPARC V8 8-Window CWP Register Ring! */
        hw_vgrad(vx, vy, vw, vh, 14, 16, 28, 22, 20, 42);
        fb_text(vx + 6, vy + 5, "SPARC V8 8-WINDOW CWP RING", 216, 198, 255, 1);
        int32_t rcx = vx + 62, rcy = vy + 66;
        fb_circle(rcx, rcy, 44, 58, 52, 92, 0);
        fb_circle(rcx, rcy, 24, 58, 52, 92, 0);
        uint32_t active_w = ((g_frame_num >> 3) + (uint32_t)w_depth) & 7u;
        for (uint32_t w = 0u; w < 8u; w++) {{
            float ang = (float)w * 0.785398f;
            int32_t wx = rcx + (int32_t)(34.0f * fb_cosf(ang));
            int32_t wy = rcy + (int32_t)(34.0f * fb_sinf(ang));
            int is_cwp = (w == active_w);
            int is_in  = (w == ((active_w + 1u) & 7u));
            int is_out = (w == ((active_w + 7u) & 7u));
            uint8_t cr = is_cwp ? 255u : (is_in ? 96u : (is_out ? 196u : 52u));
            uint8_t cg = is_cwp ? 198u : (is_in ? 236u : (is_out ? 126u : 54u));
            uint8_t cb = is_cwp ? 72u  : (is_in ? 184u : (is_out ? 255u : 82u));
            fb_circle(wx, wy, is_cwp ? 8 : 6, cr, cg, cb, 1);
            int lit_w = is_cwp || is_in || is_out;
            fb_num(wx - 2, wy - 3, (int32_t)w, lit_w ? 16 : 204, lit_w ? 16 : 200, lit_w ? 24 : 238, 1);
        }}
        fb_text(rcx - 10, rcy - 4, "CWP", 255, 224, 112, 1);
        fb_text(vx + 114, vy + 24, "GOLD: LOCAL", 255, 206, 86, 1);
        fb_text(vx + 114, vy + 36, "MINT: %I0-7", 104, 238, 186, 1);
        fb_text(vx + 114, vy + 48, "VIOL: %O0-7", 198, 134, 255, 1);
        fb_text(vx + 114, vy + 64, "SAVE/REST:", 164, 182, 208, 1);
        fb_num(vx + 114, vy + 76, (int32_t)(sp74_window_hops & 0x7FFFFFFFu), 124, 242, 255, 1);
        fb_text(vx + 114, vy + 92, "DELAY SLOT:", 164, 182, 208, 1);
        fb_text(vx + 114, vy + 102, "EXACT + ANN", 130, 245, 175, 1);
    }}

    /* Platinum-Grey SPARCstation Pizza-Box Front Bezel: Floppy Slot + Green Power LED + Sun Badge */
    fb_rect(10, 151, 188, 20, 158, 162, 172);
    fb_rect_outline(10, 151, 188, 20, 88, 92, 106);
    sp_draw_sun_diamond(22, 161);
    fb_text(34, 158, "SPARCSTATION", 46, 36, 86, 1);
    /* Recessed 3.5-inch Floppy Slot */
    fb_rect(114, 158, 52, 4, 26, 28, 36);
    fb_rect(146, 164, 14, 3, 122, 126, 136);
    p74_led(182, 161, 2, 72, 248, 136, 1);

    /* Right Panel: Lifted Sun SPARC V8 Live Hardware Proof (x=212..315) */
    hw_brushed_panel(212, 17, 104, 158, 22, 20, 34, 114, 92, 176);
    hw_text_sh(217, 22, "SPARC V8 LIVE", 206, 178, 255, 1);
    fb_rect(216, 31, 96, 1, 112, 92, 172);
    fb_text(217, 35, "BIG-ENDIAN V8", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "CWP:", 164, 172, 204, 1);    fb_num(243, 68, (int32_t)g_cpu.cwp, 255, 224, 112, 1);
    fb_text(259, 68, "DEPTH:", 164, 172, 204, 1);  fb_num(297, 68, w_depth, 124, 245, 184, 1);
    fb_text(217, 80, "HOPS:", 164, 172, 204, 1);   fb_num(251, 80, (int32_t)(sp74_window_hops & 0xFFFFFu), 124, 232, 255, 1);
    fb_text(217, 92, "GX SEG:", 164, 172, 204, 1); fb_num(261, 92, seg_cnt, 255, 212, 112, 1);
    fb_text(217, 104, "Y:$", 164, 172, 204, 1);    hw_hex4(235, 104, (uint32_t)g_cpu.y, 220, 228, 244);
    fb_text(267, 104, "CC:$", 164, 172, 204, 1);   hw_hex2(291, 104, (uint32_t)g_cpu.icc, 220, 228, 244);
    fb_text(217, 116, "YAW:", 164, 172, 204, 1);   fb_num(245, 116, yaw, 198, 178, 255, 1);
    fb_text(217, 132, "ARROWS: STEER", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: JULIA", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: SUN MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 SUNOS ROM", 128, 238, 184, 1);

    /* Warm Sun am7930 Workstation Synth & Chime (44.1 kHz stereo, smooth glides, zero seam) */
    static const float SUN_ARP[8][2] = {{
        {{261.63f, 392.00f}}, {{293.66f, 440.00f}}, {{329.63f, 493.88f}}, {{392.00f, 587.33f}},
        {{329.63f, 523.25f}}, {{293.66f, 440.00f}}, {{246.94f, 392.00f}}, {{261.63f, 392.00f}}
    }};
    float f0 = SUN_ARP[a_step][0] * (m == 2u ? 1.122f : 1.0f);
    float f1 = SUN_ARP[a_step][1] * (m == 1u ? 0.75f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_sp_fcur[0] += (f0 - g_sp_fcur[0]) * 0.0028f;
        g_sp_fcur[1] += (f1 - g_sp_fcur[1]) * 0.0028f;
        if (burst >= 26) {{
            g_sp_chime += 0.008f;
            if (g_sp_chime > 1.0f) g_sp_chime = 1.0f;
        }} else {{
            g_sp_chime *= 0.99982f;
        }}
        g_sp_ph[0] += g_sp_fcur[0] / 44100.0f; if (g_sp_ph[0] >= 1.0f) g_sp_ph[0] -= 1.0f;
        g_sp_ph[1] += g_sp_fcur[1] / 44100.0f; if (g_sp_ph[1] >= 1.0f) g_sp_ph[1] -= 1.0f;
        g_sp_ph[2] += (g_sp_fcur[1] * 1.5f) / 44100.0f; if (g_sp_ph[2] >= 1.0f) g_sp_ph[2] -= 1.0f;
        float v0 = fb_sinf(g_sp_ph[0] * 6.2831853f) * 0.072f;
        float v1 = fb_sinf(g_sp_ph[1] * 6.2831853f) * 0.056f;
        float ch = fb_sinf(g_sp_ph[2] * 6.2831853f) * (0.048f * g_sp_chime);
        dsp_write_sample(i, v0 + v1 * 0.88f + ch, v0 * 0.88f + v1 + ch * 0.85f, 0.30f, 0.32f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n" + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        assert "\u2014" not in full_c and "\u2013" not in full_c, "Dash found in Sun SPARCstation C"
        sz, gz_sz, sha = compile_wave1_with_upstream("sun_sparcstation_gx_v8", full_c, Path(out_wasm), td, "p74_sun_sparc")
        return {
            "key": "sun_sparcstation_gx_v8",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room Sun SPARC V8 32-bit BE ELF32 ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "1989 Sun SPARCstation 1 / 20 (32-Bit Big-Endian SPARC V8 + GX & OPEN LOOK)",
            "desc": (
                f"Bare-metal clean-room 32-bit big-endian Sun SPARC V8 ELF32 ({res.insn_count} SPARC V8 "
                f"instructions with hardware SAVE/RESTORE register windows and exact branch delay slots, "
                f"{res.block_count} basic blocks, 0 unsupported, zero SunOS/OpenBoot ROM) lifted strictly "
                f"via lift_sparc_driver with O(1) LUT trampoline dispatch into zero-import WebAssembly."
            ),
            "history": (
                "Introduced by Sun Microsystems in April 1989 in a compact platinum-grey pizza-box enclosure, "
                "the SPARCstation 1 popularized the open 32-bit big-endian SPARC RISC ISA with circular "
                "register windows, SBus expansion, and GX 2D/3D hardware acceleration. SPARCstations anchored "
                "1990s Unix networking, academic research labs, and the early Internet backbone."
            ),
            "instructions": (
                "Use Arrow keys or WASD to steer the 3D GX torus and the live OPEN LOOK tracking eyes, press Space "
                "to cycle Julia fractal presets and trigger a GX blit burst, or press keys 1-3 (or click below) to "
                "switch Sun GX 3D + Julia, OPEN LOOK perfmeter, and the animated SPARC V8 CWP Register Window Ring."
            ),
            "runLabel": "Boot Sun SPARCstation V8",
            "pulseLabel": "Cycle Julia / GX Burst (Space)",
            "modelButtons": ["Sun GX 3D + Julia", "OPEN LOOK perfmeter", "SPARC V8 Reg Windows"],
            "modelTags": ["SUN SPARCSTATION (GX 3D + JULIA)", "SUN SPARCSTATION (OPEN LOOK)", "SUN SPARC V8 (CWP REG WINDOWS)"],
            "credit": "JANUS-AOT Clean-Room Implementation (1989 Sun SPARCstation SPARC V8)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "SUN SPARCSTATION (SPARC V8)",
            "gpuTag": "Sun GX CLUT8 + CWP Reg Windows",
            "audioTag": "Sun am7930 Synth 44.1 kHz",
            "defaultInput": "SPARC_GX",
            "inputLabel": "Arrows/WASD steer 3D torus & xeyes, Space cycles Julia preset, keys 1-3 switch GX / OPEN LOOK / CWP Ring",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


PASS74_WORKSTATION_BUILDERS = [
    ("mips_be_sgi_indy_iris_gl.wasm", build_sgi_indy_iris_gl_wasm),
    ("m68k_nextcube_dps_dsp56k.wasm", build_nextcube_dps_dsp56k_wasm),
    ("sparc_sun_sparcstation_gx.wasm", build_sun_sparcstation_gx_wasm),
]


def build_all_pass74_workstations(out_dir: str | Path) -> List[dict]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    results = []
    for fname, builder in PASS74_WORKSTATION_BUILDERS:
        results.append(builder(out / fname))
    return results
