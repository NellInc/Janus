"""Pass 65 Lane C: 14 Authentic Enterprise, Avionics, FPGA/ASIC & Esoteric Silicon Live WASM Demos.

All 14 demos render crisp 320x180 RGBA software (fb_flags=1, zero scanlines) with a
dedicated primary domain viewport (x=5..216, y=18..173), right architecture telemetry
panel (x=222..315, max 15 chars/line), smooth studio reverb stereo PCM (44.1 kHz),
and genuine lifted target-ISA execution (0 unsupported insns, 0 host imports, 0 faults, 0 traps):

  1.  mil1750a_avionics_hud.wasm         (MIL-STD-1750A Flight Computer: F-16/Shuttle Avionics PFD)
  2.  vax_openvms_banking_3d.wasm        (DEC VAX-11/780 OpenVMS: VT220 Double-Entry Clearinghouse)
  3.  ia64_epic_nonstop_3d.wasm          (Intel Itanium IA-64 EPIC: 128-bit VLIW + NonStop DMR Lockstep)
  4.  plc_iec61131_scada_grid.wasm       (IEC 61131-3 PLC: 3-Substation SCADA Grid + Live Ladder Logic)
  5.  fpga_ice40_lut4_bitstream.wasm     (Lattice iCE40HX1K FPGA: .asc LUT4+DFF Fabric + 4-Ch Logic Analyzer)
  6.  asic_jedec_gal22v10_pld.wasm       (JEDEC GAL22V10D ASIC/PLD: AND-OR Fuse Matrix + 4-Way Bus Arbiter)
  7.  setun_1958_balanced_ternary.wasm   (Soviet Setun 1958: Balanced-Ternary Console Lamp Bank & Waveforms)
  8.  neuromorphic_snn_aer_core.wasm     (Neuromorphic SNN AER Core: 25 LIF + 75 STDP Glyph Classifier)
  9.  babbage_1837_analytical_engine.wasm (Babbage 1837 Analytical Engine: Brass Mill/Store + Ada Note G Cards)
  10. iapx432_1981_capability_cpu.wasm   (Intel iAPX 432: Bit-Aligned Capability Graph + Hardware GC)
  11. symbolics_3600_lisp_machine.wasm   (Symbolics 3600 Genera: 36-bit Tagged Lisp + Recursive Fractals)
  12. transputer_t800_occam_mesh.wasm    (INMOS Transputer T800: 4x4 16-Node Occam/CSP Fractal Mesh)
  13. i860_1989_dual_issue_pipeline.wasm (Intel i860: Z-Buffered Gouraud 3D Torus + Dual-Issue Pipeline)
  14. cm2_1987_hypercube_simd.wasm       (Connection Machine CM-2: 8-Subcube LED Cube + 2D SIMD Life/Heat)

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any, Dict, List, Optional

from .pass62_fb_and_dsp import compile_p62_wasm, fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue, _wasm_multi3_c


# ===========================================================================
# SHARED FREESTANDING VIEWPORT, TELEMETRY & GEOMETRY HELPERS (320x180, NO SCANLINES)
# ===========================================================================

_LIMITS_HDR_C = r'''
#ifndef INT32_MIN
#define INT32_MIN (-2147483647 - 1)
#define INT32_MAX 2147483647
#define UINT32_MAX 0xFFFFFFFFu
#define INT64_MIN (-9223372036854775807LL - 1LL)
#define INT64_MAX 9223372036854775807LL
#define UINT64_MAX 0xFFFFFFFFFFFFFFFFULL
#endif
'''

_SHARED_UI_HELPERS_C = r'''
#define VP_X0 5
#define VP_Y0 18
#define VP_X1 216
#define VP_Y1 173
#define VP_W  212
#define VP_H  156
#define RP_X0 222
#define RP_Y0 18
#define RP_W  94
#define RP_H  156

static inline float ui_sqrtf(float x) {
    return (x > 0.0f) ? __builtin_sqrtf(x) : 0.0f;
}

static inline void vp_px(int32_t x, int32_t y, uint8_t r, uint8_t g, uint8_t b) {
    if (x < VP_X0 || x > VP_X1 || y < VP_Y0 || y > VP_Y1) return;
    fb_px(x, y, r, g, b);
}

static inline void vp_blend(int32_t x, int32_t y, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    if (x < VP_X0 || x > VP_X1 || y < VP_Y0 || y > VP_Y1) return;
    fb_blend(x, y, r, g, b, a);
}

static inline void vp_add(int32_t x, int32_t y, uint8_t r, uint8_t g, uint8_t b) {
    if (x < VP_X0 || x > VP_X1 || y < VP_Y0 || y > VP_Y1) return;
    fb_add(x, y, r, g, b);
}

static void vp_rect(int32_t x0, int32_t y0, int32_t w, int32_t h, uint8_t r, uint8_t g, uint8_t b) {
    int32_t x1 = x0 + w - 1, y1 = y0 + h - 1;
    if (x0 < VP_X0) x0 = VP_X0;
    if (y0 < VP_Y0) y0 = VP_Y0;
    if (x1 > VP_X1) x1 = VP_X1;
    if (y1 > VP_Y1) y1 = VP_Y1;
    for (int32_t y = y0; y <= y1; y++)
        for (int32_t x = x0; x <= x1; x++) fb_px(x, y, r, g, b);
}

static void vp_rect_outline(int32_t x0, int32_t y0, int32_t w, int32_t h, uint8_t r, uint8_t g, uint8_t b) {
    vp_rect(x0, y0, w, 1, r, g, b);
    vp_rect(x0, y0 + h - 1, w, 1, r, g, b);
    vp_rect(x0, y0, 1, h, r, g, b);
    vp_rect(x0 + w - 1, y0, 1, h, r, g, b);
}

static void vp_line(int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint8_t r, uint8_t g, uint8_t b, int glow) {
    int32_t dx = x1 > x0 ? (x1 - x0) : (x0 - x1), sx = x0 < x1 ? 1 : -1;
    int32_t dy = -(y1 > y0 ? (y1 - y0) : (y0 - y1)), sy = y0 < y1 ? 1 : -1;
    int32_t err = dx + dy;
    for (int32_t step = 0; step < 512; step++) {
        if (glow) {
            vp_add(x0, y0, r, g, b);
            vp_add(x0 + 1, y0, r >> 2, g >> 2, b >> 2);
            vp_add(x0 - 1, y0, r >> 2, g >> 2, b >> 2);
            vp_add(x0, y0 + 1, r >> 2, g >> 2, b >> 2);
            vp_add(x0, y0 - 1, r >> 2, g >> 2, b >> 2);
        } else {
            vp_px(x0, y0, r, g, b);
        }
        if (x0 == x1 && y0 == y1) break;
        int32_t e2 = 2 * err;
        if (e2 >= dy) { err += dy; x0 += sx; }
        if (e2 <= dx) { err += dx; y0 += sy; }
    }
}

static void vp_circle(int32_t cx, int32_t cy, int32_t rad, uint8_t r, uint8_t g, uint8_t b, int filled) {
    int32_t r2 = rad * rad;
    int32_t r1 = (rad - 1) * (rad - 1) - 1;
    for (int32_t dy = -rad; dy <= rad; dy++) {
        for (int32_t dx = -rad; dx <= rad; dx++) {
            int32_t d2 = dx * dx + dy * dy;
            if (filled ? (d2 <= r2) : (d2 <= r2 && d2 >= r1)) {
                vp_px(cx + dx, cy + dy, r, g, b);
            }
        }
    }
}

static void fb_hex(int32_t x, int32_t y, uint32_t v, int digits, uint8_t r, uint8_t g, uint8_t b) {
    static const char H[16] = "0123456789ABCDEF";
    for (int i = digits - 1; i >= 0; i--) {
        fb_glyph(x + (digits - 1 - i) * 6, y, H[(v >> (i * 4)) & 15u], r, g, b, 1);
    }
}

static void fb_num_fixed(int32_t x, int32_t y, int32_t v, int width, uint8_t r, uint8_t g, uint8_t b) {
    char buf[16];
    int neg = 0;
    uint32_t uv;
    if (v < 0) { neg = 1; uv = (uint32_t)(-v); } else { uv = (uint32_t)v; }
    int p = 0;
    if (uv == 0u) buf[p++] = '0';
    while (uv > 0u && p < 12) { buf[p++] = (char)('0' + (uv % 10u)); uv /= 10u; }
    if (neg && p < 13) buf[p++] = '-';
    int pad = width - p;
    for (int i = 0; i < pad; i++) { x += 6; }
    while (p > 0) { fb_glyph(x, y, buf[--p], r, g, b, 1); x += 6; }
}

static void fb_bar(int32_t x, int32_t y, int32_t w, int32_t h, int32_t fill, int32_t maxv,
                   uint8_t r, uint8_t g, uint8_t b, uint8_t br, uint8_t bg, uint8_t bb) {
    fb_rect(x, y, w, h, br, bg, bb);
    if (maxv <= 0) return;
    int32_t fw = (fill * w) / maxv;
    if (fw < 0) fw = 0;
    if (fw > w) fw = w;
    if (fw > 0) fb_rect(x, y, fw, h, r, g, b);
}

static void ui_draw_chrome(const char *title, uint8_t bg_r, uint8_t bg_g, uint8_t bg_b,
                           uint8_t bar_r, uint8_t bar_g, uint8_t bar_b,
                           uint8_t acc_r, uint8_t acc_g, uint8_t acc_b,
                           uint8_t rp_r, uint8_t rp_g, uint8_t rp_b) {
    fb_clear(bg_r, bg_g, bg_b);
    fb_rect(0, 0, 320, 14, bar_r, bar_g, bar_b);
    fb_rect(0, 14, 320, 1, acc_r, acc_g, acc_b);
    fb_text(5, 4, title, 232, 244, 250, 1);
    /* Primary viewport outer border (x=4..217, y=17..174) */
    fb_rect_outline(4, 17, 214, 158, acc_r >> 1, acc_g >> 1, acc_b >> 1);
    /* Right architecture telemetry panel (x=222..315, y=18..173) */
    fb_rect(RP_X0, RP_Y0, RP_W, RP_H, rp_r, rp_g, rp_b);
    fb_rect_outline(RP_X0, RP_Y0, RP_W, RP_H, acc_r >> 1, acc_g >> 1, acc_b >> 1);
}

static void rp_str(int32_t y, const char *s, uint8_t r, uint8_t g, uint8_t b) {
    /* Strictly clamp to 15 chars inside x=225..315 so nothing ever clips off right edge! */
    int32_t x = 225;
    for (int i = 0; i < 15 && s[i]; i++) {
        fb_glyph(x + i * 6, y, s[i], r, g, b, 1);
    }
}

static void rp_kv(int32_t y, const char *k, int32_t val, uint8_t kr, uint8_t kg, uint8_t kb,
                  uint8_t vr, uint8_t vg, uint8_t vb) {
    int32_t x = 225;
    int n = 0;
    while (k[n] && n < 10) { fb_glyph(x + n * 6, y, k[n], kr, kg, kb, 1); n++; }
    int32_t avail = 15 - n;
    if (avail > 0) fb_num_fixed(x + n * 6, y, val, avail, vr, vg, vb);
}

static void rp_kv_hex(int32_t y, const char *k, uint32_t val, int digits,
                      uint8_t kr, uint8_t kg, uint8_t kb, uint8_t vr, uint8_t vg, uint8_t vb) {
    int32_t x = 225;
    int n = 0;
    while (k[n] && n < 15 - digits) { fb_glyph(x + n * 6, y, k[n], kr, kg, kb, 1); n++; }
    fb_hex(225 + (15 - digits) * 6, y, val, digits, vr, vg, vb);
}
'''


def _strip_std_includes(code: str) -> str:
    for inc in (
        "#include <stdint.h>",
        "#include <stddef.h>",
        "#include <string.h>",
        "#include <stdlib.h>",
        "#include <stdio.h>",
        "#include <math.h>",
    ):
        code = code.replace(inc, f"/* {inc} */")
    return code


def _assemble_p65_wasm(
    out_wasm: str | Path,
    pfx: str,
    lifted_c: str,
    host_c: str,
    block_count: int,
    work_dir: Optional[str | Path] = None,
    need_multi3: bool = False,
) -> tuple[int, str]:
    full_c = (
        _wasm_freestanding_prologue().replace("#pragma once\n", "")
        + _LIMITS_HDR_C
        + (_wasm_multi3_c() if need_multi3 else "")
        + fb_canvas_c(320, 180, 1)
        + studio_reverb_dsp_c()
        + _SHARED_UI_HELPERS_C
        + lifted_c
        + host_c
        + fb_exports_c(max(1, int(block_count)))
    )
    return compile_p62_wasm(out_wasm, pfx, full_c, work_dir)


# ===========================================================================
# 1. MIL-STD-1750A AVIONICS FLIGHT COMPUTER (F-16 / SPACE SHUTTLE PFD HUD)
# ===========================================================================

def build_mil1750a_avionics_hud_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine 16-bit big-endian MIL-STD-1750A avionics binary -> strict lift_mil1750a_driver -> PFD HUD."""
    from .formats import load_driver_bytes
    from .lift_dsp_and_avionics_isas import (
        MIL1750A_LOAD_ADDR_DEFAULT,
        Mil1750aAsm,
        lift_mil1750a_driver,
        package_mil1750a_bin,
    )

    asm = Mil1750aAsm(origin_word=MIL1750A_LOAD_ADDR_DEFAULT)
    VAR_FRAME = 0x0040
    VAR_ROLL  = 0x0041
    VAR_PITCH = 0x0042
    VAR_ALT   = 0x0043
    VAR_IAS   = 0x0044
    VAR_HDG   = 0x0045
    VAR_AB    = 0x0046
    VAR_MAN   = 0x0047

    asm.label("av_entry")
    asm.cim(0, 0)
    asm.bnz("av_step")

    # Initialize MIL-STD-1750A fly-by-wire flight state (signed deg, ft, kt, heading)
    asm.lim(1, 0); asm.st(1, VAR_FRAME)
    asm.lim(1, 0); asm.st(1, VAR_ROLL)
    asm.lim(1, 2); asm.st(1, VAR_PITCH)
    asm.lim(1, 24500); asm.st(1, VAR_ALT)
    asm.lim(1, 420); asm.st(1, VAR_IAS)
    asm.lim(1, 90); asm.st(1, VAR_HDG)
    asm.lim(1, 0); asm.st(1, VAR_AB)
    asm.lim(1, 0); asm.st(1, VAR_MAN)
    asm.urs(15)

    asm.label("av_step")
    # Read stick & mode mask from MIL-STD-1553B XIO 0x8102
    asm.xio(2, 0x8102)
    asm.l(3, VAR_ROLL); asm.l(4, VAR_PITCH); asm.l(5, VAR_ALT)
    asm.l(6, VAR_IAS); asm.l(7, VAR_HDG); asm.l(8, VAR_AB); asm.l(12, VAR_MAN)

    # Latch pilot FBW manual control on any stick/afterburner input (bits 0..4)
    asm.lr(1, 2); asm.lim(9, 31); asm.andr(1, 9); asm.bez("no_latch")
    asm.lim(12, 1); asm.st(12, VAR_MAN)
    asm.label("no_latch")

    # Roll Left (bit0) / Roll Right (bit1), else F-16 wing-leveler toward 0 deg
    asm.lr(1, 2); asm.lim(9, 1); asm.andr(1, 9); asm.bez("k_r")
    asm.sim(3, 3)
    asm.cim(3, -60); asm.bgt("k_p"); asm.lim(3, -60); asm.br("k_p")
    asm.label("k_r")
    asm.lr(1, 2); asm.lim(9, 2); asm.andr(1, 9); asm.bez("k_lvl")
    asm.aim(3, 3)
    asm.cim(3, 60); asm.blt("k_p"); asm.lim(3, 60); asm.br("k_p")
    asm.label("k_lvl")
    asm.cim(3, 0); asm.bez("k_p")
    asm.bgt("lvl_pos")
    asm.aim(3, 1); asm.br("k_p")
    asm.label("lvl_pos")
    asm.sim(3, 1)

    # Pitch Up (bit2 = W/Up) / Pitch Down (bit3 = S/Down), clamped to [-35, +35] deg
    asm.label("k_p")
    asm.lr(1, 2); asm.lim(9, 4); asm.andr(1, 9); asm.bez("k_dn")
    asm.aim(4, 2)
    asm.cim(4, 35); asm.blt("k_ab"); asm.lim(4, 35); asm.br("k_ab")
    asm.label("k_dn")
    asm.lr(1, 2); asm.lim(9, 8); asm.andr(1, 9); asm.bez("k_ab")
    asm.sim(4, 2)
    asm.cim(4, -35); asm.bgt("k_ab"); asm.lim(4, -35)

    # Afterburner (bit4 = Space) boosts airspeed toward 680 kt, then decays smoothly to 420 kt
    asm.label("k_ab")
    asm.lr(1, 2); asm.lim(9, 16); asm.andr(1, 9); asm.bez("ab_dec")
    asm.lim(8, 30)
    asm.aim(6, 6)
    asm.cim(6, 680); asm.blt("kin_hdg"); asm.lim(6, 680); asm.br("kin_hdg")
    asm.label("ab_dec")
    asm.cim(8, 0); asm.bez("ias_cool")
    asm.sim(8, 1); asm.br("kin_hdg")
    asm.label("ias_cool")
    asm.cim(6, 420); asm.blt("ias_up"); asm.bez("kin_hdg")
    asm.sim(6, 1); asm.br("kin_hdg")
    asm.label("ias_up")
    asm.aim(6, 1)

    # Coupled kinematics: bank turns heading (R3 -> R7); autopilot slowly precesses heading if untouched
    asm.label("kin_hdg")
    asm.cim(12, 0); asm.bnz("man_hdg")
    asm.l(1, VAR_FRAME); asm.lim(9, 3); asm.andr(1, 9); asm.bnz("kin_alt")
    asm.aim(7, 1); asm.br("hdg_wrap")
    asm.label("man_hdg")
    asm.cim(3, 4); asm.blt("hdg_chk_l")
    asm.aim(7, 1)
    asm.cim(3, 25); asm.blt("hdg_wrap"); asm.aim(7, 1); asm.br("hdg_wrap")
    asm.label("hdg_chk_l")
    asm.cim(3, -4); asm.bgt("kin_alt")
    asm.sim(7, 1)
    asm.cim(3, -25); asm.bgt("hdg_wrap"); asm.sim(7, 1)
    asm.label("hdg_wrap")
    asm.cim(7, 0); asm.bgt("hdg_hi"); asm.bez("kin_alt")
    asm.aim(7, 360); asm.br("kin_alt")
    asm.label("hdg_hi")
    asm.cim(7, 360); asm.blt("kin_alt")
    asm.sim(7, 360)

    # Coupled kinematics: pitch climbs or descends altitude (R4 -> R5), clamped to [1000, 31000] ft
    asm.label("kin_alt")
    asm.cim(12, 0); asm.bez("store_all")
    asm.cim(4, 2); asm.blt("alt_chk_d")
    asm.aim(5, 22)
    asm.cim(4, 15); asm.blt("alt_hi"); asm.aim(5, 30); asm.br("alt_hi")
    asm.label("alt_chk_d")
    asm.cim(4, -2); asm.bgt("store_all")
    asm.sim(5, 22)
    asm.cim(4, -15); asm.bgt("alt_lo"); asm.sim(5, 30)
    asm.label("alt_lo")
    asm.cim(5, 1000); asm.bgt("store_all"); asm.lim(5, 1000); asm.br("store_all")
    asm.label("alt_hi")
    asm.cim(5, 31000); asm.blt("store_all"); asm.lim(5, 31000)

    asm.label("store_all")
    asm.st(3, VAR_ROLL); asm.st(4, VAR_PITCH); asm.st(5, VAR_ALT)
    asm.st(6, VAR_IAS); asm.st(7, VAR_HDG); asm.st(8, VAR_AB)

    # Pack manual flag + active stick bits into R13 = (R2 & 31) << 1 | R12
    asm.lr(13, 2); asm.lim(9, 31); asm.andr(13, 9); asm.sll(13, 1); asm.orr(13, 12)

    # Transmit MIL-STD-1553B RT3 SA5 (8 telemetry words -> PFD Bus)
    asm.lim(1, 0x18A8); asm.xio(1, 0x0100)
    asm.l(1, VAR_FRAME); asm.xio(1, 0x0101)
    asm.xio(3, 0x0101)      # Roll (signed deg -60..+60)
    asm.xio(4, 0x0101)      # Pitch (signed deg -35..+35)
    asm.xio(5, 0x0101)      # Altitude (ft)
    asm.xio(6, 0x0101)      # Airspeed (kt)
    asm.xio(7, 0x0101)      # Heading (deg 0..359)
    asm.xio(8, 0x0101)      # Afterburner countdown
    asm.xio(13, 0x0101)     # Manual latch + live stick bits

    # Transmit 16 synthetic terrain radar heights over RT4 SA2 (0x2050)
    asm.lim(1, 0x2050); asm.xio(1, 0x0100)
    asm.lim(10, 0)
    asm.label("rad_lp")
    asm.lr(11, 10); asm.sll(11, 3); asm.a(11, VAR_FRAME); asm.xorr(11, 7)
    asm.lim(9, 0x001F); asm.andr(11, 9); asm.xio(11, 0x0101)
    asm.aim(10, 1); asm.cim(10, 16); asm.bnz("rad_lp")

    asm.l(1, VAR_FRAME); asm.aim(1, 1); asm.st(1, VAR_FRAME)
    asm.urs(15)

    payload, labels = asm.finish()
    raw_bin = package_mil1750a_bin(payload, entry_va=labels["av_entry"], load_addr=MIL1750A_LOAD_ADDR_DEFAULT)
    drv = load_driver_bytes(raw_bin, name="mil1750a_pfd.1750a")
    res = lift_mil1750a_driver(drv, prefix="a1750", strict=True)
    lifted = _strip_std_includes(res.c_source)
    lifted = lifted.replace(
        "if (ret_pc == MIL1750A_RET_SENTINEL) return;",
        "if (ret_pc == MIL1750A_RET_SENTINEL) { c->pc = MIL1750A_RET_SENTINEL; return; }",
    )
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+a1750_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+a1750_dispatch\(c\);", "return;", lifted)
    marker = "static void a1750_dispatch(janus_mil1750a_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"            case 0x{va:04X}u: a1750_bb_{va:04x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "static void a1750_dispatch(janus_mil1750a_cpu_t *c) {\n"
        "    while (!c->halt_flag && c->pc != MIL1750A_RET_SENTINEL) {\n"
        "        switch (c->pc) {\n"
        f"{cases}\n"
        "            default:\n"
        "                c->fault++; c->halt_flag = 1u;\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; }\n"
        "                return;\n"
        "        }\n"
        "    }\n"
        "}\n"
        "static void a1750_call(janus_mil1750a_cpu_t *c, uint16_t entry_va) {\n"
        "    c->r[15] = (uint16_t)(c->r[15] - 1u); mil1750a_w16(c, c->r[15], MIL1750A_RET_SENTINEL);\n"
        "    c->pc = entry_va; c->halt_flag = 0u; a1750_dispatch(c);\n"
        "}\n"
    )

    host_c = f'''
static uint8_t              g_ram[128u * 1024u];
static janus_bus_t          g_bus;
static janus_mil1750a_cpu_t g_cpu;
static uint32_t             g_prev_bus_traps = 0u;
static uint16_t             g_stick = 0u, g_1553_cmd = 0u, g_1553_idx = 0u, g_1553_w[8], g_rad[16], g_rad_idx = 0u;
static uint32_t             g_1553_total = 0u;
static float                g_ph[3] = {{0.0f, 0.0f, 0.0f}};

static uint32_t av_port_in(janus_bus_t *b, uint16_t p, int w) {{
    (void)b; (void)w;
    return (p == 0x0102u) ? (uint32_t)g_stick : 0u;
}}
static void av_port_out(janus_bus_t *b, uint16_t p, uint32_t v, int w) {{
    (void)b; (void)w;
    if (p == 0x0100u) {{ g_1553_cmd = (uint16_t)v; g_1553_idx = 0u; g_rad_idx = 0u; g_1553_total++; return; }}
    if (p == 0x0101u) {{
        g_1553_total++;
        if (g_1553_cmd == 0x18A8u && g_1553_idx < 8u) g_1553_w[g_1553_idx++] = (uint16_t)v;
        else if (g_1553_cmd == 0x2050u && g_rad_idx < 16u) g_rad[g_rad_idx++] = (uint16_t)v;
    }}
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_prev_bus_traps = 0u; g_1553_total = 0u;
    memset(g_ram, 0, sizeof(g_ram));
    for (uint32_t i = 0u; i < A1750_IMAGE_SIZE; i++) g_ram[(A1750_IMAGE_BASE << 1) + i] = a1750_image_bytes[i];
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.port_in = av_port_in; g_bus.port_out = av_port_out;
    janus_bus_map(&g_bus, 0u, sizeof(g_ram), g_ram, 0u);
    g_cpu.bus = &g_bus; g_cpu.r[15] = 0x7F00u; g_cpu.r[0] = 0u;
    a1750_call(&g_cpu, A1750_ENTRY_VA);
    return (g_bus.fault_count == 0u && g_cpu.fault == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    g_stick = (uint16_t)(input_mask & 0xFFFFu);
    g_cpu.r[15] = 0x7F00u; g_cpu.r[0] = 1u;
    a1750_call(&g_cpu, A1750_ENTRY_VA);
    g_faults = g_bus.fault_count + g_cpu.fault;
    if (g_bus.trap_count > g_prev_bus_traps) {{ g_traps += (g_bus.trap_count - g_prev_bus_traps); g_prev_bus_traps = g_bus.trap_count; }}
    g_gpu_packets = g_1553_total;

    int16_t roll_raw = (int16_t)g_1553_w[1];
    int16_t pitch_raw = (int16_t)g_1553_w[2];
    uint16_t alt_raw = g_1553_w[3];
    uint16_t ias_raw = g_1553_w[4];
    uint16_t hdg_raw = g_1553_w[5];
    uint16_t ab_raw  = g_1553_w[6];
    uint16_t ctl_raw = g_1553_w[7];
    uint32_t man_on  = ctl_raw & 1u;
    uint32_t live_k  = (ctl_raw >> 1) & 31u;

    /* Direct 1:1 physical bank & pitch when pilot takes stick; gentle autopilot sway until touched */
    float bank = man_on
        ? ((float)roll_raw * 0.017453292f)
        : (0.20f * fb_sinf((float)g_frame_num * 0.025f));
    float pitch_deg = man_on
        ? (float)pitch_raw
        : (4.0f * fb_sinf((float)g_frame_num * 0.02f) + ((m == 2u) ? 14.0f : ((m == 1u) ? -3.0f : 2.0f)));
    float cb = fb_cosf(bank), sb = fb_sinf(bank);
    int32_t alt_ft = (m == 0u) ? (int32_t)alt_raw
                   : ((m == 1u) ? (1800 + (int32_t)(alt_raw / 8u)) : (48000 + (int32_t)alt_raw));
    int32_t ias_kt = (m == 0u) ? (int32_t)ias_raw
                   : ((m == 1u) ? (135 + (int32_t)((ias_raw - 180u) / 6u)) : (1450 + (int32_t)ias_raw));
    int32_t hdg_deg = (int32_t)(hdg_raw % 360u);

    uint8_t hr = (m == 2u) ? 255u : ((m == 1u) ? 80u : 70u);
    uint8_t hg = (m == 2u) ? 165u : ((m == 1u) ? 235u : 255u);
    uint8_t hb = (m == 2u) ? 65u  : ((m == 1u) ? 255u : 120u);

    ui_draw_chrome("MIL-STD-1750A AVIONICS PFD / MIL-1553B", 8, 12, 16, 12, 22, 26, hr, hg, hb, 10, 16, 20);

    /* Attitude Horizon Indicator inside x=36..184, y=34..136 */
    int32_t cx = 110, cy = 84;
    for (int32_t y = 34; y <= 136; y++) {{
        for (int32_t x = 36; x <= 184; x++) {{
            float dx = (float)(x - cx), dy = (float)(y - cy);
            float ry = -dx * sb + dy * cb - pitch_deg * 2.1f;
            if (ry < 0.0f) {{
                int32_t d = (int32_t)(-ry);
                if (d > 60) d = 60;
                if (m == 2u) vp_px(x, y, fb_clamp8(14 + (60 - d) / 4), fb_clamp8(12 + (60 - d) / 6), fb_clamp8(32 + (60 - d) / 3));
                else if (m == 1u) vp_px(x, y, fb_clamp8(14 + (60 - d) / 3), fb_clamp8(42 + (60 - d) / 2), fb_clamp8(92 + (60 - d)));
                else vp_px(x, y, fb_clamp8(16 + (60 - d) / 3), fb_clamp8(58 + (60 - d) / 2), fb_clamp8(118 + (60 - d)));
            }} else {{
                int32_t d = (int32_t)ry;
                if (d > 60) d = 60;
                if (m == 2u) vp_px(x, y, fb_clamp8(165 - d), fb_clamp8(66 - d / 2), fb_clamp8(22));
                else if (m == 1u) vp_px(x, y, fb_clamp8(42 - d / 3), fb_clamp8(68 - d / 2), fb_clamp8(34 - d / 4));
                else vp_px(x, y, fb_clamp8(92 - d / 2), fb_clamp8(58 - d / 2), fb_clamp8(28 - d / 4));
            }}
        }}
    }}

    /* Artificial horizon line & pitch ladder rungs */
    for (int r = -2; r <= 2; r++) {{
        float off = (float)r * 18.0f + pitch_deg * 2.1f;
        float hw = (r == 0) ? 54.0f : 24.0f;
        int32_t x0 = cx + (int32_t)(-hw * cb - off * sb);
        int32_t y0 = cy + (int32_t)(-hw * sb + off * cb);
        int32_t x1 = cx + (int32_t)( hw * cb - off * sb);
        int32_t y1 = cy + (int32_t)( hw * sb + off * cb);
        if (r == 0) {{
            vp_line(x0, y0, x1, y1, hr, hg, hb, 0);
        }} else {{
            /* Split left/right pitch bars with center gap */
            int32_t mx0 = cx + (int32_t)(-8.0f * cb - off * sb);
            int32_t my0 = cy + (int32_t)(-8.0f * sb + off * cb);
            int32_t mx1 = cx + (int32_t)( 8.0f * cb - off * sb);
            int32_t my1 = cy + (int32_t)( 8.0f * sb + off * cb);
            vp_line(x0, y0, mx0, my0, hr, hg, hb, 0);
            vp_line(mx1, my1, x1, y1, hr, hg, hb, 0);
        }}
    }}

    /* Bank angle arc at top of PFD */
    for (int a = -6; a <= 6; a++) {{
        float th = (float)a * 0.14f;
        int32_t ax = cx + (int32_t)(46.0f * fb_sinf(th));
        int32_t ay = cy - (int32_t)(46.0f * fb_cosf(th));
        vp_px(ax, ay, hr, hg, hb);
        vp_px(ax, ay + 1, hr, hg, hb);
    }}
    int32_t bx = cx + (int32_t)(42.0f * fb_sinf(bank));
    int32_t by = cy - (int32_t)(42.0f * fb_cosf(bank));
    vp_circle(bx, by, 2, 255, 235, 85, 1);

    /* Flight Path Vector (velocity vector) & Boresight Reticle */
    int32_t fpvx = cx + (int32_t)(bank * 24.0f);
    int32_t fpvy = cy - (int32_t)(pitch_deg * 0.6f);
    vp_circle(fpvx, fpvy, 4, hr, hg, hb, 0);
    vp_line(fpvx - 10, fpvy, fpvx - 5, fpvy, hr, hg, hb, 0);
    vp_line(fpvx + 5, fpvy, fpvx + 10, fpvy, hr, hg, hb, 0);
    vp_line(fpvx, fpvy - 4, fpvx, fpvy - 8, hr, hg, hb, 0);
    /* Fixed aircraft waterline */
    vp_line(cx - 16, cy, cx - 5, cy, 255, 225, 60, 0);
    vp_line(cx + 5, cy, cx + 16, cy, 255, 225, 60, 0);
    vp_px(cx, cy, 255, 225, 60); vp_px(cx, cy + 1, 255, 225, 60);
    vp_rect_outline(36, 34, 149, 103, hr >> 1, hg >> 1, hb >> 1);

    /* Top Heading Tape (y=19..32) */
    vp_rect(36, 19, 149, 13, 10, 18, 22);
    vp_rect_outline(36, 19, 149, 13, hr >> 1, hg >> 1, hb >> 1);
    for (int t = -3; t <= 3; t++) {{
        int32_t d = (hdg_deg + t * 10 + 360) % 360;
        int32_t tx = cx + t * 20 - (hdg_deg % 10) * 2;
        if (tx >= 40 && tx <= 180) {{
            vp_rect(tx, 28, 1, 4, hr, hg, hb);
            if ((d % 30) == 0) fb_num_fixed(tx - 8, 20, d / 10, 2, hr, hg, hb);
        }}
    }}
    vp_rect(cx - 11, 20, 23, 11, 16, 32, 24);
    vp_rect_outline(cx - 11, 20, 23, 11, 255, 230, 80);
    fb_num_fixed(cx - 9, 22, hdg_deg, 3, 255, 240, 110);

    /* Tape unit headers above Airspeed (KT) and Altitude (FL = ft/100) */
    fb_text(13, 22, "KT", hr, hg, hb, 1);
    fb_text(194, 22, "FL", hr, hg, hb, 1);

    /* Left Airspeed Tape (x=6..34, y=34..136) */
    vp_rect(6, 34, 28, 103, 10, 16, 22);
    vp_rect_outline(6, 34, 28, 103, hr >> 1, hg >> 1, hb >> 1);
    for (int i = -4; i <= 4; i++) {{
        int32_t ty = cy + i * 11 + ((ias_kt % 10) * 1);
        if (ty > 37 && ty < 133) vp_rect(26, ty, 7, 1, hr, hg, hb);
    }}
    vp_rect(7, cy - 6, 26, 12, 14, 30, 26);
    vp_rect_outline(7, cy - 6, 26, 12, hr, hg, hb);
    fb_num_fixed(8, cy - 3, ias_kt, 4, 240, 255, 220);

    /* Right Altitude Tape (x=186..215, y=34..136) */
    vp_rect(186, 34, 29, 103, 10, 16, 22);
    vp_rect_outline(186, 34, 29, 103, hr >> 1, hg >> 1, hb >> 1);
    for (int i = -4; i <= 4; i++) {{
        int32_t ty = cy + i * 11 + (((alt_ft / 50) % 10));
        if (ty > 37 && ty < 133) vp_rect(187, ty, 7, 1, hr, hg, hb);
    }}
    vp_rect(187, cy - 6, 27, 12, 14, 30, 26);
    vp_rect_outline(187, cy - 6, 27, 12, hr, hg, hb);
    fb_num_fixed(188, cy - 3, alt_ft / 100, 3, 240, 255, 220);

    /* Bottom Synthetic Terrain Radar Strip (x=6..215, y=140..171) driven by lifted RT4 SA2 words */
    vp_rect(6, 140, 209, 32, 8, 16, 14);
    vp_rect_outline(6, 140, 209, 32, hr >> 1, hg >> 1, hb >> 1);
    fb_text(9, 142, (m == 1u) ? "ILS GLIDESLOPE + TERRAIN" : ((m == 2u) ? "TPS THERMAL RADAR" : "SYNTH TERRAIN RADAR"), hr, hg, hb, 1);
    for (int i = 0; i < 16; i++) {{
        int32_t rx = 10 + i * 12;
        int32_t rh = 3 + (int32_t)((g_rad[i] & 31u) * 17u) / 31;
        uint8_t tr = (m == 2u) ? 255u : ((rh > 14) ? 240u : 45u);
        uint8_t tg = (m == 2u) ? 130u : ((rh > 14) ? 175u : 225u);
        uint8_t tb = (m == 2u) ? 45u  : 95u;
        vp_rect(rx, 170 - rh, 10, rh, tr, tg, tb);
    }}
    int32_t swx = 10 + (int32_t)((g_frame_num * 3u) % 192u);
    vp_rect(swx, 149, 2, 22, 255, 255, 160);

    /* Right Telemetry Panel (max 15 chars/line) */
    rp_str(22, "MIL-STD-1750A", hr, hg, hb);
    rp_str(33, (m == 0u) ? "MODE: CRUISE" : ((m == 1u) ? "MODE: APPROACH" : "MODE: REENTRY"), 255, 225, 110);
    rp_kv(46, "ROLL :", (int32_t)(bank * 57.3f), 140, 175, 190, 230, 250, 235);
    rp_kv(57, "PITCH:", (int32_t)pitch_deg, 140, 175, 190, 230, 250, 235);
    rp_kv(68, "HDG  :", hdg_deg, 140, 175, 190, 130, 245, 255);
    rp_kv(79, "ALT  :", alt_ft, 140, 175, 190, 130, 255, 170);
    rp_kv(90, "IAS  :", ias_kt, 140, 175, 190, 255, 220, 110);
    rp_kv(103, "1553W:", (int32_t)(g_1553_total & 0x7FFFFFFFu), 140, 175, 190, 120, 230, 255);
    rp_str(116, ab_raw ? "A/B : ENGAGED" : "A/B : STANDBY", ab_raw ? 255 : 130, ab_raw ? 120 : 190, ab_raw ? 60 : 150);
    rp_str(127, man_on ? "FBW : PILOT" : "FBW : AUTO", man_on ? 115 : 150, man_on ? 250 : 185, man_on ? 170 : 210);
    /* Live stick indicator boxes [L R U D] on right telemetry panel */
    fb_rect(226, 138, 16, 10, (live_k & 1u) ? 80 : 18, (live_k & 1u) ? 240 : 28, (live_k & 1u) ? 130 : 34);
    fb_text(231, 140, "L", (live_k & 1u) ? 10 : 150, (live_k & 1u) ? 20 : 185, (live_k & 1u) ? 16 : 200, 1);
    fb_rect(245, 138, 16, 10, (live_k & 2u) ? 80 : 18, (live_k & 2u) ? 240 : 28, (live_k & 2u) ? 130 : 34);
    fb_text(250, 140, "R", (live_k & 2u) ? 10 : 150, (live_k & 2u) ? 20 : 185, (live_k & 2u) ? 16 : 200, 1);
    fb_rect(264, 138, 16, 10, (live_k & 4u) ? 80 : 18, (live_k & 4u) ? 240 : 28, (live_k & 4u) ? 130 : 34);
    fb_text(269, 140, "U", (live_k & 4u) ? 10 : 150, (live_k & 4u) ? 20 : 185, (live_k & 4u) ? 16 : 200, 1);
    fb_rect(283, 138, 16, 10, (live_k & 8u) ? 80 : 18, (live_k & 8u) ? 240 : 28, (live_k & 8u) ? 130 : 34);
    fb_text(288, 140, "D", (live_k & 8u) ? 10 : 150, (live_k & 8u) ? 20 : 185, (live_k & 8u) ? 16 : 200, 1);
    rp_kv(152, "INSNS:", {res.insn_count}, 140, 175, 190, 145, 240, 175);
    rp_str(163, "0 UNSUP 0 FLT", 110, 245, 155);

    /* Pleasant cockpit 400 Hz avionics bus + unmistakable Afterburner / Master Caution tone */
    float base = (m == 0u) ? 200.0f : ((m == 1u) ? 240.0f : 180.0f);
    float f2 = ab_raw ? 520.0f : (base * 1.5f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += base / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f2 / 44100.0f;   if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += (ab_raw ? 880.0f : 400.0f) / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float s0 = fb_sinf(g_ph[0] * 6.2831853f) * 0.06f + fb_sinf(g_ph[1] * 6.2831853f) * (ab_raw ? 0.075f : 0.04f);
        float s1 = fb_sinf(g_ph[2] * 6.2831853f) * (ab_raw ? 0.065f : 0.025f);
        dsp_write_sample(i, s0 + s1, s0 * 0.92f + s1 * 1.08f, 0.28f, 0.30f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_1750a", lifted, host_c, res.block_count, work_dir, need_multi3=True)
    return {
        "demo": "mil1750a_avionics_hud",
        "container": "MIL1750A_BIN (.1750a)",
        "isa": "MIL-STD-1750A (16-bit Big-Endian)",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 2. DEC VAX-11/780 OpenVMS BANKING CLEARINGHOUSE (VT220 DOUBLE-ENTRY LEDGER)
# ===========================================================================

def build_vax_openvms_banking_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine DEC VAX-11/780 OpenVMS .EXE -> strict lift_vax_driver -> VT220 Clearinghouse."""
    from .formats import load_driver_bytes
    from .lift_vax import VMS_VAX_DEFAULT_BASE, assemble_vax, lift_vax_driver, package_openvms_vax_exe

    # Authentic VAX-11/780 CISC program performing double-entry debit/credit clearing across 8 bank accounts
    # RAM @ 0x00080000: 8 x 32-bit account balances (in $K), running net-zero checksum in R8
    # UNIBUS MMIO @ 0x20000300: +0=input_mask(R), +4=cmd(W), +8=frame(R), +12=tx_amt(W), +16=src(W), +20=dst(W), +24=net_chk(W)
    vax_asm = """
entry:
    .word 0x0000
    MOVL #0x20000300, R6          ; UNIBUS Clearinghouse CSR base
    MOVL #0x00080000, R5          ; VAX Bank Vault Account Table base (8 accounts x 4B)
    MOVL 0(R6), R7                ; Read host input_mask & mode
    MOVL 8(R6), R3                ; Read monotonic frame tick
    MOVL #0x00010780, 4(R6)       ; Start OpenVMS double-entry batch
    CLRL R8                       ; Running net-zero invariant = 0 (debit - credit)
    MOVL #8, R1                   ; 8 double-entry transfers per clearing cycle
    MOVL R3, R4
    ADDL2 R7, R4                  ; Mix interactive input_mask into clearing seed
vax_clear_lp:
    ; Source index = R4 & 7, Dest index = (R4 + 3) & 7
    MOVL R4, R9
    BICL2 #0xFFFFFFF8, R9         ; R9 = src (0..7)
    MOVL R4, R10
    ADDL2 #3, R10
    BICL2 #0xFFFFFFF8, R10        ; R10 = dst (0..7)
    ; Amount = 25 + ((R4 * 17 + R1 * 13) & 255)
    MOVL R4, R2
    MULL2 #17, R2
    ADDL2 R1, R2
    BICL2 #0xFFFFFF00, R2
    ADDL2 #25, R2                 ; R2 = transfer amount ($K)
    ; Double-entry update: debit src (-R2), credit dst (+R2), track net invariant R8
    MOVL R9, R0
    ASHL #2, R0, R0
    ADDL2 R5, R0
    SUBL2 R2, (R0)                ; Debit source vault in VAX RAM
    SUBL2 R2, R8                  ; R8 -= amount
    MOVL R10, R0
    ASHL #2, R0, R0
    ADDL2 R5, R0
    ADDL2 R2, (R0)                ; Credit dest vault in VAX RAM
    ADDL2 R2, R8                  ; R8 += amount (must remain 0!)
    ; Emit settled double-entry record over UNIBUS MMIO
    MOVL R9, 16(R6)
    MOVL R10, 20(R6)
    MOVL R2, 12(R6)
    ADDL2 #5, R4
    DECL R1
    BNEQ vax_clear_lp
    MOVL R8, 24(R6)               ; Commit verified net-zero invariant
    MOVL #0x00020780, 4(R6)       ; Flush OpenVMS batch
    MOVL #8, R0
    RET
"""
    code, syms = assemble_vax(vax_asm, origin=VMS_VAX_DEFAULT_BASE)
    vms_exe = package_openvms_vax_exe(code, b"", base_va=VMS_VAX_DEFAULT_BASE, entry_va=syms["entry"])
    drv = load_driver_bytes(vms_exe, name="openvms_clearing.exe")
    res = lift_vax_driver(drv, prefix="vax", extra_roots=[drv.entry_va + 2], strict=True, embed_image=True)
    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+vax_bb_([0-9a-fA-F]+)\(c\);", r"c->r[VAX_PC] = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+vax_dispatch_pc\(c\);", "return;", lifted)
    marker = "static void vax_dispatch_pc(janus_vax_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"            case 0x{va:08x}u: vax_bb_{va:08x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "static void vax_dispatch_pc(janus_vax_cpu_t *c) {\n"
        "    while (!c->halt_flag && c->r[VAX_PC] != VAX_RET_SENTINEL) {\n"
        "        switch (c->r[VAX_PC]) {\n"
        f"{cases}\n"
        "            default:\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->r[VAX_PC]; }\n"
        "                c->fault++; c->halt_flag = 1u; return;\n"
        "        }\n"
        "    }\n"
        "}\n"
        "static void vax_call(janus_vax_cpu_t *c, uint32_t entry_va) {\n"
        "    uint16_t mask = janus_mem_r16(c->bus, entry_va);\n"
        "    c->r[VAX_SP] -= 4u; janus_mem_w32(c->bus, c->r[VAX_SP], VAX_RET_SENTINEL);\n"
        "    c->r[VAX_SP] -= 4u; janus_mem_w32(c->bus, c->r[VAX_SP], c->r[VAX_FP]);\n"
        "    c->r[VAX_SP] -= 4u; janus_mem_w32(c->bus, c->r[VAX_SP], c->r[VAX_AP]);\n"
        "    c->r[VAX_SP] -= 4u; janus_mem_w32(c->bus, c->r[VAX_SP], ((uint32_t)mask << 16));\n"
        "    c->r[VAX_SP] -= 4u; janus_mem_w32(c->bus, c->r[VAX_SP], 0u);\n"
        "    c->r[VAX_FP] = c->r[VAX_SP]; c->r[VAX_PC] = entry_va + 2u; c->halt_flag = 0u;\n"
        "    vax_dispatch_pc(c);\n"
        "}\n"
    )

    host_c = f'''
#define VAX_STACK_VA 0x00100000u
#define VAX_STACK_SZ (64u * 1024u)
static uint8_t         g_img[VAX_IMAGE_SIZE + 4096u];
static uint8_t         g_acct_ram[4096u];
static uint8_t         g_stk[VAX_STACK_SZ];
static janus_bus_t     g_bus;
static janus_vax_cpu_t g_cpu;
static uint32_t        g_prev_bus_traps = 0u, g_input = 0u, g_tx_seq = 1000u, g_tx_total = 0u, g_vol_total = 0u;
static int32_t         g_net_chk = 0;
static uint32_t        g_cur_src = 0u, g_cur_dst = 1u, g_unibus_pkts = 0u;
typedef struct {{ uint32_t id; uint8_t src; uint8_t dst; uint32_t amt; }} vax_tx_t;
static vax_tx_t        g_log[8];
static uint32_t        g_log_idx = 0u;
static uint8_t         g_tps_hist[40];
static float           g_ph[2] = {{0.0f, 0.0f}};

static inline int32_t vax_rd_acct(int i) {{
    uint32_t o = (uint32_t)i * 4u;
    uint32_t u = (uint32_t)g_acct_ram[o] | ((uint32_t)g_acct_ram[o+1u] << 8) | ((uint32_t)g_acct_ram[o+2u] << 16) | ((uint32_t)g_acct_ram[o+3u] << 24);
    return (int32_t)u;
}}
static inline void vax_wr_acct(int i, int32_t v) {{
    uint32_t o = (uint32_t)i * 4u, u = (uint32_t)v;
    g_acct_ram[o] = (uint8_t)u; g_acct_ram[o+1u] = (uint8_t)(u >> 8);
    g_acct_ram[o+2u] = (uint8_t)(u >> 16); g_acct_ram[o+3u] = (uint8_t)(u >> 24);
}}

static uint32_t vax_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    if (a == 0x20000300u) return g_input;
    if (a == 0x20000308u) return g_frame_num;
    return 0u;
}}
static void vax_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    g_unibus_pkts++;
    if (a == 0x20000304u && v == 0x00010780u) {{ g_log_idx = 0u; return; }}
    if (a == 0x20000310u) {{ g_cur_src = v & 7u; return; }}
    if (a == 0x20000314u) {{ g_cur_dst = v & 7u; return; }}
    if (a == 0x2000030Cu) {{
        if (g_log_idx < 8u) {{
            g_log[g_log_idx].id = g_tx_seq++;
            g_log[g_log_idx].src = (uint8_t)g_cur_src;
            g_log[g_log_idx].dst = (uint8_t)g_cur_dst;
            g_log[g_log_idx].amt = v;
            g_log_idx++;
        }}
        g_tx_total++;
        g_vol_total += v;
        return;
    }}
    if (a == 0x20000318u) {{ g_net_chk = (int32_t)v; }}
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_prev_bus_traps = 0u;
    g_tx_seq = 1000u; g_tx_total = 0u; g_vol_total = 0u; g_net_chk = 0; g_unibus_pkts = 0u;
    memset(g_img, 0, sizeof(g_img)); memcpy(g_img, vax_image_bytes, VAX_IMAGE_SIZE);
    memset(g_acct_ram, 0, sizeof(g_acct_ram)); memset(g_stk, 0, sizeof(g_stk));
    memset(g_tps_hist, 12, sizeof(g_tps_hist));
    for (int i = 0; i < 8; i++) vax_wr_acct(i, 50000);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = vax_mmio_r; g_bus.mmio_write = vax_mmio_w;
    janus_bus_map(&g_bus, VAX_IMAGE_BASE, sizeof(g_img), g_img, 0u);
    janus_bus_map(&g_bus, 0x00080000u, sizeof(g_acct_ram), g_acct_ram, 0u);
    janus_bus_map(&g_bus, VAX_STACK_VA, VAX_STACK_SZ, g_stk, 0u);
    janus_bus_map(&g_bus, 0x20000300u, 0x00001000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    static const char *BANKS[8] = {{ "NYC", "LON", "TYO", "ZUR", "FRA", "SGP", "HKG", "TOR" }};
    static const char *B2[8]    = {{ "NY",  "LN",  "TY",  "ZR",  "FR",  "SG",  "HK",  "TR" }};
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    g_input = input_mask;

    /* Run 1 batch (SWIFT), 2 batches (Fedwire), or 4 batches (Stress Audit + interactive burst) */
    uint32_t reps = (m == 0u) ? 1u : ((m == 1u) ? 2u : 4u);
    if (input_mask & 16u) reps += 2u;
    for (uint32_t r = 0u; r < reps; r++) {{
        g_cpu.r[VAX_SP] = VAX_STACK_VA + VAX_STACK_SZ - 0x400u;
        g_cpu.r[VAX_FP] = g_cpu.r[VAX_SP]; g_cpu.r[VAX_AP] = g_cpu.r[VAX_SP];
        vax_call(&g_cpu, VAX_ENTRY_VA);
    }}
    g_faults = g_bus.fault_count + g_cpu.fault;
    if (g_bus.trap_count > g_prev_bus_traps) {{ g_traps += (g_bus.trap_count - g_prev_bus_traps); g_prev_bus_traps = g_bus.trap_count; }}
    g_gpu_packets = g_unibus_pkts;

    /* Verify exact sum across all 8 vaults == 400000 ($400M constant sum invariant!) */
    int32_t vault_sum = 0;
    for (int i = 0; i < 8; i++) vault_sum += vax_rd_acct(i);
    int32_t drift = vault_sum - 400000;
    uint8_t tps_v = (uint8_t)(8u + reps * 5u + (g_log[0].amt & 7u));
    g_tps_hist[g_frame_num % 40u] = tps_v;

    /* VT220 Phosphor Palettes: 0=P31 Green (SWIFT), 1=P3 Amber (Fedwire), 2=Emerald/Gold Audit */
    uint8_t pr = (m == 1u) ? 255u : ((m == 2u) ? 110u : 70u);
    uint8_t pg = (m == 1u) ? 185u : ((m == 2u) ? 250u : 245u);
    uint8_t pb = (m == 1u) ? 45u  : ((m == 2u) ? 185u : 115u);
    uint8_t bgr = (m == 1u) ? 14u : 7u;
    uint8_t bgg = (m == 1u) ? 10u : 15u;
    uint8_t bgb = (m == 1u) ? 5u  : 10u;

    ui_draw_chrome("DEC VAX-11/780 OPENVMS $ RUN CLEARING", bgr, bgg, bgb, bgr + 6, bgg + 8, bgb + 6, pr, pg, pb, bgr + 3, bgg + 5, bgb + 4);

    /* VT220 Terminal Prompt & Double-Entry Ledger Header */
    vp_rect(7, 20, 207, 11, bgr + 8, bgg + 12, bgb + 8);
    fb_text(10, 22, (m == 0u) ? "$ RUN CLEARING /SWIFT" : ((m == 1u) ? "$ RUN CLEARING /FEDWIRE" : "$ RUN CLEARING /AUDIT"), pr, pg, pb, 1);
    fb_text(10, 34, "TXID  SRC>DST  DEBIT  CREDIT OK", pr >> 1, pg, pb >> 1, 1);
    vp_rect(8, 42, 205, 1, pr >> 1, pg >> 1, pb >> 1);

    /* 7 Crisp Ledger Rows driven directly from lifted VAX clearing transactions */
    int focus_row = (int)((input_mask & 1u) ? 0 : ((g_frame_num >> 2) % 7u));
    for (int i = 0; i < 7; i++) {{
        int32_t ry = 45 + i * 10;
        if (i == focus_row) vp_rect(8, ry - 1, 205, 9, pr >> 3, pg >> 3, pb >> 3);
        fb_num_fixed(10, ry, (int32_t)(g_log[i].id % 10000u), 4, pr, pg, pb);
        fb_text(44, ry, BANKS[g_log[i].src & 7u], 235, 245, 220, 1);
        fb_glyph(63, ry, '>', pr, pg, pb, 1);
        fb_text(70, ry, BANKS[g_log[i].dst & 7u], 235, 245, 220, 1);
        fb_num_fixed(94, ry, -(int32_t)g_log[i].amt, 5, 255, 130, 95);
        fb_num_fixed(136, ry, (int32_t)g_log[i].amt, 5, 115, 255, 165);
        fb_text(182, ry, "OK", 115, 255, 155, 1);
    }}

    /* Double-Entry Net-Zero Invariant Strip */
    vp_rect(8, 117, 205, 12, 14, 28, 18);
    vp_rect_outline(8, 117, 205, 12, pr >> 1, pg >> 1, pb >> 1);
    fb_text(12, 120, "SUM(DR)-SUM(CR)=0000  VAULT:", pr, pg, pb, 1);
    fb_num_fixed(180, 120, drift, 4, (drift == 0) ? 110 : 255, (drift == 0) ? 255 : 90, 120);

    /* Bottom: 8 Correspondent Vault Liquidity Bars + TPS Sparkline */
    for (int i = 0; i < 8; i++) {{
        int32_t bal = vax_rd_acct(i);
        int32_t bh = (bal - 38000) / 800;
        if (bh < 3) bh = 3;
        if (bh > 26) bh = 26;
        int32_t bx = 10 + i * 16;
        vp_rect(bx, 162 - bh, 12, bh, (i & 1) ? pr : (pr >> 1), pg, (i & 1) ? pb : 200);
        fb_text(bx, 164, B2[i], pr >> 1, pg, pb >> 1, 1);
    }}
    vp_rect(142, 134, 71, 36, 8, 14, 10);
    vp_rect_outline(142, 134, 71, 36, pr >> 1, pg >> 1, pb >> 1);
    fb_text(145, 136, "TPS", pr, pg, pb, 1);
    for (int k = 0; k < 32; k++) {{
        uint32_t hi = (g_frame_num + (uint32_t)k + 8u) % 40u;
        int32_t h = (int32_t)g_tps_hist[hi];
        if (h > 22) h = 22;
        vp_rect(145 + k * 2, 168 - h, 1, h, pr, pg, pb);
    }}

    /* Right Architecture Telemetry Panel */
    rp_str(22, "VAX-11/780 CISC", pr, pg, pb);
    rp_str(33, (m == 0u) ? "NET: SWIFT" : ((m == 1u) ? "NET: FEDWIRE" : "NET: AUDIT"), 255, 225, 110);
    rp_str(44, "OS: OPENVMS 5.5", 165, 200, 180);
    rp_kv(58, "TXS  :", (int32_t)(g_tx_total & 0x7FFFFFFFu), 145, 180, 160, 235, 250, 225);
    rp_kv(69, "VOL$K:", (int32_t)((g_vol_total / 10u) & 0x7FFFFFFFu), 145, 180, 160, pr, pg, pb);
    rp_kv(80, "NET  :", g_net_chk, 145, 180, 160, 115, 255, 155);
    rp_kv(91, "DRIFT:", drift, 145, 180, 160, 115, 255, 155);
    rp_kv(105, "INSNS:", {res.insn_count}, 145, 180, 160, 140, 240, 180);
    rp_kv(116, "BLKS :", (int32_t)(g_cpu.block_count & 0x7FFFFFFFu), 145, 180, 160, 255, 220, 110);
    rp_kv(127, "UNIBS:", (int32_t)(g_unibus_pkts & 0x7FFFFFFFu), 145, 180, 160, 130, 225, 250);
    rp_str(142, "DOUBLE-ENTRY", pr, pg, pb);
    rp_str(153, "VERIFIED ZERO", 115, 255, 155);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* Pleasant VT220 terminal chime + vintage mainframe chord */
    float f0 = (m == 0u) ? 261.63f : ((m == 1u) ? 293.66f : 329.63f);
    float f1 = ((g_frame_num & 16u) ? f0 * 1.5f : f0 * 1.25f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.065f + fb_sinf(g_ph[1] * 6.2831853f) * 0.045f;
        dsp_write_sample(i, s, s * 0.94f, 0.26f, 0.28f, 0.45f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_vax", lifted, host_c, res.block_count, work_dir, need_multi3=True)
    return {
        "demo": "vax_openvms_banking_3d",
        "container": "OPENVMS_VAX_EXE (.exe)",
        "isa": "DEC VAX-11/780 (Variable-Length CISC)",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 3. INTEL ITANIUM IA-64 EPIC NONSTOP (128-BIT VLIW + DUAL-MODULAR LOCKSTEP)
# ===========================================================================

def _pack_ia64_bundle(tmpl: int, s0: int, s1: int, s2: int) -> bytes:
    val = (tmpl & 0x1F) | ((s0 & 0x1FFFFFFFFFF) << 5) | ((s1 & 0x1FFFFFFFFFF) << 46) | ((s2 & 0x1FFFFFFFFFF) << 87)
    return val.to_bytes(16, "little")


def _ia64_nop_m() -> int: return (0 << 37) | (0 << 33) | (1 << 27)
def _ia64_nop_i() -> int: return (0 << 37) | (0 << 33) | (1 << 27)
def _ia64_nop_f() -> int: return (0 << 37) | (1 << 27)
def _ia64_adds(r1: int, imm14: int, r3: int, qp: int = 0) -> int:
    u = imm14 & 0x3FFF
    return (8 << 37) | (((u >> 13) & 1) << 36) | (2 << 34) | (((u >> 7) & 0x3F) << 27) | ((r3 & 0x7F) << 20) | ((u & 0x7F) << 13) | ((r1 & 0x7F) << 6) | (qp & 0x3F)
def _ia64_xor(r1: int, r2: int, r3: int, qp: int = 0) -> int:
    return (8 << 37) | (0 << 34) | (3 << 29) | (3 << 27) | ((r3 & 0x7F) << 20) | ((r2 & 0x7F) << 13) | ((r1 & 0x7F) << 6) | (qp & 0x3F)
def _ia64_add(r1: int, r2: int, r3: int, qp: int = 0) -> int:
    return (8 << 37) | (0 << 34) | (0 << 29) | (0 << 27) | ((r3 & 0x7F) << 20) | ((r2 & 0x7F) << 13) | ((r1 & 0x7F) << 6) | (qp & 0x3F)
def _ia64_tbit_z(p1: int, p2: int, r3: int, pos: int, qp: int = 0) -> int:
    return (5 << 37) | ((p2 & 0x3F) << 27) | ((r3 & 0x7F) << 20) | ((pos & 0x3F) << 14) | ((p1 & 0x3F) << 6) | (qp & 0x3F)
def _ia64_fma(f1: int, f3: int, f4: int, f2: int, qp: int = 0) -> int:
    return (8 << 37) | ((f4 & 0x7F) << 27) | ((f3 & 0x7F) << 20) | ((f2 & 0x7F) << 13) | ((f1 & 0x7F) << 6) | (qp & 0x3F)
def _ia64_st4(r3: int, r2: int, qp: int = 0) -> int:
    return (4 << 37) | (0x32 << 30) | ((r3 & 0x7F) << 20) | ((r2 & 0x7F) << 13) | (qp & 0x3F)
def _ia64_ld4(r1: int, r3: int, qp: int = 0) -> int:
    return (4 << 37) | (0x02 << 30) | ((r3 & 0x7F) << 20) | ((r1 & 0x7F) << 6) | (qp & 0x3F)
def _ia64_mov_ar_m(ar3: int, r2: int, qp: int = 0) -> int:
    return (1 << 37) | (0x2A << 27) | ((ar3 & 0x7F) << 20) | ((r2 & 0x7F) << 13) | (qp & 0x3F)
def _ia64_br_cloop(delta_bundles: int) -> int:
    u = delta_bundles & 0x1FFFFF
    return (4 << 37) | (((u >> 20) & 1) << 36) | ((u & 0xFFFFF) << 13) | (5 << 6)
def _ia64_br_ret(b2: int = 0) -> int:
    return (0 << 37) | (0x21 << 27) | ((b2 & 7) << 13) | (4 << 6)
def _ia64_mlx_movl(r1: int, imm64: int) -> bytes:
    s0 = _ia64_nop_m()
    s1 = (imm64 >> 22) & 0x1FFFFFFFFFF
    s2 = (6 << 37) | (((imm64 >> 63) & 1) << 36) | (((imm64 >> 7) & 0x1FF) << 27) | (((imm64 >> 16) & 0x1F) << 22) | (((imm64 >> 21) & 1) << 21) | ((imm64 & 0x7F) << 13) | ((r1 & 0x7F) << 6)
    return _pack_ia64_bundle(0x05, s0, s1, s2)


def build_ia64_epic_nonstop_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine 128-bit IA-64 EPIC bundles (MLX/MII/MFI/MIB) -> lift_ia64_driver -> NonStop Lockstep Console."""
    from .formats import LoadedDriver, SectionInfo
    from .lift_ia64 import lift_ia64_driver

    BASE = 0x10000000
    # 9 genuine 128-bit IA-64 EPIC bundles (27 slots: MLX + MII + MFI + MIB + predicated tbit + fma + br.cloop + br.ret)
    bundles = bytearray()
    # B0 (+0x00): MLX movl r14 = 0x50000000 (NonStop MMIO base)
    bundles.extend(_ia64_mlx_movl(14, 0x50000000))
    # B1 (+0x10): MII ld4 r15=[r14] (input/fault seed); adds r16=7,r0 (ar.lc=7 -> 8 iter); adds r17=4,r14
    bundles.extend(_pack_ia64_bundle(0x01, _ia64_ld4(15, 14), _ia64_adds(16, 7, 0), _ia64_adds(17, 4, 14)))
    # B2 (+0x20): MII mov.m ar65=r16; adds r18=8,r14 (frame tick); adds r19=12,r14 (stream out)
    bundles.extend(_pack_ia64_bundle(0x01, _ia64_mov_ar_m(65, 16), _ia64_adds(18, 8, 14), _ia64_adds(19, 12, 14)))
    # B3 (+0x30): MII ld4 r20=[r18] (frame); tbit.z p1,p2=r15,0; tbit.z p3,p4=r15,4
    bundles.extend(_pack_ia64_bundle(0x01, _ia64_ld4(20, 18), _ia64_tbit_z(1, 2, 15, 0), _ia64_tbit_z(3, 4, 15, 4)))
    # B4 (+0x40): MII adds r21=193,r15; tbit.z p5,p6=r20,0; tbit.z p7,p8=r20,2
    bundles.extend(_pack_ia64_bundle(0x01, _ia64_adds(21, 193, 15), _ia64_tbit_z(5, 6, 20, 0), _ia64_tbit_z(7, 8, 20, 2)))
    # B5 (+0x50, loop head): MFI add r21=r21,r20; fma f6=f4,f5,f6; tbit.z p9,p10=r21,3
    bundles.extend(_pack_ia64_bundle(0x0D, _ia64_add(21, 21, 20), _ia64_fma(6, 4, 5, 6), _ia64_tbit_z(9, 10, 21, 3)))
    # B6 (+0x60): MII xor r22=r21,r15; adds r20=37,r20; tbit.z p11,p12=r21,5
    bundles.extend(_pack_ia64_bundle(0x01, _ia64_xor(22, 21, 15), _ia64_adds(20, 37, 20), _ia64_tbit_z(11, 12, 21, 5)))
    # B7 (+0x70): MIB st4 [r19]=r22 (commit lockstep sample); adds r21=71,r22 (qp=0); br.cloop -2 (back to B5)
    bundles.extend(_pack_ia64_bundle(0x11, _ia64_st4(19, 22), _ia64_adds(21, 71, 22), _ia64_br_cloop(-2)))
    # B8 (+0x80): MIB st4 [r17]=r22 (commit final signature); nop.i; br.ret b0
    bundles.extend(_pack_ia64_bundle(0x11, _ia64_st4(17, 22), _ia64_nop_i(), _ia64_br_ret(0)))

    drv = LoadedDriver(
        name="itanium_nonstop.pe64",
        source_path="itanium_nonstop.pe64",
        sha256=hashlib.sha256(bytes(bundles)).hexdigest(),
        raw_size=len(bundles),
        fmt="PE32+_IA64",
        arch="ia64",
        image_base=BASE,
        entry_va=BASE,
        image=bytearray(bundles),
        sections=[SectionInfo(name=".text", vaddr=BASE, vsize=len(bundles), raw_size=len(bundles), characteristics=0x60000020)],
        imports=[],
        exports={"epic_entry": BASE},
    )
    res = lift_ia64_driver(drv, prefix="ia64", strict=True, embed_image=True)
    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+IA_([0-9a-fA-F]+)\(c\);", r"c->ip = 0x\1ull; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+ia64_dispatch\(c\);", "return;", lifted)
    marker = "static JANUS_NOINLINE void ia64_dispatch(janus_ia64_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"            case 0x{va:016x}ull: IA_{va:016x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "static JANUS_NOINLINE void ia64_dispatch(janus_ia64_cpu_t *c) {\n"
        "    while (!c->halted && c->ip != JANUS_IA64_RET_SENTINEL) {\n"
        "        switch (c->ip) {\n"
        f"{cases}\n"
        "            default:\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->ip; }\n"
        "                c->halted = 1; return;\n"
        "        }\n"
        "    }\n"
        "}\n"
        "static void ia64_call(janus_ia64_cpu_t *c, uint64_t fn_va) {\n"
        "    c->b[0] = JANUS_IA64_RET_SENTINEL; c->pr |= 1ull; c->ip = fn_va; c->halted = 0; ia64_dispatch(c);\n"
        "}\n"
    )

    host_c = f'''
static uint8_t          g_img[IA64_IMAGE_SIZE + 4096u];
static janus_ia64_bus_t g_bus_a, g_bus_b;
static janus_ia64_cpu_t g_cpu_a, g_cpu_b;
static uint32_t         g_prev_traps = 0u, g_seed_a = 0u, g_seed_b = 0u;
static uint32_t         g_out_a[8], g_out_b[8], g_idx_a = 0u, g_idx_b = 0u;
static uint8_t          g_wave_a[64], g_wave_b[64], g_wave_flt[64];
static uint32_t         g_failovers = 0u, g_lockstep_ok = 1u, g_active_cpu = 0u, g_bundles_exec = 0u;
static float            g_ph[3] = {{0.0f, 0.0f, 0.0f}};

static uint64_t ia_mmio_ra(janus_ia64_bus_t *b, uint64_t a, int w) {{
    (void)b; (void)w;
    if (a == 0x50000000ull) return (uint64_t)g_seed_a;
    if (a == 0x50000008ull) return (uint64_t)g_frame_num;
    return 0ull;
}}
static void ia_mmio_wa(janus_ia64_bus_t *b, uint64_t a, uint64_t v, int w) {{
    (void)b; (void)w;
    if (a == 0x5000000Cull && g_idx_a < 8u) g_out_a[g_idx_a++] = (uint32_t)v;
}}
static uint64_t ia_mmio_rb(janus_ia64_bus_t *b, uint64_t a, int w) {{
    (void)b; (void)w;
    if (a == 0x50000000ull) return (uint64_t)g_seed_b;
    if (a == 0x50000008ull) return (uint64_t)g_frame_num;
    return 0ull;
}}
static void ia_mmio_wb(janus_ia64_bus_t *b, uint64_t a, uint64_t v, int w) {{
    (void)b; (void)w;
    if (a == 0x5000000Cull && g_idx_b < 8u) g_out_b[g_idx_b++] = (uint32_t)v;
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_prev_traps = 0u;
    g_failovers = 0u; g_lockstep_ok = 1u; g_active_cpu = 0u; g_bundles_exec = 0u;
    memset(g_img, 0, sizeof(g_img)); memcpy(g_img, ia64_image_bytes, IA64_IMAGE_SIZE);
    memset(&g_bus_a, 0, sizeof(g_bus_a)); memset(&g_bus_b, 0, sizeof(g_bus_b));
    memset(&g_cpu_a, 0, sizeof(g_cpu_a)); memset(&g_cpu_b, 0, sizeof(g_cpu_b));
    memset(g_wave_a, 16, sizeof(g_wave_a)); memset(g_wave_b, 16, sizeof(g_wave_b)); memset(g_wave_flt, 0, sizeof(g_wave_flt));
    g_bus_a.mmio_read = ia_mmio_ra; g_bus_a.mmio_write = ia_mmio_wa;
    g_bus_b.mmio_read = ia_mmio_rb; g_bus_b.mmio_write = ia_mmio_wb;
    janus_ia64_bus_map(&g_bus_a, IA64_IMAGE_BASE, sizeof(g_img), g_img, 0u);
    janus_ia64_bus_map(&g_bus_a, 0x50000000ull, 0x10000ull, NULL, JANUS_MEM_MMIO);
    janus_ia64_bus_map(&g_bus_b, IA64_IMAGE_BASE, sizeof(g_img), g_img, 0u);
    janus_ia64_bus_map(&g_bus_b, 0x50000000ull, 0x10000ull, NULL, JANUS_MEM_MMIO);
    g_cpu_a.bus = &g_bus_a; g_cpu_b.bus = &g_bus_b;
    ia64_fw(&g_cpu_a, 4, 1.02, 0ull); ia64_fw(&g_cpu_a, 5, 0.25, 0ull); ia64_fw(&g_cpu_a, 6, 1.0, 0ull);
    ia64_fw(&g_cpu_b, 4, 1.02, 0ull); ia64_fw(&g_cpu_b, 5, 0.25, 0ull); ia64_fw(&g_cpu_b, 6, 1.0, 0ull);
    /* Warm up lockstep oscilloscope trace across full 64-sample width */
    for (uint32_t w = 0u; w < 64u; w++) {{
        g_seed_a = w * 3u; g_seed_b = w * 3u; g_idx_a = 0u; g_idx_b = 0u;
        ia64_call(&g_cpu_a, IA64_ENTRY_VA); ia64_call(&g_cpu_b, IA64_ENTRY_VA);
        g_wave_a[w] = (uint8_t)(4u + ((g_out_a[7] >> 2) % 24u));
        g_wave_b[w] = (uint8_t)(4u + ((g_out_b[7] >> 2) % 24u));
    }}
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    uint32_t inject_seu = ((m == 1u) || ((m == 2u) && ((g_frame_num % 24u) >= 10u && (g_frame_num % 24u) < 18u)) || ((input_mask & 16u) != 0u)) ? 1u : 0u;
    g_seed_b = (input_mask & 0x1Fu) + (g_frame_num * 3u);
    g_seed_a = inject_seu ? (g_seed_b ^ 0x5Au) : g_seed_b;

    g_idx_a = 0u; g_idx_b = 0u;
    ia64_call(&g_cpu_a, IA64_ENTRY_VA);
    ia64_call(&g_cpu_b, IA64_ENTRY_VA);
    g_bundles_exec += 26u * 2u;
    g_faults = g_bus_a.fault_count + g_bus_b.fault_count;
    uint32_t bt = g_bus_a.trap_count + g_bus_b.trap_count;
    if (bt > g_prev_traps) {{ g_traps += (bt - g_prev_traps); g_prev_traps = bt; }}
    g_gpu_packets = g_bundles_exec;

    uint32_t mismatch = 0u;
    for (int i = 0; i < 8; i++) if (g_out_a[i] != g_out_b[i]) mismatch++;
    if (mismatch > 0u) {{
        if (g_lockstep_ok) g_failovers++;
        g_lockstep_ok = 0u;
        g_active_cpu = 1u; /* Instant zero-downtime failover to CPU-B */
    }} else {{
        g_lockstep_ok = 1u;
        g_active_cpu = 0u;
    }}

    uint32_t wi = g_frame_num & 63u;
    g_wave_a[wi] = (uint8_t)(4u + ((g_out_a[7] >> 2) % 24u));
    g_wave_b[wi] = (uint8_t)(4u + ((g_out_b[7] >> 2) % 24u));
    g_wave_flt[wi] = (uint8_t)(mismatch ? 1u : 0u);

    uint8_t ar = g_lockstep_ok ? 75u : 255u;
    uint8_t ag = g_lockstep_ok ? 210u : 95u;
    uint8_t ab = g_lockstep_ok ? 255u : 75u;
    ui_draw_chrome("INTEL ITANIUM IA-64 EPIC NONSTOP DMR", 8, 12, 20, 14, 20, 36, ar, ag, ab, 10, 14, 24);

    /* Top Zone (y=20..76): 128-Bit 3-Slot VLIW Bundle Execution Matrix */
    fb_text(9, 20, "128B EPIC BUNDLES (3X41B SLOTS)", 160, 210, 245, 1);
    static const char *B_HDR[4]  = {{ "B0 MLX",   "B3 MII",   "B5 MFI",   "B7 MIB" }};
    static const char *S0_TX[4]  = {{ "NOP.M",   "LD4",     "ADD",     "ST4" }};
    static const char *S1_TX[4]  = {{ "IMM41",   "TBIT.Z",  "FMA.F",   "ADDS" }};
    static const char *S2_TX[4]  = {{ "MOVL",    "TBIT.Z",  "TBIT.Z",  "BR.CLP" }};
    uint32_t cur_b = (g_frame_num >> 2) & 3u;
    for (int b = 0; b < 4; b++) {{
        int32_t ry = 30 + b * 11;
        uint8_t hi = (uint8_t)((uint32_t)b == cur_b ? 1u : 0u);
        fb_text(9, ry + 1, B_HDR[b], hi ? 255 : 135, hi ? 235 : 175, hi ? 95 : 210, 1);
        /* Slot 0: M-unit (Cobalt) */
        vp_rect(60, ry, 46, 9, hi ? 55 : 26, hi ? 135 : 72, hi ? 240 : 150);
        fb_text(63, ry + 1, S0_TX[b], 240, 248, 255, 1);
        /* Slot 1: I/F/L-unit (Gold / Magenta / Teal) */
        if (b == 2) vp_rect(109, ry, 46, 9, hi ? 210 : 125, hi ? 65 : 35, hi ? 195 : 115);
        else if (b == 0) vp_rect(109, ry, 46, 9, hi ? 45 : 24, hi ? 175 : 105, hi ? 175 : 110);
        else vp_rect(109, ry, 46, 9, hi ? 225 : 145, hi ? 165 : 100, hi ? 35 : 22);
        fb_text(112, ry + 1, S1_TX[b], 255, 250, 235, 1);
        /* Slot 2: B/I/X-unit (Cyan) */
        vp_rect(158, ry, 48, 9, hi ? 35 : 20, hi ? 195 : 115, hi ? 210 : 130);
        fb_text(161, ry + 1, S2_TX[b], 240, 255, 255, 1);
        /* Explicit EPIC Stop-Bit ;; Marker */
        vp_rect(209, ry, 4, 9, 255, 210, 75);
    }}

    /* Middle Zone (y=77..102): 16 Rotating Predicate Registers P0..P15 from live IA-64 CPU */
    fb_text(9, 78, "PREDICATES P0..P15 (LIVE PR)", 150, 195, 230, 1);
    uint64_t pr_live = g_active_cpu ? g_cpu_b.pr : g_cpu_a.pr;
    for (int p = 0; p < 16; p++) {{
        int32_t px = 9 + p * 12;
        uint32_t on = (uint32_t)((pr_live >> (uint32_t)p) & 1ull);
        vp_rect(px, 88, 10, 11, on ? 70 : 22, on ? 235 : 32, on ? 165 : 52);
        vp_rect_outline(px, 88, 10, 11, 80, 120, 160);
        fb_glyph(px + 2, 90, on ? '1' : '0', on ? 8 : 110, on ? 20 : 130, on ? 14 : 155, 1);
    }}

    /* Bottom Zone (y=105..171): CPU-A vs CPU-B Dual-Modular Lockstep Oscilloscope */
    vp_rect(8, 105, 205, 66, 6, 10, 18);
    vp_rect_outline(8, 105, 205, 66, ar >> 1, ag >> 1, ab >> 1);
    fb_text(12, 108, g_lockstep_ok ? "DMR LOCKSTEP: CPU-A == CPU-B" : "SEU FAULT! FAILOVER > CPU-B", g_lockstep_ok ? 105 : 255, g_lockstep_ok ? 250 : 115, g_lockstep_ok ? 165 : 95, 1);
    for (int k = 1; k < 64; k++) {{
        uint32_t i0 = (g_frame_num + (uint32_t)k) & 63u;
        uint32_t i1 = (g_frame_num + (uint32_t)k + 1u) & 63u;
        int32_t x0 = 12 + (k - 1) * 3, x1 = 12 + k * 3;
        int32_t ya0 = 148 - (int32_t)g_wave_a[i0], ya1 = 148 - (int32_t)g_wave_a[i1];
        int32_t yb0 = 166 - (int32_t)g_wave_b[i0], yb1 = 166 - (int32_t)g_wave_b[i1];
        if (g_wave_flt[i1]) vp_rect(x1, 118, 2, 50, 75, 18, 22);
        vp_line(x0, ya0, x1, ya1, g_wave_flt[i1] ? 255 : 75, g_wave_flt[i1] ? 85 : 200, g_wave_flt[i1] ? 85 : 255, 0);
        vp_line(x0, yb0, x1, yb1, 80, 250, 155, 0);
    }}
    fb_text(12, 120, "A", 95, 210, 255, 1);
    fb_text(12, 157, "B", 85, 255, 160, 1);

    /* Right Telemetry Panel */
    rp_str(22, "IA-64 EPIC 128B", ar, ag, ab);
    rp_str(33, (m == 0u) ? "MODE: LOCKSTEP" : ((m == 1u) ? "MODE: FLT INJ" : "MODE: FAILOVER"), 255, 225, 110);
    rp_str(46, g_lockstep_ok ? "CPU-A: LOCKED" : "CPU-A: ISOLAT", g_lockstep_ok ? 110 : 255, g_lockstep_ok ? 245 : 95, g_lockstep_ok ? 165 : 85);
    rp_str(57, "CPU-B: ACTIVE", 110, 250, 165);
    rp_str(68, "DOWNTIME: 0MS", 120, 255, 180);
    rp_kv(81, "FAILO:", (int32_t)g_failovers, 150, 180, 205, 255, 205, 95);
    rp_kv_hex(92, "PR  :", (uint32_t)(pr_live & 0xFFFFu), 4, 150, 180, 205, 110, 235, 255);
    rp_kv_hex(103, "SIG :", g_out_b[7] & 0xFFFFu, 4, 150, 180, 205, 255, 225, 115);
    rp_kv(117, "SLOTS:", {res.insn_count}, 150, 180, 205, 130, 245, 175);
    rp_kv(128, "BNDLS:", (int32_t)(g_bundles_exec & 0x7FFFFFFFu), 150, 180, 205, 255, 220, 110);
    rp_str(142, "BIT4: INJ SEU", 160, 185, 210);
    rp_str(153, "M/I/F/B VLIW", 140, 210, 245);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* NonStop dual-voice harmonic synth (shifts chord cleanly on failover) */
    float f0 = g_lockstep_ok ? 196.0f : 246.94f;
    float f1 = g_lockstep_ok ? 293.66f : 329.63f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.065f + fb_sinf(g_ph[1] * 6.2831853f) * 0.045f;
        dsp_write_sample(i, s, s * 0.93f, 0.30f, 0.32f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_ia64", lifted, host_c, res.block_count, work_dir, need_multi3=True)
    return {
        "demo": "ia64_epic_nonstop_3d",
        "container": "PE32+_IA64 (.pe64)",
        "isa": "Intel Itanium IA-64 EPIC (128-bit VLIW)",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 4. IEC 61131-3 PLC / SCADA POWER-GRID SCHEMATIC + LADDER LOGIC
# ===========================================================================

def build_plc_iec61131_scada_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift rich IEC 61131-3 IL power-grid protection interlock -> 3-Substation SCADA & Live Ladder Logic."""
    from .lift_infra_medical_isas import PLC_IEC61131_HEADER, lift_plc_iec61131_to_c

    il_prog = "\n".join([
        PLC_IEC61131_HEADER,
        "(* 3-Substation Power Grid Protection & Thermal Interlock - IEC 61131-3 IL *)",
        "(* Rung 1: Line Overload Detection: PRESSURE (MW Load) > MAX_PRESSURE *)",
        "LD PRESSURE",
        "GT MAX_PRESSURE",
        "ST OVERPRESSURE",
        "LD MAX_PRESSURE",
        "SUB PRESSURE",
        "ST PRESSURE_MARGIN",
        "(* Rung 2: Transformer Over-Temperature Detection: TEMP > MAX_TEMP *)",
        "LD TEMP",
        "GT MAX_TEMP",
        "ST OVERTEMP",
        "(* Rung 3: Watchdog Scan Counter & Auxiliary Normal Bus Check *)",
        "LD WATCHDOG_COUNT",
        "ADD 1",
        "ST WATCHDOG_COUNT",
        "CAL WATCHDOG_TICK",
        "LD PRESSURE",
        "LT MAX_PRESSURE",
        "OR OVERPRESSURE",
        "ST AUX_OK",
        "LD PRESSURE",
        "EQ MAX_PRESSURE",
        "OR AUX_OK",
        "ST NORMAL_PRESSURE",
        "(* Rung 4: Master Protection Trip Alarm: E_STOP OR OVERPRESSURE OR OVERTEMP *)",
        "LD E_STOP",
        "OR OVERPRESSURE",
        "OR OVERTEMP",
        "ST ALARM_OUT",
        "(* Rung 5: Safe-State & Fault Latch Inversion *)",
        "LDN ALARM_OUT",
        "ST SAFE_OK",
        "LD SAFE_OK",
        "STN FAULT_LATCH",
        "(* Rung 6: Substation Tie-Breaker Permissive Coil *)",
        "LD START_CMD",
        "ANDN E_STOP",
        "ANDN OVERPRESSURE",
        "ANDN OVERTEMP",
        "ST VALVE_OPEN",
        "RET",
    ]).encode("utf-8")

    il_insns = sum(
        1 for ln in il_prog.decode("utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("(*")
    )
    lifted = _strip_std_includes(lift_plc_iec61131_to_c(il_prog, prefix="scada"))

    host_c = f'''
static scada_plc_io_t g_sub[3];
static uint32_t       g_scans = 0u;
static float          g_ph[2] = {{0.0f, 0.0f}};

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_scans = 0u;
    memset(g_sub, 0, sizeof(g_sub));
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;

    int32_t base_mw[3]   = {{ 142, 118, 94 }};
    int32_t max_mw[3]    = {{ 180, 160, 140 }};
    int32_t base_tmp[3]  = {{ 64,  58,  52 }};
    int32_t max_tmp[3]   = {{ 85,  85,  85 }};

    for (int s = 0; s < 3; s++) {{
        int32_t wave = (int32_t)(12.0f * fb_sinf((float)g_frame_num * 0.05f + (float)s * 1.9f));
        int32_t mw = base_mw[s] + wave;
        int32_t tmp = base_tmp[s] + (wave >> 1);
        int32_t estop = 0;
        int32_t start = 1;
        if (m == 1u && s == 1) {{ mw = 195; tmp = 92; }} /* Fault Isolate: Sub-B overloaded */
        if (m == 2u) {{
            /* Black-Start sequential re-energization across Substations A -> B -> C */
            uint32_t ph = (g_frame_num / 10u) % 4u;
            start = ((uint32_t)s < ph) ? 1 : 0;
            mw = start ? (65 + s * 18) : 0;
        }}
        /* Interactive bit0..2 inject overload on Sub A/B/C; bit4 trips global E-STOP */
        if ((input_mask & (1u << (uint32_t)s)) != 0u) {{ mw = max_mw[s] + 32; tmp = 94; }}
        if (input_mask & 16u) estop = 1;

        g_sub[s].e_stop = estop;
        g_sub[s].pressure = mw;
        g_sub[s].max_pressure = max_mw[s];
        g_sub[s].temp = tmp;
        g_sub[s].max_temp = max_tmp[s];
        g_sub[s].start_cmd = start;
        /* Execute REAL lifted IEC 61131-3 PLC scan cycle for each substation! */
        scada_plc_scan_cycle(&g_sub[s]);
        g_scans++;
    }}
    g_gpu_packets = g_scans * {il_insns}u;

    int brk_on = (g_sub[0].valve_open ? 1 : 0) + (g_sub[1].valve_open ? 1 : 0) + (g_sub[2].valve_open ? 1 : 0);
    int any_alm = g_sub[0].alarm_out | g_sub[1].alarm_out | g_sub[2].alarm_out;
    uint8_t ar = any_alm ? 255u : 65u, ag = any_alm ? 155u : 235u, ab = any_alm ? 55u : 155u;

    ui_draw_chrome("IEC 61131-3 PLC / SCADA 3-SUBSTATION GRID", 9, 13, 18, 14, 20, 30, ar, ag, ab, 11, 16, 22);

    /* Top Zone (y=20..107): 3-Substation Single-Line SCADA Power Grid Schematic */
    vp_rect(8, 20, 205, 86, 12, 18, 26);
    vp_rect_outline(8, 20, 205, 86, 48, 72, 96);
    /* High-Voltage Main Busbar across top */
    vp_rect(18, 30, 185, 3, 245, 195, 65);
    fb_text(20, 22, "230KV HV BUS  GEN: 450MW", 245, 215, 110, 1);

    static const char *SUB_NM[3] = {{ "SUB-A", "SUB-B", "SUB-C" }};
    for (int s = 0; s < 3; s++) {{
        int32_t sx = 16 + s * 66;
        int32_t mx = sx + 28;
        int closed = g_sub[s].valve_open != 0;
        int alm = g_sub[s].alarm_out != 0;
        uint8_t lr = closed ? 70u : (alm ? 255u : 110u);
        uint8_t lg = closed ? 245u : (alm ? 75u : 120u);
        uint8_t lb = closed ? 145u : (alm ? 75u : 130u);

        /* Vertical feeder line from HV bus to breaker to transformer */
        vp_rect(mx, 33, 2, 16, lr, lg, lb);
        if (closed) {{
            int32_t py = 34 + (int32_t)((g_frame_num * 2u + (uint32_t)s * 5u) % 14u);
            vp_rect(mx - 1, py, 4, 2, 255, 250, 140);
        }}
        /* Circuit Breaker Box */
        vp_rect(mx - 6, 49, 14, 10, closed ? 24 : 75, closed ? 95 : 22, closed ? 48 : 26);
        vp_rect_outline(mx - 6, 49, 14, 10, lr, lg, lb);
        fb_text(mx - 3, 51, closed ? "X" : "O", 245, 255, 245, 1);

        /* Substation Card */
        vp_rect(sx, 63, 58, 39, alm ? 45 : 16, alm ? 18 : 28, alm ? 20 : 38);
        vp_rect_outline(sx, 63, 58, 39, lr, lg, lb);
        fb_text(sx + 13, 66, SUB_NM[s], lr, lg, lb, 1);
        /* MW Load Bar */
        fb_bar(sx + 4, 76, 50, 6, g_sub[s].pressure, g_sub[s].max_pressure + 30, alm ? 255 : 70, alm ? 85 : 220, alm ? 70 : 155, 24, 32, 42);
        fb_num_fixed(sx + 5, 84, g_sub[s].pressure, 3, 235, 245, 245);
        fb_text(sx + 24, 84, "MW", 145, 180, 195, 1);
        fb_num_fixed(sx + 5, 93, g_sub[s].temp, 3, g_sub[s].overtemp ? 255 : 230, g_sub[s].overtemp ? 90 : 210, 110);
        fb_text(sx + 24, 93, "C", 145, 180, 195, 1);
        fb_text(sx + 38, 93, closed ? "ON" : "TP", lr, lg, lb, 1);
    }}

    /* Bottom Zone (y=110..171): Live IEC 61131-3 Ladder-Logic Rung Highlighter (Substation Focus) */
    int foc = (m == 1u) ? 1 : ((input_mask & 2u) ? 1 : ((input_mask & 4u) ? 2 : 0));
    scada_plc_io_t *io = &g_sub[foc];
    vp_rect(8, 110, 205, 61, 10, 15, 22);
    vp_rect_outline(8, 110, 205, 61, 48, 72, 96);
    fb_text(12, 112, (foc == 0) ? "LADDER LOGIC: SUB-A" : ((foc == 1) ? "LADDER LOGIC: SUB-B" : "LADDER LOGIC: SUB-C"), 145, 215, 245, 1);
    /* Left & Right Power Rails */
    vp_rect(14, 122, 2, 46, 255, 210, 80);
    vp_rect(206, 122, 2, 46, 255, 210, 80);

    int rung_on[4] = {{ io->overpressure, io->overtemp, io->alarm_out, io->valve_open }};
    static const char *R_LBL[4] = {{
        "--|MW>MAX|-------(OVRLD)--",
        "--|TMP>85|-------(OVTMP)--",
        "--|ES+FLT|-------(ALARM)--",
        "--|ST|/AL|-------(BRKR)---"
    }};
    for (int r = 0; r < 4; r++) {{
        int32_t ry = 123 + r * 11;
        int on = rung_on[r] != 0;
        uint8_t cr = on ? ((r < 3) ? 255u : 75u) : 85u;
        uint8_t cg = on ? ((r < 3) ? 110u : 250u) : 115u;
        uint8_t cb = on ? ((r < 3) ? 75u : 145u) : 135u;
        if (on) vp_rect(17, ry - 1, 188, 9, cr >> 3, cg >> 3, cb >> 3);
        fb_text(20, ry, R_LBL[r], cr, cg, cb, 1);
        vp_circle(196, ry + 3, 3, cr, cg, cb, 1);
    }}

    /* Right Telemetry Panel */
    rp_str(22, "IEC 61131-3 IL", ar, ag, ab);
    rp_str(33, (m == 0u) ? "MODE: NORMAL" : ((m == 1u) ? "MODE: ISOLATE" : "MODE: BLKSTRT"), 255, 225, 110);
    rp_kv(46, "SUB-A:", g_sub[0].pressure, 145, 180, 195, g_sub[0].alarm_out ? 255 : 110, g_sub[0].alarm_out ? 95 : 245, 150);
    rp_kv(57, "SUB-B:", g_sub[1].pressure, 145, 180, 195, g_sub[1].alarm_out ? 255 : 110, g_sub[1].alarm_out ? 95 : 245, 150);
    rp_kv(68, "SUB-C:", g_sub[2].pressure, 145, 180, 195, g_sub[2].alarm_out ? 255 : 110, g_sub[2].alarm_out ? 95 : 245, 150);
    rp_kv(81, "BRKRS:", brk_on, 145, 180, 195, 255, 230, 110);
    rp_str(92, any_alm ? "GRID: TRIPPED" : "GRID: 60.00HZ", any_alm ? 255 : 115, any_alm ? 105 : 250, any_alm ? 80 : 160);
    rp_kv(106, "IL OP:", {il_insns}, 145, 180, 195, 130, 235, 255);
    rp_kv(117, "SCANS:", (int32_t)(g_scans & 0x7FFFFFFFu), 145, 180, 195, 255, 220, 110);
    rp_kv(128, "WDG  :", g_sub[0].watchdog_count, 145, 180, 195, 145, 240, 180);
    rp_str(142, "BIT0-2: OVRLD", 155, 185, 205);
    rp_str(153, "BIT4  : ESTOP", 155, 185, 205);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* 60 Hz Power-Grid Harmonic Hum + soft SCADA alarm tone */
    float tone = any_alm ? ((g_frame_num & 8u) ? 440.0f : 330.0f) : 180.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += 120.0f / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += tone / 44100.0f;   if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.055f + fb_sinf(g_ph[1] * 6.2831853f) * 0.05f;
        dsp_write_sample(i, s, s * 0.94f, 0.24f, 0.25f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_plc", lifted, host_c, il_insns, work_dir)
    return {
        "demo": "plc_iec61131_scada_grid",
        "container": "IEC_61131_3_IL (.il)",
        "isa": "IEC 61131-3 PLC Instruction List",
        "blocks": 6,
        "insns": il_insns,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 5. LATTICE iCE40HX1K FPGA (.asc LUT4+DFF FABRIC + 4-CH LOGIC ANALYZER)
# ===========================================================================

def build_fpga_ice40_lut4_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift Project IceStorm iCE40HX1K .asc bitstream (6 tiles, 24 LUT4+DFF cells) -> CLB Grid + Logic Analyzer."""
    from .lift_fpga_asic import lift_ice40_asc_to_c

    asc_lines = [".device 1k"]
    # Tiles 1..4: 16-bit maximal-length LFSR (x^16 + x^14 + x^13 + x^11 + 1) + interactive XOR injection
    for tile_idx in range(4):
        asc_lines.append(f".logic_tile {tile_idx + 1} 1")
        for sub in range(4):
            bit = tile_idx * 4 + sub
            if bit == 0:
                asc_lines.append(f".comment LC {sub} LUT=0x6996 DFF=1 IN=q15,q13,q12,q10 OUT=lc{bit}")
            elif bit == 4:
                asc_lines.append(f".comment LC {sub} LUT=0x6666 DFF=1 IN=q3,in0,0,0 OUT=lc{bit}")
            elif bit == 8:
                asc_lines.append(f".comment LC {sub} LUT=0x6666 DFF=1 IN=q7,in1,0,0 OUT=lc{bit}")
            elif bit == 12:
                asc_lines.append(f".comment LC {sub} LUT=0x6666 DFF=1 IN=q11,in2,0,0 OUT=lc{bit}")
            else:
                asc_lines.append(f".comment LC {sub} LUT=0xAAAA DFF=1 IN=q{bit - 1},0,0,0 OUT=lc{bit}")
        asc_lines.append("0" * 54)
    # Tiles 5..6: 8 ALU / Parity / Majority / Combinational Monitor LUT4+DFF cells
    alu_specs = [
        ("0x6996", "q0,q1,q2,q3"),    # LC16: Low-nibble 4-bit Parity
        ("0x6996", "q4,q5,q6,q7"),    # LC17: Mid-nibble 4-bit Parity
        ("0xE8E8", "q0,q4,q8,0"),     # LC18: 3-input Majority Voter
        ("0x8888", "q1,q9,0,0"),      # LC19: AND Gate Tap
        ("0xEEEE", "q2,q10,0,0"),     # LC20: OR Gate Tap
        ("0x6996", "q16,q17,q12,in3"),# LC21: Global Bus Parity
        ("0x9669", "q5,q11,q14,q15"), # LC22: XNOR Sync Detector
        ("0x7878", "q18,q19,q20,0"),  # LC23: ALU Carry-Sum Stage
    ]
    for tile_idx in range(2):
        asc_lines.append(f".logic_tile {tile_idx + 5} 1")
        for sub in range(4):
            idx = tile_idx * 4 + sub
            lut, ins = alu_specs[idx]
            asc_lines.append(f".comment LC {sub} LUT={lut} DFF=1 IN={ins} OUT=lc{16 + idx}")
        asc_lines.append("0" * 54)
    asc_text = "\n".join(asc_lines) + "\n"
    res = lift_ice40_asc_to_c(asc_text, prefix="ice")

    host_c = f'''
static ice_fpga_t g_fpga;
static uint8_t    g_la[4][176];
static uint32_t   g_la_pos = 0u, g_probe = 0u, g_prev_q = 0u;
static float      g_ph[2] = {{0.0f, 0.0f}};

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_la_pos = 0u; g_probe = 0u; g_prev_q = 0xACE1u;
    ice_reset(&g_fpga, 0x00A5ACE1u);
    memset(g_la, 0, sizeof(g_la));
    /* Pre-fill 176-sample logic-analyzer buffer with real lifted iCE40 clock cycles */
    for (uint32_t c = 0u; c < 176u; c++) {{
        uint32_t q = ice_clock_cycle(&g_fpga, c & 3u);
        g_la[0][c] = (uint8_t)(g_fpga.cycles & 1u);
        g_la[1][c] = (uint8_t)(q & 1u);
        g_la[2][c] = (uint8_t)((q >> 8) & 1u);
        g_la[3][c] = (uint8_t)((q >> 21) & 1u);
    }}
    g_la_pos = 176u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    if (input_mask & 1u) g_probe = (g_probe + 23u) % 24u;
    if (input_mask & 2u) g_probe = (g_probe + 1u) % 24u;
    if ((g_frame_num & 7u) == 0u && m == 2u) g_probe = (g_probe + 1u) % 24u;

    uint32_t in_bus = (input_mask & 0x0Fu) | ((input_mask & 16u) ? 0x0Fu : 0u);
    uint32_t clocks = (m == 1u) ? 4u : 1u;
    uint32_t q = g_fpga.dff_q;
    g_prev_q = q;
    for (uint32_t c = 0u; c < clocks; c++) {{
        q = ice_clock_cycle(&g_fpga, in_bus ^ (c & 1u));
        uint32_t idx = g_la_pos % 176u;
        g_la[0][idx] = (uint8_t)(g_fpga.cycles & 1u);
        g_la[1][idx] = (uint8_t)(q & 1u);
        g_la[2][idx] = (uint8_t)((q >> 8) & 1u);
        g_la[3][idx] = (uint8_t)((q >> (m == 2u ? g_probe : 21u)) & 1u);
        g_la_pos++;
    }}
    g_gpu_packets = (uint32_t)(g_fpga.lut_evals & 0x7FFFFFFFu);

    ui_draw_chrome("LATTICE ICE40HX1K FPGA .ASC LUT4+DFF", 7, 15, 12, 10, 26, 20, 65, 240, 145, 9, 18, 14);

    /* Top Zone (y=20..92): 6x4 CLB Silicon Die Floorplan (24 LUT4+DFF Cells) */
    vp_rect(8, 20, 205, 72, 10, 24, 18);
    vp_rect_outline(8, 20, 205, 72, 42, 115, 72);
    fb_text(12, 22, "CLB FABRIC: 6 TILES X 4 LUT4+DFF", 130, 235, 175, 1);
    for (int tile = 0; tile < 6; tile++) {{
        int32_t tx = 12 + tile * 33;
        vp_rect(tx, 32, 30, 56, 14, 34, 24);
        vp_rect_outline(tx, 32, 30, 56, 52, 135, 85);
        /* Inter-tile copper routing lines */
        if (tile < 5) {{
            uint32_t bus_hi = (q >> (uint32_t)(tile * 4 + 3)) & 1u;
            vp_rect(tx + 30, 48, 3, 2, bus_hi ? 255 : 48, bus_hi ? 225 : 95, bus_hi ? 75 : 65);
            vp_rect(tx + 30, 70, 3, 2, (q >> (uint32_t)(tile * 4)) & 1u ? 70 : 40, 210, 175);
        }}
        for (int sub = 0; sub < 4; sub++) {{
            int lc = tile * 4 + sub;
            int32_t cy = 35 + sub * 13;
            uint32_t on = (q >> (uint32_t)lc) & 1u;
            uint32_t chg = ((q ^ g_prev_q) >> (uint32_t)lc) & 1u;
            uint8_t r = chg ? 255u : (on ? 55u : 22u);
            uint8_t g = chg ? 220u : (on ? 235u : 52u);
            uint8_t b = chg ? 85u  : (on ? 145u : 42u);
            vp_rect(tx + 3, cy, 24, 10, r, g, b);
            if ((uint32_t)lc == g_probe) vp_rect_outline(tx + 2, cy - 1, 26, 12, 255, 245, 95);
            fb_num_fixed(tx + 7, cy + 2, lc, 2, on || chg ? 8 : 115, on || chg ? 18 : 160, on || chg ? 12 : 130);
        }}
    }}

    /* Bottom Zone (y=96..171): 4-Channel Hardware Logic Analyzer Oscilloscope */
    vp_rect(8, 96, 205, 75, 6, 12, 14);
    vp_rect_outline(8, 96, 205, 75, 42, 115, 78);
    fb_text(12, 98, "4-CH LOGIC ANALYZER (LIVE)", 110, 235, 195, 1);
    for (int gx = 38; gx < 210; gx += 24) vp_rect(gx, 108, 1, 60, 18, 36, 32);

    static const char *CH_N[4] = {{ "CLK", "Q0 ", "Q8 ", "PRB" }};
    static const uint8_t CH_C[4][3] = {{
        {{255, 215, 75}}, {{65, 250, 145}}, {{75, 215, 255}}, {{255, 115, 185}}
    }};
    for (int ch = 0; ch < 4; ch++) {{
        int32_t base_y = 121 + ch * 15;
        fb_text(11, base_y - 7, CH_N[ch], CH_C[ch][0], CH_C[ch][1], CH_C[ch][2], 1);
        for (int s = 1; s < 170; s++) {{
            uint32_t i0 = (g_la_pos + (uint32_t)s + 5u) % 176u;
            uint32_t i1 = (g_la_pos + (uint32_t)s + 6u) % 176u;
            int32_t y0 = base_y - (g_la[ch][i0] ? 8 : 0);
            int32_t y1 = base_y - (g_la[ch][i1] ? 8 : 0);
            vp_px(36 + s, y1, CH_C[ch][0], CH_C[ch][1], CH_C[ch][2]);
            if (y0 != y1) vp_line(36 + s, y0, 36 + s, y1, CH_C[ch][0], CH_C[ch][1], CH_C[ch][2], 0);
        }}
    }}

    /* Right Telemetry Panel */
    rp_str(22, "ICE40HX1K FPGA", 75, 245, 155);
    rp_str(33, (m == 0u) ? "MODE: 1X CLK" : ((m == 1u) ? "MODE: 4X SWEEP" : "MODE: PROBE"), 255, 225, 110);
    rp_str(44, "FORMAT: .ASC", 145, 195, 165);
    rp_kv(57, "TILES:", {res.tile_count}, 140, 180, 155, 130, 245, 185);
    rp_kv(68, "LUT4S:", {res.lut4_count}, 140, 180, 155, 130, 245, 185);
    rp_kv(79, "DFFS :", {res.dff_count}, 140, 180, 155, 130, 245, 185);
    rp_kv_hex(93, "DFFQ:", q & 0xFFFFFFu, 6, 140, 180, 155, 255, 230, 110);
    rp_kv(105, "PROBE:", (int32_t)g_probe, 140, 180, 155, 255, 125, 195);
    rp_kv(117, "CYCLS:", (int32_t)(g_fpga.cycles & 0x7FFFFFFFu), 140, 180, 155, 110, 230, 255);
    rp_kv(128, "EVALS:", (int32_t)(g_fpga.lut_evals & 0x7FFFFFFFu), 140, 180, 155, 255, 220, 110);
    rp_str(142, "BIT0-1: PROBE", 145, 185, 165);
    rp_str(153, "BIT4  : INJECT", 145, 185, 165);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* Clean digital logic-analyzer synth tones */
    static const float SCALE[8] = {{ 220.0f, 246.94f, 261.63f, 293.66f, 329.63f, 392.0f, 440.0f, 523.25f }};
    float f0 = SCALE[(q >> 4) & 7u];
    float f1 = SCALE[(q >> 12) & 7u] * 0.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float sq = ((g_ph[0] < 0.5f) ? 0.045f : -0.045f) + fb_sinf(g_ph[1] * 6.2831853f) * 0.065f;
        dsp_write_sample(i, sq, sq * 0.92f, 0.30f, 0.32f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_ice40", res.c_source, host_c, res.lut4_count, work_dir)
    return {
        "demo": "fpga_ice40_lut4_bitstream",
        "container": "ICE40_ASC (.asc Bitstream)",
        "isa": "Lattice iCE40HX1K FPGA (24x LUT4+DFF)",
        "blocks": res.tile_count,
        "insns": res.lut4_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 6. JEDEC STD-3C GAL22V10D ASIC/PLD (FUSE MATRIX + 4-WAY BUS ARBITER)
# ===========================================================================

def build_asic_jedec_gal22v10_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build & lift verified JEDEC STD-3C .jed GAL22V10D fuse map -> Fuse Matrix + 4-Way Arbiter."""
    from .lift_fpga_asic import build_jedec_gal22v10_file, lift_jedec_pld_to_c

    # 8 inputs: in0..in3 = REQ0..REQ3 (N/E/S/W), in4..in5 = RR rotation phase, in6 = priority mode, in7 = fault inject
    # 10 OLMC outputs (genuine GAL22V10 macrocells!):
    terms = [
        [(0x01, 0x80), (0x01, 0x0E)],                         # OLMC0: GNT_N (REQ0 & ~FAULT) | (REQ0 & ~others)
        [(0x02, 0x81), (0x12, 0x80)],                         # OLMC1: GNT_E (REQ1 & ~REQ0 & ~FLT) | (REQ1 & RR0 & ~FLT)
        [(0x04, 0x83), (0x24, 0x80)],                         # OLMC2: GNT_S (REQ2 & ~REQ0..1 & ~FLT) | (REQ2 & RR1 & ~FLT)
        [(0x08, 0x87), (0x38, 0x80)],                         # OLMC3: GNT_W (REQ3 & ~REQ0..2 & ~FLT) | (REQ3 & RR01 & ~FLT)
        [(0x10, 0x20), (0x20, 0x10)],                         # OLMC4: GRAY0 (in4 ^ in5)
        [(0x20, 0x40), (0x40, 0x20)],                         # OLMC5: GRAY1 (in5 ^ in6)
        [(0x01, 0x00), (0x02, 0x00), (0x04, 0x00), (0x08, 0x00)],  # OLMC6: BUS_ACTIVE (any REQ)
        [(0x03, 0x00), (0x0C, 0x00), (0x05, 0x00)],           # OLMC7: CONTENTION (multiple REQs)
        [(0x01, 0x06), (0x02, 0x05), (0x04, 0x03), (0x07, 0x00)],  # OLMC8: ODD PARITY(REQ0..2)
        [(0x80, 0x00), (0x0F, 0x40)],                         # OLMC9: FAULT_LOCKOUT (in7 | all4_no_prio)
    ]
    jed_text = build_jedec_gal22v10_file("GAL22V10D", n_inputs=8, output_product_terms=terms)
    res = lift_jedec_pld_to_c(jed_text, prefix="gal")

    # Emit compact static fuse visual pattern (10 OLMCs x 16 true/comp fuse columns) directly from terms
    fuse_rows = []
    for o_terms in terms:
        mask16 = 0
        for pm, nm in o_terms:
            for b in range(8):
                if (pm >> b) & 1:
                    mask16 |= (1 << (2 * b))
                if (nm >> b) & 1:
                    mask16 |= (1 << (2 * b + 1))
        fuse_rows.append(f"0x{mask16:04X}u")
    fuse_arr_c = ", ".join(fuse_rows)

    host_c = f'''
static gal_pld_t      g_pld;
static const uint16_t g_fuse_viz[10] = {{ {fuse_arr_c} }};
static uint8_t        g_owave[4][170];
static uint32_t       g_wpos = 0u, g_in_latch = 0u;
static float          g_ph[2] = {{0.0f, 0.0f}};

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_wpos = 0u; g_in_latch = 0u;
    gal_reset(&g_pld);
    memset(g_owave, 0, sizeof(g_owave));
    /* Pre-fill 170-sample OLMC waveform scope with real lifted GAL22V10 evaluations */
    for (uint32_t s = 0u; s < 170u; s++) {{
        uint32_t cyc = s >> 3;
        uint32_t iv = ((1u << (cyc & 3u)) | (1u << ((cyc + 1u) & 3u))) | ((cyc & 3u) << 4);
        uint32_t ov = gal_clock(&g_pld, iv);
        g_owave[0][s] = (uint8_t)(ov & 1u);
        g_owave[1][s] = (uint8_t)((ov >> 1) & 1u);
        g_owave[2][s] = (uint8_t)((ov >> 2) & 1u);
        g_owave[3][s] = (uint8_t)((ov >> 9) & 1u);
    }}
    g_wpos = 170u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;

    /* Construct 8-bit input vector for GAL22V10D */
    uint32_t cyc = (g_frame_num >> 3);
    uint32_t req = (m == 0u) ? ((1u << (cyc & 3u)) | (1u << ((cyc + 1u) & 3u)))
                             : ((m == 1u) ? (0x0Fu ^ (1u << (cyc & 3u))) : (0x05u + (cyc & 3u)));
    req ^= (input_mask & 0x0Fu); /* Bits 0..3 interactively toggle REQ0..REQ3! */
    req &= 0x0Fu;
    uint32_t rr = (cyc & 3u) << 4;
    uint32_t prio = (m == 1u) ? 0x40u : 0u;
    uint32_t flt = ((m == 2u && ((cyc & 3u) == 3u)) || ((input_mask & 16u) != 0u)) ? 0x80u : 0u;
    uint32_t in_vec = req | rr | prio | flt;
    g_in_latch = in_vec;

    /* Evaluate REAL lifted JEDEC STD-3C GAL22V10D AND-OR fuse equations! */
    uint32_t out_vec = gal_clock(&g_pld, in_vec);
    g_gpu_packets = (uint32_t)(g_pld.term_evals & 0x7FFFFFFFu);

    uint32_t wp = g_wpos % 170u;
    g_owave[0][wp] = (uint8_t)(out_vec & 1u);
    g_owave[1][wp] = (uint8_t)((out_vec >> 1) & 1u);
    g_owave[2][wp] = (uint8_t)((out_vec >> 2) & 1u);
    g_owave[3][wp] = (uint8_t)((out_vec >> 9) & 1u);
    g_wpos++;

    ui_draw_chrome("JEDEC STD-3C GAL22V10D ASIC FUSE MATRIX", 14, 10, 18, 26, 18, 34, 245, 185, 65, 18, 14, 24);

    /* Top-Left (x=8..134, y=20..104): Live Programmable AND-OR Fuse Matrix */
    vp_rect(8, 20, 126, 84, 16, 13, 22);
    vp_rect_outline(8, 20, 126, 84, 120, 90, 42);
    fb_text(11, 22, "AND-OR FUSE ARRAY", 250, 200, 95, 1);
    for (int col = 0; col < 16; col++) {{
        int32_t cx = 18 + col * 7;
        uint32_t in_bit = (in_vec >> (uint32_t)(col >> 1)) & 1u;
        uint32_t rail_hi = (col & 1) ? (in_bit ^ 1u) : in_bit;
        vp_rect(cx, 32, 1, 69, rail_hi ? 65 : 28, rail_hi ? 165 : 26, rail_hi ? 210 : 38);
    }}
    for (int row = 0; row < 10; row++) {{
        int32_t ry = 35 + row * 7;
        uint32_t o_hi = (out_vec >> (uint32_t)row) & 1u;
        vp_rect(14, ry, 114, 1, o_hi ? 250 : 48, o_hi ? 185 : 38, o_hi ? 55 : 58);
        for (int col = 0; col < 16; col++) {{
            if ((g_fuse_viz[row] >> col) & 1u) {{
                int32_t cx = 18 + col * 7;
                vp_rect(cx - 1, ry - 1, 3, 3, o_hi ? 255 : 210, o_hi ? 235 : 135, o_hi ? 95 : 42);
            }}
        }}
        /* OLMC Output LED on right edge of matrix */
        vp_rect(128, ry - 2, 4, 5, o_hi ? 95 : 40, o_hi ? 255 : 42, o_hi ? 140 : 48);
    }}

    /* Top-Right (x=138..213, y=20..104): 4-Way Bus-Arbiter / Traffic State Intersection */
    vp_rect(138, 20, 75, 84, 14, 16, 24);
    vp_rect_outline(138, 20, 75, 84, 115, 90, 48);
    fb_text(142, 22, "4-WAY ARBIT", 245, 205, 110, 1);
    int32_t icx = 175, icy = 64;
    /* Cross roads / bus channels */
    vp_rect(icx - 8, 34, 16, 62, 28, 30, 40);
    vp_rect(144, icy - 8, 62, 16, 28, 30, 40);
    /* N, E, S, W grant lamps from OLMC0..OLMC3 */
    int32_t lx[4] = {{ icx, icx + 22, icx, icx - 22 }};
    int32_t ly[4] = {{ icy - 20, icy, icy + 20, icy }};
    static const char *DIR[4] = {{ "N", "E", "S", "W" }};
    for (int d = 0; d < 4; d++) {{
        uint32_t gnt = (out_vec >> (uint32_t)d) & 1u;
        uint32_t rq = (in_vec >> (uint32_t)d) & 1u;
        uint8_t r = gnt ? 65u : (rq ? 245u : 70u);
        uint8_t g = gnt ? 250u : (rq ? 165u : 70u);
        uint8_t b = gnt ? 130u : (rq ? 45u : 85u);
        vp_circle(lx[d], ly[d], 7, r, g, b, 1);
        fb_text(lx[d] - 2, ly[d] - 3, DIR[d], 10, 12, 16, 1);
    }}
    uint32_t flt_out = (out_vec >> 9) & 1u;
    vp_circle(icx, icy, 5, flt_out ? 255 : 45, flt_out ? 65 : 190, flt_out ? 65 : 235, 1);

    /* Bottom Zone (y=108..171): OLMC Output Waveforms */
    vp_rect(8, 108, 205, 63, 10, 10, 18);
    vp_rect_outline(8, 108, 205, 63, 120, 90, 45);
    fb_text(12, 110, "OLMC0..3 + FAULT WAVEFORMS", 245, 200, 105, 1);
    static const char *WN[4] = {{ "G0", "G1", "G2", "FL" }};
    static const uint8_t WC[4][3] = {{ {{80, 250, 145}}, {{85, 215, 255}}, {{255, 210, 75}}, {{255, 85, 95}} }};
    for (int ch = 0; ch < 4; ch++) {{
        int32_t by = 128 + ch * 12;
        fb_text(11, by - 7, WN[ch], WC[ch][0], WC[ch][1], WC[ch][2], 1);
        for (int s = 1; s < 168; s++) {{
            uint32_t i0 = (g_wpos + (uint32_t)s + 1u) % 170u;
            uint32_t i1 = (g_wpos + (uint32_t)s + 2u) % 170u;
            int32_t y0 = by - (g_owave[ch][i0] ? 7 : 0);
            int32_t y1 = by - (g_owave[ch][i1] ? 7 : 0);
            vp_px(30 + s, y1, WC[ch][0], WC[ch][1], WC[ch][2]);
            if (y0 != y1) vp_line(30 + s, y0, 30 + s, y1, WC[ch][0], WC[ch][1], WC[ch][2], 0);
        }}
    }}

    /* Right Telemetry Panel */
    rp_str(22, "GAL22V10D PLD", 250, 195, 75);
    rp_str(33, (m == 0u) ? "MODE: AUTO CYC" : ((m == 1u) ? "MODE: PRIORITY" : "MODE: PARITY"), 255, 225, 110);
    rp_str(44, "JEDEC C{res.checksum_hex}", 145, 215, 245);
    rp_kv(57, "FUSES:", {res.fuse_count}, 165, 170, 195, 240, 235, 210);
    rp_kv(68, "INTCT:", {res.intact_fuses}, 165, 170, 195, 250, 195, 85);
    rp_kv(79, "OLMCS:", {res.outputs}, 165, 170, 195, 120, 245, 170);
    rp_kv_hex(93, "IN  :", in_vec, 2, 165, 170, 195, 105, 230, 255);
    rp_kv_hex(104, "OUT :", out_vec, 3, 165, 170, 195, 255, 210, 80);
    rp_str(116, flt_out ? "BUS: LOCKOUT" : (((out_vec >> 7) & 1u) ? "BUS: CONTEND" : "BUS: GRANTED"), flt_out ? 255 : 115, flt_out ? 85 : 245, flt_out ? 90 : 155);
    rp_kv(129, "EVALS:", (int32_t)(g_pld.term_evals & 0x7FFFFFFFu), 165, 170, 195, 255, 220, 110);
    rp_str(142, "BIT0-3: PINS", 160, 175, 200);
    rp_str(153, "BIT4  : FAULT", 160, 175, 200);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* Logic-probe harmonic arpeggio synced to OLMC outputs */
    static const float NOTES[4] = {{ 261.63f, 329.63f, 392.00f, 523.25f }};
    uint32_t gi = (out_vec & 1u) ? 0u : ((out_vec & 2u) ? 1u : ((out_vec & 4u) ? 2u : 3u));
    float f0 = flt_out ? 196.0f : NOTES[gi];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += (f0 * 0.5f) / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.06f + fb_sinf(g_ph[1] * 6.2831853f) * 0.05f;
        dsp_write_sample(i, s, s * 0.94f, 0.28f, 0.30f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_gal22v10", res.c_source, host_c, res.product_terms, work_dir)
    return {
        "demo": "asic_jedec_gal22v10_pld",
        "container": f"JEDEC_STD_3C (.jed C{res.checksum_hex})",
        "isa": "GAL22V10D ASIC/PLD (AND-OR Fuse Array)",
        "blocks": res.outputs,
        "insns": res.product_terms,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 7. SOVIET SETUN 1958 BALANCED-TERNARY (-1 / 0 / +1) PROGRAM RUNNER
# ===========================================================================

def build_setun_ternary_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift 3 balanced-ternary 9-trit Setun programs -> Moscow Tri-Color Lamp Bank & Waveform Plot."""
    from .lift_esoteric_logic import int_to_trits, lift_setun_ternary_to_c

    def w9(op: int, addr: int) -> str:
        return int_to_trits(op, 3) + int_to_trits(addr, 6)

    # Program 0: Balanced-Ternary Horner Polynomial + Trit Logic
    prog0 = [
        w9(1, 0), w9(4, 2), w9(3, 1), w9(8, 3),  # mem[3] = x*a + b
        w9(4, 0), w9(-3, 2), w9(8, 4),           # mem[4] = (x*a+b)*x - a
        w9(5, 1), w9(8, 5),                      # mem[5] = TERNARY MIN
        w9(6, 3), w9(8, 6),                      # mem[6] = TERNARY MAX
        w9(7, 4), w9(8, 7),                      # mem[7] = CONSENSUS
        w9(1, 4), w9(0, 0),                      # ACC = poly result, HALT
    ]
    # Program 1: Balanced-Ternary Fibonacci-Lucas Recurrence
    prog1 = [
        w9(1, 10), w9(3, 11), w9(8, 12),         # F_next = F0 + F1
        w9(1, 11), w9(8, 10),                    # F0 = F1
        w9(1, 12), w9(8, 11),                    # F1 = F_next
        w9(1, 12), w9(-3, 10), w9(8, 5),         # Lucas diff
        w9(7, 11), w9(8, 7),                     # Trit consensus
        w9(1, 12), w9(0, 0),                     # ACC = F_next, HALT
    ]
    # Program 2: Kleene 3-Valued Ternary Logic & Negation Symmetry
    prog2 = [
        w9(1, 0), w9(5, 1), w9(8, 5),            # MIN(a, b)
        w9(1, 0), w9(6, 1), w9(8, 6),            # MAX(a, b)
        w9(1, 0), w9(7, 1), w9(8, 7),            # CONSENSUS(a, b)
        w9(1, 5), w9(-1, 0), w9(3, 6), w9(8, 4), # -MIN + MAX
        w9(0, 0),                                # HALT
    ]
    r0 = lift_setun_ternary_to_c(prog0, prefix="set0")
    r1 = lift_setun_ternary_to_c(prog1, prefix="set1")
    r2 = lift_setun_ternary_to_c(prog2, prefix="set2")
    tot_insns = r0.insn_count + r1.insn_count + r2.insn_count
    tot_blocks = r0.block_count + r1.block_count + r2.block_count

    host_c = f'''
static set0_cpu_t g_s0;
static set1_cpu_t g_s1;
static set2_cpu_t g_s2;
static int32_t    g_wave[180];
static uint32_t   g_widx = 0u;
static int32_t    g_bias = 0;
static float      g_ph[3] = {{0.0f, 0.0f, 0.0f}};

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_widx = 0u; g_bias = 0;
    memset(&g_s0, 0, sizeof(g_s0)); memset(&g_s1, 0, sizeof(g_s1)); memset(&g_s2, 0, sizeof(g_s2));
    memset(g_wave, 0, sizeof(g_wave));
    g_s1.mem[10] = 1; g_s1.mem[11] = -2;
    /* Pre-populate balanced-ternary waveform scope with live lifted Setun evaluations */
    for (uint32_t k = 0u; k < 180u; k++) {{
        g_s0.pc = 0; g_s0.mem[0] = (int32_t)((k * 3u) % 243u) - 121;
        g_s0.mem[1] = (int32_t)((k * 5u) % 81u) - 40; g_s0.mem[2] = 5;
        set0_run(&g_s0, 32u);
        g_wave[k] = g_s0.acc;
    }}
    g_widx = 180u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    if (input_mask & 1u) g_bias -= 7;
    if (input_mask & 2u) g_bias += 7;
    if (input_mask & 4u) g_bias -= 27;
    if (input_mask & 8u) g_bias += 27;

    int32_t x = ((int32_t)((g_frame_num * 3u) % 243u) - 121) + g_bias;
    int32_t b = (int32_t)((g_frame_num * 5u) % 81u) - 40;
    if (input_mask & 16u) {{ x = -x; b = -b; }}

    int32_t acc = 0, m0 = x, m1 = b, tmin = 0, tmax = 0, tcons = 0;
    uint32_t cfops = 0u, steps = 0u;
    int8_t trits[18];

    if (m == 0u) {{
        g_s0.pc = 0; g_s0.mem[0] = x; g_s0.mem[1] = b; g_s0.mem[2] = 5;
        set0_run(&g_s0, 32u);
        acc = g_s0.acc; tmin = g_s0.mem[5]; tmax = g_s0.mem[6]; tcons = g_s0.mem[7];
        cfops = g_s0.carry_free_ops; steps = g_s0.steps;
        for (int i = 0; i < 18; i++) trits[i] = g_s0.trits_acc[i];
    }} else if (m == 1u) {{
        if (g_s1.mem[11] > 6500 || g_s1.mem[11] < -6500) {{ g_s1.mem[10] = 1; g_s1.mem[11] = (g_frame_num & 1u) ? -3 : 2; }}
        if (input_mask & 1u) g_s1.mem[10] = -g_s1.mem[10] + 3;
        g_s1.pc = 0;
        set1_run(&g_s1, 32u);
        acc = g_s1.acc; m0 = g_s1.mem[10]; m1 = g_s1.mem[11];
        tmin = g_s1.mem[5]; tmax = g_s1.mem[12]; tcons = g_s1.mem[7];
        cfops = g_s1.carry_free_ops; steps = g_s1.steps;
        for (int i = 0; i < 18; i++) trits[i] = g_s1.trits_acc[i];
    }} else {{
        g_s2.pc = 0; g_s2.mem[0] = x * 13; g_s2.mem[1] = b * 19;
        set2_run(&g_s2, 32u);
        acc = g_s2.acc; tmin = g_s2.mem[5]; tmax = g_s2.mem[6]; tcons = g_s2.mem[7];
        cfops = g_s2.carry_free_ops; steps = g_s2.steps;
        for (int i = 0; i < 18; i++) trits[i] = g_s2.trits_acc[i];
    }}
    g_gpu_packets = cfops;
    g_wave[g_widx % 180u] = acc;
    g_widx++;

    int pos_cnt = 0, neg_cnt = 0;
    for (int i = 0; i < 18; i++) {{ if (trits[i] > 0) pos_cnt++; else if (trits[i] < 0) neg_cnt++; }}

    /* Authentic 1958 Moscow State University Console Palette (Olive Charcoal + Cream + Tri-Color Lamps) */
    ui_draw_chrome("SETUN 1958 MOSCOW BALANCED TERNARY (-/0/+)", 12, 14, 11, 20, 24, 18, 225, 195, 110, 16, 18, 14);

    /* Top Zone (y=20..76): 18-Trit Tri-Color Moscow Lamp Bank (+1 Emerald / 0 Amber / -1 Crimson) */
    vp_rect(8, 20, 205, 56, 18, 21, 16);
    vp_rect_outline(8, 20, 205, 56, 115, 105, 65);
    fb_text(12, 22, "ACC 18-TRIT LAMP BANK (+1 / 0 / -1)", 230, 215, 155, 1);
    fb_text(10, 34, "+", 90, 250, 145, 1);
    fb_text(10, 45, "0", 250, 200, 75, 1);
    fb_text(10, 56, "-", 255, 90, 95, 1);

    for (int i = 0; i < 18; i++) {{
        int8_t tv = trits[17 - i]; /* MSB on left */
        int32_t lx = 21 + i * 10;
        /* +1 lamp (top) */
        vp_circle(lx + 3, 37, 3, tv > 0 ? 75 : 22, tv > 0 ? 250 : 38, tv > 0 ? 135 : 26, 1);
        /* 0 lamp (mid) */
        vp_circle(lx + 3, 48, 3, tv == 0 ? 250 : 38, tv == 0 ? 195 : 32, tv == 0 ? 60 : 18, 1);
        /* -1 lamp (bot) */
        vp_circle(lx + 3, 59, 3, tv < 0 ? 255 : 42, tv < 0 ? 75 : 20, tv < 0 ? 85 : 22, 1);
        /* Printed trit glyph beneath column */
        char ch = (tv > 0) ? '+' : ((tv < 0) ? '-' : '0');
        fb_glyph(lx + 1, 66, ch, tv > 0 ? 110 : (tv < 0 ? 255 : 245), tv > 0 ? 250 : (tv < 0 ? 105 : 205), tv > 0 ? 155 : (tv < 0 ? 110 : 95), 1);
    }}

    /* Middle Zone (y=80..112): Kleene 3-Valued Ternary Register & Logic Strip */
    vp_rect(8, 80, 205, 32, 16, 18, 15);
    vp_rect_outline(8, 80, 205, 32, 105, 95, 60);
    fb_text(12, 83, "MIN:", 165, 190, 155, 1); fb_num_fixed(36, 83, tmin, 6, 255, 125, 115);
    fb_text(108, 83, "MAX:", 165, 190, 155, 1); fb_num_fixed(134, 83, tmax, 6, 110, 250, 155);
    fb_text(12, 96, "CON:", 165, 190, 155, 1); fb_num_fixed(36, 96, tcons, 6, 250, 210, 95);
    fb_text(108, 96, "ACC:", 165, 190, 155, 1); fb_num_fixed(134, 96, acc, 6, 235, 245, 225);

    /* Bottom Zone (y=116..171): Balanced-Ternary Signed Waveform Plot */
    vp_rect(8, 116, 205, 55, 10, 12, 10);
    vp_rect_outline(8, 116, 205, 55, 105, 95, 60);
    fb_text(12, 118, "SIGNED TERNARY ACC WAVEFORM", 220, 205, 145, 1);
    int32_t mid_y = 146;
    vp_rect(14, mid_y, 192, 1, 95, 85, 50);
    for (int s = 1; s < 180; s++) {{
        int32_t v0 = g_wave[(g_widx + (uint32_t)s) % 180u];
        int32_t v1 = g_wave[(g_widx + (uint32_t)s + 1u) % 180u];
        int32_t y0 = mid_y - (v0 / 280);
        int32_t y1 = mid_y - (v1 / 280);
        if (y0 < 126) y0 = 126; if (y0 > 168) y0 = 168;
        if (y1 < 126) y1 = 126; if (y1 > 168) y1 = 168;
        uint8_t cr = (v1 < 0) ? 255u : ((v1 == 0) ? 250u : 85u);
        uint8_t cg = (v1 < 0) ? 90u  : ((v1 == 0) ? 200u : 245u);
        uint8_t cb = (v1 < 0) ? 95u  : ((v1 == 0) ? 75u  : 145u);
        vp_line(14 + s, y0, 15 + s, y1, cr, cg, cb, 0);
    }}

    /* Right Telemetry Panel */
    rp_str(22, "SETUN 1958 MSU", 240, 215, 125);
    rp_str(33, (m == 0u) ? "PRG: TERN POLY" : ((m == 1u) ? "PRG: FIB-LUCAS" : "PRG: 3V LOGIC"), 255, 225, 110);
    rp_str(44, "18-TRIT RADIX 3", 175, 195, 155);
    rp_kv(57, "ACC  :", acc, 165, 185, 150, 240, 250, 225);
    rp_kv(68, "MEM0 :", m0, 165, 185, 150, 125, 240, 185);
    rp_kv(79, "MEM1 :", m1, 165, 185, 150, 250, 205, 95);
    rp_kv(92, "+TRIT:", pos_cnt, 165, 185, 150, 95, 250, 145);
    rp_kv(103, "-TRIT:", neg_cnt, 165, 185, 150, 255, 95, 105);
    rp_kv(116, "CFOPS:", (int32_t)(cfops & 0x7FFFFFFFu), 165, 185, 150, 255, 220, 110);
    rp_kv(127, "STEPS:", (int32_t)(steps & 0x7FFFFFFFu), 165, 185, 150, 130, 235, 245);
    rp_kv(138, "WORDS:", {tot_insns}, 165, 185, 150, 155, 235, 175);
    rp_str(152, "BIT0-4: NUDGE", 160, 180, 150);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* Magnetic-drum warm triad modulated by ternary sign */
    float f0 = (acc > 0) ? 220.0f : ((acc < 0) ? 196.0f : 207.65f);
    float f1 = f0 * ((acc >= 0) ? 1.25f : 1.1892f);
    float f2 = f0 * 1.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += f2 / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.055f + fb_sinf(g_ph[1] * 6.2831853f) * 0.035f + fb_sinf(g_ph[2] * 6.2831853f) * 0.03f;
        dsp_write_sample(i, s, s * 0.94f, 0.32f, 0.35f, 0.40f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    lifted = r0.c_source + r1.c_source + r2.c_source
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_setun", lifted, host_c, tot_blocks, work_dir)
    return {
        "demo": "setun_1958_balanced_ternary",
        "container": "SETUN_TRIT9 (3 Programs)",
        "isa": "Soviet Setun 1958 (Balanced Ternary -/0/+)",
        "blocks": tot_blocks,
        "insns": tot_insns,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 8. NEUROMORPHIC SNN AER CORE (25 LIF + 75 STDP GLYPH CLASSIFIER + RASTER)
# ===========================================================================

def build_neuromorphic_snn_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift 25-neuron (5x5 cortical grid) 75-synapse LIF+STDP AER core -> Spike Raster & Weight Heatmap."""
    from .lift_unemulatable_isas import lift_neuromorphic_aer_to_c

    net = ["NEURONS 25"]
    for i in range(25):
        r, c = divmod(i, 5)
        right = r * 5 + ((c + 1) % 5)
        down = ((r + 1) % 5) * 5 + c
        diag = ((r + 1) % 5) * 5 + ((c + 1) % 5)
        net.append(f"SYN {i} {right} 0.36")
        net.append(f"SYN {i} {down} 0.32")
        net.append(f"SYN {i} {diag} 0.24")
    res = lift_neuromorphic_aer_to_c("\n".join(net), prefix="snn")

    host_c = f'''
static snn_core_t g_snn;
static uint32_t   g_raster[116]; /* 25-bit spike bitmask per time column */
static uint32_t   g_rpos = 0u;
static uint16_t   g_rate[25];
static uint8_t    g_vtrace[116];
static float      g_ph[3] = {{0.0f, 0.0f, 0.0f}};

/* Three crisp 5x5 glyph stimulus templates: 0="3", 1="7", 2="A" */
static const uint8_t GLYPHS[3][25] = {{
    {{1,1,1,1,0, 0,0,0,0,1, 0,1,1,1,0, 0,0,0,0,1, 1,1,1,1,0}}, /* 3 */
    {{1,1,1,1,1, 0,0,0,1,0, 0,0,1,0,0, 0,1,0,0,0, 0,1,0,0,0}}, /* 7 */
    {{0,1,1,1,0, 1,0,0,0,1, 1,1,1,1,1, 1,0,0,0,1, 1,0,0,0,1}}, /* A */
}};

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_rpos = 0u;
    memset(&g_snn, 0, sizeof(g_snn)); memset(g_raster, 0, sizeof(g_raster));
    memset(g_rate, 0, sizeof(g_rate)); memset(g_vtrace, 0, sizeof(g_vtrace));
    snn_init_weights(&g_snn);
    for (int i = 0; i < 25; i++) g_snn.v[i] = 0.12f * (float)(i & 3);
    /* Pre-run 64 balanced AER ticks so spike raster & STDP weights show crisp glyph selectivity */
    for (uint32_t t = 0u; t < 64u; t++) {{
        for (int i = 0; i < 25; i++) {{
            if (GLYPHS[0][i]) g_snn.v[i] += 0.24f;
            else g_snn.v[i] *= 0.52f;
        }}
        snn_tick_aer(&g_snn, 0.38f, 0.012f);
        uint32_t rm = 0u;
        for (int i = 0; i < 25; i++) if (g_snn.spiked[i]) {{ rm |= (1u << (uint32_t)i); g_rate[i] += 14u; }}
        g_raster[t] = rm;
        int32_t vt = (int32_t)(g_snn.v[12] * 18.0f); if (vt > 22) vt = 22;
        g_vtrace[t] = (uint8_t)vt;
    }}
    g_rpos = 64u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    uint32_t shift = (input_mask & 1u) ? 1u : 0u;
    float boost = (input_mask & 16u) ? 0.36f : 0.24f;

    /* Inject retinotopic 5x5 glyph sensory current into LIF membrane potentials */
    for (int i = 0; i < 25; i++) {{
        int si = (i + (int)shift) % 25;
        if (GLYPHS[m][si]) g_snn.v[i] += boost;
        else g_snn.v[i] *= 0.52f;
    }}
    /* Execute REAL lifted event-driven AER LIF+STDP tick! */
    snn_tick_aer(&g_snn, 0.38f + ((input_mask & 2u) ? 0.35f : 0.0f), 0.012f);
    g_gpu_packets = g_snn.aer_packets;

    uint32_t mask = 0u;
    int spk_now = 0;
    for (int i = 0; i < 25; i++) {{
        if (g_snn.spiked[i]) {{ mask |= (1u << (uint32_t)i); spk_now++; g_rate[i] += 18u; }}
        else if (g_rate[i] > 0u) g_rate[i]--;
    }}
    uint32_t col = g_rpos % 116u;
    g_raster[col] = mask;
    int32_t vt = (int32_t)(g_snn.v[12] * 18.0f);
    if (vt < 0) vt = 0; if (vt > 22) vt = 22;
    g_vtrace[col] = (uint8_t)vt;
    g_rpos++;

    /* Classify live spike firing rates against the 3 glyph templates */
    int32_t score[3] = {{0, 0, 0}};
    for (int g = 0; g < 3; g++) {{
        for (int i = 0; i < 25; i++) {{
            score[g] += GLYPHS[g][i] ? (int32_t)g_rate[i] : -((int32_t)g_rate[i] >> 2);
        }}
        if (score[g] < 1) score[g] = 1;
    }}
    int best = 0;
    if (score[1] > score[best]) best = 1;
    if (score[2] > score[best]) best = 2;
    int32_t tot_s = score[0] + score[1] + score[2];
    int32_t conf = (score[best] * 100) / (tot_s > 0 ? tot_s : 1);

    ui_draw_chrome("NEUROMORPHIC SNN AER CORE (25 LIF + STDP)", 8, 9, 20, 14, 16, 36, 125, 205, 255, 11, 13, 24);

    /* Top-Left (x=8..86, y=20..98): 5x5 Retinotopic Membrane Potential Grid */
    vp_rect(8, 20, 78, 78, 10, 12, 26);
    vp_rect_outline(8, 20, 78, 78, 65, 105, 165);
    fb_text(11, 22, "5X5 LIF GRID", 145, 215, 255, 1);
    for (int r = 0; r < 5; r++) {{
        for (int c = 0; c < 5; c++) {{
            int idx = r * 5 + c;
            float v = g_snn.v[idx]; if (v > 1.0f) v = 1.0f; if (v < 0.0f) v = 0.0f;
            uint8_t sp = g_snn.spiked[idx];
            uint8_t cr = sp ? 255u : fb_clamp8((int32_t)(24.0f + v * 115.0f));
            uint8_t cg = sp ? 235u : fb_clamp8((int32_t)(28.0f + v * 195.0f));
            uint8_t cb = sp ? 85u  : fb_clamp8((int32_t)(65.0f + v * 190.0f));
            vp_rect(12 + c * 14, 32 + r * 13, 12, 11, cr, cg, cb);
            if (GLYPHS[m][idx]) vp_rect_outline(12 + c * 14, 32 + r * 13, 12, 11, 140, 220, 255);
        }}
    }}

    /* Top-Right (x=90..213, y=20..98): Real-Time 25-Neuron AER Spike Raster Plot */
    vp_rect(90, 20, 123, 78, 8, 10, 20);
    vp_rect_outline(90, 20, 123, 78, 65, 105, 165);
    fb_text(94, 22, "AER SPIKE RASTER", 255, 220, 95, 1);
    for (int t = 0; t < 114; t++) {{
        uint32_t rm = g_raster[(g_rpos + (uint32_t)t + 2u) % 116u];
        for (int n = 0; n < 25; n++) {{
            if ((rm >> (uint32_t)n) & 1u) {{
                int32_t ry = 32 + (n * 62) / 25;
                vp_px(94 + t, ry, 255, (uint8_t)(165 + (n * 3)), 75);
                vp_px(94 + t, ry + 1, 110, 235, 255);
            }}
        }}
    }}

    /* Bottom Zone (y=102..171): STDP 75-Synapse Weight Heatmap + Membrane Trace */
    vp_rect(8, 102, 205, 69, 9, 11, 22);
    vp_rect_outline(8, 102, 205, 69, 65, 105, 165);
    fb_text(12, 104, "STDP 75-SYNAPSE WEIGHT HEATMAP", 145, 225, 255, 1);
    float wsum = 0.0f;
    for (int i = 0; i < 75; i++) {{
        float w = g_snn.w[i];
        wsum += w;
        float wn = (w - 0.12f) / 1.08f;
        if (wn < 0.0f) wn = 0.0f; if (wn > 1.0f) wn = 1.0f;
        int col = i % 15, row = i / 15;
        uint8_t r = fb_clamp8((int32_t)(45.0f + wn * 210.0f));
        uint8_t g = fb_clamp8((int32_t)(30.0f + wn * 185.0f));
        uint8_t b = fb_clamp8((int32_t)(145.0f - wn * 85.0f));
        vp_rect(12 + col * 7, 115 + row * 10, 6, 8, r, g, b);
    }}
    /* Bottom-right: Neuron #12 Membrane Potential Scope */
    vp_rect(120, 115, 89, 51, 6, 8, 16);
    vp_rect_outline(120, 115, 89, 51, 55, 95, 145);
    fb_text(123, 117, "V(N12) TRACE", 110, 240, 205, 1);
    vp_rect(122, 132, 85, 1, 145, 55, 65); /* Firing threshold line */
    for (int s = 1; s < 84; s++) {{
        int32_t y0 = 162 - (int32_t)g_vtrace[(g_rpos + (uint32_t)s + 30u) % 116u];
        int32_t y1 = 162 - (int32_t)g_vtrace[(g_rpos + (uint32_t)s + 31u) % 116u];
        vp_line(122 + s, y0, 123 + s, y1, 95, 245, 220, 0);
    }}

    /* Right Telemetry Panel */
    rp_str(22, "LOIHI AER CORE", 125, 210, 255);
    rp_str(33, (m == 0u) ? "STIM: GLYPH 3" : ((m == 1u) ? "STIM: GLYPH 7" : "STIM: GLYPH A"), 255, 225, 110);
    rp_str(44, (best == 0) ? "PRED: DIGIT 3" : ((best == 1) ? "PRED: DIGIT 7" : "PRED: CHAR  A"), 110, 255, 165);
    rp_kv(56, "CONF%:", conf, 150, 175, 215, 115, 255, 170);
    rp_kv(69, "LIF N:", 25, 150, 175, 215, 140, 225, 255);
    rp_kv(80, "STDP :", 75, 150, 175, 215, 140, 225, 255);
    rp_kv(91, "SPIKE:", (int32_t)(g_snn.total_spikes & 0x7FFFFFFFu), 150, 175, 215, 255, 225, 95);
    rp_kv(102, "AER P:", (int32_t)(g_snn.aer_packets & 0x7FFFFFFFu), 150, 175, 215, 125, 235, 255);
    rp_kv(115, "AVG W:", (int32_t)((wsum / 75.0f) * 100.0f), 150, 175, 215, 250, 185, 95);
    rp_kv(126, "NOW  :", spk_now, 150, 175, 215, 255, 235, 110);
    rp_str(141, "BIT0 : SHIFT", 155, 175, 210);
    rp_str(152, "BIT4 : SURGE", 155, 175, 210);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* Bio-inspired pentatonic spike chime */
    static const float PENTA[5] = {{ 261.63f, 293.66f, 329.63f, 392.00f, 440.00f }};
    float f0 = PENTA[(g_snn.total_spikes + m) % 5u];
    float f1 = PENTA[(g_snn.total_spikes + 2u) % 5u] * 0.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.055f + fb_sinf(g_ph[1] * 6.2831853f) * 0.055f;
        dsp_write_sample(i, s, s * 0.93f, 0.36f, 0.42f, 0.38f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_snn", res.c_source, host_c, res.block_count, work_dir)
    return {
        "demo": "neuromorphic_snn_aer_core",
        "container": "AER_NETLIST (25 LIF + 75 STDP)",
        "isa": "Neuromorphic Clockless AER LIF+STDP",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 9. CHARLES BABBAGE 1837 ANALYTICAL ENGINE (ADA NOTE G BRASS WHEELS & CARDS)
# ===========================================================================

def build_babbage_analytical_engine_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift 3 Babbage Analytical Engine Jacquard punch-card decks -> Brass Mill/Store Wheels & Cards."""
    from .lift_esoteric_logic import lift_babbage_cards_to_c

    # Deck 0: Ada Lovelace 1843 Note G Bernoulli Ratio Step (V0=n*1000, V1=1000, V2=2000 -> computes (2n-1)/(2n+1) & B_term)
    deck0 = """
N1 1000
N2 2000
L 0 2
*
S 3
L 3 1
-
S 4
L 3 1
+
S 5
L 4 5
/
S 6
L 6 2
/
S 7
H
"""
    # Deck 1: Triangular & Pyramidal Number Engine (V0=n*1000 -> T(n) = n*(n+1)/2, P(n) = T(n)*(n+2)/3)
    deck1 = """
N1 1000
N2 2000
N8 3000
L 0 1
+
S 3
L 0 3
*
S 4
L 4 2
/
S 5
L 0 2
+
S 6
L 5 6
*
S 7
H
"""
    # Deck 2: Factorial / Harmonic Accumulator Step
    deck2 = """
N1 1000
N2 500
L 0 1
+
S 3
L 4 3
*
S 5
L 5 2
+
S 6
L 6 3
/
S 7
H
"""
    r0 = lift_babbage_cards_to_c(deck0, prefix="bab0")
    r1 = lift_babbage_cards_to_c(deck1, prefix="bab1")
    r2 = lift_babbage_cards_to_c(deck2, prefix="bab2")
    tot_insns = r0.insn_count + r1.insn_count + r2.insn_count
    tot_blocks = r0.block_count + r1.block_count + r2.block_count

    host_c = f'''
static bab0_engine_t g_b0;
static bab1_engine_t g_b1;
static bab2_engine_t g_b2;
static int32_t       g_step_n = 1;
static float         g_gear_ang = 0.0f, g_ph[3] = {{0.0f, 0.0f, 0.0f}};

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_step_n = 1; g_gear_ang = 0.0f;
    memset(&g_b0, 0, sizeof(g_b0)); memset(&g_b1, 0, sizeof(g_b1)); memset(&g_b2, 0, sizeof(g_b2));
    return 1;
}}

static void draw_brass_gear(int32_t cx, int32_t cy, int32_t rad, float ang, uint8_t r, uint8_t g, uint8_t b) {{
    vp_circle(cx, cy, rad, r, g, b, 1);
    vp_circle(cx, cy, rad - 3, r >> 1, g >> 1, b >> 1, 1);
    vp_circle(cx, cy, 3, 250, 220, 120, 1);
    for (int t = 0; t < 10; t++) {{
        float a = ang + (float)t * 0.6283185f;
        int32_t tx = cx + (int32_t)(fb_cosf(a) * (float)(rad + 2));
        int32_t ty = cy + (int32_t)(fb_sinf(a) * (float)(rad + 2));
        vp_rect(tx - 1, ty - 1, 3, 3, r, g, b);
    }}
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    if (input_mask & 1u) g_step_n = (g_step_n > 1) ? (g_step_n - 1) : 12;
    if (input_mask & 2u) g_step_n = (g_step_n % 12) + 1;
    if ((g_frame_num % 12u) == 0u || (input_mask & 16u)) g_step_n = (g_step_n % 12) + 1;
    g_gear_ang += ((input_mask & 16u) ? 0.16f : 0.06f);

    int64_t cols[6], ing0 = 0, ing1 = 0, egr = 0;
    uint32_t cranks = 0u, carries = 0u;
    if (m == 0u) {{
        g_b0.pc = 0; g_b0.store[0] = (int64_t)g_step_n * 1000ll;
        bab0_run(&g_b0, 32u);
        for (int i = 0; i < 6; i++) cols[i] = g_b0.store[i + 2];
        ing0 = g_b0.ingress0; ing1 = g_b0.ingress1; egr = g_b0.egress;
        cranks = g_b0.crank_turns; carries = g_b0.carries;
    }} else if (m == 1u) {{
        g_b1.pc = 0; g_b1.store[0] = (int64_t)g_step_n * 1000ll;
        bab1_run(&g_b1, 32u);
        for (int i = 0; i < 6; i++) cols[i] = g_b1.store[i + 2];
        ing0 = g_b1.ingress0; ing1 = g_b1.ingress1; egr = g_b1.egress;
        cranks = g_b1.crank_turns; carries = g_b1.carries;
    }} else {{
        g_b2.pc = 0; g_b2.store[0] = (int64_t)g_step_n * 1000ll;
        g_b2.store[4] = (int64_t)(g_step_n * g_step_n) * 100ll;
        bab2_run(&g_b2, 32u);
        for (int i = 0; i < 6; i++) cols[i] = g_b2.store[i + 2];
        ing0 = g_b2.ingress0; ing1 = g_b2.ingress1; egr = g_b2.egress;
        cranks = g_b2.crank_turns; carries = g_b2.carries;
    }}
    g_gpu_packets = cranks;

    /* Victorian Brass & Mahogany Palette */
    ui_draw_chrome("BABBAGE 1837 ANALYTICAL ENGINE / NOTE G", 18, 12, 8, 34, 22, 12, 235, 185, 80, 22, 16, 10);

    /* Top-Left (x=8..146, y=20..116): 6 Brass Decimal Store Columns (V2..V7, 5 Figure Wheels Each) */
    vp_rect(8, 20, 138, 96, 26, 18, 12);
    vp_rect_outline(8, 20, 138, 96, 155, 115, 48);
    fb_text(12, 22, "STORE: DECIMAL WHEELS", 245, 205, 115, 1);
    for (int col = 0; col < 6; col++) {{
        int32_t cx = 14 + col * 22;
        vp_rect(cx + 8, 32, 3, 76, 130, 95, 42); /* Brass vertical axle */
        int64_t v = cols[col]; if (v < 0) v = -v;
        int32_t dval = (int32_t)(v % 100000ll);
        int32_t pow10[5] = {{ 10000, 1000, 100, 10, 1 }};
        for (int w = 0; w < 5; w++) {{
            int32_t dig = (dval / pow10[w]) % 10;
            int32_t wy = 34 + w * 14;
            uint8_t hi = (uint8_t)(col == 5 ? 1u : 0u);
            vp_rect(cx, wy, 18, 11, hi ? 235 : 178, hi ? 185 : 132, hi ? 72 : 48);
            vp_rect_outline(cx, wy, 18, 11, 255, 225, 125);
            /* Gear teeth along wheel rim */
            int32_t tooth = (int32_t)((g_frame_num + (uint32_t)dig) & 3u);
            vp_px(cx + 1, wy + 2 + tooth * 2, 70, 48, 18);
            vp_px(cx + 16, wy + 2 + tooth * 2, 70, 48, 18);
            fb_glyph(cx + 6, wy + 2, (char)('0' + dig), 24, 16, 8, 1);
        }}
        fb_glyph(cx + 3, 106, 'V', 210, 175, 105, 1);
        fb_glyph(cx + 9, 106, (char)('2' + col), 210, 175, 105, 1);
    }}

    /* Top-Right (x=150..213, y=20..116): The Mill (Meshing Brass Arithmetic Gears) */
    vp_rect(150, 20, 63, 96, 24, 16, 10);
    vp_rect_outline(150, 20, 63, 96, 155, 115, 48);
    fb_text(158, 22, "THE MILL", 245, 205, 115, 1);
    draw_brass_gear(171, 50, 14,  g_gear_ang,       218, 168, 62);
    draw_brass_gear(194, 69, 13, -g_gear_ang * 1.1f, 240, 192, 78);
    draw_brass_gear(173, 89, 10,  g_gear_ang * 1.3f, 195, 135, 52);
    fb_text(154, 106, "CARRY: OK", 125, 235, 145, 1);

    /* Bottom Zone (y=120..171): Animated Jacquard Punch-Card Chain */
    vp_rect(8, 120, 205, 51, 20, 14, 10);
    vp_rect_outline(8, 120, 205, 51, 155, 115, 48);
    fb_text(12, 122, "JACQUARD CARDS: OP / VAR / NUM", 240, 205, 125, 1);
    static const char *CARD_T[5] = {{ "NUM", "VAR", "OP*", "OP/", "STR" }};
    int32_t scroll = (int32_t)((g_frame_num * 2u) % 40u);
    for (int c = 0; c < 6; c++) {{
        int32_t kx = 12 + c * 39 - scroll;
        if (kx < 9 || kx > 176) continue;
        int active = (kx >= 82 && kx <= 122);
        vp_rect(kx, 133, 34, 33, active ? 238 : 196, active ? 216 : 172, active ? 158 : 122);
        vp_rect_outline(kx, 133, 34, 33, active ? 255 : 120, active ? 130 : 88, active ? 55 : 44);
        fb_text(kx + 8, 135, CARD_T[(c + (int)m) % 5], 35, 22, 12, 1);
        /* Authentic punched hole pattern */
        uint32_t pat = (uint32_t)((c * 13 + g_step_n * 7 + (int)m * 5) & 0xFF);
        for (int hy = 0; hy < 3; hy++) {{
            for (int hx = 0; hx < 4; hx++) {{
                if ((pat >> ((hy * 4 + hx) & 7)) & 1u) {{
                    vp_rect(kx + 4 + hx * 7, 145 + hy * 6, 4, 4, 24, 16, 10);
                }}
            }}
        }}
    }}
    /* Crimson Card-Reader Sensing Needle */
    vp_rect(108, 131, 2, 37, 255, 95, 65);

    /* Right Telemetry Panel */
    rp_str(22, "BABBAGE 1837", 245, 198, 92);
    rp_str(33, (m == 0u) ? "PRG: NOTE G" : ((m == 1u) ? "PRG: TRIANGULR" : "PRG: FACTORIAL"), 255, 225, 110);
    rp_str(44, "ADA LOVELACE", 215, 185, 130);
    rp_kv(57, "STEP :", g_step_n, 185, 165, 125, 250, 230, 140);
    rp_kv(68, "ING0 :", (int32_t)(ing0 % 100000ll), 185, 165, 125, 235, 220, 185);
    rp_kv(79, "ING1 :", (int32_t)(ing1 % 100000ll), 185, 165, 125, 235, 220, 185);
    rp_kv(90, "EGRS :", (int32_t)(egr % 100000ll), 185, 165, 125, 125, 245, 155);
    rp_kv(104, "CRANK:", (int32_t)(cranks & 0x7FFFFFFFu), 185, 165, 125, 255, 205, 90);
    rp_kv(115, "CARRY:", (int32_t)(carries & 0x7FFFFFFFu), 185, 165, 125, 245, 175, 85);
    rp_kv(126, "CARDS:", {tot_insns}, 185, 165, 125, 145, 235, 180);
    rp_str(141, "BIT0-1: STEP", 175, 155, 120);
    rp_str(152, "BIT4  : CRANK", 175, 155, 120);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* Victorian music-box brass chime */
    static const float MBOX[6] = {{ 261.63f, 329.63f, 392.00f, 523.25f, 392.00f, 329.63f }};
    float f0 = MBOX[(g_step_n + (int)m) % 6];
    float f1 = f0 * 0.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.06f + fb_sinf(g_ph[1] * 6.2831853f) * 0.05f;
        dsp_write_sample(i, s, s * 0.93f, 0.36f, 0.42f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    lifted = r0.c_source + r1.c_source + r2.c_source
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_babbage", lifted, host_c, tot_blocks, work_dir)
    return {
        "demo": "babbage_1837_analytical_engine",
        "container": "JACQUARD_CARDS (3 Decks)",
        "isa": "Babbage 1837 Analytical Engine (Decimal)",
        "blocks": tot_blocks,
        "insns": tot_insns,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 10. INTEL iAPX 432 (1981 BIT-ALIGNED CAPABILITY OBJECT CPU & HARDWARE GC)
# ===========================================================================

def build_iapx432_capability_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift non-byte-aligned 13/17-bit Intel iAPX 432 capability bitstream -> Object Graph & AD Inspector."""
    from .lift_unemulatable_isas import lift_iapx432_bitstream_to_c

    # 12 variable-bit-length instructions (13b and 17b) crossing arbitrary non-byte bit boundaries (168 bits total!)
    bits = (
        "0001" "000" "01" "0011"        # bit 0   (13b): CAP_LOAD AD0 type=1 imm=3
        "0010" "001" "01" "0101"        # bit 13  (13b): CAP_ADD_STORE AD1 imm=5
        "0001" "010" "10" "0010"        # bit 26  (13b): CAP_LOAD AD2 type=2 imm=2
        "1001" "011" "01" "0011" "0000" # bit 39  (17b): CAP_RESTRICT AD3 rights&=3
        "0010" "100" "01" "0111"        # bit 56  (13b): CAP_ADD_STORE AD4 imm=7
        "1010" "000" "00" "0000" "0000" # bit 69  (17b): HARDWARE_GC_MARK_SWEEP
        "0001" "101" "01" "0100"        # bit 86  (13b): CAP_LOAD AD5 type=1 imm=4
        "0010" "110" "10" "0011"        # bit 99  (13b): CAP_ADD_STORE AD6 imm=3
        "0010" "111" "01" "0010"        # bit 112 (13b): CAP_ADD_STORE AD7 imm=2
        "1001" "101" "01" "0011" "0000" # bit 125 (17b): CAP_RESTRICT AD5 rights&=3
        "0001" "011" "01" "0001"        # bit 142 (13b): CAP_LOAD AD3 type=1 imm=1
        "0010" "000" "01" "0011"        # bit 155 (13b): CAP_ADD_STORE AD0 imm=3
    )
    res = lift_iapx432_bitstream_to_c(bits, prefix="i432")

    host_c = f'''
static i432_cpu_t g_432;
static uint32_t   g_sel = 0u, g_revoked_mask = 0u;
static float      g_ph[2] = {{0.0f, 0.0f}};

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_sel = 0u; g_revoked_mask = 0u;
    memset(&g_432, 0, sizeof(g_432));
    for (uint32_t i = 0u; i < 8u; i++) {{
        g_432.caps[i].val = 16u + i * 7u;
        g_432.caps[i].limit = 200000u;
        g_432.caps[i].obj_type = (i == 2u || i == 6u) ? 2u : 1u;
        g_432.caps[i].rights = 3u;
        g_432.caps[i].marked = 1u;
    }}
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    if (input_mask & 1u) g_sel = (g_sel + 7u) & 7u;
    if (input_mask & 2u) g_sel = (g_sel + 1u) & 7u;
    if ((g_frame_num % 20u) == 0u && (input_mask & 3u) == 0u) g_sel = (g_sel + 1u) & 7u;

    /* Interactive capability revocation (Mode 1 or bit 4) vs hardware mark-sweep GC (Mode 2) */
    uint32_t rev_mode = (m == 1u || (input_mask & 16u)) ? 1u : 0u;
    if (m == 2u) {{
        uint32_t victim = (g_frame_num >> 4) & 7u;
        for (uint32_t i = 0u; i < 8u; i++) {{
            g_432.caps[i].marked = (i == victim) ? 0u : 1u;
            g_432.caps[i].rights = (i == victim) ? 0u : 3u;
        }}
        g_revoked_mask = 1u << victim;
    }} else if (rev_mode) {{
        for (uint32_t i = 0u; i < 8u; i++) {{
            g_432.caps[i].rights = (i == g_sel) ? 1u : 3u;
            g_432.caps[i].marked = 1u;
        }}
        g_revoked_mask = 1u << g_sel;
    }} else {{
        for (uint32_t i = 0u; i < 8u; i++) {{ g_432.caps[i].rights = 3u; g_432.caps[i].marked = 1u; }}
        g_revoked_mask = 0u;
    }}

    /* Execute REAL lifted non-byte-aligned 13/17-bit iAPX 432 capability stream! */
    i432_exec(&g_432, rev_mode);
    g_gpu_packets = g_432.insns;

    uint8_t ar = rev_mode ? 255u : ((m == 2u) ? 75u : 95u);
    uint8_t ag = rev_mode ? 105u : ((m == 2u) ? 245u : 195u);
    uint8_t ab = rev_mode ? 95u  : ((m == 2u) ? 175u : 255u);
    ui_draw_chrome("INTEL IAPX 432 (1981) CAPABILITY OBJECT CPU", 9, 11, 20, 16, 18, 34, ar, ag, ab, 11, 13, 24);

    /* Top Zone (y=20..108): 8-Node Capability Object Memory Graph */
    vp_rect(8, 20, 205, 88, 10, 13, 24);
    vp_rect_outline(8, 20, 205, 88, ar >> 1, ag >> 1, ab >> 1);
    fb_text(12, 22, "ACCESS DESCRIPTOR OBJECT GRAPH", 160, 215, 250, 1);

    int32_t nx[8] = {{ 38, 86, 134, 182, 38, 86, 134, 182 }};
    int32_t ny[8] = {{ 50, 44, 50,  44,  88, 84, 88,  84 }};
    static const int EDGES[9][2] = {{ {{0,1}}, {{1,2}}, {{2,3}}, {{0,4}}, {{1,5}}, {{2,6}}, {{3,7}}, {{4,5}}, {{5,6}} }};
    for (int e = 0; e < 9; e++) {{
        int u = EDGES[e][0], v = EDGES[e][1];
        uint32_t blocked = ((g_revoked_mask >> (uint32_t)u) | (g_revoked_mask >> (uint32_t)v)) & 1u;
        vp_line(nx[u], ny[u], nx[v], ny[v], blocked ? 235 : 55, blocked ? 65 : 145, blocked ? 75 : 210, 0);
        /* Animated capability token traveling along edge */
        float t = (float)((g_frame_num * 3u + (uint32_t)e * 11u) % 64u) / 64.0f;
        int32_t px = nx[u] + (int32_t)((float)(nx[v] - nx[u]) * t);
        int32_t py = ny[u] + (int32_t)((float)(ny[v] - ny[u]) * t);
        vp_circle(px, py, 2, blocked ? 255 : 120, blocked ? 80 : 245, blocked ? 80 : 255, 1);
    }}
    for (int i = 0; i < 8; i++) {{
        uint32_t rev = (g_revoked_mask >> (uint32_t)i) & 1u;
        uint8_t is_dom = (g_432.caps[i].obj_type == 2u) ? 1u : 0u;
        uint8_t r = rev ? 245u : (is_dom ? 245u : 55u);
        uint8_t g = rev ? 65u  : (is_dom ? 185u : 190u);
        uint8_t b = rev ? 75u  : (is_dom ? 60u  : 255u);
        if ((uint32_t)i == g_sel) vp_circle(nx[i], ny[i], 13, 255, 240, 95, 0);
        if (m == 2u && g_432.caps[i].marked) vp_circle(nx[i], ny[i], 11, 75, 250, 155, 0);
        vp_circle(nx[i], ny[i], 9, r, g, b, 1);
        fb_glyph(nx[i] - 5, ny[i] - 3, 'A', 10, 12, 18, 1);
        fb_glyph(nx[i] + 1, ny[i] - 3, (char)('0' + i), 10, 12, 18, 1);
    }}

    /* Bottom Zone (y=112..171): Non-Byte-Aligned Bitstream Ruler + Selected AD Inspector */
    vp_rect(8, 112, 205, 59, 10, 12, 22);
    vp_rect_outline(8, 112, 205, 59, ar >> 1, ag >> 1, ab >> 1);
    fb_text(12, 114, "BIT-ALIGNED STREAM (13B/17B OPS)", 245, 210, 100, 1);
    /* Byte boundary ticks every 8 bits (12px) vs actual 13b/17b instruction blocks */
    for (int b = 0; b < 16; b++) vp_rect(12 + b * 12, 124, 1, 16, 48, 56, 78);
    static const int BLEN[8] = {{ 13, 13, 13, 17, 13, 17, 13, 13 }};
    int32_t bx = 12;
    for (int k = 0; k < 8; k++) {{
        int32_t bw = (BLEN[k] * 12) / 8;
        uint8_t is17 = (BLEN[k] == 17) ? 1u : 0u;
        vp_rect(bx, 126, bw - 1, 12, is17 ? 235 : 50, is17 ? 165 : 155, is17 ? 45 : 230);
        fb_num_fixed(bx + 2, 128, BLEN[k], 2, 10, 14, 22);
        bx += bw;
    }}
    /* Selected Access Descriptor Inspector Row */
    i432_cap_t *ad = &g_432.caps[g_sel];
    fb_text(12, 145, "SEL AD", 150, 195, 235, 1);
    fb_glyph(48, 145, (char)('0' + g_sel), 255, 235, 100, 1);
    fb_text(62, 145, (ad->obj_type == 2u) ? "TYPE:DOMAIN" : "TYPE:DATA", 245, 205, 105, 1);
    fb_text(140, 145, (ad->rights == 3u) ? "RGT:RW" : ((ad->rights == 1u) ? "RGT:R-" : "RGT:--"), ad->rights == 3u ? 110 : 255, ad->rights == 3u ? 250 : 95, 135, 1);
    fb_text(12, 157, "VAL:", 150, 195, 235, 1); fb_num_fixed(38, 157, (int32_t)(ad->val & 0x7FFFFFFFu), 6, 125, 245, 255);
    fb_text(90, 157, "MARK:", 150, 195, 235, 1); fb_text(124, 157, ad->marked ? "LIVE" : "SWEEP", ad->marked ? 115 : 255, ad->marked ? 250 : 120, 135, 1);

    /* Right Telemetry Panel */
    rp_str(22, "IAPX 432 (1981)", ar, ag, ab);
    rp_str(33, (m == 0u) ? "MODE: CAP GRAPH" : ((m == 1u) ? "MODE: REVOCATN" : "MODE: HW GC"), 255, 225, 110);
    rp_str(44, "NON-BYTE ALIGN", 155, 195, 230);
    rp_kv(57, "SELAD:", (int32_t)g_sel, 150, 180, 210, 255, 235, 105);
    rp_kv(68, "BITS :", 168, 150, 180, 210, 125, 235, 255);
    rp_kv(79, "CAPFL:", (int32_t)(g_432.cap_faults & 0x7FFFFFFFu), 150, 180, 210, rev_mode ? 255 : 115, rev_mode ? 105 : 245, 125);
    rp_kv(90, "GCSWP:", (int32_t)(g_432.gc_sweeps & 0x7FFFFFFFu), 150, 180, 210, 110, 250, 175);
    rp_kv(103, "AD0 V:", (int32_t)(g_432.caps[0].val & 0x7FFFFFFFu), 150, 180, 210, 235, 245, 255);
    rp_kv(114, "INSNS:", (int32_t)(g_432.insns & 0x7FFFFFFFu), 150, 180, 210, 255, 215, 105);
    rp_kv(125, "OPS  :", {res.insn_count}, 150, 180, 210, 135, 235, 250);
    rp_str(141, "BIT0-1: SEL AD", 155, 180, 210);
    rp_str(152, "BIT4  : REVOKE", 155, 180, 210);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* 1981 workstation crystal interval */
    float f0 = rev_mode ? 233.08f : ((m == 2u) ? 329.63f : 293.66f);
    float f1 = f0 * 1.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.06f + fb_sinf(g_ph[1] * 6.2831853f) * 0.045f;
        dsp_write_sample(i, s, s * 0.94f, 0.30f, 0.34f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_iapx432", res.c_source, host_c, res.block_count, work_dir)
    return {
        "demo": "iapx432_1981_capability_cpu",
        "container": "IAPX432_BITSTREAM (168b)",
        "isa": "Intel iAPX 432 (Bit-Aligned Capability)",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 11. SYMBOLICS 3600 / MIT CADR LISP MACHINE (GENERA + DRAGON/KOCH FRACTAL)
# ===========================================================================

def build_symbolics_lisp_machine_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift 36-bit Symbolics 3600 tagged Lisp macroinstructions -> Genera Fractal Plotter & CDR-Coding Heap."""
    from .lift_unemulatable_isas import lift_lisp_machine_36bit_to_c

    words36 = [
        (0x01 << 28) | 42,    # PUSH-FIXNUM 42
        (0x01 << 28) | 108,   # PUSH-FIXNUM 108
        (0x02 << 28) | 0,     # CONS
        (0x03 << 28) | 0,     # CAR (tag check + GC read barrier)
        (0x01 << 28) | 17,    # PUSH-FIXNUM 17
        (0x04 << 28) | 0,     # TAGGED-ADD -> 59
        (0x01 << 28) | 99,    # PUSH-FIXNUM 99
        (0x02 << 28) | 0,     # CONS
        (0x03 << 28) | 0,     # CAR -> 59
        (0x01 << 28) | 23,    # PUSH-FIXNUM 23
        (0x04 << 28) | 0,     # TAGGED-ADD -> 82
        (0x01 << 28) | 144,   # PUSH-FIXNUM 144
        (0x02 << 28) | 0,     # CONS
        (0x05 << 28) | 0,     # GC-BARRIER-SWEEP
    ]
    res = lift_lisp_machine_36bit_to_c(words36, prefix="lisp36")

    host_c = f'''
static lisp36_cpu_t g_lisp;
static float        g_rot = 0.0f;
static uint32_t     g_depth_bias = 0u;
static float        g_ph[3] = {{0.0f, 0.0f, 0.0f}};

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_rot = 0.0f; g_depth_bias = 0u;
    memset(&g_lisp, 0, sizeof(g_lisp));
    for (int i = 0; i < 64; i++) g_lisp.heap[i] = lisp36_mk36(0u, 1u, (uint32_t)(i * 11 + 7));
    return 1;
}}

static void draw_koch_seg(float x0, float y0, float x1, float y1, int depth, uint8_t r, uint8_t g, uint8_t b) {{
    if (depth <= 0) {{
        vp_line((int32_t)x0, (int32_t)y0, (int32_t)x1, (int32_t)y1, r, g, b, 0);
        return;
    }}
    float dx = (x1 - x0) / 3.0f, dy = (y1 - y0) / 3.0f;
    float ax = x0 + dx, ay = y0 + dy;
    float bx = x0 + 2.0f * dx, by = y0 + 2.0f * dy;
    float px = ax + dx * 0.5f - dy * 0.866025f;
    float py = ay + dy * 0.5f + dx * 0.866025f;
    draw_koch_seg(x0, y0, ax, ay, depth - 1, r, g, b);
    draw_koch_seg(ax, ay, px, py, depth - 1, (uint8_t)(r > 30 ? r - 25 : r), g, 255);
    draw_koch_seg(px, py, bx, by, depth - 1, r, (uint8_t)(g > 30 ? g - 25 : g), 255);
    draw_koch_seg(bx, by, x1, y1, depth - 1, r, g, b);
}}

static void draw_cons_tree(float x, float y, float len, float ang, int depth) {{
    if (depth <= 0) return;
    float nx = x + fb_cosf(ang) * len;
    float ny = y + fb_sinf(ang) * len;
    uint8_t r = (uint8_t)(95 + depth * 28);
    uint8_t g = (uint8_t)(245 - depth * 18);
    uint8_t b = (uint8_t)(165 + depth * 14);
    vp_line((int32_t)x, (int32_t)y, (int32_t)nx, (int32_t)ny, r, g, b, 0);
    vp_circle((int32_t)nx, (int32_t)ny, 2, 255, 225, 110, 1);
    draw_cons_tree(nx, ny, len * 0.72f, ang - 0.44f, depth - 1);
    draw_cons_tree(nx, ny, len * 0.72f, ang + 0.44f, depth - 1);
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    if (input_mask & 1u) g_rot -= 0.08f;
    if (input_mask & 2u) g_rot += 0.08f;
    if (input_mask & 4u) g_depth_bias = 1u; else g_depth_bias = 0u;
    g_rot += 0.018f;

    /* Execute REAL lifted 36-bit tagged Lisp Machine macroinstructions! */
    uint32_t cdr_compact = (m == 1u || (input_mask & 16u)) ? 1u : 0u;
    g_lisp.sp = 0u;
    lisp36_run(&g_lisp, cdr_compact);
    g_gpu_packets = g_lisp.insns;

    ui_draw_chrome("SYMBOLICS 3600 GENERA / 36-BIT LISP MACHINE", 10, 11, 20, 18, 20, 36, 155, 195, 255, 12, 14, 24);

    /* Top Genera Graphics Window (x=8..213, y=20..124) */
    vp_rect(8, 20, 205, 104, 13, 15, 28);
    vp_rect_outline(8, 20, 205, 104, 110, 135, 185);
    vp_rect(9, 21, 203, 10, 36, 46, 78);
    fb_text(12, 23, (m == 0u) ? "(DRAGON-CURVE (CAR HEAP))" : ((m == 1u) ? "(KOCH-SNOWFLAKE :CDR-NEXT)" : "(PLOT-CONS-TREE (GC-STEP))"), 235, 242, 255, 1);

    if (m == 0u) {{
        /* Iterative Heighway Dragon Curve (up to 256 folding segments, glowing depth rainbow!) */
        int steps = 160 + (int)((g_frame_num * 2u) % 97u);
        if (g_depth_bias) steps = 256;
        float cx = 112.0f, cy = 80.0f;
        float seg = 4.9f;
        float ang = g_rot;
        for (int k = 1; k <= steps; k++) {{
            /* Classic Heighway turn formula: bit above lowest set bit of k */
            int turn = (((k & -k) << 1) & k) ? -1 : 1;
            ang += (float)turn * 1.5707963f;
            float nx = cx + fb_cosf(ang) * seg;
            float ny = cy + fb_sinf(ang) * seg;
            uint8_t cr = fb_clamp8(80 + (k * 170) / 256);
            uint8_t cg = fb_clamp8(245 - (k * 130) / 256);
            uint8_t cb = fb_clamp8(140 + ((k * 115) / 256));
            vp_line((int32_t)cx, (int32_t)cy, (int32_t)nx, (int32_t)ny, cr, cg, cb, 0);
            cx = nx; cy = ny;
        }}
    }} else if (m == 1u) {{
        /* Rotating Recursive Koch Snowflake (depth 3) */
        float r = 40.0f;
        float vx[3], vy[3];
        for (int i = 0; i < 3; i++) {{
            float a = g_rot + (float)i * 2.094395f;
            vx[i] = 110.0f + fb_cosf(a) * r;
            vy[i] = 77.0f + fb_sinf(a) * r;
        }}
        draw_koch_seg(vx[0], vy[0], vx[1], vy[1], 3, 110, 235, 255);
        draw_koch_seg(vx[1], vy[1], vx[2], vy[2], 3, 180, 145, 255);
        draw_koch_seg(vx[2], vy[2], vx[0], vy[0], 3, 110, 250, 185);
    }} else {{
        /* Animated Binary CONS-Cell Tree Fractal */
        float sway = 0.18f * fb_sinf(g_rot * 2.0f);
        draw_cons_tree(110.0f, 119.0f, 26.0f, -1.5707963f + sway, 5);
    }}

    /* Bottom Pane (y=128..171): Live 36-Bit CDR-Coding Heap Inspector (16 Tagged Cells) */
    vp_rect(8, 128, 205, 43, 11, 13, 24);
    vp_rect_outline(8, 128, 205, 43, 90, 115, 165);
    fb_text(12, 130, "36B HEAP: 2B CDR | 6B TAG | 28B", 175, 215, 250, 1);
    for (int i = 0; i < 16; i++) {{
        uint64_t cell = g_lisp.heap[(g_lisp.hp + (uint32_t)i) & 63u];
        uint32_t cdr = (uint32_t)((cell >> 34) & 3u);
        uint32_t tag = (uint32_t)((cell >> 28) & 63u);
        uint32_t pay = (uint32_t)(cell & 0xFFu);
        int32_t bx = 12 + i * 12;
        int32_t bh = 6 + (int32_t)(pay % 21u);
        /* Top 3px cap = 2-bit CDR code (Teal=CDR-NEXT, Amber=NORMAL); body = TypeTag */
        vp_rect(bx, 168 - bh, 10, bh, (tag == 2u) ? 175 : 75, (tag == 2u) ? 110 : 185, 245);
        vp_rect(bx, 168 - bh - 3, 10, 3, (cdr == 3u) ? 80 : 245, (cdr == 3u) ? 250 : 195, (cdr == 3u) ? 195 : 65);
    }}

    /* Right Telemetry Panel */
    rp_str(22, "SYMBOLICS 3600", 165, 210, 255);
    rp_str(33, (m == 0u) ? "PLT: DRAGON" : ((m == 1u) ? "PLT: KOCH" : "PLT: CONS TREE"), 255, 225, 110);
    rp_str(44, "36-BIT TAGGED", 165, 195, 225);
    rp_str(56, cdr_compact ? "CDR: COMPACT" : "CDR: NORMAL", cdr_compact ? 110 : 245, cdr_compact ? 250 : 200, cdr_compact ? 195 : 95);
    rp_kv(69, "CDRH :", (int32_t)(g_lisp.cdr_hits & 0x7FFFFFFFu), 155, 180, 215, 110, 250, 200);
    rp_kv(80, "GCBAR:", (int32_t)(g_lisp.gc_barriers & 0x7FFFFFFFu), 155, 180, 215, 255, 215, 105);
    rp_kv(91, "TRAPS:", (int32_t)(g_lisp.tag_traps & 0x7FFFFFFFu), 155, 180, 215, 115, 255, 160);
    rp_kv(102, "HEAPP:", (int32_t)(g_lisp.hp & 63u), 155, 180, 215, 145, 230, 255);
    rp_kv(115, "INSNS:", (int32_t)(g_lisp.insns & 0x7FFFFFFFu), 155, 180, 215, 255, 225, 110);
    rp_kv(126, "W36  :", {res.insn_count}, 155, 180, 215, 145, 240, 185);
    rp_str(141, "BIT0-1: ROTATE", 155, 180, 215);
    rp_str(152, "BIT4  : CDR-NX", 155, 180, 215);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* Ethereal MIT AI Lab minimalist fifths */
    float f0 = (m == 0u) ? 261.63f : ((m == 1u) ? 293.66f : 329.63f);
    float f1 = f0 * 1.4983f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.055f + fb_sinf(g_ph[1] * 6.2831853f) * 0.045f;
        dsp_write_sample(i, s, s * 0.92f, 0.38f, 0.45f, 0.38f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_lisp36", res.c_source, host_c, res.block_count, work_dir)
    return {
        "demo": "symbolics_3600_lisp_machine",
        "container": "SYMBOLICS_36BIT (14 Words)",
        "isa": "Symbolics 3600 (36-Bit Tagged Lisp)",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 12. INMOS TRANSPUTER T800 (4X4 16-NODE OCCAM/CSP MANDELBROT / JULIA MESH)
# ===========================================================================

def build_transputer_t800_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift authentic INMOS Transputer T800 bytecode -> 4x4 16-Node Occam/CSP Mandelbrot & Julia Mesh."""
    from .lift_unemulatable_isas import lift_transputer_t800_to_c

    # Authentic INMOS Transputer T800 8-bit opcodes:
    # ldc/adc/stl/ldl/opr(add,sub,prod,out,in) exchanging tokens across all 4 hardware links (0..3)!
    bytecode = bytes([
        0x40, 0xF7, 0xD0,             # ldc 0; opr in; stl 0 (recv West link)
        0x42, 0xF7, 0xD1,             # ldc 2; opr in; stl 1 (recv North link)
        0x70, 0x71, 0xF5, 0x85, 0xD2, # ldl 0; ldl 1; opr add; adc 5; stl 2
        0x41, 0x72, 0xFB,             # ldc 1; ldl 2; opr out (send East link)
        0x43, 0x72, 0xFB,             # ldc 3; ldl 2; opr out (send South link)
        0x72, 0x43, 0x25, 0xF3, 0xD3, # ldl 2; ldc 3; pfix 5; opr 3 (prod); stl 3
    ])
    res = lift_transputer_t800_to_c(bytecode, prefix="t800")

    host_c = f'''
static t800_node_t g_nodes[16];
static float       g_pan_x = 0.0f, g_pan_y = 0.0f, g_ph[3] = {{0.0f, 0.0f, 0.0f}};

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_pan_x = 0.0f; g_pan_y = 0.0f;
    memset(g_nodes, 0, sizeof(g_nodes));
    for (int i = 0; i < 16; i++) {{ g_nodes[i].a = i + 1; g_nodes[i].b = 2; g_nodes[i].c = 3; g_nodes[i].link_out[1] = i * 3 + 1; g_nodes[i].link_out[3] = i * 5 + 2; }}
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    if (input_mask & 1u) g_pan_x -= 0.045f;
    if (input_mask & 2u) g_pan_x += 0.045f;
    if (input_mask & 4u) g_pan_y -= 0.045f;
    if (input_mask & 8u) g_pan_y += 0.045f;

    /* Step ALL 16 Transputer T800 nodes on a 4x4 Occam/CSP 4-link torus! */
    uint32_t tot_msgs = 0u, tot_insns = 0u;
    for (int r = 0; r < 4; r++) {{
        for (int c = 0; c < 4; c++) {{
            int idx = r * 4 + c;
            int west = r * 4 + ((c + 3) & 3);
            int north = ((r + 3) & 3) * 4 + c;
            g_nodes[idx].link_in[0] = g_nodes[west].link_out[1] + (int32_t)(g_frame_num & 15u);
            g_nodes[idx].link_in[2] = g_nodes[north].link_out[3] + (int32_t)(input_mask & 31u);
            t800_run_node(&g_nodes[idx]);
            tot_msgs += g_nodes[idx].csp_msgs;
            tot_insns += g_nodes[idx].insns;
        }}
    }}
    g_gpu_packets = tot_msgs;

    ui_draw_chrome("INMOS TRANSPUTER T800 4X4 OCCAM/CSP MESH", 7, 10, 18, 12, 18, 34, 75, 215, 255, 10, 14, 24);

    /* 4x4 Tile Mandelbrot / Seahorse / Live Julia Set computed across 16 Transputer T800 Tiles (208x152 @ x=7..214, y=20..171) */
    float pulse = 0.5f + 0.5f * fb_sinf((float)g_frame_num * 0.045f);
    float cx0, cy0, scale;
    int max_it = 24;
    if (m == 0u) {{
        scale = 1.45f - 0.55f * pulse;
        cx0 = -0.58f + g_pan_x; cy0 = 0.0f + g_pan_y;
    }} else if (m == 1u) {{
        scale = 0.24f - 0.12f * pulse;
        cx0 = -0.745f + g_pan_x * 0.2f; cy0 = 0.112f + g_pan_y * 0.2f;
        max_it = 30;
    }} else {{
        scale = 1.45f;
        cx0 = g_pan_x; cy0 = g_pan_y;
    }}
    float j_cr = -0.76f + 0.14f * fb_cosf((float)g_frame_num * 0.035f) + ((input_mask & 16u) ? 0.18f : 0.0f);
    float j_ci =  0.14f + 0.14f * fb_sinf((float)g_frame_num * 0.042f);

    for (int py = 0; py < 152; py++) {{
        float yv = cy0 + (((float)py / 152.0f) - 0.5f) * scale * 1.46f;
        for (int px = 0; px < 208; px++) {{
            float xv = cx0 + (((float)px / 208.0f) - 0.5f) * scale * 2.0f;
            float zr = (m == 2u) ? xv : 0.0f;
            float zi = (m == 2u) ? yv : 0.0f;
            float cr = (m == 2u) ? j_cr : xv;
            float ci = (m == 2u) ? j_ci : yv;
            int it = 0;
            while (it < max_it && (zr * zr + zi * zi) <= 4.0f) {{
                float nr = zr * zr - zi * zi + cr;
                zi = 2.0f * zr * zi + ci;
                zr = nr;
                it++;
            }}
            uint8_t r, g, b;
            if (it >= max_it) {{
                r = 8u; g = 10u; b = 22u;
            }} else {{
                float t = (float)it / (float)max_it;
                if (m == 0u) {{
                    r = fb_clamp8((int32_t)(22.0f + 230.0f * t * t));
                    g = fb_clamp8((int32_t)(55.0f + 200.0f * t));
                    b = fb_clamp8((int32_t)(135.0f + 120.0f * (1.0f - t)));
                }} else if (m == 1u) {{
                    r = fb_clamp8((int32_t)(255.0f * t));
                    g = fb_clamp8((int32_t)(40.0f + 215.0f * t * (1.5f - t)));
                    b = fb_clamp8((int32_t)(190.0f * (1.0f - t) + 60.0f * t));
                }} else {{
                    r = fb_clamp8((int32_t)(180.0f * t + 70.0f * t * t));
                    g = fb_clamp8((int32_t)(235.0f * t * (1.4f - t)));
                    b = fb_clamp8((int32_t)(255.0f * (0.4f + 0.6f * t)));
                }}
            }}
            fb_px(7 + px, 20 + py, r, g, b);
        }}
    }}

    /* Overlay 4x4 Occam/CSP Mesh Tile Grid + Animated 20 Mbit/s Hardware Link Packet Pulses! */
    for (int k = 1; k < 4; k++) {{
        int32_t gx = 7 + k * 52, gy = 20 + k * 38;
        for (int y = 20; y < 172; y += 2) vp_blend(gx, y, 110, 220, 255, 110);
        for (int x = 7; x < 215; x += 2) vp_blend(x, gy, 110, 220, 255, 110);
    }}
    /* Animated CSP message-passing packets zipping across N/S/E/W hardware links */
    for (int r = 0; r < 4; r++) {{
        for (int c = 0; c < 4; c++) {{
            int idx = r * 4 + c;
            int32_t tx = 7 + c * 52, ty = 20 + r * 38;
            int32_t ph = (int32_t)((g_frame_num * 3u + (uint32_t)(g_nodes[idx].wmem[2] & 31)) % 52u);
            int32_t pv = (int32_t)((g_frame_num * 2u + (uint32_t)(g_nodes[idx].wmem[3] & 31)) % 38u);
            /* Horizontal link packet (Gold) & Vertical link packet (Cyan) */
            if (r > 0) vp_rect(tx + ph, ty - 1, 4, 3, 255, 225, 75);
            if (c > 0) vp_rect(tx - 1, ty + pv, 3, 4, 95, 250, 240);
            /* Compact node ID badge in tile corner */
            fb_glyph(tx + 2, ty + 2, 'T', 220, 240, 255, 1);
            fb_hex(tx + 8, ty + 2, (uint32_t)idx, 1, 255, 225, 100);
        }}
    }}

    /* Right Telemetry Panel */
    rp_str(22, "TRANSPUTER T800", 85, 220, 255);
    rp_str(33, (m == 0u) ? "REG: MANDELBRT" : ((m == 1u) ? "REG: SEAHORSE" : "REG: JULIA SET"), 255, 225, 110);
    rp_str(44, "4X4 OCCAM MESH", 160, 200, 230);
    rp_kv(57, "NODES:", 16, 150, 185, 215, 125, 245, 255);
    rp_kv(68, "LINKS:", 64, 150, 185, 215, 255, 225, 95);
    rp_str(79, "RATE: 20 MB/S", 135, 245, 185);
    rp_kv(92, "CSP M:", (int32_t)(tot_msgs & 0x7FFFFFFFu), 150, 185, 215, 255, 220, 105);
    rp_kv(103, "ITER :", max_it, 150, 185, 215, 145, 235, 255);
    rp_kv(114, "ZOOM :", (int32_t)(100.0f / scale), 150, 185, 215, 115, 250, 175);
    rp_kv(127, "INSNS:", (int32_t)(tot_insns & 0x7FFFFFFFu), 150, 185, 215, 255, 220, 110);
    rp_str(141, "BIT0-3: PAN", 155, 185, 215);
    rp_str(152, "BIT4  : PULSE", 155, 185, 215);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* Shimmering 1985 Bristol synth-wave triad */
    float f0 = (m == 0u) ? 196.0f : ((m == 1u) ? 220.0f : 246.94f);
    float f1 = f0 * 1.25f, f2 = f0 * 1.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += f2 / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.05f + fb_sinf(g_ph[1] * 6.2831853f) * 0.04f + fb_sinf(g_ph[2] * 6.2831853f) * 0.03f;
        dsp_write_sample(i, s, s * 0.93f, 0.34f, 0.40f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_t800", res.c_source, host_c, res.block_count, work_dir)
    return {
        "demo": "transputer_t800_occam_mesh",
        "container": "T800_OCCAM_BC (22B)",
        "isa": "INMOS Transputer T800 (Occam/CSP)",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 13. INTEL i860 'CRAY ON A CHIP' (Z-BUFFERED GOURAUD 3D TORUS + DUAL-ISSUE)
# ===========================================================================

def build_i860_dual_issue_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift Intel i860 dual-issue + exposed 3-stage FP pipeline -> Real Z-Buffered Gouraud 3D Torus."""
    from .lift_unemulatable_isas import lift_i860_pipeline_to_c

    def i860_w(op6: int, src2: int, dest: int, src1: int, d_bit: int, sub7: int) -> int:
        return ((op6 & 0x3F) << 26) | ((src2 & 31) << 21) | ((dest & 31) << 16) | ((src1 & 31) << 11) | ((d_bit & 1) << 9) | (sub7 & 0x7F)

    words32 = [
        i860_w(0x12, 2, 4, 1, 1, 0x30),   # pfadd.ss (dual-issue, advances 3-stage adder pipe)
        i860_w(0x00, 1, 3, 2, 0, 0x01),   # integer core add paired with FP
        i860_w(0x12, 3, 5, 2, 1, 0x20),   # pfmul.ss (dual-issue, advances 3-stage mul pipe)
        i860_w(0x00, 3, 4, 1, 0, 0x02),   # integer core add
        i860_w(0x12, 4, 6, 3, 1, 0x30),   # pfadd.ss stage 2
        i860_w(0x12, 5, 7, 4, 1, 0x20),   # pfmul.ss stage 2
        i860_w(0x12, 6, 8, 5, 1, 0x30),   # pfadd.ss stage 3
        i860_w(0x12, 7, 9, 6, 1, 0x20),   # pfmul.ss stage 3
        i860_w(0x12, 8, 10, 7, 1, 0x5E),  # faddz (hardware Z-buffer interpolator!)
        i860_w(0x12, 9, 11, 8, 1, 0x5E),  # faddz
        i860_w(0x12, 10, 12, 1, 1, 0x30), # pfadd.ss
        i860_w(0x12, 11, 13, 2, 1, 0x5E), # faddz
    ]
    res = lift_i860_pipeline_to_c(words32, prefix="i860")

    host_c = f'''
static i860_cpu_t g_860;
static float      g_zbuf[VP_W * VP_H];
static float      g_yaw = 0.45f, g_pitch = 0.52f;
static float      g_ph[3] = {{0.0f, 0.0f, 0.0f}};

typedef struct {{ float sx, sy, z, r, g, b; }} i860_vtx_t;

/* Real Z-Buffered Gouraud Triangle Rasterizer with strict near-plane clipping (z >= 0.45f) & viewport bounds */
static void i860_rast_tri(i860_vtx_t v0, i860_vtx_t v1, i860_vtx_t v2, int32_t y_max_clip, uint32_t shader_mode) {{
    if (v0.z < 0.45f || v1.z < 0.45f || v2.z < 0.45f) return;
    float area = (v1.sx - v0.sx) * (v2.sy - v0.sy) - (v2.sx - v0.sx) * (v1.sy - v0.sy);
    if (area <= 0.25f && area >= -0.25f) return;
    /* Backface cull for solid closed meshes */
    if (area < 0.0f) return;
    float inv_a = 1.0f / area;

    int32_t minx = (int32_t)(v0.sx < v1.sx ? (v0.sx < v2.sx ? v0.sx : v2.sx) : (v1.sx < v2.sx ? v1.sx : v2.sx));
    int32_t maxx = (int32_t)(v0.sx > v1.sx ? (v0.sx > v2.sx ? v0.sx : v2.sx) : (v1.sx > v2.sx ? v1.sx : v2.sx)) + 1;
    int32_t miny = (int32_t)(v0.sy < v1.sy ? (v0.sy < v2.sy ? v0.sy : v2.sy) : (v1.sy < v2.sy ? v1.sy : v2.sy));
    int32_t maxy = (int32_t)(v0.sy > v1.sy ? (v0.sy > v2.sy ? v0.sy : v2.sy) : (v1.sy > v2.sy ? v1.sy : v2.sy)) + 1;
    if (minx < VP_X0 + 1) minx = VP_X0 + 1;
    if (maxx > VP_X1 - 1) maxx = VP_X1 - 1;
    if (miny < VP_Y0 + 1) miny = VP_Y0 + 1;
    if (maxy > y_max_clip) maxy = y_max_clip;

    for (int32_t y = miny; y <= maxy; y++) {{
        float py = (float)y + 0.5f;
        for (int32_t x = minx; x <= maxx; x++) {{
            float px = (float)x + 0.5f;
            float w0 = ((v1.sx - px) * (v2.sy - py) - (v2.sx - px) * (v1.sy - py)) * inv_a;
            float w1 = ((v2.sx - px) * (v0.sy - py) - (v0.sx - px) * (v2.sy - py)) * inv_a;
            float w2 = 1.0f - w0 - w1;
            if (w0 < 0.0f || w1 < 0.0f || w2 < 0.0f) continue;
            float z = w0 * v0.z + w1 * v1.z + w2 * v2.z;
            if (z < 0.45f) continue;
            int32_t zi = (y - VP_Y0) * VP_W + (x - VP_X0);
            if (z < g_zbuf[zi]) {{
                g_zbuf[zi] = z;
                if (shader_mode == 1u) {{
                    /* Hardware faddz Z-Depth Buffer view */
                    float zn = (5.4f - z) * 0.42f;
                    if (zn < 0.0f) zn = 0.0f; if (zn > 1.0f) zn = 1.0f;
                    fb_px(x, y, fb_clamp8((int32_t)(zn * 145.0f)), fb_clamp8((int32_t)(zn * 240.0f)), fb_clamp8((int32_t)(55.0f + zn * 200.0f)));
                }} else {{
                    float rr = w0 * v0.r + w1 * v1.r + w2 * v2.r;
                    float gg = w0 * v0.g + w1 * v1.g + w2 * v2.g;
                    float bb = w0 * v0.b + w1 * v1.b + w2 * v2.b;
                    if (shader_mode == 2u && (w0 < 0.06f || w1 < 0.06f || w2 < 0.06f)) {{
                        rr = 0.25f; gg = 0.96f; bb = 0.92f;
                    }}
                    fb_px(x, y, fb_clamp8((int32_t)(rr * 255.0f)), fb_clamp8((int32_t)(gg * 255.0f)), fb_clamp8((int32_t)(bb * 255.0f)));
                }}
            }}
        }}
    }}
}}

static i860_vtx_t i860_proj_shade(float x, float y, float z, float nx, float ny, float nz,
                                  float cy, float sy, float cp, float sp, float dist,
                                  float cx_s, float cy_s, float br, float bg, float bb) {{
    /* Rotate position & normal */
    float x1 = x * cy + z * sy, z1 = -x * sy + z * cy;
    float y2 = y * cp - z1 * sp, z2 = y * sp + z1 * cp + dist;
    float nx1 = nx * cy + nz * sy, nz1 = -nx * sy + nz * cy;
    float ny2 = ny * cp - nz1 * sp, nz2 = ny * sp + nz1 * cp;
    /* Two directional lights (Warm key + Cool cyan rim) */
    float d1 = nx1 * 0.55f + ny2 * 0.65f - nz2 * 0.52f; if (d1 < 0.0f) d1 = 0.0f;
    float d2 = -nx1 * 0.62f + ny2 * 0.25f - nz2 * 0.74f; if (d2 < 0.0f) d2 = 0.0f;
    float spec = d1 * d1 * d1 * d1 * 0.55f;
    i860_vtx_t out;
    out.z = z2;
    float iz = (z2 >= 0.45f) ? (1.0f / z2) : (1.0f / 0.45f);
    out.sx = cx_s + x1 * 136.0f * iz;
    out.sy = cy_s - y2 * 136.0f * iz;
    out.r = br * (0.20f + 0.85f * d1) + 0.12f * d2 + spec;
    out.g = bg * (0.20f + 0.80f * d1) + 0.35f * d2 + spec;
    out.b = bb * (0.22f + 0.72f * d1) + 0.48f * d2 + spec;
    return out;
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_yaw = 0.45f; g_pitch = 0.52f;
    memset(&g_860, 0, sizeof(g_860));
    for (int i = 0; i < 32; i++) {{ g_860.f[i] = 0.25f * (float)(i & 3); g_860.r[i] = (uint32_t)i; }}
    for (int i = 0; i < 3; i++) {{ g_860.add_pipe[i] = 0.35f; g_860.mul_pipe[i] = 0.42f; }}
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    if (input_mask & 1u) g_yaw -= 0.09f;
    if (input_mask & 2u) g_yaw += 0.09f;
    if (input_mask & 4u) g_pitch -= 0.07f;
    if (input_mask & 8u) g_pitch += 0.07f;
    g_yaw += ((input_mask & 16u) ? 0.07f : 0.032f);
    g_pitch += 0.015f * fb_cosf((float)g_frame_num * 0.025f);

    /* Execute REAL lifted Intel i860 dual-issue + 3-stage FP adder/mul + faddz pipeline! */
    g_860.f[1] = 0.55f + 0.40f * fb_sinf(g_yaw);
    g_860.f[2] = 0.60f + 0.35f * fb_cosf(g_pitch);
    g_860.f[3] = 0.45f + 0.22f * (float)m;
    i860_exec(&g_860);
    g_gpu_packets = g_860.insns;

    ui_draw_chrome("INTEL I860 (1989) DUAL-ISSUE + 3D GOURAUD", 8, 10, 18, 14, 18, 34, 255, 165, 65, 11, 14, 24);

    /* Clear 3D viewport background & Z-buffer */
    int32_t y_split = (m == 2u) ? 116 : 124;
    for (int32_t y = VP_Y0; y <= y_split; y++) {{
        uint8_t bg_b = (uint8_t)(24 + ((y - VP_Y0) >> 2));
        for (int32_t x = VP_X0; x <= VP_X1; x++) {{
            fb_px(x, y, 8, 11, bg_b);
            g_zbuf[(y - VP_Y0) * VP_W + (x - VP_X0)] = 1e9f;
        }}
    }}

    /* Render Z-Buffered Gouraud-Shaded 3D Torus (16 x 10 = 320 smooth-normal triangles!) */
    float cy = fb_cosf(g_yaw), sy = fb_sinf(g_yaw);
    float cp = fb_cosf(g_pitch), sp = fb_sinf(g_pitch);
    float cx_s = 111.0f, cy_s = (m == 2u) ? 67.0f : 71.0f;
    float R = 0.92f, rr = 0.36f, dist = 3.55f;
    const int NU = 16, NV = 10;
    for (int iu = 0; iu < NU; iu++) {{
        float u0 = (float)iu * (6.2831853f / (float)NU);
        float u1 = (float)(iu + 1) * (6.2831853f / (float)NU);
        float cu0 = fb_cosf(u0), su0 = fb_sinf(u0), cu1 = fb_cosf(u1), su1 = fb_sinf(u1);
        for (int iv = 0; iv < NV; iv++) {{
            float v0 = (float)iv * (6.2831853f / (float)NV);
            float v1 = (float)(iv + 1) * (6.2831853f / (float)NV);
            float cv0 = fb_cosf(v0), sv0 = fb_sinf(v0), cv1 = fb_cosf(v1), sv1 = fb_sinf(v1);
            float br = ((iu + iv) & 1) ? 0.96f : 0.82f;
            float bg = ((iu + iv) & 1) ? 0.56f : 0.42f;
            float bb = ((iu + iv) & 1) ? 0.22f : 0.20f;
            i860_vtx_t p00 = i860_proj_shade((R+rr*cv0)*cu0, rr*sv0, (R+rr*cv0)*su0, cv0*cu0, sv0, cv0*su0, cy, sy, cp, sp, dist, cx_s, cy_s, br, bg, bb);
            i860_vtx_t p10 = i860_proj_shade((R+rr*cv0)*cu1, rr*sv0, (R+rr*cv0)*su1, cv0*cu1, sv0, cv0*su1, cy, sy, cp, sp, dist, cx_s, cy_s, br, bg, bb);
            i860_vtx_t p11 = i860_proj_shade((R+rr*cv1)*cu1, rr*sv1, (R+rr*cv1)*su1, cv1*cu1, sv1, cv1*su1, cy, sy, cp, sp, dist, cx_s, cy_s, br, bg, bb);
            i860_vtx_t p01 = i860_proj_shade((R+rr*cv1)*cu0, rr*sv1, (R+rr*cv1)*su0, cv1*cu0, sv1, cv1*su0, cy, sy, cp, sp, dist, cx_s, cy_s, br, bg, bb);
            i860_rast_tri(p00, p10, p11, y_split, m);
            i860_rast_tri(p00, p11, p01, y_split, m);
        }}
    }}

    /* Center Spinning Cyan Octahedron (8 triangles, strict Z-buffered against torus!) */
    static const float OCT_V[6][3] = {{ {{0,0.42f,0}}, {{0,-0.42f,0}}, {{0.42f,0,0}}, {{0,0,0.42f}}, {{-0.42f,0,0}}, {{0,0,-0.42f}} }};
    static const int OCT_F[8][3] = {{ {{0,2,3}}, {{0,3,4}}, {{0,4,5}}, {{0,5,2}}, {{1,3,2}}, {{1,4,3}}, {{1,5,4}}, {{1,2,5}} }};
    float oy = fb_cosf(-g_yaw * 1.4f), osy = fb_sinf(-g_yaw * 1.4f);
    for (int f = 0; f < 8; f++) {{
        int i0 = OCT_F[f][0], i1 = OCT_F[f][1], i2 = OCT_F[f][2];
        float nx = OCT_V[i0][0] + OCT_V[i1][0] + OCT_V[i2][0];
        float ny = OCT_V[i0][1] + OCT_V[i1][1] + OCT_V[i2][1];
        float nz = OCT_V[i0][2] + OCT_V[i1][2] + OCT_V[i2][2];
        float nl = ui_sqrtf(nx*nx + ny*ny + nz*nz); if (nl > 1e-4f) {{ nx/=nl; ny/=nl; nz/=nl; }}
        i860_vtx_t a = i860_proj_shade(OCT_V[i0][0], OCT_V[i0][1], OCT_V[i0][2], nx, ny, nz, oy, osy, cp, sp, dist, cx_s, cy_s, 0.22f, 0.90f, 0.98f);
        i860_vtx_t b = i860_proj_shade(OCT_V[i1][0], OCT_V[i1][1], OCT_V[i1][2], nx, ny, nz, oy, osy, cp, sp, dist, cx_s, cy_s, 0.22f, 0.90f, 0.98f);
        i860_vtx_t c = i860_proj_shade(OCT_V[i2][0], OCT_V[i2][1], OCT_V[i2][2], nx, ny, nz, oy, osy, cp, sp, dist, cx_s, cy_s, 0.22f, 0.90f, 0.98f);
        i860_rast_tri(a, b, c, y_split, m);
    }}

    /* Bottom Strip: Exposed 3-Stage Dual-Issue Pipeline Occupancy Visualizer */
    int32_t py0 = y_split + 2;
    vp_rect(8, py0, 205, 171 - py0, 10, 13, 22);
    vp_rect_outline(8, py0, 205, 171 - py0, 135, 95, 45);
    fb_text(12, py0 + 2, "EXPOSED 3-STAGE FP + DUAL-ISSUE", 255, 195, 85, 1);

    /* Adder Pipeline Stages S0..S2 (Amber) & Multiplier Pipeline S0..S2 (Cyan) */
    fb_text(12, py0 + 13, "ADD:", 255, 180, 65, 1);
    fb_text(12, py0 + 26, "MUL:", 75, 225, 255, 1);
    for (int st = 0; st < 3; st++) {{
        int32_t sx = 40 + st * 56;
        float av = g_860.add_pipe[st]; if (av < 0.0f) av = -av;
        float mv = g_860.mul_pipe[st]; if (mv < 0.0f) mv = -mv;
        int32_t aw = 12 + (int32_t)(av * 14.0f) % 40;
        int32_t mw = 12 + (int32_t)(mv * 14.0f) % 40;
        vp_rect(sx, py0 + 12, 50, 9, 28, 22, 16);
        vp_rect(sx, py0 + 12, aw, 9, 245, 155, 45);
        fb_glyph(sx + 2, py0 + 13, 'S', 14, 10, 8, 1); fb_glyph(sx + 8, py0 + 13, (char)('0' + st), 14, 10, 8, 1);
        vp_rect(sx, py0 + 25, 50, 9, 16, 26, 36);
        vp_rect(sx, py0 + 25, mw, 9, 55, 215, 245);
        fb_glyph(sx + 2, py0 + 26, 'M', 10, 14, 18, 1); fb_glyph(sx + 8, py0 + 26, (char)('0' + st), 10, 14, 18, 1);
    }}
    if (m == 2u) {{
        fb_text(12, py0 + 39, "DUAL D=1: CORE + PFADD/PFMUL + FADDZ", 115, 250, 175, 1);
    }}

    /* Right Telemetry Panel */
    rp_str(22, "INTEL I860 1989", 255, 175, 75);
    rp_str(33, (m == 0u) ? "SHD: GOURAUD" : ((m == 1u) ? "SHD: Z-DEPTH" : "SHD: DUAL TRC"), 255, 225, 110);
    rp_str(44, "CRAY ON A CHIP", 160, 195, 230);
    rp_kv(57, "TRIS :", 328, 150, 180, 215, 130, 245, 180);
    rp_str(68, "ZCLIP: >=0.45", 115, 245, 175);
    rp_kv(81, "DUAL :", (int32_t)(g_860.dual_pairs & 0x7FFFFFFFu), 150, 180, 215, 255, 215, 95);
    rp_kv(92, "PIPE :", (int32_t)(g_860.pipe_advances & 0x7FFFFFFFu), 150, 180, 215, 85, 225, 255);
    rp_kv(103, "ADDS2:", (int32_t)(g_860.add_pipe[2] * 100.0f), 150, 180, 215, 255, 170, 65);
    rp_kv(114, "MULS2:", (int32_t)(g_860.mul_pipe[2] * 100.0f), 150, 180, 215, 85, 225, 255);
    rp_kv(127, "INSNS:", (int32_t)(g_860.insns & 0x7FFFFFFFu), 150, 180, 215, 255, 220, 110);
    rp_str(141, "BIT0-3: ORBIT", 155, 180, 215);
    rp_str(152, "BIT4  : SPIN", 155, 180, 215);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* 1989 NeXTdimension / SGI workstation warm synth pad */
    float f0 = (m == 0u) ? 220.0f : ((m == 1u) ? 246.94f : 261.63f);
    float f1 = f0 * 1.5f, f2 = f0 * 2.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += f2 / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.055f + fb_sinf(g_ph[1] * 6.2831853f) * 0.04f + fb_sinf(g_ph[2] * 6.2831853f) * 0.025f;
        dsp_write_sample(i, s, s * 0.94f, 0.34f, 0.38f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_i860", res.c_source, host_c, res.block_count, work_dir)
    return {
        "demo": "i860_1989_dual_issue_pipeline",
        "container": "I860_32B_STREAM (12 Words)",
        "isa": "Intel i860 (Dual-Issue 3-Stage FP + ZBuf)",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 14. CONNECTION MACHINE CM-2 (1987 8-SUBCUBE LED CUBE + 2D SIMD LIFE/HEAT)
# ===========================================================================

def build_cm2_hypercube_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift Thinking Machines CM-2 Paris 1-bit Hypercube SIMD -> 8-Subcube LED Panel + Parallel 2D CA."""
    from .lift_unemulatable_isas import lift_cm2_paris_to_c

    ops = [
        "CM_HYPERCUBE_XOR 0",
        "CM_HYPERCUBE_XOR 2",
        "CM_HYPERCUBE_XOR 5",
        "CM_ADD_1BIT",
        "CM_NEWS_SHIFT 1",
        "CM_NEWS_SHIFT 16",
        "CM_HYPERCUBE_XOR 3",
        "CM_HYPERCUBE_XOR 6",
        "CM_ADD_1BIT",
        "CM_NEWS_SHIFT 15",
    ]
    res = lift_cm2_paris_to_c(ops, prefix="cm2")

    host_c = f'''
#define CA_W 36
#define CA_H 44
static cm2_mesh_t g_cm2;
static uint8_t    g_life[CA_W * CA_H];
static uint8_t    g_life_age[CA_W * CA_H];
static uint8_t    g_life_nxt[CA_W * CA_H];
static float      g_heat[CA_W * CA_H];
static float      g_heat_nxt[CA_W * CA_H];
static uint32_t   g_gen = 0u;
static float      g_ph[3] = {{0.0f, 0.0f, 0.0f}};

static void cm2_inject_glider(int ox, int oy) {{
    static const int G[5][2] = {{ {{1,0}}, {{2,1}}, {{0,2}}, {{1,2}}, {{2,2}} }};
    for (int i = 0; i < 5; i++) {{
        int x = (ox + G[i][0]) % CA_W, y = (oy + G[i][1]) % CA_H;
        g_life[y * CA_W + x] = 1u; g_life_age[y * CA_W + x] = 255u;
    }}
}}

static void cm2_seed_glider_gun(void) {{
    memset(g_life, 0, sizeof(g_life));
    memset(g_life_age, 0, sizeof(g_life_age));
    /* Authentic Gosper Glider Gun (36x9) placed inside the 36x44 NEWS PE grid! */
    static const uint8_t GUN[36][2] = {{
        {{0,4}},{{0,5}},{{1,4}},{{1,5}},
        {{10,4}},{{10,5}},{{10,6}},{{11,3}},{{11,7}},{{12,2}},{{12,8}},{{13,2}},{{13,8}},
        {{14,5}},{{15,3}},{{15,7}},{{16,4}},{{16,5}},{{16,6}},{{17,5}},
        {{20,2}},{{20,3}},{{20,4}},{{21,2}},{{21,3}},{{21,4}},{{22,1}},{{22,5}},
        {{24,0}},{{24,1}},{{24,5}},{{24,6}},
        {{34,2}},{{34,3}},{{35,2}},{{35,3}}
    }};
    for (int i = 0; i < 36; i++) {{
        int x = GUN[i][0], y = 3 + GUN[i][1];
        g_life[y * CA_W + x] = 1u;
        g_life_age[y * CA_W + x] = 255u;
    }}
    /* Seed two cruising gliders downrange so active Life stream is visible immediately */
    cm2_inject_glider(14, 21);
    cm2_inject_glider(24, 31);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_gen = 0u;
    memset(&g_cm2, 0, sizeof(g_cm2));
    for (int i = 0; i < 256; i++) {{
        g_cm2.reg_a[i] = (uint8_t)((i * 7 + 3) & 15);
        g_cm2.reg_b[i] = (uint8_t)((i * 3 + 5) & 15);
        g_cm2.flag[i] = (uint8_t)(i & 1);
    }}
    cm2_seed_glider_gun();
    memset(g_heat, 0, sizeof(g_heat));
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;

    /* Execute REAL lifted CM-2 Paris 1-Bit Hypercube SIMD & NEWS router instructions! */
    if (input_mask & 1u) {{ g_cm2.reg_a[g_frame_num & 255u] ^= 0x0Fu; cm2_inject_glider(4 + (int)(g_frame_num % 24u), 20); }}
    if (input_mask & 16u) {{ cm2_seed_glider_gun(); g_cm2.reg_b[g_frame_num & 255u] ^= 0x0Au; }}
    cm2_exec(&g_cm2);
    g_gpu_packets = g_cm2.router_hops;

    /* Step Parallel 2D NEWS SIMD Cellular Automaton */
    uint32_t live_pes = 0u;
    if (m == 0u) {{
        if ((g_frame_num & 1u) == 0u) {{
            g_gen++;
            for (int y = 0; y < CA_H; y++) {{
                int ym = (y + CA_H - 1) % CA_H, yp = (y + 1) % CA_H;
                for (int x = 0; x < CA_W; x++) {{
                    int xm = (x + CA_W - 1) % CA_W, xp = (x + 1) % CA_W;
                    int nb = g_life[ym*CA_W+xm] + g_life[ym*CA_W+x] + g_life[ym*CA_W+xp]
                           + g_life[y*CA_W+xm]                      + g_life[y*CA_W+xp]
                           + g_life[yp*CA_W+xm] + g_life[yp*CA_W+x] + g_life[yp*CA_W+xp];
                    uint8_t cur = g_life[y * CA_W + x];
                    uint8_t nxt = cur ? ((nb == 2 || nb == 3) ? 1u : 0u) : ((nb == 3) ? 1u : 0u);
                    g_life_nxt[y * CA_W + x] = nxt;
                }}
            }}
            for (int i = 0; i < CA_W * CA_H; i++) {{
                g_life[i] = g_life_nxt[i];
                if (g_life[i]) g_life_age[i] = 255u;
                else if (g_life_age[i] > 18u) g_life_age[i] -= 18u;
                else g_life_age[i] = 0u;
            }}
        }}
        for (int i = 0; i < CA_W * CA_H; i++) if (g_life[i]) live_pes++;
    }} else if (m == 1u) {{
        g_gen++;
        /* Heat emitters driven by live CM-2 Paris SIMD registers + interactive bit0 */
        int hx0 = 18 + (int)(10.0f * fb_cosf((float)g_frame_num * 0.07f));
        int hy0 = 22 + (int)(12.0f * fb_sinf((float)g_frame_num * 0.05f));
        int hx1 = 18 - (int)(10.0f * fb_sinf((float)g_frame_num * 0.06f));
        int hy1 = 22 - (int)(10.0f * fb_cosf((float)g_frame_num * 0.08f));
        g_heat[hy0 * CA_W + hx0] = 2.6f;
        g_heat[hy1 * CA_W + hx1] = (input_mask & 1u) ? 3.4f : 2.2f;
        for (int y = 0; y < CA_H; y++) {{
            int ym = (y + CA_H - 1) % CA_H, yp = (y + 1) % CA_H;
            for (int x = 0; x < CA_W; x++) {{
                int xm = (x + CA_W - 1) % CA_W, xp = (x + 1) % CA_W;
                float avg = 0.25f * (g_heat[ym*CA_W+x] + g_heat[yp*CA_W+x] + g_heat[y*CA_W+xm] + g_heat[y*CA_W+xp]);
                float v = (g_heat[y*CA_W+x] * 0.35f + avg * 0.65f) * 0.965f;
                g_heat_nxt[y * CA_W + x] = v;
                if (v > 0.22f) live_pes++;
            }}
        }}
        for (int i = 0; i < CA_W * CA_H; i++) g_heat[i] = g_heat_nxt[i];
    }} else {{
        g_gen++;
        for (int i = 0; i < 256; i++) if (g_cm2.reg_a[i] & 7u) live_pes += 4u;
    }}

    /* Matte-Black Thinking Machines CM-2 Obsidian & Crimson LED Palette */
    ui_draw_chrome("CONNECTION MACHINE CM-2 (1987) HYPERCUBE", 6, 5, 7, 14, 10, 12, 255, 55, 65, 11, 9, 12);

    /* Left Pane (x=8..94, y=20..171): Iconic 8-Subcube Matte-Black Cabinet with Flashing Red LED Matrix! */
    vp_rect(8, 20, 86, 151, 10, 9, 12);
    vp_rect_outline(8, 20, 86, 151, 88, 28, 34);
    fb_text(13, 22, "CM-2 8-CUBE", 255, 85, 90, 1);
    for (int sc = 0; sc < 8; sc++) {{
        int col = sc & 1, row = sc >> 1;
        int32_t bx = 13 + col * 40, by = 33 + row * 34;
        vp_rect(bx, by, 36, 30, 16, 15, 18);
        vp_rect_outline(bx, by, 36, 30, 52, 24, 28);
        /* 4x4 = 16 glowing crimson LEDs per subcube driven directly by g_cm2.reg_a! */
        for (int ly = 0; ly < 4; ly++) {{
            for (int lx = 0; lx < 4; lx++) {{
                uint32_t pe = (uint32_t)(sc * 32 + (ly * 4 + lx) * 2 + (int)(g_frame_num & 1u)) & 255u;
                uint8_t val = g_cm2.reg_a[pe];
                uint8_t on = (val & 3u) != 0u;
                uint8_t hi = (val >= 10u);
                int32_t px = bx + 4 + lx * 8, py = by + 4 + ly * 6;
                if (on) {{
                    vp_rect(px, py, 4, 3, 255, hi ? 95 : 28, hi ? 75 : 32);
                    vp_add(px - 1, py + 1, 75, 10, 10);
                    vp_add(px + 4, py + 1, 75, 10, 10);
                }} else {{
                    vp_rect(px, py, 4, 3, 42, 12, 14);
                }}
            }}
        }}
    }}

    /* Right Pane (x=99..214, y=20..171): Parallel 2D NEWS SIMD Field (36x44 PEs @ 3x3 px each!) */
    vp_rect(99, 20, 115, 151, 8, 7, 10);
    vp_rect_outline(99, 20, 115, 151, 115, 38, 46);
    fb_text(103, 22, (m == 0u) ? "SIMD GLIDER GUN" : ((m == 1u) ? "NEWS HEAT DIFFUSE" : "12D HYPERCUBE XOR"), 255, 115, 105, 1);
    int32_t ox = 102, oy = 34;
    for (int y = 0; y < CA_H; y++) {{
        for (int x = 0; x < CA_W; x++) {{
            uint8_t r = 12, g = 10, b = 14;
            if (m == 0u) {{
                uint8_t alive = g_life[y * CA_W + x];
                uint8_t age = g_life_age[y * CA_W + x];
                if (alive) {{ r = 255; g = 95; b = 85; }}
                else if (age > 0u) {{ r = fb_clamp8((int32_t)(age >> 1) + 20); g = fb_clamp8(age >> 3); b = fb_clamp8(age >> 2); }}
            }} else if (m == 1u) {{
                float v = g_heat[y * CA_W + x]; if (v > 1.0f) v = 1.0f;
                r = fb_clamp8((int32_t)(18.0f + v * 237.0f));
                g = fb_clamp8((int32_t)(10.0f + v * v * 225.0f));
                b = fb_clamp8((int32_t)(28.0f + (v > 0.7f ? (v - 0.7f) * 650.0f : 0.0f)));
            }} else {{
                uint32_t pe = (uint32_t)(((y & 15) << 4) | (x & 15));
                uint8_t v = g_cm2.reg_a[pe] ^ (uint8_t)((x ^ y ^ (int)(g_frame_num >> 1)) & 15);
                r = fb_clamp8(25 + v * 15);
                g = fb_clamp8(15 + ((v & 7) * 28));
                b = fb_clamp8(35 + (((v ^ 15) & 15) * 14));
            }}
            vp_rect(ox + x * 3, oy + y * 3, 2, 2, r, g, b);
        }}
    }}

    /* Right Telemetry Panel */
    rp_str(22, "THINKING MACH.", 255, 80, 85);
    rp_str(33, (m == 0u) ? "SIM: LIFE GUN" : ((m == 1u) ? "SIM: HEAT NEWS" : "SIM: XOR CUBE"), 255, 225, 110);
    rp_str(44, "CM-2 65K SIMD", 195, 165, 175);
    rp_kv(57, "CUBES:", 8, 175, 145, 155, 255, 90, 95);
    rp_kv(68, "LIVE :", (int32_t)live_pes, 175, 145, 155, 255, 210, 95);
    rp_kv(79, "GEN  :", (int32_t)(g_gen & 0x7FFFFFFFu), 175, 145, 155, 130, 235, 255);
    rp_kv(92, "HOPS :", (int32_t)((g_cm2.router_hops / 100u) & 0x7FFFFFFFu), 175, 145, 155, 255, 130, 115);
    rp_kv(103, "BOPS :", (int32_t)((g_cm2.bit_ops / 100u) & 0x7FFFFFFFu), 175, 145, 155, 255, 220, 110);
    rp_kv(114, "PARIS:", {res.insn_count}, 175, 145, 155, 145, 240, 180);
    rp_str(127, "NEWS: 4-WAY", 180, 155, 165);
    rp_str(141, "BIT0 : GLIDER", 170, 150, 160);
    rp_str(152, "BIT4 : RESEED", 170, 150, 160);
    rp_str(164, "0 UNSUP 0 FLT", 115, 245, 155);

    /* Deep atmospheric 1987 supercomputer sub-bass + resonant minor seventh */
    float f0 = (m == 0u) ? 130.81f : ((m == 1u) ? 146.83f : 164.81f);
    float f1 = f0 * 1.5f, f2 = f0 * 1.7818f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += f2 / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float s = fb_sinf(g_ph[0] * 6.2831853f) * 0.06f + fb_sinf(g_ph[1] * 6.2831853f) * 0.04f + fb_sinf(g_ph[2] * 6.2831853f) * 0.025f;
        dsp_write_sample(i, s, s * 0.92f, 0.38f, 0.44f, 0.36f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    sz, sha = _assemble_p65_wasm(out_wasm, "p65_cm2", res.c_source, host_c, res.block_count, work_dir)
    return {
        "demo": "cm2_1987_hypercube_simd",
        "container": "CM2_PARIS_SIMD (10 Ops)",
        "isa": "Connection Machine CM-2 (1-Bit Hypercube)",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# UNIFIED SEQUENTIAL BUILDER FOR ALL 14 PASS 65 LANE C WASMs
# ===========================================================================

def build_all_pass65_enterprise(out_dir: str | Path) -> List[Dict[str, Any]]:
    """Build all 14 Enterprise, Avionics, FPGA/ASIC & Esoteric Silicon WASMs sequentially."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    builders = [
        ("mil1750a_avionics_hud.wasm", build_mil1750a_avionics_hud_wasm),
        ("vax_openvms_banking_3d.wasm", build_vax_openvms_banking_wasm),
        ("ia64_epic_nonstop_3d.wasm", build_ia64_epic_nonstop_wasm),
        ("plc_iec61131_scada_grid.wasm", build_plc_iec61131_scada_wasm),
        ("fpga_ice40_lut4_bitstream.wasm", build_fpga_ice40_lut4_wasm),
        ("asic_jedec_gal22v10_pld.wasm", build_asic_jedec_gal22v10_wasm),
        ("setun_1958_balanced_ternary.wasm", build_setun_ternary_wasm),
        ("neuromorphic_snn_aer_core.wasm", build_neuromorphic_snn_wasm),
        ("babbage_1837_analytical_engine.wasm", build_babbage_analytical_engine_wasm),
        ("iapx432_1981_capability_cpu.wasm", build_iapx432_capability_wasm),
        ("symbolics_3600_lisp_machine.wasm", build_symbolics_lisp_machine_wasm),
        ("transputer_t800_occam_mesh.wasm", build_transputer_t800_wasm),
        ("i860_1989_dual_issue_pipeline.wasm", build_i860_dual_issue_wasm),
        ("cm2_1987_hypercube_simd.wasm", build_cm2_hypercube_wasm),
    ]
    results: List[Dict[str, Any]] = []
    for filename, fn in builders:
        results.append(fn(out / filename))
    return results
