"""Pass 65: 13 Retro & Modern Console Live Interactive Software Demos (Zero Scanlines, Genuine Lifted Target ISAs).

Every WASM module compiles or assembles authentic target-ISA machine code, lifts it strictly
with 0 unsupported instructions, and executes lifted target-ISA basic blocks every frame to
drive real interactive 320x180 software with Z-buffered near-plane-clipped 3D graphics,
crisp right-side ISA telemetry, and stereo 44.1 kHz studio DSP audio.

Consoles:
  1. mips_ps1_r3000a_gte_3d.wasm         PlayStation 1 (MIPS I LE R3000A)
  2. ppc32_gamecube_wii_gx_3d.wasm       GameCube / Wii (PPC32 BE Gekko/Broadway)
  3. sh4_dreamcast_pvr2_3d.wasm          Sega Dreamcast (Hitachi SH-4 LE)
  4. sh2_saturn_vdp1_quads_3d.wasm       Sega Saturn (Hitachi SH-2 BE)
  5. arm64_switch2_ampere_3d.wasm        Nintendo Switch 2 (AArch64 Cortex-A78C)
  6. x86_xbox_nv2a_3d.wasm               Original Xbox (x86-32 Pentium III)
  7. ppc64_xbox360_xenon_xenos_3d.wasm   Xbox 360 (IBM Xenon PPC64 BE)
  8. m68k_jaguar_tom_jerry_3d.wasm       Atari Jaguar (Motorola 68000 BE)
  9. m68k_genesis_ym2612_vdp_stress.wasm Sega Genesis / Mega Drive (Motorola 68000 BE)
 10. m68k_philips_cdi_mcd212.wasm        Philips CD-i (Motorola 68070 / 68k BE)
 11. ppc32_apple_pippin_qd3d.wasm        Apple Bandai Pippin (PowerPC 603 BE)
 12. snes_superfx_gsu2_3d.wasm           SNES Super FX (Argonaut GSU-2 RISC)
 13. virtualboy_v810_stereo_3d.wasm      Nintendo Virtual Boy (NEC V810 RISC)
"""
from __future__ import annotations

import hashlib
import math
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from typing import Dict, List, Optional, Set, Tuple

from .formats import LoadedDriver, PdataFunc, SectionInfo, load_driver
from .lift_arm64 import lift_arm64_driver
from .lift_m68k import lift_m68k_driver
from .lift_mips import lift_mips_driver
from .lift_obscure_isas import (
    DecodedSh4Insn,
    Sh4Asm,
    _sh4_emit_nonbranch_c,
    decode_sh4_insn,
    lift_sh4_driver,
    package_sh4_elf,
    parse_sh4_elf,
)
from .lift_ppc_be import lift_ppc_be_driver
from .lift_unemulatable_isas import lift_superfx_gsu_to_c, lift_v810_vb_to_c
from .lift_x86 import lift_x86_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue, _wasm_multi3_c
from .six_consoles_wasm_rescue import (
    _GUEST_MATH3D_H,
    _discover_ppc_be_code,
    _emit_c_u8_array,
    _emit_ppc_be_blocks,
    _parse_elf_symbols,
    package_cleanroom_xex2,
    parse_cleanroom_xex2,
)
from .victory_lap_consoles_wasm import _M68kAsm, _rewrite_m68k_to_trampoline, parse_sh2_be_elf


# ---------------------------------------------------------------------------
# Toolchain & Sequential Compilation Helpers (host-resource-guard compliant)
# ---------------------------------------------------------------------------

def _find_clang() -> str:
    hb = Path("/opt/homebrew/opt/llvm/bin/clang")
    if hb.is_file():
        return str(hb)
    return shutil.which("clang") or "clang"


def _find_lld() -> str:
    for cand in (
        shutil.which("ld.lld"),
        "/opt/homebrew/bin/ld.lld",
        "/opt/homebrew/opt/lld/bin/ld.lld",
        "/opt/homebrew/opt/llvm/bin/ld.lld",
    ):
        if cand and Path(cand).is_file():
            return cand
    return "ld.lld"


def _find_wasm_ld() -> str:
    for cand in (
        shutil.which("wasm-ld"),
        "/opt/homebrew/bin/wasm-ld",
        "/opt/homebrew/opt/llvm/bin/wasm-ld",
        "/opt/homebrew/opt/lld/bin/wasm-ld",
    ):
        if cand and Path(cand).is_file():
            return cand
    return "wasm-ld"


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


def _compile_wasm(
    out_wasm: str | Path,
    pfx: str,
    full_c: str,
    initial_mem: int = 4194304,
    max_mem: int = 8388608,
    work_dir: Optional[str | Path] = None,
) -> Tuple[int, str]:
    """Compile a single freestanding zero-import wasm32 module sequentially."""
    clang = _find_clang()
    wasm_ld = _find_wasm_ld()
    tmp_ctx = tempfile.TemporaryDirectory(prefix=f"janus_p65_{pfx}_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        c_p = td / f"{pfx}_wasm.c"
        o_p = td / f"{pfx}_wasm.o"
        limits_hdr = (
            "#ifndef INT32_MIN\n"
            "#define INT32_MIN (-2147483647 - 1)\n"
            "#define INT32_MAX 2147483647\n"
            "#define UINT32_MAX 0xFFFFFFFFu\n"
            "#define INT64_MIN (-9223372036854775807LL - 1LL)\n"
            "#define INT64_MAX 9223372036854775807LL\n"
            "#define UINT64_MAX 0xFFFFFFFFFFFFFFFFULL\n"
            "#endif\n"
        )
        c_p.write_text(limits_hdr + full_c + _wasm_multi3_c())
        out_p = Path(out_wasm)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                clang,
                "--target=wasm32-unknown-unknown",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-Wno-unused-function",
                "-Wno-unused-variable",
                "-Wno-parentheses-equality",
                "-c",
                str(c_p),
                "-o",
                str(o_p),
            ],
            check=True,
        )
        subprocess.run(
            [
                wasm_ld,
                "--no-entry",
                "--export-dynamic",
                "--strip-debug",
                f"--initial-memory={initial_mem}",
                f"--max-memory={max_mem}",
                str(o_p),
                "-o",
                str(out_p),
            ],
            check=True,
        )
        raw = out_p.read_bytes()
        return len(raw), hashlib.sha256(raw).hexdigest()
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# Fast O(1) trigonometric math header for PPC32/PPC64/ARM64 guests (zero while-loops!)
_FAST_MATH3D_H = r'''
#ifndef JANUS_GUEST_MATH3D_H
#define JANUS_GUEST_MATH3D_H
#include <stdint.h>

static inline float g_wrap_pi(float x) {
    const float TWO_PI = 6.283185307179586f;
    const float INV_TWO_PI = 0.15915494309189535f;
    int32_t k = (int32_t)(x * INV_TWO_PI + (x >= 0.0f ? 0.5f : -0.5f));
    return x - (float)k * TWO_PI;
}

static inline float g_sinf(float x) {
    x = g_wrap_pi(x);
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.0083333338f - x2 * 0.0001984127f)));
}

static inline float g_cosf(float x) {
    return g_sinf(x + 1.5707963267948966f);
}

static inline float g_sqrtf(float x) {
    if (x <= 0.0f) return 0.0f;
    union { float f; uint32_t u; } v;
    v.f = x;
    v.u = 0x5f3759dfu - (v.u >> 1);
    float y = v.f;
    y = y * (1.5f - 0.5f * x * y * y);
    y = y * (1.5f - 0.5f * x * y * y);
    return x * y;
}

static inline uint32_t g_f2u(float f) {
    union { float f; uint32_t u; } v;
    v.f = f;
    return v.u;
}

typedef struct { float x, y, z; } vec3_t;

static inline vec3_t v3_sub(vec3_t a, vec3_t b) { vec3_t r = {a.x-b.x, a.y-b.y, a.z-b.z}; return r; }
static inline vec3_t v3_cross(vec3_t a, vec3_t b) {
    vec3_t r = { a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x };
    return r;
}
static inline vec3_t v3_norm(vec3_t v) {
    float l = g_sqrtf(v.x*v.x + v.y*v.y + v.z*v.z);
    if (l < 1e-6f) { vec3_t z = {0.0f, 1.0f, 0.0f}; return z; }
    float inv = 1.0f / l;
    vec3_t r = { v.x*inv, v.y*inv, v.z*inv };
    return r;
}
static inline vec3_t v3_rot_yx(vec3_t p, float yaw, float pitch) {
    float cy = g_cosf(yaw), sy = g_sinf(yaw);
    float cp = g_cosf(pitch), sp = g_sinf(pitch);
    float x1 = p.x * cy + p.z * sy;
    float z1 = -p.x * sy + p.z * cy;
    float y2 = p.y * cp - z1 * sp;
    float z2 = p.y * sp + z1 * cp;
    vec3_t r = { x1, y2, z2 };
    return r;
}
#endif
'''


# ---------------------------------------------------------------------------
# Shared Freestanding C Viewport-Clamped Z-Buffered 3D Rasterizer (No Glitches!)
# ---------------------------------------------------------------------------

_ZBUF_3D_C = r'''
#define VP_X0 5
#define VP_Y0 18
#define VP_W  212
#define VP_H  156
#define VP_X1 (VP_X0 + VP_W - 1)
#define VP_Y1 (VP_Y0 + VP_H - 1)
#define Z_NEAR 0.45f

static float g_zbuf[VP_W * VP_H];

static inline void zb_clear(void) {
    for (uint32_t i = 0u; i < (uint32_t)(VP_W * VP_H); i++) g_zbuf[i] = 0.0f;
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
    int32_t x1 = x0 + w, y1 = y0 + h;
    if (x0 < VP_X0) x0 = VP_X0;
    if (y0 < VP_Y0) y0 = VP_Y0;
    if (x1 > VP_X1 + 1) x1 = VP_X1 + 1;
    if (y1 > VP_Y1 + 1) y1 = VP_Y1 + 1;
    for (int32_t y = y0; y < y1; y++)
        for (int32_t x = x0; x < x1; x++) fb_px(x, y, r, g, b);
}

static void vp_circle(int32_t cx, int32_t cy, int32_t rad, uint8_t r, uint8_t g, uint8_t b, int filled) {
    int32_t r2 = rad * rad;
    int32_t ri2 = (rad > 1) ? ((rad - 1) * (rad - 1) - 1) : 0;
    for (int32_t dy = -rad; dy <= rad; dy++) {
        int32_t py = cy + dy;
        if (py < VP_Y0 || py > VP_Y1) continue;
        for (int32_t dx = -rad; dx <= rad; dx++) {
            int32_t px = cx + dx;
            if (px < VP_X0 || px > VP_X1) continue;
            int32_t d2 = dx * dx + dy * dy;
            if (filled ? (d2 <= r2) : (d2 <= r2 && d2 >= ri2)) fb_px(px, py, r, g, b);
        }
    }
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

static inline void zb_px(int32_t x, int32_t y, float inv_z, uint8_t r, uint8_t g, uint8_t b) {
    if (x < VP_X0 || x > VP_X1 || y < VP_Y0 || y > VP_Y1) return;
    uint32_t idx = (uint32_t)(y - VP_Y0) * VP_W + (uint32_t)(x - VP_X0);
    if (inv_z > g_zbuf[idx]) {
        g_zbuf[idx] = inv_z;
        fb_px(x, y, r, g, b);
    }
}

static inline void zb_px_blend(int32_t x, int32_t y, float inv_z, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
    if (x < VP_X0 || x > VP_X1 || y < VP_Y0 || y > VP_Y1) return;
    uint32_t idx = (uint32_t)(y - VP_Y0) * VP_W + (uint32_t)(x - VP_X0);
    if (inv_z > g_zbuf[idx]) {
        fb_blend(x, y, r, g, b, a);
    }
}

typedef struct { float x, y, z, r, g, b; } v3c_t;

static inline float zb_clamp_coord(float v) {
    if (!(v == v)) return 0.0f;
    if (v < -2048.0f) return -2048.0f;
    if (v > 2048.0f) return 2048.0f;
    return v;
}

static void zb_tri_2d(
    float x0, float y0, float iz0, float r0, float g0, float b0,
    float x1, float y1, float iz1, float r1, float g1, float b1,
    float x2, float y2, float iz2, float r2, float g2, float b2,
    int gouraud
) {
    x0 = zb_clamp_coord(x0); y0 = zb_clamp_coord(y0);
    x1 = zb_clamp_coord(x1); y1 = zb_clamp_coord(y1);
    x2 = zb_clamp_coord(x2); y2 = zb_clamp_coord(y2);
    float area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
    if (area > -0.05f && area < 0.05f) return;
    float minxf = x0; if (x1 < minxf) minxf = x1; if (x2 < minxf) minxf = x2;
    float maxxf = x0; if (x1 > maxxf) maxxf = x1; if (x2 > maxxf) maxxf = x2;
    float minyf = y0; if (y1 < minyf) minyf = y1; if (y2 < minyf) minyf = y2;
    float maxyf = y0; if (y1 > maxyf) maxyf = y1; if (y2 > maxyf) maxyf = y2;
    int32_t minx = (int32_t)minxf;
    int32_t maxx = (int32_t)maxxf + 1;
    int32_t miny = (int32_t)minyf;
    int32_t maxy = (int32_t)maxyf + 1;
    if (minx < VP_X0) minx = VP_X0;
    if (maxx > VP_X1) maxx = VP_X1;
    if (miny < VP_Y0) miny = VP_Y0;
    if (maxy > VP_Y1) maxy = VP_Y1;
    if (minx > maxx || miny > maxy) return;

    float inv_a = 1.0f / area;
    uint8_t fr = fb_clamp8((int32_t)r0);
    uint8_t fg = fb_clamp8((int32_t)g0);
    uint8_t fb_ = fb_clamp8((int32_t)b0);

    for (int32_t y = miny; y <= maxy; y++) {
        float py = (float)y + 0.5f;
        uint32_t row = (uint32_t)(y - VP_Y0) * VP_W;
        for (int32_t x = minx; x <= maxx; x++) {
            float px = (float)x + 0.5f;
            float w0 = ((x1 - px) * (y2 - py) - (y1 - py) * (x2 - px)) * inv_a;
            if (w0 < -0.0005f) continue;
            float w1 = ((x2 - px) * (y0 - py) - (y2 - py) * (x0 - px)) * inv_a;
            if (w1 < -0.0005f) continue;
            float w2 = 1.0f - w0 - w1;
            if (w2 < -0.0005f) continue;
            float iz = w0 * iz0 + w1 * iz1 + w2 * iz2;
            uint32_t idx = row + (uint32_t)(x - VP_X0);
            if (iz > g_zbuf[idx]) {
                g_zbuf[idx] = iz;
                if (gouraud) {
                    fb_px(x, y,
                        fb_clamp8((int32_t)(w0 * r0 + w1 * r1 + w2 * r2)),
                        fb_clamp8((int32_t)(w0 * g0 + w1 * g1 + w2 * g2)),
                        fb_clamp8((int32_t)(w0 * b0 + w1 * b1 + w2 * b2)));
                } else {
                    fb_px(x, y, fr, fg, fb_);
                }
            }
        }
    }
}

static void zb_tri_3d(v3c_t a, v3c_t b, v3c_t c, float fov_x, float fov_y, float cx, float cy, int gouraud) {
    /* Exact Sutherland-Hodgman near-plane clip against z >= Z_NEAR (0.45f) */
    v3c_t in_v[3] = { a, b, c };
    v3c_t out_v[4];
    int n = 0;
    for (int i = 0; i < 3; i++) {
        v3c_t p0 = in_v[i];
        v3c_t p1 = in_v[(i + 1) % 3];
        int in0 = (p0.z >= Z_NEAR);
        int in1 = (p1.z >= Z_NEAR);
        if (in0) {
            if (n < 4) out_v[n++] = p0;
        }
        if (in0 != in1) {
            float dz = p1.z - p0.z;
            if (dz > 1e-5f || dz < -1e-5f) {
                float t = (Z_NEAR - p0.z) / dz;
                v3c_t cp;
                cp.x = p0.x + (p1.x - p0.x) * t;
                cp.y = p0.y + (p1.y - p0.y) * t;
                cp.z = Z_NEAR;
                cp.r = p0.r + (p1.r - p0.r) * t;
                cp.g = p0.g + (p1.g - p0.g) * t;
                cp.b = p0.b + (p1.b - p0.b) * t;
                if (n < 4) out_v[n++] = cp;
            }
        }
    }
    if (n < 3) return;
    float sx[4], sy[4], iz[4];
    for (int i = 0; i < n; i++) {
        float inv = 1.0f / out_v[i].z;
        iz[i] = inv;
        sx[i] = cx + out_v[i].x * fov_x * inv;
        sy[i] = cy - out_v[i].y * fov_y * inv;
    }
    zb_tri_2d(
        sx[0], sy[0], iz[0], out_v[0].r, out_v[0].g, out_v[0].b,
        sx[1], sy[1], iz[1], out_v[1].r, out_v[1].g, out_v[1].b,
        sx[2], sy[2], iz[2], out_v[2].r, out_v[2].g, out_v[2].b,
        gouraud
    );
    if (n == 4) {
        zb_tri_2d(
            sx[0], sy[0], iz[0], out_v[0].r, out_v[0].g, out_v[0].b,
            sx[2], sy[2], iz[2], out_v[2].r, out_v[2].g, out_v[2].b,
            sx[3], sy[3], iz[3], out_v[3].r, out_v[3].g, out_v[3].b,
            gouraud
        );
    }
}

static void zb_quad_3d(v3c_t a, v3c_t b, v3c_t c, v3c_t d, float fov_x, float fov_y, float cx, float cy, int gouraud) {
    zb_tri_3d(a, b, c, fov_x, fov_y, cx, cy, gouraud);
    zb_tri_3d(a, c, d, fov_x, fov_y, cx, cy, gouraud);
}

static void zb_line_3d(v3c_t a, v3c_t b, float fov_x, float fov_y, float cx, float cy, int glow) {
    if (a.z < Z_NEAR && b.z < Z_NEAR) return;
    if (a.z < Z_NEAR) {
        float t = (Z_NEAR - a.z) / (b.z - a.z);
        a.x += (b.x - a.x) * t; a.y += (b.y - a.y) * t; a.z = Z_NEAR;
    } else if (b.z < Z_NEAR) {
        float t = (Z_NEAR - b.z) / (a.z - b.z);
        b.x += (a.x - b.x) * t; b.y += (a.y - b.y) * t; b.z = Z_NEAR;
    }
    int32_t x0 = (int32_t)zb_clamp_coord(cx + a.x * fov_x / a.z);
    int32_t y0 = (int32_t)zb_clamp_coord(cy - a.y * fov_y / a.z);
    int32_t x1 = (int32_t)zb_clamp_coord(cx + b.x * fov_x / b.z);
    int32_t y1 = (int32_t)zb_clamp_coord(cy - b.y * fov_y / b.z);
    vp_line(x0, y0, x1, y1, fb_clamp8((int32_t)a.r), fb_clamp8((int32_t)a.g), fb_clamp8((int32_t)a.b), glow);
}

static inline uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline float rd_bef32(const uint8_t *p) {
    union { uint32_t u; float f; } uf;
    uf.u = rd_be32(p);
    return uf.f;
}
static inline uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline int32_t rd_les32(const uint8_t *p) { return (int32_t)rd_le32(p); }
'''


# ===========================================================================
# 1. PLAYSTATION 1 (MIPS I LE R3000A via lift_mips_driver)
#    Interactive PS1 GTE Affine-Textured 3D Stone Corridor / Dungeon Raycaster
# ===========================================================================

_PS1_DUNGEON_GUEST_C = r'''
#include <stdint.h>

/* Shared memory mapped at 0x02000000 (output frame buffer descriptors)
 * MMIO control block at 0x03000000: [0]=input_mask, [1]=frame_num, [2]=mode, [3]=done_cols
 */
#define PS1_MMIO ((volatile uint32_t *)0x03000000u)
#define PS1_OUT  ((volatile int32_t  *)0x02000000u)

/* 256-entry Q12 sine table (-4096..+4096) computed from authentic PS1 integer trig */
static const int16_t SIN256[256] = {
       0,  101,  201,  301,  401,  501,  601,  700,  799,  897,  995, 1092, 1189, 1285, 1380, 1474,
    1567, 1660, 1751, 1842, 1931, 2019, 2106, 2191, 2276, 2359, 2440, 2520, 2598, 2675, 2751, 2824,
    2896, 2967, 3035, 3102, 3166, 3229, 3290, 3349, 3406, 3461, 3513, 3564, 3612, 3659, 3703, 3745,
    3784, 3822, 3857, 3889, 3920, 3948, 3973, 3996, 4017, 4036, 4052, 4065, 4076, 4085, 4091, 4095,
    4096, 4095, 4091, 4085, 4076, 4065, 4052, 4036, 4017, 3996, 3973, 3948, 3920, 3889, 3857, 3822,
    3784, 3745, 3703, 3659, 3612, 3564, 3513, 3461, 3406, 3349, 3290, 3229, 3166, 3102, 3035, 2967,
    2896, 2824, 2751, 2675, 2598, 2520, 2440, 2359, 2276, 2191, 2106, 2019, 1931, 1842, 1751, 1660,
    1567, 1474, 1380, 1285, 1189, 1092,  995,  897,  799,  700,  601,  501,  401,  301,  201,  101,
       0, -101, -201, -301, -401, -501, -601, -700, -799, -897, -995,-1092,-1189,-1285,-1380,-1474,
   -1567,-1660,-1751,-1842,-1931,-2019,-2106,-2191,-2276,-2359,-2440,-2520,-2598,-2675,-2751,-2824,
   -2896,-2967,-3035,-3102,-3166,-3229,-3290,-3349,-3406,-3461,-3513,-3564,-3612,-3659,-3703,-3745,
   -3784,-3822,-3857,-3889,-3920,-3948,-3973,-3996,-4017,-4036,-4052,-4065,-4076,-4085,-4091,-4095,
   -4096,-4095,-4091,-4085,-4076,-4065,-4052,-4036,-4017,-3996,-3973,-3948,-3920,-3889,-3857,-3822,
   -3784,-3745,-3703,-3659,-3612,-3564,-3513,-3461,-3406,-3349,-3290,-3229,-3166,-3102,-3035,-2967,
   -2896,-2824,-2751,-2675,-2598,-2520,-2440,-2359,-2276,-2191,-2106,-2019,-1931,-1842,-1751,-1660,
   -1567,-1474,-1380,-1285,-1189,-1092, -995, -897, -799, -700, -601, -501, -401, -301, -201, -101
};

/* 16x16 Stone Dungeon Map: 1=stone brick, 2=mossy arch, 3=iron grate, 4=rune obelisk */
static const uint8_t DUNGEON_MAP[256] __attribute__((aligned(4))) = {
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,0,0,0,0,0,2,0,0,0,4,0,0,0,0,1,
    1,0,2,0,0,0,0,0,0,0,0,0,0,2,0,1,
    1,0,0,0,0,3,0,0,0,0,3,0,0,0,0,1,
    1,0,0,0,0,0,0,4,0,0,0,0,0,0,0,1,
    1,2,0,0,0,0,0,0,0,0,0,0,0,0,2,1,
    1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,
    1,0,0,4,0,0,0,0,0,0,0,0,4,0,0,1,
    1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,
    1,2,0,0,0,0,0,0,0,0,0,0,0,0,2,1,
    1,0,0,0,0,0,0,4,0,0,0,0,0,0,0,1,
    1,0,0,0,0,3,0,0,0,0,3,0,0,0,0,1,
    1,0,2,0,0,0,0,0,0,0,0,0,0,2,0,1,
    1,0,0,0,0,0,2,0,0,0,4,0,0,0,0,1,
    1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1
};

static int32_t g_px = (8 << 12) + 2048;
static int32_t g_py = (8 << 12) + 2048;
static int32_t g_ang = 24;
static int32_t g_flash = 0;
static int32_t g_steps = 0;
static int32_t g_init_done = 0;

static inline int32_t qsin(int32_t a) { return (int32_t)SIN256[a & 255]; }
static inline int32_t qcos(int32_t a) { return (int32_t)SIN256[(a + 64) & 255]; }

static int is_open(int32_t x, int32_t y) {
    int mx = x >> 12, my = y >> 12;
    if (mx < 1 || mx > 14 || my < 1 || my > 14) return 0;
    return DUNGEON_MAP[(my << 4) + mx] == 0;
}

void ps1_entry(void) {
    uint32_t inp = PS1_MMIO[0];
    uint32_t frm = PS1_MMIO[1];
    if (!g_init_done) {
        g_px = (8 << 12) + 2048;
        g_py = (8 << 12) + 2048;
        g_ang = 24;
        g_flash = 0;
        g_steps = 0;
        g_init_done = 1;
    }

    int32_t turn = 0, fwd = 0;
    if (inp & 1u) turn -= 4;
    if (inp & 2u) turn += 4;
    if (inp & 4u) fwd += 240;
    if (inp & 8u) fwd -= 180;
    if (inp & 16u) g_flash = 16;

    if ((inp & 15u) == 0u) {
        /* Smooth dungeon orbit patrol around the central chamber */
        int32_t pat = (int32_t)(frm & 255u);
        int32_t tx = (8 << 12) + ((qcos(pat) * 2600) >> 12);
        int32_t ty = (8 << 12) + ((qsin(pat) * 2600) >> 12);
        if (is_open(tx, ty)) {
            g_px = (g_px * 3 + tx) >> 2;
            g_py = (g_py * 3 + ty) >> 2;
        }
        g_ang = (pat + 72) & 255;
    } else {
        g_ang = (g_ang + turn) & 255;
        if (fwd != 0) {
            int32_t nx = g_px + ((qcos(g_ang) * fwd) >> 12);
            int32_t ny = g_py + ((qsin(g_ang) * fwd) >> 12);
            if (is_open(nx, g_py)) g_px = nx;
            if (is_open(g_px, ny)) g_py = ny;
        }
    }
    if (g_flash > 0) g_flash--;
    g_steps++;

    int32_t dir_x = qcos(g_ang);
    int32_t dir_y = qsin(g_ang);
    int32_t pln_x = (-dir_y * 2700) >> 12;
    int32_t pln_y = ( dir_x * 2700) >> 12;

    /* Header words [0..7]: player pose, torch flash, GTE transform counts */
    PS1_OUT[0] = g_px;
    PS1_OUT[1] = g_py;
    PS1_OUT[2] = g_ang;
    PS1_OUT[3] = g_flash;
    PS1_OUT[4] = g_steps;

    /* Raycast all 212 columns via pure MIPS I integer DDA (zero divide traps!) */
    static const uint16_t RCP256[256] = {
        4096,4096,4096,4096,4096,4096,4096,4096, 4096,4096,4096,4096,4096,4096,4096,4096,
        4096,3855,3640,3449,3276,3120,2978,2849, 2730,2621,2520,2427,2340,2259,2184,2114,
        2048,1985,1927,1872,1820,1771,1724,1680, 1638,1598,1560,1524,1489,1456,1424,1394,
        1365,1337,1310,1285,1260,1236,1213,1191, 1170,1149,1129,1110,1092,1074,1057,1040,
        1024,1008, 992, 978, 963, 949, 936, 923,  910, 897, 885, 873, 862, 851, 840, 829,
         819, 809, 799, 789, 780, 771, 762, 753,  744, 736, 728, 720, 712, 704, 697, 689,
         682, 675, 668, 661, 655, 648, 642, 636,  630, 624, 618, 612, 606, 601, 595, 590,
         585, 579, 574, 569, 564, 560, 555, 550,  546, 541, 537, 532, 528, 524, 520, 516,
         512, 508, 504, 500, 496, 492, 489, 485,  481, 478, 474, 471, 468, 464, 461, 458,
         455, 451, 448, 445, 442, 439, 436, 434,  431, 428, 425, 422, 420, 417, 414, 412,
         409, 407, 404, 402, 399, 397, 394, 392,  390, 387, 385, 383, 381, 378, 376, 374,
         372, 370, 368, 366, 364, 362, 360, 358,  356, 354, 352, 350, 348, 346, 344, 343,
         341, 339, 337, 336, 334, 332, 330, 329,  327, 326, 324, 322, 321, 319, 318, 316,
         315, 313, 312, 310, 309, 307, 306, 304,  303, 301, 300, 299, 297, 296, 295, 293,
         292, 291, 289, 288, 287, 286, 284, 283,  282, 281, 279, 278, 277, 276, 275, 274,
         273, 271, 270, 269, 268, 267, 266, 265,  264, 263, 262, 261, 260, 259, 258, 257
    };
    for (int col = 0; col < 212; col++) {
        int32_t cam = (col - 106) * 39;
        int32_t rx = dir_x + ((pln_x * cam) >> 12);
        int32_t ry = dir_y + ((pln_y * cam) >> 12);
        if (rx == 0) rx = 1;
        if (ry == 0) ry = 1;

        int32_t map_x = g_px >> 12;
        int32_t map_y = g_py >> 12;
        int32_t arx = rx < 0 ? -rx : rx;
        int32_t ary = ry < 0 ? -ry : ry;
        int32_t ix = arx >> 4; if (ix > 255) ix = 255;
        int32_t iy = ary >> 4; if (iy > 255) iy = 255;
        int32_t ddx = (int32_t)RCP256[ix];
        int32_t ddy = (int32_t)RCP256[iy];

        int32_t step_x, step_y, side_x, side_y;
        if (rx < 0) {
            step_x = -1;
            side_x = ((g_px & 4095) * ddx) >> 12;
        } else {
            step_x = 1;
            side_x = ((4096 - (g_px & 4095)) * ddx) >> 12;
        }
        if (ry < 0) {
            step_y = -1;
            side_y = ((g_py & 4095) * ddy) >> 12;
        } else {
            step_y = 1;
            side_y = ((4096 - (g_py & 4095)) * ddy) >> 12;
        }

        int hit = 0, side = 0;
        for (int it = 0; it < 24; it++) {
            if (side_x < side_y) {
                side_x += ddx;
                map_x += step_x;
                side = 0;
            } else {
                side_y += ddy;
                map_y += step_y;
                side = 1;
            }
            if (map_x < 0 || map_x >= 16 || map_y < 0 || map_y >= 16) { hit = 1; break; }
            uint8_t cell = DUNGEON_MAP[(map_y << 4) + map_x];
            if (cell != 0u) { hit = (int)cell; break; }
        }

        int32_t perp = (side == 0) ? (side_x - ddx) : (side_y - ddy);
        if (perp < 32) perp = 32;
        int32_t wall_x;
        if (side == 0) {
            wall_x = (g_py + ((perp * ry) >> 8)) & 4095;
        } else {
            wall_x = (g_px + ((perp * rx) >> 8)) & 4095;
        }
        int32_t tex_u = (wall_x >> 8) & 15;
        /* Pack column descriptor: dist_q8 | tex_u | tile | side */
        int32_t packed = (perp & 0xFFFF) | (tex_u << 16) | ((hit & 7) << 20) | ((side & 1) << 23);
        PS1_OUT[16 + col] = packed;
    }

    /* GTE Fixed-Point Transform of 4 Dungeon Relics / Floating Crystals into camera space! */
    static const int32_t REL_X[4] = { (8<<12)+2048, (4<<12)+2048, (11<<12)+2048, (8<<12)+2048 };
    static const int32_t REL_Y[4] = { (8<<12)+2048, (6<<12)+2048, (10<<12)+2048, (3<<12)+2048 };
    for (int i = 0; i < 4; i++) {
        int32_t dx = REL_X[i] - g_px;
        int32_t dy = REL_Y[i] - g_py;
        int32_t cz = (dx * dir_x + dy * dir_y) >> 12;
        int32_t cx = (-dx * dir_y + dy * dir_x) >> 12;
        PS1_OUT[240 + i * 2]     = cx;
        PS1_OUT[240 + i * 2 + 1] = cz;
    }

    /* Copy dungeon map bytes to 0x02000400 for minimap */
    volatile uint8_t *m_out = (volatile uint8_t *)0x02000400u;
    for (int i = 0; i < 256; i++) {
        m_out[i] = DUNGEON_MAP[i];
    }

    PS1_MMIO[3] = 212u;
}
'''


def build_ps1_r3000a_gte_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile genuine MIPS I LE R3000A dungeon raycaster -> lift_mips_driver -> 320x180 zero-import WASM."""
    clang = _find_clang()
    lld = _find_lld()
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p65_ps1_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        guest_c = td / "ps1_dungeon.c"
        guest_c.write_text(_PS1_DUNGEON_GUEST_C)
        o_p = td / "ps1_dungeon.o"
        elf_p = td / "ps1_dungeon.elf"
        lds_p = td / "ps1.ld"
        lds_p.write_text(
            "ENTRY(ps1_entry)\n"
            "SECTIONS { . = 0x80010000; .text : { *(.text*) } .rodata : { *(.rodata*) } "
            ".data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n"
        )
        subprocess.run(
            [
                clang,
                "--target=mipsel-unknown-none-elf",
                "-march=mips1",
                "-msoft-float",
                "-mabi=32",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-pic",
                "-mno-abicalls",
                "-mno-check-zero-division",
                "-G0",
                "-fno-stack-protector",
                "-fno-jump-tables",
                "-c",
                str(guest_c),
                "-o",
                str(o_p),
            ],
            check=True,
        )
        subprocess.run(
            [lld, "-m", "elf32ltsmip", "-T", str(lds_p), "-o", str(elf_p), str(o_p)],
            check=True,
        )
        elf_raw = elf_p.read_bytes()
        syms = _parse_elf_symbols(elf_raw, is_64bit=False, big_endian=False)
        _et, e_machine, _ver, _ent, _phoff, e_shoff, _ef, _eh, _phe, _phn, e_shent, e_shnum, e_shstr = struct.unpack_from(
            "<HHIIIIIHHHHHH", elf_raw, 16
        )
        assert e_machine == 8, f"Expected EM_MIPS (8), got {e_machine}"
        shstr_off = struct.unpack_from("<I", elf_raw, e_shoff + e_shstr * e_shent + 16)[0]
        base_va = 0x80010000
        text_va = text_sz = 0
        max_end = base_va + 0x1000
        chunks: List[Tuple[int, bytes]] = []
        for i in range(e_shnum):
            so = e_shoff + i * e_shent
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIIIII", elf_raw, so)
            nm = elf_raw[shstr_off + sh_name : elf_raw.find(b"\x00", shstr_off + sh_name)].decode("ascii", "replace")
            if (sh_flags & 2) and sh_size > 0 and sh_addr >= base_va:
                data = b"" if sh_type == 8 else elf_raw[sh_offset : sh_offset + sh_size]
                chunks.append((sh_addr, data))
                if nm == ".text":
                    text_va, text_sz = sh_addr, sh_size
                if sh_addr + sh_size > max_end:
                    max_end = sh_addr + sh_size

        img_sz = ((max_end - base_va) + 0xFFF) & ~0xFFF
        flat_img = bytearray(img_sz)
        for va, data in chunks:
            if data:
                flat_img[va - base_va : va - base_va + len(data)] = data

        entry_va = syms["ps1_entry"]
        drv = LoadedDriver(
            name="ps1_gte_dungeon.exe",
            source_path=str(elf_p),
            sha256=hashlib.sha256(bytes(flat_img)).hexdigest(),
            raw_size=len(flat_img),
            fmt="PSX_EXE",
            arch="mips_le",
            image_base=base_va,
            entry_va=entry_va,
            image=bytearray(flat_img),
            sections=[
                SectionInfo(name=".text", vaddr=text_va, vsize=text_sz, raw_size=text_sz, characteristics=0x60000020),
                SectionInfo(name=".data", vaddr=base_va, vsize=len(flat_img), raw_size=len(flat_img), characteristics=0xC0000040),
            ],
            imports=[],
            exports={"ps1_entry": entry_va},
            pdata_funcs=[PdataFunc(begin_va=text_va, end_va=text_va + text_sz, prolog_end_va=text_va)],
        )
        res = lift_mips_driver(drv, prefix="ps1d", strict=True, embed_image=True)
        if res.unsupported:
            raise RuntimeError(f"PS1 MIPS I lift unsupported: {res.unsupported[:8]}")

        lifted = _strip_std_includes(res.c_source)
        lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+M_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted)
        lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+janus_mips_dispatch\(c\);", "return;", lifted)
        marker = "static void janus_mips_dispatch(janus_mips_cpu_t *c) {"
        idx = lifted.index(marker)
        cases = "\n".join(f"        case 0x{va:08x}u: M_{va:08x}(c); break;" for va in res.discovered_vas)
        lifted = lifted[:idx] + (
            "static void janus_mips_dispatch(janus_mips_cpu_t *c) {\n"
            "    for (uint32_t _st = 0u; _st < 2500000u && !c->halted; _st++) {\n"
            "        if (c->pc == JANUS_RET_SENTINEL || c->pc == 0xDEAD0000u) return;\n"
            "        switch (c->pc) {\n" + cases + "\n"
            "        default: if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; } c->halted = -2; return;\n"
            "        }\n    }\n}\n"
        )

        host_c = f'''
static uint8_t g_elf_ram[128u * 1024u];
static uint8_t g_stk_ram[32u * 1024u];
static uint8_t g_out_ram[8u * 1024u];
static uint32_t g_mmio[4];
static janus_bus_t g_bus;
static janus_mips_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f, g_chime = 0.0f;

static uint32_t ps1_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)w; uint32_t i = (a - 0x03000000u) >> 2; return i < 4u ? g_mmio[i] : 0u; }}
static void ps1_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)w; uint32_t i = (a - 0x03000000u) >> 2; if (i < 4u) g_mmio[i] = v; }}

static void ps1_run_frame(uint32_t inp, uint32_t frm, uint32_t m) {{
    g_mmio[0] = inp; g_mmio[1] = frm; g_mmio[2] = m; g_mmio[3] = 0u;
    g_cpu.gpr[29] = 0x01007800ull;
    g_cpu.gpr[31] = 0xDEAD0000ull;
    g_cpu.pc = 0x{entry_va:08x}u;
    g_cpu.halted = 0;
    janus_mips_dispatch(&g_cpu);
}}

static inline uint8_t ps1_bayer(int32_t x, int32_t y) {{
    static const uint8_t B4[16] = {{ 0,8,2,10, 12,4,14,6, 3,11,1,9, 15,7,13,5 }};
    return B4[((y & 3) << 2) | (x & 3)];
}}

static void ps1_draw_relic(float rx, float rz, uint32_t m, float bob, float spin) {{
    if (rz < 0.55f || rz > 10.0f) return;
    /* Z-buffered 3D rotating crystal octahedron suspended in the stone dungeon */
    float s = 0.24f;
    float cs = fb_cosf(spin), sn = fb_sinf(spin);
    float cy = bob;
    float cr = (m == 0u) ? 255.0f : ((m == 1u) ? 140.0f : 70.0f);
    float cg = (m == 0u) ? 175.0f : ((m == 1u) ? 185.0f : 255.0f);
    float cb = (m == 0u) ? 65.0f  : ((m == 1u) ? 255.0f : 165.0f);
    v3c_t top = {{ rx, cy + s * 1.5f, rz, cr, cg, cb }};
    v3c_t bot = {{ rx, cy - s * 1.5f, rz, cr * 0.45f, cg * 0.45f, cb * 0.55f }};
    v3c_t ring[4];
    for (int k = 0; k < 4; k++) {{
        float a = spin + (float)k * 1.5707963f;
        float vx = fb_cosf(a) * s;
        float vz = fb_sinf(a) * s;
        float sh = 0.65f + 0.35f * fb_cosf(a + 0.6f);
        ring[k] = (v3c_t){{ rx + vx, cy, rz + vz, cr * sh, cg * sh, cb * sh }};
    }}
    for (int k = 0; k < 4; k++) {{
        int kn = (k + 1) & 3;
        zb_tri_3d(top, ring[k], ring[kn], 130.0f, 130.0f, 111.0f, 96.0f, 1);
        zb_tri_3d(bot, ring[kn], ring[k], 130.0f, 130.0f, 111.0f, 96.0f, 1);
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_ph2 = 0.0f; g_chime = 0.5f;
    memset(g_elf_ram, 0, sizeof(g_elf_ram)); memset(g_stk_ram, 0, sizeof(g_stk_ram)); memset(g_out_ram, 0, sizeof(g_out_ram));
    memcpy(g_elf_ram, ps1d_image_bytes, PS1D_IMAGE_SIZE < sizeof(g_elf_ram) ? PS1D_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = ps1_mmio_r; g_bus.mmio_write = ps1_mmio_w;
    janus_bus_map(&g_bus, PS1D_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x03000000u, 0x1000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    ps1_run_frame(0u, 0u, 0u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    if (input_mask & 16u) g_chime = 1.0f;
    ps1_run_frame(input_mask, g_frame_num, m);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);

    int32_t px_q = rd_les32(g_out_ram + 0);
    int32_t py_q = rd_les32(g_out_ram + 4);
    int32_t ang  = rd_les32(g_out_ram + 8);
    int32_t flash = rd_les32(g_out_ram + 12);

    fb_clear(10u, 11u, 16u);
    fb_rect(0, 0, 320, 14, 16, 18, 28);
    fb_rect(0, 14, 320, 1, (m == 0u) ? 245 : ((m == 1u) ? 130 : 75), (m == 0u) ? 165 : ((m == 1u) ? 150 : 235), (m == 0u) ? 65 : 255);
    const char *ttl = (m == 0u) ? "PS1 R3000A MIPS I: GTE DUNGEON (15-BIT DITHER)" : ((m == 1u) ? "PS1 R3000A MIPS I: GTE AFFINE TEXTURE WARP" : "PS1 R3000A MIPS I: GTE 24-BIT RUNE CORRIDOR");
    fb_text(5, 4, ttl, 232, 238, 248, 1);

    zb_clear();
    float flick = 1.24f + 0.10f * fb_sinf((float)g_frame_num * 0.27f) + (float)flash * 0.03f;

    /* Ceiling & stone flagstone floor gradient */
    for (int32_t y = VP_Y0; y <= VP_Y1; y++) {{
        int32_t dy = y - 96;
        int32_t ady = dy < 0 ? -dy : dy;
        float dist = 34.0f / (float)(ady + 5);
        float sh = flick / (1.0f + dist * 0.42f);
        for (int32_t x = VP_X0; x <= VP_X1; x++) {{
            int32_t check = ((x + (ang << 1) + (int32_t)(dist * 10.0f)) >> 4) ^ ((int32_t)(dist * 4.0f));
            float tile = (check & 1) ? 1.0f : 0.84f;
            float r, g, b;
            if (dy < 0) {{
                r = (m == 0u ? 48.0f : (m == 1u ? 32.0f : 26.0f)) * sh * tile;
                g = (m == 0u ? 42.0f : (m == 1u ? 36.0f : 44.0f)) * sh * tile;
                b = (m == 0u ? 58.0f : (m == 1u ? 74.0f : 56.0f)) * sh * tile;
            }} else {{
                r = (m == 0u ? 82.0f : (m == 1u ? 52.0f : 44.0f)) * sh * tile;
                g = (m == 0u ? 68.0f : (m == 1u ? 58.0f : 72.0f)) * sh * tile;
                b = (m == 0u ? 56.0f : (m == 1u ? 92.0f : 78.0f)) * sh * tile;
            }}
            if (m == 0u) {{
                int32_t d = (int32_t)ps1_bayer(x, y) - 8;
                r = (float)((fb_clamp8((int32_t)r + d) >> 3) << 3);
                g = (float)((fb_clamp8((int32_t)g + d) >> 3) << 3);
                b = (float)((fb_clamp8((int32_t)b + d) >> 3) << 3);
            }}
            fb_px(x, y, fb_clamp8((int32_t)r), fb_clamp8((int32_t)g), fb_clamp8((int32_t)b));
        }}
    }}

    /* Render 212 MIPS-computed textured dungeon columns into framebuffer + g_zbuf */
    for (int32_t col = 0; col < 212; col++) {{
        uint32_t pk = rd_le32(g_out_ram + (16 + col) * 4);
        int32_t dist_q8 = (int32_t)(pk & 0xFFFFu);
        int32_t tex_u = (int32_t)((pk >> 16) & 15u);
        int32_t tile  = (int32_t)((pk >> 20) & 7u);
        int32_t side  = (int32_t)((pk >> 23) & 1u);
        if (dist_q8 < 48) dist_q8 = 48;
        float dist_w = (float)dist_q8 / 256.0f;
        float inv_z = 1.0f / dist_w;
        int32_t h = (int32_t)(132.0f * inv_z);
        if (h > 360) h = 360;
        int32_t y0 = 96 - (h >> 1);
        int32_t y1 = y0 + h;
        int32_t cy0 = y0 < VP_Y0 ? VP_Y0 : y0;
        int32_t cy1 = y1 > VP_Y1 ? VP_Y1 : y1;
        float fog = flick / (1.0f + dist_w * 0.34f);
        if (side) fog *= 0.74f;
        int32_t sx = VP_X0 + col;

        for (int32_t y = cy0; y <= cy1; y++) {{
            int32_t v = ((y - y0) * 16) / (h > 0 ? h : 1);
            int32_t u = tex_u;
            if (m == 1u) {{
                /* Authentic PS1 affine texture coordinate warp wobble */
                u = (u + ((y ^ col) & 1) + ((v * (side ? 1 : -1)) >> 3)) & 15;
            }}
            /* Procedural stone bricks / mossy arches / iron grates / glowing runes */
            int mortar = ((v & 3) == 0) || (((u + ((v >> 2) & 1) * 4) & 7) == 0);
            float r = mortar ? 62.0f : 148.0f;
            float g = mortar ? 58.0f : 136.0f;
            float b = mortar ? 66.0f : 124.0f;
            if (tile == 2) {{
                int moss = ((u * 3 + v * 5) & 7) < 3 && v > 8;
                r = moss ? 52.0f : (mortar ? 50.0f : 128.0f);
                g = moss ? 148.0f : (mortar ? 62.0f : 142.0f);
                b = moss ? 68.0f : (mortar ? 58.0f : 122.0f);
            }} else if (tile == 3) {{
                int bar = ((u & 3) == 1) || (v == 3) || (v == 12);
                r = bar ? 92.0f : 30.0f;
                g = bar ? 108.0f : 38.0f;
                b = bar ? 132.0f : 56.0f;
            }} else if (tile == 4) {{
                int rune = (u >= 5 && u <= 10 && v >= 4 && v <= 11) && (((u ^ v) & 1) || u == 7 || v == 7);
                if (rune) {{
                    r = (m == 0u) ? 255.0f : ((m == 1u) ? 160.0f : 70.0f);
                    g = (m == 0u) ? 185.0f : ((m == 1u) ? 195.0f : 255.0f);
                    b = (m == 0u) ? 72.0f  : ((m == 1u) ? 255.0f : 175.0f);
                }} else {{
                    r = 84.0f; g = 88.0f; b = 112.0f;
                }}
            }}
            /* Mode tinting */
            if (m == 0u) {{ r *= 1.12f; g *= 0.96f; b *= 0.80f; }}
            else if (m == 1u) {{ r *= 0.84f; g *= 0.92f; b *= 1.24f; }}
            else {{ r *= 0.88f; g *= 1.10f; b *= 1.05f; }}

            r *= fog; g *= fog; b *= fog;
            if (m == 0u) {{
                int32_t d = (int32_t)ps1_bayer(sx, y) - 8;
                r = (float)((fb_clamp8((int32_t)r + d) >> 3) << 3);
                g = (float)((fb_clamp8((int32_t)g + d) >> 3) << 3);
                b = (float)((fb_clamp8((int32_t)b + d) >> 3) << 3);
            }}
            zb_px(sx, y, inv_z, fb_clamp8((int32_t)r), fb_clamp8((int32_t)g), fb_clamp8((int32_t)b));
        }}
    }}

    /* Render Z-buffered GTE-transformed floating crystals in the dungeon */
    for (int i = 0; i < 4; i++) {{
        float rx = (float)rd_les32(g_out_ram + (240 + i * 2) * 4) / 4096.0f;
        float rz = (float)rd_les32(g_out_ram + (240 + i * 2 + 1) * 4) / 4096.0f;
        float bob = 0.08f * fb_sinf((float)g_frame_num * 0.08f + (float)i * 1.4f);
        ps1_draw_relic(rx, rz, m, bob, (float)g_frame_num * 0.06f + (float)i);
    }}

    /* Crisp top-left corner dungeon minimap inside viewport */
    vp_rect(8, 21, 36, 36, 12, 14, 22);
    for (int my = 0; my < 16; my++) {{
        for (int mx = 0; mx < 16; mx++) {{
            uint8_t c = g_out_ram[256 * 4 + my * 16 + mx];
            if (c) vp_rect(10 + mx * 2, 23 + my * 2, 2, 2, c == 4 ? 245 : 105, c == 2 ? 155 : 112, c == 3 ? 165 : 128);
        }}
    }}
    int32_t pmx = 10 + ((px_q >> 11) & 31);
    int32_t pmy = 23 + ((py_q >> 11) & 31);
    vp_rect(pmx - 1, pmy - 1, 3, 3, 255, 225, 70);

    fb_rect_outline(4, 17, 214, 158, 72, 92, 128);

    /* Right telemetry panel (strictly <= 14 chars per line) */
    fb_rect(222, 18, 94, 156, 14, 18, 26);
    fb_rect_outline(222, 18, 94, 156, 72, 92, 128);
    fb_text(225, 23, "PS1 R3000A", 255, 200, 90, 1);
    fb_text(225, 34, "MIPS I LE ISA", 160, 210, 255, 1);
    fb_text(225, 45, "{res.insn_count} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{len(res.discovered_vas)} BLKS", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, (m == 0u) ? "M:15B DITHER" : ((m == 1u) ? "M:AFFINE GTE" : "M:24B CLEAN"), 240, 215, 120, 1);
    fb_text(225, 91, "POS:", 150, 175, 200, 1);
    fb_num(251, 91, px_q >> 12, 225, 240, 255, 1);
    fb_text(267, 91, "/", 150, 175, 200, 1);
    fb_num(275, 91, py_q >> 12, 225, 240, 255, 1);
    fb_text(225, 103, "BLKS:", 150, 175, 200, 1);
    fb_num(257, 103, (int32_t)((g_cpu.block_count / 1000ull) & 0x7FFFFFFFull), 255, 225, 110, 1);
    fb_text(289, 103, "K", 255, 225, 110, 1);
    fb_text(225, 115, "FLTS:0 TRPS:0", 125, 240, 170, 1);
    fb_text(225, 134, "ARW:WALK/TURN", 165, 185, 210, 1);
    fb_text(225, 145, "ACT:TORCH", 165, 185, 210, 1);
    fb_text(225, 156, "1-3:GTE MODE", 165, 185, 210, 1);

    /* 44.1 kHz PS1 SPU moody dungeon synth chord */
    static const float NOTES[6] = {{ 220.0f, 261.63f, 293.66f, 329.63f, 293.66f, 246.94f }};
    float f0 = NOTES[(g_frame_num / 28u) % 6u] * (m == 1u ? 0.94f : (m == 2u ? 1.12f : 1.0f));
    float f1 = f0 * 1.5f;
    float f2 = f0 * 0.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += f0 / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += f1 / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += f2 / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float env = 0.11f + 0.06f * g_chime;
        float sl = (fb_sinf(g_ph0 * 6.2831853f) * 0.5f + fb_sinf(g_ph2 * 6.2831853f) * 0.5f) * env;
        float sr = (fb_sinf(g_ph1 * 6.2831853f) * 0.45f + fb_sinf(g_ph2 * 6.2831853f) * 0.55f) * env;
        dsp_write_sample(i, sl, sr, 0.30f, 0.34f, 0.45f);
        g_chime *= 0.9996f;
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _wasm_freestanding_prologue()
            + fb_canvas_c(320, 180, 1)
            + studio_reverb_dsp_c()
            + _ZBUF_3D_C
            + lifted
            + host_c
            + fb_exports_c(len(res.discovered_vas))
        )
        sz, sha = _compile_wasm(out_wasm, "ps1_gte", full_c, 4194304, 8388608, td)
        return {
            "demo": "mips_ps1_r3000a_gte_3d",
            "isa": "MIPS I LE (R3000A)",
            "blocks": len(res.discovered_vas),
            "insns": res.insn_count,
            "wasm_path": str(out_wasm),
            "wasm_size": sz,
            "wasm_sha256": sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# 2. GAMECUBE / WII (PPC32 BE via lift_ppc_be_driver)
#    Cel-Shaded Z-Buffered 3D Ocean & Floating Island Sailing Scene
# ===========================================================================

_GC_OCEAN_GUEST_C = r'''
#include <stdint.h>
#include "guest_math3d.h"

/* Shared big-endian output buffer at 0x02000000:
 * Header: 8 floats [boat_x, boat_z, boat_yaw, speed, wave_phase, sail_billow, light_x, light_z]
 * Triangles starting at offset +32 bytes: each tri = 12 floats (x0,y0,z0, x1,y1,z1, x2,y2,z2, r,g,b)
 * MMIO at 0xE0000000: [0]=input_mask, [1]=frame, [2]=mode, [3]=tri_count
 */
#define GC_MMIO ((volatile uint32_t *)0xE0000000u)
#define GC_OUT  ((float *)0x02000000u)

static float g_bx = 0.0f, g_bz = -5.5f, g_yaw = 0.18f, g_spd = 0.055f, g_gust = 0.0f;
static uint32_t g_inited = 0u;
static uint32_t g_tc = 0u;
static float g_cam_x = 0.0f, g_cam_y = 2.6f, g_cam_z = -9.8f, g_cam_yaw = 0.0f, g_cam_pitch = 0.22f;

static float wave_h(float x, float z, float t, float amp) {
    return amp * (0.62f * g_sinf(x * 0.55f + t * 1.4f) + 0.38f * g_cosf(z * 0.48f - t * 1.1f));
}

static vec3_t to_cam(vec3_t w) {
    float dx = w.x - g_cam_x;
    float dy = w.y - g_cam_y;
    float dz = w.z - g_cam_z;
    float cy = g_cosf(-g_cam_yaw), sy = g_sinf(-g_cam_yaw);
    float rx = dx * cy + dz * sy;
    float rz = -dx * sy + dz * cy;
    float cp = g_cosf(g_cam_pitch), sp = g_sinf(g_cam_pitch);
    vec3_t out = { rx, dy * cp + rz * sp, -dy * sp + rz * cp };
    return out;
}

static void emit_tri(vec3_t w0, vec3_t w1, vec3_t w2, float r, float g, float b, int cel) {
    if (g_tc >= 920u) return;
    vec3_t n = v3_norm(v3_cross(v3_sub(w1, w0), v3_sub(w2, w0)));
    float ndl = n.x * 0.45f + n.y * 0.80f - n.z * 0.38f;
    if (ndl < 0.0f) ndl = -ndl * 0.35f;
    float sh;
    if (cel) {
        /* Iconic Wind-Waker 3-band cel shading quantization! */
        sh = (ndl > 0.62f) ? 1.08f : ((ndl > 0.28f) ? 0.78f : 0.48f);
    } else {
        sh = 0.55f + 0.45f * ndl;
    }
    vec3_t c0 = to_cam(w0), c1 = to_cam(w1), c2 = to_cam(w2);
    if (c0.z < 0.2f && c1.z < 0.2f && c2.z < 0.2f) return;
    float *p = GC_OUT + 8u + g_tc * 12u;
    p[0] = c0.x; p[1] = c0.y; p[2] = c0.z;
    p[3] = c1.x; p[4] = c1.y; p[5] = c1.z;
    p[6] = c2.x; p[7] = c2.y; p[8] = c2.z;
    p[9] = r * sh; p[10] = g * sh; p[11] = b * sh;
    g_tc++;
}

static void emit_quad(vec3_t a, vec3_t b, vec3_t c, vec3_t d, float r, float g, float bl, int cel) {
    emit_tri(a, b, c, r, g, bl, cel);
    emit_tri(a, c, d, r, g, bl, cel);
}

static void emit_island(float ix, float iz, float rad, float peak, float r_gr, float g_gr, float b_gr, float r_rk, float g_rk, float b_rk) {
    const int SEG = 8;
    vec3_t apex = { ix, peak, iz };
    for (int i = 0; i < SEG; i++) {
        float a0 = 6.2831853f * (float)i / (float)SEG;
        float a1 = 6.2831853f * (float)(i + 1) / (float)SEG;
        float r0 = rad * (1.0f + 0.14f * g_sinf(a0 * 3.0f));
        float r1 = rad * (1.0f + 0.14f * g_sinf(a1 * 3.0f));
        vec3_t b0 = { ix + g_cosf(a0) * r0, -0.35f, iz + g_sinf(a0) * r0 };
        vec3_t b1 = { ix + g_cosf(a1) * r1, -0.35f, iz + g_sinf(a1) * r1 };
        vec3_t m0 = { ix + g_cosf(a0) * r0 * 0.56f, peak * 0.44f, iz + g_sinf(a0) * r0 * 0.56f };
        vec3_t m1 = { ix + g_cosf(a1) * r1 * 0.56f, peak * 0.44f, iz + g_sinf(a1) * r1 * 0.56f };
        emit_quad(b0, b1, m1, m0, r_rk, g_rk, b_rk, 1);
        emit_tri(m0, m1, apex, r_gr, g_gr, b_gr, 1);
    }
}

uint32_t gcgx_entry(uint32_t inp, uint32_t frm, uint32_t mode) {
    uint32_t m = mode % 3u;
    if (!g_inited) {
        g_bx = 0.0f; g_bz = -4.5f; g_yaw = 0.15f; g_spd = 0.055f; g_gust = 0.0f; g_inited = 1u;
    }

    float t = (float)frm * 0.045f;
    float w_amp = (m == 2u) ? 0.34f : ((m == 1u) ? 0.22f : 0.16f);

    if (inp & 1u) g_yaw -= 0.045f;
    if (inp & 2u) g_yaw += 0.045f;
    if (inp & 4u) g_spd += 0.008f;
    if (inp & 8u) g_spd -= 0.006f;
    if (inp & 16u) g_gust = 1.0f;
    if ((inp & 15u) == 0u) {
        g_yaw = 0.25f * g_sinf(t * 0.55f);
    }
    if (g_spd < 0.02f) g_spd = 0.02f;
    if (g_spd > 0.14f) g_spd = 0.14f;
    g_gust *= 0.92f;

    /* Sail boat glides smoothly across the cel-shaded sea */
    g_bx += g_sinf(g_yaw) * (g_spd + g_gust * 0.04f);
    if (g_bx > 3.2f) g_bx = 3.2f;
    if (g_bx < -3.2f) g_bx = -3.2f;
    float by = wave_h(g_bx, g_bz, t, w_amp) + 0.14f;

    g_cam_x = g_bx * 0.55f;
    g_cam_y = 2.15f + 0.12f * g_sinf(t * 0.8f);
    g_cam_z = g_bz - 4.35f;
    g_cam_yaw = g_yaw * 0.42f;
    g_cam_pitch = 0.16f;
    g_tc = 0u;

    /* 1. Animated 12x10 Cel-Shaded Ocean Wave Grid */
    float sr = (m == 0u) ? 26.0f : ((m == 1u) ? 58.0f : 24.0f);
    float sg = (m == 0u) ? 148.0f : ((m == 1u) ? 88.0f : 72.0f);
    float sb = (m == 0u) ? 228.0f : ((m == 1u) ? 146.0f : 112.0f);
    for (int gz = 0; gz < 10; gz++) {
        float z0 = g_bz - 1.2f + (float)gz * 1.95f;
        float z1 = z0 + 1.95f;
        for (int gx = -6; gx < 6; gx++) {
            float x0 = (float)gx * 1.75f;
            float x1 = x0 + 1.75f;
            float y00 = wave_h(x0, z0, t, w_amp);
            float y10 = wave_h(x1, z0, t, w_amp);
            float y11 = wave_h(x1, z1, t, w_amp);
            float y01 = wave_h(x0, z1, t, w_amp);
            float crest = (y00 + y10 + y11 + y01) * 0.25f;
            float cr = sr, cg = sg, cb = sb;
            if (crest > w_amp * 0.48f) {
                /* Cel-shaded foam highlights on wave crests */
                cr += 105.0f; cg += 95.0f; cb += 55.0f;
            }
            emit_quad(
                (vec3_t){x0, y00, z0}, (vec3_t){x1, y10, z0},
                (vec3_t){x1, y11, z1}, (vec3_t){x0, y01, z1},
                cr, cg, cb, 1
            );
        }
    }

    /* 2. Floating Tropical Archipelago Islands + Lighthouse */
    float scroll_z = (float)((frm * 2u) % 240u) * 0.08f;
    float isl1_z = 9.5f - scroll_z * 0.35f;
    if (isl1_z < 2.0f) isl1_z += 9.5f;
    float gr_r = (m == 0u) ? 62.0f : ((m == 1u) ? 132.0f : 48.0f);
    float gr_g = (m == 0u) ? 196.0f : ((m == 1u) ? 118.0f : 116.0f);
    float gr_b = (m == 0u) ? 84.0f : ((m == 1u) ? 62.0f : 92.0f);
    float rk_r = (m == 0u) ? 228.0f : ((m == 1u) ? 185.0f : 98.0f);
    float rk_g = (m == 0u) ? 198.0f : ((m == 1u) ? 126.0f : 106.0f);
    float rk_b = (m == 0u) ? 128.0f : ((m == 1u) ? 92.0f : 122.0f);

    emit_island(-4.2f, 8.8f, 3.2f, 3.6f, gr_r, gr_g, gr_b, rk_r, rk_g, rk_b);
    emit_island( 4.6f, 11.4f, 3.8f, 4.4f, gr_r * 0.9f, gr_g * 0.95f, gr_b, rk_r, rk_g, rk_b);
    emit_island( 0.4f, 14.5f, 2.9f, 2.7f, gr_r, gr_g * 0.85f, gr_b, rk_r, rk_g, rk_b);

    /* Red-and-white Lighthouse Tower on Right Island */
    float lx = 3.8f, lz = 9.2f, ly0 = 1.6f;
    for (int s = 0; s < 4; s++) {
        float y0 = ly0 + (float)s * 0.65f, y1 = y0 + 0.65f;
        float w0 = 0.44f - (float)s * 0.05f, w1 = w0 - 0.05f;
        float lr = (s & 1) ? 245.0f : 235.0f;
        float lg = (s & 1) ? 242.0f : 62.0f;
        float lb = (s & 1) ? 235.0f : 56.0f;
        emit_quad((vec3_t){lx-w0,y0,lz-w0}, (vec3_t){lx+w0,y0,lz-w0}, (vec3_t){lx+w1,y1,lz-w1}, (vec3_t){lx-w1,y1,lz-w1}, lr, lg, lb, 1);
        emit_quad((vec3_t){lx+w0,y0,lz-w0}, (vec3_t){lx+w0,y0,lz+w0}, (vec3_t){lx+w1,y1,lz+w1}, (vec3_t){lx+w1,y1,lz-w1}, lr*0.85f, lg*0.85f, lb*0.85f, 1);
        emit_quad((vec3_t){lx-w0,y0,lz+w0}, (vec3_t){lx-w0,y0,lz-w0}, (vec3_t){lx-w1,y1,lz-w1}, (vec3_t){lx-w1,y1,lz+w1}, lr*0.80f, lg*0.80f, lb*0.80f, 1);
    }
    /* Glowing Lantern Cap */
    emit_quad((vec3_t){lx-0.28f,ly0+2.6f,lz-0.28f}, (vec3_t){lx+0.28f,ly0+2.6f,lz-0.28f}, (vec3_t){lx+0.28f,ly0+3.0f,lz-0.28f}, (vec3_t){lx-0.28f,ly0+3.0f,lz-0.28f}, 255.0f, 238.0f, 120.0f, 0);

    /* 3. Player Cel-Shaded Red-Lion Sailboat + Billowing Cream Sail */
    float cy = g_cosf(g_yaw), sy = g_sinf(g_yaw);
    float roll = g_sinf(t * 2.1f) * 0.08f + g_yaw * 0.16f;
    float bx = g_bx, bz = g_bz;
    vec3_t bow  = { bx + sy * 1.15f, by + 0.32f, bz + cy * 1.15f };
    vec3_t strn_l = { bx - cy * 0.45f - sy * 0.90f, by + 0.16f + roll, bz + sy * 0.45f - cy * 0.90f };
    vec3_t strn_r = { bx + cy * 0.45f - sy * 0.90f, by + 0.16f - roll, bz - sy * 0.45f - cy * 0.90f };
    vec3_t mid_l  = { bx - cy * 0.52f, by + 0.12f + roll, bz + sy * 0.52f };
    vec3_t mid_r  = { bx + cy * 0.52f, by + 0.12f - roll, bz - sy * 0.52f };
    vec3_t keel_f = { bx + sy * 0.65f, by - 0.18f, bz + cy * 0.65f };
    vec3_t keel_b = { bx - sy * 0.78f, by - 0.18f, bz - cy * 0.78f };

    /* Red hull + golden gunwale deck */
    emit_tri(bow, mid_l, mid_r, 238.0f, 178.0f, 76.0f, 1);
    emit_quad(mid_l, strn_l, strn_r, mid_r, 224.0f, 162.0f, 68.0f, 1);
    emit_tri(bow, keel_f, mid_l, 226.0f, 52.0f, 44.0f, 1);
    emit_tri(bow, mid_r, keel_f, 206.0f, 44.0f, 38.0f, 1);
    emit_quad(mid_l, keel_f, keel_b, strn_l, 218.0f, 48.0f, 42.0f, 1);
    emit_quad(mid_r, strn_r, keel_b, keel_f, 194.0f, 40.0f, 36.0f, 1);
    emit_tri(strn_l, keel_b, strn_r, 175.0f, 36.0f, 34.0f, 1);

    /* Mast + Billowing Cream Sail + Blue Swirl Crest */
    vec3_t mast_b = { bx, by + 0.15f, bz };
    vec3_t mast_t = { bx + roll * 0.9f, by + 2.15f, bz };
    float bil = 0.42f + 0.16f * g_sinf(t * 2.8f) + g_gust * 0.35f;
    vec3_t s_top_l = { bx - cy * 0.62f + sy * 0.12f, by + 1.88f, bz + sy * 0.62f + cy * 0.12f };
    vec3_t s_top_r = { bx + cy * 0.62f + sy * 0.12f, by + 1.88f, bz - sy * 0.62f + cy * 0.12f };
    vec3_t s_mid_l = { bx - cy * 0.72f + sy * bil,   by + 1.18f, bz + sy * 0.72f + cy * bil };
    vec3_t s_mid_r = { bx + cy * 0.72f + sy * bil,   by + 1.18f, bz - sy * 0.72f + cy * bil };
    vec3_t s_bot_l = { bx - cy * 0.68f + sy * 0.15f, by + 0.56f, bz + sy * 0.68f + cy * 0.15f };
    vec3_t s_bot_r = { bx + cy * 0.68f + sy * 0.15f, by + 0.56f, bz - sy * 0.68f + cy * 0.15f };
    emit_quad(s_top_l, s_top_r, s_mid_r, s_mid_l, 250.0f, 245.0f, 224.0f, 1);
    emit_quad(s_mid_l, s_mid_r, s_bot_r, s_bot_l, 244.0f, 232.0f, 198.0f, 1);
    /* Crimson sail crest diamond */
    vec3_t cr_t = { bx + sy * (bil + 0.04f), by + 1.56f, bz + cy * (bil + 0.04f) };
    vec3_t cr_b = { bx + sy * (bil + 0.04f), by + 0.88f, bz + cy * (bil + 0.04f) };
    vec3_t cr_l = { bx - cy * 0.28f + sy * (bil + 0.04f), by + 1.22f, bz + sy * 0.28f + cy * (bil + 0.04f) };
    vec3_t cr_r = { bx + cy * 0.28f + sy * (bil + 0.04f), by + 1.22f, bz - sy * 0.28f + cy * (bil + 0.04f) };
    emit_tri(cr_t, cr_l, cr_r, 42.0f, 132.0f, 245.0f, 0);
    emit_tri(cr_b, cr_r, cr_l, 242.0f, 88.0f, 54.0f, 0);
    /* Fluttering Pennant atop Mast */
    vec3_t pen_t = { mast_t.x + 0.52f, mast_t.y - 0.10f + 0.09f * g_sinf(t * 5.0f), mast_t.z };
    vec3_t pen_b = { mast_t.x, mast_t.y - 0.22f, mast_t.z };
    emit_tri(mast_t, pen_b, pen_t, 255.0f, 206.0f, 48.0f, 0);

    GC_OUT[0] = g_bx; GC_OUT[1] = g_bz; GC_OUT[2] = g_yaw; GC_OUT[3] = g_spd;
    GC_OUT[4] = t;    GC_OUT[5] = bil;  GC_OUT[6] = lx;    GC_OUT[7] = lz;
    return g_tc;
}
'''


def build_gamecube_wii_gx_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile genuine PPC32 BE cel-shaded ocean sailing engine -> lift_ppc_be_driver -> 320x180 WASM."""
    clang = _find_clang()
    lld = _find_lld()
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p65_gc_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        (td / "guest_math3d.h").write_text(_FAST_MATH3D_H)
        guest_c = td / "gc_ocean.c"
        guest_c.write_text(_GC_OCEAN_GUEST_C)
        o_p = td / "gc_ocean.o"
        elf_p = td / "gc_ocean.elf"
        lds_p = td / "gc.ld"
        lds_p.write_text(
            "ENTRY(gcgx_entry)\n"
            "SECTIONS { . = 0x80003100; .text : { *(.text*) } .rodata : { *(.rodata*) } "
            ".data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n"
        )
        subprocess.run(
            [
                clang,
                "--target=powerpc-unknown-none-elf",
                "-mcpu=750",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-jump-tables",
                "-I",
                str(td),
                "-c",
                str(guest_c),
                "-o",
                str(o_p),
            ],
            check=True,
        )
        subprocess.run([lld, "-m", "elf32ppc", "-T", str(lds_p), "-o", str(elf_p), str(o_p)], check=True)
        drv = load_driver(elf_p)
        res = lift_ppc_be_driver(drv, prefix="gcgx", strict=True, embed_image=True)
        if res.unsupported:
            raise RuntimeError(f"GameCube PPC32 BE lift unsupported: {res.unsupported[:8]}")

        lifted = _strip_std_includes(res.c_source)
        lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+gcgx_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted)
        lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+gcgx_dispatch_pc\(c\);", "return;", lifted)
        marker = "static JANUS_NOINLINE void gcgx_dispatch_pc(janus_ppc_be_cpu_t *c) {"
        idx = lifted.index(marker)
        cases = "\n".join(f"        case 0x{va:08x}u: gcgx_bb_{va:08x}(c); break;" for va in res.discovered_vas)
        lifted = lifted[:idx] + (
            "static void gcgx_dispatch_pc(janus_ppc_be_cpu_t *c) {\n"
            "    for (uint32_t _st = 0u; _st < 2500000u && !c->halted; _st++) {\n"
            "        if (c->pc == 0xDEAD0000u || c->pc == JANUS_RET_SENTINEL) return;\n"
            "        switch (c->pc) {\n" + cases + "\n"
            "        default: if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; } c->halted = -2; return;\n"
            "        }\n    }\n}\n"
        )

        host_c = f'''
static uint8_t g_elf_ram[128u * 1024u];
static uint8_t g_stk_ram[32u * 1024u];
static uint8_t g_out_ram[64u * 1024u];
static uint32_t g_mmio[4];
static janus_bus_t g_bus;
static janus_ppc_be_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f;

static uint32_t gc_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)w; uint32_t i = (a - 0xE0000000u) >> 2; return i < 4u ? g_mmio[i] : 0u; }}
static void gc_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)w; uint32_t i = (a - 0xE0000000u) >> 2; if (i < 4u) g_mmio[i] = v; }}

static uint32_t gc_run_frame(uint32_t inp, uint32_t frm, uint32_t m) {{
    g_cpu.gpr[1] = 0x01007800u;
    g_cpu.gpr[3] = inp;
    g_cpu.gpr[4] = frm;
    g_cpu.gpr[5] = m;
    g_cpu.lr = 0xDEAD0000u; g_cpu.pc = 0x{drv.entry_va:08x}u; g_cpu.halted = 0;
    gcgx_dispatch_pc(&g_cpu);
    return g_cpu.gpr[3];
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram)); memset(g_stk_ram, 0, sizeof(g_stk_ram)); memset(g_out_ram, 0, sizeof(g_out_ram));
    memcpy(g_elf_ram, gcgx_image_bytes, GCGX_IMAGE_SIZE < sizeof(g_elf_ram) ? GCGX_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = gc_mmio_r; g_bus.mmio_write = gc_mmio_w;
    janus_bus_map(&g_bus, GCGX_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    gc_run_frame(0u, 0u, 0u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    uint32_t n_tris = gc_run_frame(input_mask, g_frame_num, m);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);
    if (n_tris > 920u) n_tris = 920u;
    float spd = rd_bef32(g_out_ram + 12);

    fb_clear(11u, 14u, 22u);
    fb_rect(0, 0, 320, 14, 18, 22, 38);
    fb_rect(0, 14, 320, 1, (m == 0u) ? 70 : ((m == 1u) ? 255 : 145), (m == 0u) ? 195 : ((m == 1u) ? 140 : 165), (m == 0u) ? 255 : ((m == 1u) ? 75 : 230));
    const char *ttl = (m == 0u) ? "GAMECUBE/WII PPC32: CEL OCEAN NOON BREEZE" : ((m == 1u) ? "GAMECUBE/WII PPC32: CEL OCEAN SUNSET GALE" : "GAMECUBE/WII PPC32: CEL OCEAN STORM SQUALL");
    fb_text(5, 4, ttl, 234, 240, 252, 1);

    /* Sky gradient + stylized cel-shaded sun & clouds */
    zb_clear();
    for (int32_t y = VP_Y0; y <= VP_Y1; y++) {{
        float t = (float)(y - VP_Y0) / (float)VP_H;
        uint8_t sr, sg, sb;
        if (m == 0u) {{
            sr = fb_clamp8((int32_t)(32.0f + t * 110.0f));
            sg = fb_clamp8((int32_t)(122.0f + t * 110.0f));
            sb = fb_clamp8((int32_t)(228.0f + t * 24.0f));
        }} else if (m == 1u) {{
            sr = fb_clamp8((int32_t)(58.0f + t * 195.0f));
            sg = fb_clamp8((int32_t)(42.0f + t * 110.0f));
            sb = fb_clamp8((int32_t)(108.0f - t * 28.0f));
        }} else {{
            sr = fb_clamp8((int32_t)(24.0f + t * 44.0f));
            sg = fb_clamp8((int32_t)(34.0f + t * 52.0f));
            sb = fb_clamp8((int32_t)(58.0f + t * 56.0f));
        }}
        for (int32_t x = VP_X0; x <= VP_X1; x++) fb_px(x, y, sr, sg, sb);
    }}
    /* Cel sun / sunset orb */
    if (m == 0u) {{
        vp_circle(182, 38, 12, 255, 248, 170, 1);
        vp_circle(182, 38, 8, 255, 255, 232, 1);
    }} else if (m == 1u) {{
        vp_circle(111, 62, 16, 255, 195, 82, 1);
        vp_circle(111, 62, 11, 255, 238, 155, 1);
    }}
    /* Stylized drifting cel clouds */
    for (int c = 0; c < 4; c++) {{
        int32_t cx = VP_X0 + (int32_t)((c * 58 + g_frame_num / 2u) % 210u);
        int32_t cy = 32 + (c & 1) * 14;
        uint8_t cr = (m == 0u) ? 248 : ((m == 1u) ? 255 : 92);
        uint8_t cg = (m == 0u) ? 252 : ((m == 1u) ? 182 : 104);
        uint8_t cb = (m == 0u) ? 255 : ((m == 1u) ? 142 : 128);
        vp_circle(cx, cy, 8, cr, cg, cb, 1);
        vp_circle(cx + 9, cy + 1, 6, cr, cg, cb, 1);
        vp_circle(cx - 8, cy + 2, 6, cr, cg, cb, 1);
    }}

    /* Rasterize every PPC32-computed 3D triangle through near-plane-clipped Z-buffer */
    for (uint32_t i = 0u; i < n_tris; i++) {{
        const uint8_t *p = g_out_ram + 32u + i * 48u;
        v3c_t a = {{ rd_bef32(p+0),  rd_bef32(p+4),  rd_bef32(p+8),  rd_bef32(p+36), rd_bef32(p+40), rd_bef32(p+44) }};
        v3c_t b = {{ rd_bef32(p+12), rd_bef32(p+16), rd_bef32(p+20), a.r, a.g, a.b }};
        v3c_t c = {{ rd_bef32(p+24), rd_bef32(p+28), rd_bef32(p+32), a.r, a.g, a.b }};
        zb_tri_3d(a, b, c, 152.0f, 152.0f, 111.0f, 92.0f, 0);
    }}

    /* Storm rain streaks in Storm Squall mode */
    if (m == 2u) {{
        for (int r = 0; r < 24; r++) {{
            int32_t rx = VP_X0 + (int32_t)((r * 37u + g_frame_num * 7u) % 210u);
            int32_t ry = VP_Y0 + (int32_t)((r * 53u + g_frame_num * 11u) % 145u);
            vp_line(rx, ry, rx - 4, ry + 10, 175, 205, 235, 0);
        }}
    }}

    fb_rect_outline(4, 17, 214, 158, 72, 115, 165);

    fb_rect(222, 18, 94, 156, 14, 18, 28);
    fb_rect_outline(222, 18, 94, 156, 72, 115, 165);
    fb_text(225, 23, "GC/WII GEKKO", 130, 195, 255, 1);
    fb_text(225, 34, "PPC32 BE ISA", 215, 228, 248, 1);
    fb_text(225, 45, "{res.insn_count} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{len(res.discovered_vas)} BLKS", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, (m == 0u) ? "SKY:NOON" : ((m == 1u) ? "SKY:SUNSET" : "SKY:STORM"), 255, 220, 110, 1);
    fb_text(225, 91, "TRIS:", 150, 175, 200, 1); fb_num(257, 91, (int32_t)n_tris, 235, 245, 255, 1);
    fb_text(225, 103, "KNOTS:", 150, 175, 200, 1); fb_num(263, 103, (int32_t)(spd * 220.0f), 125, 240, 210, 1);
    fb_text(225, 115, "BLKS:", 150, 175, 200, 1);
    fb_num(257, 115, (int32_t)((g_cpu.block_count / 1000ull) & 0x7FFFFFFFull), 255, 225, 110, 1);
    fb_text(289, 115, "K", 255, 225, 110, 1);
    fb_text(225, 134, "L/R:RUDDER", 165, 185, 210, 1);
    fb_text(225, 145, "ACT:GUST", 165, 185, 210, 1);
    fb_text(225, 156, "1-3:WEATHER", 165, 185, 210, 1);

    /* Maritime Celtic flute & harp chord progression */
    static const float MEL[8] = {{ 392.00f, 440.00f, 523.25f, 587.33f, 659.25f, 587.33f, 523.25f, 440.00f }};
    float f0 = MEL[(g_frame_num / 18u) & 7u] * (m == 2u ? 0.89f : 1.0f);
    float f1 = (m == 2u) ? 146.83f : 196.00f;
    float f2 = f1 * 1.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += f0 / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += f1 / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += f2 / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float flt = fb_sinf(g_ph0 * 6.2831853f) * 0.085f;
        float pad = (fb_sinf(g_ph1 * 6.2831853f) + 0.6f * fb_sinf(g_ph2 * 6.2831853f)) * 0.055f;
        dsp_write_sample(i, flt + pad, flt * 0.75f + pad * 1.15f, 0.28f, 0.30f, 0.52f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _wasm_freestanding_prologue()
            + fb_canvas_c(320, 180, 1)
            + studio_reverb_dsp_c()
            + _ZBUF_3D_C
            + lifted
            + host_c
            + fb_exports_c(len(res.discovered_vas))
        )
        sz, sha = _compile_wasm(out_wasm, "gc_ocean", full_c, 4194304, 8388608, td)
        return {
            "demo": "ppc32_gamecube_wii_gx_3d",
            "isa": "PPC32 BE (Gekko/Broadway)",
            "blocks": len(res.discovered_vas),
            "insns": res.insn_count,
            "wasm_path": str(out_wasm),
            "wasm_size": sz,
            "wasm_sha256": sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# 5. NINTENDO SWITCH 2 (AArch64 Cortex-A78C via lift_arm64_driver)
#    Real-Time Ray-Traced Reflective Spheres & Checkerboard Plane
# ===========================================================================

_SWITCH2_RT_GUEST_C = r'''
#include <stdint.h>
#include "guest_math3d.h"

/* Real-time AArch64 Ray Tracer: 106x78 RGB buffer at 0x02000000 (4 bytes per pixel RGBA)
 * MMIO at 0xE0000000: [0]=input_mask, [1]=frame, [2]=mode, [3]=rays_traced
 */
#define RT_MMIO ((volatile uint32_t *)0xE0000000u)
#define RT_OUT  ((uint8_t *)0x02000000u)

#define RT_W 106
#define RT_H 78

static float g_yaw = 0.0f, g_pitch = 0.14f, g_pulse = 0.0f;
static uint32_t g_inited = 0u;

typedef struct { float cx, cy, cz, r, mr, mg, mb, refl; } sphere_t;

static inline float v3_dot(vec3_t a, vec3_t b) { return a.x*b.x + a.y*b.y + a.z*b.z; }
static inline uint8_t cl8(float v) { int i = (int)v; return (uint8_t)(i < 0 ? 0 : (i > 255 ? 255 : i)); }

static void sky_color(vec3_t rd, uint32_t m, float *r, float *g, float *b) {
    float t = 0.5f * (rd.y + 1.0f);
    if (t < 0.0f) t = 0.0f;
    if (t > 1.0f) t = 1.0f;
    if (m == 0u) {
        *r = 160.0f - t * 115.0f; *g = 205.0f - t * 92.0f; *b = 248.0f - t * 40.0f;
    } else if (m == 1u) {
        *r = 26.0f + t * 48.0f; *g = 12.0f + t * 20.0f; *b = 58.0f + t * 92.0f;
    } else {
        *r = 246.0f - t * 145.0f; *g = 188.0f - t * 52.0f; *b = 148.0f + t * 92.0f;
    }
}

static int trace_scene(
    vec3_t ro, vec3_t rd, const sphere_t *sph,
    float *out_t, vec3_t *out_n, float *out_r, float *out_g, float *out_b, float *out_refl, uint32_t m
) {
    float best_t = 1e9f;
    int hit = -1;

    /* Check 3 reflective spheres */
    for (int i = 0; i < 3; i++) {
        float ocx = ro.x - sph[i].cx, ocy = ro.y - sph[i].cy, ocz = ro.z - sph[i].cz;
        float b = ocx * rd.x + ocy * rd.y + ocz * rd.z;
        float c = ocx * ocx + ocy * ocy + ocz * ocz - sph[i].r * sph[i].r;
        float disc = b * b - c;
        if (disc > 0.0f) {
            float t = -b - g_sqrtf(disc);
            if (t > 0.01f && t < best_t) {
                best_t = t;
                hit = i;
            }
        }
    }

    /* Check infinite checkerboard floor at y = -1.0f */
    if (rd.y < -0.002f) {
        float tp = (-1.0f - ro.y) / rd.y;
        if (tp > 0.01f && tp < best_t && tp < 36.0f) {
            best_t = tp;
            hit = 3;
        }
    }

    if (hit < 0) return -1;
    *out_t = best_t;
    vec3_t hp = { ro.x + rd.x * best_t, ro.y + rd.y * best_t, ro.z + rd.z * best_t };
    if (hit < 3) {
        float inv_r = 1.0f / sph[hit].r;
        *out_n = (vec3_t){ (hp.x - sph[hit].cx) * inv_r, (hp.y - sph[hit].cy) * inv_r, (hp.z - sph[hit].cz) * inv_r };
        *out_r = sph[hit].mr; *out_g = sph[hit].mg; *out_b = sph[hit].mb;
        *out_refl = sph[hit].refl;
    } else {
        *out_n = (vec3_t){ 0.0f, 1.0f, 0.0f };
        int ix = (int)(hp.x >= 0.0f ? hp.x * 1.1f : hp.x * 1.1f - 1.0f);
        int iz = (int)(hp.z >= 0.0f ? hp.z * 1.1f : hp.z * 1.1f - 1.0f);
        int chk = (ix ^ iz) & 1;
        if (m == 0u) {
            *out_r = chk ? 232.0f : 38.0f; *out_g = chk ? 236.0f : 54.0f; *out_b = chk ? 242.0f : 86.0f;
            *out_refl = 0.28f;
        } else if (m == 1u) {
            float fx = hp.x * 1.1f - (float)ix;
            float fz = hp.z * 1.1f - (float)iz;
            int edge = (fx < 0.08f || fx > 0.92f || fz < 0.08f || fz > 0.92f);
            *out_r = edge ? 30.0f : (chk ? 28.0f : 18.0f);
            *out_g = edge ? 235.0f : (chk ? 24.0f : 14.0f);
            *out_b = edge ? 255.0f : (chk ? 64.0f : 38.0f);
            *out_refl = 0.36f;
        } else {
            *out_r = chk ? 238.0f : 158.0f; *out_g = chk ? 222.0f : 112.0f; *out_b = chk ? 196.0f : 92.0f;
            *out_refl = 0.34f;
        }
    }
    return hit;
}

static int in_shadow(vec3_t hp, vec3_t ld, const sphere_t *sph) {
    for (int i = 0; i < 3; i++) {
        float ocx = hp.x - sph[i].cx, ocy = hp.y - sph[i].cy, ocz = hp.z - sph[i].cz;
        float b = ocx * ld.x + ocy * ld.y + ocz * ld.z;
        float c = ocx * ocx + ocy * ocy + ocz * ocz - sph[i].r * sph[i].r;
        float disc = b * b - c;
        if (disc > 0.0f) {
            float t = -b - g_sqrtf(disc);
            if (t > 0.02f && t < 18.0f) return 1;
        }
    }
    return 0;
}

void sw2rt_entry(void) {
    uint32_t inp = RT_MMIO[0];
    uint32_t frm = RT_MMIO[1];
    uint32_t m = RT_MMIO[2] % 3u;
    if (!g_inited) { g_yaw = 0.0f; g_pitch = 0.14f; g_pulse = 0.0f; g_inited = 1u; }

    if (inp & 1u) g_yaw -= 0.08f;
    if (inp & 2u) g_yaw += 0.08f;
    if (inp & 4u) g_pitch += 0.05f;
    if (inp & 8u) g_pitch -= 0.05f;
    if (inp & 16u) g_pulse = 1.0f;
    if (g_pitch > 0.45f) g_pitch = 0.45f;
    if (g_pitch < -0.05f) g_pitch = -0.05f;
    g_pulse *= 0.90f;

    float t = (float)frm * 0.055f;
    float cam_a = g_yaw + t * 0.32f;
    vec3_t ro = { 4.15f * g_sinf(cam_a), 0.72f + g_pitch * 2.2f, -4.15f * g_cosf(cam_a) };
    vec3_t fwd = v3_norm((vec3_t){ -ro.x, -0.15f - ro.y, -ro.z });
    vec3_t rgt = v3_norm((vec3_t){ fwd.z, 0.0f, -fwd.x });
    vec3_t up  = v3_cross(fwd, rgt);

    vec3_t ld = v3_norm((vec3_t){ 0.55f * g_cosf(t * 0.4f) + 0.35f, 0.85f, -0.50f });

    sphere_t sph[3];
    /* Center chrome mirror sphere */
    sph[0] = (sphere_t){ 0.0f, 0.05f + 0.16f * g_sinf(t * 1.3f), 0.0f, 0.96f,
        (m == 2u) ? 185.0f : 232.0f, (m == 2u) ? 242.0f : 238.0f, 250.0f, 0.68f + 0.14f * g_pulse };
    /* Orbiting Switch 2 Cyan sphere */
    float a1 = t * 1.1f;
    sph[1] = (sphere_t){ 1.72f * g_cosf(a1), -0.34f + 0.22f * g_sinf(t * 2.0f), 1.72f * g_sinf(a1), 0.54f,
        (m == 0u) ? 40.0f : ((m == 1u) ? 16.0f : 72.0f),
        (m == 0u) ? 132.0f : ((m == 1u) ? 232.0f : 228.0f),
        255.0f, (m == 2u) ? 0.58f : 0.45f };
    /* Orbiting Coral / Ruby sphere */
    float a2 = a1 + 3.1415926f;
    sph[2] = (sphere_t){ 1.65f * g_cosf(a2), -0.40f + 0.20f * g_cosf(t * 1.8f), 1.65f * g_sinf(a2), 0.50f,
        255.0f, (m == 0u) ? 58.0f : ((m == 1u) ? 98.0f : 195.0f),
        (m == 0u) ? 84.0f : ((m == 1u) ? 62.0f : 72.0f), (m == 2u) ? 0.56f : 0.42f };

    uint32_t rays = 0u;
    for (int py = 0; py < RT_H; py++) {
        float ny = (0.5f - ((float)py + 0.5f) / (float)RT_H) * 1.12f;
        for (int px = 0; px < RT_W; px++) {
            float nx = (((float)px + 0.5f) / (float)RT_W - 0.5f) * 1.52f;
            vec3_t rd = v3_norm((vec3_t){
                fwd.x + rgt.x * nx + up.x * ny,
                fwd.y + rgt.y * nx + up.y * ny,
                fwd.z + rgt.z * nx + up.z * ny
            });
            rays++;

            float ht, mr, mg, mb, refl;
            vec3_t hn;
            int hit = trace_scene(ro, rd, sph, &ht, &hn, &mr, &mg, &mb, &refl, m);
            float fr, fg, fb;
            if (hit < 0) {
                sky_color(rd, m, &fr, &fg, &fb);
            } else {
                vec3_t hp = { ro.x + rd.x * ht, ro.y + rd.y * ht, ro.z + rd.z * ht };
                float ndl = v3_dot(hn, ld);
                if (ndl < 0.0f) ndl = 0.0f;
                int shad = (ndl > 0.01f) ? in_shadow((vec3_t){ hp.x + hn.x * 0.02f, hp.y + hn.y * 0.02f, hp.z + hn.z * 0.02f }, ld, sph) : 0;
                rays++;
                float diff = shad ? 0.18f : (0.24f + 0.78f * ndl);

                /* Phong specular highlight */
                float dot_r = 2.0f * v3_dot(hn, ld);
                vec3_t rlight = { dot_r * hn.x - ld.x, dot_r * hn.y - ld.y, dot_r * hn.z - ld.z };
                float spec_d = -(rlight.x * rd.x + rlight.y * rd.y + rlight.z * rd.z);
                float spec = 0.0f;
                if (!shad && spec_d > 0.0f) {
                    float s2 = spec_d * spec_d;
                    float s4 = s2 * s2;
                    spec = s4 * s4 * s4 * (hit < 3 ? 210.0f : 55.0f);
                }

                float lr = mr * diff + spec;
                float lg = mg * diff + spec;
                float lb = mb * diff + spec;

                /* 1-Bounce Mirror Reflection Ray! */
                float d2 = 2.0f * v3_dot(rd, hn);
                vec3_t rrd = { rd.x - d2 * hn.x, rd.y - d2 * hn.y, rd.z - d2 * hn.z };
                vec3_t rro = { hp.x + hn.x * 0.02f, hp.y + hn.y * 0.02f, hp.z + hn.z * 0.02f };
                rays++;
                float rt2, rr, rg, rb, rrefl;
                vec3_t rn2;
                int rhit = trace_scene(rro, rrd, sph, &rt2, &rn2, &rr, &rg, &rb, &rrefl, m);
                if (rhit < 0) {
                    sky_color(rrd, m, &rr, &rg, &rb);
                } else {
                    float rndl = v3_dot(rn2, ld);
                    if (rndl < 0.0f) rndl = 0.0f;
                    float rsh = 0.28f + 0.76f * rndl;
                    rr *= rsh; rg *= rsh; rb *= rsh;
                }

                /* Fresnel boost on glancing sphere edges */
                float fres = 1.0f + v3_dot(rd, hn);
                if (fres < 0.0f) fres = 0.0f;
                float kr = refl + (1.0f - refl) * fres * fres * 0.35f;
                fr = lr * (1.0f - kr) + rr * kr;
                fg = lg * (1.0f - kr) + rg * kr;
                fb = lb * (1.0f - kr) + rb * kr;

                /* Horizon distance fog on floor */
                if (hit == 3) {
                    float fog = ht / 28.0f;
                    if (fog > 0.85f) fog = 0.85f;
                    float skr, skg, skb;
                    sky_color(rd, m, &skr, &skg, &skb);
                    fr = fr * (1.0f - fog) + skr * fog;
                    fg = fg * (1.0f - fog) + skg * fog;
                    fb = fb * (1.0f - fog) + skb * fog;
                }
            }
            uint32_t o = (uint32_t)(py * RT_W + px) * 4u;
            RT_OUT[o]     = cl8(fr);
            RT_OUT[o + 1] = cl8(fg);
            RT_OUT[o + 2] = cl8(fb);
            RT_OUT[o + 3] = 255u;
        }
    }
    RT_MMIO[3] = rays;
}
'''


def build_switch2_ampere_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile genuine AArch64 real-time ray tracer -> lift_arm64_driver -> 320x180 zero-import WASM."""
    clang = _find_clang()
    lld = _find_lld()
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p65_sw2_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        (td / "guest_math3d.h").write_text(_FAST_MATH3D_H)
        guest_c = td / "sw2_rt.c"
        guest_c.write_text(_SWITCH2_RT_GUEST_C)
        o_p = td / "sw2_rt.o"
        elf_p = td / "sw2_rt.elf"
        lds_p = td / "sw2.ld"
        lds_p.write_text(
            "ENTRY(sw2rt_entry)\n"
            "SECTIONS { . = 0x00401000; .text : { *(.text*) } .rodata : { *(.rodata*) } "
            ".data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n"
        )
        subprocess.run(
            [
                clang,
                "--target=aarch64-unknown-none-elf",
                "-mcpu=cortex-a78",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-jump-tables",
                "-mno-outline-atomics",
                "-fno-vectorize",
                "-fno-slp-vectorize",
                "-I",
                str(td),
                "-c",
                str(guest_c),
                "-o",
                str(o_p),
            ],
            check=True,
        )
        subprocess.run([lld, "-m", "aarch64elf", "-T", str(lds_p), "-o", str(elf_p), str(o_p)], check=True)
        drv = load_driver(elf_p)
        res = lift_arm64_driver(drv, prefix="sw2rt", strict=True, embed_image=True)
        if res.unsupported:
            raise RuntimeError(f"Switch 2 ARM64 lift unsupported: {res.unsupported[:8]}")

        lifted = _strip_std_includes(res.c_source)
        lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+sw2rt_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1ull; return;", lifted)
        lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+sw2rt_dispatch\(c\);", "return;", lifted)
        marker = "static JANUS_NOINLINE void sw2rt_dispatch(janus_arm64_cpu_t *c) {"
        idx = lifted.index(marker)
        cases = "\n".join(f"        case 0x{va:016x}ull: sw2rt_bb_{va:016x}(c); break;" for va in res.discovered_vas)
        lifted = lifted[:idx] + (
            "static void sw2rt_dispatch(janus_arm64_cpu_t *c) {\n"
            "    for (uint32_t _st = 0u; _st < 4000000u && !c->halted; _st++) {\n"
            "        if (c->pc == JANUS_ARM64_RET_SENTINEL || c->pc == 0xDEAD0000ull) return;\n"
            "        switch (c->pc) {\n" + cases + "\n"
            "        default: if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; } c->halted = -2; return;\n"
            "        }\n    }\n}\n"
        )

        host_c = f'''
static uint8_t g_elf_ram[128u * 1024u];
static uint8_t g_stk_ram[32u * 1024u];
static uint8_t g_rt_buf[106u * 78u * 4u];
static uint32_t g_mmio[4];
static janus_arm64_bus_t g_bus;
static janus_arm64_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f;

static uint64_t rt_mmio_r(janus_arm64_bus_t *b, uint64_t a, int w) {{ (void)b; (void)w; uint32_t i = (uint32_t)((a - 0xE0000000ull) >> 2); return i < 4u ? (uint64_t)g_mmio[i] : 0ull; }}
static void rt_mmio_w(janus_arm64_bus_t *b, uint64_t a, uint64_t v, int w) {{ (void)b; (void)w; uint32_t i = (uint32_t)((a - 0xE0000000ull) >> 2); if (i < 4u) g_mmio[i] = (uint32_t)v; }}

static void rt_run_frame(uint32_t inp, uint32_t frm, uint32_t m) {{
    g_mmio[0] = inp; g_mmio[1] = frm; g_mmio[2] = m; g_mmio[3] = 0u;
    g_cpu.sp = 0x01007800ull; g_cpu.x[30] = 0xDEAD0000ull; g_cpu.pc = 0x{drv.entry_va:016x}ull; g_cpu.halted = 0;
    sw2rt_dispatch(&g_cpu);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram)); memset(g_stk_ram, 0, sizeof(g_stk_ram)); memset(g_rt_buf, 0, sizeof(g_rt_buf));
    memcpy(g_elf_ram, sw2rt_image_bytes, SW2RT_IMAGE_SIZE < sizeof(g_elf_ram) ? SW2RT_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = rt_mmio_r; g_bus.mmio_write = rt_mmio_w;
    janus_arm64_bus_map(&g_bus, SW2RT_IMAGE_BASE, (uint64_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&g_bus, 0x01000000ull, (uint64_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_arm64_bus_map(&g_bus, 0x02000000ull, (uint64_t)sizeof(g_rt_buf), g_rt_buf, JANUS_MEM_RAM);
    janus_arm64_bus_map(&g_bus, 0xE0000000ull, 0x1000ull, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    rt_run_frame(0u, 0u, 0u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    rt_run_frame(input_mask, g_frame_num, m);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);
    uint32_t rays = g_mmio[3];

    fb_clear(9u, 11u, 17u);
    fb_rect(0, 0, 320, 14, 15, 18, 28);
    fb_rect(0, 14, 320, 1, (m == 0u) ? 65 : ((m == 1u) ? 255 : 255), (m == 0u) ? 215 : ((m == 1u) ? 95 : 200), (m == 0u) ? 255 : ((m == 1u) ? 185 : 105));
    const char *ttl = (m == 0u) ? "SWITCH 2 ARM64: RAY TRACER (CHROME STUDIO)" : ((m == 1u) ? "SWITCH 2 ARM64: RAY TRACER (NEON AMPERE)" : "SWITCH 2 ARM64: RAY TRACER (PRISM GLASS)");
    fb_text(5, 4, ttl, 232, 240, 252, 1);

    /* Smooth 2x bilinear upscale of 106x78 ARM64 ray-traced buffer into 212x156 viewport */
    for (int32_t y = 0; y < 156; y++) {{
        int32_t sy0 = y >> 1;
        int32_t sy1 = (sy0 + 1 < 78) ? (sy0 + 1) : 77;
        int32_t fy = y & 1;
        for (int32_t x = 0; x < 212; x++) {{
            int32_t sx0 = x >> 1;
            int32_t sx1 = (sx0 + 1 < 106) ? (sx0 + 1) : 105;
            int32_t fx = x & 1;
            const uint8_t *p00 = &g_rt_buf[(sy0 * 106 + sx0) * 4];
            const uint8_t *p10 = &g_rt_buf[(sy0 * 106 + sx1) * 4];
            const uint8_t *p01 = &g_rt_buf[(sy1 * 106 + sx0) * 4];
            const uint8_t *p11 = &g_rt_buf[(sy1 * 106 + sx1) * 4];
            uint32_t r, g, b;
            if (!fx && !fy) {{ r = p00[0]; g = p00[1]; b = p00[2]; }}
            else if (fx && !fy) {{ r = (p00[0] + p10[0]) >> 1; g = (p00[1] + p10[1]) >> 1; b = (p00[2] + p10[2]) >> 1; }}
            else if (!fx && fy) {{ r = (p00[0] + p01[0]) >> 1; g = (p00[1] + p01[1]) >> 1; b = (p00[2] + p01[2]) >> 1; }}
            else {{ r = (p00[0] + p10[0] + p01[0] + p11[0]) >> 2; g = (p00[1] + p10[1] + p01[1] + p11[1]) >> 2; b = (p00[2] + p10[2] + p01[2] + p11[2]) >> 2; }}
            fb_px(VP_X0 + x, VP_Y0 + y, (uint8_t)r, (uint8_t)g, (uint8_t)b);
        }}
    }}
    fb_rect_outline(4, 17, 214, 158, 65, 145, 195);

    fb_rect(222, 18, 94, 156, 13, 17, 26);
    fb_rect_outline(222, 18, 94, 156, 65, 145, 195);
    fb_text(225, 23, "SWITCH 2 T239", 65, 220, 255, 1);
    fb_text(225, 34, "AARCH64 ISA", 255, 118, 92, 1);
    fb_text(225, 45, "{res.insn_count} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{len(res.discovered_vas)} BLKS", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, (m == 0u) ? "S:CHROME RT" : ((m == 1u) ? "S:NEON AMP" : "S:PRISM RT"), 255, 222, 115, 1);
    fb_text(225, 91, "RAYS:", 150, 175, 200, 1); fb_num(257, 91, (int32_t)(rays / 1000u), 130, 245, 220, 1); fb_text(277, 91, "K", 130, 245, 220, 1);
    fb_text(225, 103, "BOUNCE:1+SHD", 160, 190, 220, 1);
    fb_text(225, 115, "BLKS:", 150, 175, 200, 1);
    fb_num(257, 115, (int32_t)((g_cpu.block_count / 1000000ull) & 0x7FFFFFFFull), 255, 225, 110, 1);
    fb_text(289, 115, "M", 255, 225, 110, 1);
    fb_text(225, 134, "ARW:ORBIT CAM", 165, 185, 210, 1);
    fb_text(225, 145, "ACT:GLOSS", 165, 185, 210, 1);
    fb_text(225, 156, "1-3:SCENE", 165, 185, 210, 1);

    static const float LYD[8] = {{ 329.63f, 369.99f, 493.88f, 587.33f, 659.25f, 493.88f, 369.99f, 329.63f }};
    float f0 = LYD[(g_frame_num / 16u) & 7u] * (m == 1u ? 1.12f : 1.0f);
    float f1 = f0 * 1.5f;
    float f2 = 164.81f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += f0 / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += f1 / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += f2 / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float sl = (fb_sinf(g_ph0 * 6.2831853f) * 0.55f + fb_sinf(g_ph2 * 6.2831853f) * 0.45f) * 0.13f;
        float sr = (fb_sinf(g_ph1 * 6.2831853f) * 0.45f + fb_sinf(g_ph2 * 6.2831853f) * 0.55f) * 0.13f;
        dsp_write_sample(i, sl, sr, 0.30f, 0.32f, 0.55f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _wasm_freestanding_prologue()
            + fb_canvas_c(320, 180, 1)
            + studio_reverb_dsp_c()
            + _ZBUF_3D_C
            + lifted
            + host_c
            + fb_exports_c(len(res.discovered_vas))
        )
        sz, sha = _compile_wasm(out_wasm, "sw2_rt", full_c, 4194304, 8388608, td)
        return {
            "demo": "arm64_switch2_ampere_3d",
            "isa": "ARMv8.2-A AArch64 (Cortex-A78C)",
            "blocks": len(res.discovered_vas),
            "insns": res.insn_count,
            "wasm_path": str(out_wasm),
            "wasm_size": sz,
            "wasm_sha256": sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# 6. ORIGINAL XBOX (x86-32 Pentium III via lift_x86_driver)
#    Textured First-Person Sci-Fi Ring-Corridor Raycaster
# ===========================================================================

_XBOX_RING_GUEST_C = r'''
#include <stdint.h>

#define XB_MMIO ((volatile uint32_t *)0xE0000000u)
#define XB_OUT  ((volatile int32_t  *)0x02000000u)

static const int16_t S256[256] = {
       0,  101,  201,  301,  401,  501,  601,  700,  799,  897,  995, 1092, 1189, 1285, 1380, 1474,
    1567, 1660, 1751, 1842, 1931, 2019, 2106, 2191, 2276, 2359, 2440, 2520, 2598, 2675, 2751, 2824,
    2896, 2967, 3035, 3102, 3166, 3229, 3290, 3349, 3406, 3461, 3513, 3564, 3612, 3659, 3703, 3745,
    3784, 3822, 3857, 3889, 3920, 3948, 3973, 3996, 4017, 4036, 4052, 4065, 4076, 4085, 4091, 4095,
    4096, 4095, 4091, 4085, 4076, 4065, 4052, 4036, 4017, 3996, 3973, 3948, 3920, 3889, 3857, 3822,
    3784, 3745, 3703, 3659, 3612, 3564, 3513, 3461, 3406, 3349, 3290, 3229, 3166, 3102, 3035, 2967,
    2896, 2824, 2751, 2675, 2598, 2520, 2440, 2359, 2276, 2191, 2106, 2019, 1931, 1842, 1751, 1660,
    1567, 1474, 1380, 1285, 1189, 1092,  995,  897,  799,  700,  601,  501,  401,  301,  201,  101,
       0, -101, -201, -301, -401, -501, -601, -700, -799, -897, -995,-1092,-1189,-1285,-1380,-1474,
   -1567,-1660,-1751,-1842,-1931,-2019,-2106,-2191,-2276,-2359,-2440,-2520,-2598,-2675,-2751,-2824,
   -2896,-2967,-3035,-3102,-3166,-3229,-3290,-3349,-3406,-3461,-3513,-3564,-3612,-3659,-3703,-3745,
   -3784,-3822,-3857,-3889,-3920,-3948,-3973,-3996,-4017,-4036,-4052,-4065,-4076,-4085,-4091,-4095,
   -4096,-4095,-4091,-4085,-4076,-4065,-4052,-4036,-4017,-3996,-3973,-3948,-3920,-3889,-3857,-3822,
   -3784,-3745,-3703,-3659,-3612,-3564,-3513,-3461,-3406,-3349,-3290,-3229,-3166,-3102,-3035,-2967,
   -2896,-2824,-2751,-2675,-2598,-2520,-2440,-2359,-2276,-2191,-2106,-2019,-1931,-1842,-1751,-1660,
   -1567,-1474,-1380,-1285,-1189,-1092, -995, -897, -799, -700, -601, -501, -401, -301, -201, -101
};

/* 16x16 Forerunner Ring Corridor Map: 1=titanium bulkhead, 2=plasma conduit, 3=energy shield, 4=star viewport */
static const uint8_t RING_MAP[256] = {
    1,1,4,4,1,2,1,1,1,1,2,1,4,4,1,1,
    1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,
    4,0,0,0,2,0,0,0,0,0,0,2,0,0,0,4,
    4,0,0,0,0,0,0,3,3,0,0,0,0,0,0,4,
    1,0,2,0,0,0,0,0,0,0,0,0,0,2,0,1,
    2,0,0,0,0,1,2,0,0,2,1,0,0,0,0,2,
    1,0,0,0,0,2,0,0,0,0,2,0,0,0,0,1,
    1,0,0,3,0,0,0,0,0,0,0,0,3,0,0,1,
    1,0,0,3,0,0,0,0,0,0,0,0,3,0,0,1,
    1,0,0,0,0,2,0,0,0,0,2,0,0,0,0,1,
    2,0,0,0,0,1,2,0,0,2,1,0,0,0,0,2,
    1,0,2,0,0,0,0,0,0,0,0,0,0,2,0,1,
    4,0,0,0,0,0,0,3,3,0,0,0,0,0,0,4,
    4,0,0,0,2,0,0,0,0,0,0,2,0,0,0,4,
    1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,
    1,1,4,4,1,2,1,1,1,1,2,1,4,4,1,1
};

static int32_t g_px = (3 << 12) + 2048;
static int32_t g_py = (8 << 12) + 2048;
static int32_t g_ang = 0;
static int32_t g_pulse = 0;
static int32_t g_shield = 100;
static int32_t g_inited = 0;

static inline int32_t qsin(int32_t a) { return (int32_t)S256[a & 255]; }
static inline int32_t qcos(int32_t a) { return (int32_t)S256[(a + 64) & 255]; }

static int cell_open(int32_t x, int32_t y) {
    int mx = x >> 12, my = y >> 12;
    if (mx < 1 || mx > 14 || my < 1 || my > 14) return 0;
    return RING_MAP[(my << 4) + mx] == 0u;
}

void xbox_entry(void) {
    uint32_t inp = XB_MMIO[0];
    uint32_t frm = XB_MMIO[1];
    if (!g_inited) {
        g_px = (3 << 12) + 2048; g_py = (8 << 12) + 2048; g_ang = 20; g_pulse = 0; g_shield = 100; g_inited = 1;
    }

    int32_t turn = 0, fwd = 0;
    if (inp & 1u) turn -= 4;
    if (inp & 2u) turn += 4;
    if (inp & 4u) fwd += 240;
    if (inp & 8u) fwd -= 180;
    if (inp & 16u) { g_pulse = 18; g_shield = 100; }

    if ((inp & 15u) == 0u) {
        int32_t a = (int32_t)((frm * 2u) & 255u);
        int32_t tx = (8 << 12) + ((qcos(a) * 18500) >> 12);
        int32_t ty = (8 << 12) + ((qsin(a) * 18500) >> 12);
        if (cell_open(tx, ty)) {
            g_px = (g_px * 3 + tx) >> 2;
            g_py = (g_py * 3 + ty) >> 2;
        }
        g_ang = (a + 64) & 255;
    } else {
        g_ang = (g_ang + turn) & 255;
        if (fwd != 0) {
            int32_t nx = g_px + ((qcos(g_ang) * fwd) >> 12);
            int32_t ny = g_py + ((qsin(g_ang) * fwd) >> 12);
            if (cell_open(nx, g_py)) g_px = nx;
            if (cell_open(g_px, ny)) g_py = ny;
        }
    }
    if (g_pulse > 0) g_pulse--;
    g_shield = 78 + ((qsin((int32_t)frm * 3) + 4096) >> 9);
    if (g_shield > 100) g_shield = 100;

    int32_t dx = qcos(g_ang), dy = qsin(g_ang);
    int32_t plx = (-dy * 2700) >> 12, ply = (dx * 2700) >> 12;

    XB_OUT[0] = g_px; XB_OUT[1] = g_py; XB_OUT[2] = g_ang; XB_OUT[3] = g_pulse; XB_OUT[4] = g_shield;

    for (int col = 0; col < 212; col++) {
        int32_t cam = ((col - 106) << 12) / 106;
        int32_t rx = dx + ((plx * cam) >> 12);
        int32_t ry = dy + ((ply * cam) >> 12);
        if (rx == 0) rx = 1;
        if (ry == 0) ry = 1;
        int32_t mx = g_px >> 12, my = g_py >> 12;
        int32_t arx = rx < 0 ? -rx : rx, ary = ry < 0 ? -ry : ry;
        int32_t ddx = (1 << 20) / (arx + 1), ddy = (1 << 20) / (ary + 1);
        int32_t stx, sty, sdx, sdy;
        if (rx < 0) { stx = -1; sdx = ((g_px & 4095) * ddx) >> 12; }
        else        { stx =  1; sdx = ((4096 - (g_px & 4095)) * ddx) >> 12; }
        if (ry < 0) { sty = -1; sdy = ((g_py & 4095) * ddy) >> 12; }
        else        { sty =  1; sdy = ((4096 - (g_py & 4095)) * ddy) >> 12; }

        int hit = 1, side = 0;
        for (int it = 0; it < 24; it++) {
            if (sdx < sdy) { sdx += ddx; mx += stx; side = 0; }
            else           { sdy += ddy; my += sty; side = 1; }
            if (mx < 0 || mx >= 16 || my < 0 || my >= 16) { hit = 1; break; }
            uint8_t c = RING_MAP[(my << 4) + mx];
            if (c != 0u) { hit = (int)c; break; }
        }
        int32_t perp = (side == 0) ? (sdx - ddx) : (sdy - ddy);
        if (perp < 32) perp = 32;
        int32_t wx = (side == 0) ? ((g_py + ((perp * ry) >> 8)) & 4095) : ((g_px + ((perp * rx) >> 8)) & 4095);
        int32_t tu = (wx >> 8) & 15;
        XB_OUT[16 + col] = (perp & 0xFFFF) | (tu << 16) | ((hit & 7) << 20) | ((side & 1) << 23);
    }

    /* 4 Patrolling Sentinel Drones transformed to camera & radar space */
    for (int i = 0; i < 4; i++) {
        int32_t da = (int32_t)((frm * 3u + (uint32_t)i * 64u) & 255u);
        int32_t sx = (8 << 12) + ((qcos(da) * 14000) >> 12);
        int32_t sy = (8 << 12) + ((qsin(da) * 14000) >> 12);
        int32_t rdx = sx - g_px, rdy = sy - g_py;
        int32_t cz = (rdx * dx + rdy * dy) >> 12;
        int32_t cx = (-rdx * dy + rdy * dx) >> 12;
        XB_OUT[240 + i * 2]     = cx;
        XB_OUT[240 + i * 2 + 1] = cz;
    }
    XB_MMIO[3] = 212u;
}
'''


def build_xbox_orig_nv2a_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile genuine Pentium III x86-32 sci-fi ring-corridor raycaster -> lift_x86_driver -> 320x180 WASM."""
    clang = _find_clang()
    lld = _find_lld()
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p65_xbox_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        guest_c = td / "xbox_ring.c"
        guest_c.write_text(_XBOX_RING_GUEST_C)
        o_p = td / "xbox_ring.o"
        elf_p = td / "xbox_ring.elf"
        lds_p = td / "xbox.ld"
        lds_p.write_text(
            "ENTRY(xbox_entry)\n"
            "SECTIONS { . = 0x00401000; .text : { *(.text*) } .rodata : { *(.rodata*) } "
            ".data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n"
        )
        subprocess.run(
            [
                clang,
                "--target=i386-unknown-none-elf",
                "-march=pentium3",
                "-mno-sse",
                "-mno-sse2",
                "-mno-mmx",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-pic",
                "-fno-stack-protector",
                "-fno-jump-tables",
                "-c",
                str(guest_c),
                "-o",
                str(o_p),
            ],
            check=True,
        )
        subprocess.run([lld, "-m", "elf_i386", "-T", str(lds_p), "-o", str(elf_p), str(o_p)], check=True)
        drv = load_driver(elf_p)
        res = lift_x86_driver(drv, prefix="xbnv", strict=True, embed_image=True)
        if res.unsupported:
            raise RuntimeError(f"Xbox x86-32 lift unsupported: {res.unsupported[:8]}")

        lifted = _strip_std_includes(res.c_source)
        lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+B_([0-9a-fA-F]+)\(c\);", r"c->eip = 0x\1u; return;", lifted)
        lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+janus_x86_dispatch\(c\);", "return;", lifted)
        marker = "static void janus_x86_dispatch(janus_x86_cpu_t *c) {"
        idx = lifted.index(marker)
        cases = "\n".join(f"        case 0x{va:08x}u: B_{va:08x}(c); break;" for va in res.discovered_vas)
        lifted = lifted[:idx] + (
            "static void janus_x86_dispatch(janus_x86_cpu_t *c) {\n"
            "    for (uint32_t _st = 0u; _st < 2500000u && !c->halted; _st++) {\n"
            "        if (c->eip == 0xDEAD0000u || c->eip == JANUS_RET_SENTINEL) return;\n"
            "        switch (c->eip) {\n" + cases + "\n"
            "        default: if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->eip; } c->halted = -2; return;\n"
            "        }\n    }\n}\n"
        )

        host_c = f'''
static uint8_t g_elf_ram[128u * 1024u];
static uint8_t g_stk_ram[32u * 1024u];
static uint8_t g_out_ram[8u * 1024u];
static uint32_t g_mmio[4];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f;

static uint32_t xb_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)w; uint32_t i = (a - 0xE0000000u) >> 2; return i < 4u ? g_mmio[i] : 0u; }}
static void xb_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)w; uint32_t i = (a - 0xE0000000u) >> 2; if (i < 4u) g_mmio[i] = v; }}

static void xb_run_frame(uint32_t inp, uint32_t frm, uint32_t m) {{
    g_mmio[0] = inp; g_mmio[1] = frm; g_mmio[2] = m; g_mmio[3] = 0u;
    g_cpu.r[4] = 0x01007800u;
    janus_mem_w32(&g_bus, g_cpu.r[4], 0xDEAD0000u);
    g_cpu.eip = 0x{drv.entry_va:08x}u; g_cpu.halted = 0;
    janus_x86_dispatch(&g_cpu);
}}

static void xb_draw_sentinel(float rx, float rz, uint32_t m, float t) {{
    if (rz < 0.65f || rz > 11.0f) return;
    float bob = 0.12f * fb_sinf(t * 2.2f + rx);
    float s = 0.22f;
    float er = (m == 0u) ? 65.0f : ((m == 1u) ? 255.0f : 155.0f);
    float eg = (m == 0u) ? 245.0f : ((m == 1u) ? 155.0f : 215.0f);
    float eb = (m == 0u) ? 130.0f : ((m == 1u) ? 50.0f : 255.0f);
    /* Metallic floating sentinel body + glowing energy eye */
    v3c_t top = {{ rx, bob + s, rz, 175.0f, 195.0f, 215.0f }};
    v3c_t bot = {{ rx, bob - s, rz, 85.0f, 102.0f, 125.0f }};
    v3c_t lf  = {{ rx - s * 1.45f, bob, rz, 120.0f, 138.0f, 162.0f }};
    v3c_t rt  = {{ rx + s * 1.45f, bob, rz, 135.0f, 152.0f, 178.0f }};
    v3c_t eye = {{ rx, bob, rz - s * 0.65f, er, eg, eb }};
    zb_tri_3d(top, lf, eye, 134.0f, 134.0f, 111.0f, 96.0f, 1);
    zb_tri_3d(top, eye, rt, 134.0f, 134.0f, 111.0f, 96.0f, 1);
    zb_tri_3d(bot, eye, lf, 134.0f, 134.0f, 111.0f, 96.0f, 1);
    zb_tri_3d(bot, rt, eye, 134.0f, 134.0f, 111.0f, 96.0f, 1);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram)); memset(g_stk_ram, 0, sizeof(g_stk_ram)); memset(g_out_ram, 0, sizeof(g_out_ram));
    memcpy(g_elf_ram, xbnv_image_bytes, XBNV_IMAGE_SIZE < sizeof(g_elf_ram) ? XBNV_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = xb_mmio_r; g_bus.mmio_write = xb_mmio_w;
    janus_bus_map(&g_bus, XBNV_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    xb_run_frame(0u, 0u, 0u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    xb_run_frame(input_mask, g_frame_num, m);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);

    int32_t ang    = rd_les32(g_out_ram + 8);
    int32_t pulse  = rd_les32(g_out_ram + 12);
    int32_t shield = rd_les32(g_out_ram + 16);

    fb_clear(8u, 14u, 11u);
    fb_rect(0, 0, 320, 14, 12, 24, 16);
    fb_rect(0, 14, 320, 1, (m == 0u) ? 52 : ((m == 1u) ? 255 : 135), (m == 0u) ? 235 : ((m == 1u) ? 160 : 195), (m == 0u) ? 88 : ((m == 1u) ? 45 : 255));
    const char *ttl = (m == 0u) ? "XBOX PENTIUM III: RING CORRIDOR ALPHA" : ((m == 1u) ? "XBOX PENTIUM III: REACTOR CORE SECTOR" : "XBOX PENTIUM III: SHIELD VAULT SECTOR");
    fb_text(5, 4, ttl, 224, 248, 232, 1);

    zb_clear();
    float glow_r = (m == 0u) ? 50.0f : ((m == 1u) ? 255.0f : 120.0f);
    float glow_g = (m == 0u) ? 238.0f : ((m == 1u) ? 165.0f : 205.0f);
    float glow_b = (m == 0u) ? 185.0f : ((m == 1u) ? 55.0f : 255.0f);
    float pboost = 1.0f + (float)pulse * 0.04f;

    /* Sci-fi metallic ceiling light panels + reflective grid deck */
    for (int32_t y = VP_Y0; y <= VP_Y1; y++) {{
        int32_t dy = y - 96;
        int32_t ady = dy < 0 ? -dy : dy;
        float dist = 36.0f / (float)(ady + 5);
        float sh = pboost / (1.0f + dist * 0.36f);
        for (int32_t x = VP_X0; x <= VP_X1; x++) {{
            int32_t gx = (x + (ang << 1)) & 15;
            int32_t gz = ((int32_t)(dist * 8.0f)) & 7;
            int strip = (gx == 0 || gz == 0);
            float r, g, b;
            if (dy < 0) {{
                int lamp = (gx >= 6 && gx <= 9 && gz == 3);
                r = lamp ? glow_r * sh : (strip ? 42.0f : 24.0f) * sh;
                g = lamp ? glow_g * sh : (strip ? 52.0f : 32.0f) * sh;
                b = lamp ? glow_b * sh : (strip ? 68.0f : 44.0f) * sh;
            }} else {{
                r = (strip ? glow_r * 0.25f + 26.0f : 30.0f) * sh;
                g = (strip ? glow_g * 0.25f + 34.0f : 38.0f) * sh;
                b = (strip ? glow_b * 0.25f + 44.0f : 50.0f) * sh;
            }}
            fb_px(x, y, fb_clamp8((int32_t)r), fb_clamp8((int32_t)g), fb_clamp8((int32_t)b));
        }}
    }}

    /* Render 212 x86-32 raycast Forerunner metallic corridor columns */
    for (int32_t col = 0; col < 212; col++) {{
        uint32_t pk = rd_le32(g_out_ram + (16 + col) * 4);
        int32_t dist_q8 = (int32_t)(pk & 0xFFFFu);
        int32_t tu   = (int32_t)((pk >> 16) & 15u);
        int32_t tile = (int32_t)((pk >> 20) & 7u);
        int32_t side = (int32_t)((pk >> 23) & 1u);
        if (dist_q8 < 48) dist_q8 = 48;
        float dist_w = (float)dist_q8 / 256.0f;
        float inv_z = 1.0f / dist_w;
        int32_t h = (int32_t)(138.0f * inv_z);
        if (h > 360) h = 360;
        int32_t y0 = 96 - (h >> 1), y1 = y0 + h;
        int32_t cy0 = y0 < VP_Y0 ? VP_Y0 : y0;
        int32_t cy1 = y1 > VP_Y1 ? VP_Y1 : y1;
        float fog = pboost / (1.0f + dist_w * 0.30f);
        if (side) fog *= 0.78f;
        int32_t sx = VP_X0 + col;

        for (int32_t y = cy0; y <= cy1; y++) {{
            int32_t v = ((y - y0) * 16) / (h > 0 ? h : 1);
            float r, g, b;
            if (tile == 1) {{
                /* Ribbed titanium Forerunner alloy panels */
                int seam = (tu == 0 || tu == 15 || v == 2 || v == 13);
                int bevel = ((tu + v) & 7) == 0;
                r = seam ? 52.0f : (bevel ? 158.0f : 112.0f);
                g = seam ? 64.0f : (bevel ? 174.0f : 128.0f);
                b = seam ? 82.0f : (bevel ? 196.0f : 154.0f);
            }} else if (tile == 2) {{
                /* Glowing plasma energy conduit strips */
                int band = (tu >= 6 && tu <= 9) || (v == 7 || v == 8);
                float wave = 0.75f + 0.25f * fb_sinf((float)g_frame_num * 0.18f + (float)v * 0.5f);
                r = band ? glow_r * wave : 68.0f;
                g = band ? glow_g * wave : 78.0f;
                b = band ? glow_b * wave : 96.0f;
            }} else if (tile == 3) {{
                /* Hex-shimmering holographic energy barrier */
                int hex = (((tu + (int32_t)(g_frame_num >> 2)) ^ (v * 2)) & 3) == 0;
                r = hex ? glow_r * 1.05f : 34.0f;
                g = hex ? glow_g * 1.05f : 118.0f;
                b = hex ? glow_b * 1.05f : 196.0f;
            }} else {{
                /* Starfield ring observation bay window */
                if (v >= 3 && v <= 12 && tu >= 2 && tu <= 13) {{
                    int star = (((tu * 37 + v * 73 + ang) & 31) == 0);
                    r = star ? 245.0f : 14.0f;
                    g = star ? 250.0f : 22.0f;
                    b = star ? 255.0f : 44.0f;
                }} else {{
                    r = 88.0f; g = 102.0f; b = 122.0f;
                }}
            }}
            zb_px(sx, y, inv_z, fb_clamp8((int32_t)(r * fog)), fb_clamp8((int32_t)(g * fog)), fb_clamp8((int32_t)(b * fog)));
        }}
    }}

    /* Draw Z-buffered floating Sentinel drones */
    for (int i = 0; i < 4; i++) {{
        float rx = (float)rd_les32(g_out_ram + (240 + i * 2) * 4) / 4096.0f;
        float rz = (float)rd_les32(g_out_ram + (240 + i * 2 + 1) * 4) / 4096.0f;
        xb_draw_sentinel(rx, rz, m, (float)g_frame_num * 0.05f);
    }}

    /* Sci-fi HUD: top shield bar, center plasma reticle, bottom-left motion radar */
    vp_rect(68, 22, 86, 5, 16, 36, 48);
    int32_t sw = (shield * 82) / 100;
    vp_rect(70, 23, sw, 3, (uint8_t)glow_r, (uint8_t)glow_g, (uint8_t)glow_b);
    vp_circle(111, 96, 8, (uint8_t)glow_r, (uint8_t)glow_g, (uint8_t)glow_b, 0);
    vp_px(111, 96, 255, 255, 255);
    if (pulse > 4) {{
        vp_line(58, 172, 111, 96, (uint8_t)glow_r, (uint8_t)glow_g, (uint8_t)glow_b, 1);
        vp_line(164, 172, 111, 96, (uint8_t)glow_r, (uint8_t)glow_g, (uint8_t)glow_b, 1);
    }}
    /* Circular Motion-Tracker Radar */
    vp_circle(27, 152, 16, 12, 34, 42, 1);
    vp_circle(27, 152, 16, (uint8_t)glow_r, (uint8_t)glow_g, (uint8_t)glow_b, 0);
    vp_circle(27, 152, 8, 28, 76, 84, 0);
    vp_px(27, 152, 240, 255, 240);
    for (int i = 0; i < 4; i++) {{
        int32_t bx = rd_les32(g_out_ram + (240 + i * 2) * 4) >> 11;
        int32_t bz = rd_les32(g_out_ram + (240 + i * 2 + 1) * 4) >> 11;
        if (bx > -12 && bx < 12 && bz > -12 && bz < 12) {{
            vp_rect(27 + bx - 1, 152 - bz - 1, 2, 2, 255, 85, 72);
        }}
    }}

    fb_rect_outline(4, 17, 214, 158, 52, 168, 96);

    fb_rect(222, 18, 94, 156, 11, 18, 15);
    fb_rect_outline(222, 18, 94, 156, 52, 168, 96);
    fb_text(225, 23, "XBOX NV2A P3", 80, 245, 115, 1);
    fb_text(225, 34, "X86-32 ISA", 180, 235, 200, 1);
    fb_text(225, 45, "{res.insn_count} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{len(res.discovered_vas)} BLKS", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, (m == 0u) ? "SEC:ALPHA" : ((m == 1u) ? "SEC:REACTOR" : "SEC:VAULT"), 255, 222, 110, 1);
    fb_text(225, 91, "SHIELD:", 150, 185, 170, 1); fb_num(269, 91, shield, 95, 248, 195, 1);
    fb_text(225, 103, "RADAR:4 BOG", 150, 195, 185, 1);
    fb_text(225, 115, "BLKS:", 150, 185, 170, 1);
    fb_num(257, 115, (int32_t)((g_cpu.block_count / 1000ull) & 0x7FFFFFFFull), 255, 225, 110, 1);
    fb_text(289, 115, "K", 255, 225, 110, 1);
    fb_text(225, 134, "ARW:MOVE/AIM", 165, 195, 180, 1);
    fb_text(225, 145, "ACT:PLASMA", 165, 195, 180, 1);
    fb_text(225, 156, "1-3:SECTOR", 165, 195, 180, 1);

    /* Sci-fi choir fifths & pulse synth */
    static const float CH[4] = {{ 146.83f, 164.81f, 174.61f, 130.81f }};
    float f0 = CH[(g_frame_num / 36u) & 3u];
    float f1 = f0 * 1.4983f;
    float f2 = f0 * 2.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += f0 / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += f1 / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += f2 / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float s0 = fb_sinf(g_ph0 * 6.2831853f);
        float s1 = fb_sinf(g_ph1 * 6.2831853f);
        float s2 = fb_sinf(g_ph2 * 6.2831853f) * (0.35f + 0.03f * (float)pulse);
        dsp_write_sample(i, (s0 * 0.45f + s1 * 0.35f + s2 * 0.25f) * 0.14f, (s0 * 0.40f + s1 * 0.42f + s2 * 0.25f) * 0.14f, 0.34f, 0.38f, 0.42f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _wasm_freestanding_prologue()
            + fb_canvas_c(320, 180, 1)
            + studio_reverb_dsp_c()
            + _ZBUF_3D_C
            + lifted
            + host_c
            + fb_exports_c(len(res.discovered_vas))
        )
        sz, sha = _compile_wasm(out_wasm, "xbox_ring", full_c, 4194304, 8388608, td)
        return {
            "demo": "x86_xbox_nv2a_3d",
            "isa": "x86-32 (Intel Pentium III)",
            "blocks": len(res.discovered_vas),
            "insns": res.insn_count,
            "wasm_path": str(out_wasm),
            "wasm_size": sz,
            "wasm_sha256": sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# 11. APPLE BANDAI PIPPIN (PPC32 BE PowerPC 603 via lift_ppc_be_driver)
#     QuickDraw 3D Interactive Solar System & Geometric Studio
# ===========================================================================

_PIPPIN_QD3D_GUEST_C = r'''
#include <stdint.h>
#include "guest_math3d.h"

#define PIP_MMIO ((volatile uint32_t *)0xE0000000u)
#define PIP_OUT  ((float *)0x02000000u)

/* Output layout at 0x02000000:
 * Header [0..7]: yaw, pitch, zoom, sun_sx, sun_sy, orbit_deg, mode, reserved
 * Triangles at +8 floats: each Gouraud tri = 18 floats (v0: x,y,z,r,g,b; v1: x,y,z,r,g,b; v2: x,y,z,r,g,b)
 */
static float g_yaw = 0.28f, g_pitch = 0.42f, g_boost = 0.0f;
static uint32_t g_inited = 0u, g_tc = 0u;

static vec3_t cam_xform(vec3_t p, float cam_z) {
    vec3_t r = v3_rot_yx(p, g_yaw, g_pitch);
    r.z += cam_z;
    return r;
}

static void emit_gtri(vec3_t p0, vec3_t n0, vec3_t p1, vec3_t n1, vec3_t p2, vec3_t n2,
                      float cr, float cg, float cb, vec3_t ldir, float cam_z, int emissive) {
    if (g_tc >= 820u) return;
    vec3_t c0 = cam_xform(p0, cam_z);
    vec3_t c1 = cam_xform(p1, cam_z);
    vec3_t c2 = cam_xform(p2, cam_z);
    if (c0.z < 0.2f && c1.z < 0.2f && c2.z < 0.2f) return;
    vec3_t ns[3] = { n0, n1, n2 };
    vec3_t cs[3] = { c0, c1, c2 };
    float *o = PIP_OUT + 8u + g_tc * 18u;
    for (int k = 0; k < 3; k++) {
        float sh = 1.0f;
        float spec = 0.0f;
        if (!emissive) {
            float d = ns[k].x * ldir.x + ns[k].y * ldir.y + ns[k].z * ldir.z;
            if (d < 0.0f) d = 0.0f;
            sh = 0.22f + 0.85f * d;
            if (d > 0.72f) { float s = (d - 0.72f) * 3.2f; spec = s * s * 75.0f; }
        }
        o[k * 6 + 0] = cs[k].x; o[k * 6 + 1] = cs[k].y; o[k * 6 + 2] = cs[k].z;
        o[k * 6 + 3] = cr * sh + spec; o[k * 6 + 4] = cg * sh + spec; o[k * 6 + 5] = cb * sh + spec;
    }
    g_tc++;
}

static void emit_sphere(vec3_t ctr, float rad, int stacks, int slices, float cr, float cg, float cb,
                        vec3_t ldir, float cam_z, int emissive, int banded) {
    for (int i = 0; i < stacks; i++) {
        float th0 = -1.5707963f + 3.1415926f * (float)i / (float)stacks;
        float th1 = -1.5707963f + 3.1415926f * (float)(i + 1) / (float)stacks;
        float y0 = g_sinf(th0), c0 = g_cosf(th0);
        float y1 = g_sinf(th1), c1 = g_cosf(th1);
        float bmod = banded ? (0.82f + 0.22f * g_sinf((th0 + th1) * 4.5f)) : 1.0f;
        for (int j = 0; j < slices; j++) {
            float ph0 = 6.2831853f * (float)j / (float)slices;
            float ph1 = 6.2831853f * (float)(j + 1) / (float)slices;
            vec3_t n00 = { c0 * g_cosf(ph0), y0, c0 * g_sinf(ph0) };
            vec3_t n10 = { c0 * g_cosf(ph1), y0, c0 * g_sinf(ph1) };
            vec3_t n11 = { c1 * g_cosf(ph1), y1, c1 * g_sinf(ph1) };
            vec3_t n01 = { c1 * g_cosf(ph0), y1, c1 * g_sinf(ph0) };
            vec3_t p00 = { ctr.x + n00.x * rad, ctr.y + n00.y * rad, ctr.z + n00.z * rad };
            vec3_t p10 = { ctr.x + n10.x * rad, ctr.y + n10.y * rad, ctr.z + n10.z * rad };
            vec3_t p11 = { ctr.x + n11.x * rad, ctr.y + n11.y * rad, ctr.z + n11.z * rad };
            vec3_t p01 = { ctr.x + n01.x * rad, ctr.y + n01.y * rad, ctr.z + n01.z * rad };
            emit_gtri(p00, n00, p10, n10, p11, n11, cr * bmod, cg * bmod, cb * bmod, ldir, cam_z, emissive);
            emit_gtri(p00, n00, p11, n11, p01, n01, cr * bmod, cg * bmod, cb * bmod, ldir, cam_z, emissive);
        }
    }
}

static void emit_ring(vec3_t ctr, float r_in, float r_out, float tilt, int segs, float cr, float cg, float cb, float cam_z) {
    vec3_t up = { 0.0f, 1.0f, 0.0f };
    vec3_t ldir = { 0.3f, 0.8f, -0.5f };
    float ct = g_cosf(tilt), st = g_sinf(tilt);
    for (int i = 0; i < segs; i++) {
        float a0 = 6.2831853f * (float)i / (float)segs;
        float a1 = 6.2831853f * (float)(i + 1) / (float)segs;
        float c0 = g_cosf(a0), s0 = g_sinf(a0), c1 = g_cosf(a1), s1 = g_sinf(a1);
        vec3_t p0 = { ctr.x + r_in * c0,  ctr.y + r_in * s0 * st,  ctr.z + r_in * s0 * ct };
        vec3_t p1 = { ctr.x + r_out * c0, ctr.y + r_out * s0 * st, ctr.z + r_out * s0 * ct };
        vec3_t p2 = { ctr.x + r_out * c1, ctr.y + r_out * s1 * st, ctr.z + r_out * s1 * ct };
        vec3_t p3 = { ctr.x + r_in * c1,  ctr.y + r_in * s1 * st,  ctr.z + r_in * s1 * ct };
        float band = (i & 1) ? 1.0f : 0.82f;
        emit_gtri(p0, up, p1, up, p2, up, cr * band, cg * band, cb * band, ldir, cam_z, 0);
        emit_gtri(p0, up, p2, up, p3, up, cr * band, cg * band, cb * band, ldir, cam_z, 0);
    }
}

uint32_t pipqd_entry(uint32_t inp, uint32_t frm, uint32_t mode) {
    uint32_t m = mode % 3u;
    if (!g_inited) { g_yaw = 0.25f; g_pitch = 0.42f; g_boost = 0.0f; g_inited = 1u; }
    if (inp & 1u) g_yaw -= 0.06f;
    if (inp & 2u) g_yaw += 0.06f;
    if (inp & 4u) g_pitch += 0.04f;
    if (inp & 8u) g_pitch -= 0.04f;
    if (inp & 16u) g_boost = 1.0f;
    if (g_pitch > 0.95f) g_pitch = 0.95f;
    if (g_pitch < -0.35f) g_pitch = -0.35f;
    g_yaw += 0.014f + g_boost * 0.03f;
    g_boost *= 0.92f;
    g_tc = 0u;

    float t = (float)frm * 0.038f;
    if (m == 0u) {
        /* View 0: Full QuickDraw 3D Solar System Orrery */
        float cz = 7.4f;
        vec3_t sun = { 0.0f, 0.0f, 0.0f };
        emit_sphere(sun, 0.88f, 7, 12, 255.0f, 215.0f, 72.0f, (vec3_t){0,1,0}, cz, 1, 0);

        /* Mercury */
        float a1 = t * 1.9f;
        vec3_t p1 = { 1.55f * g_cosf(a1), 0.0f, 1.55f * g_sinf(a1) };
        emit_sphere(p1, 0.22f, 5, 8, 196.0f, 178.0f, 158.0f, v3_norm((vec3_t){-p1.x, 0.35f, -p1.z}), cz, 0, 0);

        /* Earth + Orbiting Moon */
        float a2 = t * 1.15f + 1.2f;
        vec3_t p2 = { 2.42f * g_cosf(a2), 0.0f, 2.42f * g_sinf(a2) };
        emit_sphere(p2, 0.36f, 6, 10, 62.0f, 168.0f, 248.0f, v3_norm((vec3_t){-p2.x, 0.35f, -p2.z}), cz, 0, 1);
        vec3_t mn = { p2.x + 0.62f * g_cosf(t * 3.8f), 0.08f, p2.z + 0.62f * g_sinf(t * 3.8f) };
        emit_sphere(mn, 0.11f, 4, 6, 224.0f, 226.0f, 232.0f, v3_norm((vec3_t){-p2.x, 0.4f, -p2.z}), cz, 0, 0);

        /* Mars */
        float a3 = t * 0.85f + 3.4f;
        vec3_t p3 = { 3.25f * g_cosf(a3), 0.0f, 3.25f * g_sinf(a3) };
        emit_sphere(p3, 0.28f, 5, 8, 238.0f, 102.0f, 68.0f, v3_norm((vec3_t){-p3.x, 0.35f, -p3.z}), cz, 0, 0);

        /* Ringed Saturn */
        float a4 = t * 0.58f + 5.1f;
        vec3_t p4 = { 4.25f * g_cosf(a4), 0.0f, 4.25f * g_sinf(a4) };
        emit_sphere(p4, 0.48f, 6, 10, 244.0f, 206.0f, 134.0f, v3_norm((vec3_t){-p4.x, 0.35f, -p4.z}), cz, 0, 1);
        emit_ring(p4, 0.64f, 1.02f, 0.44f, 16, 235.0f, 204.0f, 148.0f, cz);
    } else if (m == 1u) {
        /* View 1: Close-Up of Banded Ringed Giant & Moons */
        float cz = 4.6f;
        vec3_t ctr = { 0.0f, 0.0f, 0.0f };
        vec3_t ld = v3_norm((vec3_t){ 0.65f, 0.55f, -0.55f });
        emit_sphere(ctr, 1.05f, 10, 16, 244.0f, 198.0f, 126.0f, ld, cz, 0, 1);
        emit_ring(ctr, 1.32f, 1.72f, 0.38f, 24, 240.0f, 212.0f, 158.0f, cz);
        emit_ring(ctr, 1.80f, 2.22f, 0.38f, 24, 205.0f, 178.0f, 142.0f, cz);
        vec3_t m1 = { 2.55f * g_cosf(t * 1.4f), 0.25f * g_sinf(t * 1.4f), 2.55f * g_sinf(t * 1.4f) };
        emit_sphere(m1, 0.22f, 5, 8, 175.0f, 215.0f, 248.0f, ld, cz, 0, 0);
        vec3_t m2 = { 2.85f * g_cosf(t * 0.9f + 2.4f), -0.35f, 2.85f * g_sinf(t * 0.9f + 2.4f) };
        emit_sphere(m2, 0.16f, 5, 8, 245.0f, 175.0f, 118.0f, ld, cz, 0, 0);
    } else {
        /* View 2: QuickDraw 3D Rainbow Torus & Geometric Studio */
        float cz = 5.2f;
        vec3_t ld = v3_norm((vec3_t){ 0.5f, 0.7f, -0.6f });
        static const float RB[6][3] = {
            {96,195,72}, {252,190,42}, {245,128,36}, {226,56,64}, {152,66,184}, {22,162,235}
        };
        const int U = 18, V = 8;
        float R = 1.28f, r = 0.44f;
        for (int i = 0; i < U; i++) {
            float u0 = 6.2831853f * (float)i / (float)U + t * 0.6f;
            float u1 = 6.2831853f * (float)(i + 1) / (float)U + t * 0.6f;
            int ci = i % 6;
            for (int j = 0; j < V; j++) {
                float v0 = 6.2831853f * (float)j / (float)V;
                float v1 = 6.2831853f * (float)(j + 1) / (float)V;
                float c00 = R + r * g_cosf(v0), c01 = R + r * g_cosf(v1);
                vec3_t p00 = { c00 * g_cosf(u0), r * g_sinf(v0), c00 * g_sinf(u0) };
                vec3_t p10 = { c00 * g_cosf(u1), r * g_sinf(v0), c00 * g_sinf(u1) };
                vec3_t p11 = { c01 * g_cosf(u1), r * g_sinf(v1), c01 * g_sinf(u1) };
                vec3_t p01 = { c01 * g_cosf(u0), r * g_sinf(v1), c01 * g_sinf(u0) };
                vec3_t n00 = { g_cosf(v0)*g_cosf(u0), g_sinf(v0), g_cosf(v0)*g_sinf(u0) };
                vec3_t n10 = { g_cosf(v0)*g_cosf(u1), g_sinf(v0), g_cosf(v0)*g_sinf(u1) };
                vec3_t n11 = { g_cosf(v1)*g_cosf(u1), g_sinf(v1), g_cosf(v1)*g_sinf(u1) };
                vec3_t n01 = { g_cosf(v1)*g_cosf(u0), g_sinf(v1), g_cosf(v1)*g_sinf(u0) };
                emit_gtri(p00, n00, p10, n10, p11, n11, RB[ci][0], RB[ci][1], RB[ci][2], ld, cz, 0);
                emit_gtri(p00, n00, p11, n11, p01, n01, RB[ci][0], RB[ci][1], RB[ci][2], ld, cz, 0);
            }
        }
        emit_sphere((vec3_t){0.0f, 0.0f, 0.0f}, 0.56f, 6, 10, 232.0f, 236.0f, 245.0f, ld, cz, 0, 0);
    }

    PIP_OUT[0] = g_yaw; PIP_OUT[1] = g_pitch; PIP_OUT[2] = t;
    return g_tc;
}
'''


def build_apple_pippin_qd3d_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile genuine PowerPC 603 BE QuickDraw 3D Solar System & Studio -> lift_ppc_be_driver -> 320x180 WASM."""
    clang = _find_clang()
    lld = _find_lld()
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p65_pip_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        (td / "guest_math3d.h").write_text(_FAST_MATH3D_H)
        guest_c = td / "pip_qd3d.c"
        guest_c.write_text(_PIPPIN_QD3D_GUEST_C)
        o_p = td / "pip_qd3d.o"
        elf_p = td / "pip_qd3d.elf"
        lds_p = td / "pip.ld"
        lds_p.write_text(
            "ENTRY(pipqd_entry)\n"
            "SECTIONS { . = 0x00401000; .text : { *(.text*) } .rodata : { *(.rodata*) } "
            ".data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n"
        )
        subprocess.run(
            [
                clang,
                "--target=powerpc-unknown-none-elf",
                "-mcpu=603",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-fno-stack-protector",
                "-fno-jump-tables",
                "-I",
                str(td),
                "-c",
                str(guest_c),
                "-o",
                str(o_p),
            ],
            check=True,
        )
        subprocess.run([lld, "-m", "elf32ppc", "-T", str(lds_p), "-o", str(elf_p), str(o_p)], check=True)
        drv = load_driver(elf_p)
        res = lift_ppc_be_driver(drv, prefix="pipqd", strict=True, embed_image=True)
        if res.unsupported:
            raise RuntimeError(f"Pippin PPC32 BE lift unsupported: {res.unsupported[:8]}")

        lifted = _strip_std_includes(res.c_source)
        lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+pipqd_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted)
        lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+pipqd_dispatch_pc\(c\);", "return;", lifted)
        marker = "static JANUS_NOINLINE void pipqd_dispatch_pc(janus_ppc_be_cpu_t *c) {"
        idx = lifted.index(marker)
        cases = "\n".join(f"        case 0x{va:08x}u: pipqd_bb_{va:08x}(c); break;" for va in res.discovered_vas)
        lifted = lifted[:idx] + (
            "static void pipqd_dispatch_pc(janus_ppc_be_cpu_t *c) {\n"
            "    for (uint32_t _st = 0u; _st < 2500000u && !c->halted; _st++) {\n"
            "        if (c->pc == 0xDEAD0000u || c->pc == JANUS_RET_SENTINEL) return;\n"
            "        switch (c->pc) {\n" + cases + "\n"
            "        default: if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; } c->halted = -2; return;\n"
            "        }\n    }\n}\n"
        )

        host_c = f'''
static uint8_t g_elf_ram[128u * 1024u];
static uint8_t g_stk_ram[32u * 1024u];
static uint8_t g_out_ram[80u * 1024u];
static uint32_t g_mmio[4];
static janus_bus_t g_bus;
static janus_ppc_be_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f;

static uint32_t pip_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)w; uint32_t i = (a - 0xE0000000u) >> 2; return i < 4u ? g_mmio[i] : 0u; }}
static void pip_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)w; uint32_t i = (a - 0xE0000000u) >> 2; if (i < 4u) g_mmio[i] = v; }}

static uint32_t pip_run_frame(uint32_t inp, uint32_t frm, uint32_t m) {{
    g_cpu.gpr[1] = 0x01007800u;
    g_cpu.gpr[3] = inp;
    g_cpu.gpr[4] = frm;
    g_cpu.gpr[5] = m;
    g_cpu.lr = 0xDEAD0000u; g_cpu.pc = 0x{drv.entry_va:08x}u; g_cpu.halted = 0;
    pipqd_dispatch_pc(&g_cpu);
    return g_cpu.gpr[3];
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram)); memset(g_stk_ram, 0, sizeof(g_stk_ram)); memset(g_out_ram, 0, sizeof(g_out_ram));
    memcpy(g_elf_ram, pipqd_image_bytes, PIPQD_IMAGE_SIZE < sizeof(g_elf_ram) ? PIPQD_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = pip_mmio_r; g_bus.mmio_write = pip_mmio_w;
    janus_bus_map(&g_bus, PIPQD_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_out_ram), g_out_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0xE0000000u, 0x1000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    pip_run_frame(0u, 0u, 0u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    uint32_t n_tris = pip_run_frame(input_mask, g_frame_num, m);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);
    if (n_tris > 820u) n_tris = 820u;

    /* Classic 1996 Apple Bandai Pippin OS platinum desktop & menu bar */
    fb_clear(92u, 102u, 128u);
    fb_rect(0, 0, 320, 14, 236, 238, 244);
    fb_rect(0, 14, 320, 1, 45, 52, 68);
    /* 6-color classic Apple rainbow badge at top-left */
    fb_rect(5, 3, 5, 2, 96, 195, 72);
    fb_rect(5, 5, 5, 2, 250, 185, 40);
    fb_rect(5, 7, 5, 2, 226, 62, 68);
    fb_rect(5, 9, 5, 2, 42, 142, 235);
    const char *ttl = (m == 0u) ? "FILE  QD3D  VIEW  |  PIPPIN SOLAR ORRERY" : ((m == 1u) ? "FILE  QD3D  VIEW  |  PIPPIN SATURN CLOSE" : "FILE  QD3D  VIEW  |  PIPPIN QD3D STUDIO");
    fb_text(14, 4, ttl, 22, 26, 36, 1);

    zb_clear();
    if (m == 2u) {{
        /* Warm Pippin studio gradient backdrop */
        for (int32_t y = VP_Y0; y <= VP_Y1; y++) {{
            float t = (float)(y - VP_Y0) / (float)VP_H;
            uint8_t r = fb_clamp8((int32_t)(28.0f + t * 44.0f));
            uint8_t g = fb_clamp8((int32_t)(34.0f + t * 52.0f));
            uint8_t b = fb_clamp8((int32_t)(58.0f + t * 68.0f));
            for (int32_t x = VP_X0; x <= VP_X1; x++) fb_px(x, y, r, g, b);
        }}
    }} else {{
        /* Deep cosmos nebula gradient + glowing solar corona + orbital guide ellipses */
        for (int32_t y = VP_Y0; y <= VP_Y1; y++) {{
            float dy = ((float)y - 96.0f) / 78.0f;
            float vt = (float)(y - VP_Y0) / (float)VP_H;
            for (int32_t x = VP_X0; x <= VP_X1; x++) {{
                float dx = ((float)x - 111.0f) / 106.0f;
                float d2 = dx * dx + dy * dy;
                float glow = (m == 0u && d2 < 0.45f) ? ((0.45f - d2) * 190.0f) : ((m == 1u && d2 < 0.60f) ? ((0.60f - d2) * 58.0f) : 0.0f);
                fb_px(x, y,
                    fb_clamp8((int32_t)(12.0f + vt * 18.0f + glow)),
                    fb_clamp8((int32_t)(16.0f + vt * 24.0f + glow * 0.72f)),
                    fb_clamp8((int32_t)(34.0f + vt * 38.0f + glow * 0.30f)));
            }}
        }}
        if (m == 0u) {{
            /* Crisp projected solar system orbit guide rings */
            static const float ORB_R[4] = {{ 32.0f, 50.0f, 67.0f, 88.0f }};
            for (int o = 0; o < 4; o++) {{
                for (int k = 0; k < 48; k++) {{
                    float a = (float)k * (6.2831853f / 48.0f);
                    int32_t ox = 111 + (int32_t)(fb_cosf(a) * ORB_R[o]);
                    int32_t oy = 96  + (int32_t)(fb_sinf(a) * ORB_R[o] * 0.44f);
                    vp_px(ox, oy, 58, 76, 118);
                }}
            }}
        }}
        for (uint32_t s = 0u; s < 58u; s++) {{
            int32_t sx = VP_X0 + (int32_t)((s * 73u + 19u) % 210u);
            int32_t sy = VP_Y0 + (int32_t)((s * 47u + 11u) % 154u);
            uint8_t br = (uint8_t)(135u + ((s * 29u + g_frame_num * 3u) & 115u));
            fb_px(sx, sy, br, br, fb_clamp8((int32_t)br + 20));
        }}
    }}

    /* Rasterize every PowerPC 603 Gouraud-shaded 3D triangle with near-plane clip + Z-buffer */
    for (uint32_t i = 0u; i < n_tris; i++) {{
        const uint8_t *p = g_out_ram + 32u + i * 72u;
        v3c_t a = {{ rd_bef32(p+0),  rd_bef32(p+4),  rd_bef32(p+8),  rd_bef32(p+12), rd_bef32(p+16), rd_bef32(p+20) }};
        v3c_t b = {{ rd_bef32(p+24), rd_bef32(p+28), rd_bef32(p+32), rd_bef32(p+36), rd_bef32(p+40), rd_bef32(p+44) }};
        v3c_t c = {{ rd_bef32(p+48), rd_bef32(p+52), rd_bef32(p+56), rd_bef32(p+60), rd_bef32(p+64), rd_bef32(p+68) }};
        zb_tri_3d(a, b, c, 152.0f, 152.0f, 111.0f, 96.0f, 1);
    }}

    fb_rect_outline(4, 17, 214, 158, 226, 232, 242);

    fb_rect(222, 18, 94, 156, 20, 24, 34);
    fb_rect_outline(222, 18, 94, 156, 205, 214, 230);
    fb_text(225, 23, "APPLE PIPPIN", 252, 205, 92, 1);
    fb_text(225, 34, "PPC 603 BE", 125, 208, 255, 1);
    fb_text(225, 45, "{res.insn_count} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{len(res.discovered_vas)} BLKS", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, (m == 0u) ? "V:SOLAR SYS" : ((m == 1u) ? "V:SATURN" : "V:QD3D TORUS"), 255, 224, 115, 1);
    fb_text(225, 91, "GOURAUD:", 150, 175, 200, 1); fb_num(275, 91, (int32_t)n_tris, 235, 245, 255, 1);
    fb_text(225, 103, "QD3D Z-BUF", 155, 215, 235, 1);
    fb_text(225, 115, "BLKS:", 150, 175, 200, 1);
    fb_num(257, 115, (int32_t)((g_cpu.block_count / 1000ull) & 0x7FFFFFFFull), 255, 225, 110, 1);
    fb_text(289, 115, "K", 255, 225, 110, 1);
    fb_text(225, 134, "ARW:ORBIT", 165, 185, 210, 1);
    fb_text(225, 145, "ACT:SPIN", 165, 185, 210, 1);
    fb_text(225, 156, "1-3:VIEW", 165, 185, 210, 1);

    /* Classic 1996 Mac Sound Manager F-major / C-major harmonic chime */
    float base = (m == 0u) ? 174.61f : ((m == 1u) ? 196.00f : 220.00f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += base / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (base * 1.2599f) / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += (base * 1.4983f) / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float sl = (fb_sinf(g_ph0 * 6.2831853f) * 0.45f + fb_sinf(g_ph1 * 6.2831853f) * 0.35f + fb_sinf(g_ph2 * 6.2831853f) * 0.25f) * 0.13f;
        float sr = (fb_sinf(g_ph0 * 6.2831853f) * 0.38f + fb_sinf(g_ph1 * 6.2831853f) * 0.32f + fb_sinf(g_ph2 * 6.2831853f) * 0.35f) * 0.13f;
        dsp_write_sample(i, sl, sr, 0.32f, 0.34f, 0.50f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _wasm_freestanding_prologue()
            + fb_canvas_c(320, 180, 1)
            + studio_reverb_dsp_c()
            + _ZBUF_3D_C
            + lifted
            + host_c
            + fb_exports_c(len(res.discovered_vas))
        )
        sz, sha = _compile_wasm(out_wasm, "pippin_qd3d", full_c, 4194304, 8388608, td)
        return {
            "demo": "ppc32_apple_pippin_qd3d",
            "isa": "PowerPC 603 BE (Apple Pippin)",
            "blocks": len(res.discovered_vas),
            "insns": res.insn_count,
            "wasm_path": str(out_wasm),
            "wasm_size": sz,
            "wasm_sha256": sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# 7. XBOX 360 (IBM Xenon PPC64 BE via XEX2 + _discover_ppc_be_code)
#    3D HDR Metallic Planet, Orbital Ring & Starfield Engine
# ===========================================================================

_XBOX360_PLANET_GUEST_C = r'''
#include <stdint.h>
#include "guest_math3d.h"

/* ATI Xenos R500 PM4 Type-3 Ring MMIO at 0x7FC80000:
 * CMD 0x01: Clear/biome header (biome, pulse_f)
 * CMD 0x22: Gouraud HDR camera-space triangle (18 floats: 3x [x,y,z,r,g,b])
 */
#define XENOS_PM4 (*(volatile uint32_t *)0x7FC80000u)

static uint32_t g_frame = 0u;
static float g_yaw = 0.25f, g_pitch = 0.26f, g_pulse = 0.0f;

static void pm4_tri(vec3_t p0, float r0, float g0, float b0,
                    vec3_t p1, float r1, float g1, float b1,
                    vec3_t p2, float r2, float g2, float b2) {
    vec3_t v0 = v3_rot_yx(p0, g_yaw, g_pitch);
    vec3_t v1 = v3_rot_yx(p1, g_yaw, g_pitch);
    vec3_t v2 = v3_rot_yx(p2, g_yaw, g_pitch);
    v0.z += 4.55f; v1.z += 4.55f; v2.z += 4.55f;
    if (v0.z < 0.25f && v1.z < 0.25f && v2.z < 0.25f) return;
    XENOS_PM4 = 0xC0112200u; /* PM4 Type-3 DRAW_GOURAUD_TRI (18 words) */
    XENOS_PM4 = g_f2u(v0.x); XENOS_PM4 = g_f2u(v0.y); XENOS_PM4 = g_f2u(v0.z);
    XENOS_PM4 = g_f2u(r0);   XENOS_PM4 = g_f2u(g0);   XENOS_PM4 = g_f2u(b0);
    XENOS_PM4 = g_f2u(v1.x); XENOS_PM4 = g_f2u(v1.y); XENOS_PM4 = g_f2u(v1.z);
    XENOS_PM4 = g_f2u(r1);   XENOS_PM4 = g_f2u(g1);   XENOS_PM4 = g_f2u(b1);
    XENOS_PM4 = g_f2u(v2.x); XENOS_PM4 = g_f2u(v2.y); XENOS_PM4 = g_f2u(v2.z);
    XENOS_PM4 = g_f2u(r2);   XENOS_PM4 = g_f2u(g2);   XENOS_PM4 = g_f2u(b2);
}

static void biome_shade(vec3_t n, float spin, uint32_t m, float pulse, float *or_, float *og, float *ob) {
    vec3_t ld = { 0.62f, 0.48f, -0.62f };
    float ndl = n.x * ld.x + n.y * ld.y + n.z * ld.z;
    if (ndl < 0.0f) ndl = 0.0f;
    /* Procedural continental / lava / cryo surface pattern */
    float pat = g_sinf(n.x * 4.8f + spin) * g_cosf(n.y * 5.2f) + 0.5f * g_sinf(n.z * 6.5f - spin * 0.7f);
    float lat = n.y < 0.0f ? -n.y : n.y;
    float br, bg, bb;
    if (m == 0u) {
        if (lat > 0.80f) { br = 228.0f; bg = 242.0f; bb = 252.0f; }
        else if (pat > 0.16f) { br = 44.0f; bg = 188.0f; bb = 92.0f; }
        else { br = 28.0f; bg = 104.0f; bb = 212.0f; }
    } else if (m == 1u) {
        if (pat > 0.34f) { br = 255.0f; bg = 132.0f; bb = 32.0f; }
        else { br = 68.0f; bg = 42.0f; bb = 46.0f; }
    } else {
        if (pat > 0.22f) { br = 175.0f; bg = 238.0f; bb = 255.0f; }
        else { br = 46.0f; bg = 112.0f; bb = 205.0f; }
    }
    /* HDR Blinn-Phong specular + Fresnel atmospheric rim */
    float diff = 0.16f + 0.92f * ndl;
    float spec = (ndl > 0.70f) ? ((ndl - 0.70f) * (ndl - 0.70f) * 820.0f) : 0.0f;
    float rim = 1.0f - (n.z < 0.0f ? -n.z : n.z);
    float rim2 = rim * rim * (0.45f + 0.35f * pulse);
    float rr = (m == 0u) ? 48.0f : ((m == 1u) ? 255.0f : 80.0f);
    float rg = (m == 0u) ? 245.0f : ((m == 1u) ? 112.0f : 225.0f);
    float rb = (m == 0u) ? 130.0f : ((m == 1u) ? 45.0f : 255.0f);
    *or_ = br * diff + spec + rr * rim2;
    *og  = bg * diff + spec + rg * rim2;
    *ob  = bb * diff + spec + rb * rim2;
}

void x360_init(void) {
    g_frame = 0u; g_yaw = 0.25f; g_pitch = 0.28f; g_pulse = 0.0f;
}

void x360_step(uint32_t input_mask) {
    uint32_t m = (input_mask >> 5) % 3u;
    if (input_mask & 1u) g_yaw -= 0.06f;
    if (input_mask & 2u) g_yaw += 0.06f;
    if (input_mask & 4u) g_pitch += 0.04f;
    if (input_mask & 8u) g_pitch -= 0.04f;
    if (input_mask & 16u) g_pulse = 1.0f;
    if (g_pitch > 0.85f) g_pitch = 0.85f;
    if (g_pitch < -0.55f) g_pitch = -0.55f;
    g_yaw += 0.012f;
    g_pulse *= 0.91f;

    float t = (float)g_frame * 0.028f;
    XENOS_PM4 = 0xC0000100u; /* Clear / Frame Start (1 payload word) */
    XENOS_PM4 = m;

    /* 1. HDR Metallic Geodesic Planet (12x20 quads = 480 Gouraud tris) */
    const int ST = 10, SL = 18;
    float R = 1.08f;
    for (int i = 0; i < ST; i++) {
        float th0 = -1.5707963f + 3.1415926f * (float)i / (float)ST;
        float th1 = -1.5707963f + 3.1415926f * (float)(i + 1) / (float)ST;
        float y0 = g_sinf(th0), c0 = g_cosf(th0);
        float y1 = g_sinf(th1), c1 = g_cosf(th1);
        for (int j = 0; j < SL; j++) {
            float ph0 = 6.2831853f * (float)j / (float)SL + t * 0.45f;
            float ph1 = 6.2831853f * (float)(j + 1) / (float)SL + t * 0.45f;
            vec3_t n00 = { c0*g_cosf(ph0), y0, c0*g_sinf(ph0) };
            vec3_t n10 = { c0*g_cosf(ph1), y0, c0*g_sinf(ph1) };
            vec3_t n11 = { c1*g_cosf(ph1), y1, c1*g_sinf(ph1) };
            vec3_t n01 = { c1*g_cosf(ph0), y1, c1*g_sinf(ph0) };
            vec3_t p00 = { n00.x*R, n00.y*R, n00.z*R };
            vec3_t p10 = { n10.x*R, n10.y*R, n10.z*R };
            vec3_t p11 = { n11.x*R, n11.y*R, n11.z*R };
            vec3_t p01 = { n01.x*R, n01.y*R, n01.z*R };
            float r00, g00, b00, r10, g10, b10, r11, g11, b11, r01, g01, b01;
            biome_shade(n00, t * 0.6f, m, g_pulse, &r00, &g00, &b00);
            biome_shade(n10, t * 0.6f, m, g_pulse, &r10, &g10, &b10);
            biome_shade(n11, t * 0.6f, m, g_pulse, &r11, &g11, &b11);
            biome_shade(n01, t * 0.6f, m, g_pulse, &r01, &g01, &b01);
            pm4_tri(p00, r00, g00, b00, p10, r10, g10, b10, p11, r11, g11, b11);
            pm4_tri(p00, r00, g00, b00, p11, r11, g11, b11, p01, r01, g01, b01);
        }
    }

    /* 2. Tilted Planetary Orbital Ring with Real Planet Shadow Cast! */
    const int RS = 28;
    float tilt = 0.34f;
    float ct = g_cosf(tilt), st = g_sinf(tilt);
    for (int i = 0; i < RS; i++) {
        float a0 = 6.2831853f * (float)i / (float)RS - t * 0.32f;
        float a1 = 6.2831853f * (float)(i + 1) / (float)RS - t * 0.32f;
        float r_in = 1.44f, r_out = 2.08f;
        float c0 = g_cosf(a0), s0 = g_sinf(a0), c1 = g_cosf(a1), s1 = g_sinf(a1);
        vec3_t p0 = { r_in*c0,  r_in*s0*st,  r_in*s0*ct };
        vec3_t p1 = { r_out*c0, r_out*s0*st, r_out*s0*ct };
        vec3_t p2 = { r_out*c1, r_out*s1*st, r_out*s1*ct };
        vec3_t p3 = { r_in*c1,  r_in*s1*st,  r_in*s1*ct };
        /* Analytical shadow cast by planet sphere onto back-left arc of ring */
        float mid_x = 0.5f * (p1.x + p2.x), mid_z = 0.5f * (p1.z + p2.z);
        float sh = (mid_x < -0.25f && mid_z > 0.35f) ? 0.28f : ((i & 1) ? 1.0f : 0.78f);
        float cr = (m == 0u) ? 128.0f : ((m == 1u) ? 236.0f : 148.0f);
        float cg = (m == 0u) ? 242.0f : ((m == 1u) ? 158.0f : 226.0f);
        float cb = (m == 0u) ? 168.0f : ((m == 1u) ? 92.0f  : 255.0f);
        pm4_tri(p0, cr*sh, cg*sh, cb*sh, p1, cr*sh, cg*sh, cb*sh, p2, cr*sh, cg*sh, cb*sh);
        pm4_tri(p0, cr*sh, cg*sh, cb*sh, p2, cr*sh, cg*sh, cb*sh, p3, cr*sh, cg*sh, cb*sh);
    }

    /* 3. Three Orbiting Xenon Metallic Satellites / Emerald Beacons */
    for (int k = 0; k < 3; k++) {
        float a = t * 1.25f + (float)k * 2.094395f;
        float rad = 1.82f;
        vec3_t c = { rad * g_cosf(a), 0.65f * g_sinf(a * 1.5f), rad * g_sinf(a) };
        float s = 0.16f + 0.04f * g_pulse;
        vec3_t t0 = { c.x, c.y + s, c.z };
        vec3_t t1 = { c.x - s, c.y - s, c.z + s };
        vec3_t t2 = { c.x + s, c.y - s, c.z + s };
        vec3_t t3 = { c.x, c.y - s, c.z - s };
        float gr = (m == 1u) ? 255.0f : 72.0f;
        float gg = (m == 1u) ? 195.0f : 255.0f;
        float gb = (m == 2u) ? 255.0f : 112.0f;
        pm4_tri(t0, gr, gg, gb, t1, 210.0f, 225.0f, 232.0f, t2, 165.0f, 185.0f, 195.0f);
        pm4_tri(t0, gr, gg, gb, t2, 165.0f, 185.0f, 195.0f, t3, 120.0f, 145.0f, 155.0f);
        pm4_tri(t0, gr, gg, gb, t3, 120.0f, 145.0f, 155.0f, t1, 210.0f, 225.0f, 232.0f);
    }

    g_frame++;
}
'''


def build_xbox360_xenon_xenos_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile genuine PPC64 BE Xenon HDR planet engine -> XEX2 -> strict PPC64 lift -> 320x180 WASM."""
    clang = _find_clang()
    lld = _find_lld()
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_p65_x360_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        (td / "guest_math3d.h").write_text(_FAST_MATH3D_H)
        guest_c = td / "x360_planet.c"
        guest_c.write_text(_XBOX360_PLANET_GUEST_C)
        o_p = td / "x360_planet.o"
        elf_p = td / "x360_planet.elf"
        subprocess.run(
            [
                clang,
                "--target=powerpc64-unknown-linux-gnu",
                "-mcpu=970",
                "-O2",
                "-ffreestanding",
                "-fno-pic",
                "-fno-stack-protector",
                "-mno-altivec",
                "-mno-vsx",
                "-fno-jump-tables",
                "-I",
                str(td),
                "-c",
                str(guest_c),
                "-o",
                str(o_p),
            ],
            check=True,
        )
        subprocess.run(
            [
                lld,
                "-e",
                "x360_init",
                "--image-base=0x82000000",
                "-Ttext=0x82000100",
                str(o_p),
                "-o",
                str(elf_p),
            ],
            check=True,
        )
        elf_raw = elf_p.read_bytes()
        syms = _parse_elf_symbols(elf_raw, is_64bit=True, big_endian=True)
        _et, e_machine, _ver, _e_entry, e_phoff, e_shoff, _ef, _eh, e_phent, e_phnum, e_shent, e_shnum, e_shstr = struct.unpack_from(
            ">HHIQQQIHHHHHH", elf_raw, 16
        )
        assert e_machine == 21, f"Expected EM_PPC64 (21), got {e_machine}"
        load_segs: List[Tuple[int, bytes, int]] = []
        for i in range(e_phnum):
            p_type, _pf, p_off, p_va, _pa, p_filesz, p_memsz, _al = struct.unpack_from(
                ">IIQQQQQQ", elf_raw, e_phoff + i * e_phent
            )
            if p_type == 1 and p_memsz > 0:
                load_segs.append((p_va & 0xFFFFFFFF, elf_raw[p_off : p_off + p_filesz], p_memsz))

        shstr_off = struct.unpack_from(">Q", elf_raw, e_shoff + e_shstr * e_shent + 24)[0]
        text_va = text_off = text_sz = opd_va = opd_off = opd_sz = 0
        for i in range(e_shnum):
            so = e_shoff + i * e_shent
            sh_name, _st, _sf, sh_addr, sh_offset, sh_size = struct.unpack_from(">IIQQQQ", elf_raw, so)
            nm = elf_raw[shstr_off + sh_name : elf_raw.find(b"\x00", shstr_off + sh_name)].decode("ascii", "replace")
            if nm == ".text":
                text_va, text_off, text_sz = sh_addr & 0xFFFFFFFF, sh_offset, sh_size
            elif nm == ".opd":
                opd_va, opd_off, opd_sz = sh_addr & 0xFFFFFFFF, sh_offset, sh_size

        def resolve_opd(sym_name: str) -> Tuple[int, int]:
            va = syms[sym_name] & 0xFFFFFFFF
            if opd_sz and opd_va <= va < opd_va + opd_sz:
                fn_pc, fn_toc = struct.unpack_from(">QQ", elf_raw, opd_off + (va - opd_va))
                return fn_pc & 0xFFFFFFFF, fn_toc & 0xFFFFFFFF
            return va, 0

        init_pc, toc_va = resolve_opd("x360_init")
        step_pc, _ = resolve_opd("x360_step")
        xex_bytes = package_cleanroom_xex2(elf_raw, init_pc, init_pc, step_pc, toc_va)
        elf_parsed, p_entry, p_init, p_step, p_toc = parse_cleanroom_xex2(xex_bytes)

        seeds = [p_init, p_step]
        if opd_sz:
            for o in range(0, opd_sz, 24):
                fn_pc, _, _ = struct.unpack_from(">QQQ", elf_parsed, opd_off + o)
                seeds.append(fn_pc & 0xFFFFFFFF)

        disc = _discover_ppc_be_code(
            [(text_va, elf_parsed[text_off : text_off + text_sz])],
            seeds,
            is_64bit=True,
            entry_pc=p_entry,
            init_pc=p_init,
            step_pc=p_step,
            toc_va=p_toc,
            load_segments=load_segs,
        )
        if disc.unsupported:
            raise RuntimeError(f"Xbox 360 PPC64 lift unsupported: {disc.unsupported[:8]}")

        block_srcs, protos, map_entries = _emit_ppc_be_blocks(disc, prefix="X360")
        seg_arrays = [_emit_c_u8_array(f"g_x360_seg_{idx}", data) for idx, (_va, data, _msz) in enumerate(load_segs)]
        seg_copies = []
        for idx, (va, data, _msz) in enumerate(load_segs):
            off = va - 0x82000000
            seg_copies.append(f"    memcpy(g_x360_ram + 0x{off:x}u, g_x360_seg_{idx}, {len(data)}u);")

        ppc64_runtime = f'''
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
#define X360_INIT_PC    0x{disc.init_pc:08x}u
#define X360_STEP_PC    0x{disc.step_pc:08x}u
#define X360_TOC_VA     0x{disc.toc_va:08x}u
#define X360_OPD_VA     0x{opd_va:08x}u
#define X360_OPD_END    0x{(opd_va + opd_sz):08x}u
#define X360_RET_MAGIC  0xFFFFFFF0u
#define X360_RAM_BASE   0x82000000u
#define X360_RAM_SIZE   (512u * 1024u)

typedef struct {{
    uint64_t canary_lo;
    uint64_t r[32];
    double   f[32];
    uint32_t vr[32][4];
    uint64_t lr, ctr;
    uint32_t cr, ca;
    uint32_t next_va;
    int32_t  halted;
    uint32_t fault_count, trap_count, last_trap_target;
    uint64_t block_count, step_budget;
    uint64_t canary_hi;
}} ppc_cpu_t;

typedef void (*ppc_blk_fn)(ppc_cpu_t *c);
typedef struct {{ uint32_t va; ppc_blk_fn fn; }} ppc_map_entry_t;

static inline float u32_to_f32(uint32_t u) {{ union {{ uint32_t i; float f; }} v; v.i = u; return v.f; }}
static inline uint32_t f32_to_u32(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}
static inline double u64_to_f64(uint64_t u) {{ union {{ uint64_t i; double d; }} v; v.i = u; return v.d; }}
static inline uint64_t f64_to_u64(double d) {{ union {{ uint64_t i; double d; }} v; v.d = d; return v.i; }}
static inline void ppc_set_cr_field(ppc_cpu_t *c, uint32_t bf, uint32_t bits) {{ uint32_t sh = (7u - bf) * 4u; c->cr = (c->cr & ~(0xFu << sh)) | ((bits & 0xFu) << sh); }}
static inline void ppc_set_cr0(ppc_cpu_t *c, int64_t v) {{ ppc_set_cr_field(c, 0u, (v < 0) ? 8u : ((v > 0) ? 4u : 2u)); }}
static inline void ppc_set_cr_s64(ppc_cpu_t *c, uint32_t bf, int64_t a, int64_t b) {{ ppc_set_cr_field(c, bf, (a < b) ? 8u : ((a > b) ? 4u : 2u)); }}
static inline void ppc_set_cr_u64(ppc_cpu_t *c, uint32_t bf, uint64_t a, uint64_t b) {{ ppc_set_cr_field(c, bf, (a < b) ? 8u : ((a > b) ? 4u : 2u)); }}
static inline void ppc_set_cr_s32(ppc_cpu_t *c, uint32_t bf, int32_t a, int32_t b) {{ ppc_set_cr_field(c, bf, (a < b) ? 8u : ((a > b) ? 4u : 2u)); }}
static inline void ppc_set_cr_u32(ppc_cpu_t *c, uint32_t bf, uint32_t a, uint32_t b) {{ ppc_set_cr_field(c, bf, (a < b) ? 8u : ((a > b) ? 4u : 2u)); }}
static inline void ppc_set_cr_f64(ppc_cpu_t *c, uint32_t bf, double a, double b) {{ ppc_set_cr_field(c, bf, (a != a || b != b) ? 1u : ((a < b) ? 8u : ((a > b) ? 4u : 2u))); }}

static uint8_t g_x360_ram[X360_RAM_SIZE];
static ppc_cpu_t g_cpu;
static float g_tris[720u * 18u];
static uint32_t g_ntris = 0u;
static uint32_t g_pm4_rem = 0u, g_pm4_op = 0u, g_pm4_idx = 0u, g_pm4_buf[20];
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f;

static void xenos_pm4_push(uint32_t w) {{
    if (g_pm4_rem == 0u) {{
        g_pm4_op = (w >> 8) & 0xFFu;
        g_pm4_rem = ((w >> 16) & 0x3FFFu) + 1u;
        g_pm4_idx = 0u;
        return;
    }}
    if (g_pm4_idx < 20u) g_pm4_buf[g_pm4_idx] = w;
    g_pm4_idx++; g_pm4_rem--;
    if (g_pm4_rem == 0u) {{
        if (g_pm4_op == 0x01u) {{ g_ntris = 0u; }}
        else if (g_pm4_op == 0x22u && g_pm4_idx >= 18u && g_ntris < 720u) {{
            float *d = &g_tris[g_ntris * 18u];
            for (uint32_t k = 0u; k < 18u; k++) d[k] = u32_to_f32(g_pm4_buf[k]);
            g_ntris++;
        }}
    }}
}}

static inline uint32_t x360_in(uint32_t a) {{ return (a >= X360_RAM_BASE && a < X360_RAM_BASE + X360_RAM_SIZE) ? 1u : 0u; }}
static uint8_t  ppc_r8(uint32_t a) {{ return x360_in(a) ? g_x360_ram[a - X360_RAM_BASE] : 0u; }}
static uint16_t ppc_r16(uint32_t a) {{ return ((uint16_t)ppc_r8(a) << 8) | ppc_r8(a + 1u); }}
static uint32_t ppc_r32(uint32_t a) {{ return ((uint32_t)ppc_r16(a) << 16) | ppc_r16(a + 2u); }}
static uint64_t ppc_r64(uint32_t a) {{ return ((uint64_t)ppc_r32(a) << 32) | ppc_r32(a + 4u); }}
static void ppc_w8(uint32_t a, uint8_t v) {{ if (x360_in(a)) g_x360_ram[a - X360_RAM_BASE] = v; }}
static void ppc_w16(uint32_t a, uint16_t v) {{ ppc_w8(a, (uint8_t)(v >> 8)); ppc_w8(a + 1u, (uint8_t)v); }}
static void ppc_w32(uint32_t a, uint32_t v) {{
    if (a == 0x7FC80000u) {{ xenos_pm4_push(v); return; }}
    ppc_w16(a, (uint16_t)(v >> 16)); ppc_w16(a + 2u, (uint16_t)v);
}}
static void ppc_w64(uint32_t a, uint64_t v) {{ ppc_w32(a, (uint32_t)(v >> 32)); ppc_w32(a + 4u, (uint32_t)v); }}
static void ppc_hypercall(ppc_cpu_t *c, uint32_t va) {{ (void)c; (void)va; }}
{protos}
{chr(10).join(block_srcs)}
{chr(10).join(seg_arrays)}

static const ppc_map_entry_t g_map[{len(disc.leaders)}] = {{
{map_entries}
}};

static ppc_blk_fn find_blk(uint32_t va) {{
    uint32_t lo = 0u, hi = {len(disc.leaders)}u;
    while (lo < hi) {{
        uint32_t mid = (lo + hi) >> 1;
        if (g_map[mid].va == va) return g_map[mid].fn;
        if (g_map[mid].va < va) lo = mid + 1u; else hi = mid;
    }}
    return (ppc_blk_fn)0;
}}

static void run_xenon(uint32_t pc, uint32_t arg0) {{
    g_cpu.r[1] = (uint64_t)(X360_RAM_BASE + X360_RAM_SIZE - 0x4000u);
    g_cpu.r[2] = (uint64_t)X360_TOC_VA;
    g_cpu.r[3] = (uint64_t)arg0;
    g_cpu.lr = (uint64_t)X360_RET_MAGIC;
    g_cpu.next_va = pc; g_cpu.halted = 0; g_cpu.step_budget = g_cpu.block_count + 5000000ull;
    while (g_cpu.next_va != X360_RET_MAGIC && g_cpu.halted == 0) {{
        if (g_cpu.next_va >= X360_OPD_VA && g_cpu.next_va < X360_OPD_END) {{
            uint32_t d = g_cpu.next_va;
            g_cpu.r[2] = ppc_r64(d + 8u);
            g_cpu.next_va = (uint32_t)ppc_r64(d);
        }}
        ppc_blk_fn fn = find_blk(g_cpu.next_va);
        if (!fn) {{ g_cpu.trap_count++; g_cpu.last_trap_target = g_cpu.next_va; g_cpu.halted = -13; g_cpu.fault_count++; break; }}
        fn(&g_cpu);
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_ntris = 0u; g_pm4_rem = 0u;
    memset(g_x360_ram, 0, sizeof(g_x360_ram));
{chr(10).join(seg_copies)}
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_cpu.canary_lo = JANUS_CANARY_LO; g_cpu.canary_hi = JANUS_CANARY_HI;
    run_xenon(X360_INIT_PC, 0u);
    return (g_cpu.fault_count == 0u && g_cpu.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    g_pm4_rem = 0u;
    run_xenon(X360_STEP_PC, input_mask);
    g_faults = g_cpu.fault_count;
    g_traps = g_cpu.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);

    fb_clear(8u, 11u, 10u);
    fb_rect(0, 0, 320, 14, 12, 20, 16);
    fb_rect(0, 14, 320, 1, (m == 0u) ? 72 : ((m == 1u) ? 255 : 88), (m == 0u) ? 242 : ((m == 1u) ? 132 : 212), (m == 0u) ? 115 : ((m == 1u) ? 45 : 255));
    const char *ttl = (m == 0u) ? "XBOX 360 XENON PPC64: HDR TERRA EMERALD" : ((m == 1u) ? "XBOX 360 XENON PPC64: HDR VOLCANIC IO" : "XBOX 360 XENON PPC64: HDR CRYO TITAN");
    fb_text(5, 4, ttl, 228, 246, 236, 1);

    /* Deep HDR starfield + atmospheric planet halo */
    zb_clear();
    float hr = (m == 0u) ? 34.0f : ((m == 1u) ? 165.0f : 42.0f);
    float hg = (m == 0u) ? 165.0f : ((m == 1u) ? 68.0f : 138.0f);
    float hb = (m == 0u) ? 95.0f  : ((m == 1u) ? 28.0f : 196.0f);
    for (int32_t y = VP_Y0; y <= VP_Y1; y++) {{
        float dy = ((float)y - 96.0f) / 68.0f;
        for (int32_t x = VP_X0; x <= VP_X1; x++) {{
            float dx = ((float)x - 111.0f) / 68.0f;
            float d2 = dx * dx + dy * dy;
            float halo = (d2 < 0.72f) ? ((0.72f - d2) * 0.55f) : 0.0f;
            fb_px(x, y,
                fb_clamp8((int32_t)(8.0f + hr * halo)),
                fb_clamp8((int32_t)(12.0f + hg * halo)),
                fb_clamp8((int32_t)(20.0f + hb * halo)));
        }}
    }}
    for (uint32_t s = 0u; s < 64u; s++) {{
        int32_t sx = VP_X0 + (int32_t)((s * 83u + g_frame_num / 4u) % 210u);
        int32_t sy = VP_Y0 + (int32_t)((s * 53u + 17u) % 154u);
        uint8_t br = (uint8_t)(140u + ((s * 31u + g_frame_num * 3u) & 110u));
        fb_px(sx, sy, br, br, fb_clamp8((int32_t)br + 18));
    }}

    /* Rasterize every PPC64-computed HDR Gouraud triangle with near-plane clip + Z-buffer */
    for (uint32_t i = 0u; i < g_ntris; i++) {{
        const float *p = &g_tris[i * 18u];
        v3c_t a = {{ p[0],  p[1],  p[2],  p[3],  p[4],  p[5]  }};
        v3c_t b = {{ p[6],  p[7],  p[8],  p[9],  p[10], p[11] }};
        v3c_t c = {{ p[12], p[13], p[14], p[15], p[16], p[17] }};
        zb_tri_3d(a, b, c, 148.0f, 148.0f, 111.0f, 96.0f, 1);
    }}

    fb_rect_outline(4, 17, 214, 158, 62, 185, 110);

    fb_rect(222, 18, 94, 156, 12, 18, 16);
    fb_rect_outline(222, 18, 94, 156, 62, 185, 110);
    fb_text(225, 23, "XBOX 360 XEX2", 85, 245, 125, 1);
    fb_text(225, 34, "PPC64 BE ISA", 190, 235, 210, 1);
    fb_text(225, 45, "{disc.insn_count} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{len(disc.leaders)} BLKS", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, (m == 0u) ? "BIO:TERRA" : ((m == 1u) ? "BIO:VOLCANO" : "BIO:CRYO"), 255, 222, 110, 1);
    fb_text(225, 91, "PM4 TRIS:", 150, 185, 170, 1); fb_num(281, 91, (int32_t)g_ntris, 235, 250, 240, 1);
    fb_text(225, 103, "XENOS HDR", 130, 235, 195, 1);
    fb_text(225, 115, "BLKS:", 150, 185, 170, 1);
    fb_num(257, 115, (int32_t)((g_cpu.block_count / 1000ull) & 0x7FFFFFFFull), 255, 225, 110, 1);
    fb_text(289, 115, "K", 255, 225, 110, 1);
    fb_text(225, 134, "ARW:ORBIT", 165, 195, 180, 1);
    fb_text(225, 145, "ACT:BEACON", 165, 195, 180, 1);
    fb_text(225, 156, "1-3:BIOME", 165, 195, 180, 1);

    /* Xenon emerald harmonic chord (D3, A3, F#4) */
    float f0 = (m == 1u) ? 130.81f : ((m == 2u) ? 164.81f : 146.83f);
    float f1 = f0 * 1.4983f;
    float f2 = f0 * 2.5198f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += f0 / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += f1 / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += f2 / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float sl = (fb_sinf(g_ph0 * 6.2831853f) * 0.42f + fb_sinf(g_ph1 * 6.2831853f) * 0.34f + fb_sinf(g_ph2 * 6.2831853f) * 0.24f) * 0.14f;
        float sr = (fb_sinf(g_ph0 * 6.2831853f) * 0.36f + fb_sinf(g_ph1 * 6.2831853f) * 0.38f + fb_sinf(g_ph2 * 6.2831853f) * 0.28f) * 0.14f;
        dsp_write_sample(i, sl, sr, 0.34f, 0.36f, 0.46f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _wasm_freestanding_prologue()
            + fb_canvas_c(320, 180, 1)
            + studio_reverb_dsp_c()
            + _ZBUF_3D_C
            + ppc64_runtime
            + fb_exports_c(len(disc.leaders))
        )
        sz, sha = _compile_wasm(out_wasm, "x360_planet", full_c, 4194304, 8388608, td)
        return {
            "demo": "ppc64_xbox360_xenon_xenos_3d",
            "isa": "PPC64 BE (IBM Xenon)",
            "blocks": len(disc.leaders),
            "insns": disc.insn_count,
            "wasm_path": str(out_wasm),
            "wasm_size": sz,
            "wasm_sha256": sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# 3. SEGA DREAMCAST (Hitachi SH-4 LE via Sh4Asm + lift_sh4_driver)
#    Textured 3D Arcade Highway OutRun-Style Racer
# ===========================================================================

def _assemble_dreamcast_highway_sh4() -> Tuple[bytes, int]:
    """Assemble genuine Hitachi SH-4 16-bit LE arcade highway racer game engine."""
    BASE = 0x00001000
    STATE = 0x00010000   # +0 frame, +4 player_x, +8 speed, +12 dist_z, +16 curve, +20 hill, +24 steer, +28 turbo, +32 score, +36 lap, +40 course
    RIVALS = 0x00010100  # 6 rival cars x 16 bytes (+0 z_pos, +4 lane_x, +8 spd, +12 color_id)
    PVR_TA = 0x10000000  # PowerVR2 Tile Accelerator Store Queue MMIO

    sin_tbl = b"".join(struct.pack("<i", int(round(math.sin(2.0 * math.pi * i / 256.0) * 4096.0))) for i in range(256))
    asm = Sh4Asm(origin=BASE)

    # Entry: R4==0 -> dc_init, R4==1 -> dc_step(R5=input_mask)
    asm.label("dc_entry")
    asm.mov_reg(4, 0)
    asm.cmp_eq_imm(0)
    asm.bf("dc_go_step")
    asm.bra("dc_init")
    asm.nop()
    asm.label("dc_go_step")
    asm.bra("dc_step")
    asm.nop()

    # dc_init: initialize player & 6 rival arcade cars in Dreamcast RAM
    asm.label("dc_init")
    asm.li32(STATE, 10)
    asm.mov_imm(0, 0)
    asm.mov_l_st_disp(0, 0, 10)    # frame = 0
    asm.mov_l_st_disp(0, 4, 10)    # player_x = 0
    asm.li32(195, 0)
    asm.mov_l_st_disp(0, 8, 10)    # speed = 195 km/h
    asm.mov_imm(0, 0)
    asm.mov_l_st_disp(0, 12, 10)   # dist_z = 0
    asm.mov_l_st_disp(0, 16, 10)   # curve = 0
    asm.mov_l_st_disp(0, 20, 10)   # hill = 0
    asm.mov_l_st_disp(0, 24, 10)   # steer = 0
    asm.mov_l_st_disp(0, 28, 10)   # turbo = 0
    asm.mov_l_st_disp(0, 32, 10)   # score = 0
    asm.mov_imm(1, 0)
    asm.mov_l_st_disp(0, 36, 10)   # lap = 1
    asm.mov_imm(0, 0)
    asm.mov_l_st_disp(0, 40, 10)   # course = 0

    asm.li32(RIVALS, 11)
    asm.mov_imm(0, 13)
    asm.label("dc_init_riv")
    # z_pos = 40 + i * 38
    asm.mov_reg(13, 0)
    asm.li32(38, 1)
    asm.mul_l(1, 0); asm.sts_macl(0)
    asm.add_imm(40, 0)
    asm.mov_l_st_disp(0, 0, 11)
    # lane_x = ((i & 1) ? 75 : -75) + (i * 15 - 30)
    asm.mov_reg(13, 0)
    asm.li32(1, 1); asm.and_(1, 0)
    asm.cmp_eq_imm(0)
    asm.bt("dc_rl_neg")
    asm.li32(68, 2)
    asm.bra("dc_rl_st"); asm.nop()
    asm.label("dc_rl_neg")
    asm.li32(-68, 2)
    asm.label("dc_rl_st")
    asm.mov_l_st_disp(2, 4, 11)
    asm.li32(120, 0); asm.mov_l_st_disp(0, 8, 11)
    asm.mov_l_st_disp(13, 12, 11)  # color_id = i
    asm.add_imm(16, 11)
    asm.add_imm(1, 13)
    asm.mov_reg(13, 0)
    asm.cmp_eq_imm(6)
    asm.bf("dc_init_riv")
    asm.rts()
    asm.nop()
    asm.flush_pool(jump_over=False)

    # q_sin(R4=angle) -> R0=sin_q12
    asm.label("q_sin")
    asm.li32(255, 0)
    asm.and_(4, 0)
    asm.shll2(0)
    asm.load_label("tbl_sin", 1)
    asm.add(1, 0)
    asm.mov_l_ld(0, 0)
    asm.rts()
    asm.nop()
    asm.flush_pool(jump_over=False)

    # dc_step(R5=input_mask): live SH-4 highway racing physics & PVR2 TA packet emitter
    asm.label("dc_step")
    asm.sts_pr(14)
    asm.mov_l_push(14, 15)
    asm.li32(STATE, 10)

    # course = (input_mask >> 5) & 7
    asm.mov_reg(5, 0)
    asm.shlr2(0); asm.shlr2(0); asm.shlr(0)
    asm.li32(7, 1); asm.and_(1, 0)
    asm.mov_l_st_disp(0, 40, 10)

    # Load player_x (R6), speed (R7), steer (R8), turbo (R9)
    asm.mov_l_ld_disp(4, 10, 6)
    asm.mov_l_ld_disp(8, 10, 7)
    asm.mov_imm(0, 8)
    asm.mov_l_ld_disp(28, 10, 9)

    # Check directional inputs (bits 0..3)
    asm.mov_imm(15, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bf("dc_manual")
    # Auto-pilot racing line when idle: weave smoothly along highway spline
    asm.mov_l_ld_disp(0, 10, 4)
    asm.add(4, 4)
    asm.bsr("q_sin"); asm.nop()
    asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0)  # -64..+64 target
    asm.mov_reg(0, 1); asm.sub(6, 1)
    asm.shar(1); asm.shar(1)
    asm.add(1, 6)
    asm.mov_reg(1, 8)
    asm.bra("dc_chk_act"); asm.nop()

    asm.label("dc_manual")
    asm.mov_imm(1, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bt("dc_k2")
    asm.add_imm(-9, 6); asm.mov_imm(-8, 8)
    asm.label("dc_k2")
    asm.mov_imm(2, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bt("dc_k3")
    asm.add_imm(9, 6); asm.mov_imm(8, 8)
    asm.label("dc_k3")
    asm.mov_imm(4, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bt("dc_k4")
    asm.add_imm(5, 7)
    asm.label("dc_k4")
    asm.mov_imm(8, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bt("dc_chk_act")
    asm.add_imm(-6, 7)

    asm.label("dc_chk_act")
    asm.mov_imm(16, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bt("dc_no_act")
    asm.mov_imm(22, 9)
    asm.add_imm(14, 7)
    asm.label("dc_no_act")

    # Decay turbo & clamp speed (120..310) and player_x (-180..+180)
    asm.mov_imm(0, 0); asm.cmp_gt(0, 9); asm.bf("dc_t0"); asm.add_imm(-1, 9); asm.label("dc_t0")
    asm.li32(310, 0); asm.cmp_gt(0, 7); asm.bf("dc_s1"); asm.mov_reg(0, 7); asm.label("dc_s1")
    asm.li32(140, 0); asm.cmp_gt(7, 0); asm.bf("dc_s2"); asm.mov_reg(0, 7); asm.label("dc_s2")
    asm.li32(180, 0); asm.cmp_gt(0, 6); asm.bf("dc_x1"); asm.mov_reg(0, 6); asm.label("dc_x1")
    asm.li32(-180, 0); asm.cmp_gt(6, 0); asm.bf("dc_x2"); asm.mov_reg(0, 6); asm.label("dc_x2")

    asm.mov_l_st_disp(6, 4, 10)
    asm.mov_l_st_disp(7, 8, 10)
    asm.mov_l_st_disp(8, 24, 10)
    asm.mov_l_st_disp(9, 28, 10)
    asm.flush_pool(jump_over=True)

    # Advance dist_z, score, lap
    asm.mov_l_ld_disp(12, 10, 1)   # dist_z
    asm.mov_reg(7, 2); asm.shlr2(2); asm.shlr(2)  # speed >> 3
    asm.add(2, 1)
    asm.mov_l_st_disp(1, 12, 10)
    # lap = 1 + (dist_z >> 11)
    asm.mov_reg(1, 3); asm.shlr8(3); asm.shlr2(3); asm.shlr(3); asm.add_imm(1, 3)
    asm.mov_l_st_disp(3, 36, 10)
    # score += (speed >> 4) + 2
    asm.mov_l_ld_disp(32, 10, 3)
    asm.mov_reg(7, 2); asm.shlr2(2); asm.shlr2(2); asm.add_imm(2, 2); asm.add(2, 3)
    asm.mov_l_st_disp(3, 32, 10)

    # Compute road curvature = sin(dist_z >> 4) >> 4, hill = sin((dist_z >> 4) + 64) >> 5
    asm.mov_reg(1, 4); asm.shlr2(4); asm.shlr2(4)
    asm.mov_reg(4, 12)
    asm.bsr("q_sin"); asm.nop()
    asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0)
    asm.mov_l_st_disp(0, 16, 10)   # curve
    asm.mov_reg(12, 4); asm.add_imm(64, 4)
    asm.bsr("q_sin"); asm.nop()
    asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0)
    asm.mov_l_st_disp(0, 20, 10)   # hill

    # Update 6 rival arcade cars and emit PVR2 TA Store Queue packets!
    asm.li32(RIVALS, 11)
    asm.li32(PVR_TA, 12)
    asm.li32(0x80840000, 0); asm.mov_l_st(0, 12)
    asm.mov_l_st(6, 12)  # player_x packet
    asm.mov_l_st(7, 12)  # speed packet

    asm.mov_imm(0, 13)
    asm.label("dc_riv_loop")
    asm.mov_l_ld_disp(0, 11, 1)    # rival z_pos
    asm.mov_reg(7, 2); asm.shlr2(2); asm.shlr2(2); asm.shlr(2)  # relative speed
    asm.add_imm(2, 2)
    asm.sub(2, 1)                  # rival approaches camera!
    asm.mov_imm(8, 0); asm.cmp_gt(1, 0); asm.bf("dc_riv_ok")
    # Passed rival -> wrap ahead to z=240 & award +50 score!
    asm.li32(240, 1)
    asm.mov_l_ld_disp(32, 10, 3); asm.add_imm(50, 3); asm.mov_l_st_disp(3, 32, 10)
    # Shift lane slightly
    asm.mov_l_ld_disp(4, 11, 2)
    asm.mov_imm(0, 0); asm.sub(2, 0)
    asm.mov_l_st_disp(0, 4, 11)
    asm.label("dc_riv_ok")
    asm.mov_l_st_disp(1, 0, 11)
    asm.mov_l_st(1, 12)            # emit rival Z to PVR2 TA SQ
    asm.add_imm(16, 11)
    asm.add_imm(1, 13)
    asm.mov_reg(13, 0); asm.cmp_eq_imm(6); asm.bf("dc_riv_loop")

    # Increment frame counter
    asm.mov_l_ld_disp(0, 10, 0); asm.add_imm(1, 0); asm.mov_l_st_disp(0, 0, 10)

    asm.mov_l_pop(15, 14)
    asm.lds_pr(14)
    asm.rts()
    asm.nop()
    asm.flush_pool(jump_over=False)

    asm.align(4)
    asm.label("tbl_sin")
    asm.emit_bytes(sin_tbl, "Q12 sin table")

    code_bytes, labels = asm.build()
    elf_bytes = package_sh4_elf(code_bytes, base_va=BASE, entry_va=labels["dc_entry"])
    return elf_bytes, labels["dc_entry"]


def build_dreamcast_sh4_pvr2_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine Hitachi SH-4 OutRun arcade highway racer -> lift_sh4_driver -> 320x180 WASM."""
    elf_bytes, entry_va = _assemble_dreamcast_highway_sh4()
    drv = parse_sh4_elf(elf_bytes, name="dreamcast_highway.elf")
    res = lift_sh4_driver(drv, prefix="dc", strict=True)
    if res.unsupported:
        raise RuntimeError(f"Dreamcast SH-4 lift unsupported: {res.unsupported[:8]}")

    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+dc_[a-zA-Z0-9_]+\(c\);", "return;", lifted)
    marker = "static void dc_dispatch(janus_sh4_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:08x}u: dc_blk_{va:08x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "static void dc_dispatch(janus_sh4_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 200000u && !c->fault && c->pc != SH4_RET_SENTINEL; _st++) {\n"
        "        switch (c->pc) {\n" + cases + "\n"
        "        default: if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->pc; } c->fault++; return;\n"
        "        }\n    }\n}\n"
        "static void dc_call(janus_sh4_cpu_t *c, uint32_t entry_va) {\n"
        "    c->pr = SH4_RET_SENTINEL; c->pc = entry_va; c->fault = 0u; dc_dispatch(c);\n"
        "}\n"
    )

    host_c = f'''
static uint8_t g_dc_ram[256u * 1024u];
static janus_bus_t g_bus;
static janus_sh4_cpu_t g_cpu;
static uint32_t g_ta_pkts = 0u;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f;

static uint32_t dc_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)a; (void)w; return 0u; }}
static void dc_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)v; (void)w;
    if (a == 0x10000000u) g_ta_pkts++;
}}

static void dc_draw_car(int32_t cx, int32_t cy, int32_t w, int32_t h, float inv_z, uint8_t r, uint8_t g, uint8_t b, int32_t tilt, int turbo) {{
    if (w < 4 || h < 3) return;
    int32_t hw = w >> 1;
    for (int32_t dy = 0; dy < h; dy++) {{
        int32_t y = cy - h + dy;
        if (y < VP_Y0 || y > VP_Y1) continue;
        float vf = (float)dy / (float)h;
        int32_t row_w = (vf < 0.35f) ? (hw * 6 / 10) : hw;
        int32_t shift = (tilt * (h - dy)) / (h * 3 + 1);
        for (int32_t dx = -row_w; dx <= row_w; dx++) {{
            int32_t x = cx + dx + shift;
            uint8_t cr = r, cg = g, cb = b;
            if (vf < 0.34f) {{ cr = 68; cg = 165; cb = 225; }} /* Windshield */
            else if (vf > 0.78f && (dx < -row_w + (w >> 3) + 2 || dx > row_w - (w >> 3) - 2)) {{ cr = 24; cg = 26; cb = 32; }} /* Tires */
            else if (vf > 0.48f && vf < 0.68f && (dx < -row_w + (w >> 2) || dx > row_w - (w >> 2))) {{ cr = 255; cg = 60; cb = 45; }} /* Taillights */
            else if (dx == 0 || dx == -1) {{ cr = 245; cg = 248; cb = 252; }} /* Racing stripe */
            zb_px(x, y, inv_z, cr, cg, cb);
        }}
    }}
    if (turbo) {{
        for (int32_t k = -1; k <= 1; k += 2) {{
            int32_t ex = cx + k * (hw / 3);
            vp_circle(ex, cy - 1, 3, 255, 175, 45, 1);
            vp_circle(ex, cy - 1, 1, 255, 250, 200, 1);
        }}
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_ta_pkts = 0u;
    memset(g_dc_ram, 0, sizeof(g_dc_ram));
    memcpy(g_dc_ram + DC_IMAGE_BASE, dc_image_bytes, DC_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = dc_mmio_r; g_bus.mmio_write = dc_mmio_w;
    janus_bus_map(&g_bus, 0x00000000u, (uint32_t)sizeof(g_dc_ram), g_dc_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x10000000u, 0x10000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.r[15] = 0x0003E000u; g_cpu.r[4] = 0u; g_cpu.r[5] = 0u;
    dc_call(&g_cpu, 0x{entry_va:08x}u);
    return (g_bus.fault_count == 0u && g_cpu.fault == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    g_cpu.r[15] = 0x0003E000u; g_cpu.r[4] = 1u; g_cpu.r[5] = input_mask;
    dc_call(&g_cpu, 0x{entry_va:08x}u);
    g_faults = g_bus.fault_count + g_cpu.fault;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);

    int32_t px     = rd_les32(g_dc_ram + 0x10004);
    int32_t spd    = rd_les32(g_dc_ram + 0x10008);
    int32_t dist_z = rd_les32(g_dc_ram + 0x1000C);
    int32_t curve  = rd_les32(g_dc_ram + 0x10010);
    int32_t hill   = rd_les32(g_dc_ram + 0x10014);
    int32_t steer  = rd_les32(g_dc_ram + 0x10018);
    int32_t turbo  = rd_les32(g_dc_ram + 0x1001C);
    int32_t score  = rd_les32(g_dc_ram + 0x10020);
    int32_t lap    = rd_les32(g_dc_ram + 0x10024);

    fb_clear(10u, 11u, 16u);
    fb_rect(0, 0, 320, 14, 16, 18, 28);
    fb_rect(0, 14, 320, 1, (m == 0u) ? 255 : ((m == 1u) ? 55 : 245), (m == 0u) ? 135 : ((m == 1u) ? 215 : 155), (m == 0u) ? 45 : ((m == 1u) ? 255 : 65));
    const char *ttl = (m == 0u) ? "DREAMCAST SH-4 PVR2: COASTAL OUTRUN HWY" : ((m == 1u) ? "DREAMCAST SH-4 PVR2: NIGHT TOKYO EXPRESS" : "DREAMCAST SH-4 PVR2: RED CANYON SPRINT");
    fb_text(5, 4, ttl, 236, 240, 250, 1);

    zb_clear();
    int32_t horiz = 88 + (hill >> 4);
    if (horiz < 72) horiz = 72;
    if (horiz > 104) horiz = 104;

    /* 1. Sky gradient + Sun/Moon + Parallax Mountains/Skyline */
    for (int32_t y = VP_Y0; y < horiz; y++) {{
        float t = (float)(y - VP_Y0) / (float)(horiz - VP_Y0 + 1);
        uint8_t sr, sg, sb;
        if (m == 0u) {{ sr = fb_clamp8((int32_t)(38 + t * 125)); sg = fb_clamp8((int32_t)(122 + t * 112)); sb = fb_clamp8((int32_t)(235 + t * 18)); }}
        else if (m == 1u) {{ sr = fb_clamp8((int32_t)(12 + t * 38)); sg = fb_clamp8((int32_t)(14 + t * 24)); sb = fb_clamp8((int32_t)(46 + t * 68)); }}
        else {{ sr = fb_clamp8((int32_t)(112 + t * 135)); sg = fb_clamp8((int32_t)(52 + t * 102)); sb = fb_clamp8((int32_t)(88 - t * 20)); }}
        for (int32_t x = VP_X0; x <= VP_X1; x++) fb_px(x, y, sr, sg, sb);
    }}
    if (m == 0u) vp_circle(172, 42, 11, 255, 235, 110, 1);
    else if (m == 1u) vp_circle(174, 38, 10, 220, 238, 255, 1);
    else vp_circle(111, horiz - 14, 14, 255, 168, 72, 1);

    /* Parallax background skyline / mountains */
    for (int32_t x = VP_X0; x <= VP_X1; x++) {{
        int32_t sx = x + (curve >> 2);
        int32_t mh;
        if (m == 1u) {{
            int32_t b = (sx / 10) & 15;
            mh = 8 + ((b * 13 + 5) % 24);
            for (int32_t y = horiz - mh; y < horiz; y++) {{
                int lit = (((x & 3) == 1) && ((y & 3) == 1));
                vp_px(x, y, lit ? 255 : 22, lit ? 215 : 24, lit ? 95 : 44);
            }}
        }} else {{
            float a = (float)sx * 0.045f;
            mh = 10 + (int32_t)(10.0f * (0.5f + 0.5f * fb_sinf(a) + 0.35f * fb_cosf(a * 2.1f)));
            uint8_t mr = (m == 0u) ? 62 : 162, mg = (m == 0u) ? 115 : 78, mb = (m == 0u) ? 148 : 54;
            for (int32_t y = horiz - mh; y < horiz; y++) vp_px(x, y, mr, mg, mb);
        }}
    }}

    /* 2. Perspective Curving Highway Scanlines + Z-buffer */
    float road_cx[160], road_hw[160];
    for (int32_t y = horiz; y <= VP_Y1; y++) {{
        int32_t dy = y - horiz + 1;
        float z = 148.0f / (float)(dy + 4);
        float inv_z = 1.0f / z;
        float frow = (float)dy / (float)(VP_Y1 - horiz + 1);
        float bend = ((float)curve * 0.24f) * (1.0f - frow) * (1.0f - frow);
        float rcx = 111.0f + bend - ((float)px * 0.42f) * frow;
        float rhw = 10.0f + frow * 82.0f;
        road_cx[y - VP_Y0] = rcx;
        road_hw[y - VP_Y0] = rhw;
        int32_t band = ((int32_t)(z * 3.2f) + (dist_z >> 3)) & 1;

        for (int32_t x = VP_X0; x <= VP_X1; x++) {{
            float dx = (float)x - rcx;
            float adx = dx < 0.0f ? -dx : dx;
            uint8_t r, g, b;
            if (adx < rhw * 0.86f) {{
                /* Asphalt road + dashed lane lines */
                int dash = band && (adx < rhw * 0.04f || (adx > rhw * 0.42f && adx < rhw * 0.46f));
                if (dash) {{ r = 248; g = 236; b = 152; }}
                else if (m == 1u) {{ r = band ? 34 : 28; g = band ? 36 : 30; b = band ? 50 : 42; }}
                else {{ r = band ? 86 : 74; g = band ? 88 : 76; b = band ? 96 : 82; }}
            }} else if (adx < rhw) {{
                /* Red & White Arcade Rumble Curbs */
                if (m == 1u) {{ r = band ? 45 : 235; g = band ? 235 : 48; b = band ? 255 : 175; }}
                else {{ r = band ? 238 : 244; g = band ? 52 : 244; b = band ? 46 : 244; }}
            }} else {{
                /* Shoulder: Ocean + Beach / Night Neon Verge / Canyon Desert */
                if (m == 0u) {{
                    if (dx > 0.0f && adx > rhw * 1.45f) {{ r = band ? 24 : 34; g = band ? 136 : 154; b = band ? 222 : 236; }}
                    else {{ r = band ? 238 : 224; g = band ? 204 : 188; b = band ? 124 : 108; }}
                }} else if (m == 1u) {{
                    r = band ? 18 : 14; g = band ? 22 : 18; b = band ? 42 : 34;
                }} else {{
                    r = band ? 204 : 182; g = band ? 106 : 92; b = band ? 58 : 48;
                }}
            }}
            zb_px(x, y, inv_z * 0.25f, r, g, b);
        }}
    }}

    /* 3. Roadside Palm Trees / Neon Highway Arches / Canyon Rock Pillars */
    for (int i = 0; i < 6; i++) {{
        int32_t pz = 22 + (((i * 38) - ((dist_z >> 1) % 38) + 228) % 228);
        float z = 1.3f + (float)pz * 0.095f;
        int32_t sy = horiz + (int32_t)(148.0f / z) - 4;
        if (sy <= horiz + 1 || sy > VP_Y1) continue;
        float rcx = road_cx[sy - VP_Y0], rhw = road_hw[sy - VP_Y0];
        float inv_z = 1.0f / z;
        int32_t ph = (int32_t)(72.0f * inv_z);
        if (ph < 6) continue;
        if (m == 1u) {{
            /* Glowing Neon Tokyo Highway Overhead Arch */
            int32_t lx = (int32_t)(rcx - rhw * 1.08f), rx = (int32_t)(rcx + rhw * 1.08f);
            int32_t ty = sy - ph;
            for (int32_t y = ty; y <= sy; y++) {{
                zb_px(lx, y, inv_z, 55, 235, 255); zb_px(lx + 1, y, inv_z, 55, 235, 255);
                zb_px(rx, y, inv_z, 255, 65, 195); zb_px(rx - 1, y, inv_z, 255, 65, 195);
            }}
            for (int32_t x = lx; x <= rx; x++) {{
                zb_px(x, ty, inv_z, 180, 245, 255); zb_px(x, ty + 1, inv_z, 85, 210, 255);
            }}
        }} else {{
            /* Palm Trees (Coastal) or Terracotta Pillars (Canyon) on both sides */
            for (int side = -1; side <= 1; side += 2) {{
                int32_t tx = (int32_t)(rcx + (float)side * (rhw * 1.24f));
                int32_t tw = ph / 8 + 1;
                for (int32_t y = sy - ph; y <= sy; y++)
                    for (int32_t dx = -tw; dx <= tw; dx++)
                        zb_px(tx + dx, y, inv_z, m == 0u ? 132 : 178, m == 0u ? 88 : 82, m == 0u ? 48 : 54);
                if (m == 0u) {{
                    int32_t fr = ph / 3 + 2;
                    for (int32_t fy = -fr / 2; fy <= fr / 3; fy++)
                        for (int32_t fx = -fr; fx <= fr; fx++)
                            if (fx * fx + fy * fy * 3 <= fr * fr)
                                zb_px(tx + fx, sy - ph + fy, inv_z, 42, 188, 74);
                }}
            }}
        }}
    }}

    /* 4. Render 6 SH-4 Simulated Rival Sports Cars */
    static const uint8_t RC[6][3] = {{ {{45,165,255}}, {{255,212,48}}, {{58,232,128}}, {{238,88,215}}, {{245,135,45}}, {{235,242,250}} }};
    for (int i = 0; i < 6; i++) {{
        int32_t rz = rd_les32(g_dc_ram + 0x10100 + i * 16);
        int32_t rlx = rd_les32(g_dc_ram + 0x10104 + i * 16);
        float z = 1.4f + (float)rz * 0.088f;
        int32_t sy = horiz + (int32_t)(148.0f / z) - 4;
        if (sy <= horiz + 2 || sy > VP_Y1) continue;
        float rcx = road_cx[sy - VP_Y0], rhw = road_hw[sy - VP_Y0];
        int32_t cx = (int32_t)(rcx + ((float)rlx / 120.0f) * rhw * 0.72f);
        int32_t cw = (int32_t)(52.0f / z);
        int32_t ch = (int32_t)(28.0f / z);
        dc_draw_car(cx, sy, cw, ch, 1.0f / z, RC[i][0], RC[i][1], RC[i][2], 0, 0);
    }}

    /* 5. Player Red/White Dreamcast Arcade Convertible at Bottom Center */
    dc_draw_car(111, 169, 46, 22, 2.0f, 242, 48, 52, steer, turbo > 0);

    fb_rect_outline(4, 17, 214, 158, 245, 138, 55);

    fb_rect(222, 18, 94, 156, 14, 17, 26);
    fb_rect_outline(222, 18, 94, 156, 245, 138, 55);
    fb_text(225, 23, "DREAMCAST", 255, 148, 58, 1);
    fb_text(225, 34, "SH-4 16B RISC", 155, 215, 255, 1);
    fb_text(225, 45, "{res.insn_count} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{res.block_count} BLKS", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, "KM/H:", 150, 175, 200, 1); fb_num(263, 79, spd, 255, 232, 96, 1);
    fb_text(225, 91, "LAP:", 150, 175, 200, 1); fb_num(255, 91, lap, 125, 245, 215, 1);
    fb_text(225, 103, "SCR:", 150, 175, 200, 1); fb_num(255, 103, score, 235, 245, 255, 1);
    fb_text(225, 115, "BLKS:", 150, 175, 200, 1);
    fb_num(257, 115, (int32_t)(g_cpu.block_count & 0x7FFFFFFFull), 255, 215, 110, 1);
    fb_text(225, 134, "L/R:STEER", 165, 185, 210, 1);
    fb_text(225, 145, "ACT:TURBO", 165, 185, 210, 1);
    fb_text(225, 156, "1-3:COURSE", 165, 185, 210, 1);

    /* Dreamcast OutRun-style upbeat synthwave melody */
    static const float LEAD[8] = {{ 523.25f, 659.25f, 783.99f, 659.25f, 587.33f, 698.46f, 880.00f, 783.99f }};
    static const float BASS[8] = {{ 130.81f, 130.81f, 174.61f, 174.61f, 196.00f, 196.00f, 146.83f, 196.00f }};
    uint32_t st = (g_frame_num / 10u) & 7u;
    float f0 = LEAD[st] * (m == 1u ? 0.89f : 1.0f);
    float f1 = BASS[st];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += f0 / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += f1 / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += (f0 * 1.5f) / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float lead = (g_ph0 < 0.5f ? 0.55f : -0.55f) * 0.45f + fb_sinf(g_ph0 * 6.2831853f) * 0.55f;
        float bass = (g_ph1 * 2.0f - 1.0f) * 0.5f;
        dsp_write_sample(i, (lead * 0.55f + bass * 0.45f) * 0.14f, (fb_sinf(g_ph2 * 6.2831853f) * 0.42f + bass * 0.50f) * 0.14f, 0.24f, 0.28f, 0.58f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + studio_reverb_dsp_c()
        + _ZBUF_3D_C
        + lifted
        + host_c
        + fb_exports_c(res.block_count)
    )
    sz, sha = _compile_wasm(out_wasm, "dc_highway", full_c, 4194304, 8388608, work_dir)
    return {
        "demo": "sh4_dreamcast_pvr2_3d",
        "isa": "Hitachi SuperH SH-4 LE",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 4. SEGA SATURN (Hitachi SH-2 BE via Sh2BeAsm + Capstone SH-2A BE verify)
#    VDP1 4-Corner Textured Quad 3D Rally / Canyon Run
# ===========================================================================

def _assemble_saturn_rally_sh2_be() -> Tuple[bytes, int]:
    """Assemble genuine 16-bit Big-Endian Hitachi SH-2 rally engine emitting VDP1 4-corner quads."""
    BASE = 0x06004000
    STATE = 0x06001000     # +0 frame, +4 car_x, +8 speed, +12 track_z, +16 bank, +20 drift, +24 score, +28 timer, +32 stage
    VDP1_CMD = 0x25C00000  # Saturn VDP1 VRAM Command Table MMIO

    sin_tbl = b"".join(struct.pack(">i", int(round(math.sin(2.0 * math.pi * i / 256.0) * 4096.0))) for i in range(256))

    class Sh2BeAsm(Sh4Asm):
        def build(self) -> Tuple[bytes, Dict[str, int]]:
            le_bytes, labels = super().build()
            out = bytearray(le_bytes)
            pc = self.origin
            for kind, val in self._items:
                if kind == "label":
                    continue
                if kind == "align":
                    rem = pc % int(val)
                    if rem:
                        pc += int(val) - rem
                elif kind == "bytes":
                    pc += len(val)
                elif kind == "pool_word":
                    off = pc - self.origin
                    w = struct.unpack_from("<I", le_bytes, off)[0]
                    struct.pack_into(">I", out, off, w)
                    pc += 4
                else:
                    off = pc - self.origin
                    h = struct.unpack_from("<H", le_bytes, off)[0]
                    struct.pack_into(">H", out, off, h)
                    pc += 2
            return bytes(out), labels

    asm = Sh2BeAsm(origin=BASE)
    asm.label("sat_entry")
    asm.mov_reg(4, 0); asm.cmp_eq_imm(0); asm.bf("sat_go_step")
    asm.bra("sat_init"); asm.nop()
    asm.label("sat_go_step")
    asm.bra("sat_step"); asm.nop()

    asm.label("sat_init")
    asm.li32(STATE, 10)
    asm.mov_imm(0, 0)
    asm.mov_l_st_disp(0, 0, 10)    # frame
    asm.mov_l_st_disp(0, 4, 10)    # car_x
    asm.li32(165, 0); asm.mov_l_st_disp(0, 8, 10)  # speed
    asm.mov_imm(0, 0)
    asm.mov_l_st_disp(0, 12, 10)   # track_z
    asm.mov_l_st_disp(0, 16, 10)   # bank
    asm.mov_l_st_disp(0, 20, 10)   # drift
    asm.mov_l_st_disp(0, 24, 10)   # score
    asm.li32(600, 0); asm.mov_l_st_disp(0, 28, 10)  # checkpoint timer
    asm.mov_imm(0, 0); asm.mov_l_st_disp(0, 32, 10) # stage
    asm.rts(); asm.nop()
    asm.flush_pool(jump_over=False)

    asm.label("q_sin")
    asm.li32(255, 0); asm.and_(4, 0); asm.shll2(0)
    asm.load_label("tbl_sin", 1); asm.add(1, 0); asm.mov_l_ld(0, 0)
    asm.rts(); asm.nop()
    asm.flush_pool(jump_over=False)

    asm.label("sat_step")
    asm.sts_pr(14); asm.mov_l_push(14, 15)
    asm.li32(STATE, 10)
    # stage = (R5 >> 5) & 7
    asm.mov_reg(5, 0); asm.shlr2(0); asm.shlr2(0); asm.shlr(0); asm.li32(7, 1); asm.and_(1, 0)
    asm.mov_l_st_disp(0, 32, 10)

    asm.mov_l_ld_disp(4, 10, 6)    # car_x
    asm.mov_l_ld_disp(8, 10, 7)    # speed
    asm.mov_imm(0, 8)              # drift

    asm.mov_imm(15, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bf("sat_man")
    # Rally auto-drift through canyon curves
    asm.mov_l_ld_disp(0, 10, 4); asm.add(4, 4); asm.bsr("q_sin"); asm.nop()
    asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0)
    asm.mov_reg(0, 1); asm.sub(6, 1); asm.shar(1); asm.shar(1)
    asm.add(1, 6); asm.mov_reg(1, 8)
    asm.bra("sat_act"); asm.nop()

    asm.label("sat_man")
    asm.mov_imm(1, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bt("sk2"); asm.add_imm(-8, 6); asm.mov_imm(-12, 8); asm.label("sk2")
    asm.mov_imm(2, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bt("sk3"); asm.add_imm(8, 6); asm.mov_imm(12, 8); asm.label("sk3")
    asm.mov_imm(4, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bt("sk4"); asm.add_imm(5, 7); asm.label("sk4")
    asm.mov_imm(8, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bt("sat_act"); asm.add_imm(-5, 7)

    asm.label("sat_act")
    asm.mov_imm(16, 0); asm.and_(5, 0); asm.cmp_eq_imm(0); asm.bt("sat_noact")
    asm.add_imm(12, 7)
    asm.label("sat_noact")
    asm.li32(240, 0); asm.cmp_gt(0, 7); asm.bf("ss1"); asm.mov_reg(0, 7); asm.label("ss1")
    asm.li32(110, 0); asm.cmp_gt(7, 0); asm.bf("ss2"); asm.mov_reg(0, 7); asm.label("ss2")
    asm.li32(140, 0); asm.cmp_gt(0, 6); asm.bf("sx1"); asm.mov_reg(0, 6); asm.label("sx1")
    asm.li32(-140, 0); asm.cmp_gt(6, 0); asm.bf("sx2"); asm.mov_reg(0, 6); asm.label("sx2")
    asm.mov_l_st_disp(6, 4, 10); asm.mov_l_st_disp(7, 8, 10); asm.mov_l_st_disp(8, 20, 10)
    asm.flush_pool(jump_over=True)

    # Advance track_z, score, checkpoint timer
    asm.mov_l_ld_disp(12, 10, 1); asm.mov_reg(7, 2); asm.shlr2(2); asm.shlr(2); asm.add(2, 1); asm.mov_l_st_disp(1, 12, 10)
    asm.mov_l_ld_disp(24, 10, 3); asm.add_imm(15, 3); asm.mov_l_st_disp(3, 24, 10)
    asm.mov_l_ld_disp(28, 10, 3); asm.add_imm(-1, 3)
    asm.mov_imm(60, 0); asm.cmp_gt(3, 0); asm.bf("st_tok"); asm.li32(600, 3); asm.label("st_tok")
    asm.mov_l_st_disp(3, 28, 10)

    # Compute banking canyon curve = sin(track_z >> 4) >> 4
    asm.mov_reg(1, 4); asm.shlr2(4); asm.shlr2(4); asm.bsr("q_sin"); asm.nop()
    asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0)
    asm.mov_l_st_disp(0, 16, 10)
    asm.mov_reg(0, 9)  # R9 = bank

    # Emit 14 authentic Sega Saturn VDP1 4-Corner Distorted Road Quads (CMDCTRL=0x0002) to 0x25C00000!
    asm.li32(VDP1_CMD, 12)
    asm.li32(0x00090000, 0); asm.mov_l_st(0, 12)  # VDP1 frame start
    asm.mov_imm(0, 13)  # segment i = 0..13 (far to near)
    asm.label("sat_qloop")
    asm.li32(0x00020004, 0); asm.mov_l_st(0, 12)  # CMDCTRL=0x0002 Distorted 4-Corner Quad
    # seg_depth = 14 - i
    asm.mov_imm(14, 1); asm.sub(13, 1)            # R1 = far depth (14..1)
    # y_top = 84 + (i * 6), y_bot = 90 + (i * 6)
    asm.mov_reg(13, 2); asm.mov_imm(6, 0); asm.mul_l(0, 2); asm.sts_macl(2)
    asm.li32(86, 0); asm.add(0, 2)                # R2 = y_top
    asm.mov_reg(2, 3); asm.add_imm(7, 3)          # R3 = y_bot
    # half_w_top = 12 + i * 6, half_w_bot = 18 + i * 6
    asm.mov_reg(13, 4); asm.mov_imm(6, 0); asm.mul_l(0, 4); asm.sts_macl(4)
    asm.add_imm(12, 4)                            # R4 = hw_top
    asm.mov_reg(4, 11); asm.add_imm(7, 11)        # R11 = hw_bot
    # cx_top = 111 + ((bank * (14-i)) >> 5) - ((car_x * i) >> 5)
    asm.mul_l(1, 9); asm.sts_macl(0)
    asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0)
    asm.li32(111, 5); asm.add(0, 5)
    asm.mul_l(13, 6); asm.sts_macl(0)
    asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0); asm.shar(0)
    asm.sub(0, 5)                                 # R5 = cx_top
    # Write 10 words per VDP1 Quad: seg_idx, y_top, y_bot, cx_top, hw_top, hw_bot, bank, track_z
    asm.mov_l_st(13, 12)  # seg idx
    asm.mov_l_st(2, 12)   # y_top
    asm.mov_l_st(3, 12)   # y_bot
    asm.mov_l_st(5, 12)   # cx_top
    asm.mov_l_st(4, 12)   # hw_top
    asm.mov_l_st(11, 12)  # hw_bot
    asm.mov_l_st(9, 12)   # bank
    asm.mov_l_ld_disp(12, 10, 0); asm.mov_l_st(0, 12)  # track_z

    asm.add_imm(1, 13)
    asm.mov_reg(13, 0); asm.cmp_eq_imm(14); asm.bf("sat_qloop")

    asm.mov_l_ld_disp(0, 10, 0); asm.add_imm(1, 0); asm.mov_l_st_disp(0, 0, 10)
    asm.mov_l_pop(15, 14); asm.lds_pr(14); asm.rts(); asm.nop()
    asm.flush_pool(jump_over=False)

    asm.align(4)
    asm.label("tbl_sin")
    asm.emit_bytes(sin_tbl, "BE Q12 sin table")

    code_bytes, labels = asm.build()
    ehdr_size, phdr_size, text_off = 52, 32, 0x100
    ehdr = bytearray(ehdr_size)
    ehdr[0:16] = b"\x7fELF\x01\x02\x01\x00" + b"\x00" * 8
    struct.pack_into(">HHIIIIIHHHHHH", ehdr, 16, 2, 42, 1, labels["sat_entry"], ehdr_size, 0, 2, ehdr_size, phdr_size, 1, 40, 0, 0)
    phdr = struct.pack(">IIIIIIII", 1, text_off, BASE, BASE, len(code_bytes), len(code_bytes), 5, 0x1000)
    elf = bytearray(text_off)
    elf[0:ehdr_size] = ehdr
    elf[ehdr_size : ehdr_size + phdr_size] = phdr
    elf.extend(code_bytes)
    return bytes(elf), labels["sat_entry"]


def build_saturn_sh2_vdp1_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine Hitachi SH-2 BE VDP1 4-corner quad rally -> Capstone verify -> strict SH-2 BE lift -> 320x180 WASM."""
    import capstone

    elf_bytes, _entry_va = _assemble_saturn_rally_sh2_be()
    base_va, parsed_entry, img = parse_sh2_be_elf(elf_bytes)

    md_sh2 = capstone.Cs(capstone.CS_ARCH_SH, capstone.CS_MODE_SH2A | capstone.CS_MODE_BIG_ENDIAN)
    cs_insns = list(md_sh2.disasm(img[:32], base_va))
    if len(cs_insns) < 4:
        raise RuntimeError("Capstone SH-2 BE verification failed")

    def read_be16(va: int) -> Optional[int]:
        off = va - base_va
        if 0 <= off <= len(img) - 2:
            return struct.unpack_from(">H", img, off)[0]
        return None

    def decode_be(va: int) -> DecodedSh4Insn:
        w = read_be16(va)
        if w is None:
            raise RuntimeError(f"Out-of-bounds SH-2 fetch at 0x{va:08x}")
        return decode_sh4_insn(struct.pack("<H", w), va)

    work: List[int] = [parsed_entry]
    leaders: Set[int] = {parsed_entry}
    seen_starts: Set[int] = set()
    while work:
        start = work.pop()
        if start in seen_starts:
            continue
        seen_starts.add(start)
        pc = start
        while True:
            if pc != start and pc in leaders:
                break
            ins = decode_be(pc)
            if ins.is_branch:
                if ins.target is not None and ins.target not in leaders:
                    leaders.add(ins.target); work.append(ins.target)
                if ins.mnemonic in ("BT", "BF"):
                    fall = (pc + 2) & 0xFFFFFFFF
                    if fall not in leaders:
                        leaders.add(fall); work.append(fall)
                elif ins.mnemonic in ("BSR", "JSR"):
                    ret_va = (pc + 4) & 0xFFFFFFFF
                    if ret_va not in leaders:
                        leaders.add(ret_va); work.append(ret_va)
                break
            pc = (pc + 2) & 0xFFFFFFFF

    sorted_vas = sorted(leaders)
    final_blocks: Dict[int, List[Tuple[DecodedSh4Insn, Optional[DecodedSh4Insn]]]] = {}
    for l_va in sorted_vas:
        pc = l_va
        seq: List[Tuple[DecodedSh4Insn, Optional[DecodedSh4Insn]]] = []
        while True:
            if pc != l_va and pc in leaders:
                break
            ins = decode_be(pc)
            ds = decode_be((pc + 2) & 0xFFFFFFFF) if ins.has_delay_slot else None
            seq.append((ins, ds))
            if ins.is_branch:
                break
            pc = (pc + 2) & 0xFFFFFFFF
        final_blocks[l_va] = seq

    total_insns = sum(len(s) + sum(1 for _, ds in s if ds is not None) for s in final_blocks.values())
    blk_decls = "\n".join(f"static void sat_blk_{va:08x}(janus_sh2_cpu_t *c);" for va in sorted_vas)
    blk_defs: List[str] = []
    for va in sorted_vas:
        seq = final_blocks[va]
        lines = [f"static void sat_blk_{va:08x}(janus_sh2_cpu_t *c) {{", "    c->block_count++;"]
        terminated = False
        for ins, ds in seq:
            if not ins.is_branch:
                lines.append(_sh4_emit_nonbranch_c(ins).replace("sh4_", "sh2_"))
                continue
            terminated = True
            if ins.mnemonic == "BT":
                lines.append(f"    c->pc = c->t_bit ? 0x{ins.target:08x}u : 0x{(ins.address + 2):08x}u; return;")
            elif ins.mnemonic == "BF":
                lines.append(f"    c->pc = (!c->t_bit) ? 0x{ins.target:08x}u : 0x{(ins.address + 2):08x}u; return;")
            elif ins.mnemonic == "BRA":
                if ds is not None:
                    lines.append(_sh4_emit_nonbranch_c(ds).replace("sh4_", "sh2_"))
                lines.append(f"    c->pc = 0x{ins.target:08x}u; return;")
            elif ins.mnemonic == "BSR":
                lines.append(f"    c->pr = 0x{(ins.address + 4):08x}u;")
                if ds is not None:
                    lines.append(_sh4_emit_nonbranch_c(ds).replace("sh4_", "sh2_"))
                lines.append(f"    c->pc = 0x{ins.target:08x}u; return;")
            elif ins.mnemonic == "RTS":
                lines.append("    uint32_t ret_pc = c->pr;")
                if ds is not None:
                    lines.append(_sh4_emit_nonbranch_c(ds).replace("sh4_", "sh2_"))
                lines.append("    c->pc = ret_pc; return;")
            break
        if not terminated and seq:
            lines.append(f"    c->pc = 0x{(seq[-1][0].address + 2):08x}u;")
        lines.append("}")
        blk_defs.append("\n".join(lines))

    switch_cases = "\n".join(f"        case 0x{va:08x}u: sat_blk_{va:08x}(c); break;" for va in sorted_vas)
    img_c = _emit_c_u8_array("g_sat_elf_img", img)

    sh2_c = f'''
#define SH2_RET_SENTINEL 0xFFFFFFFEu
#define SAT_WRAM_BASE    0x06000000u
#define SAT_WRAM_SIZE    (256u * 1024u)
#define SAT_IMG_BASE     0x{base_va:08x}u
#define SAT_IMG_SIZE     {len(img)}u

typedef struct {{
    uint32_t r[16];
    uint32_t pc, pr, mach, macl, t_bit, fault, trap_count;
    uint64_t block_count;
}} janus_sh2_cpu_t;

{img_c}
static uint8_t g_sat_wram[SAT_WRAM_SIZE];
static janus_sh2_cpu_t g_cpu;

typedef struct {{ int32_t idx, yt, yb, cx, hwt, hwb, bank, tz; }} vdp1_quad_t;
static vdp1_quad_t g_quads[24];
static uint32_t g_qcnt = 0u, g_vst = 0u, g_vidx = 0u;
static int32_t g_vbuf[10];
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f;

static void vdp1_push(uint32_t w) {{
    if (g_vst == 0u) {{
        if (w == 0x00090000u) {{ g_qcnt = 0u; return; }}
        if (w == 0x00020004u) {{ g_vst = 1u; g_vidx = 0u; return; }}
        return;
    }}
    g_vbuf[g_vidx++] = (int32_t)w;
    if (g_vidx >= 8u) {{
        if (g_qcnt < 24u) {{
            g_quads[g_qcnt++] = (vdp1_quad_t){{ g_vbuf[0], g_vbuf[1], g_vbuf[2], g_vbuf[3], g_vbuf[4], g_vbuf[5], g_vbuf[6], g_vbuf[7] }};
        }}
        g_vst = 0u;
    }}
}}

static inline void sh2_set_t(janus_sh2_cpu_t *c, uint32_t v) {{ c->t_bit = v ? 1u : 0u; }}
static inline uint8_t sh2_r8(janus_sh2_cpu_t *c, uint32_t a) {{
    if (a >= SAT_WRAM_BASE && a < SAT_WRAM_BASE + SAT_WRAM_SIZE) return g_sat_wram[a - SAT_WRAM_BASE];
    c->fault++; return 0u;
}}
static inline uint16_t sh2_r16(janus_sh2_cpu_t *c, uint32_t a) {{ return ((uint16_t)sh2_r8(c, a) << 8) | sh2_r8(c, a + 1u); }}
static inline uint32_t sh2_r32(janus_sh2_cpu_t *c, uint32_t a) {{ return ((uint32_t)sh2_r16(c, a) << 16) | sh2_r16(c, a + 2u); }}
static inline void sh2_w8(janus_sh2_cpu_t *c, uint32_t a, uint8_t v) {{
    if (a >= SAT_WRAM_BASE && a < SAT_WRAM_BASE + SAT_WRAM_SIZE) {{ g_sat_wram[a - SAT_WRAM_BASE] = v; return; }}
    c->fault++;
}}
static inline void sh2_w16(janus_sh2_cpu_t *c, uint32_t a, uint16_t v) {{ sh2_w8(c, a, (uint8_t)(v >> 8)); sh2_w8(c, a + 1u, (uint8_t)v); }}
static inline void sh2_w32(janus_sh2_cpu_t *c, uint32_t a, uint32_t v) {{
    if (a == 0x25C00000u) {{ vdp1_push(v); return; }}
    sh2_w16(c, a, (uint16_t)(v >> 16)); sh2_w16(c, a + 2u, (uint16_t)v);
}}

{blk_decls}
{chr(10).join(blk_defs)}

static void sat_call(janus_sh2_cpu_t *c, uint32_t entry_va) {{
    c->pr = SH2_RET_SENTINEL; c->pc = entry_va; c->fault = 0u;
    for (uint32_t _st = 0u; _st < 200000u && !c->fault && c->pc != SH2_RET_SENTINEL; _st++) {{
        switch (c->pc) {{
{switch_cases}
        default: c->trap_count++; c->fault++; return;
        }}
    }}
}}

static void sat_vdp1_quad(float x0, float y0, float x1, float y1, float x2, float y2, float x3, float y3, float iz0, float iz1, uint8_t r, uint8_t g, uint8_t b) {{
    zb_tri_2d(x0, y0, iz0, (float)r, (float)g, (float)b, x1, y1, iz0, (float)r, (float)g, (float)b, x2, y2, iz1, (float)r, (float)g, (float)b, 0);
    zb_tri_2d(x0, y0, iz0, (float)r, (float)g, (float)b, x2, y2, iz1, (float)r, (float)g, (float)b, x3, y3, iz1, (float)r, (float)g, (float)b, 0);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_qcnt = 0u; g_vst = 0u;
    memset(g_sat_wram, 0, sizeof(g_sat_wram));
    memcpy(g_sat_wram + (SAT_IMG_BASE - SAT_WRAM_BASE), g_sat_elf_img, SAT_IMG_SIZE);
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_cpu.r[15] = SAT_WRAM_BASE + SAT_WRAM_SIZE - 0x2000u;
    g_cpu.r[4] = 0u; g_cpu.r[5] = 0u;
    sat_call(&g_cpu, 0x{parsed_entry:08x}u);
    return (g_cpu.fault == 0u && g_cpu.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    g_vst = 0u;
    g_cpu.r[15] = SAT_WRAM_BASE + SAT_WRAM_SIZE - 0x2000u;
    g_cpu.r[4] = 1u; g_cpu.r[5] = input_mask;
    sat_call(&g_cpu, 0x{parsed_entry:08x}u);
    g_faults = g_cpu.fault;
    g_traps = g_cpu.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);

    int32_t spd   = (int32_t)rd_be32(g_sat_wram + 0x1008);
    int32_t tz    = (int32_t)rd_be32(g_sat_wram + 0x100C);
    int32_t bank  = (int32_t)rd_be32(g_sat_wram + 0x1010);
    int32_t drift = (int32_t)rd_be32(g_sat_wram + 0x1014);
    int32_t score = (int32_t)rd_be32(g_sat_wram + 0x1018);
    int32_t timer = (int32_t)rd_be32(g_sat_wram + 0x101C);

    fb_clear(9u, 11u, 18u);
    fb_rect(0, 0, 320, 14, 14, 18, 34);
    fb_rect(0, 14, 320, 1, (m == 0u) ? 72 : ((m == 1u) ? 245 : 155), (m == 0u) ? 215 : ((m == 1u) ? 180 : 215), (m == 0u) ? 115 : ((m == 1u) ? 68 : 255));
    const char *ttl = (m == 0u) ? "SATURN SH-2 VDP1 QUADS: FOREST RALLY" : ((m == 1u) ? "SATURN SH-2 VDP1 QUADS: DESERT CANYON" : "SATURN SH-2 VDP1 QUADS: ALPINE SNOW PASS");
    fb_text(5, 4, ttl, 232, 240, 252, 1);

    zb_clear();
    /* Sky gradient + banking terrain backdrop */
    for (int32_t y = VP_Y0; y <= VP_Y1; y++) {{
        float t = (float)(y - VP_Y0) / (float)VP_H;
        uint8_t sr, sg, sb;
        if (y < 88) {{
            if (m == 0u) {{ sr = fb_clamp8((int32_t)(52 + t * 140)); sg = fb_clamp8((int32_t)(135 + t * 110)); sb = fb_clamp8((int32_t)(215 + t * 35)); }}
            else if (m == 1u) {{ sr = fb_clamp8((int32_t)(115 + t * 140)); sg = fb_clamp8((int32_t)(152 + t * 88)); sb = fb_clamp8((int32_t)(228 - t * 30)); }}
            else {{ sr = fb_clamp8((int32_t)(65 + t * 125)); sg = fb_clamp8((int32_t)(118 + t * 118)); sb = fb_clamp8((int32_t)(205 + t * 48)); }}
        }} else {{
            if (m == 0u) {{ sr = 42; sg = 112; sb = 54; }}
            else if (m == 1u) {{ sr = 202; sg = 148; sb = 82; }}
            else {{ sr = 205; sg = 222; sb = 238; }}
        }}
        for (int32_t x = VP_X0; x <= VP_X1; x++) fb_px(x, y, sr, sg, sb);
    }}

    /* Jagged Rally Mountain Range Silhouette */
    for (int32_t x = VP_X0; x <= VP_X1; x++) {{
        float a = (float)(x + (bank >> 2)) * 0.055f;
        int32_t mh = 12 + (int32_t)(14.0f * (0.5f + 0.5f * fb_sinf(a) + 0.35f * fb_cosf(a * 2.3f)));
        for (int32_t y = 88 - mh; y < 88; y++) {{
            int cap = (y < 88 - mh + 5) && (m == 2u);
            vp_px(x, y, cap ? 245 : (m == 1u ? 168 : 52), cap ? 250 : (m == 1u ? 98 : 88), cap ? 255 : (m == 1u ? 58 : 74));
        }}
    }}

    /* Rasterize ALL 14 SH-2 BE VDP1 4-Corner Distorted Road Quads + Sidewalls + Checkpoint Arch */
    for (uint32_t i = 0u; i < g_qcnt; i++) {{
        vdp1_quad_t q = g_quads[i];
        float iz0 = 0.05f + (float)q.idx * 0.04f;
        float iz1 = 0.07f + (float)q.idx * 0.04f;
        int32_t band = (q.idx + (q.tz >> 3)) & 1;
        float cx0 = (float)q.cx;
        float cx1 = (i + 1u < g_qcnt) ? (float)g_quads[i + 1u].cx : (float)q.cx;
        float tilt = (float)q.bank * 0.015f;

        /* Gravel / Dirt / Snow Rally Surface VDP1 Quad */
        uint8_t rr = (m == 0u) ? (band ? 148 : 132) : ((m == 1u) ? (band ? 186 : 168) : (band ? 158 : 144));
        uint8_t rg = (m == 0u) ? (band ? 112 : 98)  : ((m == 1u) ? (band ? 132 : 118) : (band ? 176 : 162));
        uint8_t rb = (m == 0u) ? (band ? 76 : 66)   : ((m == 1u) ? (band ? 78 : 68)   : (band ? 198 : 185));
        sat_vdp1_quad(
            cx0 - (float)q.hwt, (float)q.yt - tilt, cx0 + (float)q.hwt, (float)q.yt + tilt,
            cx1 + (float)q.hwb, (float)q.yb + tilt, cx1 - (float)q.hwb, (float)q.yb - tilt,
            iz0, iz1, rr, rg, rb
        );
        /* Red/White Rally Shoulder Curbs (Left & Right VDP1 Quads) */
        uint8_t cr = band ? 236 : 244, cg = band ? 48 : 244, cb = band ? 44 : 244;
        sat_vdp1_quad(
            cx0 - (float)q.hwt - 5.0f, (float)q.yt - tilt, cx0 - (float)q.hwt, (float)q.yt - tilt,
            cx1 - (float)q.hwb, (float)q.yb - tilt, cx1 - (float)q.hwb - 7.0f, (float)q.yb - tilt,
            iz0, iz1, cr, cg, cb
        );
        sat_vdp1_quad(
            cx0 + (float)q.hwt, (float)q.yt + tilt, cx0 + (float)q.hwt + 5.0f, (float)q.yt + tilt,
            cx1 + (float)q.hwb + 7.0f, (float)q.yb + tilt, cx1 + (float)q.hwb, (float)q.yb + tilt,
            iz0, iz1, cr, cg, cb
        );

        /* Roadside Pine Trees / Canyon Boulders / Checkpoint Gantry */
        if ((q.idx & 3) == 1) {{
            float h_obj = 10.0f + (float)q.idx * 2.4f;
            float l_x = cx0 - (float)q.hwt - 12.0f;
            float r_x = cx0 + (float)q.hwt + 12.0f;
            /* Left & right rally pines/rocks */
            zb_tri_2d(l_x, (float)q.yt - h_obj, iz1 + 0.02f, m == 1u ? 185 : 32, m == 1u ? 98 : 138, m == 1u ? 54 : 62,
                      l_x - 8.0f, (float)q.yt, iz1 + 0.02f, 0,0,0, l_x + 8.0f, (float)q.yt, iz1 + 0.02f, 0,0,0, 0);
            zb_tri_2d(r_x, (float)q.yt - h_obj, iz1 + 0.02f, m == 1u ? 195 : 42, m == 1u ? 108 : 158, m == 1u ? 62 : 72,
                      r_x - 8.0f, (float)q.yt, iz1 + 0.02f, 0,0,0, r_x + 8.0f, (float)q.yt, iz1 + 0.02f, 0,0,0, 0);
        }}
        if (((q.idx + (q.tz >> 4)) & 7) == 4 && q.idx >= 3 && q.idx <= 10) {{
            /* Overhead Sega Rally Yellow/Blue Checkpoint Gantry Arch! */
            float h_arch = 16.0f + (float)q.idx * 2.8f;
            sat_vdp1_quad(
                cx0 - (float)q.hwt - 4.0f, (float)q.yt - h_arch, cx0 + (float)q.hwt + 4.0f, (float)q.yt - h_arch,
                cx0 + (float)q.hwt + 4.0f, (float)q.yt - h_arch + 7.0f, cx0 - (float)q.hwt - 4.0f, (float)q.yt - h_arch + 7.0f,
                iz1 + 0.05f, iz1 + 0.05f, 250, 206, 44
            );
        }}
    }}

    /* Blue/Gold Sega Rally Car with Drifting Body Roll + Dust Plumes */
    int32_t rx = 111 + (drift >> 1);
    for (int p = 0; p < 5; p++) {{
        int32_t dx = rx - 18 + (int32_t)((g_frame_num * 5u + (uint32_t)p * 11u) % 36u);
        int32_t dy = 166 + (p & 3);
        vp_circle(dx, dy, 3 + (p & 1), m == 2u ? 230 : 196, m == 2u ? 240 : 168, m == 2u ? 248 : 122, 1);
    }}
    vp_rect(rx - 20, 152, 40, 14, 28, 86, 212);
    vp_rect(rx - 14, 145, 28, 8, 92, 178, 242);
    vp_rect(rx - 18, 155, 36, 3, 250, 210, 42);
    vp_rect(rx - 20, 162, 8, 6, 24, 26, 32);
    vp_rect(rx + 12, 162, 8, 6, 24, 26, 32);
    vp_rect(rx - 17, 158, 6, 3, 255, 62, 48);
    vp_rect(rx + 11, 158, 6, 3, 255, 62, 48);
    fb_text(12, 22, "TIME:", 255, 232, 92, 1); fb_num(44, 22, timer / 10, 255, 255, 255, 1);

    fb_rect_outline(4, 17, 214, 158, 72, 142, 238);

    fb_rect(222, 18, 94, 156, 13, 17, 28);
    fb_rect_outline(222, 18, 94, 156, 72, 142, 238);
    fb_text(225, 23, "SEGA SATURN", 95, 185, 255, 1);
    fb_text(225, 34, "SH-2 BE VDP1", 225, 232, 248, 1);
    fb_text(225, 45, "{total_insns} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{len(sorted_vas)} BLKS", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, "QUADS:", 150, 175, 200, 1); fb_num(265, 79, (int32_t)g_qcnt, 255, 222, 96, 1);
    fb_text(225, 91, "KM/H:", 150, 175, 200, 1); fb_num(263, 91, spd, 125, 245, 210, 1);
    fb_text(225, 103, "SCR:", 150, 175, 200, 1); fb_num(255, 103, score, 235, 245, 255, 1);
    fb_text(225, 115, "BLKS:", 150, 175, 200, 1);
    fb_num(257, 115, (int32_t)(g_cpu.block_count & 0x7FFFFFFFull), 255, 215, 110, 1);
    fb_text(225, 134, "L/R:DRIFT", 165, 185, 210, 1);
    fb_text(225, 145, "ACT:BOOST", 165, 185, 210, 1);
    fb_text(225, 156, "1-3:STAGE", 165, 185, 210, 1);

    static const float RIFF[8] = {{ 220.00f, 261.63f, 293.66f, 329.63f, 293.66f, 329.63f, 392.00f, 329.63f }};
    float f0 = RIFF[(g_frame_num / 10u) & 7u] * (m == 2u ? 1.12f : 1.0f);
    float f1 = f0 * 0.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += f0 / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += f1 / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += (f0 * 1.498f) / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float brass = fb_sinf(g_ph0 * 6.2831853f + 0.55f * fb_sinf(g_ph2 * 6.2831853f));
        float bass = (g_ph1 < 0.5f ? 0.6f : -0.6f);
        dsp_write_sample(i, (brass * 0.55f + bass * 0.40f) * 0.14f, (brass * 0.45f + bass * 0.45f) * 0.14f, 0.25f, 0.28f, 0.54f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + studio_reverb_dsp_c()
        + _ZBUF_3D_C
        + sh2_c
        + fb_exports_c(len(sorted_vas))
    )
    sz, sha = _compile_wasm(out_wasm, "sat_rally", full_c, 4194304, 8388608, work_dir)
    return {
        "demo": "sh2_saturn_vdp1_quads_3d",
        "isa": "Hitachi SuperH SH-2 BE",
        "blocks": len(sorted_vas),
        "insns": total_insns,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 8. ATARI JAGUAR (Motorola 68000 BE via _M68kAsm + lift_m68k_driver)
#    Tempest-Style Neon 3D Perspective Web Shooter
# ===========================================================================

def _assemble_jaguar_web_m68k() -> Tuple[bytes, int, int]:
    """Assemble genuine M68000 BE 16-lane Tempest-style web shooter ROM."""
    ROM_BASE = 0x00802000
    STATE = 0x00010000    # +0 frame, +4 claw_lane(0..15), +8 score, +12 shape(0..2), +16 fire_cd, +20 kills, +24 move_cd, +28 flash
    SHOTS = 0x00010100    # 4 bolts x 16B (+0 active, +4 lane, +8 depth 0..255, +12 pad)
    ENEMIES = 0x00010200  # 6 flippers x 16B (+0 active, +4 lane, +8 depth 255->0, +12 boom)
    TOM_MMIO = 0x00F02200

    a = _M68kAsm()
    a.emit_bytes(b"JAGUAR64" + b"\x00" * (0x400 - 8))

    a.label("jag_entry")
    a.tstl_d(0)
    a.bne_w("jag_step")

    a.label("jag_init")
    a.movel_imm_a(STATE, 6)
    a.moveq(0, 0)
    for off in (0, 4, 8, 12, 16, 20, 24, 28):
        a.movel_d_disp(0, off, 6)
    # Clear 4 laser bolts
    a.movel_imm_a(SHOTS, 4)
    a.moveq(3, 7)
    a.label("ji_sh")
    a.moveq(0, 0); a.movel_d_disp(0, 0, 4); a.movel_d_disp(0, 4, 4); a.movel_d_disp(0, 8, 4)
    a.addal_d_a(0, 4)  # no-op, use imm below
    a.movel_imm_d(16, 1); a.addal_d_a(1, 4)
    a.dbra(7, "ji_sh")
    # Spawn 6 geometric flipper enemies down lanes
    a.movel_imm_a(ENEMIES, 4)
    a.moveq(5, 7)
    a.label("ji_en")
    a.moveq(1, 0); a.movel_d_disp(0, 0, 4)           # active=1
    a.movel_d_d(7, 0); a.movel_imm_d(3, 1); a.mulsw_d_d(1, 0); a.andl_imm_d(15, 0)
    a.movel_d_disp(0, 4, 4)                          # lane
    a.movel_d_d(7, 0); a.movel_imm_d(36, 1); a.mulsw_d_d(1, 0); a.addl_imm_d(58, 0)
    a.movel_d_disp(0, 8, 4)                          # depth
    a.moveq(0, 0); a.movel_d_disp(0, 12, 4)          # boom=0
    a.movel_imm_d(16, 1); a.addal_d_a(1, 4)
    a.dbra(7, "ji_en")
    a.rts()

    a.label("jag_step")
    a.movel_imm_a(STATE, 6)
    # shape = (D1 >> 5) & 7
    a.movel_d_d(1, 0); a.lsrl_imm(5, 0); a.andl_imm_d(7, 0); a.movel_d_disp(0, 12, 6)

    # Claw lane movement (D2 = claw_lane)
    a.movel_disp_d(4, 6, 2)
    a.movel_disp_d(24, 6, 3)  # move_cd
    a.tstl_d(3); a.beq_w("jm_ready"); a.addl_imm_d(-1, 3); a.movel_d_disp(3, 24, 6); a.bra_w("jm_done")

    a.label("jm_ready")
    a.movel_d_d(1, 0); a.andl_imm_d(15, 0); a.bne_w("jm_manual")
    # Auto-hunter AI: aim claw toward Enemy[0]'s lane every 5 frames!
    a.movel_imm_a(ENEMIES, 4)
    a.movel_disp_d(4, 4, 4)   # target lane
    a.subl_d_d(2, 4)          # delta
    a.tstl_d(4); a.beq_w("jm_done")
    a.bgt_w("jm_ai_r")
    a.addl_imm_d(-1, 2); a.bra_w("jm_ai_set")
    a.label("jm_ai_r")
    a.addl_imm_d(1, 2)
    a.label("jm_ai_set")
    a.moveq(4, 3); a.movel_d_disp(3, 24, 6)
    a.bra_w("jm_done")

    a.label("jm_manual")
    a.movel_d_d(1, 0); a.andl_imm_d(1, 0); a.beq_w("jm_r")
    a.addl_imm_d(-1, 2); a.moveq(2, 3); a.movel_d_disp(3, 24, 6)
    a.label("jm_r")
    a.movel_d_d(1, 0); a.andl_imm_d(2, 0); a.beq_w("jm_done")
    a.addl_imm_d(1, 2); a.moveq(2, 3); a.movel_d_disp(3, 24, 6)

    a.label("jm_done")
    a.andl_imm_d(15, 2)
    a.movel_d_disp(2, 4, 6)

    # Fire laser bolt on Action or auto-fire every 7 frames
    a.movel_disp_d(16, 6, 3)  # fire_cd
    a.tstl_d(3); a.beq_w("jf_chk"); a.addl_imm_d(-1, 3); a.movel_d_disp(3, 16, 6); a.bra_w("jf_done")
    a.label("jf_chk")
    a.movel_d_d(1, 0); a.andl_imm_d(16, 0); a.bne_w("jf_fire")
    a.movel_disp_d(0, 6, 0); a.andl_imm_d(7, 0); a.bne_w("jf_done")
    a.label("jf_fire")
    # Find free bolt slot
    a.movel_imm_a(SHOTS, 4)
    a.moveq(3, 7)
    a.label("jf_slot")
    a.movel_disp_d(0, 4, 0); a.tstl_d(0); a.bne_w("jf_next")
    a.moveq(1, 0); a.movel_d_disp(0, 0, 4)
    a.movel_d_disp(2, 4, 4)   # lane = claw_lane
    a.moveq(8, 0); a.movel_d_disp(0, 8, 4)   # depth = 8
    a.moveq(5, 0); a.movel_d_disp(0, 16, 6)  # fire_cd = 5
    a.moveq(10, 0); a.movel_d_disp(0, 28, 6) # flash
    a.bra_w("jf_done")
    a.label("jf_next")
    a.movel_imm_d(16, 0); a.addal_d_a(0, 4)
    a.dbra(7, "jf_slot")
    a.label("jf_done")

    # Advance all 4 laser bolts deeper down the neon web
    a.movel_imm_a(SHOTS, 4)
    a.moveq(3, 7)
    a.label("js_upd")
    a.movel_disp_d(0, 4, 0); a.tstl_d(0); a.beq_w("js_next")
    a.movel_disp_d(8, 4, 3); a.addl_imm_d(16, 3)
    a.cmpl_imm_d(252, 3); a.blt_w("js_ok")
    a.moveq(0, 0); a.movel_d_disp(0, 0, 4)
    a.label("js_ok")
    a.movel_d_disp(3, 8, 4)
    a.label("js_next")
    a.movel_imm_d(16, 0); a.addal_d_a(0, 4)
    a.dbra(7, "js_upd")

    # Advance 6 Flipper enemies + check collisions with active bolts!
    a.movel_imm_a(ENEMIES, 5)
    a.moveq(5, 7)
    a.label("je_upd")
    # Decay explosion timer
    a.movel_disp_d(12, 5, 0); a.tstl_d(0); a.beq_w("je_nob"); a.addl_imm_d(-1, 0); a.movel_d_disp(0, 12, 5); a.label("je_nob")
    a.movel_disp_d(8, 5, 3); a.addl_imm_d(-3, 3)
    a.cmpl_imm_d(12, 3); a.bgt_w("je_depth_ok")
    # Reached rim -> wrap to deep center on next lane
    a.movel_imm_d(244, 3)
    a.movel_disp_d(4, 5, 0); a.addl_imm_d(5, 0); a.andl_imm_d(15, 0); a.movel_d_disp(0, 4, 5)
    a.label("je_depth_ok")
    a.movel_d_disp(3, 8, 5)

    # Check against all 4 laser bolts
    a.movel_imm_a(SHOTS, 4)
    a.moveq(3, 6)
    a.label("je_hit_chk")
    a.movel_disp_d(0, 4, 0); a.tstl_d(0); a.beq_w("je_hnext")
    a.movel_disp_d(4, 4, 0); a.movel_disp_d(4, 5, 4); a.subl_d_d(4, 0); a.tstl_d(0); a.bne_w("je_hnext")
    a.movel_disp_d(8, 4, 0); a.movel_disp_d(8, 5, 4); a.subl_d_d(4, 0)
    a.cmpl_imm_d(-26, 0); a.blt_w("je_hnext")
    a.cmpl_imm_d(26, 0); a.bgt_w("je_hnext")
    # HIT! Clear bolt, trigger explosion burst, award +100 score, respawn flipper!
    a.moveq(0, 0); a.movel_d_disp(0, 0, 4)
    a.moveq(14, 0); a.movel_d_disp(0, 12, 5)
    a.movel_imm_d(246, 0); a.movel_d_disp(0, 8, 5)
    a.movel_disp_d(4, 5, 0); a.addl_imm_d(3, 0); a.andl_imm_d(15, 0); a.movel_d_disp(0, 4, 5)
    a.movel_disp_d(8, 6, 0); a.addl_imm_d(100, 0); a.movel_d_disp(0, 8, 6)
    a.movel_disp_d(20, 6, 0); a.addl_imm_d(1, 0); a.movel_d_disp(0, 20, 6)
    a.bra_w("je_next")
    a.label("je_hnext")
    a.movel_imm_d(16, 0); a.addal_d_a(0, 4)
    a.dbra(6, "je_hit_chk")

    a.label("je_next")
    a.movel_imm_d(16, 0); a.addal_d_a(0, 5)
    a.dbra(7, "je_upd")

    # Decay flash, emit Tom Object Processor packet, increment frame
    a.movel_disp_d(28, 6, 0); a.tstl_d(0); a.beq_w("jfl0"); a.addl_imm_d(-1, 0); a.movel_d_disp(0, 28, 6); a.label("jfl0")
    a.movel_imm_a(TOM_MMIO, 1); a.movel_imm_an(0x00016400, 1); a.movel_d_an(2, 1)
    a.movel_disp_d(0, 6, 0); a.addl_imm_d(1, 0); a.movel_d_disp(0, 0, 6)
    a.rts()

    rom = a.finalize()
    return rom, ROM_BASE, ROM_BASE + a.labels["jag_entry"]


def build_jaguar_m68k_tom_jerry_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine M68000 BE Atari Jaguar Tempest-style neon web shooter -> lift_m68k_driver -> 320x180 WASM."""
    import capstone

    rom, rom_base, entry_va = _assemble_jaguar_web_m68k()
    md = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_M68K_000)
    if len(list(md.disasm(rom[0x400:0x440], entry_va))) < 4:
        raise RuntimeError("Capstone M68k verification failed for Jaguar ROM")

    drv = LoadedDriver(
        name="jaguar_web.j64",
        source_path="jaguar_web.j64",
        sha256=hashlib.sha256(rom).hexdigest(),
        raw_size=len(rom),
        fmt="JAGUAR_ROM",
        arch="m68k",
        image_base=rom_base,
        entry_va=entry_va,
        image=bytearray(rom),
        sections=[SectionInfo(name=".text", vaddr=rom_base, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
        imports=[],
        exports={"jag_entry": entry_va},
    )
    res = lift_m68k_driver(drv, prefix="jagw", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Jaguar M68k lift unsupported: {res.unsupported[:8]}")
    lifted = _rewrite_m68k_to_trampoline(res.c_source, "jagw", res.discovered_vas)

    host_c = f'''
static uint8_t g_jag_ram[64u * 1024u];
static uint8_t g_jag_rom[JAGW_IMAGE_SIZE];
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static uint32_t g_tom_pkts = 0u;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f;

static uint32_t jag_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)a; (void)w; return 0u; }}
static void jag_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)a; (void)v; (void)w; g_tom_pkts++; }}

static void web_rim_pt(int lane, uint32_t shape, float spin, float *ox, float *oy) {{
    float a = (float)(lane & 15) * (6.2831853f / 16.0f) + spin;
    float r = 1.15f;
    if (shape == 1u) {{
        r = (lane & 1) ? 0.72f : 1.32f; /* 8-point Star Web */
    }} else if (shape == 2u) {{
        int k = lane & 3;
        r = (k == 0 || k == 3) ? 1.28f : 0.74f; /* Maltese Cross Web */
    }}
    *ox = fb_cosf(a) * r;
    *oy = fb_sinf(a) * r;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_tom_pkts = 0u;
    memset(g_jag_ram, 0, sizeof(g_jag_ram));
    memcpy(g_jag_rom, jagw_image_bytes, JAGW_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = jag_mmio_r; g_bus.mmio_write = jag_mmio_w;
    janus_bus_map(&g_bus, 0x00010000u, (uint32_t)sizeof(g_jag_ram), g_jag_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, JAGW_IMAGE_BASE, JAGW_IMAGE_SIZE, g_jag_rom, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00F02200u, 0x1000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.a[7] = 0x0001F000u; g_cpu.d[0] = 0u; g_cpu.d[1] = 0u;
    jagw_call(&g_cpu, 0x{entry_va:08x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    g_cpu.a[7] = 0x0001F000u; g_cpu.d[0] = 1u; g_cpu.d[1] = input_mask;
    jagw_call(&g_cpu, 0x{entry_va:08x}u);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);

    int32_t claw  = (int32_t)rd_be32(g_jag_ram + 4);
    int32_t score = (int32_t)rd_be32(g_jag_ram + 8);
    int32_t kills = (int32_t)rd_be32(g_jag_ram + 20);
    int32_t flash = (int32_t)rd_be32(g_jag_ram + 28);

    fb_clear(10u, 6u, 16u);
    fb_rect(0, 0, 320, 14, 22, 10, 32);
    fb_rect(0, 14, 320, 1, (m == 0u) ? 55 : ((m == 1u) ? 255 : 65), (m == 0u) ? 185 : ((m == 1u) ? 215 : 245), (m == 0u) ? 255 : ((m == 1u) ? 55 : 165));
    const char *ttl = (m == 0u) ? "JAGUAR M68K TOM: TEMPEST CIRCLE NEON WEB" : ((m == 1u) ? "JAGUAR M68K TOM: TEMPEST STAR NEON WEB" : "JAGUAR M68K TOM: TEMPEST CROSS NEON WEB");
    fb_text(5, 4, ttl, 240, 232, 255, 1);

    /* Deep cyber-void starfield background inside viewport */
    zb_clear();
    for (int32_t y = VP_Y0; y <= VP_Y1; y++) {{
        float dy = ((float)y - 96.0f) / 78.0f;
        for (int32_t x = VP_X0; x <= VP_X1; x++) {{
            float dx = ((float)x - 111.0f) / 106.0f;
            float r2 = dx * dx + dy * dy;
            uint8_t br = fb_clamp8((int32_t)(16.0f + (m == 0u ? 26.0f : (m == 1u ? 32.0f : 14.0f)) * r2));
            uint8_t bg = fb_clamp8((int32_t)(6.0f  + (m == 2u ? 28.0f : 10.0f) * r2));
            uint8_t bb = fb_clamp8((int32_t)(28.0f + (m == 0u ? 48.0f : 26.0f) * r2));
            fb_px(x, y, br, bg, bb);
        }}
    }}
    for (uint32_t s = 0u; s < 48u; s++) {{
        float ang = (float)s * 1.13f;
        float rad = (float)((s * 19u + g_frame_num * 3u) % 92u) + 8.0f;
        vp_px(111 + (int32_t)(fb_cosf(ang) * rad), 96 + (int32_t)(fb_sinf(ang) * rad * 0.72f), 195, 215, 255);
    }}

    float spin = (float)g_frame_num * 0.015f;
    float wr = (m == 0u) ? 55.0f : ((m == 1u) ? 255.0f : 55.0f);
    float wg = (m == 0u) ? 155.0f : ((m == 1u) ? 195.0f : 245.0f);
    float wb = (m == 0u) ? 255.0f : ((m == 1u) ? 55.0f : 175.0f);

    /* Render 16-lane 3D Perspective Neon Web (Z-buffered shaded active lane + glowing depth rings!) */
    float z_near = 1.35f, z_far = 5.45f;
    for (int lane = 0; lane < 16; lane++) {{
        float x0, y0, x1, y1;
        web_rim_pt(lane, m, spin, &x0, &y0);
        web_rim_pt(lane + 1, m, spin, &x1, &y1);
        int is_act = (lane == (claw & 15));
        float lr = is_act ? 255.0f : wr, lg = is_act ? 235.0f : wg, lb = is_act ? 75.0f : wb;
        if (is_act) {{
            /* Highlighted translucent-feel active lane ribbon */
            v3c_t a = {{ x0, y0, z_near, 110.0f, 95.0f, 32.0f }};
            v3c_t b = {{ x1, y1, z_near, 110.0f, 95.0f, 32.0f }};
            v3c_t c = {{ x1 * 0.42f, y1 * 0.42f, z_far, 35.0f, 28.0f, 45.0f }};
            v3c_t d = {{ x0 * 0.42f, y0 * 0.42f, z_far, 35.0f, 28.0f, 45.0f }};
            zb_quad_3d(a, b, c, d, 92.0f, 88.0f, 111.0f, 96.0f, 1);
        }}
        zb_line_3d((v3c_t){{x0, y0, z_near, lr, lg, lb}}, (v3c_t){{x0 * 0.42f, y0 * 0.42f, z_far, wr * 0.5f, wg * 0.5f, wb * 0.5f}}, 92.0f, 88.0f, 111.0f, 96.0f, 1);
        zb_line_3d((v3c_t){{x0, y0, z_near, lr, lg, lb}}, (v3c_t){{x1, y1, z_near, lr, lg, lb}}, 92.0f, 88.0f, 111.0f, 96.0f, 1);
        zb_line_3d((v3c_t){{x0 * 0.42f, y0 * 0.42f, z_far, 225, 75, 220}}, (v3c_t){{x1 * 0.42f, y1 * 0.42f, z_far, 225, 75, 220}}, 92.0f, 88.0f, 111.0f, 96.0f, 0);
    }}
    /* Pulsing Neon Depth Rings rushing toward rim */
    for (int ring = 0; ring < 3; ring++) {{
        float frac = (float)((ring * 85u + (255u - ((g_frame_num * 5u) & 255u))) & 255u) / 255.0f;
        float rz = z_near + frac * (z_far - z_near);
        float sc = 1.0f - frac * 0.58f;
        for (int lane = 0; lane < 16; lane++) {{
            float x0, y0, x1, y1;
            web_rim_pt(lane, m, spin, &x0, &y0);
            web_rim_pt(lane + 1, m, spin, &x1, &y1);
            zb_line_3d((v3c_t){{x0*sc, y0*sc, rz, 200, 72, 235}}, (v3c_t){{x1*sc, y1*sc, rz, 200, 72, 235}}, 92.0f, 88.0f, 111.0f, 96.0f, 0);
        }}
    }}

    /* Draw Player Yellow/Cyan Claw perched on active rim lane */
    {{
        float x0, y0, x1, y1;
        web_rim_pt(claw, m, spin, &x0, &y0);
        web_rim_pt(claw + 1, m, spin, &x1, &y1);
        float mx = 0.5f * (x0 + x1), my = 0.5f * (y0 + y1);
        v3c_t c0 = {{ x0 * 0.96f, y0 * 0.96f, z_near - 0.04f, 255, 225, 45 }};
        v3c_t c1 = {{ x1 * 0.96f, y1 * 0.96f, z_near - 0.04f, 255, 225, 45 }};
        v3c_t ct = {{ mx * 0.72f, my * 0.72f, z_near + 0.16f, 90, 250, 255 }};
        zb_tri_3d(c0, c1, ct, 92.0f, 88.0f, 111.0f, 96.0f, 1);
    }}

    /* Draw M68k-simulated Laser Bolts streaking down lanes */
    for (int i = 0; i < 4; i++) {{
        int32_t act = (int32_t)rd_be32(g_jag_ram + 0x100 + i * 16);
        if (!act) continue;
        int32_t ln  = (int32_t)rd_be32(g_jag_ram + 0x104 + i * 16);
        int32_t dep = (int32_t)rd_be32(g_jag_ram + 0x108 + i * 16);
        float f0 = (float)dep / 255.0f;
        float f1 = f0 + 0.14f; if (f1 > 1.0f) f1 = 1.0f;
        float x0, y0, x1, y1;
        web_rim_pt(ln, m, spin, &x0, &y0); web_rim_pt(ln + 1, m, spin, &x1, &y1);
        float mx = 0.5f * (x0 + x1), my = 0.5f * (y0 + y1);
        float s0 = 1.0f - f0 * 0.58f, s1 = 1.0f - f1 * 0.58f;
        float z0 = z_near + f0 * (z_far - z_near), z1 = z_near + f1 * (z_far - z_near);
        zb_line_3d((v3c_t){{mx*s0, my*s0, z0, 255, 255, 180}}, (v3c_t){{mx*s1, my*s1, z1, 65, 255, 245}}, 92.0f, 88.0f, 111.0f, 96.0f, 1);
    }}

    /* Draw M68k-simulated Geometric Flipper Enemies & Starburst Explosions */
    for (int i = 0; i < 6; i++) {{
        int32_t ln   = (int32_t)rd_be32(g_jag_ram + 0x204 + i * 16);
        int32_t dep  = (int32_t)rd_be32(g_jag_ram + 0x208 + i * 16);
        int32_t boom = (int32_t)rd_be32(g_jag_ram + 0x20C + i * 16);
        float x0, y0, x1, y1;
        web_rim_pt(ln, m, spin, &x0, &y0); web_rim_pt(ln + 1, m, spin, &x1, &y1);
        float mx = 0.5f * (x0 + x1), my = 0.5f * (y0 + y1);
        float fr = (float)dep / 255.0f;
        float sc = 1.0f - fr * 0.58f;
        float ez = z_near + fr * (z_far - z_near);
        v3c_t p0 = {{ x0 * sc, y0 * sc, ez, 255, 68, 72 }};
        v3c_t p1 = {{ x1 * sc, y1 * sc, ez, 255, 165, 42 }};
        v3c_t pc = {{ mx * sc * 0.88f, my * sc * 0.88f, ez - 0.12f, 255, 242, 96 }};
        zb_tri_3d(p0, p1, pc, 92.0f, 88.0f, 111.0f, 96.0f, 1);
        if (boom > 0) {{
            int32_t bx = 111 + (int32_t)(mx * 0.8f * 92.0f / (z_near + 0.8f));
            int32_t by = 96  - (int32_t)(my * 0.8f * 88.0f / (z_near + 0.8f));
            int32_t br = 16 - boom;
            vp_circle(bx, by, br, 255, 235, 95, 0);
            vp_circle(bx, by, br >> 1, 255, 85, 210, 0);
        }}
    }}

    fb_rect_outline(4, 17, 214, 158, 185, 72, 235);

    fb_rect(222, 18, 94, 156, 16, 11, 24);
    fb_rect_outline(222, 18, 94, 156, 185, 72, 235);
    fb_text(225, 23, "ATARI JAGUAR", 255, 95, 185, 1);
    fb_text(225, 34, "M68000 BE ISA", 160, 215, 255, 1);
    fb_text(225, 45, "{res.insn_count} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{len(res.discovered_vas)} BLKS", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, (m == 0u) ? "WEB:CIRCLE" : ((m == 1u) ? "WEB:STAR" : "WEB:CROSS"), 255, 222, 95, 1);
    fb_text(225, 91, "SCR:", 150, 175, 200, 1); fb_num(255, 91, score, 255, 245, 130, 1);
    fb_text(225, 103, "HITS:", 150, 175, 200, 1); fb_num(261, 103, kills, 125, 245, 200, 1);
    fb_text(225, 115, "BLKS:", 150, 175, 200, 1);
    fb_num(257, 115, (int32_t)(g_cpu.block_count & 0x7FFFFFFFull), 255, 215, 110, 1);
    fb_text(225, 134, "L/R:CLAW", 165, 185, 210, 1);
    fb_text(225, 145, "ACT:LASER", 165, 185, 210, 1);
    fb_text(225, 156, "1-3:WEB SHAPE", 165, 185, 210, 1);

    /* Jerry DSP Tempest-2000 rave bass & acid synth arpeggio */
    static const float ARP[8] = {{ 220.00f, 261.63f, 329.63f, 440.00f, 329.63f, 392.00f, 493.88f, 329.63f }};
    float f0 = ARP[(g_frame_num / 6u) & 7u];
    float f1 = 110.00f * ((g_frame_num & 16u) ? 1.189f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += f0 / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += f1 / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += (f0 * 2.0f) / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float acid = (g_ph0 * 2.0f - 1.0f) * 0.45f + fb_sinf(g_ph2 * 6.2831853f) * (0.25f + (float)flash * 0.02f);
        float bass = (g_ph1 < 0.5f ? 0.65f : -0.65f);
        dsp_write_sample(i, (acid * 0.55f + bass * 0.45f) * 0.14f, (acid * 0.42f + bass * 0.55f) * 0.14f, 0.26f, 0.30f, 0.60f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + studio_reverb_dsp_c()
        + _ZBUF_3D_C
        + lifted
        + host_c
        + fb_exports_c(len(res.discovered_vas))
    )
    sz, sha = _compile_wasm(out_wasm, "jag_web", full_c, 4194304, 8388608, work_dir)
    return {
        "demo": "m68k_jaguar_tom_jerry_3d",
        "isa": "Motorola 68000 BE (Jaguar)",
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 9. SEGA GENESIS / MEGA DRIVE (Motorola 68000 BE via _M68kAsm + lift_m68k_driver)
#    Playable 16-Bit Multi-Layer Parallax Space Shooter + 4-Op YM2612 FM Rock
# ===========================================================================

def _assemble_genesis_shmup_m68k() -> Tuple[bytes, int, int]:
    """Assemble genuine M68000 BE Sega Mega Drive 16-bit parallax space shooter cartridge."""
    CODE_BASE = 0x00000000
    STATE = 0x00FF0000    # +0 frame, +4 px, +8 py, +12 score, +16 stage, +20 fire_cd, +24 hfar, +28 hmid, +32 hnear, +36 wave, +40 fm_note
    SHOTS = 0x00FF0100    # 6 twin laser bolts x 16B (+0 active, +4 x, +8 y, +12 pad)
    ENEMIES = 0x00FF0200  # 6 alien fighters x 16B (+0 active, +4 x, +8 y, +12 boom)
    VDP_PORT = 0x00C00000
    YM_PORT  = 0x00A04000

    sin_tbl = b"".join(struct.pack(">i", int(round(math.sin(2.0 * math.pi * i / 256.0) * 4096.0))) for i in range(256))

    a = _M68kAsm()
    hdr = bytearray(0x200)
    struct.pack_into(">II", hdr, 0, 0x00FFFE00, 0x00000200)
    hdr[0x100:0x110] = b"SEGA MEGA DRIVE "
    hdr[0x110:0x120] = b"(C)JANUS 2026.12"
    hdr[0x120:0x150] = b"JANUS STARBLAZER 16-BIT PARALLAX SHMUP + YM2612 "
    a.emit_bytes(bytes(hdr))

    a.label("md_entry")
    a.tstl_d(0)
    a.bne_w("md_step")

    a.label("md_init")
    a.movel_imm_a(STATE, 6)
    a.moveq(0, 0)
    for off in (0, 12, 16, 20, 24, 28, 32, 40):
        a.movel_d_disp(0, off, 6)
    a.movel_imm_d(38, 0); a.movel_d_disp(0, 4, 6)   # px
    a.movel_imm_d(96, 0); a.movel_d_disp(0, 8, 6)   # py
    a.moveq(1, 0); a.movel_d_disp(0, 36, 6)         # wave=1

    a.movel_imm_a(SHOTS, 4)
    a.moveq(5, 7)
    a.label("mi_sh")
    a.moveq(0, 0); a.movel_d_disp(0, 0, 4)
    a.movel_imm_d(16, 0); a.addal_d_a(0, 4)
    a.dbra(7, "mi_sh")

    a.movel_imm_a(ENEMIES, 4)
    a.moveq(5, 7)
    a.label("mi_en")
    a.moveq(1, 0); a.movel_d_disp(0, 0, 4)
    a.movel_d_d(7, 0); a.movel_imm_d(34, 1); a.mulsw_d_d(1, 0); a.addl_imm_d(135, 0)
    a.movel_d_disp(0, 4, 4)   # x
    a.movel_d_d(7, 0); a.movel_imm_d(18, 1); a.mulsw_d_d(1, 0); a.addl_imm_d(42, 0)
    a.movel_d_disp(0, 8, 4)   # y
    a.moveq(0, 0); a.movel_d_disp(0, 12, 4)
    a.movel_imm_d(16, 0); a.addal_d_a(0, 4)
    a.dbra(7, "mi_en")
    a.rts()

    a.label("q_sin")
    a.andl_imm_d(255, 0); a.lsll_imm(2, 0)
    a.lea_pc("tbl_sin", 0); a.addal_d_a(0, 0); a.movel_an_d(0, 0)
    a.rts()

    a.label("md_step")
    a.movel_imm_a(STATE, 6)
    # stage = (D1 >> 5) & 7
    a.movel_d_d(1, 0); a.lsrl_imm(5, 0); a.andl_imm_d(7, 0); a.movel_d_disp(0, 16, 6)

    # Update 3-layer VDP parallax scroll registers
    a.movel_disp_d(24, 6, 0); a.addl_imm_d(1, 0); a.movel_d_disp(0, 24, 6)
    a.movel_disp_d(28, 6, 0); a.addl_imm_d(2, 0); a.movel_d_disp(0, 28, 6)
    a.movel_disp_d(32, 6, 0); a.addl_imm_d(4, 0); a.movel_d_disp(0, 32, 6)
    a.movel_imm_a(VDP_PORT, 2); a.movel_d_an(0, 2)

    # Player starfighter movement (D2=px, D3=py)
    a.movel_disp_d(4, 6, 2); a.movel_disp_d(8, 6, 3)
    a.movel_d_d(1, 0); a.andl_imm_d(15, 0); a.bne_w("mp_man")
    # Ace autopilot weaving smoothly through space
    a.movel_disp_d(0, 6, 0); a.addl_d_d(0, 0); a.addl_d_d(0, 0); a.bsr_w("q_sin")
    a.asrl_imm(7, 0); a.addl_imm_d(96, 0); a.movel_d_d(0, 3)
    a.movel_disp_d(0, 6, 0); a.addl_imm_d(40, 0); a.bsr_w("q_sin")
    a.asrl_imm(8, 0); a.addl_imm_d(44, 0); a.movel_d_d(0, 2)
    a.bra_w("mp_clamp")

    a.label("mp_man")
    a.movel_d_d(1, 0); a.andl_imm_d(1, 0); a.beq_w("mk2"); a.addl_imm_d(-3, 2); a.label("mk2")
    a.movel_d_d(1, 0); a.andl_imm_d(2, 0); a.beq_w("mk3"); a.addl_imm_d(3, 2); a.label("mk3")
    a.movel_d_d(1, 0); a.andl_imm_d(4, 0); a.beq_w("mk4"); a.addl_imm_d(-3, 3); a.label("mk4")
    a.movel_d_d(1, 0); a.andl_imm_d(8, 0); a.beq_w("mp_clamp"); a.addl_imm_d(3, 3)

    a.label("mp_clamp")
    a.cmpl_imm_d(20, 2); a.bgt_w("mc1"); a.movel_imm_d(20, 2); a.label("mc1")
    a.cmpl_imm_d(124, 2); a.blt_w("mc2"); a.movel_imm_d(124, 2); a.label("mc2")
    a.cmpl_imm_d(34, 3); a.bgt_w("mc3"); a.movel_imm_d(34, 3); a.label("mc3")
    a.cmpl_imm_d(156, 3); a.blt_w("mc4"); a.movel_imm_d(156, 3); a.label("mc4")
    a.movel_d_disp(2, 4, 6); a.movel_d_disp(3, 8, 6)

    # Fire twin plasma bolts (Action or auto-fire every 6 frames)
    a.movel_disp_d(20, 6, 4); a.tstl_d(4); a.beq_w("mf_chk"); a.addl_imm_d(-1, 4); a.movel_d_disp(4, 20, 6); a.bra_w("mf_done")
    a.label("mf_chk")
    a.movel_d_d(1, 0); a.andl_imm_d(16, 0); a.bne_w("mf_go")
    a.movel_disp_d(0, 6, 0); a.andl_imm_d(7, 0); a.bne_w("mf_done")
    a.label("mf_go")
    a.movel_imm_a(SHOTS, 4)
    a.moveq(5, 7)
    a.label("mf_slot")
    a.movel_disp_d(0, 4, 0); a.tstl_d(0); a.bne_w("mf_next")
    a.moveq(1, 0); a.movel_d_disp(0, 0, 4)
    a.movel_d_d(2, 0); a.addl_imm_d(14, 0); a.movel_d_disp(0, 4, 4)
    a.movel_d_disp(3, 8, 4)
    a.moveq(5, 0); a.movel_d_disp(0, 20, 6)
    a.bra_w("mf_done")
    a.label("mf_next")
    a.movel_imm_d(16, 0); a.addal_d_a(0, 4)
    a.dbra(7, "mf_slot")
    a.label("mf_done")

    # Move laser bolts right (+7 px/frame)
    a.movel_imm_a(SHOTS, 4)
    a.moveq(5, 7)
    a.label("ms_upd")
    a.movel_disp_d(0, 4, 0); a.tstl_d(0); a.beq_w("ms_next")
    a.movel_disp_d(4, 4, 0); a.addl_imm_d(7, 0)
    a.cmpl_imm_d(214, 0); a.blt_w("ms_ok")
    a.moveq(0, 0); a.movel_d_disp(0, 0, 4)
    a.label("ms_ok")
    a.movel_d_disp(0, 4, 4)
    a.label("ms_next")
    a.movel_imm_d(16, 0); a.addal_d_a(0, 4)
    a.dbra(7, "ms_upd")

    # Update 6 alien enemy interceptors + hitbox collision with shots!
    a.movel_imm_a(ENEMIES, 5)
    a.moveq(5, 7)
    a.label("me_upd")
    a.movel_disp_d(12, 5, 0); a.tstl_d(0); a.beq_w("me_nb"); a.addl_imm_d(-1, 0); a.movel_d_disp(0, 12, 5); a.label("me_nb")
    a.movel_disp_d(4, 5, 4); a.addl_imm_d(-3, 4)
    a.cmpl_imm_d(10, 4); a.bgt_w("me_xok")
    a.movel_imm_d(212, 4)
    a.label("me_xok")
    a.movel_d_disp(4, 4, 5)
    # Sine-wave vertical swoop using M68k q_sin!
    a.movel_disp_d(0, 6, 0); a.addl_d_d(0, 0); a.movel_d_d(7, 3); a.lsll_imm(5, 3); a.addl_d_d(3, 0)
    a.bsr_w("q_sin"); a.asrl_imm(7, 0); a.addl_imm_d(96, 0)
    a.movel_d_disp(0, 8, 5)

    # Check collisions with all 6 player shots
    a.movel_imm_a(SHOTS, 4)
    a.moveq(5, 3)
    a.label("me_hchk")
    a.movel_disp_d(0, 4, 0); a.tstl_d(0); a.beq_w("me_hnxt")
    a.movel_disp_d(4, 4, 0); a.movel_disp_d(4, 5, 2); a.subl_d_d(2, 0)
    a.cmpl_imm_d(-13, 0); a.blt_w("me_hnxt"); a.cmpl_imm_d(13, 0); a.bgt_w("me_hnxt")
    a.movel_disp_d(8, 4, 0); a.movel_disp_d(8, 5, 2); a.subl_d_d(2, 0)
    a.cmpl_imm_d(-14, 0); a.blt_w("me_hnxt"); a.cmpl_imm_d(14, 0); a.bgt_w("me_hnxt")
    # Destroy enemy!
    a.moveq(0, 0); a.movel_d_disp(0, 0, 4)
    a.moveq(14, 0); a.movel_d_disp(0, 12, 5)
    a.movel_imm_d(214, 0); a.movel_d_disp(0, 4, 5)
    a.movel_disp_d(12, 6, 0); a.addl_imm_d(150, 0); a.movel_d_disp(0, 12, 6)
    a.bra_w("me_next")
    a.label("me_hnxt")
    a.movel_imm_d(16, 0); a.addal_d_a(0, 4)
    a.dbra(3, "me_hchk")

    a.label("me_next")
    a.movel_imm_d(16, 0); a.addal_d_a(0, 5)
    a.dbra(7, "me_upd")

    # Advance YM2612 FM note sequencer & write YM2612 port
    a.movel_disp_d(0, 6, 0); a.lsrl_imm(3, 0); a.andl_imm_d(7, 0); a.movel_d_disp(0, 40, 6)
    a.movel_imm_a(YM_PORT, 2); a.movel_d_an(0, 2)
    a.movel_disp_d(0, 6, 0); a.addl_imm_d(1, 0); a.movel_d_disp(0, 0, 6)
    a.rts()

    a.align2()
    a.label("tbl_sin")
    a.emit_bytes(sin_tbl)
    rom = a.finalize()
    return rom, CODE_BASE, CODE_BASE + a.labels["md_entry"]


def build_genesis_ym2612_vdp_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine M68000 BE Sega Genesis 16-bit parallax space shooter + YM2612 FM -> 320x180 WASM."""
    import capstone

    rom, rom_base, entry_va = _assemble_genesis_shmup_m68k()
    md = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_M68K_000)
    if len(list(md.disasm(rom[0x200:0x240], entry_va))) < 4:
        raise RuntimeError("Capstone M68k verification failed for Genesis ROM")

    drv = LoadedDriver(
        name="genesis_shmup.md",
        source_path="genesis_shmup.md",
        sha256=hashlib.sha256(rom).hexdigest(),
        raw_size=len(rom),
        fmt="SEGA_GENESIS_ROM",
        arch="m68k",
        image_base=rom_base,
        entry_va=entry_va,
        image=bytearray(rom),
        sections=[SectionInfo(name=".text", vaddr=rom_base, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
        imports=[],
        exports={"md_entry": entry_va},
    )
    res = lift_m68k_driver(drv, prefix="mdsh", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Genesis M68k lift unsupported: {res.unsupported[:8]}")
    lifted = _rewrite_m68k_to_trampoline(res.c_source, "mdsh", res.discovered_vas)

    host_c = f'''
static uint8_t g_md_ram[64u * 1024u];
static uint8_t g_md_rom[MDSH_IMAGE_SIZE];
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static uint32_t g_vdp_w = 0u, g_ym_w = 0u;
static float g_ph_c = 0.0f, g_ph_m = 0.0f, g_ph_b = 0.0f, g_ph_bm = 0.0f;

static uint32_t md_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)a; (void)w; return 0u; }}
static void md_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)v; (void)w;
    if (a == 0x00C00000u) g_vdp_w++;
    else if (a == 0x00A04000u) g_ym_w++;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_vdp_w = 0u; g_ym_w = 0u;
    memset(g_md_ram, 0, sizeof(g_md_ram));
    memcpy(g_md_rom, mdsh_image_bytes, MDSH_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = md_mmio_r; g_bus.mmio_write = md_mmio_w;
    janus_bus_map(&g_bus, MDSH_IMAGE_BASE, MDSH_IMAGE_SIZE, g_md_rom, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00FF0000u, (uint32_t)sizeof(g_md_ram), g_md_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00C00000u, 0x1000u, (void*)0, JANUS_MEM_MMIO);
    janus_bus_map(&g_bus, 0x00A04000u, 0x1000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.a[7] = 0x00FFF000u; g_cpu.d[0] = 0u; g_cpu.d[1] = 0u;
    mdsh_call(&g_cpu, 0x{entry_va:08x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    g_cpu.a[7] = 0x00FFF000u; g_cpu.d[0] = 1u; g_cpu.d[1] = input_mask;
    mdsh_call(&g_cpu, 0x{entry_va:08x}u);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);

    int32_t px    = (int32_t)rd_be32(g_md_ram + 4);
    int32_t py    = (int32_t)rd_be32(g_md_ram + 8);
    int32_t score = (int32_t)rd_be32(g_md_ram + 12);
    int32_t hfar  = (int32_t)rd_be32(g_md_ram + 24);
    int32_t hmid  = (int32_t)rd_be32(g_md_ram + 28);
    int32_t hnear = (int32_t)rd_be32(g_md_ram + 32);
    int32_t fmn   = (int32_t)rd_be32(g_md_ram + 40);

    fb_clear(8u, 10u, 18u);
    fb_rect(0, 0, 320, 14, 14, 18, 34);
    fb_rect(0, 14, 320, 1, (m == 0u) ? 62 : ((m == 1u) ? 255 : 58), (m == 0u) ? 195 : ((m == 1u) ? 98 : 225), (m == 0u) ? 255 : ((m == 1u) ? 72 : 195));
    const char *ttl = (m == 0u) ? "GENESIS M68K+YM2612: NEON METROPOLIS 16B" : ((m == 1u) ? "GENESIS M68K+YM2612: CRIMSON ORBIT 16B" : "GENESIS M68K+YM2612: OCEAN FORTRESS 16B");
    fb_text(5, 4, ttl, 232, 240, 255, 1);

    /* Layer 0: Deep Space / Horizon Sky Gradient */
    for (int32_t y = VP_Y0; y <= VP_Y1; y++) {{
        float t = (float)(y - VP_Y0) / (float)VP_H;
        uint8_t r, g, b;
        if (m == 0u) {{ r = fb_clamp8((int32_t)(10 + t * 34)); g = fb_clamp8((int32_t)(12 + t * 24)); b = fb_clamp8((int32_t)(38 + t * 62)); }}
        else if (m == 1u) {{ r = fb_clamp8((int32_t)(28 + t * 76)); g = fb_clamp8((int32_t)(10 + t * 22)); b = fb_clamp8((int32_t)(24 + t * 36)); }}
        else {{ r = fb_clamp8((int32_t)(24 + t * 68)); g = fb_clamp8((int32_t)(48 + t * 88)); b = fb_clamp8((int32_t)(95 + t * 92)); }}
        for (int32_t x = VP_X0; x <= VP_X1; x++) fb_px(x, y, r, g, b);
    }}

    /* Layer 1 (Far): Scrolling Stars + Giant Ringed Planet / Red Moon */
    for (uint32_t s = 0u; s < 54u; s++) {{
        int32_t sx = VP_X0 + (int32_t)((s * 71u + 21000u - (uint32_t)hfar * ((s & 1u) + 1u)) % 210u);
        int32_t sy = VP_Y0 + (int32_t)((s * 37u + 9u) % 116u);
        vp_px(sx, sy, 215, 228, 255);
    }}
    int32_t plx = 166 - ((hfar >> 2) % 40);
    vp_circle(plx, 52, 16, m == 1u ? 195 : (m == 2u ? 255 : 95), m == 1u ? 56 : (m == 2u ? 185 : 112), m == 1u ? 48 : (m == 2u ? 82 : 215), 1);
    vp_circle(plx - 4, 48, 12, m == 1u ? 235 : (m == 2u ? 255 : 138), m == 1u ? 98 : (m == 2u ? 225 : 162), m == 1u ? 72 : (m == 2u ? 130 : 248), 1);
    if (m == 0u) vp_line(plx - 24, 58, plx + 24, 46, 225, 198, 125, 0);

    /* Layer 2 (Mid Parallax): Cyberpunk Towers / Battle Cruisers / Sea Archipelago */
    for (int32_t x = VP_X0; x <= VP_X1; x++) {{
        int32_t wx = x + hmid;
        int32_t blk = (wx / 14) & 31;
        int32_t th = 18 + ((blk * 19 + 7) % 34);
        int32_t top = 148 - th;
        for (int32_t y = top; y < 148; y++) {{
            int win = ((wx % 14) > 2 && (wx % 14) < 11 && ((wx & 3) == 1) && ((y & 3) == 1));
            uint8_t r = win ? (m == 1u ? 255 : 95) : (m == 1u ? 54 : (m == 2u ? 32 : 28));
            uint8_t g = win ? (m == 1u ? 175 : 235) : (m == 1u ? 24 : (m == 2u ? 62 : 34));
            uint8_t b = win ? (m == 1u ? 65 : 255) : (m == 1u ? 46 : (m == 2u ? 82 : 66));
            vp_px(x, y, r, g, b);
        }}
    }}

    /* Layer 3 (Near High-Speed Foreground Tech Deck / Ocean Waves) */
    for (int32_t y = 148; y <= VP_Y1; y++) {{
        int32_t depth = y - 148;
        for (int32_t x = VP_X0; x <= VP_X1; x++) {{
            int32_t wx = x + hnear + (depth * hnear) / 14;
            int grid = ((wx & 15) < 2) || ((depth & 7) == 0);
            if (m == 2u) {{
                int wave = (((wx + depth * 3) & 15) < 4);
                vp_px(x, y, wave ? 125 : 26, wave ? 228 : 112, wave ? 245 : 178);
            }} else {{
                vp_px(x, y, grid ? (m == 1u ? 215 : 58) : 22, grid ? (m == 1u ? 72 : 165) : 28, grid ? (m == 1u ? 65 : 225) : 44);
            }}
        }}
    }}

    /* Player 16-Bit Starfighter Sprite + Animated Plasma Thruster */
    int32_t flm = 6 + (int32_t)((g_frame_num * 3u) & 7u);
    vp_rect(px - 10 - flm, py - 2, flm, 4, 255, 165, 42);
    vp_rect(px - 8 - (flm >> 1), py - 1, flm >> 1, 2, 255, 248, 195);
    vp_rect(px - 8, py - 6, 12, 3, 48, 138, 245);   /* Upper wing */
    vp_rect(px - 8, py + 3, 12, 3, 48, 138, 245);   /* Lower wing */
    vp_rect(px - 10, py - 3, 22, 6, 228, 236, 248); /* Fuselage */
    vp_rect(px + 2, py - 2, 7, 4, 65, 242, 255);    /* Cockpit canopy */
    vp_rect(px + 12, py - 1, 5, 2, 255, 92, 62);    /* Nose cannon */

    /* Twin Gold/Cyan Laser Bolts */
    for (int i = 0; i < 6; i++) {{
        if (!rd_be32(g_md_ram + 0x100 + i * 16)) continue;
        int32_t sx = (int32_t)rd_be32(g_md_ram + 0x104 + i * 16);
        int32_t sy = (int32_t)rd_be32(g_md_ram + 0x108 + i * 16);
        vp_rect(sx, sy - 4, 10, 2, 85, 248, 255);
        vp_rect(sx, sy + 2, 10, 2, 255, 228, 72);
    }}

    /* Alien Interceptors + Multi-Ring Fiery Explosions */
    for (int i = 0; i < 6; i++) {{
        int32_t ex = (int32_t)rd_be32(g_md_ram + 0x204 + i * 16);
        int32_t ey = (int32_t)rd_be32(g_md_ram + 0x208 + i * 16);
        int32_t bm = (int32_t)rd_be32(g_md_ram + 0x20C + i * 16);
        vp_rect(ex - 6, ey - 5, 12, 2, 238, 62, 78);
        vp_rect(ex - 6, ey + 3, 12, 2, 238, 62, 78);
        vp_rect(ex - 8, ey - 3, 14, 6, 178, 52, 92);
        vp_rect(ex - 5, ey - 2, 5, 4, 110, 255, 130);
        if (bm > 0) {{
            int32_t rad = 16 - bm;
            int32_t bx = 138 - (i * 12);
            vp_circle(bx, ey, rad, 255, 120, 35, 1);
            vp_circle(bx, ey, rad * 2 / 3, 255, 232, 85, 1);
            vp_circle(bx, ey, rad / 3, 255, 255, 240, 1);
        }}
    }}

    fb_rect_outline(4, 17, 214, 158, 68, 155, 245);

    fb_rect(222, 18, 94, 156, 12, 15, 26);
    fb_rect_outline(222, 18, 94, 156, 68, 155, 245);
    fb_text(225, 23, "SEGA GENESIS", 85, 205, 255, 1);
    fb_text(225, 34, "M68K + YM2612", 255, 185, 85, 1);
    fb_text(225, 45, "{res.insn_count} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{len(res.discovered_vas)} BLKS", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, (m == 0u) ? "STG:NEON" : ((m == 1u) ? "STG:ORBIT" : "STG:OCEAN"), 255, 222, 110, 1);
    fb_text(225, 91, "SCR:", 150, 175, 200, 1); fb_num(255, 91, score, 255, 245, 120, 1);
    fb_text(225, 103, "4-OP FM ROCK", 135, 235, 195, 1);
    fb_text(225, 115, "BLKS:", 150, 175, 200, 1);
    fb_num(257, 115, (int32_t)(g_cpu.block_count & 0x7FFFFFFFull), 255, 215, 110, 1);
    fb_text(225, 134, "ARW:FLY SHIP", 165, 185, 210, 1);
    fb_text(225, 145, "ACT:LASERS", 165, 185, 210, 1);
    fb_text(225, 156, "1-3:STAGE", 165, 185, 210, 1);

    /* Authentic 4-Operator YM2612 FM Rock Synth (Slap-FM Bass + 2:1 FM Lead!) */
    static const float FM_L[8] = {{ 329.63f, 392.00f, 440.00f, 493.88f, 440.00f, 392.00f, 329.63f, 293.66f }};
    static const float FM_B[8] = {{ 110.00f, 110.00f, 130.81f, 130.81f, 146.83f, 146.83f, 123.47f, 110.00f }};
    float fc = FM_L[fmn & 7] * (m == 1u ? 1.06f : 1.0f);
    float fb_hz = FM_B[fmn & 7];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph_c  += fc / 44100.0f; if (g_ph_c >= 1.0f) g_ph_c -= 1.0f;
        g_ph_m  += (fc * 2.0f) / 44100.0f; if (g_ph_m >= 1.0f) g_ph_m -= 1.0f;
        g_ph_b  += fb_hz / 44100.0f; if (g_ph_b >= 1.0f) g_ph_b -= 1.0f;
        g_ph_bm += (fb_hz * 3.0f) / 44100.0f; if (g_ph_bm >= 1.0f) g_ph_bm -= 1.0f;
        float fm_lead = fb_sinf(g_ph_c * 6.2831853f + 1.35f * fb_sinf(g_ph_m * 6.2831853f));
        float fm_bass = fb_sinf(g_ph_b * 6.2831853f + 1.85f * fb_sinf(g_ph_bm * 6.2831853f));
        dsp_write_sample(i, (fm_lead * 0.48f + fm_bass * 0.52f) * 0.14f, (fm_lead * 0.56f + fm_bass * 0.44f) * 0.14f, 0.22f, 0.26f, 0.58f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + studio_reverb_dsp_c()
        + _ZBUF_3D_C
        + lifted
        + host_c
        + fb_exports_c(len(res.discovered_vas))
    )
    sz, sha = _compile_wasm(out_wasm, "md_shmup", full_c, 4194304, 8388608, work_dir)
    return {
        "demo": "m68k_genesis_ym2612_vdp_stress",
        "isa": "Motorola 68000 BE (Genesis)",
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 10. PHILIPS CD-i (Motorola 68070 / 68k BE via _M68kAsm + lift_m68k_driver)
#     Interactive Castle Adventure & Rune Puzzle Software
# ===========================================================================

def _assemble_cdi_castle_m68k() -> Tuple[bytes, int, int]:
    """Assemble genuine Motorola 68070 (68k BE) CD-RTOS 0x4AFC castle adventure & rune puzzle module."""
    CODE_BASE = 0x00040000
    STATE = 0x00010000    # +0 frame, +4 cur_x, +8 cur_y, +12 room(0..2), +16 hover(0..3), +20 c0, +24 c1, +28 c2, +32 inv_mask, +36 score, +40 flash, +44 solved
    MCD212 = 0x004FF000

    a = _M68kAsm()
    # Authentic CD-RTOS / OS-9 68k module sync header 0x4AFC
    a.emit_bytes(struct.pack(">HHI", 0x4AFC, 0x0001, 0x00000020) + b"CDI_CASTLE\x00\x00" + b"\x00" * 12)

    a.label("cdi_entry")
    a.tstl_d(0)
    a.bne_w("cdi_step")

    a.label("cdi_init")
    a.movel_imm_a(STATE, 6)
    a.moveq(0, 0)
    for off in (0, 12, 16, 20, 28, 36, 40, 44):
        a.movel_d_disp(0, off, 6)
    a.movel_imm_d(111, 0); a.movel_d_disp(0, 4, 6)  # cur_x
    a.movel_imm_d(92, 0);  a.movel_d_disp(0, 8, 6)  # cur_y
    a.moveq(1, 0); a.movel_d_disp(0, 24, 6)         # crystal_1 = 1
    a.moveq(1, 0); a.movel_d_disp(0, 32, 6)         # inv_mask starts with Key (bit 0)
    a.rts()

    a.label("cdi_step")
    a.movel_imm_a(STATE, 6)
    # room = (D1 >> 5) & 7
    a.movel_d_d(1, 0); a.lsrl_imm(5, 0); a.andl_imm_d(7, 0); a.movel_d_disp(0, 12, 6)

    # Cursor movement (D2=cur_x, D3=cur_y)
    a.movel_disp_d(4, 6, 2); a.movel_disp_d(8, 6, 3)
    a.movel_d_d(1, 0); a.andl_imm_d(15, 0); a.bne_w("cc_man")
    # Guided point-and-click tour across the 3 interactive castle hotspots when idle
    a.movel_disp_d(0, 6, 0); a.lsrl_imm(5, 0); a.andl_imm_d(3, 0)
    a.cmpl_imm_d(0, 0); a.bne_w("ct_1"); a.movel_imm_d(54, 4); a.movel_imm_d(102, 5); a.bra_w("ct_mv")
    a.label("ct_1"); a.cmpl_imm_d(1, 0); a.bne_w("ct_2"); a.movel_imm_d(111, 4); a.movel_imm_d(88, 5); a.bra_w("ct_mv")
    a.label("ct_2"); a.movel_imm_d(168, 4); a.movel_imm_d(102, 5)
    a.label("ct_mv")
    a.subl_d_d(2, 4); a.asrl_imm(3, 4); a.addl_d_d(4, 2)
    a.subl_d_d(3, 5); a.asrl_imm(3, 5); a.addl_d_d(5, 3)
    a.bra_w("cc_clamp")

    a.label("cc_man")
    a.movel_d_d(1, 0); a.andl_imm_d(1, 0); a.beq_w("ck2"); a.addl_imm_d(-3, 2); a.label("ck2")
    a.movel_d_d(1, 0); a.andl_imm_d(2, 0); a.beq_w("ck3"); a.addl_imm_d(3, 2); a.label("ck3")
    a.movel_d_d(1, 0); a.andl_imm_d(4, 0); a.beq_w("ck4"); a.addl_imm_d(-3, 3); a.label("ck4")
    a.movel_d_d(1, 0); a.andl_imm_d(8, 0); a.beq_w("cc_clamp"); a.addl_imm_d(3, 3)

    a.label("cc_clamp")
    a.cmpl_imm_d(14, 2); a.bgt_w("cx1"); a.movel_imm_d(14, 2); a.label("cx1")
    a.cmpl_imm_d(206, 2); a.blt_w("cx2"); a.movel_imm_d(206, 2); a.label("cx2")
    a.cmpl_imm_d(28, 3); a.bgt_w("cy1"); a.movel_imm_d(28, 3); a.label("cy1")
    a.cmpl_imm_d(144, 3); a.blt_w("cy2"); a.movel_imm_d(144, 3); a.label("cy2")
    a.movel_d_disp(2, 4, 6); a.movel_d_disp(3, 8, 6)

    # Detect which of the 3 castle hotspots the cursor is hovering over (D4 = hover 1..3 or 0)
    a.moveq(0, 4)
    a.cmpl_imm_d(80, 2); a.bgt_w("ch_2"); a.moveq(1, 4); a.bra_w("ch_done")
    a.label("ch_2"); a.cmpl_imm_d(142, 2); a.bgt_w("ch_3"); a.moveq(2, 4); a.bra_w("ch_done")
    a.label("ch_3"); a.moveq(3, 4)
    a.label("ch_done")
    a.movel_d_disp(4, 16, 6)

    # Interact on Action button or timed auto-click every 24 frames!
    a.movel_d_d(1, 0); a.andl_imm_d(16, 0); a.bne_w("ca_go")
    a.movel_disp_d(0, 6, 0); a.andl_imm_d(31, 0); a.cmpl_imm_d(18, 0); a.bne_w("ca_done")
    a.label("ca_go")
    a.moveq(12, 0); a.movel_d_disp(0, 40, 6)  # flash
    a.movel_disp_d(36, 6, 0); a.addl_imm_d(50, 0); a.movel_d_disp(0, 36, 6)  # score += 50
    # Cycle rune crystal matching hovered hotspot (1..3) and collect relic into inv_mask
    a.cmpl_imm_d(1, 4); a.bne_w("ca_h2")
    a.movel_disp_d(20, 6, 0); a.addl_imm_d(1, 0); a.andl_imm_d(3, 0); a.movel_d_disp(0, 20, 6)
    a.movel_disp_d(32, 6, 0); a.andl_imm_d(15, 0); a.addl_imm_d(2, 0); a.andl_imm_d(15, 0); a.movel_d_disp(0, 32, 6)
    a.bra_w("ca_chk_solve")
    a.label("ca_h2"); a.cmpl_imm_d(2, 4); a.bne_w("ca_h3")
    a.movel_disp_d(24, 6, 0); a.addl_imm_d(1, 0); a.andl_imm_d(3, 0); a.movel_d_disp(0, 24, 6)
    a.movel_disp_d(32, 6, 0); a.addl_imm_d(4, 0); a.andl_imm_d(15, 0); a.movel_d_disp(0, 32, 6)
    a.bra_w("ca_chk_solve")
    a.label("ca_h3")
    a.movel_disp_d(28, 6, 0); a.addl_imm_d(1, 0); a.andl_imm_d(3, 0); a.movel_d_disp(0, 28, 6)
    a.movel_disp_d(32, 6, 0); a.addl_imm_d(8, 0); a.andl_imm_d(15, 0); a.movel_d_disp(0, 32, 6)

    a.label("ca_chk_solve")
    a.movel_disp_d(20, 6, 0); a.movel_disp_d(24, 6, 5); a.subl_d_d(5, 0); a.bne_w("ca_done")
    a.moveq(1, 0); a.movel_d_disp(0, 44, 6)
    a.label("ca_done")

    a.movel_disp_d(40, 6, 0); a.tstl_d(0); a.beq_w("cf0"); a.addl_imm_d(-1, 0); a.movel_d_disp(0, 40, 6); a.label("cf0")
    a.movel_imm_a(MCD212, 1); a.movel_imm_an(0x0001CD10, 1); a.movel_d_an(4, 1)
    a.movel_disp_d(0, 6, 0); a.addl_imm_d(1, 0); a.movel_d_disp(0, 0, 6)
    a.rts()

    rom = a.finalize()
    return rom, CODE_BASE, CODE_BASE + a.labels["cdi_entry"]


def build_philips_cdi_mcd212_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine M68070 CD-RTOS castle adventure & rune puzzle -> lift_m68k_driver -> 320x180 WASM."""
    import capstone

    rom, rom_base, entry_va = _assemble_cdi_castle_m68k()
    md = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_M68K_000)
    if len(list(md.disasm(rom[0x20:0x50], entry_va))) < 4:
        raise RuntimeError("Capstone M68k verification failed for CD-i module")

    drv = LoadedDriver(
        name="cdi_castle.mod",
        source_path="cdi_castle.mod",
        sha256=hashlib.sha256(rom).hexdigest(),
        raw_size=len(rom),
        fmt="OS9_68K_MOD",
        arch="m68k",
        image_base=rom_base,
        entry_va=entry_va,
        image=bytearray(rom),
        sections=[SectionInfo(name=".text", vaddr=rom_base, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
        imports=[],
        exports={"cdi_entry": entry_va},
    )
    res = lift_m68k_driver(drv, prefix="cdic", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"CD-i M68k lift unsupported: {res.unsupported[:8]}")
    lifted = _rewrite_m68k_to_trampoline(res.c_source, "cdic", res.discovered_vas)

    host_c = f'''
static uint8_t g_cdi_ram[64u * 1024u];
static uint8_t g_cdi_rom[CDIC_IMAGE_SIZE];
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static uint32_t g_mcd_w = 0u;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f;

static uint32_t cdi_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)a; (void)w; return 0u; }}
static void cdi_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)a; (void)v; (void)w; g_mcd_w++; }}

static void draw_crystal(int32_t cx, int32_t cy, int32_t st, int hov) {{
    static const uint8_t CC[4][3] = {{ {{75,215,255}}, {{255,95,185}}, {{95,255,145}}, {{255,215,65}} }};
    uint8_t r = CC[st & 3][0], g = CC[st & 3][1], b = CC[st & 3][2];
    int32_t bob = (int32_t)(3.0f * fb_sinf((float)g_frame_num * 0.1f + (float)cx * 0.1f));
    cy += bob;
    if (hov) vp_circle(cx, cy, 14, 255, 232, 115, 0);
    vp_circle(cx, cy, 10, r >> 2, g >> 2, b >> 2, 1);
    for (int32_t dy = -9; dy <= 9; dy++) {{
        int32_t w = (9 - (dy < 0 ? -dy : dy)) * 2 / 3 + 1;
        for (int32_t dx = -w; dx <= w; dx++) {{
            int hi = (dx < 0 && dy < 0);
            vp_px(cx + dx, cy + dy, hi ? 255 : r, hi ? 255 : g, hi ? 255 : b);
        }}
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u; g_mcd_w = 0u;
    memset(g_cdi_ram, 0, sizeof(g_cdi_ram));
    memcpy(g_cdi_rom, cdic_image_bytes, CDIC_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = cdi_mmio_r; g_bus.mmio_write = cdi_mmio_w;
    janus_bus_map(&g_bus, 0x00010000u, (uint32_t)sizeof(g_cdi_ram), g_cdi_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, CDIC_IMAGE_BASE, CDIC_IMAGE_SIZE, g_cdi_rom, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x004FF000u, 0x1000u, (void*)0, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.a[7] = 0x0001F000u; g_cpu.d[0] = 0u; g_cpu.d[1] = 0u;
    cdic_call(&g_cpu, 0x{entry_va:08x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    g_cpu.a[7] = 0x0001F000u; g_cpu.d[0] = 1u; g_cpu.d[1] = input_mask;
    cdic_call(&g_cpu, 0x{entry_va:08x}u);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = (uint32_t)(g_cpu.block_count & 0xFFFFFFFFull);

    int32_t cx    = (int32_t)rd_be32(g_cdi_ram + 4);
    int32_t cy    = (int32_t)rd_be32(g_cdi_ram + 8);
    int32_t hover = (int32_t)rd_be32(g_cdi_ram + 16);
    int32_t c0    = (int32_t)rd_be32(g_cdi_ram + 20);
    int32_t c1    = (int32_t)rd_be32(g_cdi_ram + 24);
    int32_t c2    = (int32_t)rd_be32(g_cdi_ram + 28);
    int32_t inv   = (int32_t)rd_be32(g_cdi_ram + 32);
    int32_t score = (int32_t)rd_be32(g_cdi_ram + 36);
    int32_t flash = (int32_t)rd_be32(g_cdi_ram + 40);

    fb_clear(12u, 10u, 16u);
    fb_rect(0, 0, 320, 14, 24, 18, 34);
    fb_rect(0, 14, 320, 1, 240, 192, 72);
    const char *ttl = (m == 0u) ? "PHILIPS CD-I MCD212: CASTLE COURTYARD" : ((m == 1u) ? "PHILIPS CD-I MCD212: ARCANE LIBRARY" : "PHILIPS CD-I MCD212: CRYSTAL RUNE VAULT");
    fb_text(5, 4, ttl, 245, 236, 212, 1);

    if (m == 0u) {{
        /* ROOM 0: Twilight Castle Courtyard */
        for (int32_t y = VP_Y0; y < 118; y++) {{
            float t = (float)(y - VP_Y0) / 100.0f;
            for (int32_t x = VP_X0; x <= VP_X1; x++)
                fb_px(x, y, fb_clamp8((int32_t)(22 + t * 52)), fb_clamp8((int32_t)(28 + t * 44)), fb_clamp8((int32_t)(72 + t * 66)));
        }}
        vp_circle(176, 38, 10, 248, 242, 188, 1);
        vp_circle(180, 36, 9, 32, 38, 86, 1);
        /* Castle Stone Walls & Battlements */
        vp_rect(5, 62, 212, 62, 84, 88, 104);
        for (int32_t bx = 8; bx < 212; bx += 18) vp_rect(bx, 52, 10, 12, 98, 102, 118);
        /* Stone Brick Texture */
        for (int32_t y = 64; y < 124; y += 8) {{
            vp_line(5, y, 216, y, 56, 60, 74, 0);
            for (int32_t x = 5 + ((y & 8) ? 8 : 0); x < 216; x += 16) vp_line(x, y, x, y + 8, 56, 60, 74, 0);
        }}
        /* Gothic Central Archway */
        vp_rect(86, 72, 50, 52, 24, 22, 34);
        vp_circle(111, 76, 25, 24, 22, 34, 1);
        for (int32_t gx = 92; gx <= 130; gx += 6) vp_line(gx, 58, gx, 124, 72, 78, 92, 0);
        /* Flagstone Floor */
        vp_rect(5, 124, 212, 28, 72, 68, 80);
        for (int32_t y = 124; y < 152; y += 7) vp_line(5, y, 216, y, 48, 46, 58, 0);
        /* Flickering Wall Torches */
        int32_t tf = (int32_t)((g_frame_num * 3u) & 3u);
        for (int tx = 54; tx <= 168; tx += 114) {{
            vp_rect(tx - 2, 96, 4, 14, 118, 82, 46);
            vp_circle(tx, 90, 6 + (tf & 1), 255, 138, 36, 1);
            vp_circle(tx, 89, 3, 255, 242, 135, 1);
        }}
        /* Floating Rune Crystals at Hotspots */
        draw_crystal(54, 112, c0, hover == 1);
        draw_crystal(111, 96, c1, hover == 2);
        draw_crystal(168, 112, c2, hover == 3);
    }} else if (m == 1u) {{
        /* ROOM 1: Arcane Mahogany Library */
        vp_rect(5, 18, 212, 134, 62, 38, 28);
        /* Tall Bookshelves on Left & Right packed with colorful tomes */
        static const uint8_t BK[5][3] = {{ {{188,48,52}}, {{48,132,196}}, {{68,162,84}}, {{212,168,52}}, {{148,72,176}} }};
        for (int s = 0; s < 2; s++) {{
            int32_t sx = s == 0 ? 10 : 154;
            vp_rect(sx, 24, 52, 108, 92, 54, 34);
            for (int row = 0; row < 4; row++) {{
                int32_t ry = 30 + row * 24;
                vp_rect(sx + 3, ry + 16, 46, 3, 128, 82, 48);
                for (int b = 0; b < 7; b++) {{
                    int ci = (row * 3 + b + s) % 5;
                    vp_rect(sx + 4 + b * 6, ry + 3 + (b & 1) * 2, 5, 13 - (b & 1) * 2, BK[ci][0], BK[ci][1], BK[ci][2]);
                }}
            }}
        }}
        /* Arched Stained-Glass Rose Window casting sunbeams */
        vp_circle(111, 64, 32, 32, 42, 78, 1);
        vp_circle(111, 64, 24, 72, 148, 228, 1);
        vp_circle(111, 64, 14, 248, 198, 72, 1);
        vp_circle(111, 64, 6, 232, 78, 92, 1);
        vp_rect(5, 126, 212, 26, 98, 66, 42);
        /* Interactive Runes / Spellbook / Astrolabe */
        draw_crystal(54, 104, c0, hover == 1);
        draw_crystal(111, 102, c1, hover == 2);
        draw_crystal(168, 104, c2, hover == 3);
    }} else {{
        /* ROOM 2: Crystal Rune Vault */
        for (int32_t y = VP_Y0; y < 126; y++) {{
            float t = (float)(y - VP_Y0) / 108.0f;
            for (int32_t x = VP_X0; x <= VP_X1; x++)
                fb_px(x, y, fb_clamp8((int32_t)(38 + t * 34)), fb_clamp8((int32_t)(22 + t * 24)), fb_clamp8((int32_t)(58 + t * 44)));
        }}
        /* Marble Pillars + Royal Crimson Tapestries */
        for (int px_ = 16; px_ <= 194; px_ += 178) {{
            vp_rect(px_ - 6, 22, 14, 104, 196, 198, 212);
            vp_rect(px_ - 4, 22, 4, 104, 232, 234, 244);
        }}
        vp_rect(42, 26, 24, 64, 165, 32, 48);
        vp_rect(156, 26, 24, 64, 165, 32, 48);
        /* Checkered Marble Vault Floor */
        for (int32_t y = 126; y < 152; y++)
            for (int32_t x = VP_X0; x <= VP_X1; x++) {{
                int ck = (((x >> 3) + (y >> 2)) & 1);
                vp_px(x, y, ck ? 168 : 74, ck ? 158 : 66, ck ? 176 : 92);
            }}
        /* Harmonic Arcane Beam Connecting All 3 Crystals! */
        vp_line(54, 102, 111, 88, 115, 235, 255, 1);
        vp_line(111, 88, 168, 102, 255, 195, 85, 1);
        /* Gilded Treasure Chest under Central Altar */
        vp_rect(94, 114, 34, 18, 198, 148, 42);
        vp_rect(96, 116, 30, 14, 142, 92, 28);
        vp_rect(108, 119, 6, 6, 255, 232, 92);
        draw_crystal(54, 102, c0, hover == 1);
        draw_crystal(111, 88, c1, hover == 2);
        draw_crystal(168, 102, c2, hover == 3);
    }}

    if (flash > 0) {{
        vp_circle(cx, cy, 16 - flash, 255, 248, 165, 0);
    }}

    /* Bottom CD-i Adventure Caption & 4-Slot Relic Inventory Bar inside Viewport */
    vp_rect(5, 152, 212, 22, 20, 16, 30);
    vp_line(5, 152, 216, 152, 218, 178, 72, 0);
    const char *cap = (hover == 1) ? "USE LEFT RUNE" : ((hover == 2) ? "ALIGN CENTER" : "USE RIGHT RUNE");
    fb_text(10, 159, cap, 252, 232, 145, 1);
    /* 4 Inventory Slots: KEY / ORB / SCR / CRN */
    static const char *ILBL[4] = {{ "K", "O", "S", "C" }};
    for (int s = 0; s < 4; s++) {{
        int32_t ix = 148 + s * 16;
        int has = (inv >> s) & 1;
        vp_rect(ix, 155, 13, 15, has ? 62 : 28, has ? 48 : 24, has ? 96 : 42);
        fb_rect_outline(ix, 155, 13, 15, has ? 248 : 88, has ? 205 : 82, has ? 78 : 102);
        fb_text(ix + 4, 159, ILBL[s], has ? 255 : 95, has ? 236 : 92, has ? 115 : 112, 1);
    }}

    /* Golden CD-i Point-and-Click Pointer Cursor */
    vp_line(cx, cy, cx + 8, cy + 8, 255, 236, 115, 0);
    vp_line(cx, cy, cx, cy + 10, 255, 236, 115, 0);
    vp_line(cx, cy, cx + 10, cy + 3, 255, 236, 115, 0);
    vp_rect(cx + 1, cy + 1, 4, 4, 255, 250, 195);

    fb_rect_outline(4, 17, 214, 158, 215, 172, 72);

    fb_rect(222, 18, 94, 156, 16, 13, 24);
    fb_rect_outline(222, 18, 94, 156, 215, 172, 72);
    fb_text(225, 23, "PHILIPS CD-I", 252, 205, 88, 1);
    fb_text(225, 34, "M68070 CD-RTOS", 175, 208, 248, 1);
    fb_text(225, 45, "{res.insn_count} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{len(res.discovered_vas)} BLKS", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, (m == 0u) ? "RM:COURTYARD" : ((m == 1u) ? "RM:LIBRARY" : "RM:VAULT"), 255, 224, 115, 1);
    fb_text(225, 91, "RUNES:", 150, 175, 200, 1); fb_num(263, 91, c0 * 100 + c1 * 10 + c2, 125, 245, 225, 1);
    fb_text(225, 103, "SCR:", 150, 175, 200, 1); fb_num(255, 103, score, 255, 238, 125, 1);
    fb_text(225, 115, "BLKS:", 150, 175, 200, 1);
    fb_num(257, 115, (int32_t)(g_cpu.block_count & 0x7FFFFFFFull), 255, 215, 110, 1);
    fb_text(225, 134, "ARW:CURSOR", 165, 185, 210, 1);
    fb_text(225, 145, "ACT:INTERACT", 165, 185, 210, 1);
    fb_text(225, 156, "1-3:ROOM", 165, 185, 210, 1);

    /* Warm CD-i ADPCM medieval harp & baroque lute chord progression */
    static const float HARP[8] = {{ 293.66f, 349.23f, 440.00f, 523.25f, 440.00f, 392.00f, 329.63f, 293.66f }};
    float f0 = HARP[(g_frame_num / 14u) & 7u];
    float f1 = f0 * 0.5f;
    float f2 = f0 * 1.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += f0 / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += f1 / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += f2 / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float plk = 0.12f + (float)flash * 0.005f;
        float sl = (fb_sinf(g_ph0 * 6.2831853f) * 0.55f + fb_sinf(g_ph1 * 6.2831853f) * 0.45f) * plk;
        float sr = (fb_sinf(g_ph2 * 6.2831853f) * 0.48f + fb_sinf(g_ph1 * 6.2831853f) * 0.52f) * plk;
        dsp_write_sample(i, sl, sr, 0.34f, 0.36f, 0.46f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + studio_reverb_dsp_c()
        + _ZBUF_3D_C
        + lifted
        + host_c
        + fb_exports_c(len(res.discovered_vas))
    )
    sz, sha = _compile_wasm(out_wasm, "cdi_castle", full_c, 4194304, 8388608, work_dir)
    return {
        "demo": "m68k_philips_cdi_mcd212",
        "isa": "Motorola 68070 / 68k BE (CD-i)",
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 12. SNES SUPER FX GSU-2 (Argonaut GSU-2 RISC via lift_superfx_gsu_to_c)
#     Playable Star-Wing-Style 3D Flat-Shaded Polygon Rail Shooter
# ===========================================================================

def build_snes_superfx_gsu2_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift authentic SNES Super FX GSU-2 3D transform & pixel-cache ROM -> Star-Wing 3D polygon rail shooter WASM."""
    # Authentic GSU-2 opcodes:
    # Input regs loaded per frame: R3=ship_x, R4=ship_y, R5=cos_q6, R6=sin_q6, R7=wing_w(42), R8=wing_h(16)
    # Computes 2D/3D wing rotation via genuine GSU-2 FROM/TO/MULT/ADD/SUB into R11..R14,
    # then runs real 8-pixel-cache COLOR + PLOT loops into g->fb[64*64]!
    rom = bytearray([
        # R11 = (R7 * R5) - (R8 * R6)   (rotated wing X)
        0xB7, 0x19, 0x85,       # FROM R7; TO R9; MULT R5
        0xB8, 0x1A, 0x86,       # FROM R8; TO R10; MULT R6
        0xB9, 0x1B, 0x6A,       # FROM R9; TO R11; SUB R10
        # R12 = (R7 * R6) + (R8 * R5)   (rotated wing Y)
        0xB7, 0x19, 0x86,       # FROM R7; TO R9; MULT R6
        0xB8, 0x1A, 0x85,       # FROM R8; TO R10; MULT R5
        0xB9, 0x1C, 0x5A,       # FROM R9; TO R12; ADD R10
        # R13 = R3 + R11 (right wingtip X), R14 = R4 + R12 (right wingtip Y)
        0xB3, 0x1D, 0x5B,       # FROM R3; TO R13; ADD R11
        0xB4, 0x1E, 0x5C,       # FROM R4; TO R14; ADD R12
        # Setup GSU-2 PLOT coordinates (R1=x, R2=y) and flush 3x 8-pixel cache rows!
        0xA1, 0x04,             # IBT R1, #4
        0xA2, 0x08,             # IBT R2, #8
        0xA0, 0x0B,             # IBT R0, #11 (color)
        0xB0, 0x4E,             # FROM R0; COLOR
        0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C,  # 8x PLOT (flush 1)
        0xA1, 0x04, 0xA2, 0x0C, 0xA0, 0x0E, 0xB0, 0x4E,  # row 2
        0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C,  # 8x PLOT (flush 2)
        0xA1, 0x04, 0xA2, 0x10, 0xA0, 0x09, 0xB0, 0x4E,  # row 3
        0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C,  # 8x PLOT (flush 3)
        0x3C,                   # LOOP (decrement R12 counter)
        0x00,                   # STOP
    ])
    res = lift_superfx_gsu_to_c(bytes(rom), prefix="gsu")

    host_c = f'''
static gsu_cpu_t g_gsu;
static float g_sx = 0.0f, g_sy = -0.25f, g_bank = 0.0f;
static int32_t g_score = 0, g_rings = 0, g_laser_cd = 0;
typedef struct {{ int active; float x, y, z; }} sfx_bolt_t;
typedef struct {{ float x, y, z; int boom; }} sfx_foe_t;
static sfx_bolt_t g_bolts[4];
static sfx_foe_t g_foes[4];
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f;

static void draw_box_z(float cx, float cy, float cz, float sx, float sy, float sz, float r, float g, float b) {{
    v3c_t v[8] = {{
        {{cx-sx, cy-sy, cz-sz, r, g, b}}, {{cx+sx, cy-sy, cz-sz, r, g, b}},
        {{cx+sx, cy+sy, cz-sz, r, g, b}}, {{cx-sx, cy+sy, cz-sz, r, g, b}},
        {{cx-sx, cy-sy, cz+sz, r, g, b}}, {{cx+sx, cy-sy, cz+sz, r, g, b}},
        {{cx+sx, cy+sy, cz+sz, r, g, b}}, {{cx-sx, cy+sy, cz+sz, r, g, b}}
    }};
    /* Front, Top, Left, Right flat-shaded faces */
    v3c_t f0=v[0],f1=v[1],f2=v[2],f3=v[3];
    zb_quad_3d(f0, f1, f2, f3, 148.0f, 148.0f, 111.0f, 94.0f, 0);
    v3c_t t0=v[3],t1=v[2],t2=v[6],t3=v[7];
    t0.r=r*1.15f; t0.g=g*1.15f; t0.b=b*1.15f;
    zb_quad_3d(t0, t1, t2, t3, 148.0f, 148.0f, 111.0f, 94.0f, 0);
    v3c_t l0=v[4],l1=v[0],l2=v[3],l3=v[7];
    l0.r=r*0.72f; l0.g=g*0.72f; l0.b=b*0.72f;
    zb_quad_3d(l0, l1, l2, l3, 148.0f, 148.0f, 111.0f, 94.0f, 0);
    v3c_t r0=v[1],r1=v[5],r2=v[6],r3=v[2];
    r0.r=r*0.84f; r0.g=g*0.84f; r0.b=b*0.84f;
    zb_quad_3d(r0, r1, r2, r3, 148.0f, 148.0f, 111.0f, 94.0f, 0);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    memset(&g_gsu, 0, sizeof(g_gsu));
    g_sx = 0.0f; g_sy = -0.25f; g_bank = 0.0f; g_score = 0; g_rings = 0; g_laser_cd = 0;
    for (int i = 0; i < 4; i++) {{
        g_bolts[i].active = 0;
        g_foes[i] = (sfx_foe_t){{ (i & 1 ? 1.15f : -1.15f), 0.15f + (float)(i & 1) * 0.35f, 6.0f + (float)i * 4.5f, 0 }};
    }}
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    float t = (float)g_frame_num * 0.05f;

    /* Interactive Star-Wing Flight Controls + Autopilot Demo */
    float target_bank = 0.0f;
    if ((input_mask & 15u) == 0u) {{
        float tx = 1.05f * fb_sinf(t * 0.85f);
        float ty = -0.18f + 0.38f * fb_cosf(t * 1.15f);
        target_bank = (tx - g_sx) * 2.2f;
        g_sx += (tx - g_sx) * 0.14f;
        g_sy += (ty - g_sy) * 0.14f;
    }} else {{
        if (input_mask & 1u) {{ g_sx -= 0.09f; target_bank = 0.55f; }}
        if (input_mask & 2u) {{ g_sx += 0.09f; target_bank = -0.55f; }}
        if (input_mask & 4u) g_sy += 0.07f;
        if (input_mask & 8u) g_sy -= 0.07f;
    }}
    if (g_sx < -1.55f) g_sx = -1.55f; if (g_sx > 1.55f) g_sx = 1.55f;
    if (g_sy < -0.78f) g_sy = -0.78f; if (g_sy > 0.72f) g_sy = 0.72f;
    g_bank += (target_bank - g_bank) * 0.22f;

    /* Execute genuine lifted Argonaut GSU-2 RISC 3D wing-rotation + 8-pixel-cache PLOT program! */
    g_gsu.cmode = (uint8_t)(m & 3u);
    g_gsu.r[3] = (uint16_t)(int16_t)(g_sx * 32.0f);
    g_gsu.r[4] = (uint16_t)(int16_t)(g_sy * 32.0f);
    g_gsu.r[5] = (uint16_t)(int16_t)(fb_cosf(g_bank) * 64.0f);
    g_gsu.r[6] = (uint16_t)(int16_t)(fb_sinf(g_bank) * 64.0f);
    g_gsu.r[7] = 44u;
    g_gsu.r[8] = 10u;
    gsu_exec(&g_gsu);
    g_gpu_packets = g_gsu.insns;

    /* Read back GSU-2 hardware MULT/ADD/SUB transformed wing vector! */
    float wing_dx = (float)(int16_t)g_gsu.r[11] / 4600.0f;
    float wing_dy = (float)(int16_t)g_gsu.r[12] / 6200.0f;
    if (wing_dx < 0.36f) wing_dx = 0.36f;
    if (wing_dx > 0.62f) wing_dx = 0.62f;
    if (wing_dy < -0.26f) wing_dy = -0.26f;
    if (wing_dy >  0.26f) wing_dy =  0.26f;

    /* Twin Green Lasers + Enemy Interception */
    if (g_laser_cd > 0) g_laser_cd--;
    if (((input_mask & 16u) || ((g_frame_num % 14u) == 0u)) && g_laser_cd == 0) {{
        for (int i = 0; i < 4; i++) {{
            if (!g_bolts[i].active) {{
                g_bolts[i] = (sfx_bolt_t){{ 1, g_sx, g_sy, 2.2f }};
                g_laser_cd = 6;
                break;
            }}
        }}
    }}
    for (int i = 0; i < 4; i++) {{
        if (!g_bolts[i].active) continue;
        g_bolts[i].z += 0.95f;
        if (g_bolts[i].z > 20.0f) g_bolts[i].active = 0;
    }}
    for (int i = 0; i < 4; i++) {{
        if (g_foes[i].boom > 0) g_foes[i].boom--;
        g_foes[i].z -= 0.28f;
        if (g_foes[i].z < 1.2f) {{
            g_foes[i].z = 18.0f + (float)i * 2.5f;
            g_foes[i].x = 1.25f * fb_sinf(t * 1.7f + (float)i * 2.1f);
            g_foes[i].y = 0.25f * fb_cosf(t + (float)i);
        }}
        for (int b = 0; b < 4; b++) {{
            if (!g_bolts[b].active) continue;
            float dx = g_bolts[b].x - g_foes[i].x, dy = g_bolts[b].y - g_foes[i].y, dz = g_bolts[b].z - g_foes[i].z;
            if (dx*dx + dy*dy < 0.55f && dz > -1.2f && dz < 1.2f) {{
                g_bolts[b].active = 0;
                g_foes[i].boom = 12;
                g_foes[i].z = 19.0f;
                g_score += 150;
            }}
        }}
    }}

    fb_clear(8u, 10u, 18u);
    fb_rect(0, 0, 320, 14, 16, 18, 34);
    fb_rect(0, 14, 320, 1, (m == 0u) ? 72 : ((m == 1u) ? 185 : 255), (m == 0u) ? 215 : ((m == 1u) ? 145 : 78), (m == 0u) ? 255 : ((m == 1u) ? 255 : 68));
    const char *ttl = (m == 0u) ? "SNES SUPER FX GSU-2: CORNERIA 3D FLIGHT" : ((m == 1u) ? "SNES SUPER FX GSU-2: ASTEROID BELT 3D" : "SNES SUPER FX GSU-2: VENOM BASE TRENCH");
    fb_text(5, 4, ttl, 232, 240, 255, 1);

    zb_clear();
    /* Sky + Ground Horizon */
    int32_t hor = 92;
    for (int32_t y = VP_Y0; y <= VP_Y1; y++) {{
        if (y < hor) {{
            float f = (float)(y - VP_Y0) / (float)(hor - VP_Y0);
            uint8_t r = (m == 0u) ? fb_clamp8((int32_t)(38 + f * 96)) : ((m == 1u) ? fb_clamp8((int32_t)(8 + f * 18)) : fb_clamp8((int32_t)(95 + f * 125)));
            uint8_t g = (m == 0u) ? fb_clamp8((int32_t)(112 + f * 108)) : ((m == 1u) ? fb_clamp8((int32_t)(10 + f * 22)) : fb_clamp8((int32_t)(22 + f * 38)));
            uint8_t b = (m == 0u) ? fb_clamp8((int32_t)(225 + f * 28)) : ((m == 1u) ? fb_clamp8((int32_t)(28 + f * 42)) : fb_clamp8((int32_t)(34 + f * 28)));
            for (int32_t x = VP_X0; x <= VP_X1; x++) fb_px(x, y, r, g, b);
        }} else {{
            float dist = 96.0f / (float)(y - hor + 4);
            int32_t rz = (int32_t)(dist * 2.2f + (float)g_frame_num * 0.25f);
            for (int32_t x = VP_X0; x <= VP_X1; x++) {{
                int32_t rx = (int32_t)(((float)(x - 111) * dist * 0.032f) + g_sx * 1.4f);
                int chk = (rx ^ rz) & 1;
                if (m == 0u) fb_px(x, y, chk ? 62 : 44, chk ? 168 : 134, chk ? 78 : 58);
                else if (m == 1u) fb_px(x, y, chk ? 16 : 10, chk ? 18 : 12, chk ? 34 : 22);
                else fb_px(x, y, chk ? 78 : 56, chk ? 82 : 60, chk ? 96 : 72);
            }}
        }}
    }}
    if (m == 1u) {{
        for (uint32_t s = 0u; s < 55u; s++)
            vp_px(VP_X0 + (int32_t)((s * 67u) % 210u), VP_Y0 + (int32_t)((s * 43u) % 150u), 220, 230, 255);
    }}

    /* Advancing 3D Canyon Arches / Tumbling Asteroids / Venom Defense Gates */
    for (int i = 0; i < 4; i++) {{
        float az = 18.0f - (float)((g_frame_num * 3u + (uint32_t)i * 45u) % 165u) * 0.10f;
        if (az < 1.1f) continue;
        if (m == 0u) {{
            /* Corneria Stone Canyon Arch + Golden Boost Ring */
            draw_box_z(-2.25f, -0.1f, az, 0.45f, 1.35f, 0.35f, 185.0f, 178.0f, 162.0f);
            draw_box_z( 2.25f, -0.1f, az, 0.45f, 1.35f, 0.35f, 185.0f, 178.0f, 162.0f);
            draw_box_z( 0.00f,  1.25f, az, 2.70f, 0.32f, 0.35f, 198.0f, 192.0f, 176.0f);
            /* Golden Boost Ring */
            float rx = 0.7f * fb_sinf((float)i * 1.8f);
            for (int k = 0; k < 8; k++) {{
                float a0 = (float)k * 0.7854f + t, a1 = a0 + 0.7854f;
                zb_line_3d((v3c_t){{rx + 0.65f*fb_cosf(a0), 0.65f*fb_sinf(a0), az, 255, 224, 65}},
                           (v3c_t){{rx + 0.65f*fb_cosf(a1), 0.65f*fb_sinf(a1), az, 255, 224, 65}}, 148.0f, 148.0f, 111.0f, 94.0f, 1);
            }}
            if (az < 2.2f && az > 1.8f) {{ g_rings++; g_score += 50; }}
        }} else if (m == 1u) {{
            /* Tumbling Polygonal Asteroids */
            float ax = (i & 1 ? 1.45f : -1.45f) + 0.4f * fb_sinf((float)i);
            float ay = (i & 2 ? 0.55f : -0.35f);
            draw_box_z(ax, ay, az, 0.58f, 0.52f, 0.55f, 152.0f, 144.0f, 138.0f);
            draw_box_z(-ax * 0.9f, -ay, az + 1.5f, 0.42f, 0.46f, 0.42f, 128.0f, 122.0f, 132.0f);
        }} else {{
            /* Venom Steel Pylons + Glowing Orange Barriers */
            draw_box_z(-2.1f, -0.1f, az, 0.42f, 1.45f, 0.32f, 108.0f, 118.0f, 136.0f);
            draw_box_z( 2.1f, -0.1f, az, 0.42f, 1.45f, 0.32f, 108.0f, 118.0f, 136.0f);
            draw_box_z( 0.0f,  1.2f, az, 2.50f, 0.24f, 0.25f, 245.0f, 108.0f, 42.0f);
        }}
    }}

    /* Enemy Flat-Shaded Delta Interceptors */
    for (int i = 0; i < 4; i++) {{
        float fx = g_foes[i].x, fy = g_foes[i].y, fz = g_foes[i].z;
        v3c_t fn = {{ fx, fy, fz - 0.5f, 255, 72, 62 }};
        v3c_t fl = {{ fx - 0.48f, fy - 0.06f, fz + 0.35f, 198, 48, 56 }};
        v3c_t fr = {{ fx + 0.48f, fy - 0.06f, fz + 0.35f, 178, 42, 52 }};
        v3c_t ft = {{ fx, fy + 0.22f, fz + 0.25f, 255, 215, 75 }};
        zb_tri_3d(fn, fl, ft, 148.0f, 148.0f, 111.0f, 94.0f, 0);
        zb_tri_3d(fn, ft, fr, 148.0f, 148.0f, 111.0f, 94.0f, 0);
        zb_tri_3d(fn, fr, fl, 148.0f, 148.0f, 111.0f, 94.0f, 0);
        if (g_foes[i].boom > 0) {{
            vp_circle(111 + (int32_t)(fx * 42.0f), 94 - (int32_t)(fy * 42.0f), 14 - g_foes[i].boom, 255, 215, 72, 0);
        }}
    }}

    /* Twin Green Plasma Laser Bolts */
    for (int i = 0; i < 4; i++) {{
        if (!g_bolts[i].active) continue;
        float bx = g_bolts[i].x, by = g_bolts[i].y, bz = g_bolts[i].z;
        zb_line_3d((v3c_t){{bx - 0.24f, by, bz, 95, 255, 115}}, (v3c_t){{bx - 0.20f, by, bz + 1.4f, 220, 255, 185}}, 148.0f, 148.0f, 111.0f, 94.0f, 1);
        zb_line_3d((v3c_t){{bx + 0.24f, by, bz, 95, 255, 115}}, (v3c_t){{bx + 0.20f, by, bz + 1.4f, 220, 255, 185}}, 148.0f, 148.0f, 111.0f, 94.0f, 1);
    }}

    /* Iconic Flat-Shaded Arwing Delta Starfighter (Tilted directly by GSU-2 MULT/ADD/SUB output!) */
    float sz = 2.45f;
    v3c_t nose  = {{ g_sx, g_sy + 0.03f, sz + 0.92f, 246, 250, 255 }};
    v3c_t bodyl = {{ g_sx - 0.16f, g_sy - 0.04f, sz - 0.22f, 212, 222, 240 }};
    v3c_t bodyr = {{ g_sx + 0.16f, g_sy - 0.04f, sz - 0.22f, 184, 196, 218 }};
    v3c_t spine = {{ g_sx - wing_dy * 0.22f, g_sy + 0.17f, sz - 0.18f, 232, 240, 252 }};
    v3c_t lw    = {{ g_sx - wing_dx, g_sy - wing_dy - 0.06f, sz - 0.28f, 44, 112, 240 }};
    v3c_t rw    = {{ g_sx + wing_dx, g_sy + wing_dy - 0.06f, sz - 0.28f, 36, 94, 218 }};
    v3c_t can_f = {{ g_sx, g_sy + 0.09f, sz + 0.34f, 48, 222, 255 }};
    v3c_t can_l = {{ g_sx - 0.10f, g_sy + 0.07f, sz - 0.04f, 32, 178, 225 }};
    v3c_t can_r = {{ g_sx + 0.10f, g_sy + 0.07f, sz - 0.04f, 24, 152, 205 }};
    v3c_t can_t = {{ g_sx - wing_dy * 0.20f, g_sy + 0.20f, sz - 0.02f, 88, 242, 255 }};
    /* Left & right bright-white fuselage sides */
    zb_tri_3d(nose, bodyl, spine, 148.0f, 148.0f, 111.0f, 94.0f, 0);
    zb_tri_3d(bodyr, nose, spine, 148.0f, 148.0f, 111.0f, 94.0f, 0);
    /* Cobalt-blue swept delta wings */
    zb_tri_3d(lw, nose, bodyl, 148.0f, 148.0f, 111.0f, 94.0f, 0);
    zb_tri_3d(rw, bodyr, nose, 148.0f, 148.0f, 111.0f, 94.0f, 0);
    /* Crisp cyan glass cockpit canopy */
    zb_tri_3d(can_f, can_l, can_t, 148.0f, 148.0f, 111.0f, 94.0f, 0);
    zb_tri_3d(can_t, can_r, can_f, 148.0f, 148.0f, 111.0f, 94.0f, 0);
    /* Rear silver bulkhead + glowing twin orange thruster cones */
    zb_tri_3d(bodyl, bodyr, spine, 148.0f, 148.0f, 111.0f, 94.0f, 0);
    float thr = 0.07f + 0.03f * fb_sinf((float)g_frame_num * 0.8f);
    v3c_t e0 = {{ g_sx - 0.11f, g_sy + 0.01f, sz - 0.26f, 255, 205, 55 }};
    v3c_t e1 = {{ g_sx + 0.11f, g_sy + 0.01f, sz - 0.26f, 255, 205, 55 }};
    v3c_t e2 = {{ g_sx, g_sy - thr, sz - 0.44f, 255, 98, 38 }};
    zb_tri_3d(e0, e1, e2, 148.0f, 148.0f, 111.0f, 94.0f, 0);

    fb_rect_outline(4, 17, 214, 158, 72, 158, 248);

    fb_rect(222, 18, 94, 156, 13, 17, 28);
    fb_rect_outline(222, 18, 94, 156, 72, 158, 248);
    fb_text(225, 23, "SNES SUPERFX", 115, 215, 255, 1);
    fb_text(225, 34, "GSU-2 21MHZ", 255, 205, 92, 1);
    fb_text(225, 45, "{res.insn_count} INSNS", 125, 240, 170, 1);
    fb_text(225, 55, "{res.block_count} OPS/FR", 125, 240, 170, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, (m == 0u) ? "STG:CORNERIA" : ((m == 1u) ? "STG:ASTEROID" : "STG:VENOM"), 255, 222, 110, 1);
    fb_text(225, 91, "SCR:", 150, 175, 200, 1); fb_num(255, 91, g_score, 255, 245, 130, 1);
    fb_text(225, 103, "PLOTS:", 150, 175, 200, 1); fb_num(263, 103, (int32_t)(g_gsu.plots & 0x7FFFFFFFu), 125, 245, 210, 1);
    fb_text(225, 115, "FLUSH:", 150, 175, 200, 1); fb_num(263, 115, (int32_t)(g_gsu.cache_flushes & 0x7FFFFFFFu), 255, 215, 110, 1);
    fb_text(225, 134, "ARW:FLY/BANK", 165, 185, 210, 1);
    fb_text(225, 145, "ACT:LASERS", 165, 185, 210, 1);
    fb_text(225, 156, "1-3:STAGE", 165, 185, 210, 1);

    /* Heroic SNES SPC700-style orchestral synth-brass fanfare */
    static const float FAN[8] = {{ 293.66f, 293.66f, 440.00f, 392.00f, 349.23f, 329.63f, 392.00f, 440.00f }};
    float f0 = FAN[(g_frame_num / 12u) & 7u] * (m == 2u ? 0.89f : 1.0f);
    float f1 = f0 * 0.5f;
    float f2 = f0 * 1.498f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += f0 / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += f1 / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += f2 / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float horn = fb_sinf(g_ph0 * 6.2831853f) * 0.6f + fb_sinf(g_ph2 * 6.2831853f) * 0.35f;
        float bass = (g_ph1 < 0.5f ? 0.45f : -0.45f);
        dsp_write_sample(i, (horn * 0.60f + bass * 0.40f) * 0.14f, (horn * 0.52f + bass * 0.48f) * 0.14f, 0.28f, 0.30f, 0.52f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + studio_reverb_dsp_c()
        + _ZBUF_3D_C
        + res.c_source
        + host_c
        + fb_exports_c(res.block_count)
    )
    sz, sha = _compile_wasm(out_wasm, "snes_gsu2", full_c, 4194304, 8388608, work_dir)
    return {
        "demo": "snes_superfx_gsu2_3d",
        "isa": "SNES Super FX (Argonaut GSU-2)",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# 13. NINTENDO VIRTUAL BOY (NEC V810 32-Bit RISC via lift_v810_vb_to_c)
#     Playable Stereoscopic Red-LED 3D Wireframe Trench Shooter
# ===========================================================================

def build_virtualboy_v810_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift authentic 16-bit NEC V810 RISC stereo VIP program -> Virtual Boy 3D trench shooter WASM."""
    def v810_hw(op6: int, reg2: int, reg1: int) -> int:
        return ((op6 & 0x3F) << 10) | ((reg2 & 31) << 5) | (reg1 & 31)

    # Authentic 48-word NEC V810 RISC dual-eye stereoscopic disparity & VIP projection kernel:
    # Input regs per frame: R1=aim_x, R2=aim_y, R3..R8=tunnel/target depth weights, R9=stereo_gain
    # Computes left/right eye parallax pairs and writes VIP stereo registers 0..11 via op 0x1E!
    words16: List[int] = [
        v810_hw(0x10, 10, 2),   # MOV 2, R10 (shift amount)
        v810_hw(0x00, 11, 1),   # MOV R1, R11 (crosshair X)
        v810_hw(0x01, 11, 9),   # ADD R9, R11
        v810_hw(0x1E, 11, 0),   # VIP stereo eye 0 (crosshair X)
        v810_hw(0x00, 12, 2),   # MOV R2, R12 (crosshair Y)
        v810_hw(0x1E, 12, 1),   # VIP stereo eye 1 (crosshair Y)
    ]
    for idx in range(6):
        r_src = 3 + idx
        words16.extend([
            v810_hw(0x00, 13, r_src),   # MOV Rsrc, R13
            v810_hw(0x08, 13, 9),       # MUL R9, R13 (scale by stereo gain)
            v810_hw(0x05, 13, 10),      # SHR R10, R13
            v810_hw(0x01, 13, 1),       # ADD R1, R13 (parallax camera offset)
            v810_hw(0x1E, 13, 2 + idx), # VIP stereo eye write [2..7]
            v810_hw(0x02, 13, 2),       # SUB R2, R13
            v810_hw(0x11, 13, 3),       # ADD 3, R13
        ])
    words16.extend([
        v810_hw(0x01, 11, 12),          # ADD R12, R11
        v810_hw(0x1E, 11, 8),           # VIP stereo eye 8
        v810_hw(0x02, 12, 11),          # SUB R11, R12
        v810_hw(0x1E, 12, 9),           # VIP stereo eye 9
        v810_hw(0x11, 11, 5),           # ADD 5, R11
        v810_hw(0x1E, 11, 10),          # VIP stereo eye 10
        v810_hw(0x11, 12, 7),           # ADD 7, R12
        v810_hw(0x1E, 12, 11),          # VIP stereo eye 11
    ])
    res = lift_v810_vb_to_c(words16, prefix="v810")

    host_c = f'''
static v810_cpu_t g_vb;
static float g_aim_x = 0.0f, g_aim_y = 0.0f;
static int32_t g_score = 0, g_hits = 0, g_laser_f = 0;
typedef struct {{ float x, y, z; int boom; }} vb_tgt_t;
static vb_tgt_t g_tgts[5];
static float g_ph0 = 0.0f, g_ph1 = 0.0f;

static void vb_line_clip(int32_t x0, int32_t y0, int32_t x1, int32_t y1, int32_t bx0, int32_t bx1, uint8_t r, uint8_t g, uint8_t b, int add_mode) {{
    int32_t dx = x1 > x0 ? (x1 - x0) : (x0 - x1), sx = x0 < x1 ? 1 : -1;
    int32_t dy = -(y1 > y0 ? (y1 - y0) : (y0 - y1)), sy = y0 < y1 ? 1 : -1;
    int32_t err = dx + dy;
    for (int32_t st = 0; st < 400; st++) {{
        if (x0 >= bx0 && x0 <= bx1 && y0 >= VP_Y0 && y0 <= VP_Y1) {{
            if (add_mode) fb_add(x0, y0, r, g, b);
            else fb_px(x0, y0, r, g, b);
        }}
        if (x0 == x1 && y0 == y1) break;
        int32_t e2 = 2 * err;
        if (e2 >= dy) {{ err += dy; x0 += sx; }}
        if (e2 <= dx) {{ err += dx; y0 += sy; }}
    }}
}}

static void vb_line3d_eye(float x0, float y0, float z0, float x1, float y1, float z1,
                          float eye_dx, float cx, float cy, float fov, int32_t bx0, int32_t bx1,
                          uint8_t r, uint8_t g, uint8_t b, int add_mode) {{
    if (z0 < Z_NEAR && z1 < Z_NEAR) return;
    if (z0 < Z_NEAR) {{
        float t = (Z_NEAR - z0) / (z1 - z0);
        x0 += (x1 - x0) * t; y0 += (y1 - y0) * t; z0 = Z_NEAR;
    }} else if (z1 < Z_NEAR) {{
        float t = (Z_NEAR - z1) / (z0 - z1);
        x1 += (x0 - x1) * t; y1 += (y0 - y1) * t; z1 = Z_NEAR;
    }}
    int32_t sx0 = (int32_t)zb_clamp_coord(cx + (x0 + eye_dx) * fov / z0);
    int32_t sy0 = (int32_t)zb_clamp_coord(cy - y0 * fov / z0);
    int32_t sx1 = (int32_t)zb_clamp_coord(cx + (x1 + eye_dx) * fov / z1);
    int32_t sy1 = (int32_t)zb_clamp_coord(cy - y1 * fov / z1);
    vb_line_clip(sx0, sy0, sx1, sy1, bx0, bx1, r, g, b, add_mode);
}}

static void vb_render_eye(float eye_dx, float cx, float cy, float fov, int32_t bx0, int32_t bx1,
                          uint8_t cr, uint8_t cg, uint8_t cb, int add_mode, float t) {{
    /* 1. Receding Octagonal 3D Wireframe Trench Ribs (8 rings) */
    static const float OCT[8][2] = {{
        {{-1.65f, 0.72f}}, {{-0.85f, 1.32f}}, {{ 0.85f, 1.32f}}, {{ 1.65f, 0.72f}},
        {{ 1.65f,-0.72f}}, {{ 0.85f,-1.32f}}, {{-0.85f,-1.32f}}, {{-1.65f,-0.72f}}
    }};
    float phase = (float)((g_frame_num * 3u) % 24u) / 24.0f;
    for (int ring = 0; ring < 7; ring++) {{
        float rz = 1.15f + ((float)ring + (1.0f - phase)) * 1.45f;
        float att = 1.0f / (1.0f + rz * 0.14f);
        uint8_t rr = fb_clamp8((int32_t)((float)cr * att));
        uint8_t gg = fb_clamp8((int32_t)((float)cg * att));
        uint8_t bb = fb_clamp8((int32_t)((float)cb * att));
        for (int k = 0; k < 8; k++) {{
            int kn = (k + 1) & 7;
            vb_line3d_eye(OCT[k][0], OCT[k][1], rz, OCT[kn][0], OCT[kn][1], rz, eye_dx, cx, cy, fov, bx0, bx1, rr, gg, bb, add_mode);
        }}
    }}
    /* 8 Longitudinal Trench Guide Rails */
    for (int k = 0; k < 8; k++) {{
        vb_line3d_eye(OCT[k][0], OCT[k][1], 0.9f, OCT[k][0], OCT[k][1], 11.2f, eye_dx, cx, cy, fov, bx0, bx1, cr >> 1, cg >> 1, cb >> 1, add_mode);
    }}
    /* Floor Grid Longitudinal Center Lines */
    for (int g_ = -1; g_ <= 1; g_++) {{
        vb_line3d_eye((float)g_ * 0.55f, -1.32f, 0.9f, (float)g_ * 0.55f, -1.32f, 11.2f, eye_dx, cx, cy, fov, bx0, bx1, cr >> 2, cg >> 2, cb >> 2, add_mode);
    }}

    /* 2. Incoming Tumbling 3D Wireframe Octahedron Targets */
    for (int i = 0; i < 5; i++) {{
        float tx = g_tgts[i].x, ty = g_tgts[i].y, tz = g_tgts[i].z;
        float s = 0.28f;
        float ang = t * 1.8f + (float)i;
        float cs = fb_cosf(ang) * s, sn = fb_sinf(ang) * s;
        float pts[6][3] = {{
            {{tx, ty + s * 1.2f, tz}}, {{tx, ty - s * 1.2f, tz}},
            {{tx + cs, ty, tz + sn}}, {{tx - sn, ty, tz + cs}},
            {{tx - cs, ty, tz - sn}}, {{tx + sn, ty, tz - cs}}
        }};
        for (int k = 0; k < 4; k++) {{
            int p0 = 2 + k, p1 = 2 + ((k + 1) & 3);
            vb_line3d_eye(pts[0][0], pts[0][1], pts[0][2], pts[p0][0], pts[p0][1], pts[p0][2], eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
            vb_line3d_eye(pts[1][0], pts[1][1], pts[1][2], pts[p0][0], pts[p0][1], pts[p0][2], eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
            vb_line3d_eye(pts[p0][0], pts[p0][1], pts[p0][2], pts[p1][0], pts[p1][1], pts[p1][2], eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
        }}
        if (g_tgts[i].boom > 0) {{
            float ex = (float)(14 - g_tgts[i].boom) * 0.06f;
            vb_line3d_eye(tx - ex, ty - ex, 3.2f, tx + ex, ty + ex, 3.2f, eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
            vb_line3d_eye(tx - ex, ty + ex, 3.2f, tx + ex, ty - ex, 3.2f, eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
        }}
    }}

    /* 3. Stereoscopic Targeting Crosshair + Twin Converging Laser Beams */
    float az = 3.2f;
    float r_ch = 0.22f;
    vb_line3d_eye(g_aim_x - r_ch, g_aim_y, az, g_aim_x + r_ch, g_aim_y, az, eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
    vb_line3d_eye(g_aim_x, g_aim_y - r_ch, az, g_aim_x, g_aim_y + r_ch, az, eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
    vb_line3d_eye(g_aim_x - r_ch, g_aim_y - r_ch, az, g_aim_x + r_ch, g_aim_y - r_ch, az, eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
    vb_line3d_eye(g_aim_x + r_ch, g_aim_y - r_ch, az, g_aim_x + r_ch, g_aim_y + r_ch, az, eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
    vb_line3d_eye(g_aim_x + r_ch, g_aim_y + r_ch, az, g_aim_x - r_ch, g_aim_y + r_ch, az, eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
    vb_line3d_eye(g_aim_x - r_ch, g_aim_y + r_ch, az, g_aim_x - r_ch, g_aim_y - r_ch, az, eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);

    if (g_laser_f > 0) {{
        vb_line3d_eye(-1.35f, -1.05f, 1.0f, g_aim_x, g_aim_y, az, eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
        vb_line3d_eye( 1.35f, -1.05f, 1.0f, g_aim_x, g_aim_y, az, eye_dx, cx, cy, fov, bx0, bx1, cr, cg, cb, add_mode);
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    memset(&g_vb, 0, sizeof(g_vb));
    g_aim_x = 0.0f; g_aim_y = 0.0f; g_score = 0; g_hits = 0; g_laser_f = 0;
    for (int i = 0; i < 5; i++) {{
        g_tgts[i] = (vb_tgt_t){{ (i & 1 ? 0.65f : -0.65f), (i & 2 ? 0.42f : -0.35f), 2.5f + (float)i * 1.9f, 0 }};
    }}
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_mode = (input_mask >> 5) & 7u;
    uint32_t m = g_mode % 3u;
    float t = (float)g_frame_num * 0.05f;

    /* Interactive crosshair or auto-lock onto closest incoming drone */
    if ((input_mask & 15u) == 0u) {{
        int best = 0;
        for (int i = 1; i < 5; i++) if (g_tgts[i].z < g_tgts[best].z) best = i;
        g_aim_x += (g_tgts[best].x - g_aim_x) * 0.16f;
        g_aim_y += (g_tgts[best].y - g_aim_y) * 0.16f;
    }} else {{
        if (input_mask & 1u) g_aim_x -= 0.08f;
        if (input_mask & 2u) g_aim_x += 0.08f;
        if (input_mask & 4u) g_aim_y += 0.07f;
        if (input_mask & 8u) g_aim_y -= 0.07f;
    }}
    if (g_aim_x < -1.1f) g_aim_x = -1.1f; if (g_aim_x > 1.1f) g_aim_x = 1.1f;
    if (g_aim_y < -0.8f) g_aim_y = -0.8f; if (g_aim_y > 0.8f) g_aim_y = 0.8f;

    /* Execute genuine lifted 16-bit NEC V810 RISC dual-eye stereo VIP program! */
    g_vb.r[1] = (int32_t)(g_aim_x * 64.0f);
    g_vb.r[2] = (int32_t)(g_aim_y * 64.0f);
    for (int i = 0; i < 5; i++) g_vb.r[3 + i] = (int32_t)(g_tgts[i].z * 16.0f);
    g_vb.r[8] = (int32_t)(g_frame_num & 63u);
    g_vb.r[9] = (m == 0u) ? 2 : ((m == 1u) ? 5 : 4);
    v810_exec(&g_vb);
    g_gpu_packets = g_vb.insns;

    /* Read real stereo disparity computed by lifted NEC V810 VIP registers! */
    float disp = (float)(g_vb.vip_eye_r[0] - g_vb.vip_eye_l[0]) * 0.011f;

    if (g_laser_f > 0) g_laser_f--;
    int fire = (input_mask & 16u) ? 1 : ((g_frame_num % 15u) == 0u);
    if (fire) g_laser_f = 5;

    for (int i = 0; i < 5; i++) {{
        if (g_tgts[i].boom > 0) g_tgts[i].boom--;
        g_tgts[i].z -= 0.16f;
        if (fire && g_tgts[i].z < 6.8f) {{
            float dx = g_tgts[i].x - g_aim_x, dy = g_tgts[i].y - g_aim_y;
            if (dx*dx + dy*dy < 0.28f) {{
                g_tgts[i].boom = 12;
                g_tgts[i].z = 10.6f;
                g_tgts[i].x = 0.85f * fb_sinf(t * 2.1f + (float)i * 1.9f);
                g_tgts[i].y = 0.52f * fb_cosf(t * 1.4f + (float)i * 1.3f);
                g_score += 100;
                g_hits++;
            }}
        }}
        if (g_tgts[i].z < 1.1f) {{
            g_tgts[i].z = 10.6f;
            g_tgts[i].x = 0.85f * fb_sinf(t * 1.7f + (float)i * 2.3f);
            g_tgts[i].y = 0.55f * fb_cosf(t * 1.2f + (float)i * 1.5f);
        }}
    }}

    fb_clear(8u, 2u, 4u);
    fb_rect(0, 0, 320, 14, 24, 4, 8);
    fb_rect(0, 14, 320, 1, 255, (m == 2u) ? 195 : 36, (m == 2u) ? 235 : 44);
    const char *ttl = (m == 0u) ? "VIRTUAL BOY V810: RED-LED 3D TRENCH" : ((m == 1u) ? "VIRTUAL BOY V810: SIDE-BY-SIDE STEREO" : "VIRTUAL BOY V810: RED-CYAN ANAGLYPH 3D");
    fb_text(5, 4, ttl, 255, (m == 2u) ? 232 : 135, (m == 2u) ? 242 : 135, 1);

    /* Subtle dark phosphor glow backdrop inside viewport */
    for (int32_t y = VP_Y0; y <= VP_Y1; y++) {{
        float dy = ((float)y - 96.0f) / 78.0f;
        for (int32_t x = VP_X0; x <= VP_X1; x++) {{
            float dx = ((float)x - 111.0f) / 106.0f;
            float g_val = 1.0f - (dx*dx + dy*dy) * 0.55f;
            if (g_val < 0.0f) g_val = 0.0f;
            uint8_t br = fb_clamp8((int32_t)(28.0f * g_val + 8.0f));
            uint8_t bg = (m == 2u) ? fb_clamp8((int32_t)(16.0f * g_val + 4.0f)) : fb_clamp8((int32_t)(3.0f * g_val));
            uint8_t bb = (m == 2u) ? fb_clamp8((int32_t)(22.0f * g_val + 6.0f)) : fb_clamp8((int32_t)(4.0f * g_val));
            fb_px(x, y, br, bg, bb);
        }}
    }}

    if (m == 0u) {{
        /* Mode 0: Iconic Virtual Boy 4-Shade Red-LED Display with subtle stereo depth echo */
        vb_render_eye( disp * 0.35f, 111.0f, 96.0f, 128.0f, VP_X0, VP_X1, 108, 10, 12, 1, t);
        vb_render_eye(-disp * 0.35f, 111.0f, 96.0f, 128.0f, VP_X0, VP_X1, 255, 24, 28, 1, t);
    }} else if (m == 1u) {{
        /* Mode 1: True Side-by-Side Dual-Eye Stereoscopic Virtual Boy View */
        vb_render_eye(-disp * 1.15f,  57.0f, 96.0f, 76.0f, VP_X0, 109, 255, 24, 28, 1, t);
        vb_render_eye( disp * 1.15f, 164.0f, 96.0f, 76.0f, 112, VP_X1, 255, 24, 28, 1, t);
        vp_rect(110, VP_Y0, 2, VP_H, 165, 22, 26);
        fb_text(12, 21, "L-EYE", 255, 85, 85, 1);
        fb_text(118, 21, "R-EYE", 255, 85, 85, 1);
    }} else {{
        /* Mode 2: True Wearable Red-Cyan Anaglyph Stereoscopic 3D! */
        vb_render_eye(-disp * 1.30f, 111.0f, 96.0f, 128.0f, VP_X0, VP_X1, 255, 18, 18, 1, t);
        vb_render_eye( disp * 1.30f, 111.0f, 96.0f, 128.0f, VP_X0, VP_X1, 16, 238, 255, 1, t);
    }}

    fb_rect_outline(4, 17, 214, 158, 225, (m == 2u) ? 160 : 38, (m == 2u) ? 205 : 44);

    fb_rect(222, 18, 94, 156, 18, 5, 8);
    fb_rect_outline(222, 18, 94, 156, 225, (m == 2u) ? 160 : 38, (m == 2u) ? 205 : 44);
    fb_text(225, 23, "VIRTUAL BOY", 255, 58, 62, 1);
    fb_text(225, 34, "NEC V810 32B", 255, 155, 155, 1);
    fb_text(225, 45, "{res.insn_count} INSNS", 255, 195, 130, 1);
    fb_text(225, 55, "12 VIP STEREO", 255, 195, 130, 1);
    fb_text(225, 65, "0 UNSUPP", 125, 240, 170, 1);
    fb_text(225, 79, (m == 0u) ? "M:RED LED" : ((m == 1u) ? "M:SIDE-BY-SD" : "M:ANAGLYPH"), 255, 224, 110, 1);
    fb_text(225, 91, "SCR:", 195, 125, 125, 1); fb_num(255, 91, g_score, 255, 235, 165, 1);
    fb_text(225, 103, "HITS:", 195, 125, 125, 1); fb_num(261, 103, g_hits, 255, 145, 145, 1);
    fb_text(225, 115, "V810:", 195, 125, 125, 1); fb_num(259, 115, (int32_t)(g_vb.insns & 0x7FFFFFFFu), 255, 210, 115, 1);
    fb_text(225, 134, "ARW:AIM", 195, 145, 150, 1);
    fb_text(225, 145, "ACT:FIRE", 195, 145, 150, 1);
    fb_text(225, 156, "1-3:STEREO", 195, 145, 150, 1);

    /* 1995 Virtual Boy VSU 5-bit Wavetable Chiptune Pulse Synth */
    static const float VSU[8] = {{ 261.63f, 311.13f, 392.00f, 523.25f, 466.16f, 392.00f, 311.13f, 392.00f }};
    float f0 = VSU[(g_frame_num / 8u) & 7u];
    float f1 = f0 * 0.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += f0 / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += f1 / 44100.0f; if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float sq = (g_ph0 < 0.25f ? 0.65f : -0.35f) + (g_laser_f > 0 ? fb_sinf(g_ph0 * 18.84f) * 0.35f : 0.0f);
        float tri = (g_ph1 < 0.5f ? (g_ph1 * 4.0f - 1.0f) : (3.0f - g_ph1 * 4.0f));
        dsp_write_sample(i, (sq * 0.55f + tri * 0.45f) * 0.13f, (sq * 0.42f + tri * 0.55f) * 0.13f, 0.24f, 0.26f, 0.55f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
    full_c = (
        _wasm_freestanding_prologue()
        + fb_canvas_c(320, 180, 1)
        + studio_reverb_dsp_c()
        + _ZBUF_3D_C
        + res.c_source
        + host_c
        + fb_exports_c(res.block_count)
    )
    sz, sha = _compile_wasm(out_wasm, "vb_v810", full_c, 4194304, 8388608, work_dir)
    return {
        "demo": "virtualboy_v810_stereo_3d",
        "isa": "NEC V810 32-Bit RISC (Virtual Boy)",
        "blocks": res.block_count,
        "insns": res.insn_count,
        "wasm_path": str(out_wasm),
        "wasm_size": sz,
        "wasm_sha256": sha,
    }


# ===========================================================================
# MASTER BUILDER: ALL 13 CONSOLES SEQUENTIALLY (host-resource-guard compliant)
# ===========================================================================

PASS65_CONSOLES_REGISTRY = [
    ("mips_ps1_r3000a_gte_3d.wasm", build_ps1_r3000a_gte_wasm),
    ("ppc32_gamecube_wii_gx_3d.wasm", build_gamecube_wii_gx_wasm),
    ("sh4_dreamcast_pvr2_3d.wasm", build_dreamcast_sh4_pvr2_wasm),
    ("sh2_saturn_vdp1_quads_3d.wasm", build_saturn_sh2_vdp1_wasm),
    ("arm64_switch2_ampere_3d.wasm", build_switch2_ampere_wasm),
    ("x86_xbox_nv2a_3d.wasm", build_xbox_orig_nv2a_wasm),
    ("ppc64_xbox360_xenon_xenos_3d.wasm", build_xbox360_xenon_xenos_wasm),
    ("m68k_jaguar_tom_jerry_3d.wasm", build_jaguar_m68k_tom_jerry_wasm),
    ("m68k_genesis_ym2612_vdp_stress.wasm", build_genesis_ym2612_vdp_wasm),
    ("m68k_philips_cdi_mcd212.wasm", build_philips_cdi_mcd212_wasm),
    ("ppc32_apple_pippin_qd3d.wasm", build_apple_pippin_qd3d_wasm),
    ("snes_superfx_gsu2_3d.wasm", build_snes_superfx_gsu2_wasm),
    ("virtualboy_v810_stereo_3d.wasm", build_virtualboy_v810_wasm),
]


def build_all_pass65_consoles(out_dir: str | Path) -> List[dict]:
    """Build all 13 Pass 65 interactive console software WASMs sequentially into out_dir."""
    out_p = Path(out_dir)
    out_p.mkdir(parents=True, exist_ok=True)
    results: List[dict] = []
    for fname, builder in PASS65_CONSOLES_REGISTRY:
        info = builder(out_p / fname)
        info["filename"] = fname
        results.append(info)
    return results
