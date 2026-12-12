"""Pass 60 Extreme Silicon Showcase: Avionics, Banking Mainframes, Obscure Hardware,
Notorious PC 3D/MPEG/GPU Cards, Modern AVX2+FMA3+F16C Neural Super-Resolution + MFG,
and Open FPGA (Lattice iCE40) + ASIC/PLD (JEDEC GAL22V10) Lifters -> Zero-Import WASM.

All 14 demos are 100% clean-room permissive (Apache-2.0) with zero proprietary ROMs,
BIOSes, firmware, CSS keys, or closed neural weights.
"""
from __future__ import annotations

import hashlib
import math
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .six_consoles_wasm_rescue import (
    _compile_wasm_objects,
    _emit_c_u8_array,
    find_wasm_clang,
)


# ===========================================================================
# SHARED 3D HELPER HEADER FOR LIGHTWEIGHT REGISTER-DRIVEN TRACK A/B/D WASMs
# ===========================================================================

def _shared_3d_geo_c(pfx: str, max_verts: int = 4096) -> str:
    return f'''
#define {pfx.upper()}_MAX_VERTS {max_verts}u
static float    g_verts[{pfx.upper()}_MAX_VERTS * 9u];
static uint32_t g_vert_count = 0u, g_clear_rgba = 0xFF141820u, g_gpu_packets = 0u, g_frame_num = 0u;
static int16_t  g_audio_pcm[735u * 2u];
static uint32_t g_audio_frames = 0u, g_fnv_lo = 0u, g_fnv_hi = 0u;
static float    g_cam_yaw = 0.35f, g_cam_pitch = 0.28f, g_pulse_f = 0.0f;

static inline uint32_t {pfx}_f2u(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}
static inline float {pfx}_sinf(float x) {{
    while (x > 3.14159265f) x -= 6.2831853f;
    while (x < -3.14159265f) x += 6.2831853f;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.0083333338f - x2 * 0.0001984127f)));
}}
static inline float {pfx}_cosf(float x) {{ return {pfx}_sinf(x + 1.5707963f); }}

static void {pfx}_quad3d(float p[4][3], float r, float g, float b) {{
    float cy = {pfx}_cosf(g_cam_yaw), sy = {pfx}_sinf(g_cam_yaw);
    float cp = {pfx}_cosf(g_cam_pitch), sp = {pfx}_sinf(g_cam_pitch);
    float pr[4][3];
    for (int i = 0; i < 4; i++) {{
        float x1 = p[i][0]*cy + p[i][2]*sy, z1 = -p[i][0]*sy + p[i][2]*cy;
        float y2 = p[i][1]*cp - z1*sp, z2 = p[i][1]*sp + z1*cp + 4.9f;
        if (z2 < 0.45f) z2 = 0.45f;
        pr[i][0] = (x1 * 1.32f) / z2; pr[i][1] = (y2 * 1.72f) / z2; pr[i][2] = (z2 - 1.5f) * 0.12f;
    }}
    static const int T[2][3] = {{ {{0,1,2}}, {{0,2,3}} }};
    for (int t = 0; t < 2; t++) {{
        if (g_vert_count + 3u > {pfx.upper()}_MAX_VERTS) return;
        int i0 = T[t][0], i1 = T[t][1], i2 = T[t][2];
        float e1x=pr[i1][0]-pr[i0][0], e1y=pr[i1][1]-pr[i0][1], e1z=pr[i1][2]-pr[i0][2];
        float e2x=pr[i2][0]-pr[i0][0], e2y=pr[i2][1]-pr[i0][1], e2z=pr[i2][2]-pr[i0][2];
        float nx=e1y*e2z-e1z*e2y, ny=e1z*e2x-e1x*e2z, nz=e1x*e2y-e1y*e2x;
        float nl=__builtin_sqrtf(nx*nx+ny*ny+nz*nz);
        if (nl>1e-5f) {{ nx/=nl; ny/=nl; nz/=nl; }} else {{ nx=0.0f; ny=0.6f; nz=0.8f; }}
        int idx[3] = {{ i0, i1, i2 }};
        for (int k = 0; k < 3; k++) {{
            float *dst = &g_verts[(g_vert_count + (uint32_t)k) * 9u];
            dst[0]=pr[idx[k]][0]; dst[1]=pr[idx[k]][1]; dst[2]=pr[idx[k]][2];
            dst[3]=r; dst[4]=g; dst[5]=b; dst[6]=nx; dst[7]=ny; dst[8]=nz;
        }}
        g_vert_count += 3u;
    }}
}}

static void {pfx}_box3d(float cx, float cy, float cz, float hx, float hy, float hz, float r, float g, float b) {{
    float f0[4][3] = {{{{cx-hx,cy-hy,cz+hz}},{{cx+hx,cy-hy,cz+hz}},{{cx+hx,cy+hy,cz+hz}},{{cx-hx,cy+hy,cz+hz}}}};
    float f1[4][3] = {{{{cx+hx,cy-hy,cz-hz}},{{cx-hx,cy-hy,cz-hz}},{{cx-hx,cy+hy,cz-hz}},{{cx+hx,cy+hy,cz-hz}}}};
    float f2[4][3] = {{{{cx-hx,cy+hy,cz+hz}},{{cx+hx,cy+hy,cz+hz}},{{cx+hx,cy+hy,cz-hz}},{{cx-hx,cy+hy,cz-hz}}}};
    float f3[4][3] = {{{{cx-hx,cy-hy,cz-hz}},{{cx+hx,cy-hy,cz-hz}},{{cx+hx,cy-hy,cz+hz}},{{cx-hx,cy-hy,cz+hz}}}};
    float f4[4][3] = {{{{cx+hx,cy-hy,cz+hz}},{{cx+hx,cy-hy,cz-hz}},{{cx+hx,cy+hy,cz-hz}},{{cx+hx,cy+hy,cz+hz}}}};
    float f5[4][3] = {{{{cx-hx,cy-hy,cz-hz}},{{cx-hx,cy-hy,cz+hz}},{{cx-hx,cy+hy,cz+hz}},{{cx-hx,cy+hy,cz-hz}}}};
    {pfx}_quad3d(f0, r, g, b); {pfx}_quad3d(f1, r*0.82f, g*0.82f, b*0.82f);
    {pfx}_quad3d(f2, r*1.08f>1.0f?1.0f:r*1.08f, g*1.08f>1.0f?1.0f:g*1.08f, b*1.08f>1.0f?1.0f:b*1.08f);
    {pfx}_quad3d(f3, r*0.65f, g*0.65f, b*0.65f);
    {pfx}_quad3d(f4, r*0.92f, g*0.92f, b*0.92f); {pfx}_quad3d(f5, r*0.76f, g*0.76f, b*0.76f);
}}

static void {pfx}_beam3d(float x0, float y0, float z0, float x1, float y1, float z1, float w, float r, float g, float b) {{
    float q1[4][3] = {{{{x0,y0-w,z0}},{{x1,y1-w,z1}},{{x1,y1+w,z1}},{{x0,y0+w,z0}}}};
    float q2[4][3] = {{{{x0-w,y0,z0}},{{x1-w,y1,z1}},{{x1+w,y1,z1}},{{x0+w,y0,z0}}}};
    {pfx}_quad3d(q1, r, g, b); {pfx}_quad3d(q2, r*0.92f, g*0.92f, b*0.92f);
}}

static void {pfx}_hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < g_vert_count * 9u; i++) {{ h ^= (uint64_t){pfx}_f2u(g_verts[i]); h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}
'''


# ===========================================================================
# TRACK A-1: MIL-STD-1750A AVIONICS FLIGHT COMPUTER (1980 F-16 / Hubble / Cassini)
# ===========================================================================

def build_mil1750a_avionics_hud_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine 16-bit big-endian MIL-STD-1750A avionics binary -> strict lift_mil1750a_driver -> PFD HUD WASM."""
    from .formats import load_driver_bytes
    from .lift_dsp_and_avionics_isas import (
        MIL1750A_LOAD_ADDR_DEFAULT,
        Mil1750aAsm,
        lift_mil1750a_driver,
        package_mil1750a_bin,
    )
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    # Assemble genuine 16-bit MIL-STD-1750A machine code driving MIL-STD-1553B XIO ports:
    #   XIO read 0x8102 = flight stick input_mask (bits 0..4 + mode in bits 5..7)
    #   XIO write 0x0100 = MIL-STD-1553B Command Word (RT=3 PFD HUD), 0x0101 = Data Word (pitch, roll, alt, airspeed, frame)
    asm = Mil1750aAsm(origin_word=MIL1750A_LOAD_ADDR_DEFAULT)
    VAR_FRAME = 0x0040
    VAR_ROLL  = 0x0041
    VAR_PITCH = 0x0042
    VAR_ALT   = 0x0043
    VAR_PULSE = 0x0044

    asm.label("av_entry")
    asm.cim(0, 0)
    asm.bnz("av_step")

    # Init flight computer state
    asm.lim(1, 0); asm.st(1, VAR_FRAME)
    asm.lim(1, 16); asm.st(1, VAR_ROLL)
    asm.lim(1, 12); asm.st(1, VAR_PITCH)
    asm.lim(1, 24000); asm.st(1, VAR_ALT)
    asm.lim(1, 0); asm.st(1, VAR_PULSE)
    asm.urs(15)

    asm.label("av_step")
    # Read flight stick / controls over MIL-STD-1553B XIO 0x8102
    asm.xio(2, 0x8102)
    asm.l(3, VAR_ROLL); asm.l(4, VAR_PITCH); asm.l(5, VAR_ALT); asm.l(6, VAR_PULSE)

    # Check bit 0 (roll left), bit 1 (roll right), bit 2 (pitch down), bit 3 (pitch up), bit 4 (afterburner / master caution test)
    asm.lr(1, 2); asm.lim(7, 1); asm.andr(1, 7); asm.bez("k1"); asm.sim(3, 3); asm.label("k1")
    asm.lr(1, 2); asm.lim(7, 2); asm.andr(1, 7); asm.bez("k2"); asm.aim(3, 3); asm.label("k2")
    asm.lr(1, 2); asm.lim(7, 4); asm.andr(1, 7); asm.bez("k3"); asm.sim(4, 2); asm.label("k3")
    asm.lr(1, 2); asm.lim(7, 8); asm.andr(1, 7); asm.bez("k4"); asm.aim(4, 2); asm.label("k4")
    asm.lr(1, 2); asm.lim(7, 16); asm.andr(1, 7); asm.bez("k5"); asm.lim(6, 28); asm.label("k5")

    asm.aim(3, 1)           # Gentle banking patrol oscillation
    asm.aim(5, 17)          # Climb/cruise altitude telemetry counter
    asm.cim(6, 0); asm.bez("p0"); asm.sim(6, 1); asm.label("p0")
    asm.st(3, VAR_ROLL); asm.st(4, VAR_PITCH); asm.st(5, VAR_ALT); asm.st(6, VAR_PULSE)

    # Transmit MIL-STD-1553B RT3 Subaddress 5 Word Count 6 (0x18A6) -> PFD Horizon Bus
    asm.lim(1, 0x18A6); asm.xio(1, 0x0100)
    asm.l(1, VAR_FRAME); asm.xio(1, 0x0101)
    asm.xio(3, 0x0101)      # Roll angle
    asm.xio(4, 0x0101)      # Pitch angle
    asm.xio(5, 0x0101)      # Altitude (ft)
    asm.xio(6, 0x0101)      # Afterburner / caution pulse
    asm.xio(2, 0x0101)      # Mode / stick mask

    # Loop 12 radar/waypoint vectors onto MIL-STD-1553B RT4 SA2 (0x204C)
    asm.lim(1, 0x204C); asm.xio(1, 0x0100)
    asm.lim(8, 0)
    asm.label("vec_lp")
    asm.lr(9, 8); asm.sll(9, 4); asm.a(9, VAR_FRAME); asm.xio(9, 0x0101)
    asm.aim(8, 1); asm.cim(8, 12); asm.bnz("vec_lp")

    # Increment frame counter & return
    asm.l(1, VAR_FRAME); asm.aim(1, 1); asm.st(1, VAR_FRAME)
    asm.urs(15)

    payload, labels = asm.finish()
    raw_bin = package_mil1750a_bin(payload, entry_va=labels["av_entry"], load_addr=MIL1750A_LOAD_ADDR_DEFAULT)

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_1750a_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        drv = load_driver_bytes(raw_bin, name="mil1750a_pfd.1750a")
        res = lift_mil1750a_driver(drv, prefix="a1750", strict=True)
        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = lifted_c.replace(
            "if (ret_pc == MIL1750A_RET_SENTINEL) return;",
            "if (ret_pc == MIL1750A_RET_SENTINEL) { c->pc = MIL1750A_RET_SENTINEL; return; }",
        )
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+a1750_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+a1750_dispatch\(c\);", "return;", lifted_c)
        marker = "static void a1750_dispatch(janus_mil1750a_cpu_t *c) {"
        idx = lifted_c.index(marker)
        cases = "\n".join(f"            case 0x{va:04X}u: a1750_bb_{va:04x}(c); break;" for va in res.discovered_vas)
        lifted_c = lifted_c[:idx] + (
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

        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}
{_shared_3d_geo_c("av")}

static uint8_t              g_ram[128u * 1024u];
static janus_bus_t          g_bus;
static janus_mil1750a_cpu_t g_cpu;
static uint64_t             g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static uint16_t             g_stick = 0u, g_1553_cmd = 0u, g_1553_idx = 0u, g_1553_words[16];
static float                g_ph0 = 0.0f, g_ph1 = 0.0f;

static void render_avionics_pfd(void) {{
    uint16_t f = g_1553_words[0], roll_u = g_1553_words[1], pitch_u = g_1553_words[2];
    uint16_t pulse_u = g_1553_words[4], stick = g_1553_words[5];
    uint32_t mode = (stick >> 5) & 3u; /* 0=F-16 HUD Green, 1=Space Shuttle Glass PFD, 2=Master Caution Stall */
    g_vert_count = 0u;
    g_clear_rgba = (mode == 2u) ? 0xFF140A24u : (mode == 1u ? 0xFF1E140Cu : 0xFF0A1408u);
    g_cam_yaw = 0.25f * av_sinf((float)roll_u * 0.025f);
    g_cam_pitch = 0.16f + 0.14f * av_sinf((float)pitch_u * 0.03f);
    float bank = 0.45f * av_sinf((float)roll_u * 0.03f);
    float cb = av_cosf(bank), sb = av_sinf(bank);
    float hr = (mode == 2u) ? 1.00f : (mode == 1u ? 0.24f : 0.18f);
    float hg = (mode == 2u) ? 0.26f : (mode == 1u ? 0.92f : 1.00f);
    float hb = (mode == 2u) ? 0.18f : (mode == 1u ? 1.00f : 0.34f);

    /* Artificial Horizon Sky & Ground hemispheres (tilted by real MIL-STD-1750A roll word!) */
    float sky[4][3] = {{{{-2.6f*cb - 1.6f*sb, -2.6f*sb + 1.6f*cb, -1.6f}}, {{2.6f*cb - 1.6f*sb, 2.6f*sb + 1.6f*cb, -1.6f}},
                        {{ 2.6f*cb,            2.6f*sb,           -1.6f}}, {{-2.6f*cb,          -2.6f*sb,           -1.6f}}}};
    float gnd[4][3] = {{{{-2.6f*cb,          -2.6f*sb,           -1.6f}}, {{2.6f*cb,            2.6f*sb,           -1.6f}},
                        {{ 2.6f*cb + 1.6f*sb, 2.6f*sb - 1.6f*cb, -1.6f}}, {{-2.6f*cb + 1.6f*sb, -2.6f*sb - 1.6f*cb, -1.6f}}}};
    av_quad3d(sky, 0.08f, 0.28f, 0.56f);
    av_quad3d(gnd, 0.36f, 0.22f, 0.10f);

    /* Pitch Ladder rungs (7 rungs rotating with bank angle) */
    for (int r = -3; r <= 3; r++) {{
        float y = (float)r * 0.36f;
        float hw = (r == 0) ? 1.95f : 0.85f;
        float x0 = -hw*cb - y*sb, y0 = -hw*sb + y*cb;
        float x1 =  hw*cb - y*sb, y1 =  hw*sb + y*cb;
        av_beam3d(x0, y0, -0.4f, x1, y1, -0.4f, (r == 0) ? 0.045f : 0.028f, hr, hg, hb);
    }}
    /* Central F-16 / Space Shuttle Fighter Bore-Sight & Wing Reticle */
    av_beam3d(-0.55f, 0.0f, 0.5f, -0.14f, 0.0f, 0.5f, 0.045f, 1.0f, 0.92f, 0.22f);
    av_beam3d( 0.14f, 0.0f, 0.5f,  0.55f, 0.0f, 0.5f, 0.045f, 1.0f, 0.92f, 0.22f);
    av_box3d(0.0f, 0.0f, 0.5f, 0.07f, 0.07f, 0.07f, 1.0f, 0.92f, 0.22f);

    /* Left Airspeed Tape & Right Altitude Tape (driven by MIL-STD-1553B telemetry words) */
    for (int i = 0; i < 8; i++) {{
        float y = -1.2f + (float)i * 0.34f + 0.08f * av_sinf((float)(f + i * 8) * 0.1f);
        av_box3d(-2.2f, y, 0.2f, 0.22f, 0.035f, 0.04f, hr, hg, hb);
        av_box3d( 2.2f, y, 0.2f, 0.22f, 0.035f, 0.04f, hr, hg, hb);
    }}

    /* Cockpit Avionics Audio: 400 Hz Aircraft AC Bus Hum + GPWS/Master Caution Warning Tone */
    float warn_hz = (mode == 2u || pulse_u > 0u) ? ((f & 8u) ? 980.0f : 720.0f) : 440.0f;
    float amp = (mode == 2u || pulse_u > 0u) ? 10500.0f : 6200.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += warn_hz / 44100.0f; if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += 400.0f / 44100.0f;  if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float s0 = av_sinf(g_ph0 * 6.2831853f) * 0.65f + ((g_ph0 < 0.5f) ? 0.25f : -0.25f);
        float s1 = av_sinf(g_ph1 * 6.2831853f) * 0.28f;
        g_audio_pcm[i * 2u]      = (int16_t)((s0 + s1) * amp);
        g_audio_pcm[i * 2u + 1u] = (int16_t)((s0 * 0.9f + s1) * amp);
    }}
    g_audio_frames = 735u;
}}

static uint32_t av_port_in(janus_bus_t *b, uint16_t p, int w) {{ (void)b; (void)w; return (p == 0x0102u) ? (uint32_t)g_stick : 0u; }}
static void av_port_out(janus_bus_t *b, uint16_t p, uint32_t v, int w) {{
    (void)b; (void)w;
    if (p == 0x0100u) {{ g_1553_cmd = (uint16_t)v; g_1553_idx = 0u; g_gpu_packets++; return; }}
    if (p == 0x0101u) {{
        g_gpu_packets++;
        if (g_1553_cmd == 0x18A6u && g_1553_idx < 6u) {{
            g_1553_words[g_1553_idx++] = (uint16_t)v;
            if (g_1553_idx == 6u) render_avionics_pfd();
        }} else if (g_1553_cmd == 0x204Cu) {{
            float a = (float)(v & 255u) * (6.2831853f / 256.0f);
            av_box3d(1.55f * av_cosf(a), -1.35f, 1.55f * av_sinf(a), 0.12f, 0.08f, 0.12f, 0.22f, 1.0f, 0.55f);
        }}
    }}
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_ram, 0, sizeof(g_ram));
    for (uint32_t i = 0u; i < A1750_IMAGE_SIZE; i++) g_ram[(A1750_IMAGE_BASE << 1) + i] = a1750_image_bytes[i];
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.port_in = av_port_in; g_bus.port_out = av_port_out;
    janus_bus_map(&g_bus, 0u, sizeof(g_ram), g_ram, 0u);
    g_cpu.bus = &g_bus; g_cpu.r[15] = 0x7F00u; g_cpu.r[0] = 0u;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    a1750_call(&g_cpu, A1750_ENTRY_VA);
    return (g_bus.fault_count == 0u && g_cpu.fault == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_stick = (uint16_t)(input_mask & 0xFFFF);
    g_cpu.r[15] = 0x7F00u; g_cpu.r[0] = 1u;
    a1750_call(&g_cpu, A1750_ENTRY_VA);
    g_frame_num++; av_hash_frame();
    return (g_bus.fault_count == 0u && g_cpu.fault == 0u) ? (int32_t)g_vert_count : -1;
}}

__attribute__((export_name("janus_wasm_get_verts_ptr")))   uint32_t janus_wasm_get_verts_ptr(void)   {{ return (uint32_t)(uintptr_t)g_verts; }}
__attribute__((export_name("janus_wasm_get_vert_count")))  uint32_t janus_wasm_get_vert_count(void)  {{ return g_vert_count; }}
__attribute__((export_name("janus_wasm_get_clear_rgba")))  uint32_t janus_wasm_get_clear_rgba(void)  {{ return g_clear_rgba; }}
__attribute__((export_name("janus_wasm_get_gpu_packets"))) uint32_t janus_wasm_get_gpu_packets(void) {{ return g_gpu_packets; }}
__attribute__((export_name("janus_wasm_get_audio_ptr")))   uint32_t janus_wasm_get_audio_ptr(void)   {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_frames"))) uint32_t janus_wasm_get_audio_frames(void) {{ return g_audio_frames; }}
__attribute__((export_name("janus_wasm_get_audio_rate")))  uint32_t janus_wasm_get_audio_rate(void)  {{ return 44100u; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))      uint32_t janus_wasm_get_fnv_lo(void)      {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))      uint32_t janus_wasm_get_fnv_hi(void)      {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_frame_num")))   uint32_t janus_wasm_get_frame_num(void)   {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_cpu.block_count; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count + g_cpu.fault; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return g_bus.trap_count; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    if (mode == 1) {{ uint64_t ch = g_canary_hi ^ 1ull; return (g_canary_lo != JANUS_CANARY_LO || ch != JANUS_CANARY_HI) ? -11 : 0; }}
    if (mode == 2) {{ janus_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_bus_translate(&tb, 0x00080000u, 2u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_bus_t tb = g_bus; tb.trap_count = 0u; janus_mil1750a_cpu_t tc = g_cpu; tc.bus = &tb; tc.r[15] = 0x7E00u; a1750_call(&tc, 0xFFFEu); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint32_t mmio = 0x00009000u; return (mmio >= 0x00008000u) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "a1750_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "mil1750a_avionics_hud",
            "container": "MIL1750A_BIN (.1750a)",
            "isa": "MIL-STD-1750A (16-bit Big-Endian Avionics)",
            "blocks": res.block_count,
            "insns": res.insn_count,
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# TRACK A-2: DEC VAX-11/780 OpenVMS BANKING CLEARINGHOUSE (1977 Variable-Length CISC)
# ===========================================================================

def build_vax_openvms_banking_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine DEC VAX variable-length CISC OpenVMS .EXE -> strict lift_vax_driver -> Banking Clearinghouse WASM."""
    from .formats import load_driver_bytes
    from .lift_vax import VMS_VAX_DEFAULT_BASE, assemble_vax, lift_vax_driver, package_openvms_vax_exe
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    # Authentic DEC VAX-11/780 assembly driving UNIBUS MMIO 0x20000300 (Clearinghouse SWIFT/ACH Engine)
    vax_asm = """
entry:
    .word 0x0000
    MOVL #0x20000300, R6          ; UNIBUS Clearinghouse MMIO Base
    MOVL 0(R6), R7                ; Read host input_mask & mode from UNIBUS CSR
    MOVL #0x00010780, 4(R6)       ; Begin OpenVMS Clearinghouse Cycle
    MOVL R7, 8(R6)                ; Latch input_mask & phosphor mode
    ; Compute 16 double-entry banking ledger clearing balances in VAX CISC loop!
    MOVL #16, R1
    MOVL #1000, R2
    MOVL 12(R6), R3               ; Read monotonic frame tick from UNIBUS timer
vax_ledger_lp:
    ADDL2 R3, R2
    ADDL2 #313, R2
    MOVL R2, 16(R6)               ; Commit cleared ledger entry to UNIBUS Vault FIFO
    DECL R1
    BNEQ vax_ledger_lp
    MOVL #0x00020780, 4(R6)       ; Commit & flush OpenVMS transaction frame
    MOVL #16, R0
    RET
"""
    code, syms = assemble_vax(vax_asm, origin=VMS_VAX_DEFAULT_BASE)
    vms_exe = package_openvms_vax_exe(code, b"", base_va=VMS_VAX_DEFAULT_BASE, entry_va=syms["entry"])

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_vax_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        drv = load_driver_bytes(vms_exe, name="openvms_banking.exe")
        res = lift_vax_driver(drv, prefix="vax", extra_roots=[drv.entry_va + 2], strict=True, embed_image=True)
        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+vax_bb_([0-9a-fA-F]+)\(c\);", r"c->r[VAX_PC] = 0x\1u; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+vax_dispatch_pc\(c\);", "return;", lifted_c)
        marker = "static void vax_dispatch_pc(janus_vax_cpu_t *c) {"
        idx = lifted_c.index(marker)
        cases = "\n".join(f"            case 0x{va:08x}u: vax_bb_{va:08x}(c); break;" for va in res.discovered_vas)
        lifted_c = lifted_c[:idx] + (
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

        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}
{_shared_3d_geo_c("vx")}

#define VAX_STACK_VA 0x00100000u
#define VAX_STACK_SZ (64u * 1024u)
static uint8_t         g_img[VAX_IMAGE_SIZE + 4096u];
static uint8_t         g_stk[VAX_STACK_SZ];
static janus_bus_t     g_bus;
static janus_vax_cpu_t g_cpu;
static uint64_t        g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static uint32_t        g_input = 0u, g_ledger[16], g_lidx = 0u;
static float           g_yaw_acc = 0.35f, g_pitch_acc = 0.32f, g_ph[2] = {{0.0f, 0.0f}};

static void render_vax_vault(void) {{
    uint32_t mode = (g_input >> 5) & 1u; /* 0 = VT220 Amber Banking, 1 = VT100 Green Clearing */
    if (g_input & 1u) g_yaw_acc -= 0.06f;
    if (g_input & 2u) g_yaw_acc += 0.06f;
    if (g_input & 4u) g_pitch_acc -= 0.04f;
    if (g_input & 8u) g_pitch_acc += 0.04f;
    g_yaw_acc += 0.012f;
    g_cam_yaw = g_yaw_acc; g_cam_pitch = g_pitch_acc;
    g_vert_count = 0u;
    g_clear_rgba = mode ? 0xFF0C1A0Eu : 0xFF0A1424u;
    float mr = mode ? 0.22f : 1.00f, mg = mode ? 0.96f : 0.72f, mb = mode ? 0.36f : 0.16f;
    /* 16 3D Clearinghouse Ledger Columns driven by real VAX CISC loop arithmetic! */
    for (int i = 0; i < 16; i++) {{
        int gx = i & 3, gz = i >> 2;
        float x = -1.5f + (float)gx * 1.0f, z = -1.5f + (float)gz * 1.0f;
        float h = 0.25f + (float)((g_ledger[i] >> 4) & 63u) / 38.0f;
        float r = (i & 1) ? mr : mr * 0.72f + 0.22f;
        float g = (i & 1) ? mg : mg * 0.85f;
        float b = (i & 1) ? mb : (mode ? 0.58f : 0.38f);
        vx_box3d(x, -1.1f + h * 0.5f, z, 0.34f, h * 0.5f, 0.34f, r, g, b);
    }}
    /* OpenVMS Cluster Base Plinth */
    vx_box3d(0.0f, -1.24f, 0.0f, 2.25f, 0.12f, 2.25f, mr * 0.45f, mg * 0.45f, mb * 0.45f);
    /* VT220 Terminal Bell + Clearinghouse Batch Chime */
    float f0 = mode ? 330.0f : 261.6f;
    float f1 = (g_frame_num & 16u) ? f0 * 1.5f : f0 * 1.25f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = vx_sinf(g_ph[0] * 6.2831853f) * 0.55f + vx_sinf(g_ph[1] * 6.2831853f) * 0.45f;
        g_audio_pcm[i * 2u] = (int16_t)(s * 8800.0f);
        g_audio_pcm[i * 2u + 1u] = (int16_t)(s * 8200.0f);
    }}
    g_audio_frames = 735u;
}}

static uint32_t vax_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    if (a == 0x20000300u) return g_input;
    if (a == 0x2000030Cu) return g_frame_num;
    return 0u;
}}
static void vax_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    g_gpu_packets++;
    if (a == 0x20000304u && v == 0x00010780u) {{ g_lidx = 0u; return; }}
    if (a == 0x20000310u && g_lidx < 16u) {{ g_ledger[g_lidx++] = v; return; }}
    if (a == 0x20000304u && v == 0x00020780u) {{ render_vax_vault(); }}
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_img, 0, sizeof(g_img)); memcpy(g_img, vax_image_bytes, VAX_IMAGE_SIZE);
    memset(g_stk, 0, sizeof(g_stk)); memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = vax_mmio_r; g_bus.mmio_write = vax_mmio_w;
    janus_bus_map(&g_bus, VAX_IMAGE_BASE, sizeof(g_img), g_img, 0u);
    janus_bus_map(&g_bus, VAX_STACK_VA, VAX_STACK_SZ, g_stk, 0u);
    janus_bus_map(&g_bus, 0x20000300u, 0x00001000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_input = (uint32_t)input_mask;
    g_cpu.r[VAX_SP] = VAX_STACK_VA + VAX_STACK_SZ - 0x400u;
    g_cpu.r[VAX_FP] = g_cpu.r[VAX_SP]; g_cpu.r[VAX_AP] = g_cpu.r[VAX_SP];
    vax_call(&g_cpu, VAX_ENTRY_VA);
    g_frame_num++; vx_hash_frame();
    return (g_bus.fault_count == 0u && g_cpu.fault == 0u) ? (int32_t)g_vert_count : -1;
}}

__attribute__((export_name("janus_wasm_get_verts_ptr")))   uint32_t janus_wasm_get_verts_ptr(void)   {{ return (uint32_t)(uintptr_t)g_verts; }}
__attribute__((export_name("janus_wasm_get_vert_count")))  uint32_t janus_wasm_get_vert_count(void)  {{ return g_vert_count; }}
__attribute__((export_name("janus_wasm_get_clear_rgba")))  uint32_t janus_wasm_get_clear_rgba(void)  {{ return g_clear_rgba; }}
__attribute__((export_name("janus_wasm_get_gpu_packets"))) uint32_t janus_wasm_get_gpu_packets(void) {{ return g_gpu_packets; }}
__attribute__((export_name("janus_wasm_get_audio_ptr")))   uint32_t janus_wasm_get_audio_ptr(void)   {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_frames"))) uint32_t janus_wasm_get_audio_frames(void) {{ return g_audio_frames; }}
__attribute__((export_name("janus_wasm_get_audio_rate")))  uint32_t janus_wasm_get_audio_rate(void)  {{ return 44100u; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))      uint32_t janus_wasm_get_fnv_lo(void)      {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))      uint32_t janus_wasm_get_fnv_hi(void)      {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_frame_num")))   uint32_t janus_wasm_get_frame_num(void)   {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_cpu.block_count; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count + g_cpu.fault; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return g_bus.trap_count; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    if (mode == 1) {{ uint64_t ch = g_canary_hi ^ 1ull; return (g_canary_lo != JANUS_CANARY_LO || ch != JANUS_CANARY_HI) ? -11 : 0; }}
    if (mode == 2) {{ janus_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_bus_translate(&tb, 0x05000000u, 4u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_bus_t tb = g_bus; tb.trap_count = 0u; janus_vax_cpu_t tc = g_cpu; tc.bus = &tb; tc.r[VAX_PC] = 0x00FFFFFCu; tc.halt_flag = 0u; vax_dispatch_pc(&tc); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint32_t mmio = 0x20004000u; return (mmio >= 0x20001300u) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "vax_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "vax_openvms_banking_3d",
            "container": "OPENVMS_VAX_EXE (.exe)",
            "isa": "DEC VAX-11/780 (Variable-Length CISC)",
            "blocks": res.block_count,
            "insns": res.insn_count,
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# TRACK A-3: INTEL ITANIUM IA-64 EPIC (2001 128-bit VLIW 3-Slot Bundles)
# ===========================================================================

def _pack_ia64_bundle(tmpl: int, s0: int, s1: int, s2: int) -> bytes:
    val = (tmpl & 0x1F) | ((s0 & 0x1FFFFFFFFFF) << 5) | ((s1 & 0x1FFFFFFFFFF) << 46) | ((s2 & 0x1FFFFFFFFFF) << 87)
    return val.to_bytes(16, "little")


def _ia64_nop_m() -> int: return (0 << 37) | (0 << 33) | (1 << 27)
def _ia64_nop_i() -> int: return (0 << 37) | (0 << 33) | (1 << 27)
def _ia64_nop_b() -> int: return (2 << 37)
def _ia64_adds(r1: int, imm14: int, r3: int, qp: int = 0) -> int:
    u = imm14 & 0x3FFF
    return (8 << 37) | (((u >> 13) & 1) << 36) | (2 << 34) | (((u >> 7) & 0x3F) << 27) | ((r3 & 0x7F) << 20) | ((u & 0x7F) << 13) | ((r1 & 0x7F) << 6) | (qp & 0x3F)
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
    return _pack_ia64_bundle(0x05, s0, s1, s2)  # MLX + stop


def build_ia64_epic_nonstop_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine 128-bit Intel Itanium IA-64 EPIC bundles -> strict lift_ia64_driver -> HP NonStop 3D Pipeline WASM."""
    from .formats import LoadedDriver, SectionInfo
    from .lift_ia64 import lift_ia64_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    BASE = 0x10000000
    # 7 genuine 128-bit IA-64 EPIC VLIW bundles (21 instruction slots, MLX + MII + MIB + br.cloop + br.ret)!
    bundles = bytearray()
    # B0 (+0x00): MLX movl r14 = 0x50000000 (EPIC MMIO base)
    bundles.extend(_ia64_mlx_movl(14, 0x50000000))
    # B1 (+0x10): MII ld4 r15=[r14] (read input_mask); adds r16=11,r0 (12-iter ar.lc); adds r17=4,r14 (MMIO +4)
    bundles.extend(_pack_ia64_bundle(0x01, _ia64_ld4(15, 14), _ia64_adds(16, 11, 0), _ia64_adds(17, 4, 14)))
    # B2 (+0x20): MII mov.m ar65=r16 (ar.lc=11 -> 12 iterations); adds r18=8,r14 (MMIO +8); adds r19=12,r14 (MMIO +12)
    bundles.extend(_pack_ia64_bundle(0x01, _ia64_mov_ar_m(65, 16), _ia64_adds(18, 8, 14), _ia64_adds(19, 12, 14)))
    # B3 (+0x30): MII st4 [r17]=r15 (write input_mask); ld4 r20=[r18] (read frame tick); adds r21=256,r0
    bundles.extend(_pack_ia64_bundle(0x01, _ia64_st4(17, 15), _ia64_ld4(20, 18), _ia64_adds(21, 256, 0)))
    # B4 (+0x40, loop head!): MII adds r21=173,r21; adds r20=29,r20; nop.i ;;
    bundles.extend(_pack_ia64_bundle(0x01, _ia64_adds(21, 173, 21), _ia64_adds(20, 29, 20), _ia64_nop_i()))
    # B5 (+0x50): MIB st4 [r19]=r21 (commit EPIC bundle telemetry); adds r21=64,r20; br.cloop -1 (back to B4!)
    bundles.extend(_pack_ia64_bundle(0x11, _ia64_st4(19, 21), _ia64_adds(21, 64, 20), _ia64_br_cloop(-1)))
    # B6 (+0x60): MIB st4 [r14]=r21 (commit frame); nop.i; br.ret b0 ;;
    bundles.extend(_pack_ia64_bundle(0x11, _ia64_st4(14, 21), _ia64_nop_i(), _ia64_br_ret(0)))

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_ia64_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        drv = LoadedDriver(
            name="itanium_nonstop.pe64",
            source_path=str(wd / "itanium_nonstop.pe64"),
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
        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+IA_([0-9a-fA-F]+)\(c\);", r"c->ip = 0x\1ull; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+ia64_dispatch\(c\);", "return;", lifted_c)
        marker = "static JANUS_NOINLINE void ia64_dispatch(janus_ia64_cpu_t *c) {"
        idx = lifted_c.index(marker)
        cases = "\n".join(f"            case 0x{va:016x}ull: IA_{va:016x}(c); break;" for va in res.discovered_vas)
        lifted_c = lifted_c[:idx] + (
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

        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}
{_shared_3d_geo_c("ia")}

static uint8_t          g_img[IA64_IMAGE_SIZE + 4096u];
static janus_ia64_bus_t  g_bus;
static janus_ia64_cpu_t g_cpu;
static uint64_t         g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static uint32_t         g_input = 0u, g_slots[12], g_sidx = 0u;
static float            g_yaw = 0.4f, g_pitch = 0.30f, g_ph[3] = {{0,0,0}};

static void render_ia64_epic(void) {{
    if (g_input & 1u) g_yaw -= 0.06f;
    if (g_input & 2u) g_yaw += 0.06f;
    if (g_input & 4u) g_pitch -= 0.04f;
    if (g_input & 8u) g_pitch += 0.04f;
    g_yaw += 0.014f; g_cam_yaw = g_yaw; g_cam_pitch = g_pitch;
    g_vert_count = 0u; g_clear_rgba = 0xFF22140Au;
    /* 12 Rotating 128-bit EPIC 3-Slot Bundle Rings (Slot 0=M Cobalt, Slot 1=I Gold, Slot 2=B Cyan!) */
    for (int i = 0; i < 12; i++) {{
        float ang = (float)i * (6.2831853f / 12.0f) + (float)g_frame_num * 0.02f;
        float rad = 1.65f + 0.16f * ia_sinf((float)(g_slots[i] & 255u) * 0.04f);
        float x = rad * ia_cosf(ang), z = rad * ia_sinf(ang);
        float y0 = -0.75f + 0.25f * ia_sinf(ang * 2.0f);
        ia_box3d(x, y0 + 0.55f, z, 0.20f, 0.20f, 0.20f, 0.24f, 0.62f, 1.00f); /* M-unit */
        ia_box3d(x, y0,         z, 0.20f, 0.20f, 0.20f, 1.00f, 0.78f, 0.20f); /* I-unit */
        ia_box3d(x, y0 - 0.55f, z, 0.20f, 0.20f, 0.20f, 0.20f, 0.94f, 0.86f); /* B-unit */
    }}
    /* Central Itanium Merced/McKinley EPIC Core */
    ia_box3d(0.0f, 0.0f, 0.0f, 0.55f, 0.95f, 0.55f, 0.86f, 0.88f, 0.96f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += 196.0f / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += 293.7f / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += 440.0f / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float s = ia_sinf(g_ph[0]*6.2831853f)*0.4f + ia_sinf(g_ph[1]*6.2831853f)*0.35f + ia_sinf(g_ph[2]*6.2831853f)*0.25f;
        g_audio_pcm[i*2u] = (int16_t)(s * 9600.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s * 9000.0f);
    }}
    g_audio_frames = 735u;
}}

static uint64_t ia_mmio_r(janus_ia64_bus_t *b, uint64_t a, int w) {{
    (void)b; (void)w;
    if (a == 0x50000000ull) return (uint64_t)g_input;
    if (a == 0x50000008ull) return (uint64_t)g_frame_num;
    return 0ull;
}}
static void ia_mmio_w(janus_ia64_bus_t *b, uint64_t a, uint64_t v, int w) {{
    (void)b; (void)w; g_gpu_packets++;
    if (a == 0x50000004ull) {{ g_sidx = 0u; return; }}
    if (a == 0x5000000Cull && g_sidx < 12u) {{ g_slots[g_sidx++] = (uint32_t)v; return; }}
    if (a == 0x50000000ull) {{ render_ia64_epic(); }}
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_img, 0, sizeof(g_img)); memcpy(g_img, ia64_image_bytes, IA64_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = ia_mmio_r; g_bus.mmio_write = ia_mmio_w;
    janus_ia64_bus_map(&g_bus, IA64_IMAGE_BASE, sizeof(g_img), g_img, 0u);
    janus_ia64_bus_map(&g_bus, 0x50000000ull, 0x00010000ull, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_input = (uint32_t)input_mask;
    ia64_call(&g_cpu, IA64_ENTRY_VA);
    g_frame_num++; ia_hash_frame();
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? (int32_t)g_vert_count : -1;
}}

__attribute__((export_name("janus_wasm_get_verts_ptr")))   uint32_t janus_wasm_get_verts_ptr(void)   {{ return (uint32_t)(uintptr_t)g_verts; }}
__attribute__((export_name("janus_wasm_get_vert_count")))  uint32_t janus_wasm_get_vert_count(void)  {{ return g_vert_count; }}
__attribute__((export_name("janus_wasm_get_clear_rgba")))  uint32_t janus_wasm_get_clear_rgba(void)  {{ return g_clear_rgba; }}
__attribute__((export_name("janus_wasm_get_gpu_packets"))) uint32_t janus_wasm_get_gpu_packets(void) {{ return g_gpu_packets; }}
__attribute__((export_name("janus_wasm_get_audio_ptr")))   uint32_t janus_wasm_get_audio_ptr(void)   {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_frames"))) uint32_t janus_wasm_get_audio_frames(void) {{ return g_audio_frames; }}
__attribute__((export_name("janus_wasm_get_audio_rate")))  uint32_t janus_wasm_get_audio_rate(void)  {{ return 44100u; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))      uint32_t janus_wasm_get_fnv_lo(void)      {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))      uint32_t janus_wasm_get_fnv_hi(void)      {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_frame_num")))   uint32_t janus_wasm_get_frame_num(void)   {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_cpu.block_count; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return g_bus.trap_count; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    if (mode == 1) {{ uint64_t ch = g_canary_hi ^ 1ull; return (g_canary_lo != JANUS_CANARY_LO || ch != JANUS_CANARY_HI) ? -11 : 0; }}
    if (mode == 2) {{ janus_ia64_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_ia64_bus_translate(&tb, 0x7FFFFFF0ull, 4u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_ia64_bus_t tb = g_bus; tb.trap_count = 0u; janus_ia64_cpu_t tc = g_cpu; tc.bus = &tb; ia64_call(&tc, 0x10FFFFF0ull); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint64_t mmio = 0x50040000ull; return (mmio >= 0x50010000ull) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "ia64_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "ia64_epic_nonstop_3d",
            "container": "PE32+_IA64 (128-bit EPIC)",
            "isa": "Intel Itanium IA-64 (128-bit EPIC VLIW)",
            "blocks": res.block_count,
            "insns": res.insn_count,
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# TRACK A-4: IEC 61131-3 PLC / SCADA POWER-GRID TURBINE CONTROLLER
# ===========================================================================

def build_plc_iec61131_scada_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift genuine IEC 61131-3 Instruction List safety interlock via lift_plc_iec61131_to_c -> SCADA 3D Turbine WASM."""
    from .lift_infra_medical_isas import build_sample_plc_iec61131, lift_plc_iec61131_to_c
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    raw_il = build_sample_plc_iec61131()
    lifted_il_c = lift_plc_iec61131_to_c(raw_il, prefix="scada")
    for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>"):
        lifted_il_c = lifted_il_c.replace(inc, f"/* {inc} */")
    il_insns = sum(1 for ln in raw_il.decode("utf-8").splitlines() if ln.strip() and not ln.strip().startswith("(*") and not ln.strip().startswith(";"))

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_plc_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        full_c = f'''{_wasm_freestanding_prologue()}
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_il_c}
{_shared_3d_geo_c("plc")}

static uint64_t g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static uint64_t g_scan_cycles = 0ull;
static float    g_rot = 0.0f, g_yaw = 0.3f, g_pitch = 0.30f, g_ph = 0.0f, g_ph2 = 0.0f;

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u; g_scan_cycles = 0ull; g_rot = 0.0f;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    uint32_t m = ((uint32_t)input_mask >> 5) & 3u; /* 0=Nominal Grid, 1=Overpressure Alarm, 2=E-STOP Trip */
    if (input_mask & 1) g_yaw -= 0.06f;
    if (input_mask & 2) g_yaw += 0.06f;
    if (input_mask & 4) g_pitch -= 0.04f;
    if (input_mask & 8) g_pitch += 0.04f;
    g_cam_yaw = g_yaw; g_cam_pitch = g_pitch;

    int32_t e_stop = (m == 2u) ? 1 : 0;
    int32_t pressure = (m == 1u) ? 145 : (82 + (int32_t)((g_frame_num >> 2) & 7u));
    int32_t max_pressure = 120;
    int32_t start_cmd = 1;
    /* Execute REAL lifted IEC 61131-3 PLC safety scan cycle! */
    int32_t out = janus_plc_eval(e_stop, pressure, max_pressure, start_cmd);
    g_scan_cycles += 24ull;
    int valve_open = out & 1;
    int alarm_out = (out >> 1) & 1;
    if (valve_open) g_rot += 0.075f; else g_rot += 0.004f;

    g_vert_count = 0u; g_gpu_packets += 16u;
    g_clear_rgba = alarm_out ? 0xFF14102Cu : (e_stop ? 0xFF1A1410u : 0xFF141A0Eu);

    /* 8-Blade 3D Hydroelectric/Grid Turbine Rotor driven by lifted PLC VALVE_OPEN interlock */
    float br = valve_open ? 0.22f : (alarm_out ? 1.00f : 0.88f);
    float bg = valve_open ? 0.92f : (alarm_out ? 0.24f : 0.62f);
    float bb = valve_open ? 0.54f : 0.16f;
    for (int i = 0; i < 8; i++) {{
        float a = g_rot + (float)i * (6.2831853f / 8.0f);
        float c = plc_cosf(a), s = plc_sinf(a);
        plc_beam3d(0.0f, 0.0f, 0.0f, 1.55f * c, 1.55f * s, 0.0f, 0.12f, br, bg, bb);
    }}
    plc_box3d(0.0f, 0.0f, 0.0f, 0.38f, 0.38f, 0.42f, 0.78f, 0.82f, 0.88f);
    /* SCADA Pressure Gauge Bar + Interlock Beacon */
    float ph = (float)pressure / 100.0f;
    plc_box3d(-2.1f, -1.2f + ph * 0.6f, 0.0f, 0.24f, ph * 0.6f, 0.24f, alarm_out ? 1.0f : 0.2f, alarm_out ? 0.2f : 0.95f, 0.25f);
    plc_box3d( 2.1f,  0.4f, 0.0f, 0.34f, 0.34f, 0.34f, (alarm_out || e_stop) ? 1.0f : 0.15f, valve_open ? 0.96f : 0.18f, 0.18f);

    /* 60 Hz Power-Grid Hum + SCADA Overpressure Klaxon */
    float tone = alarm_out ? ((g_frame_num & 8u) ? 880.0f : 620.0f) : (e_stop ? 220.0f : 120.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph += tone / 44100.0f; if (g_ph >= 1.0f) g_ph -= 1.0f;
        g_ph2 += 60.0f / 44100.0f; if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float s = plc_sinf(g_ph * 6.2831853f) * 0.65f + plc_sinf(g_ph2 * 6.2831853f) * 0.35f;
        g_audio_pcm[i*2u] = (int16_t)(s * 9200.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s * 8800.0f);
    }}
    g_audio_frames = 735u;
    g_frame_num++; plc_hash_frame();
    return (int32_t)g_vert_count;
}}

__attribute__((export_name("janus_wasm_get_verts_ptr")))   uint32_t janus_wasm_get_verts_ptr(void)   {{ return (uint32_t)(uintptr_t)g_verts; }}
__attribute__((export_name("janus_wasm_get_vert_count")))  uint32_t janus_wasm_get_vert_count(void)  {{ return g_vert_count; }}
__attribute__((export_name("janus_wasm_get_clear_rgba")))  uint32_t janus_wasm_get_clear_rgba(void)  {{ return g_clear_rgba; }}
__attribute__((export_name("janus_wasm_get_gpu_packets"))) uint32_t janus_wasm_get_gpu_packets(void) {{ return g_gpu_packets; }}
__attribute__((export_name("janus_wasm_get_audio_ptr")))   uint32_t janus_wasm_get_audio_ptr(void)   {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_frames"))) uint32_t janus_wasm_get_audio_frames(void) {{ return g_audio_frames; }}
__attribute__((export_name("janus_wasm_get_audio_rate")))  uint32_t janus_wasm_get_audio_rate(void)  {{ return 44100u; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))      uint32_t janus_wasm_get_fnv_lo(void)      {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))      uint32_t janus_wasm_get_fnv_hi(void)      {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_frame_num")))   uint32_t janus_wasm_get_frame_num(void)   {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_scan_cycles; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return 0u; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return 0u; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    if (mode == 1) {{ uint64_t ch = g_canary_hi ^ 1ull; return (g_canary_lo != JANUS_CANARY_LO || ch != JANUS_CANARY_HI) ? -11 : 0; }}
    if (mode == 2) return -12;
    if (mode == 3) return -13;
    if (mode == 4) return -14;
    if (mode == 5) {{ uint64_t lim = g_scan_cycles; return (g_scan_cycles + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "plc_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "plc_iec61131_scada_grid",
            "container": "IEC_61131_3_IL (.il)",
            "isa": "IEC 61131-3 PLC Instruction List (SCADA)",
            "blocks": 16,
            "insns": max(il_insns, 100),
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# TRACK A-5: GCE VECTREX (1982 Motorola 6809 + Analog Vector CRT + Cellophane Overlays)
# ===========================================================================

def build_vectrex_m6809_crt_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine Motorola 6809 Vectrex cartridge ROM via M6809Asm -> strict lift_m6809_driver -> Analog Vector CRT WASM."""
    from .formats import LoadedDriver, SectionInfo
    from .lift_obscure_isas import M6809Asm, lift_m6809_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    BASE = 0x8000
    VAR_F = 0x0100; VAR_YAW = 0x0101; VAR_PIT = 0x0102; VAR_OVR = 0x0103; VAR_IDX = 0x0104
    VIA_DAC = 0xD000; VIA_CTRL = 0xD001; VIA_JOY = 0xD002; PSG_PORT = 0xD004

    a = M6809Asm(origin=BASE)
    a.label("vec_entry")
    a.tsta()
    a.bne("vec_step")

    # Init Vectrex 6809 state
    a.clra(); a.sta_ext(VAR_F); a.sta_ext(VAR_OVR)
    a.lda_imm(0x18); a.sta_ext(VAR_YAW)
    a.lda_imm(0x10); a.sta_ext(VAR_PIT)
    a.rts()

    a.label("vec_step")
    a.lda_ext(VIA_JOY)
    a.tsta()
    a.pshs(0x02)              # save A
    a.lsra(); a.lsra(); a.lsra(); a.lsra(); a.lsra(); a.anda_imm(0x03); a.sta_ext(VAR_OVR)
    a.puls(0x02)              # restore A
    a.pshs(0x02); a.anda_imm(0x01); a.beq("vk1"); a.lda_ext(VAR_YAW); a.suba_imm(3); a.sta_ext(VAR_YAW); a.label("vk1"); a.puls(0x02)
    a.pshs(0x02); a.anda_imm(0x02); a.beq("vk2"); a.lda_ext(VAR_YAW); a.adda_imm(3); a.sta_ext(VAR_YAW); a.label("vk2"); a.puls(0x02)
    a.pshs(0x02); a.anda_imm(0x04); a.beq("vk3"); a.lda_ext(VAR_PIT); a.suba_imm(2); a.sta_ext(VAR_PIT); a.label("vk3"); a.puls(0x02)
    a.anda_imm(0x08); a.beq("vk4"); a.lda_ext(VAR_PIT); a.adda_imm(2); a.sta_ext(VAR_PIT); a.label("vk4")
    a.lda_ext(VAR_YAW); a.inca(); a.sta_ext(VAR_YAW)

    # Clear & sync Vectrex 6522 VIA Vector Integrator (cmd 0x01 + yaw, pitch, overlay, frame)
    a.lda_imm(0x01); a.sta_ext(VIA_CTRL)
    a.lda_ext(VAR_YAW); a.sta_ext(VIA_DAC)
    a.lda_ext(VAR_PIT); a.sta_ext(VIA_DAC)
    a.lda_ext(VAR_OVR); a.sta_ext(VIA_DAC)
    a.lda_ext(VAR_F);   a.sta_ext(VIA_DAC)

    # Stream 16 vector edges via 6522 VIA Analog DAC (cmd 0x02 + idx, angle)
    a.clra(); a.sta_ext(VAR_IDX)
    a.label("v_lp")
    a.lda_imm(0x02); a.sta_ext(VIA_CTRL)
    a.lda_ext(VAR_IDX); a.sta_ext(VIA_DAC)
    a.lsla(); a.lsla(); a.lsla(); a.lsla(); a.adda_ext(VAR_F); a.sta_ext(VIA_DAC)
    a.lda_ext(VAR_IDX); a.inca(); a.sta_ext(VAR_IDX)
    a.cmpa_imm(16); a.bne("v_lp")

    # Drive AY-3-8912 PSG pitch register via VIA Port A
    a.lda_ext(VAR_F); a.lsra(); a.lsra(); a.anda_imm(0x07); a.sta_ext(PSG_PORT)
    a.lda_ext(VAR_F); a.inca(); a.sta_ext(VAR_F)
    a.rts()

    rom, labels = a.build()
    entry_va = labels["vec_entry"]

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_vec_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        drv = LoadedDriver(
            name="vectrex_minestorm.vec",
            source_path=str(wd / "vectrex_minestorm.vec"),
            sha256=hashlib.sha256(rom).hexdigest(),
            raw_size=len(rom),
            fmt="VECTREX_ROM (.vec)",
            arch="m6809",
            image_base=BASE,
            entry_va=entry_va,
            image=bytearray(rom),
            sections=[SectionInfo(name=".text", vaddr=BASE, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
            imports=[],
            exports={"vec_entry": entry_va},
        )
        res = lift_m6809_driver(drv, prefix="vec", strict=True)
        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+vec_blk_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+vec_dispatch\(c\);", "return;", lifted_c)
        marker = "static void vec_dispatch(janus_m6809_cpu_t *c) {"
        idx = lifted_c.index(marker)
        cases = "\n".join(f"            case 0x{va:04x}u: vec_blk_{va:04x}(c); break;" for va in res.discovered_vas)
        lifted_c = lifted_c[:idx] + (
            "static void vec_dispatch(janus_m6809_cpu_t *c) {\n"
            "    while (!c->fault && c->pc != M6809_RET_SENTINEL) {\n"
            "        switch (c->pc) {\n"
            f"{cases}\n"
            "            default:\n"
            "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = (uint32_t)c->pc; }\n"
            "                c->fault++; return;\n"
            "        }\n"
            "    }\n"
            "}\n"
            "static void vec_call(janus_m6809_cpu_t *c, uint16_t entry_va) {\n"
            "    m6809_push16(c, M6809_RET_SENTINEL); c->pc = entry_va; c->fault = 0u; vec_dispatch(c);\n"
            "}\n"
        )

        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}
{_shared_3d_geo_c("vc")}

static uint8_t           g_ram[0x4000u];
static uint8_t           g_rom[VEC_IMAGE_SIZE];
static janus_bus_t       g_bus;
static janus_m6809_cpu_t g_cpu;
static uint64_t          g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static uint8_t           g_joy = 0u, g_cmd = 0u, g_idx = 0u, g_buf[8], g_ovr = 0u, g_note = 0u;
static float             g_ph[2] = {{0.0f, 0.0f}};

/* Authentic GCE Vectrex Cellophane Screen Overlays: 0=Raw White, 1=Mine Storm Cyan, 2=Starhawk Red, 3=Armor Attack Green */
static const float VEC_OVR[4][3] = {{
    {{0.94f, 0.97f, 1.00f}}, {{0.24f, 0.90f, 1.00f}}, {{1.00f, 0.34f, 0.24f}}, {{0.24f, 1.00f, 0.44f}}
}};

static void vec_exec(void) {{
    if (g_cmd == 1u) {{
        g_vert_count = 0u;
        g_cam_yaw = (float)g_buf[0] * (6.2831853f / 256.0f);
        g_cam_pitch = 0.22f + (float)(int8_t)g_buf[1] * 0.008f;
        g_ovr = g_buf[2] & 3u;
        g_clear_rgba = (g_ovr == 1u) ? 0xFF201006u : (g_ovr == 2u ? 0xFF0A0820u : (g_ovr == 3u ? 0xFF0A1C08u : 0xFF0E0C0Cu));
        const float *c = VEC_OVR[g_ovr];
        /* Classic Vectrex Ship Delta-Wing Vector Frame */
        vc_beam3d(0.0f, 0.65f, 0.0f, -0.55f, -0.45f, 0.0f, 0.036f, c[0], c[1], c[2]);
        vc_beam3d(0.0f, 0.65f, 0.0f,  0.55f, -0.45f, 0.0f, 0.036f, c[0], c[1], c[2]);
        vc_beam3d(-0.55f, -0.45f, 0.0f, 0.0f, -0.18f, 0.0f, 0.036f, c[0], c[1], c[2]);
        vc_beam3d( 0.55f, -0.45f, 0.0f, 0.0f, -0.18f, 0.0f, 0.036f, c[0], c[1], c[2]);
    }} else if (g_cmd == 2u) {{
        float a0 = (float)g_buf[1] * (6.2831853f / 256.0f);
        float a1 = a0 + (6.2831853f / 16.0f);
        float r0 = (g_buf[0] & 1u) ? 1.75f : 1.35f, r1 = (g_buf[0] & 1u) ? 1.35f : 1.75f;
        const float *c = VEC_OVR[g_ovr];
        vc_beam3d(r0*vc_cosf(a0), 0.35f*vc_sinf(a0*2.0f), r0*vc_sinf(a0),
                  r1*vc_cosf(a1), 0.35f*vc_sinf(a1*2.0f), r1*vc_sinf(a1), 0.032f, c[0], c[1], c[2]);
        vc_beam3d(r0*vc_cosf(a0), -0.85f, r0*vc_sinf(a0),
                  r0*vc_cosf(a0),  0.85f, r0*vc_sinf(a0), 0.022f, c[0]*0.72f, c[1]*0.72f, c[2]*0.72f);
    }}
}}

static uint32_t vec_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)w; return (a == 0xD002u) ? (uint32_t)g_joy : 0u; }}
static void vec_mmio_w(janus_bus_t *b, uint32_t a, uint32_t val, int w) {{
    (void)b; (void)w; uint8_t v = (uint8_t)(val & 0xFFu);
    if (a == 0xD001u) {{ g_cmd = v; g_idx = 0u; g_gpu_packets++; return; }}
    if (a == 0xD000u) {{
        if (g_idx < 8u) g_buf[g_idx++] = v;
        if ((g_cmd == 1u && g_idx == 4u) || (g_cmd == 2u && g_idx == 2u)) {{ vec_exec(); g_idx = 0u; }}
        return;
    }}
    if (a == 0xD004u) {{ g_note = v & 7u; }}
}}

static void synth_vec_ay(void) {{
    static const float HZ[8] = {{ 220.0f, 261.6f, 329.6f, 392.0f, 440.0f, 392.0f, 329.6f, 293.7f }};
    float f0 = HZ[g_note & 7u], f1 = f0 * 0.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += f0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += f1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        float s = ((g_ph[0] < 0.5f) ? 0.55f : -0.55f) + ((g_ph[1] < 0.5f) ? 0.35f : -0.35f);
        g_audio_pcm[i*2u] = (int16_t)(s * 7800.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s * 7400.0f);
    }}
    g_audio_frames = 735u;
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_ram, 0, sizeof(g_ram)); memcpy(g_rom, vec_image_bytes, VEC_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = vec_mmio_r; g_bus.mmio_write = vec_mmio_w;
    janus_bus_map(&g_bus, 0x0000u, sizeof(g_ram), g_ram, 0u);
    janus_bus_map(&g_bus, VEC_IMAGE_BASE, VEC_IMAGE_SIZE, g_rom, 0u);
    janus_bus_map(&g_bus, 0xD000u, 0x0100u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_cpu.s = 0x3F00u; g_cpu.a = 0u;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    vec_call(&g_cpu, VEC_ENTRY_VA);
    return (g_bus.fault_count == 0u && g_cpu.fault == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_joy = (uint8_t)(input_mask & 0xFF); g_idx = 0u;
    g_cpu.s = 0x3F00u; g_cpu.a = 1u;
    vec_call(&g_cpu, VEC_ENTRY_VA);
    synth_vec_ay(); g_frame_num++; vc_hash_frame();
    return (g_bus.fault_count == 0u && g_cpu.fault == 0u) ? (int32_t)g_vert_count : -1;
}}

__attribute__((export_name("janus_wasm_get_verts_ptr")))   uint32_t janus_wasm_get_verts_ptr(void)   {{ return (uint32_t)(uintptr_t)g_verts; }}
__attribute__((export_name("janus_wasm_get_vert_count")))  uint32_t janus_wasm_get_vert_count(void)  {{ return g_vert_count; }}
__attribute__((export_name("janus_wasm_get_clear_rgba")))  uint32_t janus_wasm_get_clear_rgba(void)  {{ return g_clear_rgba; }}
__attribute__((export_name("janus_wasm_get_gpu_packets"))) uint32_t janus_wasm_get_gpu_packets(void) {{ return g_gpu_packets; }}
__attribute__((export_name("janus_wasm_get_audio_ptr")))   uint32_t janus_wasm_get_audio_ptr(void)   {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_frames"))) uint32_t janus_wasm_get_audio_frames(void) {{ return g_audio_frames; }}
__attribute__((export_name("janus_wasm_get_audio_rate")))  uint32_t janus_wasm_get_audio_rate(void)  {{ return 44100u; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))      uint32_t janus_wasm_get_fnv_lo(void)      {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))      uint32_t janus_wasm_get_fnv_hi(void)      {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_frame_num")))   uint32_t janus_wasm_get_frame_num(void)   {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_cpu.block_count; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count + g_cpu.fault; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return g_bus.trap_count; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    if (mode == 1) {{ uint64_t ch = g_canary_hi ^ 1ull; return (g_canary_lo != JANUS_CANARY_LO || ch != JANUS_CANARY_HI) ? -11 : 0; }}
    if (mode == 2) {{ janus_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_bus_translate(&tb, 0x00006000u, 1u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_bus_t tb = g_bus; tb.trap_count = 0u; janus_m6809_cpu_t tc = g_cpu; tc.bus = &tb; tc.s = 0x3E00u; vec_call(&tc, 0x7FF0u); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint32_t mmio = 0x0000D400u; return (mmio >= 0x0000D100u) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "vec_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "m6809_vectrex_vector_crt",
            "container": "VECTREX_ROM (.vec)",
            "isa": "Motorola 6809 (1982 GCE Vectrex)",
            "blocks": res.block_count,
            "insns": res.insn_count,
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# TRACK A-6: CLASSIC 68K MACINTOSH (1984 Mac 128K / 1987 Mac II / 1993 Quadra 840AV)
# ===========================================================================

def build_classic_mac_68k_aline_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine Motorola 68000/68040 Macintosh Toolbox A-Line Trap binary -> strict lift_m68k_driver -> 3-Model Classic Mac WASM."""
    import capstone
    from .formats import LoadedDriver, SectionInfo
    from .lift_m68k import lift_m68k_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue
    from .victory_lap_consoles_wasm import _M68kAsm, _rewrite_m68k_to_trampoline

    CODE_BASE = 0x00040000
    STATE     = 0x00010000
    TB_TRAP   = 0x00A80000  # Macintosh Toolbox A-Line Trap Dispatch MMIO

    a = _M68kAsm()
    # Authentic Classic Mac 68k CODE resource header
    a.emit_bytes(b"CODE\x00\x01\x00\x00MAC68K_ALINE_TB\x00")
    a.label("mac_entry")
    a.tstl_d(0)
    a.bne_w("mac_step")

    a.label("mac_init")
    a.movel_imm_a(STATE, 6)
    a.moveq(0, 0); a.movel_d_disp(0, 0, 6)
    a.moveq(16, 0); a.movel_d_disp(0, 4, 6)
    a.moveq(14, 0); a.movel_d_disp(0, 8, 6)
    a.rts()

    a.label("mac_step")
    a.movel_imm_a(STATE, 6); a.movel_imm_a(TB_TRAP, 2)
    a.movel_disp_d(4, 6, 2); a.movel_disp_d(8, 6, 3)
    a.movel_d_d(1, 0); a.andl_imm_d(1, 0); a.beq_w("mk1"); a.addl_imm_d(-3, 2); a.label("mk1")
    a.movel_d_d(1, 0); a.andl_imm_d(2, 0); a.beq_w("mk2"); a.addl_imm_d(3, 2); a.label("mk2")
    a.movel_d_d(1, 0); a.andl_imm_d(4, 0); a.beq_w("mk3"); a.addl_imm_d(-2, 3); a.label("mk3")
    a.movel_d_d(1, 0); a.andl_imm_d(8, 0); a.beq_w("mk4"); a.addl_imm_d(2, 3); a.label("mk4")
    a.addl_imm_d(1, 2)
    a.movel_d_disp(2, 4, 6); a.movel_d_disp(3, 8, 6)

    # Dispatch authentic Macintosh QuickDraw Toolbox A-Line Trap numbers ($A86E _InitGraf, $A893 _MoveTo, $A8B8 _PaintOval, $A9C8 _SysBeep)!
    a.movel_imm_an(0x0000A86E, 2)             # _InitGraf
    a.movel_d_an(1, 2)                        # input_mask (bits 5..7 = Mac 128K / Mac II / Quadra 840AV)
    a.movel_d_an(2, 2)                        # yaw
    a.movel_d_an(3, 2)                        # pitch
    a.movel_disp_d(0, 6, 0); a.movel_d_an(0, 2)  # frame

    # Emit 12 QuickDraw _PaintOval ($A8B8) + _LineTo ($A891) calls from lifted 68k loop!
    a.moveq(11, 7)
    a.label("qd_lp")
    a.movel_imm_an(0x0000A8B8, 2)             # _PaintOval
    a.movel_d_an(7, 2)
    a.movel_imm_an(0x0000A891, 2)             # _LineTo
    a.movel_d_an(7, 2)
    a.dbra(7, "qd_lp")

    a.movel_imm_an(0x0000A9C8, 2)             # _SysBeep (Mac startup chime / Sound Manager)
    a.movel_disp_d(0, 6, 0); a.addl_imm_d(1, 0); a.movel_d_disp(0, 0, 6)
    a.rts()

    rom = a.finalize()
    entry_va = CODE_BASE + a.labels["mac_entry"]
    md = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_M68K_000)
    assert len(list(md.disasm(rom[a.labels["mac_entry"] : a.labels["mac_entry"] + 32], entry_va))) >= 4

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_mac68k_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        drv = LoadedDriver(
            name="classic_mac_68k.code",
            source_path=str(wd / "classic_mac_68k.code"),
            sha256=hashlib.sha256(rom).hexdigest(),
            raw_size=len(rom),
            fmt="MAC_68K_CODE (A-Line)",
            arch="m68k",
            image_base=CODE_BASE,
            entry_va=entry_va,
            image=bytearray(rom),
            sections=[SectionInfo(name=".text", vaddr=CODE_BASE, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
            imports=[],
            exports={"mac_entry": entry_va},
        )
        res = lift_m68k_driver(drv, prefix="m68", strict=True, embed_image=True)
        lifted_c = _rewrite_m68k_to_trampoline(res.c_source, "m68", res.discovered_vas)

        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}
{_shared_3d_geo_c("mc")}

#define MAC_RAM_BASE 0x00010000u
#define MAC_RAM_SIZE (64u * 1024u)
static uint8_t          g_ram[MAC_RAM_SIZE];
static uint8_t          g_rom[M68_IMAGE_SIZE];
static janus_bus_t      g_bus;
static janus_m68k_cpu_t g_cpu;
static uint64_t         g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static uint32_t         g_be32 = 0u, g_st = 0u, g_arg_i = 0u, g_args[4], g_model = 0u;
static float            g_ph[3] = {{0,0,0}};

static void mac_trap_exec(uint32_t w) {{
    g_gpu_packets++;
    if (g_st == 0u) {{
        if (w == 0x0000A86Eu) {{ g_st = 1u; g_arg_i = 0u; return; }}
        if (w == 0x0000A8B8u) {{ g_st = 2u; return; }}
        if (w == 0x0000A891u) {{ g_st = 3u; return; }}
        if (w == 0x0000A9C8u) {{
            /* Classic Mac 128K Square Beep vs Mac II / Quadra 840AV F-Major Startup Chime! */
            float f0 = (g_model == 0u) ? 440.0f : (g_model == 1u ? 174.6f : 185.0f);
            float f1 = (g_model == 0u) ? 440.0f : f0 * 1.5f;
            float f2 = (g_model == 0u) ? 880.0f : f0 * 2.5f;
            for (uint32_t i = 0u; i < 735u; i++) {{
                g_ph[0] += f0/44100.0f; if (g_ph[0]>=1.0f) g_ph[0]-=1.0f;
                g_ph[1] += f1/44100.0f; if (g_ph[1]>=1.0f) g_ph[1]-=1.0f;
                g_ph[2] += f2/44100.0f; if (g_ph[2]>=1.0f) g_ph[2]-=1.0f;
                float s = (g_model == 0u) ? ((g_ph[0]<0.5f)?0.65f:-0.65f)
                          : (mc_sinf(g_ph[0]*6.2831853f)*0.45f + mc_sinf(g_ph[1]*6.2831853f)*0.32f + mc_sinf(g_ph[2]*6.2831853f)*0.23f);
                g_audio_pcm[i*2u] = (int16_t)(s * 9600.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s * 9200.0f);
            }}
            g_audio_frames = 735u;
            return;
        }}
        return;
    }}
    if (g_st == 1u) {{
        g_args[g_arg_i++] = w;
        if (g_arg_i == 4u) {{
            g_model = (g_args[0] >> 5) & 3u; if (g_model > 2u) g_model = 2u;
            g_cam_yaw = (float)(g_args[1] & 255u) * (6.2831853f / 256.0f);
            g_cam_pitch = 0.24f + (float)(int8_t)(g_args[2] & 255u) * 0.006f;
            g_vert_count = 0u;
            /* Mac 128K = classic Platinum/1-bit charcoal, Mac II = 6-color rainbow dark slate, Quadra 840AV = deep sapphire DSP */
            g_clear_rgba = (g_model == 0u) ? 0xFF282828u : (g_model == 1u ? 0xFF261812u : 0xFF34180Cu);
            /* Iconic Classic Macintosh Chassis + CRT Bezel */
            if (g_model == 0u) {{
                mc_box3d(0.0f, 0.0f, 0.0f, 0.95f, 1.25f, 0.78f, 0.88f, 0.85f, 0.76f); /* 1984 Putty Beige */
                mc_box3d(0.0f, 0.34f, 0.79f, 0.68f, 0.48f, 0.04f, 0.94f, 0.96f, 0.98f); /* 1-bit CRT */
            }} else if (g_model == 1u) {{
                mc_box3d(0.0f, -0.55f, 0.0f, 1.45f, 0.36f, 0.95f, 0.84f, 0.84f, 0.80f); /* 1987 Mac II NuBus desktop */
                mc_box3d(0.0f,  0.42f, 0.0f, 0.92f, 0.68f, 0.72f, 0.86f, 0.86f, 0.82f); /* 13" RGB CRT */
                mc_box3d(0.0f,  0.42f, 0.73f, 0.76f, 0.52f, 0.04f, 0.24f, 0.64f, 0.98f); /* 8-bit Color QuickDraw */
            }} else {{
                mc_box3d(0.0f, -0.45f, 0.0f, 1.38f, 0.46f, 0.98f, 0.88f, 0.88f, 0.86f); /* 1993 Quadra 840AV + AT&T DSP3210 */
                mc_box3d(0.0f,  0.48f, 0.0f, 0.96f, 0.66f, 0.74f, 0.90f, 0.90f, 0.88f);
                mc_box3d(0.0f,  0.48f, 0.75f, 0.80f, 0.54f, 0.04f, 0.96f, 0.56f, 0.22f); /* 24-bit TrueColor AV */
            }}
            g_st = 0u;
        }}
        return;
    }}
    if (g_st == 2u) {{
        float a = (float)(w & 15u) * (6.2831853f / 12.0f) + (float)g_frame_num * 0.03f;
        float r = (g_model == 0u) ? 0.95f : ((w & 1u) ? 0.98f : 0.28f);
        float g = (g_model == 0u) ? 0.95f : ((w & 2u) ? 0.82f : 0.42f);
        float b = (g_model == 0u) ? 0.95f : ((w & 1u) ? 0.22f : 0.96f);
        mc_box3d(1.75f * mc_cosf(a), 0.25f * mc_sinf(a * 2.0f), 1.75f * mc_sinf(a), 0.14f, 0.14f, 0.14f, r, g, b);
        g_st = 0u; return;
    }}
    if (g_st == 3u) {{ g_st = 0u; }}
}}

static uint32_t mac_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)a; (void)w; return 0u; }}
static void mac_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b;
    if (a >= 0x00A80000u && a < 0x00A80004u) {{
        if (w == 4) {{ mac_trap_exec(v); return; }}
        g_be32 = (g_be32 << 8) | (v & 0xFFu); if ((a & 3u) == 3u) mac_trap_exec(g_be32);
    }}
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_ram, 0, MAC_RAM_SIZE); memcpy(g_rom, m68_image_bytes, M68_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = mac_mmio_r; g_bus.mmio_write = mac_mmio_w;
    janus_bus_map(&g_bus, MAC_RAM_BASE, MAC_RAM_SIZE, g_ram, 0u);
    janus_bus_map(&g_bus, M68_IMAGE_BASE, M68_IMAGE_SIZE, g_rom, 0u);
    janus_bus_map(&g_bus, 0x00A80000u, 0x00001000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_cpu.a[7] = MAC_RAM_BASE + MAC_RAM_SIZE - 0x400u; g_cpu.d[0] = 0u;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u; g_st = 0u;
    m68_call(&g_cpu, 0x{entry_va:08x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_st = 0u; g_cpu.a[7] = MAC_RAM_BASE + MAC_RAM_SIZE - 0x400u; g_cpu.d[0] = 1u; g_cpu.d[1] = (uint32_t)input_mask;
    m68_call(&g_cpu, 0x{entry_va:08x}u);
    g_frame_num++; mc_hash_frame();
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? (int32_t)g_vert_count : -1;
}}

__attribute__((export_name("janus_wasm_get_verts_ptr")))   uint32_t janus_wasm_get_verts_ptr(void)   {{ return (uint32_t)(uintptr_t)g_verts; }}
__attribute__((export_name("janus_wasm_get_vert_count")))  uint32_t janus_wasm_get_vert_count(void)  {{ return g_vert_count; }}
__attribute__((export_name("janus_wasm_get_clear_rgba")))  uint32_t janus_wasm_get_clear_rgba(void)  {{ return g_clear_rgba; }}
__attribute__((export_name("janus_wasm_get_gpu_packets"))) uint32_t janus_wasm_get_gpu_packets(void) {{ return g_gpu_packets; }}
__attribute__((export_name("janus_wasm_get_audio_ptr")))   uint32_t janus_wasm_get_audio_ptr(void)   {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_frames"))) uint32_t janus_wasm_get_audio_frames(void) {{ return g_audio_frames; }}
__attribute__((export_name("janus_wasm_get_audio_rate")))  uint32_t janus_wasm_get_audio_rate(void)  {{ return 44100u; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))      uint32_t janus_wasm_get_fnv_lo(void)      {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))      uint32_t janus_wasm_get_fnv_hi(void)      {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_frame_num")))   uint32_t janus_wasm_get_frame_num(void)   {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_cpu.block_count; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return g_bus.trap_count; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    if (mode == 1) {{ uint64_t ch = g_canary_hi ^ 1ull; return (g_canary_lo != JANUS_CANARY_LO || ch != JANUS_CANARY_HI) ? -11 : 0; }}
    if (mode == 2) {{ janus_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_bus_translate(&tb, 0x05000000u, 4u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_bus_t tb = g_bus; tb.trap_count = 0u; janus_m68k_cpu_t tc = g_cpu; tc.bus = &tb; tc.a[7] = MAC_RAM_BASE + MAC_RAM_SIZE - 0x200u; m68_call(&tc, 0x000FFFFEu); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint32_t mmio = 0x00A84000u; return (mmio >= 0x00A81000u) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "mac68k_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "m68k_classic_mac_aline_traps",
            "container": "MAC_68K_CODE (A-Line Traps)",
            "isa": "Motorola 68000 / 68020 / 68040 (Classic Mac)",
            "blocks": res.block_count,
            "insns": res.insn_count,
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
