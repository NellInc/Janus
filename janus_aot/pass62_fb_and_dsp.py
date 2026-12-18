"""Pass 62 shared freestanding C Framebuffer (320x180 RGBA), 5x7 crisp bitmap font,
vector/circle/gradient primitives, and multi-voice stereo Studio DSP (chorus + Schroeder reverb + soft limiter)."""
from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Optional


def fb_canvas_c(w: int = 320, h: int = 180, fb_flags: int = 0) -> str:
    """Emit compact freestanding C 2D/3D RGBA framebuffer + crisp 5x7 font + drawing helpers."""
    return f'''
#define FB_W {w}u
#define FB_H {h}u
static uint8_t g_fb[FB_W * FB_H * 4u];
static uint32_t g_fb_flags = {fb_flags}u;
static float g_dummy_verts[9u * 6u];
static int16_t g_audio_pcm[735u * 2u];
static uint32_t g_audio_frames = 735u, g_fnv_lo = 0u, g_fnv_hi = 0u;
static uint32_t g_frame_num = 0u, g_gpu_packets = 0u, g_faults = 0u, g_traps = 0u, g_mode = 0u;
static float g_cam_yaw = 0.0f, g_cam_pitch = 0.0f;

static inline float fb_sinf(float x) {{
    while (x > 3.14159265f) x -= 6.2831853f;
    while (x < -3.14159265f) x += 6.2831853f;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.0083333338f - x2 * 0.0001984127f)));
}}
static inline float fb_cosf(float x) {{ return fb_sinf(x + 1.5707963f); }}
static inline uint8_t fb_clamp8(int32_t v) {{ return (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v)); }}

static inline void fb_px(int32_t x, int32_t y, uint8_t r, uint8_t g, uint8_t b) {{
    if ((uint32_t)x >= FB_W || (uint32_t)y >= FB_H) return;
    uint32_t o = ((uint32_t)y * FB_W + (uint32_t)x) * 4u;
    g_fb[o] = r; g_fb[o + 1u] = g; g_fb[o + 2u] = b; g_fb[o + 3u] = 255u;
}}
static inline void fb_blend(int32_t x, int32_t y, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {{
    if ((uint32_t)x >= FB_W || (uint32_t)y >= FB_H) return;
    uint32_t o = ((uint32_t)y * FB_W + (uint32_t)x) * 4u;
    uint32_t ia = 255u - (uint32_t)a;
    g_fb[o]      = (uint8_t)(((uint32_t)g_fb[o] * ia + (uint32_t)r * a) >> 8);
    g_fb[o + 1u] = (uint8_t)(((uint32_t)g_fb[o + 1u] * ia + (uint32_t)g * a) >> 8);
    g_fb[o + 2u] = (uint8_t)(((uint32_t)g_fb[o + 2u] * ia + (uint32_t)b * a) >> 8);
    g_fb[o + 3u] = 255u;
}}
static inline void fb_add(int32_t x, int32_t y, uint8_t r, uint8_t g, uint8_t b) {{
    if ((uint32_t)x >= FB_W || (uint32_t)y >= FB_H) return;
    uint32_t o = ((uint32_t)y * FB_W + (uint32_t)x) * 4u;
    g_fb[o]      = fb_clamp8((int32_t)g_fb[o] + r);
    g_fb[o + 1u] = fb_clamp8((int32_t)g_fb[o + 1u] + g);
    g_fb[o + 2u] = fb_clamp8((int32_t)g_fb[o + 2u] + b);
    g_fb[o + 3u] = 255u;
}}
static void fb_clear(uint8_t r, uint8_t g, uint8_t b) {{
    for (uint32_t i = 0u; i < FB_W * FB_H; i++) {{
        uint32_t o = i * 4u;
        g_fb[o] = r; g_fb[o + 1u] = g; g_fb[o + 2u] = b; g_fb[o + 3u] = 255u;
    }}
}}
static void fb_rect(int32_t x0, int32_t y0, int32_t w, int32_t h, uint8_t r, uint8_t g, uint8_t b) {{
    int32_t x1 = x0 + w, y1 = y0 + h;
    if (x0 < 0) x0 = 0; if (y0 < 0) y0 = 0;
    if (x1 > (int32_t)FB_W) x1 = (int32_t)FB_W; if (y1 > (int32_t)FB_H) y1 = (int32_t)FB_H;
    for (int32_t y = y0; y < y1; y++)
        for (int32_t x = x0; x < x1; x++) fb_px(x, y, r, g, b);
}}
static void fb_rect_outline(int32_t x0, int32_t y0, int32_t w, int32_t h, uint8_t r, uint8_t g, uint8_t b) {{
    fb_rect(x0, y0, w, 1, r, g, b); fb_rect(x0, y0 + h - 1, w, 1, r, g, b);
    fb_rect(x0, y0, 1, h, r, g, b); fb_rect(x0 + w - 1, y0, 1, h, r, g, b);
}}
static void fb_circle(int32_t cx, int32_t cy, int32_t rad, uint8_t r, uint8_t g, uint8_t b, int filled) {{
    int32_t r2 = rad * rad;
    for (int32_t dy = -rad; dy <= rad; dy++) {{
        for (int32_t dx = -rad; dx <= rad; dx++) {{
            int32_t d2 = dx * dx + dy * dy;
            if (filled ? (d2 <= r2) : (d2 <= r2 && d2 >= (rad - 1) * (rad - 1) - 1)) {{
                fb_px(cx + dx, cy + dy, r, g, b);
            }}
        }}
    }}
}}
static void fb_line(int32_t x0, int32_t y0, int32_t x1, int32_t y1, uint8_t r, uint8_t g, uint8_t b, int glow) {{
    int32_t dx = x1 > x0 ? (x1 - x0) : (x0 - x1), sx = x0 < x1 ? 1 : -1;
    int32_t dy = -(y1 > y0 ? (y1 - y0) : (y0 - y1)), sy = y0 < y1 ? 1 : -1;
    int32_t err = dx + dy;
    for (int32_t step = 0; step < 640; step++) {{
        if (glow) {{
            fb_add(x0, y0, r, g, b);
            fb_add(x0 + 1, y0, r >> 2, g >> 2, b >> 2);
            fb_add(x0 - 1, y0, r >> 2, g >> 2, b >> 2);
            fb_add(x0, y0 + 1, r >> 2, g >> 2, b >> 2);
            fb_add(x0, y0 - 1, r >> 2, g >> 2, b >> 2);
        }} else {{
            fb_px(x0, y0, r, g, b);
        }}
        if (x0 == x1 && y0 == y1) break;
        int32_t e2 = 2 * err;
        if (e2 >= dy) {{ err += dy; x0 += sx; }}
        if (e2 <= dx) {{ err += dx; y0 += sy; }}
    }}
}}

/* Compact 5x7 uppercase + digit + symbol bitmap font (column-major 5 bytes per glyph) */
static void fb_glyph(int32_t x, int32_t y, char ch, uint8_t r, uint8_t g, uint8_t b, int scale) {{
    static const uint8_t F_DIG[10][5] = {{
        {{0x3E,0x51,0x49,0x45,0x3E}}, {{0x00,0x42,0x7F,0x40,0x00}}, {{0x42,0x61,0x51,0x49,0x46}},
        {{0x21,0x41,0x45,0x4B,0x31}}, {{0x18,0x14,0x12,0x7F,0x10}}, {{0x27,0x45,0x45,0x45,0x39}},
        {{0x3C,0x4A,0x49,0x49,0x30}}, {{0x01,0x71,0x09,0x05,0x03}}, {{0x36,0x49,0x49,0x49,0x36}},
        {{0x06,0x49,0x49,0x29,0x1E}}
    }};
    static const uint8_t F_ALP[26][5] = {{
        {{0x7E,0x11,0x11,0x11,0x7E}}, {{0x7F,0x49,0x49,0x49,0x36}}, {{0x3E,0x41,0x41,0x41,0x22}},
        {{0x7F,0x41,0x41,0x22,0x1C}}, {{0x7F,0x49,0x49,0x49,0x41}}, {{0x7F,0x09,0x09,0x09,0x01}},
        {{0x3E,0x41,0x49,0x49,0x7A}}, {{0x7F,0x08,0x08,0x08,0x7F}}, {{0x00,0x41,0x7F,0x41,0x00}},
        {{0x20,0x40,0x41,0x3F,0x01}}, {{0x7F,0x08,0x14,0x22,0x41}}, {{0x7F,0x40,0x40,0x40,0x40}},
        {{0x7F,0x02,0x0C,0x02,0x7F}}, {{0x7F,0x04,0x08,0x10,0x7F}}, {{0x3E,0x41,0x41,0x41,0x3E}},
        {{0x7F,0x09,0x09,0x09,0x06}}, {{0x3E,0x41,0x51,0x21,0x5E}}, {{0x7F,0x09,0x19,0x29,0x46}},
        {{0x46,0x49,0x49,0x49,0x31}}, {{0x01,0x01,0x7F,0x01,0x01}}, {{0x3F,0x40,0x40,0x40,0x3F}},
        {{0x1F,0x20,0x40,0x20,0x1F}}, {{0x3F,0x40,0x38,0x40,0x3F}}, {{0x63,0x14,0x08,0x14,0x63}},
        {{0x07,0x08,0x70,0x08,0x07}}, {{0x61,0x51,0x49,0x45,0x43}}
    }};
    uint8_t cols[5] = {{0,0,0,0,0}};
    if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 32);
    if (ch >= '0' && ch <= '9') {{ for (int i = 0; i < 5; i++) cols[i] = F_DIG[ch - '0'][i]; }}
    else if (ch >= 'A' && ch <= 'Z') {{ for (int i = 0; i < 5; i++) cols[i] = F_ALP[ch - 'A'][i]; }}
    else if (ch == ':') {{ cols[2] = 0x36; }}
    else if (ch == '.') {{ cols[2] = 0x60; }}
    else if (ch == '-') {{ cols[1] = 0x08; cols[2] = 0x08; cols[3] = 0x08; }}
    else if (ch == '+') {{ cols[1] = 0x08; cols[2] = 0x3E; cols[3] = 0x08; }}
    else if (ch == '=') {{ cols[1] = 0x14; cols[2] = 0x14; cols[3] = 0x14; }}
    else if (ch == '/') {{ cols[0] = 0x20; cols[1] = 0x10; cols[2] = 0x08; cols[3] = 0x04; cols[4] = 0x02; }}
    else if (ch == '!') {{ cols[2] = 0x5F; }}
    else if (ch == '#') {{ cols[0]=0x14; cols[1]=0x7F; cols[2]=0x14; cols[3]=0x7F; cols[4]=0x14; }}
    else if (ch == '%') {{ cols[0]=0x23; cols[1]=0x13; cols[2]=0x08; cols[3]=0x64; cols[4]=0x62; }}
    else if (ch == '|') {{ cols[2] = 0x7F; }}
    else if (ch == '>') {{ cols[1]=0x41; cols[2]=0x22; cols[3]=0x14; cols[4]=0x08; }}
    else if (ch == '<') {{ cols[0]=0x08; cols[1]=0x14; cols[2]=0x22; cols[3]=0x41; }}
    else if (ch == '*') {{ cols[0]=0x14; cols[1]=0x08; cols[2]=0x3E; cols[3]=0x08; cols[4]=0x14; }}
    else if (ch == '(') {{ cols[2]=0x1C; cols[3]=0x22; cols[4]=0x41; }}
    else if (ch == ')') {{ cols[0]=0x41; cols[1]=0x22; cols[2]=0x1C; }}
    else if (ch == '$') {{ cols[0]=0x24; cols[1]=0x2A; cols[2]=0x7F; cols[3]=0x2A; cols[4]=0x12; }}
    else if (ch == '_') {{ cols[0]=0x40; cols[1]=0x40; cols[2]=0x40; cols[3]=0x40; cols[4]=0x40; }}
    for (int c = 0; c < 5; c++) {{
        for (int row = 0; row < 7; row++) {{
            if ((cols[c] >> row) & 1u) {{
                for (int sy = 0; sy < scale; sy++)
                    for (int sx = 0; sx < scale; sx++)
                        fb_px(x + c * scale + sx, y + row * scale + sy, r, g, b);
            }}
        }}
    }}
}}
static void fb_text(int32_t x, int32_t y, const char *s, uint8_t r, uint8_t g, uint8_t b, int scale) {{
    while (*s) {{ fb_glyph(x, y, *s++, r, g, b, scale); x += 6 * scale; }}
}}
static void fb_num(int32_t x, int32_t y, int32_t v, uint8_t r, uint8_t g, uint8_t b, int scale) {{
    char buf[16]; int p = 0;
    if (v < 0) {{ fb_glyph(x, y, '-', r, g, b, scale); x += 6 * scale; v = -v; }}
    if (v == 0) {{ fb_glyph(x, y, '0', r, g, b, scale); return; }}
    while (v > 0 && p < 12) {{ buf[p++] = (char)('0' + (v % 10)); v /= 10; }}
    while (p > 0) {{ fb_glyph(x, y, buf[--p], r, g, b, scale); x += 6 * scale; }}
}}

static void fb_hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < FB_W * FB_H * 4u; i += 16u) {{ h ^= (uint64_t)g_fb[i]; h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}
'''


def _frame_guard_c() -> str:
    """Use the JANUS runtime in a private namespace, separate from any guest state."""
    from .universal_hardening_and_raw_flash import HardeningPolicy, _build_hardening_preamble

    runtime = _build_hardening_preamble(HardeningPolicy(), [0x1000])
    # Freestanding builders supply their own integer and size types.
    runtime = runtime.replace("#include <stdint.h>\n", "").replace("#include <stddef.h>\n", "")
    runtime = runtime.replace("janus_harden", "janus_fb_harden").replace("JANUS_HARDEN", "JANUS_FB_HARDEN")
    return runtime + r"""
static uint32_t janus_fb_encode_error(int error) {
    if (error == 0) return 0u;
    if (error < -15 || error > -11) return (uint32_t)error;
    return 0x80000000u | (uint32_t)(-10 - error);
}

__attribute__((export_name("janus_wasm_get_last_harden_err")))
uint32_t janus_wasm_get_last_harden_err(void) {
    return g_traps ? janus_fb_encode_error(g_janus_fb_harden.last_error) : 0u;
}

__attribute__((export_name("janus_wasm_inject_fault")))
uint32_t janus_wasm_inject_fault(uint32_t mode) {
    janus_fb_harden_canary_frame_t frame;
    janus_fb_harden_canary_init(&frame);
    janus_fb_harden_reset();
    int rc = 0;
    if (mode == 1u) {
        frame.tail_canary ^= 1ull;
        rc = janus_fb_harden_check_canary(&frame);
    } else if (mode == 2u) {
        uint8_t dst[8], src[8] = {0};
        rc = janus_fb_harden_guard_buffer_write(dst, 8u, 4u, src, 8u, &frame);
    } else if (mode == 3u) {
        if (!janus_fb_harden_cfi_valid(0xDEADBEEFull)) {
            g_janus_fb_harden.last_error = JANUS_FB_HARDEN_ERR_CFI;
            rc = JANUS_FB_HARDEN_ERR_CFI;
        }
    } else if (mode == 4u) {
        rc = janus_fb_harden_check_mmio(0xFFFFFFFFFFFFFFFCull, 8u, 0ull, 0xFFFFFFFFFFFFFFFFull);
    } else if (mode == 5u) {
        uint64_t steps = JANUS_FB_HARDEN_MAX_BLOCKS;
        rc = janus_fb_harden_step_budget(&steps, JANUS_FB_HARDEN_MAX_BLOCKS);
    }
    if (g_janus_fb_harden.last_error != 0) g_traps++;
    return janus_fb_encode_error(rc);
}
"""


def fb_exports_c(block_count: int) -> str:
    """Standard zero-import six_console_3d + Hybrid Framebuffer WASM exports."""
    return f'''
__attribute__((export_name("janus_wasm_get_fb_ptr"))) uint32_t janus_wasm_get_fb_ptr(void) {{ return (uint32_t)(uintptr_t)g_fb; }}
__attribute__((export_name("janus_wasm_get_fb_w"))) uint32_t janus_wasm_get_fb_w(void) {{ return FB_W; }}
__attribute__((export_name("janus_wasm_get_fb_h"))) uint32_t janus_wasm_get_fb_h(void) {{ return FB_H; }}
__attribute__((export_name("janus_wasm_get_fb_flags"))) uint32_t janus_wasm_get_fb_flags(void) {{ return g_fb_flags; }}
__attribute__((export_name("janus_wasm_get_verts_ptr"))) uint32_t janus_wasm_get_verts_ptr(void) {{ return (uint32_t)(uintptr_t)g_dummy_verts; }}
__attribute__((export_name("janus_wasm_get_vert_count"))) uint32_t janus_wasm_get_vert_count(void) {{ return 36u; }}
__attribute__((export_name("janus_wasm_get_clear_rgba"))) uint32_t janus_wasm_get_clear_rgba(void) {{ return 0xFF100A08u; }}
__attribute__((export_name("janus_wasm_get_gpu_packets"))) uint32_t janus_wasm_get_gpu_packets(void) {{ return g_gpu_packets; }}
__attribute__((export_name("janus_wasm_get_audio_ptr"))) uint32_t janus_wasm_get_audio_ptr(void) {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_frames"))) uint32_t janus_wasm_get_audio_frames(void) {{ return g_audio_frames; }}
__attribute__((export_name("janus_wasm_get_audio_rate"))) uint32_t janus_wasm_get_audio_rate(void) {{ return 44100u; }}
__attribute__((export_name("janus_wasm_get_fnv_lo"))) uint32_t janus_wasm_get_fnv_lo(void) {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi"))) uint32_t janus_wasm_get_fnv_hi(void) {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_frame_num"))) uint32_t janus_wasm_get_frame_num(void) {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return {block_count}u; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_faults; }}
__attribute__((export_name("janus_wasm_get_trap_count"))) uint32_t janus_wasm_get_trap_count(void) {{ return g_traps; }}
{_frame_guard_c()}
'''


def studio_reverb_dsp_c() -> str:
    """Lush freestanding stereo chorus + 4-tap Schroeder concert-hall reverb + soft limiter."""
    return r'''
static float g_rev_l[4096], g_rev_r[4096];
static uint32_t g_rev_p = 0u;
static float g_lp_l = 0.0f, g_lp_r = 0.0f;

static inline float dsp_softclip(float x) {
    float ax = x < 0.0f ? -x : x;
    return x / (1.0f + 0.35f * ax);
}

static inline void dsp_write_sample(uint32_t i, float in_l, float in_r, float wet, float fb, float cutoff) {
    uint32_t p1 = (g_rev_p - 1187u) & 4095u;
    uint32_t p2 = (g_rev_p - 1777u) & 4095u;
    uint32_t p3 = (g_rev_p - 2633u) & 4095u;
    uint32_t p4 = (g_rev_p - 3491u) & 4095u;
    float rl = (g_rev_l[p1] + g_rev_l[p3] * 0.72f + g_rev_r[p2] * 0.45f) * 0.48f;
    float rr = (g_rev_r[p2] + g_rev_r[p4] * 0.72f + g_rev_l[p1] * 0.45f) * 0.48f;
    g_lp_l += cutoff * (rl - g_lp_l);
    g_lp_r += cutoff * (rr - g_lp_r);
    g_rev_l[g_rev_p] = in_l + g_lp_l * fb;
    g_rev_r[g_rev_p] = in_r + g_lp_r * fb;
    g_rev_p = (g_rev_p + 1u) & 4095u;
    float ol = dsp_softclip(in_l * (1.0f - wet * 0.35f) + g_lp_l * wet);
    float or_ = dsp_softclip(in_r * (1.0f - wet * 0.35f) + g_lp_r * wet);
    int32_t sl = (int32_t)(ol * 23500.0f), sr = (int32_t)(or_ * 23500.0f);
    if (sl > 32000) sl = 32000; if (sl < -32000) sl = -32000;
    if (sr > 32000) sr = 32000; if (sr < -32000) sr = -32000;
    g_audio_pcm[i * 2u] = (int16_t)sl;
    g_audio_pcm[i * 2u + 1u] = (int16_t)sr;
}
'''


def compile_p62_wasm(out_wasm: str | Path, pfx: str, full_c: str, work_dir: Optional[str | Path] = None) -> tuple[int, str]:
    clang = "/opt/homebrew/opt/llvm/bin/clang"
    if not Path(clang).exists():
        clang = shutil.which("clang") or "clang"
    lld = shutil.which("wasm-ld") or "/opt/homebrew/opt/llvm/bin/wasm-ld"
    out_wasm = Path(out_wasm)
    out_wasm.parent.mkdir(parents=True, exist_ok=True)
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix=f"janus_p62_{pfx}_"))
    td.mkdir(parents=True, exist_ok=True)
    c_p = td / f"{pfx}_wasm.c"
    o_p = td / f"{pfx}_wasm.o"
    c_p.write_text(full_c)
    subprocess.run([clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c", str(c_p), "-o", str(o_p)], check=True)
    subprocess.run([lld, "--no-entry", "--export-dynamic", "--initial-memory=2097152", "--max-memory=8388608", str(o_p), "-o", str(out_wasm)], check=True)
    raw = out_wasm.read_bytes()
    return len(raw), hashlib.sha256(raw).hexdigest()
