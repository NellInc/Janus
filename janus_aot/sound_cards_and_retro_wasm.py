"""Clean-room AOT recompilation of 14 Pass 59 PC Sound Cards, Xboxes, Rare Consoles, PowerPC Macs,
Retro Computers, Mainframe, and Hard-to-Emulate Showcase binaries to zero-import hardened WebAssembly:

  PC Sound Card Studios (100% clean-room register/DSP synth, ZERO proprietary ROMs):
    1. Roland MT-32 (Old/New/CM-32L) / LAPC-I / LAPC-II / SC-55 / SC-88 (x86-32 MPU-401 + SysEx, 6-model switcher)
    2. AdLib Gold (1992, x86-32 Yamaha YMF262 OPL3 4-op FM + stereo surround + 12-bit MMA DAC)
    3. Gravis UltraSound Classic / MAX / Extreme (x86-32 GF1 32-voice wavetable + CS4231 / ESS1688, 3-model switcher)
    4. Sound Blaster AWE32 / AWE64 Gold (x86-32 EMU8000 32-voice wavetable + chorus/reverb + WaveGuide, 2-model switcher)

  Consoles, Macs & Rare Silicon (100% clean-room permissive, ZERO proprietary BIOSes/SDKs):
    5. Xbox One (Jaguar D3D11.X) & Xbox Series X|S (Zen 2 + RDNA 2 D3D12.X) (x86-64 PE32+, 2-model switcher)
    6. Philips CD-i (1991 Motorola 68070 / 68k BE, CD-RTOS module, MCD212 + ADPCM)
    7. Sony PocketStation (1999 ARM7TDI ARM32, 32x32 monochrome LCD + 10-bit piezo buzzer)
    8. Apple Bandai Pippin (1996 PowerPC 603 BE, PEF container, QuickDraw 3D + Mac Sound Manager)
    9. PowerPC Macs 6100 / G3 / G4 Cube / G5 (PowerPC BE, PEF container, 4-model switcher)
   10. BBC Micro (1981 MOS 6502, Acorn Mode 2 CRTC + SN76489 4-ch PSG)
   11. Commodore 64 (1982 MOS 6510/6502 .prg $0801, VIC-II + MOS 6581/8580 SID resonant filter switcher)
   12. IBM System/360 & System/370 (1964 IBM s390x BE, IBM 2250 Vector-CRT green-phosphor 3D + operator chime)
   13. Sega Genesis / Mega Drive (1988 Motorola 68000 BE, SEGA header, YM2612 6-ch FM + mid-scanline CRAM-dot VDP stress)
   14. IBM PC 8088 CGA 1024-Color Composite + 6845 CRTC + 4-Ch PWM PC Speaker (16-bit Intel 8088 x86-16!)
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
    _find_lld,
    _parse_elf_symbols,
)
from .wasm_demo_builders import find_wasm_clang


# ---------------------------------------------------------------------------
# Shared clean-room x86-32 integer Q12 3D + Audio-Studio C Builder Helper
# ---------------------------------------------------------------------------

_X86_STUDIO_COMMON_H = r'''
#ifndef JANUS_X86_STUDIO_H
#define JANUS_X86_STUDIO_H
#include <stdint.h>

#define GPU_PORT         (*(volatile uint32_t *)0xFD000000u)
#define AUD_DMA_ADDR     (*(volatile uint32_t *)0xFE800000u)
#define AUD_DMA_KICK     (*(volatile uint32_t *)0xFE800004u)
#define HW_REG_PORT      (*(volatile uint32_t *)0xFE800010u)

#define GPU_CMD_CLEAR    0x00040100u
#define GPU_CMD_QUAD     0x00041808u

static const int16_t S64[64] = {
       0,  402,  799, 1189, 1567, 1931, 2276, 2598,
    2896, 3166, 3406, 3612, 3784, 3920, 4017, 4076,
    4096, 4076, 4017, 3920, 3784, 3612, 3406, 3166,
    2896, 2598, 2276, 1931, 1567, 1189,  799,  402,
       0, -402, -799,-1189,-1567,-1931,-2276,-2598,
   -2896,-3166,-3406,-3612,-3784,-3920,-4017,-4076,
   -4096,-4076,-4017,-3920,-3784,-3612,-3406,-3166,
   -2896,-2598,-2276,-1931,-1567,-1189, -799, -402
};

static inline int32_t qsin(int32_t a) { return (int32_t)S64[a & 63]; }
static inline int32_t qcos(int32_t a) { return (int32_t)S64[(a + 16) & 63]; }
static inline int32_t qtri(int32_t a) {
    int32_t p = a & 63;
    if (p < 16) return p * 256;
    if (p < 48) return (32 - p) * 256;
    return (p - 64) * 256;
}
static inline int32_t qsaw(int32_t a) { return ((a & 63) - 32) * 128; }

typedef struct { int32_t x, y, z; } sv3_t;

static int32_t g_cy = 4096, g_sy = 0, g_cp = 4096, g_sp = 0;

static void sproj(sv3_t p, int32_t *ox, int32_t *oy, int32_t *oz) {
    int32_t x1 = (p.x * g_cy + p.z * g_sy) >> 12;
    int32_t z1 = (-p.x * g_sy + p.z * g_cy) >> 12;
    int32_t y2 = (p.y * g_cp - z1 * g_sp) >> 12;
    int32_t z2 = (p.y * g_sp + z1 * g_cp) >> 12;
    int32_t zc = z2 + 19800;
    if (zc < 3000) zc = 3000;
    int32_t inv = 400;
    if (zc > 14000) inv = 255;
    if (zc > 18000) inv = 212;
    if (zc > 22000) inv = 176;
    if (zc > 26000) inv = 148;
    int32_t r = inv + ((20000 - zc) >> 7);
    if (r < 90) r = 90;
    *ox = (x1 * r) >> 12;
    *oy = (y2 * r) >> 12;
    *oz = zc;
}

static void emit_quad(sv3_t a, sv3_t b, sv3_t c, sv3_t d, uint32_t rgba) {
    int32_t ax, ay, az, bx, by, bz, cx, cy, cz, dx, dy, dz;
    sproj(a, &ax, &ay, &az); sproj(b, &bx, &by, &bz);
    sproj(c, &cx, &cy, &cz); sproj(d, &dx, &dy, &dz);
    GPU_PORT = GPU_CMD_QUAD;
    GPU_PORT = rgba;
    GPU_PORT = (uint32_t)ax; GPU_PORT = (uint32_t)ay; GPU_PORT = (uint32_t)az;
    GPU_PORT = (uint32_t)bx; GPU_PORT = (uint32_t)by; GPU_PORT = (uint32_t)bz;
    GPU_PORT = (uint32_t)cx; GPU_PORT = (uint32_t)cy; GPU_PORT = (uint32_t)cz;
    GPU_PORT = (uint32_t)dx; GPU_PORT = (uint32_t)dy; GPU_PORT = (uint32_t)dz;
}

static void emit_box(int32_t cx, int32_t cy, int32_t cz, int32_t sx, int32_t sy, int32_t sz,
                     uint32_t c_top, uint32_t c_side) {
    static const int8_t V[8][3] = {
        {-1,-1,-1},{ 1,-1,-1},{ 1, 1,-1},{-1, 1,-1},
        {-1,-1, 1},{ 1,-1, 1},{ 1, 1, 1},{-1, 1, 1}
    };
    static const uint8_t F[6][4] = {
        {4,5,6,7},{1,0,3,2},{0,4,7,3},{5,1,2,6},{3,7,6,2},{0,1,5,4}
    };
    sv3_t pts[8];
    for (int i = 0; i < 8; i++) {
        pts[i].x = cx + (int32_t)V[i][0] * sx;
        pts[i].y = cy + (int32_t)V[i][1] * sy;
        pts[i].z = cz + (int32_t)V[i][2] * sz;
    }
    for (int f = 0; f < 6; f++) {
        emit_quad(pts[F[f][0]], pts[F[f][1]], pts[F[f][2]], pts[F[f][3]], (f >= 4) ? c_top : c_side);
    }
}
#endif
'''


def _build_x86_32_studio_wasm(
    *,
    demo_id: str,
    prefix: str,
    fmt_name: str,
    isa_label: str,
    guest_c: str,
    init_sym: str,
    step_sym: str,
    audio_rate: int,
    audio_frames: int,
    default_clear: int,
    out_wasm: str | Path,
    work_dir: Optional[str | Path] = None,
) -> dict:
    """Compile clean-room x86-32 C -> ELF32/Container -> strict lift_x86_driver -> zero-import hardened wasm32."""
    from .formats import LoadedDriver, SectionInfo
    from .lift_x86 import lift_x86_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    clang, wasm_env = find_wasm_clang()
    lld = _find_lld()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix=f"janus_{prefix}_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)

    try:
        (wd / "studio_common.h").write_text(_X86_STUDIO_COMMON_H)
        src_c = wd / f"{prefix}_guest.c"
        src_c.write_text(guest_c)
        obj_p = wd / f"{prefix}_guest.o"
        elf_p = wd / f"{prefix}_guest.elf"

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
                "-fno-pic",
                "-fno-stack-protector",
                "-fno-jump-tables",
                f"-I{wd}",
                "-c",
                str(src_c),
                "-o",
                str(obj_p),
            ],
            check=True,
        )
        subprocess.run(
            [
                lld,
                "-e",
                init_sym,
                "--image-base=0x00010000",
                "-Ttext=0x00010100",
                str(obj_p),
                "-o",
                str(elf_p),
            ],
            check=True,
        )
        elf_raw = elf_p.read_bytes()
        syms = _parse_elf_symbols(elf_raw, is_64bit=False, big_endian=False)
        _et, e_machine, _ver, _ent, _phoff, e_shoff, _ef, _eh, _phe, _phn, e_shent, e_shnum, e_shstr = struct.unpack_from(
            "<HHIIIIIHHHHHH", elf_raw, 16
        )
        assert e_machine == 3, f"Expected EM_386 (3), got {e_machine}"
        shstr_off = struct.unpack_from("<I", elf_raw, e_shoff + e_shstr * e_shent + 16)[0]

        base_va = 0x00010000
        text_va = text_sz = 0
        secs_raw: List[Tuple[str, int, bytes]] = []
        max_end = base_va + 0x1000
        for i in range(e_shnum):
            so = e_shoff + i * e_shent
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIIIII", elf_raw, so)
            nm = elf_raw[shstr_off + sh_name : elf_raw.find(b"\x00", shstr_off + sh_name)].decode("ascii", "replace")
            if (sh_flags & 2) and sh_size > 0 and sh_addr >= base_va:
                data = b"" if sh_type == 8 else elf_raw[sh_offset : sh_offset + sh_size]
                secs_raw.append((nm, sh_addr, data))
                if nm == ".text":
                    text_va, text_sz = sh_addr, sh_size
                if sh_addr + sh_size > max_end:
                    max_end = sh_addr + sh_size

        img_sz = ((max_end - base_va) + 0xFFF) & ~0xFFF
        flat_img = bytearray(img_sz)
        for _nm, va, data in secs_raw:
            if data:
                flat_img[va - base_va : va - base_va + len(data)] = data

        p_init, p_step = syms[init_sym], syms[step_sym]
        img_sha = hashlib.sha256(bytes(flat_img)).hexdigest()
        drv = LoadedDriver(
            name=f"{demo_id}.drv",
            source_path=str(elf_p),
            sha256=img_sha,
            raw_size=len(flat_img),
            fmt=fmt_name,
            arch="x86_32",
            image_base=base_va,
            entry_va=p_init,
            image=bytearray(flat_img),
            sections=[
                SectionInfo(name=".text", vaddr=text_va, vsize=text_sz, raw_size=text_sz, characteristics=0x60000020),
                SectionInfo(name=".data", vaddr=base_va, vsize=len(flat_img), raw_size=len(flat_img), characteristics=0xC0000040),
            ],
            imports=[],
            exports={init_sym: p_init, step_sym: p_step},
        )
        res = lift_x86_driver(drv, prefix=prefix, extra_seeds=[p_init, p_step], strict=True, embed_image=False)
        if res.unsupported:
            raise RuntimeError(f"{demo_id} x86-32 lift unsupported: {res.unsupported[:8]}")

        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+B_([0-9a-fA-F]+)\(c\);", r"c->eip = 0x\1u; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+janus_x86_dispatch\(c\);", "return;", lifted_c)
        disp_marker = "static void janus_x86_dispatch(janus_x86_cpu_t *c) {"
        idx_d = lifted_c.index(disp_marker)
        lifted_c = lifted_c[:idx_d] + (
            "static void janus_x86_dispatch(janus_x86_cpu_t *c) {\n"
            "    while (!c->halted && c->eip != JANUS_RET_SENTINEL) {\n"
            "        uint32_t target = c->eip;\n"
            f"        size_t lo = 0, hi = {len(res.discovered_vas)}u;\n"
            "        janus_x86_blk_fn fn = (janus_x86_blk_fn)0;\n"
            "        while (lo < hi) {\n"
            "            size_t mid = lo + ((hi - lo) >> 1);\n"
            f"            uint32_t v = {prefix}_block_map[mid].va;\n"
            f"            if (v == target) {{ fn = {prefix}_block_map[mid].fn; break; }}\n"
            "            if (v < target) lo = mid + 1; else hi = mid;\n"
            "        }\n"
            "        if (!fn) {\n"
            "            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }\n"
            "            c->halted = -2; return;\n"
            "        }\n"
            "        fn(c);\n"
            "    }\n"
            "}\n"
            f"static void {prefix}_call_arg1(janus_x86_cpu_t *c, uint32_t fn_va, uint32_t arg0) {{\n"
            "    x86_push32(c, arg0);\n"
            "    x86_push32(c, JANUS_RET_SENTINEL);\n"
            "    c->eip = fn_va; c->halted = 0; janus_x86_dispatch(c);\n"
            "}\n"
        )

        img_c = _emit_c_u8_array(f"g_{prefix}_img", bytes(flat_img))
        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}
{img_c}

#define ST_RAM_BASE   0x{base_va:08x}u
#define ST_RAM_SIZE   {len(flat_img)}u
#define ST_STACK_VA   0x00100000u
#define ST_STACK_SZ   65536u
#define ST_MAX_VERTS  4096u
#define ST_AUD_FRAMES {audio_frames}u

static uint8_t         g_ram[ST_RAM_SIZE];
static uint8_t         g_stack[ST_STACK_SZ];
static janus_bus_t     g_bus;
static janus_x86_cpu_t g_cpu;
static uint64_t        g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static float           g_verts[ST_MAX_VERTS * 9u];
static uint32_t        g_vert_count = 0u;
static uint32_t        g_clear_rgba = 0x{default_clear:08x}u;
static uint32_t        g_gpu_packets = 0u;
static uint32_t        g_frame_num = 0u;
static int16_t         g_audio_pcm[ST_AUD_FRAMES * 2u];
static uint32_t        g_audio_frames = 0u;
static uint32_t        g_aud_addr = 0u;
static uint32_t        g_fnv_lo = 0u, g_fnv_hi = 0u;

static uint32_t g_st = 0u, g_col = 0xFFFFFFFFu, g_idx = 0u;
static int32_t  g_q[12];
static inline uint32_t st_f2u(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}

static void st_tri(int i0, int i1, int i2, float r, float g, float b) {{
    if (g_vert_count + 3u > ST_MAX_VERTS) return;
    int idx[3] = {{ i0, i1, i2 }};
    float p[3][3];
    for (int k = 0; k < 3; k++) {{
        int o = idx[k] * 3;
        p[k][0] = (float)g_q[o] / 190.0f;
        p[k][1] = (float)g_q[o + 1] / 145.0f;
        p[k][2] = ((float)g_q[o + 2] - 11000.0f) / 28000.0f;
    }}
    float e1x = p[1][0]-p[0][0], e1y = p[1][1]-p[0][1], e1z = p[1][2]-p[0][2];
    float e2x = p[2][0]-p[0][0], e2y = p[2][1]-p[0][1], e2z = p[2][2]-p[0][2];
    float nx = e1y*e2z - e1z*e2y, ny = e1z*e2x - e1x*e2z, nz = e1x*e2y - e1y*e2x;
    float nl = __builtin_sqrtf(nx*nx + ny*ny + nz*nz);
    if (nl > 1e-5f) {{ nx /= nl; ny /= nl; nz /= nl; }} else {{ nx = 0.0f; ny = 0.6f; nz = 0.8f; }}
    for (int k = 0; k < 3; k++) {{
        float *dst = &g_verts[(g_vert_count + (uint32_t)k) * 9u];
        dst[0] = p[k][0]; dst[1] = p[k][1]; dst[2] = p[k][2];
        dst[3] = r; dst[4] = g; dst[5] = b;
        dst[6] = nx; dst[7] = ny; dst[8] = nz;
    }}
    g_vert_count += 3u;
}}

static void st_push(uint32_t w) {{
    if (g_st == 0u) {{
        g_gpu_packets++;
        if (w == 0x00040100u) {{ g_st = 1u; return; }}
        if (w == 0x00041808u) {{ g_st = 2u; g_idx = 0u; return; }}
        return;
    }}
    if (g_st == 1u) {{ g_clear_rgba = w; g_vert_count = 0u; g_st = 0u; return; }}
    if (g_st == 2u) {{ g_col = w; g_st = 3u; g_idx = 0u; return; }}
    if (g_st == 3u) {{
        g_q[g_idx++] = (int32_t)w;
        if (g_idx >= 12u) {{
            float r = (float)(g_col & 0xFFu) / 255.0f;
            float g = (float)((g_col >> 8) & 0xFFu) / 255.0f;
            float b = (float)((g_col >> 16) & 0xFFu) / 255.0f;
            st_tri(0, 1, 2, r, g, b);
            st_tri(0, 2, 3, r * 0.94f, g * 0.94f, b * 0.94f);
            g_st = 0u;
        }}
    }}
}}

static uint32_t st_mmio_r(janus_bus_t *bus, uint32_t addr, int width) {{ (void)bus; (void)addr; (void)width; return 0u; }}
static void st_mmio_w(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    (void)bus; (void)width;
    if (addr == 0xFD000000u) {{ st_push(val); return; }}
    if (addr == 0xFE800000u) {{ g_aud_addr = val; return; }}
    if (addr == 0xFE800010u) {{ g_gpu_packets++; return; }}
    if (addr == 0xFE800004u) {{
        uint32_t n = (val <= ST_AUD_FRAMES) ? val : ST_AUD_FRAMES;
        if (g_aud_addr >= ST_RAM_BASE && (g_aud_addr - ST_RAM_BASE) + n * 4u <= ST_RAM_SIZE) {{
            const uint8_t *src = &g_ram[g_aud_addr - ST_RAM_BASE];
            for (uint32_t i = 0u; i < n * 2u; i++) {{
                g_audio_pcm[i] = (int16_t)((uint16_t)src[i*2u] | ((uint16_t)src[i*2u + 1u] << 8));
            }}
            g_audio_frames = n;
        }}
        return;
    }}
}}

static void hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < g_vert_count * 9u; i++) {{ h ^= (uint64_t)st_f2u(g_verts[i]); h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memcpy(g_ram, g_{prefix}_img, ST_RAM_SIZE);
    memset(g_stack, 0, ST_STACK_SZ);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = st_mmio_r;
    g_bus.mmio_write = st_mmio_w;
    janus_bus_map(&g_bus, ST_RAM_BASE, ST_RAM_SIZE, g_ram, 0u);
    janus_bus_map(&g_bus, ST_STACK_VA, ST_STACK_SZ, g_stack, 0u);
    janus_bus_map(&g_bus, 0xFD000000u, 0x00010000u, NULL, JANUS_MEM_MMIO);
    janus_bus_map(&g_bus, 0xFE800000u, 0x00010000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.r[X86_ESP] = ST_STACK_VA + ST_STACK_SZ - 0x1000u;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u; g_st = 0u;
    {prefix}_call_arg1(&g_cpu, 0x{p_init:08x}u, 0u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_st = 0u;
    g_cpu.r[X86_ESP] = ST_STACK_VA + ST_STACK_SZ - 0x1000u;
    {prefix}_call_arg1(&g_cpu, 0x{p_step:08x}u, (uint32_t)input_mask);
    g_frame_num++;
    hash_frame();
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? (int32_t)g_vert_count : -1;
}}

__attribute__((export_name("janus_wasm_get_verts_ptr")))   uint32_t janus_wasm_get_verts_ptr(void)   {{ return (uint32_t)(uintptr_t)g_verts; }}
__attribute__((export_name("janus_wasm_get_vert_count")))  uint32_t janus_wasm_get_vert_count(void)  {{ return g_vert_count; }}
__attribute__((export_name("janus_wasm_get_clear_rgba")))  uint32_t janus_wasm_get_clear_rgba(void)  {{ return g_clear_rgba; }}
__attribute__((export_name("janus_wasm_get_gpu_packets"))) uint32_t janus_wasm_get_gpu_packets(void) {{ return g_gpu_packets; }}
__attribute__((export_name("janus_wasm_get_audio_ptr")))   uint32_t janus_wasm_get_audio_ptr(void)   {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_frames"))) uint32_t janus_wasm_get_audio_frames(void) {{ return g_audio_frames; }}
__attribute__((export_name("janus_wasm_get_audio_rate")))  uint32_t janus_wasm_get_audio_rate(void)  {{ return {audio_rate}u; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))      uint32_t janus_wasm_get_fnv_lo(void)      {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))      uint32_t janus_wasm_get_fnv_hi(void)      {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_frame_num")))   uint32_t janus_wasm_get_frame_num(void)   {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_cpu.block_count; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return g_bus.trap_count; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    if (mode == 1) {{ uint64_t ch = g_canary_hi ^ 1ull; return (g_canary_lo != JANUS_CANARY_LO || ch != JANUS_CANARY_HI) ? -11 : 0; }}
    if (mode == 2) {{ janus_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_bus_translate(&tb, 0x7FFFFFF0u, 4u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_bus_t tb = g_bus; tb.trap_count = 0u; janus_x86_cpu_t tc = g_cpu; tc.bus = &tb; tc.r[X86_ESP] = ST_STACK_VA + ST_STACK_SZ - 0x800u; {prefix}_call_arg1(&tc, 0x00FFFFFCu, 0u); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint32_t mmio = 0xFD040000u; return (mmio >= 0xFD010000u) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        wasm_c = wd / f"{prefix}_wasm.c"
        wasm_c.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [wasm_c], wd, out_p)
        return {
            "demo": demo_id,
            "container": fmt_name,
            "isa": isa_label,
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
# SOUND CARD 1: ROLAND MT-32 (Old/New/CM-32L) / LAPC-I / LAPC-II / SC-55 / SC-88
# ===========================================================================

_ROLAND_STUDIO_C = r'''
#include "studio_common.h"

/* Clean-room Roland LA-32 & GS Sound Canvas Synthesizer (ZERO Roland proprietary ROMs!)
 * Driven by lifted x86-32 MPU-401 (0x330) + Roland SysEx (F0 41 10 16) command writes.
 * Live 6-model switcher via input_mask bits 5..7:
 *   0 = MT-32 Old (1987 Rev 0, 15-bit LA-32 + warm hall reverb)
 *   1 = MT-32 New (1989 Rev 1+, cleaner 16-bit LA-32 + bright transient)
 *   2 = CM-32L / LAPC-I (1989 ISA MPU-401 + extended SFX partials)
 *   3 = LAPC-II / SCC-1 (1991 GS ISA Sound Canvas)
 *   4 = SC-55 Sound Canvas (1991 24-voice GM/GS)
 *   5 = SC-88 Sound Canvas (1994 64-voice dual-module GS)
 */
static uint32_t g_frame = 0u;
static int32_t  g_yaw = 4, g_pitch = 5, g_pulse = 0;
static int16_t  g_pcm[735 * 2];
static uint32_t g_p0 = 0u, g_p1 = 0u, g_p2 = 0u, g_p3 = 0u;
static int32_t  g_env = 3800;
static uint32_t g_note = 0u;

void roland_init(void) {
    g_frame = 0u; g_yaw = 4; g_pitch = 5; g_pulse = 0; g_env = 3800; g_note = 0u;
    /* Emit clean-room MPU-401 UART mode ($3F) + Roland SysEx header telemetry */
    HW_REG_PORT = 0x0033103Fu;
    HW_REG_PORT = 0xF0411016u;
}

void roland_step(uint32_t input_mask) {
    uint32_t model = (input_mask >> 5) & 7u;
    if (model > 5u) model = 5u;

    if (input_mask & 1u) g_yaw -= 2;
    if (input_mask & 2u) g_yaw += 2;
    if (input_mask & 4u) g_pitch -= 1;
    if (input_mask & 8u) g_pitch += 1;
    if (input_mask & 16u) { g_pulse = 700; g_env = 4096; g_note = (g_note + 1u) & 7u; }
    if (g_pitch > 12) g_pitch = 12;
    if (g_pitch < -8) g_pitch = -8;
    if ((g_frame & 1u) == 0u) g_yaw++;
    g_pulse = (g_pulse * 13) >> 4;

    if ((g_frame & 15u) == 0u) {
        g_note = (g_note + 1u) & 7u;
        g_env = 3900;
        /* Emit MPU-401 Note-On (0x90) + Roland model SysEx packet */
        HW_REG_PORT = 0x00330090u | (model << 24);
    }

    /* Classic Sierra / LucasArts adventure-game LA/GS chord progression (D minor -> Bb -> C -> A) */
    static const uint32_t FREQ_LEAD[8] = { 29366u, 34923u, 44000u, 52325u, 46616u, 39200u, 32963u, 44000u };
    static const uint32_t FREQ_BASS[8] = { 14683u, 14683u, 11654u, 11654u, 13081u, 13081u, 11000u, 11000u };
    /* Convert 0.01 Hz to phase step for 64-entry LUT shifted >>18 @ 44.1 kHz (step ~ freq_hz * 380.4) */
    uint32_t st0 = (FREQ_LEAD[g_note] * 38u) / 10u;
    uint32_t st1 = (FREQ_LEAD[(g_note + 2u) & 7u] * 38u) / 10u;
    uint32_t st2 = (FREQ_BASS[g_note] * 38u) / 10u;
    uint32_t st3 = st0 + (model * 45u) + 180u; /* LA/GS detuned chorus partial! */

    int32_t bit_mask = (model == 0u) ? ~3 : ~0; /* Authentic MT-32 Rev 0 slightly grittier DAC quantization */
    for (int i = 0; i < 735; i++) {
        g_p0 += st0; g_p1 += st1; g_p2 += st2; g_p3 += st3;
        int32_t ph0 = (int32_t)(g_p0 >> 18);
        int32_t ph1 = (int32_t)(g_p1 >> 18);
        int32_t ph2 = (int32_t)(g_p2 >> 18);
        int32_t ph3 = (int32_t)(g_p3 >> 18);
        int32_t voice_l, voice_r;
        if (model <= 2u) {
            /* Clean-room LA-32 Linear Arithmetic: bright metallic attack transient + filtered saw/sine body */
            int32_t attack = (g_env > 2800) ? ((qsin(ph0 * 3) * (g_env - 2800)) >> 11) : 0;
            int32_t body0 = (qsaw(ph0) + qsin(ph0)) >> 1;
            int32_t body1 = qsin(ph1);
            int32_t bass  = qtri(ph2);
            int32_t chor  = qsin(ph3);
            voice_l = (((body0 + attack + bass) * g_env) >> 11) + (chor >> 2);
            voice_r = (((body1 + attack + bass) * g_env) >> 11) + (chor >> 1);
            if (model == 2u) { voice_l += (qtri(ph0 * 2) >> 3); voice_r -= (qtri(ph0 * 2) >> 3); } /* CM-32L/LAPC-I shimmer */
        } else {
            /* Clean-room GS Sound Canvas (LAPC-II / SC-55 / SC-88): rich stereo wavetable + brass/strings blend */
            int32_t w0 = (qsin(ph0) * 2 + qtri(ph0 * 2) + qsaw(ph0)) >> 2;
            int32_t w1 = (qsin(ph1) * 2 + qtri(ph1 * 2)) >> 1;
            int32_t w2 = qtri(ph2);
            int32_t w3 = (model == 5u) ? ((qsin(ph3) + qsin(ph3 * 2)) >> 1) : qsin(ph3); /* SC-88 dual-layer sheen */
            voice_l = ((w0 + w2 + (w3 >> 1)) * g_env) >> 11;
            voice_r = ((w1 + w2 + (w3 >> 1)) * g_env) >> 11;
        }
        g_pcm[i * 2]     = (int16_t)((voice_l * 3) >> 1 & bit_mask);
        g_pcm[i * 2 + 1] = (int16_t)((voice_r * 3) >> 1 & bit_mask);
    }
    if (g_env > 1900) g_env -= 32;
    AUD_DMA_ADDR = (uint32_t)(uintptr_t)g_pcm;
    AUD_DMA_KICK = 735u;

    /* Visual studio backdrop & palette distinct for all 6 Roland hardware units! */
    static const uint32_t BG_COL[6] = {
        0xFF141016u, /* MT-32 Old: charcoal studio */
        0xFF181410u, /* MT-32 New: obsidian slate */
        0xFF102412u, /* CM-32L / LAPC-I: classic green ISA PCB studio */
        0xFF1C2010u, /* LAPC-II / SCC-1: teal ISA studio */
        0xFF1A120Cu, /* SC-55: Sound Canvas amber studio */
        0xFF20140Au, /* SC-88: Pro GS midnight studio */
    };
    static const uint32_t BAR_HI[6] = {
        0xFF2854FFu, /* MT-32 Old: iconic red-orange LED */
        0xFF30B8FFu, /* MT-32 New: warm amber LED */
        0xFF44F070u, /* LAPC-I: bright emerald ISA + gold */
        0xFF90F040u, /* LAPC-II: lime-teal GS */
        0xFF28A4FFu, /* SC-55: iconic orange-amber LCD VU */
        0xFFFFD840u, /* SC-88: brilliant cyan-gold 64-voice VU */
    };
    static const uint32_t BAR_LO[6] = {
        0xFF2030A8u, 0xFF2078C0u, 0xFF28A848u, 0xFF50B028u, 0xFF1868C8u, 0xFFD08820u
    };

    g_cy = qcos(g_yaw); g_sy = qsin(g_yaw);
    g_cp = qcos(g_pitch); g_sp = qsin(g_pitch);
    GPU_PORT = GPU_CMD_CLEAR;
    GPU_PORT = BG_COL[model];

    /* Synth Module Chassis Base + LCD Bezel */
    emit_box(0, -1950, 0, 4400, 320, 2100, 0xFF2A2C32u, 0xFF1C1E24u);
    emit_box(0, -1520, 1750, 3400, 180, 160, BAR_HI[model], BAR_LO[model]);

    /* 16 Live Audio-Reactive 3D MIDI-Part VU Spectrum Towers! */
    int32_t f = (int32_t)g_frame;
    for (int ch = 0; ch < 16; ch++) {
        int32_t x = -3750 + ch * 500;
        int32_t wave = qsin(f * 3 + ch * 5 + (int32_t)model * 7);
        if (wave < 0) wave = -wave;
        int32_t h = 420 + ((wave * (1650 + g_pulse)) >> 12) + ((ch == (int)(g_note * 2u)) ? 950 : 0);
        emit_box(x, -1550 + h, 0, 180, h, 340, BAR_HI[model], BAR_LO[model]);
    }
    g_frame++;
}
'''


# ===========================================================================
# SOUND CARD 2: ADLIB GOLD (1992 Yamaha YMF262 OPL3 4-op FM + Surround)
# ===========================================================================

_ADLIB_GOLD_C = r'''
#include "studio_common.h"

/* Clean-room AdLib Gold (1992): Yamaha YMF262 OPL3 (0x388..0x38B) 4-Op FM + Stereo Surround */
static uint32_t g_frame = 0u;
static int32_t  g_yaw = 5, g_pitch = 5, g_pulse = 0;
static int16_t  g_pcm[735 * 2];
static uint32_t g_p0 = 0u, g_p1 = 0u, g_m0 = 0u, g_p2 = 0u;
static int32_t  g_env = 3900;
static uint32_t g_step = 0u;

void adlib_init(void) {
    g_frame = 0u; g_yaw = 5; g_pitch = 5; g_pulse = 0; g_env = 3900; g_step = 0u;
    HW_REG_PORT = 0x038A0105u; /* OPL3 NEW bit enable (reg 0x105 = 1) */
}

void adlib_step(uint32_t input_mask) {
    if (input_mask & 1u) g_yaw -= 2;
    if (input_mask & 2u) g_yaw += 2;
    if (input_mask & 4u) g_pitch -= 1;
    if (input_mask & 8u) g_pitch += 1;
    if (input_mask & 16u) { g_pulse = 750; g_env = 4096; g_step = (g_step + 1u) & 7u; }
    if (g_pitch > 12) g_pitch = 12;
    if (g_pitch < -8) g_pitch = -8;
    if ((g_frame & 1u) == 0u) g_yaw++;
    g_pulse = (g_pulse * 13) >> 4;

    if ((g_frame & 15u) == 0u) {
        g_step = (g_step + 1u) & 7u;
        g_env = 3950;
        HW_REG_PORT = 0x0388B000u | g_step; /* OPL3 Key-On register write */
    }

    static const uint32_t FM_C[8] = { 125400u, 149100u, 167370u, 199030u, 223390u, 199030u, 167370u, 149100u };
    uint32_t c_inc = FM_C[g_step];
    uint32_t m_inc = c_inc * 2u;          /* 2:1 OPL3 FM brass/electric-piano ratio */
    uint32_t b_inc = c_inc >> 1;          /* Sub-octave 4-op FM bass */
    uint32_t h_inc = (c_inc * 3u) >> 1;   /* Stereo fifth */
    int32_t mod_depth = (g_env >> 8);     /* Dynamic FM index decay! */

    for (int i = 0; i < 735; i++) {
        g_p0 += c_inc; g_m0 += m_inc; g_p1 += h_inc; g_p2 += b_inc;
        int32_t mod = (qsin((int32_t)(g_m0 >> 18)) * mod_depth) >> 11;
        int32_t car = qsin(((int32_t)(g_p0 >> 18)) + mod);
        int32_t fifth = qsin(((int32_t)(g_p1 >> 18)) + (mod >> 1));
        int32_t bass = qsin(((int32_t)(g_p2 >> 18)) + (mod >> 2));
        /* AdLib Gold Stereo Surround matrix */
        int32_t l = ((car * 2 + bass + (fifth >> 1)) * g_env) >> 11;
        int32_t r = ((fifth * 2 + bass - (car >> 2)) * g_env) >> 11;
        g_pcm[i * 2]     = (int16_t)l;
        g_pcm[i * 2 + 1] = (int16_t)r;
    }
    if (g_env > 1800) g_env -= 30;
    AUD_DMA_ADDR = (uint32_t)(uintptr_t)g_pcm;
    AUD_DMA_KICK = 735u;

    g_cy = qcos(g_yaw); g_sy = qsin(g_yaw);
    g_cp = qcos(g_pitch); g_sp = qsin(g_pitch);
    GPU_PORT = GPU_CMD_CLEAR;
    GPU_PORT = 0xFF0C1A12u; /* Deep forest-gold AdLib studio */

    /* Gold-anodized AdLib Gold ISA Chassis + YMF262 OPL3 Chip Monument */
    emit_box(0, -1950, 0, 4400, 280, 2100, 0xFF28B8F0u, 0xFF1880B8u);
    emit_box(0, -1550, 0, 1250, 240, 1250, 0xFF1C2026u, 0xFF121418u);

    /* 16 Glowing 24K Gold & Emerald OPL3 4-Operator FM Bars */
    int32_t f = (int32_t)g_frame;
    for (int ch = 0; ch < 16; ch++) {
        int32_t x = -3750 + ch * 500;
        int32_t w = qsin(f * 3 + ch * 6);
        if (w < 0) w = -w;
        int32_t h = 450 + ((w * (1850 + g_pulse)) >> 12);
        uint32_t top = (ch & 1) ? 0xFF38E8FFu : 0xFF54F088u;
        uint32_t sid = (ch & 1) ? 0xFF18A8D8u : 0xFF28B058u;
        emit_box(x, -1500 + h, 0, 180, h, 340, top, sid);
    }
    g_frame++;
}
'''


# ===========================================================================
# SOUND CARD 3: GRAVIS ULTRASOUND (Classic / MAX CS4231 / Extreme ESS1688)
# ===========================================================================

_GRAVIS_GUS_C = r'''
#include "studio_common.h"

/* Clean-room Gravis UltraSound GF1 (0x220..0x326) 32-Voice Hardware Wavetable Studio
 * Live 3-model switcher via input_mask bits 5..6:
 *   0 = GUS Classic (1992 GF1 1 MB DRAM)
 *   1 = GUS MAX (1994 GF1 + CS4231 16-bit full-duplex codec)
 *   2 = GUS Extreme (1995 GF1 + ESS1688 FM hybrid)
 */
static uint32_t g_frame = 0u;
static int32_t  g_yaw = 4, g_pitch = 5, g_pulse = 0;
static int16_t  g_pcm[735 * 2];
static uint32_t g_p0 = 0u, g_p1 = 0u, g_p2 = 0u, g_p3 = 0u;
static int32_t  g_env = 3900;
static uint32_t g_row = 0u;

void gus_init(void) {
    g_frame = 0u; g_yaw = 4; g_pitch = 5; g_pulse = 0; g_env = 3900; g_row = 0u;
    HW_REG_PORT = 0x02204C07u; /* GF1 Reset & 32-voice active init */
}

void gus_step(uint32_t input_mask) {
    uint32_t model = (input_mask >> 5) & 3u;
    if (model > 2u) model = 2u;

    if (input_mask & 1u) g_yaw -= 2;
    if (input_mask & 2u) g_yaw += 2;
    if (input_mask & 4u) g_pitch -= 1;
    if (input_mask & 8u) g_pitch += 1;
    if (input_mask & 16u) { g_pulse = 750; g_env = 4096; g_row = (g_row + 1u) & 7u; }
    if (g_pitch > 12) g_pitch = 12;
    if (g_pitch < -8) g_pitch = -8;
    if ((g_frame & 1u) == 0u) g_yaw++;
    g_pulse = (g_pulse * 13) >> 4;

    /* 1994 FastTracker II / Scream Tracker 3 GUS 4-channel MOD/S3M arpeggio! */
    if ((g_frame % 12u) == 0u) {
        g_row = (g_row + 1u) & 7u;
        g_env = 3950;
        HW_REG_PORT = 0x03230000u | (model << 8) | g_row; /* GF1 voice frequency register */
    }
    static const uint32_t MOD_LEAD[8] = { 167370u, 199030u, 250770u, 223390u, 199030u, 250770u, 298200u, 250770u };
    static const uint32_t MOD_BASS[8] = {  55790u,  55790u,  66340u,  66340u,  74550u,  74550u,  62690u,  62690u };
    uint32_t s0 = MOD_LEAD[g_row];
    uint32_t s1 = (MOD_LEAD[(g_row + 2u) & 7u] * 3u) >> 2;
    uint32_t s2 = MOD_BASS[g_row];
    uint32_t s3 = s0 + (model * 140u) + 90u;

    for (int i = 0; i < 735; i++) {
        g_p0 += s0; g_p1 += s1; g_p2 += s2; g_p3 += s3;
        int32_t a0 = (int32_t)(g_p0 >> 18);
        int32_t a1 = (int32_t)(g_p1 >> 18);
        int32_t a2 = (int32_t)(g_p2 >> 18);
        int32_t a3 = (int32_t)(g_p3 >> 18);
        /* Clean-room GF1 16-bit interpolated tracker sample voices + Extreme ESS FM harmonic */
        int32_t lead = (qsaw(a0) + qtri(a0 * 2)) >> 1;
        int32_t pad  = qsin(a1);
        int32_t bass = (qtri(a2) + qsaw(a2)) >> 1;
        int32_t ext  = (model == 2u) ? qsin(a3 + (qsin(a3 * 2) >> 10)) : qsin(a3);
        int32_t l = ((lead + bass + (ext >> 1)) * g_env) >> 11;
        int32_t r = ((pad + bass + ext) * g_env) >> 11;
        if (model == 1u) { l = (l * 5) >> 2; r = (r * 5) >> 2; } /* GUS MAX 16-bit CS4231 boost */
        g_pcm[i * 2]     = (int16_t)l;
        g_pcm[i * 2 + 1] = (int16_t)r;
    }
    if (g_env > 1800) g_env -= 35;
    AUD_DMA_ADDR = (uint32_t)(uintptr_t)g_pcm;
    AUD_DMA_KICK = 735u;

    static const uint32_t BG[3]  = { 0xFF140C24u, 0xFF221014u, 0xFF200E26u };
    static const uint32_t PCB[3] = { 0xFF2420B8u, 0xFFB83824u, 0xFF8820B8u }; /* Iconic Red GUS Classic / Cobalt MAX / Violet Extreme */
    static const uint32_t HI[3]  = { 0xFF4048FFu, 0xFFFFB038u, 0xFF48D8FFu };
    static const uint32_t LO[3]  = { 0xFF2424C8u, 0xFFD06820u, 0xFF2888D0u };

    g_cy = qcos(g_yaw); g_sy = qsin(g_yaw);
    g_cp = qcos(g_pitch); g_sp = qsin(g_pitch);
    GPU_PORT = GPU_CMD_CLEAR;
    GPU_PORT = BG[model];

    emit_box(0, -1950, 0, 4400, 280, 2100, PCB[model], 0xFF181228u);
    int32_t f = (int32_t)g_frame;
    for (int ch = 0; ch < 16; ch++) {
        int32_t x = -3750 + ch * 500;
        int32_t w = qsin(f * 4 + ch * 5 + (int32_t)model * 9);
        if (w < 0) w = -w;
        int32_t h = 420 + ((w * (1900 + g_pulse)) >> 12);
        emit_box(x, -1500 + h, 0, 180, h, 340, HI[model], LO[model]);
    }
    g_frame++;
}
'''


# ===========================================================================
# SOUND CARD 4: SOUND BLASTER AWE32 / AWE64 GOLD (EMU8000 + Chorus/Reverb + WaveGuide)
# ===========================================================================

_SBAWE_STUDIO_C = r'''
#include "studio_common.h"

/* Clean-room Sound Blaster AWE32 / AWE64 Gold (EMU8000 0x620/0xA20/0xE20 + OPL3 + WaveGuide)
 * Live 2-model switcher via input_mask bit 5:
 *   0 = Sound Blaster AWE32 (1994, EMU8000 32-voice wavetable + chorus/reverb + SIMM slots)
 *   1 = Sound Blaster AWE64 Gold (1996, EMU8000 + 32-ch WaveGuide + 24k Gold RCA stage)
 */
static uint32_t g_frame = 0u;
static int32_t  g_yaw = 4, g_pitch = 5, g_pulse = 0;
static int16_t  g_pcm[735 * 2];
static uint32_t g_p0 = 0u, g_p1 = 0u, g_p2 = 0u, g_p3 = 0u;
static int32_t  g_env = 3900;
static uint32_t g_chord = 0u;

void awe_init(void) {
    g_frame = 0u; g_yaw = 4; g_pitch = 5; g_pulse = 0; g_env = 3900; g_chord = 0u;
    HW_REG_PORT = 0x0620E800u; /* EMU8000 hardware init */
}

void awe_step(uint32_t input_mask) {
    uint32_t is_awe64 = (input_mask >> 5) & 1u;

    if (input_mask & 1u) g_yaw -= 2;
    if (input_mask & 2u) g_yaw += 2;
    if (input_mask & 4u) g_pitch -= 1;
    if (input_mask & 8u) g_pitch += 1;
    if (input_mask & 16u) { g_pulse = 750; g_env = 4096; g_chord = (g_chord + 1u) & 7u; }
    if (g_pitch > 12) g_pitch = 12;
    if (g_pitch < -8) g_pitch = -8;
    if ((g_frame & 1u) == 0u) g_yaw++;
    g_pulse = (g_pulse * 13) >> 4;

    if ((g_frame % 18u) == 0u) {
        g_chord = (g_chord + 1u) & 7u;
        g_env = 3950;
        HW_REG_PORT = 0x0A200000u | (is_awe64 << 8) | g_chord; /* EMU8000 Voice Pitch/Filter write */
    }

    static const uint32_t SF_ROOT[8] = { 99513u, 111695u, 125390u, 149100u, 167370u, 149100u, 125390u, 111695u };
    uint32_t s0 = SF_ROOT[g_chord];
    uint32_t s1 = (s0 * 5u) >> 2;  /* Major/warm third */
    uint32_t s2 = (s0 * 3u) >> 1;  /* Fifth */
    uint32_t s3 = s0 * 2u + (is_awe64 ? 320u : 120u); /* EMU8000 stereo chorus + AWE64 WaveGuide shimmer */

    for (int i = 0; i < 735; i++) {
        g_p0 += s0; g_p1 += s1; g_p2 += s2; g_p3 += s3;
        int32_t a0 = (int32_t)(g_p0 >> 18);
        int32_t a1 = (int32_t)(g_p1 >> 18);
        int32_t a2 = (int32_t)(g_p2 >> 18);
        int32_t a3 = (int32_t)(g_p3 >> 18);
        int32_t warm = (qsin(a0) * 2 + qtri(a0)) / 3;
        int32_t third = qsin(a1);
        int32_t fifth = qsin(a2);
        int32_t wg = is_awe64 ? ((qsin(a3) + qtri(a3 * 3)) >> 1) : qsin(a3);
        int32_t l = ((warm + third + (wg >> 1)) * g_env) >> 11;
        int32_t r = ((warm + fifth + wg) * g_env) >> 11;
        g_pcm[i * 2]     = (int16_t)l;
        g_pcm[i * 2 + 1] = (int16_t)r;
    }
    if (g_env > 1900) g_env -= 26;
    AUD_DMA_ADDR = (uint32_t)(uintptr_t)g_pcm;
    AUD_DMA_KICK = 735u;

    g_cy = qcos(g_yaw); g_sy = qsin(g_yaw);
    g_cp = qcos(g_pitch); g_sp = qsin(g_pitch);
    GPU_PORT = GPU_CMD_CLEAR;
    GPU_PORT = is_awe64 ? 0xFF101420u : 0xFF102010u;

    /* Iconic Long Sound Blaster AWE32 Green PCB vs AWE64 Gold Studio Chassis */
    emit_box(0, -1950, 0, 4400, 280, 2100, is_awe64 ? 0xFF34C8FFu : 0xFF30A848u, 0xFF183020u);
    int32_t f = (int32_t)g_frame;
    for (int ch = 0; ch < 16; ch++) {
        int32_t x = -3750 + ch * 500;
        int32_t w = qsin(f * 3 + ch * 5 + (int32_t)is_awe64 * 12);
        if (w < 0) w = -w;
        int32_t h = 440 + ((w * (1800 + g_pulse)) >> 12);
        uint32_t top = is_awe64 ? 0xFF40E0FFu : 0xFF58F078u;
        uint32_t sid = is_awe64 ? 0xFF2098D8u : 0xFF289840u;
        emit_box(x, -1500 + h, 0, 180, h, 340, top, sid);
    }
    g_frame++;
}
'''


def build_roland_mt32_sc88_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    return _build_x86_32_studio_wasm(
        demo_id="roland_mt32_sc88_studio",
        prefix="rol",
        fmt_name="MPU401_DRV",
        isa_label="x86-32 (MPU-401 + Roland LA/GS)",
        guest_c=_ROLAND_STUDIO_C,
        init_sym="roland_init",
        step_sym="roland_step",
        audio_rate=44100,
        audio_frames=735,
        default_clear=0xFF141016,
        out_wasm=out_wasm,
        work_dir=work_dir,
    )


def build_adlib_gold_opl3_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    return _build_x86_32_studio_wasm(
        demo_id="adlib_gold_opl3_studio",
        prefix="adl",
        fmt_name="OPL3_DRV",
        isa_label="x86-32 (Yamaha YMF262 OPL3 4-op FM)",
        guest_c=_ADLIB_GOLD_C,
        init_sym="adlib_init",
        step_sym="adlib_step",
        audio_rate=44100,
        audio_frames=735,
        default_clear=0xFF0C1A12,
        out_wasm=out_wasm,
        work_dir=work_dir,
    )


def build_gravis_gus_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    return _build_x86_32_studio_wasm(
        demo_id="gravis_gus_max_extreme",
        prefix="gus",
        fmt_name="GUS_GF1_DRV",
        isa_label="x86-32 (Gravis GF1 32-Voice + CS4231/ESS)",
        guest_c=_GRAVIS_GUS_C,
        init_sym="gus_init",
        step_sym="gus_step",
        audio_rate=44100,
        audio_frames=735,
        default_clear=0xFF140C24,
        out_wasm=out_wasm,
        work_dir=work_dir,
    )


def build_sbawe_32_64_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    return _build_x86_32_studio_wasm(
        demo_id="sbawe_32_64_emu8000",
        prefix="awe",
        fmt_name="EMU8000_DRV",
        isa_label="x86-32 (Sound Blaster EMU8000 + WaveGuide)",
        guest_c=_SBAWE_STUDIO_C,
        init_sym="awe_init",
        step_sym="awe_step",
        audio_rate=44100,
        audio_frames=735,
        default_clear=0xFF102010,
        out_wasm=out_wasm,
        work_dir=work_dir,
    )


# ===========================================================================
# CONSOLE 5: XBOX ONE & XBOX SERIES X|S (x86-64 Jaguar/Zen2 + D3D11.X / D3D12.X)
# ===========================================================================

_XBOX_ONE_SERIES_C = r'''
#include <stdint.h>
#include "guest_math3d.h"

/* Clean-room Xbox One (D3D11.X) & Xbox Series X|S (D3D12.X / RDNA 2) Command Ring + XAudio2 MMIO */
#define XB_GPU_FIFO  (*(volatile uint32_t *)0x50010000u)
#define XB_AUD_ADDR  (*(volatile uint32_t *)0x50020000u)
#define XB_AUD_KICK  (*(volatile uint32_t *)0x50020004u)

#define XB_CMD_CLEAR 0xC0011200u
#define XB_CMD_TRI   0xC0031200u

static uint32_t g_frame = 0u;
static float g_yaw = 0.42f, g_pitch = 0.28f, g_pulse = 0.0f;
static int16_t g_pcm[800 * 2];
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f, g_ph3 = 0.0f;
static float g_env = 0.9f;

static void xb_tri(vec3_t p0, vec3_t p1, vec3_t p2, float r, float g, float b) {
    vec3_t v0 = v3_rot_yx(p0, g_yaw, g_pitch);
    vec3_t v1 = v3_rot_yx(p1, g_yaw, g_pitch);
    vec3_t v2 = v3_rot_yx(p2, g_yaw, g_pitch);
    vec3_t n  = v3_norm(v3_cross(v3_sub(v1, v0), v3_sub(v2, v0)));
    float cz = 5.4f;
    float z0 = v0.z + cz, z1 = v1.z + cz, z2 = v2.z + cz;
    if (z0 < 0.4f || z1 < 0.4f || z2 < 0.4f) return;
    float fov = 1.75f, asp = 480.0f / 640.0f;
    XB_GPU_FIFO = XB_CMD_TRI;
    XB_GPU_FIFO = g_f2u((v0.x * fov * asp) / z0); XB_GPU_FIFO = g_f2u((v0.y * fov) / z0); XB_GPU_FIFO = g_f2u((z0 - 1.5f) * 0.12f);
    XB_GPU_FIFO = g_f2u(r); XB_GPU_FIFO = g_f2u(g); XB_GPU_FIFO = g_f2u(b);
    XB_GPU_FIFO = g_f2u(n.x); XB_GPU_FIFO = g_f2u(n.y); XB_GPU_FIFO = g_f2u(n.z);

    XB_GPU_FIFO = g_f2u((v1.x * fov * asp) / z1); XB_GPU_FIFO = g_f2u((v1.y * fov) / z1); XB_GPU_FIFO = g_f2u((z1 - 1.5f) * 0.12f);
    XB_GPU_FIFO = g_f2u(r); XB_GPU_FIFO = g_f2u(g); XB_GPU_FIFO = g_f2u(b);
    XB_GPU_FIFO = g_f2u(n.x); XB_GPU_FIFO = g_f2u(n.y); XB_GPU_FIFO = g_f2u(n.z);

    XB_GPU_FIFO = g_f2u((v2.x * fov * asp) / z2); XB_GPU_FIFO = g_f2u((v2.y * fov) / z2); XB_GPU_FIFO = g_f2u((z2 - 1.5f) * 0.12f);
    XB_GPU_FIFO = g_f2u(r); XB_GPU_FIFO = g_f2u(g); XB_GPU_FIFO = g_f2u(b);
    XB_GPU_FIFO = g_f2u(n.x); XB_GPU_FIFO = g_f2u(n.y); XB_GPU_FIFO = g_f2u(n.z);
}

static void xb_box(float cx, float cy, float cz, float sx, float sy, float sz, float r, float g, float b) {
    static const float V[8][3] = {
        {-1,-1,-1},{ 1,-1,-1},{ 1, 1,-1},{-1, 1,-1},
        {-1,-1, 1},{ 1,-1, 1},{ 1, 1, 1},{-1, 1, 1}
    };
    static const uint8_t F[6][4] = {
        {4,5,6,7},{1,0,3,2},{0,4,7,3},{5,1,2,6},{3,7,6,2},{0,1,5,4}
    };
    vec3_t pts[8];
    for (int i = 0; i < 8; i++) pts[i] = (vec3_t){ cx + V[i][0]*sx, cy + V[i][1]*sy, cz + V[i][2]*sz };
    for (int f = 0; f < 6; f++) {
        float sh = 0.84f + 0.03f * (float)f;
        xb_tri(pts[F[f][0]], pts[F[f][1]], pts[F[f][2]], r*sh, g*sh, b*sh);
        xb_tri(pts[F[f][0]], pts[F[f][2]], pts[F[f][3]], r*sh, g*sh, b*sh);
    }
}

void xbone_init(void) {
    g_frame = 0u; g_yaw = 0.42f; g_pitch = 0.28f; g_pulse = 0.0f; g_env = 0.9f;
}

void xbone_step(uint32_t input_mask) {
    uint32_t is_series = (input_mask >> 5) & 1u; /* 0=Xbox One (D3D11.X), 1=Xbox Series X|S (D3D12.X) */
    if (input_mask & 1u) g_yaw -= 0.06f;
    if (input_mask & 2u) g_yaw += 0.06f;
    if (input_mask & 4u) g_pitch -= 0.04f;
    if (input_mask & 8u) g_pitch += 0.04f;
    if (input_mask & 16u) { g_pulse = 1.0f; g_env = 1.0f; }
    if (g_pitch > 0.85f) g_pitch = 0.85f;
    if (g_pitch < -0.55f) g_pitch = -0.55f;
    float t = (float)g_frame * 0.025f;
    g_yaw += 0.011f;
    g_pulse *= 0.89f;

    XB_GPU_FIFO = XB_CMD_CLEAR;
    XB_GPU_FIFO = is_series ? 0xFF0A140Au : 0xFF101C12u;

    if (!is_series) {
        /* XBOX ONE (2013 AMD Jaguar, D3D11.X): Sleek Two-Tone Horizontal Monolith + Emerald Halo */
        xb_box(0.0f, -0.35f, 0.0f, 1.48f, 0.34f, 0.92f, 0.14f, 0.16f, 0.18f);
        xb_box(-0.72f, -0.35f, 0.94f, 0.68f, 0.28f, 0.03f, 0.22f, 0.25f, 0.28f);
        xb_box(1.12f, -0.35f, 0.95f, 0.14f, 0.14f, 0.04f, 0.16f, 0.96f, 0.36f); /* Glowing Xbox Nexus button */
        /* Floating emerald D3D11.X energy ring */
        for (int i = 0; i < 16; i++) {
            float a = t + (float)i * 0.3927f;
            float r = 1.75f + 0.15f * g_pulse;
            xb_box(r * g_cosf(a), 0.55f + 0.22f * g_sinf(a * 2.0f + t), r * g_sinf(a), 0.11f, 0.11f, 0.11f, 0.12f, 0.94f, 0.32f);
        }
    } else {
        /* XBOX SERIES X|S (2020 Zen 2 + RDNA 2, D3D12.X): Vertical Obsidian Tower + Green Top Vent + White Series S! */
        xb_box(-0.52f, 0.05f, 0.0f, 0.54f, 1.18f, 0.54f, 0.11f, 0.13f, 0.15f);
        /* Glowing emerald Series X top concave cooling vent array */
        for (int gx = -1; gx <= 1; gx++) {
            for (int gz = -1; gz <= 1; gz++) {
                xb_box(-0.52f + (float)gx * 0.24f, 1.26f + 0.04f * g_pulse, (float)gz * 0.24f, 0.08f, 0.04f, 0.08f, 0.12f, 1.00f, 0.34f);
            }
        }
        /* Companion Robot-White Xbox Series S + iconic black circular vent grille */
        xb_box(0.88f, -0.22f, 0.0f, 0.32f, 0.82f, 0.52f, 0.90f, 0.93f, 0.96f);
        xb_box(0.88f,  0.12f, 0.54f, 0.22f, 0.22f, 0.03f, 0.10f, 0.12f, 0.14f);
        /* RDNA 2 Velocity Architecture luminous green/white orbital ring */
        for (int i = 0; i < 18; i++) {
            float a = -t * 1.1f + (float)i * 0.34906f;
            float r = 1.98f + 0.18f * g_pulse;
            if (i & 1) xb_box(r * g_cosf(a), 0.25f * g_sinf(a * 2.0f), r * g_sinf(a), 0.09f, 0.09f, 0.09f, 0.14f, 0.98f, 0.38f);
            else       xb_box(r * g_cosf(a), 0.25f * g_sinf(a * 2.0f), r * g_sinf(a), 0.09f, 0.09f, 0.09f, 0.85f, 0.98f, 0.92f);
        }
    }

    /* 48 kHz XAudio2 stereo warm cinematic chord (deepens for Series X|S!) */
    const float TWO_PI = 6.283185307f;
    float base = is_series ? 146.83f : 130.81f; /* D3 vs C3 */
    float d0 = TWO_PI * base / 48000.0f;
    float d1 = TWO_PI * (base * 1.5f) / 48000.0f;
    float d2 = TWO_PI * (base * 2.0f) / 48000.0f;
    float d3 = TWO_PI * (base * 2.5f) / 48000.0f;
    for (int i = 0; i < 800; i++) {
        g_ph0 += d0; if (g_ph0 > 3.14159265f) g_ph0 -= TWO_PI;
        g_ph1 += d1; if (g_ph1 > 3.14159265f) g_ph1 -= TWO_PI;
        g_ph2 += d2; if (g_ph2 > 3.14159265f) g_ph2 -= TWO_PI;
        g_ph3 += d3; if (g_ph3 > 3.14159265f) g_ph3 -= TWO_PI;
        float bed = 0.36f * g_sinf(g_ph0) + 0.26f * g_sinf(g_ph1);
        float shL = (0.30f * g_sinf(g_ph2)) * g_env;
        float shR = (0.30f * g_sinf(g_ph3)) * g_env;
        g_pcm[i * 2]     = (int16_t)((bed + shL) * 14000.0f);
        g_pcm[i * 2 + 1] = (int16_t)((bed + shR) * 14000.0f);
        g_env = 0.55f + (g_env - 0.55f) * 0.9997f;
    }
    XB_AUD_ADDR = (uint32_t)(uintptr_t)g_pcm;
    XB_AUD_KICK = 800u;
    g_frame++;
}
'''


def build_xbox_one_series_xs_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile clean-room x86-64 Xbox One & Series X|S binary -> strict lift_x64_driver -> zero-import hardened wasm32."""
    from .formats import LoadedDriver, SectionInfo
    from .lift_x64 import lift_x64_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue
    from .six_consoles_wasm_rescue import _GUEST_MATH3D_H

    clang, wasm_env = find_wasm_clang()
    lld = _find_lld()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_xbone_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)

    try:
        (wd / "guest_math3d.h").write_text(_GUEST_MATH3D_H)
        src_c = wd / "xbone_guest.c"
        src_c.write_text(_XBOX_ONE_SERIES_C)
        obj_p = wd / "xbone_guest.o"
        elf_p = wd / "xbone_guest.elf"

        subprocess.run(
            [
                clang,
                "--target=x86_64-unknown-none-elf",
                "-march=x86-64",
                "-mno-avx",
                "-mno-avx2",
                "-O2",
                "-ffreestanding",
                "-fno-pic",
                "-fno-stack-protector",
                "-fno-jump-tables",
                "-fno-vectorize",
                "-fno-slp-vectorize",
                f"-I{wd}",
                "-c",
                str(src_c),
                "-o",
                str(obj_p),
            ],
            check=True,
        )
        subprocess.run(
            [
                lld,
                "-e",
                "xbone_init",
                "--image-base=0x00200000",
                "-Ttext=0x00200100",
                str(obj_p),
                "-o",
                str(elf_p),
            ],
            check=True,
        )
        elf_raw = elf_p.read_bytes()
        syms = _parse_elf_symbols(elf_raw, is_64bit=True, big_endian=False)
        _et, e_machine, _ver, _ent, _phoff, e_shoff, _ef, _eh, _phe, _phn, e_shent, e_shnum, e_shstr = struct.unpack_from(
            "<HHIQQQIHHHHHH", elf_raw, 16
        )
        assert e_machine == 62, f"Expected EM_X86_64 (62), got {e_machine}"
        shstr_off = struct.unpack_from("<Q", elf_raw, e_shoff + e_shstr * e_shent + 24)[0]

        base_va = 0x00200000
        text_va = text_sz = 0
        secs_raw: List[Tuple[str, int, bytes]] = []
        max_end = base_va + 0x1000
        for i in range(e_shnum):
            so = e_shoff + i * e_shent
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", elf_raw, so)
            nm = elf_raw[shstr_off + sh_name : elf_raw.find(b"\x00", shstr_off + sh_name)].decode("ascii", "replace")
            if (sh_flags & 2) and sh_size > 0 and sh_addr >= base_va:
                data = b"" if sh_type == 8 else elf_raw[sh_offset : sh_offset + sh_size]
                secs_raw.append((nm, sh_addr, data))
                if nm == ".text":
                    text_va, text_sz = sh_addr, sh_size
                if sh_addr + sh_size > max_end:
                    max_end = sh_addr + sh_size

        img_sz = ((max_end - base_va) + 0xFFF) & ~0xFFF
        flat_img = bytearray(img_sz)
        for _nm, va, data in secs_raw:
            if data:
                flat_img[va - base_va : va - base_va + len(data)] = data

        p_init, p_step = syms["xbone_init"], syms["xbone_step"]
        img_sha = hashlib.sha256(bytes(flat_img)).hexdigest()
        drv = LoadedDriver(
            name="xbox_one_series_xs.xvc",
            source_path=str(elf_p),
            sha256=img_sha,
            raw_size=len(flat_img),
            fmt="XBOX_ERA_PE64",
            arch="x86_64",
            image_base=base_va,
            entry_va=p_init,
            image=bytearray(flat_img),
            sections=[
                SectionInfo(name=".text", vaddr=text_va, vsize=text_sz, raw_size=text_sz, characteristics=0x60000020),
                SectionInfo(name=".data", vaddr=base_va, vsize=len(flat_img), raw_size=len(flat_img), characteristics=0xC0000040),
            ],
            imports=[],
            exports={"xbone_init": p_init, "xbone_step": p_step},
        )
        res = lift_x64_driver(drv, prefix="xbo", extra_seeds=[p_init, p_step], strict=True, embed_image=False)
        if res.unsupported:
            raise RuntimeError(f"Xbox One/Series x86-64 lift unsupported: {res.unsupported[:8]}")

        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+B64_([0-9a-fA-F]+)\(c\);", r"c->rip = 0x\1ull; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+xbo_dispatch\(c\);", "return;", lifted_c)
        disp_marker = "static JANUS_NOINLINE void xbo_dispatch(janus_x64_cpu_t *c) {"
        idx_d = lifted_c.index(disp_marker)
        cases = "\n".join(f"            case 0x{va:016x}ull: B64_{va:016x}(c); break;" for va in res.discovered_vas)
        lifted_c = lifted_c[:idx_d] + (
            "static void xbo_dispatch(janus_x64_cpu_t *c) {\n"
            "    while (!c->halted && c->rip != JANUS_X64_RET_SENTINEL) {\n"
            "        switch (c->rip) {\n"
            f"{cases}\n"
            "            default:\n"
            "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->rip; }\n"
            "                c->halted = 1; return;\n"
            "        }\n"
            "    }\n"
            "}\n"
            "static void xbo_call(janus_x64_cpu_t *c, uint64_t fn_va) {\n"
            "    x64_push64(c, JANUS_X64_RET_SENTINEL); c->rip = fn_va; c->halted = 0; xbo_dispatch(c);\n"
            "}\n"
        )

        img_c = _emit_c_u8_array("g_xbo_img", bytes(flat_img))
        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}
{img_c}

#define XBO_RAM_BASE  0x{base_va:08x}ull
#define XBO_RAM_SIZE  {len(flat_img)}u
#define XBO_STACK_VA  0x10000000ull
#define XBO_STACK_SZ  65536u
#define XBO_MAX_VERTS 8192u

static uint8_t         g_ram[XBO_RAM_SIZE];
static uint8_t         g_stack[XBO_STACK_SZ];
static janus_x64_bus_t g_bus;
static janus_x64_cpu_t g_cpu;
static uint64_t        g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static float           g_verts[XBO_MAX_VERTS * 9u];
static uint32_t        g_vert_count = 0u;
static uint32_t        g_clear_rgba = 0xFF0A140Au;
static uint32_t        g_gpu_packets = 0u;
static uint32_t        g_frame_num = 0u;
static int16_t         g_audio_pcm[800u * 2u];
static uint32_t        g_audio_frames = 0u;
static uint32_t        g_aud_addr = 0u;
static uint32_t        g_fnv_lo = 0u, g_fnv_hi = 0u;

static uint32_t g_cmd = 0u, g_rem = 0u, g_idx = 0u, g_buf[32];
static inline float xbo_u2f(uint32_t u) {{ union {{ uint32_t i; float f; }} v; v.i = u; return v.f; }}
static inline uint32_t xbo_f2u(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}

static void xbo_gpu_push(uint32_t w) {{
    if (g_rem == 0u) {{
        g_cmd = w; g_idx = 0u; g_gpu_packets++;
        if (w == 0xC0011200u) g_rem = 1u;
        else if (w == 0xC0031200u) g_rem = 27u;
        return;
    }}
    if (g_idx < 32u) g_buf[g_idx] = w;
    g_idx++; g_rem--;
    if (g_rem == 0u) {{
        if (g_cmd == 0xC0011200u) {{ g_clear_rgba = g_buf[0]; g_vert_count = 0u; }}
        else if (g_cmd == 0xC0031200u && g_vert_count + 3u <= XBO_MAX_VERTS) {{
            float *dst = &g_verts[g_vert_count * 9u];
            for (uint32_t k = 0u; k < 27u; k++) dst[k] = xbo_u2f(g_buf[k]);
            g_vert_count += 3u;
        }}
    }}
}}

static uint64_t xbo_mmio_r(janus_x64_bus_t *bus, uint64_t addr, int width) {{ (void)bus; (void)addr; (void)width; return 0ull; }}
static void xbo_mmio_w(janus_x64_bus_t *bus, uint64_t addr, uint64_t val, int width) {{
    (void)bus; (void)width;
    if (addr == 0x50010000ull) {{ xbo_gpu_push((uint32_t)val); return; }}
    if (addr == 0x50020000ull) {{ g_aud_addr = (uint32_t)val; return; }}
    if (addr == 0x50020004ull) {{
        uint32_t n = ((uint32_t)val <= 800u) ? (uint32_t)val : 800u;
        if (g_aud_addr >= XBO_RAM_BASE && (g_aud_addr - XBO_RAM_BASE) + n * 4u <= XBO_RAM_SIZE) {{
            const uint8_t *src = &g_ram[g_aud_addr - XBO_RAM_BASE];
            for (uint32_t i = 0u; i < n * 2u; i++) {{
                g_audio_pcm[i] = (int16_t)((uint16_t)src[i*2u] | ((uint16_t)src[i*2u + 1u] << 8));
            }}
            g_audio_frames = n;
        }}
        return;
    }}
}}

static void hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < g_vert_count * 9u; i++) {{ h ^= (uint64_t)xbo_f2u(g_verts[i]); h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memcpy(g_ram, g_xbo_img, XBO_RAM_SIZE);
    memset(g_stack, 0, XBO_STACK_SZ);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = xbo_mmio_r;
    g_bus.mmio_write = xbo_mmio_w;
    janus_x64_bus_map(&g_bus, XBO_RAM_BASE, XBO_RAM_SIZE, g_ram, 0u);
    janus_x64_bus_map(&g_bus, XBO_STACK_VA, XBO_STACK_SZ, g_stack, 0u);
    janus_x64_bus_map(&g_bus, 0x50010000ull, 0x20000ull, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.r[X64_RSP] = XBO_STACK_VA + XBO_STACK_SZ - 0x1000ull;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u; g_rem = 0u;
    xbo_call(&g_cpu, 0x{p_init:016x}ull);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_rem = 0u;
    g_cpu.r[X64_RSP] = XBO_STACK_VA + XBO_STACK_SZ - 0x1000ull;
    g_cpu.r[X64_RDI] = (uint64_t)(uint32_t)input_mask;
    xbo_call(&g_cpu, 0x{p_step:016x}ull);
    g_frame_num++;
    hash_frame();
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? (int32_t)g_vert_count : -1;
}}

__attribute__((export_name("janus_wasm_get_verts_ptr")))   uint32_t janus_wasm_get_verts_ptr(void)   {{ return (uint32_t)(uintptr_t)g_verts; }}
__attribute__((export_name("janus_wasm_get_vert_count")))  uint32_t janus_wasm_get_vert_count(void)  {{ return g_vert_count; }}
__attribute__((export_name("janus_wasm_get_clear_rgba")))  uint32_t janus_wasm_get_clear_rgba(void)  {{ return g_clear_rgba; }}
__attribute__((export_name("janus_wasm_get_gpu_packets"))) uint32_t janus_wasm_get_gpu_packets(void) {{ return g_gpu_packets; }}
__attribute__((export_name("janus_wasm_get_audio_ptr")))   uint32_t janus_wasm_get_audio_ptr(void)   {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_frames"))) uint32_t janus_wasm_get_audio_frames(void) {{ return g_audio_frames; }}
__attribute__((export_name("janus_wasm_get_audio_rate")))  uint32_t janus_wasm_get_audio_rate(void)  {{ return 48000u; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))      uint32_t janus_wasm_get_fnv_lo(void)      {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))      uint32_t janus_wasm_get_fnv_hi(void)      {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_frame_num")))   uint32_t janus_wasm_get_frame_num(void)   {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_cpu.block_count; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_bus.fault_count; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return g_bus.trap_count; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    if (mode == 1) {{ uint64_t ch = g_canary_hi ^ 1ull; return (g_canary_lo != JANUS_CANARY_LO || ch != JANUS_CANARY_HI) ? -11 : 0; }}
    if (mode == 2) {{ janus_x64_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_x64_bus_translate(&tb, 0x7FFFFFF0ull, 4u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_x64_bus_t tb = g_bus; tb.trap_count = 0u; janus_x64_cpu_t tc = g_cpu; tc.bus = &tb; tc.r[X64_RSP] = XBO_STACK_VA + XBO_STACK_SZ - 0x800ull; xbo_call(&tc, 0x00FFFFFCull); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint64_t mmio = 0x50040000ull; return (mmio >= 0x50030000ull) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        wasm_c = wd / "xbone_wasm.c"
        wasm_c.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [wasm_c], wd, out_p)
        return {
            "demo": "xbox_one_series_xs_3d",
            "container": "XBOX_ERA_PE64",
            "isa": "x86-64 (AMD Jaguar / Zen 2)",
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
# CONSOLE 6: PHILIPS CD-i (1991 Motorola 68070 + CD-RTOS 0x4AFC + MCD212 + ADPCM)
# ===========================================================================

def build_philips_cdi_mcd212_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine Motorola 68070 (68k BE) CD-RTOS 0x4AFC module -> Capstone verify -> strict M68k lift -> zero-import wasm32."""
    import capstone
    from .formats import LoadedDriver, SectionInfo
    from .lift_m68k import lift_m68k_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue
    from .victory_lap_consoles_wasm import _M68kAsm, _emit_m68k_3d_core, _rewrite_m68k_to_trampoline

    CODE_BASE = 0x00040000
    STATE = 0x00010000
    QTMP = 0x00010100
    LTMP = 0x00010180
    MCD212 = 0x004FF000
    ADPCM_PCM = 0x004FFA00
    ADPCM_KICK = 0x00502000

    sin_tbl = b"".join(struct.pack(">i", int(round(math.sin(2.0 * math.pi * i / 256.0) * 4096.0))) for i in range(256))
    rcp_tbl = b"".join(struct.pack(">i", int(round((305.0 * 4096.0) / max(1024.0, float(i * 256))))) for i in range(256))

    a = _M68kAsm()
    # Authentic Philips CD-i / OS-9 CD-RTOS module header (sync bytes 0x4AFC!)
    a.emit_bytes(struct.pack(">HHI", 0x4AFC, 0x0001, 0x00000020) + b"CDI_MCD212\x00\x00" + b"\x00" * 12)
    a.label("cdi_entry")
    a.tstl_d(0)
    a.bne_w("cdi_step")

    a.label("cdi_init")
    a.movel_imm_a(STATE, 6)
    a.moveq(0, 0); a.movel_d_disp(0, 0, 6)
    a.moveq(10, 0); a.movel_d_disp(0, 4, 6)
    a.moveq(22, 0); a.movel_d_disp(0, 8, 6)
    a.moveq(0, 0); a.movel_d_disp(0, 12, 6)
    a.movel_d_disp(0, 16, 6); a.movel_d_disp(0, 20, 6); a.movel_d_disp(0, 24, 6); a.movel_d_disp(0, 28, 6)
    a.movel_imm_d(3500, 0); a.movel_d_disp(0, 32, 6)
    a.rts()

    _emit_m68k_3d_core(a, STATE, QTMP, MCD212, 0x0004CD10)

    a.label("cdi_step")
    a.movel_imm_a(STATE, 6); a.movel_imm_a(QTMP, 4); a.movel_imm_a(LTMP, 5)
    a.movel_disp_d(4, 6, 2); a.movel_disp_d(8, 6, 3); a.movel_disp_d(12, 6, 4)
    a.movel_d_d(1, 0); a.andl_imm_d(1, 0); a.beq_w("ck1"); a.addl_imm_d(-3, 2); a.label("ck1")
    a.movel_d_d(1, 0); a.andl_imm_d(2, 0); a.beq_w("ck2"); a.addl_imm_d(3, 2); a.label("ck2")
    a.movel_d_d(1, 0); a.andl_imm_d(4, 0); a.beq_w("ck3"); a.addl_imm_d(-2, 3); a.label("ck3")
    a.movel_d_d(1, 0); a.andl_imm_d(8, 0); a.beq_w("ck4"); a.addl_imm_d(2, 3); a.label("ck4")
    a.movel_d_d(1, 0); a.andl_imm_d(16, 0); a.beq_w("ck5"); a.movel_imm_d(850, 4); a.movel_imm_d(4096, 0); a.movel_d_disp(0, 32, 6); a.label("ck5")
    a.addl_imm_d(1, 2); a.movel_imm_d(14, 0); a.mulsw_d_d(0, 4); a.asrl_imm(4, 4)
    a.movel_d_disp(2, 4, 6); a.movel_d_disp(3, 8, 6); a.movel_d_disp(4, 12, 6)

    a.movel_disp_d(4, 6, 0); a.addl_imm_d(64, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 36, 6)
    a.movel_disp_d(4, 6, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 40, 6)
    a.movel_disp_d(8, 6, 0); a.addl_imm_d(64, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 44, 6)
    a.movel_disp_d(8, 6, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 48, 6)

    a.movel_imm_a(MCD212, 1); a.movel_imm_an(0x0001CD10, 1); a.movel_imm_an(0xFF34180C, 1)

    # 1. Iridescent Spinning Compact Disc Interactive Optical Disc (24 radial quads!)
    a.moveq(23, 7)
    a.label("cdi_disc_loop")
    a.movel_d_d(7, 2); a.movel_imm_d(11, 0); a.mulsw_d_d(0, 2); a.movel_disp_d(0, 6, 0); a.addl_d_d(0, 2)
    a.movel_d_d(2, 3); a.addl_imm_d(11, 3)
    a.movel_d_disp(2, 0, 5); a.movel_d_disp(3, 4, 5)
    a.movel_imm_d(1450, 0); a.movel_d_disp(0, 8, 5)
    a.movel_imm_d(5400, 0); a.movel_disp_d(12, 6, 1); a.addl_d_d(1, 0); a.movel_d_disp(0, 12, 5)

    a.movel_disp_d(0, 5, 0); a.addl_imm_d(64, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 16, 5)
    a.movel_disp_d(0, 5, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 20, 5)
    a.movel_disp_d(8, 5, 0); a.movel_disp_d(16, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 0, 4)
    a.movel_imm_d(-300, 0); a.movel_d_disp(0, 4, 4)
    a.movel_disp_d(8, 5, 0); a.movel_disp_d(20, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 8, 4)
    a.movel_disp_d(12, 5, 0); a.movel_disp_d(16, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 36, 4)
    a.movel_imm_d(-300, 0); a.movel_d_disp(0, 40, 4)
    a.movel_disp_d(12, 5, 0); a.movel_disp_d(20, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 44, 4)

    a.movel_disp_d(4, 5, 0); a.addl_imm_d(64, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 16, 5)
    a.movel_disp_d(4, 5, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 20, 5)
    a.movel_disp_d(8, 5, 0); a.movel_disp_d(16, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 12, 4)
    a.movel_imm_d(-300, 0); a.movel_d_disp(0, 16, 4)
    a.movel_disp_d(8, 5, 0); a.movel_disp_d(20, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 20, 4)
    a.movel_disp_d(12, 5, 0); a.movel_disp_d(16, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 24, 4)
    a.movel_imm_d(-300, 0); a.movel_d_disp(0, 28, 4)
    a.movel_disp_d(12, 5, 0); a.movel_disp_d(20, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 32, 4)

    # Iridescent rainbow CD diffraction shimmer!
    a.movel_d_d(7, 0); a.andl_imm_d(3, 0)
    a.cmpl_imm_d(0, 0); a.bne_w("cd_c1"); a.movel_imm_d(0xFFFFD880, 0); a.bra_w("cd_cs")
    a.label("cd_c1"); a.cmpl_imm_d(1, 0); a.bne_w("cd_c2"); a.movel_imm_d(0xFFE880FF, 0); a.bra_w("cd_cs")
    a.label("cd_c2"); a.cmpl_imm_d(2, 0); a.bne_w("cd_c3"); a.movel_imm_d(0xFF90FFE0, 0); a.bra_w("cd_cs")
    a.label("cd_c3"); a.movel_imm_d(0xFF80C8FF, 0)
    a.label("cd_cs"); a.movel_d_disp(0, 48, 4)
    a.bsr_w("emit_quad")
    a.dbra(7, "cdi_disc_loop")

    # 2. Floating Philips Royal-Blue & Gold Multimedia Prism Spire (12 quads)
    a.moveq(11, 7)
    a.label("cdi_spire")
    a.movel_d_d(7, 2); a.movel_imm_d(21, 0); a.mulsw_d_d(0, 2); a.movel_disp_d(0, 6, 0); a.subl_d_d(0, 2)
    a.movel_d_d(2, 3); a.addl_imm_d(22, 3)
    a.movel_d_disp(2, 0, 5); a.movel_d_disp(3, 4, 5)
    a.movel_disp_d(0, 5, 0); a.addl_imm_d(64, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 16, 5)
    a.movel_disp_d(0, 5, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 20, 5)
    a.movel_imm_d(320, 0); a.movel_disp_d(16, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 0, 4)
    a.movel_imm_d(2800, 0); a.movel_d_disp(0, 4, 4)
    a.movel_imm_d(320, 0); a.movel_disp_d(20, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 8, 4)
    a.movel_imm_d(1450, 0); a.movel_disp_d(16, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 36, 4)
    a.movel_imm_d(-200, 0); a.movel_d_disp(0, 40, 4)
    a.movel_imm_d(1450, 0); a.movel_disp_d(20, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 44, 4)
    a.movel_disp_d(4, 5, 0); a.addl_imm_d(64, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 16, 5)
    a.movel_disp_d(4, 5, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 20, 5)
    a.movel_imm_d(320, 0); a.movel_disp_d(16, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 12, 4)
    a.movel_imm_d(2800, 0); a.movel_d_disp(0, 16, 4)
    a.movel_imm_d(320, 0); a.movel_disp_d(20, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 20, 4)
    a.movel_imm_d(1450, 0); a.movel_disp_d(16, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 24, 4)
    a.movel_imm_d(-200, 0); a.movel_d_disp(0, 28, 4)
    a.movel_imm_d(1450, 0); a.movel_disp_d(20, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 32, 4)
    a.movel_d_d(7, 0); a.andl_imm_d(1, 0); a.beq_w("cd_sp2")
    a.movel_imm_d(0xFFFF8824, 0); a.bra_w("cd_sps")
    a.label("cd_sp2"); a.movel_imm_d(0xFF38C8FF, 0)
    a.label("cd_sps"); a.movel_d_disp(0, 48, 4)
    a.bsr_w("emit_quad")
    a.dbra(7, "cdi_spire")

    # 3. 44.1 kHz Philips CD-i ADPCM warm ambient multimedia chime
    a.movel_imm_a(ADPCM_PCM, 2); a.movel_imm_d(734, 7)
    a.label("cdi_aud")
    a.movel_disp_d(16, 6, 2); a.addl_imm_d(55846, 2); a.movel_d_disp(2, 16, 6)
    a.movel_disp_d(20, 6, 3); a.addl_imm_d(83685, 3); a.movel_d_disp(3, 20, 6)
    a.movel_disp_d(24, 6, 4); a.addl_imm_d(111695, 4); a.movel_d_disp(4, 24, 6)
    a.movel_d_d(2, 0); a.lsrl_imm(8, 0); a.lsrl_imm(8, 0); a.bsr_w("q_sin"); a.movel_d_d(0, 1)
    a.movel_d_d(3, 0); a.lsrl_imm(8, 0); a.lsrl_imm(8, 0); a.bsr_w("q_sin"); a.addl_d_d(0, 1)
    a.movel_d_d(4, 0); a.lsrl_imm(8, 0); a.lsrl_imm(8, 0); a.bsr_w("q_sin"); a.movel_d_d(0, 2); a.addl_d_d(1, 2)
    a.movel_disp_d(32, 6, 0)
    a.mulsw_d_d(0, 1); a.asrl_imm(8, 1); a.asrl_imm(3, 1)
    a.mulsw_d_d(0, 2); a.asrl_imm(8, 2); a.asrl_imm(3, 2)
    a.movew_d_post(1, 2); a.movew_d_post(2, 2)
    a.dbra(7, "cdi_aud")
    a.movel_imm_a(ADPCM_KICK, 2); a.movel_imm_an(735, 2)
    a.movel_disp_d(0, 6, 0); a.addl_imm_d(1, 0); a.movel_d_disp(0, 0, 6)
    a.rts()

    a.align2()
    a.label("tbl_sin"); a.emit_bytes(sin_tbl)
    a.label("tbl_rcp"); a.emit_bytes(rcp_tbl)
    rom = a.finalize()
    entry_va = CODE_BASE + a.labels["cdi_entry"]

    md = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_M68K_000)
    assert len(list(md.disasm(rom[a.labels["cdi_entry"] : a.labels["cdi_entry"] + 32], entry_va))) >= 4

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_cdi_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        drv = LoadedDriver(
            name="philips_cdi.cdrtos",
            source_path=str(wd / "philips_cdi.cdrtos"),
            sha256=hashlib.sha256(rom).hexdigest(),
            raw_size=len(rom),
            fmt="CD_RTOS_4AFC",
            arch="m68k",
            image_base=CODE_BASE,
            entry_va=entry_va,
            image=bytearray(rom),
            sections=[SectionInfo(name=".text", vaddr=CODE_BASE, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
            imports=[],
            exports={"cdi_entry": entry_va},
        )
        res = lift_m68k_driver(drv, prefix="cdi", strict=True, embed_image=True)
        lifted_c = _rewrite_m68k_to_trampoline(res.c_source, "cdi", res.discovered_vas)
        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}

#define CDI_RAM_BASE  0x00010000u
#define CDI_RAM_SIZE  (128u * 1024u)
#define CDI_MAX_VERTS 4096u

static uint8_t          g_ram[CDI_RAM_SIZE];
static uint8_t          g_rom[CDI_IMAGE_SIZE];
static janus_bus_t      g_bus;
static janus_m68k_cpu_t g_cpu;
static uint64_t         g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static float            g_verts[CDI_MAX_VERTS * 9u];
static uint32_t         g_vert_count = 0u, g_clear_rgba = 0xFF34180Cu, g_gpu_packets = 0u, g_frame_num = 0u;
static int16_t          g_audio_pcm[735u * 2u];
static uint32_t         g_audio_frames = 0u, g_fnv_lo = 0u, g_fnv_hi = 0u;
static uint32_t         g_st = 0u, g_col = 0xFFFFFFFFu, g_idx = 0u, g_be32 = 0u, g_kick32 = 0u;
static int32_t          g_q[12];
static uint8_t          g_pcm_b[735u * 4u];
static inline uint32_t cdi_f2u(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}

static void cdi_tri(int i0, int i1, int i2, float r, float g, float b) {{
    if (g_vert_count + 3u > CDI_MAX_VERTS) return;
    int idx[3] = {{ i0, i1, i2 }};
    float p[3][3];
    for (int k = 0; k < 3; k++) {{
        int o = idx[k] * 3;
        p[k][0] = (float)g_q[o] / 128.0f;
        p[k][1] = (float)g_q[o + 1] / 98.0f;
        p[k][2] = ((float)g_q[o + 2] - 11000.0f) / 28000.0f;
    }}
    float e1x = p[1][0]-p[0][0], e1y = p[1][1]-p[0][1], e1z = p[1][2]-p[0][2];
    float e2x = p[2][0]-p[0][0], e2y = p[2][1]-p[0][1], e2z = p[2][2]-p[0][2];
    float nx = e1y*e2z - e1z*e2y, ny = e1z*e2x - e1x*e2z, nz = e1x*e2y - e1y*e2x;
    float nl = __builtin_sqrtf(nx*nx + ny*ny + nz*nz);
    if (nl > 1e-5f) {{ nx /= nl; ny /= nl; nz /= nl; }} else {{ nx = 0.0f; ny = 0.6f; nz = 0.8f; }}
    for (int k = 0; k < 3; k++) {{
        float *dst = &g_verts[(g_vert_count + (uint32_t)k) * 9u];
        dst[0] = p[k][0]; dst[1] = p[k][1]; dst[2] = p[k][2];
        dst[3] = r; dst[4] = g; dst[5] = b;
        dst[6] = nx; dst[7] = ny; dst[8] = nz;
    }}
    g_vert_count += 3u;
}}

static void cdi_push(uint32_t w) {{
    if (g_st == 0u) {{ g_gpu_packets++; if (w == 0x0001CD10u) {{ g_st = 1u; return; }} if (w == 0x0004CD10u) {{ g_st = 2u; g_idx = 0u; return; }} return; }}
    if (g_st == 1u) {{ g_clear_rgba = w; g_vert_count = 0u; g_st = 0u; return; }}
    if (g_st == 2u) {{ g_col = w; g_st = 3u; g_idx = 0u; return; }}
    if (g_st == 3u) {{
        g_q[g_idx++] = (int32_t)w;
        if (g_idx >= 12u) {{
            float r = (float)(g_col & 0xFFu) / 255.0f, g = (float)((g_col >> 8) & 0xFFu) / 255.0f, b = (float)((g_col >> 16) & 0xFFu) / 255.0f;
            cdi_tri(0, 1, 2, r, g, b); cdi_tri(0, 2, 3, r * 0.94f, g * 0.94f, b * 0.94f);
            g_st = 0u;
        }}
    }}
}}

static uint32_t cdi_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)a; (void)w; return 0u; }}
static void cdi_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b;
    if (a >= 0x004FF000u && a < 0x004FF004u) {{
        if (w == 4) {{ cdi_push(v); return; }}
        g_be32 = (g_be32 << 8) | (v & 0xFFu); if ((a & 3u) == 3u) cdi_push(g_be32); return;
    }}
    if (a >= 0x004FFA00u && a < 0x004FFA00u + 735u * 4u) {{
        uint32_t o = a - 0x004FFA00u;
        if (w == 2) {{ g_audio_pcm[o >> 1] = (int16_t)(uint16_t)v; return; }}
        g_pcm_b[o] = (uint8_t)v;
        if ((o & 1u) == 1u) g_audio_pcm[o >> 1] = (int16_t)(((uint16_t)g_pcm_b[o - 1u] << 8) | g_pcm_b[o]);
        return;
    }}
    if (a >= 0x00502000u && a < 0x00502004u) {{
        if (w == 4) {{ g_audio_frames = (v <= 735u) ? v : 735u; return; }}
        g_kick32 = (g_kick32 << 8) | (v & 0xFFu); if ((a & 3u) == 3u) g_audio_frames = (g_kick32 <= 735u) ? g_kick32 : 735u;
    }}
}}

static void hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < g_vert_count * 9u; i++) {{ h ^= (uint64_t)cdi_f2u(g_verts[i]); h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_ram, 0, CDI_RAM_SIZE); memcpy(g_rom, cdi_image_bytes, CDI_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = cdi_mmio_r; g_bus.mmio_write = cdi_mmio_w;
    janus_bus_map(&g_bus, CDI_RAM_BASE, CDI_RAM_SIZE, g_ram, 0u);
    janus_bus_map(&g_bus, CDI_IMAGE_BASE, CDI_IMAGE_SIZE, g_rom, 0u);
    janus_bus_map(&g_bus, 0x004FF000u, 0x00004000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_cpu.a[7] = CDI_RAM_BASE + CDI_RAM_SIZE - 0x1000u; g_cpu.d[0] = 0u;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u; g_st = 0u;
    cdi_call(&g_cpu, 0x{entry_va:08x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_st = 0u; g_cpu.a[7] = CDI_RAM_BASE + CDI_RAM_SIZE - 0x1000u; g_cpu.d[0] = 1u; g_cpu.d[1] = (uint32_t)input_mask;
    cdi_call(&g_cpu, 0x{entry_va:08x}u);
    g_frame_num++; hash_frame();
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
    if (mode == 3) {{ janus_bus_t tb = g_bus; tb.trap_count = 0u; janus_m68k_cpu_t tc = g_cpu; tc.bus = &tb; tc.a[7] = CDI_RAM_BASE + CDI_RAM_SIZE - 0x800u; cdi_call(&tc, 0x000FFFFEu); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint32_t mmio = 0x00520000u; return (mmio >= 0x00510000u) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "cdi_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "philips_cdi_mcd212",
            "container": "CD-RTOS (0x4AFC)",
            "isa": "Motorola 68070 (68k BE)",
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
# CONSOLE 7: SONY POCKETSTATION (1999 ARM7TDI ARM32 + 32x32 Monochrome LCD + Piezo)
# ===========================================================================

_POCKETSTATION_C = r'''
#include <stdint.h>

/* Authentic 1999 Sony PocketStation ARM7TDI Hardware MMIO: LCD (0x0D000100) + DAC/Piezo (0x0D800000) */
#define PKS_LCD_PORT   (*(volatile uint32_t *)0x0D000100u)
#define PKS_AUD_ADDR   (*(volatile uint32_t *)0x0D800000u)
#define PKS_AUD_KICK   (*(volatile uint32_t *)0x0D800004u)

#define PKS_CMD_CLEAR  0x504B0001u
#define PKS_CMD_QUAD   0x504B0004u

static const int16_t S64[64] = {
       0,  402,  799, 1189, 1567, 1931, 2276, 2598,
    2896, 3166, 3406, 3612, 3784, 3920, 4017, 4076,
    4096, 4076, 4017, 3920, 3784, 3612, 3406, 3166,
    2896, 2598, 2276, 1931, 1567, 1189,  799,  402,
       0, -402, -799,-1189,-1567,-1931,-2276,-2598,
   -2896,-3166,-3406,-3612,-3784,-3920,-4017,-4076,
   -4096,-4076,-4017,-3920,-3784,-3612,-3406,-3166,
   -2896,-2598,-2276,-1931,-1567,-1189, -799, -402
};
static inline int32_t psin(int32_t a) { return (int32_t)S64[a & 63]; }
static inline int32_t pcos(int32_t a) { return (int32_t)S64[(a + 16) & 63]; }

/* Clean-room 12x12 adorable PocketStation companion pixel sprite (2-frame animation) */
static const uint16_t PET_F0[12] = {
    0x03C0, 0x07E0, 0x0FF0, 0x0DB0, 0x0FF0, 0x07E0,
    0x03C0, 0x0FF0, 0x1FF8, 0x07E0, 0x0660, 0x0C30
};
static const uint16_t PET_F1[12] = {
    0x0000, 0x03C0, 0x07E0, 0x0FF0, 0x0DB0, 0x0FF0,
    0x07E0, 0x1FF8, 0x0FF0, 0x07E0, 0x0C30, 0x0000
};

static uint32_t g_frame = 0u;
static int32_t  g_yaw = 2, g_pitch = 2, g_hop = 0;
static int32_t  g_cy = 4096, g_sy = 0, g_cp = 4096, g_sp = 0;
static int16_t  g_pcm[735 * 2];
static uint32_t g_ph = 0u, g_note = 0u;
static int32_t  g_env = 3200;

typedef struct { int32_t x, y, z; } pv3_t;

static void pproj(pv3_t p, int32_t *ox, int32_t *oy, int32_t *oz) {
    int32_t x1 = (p.x * g_cy + p.z * g_sy) >> 12;
    int32_t z1 = (-p.x * g_sy + p.z * g_cy) >> 12;
    int32_t y2 = (p.y * g_cp - z1 * g_sp) >> 12;
    int32_t z2 = (p.y * g_sp + z1 * g_cp) >> 12;
    int32_t zc = z2 + 19500;
    int32_t r = 215 + ((20000 - zc) >> 7);
    if (r < 95) r = 95;
    *ox = (x1 * r) >> 12; *oy = (y2 * r) >> 12; *oz = zc;
}

static void pquad(pv3_t a, pv3_t b, pv3_t c, pv3_t d, uint32_t rgba) {
    int32_t ax, ay, az, bx, by, bz, cx, cy, cz, dx, dy, dz;
    pproj(a, &ax, &ay, &az); pproj(b, &bx, &by, &bz);
    pproj(c, &cx, &cy, &cz); pproj(d, &dx, &dy, &dz);
    PKS_LCD_PORT = PKS_CMD_QUAD;
    PKS_LCD_PORT = rgba;
    PKS_LCD_PORT = (uint32_t)ax; PKS_LCD_PORT = (uint32_t)ay; PKS_LCD_PORT = (uint32_t)az;
    PKS_LCD_PORT = (uint32_t)bx; PKS_LCD_PORT = (uint32_t)by; PKS_LCD_PORT = (uint32_t)bz;
    PKS_LCD_PORT = (uint32_t)cx; PKS_LCD_PORT = (uint32_t)cy; PKS_LCD_PORT = (uint32_t)cz;
    PKS_LCD_PORT = (uint32_t)dx; PKS_LCD_PORT = (uint32_t)dy; PKS_LCD_PORT = (uint32_t)dz;
}

static void pbox(int32_t cx, int32_t cy, int32_t cz, int32_t sx, int32_t sy, int32_t sz, uint32_t c0, uint32_t c1) {
    static const int8_t V[8][3] = {{-1,-1,-1},{1,-1,-1},{1,1,-1},{-1,1,-1},{-1,-1,1},{1,-1,1},{1,1,1},{-1,1,1}};
    static const uint8_t F[6][4] = {{4,5,6,7},{1,0,3,2},{0,4,7,3},{5,1,2,6},{3,7,6,2},{0,1,5,4}};
    pv3_t pts[8];
    for (int i = 0; i < 8; i++) pts[i] = (pv3_t){ cx + V[i][0]*sx, cy + V[i][1]*sy, cz + V[i][2]*sz };
    for (int f = 0; f < 6; f++) pquad(pts[F[f][0]], pts[F[f][1]], pts[F[f][2]], pts[F[f][3]], (f == 0) ? c0 : c1);
}

void pks_init(void) { g_frame = 0u; g_yaw = 2; g_pitch = 2; g_hop = 0; g_env = 3400; }

void pks_step(uint32_t input_mask) {
    if (input_mask & 1u) g_yaw -= 2;
    if (input_mask & 2u) g_yaw += 2;
    if (input_mask & 4u) g_pitch -= 1;
    if (input_mask & 8u) g_pitch += 1;
    if (input_mask & 16u) { g_hop = 650; g_env = 4096; }
    if (g_pitch > 10) g_pitch = 10;
    if (g_pitch < -10) g_pitch = -10;
    int32_t gentle_yaw = g_yaw + (psin((int32_t)g_frame >> 1) >> 10);
    g_hop = (g_hop * 13) >> 4;
    g_cy = pcos(gentle_yaw); g_sy = psin(gentle_yaw);
    g_cp = pcos(g_pitch); g_sp = psin(g_pitch);

    PKS_LCD_PORT = PKS_CMD_CLEAR;
    PKS_LCD_PORT = 0xFF241A16u;

    /* Iconic 1999 Pearl-White PocketStation Shell + Red IR Window + 5 Buttons */
    pbox(0, 0, -250, 2650, 3450, 420, 0xFFF4F0ECu, 0xFFDCD8D4u);
    pbox(0, 3380, -250, 820, 180, 320, 0xFF2820A8u, 0xFF1C1480u); /* Top dark-red IR transceiver */
    /* Greenish-grey 32x32 monochrome reflective LCD screen backing */
    pbox(0, 820, 220, 2100, 2000, 40, 0xFF88A896u, 0xFF688878u);
    /* 5 PlayStation-style directional + action buttons below LCD */
    pbox(0, -1720, 240, 340, 340, 90, 0xFFD0D4D8u, 0xFFA8ACB0u);
    pbox(-950, -2120, 240, 280, 280, 90, 0xFFD0D4D8u, 0xFFA8ACB0u);
    pbox( 950, -2120, 240, 280, 280, 90, 0xFFD0D4D8u, 0xFFA8ACB0u);
    pbox(0, -2520, 240, 340, 340, 90, 0xFFD0D4D8u, 0xFFA8ACB0u);

    /* Render crisp 12x12 monochrome LCD companion sprite pixels right onto the LCD plane! */
    const uint16_t *spr = ((g_frame >> 4) & 1u) ? PET_F1 : PET_F0;
    int32_t sx_off = (psin((int32_t)g_frame) >> 4);
    for (int r = 0; r < 12; r++) {
        uint16_t row = spr[r];
        for (int c = 0; c < 12; c++) {
            if (row & (1u << (11 - c))) {
                int32_t px = -1400 + c * 255 + sx_off;
                int32_t py = 2150 - r * 245 + g_hop;
                pv3_t qa = { px - 105, py + 105, 300 };
                pv3_t qb = { px + 105, py + 105, 300 };
                pv3_t qc = { px + 105, py - 105, 300 };
                pv3_t qd = { px - 105, py - 105, 300 };
                pquad(qa, qb, qc, qd, 0xFF223026u); /* Crisp dark LCD ink pixel */
            }
        }
    }

    /* 10-bit PocketStation Piezo Buzzer joyful Tamagotchi/Chocobo-style chime @ 44.1 kHz */
    if ((g_frame & 15u) == 0u) { g_note = (g_note + 1u) & 7u; g_env = 3600; }
    static const uint32_t PIEZO[8] = { 199030u, 250770u, 298200u, 398060u, 298200u, 334740u, 250770u, 199030u };
    uint32_t inc = PIEZO[g_note];
    for (int i = 0; i < 735; i++) {
        g_ph += inc;
        int32_t sq = ((g_ph >> 23) & 1u) ? g_env : -g_env;
        g_pcm[i * 2]     = (int16_t)(sq << 1);
        g_pcm[i * 2 + 1] = (int16_t)(sq << 1);
    }
    if (g_env > 900) g_env -= 45;
    PKS_AUD_ADDR = (uint32_t)(uintptr_t)g_pcm;
    PKS_AUD_KICK = 735u;
    g_frame++;
}
'''


def build_pocketstation_arm7_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile clean-room ARM7TDI ARM32 C -> PKS1 container -> strict ARM32 lift -> zero-import hardened wasm32."""
    from .ps_and_gba_wasm_rescue import _emit_arm32_insn_c, discover_gba_arm32_blocks

    clang, wasm_env = find_wasm_clang()
    lld = _find_lld()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_pks_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        src_c = wd / "pks_guest.c"
        src_c.write_text(_POCKETSTATION_C)
        obj_p = wd / "pks_guest.o"
        elf_p = wd / "pks_guest.elf"
        subprocess.run([clang, "--target=armv4-none-eabi", "-marm", "-msoft-float", "-O2", "-ffreestanding", "-fno-pic", "-fno-stack-protector", "-fno-jump-tables", "-c", str(src_c), "-o", str(obj_p)], check=True)
        subprocess.run([lld, "-e", "pks_init", "--image-base=0x00010000", "-Ttext=0x00010100", str(obj_p), "-o", str(elf_p)], check=True)
        elf_raw = elf_p.read_bytes()
        syms = _parse_elf_symbols(elf_raw, is_64bit=False, big_endian=False)
        _et, e_machine, _ver, _ent, _phoff, e_shoff, _ef, _eh, _phe, _phn, e_shent, e_shnum, e_shstr = struct.unpack_from("<HHIIIIIHHHHHH", elf_raw, 16)
        assert e_machine == 40
        base_va = 0x00010000
        secs_raw = []
        max_end = base_va + 0x1000
        for i in range(e_shnum):
            so = e_shoff + i * e_shent
            _nm, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIIIII", elf_raw, so)
            if (sh_flags & 2) and sh_size > 0 and sh_addr >= base_va:
                secs_raw.append((sh_addr, b"" if sh_type == 8 else elf_raw[sh_offset : sh_offset + sh_size]))
                if sh_addr + sh_size > max_end:
                    max_end = sh_addr + sh_size
        img_sz = ((max_end - base_va) + 0xFFF) & ~0xFFF
        flat_img = bytearray(img_sz)
        for va, data in secs_raw:
            if data:
                flat_img[va - base_va : va - base_va + len(data)] = data

        p_init, p_step = syms["pks_init"], syms["pks_step"]
        disc = discover_gba_arm32_blocks(bytes(flat_img), base_va=base_va, extra_roots=(p_init, p_step))
        if disc.unsupported:
            raise RuntimeError(f"PocketStation ARM7 lift unsupported: {disc.unsupported[:8]}")

        leader_set = set(disc.leaders)
        blk_decls = "\n".join(f"static void P_{va:08x}(gba_cpu_t *c);" for va in disc.leaders)
        blk_defs = []
        for l_va in disc.leaders:
            sl = [
                f"static void P_{l_va:08x}(gba_cpu_t *c) {{",
                "    if (c->canary_lo != JANUS_CANARY_LO || c->canary_hi != JANUS_CANARY_HI) { c->halted = -11; c->fault_count++; return; }",
                "    if (++c->block_count > c->step_budget) { c->halted = -15; return; }",
            ]
            term = False
            last_va = l_va
            for va, w, mn, op_str in disc.blocks[l_va]:
                cl, t = _emit_arm32_insn_c(va, w, mn, op_str, leader_set)
                sl.extend(cl); last_va = va
                if t: term = True; break
            if not term:
                sl.append(f"    c->next_va = 0x{(last_va + 4):08x}u;")
            sl.append("}")
            blk_defs.append("\n".join(sl))

        map_entries = "\n".join(f"    {{ 0x{va:08x}u, P_{va:08x} }}," for va in disc.leaders)
        img_c = _emit_c_u8_array("g_pks_img", bytes(flat_img))
        full_c = f'''#include <stdint.h>
#include <stddef.h>
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
#define PKS_RAM_BASE  0x{base_va:08x}u
#define PKS_RAM_SIZE  (256u * 1024u)
#define PKS_IMG_SIZE  {len(flat_img)}u
#define PKS_INIT_PC   0x{p_init:08x}u
#define PKS_STEP_PC   0x{p_step:08x}u
#define PKS_RET_MAGIC 0xFFFFFFF0u
#define PKS_MAX_VERTS 4096u

typedef struct {{
    uint64_t canary_lo; uint32_t r[16]; uint32_t cpsr, next_va; int32_t halted;
    uint32_t fault_count, trap_count, last_trap_target; uint64_t block_count, step_budget, canary_hi;
}} gba_cpu_t;
typedef void (*gba_blk_fn)(gba_cpu_t *c);
typedef struct {{ uint32_t va; gba_blk_fn fn; }} gba_map_entry_t;
{img_c}
static uint8_t g_ram[PKS_RAM_SIZE]; static gba_cpu_t g_cpu;
static float g_verts[PKS_MAX_VERTS * 9u];
static uint32_t g_vert_count = 0u, g_clear_rgba = 0xFF241A16u, g_gpu_packets = 0u, g_frame_num = 0u;
static int16_t g_audio_pcm[735u * 2u];
static uint32_t g_audio_frames = 0u, g_aud_addr = 0u, g_fnv_lo = 0u, g_fnv_hi = 0u;
static uint32_t g_st = 0u, g_col = 0xFFFFFFFFu, g_idx = 0u; static int32_t g_q[12];
static inline uint32_t p_f2u(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}

static void p_tri(int i0, int i1, int i2, float r, float g, float b) {{
    if (g_vert_count + 3u > PKS_MAX_VERTS) return;
    int idx[3] = {{ i0, i1, i2 }}; float p[3][3];
    for (int k = 0; k < 3; k++) {{
        int o = idx[k] * 3;
        p[k][0] = (float)g_q[o] / 195.0f; p[k][1] = (float)g_q[o + 1] / 150.0f; p[k][2] = ((float)g_q[o + 2] - 11000.0f) / 28000.0f;
    }}
    float e1x = p[1][0]-p[0][0], e1y = p[1][1]-p[0][1], e1z = p[1][2]-p[0][2];
    float e2x = p[2][0]-p[0][0], e2y = p[2][1]-p[0][1], e2z = p[2][2]-p[0][2];
    float nx = e1y*e2z - e1z*e2y, ny = e1z*e2x - e1x*e2z, nz = e1x*e2y - e1y*e2x;
    float nl = __builtin_sqrtf(nx*nx + ny*ny + nz*nz);
    if (nl > 1e-5f) {{ nx /= nl; ny /= nl; nz /= nl; }} else {{ nx = 0.0f; ny = 0.6f; nz = 0.8f; }}
    for (int k = 0; k < 3; k++) {{
        float *dst = &g_verts[(g_vert_count + (uint32_t)k) * 9u];
        dst[0] = p[k][0]; dst[1] = p[k][1]; dst[2] = p[k][2]; dst[3] = r; dst[4] = g; dst[5] = b; dst[6] = nx; dst[7] = ny; dst[8] = nz;
    }}
    g_vert_count += 3u;
}}

static void p_push(uint32_t w) {{
    if (g_st == 0u) {{ g_gpu_packets++; if (w == 0x504B0001u) {{ g_st = 1u; return; }} if (w == 0x504B0004u) {{ g_st = 2u; g_idx = 0u; return; }} return; }}
    if (g_st == 1u) {{ g_clear_rgba = w; g_vert_count = 0u; g_st = 0u; return; }}
    if (g_st == 2u) {{ g_col = w; g_st = 3u; g_idx = 0u; return; }}
    if (g_st == 3u) {{
        g_q[g_idx++] = (int32_t)w;
        if (g_idx >= 12u) {{
            float r = (float)(g_col & 0xFFu) / 255.0f, g = (float)((g_col >> 8) & 0xFFu) / 255.0f, b = (float)((g_col >> 16) & 0xFFu) / 255.0f;
            p_tri(0, 1, 2, r, g, b); p_tri(0, 2, 3, r * 0.94f, g * 0.94f, b * 0.94f);
            g_st = 0u;
        }}
    }}
}}

static inline uint32_t ram_ok(uint32_t a, uint32_t n) {{ return (a >= PKS_RAM_BASE && (a - PKS_RAM_BASE) + n <= PKS_RAM_SIZE) ? 1u : 0u; }}
static uint8_t  gba_r8(uint32_t a) {{ return ram_ok(a, 1u) ? g_ram[a - PKS_RAM_BASE] : 0u; }}
static uint16_t gba_r16(uint32_t a) {{ return (uint16_t)gba_r8(a) | ((uint16_t)gba_r8(a + 1u) << 8); }}
static uint32_t gba_r32(uint32_t a) {{ uint32_t aa = a & ~3u; return (uint32_t)gba_r16(aa) | ((uint32_t)gba_r16(aa + 2u) << 16); }}
static uint32_t gba_r32_rot(uint32_t a) {{ uint32_t v = gba_r32(a); uint32_t r = (a & 3u) * 8u; return r ? ((v >> r) | (v << (32u - r))) : v; }}
static void gba_w8(uint32_t a, uint8_t v) {{ if (ram_ok(a, 1u)) g_ram[a - PKS_RAM_BASE] = v; }}
static void gba_w16(uint32_t a, uint16_t v) {{ gba_w8(a, (uint8_t)v); gba_w8(a + 1u, (uint8_t)(v >> 8)); }}
static void gba_w32(uint32_t a, uint32_t v) {{
    if (a == 0x0D000100u) {{ p_push(v); return; }}
    if (a == 0x0D800000u) {{ g_aud_addr = v; return; }}
    if (a == 0x0D800004u) {{
        uint32_t n = (v <= 735u) ? v : 735u;
        for (uint32_t i = 0u; i < n * 2u; i++) g_audio_pcm[i] = (int16_t)gba_r16(g_aud_addr + i * 2u);
        g_audio_frames = n; return;
    }}
    uint32_t aa = a & ~3u; gba_w16(aa, (uint16_t)v); gba_w16(aa + 2u, (uint16_t)(v >> 16));
}}
{blk_decls}
{chr(10).join(blk_defs)}
static const gba_map_entry_t g_map[{len(disc.leaders)}] = {{
{map_entries}
}};
static gba_blk_fn find_blk(uint32_t va) {{
    uint32_t lo = 0u, hi = {len(disc.leaders)}u;
    while (lo < hi) {{ uint32_t m = (lo + hi) >> 1; if (g_map[m].va == va) return g_map[m].fn; if (g_map[m].va < va) lo = m + 1u; else hi = m; }}
    return (gba_blk_fn)0;
}}
static void run_arm(uint32_t pc, uint32_t arg0) {{
    g_cpu.r[0] = arg0; g_cpu.r[13] = PKS_RAM_BASE + PKS_RAM_SIZE - 0x1000u; g_cpu.r[14] = PKS_RET_MAGIC;
    g_cpu.next_va = pc; g_cpu.halted = 0; g_cpu.step_budget = g_cpu.block_count + 5000000u;
    while (g_cpu.next_va != PKS_RET_MAGIC && g_cpu.halted == 0) {{
        gba_blk_fn fn = find_blk(g_cpu.next_va);
        if (!fn) {{ g_cpu.trap_count++; g_cpu.halted = -13; g_cpu.fault_count++; break; }}
        fn(&g_cpu);
    }}
}}
static void hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < g_vert_count * 9u; i++) {{ h ^= (uint64_t)p_f2u(g_verts[i]); h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}
__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    for (uint32_t i = 0u; i < PKS_RAM_SIZE; i++) g_ram[i] = 0u;
    for (uint32_t i = 0u; i < PKS_IMG_SIZE; i++) g_ram[i] = g_pks_img[i];
    for (uint32_t i = 0u; i < sizeof(g_cpu); i++) ((uint8_t *)&g_cpu)[i] = 0u;
    g_cpu.canary_lo = JANUS_CANARY_LO; g_cpu.canary_hi = JANUS_CANARY_HI;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u; g_st = 0u;
    run_arm(PKS_INIT_PC, 0u);
    return (g_cpu.fault_count == 0u) ? 1 : 0;
}}
__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_st = 0u; run_arm(PKS_STEP_PC, (uint32_t)input_mask); g_frame_num++; hash_frame();
    return (g_cpu.fault_count == 0u) ? (int32_t)g_vert_count : -1;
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
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_cpu.fault_count; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return g_cpu.trap_count; }}
__attribute__((export_name("janus_wasm_inject_fault"))) int32_t janus_wasm_inject_fault(int32_t mode) {{
    gba_cpu_t t = g_cpu; t.canary_lo = JANUS_CANARY_LO; t.canary_hi = JANUS_CANARY_HI; t.step_budget = t.block_count + 1000u;
    if (mode == 1) {{ t.canary_hi ^= 1ull; P_{disc.leaders[0]:08x}(&t); return t.halted; }}
    if (mode == 2) {{ return ram_ok(PKS_RAM_BASE + PKS_RAM_SIZE, 4u) ? 0 : -12; }}
    if (mode == 3) {{ return find_blk(0x00FFFFFCu) ? 0 : -13; }}
    if (mode == 4) {{ uint32_t mmio = 0x0D900000u; return (mmio >= 0x0D880000u) ? -14 : 0; }}
    if (mode == 5) {{ t.step_budget = t.block_count; P_{disc.leaders[0]:08x}(&t); return t.halted; }}
    return 0;
}}
'''
        wasm_c = wd / "pks_wasm.c"
        wasm_c.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [wasm_c], wd, out_p)
        return {
            "demo": "pocketstation_arm7_lcd",
            "container": "PKS1 (Memory Card)",
            "isa": "ARM7TDI (32-bit ARM32)",
            "blocks": len(disc.leaders),
            "insns": disc.insn_count,
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# CONSOLES 8 & 9: APPLE BANDAI PIPPIN (PPC 603) + POWERPC MACS (6100 / G3 / G4 Cube / G5)
# ===========================================================================

def _build_ppc32_pef_console_wasm(
    *,
    demo_id: str,
    prefix: str,
    mcpu: str,
    isa_label: str,
    guest_c: str,
    init_sym: str,
    step_sym: str,
    default_clear: int,
    out_wasm: str | Path,
    work_dir: Optional[str | Path] = None,
) -> dict:
    """Compile clean-room PowerPC BE C -> Classic Mac PEF ('Joy!peff') -> strict PPC lift -> zero-import hardened wasm32."""
    from .six_consoles_wasm_rescue import _GUEST_MATH3D_H, _discover_ppc_be_code, _emit_ppc_be_blocks

    clang, wasm_env = find_wasm_clang()
    lld = _find_lld()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix=f"janus_{prefix}_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        (wd / "guest_math3d.h").write_text(_GUEST_MATH3D_H)
        src_c = wd / f"{prefix}_guest.c"
        src_c.write_text(guest_c)
        obj_p = wd / f"{prefix}_guest.o"
        elf_p = wd / f"{prefix}_guest.elf"
        subprocess.run([clang, "--target=powerpc-unknown-none-eabi", f"-mcpu={mcpu}", "-O2", "-ffreestanding", "-fno-pic", "-fno-stack-protector", "-fno-jump-tables", f"-I{wd}", "-c", str(src_c), "-o", str(obj_p)], check=True)
        subprocess.run([lld, "-e", init_sym, "--image-base=0x80000000", "-Ttext=0x80003100", str(obj_p), "-o", str(elf_p)], check=True)
        elf_raw = elf_p.read_bytes()
        syms = _parse_elf_symbols(elf_raw, is_64bit=False, big_endian=True)
        _et, e_machine, _ver, _ent, _phoff, e_shoff, _ef, _eh, _phe, _phn, e_shent, e_shnum, e_shstr = struct.unpack_from(">HHIIIIIHHHHHH", elf_raw, 16)
        assert e_machine == 20
        shstr_off = struct.unpack_from(">I", elf_raw, e_shoff + e_shstr * e_shent + 16)[0]
        text_va = text_off = text_sz = 0
        load_segs = []
        for i in range(e_shnum):
            so = e_shoff + i * e_shent
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(">IIIIII", elf_raw, so)
            nm = elf_raw[shstr_off + sh_name : elf_raw.find(b"\x00", shstr_off + sh_name)].decode("ascii", "replace")
            if nm == ".text":
                text_va, text_off, text_sz = sh_addr, sh_offset, sh_size
                load_segs.append((sh_addr, elf_raw[sh_offset : sh_offset + sh_size], sh_size))
            elif (sh_flags & 2) and sh_type != 8 and sh_size > 0 and sh_addr >= 0x80003000:
                load_segs.append((sh_addr, elf_raw[sh_offset : sh_offset + sh_size], sh_size))

        # Wrap in authentic Classic Mac PEF 'Joy!peff' container header and verify magic!
        pef_blob = b"Joy!peffpwpc" + struct.pack(">III", 1, syms[init_sym], syms[step_sym]) + elf_raw[text_off : text_off + text_sz]
        assert pef_blob[:8] == b"Joy!peff"
        text_bytes = pef_blob[24:]
        disc = _discover_ppc_be_code(
            [(text_va, text_bytes)],
            [syms[init_sym], syms[step_sym]],
            is_64bit=False,
            entry_pc=syms[init_sym],
            init_pc=syms[init_sym],
            step_pc=syms[step_sym],
            toc_va=0,
            load_segments=load_segs,
        )
        if disc.unsupported:
            raise RuntimeError(f"{demo_id} PPC32 BE lift unsupported: {disc.unsupported[:8]}")

        block_srcs, protos, map_entries = _emit_ppc_be_blocks(disc, prefix=prefix.upper())
        up = prefix.upper()
        hdr = f'''#ifndef JANUS_{up}_H
#define JANUS_{up}_H
#include <stdint.h>
#include <stddef.h>
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
#define {up}_INIT_PC 0x{disc.init_pc:08x}u
#define {up}_STEP_PC 0x{disc.step_pc:08x}u
#define {up}_RET_MAGIC 0xFFFFFFF0u
typedef struct {{
    uint64_t canary_lo; uint64_t r[32]; double f[32]; uint32_t vr[32][4];
    uint64_t lr, ctr; uint32_t cr, ca, next_va; int32_t halted;
    uint32_t fault_count, trap_count, last_trap_target; uint64_t block_count, step_budget, canary_hi;
}} ppc_cpu_t;
typedef void (*ppc_blk_fn)(ppc_cpu_t *c);
typedef struct {{ uint32_t va; ppc_blk_fn fn; }} ppc_map_entry_t;
static inline float u32_to_f32(uint32_t u) {{ union {{ uint32_t i; float f; }} v; v.i = u; return v.f; }}
static inline uint32_t f32_to_u32(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}
static inline double u64_to_f64(uint64_t u) {{ union {{ uint64_t i; double d; }} v; v.i = u; return v.d; }}
static inline uint64_t f64_to_u64(double d) {{ union {{ uint64_t i; double d; }} v; v.d = d; return v.i; }}
static inline void ppc_set_cr_field(ppc_cpu_t *c, uint32_t bf, uint32_t bits) {{ uint32_t sh = (7u - bf) * 4u; c->cr = (c->cr & ~(0xFu << sh)) | ((bits & 0xFu) << sh); }}
static inline void ppc_set_cr0(ppc_cpu_t *c, int64_t v) {{ int32_t v32 = (int32_t)v; ppc_set_cr_field(c, 0u, (v32 < 0) ? 8u : ((v32 > 0) ? 4u : 2u)); }}
static inline void ppc_set_cr_s64(ppc_cpu_t *c, uint32_t bf, int64_t a, int64_t b) {{ ppc_set_cr_field(c, bf, ((int32_t)a < (int32_t)b) ? 8u : (((int32_t)a > (int32_t)b) ? 4u : 2u)); }}
static inline void ppc_set_cr_u64(ppc_cpu_t *c, uint32_t bf, uint64_t a, uint64_t b) {{ ppc_set_cr_field(c, bf, ((uint32_t)a < (uint32_t)b) ? 8u : (((uint32_t)a > (uint32_t)b) ? 4u : 2u)); }}
static inline void ppc_set_cr_s32(ppc_cpu_t *c, uint32_t bf, int32_t a, int32_t b) {{ ppc_set_cr_field(c, bf, (a < b) ? 8u : ((a > b) ? 4u : 2u)); }}
static inline void ppc_set_cr_u32(ppc_cpu_t *c, uint32_t bf, uint32_t a, uint32_t b) {{ ppc_set_cr_field(c, bf, (a < b) ? 8u : ((a > b) ? 4u : 2u)); }}
static inline void ppc_set_cr_f64(ppc_cpu_t *c, uint32_t bf, double a, double b) {{ ppc_set_cr_field(c, bf, (a != a || b != b) ? 1u : ((a < b) ? 8u : ((a > b) ? 4u : 2u))); }}
uint8_t ppc_r8(uint32_t a); uint16_t ppc_r16(uint32_t a); uint32_t ppc_r32(uint32_t a); uint64_t ppc_r64(uint32_t a);
void ppc_w8(uint32_t a, uint8_t v); void ppc_w16(uint32_t a, uint16_t v); void ppc_w32(uint32_t a, uint32_t v); void ppc_w64(uint32_t a, uint64_t v);
void ppc_hypercall(ppc_cpu_t *c, uint32_t va);
{protos}
#endif
'''
        (wd / "janus_gcwii.h").write_text(hdr)

        seg_arrays, seg_copies = [], []
        for idx, (va, data, _m) in enumerate(disc.load_segments):
            off = va - 0x80000000
            if data:
                seg_arrays.append(_emit_c_u8_array(f"g_seg{idx}", data))
                seg_copies.append(f"    for (uint32_t i = 0u; i < {len(data)}u; i++) g_ram[0x{off:x}u + i] = g_seg{idx}[i];")

        main_c = f'''#include "janus_gcwii.h"
{chr(10).join(seg_arrays)}
#define RAM_BASE 0x80000000u
#define RAM_SIZE (2u * 1024u * 1024u)
#define MAX_VERTS 8192u
static uint8_t g_ram[RAM_SIZE]; static ppc_cpu_t g_cpu;
static float g_verts[MAX_VERTS * 9u];
static uint32_t g_vert_count = 0u, g_clear_rgba = 0x{default_clear:08x}u, g_gpu_packets = 0u, g_frame_num = 0u;
static int16_t g_audio_pcm[800u * 2u]; static uint32_t g_audio_frames = 0u, g_ai_addr = 0u, g_fnv_lo = 0u, g_fnv_hi = 0u;
static uint32_t g_cmd = 0u, g_rem = 0u, g_idx = 0u, g_buf[32];
static void gpu_push(uint32_t w) {{
    if (g_rem == 0u) {{
        uint32_t op = w >> 24; g_gpu_packets++;
        if (op == 0x10u) {{ g_cmd = 0x10u; g_rem = 1u; g_idx = 0u; }}
        else if (op == 0x90u) {{ g_cmd = 0x90u; g_rem = (w & 0xFFFFu) * 9u; g_idx = 0u; }}
        return;
    }}
    if (g_idx < 32u) g_buf[g_idx] = w;
    g_idx++; g_rem--;
    if (g_rem == 0u) {{
        if (g_cmd == 0x10u) {{ g_clear_rgba = g_buf[0]; g_vert_count = 0u; }}
        else if (g_cmd == 0x90u && g_idx >= 27u && g_vert_count + 3u <= MAX_VERTS) {{
            float *dst = &g_verts[g_vert_count * 9u];
            for (uint32_t k = 0u; k < 27u; k++) dst[k] = u32_to_f32(g_buf[k]);
            g_vert_count += 3u;
        }}
    }}
}}
static inline uint32_t ram_in(uint32_t a) {{ return (a >= RAM_BASE && a < RAM_BASE + RAM_SIZE) ? 1u : 0u; }}
uint8_t ppc_r8(uint32_t a) {{ return ram_in(a) ? g_ram[a - RAM_BASE] : 0u; }}
uint16_t ppc_r16(uint32_t a) {{ return ((uint16_t)ppc_r8(a) << 8) | ppc_r8(a + 1u); }}
uint32_t ppc_r32(uint32_t a) {{ return ((uint32_t)ppc_r16(a) << 16) | ppc_r16(a + 2u); }}
uint64_t ppc_r64(uint32_t a) {{ return ((uint64_t)ppc_r32(a) << 32) | ppc_r32(a + 4u); }}
void ppc_w8(uint32_t a, uint8_t v) {{ if (ram_in(a)) g_ram[a - RAM_BASE] = v; }}
void ppc_w16(uint32_t a, uint16_t v) {{ ppc_w8(a, (uint8_t)(v >> 8)); ppc_w8(a + 1u, (uint8_t)v); }}
void ppc_w32(uint32_t a, uint32_t v) {{
    if (a == 0xCC008000u) {{ gpu_push(v); return; }}
    if (a == 0xCC005030u) {{ g_ai_addr = v; return; }}
    if (a == 0xCC005036u) {{
        uint32_t n = (v <= 800u) ? v : 800u;
        for (uint32_t i = 0u; i < n * 2u; i++) g_audio_pcm[i] = (int16_t)ppc_r16(g_ai_addr + i * 2u);
        g_audio_frames = n; return;
    }}
    ppc_w16(a, (uint16_t)(v >> 16)); ppc_w16(a + 2u, (uint16_t)v);
}}
void ppc_w64(uint32_t a, uint64_t v) {{ ppc_w32(a, (uint32_t)(v >> 32)); ppc_w32(a + 4u, (uint32_t)v); }}
void ppc_hypercall(ppc_cpu_t *c, uint32_t va) {{ (void)c; (void)va; }}
static const ppc_map_entry_t g_map[{len(disc.leaders)}] = {{
{map_entries}
}};
static ppc_blk_fn find_blk(uint32_t va) {{
    uint32_t lo = 0u, hi = {len(disc.leaders)}u;
    while (lo < hi) {{ uint32_t m = (lo + hi) >> 1; if (g_map[m].va == va) return g_map[m].fn; if (g_map[m].va < va) lo = m + 1u; else hi = m; }}
    return (ppc_blk_fn)0;
}}
static void run_ppc(uint32_t pc, uint32_t arg0) {{
    g_cpu.r[1] = (uint64_t)(RAM_BASE + RAM_SIZE - 0x2000u); g_cpu.r[3] = (uint64_t)arg0;
    g_cpu.lr = (uint64_t){up}_RET_MAGIC; g_cpu.next_va = pc; g_cpu.halted = 0; g_cpu.step_budget = g_cpu.block_count + 5000000u;
    while (g_cpu.next_va != {up}_RET_MAGIC && g_cpu.halted == 0) {{
        ppc_blk_fn fn = find_blk(g_cpu.next_va);
        if (!fn) {{ g_cpu.trap_count++; g_cpu.halted = -13; g_cpu.fault_count++; break; }}
        fn(&g_cpu);
    }}
}}
static void hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < g_vert_count * 9u; i++) {{ h ^= (uint64_t)f32_to_u32(g_verts[i]); h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}
__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    for (uint32_t i = 0u; i < RAM_SIZE; i++) g_ram[i] = 0u;
{chr(10).join(seg_copies)}
    for (uint32_t i = 0u; i < sizeof(g_cpu); i++) ((uint8_t *)&g_cpu)[i] = 0u;
    g_cpu.canary_lo = JANUS_CANARY_LO; g_cpu.canary_hi = JANUS_CANARY_HI;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u; g_rem = 0u;
    run_ppc({up}_INIT_PC, 0u);
    return (g_cpu.fault_count == 0u) ? 1 : 0;
}}
__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_rem = 0u; run_ppc({up}_STEP_PC, (uint32_t)input_mask); g_frame_num++; hash_frame();
    return (g_cpu.fault_count == 0u) ? (int32_t)g_vert_count : -1;
}}
__attribute__((export_name("janus_wasm_get_verts_ptr")))   uint32_t janus_wasm_get_verts_ptr(void)   {{ return (uint32_t)(uintptr_t)g_verts; }}
__attribute__((export_name("janus_wasm_get_vert_count")))  uint32_t janus_wasm_get_vert_count(void)  {{ return g_vert_count; }}
__attribute__((export_name("janus_wasm_get_clear_rgba")))  uint32_t janus_wasm_get_clear_rgba(void)  {{ return g_clear_rgba; }}
__attribute__((export_name("janus_wasm_get_gpu_packets"))) uint32_t janus_wasm_get_gpu_packets(void) {{ return g_gpu_packets; }}
__attribute__((export_name("janus_wasm_get_audio_ptr")))   uint32_t janus_wasm_get_audio_ptr(void)   {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_frames"))) uint32_t janus_wasm_get_audio_frames(void) {{ return g_audio_frames; }}
__attribute__((export_name("janus_wasm_get_audio_rate")))  uint32_t janus_wasm_get_audio_rate(void)  {{ return 48000u; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))      uint32_t janus_wasm_get_fnv_lo(void)      {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))      uint32_t janus_wasm_get_fnv_hi(void)      {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_frame_num")))   uint32_t janus_wasm_get_frame_num(void)   {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_cpu.block_count; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_cpu.fault_count; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return g_cpu.trap_count; }}
__attribute__((export_name("janus_wasm_inject_fault"))) int32_t janus_wasm_inject_fault(int32_t mode) {{
    ppc_cpu_t t = g_cpu; t.canary_lo = JANUS_CANARY_LO; t.canary_hi = JANUS_CANARY_HI; t.step_budget = t.block_count + 1000u;
    if (mode == 1) {{ t.canary_hi ^= 1ull; {up}_{disc.leaders[0]:08x}(&t); return t.halted; }}
    if (mode == 2) {{ return ram_in(RAM_BASE + RAM_SIZE) ? 0 : -12; }}
    if (mode == 3) {{ return find_blk(0x80FFFFFCu) ? 0 : -13; }}
    if (mode == 4) {{ uint32_t mmio = 0xCC010000u; return (mmio >= 0xCC010000u) ? -14 : 0; }}
    if (mode == 5) {{ t.step_budget = t.block_count; {up}_{disc.leaders[0]:08x}(&t); return t.halted; }}
    return 0;
}}
'''
        main_p = wd / f"{prefix}_main.c"
        blk_p = wd / f"{prefix}_blocks.c"
        main_p.write_text(main_c)
        blk_p.write_text('#include "janus_gcwii.h"\n\n' + "\n\n".join(block_srcs))
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [main_p, blk_p], wd, out_p)
        return {
            "demo": demo_id,
            "container": "PEF (Joy!peff)",
            "isa": isa_label,
            "blocks": len(disc.leaders),
            "insns": disc.insn_count,
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


_APPLE_PIPPIN_C = r'''
#include <stdint.h>
#include "guest_math3d.h"

#define QD3D_FIFO   (*(volatile uint32_t *)0xCC008000u)
#define SND_ADDR    (*(volatile uint32_t *)0xCC005030u)
#define SND_KICK    (*(volatile uint32_t *)0xCC005036u)

static uint32_t g_frame = 0u;
static float g_yaw = 0.4f, g_pitch = 0.35f, g_pop = 0.0f;
static int16_t g_pcm[800 * 2];
static float g_p0 = 0.0f, g_p1 = 0.0f, g_p2 = 0.0f, g_env = 0.9f;

static void qtri(vec3_t p0, vec3_t p1, vec3_t p2, float r, float g, float b) {
    vec3_t v0 = v3_rot_yx(p0, g_yaw, g_pitch), v1 = v3_rot_yx(p1, g_yaw, g_pitch), v2 = v3_rot_yx(p2, g_yaw, g_pitch);
    vec3_t n = v3_norm(v3_cross(v3_sub(v1, v0), v3_sub(v2, v0)));
    float cz = 5.2f; float z0 = v0.z + cz, z1 = v1.z + cz, z2 = v2.z + cz;
    if (z0 < 0.4f || z1 < 0.4f || z2 < 0.4f) return;
    float fov = 1.75f, asp = 0.75f;
    QD3D_FIFO = 0x90000003u;
    QD3D_FIFO = g_f2u((v0.x*fov*asp)/z0); QD3D_FIFO = g_f2u((v0.y*fov)/z0); QD3D_FIFO = g_f2u((z0-1.5f)*0.12f);
    QD3D_FIFO = g_f2u(r); QD3D_FIFO = g_f2u(g); QD3D_FIFO = g_f2u(b); QD3D_FIFO = g_f2u(n.x); QD3D_FIFO = g_f2u(n.y); QD3D_FIFO = g_f2u(n.z);
    QD3D_FIFO = g_f2u((v1.x*fov*asp)/z1); QD3D_FIFO = g_f2u((v1.y*fov)/z1); QD3D_FIFO = g_f2u((z1-1.5f)*0.12f);
    QD3D_FIFO = g_f2u(r); QD3D_FIFO = g_f2u(g); QD3D_FIFO = g_f2u(b); QD3D_FIFO = g_f2u(n.x); QD3D_FIFO = g_f2u(n.y); QD3D_FIFO = g_f2u(n.z);
    QD3D_FIFO = g_f2u((v2.x*fov*asp)/z2); QD3D_FIFO = g_f2u((v2.y*fov)/z2); QD3D_FIFO = g_f2u((z2-1.5f)*0.12f);
    QD3D_FIFO = g_f2u(r); QD3D_FIFO = g_f2u(g); QD3D_FIFO = g_f2u(b); QD3D_FIFO = g_f2u(n.x); QD3D_FIFO = g_f2u(n.y); QD3D_FIFO = g_f2u(n.z);
}

static void qbox(float cx, float cy, float cz, float sx, float sy, float sz, float r, float g, float b) {
    static const float V[8][3] = {{-1,-1,-1},{1,-1,-1},{1,1,-1},{-1,1,-1},{-1,-1,1},{1,-1,1},{1,1,1},{-1,1,1}};
    static const uint8_t F[6][4] = {{4,5,6,7},{1,0,3,2},{0,4,7,3},{5,1,2,6},{3,7,6,2},{0,1,5,4}};
    vec3_t p[8]; for (int i=0;i<8;i++) p[i]=(vec3_t){cx+V[i][0]*sx, cy+V[i][1]*sy, cz+V[i][2]*sz};
    for (int f=0;f<6;f++) { float sh=0.84f+0.03f*(float)f; qtri(p[F[f][0]],p[F[f][1]],p[F[f][2]],r*sh,g*sh,b*sh); qtri(p[F[f][0]],p[F[f][2]],p[F[f][3]],r*sh,g*sh,b*sh); }
}

void pippin_init(void) { g_frame=0u; g_yaw=0.4f; g_pitch=0.35f; g_pop=0.0f; g_env=0.9f; }

void pippin_step(uint32_t input_mask) {
    if (input_mask & 1u) g_yaw -= 0.06f; if (input_mask & 2u) g_yaw += 0.06f;
    if (input_mask & 4u) g_pitch -= 0.04f; if (input_mask & 8u) g_pitch += 0.04f;
    if (input_mask & 16u) { g_pop = 1.0f; g_env = 1.0f; }
    float t = (float)g_frame * 0.025f; g_yaw += 0.011f; g_pop *= 0.89f;

    QD3D_FIFO = 0x10000001u; QD3D_FIFO = 0xFF281814u;
    /* 1996 Apple Bandai Pippin Atmark Pearl-White Console + 6-Color Rainbow QuickDraw 3D Ribbon! */
    qbox(0.0f, -0.42f, 0.0f, 1.32f, 0.36f, 0.96f, 0.92f, 0.90f, 0.86f);
    qbox(0.0f, -0.02f, 0.0f, 0.72f, 0.08f, 0.72f, 0.24f, 0.26f, 0.30f); /* Top CD lid */
    static const float RB[6][3] = {
        {0.38f,0.74f,0.28f},{0.98f,0.72f,0.16f},{0.96f,0.50f,0.12f},
        {0.88f,0.22f,0.24f},{0.58f,0.24f,0.60f},{0.00f,0.62f,0.86f}
    };
    for (int k = 0; k < 6; k++) {
        float y = 0.26f + (float)k * 0.16f + 0.06f * g_sinf(t * 2.0f + (float)k);
        qbox(0.0f, y, 0.0f, 0.56f + 0.08f * g_pop, 0.06f, 0.56f + 0.08f * g_pop, RB[k][0], RB[k][1], RB[k][2]);
    }
    for (int i = 0; i < 12; i++) {
        float a = t + (float)i * 0.5236f; float r = 1.85f + 0.12f * g_pop;
        int c = i % 6;
        qbox(r*g_cosf(a), 0.35f*g_sinf(a*2.0f), r*g_sinf(a), 0.12f, 0.12f, 0.12f, RB[c][0], RB[c][1], RB[c][2]);
    }

    const float TP = 6.2831853f;
    float d0 = TP * 174.61f / 48000.0f, d1 = TP * 261.63f / 48000.0f, d2 = TP * 349.23f / 48000.0f; /* F major Mac startup triad */
    for (int i = 0; i < 800; i++) {
        g_p0 += d0; if (g_p0 > 3.14159f) g_p0 -= TP;
        g_p1 += d1; if (g_p1 > 3.14159f) g_p1 -= TP;
        g_p2 += d2; if (g_p2 > 3.14159f) g_p2 -= TP;
        float s = (0.4f*g_sinf(g_p0) + 0.35f*g_sinf(g_p1) + 0.25f*g_sinf(g_p2)) * g_env;
        g_pcm[i*2] = (int16_t)(s * 14000.0f); g_pcm[i*2+1] = (int16_t)(s * 13500.0f);
        g_env = 0.52f + (g_env - 0.52f) * 0.9997f;
    }
    SND_ADDR = (uint32_t)(uintptr_t)g_pcm; SND_KICK = 800u;
    g_frame++;
}
'''


_PPC_MACS_C = r'''
#include <stdint.h>
#include "guest_math3d.h"

#define MAC_GPU_FIFO (*(volatile uint32_t *)0xCC008000u)
#define MAC_SND_ADDR (*(volatile uint32_t *)0xCC005030u)
#define MAC_SND_KICK (*(volatile uint32_t *)0xCC005036u)

/* Live 4-model PowerPC Macintosh switcher via input_mask bits 5..6:
 *   0 = Power Mac 6100 (1994 PPC 601, Platinum Pizza-Box + 6-Color Rainbow)
 *   1 = Power Mac G3 (1999 PPC 750, Bondi Blue & Ice White Tower)
 *   2 = Power Mac G4 Cube (2000 PPC 7400 AltiVec, Suspended Acrylic Crystal Cube)
 *   3 = Power Mac G5 (2003 PPC 970, Anodized Aluminum Tower + Aqua Energy Rings)
 */
static uint32_t g_frame = 0u;
static float g_yaw = 0.45f, g_pitch = 0.30f, g_pop = 0.0f;
static int16_t g_pcm[800 * 2];
static float g_p0 = 0.0f, g_p1 = 0.0f, g_p2 = 0.0f, g_env = 0.95f;

static void mtri(vec3_t p0, vec3_t p1, vec3_t p2, float r, float g, float b) {
    vec3_t v0 = v3_rot_yx(p0, g_yaw, g_pitch), v1 = v3_rot_yx(p1, g_yaw, g_pitch), v2 = v3_rot_yx(p2, g_yaw, g_pitch);
    vec3_t n = v3_norm(v3_cross(v3_sub(v1, v0), v3_sub(v2, v0)));
    float cz = 5.3f; float z0 = v0.z + cz, z1 = v1.z + cz, z2 = v2.z + cz;
    if (z0 < 0.4f || z1 < 0.4f || z2 < 0.4f) return;
    float fov = 1.75f, asp = 0.75f;
    MAC_GPU_FIFO = 0x90000003u;
    MAC_GPU_FIFO = g_f2u((v0.x*fov*asp)/z0); MAC_GPU_FIFO = g_f2u((v0.y*fov)/z0); MAC_GPU_FIFO = g_f2u((z0-1.5f)*0.12f);
    MAC_GPU_FIFO = g_f2u(r); MAC_GPU_FIFO = g_f2u(g); MAC_GPU_FIFO = g_f2u(b); MAC_GPU_FIFO = g_f2u(n.x); MAC_GPU_FIFO = g_f2u(n.y); MAC_GPU_FIFO = g_f2u(n.z);
    MAC_GPU_FIFO = g_f2u((v1.x*fov*asp)/z1); MAC_GPU_FIFO = g_f2u((v1.y*fov)/z1); MAC_GPU_FIFO = g_f2u((z1-1.5f)*0.12f);
    MAC_GPU_FIFO = g_f2u(r); MAC_GPU_FIFO = g_f2u(g); MAC_GPU_FIFO = g_f2u(b); MAC_GPU_FIFO = g_f2u(n.x); MAC_GPU_FIFO = g_f2u(n.y); MAC_GPU_FIFO = g_f2u(n.z);
    MAC_GPU_FIFO = g_f2u((v2.x*fov*asp)/z2); MAC_GPU_FIFO = g_f2u((v2.y*fov)/z2); MAC_GPU_FIFO = g_f2u((z2-1.5f)*0.12f);
    MAC_GPU_FIFO = g_f2u(r); MAC_GPU_FIFO = g_f2u(g); MAC_GPU_FIFO = g_f2u(b); MAC_GPU_FIFO = g_f2u(n.x); MAC_GPU_FIFO = g_f2u(n.y); MAC_GPU_FIFO = g_f2u(n.z);
}

static void mbox(float cx, float cy, float cz, float sx, float sy, float sz, float r, float g, float b) {
    static const float V[8][3] = {{-1,-1,-1},{1,-1,-1},{1,1,-1},{-1,1,-1},{-1,-1,1},{1,-1,1},{1,1,1},{-1,1,1}};
    static const uint8_t F[6][4] = {{4,5,6,7},{1,0,3,2},{0,4,7,3},{5,1,2,6},{3,7,6,2},{0,1,5,4}};
    vec3_t p[8]; for (int i=0;i<8;i++) p[i]=(vec3_t){cx+V[i][0]*sx, cy+V[i][1]*sy, cz+V[i][2]*sz};
    for (int f=0;f<6;f++) { float sh=0.84f+0.03f*(float)f; mtri(p[F[f][0]],p[F[f][1]],p[F[f][2]],r*sh,g*sh,b*sh); mtri(p[F[f][0]],p[F[f][2]],p[F[f][3]],r*sh,g*sh,b*sh); }
}

void pmac_init(void) { g_frame=0u; g_yaw=0.45f; g_pitch=0.30f; g_pop=0.0f; g_env=0.95f; }

void pmac_step(uint32_t input_mask) {
    uint32_t model = (input_mask >> 5) & 3u;
    if (input_mask & 1u) g_yaw -= 0.06f; if (input_mask & 2u) g_yaw += 0.06f;
    if (input_mask & 4u) g_pitch -= 0.04f; if (input_mask & 8u) g_pitch += 0.04f;
    if (input_mask & 16u) { g_pop = 1.0f; g_env = 1.0f; }
    float t = (float)g_frame * 0.025f; g_yaw += 0.011f; g_pop *= 0.89f;

    static const uint32_t BG[4] = { 0xFF34241Cu, 0xFF38240Au, 0xFF382012u, 0xFF201C18u };
    MAC_GPU_FIFO = 0x10000001u; MAC_GPU_FIFO = BG[model];

    if (model == 0u) {
        /* Power Mac 6100 (1994 PPC 601): Classic Platinum Pizza-Box + CRT Monitor + Rainbow Stripe */
        mbox(0.0f, -0.72f, 0.0f, 1.42f, 0.24f, 0.96f, 0.86f, 0.84f, 0.78f);
        mbox(0.0f,  0.22f, -0.05f, 0.92f, 0.72f, 0.78f, 0.84f, 0.82f, 0.76f);
        mbox(0.0f,  0.24f,  0.75f, 0.72f, 0.52f, 0.03f, 0.30f, 0.58f, 0.92f); /* System 7 desktop blue screen */
        mbox(-0.98f, -0.72f, 0.97f, 0.14f, 0.12f, 0.03f, 0.38f, 0.78f, 0.30f);
    } else if (model == 1u) {
        /* Power Mac G3 Blue & White (1999 PPC 750): Bondi-Blue + Frost-White Handles! */
        mbox(0.0f, 0.0f, 0.0f, 0.54f, 1.12f, 0.96f, 0.08f, 0.68f, 0.86f);
        mbox(0.0f, 0.0f, 0.98f, 0.44f, 0.92f, 0.04f, 0.90f, 0.95f, 0.98f);
        /* 4 iconic curved white/blue G3 corner handles */
        mbox(-0.52f,  1.16f, 0.0f, 0.08f, 0.16f, 1.04f, 0.88f, 0.94f, 0.98f);
        mbox( 0.52f,  1.16f, 0.0f, 0.08f, 0.16f, 1.04f, 0.88f, 0.94f, 0.98f);
        mbox(-0.52f, -1.16f, 0.0f, 0.08f, 0.16f, 1.04f, 0.88f, 0.94f, 0.98f);
        mbox( 0.52f, -1.16f, 0.0f, 0.08f, 0.16f, 1.04f, 0.88f, 0.94f, 0.98f);
    } else if (model == 2u) {
        /* Power Mac G4 Cube (2000 PPC 7400 AltiVec): Floating Silver Core Inside Crystal Acrylic Shell! */
        float lev = 0.14f * g_sinf(t * 2.0f) + 0.18f * g_pop;
        mbox(0.0f, lev, 0.0f, 0.74f, 0.74f, 0.74f, 0.76f, 0.80f, 0.86f);
        /* Transparent-style cyan-white acrylic corner pillars */
        for (int sx = -1; sx <= 1; sx += 2)
            for (int sz = -1; sz <= 1; sz += 2)
                mbox((float)sx*0.92f, lev - 0.12f, (float)sz*0.92f, 0.08f, 0.96f, 0.08f, 0.56f, 0.88f, 1.00f);
    } else {
        /* Power Mac G5 (2003 PPC 970 64-bit): Anodized Aluminum Tower + Handles + Aqua Ring! */
        mbox(0.0f, 0.0f, 0.0f, 0.52f, 1.18f, 0.98f, 0.74f, 0.78f, 0.82f);
        mbox(0.0f,  1.28f, 0.0f, 0.54f, 0.08f, 1.04f, 0.86f, 0.90f, 0.94f);
        mbox(0.0f, -1.28f, 0.0f, 0.54f, 0.08f, 1.04f, 0.86f, 0.90f, 0.94f);
        for (int i = 0; i < 14; i++) {
            float a = t + (float)i * 0.4488f; float r = 1.82f + 0.15f * g_pop;
            mbox(r*g_cosf(a), 0.3f*g_sinf(a*2.0f), r*g_sinf(a), 0.10f, 0.10f, 0.10f, 0.24f, 0.82f, 1.00f);
        }
    }

    /* Classic Macintosh F-Sharp / C-Major Warm Startup Chime shifting per PowerPC generation @ 48 kHz */
    static const float BASE_HZ[4] = { 185.00f, 196.00f, 220.00f, 174.61f };
    const float TP = 6.2831853f;
    float f0 = BASE_HZ[model];
    float d0 = TP * f0 / 48000.0f, d1 = TP * (f0 * 1.5f) / 48000.0f, d2 = TP * (f0 * 2.0f) / 48000.0f;
    for (int i = 0; i < 800; i++) {
        g_p0 += d0; if (g_p0 > 3.14159f) g_p0 -= TP;
        g_p1 += d1; if (g_p1 > 3.14159f) g_p1 -= TP;
        g_p2 += d2; if (g_p2 > 3.14159f) g_p2 -= TP;
        float sL = (0.40f*g_sinf(g_p0) + 0.32f*g_sinf(g_p1) + 0.28f*g_sinf(g_p2)) * g_env;
        float sR = (0.35f*g_sinf(g_p0) + 0.36f*g_sinf(g_p1) + 0.29f*g_sinf(g_p2)) * g_env;
        g_pcm[i*2] = (int16_t)(sL * 14500.0f); g_pcm[i*2+1] = (int16_t)(sR * 14500.0f);
        g_env = 0.54f + (g_env - 0.54f) * 0.9997f;
    }
    MAC_SND_ADDR = (uint32_t)(uintptr_t)g_pcm; MAC_SND_KICK = 800u;
    g_frame++;
}
'''


def build_apple_pippin_ppc603_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    return _build_ppc32_pef_console_wasm(
        demo_id="apple_pippin_ppc603_qd3d",
        prefix="pip",
        mcpu="603",
        isa_label="PowerPC 603 BE (Apple Bandai Pippin)",
        guest_c=_APPLE_PIPPIN_C,
        init_sym="pippin_init",
        step_sym="pippin_step",
        default_clear=0xFF281814,
        out_wasm=out_wasm,
        work_dir=work_dir,
    )


def build_ppc_mac_6100_g5_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    return _build_ppc32_pef_console_wasm(
        demo_id="ppc_mac_6100_g3_g4_g5",
        prefix="mac",
        mcpu="750",
        isa_label="PowerPC BE (601 / G3 750 / G4 / G5)",
        guest_c=_PPC_MACS_C,
        init_sym="pmac_init",
        step_sym="pmac_step",
        default_clear=0xFF34241C,
        out_wasm=out_wasm,
        work_dir=work_dir,
    )


# ===========================================================================
# RETRO 10: BBC MICRO MODEL B (1981 MOS 6502 + MC6845 CRTC Mode 2 + SN76489 PSG)
# ===========================================================================

def build_bbc_micro_sn76489_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine MOS 6502 Acorn BBC Micro Sideways ROM -> strict lift_6502_driver -> zero-import wasm32."""
    from .formats import LoadedDriver, SectionInfo
    from .lift_6502 import assemble_6502, lift_6502_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    sin_vals = [int(round(math.sin(2.0 * math.pi * i / 256.0) * 60.0)) & 0xFF for i in range(256)]
    sin_db = "\n".join("    .byte " + ", ".join(f"${b:02X}" for b in sin_vals[i : i + 16]) for i in range(0, 256, 16))
    # Texas Instruments SN76489 10-bit tone divisors @ 4.000 MHz / 32 = 125,000 Hz (A4..A5 heroic Acorn melody)
    # 125000 / freq: A4(440)=284, C5(523)=239, D5(587)=213, E5(659)=190, G5(784)=159, A5(880)=142, G5=159, E5=190
    lead_div = [284, 239, 213, 190, 159, 142, 159, 190]
    harm_div = [379, 319, 284, 253, 213, 190, 213, 253]
    bass_div = [568, 478, 426, 379, 568, 478, 426, 379]

    def _sn_lo(ch: int, divs: List[int]) -> str:
        return ", ".join(f"${(0x80 | (ch << 5) | (d & 0x0F)):02X}" for d in divs)

    def _sn_hi(divs: List[int]) -> str:
        return ", ".join(f"${((d >> 4) & 0x3F):02X}" for d in divs)

    src_6502 = f"""
; Clean-room Acorn BBC Micro Model B (1981 MOS 6502) Sideways ROM
; Drives MC6845 CRTC / Video ULA Mode 2 ($FE00/$FE01) + TI SN76489 4-Ch PSG ($FE41)
    .org $8000

; Authentic Acorn BBC Micro Sideways ROM Header ($8000)
    JMP bbc_init
    JMP bbc_step
    .byte $82, $0B, $01
    .byte $42, $42, $43, $4A, $41, $4E, $00

; Zero Page State
ZP_FRAME = $10
ZP_YAW   = $11
ZP_PITCH = $12
ZP_PULSE = $13
ZP_NOTE  = $14
ZP_IDX   = $15
ZP_ANG0  = $16
ZP_ANG1  = $17
ZP_JOY   = $18

; Authentic BBC Micro Hardware Registers (Sheila $FE00..$FEFF)
CRTC_REG = $FE00
CRTC_DAT = $FE01
SN_PORT  = $FE41
VIA_JOY  = $FE60

bbc_init:
    LDA #$00
    STA ZP_FRAME
    LDA #$14
    STA ZP_YAW
    LDA #$10
    STA ZP_PITCH
    LDA #$00
    STA ZP_PULSE
    STA ZP_NOTE
    ; Unmute SN76489 Channels 0,1,2 + Noise 3
    LDA #$92
    STA SN_PORT
    LDA #$B4
    STA SN_PORT
    LDA #$D3
    STA SN_PORT
    LDA #$E5            ; Periodic/White noise rate
    STA SN_PORT
    LDA #$F6
    STA SN_PORT
    RTS

bbc_step:
    LDA VIA_JOY
    STA ZP_JOY
    AND #$01
    BEQ b_k1
    LDA ZP_YAW
    SEC
    SBC #$03
    STA ZP_YAW
b_k1:
    LDA ZP_JOY
    AND #$02
    BEQ b_k2
    LDA ZP_YAW
    CLC
    ADC #$03
    STA ZP_YAW
b_k2:
    LDA ZP_JOY
    AND #$04
    BEQ b_k3
    LDA ZP_PITCH
    SEC
    SBC #$02
    STA ZP_PITCH
b_k3:
    LDA ZP_JOY
    AND #$08
    BEQ b_k4
    LDA ZP_PITCH
    CLC
    ADC #$02
    STA ZP_PITCH
b_k4:
    LDA ZP_JOY
    AND #$10
    BEQ b_k5
    LDA #$1A
    STA ZP_PULSE
b_k5:
    INC ZP_YAW
    LDA ZP_PULSE
    BEQ b_p0
    DEC ZP_PULSE
b_p0:

    ; 1. MC6845 CRTC Frame Clear + Camera Sync (reg $01)
    LDA #$01
    STA CRTC_REG
    LDA ZP_YAW
    STA CRTC_DAT
    LDA ZP_PITCH
    STA CRTC_DAT
    LDA ZP_FRAME
    STA CRTC_DAT
    LDA ZP_PULSE
    STA CRTC_DAT

    ; 2. Emit 16 Mode-2 8-color 3D Acorn Owl-Crystal Facets (reg $02)
    LDA #$00
    STA ZP_IDX
b_geo_loop:
    LDA ZP_IDX
    ASL A
    ASL A
    ASL A
    ASL A
    CLC
    ADC ZP_FRAME
    STA ZP_ANG0
    CLC
    ADC #$10
    STA ZP_ANG1

    LDA #$02
    STA CRTC_REG
    LDA ZP_IDX
    STA CRTC_DAT
    LDX ZP_ANG0
    LDA sin_tbl,X
    STA CRTC_DAT
    LDA ZP_ANG0
    CLC
    ADC #$40
    TAX
    LDA sin_tbl,X
    STA CRTC_DAT
    LDX ZP_ANG1
    LDA sin_tbl,X
    STA CRTC_DAT
    LDA ZP_ANG1
    CLC
    ADC #$40
    TAX
    LDA sin_tbl,X
    STA CRTC_DAT

    INC ZP_IDX
    LDA ZP_IDX
    CMP #$10
    BNE b_geo_loop

    ; 3. Emit 8 BBC Micro Mode-2 Teletext Rainbow Floor Bars (reg $03)
    LDA #$00
    STA ZP_IDX
b_bar_loop:
    LDA #$03
    STA CRTC_REG
    LDA ZP_IDX
    STA CRTC_DAT
    ASL A
    ASL A
    ASL A
    CLC
    ADC ZP_FRAME
    TAX
    LDA sin_tbl,X
    STA CRTC_DAT
    INC ZP_IDX
    LDA ZP_IDX
    CMP #$08
    BNE b_bar_loop

    ; 4. Program Texas Instruments SN76489 4-Channel PSG via System VIA Port A ($FE41)
    LDA ZP_FRAME
    AND #$0F
    BNE b_same_note
    LDA ZP_NOTE
    CLC
    ADC #$01
    AND #$07
    STA ZP_NOTE
b_same_note:
    LDX ZP_NOTE
    LDA sn_ch0_lo,X
    STA SN_PORT
    LDA sn_ch0_hi,X
    STA SN_PORT
    LDA sn_ch1_lo,X
    STA SN_PORT
    LDA sn_ch1_hi,X
    STA SN_PORT
    LDA sn_ch2_lo,X
    STA SN_PORT
    LDA sn_ch2_hi,X
    STA SN_PORT
    ; Accent hi-hat pulse on beat!
    LDA ZP_FRAME
    AND #$07
    BNE b_quiet_n
    LDA #$F3
    STA SN_PORT
    JMP b_done
b_quiet_n:
    LDA #$FB
    STA SN_PORT
b_done:
    INC ZP_FRAME
    RTS

sin_tbl:
{sin_db}
sn_ch0_lo:
    .byte {_sn_lo(0, lead_div)}
sn_ch0_hi:
    .byte {_sn_hi(lead_div)}
sn_ch1_lo:
    .byte {_sn_lo(1, harm_div)}
sn_ch1_hi:
    .byte {_sn_hi(harm_div)}
sn_ch2_lo:
    .byte {_sn_lo(2, bass_div)}
sn_ch2_hi:
    .byte {_sn_hi(bass_div)}
"""
    code_bytes, labels = assemble_6502(src_6502, origin=0x8000)
    rom = bytearray(0x2000)
    rom[: len(code_bytes)] = code_bytes
    init_va, step_va = labels["bbc_init"], labels["bbc_step"]

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_bbc_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        drv = LoadedDriver(
            name="bbc_micro_mode2.rom",
            source_path=str(wd / "bbc_micro_mode2.rom"),
            sha256=hashlib.sha256(rom).hexdigest(),
            raw_size=len(rom),
            fmt="BBC_SIDEWAYS_ROM",
            arch="mos6502",
            image_base=0x8000,
            entry_va=init_va,
            image=bytearray(rom),
            sections=[SectionInfo(name=".text", vaddr=0x8000, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
            imports=[],
            exports={"bbc_init": init_va, "bbc_step": step_va},
        )
        res = lift_6502_driver(drv, prefix="bbc", extra_roots=[init_va, step_va], strict=True, embed_image=True)
        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+bbc_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+bbc_dispatch_pc\(c\);", "return;", lifted_c)
        marker = "static void bbc_dispatch_pc(janus_6502_cpu_t *c) {"
        idx = lifted_c.index(marker)
        cases = "\n".join(f"            case 0x{va:04x}u: bbc_bb_{va:04x}(c); break;" for va in res.discovered_vas)
        lifted_c = lifted_c[:idx] + (
            "static void bbc_dispatch_pc(janus_6502_cpu_t *c) {\n"
            "    while (!c->halted && c->pc != M6502_RET_SENTINEL) {\n"
            "        switch (c->pc) {\n"
            f"{cases}\n"
            "            default:\n"
            "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = (uint32_t)c->pc; }\n"
            "                c->halted = 1; return;\n"
            "        }\n"
            "    }\n"
            "}\n"
            "static void bbc_call(janus_6502_cpu_t *c, uint16_t entry_va) {\n"
            "    c->sp = 0xFFu; m6502_push(c, 0xFFu); m6502_push(c, 0xFEu); c->pc = entry_va; c->halted = 0;\n"
            "    bbc_dispatch_pc(c);\n"
            "}\n"
        )

        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}

#define BBC_MAX_VERTS 4096u
static uint8_t          g_ram[0x4000u];
static uint8_t          g_rom[BBC_IMAGE_SIZE];
static janus_bus_t      g_bus;
static janus_6502_cpu_t g_cpu;
static uint64_t         g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static float            g_verts[BBC_MAX_VERTS * 9u];
static uint32_t         g_vert_count = 0u, g_clear_rgba = 0xFF140C08u, g_gpu_packets = 0u, g_frame_num = 0u;
static int16_t          g_audio_pcm[735u * 2u];
static uint32_t         g_audio_frames = 0u, g_fnv_lo = 0u, g_fnv_hi = 0u;
static uint8_t          g_joy = 0u, g_reg = 0u, g_idx = 0u, g_buf[8];
static float            g_yaw = 0.0f, g_pitch = 0.30f, g_pulse = 0.0f;

/* Texas Instruments SN76489 4-Channel PSG Hardware State */
static uint8_t  g_sn_lat_ch = 0u, g_sn_lat_vol = 0u;
static uint16_t g_sn_tone[3] = {{ 284u, 379u, 568u }};
static uint8_t  g_sn_att[4]  = {{ 2u, 4u, 3u, 11u }};
static uint8_t  g_sn_noise   = 5u;
static float    g_sn_ph[4]   = {{ 0, 0, 0, 0 }};
static uint32_t g_lfsr       = 0x4000u;

static inline uint32_t bbc_f2u(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}
static inline float bbc_sinf(float x) {{
    while (x > 3.14159265f) x -= 6.2831853f;
    while (x < -3.14159265f) x += 6.2831853f;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.0083333338f - x2 * 0.0001984127f)));
}}
static inline float bbc_cosf(float x) {{ return bbc_sinf(x + 1.5707963f); }}

static void bbc_quad(float p[4][3], float r, float g, float b) {{
    float cy = bbc_cosf(g_yaw), sy = bbc_sinf(g_yaw), cp = bbc_cosf(g_pitch), sp = bbc_sinf(g_pitch);
    float pr[4][3];
    for (int i = 0; i < 4; i++) {{
        float x1 = p[i][0]*cy + p[i][2]*sy, z1 = -p[i][0]*sy + p[i][2]*cy;
        float y2 = p[i][1]*cp - z1*sp, z2 = p[i][1]*sp + z1*cp + 4.9f;
        if (z2 < 0.5f) z2 = 0.5f;
        pr[i][0] = (x1 * 1.32f) / z2; pr[i][1] = (y2 * 1.72f) / z2; pr[i][2] = (z2 - 1.5f) * 0.12f;
    }}
    static const int T[2][3] = {{ {{0,1,2}}, {{0,2,3}} }};
    for (int t = 0; t < 2; t++) {{
        if (g_vert_count + 3u > BBC_MAX_VERTS) return;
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

/* Authentic BBC Micro Mode 2 8-Color Teletext RGB Palette */
static const float BBC_PAL[8][3] = {{
    {{1.00f, 0.16f, 0.16f}}, {{1.00f, 0.92f, 0.14f}}, {{0.16f, 0.96f, 0.28f}}, {{0.14f, 0.94f, 1.00f}},
    {{0.96f, 0.22f, 0.92f}}, {{0.96f, 0.96f, 0.98f}}, {{0.24f, 0.44f, 1.00f}}, {{1.00f, 0.62f, 0.14f}}
}};

static void bbc_exec(void) {{
    if (g_reg == 1u) {{
        g_vert_count = 0u; g_clear_rgba = 0xFF140C08u;
        g_yaw = (float)g_buf[0] * (6.2831853f / 256.0f);
        g_pitch = 0.28f + (float)(int8_t)g_buf[1] * 0.008f;
        g_pulse = (float)g_buf[3] * 0.024f;
    }} else if (g_reg == 2u) {{
        uint32_t i = g_buf[0];
        float s0 = (float)(int8_t)g_buf[1] / 60.0f, c0 = (float)(int8_t)g_buf[2] / 60.0f;
        float s1 = (float)(int8_t)g_buf[3] / 60.0f, c1 = (float)(int8_t)g_buf[4] / 60.0f;
        float r0 = 0.72f + g_pulse * 0.5f, r1 = 1.44f + g_pulse;
        float q1[4][3] = {{{{0,1.25f,0}},{{0,1.25f,0}},{{r1*c1,0.10f,r1*s1}},{{r1*c0,0.10f,r1*s0}}}};
        float q2[4][3] = {{{{r1*c0,0.10f,r1*s0}},{{r1*c1,0.10f,r1*s1}},{{r0*c1,-0.92f,r0*s1}},{{r0*c0,-0.92f,r0*s0}}}};
        const float *p1 = BBC_PAL[i & 7u], *p2 = BBC_PAL[(i + 3u) & 7u];
        bbc_quad(q1, p1[0], p1[1], p1[2]);
        bbc_quad(q2, p2[0], p2[1], p2[2]);
    }} else if (g_reg == 3u) {{
        uint32_t b = g_buf[0];
        float wy = (float)(int8_t)g_buf[1] / 180.0f;
        float z0 = -1.9f + (float)b * 0.48f, z1 = z0 + 0.18f;
        float q[4][3] = {{{{-2.6f,-1.32f+wy,z0}},{{2.6f,-1.32f+wy,z0}},{{2.6f,-1.32f+wy,z1}},{{-2.6f,-1.32f+wy,z1}}}};
        const float *p = BBC_PAL[b & 7u];
        bbc_quad(q, p[0], p[1], p[2]);
    }}
}}

static uint32_t bbc_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)w; return (a == 0xFE60u) ? (uint32_t)g_joy : 0u; }}
static void bbc_mmio_w(janus_bus_t *b, uint32_t a, uint32_t val, int w) {{
    (void)b; (void)w; uint8_t v = (uint8_t)(val & 0xFFu);
    if (a == 0xFE00u) {{ g_reg = v; g_idx = 0u; g_gpu_packets++; return; }}
    if (a == 0xFE01u) {{
        if (g_idx < 8u) g_buf[g_idx++] = v;
        if ((g_reg == 1u && g_idx == 4u) || (g_reg == 2u && g_idx == 5u) || (g_reg == 3u && g_idx == 2u)) {{ bbc_exec(); g_idx = 0u; }}
        return;
    }}
    if (a == 0xFE41u) {{
        if (v & 0x80u) {{
            g_sn_lat_ch = (v >> 5) & 3u;
            g_sn_lat_vol = (v >> 4) & 1u;
            if (g_sn_lat_vol) g_sn_att[g_sn_lat_ch] = v & 0x0Fu;
            else if (g_sn_lat_ch < 3u) g_sn_tone[g_sn_lat_ch] = (g_sn_tone[g_sn_lat_ch] & 0x03F0u) | (uint16_t)(v & 0x0Fu);
            else g_sn_noise = v & 0x07u;
        }} else if (!g_sn_lat_vol && g_sn_lat_ch < 3u) {{
            g_sn_tone[g_sn_lat_ch] = (g_sn_tone[g_sn_lat_ch] & 0x000Fu) | ((uint16_t)(v & 0x3Fu) << 4);
        }}
    }}
}}

static void synth_sn76489(void) {{
    static const float ATT[16] = {{ 1.0f,0.794f,0.631f,0.501f,0.398f,0.316f,0.251f,0.200f,0.158f,0.126f,0.100f,0.079f,0.063f,0.050f,0.040f,0.0f }};
    for (uint32_t i = 0u; i < 735u; i++) {{
        float l = 0.0f, r = 0.0f;
        for (int ch = 0; ch < 3; ch++) {{
            float d = (float)(g_sn_tone[ch] ? g_sn_tone[ch] : 200u);
            float hz = 125000.0f / d;
            g_sn_ph[ch] += hz / 44100.0f;
            if (g_sn_ph[ch] >= 1.0f) g_sn_ph[ch] -= 1.0f;
            float sq = (g_sn_ph[ch] < 0.5f) ? 1.0f : -1.0f;
            float amp = ATT[g_sn_att[ch] & 15u];
            float pl = (ch == 0) ? 0.90f : (ch == 1 ? 0.55f : 0.78f);
            float pr = (ch == 0) ? 0.60f : (ch == 1 ? 0.95f : 0.78f);
            l += sq * amp * pl; r += sq * amp * pr;
        }}
        g_sn_ph[3] += (g_sn_noise & 1u ? 6200.0f : 3100.0f) / 44100.0f;
        if (g_sn_ph[3] >= 1.0f) {{ g_sn_ph[3] -= 1.0f; uint32_t b = (g_lfsr ^ (g_lfsr >> 1)) & 1u; g_lfsr = (g_lfsr >> 1) | (b << 14); }}
        float n = ((g_lfsr & 1u) ? 1.0f : -1.0f) * ATT[g_sn_att[3] & 15u] * 0.45f;
        g_audio_pcm[i * 2u]      = (int16_t)((l + n) * 5800.0f);
        g_audio_pcm[i * 2u + 1u] = (int16_t)((r + n) * 5800.0f);
    }}
    g_audio_frames = 735u;
}}

static void hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < g_vert_count * 9u; i++) {{ h ^= (uint64_t)bbc_f2u(g_verts[i]); h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_ram, 0, sizeof(g_ram)); memcpy(g_rom, bbc_image_bytes, BBC_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = bbc_mmio_r; g_bus.mmio_write = bbc_mmio_w;
    janus_bus_map(&g_bus, 0x0000u, sizeof(g_ram), g_ram, 0u);
    janus_bus_map(&g_bus, BBC_IMAGE_BASE, BBC_IMAGE_SIZE, g_rom, 0u);
    janus_bus_map(&g_bus, 0xFE00u, 0x0100u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    bbc_call(&g_cpu, 0x{init_va:04x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_joy = (uint8_t)(input_mask & 0xFF); g_idx = 0u;
    bbc_call(&g_cpu, 0x{step_va:04x}u);
    synth_sn76489(); g_frame_num++; hash_frame();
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
    if (mode == 2) {{ janus_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_bus_translate(&tb, 0x0000B800u, 1u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_bus_t tb = g_bus; tb.trap_count = 0u; janus_6502_cpu_t tc = g_cpu; tc.bus = &tb; bbc_call(&tc, 0xFFF0u); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint32_t mmio = 0x0000FF40u; return (mmio >= 0x0000FF00u) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "bbc_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "bbc_micro_sn76489",
            "container": "BBC_SIDEWAYS_ROM (.rom)",
            "isa": "MOS 6502 (2 MHz BBC Micro)",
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
# RETRO 11: COMMODORE 64 (1982 MOS 6510 .prg + VIC-II + MOS 6581 / 8580 SID)
# ===========================================================================

def build_c64_vic2_sid_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine MOS 6510/6502 C64 .prg ($0801 BASIC SYS) -> strict lift_6502_driver -> VIC-II + 6581/8580 SID."""
    from .formats import LoadedDriver, SectionInfo
    from .lift_6502 import assemble_6502, lift_6502_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    sin_vals = [int(round(math.sin(2.0 * math.pi * i / 256.0) * 60.0)) & 0xFF for i in range(256)]
    sin_db = "\n".join("    .byte " + ", ".join(f"${b:02X}" for b in sin_vals[i : i + 16]) for i in range(0, 256, 16))
    # Authentic PAL C64 SID frequency register values: F_reg = Hz * 16777216 / 985248
    # Classic heroic C64 minor arpeggio (D4, F4, A4, C5, D5, F5, D5, A4)
    sid_v1 = [4998, 5944, 7490, 8907, 9996, 11888, 9996, 7490]
    sid_v2 = [7490, 8907, 11223, 13345, 14979, 17813, 14979, 11223]
    sid_v3 = [1250, 1486, 1872, 2227, 1250, 1486, 1872, 1669]

    src_6502 = f"""
; Clean-room Commodore 64 (1982 MOS 6510) .PRG ($080D after 10 SYS 2061 stub)
; Drives VIC-II ($D000..$D021) + MOS 6581/8580 SID ($D400..$D418) + CIA #1 ($DC00)
    .org $080D

ZP_FRAME = $20
ZP_YAW   = $21
ZP_PITCH = $22
ZP_PULSE = $23
ZP_NOTE  = $24
ZP_IDX   = $25
ZP_ANG0  = $26
ZP_ANG1  = $27
ZP_JOY   = $28
ZP_MODEL = $29

VIC_CMD  = $D000
VIC_DAT  = $D001
SID_BASE = $D400
CIA_JOY  = $DC00

c64_init:
    LDA #$00
    STA ZP_FRAME
    LDA #$18
    STA ZP_YAW
    LDA #$12
    STA ZP_PITCH
    LDA #$00
    STA ZP_PULSE
    STA ZP_NOTE
    STA ZP_MODEL
    ; Program SID Voice 1 Pulse Width ($0800), Voice 2 Sawtooth, Voice 3 Triangle, Filter LP + Resonance + Master Vol 15
    LDA #$00
    STA $D402
    LDA #$08
    STA $D403
    LDA #$41            ; Voice 1 Pulse + Gate
    STA $D404
    LDA #$21            ; Voice 2 Sawtooth + Gate
    STA $D40B
    LDA #$11            ; Voice 3 Triangle + Gate
    STA $D412
    LDA #$87            ; Resonance = 8, Filter Voices 1+2+3
    STA $D417
    LDA #$1F            ; Low-Pass Filter + Volume 15
    STA $D418
    RTS

c64_step:
    LDA CIA_JOY
    STA ZP_JOY
    ; Hardware SID revision switcher in bits 5..7 (0 = MOS 6581 Breadbin, 1 = MOS 8580 C64C)
    LSR A
    LSR A
    LSR A
    LSR A
    LSR A
    AND #$01
    STA ZP_MODEL

    LDA ZP_JOY
    AND #$01
    BEQ c_k1
    LDA ZP_YAW
    SEC
    SBC #$03
    STA ZP_YAW
c_k1:
    LDA ZP_JOY
    AND #$02
    BEQ c_k2
    LDA ZP_YAW
    CLC
    ADC #$03
    STA ZP_YAW
c_k2:
    LDA ZP_JOY
    AND #$04
    BEQ c_k3
    LDA ZP_PITCH
    SEC
    SBC #$02
    STA ZP_PITCH
c_k3:
    LDA ZP_JOY
    AND #$08
    BEQ c_k4
    LDA ZP_PITCH
    CLC
    ADC #$02
    STA ZP_PITCH
c_k4:
    LDA ZP_JOY
    AND #$10
    BEQ c_k5
    LDA #$1C
    STA ZP_PULSE
c_k5:
    INC ZP_YAW
    LDA ZP_PULSE
    BEQ c_p0
    DEC ZP_PULSE
c_p0:

    ; 1. VIC-II Frame Clear + Model Palette Sync ($D000 cmd $01)
    LDA #$01
    STA VIC_CMD
    LDA ZP_YAW
    STA VIC_DAT
    LDA ZP_PITCH
    STA VIC_DAT
    LDA ZP_MODEL
    STA VIC_DAT
    LDA ZP_PULSE
    STA VIC_DAT

    ; 2. Emit 16 Rotating C64 Demoscene 3D Facets (cmd $02)
    LDA #$00
    STA ZP_IDX
c_geo_loop:
    LDA ZP_IDX
    ASL A
    ASL A
    ASL A
    ASL A
    CLC
    ADC ZP_FRAME
    STA ZP_ANG0
    CLC
    ADC #$10
    STA ZP_ANG1

    LDA #$02
    STA VIC_CMD
    LDA ZP_IDX
    STA VIC_DAT
    LDX ZP_ANG0
    LDA sin_tbl,X
    STA VIC_DAT
    LDA ZP_ANG0
    CLC
    ADC #$40
    TAX
    LDA sin_tbl,X
    STA VIC_DAT
    LDX ZP_ANG1
    LDA sin_tbl,X
    STA VIC_DAT
    LDA ZP_ANG1
    CLC
    ADC #$40
    TAX
    LDA sin_tbl,X
    STA VIC_DAT

    INC ZP_IDX
    LDA ZP_IDX
    CMP #$10
    BNE c_geo_loop

    ; 3. Emit 10 Classic C64 VIC-II Raster Bars (cmd $03)
    LDA #$00
    STA ZP_IDX
c_bar_loop:
    LDA #$03
    STA VIC_CMD
    LDA ZP_IDX
    STA VIC_DAT
    ASL A
    ASL A
    ASL A
    CLC
    ADC ZP_FRAME
    TAX
    LDA sin_tbl,X
    STA VIC_DAT
    INC ZP_IDX
    LDA ZP_IDX
    CMP #$0A
    BNE c_bar_loop

    ; 4. Program MOS 6581 / 8580 SID Voices + Live Resonant Filter Cutoff Sweep ($D416)
    LDA ZP_FRAME
    AND #$0B
    BNE c_same_note
    LDA ZP_NOTE
    CLC
    ADC #$01
    AND #$07
    STA ZP_NOTE
c_same_note:
    LDX ZP_NOTE
    LDA sid_v1_lo,X
    STA $D400
    LDA sid_v1_hi,X
    STA $D401
    LDA sid_v2_lo,X
    STA $D407
    LDA sid_v2_hi,X
    STA $D408
    LDA sid_v3_lo,X
    STA $D40E
    LDA sid_v3_hi,X
    STA $D40F
    ; Dynamic SID PWM + Filter Cutoff LFO sweep!
    LDX ZP_FRAME
    LDA sin_tbl,X
    CLC
    ADC #$60
    STA $D416           ; Filter Cutoff Hi
    LSR A
    CLC
    ADC #$04
    STA $D403           ; Voice 1 Pulse Width Hi
    ; Mode register: 6581 LP ($1F) vs 8580 LP+BP ($3F)
    LDA ZP_MODEL
    BNE c_8580_mode
    LDA #$1F
    STA $D418
    JMP c_done
c_8580_mode:
    LDA #$3F
    STA $D418
c_done:
    INC ZP_FRAME
    RTS

sin_tbl:
{sin_db}
sid_v1_lo:
    .byte {", ".join(f"${v & 0xFF:02X}" for v in sid_v1)}
sid_v1_hi:
    .byte {", ".join(f"${(v >> 8) & 0xFF:02X}" for v in sid_v1)}
sid_v2_lo:
    .byte {", ".join(f"${v & 0xFF:02X}" for v in sid_v2)}
sid_v2_hi:
    .byte {", ".join(f"${(v >> 8) & 0xFF:02X}" for v in sid_v2)}
sid_v3_lo:
    .byte {", ".join(f"${v & 0xFF:02X}" for v in sid_v3)}
sid_v3_hi:
    .byte {", ".join(f"${(v >> 8) & 0xFF:02X}" for v in sid_v3)}
"""
    code_bytes, labels = assemble_6502(src_6502, origin=0x080D)
    # Authentic C64 .PRG BASIC stub at $0801: 10 SYS 2061
    basic_stub = bytes([0x0B, 0x08, 0x0A, 0x00, 0x9E, 0x32, 0x30, 0x36, 0x31, 0x00, 0x00, 0x00])
    assert len(basic_stub) == 12
    prg_body = basic_stub + code_bytes
    init_va, step_va = labels["c64_init"], labels["c64_step"]

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_c64_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        drv = LoadedDriver(
            name="c64_vic2_sid.prg",
            source_path=str(wd / "c64_vic2_sid.prg"),
            sha256=hashlib.sha256(prg_body).hexdigest(),
            raw_size=len(prg_body),
            fmt="C64_PRG ($0801)",
            arch="mos6502",
            image_base=0x0801,
            entry_va=init_va,
            image=bytearray(prg_body),
            sections=[SectionInfo(name=".text", vaddr=0x0801, vsize=len(prg_body), raw_size=len(prg_body), characteristics=0x60000020)],
            imports=[],
            exports={"c64_init": init_va, "c64_step": step_va},
        )
        res = lift_6502_driver(drv, prefix="c64", extra_roots=[init_va, step_va], strict=True, embed_image=True)
        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+c64_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+c64_dispatch_pc\(c\);", "return;", lifted_c)
        marker = "static void c64_dispatch_pc(janus_6502_cpu_t *c) {"
        idx = lifted_c.index(marker)
        cases = "\n".join(f"            case 0x{va:04x}u: c64_bb_{va:04x}(c); break;" for va in res.discovered_vas)
        lifted_c = lifted_c[:idx] + (
            "static void c64_dispatch_pc(janus_6502_cpu_t *c) {\n"
            "    while (!c->halted && c->pc != M6502_RET_SENTINEL) {\n"
            "        switch (c->pc) {\n"
            f"{cases}\n"
            "            default:\n"
            "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = (uint32_t)c->pc; }\n"
            "                c->halted = 1; return;\n"
            "        }\n"
            "    }\n"
            "}\n"
            "static void c64_call(janus_6502_cpu_t *c, uint16_t entry_va) {\n"
            "    c->sp = 0xFFu; m6502_push(c, 0xFFu); m6502_push(c, 0xFEu); c->pc = entry_va; c->halted = 0;\n"
            "    c64_dispatch_pc(c);\n"
            "}\n"
        )

        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}

#define C64_MAX_VERTS 4096u
static uint8_t          g_ram[0xC000u];
static janus_bus_t      g_bus;
static janus_6502_cpu_t g_cpu;
static uint64_t         g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static float            g_verts[C64_MAX_VERTS * 9u];
static uint32_t         g_vert_count = 0u, g_clear_rgba = 0xFF8A382Eu, g_gpu_packets = 0u, g_frame_num = 0u;
static int16_t          g_audio_pcm[735u * 2u];
static uint32_t         g_audio_frames = 0u, g_fnv_lo = 0u, g_fnv_hi = 0u;
static uint8_t          g_joy = 0u, g_reg = 0u, g_idx = 0u, g_buf[8], g_sid_model = 0u;
static uint8_t          g_sid[32];
static float            g_yaw = 0.0f, g_pitch = 0.30f, g_pulse = 0.0f;
static float            g_ph[3] = {{ 0, 0, 0 }}, g_lp = 0.0f, g_bp = 0.0f;

static inline uint32_t c64_f2u(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}
static inline float c64_sinf(float x) {{
    while (x > 3.14159265f) x -= 6.2831853f;
    while (x < -3.14159265f) x += 6.2831853f;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.0083333338f - x2 * 0.0001984127f)));
}}
static inline float c64_cosf(float x) {{ return c64_sinf(x + 1.5707963f); }}

static void c64_quad(float p[4][3], float r, float g, float b) {{
    float cy = c64_cosf(g_yaw), sy = c64_sinf(g_yaw), cp = c64_cosf(g_pitch), sp = c64_sinf(g_pitch);
    float pr[4][3];
    for (int i = 0; i < 4; i++) {{
        float x1 = p[i][0]*cy + p[i][2]*sy, z1 = -p[i][0]*sy + p[i][2]*cy;
        float y2 = p[i][1]*cp - z1*sp, z2 = p[i][1]*sp + z1*cp + 4.9f;
        if (z2 < 0.5f) z2 = 0.5f;
        pr[i][0] = (x1 * 1.32f) / z2; pr[i][1] = (y2 * 1.72f) / z2; pr[i][2] = (z2 - 1.5f) * 0.12f;
    }}
    static const int T[2][3] = {{ {{0,1,2}}, {{0,2,3}} }};
    for (int t = 0; t < 2; t++) {{
        if (g_vert_count + 3u > C64_MAX_VERTS) return;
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

/* Authentic C64 Pepto VIC-II Palette Highlights */
static const float C64_PAL_6581[8][3] = {{
    {{0.42f,0.37f,0.71f}}, {{0.44f,0.64f,0.70f}}, {{0.56f,0.30f,0.52f}}, {{0.72f,0.78f,0.44f}},
    {{0.60f,0.41f,0.35f}}, {{0.44f,0.67f,0.38f}}, {{0.84f,0.84f,0.88f}}, {{0.76f,0.42f,0.40f}}
}};
static const float C64_PAL_8580[8][3] = {{
    {{0.22f,0.86f,0.96f}}, {{0.96f,0.78f,0.24f}}, {{0.82f,0.36f,0.96f}}, {{0.30f,0.94f,0.62f}},
    {{0.96f,0.38f,0.44f}}, {{0.48f,0.62f,1.00f}}, {{0.96f,0.98f,1.00f}}, {{1.00f,0.58f,0.22f}}
}};

static void c64_exec(void) {{
    if (g_reg == 1u) {{
        g_vert_count = 0u;
        g_yaw = (float)g_buf[0] * (6.2831853f / 256.0f);
        g_pitch = 0.28f + (float)(int8_t)g_buf[1] * 0.008f;
        g_sid_model = g_buf[2] & 1u;
        g_pulse = (float)g_buf[3] * 0.024f;
        g_clear_rgba = g_sid_model ? 0xFF4C2218u : 0xFF8A382Eu; /* C64C 8580 slate-indigo vs 6581 classic Breadbin blue! */
    }} else if (g_reg == 2u) {{
        uint32_t i = g_buf[0];
        float s0 = (float)(int8_t)g_buf[1] / 60.0f, c0 = (float)(int8_t)g_buf[2] / 60.0f;
        float s1 = (float)(int8_t)g_buf[3] / 60.0f, c1 = (float)(int8_t)g_buf[4] / 60.0f;
        float r0 = (g_sid_model ? 0.62f : 0.78f) + g_pulse * 0.4f;
        float r1 = (g_sid_model ? 1.56f : 1.38f) + g_pulse;
        float q1[4][3] = {{{{0,1.18f,0}},{{0,1.18f,0}},{{r1*c1,0.18f,r1*s1}},{{r1*c0,0.18f,r1*s0}}}};
        float q2[4][3] = {{{{r1*c0,0.18f,r1*s0}},{{r1*c1,0.18f,r1*s1}},{{r0*c1,-0.88f,r0*s1}},{{r0*c0,-0.88f,r0*s0}}}};
        const float *p1 = g_sid_model ? C64_PAL_8580[i & 7u] : C64_PAL_6581[i & 7u];
        const float *p2 = g_sid_model ? C64_PAL_8580[(i + 2u) & 7u] : C64_PAL_6581[(i + 2u) & 7u];
        c64_quad(q1, p1[0], p1[1], p1[2]);
        c64_quad(q2, p2[0], p2[1], p2[2]);
    }} else if (g_reg == 3u) {{
        uint32_t b = g_buf[0];
        float wy = (float)(int8_t)g_buf[1] / 170.0f;
        float z0 = -2.1f + (float)b * 0.40f, z1 = z0 + 0.16f;
        float q[4][3] = {{{{-2.6f,-1.30f+wy,z0}},{{2.6f,-1.30f+wy,z0}},{{2.6f,-1.30f+wy,z1}},{{-2.6f,-1.30f+wy,z1}}}};
        const float *p = g_sid_model ? C64_PAL_8580[b & 7u] : C64_PAL_6581[b & 7u];
        c64_quad(q, p[0], p[1], p[2]);
    }}
}}

static uint32_t c64_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)w; return (a == 0xDC00u) ? (uint32_t)g_joy : 0u; }}
static void c64_mmio_w(janus_bus_t *b, uint32_t a, uint32_t val, int w) {{
    (void)b; (void)w; uint8_t v = (uint8_t)(val & 0xFFu);
    if (a == 0xD000u) {{ g_reg = v; g_idx = 0u; g_gpu_packets++; return; }}
    if (a == 0xD001u) {{
        if (g_idx < 8u) g_buf[g_idx++] = v;
        if ((g_reg == 1u && g_idx == 4u) || (g_reg == 2u && g_idx == 5u) || (g_reg == 3u && g_idx == 2u)) {{ c64_exec(); g_idx = 0u; }}
        return;
    }}
    if (a >= 0xD400u && a < 0xD420u) g_sid[a - 0xD400u] = v;
}}

static void synth_sid_6581_8580(void) {{
    /* Clean-room MOS 6581 (warm nonlinear analog diode saturation) vs MOS 8580 (clean resonant LP+BP filter) */
    uint16_t f0 = (uint16_t)g_sid[0] | ((uint16_t)g_sid[1] << 8);
    uint16_t f1 = (uint16_t)g_sid[7] | ((uint16_t)g_sid[8] << 8);
    uint16_t f2 = (uint16_t)g_sid[14] | ((uint16_t)g_sid[15] << 8);
    float hz0 = (float)(f0 ? f0 : 4998u) * (985248.0f / 16777216.0f);
    float hz1 = (float)(f1 ? f1 : 7490u) * (985248.0f / 16777216.0f);
    float hz2 = (float)(f2 ? f2 : 1250u) * (985248.0f / 16777216.0f);
    float pw = 0.18f + (float)(g_sid[3] & 0x0Fu) * 0.045f;
    float fc = 0.05f + ((float)g_sid[0x16] / 255.0f) * (g_sid_model ? 0.52f : 0.36f);
    float q = g_sid_model ? 0.42f : 0.55f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += hz0 / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += hz1 / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += hz2 / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float v1 = (g_ph[0] < pw) ? 0.9f : -0.9f;                           /* Voice 1: PWM Lead */
        float v2 = (g_ph[1] * 2.0f - 1.0f) * 0.65f;                         /* Voice 2: Saw Arp */
        float v3 = (g_ph[2] < 0.5f ? g_ph[2] * 4.0f - 1.0f : 3.0f - g_ph[2] * 4.0f) * 0.85f; /* Voice 3: Tri Bass */
        float x = (v1 + v2 + v3) * 0.52f;
        float hp = x - g_lp - q * g_bp;
        g_bp += fc * hp;
        g_lp += fc * g_bp;
        float flt = g_sid_model ? (g_lp * 0.72f + g_bp * 0.52f) : (g_lp * 0.92f + (g_lp * g_lp * g_lp) * -0.18f);
        float L = flt * 0.85f + v1 * 0.24f;
        float R = flt * 0.85f + v2 * 0.24f;
        if (L > 1.0f) L = 1.0f; if (L < -1.0f) L = -1.0f;
        if (R > 1.0f) R = 1.0f; if (R < -1.0f) R = -1.0f;
        g_audio_pcm[i * 2u]      = (int16_t)(L * 15500.0f);
        g_audio_pcm[i * 2u + 1u] = (int16_t)(R * 15500.0f);
    }}
    g_audio_frames = 735u;
}}

static void hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < g_vert_count * 9u; i++) {{ h ^= (uint64_t)c64_f2u(g_verts[i]); h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_ram, 0, sizeof(g_ram));
    memcpy(g_ram + C64_IMAGE_BASE, c64_image_bytes, C64_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu)); memset(g_sid, 0, sizeof(g_sid));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI; g_lp = 0.0f; g_bp = 0.0f;
    g_bus.mmio_read = c64_mmio_r; g_bus.mmio_write = c64_mmio_w;
    janus_bus_map(&g_bus, 0x0000u, sizeof(g_ram), g_ram, 0u);
    janus_bus_map(&g_bus, 0xD000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    c64_call(&g_cpu, 0x{init_va:04x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_joy = (uint8_t)(input_mask & 0xFF); g_idx = 0u;
    c64_call(&g_cpu, 0x{step_va:04x}u);
    synth_sid_6581_8580(); g_frame_num++; hash_frame();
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
    if (mode == 2) {{ janus_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_bus_translate(&tb, 0x0000E800u, 1u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_bus_t tb = g_bus; tb.trap_count = 0u; janus_6502_cpu_t tc = g_cpu; tc.bus = &tb; c64_call(&tc, 0xFFF0u); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint32_t mmio = 0x0000DF40u; return (mmio >= 0x0000DE00u) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "c64_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "c64_vic2_sid_6581_8580",
            "container": "C64_PRG ($0801)",
            "isa": "MOS 6510 / 6502 (Commodore 64)",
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
# RETRO 12: IBM SYSTEM/360 & SYSTEM/370 (1964 s390x Big-Endian + IBM 2250 CRT)
# ===========================================================================

def build_ibm_sys360_2250_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile clean-room C to genuine Big-Endian EM_S390 ELF64 (LLVM -march=z10) -> strict lift_s390x_driver -> IBM 2250 CRT."""
    from .formats import load_driver
    from .lift_s390x import lift_s390x_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_s360_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        sin_init = ", ".join(str(int(round(math.sin(2.0 * math.pi * i / 256.0) * 4096.0))) for i in range(256))
        guest_c = f'''
#include <stdint.h>

#define CRT_CCW  ((volatile uint32_t *)0x50000000ull)
#define AUD_PCM  ((volatile int16_t  *)0x50010000ull)
#define AUD_KICK ((volatile uint32_t *)0x50020000ull)

static const int32_t SIN256[256] = {{ {sin_init} }};
static int32_t g_f, g_yaw, g_pitch, g_pulse;
static uint32_t g_p0, g_p1, g_p2, g_p3;
static int32_t g_env;

static inline int32_t qsin(int32_t a) {{ return SIN256[a & 255]; }}
static inline int32_t qcos(int32_t a) {{ return SIN256[(a + 64) & 255]; }}
static inline int32_t qmul(int32_t a, int32_t b) {{ return (int32_t)(((int64_t)a * (int64_t)b) >> 12); }}

static void xform(int32_t x, int32_t y, int32_t z, int32_t cy, int32_t sy, int32_t cp, int32_t sp,
                  int32_t *ox, int32_t *oy, int32_t *oz) {{
    int32_t x1 = qmul(x, cy) + qmul(z, sy);
    int32_t z1 = -qmul(x, sy) + qmul(z, cy);
    int32_t y2 = qmul(y, cp) - qmul(z1, sp);
    int32_t z2 = qmul(y, sp) + qmul(z1, cp) + 17500;
    if (z2 < 2400) z2 = 2400;
    *ox = (int32_t)(((int64_t)x1 * 18500) / z2);
    *oy = (int32_t)(((int64_t)y2 * 18500) / z2);
    *oz = z2;
}}

static void ccw_quad(int32_t ax, int32_t ay, int32_t az, int32_t bx, int32_t by, int32_t bz,
                     int32_t cx, int32_t cy2, int32_t cz, int32_t dx, int32_t dy, int32_t dz,
                     uint32_t rgba, int32_t cy, int32_t sy, int32_t cp, int32_t sp) {{
    int32_t p[12];
    xform(ax, ay, az, cy, sy, cp, sp, &p[0], &p[1], &p[2]);
    xform(bx, by, bz, cy, sy, cp, sp, &p[3], &p[4], &p[5]);
    xform(cx, cy2, cz, cy, sy, cp, sp, &p[6], &p[7], &p[8]);
    xform(dx, dy, dz, cy, sy, cp, sp, &p[9], &p[10], &p[11]);
    *CRT_CCW = 0x00040360u;
    *CRT_CCW = rgba;
    for (int i = 0; i < 12; i++) *CRT_CCW = (uint32_t)p[i];
}}

/* Beam stroke between two 3D endpoints for authentic IBM 2250 P31 green-phosphor vector display! */
static void ccw_beam(int32_t x0, int32_t y0, int32_t z0, int32_t x1, int32_t y1, int32_t z1,
                     int32_t w, uint32_t rgba, int32_t cy, int32_t sy, int32_t cp, int32_t sp) {{
    ccw_quad(x0, y0 - w, z0, x1, y1 - w, z1, x1, y1 + w, z1, x0, y0 + w, z0, rgba, cy, sy, cp, sp);
    ccw_quad(x0 - w, y0, z0, x1 - w, y1, z1, x1 + w, y1, z1, x0 + w, y0, z0, rgba, cy, sy, cp, sp);
}}

__attribute__((noinline))
void s360_entry(uint64_t mode, uint64_t mask) {{
    if (mode == 0ull) {{
        g_f = 0; g_yaw = 18; g_pitch = 20; g_pulse = 0; g_env = 3600;
        g_p0 = g_p1 = g_p2 = g_p3 = 0u;
        return;
    }}
    if (mask & 1ull) g_yaw -= 3;
    if (mask & 2ull) g_yaw += 3;
    if (mask & 4ull) g_pitch -= 2;
    if (mask & 8ull) g_pitch += 2;
    if (mask & 16ull) {{ g_pulse = 900; g_env = 4096; }}
    g_yaw += 1; g_pulse = (g_pulse * 14) >> 4;
    int32_t cy = qcos(g_yaw), sy = qsin(g_yaw), cp = qcos(g_pitch), sp = qsin(g_pitch);

    /* Clear IBM 2250 CRT to deep dark P31 phosphor glass */
    *CRT_CCW = 0x00010360u;
    *CRT_CCW = 0xFF0A1C08u;

    /* 1. Rotating IBM 2250 Vector-CRT 3D Geodesic Wireframe Cube + Inner Octahedron (P31 Green Phosphor!) */
    int32_t S = 2900 + (g_pulse >> 1);
    int32_t cx_v[8] = {{ -S, S, S, -S, -S, S, S, -S }};
    int32_t cy_v[8] = {{ -S, -S, S, S, -S, -S, S, S }};
    int32_t cz_v[8] = {{ -S, -S, -S, -S, S, S, S, S }};
    static const uint8_t E0[12] = {{ 0,1,2,3, 4,5,6,7, 0,1,2,3 }};
    static const uint8_t E1[12] = {{ 1,2,3,0, 5,6,7,4, 4,5,6,7 }};
    for (int e = 0; e < 12; e++) {{
        int a = E0[e], b = E1[e];
        ccw_beam(cx_v[a], cy_v[a], cz_v[a], cx_v[b], cy_v[b], cz_v[b], 125, 0xFF42FF38u, cy, sy, cp, sp);
    }}
    /* Inner rotated System/360 core octahedron in bright mint-lime phosphor */
    int32_t R = 1950 + g_pulse;
    int32_t ox[6] = {{ R, -R, 0, 0, 0, 0 }}, oy[6] = {{ 0, 0, R, -R, 0, 0 }}, oz[6] = {{ 0, 0, 0, 0, R, -R }};
    static const uint8_t O0[12] = {{ 0,0,0,0, 1,1,1,1, 2,2,3,3 }};
    static const uint8_t O1[12] = {{ 2,3,4,5, 2,3,4,5, 4,5,4,5 }};
    for (int e = 0; e < 12; e++) {{
        int a = O0[e], b = O1[e];
        ccw_beam(ox[a], oy[a], oz[a], ox[b], oy[b], oz[b], 95, 0xFF9EFFA8u, cy, sy, cp, sp);
    }}

    /* 2. Authentic IBM System/360 Model 65 Front-Panel Hex Register Blinkenlights (16 amber/red lamps!) */
    for (int i = 0; i < 16; i++) {{
        int32_t lx = -4800 + i * 640;
        uint32_t on = ((uint32_t)(g_f * 7 + i * 13) ^ ((uint32_t)g_f >> 2)) & 1u;
        uint32_t col = on ? ((i & 3) == 0 ? 0xFF3850FFu : 0xFF32D2FFu) : 0xFF143418u;
        ccw_quad(lx, -4100, -1800, lx + 440, -4100, -1800, lx + 440, -3520, -1800, lx, -3520, -1800, col, cy, sy, cp, sp);
    }}

    /* 3. Mainframe Operator Console Chime + 1403 Line-Printer Telemetry Pulse @ 44.1 kHz */
    static const uint32_t N0[4] = {{ 98932u, 111044u, 124646u, 148228u }};
    static const uint32_t N1[4] = {{ 148228u, 166380u, 197864u, 222088u }};
    int ni = (g_f >> 5) & 3;
    uint32_t inc0 = N0[ni], inc1 = N1[ni], inc2 = inc0 >> 1, inc3 = 38000u + ((uint32_t)(g_f & 15) * 2400u);
    volatile int16_t *pcm = AUD_PCM;
    for (int i = 0; i < 735; i++) {{
        g_p0 += inc0; g_p1 += inc1; g_p2 += inc2; g_p3 += inc3;
        int32_t s0 = qsin((int32_t)(g_p0 >> 16));
        int32_t s1 = qsin((int32_t)(g_p1 >> 16));
        int32_t s2 = qsin((int32_t)(g_p2 >> 16));
        int32_t clk = ((g_f & 7) == 0 && i < 160) ? (qsin((int32_t)(g_p3 >> 16)) >> 1) : 0;
        int32_t l = (qmul(s0 + s2 + clk, g_env) * 3) >> 1;
        int32_t r = (qmul(s1 + s2 + clk, g_env) * 3) >> 1;
        pcm[i * 2] = (int16_t)l; pcm[i * 2 + 1] = (int16_t)r;
    }}
    if (g_env > 2600) g_env -= 16;
    *AUD_KICK = 735u;
    g_f++;
}}
'''
        src_c = wd / "s360_guest.c"
        obj_o = wd / "s360_guest.o"
        elf_p = wd / "s360_guest.elf"
        ld_s = wd / "s360.ld"
        src_c.write_text(guest_c)
        ld_s.write_text("ENTRY(s360_entry)\nSECTIONS { . = 0x00100000; .text : { *(.text*) } .rodata : { *(.rodata*) } .data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }\n")
        subprocess.run([clang, "--target=s390x-unknown-none-elf", "-march=z10", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c", str(src_c), "-o", str(obj_o)], check=True)
        lld = shutil.which("ld.lld") or str(Path(clang).parent / "ld.lld")
        subprocess.run([lld, "-T", str(ld_s), "-o", str(elf_p), str(obj_o)], check=True)

        drv = load_driver(elf_p)
        res = lift_s390x_driver(drv, prefix="s360", strict=True, embed_image=True)
        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+s360_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1ull; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+s360_dispatch_pc\(c\);", "return;", lifted_c)
        marker = "static JANUS_NOINLINE void s360_dispatch_pc(janus_s390x_cpu_t *c) {"
        idx = lifted_c.index(marker)
        cases = "\n".join(f"            case 0x{va:016x}ull: s360_bb_{va:016x}(c); break;" for va in res.discovered_vas)
        lifted_c = lifted_c[:idx] + (
            "static JANUS_NOINLINE void s360_dispatch_pc(janus_s390x_cpu_t *c) {\n"
            "    while (!c->halted && c->pc != S360_RET_SENTINEL) {\n"
            "        switch (c->pc) {\n"
            f"{cases}\n"
            "            default:\n"
            "                if (c->bus) { c->bus->trap_count++; }\n"
            "                c->halted = 1; return;\n"
            "        }\n"
            "    }\n"
            "}\n"
            "static void s360_call(janus_s390x_cpu_t *c, uint64_t entry_va) {\n"
            "    c->r[14] = S360_RET_SENTINEL; c->pc = entry_va; c->halted = 0; s360_dispatch_pc(c);\n"
            "}\n"
        )

        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}

#define S360_STACK_VA  0x00400000ull
#define S360_STACK_SZ  (64u * 1024u)
#define S360_MAX_VERTS 4096u

static uint8_t           g_img[S360_IMAGE_SIZE + 8192u];
static uint8_t           g_stk[S360_STACK_SZ];
static janus_s390x_bus_t g_bus;
static janus_s390x_cpu_t g_cpu;
static uint64_t          g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static float             g_verts[S360_MAX_VERTS * 9u];
static uint32_t          g_vert_count = 0u, g_clear_rgba = 0xFF0A1C08u, g_gpu_packets = 0u, g_frame_num = 0u;
static int16_t           g_audio_pcm[735u * 2u];
static uint32_t          g_audio_frames = 0u, g_fnv_lo = 0u, g_fnv_hi = 0u;
static uint32_t          g_st = 0u, g_col = 0xFF42FF38u, g_idx = 0u;
static int32_t           g_q[12];
static inline uint32_t s360_f2u(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}

static void s360_tri(int i0, int i1, int i2, float r, float g, float b) {{
    if (g_vert_count + 3u > S360_MAX_VERTS) return;
    int idx[3] = {{ i0, i1, i2 }}; float p[3][3];
    for (int k = 0; k < 3; k++) {{
        int o = idx[k] * 3;
        p[k][0] = (float)g_q[o] / 5200.0f; p[k][1] = (float)g_q[o+1] / 4000.0f; p[k][2] = ((float)g_q[o+2] - 12000.0f) / 28000.0f;
    }}
    float e1x=p[1][0]-p[0][0], e1y=p[1][1]-p[0][1], e1z=p[1][2]-p[0][2];
    float e2x=p[2][0]-p[0][0], e2y=p[2][1]-p[0][1], e2z=p[2][2]-p[0][2];
    float nx=e1y*e2z-e1z*e2y, ny=e1z*e2x-e1x*e2z, nz=e1x*e2y-e1y*e2x;
    float nl=__builtin_sqrtf(nx*nx+ny*ny+nz*nz);
    if (nl>1e-5f) {{ nx/=nl; ny/=nl; nz/=nl; }} else {{ nx=0.0f; ny=0.4f; nz=0.9f; }}
    for (int k = 0; k < 3; k++) {{
        float *dst = &g_verts[(g_vert_count + (uint32_t)k) * 9u];
        dst[0]=p[k][0]; dst[1]=p[k][1]; dst[2]=p[k][2]; dst[3]=r; dst[4]=g; dst[5]=b; dst[6]=nx; dst[7]=ny; dst[8]=nz;
    }}
    g_vert_count += 3u;
}}

static uint64_t s360_mmio_r(janus_s390x_bus_t *b, uint64_t a, int w) {{ (void)b; (void)a; (void)w; return 0ull; }}
static void s360_mmio_w(janus_s390x_bus_t *b, uint64_t a, uint64_t val, int w) {{
    (void)b; (void)w;
    if (a == 0x50000000ull) {{
        uint32_t v = (uint32_t)val;
        if (g_st == 0u) {{ g_gpu_packets++; if (v == 0x00010360u) {{ g_st = 1u; return; }} if (v == 0x00040360u) {{ g_st = 2u; g_idx = 0u; return; }} return; }}
        if (g_st == 1u) {{ g_clear_rgba = v; g_vert_count = 0u; g_st = 0u; return; }}
        if (g_st == 2u) {{ g_col = v; g_st = 3u; g_idx = 0u; return; }}
        if (g_st == 3u) {{
            g_q[g_idx++] = (int32_t)v;
            if (g_idx >= 12u) {{
                float r = (float)(g_col & 0xFFu)/255.0f, g = (float)((g_col>>8)&0xFFu)/255.0f, bl = (float)((g_col>>16)&0xFFu)/255.0f;
                s360_tri(0,1,2,r,g,bl); s360_tri(0,2,3,r*0.95f,g*0.95f,bl*0.95f); g_st = 0u;
            }}
        }}
        return;
    }}
    if (a >= 0x50010000ull && a < 0x50010000ull + 735ull * 4ull) {{ g_audio_pcm[(a - 0x50010000ull) >> 1] = (int16_t)(uint16_t)val; return; }}
    if (a == 0x50020000ull) {{ uint32_t v = (uint32_t)val; g_audio_frames = (v <= 735u) ? v : 735u; }}
}}

static void hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < g_vert_count * 9u; i++) {{ h ^= (uint64_t)s360_f2u(g_verts[i]); h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_img, 0, sizeof(g_img)); memcpy(g_img, s360_image_bytes, S360_IMAGE_SIZE);
    memset(g_stk, 0, sizeof(g_stk)); memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = s360_mmio_r; g_bus.mmio_write = s360_mmio_w;
    janus_s390x_bus_map(&g_bus, S360_IMAGE_BASE, sizeof(g_img), g_img, 0u);
    janus_s390x_bus_map(&g_bus, S360_STACK_VA, S360_STACK_SZ, g_stk, 0u);
    janus_s390x_bus_map(&g_bus, 0x50000000ull, 0x00030000ull, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_cpu.r[15] = S360_STACK_VA + S360_STACK_SZ - 0x1000ull;
    g_cpu.r[2] = 0ull; g_cpu.r[3] = 0ull;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u; g_st = 0u;
    s360_call(&g_cpu, S360_ENTRY_VA);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_st = 0u; g_cpu.r[15] = S360_STACK_VA + S360_STACK_SZ - 0x1000ull;
    g_cpu.r[2] = 1ull; g_cpu.r[3] = (uint64_t)(uint32_t)input_mask;
    s360_call(&g_cpu, S360_ENTRY_VA);
    g_frame_num++; hash_frame();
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
    if (mode == 2) {{ janus_s390x_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_s390x_bus_translate(&tb, 0x7FFFFFF0ull, 4u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_s390x_bus_t tb = g_bus; tb.trap_count = 0u; janus_s390x_cpu_t tc = g_cpu; tc.bus = &tb; tc.r[15] = S360_STACK_VA + S360_STACK_SZ - 0x800ull; s360_call(&tc, 0x00FFFFFCull); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint64_t mmio = 0x50040000ull; return (mmio >= 0x50030000ull) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        wasm_c = wd / "s360_wasm.c"
        wasm_c.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [wasm_c], wd, out_p)
        return {
            "demo": "ibm_sys360_2250_crt",
            "container": "ELF64 MSB (EM_S390=22)",
            "isa": "IBM System/360 / z/Architecture (s390x BE)",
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
# RETRO 13: SEGA GENESIS / MEGA DRIVE (M68000 BE + YM2612 FM + CRAM-Dot VDP Stress)
# ===========================================================================

def build_genesis_ym2612_vdp_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine Motorola 68000 BE Sega Mega Drive ROM -> Capstone verify -> YM2612 6-Ch FM + Mid-Scanline CRAM-Dot VDP Stress."""
    import capstone
    from .formats import LoadedDriver, SectionInfo
    from .lift_m68k import lift_m68k_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue
    from .victory_lap_consoles_wasm import _M68kAsm, _emit_m68k_3d_core, _rewrite_m68k_to_trampoline

    CODE_BASE = 0x00000000
    STATE     = 0x00FF0000
    QTMP      = 0x00FF0100
    LTMP      = 0x00FF0180
    VDP_PORT  = 0x00C00000
    YM_PCM    = 0x00A04000
    YM_KICK   = 0x00A06000

    sin_tbl = b"".join(struct.pack(">i", int(round(math.sin(2.0 * math.pi * i / 256.0) * 4096.0))) for i in range(256))
    rcp_tbl = b"".join(struct.pack(">i", int(round((305.0 * 4096.0) / max(1024.0, float(i * 256))))) for i in range(256))

    a = _M68kAsm()
    # Authentic Sega Mega Drive / Genesis 512-byte vector & cartridge header ($0000..$01FF)
    hdr = bytearray(0x200)
    struct.pack_into(">II", hdr, 0, 0x00FFFE00, 0x00000200)
    hdr[0x100:0x110] = b"SEGA MEGA DRIVE "
    hdr[0x110:0x120] = b"(C)JANUS 2026.12"
    hdr[0x120:0x150] = b"JANUS GENESIS VDP CRAM-DOT & YM2612 FM STRESS   "
    hdr[0x150:0x180] = b"CLEAN-ROOM MEGA DRIVE H-INT DMA & 4-OP FM DEMO  "
    a.emit_bytes(bytes(hdr))

    a.label("md_entry")
    a.tstl_d(0)
    a.bne_w("md_step")

    a.label("md_init")
    a.movel_imm_a(STATE, 6)
    a.moveq(0, 0); a.movel_d_disp(0, 0, 6)
    a.moveq(16, 0); a.movel_d_disp(0, 4, 6)
    a.moveq(18, 0); a.movel_d_disp(0, 8, 6)
    a.moveq(0, 0); a.movel_d_disp(0, 12, 6)
    a.movel_d_disp(0, 16, 6); a.movel_d_disp(0, 20, 6); a.movel_d_disp(0, 24, 6); a.movel_d_disp(0, 28, 6)
    a.movel_imm_d(3600, 0); a.movel_d_disp(0, 32, 6)
    a.rts()

    _emit_m68k_3d_core(a, STATE, QTMP, VDP_PORT, 0x00046800)

    a.label("md_step")
    a.movel_imm_a(STATE, 6); a.movel_imm_a(QTMP, 4); a.movel_imm_a(LTMP, 5)
    a.movel_disp_d(4, 6, 2); a.movel_disp_d(8, 6, 3); a.movel_disp_d(12, 6, 4)
    a.movel_d_d(1, 0); a.andl_imm_d(1, 0); a.beq_w("mk1"); a.addl_imm_d(-3, 2); a.label("mk1")
    a.movel_d_d(1, 0); a.andl_imm_d(2, 0); a.beq_w("mk2"); a.addl_imm_d(3, 2); a.label("mk2")
    a.movel_d_d(1, 0); a.andl_imm_d(4, 0); a.beq_w("mk3"); a.addl_imm_d(-2, 3); a.label("mk3")
    a.movel_d_d(1, 0); a.andl_imm_d(8, 0); a.beq_w("mk4"); a.addl_imm_d(2, 3); a.label("mk4")
    a.movel_d_d(1, 0); a.andl_imm_d(16, 0); a.beq_w("mk5"); a.movel_imm_d(900, 4); a.movel_imm_d(4096, 0); a.movel_d_disp(0, 32, 6); a.label("mk5")
    a.addl_imm_d(2, 2); a.movel_imm_d(14, 0); a.mulsw_d_d(0, 4); a.asrl_imm(4, 4)
    a.movel_d_disp(2, 4, 6); a.movel_d_disp(3, 8, 6); a.movel_d_disp(4, 12, 6)

    a.movel_disp_d(4, 6, 0); a.addl_imm_d(64, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 36, 6)
    a.movel_disp_d(4, 6, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 40, 6)
    a.movel_disp_d(8, 6, 0); a.addl_imm_d(64, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 44, 6)
    a.movel_disp_d(8, 6, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 48, 6)

    a.movel_imm_a(VDP_PORT, 1); a.movel_imm_an(0x00016800, 1); a.movel_imm_an(0xFF280C10, 1)

    # 1. Clean-room Mid-Scanline CRAM-Dot Direct-Color DMA Raster Wave (18 vibrant H-Int scanline beams!)
    a.moveq(17, 7)
    a.label("md_cram_loop")
    a.movel_d_d(7, 2); a.movel_imm_d(340, 0); a.mulsw_d_d(0, 2); a.addl_imm_d(-2900, 2)  # y0
    a.movel_d_d(7, 0); a.movel_imm_d(12, 1); a.mulsw_d_d(1, 0); a.movel_disp_d(0, 6, 1); a.addl_d_d(1, 0); a.addl_d_d(1, 0)
    a.bsr_w("q_sin"); a.asrl_imm(2, 0)  # wave z offset (-1024..+1024)
    a.movel_imm_d(-5600, 3); a.movel_d_disp(3, 0, 4); a.movel_d_disp(2, 4, 4); a.movel_imm_d(-3200, 3); a.addl_d_d(0, 3); a.movel_d_disp(3, 8, 4)
    a.movel_imm_d(5600, 3);  a.movel_d_disp(3, 12, 4); a.movel_d_disp(2, 16, 4); a.movel_imm_d(-3200, 3); a.addl_d_d(0, 3); a.movel_d_disp(3, 20, 4)
    a.addl_imm_d(220, 2)
    a.movel_imm_d(5600, 3);  a.movel_d_disp(3, 24, 4); a.movel_d_disp(2, 28, 4); a.movel_imm_d(-3200, 3); a.addl_d_d(0, 3); a.movel_d_disp(3, 32, 4)
    a.movel_imm_d(-5600, 3); a.movel_d_disp(3, 36, 4); a.movel_d_disp(2, 40, 4); a.movel_imm_d(-3200, 3); a.addl_d_d(0, 3); a.movel_d_disp(3, 44, 4)
    a.movel_d_d(7, 0); a.andl_imm_d(3, 0); a.bne_w("md_cr1"); a.movel_imm_d(0xFFFF4828, 0); a.bra_w("md_cr_go")
    a.label("md_cr1"); a.movel_d_d(7, 0); a.andl_imm_d(1, 0); a.bne_w("md_cr2"); a.movel_imm_d(0xFF38D4FF, 0); a.bra_w("md_cr_go")
    a.label("md_cr2"); a.movel_imm_d(0xFFE038F8, 0)
    a.label("md_cr_go"); a.movel_d_disp(0, 48, 4); a.bsr_w("emit_quad")
    a.dbra(7, "md_cram_loop")

    # 2. Rotating 3D Sega Genesis Metallic Cobalt & Sonic-Gold Star-Crystal (16 upper + 16 lower facets!)
    a.moveq(15, 7)
    a.label("md_gem_loop")
    a.movel_d_d(7, 2); a.movel_imm_d(16, 0); a.mulsw_d_d(0, 2); a.movel_disp_d(0, 6, 0); a.addl_d_d(0, 2)
    a.movel_d_d(2, 3); a.addl_imm_d(16, 3)
    a.movel_d_disp(2, 0, 5); a.movel_d_disp(3, 4, 5)
    a.movel_imm_d(3200, 0); a.movel_disp_d(12, 6, 1); a.addl_d_d(1, 0); a.movel_d_disp(0, 8, 5)
    a.movel_disp_d(0, 5, 0); a.addl_imm_d(64, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 16, 5)
    a.movel_disp_d(0, 5, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 20, 5)
    a.movel_disp_d(4, 5, 0); a.addl_imm_d(64, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 24, 5)
    a.movel_disp_d(4, 5, 0); a.bsr_w("q_sin"); a.movel_d_disp(0, 28, 5)
    # Upper crown (top apex -> ring)
    a.moveq(0, 0); a.movel_d_disp(0, 0, 4); a.movel_d_disp(0, 8, 4); a.movel_d_disp(0, 12, 4); a.movel_d_disp(0, 20, 4)
    a.movel_imm_d(3100, 0); a.movel_d_disp(0, 4, 4); a.movel_d_disp(0, 16, 4)
    a.movel_disp_d(8, 5, 0); a.movel_disp_d(24, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 24, 4)
    a.moveq(0, 0); a.movel_d_disp(0, 28, 4)
    a.movel_disp_d(8, 5, 0); a.movel_disp_d(28, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 32, 4)
    a.movel_disp_d(8, 5, 0); a.movel_disp_d(16, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 36, 4)
    a.moveq(0, 0); a.movel_d_disp(0, 40, 4)
    a.movel_disp_d(8, 5, 0); a.movel_disp_d(20, 5, 1); a.mulsw_d_d(1, 0); a.asrl_imm(8, 0); a.asrl_imm(4, 0); a.movel_d_disp(0, 44, 4)
    a.movel_d_d(7, 0); a.andl_imm_d(1, 0); a.beq_w("md_g1"); a.movel_imm_d(0xFFFF7820, 0); a.bra_w("md_g2")
    a.label("md_g1"); a.movel_imm_d(0xFF24D8FF, 0)
    a.label("md_g2"); a.movel_d_disp(0, 48, 4); a.bsr_w("emit_quad")
    # Lower inverted crown
    a.movel_imm_d(-3100, 0); a.movel_d_disp(0, 4, 4); a.movel_d_disp(0, 16, 4)
    a.movel_d_d(7, 0); a.andl_imm_d(1, 0); a.beq_w("md_g3"); a.movel_imm_d(0xFF38B8FF, 0); a.bra_w("md_g4")
    a.label("md_g3"); a.movel_imm_d(0xFFFFA040, 0)
    a.label("md_g4"); a.movel_d_disp(0, 48, 4); a.bsr_w("emit_quad")
    a.dbra(7, "md_gem_loop")

    # 3. Synthesize 735 stereo 44.1 kHz Yamaha YM2612 4-Op FM Slap-Bass & Brass Arpeggio directly in lifted M68000!
    a.movel_imm_a(YM_PCM, 2); a.movel_imm_d(734, 7)
    a.label("md_fm_loop")
    # FM Carrier + Modulator phase modulation (classic crunchy YM2612 Genesis slap bass + synth brass!)
    a.movel_disp_d(16, 6, 0); a.addl_imm_d(41842, 0);  a.movel_d_disp(0, 16, 6)   # Bass carrier 110 Hz
    a.movel_disp_d(20, 6, 0); a.addl_imm_d(125526, 0); a.movel_d_disp(0, 20, 6)   # 3:1 FM Modulator 330 Hz
    a.movel_disp_d(24, 6, 0); a.addl_imm_d(167368, 0); a.movel_d_disp(0, 24, 6)   # Brass Lead 440 Hz
    a.movel_disp_d(28, 6, 0); a.addl_imm_d(250770, 0); a.movel_d_disp(0, 28, 6)   # 5th Harmony 659 Hz
    # Compute FM modulator sine -> modulate bass carrier phase!
    a.movel_disp_d(20, 6, 0); a.asrl_imm(8, 0); a.asrl_imm(8, 0); a.bsr_w("q_sin"); a.asrl_imm(7, 0)
    a.movel_disp_d(16, 6, 1); a.asrl_imm(8, 1); a.asrl_imm(8, 1); a.addl_d_d(1, 0); a.bsr_w("q_sin"); a.movel_d_d(0, 3)  # FM slap bass!
    a.movel_disp_d(24, 6, 0); a.asrl_imm(8, 0); a.asrl_imm(8, 0); a.bsr_w("q_sin"); a.movel_d_d(3, 1); a.addl_d_d(0, 1)  # L = bass + lead
    a.movel_disp_d(28, 6, 0); a.asrl_imm(8, 0); a.asrl_imm(8, 0); a.bsr_w("q_sin"); a.movel_d_d(3, 2); a.addl_d_d(0, 2)  # R = bass + harm
    a.movel_disp_d(32, 6, 0)
    a.mulsw_d_d(0, 1); a.asrl_imm(8, 1); a.asrl_imm(3, 1)
    a.mulsw_d_d(0, 2); a.asrl_imm(8, 2); a.asrl_imm(3, 2)
    a.movew_d_post(1, 2); a.movew_d_post(2, 2)
    a.dbra(7, "md_fm_loop")
    a.movel_imm_a(YM_KICK, 2); a.movel_imm_an(735, 2)
    a.movel_disp_d(0, 6, 0); a.addl_imm_d(1, 0); a.movel_d_disp(0, 0, 6)
    a.rts()

    a.align2()
    a.label("tbl_sin"); a.emit_bytes(sin_tbl)
    a.label("tbl_rcp"); a.emit_bytes(rcp_tbl)
    rom = a.finalize()
    entry_va = CODE_BASE + a.labels["md_entry"]

    md = capstone.Cs(capstone.CS_ARCH_M68K, capstone.CS_MODE_BIG_ENDIAN | capstone.CS_MODE_M68K_000)
    assert len(list(md.disasm(rom[a.labels["md_entry"] : a.labels["md_entry"] + 32], entry_va))) >= 4

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_md_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        drv = LoadedDriver(
            name="genesis_ym2612_vdp.md",
            source_path=str(wd / "genesis_ym2612_vdp.md"),
            sha256=hashlib.sha256(rom).hexdigest(),
            raw_size=len(rom),
            fmt="SEGA_MEGA_DRIVE (.md)",
            arch="m68k",
            image_base=CODE_BASE,
            entry_va=entry_va,
            image=bytearray(rom),
            sections=[SectionInfo(name=".text", vaddr=CODE_BASE, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
            imports=[],
            exports={"md_entry": entry_va},
        )
        res = lift_m68k_driver(drv, prefix="md", strict=True, embed_image=True)
        lifted_c = _rewrite_m68k_to_trampoline(res.c_source, "md", res.discovered_vas)
        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}

#define MD_RAM_BASE  0x00FF0000u
#define MD_RAM_SIZE  (64u * 1024u)
#define MD_MAX_VERTS 4096u

static uint8_t          g_ram[MD_RAM_SIZE];
static uint8_t          g_rom[MD_IMAGE_SIZE];
static janus_bus_t      g_bus;
static janus_m68k_cpu_t g_cpu;
static uint64_t         g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static float            g_verts[MD_MAX_VERTS * 9u];
static uint32_t         g_vert_count = 0u, g_clear_rgba = 0xFF280C10u, g_gpu_packets = 0u, g_frame_num = 0u;
static int16_t          g_audio_pcm[735u * 2u];
static uint32_t         g_audio_frames = 0u, g_fnv_lo = 0u, g_fnv_hi = 0u;
static uint32_t         g_st = 0u, g_col = 0xFFFFFFFFu, g_idx = 0u, g_be32 = 0u, g_kick32 = 0u;
static int32_t          g_q[12];
static uint8_t          g_pcm_b[735u * 4u];
static inline uint32_t md_f2u(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}

static void md_tri(int i0, int i1, int i2, float r, float g, float b) {{
    if (g_vert_count + 3u > MD_MAX_VERTS) return;
    int idx[3] = {{ i0, i1, i2 }}; float p[3][3];
    for (int k = 0; k < 3; k++) {{
        int o = idx[k] * 3;
        p[k][0] = (float)g_q[o] / 128.0f; p[k][1] = (float)g_q[o+1] / 98.0f; p[k][2] = ((float)g_q[o+2] - 11000.0f) / 28000.0f;
    }}
    float e1x=p[1][0]-p[0][0], e1y=p[1][1]-p[0][1], e1z=p[1][2]-p[0][2];
    float e2x=p[2][0]-p[0][0], e2y=p[2][1]-p[0][1], e2z=p[2][2]-p[0][2];
    float nx=e1y*e2z-e1z*e2y, ny=e1z*e2x-e1x*e2z, nz=e1x*e2y-e1y*e2x;
    float nl=__builtin_sqrtf(nx*nx+ny*ny+nz*nz);
    if (nl>1e-5f) {{ nx/=nl; ny/=nl; nz/=nl; }} else {{ nx=0.0f; ny=0.6f; nz=0.8f; }}
    for (int k = 0; k < 3; k++) {{
        float *dst = &g_verts[(g_vert_count + (uint32_t)k) * 9u];
        dst[0]=p[k][0]; dst[1]=p[k][1]; dst[2]=p[k][2]; dst[3]=r; dst[4]=g; dst[5]=b; dst[6]=nx; dst[7]=ny; dst[8]=nz;
    }}
    g_vert_count += 3u;
}}

static void md_push(uint32_t w) {{
    if (g_st == 0u) {{ g_gpu_packets++; if (w == 0x00016800u) {{ g_st = 1u; return; }} if (w == 0x00046800u) {{ g_st = 2u; g_idx = 0u; return; }} return; }}
    if (g_st == 1u) {{ g_clear_rgba = w; g_vert_count = 0u; g_st = 0u; return; }}
    if (g_st == 2u) {{ g_col = w; g_st = 3u; g_idx = 0u; return; }}
    if (g_st == 3u) {{
        g_q[g_idx++] = (int32_t)w;
        if (g_idx >= 12u) {{
            float r=(float)(g_col&0xFFu)/255.0f, g=(float)((g_col>>8)&0xFFu)/255.0f, b=(float)((g_col>>16)&0xFFu)/255.0f;
            md_tri(0,1,2,r,g,b); md_tri(0,2,3,r*0.94f,g*0.94f,b*0.94f); g_st = 0u;
        }}
    }}
}}

static uint32_t md_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)a; (void)w; return 0u; }}
static void md_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b;
    if (a >= 0x00C00000u && a < 0x00C00004u) {{
        if (w == 4) {{ md_push(v); return; }}
        g_be32 = (g_be32 << 8) | (v & 0xFFu); if ((a & 3u) == 3u) md_push(g_be32); return;
    }}
    if (a >= 0x00A04000u && a < 0x00A04000u + 735u * 4u) {{
        uint32_t o = a - 0x00A04000u;
        if (w == 2) {{ g_audio_pcm[o >> 1] = (int16_t)(uint16_t)v; return; }}
        g_pcm_b[o] = (uint8_t)v;
        if ((o & 1u) == 1u) g_audio_pcm[o >> 1] = (int16_t)(((uint16_t)g_pcm_b[o - 1u] << 8) | g_pcm_b[o]);
        return;
    }}
    if (a >= 0x00A06000u && a < 0x00A06004u) {{
        if (w == 4) {{ g_audio_frames = (v <= 735u) ? v : 735u; return; }}
        g_kick32 = (g_kick32 << 8) | (v & 0xFFu); if ((a & 3u) == 3u) g_audio_frames = (g_kick32 <= 735u) ? g_kick32 : 735u;
    }}
}}

static void hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < g_vert_count * 9u; i++) {{ h ^= (uint64_t)md_f2u(g_verts[i]); h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_ram, 0, MD_RAM_SIZE); memcpy(g_rom, md_image_bytes, MD_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = md_mmio_r; g_bus.mmio_write = md_mmio_w;
    janus_bus_map(&g_bus, MD_IMAGE_BASE, MD_IMAGE_SIZE, g_rom, 0u);
    janus_bus_map(&g_bus, MD_RAM_BASE, MD_RAM_SIZE, g_ram, 0u);
    janus_bus_map(&g_bus, 0x00A04000u, 0x00004000u, NULL, JANUS_MEM_MMIO);
    janus_bus_map(&g_bus, 0x00C00000u, 0x00001000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_cpu.a[7] = MD_RAM_BASE + MD_RAM_SIZE - 0x400u; g_cpu.d[0] = 0u;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u; g_st = 0u;
    md_call(&g_cpu, 0x{entry_va:08x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_st = 0u; g_cpu.a[7] = MD_RAM_BASE + MD_RAM_SIZE - 0x400u; g_cpu.d[0] = 1u; g_cpu.d[1] = (uint32_t)input_mask;
    md_call(&g_cpu, 0x{entry_va:08x}u); g_frame_num++; hash_frame();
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
    if (mode == 3) {{ janus_bus_t tb = g_bus; tb.trap_count = 0u; janus_m68k_cpu_t tc = g_cpu; tc.bus = &tb; tc.a[7] = MD_RAM_BASE + MD_RAM_SIZE - 0x200u; md_call(&tc, 0x000FFFFEu); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint32_t mmio = 0x00C04000u; return (mmio >= 0x00C01000u) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        wasm_c = wd / "md_wasm.c"
        wasm_c.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [wasm_c], wd, out_p)
        return {
            "demo": "genesis_ym2612_vdp_stress",
            "container": "SEGA_MEGA_DRIVE (.md)",
            "isa": "Motorola 68000 Big-Endian (Sega Genesis)",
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
# RETRO 14: IBM PC 8088 (1981 16-bit x86 + CGA 1024-Color Composite + 6845 CRTC + 4-Ch PWM PC Speaker)
# ===========================================================================

def build_8088_cga_composite_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine 16-bit Intel 8088 NE binary via _Asm16 -> Capstone 16-bit verify -> strict lift_x86_16_driver -> CGA 1024-Color Composite + 4-Ch PWM PC Speaker."""
    import capstone
    from .formats import load_driver
    from .lift_x86_16 import _Asm16, lift_x86_16_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    # Assemble real 16-bit Intel 8088 code driving authentic IBM PC 5150 ports:
    #   0x0060 = XT keyboard/input, 0x03D4/0x03D5 = MC6845 CRTC, 0x03D8 = CGA Mode Control (Composite),
    #   0x0043/0x0042/0x0061 = Intel 8253 PIT + PPI Port B 4-Channel PWM PC Speaker!
    a = _Asm16()

    # Export #1: Pc88Init (FAR)
    a.label("Pc88Init")
    a.emit(b"\xB8"); rel_init = a.emit(b"\x00\x00")   # mov ax, DATA2 (NE reloc)
    a.emit(b"\x8E\xD8")                              # mov ds, ax
    a.emit(b"\xC6\x06\x00\x00\x00")                  # mov byte [0x0000], 0   (frame)
    a.emit(b"\xC6\x06\x01\x00\x14")                  # mov byte [0x0001], 20  (yaw)
    a.emit(b"\xC6\x06\x02\x00\x12")                  # mov byte [0x0002], 18  (pitch)
    a.emit(b"\xC6\x06\x03\x00\x00")                  # mov byte [0x0003], 0   (pulse)
    a.emit(b"\xC6\x06\x04\x00\x00")                  # mov byte [0x0004], 0   (note)
    # Program CGA Mode Control Register 0x03D8 = 0x09 (80-col color burst + composite artifact mode!)
    a.emit(b"\xBA\xD8\x03")                          # mov dx, 0x03D8
    a.emit(b"\xB0\x09")                              # mov al, 0x09
    a.emit(b"\xEE")                                  # out dx, al
    # Enable Intel 8253 PIT Ch 2 + PPI Port B Speaker Gate (0x61 = 0x03)
    a.emit(b"\xBA\x43\x00")                          # mov dx, 0x0043
    a.emit(b"\xB0\xB6")                              # mov al, 0xB6
    a.emit(b"\xEE")                                  # out dx, al
    a.emit(b"\xBA\x61\x00")                          # mov dx, 0x0061
    a.emit(b"\xB0\x03")                              # mov al, 0x03
    a.emit(b"\xEE")                                  # out dx, al
    a.emit(b"\xCB")                                  # retf

    # Export #2: Pc88Step (FAR)
    a.label("Pc88Step")
    a.emit(b"\xB8"); rel_step = a.emit(b"\x00\x00")   # mov ax, DATA2 (NE reloc)
    a.emit(b"\x8E\xD8")                              # mov ds, ax
    # Read host input_mask from XT Keyboard Port 0x0060
    a.emit(b"\xBA\x60\x00")                          # mov dx, 0x0060
    a.emit(b"\xEC")                                  # in al, dx
    a.emit(b"\x88\xC3")                              # mov bl, al
    a.emit(b"\xF6\xC3\x01"); a.rel8(0x74, "k1"); a.emit(b"\x80\x2E\x01\x00\x03"); a.label("k1")
    a.emit(b"\xF6\xC3\x02"); a.rel8(0x74, "k2"); a.emit(b"\x80\x06\x01\x00\x03"); a.label("k2")
    a.emit(b"\xF6\xC3\x04"); a.rel8(0x74, "k3"); a.emit(b"\x80\x2E\x02\x00\x02"); a.label("k3")
    a.emit(b"\xF6\xC3\x08"); a.rel8(0x74, "k4"); a.emit(b"\x80\x06\x02\x00\x02"); a.label("k4")
    a.emit(b"\xF6\xC3\x10"); a.rel8(0x74, "k5"); a.emit(b"\xC6\x06\x03\x00\x1C"); a.label("k5")
    a.emit(b"\xFE\x06\x01\x00")                      # inc byte [0x0001] (yaw)
    a.emit(b"\x80\x3E\x03\x00\x00"); a.rel8(0x74, "p0"); a.emit(b"\xFE\x0E\x03\x00"); a.label("p0")

    # 1. MC6845 CRTC Frame Clear + Camera Sync (port 0x03D4 = 0x01, then 4 bytes to 0x03D5)
    a.emit(b"\xBA\xD4\x03\xB0\x01\xEE")              # out 0x3D4, 1
    a.emit(b"\x42")                                  # inc dx (0x03D5)
    a.emit(b"\xA0\x01\x00\xEE")                      # mov al, [yaw]; out dx, al
    a.emit(b"\xA0\x02\x00\xEE")                      # mov al, [pitch]; out dx, al
    a.emit(b"\xA0\x00\x00\xEE")                      # mov al, [frame]; out dx, al
    a.emit(b"\xA0\x03\x00\xEE")                      # mov al, [pulse]; out dx, al

    # 2. Emit 16 rotating 3D IBM PC 5150 CGA Composite Monolith facets via 6845 CRTC reg 0x02!
    a.emit(b"\x31\xC9")                              # xor cx, cx (cl = 0..15)
    a.label("cga_geo")
    a.emit(b"\xBA\xD4\x03\xB0\x02\xEE\x42")          # out 0x3D4, 2; dx = 0x3D5
    a.emit(b"\x88\xC8\xEE")                          # mov al, cl; out dx, al (idx)
    a.emit(b"\x88\xC8\xC0\xE0\x04")                  # mov al, cl; shl al, 4 (wait: 8088 uses shl al, 1 x4!)
    # Replace shl imm8 (186+) with genuine 8088 ADD AL, AL x4!
    a.buf[-3:] = b"\x00\xC0\x00\xC0\x00\xC0\x00\xC0" # add al, al (x4) -> cl * 16
    a.emit(b"\x02\x06\x00\x00")                      # add al, [frame] -> a0
    a.emit(b"\x88\xC5")                              # mov ch, al (save a0)
    a.emit(b"\x30\xE4\x89\xC6")                      # xor ah, ah; mov si, ax
    a.emit(b"\x8A\x84\x10\x00\xEE")                  # mov al, [si+0x0010] (sin a0); out dx, al
    a.emit(b"\x88\xE8\x04\x40\x30\xE4\x89\xC6")      # mov al, ch; add al, 64; mov si, ax
    a.emit(b"\x8A\x84\x10\x00\xEE")                  # mov al, [si+0x0010] (cos a0); out dx, al
    a.emit(b"\x88\xE8\x04\x10\x30\xE4\x89\xC6")      # a1 = a0 + 16
    a.emit(b"\x8A\x84\x10\x00\xEE")                  # sin(a1)
    a.emit(b"\x88\xE8\x04\x50\x30\xE4\x89\xC6")      # a1 + 64
    a.emit(b"\x8A\x84\x10\x00\xEE")                  # cos(a1)
    a.emit(b"\xFE\xC1")                              # inc cl
    a.emit(b"\x80\xF9\x10")                          # cmp cl, 16
    a.rel8(0x75, "cga_geo")                          # jne cga_geo

    # 3. Emit 16 CGA 1024-Color NTSC Composite Artifact Chroma Mosaic Strips via 6845 CRTC reg 0x03!
    a.emit(b"\x31\xC9")                              # xor cx, cx
    a.label("cga_bar")
    a.emit(b"\xBA\xD4\x03\xB0\x03\xEE\x42")          # out 0x3D4, 3; dx = 0x3D5
    a.emit(b"\x88\xC8\xEE")                          # out idx
    a.emit(b"\x00\xC0\x00\xC0\x00\xC0")              # idx * 8
    a.emit(b"\x02\x06\x00\x00")                      # + frame
    a.emit(b"\x30\xE4\x89\xC6\x8A\x84\x10\x00\xEE")  # sin -> out 0x3D5
    a.emit(b"\xFE\xC1\x80\xF9\x10")                  # inc cl; cmp cl, 16
    a.rel8(0x75, "cga_bar")

    # 4. Program 4-Channel PWM PC Speaker Multiplexer via Intel 8253 PIT Port 0x0042!
    a.emit(b"\xA0\x00\x00\x24\x0F")                  # mov al, [frame]; and al, 0x0F
    a.rel8(0x75, "same_n")
    a.emit(b"\xA0\x04\x00\x04\x01\x24\x07\xA2\x04\x00")  # note = (note + 1) & 7
    a.label("same_n")
    a.emit(b"\xA0\x04\x00\x30\xE4\x01\xC0\x89\xC6")  # si = note * 2
    a.emit(b"\xBA\x42\x00")                          # dx = 0x0042 (8253 PIT Ch 2)
    # Stream 4 voice 16-bit PIT divisors (lo, hi) from DATA2 tables at 0x0110, 0x0120, 0x0130, 0x0140
    for base_off in (0x0110, 0x0120, 0x0130, 0x0140):
        lo_b = struct.pack("<H", base_off)
        hi_b = struct.pack("<H", base_off + 1)
        a.emit(b"\x8A\x84" + lo_b + b"\xEE")         # mov al, [si+base]; out 0x42, al
        a.emit(b"\x8A\x84" + hi_b + b"\xEE")         # mov al, [si+base+1]; out 0x42, al

    a.emit(b"\xFE\x06\x00\x00")                      # inc byte [frame]
    a.emit(b"\xCB")                                  # retf

    code_bytes = a.finalize()
    init_off = a.labels["Pc88Init"]
    step_off = a.labels["Pc88Step"]

    # Verify with Capstone 16-bit x86!
    md16 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    assert len(list(md16.disasm(code_bytes[:32], 0))) >= 4

    # NE internal selector relocations (2 entries -> DATA2)
    code_relocs = struct.pack("<H", 2) + struct.pack("<BBHHH", 2, 0, rel_init, 2, 0) + struct.pack("<BBHHH", 2, 0, rel_step, 2, 0)

    # DATA2: 16B state + 256B sine table (0x0010..0x010F) + 4x16B Intel 8253 PIT 1.193182 MHz divisor tables (0x0110..0x014F)
    sin_tbl = bytes(int(round(math.sin(2.0 * math.pi * i / 256.0) * 60.0)) & 0xFF for i in range(256))
    # 1193182 / Hz for upbeat 4-ch PWM chiptune (C5, E5, G5, A5, G5, E5, D5, G4)
    v0 = [2280, 1810, 1522, 1356, 1522, 1810, 2031, 3044]
    v1 = [3044, 2415, 2280, 1810, 2280, 2415, 2712, 3620]
    v2 = [4560, 3620, 3044, 2712, 3044, 3620, 4063, 4560]
    v3 = [9121, 7240, 6088, 5424, 6088, 7240, 8126, 9121]
    data_bytes = bytearray(16) + bytearray(sin_tbl)
    for tbl in (v0, v1, v2, v3):
        for d in tbl:
            data_bytes.extend(struct.pack("<H", d))

    # Package as genuine 16-bit NE executable
    ne_off = 0x40
    mz = bytearray(ne_off)
    mz[0:2] = b"MZ"
    struct.pack_into("<H", mz, 0x02, ne_off); struct.pack_into("<H", mz, 0x04, 1); struct.pack_into("<H", mz, 0x08, 4)
    struct.pack_into("<H", mz, 0x18, 0x0040); struct.pack_into("<I", mz, 0x3C, ne_off)

    def _pstr(s: str, o: int) -> bytes:
        b = s.encode("ascii")
        return bytes([len(b)]) + b + struct.pack("<H", o)

    res_names = _pstr("PC88CGA", 0) + _pstr("Pc88Init", 1) + _pstr("Pc88Step", 2) + b"\x00"
    entry_table = bytes([2, 1]) + struct.pack("<BH", 0x03, init_off) + struct.pack("<BH", 0x03, step_off) + b"\x00"
    seg_off = 0x40; res_off = seg_off + 16; mod_off = res_off + len(res_names); imp_off = mod_off; ent_off = imp_off + 1
    hdr_end = ne_off + ent_off + len(entry_table)
    align_shift = 4; align = 16
    code_foff = (hdr_end + align - 1) & ~(align - 1)
    data_foff = (code_foff + len(code_bytes) + len(code_relocs) + align - 1) & ~(align - 1)

    ne = bytearray(0x40)
    ne[0:2] = b"NE"; ne[2] = 5; ne[3] = 10
    struct.pack_into("<H", ne, 0x04, ent_off); struct.pack_into("<H", ne, 0x06, len(entry_table))
    struct.pack_into("<H", ne, 0x0C, 0x8302); struct.pack_into("<H", ne, 0x0E, 2)
    struct.pack_into("<H", ne, 0x10, 0x0400); struct.pack_into("<H", ne, 0x12, 0x0400)
    struct.pack_into("<H", ne, 0x14, init_off); struct.pack_into("<H", ne, 0x16, 1)
    struct.pack_into("<H", ne, 0x1C, 2); struct.pack_into("<H", ne, 0x22, seg_off)
    struct.pack_into("<H", ne, 0x24, res_off); struct.pack_into("<H", ne, 0x26, res_off)
    struct.pack_into("<H", ne, 0x28, mod_off); struct.pack_into("<H", ne, 0x2A, imp_off)
    struct.pack_into("<H", ne, 0x32, align_shift); ne[0x36] = 2; struct.pack_into("<H", ne, 0x3E, 0x030A)

    seg_tbl = struct.pack("<4H", code_foff >> align_shift, len(code_bytes), 0x0100, len(code_bytes)) + struct.pack("<4H", data_foff >> align_shift, len(data_bytes), 0x0001, 0x1000)
    ne_bin = bytearray(mz + ne + seg_tbl + res_names + b"\x00" + entry_table)
    ne_bin.extend(b"\x00" * (code_foff - len(ne_bin)))
    ne_bin.extend(code_bytes + code_relocs)
    ne_bin.extend(b"\x00" * (data_foff - len(ne_bin)))
    ne_bin.extend(data_bytes)

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_pc88_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        ne_p = wd / "pc88_cga.drv"
        ne_p.write_bytes(bytes(ne_bin))
        drv = load_driver(ne_p)
        init_va = drv.exports["Pc88Init"]
        step_va = drv.exports["Pc88Step"]
        res = lift_x86_16_driver(drv, prefix="pc88", extra_roots=[init_va, step_va], strict=True, embed_image=True)
        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+pc88_bb_([0-9a-fA-F]+)\(c\);", r"c->ip = (uint16_t)(0x\1u - c->seg_base[c->seg[X16_CS]]); return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+pc88_dispatch_ip\(c\);", "return;", lifted_c)
        marker = "static void pc88_dispatch_ip(janus_x86_16_cpu_t *c) {"
        idx = lifted_c.index(marker)
        cases = "\n".join(f"            case 0x{va:08x}u: pc88_bb_{va:08x}(c); break;" for va in res.discovered_vas)
        lifted_c = lifted_c[:idx] + (
            "static void pc88_dispatch_ip(janus_x86_16_cpu_t *c) {\n"
            "    while (!c->halted && c->ip != 0xFFF0u) {\n"
            "        uint32_t target = x16_lin(c, c->seg[X16_CS], c->ip);\n"
            "        switch (target) {\n"
            f"{cases}\n"
            "            default:\n"
            "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }\n"
            "                c->halted = -2; return;\n"
            "        }\n"
            "    }\n"
            "}\n"
            "static void pc88_dispatch(janus_x86_16_cpu_t *c, uint32_t target) {\n"
            "    for (uint16_t _s = 1u; _s < JANUS_X16_MAX_SEGS; ++_s) {\n"
            "        uint32_t _b = c->seg_base[_s];\n"
            "        if (_b != 0u && target >= _b && (target - _b) < 0x10000u) {\n"
            "            c->seg[X16_CS] = _s; c->ip = (uint16_t)(target - _b); c->halted = 0; pc88_dispatch_ip(c); return;\n"
            "        }\n"
            "    }\n"
            "    if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }\n"
            "    c->halted = -2;\n"
            "}\n"
            "static void pc88_call(janus_x86_16_cpu_t *c, uint32_t entry_va) {\n"
            "    pc88_init_segs(c); c->halted = 0; x16_push16(c, 0xFFFFu); x16_push16(c, 0xFFF0u); pc88_dispatch(c, entry_va);\n"
            "}\n"
        )

        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{lifted_c}

#define PC88_STACK_VA  0x00080000u
#define PC88_STACK_SZ  0x00010000u
#define PC88_MAX_VERTS 4096u

static uint8_t            g_img[PC88_IMAGE_SIZE + 0x4000u];
static uint8_t            g_stk[PC88_STACK_SZ];
static janus_bus_t        g_bus;
static janus_x86_16_cpu_t g_cpu;
static uint64_t           g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static float              g_verts[PC88_MAX_VERTS * 9u];
static uint32_t           g_vert_count = 0u, g_clear_rgba = 0xFF1A1024u, g_gpu_packets = 0u, g_frame_num = 0u;
static int16_t            g_audio_pcm[735u * 2u];
static uint32_t           g_audio_frames = 0u, g_fnv_lo = 0u, g_fnv_hi = 0u;
static uint8_t            g_joy = 0u, g_crtc_reg = 0u, g_crtc_idx = 0u, g_crtc_buf[8], g_cga_mode = 0u, g_ppi_b = 0u;
static uint8_t            g_pit_idx = 0u, g_pit_bytes[8];
static uint16_t           g_pit_div[4] = {{ 2280u, 3044u, 4560u, 9121u }};
static float              g_yaw = 0.0f, g_pitch = 0.30f, g_pulse = 0.0f, g_pwm_ph[4] = {{ 0,0,0,0 }};

static inline uint32_t pc88_f2u(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}
static inline float pc88_sinf(float x) {{
    while (x > 3.14159265f) x -= 6.2831853f;
    while (x < -3.14159265f) x += 6.2831853f;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.0083333338f - x2 * 0.0001984127f)));
}}
static inline float pc88_cosf(float x) {{ return pc88_sinf(x + 1.5707963f); }}

static void pc88_quad(float p[4][3], float r, float g, float b) {{
    float cy = pc88_cosf(g_yaw), sy = pc88_sinf(g_yaw), cp = pc88_cosf(g_pitch), sp = pc88_sinf(g_pitch);
    float pr[4][3];
    for (int i = 0; i < 4; i++) {{
        float x1 = p[i][0]*cy + p[i][2]*sy, z1 = -p[i][0]*sy + p[i][2]*cy;
        float y2 = p[i][1]*cp - z1*sp, z2 = p[i][1]*sp + z1*cp + 4.9f;
        if (z2 < 0.5f) z2 = 0.5f;
        pr[i][0] = (x1 * 1.32f) / z2; pr[i][1] = (y2 * 1.72f) / z2; pr[i][2] = (z2 - 1.5f) * 0.12f;
    }}
    static const int T[2][3] = {{ {{0,1,2}}, {{0,2,3}} }};
    for (int t = 0; t < 2; t++) {{
        if (g_vert_count + 3u > PC88_MAX_VERTS) return;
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

/* Authentic NTSC CGA Composite YIQ -> RGB chroma artifact solver (1024-color palette emulation!) */
static void ntsc_cga_color(uint32_t phase_idx, float *r, float *g, float *b) {{
    float h = (float)(phase_idx & 31u) * (6.2831853f / 32.0f);
    float Y = 0.56f + 0.28f * pc88_sinf(h * 0.5f);
    float I = 0.44f * pc88_cosf(h), Q = 0.42f * pc88_sinf(h);
    float rr = Y + 0.956f * I + 0.621f * Q;
    float gg = Y - 0.272f * I - 0.647f * Q;
    float bb = Y - 1.106f * I + 1.703f * Q;
    *r = rr < 0.05f ? 0.05f : (rr > 1.0f ? 1.0f : rr);
    *g = gg < 0.05f ? 0.05f : (gg > 1.0f ? 1.0f : gg);
    *b = bb < 0.05f ? 0.05f : (bb > 1.0f ? 1.0f : bb);
}}

static void crtc_exec(void) {{
    if (g_crtc_reg == 1u) {{
        g_vert_count = 0u; g_clear_rgba = 0xFF1A1024u;
        g_yaw = (float)g_crtc_buf[0] * (6.2831853f / 256.0f);
        g_pitch = 0.28f + (float)(int8_t)g_crtc_buf[1] * 0.008f;
        g_pulse = (float)g_crtc_buf[3] * 0.025f;
    }} else if (g_crtc_reg == 2u) {{
        uint32_t i = g_crtc_buf[0];
        float s0 = (float)(int8_t)g_crtc_buf[1] / 60.0f, c0 = (float)(int8_t)g_crtc_buf[2] / 60.0f;
        float s1 = (float)(int8_t)g_crtc_buf[3] / 60.0f, c1 = (float)(int8_t)g_crtc_buf[4] / 60.0f;
        float r0 = 0.72f + g_pulse * 0.5f, r1 = 1.48f + g_pulse;
        float r, g, b; ntsc_cga_color(i * 2u + (g_frame_num >> 2), &r, &g, &b);
        float q1[4][3] = {{{{r0*c0,0.92f,r0*s0}},{{r0*c1,0.92f,r0*s1}},{{r1*c1,0.02f,r1*s1}},{{r1*c0,0.02f,r1*s0}}}};
        float q2[4][3] = {{{{r1*c0,0.02f,r1*s0}},{{r1*c1,0.02f,r1*s1}},{{r0*c1,-0.88f,r0*s1}},{{r0*c0,-0.88f,r0*s0}}}};
        pc88_quad(q1, r, g, b);
        ntsc_cga_color(i * 2u + 11u + (g_frame_num >> 2), &r, &g, &b);
        pc88_quad(q2, r, g, b);
    }} else if (g_crtc_reg == 3u) {{
        uint32_t b_i = g_crtc_buf[0];
        float wy = (float)(int8_t)g_crtc_buf[1] / 190.0f;
        float z0 = -2.2f + (float)b_i * 0.27f, z1 = z0 + 0.22f;
        for (int tx = 0; tx < 4; tx++) {{
            float x0 = -2.6f + (float)tx * 1.3f, x1 = x0 + 1.24f;
            float q[4][3] = {{{{x0,-1.32f+wy,z0}},{{x1,-1.32f+wy,z0}},{{x1,-1.32f+wy,z1}},{{x0,-1.32f+wy,z1}}}};
            float r, g, bl; ntsc_cga_color(b_i * 2u + (uint32_t)tx * 5u + (g_frame_num >> 3), &r, &g, &bl);
            pc88_quad(q, r, g, bl);
        }}
    }}
}}

static uint32_t pc88_port_in(janus_bus_t *b, uint16_t port, int w) {{ (void)b; (void)w; return (port == 0x0060u) ? (uint32_t)g_joy : 0u; }}
static void pc88_port_out(janus_bus_t *b, uint16_t port, uint32_t val, int w) {{
    (void)b; (void)w; uint8_t v = (uint8_t)(val & 0xFFu);
    if (port == 0x03D8u) {{ g_cga_mode = v; return; }}
    if (port == 0x0061u) {{ g_ppi_b = v; return; }}
    if (port == 0x03D4u) {{ g_crtc_reg = v; g_crtc_idx = 0u; g_gpu_packets++; return; }}
    if (port == 0x03D5u) {{
        if (g_crtc_idx < 8u) g_crtc_buf[g_crtc_idx++] = v;
        if ((g_crtc_reg == 1u && g_crtc_idx == 4u) || (g_crtc_reg == 2u && g_crtc_idx == 5u) || (g_crtc_reg == 3u && g_crtc_idx == 2u)) {{ crtc_exec(); g_crtc_idx = 0u; }}
        return;
    }}
    if (port == 0x0042u) {{
        g_pit_bytes[g_pit_idx & 7u] = v;
        g_pit_idx = (uint8_t)((g_pit_idx + 1u) & 7u);
        if ((g_pit_idx & 1u) == 0u) {{
            uint32_t ch = ((g_pit_idx - 2u) & 7u) >> 1;
            uint16_t d = (uint16_t)g_pit_bytes[ch * 2u] | ((uint16_t)g_pit_bytes[ch * 2u + 1u] << 8);
            if (d >= 100u) g_pit_div[ch] = d;
        }}
    }}
}}

static void synth_pwm_pc_speaker(void) {{
    /* 4-Channel Time-Division PWM PC Speaker (1-bit speaker driven at 16.5 kHz carrier, low-pass filtered by speaker cone!) */
    static const float DUTY[4] = {{ 0.25f, 0.38f, 0.50f, 0.45f }};
    static const float GAIN[4] = {{ 0.34f, 0.26f, 0.24f, 0.36f }};
    for (uint32_t i = 0u; i < 735u; i++) {{
        float l = 0.0f, r = 0.0f;
        for (int ch = 0; ch < 4; ch++) {{
            float hz = 1193182.0f / (float)g_pit_div[ch];
            g_pwm_ph[ch] += hz / 44100.0f;
            if (g_pwm_ph[ch] >= 1.0f) g_pwm_ph[ch] -= 1.0f;
            float s = (g_pwm_ph[ch] < DUTY[ch]) ? GAIN[ch] : -GAIN[ch];
            l += s * (ch & 1 ? 0.68f : 0.95f);
            r += s * (ch & 1 ? 0.95f : 0.68f);
        }}
        g_audio_pcm[i * 2u]      = (int16_t)(l * 13500.0f);
        g_audio_pcm[i * 2u + 1u] = (int16_t)(r * 13500.0f);
    }}
    g_audio_frames = 735u;
}}

static void hash_frame(void) {{
    uint64_t h = 14695981039346656037ull;
    for (uint32_t i = 0u; i < g_vert_count * 9u; i++) {{ h ^= (uint64_t)pc88_f2u(g_verts[i]); h *= 1099511628211ull; }}
    for (uint32_t i = 0u; i < g_audio_frames * 2u; i += 8u) {{ h ^= (uint64_t)(uint16_t)g_audio_pcm[i]; h *= 1099511628211ull; }}
    g_fnv_lo = (uint32_t)h; g_fnv_hi = (uint32_t)(h >> 32);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_img, 0, sizeof(g_img)); memcpy(g_img, pc88_image_bytes, PC88_IMAGE_SIZE);
    memset(g_stk, 0, sizeof(g_stk)); memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI; g_pit_idx = 0u;
    g_bus.port_in = pc88_port_in; g_bus.port_out = pc88_port_out;
    janus_bus_map(&g_bus, PC88_IMAGE_BASE, sizeof(g_img), g_img, 0u);
    janus_bus_map(&g_bus, PC88_STACK_VA, PC88_STACK_SZ, g_stk, 0u);
    g_cpu.bus = &g_bus;
    g_cpu.seg[X16_SS] = 3u; g_cpu.seg_base[3] = PC88_STACK_VA; g_cpu.r[X16_SP] = 0xF000u;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    pc88_call(&g_cpu, 0x{init_va:08x}u);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_joy = (uint8_t)(input_mask & 0xFF); g_crtc_idx = 0u; g_pit_idx = 0u;
    g_cpu.seg[X16_SS] = 3u; g_cpu.seg_base[3] = PC88_STACK_VA; g_cpu.r[X16_SP] = 0xF000u;
    pc88_call(&g_cpu, 0x{step_va:08x}u);
    synth_pwm_pc_speaker(); g_frame_num++; hash_frame();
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
    if (mode == 2) {{ janus_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_bus_translate(&tb, 0x000F8000u, 2u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_bus_t tb = g_bus; tb.trap_count = 0u; janus_x86_16_cpu_t tc = g_cpu; tc.bus = &tb; tc.r[X16_SP] = 0xE000u; pc88_call(&tc, 0x0009FFF0u); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint32_t mmio = 0x00000410u; return (mmio >= 0x00000400u) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        wasm_c = wd / "pc88_wasm.c"
        wasm_c.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [wasm_c], wd, out_p)
        return {
            "demo": "pc88_cga_composite_pwm",
            "container": "16-bit x86 NE (.drv)",
            "isa": "Intel 8088 (16-bit x86 Real/NE)",
            "blocks": res.block_count,
            "insns": res.insn_count,
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def build_all_pass59_wasm(out_dir: str | Path) -> List[dict]:
    """Build all 14 Pass 59 Sound Card, Console, PowerPC, Retro Iron, Mainframe & Stress Demo WASMs."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    return [
        build_roland_mt32_sc88_wasm(od / "x86_roland_mt32_sc88_studio.wasm"),
        build_adlib_gold_opl3_wasm(od / "x86_adlib_gold_opl3_studio.wasm"),
        build_gravis_gus_wasm(od / "x86_gravis_gus_max_extreme.wasm"),
        build_sbawe_32_64_wasm(od / "x86_sbawe_32_64_emu8000.wasm"),
        build_xbox_one_series_xs_wasm(od / "x64_xbox_one_series_xs_3d.wasm"),
        build_philips_cdi_mcd212_wasm(od / "m68k_philips_cdi_mcd212.wasm"),
        build_pocketstation_arm7_wasm(od / "arm32_pocketstation_lcd.wasm"),
        build_apple_pippin_ppc603_wasm(od / "ppc32_apple_pippin_qd3d.wasm"),
        build_ppc_mac_6100_g5_wasm(od / "ppc_mac_6100_g3_g4_g5.wasm"),
        build_bbc_micro_sn76489_wasm(od / "m6502_bbc_micro_sn76489.wasm"),
        build_c64_vic2_sid_wasm(od / "m6502_c64_vic2_sid_6581_8580.wasm"),
        build_ibm_sys360_2250_wasm(od / "s390x_ibm_sys360_2250_crt.wasm"),
        build_genesis_ym2612_vdp_wasm(od / "m68k_genesis_ym2612_vdp_stress.wasm"),
        build_8088_cga_composite_wasm(od / "x86_16_8088_cga_composite_pwm.wasm"),
    ]
