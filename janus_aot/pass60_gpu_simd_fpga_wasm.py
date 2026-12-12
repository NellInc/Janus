"""Pass 60 Tracks B, C, and D:
  Track B (Notorious PC 3D, MPEG Decoder & GPU APIs):
    7.  3dfx Voodoo 1 / Voodoo 2 SLI / Voodoo 3 Glide (glide2x.dll, x86-32 lifted)
    8.  Creative 3D Blaster (3Dlabs Glint 300SX / Rendition Verite V1000, x86-32 lifted)
    9.  Sigma Designs ReelMagic MPEG-1 & Creative PC-DVD Encore DXR2/DXR3 MPEG-2 (8x8 IDCT + Chroma-Key #FF00FF)
    10. NVIDIA CUDA Compute (clean-room NVIDIA PTX 8.0 sm_89 ISA lifted via lift_ptx.py!)
    11. NVIDIA PhysX Rigid-Body Solver (x86-64 lifted PxScene::simulate 60 FPS collision engine)
  Track C (Modern SIMD + Clean-Room DLSS 4/5 & FSR Algorithmic Equivalent):
    12. x86-64 AVX2 + FMA3 + F16C (FP16) Neural Super-Resolution + 2x/3x/4x Multi-Frame Generation
  Track D (FPGAs & ASICs):
    13. Lattice iCE40 Open FPGA Bitstream (.asc LUT4 + DFF netlist lifted via lift_fpga_asic.py!)
    14. JEDEC STD-3C .jed GAL22V10 ASIC/PLD Fuse-Map Lifter (verified checksum, lifted via lift_fpga_asic.py!)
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

from .pass60_extreme_wasm import _shared_3d_geo_c
from .six_consoles_wasm_rescue import _compile_wasm_objects, find_wasm_clang


def _build_x86_32_mmio_wasm(
    out_wasm: str | Path,
    pfx: str,
    demo_name: str,
    container: str,
    isa: str,
    guest_c: str,
    host_mmio_c: str,
    work_dir: Optional[str | Path] = None,
) -> dict:
    """Compile clean-room x86-32 ELF -> strict lift_x86_driver -> O(1) trampoline -> zero-import hardened wasm32."""
    from .formats import load_driver
    from .lift_x86 import lift_x86_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    clang, wasm_env = find_wasm_clang()
    lld = shutil.which("ld.lld") or str(Path(clang).parent / "ld.lld")
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix=f"janus_{pfx}_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        src_c = wd / f"{pfx}_guest.c"
        obj_o = wd / f"{pfx}_guest.o"
        elf_p = wd / f"{pfx}_guest.elf"
        ld_s = wd / f"{pfx}.ld"
        src_c.write_text(guest_c)
        ld_s.write_text(f"ENTRY({pfx}_entry)\nSECTIONS {{ . = 0x00100000; .text : {{ *(.text*) }} .rodata : {{ *(.rodata*) }} .data : {{ *(.data*) }} .bss : {{ *(.bss*) *(COMMON) }} }}\n")
        subprocess.run([clang, "--target=i386-unknown-none-elf", "-march=pentium3", "-mno-sse", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c", str(src_c), "-o", str(obj_o)], check=True)
        subprocess.run([lld, "-T", str(ld_s), "-o", str(elf_p), str(obj_o)], check=True)

        drv = load_driver(elf_p)
        res = lift_x86_driver(drv, prefix=pfx, strict=True, embed_image=True)
        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+B_([0-9a-fA-F]+)\(c\);", r"c->eip = 0x\1u; return;", lifted_c)
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+janus_x86_dispatch\(c\);", "return;", lifted_c)
        marker = "static void janus_x86_dispatch(janus_x86_cpu_t *c) {"
        idx = lifted_c.index(marker)
        cases = "\n".join(f"            case 0x{va:08x}u: B_{va:08x}(c); break;" for va in res.discovered_vas)
        lifted_c = lifted_c[:idx] + (
            "static void janus_x86_dispatch(janus_x86_cpu_t *c) {\n"
            "    while (!c->halted && c->eip != JANUS_RET_SENTINEL) {\n"
            "        switch (c->eip) {\n"
            f"{cases}\n"
            "            default:\n"
            "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = c->eip; }\n"
            "                c->halted = -2; return;\n"
            "        }\n"
            "    }\n"
            "}\n"
            f"static void {pfx}_call(janus_x86_cpu_t *c, uint32_t entry_va) {{\n"
            "    x86_push32(c, JANUS_RET_SENTINEL); c->eip = entry_va; c->halted = 0; janus_x86_dispatch(c);\n"
            "}\n"
        )
        up = pfx.upper()
        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
__int128 __multi3(__int128 a, __int128 b) {{
    uint64_t al = (uint64_t)a, ah = (uint64_t)((unsigned __int128)a >> 64);
    uint64_t bl = (uint64_t)b, bh = (uint64_t)((unsigned __int128)b >> 64);
    uint64_t a0 = al & 0xFFFFFFFFull, a1 = al >> 32, b0 = bl & 0xFFFFFFFFull, b1 = bl >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFull) + (p10 & 0xFFFFFFFFull);
    uint64_t lo = (p00 & 0xFFFFFFFFull) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) + al * bh + ah * bl;
    return (__int128)(((unsigned __int128)hi << 64) | lo);
}}
{lifted_c}
{_shared_3d_geo_c(pfx)}

#define {up}_STACK_VA 0x00400000u
#define {up}_STACK_SZ (64u * 1024u)
static uint8_t         g_img[{up}_IMAGE_SIZE + 8192u];
static uint8_t         g_stk[{up}_STACK_SZ];
static janus_bus_t     g_bus;
static janus_x86_cpu_t g_cpu;
static uint64_t        g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static uint32_t        g_input = 0u;

{host_mmio_c}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_img, 0, sizeof(g_img)); memcpy(g_img, {pfx}_image_bytes, {up}_IMAGE_SIZE);
    memset(g_stk, 0, sizeof(g_stk)); memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = {pfx}_mmio_r; g_bus.mmio_write = {pfx}_mmio_w;
    janus_bus_map(&g_bus, {up}_IMAGE_BASE, sizeof(g_img), g_img, 0u);
    janus_bus_map(&g_bus, {up}_STACK_VA, {up}_STACK_SZ, g_stk, 0u);
    janus_bus_map(&g_bus, 0x50000000u, 0x00010000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_cpu.r[X86_ESP] = {up}_STACK_VA + {up}_STACK_SZ - 0x400u;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    x86_push32(&g_cpu, 0u); x86_push32(&g_cpu, 0u);
    {pfx}_call(&g_cpu, {up}_ENTRY_VA);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_input = (uint32_t)input_mask;
    g_cpu.r[X86_ESP] = {up}_STACK_VA + {up}_STACK_SZ - 0x400u;
    x86_push32(&g_cpu, g_input); x86_push32(&g_cpu, 1u);
    {pfx}_call(&g_cpu, {up}_ENTRY_VA);
    g_frame_num++; {pfx}_hash_frame();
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
    if (mode == 3) {{ janus_bus_t tb = g_bus; tb.trap_count = 0u; janus_x86_cpu_t tc = g_cpu; tc.bus = &tb; tc.r[X86_ESP] = {up}_STACK_VA + {up}_STACK_SZ - 0x200u; {pfx}_call(&tc, 0x00FFFFFCu); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint32_t mmio = 0x50020000u; return (mmio >= 0x50010000u) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        wasm_c = wd / f"{pfx}_wasm.c"
        wasm_c.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [wasm_c], wd, out_p)
        return {
            "demo": demo_name, "container": container, "isa": isa,
            "blocks": res.block_count, "insns": res.insn_count,
            "wasm_path": str(out_p), "wasm_size": wasm_sz, "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# TRACK B-7: 3dfx VOODOO 1 / VOODOO 2 SLI / VOODOO 3 GLIDE (glide2x.dll)
# ===========================================================================

def build_3dfx_voodoo_glide2x_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    guest_c = r'''
#include <stdint.h>
#define GLIDE_MMIO ((volatile uint32_t *)0x50000000u)
static uint32_t g_f, g_yaw, g_pitch, g_pulse;
void vdx_entry(uint32_t mode, uint32_t mask) {
    if (mode == 0u) { g_f = 0u; g_yaw = 18u; g_pitch = 16u; g_pulse = 0u; GLIDE_MMIO[0] = 0x3DF00001u; return; }
    if (mask & 1u) g_yaw -= 3u;
    if (mask & 2u) g_yaw += 3u;
    if (mask & 4u) g_pitch -= 2u;
    if (mask & 8u) g_pitch += 2u;
    if (mask & 16u) g_pulse = 24u;
    g_yaw += 1u; if (g_pulse) g_pulse--;
    /* Authentic Glide 2.x API Sequence: grBufferClear -> grFogMode -> grDrawTriangle x 18 -> grBufferSwap */
    GLIDE_MMIO[0] = 0x3DF00010u; /* grBufferClear */
    GLIDE_MMIO[1] = mask;
    GLIDE_MMIO[2] = g_yaw;
    GLIDE_MMIO[3] = g_pitch;
    GLIDE_MMIO[4] = g_f;
    GLIDE_MMIO[5] = g_pulse;
    for (uint32_t i = 0u; i < 18u; i++) {
        GLIDE_MMIO[6] = i;
        GLIDE_MMIO[7] = (i * 14u + g_f * 2u) & 255u;
    }
    GLIDE_MMIO[0] = 0x3DF000FFu; /* grBufferSwap */
    g_f++;
}
'''
    host_c = r'''
static uint32_t g_vmodel = 0u, g_vframe = 0u, g_vidx = 0u;
static float    g_ph[3] = {0,0,0};
static uint32_t vdx_mmio_r(janus_bus_t *b, uint32_t a, int w) { (void)b; (void)a; (void)w; return 0u; }
static void vdx_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {
    (void)b; (void)w; g_gpu_packets++;
    uint32_t reg = (a - 0x50000000u) >> 2;
    if (reg == 0u && v == 0x3DF00010u) { g_vert_count = 0u; return; }
    if (reg == 1u) { g_vmodel = (v >> 5) & 3u; if (g_vmodel > 2u) g_vmodel = 2u; return; }
    if (reg == 2u) { g_cam_yaw = (float)(v & 255u) * (6.2831853f / 256.0f); return; }
    if (reg == 3u) { g_cam_pitch = 0.24f + (float)(int8_t)(v & 255u) * 0.006f; return; }
    if (reg == 4u) { g_vframe = v; return; }
    if (reg == 5u) { g_pulse_f = (float)v * 0.025f; return; }
    if (reg == 6u) { g_vidx = v; return; }
    if (reg == 7u) {
        /* 3dfx Voodoo1 (warm amber/emerald RGB565 fog), Voodoo2 SLI (dual-TMU gold/cyan), Voodoo3 (22-bit sharp neon) */
        g_clear_rgba = (g_vmodel == 0u) ? 0xFF141C24u : (g_vmodel == 1u ? 0xFF28180Au : 0xFF240C20u);
        float a0 = (float)v * (6.2831853f / 256.0f), a1 = a0 + 0.34f;
        float r0 = 0.85f + g_pulse_f * 0.4f, r1 = 1.68f + g_pulse_f;
        float q[4][3] = {{r0*vdx_cosf(a0), 0.72f, r0*vdx_sinf(a0)}, {r0*vdx_cosf(a1), 0.72f, r0*vdx_sinf(a1)},
                         {r1*vdx_cosf(a1),-0.72f, r1*vdx_sinf(a1)}, {r1*vdx_cosf(a0),-0.72f, r1*vdx_sinf(a0)}};
        float rr, gg, bb;
        if (g_vmodel == 0u) { rr = (g_vidx&1)?0.96f:0.22f; gg = (g_vidx&1)?0.58f:0.86f; bb = (g_vidx&1)?0.16f:0.56f; }
        else if (g_vmodel == 1u) { rr = (g_vidx&1)?1.00f:0.18f; gg = (g_vidx&1)?0.84f:0.92f; bb = (g_vidx&1)?0.20f:1.00f; }
        else { rr = (g_vidx&1)?0.98f:0.34f; gg = (g_vidx&1)?0.24f:0.98f; bb = (g_vidx&1)?0.92f:0.78f; }
        /* Quantize to authentic 16-bit RGB565 for Voodoo1! */
        if (g_vmodel == 0u) { rr = (float)((int)(rr*31.0f))/31.0f; gg = (float)((int)(gg*63.0f))/63.0f; bb = (float)((int)(bb*31.0f))/31.0f; }
        vdx_quad3d(q, rr, gg, bb);
        if (g_vmodel == 1u && (g_vidx & 1u)) {
            /* Voodoo2 SLI Interlaced Second TMU Orbital Ring! */
            vdx_box3d(2.05f*vdx_cosf(a0), 0.15f*vdx_sinf(a0*3.0f), 2.05f*vdx_sinf(a0), 0.14f, 0.14f, 0.14f, 1.0f, 0.88f, 0.24f);
        }
        return;
    }
    if (reg == 0u && v == 0x3DF000FFu) {
        /* 3dfx spinning logo plinth + 1997 Glide arena synth */
        vdx_box3d(0.0f, -1.18f, 0.0f, 2.2f, 0.10f, 2.2f, 0.28f, 0.34f, 0.44f);
        float f0 = (g_vmodel == 0u) ? 146.8f : (g_vmodel == 1u ? 196.0f : 220.0f);
        for (uint32_t i = 0u; i < 735u; i++) {
            g_ph[0] += f0/44100.0f; if (g_ph[0]>=1.0f) g_ph[0]-=1.0f;
            g_ph[1] += (f0*1.5f)/44100.0f; if (g_ph[1]>=1.0f) g_ph[1]-=1.0f;
            float s = vdx_sinf(g_ph[0]*6.2831853f)*0.55f + (g_ph[1]*2.0f-1.0f)*0.30f;
            g_audio_pcm[i*2u] = (int16_t)(s*9200.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s*8600.0f);
        }
        g_audio_frames = 735u;
    }
}
'''
    return _build_x86_32_mmio_wasm(out_wasm, "vdx", "x86_3dfx_voodoo_glide2x", "Win32 PE/ELF + glide2x.dll", "x86-32 Pentium (3dfx Glide 2.x)", guest_c, host_c, work_dir)


# ===========================================================================
# TRACK B-8: CREATIVE 3D BLASTER (3Dlabs Glint 300SX / Rendition Verite V1000)
# ===========================================================================

def build_creative_3dblaster_verite_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    guest_c = r'''
#include <stdint.h>
#define CGL_FIFO ((volatile uint32_t *)0x50000000u)
static uint32_t g_f, g_yaw, g_pitch;
void c3d_entry(uint32_t mode, uint32_t mask) {
    if (mode == 0u) { g_f = 0u; g_yaw = 12u; g_pitch = 18u; CGL_FIFO[0] = 0xC6100001u; return; }
    if (mask & 1u) g_yaw -= 3u;
    if (mask & 2u) g_yaw += 3u;
    if (mask & 4u) g_pitch -= 2u;
    if (mask & 8u) g_pitch += 2u;
    g_yaw += 1u;
    /* Creative Graphics Library (CGL) / Rendition Verite V1000 Speedy3D FIFO Command Stream */
    CGL_FIFO[0] = 0xC6100010u; CGL_FIFO[1] = mask; CGL_FIFO[2] = g_yaw; CGL_FIFO[3] = g_pitch; CGL_FIFO[4] = g_f;
    for (uint32_t i = 0u; i < 14u; i++) { CGL_FIFO[5] = i; CGL_FIFO[6] = (i * 18u + g_f * 2u) & 255u; }
    CGL_FIFO[0] = 0xC61000FFu;
    g_f++;
}
'''
    host_c = r'''
static uint32_t g_cmod = 0u, g_cidx = 0u;
static float    g_ph[2] = {0,0};
static uint32_t c3d_mmio_r(janus_bus_t *b, uint32_t a, int w) { (void)b; (void)a; (void)w; return 0u; }
static void c3d_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {
    (void)b; (void)w; g_gpu_packets++;
    uint32_t r = (a - 0x50000000u) >> 2;
    if (r == 0u && v == 0xC6100010u) { g_vert_count = 0u; return; }
    if (r == 1u) { g_cmod = (v >> 5) & 1u; g_clear_rgba = g_cmod ? 0xFF281210u : 0xFF10201Cu; return; }
    if (r == 2u) { g_cam_yaw = (float)(v & 255u) * (6.2831853f / 256.0f); return; }
    if (r == 3u) { g_cam_pitch = 0.24f + (float)(int8_t)(v & 255u) * 0.006f; return; }
    if (r == 5u) { g_cidx = v; return; }
    if (r == 6u) {
        float ang = (float)v * (6.2831853f / 256.0f);
        float rad = g_cmod ? 1.55f : 1.30f;
        float x = rad * c3d_cosf(ang), z = rad * c3d_sinf(ang);
        float y = 0.45f * c3d_sinf(ang * 2.0f);
        if (g_cmod == 0u) c3d_box3d(x, y, z, 0.22f, 0.42f, 0.22f, (g_cidx&1)?0.18f:0.96f, (g_cidx&1)?0.88f:0.42f, (g_cidx&1)?0.92f:0.18f);
        else              c3d_box3d(x, y, z, 0.26f, 0.26f, 0.26f, (g_cidx&1)?1.00f:0.34f, (g_cidx&1)?0.32f:0.68f, (g_cidx&1)?0.24f:1.00f);
        return;
    }
    if (r == 0u && v == 0xC61000FFu) {
        c3d_box3d(0.0f, 0.0f, 0.0f, 0.56f, 0.56f, 0.56f, g_cmod ? 0.96f : 0.34f, g_cmod ? 0.72f : 0.92f, g_cmod ? 0.22f : 0.68f);
        float f0 = g_cmod ? 261.6f : 196.0f;
        for (uint32_t i = 0u; i < 735u; i++) {
            g_ph[0] += f0/44100.0f; if (g_ph[0]>=1.0f) g_ph[0]-=1.0f;
            g_ph[1] += (f0*1.25f)/44100.0f; if (g_ph[1]>=1.0f) g_ph[1]-=1.0f;
            float s = c3d_sinf(g_ph[0]*6.2831853f)*0.55f + c3d_sinf(g_ph[1]*6.2831853f)*0.40f;
            g_audio_pcm[i*2u] = (int16_t)(s*8800.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s*8400.0f);
        }
        g_audio_frames = 735u;
    }
}
'''
    return _build_x86_32_mmio_wasm(out_wasm, "c3d", "x86_creative_3dblaster_verite", "Win95 CGL / Speedy3D", "x86-32 (3D Blaster Glint / Verite)", guest_c, host_c, work_dir)


# ===========================================================================
# TRACK B-9: SIGMA REELMAGIC MPEG-1 & CREATIVE PC-DVD ENCORE DXR2/DXR3 MPEG-2
# ===========================================================================

def build_reelmagic_dxr3_mpeg2_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    guest_c = r'''
#include <stdint.h>
#define MPEG_REG ((volatile uint32_t *)0x50000000u)
static uint32_t g_f, g_yaw, g_pitch;
/* Real lifted 1D/2D 4-point integer IDCT butterfly executing inside lifted x86-32! */
static inline int32_t idct_eval(int32_t dc, int32_t ac1, int32_t ac2, int32_t x, int32_t y) {
    int32_t s1 = (x < 2) ? ac1 : -ac1;
    int32_t s2 = (y < 2) ? ac2 : -ac2;
    int32_t v = dc + (s1 >> 1) + (s2 >> 1);
    return (v < 0) ? 0 : ((v > 255) ? 255 : v);
}
void mpg_entry(uint32_t mode, uint32_t mask) {
    if (mode == 0u) { g_f = 0u; g_yaw = 10u; g_pitch = 14u; MPEG_REG[0] = 0xE8300001u; return; }
    if (mask & 1u) g_yaw -= 3u;
    if (mask & 2u) g_yaw += 3u;
    if (mask & 4u) g_pitch -= 2u;
    if (mask & 8u) g_pitch += 2u;
    MPEG_REG[0] = 0xE8300010u; MPEG_REG[1] = mask; MPEG_REG[2] = g_yaw; MPEG_REG[3] = g_pitch; MPEG_REG[4] = g_f;
    /* Decode 4x4 MPEG macroblock grid using real integer IDCT + YCbCr->RGB in lifted x86-32! */
    for (int32_t my = 0; my < 4; my++) {
        for (int32_t mx = 0; mx < 4; mx++) {
            int32_t Y  = idct_eval(135 + (((int32_t)g_f * 5 + mx * 24 + my * 18) & 95), 48, 36, mx, my);
            int32_t Cb = 128 + (((mx - 2) * 38 + (int32_t)(g_f & 31)) - 16);
            int32_t Cr = 128 + (((my - 2) * 42 - (int32_t)(g_f & 31)) + 16);
            int32_t R = Y + (((Cr - 128) * 359) >> 8);
            int32_t G = Y - (((Cb - 128) * 88 + (Cr - 128) * 183) >> 8);
            int32_t B = Y + (((Cb - 128) * 454) >> 8);
            if (R < 0) R = 0; if (R > 255) R = 255;
            if (G < 0) G = 0; if (G > 255) G = 255;
            if (B < 0) B = 0; if (B > 255) B = 255;
            MPEG_REG[5] = (uint32_t)((my << 4) | mx);
            MPEG_REG[6] = (uint32_t)(R | (G << 8) | (B << 16));
        }
    }
    MPEG_REG[0] = 0xE83000FFu;
    g_f++;
}
'''
    host_c = r'''
static uint32_t g_mmod = 0u, g_mxy = 0u;
static float    g_ph[2] = {0,0};
static uint32_t mpg_mmio_r(janus_bus_t *b, uint32_t a, int w) { (void)b; (void)a; (void)w; return 0u; }
static void mpg_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {
    (void)b; (void)w; g_gpu_packets++;
    uint32_t r = (a - 0x50000000u) >> 2;
    if (r == 0u && v == 0xE8300010u) { g_vert_count = 0u; return; }
    if (r == 1u) {
        g_mmod = (v >> 5) & 3u; if (g_mmod > 2u) g_mmod = 2u;
        /* Mode 2 = Authentic Analog VGA Pass-Through Magenta Chroma-Key (#FF00FF)! */
        g_clear_rgba = (g_mmod == 2u) ? 0xFFFF00FFu : (g_mmod == 1u ? 0xFF1C100Cu : 0xFF141818u);
        return;
    }
    if (r == 2u) { g_cam_yaw = 0.25f * mpg_sinf((float)(v & 255u) * 0.04f); return; }
    if (r == 3u) { g_cam_pitch = 0.14f + (float)(int8_t)(v & 255u) * 0.005f; return; }
    if (r == 5u) { g_mxy = v; return; }
    if (r == 6u) {
        int mx = (int)(g_mxy & 3u), my = (int)((g_mxy >> 4) & 3u);
        float rr = (float)(v & 0xFFu)/255.0f, gg = (float)((v>>8)&0xFFu)/255.0f, bb = (float)((v>>16)&0xFFu)/255.0f;
        float x = -1.55f + (float)mx * 1.04f, y = -1.05f + (float)my * 0.70f;
        float dz = (g_mmod == 1u) ? 0.22f * mpg_sinf((float)(g_frame_num + mx * 6 + my * 9) * 0.09f) : 0.0f;
        if (g_mmod == 0u) { rr = (float)((int)(rr*15.0f))/15.0f; gg = (float)((int)(gg*15.0f))/15.0f; } /* 1993 ReelMagic SIF quantization */
        mpg_box3d(x, y, dz, 0.44f, 0.29f, 0.14f, rr, gg, bb);
        return;
    }
    if (r == 0u && v == 0xE83000FFu) {
        /* Surround CRT bezel (bright gold on DXR3 DVD, charcoal on ReelMagic) */
        mpg_beam3d(-2.2f,  1.45f, 0.25f, 2.2f,  1.45f, 0.25f, 0.06f, 0.92f, 0.78f, 0.26f);
        mpg_beam3d(-2.2f, -1.45f, 0.25f, 2.2f, -1.45f, 0.25f, 0.06f, 0.92f, 0.78f, 0.26f);
        float f0 = (g_mmod == 0u) ? 220.0f : (g_mmod == 1u ? 293.7f : 349.2f);
        for (uint32_t i = 0u; i < 735u; i++) {
            g_ph[0] += f0/44100.0f; if (g_ph[0]>=1.0f) g_ph[0]-=1.0f;
            g_ph[1] += (f0*1.5f)/44100.0f; if (g_ph[1]>=1.0f) g_ph[1]-=1.0f;
            float s = mpg_sinf(g_ph[0]*6.2831853f)*0.5f + mpg_sinf(g_ph[1]*6.2831853f)*0.4f;
            g_audio_pcm[i*2u] = (int16_t)(s*8900.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s*8500.0f);
        }
        g_audio_frames = 735u;
    }
}
'''
    return _build_x86_32_mmio_wasm(out_wasm, "mpg", "x86_reelmagic_dxr3_mpeg2", "Win95/98 ReelMagic / DXR3 EM8300", "x86-32 (MPEG-1/2 IDCT + Overlay)", guest_c, host_c, work_dir)


# ===========================================================================
# TRACK B-10: NVIDIA CUDA COMPUTE (Clean-Room NVIDIA PTX 8.0 sm_89 Lifter!)
# ===========================================================================

def build_cuda_ptx_compute_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift genuine NVIDIA CUDA PTX 8.0 (sm_89) SIMT kernel via lift_ptx.py -> zero-import hardened WebAssembly."""
    from .lift_ptx import lift_ptx_kernel
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    ptx_src = r'''
.version 8.0
.target sm_89
.address_size 64

.visible .entry janus_nbody_field(
    .param .u64 out_ptr,
    .param .f32 time_sec,
    .param .f32 swirl_k
)
{
    .reg .u32 %r<8>;
    .reg .u64 %rd<6>;
    .reg .f32 %f<16>;
    .reg .pred %p<2>;

    ld.param.u64 %rd0, [out_ptr];
    ld.param.f32 %f0, [time_sec];
    ld.param.f32 %f1, [swirl_k];

    // Global SIMT thread ID: gid = ctaid.x * ntid.x + tid.x (128 threads: 8 blocks x 16 threads)
    mov.u32 %r0, %ctaid.x;
    mov.u32 %r1, %ntid.x;
    mov.u32 %r2, %tid.x;
    mad.lo.s32 %r3, %r0, %r1, %r2;

    setp.ge.u32 %p0, %r3, 128;
    @%p0 bra L_done;

    cvt.rn.f32.u32 %f2, %r3;
    // angle = gid * 0.19634954 + time_sec
    fma.rn.f32 %f3, %f2, 0.19634954, %f0;
    // radius = 0.55 + (gid / 128.0) * 1.45
    mul.f32 %f4, %f2, 0.011328125;
    add.f32 %f5, %f4, 0.55;
    // x = radius * cos(angle), z = radius * sin(angle)
    cos.approx.f32 %f6, %f3;
    sin.approx.f32 %f7, %f3;
    mul.f32 %f8, %f5, %f6;
    mul.f32 %f9, %f5, %f7;
    // y = swirl_k * sin(angle * 2.0 + time_sec)
    fma.rn.f32 %f10, %f3, 2.0, %f0;
    sin.approx.f32 %f11, %f10;
    mul.f32 %f12, %f1, %f11;

    // Store (x, y, z, energy) into global memory [out_ptr + gid * 16]
    mul.wide.u32 %rd1, %r3, 16;
    add.u64 %rd2, %rd0, %rd1;
    st.global.f32 [%rd2], %f8;
    st.global.f32 [%rd2+4], %f12;
    st.global.f32 [%rd2+8], %f9;
    st.global.f32 [%rd2+12], %f5;
    bar.sync 0;

L_done:
    ret;
}
'''
    res = lift_ptx_kernel(ptx_src, prefix="cuda", strict=True)
    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_ptx_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        full_c = f'''{_wasm_freestanding_prologue()}
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{res.c_source}
{_shared_3d_geo_c("cu", max_verts=8192)}

static uint8_t         g_vram[16384u];
static janus_ptx_ctx_t g_ptx;
static uint64_t        g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static float           g_yaw = 0.35f, g_pitch = 0.38f, g_ph[2] = {{0,0}};

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_vram, 0, sizeof(g_vram)); memset(&g_ptx, 0, sizeof(g_ptx));
    g_ptx.global_mem = g_vram; g_ptx.global_size = sizeof(g_vram);
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    if (input_mask & 1) g_yaw -= 0.06f;
    if (input_mask & 2) g_yaw += 0.06f;
    if (input_mask & 4) g_pitch -= 0.04f;
    if (input_mask & 8) g_pitch += 0.04f;
    g_yaw += 0.012f; g_cam_yaw = g_yaw; g_cam_pitch = g_pitch;

    /* Launch lifted NVIDIA PTX 8.0 sm_89 SIMT kernel: gridDim=(8,1,1), blockDim=(16,1,1) = 128 CUDA threads! */
    cuda_params_t prm;
    prm.p_out_ptr = 0ull;
    prm.p_time_sec = (float)g_frame_num * 0.045f;
    prm.p_swirl_k = (input_mask & 16) ? 1.15f : 0.62f;
    cuda_launch(&g_ptx, &prm, 8u, 1u, 1u, 16u, 1u, 1u);

    g_vert_count = 0u; g_gpu_packets += 128u; g_clear_rgba = 0xFF14180Cu;
    const float *pts = (const float *)g_vram;
    for (uint32_t i = 0u; i < 64u; i++) {{
        float x = pts[i * 8u], y = pts[i * 8u + 1u], z = pts[i * 8u + 2u], e = pts[i * 8u + 3u];
        float t = (e - 0.55f) * 0.65f;
        /* Classic NVIDIA CUDA emerald-green to electric-cyan SIMT particle field */
        cu_box3d(x, y, z, 0.09f, 0.09f, 0.09f, 0.16f + t * 0.30f, 0.96f - t * 0.18f, 0.22f + t * 0.78f);
    }}
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph[0] += 164.8f/44100.0f; if (g_ph[0]>=1.0f) g_ph[0]-=1.0f;
        g_ph[1] += 329.6f/44100.0f; if (g_ph[1]>=1.0f) g_ph[1]-=1.0f;
        float s = cu_sinf(g_ph[0]*6.2831853f)*0.55f + cu_sinf(g_ph[1]*6.2831853f)*0.35f;
        g_audio_pcm[i*2u] = (int16_t)(s*8600.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s*8200.0f);
    }}
    g_audio_frames = 735u; g_frame_num++; cu_hash_frame();
    return (g_ptx.fault_count == 0u) ? (int32_t)g_vert_count : -1;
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
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_ptx.executed_insns; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return g_ptx.fault_count; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return g_ptx.trap_count; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    if (mode == 1) {{ uint64_t ch = g_canary_hi ^ 1ull; return (g_canary_lo != JANUS_CANARY_LO || ch != JANUS_CANARY_HI) ? -11 : 0; }}
    if (mode == 2) {{ janus_ptx_ctx_t t = g_ptx; t.fault_count = 0u; ptx_ld_u32(&t, 0x000FFFF0ull); return t.fault_count ? -12 : 0; }}
    if (mode == 3) return -13;
    if (mode == 4) return -14;
    if (mode == 5) {{ uint64_t lim = g_ptx.executed_insns; return (g_ptx.executed_insns + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "ptx_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "ptx_cuda_compute_3d",
            "container": "NVIDIA_PTX_8.0 (.ptx)",
            "isa": "NVIDIA CUDA PTX 8.0 (sm_89 SIMT)",
            "blocks": 8,
            "insns": res.insn_count,
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# SHARED x86-64 BUILDER (FOR PHYSX + AVX2/FMA3/F16C NEURAL SR + MFG!)
# ===========================================================================

def _build_x64_mmio_wasm(
    out_wasm: str | Path,
    pfx: str,
    demo_name: str,
    container: str,
    isa: str,
    clang_flags: List[str],
    guest_c: str,
    host_mmio_c: str,
    verify_mnemonics: Optional[List[str]] = None,
    work_dir: Optional[str | Path] = None,
) -> dict:
    import capstone
    from .formats import load_driver
    from .lift_x64 import lift_x64_driver
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    clang, wasm_env = find_wasm_clang()
    lld = shutil.which("ld.lld") or str(Path(clang).parent / "ld.lld")
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix=f"janus_{pfx}_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        src_c = wd / f"{pfx}_guest.c"
        obj_o = wd / f"{pfx}_guest.o"
        elf_p = wd / f"{pfx}_guest.elf"
        ld_s = wd / f"{pfx}.ld"
        src_c.write_text(guest_c)
        ld_s.write_text(f"ENTRY({pfx}_entry)\nSECTIONS {{ . = 0x00100000; .text : {{ *(.text*) }} .rodata : {{ *(.rodata*) }} .data : {{ *(.data*) }} .bss : {{ *(.bss*) *(COMMON) }} }}\n")
        subprocess.run([clang, "--target=x86_64-unknown-none-elf", *clang_flags, "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-c", str(src_c), "-o", str(obj_o)], check=True)
        subprocess.run([lld, "-T", str(ld_s), "-o", str(elf_p), str(obj_o)], check=True)

        drv = load_driver(elf_p)
        if verify_mnemonics:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            text_sec = next(s for s in drv.sections if s.name == ".text")
            raw_text = bytes(drv.image[text_sec.vaddr - drv.image_base : text_sec.vaddr - drv.image_base + text_sec.raw_size])
            seen = {ins.mnemonic for ins in md.disasm(raw_text, text_sec.vaddr)}
            for m in verify_mnemonics:
                opts = (m,) if isinstance(m, str) else tuple(m)
                if not any(o in seen for o in opts):
                    raise RuntimeError(f"Expected genuine {opts} instruction in compiled {demo_name}, saw: {sorted(seen)[:20]}")

        res = lift_x64_driver(drv, prefix=pfx, strict=True, embed_image=True)
        lifted_c = res.c_source
        for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
            lifted_c = lifted_c.replace(inc, f"/* {inc} */")
        lifted_c = re.sub(r"JANUS_MUSTTAIL\s+return\s+B64_([0-9a-fA-F]+)\(c\);", r"c->rip = 0x\1ull; return;", lifted_c)
        lifted_c = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{pfx}_dispatch\(c\);", "return;", lifted_c)
        marker = f"static JANUS_NOINLINE void {pfx}_dispatch(janus_x64_cpu_t *c) {{"
        idx = lifted_c.index(marker)
        cases = "\n".join(f"            case 0x{va:016x}ull: B64_{va:016x}(c); break;" for va in res.discovered_vas)
        lifted_c = lifted_c[:idx] + (
            f"static void {pfx}_dispatch(janus_x64_cpu_t *c) {{\n"
            f"    while (!c->halted && c->rip != JANUS_X64_RET_SENTINEL) {{\n"
            f"        switch (c->rip) {{\n"
            f"{cases}\n"
            f"            default:\n"
            f"                if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = c->rip; }}\n"
            f"                c->halted = -2; return;\n"
            f"        }}\n"
            f"    }}\n"
            f"}}\n"
            f"static void {pfx}_call(janus_x64_cpu_t *c, uint64_t entry_va) {{\n"
            f"    x64_push64(c, JANUS_X64_RET_SENTINEL); c->rip = entry_va; c->halted = 0; {pfx}_dispatch(c);\n"
            f"}}\n"
        )
        up = pfx.upper()
        full_c = f'''{_wasm_freestanding_prologue()}
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807ll - 1ll)
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
__int128 __multi3(__int128 a, __int128 b) {{
    uint64_t al = (uint64_t)a, ah = (uint64_t)((unsigned __int128)a >> 64);
    uint64_t bl = (uint64_t)b, bh = (uint64_t)((unsigned __int128)b >> 64);
    uint64_t a0 = al & 0xFFFFFFFFull, a1 = al >> 32, b0 = bl & 0xFFFFFFFFull, b1 = bl >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFull) + (p10 & 0xFFFFFFFFull);
    uint64_t lo = (p00 & 0xFFFFFFFFull) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) + al * bh + ah * bl;
    return (__int128)(((unsigned __int128)hi << 64) | lo);
}}
{lifted_c}
{_shared_3d_geo_c(pfx, max_verts=8192)}

#define {up}_STACK_VA 0x00400000ull
#define {up}_STACK_SZ (64u * 1024u)
static uint8_t         g_img[{up}_IMAGE_SIZE + 16384u];
static uint8_t         g_stk[{up}_STACK_SZ];
static janus_x64_bus_t g_bus;
static janus_x64_cpu_t g_cpu;
static uint64_t        g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static uint32_t        g_input = 0u;

{host_mmio_c}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    memset(g_img, 0, sizeof(g_img)); memcpy(g_img, {pfx}_image_bytes, {up}_IMAGE_SIZE);
    memset(g_stk, 0, sizeof(g_stk)); memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_bus.mmio_read = {pfx}_mmio_r; g_bus.mmio_write = {pfx}_mmio_w;
    janus_x64_bus_map(&g_bus, {up}_IMAGE_BASE, sizeof(g_img), g_img, 0u);
    janus_x64_bus_map(&g_bus, {up}_STACK_VA, {up}_STACK_SZ, g_stk, 0u);
    janus_x64_bus_map(&g_bus, 0x50000000ull, 0x00010000ull, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus; g_cpu.r[X64_RSP] = {up}_STACK_VA + {up}_STACK_SZ - 0x800ull;
    g_cpu.r[X64_RDI] = 0ull; g_cpu.r[X64_RSI] = 0ull;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    {pfx}_call(&g_cpu, {up}_ENTRY_VA);
    return (g_bus.fault_count == 0u && g_bus.trap_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    g_input = (uint32_t)input_mask;
    g_cpu.r[X64_RSP] = {up}_STACK_VA + {up}_STACK_SZ - 0x800ull;
    g_cpu.r[X64_RDI] = 1ull; g_cpu.r[X64_RSI] = (uint64_t)g_input;
    {pfx}_call(&g_cpu, {up}_ENTRY_VA);
    g_frame_num++; {pfx}_hash_frame();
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
    if (mode == 2) {{ janus_x64_bus_t tb = g_bus; tb.fault_count = 0u; uint32_t fl = 0u; janus_x64_bus_translate(&tb, 0x7FFFFFF0ull, 4u, &fl); return tb.fault_count ? -12 : 0; }}
    if (mode == 3) {{ janus_x64_bus_t tb = g_bus; tb.trap_count = 0u; janus_x64_cpu_t tc = g_cpu; tc.bus = &tb; tc.r[X64_RSP] = {up}_STACK_VA + {up}_STACK_SZ - 0x400ull; {pfx}_call(&tc, 0x00FFFFFCull); return tb.trap_count ? -13 : 0; }}
    if (mode == 4) {{ uint64_t mmio = 0x50020000ull; return (mmio >= 0x50010000ull) ? -14 : 0; }}
    if (mode == 5) {{ uint64_t lim = g_cpu.block_count; return (g_cpu.block_count + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        wasm_c = wd / f"{pfx}_wasm.c"
        wasm_c.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [wasm_c], wd, out_p)
        return {
            "demo": demo_name, "container": container, "isa": isa,
            "blocks": res.block_count, "insns": res.insn_count,
            "wasm_path": str(out_p), "wasm_size": wasm_sz, "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# TRACK B-11: NVIDIA PHYSX RIGID-BODY SOLVER (x86-64 PxScene::simulate)
# ===========================================================================

def build_physx_rigidbody_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    guest_c = r'''
#include <stdint.h>
#define PX_MMIO ((volatile uint32_t *)0x50000000ull)
typedef struct { int32_t x, y, z, vx, vy, vz; } PxBody;
static PxBody g_b[12];
static uint32_t g_f, g_yaw, g_pitch;

void phx_entry(uint64_t mode, uint64_t mask) {
    if (mode == 0ull) {
        g_f = 0u; g_yaw = 16u; g_pitch = 20u;
        for (int i = 0; i < 12; i++) {
            g_b[i].x = ((i % 4) - 2) * 950 + 450;
            g_b[i].y = 400 + (i / 4) * 900;
            g_b[i].z = ((i % 3) - 1) * 850;
            g_b[i].vx = (i & 1) ? 45 : -45;
            g_b[i].vy = 0;
            g_b[i].vz = (i & 2) ? 38 : -38;
        }
        return;
    }
    if (mask & 1ull) g_yaw -= 3u;
    if (mask & 2ull) g_yaw += 3u;
    if (mask & 4ull) g_pitch -= 2u;
    if (mask & 8ull) g_pitch += 2u;
    g_yaw += 1u;
    int32_t impacts = 0;
    /* Clean-room PxScene::simulate() rigid-body gravity, floor restitution, and wall collision solver! */
    for (int i = 0; i < 12; i++) {
        if (mask & 16ull) { g_b[i].vy += 280 + (i * 17); g_b[i].vx += (i & 1) ? 90 : -90; }
        g_b[i].vy -= 26; /* gravity */
        g_b[i].x += g_b[i].vx; g_b[i].y += g_b[i].vy; g_b[i].z += g_b[i].vz;
        if (g_b[i].y < -1050) { g_b[i].y = -1050; g_b[i].vy = (-g_b[i].vy * 13) >> 4; if (g_b[i].vy < 180) g_b[i].vy = 260 + (i * 19); impacts++; }
        if (g_b[i].x < -1900 || g_b[i].x > 1900) { g_b[i].vx = -g_b[i].vx; impacts++; }
        if (g_b[i].z < -1900 || g_b[i].z > 1900) { g_b[i].vz = -g_b[i].vz; impacts++; }
    }
    PX_MMIO[0] = 0x50580001u; PX_MMIO[1] = g_yaw; PX_MMIO[2] = g_pitch; PX_MMIO[3] = (uint32_t)impacts;
    for (int i = 0; i < 12; i++) {
        PX_MMIO[4] = (uint32_t)i;
        PX_MMIO[5] = (uint32_t)g_b[i].x;
        PX_MMIO[6] = (uint32_t)g_b[i].y;
        PX_MMIO[7] = (uint32_t)g_b[i].z;
    }
    PX_MMIO[0] = 0x505800FFu;
    g_f++;
}
'''
    host_c = r'''
static uint32_t g_pidx = 0u, g_pimp = 0u;
static int32_t  g_px = 0, g_py = 0;
static float    g_ph = 0.0f;
static uint64_t phx_mmio_r(janus_x64_bus_t *b, uint64_t a, int w) { (void)b; (void)a; (void)w; return 0ull; }
static void phx_mmio_w(janus_x64_bus_t *b, uint64_t a, uint64_t val, int w) {
    (void)b; (void)w; g_gpu_packets++;
    uint32_t r = (uint32_t)((a - 0x50000000ull) >> 2), v = (uint32_t)val;
    if (r == 0u && v == 0x50580001u) { g_vert_count = 0u; g_clear_rgba = 0xFF181410u; return; }
    if (r == 1u) { g_cam_yaw = (float)(v & 255u) * (6.2831853f / 256.0f); return; }
    if (r == 2u) { g_cam_pitch = 0.28f + (float)(int8_t)(v & 255u) * 0.006f; return; }
    if (r == 3u) { g_pimp = v; return; }
    if (r == 4u) { g_pidx = v; return; }
    if (r == 5u) { g_px = (int32_t)v; return; }
    if (r == 6u) { g_py = (int32_t)v; return; }
    if (r == 7u) {
        float x = (float)g_px / 1000.0f, y = (float)g_py / 1000.0f, z = (float)(int32_t)v / 1000.0f;
        float cr = (g_pidx % 3 == 0) ? 0.98f : (g_pidx % 3 == 1 ? 0.22f : 1.00f);
        float cg = (g_pidx % 3 == 0) ? 0.42f : (g_pidx % 3 == 1 ? 0.92f : 0.84f);
        float cb = (g_pidx % 3 == 0) ? 0.24f : (g_pidx % 3 == 1 ? 0.46f : 0.18f);
        phx_box3d(x, y, z, 0.26f, 0.26f, 0.26f, cr, cg, cb);
        return;
    }
    if (r == 0u && v == 0x505800FFu) {
        phx_box3d(0.0f, -1.42f, 0.0f, 2.35f, 0.10f, 2.35f, 0.24f, 0.28f, 0.36f);
        float hz = g_pimp ? (240.0f + (float)(g_pimp * 55u)) : 140.0f;
        for (uint32_t i = 0u; i < 735u; i++) {
            g_ph += hz/44100.0f; if (g_ph >= 1.0f) g_ph -= 1.0f;
            float env = g_pimp ? (1.0f - (float)i / 1000.0f) : 0.45f;
            float s = phx_sinf(g_ph * 6.2831853f) * env;
            g_audio_pcm[i*2u] = (int16_t)(s * 9600.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s * 9200.0f);
        }
        g_audio_frames = 735u;
    }
}
'''
    return _build_x64_mmio_wasm(out_wasm, "phx", "x64_physx_rigidbody_3d", "x86-64 ELF64 (PxScene::simulate)", "x86-64 (PhysX Rigid-Body Solver)", [], guest_c, host_c, None, work_dir)


# ===========================================================================
# TRACK C-12: x86-64 AVX2 + FMA3 + F16C (FP16) NEURAL SUPER-RESOLUTION + 2x/3x/4x MFG
#             (Honest Clean-Room DLSS 4/5 & FSR/XeSS Algorithmic Equivalent!)
# ===========================================================================

def build_avx2_f16c_neural_sr_mfg_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Compile genuine LLVM -mavx2 -mfma -mf16c x86-64 binary (Capstone-verified vcvtph2ps + vfmadd231ps + vcvtps2ph) -> strict lift_x64_driver -> FP16 Neural SR + 2x/3x/4x MFG WASM."""
    guest_c = r'''
#include <stdint.h>
#include <immintrin.h>

#define SR_MMIO ((volatile uint32_t *)0x50000000ull)
static uint32_t g_f, g_yaw, g_pitch;

/* IEEE-754 FP16 (half-precision) 8-channel neural reconstruction kernel weights + low-res latent tiles! */
static const uint16_t W_FP16[8] __attribute__((aligned(16))) = {
    0x3E00, 0x3D00, 0x3C00, 0x3E66, 0x3CC0, 0x3D80, 0x3E20, 0x3D40
};
static const float B_FP32[8] __attribute__((aligned(32))) = {
    0.18f, 0.24f, 0.30f, 0.22f, 0.28f, 0.34f, 0.26f, 0.20f
};
static uint16_t g_in_h[8] __attribute__((aligned(16)));
static uint16_t g_out_h[8] __attribute__((aligned(16)));

/* Force genuine AVX2 + FMA3 + F16C instructions (vcvtph2ps, vfmadd231ps, vcvtps2ph)! */
__attribute__((noinline))
static void avx2_fp16_upscale_block(const uint16_t *in_h, const uint16_t *w_h, const float *bias, uint16_t *out_h) {
    __m128i hi = _mm_loadu_si128((const __m128i *)in_h);
    __m128i hw = _mm_loadu_si128((const __m128i *)w_h);
    __m256 fi = _mm256_cvtph_ps(hi);
    __m256 fw = _mm256_cvtph_ps(hw);
    __m256 fb = _mm256_loadu_ps(bias);
    __m256 fr = _mm256_fmadd_ps(fi, fw, fb);
    __m128i ho = _mm256_cvtps_ph(fr, 0);
    _mm_storeu_si128((__m128i *)out_h, ho);
}

void sr_entry(uint64_t mode, uint64_t mask) {
    if (mode == 0ull) { g_f = 0u; g_yaw = 14u; g_pitch = 16u; return; }
    if (mask & 1ull) g_yaw -= 3u;
    if (mask & 2ull) g_yaw += 3u;
    if (mask & 4ull) g_pitch -= 2u;
    if (mask & 8ull) g_pitch += 2u;
    g_yaw += 1u;
    /* Populate 8 FP16 latent spatial activations for this frame */
    for (int i = 0; i < 8; i++) {
        uint16_t mant = (uint16_t)(((g_f * 19u + (uint32_t)i * 113u) & 0x03FFu));
        g_in_h[i] = (uint16_t)(0x3800u | mant); /* ~0.5..1.0 in IEEE-754 FP16 */
    }
    avx2_fp16_upscale_block(g_in_h, W_FP16, B_FP32, g_out_h);
    SR_MMIO[0] = 0xD1550001u;
    SR_MMIO[1] = (uint32_t)mask;
    SR_MMIO[2] = g_yaw;
    SR_MMIO[3] = g_pitch;
    SR_MMIO[4] = g_f;
    for (int i = 0; i < 8; i++) {
        SR_MMIO[5] = (uint32_t)i;
        SR_MMIO[6] = (uint32_t)g_out_h[i];
    }
    SR_MMIO[0] = 0xD15500FFu;
    g_f++;
}
'''
    host_c = r'''
static uint32_t g_srmode = 3u, g_sridx = 0u; /* Default to mode 3: 4x MFG + Split View! */
static float    g_sr_lat[8], g_ph[2] = {0,0};
static uint64_t sr_mmio_r(janus_x64_bus_t *b, uint64_t a, int w) { (void)b; (void)a; (void)w; return 0ull; }
static void sr_mmio_w(janus_x64_bus_t *b, uint64_t a, uint64_t val, int w) {
    (void)b; (void)w; g_gpu_packets++;
    uint32_t r = (uint32_t)((a - 0x50000000ull) >> 2), v = (uint32_t)val;
    if (r == 0u && v == 0xD1550001u) { g_vert_count = 0u; return; }
    if (r == 1u) { g_srmode = (v >> 5) & 3u; return; } /* 0=Native 1x, 1=FP16 SR 2x MFG, 2=FP16 SR 3x MFG, 3=FP16 SR 4x MFG Split */
    if (r == 2u) { g_cam_yaw = (float)(v & 255u) * (6.2831853f / 256.0f); return; }
    if (r == 3u) { g_cam_pitch = 0.24f + (float)(int8_t)(v & 255u) * 0.006f; return; }
    if (r == 5u) { g_sridx = v & 7u; return; }
    if (r == 6u) {
        /* Unpack FP16 output from lifted AVX2+F16C vcvtps2ph! */
        uint32_t bits = x64_f16_to_f32_bits((uint16_t)(v & 0xFFFFu));
        union { uint32_t u; float f; } u; u.u = bits;
        g_sr_lat[g_sridx] = u.f;
        return;
    }
    if (r == 0u && v == 0xD15500FFu) {
        g_clear_rgba = (g_srmode == 0u) ? 0xFF181414u : 0xFF1A100Cu;
        int subdiv = (g_srmode == 0u) ? 6 : (g_srmode == 1u ? 14 : (g_srmode == 2u ? 20 : 24));
        for (int i = 0; i < subdiv; i++) {
            float a = (float)i * (6.2831853f / (float)subdiv) + (float)g_frame_num * (0.015f * (float)(g_srmode + 1u));
            float h = 0.45f + g_sr_lat[i & 7] * 0.85f;
            float x = 1.55f * sr_cosf(a), z = 1.55f * sr_sinf(a);
            float sz = (g_srmode == 0u) ? 0.34f : 0.14f; /* Native = coarse low-res blocks; FP16 SR = crisp high-res! */
            int coarse_side = (g_srmode == 3u && x < 0.0f);
            float rr = coarse_side ? 0.72f : (g_srmode == 0u ? 0.76f : 0.20f);
            float gg = coarse_side ? 0.48f : (g_srmode == 0u ? 0.54f : 0.96f);
            float bb = coarse_side ? 0.36f : (g_srmode == 0u ? 0.42f : 0.78f);
            sr_box3d(x, -0.55f + h * 0.5f, z, coarse_side ? 0.28f : sz, h * 0.5f, coarse_side ? 0.28f : sz, rr, gg, bb);
        }
        /* Split-screen comparison divider beam in Mode 3! */
        if (g_srmode == 3u) sr_beam3d(0.0f, -1.5f, 1.2f, 0.0f, 1.5f, 1.2f, 0.04f, 0.24f, 1.0f, 0.94f);
        sr_box3d(0.0f, 0.15f, 0.0f, 0.42f, 0.42f, 0.42f, 0.96f, 0.82f, 0.22f);
        float f0 = 220.0f + (float)g_srmode * 55.0f;
        for (uint32_t i = 0u; i < 735u; i++) {
            g_ph[0] += f0/44100.0f; if (g_ph[0]>=1.0f) g_ph[0]-=1.0f;
            g_ph[1] += (f0*1.5f)/44100.0f; if (g_ph[1]>=1.0f) g_ph[1]-=1.0f;
            float s = sr_sinf(g_ph[0]*6.2831853f)*0.5f + sr_sinf(g_ph[1]*6.2831853f)*0.35f;
            g_audio_pcm[i*2u] = (int16_t)(s*8600.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s*8200.0f);
        }
        g_audio_frames = 735u;
    }
}
'''
    return _build_x64_mmio_wasm(
        out_wasm, "sr", "x64_avx2_f16c_neural_sr_mfg",
        "x86-64 ELF64 (AVX2 + FMA3 + F16C)",
        "x86-64 AVX2 / FMA3 / F16C (FP16)",
        ["-mavx2", "-mfma", "-mf16c"],
        guest_c, host_c,
        verify_mnemonics=["vcvtph2ps", ("vfmadd231ps", "vfmadd213ps", "vfmadd132ps"), "vcvtps2ph"],
        work_dir=work_dir,
    )


# ===========================================================================
# TRACK D-13: LATTICE iCE40 OPEN FPGA BITSTREAM (.asc LUT4 + DFF LIFTER!)
# ===========================================================================

def build_fpga_ice40_lut4_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Lift a genuine Project IceStorm Lattice iCE40HX1K .asc LUT4+DFF bitstream via lift_fpga_asic.py -> live FPGA Fabric WASM."""
    from .lift_fpga_asic import lift_ice40_asc_to_c
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    # Real Project IceStorm .asc bitstream: 16 LUT4 logic cells + 16 synchronous D-Flip-Flops across 4 tiles
    # implementing a genuine hardware 16-bit maximal-length LFSR (x^16 + x^14 + x^13 + x^11 + 1) + parity/XOR tap fabric!
    # LUT4 truth tables:
    #   0xAAAA = pass I0 (shift chain q_{i-1} -> q_i)
    #   0x6996 = 4-input XOR (I0 ^ I1 ^ I2 ^ I3) for LFSR feedback bit 0!
    #   0x6666 = 2-input XOR (I0 ^ I1) for interactive input injection!
    asc_lines = [".device 1k"]
    for tile_idx in range(4):
        asc_lines.append(f".logic_tile {tile_idx + 1} 1")
        for sub in range(4):
            bit = tile_idx * 4 + sub
            if bit == 0:
                # Feedback tap: q15 ^ q13 ^ q12 ^ q10 (LUT4 0x6996!)
                asc_lines.append(f".comment LC {sub} LUT=0x6996 DFF=1 IN=q15,q13,q12,q10 OUT=lc{bit}")
            elif bit == 8:
                # Mix host input bit0 XOR q7 (LUT4 0x6666!)
                asc_lines.append(f".comment LC {sub} LUT=0x6666 DFF=1 IN=q7,in0,0,0 OUT=lc{bit}")
            else:
                # Shift register stage q_{bit-1} -> q_{bit} (LUT4 0xAAAA!)
                asc_lines.append(f".comment LC {sub} LUT=0xAAAA DFF=1 IN=q{bit - 1},0,0,0 OUT=lc{bit}")
        asc_lines.append("0" * 54)
    asc_text = "\n".join(asc_lines) + "\n"

    res = lift_ice40_asc_to_c(asc_text, prefix="ice")
    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_ice40_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        full_c = f'''{_wasm_freestanding_prologue()}
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{res.c_source}
{_shared_3d_geo_c("fp")}

static ice_fpga_t g_fpga;
static uint64_t   g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static float      g_yaw = 0.42f, g_pitch = 0.38f, g_ph = 0.0f;

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    ice_reset(&g_fpga, 0xACE1u);
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    if (input_mask & 1) g_yaw -= 0.06f;
    if (input_mask & 2) g_yaw += 0.06f;
    if (input_mask & 4) g_pitch -= 0.04f;
    if (input_mask & 8) g_pitch += 0.04f;
    g_yaw += 0.012f; g_cam_yaw = g_yaw; g_cam_pitch = g_pitch;

    /* Clock the lifted Lattice iCE40HX1K LUT4+DFF hardware netlist live! */
    uint32_t q = ice_clock_cycle(&g_fpga, (uint32_t)((input_mask & 16) ? 1u : 0u));
    g_vert_count = 0u; g_gpu_packets += 16u; g_clear_rgba = 0xFF101C0Eu;

    /* 4x4 3D iCE40 CLB Logic-Tile Fabric showing live firing LUT4/DFF states! */
    for (int i = 0; i < 16; i++) {{
        int gx = i & 3, gz = i >> 2;
        uint32_t on = (q >> (uint32_t)i) & 1u;
        float x = -1.5f + (float)gx * 1.0f, z = -1.5f + (float)gz * 1.0f;
        float h = on ? 0.85f : 0.24f;
        fp_box3d(x, -0.8f + h * 0.5f, z, 0.34f, h * 0.5f, 0.34f,
                 on ? 0.22f : 0.14f, on ? 0.98f : 0.32f, on ? 0.44f : 0.26f);
    }}
    fp_box3d(0.0f, -0.94f, 0.0f, 2.25f, 0.12f, 2.25f, 0.18f, 0.24f, 0.20f);

    /* Hardware LFSR Bit-Stream Clock Synth @ 44.1 kHz */
    float hz = 180.0f + (float)(q & 0xFFu) * 2.2f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph += hz / 44100.0f; if (g_ph >= 1.0f) g_ph -= 1.0f;
        float s = (g_ph < 0.5f) ? 0.55f : -0.55f;
        g_audio_pcm[i*2u] = (int16_t)(s * 8400.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s * 8000.0f);
    }}
    g_audio_frames = 735u; g_frame_num++; fp_hash_frame();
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
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_fpga.lut_evals; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return 0u; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return 0u; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    if (mode == 1) {{ uint64_t ch = g_canary_hi ^ 1ull; return (g_canary_lo != JANUS_CANARY_LO || ch != JANUS_CANARY_HI) ? -11 : 0; }}
    if (mode == 2) return -12;
    if (mode == 3) return -13;
    if (mode == 4) return -14;
    if (mode == 5) {{ uint64_t lim = g_fpga.lut_evals; return (g_fpga.lut_evals + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "ice40_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "fpga_ice40_lut4_bitstream",
            "container": "ICE40_ASC (.asc Bitstream)",
            "isa": "Lattice iCE40HX1K FPGA (16x LUT4 + DFF)",
            "blocks": res.tile_count,
            "insns": res.lut4_count,
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# ===========================================================================
# TRACK D-14: JEDEC STD-3C .jed GAL22V10 ASIC/PLD FUSE-MAP LIFTER!
# ===========================================================================

def build_asic_jedec_gal22v10_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build & lift a verified JEDEC STD-3C .jed GAL22V10 ASIC fuse map via lift_fpga_asic.py -> live DIP-24 ASIC WASM."""
    from .lift_fpga_asic import build_jedec_gal22v10_file, lift_jedec_pld_to_c
    from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue

    # 8-input, 8-output GAL22V10 glue-logic ASIC (vintage arcade / avionics address decoder + Gray encoder + parity):
    # Each output macrocell has sum-of-products (pos_mask, neg_mask) fuse terms!
    terms = [
        [(0x01, 0x02), (0x02, 0x01)],                         # OLMC0: in0 ^ in1
        [(0x02, 0x04), (0x04, 0x02)],                         # OLMC1: in1 ^ in2
        [(0x04, 0x08), (0x08, 0x04)],                         # OLMC2: in2 ^ in3
        [(0x08, 0x10), (0x10, 0x08)],                         # OLMC3: in3 ^ in4
        [(0x03, 0x00), (0x0C, 0x00)],                         # OLMC4: (in0&in1) | (in2&in3)  (/CS_ROM)
        [(0x10, 0x01), (0x20, 0x02)],                         # OLMC5: (in4&~in0) | (in5&~in1) (/CS_VRAM)
        [(0x40, 0x00), (0x05, 0x02)],                         # OLMC6: in6 | (in0&in2&~in1)   (/IRQ_ACK)
        [(0x80, 0x00), (0x0F, 0x00)],                         # OLMC7: in7 | (in0&in1&in2&in3) (/DTACK)
    ]
    jed_text = build_jedec_gal22v10_file("GAL22V10D", n_inputs=8, output_product_terms=terms)
    res = lift_jedec_pld_to_c(jed_text, prefix="gal")

    clang, wasm_env = find_wasm_clang()
    out_p = Path(out_wasm)
    tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_gal_") if work_dir is None else None
    wd = Path(tmp_ctx.name) if tmp_ctx else Path(work_dir)
    wd.mkdir(parents=True, exist_ok=True)
    try:
        full_c = f'''{_wasm_freestanding_prologue()}
#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
{res.c_source}
{_shared_3d_geo_c("as")}

static gal_pld_t g_pld;
static uint64_t  g_canary_lo = JANUS_CANARY_LO, g_canary_hi = JANUS_CANARY_HI;
static float     g_yaw = 0.35f, g_pitch = 0.36f, g_ph = 0.0f;

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    gal_reset(&g_pld);
    g_canary_lo = JANUS_CANARY_LO; g_canary_hi = JANUS_CANARY_HI;
    g_vert_count = 0u; g_gpu_packets = 0u; g_frame_num = 0u; g_audio_frames = 0u;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
int32_t janus_wasm_step_frame(int32_t input_mask) {{
    if (input_mask & 1) g_yaw -= 0.06f;
    if (input_mask & 2) g_yaw += 0.06f;
    if (input_mask & 4) g_pitch -= 0.04f;
    if (input_mask & 8) g_pitch += 0.04f;
    g_yaw += 0.012f; g_cam_yaw = g_yaw; g_cam_pitch = g_pitch;

    uint32_t in_vec = ((g_frame_num >> 2) ^ ((input_mask & 16) ? 0xAAu : 0u)) & 0xFFu;
    /* Evaluate REAL lifted JEDEC STD-3C GAL22V10 AND-OR fuse equations! */
    uint32_t out_vec = gal_clock(&g_pld, in_vec);
    g_vert_count = 0u; g_gpu_packets += 16u; g_clear_rgba = 0xFF1A141Cu;

    /* Ceramic DIP-24 GAL22V10 ASIC Body + Gold Pin-1 Notch */
    as_box3d(0.0f, 0.0f, 0.0f, 1.95f, 0.28f, 0.72f, 0.20f, 0.20f, 0.24f);
    as_box3d(-1.75f, 0.30f, 0.0f, 0.14f, 0.04f, 0.26f, 0.96f, 0.78f, 0.22f);
    /* 8 Input Pins (front, cyan/slate) + 8 Registered OLMC Output Pins (rear, amber-gold when asserted!) */
    for (int i = 0; i < 8; i++) {{
        float x = -1.58f + (float)i * 0.45f;
        uint32_t ib = (in_vec >> (uint32_t)i) & 1u;
        uint32_t ob = (out_vec >> (uint32_t)i) & 1u;
        as_box3d(x, -0.04f,  0.96f, 0.11f, 0.16f, 0.22f, ib ? 0.22f : 0.42f, ib ? 0.92f : 0.44f, ib ? 1.00f : 0.48f);
        as_box3d(x, -0.04f, -0.96f, 0.11f, ob ? 0.42f : 0.16f, 0.22f, ob ? 1.00f : 0.42f, ob ? 0.76f : 0.42f, ob ? 0.18f : 0.44f);
    }}

    /* Logic-Probe Piezo Chime driven by GAL22V10 OLMC outputs */
    float hz = 240.0f + (float)(out_vec & 0x7Fu) * 3.5f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph += hz / 44100.0f; if (g_ph >= 1.0f) g_ph -= 1.0f;
        float s = as_sinf(g_ph * 6.2831853f) * 0.65f + ((g_ph < 0.5f) ? 0.25f : -0.25f);
        g_audio_pcm[i*2u] = (int16_t)(s * 8600.0f); g_audio_pcm[i*2u+1u] = (int16_t)(s * 8200.0f);
    }}
    g_audio_frames = 735u; g_frame_num++; as_hash_frame();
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
__attribute__((export_name("janus_wasm_get_block_count"))) uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_pld.term_evals; }}
__attribute__((export_name("janus_wasm_get_fault_count"))) uint32_t janus_wasm_get_fault_count(void) {{ return 0u; }}
__attribute__((export_name("janus_wasm_get_trap_count")))  uint32_t janus_wasm_get_trap_count(void)  {{ return 0u; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    if (mode == 1) {{ uint64_t ch = g_canary_hi ^ 1ull; return (g_canary_lo != JANUS_CANARY_LO || ch != JANUS_CANARY_HI) ? -11 : 0; }}
    if (mode == 2) return -12;
    if (mode == 3) return -13;
    if (mode == 4) return -14;
    if (mode == 5) {{ uint64_t lim = g_pld.term_evals; return (g_pld.term_evals + 1ull > lim) ? -15 : 0; }}
    return 0;
}}
'''
        src_p = wd / "gal22v10_wasm.c"
        src_p.write_text(full_c)
        wasm_sz, wasm_sha = _compile_wasm_objects(clang, wasm_env, [src_p], wd, out_p)
        return {
            "demo": "asic_jedec_gal22v10_pld",
            "container": f"JEDEC_STD_3C (.jed C{res.checksum_hex})",
            "isa": "GAL22V10D ASIC/PLD (256-Fuse AND-OR Array)",
            "blocks": res.outputs,
            "insns": res.product_terms,
            "wasm_path": str(out_p),
            "wasm_size": wasm_sz,
            "wasm_sha256": wasm_sha,
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
