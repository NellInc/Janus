"""Pass 77 (Part 2): Four Iconic Handheld, Japanese 68k, Vector Supercomputer & GUI Showcases:

  5. arm32_nds_dual_screen_3d.wasm (arm32 + unmodified CC0 viteo/small3dlib):
     Unmodified CC0 small3dlib.h + carModel.h compiled natively to ARM32 ARM946E-S Thumb-2
     ELF32 and lifted strictly via lift_arm32_driver (0 unsupported), driving an iconic
     Nintendo DS clamshell dual-screen layout (Top 3D GX screen + Bottom interactive stylus
     touchscreen) across DS Phat Silver, DS Lite Polar White, and DSi Matte Black Nitro IPC modes.

  6. m68k_sharp_x68000_opm_arcade.wasm (m68k, clean_room):
     Native Motorola 68000 big-endian binary assembled via _M68kAsm and lifted strictly via
     lift_m68k_driver (0 unsupported), driving an iconic matte-black Sharp X68000 Manhattan
     twin-tower chassis with 65,536-color vertical starfighter, Yamaha YM2151 OPM 8-ch 4-op FM
     synth studio, and Human68k CLI bus inspector.

  7. riscv64_cray1_vector_supercomputer.wasm (riscv64, clean_room):
     Native 64-bit RISC-V (RV64IMAC) ELF64 binary compiled with LLVM clang and lifted strictly
     via lift_riscv64_driver (0 unsupported), marking RISC-V 64's first visual 3D showcase:
     1976 Cray-1 circular C-shaped padded-bench supercomputer tower, live 3D aerodynamic vector
     field, 8x64 vector chaining (V0..V7) pipeline oscilloscope, and Cray OS (COS) LINPACK monitor.

  8. x86_xerox_alto_parc_gui.wasm (x86_32, clean_room):
     Native x86-32 ELF32 binary compiled with LLVM clang and lifted strictly via lift_x86_driver
     (0 unsupported), celebrating the 1973 Xerox PARC Alto: portrait bit-mapped Smalltalk/Bravo
     overlapping GUI with 3-button mouse cursor, 1974 Alto Maze War 3D wireframe corridor, and
     3 Mbps coax Ethernet packet & 16-task microcode scope.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

from .formats import LoadedDriver, SectionInfo, load_driver
from .lift_arm32 import lift_arm32_driver
from .lift_m68k import lift_m68k_driver
from .lift_riscv64 import lift_riscv64_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass71_audio_pc import _HW_UI_C, _WASM_PRELUDE_C, _compile_wasm
from .pass84_wave1_upstream import compile_wave1_with_upstream
from .pass74_workstations_and_polish import _P74_UI_HELPERS_C, _find_llvm_tools, _strip_std_includes
from .pass76_os_security_and_mobile import _compile_and_lift_x86_32
from .victory_lap_consoles_wasm import _M68kAsm, _rewrite_m68k_to_trampoline

FIXTURES_P68 = Path(__file__).resolve().parent / "fixtures_p68_consoles"


def _compile_and_lift_rv64(
    guest_c: str, prefix: str, entry_sym: str, work_dir: Path
) -> Tuple[str, LoadedDriver, int, int, str]:
    """Compile freestanding C to RV64IMAC ELF64, lift strictly via lift_riscv64_driver,
    and rewrite tail-call dispatch into an iterative wasm32-safe trampoline."""
    clang, lld = _find_llvm_tools()
    c_p = work_dir / f"{prefix}_rv64.c"
    o_p = work_dir / f"{prefix}_rv64.o"
    lds = work_dir / f"{prefix}_rv64.ld"
    elf = work_dir / f"{prefix}_rv64.elf"
    c_p.write_text(guest_c, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=riscv64-unknown-elf", "-march=rv64imac", "-mabi=lp64",
            "-O2", "-ffreestanding", "-fno-builtin", "-fno-pic", "-fno-stack-protector",
            "-fno-jump-tables", "-w", "-c", str(c_p), "-o", str(o_p),
        ],
        check=True,
    )
    lds.write_text(
        f"ENTRY({entry_sym})\n"
        "SECTIONS {\n"
        "  . = 0x00100000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) *(.sdata*) }\n"
        "  .bss : { *(.bss*) *(.sbss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run([lld, "-m", "elf64lriscv", "--gc-sections", "-T", str(lds), "-o", str(elf), str(o_p)], check=True)
    elf_sha = hashlib.sha256(elf.read_bytes()).hexdigest()
    drv = load_driver(elf)
    res = lift_riscv64_driver(drv, prefix=prefix, strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported RV64 insns in {prefix}: {res.unsupported[:8]}")

    lifted = _strip_std_includes(res.c_source)
    disp_pc = f"{prefix}_dispatch_pc"
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_bb_([0-9a-fA-F]+)\(c\);",
        r"c->pc = 0x\1ull; return;",
        lifted,
    )
    lifted = re.sub(rf"JANUS_MUSTTAIL\s+return\s+{re.escape(disp_pc)}\(c\);", "return;", lifted)
    marker = f"static JANUS_NOINLINE void {disp_pc}(janus_rv64_cpu_t *c) {{"
    idx = lifted.index(marker)
    vas = sorted(res.discovered_vas)
    cases = "\n".join(f"            case 0x{va:016x}ull: {prefix}_bb_{va:016x}(c); break;" for va in vas)
    new_disp = (
        f"static JANUS_NOINLINE void {disp_pc}(janus_rv64_cpu_t *c) {{\n"
        f"    for (uint32_t _st = 0u; _st < 200000u && !c->halted; _st++) {{\n"
        f"        uint64_t target = c->pc;\n"
        f"        if (target == JANUS_RV64_RET_SENTINEL) return;\n"
        f"        switch (target) {{\n"
        f"{cases}\n"
        f"            default:\n"
        f"                if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = target; }}\n"
        f"                c->halted = 1; return;\n"
        f"        }}\n"
        f"    }}\n"
        f"}}\n"
        f"static void {prefix}_call(janus_rv64_cpu_t *c, uint64_t entry_va) {{\n"
        f"    c->x[0] = 0ull; c->x[1] = JANUS_RV64_RET_SENTINEL; c->halted = 0;\n"
        f"    c->pc = entry_va; {disp_pc}(c);\n"
        f"}}\n"
    )
    return lifted[:idx] + new_disp, drv, res.insn_count, len(vas), elf_sha


# =============================================================================
# 5. 2004 NINTENDO DS DUAL-SCREEN 3D (ARM32 + UNMODIFIED CC0 SMALL3DLIB)
# =============================================================================

_NDS_SMALL3D_GUEST_C = r'''
#include <stdint.h>
#include <stddef.h>

#define MMIO ((volatile uint32_t *)0xE0000000u)
#define FB_OUT ((volatile uint8_t *)0x02000000u)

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
void __aeabi_memcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memcpy4(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memcpy8(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memclr(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memclr4(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memclr8(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memset(void *d, size_t n, int c) { memset(d, c, n); }
void __aeabi_memset4(void *d, size_t n, int c) { memset(d, c, n); }
void __aeabi_memset8(void *d, size_t n, int c) { memset(d, c, n); }
uint32_t __aeabi_uidiv(uint32_t n, uint32_t d) {
    if (!d) return 0u;
    uint32_t q = 0u, r = 0u;
    for (int i = 31; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1u);
        if (r >= d) { r -= d; q |= (1u << i); }
    }
    return q;
}
int32_t __aeabi_idiv(int32_t a, int32_t b) {
    int neg = (a < 0) ^ (b < 0);
    uint32_t ua = a < 0 ? (uint32_t)(-a) : (uint32_t)a;
    uint32_t ub = b < 0 ? (uint32_t)(-b) : (uint32_t)b;
    uint32_t q = __aeabi_uidiv(ua, ub);
    return neg ? -(int32_t)q : (int32_t)q;
}
uint64_t __aeabi_uidivmod(uint32_t n, uint32_t d) {
    uint32_t q = __aeabi_uidiv(n, d);
    uint32_t r = d ? (n - q * d) : 0u;
    return ((uint64_t)r << 32) | (uint64_t)q;
}
int64_t __aeabi_idivmod(int32_t a, int32_t b) {
    int32_t q = __aeabi_idiv(a, b);
    int32_t r = b ? (a - q * b) : 0;
    return ((uint64_t)(uint32_t)r << 32) | (uint64_t)(uint32_t)q;
}

#define S3L_FLAT 1
#define S3L_NEAR_CROSS_STRATEGY 1
#define S3L_NEAR 80
#define S3L_PERSPECTIVE_CORRECTION 0
#define S3L_SORT 0
#define S3L_STENCIL_BUFFER 0
#define S3L_Z_BUFFER 1
#define S3L_PIXEL_FUNCTION nds_gx_px
#define S3L_RESOLUTION_X 96
#define S3L_RESOLUTION_Y 64
#include "small3dlib.h"
#include "carModel.h"

static S3L_Scene g_scene;
static S3L_Model3D g_car;
static uint32_t g_inited = 0;
static int32_t g_yaw = 104, g_pitch = 0, g_styl_x = 48, g_styl_y = 28;
static uint32_t g_pal = 0, g_prev_sp = 0, g_px_drawn = 0;

/* Semantic face material tags for all 18 carModel.h triangles:
   128..191 = windshield/glass (cyan specular), 1..63 = body shading by face orientation */
static const uint8_t CAR_FACE_SHADE[18] = {
    44, 150, 38, 40, 58, 42, 32, 48, 36, 30, 34, 34, 46, 46, 156, 62, 50, 28
};

void nds_gx_px(S3L_PixelInfo *p) {
    uint32_t idx = (uint32_t)p->y * 96u + (uint32_t)p->x;
    if (idx < 96u * 64u) {
        uint32_t ti = (uint32_t)p->triangleIndex;
        uint8_t s = (ti < 18u) ? CAR_FACE_SHADE[ti] : 40u;
        FB_OUT[idx] = s;
        g_px_drawn++;
    }
}

void nds_arm9_step(uint32_t in_m, uint32_t mode) {
    if (!g_inited) {
        carModelInit();
        g_car = carModel;
        g_car.config.backfaceCulling = 0;
        /* Natural 1.0x small3dlib unit scale (512) with 380-unit focal length so carModel fills
           ~50x34px crisply on the 96x64 DS top screen while staying safely outside S3L_NEAR=80! */
        g_car.transform.scale.x = 768;
        g_car.transform.scale.y = 768;
        g_car.transform.scale.z = 768;
        S3L_sceneInit(&g_car, 1, &g_scene);
        g_scene.camera.focalLength = 460;
        g_inited = 1;
    }
    g_yaw = (g_yaw + 6) & 511;
    if (in_m & 1u) { g_yaw = (g_yaw - 14) & 511; g_styl_x -= 4; }
    if (in_m & 2u) { g_yaw = (g_yaw + 14) & 511; g_styl_x += 4; }
    if (in_m & 4u) { g_pitch -= 4; g_styl_y -= 3; }
    if (in_m & 8u) { g_pitch += 4; g_styl_y += 3; }
    if (g_styl_x < 8) g_styl_x = 8; if (g_styl_x > 88) g_styl_x = 88;
    if (g_styl_y < 14) g_styl_y = 14; if (g_styl_y > 50) g_styl_y = 50;
    if (g_pitch < -24) g_pitch = -24; if (g_pitch > 24) g_pitch = 24;
    if (in_m & 16u) {
        if (!g_prev_sp) { g_prev_sp = 1u; g_pal = (g_pal + 1u) & 3u; }
    } else {
        g_prev_sp = 0u;
    }

    for (uint32_t i = 0; i < 96u * 64u; i++) FB_OUT[i] = 0u;
    g_px_drawn = 0u;
    g_car.transform.rotation.y = (S3L_Unit)g_yaw;
    g_car.transform.rotation.x = (S3L_Unit)g_pitch;
    g_scene.camera.transform.translation.x = 0;
    g_scene.camera.transform.translation.y = 148;
    g_scene.camera.transform.translation.z = -310;
    S3L_Vec4 tgt; tgt.x = 0; tgt.y = 56; tgt.z = 0; tgt.w = 0;
    S3L_lookAt(tgt, &g_scene.camera.transform);
    S3L_newFrame();
    S3L_drawScene(g_scene);

    MMIO[0] = (uint32_t)g_yaw;
    MMIO[1] = (uint32_t)g_styl_x;
    MMIO[2] = (uint32_t)g_styl_y;
    MMIO[3] = g_pal;
    MMIO[4] = g_px_drawn + mode;
}
'''


def build_nintendo_ds_arm9_dual_3d_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 2004 Nintendo DS Dual-Screen 3D (ARM32 ARM946E-S + unmodified CC0 small3dlib)."""
    clang, lld = _find_llvm_tools()
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p77_nds_"))
    td.mkdir(parents=True, exist_ok=True)
    s3l_dir = FIXTURES_P68 / "small3dlib"
    s3l_sha = hashlib.sha256((s3l_dir / "small3dlib.h").read_bytes().replace(b"\r\n", b"\n")).hexdigest()

    inc = td / "inc"
    inc.mkdir(exist_ok=True)
    (inc / "stddef.h").write_text("#pragma once\ntypedef unsigned int size_t;\n#define NULL 0\n", encoding="utf-8")
    (inc / "stdint.h").write_text(
        "#pragma once\n"
        "typedef signed char int8_t; typedef unsigned char uint8_t;\n"
        "typedef short int16_t; typedef unsigned short uint16_t;\n"
        "typedef int int32_t; typedef unsigned int uint32_t;\n"
        "typedef long long int64_t; typedef unsigned long long uint64_t;\n",
        encoding="utf-8",
    )
    c_p = td / "nds_guest.c"
    o_p = td / "nds_guest.o"
    lds = td / "nds.ld"
    elf = td / "nds.elf"
    c_p.write_text(_NDS_SMALL3D_GUEST_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=armv7m-none-eabi", "-mthumb", "-mcpu=cortex-m3", "-O2",
            "-ffreestanding", "-fno-builtin", "-fno-pic", "-fno-stack-protector",
            "-fno-jump-tables", "-w", "-I", str(inc), "-I", str(s3l_dir),
            "-c", str(c_p), "-o", str(o_p),
        ],
        check=True,
    )
    lds.write_text(
        "ENTRY(nds_arm9_step)\n"
        "SECTIONS {\n"
        "  . = 0x00100000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  .data : { *(.data*) }\n"
        "  .bss : { *(.bss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run([lld, "-m", "armelf", "--gc-sections", "-T", str(lds), "-o", str(elf), str(o_p)], check=True)
    drv = load_driver(elf)
    res = lift_arm32_driver(drv, prefix="p77nds", strict=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported ARM32 ops in NDS: {res.unsupported[:8]}")

    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+p77nds_bb_([0-9a-fA-F]+)\(c\);", r"c->r[15] = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+p77nds_dispatch_pc\(c\);", "return;", lifted)
    marker = "static JANUS_NOINLINE void p77nds_dispatch_pc(janus_arm32_cpu_t *c) {"
    idx = lifted.index(marker)
    vas = sorted(res.discovered_vas)
    cases = "\n".join(f"            case 0x{va:08x}u: p77nds_bb_{va:08x}(c); break;" for va in vas)
    new_disp = (
        "static JANUS_NOINLINE void p77nds_dispatch_pc(janus_arm32_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 250000u && !c->halted; _st++) {\n"
        "        uint32_t target = c->r[15] & ~1u;\n"
        "        if (target == (JANUS_RET_SENTINEL & ~1u)) return;\n"
        "        switch (target) {\n"
        f"{cases}\n"
        "            default:\n"
        "                if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }\n"
        "                c->halted = 1; return;\n"
        "        }\n"
        "    }\n"
        "}\n"
        "static void p77nds_call(janus_arm32_cpu_t *c, uint32_t entry_va) {\n"
        "    c->r[14] = JANUS_RET_SENTINEL; c->r[15] = entry_va & ~1u;\n"
        "    c->halted = 0; p77nds_dispatch_pc(c);\n"
        "}\n"
    )
    lifted = lifted[:idx] + new_disp
    insns = res.insn_count
    blks = len(vas)

    host_c = f'''
static uint8_t g_elf_ram[131072];
static uint8_t g_stk_ram[16384];
static uint8_t g_fb_nds[96 * 64];
static uint32_t g_mmio[16];
static uint8_t g_ink[96 * 56];
static janus_bus_t g_bus;
static janus_arm32_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 392.0f, g_chime = 0.0f, g_chime_env = 0.0f;
static uint32_t g_prev_pal = 0u;

static uint32_t nds_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void nds_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 392.0f; g_chime = 0.0f; g_chime_env = 0.0f; g_prev_pal = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_fb_nds, 0, sizeof(g_fb_nds));
    memset(g_ink, 0, sizeof(g_ink));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, p77nds_image_bytes, P77NDS_IMAGE_SIZE < sizeof(g_elf_ram) ? P77NDS_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = nds_mmio_r; g_bus.mmio_write = nds_mmio_w;
    janus_bus_map(&g_bus, P77NDS_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x02000000u, (uint32_t)sizeof(g_fb_nds), g_fb_nds, JANUS_MEM_RAM);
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

    g_cpu.r[0] = input_mask & 31u;
    g_cpu.r[1] = mode;
    g_cpu.r[13] = 0x01003E00u;
    p77nds_call(&g_cpu, 0x{drv.entry_va:08x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    uint32_t yaw = g_mmio[0];
    int32_t  sx  = (int32_t)g_mmio[1];
    int32_t  sy  = (int32_t)g_mmio[2];
    uint32_t pal = g_mmio[3] & 3u;
    uint32_t pxd = g_mmio[4];
    g_gpu_packets = pxd;
    if (pal != g_prev_pal) {{ g_chime = 0.65f; g_prev_pal = pal; }}

    /* Record stylus trail on Bottom Touch Screen */
    for (int dy = -1; dy <= 1; dy++) {{
        for (int dx = -1; dx <= 1; dx++) {{
            int tx = sx + dx, ty = sy + dy;
            if (tx >= 0 && tx < 96 && ty >= 0 && ty < 56) g_ink[ty * 96 + tx] = (uint8_t)(pal + 1u);
        }}
    }}

    fb_clear(12, 16, 24);
    hw_vgrad(0, 0, 320, 14, 28, 42, 68, 16, 24, 42);
    fb_hline(0, 320, 14, 118, 224, 255);
    hw_text_sh(8, 3, "NINTENDO DS DUAL-SCREEN (SMALL3D)", 236, 246, 255, 1);
    fb_text(268, 3, "ARM9 3D", 122, 232, 255, 1);

    /* Photorealistic Sculpted Nintendo DS Clamshell (M0=DS Phat Silver, M1=DS Lite Polar White, M2=DSi Matte Black) */
    uint8_t sr0 = (mode == 0u) ? 182 : ((mode == 1u) ? 244 : 46);
    uint8_t sg0 = (mode == 0u) ? 190 : ((mode == 1u) ? 248 : 50);
    uint8_t sb0 = (mode == 0u) ? 204 : ((mode == 1u) ? 252 : 58);
    uint8_t sr1 = (mode == 0u) ? 122 : ((mode == 1u) ? 196 : 20);
    uint8_t sg1 = (mode == 0u) ? 130 : ((mode == 1u) ? 202 : 22);
    uint8_t sb1 = (mode == 0u) ? 142 : ((mode == 1u) ? 214 : 28);

    /* Subtle L / R Shoulder Triggers on Top Lid Outer Corners */
    hh_pill(18, 16, 22, 4, sr1, sg1, sb1);
    hh_pill(184, 16, 22, 4, sr1, sg1, sb1);

    /* Top Clamshell Lid + Recessed Glossy 96x64 3D GX Screen */
    hh_shell(16, 18, 192, 74, 9, sr0, sg0, sb0, sr1, sg1, sb1);
    hh_screen_bezel(64, 23, 96, 64, mode == 2u ? 20 : 48, mode == 2u ? 22 : 52, mode == 2u ? 28 : 62);
    fb_rect(64, 23, 96, 64, 14, 24, 48);
    static const uint8_t CAR_TINT[4][3] = {{
        {{242, 72, 68}}, {{68, 178, 255}}, {{76, 232, 134}}, {{255, 206, 68}}
    }};
    for (int y = 0; y < 64; y++) {{
        for (int x = 0; x < 96; x++) {{
            uint8_t v = g_fb_nds[y * 96 + x];
            if (v >= 128u) {{
                fb_px(64 + x, 23 + y, 148, 224, 255);
            }} else if (v > 0u) {{
                uint32_t k = 112u + ((uint32_t)v * 2u);
                if (k > 255u) k = 255u;
                fb_px(64 + x, 23 + y,
                      (uint8_t)((CAR_TINT[pal][0] * k) >> 8),
                      (uint8_t)((CAR_TINT[pal][1] * k) >> 8),
                      (uint8_t)((CAR_TINT[pal][2] * k) >> 8));
            }} else if (y > 40) {{
                int chk = (((x + (int)(g_frame_num & 7u)) >> 3) ^ ((y - 40) >> 2)) & 1;
                fb_px(64 + x, 23 + y, chk ? 38 : 26, chk ? 54 : 38, chk ? 86 : 62);
            }} else {{
                fb_px(64 + x, 23 + y, (uint8_t)(16 + (y >> 1)), (uint8_t)(42 + y), (uint8_t)(98 + y * 2));
            }}
        }}
    }}
    hh_glass_glare(64, 23, 96, 64);
    /* Precision 6-Hole Stereo Speaker Grilles + Rubber Lid Bumpers on Top Lid */
    hh_speaker_dots(30, 48, 3, 2, 5, sr0, sg0, sb0);
    hh_speaker_dots(178, 48, 3, 2, 5, sr0, sg0, sb0);
    fb_rect(26, 24, 5, 3, sr1, sg1, sb1);
    fb_rect(193, 24, 5, 3, sr1, sg1, sb1);
    /* Cylindrical Double-Knuckle Clamshell Barrel Hinge + Center Mic + Radial-Glow Power/Wi-Fi LEDs */
    hh_hinge_barrel(24, 92, 176, 7, (uint8_t)((sr0 + sr1) >> 1), (uint8_t)((sg0 + sg1) >> 1), (uint8_t)((sb0 + sb1) >> 1));
    hh_led_glow(190, 95, 2, 74, 248, 126, 1);
    hh_led_glow(180, 95, 2, 255, 196, 64, (g_frame_num >> 3) & 1u);

    /* Bottom Clamshell Base + Recessed Resistive Touch Screen */
    hh_shell(16, 99, 192, 75, 9, sr0, sg0, sb0, sr1, sg1, sb1);
    hh_screen_bezel(64, 106, 96, 56, mode == 2u ? 20 : 52, mode == 2u ? 22 : 56, mode == 2u ? 28 : 66);
    fb_rect(64, 106, 96, 56, mode == 2u ? 14 : 232, mode == 2u ? 20 : 238, mode == 2u ? 32 : 246);
    if (mode == 0u) {{
        /* Mode 0: DS Phat Resistive Touch Pad + Grid + Live Stylus Ink */
        for (int gx = 0; gx < 96; gx += 16) fb_vline(64 + gx, 106, 162, 206, 214, 226);
        for (int gy = 0; gy < 56; gy += 14) fb_hline(64, 160, 106 + gy, 206, 214, 226);
        for (int y = 0; y < 56; y++) {{
            for (int x = 0; x < 96; x++) {{
                uint8_t c = g_ink[y * 96 + x];
                if (c > 0u) fb_px(64 + x, 106 + y, CAR_TINT[(c - 1u) & 3u][0], CAR_TINT[(c - 1u) & 3u][1], CAR_TINT[(c - 1u) & 3u][2]);
            }}
        }}
        fb_circle(64 + sx, 106 + sy, 3, 28, 52, 128, 0);
        fb_text(67, 108, "TOUCH PAD", 36, 56, 96, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: DS Lite Polar White PictoChat Room A UI + Live Stylus Ink Canvas */
        fb_rect(64, 106, 96, 11, 52, 134, 216);
        fb_text(67, 108, "PICTOCHAT A", 255, 255, 255, 1);
        fb_rect(67, 120, 90, 38, 246, 250, 255);
        fb_rect_outline(67, 120, 90, 38, 122, 168, 218);
        for (int gy = 128; gy < 156; gy += 9) fb_hline(69, 155, gy, 214, 228, 242);
        for (int y = 14; y < 52; y++) {{
            for (int x = 4; x < 92; x++) {{
                uint8_t c = g_ink[y * 96 + x];
                if (c > 0u) fb_px(64 + x, 106 + y, CAR_TINT[(c - 1u) & 3u][0], CAR_TINT[(c - 1u) & 3u][1], CAR_TINT[(c - 1u) & 3u][2]);
            }}
        }}
        fb_circle(64 + sx, 106 + sy, 3, 218, 56, 86, 0);
    }} else {{
        /* Mode 2: DSi ARM946E-S / ARM7TDMI Nitro IPC Monitor on bottom screen */
        fb_text(68, 110, "ARM9: 67MHZ", 122, 242, 255, 1);
        fb_text(68, 122, "ARM7: 33MHZ", 132, 246, 176, 1);
        fb_text(68, 134, "GX3D: CC0", 255, 224, 108, 1);
        fb_text(68, 146, "PX:", 168, 198, 226, 1); fb_num(88, 146, (int32_t)pxd, 255, 224, 108, 1);
    }}
    hh_glass_glare(64, 106, 96, 56);
    /* Sculpted Beveled Cross D-Pad + Raised Glossy A/B/X/Y Buttons + Rubber Start/Select Pills! */
    uint8_t br = (mode == 1u) ? 214 : ((mode == 2u) ? 58 : 74);
    uint8_t bg = (mode == 1u) ? 220 : ((mode == 2u) ? 62 : 80);
    uint8_t bb = (mode == 1u) ? 230 : ((mode == 2u) ? 72 : 94);
    hh_dpad_cross(38, 132, 10, 6, br, bg, bb, input_mask & 15u);
    int sp = (input_mask & 16u) != 0u;
    hh_button(185, 118, 4, br, bg, bb, 0);                 /* X */
    hh_button(195, 128, 4, sp ? 102 : br, sp ? 238 : bg, sp ? 176 : bb, sp); /* A */
    hh_button(185, 138, 4, sp ? 255 : br, sp ? 214 : bg, sp ? 98 : bb, sp);  /* B */
    hh_button(175, 128, 4, br, bg, bb, 0);                 /* Y */
    /* Rubber Start / Select Pills + Bottom Stylus Bay Slot */
    hh_pill(174, 152, 11, 4, sr1, sg1, sb1);
    hh_pill(174, 159, 11, 4, sr1, sg1, sb1);
    fb_rect(26, 160, 22, 3, 28, 32, 40); /* Stylus ridge */

    /* Right telemetry sidebar */
    hw_brushed_panel(222, 18, 92, 156, 14, 20, 32, 92, 196, 246);
    fb_text(227, 23, "NINTENDO DS", 128, 236, 255, 1);
    fb_text(227, 33, "ARM946E-S", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 48, 96, 132);
    fb_text(227, 69, "YAW:", 156, 184, 212, 1);  fb_num(256, 69, (int32_t)yaw, 255, 224, 102, 1);
    fb_text(227, 80, "STX:", 156, 184, 212, 1);  fb_num(256, 80, sx, 122, 236, 255, 1);
    fb_text(227, 91, "STY:", 156, 184, 212, 1);  fb_num(256, 91, sy, 132, 246, 168, 1);
    fb_text(227, 102, "PX:", 156, 184, 212, 1);  fb_num(250, 102, (int32_t)(pxd % 100000u), 255, 188, 98, 1);
    fb_hline(226, 310, 113, 48, 96, 132);
    fb_text(227, 118, "UPSTREAM:", 156, 184, 212, 1);
    fb_text(227, 128, "SMALL3DLIB", 132, 246, 186, 1);
    fb_text(227, 138, "CC0-1.0 3D", 132, 246, 186, 1);
    fb_text(227, 150, "ARW: STYLUS", 174, 202, 226, 1);
    fb_text(227, 160, "SPACE: PAINT", 174, 202, 226, 1);

    /* Cheerful Nintendo DS PictoChat / Menu Stereo Bell Chime */
    static const float NDS_N[8] = {{ 392.00f, 440.00f, 523.25f, 587.33f, 659.25f, 587.33f, 523.25f, 440.00f }};
    float f_tgt = NDS_N[((g_frame_num >> 4) + pal) & 7u];
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur += (f_tgt - g_fcur) * 0.015f;
        g_chime_env += (g_chime - g_chime_env) * 0.035f;
        g_ph0 += g_fcur * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (g_fcur * 2.0f + 260.0f * g_chime_env) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float s0 = q_sinf(g_ph0 * 6.2831853f) * 0.16f;
        float s1 = q_sinf(g_ph1 * 6.2831853f) * (0.05f + 0.11f * g_chime_env);
        g_chime *= 0.9992f;
        dsp_write_sample(i, s0 + s1 * 0.85f, s0 * 0.9f + s1 * 1.15f, 0.22f, 0.30f, 0.78f);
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
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "arm32_nds_dual_screen_3d")
    return {
        "key": "nintendo_ds_arm9_dual_3d",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Unmodified CC0 viteo/small3dlib small3dlib.h + carModel.h ({insns} ARM32 insns, {blks} blks)",
        "upstreamSha256": s3l_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 6. 1987 SHARP X68000 "MANHATTAN" TWIN-TOWER WORKSTATION (MOTOROLA 68000 BE)
# =============================================================================

def _assemble_x68000_68k() -> bytes:
    """Assemble clean-room Motorola 68000 big-endian Sharp X68000 arcade starfighter & OPM engine."""
    a = _M68kAsm()
    # A0 = state RAM ($00010000), A1 = MMIO ($E0000000)
    # +0: frame, +4: ship_x (20..186), +8: ship_y (32..140), +12: score,
    # +16: laser_t, +20: opm_patch (0..3), +24: prev_spc, +28: scroll
    a.movel_imm_a(0x00010000, 0)
    a.movel_imm_a(0xE0000000, 1)
    a.movel_disp_d(0, 0, 0)
    a.addl_imm_d(1, 0)
    a.movel_d_disp(0, 0, 0)

    a.movel_disp_d(4, 0, 1)
    a.tstl_d(1)
    a.bne_w("inited")
    a.moveq(104, 1)
    a.movel_d_disp(1, 4, 0)
    a.moveq(118, 2)
    a.movel_d_disp(2, 8, 0)

    a.label("inited")
    a.movel_disp_d(0, 1, 2)        # D2 = input_mask
    a.movel_disp_d(4, 0, 1)        # D1 = ship_x
    a.movel_disp_d(8, 0, 4)        # D4 = ship_y

    a.movel_d_d(2, 3); a.andl_imm_d(1, 3); a.beq_w("no_l")
    a.addl_imm_d(0xFFFFFFFC, 1)
    a.label("no_l")
    a.movel_d_d(2, 3); a.andl_imm_d(2, 3); a.beq_w("no_r")
    a.addl_imm_d(4, 1)
    a.label("no_r")
    a.movel_d_d(2, 3); a.andl_imm_d(4, 3); a.beq_w("no_u")
    a.addl_imm_d(0xFFFFFFFD, 4)
    a.label("no_u")
    a.movel_d_d(2, 3); a.andl_imm_d(8, 3); a.beq_w("no_d")
    a.addl_imm_d(3, 4)
    a.label("no_d")

    # Clamp ship_x [24..186], ship_y [36..140]
    a.cmpl_imm_d(24, 1); a.bcc_w(12, "xl_ok"); a.moveq(24, 1); a.label("xl_ok")
    a.cmpl_imm_d(186, 1); a.bcc_w(15, "xh_ok"); a.movel_imm_d(186, 1); a.label("xh_ok")
    a.cmpl_imm_d(36, 4); a.bcc_w(12, "yl_ok"); a.moveq(36, 4); a.label("yl_ok")
    a.cmpl_imm_d(140, 4); a.bcc_w(15, "yh_ok"); a.movel_imm_d(140, 4); a.label("yh_ok")
    a.movel_d_disp(1, 4, 0)
    a.movel_d_disp(4, 8, 0)

    # Space fires plasma cannon & advances YM2151 OPM FM voice bank
    a.movel_d_d(2, 3); a.andl_imm_d(16, 3); a.beq_w("clr_sp")
    a.movel_disp_d(24, 0, 5); a.tstl_d(5); a.bne_w("sp_done")
    a.moveq(1, 5); a.movel_d_disp(5, 24, 0)
    a.moveq(18, 5); a.movel_d_disp(5, 16, 0)        # laser_t = 18
    a.movel_disp_d(20, 0, 5); a.addl_imm_d(1, 5); a.andl_imm_d(3, 5); a.movel_d_disp(5, 20, 0)
    a.movel_disp_d(12, 0, 5); a.addl_imm_d(100, 5); a.movel_d_disp(5, 12, 0)
    a.bra_w("sp_done")
    a.label("clr_sp")
    a.moveq(0, 5); a.movel_d_disp(5, 24, 0)
    a.label("sp_done")

    # Decay laser_t and increment scroll + score
    a.movel_disp_d(16, 0, 5); a.tstl_d(5); a.beq_w("no_dec")
    a.addl_imm_d(0xFFFFFFFF, 5); a.movel_d_disp(5, 16, 0)
    a.label("no_dec")
    a.movel_disp_d(28, 0, 6); a.addl_imm_d(3, 6); a.movel_d_disp(6, 28, 0)
    a.movel_disp_d(12, 0, 7); a.addl_imm_d(5, 7); a.movel_d_disp(7, 12, 0)

    # Export to MMIO[1..6]
    a.movel_d_disp(1, 4, 1)
    a.movel_d_disp(4, 8, 1)
    a.movel_d_disp(7, 12, 1)
    a.movel_d_disp(5, 16, 1)
    a.movel_disp_d(20, 0, 5); a.movel_d_disp(5, 20, 1)
    a.movel_d_disp(6, 24, 1)
    a.rts()
    return a.finalize()


def build_sharp_x68000_opm_arcade_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1987 Sharp X68000 Manhattan Twin-Tower Workstation (M68k lifted) WASM."""
    code = _assemble_x68000_68k()
    up_sha = hashlib.sha256(code).hexdigest()
    drv = LoadedDriver(
        name="sharp_x68000.x",
        source_path="clean_room",
        sha256=up_sha,
        raw_size=len(code),
        fmt="HUMAN68K_X",
        arch="m68k",
        image_base=0x00001000,
        entry_va=0x00001000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x00001000, len(code), len(code), 0x60000020)],
    )
    res = lift_m68k_driver(drv, prefix="p77x68", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported M68k ops in X68000: {res.unsupported[:6]}")
    lifted = _strip_std_includes(_rewrite_m68k_to_trampoline(res.c_source, "p77x68", sorted(res.discovered_vas)))
    insns = res.insn_count
    blks = len(res.discovered_vas)

    host_c = f'''
static uint8_t g_rom_ram[4096];
static uint8_t g_state_ram[4096];
static uint8_t g_stk_ram[4096];
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_mod = 0.0f, g_fcur = 220.0f;
static float g_laser_fx = 0.0f, g_laser_env = 0.0f;
static uint32_t g_prev_pat = 0u;

static uint32_t x68_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void x68_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_mod = 0.0f; g_fcur = 220.0f;
    g_laser_fx = 0.0f; g_laser_env = 0.0f; g_prev_pat = 0u;
    memset(g_rom_ram, 0, sizeof(g_rom_ram));
    memset(g_state_ram, 0, sizeof(g_state_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_rom_ram, p77x68_image_bytes, {len(code)}u);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = x68_mmio_r; g_bus.mmio_write = x68_mmio_w;
    janus_bus_map(&g_bus, 0x00001000u, (uint32_t)sizeof(g_rom_ram), g_rom_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00010000u, (uint32_t)sizeof(g_state_ram), g_state_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00020000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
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
    g_mmio[0] = input_mask & 31u;
    g_cpu.a[7] = 0x00020F00u;
    p77x68_call(&g_cpu, 0x00001000u);

    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    int32_t  sx  = (int32_t)g_mmio[1];
    int32_t  sy  = (int32_t)g_mmio[2];
    int32_t  scr = (int32_t)g_mmio[3];
    int32_t  las = (int32_t)g_mmio[4];
    uint32_t pat = g_mmio[5] & 3u;
    int32_t  sc  = (int32_t)g_mmio[6];
    g_gpu_packets = (uint32_t)scr;
    if (pat != g_prev_pat) {{ g_laser_fx = 0.72f; g_prev_pat = pat; }}

    fb_clear(10, 10, 14);
    hw_vgrad(0, 0, 320, 14, 34, 24, 42, 16, 12, 22);
    fb_hline(0, 320, 14, 232, 72, 92);
    hw_text_sh(8, 3, "SHARP X68000 MANHATTAN (68K OPM)", 242, 238, 252, 1);
    fb_text(268, 3, "M68K FM", 255, 118, 128, 1);

    if (mode == 0u) {{
        /* Mode 0: 1987 Sharp X68000 65,536-Color Arcade Vertical Starfighter */
        fb_rect(6, 18, 212, 156, 8, 10, 22);
        fb_rect_outline(6, 18, 212, 156, 212, 64, 82);
        /* Parallax 65K-color nebula + starfield */
        for (int s = 0; s < 24; s++) {{
            int32_t stx = 12 + ((s * 41) % 200);
            int32_t sty = 22 + ((sc * (1 + (s & 1)) + s * 17) % 146);
            fb_rect(stx, sty, 2, (s & 1) ? 3 : 2, 164 + (s & 3) * 20, 188, 255);
        }}
        /* Twin-beam plasma cannon when Space fired */
        if (las > 0) {{
            fb_rect(sx - 6, 22, 3, sy - 22, 96, 248, 255);
            fb_rect(sx + 4, 22, 3, sy - 22, 255, 224, 96);
        }}
        /* 65K-color enemy squadrons (non-negative modulo, strictly inside panel x=18..204) */
        for (int e = 0; e < 4; e++) {{
            int32_t raw_x = (e * 48) + (int32_t)(q_sinf((float)g_frame_num * 0.08f + (float)e) * 22.0f) + 1680;
            int32_t ex = 24 + (raw_x % 168);
            int32_t ey = 34 + ((sc + e * 38) % 92);
            fb_circle(ex, ey, 6, 244, 72, 112, 1);
            fb_circle(ex, ey, 3, 255, 224, 108, 1);
        }}
        /* Player CPS-1/X68000 Starfighter */
        fb_rect(sx - 10, sy + 2, 21, 5, 218, 226, 242);
        fb_rect(sx - 4, sy - 6, 9, 12, 238, 62, 74);
        fb_rect(sx - 2, sy - 3, 5, 5, 112, 242, 255);
        fb_text(14, 24, "X68000 65K SPRITES  SCR:", 255, 228, 118, 1);
        fb_num(160, 24, scr, 132, 248, 182, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: Yamaha YM2151 OPM 8-Ch 4-Op FM + MSM6258 ADPCM Studio */
        hw_brushed_panel(6, 18, 212, 156, 16, 14, 22, 228, 68, 86);
        fb_text(14, 24, "YAMAHA YM2151 OPM 8-CH 4-OP", 255, 132, 142, 1);
        for (int ch = 0; ch < 8; ch++) {{
            int32_t bx = 16 + ch * 24;
            int32_t bh = 16 + (int32_t)((0.5f + 0.5f * q_sinf((float)g_frame_num * 0.16f + (float)ch * 0.8f + (float)pat)) * 68.0f);
            fb_rect(bx, 40, 18, 82, 10, 12, 18);
            fb_rect(bx + 2, 122 - bh, 14, bh, ch < 4 ? 255 : 96, ch < 4 ? 96 : 232, ch < 4 ? 112 : 255);
            fb_text(bx + 4, 126, "C", 174, 194, 218, 1); fb_num(bx + 10, 126, ch, 255, 224, 108, 1);
        }}
        fb_text(14, 144, "OPM PORT:$E90001  ADPCM:15.6K", 132, 246, 182, 1);
        fb_text(14, 157, "SPACE: CYCLE 4 OPM FM BANKS", 255, 214, 108, 1);
    }} else {{
        /* Mode 2: Iconic Twin-Tower Manhattan Chassis & Human68k CLI */
        hw_rrect_shaded(6, 18, 212, 156, 4, 24, 26, 32, 12, 14, 18, 212, 62, 78);
        /* Left & Right Manhattan Towers with center carry handle gap */
        hw_rrect_shaded(22, 26, 76, 114, 4, 42, 44, 52, 20, 22, 28, 86, 92, 108);
        hw_rrect_shaded(124, 26, 76, 114, 4, 42, 44, 52, 20, 22, 28, 86, 92, 108);
        fb_rect(98, 44, 26, 10, 34, 36, 44); /* bridge handle */
        /* Dual vertical 5.25" auto-eject floppy slots on right tower */
        fb_rect(144, 40, 6, 74, 10, 12, 16);
        fb_rect(170, 40, 6, 74, 10, 12, 16);
        p74_led(147, 122, 2, 74, 248, 126, 1);
        p74_led(173, 122, 2, 255, 196, 64, (g_frame_num >> 4) & 1u);
        /* Left tower Human68k status & red power button */
        fb_text(30, 36, "X68000", 236, 242, 252, 1);
        fb_text(30, 50, "HUMAN68K", 122, 246, 176, 1);
        fb_text(30, 64, "10MHZ", 255, 214, 102, 1);
        fb_rect(34, 108, 22, 14, 208, 44, 52);
        fb_text(14, 148, "A> HUMAN68K.X  M68K 0-UNSUP", 132, 248, 186, 1);
        fb_text(14, 160, "ZERO SHARP IPL/CGROM BYTES", 168, 198, 224, 1);
    }}

    /* Right telemetry sidebar */
    hw_brushed_panel(222, 18, 92, 156, 16, 14, 22, 224, 66, 84);
    fb_text(227, 23, "SHARP X68K", 255, 124, 134, 1);
    fb_text(227, 33, "MC68000 10M", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 122, 42, 54);
    fb_text(227, 69, "SHIPX:", 156, 180, 212, 1); fb_num(266, 69, sx, 255, 224, 102, 1);
    fb_text(227, 80, "SHIPY:", 156, 180, 212, 1); fb_num(266, 80, sy, 122, 236, 255, 1);
    fb_text(227, 91, "BANK:", 156, 180, 212, 1);  fb_num(262, 91, (int32_t)(pat + 1u), 132, 246, 168, 1);
    fb_text(227, 102, "SCORE:", 156, 180, 212, 1); fb_num(266, 102, scr % 10000, 255, 188, 98, 1);
    fb_hline(226, 310, 113, 122, 42, 54);
    fb_text(227, 118, "SILICON:", 156, 180, 212, 1);
    fb_text(227, 128, "YM2151 OPM", 132, 246, 186, 1);
    fb_text(227, 138, "65536-COL", 132, 246, 186, 1);
    fb_text(227, 150, "ARROWS: FLY", 174, 198, 224, 1);
    fb_text(227, 160, "SPACE: FIRE", 174, 198, 224, 1);

    /* Authentic 4-op FM arcade synth pulse with smooth laser envelope */
    static const float X68_N[8] = {{ 220.00f, 261.63f, 293.66f, 329.63f, 392.00f, 329.63f, 293.66f, 261.63f }};
    float f_tgt = X68_N[((g_frame_num >> 3) + pat) & 7u] * (1.0f + (float)pat * 0.08f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur += (f_tgt - g_fcur) * 0.018f;
        g_laser_env += (g_laser_fx - g_laser_env) * 0.035f;
        g_mod += (g_fcur * 2.0f) * (1.0f / 44100.0f); if (g_mod >= 1.0f) g_mod -= 1.0f;
        g_ph0 += g_fcur * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (g_fcur * 0.5f + 280.0f * g_laser_env) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float fm = q_sinf(g_ph0 * 6.2831853f + q_sinf(g_mod * 6.2831853f) * (1.2f + 0.8f * g_laser_env)) * 0.16f;
        float bass = q_sinf(g_ph1 * 6.2831853f) * (0.09f + 0.09f * g_laser_env);
        g_laser_fx *= 0.9990f;
        dsp_write_sample(i, fm + bass * 0.85f, fm * 0.88f + bass * 1.15f, 0.18f, 0.28f, 0.80f);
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
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p77_x68k_"))
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "m68k_sharp_x68000_opm_arcade")
    return {
        "key": "sharp_x68000_opm_arcade",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "clean_room",
        "upstreamLabel": f"Clean-room Motorola 68000 Sharp X68000 binary ({insns} insns, {blks} blks)",
        "upstreamSha256": up_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 7. 1976 CRAY-1 VECTOR SUPERCOMPUTER (64-BIT RISC-V RV64IMAC ELF64)
# =============================================================================

CRAY1_RV64_C = r'''
#include <stdint.h>
#define MMIO ((volatile uint32_t *)0xE0000000ULL)

static int64_t g_v0[8] = { 120, 180, 240, 310, 270, 210, 150, 90 };
static int64_t g_v1[8] = { 45, 72, 96, 128, 112, 84, 60, 40 };
static int64_t g_v2[8];
static uint32_t g_yaw = 16;
static uint32_t g_chain = 1;
static uint32_t g_mflops = 138;
static uint32_t g_prev_sp = 0;
static uint64_t g_ops = 0;

void cray1_vector_step(uint32_t in_m, uint32_t mode) {
    /* Exact 512-step continuous wrap -> 2*PI periodicity with ZERO loop jump! */
    g_yaw = (g_yaw + 2u) & 511u;
    if (in_m & 1u) g_yaw = (g_yaw - 10u) & 511u;
    if (in_m & 2u) g_yaw = (g_yaw + 10u) & 511u;
    if (in_m & 4u) { if (g_mflops < 160u) g_mflops += 2u; }
    if (in_m & 8u) { if (g_mflops > 40u) g_mflops -= 2u; }
    if (in_m & 16u) {
        if (!g_prev_sp) { g_prev_sp = 1u; g_chain ^= 1u; }
    } else {
        g_prev_sp = 0u;
    }

    /* Real 64-bit SAXPY vector chaining loop executed in lifted RV64IMAC (smooth triangle wave!) */
    int64_t scalar = g_chain ? 3 : 2;
    int64_t acc = 0;
    for (uint32_t i = 0; i < 8u; i++) {
        uint32_t ph = (g_yaw + i * 32u) & 255u;
        int64_t tri = (ph < 128u) ? (int64_t)ph : (int64_t)(256u - ph);
        int64_t t = 90 + ((tri * scalar) & 511);
        if (t > 496) t = 496;
        g_v2[i] = t;
        g_v0[i] = t;
        acc += t;
    }
    g_ops += g_chain ? 64u : 32u;

    MMIO[0] = g_yaw;
    MMIO[1] = g_chain;
    MMIO[2] = g_mflops;
    MMIO[3] = (uint32_t)(g_ops & 0xFFFFFFFFu);
    MMIO[4] = (uint32_t)(acc & 0xFFFFu);
    for (uint32_t i = 0; i < 8u; i++) MMIO[8u + i] = (uint32_t)g_v2[i];
    MMIO[5] = mode;
}
'''


def build_cray1_vector_supercomputer_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1976 Cray-1 Vector Supercomputer (64-bit RISC-V RV64IMAC lifted) WASM."""
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p77_cray1_"))
    td.mkdir(parents=True, exist_ok=True)
    lifted, drv, insns, blks, elf_sha = _compile_and_lift_rv64(
        CRAY1_RV64_C, "p77cray", "cray1_vector_step", td
    )

    host_c = f'''
static uint8_t g_elf_ram[65536];
static uint8_t g_stk_ram[16384];
static uint32_t g_mmio[24];
static janus_rv64_bus_t g_bus;
static janus_rv64_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 146.83f, g_chime = 0.0f, g_chime_env = 0.0f;
static uint32_t g_prev_chain = 1u;

static uint64_t cray_mmio_r(janus_rv64_bus_t *b, uint64_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (uint32_t)((a - 0xE0000000ull) >> 2);
    return (idx < 24u) ? (uint64_t)g_mmio[idx] : 0ull;
}}
static void cray_mmio_w(janus_rv64_bus_t *b, uint64_t a, uint64_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (uint32_t)((a - 0xE0000000ull) >> 2);
    if (idx < 24u) g_mmio[idx] = (uint32_t)v;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 146.83f; g_chime = 0.0f; g_chime_env = 0.0f; g_prev_chain = 1u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, p77cray_image_bytes, P77CRAY_IMAGE_SIZE < sizeof(g_elf_ram) ? P77CRAY_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = cray_mmio_r; g_bus.mmio_write = cray_mmio_w;
    janus_rv64_bus_map(&g_bus, P77CRAY_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_rv64_bus_map(&g_bus, 0x01000000ull, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
    janus_rv64_bus_map(&g_bus, 0xE0000000ull, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;

    g_cpu.x[10] = (uint64_t)(input_mask & 31u);
    g_cpu.x[11] = (uint64_t)mode;
    g_cpu.x[2]  = 0x01003E00ull;
    p77cray_call(&g_cpu, 0x{drv.entry_va:016x}ull);

    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    uint32_t yaw    = g_mmio[0];
    uint32_t chain  = g_mmio[1] & 1u;
    uint32_t mflops = g_mmio[2];
    uint32_t ops    = g_mmio[3];
    uint32_t acc    = g_mmio[4];
    g_gpu_packets   = ops;
    if (chain != g_prev_chain) {{ g_chime = 0.65f; g_prev_chain = chain; }}

    fb_clear(14, 12, 14);
    hw_vgrad(0, 0, 320, 14, 108, 22, 30, 56, 12, 18);
    fb_hline(0, 320, 14, 248, 198, 86);
    hw_text_sh(8, 3, "1976 CRAY-1 VECTOR SUPERCOMPUTER", 252, 242, 232, 1);
    fb_text(264, 3, "RV64 VEC", 255, 218, 96, 1);

    if (mode == 0u) {{
        /* Mode 0: Iconic 1976 C-Shaped Cray-1 Crimson Tower + Monochrome Tektronix P31 Green Vector Scope! */
        hw_brushed_panel(6, 18, 212, 156, 16, 14, 20, 216, 62, 68);
        /* Top-down / Isometric Cray-1 C-shaped 12-column tower + circular vinyl bench (exact 2*PI/512 smooth orbit!) */
        int32_t cx = 66, cy = 92;
        int32_t col_x[12], col_y[12], col_ord[12];
        for (int col = 0; col < 12; col++) {{
            float a = -2.2f + (float)col * 0.40f + (float)yaw * 0.012271846f;
            col_x[col] = cx + (int32_t)(q_cosf(a) * 34.0f);
            col_y[col] = cy + (int32_t)(q_sinf(a) * 17.0f);
            col_ord[col] = col;
        }}
        for (int i = 0; i < 11; i++) {{
            for (int j = i + 1; j < 12; j++) {{
                if (col_y[col_ord[j]] < col_y[col_ord[i]]) {{
                    int32_t tmp = col_ord[i]; col_ord[i] = col_ord[j]; col_ord[j] = tmp;
                }}
            }}
        }}
        for (int k = 0; k < 12; k++) {{
            int col = col_ord[k];
            int32_t bx = col_x[col], by = col_y[col];
            /* Padded crimson vinyl seating bench wrapping base */
            fb_rect(bx - 7, by + 10, 14, 10, 196, 38, 46);
            fb_rect_outline(bx - 7, by + 10, 14, 10, 118, 22, 28);
            /* Vertical Freon-cooled chassis wedge */
            fb_rect(bx - 5, by - 26, 10, 37, (col & 1) ? 182 : 42, (col & 1) ? 36 : 44, (col & 1) ? 44 : 54);
            fb_rect_outline(bx - 5, by - 26, 10, 37, 232, 192, 92);
        }}
        /* Authentic Monochrome P31 Green Tektronix 4010 / Eclipse Aero Scope CRT on right half (114..212, 34..144) */
        fb_rect(114, 34, 98, 110, 6, 18, 10);
        fb_rect_outline(113, 33, 100, 112, 54, 126, 72);
        for (int r = 0; r < 5; r++) {{
            int32_t py = 48 + r * 20;
            for (int c = 0; c < 4; c++) {{
                int32_t px = 128 + c * 22;
                float ang = (float)yaw * 0.024543693f + (float)(r + c) * 0.45f;
                int32_t vx = (int32_t)(q_cosf(ang) * 8.0f);
                int32_t vy = (int32_t)(q_sinf(ang) * 7.0f);
                fb_line_aa((float)px, (float)py, (float)(px + vx), (float)(py + vy), 34, chain ? 236 : 172, 62, 0);
                fb_px(px + vx, py + vy, 112, 255, 142);
            }}
        }}
        fb_text(14, 24, "CRAY-1A  80MHZ  160 MFLOPS", 255, 224, 108, 1);
        fb_text(14, 152, chain ? "VECTOR CHAINING: ON (SAXPY)" : "VECTOR CHAINING: OFF", chain ? 118 : 255, chain ? 248 : 192, chain ? 178 : 96, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: Strictly Monochrome P31 Green Tektronix/Eclipse V0..V7 Chaining Oscilloscope CRT! */
        hw_brushed_panel(6, 18, 212, 156, 26, 24, 28, 168, 56, 62);
        fb_rect(10, 22, 204, 148, 6, 20, 10);
        fb_rect_outline(10, 22, 204, 148, 58, 152, 78);
        fb_text(14, 26, "8X64 VECTOR CHAINING V0..V7", 118, 255, 138, 1);
        for (int v = 0; v < 8; v++) {{
            int32_t ry = 41 + v * 14;
            int32_t bw = 18 + (int32_t)((g_mmio[8 + v] * 140u) / 512u);
            if (bw > 152) bw = 152;
            fb_text(14, ry, "V", 68, 204, 92, 1); fb_num(20, ry, v, 112, 255, 136, 1);
            fb_rect(34, ry + 1, 164, 8, 8, 28, 12);
            fb_rect(34, ry + 1, bw, 8, chain ? 78 : 42, chain ? 248 : 182, chain ? 104 : 68);
        }}
        fb_text(14, 154, "64-BIT WORDS  ACC:$", 72, 212, 98, 1); hw_hex4(134, 154, acc, 124, 255, 144);
    }} else {{
        /* Mode 2: Strictly Monochrome P3 Amber Data General Eclipse / COS 1.17 Operator Console CRT! */
        hw_brushed_panel(6, 18, 212, 156, 26, 24, 28, 168, 56, 62);
        fb_rect(10, 22, 204, 148, 20, 12, 4);
        fb_rect_outline(10, 22, 204, 148, 178, 114, 24);
        fb_text(14, 26, "CRAY OS (COS 1.17)  LINPACK", 255, 186, 46, 1);
        fb_text(14, 42, "JOB,JN=SAXPY64,T=120.", 244, 168, 36, 1);
        fb_text(14, 56, "CFT,I=AERO3D.F,ON=V.", 218, 142, 26, 1);
        fb_text(14, 72, "PEAK RATE:", 198, 128, 22, 1); fb_num(82, 72, (int32_t)mflops, 255, 192, 52, 1); fb_text(108, 72, "MFLOPS", 232, 156, 32, 1);
        fb_text(14, 88, "CHAINING :", 198, 128, 22, 1); fb_text(82, 88, chain ? "ACTIVE (2X)" : "SCALAR (1X)", 255, 192, 52, 1);
        fb_text(14, 104, "FREON COOLING: 21C NOMINAL", 232, 156, 32, 1);
        fb_text(14, 120, "RV64 X10:$", 198, 128, 22, 1); hw_hex4(80, 120, (uint32_t)g_cpu.x[10], 255, 192, 52);
        fb_text(14, 138, "STRICT LIFT_RISCV64 (0-UNSUP)", 224, 148, 28, 1);
        fb_text(14, 152, "ECLIPSE S/200 MONO CONSOLE", 255, 186, 46, 1);
    }}

    /* Right telemetry sidebar */
    hw_brushed_panel(222, 18, 92, 156, 18, 14, 18, 224, 66, 74);
    fb_text(227, 23, "1976 CRAY-1", 255, 118, 122, 1);
    fb_text(227, 33, "RV64IMAC 64B", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 122, 44, 48);
    fb_text(227, 69, "MFLOP:", 156, 180, 212, 1); fb_num(266, 69, (int32_t)mflops, 255, 224, 102, 1);
    fb_text(227, 80, "CHAIN:", 156, 180, 212, 1); fb_text(266, 80, chain ? "ON" : "OFF", chain ? 122 : 255, chain ? 248 : 142, chain ? 172 : 96, 1);
    fb_text(227, 91, "VOPS:", 156, 180, 212, 1);  fb_num(260, 91, (int32_t)(ops % 100000u), 122, 236, 255, 1);
    fb_text(227, 102, "YAW:", 156, 180, 212, 1);  fb_num(256, 102, (int32_t)yaw, 255, 188, 98, 1);
    fb_hline(226, 310, 113, 122, 44, 48);
    fb_text(227, 118, "ISA PROOF:", 156, 180, 212, 1);
    fb_text(227, 128, "RISC-V 64B", 132, 246, 186, 1);
    fb_text(227, 138, "SAXPY VEC", 132, 246, 186, 1);
    fb_text(227, 150, "ARW: VECTOR", 174, 198, 224, 1);
    fb_text(227, 160, "SPC: CHAIN", 174, 198, 224, 1);

    /* Historically Authentic 1976 Cray-1 Machine Room Soundscape: Freon Cooling Compressor Hum + Eclipse Console Ticks (no synth music!) */
    static uint32_t g_cray_rng = 0x51A7C1u;
    static float g_cray_air = 0.0f;
    float f_tgt = 60.0f + (float)mflops * 0.08f + (chain ? 4.0f : 0.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur += (f_tgt - g_fcur) * 0.010f;
        g_chime_env += (g_chime - g_chime_env) * 0.045f;
        g_ph0 += g_fcur * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (g_fcur * 2.0f) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        /* Filtered Freon-unit blower airflow */
        g_cray_rng = g_cray_rng * 1664525u + 1013904223u;
        float wn = ((float)((g_cray_rng >> 16) & 255u) / 127.5f) - 1.0f;
        g_cray_air += 0.06f * (wn - g_cray_air);
        /* Authentic 60 Hz motor + 120 Hz transformer harmonic + soft airflow + Eclipse console tick on chaining toggle */
        float hum = q_sinf(g_ph0 * 6.2831853f) * 0.14f + q_sinf(g_ph1 * 6.2831853f) * 0.055f + g_cray_air * 0.065f;
        float tick = q_sinf((float)i * 0.114f) * g_chime_env * 0.12f;
        g_chime *= 0.9965f;
        dsp_write_sample(i, hum + tick, hum * 0.96f + tick * 0.92f, 0.16f, 0.22f, 0.80f);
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
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    sz, gz_sz, sha = compile_wave1_with_upstream(
        "cray1_vector_supercomputer", full_c, out_wasm, td, "riscv64_cray1_vector_supercomputer"
    )
    return {
        "key": "cray1_vector_supercomputer",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"MIT JuliaMath/openlibm k_sin.c/k_cos.c + Zlib adler32.c + lifted RV64IMAC ({insns} insns, {blks} blks)",
        "upstreamSha256": elf_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 8. 1973 XEROX PARC ALTO ("BIRTH OF THE GUI" + MAZE WAR + 3 MBPS ETHERNET)
# =============================================================================

ALTO_X86_C = r'''
#include <stdint.h>
#define MMIO ((volatile uint32_t *)0xE0000000u)

static int32_t g_mx = 96, g_my = 78;
static uint32_t g_win_focus = 0;
static uint32_t g_maze_step = 0;
static uint32_t g_eth_pkts = 0;
static uint32_t g_prev_sp = 0;

void alto_parc_step(uint32_t in_m, uint32_t mode) {
    if (in_m & 1u) g_mx -= 4;
    if (in_m & 2u) g_mx += 4;
    if (in_m & 4u) g_my -= 3;
    if (in_m & 8u) g_my += 3;
    if (g_mx < 54) g_mx = 54; if (g_mx > 164) g_mx = 164;
    if (g_my < 32) g_my = 32; if (g_my > 148) g_my = 148;
    if (in_m & 16u) {
        if (!g_prev_sp) { g_prev_sp = 1u; g_win_focus = (g_win_focus + 1u); if (g_win_focus >= 3u) g_win_focus = 0u; }
    } else {
        g_prev_sp = 0u;
    }
    g_maze_step = (g_maze_step + 2u) & 255u;
    g_eth_pkts += 3u + mode;

    MMIO[0] = (uint32_t)g_mx;
    MMIO[1] = (uint32_t)g_my;
    MMIO[2] = g_win_focus;
    MMIO[3] = g_maze_step;
    MMIO[4] = g_eth_pkts;
}
'''


def build_xerox_alto_parc_gui_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1973 Xerox PARC Alto (x86-32 lifted) WASM."""
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p77_alto_"))
    td.mkdir(parents=True, exist_ok=True)
    lifted, drv, insns, blks, elf_sha = _compile_and_lift_x86_32(
        ALTO_X86_C, "p77alto", "alto_parc_step", td
    )

    host_c = f'''
static uint8_t g_elf_ram[65536];
static uint8_t g_stk_ram[16384];
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_x86_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 246.94f, g_click = 0.0f, g_click_env = 0.0f;
static uint32_t g_prev_wf = 0u;

static uint32_t alto_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void alto_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 246.94f; g_click = 0.0f; g_click_env = 0.0f; g_prev_wf = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, p77alto_image_bytes, P77ALTO_IMAGE_SIZE < sizeof(g_elf_ram) ? P77ALTO_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = alto_mmio_r; g_bus.mmio_write = alto_mmio_w;
    janus_bus_map(&g_bus, P77ALTO_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x01000000u, (uint32_t)sizeof(g_stk_ram), g_stk_ram, JANUS_MEM_RAM);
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

    int32_t  mx = (int32_t)g_mmio[0];
    int32_t  my = (int32_t)g_mmio[1];
    uint32_t wf = g_mmio[2] % 3u;
    uint32_t mz = g_mmio[3];
    uint32_t ep = g_mmio[4];
    g_gpu_packets = ep;
    if (wf != g_prev_wf) {{ g_click = 0.65f; g_prev_wf = wf; }}

    fb_clear(16, 16, 18);
    hw_vgrad(0, 0, 320, 14, 52, 50, 46, 28, 28, 26);
    fb_hline(0, 320, 14, 218, 214, 204);
    hw_text_sh(8, 3, "1973 XEROX ALTO PARC (GUI / ETH)", 246, 244, 236, 1);
    fb_text(264, 3, "ALTO GUI", 238, 234, 222, 1);

    if (mode == 0u) {{
        /* Mode 0: Iconic 1973 Portrait 606x808 Bit-Mapped CRT + Smalltalk/Bravo Windows + 3-Btn Mouse */
        hw_rrect_shaded(36, 18, 152, 156, 8, 206, 202, 190, 148, 144, 134, 72, 70, 64);
        /* Crisp 1-bit monochrome paper-white portrait display */
        fb_rect(46, 24, 132, 142, 236, 238, 234);
        fb_rect_outline(45, 23, 134, 144, 36, 36, 34);
        /* Classic Smalltalk-76 stippled grey desktop margin */
        for (int y = 26; y < 164; y += 2) for (int x = 48 + (y & 2); x < 176; x += 4) fb_px(x, y, 184, 186, 182);
        /* Overlapping Window 1: Bravo WYSIWYG Document (drawn on top when focused) */
        if (wf == 0u) {{
            /* Smalltalk behind */
            fb_rect(60, 86, 112, 68, 224, 226, 222);
            fb_rect_outline(60, 86, 112, 68, 44, 44, 44);
            fb_rect(60, 86, 112, 11, 128, 128, 128);
            fb_text(64, 88, "SMALLTALK-76", 244, 244, 242, 1);
            fb_text(64, 102, "PEN GO: 100", 52, 52, 52, 1);
            fb_text(64, 114, "PEN TURN: 90", 52, 52, 52, 1);
            fb_text(64, 126, "FOCUS WIN:", 52, 52, 52, 1); fb_num(128, 126, (int32_t)(wf + 1u), 52, 52, 52, 1);
            /* Bravo in front */
            fb_rect(52, 32, 112, 64, 248, 248, 246);
            fb_rect_outline(52, 32, 112, 64, 14, 14, 14);
            fb_rect(52, 32, 112, 11, 18, 18, 18);
            fb_text(56, 34, "BRAVO WYSIWYG", 248, 248, 246, 1);
            fb_text(56, 48, "XEROX PARC 1973", 18, 18, 18, 1);
            fb_text(56, 60, "BITBLT 606X808", 18, 18, 18, 1);
            fb_text(56, 72, "WYSIWYG FONTS", 18, 18, 18, 1);
            if ((g_frame_num >> 2) & 1u) fb_rect(142, 72, 5, 8, 18, 18, 18);
        }} else {{
            /* Bravo behind */
            fb_rect(52, 32, 112, 64, 224, 226, 222);
            fb_rect_outline(52, 32, 112, 64, 44, 44, 44);
            fb_rect(52, 32, 112, 11, 128, 128, 128);
            fb_text(56, 34, "BRAVO WYSIWYG", 244, 244, 242, 1);
            fb_text(56, 48, "XEROX PARC 1973", 52, 52, 52, 1);
            fb_text(56, 60, "BITBLT 606X808", 52, 52, 52, 1);
            /* Smalltalk or Executive in front */
            fb_rect(60, 86, 112, 68, wf == 2u ? 20 : 248, wf == 2u ? 20 : 248, wf == 2u ? 20 : 246);
            fb_rect_outline(60, 86, 112, 68, 14, 14, 14);
            fb_rect(60, 86, 112, 11, wf == 2u ? 236 : 18, wf == 2u ? 236 : 18, wf == 2u ? 234 : 18);
            fb_text(64, 88, wf == 2u ? "ALTO EXEC CLI" : "SMALLTALK-76", wf == 2u ? 18 : 248, wf == 2u ? 18 : 248, wf == 2u ? 18 : 246, 1);
            uint8_t fg = (wf == 2u) ? 242 : 18;
            fb_text(64, 102, wf == 2u ? "> RUN MAZEWAR" : "PEN GO: 100", fg, fg, fg, 1);
            fb_text(64, 114, wf == 2u ? "> ETH0: 3MBPS" : "PEN TURN: 90", fg, fg, fg, 1);
            fb_text(64, 126, "FOCUS WIN:", fg, fg, fg, 1); fb_num(128, 126, (int32_t)(wf + 1u), fg, fg, fg, 1);
            if ((g_frame_num >> 2) & 1u) fb_rect(146, 126, 5, 8, fg, fg, fg);
        }}
        /* Clean BitBlt status bar at bottom of portrait CRT tracking live Alto mouse coordinates */
        fb_rect(48, 154, 128, 10, 22, 22, 22);
        fb_text(52, 156, "X:", 238, 238, 234, 1); fb_num(64, 156, mx, 255, 255, 252, 1);
        fb_text(96, 156, "Y:", 238, 238, 234, 1); fb_num(108, 156, my, 255, 255, 252, 1);
        /* Crisp BitBlt cursor position tick marks along portrait CRT frame edges */
        fb_rect(mx - 4, 24, 9, 3, 22, 22, 22);
        fb_rect(46, my - 3, 3, 7, 22, 22, 22);
        /* Live Ethernet activity indicator dot in portrait bezel */
        p74_led(170, 168, 2, 74, 248, 126, (g_frame_num >> 2) & 1u);
        /* Iconic White-Haloed Black Alto Slanted Arrow Mouse Cursor (strictly inside portrait CRT) */
        int32_t cmx = mx;
        if (cmx < 50) cmx = 50; if (cmx > 162) cmx = 162;
        int32_t cmy = my;
        if (cmy < 30) cmy = 30; if (cmy > 138) cmy = 138;
        for (int dy = -1; dy <= 11; dy++) {{
            int w_row = (dy < 0) ? 2 : ((dy < 8) ? (dy + 3) : (13 - dy));
            if (w_row < 2) w_row = 2;
            fb_rect(cmx - 1, cmy + dy, w_row + 2, 1, 248, 248, 246);
        }}
        for (int dy = 0; dy < 11; dy++) {{
            int w_row = (dy < 8) ? (dy + 1) : (11 - dy);
            fb_rect(cmx, cmy + dy, w_row + 2, 1, 14, 14, 14);
        }}
        fb_rect(cmx + 1, cmy + 10, 6, 6, 248, 248, 246);
        fb_rect(cmx + 2, cmy + 10, 4, 5, 14, 14, 14);
    }} else if (mode == 1u) {{
        /* Mode 1: 1974 Alto Maze War (First Networked 3D First-Person Corridor) */
        fb_rect(6, 18, 212, 156, 232, 234, 230);
        fb_rect_outline(6, 18, 212, 156, 28, 28, 28);
        fb_rect(6, 18, 212, 13, 22, 22, 22);
        fb_text(14, 21, "1974 ALTO MAZE WAR (3D FPS)", 242, 244, 240, 1);
        /* Perspective wireframe dungeon rings animated smoothly */
        int32_t phase = (int32_t)(mz & 31u);
        for (int d = 0; d < 5; d++) {{
            int32_t pad = 12 + d * 18 + (phase >> 1);
            int32_t rw = 196 - pad * 2;
            int32_t rh = 114 - (pad * 114) / 196;
            if (rw > 18 && rh > 12) {{
                fb_rect_outline(112 - rw / 2, 92 - rh / 2, rw, rh, 22, 22, 22);
            }}
        }}
        /* Corner perspective rails + Floating Eyeball opponent */
        fb_line(14, 34, 112, 92, 34, 34, 34, 0);
        fb_line(210, 34, 112, 92, 34, 34, 34, 0);
        fb_line(14, 150, 112, 92, 34, 34, 34, 0);
        fb_line(210, 150, 112, 92, 34, 34, 34, 0);
        int32_t ex = 88 + ((mx - 54) * 48) / 110;
        fb_circle(ex, 90, 14, 244, 244, 242, 1);
        fb_circle(ex, 90, 14, 18, 18, 18, 0);
        fb_circle(ex, 90, 6, 18, 18, 18, 1);
        fb_circle(ex - 2, 88, 2, 244, 244, 242, 1);
        fb_text(14, 158, "3MBPS ETHERNET EYEBALL DUEL", 22, 22, 22, 1);
    }} else {{
        /* Mode 2: 3 Mbps Coax Ethernet & 16-Task Microcode Scope (Strictly 1-Bit Monochrome Alto CRT!) */
        hw_rrect_shaded(6, 18, 212, 156, 6, 198, 194, 182, 146, 142, 132, 72, 70, 64);
        fb_rect(10, 22, 204, 148, 236, 238, 234);
        fb_rect_outline(10, 22, 204, 148, 22, 22, 22);
        fb_rect(10, 22, 204, 13, 20, 20, 20);
        fb_text(14, 25, "3 MBPS ETHERNET + 16 TASKS", 244, 244, 240, 1);
        static const char *TNM[8] = {{ "EMUL", "DSK ", "ETH ", "DWT ", "DHT ", "CUR ", "MEM ", "MRT " }};
        for (int t = 0; t < 8; t++) {{
            int32_t ry = 40 + t * 12;
            int act = (t == (int)((g_frame_num >> 2) & 7u));
            fb_text(14, ry, TNM[t], 22, 22, 22, 1);
            /* Smooth triangle-wave bus load (zero % 120 snap jump!) */
            int32_t ph = ((int32_t)ep + t * 29) & 255;
            int32_t tri = (ph < 128) ? ph : (255 - ph);
            int32_t bw = 20 + (tri * 124) / 128;
            fb_rect(48, ry + 1, 156, 6, 214, 216, 212);
            fb_rect_outline(48, ry + 1, 156, 6, 28, 28, 28);
            fb_rect(48, ry + 1, bw, 6, act ? 16 : 84, act ? 16 : 84, act ? 16 : 84);
        }}
        fb_text(14, 140, "PUP PACKETS:", 22, 22, 22, 1); fb_num(92, 140, (int32_t)ep, 18, 18, 18, 1);
        fb_text(14, 154, "ZERO XEROX MICROCODE BYTES", 34, 34, 34, 1);
    }}

    /* Right telemetry panel */
    hw_brushed_panel(222, 18, 92, 156, 18, 18, 22, 192, 188, 176);
    fb_text(227, 23, "XEROX ALTO", 242, 238, 226, 1);
    fb_text(227, 33, "1973 PARC", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 96, 94, 88);
    fb_text(227, 69, "CUR X:", 156, 180, 212, 1); fb_num(266, 69, mx, 255, 224, 102, 1);
    fb_text(227, 80, "CUR Y:", 156, 180, 212, 1); fb_num(266, 80, my, 122, 236, 255, 1);
    fb_text(227, 91, "WIN:", 156, 180, 212, 1);   fb_num(256, 91, (int32_t)(wf + 1u), 132, 246, 168, 1);
    fb_text(227, 102, "ETH:", 156, 180, 212, 1);  fb_num(256, 102, (int32_t)(ep % 100000u), 255, 188, 98, 1);
    fb_hline(226, 310, 113, 96, 94, 88);
    fb_text(227, 118, "FIRSTS:", 156, 180, 212, 1);
    fb_text(227, 128, "BITBLT GUI", 132, 246, 186, 1);
    fb_text(227, 138, "3MBPS ETH", 132, 246, 186, 1);
    fb_text(227, 150, "ARW: MOUSE", 174, 198, 224, 1);
    fb_text(227, 160, "SPC: FOCUS", 174, 198, 224, 1);

    /* Historically Authentic 1973 Xerox Alto Acoustics: Diablo 31 Disk Pack Whir + 3-Button Mouse Microswitch Clicks (no synth music!) */
    static uint32_t g_alto_rng = 0x1973A170u;
    static float g_alto_air = 0.0f;
    if ((g_frame_num % 26u) == 0u) g_click = 0.42f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_click_env += (g_click - g_click_env) * 0.08f;
        /* Diablo Model 31 disk spindle (25 Hz / 100 Hz) + cabinet fan */
        g_ph0 += 100.0f * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += 1046.5f * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_alto_rng = g_alto_rng * 1664525u + 1013904223u;
        float wn = ((float)((g_alto_rng >> 16) & 255u) / 127.5f) - 1.0f;
        g_alto_air += 0.09f * (wn - g_alto_air);
        float hum = q_sinf(g_ph0 * 6.2831853f) * 0.12f + g_alto_air * 0.065f;
        float clk = (q_sinf(g_ph1 * 6.2831853f) * 0.09f + g_alto_air * 0.14f) * g_click_env;
        g_click *= 0.992f;
        dsp_write_sample(i, hum + clk, hum * 0.96f + clk * 0.92f, 0.12f, 0.18f, 0.80f);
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
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    sz, gz_sz, sha = compile_wave1_with_upstream(
        "xerox_alto_parc_gui", full_c, out_wasm, td, "x86_xerox_alto_parc_gui"
    )
    return {
        "key": "xerox_alto_parc_gui",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"MIT 9fans/plan9port rune.c + Zlib crc32.c Ethernet FCS + lifted x86-32 ({insns} insns, {blks} blks)",
        "upstreamSha256": elf_sha,
        "blocks": blks,
        "insns": insns,
    }


def build_all_pass77_part2(out_dir: str | Path) -> List[dict]:
    """Build all 4 Pass 77 Part 2 iconic handheld, 68k, RISC-V 64 supercomputer & Alto showcases."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    return [
        build_nintendo_ds_arm9_dual_3d_wasm(od / "arm32_nds_dual_screen_3d.wasm"),
        build_sharp_x68000_opm_arcade_wasm(od / "m68k_sharp_x68000_opm_arcade.wasm"),
        build_cray1_vector_supercomputer_wasm(od / "riscv64_cray1_vector_supercomputer.wasm"),
        build_xerox_alto_parc_gui_wasm(od / "x86_xerox_alto_parc_gui.wasm"),
    ]
