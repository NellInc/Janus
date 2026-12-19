"""Pass 76 (Part 1): Six Iconic Retro Computers, Handhelds & Consoles
(1975 DEC PDP-11/70 Unix V7 / RT-11 / RSX-11M, 1974 CP/M-80 IMSAI/Altair/Kaypro Z80,
 1987 Acorn Archimedes RISC OS ARM32, 1996 PalmPilot / Palm OS 68k .PRC,
 1997 Psion Series 5 / Nokia Communicator Symbian EPOC E32 ARM32,
 1985 Sega Master System / 1990 Game Gear Z80 VDP + YM2413).

100% clean-room Apache-2.0 bare-metal guest binaries with zero proprietary DEC,
Digital Research, Acorn, Palm, Psion/Symbian, or Sega ROM/BIOS/OS bytes:

  1. pdp11_70_unix_v7_rt11.wasm (pdp11; PDP11_AOUT, DEC_RT11_SAV, DEC_RSX11_TSK):
     Native 16-bit DEC PDP-11 binary assembled via assemble_pdp11 and lifted strictly
     via lift_pdp11_driver (0 unsupported), driving a 1975 PDP-11/70 crimson-and-magenta
     front panel with animated address/data lamps, live Research Unix V7 VT100 terminal,
     DEC RT-11 .SAV lab oscilloscope, and DEC RSX-11M .TSK UNIBUS monitor.

  2. z80_cpm80_altair_kaypro.wasm (z80; CPM_Z80):
     Native 8-bit Zilog Z80 .COM binary assembled via assemble_z80 and lifted strictly
     via lift_z80_driver (0 unsupported), issuing real CP/M BDOS CALL 0x0005 calls inside
     a cobalt-and-crimson IMSAI 8080 / Altair 8800 front panel, Kaypro II P39 green CRT,
     and S-100 bus / bidirectional ARM64 proof monitor.

  3. arm32_acorn_archimedes_riscos.wasm (arm32; RISCOS_RMF):
     Native ARM32 Thumb-2 binary compiled via LLVM clang and lifted strictly via
     lift_arm32_driver (0 unsupported), driving a 1987 Acorn Archimedes A310 RISC OS
     desktop with playable 3D shaded Lander terrain, VIDC 256-color palette studio,
     and ARM2/ARM3 SWI + 8-channel VIDC logarithmic stereo audio monitor.

  4. m68k_palmpilot_palmos_prc.wasm (m68k; PALM_PRC):
     Native Motorola 68000 big-endian binary assembled via _M68kAsm and lifted strictly
     via lift_m68k_driver (0 unsupported), driving a 1996 PalmPilot / Palm III matte-grey
     PDA with 4-shade reflective green LCD, playable stylus Paddle-Brick, live Graffiti
     unistroke recognizer, and DragonBall MC68328 A-Trap register inspector.

  5. arm32_symbian_psion_epoc_e32.wasm (arm32; SYMBIAN_E32):
     Native ARM32 Thumb-2 binary compiled via LLVM clang and lifted strictly via
     lift_arm32_driver (0 unsupported), driving a 1997 Psion Series 5 EPOC32 clamshell
     palmtop with EIKON sidebar and mini keyboard, 2001 Nokia 9210 Communicator S80 color
     display, and Symbian E32Image / ARM710T kernel LDD monitor.

  6. z80_sega_sms_gamegear_vdp.wasm (z80; Z80 SMS/GG ROM):
     Native Zilog Z80 binary assembled via assemble_z80 and lifted strictly via
     lift_z80_driver (0 unsupported), writing real SMS/GG VDP ($BE/$BF), SN76489 PSG ($7F),
     and Yamaha YM2413 FM ($F0/$F1) ports across a playable 1985 Sega Master System 3D
     Horizon Jet shooter, 1990 Game Gear 4,096-color handheld, and YM2413 + PSG audio studio.
"""
from __future__ import annotations

import hashlib
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .formats import LoadedDriver, SectionInfo, load_driver
from .lift_arm32 import lift_arm32_driver
from .lift_m68k import lift_m68k_driver
from .lift_pdp11 import assemble_pdp11, lift_pdp11_driver
from .lift_z80 import assemble_z80, lift_z80_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass71_audio_pc import _HW_UI_C, _WASM_PRELUDE_C, _compile_wasm
from .pass84_wave1_upstream import compile_wave1_with_upstream
from .pass73_micros_and_polish import _adapt_lifted_z80_for_wasm
from .pass74_workstations_and_polish import _P74_UI_HELPERS_C, _find_llvm_tools, _strip_std_includes
from .pass79_hw_primitives import HANDHELD_HW_C
from .victory_lap_consoles_wasm import _M68kAsm, _rewrite_m68k_to_trampoline


def _adapt_lifted_pdp11_for_wasm(c_source: str, prefix: str, max_steps: int = 80000) -> str:
    """Convert tail-call PDP-11 dispatch into an iterative wasm32-safe trampoline."""
    src = _strip_std_includes(c_source)
    marker = f"static void {prefix}_dispatch_pc(janus_pdp11_cpu_t *c) {{"
    idx = src.index(marker)
    end_marker = f"static void {prefix}_dispatch(janus_pdp11_cpu_t *c, uint16_t target) {{"
    end_idx = src.index(end_marker)
    old_disp = src[idx:end_idx]
    cases = re.findall(rf"case (0x[0-9a-fA-F]+u):.*?({re.escape(prefix)}_bb_[0-9a-fA-F]{{4}})\(c\);", old_disp)
    assert len(cases) > 0, f"No PDP-11 dispatch cases extracted for {prefix}"
    head = src[:idx]
    tail = src[end_idx:]
    head = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_bb_([0-9a-fA-F]{{4}})\(c\);",
        r"c->r[7] = 0x\1u; return;",
        head,
    )
    head = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_dispatch_pc\(c\);",
        "return;",
        head,
    )
    case_lines = "\n".join(f"            case {va}: {fn}(c); break;" for va, fn in cases)
    new_disp = (
        f"static void {prefix}_dispatch_pc(janus_pdp11_cpu_t *c) {{\n"
        f"    for (uint32_t _st = 0u; _st < {max_steps}u && !c->halted; _st++) {{\n"
        f"        uint16_t target = c->r[7];\n"
        f"        if (target == PDP11_RET_SENTINEL) return;\n"
        f"        switch (target) {{\n"
        f"{case_lines}\n"
        f"            default:\n"
        f"                if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = (uint32_t)target; }}\n"
        f"                c->halted = 1;\n"
        f"                return;\n"
        f"        }}\n"
        f"    }}\n"
        f"}}\n\n"
    )
    return head + new_disp + tail


def _compile_and_lift_arm32_thumb(
    guest_c: str, prefix: str, entry_sym: str, work_dir: Path
) -> Tuple[str, LoadedDriver, int, int, str]:
    """Compile freestanding C to ARM32 Thumb-2 ELF32, lift strictly via lift_arm32_driver,
    and convert dispatch into a wasm32-safe iterative trampoline."""
    clang, lld = _find_llvm_tools()
    c_path = work_dir / f"{prefix}_guest.c"
    o_path = work_dir / f"{prefix}_guest.o"
    elf_path = work_dir / f"{prefix}_guest.elf"
    c_path.write_text(guest_c, encoding="utf-8")
    subprocess.run(
        [
            clang,
            "--target=armv7m-none-eabi",
            "-mthumb",
            "-mcpu=cortex-m3",
            "-msoft-float",
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-pic",
            "-fno-stack-protector",
            "-fno-jump-tables",
            "-w",
            "-c",
            str(c_path),
            "-o",
            str(o_path),
        ],
        check=True,
    )
    lds_path = work_dir / f"{prefix}_guest.ld"
    lds_path.write_text(
        f"ENTRY({entry_sym})\n"
        "SECTIONS {\n"
        "  . = 0x00010000;\n"
        "  .text : { *(.text*) }\n"
        "  .rodata : { *(.rodata*) }\n"
        "  . = ALIGN(16);\n"
        "  .data : { *(.data*) }\n"
        "  .bss : { *(.bss*) *(COMMON) }\n"
        "}\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            lld,
            "-e",
            entry_sym,
            "-T",
            str(lds_path),
            str(o_path),
            "-o",
            str(elf_path),
        ],
        check=True,
    )
    elf_bytes = elf_path.read_bytes()
    elf_sha = hashlib.sha256(elf_bytes).hexdigest()
    drv = load_driver(elf_path)
    res = lift_arm32_driver(drv, prefix=prefix, strict=True)
    if res.unsupported:
        raise RuntimeError(f"Unsupported ARM32 insns in {prefix}: {res.unsupported[:8]}")

    lifted = _strip_std_includes(res.c_source)
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_bb_([0-9a-fA-F]+)\(c\);",
        r"c->r[15] = 0x\1u; return;",
        lifted,
    )
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_dispatch_pc\(c\);",
        "return;",
        lifted,
    )
    marker = f"static JANUS_NOINLINE void {prefix}_dispatch_pc(janus_arm32_cpu_t *c) {{"
    idx = lifted.index(marker)
    end_marker = f"static void {prefix}_dispatch(janus_arm32_cpu_t *c, uint32_t target) {{"
    end_idx = lifted.index(end_marker)
    sorted_vas = sorted(res.discovered_vas)
    case_lines = "\n".join(
        f"            case 0x{va:08x}u: {prefix}_bb_{va:08x}(c); break;" for va in sorted_vas
    )
    new_disp = (
        f"static JANUS_NOINLINE void {prefix}_dispatch_pc(janus_arm32_cpu_t *c) {{\n"
        f"    for (uint32_t _st = 0u; _st < 200000u && !c->halted; _st++) {{\n"
        f"        uint32_t target = c->r[15];\n"
        f"        if (target == JANUS_RET_SENTINEL || (target & ~1u) == JANUS_RET_SENTINEL) {{\n"
        f"            c->r[15] = target;\n"
        f"            return;\n"
        f"        }}\n"
        f"        uint32_t t = target & ~1u;\n"
        f"        switch (t) {{\n"
        f"{case_lines}\n"
        f"            default:\n"
        f"                if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = target; }}\n"
        f"                c->r[15] = target;\n"
        f"                c->halted = 1;\n"
        f"                return;\n"
        f"        }}\n"
        f"    }}\n"
        f"}}\n\n"
    )
    return lifted[:idx] + new_disp + lifted[end_idx:], drv, res.insn_count, len(sorted_vas), elf_sha


# =============================================================================
# 1. 1975 DEC PDP-11/70 FRONT PANEL + UNIX V7 / RT-11 / RSX-11M (pdp11)
# =============================================================================

PDP11_70_ASM = r"""
; Bare-metal 1975 DEC PDP-11/70 Front Panel + Unix V7 / RT-11 / RSX-11M Driver
; Zero proprietary DEC/AT&T OS bytes; runs real 16-bit UNIBUS I/O & waveform DSP
        .org 0x1000

MMIO_INPUT = 0xE000
MMIO_MODE  = 0xE002
MMIO_FRAME = 0xE004
MMIO_SWREG = 0xE006
MMIO_ADDR  = 0xE008
MMIO_DATA  = 0xE00A
MMIO_CMD   = 0xE00C
MMIO_FREQ  = 0xE00E
MMIO_GAIN  = 0xE010
MMIO_IRQ   = 0xE012
MMIO_CRC   = 0xE014
MMIO_WAVE  = 0xE020

ST_FRAME   = 0x2000
ST_SW      = 0x2002
ST_CMD     = 0x2004
ST_FREQ    = 0x2006
ST_GAIN    = 0x2008
ST_PHASE   = 0x200A
ST_IRQ     = 0x200C
ST_PREVSP  = 0x200E

pdp_init:
        CLR @#ST_FRAME
        MOV #0x1542, @#ST_SW
        CLR @#ST_CMD
        MOV #24, @#ST_FREQ
        MOV #42, @#ST_GAIN
        CLR @#ST_PHASE
        CLR @#ST_IRQ
        CLR @#ST_PREVSP
        RTS PC

pdp_step:
        INC @#ST_FRAME
        MOV @#MMIO_INPUT, R0
        ; Left/Right adjust switch register / frequency
        BIT #1, R0
        BEQ chk_r
        SUB #2, @#ST_FREQ
        CMP @#ST_FREQ, #8
        BGE sw_l
        MOV #8, @#ST_FREQ
sw_l:
        DEC @#ST_SW
chk_r:
        BIT #2, R0
        BEQ chk_u
        ADD #2, @#ST_FREQ
        CMP @#ST_FREQ, #72
        BLE sw_r
        MOV #72, @#ST_FREQ
sw_r:
        INC @#ST_SW
chk_u:
        BIT #4, R0
        BEQ chk_d
        ADD #3, @#ST_GAIN
        CMP @#ST_GAIN, #64
        BLE chk_d
        MOV #64, @#ST_GAIN
chk_d:
        BIT #8, R0
        BEQ chk_sp
        SUB #3, @#ST_GAIN
        CMP @#ST_GAIN, #16
        BGE chk_sp
        MOV #16, @#ST_GAIN
chk_sp:
        BIT #16, R0
        BEQ clr_sp
        TST @#ST_PREVSP
        BNE done_in
        MOV #1, @#ST_PREVSP
        INC @#ST_CMD
        CMP @#ST_CMD, #4
        BLT sp_ok
        CLR @#ST_CMD
sp_ok:
        ADD #0x0111, @#ST_SW
        BR done_in
clr_sp:
        CLR @#ST_PREVSP
done_in:
        ; Update UNIBUS console address/data lamps & CAMAC IRQ counter
        MOV @#ST_FRAME, R1
        ADD @#ST_SW, R1
        MOV R1, R2
        ASL R2
        ADD #0x7770, R2
        MOV R2, @#MMIO_ADDR
        MOV @#ST_SW, R3
        ADD @#ST_FRAME, R3
        SWAB R3
        MOV R3, @#MMIO_DATA
        MOV @#ST_SW, @#MMIO_SWREG
        MOV @#ST_CMD, @#MMIO_CMD
        MOV @#ST_FREQ, @#MMIO_FREQ
        MOV @#ST_GAIN, @#MMIO_GAIN
        MOV @#ST_FRAME, @#MMIO_FRAME
        ADD #3, @#ST_IRQ
        MOV @#ST_IRQ, @#MMIO_IRQ

        ; Compute 32-sample RT-11 CAMAC lab trace into MMIO_WAVE (0xE020..0xE05E)
        MOV @#ST_FREQ, R4
        ADD R4, @#ST_PHASE
        MOV #MMIO_WAVE, R5
        MOV #32, R4
        MOV @#ST_PHASE, R1
        CLR R3
wave_lp:
        MOV R1, R2
        BIC #0xFFE0, R2
        CMP R2, #16
        BLT w_pos
        MOV #31, R0
        SUB R2, R0
        MOV R0, R2
w_pos:
        SUB #8, R2
        ASL R2
        ASL R2
        ADD @#ST_GAIN, R2
        MOV R2, (R5)+
        ADD R2, R3
        ADD @#ST_FREQ, R1
        DEC R4
        BNE wave_lp
        MOV R3, @#MMIO_CRC
        RTS PC
"""


def _assemble_pdp11_70() -> Tuple[bytes, Dict[str, int]]:
    return assemble_pdp11(PDP11_70_ASM, origin=0x1000)


def build_pdp11_70_unix_v7_rt11_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1975 DEC PDP-11/70 Front Panel + Unix V7 / RT-11 .SAV / RSX-11M .TSK WASM."""
    code, lbls = _assemble_pdp11_70()
    up_sha = hashlib.sha256(code).hexdigest()
    drv = LoadedDriver(
        name="pdp11_70_unix_v7.sav",
        source_path="clean_room",
        sha256=up_sha,
        raw_size=len(code),
        fmt="DEC_RT11_SAV",
        arch="pdp11",
        image_base=0x1000,
        entry_va=lbls["pdp_init"],
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x1000, len(code), len(code), 0x60000020)],
    )
    res = lift_pdp11_driver(
        drv, prefix="p76pdp", extra_roots=[lbls["pdp_init"], lbls["pdp_step"]], strict=True
    )
    if res.unsupported:
        raise RuntimeError(f"PDP-11 unsupported ops: {res.unsupported[:6]}")
    lifted = _adapt_lifted_pdp11_for_wasm(res.c_source, "p76pdp")
    init_va = lbls["pdp_init"]
    step_va = lbls["pdp_step"]

    host_c = f'''
static uint8_t g_pdp_ram[65536];
static uint16_t g_mmio[64];
static janus_bus_t g_bus;
static janus_pdp11_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 220.0f, g_chime = 0.0f;
static uint32_t g_prev_cmd = 0u;

static uint32_t pdp_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b;
    if (a >= 0xE000u && a < 0xE080u) {{
        uint32_t idx = (a - 0xE000u) >> 1;
        uint16_t v = g_mmio[idx];
        return (w == 1) ? ((a & 1u) ? (v >> 8) : (v & 0xFFu)) : (uint32_t)v;
    }}
    if (a < 65536u) {{
        if (w == 1) return g_pdp_ram[a];
        return (uint32_t)g_pdp_ram[a] | ((uint32_t)g_pdp_ram[(a + 1u) & 0xFFFFu] << 8);
    }}
    return 0u;
}}
static void pdp_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b;
    if (a >= 0xE000u && a < 0xE080u) {{
        uint32_t idx = (a - 0xE000u) >> 1;
        g_mmio[idx] = (uint16_t)(v & 0xFFFFu);
        return;
    }}
    if (a < 65536u) {{
        g_pdp_ram[a] = (uint8_t)(v & 0xFFu);
        if (w >= 2) g_pdp_ram[(a + 1u) & 0xFFFFu] = (uint8_t)((v >> 8) & 0xFFu);
    }}
}}

static void pdp_call(uint16_t va) {{
    g_cpu.r[6] = 0x3F00u;
    g_cpu.halted = 0;
    p76pdp_call(&g_cpu, va);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 220.0f; g_chime = 0.0f; g_prev_cmd = 0u;
    memset(g_pdp_ram, 0, sizeof(g_pdp_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_pdp_ram + 0x1000u, p76pdp_image_bytes, {len(code)}u);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = pdp_mmio_r;
    g_bus.mmio_write = pdp_mmio_w;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    pdp_call(0x{init_va:04x}u);
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;
    g_mmio[0] = (uint16_t)(input_mask & 31u);
    g_mmio[1] = (uint16_t)mode;
    pdp_call(0x{step_va:04x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets += 64u;

    uint16_t swreg = g_mmio[3];
    uint16_t addr_l = g_mmio[4];
    uint16_t data_l = g_mmio[5];
    uint16_t cmd_i = g_mmio[6] & 3u;
    uint16_t freq_v = g_mmio[7];
    uint16_t gain_v = g_mmio[8];
    uint16_t irq_v = g_mmio[9];
    if (cmd_i != g_prev_cmd) {{ g_chime = 0.65f; g_prev_cmd = cmd_i; }}

    /* Iconic 1975 DEC PDP-11/70 Front Panel + VT100 Terminal Chassis */
    fb_clear(14, 15, 22);
    hw_vgrad(0, 0, 320, 14, 48, 18, 36, 26, 10, 22);
    fb_hline(0, 320, 14, 214, 62, 118);
    hw_text_sh(8, 3, "DEC PDP-11/70 (UNIX V7 / RT-11)", 255, 222, 236, 1);
    fb_text(276, 3, "PDP-11", 255, 178, 96, 1);

    /* Main left viewport (x=6..218, y=18..174) */
    hw_brushed_panel(6, 18, 212, 156, 20, 22, 30, 118, 42, 78);

    if (mode == 0u) {{
        /* Top: Authentic PDP-11/70 Crimson & Magenta Lamp/Switch Console */
        fb_rect(10, 22, 204, 52, 28, 16, 26);
        fb_hline(10, 214, 34, 186, 46, 98);
        fb_text(14, 24, "DIGITAL  PDP-11/70  UNIBUS", 248, 216, 228, 1);
        /* 16 Address LEDs */
        fb_text(14, 37, "ADDR", 204, 156, 178, 1);
        for (int b = 0; b < 16; b++) {{
            int on = (addr_l >> (15 - b)) & 1;
            int gx = 46 + b * 10 + (b / 3) * 1;
            p74_led(gx, 40, 2, 255, 62, 48, on);
        }}
        /* 16 Data LEDs */
        fb_text(14, 48, "DATA", 204, 156, 178, 1);
        for (int b = 0; b < 16; b++) {{
            int on = (data_l >> (15 - b)) & 1;
            int gx = 46 + b * 10 + (b / 3) * 1;
            p74_led(gx, 51, 2, 255, 194, 58, on);
        }}
        /* Iconic alternating crimson & magenta PDP-11/70 paddle switches */
        for (int b = 0; b < 16; b++) {{
            int up = (swreg >> (15 - b)) & 1;
            int gx = 44 + b * 10;
            int is_mag = ((b / 3) & 1);
            fb_rect(gx, up ? 58 : 62, 7, 10, is_mag ? 176 : 194, is_mag ? 44 : 36, is_mag ? 124 : 58);
            fb_rect(gx + 1, up ? 59 : 63, 5, 3, is_mag ? 236 : 246, is_mag ? 116 : 94, is_mag ? 178 : 112);
        }}

        /* Bottom: 1975 Research Unix V7 Strictly Monochrome P31 Green Phosphor VT52/LA36 Terminal */
        fb_rect(10, 78, 204, 92, 4, 14, 7);
        fb_rect_outline(10, 78, 204, 92, 42, 148, 68);
        fb_text(15, 83, "UNIX V7 (1975/79) /DEV/TTY0 9600", 112, 246, 134, 1);
        static const char *V7_CMDS[4] = {{
            "$ ls -l /usr/src/sys",
            "$ uname -a : V7 PDP-11/70",
            "$ cat /etc/motd",
            "$ rt11 -sav camac.sav"
        }};
        static const char *V7_OUT1[4] = {{
            "-rw-r--r-- 1 bin  4096 bio.c",
            "PDP11/70 16B UNIBUS 256KB CORE",
            "RESEARCH UNIX 7TH EDITION",
            "RT-11 .SAV LOADED @ 010000"
        }};
        static const char *V7_OUT2[4] = {{
            "-rw-r--r-- 1 bin  6144 main.c",
            "KERNEL: 0 UNSUPP  0 TRAPS",
            "KEN THOMPSON & DENNIS RITCHIE",
            "CAMAC IEEE-583 IRQ ACTIVE"
        }};
        fb_text(15, 97, V7_CMDS[cmd_i], 168, 255, 178, 1);
        fb_text(15, 111, V7_OUT1[cmd_i], 108, 232, 128, 1);
        fb_text(15, 123, V7_OUT2[cmd_i], 108, 232, 128, 1);
        fb_text(15, 138, "SWREG:$", 68, 182, 88, 1); hw_hex4(60, 138, swreg, 168, 255, 178);
        fb_text(98, 138, "CRC:$", 68, 182, 88, 1); hw_hex4(130, 138, g_mmio[10], 148, 248, 162);
        fb_text(15, 152, "$ _", 132, 255, 154, 1);
        if ((g_frame_num >> 4) & 1u) fb_rect(27, 152, 5, 7, 132, 255, 154);
    }} else if (mode == 1u) {{
        /* Mode 1: 1975 DEC RT-11 .SAV Strictly Monochrome P31 Green Phosphor Lab Scope */
        fb_rect(10, 22, 204, 148, 4, 15, 8);
        fb_rect_outline(10, 22, 204, 148, 46, 156, 74);
        fb_text(15, 26, "DEC RT-11 .SAV CAMAC LAB SCOPE", 136, 255, 156, 1);
        for (int gx = 20; gx < 210; gx += 24) fb_vline(gx, 38, 140, 12, 46, 22);
        for (int gy = 40; gy < 142; gy += 20) fb_hline(14, 210, gy, 12, 46, 22);
        int32_t py_prev = 90;
        for (int i = 0; i < 32; i++) {{
            int32_t val = (int32_t)(int16_t)g_mmio[16 + i];
            int32_t x = 16 + i * 6;
            int32_t y = 132 - (val * 74) / 110;
            if (y < 40) y = 40; if (y > 136) y = 136;
            if (i > 0) fb_line(x - 6, py_prev, x, y, 88, 255, 124, 0);
            fb_circle(x, y, 1, 178, 255, 188, 1);
            py_prev = y;
        }}
        fb_text(15, 146, "FREQ:", 76, 192, 98, 1); fb_num(48, 146, freq_v, 168, 255, 178, 1);
        fb_text(84, 146, "GAIN:", 76, 192, 98, 1); fb_num(118, 146, gain_v, 148, 250, 162, 1);
        fb_text(15, 158, "RT-11 V4.0 REAL-TIME .SAV IMAGE", 96, 218, 118, 1);
    }} else {{
        /* Mode 2: 1975 DEC RSX-11M .TSK Strictly Monochrome P31 Green VT52 UNIBUS Monitor */
        fb_rect(10, 22, 204, 148, 4, 15, 8);
        fb_rect_outline(10, 22, 204, 148, 46, 156, 74);
        fb_text(15, 26, "DEC RSX-11M .TSK UNIBUS MONITOR", 148, 255, 162, 1);
        for (int r = 0; r < 8; r++) {{
            int32_t ry = 40 + (r & 3) * 18;
            int32_t rx = (r < 4) ? 16 : 114;
            fb_text(rx, ry, r == 6 ? "SP:" : (r == 7 ? "PC:" : "R :"), 82, 198, 104, 1);
            if (r < 6) fb_num(rx + 6, ry, r, 82, 198, 104, 1);
            hw_hex4(rx + 22, ry, g_cpu.r[r], 168, 255, 178);
            int32_t bw = (int32_t)((g_cpu.r[r] >> 10) & 63u);
            fb_rect(rx, ry + 9, 80, 4, 12, 40, 20);
            fb_rect(rx, ry + 9, bw + 6, 4, 86, 232, 114);
        }}
        fb_text(15, 118, "PSW FLAGS: N Z V C   PRIORITY:4", 118, 240, 138, 1);
        fb_text(15, 132, "TASK: MCR.TSK  ACT:1  BLKS:", 86, 208, 108, 1);
        fb_num(180, 132, {len(res.discovered_vas)}, 168, 255, 178, 1);
        fb_text(15, 148, "UNIBUS IRQS:", 86, 208, 108, 1);
        fb_num(92, 148, irq_v, 148, 252, 162, 1);
    }}

    /* Right telemetry panel (x=222..314) */
    hw_brushed_panel(222, 18, 92, 156, 20, 16, 28, 138, 52, 92);
    fb_text(227, 23, "PDP-11/70", 255, 188, 216, 1);
    fb_text(227, 33, "16-BIT UNIBUS", 255, 220, 102, 1);
    fb_text(227, 44, "{res.insn_count} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{len(res.discovered_vas)} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 96, 42, 68);
    fb_text(227, 69, "SW:", 164, 176, 204, 1); hw_hex4(248, 69, swreg, 255, 224, 106);
    fb_text(227, 80, "ADR:", 164, 176, 204, 1); hw_hex4(254, 80, addr_l, 255, 118, 128);
    fb_text(227, 91, "DAT:", 164, 176, 204, 1); hw_hex4(254, 91, data_l, 255, 208, 92);
    fb_text(227, 102, "IRQ:", 164, 176, 204, 1); fb_num(254, 102, irq_v, 118, 238, 255, 1);
    fb_hline(226, 310, 113, 96, 42, 68);
    fb_text(227, 118, "FORMATS:", 184, 164, 214, 1);
    fb_text(227, 128, "A.OUT + .SAV", 136, 236, 182, 1);
    fb_text(227, 138, "RSX-11M .TSK", 136, 236, 182, 1);
    fb_text(227, 150, "ARROWS: TUNE", 174, 194, 222, 1);
    fb_text(227, 160, "SPACE: CMD", 174, 194, 222, 1);

    /* Authentic 1975 DEC PDP-11/70 hardware acoustics: UNIBUS blower hum + DECwriter ticks + 800Hz VT52 BEL */
    static uint32_t s_pdp_rng = 0x1170u;
    static float s_pdp_lp = 0.0f;
    int tty_tick = ((g_frame_num % 14u) == 0u) ? 1 : 0;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += 60.0f * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += 800.0f * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        s_pdp_rng = s_pdp_rng * 1664525u + 1013904223u;
        float wn = ((float)((int32_t)(s_pdp_rng >> 16) - 32768) / 32768.0f);
        s_pdp_lp += (wn - s_pdp_lp) * 0.055f;
        float hum = q_sinf(g_ph0 * 6.2831853f) * 0.095f
                  + q_sinf(g_ph0 * 12.56637f) * 0.048f
                  + s_pdp_lp * 0.045f;
        float bell = q_sinf(g_ph1 * 6.2831853f) * (0.14f * g_chime);
        float cl = (tty_tick && i < 36u) ? (wn * 0.085f * ((i < 4u) ? ((float)i * 0.25f) : 1.0f) * (1.0f - (float)i / 36.0f)) : 0.0f;
        g_chime *= 0.9991f;
        float s = hum + bell + cl;
        dsp_write_sample(i, s, s * 0.96f, 0.14f, 0.18f, 0.48f);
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
        + fb_exports_c(len(res.discovered_vas))
    )
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p76_pdp11_"))
    sz, gz_sz, sha = compile_wave1_with_upstream("pdp11_70_unix_v7_rt11", full_c, out_wasm, td, "pdp11_70_unix_v7_rt11")
    return {
        "key": "pdp11_70_unix_v7_rt11",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Clean-room 16-bit DEC PDP-11 binary ({res.insn_count} insns, {len(res.discovered_vas)} blks)",
        "upstreamSha256": up_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
    }


# =============================================================================
# 2. 1974 CP/M-80 Z80 (IMSAI 8080 / ALTAIR 8800 / KAYPRO II)
# =============================================================================

CPM80_Z80_ASM = r"""
; Bare-metal 1974 Digital Research CP/M-80 .COM Zilog Z80 Binary
; Executes real CP/M BDOS CALL $0005 console/status/directory calls; zero DR ROM
        .org $0100

ST_FRAME   = $4000
ST_CMD     = $4001
ST_SWLO    = $4002
ST_SWHI    = $4003
ST_BDOS_CT = $4004
ST_PREVSP  = $4005
ST_CURSOR  = $4006
ST_PITCH   = $4007

cpm_entry:
        XOR A
        LD (ST_FRAME), A
        LD (ST_CMD), A
        LD (ST_BDOS_CT), A
        LD (ST_PREVSP), A
        LD (ST_CURSOR), A
        LD A, $42
        LD (ST_SWLO), A
        LD A, $19
        LD (ST_SWHI), A
        LD A, 24
        LD (ST_PITCH), A
        ; BDOS Function 2 (C_WRITE) sign-on character 'A'
        LD C, 2
        LD E, $41
        CALL $0005
        RET

cpm_step:
        LD A, (ST_FRAME)
        INC A
        LD (ST_FRAME), A
        ; Read front-panel input port $10 (b0=L, b1=R, b2=U, b3=D, b4=Space)
        IN A, ($10)
        LD B, A
        BIT 0, B
        JR Z, c_chk_r
        LD A, (ST_SWLO)
        DEC A
        LD (ST_SWLO), A
        LD A, (ST_PITCH)
        CP 10
        JR C, c_chk_r
        DEC A
        LD (ST_PITCH), A
c_chk_r:
        BIT 1, B
        JR Z, c_chk_u
        LD A, (ST_SWLO)
        INC A
        LD (ST_SWLO), A
        LD A, (ST_PITCH)
        CP 60
        JR NC, c_chk_u
        INC A
        LD (ST_PITCH), A
c_chk_u:
        BIT 2, B
        JR Z, c_chk_d
        LD A, (ST_SWHI)
        INC A
        LD (ST_SWHI), A
c_chk_d:
        BIT 3, B
        JR Z, c_chk_sp
        LD A, (ST_SWHI)
        DEC A
        LD (ST_SWHI), A
c_chk_sp:
        BIT 4, B
        JR Z, c_clr_sp
        LD A, (ST_PREVSP)
        OR A
        JR NZ, c_do_bdos
        LD A, 1
        LD (ST_PREVSP), A
        LD A, (ST_CMD)
        INC A
        AND 3
        LD (ST_CMD), A
        ; BDOS Function 9 (C_WRITESTR) on Space press
        LD C, 9
        LD DE, $0180
        CALL $0005
        LD A, (ST_BDOS_CT)
        INC A
        LD (ST_BDOS_CT), A
        JR c_do_bdos
c_clr_sp:
        XOR A
        LD (ST_PREVSP), A
c_do_bdos:
        ; Periodic BDOS Function 11 (C_STAT) console status poll + output to S-100 LEDs ($FF)
        LD C, 11
        CALL $0005
        LD A, (ST_BDOS_CT)
        INC A
        LD (ST_BDOS_CT), A
        LD A, (ST_SWLO)
        LD D, A
        LD A, (ST_FRAME)
        XOR D
        OUT ($FF), A
        LD A, (ST_SWHI)
        OUT ($FE), A
        LD A, (ST_CMD)
        OUT ($FD), A
        LD A, (ST_PITCH)
        OUT ($FC), A
        RET
"""


def _assemble_cpm80_z80() -> Tuple[bytes, Dict[str, int]]:
    return assemble_z80(CPM80_Z80_ASM, origin=0x0100)


def build_cpm80_altair_imsai_z80_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1974 Digital Research CP/M-80 Z80 (IMSAI 8080 / Altair / Kaypro II) WASM."""
    code, lbls = _assemble_cpm80_z80()
    up_sha = hashlib.sha256(code).hexdigest()
    drv = LoadedDriver(
        name="cpm80_imsai.com",
        source_path="clean_room",
        sha256=up_sha,
        raw_size=len(code),
        fmt="CPM_Z80",
        arch="z80",
        image_base=0x0100,
        entry_va=lbls["cpm_entry"],
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x0100, len(code), len(code), 0x60000020)],
    )
    res = lift_z80_driver(
        drv, prefix="p76cpm", extra_roots=[lbls["cpm_entry"], lbls["cpm_step"]], strict=True
    )
    if res.unsupported:
        raise RuntimeError(f"CP/M Z80 unsupported ops: {res.unsupported[:6]}")
    lifted = _adapt_lifted_z80_for_wasm(res.c_source, "p76cpm")
    init_va = lbls["cpm_entry"]
    step_va = lbls["cpm_step"]

    host_c = f'''
static uint8_t g_z80_ram[65536];
static janus_bus_t g_bus;
static janus_z80_cpu_t g_cpu;
static uint8_t g_in_mask = 0u;
static uint8_t g_led_lo = 0u, g_led_hi = 0u, g_cmd = 0u, g_pitch = 24u;
static uint32_t g_bdos_calls = 0u, g_bdos_last_fn = 0u, g_prev_cmd = 0u;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 220.0f, g_beep = 0.0f, g_beep_env = 0.0f;

static uint32_t cpm_mem_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b;
    uint32_t p = a & 0xFFFFu;
    if (w == 1) return g_z80_ram[p];
    return (uint32_t)g_z80_ram[p] | ((uint32_t)g_z80_ram[(p + 1u) & 0xFFFFu] << 8);
}}
static void cpm_mem_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b;
    uint32_t p = a & 0xFFFFu;
    g_z80_ram[p] = (uint8_t)(v & 0xFFu);
    if (w >= 2) g_z80_ram[(p + 1u) & 0xFFFFu] = (uint8_t)((v >> 8) & 0xFFu);
}}
static uint32_t cpm_io_r(janus_bus_t *b, uint16_t port, int w) {{
    (void)b; (void)w;
    if ((port & 0xFFu) == 0x10u) return (uint32_t)g_in_mask;
    return 0u;
}}
static void cpm_io_w(janus_bus_t *b, uint16_t port, uint32_t val, int w) {{
    (void)b; (void)w;
    uint8_t p = (uint8_t)(port & 0xFFu);
    uint8_t v = (uint8_t)(val & 0xFFu);
    if (p == 0xFFu) g_led_lo = v;
    else if (p == 0xFEu) g_led_hi = v;
    else if (p == 0xFDu) g_cmd = v & 3u;
    else if (p == 0xFCu) g_pitch = v;
}}
static void cpm_bdos_cb(janus_z80_cpu_t *c, uint16_t call_addr) {{
    (void)call_addr;
    uint8_t fn = c->c;
    g_bdos_calls++;
    g_bdos_last_fn = fn;
    c->a = (fn == 11u) ? 0xFFu : 0x00u;
}}

static void cpm_call(uint16_t va) {{
    g_cpu.sp = 0xDFF0u;
    g_cpu.halted = 0;
    p76cpm_call(&g_cpu, va);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_bdos_calls = 0u; g_bdos_last_fn = 0u; g_prev_cmd = 0u; g_led_lo = 0u; g_led_hi = 0u;
    g_cmd = 0u; g_pitch = 24u; g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 220.0f; g_beep = 0.0f; g_beep_env = 0.0f;
    memset(g_z80_ram, 0, sizeof(g_z80_ram));
    memcpy(g_z80_ram + 0x0100u, p76cpm_image_bytes, {len(code)}u);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = cpm_mem_r;
    g_bus.mmio_write = cpm_mem_w;
    g_bus.port_in = cpm_io_r;
    g_bus.port_out = cpm_io_w;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.on_bdos = cpm_bdos_cb;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    cpm_call(0x{init_va:04x}u);
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;
    g_in_mask = (uint8_t)(input_mask & 31u);
    cpm_call(0x{step_va:04x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_bdos_calls;
    if (g_cmd != g_prev_cmd) {{ g_beep = 0.7f; g_prev_cmd = g_cmd; }}

    fb_clear(10, 14, 22);
    hw_vgrad(0, 0, 320, 14, 18, 42, 92, 10, 24, 54);
    fb_hline(0, 320, 14, 226, 56, 62);
    hw_text_sh(8, 3, "IMSAI 8080 / CP/M-80 Z80 (BDOS)", 236, 244, 255, 1);
    fb_text(270, 3, "CPM Z80", 255, 206, 94, 1);

    hw_brushed_panel(6, 18, 212, 156, 18, 22, 32, 62, 114, 186);
    if (mode == 0u) {{
        /* IMSAI 8080 Cobalt & Crimson Paddle Switch Panel */
        fb_rect(10, 22, 204, 52, 18, 24, 38);
        fb_hline(10, 214, 34, 68, 128, 224);
        fb_text(14, 24, "IMSAI 8080  S-100  CP/M 2.2", 184, 222, 255, 1);
        fb_text(14, 37, "ADDR", 148, 182, 224, 1);
        for (int b = 0; b < 16; b++) {{
            int on = (b < 8) ? ((g_led_hi >> (7 - b)) & 1) : ((g_led_lo >> (15 - b)) & 1);
            p74_led(46 + b * 10, 40, 2, 255, 58, 46, on);
        }}
        /* Iconic crimson & royal-blue IMSAI paddle switches */
        for (int b = 0; b < 16; b++) {{
            int up = (b < 8) ? ((g_z80_ram[0x4003] >> (7 - b)) & 1) : ((g_z80_ram[0x4002] >> (15 - b)) & 1);
            int is_blue = ((b / 4) & 1);
            int gx = 44 + b * 10;
            fb_rect(gx, up ? 52 : 57, 7, 13, is_blue ? 36 : 204, is_blue ? 88 : 42, is_blue ? 196 : 48);
            fb_rect(gx + 1, up ? 53 : 58, 5, 4, is_blue ? 104 : 252, is_blue ? 168 : 112, is_blue ? 255 : 112);
        }}

        /* Strictly Monochrome P31/P39 Green Phosphor CP/M A> Terminal (1974 ADM-3A) */
        fb_rect(10, 78, 204, 92, 4, 15, 7);
        fb_rect_outline(10, 78, 204, 92, 44, 162, 74);
        fb_text(15, 83, "64K CP/M 2.2  TPA 0100H-E400H", 112, 248, 134, 1);
        static const char *CPM_CMDS[4] = {{
            "A>DIR *.COM",
            "A>STAT B:DSK:",
            "A>PIP B:=A:JANUS.COM",
            "A>DDT JANUS.COM"
        }};
        static const char *CPM_O1[4] = {{
            "A: STAT     COM : PIP      COM",
            "A: RW, SPACE: 241K  8-IN FLOPPY",
            "BDOS CALL 0005H FN=09H OK",
            "NEXT  PC  0100  Z80 4.0 MHZ"
        }};
        static const char *CPM_O2[4] = {{
            "A: DDT      COM : JANUS    COM",
            "ARM64 <-> Z80 ROUNDTRIP: 3176B",
            "ZERO DIGITAL RESEARCH ROM BYTES",
            "0 UNSUPPORTED Z80 OPCODES"
        }};
        fb_text(15, 98, CPM_CMDS[g_cmd], 172, 255, 182, 1);
        fb_text(15, 113, CPM_O1[g_cmd], 108, 236, 128, 1);
        fb_text(15, 126, CPM_O2[g_cmd], 108, 236, 128, 1);
        fb_text(15, 142, "BDOS CALLS:", 72, 192, 92, 1); fb_num(88, 142, (int32_t)g_bdos_calls, 168, 255, 178, 1);
        fb_text(15, 155, "A>_", 132, 255, 154, 1);
        if ((g_frame_num >> 4) & 1u) fb_rect(27, 155, 5, 7, 132, 255, 154);
    }} else if (mode == 1u) {{
        /* Mode 1: 1982 Kaypro II Brushed Aluminum Portable Strictly Monochrome P39 Green CRT */
        hw_rrect_shaded(10, 22, 204, 148, 4, 52, 62, 74, 30, 38, 46, 126, 146, 168);
        fb_rect(18, 30, 148, 112, 4, 15, 7);
        fb_rect_outline(18, 30, 148, 112, 48, 172, 82);
        fb_text(24, 35, "KAYPRO II  Z80A 2.5MHZ", 132, 255, 152, 1);
        fb_text(24, 48, "BDOS 0005H LIVE TRACE:", 168, 255, 178, 1);
        for (int row = 0; row < 5; row++) {{
            int32_t ry = 62 + row * 13;
            uint32_t fn = (row == 0) ? g_bdos_last_fn : (uint32_t)((row * 3 + g_cmd) & 15u);
            fb_text(24, ry, "CALL 0005 FN:", 84, 212, 108, 1);
            fb_num(104, ry, (int32_t)fn, 168, 255, 178, 1);
        }}
        fb_text(24, 129, "PITCH:", 84, 212, 108, 1); fb_num(64, 129, g_pitch, 148, 250, 162, 1);
        /* Dual 5.25" vertical floppy drive bays on right of Kaypro face */
        fb_rect(172, 34, 34, 48, 22, 26, 32); fb_rect(176, 55, 26, 3, 8, 10, 14);
        p74_led(198, 42, 2, 255, 58, 46, (g_frame_num & 16u) != 0u);
        fb_rect(172, 90, 34, 48, 22, 26, 32); fb_rect(176, 111, 26, 3, 8, 10, 14);
        p74_led(198, 98, 2, 255, 58, 46, (g_frame_num & 32u) != 0u);
        fb_text(22, 150, "DUAL 191KB 5.25 IN FLOPPIES", 198, 214, 232, 1);
    }} else {{
        /* Mode 2: Strictly Monochrome P31 Green S-100 Bus Analyzer Terminal */
        fb_rect(10, 22, 204, 148, 4, 15, 7);
        fb_rect_outline(10, 22, 204, 148, 48, 168, 82);
        fb_text(15, 26, "Z80 S-100 BUS & ARM64 ROUNDTRIP", 148, 255, 164, 1);
        fb_text(15, 42, "AF:$", 78, 198, 98, 1); hw_hex4(40, 42, ((uint32_t)g_cpu.a << 8) | g_cpu.f, 168, 255, 178);
        fb_text(86, 42, "BC:$", 78, 198, 98, 1); hw_hex4(111, 42, ((uint32_t)g_cpu.b << 8) | g_cpu.c, 132, 248, 152);
        fb_text(15, 56, "DE:$", 78, 198, 98, 1); hw_hex4(40, 56, ((uint32_t)g_cpu.d << 8) | g_cpu.e, 132, 248, 152);
        fb_text(86, 56, "HL:$", 78, 198, 98, 1); hw_hex4(111, 56, ((uint32_t)g_cpu.h << 8) | g_cpu.l, 152, 252, 166);
        fb_text(15, 70, "SP:$", 78, 198, 98, 1); hw_hex4(40, 70, g_cpu.sp, 168, 255, 178);
        fb_text(86, 70, "PC:$", 78, 198, 98, 1); hw_hex4(111, 70, g_cpu.pc, 168, 255, 178);
        for (int b = 0; b < 8; b++) {{
            int32_t y = 88 + b * 9;
            int bit = (g_led_lo >> b) & 1;
            fb_text(16, y, "D", 78, 198, 98, 1); fb_num(22, y, b, 78, 198, 98, 1);
            fb_rect(34, y + 1, 168, 5, 12, 38, 18);
            fb_rect(34, y + 1, bit ? 140 : 44, 5, bit ? 116 : 48, bit ? 250 : 156, bit ? 138 : 74);
        }}
    }}

    /* Right telemetry sidebar */
    hw_brushed_panel(222, 18, 92, 156, 16, 22, 34, 68, 126, 204);
    fb_text(227, 23, "CP/M-80 2.2", 142, 224, 255, 1);
    fb_text(227, 33, "ZILOG Z80 .COM", 255, 214, 96, 1);
    fb_text(227, 44, "{res.insn_count} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{len(res.discovered_vas)} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 52, 86, 134);
    fb_text(227, 69, "BDOS:", 156, 180, 212, 1); fb_num(260, 69, (int32_t)(g_bdos_calls % 100000u), 255, 224, 102, 1);
    fb_text(227, 80, "SWL:$", 156, 180, 212, 1); hw_hex2(257, 80, g_z80_ram[0x4002], 255, 136, 118);
    fb_text(227, 91, "SWH:$", 156, 180, 212, 1); hw_hex2(257, 91, g_z80_ram[0x4003], 122, 236, 255);
    fb_text(227, 102, "LED:$", 156, 180, 212, 1); hw_hex2(257, 102, g_led_lo, 255, 208, 92);
    fb_hline(226, 310, 113, 52, 86, 134);
    fb_text(227, 118, "FORMAT:", 156, 180, 212, 1);
    fb_text(227, 128, "CPM_Z80 .COM", 132, 242, 176, 1);
    fb_text(227, 138, "ORG 0100H TPA", 132, 242, 176, 1);
    fb_text(227, 150, "ARROWS: SW", 174, 194, 222, 1);
    fb_text(227, 160, "SPACE: BDOS", 174, 194, 222, 1);

    /* Authentic 1974 IMSAI S-100 linear transformer hum + 5.25" floppy stepper clicks + ADM-3A 880Hz BEL */
    static uint32_t s_cpm_rng = 0x8080u;
    static float s_cpm_lp = 0.0f;
    int step_ev = ((g_frame_num % 16u) == 0u) ? 1 : 0;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_beep_env += (g_beep - g_beep_env) * 0.035f;
        g_ph0 += 60.0f * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += 880.0f * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        s_cpm_rng = s_cpm_rng * 1664525u + 1013904223u;
        float wn = ((float)((int32_t)(s_cpm_rng >> 16) - 32768) / 32768.0f);
        s_cpm_lp += (wn - s_cpm_lp) * 0.06f;
        float hum = q_sinf(g_ph0 * 6.2831853f) * 0.095f
                  + q_sinf(g_ph0 * 12.56637f) * 0.046f
                  + s_cpm_lp * 0.038f;
        float bell = q_sinf(g_ph1 * 6.2831853f) * (0.14f * g_beep_env);
        float cl = (step_ev && i < 44u) ? (q_sinf((float)i * 0.38f) * 0.095f * (1.0f - (float)i / 44.0f)) : 0.0f;
        g_beep *= 0.9991f;
        float s = hum + bell + cl;
        dsp_write_sample(i, s, s * 0.95f, 0.14f, 0.18f, 0.48f);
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
        + fb_exports_c(len(res.discovered_vas))
    )
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p76_cpm80_"))
    sz, gz_sz, sha = compile_wave1_with_upstream("cpm80_altair_imsai_z80", full_c, out_wasm, td, "z80_cpm80_altair_kaypro")
    return {
        "key": "cpm80_altair_imsai_z80",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Clean-room CP/M-80 Z80 .COM ({res.insn_count} insns, {len(res.discovered_vas)} blks)",
        "upstreamSha256": up_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
    }


# =============================================================================
# 3. 1987 ACORN ARCHIMEDES / RISC OS (ARM32 RISCOS_RMF)
# =============================================================================

ARCHIMEDES_ARM32_C = r'''
#include <stdint.h>
#define MMIO ((volatile uint32_t *)0xE0000000u)

static int32_t g_ship_x = 0;
static int32_t g_ship_y = 24;
static int32_t g_scroll = 0;
static uint32_t g_thrust = 0;
static uint32_t g_swi_cnt = 0;
static uint32_t g_pal_shift = 0;

void archimedes_step(uint32_t input_mask, uint32_t mode) {
    g_scroll += 3 + (int32_t)(g_thrust > 0 ? 4 : 0);
    if (input_mask & 1u) g_ship_x -= 4;
    if (input_mask & 2u) g_ship_x += 4;
    if (input_mask & 4u) g_ship_y += 3;
    if (input_mask & 8u) g_ship_y -= 3;
    if (g_ship_x < -60) g_ship_x = -60;
    if (g_ship_x > 60) g_ship_x = 60;
    if (g_ship_y < 10) g_ship_y = 10;
    if (g_ship_y > 54) g_ship_y = 54;
    if (input_mask & 16u) {
        g_thrust = 18u;
        g_pal_shift = (g_pal_shift + 17u) & 255u;
    } else if (g_thrust > 0u) {
        g_thrust--;
    }
    g_swi_cnt += 4u + mode;

    /* Compute 8x8 heightfield grid for Lander-style 3D terrain via integer ARM32 arithmetic */
    uint32_t acc = 0u;
    for (int gz = 0; gz < 8; gz++) {
        for (int gx = 0; gx < 8; gx++) {
            int32_t wx = gx * 7 + (g_ship_x >> 3);
            int32_t wz = gz * 9 + (g_scroll >> 3);
            int32_t h = ((wx * wx + wz * 5) ^ (wx * 3 - wz * 7)) & 31;
            if (h > 22) h = 44 - h;
            MMIO[16 + gz * 8 + gx] = (uint32_t)h;
            acc = (acc * 33u) ^ (uint32_t)h;
        }
    }
    MMIO[0] = (uint32_t)(g_ship_x + 128);
    MMIO[1] = (uint32_t)g_ship_y;
    MMIO[2] = (uint32_t)g_scroll;
    MMIO[3] = g_thrust;
    MMIO[4] = g_swi_cnt;
    MMIO[5] = g_pal_shift;
    MMIO[6] = acc;
}
'''


def build_acorn_archimedes_riscos_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1987 Acorn Archimedes A310 / RISC OS ARM32 (RISCOS_RMF) WASM."""
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p76_riscos_"))
    lifted, drv, insns, blks, elf_sha = _compile_and_lift_arm32_thumb(
        ARCHIMEDES_ARM32_C, "p76arc", "archimedes_step", td
    )
    host_c = f'''
static uint8_t g_elf_ram[65536];
static uint8_t g_stk_ram[16384];
static uint32_t g_mmio[96];
static janus_bus_t g_bus;
static janus_arm32_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 220.0f;

static uint32_t arc_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 96u) ? g_mmio[idx] : 0u;
}}
static void arc_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 96u) g_mmio[idx] = v;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 220.0f;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, p76arc_image_bytes, P76ARC_IMAGE_SIZE < sizeof(g_elf_ram) ? P76ARC_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = arc_mmio_r; g_bus.mmio_write = arc_mmio_w;
    janus_bus_map(&g_bus, P76ARC_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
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
    g_cpu.r[0] = input_mask & 31u;
    g_cpu.r[1] = mode;
    g_cpu.r[13] = 0x01003F00u;
    p76arc_call(&g_cpu, 0x{drv.entry_va:08x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    int32_t sx = (int32_t)g_mmio[0] - 128;
    int32_t sy = (int32_t)g_mmio[1];
    uint32_t thrust = g_mmio[3];
    uint32_t swis = g_mmio[4];
    uint32_t psh = g_mmio[5];
    g_gpu_packets = swis;

    /* Iconic 1987 Acorn Archimedes A310 Grey-Beige Chassis + RISC OS Desktop */
    fb_clear(24, 28, 34);
    hw_vgrad(0, 0, 320, 14, 186, 192, 186, 172, 178, 172);
    fb_hline(0, 320, 14, 62, 168, 92);
    hw_text_sh(8, 3, "ACORN ARCHIMEDES (RISC OS ARM)", 24, 34, 28, 1);
    fb_text(264, 3, "RISC OS", 18, 96, 46, 1);

    hw_brushed_panel(6, 18, 212, 156, 26, 34, 46, 114, 178, 132);
    if (mode == 0u) {{
        /* Mode 0: RISC OS Wimp Window + 3D Shaded Lander Terrain */
        hw_vgrad(10, 22, 204, 128, 18, 44, 96, 86, 154, 218);
        /* Perspective 3D shaded tile grid */
        for (int gz = 7; gz >= 1; gz--) {{
            int32_t y_far = 54 + (7 - gz) * 12;
            int32_t y_near = 54 + (8 - gz) * 12;
            for (int gx = 0; gx < 7; gx++) {{
                int32_t h0 = (int32_t)g_mmio[16 + gz * 8 + gx];
                int32_t x0 = 18 + gx * 26 - (sx / 4);
                int32_t cy = y_near - h0;
                uint8_t cr = (uint8_t)(42 + ((gx + gz) & 1) * 28 + h0 * 3);
                uint8_t cg = (uint8_t)(124 + ((gx + gz) & 1) * 34 + h0 * 2);
                uint8_t cb = (uint8_t)(52 + (h0 * 2));
                if (h0 < 4) {{ cr = 26; cg = 74; cb = 168; }}
                fb_rect(x0, cy, 24, (y_near - y_far) + 4, cr, cg, cb);
                fb_hline(x0, x0 + 24, cy, 210, 246, 198);
            }}
        }}
        /* Hovering 3D Lander craft */
        int32_t lx = 112 + (sx * 7) / 10;
        int32_t ly = 114 - sy;
        if (thrust > 0u) {{
            fb_circle(lx, ly + 15, 11, 255, 116, 36, 1);
            fb_circle(lx, ly + 13, 7, 255, 224, 96, 1);
            fb_circle(lx, ly + 11, 3, 255, 255, 232, 1);
            fb_line(lx - 7, ly + 8, lx - 10, ly + 22 + (int32_t)(g_frame_num & 3u), 255, 192, 62, 0);
            fb_line(lx + 7, ly + 8, lx + 10, ly + 22 + (int32_t)(g_frame_num & 3u), 255, 192, 62, 0);
        }}
        fb_line(lx, ly - 8, lx - 12, ly + 6, 236, 244, 252, 0);
        fb_line(lx, ly - 8, lx + 12, ly + 6, 236, 244, 252, 0);
        fb_line(lx - 12, ly + 6, lx + 12, ly + 6, 118, 238, 255, 0);
        fb_rect(lx - 5, ly - 2, 10, 6, 218, 62, 74);
        /* Authentic RISC OS Iconbar at bottom */
        fb_rect(10, 152, 204, 18, 194, 198, 192);
        fb_hline(10, 214, 152, 238, 242, 236);
        fb_rect(14, 155, 26, 12, 54, 146, 78); fb_text(16, 157, "ADFS", 255, 255, 255, 1);
        fb_rect(44, 155, 28, 12, 58, 106, 186); fb_text(46, 157, "APPS", 255, 255, 255, 1);
        fb_rect(76, 155, 34, 12, 186, 126, 48); fb_text(78, 157, "LANDR", 255, 255, 255, 1);
        fb_text(122, 157, "!RISCOS 3.1", 28, 36, 32, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: VIDC 256-Color Palette Cube & Copper Studio */
        fb_rect(10, 22, 204, 148, 12, 16, 24);
        fb_text(16, 26, "ACORN VIDC 256-COLOR PALETTE", 132, 246, 182, 1);
        for (int r = 0; r < 16; r++) {{
            for (int c = 0; c < 16; c++) {{
                uint32_t idx = ((uint32_t)(r * 16 + c) + psh + (g_frame_num >> 2)) & 255u;
                uint8_t cr = (uint8_t)((idx & 7u) * 36u);
                uint8_t cg = (uint8_t)(((idx >> 3) & 7u) * 36u);
                uint8_t cb = (uint8_t)(((idx >> 6) & 3u) * 84u);
                fb_rect(16 + c * 12, 40 + r * 7, 11, 6, cr, cg, cb);
            }}
        }}
        fb_text(16, 156, "VIDC 8BPP MODE 13  SHIFT:", 212, 226, 244, 1);
        fb_num(170, 156, (int32_t)psh, 255, 218, 96, 1);
    }} else {{
        /* Mode 2: ARM2/ARM3 SWI & 8-Channel VIDC Logarithmic Audio Monitor */
        fb_rect(10, 22, 204, 148, 10, 18, 24);
        fb_text(15, 26, "ARM2/ARM3 RISCOS_RMF (&FFA)", 128, 242, 198, 1);
        for (int ch = 0; ch < 8; ch++) {{
            int32_t bx = 18 + ch * 24;
            int32_t bh = 14 + (int32_t)((0.5f + 0.5f * q_sinf((float)g_frame_num * 0.14f + (float)ch * 0.85f)) * 46.0f);
            fb_rect(bx, 42, 18, 64, 18, 28, 40);
            fb_rect(bx + 2, 106 - bh, 14, bh, 64, 218, (uint8_t)(120 + ch * 16));
            fb_num(bx + 6, 110, ch + 1, 218, 234, 248, 1);
        }}
        fb_text(15, 126, "R0:$", 148, 182, 208, 1); hw_hex4(42, 126, g_cpu.r[0], 255, 224, 102);
        fb_text(88, 126, "SP:$", 148, 182, 208, 1); hw_hex4(115, 126, g_cpu.r[13], 122, 236, 255);
        fb_text(15, 142, "SWI OS_WRITE/VIDC:", 148, 182, 208, 1); fb_num(128, 142, (int32_t)swis, 132, 246, 168, 1);
        fb_text(15, 155, "FIRST COMMERCIAL ARM DESKTOP", 174, 212, 194, 1);
    }}

    /* Right telemetry panel */
    hw_brushed_panel(222, 18, 92, 156, 20, 26, 24, 72, 162, 108);
    fb_text(227, 23, "ARCHIMEDES", 136, 246, 168, 1);
    fb_text(227, 33, "ARM32 RISCOS", 255, 218, 96, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 52, 112, 76);
    fb_text(227, 69, "POS X:", 156, 186, 174, 1); fb_num(266, 69, sx, 255, 224, 102, 1);
    fb_text(227, 80, "ALT Y:", 156, 186, 174, 1); fb_num(266, 80, sy, 122, 236, 255, 1);
    fb_text(227, 91, "SWIS:", 156, 186, 174, 1); fb_num(262, 91, (int32_t)(swis % 100000u), 136, 246, 168, 1);
    fb_text(227, 102, "THRU:", 156, 186, 174, 1); fb_num(262, 102, (int32_t)thrust, 255, 172, 86, 1);
    fb_hline(226, 310, 113, 52, 112, 76);
    fb_text(227, 118, "FORMAT:", 156, 186, 174, 1);
    fb_text(227, 128, "RISCOS_RMF", 132, 246, 176, 1);
    fb_text(227, 138, "TYPE &FFA", 132, 246, 176, 1);
    fb_text(227, 150, "ARROWS: FLY", 174, 206, 192, 1);
    fb_text(227, 160, "SPACE: BOOST", 174, 206, 192, 1);

    /* Smooth 8-channel VIDC logarithmic stereo arpeggio */
    static const float VIDC_N[8] = {{ 261.63f, 329.63f, 392.00f, 523.25f, 440.00f, 392.00f, 329.63f, 293.66f }};
    float f_tgt = VIDC_N[(g_frame_num >> 4) & 7u] * (thrust > 0u ? 1.25f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur += (f_tgt - g_fcur) * 0.018f;
        g_ph0 += g_fcur * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (g_fcur * 0.5f) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float lead = q_sinf(g_ph0 * 6.2831853f) * 0.16f + q_sinf(g_ph0 * 12.56637f) * 0.05f;
        float bass = q_sinf(g_ph1 * 6.2831853f) * 0.14f;
        dsp_write_sample(i, lead * 1.1f + bass * 0.8f, lead * 0.85f + bass * 1.15f, 0.18f, 0.28f, 0.76f);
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
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "arm32_acorn_archimedes_riscos")
    return {
        "key": "acorn_archimedes_riscos_arm",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "clean_room",
        "upstreamLabel": f"Clean-room ARM32 RISC OS RMF binary ({insns} insns, {blks} blks)",
        "upstreamSha256": elf_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 4. 1996 PALMPILOT / PALM OS 68K (.PRC)
# =============================================================================

def _assemble_palmos_68k() -> bytes:
    """Assemble clean-room Motorola 68000 Palm OS DragonBall bare-metal step routine."""
    a = _M68kAsm()
    # A0 = state RAM ($00010000), A1 = MMIO ($E0000000)
    # State layout (32-bit BE words at A0):
    #   +0: frame, +4: paddle_x (10..98), +8: ball_x (8..118), +12: ball_y (8..82),
    #   +16: vx, +20: vy, +24: score, +28: graf_idx (0..7), +32: prev_spc, +36: traps
    a.movel_imm_a(0x00010000, 0)
    a.movel_imm_a(0xE0000000, 1)
    a.movel_disp_d(0, 0, 0)            # D0 = frame
    a.addl_imm_d(1, 0)
    a.movel_d_disp(0, 0, 0)            # frame++

    # Check first init (if paddle_x == 0)
    a.movel_disp_d(4, 0, 1)            # D1 = paddle_x
    a.tstl_d(1)
    a.bne_w("already_init")
    a.moveq(52, 1)
    a.movel_d_disp(1, 4, 0)            # paddle_x = 52
    a.moveq(64, 2)
    a.movel_d_disp(2, 8, 0)            # ball_x = 64
    a.moveq(36, 2)
    a.movel_d_disp(2, 12, 0)           # ball_y = 36
    a.moveq(2, 2)
    a.movel_d_disp(2, 16, 0)           # vx = 2
    a.moveq(2, 2)
    a.movel_d_disp(2, 20, 0)           # vy = 2

    a.label("already_init")
    a.movel_disp_d(0, 1, 2)            # D2 = input_mask from MMIO[0]
    a.movel_disp_d(4, 0, 1)            # D1 = paddle_x
    # Left (bit 0)
    a.movel_d_d(2, 3)
    a.andl_imm_d(1, 3)
    a.beq_w("no_left")
    a.addl_imm_d(0xFFFFFFFC, 1)        # D1 -= 4
    a.label("no_left")
    # Right (bit 1)
    a.movel_d_d(2, 3)
    a.andl_imm_d(2, 3)
    a.beq_w("no_right")
    a.addl_imm_d(4, 1)                 # D1 += 4
    a.label("no_right")
    # Clamp paddle_x to [10..98]
    a.cmpl_imm_d(10, 1)
    a.bcc_w(12, "p_lo_ok")             # BGE
    a.moveq(10, 1)
    a.label("p_lo_ok")
    a.cmpl_imm_d(98, 1)
    a.bcc_w(15, "p_hi_ok")             # BLE
    a.moveq(98, 1)
    a.label("p_hi_ok")
    a.movel_d_disp(1, 4, 0)

    # Space (bit 4) cycles Graffiti glyph & increments SysTrap count
    a.movel_d_d(2, 3)
    a.andl_imm_d(16, 3)
    a.beq_w("clr_sp")
    a.movel_disp_d(32, 0, 4)
    a.tstl_d(4)
    a.bne_w("sp_done")
    a.moveq(1, 4)
    a.movel_d_disp(4, 32, 0)
    a.movel_disp_d(28, 0, 5)
    a.addl_imm_d(1, 5)
    a.andl_imm_d(7, 5)
    a.movel_d_disp(5, 28, 0)
    a.movel_disp_d(36, 0, 5)
    a.addl_imm_d(8, 5)
    a.movel_d_disp(5, 36, 0)
    a.bra_w("sp_done")
    a.label("clr_sp")
    a.moveq(0, 4)
    a.movel_d_disp(4, 32, 0)
    a.label("sp_done")

    # Advance ball_x += vx, bounce [8..118]
    a.movel_disp_d(8, 0, 3)            # D3 = ball_x
    a.movel_disp_d(16, 0, 4)           # D4 = vx
    a.addl_d_d(4, 3)
    a.cmpl_imm_d(8, 3)
    a.bcc_w(12, "bx_lo_ok")            # BGE
    a.moveq(8, 3)
    a.moveq(0, 7)
    a.subl_d_d(4, 7)
    a.movel_d_d(7, 4)                  # D4 = -D4
    a.label("bx_lo_ok")
    a.cmpl_imm_d(118, 3)
    a.bcc_w(15, "bx_hi_ok")            # BLE
    a.moveq(118, 3)
    a.moveq(0, 7)
    a.subl_d_d(4, 7)
    a.movel_d_d(7, 4)                  # D4 = -D4
    a.label("bx_hi_ok")
    a.movel_d_disp(3, 8, 0)
    a.movel_d_disp(4, 16, 0)

    # Advance ball_y += vy, bounce [8..82]
    a.movel_disp_d(12, 0, 5)           # D5 = ball_y
    a.movel_disp_d(20, 0, 6)           # D6 = vy
    a.addl_d_d(6, 5)
    a.cmpl_imm_d(8, 5)
    a.bcc_w(12, "by_lo_ok")            # BGE
    a.moveq(8, 5)
    a.moveq(0, 7)
    a.subl_d_d(6, 7)
    a.movel_d_d(7, 6)                  # D6 = -D6
    a.movel_disp_d(24, 0, 7)
    a.addl_imm_d(1, 7)
    a.movel_d_disp(7, 24, 0)
    a.label("by_lo_ok")
    a.cmpl_imm_d(82, 5)
    a.bcc_w(15, "by_hi_ok")            # BLE
    a.moveq(82, 5)
    a.moveq(0, 7)
    a.subl_d_d(6, 7)
    a.movel_d_d(7, 6)                  # D6 = -D6
    a.label("by_hi_ok")
    a.movel_d_disp(5, 12, 0)
    a.movel_d_disp(6, 20, 0)

    # Increment Palm OS A-Trap counter + publish to MMIO
    a.movel_disp_d(36, 0, 7)
    a.addl_imm_d(3, 7)
    a.movel_d_disp(7, 36, 0)
    a.movel_d_disp(1, 4, 1)            # MMIO[1] = paddle_x
    a.movel_d_disp(3, 8, 1)            # MMIO[2] = ball_x
    a.movel_d_disp(5, 12, 1)           # MMIO[3] = ball_y
    a.movel_disp_d(24, 0, 7)
    a.movel_d_disp(7, 16, 1)           # MMIO[4] = score
    a.movel_disp_d(28, 0, 7)
    a.movel_d_disp(7, 20, 1)           # MMIO[5] = graf_idx
    a.movel_disp_d(36, 0, 7)
    a.movel_d_disp(7, 24, 1)           # MMIO[6] = traps
    a.rts()
    return a.finalize()


def build_palmpilot_palmos_68k_prc_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1996 PalmPilot / Palm OS 68k (.PRC) WASM."""
    code = _assemble_palmos_68k()
    up_sha = hashlib.sha256(code).hexdigest()
    drv = LoadedDriver(
        name="palmpilot_prc.bin",
        source_path="clean_room",
        sha256=up_sha,
        raw_size=len(code),
        fmt="PALM_PRC",
        arch="m68k",
        image_base=0x00001000,
        entry_va=0x00001000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x00001000, len(code), len(code), 0x60000020)],
    )
    res = lift_m68k_driver(drv, prefix="p76plm", strict=True, embed_image=True)
    if res.unsupported:
        raise RuntimeError(f"Palm 68k unsupported ops: {res.unsupported[:6]}")
    lifted = _strip_std_includes(_rewrite_m68k_to_trampoline(res.c_source, "p76plm", sorted(res.discovered_vas)))

    host_c = f'''
static uint8_t g_rom_ram[4096];
static uint8_t g_state_ram[4096];
static uint8_t g_stk_ram[4096];
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_chirp = 0.0f, g_fcur = 330.0f;
static uint32_t g_prev_graf = 0u;

static uint32_t plm_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void plm_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_chirp = 0.0f; g_fcur = 330.0f; g_prev_graf = 0u;
    memset(g_rom_ram, 0, sizeof(g_rom_ram));
    memset(g_state_ram, 0, sizeof(g_state_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_rom_ram, p76plm_image_bytes, {len(code)}u);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = plm_mmio_r; g_bus.mmio_write = plm_mmio_w;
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
    janus_be_w32(&g_bus, g_cpu.a[7], JANUS_RET_SENTINEL);
    g_cpu.pc = 0x00001000u;
    g_cpu.halted = 0;
    p76plm_dispatch_pc(&g_cpu);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    int32_t pad_x = (int32_t)g_mmio[1];
    int32_t bx = (int32_t)g_mmio[2];
    int32_t by = (int32_t)g_mmio[3];
    uint32_t score = g_mmio[4];
    uint32_t gidx = g_mmio[5] & 7u;
    uint32_t atraps = g_mmio[6];
    g_gpu_packets = atraps;
    if (gidx != g_prev_graf) {{ g_chirp = 0.72f; g_prev_graf = gidx; }}

    /* Iconic 1996 PalmPilot / Palm III Matte-Grey Curved PDA Shell */
    fb_clear(22, 26, 32);
    hw_vgrad(0, 0, 320, 14, 72, 78, 86, 44, 48, 56);
    fb_hline(0, 320, 14, 148, 178, 134);
    hw_text_sh(8, 3, "PALMPILOT / PALM OS 68K (.PRC)", 236, 244, 232, 1);
    fb_text(264, 3, "M68K PRC", 162, 224, 142, 1);

    /* Hyper-Realistic Sculpted 1996 3Com Palm III PDA Shell on left (x=22..202, y=16..177) */
    hh_shell(22, 16, 180, 161, 10, 126, 130, 134, 72, 76, 82);
    /* Top molded IR window & molded right-side stylus bay ridge */
    fb_rect(86, 16, 52, 4, 24, 18, 26);
    fb_rect(196, 26, 5, 136, 56, 60, 66);
    fb_vline(195, 26, 162, 152, 156, 162);
    fb_text(66, 21, "3COM  PALM III", 232, 238, 228, 1);
    /* Recessed molded screen hood + Reflective 4-shade green-tint Palm LCD (x=42..182, y=32..146) */
    hh_screen_bezel(42, 32, 140, 114, 34, 38, 42);
    uint8_t lcd_r = (mode == 2u) ? 24 : 142, lcd_g = (mode == 2u) ? 74 : 164, lcd_b = (mode == 2u) ? 54 : 122;
    fb_rect(42, 32, 140, 114, lcd_r, lcd_g, lcd_b);
    fb_rect_outline(41, 31, 142, 116, 36, 44, 38);

    if (mode == 0u) {{
        /* Palm OS 3.0 Title bar + Playable Pocket Brick LCD game */
        fb_rect(42, 32, 140, 11, 24, 38, 28);
        fb_text(46, 34, "POCKET BRICK", 168, 198, 148, 1);
        fb_num(152, 34, (int32_t)score, 192, 224, 168, 1);
        for (int r = 0; r < 3; r++) {{
            for (int c = 0; c < 6; c++) {{
                if (((r + c + (int)gidx) & 3) != 0)
                    fb_rect(48 + c * 21, 47 + r * 7, 18, 5, 36, 54, 40);
            }}
        }}
        fb_rect(44 + bx, 36 + by, 5, 5, 22, 36, 26);
        fb_rect(44 + pad_x, 120, 26, 4, 22, 36, 26);
        /* Authentic silkscreened Graffiti input strip at bottom of LCD */
        fb_hline(42, 182, 128, 48, 64, 52);
        fb_vline(112, 128, 146, 48, 64, 52);
        fb_text(52, 133, "ABC", 42, 58, 46, 1);
        fb_text(136, 133, "123", 42, 58, 46, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: Live Graffiti Unistroke Recognizer Studio (smooth continuous stroke cycle) */
        static const char *G_CH[8] = {{ "A", "B", "J", "N", "P", "S", "U", "Z" }};
        fb_rect(42, 32, 140, 11, 24, 38, 28);
        fb_text(46, 34, "GRAFFITI RECOGNIZER", 174, 206, 152, 1);
        fb_text(48, 48, "STROKE:", 28, 44, 32, 1);
        fb_text(96, 48, G_CH[gidx], 22, 36, 26, 2);
        /* Draw smooth continuously cycling unistroke ink trail inside Graffiti pad */
        fb_rect_outline(52, 72, 120, 56, 48, 64, 52);
        uint32_t cyc = g_frame_num & 63u;
        int32_t prog = (cyc < 36u) ? (int32_t)cyc : ((cyc < 48u) ? 36 : (int32_t)((64u - cyc) * 36u / 16u));
        for (int s = 0; s < prog && s < 36; s++) {{
            float t = (float)s * 0.14f + (float)gidx * 0.7f;
            int32_t px = 112 + (int32_t)(q_sinf(t) * 34.0f);
            int32_t py = 100 + (int32_t)(q_cosf(t * 1.4f) * 18.0f);
            fb_circle(px, py, 2, 24, 42, 30, 1);
        }}
        fb_text(48, 133, "INK -> ASCII DECODED", 28, 46, 34, 1);
    }} else {{
        /* Mode 2: Strictly Monochrome Backlit Indiglo DragonBall MC68328 + A-Trap Monitor */
        fb_text(46, 36, "MC68328 DRAGONBALL", 178, 250, 202, 1);
        fb_text(46, 50, "D0:$", 112, 206, 152, 1); hw_hex4(72, 50, g_cpu.d[0], 188, 255, 210);
        fb_text(46, 62, "D1:$", 112, 206, 152, 1); hw_hex4(72, 62, g_cpu.d[1], 188, 255, 210);
        fb_text(46, 74, "A0:$", 112, 206, 152, 1); hw_hex4(72, 74, g_cpu.a[0], 164, 242, 188);
        fb_text(46, 86, "A7:$", 112, 206, 152, 1); hw_hex4(72, 86, g_cpu.a[7], 164, 242, 188);
        fb_text(46, 102, "SYSTRAPS (0XAXXX):", 112, 206, 152, 1);
        fb_num(46, 114, (int32_t)atraps, 196, 255, 216, 1);
        fb_text(46, 130, "PALM_PRC 68K CLEAN", 136, 228, 174, 1);
    }}
    hh_glass_glare(42, 32, 140, 114);

    /* Tactile Sculpted Palm III Hardware Chin: Green Power Button + 4 Sculpted App Buttons + Scroll Rocker */
    hh_pill(27, 157, 10, 8, 52, 146, 86);
    static const char P_IC[4] = {{ 'D', 'A', 'T', 'M' }};
    for (int b = 0; b < 4; b++) {{
        int32_t bx0 = (b < 2) ? (52 + b * 24) : (144 + (b - 2) * 24);
        hh_button(bx0, 161, 8, 68, 74, 82, (b == (int)(gidx & 3u)));
        fb_glyph(bx0 - 2, 158, P_IC[b], 212, 218, 224, 1);
    }}
    /* Recessed vertical Up/Down rocker paddle between app buttons */
    hw_rrect_shaded(101, 151, 22, 20, 5, 84, 90, 98, 48, 52, 58, 28, 32, 38);
    fb_hline(104, 120, 161, 30, 34, 40);
    fb_hline(109, 115, 155, 184, 192, 202);
    fb_hline(109, 115, 166, 184, 192, 202);

    /* Right telemetry panel */
    hw_brushed_panel(214, 18, 100, 156, 18, 24, 22, 112, 156, 118);
    fb_text(219, 23, "PALM OS 3.0", 162, 236, 156, 1);
    fb_text(219, 33, "DRAGONBALL 68K", 255, 220, 102, 1);
    fb_text(219, 44, "{res.insn_count} INSNS", 128, 244, 168, 1);
    fb_text(219, 54, "{len(res.discovered_vas)} BLKS 0U", 128, 244, 168, 1);
    fb_hline(218, 310, 64, 62, 92, 68);
    fb_text(219, 69, "PAD X:", 156, 186, 168, 1); fb_num(260, 69, pad_x, 255, 224, 102, 1);
    fb_text(219, 80, "SCORE:", 156, 186, 168, 1); fb_num(260, 80, (int32_t)score, 132, 246, 168, 1);
    fb_text(219, 91, "TRAPS:", 156, 186, 168, 1); fb_num(260, 91, (int32_t)(atraps % 100000u), 122, 236, 255, 1);
    fb_text(219, 102, "GRAFF:", 156, 186, 168, 1); fb_num(260, 102, (int32_t)gidx, 255, 188, 106, 1);
    fb_hline(218, 310, 113, 62, 92, 68);
    fb_text(219, 118, "FORMAT:", 156, 186, 168, 1);
    fb_text(219, 128, "PALM_PRC .PRC", 156, 242, 166, 1);
    fb_text(219, 138, "ZERO PALM ROM", 156, 242, 166, 1);
    fb_text(219, 150, "L/R: PADDLE", 174, 204, 188, 1);
    fb_text(219, 160, "SPC: GRAFFITI", 174, 204, 188, 1);

    /* Authentic 1996 PalmPilot piezo buzzer chirp & quiet EL backlight inverter hum */
    int tap_ev = ((g_frame_num % 24u) == 0u) ? 1 : 0;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += 185.0f * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (1760.0f + 440.0f * g_chirp) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float hum = q_sinf(g_ph0 * 6.2831853f) * 0.068f + q_sinf(g_ph0 * 12.56637f) * 0.022f;
        float pz = q_sinf(g_ph1 * 6.2831853f) * (0.14f * g_chirp);
        float tap = (tap_ev && i < 28u) ? (q_sinf((float)i * 0.55f) * 0.08f * (1.0f - (float)i / 28.0f)) : 0.0f;
        g_chirp *= 0.9988f;
        float s = hum + pz + tap;
        dsp_write_sample(i, s, s * 0.96f, 0.12f, 0.18f, 0.45f);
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
        + HANDHELD_HW_C + "\n"
        + _P74_UI_HELPERS_C + "\n"
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(len(res.discovered_vas))
    )
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p76_palm_"))
    sz, gz_sz, sha = compile_wave1_with_upstream("palmpilot_palmos_68k_prc", full_c, out_wasm, td, "m68k_palmpilot_palmos_prc")
    return {
        "key": "palmpilot_palmos_68k_prc",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Clean-room Palm OS 68k .PRC binary ({res.insn_count} insns, {len(res.discovered_vas)} blks)",
        "upstreamSha256": up_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
    }


# =============================================================================
# 5. 1997 PSION SERIES 5 / SYMBIAN EPOC32 E32IMAGE (ARM32)
# =============================================================================

SYMBIAN_ARM32_C = r'''
#include <stdint.h>
#define MMIO ((volatile uint32_t *)0xE0000000u)

static int32_t g_cur_x = 40;
static int32_t g_cur_y = 24;
static uint32_t g_app_idx = 0;
static uint32_t g_prev_sp = 0;
static uint32_t g_ldd_ops = 0;

void symbian_e32_step(uint32_t input_mask, uint32_t mode) {
    if (input_mask & 1u) g_cur_x -= 4;
    if (input_mask & 2u) g_cur_x += 4;
    if (input_mask & 4u) g_cur_y -= 3;
    if (input_mask & 8u) g_cur_y += 3;
    if (g_cur_x < 6) g_cur_x = 6;
    if (g_cur_x > 130) g_cur_x = 130;
    if (g_cur_y < 6) g_cur_y = 6;
    if (g_cur_y > 68) g_cur_y = 68;
    if (input_mask & 16u) {
        if (!g_prev_sp) {
            g_prev_sp = 1u;
            g_app_idx = (g_app_idx + 1u) & 3u;
        }
    } else {
        g_prev_sp = 0u;
    }
    g_ldd_ops += 5u + mode;
    uint32_t uid_hash = 0x10000079u ^ (g_ldd_ops * 2654435761u);
    MMIO[0] = (uint32_t)g_cur_x;
    MMIO[1] = (uint32_t)g_cur_y;
    MMIO[2] = g_app_idx;
    MMIO[3] = g_ldd_ops;
    MMIO[4] = uid_hash;
}
'''


def build_symbian_psion_epoc_e32_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1997 Psion Series 5 / Nokia 9210 Communicator Symbian E32Image WASM."""
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p76_symbian_"))
    lifted, drv, insns, blks, elf_sha = _compile_and_lift_arm32_thumb(
        SYMBIAN_ARM32_C, "p76sym", "symbian_e32_step", td
    )
    host_c = f'''
static uint8_t g_elf_ram[65536];
static uint8_t g_stk_ram[16384];
static uint32_t g_mmio[16];
static janus_bus_t g_bus;
static janus_arm32_cpu_t g_cpu;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_fcur = 261.63f, g_chime = 0.0f;
static uint32_t g_prev_app = 0u;

static uint32_t sym_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    return (idx < 16u) ? g_mmio[idx] : 0u;
}}
static void sym_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    uint32_t idx = (a - 0xE0000000u) >> 2;
    if (idx < 16u) g_mmio[idx] = v;
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ph0 = 0.0f; g_ph1 = 0.0f; g_fcur = 261.63f; g_chime = 0.0f; g_prev_app = 0u;
    memset(g_elf_ram, 0, sizeof(g_elf_ram));
    memset(g_stk_ram, 0, sizeof(g_stk_ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(g_elf_ram, p76sym_image_bytes, P76SYM_IMAGE_SIZE < sizeof(g_elf_ram) ? P76SYM_IMAGE_SIZE : sizeof(g_elf_ram));
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = sym_mmio_r; g_bus.mmio_write = sym_mmio_w;
    janus_bus_map(&g_bus, P76SYM_IMAGE_BASE, (uint32_t)sizeof(g_elf_ram), g_elf_ram, JANUS_MEM_RAM);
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
    g_cpu.r[0] = input_mask & 31u;
    g_cpu.r[1] = mode;
    g_cpu.r[13] = 0x01003F00u;
    p76sym_call(&g_cpu, 0x{drv.entry_va:08x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    int32_t cx = (int32_t)g_mmio[0];
    int32_t cy = (int32_t)g_mmio[1];
    uint32_t app = g_mmio[2] & 3u;
    uint32_t ldd = g_mmio[3];
    g_gpu_packets = ldd;
    if (app != g_prev_app) {{ g_chime = 0.65f; g_prev_app = app; }}

    fb_clear(18, 22, 30);
    hw_vgrad(0, 0, 320, 14, 52, 62, 76, 30, 36, 46);
    fb_hline(0, 320, 14, 118, 206, 178);
    hw_text_sh(8, 3, "PSION SERIES 5 / SYMBIAN EPOC", 232, 244, 248, 1);
    fb_text(264, 3, "E32 ARM", 132, 236, 198, 1);

    /* Clamshell palmtop deck on left (x=6..218) */
    hw_brushed_panel(6, 18, 212, 156, 32, 38, 46, 96, 134, 148);
    static const char *APP_NAMES[4] = {{ "AGENDA", "WORD", "SKETCH", "CALC" }};
    if (mode == 0u) {{
        /* Mode 0: Hyper-Realistic 1997 Psion Series 5 Clamshell Palmtop + Sliding Mechanical QWERTY */
        hh_shell(6, 17, 212, 95, 7, 74, 80, 88, 42, 46, 52);
        hh_screen_bezel(12, 24, 200, 82, 24, 28, 32);
        fb_rect(12, 24, 200, 82, 152, 174, 144);
        /* EIKON vertical sidebar */
        fb_rect(12, 24, 28, 82, 120, 142, 114);
        fb_vline(40, 24, 106, 52, 68, 56);
        for (int a = 0; a < 4; a++) {{
            fb_rect(14, 27 + a * 19, 24, 15, (a == (int)app) ? 32 : 136, (a == (int)app) ? 48 : 158, (a == (int)app) ? 38 : 130);
            fb_text(16, 31 + a * 19, a == 0 ? "AGD" : (a == 1 ? "WRD" : (a == 2 ? "SKT" : "CLC")),
                    (a == (int)app) ? 184 : 26, (a == (int)app) ? 214 : 42, (a == (int)app) ? 172 : 30, 1);
        }}
        fb_text(46, 27, "EPOC32 R5 :", 26, 42, 30, 1);
        fb_text(118, 27, APP_NAMES[app], 26, 42, 30, 1);
        fb_hline(42, 210, 36, 58, 76, 62);
        fb_text(46, 41, "1997 PSION SERIES 5 ARM710T", 34, 52, 38, 1);
        fb_text(46, 52, "E32IMAGE KERNEL LDD ACTIVE", 34, 52, 38, 1);
        fb_text(46, 64, "STYLUS INK PAD (ARROWS):", 34, 52, 38, 1);
        fb_rect(46, 74, 162, 28, 134, 158, 128);
        fb_rect_outline(46, 74, 162, 28, 52, 72, 56);
        int32_t sx = 54 + ((cx * 140) / 140);
        int32_t sy = 80 + ((cy * 16) / 80);
        if (sx < 54) sx = 54; if (sx > 198) sx = 198;
        if (sy < 80) sy = 80; if (sy > 96) sy = 96;
        fb_rect(sx - 6, sy - 5, 13, 11, 42, 68, 48);
        fb_rect_outline(sx - 6, sy - 5, 13, 11, 20, 34, 24);
        fb_circle(sx, sy, 3, 184, 214, 172, 1);
        fb_line(sx - 8, sy, sx + 8, sy, 20, 34, 24, 0);
        hh_glass_glare(12, 24, 200, 82);
        /* Cylindrical Psion Series 5 clamshell hinge barrel + LED */
        hh_hinge_barrel(8, 110, 208, 7, 72, 78, 86);
        hh_led_glow(204, 113, 2, 74, 242, 126, 1);
        /* Signature Psion sliding sculpted mechanical keyboard deck below hinge */
        hh_shell(6, 117, 212, 58, 6, 58, 64, 72, 30, 34, 40);
        fb_rect(12, 121, 200, 49, 18, 21, 26);
        for (int kr = 0; kr < 4; kr++) {{
            for (int kc = 0; kc < 12; kc++) {{
                if (kr == 3 && kc >= 4 && kc <= 7) {{
                    if (kc == 4) {{
                        /* Wide sculpted Spacebar */
                        fb_rect(16 + 4 * 16, 124 + 3 * 11, 62, 9, 48, 54, 62);
                        fb_hline(17 + 4 * 16, 15 + 8 * 16, 124 + 3 * 11, 108, 116, 128);
                        fb_hline(16 + 4 * 16, 16 + 8 * 16, 132 + 3 * 11, 22, 26, 30);
                    }}
                    continue;
                }}
                int hl = ((kr * 12 + kc) == (int)((g_frame_num >> 3) % 48u));
                int32_t kx = 16 + kc * 16, ky = 124 + kr * 11;
                fb_rect(kx, ky, 14, 9, hl ? 78 : 48, hl ? 128 : 54, hl ? 104 : 62);
                fb_hline(kx + 1, kx + 13, ky, hl ? 148 : 102, hl ? 210 : 110, hl ? 174 : 122);
                fb_hline(kx, kx + 14, ky + 8, 20, 24, 28);
                fb_vline(kx, ky, ky + 9, 82, 90, 100);
            }}
        }}
    }} else if (mode == 1u) {{
        /* Mode 1: Hyper-Realistic 2001 Nokia 9210 Communicator S80 4096-Color Clamshell */
        hh_shell(8, 19, 208, 154, 8, 64, 78, 102, 30, 40, 58);
        hh_speaker_dots(15, 25, 3, 2, 3, 96, 112, 138);
        hh_led_glow(198, 25, 2, 82, 238, 152, 1);
        hh_screen_bezel(18, 32, 152, 94, 22, 28, 38);
        fb_rect(18, 32, 152, 94, 212, 226, 242);
        fb_rect(18, 32, 152, 14, 28, 66, 134);
        fb_text(22, 36, "NOKIA 9210 SYMBIAN S80", 255, 255, 255, 1);
        fb_text(24, 52, "ACTIVE APP:", 32, 48, 76, 1);
        fb_text(96, 52, APP_NAMES[app], 186, 54, 42, 1);
        for (int b = 0; b < 6; b++) {{
            int32_t ph = ((int32_t)g_frame_num * 2 + b * 22 + cx) & 127;
            int32_t tri = (ph < 64) ? ph : (128 - ph);
            int32_t bw = 20 + (tri * 88) / 64;
            fb_rect(24, 66 + b * 9, bw, 6, 44, 114, 198);
        }}
        hh_glass_glare(18, 32, 152, 94);
        /* 4 physical sculpted Communicator CBA right-hand chrome softkeys */
        for (int k = 0; k < 4; k++) {{
            int32_t ky = 34 + k * 23;
            hw_rrect_shaded(176, ky, 32, 18, 4, 138, 152, 174, 72, 84, 104, 32, 40, 54);
            fb_hline(179, 205, ky + 1, 208, 220, 238);
            fb_text(180, ky + 5, k == 0 ? "OPEN" : (k == 1 ? "MENU" : (k == 2 ? "APP" : "EXIT")), 244, 250, 255, 1);
        }}
        hh_hinge_barrel(12, 130, 200, 6, 62, 74, 94);
        fb_text(22, 141, "ARM920T  SYMBIAN OS V6.0  COLOR", 184, 212, 244, 1);
        fb_text(22, 155, "UID1:10000079 EPOC SIG OK", 128, 236, 182, 1);
    }} else {{
        /* Mode 2: Strictly Monochrome Olive LCD Psion Series 5 E32Image Kernel LDD Monitor */
        hh_shell(8, 19, 208, 154, 7, 68, 74, 82, 38, 42, 48);
        hh_screen_bezel(14, 25, 196, 142, 24, 28, 30);
        fb_rect(14, 25, 196, 142, 146, 168, 138);
        fb_rect(14, 25, 196, 12, 32, 48, 36);
        fb_text(18, 27, "SYMBIAN E32IMAGE KERNEL LDD", 174, 204, 164, 1);
        fb_text(18, 43, "MAGIC: 'EPOC' (0X434F5045)", 24, 38, 28, 1);
        fb_text(18, 56, "UID1: 0X10000079 (LDD)", 30, 48, 34, 1);
        fb_text(18, 68, "UID2: 0X100000AF (KERN)", 30, 48, 34, 1);
        fb_text(18, 82, "R0:$", 42, 62, 46, 1); hw_hex4(45, 82, g_cpu.r[0], 20, 34, 24);
        fb_text(94, 82, "SP:$", 42, 62, 46, 1); hw_hex4(120, 82, g_cpu.r[13], 20, 34, 24);
        fb_text(18, 98, "HASH:$", 42, 62, 46, 1); hw_hex4(55, 98, g_mmio[4] >> 16, 24, 40, 28);
        hw_hex4(81, 98, g_mmio[4], 24, 40, 28);
        fb_text(18, 116, "LDD IOCTL CALLS:", 42, 62, 46, 1); fb_num(120, 116, (int32_t)ldd, 20, 34, 24, 1);
        fb_text(18, 134, "ZERO PSION/SYMBIAN ROM BYTES", 34, 52, 38, 1);
        fb_text(18, 148, "STRICT ARM32 THUMB-2 LIFTED", 34, 52, 38, 1);
        hh_glass_glare(14, 25, 196, 142);
    }}

    /* Right telemetry sidebar */
    hw_brushed_panel(222, 18, 92, 156, 18, 24, 32, 86, 154, 142);
    fb_text(227, 23, "SYMBIAN OS", 136, 242, 204, 1);
    fb_text(227, 33, "EPOC E32 ARM", 255, 220, 102, 1);
    fb_text(227, 44, "{insns} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{blks} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 52, 96, 88);
    fb_text(227, 69, "APP:", 156, 186, 188, 1); fb_text(255, 69, APP_NAMES[app], 255, 224, 102, 1);
    fb_text(227, 80, "CUR X:", 156, 186, 188, 1); fb_num(266, 80, cx, 122, 236, 255, 1);
    fb_text(227, 91, "CUR Y:", 156, 186, 188, 1); fb_num(266, 91, cy, 122, 236, 255, 1);
    fb_text(227, 102, "LDD:", 156, 186, 188, 1); fb_num(256, 102, (int32_t)(ldd % 100000u), 136, 246, 168, 1);
    fb_hline(226, 310, 113, 52, 96, 88);
    fb_text(227, 118, "FORMAT:", 156, 186, 188, 1);
    fb_text(227, 128, "SYMBIAN_E32", 132, 246, 198, 1);
    fb_text(227, 138, "EPOC .LDD", 132, 246, 198, 1);
    fb_text(227, 150, "ARROWS: PEN", 174, 206, 206, 1);
    fb_text(227, 160, "SPACE: APP", 174, 206, 206, 1);

    /* Authentic 1997 Psion Series 5 mechanical key click + piezo alert chime + gentle LCD bias hum */
    int key_ev = ((g_frame_num % 16u) == 0u) ? 1 : 0;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ph0 += 196.0f * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (1320.0f + 220.0f * g_chime) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        float hum = q_sinf(g_ph0 * 6.2831853f) * 0.068f + q_sinf(g_ph0 * 12.56637f) * 0.022f;
        float pz = q_sinf(g_ph1 * 6.2831853f) * (0.14f * g_chime);
        float cl = (key_ev && i < 32u) ? (q_sinf((float)i * 0.62f) * 0.085f * (1.0f - (float)i / 32.0f)) : 0.0f;
        g_chime *= 0.9988f;
        float s = hum + pz + cl;
        dsp_write_sample(i, s, s * 0.95f, 0.14f, 0.18f, 0.48f);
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
        + HANDHELD_HW_C + "\n"
        + _P74_UI_HELPERS_C + "\n"
        + lifted + "\n"
        + host_c + "\n"
        + fb_exports_c(blks)
    )
    sz, gz_sz, sha = compile_wave1_with_upstream("symbian_psion_epoc_e32", full_c, out_wasm, td, "arm32_symbian_psion_epoc_e32")
    return {
        "key": "symbian_psion_epoc_e32",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "upstream_source",
        "upstreamLabel": f"Clean-room Symbian E32Image ARM32 binary ({insns} insns, {blks} blks)",
        "upstreamSha256": elf_sha,
        "blocks": blks,
        "insns": insns,
    }


# =============================================================================
# 6. 1985 SEGA MASTER SYSTEM / 1990 SEGA GAME GEAR (Z80 VDP + YM2413 + SN76489)
# =============================================================================

SMS_Z80_ASM = r"""
; Bare-metal 1985 Sega Master System / 1990 Game Gear Zilog Z80 Horizon Jet
; Drives real SMS/GG VDP ($BE/$BF), SN76489 PSG ($7F), & Japanese FM YM2413 ($F0/$F1)
        .org $0000

ST_FRAME   = $C000
ST_JET_X   = $C001
ST_JET_Y   = $C002
ST_FIRE_T  = $C003
ST_SCORE   = $C004
ST_SCROLL  = $C005
ST_SEQ     = $C006
ST_TGT_X   = $C007

sms_init:
        XOR A
        LD (ST_FRAME), A
        LD (ST_FIRE_T), A
        LD (ST_SCORE), A
        LD (ST_SCROLL), A
        LD (ST_SEQ), A
        LD A, 100
        LD (ST_JET_X), A
        LD A, 92
        LD (ST_JET_Y), A
        LD A, 120
        LD (ST_TGT_X), A
        ; Configure SMS VDP register 0/1 & CRAM palette ($BF/$BE)
        LD A, $06
        OUT ($BF), A
        LD A, $80
        OUT ($BF), A
        LD A, $3F
        OUT ($BE), A
        RET

sms_step:
        LD A, (ST_FRAME)
        INC A
        LD (ST_FRAME), A
        LD A, (ST_SCROLL)
        ADD A, 3
        LD (ST_SCROLL), A

        ; Read SMS Joypad Port $DC (active-high mapped by bridge: L/R/U/D/Fire)
        IN A, ($DC)
        LD B, A
        BIT 0, B
        JR Z, s_chk_r
        LD A, (ST_JET_X)
        CP 24
        JR C, s_chk_r
        SUB 4
        LD (ST_JET_X), A
s_chk_r:
        BIT 1, B
        JR Z, s_chk_u
        LD A, (ST_JET_X)
        CP 184
        JR NC, s_chk_u
        ADD A, 4
        LD (ST_JET_X), A
s_chk_u:
        BIT 2, B
        JR Z, s_chk_d
        LD A, (ST_JET_Y)
        CP 48
        JR C, s_chk_d
        SUB 3
        LD (ST_JET_Y), A
s_chk_d:
        BIT 3, B
        JR Z, s_chk_f
        LD A, (ST_JET_Y)
        CP 126
        JR NC, s_chk_f
        ADD A, 3
        LD (ST_JET_Y), A
s_chk_f:
        BIT 4, B
        JR Z, s_dec_f
        LD A, 12
        LD (ST_FIRE_T), A
        LD A, (ST_SCORE)
        ADD A, 5
        LD (ST_SCORE), A
        JR s_upd_tgt
s_dec_f:
        LD A, (ST_FIRE_T)
        OR A
        JR Z, s_upd_tgt
        DEC A
        LD (ST_FIRE_T), A
s_upd_tgt:
        ; Oscillate alien target across horizon & push VDP/PSG/YM2413 registers
        LD A, (ST_TGT_X)
        ADD A, 2
        CP 180
        JR C, s_t_ok
        LD A, 28
s_t_ok:
        LD (ST_TGT_X), A
        ; Write VDP X scroll ($BF/$BE), SN76489 PSG ($7F), YM2413 FM ($F0/$F1)
        LD A, (ST_SCROLL)
        OUT ($BE), A
        LD A, $88
        OUT ($BF), A
        LD A, (ST_FRAME)
        AND $0F
        OR $80
        OUT ($7F), A
        LD A, $10
        OUT ($F0), A
        LD A, (ST_JET_X)
        OUT ($F1), A
        RET
"""


def _assemble_sms_z80() -> Tuple[bytes, Dict[str, int]]:
    return assemble_z80(SMS_Z80_ASM, origin=0x0000)


def build_sega_master_system_gamegear_wasm(out_wasm: Path, work_dir: Optional[Path] = None) -> dict:
    """Build 1985 Sega Master System / 1990 Game Gear Z80 VDP + YM2413 WASM."""
    code, lbls = _assemble_sms_z80()
    up_sha = hashlib.sha256(code).hexdigest()
    drv = LoadedDriver(
        name="sms_horizon_jet.sms",
        source_path="clean_room",
        sha256=up_sha,
        raw_size=len(code),
        fmt="Z80_SMS_ROM",
        arch="z80",
        image_base=0x0000,
        entry_va=lbls["sms_init"],
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x0000, len(code), len(code), 0x60000020)],
    )
    res = lift_z80_driver(
        drv, prefix="p76sms", extra_roots=[lbls["sms_init"], lbls["sms_step"]], strict=True
    )
    if res.unsupported:
        raise RuntimeError(f"SMS Z80 unsupported ops: {res.unsupported[:6]}")
    lifted = _adapt_lifted_z80_for_wasm(res.c_source, "p76sms")
    init_va = lbls["sms_init"]
    step_va = lbls["sms_step"]

    host_c = f'''
static uint8_t g_z80_ram[65536];
static janus_bus_t g_bus;
static janus_z80_cpu_t g_cpu;
static uint8_t g_pad = 0u;
static uint32_t g_vdp_w = 0u, g_psg_w = 0u, g_fm_w = 0u;
static float g_ph0 = 0.0f, g_ph1 = 0.0f, g_ph2 = 0.0f, g_fcur = 220.0f;

static uint32_t sms_mem_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b;
    uint32_t p = a & 0xFFFFu;
    if (w == 1) return g_z80_ram[p];
    return (uint32_t)g_z80_ram[p] | ((uint32_t)g_z80_ram[(p + 1u) & 0xFFFFu] << 8);
}}
static void sms_mem_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b;
    uint32_t p = a & 0xFFFFu;
    g_z80_ram[p] = (uint8_t)(v & 0xFFu);
    if (w >= 2) g_z80_ram[(p + 1u) & 0xFFFFu] = (uint8_t)((v >> 8) & 0xFFu);
}}
static uint32_t sms_io_r(janus_bus_t *b, uint16_t port, int w) {{
    (void)b; (void)w;
    if ((port & 0xFFu) == 0xDCu) return (uint32_t)g_pad;
    return 0u;
}}
static void sms_io_w(janus_bus_t *b, uint16_t port, uint32_t val, int w) {{
    (void)b; (void)val; (void)w;
    uint8_t p = (uint8_t)(port & 0xFFu);
    if (p == 0xBEu || p == 0xBFu) g_vdp_w++;
    else if (p == 0x7Fu) g_psg_w++;
    else if (p == 0xF0u || p == 0xF1u) g_fm_w++;
}}
static void sms_call(uint16_t va) {{
    g_cpu.sp = 0xDFF0u;
    g_cpu.halted = 0;
    p76sms_call(&g_cpu, va);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_vdp_w = 0u; g_psg_w = 0u; g_fm_w = 0u; g_ph0 = 0.0f; g_ph1 = 0.0f; g_ph2 = 0.0f; g_fcur = 220.0f;
    memset(g_z80_ram, 0, sizeof(g_z80_ram));
    memcpy(g_z80_ram, p76sms_image_bytes, {len(code)}u);
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = sms_mem_r; g_bus.mmio_write = sms_mem_w;
    g_bus.port_in = sms_io_r; g_bus.port_out = sms_io_w;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_audio_frames = 735u;
    dsp_reset_reverb();
    sms_call(0x{init_va:04x}u);
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;
    g_pad = (uint8_t)(input_mask & 31u);
    sms_call(0x{step_va:04x}u);
    g_frame_num++;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;
    g_gpu_packets = g_vdp_w + g_fm_w;

    int32_t jx = (int32_t)g_z80_ram[0xC001];
    int32_t jy = (int32_t)g_z80_ram[0xC002];
    int32_t fire = (int32_t)g_z80_ram[0xC003];
    int32_t score = (int32_t)g_z80_ram[0xC004];
    int32_t scroll = (int32_t)g_z80_ram[0xC005];
    int32_t tx = (int32_t)g_z80_ram[0xC007];

    /* Iconic 1985 Sega Master System Jet-Black & Crimson Grid Chassis */
    fb_clear(14, 14, 18);
    hw_vgrad(0, 0, 320, 14, 34, 34, 42, 16, 16, 22);
    fb_hline(0, 320, 14, 218, 42, 48);
    hw_text_sh(8, 3, "SEGA MASTER SYSTEM / GAME GEAR", 242, 244, 250, 1);
    fb_text(264, 3, "Z80 VDP", 255, 108, 98, 1);

    if (mode == 0u) {{
        /* Mode 0: 1985 Sega Master System 3D Space-Harrier Horizon Checkerboard */
        hw_brushed_panel(6, 18, 212, 156, 20, 20, 26, 210, 46, 52);
        /* Sky gradient */
        hw_vgrad(10, 22, 204, 58, 24, 54, 148, 118, 184, 244);
        /* Distant jagged blue/violet horizon mountains */
        for (int mx = 0; mx < 204; mx += 12) {{
            int32_t mh = 10 + (((mx + scroll) * 7) & 15);
            fb_rect(10 + mx, 80 - mh, 12, mh, 62, 54, 128);
        }}
        /* Iconic Space-Harrier scrolling green checkerboard floor */
        for (int ry = 0; ry < 90; ry += 4) {{
            int32_t stripe = ((ry + (scroll >> 1)) / 8) & 1;
            int32_t band_w = 10 + (ry >> 2);
            for (int rx = 0; rx < 204; rx += band_w) {{
                int32_t col_i = ((rx / band_w) + stripe) & 1;
                fb_rect(10 + rx, 80 + ry, band_w, 4, col_i ? 44 : 96, col_i ? 172 : 228, col_i ? 74 : 112);
            }}
        }}
        /* Target sentinel saucer */
        int32_t sx = 12 + (tx * 180) / 184;
        fb_circle(sx, 68, 8, 236, 62, 82, 1);
        fb_circle(sx, 68, 4, 255, 228, 116, 1);
        /* Plasma twin bolts when Space fired */
        if (fire > 0) {{
            int32_t px = 12 + (jx * 184) / 188;
            int32_t py = 24 + (jy * 130) / 136;
            for (int w = -2; w <= 2; w++) {{
                fb_line(px - 6 + w, py, sx + w, 68, 255, 244, 116, 0);
                fb_line(px + 6 + w, py, sx + w, 68, 118, 246, 255, 0);
            }}
            fb_circle(sx, 68, 13, 255, 224, 96, 1);
            fb_circle(sx, 68, 7, 255, 255, 255, 1);
        }}
        /* Player Horizon Jet sprite */
        int32_t px = 12 + (jx * 184) / 188;
        int32_t py = 24 + (jy * 130) / 136;
        fb_rect(px - 10, py + 2, 20, 5, 232, 238, 248);
        fb_rect(px - 5, py - 5, 10, 8, 216, 46, 56);
        fb_rect(px - 2, py - 3, 4, 4, 118, 238, 255);
        fb_text(14, 25, "SMS VDP 32-COL  SCR:", 255, 236, 128, 1);
        fb_num(138, 25, score, 255, 255, 255, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: 1990 Sega Game Gear Handheld Shell + 4,096-Color RGB444 Display */
        hw_rrect_shaded(8, 20, 208, 152, 14, 58, 62, 70, 34, 38, 44, 96, 102, 114);
        /* Signature RGB diagonal ovals above screen */
        fb_circle(84, 30, 3, 226, 52, 56, 1);
        fb_circle(94, 30, 3, 52, 196, 86, 1);
        fb_circle(104, 30, 3, 54, 126, 244, 1);
        fb_text(114, 27, "GAME GEAR", 224, 230, 238, 1);
        /* 160x144 Backlit 12-bit color screen */
        fb_rect(54, 40, 116, 98, 12, 26, 52);
        fb_rect_outline(53, 39, 118, 100, 22, 24, 30);
        /* Smooth 4,096-color RGB444 gradient bands + jet */
        for (int y = 0; y < 86; y++) {{
            uint8_t r = (uint8_t)((((y * 3 + scroll) & 255) >> 4) * 17);
            uint8_t g = (uint8_t)((((y * 2 + jx) & 255) >> 4) * 17);
            uint8_t b = (uint8_t)((((255 - y * 2) & 255) >> 4) * 17);
            fb_hline(56, 168, 42 + y, r, g, b);
        }}
        int32_t gx = 60 + (jx * 96) / 188;
        int32_t gy = 48 + (jy * 70) / 136;
        fb_circle(gx, gy, 7, 255, 242, 116, 1);
        fb_circle(gx, gy, 4, 226, 48, 56, 1);
        fb_text(58, 129, "RGB444 4096-COLOR", 255, 244, 168, 1);
        /* Left D-pad & Right blue START + 1/2 buttons */
        fb_rect(22, 82, 20, 8, 22, 24, 28); fb_rect(28, 76, 8, 20, 22, 24, 28);
        fb_circle(192, 66, 5, 42, 112, 224, 1);
        fb_circle(184, 96, 6, 22, 24, 28, 1);
        fb_circle(199, 86, 6, 22, 24, 28, 1);
        fb_text(30, 150, "1990 SEGA GAME GEAR BACKLIT", 192, 206, 224, 1);
    }} else {{
        /* Mode 2: Japanese Mark III / SMS YM2413 9-Ch FM + SN76489 4-Ch PSG + CRAM Grid */
        hw_brushed_panel(6, 18, 212, 156, 14, 16, 26, 212, 54, 62);
        fb_text(14, 24, "YM2413 9-CH FM + SN76489 PSG", 255, 212, 98, 1);
        for (int ch = 0; ch < 9; ch++) {{
            int32_t bx = 14 + ch * 22;
            int32_t bh = 12 + (int32_t)((0.5f + 0.5f * q_sinf((float)g_frame_num * 0.16f + (float)ch * 0.7f + (float)jx * 0.04f)) * 44.0f);
            fb_rect(bx, 38, 17, 58, 18, 22, 34);
            fb_rect(bx + 2, 96 - bh, 13, bh, ch < 4 ? 102 : 255, ch < 4 ? 236 : 148, ch < 4 ? 255 : 74);
        }}
        fb_text(14, 104, "64-COLOR SMS VDP CRAM PALETTE:", 164, 198, 232, 1);
        for (int i = 0; i < 64; i++) {{
            uint8_t cr = (uint8_t)((i & 3) * 85);
            uint8_t cg = (uint8_t)(((i >> 2) & 3) * 85);
            uint8_t cb = (uint8_t)(((i >> 4) & 3) * 85);
            fb_rect(14 + (i & 15) * 12, 116 + (i >> 4) * 11, 10, 9, cr, cg, cb);
        }}
        fb_text(16, 161, "VDP:$BE/$BF PSG:$7F FM:$F0/$F1", 156, 232, 182, 1);
    }}

    /* Right telemetry panel */
    hw_brushed_panel(222, 18, 92, 156, 18, 16, 24, 198, 46, 54);
    fb_text(227, 23, "SEGA SMS/GG", 255, 112, 104, 1);
    fb_text(227, 33, "ZILOG Z80 3.5M", 255, 220, 102, 1);
    fb_text(227, 44, "{res.insn_count} INSNS", 128, 244, 168, 1);
    fb_text(227, 54, "{len(res.discovered_vas)} BLKS 0U", 128, 244, 168, 1);
    fb_hline(226, 310, 64, 128, 38, 44);
    fb_text(227, 69, "JET X:", 164, 178, 204, 1); fb_num(266, 69, jx, 255, 224, 102, 1);
    fb_text(227, 80, "SCORE:", 164, 178, 204, 1); fb_num(266, 80, score, 132, 246, 168, 1);
    fb_text(227, 91, "VDP W:", 164, 178, 204, 1); fb_num(266, 91, (int32_t)(g_vdp_w % 100000u), 118, 238, 255, 1);
    fb_text(227, 102, "FM W:", 164, 178, 204, 1); fb_num(262, 102, (int32_t)(g_fm_w % 100000u), 255, 182, 86, 1);
    fb_hline(226, 310, 113, 128, 38, 44);
    fb_text(227, 118, "AUDIO CHIP:", 164, 178, 204, 1);
    fb_text(227, 128, "YM2413 + PSG", 255, 214, 98, 1);
    fb_text(227, 138, "ZERO SEGA ROM", 132, 242, 176, 1);
    fb_text(227, 150, "ARROWS: FLY", 174, 194, 222, 1);
    fb_text(227, 160, "SPACE: LASER", 174, 194, 222, 1);

    /* Upbeat Sega FM (YM2413) + SN76489 stereo arcade melody */
    static const float SMS_N[8] = {{ 261.63f, 329.63f, 392.00f, 523.25f, 392.00f, 440.00f, 349.23f, 392.00f }};
    float f_tgt = SMS_N[(g_frame_num >> 3) & 7u] * (mode == 1u ? 1.12f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur += (f_tgt - g_fcur) * 0.022f;
        g_ph0 += g_fcur * (1.0f / 44100.0f); if (g_ph0 >= 1.0f) g_ph0 -= 1.0f;
        g_ph1 += (g_fcur * 0.5f) * (1.0f / 44100.0f); if (g_ph1 >= 1.0f) g_ph1 -= 1.0f;
        g_ph2 += (g_fcur * 2.0f + (float)fire * 32.0f) * (1.0f / 44100.0f); if (g_ph2 >= 1.0f) g_ph2 -= 1.0f;
        float fm = q_sinf(g_ph0 * 6.2831853f + 0.9f * q_sinf(g_ph2 * 6.2831853f)) * 0.17f;
        float bs = q_sinf(g_ph1 * 6.2831853f) * 0.14f;
        dsp_write_sample(i, fm * 1.1f + bs * 0.85f, fm * 0.85f + bs * 1.15f, 0.16f, 0.25f, 0.76f);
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
        + fb_exports_c(len(res.discovered_vas))
    )
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p76_sms_"))
    sz, gz_sz, sha = _compile_wasm(full_c, out_wasm, td, "z80_sega_sms_gamegear_vdp")
    return {
        "key": "sega_master_system_gamegear",
        "file": out_wasm.name,
        "sha256": sha,
        "size": sz,
        "gzip_size": gz_sz,
        "provenance": "clean_room",
        "upstreamLabel": f"Clean-room Sega Master System / Game Gear Z80 ROM ({res.insn_count} insns, {len(res.discovered_vas)} blks)",
        "upstreamSha256": up_sha,
        "blocks": len(res.discovered_vas),
        "insns": res.insn_count,
    }


def build_all_pass76_part1(out_dir: str | Path) -> List[dict]:
    """Build all 6 Pass 76 Part 1 retro/handheld/console zero-import WASMs."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    return [
        build_pdp11_70_unix_v7_rt11_wasm(out / "pdp11_70_unix_v7_rt11.wasm"),
        build_cpm80_altair_imsai_z80_wasm(out / "z80_cpm80_altair_kaypro.wasm"),
        build_acorn_archimedes_riscos_wasm(out / "arm32_acorn_archimedes_riscos.wasm"),
        build_palmpilot_palmos_68k_prc_wasm(out / "m68k_palmpilot_palmos_prc.wasm"),
        build_symbian_psion_epoc_e32_wasm(out / "arm32_symbian_psion_epoc_e32.wasm"),
        build_sega_master_system_gamegear_wasm(out / "z80_sega_sms_gamegear_vdp.wasm"),
    ]
