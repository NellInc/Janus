"""Pass 73: Three Iconic Bare-Metal Classic Microcomputers (ZX Spectrum, Apple II, Atari ST).

100% clean-room Apache-2.0 bare-metal guest binaries with zero proprietary Sinclair,
Apple, or Atari BIOS/ROMs and zero retail assets:

  1. z80_zx_spectrum_ula_ay.wasm (clean_room_bare_metal):
     Real Zilog Z80 bare-metal program assembled via assemble_z80 and lifted strictly
     via lift_z80_driver (0 unsupported), writing real ZX Spectrum ULA border/beeper
     port ($FE), 128K AY-3-8912 PSG ports ($FFFD/$BFFD), and ULA attribute memory
     ($5800-$5AFF) inside a sculpted 1982 Sinclair ZX Spectrum 48K jet-black chassis
     with diagonal 4-color rainbow stripe and rubber chiclet keyboard row:
       - Mode 0: 1982 48K ULA Star-Cavern Arcade + Tape-Loading Border Stripes
       - Mode 1: 1985 128K Toastrack AY-3-8912 3-Channel Chiptune Studio
       - Mode 2: $4000/$5800 ULA Attribute Matrix & Z80 Register Inspector
  2. m6502_apple2_hires_speaker.wasm (clean_room_bare_metal):
     Real MOS 6502 bare-metal program assembled via assemble_6502 and lifted strictly
     via lift_6502_driver (0 unsupported), toggling real Apple II soft-switches
     ($C050-$C057) and 1-bit speaker ($C030), driving a live Brick-Out arcade and
     40x48 Lo-Res kaleidoscope inside a sculpted 1977 Apple II warm putty-beige
     chassis with 6-color rainbow emblem and Disk II crimson IN USE LED:
       - Mode 0: 1977 Hi-Res 280x192 NTSC Artifact-Color Brick-Out Arcade
       - Mode 1: Lo-Res 40x48 16-Color Kaleidoscope & $C050-$C057 Soft-Switch Lab
       - Mode 2: Monitor III P31 Green Phosphor & $C030 1-Bit Speaker Scope
  3. m68k_atari_st_shifter_ym2149.wasm (clean_room_bare_metal):
     Real Motorola 68000 big-endian bare-metal program assembled via _M68kAsm and
     lifted strictly via lift_m68k_driver (0 unsupported), writing real Atari ST
     Shifter 9-bit RGB333 palette registers ($FF8240-$FF825E) and Yamaha YM2149F
     PSG registers ($FF8800/$FF8802) inside a sculpted 1985 Atari 1040ST dove-grey
     wedge chassis with 10 angled parallelogram F1..F10 keys and green Floppy LED:
       - Mode 0: 1988 ST Demoscene Timer-B Sync-Raster & Shaded 3D Orb
       - Mode 1: Clean-Room ST Green Desktop & $FF8240 16-Color Shifter Lab
       - Mode 2: Yamaha YM2149F 3-Ch PSG & 5-Pin DIN MIDI Studio
"""
from __future__ import annotations

import hashlib
import re
import struct
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .formats import LoadedDriver, SectionInfo
from .lift_6502 import assemble_6502, lift_6502_driver
from .lift_m68k import lift_m68k_driver
from .lift_z80 import assemble_z80, lift_z80_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass71_audio_pc import _HW_UI_C, _WASM_PRELUDE_C, _compile_wasm
from .pass72_consoles_bbc_nes_snes import _adapt_lifted_6502_for_wasm
from .victory_lap_consoles_wasm import _M68kAsm, _rewrite_m68k_to_trampoline


def _adapt_lifted_z80_for_wasm(c_source: str, prefix: str, max_steps: int = 80000) -> str:
    """Convert tail-call Z80 dispatch into an iterative loop safe for wasm32 stack."""
    src = c_source
    marker = f"static void {prefix}_dispatch_pc(janus_z80_cpu_t *c) {{"
    idx = src.index(marker)
    end_marker = f"static void {prefix}_dispatch(janus_z80_cpu_t *c, uint16_t target) {{"
    end_idx = src.index(end_marker)
    old_disp = src[idx:end_idx]
    cases = re.findall(rf"case (0x[0-9a-fA-F]+u):.*?({re.escape(prefix)}_bb_[0-9a-fA-F]{{4}})\(c\);", old_disp)
    assert len(cases) > 0, f"No Z80 dispatch cases extracted for {prefix}"
    head = src[:idx]
    tail = src[end_idx:]
    head = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_bb_([0-9a-fA-F]{{4}})\(c\);",
        r"c->pc = 0x\1u; return;",
        head,
    )
    head = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_dispatch_pc\(c\);",
        "return;",
        head,
    )
    case_lines = "\n".join(f"            case {va}: {fn}(c); break;" for va, fn in cases)
    new_disp = (
        f"static void {prefix}_dispatch_pc(janus_z80_cpu_t *c) {{\n"
        f"    for (uint32_t _st = 0u; _st < {max_steps}u && !c->halted; _st++) {{\n"
        f"        uint16_t target = c->pc;\n"
        f"        if (target == Z80_RET_SENTINEL) return;\n"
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
    out = head + new_disp + tail
    out = re.sub(r'^\s*#\s*include\s*<(?:stdint|stddef|stdbool|string|stdlib|stdio|math|inttypes)\.h>\s*$', "", out, flags=re.M)
    return out


# =============================================================================
# 1. SINCLAIR ZX SPECTRUM 48K / 128K (ZILOG Z80 + ULA $FE + AY-3-8912)
# =============================================================================

ZX_Z80_ASM = r"""
; Bare-metal 1982 Sinclair ZX Spectrum 48K / 1985 128K Zilog Z80 Cavern & AY-3-8912 Driver
; Zero proprietary Sinclair BASIC ROM; writes real ULA $5800 attributes, $FE border, & AY $FFFD/$BFFD
        .org $8000

ST_FRAME_LO = $6000
ST_FRAME_HI = $6001
ST_HERO_X   = $6002
ST_HERO_Y   = $6003
ST_HERO_VY  = $6004
ST_HERO_DIR = $6005
ST_SCORE_LO = $6006
ST_SCORE_HI = $6007
ST_GEM_MASK = $6008
ST_DRONE0_X = $6009
ST_DRONE1_X = $600A
ST_BORDER   = $600B
ST_BEEP_TM  = $600C
ST_SEQ_STEP = $600D
ST_SEQ_DIV  = $600E
ST_HERO_GND = $600F
ST_BANK_REG = $6010

zx_init:
        XOR A
        LD (ST_FRAME_LO), A
        LD (ST_FRAME_HI), A
        LD (ST_SCORE_LO), A
        LD (ST_SCORE_HI), A
        LD (ST_HERO_VY), A
        LD (ST_BEEP_TM), A
        LD (ST_SEQ_STEP), A
        LD (ST_SEQ_DIV), A
        LD (ST_BANK_REG), A
        LD A, 36
        LD (ST_HERO_X), A
        LD A, 132
        LD (ST_HERO_Y), A
        LD A, 1
        LD (ST_HERO_DIR), A
        LD (ST_HERO_GND), A
        LD A, $1F
        LD (ST_GEM_MASK), A
        LD A, 96
        LD (ST_DRONE0_X), A
        LD A, 176
        LD (ST_DRONE1_X), A
        LD A, 1
        LD (ST_BORDER), A
        OUT ($FE), A
        ; Seed ZX Spectrum ULA attribute screen ($5800..$5AFF = 768 bytes)
        LD HL, $5800
        LD BC, 768
zx_clr_attr:
        LD A, $47
        LD (HL), A
        INC HL
        DEC BC
        LD A, B
        OR C
        JR NZ, zx_clr_attr
        ; Initialize AY-3-8912 mixer ($07 = $38: 3 tone channels active)
        LD A, 7
        LD BC, $FFFD
        OUT (C), A
        LD A, $38
        LD BC, $BFFD
        OUT (C), A
        RET

zx_step_frame:
        ; 16-bit frame counter
        LD A, (ST_FRAME_LO)
        INC A
        LD (ST_FRAME_LO), A
        JR NZ, zx_f_ok
        LD A, (ST_FRAME_HI)
        INC A
        LD (ST_FRAME_HI), A
zx_f_ok:
        ; Read Kempston Joystick port $1F (b0=Right, b1=Left, b2=Down, b3=Up, b4=Fire/Jump)
        IN A, ($1F)
        LD D, A
        OR A
        JR NZ, zx_have_input
        ; Smooth autonomous cavern patrol when idle
        LD A, (ST_FRAME_LO)
        AND $40
        JR Z, zx_ai_right
        LD D, $02
        JR zx_ai_jump_chk
zx_ai_right:
        LD D, $01
zx_ai_jump_chk:
        LD A, (ST_FRAME_LO)
        AND $3F
        CP $14
        JR NZ, zx_have_input
        LD A, D
        OR $10
        LD D, A

zx_have_input:
        ; Move hero left / right within [12, 236]
        LD A, (ST_HERO_X)
        BIT 0, D
        JR Z, zx_chk_left
        CP 234
        JR NC, zx_chk_left
        ADD A, 2
        LD (ST_HERO_X), A
        LD A, 1
        LD (ST_HERO_DIR), A
        JR zx_chk_jump
zx_chk_left:
        BIT 1, D
        JR Z, zx_chk_jump
        CP 14
        JR C, zx_chk_jump
        SUB 2
        LD (ST_HERO_X), A
        XOR A
        LD (ST_HERO_DIR), A

zx_chk_jump:
        LD A, (ST_HERO_GND)
        OR A
        JR Z, zx_apply_grav
        BIT 4, D
        JR NZ, zx_do_jump
        BIT 3, D
        JR Z, zx_phys_done
zx_do_jump:
        LD A, 248             ; signed -8 upward velocity
        LD (ST_HERO_VY), A
        XOR A
        LD (ST_HERO_GND), A
        LD A, 10
        LD (ST_BEEP_TM), A
        ; Pulse ULA $FE beeper bit 4 + cyan border
        LD A, $15
        OUT ($FE), A

zx_apply_grav:
        LD A, (ST_HERO_Y)
        LD B, A
        LD A, (ST_HERO_VY)
        ADD A, B
        CP 132
        JR C, zx_in_air
        LD A, 132
        LD (ST_HERO_Y), A
        XOR A
        LD (ST_HERO_VY), A
        LD A, 1
        LD (ST_HERO_GND), A
        JR zx_phys_done
zx_in_air:
        LD (ST_HERO_Y), A
        LD A, (ST_HERO_VY)
        INC A
        LD (ST_HERO_VY), A

zx_phys_done:
        ; Patrol cavern guardian drones back and forth
        LD A, (ST_FRAME_LO)
        AND $7F
        CP $40
        JR C, zx_d0_fwd
        LD A, (ST_DRONE0_X)
        DEC A
        LD (ST_DRONE0_X), A
        LD A, (ST_DRONE1_X)
        INC A
        LD (ST_DRONE1_X), A
        JR zx_gems
zx_d0_fwd:
        LD A, (ST_DRONE0_X)
        INC A
        LD (ST_DRONE0_X), A
        LD A, (ST_DRONE1_X)
        DEC A
        LD (ST_DRONE1_X), A

zx_gems:
        ; Check 5 collectible crystal gems spaced at X = 32, 80, 128, 176, 224
        LD B, 0
        LD E, 1
        LD C, 32
zx_gem_loop:
        LD A, (ST_GEM_MASK)
        AND E
        JR Z, zx_gem_next
        LD A, (ST_HERO_X)
        SUB C
        JR NC, zx_gem_pos
        NEG
zx_gem_pos:
        CP 14
        JR NC, zx_gem_next
        ; Collected crystal gem! Clear bit, award +50 points, trigger chime
        LD A, E
        CPL
        LD H, A
        LD A, (ST_GEM_MASK)
        AND H
        LD (ST_GEM_MASK), A
        LD A, (ST_SCORE_LO)
        ADD A, 50
        LD (ST_SCORE_LO), A
        JR NC, zx_sc_ok
        LD A, (ST_SCORE_HI)
        INC A
        LD (ST_SCORE_HI), A
zx_sc_ok:
        LD A, 14
        LD (ST_BEEP_TM), A
        LD A, $16
        OUT ($FE), A
zx_gem_next:
        LD A, C
        ADD A, 48
        LD C, A
        SLA E
        INC B
        LD A, B
        CP 5
        JR NZ, zx_gem_loop

        ; Refill all 5 crystals once room cleared so cavern loops endlessly
        LD A, (ST_GEM_MASK)
        OR A
        JR NZ, zx_ula_attr
        LD A, $1F
        LD (ST_GEM_MASK), A

zx_ula_attr:
        ; Write live ZX Spectrum ULA $5800..$5A3F attribute RAM (32x18) mirroring the cavern!
        ; Row 0 ($5800..$581F): cycling BRIGHT ceiling ink
        LD A, (ST_FRAME_LO)
        SRL A
        SRL A
        AND 7
        OR $40                ; BRIGHT 1 + cycling ink color
        LD HL, $5800
        LD B, 32
zx_top_attr:
        LD (HL), A
        INC HL
        DJNZ zx_top_attr
        ; Rows 1..15 ($5820..$59FF = 480 bytes): clear to deep Spectrum blue ink ($01)
        LD HL, $5820
        LD BC, 480
zx_mid_clr:
        LD A, $01
        LD (HL), A
        INC HL
        DEC BC
        LD A, B
        OR C
        JR NZ, zx_mid_clr
        ; Row 9 ($5924..$592A): BRIGHT Green cavern ledge ($44)
        LD HL, $5924
        LD B, 7
zx_plat0_attr:
        LD (HL), $44
        INC HL
        DJNZ zx_plat0_attr
        ; Row 11 ($5972..$597A): BRIGHT Cyan upper ledge ($45)
        LD HL, $5972
        LD B, 9
zx_plat1_attr:
        LD (HL), $45
        INC HL
        DJNZ zx_plat1_attr
        ; Row 8 ($5900 + d0_col): BRIGHT Magenta guardian drone 0 ($43)
        LD A, (ST_DRONE0_X)
        SRL A
        SRL A
        SRL A
        LD C, A
        LD B, 0
        LD HL, $5900
        ADD HL, BC
        LD (HL), $43
        ; Row 10 ($5940 + d1_col): BRIGHT Cyan guardian drone 1 ($45)
        LD A, (ST_DRONE1_X)
        SRL A
        SRL A
        SRL A
        LD C, A
        LD B, 0
        LD HL, $5940
        ADD HL, BC
        LD (HL), $45
        ; Row 13 ($59A4..$59BC): Live uncollected crystal gems in BRIGHT Yellow ($46)
        LD HL, $59A4
        LD E, 1
        LD B, 5
zx_gem_attr:
        LD A, (ST_GEM_MASK)
        AND E
        JR Z, zx_ga_skip
        LD (HL), $46
zx_ga_skip:
        LD A, 6
        ADD A, L
        LD L, A
        SLA E
        DJNZ zx_gem_attr
        ; Clear Row 16 ($5A00..$5A1F) so hero cell moves cleanly without smearing, then stamp BRIGHT Yellow on Blue ($4E)
        LD HL, $5A00
        LD B, 32
zx_row16_clr:
        LD (HL), $01
        INC HL
        DJNZ zx_row16_clr
        LD A, (ST_HERO_X)
        SRL A
        SRL A
        SRL A
        LD C, A               ; hero tile col 0..31
        LD B, 0
        LD HL, $5A00
        ADD HL, BC
        LD (HL), $4E
        ; Row 17 ($5A20..$5A3F): BRIGHT Red brick cavern floor ($42)
        LD HL, $5A20
        LD B, 32
zx_floor_attr:
        LD (HL), $42
        INC HL
        DJNZ zx_floor_attr
        ; Update 128K bank indicator cycling 0..7
        LD A, (ST_FRAME_LO)
        SRL A
        SRL A
        SRL A
        SRL A
        AND 7
        LD (ST_BANK_REG), A

        ; Decrement 48K beeper timer & update ULA $FE border color
        LD A, (ST_BEEP_TM)
        OR A
        JR Z, zx_seq_tick
        DEC A
        LD (ST_BEEP_TM), A
        LD A, (ST_FRAME_LO)
        AND 7
        LD (ST_BORDER), A
        OUT ($FE), A

zx_seq_tick:
        ; Drive authentic 128K AY-3-8912 3-channel concert-pitch chiptune sequencer every 8 frames
        LD A, (ST_SEQ_DIV)
        INC A
        CP 8
        JP C, zx_seq_store
        XOR A
        LD (ST_SEQ_DIV), A
        LD A, (ST_SEQ_STEP)
        INC A
        AND $0F
        LD (ST_SEQ_STEP), A
        LD E, A
        LD D, 0
        ; Channel A Melody 12-bit Period Low/High (AY regs 0, 1)
        LD HL, ZX_AY_LEAD_LO
        ADD HL, DE
        LD A, 0
        LD BC, $FFFD
        OUT (C), A
        LD A, (HL)
        LD BC, $BFFD
        OUT (C), A
        LD HL, ZX_AY_LEAD_HI
        ADD HL, DE
        LD A, 1
        LD BC, $FFFD
        OUT (C), A
        LD A, (HL)
        LD BC, $BFFD
        OUT (C), A
        ; Channel B Harmony 12-bit Period (AY regs 2, 3)
        LD HL, ZX_AY_HARM_LO
        ADD HL, DE
        LD A, 2
        LD BC, $FFFD
        OUT (C), A
        LD A, (HL)
        LD BC, $BFFD
        OUT (C), A
        LD HL, ZX_AY_HARM_HI
        ADD HL, DE
        LD A, 3
        LD BC, $FFFD
        OUT (C), A
        LD A, (HL)
        LD BC, $BFFD
        OUT (C), A
        ; Channel C Bass 12-bit Period (AY regs 4, 5)
        LD HL, ZX_AY_BASS_LO
        ADD HL, DE
        LD A, 4
        LD BC, $FFFD
        OUT (C), A
        LD A, (HL)
        LD BC, $BFFD
        OUT (C), A
        LD HL, ZX_AY_BASS_HI
        ADD HL, DE
        LD A, 5
        LD BC, $FFFD
        OUT (C), A
        LD A, (HL)
        LD BC, $BFFD
        OUT (C), A
        ; Volumes A=12, B=10, C=11 (AY regs 8, 9, 10)
        LD A, 8
        LD BC, $FFFD
        OUT (C), A
        LD A, 12
        LD BC, $BFFD
        OUT (C), A
        LD A, 9
        LD BC, $FFFD
        OUT (C), A
        LD A, 10
        LD BC, $BFFD
        OUT (C), A
        LD A, 10
        LD BC, $FFFD
        OUT (C), A
        LD A, 11
        LD BC, $BFFD
        OUT (C), A
        RET
zx_seq_store:
        LD (ST_SEQ_DIV), A
        RET

; 16-step concert-pitch 12-bit AY-3-8912 hardware periods (1.7734 MHz / 16 = 110,837 Hz)
ZX_AY_LEAD_LO:
        .byte $FC, $D4, $A8, $BD, $D4, $E0, $FC, $1B
        .byte $3D, $FC, $D4, $A8, $BD, $D4, $E0, $50
ZX_AY_LEAD_HI:
        .byte $00, $00, $00, $00, $00, $00, $00, $01
        .byte $01, $00, $00, $00, $00, $00, $00, $01
ZX_AY_HARM_LO:
        .byte $50, $FC, $D4, $E0, $FC, $1B, $50, $79
        .byte $A8, $3D, $FC, $D4, $E0, $FC, $1B, $C1
ZX_AY_HARM_HI:
        .byte $01, $00, $00, $00, $00, $01, $01, $01
        .byte $01, $01, $00, $00, $00, $00, $01, $01
ZX_AY_BASS_LO:
        .byte $F0, $F0, $4F, $4F, $6B, $6B, $41, $41
        .byte $F6, $F6, $F3, $F3, $41, $41, $41, $6B
ZX_AY_BASS_HI:
        .byte $03, $03, $03, $03, $04, $04, $05, $05
        .byte $04, $04, $02, $02, $05, $05, $05, $04
"""


def build_zx_spectrum_ula_ay_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build Bare-Metal 1982 Sinclair ZX Spectrum 48K / 1985 128K Z80 + ULA + AY-3-8912 WASM."""
    code, lbls = assemble_z80(ZX_Z80_ASM, origin=0x8000)
    code_sha = hashlib.sha256(code).hexdigest()
    drv = LoadedDriver(
        name="zx_cavern_z80.bin",
        source_path="clean_room_zx_spectrum",
        sha256=code_sha,
        raw_size=len(code),
        fmt="ZX_Z80",
        arch="z80",
        image_base=0x8000,
        entry_va=lbls["zx_init"],
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x8000, len(code), len(code), 0x60000020)],
        exports={"zx_init": lbls["zx_init"], "zx_step_frame": lbls["zx_step_frame"]},
    )
    res = lift_z80_driver(
        drv, prefix="zx73", extra_roots=[lbls["zx_step_frame"]], strict=True, embed_image=True
    )
    lifted = _adapt_lifted_z80_for_wasm(res.c_source, "zx73")

    host_c = f'''
/* Bare-Metal 1982 Sinclair ZX Spectrum 48K / 1985 128K (3.5 MHz Z80 + ULA + AY-3-8912)
 * Real Z80 code ({res.insn_count} insns, {res.block_count} blks, 0 unsup). Zero Sinclair ROM! */
static uint8_t  g_zx_ram[65536];
static uint8_t  g_kempston = 0u;
static uint8_t  g_ula_fe = 1u;
static uint8_t  g_ay_sel = 0u;
static uint8_t  g_ay_reg[16];
static uint32_t g_ula_writes = 0u;
static uint32_t g_ay_writes = 0u;
static janus_bus_t g_bus;
static janus_z80_cpu_t g_cpu;
static float    g_ay_ph[3] = {{0.0f, 0.0f, 0.0f}};
static float    g_ay_env[3] = {{0.0f, 0.0f, 0.0f}};
static float    g_ay_fcur[3] = {{330.0f, 220.0f, 110.0f}};
static float    g_beep_ph = 0.0f, g_beep_env = 0.0f, g_zx_lp_l = 0.0f, g_zx_lp_r = 0.0f;
static float    g_ay_trace[3][48];

/* Authentic 15-color Sinclair ZX Spectrum ULA Palette (NORMAL 0..7, BRIGHT 8..15) */
static const uint8_t ZX_PAL[16][3] = {{
    {{  0,  0,  0}}, {{  0,  0,215}}, {{215,  0,  0}}, {{215,  0,215}},
    {{  0,215,  0}}, {{  0,215,215}}, {{215,215,  0}}, {{215,215,215}},
    {{  0,  0,  0}}, {{  0,  0,255}}, {{255,  0,  0}}, {{255,  0,255}},
    {{  0,255,  0}}, {{  0,255,255}}, {{255,255,  0}}, {{255,255,255}}
}};

static uint32_t zx_mmio_r(janus_bus_t *b, uint32_t a, int w) {{ (void)b; (void)w; return g_zx_ram[a & 0xFFFFu]; }}
static void zx_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{ (void)b; (void)w; g_zx_ram[a & 0xFFFFu] = (uint8_t)(v & 0xFFu); }}
static uint32_t zx_port_in(janus_bus_t *b, uint16_t port, int w) {{
    (void)b; (void)w;
    if ((port & 0xFFu) == 0x1Fu) return g_kempston;
    return 0xFFu;
}}
static void zx_port_out(janus_bus_t *b, uint16_t port, uint32_t v, int w) {{
    (void)b; (void)w;
    uint8_t val = (uint8_t)(v & 0xFFu);
    if ((port & 0x01u) == 0u) {{
        g_ula_fe = val;
        g_ula_writes++;
        if (val & 0x10u) g_beep_env = 0.85f;
    }} else if ((port & 0xFFu) == 0xFDu) {{
        if ((g_cpu.b & 0xC0u) == 0xC0u) {{ g_ay_sel = val & 0x0Fu; }}
        else if ((g_cpu.b & 0xC0u) == 0x80u) {{
            g_ay_reg[g_ay_sel & 0x0Fu] = val;
            g_ay_writes++;
            if (g_ay_sel == 8u) g_ay_env[0] = (float)(val & 15u) / 15.0f;
            if (g_ay_sel == 9u) g_ay_env[1] = (float)(val & 15u) / 15.0f;
            if (g_ay_sel == 10u) g_ay_env[2] = (float)(val & 15u) / 15.0f;
        }}
    }}
}}

static void zx_render_audio(uint32_t mode) {{
    /* 128K AY-3-8912 (1.7734 MHz / 16 = 110,837 Hz) + 48K ULA $FE 1-bit beeper */
    static const float ZX_SCALE[16] = {{
        329.63f, 392.00f, 440.00f, 493.88f, 523.25f, 493.88f, 440.00f, 392.00f,
        349.23f, 440.00f, 523.25f, 587.33f, 659.25f, 587.33f, 523.25f, 440.00f
    }};
    uint32_t st = g_zx_ram[0x600D] & 15u;
    uint32_t p0 = (uint32_t)g_ay_reg[0] | (((uint32_t)(g_ay_reg[1] & 15u)) << 8);
    uint32_t p1 = (uint32_t)g_ay_reg[2] | (((uint32_t)(g_ay_reg[3] & 15u)) << 8);
    uint32_t p2 = (uint32_t)g_ay_reg[4] | (((uint32_t)(g_ay_reg[5] & 15u)) << 8);
    float f0 = (p0 > 16u) ? (110837.0f / (float)p0) : ZX_SCALE[st];
    float f1 = (p1 > 16u) ? (110837.0f / (float)p1) : (ZX_SCALE[(st + 4u) & 15u] * 0.5f);
    float f2 = (p2 > 16u) ? (110837.0f / (float)p2) : (ZX_SCALE[(st >> 1) & 7u] * 0.25f);
    if (f0 < 120.0f || f0 > 1800.0f) f0 = ZX_SCALE[st];
    if (f1 < 80.0f  || f1 > 1400.0f) f1 = ZX_SCALE[(st + 4u) & 15u] * 0.5f;
    if (f2 < 55.0f  || f2 > 800.0f)  f2 = ZX_SCALE[st & 7u] * 0.35f;
    float bf = 520.0f + (float)g_zx_ram[0x600C] * 38.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ay_fcur[0] += (f0 - g_ay_fcur[0]) * 0.04f;
        g_ay_fcur[1] += (f1 - g_ay_fcur[1]) * 0.04f;
        g_ay_fcur[2] += (f2 - g_ay_fcur[2]) * 0.04f;
        g_ay_ph[0] += g_ay_fcur[0] / 44100.0f; if (g_ay_ph[0] >= 1.0f) g_ay_ph[0] -= 1.0f;
        g_ay_ph[1] += g_ay_fcur[1] / 44100.0f; if (g_ay_ph[1] >= 1.0f) g_ay_ph[1] -= 1.0f;
        g_ay_ph[2] += g_ay_fcur[2] / 44100.0f; if (g_ay_ph[2] >= 1.0f) g_ay_ph[2] -= 1.0f;
        g_beep_ph += bf / 44100.0f; if (g_beep_ph >= 1.0f) g_beep_ph -= 1.0f;
        float c0 = ((g_ay_ph[0] < 0.50f) ? 1.0f : -1.0f) * g_ay_env[0] * (mode == 1u ? 0.14f : 0.10f);
        float c1 = ((g_ay_ph[1] < 0.25f) ? 0.75f : -0.25f) * g_ay_env[1] * 0.10f;
        float c2 = ((g_ay_ph[2] < 0.50f) ? 1.0f : -1.0f) * g_ay_env[2] * 0.10f;
        float bp = ((g_beep_ph < 0.50f) ? 1.0f : -1.0f) * g_beep_env * 0.09f;
        if ((i % 15u) == 0u && (i / 15u) < 48u) {{
            uint32_t k = i / 15u;
            g_ay_trace[0][k] = c0 * 5.0f;
            g_ay_trace[1][k] = c1 * 6.0f;
            g_ay_trace[2][k] = c2 * 5.5f;
        }}
        float ml = c0 * 0.90f + c1 * 1.15f + c2 + bp;
        float mr = c0 * 1.15f + c1 * 0.85f + c2 + bp;
        g_zx_lp_l += 0.34f * (ml - g_zx_lp_l);
        g_zx_lp_r += 0.34f * (mr - g_zx_lp_r);
        dsp_write_sample(i, g_zx_lp_l, g_zx_lp_r, 0.18f, 0.24f, 0.65f);
        g_ay_env[0] *= 0.99990f; g_ay_env[1] *= 0.99985f; g_ay_env[2] *= 0.99990f;
        g_beep_env *= 0.9980f;
    }}
}}

/* Iconic 1982 Sinclair ZX Spectrum 48K Jet-Black Chassis + 4-Color Diagonal Rainbow Stripe */
static void draw_zx_bezel(uint32_t mode) {{
    hw_vgrad(0, 0, 320, 16, 28, 30, 36, 12, 14, 18);
    fb_hline(0, 320, 15, 76, 82, 96);
    fb_text(6, 4, "SINCLAIR", 184, 192, 206, 1);
    fb_text(60, 4, mode == 1u ? "ZX SPECTRUM 128K" : "ZX SPECTRUM 48K", 248, 250, 255, 1);
    /* Iconic 4-Color Diagonal Spectrum Rainbow Stripe (Red, Yellow, Green, Cyan) at top-right! */
    static const uint8_t RB[4][3] = {{ {{236,36,42}}, {{250,214,34}}, {{36,214,72}}, {{36,214,242}} }};
    for (int s = 0; s < 4; s++) {{
        for (int32_t y = 1; y < 15; y++) {{
            int32_t x0 = 248 + s * 14 - (y >> 1);
            fb_rect(x0, y, 12, 1, RB[s][0], RB[s][1], RB[s][2]);
        }}
    }}
    /* Miniature Charcoal Rubber Chiclet Keyboard Strip along bottom edge (y=167..179) */
    fb_rect(0, 167, 320, 13, 16, 18, 22);
    fb_hline(0, 320, 167, 54, 58, 68);
    for (int k = 0; k < 18; k++) {{
        int32_t kx = 6 + k * 17;
        fb_rect(kx, 170, 14, 7, 54, 58, 66);
        fb_hline(kx, kx + 14, 170, 96, 102, 114);
        fb_rect(kx + 2, 172, 4, 2, (k % 3 == 0) ? 236 : 196, (k % 3 == 0) ? 62 : 212, (k % 3 == 0) ? 58 : 226);
    }}
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_ula_writes = 0u; g_ay_writes = 0u; g_kempston = 0u; g_ula_fe = 1u; g_ay_sel = 0u;
    memset(g_zx_ram, 0, sizeof(g_zx_ram));
    memset(g_ay_reg, 0, sizeof(g_ay_reg));
    memset(g_ay_trace, 0, sizeof(g_ay_trace));
    g_ay_env[0] = 0.7f; g_ay_env[1] = 0.55f; g_ay_env[2] = 0.6f;
    g_beep_env = 0.0f; g_zx_lp_l = 0.0f; g_zx_lp_r = 0.0f;
    memcpy(g_zx_ram + ZX73_IMAGE_BASE, zx73_image_bytes, ZX73_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = zx_mmio_r; g_bus.mmio_write = zx_mmio_w;
    g_bus.port_in = zx_port_in; g_bus.port_out = zx_port_out;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.sp = 0xDFF0u;
    zx73_call(&g_cpu, ZX73_EXPORT_ZX_INIT);
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;
    uint8_t k = 0u;
    if (input_mask & 2u)  k |= 0x01u; /* Right */
    if (input_mask & 1u)  k |= 0x02u; /* Left */
    if (input_mask & 8u)  k |= 0x04u; /* Down */
    if (input_mask & 4u)  k |= 0x08u; /* Up */
    if (input_mask & 16u) k |= 0x10u; /* Fire / Jump */
    g_kempston = k;

    g_cpu.halted = 0;
    zx73_call(&g_cpu, ZX73_EXPORT_ZX_STEP_FRAME);
    g_frame_num++;
    g_gpu_packets = g_ula_writes + g_ay_writes + g_frame_num;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    zx_render_audio(mode);

    fb_clear(10, 12, 16);
    draw_zx_bezel(mode);

    uint8_t hx = g_zx_ram[0x6002], hy = g_zx_ram[0x6003];
    uint16_t score = (uint16_t)g_zx_ram[0x6006] | ((uint16_t)g_zx_ram[0x6007] << 8);
    uint8_t gems = g_zx_ram[0x6008];
    uint8_t d0x = g_zx_ram[0x6009], d1x = g_zx_ram[0x600A];
    uint8_t bank = g_zx_ram[0x6010] & 7u;

    if (mode == 0u) {{
        /* MODE 0: 1982 48K ULA Star-Cavern Arcade + Iconic Tape-Loading Red/Cyan Border Stripes! */
        for (int32_t y = 17; y < 166; y++) {{
            int stripe = (((y + (int32_t)(g_frame_num >> 1)) / 5) & 1);
            int load_band = ((y < 24 || y >= 158) && ((g_frame_num & 64u) == 0u));
            uint8_t br = load_band ? (stripe ? 215 : 0) : (stripe ? 0 : 0);
            uint8_t bg = load_band ? (stripe ? 0 : 215) : (stripe ? 185 : 32);
            uint8_t bb = load_band ? (stripe ? 0 : 215) : (stripe ? 215 : 168);
            fb_rect(3, y, 214, 1, br, bg, bb);
        }}
        /* Inner 200x136 ULA 256x192 Cavern Screen (classic Spectrum black paper + BRIGHT cyan/yellow/magenta ink!) */
        int32_t vx = 10, vy = 24, vw = 200, vh = 134;
        fb_rect(vx, vy, vw, vh, 0, 0, 8);
        /* Authentic 8x8 Spectrum ULA attribute cavern ceiling & crystal pillars */
        for (int tx = 0; tx < 25; tx++) {{
            uint8_t attr = g_zx_ram[0x5800u + (uint32_t)tx];
            uint8_t col_i = (attr & 7u) | ((attr & 0x40u) ? 8u : 0u);
            fb_rect(vx + tx * 8, vy + 2, 7, 5, ZX_PAL[col_i][0], ZX_PAL[col_i][1], ZX_PAL[col_i][2]);
        }}
        /* Twinkling ULA stars */
        for (int s = 0; s < 22; s++) {{
            int32_t sx = vx + 6 + ((s * 37 + (int32_t)g_frame_num) % (vw - 12));
            int32_t sy = vy + 12 + ((s * 23) % 72);
            uint8_t ci = 9 + ((s + (int)(g_frame_num >> 3)) % 7);
            fb_px(sx, sy, ZX_PAL[ci][0], ZX_PAL[ci][1], ZX_PAL[ci][2]);
        }}
        /* Brick cavern platforms (BRIGHT Red & BRIGHT Green Spectrum blocks) */
        for (int px = 0; px < 25; px++) {{
            fb_rect(vx + px * 8, vy + 114, 7, 7, 255, 42, 42);
            fb_rect(vx + px * 8, vy + 122, 7, 5, 180, 0, 0);
        }}
        for (int px = 3; px < 9; px++) fb_rect(vx + px * 8, vy + 78, 7, 6, 0, 255, 72);
        for (int px = 14; px < 21; px++) fb_rect(vx + px * 8, vy + 66, 7, 6, 0, 255, 255);
        /* 5 Flashing Collectible Spectrum Crystal Gems driven by Z80 ST_GEM_MASK! */
        for (int g = 0; g < 5; g++) {{
            if (!(gems & (1u << g))) continue;
            int32_t gx = vx + ((32 + g * 48) * vw) / 256;
            int32_t gy = vy + 96 + (int32_t)(q_sinf((float)g_frame_num * 0.14f + (float)g) * 6.0f);
            uint8_t ci = 10 + ((g + (int)(g_frame_num >> 2)) % 6);
            fb_rect(gx - 2, gy - 4, 5, 8, ZX_PAL[ci][0], ZX_PAL[ci][1], ZX_PAL[ci][2]);
            fb_rect(gx - 4, gy - 2, 9, 4, ZX_PAL[ci][0], ZX_PAL[ci][1], ZX_PAL[ci][2]);
            fb_px(gx, gy - 1, 255, 255, 255);
        }}
        /* Patrolling Mechanical Guardian Drones (BRIGHT Magenta & Cyan) */
        int32_t g0x = vx + ((int32_t)d0x * vw) / 256;
        int32_t g1x = vx + ((int32_t)d1x * vw) / 256;
        fb_rect(g0x - 4, vy + 67, 9, 10, 255, 0, 255); fb_rect(g0x - 2, vy + 69, 5, 3, 255, 255, 0);
        fb_rect(g1x - 4, vy + 55, 9, 10, 0, 255, 255); fb_rect(g1x - 2, vy + 57, 5, 3, 255, 0, 0);
        /* Playable Z80 Cavern Explorer Sprite grounded cleanly onto red brick floor (ey+6 == vy+114) */
        int32_t ex = vx + ((int32_t)hx * vw) / 256;
        int32_t ey = vy + 107 - ((132 - (int32_t)hy) * 11) / 10;
        fb_rect(ex - 4, ey - 10, 9, 5, 255, 255, 0);
        fb_rect(ex - 3, ey - 5,  7, 6, 0, 255, 255);
        int leg = ((g_frame_num >> 2) & 1u) ? 2 : 0;
        fb_rect(ex - 3, ey + 1, 2, 4 + leg, 255, 255, 255);
        fb_rect(ex + 2, ey + 1, 2, 6 - leg, 255, 255, 255);
        /* Classic Spectrum Score Header inside ULA screen */
        fb_text(vx + 6, vy + 10, "CAVERN", 0, 255, 255, 1);
        fb_text(vx + 114, vy + 10, "SCR:", 255, 255, 0, 1);
        fb_num(vx + 142, vy + 10, (int32_t)score, 255, 255, 255, 1);
    }} else if (mode == 1u) {{
        /* MODE 1: 1985 ZX Spectrum 128K "Toastrack" AY-3-8912 3-Channel Chiptune Studio */
        hw_metal_panel(4, 18, 212, 146, 22, 24, 32, 10, 12, 18);
        fb_text(10, 23, "ZX 128K AY-3-8912 STUDIO", 255, 232, 86, 1);
        /* Sculpted Iconic Right-Side 128K "Toastrack" Heatsink Fins */
        for (int fin = 0; fin < 7; fin++) {{
            fb_rect(198, 24 + fin * 19, 14, 12, 44, 48, 58);
            fb_hline(198, 212, 24 + fin * 19, 88, 96, 112);
        }}
        static const uint8_t AYR[3] = {{255, 72, 118}}, AYG[3] = {{82, 246, 255}}, AYB[3] = {{88, 255, 128}};
        static const char *AYN[3] = {{ "CH A MELODY", "CH B HARMNY", "CH C BASS  " }};
        for (int ch = 0; ch < 3; ch++) {{
            int32_t sy = 36 + ch * 36;
            fb_rect(10, sy, 182, 30, 8, 10, 16);
            fb_rect_outline(10, sy, 182, 30, 56, 66, 86);
            fb_text(14, sy + 3, AYN[ch], AYR[ch], AYG[ch], AYB[ch], 1);
            int32_t py_prev = sy + 18;
            for (int k = 0; k < 48; k++) {{
                int32_t px = 16 + k * 3;
                int32_t py = sy + 18 - (int32_t)(g_ay_trace[ch][k] * 11.0f);
                if (py < sy + 11) py = sy + 11; if (py > sy + 27) py = sy + 27;
                if (k > 0) fb_line(px - 3, py_prev, px, py, AYR[ch], AYG[ch], AYB[ch], 0);
                py_prev = py;
            }}
        }}
        /* 128K Paged RAM Banks (Bank 0..7) indicator */
        fb_text(10, 147, "128K BANKS:", 148, 198, 232, 1);
        for (int b = 0; b < 8; b++) {{
            int lit = ((int)bank == b);
            fb_rect(82 + b * 14, 146, 11, 9, lit ? 0 : 28, lit ? 236 : 34, lit ? 255 : 46);
            char bc[2] = {{ (char)('0' + b), 0 }};
            fb_text(85 + b * 14, 147, bc, lit ? 10 : 180, lit ? 12 : 196, lit ? 18 : 216, 1);
        }}
    }} else {{
        /* MODE 2: $4000/$5800 ULA Attribute Matrix & 15-Color BRIGHT Palette Inspector */
        hw_metal_panel(4, 18, 212, 146, 16, 18, 28, 8, 10, 16);
        fb_text(10, 23, "ULA $5800 ATTRIBUTE RAM (32x24)", 0, 248, 255, 1);
        for (int ty = 0; ty < 18; ty++) {{
            for (int tx = 0; tx < 32; tx++) {{
                uint8_t attr = g_zx_ram[0x5800u + (uint32_t)(ty * 32 + tx)];
                uint8_t bri = (attr & 0x40u) ? 8u : 0u;
                uint8_t ink = (attr & 7u) | bri;
                uint8_t pap = ((attr >> 3) & 7u) | bri;
                int32_t cx = 10 + tx * 6, cy = 35 + ty * 5;
                if (attr == 0x01u) {{
                    fb_rect(cx, cy, 5, 4, 14, 18, 42);
                }} else {{
                    fb_rect(cx, cy, 5, 4, ZX_PAL[pap][0] ? ZX_PAL[pap][0] : (ZX_PAL[ink][0] >> 1),
                                         ZX_PAL[pap][1] ? ZX_PAL[pap][1] : (ZX_PAL[ink][1] >> 1),
                                         ZX_PAL[pap][2] ? ZX_PAL[pap][2] : (ZX_PAL[ink][2] >> 1));
                    fb_rect(cx + 1, cy + 1, 3, 2, ZX_PAL[ink][0], ZX_PAL[ink][1], ZX_PAL[ink][2]);
                }}
            }}
        }}
        fb_text(10, 129, "15-COLOR ULA PALETTE (NORM/BRI):", 255, 224, 96, 1);
        for (int c = 0; c < 16; c++) {{
            fb_rect(10 + c * 12, 140, 10, 14, ZX_PAL[c][0], ZX_PAL[c][1], ZX_PAL[c][2]);
            fb_rect_outline(10 + c * 12, 140, 10, 14, 72, 82, 98);
        }}
    }}

    /* Right Telemetry Panel: Real Z80 CPU + ULA + AY-3-8912 Proof */
    hw_metal_panel(220, 18, 96, 146, 22, 24, 34, 12, 14, 20);
    fb_text(224, 22, "Z80A 3.5MHZ", 0, 244, 255, 1);
    fb_text(224, 32, "{res.insn_count} Z80 OPS", 130, 245, 175, 1);
    fb_text(224, 42, "{res.block_count} BLKS 0U", 130, 245, 175, 1);
    fb_text(224, 54, "AF:$", 156, 184, 214, 1); fb_hex16(248, 54, (uint16_t)(((uint16_t)g_cpu.a << 8) | g_cpu.f), 255, 224, 110);
    fb_text(224, 64, "HL:$", 156, 184, 214, 1); fb_hex16(248, 64, (uint16_t)((g_cpu.h << 8) | g_cpu.l), 118, 236, 255);
    fb_text(224, 74, "BC:$", 156, 184, 214, 1); fb_hex16(248, 74, (uint16_t)((g_cpu.b << 8) | g_cpu.c), 118, 236, 255);
    fb_text(224, 86, "ULA $FE:", 156, 184, 214, 1); fb_hex8(274, 86, g_ula_fe, 255, 224, 110);
    fb_text(224, 98, "AY WR:", 156, 184, 214, 1); fb_num(264, 98, (int32_t)(g_ay_writes & 0x7FFFFFFFu), 124, 246, 168, 1);
    fb_text(224, 110, "SCORE:", 156, 184, 214, 1); fb_num(264, 110, (int32_t)score, 255, 232, 92, 1);
    fb_text(224, 124, "KEMPSTON $1F", 248, 186, 86, 1);
    fb_text(224, 136, "ARROWS+SPACE", 162, 198, 224, 1);
    fb_text(224, 148, "ZERO ZX ROM", 128, 245, 168, 1);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p73_zx_"))
    sz = _compile_wasm(full_c, Path(out_wasm), td, "zx_spectrum_ula_ay")
    raw = Path(out_wasm).read_bytes()
    return {
        "key": "zx_spectrum_ula_ay",
        "file": Path(out_wasm).name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size": sz,
        "insns": res.insn_count,
        "blocks": res.block_count,
        "code_sha256": code_sha,
    }


# =============================================================================
# 2. APPLE II / IIe (1977 MOS 6502 + HI-RES NTSC ARTIFACT + $C030 SPEAKER)
# =============================================================================

APPLE2_6502_ASM = r"""
; Bare-metal 1977 Apple II / IIe (1.023 MHz MOS 6502) Hi-Res Brick-Out, Lo-Res & $C030 Speaker
; Zero proprietary Apple Monitor / Applesoft ROM; real $C050-$C057 soft-switches & $C030 speaker
        .org $2000

ZP_FRM_LO   = $10
ZP_FRM_HI   = $11
ZP_PAD_X    = $12
ZP_BALL_X   = $13
ZP_BALL_Y   = $14
ZP_BALL_DX  = $15
ZP_BALL_DY  = $16
ZP_SCORE_LO = $17
ZP_SCORE_HI = $18
ZP_SPK_TM   = $19
ZP_BRK_CNT  = $1A
ZP_SEQ_STEP = $1B
ZP_SEQ_DIV  = $1C
ZP_TRACK    = $1D
ZP_TMP      = $1E
ZP_IDX      = $1F

; Brick grid: 40 bricks (5 rows x 8 cols) at $0300..$0327
BRICKS_BASE = $0300

a2_init:
        LDA #$00
        STA ZP_FRM_LO
        STA ZP_FRM_HI
        STA ZP_SCORE_LO
        STA ZP_SCORE_HI
        STA ZP_SPK_TM
        STA ZP_SEQ_STEP
        STA ZP_SEQ_DIV
        STA ZP_TRACK
        LDA #100
        STA ZP_PAD_X
        LDA #108
        STA ZP_BALL_X
        LDA #112
        STA ZP_BALL_Y
        LDA #$02
        STA ZP_BALL_DX
        LDA #$FE              ; -2 upward
        STA ZP_BALL_DY
        ; Enable Apple II Graphics + Fullscreen + Page 1 + Hi-Res ($C050, $C052, $C054, $C057)
        LDA $C050
        LDA $C052
        LDA $C054
        LDA $C057
        JSR a2_fill_bricks
        RTS

a2_fill_bricks:
        LDX #39
        LDA #$01
a2_fb_loop:
        STA BRICKS_BASE,X
        DEX
        BPL a2_fb_loop
        LDA #40
        STA ZP_BRK_CNT
        RTS

a2_step_frame:
        ; 16-bit frame counter
        INC ZP_FRM_LO
        BNE a2_fok
        INC ZP_FRM_HI
a2_fok:
        ; Read Apple II paddle/key MMIO ($C000: b0=Left, b1=Right, b4=Space)
        LDA $C000
        STA ZP_TMP
        AND #$03
        BNE a2_user_pad
        ; Smooth autonomous Wozniak paddle tracking with slight varied english offset when idle
        LDA ZP_BRK_CNT
        AND #$07
        CLC
        ADC ZP_BALL_X
        SEC
        SBC #$03
        CMP ZP_PAD_X
        BEQ a2_pad_done
        BCC a2_ai_left
        LDA ZP_PAD_X
        CMP #172
        BCS a2_pad_done
        CLC
        ADC #$03
        STA ZP_PAD_X
        JMP a2_pad_done
a2_ai_left:
        LDA ZP_PAD_X
        CMP #28
        BCC a2_pad_done
        SEC
        SBC #$03
        STA ZP_PAD_X
        JMP a2_pad_done

a2_user_pad:
        LDA ZP_TMP
        AND #$01
        BEQ a2_chk_rt
        LDA ZP_PAD_X
        CMP #28
        BCC a2_pad_done
        SEC
        SBC #$04
        STA ZP_PAD_X
        JMP a2_pad_done
a2_chk_rt:
        LDA ZP_PAD_X
        CMP #172
        BCS a2_pad_done
        CLC
        ADC #$04
        STA ZP_PAD_X

a2_pad_done:
        ; Space nudges falling ball upward & clicks $C030 speaker
        LDA ZP_TMP
        AND #$10
        BEQ a2_move_ball
        LDA $C030
        LDA #$08
        STA ZP_SPK_TM
        LDA ZP_BALL_DY
        BMI a2_move_ball
        LDA #$FE
        STA ZP_BALL_DY

a2_move_ball:
        ; Advance Ball X and bounce off walls [12, 194] preserving angle speed
        LDA ZP_BALL_X
        CLC
        ADC ZP_BALL_DX
        STA ZP_BALL_X
        CMP #12
        BCS a2_bx_r
        LDA #12
        STA ZP_BALL_X
        LDA ZP_BALL_DX
        EOR #$FF
        CLC
        ADC #$01
        STA ZP_BALL_DX
        LDA $C030
        LDA #$06
        STA ZP_SPK_TM
        JMP a2_move_y
a2_bx_r:
        CMP #194
        BCC a2_move_y
        LDA #194
        STA ZP_BALL_X
        LDA ZP_BALL_DX
        EOR #$FF
        CLC
        ADC #$01
        STA ZP_BALL_DX
        LDA $C030
        LDA #$06
        STA ZP_SPK_TM

a2_move_y:
        ; Advance Ball Y, bounce off ceiling (16), and perform REAL paddle hit-test at Y=134..142!
        LDA ZP_BALL_Y
        CLC
        ADC ZP_BALL_DY
        STA ZP_BALL_Y
        CMP #16
        BCS a2_by_pad
        LDA #16
        STA ZP_BALL_Y
        LDA #$02
        STA ZP_BALL_DY
        LDA $C030
        LDA #$06
        STA ZP_SPK_TM
        JMP a2_chk_bricks
a2_by_pad:
        CMP #134
        BCC a2_chk_bricks
        CMP #144
        BCS a2_ball_miss
        LDA ZP_BALL_DY
        BMI a2_chk_bricks
        ; Real 6502 paddle collision: check |BALL_X - PAD_X| < 24 and deflect DX by hit zone!
        LDA ZP_BALL_X
        CMP ZP_PAD_X
        BCC a2_pad_lside
        SEC
        SBC ZP_PAD_X
        CMP #24
        BCS a2_chk_bricks
        CMP #8
        BCS a2_pad_far_r
        LDA #$02
        JMP a2_pad_hit
a2_pad_far_r:
        LDA #$03
        JMP a2_pad_hit
a2_pad_lside:
        LDA ZP_PAD_X
        SEC
        SBC ZP_BALL_X
        CMP #24
        BCS a2_chk_bricks
        CMP #8
        BCS a2_pad_far_l
        LDA #$FE
        JMP a2_pad_hit
a2_pad_far_l:
        LDA #$FD
a2_pad_hit:
        STA ZP_BALL_DX
        LDA #133
        STA ZP_BALL_Y
        LDA #$FE
        STA ZP_BALL_DY
        LDA $C030
        LDA #$09
        STA ZP_SPK_TM
        JMP a2_chk_bricks
a2_ball_miss:
        ; Missed paddle! Low $C030 buzz and serve fresh ball smoothly from paddle so arcade loops endlessly
        LDA ZP_PAD_X
        STA ZP_BALL_X
        LDA #120
        STA ZP_BALL_Y
        LDA #$FE
        STA ZP_BALL_DY
        LDA ZP_FRM_LO
        AND #$01
        BEQ a2_srv_r
        LDA #$FE
        JMP a2_srv_st
a2_srv_r:
        LDA #$02
a2_srv_st:
        STA ZP_BALL_DX
        LDA $C030
        LDA #$14
        STA ZP_SPK_TM

a2_chk_bricks:
        ; Check brick hit in band Y = 22..72 (5 rows x 10px), X = 12..196 (8 cols x 23px)
        LDA ZP_BALL_Y
        CMP #20
        BCC a2_lores
        CMP #70
        BCS a2_lores
        SEC
        SBC #20
        ; row = (Y - 20) / 10 (repeated subtraction)
        LDY #$00
a2_div_r:
        CMP #10
        BCC a2_got_r
        SEC
        SBC #10
        INY
        CPY #4
        BCC a2_div_r
a2_got_r:
        ; col = (X - 12) / 23
        LDA ZP_BALL_X
        SEC
        SBC #12
        LDX #$00
a2_div_c:
        CMP #23
        BCC a2_got_c
        SEC
        SBC #23
        INX
        CPX #7
        BCC a2_div_c
a2_got_c:
        ; idx = row * 8 + col
        TYA
        ASL A
        ASL A
        ASL A
        STX ZP_TMP
        CLC
        ADC ZP_TMP
        TAX
        LDA BRICKS_BASE,X
        BEQ a2_lores
        LDA #$00
        STA BRICKS_BASE,X
        ; Reverse Ball Y, award +10 score, toggle $C030 speaker
        LDA ZP_BALL_DY
        EOR #$FF
        CLC
        ADC #$01
        STA ZP_BALL_DY
        LDA $C030
        LDA #12
        STA ZP_SPK_TM
        LDA ZP_SCORE_LO
        CLC
        ADC #10
        STA ZP_SCORE_LO
        BCC a2_sc_ok
        INC ZP_SCORE_HI
a2_sc_ok:
        DEC ZP_BRK_CNT
        BNE a2_lores
        JSR a2_fill_bricks

a2_lores:
        ; Update 40x24 Lo-Res Kaleidoscope color pairs in real Apple II Text/Lo-Res RAM ($0400..$04FF)
        LDX #$00
a2_lr_loop:
        TXA
        EOR ZP_FRM_LO
        CLC
        ADC ZP_PAD_X
        STA $0400,X
        INX
        CPX #160
        BNE a2_lr_loop

        ; Advance Disk II track stepper (0..34) slowly & $C030 arpeggio step
        LDA ZP_FRM_LO
        AND #$0F
        BNE a2_trk_ok
        INC ZP_TRACK
        LDA ZP_TRACK
        CMP #35
        BCC a2_trk_ok
        LDA #$00
        STA ZP_TRACK
a2_trk_ok:
        LDA ZP_SPK_TM
        BEQ a2_seq
        DEC ZP_SPK_TM
a2_seq:
        INC ZP_SEQ_DIV
        LDA ZP_SEQ_DIV
        CMP #10
        BCC a2_done
        LDA #$00
        STA ZP_SEQ_DIV
        INC ZP_SEQ_STEP
        LDA ZP_SEQ_STEP
        AND #$0F
        STA ZP_SEQ_STEP
        LDA $C030
a2_done:
        RTS
"""


def build_apple2_hires_speaker_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build Bare-Metal 1977 Apple II / IIe MOS 6502 + Hi-Res NTSC Artifact + $C030 Speaker WASM."""
    code, lbls = assemble_6502(APPLE2_6502_ASM, origin=0x2000)
    code_sha = hashlib.sha256(code).hexdigest()
    drv = LoadedDriver(
        name="apple2_brickout_6502.bin",
        source_path="clean_room_apple2",
        sha256=code_sha,
        raw_size=len(code),
        fmt="APPLE2_6502",
        arch="mos6502",
        image_base=0x2000,
        entry_va=lbls["a2_init"],
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x2000, len(code), len(code), 0x60000020)],
        exports={"a2_init": lbls["a2_init"], "a2_step_frame": lbls["a2_step_frame"]},
    )
    res = lift_6502_driver(
        drv, prefix="a273", extra_roots=[lbls["a2_step_frame"]], strict=True, embed_image=True
    )
    lifted = _adapt_lifted_6502_for_wasm(res.c_source, "a273")

    host_c = f'''
/* Bare-Metal 1977 Apple II / IIe (1.023 MHz MOS 6502 + Hi-Res NTSC Artifact + $C030 Speaker)
 * Real MOS 6502 code ({res.insn_count} insns, {res.block_count} blks, 0 unsup). Zero Apple ROM! */
static uint8_t  g_a2_ram[65536];
static uint8_t  g_a2_keys = 0u;
static uint8_t  g_a2_sw[8];        /* Soft-switches $C050-$C057 */
static uint32_t g_spk_toggles = 0u;
static uint16_t g_last_a2_pc = 0x2000u;
static janus_bus_t g_bus;
static janus_6502_cpu_t g_cpu;
static float    g_spk_ph[2] = {{0.0f, 0.0f}};
static float    g_spk_fcur = 440.0f, g_spk_env = 0.0f, g_spk_lp_l = 0.0f, g_spk_lp_r = 0.0f;
static float    g_spk_scope[64];

/* Authentic 1977 Apple II 16-Color Lo-Res NTSC Palette */
static const uint8_t A2_LR_PAL[16][3] = {{
    {{  0,  0,  0}}, {{227, 30, 96}}, {{ 96, 78,189}}, {{255, 68,253}},
    {{  0,163, 96}}, {{156,156,156}}, {{ 20,207,253}}, {{208,195,255}},
    {{ 96,114,  3}}, {{255,106, 60}}, {{156,156,156}}, {{255,160,208}},
    {{ 20,245, 60}}, {{208,221,141}}, {{114,255,208}}, {{255,255,255}}
}};

static uint32_t a2_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    a &= 0xFFFFu;
    if (g_cpu.pc < 0xF000u) g_last_a2_pc = g_cpu.pc;
    if (a == 0xC000u) return g_a2_keys;
    if (a == 0xC030u) {{ g_spk_toggles++; g_spk_env = 0.90f; return 0u; }}
    if (a >= 0xC050u && a <= 0xC057u) {{ g_a2_sw[a - 0xC050u] = 1u; return 0u; }}
    return g_a2_ram[a];
}}
static void a2_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    a &= 0xFFFFu;
    if (a == 0xC030u) {{ g_spk_toggles++; g_spk_env = 0.90f; return; }}
    if (a >= 0xC050u && a <= 0xC057u) {{ g_a2_sw[a - 0xC050u] = 1u; return; }}
    g_a2_ram[a] = (uint8_t)(v & 0xFFu);
}}

static void a2_render_speaker(uint32_t mode) {{
    /* Authentic 1977 Apple II $C030 1-bit PWM internal speaker + brick boop pulses */
    static const float A2_ARP[16] = {{
        261.63f, 329.63f, 392.00f, 523.25f, 392.00f, 329.63f, 293.66f, 349.23f,
        440.00f, 587.33f, 440.00f, 349.23f, 246.94f, 293.66f, 392.00f, 493.88f
    }};
    uint32_t step = g_a2_ram[0x1B] & 15u;
    uint8_t spk_tm = g_a2_ram[0x19];
    float f_tgt = A2_ARP[step] * (mode == 2u ? 0.5f : 1.0f);
    if (spk_tm > 14u) f_tgt = 185.0f;
    else if (spk_tm > 0u) f_tgt = 640.0f + (float)spk_tm * 42.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_spk_fcur += (f_tgt - g_spk_fcur) * 0.045f;
        g_spk_ph[0] += g_spk_fcur / 44100.0f; if (g_spk_ph[0] >= 1.0f) g_spk_ph[0] -= 1.0f;
        g_spk_ph[1] += (A2_ARP[step & 12u] * 0.5f) / 44100.0f; if (g_spk_ph[1] >= 1.0f) g_spk_ph[1] -= 1.0f;
        /* Mathematically zero-mean 1-bit speaker pulse + acoustic paper-cone LPF */
        float p0 = ((g_spk_ph[0] < 0.30f) ? 0.70f : -0.30f) * (0.09f + g_spk_env * 0.08f);
        float p1 = ((g_spk_ph[1] < 0.50f) ? 0.50f : -0.50f) * 0.06f;
        float s = p0 + p1;
        g_spk_lp_l += 0.28f * (s - g_spk_lp_l);
        g_spk_lp_r += 0.28f * (s * 0.96f - g_spk_lp_r);
        if ((i % 11u) == 0u && (i / 11u) < 64u) g_spk_scope[i / 11u] = g_spk_lp_l * 7.5f;
        dsp_write_sample(i, g_spk_lp_l, g_spk_lp_r, 0.14f, 0.20f, 0.58f);
        g_spk_env *= 0.9982f;
    }}
}}

/* Iconic 1977 Apple II Warm Putty-Beige Sloped Chassis + 6-Color Rainbow Stripe & Disk II LED */
static void draw_apple2_bezel(uint32_t mode) {{
    hw_vgrad(0, 0, 320, 16, 224, 214, 188, 192, 182, 156);
    fb_hline(0, 320, 15, 118, 108, 86);
    /* Iconic 6-Color 1977 Apple Rainbow Emblem (Green/Yellow/Orange/Red/Purple/Blue) */
    fb_rect(5, 2, 10, 2,  97, 187,  70);
    fb_rect(5, 4, 10, 2, 253, 184,  39);
    fb_rect(5, 6, 10, 2, 245, 130,  31);
    fb_rect(5, 8, 10, 2, 224,  58,  62);
    fb_rect(5,10, 10, 2, 150,  61, 151);
    fb_rect(5,12, 10, 2,   0, 157, 220);
    fb_rect(19, 2, 62, 11, 32, 30, 28);
    fb_text(22, 4, "APPLE II+", 232, 228, 214, 1);
    const char *mstr = (mode == 0u) ? "HI-RES NTSC BRICK-OUT" : ((mode == 1u) ? "LO-RES 40x48 LAB" : "MONITOR III P31");
    fb_text(86, 4, mstr, 44, 40, 34, 1);
    /* Iconic Disk II Crimson IN USE LED at top-right */
    fb_rect(254, 3, 44, 10, 38, 34, 30);
    fb_text(257, 5, "IN USE", 214, 198, 174, 1);
    hw_led(307, 8, 3, 255, 44, 36, ((g_frame_num & 16u) != 0u || g_a2_ram[0x19] > 0u) ? 1.0f : 0.35f);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_a2_keys = 0u; g_spk_toggles = 0u; g_last_a2_pc = A273_EXPORT_A2_INIT; g_spk_env = 0.0f; g_spk_lp_l = 0.0f; g_spk_lp_r = 0.0f;
    memset(g_a2_ram, 0, sizeof(g_a2_ram));
    memset(g_a2_sw, 0, sizeof(g_a2_sw));
    memset(g_spk_scope, 0, sizeof(g_spk_scope));
    memcpy(g_a2_ram + A273_IMAGE_BASE, a273_image_bytes, A273_IMAGE_SIZE);
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = a2_mmio_r; g_bus.mmio_write = a2_mmio_w;
    janus_bus_map(&g_bus, 0x0000u, 0x10000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.sp = 0xFDu;
    g_cpu.p = 0x24u;
    a273_call(&g_cpu, A273_EXPORT_A2_INIT);
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;
    g_a2_keys = (uint8_t)(input_mask & 0x1Fu);

    g_cpu.halted = 0;
    a273_call(&g_cpu, A273_EXPORT_A2_STEP_FRAME);
    g_frame_num++;
    g_gpu_packets = g_spk_toggles + g_frame_num;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    a2_render_speaker(mode);

    fb_clear(mode == 2u ? 8 : 178, mode == 2u ? 18 : 168, mode == 2u ? 10 : 144);
    draw_apple2_bezel(mode);

    uint8_t padx = g_a2_ram[0x12], bx = g_a2_ram[0x13], by = g_a2_ram[0x14];
    uint16_t score = (uint16_t)g_a2_ram[0x17] | ((uint16_t)g_a2_ram[0x18] << 8);
    uint8_t track = g_a2_ram[0x1D];

    /* Sculpted Apple CRT Bezel around 208x156 Viewport */
    fb_rect(4, 18, 212, 158, 34, 32, 28);
    fb_rect_outline(4, 18, 212, 158, 92, 86, 72);
    int32_t vx = 6, vy = 20, vw = 208, vh = 154;

    if (mode == 0u) {{
        /* MODE 0: Authentic 1977 Apple II Hi-Res 280x192 NTSC Artifact-Color Brick-Out! */
        /* Iconic Wozniak Hi-Res NTSC Artifact Palette: Violet, Green, Blue, Orange, White */
        static const uint8_t HGR_ROW[5][3] = {{
            {{255, 118,  34}}, /* Hi-Res NTSC Orange */
            {{214,  68, 255}}, /* Hi-Res NTSC Violet */
            {{ 42, 224,  76}}, /* Hi-Res NTSC Green */
            {{ 46, 174, 255}}, /* Hi-Res NTSC Blue */
            {{248, 248, 252}}  /* Hi-Res White */
        }};
        fb_rect(vx, vy, vw, vh, 6, 8, 12);
        /* Top Wozniak Hi-Res border & score */
        fb_hline(vx, vx + vw, vy + 12, 214, 68, 255);
        fb_text(vx + 6, vy + 3, "APPLE II HI-RES BRICK-OUT", 42, 224, 76, 1);
        fb_num(vx + 168, vy + 3, (int32_t)score, 255, 118, 34, 1);
        /* 5 rows x 8 cols of live 6502-managed NTSC artifact bricks ($0300..$0327) */
        for (int r = 0; r < 5; r++) {{
            for (int c = 0; c < 8; c++) {{
                if (!g_a2_ram[0x0300u + (uint32_t)(r * 8 + c)]) continue;
                int32_t x0 = vx + 12 + c * 23;
                int32_t y0 = vy + 20 + r * 10;
                fb_rect(x0, y0, 20, 7, HGR_ROW[r][0], HGR_ROW[r][1], HGR_ROW[r][2]);
                /* Subtle authentic NTSC artifact edge fringes (violet/green pixel pairs) */
                fb_vline(x0, y0, y0 + 7, 255, 255, 255);
                fb_hline(x0, x0 + 20, y0 + 6, HGR_ROW[r][0] >> 1, HGR_ROW[r][1] >> 1, HGR_ROW[r][2] >> 1);
            }}
        }}
        /* Glowing Apple II Paddle (Orange/White) & Bouncing Ball (Green/White) */
        int32_t px = vx + (int32_t)padx - 18;
        if (px < vx + 4) px = vx + 4;
        if (px > vx + vw - 40) px = vx + vw - 40;
        fb_rect(px, vy + 138, 36, 5, 46, 174, 255);
        fb_rect(px + 4, vy + 139, 28, 3, 255, 255, 255);
        fb_rect(vx + (int32_t)bx - 2, vy + (int32_t)by - 2, 5, 5, 255, 255, 255);
        fb_px(vx + (int32_t)bx - 3, vy + (int32_t)by, 214, 68, 255);
        fb_px(vx + (int32_t)bx + 3, vy + (int32_t)by, 42, 224, 76);
        fb_text(vx + 6, vy + 146, "BRICKS:", 184, 198, 220, 1);
        fb_num(vx + 52, vy + 146, (int32_t)g_a2_ram[0x1A], 42, 224, 76, 1);
        fb_text(vx + 96, vy + 146, "HGR $2000 280x192", 214, 152, 255, 1);
    }} else if (mode == 1u) {{
        /* MODE 1: Iconic 1977 Apple II Lo-Res 40x48 16-Color Kaleidoscope + $C050-$C057 Soft-Switches */
        fb_rect(vx, vy, vw, vh, 8, 8, 12);
        for (int ty = 0; ty < 20; ty++) {{
            for (int tx = 0; tx < 20; tx++) {{
                int dx = tx - 10; if (dx < 0) dx = -dx;
                int dy = ty - 10; if (dy < 0) dy = -dy;
                uint8_t raw = g_a2_ram[0x0400u + (uint32_t)((dx * 11 + dy * 7) & 127)];
                uint8_t c = (uint8_t)((raw + (uint8_t)(dx + dy) + (uint8_t)(g_frame_num >> 2)) & 15u);
                if (c == 0u) c = 6u;
                fb_rect(vx + 4 + tx * 10, vy + 4 + ty * 6, 9, 5, A2_LR_PAL[c][0], A2_LR_PAL[c][1], A2_LR_PAL[c][2]);
            }}
        }}
        fb_rect(vx + 2, vy + 126, vw - 4, 26, 16, 18, 24);
        fb_text(vx + 6, vy + 129, "LO-RES 40x48 + SOFT SWITCHES:", 255, 224, 108, 1);
        static const char *SWN[4] = {{ "C050:GR", "C052:FL", "C054:P1", "C057:HR" }};
        for (int s = 0; s < 4; s++) {{
            fb_text(vx + 6 + s * 50, vy + 141, SWN[s], 72, 248, 138, 1);
        }}
    }} else {{
        /* MODE 2: Classic Apple Monitor III P31 Green Phosphor & $C030 1-Bit Speaker Scope */
        fb_rect(vx, vy, vw, vh, 4, 18, 6);
        fb_text(vx + 8, vy + 6,  ">LIST APPLE II+ BARE-METAL 6502", 96, 255, 118, 1);
        fb_text(vx + 8, vy + 18, "10 CALL 8192 : REM 6502 BRICK-OUT", 78, 232, 98, 1);
        fb_text(vx + 8, vy + 28, "20 POKE -16336,0 : REM $C030 SPK", 78, 232, 98, 1);
        fb_text(vx + 8, vy + 40, "DISK II 6&2 GCR TRACK:", 124, 255, 146, 1);
        fb_num(vx + 148, vy + 40, (int32_t)track, 186, 255, 194, 1);
        fb_text(vx + 8, vy + 52, "$C030 TOGGLES:", 124, 255, 146, 1);
        fb_num(vx + 96, vy + 52, (int32_t)(g_spk_toggles & 0x7FFFFFFFu), 186, 255, 194, 1);
        /* Live $C030 1-Bit Speaker Oscilloscope in P31 Phosphor Green */
        fb_rect(vx + 8, vy + 68, vw - 16, 68, 2, 12, 4);
        fb_rect_outline(vx + 8, vy + 68, vw - 16, 68, 52, 188, 72);
        fb_hline(vx + 9, vx + vw - 9, vy + 102, 24, 88, 36);
        int32_t prev_y = vy + 102;
        for (int k = 0; k < 64; k++) {{
            int32_t px = vx + 12 + k * 3;
            int32_t py = vy + 102 - (int32_t)(g_spk_scope[k] * 26.0f);
            if (py < vy + 72) py = vy + 72; if (py > vy + 132) py = vy + 132;
            if (k > 0) fb_line(px - 3, prev_y, px, py, 108, 255, 128, 0);
            prev_y = py;
        }}
        fb_text(vx + 8, vy + 141, "MONITOR III P31 PHOSPHOR", 96, 246, 118, 1);
    }}

    /* Right Hardware Telemetry Panel (Warm Apple II Putty Slate Card) */
    hw_metal_panel(220, 18, 96, 158, 42, 38, 34, 22, 20, 18);
    fb_text(224, 23, "6502 1.02MHZ", 253, 184, 39, 1);
    fb_text(224, 33, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(224, 43, "{res.block_count} BLKS 0U", 130, 245, 175, 1);
    fb_text(224, 55, "PC:$", 184, 176, 158, 1); fb_hex16(248, 55, g_last_a2_pc, 255, 224, 110);
    fb_text(224, 65, "A:$",  184, 176, 158, 1); fb_hex8(242, 65, g_cpu.a, 118, 236, 255);
    fb_text(266, 65, "X:$",  184, 176, 158, 1); fb_hex8(284, 65, g_cpu.x, 118, 236, 255);
    fb_text(224, 77, "SCORE:", 184, 176, 158, 1); fb_num(264, 77, (int32_t)score, 255, 228, 96, 1);
    fb_text(224, 89, "DISK II:", 184, 176, 158, 1);
    fb_text(224, 99, "TRK", 156, 224, 172, 1); fb_num(248, 99, (int32_t)track, 255, 224, 110, 1);
    /* Miniature Disk II 5.25-inch Floppy Drive Slot Graphic */
    fb_rect(225, 112, 86, 22, 206, 196, 170);
    fb_rect(229, 119, 78, 4, 24, 22, 20);
    fb_rect(260, 116, 16, 10, 38, 34, 30);
    fb_circle(236, 129, 2, 255, 48, 38, 1);
    fb_text(224, 141, "$C030 1-BIT", 245, 130, 31, 1);
    fb_text(224, 152, "L/R + SPACE", 184, 204, 222, 1);
    fb_text(224, 163, "ZERO A2 ROM", 128, 246, 168, 1);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(res.block_count) + "\n"
        + lifted + "\n"
        + host_c
    )
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p73_a2_"))
    sz = _compile_wasm(full_c, Path(out_wasm), td, "apple2_hires_speaker")
    raw = Path(out_wasm).read_bytes()
    return {
        "key": "apple2_hires_speaker",
        "file": Path(out_wasm).name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size": sz,
        "insns": res.insn_count,
        "blocks": res.block_count,
        "code_sha256": code_sha,
    }


# =============================================================================
# 3. ATARI 520ST / 1040ST (1985 MOTOROLA 68000 BE + SHIFTER $FF8240 + YM2149F)
# =============================================================================

def _assemble_atari_st_m68k() -> bytes:
    """Assemble clean-room Motorola 68000 Big-Endian bare-metal Atari ST driver.
    Entry: D0 = input_mask, D1 = frame_num, D2 = mode (0..2).
    Writes authentic Atari ST Shifter 9-bit RGB333 palette ($00FF8240..$00FF825E),
    Yamaha YM2149F PSG registers ($00FF8800/$00FF8802), and ST state RAM ($00020000)."""
    a = _M68kAsm()

    # ST State RAM @ 0x00020000:
    #   [0]=orb_x, [4]=orb_y, [8]=orb_vy, [12]=cur_x, [16]=cur_y,
    #   [20]=scroll_x, [24]=seq_step, [28]=midi_tx, [32]=mode
    a.label("st_step")
    a.movel_imm_a(0x00020000, 5)   # A5 = ST state RAM
    a.movel_imm_a(0x00FF8240, 6)   # A6 = Atari ST Shifter Palette MMIO ($FF8240..$FF825E)
    a.movel_imm_a(0x00FF8800, 4)   # A4 = Yamaha YM2149F GI Sound Chip MMIO ($FF8800/$FF8802)

    a.movel_d_disp(2, 32, 5)       # save mode

    # 1. Update interactive desktop mouse cursor (D3=cur_x, D4=cur_y) from input_mask (D0)
    a.movel_disp_d(12, 5, 3)
    a.movel_disp_d(16, 5, 4)
    a.movel_d_d(0, 7); a.andl_imm_d(1, 7); a.beq_w("st_no_l"); a.addl_imm_d(-4 & 0xFFFFFFFF, 3); a.label("st_no_l")
    a.movel_d_d(0, 7); a.andl_imm_d(2, 7); a.beq_w("st_no_r"); a.addl_imm_d(4, 3);               a.label("st_no_r")
    a.movel_d_d(0, 7); a.andl_imm_d(4, 7); a.beq_w("st_no_u"); a.addl_imm_d(-4 & 0xFFFFFFFF, 4); a.label("st_no_u")
    a.movel_d_d(0, 7); a.andl_imm_d(8, 7); a.beq_w("st_no_d"); a.addl_imm_d(4, 4);               a.label("st_no_d")
    # Autonomous gentle cursor cruise when idle
    a.movel_d_d(0, 7); a.andl_imm_d(15, 7); a.bne_w("st_cur_clamp")
    a.movel_d_d(1, 7); a.andl_imm_d(64, 7); a.beq_w("st_cur_fwd")
    a.addl_imm_d(-1 & 0xFFFFFFFF, 3); a.bra_w("st_cur_clamp")
    a.label("st_cur_fwd")
    a.addl_imm_d(1, 3)
    a.label("st_cur_clamp")
    a.cmpl_imm_d(18, 3); a.bcc_w(0xC, "st_cx_lo"); a.moveq(18, 3); a.label("st_cx_lo")
    a.cmpl_imm_d(188, 3); a.bcc_w(0xF, "st_cx_hi"); a.movel_imm_d(188, 3); a.label("st_cx_hi")
    a.cmpl_imm_d(22, 4); a.bcc_w(0xC, "st_cy_lo"); a.moveq(22, 4); a.label("st_cy_lo")
    a.cmpl_imm_d(134, 4); a.bcc_w(0xF, "st_cy_hi"); a.movel_imm_d(134, 4); a.label("st_cy_hi")
    a.movel_d_disp(3, 12, 5)
    a.movel_d_disp(4, 16, 5)

    # 2. Update bouncing 3D Demoscene Metallic Orb physics via real 68000 signed 32-bit math
    a.movel_disp_d(0, 5, 3)        # orb_x (Q4 fixed point)
    a.movel_disp_d(4, 5, 4)        # orb_y (Q4)
    a.movel_disp_d(8, 5, 6)        # orb_vy (Q4)
    # Space pulses orb bounce safely only when orb is below upper ceiling band (prevents off-screen launch!)
    a.movel_d_d(0, 7); a.andl_imm_d(16, 7); a.beq_w("st_no_spc")
    a.cmpl_imm_d(640, 4); a.blt_w("st_no_spc")
    a.movel_imm_d(-78 & 0xFFFFFFFF, 6)
    a.label("st_no_spc")
    a.addl_imm_d(3, 6)             # gravity += 3
    a.addl_d_d(6, 4)               # orb_y += orb_vy
    # Strict ceiling clamp: orb_y >= 384 (y >= 24px inside viewport) with downward bounce!
    a.cmpl_imm_d(384, 4); a.bcc_w(0xC, "st_orb_top_ok")
    a.movel_imm_d(384, 4)
    a.movel_imm_d(20, 6)
    a.label("st_orb_top_ok")
    a.cmpl_imm_d(1440, 4); a.blt_w("st_orb_ok")
    a.movel_imm_d(1440, 4)
    a.movel_imm_d(-76 & 0xFFFFFFFF, 6)  # elastic floor bounce!
    a.label("st_orb_ok")
    # Horizontal patrol using frame_num (D1)
    a.movel_d_d(1, 7); a.andl_imm_d(127, 7)
    a.cmpl_imm_d(64, 7); a.blt_w("st_ox_fwd")
    a.addl_imm_d(-22 & 0xFFFFFFFF, 3); a.bra_w("st_ox_st")
    a.label("st_ox_fwd")
    a.addl_imm_d(22, 3)
    a.label("st_ox_st")
    a.cmpl_imm_d(540, 3); a.bcc_w(0xC, "st_ox_lo"); a.movel_imm_d(540, 3); a.label("st_ox_lo")
    a.cmpl_imm_d(2680, 3); a.bcc_w(0xF, "st_ox_hi"); a.movel_imm_d(2680, 3); a.label("st_ox_hi")
    a.movel_d_disp(3, 0, 5)
    a.movel_d_disp(4, 4, 5)
    a.movel_d_disp(6, 8, 5)

    # 3. Advance scroller & MIDI packet counter
    a.movel_disp_d(20, 5, 3); a.addl_imm_d(2, 3); a.movel_d_disp(3, 20, 5)
    a.movel_disp_d(28, 5, 3); a.addl_imm_d(1, 3); a.movel_d_disp(3, 28, 5)

    # 4. Write all 16 Atari ST Shifter 9-bit RGB333 Palette Registers ($FF8240..$FF825E)
    #    Each entry is 0x0RGB where R,G,B in 0..7, modulated live by frame_num via MULS.W!
    a.moveq(15, 7)                 # loop counter 15..0
    a.movel_imm_a(0x00FF8240, 6)
    a.label("st_pal_loop")
    a.movel_d_d(7, 3)              # idx
    a.movel_d_d(1, 4); a.lsrl_imm(2, 4); a.addl_d_d(4, 3)  # idx + (frame >> 2)
    a.movel_d_d(3, 4); a.andl_imm_d(7, 4); a.lsll_imm(8, 4) # R (bits 10..8)
    a.movel_d_d(3, 6); a.addl_imm_d(2, 6); a.andl_imm_d(7, 6); a.lsll_imm(4, 6) # G (bits 6..4)
    a.addl_d_d(6, 4)
    a.movel_d_d(3, 6); a.addl_imm_d(5, 6); a.andl_imm_d(7, 6) # B (bits 2..0)
    a.addl_d_d(6, 4)
    a.movew_d_post(4, 6)           # MOVE.W D4, (A6)+ -> Shifter $FF8240+!
    a.dbra(7, "st_pal_loop")

    # 5. Drive authentic Yamaha YM2149F GI Sound Chip ($FF8800=reg select, $FF8802=data write)
    #    100% of audio frequencies come from these real 68000 MULS.W + ROM table writes!
    a.movel_d_d(1, 3); a.lsrl_imm(3, 3); a.andl_imm_d(15, 3)
    a.movel_d_disp(3, 24, 5)       # save seq_step
    a.lsrl_imm(2, 3); a.andl_imm_d(3, 3)  # D3 = bar (0..3)
    # Compute iconic 25 Hz ST fast chord arpeggio step: D4 = (frame >> 1) % 3
    a.movel_d_d(1, 4); a.lsrl_imm(1, 4); a.andl_imm_d(15, 4)
    a.label("st_mod3")
    a.cmpl_imm_d(3, 4); a.blt_w("st_mod3_ok")
    a.addl_imm_d(-3 & 0xFFFFFFFF, 4)
    a.bra_w("st_mod3")
    a.label("st_mod3_ok")

    def emit_ym_pair(reg_lo: int, reg_hi: int, per_d: int) -> None:
        # Write low byte to reg_lo and high nibble to reg_hi via authentic $00FF8800/$00FF8802!
        a.movel_d_d(per_d, 7); a.andl_imm_d(0xFF, 7)
        a.movel_imm_a(0x00FF8800, 4); a.moveq(reg_lo, 0); a.movew_d_post(0, 4); a.movew_d_post(7, 4)
        a.movel_d_d(per_d, 7); a.lsrl_imm(8, 7); a.andl_imm_d(0x0F, 7)
        a.movel_imm_a(0x00FF8800, 4); a.moveq(reg_hi, 0); a.movew_d_post(0, 4); a.movew_d_post(7, 4)

    # Channel A: lookup st_ym_tbl[bar * 3 + arp] via authentic 68000 MULS.W!
    a.movel_d_d(3, 6); a.moveq(3, 7); a.mulsw_d_d(7, 6)  # D6 = bar * 3
    a.addl_d_d(4, 6); a.lsll_imm(2, 6)                   # byte offset = (bar*3 + arp) * 4
    a.lea_pc("st_ym_tbl", 3); a.addal_d_a(6, 3); a.movel_an_d(3, 6)
    a.cmpl_imm_d(2, 2); a.bne_w("st_ym_ca_ok")           # Mode 2: octave-up lead
    a.lsrl_imm(1, 6)
    a.label("st_ym_ca_ok")
    emit_ym_pair(0, 1, 6)

    # Channel B: lookup st_ym_tbl[bar * 3 + ((arp + 1) % 3)] >> 1 (octave-up shimmer)
    a.addl_imm_d(1, 4); a.cmpl_imm_d(3, 4); a.blt_w("st_arp1_ok"); a.moveq(0, 4); a.label("st_arp1_ok")
    a.movel_d_d(3, 6); a.moveq(3, 7); a.mulsw_d_d(7, 6)
    a.addl_d_d(4, 6); a.lsll_imm(2, 6)
    a.lea_pc("st_ym_tbl", 3); a.addal_d_a(6, 3); a.movel_an_d(3, 6)
    a.lsrl_imm(1, 6)
    emit_ym_pair(2, 3, 6)

    # Channel C: lookup root st_ym_tbl[bar * 3] << 1 (octave-down YM2149F buzzer bass)
    a.movel_d_d(3, 6); a.moveq(3, 7); a.mulsw_d_d(7, 6); a.lsll_imm(2, 6)
    a.lea_pc("st_ym_tbl", 3); a.addal_d_a(6, 3); a.movel_an_d(3, 6)
    a.lsll_imm(1, 6)
    emit_ym_pair(4, 5, 6)
    a.rts()

    # Big-Endian 12-entry YM2149F 125 kHz concert-pitch chord table (Am, F, G, Em)
    a.label("st_ym_tbl")
    for period in (568, 478, 379, 716, 568, 478, 638, 506, 426, 758, 506, 379):
        a.w32(period)
    return a.finalize()


def build_atari_st_shifter_ym2149_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build Bare-Metal 1985 Atari 520ST / 1040ST Motorola 68000 + Shifter + YM2149F WASM."""
    code = _assemble_atari_st_m68k()
    code_sha = hashlib.sha256(code).hexdigest()
    drv = LoadedDriver(
        name="atari_st_shifter_68k.bin",
        source_path="clean_room_atari_st",
        sha256=code_sha,
        raw_size=len(code),
        fmt="ATARI_ST_68K",
        arch="m68k",
        image_base=0x00010000,
        entry_va=0x00010000,
        image=bytearray(code),
        sections=[SectionInfo(".text", 0x00010000, len(code), len(code), 0x60000020)],
    )
    res = lift_m68k_driver(drv, prefix="st73", strict=True, embed_image=True)
    lifted = _rewrite_m68k_to_trampoline(res.c_source, "st73", res.discovered_vas)

    host_c = f'''
/* Bare-Metal 1985 Atari 520ST / 1040ST (8 MHz Motorola 68000 BE + Shifter $FF8240 + YM2149F)
 * Real Motorola 68000 code ({res.insn_count} insns, {len(res.discovered_vas)} blks, 0 unsup). Zero TOS/GEM ROM! */
static uint8_t  g_st_rom[4096];        /* 0x00010000..0x00010FFF: ST big-endian code + YM table */
static uint8_t  g_st_ram[65536];       /* 0x00020000..0x0002FFFF: ST state + stack */
static uint16_t g_shifter_pal[16];     /* $FF8240..$FF825E: 9-bit RGB333 palette */
static uint32_t g_ym_sel = 0u;
static uint32_t g_ym_reg[16];
static uint32_t g_shifter_writes = 0u;
static uint32_t g_ym_writes = 0u;
static janus_bus_t g_bus;
static janus_m68k_cpu_t g_cpu;
static float    g_ym_ph[3] = {{0.0f, 0.0f, 0.0f}};
static float    g_ym_fcur[3] = {{220.00f, 523.25f, 110.00f}};
static float    g_ym_lp_l = 0.0f, g_ym_lp_r = 0.0f;
static float    g_ym_scope[3][48];

static uint32_t st_r32_ram(uint32_t off) {{
    return ((uint32_t)g_st_ram[off] << 24) | ((uint32_t)g_st_ram[off+1u] << 16)
         | ((uint32_t)g_st_ram[off+2u] << 8) | (uint32_t)g_st_ram[off+3u];
}}
static void st_w32_ram(uint32_t off, uint32_t v) {{
    g_st_ram[off] = (uint8_t)(v >> 24); g_st_ram[off+1u] = (uint8_t)(v >> 16);
    g_st_ram[off+2u] = (uint8_t)(v >> 8); g_st_ram[off+3u] = (uint8_t)v;
}}

static uint32_t st_mmio_r(janus_bus_t *b, uint32_t a, int w) {{
    (void)b; (void)w;
    if (a >= 0x00FF8240u && a < 0x00FF8260u) {{
        uint32_t idx = (a - 0x00FF8240u) >> 1;
        return (a & 1u) ? (g_shifter_pal[idx] & 0xFFu) : ((g_shifter_pal[idx] >> 8) & 0xFFu);
    }}
    return 0u;
}}
static void st_mmio_w(janus_bus_t *b, uint32_t a, uint32_t v, int w) {{
    (void)b; (void)w;
    if (a >= 0x00FF8240u && a < 0x00FF8260u) {{
        uint32_t idx = (a - 0x00FF8240u) >> 1;
        if (w == 2) g_shifter_pal[idx] = (uint16_t)(v & 0x0777u);
        else if (a & 1u) g_shifter_pal[idx] = (uint16_t)((g_shifter_pal[idx] & 0x0700u) | (v & 0x0077u));
        else g_shifter_pal[idx] = (uint16_t)((g_shifter_pal[idx] & 0x0077u) | ((v & 0x07u) << 8));
        g_shifter_writes++;
    }} else if (a >= 0x00FF8800u && a < 0x00FF8810u) {{
        if ((a & 3u) == 0u) g_ym_sel = v & 15u;
        else if ((a & 3u) == 2u) {{ g_ym_reg[g_ym_sel & 15u] = v & 0xFFu; g_ym_writes++; }}
    }}
}}

static void st_render_ym2149(uint32_t mode) {{
    (void)mode;
    /* 100% hardware-coupled Yamaha YM2149F synthesis driven directly from 68000 $FF8800/$FF8802 writes!
     * Atari ST YM2149F master clock = 2.000 MHz / 16 = 125,000 Hz. */
    uint32_t p0 = (g_ym_reg[0] & 0xFFu) | ((g_ym_reg[1] & 0x0Fu) << 8);
    uint32_t p1 = (g_ym_reg[2] & 0xFFu) | ((g_ym_reg[3] & 0x0Fu) << 8);
    uint32_t p2 = (g_ym_reg[4] & 0xFFu) | ((g_ym_reg[5] & 0x0Fu) << 8);
    float f0 = (p0 >= 32u) ? (125000.0f / (float)p0) : 220.0f;
    float f1 = (p1 >= 32u) ? (125000.0f / (float)p1) : 440.0f;
    float f2 = (p2 >= 32u) ? (125000.0f / (float)p2) : 110.0f;
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_ym_fcur[0] += (f0 - g_ym_fcur[0]) * 0.06f;
        g_ym_fcur[1] += (f1 - g_ym_fcur[1]) * 0.06f;
        g_ym_fcur[2] += (f2 - g_ym_fcur[2]) * 0.04f;
        g_ym_ph[0] += g_ym_fcur[0] / 44100.0f; if (g_ym_ph[0] >= 1.0f) g_ym_ph[0] -= 1.0f;
        g_ym_ph[1] += g_ym_fcur[1] / 44100.0f; if (g_ym_ph[1] >= 1.0f) g_ym_ph[1] -= 1.0f;
        g_ym_ph[2] += g_ym_fcur[2] / 44100.0f; if (g_ym_ph[2] >= 1.0f) g_ym_ph[2] -= 1.0f;
        float c0 = ((g_ym_ph[0] < 0.50f) ? 1.0f : -1.0f) * 0.088f;
        float c1 = ((g_ym_ph[1] < 0.25f) ? 0.75f : -0.25f) * 0.064f;
        /* Classic YM2149F hardware saw-envelope buzzer bass */
        float c2 = (g_ym_ph[2] * 2.0f - 1.0f) * 0.095f;
        if ((i % 15u) == 0u && (i / 15u) < 48u) {{
            uint32_t k = i / 15u;
            g_ym_scope[0][k] = c0 * 6.0f;
            g_ym_scope[1][k] = c1 * 7.5f;
            g_ym_scope[2][k] = c2 * 5.5f;
        }}
        float ml = c0 * 0.92f + c1 * 1.12f + c2;
        float mr = c0 * 1.12f + c1 * 0.88f + c2;
        g_ym_lp_l += 0.36f * (ml - g_ym_lp_l);
        g_ym_lp_r += 0.36f * (mr - g_ym_lp_r);
        dsp_write_sample(i, g_ym_lp_l, g_ym_lp_r, 0.22f, 0.28f, 0.55f);
    }}
}}

/* Iconic 1985 Atari 1040ST Dove-Grey Sloped Wedge Bezel + 10 Angled Parallelogram F1..F10 Keys! */
static void draw_st_bezel(uint32_t mode) {{
    hw_vgrad(0, 0, 320, 17, 198, 200, 204, 152, 156, 162);
    fb_hline(0, 320, 16, 72, 76, 84);
    /* Silver & Slate ATARI 1040ST Badge on top-left */
    fb_rect(3, 2, 72, 12, 42, 46, 54);
    fb_text(6, 5, "ATARI 1040ST", 238, 244, 252, 1);
    /* 10 Iconic Angled Parallelogram Atari ST Function Keys F1..F10! */
    for (int k = 0; k < 10; k++) {{
        int32_t kx = 80 + k * 21;
        int lit = ((int)mode == (k % 3) && k < 3);
        for (int32_t r = 0; r < 11; r++) {{
            int32_t skew = (10 - r) >> 2;
            fb_rect(kx + skew, 3 + r, 17, 1, lit ? 108 : 132, lit ? 196 : 136, lit ? 124 : 142);
        }}
        fb_hline(kx + 2, kx + 19, 3, 212, 216, 222);
        if (k < 9) {{
            char fk[3] = {{ 'F', (char)('1' + k), 0 }};
            fb_text(kx + 4, 5, fk, lit ? 14 : 32, lit ? 24 : 36, lit ? 18 : 42, 1);
        }} else {{
            fb_text(kx + 1, 5, "F10", 32, 36, 42, 1);
        }}
    }}
    /* Iconic Glowing Emerald Atari ST Floppy / Power LEDs at top-right */
    hw_led(298, 8, 2, 56, 248, 108, 1.0f);
    hw_led(310, 8, 2, 255, 196, 52, (g_frame_num & 8u) ? 0.95f : 0.25f);
}}

__attribute__((export_name("janus_wasm_init"))) int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_gpu_packets = 0u; g_faults = 0u; g_traps = 0u; g_mode = 0u;
    g_shifter_writes = 0u; g_ym_writes = 0u; g_ym_sel = 0u;
    g_ym_lp_l = 0.0f; g_ym_lp_r = 0.0f;
    memset(g_st_rom, 0, sizeof(g_st_rom));
    memcpy(g_st_rom, st73_image_bytes, ST73_IMAGE_SIZE < sizeof(g_st_rom) ? ST73_IMAGE_SIZE : sizeof(g_st_rom));
    memset(g_st_ram, 0, sizeof(g_st_ram));
    memset(g_shifter_pal, 0, sizeof(g_shifter_pal));
    memset(g_ym_reg, 0, sizeof(g_ym_reg));
    memset(g_ym_scope, 0, sizeof(g_ym_scope));
    st_w32_ram(0u, 1500u);  /* orb_x Q4 */
    st_w32_ram(4u, 720u);   /* orb_y Q4 */
    st_w32_ram(8u, 0u);     /* orb_vy */
    st_w32_ram(12u, 96u);   /* cur_x */
    st_w32_ram(16u, 74u);   /* cur_y */
    memset(&g_bus, 0, sizeof(g_bus)); memset(&g_cpu, 0, sizeof(g_cpu));
    g_bus.mmio_read = st_mmio_r; g_bus.mmio_write = st_mmio_w;
    janus_bus_map(&g_bus, 0x00010000u, (uint32_t)sizeof(g_st_rom), g_st_rom, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00020000u, (uint32_t)sizeof(g_st_ram), g_st_ram, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x00FF8000u, 0x1000u, NULL, JANUS_MEM_MMIO);
    g_cpu.bus = &g_bus;
    g_cpu.a[7] = 0x0002F800u;
    g_cpu.d[0] = 0u; g_cpu.d[1] = 0u; g_cpu.d[2] = 0u;
    st73_call(&g_cpu, 0x00010000u);
    g_audio_frames = 735u;
    dsp_reset_reverb();
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame"))) int32_t janus_wasm_step_frame(uint32_t input_mask) {{
    uint32_t mode = (input_mask >> 5) & 7u;
    if (mode > 2u) mode = 0u;
    g_mode = mode;

    g_cpu.a[7] = 0x0002F800u;
    g_cpu.d[0] = input_mask & 31u;
    g_cpu.d[1] = g_frame_num;
    g_cpu.d[2] = mode;
    st73_call(&g_cpu, 0x00010000u);

    g_frame_num++;
    g_gpu_packets = g_shifter_writes + g_ym_writes + g_frame_num;
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    st_render_ym2149(mode);

    fb_clear(146, 150, 156);
    draw_st_bezel(mode);

    int32_t vx = 6, vy = 20, vw = 208, vh = 154;
    fb_rect(4, 18, 212, 158, 48, 52, 60);
    fb_rect_outline(4, 18, 212, 158, 212, 216, 224);

    if (mode == 0u) {{
        /* MODE 0: 1988 Atari ST Demoscene Timer-B Sync-Raster Bars + Reflective 3D Orb + Scroller! */
        fb_rect(vx, vy, vw, vh, 6, 8, 16);
        /* Perspective Checkered ST Demoscene Floor (py = 94..153) */
        for (int32_t py = 94; py < vh; py++) {{
            float z = 34.0f / (float)(py - 84);
            for (int32_t px = 0; px < vw; px++) {{
                float u = ((float)(px - vw / 2) * z * 0.055f);
                float v = z * 0.65f + (float)g_frame_num * 0.08f;
                int chk = (((int)(u + 200.0f) + (int)(v + 200.0f)) & 1);
                uint8_t br = chk ? 52 : 16, bg = chk ? 124 : 26, bb = chk ? 218 : 56;
                fb_px(vx + px, vy + py, br, bg, bb);
            }}
        }}
        /* Iconic Atari ST Timer-B HBL Sync-Raster Rainbow Bars gliding across the upper sky! */
        for (int b = 0; b < 5; b++) {{
            int32_t cy = vy + 46 + (int32_t)(q_sinf((float)g_frame_num * 0.065f + (float)b * 0.95f) * 32.0f);
            uint16_t p9 = g_shifter_pal[(b * 3 + 1) & 15];
            uint8_t rr = (uint8_t)(((p9 >> 8) & 7u) * 36u);
            uint8_t rg = (uint8_t)(((p9 >> 4) & 7u) * 36u);
            uint8_t rb = (uint8_t)((p9 & 7u) * 36u);
            for (int dy = -5; dy <= 5; dy++) {{
                int32_t y = cy + dy;
                if (y < vy || y >= vy + 94) continue;
                int32_t lum = 256 - (dy < 0 ? -dy : dy) * 38;
                fb_rect(vx, y, vw, 1, fb_clamp8((rr * lum) >> 8), fb_clamp8((rg * lum) >> 8), fb_clamp8((rb * lum) >> 8));
            }}
        }}
        /* Bouncing 3D Reflective Chrome Sphere driven directly by lifted 68000 signed Q4 physics! */
        int32_t ox = vx + (((int32_t)st_r32_ram(0u)) >> 4);
        int32_t oy = vy + (((int32_t)st_r32_ram(4u)) >> 4);
        int32_t rad = 22;
        for (int32_t dy = -rad; dy <= rad; dy++) {{
            for (int32_t dx = -rad; dx <= rad; dx++) {{
                if (dx * dx + dy * dy > rad * rad) continue;
                int32_t px = ox + dx, py = oy + dy;
                if (px < vx || px >= vx + vw || py < vy || py >= vy + vh) continue;
                float nx = (float)dx / (float)rad, ny = (float)dy / (float)rad;
                float nz = 1.0f - nx * nx - ny * ny;
                float spec = (nx * -0.45f + ny * -0.55f + nz * 0.72f);
                if (spec < 0.0f) spec = 0.0f;
                int band = (int)((ny + 1.0f) * 4.0f + (float)g_frame_num * 0.08f) & 1;
                uint8_t cr = fb_clamp8((int32_t)((band ? 110.0f : 44.0f) + spec * 195.0f));
                uint8_t cg = fb_clamp8((int32_t)((band ? 188.0f : 96.0f) + spec * 185.0f));
                uint8_t cb = fb_clamp8((int32_t)((band ? 255.0f : 196.0f) + spec * 155.0f));
                fb_px(px, py, cr, cg, cb);
            }}
        }}
        /* Classic Atari ST Sine-Wave Demoscene Scroller Ribbon */
        static const char *SCR = "ATARI 1040ST 68000 SHIFTER + YM2149F DEMOSCENE   ";
        uint32_t scr_x = st_r32_ram(20u);
        for (int i = 0; i < 32; i++) {{
            char ch = SCR[((scr_x >> 3) + (uint32_t)i) % 49u];
            int32_t sx = vx + 4 + i * 6 - (int32_t)(scr_x & 7u);
            int32_t sy = vy + 136 + (int32_t)(q_sinf((float)i * 0.35f + (float)g_frame_num * 0.12f) * 6.0f);
            if (sx >= vx && sx < vx + vw - 6) fb_glyph(sx, sy, ch, 255, 242, 112, 1);
        }}
    }} else if (mode == 1u) {{
        /* MODE 1: Iconic 1985 Atari ST Vivid Kelly-Green Clean-Room Desktop + $FF8240 Palette! */
        fb_rect(vx, vy, vw, vh, 36, 178, 72); /* Unmistakable Atari ST Green Desktop! */
        /* Crisp White Top Menu Bar */
        fb_rect(vx, vy, vw, 11, 248, 250, 252);
        fb_hline(vx, vx + vw, vy + 11, 18, 20, 24);
        fb_text(vx + 5, vy + 2, "DESK  FILE  VIEW  OPTIONS", 16, 18, 24, 1);
        /* Clean-Room Floppy Disk A: & B: Icons on Left */
        for (int d = 0; d < 2; d++) {{
            int32_t iy = vy + 18 + d * 32;
            fb_rect(vx + 8, iy, 22, 18, 246, 248, 252);
            fb_rect_outline(vx + 8, iy, 22, 18, 16, 18, 24);
            fb_rect(vx + 13, iy + 1, 12, 6, 164, 170, 180);
            fb_text(vx + 8, iy + 20, d == 0 ? "FLOP A" : "FLOP B", 248, 252, 248, 1);
        }}
        /* Crisp Clean-Room ST Desktop File Window with Title Bar & Live Shifter $FF8240 Palette! */
        fb_rect(vx + 46, vy + 20, 154, 112, 246, 248, 252);
        fb_rect_outline(vx + 46, vy + 20, 154, 112, 16, 18, 24);
        fb_rect(vx + 47, vy + 21, 152, 11, 36, 112, 206);
        fb_text(vx + 52, vy + 23, "A:/JANUS_ST/SHIFTER", 252, 254, 255, 1);
        fb_text(vx + 52, vy + 37, "SHIFTER 9-BIT ($FF8240):", 18, 22, 30, 1);
        for (int c = 0; c < 16; c++) {{
            uint16_t p9 = g_shifter_pal[c];
            uint8_t r = (uint8_t)(((p9 >> 8) & 7u) * 36u);
            uint8_t g = (uint8_t)(((p9 >> 4) & 7u) * 36u);
            uint8_t b = (uint8_t)((p9 & 7u) * 36u);
            int32_t sx = vx + 52 + (c & 7) * 18;
            int32_t sy = vy + 49 + (c >> 3) * 18;
            fb_rect(sx, sy, 15, 14, r, g, b);
            fb_rect_outline(sx, sy, 15, 14, 20, 22, 28);
        }}
        fb_text(vx + 52, vy + 92, "1040STF 1024KB RAM", 32, 38, 52, 1);
        fb_text(vx + 52, vy + 104, "ZERO ATARI TOS ROM", 24, 128, 54, 1);
        fb_text(vx + 52, vy + 116, "ARROWS MOVE CURSOR", 64, 72, 92, 1);
        /* Interactive Crisp Black-and-White Arrow Pointer driven by lifted 68000 RAM! */
        int32_t cx = vx + (int32_t)st_r32_ram(12u), cy = vy + (int32_t)st_r32_ram(16u);
        for (int k = 0; k < 9; k++) {{
            fb_hline(cx, cx + k + 1, cy + k, 12, 14, 18);
            if (k > 1 && k < 8) fb_hline(cx + 1, cx + k, cy + k, 255, 255, 255);
        }}
    }} else {{
        /* MODE 2: Yamaha YM2149F 3-Ch PSG & Built-In 5-Pin DIN MIDI Studio */
        fb_rect(vx, vy, vw, vh, 10, 14, 22);
        fb_text(vx + 6, vy + 4, "YM2149F PSG + 5-PIN DIN MIDI", 118, 238, 255, 1);
        static const uint8_t YMR[3] = {{255, 92, 138}}, YMG[3] = {{196, 236, 255}}, YMB[3] = {{64, 255, 136}};
        for (int ch = 0; ch < 3; ch++) {{
            int32_t sy = vy + 18 + ch * 32;
            fb_rect(vx + 6, sy, 196, 26, 6, 10, 16);
            fb_rect_outline(vx + 6, sy, 196, 26, 52, 68, 92);
            int32_t prev = sy + 13;
            for (int k = 0; k < 48; k++) {{
                int32_t px = vx + 10 + k * 4;
                int32_t py = sy + 13 - (int32_t)(g_ym_scope[ch][k] * 10.0f);
                if (py < sy + 2) py = sy + 2; if (py > sy + 24) py = sy + 24;
                if (k > 0) fb_line(px - 4, prev, px, py, YMR[ch], YMG[ch], YMB[ch], 0);
                prev = py;
            }}
        }}
        /* Iconic Built-In Atari ST 5-Pin DIN MIDI IN / MIDI OUT Port Graphics! */
        fb_text(vx + 8, vy + 120, "MIDI IN", 118, 246, 148, 1);
        fb_circle(vx + 72, vy + 132, 12, 26, 30, 38, 1);
        fb_circle(vx + 72, vy + 132, 12, 146, 158, 178, 0);
        fb_circle(vx + 66, vy + 130, 2, 86, 255, 128, 1);
        fb_circle(vx + 78, vy + 130, 2, 86, 255, 128, 1);
        fb_circle(vx + 72, vy + 125, 2, 86, 255, 128, 1);
        fb_text(vx + 104, vy + 120, "MIDI OUT", 255, 206, 84, 1);
        fb_circle(vx + 174, vy + 132, 12, 26, 30, 38, 1);
        fb_circle(vx + 174, vy + 132, 12, 146, 158, 178, 0);
        fb_circle(vx + 168, vy + 130, 2, 255, 212, 86, 1);
        fb_circle(vx + 180, vy + 130, 2, 255, 212, 86, 1);
        fb_circle(vx + 174, vy + 125, 2, 255, 212, 86, 1);
        fb_text(vx + 8, vy + 136, "31.25 KBAUD", 168, 206, 232, 1);
    }}

    /* Right Telemetry Panel: Real Motorola 68000 BE + Shifter + YM2149F Proof */
    hw_metal_panel(220, 18, 96, 158, 34, 38, 46, 18, 20, 26);
    fb_text(224, 23, "M68000 8MHZ", 118, 224, 255, 1);
    fb_text(224, 33, "{res.insn_count} 68K OPS", 130, 245, 175, 1);
    fb_text(224, 43, "{len(res.discovered_vas)} BLKS 0U", 130, 245, 175, 1);
    fb_text(224, 55, "SHIFTER W:", 156, 184, 214, 1);
    fb_num(224, 65, (int32_t)(g_shifter_writes & 0x7FFFFFFFu), 255, 224, 110, 1);
    fb_text(224, 77, "YM2149 W:", 156, 184, 214, 1);
    fb_num(224, 87, (int32_t)(g_ym_writes & 0x7FFFFFFFu), 118, 238, 255, 1);
    fb_text(224, 99, "MIDI PKTS:", 156, 184, 214, 1);
    fb_num(224, 109, (int32_t)(st_r32_ram(28u) & 0x7FFFFFFFu), 124, 248, 162, 1);
    fb_text(224, 122, "SHIFTER 9B:", 156, 184, 214, 1);
    for (int c = 0; c < 8; c++) {{
        uint16_t p9 = g_shifter_pal[c];
        fb_rect(224 + c * 11, 132, 9, 9, (uint8_t)(((p9>>8)&7u)*36u), (uint8_t)(((p9>>4)&7u)*36u), (uint8_t)((p9&7u)*36u));
    }}
    fb_text(224, 148, "WASD + SPACE", 162, 198, 224, 1);
    fb_text(224, 160, "ZERO TOS ROM", 128, 246, 168, 1);

    fb_hash_frame();
    return 1;
}}
'''
    full_c = (
        _WASM_PRELUDE_C + "\n"
        + fb_canvas_c(320, 180, 1) + "\n"
        + studio_reverb_dsp_c() + "\n"
        + _HW_UI_C + "\n"
        + fb_exports_c(len(res.discovered_vas)) + "\n"
        + lifted + "\n"
        + host_c
    )
    td = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="janus_p73_st_"))
    sz = _compile_wasm(full_c, Path(out_wasm), td, "atari_st_shifter_ym2149")
    raw = Path(out_wasm).read_bytes()
    return {
        "key": "atari_st_shifter_ym2149",
        "file": Path(out_wasm).name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size": sz,
        "insns": res.insn_count,
        "blocks": len(res.discovered_vas),
        "code_sha256": code_sha,
    }


def build_all_pass73_new_micros(out_dir: str | Path) -> List[Dict[str, object]]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    return [
        build_zx_spectrum_ula_ay_wasm(out / "z80_zx_spectrum_ula_ay.wasm"),
        build_apple2_hires_speaker_wasm(out / "m6502_apple2_hires_speaker.wasm"),
        build_atari_st_shifter_ym2149_wasm(out / "m68k_atari_st_shifter_ym2149.wasm"),
    ]
