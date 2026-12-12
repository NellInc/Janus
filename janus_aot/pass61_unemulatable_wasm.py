"""Pass 61 Track 3 WASM Builders (8 Notoriously 'Unemulatable' & Exotic Silicon Zero-Import WASMs):
  9.  Intel iAPX 432 (1981 Bit-Aligned 6..321-Bit Capability Object CPU)
  10. Symbolics 3600 / MIT CADR Lisp Machine (36-Bit Tagged Words + CDR-Coding + GC Barriers)
  11. INMOS Transputer T800 (1985 Occam/CSP 4-Link Hardware Message-Passing Mesh)
  12. Intel i860 (1989 Dual-Issue + Exposed 3-Stage FP Pipeline Latches + Z-Buffer)
  13. Atari 2600 TIA 'Racing the Beam' (6507, 128B RAM, Zero Framebuffer, 76 Cycles/Scanline via lift_6502.py!)
  14. SNES Super FX (Argonaut GSU-2 RISC Coprocessor + 8-Pixel Cache + Bus Contention)
  15. Connection Machine CM-2 (1987 65,536-PE 1-Bit 12D Hypercube SIMD + LED Cube)
  16. Nintendo Virtual Boy (1995 NEC V810 32-Bit RISC + Dual-Eye Stereoscopic Red LED / Anaglyph)
"""
from __future__ import annotations

from pathlib import Path
import re
from typing import Optional

from .pass60_extreme_wasm import _shared_3d_geo_c
from .pass61_quantum_esoteric_wasm import _compile_p61_wasm, _std_harden_exports_c
from .ps4_ps5_wasm_rescue import _wasm_freestanding_prologue


# ===========================================================================
# 9. INTEL iAPX 432 (1981 BIT-ALIGNED CAPABILITY OBJECT CPU)
# ===========================================================================

def build_iapx432_capability_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    from .lift_unemulatable_isas import lift_iapx432_bitstream_to_c

    # Non-byte-aligned 13-bit & 17-bit instructions concatenated without byte boundaries!
    bits = (
        "0001" "000" "01" "0011"        # bit 0  (13b): CAP_LOAD AD0 type=1 imm=3
        "0010" "001" "01" "0101"        # bit 13 (13b): CAP_ADD_STORE AD1 imm=5
        "0001" "010" "10" "0010"        # bit 26 (13b): CAP_LOAD AD2 type=2 imm=2
        "1001" "011" "01" "0011" "0000" # bit 39 (17b): CAP_RESTRICT AD3 rights&=3
        "0010" "100" "01" "0111"        # bit 56 (13b): CAP_ADD_STORE AD4 imm=7
        "1010" "000" "00" "0000" "0000" # bit 69 (17b): HARDWARE_GC_MARK_SWEEP
        "0001" "101" "01" "0100"        # bit 86 (13b): CAP_LOAD AD5 type=1 imm=4
        "0010" "110" "10" "0011"        # bit 99 (13b): CAP_ADD_STORE AD6 imm=3
    )
    res = lift_iapx432_bitstream_to_c(bits, prefix="i432")

    step_body = '''
    uint32_t inject_fault = ((g_mode % 3u) == 1u) ? 1u : 0u;
    i432_exec(&g_432, inject_fault);
    g_pkts += 8u;
    /* Render 8 hardware Access Descriptor (AD) capability pillars with rights/type-tag rings */
    for (uint32_t i = 0u; i < 8u; i++) {
        float x = -0.98f + (float)i * 0.28f;
        float h = 0.14f + (float)(g_432.caps[i].val & 63u) * 0.011f;
        uint32_t trapped = (inject_fault && (i == 0u || i == 2u || i == 5u));
        float cr = trapped ? 1.00f : (((g_mode % 3u) == 2u) ? 0.35f : 0.24f);
        float cg = trapped ? 0.18f : (((g_mode % 3u) == 2u) ? 0.92f : 0.72f);
        float cb = trapped ? 0.20f : 0.96f;
        c432_box3d(x, -0.40f + h, 0.0f, 0.09f, h, 0.10f, cr, cg, cb);
        /* Bit-alignment badge floating above each capability object */
        c432_box3d(x, 0.52f, 0.12f, 0.06f, 0.06f, 0.06f, 0.96f, trapped ? 0.25f : 0.84f, 0.22f);
    }
    '''
    full_c = (
        _wasm_freestanding_prologue()
        + _shared_3d_geo_c("c432", 4096)
        + res.c_source
        + "static i432_cpu_t g_432;\n"
        + _std_harden_exports_c(
            "c432",
            res.block_count,
            "((g_mode%3u)==1u) ? 0x1E0709FFu : (((g_mode%3u)==2u) ? 0x061614FFu : 0x090C18FFu)",
            step_body,
            "g_432.sp=0u; g_432.cap_faults=0u; g_432.gc_sweeps=0u; g_432.insns=0u; for(uint32_t i=0u;i<8u;i++){g_432.caps[i].val=12u+i*5u; g_432.caps[i].limit=100000u; g_432.caps[i].obj_type=(i==2u||i==6u)?2u:1u; g_432.caps[i].rights=3u; g_432.caps[i].marked=1u;}",
            "((g_mode % 3u) == 1u) ? 185.0f : (293.66f + (float)(g_mode % 3u) * 60.0f)",
        )
    )
    sz, sha = _compile_p61_wasm(out_wasm, "c432", full_c, work_dir)
    return {"demo": "iapx432_1981_capability_cpu", "blocks": res.block_count, "insns": res.insn_count, "wasm_size": sz, "wasm_sha256": sha}


# ===========================================================================
# 10. SYMBOLICS 3600 / MIT CADR LISP MACHINE (36-BIT TAGGED ARCHITECTURE)
# ===========================================================================

def build_symbolics_lisp_machine_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    from .lift_unemulatable_isas import lift_lisp_machine_36bit_to_c

    words36 = [
        (0x01 << 28) | 42,    # PUSH-FIXNUM 42
        (0x01 << 28) | 108,   # PUSH-FIXNUM 108
        (0x02 << 28) | 0,     # CONS (hardware tagged + CDR-coded)
        (0x03 << 28) | 0,     # CAR (tag check + GC read barrier)
        (0x01 << 28) | 17,    # PUSH-FIXNUM 17
        (0x04 << 28) | 0,     # TAGGED-ADD
        (0x01 << 28) | 99,    # PUSH-FIXNUM 99
        (0x02 << 28) | 0,     # CONS
        (0x05 << 28) | 0,     # GC-BARRIER-SWEEP
    ]
    res = lift_lisp_machine_36bit_to_c(words36, prefix="lisp36")

    step_body = '''
    uint32_t cdr_compact = ((g_mode % 3u) == 1u) ? 1u : 0u;
    g_lisp.sp = 0u;
    lisp36_run(&g_lisp, cdr_compact);
    g_pkts += 9u;
    /* Render 16 36-bit tagged cons cells (CAR/CDR pairs + 6-bit type tag + 2-bit CDR code!) */
    for (uint32_t i = 0u; i < 16u; i++) {
        uint64_t cell = g_lisp.heap[(g_lisp.hp + i) & 63u];
        uint32_t cdr = (uint32_t)((cell >> 34) & 3u);
        uint32_t tag = (uint32_t)((cell >> 28) & 63u);
        float x = -1.05f + (float)(i & 7u) * 0.30f;
        float z = (i < 8u) ? -0.35f : 0.35f;
        float h = 0.14f + (float)((cell & 63u) + 8u) * 0.008f;
        float cr = (cdr == 3u) ? 0.22f : (((g_mode % 3u) == 2u) ? 0.96f : 0.85f);
        float cg = (cdr == 3u) ? 0.95f : (tag == 1u ? 0.82f : 0.45f);
        float cb = (cdr == 3u) ? 0.72f : 0.92f;
        lsp_box3d(x, -0.35f + h, z, 0.10f, h, 0.10f, cr, cg, cb);
    }
    '''
    full_c = (
        _wasm_freestanding_prologue()
        + _shared_3d_geo_c("lsp", 4096)
        + res.c_source
        + "static lisp36_cpu_t g_lisp;\n"
        + _std_harden_exports_c(
            "lsp",
            res.block_count,
            "((g_mode%3u)==1u) ? 0x061518FFu : (((g_mode%3u)==2u) ? 0x16091AFFu : 0x0A0B14FFu)",
            step_body,
            "g_lisp.sp=0u; g_lisp.hp=0u; g_lisp.gc_barriers=0u; g_lisp.cdr_hits=0u; g_lisp.tag_traps=0u; g_lisp.insns=0u; for(int i=0;i<64;i++) g_lisp.heap[i]=lisp36_mk36(0u,1u,(uint32_t)(i*7+3));",
            "329.63f + (float)(g_mode % 3u) * 65.0f",
        )
    )
    sz, sha = _compile_p61_wasm(out_wasm, "lsp", full_c, work_dir)
    return {"demo": "symbolics_3600_lisp_machine", "blocks": res.block_count, "insns": res.insn_count, "wasm_size": sz, "wasm_sha256": sha}


# ===========================================================================
# 11. INMOS TRANSPUTER T800 (1985 OCCAM/CSP 4-LINK MESSAGE PASSING)
# ===========================================================================

def build_transputer_t800_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    from .lift_unemulatable_isas import lift_transputer_t800_to_c

    # Authentic INMOS Transputer T800 8-bit opcodes:
    # 0x45 (ldc 5), 0x43 (ldc 3), 0xF5 (opr add), 0xD0 (stl 0), 0x41 (ldc 1 -> link 1), 0x70 (ldl 0), 0xFB (opr out)
    bytecode = bytes([0x45, 0x43, 0xF5, 0x87, 0xD0, 0x41, 0x70, 0xFB, 0x42, 0x70, 0xFB, 0x40, 0xF7, 0xD1])
    res = lift_transputer_t800_to_c(bytecode, prefix="t800")

    step_body = '''
    /* Step a 4-node 2x2 Transputer T800 Occam/CSP link torus */
    for (uint32_t n = 0u; n < 4u; n++) {
        g_nodes[n].link_in[0] = g_nodes[(n + 3u) & 3u].link_out[1] + (int32_t)(g_frame & 31u);
        t800_run_node(&g_nodes[n]);
    }
    g_pkts += 14u * 4u;
    for (uint32_t n = 0u; n < 4u; n++) {
        float nx = (n & 1u) ? 0.55f : -0.55f;
        float nz = (n < 2u) ? -0.45f : 0.45f;
        float h = 0.22f + (float)((g_nodes[n].a & 31) + 4) * 0.015f;
        float cr = ((g_mode % 3u) == 2u) ? 0.98f : 0.22f;
        float cg = ((g_mode % 3u) == 1u) ? 0.95f : 0.78f;
        float cb = ((g_mode % 3u) == 0u) ? 0.98f : 0.35f;
        t8_box3d(nx, -0.20f + h, nz, 0.20f, h, 0.20f, cr, cg, cb);
        /* CSP 20 Mbit/s serial link conduits connecting neighbors */
        t8_box3d(nx * 0.5f, 0.15f, nz, 0.25f, 0.05f, 0.05f, 0.98f, 0.85f, 0.20f);
        t8_box3d(nx, 0.15f, nz * 0.5f, 0.05f, 0.05f, 0.25f, 0.20f, 0.96f, 0.88f);
    }
    '''
    full_c = (
        _wasm_freestanding_prologue()
        + _shared_3d_geo_c("t8", 4096)
        + res.c_source
        + "static t800_node_t g_nodes[4];\n"
        + _std_harden_exports_c(
            "t8",
            res.block_count,
            "((g_mode%3u)==2u) ? 0x1A0B06FFu : (((g_mode%3u)==1u) ? 0x06160EFFu : 0x07101CFFu)",
            step_body,
            "for(int i=0;i<4;i++){g_nodes[i].a=i+1;g_nodes[i].b=2;g_nodes[i].c=3;g_nodes[i].csp_msgs=0u;g_nodes[i].insns=0u;}",
            "277.18f + (float)(g_mode % 3u) * 55.0f",
        )
    )
    sz, sha = _compile_p61_wasm(out_wasm, "t8", full_c, work_dir)
    return {"demo": "transputer_t800_occam_mesh", "blocks": res.block_count, "insns": res.insn_count, "wasm_size": sz, "wasm_sha256": sha}


# ===========================================================================
# 12. INTEL i860 (1989 DUAL-ISSUE + EXPOSED 3-STAGE FP PIPELINE LATCHES)
# ===========================================================================

def build_i860_dual_issue_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    from .lift_unemulatable_isas import lift_i860_pipeline_to_c

    def i860_w(op6: int, src2: int, dest: int, src1: int, d_bit: int, sub7: int) -> int:
        return ((op6 & 0x3F) << 26) | ((src2 & 31) << 21) | ((dest & 31) << 16) | ((src1 & 31) << 11) | ((d_bit & 1) << 9) | (sub7 & 0x7F)

    words32 = [
        i860_w(0x12, 2, 4, 1, 1, 0x30),  # pfadd.ss (dual-issue, advances 3-stage adder pipe!)
        i860_w(0x00, 1, 3, 2, 0, 0x01),  # integer core add paired with FP
        i860_w(0x12, 3, 5, 2, 1, 0x20),  # pfmul.ss (dual-issue, advances 3-stage mul pipe!)
        i860_w(0x12, 4, 6, 3, 1, 0x30),  # pfadd.ss stage 2
        i860_w(0x12, 5, 7, 4, 1, 0x20),  # pfmul.ss stage 2
        i860_w(0x12, 6, 8, 5, 1, 0x30),  # pfadd.ss stage 3 (emits stage-0 result!)
        i860_w(0x12, 7, 9, 6, 1, 0x5E),  # faddz (3D Z-buffer graphics interpolator!)
        i860_w(0x12, 8, 10, 7, 1, 0x5E), # faddz
    ]
    res = lift_i860_pipeline_to_c(words32, prefix="i860")

    step_body = '''
    g_860.f[1] = 0.45f + 0.35f * i86_sinf((float)g_frame * 0.08f);
    g_860.f[2] = 0.65f + 0.25f * i86_cosf((float)g_frame * 0.06f);
    g_860.f[3] = 0.50f + 0.20f * (float)(g_mode % 3u);
    i860_exec(&g_860);
    g_pkts += 8u;
    /* Render the 3 exposed Adder Pipeline stages (amber) + 3 Multiplier Pipeline stages (cyan) + Z-Buffer slice */
    for (int st = 0; st < 3; st++) {
        float sx = -0.60f + (float)st * 0.60f;
        float ah = 0.14f + (g_860.add_pipe[st] < 0 ? -g_860.add_pipe[st] : g_860.add_pipe[st]) * 0.25f;
        if (ah > 0.70f) ah = 0.70f;
        float mh = 0.14f + (g_860.mul_pipe[st] < 0 ? -g_860.mul_pipe[st] : g_860.mul_pipe[st]) * 0.25f;
        if (mh > 0.70f) mh = 0.70f;
        i86_box3d(sx, -0.25f + ah, -0.32f, 0.16f, ah, 0.16f, 0.98f, 0.62f, 0.16f);
        i86_box3d(sx, -0.25f + mh, 0.32f, 0.16f, mh, 0.16f, 0.16f, 0.88f, 0.98f);
    }
    if ((g_mode % 3u) == 2u) {
        for (int z = 0; z < 6; z++) {
            float zx = -0.75f + (float)z * 0.30f;
            i86_box3d(zx, 0.58f, 0.0f, 0.09f, 0.09f, 0.09f, 0.25f, 0.98f, 0.45f);
        }
    }
    '''
    full_c = (
        _wasm_freestanding_prologue()
        + _shared_3d_geo_c("i86", 4096)
        + res.c_source
        + "static i860_cpu_t g_860;\n"
        + _std_harden_exports_c(
            "i86",
            res.block_count,
            "((g_mode%3u)==2u) ? 0x061412FFu : (((g_mode%3u)==1u) ? 0x120B1AFFu : 0x0A0E18FFu)",
            step_body,
            "for(int i=0;i<32;i++){g_860.f[i]=0.25f*(float)(i&3); g_860.r[i]=(uint32_t)i;} for(int i=0;i<3;i++){g_860.add_pipe[i]=0.3f; g_860.mul_pipe[i]=0.4f;} g_860.dual_pairs=0u; g_860.pipe_advances=0u; g_860.insns=0u;",
            "261.63f + (float)(g_mode % 3u) * 72.0f",
        )
    )
    sz, sha = _compile_p61_wasm(out_wasm, "i86", full_c, work_dir)
    return {"demo": "i860_1989_dual_issue_pipeline", "blocks": res.block_count, "insns": res.insn_count, "wasm_size": sz, "wasm_sha256": sha}


# ===========================================================================
# 13. ATARI 2600 TIA 'RACING THE BEAM' (REAL 6507 MACHINE CODE via lift_6502!)
# ===========================================================================

def build_atari2600_tia_beam_racing_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Assemble genuine MOS 6507 (Atari 2600) machine code writing authentic TIA scanline registers
    ($02 WSYNC, $09 COLUBK, $08 COLUPF, $0E PF1, $0F PF2, $2A HMOVE) and lift strictly via lift_6502_driver!"""
    import hashlib
    from .formats import LoadedDriver, SectionInfo
    from .lift_6502 import lift_6502_driver

    # Authentic 6507 assembly at $F000 (Atari 2600 4K cart, 128B RIOT RAM at $80..$FF, TIA at $00..$3F):
    code = bytearray([
        0xA2, 0x00,        # F000: LDX #$00          (scanline counter 0..15)
        # loop ($F002):
        0x85, 0x02,        # F002: STA $02           (TIA WSYNC: halt CPU until horizontal blank!)
        0x8A,              # F004: TXA
        0x0A,              # F005: ASL A
        0x0A,              # F006: ASL A
        0x18,              # F007: CLC
        0x65, 0x80,        # F008: ADC $80           (add frame phase from 128B RIOT RAM $80)
        0x85, 0x09,        # F00A: STA $09           (TIA COLUBK: mid-scanline background rainbow!)
        0x49, 0x55,        # F00C: EOR #$55
        0x85, 0x08,        # F00E: STA $08           (TIA COLUPF: playfield color)
        0x85, 0x0E,        # F010: STA $0E           (TIA PF1: playfield asymmetric pattern)
        0x49, 0xAA,        # F012: EOR #$AA
        0x85, 0x0F,        # F014: STA $0F           (TIA PF2: playfield right pattern)
        0x85, 0x2A,        # F016: STA $2A           (TIA HMOVE: 76-cycle horizontal sprite shift!)
        0xE8,              # F018: INX
        0xE0, 0x10,        # F019: CPX #$10          (16 scanline bands)
        0xD0, 0xE5,        # F01B: BNE $F002
        0x60,              # F01D: RTS
    ])
    rom = bytearray(0x1000)
    rom[0 : len(code)] = code
    rom[0x0FFC] = 0x00
    rom[0x0FFD] = 0xF0
    drv = LoadedDriver(
        name="atari2600_tia.a26",
        source_path="atari2600_tia.a26",
        sha256=hashlib.sha256(bytes(rom)).hexdigest(),
        raw_size=len(rom),
        fmt="ATARI_2600_4K_CART",
        arch="mos6502",
        image_base=0xF000,
        entry_va=0xF000,
        image=rom,
        sections=[SectionInfo(name=".text", vaddr=0xF000, vsize=len(rom), raw_size=len(rom), characteristics=0x60000020)],
        imports=[],
        exports={"a26_step": 0xF000},
    )
    res = lift_6502_driver(drv, prefix="a26", extra_roots=[0xF000], strict=True, embed_image=True)
    lifted = res.c_source
    for inc in ("#include <stdint.h>", "#include <stddef.h>", "#include <string.h>", "#include <stdlib.h>", "#include <stdio.h>", "#include <math.h>"):
        lifted = lifted.replace(inc, f"/* {inc} */")
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+a26_bb_([0-9a-fA-F]+)\(c\);", r"c->pc = 0x\1u; return;", lifted)
    lifted = re.sub(r"JANUS_MUSTTAIL\s+return\s+a26_dispatch_pc\(c\);", "return;", lifted)
    marker = "static void a26_dispatch_pc(janus_6502_cpu_t *c) {"
    idx = lifted.index(marker)
    cases = "\n".join(f"        case 0x{va:04x}u: a26_bb_{va:04x}(c); break;" for va in res.discovered_vas)
    lifted = lifted[:idx] + (
        "static void a26_dispatch_pc(janus_6502_cpu_t *c) {\n"
        "    for (uint32_t _st = 0u; _st < 4096u && !c->halted; _st++) {\n"
        "        if (c->pc == 0xFFFFu) return;\n"
        "        switch (c->pc) {\n" + cases + "\n"
        "        default: c->bus->fault_count++; return;\n"
        "        }\n    }\n}\n"
        "static void a26_call(janus_6502_cpu_t *c, uint16_t entry) {\n"
        "    c->sp = 0xFDu; c->halted = 0u; c->pc = entry;\n"
        "    janus_mem_w8(c->bus, 0x01FEu, 0xFEu); janus_mem_w8(c->bus, 0x01FFu, 0xFFu);\n"
        "    a26_dispatch_pc(c);\n"
        "}\n"
    )

    step_body = '''
    g_a26_scan = 0u;
    g_a26_ram[0x80] = (uint8_t)((g_frame * 3u + g_mode * 37u) & 0xFFu);
    a26_call(&g_a26_cpu, 0xF000u);
    g_faults += g_a26_bus.fault_count;
    g_pkts += 16u;
    /* Render 16 TIA scanline ribbons with authentic HMOVE comb artifacts + racing CRT beam bar */
    for (uint32_t s = 0u; s < 16u; s++) {
        float y = 0.68f - (float)s * 0.09f;
        uint8_t bg = g_a26_colubk[s], pf = g_a26_pf1[s];
        float cr = (float)((bg >> 4) & 15u) / 15.0f;
        float cg = (float)((bg >> 2) & 7u) / 7.0f;
        float cb = (float)(bg & 7u) / 7.0f;
        float hmove_shift = ((g_mode % 3u) == 1u && (s & 1u)) ? 0.14f : 0.0f;
        a26_box3d(hmove_shift, y, -0.15f, 0.85f, 0.036f, 0.04f, 0.25f + 0.70f*cr, 0.20f + 0.72f*cg, 0.25f + 0.70f*cb);
        if (pf & 0x11u) {
            a26_box3d(-0.45f + (float)(pf & 7u) * 0.12f, y, 0.08f, 0.12f, 0.036f, 0.06f, 0.98f, 0.92f, 0.30f);
        }
    }
    if ((g_mode % 3u) == 2u) {
        float beam_y = 0.68f - (float)(g_frame & 15u) * 0.09f;
        a26_box3d(0.0f, beam_y, 0.22f, 0.96f, 0.025f, 0.025f, 1.0f, 1.0f, 1.0f);
    }
    '''
    tia_glue = '''
static uint8_t g_a26_ram[512];
static uint8_t g_a26_rom[4096];
static uint8_t g_a26_colubk[16], g_a26_colupf[16], g_a26_pf1[16], g_a26_pf2[16];
static uint32_t g_a26_scan = 0u;
static janus_bus_t g_a26_bus;
static janus_6502_cpu_t g_a26_cpu;
static uint32_t a26_mmio_r(janus_bus_t *b, uint32_t a, int w) { (void)b; (void)w; return g_a26_ram[a & 0xFFu]; }
static void a26_mmio_w(janus_bus_t *b, uint32_t a, uint32_t val, int w) {
    (void)b; (void)w;
    uint8_t v = (uint8_t)(val & 0xFFu);
    uint16_t r = (uint16_t)(a & 0x3Fu);
    uint32_t s = g_a26_scan & 15u;
    if (r == 0x02u) { /* TIA WSYNC */ }
    else if (r == 0x09u) { g_a26_colubk[s] = v; }
    else if (r == 0x08u) { g_a26_colupf[s] = v; }
    else if (r == 0x0Eu) { g_a26_pf1[s] = v; }
    else if (r == 0x0Fu) { g_a26_pf2[s] = v; }
    else if (r == 0x2Au) { g_a26_scan++; }
}
'''
    init_body = '''
    memset(g_a26_ram, 0, sizeof(g_a26_ram)); memcpy(g_a26_rom, a26_image_bytes, A26_IMAGE_SIZE);
    memset(&g_a26_bus, 0, sizeof(g_a26_bus)); memset(&g_a26_cpu, 0, sizeof(g_a26_cpu));
    g_a26_bus.mmio_read = a26_mmio_r; g_a26_bus.mmio_write = a26_mmio_w;
    janus_bus_map(&g_a26_bus, 0x0000u, 0x0080u, (void*)0, JANUS_MEM_MMIO);
    janus_bus_map(&g_a26_bus, 0x0080u, 0x0180u, g_a26_ram + 0x80, 0u);
    janus_bus_map(&g_a26_bus, A26_IMAGE_BASE, A26_IMAGE_SIZE, g_a26_rom, 0u);
    g_a26_cpu.bus = &g_a26_bus;
    '''
    full_c = (
        _wasm_freestanding_prologue()
        + _shared_3d_geo_c("a26", 4096)
        + lifted
        + tia_glue
        + _std_harden_exports_c(
            "a26",
            len(res.discovered_vas),
            "((g_mode%3u)==2u) ? 0x080814FFu : 0x0B060BFFu",
            step_body,
            init_body,
            "196.0f + (float)(g_a26_colubk[g_frame & 15u] & 31u) * 7.5f + (float)(g_mode % 3u) * 40.0f",
        )
    )
    sz, sha = _compile_p61_wasm(out_wasm, "a26", full_c, work_dir)
    return {"demo": "atari2600_tia_beam_racing", "blocks": len(res.discovered_vas), "insns": res.insn_count, "wasm_size": sz, "wasm_sha256": sha}


# ===========================================================================
# 14. SNES SUPER FX (ARGONAUT GSU-2 RISC COPROCESSOR)
# ===========================================================================

def build_snes_superfx_gsu2_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    from .lift_unemulatable_isas import lift_superfx_gsu_to_c

    # Authentic Super FX GSU-2 opcodes: IBT R1,#8; IBT R2,#12; IBT R3,#7; FROM R3; COLOR; PLOT x8; STOP
    rom = bytes([0xA1, 0x08, 0xA2, 0x0C, 0xA3, 0x07, 0xB3, 0x4E, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x4C, 0x13, 0x51, 0x4E, 0x4C, 0x4C, 0x00])
    res = lift_superfx_gsu_to_c(rom, prefix="gsu")

    step_body = '''
    g_gsu.cmode = (uint8_t)(g_mode & 3u);
    g_gsu.r[1] = (uint16_t)(g_frame & 31u);
    gsu_exec(&g_gsu);
    g_pkts += g_gsu.plots ? 16u : 8u;
    /* Render iconic Super FX flat-shaded/dithered Arwing delta craft + 8-pixel cache flush bars */
    float cr = ((g_mode % 3u) == 0u) ? 0.82f : (((g_mode % 3u) == 1u) ? 0.96f : 0.98f);
    float cg = ((g_mode % 3u) == 0u) ? 0.86f : (((g_mode % 3u) == 1u) ? 0.65f : 0.28f);
    float cb = ((g_mode % 3u) == 0u) ? 0.96f : (((g_mode % 3u) == 1u) ? 0.25f : 0.25f);
    sfx_box3d(0.0f, 0.05f, 0.0f, 0.22f, 0.14f, 0.72f, cr, cg, cb);
    sfx_box3d(-0.55f, -0.05f, 0.12f, 0.42f, 0.05f, 0.28f, 0.22f, 0.45f, 0.98f);
    sfx_box3d(0.55f, -0.05f, 0.12f, 0.42f, 0.05f, 0.28f, 0.22f, 0.45f, 0.98f);
    sfx_box3d(0.0f, 0.22f, -0.15f, 0.12f, 0.10f, 0.26f, 0.16f, 0.94f, 0.86f);
    for (int p = 0; p < 8; p++) {
        sfx_box3d(-0.70f + (float)p * 0.20f, -0.58f, 0.0f, 0.06f, 0.08f, 0.06f, (p & 1) ? 0.98f : 0.22f, 0.88f, 0.35f);
    }
    '''
    full_c = (
        _wasm_freestanding_prologue()
        + _shared_3d_geo_c("sfx", 4096)
        + res.c_source
        + "static gsu_cpu_t g_gsu;\n"
        + _std_harden_exports_c(
            "sfx",
            res.block_count,
            "((g_mode%3u)==2u) ? 0x1A080AFFu : 0x05091AFFu",
            step_body,
            "g_gsu.plots=0u; g_gsu.cache_flushes=0u; g_gsu.bus_stalls=0u; g_gsu.insns=0u; g_gsu.color=7u; g_gsu.cmode=0u;",
            "349.23f + (float)(g_mode % 3u) * 70.0f",
        )
    )
    sz, sha = _compile_p61_wasm(out_wasm, "sfx", full_c, work_dir)
    return {"demo": "snes_superfx_gsu2_3d", "blocks": res.block_count, "insns": res.insn_count, "wasm_size": sz, "wasm_sha256": sha}


# ===========================================================================
# 15. CONNECTION MACHINE CM-2 (1987 65,536-PE 1-BIT 12D HYPERCUBE SIMD)
# ===========================================================================

def build_cm2_hypercube_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    from .lift_unemulatable_isas import lift_cm2_paris_to_c

    ops = [
        "CM_HYPERCUBE_XOR 0",
        "CM_HYPERCUBE_XOR 2",
        "CM_HYPERCUBE_XOR 5",
        "CM_ADD_1BIT",
        "CM_NEWS_SHIFT 1",
        "CM_NEWS_SHIFT 16",
        "CM_HYPERCUBE_XOR 3",
        "CM_ADD_1BIT",
    ]
    res = lift_cm2_paris_to_c(ops, prefix="cm2")

    step_body = '''
    cm2_exec(&g_cm2);
    g_pkts += 256u;
    /* Render Danny Hillis's iconic matte-black CM-2 2x2x2 cube of cubes with blinking crimson LED matrix! */
    for (int ix = 0; ix < 2; ix++) {
        for (int iy = 0; iy < 2; iy++) {
            for (int iz = 0; iz < 2; iz++) {
                float cx = (ix ? 0.34f : -0.34f);
                float cy = (iy ? 0.34f : -0.34f);
                float cz = (iz ? 0.34f : -0.34f);
                cm_box3d(cx, cy, cz, 0.25f, 0.25f, 0.25f, 0.12f, 0.12f, 0.14f);
                uint32_t pe = (uint32_t)((ix * 4 + iy * 2 + iz) * 19 + (g_frame & 15u)) & 255u;
                uint8_t on = (g_cm2.reg_a[pe] & 3u) != 0u;
                float cr = ((g_mode % 3u) == 1u) ? 0.18f : 1.00f;
                float cg = ((g_mode % 3u) == 1u) ? 0.92f : (on ? 0.14f : 0.05f);
                float cb = ((g_mode % 3u) == 2u) ? 0.96f : 0.12f;
                cm_box3d(cx, cy, cz + (iz ? 0.26f : -0.26f), 0.18f, 0.18f, 0.03f, on ? cr : 0.22f, on ? cg : 0.05f, on ? cb : 0.05f);
            }
        }
    }
    '''
    full_c = (
        _wasm_freestanding_prologue()
        + _shared_3d_geo_c("cm", 4096)
        + res.c_source
        + "static cm2_mesh_t g_cm2;\n"
        + _std_harden_exports_c(
            "cm",
            res.block_count,
            "0x050406FFu",
            step_body,
            "for(int i=0;i<256;i++){g_cm2.reg_a[i]=(uint8_t)((i*7+1)&15); g_cm2.reg_b[i]=(uint8_t)((i*3+5)&15); g_cm2.flag[i]=0u;} g_cm2.router_hops=0u; g_cm2.bit_ops=0u;",
            "130.81f + (float)(g_mode % 3u) * 44.0f",
        )
    )
    sz, sha = _compile_p61_wasm(out_wasm, "cm", full_c, work_dir)
    return {"demo": "cm2_1987_hypercube_simd", "blocks": res.block_count, "insns": res.insn_count, "wasm_size": sz, "wasm_sha256": sha}


# ===========================================================================
# 16. NINTENDO VIRTUAL BOY (1995 NEC V810 + DUAL-EYE STEREOSCOPIC VIP)
# ===========================================================================

def build_virtualboy_v810_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    from .lift_unemulatable_isas import lift_v810_vb_to_c

    def v810_hw(op6: int, reg2: int, reg1: int) -> int:
        return ((op6 & 0x3F) << 10) | ((reg2 & 31) << 5) | (reg1 & 31)

    words16 = [
        v810_hw(0x10, 1, 7),   # MOV 7, r1
        v810_hw(0x10, 2, 11),  # MOV 11, r2
        v810_hw(0x01, 2, 1),   # ADD r1, r2
        v810_hw(0x08, 2, 1),   # MUL r1, r2
        v810_hw(0x1E, 2, 0),   # VIP stereo eye write 0
        v810_hw(0x11, 2, 5),   # ADD 5, r2
        v810_hw(0x1E, 2, 1),   # VIP stereo eye write 1
        v810_hw(0x02, 2, 1),   # SUB r1, r2
        v810_hw(0x1E, 2, 2),   # VIP stereo eye write 2
    ]
    res = lift_v810_vb_to_c(words16, prefix="v810")

    step_body = '''
    v810_exec(&g_vb);
    g_pkts += 9u;
    /* Render stereoscopic wireframe-style dual-eye parallax tunnel (Mode 0=Red LED, Mode 1=Red/Cyan Anaglyph, Mode 2=Dual-Eye Split) */
    uint32_t m = g_mode % 3u;
    for (int ring = 0; ring < 5; ring++) {
        float depth = -0.75f + (float)ring * 0.35f;
        float parallax = (m == 0u) ? 0.04f : ((m == 1u) ? 0.08f : 0.48f);
        float l_r = 1.00f, l_g = (m == 0u) ? 0.05f : 0.10f, l_b = 0.06f;
        float r_r = (m == 1u) ? 0.06f : 1.00f, r_g = (m == 1u) ? 0.96f : 0.08f, r_b = (m == 1u) ? 0.98f : 0.08f;
        vb_box3d(-parallax, 0.35f - (float)ring * 0.04f, depth, 0.28f, 0.04f, 0.04f, l_r, l_g, l_b);
        vb_box3d(-parallax, -0.35f + (float)ring * 0.04f, depth, 0.28f, 0.04f, 0.04f, l_r, l_g, l_b);
        vb_box3d(parallax, 0.35f - (float)ring * 0.04f, depth, 0.28f, 0.04f, 0.04f, r_r, r_g, r_b);
        vb_box3d(parallax, -0.35f + (float)ring * 0.04f, depth, 0.28f, 0.04f, 0.04f, r_r, r_g, r_b);
    }
    '''
    full_c = (
        _wasm_freestanding_prologue()
        + _shared_3d_geo_c("vb", 4096)
        + res.c_source
        + "static v810_cpu_t g_vb;\n"
        + _std_harden_exports_c(
            "vb",
            res.block_count,
            "0x050000FFu",
            step_body,
            "for(int i=0;i<32;i++) g_vb.r[i]=0; g_vb.psw=0u; g_vb.insns=0u;",
            "311.13f + (float)(g_mode % 3u) * 62.0f",
        )
    )
    sz, sha = _compile_p61_wasm(out_wasm, "vb", full_c, work_dir)
    return {"demo": "virtualboy_v810_stereo_3d", "blocks": res.block_count, "insns": res.insn_count, "wasm_size": sz, "wasm_sha256": sha}
