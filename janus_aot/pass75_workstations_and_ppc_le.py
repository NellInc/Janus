"""Pass 75 (Part 1): Four Remaining Iconic 32/64-Bit Workstation ISAs
(1994 DEC Alpha AXP alpha_le, 1994 HP 9000 Gecko PA-RISC 1.1 parisc,
 1995 IBM RS/6000 PReP / NT 4.0 PowerPC LE ppc_le, 1998 Sun Ultra 60 UltraSPARC V9 sparc64).

100% clean-room Apache-2.0 bare-metal guest binaries with zero proprietary DEC/Tru64/VMS,
HP-UX, IBM/Windows NT, or Sun Solaris/OpenBoot ROMs or OS bytes:

  1. alpha_dec_alphastation_3d.wasm (alpha_le, clean_room):
     Real 64-bit little-endian DEC Alpha AXP binary assembled via _AlphaEmitter
     and lifted strictly via lift_alpha_driver (0 unsupported), executing 64-bit
     mulq fixed-point 3D polyhedron transforms, MVI byte telemetry, and EV4/EV5
     register inspection inside a sculpted 1994 DEC AlphaStation 200 chassis.

  2. parisc_hp9000_gecko_712.wasm (parisc, clean_room):
     Real 32-bit big-endian HP PA-RISC 1.1 binary assembled via PariscAsm and
     lifted strictly via lift_parisc_driver (0 unsupported), driving HP Starbase
     3D CAD rotor transforms, HP-UX VUE GlancePlus telemetry, and PA-RISC 1.1
     delay-slot inspection inside a 1994 HP 9000 Model 712 Gecko workstation.

  3. ppc_le_prep_rs6000_nt4.wasm (ppc_le, clean_room):
     Real 32-bit little-endian PowerPC 604 ELF32 compiled with LLVM clang
     (--target=powerpcle-unknown-linux-gnu -m32 -mcpu=604 -msoft-float -O2 -fno-pic)
     and lifted strictly via lift_ppc_driver (0 unsupported), running 3D OpenGL
     torus/crystal shading, PReP LE/BE byte-swizzle (lwbrx/stwbrx) inspection,
     and PowerPC LE register telemetry inside an IBM RS/6000 40P PReP / NT 4.0 chassis.

  4. sparc64_sun_ultra60_creator3d.wasm (sparc64, clean_room):
     Real 64-bit big-endian Sun UltraSPARC V9 ELF64 compiled with LLVM clang
     (--target=sparcv9-unknown-elf -mcpu=ultrasparc -msoft-float -O2 -fno-pic)
     and lifted strictly via lift_sparc_driver (is64=True, 0 unsupported), driving
     Creator3D FFB2+ 3D trefoil/torus geometry, UltraSPARC 64-bit VIS SIMD
     compositing metrics, and 64-bit SPARC V9 CWP register window inspection
     inside a 1998 Sun Ultra 60 purple/platinum workstation.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple

from .formats import LoadedDriver, PdataFunc, SectionInfo, load_driver
from .lift_alpha import lift_alpha_driver
from .lift_obscure_isas import PARISC_DEFAULT_BASE, PariscAsm, lift_parisc_driver
from .lift_ppc import lift_ppc_driver
from .lift_sparc import lift_sparc_driver
from .pass62_fb_and_dsp import fb_canvas_c, fb_exports_c, studio_reverb_dsp_c
from .pass71_audio_pc import _HW_UI_C, _WASM_PRELUDE_C, _compile_wasm
from .pass84_wave1_upstream import compile_wave1_with_upstream
from .pass74_workstations_and_polish import _P74_UI_HELPERS_C, _find_llvm_tools, _strip_std_includes
from .retro_native_emitters import _AlphaEmitter


def _adapt_alpha_for_wasm(c_source: str, prefix: str, vas: List[int]) -> str:
    """Convert lifted DEC Alpha AXP tail-call dispatch into an O(1) LUT trampoline."""
    lifted = _strip_std_includes(c_source)
    lifted = re.sub(
        r"JANUS_MUSTTAIL\s+return\s+A_([0-9a-fA-F]+)\(c\);",
        r"c->pc = 0x\1u; return;",
        lifted,
    )
    lifted = re.sub(
        r"JANUS_MUSTTAIL\s+return\s+janus_alpha_dispatch\(c\);",
        "return;",
        lifted,
    )
    marker = "static void janus_alpha_dispatch(janus_alpha_cpu_t *c) {"
    idx = lifted.index(marker)
    sorted_vas = sorted(vas)
    min_va, max_va = sorted_vas[0], sorted_vas[-1]
    span = ((max_va - min_va) >> 2) + 1
    va_to_idx = {va: i + 1 for i, va in enumerate(sorted_vas)}
    lut_vals = [str(va_to_idx.get(min_va + (w << 2), 0)) for w in range(span)]
    fn_arr = ", ".join(["(janus_alpha_blk_fn)0"] + [f"A_{va:08x}" for va in sorted_vas])
    lut_arr = ",".join(lut_vals)
    upfx = prefix.upper()
    trampoline = (
        f"static const janus_alpha_blk_fn {upfx}_FNS[{len(sorted_vas) + 1}] = {{ {fn_arr} }};\n"
        f"static const uint16_t {upfx}_LUT[{span}] = {{ {lut_arr} }};\n"
        f"static void janus_alpha_dispatch(janus_alpha_cpu_t *c) {{\n"
        f"    for (uint32_t _st = 0u; _st < 1000000u && !c->halted; _st++) {{\n"
        f"        uint32_t target = c->pc;\n"
        f"        if (target == JANUS_RET_SENTINEL) return;\n"
        f"        if (target >= 0x{min_va:08x}u && target <= 0x{max_va:08x}u && ((target & 3u) == 0u)) {{\n"
        f"            uint16_t bi = {upfx}_LUT[(target - 0x{min_va:08x}u) >> 2];\n"
        f"            if (bi) {{ {upfx}_FNS[bi](c); continue; }}\n"
        f"        }}\n"
        f"        if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = target; }}\n"
        f"        c->halted = -2;\n"
        f"        return;\n"
        f"    }}\n"
        f"}}\n"
        f"static void {prefix}_call(janus_alpha_cpu_t *c, uint32_t fn_va) {{\n"
        f"    c->r[31] = 0ull;\n"
        f"    c->r[26] = (uint64_t)(int64_t)(int32_t)JANUS_RET_SENTINEL;\n"
        f"    c->pc = fn_va;\n"
        f"    c->halted = 0;\n"
        f"    janus_alpha_dispatch(c);\n"
        f"}}\n"
    )
    return lifted[:idx] + trampoline


def _adapt_parisc_for_wasm(c_source: str, prefix: str, vas: List[int]) -> str:
    """Convert lifted HP PA-RISC 1.1 tail-call dispatch into an O(1) LUT trampoline."""
    lifted = _strip_std_includes(c_source)
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_blk_([0-9a-fA-F]+)\(c\);",
        r"c->pc = 0x\1u; return;",
        lifted,
    )
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_dispatch\(c\);",
        "return;",
        lifted,
    )
    marker = f"static void {prefix}_dispatch(janus_parisc_cpu_t *c) {{"
    idx = lifted.index(marker)
    sorted_vas = sorted(vas)
    min_va, max_va = sorted_vas[0], sorted_vas[-1]
    span = ((max_va - min_va) >> 2) + 1
    va_to_idx = {va: i + 1 for i, va in enumerate(sorted_vas)}
    lut_vals = [str(va_to_idx.get(min_va + (w << 2), 0)) for w in range(span)]
    fn_arr = ", ".join([f"({prefix}_blk_fn)0"] + [f"{prefix}_blk_{va:08x}" for va in sorted_vas])
    lut_arr = ",".join(lut_vals)
    upfx = prefix.upper()
    trampoline = (
        f"typedef void (*{prefix}_blk_fn)(janus_parisc_cpu_t *);\n"
        f"static const {prefix}_blk_fn {upfx}_FNS[{len(sorted_vas) + 1}] = {{ {fn_arr} }};\n"
        f"static const uint16_t {upfx}_LUT[{span}] = {{ {lut_arr} }};\n"
        f"static void {prefix}_dispatch(janus_parisc_cpu_t *c) {{\n"
        f"    for (uint32_t _st = 0u; _st < 1000000u; _st++) {{\n"
        f"        uint32_t target = c->pc;\n"
        f"        if (target == PARISC_RET_SENTINEL) return;\n"
        f"        if (target >= 0x{min_va:08x}u && target <= 0x{max_va:08x}u && ((target & 3u) == 0u)) {{\n"
        f"            uint16_t bi = {upfx}_LUT[(target - 0x{min_va:08x}u) >> 2];\n"
        f"            if (bi) {{ {upfx}_FNS[bi](c); continue; }}\n"
        f"        }}\n"
        f"        c->fault++;\n"
        f"        return;\n"
        f"    }}\n"
        f"}}\n"
        f"static void {prefix}_call(janus_parisc_cpu_t *c, uint32_t entry_va) {{\n"
        f"    c->r[0] = 0u;\n"
        f"    c->r[2] = PARISC_RET_SENTINEL;\n"
        f"    c->pc = entry_va;\n"
        f"    {prefix}_dispatch(c);\n"
        f"}}\n"
    )
    return lifted[:idx] + trampoline


def _adapt_ppc_le_for_wasm(c_source: str, prefix: str, vas: List[int]) -> str:
    """Convert lifted PowerPC 32-bit LE tail-call dispatch into an O(1) LUT trampoline."""
    lifted = _strip_std_includes(c_source)
    lifted = re.sub(
        r"JANUS_MUSTTAIL\s+return\s+P_([0-9a-fA-F]+)\(c\);",
        r"c->pc = 0x\1u; return;",
        lifted,
    )
    lifted = re.sub(
        r"JANUS_MUSTTAIL\s+return\s+janus_ppc_dispatch\(c\);",
        "return;",
        lifted,
    )
    marker = "static void janus_ppc_dispatch(janus_ppc_cpu_t *c) {"
    idx = lifted.index(marker)
    sorted_vas = sorted(vas)
    min_va, max_va = sorted_vas[0], sorted_vas[-1]
    span = ((max_va - min_va) >> 2) + 1
    va_to_idx = {va: i + 1 for i, va in enumerate(sorted_vas)}
    lut_vals = [str(va_to_idx.get(min_va + (w << 2), 0)) for w in range(span)]
    fn_arr = ", ".join(["(janus_ppc_blk_fn)0"] + [f"P_{va:08x}" for va in sorted_vas])
    lut_arr = ",".join(lut_vals)
    upfx = prefix.upper()
    trampoline = (
        f"static const janus_ppc_blk_fn {upfx}_FNS[{len(sorted_vas) + 1}] = {{ {fn_arr} }};\n"
        f"static const uint16_t {upfx}_LUT[{span}] = {{ {lut_arr} }};\n"
        f"static void janus_ppc_dispatch(janus_ppc_cpu_t *c) {{\n"
        f"    for (uint32_t _st = 0u; _st < 2000000u && !c->halted; _st++) {{\n"
        f"        uint32_t target = c->pc;\n"
        f"        if (target == JANUS_RET_SENTINEL) return;\n"
        f"        if (target >= 0x{min_va:08x}u && target <= 0x{max_va:08x}u && ((target & 3u) == 0u)) {{\n"
        f"            uint16_t bi = {upfx}_LUT[(target - 0x{min_va:08x}u) >> 2];\n"
        f"            if (bi) {{ {upfx}_FNS[bi](c); continue; }}\n"
        f"        }}\n"
        f"        if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = target; }}\n"
        f"        c->halted = -2;\n"
        f"        return;\n"
        f"    }}\n"
        f"}}\n"
        f"static void {prefix}_call(janus_ppc_cpu_t *c, uint32_t fn_va) {{\n"
        f"    c->lr = JANUS_RET_SENTINEL;\n"
        f"    c->pc = fn_va;\n"
        f"    c->halted = 0;\n"
        f"    janus_ppc_dispatch(c);\n"
        f"}}\n"
    )
    return lifted[:idx] + trampoline


def _adapt_sparc64_for_wasm(c_source: str, prefix: str, vas: List[int]) -> str:
    """Convert lifted 64-bit UltraSPARC V9 tail-call dispatch into an O(1) LUT trampoline."""
    lifted = _strip_std_includes(c_source)
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_bb_([0-9a-fA-F]+)\(c\);",
        r"c->pc = 0x\1ull; return;",
        lifted,
    )
    lifted = re.sub(
        rf"JANUS_MUSTTAIL\s+return\s+{re.escape(prefix)}_dispatch_pc\(c\);",
        "return;",
        lifted,
    )
    marker = f"static JANUS_NOINLINE void {prefix}_dispatch_pc(janus_sparc_cpu_t *c) {{"
    idx = lifted.index(marker)
    sorted_vas = sorted(vas)
    min_va, max_va = sorted_vas[0], sorted_vas[-1]
    span = ((max_va - min_va) >> 2) + 1
    va_to_idx = {va: i + 1 for i, va in enumerate(sorted_vas)}
    lut_vals = [str(va_to_idx.get(min_va + (w << 2), 0)) for w in range(span)]
    fn_arr = ", ".join([f"({prefix}_bb_fn)0"] + [f"{prefix}_bb_{va:016x}" for va in sorted_vas])
    lut_arr = ",".join(lut_vals)
    upfx = prefix.upper()
    trampoline = (
        f"typedef void (*{prefix}_bb_fn)(janus_sparc_cpu_t *);\n"
        f"static const {prefix}_bb_fn {upfx}_FNS[{len(sorted_vas) + 1}] = {{ {fn_arr} }};\n"
        f"static const uint16_t {upfx}_LUT[{span}] = {{ {lut_arr} }};\n"
        f"static uint32_t {prefix}_win_hops = 0u;\n"
        f"static void {prefix}_dispatch_pc(janus_sparc_cpu_t *c) {{\n"
        f"    uint32_t prev_cwp = c->cwp;\n"
        f"    for (uint32_t _st = 0u; _st < 2000000u && !c->halted; _st++) {{\n"
        f"        uint64_t target = c->pc & {upfx}_ADDR_MASK;\n"
        f"        if (target == {upfx}_RET_SENTINEL) return;\n"
        f"        if (c->cwp != prev_cwp) {{ {prefix}_win_hops++; prev_cwp = c->cwp; }}\n"
        f"        if (target >= 0x{min_va:016x}ull && target <= 0x{max_va:016x}ull && ((target & 3ull) == 0ull)) {{\n"
        f"            uint16_t bi = {upfx}_LUT[(uint32_t)((target - 0x{min_va:016x}ull) >> 2)];\n"
        f"            if (bi) {{ {upfx}_FNS[bi](c); continue; }}\n"
        f"        }}\n"
        f"        if (c->bus) {{ c->bus->trap_count++; c->bus->fault_count++; }}\n"
        f"        c->pc = target; c->halted = 1;\n"
        f"        return;\n"
        f"    }}\n"
        f"}}\n"
        f"static void {prefix}_call(janus_sparc_cpu_t *c, uint64_t entry_va) {{\n"
        f"    c->is64 = 1;\n"
        f"    c->g[0] = 0ull;\n"
        f"    sparc_w(c, 15, ({upfx}_RET_SENTINEL - 8ull) & {upfx}_ADDR_MASK);\n"
        f"    c->pc = entry_va & {upfx}_ADDR_MASK;\n"
        f"    c->halted = 0;\n"
        f"    {prefix}_dispatch_pc(c);\n"
        f"}}\n"
    )
    return lifted[:idx] + trampoline


# =============================================================================
# 1. 1994 DEC ALPHASTATION 200 / DEC 3000 AXP (64-BIT DEC ALPHA AXP alpha_le)
# =============================================================================

def _assemble_dec_alpha_axp() -> bytes:
    """Assemble a clean-room 64-bit DEC Alpha AXP bare-metal graphics & telemetry engine.

    Calling convention (shared state @ A0 = 0x40000000, input_mask in $17):
      [A0 + 0x00] qword frame
      [A0 + 0x08] qword mode (0=3D Crystal, 1=Tru64 CDE/MVI, 2=EV4 Reg Lab)
      [A0 + 0x10] qword yaw (0..255)
      [A0 + 0x18] qword pitch (-48..+48)
      [A0 + 0x20] qword mat_id (0..3)
      [A0 + 0x28] qword burst (0..36)
      [A0 + 0x30] qword prev_spc
      [A0 + 0x38] qword man_pitch (manual pitch hold countdown)
      [A0 + 0x40] qword ev4_hash64 (64-bit Alpha mulq hash / LCG for telemetry & MVI)
      [A0 + 0x48] qword mvi_sad (simulated 64-bit byte-vector energy)
      [A0 + 0x50] qword cpu_load (20..96)
      [A0 + 0x58] qword tlb_hits (running counter)
      [A0 + 0x60] qword note_idx (0..7)
      [A0 + 0x68] qword ring_angle (0..255)
      [A0 + 0x70] qword spin_vel
      [A0 + 0x78] qword vis_scale (Q8)
    """
    a = _AlphaEmitter(base_va=0x00010000)
    S = a.A0        # $16 = state base pointer
    INP = 17        # $17 = input_mask
    T0, T1, T2, T3, T4, T5, T6, T7 = a.T0, a.T1, a.T2, a.T3, a.T4, a.T5, a.T6, a.T7
    V0 = a.V0
    Z = a.ZERO

    a.label("entry")
    # frame++
    a.ldq(T0, 0x00, S)
    a.addq_lit(T0, 1, T0)
    a.stq(T0, 0x00, S)

    # mode = (input_mask >> 5) & 7; if >= 3 -> mode -= 3
    a.srl_lit(INP, 5, T1)
    a.and_lit(T1, 7, T1)
    a.lda(T2, 3, Z)
    a.cmplt(T1, T2, T3)
    a.bne(T3, "mode_ok")
    a.subq_lit(T1, 3, T1)
    a.label("mode_ok")
    a.stq(T1, 0x08, S)

    # Space edge detection (bit 4)
    a.and_lit(INP, 16, T2)
    a.ldq(T3, 0x30, S)         # prev_spc
    a.stq(T2, 0x30, S)
    a.beq(T2, "no_space_edge")
    a.bne(T3, "no_space_edge")
    # Rising edge of Space: mat_id = (mat_id + 1) & 3; burst = 36
    a.ldq(T4, 0x20, S)
    a.addq_lit(T4, 1, T4)
    a.and_lit(T4, 3, T4)
    a.stq(T4, 0x20, S)
    a.lda(T4, 36, Z)
    a.stq(T4, 0x28, S)
    a.br("after_burst")

    a.label("no_space_edge")
    a.ldq(T4, 0x28, S)
    a.beq(T4, "after_burst")
    a.subq_lit(T4, 1, T4)
    a.stq(T4, 0x28, S)

    a.label("after_burst")
    # Yaw steering: bit 0 = Left (-4), bit 1 = Right (+4), else auto (+2 or +5 on burst)
    a.ldq(T5, 0x10, S)         # yaw
    a.and_lit(INP, 1, T6)
    a.beq(T6, "chk_right")
    a.subq_lit(T5, 4, T5)
    a.lda(T7, 4, Z)
    a.br("yaw_store")

    a.label("chk_right")
    a.and_lit(INP, 2, T6)
    a.beq(T6, "yaw_auto")
    a.addq_lit(T5, 4, T5)
    a.lda(T7, 4, Z)
    a.br("yaw_store")

    a.label("yaw_auto")
    a.ldq(T4, 0x28, S)         # burst
    a.beq(T4, "yaw_slow")
    a.addq_lit(T5, 5, T5)
    a.lda(T7, 5, Z)
    a.br("yaw_store")

    a.label("yaw_slow")
    a.addq_lit(T5, 2, T5)
    a.lda(T7, 2, Z)

    a.label("yaw_store")
    a.and_lit(T5, 255, T5)
    a.stq(T5, 0x10, S)
    a.stq(T7, 0x70, S)         # spin_vel

    # Pitch steering with smooth manual hold (never snaps on release)
    a.ldq(T5, 0x18, S)         # pitch
    a.ldq(T6, 0x38, S)         # man_pitch
    a.and_lit(INP, 4, T7)      # Up
    a.beq(T7, "chk_down")
    a.subq_lit(T5, 3, T5)
    a.lda(T6, 180, Z)
    a.br("pitch_clamp")

    a.label("chk_down")
    a.and_lit(INP, 8, T7)      # Down
    a.beq(T7, "pitch_hold")
    a.addq_lit(T5, 3, T5)
    a.lda(T6, 180, Z)
    a.br("pitch_clamp")

    a.label("pitch_hold")
    a.beq(T6, "pitch_auto")
    a.subq_lit(T6, 1, T6)
    a.br("pitch_clamp")

    a.label("pitch_auto")
    # Gentle oscillation target around 18 +- 12 using triangle wave of frame
    a.and_lit(T0, 63, T7)
    a.lda(T2, 32, Z)
    a.cmplt(T7, T2, T3)
    a.bne(T3, "tri_up")
    a.lda(T2, 63, Z)
    a.subq(T2, T7, T7)
    a.label("tri_up")
    a.addq_lit(T7, 4, T7)      # target in 4..35
    a.cmplt(T5, T7, T3)
    a.beq(T3, "p_chk_gt")
    a.addq_lit(T5, 1, T5)
    a.br("pitch_clamp")
    a.label("p_chk_gt")
    a.cmplt(T7, T5, T3)
    a.beq(T3, "pitch_clamp")
    a.subq_lit(T5, 1, T5)

    a.label("pitch_clamp")
    a.lda(T2, -48, Z)
    a.cmplt(T5, T2, T3)
    a.beq(T3, "p_hi")
    a.mov(T2, T5)
    a.label("p_hi")
    a.lda(T2, 48, Z)
    a.cmplt(T2, T5, T3)
    a.beq(T3, "p_done")
    a.mov(T2, T5)
    a.label("p_done")
    a.stq(T5, 0x18, S)
    a.stq(T6, 0x38, S)

    # 64-bit DEC Alpha MULQ telemetry & 8-byte MVI mixing loop (true 64-bit math!)
    a.ldq(T2, 0x40, S)         # ev4_hash64
    a.bne(T2, "hash_ready")
    a.load_imm64(T2, 0x6A09E667F3BCC909)
    a.label("hash_ready")
    a.load_imm64(T3, 0x5851F42D4C957F2D)
    a.mulq(T2, T3, T2)
    a.addq_lit(T2, 1, T2)
    a.xor(T2, T0, T2)
    a.stq(T2, 0x40, S)

    # Compute 8-lane byte energy sum using 64-bit shifts (MVI style)
    a.lda(T4, 0, Z)            # sum
    a.lda(T5, 8, Z)            # 8 lanes
    a.mov(T2, T6)
    a.label("mvi_loop")
    a.and_lit(T6, 0x3F, T7)
    a.addq(T4, T7, T4)
    a.srl_lit(T6, 8, T6)
    a.subq_lit(T5, 1, T5)
    a.bne(T5, "mvi_loop")
    a.stq(T4, 0x48, S)         # mvi_sad (0..504)

    # cpu_load = 28 + ((mvi_sad + burst * 2) & 63)
    a.ldq(T5, 0x28, S)
    a.sll_lit(T5, 1, T5)
    a.addq(T4, T5, T5)
    a.and_lit(T5, 63, T5)
    a.addq_lit(T5, 28, T5)
    a.stq(T5, 0x50, S)

    # tlb_hits += 14 + (mvi_sad & 15)
    a.ldq(T5, 0x58, S)
    a.and_lit(T4, 15, T6)
    a.addq_lit(T6, 14, T6)
    a.addq(T5, T6, T5)
    a.stq(T5, 0x58, S)

    # ring_angle = (frame * 3) & 255; note_idx = (frame >> 5) & 7
    a.lda(T5, 3, Z)
    a.mulq(T0, T5, T5)
    a.and_lit(T5, 255, T5)
    a.stq(T5, 0x68, S)

    a.srl_lit(T0, 5, T5)
    a.and_lit(T5, 7, T5)
    a.stq(T5, 0x60, S)

    # vis_scale = 256 + burst * 3
    a.ldq(T4, 0x28, S)
    a.lda(T5, 3, Z)
    a.mulq(T4, T5, T4)
    a.lda(T5, 256, Z)
    a.addq(T4, T5, T4)
    a.stq(T4, 0x78, S)

    a.mov(T0, V0)
    a.ret()
    return a.finalize()


def build_dec_alphastation_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build 1994 DEC AlphaStation 200 / DEC 3000 AXP zero-import WASM (lifted alpha_le)."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="p75_alpha_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        code = _assemble_dec_alpha_axp()
        obj_sha = hashlib.sha256(code).hexdigest()
        drv = LoadedDriver(
            name="dec_alphastation_axp.bin",
            source_path="clean_room",
            sha256=obj_sha,
            raw_size=len(code),
            fmt="ALPHA_AXP_BIN",
            arch="alpha_le",
            image_base=0x00010000,
            entry_va=0x00010000,
            image=bytearray(code),
            sections=[SectionInfo(".text", 0x00010000, len(code), len(code), 0x60000020)],
            pdata_funcs=[PdataFunc(0x00010000, 0x00010000 + len(code), 0x00010000)],
        )
        res = lift_alpha_driver(drv, prefix="alp75", strict=True)
        assert len(res.unsupported) == 0, f"Alpha lift unsupported: {res.unsupported}"
        lifted = _adapt_alpha_for_wasm(res.c_source, "alp75", res.discovered_vas)

        host_c = f'''
static uint8_t g_alp_img[ALP75_IMAGE_SIZE];
static uint8_t g_alp_shm[0x1000];
static janus_bus_t g_bus;
static janus_alpha_cpu_t g_cpu;
static float g_ph[3];
static float g_fcur[2];
static float g_chime;
static uint32_t g_load_hist[28];

static uint64_t alp_rd64(uint32_t off) {{
    uint64_t v = 0ull;
    for (uint32_t i = 0u; i < 8u; i++) v |= ((uint64_t)g_alp_shm[off + i]) << (i * 8u);
    return v;
}}

static void alp_fill_tri(
    int32_t x0, int32_t y0, int32_t x1, int32_t y1, int32_t x2, int32_t y2,
    int32_t cx0, int32_t cy0, int32_t cx1, int32_t cy1,
    uint8_t r, uint8_t g, uint8_t b
) {{
    int32_t minx = x0; if (x1 < minx) minx = x1; if (x2 < minx) minx = x2;
    int32_t maxx = x0; if (x1 > maxx) maxx = x1; if (x2 > maxx) maxx = x2;
    int32_t miny = y0; if (y1 < miny) miny = y1; if (y2 < miny) miny = y2;
    int32_t maxy = y0; if (y1 > maxy) maxy = y1; if (y2 > maxy) maxy = y2;
    if (minx < cx0) minx = cx0; if (maxx > cx1) maxx = cx1;
    if (miny < cy0) miny = cy0; if (maxy > cy1) maxy = cy1;
    int32_t area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
    if (area == 0) return;
    for (int32_t py = miny; py <= maxy; py++) {{
        for (int32_t px = minx; px <= maxx; px++) {{
            int32_t w0 = (x1 - x0) * (py - y0) - (y1 - y0) * (px - x0);
            int32_t w1 = (x2 - x1) * (py - y1) - (y2 - y1) * (px - x1);
            int32_t w2 = (x0 - x2) * (py - y2) - (y0 - y2) * (px - x2);
            if ((area > 0 && w0 >= 0 && w1 >= 0 && w2 >= 0) || (area < 0 && w0 <= 0 && w1 <= 0 && w2 <= 0))
                fb_px(px, py, r, g, b);
        }}
    }}
}}

static void alp_draw_digital_logo(int32_t x, int32_t y) {{
    /* Iconic 7-block maroon DIGITAL geometric tile strip */
    static const char *L = "DIGITAL";
    for (int32_t i = 0; i < 7; i++) {{
        int32_t bx = x + i * 9;
        fb_rect(bx, y, 8, 10, 128, 22, 40);
        fb_rect_outline(bx, y, 8, 10, 168, 52, 68);
        char ch[2]; ch[0] = L[i]; ch[1] = 0;
        fb_text(bx + 2, y + 2, ch, 246, 244, 242, 1);
    }}
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u;
    g_faults = 0u;
    g_traps = 0u;
    g_gpu_packets = 0u;
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_alp_shm, 0, sizeof(g_alp_shm));
    memcpy(g_alp_img, alp75_image_bytes, ALP75_IMAGE_SIZE);
    janus_bus_map(&g_bus, ALP75_IMAGE_BASE, ALP75_IMAGE_SIZE, g_alp_img, JANUS_MEM_RO);
    janus_bus_map(&g_bus, 0x40000000u, sizeof(g_alp_shm), g_alp_shm, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    g_fcur[0] = 220.0f; g_fcur[1] = 330.0f; g_chime = 0.0f;
    for (uint32_t i = 0u; i < 28u; i++) g_load_hist[i] = 36u + ((i * 7u) & 23u);
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_cpu.r[16] = 0x40000000ull;
    g_cpu.r[17] = (uint64_t)input_mask;
    g_cpu.r[30] = 0x40000F00ull;
    alp75_call(&g_cpu, ALP75_ENTRY_VA);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    uint32_t mode   = (uint32_t)alp_rd64(0x08u) % 3u;
    int32_t  yaw    = (int32_t)alp_rd64(0x10u);
    int32_t  pitch  = (int32_t)(int64_t)alp_rd64(0x18u);
    uint32_t mat_id = (uint32_t)alp_rd64(0x20u) & 3u;
    uint32_t burst  = (uint32_t)alp_rd64(0x28u);
    uint64_t hash64 = alp_rd64(0x40u);
    uint32_t mvi    = (uint32_t)alp_rd64(0x48u);
    uint32_t load   = (uint32_t)alp_rd64(0x50u);
    uint32_t tlb    = (uint32_t)alp_rd64(0x58u);
    uint32_t note_i = (uint32_t)alp_rd64(0x60u) & 7u;
    uint32_t ring_a = (uint32_t)alp_rd64(0x68u) & 255u;
    uint32_t vscale = (uint32_t)alp_rd64(0x78u);

    if ((g_frame_num & 3u) == 0u) {{
        for (uint32_t i = 0u; i < 27u; i++) g_load_hist[i] = g_load_hist[i + 1u];
        g_load_hist[27] = load;
    }}

    /* Background: 1994 DEC AlphaStation 200 Putty-Grey & Maroon Sculpted Chassis */
    hw_vgrad(0, 0, 320, 180, 34, 36, 42, 20, 22, 28);
    fb_rect(0, 0, 320, 14, 24, 20, 28);
    fb_rect(0, 14, 320, 1, 148, 38, 56);
    hw_text_sh(8, 3, "DEC ALPHASTATION 200 (ALPHA AXP 64B)", 242, 224, 228, 1);
    fb_text(252, 3, "EV4 21064", 196, 132, 144, 1);

    /* Left Workstation CRT + Putty Bezel (x=6..206, y=17..175) */
    hw_rrect_shaded(6, 17, 200, 158, 5, 194, 190, 182, 154, 150, 142, 92, 88, 82);
    fb_rect(10, 21, 192, 126, 20, 22, 28);
    fb_rect_outline(10, 21, 192, 126, 72, 70, 66);

    int32_t vx = 12, vy = 23, vw = 188, vh = 122;
    if (mode == 0u) {{
        /* Mode 0: 64-Bit Alpha 21064 3D Shaded Polyhedron & Orbital Ring */
        hw_vgrad(vx, vy, vw, vh, 12, 18, 30, 24, 18, 32);
        /* Perspective studio grid (Pass 81 Xiaolin Wu AA lines, strictly clipped inside CRT viewport) */
        for (int32_t gx = -3; gx <= 3; gx++) {{
            fb_line_aa((float)(vx + vw/2 + gx * 12), (float)(vy + 92), (float)(vx + vw/2 + gx * 26), (float)(vy + vh - 2), 36, 48, 68, 0);
        }}
        for (int32_t gy = 0; gy < 4; gy++) {{
            int32_t ly = vy + 94 + gy * 7;
            fb_rect(vx + 4, ly, vw - 8, 1, 36, 48, 68);
        }}

        float fy = (float)yaw * 0.0245437f;
        float fp = (float)pitch * 0.0218166f;
        float cy = fb_cosf(fy), sy = fb_sinf(fy);
        float cp = fb_cosf(fp), sp = fb_sinf(fp);
        float sc = (float)vscale / 256.0f;

        /* 12-vertex icosahedron-style faceted diamond (20 faces) + base palette */
        static const float V[8][3] = {{
            {{ 0.0f,  40.0f,  0.0f}}, {{ 0.0f, -40.0f,  0.0f}},
            {{ 34.0f, 10.0f,  0.0f}}, {{ 0.0f,  10.0f, 34.0f}}, {{-34.0f, 10.0f,  0.0f}}, {{ 0.0f,  10.0f,-34.0f}},
            {{ 24.0f,-18.0f, 24.0f}}, {{-24.0f,-18.0f,-24.0f}}
        }};
        /* 12-face bipyramid + equatorial octahedron */
        static const float P[6][3] = {{
            {{ 0.0f,  42.0f,  0.0f}}, {{ 0.0f, -42.0f,  0.0f}},
            {{ 38.0f,  0.0f,  0.0f}}, {{ 0.0f,   0.0f, 38.0f}},
            {{-38.0f,  0.0f,  0.0f}}, {{ 0.0f,   0.0f,-38.0f}}
        }};
        static const uint8_t F[8][3] = {{
            {{0,2,3}}, {{0,3,4}}, {{0,4,5}}, {{0,5,2}},
            {{1,3,2}}, {{1,4,3}}, {{1,5,4}}, {{1,2,5}}
        }};
        static const uint8_t PAL[4][3] = {{
            {{92, 198, 255}}, {{86, 240, 172}}, {{255, 192, 78}}, {{248, 102, 134}}
        }};
        int32_t sx[6], sy2[6]; float sz[6], rx[6], ry[6], rz[6];
        for (int i = 0; i < 6; i++) {{
            float x = P[i][0] * sc, y = P[i][1] * sc, z = P[i][2] * sc;
            float x1 = x * cy + z * sy;
            float z1 = -x * sy + z * cy;
            float y2 = y * cp - z1 * sp;
            float z2 = y * sp + z1 * cp;
            rx[i] = x1; ry[i] = y2; rz[i] = z2;
            float d = z2 + 195.0f;
            sx[i] = vx + vw/2 + (int32_t)(x1 * 185.0f / d);
            sy2[i] = vy + 58 - (int32_t)(y2 * 185.0f / d);
            sz[i] = d;
        }}
        /* Orbiting 64-bit Alpha ring */
        float ra = (float)ring_a * 0.0245437f;
        for (int k = 0; k < 24; k++) {{
            float a0 = ra + (float)k * 0.261799f;
            float a1 = a0 + 0.261799f;
            float ox0 = 54.0f * fb_cosf(a0), oz0 = 54.0f * fb_sinf(a0);
            float ox1 = 54.0f * fb_cosf(a1), oz1 = 54.0f * fb_sinf(a1);
            float r0x = ox0 * cy + oz0 * sy, r0z = -ox0 * sy + oz0 * cy;
            float r0y = -r0z * sp, r0z2 = r0z * cp + 195.0f;
            float r1x = ox1 * cy + oz1 * sy, r1z = -ox1 * sy + oz1 * cy;
            float r1y = -r1z * sp, r1z2 = r1z * cp + 195.0f;
            int32_t p0x = vx + vw/2 + (int32_t)(r0x * 185.0f / r0z2);
            int32_t p0y = vy + 58 - (int32_t)(r0y * 185.0f / r0z2);
            int32_t p1x = vx + vw/2 + (int32_t)(r1x * 185.0f / r1z2);
            int32_t p1y = vy + 58 - (int32_t)(r1y * 185.0f / r1z2);
            if (p0x >= vx && p0x < vx + vw && p1x >= vx && p1x < vx + vw && p0y >= vy && p0y < vy + vh && p1y >= vy && p1y < vy + vh)
                fb_line_aa((float)p0x, (float)p0y, (float)p1x, (float)p1y, 232, 178, 96, 0);
        }}
        /* Draw front-facing shaded octahedron faces */
        for (int fi = 0; fi < 8; fi++) {{
            int a0 = F[fi][0], a1 = F[fi][1], a2 = F[fi][2];
            int32_t cr = (sx[a1] - sx[a0]) * (sy2[a2] - sy2[a0]) - (sy2[a1] - sy2[a0]) * (sx[a2] - sx[a0]);
            if (cr >= 0) continue;
            float nx = (rx[a0] + rx[a1] + rx[a2]) * 0.025f;
            float ny = (ry[a0] + ry[a1] + ry[a2]) * 0.025f;
            float nz = (rz[a0] + rz[a1] + rz[a2]) * 0.025f;
            float dot = -0.45f * nx + 0.72f * ny - 0.52f * nz;
            if (dot < 0.0f) dot = -dot * 0.25f;
            float lum = 0.28f + dot * 0.72f;
            if (lum > 1.0f) lum = 1.0f;
            float spc = (dot > 0.62f) ? ((dot - 0.62f) * 2.2f) : 0.0f;
            if (spc > 1.0f) spc = 1.0f;
            uint8_t r = fb_clamp8((int32_t)(PAL[mat_id][0] * lum + 255.0f * spc * 0.65f));
            uint8_t g = fb_clamp8((int32_t)(PAL[mat_id][1] * lum + 255.0f * spc * 0.65f));
            uint8_t b = fb_clamp8((int32_t)(PAL[mat_id][2] * lum + 255.0f * spc * 0.65f));
            alp_fill_tri(sx[a0], sy2[a0], sx[a1], sy2[a1], sx[a2], sy2[a2], vx + 2, vy + 2, vx + vw - 3, vy + vh - 3, r, g, b);
            fb_line_aa((float)sx[a0], (float)sy2[a0], (float)sx[a1], (float)sy2[a1], 240, 246, 255, 0);
            fb_line_aa((float)sx[a1], (float)sy2[a1], (float)sx[a2], (float)sy2[a2], 240, 246, 255, 0);
        }}
        fb_text(vx + 5, vy + 4, "ALPHA 21064 64-BIT 3D", 232, 240, 255, 1);
        fb_text(vx + 5, vy + 111, "MULQ 64B ENGINE LIVE", 140, 238, 196, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: DEC Tru64 / DECwindows CDE & 64-Bit MVI Telemetry */
        fb_rect(vx, vy, vw, vh, 54, 72, 92);
        fb_rect(vx + 4, vy + 4, vw - 8, 12, 124, 34, 52);
        fb_text(vx + 8, vy + 7, "TRU64 UNIX / DECWINDOWS", 248, 244, 246, 1);
        fb_rect(vx + 4, vy + 18, 114, 62, 22, 28, 38);
        fb_rect_outline(vx + 4, vy + 18, 114, 62, 138, 146, 162);
        fb_text(vx + 8, vy + 21, "EV4 64B LOAD", 142, 238, 198, 1);
        for (uint32_t i = 0u; i < 28u; i++) {{
            int32_t bh = (int32_t)((g_load_hist[i] * 42u) / 100u);
            if (bh < 2) bh = 2;
            fb_rect(vx + 7 + (int32_t)i * 4, vy + 76 - bh, 3, bh, 96, 212, 248);
        }}
        fb_rect(vx + 122, vy + 18, 62, 62, 22, 28, 38);
        fb_rect_outline(vx + 122, vy + 18, 62, 62, 138, 146, 162);
        fb_text(vx + 126, vy + 21, "MVI 8X8B", 252, 206, 98, 1);
        for (int lane = 0; lane < 8; lane++) {{
            uint8_t bval = (uint8_t)((hash64 >> (lane * 8)) & 0xFFu);
            int32_t bw = 4 + ((int32_t)bval * 46) / 255;
            fb_rect(vx + 126, vy + 32 + lane * 6, bw, 4, 116 + lane * 14, 228 - lane * 10, 196);
        }}
        fb_rect(vx + 4, vy + 84, vw - 8, 34, 22, 26, 36);
        fb_rect_outline(vx + 4, vy + 84, vw - 8, 34, 148, 52, 68);
        fb_text(vx + 8, vy + 89, "64B HASH:", 184, 194, 214, 1);
        hw_hex4(vx + 68, vy + 89, (uint32_t)(hash64 >> 48), 255, 220, 112);
        hw_hex4(vx + 96, vy + 89, (uint32_t)(hash64 >> 32), 255, 220, 112);
        hw_hex4(vx + 124, vy + 89, (uint32_t)(hash64 >> 16), 132, 240, 255);
        hw_hex4(vx + 152, vy + 89, (uint32_t)hash64, 132, 240, 255);
        fb_text(vx + 8, vy + 103, "TLB HITS:", 184, 194, 214, 1);
        fb_num(vx + 68, vy + 103, (int32_t)(tlb & 0x7FFFFu), 124, 245, 178, 1);
        fb_text(vx + 122, vy + 103, "MVI:", 184, 194, 214, 1);
        fb_num(vx + 150, vy + 103, (int32_t)mvi, 252, 186, 102, 1);
    }} else {{
        /* Mode 2: DEC Alpha AXP 64-Bit Register File & Dual-Issue EV4 Lab */
        hw_vgrad(vx, vy, vw, vh, 14, 18, 28, 22, 16, 28);
        fb_text(vx + 6, vy + 5, "ALPHA AXP 64-BIT REGS", 244, 188, 198, 1);
        static const char *RN[8] = {{"$V0","$T0","$T2","$T4","$A0","$A1","$RA","$Z31"}};
        static const uint8_t RI[8] = {{0, 1, 3, 5, 16, 17, 26, 31}};
        for (int i = 0; i < 8; i++) {{
            int32_t ry = vy + 18 + i * 12;
            uint64_t rv = (RI[i] == 31u) ? 0ull : g_cpu.r[RI[i]];
            fb_text(vx + 6, ry, RN[i], 158, 192, 232, 1);
            hw_hex4(vx + 36, ry, (uint32_t)(rv >> 48), 232, 236, 246);
            hw_hex4(vx + 64, ry, (uint32_t)(rv >> 32), 232, 236, 246);
            hw_hex4(vx + 92, ry, (uint32_t)(rv >> 16), 132, 242, 204);
            hw_hex4(vx + 120, ry, (uint32_t)rv, 132, 242, 204);
            fb_rect(vx + 152, ry + 1, 2 + (int32_t)((rv ^ (rv >> 16)) & 31u), 5, 192, 62, 86);
        }}
    }}

    /* Lower DEC AlphaStation Front Panel: Maroon DIGITAL badge + Louvers + Power/SCSI LEDs */
    fb_rect(10, 150, 192, 21, 170, 166, 158);
    fb_rect_outline(10, 150, 192, 21, 98, 94, 88);
    alp_draw_digital_logo(14, 155);
    for (int32_t lx = 84; lx < 156; lx += 4) fb_rect(lx, 154, 2, 13, 62, 60, 56);
    p74_led(172, 160, 2, 74, 248, 132, 1);
    p74_led(186, 160, 2, 255, 192, 62, (g_frame_num & 7u) < 4u ? 1 : 0);

    /* Right Telemetry Panel (x=212..315) */
    hw_brushed_panel(212, 17, 104, 158, 24, 20, 28, 148, 48, 68);
    hw_text_sh(217, 22, "ALPHA AXP 64B", 248, 186, 198, 1);
    fb_rect(216, 31, 96, 1, 148, 48, 68);
    fb_text(217, 35, "RISC 64B LE", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "YAW:", 168, 178, 204, 1);   fb_num(247, 68, yaw, 255, 224, 112, 1);
    fb_text(217, 80, "PITCH:", 168, 178, 204, 1); fb_num(259, 80, pitch, 124, 242, 255, 1);
    fb_text(217, 92, "LOAD:", 168, 178, 204, 1);  fb_num(253, 92, (int32_t)load, 130, 245, 175, 1);
    fb_text(217, 104, "MVI:", 168, 178, 204, 1);  fb_num(247, 104, (int32_t)mvi, 252, 196, 102, 1);
    fb_text(217, 116, "ZERO:$", 168, 178, 204, 1); hw_hex4(255, 116, (uint32_t)g_cpu.r[31], 224, 232, 246);
    fb_text(217, 132, "ARROWS: ORBIT", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: SHADER", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: AXP MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 TRU64 ROM", 128, 238, 184, 1);

    /* DEC AlphaStation Workstation 16-bit DAC Stereo Synth (smooth, DC-blocked, zero seam) */
    static const float ARP[8][2] = {{
        {{220.00f, 329.63f}}, {{246.94f, 369.99f}}, {{277.18f, 415.30f}}, {{329.63f, 493.88f}},
        {{293.66f, 440.00f}}, {{277.18f, 415.30f}}, {{246.94f, 369.99f}}, {{220.00f, 329.63f}}
    }};
    float f0 = ARP[note_i][0] * (mode == 2u ? 1.122f : 1.0f);
    float f1 = ARP[note_i][1] * (mode == 1u ? 0.75f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur[0] += (f0 - g_fcur[0]) * 0.0028f;
        g_fcur[1] += (f1 - g_fcur[1]) * 0.0028f;
        if (burst >= 24u) {{ g_chime += 0.008f; if (g_chime > 1.0f) g_chime = 1.0f; }}
        else g_chime *= 0.99982f;
        g_ph[0] += g_fcur[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += g_fcur[1] / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += (g_fcur[1] * 1.5f) / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float v0 = fb_sinf(g_ph[0] * 6.2831853f) * 0.074f;
        float v1 = fb_sinf(g_ph[1] * 6.2831853f) * 0.056f;
        float ch = fb_sinf(g_ph[2] * 6.2831853f) * (0.048f * g_chime);
        dsp_write_sample(i, v0 + v1 * 0.85f + ch, v0 * 0.85f + v1 + ch * 0.88f, 0.28f, 0.32f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n"
            + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C
            + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        sz, gz_sz, sha = compile_wave1_with_upstream("dec_alphastation_21064_3d", full_c, Path(out_wasm), td, "p75_alpha")
        return {
            "key": "dec_alphastation_21064_3d",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room 64-bit DEC Alpha AXP binary ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "1994 DEC AlphaStation 200 / 3000 AXP (64-Bit DEC Alpha RISC + Tru64 & MVI)",
            "desc": (
                f"Bare-metal clean-room 64-bit little-endian DEC Alpha AXP binary ({res.insn_count} Alpha "
                f"instructions using native 64-bit mulq, shifts, and zero-register semantics, {res.block_count} "
                f"basic blocks, 0 unsupported, zero DEC SRM/Tru64/OpenVMS ROM) lifted strictly via "
                f"lift_alpha_driver with O(1) LUT trampoline dispatch into zero-import WebAssembly."
            ),
            "history": (
                "Introduced by Digital Equipment Corporation in 1992, the 64-bit Alpha AXP RISC architecture "
                "set clock-speed records throughout the 1990s in AlphaStation workstations, DEC 3000 servers, "
                "and Cray T3D/T3E supercomputers running Tru64 UNIX, OpenVMS, and Windows NT Alpha. Alpha "
                "pioneered clean 64-bit register design with hardwired $zero and MVI multimedia instructions."
            ),
            "instructions": (
                "Use Arrow keys or WASD to orbit the 64-bit Alpha 3D crystal, press Space to cycle shader "
                "materials with a spin boost and workstation chime, or press keys 1-3 (or click below) to "
                "switch between Alpha 21064 3D Studio, Tru64 CDE / MVI Telemetry, and the 64-Bit Register Lab."
            ),
            "runLabel": "Boot DEC AlphaStation 64-Bit",
            "pulseLabel": "Cycle Shader / Chime (Space)",
            "modelButtons": ["Alpha 21064 3D Studio", "Tru64 CDE & MVI", "64-Bit EV4 Registers"],
            "modelTags": ["DEC ALPHASTATION (21064 3D)", "DEC ALPHASTATION (TRU64 MVI)", "DEC ALPHA AXP (64-BIT REGS)"],
            "credit": "JANUS-AOT Clean-Room Implementation (1994 DEC AlphaStation 200 / Alpha AXP)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "DEC ALPHASTATION (ALPHA 64B)",
            "gpuTag": "Alpha 21064 64-Bit MULQ + MVI",
            "audioTag": "DEC Workstation DAC 44.1 kHz",
            "defaultInput": "ALPHA_AXP",
            "inputLabel": "Arrows/WASD orbit 3D crystal, Space cycles material, keys 1-3 switch 3D / Tru64 MVI / 64-Bit Regs",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 2. 1994 HP 9000 MODEL 712 "GECKO" (32-BIT BIG-ENDIAN HP PA-RISC 1.1)
# =============================================================================

def _assemble_hp9000_parisc() -> bytes:
    """Assemble a clean-room 32-bit Big-Endian HP PA-RISC 1.1 workstation CAD & VUE engine.

    Calling convention (state base in %r26 = 0x20000000, input_mask in %r25):
      [S + 0x00] frame
      [S + 0x04] mode (0..2)
      [S + 0x08] yaw (0..255)
      [S + 0x0C] pitch (-48..+48)
      [S + 0x10] style_id (0..3)
      [S + 0x14] burst (0..36)
      [S + 0x18] prev_spc
      [S + 0x1C] man_pitch
      [S + 0x20] max1_vec (MAX-1 packed 2x16-bit multimedia word)
      [S + 0x24] cpu_ipc (25..95)
      [S + 0x28] rotor_ang (0..255)
      [S + 0x2C] note_idx (0..7)
      [S + 0x30] cad_ops (running CAD transform counter)
    """
    p = PariscAsm(origin=PARISC_DEFAULT_BASE)
    S = 26      # %r26 = arg0 (state pointer)
    INP = 25    # %r25 = arg1 (input_mask)
    T0, T1, T2, T3, T4, T5, T6 = 19, 20, 21, 22, 23, 24, 28
    EQ, LT = 1, 2

    p.label("entry")
    # frame++
    p.ldw(0x00, S, T0)
    p.addi(1, T0, T0)
    p.stw(T0, 0x00, S)

    # mode = (input_mask >> 5) & 7; if >= 3 -> mode -= 3
    p.li32(5, T2)
    p.shr(INP, T2, T1)
    p.li32(7, T2)
    p.and_(T1, T2, T1)
    p.li32(3, T2)
    p.combt(LT, T1, T2, "mode_ok")
    p.nop()
    p.addi(-3, T1, T1)
    p.label("mode_ok")
    p.stw(T1, 0x04, S)

    # Space edge (bit 4)
    p.li32(16, T2)
    p.and_(INP, T2, T2)
    p.ldw(0x18, S, T3)         # prev_spc
    p.stw(T2, 0x18, S)
    p.combt(EQ, 0, T2, "no_spc")
    p.nop()
    p.combf(EQ, 0, T3, "no_spc")
    p.nop()
    p.ldw(0x10, S, T4)
    p.addi(1, T4, T4)
    p.li32(3, T5)
    p.and_(T4, T5, T4)
    p.stw(T4, 0x10, S)
    p.li32(36, T4)
    p.stw(T4, 0x14, S)
    p.b("after_burst")
    p.nop()

    p.label("no_spc")
    p.ldw(0x14, S, T4)
    p.combt(EQ, 0, T4, "after_burst")
    p.nop()
    p.addi(-1, T4, T4)
    p.stw(T4, 0x14, S)

    p.label("after_burst")
    # Yaw steering
    p.ldw(0x08, S, T4)
    p.li32(1, T5)
    p.and_(INP, T5, T5)
    p.combt(EQ, 0, T5, "chk_r")
    p.nop()
    p.addi(-4, T4, T4)
    p.b("yaw_st")
    p.nop()

    p.label("chk_r")
    p.li32(2, T5)
    p.and_(INP, T5, T5)
    p.combt(EQ, 0, T5, "yaw_auto")
    p.nop()
    p.addi(4, T4, T4)
    p.b("yaw_st")
    p.nop()

    p.label("yaw_auto")
    p.ldw(0x14, S, T5)
    p.combt(EQ, 0, T5, "yaw_slow")
    p.nop()
    p.addi(5, T4, T4)
    p.b("yaw_st")
    p.nop()
    p.label("yaw_slow")
    p.addi(2, T4, T4)

    p.label("yaw_st")
    p.li32(255, T5)
    p.and_(T4, T5, T4)
    p.stw(T4, 0x08, S)

    # Pitch with smooth manual hold
    p.ldw(0x0C, S, T4)
    p.ldw(0x1C, S, T5)
    p.li32(4, T6)
    p.and_(INP, T6, T6)
    p.combt(EQ, 0, T6, "chk_dn")
    p.nop()
    p.addi(-3, T4, T4)
    p.li32(180, T5)
    p.b("p_clamp")
    p.nop()

    p.label("chk_dn")
    p.li32(8, T6)
    p.and_(INP, T6, T6)
    p.combt(EQ, 0, T6, "p_hold")
    p.nop()
    p.addi(3, T4, T4)
    p.li32(180, T5)
    p.b("p_clamp")
    p.nop()

    p.label("p_hold")
    p.combt(EQ, 0, T5, "p_auto")
    p.nop()
    p.addi(-1, T5, T5)
    p.b("p_clamp")
    p.nop()

    p.label("p_auto")
    p.li32(63, T6)
    p.and_(T0, T6, T6)
    p.li32(32, T3)
    p.combt(LT, T6, T3, "tri_ok")
    p.nop()
    p.li32(63, T3)
    p.sub(T3, T6, T6)
    p.label("tri_ok")
    p.addi(4, T6, T6)
    p.combf(LT, T4, T6, "p_chk2")
    p.nop()
    p.addi(1, T4, T4)
    p.b("p_clamp")
    p.nop()
    p.label("p_chk2")
    p.combf(LT, T6, T4, "p_clamp")
    p.nop()
    p.addi(-1, T4, T4)

    p.label("p_clamp")
    p.li32(-48, T3)
    p.combf(LT, T4, T3, "p_hi")
    p.nop()
    p.copy(T3, T4)
    p.label("p_hi")
    p.li32(48, T3)
    p.combf(LT, T3, T4, "p_done")
    p.nop()
    p.copy(T3, T4)
    p.label("p_done")
    p.stw(T4, 0x0C, S)
    p.stw(T5, 0x1C, S)

    # PA-7100LC MAX-1 packed 2x16-bit multimedia word & Starbase rotor angle
    p.li32(1, T3)
    p.shl(T0, T3, T2)
    p.add(T2, T0, T2)          # frame * 3
    p.li32(255, T3)
    p.and_(T2, T3, T2)
    p.stw(T2, 0x28, S)         # rotor_ang

    p.ldw(0x20, S, T3)
    p.li32(3, T5)
    p.shl(T0, T5, T4)
    p.xor(T3, T4, T3)
    p.addi(0x135, T3, T3)
    p.stw(T3, 0x20, S)         # max1_vec

    # cpu_ipc = 32 + (((max1_vec ^ frame) + burst) & 63)
    p.ldw(0x14, S, T4)
    p.xor(T3, T0, T5)
    p.add(T5, T4, T5)
    p.li32(63, T6)
    p.and_(T5, T6, T5)
    p.addi(32, T5, T5)
    p.stw(T5, 0x24, S)

    # note_idx = (frame >> 5) & 7
    p.li32(5, T5)
    p.shr(T0, T5, T4)
    p.li32(7, T5)
    p.and_(T4, T5, T4)
    p.stw(T4, 0x2C, S)

    # cad_ops += 18
    p.ldw(0x30, S, T4)
    p.addi(18, T4, T4)
    p.stw(T4, 0x30, S)

    p.copy(T0, 28)
    p.ret()
    p.nop()
    code, _ = p.build()
    return code


def build_hp9000_parisc_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build 1994 HP 9000 Model 712 Gecko PA-RISC 1.1 zero-import WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="p75_parisc_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        code = _assemble_hp9000_parisc()
        obj_sha = hashlib.sha256(code).hexdigest()
        drv = LoadedDriver(
            name="hp9000_gecko_parisc.som",
            source_path="clean_room",
            sha256=obj_sha,
            raw_size=len(code),
            fmt="HPUX_SOM",
            arch="parisc",
            image_base=PARISC_DEFAULT_BASE,
            entry_va=PARISC_DEFAULT_BASE,
            image=bytearray(code),
            sections=[SectionInfo(".text", PARISC_DEFAULT_BASE, len(code), len(code), 0x60000020)],
        )
        res = lift_parisc_driver(drv, prefix="pa75", strict=True)
        assert len(res.unsupported) == 0, f"PA-RISC lift unsupported: {res.unsupported}"
        lifted = _adapt_parisc_for_wasm(res.c_source, "pa75", res.discovered_vas)

        host_c = f'''
static uint8_t g_pa_img[PA75_IMAGE_SIZE];
static uint8_t g_pa_shm[0x1000];
static janus_bus_t g_bus;
static janus_parisc_cpu_t g_cpu;
static float g_ph[3];
static float g_fcur[2];
static float g_chime;
static uint32_t g_ipc_hist[28];

static uint32_t pa_rd32(uint32_t off) {{
    /* PA-RISC 1.1 is Big-Endian in bus memory */
    return ((uint32_t)g_pa_shm[off] << 24) | ((uint32_t)g_pa_shm[off + 1u] << 16)
         | ((uint32_t)g_pa_shm[off + 2u] << 8) | (uint32_t)g_pa_shm[off + 3u];
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u;
    g_faults = 0u;
    g_traps = 0u;
    g_gpu_packets = 0u;
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_pa_shm, 0, sizeof(g_pa_shm));
    memcpy(g_pa_img, pa75_image_bytes, PA75_IMAGE_SIZE);
    janus_bus_map(&g_bus, PA75_IMAGE_BASE, PA75_IMAGE_SIZE, g_pa_img, JANUS_MEM_RO);
    janus_bus_map(&g_bus, 0x20000000u, sizeof(g_pa_shm), g_pa_shm, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    g_fcur[0] = 246.94f; g_fcur[1] = 369.99f; g_chime = 0.0f;
    for (uint32_t i = 0u; i < 28u; i++) g_ipc_hist[i] = 44u + ((i * 5u) & 19u);
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_cpu.r[26] = 0x20000000u;
    g_cpu.r[25] = input_mask;
    g_cpu.r[30] = 0x20000E00u;
    pa75_call(&g_cpu, PA75_ENTRY_VA);
    g_faults = g_bus.fault_count + g_cpu.fault;
    g_traps = g_bus.trap_count;

    uint32_t mode   = pa_rd32(0x04u) % 3u;
    int32_t  yaw    = (int32_t)pa_rd32(0x08u);
    int32_t  pitch  = (int32_t)pa_rd32(0x0Cu);
    uint32_t style  = pa_rd32(0x10u) & 3u;
    uint32_t burst  = pa_rd32(0x14u);
    uint32_t max1   = pa_rd32(0x20u);
    uint32_t ipc    = pa_rd32(0x24u);
    uint32_t rotor  = pa_rd32(0x28u) & 255u;
    uint32_t note_i = pa_rd32(0x2Cu) & 7u;
    uint32_t ops    = pa_rd32(0x30u);

    if ((g_frame_num & 3u) == 0u) {{
        for (uint32_t i = 0u; i < 27u; i++) g_ipc_hist[i] = g_ipc_hist[i + 1u];
        g_ipc_hist[27] = ipc;
    }}

    /* 1994 HP 9000 Model 712 "Gecko" Taupe & Signature Teal-Cyan Bezel */
    hw_vgrad(0, 0, 320, 180, 26, 36, 42, 16, 22, 28);
    fb_rect(0, 0, 320, 14, 18, 28, 34);
    fb_rect(0, 14, 320, 1, 36, 176, 184);
    hw_text_sh(8, 3, "HP 9000 712 GECKO (PA-RISC 1.1 BE)", 196, 244, 246, 1);
    fb_text(258, 3, "PA-7100LC", 92, 218, 224, 1);

    /* Left Gecko Pizza-Box Frame + CRT (x=6..206, y=17..175) */
    hw_rrect_shaded(6, 17, 200, 158, 5, 186, 182, 172, 148, 144, 134, 86, 84, 78);
    fb_rect(10, 21, 192, 126, 16, 22, 26);
    fb_rect_outline(10, 21, 192, 126, 54, 144, 152);

    int32_t vx = 12, vy = 23, vw = 188, vh = 122;
    if (mode == 0u) {{
        /* Mode 0: HP Starbase 3D CAD Turbine Rotor & Coordinate Triad */
        hw_vgrad(vx, vy, vw, vh, 10, 22, 28, 16, 30, 38);
        for (int32_t x = vx + 16; x < vx + vw; x += 20) fb_rect(x, vy + 2, 1, vh - 4, 22, 42, 50);
        for (int32_t y = vy + 16; y < vy + vh; y += 20) fb_rect(vx + 2, y, vw - 4, 1, 22, 42, 50);

        float fy = (float)yaw * 0.0245437f;
        float fp = (float)pitch * 0.0218166f;
        float fr = (float)rotor * 0.0245437f;
        float cy = fb_cosf(fy), sy = fb_sinf(fy);
        float cp = fb_cosf(fp), sp = fb_sinf(fp);
        float sc = 1.0f + (float)burst * 0.008f;

        static const uint8_t SPAL[4][3] = {{
            {{62, 232, 226}}, {{255, 204, 88}}, {{136, 245, 154}}, {{212, 162, 255}}
        }};
        uint8_t lr = SPAL[style][0], lg = SPAL[style][1], lb = SPAL[style][2];

        /* 12-blade 3D CAD turbine ring + inner hub + outer shroud */
        int32_t cx = vx + vw / 2, cy0 = vy + 62;
        int32_t prev_ox = 0, prev_oy = 0, prev_ix = 0, prev_iy = 0;
        for (int k = 0; k <= 12; k++) {{
            float a = fr + (float)(k % 12) * 0.5235988f;
            float ox = 52.0f * sc * fb_cosf(a), oz = 52.0f * sc * fb_sinf(a);
            float ix = 20.0f * sc * fb_cosf(a + 0.22f), iz = 20.0f * sc * fb_sinf(a + 0.22f);
            float r1x = ox * cy + oz * sy, r1z = -ox * sy + oz * cy;
            float r1y = 14.0f * cp - r1z * sp, r1d = 14.0f * sp + r1z * cp + 190.0f;
            float r2x = ix * cy + iz * sy, r2z = -ix * sy + iz * cy;
            float r2y = -14.0f * cp - r2z * sp, r2d = -14.0f * sp + r2z * cp + 190.0f;
            int32_t px1 = cx + (int32_t)(r1x * 175.0f / r1d);
            int32_t py1 = cy0 - (int32_t)(r1y * 175.0f / r1d);
            int32_t px2 = cx + (int32_t)(r2x * 175.0f / r2d);
            int32_t py2 = cy0 - (int32_t)(r2y * 175.0f / r2d);
            if (px1 > vx + 2 && px1 < vx + vw - 2 && py1 > vy + 2 && py1 < vy + vh - 2 &&
                px2 > vx + 2 && px2 < vx + vw - 2 && py2 > vy + 2 && py2 < vy + vh - 2) {{
                fb_line_aa((float)px1, (float)py1, (float)px2, (float)py2, lr, lg, lb, 0);
                if (k > 0) {{
                    fb_line_aa((float)prev_ox, (float)prev_oy, (float)px1, (float)py1, 232, 246, 250, 0);
                    fb_line_aa((float)prev_ix, (float)prev_iy, (float)px2, (float)py2, lr >> 1, lg >> 1, lb >> 1, 0);
                }}
            }}
            prev_ox = px1; prev_oy = py1; prev_ix = px2; prev_iy = py2;
        }}
        /* Glowing central turbine hub & XYZ CAD triad */
        fb_circle(cx, cy0, 9, lr >> 2, lg >> 2, lb >> 2, 1);
        fb_circle(cx, cy0, 5, lr, lg, lb, 1);
        fb_line_aa((float)(vx + 18), (float)(vy + 104), (float)(vx + 36), (float)(vy + 104), 255, 108, 108, 0);
        fb_line_aa((float)(vx + 18), (float)(vy + 104), (float)(vx + 18), (float)(vy + 86), 112, 248, 146, 0);
        fb_line_aa((float)(vx + 18), (float)(vy + 104), (float)(vx + 30), (float)(vy + 94), 112, 198, 255, 0);
        fb_text(vx + 6, vy + 5, "HP STARBASE 3D CAD", 172, 244, 246, 1);
        fb_text(vx + 6, vy + 112, "PA-RISC 1.1 BE LIVE", 136, 238, 192, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: HP-UX VUE / GlancePlus & PA-7100LC MAX-1 Telemetry */
        fb_rect(vx, vy, vw, vh, 46, 76, 86);
        fb_rect(vx + 4, vy + 4, vw - 8, 12, 24, 116, 128);
        fb_text(vx + 8, vy + 7, "HP-UX VUE / GLANCEPLUS", 236, 252, 252, 1);
        fb_rect(vx + 4, vy + 18, 116, 62, 16, 24, 30);
        fb_rect_outline(vx + 4, vy + 18, 116, 62, 74, 184, 192);
        fb_text(vx + 8, vy + 21, "PA-7100LC IPC", 96, 240, 238, 1);
        for (uint32_t i = 0u; i < 28u; i++) {{
            int32_t bh = (int32_t)((g_ipc_hist[i] * 42u) / 100u);
            fb_rect(vx + 7 + (int32_t)i * 4, vy + 76 - bh, 3, bh, 64, 218, 212);
        }}
        fb_rect(vx + 124, vy + 18, 60, 62, 16, 24, 30);
        fb_rect_outline(vx + 124, vy + 18, 60, 62, 74, 184, 192);
        fb_text(vx + 128, vy + 21, "MAX-1", 252, 212, 98, 1);
        int32_t lo16 = (int32_t)(max1 & 0xFFFFu), hi16 = (int32_t)((max1 >> 16) & 0xFFFFu);
        fb_rect(vx + 130, vy + 36, 12 + (lo16 & 31), 8, 86, 236, 224);
        fb_rect(vx + 130, vy + 50, 12 + (hi16 & 31), 8, 248, 192, 86);
        fb_text(vx + 128, vy + 66, "2X16 SAT", 164, 212, 222, 1);
        fb_rect(vx + 4, vy + 84, vw - 8, 34, 16, 24, 30);
        fb_rect_outline(vx + 4, vy + 84, vw - 8, 34, 74, 184, 192);
        fb_text(vx + 8, vy + 89, "MAX1 WORD: $", 168, 206, 214, 1);
        hw_hex4(vx + 86, vy + 89, max1 >> 16, 108, 244, 238);
        hw_hex4(vx + 114, vy + 89, max1 & 0xFFFFu, 255, 218, 112);
        fb_text(vx + 8, vy + 103, "CAD TRANSFORMS:", 168, 206, 214, 1);
        fb_num(vx + 106, vy + 103, (int32_t)(ops & 0x7FFFFu), 130, 245, 175, 1);
    }} else {{
        /* Mode 2: PA-RISC 1.1 Big-Endian Registers & Delay-Slot Nullification Lab */
        hw_vgrad(vx, vy, vw, vh, 12, 20, 26, 16, 28, 34);
        fb_text(vx + 6, vy + 5, "PA-RISC 1.1 REGISTERS", 118, 244, 242, 1);
        static const char *PN[8] = {{"%R0 ","%R2 ","%R19","%R20","%R25","%R26","%R28","%R30"}};
        static const uint8_t PI[8] = {{0, 2, 19, 20, 25, 26, 28, 30}};
        for (int i = 0; i < 8; i++) {{
            int32_t ry = vy + 18 + i * 12;
            uint32_t rv = (PI[i] == 0u) ? 0u : g_cpu.r[PI[i]];
            fb_text(vx + 6, ry, PN[i], 132, 228, 232, 1);
            hw_hex4(vx + 38, ry, rv >> 16, 236, 244, 248);
            hw_hex4(vx + 66, ry, rv & 0xFFFFu, 116, 242, 216);
            fb_rect(vx + 102, ry + 1, 4 + (int32_t)((rv ^ (rv >> 8)) & 63u), 5, 42, 176, 186);
        }}
    }}

    /* Lower HP 9000 Gecko Front Panel: Signature Curved Teal Accent Strip + HP Badge + Green LED */
    fb_rect(10, 150, 192, 21, 166, 162, 154);
    fb_rect(10, 150, 192, 4, 34, 158, 168);
    fb_rect_outline(10, 150, 192, 21, 86, 84, 78);
    fb_circle(22, 162, 6, 28, 92, 138, 1);
    fb_text(17, 159, "HP", 244, 250, 255, 1);
    fb_text(34, 159, "9000 / 712 GECKO", 36, 48, 56, 1);
    for (int32_t lx = 140; lx < 176; lx += 5) fb_line(lx, 156, lx + 4, 168, 66, 68, 72, 0);
    p74_led(190, 162, 2, 72, 252, 146, 1);

    /* Right Telemetry Panel (x=212..315) */
    hw_brushed_panel(212, 17, 104, 158, 18, 28, 34, 48, 168, 176);
    hw_text_sh(217, 22, "PA-RISC 1.1", 118, 244, 242, 1);
    fb_rect(216, 31, 96, 1, 48, 168, 176);
    fb_text(217, 35, "32B BIG-END", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "YAW:", 164, 192, 204, 1);   fb_num(247, 68, yaw, 255, 224, 112, 1);
    fb_text(217, 80, "PITCH:", 164, 192, 204, 1); fb_num(259, 80, pitch, 116, 244, 238, 1);
    fb_text(217, 92, "IPC:", 164, 192, 204, 1);   fb_num(247, 92, (int32_t)ipc, 130, 245, 175, 1);
    fb_text(217, 104, "ROTOR:", 164, 192, 204, 1); fb_num(259, 104, (int32_t)rotor, 252, 206, 98, 1);
    fb_text(217, 116, "R0:$", 164, 192, 204, 1);  hw_hex4(243, 116, g_cpu.r[0], 224, 232, 246);
    fb_text(217, 132, "ARROWS: TILT", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: STYLE", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: HP MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 HPUX ROM", 128, 238, 184, 1);

    /* HP-UX AudioServer 16-bit Studio Bell/Pad Synth (DC-blocked, zero seam) */
    static const float ARP[8][2] = {{
        {{246.94f, 369.99f}}, {{277.18f, 415.30f}}, {{329.63f, 493.88f}}, {{369.99f, 554.37f}},
        {{329.63f, 493.88f}}, {{293.66f, 440.00f}}, {{277.18f, 415.30f}}, {{246.94f, 369.99f}}
    }};
    float f0 = ARP[note_i][0] * (mode == 2u ? 1.06f : 1.0f);
    float f1 = ARP[note_i][1] * (mode == 1u ? 0.75f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur[0] += (f0 - g_fcur[0]) * 0.0028f;
        g_fcur[1] += (f1 - g_fcur[1]) * 0.0028f;
        if (burst >= 24u) {{ g_chime += 0.008f; if (g_chime > 1.0f) g_chime = 1.0f; }}
        else g_chime *= 0.99982f;
        g_ph[0] += g_fcur[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += g_fcur[1] / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += (g_fcur[1] * 1.498f) / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float v0 = fb_sinf(g_ph[0] * 6.2831853f) * 0.072f;
        float v1 = fb_sinf(g_ph[1] * 6.2831853f) * 0.058f;
        float ch = fb_sinf(g_ph[2] * 6.2831853f) * (0.048f * g_chime);
        dsp_write_sample(i, v0 + v1 * 0.86f + ch, v0 * 0.86f + v1 + ch * 0.84f, 0.28f, 0.32f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n"
            + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C
            + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        sz, gz_sz, sha = compile_wave1_with_upstream("hp9000_parisc_gecko_712", full_c, Path(out_wasm), td, "p75_parisc")
        return {
            "key": "hp9000_parisc_gecko_712",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room HP PA-RISC 1.1 BE SOM binary ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "1994 HP 9000 Model 712 Gecko (32-Bit Big-Endian HP PA-RISC 1.1 + Starbase CAD)",
            "desc": (
                f"Bare-metal clean-room 32-bit big-endian HP PA-RISC 1.1 binary ({res.insn_count} PA-RISC "
                f"instructions with exact branch delay slots and compare-and-branch ops, {res.block_count} "
                f"basic blocks, 0 unsupported, zero HP-UX/PDC ROM) lifted strictly via lift_parisc_driver "
                f"with O(1) LUT trampoline dispatch into zero-import WebAssembly."
            ),
            "history": (
                "Launched by Hewlett-Packard in early 1994 as an ultra-slim desktop RISC workstation, the "
                "HP 9000 Model 712 Gecko introduced the PA-7100LC processor with the industry's first "
                "built-in multimedia SIMD extensions (MAX-1). PA-RISC powered HP-UX engineering CAD labs, "
                "telecommunications switches, and enterprise servers across three decades."
            ),
            "instructions": (
                "Use Arrow keys or WASD to tilt and orbit the Starbase 3D CAD turbine rotor, press Space to "
                "cycle wireframe palette and boost rotor telemetry, or press keys 1-3 (or click below) to "
                "switch Starbase 3D CAD, HP-UX VUE / MAX-1 GlancePlus, and the PA-RISC 1.1 Register Lab."
            ),
            "runLabel": "Boot HP 9000 Gecko PA-RISC",
            "pulseLabel": "Cycle CAD Style / Chime (Space)",
            "modelButtons": ["Starbase 3D CAD", "HP-UX VUE & MAX-1", "PA-RISC 1.1 Regs"],
            "modelTags": ["HP 9000 GECKO (STARBASE CAD)", "HP 9000 GECKO (HP-UX VUE)", "HP PA-RISC 1.1 (REGS)"],
            "credit": "JANUS-AOT Clean-Room Implementation (1994 HP 9000 Model 712 PA-RISC 1.1)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "HP 9000 GECKO (PA-RISC 1.1)",
            "gpuTag": "Starbase CAD + PA-7100LC MAX-1",
            "audioTag": "HP-UX AudioServer 44.1 kHz",
            "defaultInput": "PARISC_712",
            "inputLabel": "Arrows/WASD tilt CAD rotor, Space cycles CAD style, keys 1-3 switch Starbase / VUE / PA-RISC Regs",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 3. 1995 IBM RS/6000 40P PReP / WINDOWS NT 4.0 POWERPC LE (ppc_le ELF32)
# =============================================================================

PPC_LE_PREP_C = r'''
#include <stdint.h>

#define PPC_SHM_BASE 0x40000000u
#define PPC_FB_W     188
#define PPC_FB_H     118
#define PPC_MAX_Q    120

typedef struct {
    int32_t frame;
    int32_t mode;
    int32_t yaw;
    int32_t pitch;
    int32_t mat_id;
    int32_t burst;
    int32_t prev_spc;
    int32_t man_pitch;
    int32_t quad_cnt;
    uint32_t le_word;
    uint32_t be_swizzled;
    int32_t hal_load;
    int32_t note_idx;
} ppc_state_t;

typedef struct {
    int16_t x0, y0, x1, y1, x2, y2, x3, y3;
    int16_t zavg;
    uint16_t lum;
    uint16_t spec;
    uint16_t kind;
} ppc_quad_t;

static volatile ppc_state_t *const G_ST = (volatile ppc_state_t *)(uintptr_t)PPC_SHM_BASE;
static volatile ppc_quad_t  *const G_QD = (volatile ppc_quad_t *)(uintptr_t)(PPC_SHM_BASE + 0x100u);

static const int16_t SIN64[64] = {
       0,   25,   50,   75,  100,  125,  150,  175,
     200,  224,  249,  273,  297,  321,  345,  368,
     392,  415,  438,  460,  482,  504,  526,  547,
     568,  589,  609,  629,  648,  667,  686,  704,
     722,  739,  756,  772,  788,  803,  818,  832,
     846,  859,  872,  884,  896,  907,  918,  928,
     937,  946,  954,  962,  969,  976,  982,  988,
     993,  998, 1002, 1005, 1008, 1011, 1013, 1015
};

static int32_t qsin(int32_t a) {
    uint32_t u = (uint32_t)a & 255u;
    if (u < 64u) return (int32_t)SIN64[u];
    if (u == 64u) return 1024;
    if (u < 128u) return (int32_t)SIN64[128u - u];
    if (u < 192u) return -(int32_t)SIN64[u - 128u];
    if (u == 192u) return -1024;
    return -(int32_t)SIN64[256u - u];
}
static int32_t qcos(int32_t a) { return qsin(a + 64); }

static uint32_t bswap32_le(uint32_t v) {
    return ((v & 0xFFu) << 24) | ((v & 0xFF00u) << 8) | ((v >> 8) & 0xFF00u) | ((v >> 24) & 0xFFu);
}

static void proj(int32_t x, int32_t y, int32_t z, int32_t cy, int32_t sy, int32_t cp, int32_t sp,
                 int32_t *ox, int32_t *oy, int32_t *oz) {
    int32_t x1 = (x * cy + z * sy) >> 10;
    int32_t z1 = (-x * sy + z * cy) >> 10;
    int32_t y2 = (y * cp - z1 * sp) >> 10;
    int32_t z2 = (y * sp + z1 * cp) >> 10;
    int32_t d = z2 + 370;
    if (d < 120) d = 120;
    *ox = (PPC_FB_W / 2) + (x1 * 205) / d;
    *oy = (PPC_FB_H / 2) - (y2 * 205) / d;
    *oz = d;
}

__attribute__((noinline))
uint32_t ppc_prep_init(void) {
    G_ST->frame = 0; G_ST->mode = 0; G_ST->yaw = 20; G_ST->pitch = 18;
    G_ST->mat_id = 0; G_ST->burst = 0; G_ST->prev_spc = 0; G_ST->man_pitch = 0;
    G_ST->quad_cnt = 0; G_ST->le_word = 0x19956040u; G_ST->be_swizzled = bswap32_le(0x19956040u);
    G_ST->hal_load = 42; G_ST->note_idx = 0;
    return 1u;
}

__attribute__((noinline))
uint32_t ppc_prep_step(uint32_t input_mask) {
    int32_t f = G_ST->frame + 1;
    G_ST->frame = f;
    int32_t m = (int32_t)((input_mask >> 5) & 7u) % 3;
    G_ST->mode = m;

    int32_t spc = (input_mask & 16u) ? 1 : 0;
    int32_t burst = G_ST->burst;
    if (spc && !G_ST->prev_spc) {
        G_ST->mat_id = (G_ST->mat_id + 1) & 3;
        burst = 36;
    } else if (burst > 0) {
        burst--;
    }
    G_ST->prev_spc = spc;
    G_ST->burst = burst;

    int32_t yaw = G_ST->yaw;
    if (input_mask & 1u) yaw -= 4;
    else if (input_mask & 2u) yaw += 4;
    else yaw += (burst > 0) ? 5 : 2;
    yaw &= 255;
    G_ST->yaw = yaw;

    int32_t pitch = G_ST->pitch;
    int32_t mp = G_ST->man_pitch;
    if (input_mask & 4u) { pitch -= 3; mp = 180; }
    else if (input_mask & 8u) { pitch += 3; mp = 180; }
    else if (mp > 0) { mp--; }
    else {
        int32_t tgt = 18 + (qsin(f * 2) >> 6);
        if (pitch < tgt) pitch++;
        else if (pitch > tgt) pitch--;
    }
    if (pitch < -48) pitch = -48;
    if (pitch > 48) pitch = 48;
    G_ST->pitch = pitch;
    G_ST->man_pitch = mp;

    /* Real PowerPC LE 10x7 parametric torus (70 quads) */
    int32_t cy = qcos(yaw), sy = qsin(yaw), cp = qcos(pitch), sp = qsin(pitch);
    int32_t qc = 0;
    for (int32_t i = 0; i < 10; i++) {
        int32_t u0 = (i * 256) / 10, u1 = ((i + 1) * 256) / 10;
        int32_t cu0 = qcos(u0), su0 = qsin(u0), cu1 = qcos(u1), su1 = qsin(u1);
        for (int32_t j = 0; j < 7; j++) {
            int32_t v0 = (j * 256) / 7, v1 = ((j + 1) * 256) / 7;
            int32_t cv0 = qcos(v0), sv0 = qsin(v0), cv1 = qcos(v1), sv1 = qsin(v1);
            int32_t rr0 = 78 + ((32 * cv0) >> 10), rr1 = 78 + ((32 * cv1) >> 10);
            int32_t y0 = (32 * sv0) >> 10, y1 = (32 * sv1) >> 10;
            int32_t px0, py0, pz0, px1, py1, pz1, px2, py2, pz2, px3, py3, pz3;
            proj((rr0 * cu0) >> 10, y0, (rr0 * su0) >> 10, cy, sy, cp, sp, &px0, &py0, &pz0);
            proj((rr0 * cu1) >> 10, y0, (rr0 * su1) >> 10, cy, sy, cp, sp, &px1, &py1, &pz1);
            proj((rr1 * cu1) >> 10, y1, (rr1 * su1) >> 10, cy, sy, cp, sp, &px2, &py2, &pz2);
            proj((rr1 * cu0) >> 10, y1, (rr1 * su0) >> 10, cy, sy, cp, sp, &px3, &py3, &pz3);
            int32_t cr = (px1 - px0) * (py2 - py0) - (py1 - py0) * (px2 - px0);
            if (cr <= 0) continue;
            int32_t um = (u0 + u1) >> 1, vm = (v0 + v1) >> 1;
            int32_t cvm = qcos(vm), svm = qsin(vm);
            int32_t nx0 = (cvm * qcos(um)) >> 10, ny0 = svm, nz0 = (cvm * qsin(um)) >> 10;
            int32_t nx1 = (nx0 * cy + nz0 * sy) >> 10;
            int32_t nz1 = (-nx0 * sy + nz0 * cy) >> 10;
            int32_t ny2 = (ny0 * cp - nz1 * sp) >> 10;
            int32_t nz2 = (ny0 * sp + nz1 * cp) >> 10;
            int32_t dot = (-460 * nx1 + 738 * ny2 - 532 * nz2) >> 10;
            if (dot < 0) dot = -dot >> 2;
            int32_t lum = 52 + ((dot * 200) >> 10);
            if (lum > 255) lum = 255;
            int32_t spec = (dot > 620) ? (((dot - 620) * (dot - 620)) >> 10) : 0;
            if (spec > 255) spec = 255;
            if (qc < PPC_MAX_Q) {
                G_QD[qc].x0 = (int16_t)px0; G_QD[qc].y0 = (int16_t)py0;
                G_QD[qc].x1 = (int16_t)px1; G_QD[qc].y1 = (int16_t)py1;
                G_QD[qc].x2 = (int16_t)px2; G_QD[qc].y2 = (int16_t)py2;
                G_QD[qc].x3 = (int16_t)px3; G_QD[qc].y3 = (int16_t)py3;
                G_QD[qc].zavg = (int16_t)((pz0 + pz1 + pz2 + pz3) >> 2);
                G_QD[qc].lum = (uint16_t)lum;
                G_QD[qc].spec = (uint16_t)spec;
                G_QD[qc].kind = 0u;
                qc++;
            }
        }
    }
    for (int32_t i = 1; i < qc; i++) {
        ppc_quad_t k = G_QD[i];
        int32_t j = i - 1;
        while (j >= 0 && G_QD[j].zavg < k.zavg) { G_QD[j + 1] = G_QD[j]; j--; }
        G_QD[j + 1] = k;
    }
    G_ST->quad_cnt = qc;

    /* Live PReP Little-Endian vs Big-Endian bus word */
    uint32_t w = 0x19950000u | (((uint32_t)f * 13u + (uint32_t)yaw) & 0xFFFFu);
    G_ST->le_word = w;
    G_ST->be_swizzled = bswap32_le(w);
    G_ST->hal_load = 34 + (((f * 5 + burst * 2) & 63));
    G_ST->note_idx = (f >> 5) & 7;
    return (uint32_t)qc;
}
'''


def _compile_ppc_le_elf(td: Path) -> Tuple[Path, int, int]:
    clang, lld = _find_llvm_tools()
    c_path = td / "ppc_le_prep.c"
    o_path = td / "ppc_le_prep.o"
    elf_path = td / "ppc_le_prep.elf"
    c_path.write_text(PPC_LE_PREP_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=powerpcle-unknown-linux-gnu", "-m32", "-mcpu=604",
            "-msoft-float", "-O2", "-fno-pic", "-ffreestanding",
            "-fno-jump-tables", "-fno-builtin",
            "-c", str(c_path), "-o", str(o_path),
        ],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        [
            lld, "-n", "--image-base=0x10000", "-Ttext=0x10000",
            "-e", "ppc_prep_step", "--export-dynamic",
            str(o_path), "-o", str(elf_path),
        ],
        check=True, capture_output=True, text=True,
    )
    nm = shutil.which("llvm-nm") or "/opt/homebrew/opt/llvm/bin/llvm-nm"
    out = subprocess.run([nm, str(elf_path)], capture_output=True, text=True, check=True).stdout
    syms = {}
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 3:
            try:
                syms[parts[2]] = int(parts[0], 16)
            except ValueError:
                pass
    return elf_path, syms["ppc_prep_init"], syms["ppc_prep_step"]


def build_ppc_le_prep_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build 1995 IBM RS/6000 40P PReP / Windows NT 4.0 PowerPC LE zero-import WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="p75_ppcle_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        elf_path, init_va, step_va = _compile_ppc_le_elf(td)
        obj_sha = hashlib.sha256(elf_path.read_bytes()).hexdigest()
        drv = load_driver(elf_path)
        assert drv.arch == "ppc_le", f"Expected ppc_le ELF32, got {drv.arch}"
        res = lift_ppc_driver(drv, prefix="ppcl75", strict=True, extra_roots=[init_va, step_va])
        assert len(res.unsupported) == 0, f"PPC LE lift unsupported: {res.unsupported}"
        lifted = _adapt_ppc_le_for_wasm(res.c_source, "ppcl75", res.discovered_vas)

        host_c = f'''
static uint8_t g_ppc_img[PPCL75_IMAGE_SIZE];
static uint8_t g_ppc_shm[0x3000];
static uint8_t g_ppc_stk[0x2000];
static janus_bus_t g_bus;
static janus_ppc_cpu_t g_cpu;
static float g_ph[3];
static float g_fcur[2];
static float g_chime;

typedef struct {{
    int32_t frame, mode, yaw, pitch, mat_id, burst, prev_spc, man_pitch, quad_cnt;
    uint32_t le_word, be_swizzled;
    int32_t hal_load, note_idx;
}} ppc_host_st_t;

typedef struct {{
    int16_t x0, y0, x1, y1, x2, y2, x3, y3, zavg;
    uint16_t lum, spec, kind;
}} ppc_host_q_t;

static void ppc_tri(int32_t x0, int32_t y0, int32_t x1, int32_t y1, int32_t x2, int32_t y2,
                    int32_t cx0, int32_t cy0, int32_t cx1, int32_t cy1, uint8_t r, uint8_t g, uint8_t b) {{
    int32_t minx = x0; if (x1 < minx) minx = x1; if (x2 < minx) minx = x2;
    int32_t maxx = x0; if (x1 > maxx) maxx = x1; if (x2 > maxx) maxx = x2;
    int32_t miny = y0; if (y1 < miny) miny = y1; if (y2 < miny) miny = y2;
    int32_t maxy = y0; if (y1 > maxy) maxy = y1; if (y2 > maxy) maxy = y2;
    if (minx < cx0) minx = cx0; if (maxx > cx1) maxx = cx1;
    if (miny < cy0) miny = cy0; if (maxy > cy1) maxy = cy1;
    int32_t area = (x1 - x0) * (y2 - y0) - (y1 - y0) * (x2 - x0);
    if (area == 0) return;
    for (int32_t py = miny; py <= maxy; py++)
        for (int32_t px = minx; px <= maxx; px++) {{
            int32_t w0 = (x1 - x0) * (py - y0) - (y1 - y0) * (px - x0);
            int32_t w1 = (x2 - x1) * (py - y1) - (y2 - y1) * (px - x1);
            int32_t w2 = (x0 - x2) * (py - y2) - (y0 - y2) * (px - x2);
            if ((area > 0 && w0 >= 0 && w1 >= 0 && w2 >= 0) || (area < 0 && w0 <= 0 && w1 <= 0 && w2 <= 0))
                fb_px(px, py, r, g, b);
        }}
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_faults = 0u; g_traps = 0u; g_gpu_packets = 0u;
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_ppc_shm, 0, sizeof(g_ppc_shm));
    memset(g_ppc_stk, 0, sizeof(g_ppc_stk));
    memcpy(g_ppc_img, ppcl75_image_bytes, PPCL75_IMAGE_SIZE);
    janus_bus_map(&g_bus, PPCL75_IMAGE_BASE, PPCL75_IMAGE_SIZE, g_ppc_img, JANUS_MEM_RO);
    janus_bus_map(&g_bus, 0x40000000u, sizeof(g_ppc_shm), g_ppc_shm, JANUS_MEM_RAM);
    janus_bus_map(&g_bus, 0x50000000u, sizeof(g_ppc_stk), g_ppc_stk, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    g_cpu.gpr[1] = 0x50001E00u;
    ppcl75_call(&g_cpu, 0x{init_va:08x}u);
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    g_fcur[0] = 261.63f; g_fcur[1] = 392.00f; g_chime = 0.0f;
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_cpu.gpr[1] = 0x50001E00u;
    g_cpu.gpr[3] = input_mask;
    ppcl75_call(&g_cpu, 0x{step_va:08x}u);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    const ppc_host_st_t *st = (const ppc_host_st_t *)(const void *)g_ppc_shm;
    const ppc_host_q_t *qds = (const ppc_host_q_t *)(const void *)(g_ppc_shm + 0x100u);
    uint32_t mode = (uint32_t)st->mode % 3u;
    uint32_t mat  = (uint32_t)st->mat_id & 3u;
    int32_t  qc   = st->quad_cnt; if (qc > 120) qc = 120;

    /* 1995 IBM RS/6000 40P PReP / Windows NT 4.0 PowerPC LE Chassis */
    hw_vgrad(0, 0, 320, 180, 26, 34, 48, 14, 20, 30);
    fb_rect(0, 0, 320, 14, 18, 28, 46);
    fb_rect(0, 14, 320, 1, 56, 138, 224);
    hw_text_sh(8, 3, "IBM RS/6000 40P PREP (PPC 604 LE / NT4)", 218, 236, 255, 1);
    fb_text(266, 3, "PPC32 LE", 112, 202, 255, 1);

    hw_rrect_shaded(6, 17, 200, 158, 5, 188, 192, 196, 146, 150, 156, 84, 90, 102);
    fb_rect(10, 21, 192, 126, 18, 28, 38);
    fb_rect_outline(10, 21, 192, 126, 62, 118, 184);

    int32_t vx = 12, vy = 23, vw = 188, vh = 122;
    if (mode == 0u) {{
        /* Mode 0: NT 4.0 PowerPC OpenGL 3D Torus inside Classic Teal Desktop */
        fb_rect(vx, vy, vw, vh, 0, 104, 108);
        fb_rect(vx + 4, vy + 4, vw - 8, 11, 12, 42, 128);
        fb_text(vx + 8, vy + 6, "NT 4.0 PPC OPENGL 3D", 244, 248, 255, 1);
        fb_rect(vx + 4, vy + 15, vw - 8, vh - 19, 14, 20, 34);
        fb_rect_outline(vx + 4, vy + 15, vw - 8, vh - 19, 176, 182, 192);
        static const uint8_t MP[4][3] = {{
            {{78, 178, 255}}, {{255, 196, 82}}, {{92, 238, 168}}, {{236, 122, 188}}
        }};
        for (int32_t i = 0; i < qc; i++) {{
            int32_t x0 = vx + qds[i].x0, y0 = vy + 6 + qds[i].y0;
            int32_t x1 = vx + qds[i].x1, y1 = vy + 6 + qds[i].y1;
            int32_t x2 = vx + qds[i].x2, y2 = vy + 6 + qds[i].y2;
            int32_t x3 = vx + qds[i].x3, y3 = vy + 6 + qds[i].y3;
            uint32_t lum = qds[i].lum, spc = qds[i].spec;
            uint8_t r = fb_clamp8((int32_t)((MP[mat][0] * lum) >> 8) + (int32_t)((spc * 200u) >> 8));
            uint8_t g = fb_clamp8((int32_t)((MP[mat][1] * lum) >> 8) + (int32_t)((spc * 200u) >> 8));
            uint8_t b = fb_clamp8((int32_t)((MP[mat][2] * lum) >> 8) + (int32_t)((spc * 200u) >> 8));
            ppc_tri(x0, y0, x1, y1, x2, y2, vx + 5, vy + 16, vx + vw - 6, vy + vh - 5, r, g, b);
            ppc_tri(x0, y0, x2, y2, x3, y3, vx + 5, vy + 16, vx + vw - 6, vy + vh - 5, r, g, b);
        }}
        fb_text(vx + 8, vy + 111, "LLVM PPC32-LE LIVE", 136, 238, 192, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: PReP HAL & Little-Endian vs Big-Endian Bus Swizzle (lwbrx/stwbrx) */
        hw_vgrad(vx, vy, vw, vh, 14, 24, 40, 20, 32, 52);
        fb_text(vx + 6, vy + 5, "PREP HAL LE <-> BE BUS", 146, 214, 255, 1);
        fb_rect(vx + 6, vy + 18, vw - 12, 34, 18, 28, 44);
        fb_rect_outline(vx + 6, vy + 18, vw - 12, 34, 72, 152, 224);
        fb_text(vx + 10, vy + 22, "PPC-LE WORD: $", 172, 206, 236, 1);
        hw_hex4(vx + 96, vy + 22, st->le_word >> 16, 118, 244, 255);
        hw_hex4(vx + 124, vy + 22, st->le_word & 0xFFFFu, 255, 216, 112);
        for (int b = 0; b < 4; b++) {{
            uint8_t bv = (uint8_t)((st->le_word >> (b * 8)) & 0xFFu);
            fb_rect(vx + 12 + b * 42, vy + 34, 34, 13, 30, 58, 96);
            hw_hex2(vx + 22 + b * 42, vy + 37, bv, 232, 244, 255);
        }}
        fb_rect(vx + 6, vy + 58, vw - 12, 34, 26, 24, 44);
        fb_rect_outline(vx + 6, vy + 58, vw - 12, 34, 172, 112, 224);
        fb_text(vx + 10, vy + 62, "LWBRX BE-SW: $", 212, 188, 244, 1);
        hw_hex4(vx + 96, vy + 62, st->be_swizzled >> 16, 255, 216, 112);
        hw_hex4(vx + 124, vy + 62, st->be_swizzled & 0xFFFFu, 118, 244, 255);
        for (int b = 0; b < 4; b++) {{
            uint8_t bv = (uint8_t)((st->be_swizzled >> (b * 8)) & 0xFFu);
            fb_rect(vx + 12 + b * 42, vy + 74, 34, 13, 62, 38, 96);
            hw_hex2(vx + 22 + b * 42, vy + 77, bv, 246, 232, 255);
        }}
        fb_text(vx + 8, vy + 99, "PCI DMA LOAD:", 172, 206, 236, 1);
        fb_rect(vx + 92, vy + 100, 84, 8, 22, 34, 52);
        fb_rect(vx + 93, vy + 101, (st->hal_load * 82) / 100, 6, 86, 236, 178);
    }} else {{
        /* Mode 2: PowerPC 32-Bit LE Register File & CR/LR/CTR Lab */
        hw_vgrad(vx, vy, vw, vh, 14, 20, 34, 18, 26, 44);
        fb_text(vx + 6, vy + 5, "POWERPC 32-BIT LE REGS", 142, 212, 255, 1);
        static const char *RN[8] = {{"R1 ","R3 ","R4 ","R9 ","R10","LR ","CTR","CR "}};
        uint32_t RV[8] = {{g_cpu.gpr[1], g_cpu.gpr[3], g_cpu.gpr[4], g_cpu.gpr[9],
                           g_cpu.gpr[10], g_cpu.lr, g_cpu.ctr, g_cpu.cr}};
        for (int i = 0; i < 8; i++) {{
            int32_t ry = vy + 18 + i * 12;
            fb_text(vx + 6, ry, RN[i], 132, 204, 248, 1);
            hw_hex4(vx + 32, ry, RV[i] >> 16, 236, 242, 252);
            hw_hex4(vx + 60, ry, RV[i] & 0xFFFFu, 118, 244, 212);
            fb_rect(vx + 96, ry + 1, 4 + (int32_t)((RV[i] ^ (RV[i] >> 12)) & 75u), 5, 56, 138, 224);
        }}
    }}

    /* Lower IBM RS/6000 40P Front Bezel: 8-bar Cobalt Stripe Emblem + Floppy + LEDs */
    fb_rect(10, 150, 192, 21, 162, 166, 174);
    fb_rect_outline(10, 150, 192, 21, 86, 92, 104);
    for (int s = 0; s < 7; s++) fb_rect(15, 153 + s * 2, 20, 1, 32, 92, 186);
    fb_text(40, 158, "RS/6000 PREP", 34, 48, 76, 1);
    fb_rect(118, 158, 44, 4, 28, 30, 38);
    p74_led(174, 160, 2, 74, 248, 136, 1);
    p74_led(188, 160, 2, 255, 196, 68, (g_frame_num & 7u) < 3u ? 1 : 0);

    /* Right Telemetry Panel */
    hw_brushed_panel(212, 17, 104, 158, 18, 24, 38, 62, 136, 218);
    hw_text_sh(217, 22, "POWERPC LE", 142, 212, 255, 1);
    fb_rect(216, 31, 96, 1, 62, 136, 218);
    fb_text(217, 35, "PPC604 ELF32", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "QUADS:", 164, 184, 212, 1); fb_num(259, 68, qc, 255, 224, 112, 1);
    fb_text(217, 80, "YAW:", 164, 184, 212, 1);   fb_num(247, 80, st->yaw, 124, 242, 255, 1);
    fb_text(217, 92, "PITCH:", 164, 184, 212, 1); fb_num(259, 92, st->pitch, 124, 242, 255, 1);
    fb_text(217, 104, "CR:$", 164, 184, 212, 1);  hw_hex4(243, 104, g_cpu.cr >> 16, 224, 232, 248);
    fb_text(217, 116, "HAL:", 164, 184, 212, 1);  fb_num(247, 116, st->hal_load, 130, 245, 175, 1);
    fb_text(217, 132, "ARROWS: ORBIT", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: SHADER", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: PPC MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 NT4/IBM ROM", 128, 238, 184, 1);

    /* Warm 1995 Workstation Stereo Synth */
    static const float ARP[8][2] = {{
        {{261.63f, 392.00f}}, {{293.66f, 440.00f}}, {{329.63f, 523.25f}}, {{392.00f, 587.33f}},
        {{349.23f, 523.25f}}, {{329.63f, 493.88f}}, {{293.66f, 440.00f}}, {{261.63f, 392.00f}}
    }};
    uint32_t ni = (uint32_t)st->note_idx & 7u;
    float f0 = ARP[ni][0] * (mode == 2u ? 1.122f : 1.0f);
    float f1 = ARP[ni][1] * (mode == 1u ? 0.75f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur[0] += (f0 - g_fcur[0]) * 0.0028f;
        g_fcur[1] += (f1 - g_fcur[1]) * 0.0028f;
        if (st->burst >= 24) {{ g_chime += 0.008f; if (g_chime > 1.0f) g_chime = 1.0f; }}
        else g_chime *= 0.99982f;
        g_ph[0] += g_fcur[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += g_fcur[1] / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += (g_fcur[1] * 1.5f) / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float v0 = fb_sinf(g_ph[0] * 6.2831853f) * 0.072f;
        float v1 = fb_sinf(g_ph[1] * 6.2831853f) * 0.056f;
        float ch = fb_sinf(g_ph[2] * 6.2831853f) * (0.048f * g_chime);
        dsp_write_sample(i, v0 + v1 * 0.88f + ch, v0 * 0.88f + v1 + ch * 0.85f, 0.28f, 0.32f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n"
            + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C
            + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        sz, gz_sz, sha = _compile_wasm(full_c, Path(out_wasm), td, "p75_ppcle")
        return {
            "key": "ppc_le_prep_rs6000_nt4",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "clean_room",
            "upstreamLabel": f"Clean-room PowerPC 32-bit LE ELF32 ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "1995 IBM RS/6000 40P PReP / Windows NT 4.0 (32-Bit Little-Endian PowerPC 604)",
            "desc": (
                f"Bare-metal clean-room 32-bit little-endian PowerPC 604 ELF32 compiled with LLVM clang "
                f"({res.insn_count} PPC32 LE instructions, {res.block_count} basic blocks, 0 unsupported, "
                f"zero Windows NT/IBM PReP firmware) lifted strictly via lift_ppc_driver with O(1) LUT "
                f"trampoline dispatch into zero-import WebAssembly."
            ),
            "history": (
                "Unlike Big-Endian PowerPC Macs and AIX servers, the 1995 IBM RS/6000 40P, Motorola "
                "PowerStack, and Windows NT 3.51/4.0 PowerPC workstations ran the PowerPC 601/604 in "
                "bi-endian Little-Endian mode under the PowerPC Reference Platform (PReP) specification, "
                "relying on hardware byte-swizzling instructions (lwbrx/stwbrx) for PCI compatibility."
            ),
            "instructions": (
                "Use Arrow keys or WASD to rotate the 3D OpenGL torus, press Space to cycle shading "
                "materials with a workstation chime, or press keys 1-3 (or click below) to switch NT 4.0 "
                "OpenGL 3D, PReP HAL LE/BE Byte-Swizzle Inspector, and the PowerPC 32-Bit LE Register Lab."
            ),
            "runLabel": "Boot PowerPC LE PReP Workstation",
            "pulseLabel": "Cycle Shader / Chime (Space)",
            "modelButtons": ["NT 4.0 OpenGL 3D", "PReP LE/BE Swizzle", "PPC32 LE Registers"],
            "modelTags": ["IBM RS/6000 PREP (NT4 3D)", "IBM RS/6000 PREP (LE/BE BUS)", "POWERPC 604 LE (REGS)"],
            "credit": "JANUS-AOT Clean-Room Implementation (1995 IBM RS/6000 PReP / NT 4.0 PowerPC LE)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "IBM PREP (POWERPC 32B LE)",
            "gpuTag": "PPC604 LE ELF32 + OpenGL 3D",
            "audioTag": "NT4 Workstation DAC 44.1 kHz",
            "defaultInput": "PPC_LE",
            "inputLabel": "Arrows/WASD rotate 3D torus, Space cycles shader, keys 1-3 switch NT4 3D / LE-BE Swizzle / PPC Regs",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 4. 1998 SUN ULTRA 60 CREATOR3D (64-BIT BIG-ENDIAN ULTRASPARC V9 sparc64)
# =============================================================================

SPARC64_ULTRA60_C = r'''
#include <stdint.h>

#define U60_SHM_BASE 0x40000000ull
#define U60_FB_W     188
#define U60_FB_H     118
#define U60_PTS      48

typedef struct {
    int64_t frame;
    int64_t mode;
    int64_t yaw;
    int64_t pitch;
    int64_t pal_id;
    int64_t burst;
    int64_t prev_spc;
    int64_t man_pitch;
    uint64_t vis_pack64;   /* 4x16-bit UltraSPARC VIS packed pixel accumulator */
    int64_t win_depth;
    int64_t cde_cpu;
    int64_t note_idx;
} u60_state_t;

typedef struct {
    int16_t sx, sy, sz, rad;
    uint16_t lum, hue;
} u60_orb_t;

static volatile u60_state_t *const G_ST = (volatile u60_state_t *)(uintptr_t)U60_SHM_BASE;
static volatile u60_orb_t   *const G_OR = (volatile u60_orb_t *)(uintptr_t)(U60_SHM_BASE + 0x100ull);

static const int16_t SIN64[64] = {
       0,   25,   50,   75,  100,  125,  150,  175,
     200,  224,  249,  273,  297,  321,  345,  368,
     392,  415,  438,  460,  482,  504,  526,  547,
     568,  589,  609,  629,  648,  667,  686,  704,
     722,  739,  756,  772,  788,  803,  818,  832,
     846,  859,  872,  884,  896,  907,  918,  928,
     937,  946,  954,  962,  969,  976,  982,  988,
     993,  998, 1002, 1005, 1008, 1011, 1013, 1015
};

static int64_t qsin64(int64_t a) {
    uint64_t u = (uint64_t)a & 255ull;
    if (u < 64ull) return (int64_t)SIN64[u];
    if (u == 64ull) return 1024;
    if (u < 128ull) return (int64_t)SIN64[128ull - u];
    if (u < 192ull) return -(int64_t)SIN64[u - 128ull];
    if (u == 192ull) return -1024;
    return -(int64_t)SIN64[256ull - u];
}
static int64_t qcos64(int64_t a) { return qsin64(a + 64); }

/* Recursive SPARC V9 SAVE/RESTORE window exercise (genuine 64-bit register windows!) */
__attribute__((noinline))
static uint64_t u60_vis_blend_rec(int64_t depth, uint64_t acc, uint64_t seed) {
    uint64_t mix = (acc ^ (seed << 3)) + 0x0013002500370049ull;
    if (depth <= 1) return mix;
    return u60_vis_blend_rec(depth - 1, mix, seed + 0x101010101ull);
}

__attribute__((noinline))
uint64_t u60_init(void) {
    G_ST->frame = 0; G_ST->mode = 0; G_ST->yaw = 16; G_ST->pitch = 18;
    G_ST->pal_id = 0; G_ST->burst = 0; G_ST->prev_spc = 0; G_ST->man_pitch = 0;
    G_ST->vis_pack64 = 0x1998006000400020ull; G_ST->win_depth = 5;
    G_ST->cde_cpu = 46; G_ST->note_idx = 0;
    return 1ull;
}

__attribute__((noinline))
uint64_t u60_step(uint64_t input_mask) {
    int64_t f = G_ST->frame + 1;
    G_ST->frame = f;
    int64_t m = (int64_t)((input_mask >> 5) & 7ull) % 3;
    G_ST->mode = m;

    int64_t spc = (input_mask & 16ull) ? 1 : 0;
    int64_t burst = G_ST->burst;
    if (spc && !G_ST->prev_spc) {
        G_ST->pal_id = (G_ST->pal_id + 1) & 3;
        burst = 36;
    } else if (burst > 0) {
        burst--;
    }
    G_ST->prev_spc = spc;
    G_ST->burst = burst;

    int64_t yaw = G_ST->yaw;
    if (input_mask & 1ull) yaw -= 4;
    else if (input_mask & 2ull) yaw += 4;
    else yaw += (burst > 0) ? 5 : 2;
    yaw &= 255;
    G_ST->yaw = yaw;

    int64_t pitch = G_ST->pitch;
    int64_t mp = G_ST->man_pitch;
    if (input_mask & 4ull) { pitch -= 3; mp = 180; }
    else if (input_mask & 8ull) { pitch += 3; mp = 180; }
    else if (mp > 0) { mp--; }
    else {
        int64_t tgt = 18 + (qsin64(f * 2) >> 6);
        if (pitch < tgt) pitch++;
        else if (pitch > tgt) pitch--;
    }
    if (pitch < -48) pitch = -48;
    if (pitch > 48) pitch = 48;
    G_ST->pitch = pitch;
    G_ST->man_pitch = mp;

    /* 48-orb 3D Creator3D Trefoil Knot computed in 64-bit SPARC V9 */
    int64_t cy = qcos64(yaw), sy = qsin64(yaw), cp = qcos64(pitch), sp = qsin64(pitch);
    for (int64_t i = 0; i < U60_PTS; i++) {
        int64_t t = (i * 256) / U60_PTS;
        int64_t x = (qsin64(t) + 2 * qsin64(t * 2)) * 22 >> 10;
        int64_t y = (qcos64(t) - 2 * qcos64(t * 2)) * 22 >> 10;
        int64_t z = (-qsin64(t * 3)) * 30 >> 10;
        int64_t x1 = (x * cy + z * sy) >> 10;
        int64_t z1 = (-x * sy + z * cy) >> 10;
        int64_t y2 = (y * cp - z1 * sp) >> 10;
        int64_t z2 = (y * sp + z1 * cp) >> 10;
        int64_t d = z2 + 240;
        if (d < 90) d = 90;
        int64_t sx = (U60_FB_W / 2) + (x1 * 185) / d;
        int64_t sy2 = (U60_FB_H / 2) - (y2 * 185) / d;
        int64_t rad = 5 + ((280 - d) >> 5);
        if (rad < 3) rad = 3;
        if (rad > 10) rad = 10;
        int64_t lum = 255 - ((d - 140) * 9 >> 3);
        if (lum < 70) lum = 70;
        if (lum > 255) lum = 255;
        G_OR[i].sx = (int16_t)sx; G_OR[i].sy = (int16_t)sy2;
        G_OR[i].sz = (int16_t)d;  G_OR[i].rad = (int16_t)rad;
        G_OR[i].lum = (uint16_t)lum;
        G_OR[i].hue = (uint16_t)((i * 5 + (int64_t)G_ST->pal_id * 64) & 255);
    }
    /* Back-to-front painter sort */
    for (int64_t i = 1; i < U60_PTS; i++) {
        u60_orb_t k = G_OR[i];
        int64_t j = i - 1;
        while (j >= 0 && G_OR[j].sz < k.sz) { G_OR[j + 1] = G_OR[j]; j--; }
        G_OR[j + 1] = k;
    }

    int64_t depth = 3 + ((f >> 4) & 3);
    G_ST->win_depth = depth;
    G_ST->vis_pack64 = u60_vis_blend_rec(depth, G_ST->vis_pack64, (uint64_t)(f * 17 + yaw));
    G_ST->cde_cpu = 36 + (((f * 3 + burst * 2) & 63));
    G_ST->note_idx = (f >> 5) & 7;
    return G_ST->vis_pack64;
}
'''


def _compile_sparc64_elf(td: Path) -> Tuple[Path, int, int]:
    clang, lld = _find_llvm_tools()
    c_path = td / "sun_ultra60.c"
    o_path = td / "sun_ultra60.o"
    elf_path = td / "sun_ultra60.elf"
    c_path.write_text(SPARC64_ULTRA60_C, encoding="utf-8")
    subprocess.run(
        [
            clang, "--target=sparcv9-unknown-elf", "-mcpu=ultrasparc",
            "-msoft-float", "-O2", "-fno-pic", "-ffreestanding",
            "-fno-jump-tables", "-fno-builtin",
            "-c", str(c_path), "-o", str(o_path),
        ],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        [
            lld, "-n", "-m", "elf64_sparc", "--image-base=0x100000", "-Ttext=0x100000",
            "-e", "u60_step", "--export-dynamic",
            str(o_path), "-o", str(elf_path),
        ],
        check=True, capture_output=True, text=True,
    )
    nm = shutil.which("llvm-nm") or "/opt/homebrew/opt/llvm/bin/llvm-nm"
    out = subprocess.run([nm, str(elf_path)], capture_output=True, text=True, check=True).stdout
    syms = {}
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 3:
            try:
                syms[parts[2]] = int(parts[0], 16)
            except ValueError:
                pass
    return elf_path, syms["u60_init"], syms["u60_step"]


def build_sun_ultra60_sparc64_wasm(out_wasm: str | Path, work_dir: Optional[str | Path] = None) -> dict:
    """Build 1998 Sun Ultra 60 UltraSPARC V9 64-Bit Creator3D zero-import WASM."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="p75_sparc64_") if work_dir is None else None
    td = Path(tmp_ctx.name) if tmp_ctx is not None else Path(work_dir)
    td.mkdir(parents=True, exist_ok=True)
    try:
        elf_path, init_va, step_va = _compile_sparc64_elf(td)
        obj_sha = hashlib.sha256(elf_path.read_bytes()).hexdigest()
        drv = load_driver(elf_path)
        assert drv.arch == "sparc64", f"Expected sparc64 ELF64, got {drv.arch}"
        res = lift_sparc_driver(drv, prefix="u60p75", strict=True, extra_roots=[init_va, step_va])
        assert len(res.unsupported) == 0, f"SPARC64 lift unsupported: {res.unsupported}"
        lifted = _adapt_sparc64_for_wasm(res.c_source, "u60p75", res.discovered_vas)

        host_c = f'''
static uint8_t g_u60_img[U60P75_IMAGE_SIZE];
static uint8_t g_u60_shm[0x2000];
static uint8_t g_u60_stk[0x4000];
static janus_sparc_bus_t g_bus;
static janus_sparc_cpu_t g_cpu;
static float g_ph[3];
static float g_fcur[2];
static float g_chime;
static uint32_t g_cde_hist[28];

static uint64_t u60_rd64(uint32_t off) {{
    uint64_t v = 0ull;
    for (uint32_t i = 0u; i < 8u; i++) v = (v << 8) | (uint64_t)g_u60_shm[off + i];
    return v;
}}
static int16_t u60_rd16(uint32_t off) {{
    return (int16_t)(((uint16_t)g_u60_shm[off] << 8) | (uint16_t)g_u60_shm[off + 1u]);
}}

__attribute__((export_name("janus_wasm_init")))
int32_t janus_wasm_init(void) {{
    g_frame_num = 0u; g_faults = 0u; g_traps = 0u; g_gpu_packets = 0u;
    memset(&g_bus, 0, sizeof(g_bus));
    memset(&g_cpu, 0, sizeof(g_cpu));
    memset(g_u60_shm, 0, sizeof(g_u60_shm));
    memset(g_u60_stk, 0, sizeof(g_u60_stk));
    memcpy(g_u60_img, u60p75_image_bytes, U60P75_IMAGE_SIZE);
    janus_sparc_bus_map(&g_bus, U60P75_IMAGE_BASE, U60P75_IMAGE_SIZE, g_u60_img, JANUS_MEM_RO);
    janus_sparc_bus_map(&g_bus, 0x40000000ull, sizeof(g_u60_shm), g_u60_shm, JANUS_MEM_RAM);
    janus_sparc_bus_map(&g_bus, 0x50000000ull, sizeof(g_u60_stk), g_u60_stk, JANUS_MEM_RAM);
    g_cpu.bus = &g_bus;
    g_cpu.is64 = 1;
    /* SPARC V9 64-bit stack bias (2047) */
    g_cpu.win[0][6] = 0x50003000ull - 2047ull;
    u60p75_win_hops = 0u;
    u60p75_call(&g_cpu, 0x{init_va:016x}ull);
    g_ph[0] = g_ph[1] = g_ph[2] = 0.0f;
    g_fcur[0] = 293.66f; g_fcur[1] = 440.00f; g_chime = 0.0f;
    for (uint32_t i = 0u; i < 28u; i++) g_cde_hist[i] = 42u + ((i * 7u) & 23u);
    return 1;
}}

__attribute__((export_name("janus_wasm_step_frame")))
uint32_t janus_wasm_step_frame(uint32_t input_mask) {{
    g_frame_num++;
    g_cpu.cwp = 0u;
    g_cpu.win[0][6] = 0x50003000ull - 2047ull;
    sparc_w(&g_cpu, 8, (uint64_t)input_mask);
    u60p75_call(&g_cpu, 0x{step_va:016x}ull);
    g_faults = g_bus.fault_count;
    g_traps = g_bus.trap_count;

    uint32_t mode   = (uint32_t)u60_rd64(0x08u) % 3u;
    int32_t  yaw    = (int32_t)u60_rd64(0x10u);
    int32_t  pitch  = (int32_t)(int64_t)u60_rd64(0x18u);
    uint32_t pal    = (uint32_t)u60_rd64(0x20u) & 3u;
    uint32_t burst  = (uint32_t)u60_rd64(0x28u);
    uint64_t vis64  = u60_rd64(0x40u);
    uint32_t wdepth = (uint32_t)u60_rd64(0x48u);
    uint32_t cde    = (uint32_t)u60_rd64(0x50u);
    uint32_t note_i = (uint32_t)u60_rd64(0x58u) & 7u;

    if ((g_frame_num & 3u) == 0u) {{
        for (uint32_t i = 0u; i < 27u; i++) g_cde_hist[i] = g_cde_hist[i + 1u];
        g_cde_hist[27] = cde;
    }}

    /* 1998 Sun Ultra 60 Midnight-Purple & Brushed-Platinum Workstation Chassis */
    hw_vgrad(0, 0, 320, 180, 26, 20, 44, 14, 12, 26);
    fb_rect(0, 0, 320, 14, 24, 18, 42);
    fb_rect(0, 14, 320, 1, 148, 108, 224);
    hw_text_sh(8, 3, "SUN ULTRA 60 CREATOR3D (ULTRASPARC V9)", 230, 214, 255, 1);
    fb_text(266, 3, "SPARC64", 182, 146, 255, 1);

    hw_rrect_shaded(6, 17, 200, 158, 5, 174, 176, 188, 126, 128, 144, 92, 76, 138);
    fb_rect(10, 21, 192, 126, 14, 12, 24);
    fb_rect_outline(10, 21, 192, 126, 122, 96, 184);

    int32_t vx = 12, vy = 23, vw = 188, vh = 122;
    if (mode == 0u) {{
        /* Mode 0: Creator3D FFB2+ 24-Bit 3D Trefoil Knot Specular Spheres */
        hw_vgrad(vx, vy, vw, vh, 12, 10, 28, 26, 16, 46);
        static const uint8_t UP[4][3] = {{
            {{164, 122, 255}}, {{76, 228, 246}}, {{255, 192, 88}}, {{104, 242, 176}}
        }};
        for (int i = 0; i < 48; i++) {{
            uint32_t bo = 0x100u + (uint32_t)i * 12u;
            int32_t ox = vx + (int32_t)u60_rd16(bo);
            int32_t oy = vy + 2 + (int32_t)u60_rd16(bo + 2u);
            int32_t rad = (int32_t)u60_rd16(bo + 6u);
            uint32_t lum = (uint32_t)(uint16_t)u60_rd16(bo + 8u);
            if (ox - rad < vx + 2 || ox + rad >= vx + vw - 2 || oy - rad < vy + 2 || oy + rad >= vy + vh - 2) continue;
            uint8_t r = fb_clamp8((int32_t)((UP[pal][0] * lum) >> 8));
            uint8_t g = fb_clamp8((int32_t)((UP[pal][1] * lum) >> 8));
            uint8_t b = fb_clamp8((int32_t)((UP[pal][2] * lum) >> 8));
            fb_circle(ox, oy, rad, r >> 1, g >> 1, b >> 1, 1);
            if (rad >= 4) fb_circle(ox - 1, oy - 1, rad - 2, r, g, b, 1);
            fb_px(ox - (rad >> 1), oy - (rad >> 1), 252, 250, 255);
        }}
        fb_text(vx + 6, vy + 5, "CREATOR3D FFB2+ 24B", 214, 194, 255, 1);
        fb_text(vx + 6, vy + 111, "64B SPARC V9 ELF64", 132, 244, 198, 1);
    }} else if (mode == 1u) {{
        /* Mode 1: UltraSPARC VIS 64-Bit SIMD 4x16 Compositor & Solaris 7 CDE */
        fb_rect(vx, vy, vw, vh, 56, 52, 82);
        fb_rect(vx + 4, vy + 4, vw - 8, 12, 86, 62, 148);
        fb_text(vx + 8, vy + 7, "SOLARIS 7 / VIS 64-BIT", 246, 242, 255, 1);
        fb_rect(vx + 4, vy + 18, 114, 60, 18, 16, 30);
        fb_rect_outline(vx + 4, vy + 18, 114, 60, 144, 118, 212);
        fb_text(vx + 8, vy + 21, "CDE PERFMETER", 198, 174, 255, 1);
        for (uint32_t i = 0u; i < 28u; i++) {{
            int32_t bh = (int32_t)((g_cde_hist[i] * 40u) / 100u);
            fb_rect(vx + 7 + (int32_t)i * 4, vy + 74 - bh, 3, bh, 154, 118, 248);
        }}
        fb_rect(vx + 122, vy + 18, 62, 60, 18, 16, 30);
        fb_rect_outline(vx + 122, vy + 18, 62, 60, 144, 118, 212);
        fb_text(vx + 126, vy + 21, "VIS 4X16", 112, 242, 224, 1);
        for (int ch = 0; ch < 4; ch++) {{
            uint16_t lane = (uint16_t)((vis64 >> (ch * 16)) & 0xFFFFu);
            int32_t bw = 6 + (int32_t)(lane & 47u);
            fb_rect(vx + 126, vy + 33 + ch * 10, bw, 6, 124 + ch * 32, 224 - ch * 24, 248);
        }}
        fb_rect(vx + 4, vy + 82, vw - 8, 36, 18, 16, 30);
        fb_rect_outline(vx + 4, vy + 82, vw - 8, 36, 144, 118, 212);
        fb_text(vx + 8, vy + 87, "VIS64: $", 184, 180, 214, 1);
        hw_hex4(vx + 56, vy + 87, (uint32_t)(vis64 >> 48), 255, 222, 118);
        hw_hex4(vx + 84, vy + 87, (uint32_t)(vis64 >> 32), 255, 222, 118);
        hw_hex4(vx + 112, vy + 87, (uint32_t)(vis64 >> 16), 124, 244, 255);
        hw_hex4(vx + 140, vy + 87, (uint32_t)vis64, 124, 244, 255);
        fb_text(vx + 8, vy + 102, "SAVE/RESTORE HOPS:", 184, 180, 214, 1);
        fb_num(vx + 122, vy + 102, (int32_t)(u60p75_win_hops & 0x7FFFFu), 130, 245, 175, 1);
    }} else {{
        /* Mode 2: 64-Bit SPARC V9 Register Windows (CWP & 64-Bit Stack Bias) */
        hw_vgrad(vx, vy, vw, vh, 14, 12, 28, 22, 16, 42);
        fb_text(vx + 6, vy + 5, "SPARC V9 64B WINDOWS", 214, 188, 255, 1);
        int32_t rcx = vx + 56, rcy = vy + 66;
        fb_circle(rcx, rcy, 42, 76, 62, 118, 0);
        fb_circle(rcx, rcy, 22, 76, 62, 118, 0);
        uint32_t aw = ((g_frame_num >> 3) + wdepth) & 7u;
        for (uint32_t w = 0u; w < 8u; w++) {{
            float ang = (float)w * 0.785398f;
            int32_t wx = rcx + (int32_t)(32.0f * fb_cosf(ang));
            int32_t wy = rcy + (int32_t)(32.0f * fb_sinf(ang));
            int is_c = (w == aw);
            fb_circle(wx, wy, is_c ? 8 : 6, is_c ? 255 : 112, is_c ? 204 : 88, is_c ? 84 : 186, 1);
            fb_num(wx - 2, wy - 3, (int32_t)w, is_c ? 18 : 234, is_c ? 18 : 228, is_c ? 26 : 252, 1);
        }}
        fb_text(rcx - 10, rcy - 4, "V9", 255, 224, 116, 1);
        fb_text(vx + 108, vy + 24, "64B BIAS:2047", 124, 242, 255, 1);
        fb_text(vx + 108, vy + 38, "DEPTH:", 184, 186, 214, 1); fb_num(vx + 148, vy + 38, (int32_t)wdepth, 255, 218, 112, 1);
        fb_text(vx + 108, vy + 52, "HOPS:", 184, 186, 214, 1);  fb_num(vx + 142, vy + 52, (int32_t)(u60p75_win_hops & 0xFFFFFu), 130, 245, 175, 1);
        fb_text(vx + 108, vy + 70, "LDX/STX 64B", 212, 184, 255, 1);
        fb_text(vx + 108, vy + 84, "SLLX/SRAX", 212, 184, 255, 1);
        fb_text(vx + 108, vy + 98, "EXACT DELAY", 130, 245, 175, 1);
    }}

    /* Lower Sun Ultra 60 Purple/Platinum Ribbed Front Panel */
    fb_rect(10, 150, 192, 21, 92, 72, 148);
    fb_rect_outline(10, 150, 192, 21, 148, 128, 206);
    fb_rect(15, 155, 11, 11, 168, 142, 236);
    fb_rect_outline(15, 155, 11, 11, 244, 238, 255);
    fb_text(32, 158, "SUN ULTRA 60", 244, 240, 255, 1);
    for (int32_t lx = 116; lx < 172; lx += 5) fb_rect(lx, 154, 2, 13, 52, 42, 88);
    p74_led(186, 160, 2, 74, 250, 142, 1);

    /* Right Telemetry Panel */
    hw_brushed_panel(212, 17, 104, 158, 22, 18, 36, 132, 102, 206);
    hw_text_sh(217, 22, "SPARC64 V9", 214, 186, 255, 1);
    fb_rect(216, 31, 96, 1, 132, 102, 206);
    fb_text(217, 35, "64B ELF64 BE", 224, 228, 242, 1);
    fb_text(217, 45, "{res.insn_count} INSNS", 130, 245, 175, 1);
    fb_text(217, 55, "{res.block_count} BLKS 0 UNS", 130, 245, 175, 1);
    fb_text(217, 68, "CWP:", 164, 172, 204, 1);   fb_num(243, 68, (int32_t)g_cpu.cwp, 255, 224, 112, 1);
    fb_text(260, 68, "D:", 164, 172, 204, 1);     fb_num(274, 68, (int32_t)wdepth, 124, 245, 184, 1);
    fb_text(217, 80, "HOPS:", 164, 172, 204, 1);  fb_num(251, 80, (int32_t)(u60p75_win_hops & 0xFFFFFu), 124, 232, 255, 1);
    fb_text(217, 92, "YAW:", 164, 172, 204, 1);   fb_num(247, 92, yaw, 212, 186, 255, 1);
    fb_text(217, 104, "PITCH:", 164, 172, 204, 1); fb_num(259, 104, pitch, 124, 242, 255, 1);
    fb_text(217, 116, "IS64:", 164, 172, 204, 1); fb_num(253, 116, g_cpu.is64, 130, 245, 175, 1);
    fb_text(217, 132, "ARROWS: ORBIT", 168, 182, 208, 1);
    fb_text(217, 142, "SPACE: PAL", 168, 182, 208, 1);
    fb_text(217, 153, "1-3: U60 MODE", 168, 182, 208, 1);
    fb_text(217, 165, "0 SOLARIS ROM", 128, 238, 184, 1);

    /* Solaris CS4231 16-bit Stereo Synth */
    static const float ARP[8][2] = {{
        {{293.66f, 440.00f}}, {{329.63f, 493.88f}}, {{369.99f, 554.37f}}, {{440.00f, 659.25f}},
        {{392.00f, 587.33f}}, {{369.99f, 554.37f}}, {{329.63f, 493.88f}}, {{293.66f, 440.00f}}
    }};
    float f0 = ARP[note_i][0] * (mode == 2u ? 1.06f : 1.0f);
    float f1 = ARP[note_i][1] * (mode == 1u ? 0.75f : 1.0f);
    for (uint32_t i = 0u; i < 735u; i++) {{
        g_fcur[0] += (f0 - g_fcur[0]) * 0.0028f;
        g_fcur[1] += (f1 - g_fcur[1]) * 0.0028f;
        if (burst >= 24u) {{ g_chime += 0.008f; if (g_chime > 1.0f) g_chime = 1.0f; }}
        else g_chime *= 0.99982f;
        g_ph[0] += g_fcur[0] / 44100.0f; if (g_ph[0] >= 1.0f) g_ph[0] -= 1.0f;
        g_ph[1] += g_fcur[1] / 44100.0f; if (g_ph[1] >= 1.0f) g_ph[1] -= 1.0f;
        g_ph[2] += (g_fcur[1] * 1.5f) / 44100.0f; if (g_ph[2] >= 1.0f) g_ph[2] -= 1.0f;
        float v0 = fb_sinf(g_ph[0] * 6.2831853f) * 0.072f;
        float v1 = fb_sinf(g_ph[1] * 6.2831853f) * 0.056f;
        float ch = fb_sinf(g_ph[2] * 6.2831853f) * (0.048f * g_chime);
        dsp_write_sample(i, v0 + v1 * 0.88f + ch, v0 * 0.88f + v1 + ch * 0.85f, 0.28f, 0.32f, 0.44f);
    }}
    g_audio_frames = 735u;
    fb_hash_frame();
    return 36u;
}}
'''
        full_c = (
            _WASM_PRELUDE_C + "\n" + fb_canvas_c(320, 180, 1) + "\n"
            + studio_reverb_dsp_c() + "\n" + _HW_UI_C + "\n" + _P74_UI_HELPERS_C
            + "\n" + lifted + "\n" + host_c + "\n" + fb_exports_c(res.block_count)
        )
        assert "\u2014" not in full_c and "\u2013" not in full_c
        sz, gz_sz, sha = compile_wave1_with_upstream("sun_ultra60_sparc64_creator3d", full_c, Path(out_wasm), td, "p75_sparc64")
        return {
            "key": "sun_ultra60_sparc64_creator3d",
            "file": Path(out_wasm).name,
            "sha256": sha,
            "size": sz,
            "gzip_size": gz_sz,
            "provenance": "upstream_source",
            "upstreamLabel": f"Clean-room Sun UltraSPARC V9 64-bit ELF64 ({res.insn_count} insns, {res.block_count} blks)",
            "upstreamSha256": obj_sha,
            "blocks": res.block_count,
            "insns": res.insn_count,
            "title": "1998 Sun Ultra 60 Creator3D (64-Bit Big-Endian UltraSPARC V9 + VIS SIMD)",
            "desc": (
                f"Bare-metal clean-room 64-bit big-endian Sun UltraSPARC V9 ELF64 compiled with LLVM clang "
                f"({res.insn_count} SPARC64 V9 instructions exercising 64-bit LDX/STX, recursive SAVE/RESTORE "
                f"register windows, and exact delay slots, {res.block_count} basic blocks, 0 unsupported, "
                f"zero Solaris/OpenBoot ROM) lifted strictly via lift_sparc_driver into zero-import WebAssembly."
            ),
            "history": (
                "Released by Sun Microsystems in 1998 with dual 64-bit UltraSPARC II processors and the "
                "Creator3D FFB2+ framebuffer, the purple-accented Ultra 60 brought 64-bit Solaris 7, "
                "VIS multimedia SIMD instructions, and massive UPA bus bandwidth to visual effects studios, "
                "CAD teams, and Internet infrastructure worldwide."
            ),
            "instructions": (
                "Use Arrow keys or WASD to orbit the 64-bit Creator3D trefoil knot, press Space to cycle "
                "color palettes with a spin burst and Solaris chime, or press keys 1-3 (or click below) to "
                "switch Creator3D 24-Bit Studio, Solaris 7 / VIS 64-Bit SIMD, and SPARC V9 Register Windows."
            ),
            "runLabel": "Boot Sun Ultra 60 SPARC64",
            "pulseLabel": "Cycle Palette / Chime (Space)",
            "modelButtons": ["Creator3D 24-Bit", "Solaris 7 & VIS 64B", "SPARC V9 Windows"],
            "modelTags": ["SUN ULTRA 60 (CREATOR3D)", "SUN ULTRA 60 (VIS 64B)", "ULTRASPARC V9 (WINDOWS)"],
            "credit": "JANUS-AOT Clean-Room Implementation (1998 Sun Ultra 60 UltraSPARC V9)",
            "creditUrl": "https://github.com/NellInc/Janus",
            "creditLicense": "Apache-2.0",
            "mode": "six_console_3d",
            "consoleTag": "SUN ULTRA 60 (SPARC64 V9)",
            "gpuTag": "Creator3D FFB2+ & VIS 64B",
            "audioTag": "Solaris CS4231 44.1 kHz",
            "defaultInput": "ULTRA60",
            "inputLabel": "Arrows/WASD orbit trefoil knot, Space cycles palette, keys 1-3 switch Creator3D / VIS / V9 Windows",
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


PASS75_WORKSTATION_BUILDERS = [
    ("alpha_dec_alphastation_3d.wasm", build_dec_alphastation_wasm),
    ("parisc_hp9000_gecko_712.wasm", build_hp9000_parisc_wasm),
    ("ppc_le_prep_rs6000_nt4.wasm", build_ppc_le_prep_wasm),
    ("sparc64_sun_ultra60_creator3d.wasm", build_sun_ultra60_sparc64_wasm),
]


def build_all_pass75_workstations(out_dir: str | Path) -> List[dict]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    return [builder(out / fname) for fname, builder in PASS75_WORKSTATION_BUILDERS]
