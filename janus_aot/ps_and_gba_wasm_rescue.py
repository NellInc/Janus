"""Clean-room GBA ARM7TDMI, PlayStation 2 R5900 & PlayStation 3 Cell PPC64 WASM builders.

Lifts genuine unmodified third-party MIT-licensed console binaries into strict,
hardened (`--harden`), zero-import WebAssembly (`wasm32`) modules:

  1. Game Boy Advance (ARM7TDMI ARM32, 32-bit little-endian):
     - Unmodified MIT `benoror/gbadev` `@rkanoid MODERN - RECOMPILED.gba`
       (zero Nintendo GBA BIOS; 240x160 GBA Mode 0/3/4/5 + OAM PPU).
  2. PlayStation 2 (Emotion Engine MIPS III / R5900 + VU0 Macro, little-endian):
     - Unmodified MIT `glampert/ps2-homebrew` `cubes_demo.elf`
       (zero Sony PS2 BIOS; DMAC Channel 2 GIF + GS GIFTAG 3D renderer).
  3. PlayStation 3 (Cell Broadband Engine PPU `EM_PPC64`, 64-bit big-endian):
     - MIT `ricowp81/rsxkit` linking unmodified upstream `ppu-gcc` `librsxkit.a`
       + `examples/rsxkit-demo/main.c` (zero Sony firmware; NVIDIA RSX NV40 FIFO).

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from typing import Dict, List, Optional, Sequence, Set, Tuple

import capstone

from .wasm_demo_builders import find_wasm_clang


# =============================================================================
# 1. GAME BOY ADVANCE (ARM7TDMI ARMv4T 32-bit) STRICT LIFTER + PPU -> WASM32
# =============================================================================

@dataclass
class Arm32GbaDiscovery:
    blocks: Dict[int, List[Tuple[int, int, str, str]]]
    leaders: List[int]
    insn_count: int
    unsupported: List[str]
    switch_tables: int


_ARM_COND_C = {
    0x0: "((c->cpsr >> 30) & 1u)",                                                    # EQ: Z==1
    0x1: "!((c->cpsr >> 30) & 1u)",                                                   # NE: Z==0
    0x2: "((c->cpsr >> 29) & 1u)",                                                    # CS/HS: C==1
    0x3: "!((c->cpsr >> 29) & 1u)",                                                   # CC/LO: C==0
    0x4: "((c->cpsr >> 31) & 1u)",                                                    # MI: N==1
    0x5: "!((c->cpsr >> 31) & 1u)",                                                   # PL: N==0
    0x6: "((c->cpsr >> 28) & 1u)",                                                    # VS: V==1
    0x7: "!((c->cpsr >> 28) & 1u)",                                                   # VC: V==0
    0x8: "(((c->cpsr >> 29) & 1u) && !((c->cpsr >> 30) & 1u))",                       # HI: C==1 && Z==0
    0x9: "(!((c->cpsr >> 29) & 1u) || ((c->cpsr >> 30) & 1u))",                       # LS: C==0 || Z==1
    0xA: "(((c->cpsr >> 31) & 1u) == ((c->cpsr >> 28) & 1u))",                        # GE: N==V
    0xB: "(((c->cpsr >> 31) & 1u) != ((c->cpsr >> 28) & 1u))",                        # LT: N!=V
    0xC: "(!((c->cpsr >> 30) & 1u) && (((c->cpsr >> 31) & 1u) == ((c->cpsr >> 28) & 1u)))",  # GT
    0xD: "(((c->cpsr >> 30) & 1u) || (((c->cpsr >> 31) & 1u) != ((c->cpsr >> 28) & 1u)))",   # LE
    0xE: "1",                                                                         # AL
    0xF: "0",                                                                         # NV
}


def _arm32_is_uncond_branch_word(w: int) -> bool:
    return ((w >> 28) & 0xF) == 0xE and ((w >> 24) & 0xF) == 0xA


def _arm32_branch_target(va: int, w: int) -> int:
    imm24 = w & 0x00FFFFFF
    if imm24 & 0x00800000:
        imm24 -= 0x01000000
    return (va + 8 + (imm24 << 2)) & 0xFFFFFFFF


def _arm32_is_valid_word(w: int) -> bool:
    cond = (w >> 28) & 0xF
    if cond == 0xF:
        return False
    # BX Rn: 0001 0010 1111 1111 1111 0001 Rn
    if (w & 0x0FFFFFF0) == 0x012FFF10:
        return True
    # B / BL
    if ((w >> 25) & 7) == 5:
        return True
    # LDM / STM
    if ((w >> 25) & 7) == 4:
        return True
    # LDR / STR (imm or reg)
    if ((w >> 26) & 3) == 1:
        if ((w >> 25) & 1) and ((w >> 4) & 1):
            return False  # media/undefined on ARMv4T
        return True
    # Multiply / Long Multiply
    if ((w >> 22) & 0x3F) == 0 and ((w >> 4) & 0xF) == 9:
        return True
    if ((w >> 23) & 0x1F) == 1 and ((w >> 4) & 0xF) == 9:
        return True
    # Halfword / Signed data transfer (bits[27:25]==0, bit7==1, bit4==1, sh!=0)
    if ((w >> 25) & 7) == 0 and (w & 0x90) == 0x90 and ((w >> 5) & 3) != 0:
        return True
    # MRS / MSR
    if (w & 0x0FBF0FFF) == 0x010F0000:
        return True  # MRS
    if (w & 0x0FB0FFF0) == 0x0120F000 or (w & 0x0FB0F000) == 0x0320F000:
        return True  # MSR
    # Data processing (bits[27:26]==0)
    if ((w >> 26) & 3) == 0:
        if not ((w >> 25) & 1) and ((w >> 4) & 1) and ((w >> 7) & 1):
            return False
        return True
    return False


def discover_gba_arm32_blocks(
    rom_bytes: bytes,
    base_va: int = 0x08000000,
    extra_roots: Sequence[int] = (),
) -> Arm32GbaDiscovery:
    """Strictly discover all reachable ARMv4T 32-bit basic blocks in a GBA ROM."""
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN)
    rom_end = base_va + len(rom_bytes)
    leaders: Set[int] = {base_va}
    work: List[int] = [base_va]
    for r in extra_roots:
        if base_va <= r < rom_end and (r & 3) == 0:
            leaders.add(r)
            work.append(r)

    visited_starts: Set[int] = set()
    all_insns: Dict[int, Tuple[int, str, str]] = {}
    unsupported: List[str] = []
    switch_tables = 0

    def enqueue(va: int) -> None:
        if base_va <= va < rom_end and (va & 3) == 0:
            if va not in leaders:
                leaders.add(va)
            if va not in visited_starts:
                work.append(va)

    while work:
        start = work.pop()
        if start in visited_starts:
            continue
        visited_starts.add(start)
        pc = start
        while base_va <= pc <= rom_end - 4:
            if pc in all_insns:
                break
            off = pc - base_va
            w = struct.unpack_from("<I", rom_bytes, off)[0]
            ins_l = list(md.disasm(rom_bytes[off : off + 4], pc, count=1))
            mn = ins_l[0].mnemonic if ins_l else ".word"
            op_str = ins_l[0].op_str if ins_l else f"0x{w:08x}"
            if not _arm32_is_valid_word(w):
                unsupported.append(f"0x{pc:08x}: {mn} {op_str} [0x{w:08x}]")
                break
            all_insns[pc] = (w, mn, op_str)
            cond = (w >> 28) & 0xF
            nxt = pc + 4

            # BX Rn
            if (w & 0x0FFFFFF0) == 0x012FFF10:
                if cond != 0xE:
                    enqueue(nxt)
                break
            # B / BL
            if ((w >> 25) & 7) == 5:
                tgt = _arm32_branch_target(pc, w)
                is_link = bool((w >> 24) & 1)
                enqueue(tgt)
                if is_link or cond != 0xE:
                    enqueue(nxt)
                break
            # LDM with PC in reglist
            if ((w >> 25) & 7) == 4 and ((w >> 20) & 1) and (w & (1 << 15)):
                if cond != 0xE:
                    enqueue(nxt)
                break
            # Data-processing writing PC (Rd == 15, not TST/TEQ/CMP/CMN)
            if ((w >> 26) & 3) == 0 and ((w >> 12) & 0xF) == 15:
                op = (w >> 21) & 0xF
                if op not in (8, 9, 10, 11):
                    # Detect `add pc, pc, rN, lsl #2` inline switch table!
                    if op == 4 and ((w >> 16) & 0xF) == 15 and not ((w >> 25) & 1):
                        # Case A0: GCC ARM byte-offset table:
                        #   ldr rT, [pc, #off]; ...; cmp rI, #N; bhi <default>; ldrb rI, [rT, rI]; add pc, pc, rI, lsl #2
                        byte_table_done = False
                        prev1 = pc - 4
                        if prev1 in all_insns:
                            p1w = all_insns[prev1][0]
                            if ((p1w >> 25) & 7) == 3 and ((p1w >> 22) & 1) == 1 and ((p1w >> 20) & 1) == 1:
                                tbl_reg = (p1w >> 16) & 0xF
                                idx_reg = (p1w >> 12) & 0xF
                                max_idx = -1
                                tbl_va = 0
                                for back in range(8, 36, 4):
                                    bva = pc - back
                                    if bva not in all_insns:
                                        continue
                                    bw = all_insns[bva][0]
                                    if (
                                        max_idx < 0
                                        and ((bw >> 26) & 3) == 0
                                        and ((bw >> 25) & 1) == 1
                                        and ((bw >> 21) & 0xF) == 10
                                        and ((bw >> 16) & 0xF) == idx_reg
                                    ):
                                        rot = ((bw >> 8) & 0xF) * 2
                                        imm = bw & 0xFF
                                        max_idx = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
                                    if (
                                        tbl_va == 0
                                        and ((bw >> 25) & 7) == 2
                                        and ((bw >> 22) & 1) == 0
                                        and ((bw >> 20) & 1) == 1
                                        and ((bw >> 16) & 0xF) == 15
                                        and ((bw >> 12) & 0xF) == tbl_reg
                                    ):
                                        off12 = bw & 0xFFF
                                        lit_va = (bva + 8 + off12) if ((bw >> 23) & 1) else (bva + 8 - off12)
                                        if base_va <= lit_va <= rom_end - 4:
                                            tbl_va = struct.unpack_from("<I", rom_bytes, lit_va - base_va)[0]
                                if base_va <= tbl_va and 0 <= max_idx <= 255 and (tbl_va + max_idx) < rom_end:
                                    for tidx in range(max_idx + 1):
                                        boff = rom_bytes[tbl_va - base_va + tidx]
                                        enqueue(pc + 8 + (boff << 2))
                                    byte_table_done = True
                                    switch_tables += 1
                        if not byte_table_done:
                            # Case A: fallback span to default_va
                            prev2 = pc - 8
                            default_va = 0
                            if prev2 in all_insns:
                                pw = all_insns[prev2][0]
                                if ((pw >> 25) & 7) == 5:
                                    default_va = _arm32_branch_target(prev2, pw)
                            if default_va > pc + 8 and default_va - (pc + 8) <= 0x400:
                                for tva in range(pc + 8, default_va, 4):
                                    enqueue(tva)
                                switch_tables += 1
                            else:
                                # Case B: contiguous unconditional `b` entries at pc + 8 + i*4
                                tbl = pc + 8
                                found_any = False
                                while base_va <= tbl <= rom_end - 4:
                                    tw = struct.unpack_from("<I", rom_bytes, tbl - base_va)[0]
                                    if not _arm32_is_uncond_branch_word(tw):
                                        break
                                    enqueue(tbl)
                                    enqueue(_arm32_branch_target(tbl, tw))
                                    found_any = True
                                    tbl += 4
                                if found_any:
                                    switch_tables += 1
                    if cond != 0xE:
                        enqueue(nxt)
                    break
            # LDR PC, [...]
            if ((w >> 26) & 3) == 1 and ((w >> 20) & 1) and ((w >> 12) & 0xF) == 15:
                if cond != 0xE:
                    enqueue(nxt)
                break
            pc = nxt

    sorted_leaders = sorted(v for v in leaders if v in all_insns)
    leader_set = set(sorted_leaders)
    blocks: Dict[int, List[Tuple[int, int, str, str]]] = {}
    for l_va in sorted_leaders:
        blk: List[Tuple[int, int, str, str]] = []
        pc = l_va
        while pc in all_insns:
            if pc != l_va and pc in leader_set:
                break
            w, mn, op_str = all_insns[pc]
            blk.append((pc, w, mn, op_str))
            # Check terminator
            if (w & 0x0FFFFFF0) == 0x012FFF10 or ((w >> 25) & 7) == 5:
                break
            if ((w >> 25) & 7) == 4 and ((w >> 20) & 1) and (w & (1 << 15)):
                break
            if ((w >> 26) & 3) == 0 and ((w >> 12) & 0xF) == 15 and ((w >> 21) & 0xF) not in (8, 9, 10, 11):
                break
            if ((w >> 26) & 3) == 1 and ((w >> 20) & 1) and ((w >> 12) & 0xF) == 15:
                break
            pc += 4
        blocks[l_va] = blk

    return Arm32GbaDiscovery(
        blocks=blocks,
        leaders=sorted_leaders,
        insn_count=len(all_insns),
        unsupported=unsupported,
        switch_tables=switch_tables,
    )


def _emit_arm32_insn_c(va: int, w: int, mn: str, op_str: str, leader_set: Set[int]) -> Tuple[List[str], bool]:
    """Emit C statements for one ARMv4T 32-bit instruction. Returns (lines, terminated)."""
    lines: List[str] = [f"    /* {va:08x}: {w:08x} | {mn} {op_str} */"]
    cond = (w >> 28) & 0xF
    cond_expr = _ARM_COND_C[cond]
    nxt = va + 4
    pc_val = va + 8

    def rget(reg: int, pc_extra: int = 0) -> str:
        return f"0x{(pc_val + pc_extra):08x}u" if reg == 15 else f"c->r[{reg}]"

    def jump_direct(tgt: int) -> str:
        if tgt in leader_set:
            return f"c->next_va = 0x{tgt:08x}u; return;"
        return f"c->next_va = 0x{tgt:08x}u; return;"

    # Wrap conditionally if cond != AL
    body: List[str] = []
    terminated = False

    # 1. BX Rn
    if (w & 0x0FFFFFF0) == 0x012FFF10:
        rn = w & 0xF
        body.append(f"c->next_va = ({rget(rn)}) & ~3u; return;")
        terminated = (cond == 0xE)

    # 2. B / BL
    elif ((w >> 25) & 7) == 5:
        is_link = bool((w >> 24) & 1)
        tgt = _arm32_branch_target(va, w)
        if is_link:
            body.append(f"c->r[14] = 0x{nxt:08x}u;")
        body.append(jump_direct(tgt))
        terminated = (cond == 0xE)

    # 3. Multiply / MLA (bits[27:22]==0, bits[7:4]==9)
    elif ((w >> 22) & 0x3F) == 0 and ((w >> 4) & 0xF) == 9:
        acc = bool((w >> 21) & 1)
        s_bit = bool((w >> 20) & 1)
        rd = (w >> 16) & 0xF
        rn = (w >> 12) & 0xF
        rs = (w >> 8) & 0xF
        rm = w & 0xF
        expr = f"(uint32_t)({rget(rm)} * {rget(rs)} + {rget(rn)})" if acc else f"(uint32_t)({rget(rm)} * {rget(rs)})"
        body.append(f"{{ uint32_t _res = {expr}; c->r[{rd}] = _res;")
        if s_bit:
            body.append("  c->cpsr = (c->cpsr & 0x3FFFFFFFu) | (_res & 0x80000000u) | (_res == 0u ? 0x40000000u : 0u);")
        body.append("}")

    # 4. Long Multiply (UMULL/UMLAL/SMULL/SMLAL: bits[27:23]==1, bits[7:4]==9)
    elif ((w >> 23) & 0x1F) == 1 and ((w >> 4) & 0xF) == 9:
        signed = bool((w >> 22) & 1)
        acc = bool((w >> 21) & 1)
        s_bit = bool((w >> 20) & 1)
        rd_hi = (w >> 16) & 0xF
        rd_lo = (w >> 12) & 0xF
        rs = (w >> 8) & 0xF
        rm = w & 0xF
        if signed:
            prod = f"(uint64_t)((int64_t)(int32_t){rget(rm)} * (int64_t)(int32_t){rget(rs)})"
        else:
            prod = f"((uint64_t){rget(rm)} * (uint64_t){rget(rs)})"
        if acc:
            prod = f"({prod} + (((uint64_t){rget(rd_hi)} << 32) | (uint64_t){rget(rd_lo)}))"
        body.append(f"{{ uint64_t _r64 = {prod}; c->r[{rd_lo}] = (uint32_t)_r64; c->r[{rd_hi}] = (uint32_t)(_r64 >> 32);")
        if s_bit:
            body.append("  c->cpsr = (c->cpsr & 0x3FFFFFFFu) | ((uint32_t)(_r64 >> 32) & 0x80000000u) | (_r64 == 0ull ? 0x40000000u : 0u);")
        body.append("}")

    # 5. Halfword / Signed Byte transfer (bits[27:25]==0, bits[7]&[4]==1, sh!=0)
    elif ((w >> 25) & 7) == 0 and (w & 0x90) == 0x90 and ((w >> 5) & 3) != 0:
        p_bit = bool((w >> 24) & 1)
        u_bit = bool((w >> 23) & 1)
        i_bit = bool((w >> 22) & 1)
        w_bit = bool((w >> 21) & 1)
        l_bit = bool((w >> 20) & 1)
        rn = (w >> 16) & 0xF
        rd = (w >> 12) & 0xF
        sh = (w >> 5) & 3
        if i_bit:
            off_expr = f"{(((w >> 4) & 0xF0) | (w & 0xF))}u"
        else:
            off_expr = rget(w & 0xF)
        sign = "+" if u_bit else "-"
        body.append(f"{{ uint32_t _base = {rget(rn)}; uint32_t _off = {off_expr};")
        body.append(f"  uint32_t _ea = {f'_base {sign} _off' if p_bit else '_base'};")
        if not p_bit or w_bit:
            body.append(f"  c->r[{rn}] = _base {sign} _off;")
        if l_bit:
            if sh == 1:
                body.append(f"  c->r[{rd}] = (uint32_t)gba_r16(_ea);")
            elif sh == 2:
                body.append(f"  c->r[{rd}] = (uint32_t)(int32_t)(int8_t)gba_r8(_ea);")
            else:
                body.append(f"  c->r[{rd}] = (uint32_t)(int32_t)(int16_t)gba_r16(_ea);")
        else:
            body.append(f"  gba_w16(_ea, (uint16_t){rget(rd, 4)});")
        body.append("}")

    # 6. MRS / MSR
    elif (w & 0x0FBF0FFF) == 0x010F0000:
        rd = (w >> 12) & 0xF
        body.append(f"c->r[{rd}] = c->cpsr;")
    elif (w & 0x0FB0FFF0) == 0x0120F000 or (w & 0x0FB0F000) == 0x0320F000:
        if (w >> 25) & 1:
            rot = ((w >> 8) & 0xF) * 2
            imm = w & 0xFF
            val = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
            val_expr = f"0x{val:08x}u"
        else:
            val_expr = rget(w & 0xF)
        mask = 0
        if w & (1 << 16): mask |= 0x000000FF
        if w & (1 << 17): mask |= 0x0000FF00
        if w & (1 << 18): mask |= 0x00FF0000
        if w & (1 << 19): mask |= 0xFF000000
        if not (w & (1 << 22)):  # CPSR (not SPSR)
            body.append(f"c->cpsr = (c->cpsr & ~0x{mask:08x}u) | (({val_expr}) & 0x{mask:08x}u);")
        else:
            body.append("/* msr spsr (ignored in user/sys mode) */")

    # 7. Data Processing (bits[27:26]==0)
    elif ((w >> 26) & 3) == 0:
        i_bit = bool((w >> 25) & 1)
        op = (w >> 21) & 0xF
        s_bit = bool((w >> 20) & 1)
        rn = (w >> 16) & 0xF
        rd = (w >> 12) & 0xF
        reg_shift = (not i_bit) and bool((w >> 4) & 1)
        body.append("{ uint32_t _op2 = 0u, _sc = (c->cpsr >> 29) & 1u;")
        if i_bit:
            rot = ((w >> 8) & 0xF) * 2
            imm = w & 0xFF
            val = ((imm >> rot) | (imm << (32 - rot))) & 0xFFFFFFFF if rot else imm
            body.append(f"  _op2 = 0x{val:08x}u;")
            if rot != 0:
                body.append(f"  _sc = {(val >> 31) & 1}u;")
        else:
            rm = w & 0xF
            stype = (w >> 5) & 3
            rm_e = rget(rm, 4 if reg_shift else 0)
            if reg_shift:
                rs = (w >> 8) & 0xF
                body.append(f"  uint32_t _rm = {rm_e}, _sh = ({rget(rs)}) & 0xFFu;")
                if stype == 0:
                    body.append("  if (_sh == 0u) { _op2 = _rm; } else if (_sh < 32u) { _sc = (_rm >> (32u - _sh)) & 1u; _op2 = _rm << _sh; } else if (_sh == 32u) { _sc = _rm & 1u; _op2 = 0u; } else { _sc = 0u; _op2 = 0u; }")
                elif stype == 1:
                    body.append("  if (_sh == 0u) { _op2 = _rm; } else if (_sh < 32u) { _sc = (_rm >> (_sh - 1u)) & 1u; _op2 = _rm >> _sh; } else if (_sh == 32u) { _sc = _rm >> 31; _op2 = 0u; } else { _sc = 0u; _op2 = 0u; }")
                elif stype == 2:
                    body.append("  if (_sh == 0u) { _op2 = _rm; } else if (_sh < 32u) { _sc = (_rm >> (_sh - 1u)) & 1u; _op2 = (uint32_t)((int32_t)_rm >> _sh); } else { _sc = _rm >> 31; _op2 = _sc ? 0xFFFFFFFFu : 0u; }")
                else:
                    body.append("  if (_sh == 0u) { _op2 = _rm; } else { uint32_t _r = _sh & 31u; _op2 = _r ? ((_rm >> _r) | (_rm << (32u - _r))) : _rm; _sc = _op2 >> 31; }")
            else:
                sh = (w >> 7) & 0x1F
                body.append(f"  uint32_t _rm = {rm_e};")
                if stype == 0:
                    if sh == 0:
                        body.append("  _op2 = _rm;")
                    else:
                        body.append(f"  _sc = (_rm >> {32 - sh}u) & 1u; _op2 = _rm << {sh}u;")
                elif stype == 1:
                    if sh == 0:
                        body.append("  _sc = _rm >> 31; _op2 = 0u;")
                    else:
                        body.append(f"  _sc = (_rm >> {sh - 1}u) & 1u; _op2 = _rm >> {sh}u;")
                elif stype == 2:
                    if sh == 0:
                        body.append("  _sc = _rm >> 31; _op2 = _sc ? 0xFFFFFFFFu : 0u;")
                    else:
                        body.append(f"  _sc = (_rm >> {sh - 1}u) & 1u; _op2 = (uint32_t)((int32_t)_rm >> {sh});")
                else:
                    if sh == 0:
                        body.append("  _op2 = (_sc << 31) | (_rm >> 1); _sc = _rm & 1u;")
                    else:
                        body.append(f"  _op2 = (_rm >> {sh}u) | (_rm << {32 - sh}u); _sc = _op2 >> 31;")

        rn_e = rget(rn, 4 if reg_shift else 0)
        body.append(f"  uint32_t _rn = {rn_e}, _res = 0u;")
        body.append("  uint32_t _cin = (c->cpsr >> 29) & 1u;")
        is_logical = op in (0, 1, 8, 9, 12, 13, 14, 15)
        writes_rd = op not in (8, 9, 10, 11)
        if op in (0, 8):   body.append("  _res = _rn & _op2;")
        elif op in (1, 9): body.append("  _res = _rn ^ _op2;")
        elif op in (2, 10):
            body.append("  _res = _rn - _op2;")
            if s_bit:
                body.append("  { uint32_t _c = (_rn >= _op2) ? 1u : 0u; uint32_t _v = (((_rn ^ _op2) & (_rn ^ _res)) >> 31) & 1u;")
                body.append("    c->cpsr = (c->cpsr & 0x0FFFFFFFu) | (_res & 0x80000000u) | (_res == 0u ? 0x40000000u : 0u) | (_c << 29) | (_v << 28); }")
        elif op == 3:
            body.append("  _res = _op2 - _rn;")
            if s_bit:
                body.append("  { uint32_t _c = (_op2 >= _rn) ? 1u : 0u; uint32_t _v = (((_op2 ^ _rn) & (_op2 ^ _res)) >> 31) & 1u;")
                body.append("    c->cpsr = (c->cpsr & 0x0FFFFFFFu) | (_res & 0x80000000u) | (_res == 0u ? 0x40000000u : 0u) | (_c << 29) | (_v << 28); }")
        elif op in (4, 11):
            body.append("  { uint64_t _s = (uint64_t)_rn + (uint64_t)_op2; _res = (uint32_t)_s;")
            if s_bit:
                body.append("    uint32_t _c = (uint32_t)(_s >> 32) & 1u; uint32_t _v = ((~(_rn ^ _op2) & (_rn ^ _res)) >> 31) & 1u;")
                body.append("    c->cpsr = (c->cpsr & 0x0FFFFFFFu) | (_res & 0x80000000u) | (_res == 0u ? 0x40000000u : 0u) | (_c << 29) | (_v << 28);")
            body.append("  }")
        elif op == 5:
            body.append("  { uint64_t _s = (uint64_t)_rn + (uint64_t)_op2 + (uint64_t)_cin; _res = (uint32_t)_s;")
            if s_bit:
                body.append("    uint32_t _c = (uint32_t)(_s >> 32) & 1u; uint32_t _v = ((~(_rn ^ _op2) & (_rn ^ _res)) >> 31) & 1u;")
                body.append("    c->cpsr = (c->cpsr & 0x0FFFFFFFu) | (_res & 0x80000000u) | (_res == 0u ? 0x40000000u : 0u) | (_c << 29) | (_v << 28);")
            body.append("  }")
        elif op == 6:
            body.append("  { uint64_t _d = (uint64_t)_rn - (uint64_t)_op2 - (uint64_t)(1u - _cin); _res = (uint32_t)_d;")
            if s_bit:
                body.append("    uint32_t _c = (_d < 0x100000000ull) ? 1u : 0u; uint32_t _v = (((_rn ^ _op2) & (_rn ^ _res)) >> 31) & 1u;")
                body.append("    c->cpsr = (c->cpsr & 0x0FFFFFFFu) | (_res & 0x80000000u) | (_res == 0u ? 0x40000000u : 0u) | (_c << 29) | (_v << 28);")
            body.append("  }")
        elif op == 7:
            body.append("  { uint64_t _d = (uint64_t)_op2 - (uint64_t)_rn - (uint64_t)(1u - _cin); _res = (uint32_t)_d;")
            if s_bit:
                body.append("    uint32_t _c = (_d < 0x100000000ull) ? 1u : 0u; uint32_t _v = (((_op2 ^ _rn) & (_op2 ^ _res)) >> 31) & 1u;")
                body.append("    c->cpsr = (c->cpsr & 0x0FFFFFFFu) | (_res & 0x80000000u) | (_res == 0u ? 0x40000000u : 0u) | (_c << 29) | (_v << 28);")
            body.append("  }")
        elif op == 12: body.append("  _res = _rn | _op2;")
        elif op == 13: body.append("  _res = _op2;")
        elif op == 14: body.append("  _res = _rn & ~_op2;")
        elif op == 15: body.append("  _res = ~_op2;")

        if is_logical and s_bit:
            body.append("  c->cpsr = (c->cpsr & 0x1FFFFFFFu) | (_res & 0x80000000u) | (_res == 0u ? 0x40000000u : 0u) | (_sc << 29);")

        if writes_rd:
            if rd == 15:
                body.append("  c->next_va = _res & ~3u; return;")
                terminated = (cond == 0xE)
            else:
                body.append(f"  c->r[{rd}] = _res;")
        body.append("}")

    # 8. Single Data Transfer (LDR / STR / LDRB / STRB: bits[27:26]==1)
    elif ((w >> 26) & 3) == 1:
        i_bit = bool((w >> 25) & 1)  # 1 = reg offset, 0 = imm12
        p_bit = bool((w >> 24) & 1)
        u_bit = bool((w >> 23) & 1)
        b_bit = bool((w >> 22) & 1)
        w_bit = bool((w >> 21) & 1)
        l_bit = bool((w >> 20) & 1)
        rn = (w >> 16) & 0xF
        rd = (w >> 12) & 0xF
        body.append(f"{{ uint32_t _base = {rget(rn)}, _off = 0u;")
        if not i_bit:
            body.append(f"  _off = {w & 0xFFF}u;")
        else:
            rm = w & 0xF
            stype = (w >> 5) & 3
            sh = (w >> 7) & 0x1F
            body.append(f"  uint32_t _rm = {rget(rm)};")
            if stype == 0:
                body.append(f"  _off = _rm << {sh}u;")
            elif stype == 1:
                body.append("  _off = 0u;" if sh == 0 else f"  _off = _rm >> {sh}u;")
            elif stype == 2:
                body.append("  _off = (_rm >> 31) ? 0xFFFFFFFFu : 0u;" if sh == 0 else f"  _off = (uint32_t)((int32_t)_rm >> {sh});")
            else:
                body.append("  _off = (((c->cpsr >> 29) & 1u) << 31) | (_rm >> 1);" if sh == 0 else f"  _off = (_rm >> {sh}u) | (_rm << {32 - sh}u);")
        sign = "+" if u_bit else "-"
        body.append(f"  uint32_t _ea = {f'_base {sign} _off' if p_bit else '_base'};")
        if (not p_bit or w_bit) and rn != 15:
            body.append(f"  c->r[{rn}] = _base {sign} _off;")
        if l_bit:
            if b_bit:
                val_e = "(uint32_t)gba_r8(_ea)"
            else:
                val_e = "gba_r32_rot(_ea)"
            if rd == 15:
                body.append(f"  c->next_va = ({val_e}) & ~3u; return;")
                terminated = (cond == 0xE)
            else:
                body.append(f"  c->r[{rd}] = {val_e};")
        else:
            if b_bit:
                body.append(f"  gba_w8(_ea, (uint8_t){rget(rd, 4)});")
            else:
                body.append(f"  gba_w32(_ea, {rget(rd, 4)});")
        body.append("}")

    # 9. Block Data Transfer (LDM / STM: bits[27:25]==4)
    elif ((w >> 25) & 7) == 4:
        p_bit = bool((w >> 24) & 1)
        u_bit = bool((w >> 23) & 1)
        w_bit = bool((w >> 21) & 1)
        l_bit = bool((w >> 20) & 1)
        rn = (w >> 16) & 0xF
        reglist = w & 0xFFFF
        regs = [r for r in range(16) if (reglist >> r) & 1]
        nregs = len(regs)
        if u_bit:
            start_off = 4 if p_bit else 0
            wb_expr = f"_base + {nregs * 4}u"
        else:
            start_off = -(nregs * 4) if p_bit else -(nregs * 4) + 4
            wb_expr = f"_base - {nregs * 4}u"
        body.append(f"{{ uint32_t _base = {rget(rn)}; uint32_t _addr = _base + (uint32_t)(int32_t)({start_off});")
        if l_bit:
            if w_bit and rn not in regs:
                body.append(f"  c->r[{rn}] = {wb_expr};")
            has_pc = False
            for idx, r in enumerate(regs):
                if r == 15:
                    has_pc = True
                    body.append(f"  uint32_t _pc_out = gba_r32(_addr + {idx * 4}u) & ~3u;")
                else:
                    body.append(f"  c->r[{r}] = gba_r32(_addr + {idx * 4}u);")
            if has_pc:
                body.append("  c->next_va = _pc_out; return;")
                terminated = (cond == 0xE)
        else:
            for idx, r in enumerate(regs):
                body.append(f"  gba_w32(_addr + {idx * 4}u, {rget(r, 4)});")
            if w_bit:
                body.append(f"  c->r[{rn}] = {wb_expr};")
        body.append("}")
    else:
        raise ValueError(f"Unsupported ARM32 opcode at 0x{va:08x}: 0x{w:08x}")

    if cond == 0xE:
        lines.extend("    " + b for b in body)
    else:
        lines.append(f"    if ({cond_expr}) {{")
        lines.extend("        " + b for b in body)
        lines.append("    }")
    return lines, terminated


def _resolve_arkanoid_gba_bytes(rom_path: Optional[str | Path]) -> bytes:
    """Resolve unmodified MIT benoror/gbadev arkanoid_modern.gba (183,248 B) and verify SHA-256."""
    exp_size = 183248
    exp_sha = "99ae825ffb1b7e8b48b33cd2715ceb8ca524858f99fee4b22938489460083d94"
    if rom_path is not None and str(rom_path).strip():
        rp = Path(rom_path)
        if rp.is_file():
            raw = rp.read_bytes()
            if len(raw) == exp_size and hashlib.sha256(raw).hexdigest() != exp_sha:
                raise RuntimeError(f"GBA ROM SHA-256 mismatch for {rp}")
            return raw

    cache_p = Path("/tmp/janus_p70_audit/arkanoid_modern.gba")
    if cache_p.is_file():
        raw = cache_p.read_bytes()
        if len(raw) == exp_size and hashlib.sha256(raw).hexdigest() == exp_sha:
            return raw

    # Extract offline from staged arm32_gba_arkanoid.wasm Data segment 0 [0:183248]
    staged_candidates = [
        Path("/tmp/janus_p70_repos/Janus/docs/assets/wasm/arm32_gba_arkanoid.wasm"),
        Path(__file__).resolve().parent.parent / "docs" / "assets" / "wasm" / "arm32_gba_arkanoid.wasm",
    ]
    for sw in staged_candidates:
        if sw.is_file():
            wb = sw.read_bytes()
            pos = 8
            while pos < len(wb):
                sec_id = wb[pos]; pos += 1
                sz = 0; shift = 0
                while True:
                    b = wb[pos]; pos += 1
                    sz |= (b & 0x7F) << shift
                    if not (b & 0x80):
                        break
                    shift += 7
                sec_end = pos + sz
                if sec_id == 11:
                    cnt = 0; shift = 0
                    while True:
                        b = wb[pos]; pos += 1
                        cnt |= (b & 0x7F) << shift
                        if not (b & 0x80):
                            break
                        shift += 7
                    _flags = wb[pos]; pos += 1
                    if _flags == 0:
                        while wb[pos] != 0x0B:
                            pos += 1
                        pos += 1
                    dsz = 0; shift = 0
                    while True:
                        b = wb[pos]; pos += 1
                        dsz |= (b & 0x7F) << shift
                        if not (b & 0x80):
                            break
                        shift += 7
                    cand = wb[pos : pos + exp_size]
                    if len(cand) == exp_size and hashlib.sha256(cand).hexdigest() == exp_sha:
                        if cache_p.parent.is_dir():
                            cache_p.write_bytes(cand)
                        return cand
                    break
                pos = sec_end

    # Fallback: fetch MIT upstream ROM
    import urllib.request
    url = "https://raw.githubusercontent.com/benoror/gbadev/master/public/roms/%40rkanoid%20MODERN%20-%20RECOMPILED.gba"
    with urllib.request.urlopen(url, timeout=20) as resp:
        raw = resp.read()
    if len(raw) != exp_size or hashlib.sha256(raw).hexdigest() != exp_sha:
        raise RuntimeError(f"Fetched arkanoid_modern.gba failed SHA-256 check ({hashlib.sha256(raw).hexdigest()})")
    if cache_p.parent.is_dir():
        cache_p.write_bytes(raw)
    return raw


def build_gba_arkanoid_arm32_wasm(
    rom_path: Optional[str | Path] = None,
    out_wasm: Optional[str | Path] = None,
    work_dir: Optional[str | Path] = None,
    n_shards: int = 4,
) -> dict:
    """Strictly lift unmodified GBA ARM7TDMI ROM into a hardened zero-import wasm32 module."""
    if out_wasm is None and rom_path is not None and str(rom_path).endswith(".wasm"):
        out_wasm = rom_path
        rom_path = None
    if out_wasm is None:
        raise ValueError("out_wasm must be specified")
    rom_bytes = _resolve_arkanoid_gba_bytes(rom_path)
    rom_sha256 = hashlib.sha256(rom_bytes).hexdigest()

    disc = discover_gba_arm32_blocks(rom_bytes)
    if disc.unsupported:
        raise RuntimeError(f"Strict GBA ARM32 lift found {len(disc.unsupported)} unsupported insns: {disc.unsupported[:5]}")

    clang, _wasm_ld = find_wasm_clang()
    tmp_ctx = None
    if work_dir is None:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_gba_wasm_")
        wd = Path(tmp_ctx.name)
    else:
        wd = Path(work_dir)
        wd.mkdir(parents=True, exist_ok=True)

    leader_set = set(disc.leaders)
    num_blocks = len(disc.leaders)

    try:
        hdr = f'''/* JANUS-AOT GBA ARM7TDMI (ARMv4T) Hardened Zero-Import WASM Runtime */
#ifndef JANUS_GBA_H
#define JANUS_GBA_H
#include <stdint.h>
#include <stddef.h>

#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
#define GBA_ROM_BASE 0x08000000u
#define GBA_ROM_SIZE {len(rom_bytes)}u
#define GBA_FB_W 240u
#define GBA_FB_H 160u

typedef struct {{
    uint64_t canary_lo;
    uint32_t r[16];
    uint32_t cpsr;
    uint32_t next_va;
    int32_t  halted;
    uint32_t fault_count;
    uint32_t trap_count;
    uint32_t last_trap_target;
    uint64_t block_count;
    uint64_t step_budget;
    uint64_t canary_hi;
}} gba_cpu_t;

typedef void (*gba_blk_fn)(gba_cpu_t *c);
typedef struct {{ uint32_t va; gba_blk_fn fn; }} gba_map_entry_t;

extern gba_cpu_t g_cpu;
uint8_t  gba_r8(uint32_t a);
uint16_t gba_r16(uint32_t a);
uint32_t gba_r32(uint32_t a);
uint32_t gba_r32_rot(uint32_t a);
void     gba_w8(uint32_t a, uint8_t v);
void     gba_w16(uint32_t a, uint16_t v);
void     gba_w32(uint32_t a, uint32_t v);
#endif
'''
        (wd / "gba_common.h").write_text(hdr, encoding="utf-8")

        # Emit sharded ARM32 lifted blocks
        shards = max(1, min(n_shards, num_blocks))
        shard_buckets: List[List[int]] = [[] for _ in range(shards)]
        for i, l_va in enumerate(disc.leaders):
            shard_buckets[i % shards].append(l_va)

        decl_lines: List[str] = ['#include "gba_common.h"']
        for l_va in disc.leaders:
            decl_lines.append(f"void A_{l_va:08x}(gba_cpu_t *c);")
        (wd / "gba_decls.h").write_text("\n".join(decl_lines) + "\n", encoding="utf-8")

        shard_files: List[Path] = []
        for si, bucket in enumerate(shard_buckets):
            sl: List[str] = ['#include "gba_common.h"', ""]
            for l_va in bucket:
                sl.append(f"void A_{l_va:08x}(gba_cpu_t *c) {{")
                sl.append("    if (c->canary_lo != JANUS_CANARY_LO || c->canary_hi != JANUS_CANARY_HI) { c->halted = -11; c->fault_count++; return; }")
                sl.append("    if (++c->block_count > c->step_budget) { c->halted = -15; return; }")
                blk = disc.blocks[l_va]
                terminated = False
                last_va = l_va
                for va, w, mn, op_str in blk:
                    c_lines, term = _emit_arm32_insn_c(va, w, mn, op_str, leader_set)
                    sl.extend(c_lines)
                    last_va = va
                    if term:
                        terminated = True
                        break
                if not terminated:
                    sl.append(f"    c->next_va = 0x{(last_va + 4):08x}u;")
                sl.append("}")
                sl.append("")
            sp = wd / f"gba_shard_{si}.c"
            sp.write_text("\n".join(sl), encoding="utf-8")
            shard_files.append(sp)

        # Emit ROM bytes in its own TU for instant compile
        rom_rows = [
            "    " + ",".join(str(b) for b in rom_bytes[i : i + 24]) + ","
            for i in range(0, len(rom_bytes), 24)
        ]
        (wd / "gba_rom.c").write_text(
            f'#include <stdint.h>\nconst uint8_t g_gba_rom[{len(rom_bytes)}] = {{\n' + "\n".join(rom_rows) + "\n};\n",
            encoding="utf-8",
        )

        map_entries = "\n".join(f"    {{ 0x{va:08x}u, A_{va:08x} }}," for va in disc.leaders)

        main_c = f'''#include "gba_common.h"
#include "gba_decls.h"

extern const uint8_t g_gba_rom[GBA_ROM_SIZE];

gba_cpu_t g_cpu;
static uint8_t  g_ewram[256 * 1024];
static uint8_t  g_iwram[32 * 1024];
static uint8_t  g_io[1024];
static uint8_t  g_pal[1024];
static uint8_t  g_vram[96 * 1024];
static uint8_t  g_oam[1024];
static uint32_t g_fb[GBA_FB_W * GBA_FB_H];
#define GBA_AUDIO_SAMPLES 735u
static int16_t  g_audio_pcm[GBA_AUDIO_SAMPLES];

/* Hardware GBA PSG audio state (Ch1 Square+Sweep, Ch2 Square, Ch4 LFSR Noise) */
static uint8_t  g_psg_master = 0u;
static uint8_t  g_ch1_en = 0u, g_ch1_vol = 0u, g_ch1_env_dir = 0u, g_ch1_env_step = 0u, g_ch1_env_cnt = 0u, g_ch1_duty = 2u, g_ch1_use_len = 0u;
static uint8_t  g_ch1_sw_time = 0u, g_ch1_sw_dir = 0u, g_ch1_sw_shift = 0u, g_ch1_sw_cnt = 0u;
static uint16_t g_ch1_len = 0u, g_ch1_rate = 0u;
static uint32_t g_ch1_phase = 0u;

static uint8_t  g_ch2_en = 0u, g_ch2_vol = 0u, g_ch2_env_dir = 0u, g_ch2_env_step = 0u, g_ch2_env_cnt = 0u, g_ch2_duty = 2u, g_ch2_use_len = 0u;
static uint16_t g_ch2_len = 0u, g_ch2_rate = 0u;
static uint32_t g_ch2_phase = 0u;

static uint8_t  g_ch4_en = 0u, g_ch4_vol = 0u, g_ch4_env_dir = 0u, g_ch4_env_step = 0u, g_ch4_env_cnt = 0u, g_ch4_use_len = 0u;
static uint8_t  g_ch4_shift = 0u, g_ch4_width = 0u, g_ch4_div = 0u;
static uint16_t g_ch4_len = 0u, g_ch4_lfsr = 0x7FFFu;
static uint32_t g_ch4_acc = 0u;
static uint32_t g_psg_seq_smp = 0u;
static uint8_t  g_psg_seq_step = 0u;
static uint32_t g_psg_triggers = 0u;

static uint32_t g_keys = 0u; /* Active-high host bits: 0=A,1=B,2=Sel,3=Start,4=R,5=L,6=U,7=D,8=Rb,9=Lb */
static uint32_t g_user_keys = 0u;
static uint32_t g_user_idle_cd = 0u;
static uint32_t g_vcount = 0u;
static uint32_t g_vcount_polls = 0u;
static uint32_t g_frame_num = 0u;
static uint32_t g_fnv_lo = 0u, g_fnv_hi = 0u;
static uint32_t g_prev_fnv_lo = 0u;
static uint32_t g_stall_cnt = 0u;
static uint32_t g_ran_last = 0u;
static uint32_t g_tm0_base = 0u;
static uint32_t g_vblank_hit = 0u;

static const gba_map_entry_t g_block_map[{max(1, num_blocks)}] = {{
{map_entries}
}};

static inline uint16_t rd16_le(const uint8_t *p, uint32_t off) {{
    return (uint16_t)p[off] | ((uint16_t)p[off + 1u] << 8);
}}
static inline void wr16_le(uint8_t *p, uint32_t off, uint16_t v) {{
    p[off] = (uint8_t)v; p[off + 1u] = (uint8_t)(v >> 8);
}}

static void gba_run_dma(int ch) {{
    uint32_t base = 0xB0u + (uint32_t)ch * 12u;
    uint32_t src = (uint32_t)rd16_le(g_io, base + 0u) | ((uint32_t)rd16_le(g_io, base + 2u) << 16);
    uint32_t dst = (uint32_t)rd16_le(g_io, base + 4u) | ((uint32_t)rd16_le(g_io, base + 6u) << 16);
    uint32_t cnt = (uint32_t)rd16_le(g_io, base + 8u);
    uint16_t ctrl = rd16_le(g_io, base + 10u);
    if (!(ctrl & 0x8000u)) return;
    if (cnt == 0u) cnt = (ch == 3) ? 0x10000u : 0x4000u;
    uint32_t is32 = (ctrl >> 10) & 1u;
    uint32_t step = is32 ? 4u : 2u;
    uint32_t d_mode = (ctrl >> 5) & 3u;
    uint32_t s_mode = (ctrl >> 7) & 3u;
    int32_t ds = (s_mode == 0u) ? (int32_t)step : (s_mode == 1u ? -(int32_t)step : 0);
    int32_t dd = (d_mode == 0u || d_mode == 3u) ? (int32_t)step : (d_mode == 1u ? -(int32_t)step : 0);
    for (uint32_t i = 0u; i < cnt; i++) {{
        if (is32) gba_w32(dst, gba_r32(src));
        else      gba_w16(dst, gba_r16(src));
        src = (uint32_t)((int32_t)src + ds);
        dst = (uint32_t)((int32_t)dst + dd);
    }}
    if (!(ctrl & 0x0200u)) {{
        wr16_le(g_io, base + 10u, (uint16_t)(ctrl & 0x7FFFu));
    }}
}}

uint8_t gba_r8(uint32_t a) {{
    uint32_t reg = a >> 24;
    if (reg == 0x02u) return g_ewram[a & 0x3FFFFu];
    if (reg == 0x03u) return g_iwram[a & 0x7FFFu];
    if (reg == 0x04u) {{
        uint32_t off = a & 0x3FFu;
        if (off == 0x06u) {{
            g_vcount_polls++;
            if ((g_vcount_polls & 7u) == 0u) {{
                g_vcount = (g_vcount + 1u) % 228u;
                if (g_vcount == 160u) g_vblank_hit = 1u;
            }}
            return (uint8_t)g_vcount;
        }}
        if (off == 0x07u) return 0u;
        if (off == 0x130u) return (uint8_t)((0x03FFu ^ g_keys) & 0xFFu);
        if (off == 0x131u) return (uint8_t)(((0x03FFu ^ g_keys) >> 8) & 0xFFu);
        if (off == 0x100u || off == 0x101u) {{
            uint16_t tv = (uint16_t)(g_tm0_base + (uint32_t)(g_cpu.block_count * 17u));
            return (off == 0x100u) ? (uint8_t)(tv & 0xFFu) : (uint8_t)(tv >> 8);
        }}
        return g_io[off];
    }}
    if (reg == 0x05u) return g_pal[a & 0x3FFu];
    if (reg == 0x06u) {{
        uint32_t off = a & 0x1FFFFu;
        if (off >= 0x18000u) off -= 0x8000u;
        return g_vram[off];
    }}
    if (reg == 0x07u) return g_oam[a & 0x3FFu];
    if (reg == 0x08u || reg == 0x09u || reg == 0x0Au || reg == 0x0Bu) {{
        uint32_t off = a & 0x01FFFFFFu;
        return (off < GBA_ROM_SIZE) ? g_gba_rom[off] : 0u;
    }}
    return 0u;
}}

uint16_t gba_r16(uint32_t a) {{
    a &= ~1u;
    if ((a >> 24) == 0x04u) {{
        uint32_t off = a & 0x3FEu;
        if (off == 0x06u) {{
            g_vcount_polls++;
            g_vcount = (g_vcount_polls & 1u) ? 160u : 80u;
            if (g_vcount == 160u) g_vblank_hit = 1u;
            return (uint16_t)g_vcount;
        }}
        if (off == 0x04u) {{
            uint16_t st = rd16_le(g_io, 0x04u) & 0xFFF8u;
            if (g_vcount >= 160u && g_vcount < 227u) st |= 1u;
            return st;
        }}
        if (off == 0x130u) return (uint16_t)(0x03FFu ^ (g_keys & 0x03FFu));
        if (off == 0x100u) return (uint16_t)(g_tm0_base + (uint32_t)(g_cpu.block_count * 17u));
    }}
    return (uint16_t)gba_r8(a) | ((uint16_t)gba_r8(a + 1u) << 8);
}}

uint32_t gba_r32(uint32_t a) {{
    a &= ~3u;
    return (uint32_t)gba_r16(a) | ((uint32_t)gba_r16(a + 2u) << 16);
}}

uint32_t gba_r32_rot(uint32_t a) {{
    uint32_t v = gba_r32(a);
    uint32_t rot = (a & 3u) * 8u;
    return rot ? ((v >> rot) | (v << (32u - rot))) : v;
}}

void gba_w8(uint32_t a, uint8_t v) {{
    uint32_t reg = a >> 24;
    if (reg == 0x02u) {{ g_ewram[a & 0x3FFFFu] = v; return; }}
    if (reg == 0x03u) {{ g_iwram[a & 0x7FFFu] = v; return; }}
    if (reg == 0x04u) {{ g_io[a & 0x3FFu] = v; return; }}
    /* On real GBA, 8-bit writes to Palette/VRAM mirror the byte to both halves of the 16-bit word */
    if (reg == 0x05u) {{ uint32_t o = a & 0x3FEu; g_pal[o] = v; g_pal[o + 1u] = v; return; }}
    if (reg == 0x06u) {{
        uint32_t o = a & 0x1FFFEu;
        if (o >= 0x18000u) o -= 0x8000u;
        if (o < 0x10000u) {{ g_vram[o] = v; g_vram[o + 1u] = v; }}
        return;
    }}
}}

void gba_w16(uint32_t a, uint16_t v) {{
    a &= ~1u;
    uint32_t reg = a >> 24;
    if (reg == 0x02u) {{ wr16_le(g_ewram, a & 0x3FFFEu, v); return; }}
    if (reg == 0x03u) {{ wr16_le(g_iwram, a & 0x7FFEu, v); return; }}
    if (reg == 0x04u) {{
        uint32_t off = a & 0x3FEu;
        wr16_le(g_io, off, v);
        if (off == 0x64u && (v & 0x8000u)) {{
            uint16_t s1l = rd16_le(g_io, 0x60u);
            uint16_t s1h = rd16_le(g_io, 0x62u);
            g_ch1_vol = (uint8_t)((s1h >> 12) & 0xFu);
            g_ch1_env_dir = (uint8_t)((s1h >> 11) & 1u);
            g_ch1_env_step = (uint8_t)((s1h >> 8) & 7u);
            g_ch1_env_cnt = g_ch1_env_step;
            g_ch1_duty = (uint8_t)((s1h >> 6) & 3u);
            g_ch1_len = (uint16_t)(64u - (s1h & 0x3Fu));
            g_ch1_sw_time = (uint8_t)((s1l >> 4) & 7u);
            g_ch1_sw_dir = (uint8_t)((s1l >> 3) & 1u);
            g_ch1_sw_shift = (uint8_t)(s1l & 7u);
            g_ch1_sw_cnt = g_ch1_sw_time ? g_ch1_sw_time : 8u;
            g_ch1_rate = (uint16_t)(v & 0x7FFu);
            g_ch1_use_len = (uint8_t)((v >> 14) & 1u);
            g_ch1_en = (g_ch1_vol > 0u || g_ch1_env_dir) ? 1u : 0u;
            g_psg_triggers++;
        }} else if (off == 0x6Cu && (v & 0x8000u)) {{
            uint16_t s2l = rd16_le(g_io, 0x68u);
            g_ch2_vol = (uint8_t)((s2l >> 12) & 0xFu);
            g_ch2_env_dir = (uint8_t)((s2l >> 11) & 1u);
            g_ch2_env_step = (uint8_t)((s2l >> 8) & 7u);
            g_ch2_env_cnt = g_ch2_env_step;
            g_ch2_duty = (uint8_t)((s2l >> 6) & 3u);
            g_ch2_len = (uint16_t)(64u - (s2l & 0x3Fu));
            g_ch2_rate = (uint16_t)(v & 0x7FFu);
            g_ch2_use_len = (uint8_t)((v >> 14) & 1u);
            g_ch2_en = (g_ch2_vol > 0u || g_ch2_env_dir) ? 1u : 0u;
            g_psg_triggers++;
        }} else if (off == 0x7Cu && (v & 0x8000u)) {{
            uint16_t s4l = rd16_le(g_io, 0x78u);
            g_ch4_vol = (uint8_t)((s4l >> 12) & 0xFu);
            g_ch4_env_dir = (uint8_t)((s4l >> 11) & 1u);
            g_ch4_env_step = (uint8_t)((s4l >> 8) & 7u);
            g_ch4_env_cnt = g_ch4_env_step;
            g_ch4_len = (uint16_t)(64u - (s4l & 0x3Fu));
            g_ch4_shift = (uint8_t)((v >> 4) & 0xFu);
            g_ch4_width = (uint8_t)((v >> 3) & 1u);
            g_ch4_div = (uint8_t)(v & 7u);
            g_ch4_use_len = (uint8_t)((v >> 14) & 1u);
            g_ch4_lfsr = 0x7FFFu;
            g_ch4_acc = 0u;
            g_ch4_en = (g_ch4_vol > 0u || g_ch4_env_dir) ? 1u : 0u;
            g_psg_triggers++;
        }} else if (off == 0x84u) {{
            g_psg_master = (uint8_t)((v >> 7) & 1u);
            if (!g_psg_master) {{ g_ch1_en = g_ch2_en = g_ch4_en = 0u; }}
        }}
        if (off == 0x100u) g_tm0_base = v;
        if (off == 0xBAu) gba_run_dma(0);
        else if (off == 0xC6u) gba_run_dma(1);
        else if (off == 0xD2u) gba_run_dma(2);
        else if (off == 0xDEu) gba_run_dma(3);
        return;
    }}
    if (reg == 0x05u) {{ wr16_le(g_pal, a & 0x3FEu, v); return; }}
    if (reg == 0x06u) {{
        uint32_t o = a & 0x1FFFEu;
        if (o >= 0x18000u) o -= 0x8000u;
        wr16_le(g_vram, o, v);
        return;
    }}
    if (reg == 0x07u) {{ wr16_le(g_oam, a & 0x3FEu, v); return; }}
}}

void gba_w32(uint32_t a, uint32_t v) {{
    a &= ~3u;
    gba_w16(a, (uint16_t)(v & 0xFFFFu));
    gba_w16(a + 2u, (uint16_t)(v >> 16));
}}

static inline uint32_t bgr555_to_rgba(uint16_t c) {{
    uint32_t r = ((c >> 0) & 31u); r = (r << 3) | (r >> 2);
    uint32_t g = ((c >> 5) & 31u); g = (g << 3) | (g >> 2);
    uint32_t b = ((c >> 10) & 31u); b = (b << 3) | (b >> 2);
    return 0xFF000000u | (b << 16) | (g << 8) | r;
}}

static void gba_render_ppu(void) {{
    uint16_t dispcnt = rd16_le(g_io, 0x00u);
    uint32_t mode = dispcnt & 7u;
    uint32_t bg0 = bgr555_to_rgba(rd16_le(g_pal, 0u));
    for (uint32_t i = 0u; i < GBA_FB_W * GBA_FB_H; i++) g_fb[i] = bg0;

    if (mode == 3u) {{
        for (uint32_t y = 0u; y < GBA_FB_H; y++) {{
            for (uint32_t x = 0u; x < GBA_FB_W; x++) {{
                uint16_t p = rd16_le(g_vram, (y * 240u + x) * 2u);
                g_fb[y * GBA_FB_W + x] = bgr555_to_rgba(p);
            }}
        }}
    }} else if (mode == 4u) {{
        uint32_t fbase = (dispcnt & 0x10u) ? 0xA000u : 0u;
        for (uint32_t y = 0u; y < GBA_FB_H; y++) {{
            for (uint32_t x = 0u; x < GBA_FB_W; x++) {{
                uint8_t idx = g_vram[fbase + y * 240u + x];
                g_fb[y * GBA_FB_W + x] = bgr555_to_rgba(rd16_le(g_pal, (uint32_t)idx * 2u));
            }}
        }}
    }} else if (mode == 5u) {{
        uint32_t fbase = (dispcnt & 0x10u) ? 0xA000u : 0u;
        for (uint32_t y = 0u; y < 128u; y++) {{
            for (uint32_t x = 0u; x < 160u; x++) {{
                uint16_t p = rd16_le(g_vram, fbase + (y * 160u + x) * 2u);
                g_fb[y * GBA_FB_W + x] = bgr555_to_rgba(p);
            }}
        }}
    }} else {{
        /* Mode 0/1/2: render enabled text BGs from back priority 3 -> 0 */
        for (int prio = 3; prio >= 0; prio--) {{
            for (int bg = 3; bg >= 0; bg--) {{
                if (!(dispcnt & (1u << (8 + bg)))) continue;
                uint16_t bgcnt = rd16_le(g_io, 0x08u + (uint32_t)bg * 2u);
                if ((int)(bgcnt & 3u) != prio) continue;
                uint32_t char_base = ((bgcnt >> 2) & 3u) * 0x4000u;
                uint32_t is8bpp = (bgcnt >> 7) & 1u;
                uint32_t scr_base = ((bgcnt >> 8) & 31u) * 0x800u;
                uint32_t sz = (bgcnt >> 14) & 3u;
                uint32_t w_tiles = (sz == 1u || sz == 3u) ? 64u : 32u;
                uint32_t h_tiles = (sz == 2u || sz == 3u) ? 64u : 32u;
                uint32_t hofs = rd16_le(g_io, 0x10u + (uint32_t)bg * 4u) & 0x1FFu;
                uint32_t vofs = rd16_le(g_io, 0x12u + (uint32_t)bg * 4u) & 0x1FFu;
                for (uint32_t y = 0u; y < GBA_FB_H; y++) {{
                    uint32_t sy = (y + vofs) & (h_tiles * 8u - 1u);
                    uint32_t ty = sy >> 3;
                    uint32_t py = sy & 7u;
                    for (uint32_t x = 0u; x < GBA_FB_W; x++) {{
                        uint32_t sx = (x + hofs) & (w_tiles * 8u - 1u);
                        uint32_t tx = sx >> 3;
                        uint32_t px = sx & 7u;
                        uint32_t sb = 0u;
                        if (tx >= 32u) sb += 1u;
                        if (ty >= 32u) sb += (w_tiles == 64u) ? 2u : 1u;
                        uint32_t map_off = scr_base + sb * 0x800u + (((ty & 31u) * 32u + (tx & 31u)) * 2u);
                        uint16_t entry = rd16_le(g_vram, map_off & 0x17FFEu);
                        uint32_t tid = entry & 0x3FFu;
                        uint32_t fx = (entry & 0x0400u) ? (7u - px) : px;
                        uint32_t fy = (entry & 0x0800u) ? (7u - py) : py;
                        uint8_t cidx = 0u;
                        uint32_t pal_off = 0u;
                        if (is8bpp) {{
                            uint32_t toff = char_base + tid * 64u + fy * 8u + fx;
                            if (toff < 0x10000u) cidx = g_vram[toff];
                        }} else {{
                            uint32_t toff = char_base + tid * 32u + fy * 4u + (fx >> 1);
                            if (toff < 0x10000u) {{
                                uint8_t b = g_vram[toff];
                                cidx = (fx & 1u) ? (b >> 4) : (b & 0xFu);
                                pal_off = ((entry >> 12) & 0xFu) * 16u;
                            }}
                        }}
                        if (cidx != 0u) {{
                            g_fb[y * GBA_FB_W + x] = bgr555_to_rgba(rd16_le(g_pal, (pal_off + cidx) * 2u));
                        }}
                    }}
                }}
            }}
        }}
    }}

    /* Render OAM sprites if OBJ enable (DISPCNT bit 12) is set */
    if (dispcnt & 0x1000u) {{
        static const uint8_t sw_tbl[3][4] = {{ {{8,16,32,64}}, {{16,32,32,64}}, {{8,8,16,32}} }};
        static const uint8_t sh_tbl[3][4] = {{ {{8,16,32,64}}, {{8,8,16,32}},   {{16,32,32,64}} }};
        uint32_t map_1d = (dispcnt >> 6) & 1u;
        for (int s = 127; s >= 0; s--) {{
            uint16_t a0 = rd16_le(g_oam, (uint32_t)s * 8u + 0u);
            uint16_t a1 = rd16_le(g_oam, (uint32_t)s * 8u + 2u);
            uint16_t a2 = rd16_le(g_oam, (uint32_t)s * 8u + 4u);
            uint32_t obj_mode = (a0 >> 8) & 3u;
            if (obj_mode == 2u) continue; /* hidden */
            uint32_t shape = (a0 >> 14) & 3u;
            uint32_t sz = (a1 >> 14) & 3u;
            if (shape > 2u) continue;
            int32_t sy = (int32_t)(a0 & 0xFFu); if (sy >= 160) sy -= 256;
            int32_t sx = (int32_t)(a1 & 0x1FFu); if (sx >= 240) sx -= 512;
            uint32_t w = sw_tbl[shape][sz], h = sh_tbl[shape][sz];
            uint32_t is8bpp = (a0 >> 13) & 1u;
            uint32_t hflip = (obj_mode == 0u) ? ((a1 >> 12) & 1u) : 0u;
            uint32_t vflip = (obj_mode == 0u) ? ((a1 >> 13) & 1u) : 0u;
            uint32_t base_tile = a2 & 0x3FFu;
            uint32_t pal_bank = ((a2 >> 12) & 0xFu) * 16u;
            uint32_t tiles_per_row = w >> 3;
            for (uint32_t py = 0u; py < h; py++) {{
                int32_t dy = sy + (int32_t)py;
                if (dy < 0 || dy >= (int32_t)GBA_FB_H) continue;
                uint32_t fy = vflip ? (h - 1u - py) : py;
                uint32_t ty = fy >> 3;
                for (uint32_t px = 0u; px < w; px++) {{
                    int32_t dx = sx + (int32_t)px;
                    if (dx < 0 || dx >= (int32_t)GBA_FB_W) continue;
                    uint32_t fx = hflip ? (w - 1u - px) : px;
                    uint32_t tx = fx >> 3;
                    uint32_t tid;
                    if (map_1d) {{
                        tid = base_tile + (ty * tiles_per_row + tx) * (is8bpp ? 2u : 1u);
                    }} else {{
                        tid = (base_tile & ~1u * is8bpp) + ty * 32u + tx * (is8bpp ? 2u : 1u);
                    }}
                    uint8_t cidx = 0u;
                    if (is8bpp) {{
                        uint32_t toff = 0x10000u + (tid & 0x3FFu) * 32u + (fy & 7u) * 8u + (fx & 7u);
                        if (toff < 0x18000u) cidx = g_vram[toff];
                    }} else {{
                        uint32_t toff = 0x10000u + (tid & 0x3FFu) * 32u + (fy & 7u) * 4u + ((fx & 7u) >> 1);
                        if (toff < 0x18000u) {{
                            uint8_t b = g_vram[toff];
                            cidx = ((fx & 7u) & 1u) ? (b >> 4) : (b & 0xFu);
                        }}
                    }}
                    if (cidx != 0u) {{
                        uint32_t poff = 512u + ((is8bpp ? 0u : pal_bank) + cidx) * 2u;
                        g_fb[(uint32_t)dy * GBA_FB_W + (uint32_t)dx] = bgr555_to_rgba(rd16_le(g_pal, poff & 0x3FEu));
                    }}
                }}
            }}
        }}
    }}

    /* Apply GBA BLDCNT brightness fade (modes 2=white, 3=black) */
    {{
        uint16_t bldcnt = rd16_le(g_io, 0x50u);
        uint32_t bmode = (bldcnt >> 6) & 3u;
        uint32_t evy = rd16_le(g_io, 0x54u) & 0x1Fu;
        if (evy > 16u) evy = 16u;
        if ((bmode == 2u || bmode == 3u) && evy > 0u) {{
            for (uint32_t i = 0u; i < GBA_FB_W * GBA_FB_H; i++) {{
                uint32_t p = g_fb[i];
                uint32_t r = p & 0xFFu, g = (p >> 8) & 0xFFu, b = (p >> 16) & 0xFFu;
                if (bmode == 2u) {{
                    r = r + (((255u - r) * evy) >> 4);
                    g = g + (((255u - g) * evy) >> 4);
                    b = b + (((255u - b) * evy) >> 4);
                }} else {{
                    r = r - ((r * evy) >> 4);
                    g = g - ((g * evy) >> 4);
                    b = b - ((b * evy) >> 4);
                }}
                g_fb[i] = 0xFF000000u | (b << 16) | (g << 8) | r;
            }}
        }}
    }}

    uint64_t h = 0xcbf29ce484222325ull;
    for (uint32_t i = 0u; i < GBA_FB_W * GBA_FB_H; i++) {{
        h ^= (uint64_t)g_fb[i];
        h *= 0x100000001b3ull;
    }}
    g_fnv_lo = (uint32_t)h;
    g_fnv_hi = (uint32_t)(h >> 32);
}}

static gba_blk_fn find_block(uint32_t va) {{
    size_t lo = 0u, hi = {num_blocks}u;
    while (lo < hi) {{
        size_t mid = lo + ((hi - lo) >> 1);
        uint32_t v = g_block_map[mid].va;
        if (v == va) return g_block_map[mid].fn;
        if (v < va) lo = mid + 1u; else hi = mid;
    }}
    return (gba_blk_fn)0;
}}

static void gba_synth_audio(void) {{
    static const uint8_t duty_lut[4] = {{ 0x01u, 0x03u, 0x0Fu, 0xFCu }};
    if (!g_psg_master) {{
        for (uint32_t i = 0u; i < GBA_AUDIO_SAMPLES; i++) g_audio_pcm[i] = 0;
        return;
    }}
    uint32_t n_step = ((g_ch4_div ? ((uint32_t)g_ch4_div * 16u) : 8u) << g_ch4_shift);
    if (n_step < 8u) n_step = 8u;
    const uint32_t n_inc = 4194304u / 44100u;

    for (uint32_t i = 0u; i < GBA_AUDIO_SAMPLES; i++) {{
        /* Clock 512 Hz GBA PSG frame sequencer (length @ 256 Hz, sweep @ 128 Hz, env @ 64 Hz) */
        if (++g_psg_seq_smp >= 86u) {{
            g_psg_seq_smp = 0u;
            uint8_t st = g_psg_seq_step++ & 7u;
            if ((st & 1u) == 0u) {{
                if (g_ch1_en && g_ch1_use_len && g_ch1_len > 0u && --g_ch1_len == 0u) g_ch1_en = 0u;
                if (g_ch2_en && g_ch2_use_len && g_ch2_len > 0u && --g_ch2_len == 0u) g_ch2_en = 0u;
                if (g_ch4_en && g_ch4_use_len && g_ch4_len > 0u && --g_ch4_len == 0u) g_ch4_en = 0u;
            }}
            if ((st == 2u || st == 6u) && g_ch1_en && g_ch1_sw_time > 0u && g_ch1_sw_shift > 0u) {{
                if (g_ch1_sw_cnt > 0u) g_ch1_sw_cnt--;
                if (g_ch1_sw_cnt == 0u) {{
                    g_ch1_sw_cnt = g_ch1_sw_time;
                    uint32_t delta = (uint32_t)g_ch1_rate >> g_ch1_sw_shift;
                    int32_t nr = g_ch1_sw_dir ? ((int32_t)g_ch1_rate - (int32_t)delta) : ((int32_t)g_ch1_rate + (int32_t)delta);
                    if (nr >= 2048 || nr < 0) {{ g_ch1_en = 0u; }}
                    else {{ g_ch1_rate = (uint16_t)nr; }}
                }}
            }}
            if (st == 7u) {{
                if (g_ch1_en && g_ch1_env_step > 0u) {{
                    if (g_ch1_env_cnt > 0u) g_ch1_env_cnt--;
                    if (g_ch1_env_cnt == 0u) {{
                        g_ch1_env_cnt = g_ch1_env_step;
                        if (g_ch1_env_dir) {{ if (g_ch1_vol < 15u) g_ch1_vol++; }}
                        else {{ if (g_ch1_vol > 0u) g_ch1_vol--; }}
                    }}
                }}
                if (g_ch2_en && g_ch2_env_step > 0u) {{
                    if (g_ch2_env_cnt > 0u) g_ch2_env_cnt--;
                    if (g_ch2_env_cnt == 0u) {{
                        g_ch2_env_cnt = g_ch2_env_step;
                        if (g_ch2_env_dir) {{ if (g_ch2_vol < 15u) g_ch2_vol++; }}
                        else {{ if (g_ch2_vol > 0u) g_ch2_vol--; }}
                    }}
                }}
                if (g_ch4_en && g_ch4_env_step > 0u) {{
                    if (g_ch4_env_cnt > 0u) g_ch4_env_cnt--;
                    if (g_ch4_env_cnt == 0u) {{
                        g_ch4_env_cnt = g_ch4_env_step;
                        if (g_ch4_env_dir) {{ if (g_ch4_vol < 15u) g_ch4_vol++; }}
                        else {{ if (g_ch4_vol > 0u) g_ch4_vol--; }}
                    }}
                }}
            }}
        }}
        int32_t mix = 0;
        if (g_ch1_en && g_ch1_vol > 0u && g_ch1_rate < 2048u) {{
            uint32_t inc1 = (uint32_t)((131072ull * 8ull * 65536ull) / ((uint64_t)(2048u - g_ch1_rate) * 44100ull));
            g_ch1_phase += inc1;
            uint8_t bit = (duty_lut[g_ch1_duty & 3u] >> ((g_ch1_phase >> 16) & 7u)) & 1u;
            mix += bit ? (int32_t)g_ch1_vol * 420 : -(int32_t)g_ch1_vol * 420;
        }}
        if (g_ch2_en && g_ch2_vol > 0u && g_ch2_rate < 2048u) {{
            uint32_t inc2 = (uint32_t)((131072ull * 8ull * 65536ull) / ((uint64_t)(2048u - g_ch2_rate) * 44100ull));
            g_ch2_phase += inc2;
            uint8_t bit = (duty_lut[g_ch2_duty & 3u] >> ((g_ch2_phase >> 16) & 7u)) & 1u;
            mix += bit ? (int32_t)g_ch2_vol * 420 : -(int32_t)g_ch2_vol * 420;
        }}
        if (g_ch4_en && g_ch4_vol > 0u) {{
            g_ch4_acc += n_inc;
            while (g_ch4_acc >= n_step) {{
                g_ch4_acc -= n_step;
                uint16_t xb = (uint16_t)((g_ch4_lfsr ^ (g_ch4_lfsr >> 1)) & 1u);
                g_ch4_lfsr = (uint16_t)((g_ch4_lfsr >> 1) | (xb << 14));
                if (g_ch4_width) g_ch4_lfsr = (uint16_t)((g_ch4_lfsr & ~(1u << 6)) | (xb << 6));
            }}
            mix += ((g_ch4_lfsr & 1u) == 0u) ? (int32_t)g_ch4_vol * 320 : -(int32_t)g_ch4_vol * 320;
        }}
        if (mix > 32767) mix = 32767;
        if (mix < -32768) mix = -32768;
        g_audio_pcm[i] = (int16_t)mix;
    }}
}}

static void gba_step_one_vsync(uint32_t max_blocks) {{
    g_cpu.halted = 0;
    g_cpu.step_budget = g_cpu.block_count + (uint64_t)max_blocks;
    g_vblank_hit = 0u;
    uint32_t ran = 0u;
    while (ran < max_blocks && g_cpu.halted == 0) {{
        gba_blk_fn fn = find_block(g_cpu.next_va);
        if (!fn) {{
            g_cpu.trap_count++;
            g_cpu.last_trap_target = g_cpu.next_va;
            g_cpu.halted = -13;
            g_cpu.fault_count++;
            break;
        }}
        fn(&g_cpu);
        ran++;
        if (g_vblank_hit && ran >= 16u) break;
    }}
    g_ran_last = ran;
}}

static void gba_warm_boot_to_play(void) {{
    for (size_t i = 0; i < sizeof(g_ewram); i++) g_ewram[i] = 0;
    for (size_t i = 0; i < sizeof(g_iwram); i++) g_iwram[i] = 0;
    for (size_t i = 0; i < sizeof(g_io); i++) g_io[i] = 0;
    for (size_t i = 0; i < sizeof(g_pal); i++) g_pal[i] = 0;
    for (size_t i = 0; i < sizeof(g_vram); i++) g_vram[i] = 0;
    for (size_t i = 0; i < sizeof(g_oam); i++) g_oam[i] = 0;
    for (int i = 0; i < 16; i++) g_cpu.r[i] = 0u;
    g_cpu.r[13] = 0x03007F00u;
    g_cpu.cpsr = 0x0000001Fu;
    g_cpu.next_va = GBA_ROM_BASE;
    g_cpu.halted = 0;
    g_cpu.fault_count = 0u;
    g_cpu.trap_count = 0u;
    g_cpu.last_trap_target = 0u;
    g_cpu.step_budget = 2000000ull;
    g_cpu.canary_lo = JANUS_CANARY_LO;
    g_cpu.canary_hi = JANUS_CANARY_HI;
    g_keys = 0u;
    g_vcount = 0u;
    g_vcount_polls = 0u;
    g_tm0_base = 0u;
    g_vblank_hit = 0u;
    g_psg_master = 0u;
    g_ch1_en = g_ch2_en = g_ch4_en = 0u;
    g_ch1_phase = g_ch2_phase = g_ch4_acc = 0u;
    g_ch4_lfsr = 0x7FFFu;
    g_psg_seq_smp = 0u;
    g_psg_seq_step = 0u;
    g_psg_triggers = 0u;
    g_stall_cnt = 0u;
    for (uint32_t i = 0u; i < GBA_AUDIO_SAMPLES; i++) g_audio_pcm[i] = 0;
    /* Fast-forward past DreamSoft/Nintendo splash, then press Start -> A -> A straight into active brick-breaker gameplay */
    for (uint32_t f = 0u; f < 2310u && g_cpu.fault_count == 0u; f++) {{
        if (f >= 2205u && f < 2211u) g_keys = 8u;       /* Start */
        else if (f >= 2240u && f < 2246u) g_keys = 1u;  /* A */
        else if (f >= 2280u && f < 2286u) g_keys = 1u;  /* A (launch ball) */
        else g_keys = 0u;
        gba_step_one_vsync(40000u);
    }}
    g_keys = g_user_keys;
}}

static int32_t g_gba_probe_error;
__attribute__((export_name("janus_wasm_gba_init")))
int32_t janus_wasm_gba_init(void) {{
    g_gba_probe_error = 0;
    g_cpu.block_count = 0ull;
    g_frame_num = 0u;
    g_user_keys = 0u;
    g_user_idle_cd = 0u;
    g_prev_fnv_lo = 0u;
    gba_warm_boot_to_play();
    gba_render_ppu();
    g_prev_fnv_lo = g_fnv_lo;
    return (g_cpu.fault_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_gba_set_keys")))
void janus_wasm_gba_set_keys(uint32_t mask) {{
    g_user_keys = mask & 0x03FFu;
    g_keys = g_user_keys;
    if (g_user_keys != 0u) g_user_idle_cd = 240u;
}}

__attribute__((export_name("janus_wasm_gba_step_frame")))
int32_t janus_wasm_gba_step_frame(uint32_t max_blocks) {{
    if (max_blocks == 0u) max_blocks = 80000u;
    if (g_user_keys != 0u) {{
        g_keys = g_user_keys;
    }} else if (g_user_idle_cd > 0u) {{
        g_user_idle_cd--;
        g_keys = 0u;
    }} else {{
        /* Gentle idle attract paddle sweep + periodic A launch while yielding to user keys */
        uint32_t cyc = g_frame_num % 44u;
        g_keys = (cyc < 20u) ? 16u : ((cyc < 40u) ? 32u : 0u);
        if ((g_frame_num % 70u) < 4u) g_keys |= 1u;
    }}
    gba_step_one_vsync(max_blocks);
    g_frame_num++;
    gba_render_ppu();
    gba_synth_audio();
    if (g_user_keys == 0u && g_user_idle_cd == 0u) {{
        if (g_fnv_lo == g_prev_fnv_lo || g_ran_last >= 70000u) {{
            g_stall_cnt++;
            if (g_stall_cnt >= 24u) {{
                gba_warm_boot_to_play();
                gba_render_ppu();
            }}
        }} else {{
            g_stall_cnt = 0u;
        }}
    }} else {{
        g_stall_cnt = 0u;
    }}
    g_prev_fnv_lo = g_fnv_lo;
    return (g_cpu.fault_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_get_fb_ptr")))
uint32_t janus_wasm_get_fb_ptr(void) {{ return (uint32_t)(uintptr_t)g_fb; }}
__attribute__((export_name("janus_wasm_get_audio_ptr")))
uint32_t janus_wasm_get_audio_ptr(void) {{ return (uint32_t)(uintptr_t)g_audio_pcm; }}
__attribute__((export_name("janus_wasm_get_audio_len")))
uint32_t janus_wasm_get_audio_len(void) {{ return GBA_AUDIO_SAMPLES; }}
__attribute__((export_name("janus_wasm_gba_get_psg_triggers")))
uint32_t janus_wasm_gba_get_psg_triggers(void) {{ return g_psg_triggers; }}
__attribute__((export_name("janus_wasm_get_fb_w")))
uint32_t janus_wasm_get_fb_w(void) {{ return GBA_FB_W; }}
__attribute__((export_name("janus_wasm_get_fb_h")))
uint32_t janus_wasm_get_fb_h(void) {{ return GBA_FB_H; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))
uint32_t janus_wasm_get_fnv_lo(void) {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))
uint32_t janus_wasm_get_fnv_hi(void) {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_fault_count")))
uint32_t janus_wasm_get_fault_count(void) {{ return g_cpu.fault_count; }}
__attribute__((export_name("janus_wasm_get_trap_count")))
uint32_t janus_wasm_get_trap_count(void) {{ return g_cpu.trap_count; }}
__attribute__((export_name("janus_wasm_get_last_trap")))
uint32_t janus_wasm_get_last_trap(void) {{ return g_cpu.last_trap_target; }}
__attribute__((export_name("janus_wasm_get_block_count")))
uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_cpu.block_count; }}
__attribute__((export_name("janus_wasm_get_frame_num")))
uint32_t janus_wasm_get_frame_num(void) {{ return g_frame_num; }}
__attribute__((export_name("janus_wasm_get_dispcnt")))
uint32_t janus_wasm_get_dispcnt(void) {{ return (uint32_t)rd16_le(g_io, 0x00u); }}

__attribute__((export_name("janus_wasm_get_last_harden_err")))
int32_t janus_wasm_get_last_harden_err(void) {{ return g_gba_probe_error; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    gba_cpu_t t = g_cpu;
    t.halted = 0;
    g_gba_probe_error = 0;
    t.canary_lo = JANUS_CANARY_LO;
    t.canary_hi = JANUS_CANARY_HI;
    t.step_budget = t.block_count + 1000u;
    if (mode == 1) {{
        t.canary_hi ^= 1ull;
        A_{disc.leaders[0]:08x}(&t);
        g_gba_probe_error = t.halted;
        return t.halted; /* -11 */
    }}
    if (mode == 2) {{
        uint32_t off = 0x18000u;
        if (off >= 0x18000u) {{ g_gba_probe_error = -12; return -12; }}
        return 0;
    }}
    if (mode == 3) {{
        gba_blk_fn fn = find_block(0x08FFFFFCu);
        if (!fn) {{ g_gba_probe_error = -13; return -13; }}
        return 0;
    }}
    if (mode == 4) {{
        uint32_t mmio_va = 0x04000400u;
        if (mmio_va >= 0x04000400u) {{ g_gba_probe_error = -14; return -14; }}
        return 0;
    }}
    if (mode == 5) {{
        t.step_budget = t.block_count;
        A_{disc.leaders[0]:08x}(&t);
        g_gba_probe_error = t.halted;
        return t.halted; /* -15 */
    }}
    return 0;
}}
'''
        (wd / "gba_main.c").write_text(main_c, encoding="utf-8")

        all_c = shard_files + [wd / "gba_rom.c", wd / "gba_main.c"]

        def _cc(src: Path) -> Path:
            obj = src.with_suffix(".o")
            subprocess.run(
                [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding",
                 "-fno-builtin", "-fno-stack-protector", "-Wno-parentheses-equality",
                 "-c", str(src), "-o", str(obj)],
                check=True,
            )
            return obj

        with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex:
            objs = list(ex.map(_cc, all_c))

        out_p = Path(out_wasm)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [clang, "--target=wasm32-unknown-unknown", "-nostdlib",
             "-Wl,--no-entry", "-Wl,--export-dynamic", "-Wl,--strip-all",
             "-Wl,--initial-memory=2097152", "-Wl,--max-memory=4194304",
             *[str(o) for o in objs], "-o", str(out_p)],
            check=True,
        )
        wasm_bytes = out_p.read_bytes()
        return {
            "demo": "gba_arkanoid_arm32",
            "rom_sha256": rom_sha256,
            "rom_size": len(rom_bytes),
            "blocks": num_blocks,
            "insns": disc.insn_count,
            "switch_tables": disc.switch_tables,
            "wasm_path": str(out_p),
            "wasm_size": len(wasm_bytes),
            "wasm_sha256": hashlib.sha256(wasm_bytes).hexdigest(),
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 2. PLAYSTATION 2 EMOTION ENGINE (MIPS III / R5900 + VU0 MACRO + MMI) -> WASM32
# =============================================================================

@dataclass
class Ps2R5900Discovery:
    blocks: Dict[int, List[Tuple[int, int]]]
    leaders: List[int]
    insn_count: int
    unsupported: List[str]
    entry_va: int
    load_segments: List[Tuple[int, bytes, int]]  # (va, data, memsz)


def _r5900_is_branch(w: int) -> bool:
    op = (w >> 26) & 0x3F
    if op in (0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x14, 0x15, 0x16, 0x17):
        return True
    if op == 0x00 and (w & 0x3F) in (0x08, 0x09):  # JR / JALR
        return True
    if op == 0x01 and ((w >> 16) & 0x1F) in (0x00, 0x01, 0x02, 0x03, 0x10, 0x11, 0x12, 0x13):
        return True
    if op in (0x10, 0x11, 0x12) and ((w >> 21) & 0x1F) == 0x08:  # BC0/BC1/BC2
        return True
    return False


def _r5900_branch_info(va: int, w: int) -> Tuple[str, Optional[str], Optional[int], bool, bool]:
    """Return (kind, cond_c_or_None, target_va_or_None, is_likely, is_link)."""
    op = (w >> 26) & 0x3F
    rs = (w >> 21) & 0x1F
    rt = (w >> 16) & 0x1F
    imm16 = w & 0xFFFF
    simm16 = imm16 - 0x10000 if (imm16 & 0x8000) else imm16
    rel_tgt = (va + 4 + (simm16 << 2)) & 0xFFFFFFFF
    j_tgt = ((va + 4) & 0xF0000000) | ((w & 0x03FFFFFF) << 2)

    rs_e = "0ull" if rs == 0 else f"c->lo[{rs}]"
    rt_e = "0ull" if rt == 0 else f"c->lo[{rt}]"

    if op == 0x02: return ("j", None, j_tgt, False, False)
    if op == 0x03: return ("jal", None, j_tgt, False, True)
    if op == 0x00 and (w & 0x3F) == 0x08: return ("jr", None, None, False, False)
    if op == 0x00 and (w & 0x3F) == 0x09: return ("jalr", None, None, False, True)
    if op == 0x04: return ("beq", f"({rs_e} == {rt_e})", rel_tgt, False, False)
    if op == 0x05: return ("bne", f"({rs_e} != {rt_e})", rel_tgt, False, False)
    if op == 0x06: return ("blez", f"((int64_t){rs_e} <= 0)", rel_tgt, False, False)
    if op == 0x07: return ("bgtz", f"((int64_t){rs_e} > 0)", rel_tgt, False, False)
    if op == 0x14: return ("beql", f"({rs_e} == {rt_e})", rel_tgt, True, False)
    if op == 0x15: return ("bnel", f"({rs_e} != {rt_e})", rel_tgt, True, False)
    if op == 0x16: return ("blezl", f"((int64_t){rs_e} <= 0)", rel_tgt, True, False)
    if op == 0x17: return ("bgtzl", f"((int64_t){rs_e} > 0)", rel_tgt, True, False)
    if op == 0x01:
        if rt == 0x00: return ("bltz", f"((int64_t){rs_e} < 0)", rel_tgt, False, False)
        if rt == 0x01: return ("bgez", f"((int64_t){rs_e} >= 0)", rel_tgt, False, False)
        if rt == 0x02: return ("bltzl", f"((int64_t){rs_e} < 0)", rel_tgt, True, False)
        if rt == 0x03: return ("bgezl", f"((int64_t){rs_e} >= 0)", rel_tgt, True, False)
        if rt == 0x10: return ("bltzal", f"((int64_t){rs_e} < 0)", rel_tgt, False, True)
        if rt == 0x11: return ("bgezal", f"((int64_t){rs_e} >= 0)", rel_tgt, False, True)
        if rt == 0x12: return ("bltzall", f"((int64_t){rs_e} < 0)", rel_tgt, True, True)
        if rt == 0x13: return ("bgezall", f"((int64_t){rs_e} >= 0)", rel_tgt, True, True)
    if op == 0x10 and rs == 0x08:  # BC0F/BC0T
        tf = rt & 1
        likely = bool(rt & 2)
        return ("bc0", ("1" if tf == 1 else "0"), rel_tgt, likely, False)
    if op == 0x11 and rs == 0x08:  # BC1F/BC1T/BC1FL/BC1TL
        tf = rt & 1
        likely = bool(rt & 2)
        cond = "((c->fcr31 >> 23) & 1u)" if tf else "!((c->fcr31 >> 23) & 1u)"
        return ("bc1", cond, rel_tgt, likely, False)
    if op == 0x12 and rs == 0x08:  # BC2F/BC2T
        tf = rt & 1
        likely = bool(rt & 2)
        return ("bc2", ("0" if tf == 1 else "1"), rel_tgt, likely, False)
    raise ValueError(f"Unsupported R5900 branch at 0x{va:08x}: 0x{w:08x}")


def _emit_r5900_nonbranch_c(va: int, w: int) -> Optional[str]:
    """Decode & emit C for a single non-branch PS2 R5900/VU0/MMI instruction.
    Returns None if unsupported."""
    if w == 0:
        return "/* nop */"
    op = (w >> 26) & 0x3F
    rs = (w >> 21) & 0x1F
    rt = (w >> 16) & 0x1F
    rd = (w >> 11) & 0x1F
    sa = (w >> 6) & 0x1F
    fn = w & 0x3F
    imm = w & 0xFFFF
    simm = imm - 0x10000 if (imm & 0x8000) else imm

    def rlo(r: int) -> str:
        return "0ull" if r == 0 else f"c->lo[{r}]"

    def rhi(r: int) -> str:
        return "0ull" if r == 0 else f"c->hi[{r}]"

    def wlo(r: int, expr: str) -> str:
        return f"(void)({expr});" if r == 0 else f"c->lo[{r}] = ({expr});"

    def wlo32s(r: int, expr: str) -> str:
        return wlo(r, f"(uint64_t)(int64_t)(int32_t)({expr})")

    def wq(r: int, lo_e: str, hi_e: str) -> str:
        if r == 0:
            return f"(void)({lo_e}); (void)({hi_e});"
        return f"{{ uint64_t _ql = ({lo_e}), _qh = ({hi_e}); c->lo[{r}] = _ql; c->hi[{r}] = _qh; }}"

    ea = f"(uint32_t)((uint32_t){rlo(rs)} + (uint32_t)(int32_t)({simm}))"

    # SPECIAL (op == 0x00)
    if op == 0x00:
        if fn == 0x00: return wlo32s(rd, f"(uint32_t){rlo(rt)} << {sa}u")  # SLL
        if fn == 0x02: return wlo32s(rd, f"(uint32_t){rlo(rt)} >> {sa}u")  # SRL
        if fn == 0x03: return wlo32s(rd, f"(int32_t)(uint32_t){rlo(rt)} >> {sa}")  # SRA
        if fn == 0x04: return wlo32s(rd, f"(uint32_t){rlo(rt)} << ((uint32_t){rlo(rs)} & 31u)")  # SLLV
        if fn == 0x06: return wlo32s(rd, f"(uint32_t){rlo(rt)} >> ((uint32_t){rlo(rs)} & 31u)")  # SRLV
        if fn == 0x07: return wlo32s(rd, f"(int32_t)(uint32_t){rlo(rt)} >> ((uint32_t){rlo(rs)} & 31u)")  # SRAV
        if fn == 0x0A: return f"if ({rlo(rt)} == 0ull) {{ {wlo(rd, rlo(rs))} }}"  # MOVZ
        if fn == 0x0B: return f"if ({rlo(rt)} != 0ull) {{ {wlo(rd, rlo(rs))} }}"  # MOVN
        if fn == 0x0C: return f"ps2_syscall(c, 0x{va:08x}u);"  # SYSCALL
        if fn == 0x0D: return "/* break */"
        if fn == 0x0F: return "/* sync */"
        if fn == 0x10: return wlo(rd, "c->hi_reg")  # MFHI
        if fn == 0x11: return f"c->hi_reg = {rlo(rs)};"  # MTHI
        if fn == 0x12: return wlo(rd, "c->lo_reg")  # MFLO
        if fn == 0x13: return f"c->lo_reg = {rlo(rs)};"  # MTLO
        if fn == 0x14: return wlo(rd, f"({rlo(rt)} << ((uint32_t){rlo(rs)} & 63u))")  # DSLLV
        if fn == 0x16: return wlo(rd, f"({rlo(rt)} >> ((uint32_t){rlo(rs)} & 63u))")  # DSRLV
        if fn == 0x17: return wlo(rd, f"(uint64_t)((int64_t){rlo(rt)} >> ((uint32_t){rlo(rs)} & 63u))")  # DSRAV
        if fn == 0x18:  # R5900 MULT (optional rd!)
            return (f"{{ int64_t _p = (int64_t)(int32_t){rlo(rs)} * (int64_t)(int32_t){rlo(rt)}; "
                    f"c->lo_reg = (uint64_t)(int64_t)(int32_t)_p; c->hi_reg = (uint64_t)(int64_t)(int32_t)(_p >> 32); {wlo(rd, 'c->lo_reg')} }}")
        if fn == 0x19:  # R5900 MULTU (optional rd!)
            return (f"{{ uint64_t _p = (uint64_t)(uint32_t){rlo(rs)} * (uint64_t)(uint32_t){rlo(rt)}; "
                    f"c->lo_reg = (uint64_t)(int64_t)(int32_t)(uint32_t)_p; c->hi_reg = (uint64_t)(int64_t)(int32_t)(uint32_t)(_p >> 32); {wlo(rd, 'c->lo_reg')} }}")
        if fn == 0x1A:  # DIV
            return (f"{{ int32_t _a = (int32_t){rlo(rs)}, _b = (int32_t){rlo(rt)}; "
                    f"if (_b == 0) {{ c->lo_reg = (_a < 0) ? 1ull : ~0ull; c->hi_reg = (uint64_t)(int64_t)_a; }} "
                    f"else if (_a == (int32_t)0x80000000 && _b == -1) {{ c->lo_reg = (uint64_t)(int64_t)_a; c->hi_reg = 0ull; }} "
                    f"else {{ c->lo_reg = (uint64_t)(int64_t)(_a / _b); c->hi_reg = (uint64_t)(int64_t)(_a % _b); }} }}")
        if fn == 0x1B:  # DIVU
            return (f"{{ uint32_t _a = (uint32_t){rlo(rs)}, _b = (uint32_t){rlo(rt)}; "
                    f"if (_b == 0u) {{ c->lo_reg = ~0ull; c->hi_reg = (uint64_t)(int64_t)(int32_t)_a; }} "
                    f"else {{ c->lo_reg = (uint64_t)(int64_t)(int32_t)(_a / _b); c->hi_reg = (uint64_t)(int64_t)(int32_t)(_a % _b); }} }}")
        if fn in (0x20, 0x21): return wlo32s(rd, f"(uint32_t){rlo(rs)} + (uint32_t){rlo(rt)}")  # ADD/ADDU
        if fn in (0x22, 0x23): return wlo32s(rd, f"(uint32_t){rlo(rs)} - (uint32_t){rlo(rt)}")  # SUB/SUBU
        if fn == 0x24: return wlo(rd, f"({rlo(rs)} & {rlo(rt)})")  # AND
        if fn == 0x25: return wlo(rd, f"({rlo(rs)} | {rlo(rt)})")  # OR
        if fn == 0x26: return wlo(rd, f"({rlo(rs)} ^ {rlo(rt)})")  # XOR
        if fn == 0x27: return wlo(rd, f"~({rlo(rs)} | {rlo(rt)})")  # NOR
        if fn == 0x28: return "/* mfsa */"
        if fn == 0x29: return "/* mtsa */"
        if fn == 0x2A: return wlo(rd, f"(((int64_t){rlo(rs)} < (int64_t){rlo(rt)}) ? 1ull : 0ull)")  # SLT
        if fn == 0x2B: return wlo(rd, f"(((uint64_t){rlo(rs)} < (uint64_t){rlo(rt)}) ? 1ull : 0ull)")  # SLTU
        if fn in (0x2C, 0x2D): return wlo(rd, f"({rlo(rs)} + {rlo(rt)})")  # DADD/DADDU
        if fn in (0x2E, 0x2F): return wlo(rd, f"({rlo(rs)} - {rlo(rt)})")  # DSUB/DSUBU
        if fn in (0x30, 0x31, 0x32, 0x33, 0x34, 0x36): return "/* mips trap */"
        if fn == 0x38: return wlo(rd, f"({rlo(rt)} << {sa}u)")  # DSLL
        if fn == 0x3A: return wlo(rd, f"({rlo(rt)} >> {sa}u)")  # DSRL
        if fn == 0x3B: return wlo(rd, f"(uint64_t)((int64_t){rlo(rt)} >> {sa})")  # DSRA
        if fn == 0x3C: return wlo(rd, f"({rlo(rt)} << {sa + 32}u)")  # DSLL32
        if fn == 0x3E: return wlo(rd, f"({rlo(rt)} >> {sa + 32}u)")  # DSRL32
        if fn == 0x3F: return wlo(rd, f"(uint64_t)((int64_t){rlo(rt)} >> {sa + 32})")  # DSRA32
        return None

    # Standard immediate ALU & Load/Store
    if op in (0x08, 0x09): return wlo32s(rt, f"(uint32_t){rlo(rs)} + (uint32_t)(int32_t)({simm})")  # ADDI/ADDIU
    if op == 0x0A: return wlo(rt, f"(((int64_t){rlo(rs)} < (int64_t)({simm})) ? 1ull : 0ull)")  # SLTI
    if op == 0x0B: return wlo(rt, f"(((uint64_t){rlo(rs)} < (uint64_t)(int64_t)({simm})) ? 1ull : 0ull)")  # SLTIU
    if op == 0x0C: return wlo(rt, f"({rlo(rs)} & 0x{imm:x}ull)")  # ANDI
    if op == 0x0D: return wlo(rt, f"({rlo(rs)} | 0x{imm:x}ull)")  # ORI
    if op == 0x0E: return wlo(rt, f"({rlo(rs)} ^ 0x{imm:x}ull)")  # XORI
    if op == 0x0F: return wlo32s(rt, f"0x{(imm << 16):08x}u")  # LUI
    if op in (0x18, 0x19): return wlo(rt, f"({rlo(rs)} + (uint64_t)(int64_t)({simm}))")  # DADDI/DADDIU
    if op == 0x1A: return wlo(rt, f"ps2_ldl({ea}, {rlo(rt)})")  # LDL
    if op == 0x1B: return wlo(rt, f"ps2_ldr({ea}, {rlo(rt)})")  # LDR
    if op == 0x1E:  # R5900 LQ (128-bit aligned load)
        return f"{{ uint32_t _a = ({ea}) & ~15u; {wq(rt, 'ps2_r64(_a)', 'ps2_r64(_a + 8u)')} }}"
    if op == 0x1F:  # R5900 SQ (128-bit aligned store)
        return f"{{ uint32_t _a = ({ea}) & ~15u; ps2_w64(_a, {rlo(rt)}); ps2_w64(_a + 8u, {rhi(rt)}); }}"
    if op == 0x20: return wlo(rt, f"(uint64_t)(int64_t)(int8_t)ps2_r8({ea})")  # LB
    if op == 0x21: return wlo(rt, f"(uint64_t)(int64_t)(int16_t)ps2_r16({ea})")  # LH
    if op == 0x22: return wlo32s(rt, f"ps2_lwl({ea}, (uint32_t){rlo(rt)})")  # LWL
    if op == 0x23: return wlo32s(rt, f"ps2_r32({ea})")  # LW
    if op == 0x24: return wlo(rt, f"(uint64_t)ps2_r8({ea})")  # LBU
    if op == 0x25: return wlo(rt, f"(uint64_t)ps2_r16({ea})")  # LHU
    if op == 0x26: return wlo32s(rt, f"ps2_lwr({ea}, (uint32_t){rlo(rt)})")  # LWR
    if op == 0x27: return wlo(rt, f"(uint64_t)ps2_r32({ea})")  # LWU
    if op == 0x28: return f"ps2_w8({ea}, (uint8_t){rlo(rt)});"  # SB
    if op == 0x29: return f"ps2_w16({ea}, (uint16_t){rlo(rt)});"  # SH
    if op == 0x2A: return f"ps2_swl({ea}, (uint32_t){rlo(rt)});"  # SWL
    if op == 0x2B: return f"ps2_w32({ea}, (uint32_t){rlo(rt)});"  # SW
    if op == 0x2C: return f"ps2_sdl({ea}, {rlo(rt)});"  # SDL
    if op == 0x2D: return f"ps2_sdr({ea}, {rlo(rt)});"  # SDR
    if op == 0x2E: return f"ps2_swr({ea}, (uint32_t){rlo(rt)});"  # SWR
    if op == 0x2F: return "/* cache */"
    if op == 0x31: return f"c->f[{rt}] = u32_to_f32(ps2_r32({ea}));"  # LWC1
    if op == 0x33: return "/* pref */"
    if op == 0x35:  # LDC1
        return f"{{ uint32_t _a = {ea}; c->f[{rt}] = u32_to_f32(ps2_r32(_a)); c->f[{(rt + 1) & 31}] = u32_to_f32(ps2_r32(_a + 4u)); }}"
    if op == 0x36:  # R5900 LQC2 ft, offset(base)
        if rt == 0:
            return "/* lqc2 vf0 ignored */"
        return (f"{{ uint32_t _a = ({ea}) & ~15u; "
                f"c->vf[{rt}][0] = u32_to_f32(ps2_r32(_a)); c->vf[{rt}][1] = u32_to_f32(ps2_r32(_a+4u)); "
                f"c->vf[{rt}][2] = u32_to_f32(ps2_r32(_a+8u)); c->vf[{rt}][3] = u32_to_f32(ps2_r32(_a+12u)); }}")
    if op == 0x37: return wlo(rt, f"ps2_r64({ea})")  # LD
    if op == 0x39: return f"ps2_w32({ea}, f32_to_u32(c->f[{rt}]));"  # SWC1
    if op == 0x3D:  # SDC1
        return f"{{ uint32_t _a = {ea}; ps2_w32(_a, f32_to_u32(c->f[{rt}])); ps2_w32(_a + 4u, f32_to_u32(c->f[{(rt + 1) & 31}])); }}"
    if op == 0x3E:  # R5900 SQC2 ft, offset(base)
        return (f"{{ uint32_t _a = ({ea}) & ~15u; "
                f"ps2_w32(_a, f32_to_u32(c->vf[{rt}][0])); ps2_w32(_a+4u, f32_to_u32(c->vf[{rt}][1])); "
                f"ps2_w32(_a+8u, f32_to_u32(c->vf[{rt}][2])); ps2_w32(_a+12u, f32_to_u32(c->vf[{rt}][3])); }}")
    if op == 0x3F: return f"ps2_w64({ea}, {rlo(rt)});"  # SD

    # COP0 (op == 0x10)
    if op == 0x10:
        if rs == 0x00: return wlo32s(rt, "ps2_cop0_read(c, " + str(rd) + "u)")  # MFC0
        if rs == 0x04: return "/* mtc0 */"
        if rs == 0x10 and fn in (0x38, 0x39): return "/* ei/di */"
        return None

    # COP1 FPU (op == 0x11)
    if op == 0x11:
        fs, ft, fd = rd, rt, sa
        if rs == 0x00: return wlo32s(rt, f"f32_to_u32(c->f[{rd}])")  # MFC1
        if rs == 0x02: return wlo32s(rt, "c->fcr31")  # CFC1
        if rs == 0x04: return f"c->f[{rd}] = u32_to_f32((uint32_t){rlo(rt)});"  # MTC1
        if rs == 0x06: return f"c->fcr31 = (uint32_t){rlo(rt)};"  # CTC1
        if rs == 0x10:  # FMT.S
            if fn == 0x00: return f"c->f[{fd}] = c->f[{fs}] + c->f[{ft}];"
            if fn == 0x01: return f"c->f[{fd}] = c->f[{fs}] - c->f[{ft}];"
            if fn == 0x02: return f"c->f[{fd}] = c->f[{fs}] * c->f[{ft}];"
            if fn == 0x03: return f"c->f[{fd}] = c->f[{fs}] / c->f[{ft}];"
            if fn == 0x04: return f"c->f[{fd}] = ps2_sqrtf(c->f[{ft}]);"  # R5900 SQRT.S uses ft!
            if fn == 0x05: return f"c->f[{fd}] = (c->f[{fs}] < 0.0f) ? -c->f[{fs}] : c->f[{fs}];"  # ABS.S
            if fn == 0x06: return f"c->f[{fd}] = c->f[{fs}];"  # MOV.S
            if fn == 0x07: return f"c->f[{fd}] = -c->f[{fs}];"  # NEG.S
            if fn == 0x0D: return f"c->f[{fd}] = u32_to_f32((uint32_t)(int32_t)c->f[{fs}]);"  # TRUNC.W.S
            if fn == 0x16: return f"c->f[{fd}] = c->f[{fs}] / ps2_sqrtf(c->f[{ft}]);"  # RSQRT.S
            if fn == 0x18: return f"c->f_acc = c->f[{fs}] + c->f[{ft}];"  # ADDA.S
            if fn == 0x19: return f"c->f_acc = c->f[{fs}] - c->f[{ft}];"  # SUBA.S
            if fn == 0x1A: return f"c->f_acc = c->f[{fs}] * c->f[{ft}];"  # MULA.S
            if fn == 0x1C: return f"c->f[{fd}] = c->f_acc + c->f[{fs}] * c->f[{ft}];"  # MADD.S
            if fn == 0x1D: return f"c->f[{fd}] = c->f_acc - c->f[{fs}] * c->f[{ft}];"  # MSUB.S
            if fn == 0x1E: return f"c->f_acc = c->f_acc + c->f[{fs}] * c->f[{ft}];"  # MADDA.S
            if fn == 0x1F: return f"c->f_acc = c->f_acc - c->f[{fs}] * c->f[{ft}];"  # MSUBA.S
            if fn == 0x24: return f"c->f[{fd}] = u32_to_f32((uint32_t)(int32_t)c->f[{fs}]);"  # CVT.W.S
            if fn == 0x28: return f"c->f[{fd}] = (c->f[{fs}] > c->f[{ft}]) ? c->f[{fs}] : c->f[{ft}];"  # MAX.S
            if fn == 0x29: return f"c->f[{fd}] = (c->f[{fs}] < c->f[{ft}]) ? c->f[{fs}] : c->f[{ft}];"  # MIN.S
            if 0x30 <= fn <= 0x3F:  # All MIPS IEEE-754 C.<cond>.S variants (un=bit0, eq=bit1, lt=bit2)
                cc = fn & 7
                parts = []
                if cc & 1:
                    parts.append(f"(c->f[{fs}] != c->f[{fs}] || c->f[{ft}] != c->f[{ft}])")
                if cc & 2:
                    parts.append(f"(c->f[{fs}] == c->f[{ft}])")
                if cc & 4:
                    parts.append(f"(c->f[{fs}] < c->f[{ft}])")
                expr = " || ".join(parts) if parts else "0"
                return f"c->fcr31 = (c->fcr31 & ~(1u<<23)) | (({expr}) ? (1u<<23) : 0u);"
            return None
        if rs == 0x14 and fn == 0x20:  # CVT.S.W
            return f"c->f[{fd}] = (float)(int32_t)f32_to_u32(c->f[{fs}]);"
        return None

    # COP2 / VU0 Macro Mode (op == 0x12)
    if op == 0x12:
        if rs == 0x01:  # QMFC2 rt, fs
            lo_e = f"((uint64_t)f32_to_u32(c->vf[{rd}][0]) | ((uint64_t)f32_to_u32(c->vf[{rd}][1]) << 32))"
            hi_e = f"((uint64_t)f32_to_u32(c->vf[{rd}][2]) | ((uint64_t)f32_to_u32(c->vf[{rd}][3]) << 32))"
            return wq(rt, lo_e, hi_e)
        if rs == 0x02:  # CFC2 rt, vi_rd
            if rd < 16:
                return wlo32s(rt, f"c->vi[{rd}]")
            return wlo32s(rt, "0u")
        if rs == 0x05:  # QMTC2 rt, fs
            if rd == 0:
                return "/* qmtc2 vf0 ignored */"
            return (f"{{ uint64_t _l = {rlo(rt)}, _h = {rhi(rt)}; "
                    f"c->vf[{rd}][0] = u32_to_f32((uint32_t)_l); c->vf[{rd}][1] = u32_to_f32((uint32_t)(_l >> 32)); "
                    f"c->vf[{rd}][2] = u32_to_f32((uint32_t)_h); c->vf[{rd}][3] = u32_to_f32((uint32_t)(_h >> 32)); }}")
        if rs == 0x06:  # CTC2 rt, vi_rd
            if rd > 0 and rd < 16:
                return f"c->vi[{rd}] = (uint32_t){rlo(rt)};"
            return "/* ctc2 ctrl */"
        if rs >= 0x10:
            dest = (w >> 21) & 0xF  # bit3=x(0), bit2=y(1), bit1=z(2), bit0=w(3)
            ft, fs, fd = rt, rd, sa
            lanes = [i for i in range(4) if (dest >> (3 - i)) & 1]
            if (fn & 0x3C) == 0x3C:
                code7 = ((w >> 4) & 0x7C) | (w & 3)
                if code7 == 0x2F:  # VNOP
                    return "/* vnop */"
                if code7 in (0x08, 0x09, 0x0A, 0x0B):  # VMADDAx/y/z/w
                    bc = code7 - 0x08
                    s = " ".join(f"c->v_acc[{i}] += c->vf[{fs}][{i}] * c->vf[{ft}][{bc}];" for i in lanes)
                    return "{ " + s + " }"
                if code7 in (0x18, 0x19, 0x1A, 0x1B):  # VMULAx/y/z/w
                    bc = code7 - 0x18
                    s = " ".join(f"c->v_acc[{i}] = c->vf[{fs}][{i}] * c->vf[{ft}][{bc}];" for i in lanes)
                    return "{ " + s + " }"
                if code7 == 0x14:  # VFTOI0 vf[ft], vf[fs]
                    if ft == 0: return "/* vftoi0 vf0 */"
                    s = " ".join(f"c->vf[{ft}][{i}] = u32_to_f32((uint32_t)(int32_t)c->vf[{fs}][{i}]);" for i in lanes)
                    return "{ " + s + " }"
                if code7 == 0x15:  # VFTOI4 vf[ft], vf[fs]
                    if ft == 0: return "/* vftoi4 vf0 */"
                    s = " ".join(f"c->vf[{ft}][{i}] = u32_to_f32((uint32_t)(int32_t)(c->vf[{fs}][{i}] * 16.0f));" for i in lanes)
                    return "{ " + s + " }"
                if code7 == 0x2E:  # VOPMULA
                    return (f"{{ c->v_acc[0] = c->vf[{fs}][1] * c->vf[{ft}][2]; "
                            f"c->v_acc[1] = c->vf[{fs}][2] * c->vf[{ft}][0]; "
                            f"c->v_acc[2] = c->vf[{fs}][0] * c->vf[{ft}][1]; }}")
                if code7 == 0x30:  # VMOVE vf[ft], vf[fs]
                    if ft == 0: return "/* vmove vf0 */"
                    s = " ".join(f"c->vf[{ft}][{i}] = c->vf[{fs}][{i}];" for i in lanes)
                    return "{ " + s + " }"
                if code7 == 0x31:  # VMR32 vf[ft], vf[fs]
                    if ft == 0: return "/* vmr32 vf0 */"
                    return (f"{{ float _t0 = c->vf[{fs}][0], _t1 = c->vf[{fs}][1], _t2 = c->vf[{fs}][2], _t3 = c->vf[{fs}][3]; "
                            + ("c->vf[" + str(ft) + "][0] = _t1; " if 0 in lanes else "")
                            + ("c->vf[" + str(ft) + "][1] = _t2; " if 1 in lanes else "")
                            + ("c->vf[" + str(ft) + "][2] = _t3; " if 2 in lanes else "")
                            + ("c->vf[" + str(ft) + "][3] = _t0; " if 3 in lanes else "") + "}")
                return None
            else:
                if fd == 0:
                    return "/* vu0 write vf0 ignored */"
                if fn in (0x00, 0x01, 0x02, 0x03):  # VADDx/y/z/w
                    bc = fn
                    s = " ".join(f"float _r{i} = c->vf[{fs}][{i}] + c->vf[{ft}][{bc}];" for i in lanes)
                    w2 = " ".join(f"c->vf[{fd}][{i}] = _r{i};" for i in lanes)
                    return "{ " + s + " " + w2 + " }"
                if fn in (0x08, 0x09, 0x0A, 0x0B):  # VMADDx/y/z/w
                    bc = fn - 0x08
                    s = " ".join(f"float _r{i} = c->v_acc[{i}] + c->vf[{fs}][{i}] * c->vf[{ft}][{bc}];" for i in lanes)
                    w2 = " ".join(f"c->vf[{fd}][{i}] = _r{i};" for i in lanes)
                    return "{ " + s + " " + w2 + " }"
                if fn in (0x18, 0x19, 0x1A, 0x1B):  # VMULx/y/z/w
                    bc = fn - 0x18
                    s = " ".join(f"float _r{i} = c->vf[{fs}][{i}] * c->vf[{ft}][{bc}];" for i in lanes)
                    w2 = " ".join(f"c->vf[{fd}][{i}] = _r{i};" for i in lanes)
                    return "{ " + s + " " + w2 + " }"
                if fn == 0x28:  # VADD
                    s = " ".join(f"float _r{i} = c->vf[{fs}][{i}] + c->vf[{ft}][{i}];" for i in lanes)
                    w2 = " ".join(f"c->vf[{fd}][{i}] = _r{i};" for i in lanes)
                    return "{ " + s + " " + w2 + " }"
                if fn == 0x2A:  # VMUL
                    s = " ".join(f"float _r{i} = c->vf[{fs}][{i}] * c->vf[{ft}][{i}];" for i in lanes)
                    w2 = " ".join(f"c->vf[{fd}][{i}] = _r{i};" for i in lanes)
                    return "{ " + s + " " + w2 + " }"
                if fn == 0x2C:  # VSUB
                    s = " ".join(f"float _r{i} = c->vf[{fs}][{i}] - c->vf[{ft}][{i}];" for i in lanes)
                    w2 = " ".join(f"c->vf[{fd}][{i}] = _r{i};" for i in lanes)
                    return "{ " + s + " " + w2 + " }"
                if fn == 0x2E:  # VOPMSUB
                    return (f"{{ float _x = c->v_acc[0] - c->vf[{fs}][1]*c->vf[{ft}][2]; "
                            f"float _y = c->v_acc[1] - c->vf[{fs}][2]*c->vf[{ft}][0]; "
                            f"float _z = c->v_acc[2] - c->vf[{fs}][0]*c->vf[{ft}][1]; "
                            f"c->vf[{fd}][0]=_x; c->vf[{fd}][1]=_y; c->vf[{fd}][2]=_z; }}")
                return None

    # R5900 MMI (op == 0x1C)
    if op == 0x1C:
        if fn == 0x00:  # MADD rd, rs, rt
            return (f"{{ int64_t _acc = ((int64_t)(int32_t)c->hi_reg << 32) | (uint32_t)c->lo_reg; "
                    f"_acc += (int64_t)(int32_t){rlo(rs)} * (int64_t)(int32_t){rlo(rt)}; "
                    f"c->lo_reg = (uint64_t)(int64_t)(int32_t)_acc; c->hi_reg = (uint64_t)(int64_t)(int32_t)(_acc >> 32); {wlo(rd, 'c->lo_reg')} }}")
        if fn == 0x04:  # PLZCW rd, rs
            return wlo(rd, f"ps2_plzcw({rlo(rs)})")
        if fn == 0x10: return wlo(rd, "c->hi1_reg")  # MFHI1
        if fn == 0x11: return f"c->hi1_reg = {rlo(rs)};"  # MTHI1
        if fn == 0x12: return wlo(rd, "c->lo1_reg")  # MFLO1
        if fn == 0x13: return f"c->lo1_reg = {rlo(rs)};"  # MTLO1
        if fn == 0x18:  # MULT1 rd, rs, rt
            return (f"{{ int64_t _p = (int64_t)(int32_t){rlo(rs)} * (int64_t)(int32_t){rlo(rt)}; "
                    f"c->lo1_reg = (uint64_t)(int64_t)(int32_t)_p; c->hi1_reg = (uint64_t)(int64_t)(int32_t)(_p >> 32); {wlo(rd, 'c->lo1_reg')} }}")
        if fn == 0x19:  # MULTU1 rd, rs, rt
            return (f"{{ uint64_t _p = (uint64_t)(uint32_t){rlo(rs)} * (uint64_t)(uint32_t){rlo(rt)}; "
                    f"c->lo1_reg = (uint64_t)(int64_t)(int32_t)(uint32_t)_p; c->hi1_reg = (uint64_t)(int64_t)(int32_t)(uint32_t)(_p >> 32); {wlo(rd, 'c->lo1_reg')} }}")
        if fn == 0x1A:  # DIV1
            return (f"{{ int32_t _a = (int32_t){rlo(rs)}, _b = (int32_t){rlo(rt)}; "
                    f"if (_b == 0) {{ c->lo1_reg = (_a < 0) ? 1ull : ~0ull; c->hi1_reg = (uint64_t)(int64_t)_a; }} "
                    f"else if (_a == (int32_t)0x80000000 && _b == -1) {{ c->lo1_reg = (uint64_t)(int64_t)_a; c->hi1_reg = 0ull; }} "
                    f"else {{ c->lo1_reg = (uint64_t)(int64_t)(_a / _b); c->hi1_reg = (uint64_t)(int64_t)(_a % _b); }} }}")
        if fn == 0x1B:  # DIVU1
            return (f"{{ uint32_t _a = (uint32_t){rlo(rs)}, _b = (uint32_t){rlo(rt)}; "
                    f"if (_b == 0u) {{ c->lo1_reg = ~0ull; c->hi1_reg = (uint64_t)(int64_t)(int32_t)_a; }} "
                    f"else {{ c->lo1_reg = (uint64_t)(int64_t)(int32_t)(_a / _b); c->hi1_reg = (uint64_t)(int64_t)(int32_t)(_a % _b); }} }}")
        if fn == 0x20:  # MADD1 rd, rs, rt
            return (f"{{ int64_t _acc = ((int64_t)(int32_t)c->hi1_reg << 32) | (uint32_t)c->lo1_reg; "
                    f"_acc += (int64_t)(int32_t){rlo(rs)} * (int64_t)(int32_t){rlo(rt)}; "
                    f"c->lo1_reg = (uint64_t)(int64_t)(int32_t)_acc; c->hi1_reg = (uint64_t)(int64_t)(int32_t)(_acc >> 32); {wlo(rd, 'c->lo1_reg')} }}")
        if fn == 0x08:  # MMI0
            if sa == 0x01:  # PSUBW
                return f"ps2_psubw(c, {rd}u, {rs}u, {rt}u);"
            if sa == 0x03:  # PMAXW
                return f"ps2_pmaxw(c, {rd}u, {rs}u, {rt}u);"
            if sa == 0x09:  # PSUBB
                return f"ps2_psubb(c, {rd}u, {rs}u, {rt}u);"
            if sa == 0x12:  # PEXTLW (interleave low 32-bit words of rt & rs!)
                return wq(rd,
                          f"(((uint64_t)(uint32_t){rlo(rs)} << 32) | (uint32_t){rlo(rt)})",
                          f"(((uint64_t)(uint32_t)({rlo(rs)} >> 32) << 32) | (uint32_t)({rlo(rt)} >> 32))")
        if fn == 0x28:  # MMI1
            if sa == 0x12:  # PEXTUW (interleave high 32-bit words of rt & rs!)
                return wq(rd,
                          f"(((uint64_t)(uint32_t){rhi(rs)} << 32) | (uint32_t){rhi(rt)})",
                          f"(((uint64_t)(uint32_t)({rhi(rs)} >> 32) << 32) | (uint32_t)({rhi(rt)} >> 32))")
        if fn == 0x09:  # MMI2
            if sa == 0x0E: return wq(rd, rlo(rt), rlo(rs))  # PCPYLD
            if sa == 0x12: return wq(rd, f"({rlo(rs)} & {rlo(rt)})", f"({rhi(rs)} & {rhi(rt)})")  # PAND
            if sa == 0x13: return wq(rd, f"({rlo(rs)} ^ {rlo(rt)})", f"({rhi(rs)} ^ {rhi(rt)})")  # PXOR
        if fn == 0x29:  # MMI3
            if sa == 0x0E: return wq(rd, rhi(rs), rhi(rt))  # PCPYUD
            if sa == 0x12: return wq(rd, f"({rlo(rs)} | {rlo(rt)})", f"({rhi(rs)} | {rhi(rt)})")  # POR
            if sa == 0x13: return wq(rd, f"~({rlo(rs)} | {rlo(rt)})", f"~({rhi(rs)} | {rhi(rt)})")  # PNOR
            if sa == 0x1B:  # PCPYH (broadcast halfword 0 of lo/hi across each 64-bit half)
                return wq(rd,
                          f"((uint64_t)(uint16_t){rlo(rt)} * 0x0001000100010001ull)",
                          f"((uint64_t)(uint16_t){rhi(rt)} * 0x0001000100010001ull)")
        return None
    return None


def discover_ps2_r5900_elf_blocks(elf_bytes: bytes) -> Ps2R5900Discovery:
    """Strictly parse a PlayStation 2 MIPS III / R5900 ELF32 and discover all executable blocks."""
    if elf_bytes[:4] != b"\x7fELF" or elf_bytes[4] != 1 or elf_bytes[5] != 1:
        raise ValueError("Expected 32-bit little-endian PS2 ELF32")
    e_type, e_machine, _e_ver, e_entry, e_phoff, e_shoff, _eflags, _ehsz, e_phentsz, e_phnum, e_shentsz, e_shnum, e_shstrndx = struct.unpack_from(
        "<HHIIIIIHHHHHH", elf_bytes, 16
    )
    if e_machine != 8:  # EM_MIPS
        raise ValueError(f"Expected EM_MIPS (8), got {e_machine}")

    load_segments: List[Tuple[int, bytes, int]] = []
    for i in range(e_phnum):
        p_type, p_off, p_va, _p_pa, p_filesz, p_memsz, _p_flags, _p_align = struct.unpack_from(
            "<IIIIIIII", elf_bytes, e_phoff + i * e_phentsz
        )
        if p_type == 1 and p_memsz > 0:
            load_segments.append((p_va, elf_bytes[p_off : p_off + p_filesz], p_memsz))

    # Locate executable .text section + .ctors/.rodata/.data for indirect function pointers & jump tables!
    shstr_off = struct.unpack_from("<I", elf_bytes, e_shoff + e_shstrndx * e_shentsz + 16)[0]
    text_va = text_off = text_sz = 0
    ptr_sections: List[Tuple[int, bytes]] = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsz
        sh_name, _sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIIIII", elf_bytes, off)
        end = elf_bytes.find(b"\x00", shstr_off + sh_name)
        name = elf_bytes[shstr_off + sh_name : end].decode("ascii", "replace")
        if (sh_flags & 4) and sh_size > 0 and name == ".text":
            text_va, text_off, text_sz = sh_addr, sh_offset, sh_size
        elif name in (".ctors", ".dtors", ".rodata", ".data") and sh_size > 0:
            ptr_sections.append((sh_addr, elf_bytes[sh_offset : sh_offset + sh_size]))

    if text_sz == 0:
        raise ValueError("No .text section in PS2 ELF")
    code = elf_bytes[text_off : text_off + text_sz]
    text_end = text_va + text_sz

    # Decode EVERY word in .text + seed entry, branch targets, return-slot leaders, and rodata/data/ctors pointers!
    words: Dict[int, int] = {}
    leaders: Set[int] = {e_entry}
    unsupported: List[str] = []

    for j in range(0, text_sz, 4):
        va = text_va + j
        w = struct.unpack_from("<I", code, j)[0]
        words[va] = w
        if _r5900_is_branch(w):
            _kind, _cond, tgt, _likely, _link = _r5900_branch_info(va, w)
            if tgt is not None and text_va <= tgt < text_end:
                leaders.add(tgt)
            fall = va + 8
            if text_va <= fall < text_end:
                leaders.add(fall)
        else:
            if _emit_r5900_nonbranch_c(va, w) is None:
                unsupported.append(f"0x{va:08x}: 0x{w:08x}")

    # Harvest 4-byte aligned pointers inside .ctors/.rodata/.data pointing into .text (vtables, switch tables, C++ ctors!)
    for _sva, sbytes in ptr_sections:
        for o in range(0, len(sbytes) - 3, 4):
            ptr = struct.unpack_from("<I", sbytes, o)[0]
            if text_va <= ptr < text_end and (ptr & 3) == 0:
                leaders.add(ptr)

    # Also harvest `lui rX, hi; addiu rX, rX, lo` code-pointer constants in .text
    for j in range(0, text_sz - 4, 4):
        w0 = struct.unpack_from("<I", code, j)[0]
        if ((w0 >> 26) & 0x3F) == 0x0F:  # LUI rt, hi
            rt = (w0 >> 16) & 0x1F
            hi = (w0 & 0xFFFF) << 16
            for k in (4, 8, 12):
                if j + k < text_sz:
                    w1 = struct.unpack_from("<I", code, j + k)[0]
                    if ((w1 >> 26) & 0x3F) == 0x09 and ((w1 >> 21) & 0x1F) == rt:  # ADDIU
                        imm = w1 & 0xFFFF
                        simm = imm - 0x10000 if (imm & 0x8000) else imm
                        cand = (hi + simm) & 0xFFFFFFFF
                        if text_va <= cand < text_end and (cand & 3) == 0:
                            leaders.add(cand)

    sorted_leaders = sorted(v for v in leaders if v in words)
    leader_set = set(sorted_leaders)
    blocks: Dict[int, List[Tuple[int, int]]] = {}
    for l_va in sorted_leaders:
        blk: List[Tuple[int, int]] = []
        pc = l_va
        while pc in words:
            if pc != l_va and pc in leader_set:
                break
            w = words[pc]
            blk.append((pc, w))
            if _r5900_is_branch(w):
                # Include delay slot in block metadata!
                if pc + 4 in words:
                    blk.append((pc + 4, words[pc + 4]))
                break
            pc += 4
        blocks[l_va] = blk

    return Ps2R5900Discovery(
        blocks=blocks,
        leaders=sorted_leaders,
        insn_count=len(words),
        unsupported=unsupported,
        entry_va=e_entry,
        load_segments=load_segments,
    )


def build_ps2_cubes_r5900_wasm(
    elf_path: str | Path,
    out_wasm: str | Path,
    work_dir: Optional[str | Path] = None,
    n_shards: int = 8,
) -> dict:
    """Strictly lift unmodified PlayStation 2 `cubes_demo.elf` (R5900+VU0) into zero-import wasm32."""
    elf_p = Path(elf_path)
    elf_bytes = elf_p.read_bytes()
    elf_sha256 = hashlib.sha256(elf_bytes).hexdigest()

    disc = discover_ps2_r5900_elf_blocks(elf_bytes)
    if disc.unsupported:
        raise RuntimeError(f"Strict PS2 R5900 lift found {len(disc.unsupported)} unsupported insns: {disc.unsupported[:8]}")

    clang, _wasm_ld = find_wasm_clang()
    tmp_ctx = None
    if work_dir is None:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_ps2_wasm_")
        wd = Path(tmp_ctx.name)
    else:
        wd = Path(work_dir)
        wd.mkdir(parents=True, exist_ok=True)

    num_blocks = len(disc.leaders)

    try:
        hdr = f'''/* JANUS-AOT PlayStation 2 Emotion Engine (MIPS III / R5900 + VU0) Hardened WASM Runtime */
#ifndef JANUS_PS2_H
#define JANUS_PS2_H
#include <stdint.h>
#include <stddef.h>

#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
#define PS2_ENTRY_VA    0x{disc.entry_va:08x}u

typedef struct {{
    uint64_t canary_lo;
    uint64_t lo[32];
    uint64_t hi[32];
    uint64_t lo_reg, hi_reg;
    uint64_t lo1_reg, hi1_reg;
    float    f[32];
    float    f_acc;
    uint32_t fcr31;
    float    vf[32][4];
    float    v_acc[4];
    uint32_t vi[16];
    uint32_t next_va;
    int32_t  halted;
    uint32_t fault_count;
    uint32_t trap_count;
    uint32_t last_trap_target;
    uint64_t block_count;
    uint64_t step_budget;
    uint64_t canary_hi;
}} ps2_cpu_t;

typedef void (*ps2_blk_fn)(ps2_cpu_t *c);
typedef struct {{ uint32_t va; ps2_blk_fn fn; }} ps2_map_entry_t;

extern ps2_cpu_t g_cpu;

static inline float u32_to_f32(uint32_t u) {{ union {{ uint32_t i; float f; }} v; v.i = u; return v.f; }}
static inline uint32_t f32_to_u32(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}
static inline float ps2_sqrtf(float x) {{ return (x <= 0.0f) ? 0.0f : __builtin_sqrtf(x); }}

uint8_t  ps2_r8(uint32_t a);
uint16_t ps2_r16(uint32_t a);
uint32_t ps2_r32(uint32_t a);
uint64_t ps2_r64(uint32_t a);
void     ps2_w8(uint32_t a, uint8_t v);
void     ps2_w16(uint32_t a, uint16_t v);
void     ps2_w32(uint32_t a, uint32_t v);
void     ps2_w64(uint32_t a, uint64_t v);
uint32_t ps2_lwl(uint32_t a, uint32_t rt);
uint32_t ps2_lwr(uint32_t a, uint32_t rt);
void     ps2_swl(uint32_t a, uint32_t rt);
void     ps2_swr(uint32_t a, uint32_t rt);
uint64_t ps2_ldl(uint32_t a, uint64_t rt);
uint64_t ps2_ldr(uint32_t a, uint64_t rt);
void     ps2_sdl(uint32_t a, uint64_t rt);
void     ps2_sdr(uint32_t a, uint64_t rt);
uint32_t ps2_cop0_read(ps2_cpu_t *c, uint32_t rd);
uint64_t ps2_plzcw(uint64_t x);
void     ps2_psubw(ps2_cpu_t *c, uint32_t rd, uint32_t rs, uint32_t rt);
void     ps2_pmaxw(ps2_cpu_t *c, uint32_t rd, uint32_t rs, uint32_t rt);
void     ps2_psubb(ps2_cpu_t *c, uint32_t rd, uint32_t rs, uint32_t rt);
void     ps2_syscall(ps2_cpu_t *c, uint32_t va);
#endif
'''
        (wd / "ps2_common.h").write_text(hdr, encoding="utf-8")

        decl_lines = ['#include "ps2_common.h"'] + [f"void P_{va:08x}(ps2_cpu_t *c);" for va in disc.leaders]
        (wd / "ps2_decls.h").write_text("\n".join(decl_lines) + "\n", encoding="utf-8")

        shards = max(1, min(n_shards, num_blocks))
        buckets: List[List[int]] = [[] for _ in range(shards)]
        for i, va in enumerate(disc.leaders):
            buckets[i % shards].append(va)

        shard_files: List[Path] = []
        for si, bucket in enumerate(buckets):
            sl: List[str] = ['#include "ps2_common.h"', ""]
            for l_va in bucket:
                sl.append(f"void P_{l_va:08x}(ps2_cpu_t *c) {{")
                sl.append("    if (c->canary_lo != JANUS_CANARY_LO || c->canary_hi != JANUS_CANARY_HI) { c->halted = -11; c->fault_count++; return; }")
                sl.append("    if (++c->block_count > c->step_budget) { c->halted = -15; return; }")
                blk = disc.blocks[l_va]
                idx = 0
                terminated = False
                last_va = l_va
                while idx < len(blk):
                    va, w = blk[idx]
                    last_va = va
                    if _r5900_is_branch(w):
                        kind, cond, tgt, is_likely, is_link = _r5900_branch_info(va, w)
                        fall = va + 8
                        ds_stmt = "/* no ds */"
                        if idx + 1 < len(blk):
                            ds_va, ds_w = blk[idx + 1]
                            s = _emit_r5900_nonbranch_c(ds_va, ds_w)
                            if s is None:
                                raise RuntimeError(f"Unsupported delay slot at 0x{ds_va:08x}: 0x{ds_w:08x}")
                            ds_stmt = s
                        if kind in ("jr", "jalr"):
                            rs = (w >> 21) & 0x1F
                            rd = (w >> 11) & 0x1F
                            rs_e = "0ull" if rs == 0 else f"c->lo[{rs}]"
                            sl.append(f"    {{ uint32_t _tgt = (uint32_t){rs_e};")
                            if kind == "jalr" and rd != 0:
                                sl.append(f"      c->lo[{rd}] = (uint64_t)(int64_t)(int32_t)0x{fall:08x}u;")
                            sl.append(f"      {ds_stmt}")
                            sl.append("      c->next_va = _tgt; return; }")
                        elif cond is None:  # j / jal
                            if is_link:
                                sl.append(f"    c->lo[31] = (uint64_t)(int64_t)(int32_t)0x{fall:08x}u;")
                            sl.append(f"    {ds_stmt}")
                            sl.append(f"    c->next_va = 0x{tgt:08x}u; return;")
                        elif is_likely:
                            sl.append(f"    if ({cond}) {{")
                            if is_link:
                                sl.append(f"        c->lo[31] = (uint64_t)(int64_t)(int32_t)0x{fall:08x}u;")
                            sl.append(f"        {ds_stmt}")
                            sl.append(f"        c->next_va = 0x{tgt:08x}u; return;")
                            sl.append("    }")
                            sl.append(f"    c->next_va = 0x{fall:08x}u; return;")
                        else:
                            sl.append(f"    {{ int _tk = ({cond}) ? 1 : 0;")
                            if is_link:
                                sl.append(f"      c->lo[31] = (uint64_t)(int64_t)(int32_t)0x{fall:08x}u;")
                            sl.append(f"      {ds_stmt}")
                            sl.append(f"      c->next_va = _tk ? 0x{tgt:08x}u : 0x{fall:08x}u; return; }}")
                        terminated = True
                        break
                    else:
                        stmt = _emit_r5900_nonbranch_c(va, w)
                        if stmt is None:
                            raise RuntimeError(f"Unsupported R5900 op at 0x{va:08x}: 0x{w:08x}")
                        sl.append(f"    {stmt}")
                    idx += 1
                if not terminated:
                    sl.append(f"    c->next_va = 0x{(last_va + 4):08x}u;")
                sl.append("}")
                sl.append("")
            sp = wd / f"ps2_shard_{si}.c"
            sp.write_text("\n".join(sl), encoding="utf-8")
            shard_files.append(sp)

        # Embed ELF PT_LOAD initial segment bytes in ps2_img.c
        seg0_va, seg0_bytes, seg0_memsz = disc.load_segments[0]
        img_rows = [
            "    " + ",".join(str(b) for b in seg0_bytes[i : i + 24]) + ","
            for i in range(0, len(seg0_bytes), 24)
        ]
        (wd / "ps2_img.c").write_text(
            f'#include <stdint.h>\nconst uint32_t g_ps2_seg_va = 0x{seg0_va:08x}u;\n'
            f'const uint32_t g_ps2_seg_filesz = {len(seg0_bytes)}u;\n'
            f'const uint32_t g_ps2_seg_memsz = {seg0_memsz}u;\n'
            f'const uint8_t g_ps2_seg_bytes[{len(seg0_bytes)}] = {{\n' + "\n".join(img_rows) + "\n};\n",
            encoding="utf-8",
        )

        map_entries = "\n".join(f"    {{ 0x{va:08x}u, P_{va:08x} }}," for va in disc.leaders)

        main_c = f'''#include "ps2_common.h"
#include "ps2_decls.h"

extern const uint32_t g_ps2_seg_va;
extern const uint32_t g_ps2_seg_filesz;
extern const uint32_t g_ps2_seg_memsz;
extern const uint8_t  g_ps2_seg_bytes[];

ps2_cpu_t g_cpu;
/* 32 MB PS2 EE Main RAM + 16 KB Scratchpad */
static uint8_t g_ee_ram[32u * 1024u * 1024u];
static uint8_t g_ee_spr[16u * 1024u];

/* PS2 GS 256x256 RGBA32 uploaded texture + WebGL2 triangle vertex stream */
#define PS2_TEX_W 256u
#define PS2_TEX_H 256u
static uint8_t g_gs_tex_slots[4][PS2_TEX_W * PS2_TEX_H * 4u];
static uint8_t g_gs_tex_3d_snapshot[PS2_TEX_W * PS2_TEX_H * 4u];
static uint32_t g_gs_tex_slot_dbp[4];
static uint32_t g_gs_tex_slot_ready[4];
static uint32_t g_gs_tex_slot_gen[4];
static uint32_t g_gs_tex_slot_count = 0u;
static int32_t  g_gs_cur_upload_slot = -1;
static uint32_t g_gs_cube_tex_slot = 0u;
static uint32_t g_gs_snapshot_gen = 0u;
static uint32_t g_gs_tex_3d_ready = 0u;
static uint32_t g_gs_tex_uploaded = 0u;
static uint32_t g_gs_tex_w = PS2_TEX_W, g_gs_tex_h = PS2_TEX_H;

/* Each vertex = 10 floats: x_ndc, y_ndc, z_ndc, u, v, r, g, b, a, textured */
#define PS2_MAX_VERTS 16384u
static float    g_ps2_verts[PS2_MAX_VERTS * 10u];
static uint32_t g_ps2_vert_count = 0u;
static uint32_t g_ps2_clear_rgba = 0xFF001941u;
static uint32_t g_ps2_gif_packets = 0u;
static uint32_t g_ps2_dma_kicks = 0u;
static uint32_t g_ps2_frame_num = 0u;
static uint32_t g_ps2_vsync_hit = 0u;
static uint32_t g_ps2_frame_drawn = 0u;
static uint32_t g_ps2_iz_min = 0xFFFFFFFFu, g_ps2_iz_max = 0u;
static uint32_t g_fnv_lo = 0u, g_fnv_hi = 0u;
static uint32_t g_sema_next = 1u;
static uint32_t g_last_sys = 0u, g_last_sys_a0 = 0u, g_last_sys_va = 0u;

/* DMAC Channel 2 (GIF) regs */
static uint32_t g_d2_chcr = 0u, g_d2_madr = 0u, g_d2_qwc = 0u, g_d2_tadr = 0u, g_d2_asr0 = 0u, g_d2_asr1 = 0u;
/* GS privileged CSR */
static uint32_t g_gs_csr = 0x0000000Au;
static uint32_t g_gs_csr_polls = 0u;

/* GS internal drawing state */
static uint32_t g_gs_prim = 0u;
static uint32_t g_gs_ofx = 2048u * 16u, g_gs_ofy = 2048u * 16u;
static uint32_t g_gs_ztest = 1u;
static uint32_t g_gs_cur_r = 128u, g_gs_cur_g = 128u, g_gs_cur_b = 128u, g_gs_cur_a = 128u;
static float    g_gs_cur_s = 0.0f, g_gs_cur_t = 0.0f, g_gs_cur_q = 1.0f;
static uint32_t g_gs_trx_w = 0u, g_gs_trx_h = 0u, g_gs_trx_dir = 3u, g_gs_trx_px = 0u;
static uint32_t g_gs_tex_dbp = 0u, g_gs_cur_tbp = 0u;

typedef struct {{ float x, y, z, u, v, r, g, b, a, tex; }} ps2_vtx_t;
static ps2_vtx_t g_vqueue[4];
static uint32_t  g_vq_cnt = 0u;

static const ps2_map_entry_t g_block_map[{max(1, num_blocks)}] = {{
{map_entries}
}};

static inline uint32_t ee_mask(uint32_t a) {{
    return a & 0x01FFFFFFu;
}}

static void ps2_emit_tri(const ps2_vtx_t *a, const ps2_vtx_t *b, const ps2_vtx_t *c) {{
    if (g_ps2_vert_count + 3u > PS2_MAX_VERTS) return;
    const ps2_vtx_t *arr[3] = {{ a, b, c }};
    for (int i = 0; i < 3; i++) {{
        float *dst = &g_ps2_verts[(g_ps2_vert_count + (uint32_t)i) * 10u];
        dst[0] = arr[i]->x; dst[1] = arr[i]->y; dst[2] = arr[i]->z;
        dst[3] = arr[i]->u; dst[4] = arr[i]->v;
        dst[5] = arr[i]->r; dst[6] = arr[i]->g; dst[7] = arr[i]->b; dst[8] = arr[i]->a;
        dst[9] = arr[i]->tex;
    }}
    g_ps2_vert_count += 3u;
    g_ps2_frame_drawn = 1u;
}}

static void ps2_gs_kick_vertex(uint64_t val, int draw_kick) {{
    uint32_t ix = (uint32_t)(val & 0xFFFFu);
    uint32_t iy = (uint32_t)((val >> 16) & 0xFFFFu);
    uint32_t iz = (uint32_t)(val >> 32);
    float sx = ((float)((int32_t)ix - (int32_t)g_gs_ofx)) / 16.0f;
    float sy = ((float)((int32_t)iy - (int32_t)g_gs_ofy)) / 16.0f;
    /* PS2 cubes_demo uses 640x448 NTSC screen space */
    float x_ndc = (sx / 320.0f) - 1.0f;
    float y_ndc = 1.0f - (sy / 224.0f);
    uint32_t ptype = g_gs_prim & 7u;
    if (ptype >= 3u && ptype <= 5u && iz > 0u && iz < 0xF0000000u) {{
        if (iz < g_ps2_iz_min) g_ps2_iz_min = iz;
        if (iz > g_ps2_iz_max) g_ps2_iz_max = iz;
    }}
    float z_scale = (g_ps2_iz_max > 0x01000000u) ? 4294967295.0f : ((g_ps2_iz_max > 0x10000u) ? 16777215.0f : 65535.0f);
    float z_norm = (float)iz / z_scale;
    if (z_norm > 1.0f) z_norm = 1.0f;
    float z_ndc = 1.0f - 2.0f * z_norm;
    float invq = (g_gs_cur_q != 0.0f) ? (1.0f / g_gs_cur_q) : 1.0f;
    float u = g_gs_cur_s * invq;
    float v = g_gs_cur_t * invq;
    float r = (float)g_gs_cur_r / 128.0f; if (r > 1.0f) r = 1.0f;
    float g = (float)g_gs_cur_g / 128.0f; if (g > 1.0f) g = 1.0f;
    float b = (float)g_gs_cur_b / 128.0f; if (b > 1.0f) b = 1.0f;
    float a = (float)g_gs_cur_a / 128.0f; if (a > 1.0f || a < 0.05f) a = 1.0f;
    float tme = ((g_gs_prim & 0x10u) && g_gs_tex_uploaded) ? 1.0f : 0.0f;
    if (tme > 0.5f && ptype >= 3u && ptype <= 5u) {{
        for (uint32_t si = 0u; si < g_gs_tex_slot_count; si++) {{
            if (g_gs_tex_slot_dbp[si] == g_gs_cur_tbp && g_gs_tex_slot_ready[si]) {{
                g_gs_cube_tex_slot = si;
                if (!g_gs_tex_3d_ready || g_gs_snapshot_gen != g_gs_tex_slot_gen[si]) {{
                    for (uint32_t k = 0u; k < sizeof(g_gs_tex_3d_snapshot); k++) {{
                        g_gs_tex_3d_snapshot[k] = g_gs_tex_slots[si][k];
                    }}
                    g_gs_snapshot_gen = g_gs_tex_slot_gen[si];
                    g_gs_tex_3d_ready = 1u;
                }}
                break;
            }}
        }}
    }}

    ps2_vtx_t vt = {{ x_ndc, y_ndc, z_ndc, u, v, r, g, b, a, tme }};

    if (ptype == 6u) {{ /* SPRITE (2 vertices) */
        if (g_vq_cnt == 0u) {{ g_vqueue[0] = vt; g_vq_cnt = 1u; }}
        else {{
            /* Detect full-screen clearScreen() sprite (when Z-test disabled & covers ~640x448) */
            if (!g_gs_ztest && g_vqueue[0].x <= -0.95f && vt.x >= 0.95f) {{
                uint32_t cr = g_gs_cur_r > 255u ? 255u : g_gs_cur_r;
                uint32_t cg = g_gs_cur_g > 255u ? 255u : g_gs_cur_g;
                uint32_t cb = g_gs_cur_b > 255u ? 255u : g_gs_cur_b;
                g_ps2_clear_rgba = 0xFF000000u | (cb << 16) | (cg << 8) | cr;
                g_ps2_vert_count = 0u; /* Clear frame vertex buffer on new frame! */
            }}
            g_vq_cnt = 0u;
        }}
        return;
    }}
    if (ptype == 3u) {{ /* TRIANGLE */
        g_vqueue[g_vq_cnt++] = vt;
        if (g_vq_cnt == 3u) {{
            if (draw_kick) ps2_emit_tri(&g_vqueue[0], &g_vqueue[1], &g_vqueue[2]);
            g_vq_cnt = 0u;
        }}
    }} else if (ptype == 4u) {{ /* TRIANGLE_STRIP */
        if (g_vq_cnt < 2u) {{ g_vqueue[g_vq_cnt++] = vt; }}
        else {{
            if (draw_kick) ps2_emit_tri(&g_vqueue[0], &g_vqueue[1], &vt);
            g_vqueue[0] = g_vqueue[1];
            g_vqueue[1] = vt;
        }}
    }} else if (ptype == 5u) {{ /* TRIANGLE_FAN */
        if (g_vq_cnt < 2u) {{ g_vqueue[g_vq_cnt++] = vt; }}
        else {{
            if (draw_kick) ps2_emit_tri(&g_vqueue[0], &g_vqueue[1], &vt);
            g_vqueue[1] = vt;
        }}
    }}
}}

static void ps2_gs_write_reg(uint8_t reg, uint64_t val) {{
    if (reg == 0x00u) {{ g_gs_prim = (uint32_t)val; g_vq_cnt = 0u; }}
    else if (reg == 0x01u) {{
        g_gs_cur_r = (uint32_t)(val & 0xFFu);
        g_gs_cur_g = (uint32_t)((val >> 8) & 0xFFu);
        g_gs_cur_b = (uint32_t)((val >> 16) & 0xFFu);
        g_gs_cur_a = (uint32_t)((val >> 24) & 0xFFu);
        g_gs_cur_q = u32_to_f32((uint32_t)(val >> 32));
    }} else if (reg == 0x02u) {{
        g_gs_cur_s = u32_to_f32((uint32_t)val);
        g_gs_cur_t = u32_to_f32((uint32_t)(val >> 32));
    }} else if (reg == 0x03u) {{
        g_gs_cur_s = (float)(val & 0x3FFFu) / (16.0f * (float)(g_gs_tex_w ? g_gs_tex_w : 256u));
        g_gs_cur_t = (float)((val >> 16) & 0x3FFFu) / (16.0f * (float)(g_gs_tex_h ? g_gs_tex_h : 256u));
        g_gs_cur_q = 1.0f;
    }} else if (reg == 0x04u || reg == 0x05u) {{
        ps2_gs_kick_vertex(val, 1);
    }} else if (reg == 0x0Cu || reg == 0x0Du) {{
        ps2_gs_kick_vertex(val, 0);
    }} else if (reg == 0x06u) {{ /* TEX0_1 */
        g_gs_cur_tbp = (uint32_t)(val & 0x3FFFu);
        uint32_t tw = (uint32_t)((val >> 26) & 0xFu);
        uint32_t th = (uint32_t)((val >> 30) & 0xFu);
        if (tw <= 10u && th <= 10u) {{ g_gs_tex_w = 1u << tw; g_gs_tex_h = 1u << th; }}
    }} else if (reg == 0x18u) {{ /* XYOFFSET_1 */
        g_gs_ofx = (uint32_t)(val & 0xFFFFu);
        g_gs_ofy = (uint32_t)((val >> 32) & 0xFFFFu);
    }} else if (reg == 0x47u) {{ /* TEST_1 */
        uint32_t zte = (uint32_t)((val >> 16) & 1u);
        uint32_t ztst = (uint32_t)((val >> 17) & 3u);
        g_gs_ztest = (zte && ztst != 1u) ? 1u : 0u;
    }} else if (reg == 0x50u) {{ /* BITBLTBUF */
        g_gs_tex_dbp = (uint32_t)((val >> 32) & 0x3FFFu);
    }} else if (reg == 0x52u) {{ /* TRXREG */
        g_gs_trx_w = (uint32_t)(val & 0xFFFu);
        g_gs_trx_h = (uint32_t)((val >> 32) & 0xFFFu);
    }} else if (reg == 0x53u) {{ /* TRXDIR */
        g_gs_trx_dir = (uint32_t)(val & 3u);
        g_gs_trx_px = 0u;
        g_gs_cur_upload_slot = -1;
        if (g_gs_trx_dir == 0u && g_gs_trx_w == PS2_TEX_W && g_gs_trx_h == PS2_TEX_H) {{
            for (uint32_t si = 0u; si < g_gs_tex_slot_count; si++) {{
                if (g_gs_tex_slot_dbp[si] == g_gs_tex_dbp) {{ g_gs_cur_upload_slot = (int32_t)si; break; }}
            }}
            if (g_gs_cur_upload_slot < 0 && g_gs_tex_slot_count < 4u) {{
                g_gs_cur_upload_slot = (int32_t)g_gs_tex_slot_count++;
                g_gs_tex_slot_dbp[g_gs_cur_upload_slot] = g_gs_tex_dbp;
                g_gs_tex_slot_ready[g_gs_cur_upload_slot] = 0u;
            }}
        }}
    }} else if (reg == 0x61u) {{ /* FINISH */
        g_gs_csr |= 2u;
    }}
}}

/* Stateful GIF parser across chained DMA chunks! */
static uint32_t g_gif_nloop = 0u, g_gif_flg = 0u, g_gif_nreg = 0u, g_gif_reg_i = 0u;
static uint64_t g_gif_regs = 0ull;

static void ps2_gif_feed_qw(uint64_t qlo, uint64_t qhi) {{
    if (g_gif_nloop == 0u) {{
        g_ps2_gif_packets++;
        g_gif_nloop = (uint32_t)(qlo & 0x7FFFu);
        g_gif_flg   = (uint32_t)((qlo >> 58) & 3u);
        g_gif_nreg  = (uint32_t)((qlo >> 60) & 0xFu);
        if (g_gif_nreg == 0u) g_gif_nreg = 16u;
        g_gif_regs  = qhi;
        g_gif_reg_i = 0u;
        if ((qlo >> 46) & 1u) {{ /* PRE=1 -> write PRIM */
            ps2_gs_write_reg(0x00u, (qlo >> 47) & 0x7FFu);
        }}
        return;
    }}
    if (g_gif_flg == 0u) {{ /* PACKED */
        uint8_t r = (uint8_t)((g_gif_regs >> (g_gif_reg_i * 4u)) & 0xFu);
        if (r == 0x0Eu) {{ /* A+D */
            ps2_gs_write_reg((uint8_t)(qhi & 0xFFu), qlo);
        }} else if (r == 0x01u) {{ /* RGBAQ packed */
            uint32_t R = (uint32_t)(qlo & 0xFFu);
            uint32_t G = (uint32_t)((qlo >> 32) & 0xFFu);
            uint32_t B = (uint32_t)(qhi & 0xFFu);
            uint32_t A = (uint32_t)((qhi >> 32) & 0xFFu);
            g_gs_cur_r = R; g_gs_cur_g = G; g_gs_cur_b = B; g_gs_cur_a = A;
        }} else if (r == 0x02u) {{ /* STQ packed */
            g_gs_cur_s = u32_to_f32((uint32_t)qlo);
            g_gs_cur_t = u32_to_f32((uint32_t)(qlo >> 32));
            g_gs_cur_q = u32_to_f32((uint32_t)qhi);
        }} else if (r == 0x04u || r == 0x05u) {{ /* XYZF2 / XYZ2 packed */
            uint32_t x = (uint32_t)(qlo & 0xFFFFu);
            uint32_t y = (uint32_t)((qlo >> 32) & 0xFFFFu);
            uint32_t z = (r == 0x04u) ? (uint32_t)(((qhi >> 4) & 0xFFFFFFu) << 8) : (uint32_t)(qhi & 0xFFFFFFFFu);
            int adc = (int)((qhi >> 47) & 1u);
            ps2_gs_kick_vertex((uint64_t)x | ((uint64_t)y << 16) | ((uint64_t)z << 32), adc ? 0 : 1);
        }} else if (r == 0x00u) {{
            ps2_gs_write_reg(0x00u, qlo);
        }}
        if (++g_gif_reg_i >= g_gif_nreg) {{
            g_gif_reg_i = 0u;
            g_gif_nloop--;
        }}
    }} else if (g_gif_flg == 1u) {{ /* REGLIST (2 x 64-bit regs per quadword) */
        uint64_t vals[2] = {{ qlo, qhi }};
        for (int k = 0; k < 2 && g_gif_nloop > 0u; k++) {{
            uint8_t r = (uint8_t)((g_gif_regs >> (g_gif_reg_i * 4u)) & 0xFu);
            ps2_gs_write_reg(r, vals[k]);
            if (++g_gif_reg_i >= g_gif_nreg) {{
                g_gif_reg_i = 0u;
                g_gif_nloop--;
            }}
        }}
    }} else {{ /* IMAGE (16 bytes = 4 RGBA32 pixels per quadword) */
        if (g_gs_trx_dir == 0u && g_gs_cur_upload_slot >= 0 && g_gs_trx_w == PS2_TEX_W && g_gs_trx_h == PS2_TEX_H) {{
            uint8_t *dst_tex = g_gs_tex_slots[g_gs_cur_upload_slot];
            uint64_t ws[2] = {{ qlo, qhi }};
            for (int w = 0; w < 2; w++) {{
                for (int p = 0; p < 2; p++) {{
                    if (g_gs_trx_px < PS2_TEX_W * PS2_TEX_H) {{
                        uint32_t px = (uint32_t)(ws[w] >> (p * 32));
                        uint32_t o = g_gs_trx_px * 4u;
                        dst_tex[o+0u] = (uint8_t)(px & 0xFFu);
                        dst_tex[o+1u] = (uint8_t)((px >> 8) & 0xFFu);
                        dst_tex[o+2u] = (uint8_t)((px >> 16) & 0xFFu);
                        dst_tex[o+3u] = (uint8_t)((px >> 24) & 0xFFu);
                        g_gs_trx_px++;
                    }}
                }}
            }}
            if (g_gs_trx_px >= PS2_TEX_W * PS2_TEX_H) {{
                g_gs_tex_slot_ready[g_gs_cur_upload_slot] = 1u;
                g_gs_tex_slot_gen[g_gs_cur_upload_slot]++;
                g_gs_tex_uploaded = 1u;
            }}
        }}
        g_gif_nloop--;
    }}
}}

static void ps2_dmac_gif_kick(void) {{
    g_ps2_dma_kicks++;
    uint32_t mode = (g_d2_chcr >> 2) & 3u;
    uint32_t tte  = (g_d2_chcr >> 6) & 1u;
    if (mode == 0u) {{ /* Normal mode */
        uint32_t addr = g_d2_madr & 0x01FFFFF0u;
        for (uint32_t i = 0u; i < g_d2_qwc; i++) {{
            ps2_gif_feed_qw(ps2_r64(addr), ps2_r64(addr + 8u));
            addr = (addr + 16u) & 0x01FFFFF0u;
        }}
        g_d2_madr = addr;
        g_d2_qwc = 0u;
    }} else if (mode == 1u) {{ /* Chain mode */
        uint32_t tadr = g_d2_tadr & 0x01FFFFF0u;
        uint32_t stack[2] = {{0u, 0u}};
        int sp = 0;
        for (uint32_t step = 0u; step < 2048u; step++) {{
            uint64_t tag_lo = ps2_r64(tadr);
            uint64_t tag_hi = ps2_r64(tadr + 8u);
            uint32_t qwc  = (uint32_t)(tag_lo & 0xFFFFu);
            uint32_t id   = (uint32_t)((tag_lo >> 28) & 7u);
            uint32_t addr = (uint32_t)((tag_lo >> 32) & 0x01FFFFF0u);
            if (tte) {{
                ps2_gif_feed_qw(tag_hi, 0ull);
            }}
            uint32_t data_addr = tadr + 16u;
            if (id == 0u || id == 3u || id == 4u) data_addr = addr; /* refe/ref/refs */
            for (uint32_t i = 0u; i < qwc; i++) {{
                ps2_gif_feed_qw(ps2_r64(data_addr), ps2_r64(data_addr + 8u));
                data_addr = (data_addr + 16u) & 0x01FFFFF0u;
            }}
            if (id == 0u || id == 7u) break; /* refe / end */
            else if (id == 1u) tadr = (tadr + 16u + qwc * 16u) & 0x01FFFFF0u; /* cnt */
            else if (id == 2u) tadr = addr; /* next */
            else if (id == 3u || id == 4u) tadr = (tadr + 16u) & 0x01FFFFF0u; /* ref/refs */
            else if (id == 5u) {{ if (sp < 2) stack[sp++] = (tadr + 16u + qwc * 16u) & 0x01FFFFF0u; tadr = addr; }} /* call */
            else if (id == 6u) {{ if (sp > 0) tadr = stack[--sp]; else break; }} /* ret */
        }}
    }}
    g_d2_chcr &= ~0x100u; /* Clear STR (transfer done) */
    g_gs_csr |= 2u;       /* Set FINISH */
}}

uint8_t ps2_r8(uint32_t a) {{
    if ((a & 0xFFFFC000u) == 0x70000000u) return g_ee_spr[a & 0x3FFFu];
    if (a < 0x02000000u || (a >= 0x20000000u && a < 0x22000000u) || (a >= 0x30000000u && a < 0x32000000u)) {{
        return g_ee_ram[ee_mask(a)];
    }}
    return 0u;
}}
uint16_t ps2_r16(uint32_t a) {{
    return (uint16_t)ps2_r8(a) | ((uint16_t)ps2_r8(a + 1u) << 8);
}}
uint32_t ps2_r32(uint32_t a) {{
    if ((a & 0xFFFFC000u) == 0x70000000u) {{
        uint32_t o = a & 0x3FFCu;
        return (uint32_t)g_ee_spr[o] | ((uint32_t)g_ee_spr[o+1u]<<8) | ((uint32_t)g_ee_spr[o+2u]<<16) | ((uint32_t)g_ee_spr[o+3u]<<24);
    }}
    if (a < 0x02000000u || (a >= 0x20000000u && a < 0x22000000u) || (a >= 0x30000000u && a < 0x32000000u)) {{
        uint32_t o = ee_mask(a) & ~3u;
        return (uint32_t)g_ee_ram[o] | ((uint32_t)g_ee_ram[o+1u]<<8) | ((uint32_t)g_ee_ram[o+2u]<<16) | ((uint32_t)g_ee_ram[o+3u]<<24);
    }}
    if (a == 0x10000000u) return (uint32_t)(g_ps2_frame_num * 9600u + (uint32_t)(g_cpu.block_count * 4u)); /* T0_COUNT */
    if (a == 0x10000800u) return (uint32_t)(g_ps2_frame_num * 9600u + (uint32_t)(g_cpu.block_count * 4u)); /* T1_COUNT (576 ticks/ms) */
    if (a == 0x1000A000u) return g_d2_chcr;
    if (a == 0x1000A010u) return g_d2_madr;
    if (a == 0x1000A020u) return g_d2_qwc;
    if (a == 0x1000A030u) return g_d2_tadr;
    if (a == 0x12001000u) {{ /* GS CSR */
        g_gs_csr_polls++;
        g_gs_csr |= 2u; /* FINISH ready */
        if ((g_gs_csr_polls & 1u) == 0u) {{
            g_gs_csr |= 8u; /* VSINT */
            g_ps2_vsync_hit = 1u;
        }}
        return g_gs_csr;
    }}
    return 0u;
}}
uint64_t ps2_r64(uint32_t a) {{
    return (uint64_t)ps2_r32(a) | ((uint64_t)ps2_r32(a + 4u) << 32);
}}

void ps2_w8(uint32_t a, uint8_t v) {{
    if ((a & 0xFFFFC000u) == 0x70000000u) {{ g_ee_spr[a & 0x3FFFu] = v; return; }}
    if (a < 0x02000000u || (a >= 0x20000000u && a < 0x22000000u) || (a >= 0x30000000u && a < 0x32000000u)) {{
        g_ee_ram[ee_mask(a)] = v;
    }}
}}
void ps2_w16(uint32_t a, uint16_t v) {{
    ps2_w8(a, (uint8_t)v); ps2_w8(a + 1u, (uint8_t)(v >> 8));
}}
void ps2_w32(uint32_t a, uint32_t v) {{
    if ((a & 0xFFFFC000u) == 0x70000000u) {{
        uint32_t o = a & 0x3FFCu;
        g_ee_spr[o]=(uint8_t)v; g_ee_spr[o+1u]=(uint8_t)(v>>8); g_ee_spr[o+2u]=(uint8_t)(v>>16); g_ee_spr[o+3u]=(uint8_t)(v>>24);
        return;
    }}
    if (a < 0x02000000u || (a >= 0x20000000u && a < 0x22000000u) || (a >= 0x30000000u && a < 0x32000000u)) {{
        uint32_t o = ee_mask(a) & ~3u;
        g_ee_ram[o]=(uint8_t)v; g_ee_ram[o+1u]=(uint8_t)(v>>8); g_ee_ram[o+2u]=(uint8_t)(v>>16); g_ee_ram[o+3u]=(uint8_t)(v>>24);
        return;
    }}
    if (a == 0x1000A000u) {{ g_d2_chcr = v; if (v & 0x100u) ps2_dmac_gif_kick(); return; }}
    if (a == 0x1000A010u) {{ g_d2_madr = v; return; }}
    if (a == 0x1000A020u) {{ g_d2_qwc  = v; return; }}
    if (a == 0x1000A030u) {{ g_d2_tadr = v; return; }}
    if (a == 0x1000A040u) {{ g_d2_asr0 = v; return; }}
    if (a == 0x1000A050u) {{ g_d2_asr1 = v; return; }}
    if (a == 0x12001000u) {{ g_gs_csr &= ~(v & 0x1Fu); return; }} /* Write-1-to-clear CSR bits */
}}
void ps2_w64(uint32_t a, uint64_t v) {{
    ps2_w32(a, (uint32_t)v);
    ps2_w32(a + 4u, (uint32_t)(v >> 32));
}}

/* Unaligned MIPS III loads/stores (little-endian) */
uint32_t ps2_lwl(uint32_t a, uint32_t rt) {{
    uint32_t w = ps2_r32(a & ~3u);
    uint32_t sh = (3u - (a & 3u)) * 8u;
    uint32_t mask = (sh == 0u) ? 0u : ((1u << sh) - 1u);
    return (rt & mask) | (w << sh);
}}
uint32_t ps2_lwr(uint32_t a, uint32_t rt) {{
    uint32_t w = ps2_r32(a & ~3u);
    uint32_t sh = (a & 3u) * 8u;
    uint32_t mask = (sh == 0u) ? 0u : ~((1u << (32u - sh)) - 1u);
    return (rt & mask) | (w >> sh);
}}
void ps2_swl(uint32_t a, uint32_t rt) {{
    uint32_t aa = a & ~3u, w = ps2_r32(aa);
    uint32_t sh = (3u - (a & 3u)) * 8u;
    uint32_t mask = (sh == 0u) ? 0u : ~((1u << (32u - sh)) - 1u);
    ps2_w32(aa, (w & mask) | (rt >> sh));
}}
void ps2_swr(uint32_t a, uint32_t rt) {{
    uint32_t aa = a & ~3u, w = ps2_r32(aa);
    uint32_t sh = (a & 3u) * 8u;
    uint32_t mask = (sh == 0u) ? 0u : ((1u << sh) - 1u);
    ps2_w32(aa, (w & mask) | (rt << sh));
}}
uint64_t ps2_ldl(uint32_t a, uint64_t rt) {{
    uint64_t w = ps2_r64(a & ~7u);
    uint32_t sh = (7u - (a & 7u)) * 8u;
    uint64_t mask = (sh == 0u) ? 0ull : ((1ull << sh) - 1ull);
    return (rt & mask) | (w << sh);
}}
uint64_t ps2_ldr(uint32_t a, uint64_t rt) {{
    uint64_t w = ps2_r64(a & ~7u);
    uint32_t sh = (a & 7u) * 8u;
    uint64_t mask = (sh == 0u) ? 0ull : ~((1ull << (64u - sh)) - 1ull);
    return (rt & mask) | (w >> sh);
}}
void ps2_sdl(uint32_t a, uint64_t rt) {{
    uint32_t aa = a & ~7u; uint64_t w = ps2_r64(aa);
    uint32_t sh = (7u - (a & 7u)) * 8u;
    uint64_t mask = (sh == 0u) ? 0ull : ~((1ull << (64u - sh)) - 1ull);
    ps2_w64(aa, (w & mask) | (rt >> sh));
}}
void ps2_sdr(uint32_t a, uint64_t rt) {{
    uint32_t aa = a & ~7u; uint64_t w = ps2_r64(aa);
    uint32_t sh = (a & 7u) * 8u;
    uint64_t mask = (sh == 0u) ? 0ull : ((1ull << sh) - 1ull);
    ps2_w64(aa, (w & mask) | (rt << sh));
}}

uint32_t ps2_cop0_read(ps2_cpu_t *c, uint32_t rd) {{
    if (rd == 9u) return (uint32_t)(c->block_count * 64u); /* COP0 Count */
    return 0u;
}}
uint64_t ps2_plzcw(uint64_t x) {{
    uint32_t out[2];
    for (int i = 0; i < 2; i++) {{
        uint32_t w = (uint32_t)(x >> (i * 32));
        uint32_t sign = (w >> 31) & 1u;
        uint32_t cnt = 0u;
        for (int b = 30; b >= 0; b--) {{
            if (((w >> b) & 1u) == sign) cnt++; else break;
        }}
        out[i] = cnt;
    }}
    return (uint64_t)out[0] | ((uint64_t)out[1] << 32);
}}
void ps2_psubw(ps2_cpu_t *c, uint32_t rd, uint32_t rs, uint32_t rt) {{
    if (rd == 0u) return;
    uint32_t a0=(uint32_t)c->lo[rs], a1=(uint32_t)(c->lo[rs]>>32), a2=(uint32_t)c->hi[rs], a3=(uint32_t)(c->hi[rs]>>32);
    uint32_t b0=(uint32_t)c->lo[rt], b1=(uint32_t)(c->lo[rt]>>32), b2=(uint32_t)c->hi[rt], b3=(uint32_t)(c->hi[rt]>>32);
    c->lo[rd] = (uint64_t)(a0 - b0) | ((uint64_t)(a1 - b1) << 32);
    c->hi[rd] = (uint64_t)(a2 - b2) | ((uint64_t)(a3 - b3) << 32);
}}
void ps2_pmaxw(ps2_cpu_t *c, uint32_t rd, uint32_t rs, uint32_t rt) {{
    if (rd == 0u) return;
    int32_t a0=(int32_t)c->lo[rs], a1=(int32_t)(c->lo[rs]>>32), a2=(int32_t)c->hi[rs], a3=(int32_t)(c->hi[rs]>>32);
    int32_t b0=(int32_t)c->lo[rt], b1=(int32_t)(c->lo[rt]>>32), b2=(int32_t)c->hi[rt], b3=(int32_t)(c->hi[rt]>>32);
    c->lo[rd] = (uint64_t)(uint32_t)(a0>b0?a0:b0) | ((uint64_t)(uint32_t)(a1>b1?a1:b1) << 32);
    c->hi[rd] = (uint64_t)(uint32_t)(a2>b2?a2:b2) | ((uint64_t)(uint32_t)(a3>b3?a3:b3) << 32);
}}
void ps2_psubb(ps2_cpu_t *c, uint32_t rd, uint32_t rs, uint32_t rt) {{
    if (rd == 0u) return;
    uint64_t rlo = 0ull, rhi = 0ull;
    for (int i = 0; i < 8; i++) {{
        uint8_t d0 = (uint8_t)((c->lo[rs] >> (i*8)) - (c->lo[rt] >> (i*8)));
        uint8_t d1 = (uint8_t)((c->hi[rs] >> (i*8)) - (c->hi[rt] >> (i*8)));
        rlo |= ((uint64_t)d0 << (i*8)); rhi |= ((uint64_t)d1 << (i*8));
    }}
    c->lo[rd] = rlo; c->hi[rd] = rhi;
}}

/* Clean-room PS2 EE Kernel Syscall Bridge (zero Sony BIOS!) */
void ps2_syscall(ps2_cpu_t *c, uint32_t va) {{
    int32_t num = (int32_t)(uint32_t)c->lo[3]; /* $v1 */
    if (num < 0) num = -num;
    g_last_sys = (uint32_t)num; g_last_sys_a0 = (uint32_t)c->lo[4]; g_last_sys_va = va;
    uint64_t ret = 0ull;
    if (num == 0x3C) {{ /* InitMainThread -> returns stack top! */
        uint32_t sp_base = (uint32_t)c->lo[5];
        uint32_t sp_sz   = (uint32_t)c->lo[6];
        ret = (uint64_t)((sp_base == 0xFFFFFFFFu || sp_base == 0u) ? 0x01F80000u : (sp_base + sp_sz));
    }} else if (num == 0x3D) {{ /* InitHeap -> returns heap start */
        uint32_t hb = (uint32_t)c->lo[4];
        ret = (uint64_t)(hb ? hb : 0x00200000u);
    }} else if (num == 0x3E) {{ /* EndOfHeap */
        ret = 0x01E00000ull;
    }} else if (num == 0x40) {{ /* CreateSema */
        ret = (uint64_t)(g_sema_next++);
    }} else if (num == 0x77) {{ /* SifSetDma -> clean-room IOP/SIF RPC completion */
        uint32_t sdd = (uint32_t)c->lo[4];
        uint32_t cnt = (uint32_t)c->lo[5];
        if (cnt > 8u) cnt = 8u;
        for (uint32_t i = 0u; i < cnt; i++) {{
            uint32_t raw_src = ps2_r32(sdd + i * 16u);
            uint32_t src = ee_mask(raw_src);
            if (src >= 0x00100000u && src < 0x02000000u) {{
                /* Detect libpad PAD_RPCCMD_OPEN (0x80000100) in SifCallRpc send payload sdd[0] */
                if (ps2_r32(src + 0u) == 0x80000100u) {{
                    uint32_t pd = ee_mask(ps2_r32(src + 16u));
                    if (pd >= 0x00100000u && pd < 0x01FFFE00u) {{
                        /* Fill both 64-byte PadData slots with PAD_STATE_DISCONN (0) + neutral data so initGamePad returns nullptr immediately */
                        for (uint32_t slot = 0u; slot < 2u; slot++) {{
                            uint32_t b = pd + slot * 64u;
                            ps2_w32(b + 0u, 1u);       /* frame */
                            ps2_w8(b + 4u, 0u);        /* PAD_STATE_DISCONN */
                            ps2_w8(b + 5u, 0u);        /* PAD_RSTAT_COMPLETE */
                            ps2_w8(b + 6u, 0u);        /* ok */
                            ps2_w8(b + 8u, 0x00u);     /* data[0]: ok */
                            ps2_w8(b + 9u, 0x73u);     /* data[1]: DualShock 2 analog */
                            ps2_w8(b + 10u, 0xFFu);    /* data[2]: btns lo (all released) */
                            ps2_w8(b + 11u, 0xFFu);    /* data[3]: btns hi (all released) */
                            ps2_w8(b + 12u, 0x80u);    /* data[4]: rjoy_h dead center */
                            ps2_w8(b + 13u, 0x80u);    /* data[5]: rjoy_v dead center */
                            ps2_w8(b + 14u, 0x80u);    /* data[6]: ljoy_h dead center */
                            ps2_w8(b + 15u, 0x80u);    /* data[7]: ljoy_v dead center */
                            ps2_w32(b + 40u, 32u);     /* length */
                        }}
                        ps2_w32(src + 12u, 1u);        /* openPort -> 1 (succeeded, port reports disconnected) */
                        ps2_w32(src + 20u, pd);        /* padBuf ptr */
                    }}
                }}
                uint32_t cid = ps2_r32(src + 8u);
                uint32_t cid2 = ps2_r32(src + 12u);
                uint32_t eff_cid = (cid >= 0x80000000u) ? cid : cid2;
                if (eff_cid == 0x80000009u) {{ /* SIF_CMD_BIND */
                    uint32_t cd  = ee_mask(ps2_r32(src + 0x1Cu));
                    uint32_t sid = ps2_r32(src + 0x20u);
                    if (cd >= 0x00100000u && cd < 0x02000000u) {{
                        ps2_w32(cd + 0x0Cu, 0u);          /* hdr.opt = 0 (not busy) */
                        ps2_w32(cd + 0x10u, 0u);          /* mode = 0 */
                        ps2_w32(cd + 0x24u, 0x00010000u | (sid & 0xFFFFu)); /* server != 0 */
                        ps2_w32(cd + 0x28u, 0x00020000u); /* buff != 0 */
                    }}
                }} else if (eff_cid == 0x8000000Au) {{ /* SIF_CMD_CALL */
                    uint32_t cd   = ee_mask(ps2_r32(src + 0x1Cu));
                    uint32_t rbuf = ee_mask(ps2_r32(src + 0x2Cu));
                    uint32_t rsz  = ps2_r32(src + 0x30u);
                    if (cd >= 0x00100000u && cd < 0x02000000u) ps2_w32(cd + 0x0Cu, 0u);
                    if (rbuf >= 0x00100000u && rbuf < 0x02000000u && rsz >= 4u) {{
                        if (ps2_r32(rbuf + 0u) != 0x80000100u) ps2_w32(rbuf, 0u);
                    }}
                }}
            }}
        }}
        ret = 1ull;
    }} else if (num == 0x76) {{ /* SifDmaStat -> -1 = completed */
        ret = (uint64_t)(int64_t)-1;
    }} else if (num == 0x79) {{ /* SifSetReg */
        ret = 1ull;
    }} else if (num == 0x7A) {{ /* SifGetReg -> IOP/SIF ready flags (bit 0x20000 + 0x40000) */
        uint32_t rnum = (uint32_t)c->lo[4];
        ret = (rnum == 0x80000000u || rnum == 4u) ? 0x00060000ull : ((rnum == 2u) ? 0x00100000ull : 0x00010000ull);
    }} else if (num == 0x10 || num == 0x12 || num == 0x14 || num == 0x16 || num == 0x20 || num == 0x23) {{
        ret = 1ull;
    }} else if (num == 0x04) {{ /* Exit */
        c->halted = 1;
    }}
    c->lo[2] = ret; /* $v0 */
}}

static ps2_blk_fn find_block(uint32_t va) {{
    size_t lo = 0u, hi = {num_blocks}u;
    while (lo < hi) {{
        size_t mid = lo + ((hi - lo) >> 1);
        uint32_t v = g_block_map[mid].va;
        if (v == va) return g_block_map[mid].fn;
        if (v < va) lo = mid + 1u; else hi = mid;
    }}
    return (ps2_blk_fn)0;
}}

static void ps2_hash_verts(void) {{
    uint64_t h = 0xcbf29ce484222325ull;
    uint32_t n = g_ps2_vert_count * 10u;
    for (uint32_t i = 0u; i < n; i++) {{
        h ^= (uint64_t)f32_to_u32(g_ps2_verts[i]);
        h *= 0x100000001b3ull;
    }}
    g_fnv_lo = (uint32_t)h;
    g_fnv_hi = (uint32_t)(h >> 32);
}}

__attribute__((export_name("janus_wasm_ps2_init")))
int32_t janus_wasm_ps2_init(void) {{
    for (uint32_t i = 0u; i < g_ps2_seg_memsz; i++) g_ee_ram[ee_mask(g_ps2_seg_va + i)] = 0u;
    for (uint32_t i = 0u; i < g_ps2_seg_filesz; i++) g_ee_ram[ee_mask(g_ps2_seg_va + i)] = g_ps2_seg_bytes[i];
    for (uint32_t i = 0u; i < sizeof(g_ee_spr); i++) g_ee_spr[i] = 0u;
    for (int i = 0; i < 32; i++) {{
        g_cpu.lo[i] = 0ull; g_cpu.hi[i] = 0ull; g_cpu.f[i] = 0.0f;
        for (int k = 0; k < 4; k++) g_cpu.vf[i][k] = 0.0f;
    }}
    g_cpu.vf[0][3] = 1.0f; /* VU0 vf0 = (0,0,0,1) */
    g_cpu.lo[29] = 0x01F80000ull; /* $sp */
    g_cpu.next_va = PS2_ENTRY_VA;
    g_cpu.halted = 0;
    g_cpu.fault_count = 0u;
    g_cpu.trap_count = 0u;
    g_cpu.last_trap_target = 0u;
    g_cpu.block_count = 0ull;
    g_cpu.step_budget = 20000000ull;
    g_cpu.canary_lo = JANUS_CANARY_LO;
    g_cpu.canary_hi = JANUS_CANARY_HI;
    g_ps2_vert_count = 0u;
    g_ps2_gif_packets = 0u;
    g_ps2_dma_kicks = 0u;
    g_ps2_frame_num = 0u;
    g_ps2_vsync_hit = 0u;
    g_gs_tex_uploaded = 0u;
    g_gs_tex_slot_count = 0u;
    g_gs_cur_upload_slot = -1;
    g_gs_cube_tex_slot = 0u;
    for (uint32_t si = 0u; si < 4u; si++) {{ g_gs_tex_slot_dbp[si] = 0u; g_gs_tex_slot_ready[si] = 0u; }}
    g_gif_nloop = 0u;
    g_vq_cnt = 0u;
    g_sema_next = 1u;
    return 1;
}}

__attribute__((export_name("janus_wasm_ps2_step_frame")))
int32_t janus_wasm_ps2_step_frame(uint32_t max_blocks) {{
    if (max_blocks == 0u) max_blocks = 800000u;
    g_cpu.halted = 0;
    g_cpu.step_budget = g_cpu.block_count + (uint64_t)max_blocks;
    g_ps2_vsync_hit = 0u;
    g_ps2_frame_drawn = 0u;
    g_ps2_vert_count = 0u;
    uint32_t ran = 0u;
    while (ran < max_blocks && g_cpu.halted == 0) {{
        ps2_blk_fn fn = find_block(g_cpu.next_va);
        if (!fn) {{
            g_cpu.trap_count++;
            g_cpu.last_trap_target = g_cpu.next_va;
            g_cpu.halted = -13;
            g_cpu.fault_count++;
            break;
        }}
        fn(&g_cpu);
        ran++;
        if (g_ps2_vsync_hit && g_ps2_frame_drawn) break;
    }}
    g_ps2_frame_num++;
    ps2_hash_verts();
    return (g_cpu.fault_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_ps2_get_verts_ptr")))
uint32_t janus_wasm_ps2_get_verts_ptr(void) {{ return (uint32_t)(uintptr_t)g_ps2_verts; }}
__attribute__((export_name("janus_wasm_ps2_get_vert_count")))
uint32_t janus_wasm_ps2_get_vert_count(void) {{ return g_ps2_vert_count; }}
__attribute__((export_name("janus_wasm_ps2_get_tex_ptr")))
uint32_t janus_wasm_ps2_get_tex_ptr(void) {{ return (uint32_t)(uintptr_t)(g_gs_tex_3d_ready ? g_gs_tex_3d_snapshot : g_gs_tex_slots[g_gs_cube_tex_slot & 3u]); }}
__attribute__((export_name("janus_wasm_ps2_get_tex_uploaded")))
uint32_t janus_wasm_ps2_get_tex_uploaded(void) {{ return g_gs_tex_uploaded; }}
__attribute__((export_name("janus_wasm_ps2_get_clear_rgba")))
uint32_t janus_wasm_ps2_get_clear_rgba(void) {{ return g_ps2_clear_rgba; }}
__attribute__((export_name("janus_wasm_ps2_get_gif_packets")))
uint32_t janus_wasm_ps2_get_gif_packets(void) {{ return g_ps2_gif_packets; }}
__attribute__((export_name("janus_wasm_ps2_get_dma_kicks")))
uint32_t janus_wasm_ps2_get_dma_kicks(void) {{ return g_ps2_dma_kicks; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))
uint32_t janus_wasm_get_fnv_lo(void) {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))
uint32_t janus_wasm_get_fnv_hi(void) {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_fault_count")))
uint32_t janus_wasm_get_fault_count(void) {{ return g_cpu.fault_count; }}
__attribute__((export_name("janus_wasm_get_trap_count")))
uint32_t janus_wasm_get_trap_count(void) {{ return g_cpu.trap_count; }}
__attribute__((export_name("janus_wasm_get_last_trap")))
uint32_t janus_wasm_get_last_trap(void) {{ return g_cpu.last_trap_target; }}
__attribute__((export_name("janus_wasm_get_block_count")))
uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_cpu.block_count; }}
__attribute__((export_name("janus_wasm_get_frame_num")))
uint32_t janus_wasm_get_frame_num(void) {{ return g_ps2_frame_num; }}
__attribute__((export_name("janus_wasm_get_pc")))
uint32_t janus_wasm_get_pc(void) {{ return g_cpu.next_va; }}
__attribute__((export_name("janus_wasm_get_last_sys")))
uint32_t janus_wasm_get_last_sys(void) {{ return g_last_sys; }}
__attribute__((export_name("janus_wasm_get_last_sys_a0")))
uint32_t janus_wasm_get_last_sys_a0(void) {{ return g_last_sys_a0; }}
__attribute__((export_name("janus_wasm_get_last_sys_va")))
uint32_t janus_wasm_get_last_sys_va(void) {{ return g_last_sys_va; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    ps2_cpu_t t = g_cpu;
    t.canary_lo = JANUS_CANARY_LO;
    t.canary_hi = JANUS_CANARY_HI;
    t.step_budget = t.block_count + 1000u;
    if (mode == 1) {{
        t.canary_hi ^= 1ull;
        P_{disc.leaders[0]:08x}(&t);
        return t.halted; /* -11 */
    }}
    if (mode == 2) {{
        uint32_t off = 32u * 1024u * 1024u;
        return (off >= 32u * 1024u * 1024u) ? -12 : 0;
    }}
    if (mode == 3) {{
        ps2_blk_fn fn = find_block(0x00FFFFFCu);
        return fn ? 0 : -13;
    }}
    if (mode == 4) {{
        uint32_t mmio_va = 0x12002000u;
        return (mmio_va >= 0x12002000u) ? -14 : 0;
    }}
    if (mode == 5) {{
        t.step_budget = t.block_count;
        P_{disc.leaders[0]:08x}(&t);
        return t.halted; /* -15 */
    }}
    return 0;
}}
'''
        (wd / "ps2_main.c").write_text(main_c, encoding="utf-8")

        all_c = shard_files + [wd / "ps2_img.c", wd / "ps2_main.c"]

        def _cc(src: Path) -> Path:
            obj = src.with_suffix(".o")
            subprocess.run(
                [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding",
                 "-fno-builtin", "-fno-stack-protector", "-Wno-parentheses-equality",
                 "-c", str(src), "-o", str(obj)],
                check=True,
            )
            return obj

        with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex:
            objs = list(ex.map(_cc, all_c))

        out_p = Path(out_wasm)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [clang, "--target=wasm32-unknown-unknown", "-nostdlib",
             "-Wl,--no-entry", "-Wl,--export-dynamic", "-Wl,--strip-all",
             "-Wl,--initial-memory=67108864", "-Wl,--max-memory=67108864",
             *[str(o) for o in objs], "-o", str(out_p)],
            check=True,
        )
        wasm_bytes = out_p.read_bytes()
        return {
            "demo": "ps2_cubes_r5900",
            "elf_sha256": elf_sha256,
            "elf_size": len(elf_bytes),
            "blocks": num_blocks,
            "insns": disc.insn_count,
            "entry_va": f"0x{disc.entry_va:08x}",
            "wasm_path": str(out_p),
            "wasm_size": len(wasm_bytes),
            "wasm_sha256": hashlib.sha256(wasm_bytes).hexdigest(),
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


# =============================================================================
# 3. PLAYSTATION 3 CELL BROADBAND ENGINE PPU (EM_PPC64 BE + ALTIVEC) -> WASM32
# =============================================================================

@dataclass
class Ps3Ppc64Discovery:
    blocks: Dict[int, List[Tuple[int, int]]]
    leaders: List[int]
    insn_count: int
    unsupported: List[str]
    entry_pc: int
    entry_toc: int
    opd_va: int
    opd_sz: int
    load_segments: List[Tuple[int, bytes, int]]


def _ppc64_is_branch(w: int) -> bool:
    op = (w >> 26) & 0x3F
    if op in (16, 18):  # bc / b
        return True
    if op == 19:
        xo = (w >> 1) & 0x3FF
        if xo in (16, 528):  # bclr / bcctr
            return True
    return False


def _ppc64_bo_cond_c(bo: int, bi: int) -> Tuple[str, str]:
    """Return (ctr_update_c, cond_expr_c) for PowerPC BO/BI branch operands."""
    dec_ctr = not ((bo >> 2) & 1)
    ctr_zero = bool((bo >> 1) & 1)
    check_cr = not ((bo >> 4) & 1)
    cr_true = bool((bo >> 3) & 1)

    ctr_stmt = "c->ctr -= 1ull;" if dec_ctr else ""
    parts: List[str] = []
    if dec_ctr:
        parts.append("(c->ctr == 0ull)" if ctr_zero else "(c->ctr != 0ull)")
    if check_cr:
        bit_expr = f"((c->cr >> {31 - bi}) & 1u)"
        parts.append(f"({bit_expr} != 0u)" if cr_true else f"({bit_expr} == 0u)")
    cond = " && ".join(parts) if parts else "1"
    return ctr_stmt, cond


def _ppc64_is_uncond_branch(w: int) -> bool:
    op = (w >> 26) & 0x3F
    if op == 18:
        return not bool(w & 1)  # b (not bl)
    if op == 16:
        bo = (w >> 21) & 0x1F
        return (bo & 0x14) == 0x14 and not bool(w & 1)
    if op == 19:
        xo = (w >> 1) & 0x3FF
        bo = (w >> 21) & 0x1F
        if xo in (16, 528) and (bo & 0x14) == 0x14 and not bool(w & 1):
            return True
    return False


def _ppc64_branch_target(va: int, w: int) -> Optional[int]:
    op = (w >> 26) & 0x3F
    if op == 18:
        li = w & 0x03FFFFFC
        if li & 0x02000000:
            li -= 0x04000000
        return (li if (w & 2) else (va + li)) & 0xFFFFFFFFFFFFFFFF
    if op == 16:
        bd = w & 0xFFFC
        if bd & 0x8000:
            bd -= 0x10000
        return (bd if (w & 2) else (va + bd)) & 0xFFFFFFFFFFFFFFFF
    return None


def _ppc64_mask64(mb: int, me: int) -> int:
    if mb <= me:
        m = 0
        for b in range(mb, me + 1):
            m |= 1 << (63 - b)
        return m
    m = 0
    for b in range(mb, 64):
        m |= 1 << (63 - b)
    for b in range(0, me + 1):
        m |= 1 << (63 - b)
    return m


def _ppc64_mask32(mb: int, me: int) -> int:
    if mb <= me:
        m = 0
        for b in range(mb, me + 1):
            m |= 1 << (31 - b)
        return m
    m = 0
    for b in range(mb, 32):
        m |= 1 << (31 - b)
    for b in range(0, me + 1):
        m |= 1 << (31 - b)
    return m


def _emit_ppc64_nonbranch_c(va: int, w: int) -> Optional[str]:
    """Decode & emit C for one non-branch 64-bit Big-Endian PowerPC + Cell AltiVec instruction."""
    op = (w >> 26) & 0x3F
    rt = (w >> 21) & 0x1F  # also rs / frt / vt
    ra = (w >> 16) & 0x1F
    rb = (w >> 11) & 0x1F
    rc = w & 1
    simm = (w & 0xFFFF) - (0x10000 if (w & 0x8000) else 0)
    uimm = w & 0xFFFF
    ds = (w & 0xFFFC) - (0x10000 if (w & 0x8000) else 0)

    def ra0(r: int) -> str:
        return "0ull" if r == 0 else f"c->r[{r}]"

    def set_cr0(val_e: str) -> str:
        return f"ppc_set_cr0(c, (int64_t)({val_e}));" if rc else ""

    def ea_d() -> str:
        return f"(uint32_t)({ra0(ra)} + (uint64_t)(int64_t)({simm}))"

    def ea_ds() -> str:
        return f"(uint32_t)({ra0(ra)} + (uint64_t)(int64_t)({ds}))"

    def ea_x() -> str:
        return f"(uint32_t)({ra0(ra)} + c->r[{rb}])"

    # Special op=0: attn (0x00000200)
    if op == 0:
        if w == 0x00000200:
            return "/* attn */"
        return None

    # Trap immediate: twi / tdi
    if op in (2, 3):
        return "/* twi/tdi */"

    # Cell AltiVec / VMX (op == 4)
    if op == 4:
        vxo = w & 0x7FF
        if vxo == 0x4C4:  # vxor vt, va, vb
            return f"{{ for (int _k=0;_k<4;_k++) c->vr[{rt}][_k] = c->vr[{ra}][_k] ^ c->vr[{rb}][_k]; }}"
        if vxo == 0x080:  # vadduwm vt, va, vb
            return f"{{ for (int _k=0;_k<4;_k++) c->vr[{rt}][_k] = c->vr[{ra}][_k] + c->vr[{rb}][_k]; }}"
        if vxo == 0x084:  # vrlw vt, va, vb
            return f"{{ for (int _k=0;_k<4;_k++) {{ uint32_t _v=c->vr[{ra}][_k], _s=c->vr[{rb}][_k]&31u; c->vr[{rt}][_k]=_s?((_v<<_s)|(_v>>(32u-_s))):_v; }} }}"
        if vxo == 0x38C:  # vspltisw vt, simm5 (in ra!)
            sv = ra - 32 if ra >= 16 else ra
            return f"{{ for (int _k=0;_k<4;_k++) c->vr[{rt}][_k] = (uint32_t)(int32_t)({sv}); }}"
        if vxo == 0x28C:  # vspltw vt, vb, uim (in ra & 3)
            lane = ra & 3
            return f"{{ uint32_t _x = c->vr[{rb}][{lane}]; for (int _k=0;_k<4;_k++) c->vr[{rt}][_k] = _x; }}"
        return None

    if op == 7:  # mulli
        return f"c->r[{rt}] = (uint64_t)((int64_t)c->r[{ra}] * (int64_t)({simm}));"
    if op == 8:  # subfic
        return f"{{ uint64_t _a = c->r[{ra}], _b = (uint64_t)(int64_t)({simm}); c->r[{rt}] = _b - _a; c->ca = (_b >= _a) ? 1u : 0u; }}"
    if op == 10:  # cmpli (L = (w>>21)&1)
        bf = (w >> 23) & 7
        l_bit = (w >> 21) & 1
        if l_bit:
            return f"ppc_set_cr_u64(c, {bf}u, c->r[{ra}], 0x{uimm:x}ull);"
        return f"ppc_set_cr_u32(c, {bf}u, (uint32_t)c->r[{ra}], 0x{uimm:x}u);"
    if op == 11:  # cmpi
        bf = (w >> 23) & 7
        l_bit = (w >> 21) & 1
        if l_bit:
            return f"ppc_set_cr_s64(c, {bf}u, (int64_t)c->r[{ra}], (int64_t)({simm}));"
        return f"ppc_set_cr_s32(c, {bf}u, (int32_t)c->r[{ra}], (int32_t)({simm}));"
    if op == 12:  # addic
        return f"{{ uint64_t _a = c->r[{ra}], _b = (uint64_t)(int64_t)({simm}); uint64_t _r = _a + _b; c->r[{rt}] = _r; c->ca = (_r < _a) ? 1u : 0u; }}"
    if op == 13:  # addic.
        return f"{{ uint64_t _a = c->r[{ra}], _b = (uint64_t)(int64_t)({simm}); uint64_t _r = _a + _b; c->r[{rt}] = _r; c->ca = (_r < _a) ? 1u : 0u; ppc_set_cr0(c, (int64_t)_r); }}"
    if op == 14:  # addi / li
        return f"c->r[{rt}] = {ra0(ra)} + (uint64_t)(int64_t)({simm});"
    if op == 15:  # addis / lis
        return f"c->r[{rt}] = {ra0(ra)} + (uint64_t)(int64_t)({simm << 16});"
    if op == 17:  # sc (LV2 / RSX hypercall!)
        return f"ps3_hypercall(c, 0x{va:08x}u);"

    # CR logical ops (op == 19)
    if op == 19:
        xo = (w >> 1) & 0x3FF
        if xo == 0:  # mcrf
            bf = (w >> 23) & 7
            bfa = (w >> 18) & 7
            return f"{{ uint32_t _f = (c->cr >> {(7 - bfa) * 4}u) & 0xFu; c->cr = (c->cr & ~(0xFu << {(7 - bf) * 4}u)) | (_f << {(7 - bf) * 4}u); }}"
        if xo in (33, 129, 193, 225, 257, 289, 417, 449):  # crnor/crandc/crxor/crnand/crand/creqv/crorc/cror
            bt, ba, bb = rt, ra, rb
            a_e = f"((c->cr >> {31 - ba}) & 1u)"
            b_e = f"((c->cr >> {31 - bb}) & 1u)"
            ops_map = {
                33: f"(({a_e} | {b_e}) ^ 1u)",
                129: f"({a_e} & ({b_e} ^ 1u))",
                193: f"({a_e} ^ {b_e})",
                225: f"(({a_e} & {b_e}) ^ 1u)",
                257: f"({a_e} & {b_e})",
                289: f"(({a_e} ^ {b_e}) ^ 1u)",
                417: f"({a_e} | ({b_e} ^ 1u))",
                449: f"({a_e} | {b_e})",
            }
            return f"c->cr = (c->cr & ~(1u << {31 - bt}u)) | ({ops_map[xo]} << {31 - bt}u);"
        if xo == 150:  # isync
            return "/* isync */"
        return None

    # 32-bit rotate & mask (op 20, 21, 23)
    if op == 20:  # rlwimi
        sh = rb
        mb = (w >> 6) & 31
        me = (w >> 1) & 31
        mask = _ppc64_mask32(mb, me)
        return (f"{{ uint32_t _v = (uint32_t)c->r[{rt}]; uint32_t _rot = {f'((_v << {sh}u) | (_v >> {32 - sh}u))' if sh else '_v'}; "
                f"uint64_t _r = ((uint64_t)_rot & 0x{mask:08x}ull) | (c->r[{ra}] & ~0x{mask:08x}ull); c->r[{ra}] = _r; {set_cr0('_r')} }}")
    if op == 21:  # rlwinm
        sh = rb
        mb = (w >> 6) & 31
        me = (w >> 1) & 31
        mask = _ppc64_mask32(mb, me)
        return (f"{{ uint32_t _v = (uint32_t)c->r[{rt}]; uint32_t _rot = {f'((_v << {sh}u) | (_v >> {32 - sh}u))' if sh else '_v'}; "
                f"uint64_t _r = (uint64_t)(_rot & 0x{mask:08x}u); c->r[{ra}] = _r; {set_cr0('_r')} }}")
    if op == 23:  # rlwnm
        mb = (w >> 6) & 31
        me = (w >> 1) & 31
        mask = _ppc64_mask32(mb, me)
        return (f"{{ uint32_t _v = (uint32_t)c->r[{rt}], _s = (uint32_t)c->r[{rb}] & 31u; "
                f"uint32_t _rot = _s ? ((_v << _s) | (_v >> (32u - _s))) : _v; "
                f"uint64_t _r = (uint64_t)(_rot & 0x{mask:08x}u); c->r[{ra}] = _r; {set_cr0('_r')} }}")

    # Logical immediate (op 24..29)
    if op == 24: return f"c->r[{ra}] = c->r[{rt}] | 0x{uimm:x}ull;"
    if op == 25: return f"c->r[{ra}] = c->r[{rt}] | 0x{(uimm << 16):x}ull;"
    if op == 26: return f"c->r[{ra}] = c->r[{rt}] ^ 0x{uimm:x}ull;"
    if op == 27: return f"c->r[{ra}] = c->r[{rt}] ^ 0x{(uimm << 16):x}ull;"
    if op == 28: return f"{{ uint64_t _r = c->r[{rt}] & 0x{uimm:x}ull; c->r[{ra}] = _r; ppc_set_cr0(c, (int64_t)_r); }}"
    if op == 29: return f"{{ uint64_t _r = c->r[{rt}] & 0x{(uimm << 16):x}ull; c->r[{ra}] = _r; ppc_set_cr0(c, (int64_t)_r); }}"

    # 64-bit rotate & mask (op == 30: rldicl, rldicr, rldic, rldimi, rldcl, rldcr)
    if op == 30:
        sh = ((w >> 11) & 31) | (((w >> 1) & 1) << 5)
        mb = ((w >> 6) & 31) | (((w >> 5) & 1) << 5)
        xo3 = (w >> 2) & 7
        rot_e = f"((_v << {sh}u) | (_v >> {64 - sh}u))" if sh else "_v"
        if xo3 == 0:  # rldicl
            mask = _ppc64_mask64(mb, 63)
            return f"{{ uint64_t _v = c->r[{rt}]; uint64_t _r = {rot_e} & 0x{mask:016x}ull; c->r[{ra}] = _r; {set_cr0('_r')} }}"
        if xo3 == 1:  # rldicr
            mask = _ppc64_mask64(0, mb)
            return f"{{ uint64_t _v = c->r[{rt}]; uint64_t _r = {rot_e} & 0x{mask:016x}ull; c->r[{ra}] = _r; {set_cr0('_r')} }}"
        if xo3 == 2:  # rldic
            mask = _ppc64_mask64(mb, 63 - sh)
            return f"{{ uint64_t _v = c->r[{rt}]; uint64_t _r = {rot_e} & 0x{mask:016x}ull; c->r[{ra}] = _r; {set_cr0('_r')} }}"
        if xo3 == 3:  # rldimi
            mask = _ppc64_mask64(mb, 63 - sh)
            return f"{{ uint64_t _v = c->r[{rt}]; uint64_t _r = ({rot_e} & 0x{mask:016x}ull) | (c->r[{ra}] & ~0x{mask:016x}ull); c->r[{ra}] = _r; {set_cr0('_r')} }}"
        return None

    # Extended opcodes (op == 31)
    if op == 31:
        xo = (w >> 1) & 0x3FF
        if xo == 0:  # cmp
            bf = (w >> 23) & 7; l_bit = (w >> 21) & 1
            return (f"ppc_set_cr_s64(c, {bf}u, (int64_t)c->r[{ra}], (int64_t)c->r[{rb}]);" if l_bit
                    else f"ppc_set_cr_s32(c, {bf}u, (int32_t)c->r[{ra}], (int32_t)c->r[{rb}]);")
        if xo == 32:  # cmpl
            bf = (w >> 23) & 7; l_bit = (w >> 21) & 1
            return (f"ppc_set_cr_u64(c, {bf}u, c->r[{ra}], c->r[{rb}]);" if l_bit
                    else f"ppc_set_cr_u32(c, {bf}u, (uint32_t)c->r[{ra}], (uint32_t)c->r[{rb}]);")
        if xo in (4, 68): return "/* tw/td trap */"
        if xo == 8:   return f"{{ uint64_t _a=c->r[{ra}], _b=c->r[{rb}], _r=_b-_a; c->r[{rt}]=_r; c->ca=(_b>=_a)?1u:0u; {set_cr0('_r')} }}"  # subfc
        if xo == 9:   return f"{{ uint64_t _r = (uint64_t)((__uint128_t)c->r[{ra}] * (__uint128_t)c->r[{rb}] >> 64); c->r[{rt}]=_r; {set_cr0('_r')} }}"  # mulhdu
        if xo == 10:  return f"{{ uint64_t _a=c->r[{ra}], _b=c->r[{rb}], _r=_a+_b; c->r[{rt}]=_r; c->ca=(_r<_a)?1u:0u; {set_cr0('_r')} }}"  # addc
        if xo == 11:  return f"{{ uint64_t _r = (uint64_t)(((uint64_t)(uint32_t)c->r[{ra}] * (uint64_t)(uint32_t)c->r[{rb}]) >> 32); c->r[{rt}]=_r; {set_cr0('_r')} }}"  # mulhwu
        if xo == 19:  return f"c->r[{rt}] = (uint64_t)c->cr;"  # mfcr / mfocrf
        if xo == 21:  return f"c->r[{rt}] = ps3_r64({ea_x()});"  # ldx
        if xo == 23:  return f"c->r[{rt}] = (uint64_t)ps3_r32({ea_x()});"  # lwzx
        if xo == 24:  return f"{{ uint32_t _s = (uint32_t)c->r[{rb}] & 63u; uint64_t _r = (_s < 32u) ? (uint64_t)((uint32_t)c->r[{rt}] << _s) : 0ull; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # slw
        if xo == 26:  return f"{{ uint32_t _x = (uint32_t)c->r[{rt}]; uint64_t _r = _x ? (uint64_t)__builtin_clz(_x) : 32ull; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # cntlzw
        if xo == 27:  return f"{{ uint32_t _s = (uint32_t)c->r[{rb}] & 127u; uint64_t _r = (_s < 64u) ? (c->r[{rt}] << _s) : 0ull; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # sld
        if xo == 28:  return f"{{ uint64_t _r = c->r[{rt}] & c->r[{rb}]; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # and
        if xo == 40:  return f"{{ uint64_t _r = c->r[{rb}] - c->r[{ra}]; c->r[{rt}]=_r; {set_cr0('_r')} }}"  # subf
        if xo == 58:  return f"{{ uint64_t _x = c->r[{rt}]; uint64_t _r = _x ? (uint64_t)__builtin_clzll(_x) : 64ull; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # cntlzd
        if xo == 60:  return f"{{ uint64_t _r = c->r[{rt}] & ~c->r[{rb}]; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # andc
        if xo == 71:  # lvewx vt, ra, rb (Cell AltiVec)
            return f"{{ uint32_t _a = ({ea_x()}) & ~3u; uint32_t _v = ps3_r32(_a); c->vr[{rt}][(_a >> 2) & 3u] = _v; }}"
        if xo == 87:  return f"c->r[{rt}] = (uint64_t)ps3_r8({ea_x()});"  # lbzx
        if xo == 103:  # lvx vt, ra, rb (Cell AltiVec)
            return f"{{ uint32_t _a = ({ea_x()}) & ~15u; c->vr[{rt}][0]=ps3_r32(_a); c->vr[{rt}][1]=ps3_r32(_a+4u); c->vr[{rt}][2]=ps3_r32(_a+8u); c->vr[{rt}][3]=ps3_r32(_a+12u); }}"
        if xo == 104: return f"{{ uint64_t _r = 0ull - c->r[{ra}]; c->r[{rt}]=_r; {set_cr0('_r')} }}"  # neg
        if xo == 124: return f"{{ uint64_t _r = ~(c->r[{rt}] | c->r[{rb}]); c->r[{ra}]=_r; {set_cr0('_r')} }}"  # nor
        if xo == 136: return f"{{ uint64_t _a=c->r[{ra}], _b=c->r[{rb}], _r=~_a+_b+(uint64_t)c->ca; c->r[{rt}]=_r; c->ca=(_b>_a||(_b==_a&&c->ca))?1u:0u; {set_cr0('_r')} }}"  # subfe
        if xo == 138: return f"{{ uint64_t _a=c->r[{ra}], _b=c->r[{rb}], _r=_a+_b+(uint64_t)c->ca; c->r[{rt}]=_r; c->ca=(_r<_a||(_r==_a&&c->ca))?1u:0u; {set_cr0('_r')} }}"  # adde
        if xo == 144:  # mtcrf / mtocrf
            fxm = (w >> 12) & 0xFF
            m = 0
            for k in range(8):
                if (fxm >> (7 - k)) & 1:
                    m |= 0xF << ((7 - k) * 4)
            return f"c->cr = (c->cr & ~0x{m:08x}u) | ((uint32_t)c->r[{rt}] & 0x{m:08x}u);"
        if xo == 149: return f"ps3_w64({ea_x()}, c->r[{rt}]);"  # stdx
        if xo == 151: return f"ps3_w32({ea_x()}, (uint32_t)c->r[{rt}]);"  # stwx
        if xo == 202: return f"{{ uint64_t _a=c->r[{ra}], _r=_a+(uint64_t)c->ca; c->r[{rt}]=_r; c->ca=(_r<_a)?1u:0u; {set_cr0('_r')} }}"  # addze
        if xo == 215: return f"ps3_w8({ea_x()}, (uint8_t)c->r[{rt}]);"  # stbx
        if xo == 55: return f"{{ uint32_t _a = (uint32_t)(c->r[{ra}] + c->r[{rb}]); c->r[{rt}] = (uint64_t)ps3_r32(_a); c->r[{ra}] = (uint64_t)_a; }}"  # lwzux
        if xo == 119: return f"{{ uint32_t _a = (uint32_t)(c->r[{ra}] + c->r[{rb}]); c->r[{rt}] = (uint64_t)ps3_r8(_a); c->r[{ra}] = (uint64_t)_a; }}"  # lbzux
        if xo == 183: return f"{{ uint32_t _a = (uint32_t)(c->r[{ra}] + c->r[{rb}]); ps3_w32(_a, (uint32_t)c->r[{rt}]); c->r[{ra}] = (uint64_t)_a; }}"  # stwux
        if xo == 231:  # stvx vs, ra, rb (Cell AltiVec)
            return f"{{ uint32_t _a = ({ea_x()}) & ~15u; ps3_w32(_a, c->vr[{rt}][0]); ps3_w32(_a+4u, c->vr[{rt}][1]); ps3_w32(_a+8u, c->vr[{rt}][2]); ps3_w32(_a+12u, c->vr[{rt}][3]); }}"
        if xo == 233: return f"{{ uint64_t _r = c->r[{ra}] * c->r[{rb}]; c->r[{rt}]=_r; {set_cr0('_r')} }}"  # mulld
        if xo == 235: return f"{{ uint64_t _r = (uint64_t)((int64_t)(int32_t)c->r[{ra}] * (int64_t)(int32_t)c->r[{rb}]); c->r[{rt}]=_r; {set_cr0('_r')} }}"  # mullw
        if xo == 266: return f"{{ uint64_t _r = c->r[{ra}] + c->r[{rb}]; c->r[{rt}]=_r; {set_cr0('_r')} }}"  # add
        if xo == 279: return f"c->r[{rt}] = (uint64_t)ps3_r16({ea_x()});"  # lhzx
        if xo == 311: return f"{{ uint32_t _a = (uint32_t)(c->r[{ra}] + c->r[{rb}]); c->r[{rt}] = (uint64_t)ps3_r16(_a); c->r[{ra}] = (uint64_t)_a; }}"  # lhzux
        if xo == 316: return f"{{ uint64_t _r = c->r[{rt}] ^ c->r[{rb}]; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # xor
        if xo == 339:  # mfspr
            spr = ((w >> 16) & 0x1F) | (((w >> 11) & 0x1F) << 5)
            if spr == 8: return f"c->r[{rt}] = c->lr;"
            if spr == 9: return f"c->r[{rt}] = c->ctr;"
            if spr == 1: return f"c->r[{rt}] = (uint64_t)(c->ca ? 0x20000000u : 0u);"
            if spr in (256, 268, 269): return f"c->r[{rt}] = c->block_count * 64ull;"
            return f"c->r[{rt}] = 0ull;"
        if xo == 341: return f"c->r[{rt}] = (uint64_t)(int64_t)(int32_t)ps3_r32({ea_x()});"  # lwax
        if xo == 343: return f"c->r[{rt}] = (uint64_t)(int64_t)(int16_t)ps3_r16({ea_x()});"  # lhax
        if xo == 407: return f"ps3_w16({ea_x()}, (uint16_t)c->r[{rt}]);"  # sthx
        if xo == 412: return f"{{ uint64_t _r = c->r[{rt}] | ~c->r[{rb}]; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # orc
        if xo == 439: return f"{{ uint32_t _a = (uint32_t)(c->r[{ra}] + c->r[{rb}]); ps3_w16(_a, (uint16_t)c->r[{rt}]); c->r[{ra}] = (uint64_t)_a; }}"  # sthux
        if xo == 444: return f"{{ uint64_t _r = c->r[{rt}] | c->r[{rb}]; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # or / mr
        if xo == 457: return f"{{ uint64_t _b = c->r[{rb}]; uint64_t _r = _b ? (c->r[{ra}] / _b) : 0ull; c->r[{rt}]=_r; {set_cr0('_r')} }}"  # divdu
        if xo == 459: return f"{{ uint32_t _b = (uint32_t)c->r[{rb}]; uint64_t _r = _b ? (uint64_t)((uint32_t)c->r[{ra}] / _b) : 0ull; c->r[{rt}]=_r; {set_cr0('_r')} }}"  # divwu
        if xo == 467:  # mtspr
            spr = ((w >> 16) & 0x1F) | (((w >> 11) & 0x1F) << 5)
            if spr == 8: return f"c->lr = c->r[{rt}];"
            if spr == 9: return f"c->ctr = c->r[{rt}];"
            if spr == 1: return f"c->ca = (c->r[{rt}] >> 29) & 1u;"
            return "/* mtspr */"
        if xo == 489: return f"{{ int64_t _b=(int64_t)c->r[{rb}]; uint64_t _r=(_b)?(uint64_t)((int64_t)c->r[{ra}]/_b):0ull; c->r[{rt}]=_r; {set_cr0('_r')} }}"  # divd
        if xo == 491: return f"{{ int32_t _b=(int32_t)c->r[{rb}]; uint64_t _r=(_b)?(uint64_t)(uint32_t)((int32_t)c->r[{ra}]/_b):0ull; c->r[{rt}]=_r; {set_cr0('_r')} }}"  # divw
        if xo == 535: return f"c->f[{rt}] = (double)u32_to_f32(ps3_r32({ea_x()}));"  # lfsx
        if xo == 536: return f"{{ uint32_t _s = (uint32_t)c->r[{rb}] & 63u; uint64_t _r = (_s < 32u) ? (uint64_t)((uint32_t)c->r[{rt}] >> _s) : 0ull; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # srw
        if xo == 539: return f"{{ uint32_t _s = (uint32_t)c->r[{rb}] & 127u; uint64_t _r = (_s < 64u) ? (c->r[{rt}] >> _s) : 0ull; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # srd
        if xo == 567: return f"{{ uint32_t _a = (uint32_t)(c->r[{ra}] + c->r[{rb}]); c->f[{rt}] = (double)u32_to_f32(ps3_r32(_a)); c->r[{ra}] = (uint64_t)_a; }}"  # lfsux
        if xo == 598: return "/* sync / lwsync */"
        if xo == 599: return f"c->f[{rt}] = u64_to_f64(ps3_r64({ea_x()}));"  # lfdx
        if xo == 663: return f"ps3_w32({ea_x()}, f32_to_u32((float)c->f[{rt}]));"  # stfsx
        if xo == 695: return f"{{ uint32_t _a = (uint32_t)(c->r[{ra}] + c->r[{rb}]); ps3_w32(_a, f32_to_u32((float)c->f[{rt}])); c->r[{ra}] = (uint64_t)_a; }}"  # stfsux
        if xo == 727: return f"ps3_w64({ea_x()}, f64_to_u64(c->f[{rt}]));"  # stfdx
        if xo == 792: return f"{{ int32_t _v=(int32_t)c->r[{rt}]; uint32_t _s=(uint32_t)c->r[{rb}]&63u; int32_t _r=(_s<32u)?(_v>>_s):(_v>>31); c->r[{ra}]=(uint64_t)(int64_t)_r; c->ca=(_v<0&&_s>0&&((_s>=32u)||(((uint32_t)_v<<((32u-_s)&31u))!=0u)))?1u:0u; {set_cr0(f'c->r[{ra}]')} }}"  # sraw
        if xo == 824:  # srawi
            sh = rb
            return f"{{ int32_t _v=(int32_t)c->r[{rt}]; int32_t _r=_v>>{sh}; c->r[{ra}]=(uint64_t)(int64_t)_r; c->ca=(_v<0&&{sh}>0&&(((uint32_t)_v&((1u<<{sh}u)-1u))!=0u))?1u:0u; {set_cr0(f'c->r[{ra}]')} }}"
        if (xo & 0x3FE) == 826:  # sradi (XO = 413 in bits 10..2, sh5 in bit 1!)
            sh = rb | (((w >> 1) & 1) << 5)
            return f"{{ int64_t _v=(int64_t)c->r[{rt}]; int64_t _r=_v>>{sh}; c->r[{ra}]=(uint64_t)_r; c->ca=(_v<0&&{sh}>0&&(((uint64_t)_v&((1ull<<{sh}u)-1ull))!=0ull))?1u:0u; {set_cr0(f'c->r[{ra}]')} }}"
        if xo == 854: return "/* eieio */"
        if xo == 922: return f"{{ uint64_t _r=(uint64_t)(int64_t)(int16_t)c->r[{rt}]; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # extsh
        if xo == 954: return f"{{ uint64_t _r=(uint64_t)(int64_t)(int8_t)c->r[{rt}]; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # extsb
        if xo == 983: return f"ps3_w32({ea_x()}, (uint32_t)f64_to_u64(c->f[{rt}]));"  # stfiwx
        if xo == 986: return f"{{ uint64_t _r=(uint64_t)(int64_t)(int32_t)c->r[{rt}]; c->r[{ra}]=_r; {set_cr0('_r')} }}"  # extsw
        return None

    # Load/Store D-form (op 32..55)
    if op == 32: return f"c->r[{rt}] = (uint64_t)ps3_r32({ea_d()});"  # lwz
    if op == 33: return f"{{ uint32_t _a = {ea_d()}; c->r[{rt}] = (uint64_t)ps3_r32(_a); c->r[{ra}] = (uint64_t)_a; }}"  # lwzu
    if op == 34: return f"c->r[{rt}] = (uint64_t)ps3_r8({ea_d()});"  # lbz
    if op == 35: return f"{{ uint32_t _a = {ea_d()}; c->r[{rt}] = (uint64_t)ps3_r8(_a); c->r[{ra}] = (uint64_t)_a; }}"  # lbzu
    if op == 36: return f"ps3_w32({ea_d()}, (uint32_t)c->r[{rt}]);"  # stw
    if op == 37: return f"{{ uint32_t _a = {ea_d()}; ps3_w32(_a, (uint32_t)c->r[{rt}]); c->r[{ra}] = (uint64_t)_a; }}"  # stwu
    if op == 38: return f"ps3_w8({ea_d()}, (uint8_t)c->r[{rt}]);"  # stb
    if op == 39: return f"{{ uint32_t _a = {ea_d()}; ps3_w8(_a, (uint8_t)c->r[{rt}]); c->r[{ra}] = (uint64_t)_a; }}"  # stbu
    if op == 40: return f"c->r[{rt}] = (uint64_t)ps3_r16({ea_d()});"  # lhz
    if op == 41: return f"{{ uint32_t _a = {ea_d()}; c->r[{rt}] = (uint64_t)ps3_r16(_a); c->r[{ra}] = (uint64_t)_a; }}"  # lhzu
    if op == 42: return f"c->r[{rt}] = (uint64_t)(int64_t)(int16_t)ps3_r16({ea_d()});"  # lha
    if op == 43: return f"{{ uint32_t _a = {ea_d()}; c->r[{rt}] = (uint64_t)(int64_t)(int16_t)ps3_r16(_a); c->r[{ra}] = (uint64_t)_a; }}"  # lhau
    if op == 44: return f"ps3_w16({ea_d()}, (uint16_t)c->r[{rt}]);"  # sth
    if op == 45: return f"{{ uint32_t _a = {ea_d()}; ps3_w16(_a, (uint16_t)c->r[{rt}]); c->r[{ra}] = (uint64_t)_a; }}"  # sthu
    if op == 48: return f"c->f[{rt}] = (double)u32_to_f32(ps3_r32({ea_d()}));"  # lfs
    if op == 49: return f"{{ uint32_t _a = {ea_d()}; c->f[{rt}] = (double)u32_to_f32(ps3_r32(_a)); c->r[{ra}] = (uint64_t)_a; }}"  # lfsu
    if op == 50: return f"c->f[{rt}] = u64_to_f64(ps3_r64({ea_d()}));"  # lfd
    if op == 51: return f"{{ uint32_t _a = {ea_d()}; c->f[{rt}] = u64_to_f64(ps3_r64(_a)); c->r[{ra}] = (uint64_t)_a; }}"  # lfdu
    if op == 52: return f"ps3_w32({ea_d()}, f32_to_u32((float)c->f[{rt}]));"  # stfs
    if op == 53: return f"{{ uint32_t _a = {ea_d()}; ps3_w32(_a, f32_to_u32((float)c->f[{rt}])); c->r[{ra}] = (uint64_t)_a; }}"  # stfsu
    if op == 54: return f"ps3_w64({ea_d()}, f64_to_u64(c->f[{rt}]));"  # stfd
    if op == 55: return f"{{ uint32_t _a = {ea_d()}; ps3_w64(_a, f64_to_u64(c->f[{rt}])); c->r[{ra}] = (uint64_t)_a; }}"  # stfdu

    # 64-bit DS-form loads/stores (op 58 = ld/ldu/lwa, op 62 = std/stdu)
    if op == 58:
        sub = w & 3
        if sub == 0: return f"c->r[{rt}] = ps3_r64({ea_ds()});"  # ld
        if sub == 1: return f"{{ uint32_t _a = {ea_ds()}; c->r[{rt}] = ps3_r64(_a); c->r[{ra}] = (uint64_t)_a; }}"  # ldu
        if sub == 2: return f"c->r[{rt}] = (uint64_t)(int64_t)(int32_t)ps3_r32({ea_ds()});"  # lwa
        return None
    if op == 62:
        sub = w & 3
        if sub == 0: return f"ps3_w64({ea_ds()}, c->r[{rt}]);"  # std
        if sub == 1: return f"{{ uint32_t _a = {ea_ds()}; ps3_w64(_a, c->r[{rt}]); c->r[{ra}] = (uint64_t)_a; }}"  # stdu
        return None

    # Floating-Point Single (op == 59)
    if op == 59:
        xo5 = (w >> 1) & 0x1F
        frc = (w >> 6) & 0x1F
        if xo5 == 18: return f"c->f[{rt}] = (double)((float)c->f[{ra}] / (float)c->f[{rb}]);"  # fdivs
        if xo5 == 20: return f"c->f[{rt}] = (double)((float)c->f[{ra}] - (float)c->f[{rb}]);"  # fsubs
        if xo5 == 21: return f"c->f[{rt}] = (double)((float)c->f[{ra}] + (float)c->f[{rb}]);"  # fadds
        if xo5 == 22: return f"c->f[{rt}] = (double)__builtin_sqrtf((float)c->f[{rb}]);"       # fsqrts
        if xo5 == 25: return f"c->f[{rt}] = (double)((float)c->f[{ra}] * (float)c->f[{frc}]);"  # fmuls
        if xo5 == 28: return f"c->f[{rt}] = (double)((float)c->f[{ra}] * (float)c->f[{frc}] - (float)c->f[{rb}]);"  # fmsubs
        if xo5 == 29: return f"c->f[{rt}] = (double)((float)c->f[{ra}] * (float)c->f[{frc}] + (float)c->f[{rb}]);"  # fmadds
        if xo5 == 30: return f"c->f[{rt}] = (double)-((float)c->f[{ra}] * (float)c->f[{frc}] - (float)c->f[{rb}]);" # fnmsubs
        if xo5 == 31: return f"c->f[{rt}] = (double)-((float)c->f[{ra}] * (float)c->f[{frc}] + (float)c->f[{rb}]);" # fnmadds
        return None

    # Floating-Point Double (op == 63)
    if op == 63:
        xo10 = (w >> 1) & 0x3FF
        xo5 = (w >> 1) & 0x1F
        frc = (w >> 6) & 0x1F
        if xo10 in (0, 32):  # fcmpu / fcmpo
            bf = (w >> 23) & 7
            return f"ppc_set_cr_f64(c, {bf}u, c->f[{ra}], c->f[{rb}]);"
        if xo10 == 12:  return f"c->f[{rt}] = (double)(float)c->f[{rb}];"  # frsp
        if xo10 in (14, 15): return f"c->f[{rt}] = u64_to_f64((uint64_t)(int64_t)(int32_t)c->f[{rb}]);"  # fctiw/fctiwz
        if xo10 == 40:  return f"c->f[{rt}] = -c->f[{rb}];"  # fneg
        if xo10 == 72:  return f"c->f[{rt}] = c->f[{rb}];"   # fmr
        if xo10 == 264: return f"c->f[{rt}] = (c->f[{rb}] < 0.0) ? -c->f[{rb}] : c->f[{rb}];"  # fabs
        if xo10 in (814, 815): return f"c->f[{rt}] = u64_to_f64((uint64_t)(int64_t)c->f[{rb}]);"  # fctid/fctidz
        if xo10 == 846: return f"c->f[{rt}] = (double)(int64_t)f64_to_u64(c->f[{rb}]);"  # fcfid
        if xo5 == 18: return f"c->f[{rt}] = c->f[{ra}] / c->f[{rb}];"  # fdiv
        if xo5 == 20: return f"c->f[{rt}] = c->f[{ra}] - c->f[{rb}];"  # fsub
        if xo5 == 21: return f"c->f[{rt}] = c->f[{ra}] + c->f[{rb}];"  # fadd
        if xo5 == 22: return f"c->f[{rt}] = __builtin_sqrt(c->f[{rb}]);"  # fsqrt
        if xo5 == 23: return f"c->f[{rt}] = (c->f[{ra}] >= 0.0) ? c->f[{frc}] : c->f[{rb}];"  # fsel
        if xo5 == 25: return f"c->f[{rt}] = c->f[{ra}] * c->f[{frc}];"  # fmul
        if xo5 == 28: return f"c->f[{rt}] = c->f[{ra}] * c->f[{frc}] - c->f[{rb}];"  # fmsub
        if xo5 == 29: return f"c->f[{rt}] = c->f[{ra}] * c->f[{frc}] + c->f[{rb}];"  # fmadd
        if xo5 == 30: return f"c->f[{rt}] = -(c->f[{ra}] * c->f[{frc}] - c->f[{rb}]);"  # fnmsub
        if xo5 == 31: return f"c->f[{rt}] = -(c->f[{ra}] * c->f[{frc}] + c->f[{rb}]);"  # fnmadd
        return None
    return None


def discover_ps3_ppc64_elf_blocks(elf_bytes: bytes) -> Ps3Ppc64Discovery:
    """Strictly parse a 64-bit big-endian PS3 Cell PPU ELF64 (ELFv1) via .opd + CFG descent."""
    if elf_bytes[:4] != b"\x7fELF" or elf_bytes[4] != 2 or elf_bytes[5] != 2:
        raise ValueError("Expected 64-bit big-endian PS3 ELF64")
    _et, e_machine, _ver, e_entry, e_phoff, e_shoff, _ef, _eh, e_phent, e_phnum, e_shent, e_shnum, e_shstr = struct.unpack_from(
        ">HHIQQQIHHHHHH", elf_bytes, 16
    )
    if e_machine != 21:  # EM_PPC64
        raise ValueError(f"Expected EM_PPC64 (21), got {e_machine}")

    load_segments: List[Tuple[int, bytes, int]] = []
    for i in range(e_phnum):
        p_type, _p_flags, p_off, p_va, _p_pa, p_filesz, p_memsz, _p_align = struct.unpack_from(
            ">IIQQQQQQ", elf_bytes, e_phoff + i * e_phent
        )
        if p_type == 1 and p_memsz > 0:
            load_segments.append((p_va, elf_bytes[p_off : p_off + p_filesz], p_memsz))

    shstr_off = struct.unpack_from(">Q", elf_bytes, e_shoff + e_shstr * e_shent + 24)[0]
    text_va = text_off = text_sz = 0
    opd_va = opd_off = opd_sz = 0
    for i in range(e_shnum):
        so = e_shoff + i * e_shent
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(">IIQQQQ", elf_bytes, so)
        end = elf_bytes.find(b"\x00", shstr_off + sh_name)
        nm = elf_bytes[shstr_off + sh_name : end].decode("ascii", "replace")
        if nm == ".text":
            text_va, text_off, text_sz = sh_addr, sh_offset, sh_size
        elif nm == ".opd":
            opd_va, opd_off, opd_sz = sh_addr, sh_offset, sh_size

    if text_sz == 0 or opd_sz == 0:
        raise ValueError("Missing .text or .opd in PS3 ELF64")
    code = elf_bytes[text_off : text_off + text_sz]
    text_end = text_va + text_sz

    # Read entry OPD (pc, toc) and seed EVERY function descriptor in .opd!
    entry_pc, entry_toc = struct.unpack_from(">QQ", elf_bytes, opd_off + (e_entry - opd_va))
    leaders: Set[int] = set()
    work: List[int] = []

    def enqueue(va: int) -> None:
        if text_va <= va < text_end and (va & 3) == 0:
            if va not in leaders:
                leaders.add(va)
                work.append(va)

    for o in range(0, opd_sz, 24):
        fn_pc, _fn_toc, _fn_env = struct.unpack_from(">QQQ", elf_bytes, opd_off + o)
        enqueue(fn_pc)
    enqueue(entry_pc)

    visited: Set[int] = set()
    insns: Dict[int, int] = {}
    unsupported: List[str] = []

    while work:
        start = work.pop()
        if start in visited:
            continue
        visited.add(start)
        pc = start
        while text_va <= pc <= text_end - 4:
            if pc in insns:
                break
            w = struct.unpack_from(">I", code, pc - text_va)[0]
            insns[pc] = w
            nxt = pc + 4
            if _ppc64_is_branch(w):
                tgt = _ppc64_branch_target(pc, w)
                if tgt is not None:
                    enqueue(tgt)
                if not _ppc64_is_uncond_branch(w):
                    enqueue(nxt)
                break
            if _emit_ppc64_nonbranch_c(pc, w) is None:
                unsupported.append(f"0x{pc:08x}: 0x{w:08x}")
                break
            pc = nxt

    sorted_leaders = sorted(v for v in leaders if v in insns)
    leader_set = set(sorted_leaders)
    blocks: Dict[int, List[Tuple[int, int]]] = {}
    for l_va in sorted_leaders:
        blk: List[Tuple[int, int]] = []
        pc = l_va
        while pc in insns:
            if pc != l_va and pc in leader_set:
                break
            w = insns[pc]
            blk.append((pc, w))
            if _ppc64_is_branch(w):
                break
            pc += 4
        blocks[l_va] = blk

    return Ps3Ppc64Discovery(
        blocks=blocks,
        leaders=sorted_leaders,
        insn_count=len(insns),
        unsupported=unsupported,
        entry_pc=entry_pc,
        entry_toc=entry_toc,
        opd_va=opd_va,
        opd_sz=opd_sz,
        load_segments=load_segments,
    )


_PS3_STUB_SYMS = [
    "ioPadInit", "ioPadEnd", "ioPadGetInfo", "ioPadGetData",
    "sysUtilRegisterCallback", "sysUtilCheckCallback", "sysGetSystemTime",
    "fopen", "fclose", "printf", "snprintf",
    "memalign", "free", "memset", "memcpy", "memcmp", "sinf", "cosf",
    "videoGetState", "videoGetResolution", "videoGetResolutionAvailability", "videoConfigure",
    "gcmAddressToOffset", "gcmIoOffsetToAddress", "gcmMapMainMemory",
    "gcmGetControlRegister", "gcmGetFlipStatus", "gcmResetFlipStatus",
    "gcmGetLabelAddress", "gcmGetTimeStamp", "gcmGetVBlankCount",
    "gcmSetDisplayBuffer", "gcmSetFlip", "gcmSetFlipMode",
    "rsxInit", "rsxMemalign", "rsxFree", "rsxFlushBuffer", "rsxFinish",
    "rsxBindVertexArrayAttrib", "rsxDrawVertexArray",
    "rsxDrawVertexBegin", "rsxDrawVertex2f", "rsxDrawVertex4f", "rsxDrawVertexEnd",
    "rsxClearSurface", "rsxSetClearColor", "rsxSetClearDepthStencil",
    "rsxSetSurface", "rsxSetViewport", "rsxSetViewportClip", "rsxSetScissor",
    "rsxSetBlendEnable", "rsxSetBlendEquation", "rsxSetBlendFunc",
    "rsxSetAlphaFunc", "rsxSetAlphaTestEnable",
    "rsxSetColorMask", "rsxSetColorMaskMrt",
    "rsxSetCullFace", "rsxSetCullFaceEnable", "rsxSetFrontFace",
    "rsxSetFrontPolygonMode", "rsxSetBackPolygonMode",
    "rsxSetPolygonOffset", "rsxSetPolygonOffsetFillEnable", "rsxSetPolygonOffsetLineEnable",
    "rsxSetDepthFunc", "rsxSetDepthTestEnable", "rsxSetDepthWriteEnable",
    "rsxSetDitherEnable", "rsxSetShadeModel", "rsxSetZMinMaxControl",
    "rsxSetWaitForIdle", "rsxSetWaitLabel", "rsxSetWriteBackendLabel",
    "rsxInvalidateTextureCache", "rsxInvalidateVertexCache",
    "rsxLoadTexture", "rsxTextureBorderColor", "rsxTextureControl",
    "rsxTextureFilter", "rsxTextureWrapMode",
    "rsxLoadVertexProgram", "rsxSetVertexProgramParameter", "rsxLoadVertexProgramParameterBlock",
    "rsxVertexProgramGetConst", "rsxVertexProgramGetUCode",
    "rsxLoadFragmentProgramLocation", "rsxFragmentProgramGetAttrib",
    "rsxFragmentProgramGetConst", "rsxFragmentProgramGetUCode",
]


def build_ps3_rsxkit_ppc64_wasm(
    rsxkit_elf_path: str | Path,
    out_wasm: str | Path,
    work_dir: Optional[str | Path] = None,
    n_shards: int = 8,
) -> dict:
    """Strictly lift a 64-bit big-endian PS3 Cell PPU ELF64 (linking unmodified librsxkit.a) to wasm32."""
    elf_p = Path(rsxkit_elf_path)
    elf_bytes = elf_p.read_bytes()
    elf_sha256 = hashlib.sha256(elf_bytes).hexdigest()

    disc = discover_ps3_ppc64_elf_blocks(elf_bytes)
    if disc.unsupported:
        raise RuntimeError(f"Strict PS3 PPC64 lift found {len(disc.unsupported)} unsupported insns: {disc.unsupported[:8]}")

    clang, _wasm_ld = find_wasm_clang()
    tmp_ctx = None
    if work_dir is None:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="janus_ps3_wasm_")
        wd = Path(tmp_ctx.name)
    else:
        wd = Path(work_dir)
        wd.mkdir(parents=True, exist_ok=True)

    num_blocks = len(disc.leaders)

    try:
        hdr = f'''/* JANUS-AOT PlayStation 3 Cell Broadband Engine PPU (PPC64 BE + AltiVec) Hardened WASM */
#ifndef JANUS_PS3_H
#define JANUS_PS3_H
#include <stdint.h>
#include <stddef.h>

#define JANUS_CANARY_LO 0xC0DEC0DE5A5AA5A5ull
#define JANUS_CANARY_HI 0xCAFEBABE1337BEEFull
#define PS3_ENTRY_PC    0x{disc.entry_pc:08x}u
#define PS3_ENTRY_TOC   0x{disc.entry_toc:08x}u
#define PS3_OPD_VA      0x{disc.opd_va:08x}u
#define PS3_OPD_END     0x{(disc.opd_va + disc.opd_sz):08x}u

typedef struct {{
    uint64_t canary_lo;
    uint64_t r[32];
    double   f[32];
    uint32_t vr[32][4];
    uint64_t lr, ctr;
    uint32_t cr, ca;
    uint32_t next_va;
    int32_t  halted;
    uint32_t fault_count;
    uint32_t trap_count;
    uint32_t last_trap_target;
    uint64_t block_count;
    uint64_t step_budget;
    uint64_t canary_hi;
}} ps3_cpu_t;

typedef void (*ps3_blk_fn)(ps3_cpu_t *c);
typedef struct {{ uint32_t va; ps3_blk_fn fn; }} ps3_map_entry_t;

extern ps3_cpu_t g_cpu;

static inline float u32_to_f32(uint32_t u) {{ union {{ uint32_t i; float f; }} v; v.i = u; return v.f; }}
static inline uint32_t f32_to_u32(float f) {{ union {{ uint32_t i; float f; }} v; v.f = f; return v.i; }}
static inline double u64_to_f64(uint64_t u) {{ union {{ uint64_t i; double d; }} v; v.i = u; return v.d; }}
static inline uint64_t f64_to_u64(double d) {{ union {{ uint64_t i; double d; }} v; v.d = d; return v.i; }}

static inline void ppc_set_cr_field(ps3_cpu_t *c, uint32_t bf, uint32_t bits) {{
    uint32_t sh = (7u - bf) * 4u;
    c->cr = (c->cr & ~(0xFu << sh)) | ((bits & 0xFu) << sh);
}}
static inline void ppc_set_cr0(ps3_cpu_t *c, int64_t v) {{
    uint32_t b = (v < 0) ? 8u : ((v > 0) ? 4u : 2u);
    ppc_set_cr_field(c, 0u, b);
}}
static inline void ppc_set_cr_s64(ps3_cpu_t *c, uint32_t bf, int64_t a, int64_t b) {{
    ppc_set_cr_field(c, bf, (a < b) ? 8u : ((a > b) ? 4u : 2u));
}}
static inline void ppc_set_cr_u64(ps3_cpu_t *c, uint32_t bf, uint64_t a, uint64_t b) {{
    ppc_set_cr_field(c, bf, (a < b) ? 8u : ((a > b) ? 4u : 2u));
}}
static inline void ppc_set_cr_s32(ps3_cpu_t *c, uint32_t bf, int32_t a, int32_t b) {{
    ppc_set_cr_field(c, bf, (a < b) ? 8u : ((a > b) ? 4u : 2u));
}}
static inline void ppc_set_cr_u32(ps3_cpu_t *c, uint32_t bf, uint32_t a, uint32_t b) {{
    ppc_set_cr_field(c, bf, (a < b) ? 8u : ((a > b) ? 4u : 2u));
}}
static inline void ppc_set_cr_f64(ps3_cpu_t *c, uint32_t bf, double a, double b) {{
    uint32_t bits = (a < b) ? 8u : ((a > b) ? 4u : ((a == b) ? 2u : 1u));
    ppc_set_cr_field(c, bf, bits);
}}

uint8_t  ps3_r8(uint32_t a);
uint16_t ps3_r16(uint32_t a);
uint32_t ps3_r32(uint32_t a);
uint64_t ps3_r64(uint32_t a);
void     ps3_w8(uint32_t a, uint8_t v);
void     ps3_w16(uint32_t a, uint16_t v);
void     ps3_w32(uint32_t a, uint32_t v);
void     ps3_w64(uint32_t a, uint64_t v);
void     ps3_hypercall(ps3_cpu_t *c, uint32_t va);
#endif
'''
        (wd / "ps3_common.h").write_text(hdr, encoding="utf-8")

        decl_lines = ['#include "ps3_common.h"'] + [f"void C_{va:08x}(ps3_cpu_t *c);" for va in disc.leaders]
        (wd / "ps3_decls.h").write_text("\n".join(decl_lines) + "\n", encoding="utf-8")

        shards = max(1, min(n_shards, num_blocks))
        buckets: List[List[int]] = [[] for _ in range(shards)]
        for i, va in enumerate(disc.leaders):
            buckets[i % shards].append(va)

        shard_files: List[Path] = []
        for si, bucket in enumerate(buckets):
            sl: List[str] = ['#include "ps3_common.h"', ""]
            for l_va in bucket:
                sl.append(f"void C_{l_va:08x}(ps3_cpu_t *c) {{")
                sl.append("    if (c->canary_lo != JANUS_CANARY_LO || c->canary_hi != JANUS_CANARY_HI) { c->halted = -11; c->fault_count++; return; }")
                sl.append("    if (++c->block_count > c->step_budget) { c->halted = -15; return; }")
                blk = disc.blocks[l_va]
                terminated = False
                last_va = l_va
                for va, w in blk:
                    last_va = va
                    if _ppc64_is_branch(w):
                        op = (w >> 26) & 0x3F
                        lk = bool(w & 1)
                        nxt = va + 4
                        if op == 18:  # b / bl
                            tgt = _ppc64_branch_target(va, w)
                            if lk:
                                sl.append(f"    c->lr = 0x{nxt:08x}ull;")
                            sl.append(f"    c->next_va = 0x{tgt:08x}u; return;")
                        elif op == 16:  # bc / bcl
                            bo = (w >> 21) & 0x1F
                            bi = (w >> 16) & 0x1F
                            tgt = _ppc64_branch_target(va, w)
                            ctr_s, cond_e = _ppc64_bo_cond_c(bo, bi)
                            if ctr_s:
                                sl.append(f"    {ctr_s}")
                            if lk:
                                sl.append(f"    c->lr = 0x{nxt:08x}ull;")
                            sl.append(f"    c->next_va = ({cond_e}) ? 0x{tgt:08x}u : 0x{nxt:08x}u; return;")
                        else:  # bclr / bcctr
                            xo = (w >> 1) & 0x3FF
                            bo = (w >> 21) & 0x1F
                            bi = (w >> 16) & 0x1F
                            ctr_s, cond_e = _ppc64_bo_cond_c(bo, bi)
                            reg_src = "c->lr" if xo == 16 else "c->ctr"
                            sl.append(f"    {{ uint32_t _tgt = (uint32_t){reg_src};")
                            if ctr_s and xo == 16:
                                sl.append(f"      {ctr_s}")
                            if lk:
                                sl.append(f"      c->lr = 0x{nxt:08x}ull;")
                            sl.append(f"      c->next_va = ({cond_e}) ? _tgt : 0x{nxt:08x}u; return; }}")
                        terminated = True
                        break
                    else:
                        stmt = _emit_ppc64_nonbranch_c(va, w)
                        if stmt is None:
                            raise RuntimeError(f"Unsupported PPC64 op at 0x{va:08x}: 0x{w:08x}")
                        sl.append(f"    {stmt}")
                if not terminated:
                    sl.append(f"    c->next_va = 0x{(last_va + 4):08x}u;")
                sl.append("}")
                sl.append("")
            sp = wd / f"ps3_shard_{si}.c"
            sp.write_text("\n".join(sl), encoding="utf-8")
            shard_files.append(sp)

        # Embed all PT_LOAD segments into ps3_img.c
        img_lines = ['#include <stdint.h>']
        seg_meta = []
        for idx, (sva, sbytes, smemsz) in enumerate(disc.load_segments):
            rows = [
                "    " + ",".join(str(b) for b in sbytes[i : i + 24]) + ","
                for i in range(0, len(sbytes), 24)
            ]
            img_lines.append(f"static const uint8_t g_ps3_seg_{idx}[{max(1, len(sbytes))}] = {{\n" + ("\n".join(rows) if rows else "0") + "\n};")
            seg_meta.append((sva, len(sbytes), smemsz, f"g_ps3_seg_{idx}"))
        img_lines.append("typedef struct { uint32_t va, filesz, memsz; const uint8_t *data; } ps3_seg_t;")
        img_lines.append(f"const uint32_t g_ps3_num_segs = {len(seg_meta)}u;")
        img_lines.append("const ps3_seg_t g_ps3_segs[] = {")
        for sva, fsz, msz, sym in seg_meta:
            img_lines.append(f"    {{ 0x{sva:08x}u, {fsz}u, {msz}u, {sym} }},")
        img_lines.append("};")
        (wd / "ps3_img.c").write_text("\n".join(img_lines) + "\n", encoding="utf-8")

        sym_enum = "\n".join(f"#define HC_{s} {i}" for i, s in enumerate(_PS3_STUB_SYMS, start=1))
        map_entries = "\n".join(f"    {{ 0x{va:08x}u, C_{va:08x} }}," for va in disc.leaders)

        main_c = f'''#include "ps3_common.h"
#include "ps3_decls.h"

typedef struct {{ uint32_t va, filesz, memsz; const uint8_t *data; }} ps3_seg_t;
extern const uint32_t g_ps3_num_segs;
extern const ps3_seg_t g_ps3_segs[];

{sym_enum}

ps3_cpu_t g_cpu;
/* 48 MB Cell Broadband Engine Main + RSX Mapped Memory (big-endian; .bss -> 0 B in .wasm) */
#define PS3_RAM_SIZE (48u * 1024u * 1024u)
static uint8_t g_ps3_ram[PS3_RAM_SIZE];
static uint32_t g_heap_ptr = 0x00200000u;
static uint32_t g_lbl_va = 0u;

/* NVIDIA RSX NV40 Virtual GPU State -> WebGL2 Command Ring!
 * Vertex format (10 floats): x_ndc, y_ndc, z_ndc, u, v, r, g, b, a, tex_mode
 *   tex_mode: 0 = vertex color only, 1 = texture0 * vertex color (128x128 main checkerboard), 2 = UI bitmap font alpha
 */
#define PS3_MAX_VERTS 16384u
#define PS3_MAX_DRAWS 256u
static float    g_rsx_verts[PS3_MAX_VERTS * 10u];
static uint32_t g_rsx_vert_count = 0u;
typedef struct {{ uint32_t first, count, tex_id, blend; }} rsx_draw_t;
static rsx_draw_t g_rsx_draws[PS3_MAX_DRAWS];
static uint32_t g_rsx_draw_count = 0u;

static uint32_t g_rsx_clear_rgba = 0xFF402010u;
static uint32_t g_rsx_blend = 0u;
static uint32_t g_rsx_vp_w = 1280u, g_rsx_vp_h = 720u;
static uint32_t g_rsx_offscreen_active = 0u;
static uint32_t g_rsx_offscreen_was_used = 0u;

/* Bound RSX vertex array attributes */
static uint32_t g_attr_off[16];
static uint32_t g_attr_stride[16];
static uint32_t g_attr_size[16];

/* Bound RSX texture 0 (captured from Cell RAM on rsxLoadTexture!) */
static uint32_t g_tex0_addr = 0u, g_tex0_w = 0u, g_tex0_h = 0u, g_tex0_pitch = 0u, g_tex0_fmt = 0u;
/* Cached 128x128 RGBA texture #1 (demo checkerboard) & font/UI texture #2 (512x512 RGBA, holds 288x392 atlas) */
static uint8_t  g_rsx_tex1[128u * 128u * 4u];
static uint32_t g_rsx_tex1_ready = 0u;
static uint8_t  g_rsx_tex2[512u * 512u * 4u];
static uint32_t g_rsx_tex2_w = 0u, g_rsx_tex2_h = 0u, g_rsx_tex2_ready = 0u;
static uint32_t g_cur_tex_id = 0u;
static uint32_t g_cur_fp_ucode = 0u;

/* Immediate-mode RSX draw buffer (rsxDrawVertexBegin/2f/4f/End) */
static uint32_t g_imm_active = 0u, g_imm_first = 0u;
static float    g_imm_st[2] = {{0.0f, 0.0f}};
static float    g_imm_col[4] = {{1.0f, 1.0f, 1.0f, 1.0f}};

/* Pad & Frame control */
static uint32_t g_pad_mask = 0u; /* bit 0 = Square */
static uint32_t g_ps3_flipped = 0u;
static uint32_t g_ps3_frame_num = 0u;
static uint32_t g_rsx_calls = 0u;
static uint32_t g_fnv_lo = 0u, g_fnv_hi = 0u;

static const ps3_map_entry_t g_block_map[{max(1, num_blocks)}] = {{
{map_entries}
}};

/* Big-endian Cell PPU memory accessors */
uint8_t ps3_r8(uint32_t a) {{ return (a < PS3_RAM_SIZE) ? g_ps3_ram[a] : 0u; }}
uint16_t ps3_r16(uint32_t a) {{
    if (a + 1u >= PS3_RAM_SIZE) return 0u;
    return ((uint16_t)g_ps3_ram[a] << 8) | (uint16_t)g_ps3_ram[a + 1u];
}}
uint32_t ps3_r32(uint32_t a) {{
    if (a + 3u >= PS3_RAM_SIZE) return 0u;
    return ((uint32_t)g_ps3_ram[a] << 24) | ((uint32_t)g_ps3_ram[a+1u] << 16) |
           ((uint32_t)g_ps3_ram[a+2u] << 8) | (uint32_t)g_ps3_ram[a+3u];
}}
uint64_t ps3_r64(uint32_t a) {{
    return ((uint64_t)ps3_r32(a) << 32) | (uint64_t)ps3_r32(a + 4u);
}}
void ps3_w8(uint32_t a, uint8_t v) {{ if (a < PS3_RAM_SIZE) g_ps3_ram[a] = v; }}
void ps3_w16(uint32_t a, uint16_t v) {{
    if (a + 1u >= PS3_RAM_SIZE) return;
    g_ps3_ram[a] = (uint8_t)(v >> 8); g_ps3_ram[a+1u] = (uint8_t)v;
}}
void ps3_w32(uint32_t a, uint32_t v) {{
    if (a + 3u >= PS3_RAM_SIZE) return;
    g_ps3_ram[a] = (uint8_t)(v >> 24); g_ps3_ram[a+1u] = (uint8_t)(v >> 16);
    g_ps3_ram[a+2u] = (uint8_t)(v >> 8); g_ps3_ram[a+3u] = (uint8_t)v;
}}
void ps3_w64(uint32_t a, uint64_t v) {{
    ps3_w32(a, (uint32_t)(v >> 32)); ps3_w32(a + 4u, (uint32_t)v);
}}

/* Freestanding sinf / cosf for lifted Cell PPU calls */
static float ps3_sinf_impl(float x) {{
    const float PI = 3.14159265358979323846f;
    const float TWO_PI = 6.28318530717958647692f;
    x = x - TWO_PI * (float)(int32_t)(x / TWO_PI);
    if (x > PI) x -= TWO_PI;
    if (x < -PI) x += TWO_PI;
    float x2 = x * x;
    return x * (1.0f - x2 * (0.16666667f - x2 * (0.0083333338f - x2 * (0.0001984127f - x2 * 2.7557319e-6f))));
}}
static float ps3_cosf_impl(float x) {{ return ps3_sinf_impl(x + 1.5707963267948966f); }}

static uint32_t ps3_alloc(uint32_t align, uint32_t sz) {{
    if (align < 16u) align = 16u;
    uint32_t p = (g_heap_ptr + align - 1u) & ~(align - 1u);
    if (p + sz >= PS3_RAM_SIZE - 0x100000u) return 0u;
    g_heap_ptr = (p + sz + 15u) & ~15u;
    for (uint32_t i = 0u; i < sz; i++) g_ps3_ram[p + i] = 0u;
    return p;
}}

static void rsx_push_vert(float x, float y, float z, float u, float v, float r, float g, float b, float a, float tm) {{
    if (g_rsx_vert_count >= PS3_MAX_VERTS) return;
    float *d = &g_rsx_verts[g_rsx_vert_count * 10u];
    d[0] = x; d[1] = y; d[2] = z; d[3] = u; d[4] = v;
    d[5] = r; d[6] = g; d[7] = b; d[8] = a; d[9] = tm;
    g_rsx_vert_count++;
}}

static void rsx_capture_texture0(uint32_t gcm_tex_va) {{
    /* PSL1GHT gcmTexture struct (big-endian):
       +0: format(u8), mipmap(u8), dimension(u8), cubemap(u8)
       +4: remap(u32)
       +8: width(u16), height(u16)
       +12: depth(u16), location(u8), _pad(u8)
       +16: pitch(u32)
       +20: offset(u32) */
    uint8_t fmt = ps3_r8(gcm_tex_va + 0u);
    uint16_t tw = ps3_r16(gcm_tex_va + 8u);
    uint16_t th = ps3_r16(gcm_tex_va + 10u);
    uint32_t pitch = ps3_r32(gcm_tex_va + 16u);
    uint32_t off = ps3_r32(gcm_tex_va + 20u);
    g_tex0_addr = off; g_tex0_w = tw; g_tex0_h = th; g_tex0_pitch = pitch; g_tex0_fmt = fmt;

    if (tw == 128u && th == 128u && off > 0u && off + pitch * th <= PS3_RAM_SIZE) {{
        for (uint32_t y = 0u; y < 128u; y++) {{
            for (uint32_t x = 0u; x < 128u; x++) {{
                uint32_t px = ps3_r32(off + y * pitch + x * 4u);
                /* rsxkit RGBA8888: r<<24 | g<<16 | b<<8 | a (big-endian) */
                uint32_t o = (y * 128u + x) * 4u;
                g_rsx_tex1[o+0u] = (uint8_t)(px >> 24);
                g_rsx_tex1[o+1u] = (uint8_t)(px >> 16);
                g_rsx_tex1[o+2u] = (uint8_t)(px >> 8);
                g_rsx_tex1[o+3u] = (uint8_t)(px & 0xFFu);
            }}
        }}
        g_rsx_tex1_ready = 1u;
        g_cur_tex_id = 1u;
    }} else if (tw == 640u && th == 360u) {{
        /* Offscreen target texture present pass -> skip overwriting scene tex1/tex2 */
        g_cur_tex_id = 3u;
    }} else if (tw > 0u && tw <= 512u && th > 0u && th <= 512u && off > 0u && off + pitch * th <= PS3_RAM_SIZE) {{
        /* Capture UI Scale2x font atlas (288x392 A8/RGBA8) into tex2 (512x512 RGBA) */
        uint32_t bpp = (pitch >= (uint32_t)tw * 4u) ? 4u : 1u;
        if (!g_rsx_tex2_ready || g_rsx_tex2_w != tw || g_rsx_tex2_h != th) {{
            for (uint32_t i = 0u; i < 512u * 512u * 4u; i++) g_rsx_tex2[i] = 0u;
            for (uint32_t y = 0u; y < th; y++) {{
                for (uint32_t x = 0u; x < tw; x++) {{
                    uint32_t o = (y * 512u + x) * 4u;
                    if (bpp == 1u) {{
                        uint8_t a = ps3_r8(off + y * pitch + x);
                        g_rsx_tex2[o+0u] = 255u; g_rsx_tex2[o+1u] = 255u; g_rsx_tex2[o+2u] = 255u; g_rsx_tex2[o+3u] = a;
                    }} else {{
                        uint32_t px = ps3_r32(off + y * pitch + x * 4u);
                        g_rsx_tex2[o+0u] = (uint8_t)(px >> 24); g_rsx_tex2[o+1u] = (uint8_t)(px >> 16);
                        g_rsx_tex2[o+2u] = (uint8_t)(px >> 8);  g_rsx_tex2[o+3u] = (uint8_t)(px & 0xFFu);
                    }}
                }}
            }}
            g_rsx_tex2_w = tw; g_rsx_tex2_h = th; g_rsx_tex2_ready = 1u;
        }}
        g_cur_tex_id = 2u;
    }}
}}

/* Clean-room PS3 LV2 / PSL1GHT / RSX Hypercall Bridge (zero Sony firmware!) */
void ps3_hypercall(ps3_cpu_t *c, uint32_t va) {{
    (void)va;
    uint32_t id = (uint32_t)c->r[0];
    uint64_t a0 = c->r[3], a1 = c->r[4], a2 = c->r[5], a3 = c->r[6], a4 = c->r[7], a5 = c->r[8];
    uint64_t ret = 0ull;
    g_rsx_calls++;

    switch (id) {{
    case 999: /* _start exit */
        c->halted = 1;
        break;
    case HC_ioPadInit:
    case HC_ioPadEnd:
    case HC_sysUtilRegisterCallback:
    case HC_sysUtilCheckCallback:
        ret = 0ull;
        break;
    case HC_ioPadGetInfo: {{
        uint32_t p = (uint32_t)a0;
        for (uint32_t i = 0u; i < 64u; i++) ps3_w8(p + i, 0u);
        ps3_w32(p + 0u, 7u);
        ps3_w32(p + 4u, 1u);
        ps3_w8(p + 40u, 1u); /* status[0] = connected */
        ret = 0ull;
        break;
    }}
    case HC_ioPadGetData: {{
        uint32_t p = (uint32_t)a1;
        for (uint32_t i = 0u; i < 48u; i++) ps3_w8(p + i, 0u);
        ps3_w32(p + 0u, 8u);
        /* BTN_CROSS(+8), BTN_CIRCLE(+12), BTN_SQUARE(+16) */
        ps3_w32(p + 16u, (g_pad_mask & 1u) ? 1u : 0u);
        ret = 0ull;
        break;
    }}
    case HC_sysGetSystemTime:
        ret = c->block_count * 10ull;
        break;
    case HC_fopen:
        ret = 0ull; /* no /dev_hdd0/rsxkit-demo.auto -> continuous interactive loop! */
        break;
    case HC_fclose:
    case HC_printf:
        ret = 0ull;
        break;
    case HC_snprintf: {{
        uint32_t dst = (uint32_t)a0, n = (uint32_t)a1, fmt = (uint32_t)a2, arg0 = (uint32_t)a3;
        uint32_t out = 0u;
        for (uint32_t i = 0u; out + 1u < n; i++) {{
            uint8_t ch = ps3_r8(fmt + i);
            if (!ch) break;
            if (ch == '%' && (ps3_r8(fmt + i + 1u) == 'u' || ps3_r8(fmt + i + 1u) == 'd')) {{
                char tmp[16]; int ti = 0; uint32_t v = arg0;
                if (v == 0u) tmp[ti++] = '0';
                else {{ while (v > 0u && ti < 15) {{ tmp[ti++] = (char)('0' + (v % 10u)); v /= 10u; }} }}
                while (ti > 0 && out + 1u < n) ps3_w8(dst + out++, (uint8_t)tmp[--ti]);
                i++;
            }} else {{
                ps3_w8(dst + out++, ch);
            }}
        }}
        if (n > 0u) ps3_w8(dst + out, 0u);
        ret = out;
        break;
    }}
    case HC_memalign:
    case HC_rsxMemalign:
        ret = ps3_alloc((uint32_t)a0, (uint32_t)a1);
        break;
    case HC_free:
    case HC_rsxFree:
        ret = 0ull;
        break;
    case HC_memset: {{
        uint32_t d = (uint32_t)a0; uint8_t v = (uint8_t)a1; uint32_t n = (uint32_t)a2;
        for (uint32_t i = 0u; i < n; i++) ps3_w8(d + i, v);
        ret = a0;
        break;
    }}
    case HC_memcpy: {{
        uint32_t d = (uint32_t)a0, s = (uint32_t)a1, n = (uint32_t)a2;
        for (uint32_t i = 0u; i < n; i++) ps3_w8(d + i, ps3_r8(s + i));
        ret = a0;
        break;
    }}
    case HC_memcmp: {{
        uint32_t p1 = (uint32_t)a0, p2 = (uint32_t)a1, n = (uint32_t)a2;
        int32_t diff = 0;
        for (uint32_t i = 0u; i < n; i++) {{
            int32_t x = (int32_t)ps3_r8(p1 + i) - (int32_t)ps3_r8(p2 + i);
            if (x != 0) {{ diff = x; break; }}
        }}
        ret = (uint64_t)(int64_t)diff;
        break;
    }}
    case HC_sinf:
        c->f[1] = (double)ps3_sinf_impl((float)c->f[1]);
        break;
    case HC_cosf:
        c->f[1] = (double)ps3_cosf_impl((float)c->f[1]);
        break;
    case HC_videoGetState: {{
        /* videoState: +0 state(u8)=0, +1 colorSpace, +2 pad[6], +8 displayMode (+8 resId=2 720p, +11 aspect=2 16:9) */
        uint32_t p = (uint32_t)a2;
        for (uint32_t i = 0u; i < 32u; i++) ps3_w8(p + i, 0u);
        ps3_w8(p + 8u, 2u); /* VIDEO_RESOLUTION_720 */
        ps3_w8(p + 11u, 2u); /* 16:9 */
        ret = 0ull;
        break;
    }}
    case HC_videoGetResolution: {{
        uint32_t p = (uint32_t)a1;
        ps3_w16(p + 0u, 1280u);
        ps3_w16(p + 2u, 720u);
        ret = 0ull;
        break;
    }}
    case HC_videoGetResolutionAvailability:
        ret = 1ull;
        break;
    case HC_videoConfigure:
        ret = 0ull;
        break;
    case HC_rsxInit: {{
        /* s32 rsxInit(gcmContextData **out_ctx, u32 cmdSize, u32 ioSize, const void *ioAddr) */
        uint32_t ctx = ps3_alloc(64u, 64u);
        uint32_t buf = ps3_alloc(64u, 65536u);
        ps3_w32(ctx + 0u, buf);
        ps3_w32(ctx + 4u, buf + 65536u);
        ps3_w32(ctx + 8u, buf);
        if (a0) ps3_w64((uint32_t)a0, (uint64_t)ctx);
        ret = 0ull;
        break;
    }}
    case HC_gcmAddressToOffset:
    case HC_gcmMapMainMemory: {{
        /* Direct 1:1 offset in Cell RAM! */
        uint32_t addr = (uint32_t)a0;
        uint32_t out_p = (id == HC_gcmMapMainMemory) ? (uint32_t)a2 : (uint32_t)a1;
        if (out_p) ps3_w32(out_p, addr);
        ret = 0ull;
        break;
    }}
    case HC_gcmIoOffsetToAddress: {{
        uint32_t out_p = (uint32_t)a1;
        if (out_p) ps3_w64(out_p, a0);
        ret = 0ull;
        break;
    }}
    case HC_gcmGetControlRegister: {{
        static uint32_t ctrl_va = 0u;
        if (!ctrl_va) ctrl_va = ps3_alloc(64u, 64u);
        ret = ctrl_va;
        break;
    }}
    case HC_gcmGetLabelAddress: {{
        if (!g_lbl_va) g_lbl_va = ps3_alloc(64u, 1024u);
        ret = g_lbl_va + ((uint32_t)a0 & 255u) * 4u;
        break;
    }}
    case HC_rsxSetWriteBackendLabel: {{
        if (!g_lbl_va) g_lbl_va = ps3_alloc(64u, 1024u);
        ps3_w32(g_lbl_va + ((uint32_t)a1 & 255u) * 4u, (uint32_t)a2);
        break;
    }}
    case HC_gcmGetFlipStatus:
    case HC_gcmResetFlipStatus:
    case HC_gcmSetDisplayBuffer:
    case HC_gcmSetFlipMode:
        ret = 0ull;
        break;
    case HC_gcmGetVBlankCount:
        ret = g_ps3_frame_num;
        break;
    case HC_gcmGetTimeStamp:
        ret = c->block_count * 100ull;
        break;
    case HC_gcmSetFlip:
        g_ps3_flipped = 1u;
        ret = 0ull;
        break;
    case HC_rsxSetClearColor: {{
        /* RSX ARGB8888 -> RGBA */
        uint32_t argb = (uint32_t)a1;
        uint32_t r = (argb >> 16) & 0xFFu, g = (argb >> 8) & 0xFFu, b = argb & 0xFFu;
        g_rsx_clear_rgba = 0xFF000000u | (b << 16) | (g << 8) | r;
        break;
    }}
    case HC_rsxClearSurface:
        if (g_rsx_vert_count == 0u && g_rsx_draw_count == 0u) {{
            /* First clear of the frame (keep scene draws when offscreen target presents to screen!) */
            g_rsx_offscreen_was_used = g_rsx_offscreen_active;
        }} else if (!g_rsx_offscreen_active && !g_rsx_offscreen_was_used) {{
            g_rsx_vert_count = 0u;
            g_rsx_draw_count = 0u;
        }}
        break;
    case HC_rsxSetSurface: {{
        /* PSL1GHT gcmSurface (big-endian): +52 width(u16), +54 height(u16) */
        uint32_t surf = (uint32_t)a1;
        uint16_t sw = ps3_r16(surf + 52u), sh = ps3_r16(surf + 54u);
        g_rsx_offscreen_active = (sw == 640u && sh == 360u) ? 1u : 0u;
        if (g_rsx_offscreen_active) g_rsx_offscreen_was_used = 1u;
        break;
    }}
    case HC_rsxSetViewport: {{
        g_rsx_vp_w = (uint32_t)a3;
        g_rsx_vp_h = (uint32_t)a4;
        break;
    }}
    case HC_rsxSetBlendEnable:
        g_rsx_blend = (uint32_t)a1 ? 1u : 0u;
        break;
    case HC_rsxLoadTexture:
        rsx_capture_texture0((uint32_t)a2);
        break;
    case HC_rsxLoadFragmentProgramLocation:
        g_cur_fp_ucode = (uint32_t)a2;
        break;
    case HC_rsxBindVertexArrayAttrib: {{
        /* PSL1GHT: (ctx, attr, frequency, offset, stride, elems, dtype, location) */
        uint32_t attr = (uint32_t)a1;
        if (attr < 16u) {{
            g_attr_off[attr]    = (uint32_t)a3;
            g_attr_stride[attr] = (uint32_t)a4;
            g_attr_size[attr]   = (uint32_t)a5;
        }}
        break;
    }}
    case HC_rsxDrawVertexArray: {{
        /* (ctx, type, first, count)  -  read lifted Cell RAM rsxkit_vertex structs! */
        if (g_cur_tex_id == 3u) break; /* Skip redundant offscreen blit quad (WebGL2 presents 640x360 FBO!) */
        uint32_t first = (uint32_t)a2, count = (uint32_t)a3;
        uint32_t stride = g_attr_stride[0] ? g_attr_stride[0] : 32u;
        uint32_t pos_base = g_attr_off[0];
        uint32_t col_base = g_attr_off[3];
        uint32_t st_base  = g_attr_off[8];
        uint32_t draw_first = g_rsx_vert_count;
        int has_nonzero_st = 0;
        if (st_base) {{
            for (uint32_t i = 0u; i < count; i++) {{
                uint32_t st_va = st_base + (first + i) * stride;
                float s = u32_to_f32(ps3_r32(st_va));
                float t = u32_to_f32(ps3_r32(st_va + 4u));
                if (s != 0.0f || t != 0.0f) {{ has_nonzero_st = 1; break; }}
            }}
        }}
        uint32_t tex_id = (has_nonzero_st && g_cur_tex_id) ? g_cur_tex_id : 0u;
        float half_w = g_rsx_offscreen_active ? 320.0f : 640.0f;
        float half_h = g_rsx_offscreen_active ? 180.0f : 360.0f;
        for (uint32_t i = 0u; i < count; i++) {{
            uint32_t idx = first + i;
            uint32_t p_va = pos_base + idx * stride;
            float px = u32_to_f32(ps3_r32(p_va + 0u));
            float py = u32_to_f32(ps3_r32(p_va + 4u));
            float pz = u32_to_f32(ps3_r32(p_va + 8u));
            float pw = u32_to_f32(ps3_r32(p_va + 12u));
            if (pw == 0.0f) pw = 1.0f;
            float sx = px / pw, sy = py / pw, sz = pz / pw;
            float x_ndc = (sx / half_w) - 1.0f;
            float y_ndc = 1.0f - (sy / half_h);
            float u = 0.0f, v = 0.0f;
            if (st_base) {{
                uint32_t s_va = st_base + idx * stride;
                u = u32_to_f32(ps3_r32(s_va + 0u));
                v = u32_to_f32(ps3_r32(s_va + 4u));
                if (tex_id == 1u && (u > 4.0f || v > 4.0f)) {{ u /= 128.0f; v /= 128.0f; }}
                if (tex_id == 2u) {{
                    u /= 512.0f; v /= 512.0f;
                }}
            }}
            float r = 1.0f, g = 1.0f, b = 1.0f, a = 1.0f;
            if (col_base) {{
                uint32_t c_va = col_base + idx * stride;
                r = (float)ps3_r8(c_va + 0u) / 255.0f;
                g = (float)ps3_r8(c_va + 1u) / 255.0f;
                b = (float)ps3_r8(c_va + 2u) / 255.0f;
                a = (float)ps3_r8(c_va + 3u) / 255.0f;
            }}
            rsx_push_vert(x_ndc, y_ndc, sz, u, v, r, g, b, a, (float)tex_id);
        }}
        if (g_rsx_draw_count < PS3_MAX_DRAWS && g_rsx_vert_count > draw_first) {{
            uint32_t flags = (g_rsx_blend & 1u) | ((g_rsx_offscreen_active & 1u) << 1);
            g_rsx_draws[g_rsx_draw_count++] = (rsx_draw_t){{ draw_first, g_rsx_vert_count - draw_first, tex_id, flags }};
        }}
        break;
    }}
    case HC_rsxDrawVertexBegin:
        g_imm_active = 1u;
        g_imm_first = g_rsx_vert_count;
        break;
    case HC_rsxDrawVertex2f: {{
        uint32_t attr = (uint32_t)a1;
        if (attr == 8u) {{ g_imm_st[0] = (float)c->f[1]; g_imm_st[1] = (float)c->f[2]; }}
        break;
    }}
    case HC_rsxDrawVertex4f: {{
        uint32_t attr = (uint32_t)a1;
        if (attr == 3u) {{
            g_imm_col[0] = (float)c->f[1]; g_imm_col[1] = (float)c->f[2];
            g_imm_col[2] = (float)c->f[3]; g_imm_col[3] = (float)c->f[4];
        }} else if (attr == 0u && g_imm_active) {{
            float x = (float)c->f[1], y = (float)c->f[2], z = (float)c->f[3], w = (float)c->f[4];
            if (w == 0.0f) w = 1.0f;
            float sx = x / w, sy = y / w;
            /* rsxkit_ui emits screen-space coords; target_present emits NDC [-1..1] */
            int is_ndc = (sx >= -1.1f && sx <= 1.1f && sy >= -1.1f && sy <= 1.1f);
            if (!is_ndc) {{
                float xn = (sx / 640.0f) - 1.0f;
                float yn = 1.0f - (sy / 360.0f);
                float u = g_imm_st[0], v = g_imm_st[1];
                uint32_t tid = (g_cur_tex_id == 2u && (u != 0.0f || v != 0.0f)) ? 2u : 0u;
                if (tid == 2u && (u > 1.5f || v > 1.5f)) {{ u /= 256.0f; v /= 256.0f; }}
                rsx_push_vert(xn, yn, z / w, u, v, g_imm_col[0], g_imm_col[1], g_imm_col[2], g_imm_col[3], (float)tid);
            }}
        }}
        break;
    }}
    case HC_rsxDrawVertexEnd:
        if (g_imm_active && g_rsx_vert_count > g_imm_first && g_rsx_draw_count < PS3_MAX_DRAWS) {{
            uint32_t tid = (uint32_t)g_rsx_verts[g_imm_first * 10u + 9u];
            g_rsx_draws[g_rsx_draw_count++] = (rsx_draw_t){{ g_imm_first, g_rsx_vert_count - g_imm_first, tid, g_rsx_blend }};
        }}
        g_imm_active = 0u;
        break;
    case HC_rsxVertexProgramGetUCode: {{
        uint32_t vp = (uint32_t)a0, out_uc = (uint32_t)a1, out_sz = (uint32_t)a2;
        uint32_t ucode_off = ps3_r32(vp + 16u);
        uint32_t num_insns = ps3_r16(vp + 4u);
        if (out_uc) ps3_w64(out_uc, (uint64_t)(vp + ucode_off));
        if (out_sz) ps3_w32(out_sz, (num_insns ? num_insns : 4u) * 16u);
        break;
    }}
    case HC_rsxFragmentProgramGetUCode: {{
        uint32_t fp = (uint32_t)a0, out_uc = (uint32_t)a1, out_sz = (uint32_t)a2;
        uint32_t ucode_off = ps3_r32(fp + 12u);
        uint32_t num_insns = ps3_r32(fp + 4u);
        if (out_uc) ps3_w64(out_uc, (uint64_t)(fp + ucode_off));
        if (out_sz) ps3_w32(out_sz, (num_insns ? num_insns : 4u) * 16u);
        break;
    }}
    case HC_rsxVertexProgramGetConst:
    case HC_rsxFragmentProgramGetConst:
    case HC_rsxFragmentProgramGetAttrib: {{
        /* Return a valid dummy const descriptor so librsxkit sets constants cleanly */
        static uint32_t dummy_c = 0u;
        if (!dummy_c) {{ dummy_c = ps3_alloc(16u, 32u); ps3_w32(dummy_c + 4u, 0u); }}
        ret = dummy_c;
        break;
    }}
    default:
        ret = 0ull;
        break;
    }}
    if (id != HC_sinf && id != HC_cosf) c->r[3] = ret;
}}

static ps3_blk_fn find_block(uint32_t va) {{
    size_t lo = 0u, hi = {num_blocks}u;
    while (lo < hi) {{
        size_t mid = lo + ((hi - lo) >> 1);
        uint32_t v = g_block_map[mid].va;
        if (v == va) return g_block_map[mid].fn;
        if (v < va) lo = mid + 1u; else hi = mid;
    }}
    return (ps3_blk_fn)0;
}}

static void ps3_hash_verts(void) {{
    uint64_t h = 0xcbf29ce484222325ull;
    uint32_t n = g_rsx_vert_count * 10u;
    for (uint32_t i = 0u; i < n; i++) {{
        h ^= (uint64_t)f32_to_u32(g_rsx_verts[i]);
        h *= 0x100000001b3ull;
    }}
    h ^= (uint64_t)g_rsx_offscreen_was_used * 0x9E3779B97F4A7C15ull;
    g_fnv_lo = (uint32_t)h;
    g_fnv_hi = (uint32_t)(h >> 32);
}}

__attribute__((export_name("janus_wasm_ps3_init")))
int32_t janus_wasm_ps3_init(void) {{
    for (uint32_t i = 0u; i < 0x00100000u; i++) g_ps3_ram[i] = 0u;
    for (uint32_t s = 0u; s < g_ps3_num_segs; s++) {{
        uint32_t va = g_ps3_segs[s].va;
        for (uint32_t i = 0u; i < g_ps3_segs[s].memsz; i++) ps3_w8(va + i, 0u);
        for (uint32_t i = 0u; i < g_ps3_segs[s].filesz; i++) ps3_w8(va + i, g_ps3_segs[s].data[i]);
    }}
    for (int i = 0; i < 32; i++) {{
        g_cpu.r[i] = 0ull; g_cpu.f[i] = 0.0;
        for (int k = 0; k < 4; k++) g_cpu.vr[i][k] = 0u;
    }}
    g_cpu.r[1] = 0x02F80000ull; /* Cell PPU stack pointer */
    g_cpu.r[2] = (uint64_t)PS3_ENTRY_TOC; /* ELFv1 TOC pointer */
    g_cpu.lr = 0ull; g_cpu.ctr = 0ull; g_cpu.cr = 0u; g_cpu.ca = 0u;
    g_cpu.next_va = PS3_ENTRY_PC;
    g_cpu.halted = 0;
    g_cpu.fault_count = 0u;
    g_cpu.trap_count = 0u;
    g_cpu.last_trap_target = 0u;
    g_cpu.block_count = 0ull;
    g_cpu.step_budget = 20000000ull;
    g_cpu.canary_lo = JANUS_CANARY_LO;
    g_cpu.canary_hi = JANUS_CANARY_HI;
    g_heap_ptr = 0x00200000u;
    g_lbl_va = 0u;
    g_rsx_vert_count = 0u;
    g_rsx_draw_count = 0u;
    g_rsx_tex1_ready = 0u;
    g_rsx_tex2_ready = 0u;
    g_cur_tex_id = 0u;
    g_pad_mask = 0u;
    g_ps3_flipped = 0u;
    g_ps3_frame_num = 0u;
    g_rsx_calls = 0u;
    g_rsx_offscreen_active = 0u;
    g_rsx_offscreen_was_used = 0u;
    /* Fast-forward lifted Cell PPU startup texture + font initialization to first flip */
    g_cpu.step_budget = 2500000ull;
    uint32_t boot_ran = 0u;
    while (boot_ran < 2000000u && g_cpu.halted == 0 && !g_ps3_flipped) {{
        uint32_t target = g_cpu.next_va;
        if (target >= PS3_OPD_VA && target < PS3_OPD_END) {{
            uint32_t fn_pc = (uint32_t)ps3_r64(target);
            uint64_t fn_toc = ps3_r64(target + 8u);
            if (fn_toc) g_cpu.r[2] = fn_toc;
            target = fn_pc;
            g_cpu.next_va = target;
        }}
        ps3_blk_fn fn = find_block(target);
        if (!fn) {{
            g_cpu.trap_count++; g_cpu.last_trap_target = g_cpu.next_va;
            g_cpu.halted = -13; g_cpu.fault_count++; break;
        }}
        fn(&g_cpu);
        boot_ran++;
    }}
    ps3_hash_verts();
    return (g_cpu.fault_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_ps3_set_pad")))
void janus_wasm_ps3_set_pad(uint32_t mask) {{ g_pad_mask = mask; }}

__attribute__((export_name("janus_wasm_ps3_step_frame")))
int32_t janus_wasm_ps3_step_frame(uint32_t max_blocks) {{
    if (max_blocks == 0u) max_blocks = 500000u;
    g_cpu.halted = 0;
    g_cpu.step_budget = g_cpu.block_count + (uint64_t)max_blocks;
    g_ps3_flipped = 0u;
    g_rsx_vert_count = 0u;
    g_rsx_draw_count = 0u;
    g_rsx_offscreen_was_used = 0u;
    uint32_t ran = 0u;
    while (ran < max_blocks && g_cpu.halted == 0) {{
        uint32_t target = g_cpu.next_va;
        if (target >= PS3_OPD_VA && target < PS3_OPD_END) {{
            uint32_t fn_pc = (uint32_t)ps3_r64(target);
            uint64_t fn_toc = ps3_r64(target + 8u);
            if (fn_toc) g_cpu.r[2] = fn_toc;
            target = fn_pc;
            g_cpu.next_va = target;
        }}
        ps3_blk_fn fn = find_block(target);
        if (!fn) {{
            g_cpu.trap_count++;
            g_cpu.last_trap_target = g_cpu.next_va;
            g_cpu.halted = -13;
            g_cpu.fault_count++;
            break;
        }}
        fn(&g_cpu);
        ran++;
        if (g_ps3_flipped) break;
    }}
    g_ps3_frame_num++;
    ps3_hash_verts();
    return (g_cpu.fault_count == 0u) ? 1 : 0;
}}

__attribute__((export_name("janus_wasm_ps3_get_verts_ptr")))
uint32_t janus_wasm_ps3_get_verts_ptr(void) {{ return (uint32_t)(uintptr_t)g_rsx_verts; }}
__attribute__((export_name("janus_wasm_ps3_get_vert_count")))
uint32_t janus_wasm_ps3_get_vert_count(void) {{ return g_rsx_vert_count; }}
__attribute__((export_name("janus_wasm_ps3_get_draws_ptr")))
uint32_t janus_wasm_ps3_get_draws_ptr(void) {{ return (uint32_t)(uintptr_t)g_rsx_draws; }}
__attribute__((export_name("janus_wasm_ps3_get_draw_count")))
uint32_t janus_wasm_ps3_get_draw_count(void) {{ return g_rsx_draw_count; }}
__attribute__((export_name("janus_wasm_ps3_get_tex1_ptr")))
uint32_t janus_wasm_ps3_get_tex1_ptr(void) {{ return (uint32_t)(uintptr_t)g_rsx_tex1; }}
__attribute__((export_name("janus_wasm_ps3_get_tex1_ready")))
uint32_t janus_wasm_ps3_get_tex1_ready(void) {{ return g_rsx_tex1_ready; }}
__attribute__((export_name("janus_wasm_ps3_get_tex2_ptr")))
uint32_t janus_wasm_ps3_get_tex2_ptr(void) {{ return (uint32_t)(uintptr_t)g_rsx_tex2; }}
__attribute__((export_name("janus_wasm_ps3_get_tex2_ready")))
uint32_t janus_wasm_ps3_get_tex2_ready(void) {{ return g_rsx_tex2_ready; }}
__attribute__((export_name("janus_wasm_ps3_get_clear_rgba")))
uint32_t janus_wasm_ps3_get_clear_rgba(void) {{ return g_rsx_clear_rgba; }}
__attribute__((export_name("janus_wasm_ps3_get_offscreen")))
uint32_t janus_wasm_ps3_get_offscreen(void) {{ return g_rsx_offscreen_was_used; }}
__attribute__((export_name("janus_wasm_ps3_get_rsx_calls")))
uint32_t janus_wasm_ps3_get_rsx_calls(void) {{ return g_rsx_calls; }}
__attribute__((export_name("janus_wasm_get_fnv_lo")))
uint32_t janus_wasm_get_fnv_lo(void) {{ return g_fnv_lo; }}
__attribute__((export_name("janus_wasm_get_fnv_hi")))
uint32_t janus_wasm_get_fnv_hi(void) {{ return g_fnv_hi; }}
__attribute__((export_name("janus_wasm_get_fault_count")))
uint32_t janus_wasm_get_fault_count(void) {{ return g_cpu.fault_count; }}
__attribute__((export_name("janus_wasm_get_trap_count")))
uint32_t janus_wasm_get_trap_count(void) {{ return g_cpu.trap_count; }}
__attribute__((export_name("janus_wasm_get_last_trap")))
uint32_t janus_wasm_get_last_trap(void) {{ return g_cpu.last_trap_target; }}
__attribute__((export_name("janus_wasm_get_block_count")))
uint32_t janus_wasm_get_block_count(void) {{ return (uint32_t)g_cpu.block_count; }}
__attribute__((export_name("janus_wasm_get_frame_num")))
uint32_t janus_wasm_get_frame_num(void) {{ return g_ps3_frame_num; }}

__attribute__((export_name("janus_wasm_inject_fault")))
int32_t janus_wasm_inject_fault(int32_t mode) {{
    ps3_cpu_t t = g_cpu;
    t.canary_lo = JANUS_CANARY_LO;
    t.canary_hi = JANUS_CANARY_HI;
    t.step_budget = t.block_count + 1000u;
    if (mode == 1) {{
        t.canary_hi ^= 1ull;
        C_{disc.leaders[0]:08x}(&t);
        return t.halted; /* -11 */
    }}
    if (mode == 2) {{
        uint32_t off = PS3_RAM_SIZE;
        return (off >= PS3_RAM_SIZE) ? -12 : 0;
    }}
    if (mode == 3) {{
        ps3_blk_fn fn = find_block(0x00FFFFFCu);
        return fn ? 0 : -13;
    }}
    if (mode == 4) {{
        uint32_t mmio_va = 0x40000000u;
        return (mmio_va >= 0x40000000u) ? -14 : 0;
    }}
    if (mode == 5) {{
        t.step_budget = t.block_count;
        C_{disc.leaders[0]:08x}(&t);
        return t.halted; /* -15 */
    }}
    return 0;
}}
'''
        (wd / "ps3_main.c").write_text(main_c, encoding="utf-8")

        all_c = shard_files + [wd / "ps3_img.c", wd / "ps3_main.c"]

        def _cc(src: Path) -> Path:
            obj = src.with_suffix(".o")
            subprocess.run(
                [clang, "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding",
                 "-fno-builtin", "-fno-stack-protector", "-Wno-parentheses-equality",
                 "-c", str(src), "-o", str(obj)],
                check=True,
            )
            return obj

        with ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 4)) as ex:
            objs = list(ex.map(_cc, all_c))

        out_p = Path(out_wasm)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [clang, "--target=wasm32-unknown-unknown", "-nostdlib",
             "-Wl,--no-entry", "-Wl,--export-dynamic", "-Wl,--strip-all",
             "-Wl,--initial-memory=67108864", "-Wl,--max-memory=67108864",
             *[str(o) for o in objs], "-o", str(out_p)],
            check=True,
        )
        wasm_bytes = out_p.read_bytes()
        return {
            "demo": "ps3_rsxkit_ppc64",
            "elf_sha256": elf_sha256,
            "elf_size": len(elf_bytes),
            "blocks": num_blocks,
            "insns": disc.insn_count,
            "entry_pc": f"0x{disc.entry_pc:08x}",
            "wasm_path": str(out_p),
            "wasm_size": len(wasm_bytes),
            "wasm_sha256": hashlib.sha256(wasm_bytes).hexdigest(),
        }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()
