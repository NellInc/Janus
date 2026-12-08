"""Clean-room Windows 3.1 16-bit x86 NE Basic-Block-to-C Lifter for JANUS-AOT.

Lifts Windows 3.0 / 3.1 16-bit NE (New Executable) `.DRV` / `.DLL` binaries
(`fmt="NE"`, `arch="x86_16"`) into portable, inspectable C with:
  - Segment-aware fixed-point recursive descent + export/reloc discovery
  - One C function per basic block (`<pfx>_bb_<va>`) with `JANUS_MUSTTAIL` tail calls
  - Original guest linear address, raw bytes, and 16-bit disassembly beside every op
  - Exact 16-bit segmented addressing (`CS`/`DS`/`ES`/`SS` + 16-bit offset wrap)
  - Exact 16-bit FLAGS (`CF`, `PF`, `AF`, `ZF`, `SF`, `IF`, `DF`, `OF`)
  - 8-bit & 16-bit port I/O (`in`/`out`/`insb`/`insw`/`outsb`/`outsw`) and `rep*` strings
  - Clean-room Windows 3.1 NE DP8390/NE2000 `.DRV` test binary builder

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Dict, Iterable, List, Optional, Set, Tuple

import capstone
from capstone import x86_const as X

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


REG16_MAP = {
    X.X86_REG_AX: 0, X.X86_REG_CX: 1, X.X86_REG_DX: 2, X.X86_REG_BX: 3,
    X.X86_REG_SP: 4, X.X86_REG_BP: 5, X.X86_REG_SI: 6, X.X86_REG_DI: 7,
}
REG32_MAP = {
    X.X86_REG_EAX: 0, X.X86_REG_ECX: 1, X.X86_REG_EDX: 2, X.X86_REG_EBX: 3,
    X.X86_REG_ESP: 4, X.X86_REG_EBP: 5, X.X86_REG_ESI: 6, X.X86_REG_EDI: 7,
}
REG8L_MAP = {
    X.X86_REG_AL: 0, X.X86_REG_CL: 1, X.X86_REG_DL: 2, X.X86_REG_BL: 3,
}
REG8H_MAP = {
    X.X86_REG_AH: 0, X.X86_REG_CH: 1, X.X86_REG_DH: 2, X.X86_REG_BH: 3,
}
SEG16_MAP = {
    X.X86_REG_ES: 0, X.X86_REG_CS: 1, X.X86_REG_SS: 2, X.X86_REG_DS: 3,
}
SEG_EXT_MAP = {
    X.X86_REG_FS: "janus_x16_fs",
    X.X86_REG_GS: "janus_x16_gs",
}
SEG_PFX_MAP = {
    0x26: "X16_ES",
    0x2E: "X16_CS",
    0x36: "X16_SS",
    0x3E: "X16_DS",
}
SEG_CONST_MAP = {
    X.X86_REG_ES: "X16_ES",
    X.X86_REG_CS: "X16_CS",
    X.X86_REG_SS: "X16_SS",
    X.X86_REG_DS: "X16_DS",
}

JCC16_MAP = {
    "jo":  "x16_cc_o(c)",
    "jno": "!x16_cc_o(c)",
    "jb":  "x16_cc_b(c)", "jc": "x16_cc_b(c)", "jnae": "x16_cc_b(c)",
    "jae": "!x16_cc_b(c)", "jnb": "!x16_cc_b(c)", "jnc": "!x16_cc_b(c)",
    "je":  "x16_cc_e(c)", "jz": "x16_cc_e(c)",
    "jne": "!x16_cc_e(c)", "jnz": "!x16_cc_e(c)",
    "jbe": "x16_cc_be(c)", "jna": "x16_cc_be(c)",
    "ja":  "!x16_cc_be(c)", "jnbe": "!x16_cc_be(c)",
    "js":  "x16_cc_s(c)",
    "jns": "!x16_cc_s(c)",
    "jp":  "x16_cc_p(c)", "jpe": "x16_cc_p(c)",
    "jnp": "!x16_cc_p(c)", "jpo": "!x16_cc_p(c)",
    "jl":  "x16_cc_l(c)", "jnge": "x16_cc_l(c)",
    "jge": "!x16_cc_l(c)", "jnl": "!x16_cc_l(c)",
    "jle": "x16_cc_le(c)", "jng": "x16_cc_le(c)",
    "jg":  "!x16_cc_le(c)", "jnle": "!x16_cc_le(c)",
}


@dataclass
class DecodedInsn16:
    va: int          # Linear VA = seg_base + ip
    seg_num: int     # 1-based NE segment selector
    seg_base: int    # Linear base of segment
    ip: int          # 16-bit segment-relative offset
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    cs_insn: capstone.CsInsn


def _strip_prefix_mn(mn: str) -> Tuple[str, str]:
    for p in ("lock ", "rep ", "repe ", "repz ", "repne ", "repnz ", "bnd "):
        if mn.startswith(p):
            return p.strip(), mn[len(p):]
    return "", mn


def _make_cs16() -> capstone.Cs:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    md.detail = True
    return md


def _va_to_seg_ip(drv: LoadedDriver, va: int) -> Optional[Tuple[int, int, int]]:
    for seg_num, seg_base in drv.ne_seg_bases.items():
        if seg_base <= va < seg_base + 0x10000:
            return seg_num, seg_base, va - seg_base
    if drv.va_in_image(va):
        return drv.ne_entry_cs, drv.image_base, (va - drv.image_base) & 0xFFFF
    return None


def _seg_code_limit(drv: LoadedDriver, seg_base: int) -> int:
    for sec in drv.sections:
        if sec.vaddr == seg_base:
            eff = sec.raw_size if sec.raw_size > 0 else sec.vsize
            return min(seg_base + eff, drv.image_base + len(drv.image))
    return drv.image_base + len(drv.image)


def _disasm_one_16(md: capstone.Cs, drv: LoadedDriver, va: int) -> Optional[DecodedInsn16]:
    if not drv.is_code_va(va) or not drv.va_in_image(va):
        return None
    loc = _va_to_seg_ip(drv, va)
    if loc is None:
        return None
    seg_num, seg_base, ip = loc
    lim = _seg_code_limit(drv, seg_base)
    if va >= lim:
        return None
    off = va - drv.image_base
    end_off = min(off + 15, lim - drv.image_base)
    chunk = bytes(drv.image[off:end_off])
    if not chunk:
        return None
    ins = next(md.disasm(chunk, ip, 1), None)
    if ins is None:
        return None
    return DecodedInsn16(
        va=va,
        seg_num=seg_num,
        seg_base=seg_base,
        ip=ip,
        size=ins.size,
        raw=bytes(ins.bytes),
        mnemonic=ins.mnemonic,
        op_str=ins.op_str,
        cs_insn=ins,
    )


def _candidate_decodes_cleanly_16(
    md: capstone.Cs,
    drv: LoadedDriver,
    start_va: int,
    known_insns: Dict[int, DecodedInsn16],
) -> bool:
    if not drv.is_code_va(start_va):
        return False
    for k_va, k_ins in known_insns.items():
        if k_va < start_va < k_va + k_ins.size:
            return False
    va = start_va
    for _ in range(48):
        if va in known_insns:
            return True
        ins = _disasm_one_16(md, drv, va)
        if ins is None:
            return False
        _, base_mn = _strip_prefix_mn(ins.mnemonic)
        if base_mn in ("ud2", "int3", "hlt", "arpl", "bound", "into", "salc"):
            return False
        if base_mn in ("ret", "retf", "iret", "jmp", "ljmp"):
            return True
        if base_mn in JCC16_MAP or base_mn in ("call", "jcxz", "loop", "loope", "loopz", "loopne", "loopnz"):
            ops = ins.cs_insn.operands
            if ops and ops[0].type == X.X86_OP_IMM:
                tgt_va = ins.seg_base + (ops[0].imm & 0xFFFF)
                if not drv.is_code_va(tgt_va):
                    return False
        next_ip = (ins.ip + ins.size) & 0xFFFF
        va = ins.seg_base + next_ip
    return True


def discover_x86_16_blocks(
    drv: LoadedDriver,
    extra_roots: Optional[Iterable[int]] = None,
) -> Tuple[Dict[int, DecodedInsn16], List[int]]:
    """Fixed-point segment-aware recursive descent basic-block discovery for 16-bit NE."""
    md = _make_cs16()
    insns: Dict[int, DecodedInsn16] = {}
    leaders: Set[int] = set()
    queue: List[int] = []

    def add_seed(va: int) -> None:
        if drv.is_code_va(va) and va not in leaders:
            leaders.add(va)
            queue.append(va)

    add_seed(drv.entry_va)
    for exp_va in drv.exports.values():
        add_seed(exp_va)
    if extra_roots:
        for r in extra_roots:
            add_seed(int(r))

    def drain_queue() -> None:
        while queue:
            va = queue.pop()
            while va not in insns and drv.is_code_va(va):
                ins = _disasm_one_16(md, drv, va)
                if ins is None:
                    break
                insns[va] = ins
                next_ip = (ins.ip + ins.size) & 0xFFFF
                next_va = ins.seg_base + next_ip
                _, base_mn = _strip_prefix_mn(ins.mnemonic)
                ops = ins.cs_insn.operands

                if base_mn in ("ret", "retf", "iret", "int3", "ud2", "hlt"):
                    break
                if base_mn == "jmp":
                    if ops and ops[0].type == X.X86_OP_IMM:
                        add_seed(ins.seg_base + (ops[0].imm & 0xFFFF))
                    break
                if base_mn == "ljmp":
                    if len(ops) == 2 and ops[0].type == X.X86_OP_IMM and ops[1].type == X.X86_OP_IMM:
                        t_seg = ops[0].imm & 0xFFFF
                        t_off = ops[1].imm & 0xFFFF
                        if t_seg in drv.ne_seg_bases:
                            add_seed(drv.ne_seg_bases[t_seg] + t_off)
                    break
                if base_mn in JCC16_MAP or base_mn in ("jcxz", "loop", "loope", "loopz", "loopne", "loopnz"):
                    if ops and ops[0].type == X.X86_OP_IMM:
                        add_seed(ins.seg_base + (ops[0].imm & 0xFFFF))
                    add_seed(next_va)
                    break
                if base_mn == "call":
                    if ops and ops[0].type == X.X86_OP_IMM:
                        add_seed(ins.seg_base + (ops[0].imm & 0xFFFF))
                    add_seed(next_va)
                    break
                if base_mn == "lcall":
                    if len(ops) == 2 and ops[0].type == X.X86_OP_IMM and ops[1].type == X.X86_OP_IMM:
                        t_seg = ops[0].imm & 0xFFFF
                        t_off = ops[1].imm & 0xFFFF
                        if t_seg in drv.ne_seg_bases:
                            add_seed(drv.ne_seg_bases[t_seg] + t_off)
                    add_seed(next_va)
                    break
                va = next_va

    drain_queue()

    # Fixed-point admission of internal code relocation targets
    changed = True
    while changed:
        changed = False
        for rt in sorted(drv.reloc_targets):
            if rt not in insns and rt not in leaders:
                if _candidate_decodes_cleanly_16(md, drv, rt, insns):
                    add_seed(rt)
                    changed = True
        if changed:
            drain_queue()

    valid_leaders = sorted(v for v in leaders if v in insns)
    return insns, valid_leaders


# ============================================================================
# 16-bit Operand & Segmented Memory Emission Helpers
# ============================================================================

def _reg16_read(reg: int) -> Tuple[str, int]:
    if reg in REG16_MAP:
        return f"c->r[{REG16_MAP[reg]}]", 16
    if reg in REG32_MAP:
        return f"x16_r32(c, {REG32_MAP[reg]})", 32
    if reg in REG8L_MAP:
        return f"x16_r8l(c, {REG8L_MAP[reg]})", 8
    if reg in REG8H_MAP:
        return f"x16_r8h(c, {REG8H_MAP[reg]})", 8
    if reg in SEG16_MAP:
        return f"c->seg[{SEG16_MAP[reg]}]", 16
    if reg in SEG_EXT_MAP:
        return SEG_EXT_MAP[reg], 16
    if reg in (X.X86_REG_CR0, X.X86_REG_CR2, X.X86_REG_CR3, X.X86_REG_CR4):
        cidx = {X.X86_REG_CR0: 0, X.X86_REG_CR2: 2, X.X86_REG_CR3: 3, X.X86_REG_CR4: 4}[reg]
        return f"janus_x16_cr[{cidx}]", 32
    raise UnsupportedInstructionError(f"Unsupported x86-16 register id {reg}")


def _reg16_write(reg: int, val_expr: str) -> str:
    if reg in REG16_MAP:
        return f"c->r[{REG16_MAP[reg]}] = (uint16_t)({val_expr});"
    if reg in REG32_MAP:
        return f"x16_w32(c, {REG32_MAP[reg]}, (uint32_t)({val_expr}));"
    if reg in REG8L_MAP:
        return f"x16_w8l(c, {REG8L_MAP[reg]}, (uint8_t)({val_expr}));"
    if reg in REG8H_MAP:
        return f"x16_w8h(c, {REG8H_MAP[reg]}, (uint8_t)({val_expr}));"
    if reg in SEG16_MAP:
        return f"c->seg[{SEG16_MAP[reg]}] = (uint16_t)({val_expr});"
    if reg in SEG_EXT_MAP:
        return f"{SEG_EXT_MAP[reg]} = (uint16_t)({val_expr});"
    if reg in (X.X86_REG_CR0, X.X86_REG_CR2, X.X86_REG_CR3, X.X86_REG_CR4):
        cidx = {X.X86_REG_CR0: 0, X.X86_REG_CR2: 2, X.X86_REG_CR3: 3, X.X86_REG_CR4: 4}[reg]
        return f"janus_x16_cr[{cidx}] = (uint32_t)({val_expr});"
    raise UnsupportedInstructionError(f"Unsupported x86-16 write register id {reg}")


def _mem_seg_expr(op, cs_insn: capstone.CsInsn) -> str:
    if op.mem.segment != X.X86_REG_INVALID:
        if op.mem.segment in SEG_CONST_MAP:
            return f"c->seg[{SEG_CONST_MAP[op.mem.segment]}]"
        if op.mem.segment in SEG_EXT_MAP:
            return SEG_EXT_MAP[op.mem.segment]
        raise UnsupportedInstructionError(f"Unsupported segment override id {op.mem.segment}")
    for pb in cs_insn.prefix:
        if pb in SEG_PFX_MAP:
            return f"c->seg[{SEG_PFX_MAP[pb]}]"
        if pb == 0x64:
            return "janus_x16_fs"
        if pb == 0x65:
            return "janus_x16_gs"
    if op.mem.base == X.X86_REG_BP:
        return "c->seg[X16_SS]"
    return "c->seg[X16_DS]"


def _string_src_seg_expr(cs_insn: capstone.CsInsn) -> str:
    for pb in cs_insn.prefix:
        if pb in SEG_PFX_MAP:
            return f"c->seg[{SEG_PFX_MAP[pb]}]"
    return "c->seg[X16_DS]"


def _off16_expr(op) -> str:
    """Compute wrapped 16-bit effective offset for a 16-bit x86 memory operand."""
    parts: List[str] = []
    if op.mem.base != X.X86_REG_INVALID:
        b_e, _ = _reg16_read(op.mem.base)
        parts.append(f"(uint16_t)({b_e})")
    if op.mem.index != X.X86_REG_INVALID:
        i_e, _ = _reg16_read(op.mem.index)
        if op.mem.scale == 1:
            parts.append(f"(uint16_t)({i_e})")
        else:
            parts.append(f"(uint16_t)((uint16_t)({i_e}) * {op.mem.scale}u)")
    if op.mem.disp != 0 or not parts:
        parts.append(f"0x{op.mem.disp & 0xFFFF:04x}u")
    return f"(uint16_t)({' + '.join(parts)})"


def _ea16_expr(op, cs_insn: capstone.CsInsn) -> str:
    seg_e = _mem_seg_expr(op, cs_insn)
    off_e = _off16_expr(op)
    return f"x16_lin(c, {seg_e}, {off_e})"


def _op_bits(op) -> int:
    return op.size * 8


def _mem_read(addr_expr: str, bits: int) -> str:
    if bits == 8:
        return f"janus_mem_r8(c->bus, {addr_expr})"
    if bits == 16:
        return f"janus_mem_r16(c->bus, {addr_expr})"
    if bits == 32:
        return f"janus_mem_r32(c->bus, {addr_expr})"
    raise UnsupportedInstructionError(f"Unsupported 16-bit memory read width {bits}")


def _mem_write(addr_expr: str, val_expr: str, bits: int) -> str:
    if bits == 8:
        return f"janus_mem_w8(c->bus, {addr_expr}, (uint8_t)({val_expr}));"
    if bits == 16:
        return f"janus_mem_w16(c->bus, {addr_expr}, (uint16_t)({val_expr}));"
    if bits == 32:
        return f"janus_mem_w32(c->bus, {addr_expr}, (uint32_t)({val_expr}));"
    raise UnsupportedInstructionError(f"Unsupported 16-bit memory write width {bits}")


def _op_read16(op, cs_insn: capstone.CsInsn, force_bits: Optional[int] = None) -> Tuple[str, int]:
    bits = force_bits or _op_bits(op)
    if op.type == X.X86_OP_REG:
        return _reg16_read(op.reg)
    if op.type == X.X86_OP_IMM:
        mask = (1 << bits) - 1
        return f"0x{op.imm & mask:x}u", bits
    if op.type == X.X86_OP_MEM:
        return _mem_read(_ea16_expr(op, cs_insn), bits), bits
    raise UnsupportedInstructionError(f"Unsupported operand type {op.type}")


def _op_write16(
    op,
    cs_insn: capstone.CsInsn,
    val_expr: str,
    ea_var: Optional[str] = None,
    force_bits: Optional[int] = None,
) -> str:
    bits = force_bits or _op_bits(op)
    if op.type == X.X86_OP_REG:
        return _reg16_write(op.reg, val_expr)
    if op.type == X.X86_OP_MEM:
        addr = ea_var if ea_var is not None else _ea16_expr(op, cs_insn)
        return _mem_write(addr, val_expr, bits)
    raise UnsupportedInstructionError(f"Cannot write to operand type {op.type}")


def _tail_jump_stmt(pfx: str, tgt_va: int, tgt_ip: int, leader_set: Set[int], set_cs: Optional[int] = None) -> str:
    cs_part = f"c->seg[X16_CS] = 0x{set_cs:04x}u; " if set_cs is not None else ""
    if tgt_va in leader_set:
        return f"{cs_part}c->ip = 0x{tgt_ip:04x}u; JANUS_MUSTTAIL return {pfx}_bb_{tgt_va:08x}(c);"
    return f"{cs_part}c->ip = 0x{tgt_ip:04x}u; JANUS_MUSTTAIL return {pfx}_dispatch_ip(c);"


# ============================================================================
# 16-bit x86 Instruction Lifting
# ============================================================================

def _emit_insn_x86_16(
    ins: DecodedInsn16,
    drv: LoadedDriver,
    pfx: str,
    leader_set: Set[int],
) -> Tuple[List[str], bool]:
    """Emit C statements for one decoded 16-bit x86 instruction."""
    lines: List[str] = []
    hex_bytes = " ".join(f"{b:02x}" for b in ins.raw)
    disasm_txt = f"{ins.mnemonic} {ins.op_str}".strip()
    lines.append(f"    /* {ins.va:08x}: {hex_bytes:<20s} | {disasm_txt} */")

    cs = ins.cs_insn
    rep_pfx, mn = _strip_prefix_mn(ins.mnemonic)
    ops = cs.operands
    next_ip = (ins.ip + ins.size) & 0xFFFF
    next_va = ins.seg_base + next_ip

    # Nops & waits
    if mn in ("nop", "fnop", "wait", "fwait", "pause"):
        return lines, False

    # Flag ops
    if mn == "clc":
        lines.append("    c->flags &= (uint16_t)~X86_CF;")
        return lines, False
    if mn == "stc":
        lines.append("    c->flags |= X86_CF;")
        return lines, False
    if mn == "cmc":
        lines.append("    c->flags ^= X86_CF;")
        return lines, False
    if mn == "cld":
        lines.append("    c->flags &= (uint16_t)~X86_DF;")
        return lines, False
    if mn == "std":
        lines.append("    c->flags |= X86_DF;")
        return lines, False
    if mn == "cli":
        lines.append("    c->flags &= (uint16_t)~X86_IF;")
        return lines, False
    if mn == "sti":
        lines.append("    c->flags |= X86_IF;")
        return lines, False
    if mn == "lahf":
        lines.append("    x16_w8h(c, X16_AX, (uint8_t)((c->flags & 0xD5u) | 0x02u));")
        return lines, False
    if mn == "sahf":
        lines.append("    c->flags = (uint16_t)((c->flags & ~0x00D5u) | (x16_r8h(c, X16_AX) & 0xD5u) | 0x02u);")
        return lines, False

    # Data movement
    if mn == "mov":
        bits = _op_bits(ops[0])
        src_e, _ = _op_read16(ops[1], cs, force_bits=bits)
        lines.append(f"    {_op_write16(ops[0], cs, src_e, force_bits=bits)}")
        return lines, False
    if mn == "movzx":
        src_e, sb = _op_read16(ops[1], cs)
        mask = (1 << sb) - 1
        lines.append(f"    {_op_write16(ops[0], cs, f'((uint16_t)({src_e}) & 0x{mask:x}u)')}")
        return lines, False
    if mn == "movsx":
        src_e, sb = _op_read16(ops[1], cs)
        cast = "(int8_t)" if sb == 8 else "(int16_t)"
        lines.append(f"    {_op_write16(ops[0], cs, f'(uint16_t)(int16_t){cast}({src_e})')}")
        return lines, False
    if mn == "lea":
        off_e = _off16_expr(ops[1])
        lines.append(f"    {_op_write16(ops[0], cs, off_e)}")
        return lines, False
    if mn in ("lds", "les"):
        seg_e = _mem_seg_expr(ops[1], cs)
        off_e = _off16_expr(ops[1])
        dst_seg = "X16_DS" if mn == "lds" else "X16_ES"
        lines.append(
            f"    {{ uint16_t _s = {seg_e}; uint16_t _o = {off_e}; "
            f"uint16_t _lo = janus_mem_r16(c->bus, x16_lin(c, _s, _o)); "
            f"uint16_t _hi = janus_mem_r16(c->bus, x16_lin(c, _s, (uint16_t)(_o + 2u))); "
            f"{_op_write16(ops[0], cs, '_lo')} c->seg[{dst_seg}] = _hi; }}"
        )
        return lines, False
    if mn == "xchg":
        bits = _op_bits(ops[0])
        if ops[0].type == X.X86_OP_MEM or ops[1].type == X.X86_OP_MEM:
            m_i, r_i = (0, 1) if ops[0].type == X.X86_OP_MEM else (1, 0)
            r_e, _ = _op_read16(ops[r_i], cs, force_bits=bits)
            lines.append(
                f"    {{ uint32_t _ea = {_ea16_expr(ops[m_i], cs)}; "
                f"uint16_t _mv = {_mem_read('_ea', bits)}; "
                f"{_mem_write('_ea', r_e, bits)} {_op_write16(ops[r_i], cs, '_mv', force_bits=bits)} }}"
            )
        else:
            a_e, _ = _op_read16(ops[0], cs, force_bits=bits)
            b_e, _ = _op_read16(ops[1], cs, force_bits=bits)
            lines.append(
                f"    {{ uint16_t _t = (uint16_t)({a_e}); "
                f"{_op_write16(ops[0], cs, b_e, force_bits=bits)} "
                f"{_op_write16(ops[1], cs, '_t', force_bits=bits)} }}"
            )
        return lines, False
    if mn in ("cbw", "cwde"):
        lines.append("    c->r[X16_AX] = (uint16_t)(int16_t)(int8_t)x16_r8l(c, X16_AX);")
        return lines, False
    if mn in ("cwd", "cdq"):
        lines.append("    c->r[X16_DX] = ((int16_t)c->r[X16_AX] < 0) ? 0xFFFFu : 0u;")
        return lines, False
    if mn in ("xlat", "xlatb"):
        seg_e = _string_src_seg_expr(cs)
        lines.append(
            f"    x16_w8l(c, X16_AX, janus_mem_r8(c->bus, "
            f"x16_lin(c, {seg_e}, (uint16_t)(c->r[X16_BX] + (uint16_t)x16_r8l(c, X16_AX)))));"
        )
        return lines, False

    # Stack ops
    if mn == "push":
        if ops[0].type == X.X86_OP_IMM:
            v = f"0x{ops[0].imm & 0xFFFF:04x}u"
        else:
            v, _ = _op_read16(ops[0], cs, force_bits=16)
        lines.append(f"    x16_push16(c, (uint16_t)({v}));")
        return lines, False
    if mn == "pop":
        lines.append(f"    {{ uint16_t _v = x16_pop16(c); {_op_write16(ops[0], cs, '_v', force_bits=16)} }}")
        return lines, False
    if mn in ("pushf", "pushfw"):
        lines.append("    x16_push16(c, (uint16_t)((c->flags & 0x0FD5u) | 0x0002u));")
        return lines, False
    if mn in ("popf", "popfw"):
        lines.append("    c->flags = (uint16_t)((x16_pop16(c) & 0x0FD5u) | 0x0002u);")
        return lines, False
    if mn in ("pushal", "pushad"):
        lines.append(
            "    { uint32_t _esp = x16_r32(c, X16_SP); "
            "x16_push32(c, x16_r32(c, 0)); x16_push32(c, x16_r32(c, 1)); x16_push32(c, x16_r32(c, 2)); x16_push32(c, x16_r32(c, 3)); "
            "x16_push32(c, _esp); x16_push32(c, x16_r32(c, 5)); x16_push32(c, x16_r32(c, 6)); x16_push32(c, x16_r32(c, 7)); }"
        )
        return lines, False
    if mn in ("popal", "popad"):
        lines.append(
            "    { x16_w32(c, 7, x16_pop32(c)); x16_w32(c, 6, x16_pop32(c)); x16_w32(c, 5, x16_pop32(c)); (void)x16_pop32(c); "
            "x16_w32(c, 3, x16_pop32(c)); x16_w32(c, 2, x16_pop32(c)); x16_w32(c, 1, x16_pop32(c)); x16_w32(c, 0, x16_pop32(c)); }"
        )
        return lines, False
    if mn in ("pusha", "pushaw"):
        lines.append(
            "    { uint16_t _sp = c->r[X16_SP]; "
            "x16_push16(c, c->r[0]); x16_push16(c, c->r[1]); x16_push16(c, c->r[2]); x16_push16(c, c->r[3]); "
            "x16_push16(c, _sp); x16_push16(c, c->r[5]); x16_push16(c, c->r[6]); x16_push16(c, c->r[7]); }"
        )
        return lines, False
    if mn in ("popa", "popaw"):
        lines.append(
            "    { c->r[7] = x16_pop16(c); c->r[6] = x16_pop16(c); c->r[5] = x16_pop16(c); (void)x16_pop16(c); "
            "c->r[3] = x16_pop16(c); c->r[2] = x16_pop16(c); c->r[1] = x16_pop16(c); c->r[0] = x16_pop16(c); }"
        )
        return lines, False
    if mn == "enter":
        alloc_sz = ops[0].imm & 0xFFFF
        nest = (ops[1].imm & 0x1F) if len(ops) > 1 else 0
        if nest == 0:
            lines.append(
                f"    {{ x16_push16(c, c->r[X16_BP]); c->r[X16_BP] = c->r[X16_SP]; "
                f"c->r[X16_SP] = (uint16_t)(c->r[X16_SP] - {alloc_sz}u); }}"
            )
        else:
            lines.append(
                f"    {{ x16_push16(c, c->r[X16_BP]); uint16_t _ft = c->r[X16_SP]; "
                f"uint16_t _bp = c->r[X16_BP]; "
                f"for (uint16_t _i = 1u; _i < {nest}u; ++_i) {{ _bp = (uint16_t)(_bp - 2u); "
                f"x16_push16(c, janus_mem_r16(c->bus, x16_lin(c, c->seg[X16_SS], _bp))); }} "
                f"x16_push16(c, _ft); c->r[X16_BP] = _ft; c->r[X16_SP] = (uint16_t)(c->r[X16_SP] - {alloc_sz}u); }}"
            )
        return lines, False
    if mn == "leave":
        lines.append("    c->r[X16_SP] = c->r[X16_BP]; c->r[X16_BP] = x16_pop16(c);")
        return lines, False

    # Binary ALU ops
    if mn in ("add", "adc", "sub", "sbb", "cmp", "and", "or", "xor", "test"):
        bits = _op_bits(ops[0])
        is_mem_dst = ops[0].type == X.X86_OP_MEM
        src_e, _ = _op_read16(ops[1], cs, force_bits=bits)
        ea = _ea16_expr(ops[0], cs) if is_mem_dst else None
        dst_read = _mem_read("_ea", bits) if is_mem_dst else _op_read16(ops[0], cs, force_bits=bits)[0]
        if mn == "add":
            calc = f"x16_add_flags(c, _a, _b, 0u, {bits})"
        elif mn == "adc":
            calc = f"x16_add_flags(c, _a, _b, (c->flags & X86_CF) ? 1u : 0u, {bits})"
        elif mn in ("sub", "cmp"):
            calc = f"x16_sub_flags(c, _a, _b, 0u, {bits})"
        elif mn == "sbb":
            calc = f"x16_sub_flags(c, _a, _b, (c->flags & X86_CF) ? 1u : 0u, {bits})"
        elif mn in ("and", "test"):
            calc = f"x16_logic_flags(c, (uint16_t)(_a & _b), {bits})"
        elif mn == "or":
            calc = f"x16_logic_flags(c, (uint16_t)(_a | _b), {bits})"
        else:  # xor
            calc = f"x16_logic_flags(c, (uint16_t)(_a ^ _b), {bits})"
        wb = "" if mn in ("cmp", "test") else _op_write16(ops[0], cs, "_r", ea_var="_ea" if is_mem_dst else None, force_bits=bits)
        if is_mem_dst:
            lines.append(f"    {{ uint32_t _ea = {ea}; uint16_t _a = (uint16_t)({dst_read}); uint16_t _b = (uint16_t)({src_e}); uint16_t _r = {calc}; (void)_r; {wb} }}")
        else:
            lines.append(f"    {{ uint16_t _a = (uint16_t)({dst_read}); uint16_t _b = (uint16_t)({src_e}); uint16_t _r = {calc}; (void)_r; {wb} }}")
        return lines, False

    # Unary ALU ops
    if mn in ("inc", "dec", "neg", "not"):
        bits = _op_bits(ops[0])
        is_mem_dst = ops[0].type == X.X86_OP_MEM
        ea = _ea16_expr(ops[0], cs) if is_mem_dst else None
        dst_read = _mem_read("_ea", bits) if is_mem_dst else _op_read16(ops[0], cs, force_bits=bits)[0]
        if mn == "inc":
            calc = f"x16_inc_flags(c, _a, {bits})"
        elif mn == "dec":
            calc = f"x16_dec_flags(c, _a, {bits})"
        elif mn == "neg":
            calc = f"x16_sub_flags(c, 0u, _a, 0u, {bits})"
        else:
            calc = f"(uint16_t)((~_a) & 0x{(1 << bits) - 1:x}u)"
        wb = _op_write16(ops[0], cs, "_r", ea_var="_ea" if is_mem_dst else None, force_bits=bits)
        if is_mem_dst:
            lines.append(f"    {{ uint32_t _ea = {ea}; uint16_t _a = (uint16_t)({dst_read}); uint16_t _r = {calc}; {wb} }}")
        else:
            lines.append(f"    {{ uint16_t _a = (uint16_t)({dst_read}); uint16_t _r = {calc}; {wb} }}")
        return lines, False

    # Shifts and rotates
    if mn in ("shl", "sal", "shr", "sar", "rol", "ror"):
        bits = _op_bits(ops[0])
        is_mem_dst = ops[0].type == X.X86_OP_MEM
        ea = _ea16_expr(ops[0], cs) if is_mem_dst else None
        dst_read = _mem_read("_ea", bits) if is_mem_dst else _op_read16(ops[0], cs, force_bits=bits)[0]
        cnt_e = "1u" if len(ops) == 1 else _op_read16(ops[1], cs)[0]
        fn = {
            "shl": "x16_shl_flags", "sal": "x16_shl_flags",
            "shr": "x16_shr_flags", "sar": "x16_sar_flags",
            "rol": "x16_rol_flags", "ror": "x16_ror_flags",
        }[mn]
        wb = _op_write16(ops[0], cs, "_r", ea_var="_ea" if is_mem_dst else None, force_bits=bits)
        if is_mem_dst:
            lines.append(f"    {{ uint32_t _ea = {ea}; uint16_t _a = (uint16_t)({dst_read}); uint16_t _r = {fn}(c, _a, (uint32_t)({cnt_e}), {bits}); {wb} }}")
        else:
            lines.append(f"    {{ uint16_t _a = (uint16_t)({dst_read}); uint16_t _r = {fn}(c, _a, (uint32_t)({cnt_e}), {bits}); {wb} }}")
        return lines, False

    if mn in ("rcl", "rcr"):
        bits = _op_bits(ops[0])
        mask = (1 << bits) - 1
        is_mem_dst = ops[0].type == X.X86_OP_MEM
        ea = _ea16_expr(ops[0], cs) if is_mem_dst else None
        dst_read = _mem_read("_ea", bits) if is_mem_dst else _op_read16(ops[0], cs, force_bits=bits)[0]
        cnt_e = "1u" if len(ops) == 1 else _op_read16(ops[1], cs)[0]
        wb = _op_write16(ops[0], cs, "_v", ea_var="_ea" if is_mem_dst else None, force_bits=bits)
        ea_decl = f"uint32_t _ea = {ea}; " if is_mem_dst else ""
        if mn == "rcl":
            step_code = f"uint16_t _nc = (uint16_t)((_v >> {bits - 1}) & 1u); _v = (uint16_t)(((_v << 1) | _cf) & 0x{mask:x}u); _cf = _nc;"
            of_code = f"if (_rc == 1u) {{ uint16_t _msb = (uint16_t)((_v >> {bits - 1}) & 1u); c->flags = (uint16_t)((c->flags & ~X86_OF) | ((_msb ^ _cf) ? X86_OF : 0u)); }}"
        else:
            step_code = f"uint16_t _nc = (uint16_t)(_v & 1u); _v = (uint16_t)(((_v >> 1) | (_cf << {bits - 1})) & 0x{mask:x}u); _cf = _nc;"
            of_code = f"if (_rc == 1u) {{ uint16_t _b1 = (uint16_t)((_v >> {bits - 1}) & 1u); uint16_t _b2 = (uint16_t)((_v >> {bits - 2}) & 1u); c->flags = (uint16_t)((c->flags & ~X86_OF) | ((_b1 ^ _b2) ? X86_OF : 0u)); }}"
        lines.append(
            f"    {{ {ea_decl}uint16_t _v = (uint16_t)({dst_read}) & 0x{mask:x}u; "
            f"uint32_t _rc = ((uint32_t)({cnt_e}) & 31u) % {bits + 1}u; "
            f"if (_rc) {{ uint16_t _cf = (c->flags & X86_CF) ? 1u : 0u; "
            f"for (uint32_t _i = 0; _i < _rc; ++_i) {{ {step_code} }} "
            f"c->flags = (uint16_t)((c->flags & ~X86_CF) | (_cf ? X86_CF : 0u)); {of_code} {wb} }} }}"
        )
        return lines, False

    # Multiply / Divide
    if mn == "mul":
        src_e, bits = _op_read16(ops[0], cs)
        if bits == 8:
            lines.append(
                f"    {{ uint16_t _p = (uint16_t)x16_r8l(c, X16_AX) * (uint16_t)(uint8_t)({src_e}); "
                f"c->r[X16_AX] = _p; "
                f"if (_p >> 8) c->flags |= (X86_CF | X86_OF); else c->flags &= (uint16_t)~(X86_CF | X86_OF); }}"
            )
        else:
            lines.append(
                f"    {{ uint32_t _p = (uint32_t)c->r[X16_AX] * (uint32_t)(uint16_t)({src_e}); "
                f"c->r[X16_AX] = (uint16_t)_p; c->r[X16_DX] = (uint16_t)(_p >> 16); "
                f"if (_p >> 16) c->flags |= (X86_CF | X86_OF); else c->flags &= (uint16_t)~(X86_CF | X86_OF); }}"
            )
        return lines, False

    if mn == "imul":
        if len(ops) == 1:
            src_e, bits = _op_read16(ops[0], cs)
            if bits == 8:
                lines.append(
                    f"    {{ int16_t _p = (int16_t)(int8_t)x16_r8l(c, X16_AX) * (int16_t)(int8_t)({src_e}); "
                    f"c->r[X16_AX] = (uint16_t)_p; "
                    f"if (_p != (int16_t)(int8_t)_p) c->flags |= (X86_CF | X86_OF); else c->flags &= (uint16_t)~(X86_CF | X86_OF); }}"
                )
            else:
                lines.append(
                    f"    {{ int32_t _p = (int32_t)(int16_t)c->r[X16_AX] * (int32_t)(int16_t)({src_e}); "
                    f"c->r[X16_AX] = (uint16_t)_p; c->r[X16_DX] = (uint16_t)((uint32_t)_p >> 16); "
                    f"if (_p != (int32_t)(int16_t)_p) c->flags |= (X86_CF | X86_OF); else c->flags &= (uint16_t)~(X86_CF | X86_OF); }}"
                )
        else:
            if len(ops) == 2:
                a_e, _ = _op_read16(ops[0], cs, force_bits=16)
                b_e, _ = _op_read16(ops[1], cs, force_bits=16)
            else:
                a_e, _ = _op_read16(ops[1], cs, force_bits=16)
                b_e, _ = _op_read16(ops[2], cs, force_bits=16)
            lines.append(
                f"    {{ int32_t _p = (int32_t)(int16_t)({a_e}) * (int32_t)(int16_t)({b_e}); "
                f"{_op_write16(ops[0], cs, '(uint16_t)_p', force_bits=16)} "
                f"if (_p != (int32_t)(int16_t)_p) c->flags |= (X86_CF | X86_OF); else c->flags &= (uint16_t)~(X86_CF | X86_OF); }}"
            )
        return lines, False

    if mn == "div":
        src_e, bits = _op_read16(ops[0], cs)
        if bits == 8:
            lines.append(
                f"    {{ uint16_t _n = c->r[X16_AX]; uint8_t _d = (uint8_t)({src_e}); "
                f"if (_d) {{ x16_w8l(c, X16_AX, (uint8_t)(_n / _d)); x16_w8h(c, X16_AX, (uint8_t)(_n % _d)); }} }}"
            )
        else:
            lines.append(
                f"    {{ uint32_t _n = ((uint32_t)c->r[X16_DX] << 16) | c->r[X16_AX]; uint16_t _d = (uint16_t)({src_e}); "
                f"if (_d) {{ c->r[X16_AX] = (uint16_t)(_n / _d); c->r[X16_DX] = (uint16_t)(_n % _d); }} }}"
            )
        return lines, False

    if mn == "idiv":
        src_e, bits = _op_read16(ops[0], cs)
        if bits == 8:
            lines.append(
                f"    {{ int16_t _n = (int16_t)c->r[X16_AX]; int8_t _d = (int8_t)({src_e}); "
                f"if (_d && !(_n == -32768 && _d == -1)) {{ "
                f"x16_w8l(c, X16_AX, (uint8_t)(int8_t)(_n / _d)); x16_w8h(c, X16_AX, (uint8_t)(int8_t)(_n % _d)); }} }}"
            )
        else:
            lines.append(
                f"    {{ int32_t _n = (int32_t)(((uint32_t)c->r[X16_DX] << 16) | c->r[X16_AX]); int16_t _d = (int16_t)({src_e}); "
                f"if (_d && !(_n == (-2147483647 - 1) && _d == -1)) {{ "
                f"c->r[X16_AX] = (uint16_t)(int16_t)(_n / _d); c->r[X16_DX] = (uint16_t)(int16_t)(_n % _d); }} }}"
            )
        return lines, False

    # Port I/O
    if mn == "in":
        bits = _op_bits(ops[0])
        port_e, _ = _op_read16(ops[1], cs)
        lines.append(
            f"    {{ uint32_t _pv = x16_port_in(c, (uint16_t)({port_e}), {bits // 8}); "
            f"{_op_write16(ops[0], cs, '_pv', force_bits=bits)} }}"
        )
        return lines, False
    if mn == "out":
        bits = _op_bits(ops[1])
        port_e, _ = _op_read16(ops[0], cs)
        val_e, _ = _op_read16(ops[1], cs)
        lines.append(f"    x16_port_out(c, (uint16_t)({port_e}), (uint32_t)({val_e}), {bits // 8});")
        return lines, False

    # String & String Port I/O ops (segmented DS:SI / ES:DI with 16-bit wrap & CX loop)
    if mn in (
        "movsb", "movsw", "stosb", "stosw", "lodsb", "lodsw",
        "scasb", "scasw", "cmpsb", "cmpsw", "insb", "insw", "outsb", "outsw",
    ):
        step = 1 if mn[-1] == "b" else 2
        bits = step * 8
        kind = mn[:-1]
        rep = rep_pfx in ("rep", "repe", "repz", "repne", "repnz")
        src_seg = _string_src_seg_expr(cs)
        acc_r = "x16_r8l(c, X16_AX)" if bits == 8 else "c->r[X16_AX]"
        acc_w = "x16_w8l(c, X16_AX, (uint8_t)_v)" if bits == 8 else "c->r[X16_AX] = (uint16_t)_v"
        mr_si = _mem_read(f"x16_lin(c, {src_seg}, c->r[X16_SI])", bits)
        mr_di = _mem_read("x16_lin(c, c->seg[X16_ES], c->r[X16_DI])", bits)
        mw_di = _mem_write("x16_lin(c, c->seg[X16_ES], c->r[X16_DI])", "_v", bits)
        step_expr = f"(uint16_t)((c->flags & X86_DF) ? (uint16_t)(-{step}) : {step}u)"
        adv_si = "c->r[X16_SI] = (uint16_t)(c->r[X16_SI] + _st);"
        adv_di = "c->r[X16_DI] = (uint16_t)(c->r[X16_DI] + _st);"

        if kind == "movs":
            body = f"uint16_t _v = {mr_si}; {mw_di} {adv_si} {adv_di}"
        elif kind == "stos":
            body = f"uint16_t _v = {acc_r}; {mw_di} {adv_di}"
        elif kind == "lods":
            body = f"uint16_t _v = {mr_si}; {acc_w}; {adv_si}"
        elif kind == "ins":
            body = f"uint16_t _v = (uint16_t)x16_port_in(c, c->r[X16_DX], {step}); {mw_di} {adv_di}"
        elif kind == "outs":
            body = f"uint16_t _v = {mr_si}; x16_port_out(c, c->r[X16_DX], _v, {step}); {adv_si}"
        elif kind == "cmps":
            body = f"(void)x16_sub_flags(c, {mr_si}, {mr_di}, 0u, {bits}); {adv_si} {adv_di}"
        else:  # scas
            body = f"(void)x16_sub_flags(c, {acc_r}, {mr_di}, 0u, {bits}); {adv_di}"

        if rep:
            stop = ""
            if kind in ("cmps", "scas"):
                if rep_pfx in ("repe", "repz", "rep"):
                    stop = " if (!(c->flags & X86_ZF)) break;"
                elif rep_pfx in ("repne", "repnz"):
                    stop = " if (c->flags & X86_ZF) break;"
            lines.append(
                f"    {{ uint16_t _st = {step_expr}; "
                f"while (c->r[X16_CX] != 0u) {{ {body} c->r[X16_CX] = (uint16_t)(c->r[X16_CX] - 1u);{stop} }} }}"
            )
        else:
            lines.append(f"    {{ uint16_t _st = {step_expr}; {body} }}")
        return lines, False

    # Control flow
    if mn.startswith("set") and ("j" + mn[3:]) in JCC16_MAP and len(ops) == 1:
        cond = JCC16_MAP["j" + mn[3:]]
        lines.append(f"    {_op_write16(ops[0], cs, f'(({cond}) ? 1u : 0u)', force_bits=8)}")
        return lines, False
    if mn in JCC16_MAP:
        cond = JCC16_MAP[mn]
        tgt_ip = ops[0].imm & 0xFFFF
        tgt_va = ins.seg_base + tgt_ip
        t_stmt = _tail_jump_stmt(pfx, tgt_va, tgt_ip, leader_set)
        f_stmt = _tail_jump_stmt(pfx, next_va, next_ip, leader_set)
        lines.append(f"    if ({cond}) {{ {t_stmt} }}")
        lines.append(f"    {f_stmt}")
        return lines, True

    if mn == "jcxz":
        tgt_ip = ops[0].imm & 0xFFFF
        tgt_va = ins.seg_base + tgt_ip
        t_stmt = _tail_jump_stmt(pfx, tgt_va, tgt_ip, leader_set)
        f_stmt = _tail_jump_stmt(pfx, next_va, next_ip, leader_set)
        lines.append(f"    if (c->r[X16_CX] == 0u) {{ {t_stmt} }}")
        lines.append(f"    {f_stmt}")
        return lines, True

    if mn in ("loop", "loope", "loopz", "loopne", "loopnz"):
        tgt_ip = ops[0].imm & 0xFFFF
        tgt_va = ins.seg_base + tgt_ip
        t_stmt = _tail_jump_stmt(pfx, tgt_va, tgt_ip, leader_set)
        f_stmt = _tail_jump_stmt(pfx, next_va, next_ip, leader_set)
        if mn == "loop":
            extra = ""
        elif mn in ("loope", "loopz"):
            extra = " && (c->flags & X86_ZF)"
        else:
            extra = " && !(c->flags & X86_ZF)"
        lines.append(f"    c->r[X16_CX] = (uint16_t)(c->r[X16_CX] - 1u); if (c->r[X16_CX] != 0u{extra}) {{ {t_stmt} }}")
        lines.append(f"    {f_stmt}")
        return lines, True

    if mn == "jmp":
        if ops[0].type == X.X86_OP_IMM:
            tgt_ip = ops[0].imm & 0xFFFF
            tgt_va = ins.seg_base + tgt_ip
            lines.append(f"    {_tail_jump_stmt(pfx, tgt_va, tgt_ip, leader_set)}")
        else:
            tgt_e, _ = _op_read16(ops[0], cs, force_bits=16)
            lines.append(f"    c->ip = (uint16_t)({tgt_e}); JANUS_MUSTTAIL return {pfx}_dispatch_ip(c);")
        return lines, True

    if mn == "ljmp":
        if len(ops) == 2 and ops[0].type == X.X86_OP_IMM and ops[1].type == X.X86_OP_IMM:
            t_seg = ops[0].imm & 0xFFFF
            t_ip = ops[1].imm & 0xFFFF
            t_va = drv.ne_seg_bases.get(t_seg, -1) + t_ip if t_seg in drv.ne_seg_bases else -1
            lines.append(f"    {_tail_jump_stmt(pfx, t_va, t_ip, leader_set, set_cs=t_seg)}")
        elif len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
            seg_e = _mem_seg_expr(ops[0], cs)
            off_e = _off16_expr(ops[0])
            lines.append(
                f"    {{ uint16_t _s = {seg_e}; uint16_t _o = {off_e}; "
                f"uint16_t _nip = janus_mem_r16(c->bus, x16_lin(c, _s, _o)); "
                f"uint16_t _ncs = janus_mem_r16(c->bus, x16_lin(c, _s, (uint16_t)(_o + 2u))); "
                f"c->seg[X16_CS] = _ncs; c->ip = _nip; JANUS_MUSTTAIL return {pfx}_dispatch_ip(c); }}"
            )
        else:
            raise UnsupportedInstructionError(f"Unsupported ljmp form at 0x{ins.va:08x}: {disasm_txt}")
        return lines, True

    if mn == "call":
        if ops[0].type == X.X86_OP_IMM:
            tgt_ip = ops[0].imm & 0xFFFF
            tgt_va = ins.seg_base + tgt_ip
            lines.append(f"    x16_push16(c, 0x{next_ip:04x}u);")
            lines.append(f"    {_tail_jump_stmt(pfx, tgt_va, tgt_ip, leader_set)}")
        else:
            tgt_e, _ = _op_read16(ops[0], cs, force_bits=16)
            lines.append(
                f"    {{ uint16_t _tgt = (uint16_t)({tgt_e}); "
                f"x16_push16(c, 0x{next_ip:04x}u); c->ip = _tgt; "
                f"JANUS_MUSTTAIL return {pfx}_dispatch_ip(c); }}"
            )
        return lines, True

    if mn == "lcall":
        if len(ops) == 2 and ops[0].type == X.X86_OP_IMM and ops[1].type == X.X86_OP_IMM:
            t_seg = ops[0].imm & 0xFFFF
            t_ip = ops[1].imm & 0xFFFF
            t_va = drv.ne_seg_bases.get(t_seg, -1) + t_ip if t_seg in drv.ne_seg_bases else -1
            lines.append(f"    x16_push16(c, c->seg[X16_CS]); x16_push16(c, 0x{next_ip:04x}u);")
            lines.append(f"    {_tail_jump_stmt(pfx, t_va, t_ip, leader_set, set_cs=t_seg)}")
        elif len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
            seg_e = _mem_seg_expr(ops[0], cs)
            off_e = _off16_expr(ops[0])
            lines.append(
                f"    {{ uint16_t _s = {seg_e}; uint16_t _o = {off_e}; "
                f"uint16_t _nip = janus_mem_r16(c->bus, x16_lin(c, _s, _o)); "
                f"uint16_t _ncs = janus_mem_r16(c->bus, x16_lin(c, _s, (uint16_t)(_o + 2u))); "
                f"x16_push16(c, c->seg[X16_CS]); x16_push16(c, 0x{next_ip:04x}u); "
                f"c->seg[X16_CS] = _ncs; c->ip = _nip; JANUS_MUSTTAIL return {pfx}_dispatch_ip(c); }}"
            )
        else:
            raise UnsupportedInstructionError(f"Unsupported lcall form at 0x{ins.va:08x}: {disasm_txt}")
        return lines, True

    if mn == "ret":
        pop_imm = (ops[0].imm & 0xFFFF) if ops else 0
        lines.append(
            f"    {{ uint16_t _ra = x16_pop16(c); "
            f"c->r[X16_SP] = (uint16_t)(c->r[X16_SP] + {pop_imm}u); "
            f"c->ip = _ra; JANUS_MUSTTAIL return {pfx}_dispatch_ip(c); }}"
        )
        return lines, True

    if mn == "retf":
        pop_imm = (ops[0].imm & 0xFFFF) if ops else 0
        lines.append(
            f"    {{ uint16_t _ra = x16_pop16(c); uint16_t _cs = x16_pop16(c); "
            f"c->r[X16_SP] = (uint16_t)(c->r[X16_SP] + {pop_imm}u); "
            f"c->seg[X16_CS] = _cs; c->ip = _ra; JANUS_MUSTTAIL return {pfx}_dispatch_ip(c); }}"
        )
        return lines, True

    if mn == "int":
        vec = ops[0].imm & 0xFF
        lines.append(f"    c->ip = 0x{next_ip:04x}u; if (c->on_int) c->on_int(c, 0x{vec:02x}u);")
        lines.append("    if (c->halted) return;")
        return lines, False

    if mn in ("iret", "iretw"):
        lines.append(
            f"    {{ uint16_t _ra = x16_pop16(c); uint16_t _cs = x16_pop16(c); uint16_t _fl = x16_pop16(c); "
            f"c->flags = (uint16_t)((_fl & 0x0FD5u) | 0x0002u); "
            f"c->seg[X16_CS] = _cs; c->ip = _ra; JANUS_MUSTTAIL return {pfx}_dispatch_ip(c); }}"
        )
        return lines, True

    if mn == "das":
        lines.append(
            "    { uint8_t _al = x16_r8l(c, X16_AX); uint16_t _old_cf = (c->flags & X86_CF); "
            "int _adj_lo = ((_al & 0x0Fu) > 9u) || (c->flags & X86_AF); "
            "int _adj_hi = (_al > 0x99u) || (_old_cf != 0u); "
            "if (_adj_lo) { uint16_t _t = (uint16_t)_al - 6u; _al = (uint8_t)_t; "
            "if (_t > 0xFFu) c->flags |= X86_CF; c->flags |= X86_AF; } else { c->flags &= (uint16_t)~X86_AF; } "
            "if (_adj_hi) { _al = (uint8_t)(_al - 0x60u); c->flags |= X86_CF; } else if (!_old_cf) { c->flags &= (uint16_t)~X86_CF; } "
            "x16_w8l(c, X16_AX, _al); "
            "c->flags &= (uint16_t)~(X86_ZF | X86_SF | X86_PF); "
            "if (_al == 0u) c->flags |= X86_ZF; if (_al & 0x80u) c->flags |= X86_SF; "
            "if (janus_parity8(_al)) c->flags |= X86_PF; }"
        )
        return lines, False

    if mn in ("sgdt", "sidt", "lgdt", "lidt"):
        if ops and ops[0].type == X.X86_OP_MEM:
            seg_e = _mem_seg_expr(ops[0], cs)
            off_e = _off16_expr(ops[0])
            if mn in ("sgdt", "sidt"):
                lim_v = "janus_x16_gdtr_lim" if mn == "sgdt" else "janus_x16_idtr_lim"
                base_v = "janus_x16_gdtr_base" if mn == "sgdt" else "janus_x16_idtr_base"
                lines.append(
                    f"    {{ uint16_t _s = {seg_e}; uint16_t _o = {off_e}; "
                    f"janus_mem_w16(c->bus, x16_lin(c, _s, _o), {lim_v}); "
                    f"janus_mem_w32(c->bus, x16_lin(c, _s, (uint16_t)(_o + 2u)), {base_v}); }}"
                )
            else:
                lim_v = "janus_x16_gdtr_lim" if mn == "lgdt" else "janus_x16_idtr_lim"
                base_v = "janus_x16_gdtr_base" if mn == "lgdt" else "janus_x16_idtr_base"
                lines.append(
                    f"    {{ uint16_t _s = {seg_e}; uint16_t _o = {off_e}; "
                    f"{lim_v} = janus_mem_r16(c->bus, x16_lin(c, _s, _o)); "
                    f"{base_v} = janus_mem_r32(c->bus, x16_lin(c, _s, (uint16_t)(_o + 2u))); }}"
                )
            return lines, False

    if mn in ("int3", "ud2", "hlt"):
        lines.append(f"    c->halted = 1; c->ip = 0x{ins.ip:04x}u; return;")
        return lines, True

    raise UnsupportedInstructionError(
        f"Unsupported x86-16 instruction at 0x{ins.va:08x}: {disasm_txt} [{hex_bytes}]"
    )


def lift_x86_16_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    extra_roots: Optional[Iterable[int]] = None,
    strict: bool = False,
    embed_image: bool = True,
) -> LiftResult:
    """Lift a Windows 3.1 16-bit NE (`arch="x86_16"`) driver into portable C."""
    if drv.arch != "x86_16":
        raise ValueError(f"lift_x86_16_driver requires x86_16 driver, got {drv.arch}")

    pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in drv.name.lower())
    if pfx and pfx[0].isdigit():
        pfx = "_" + pfx

    insns, sorted_leaders = discover_x86_16_blocks(drv, extra_roots=extra_roots)
    leader_set = set(sorted_leaders)

    # Partition instructions into basic blocks
    blocks: Dict[int, List[DecodedInsn16]] = {}
    for l_va in sorted_leaders:
        blk: List[DecodedInsn16] = []
        va = l_va
        while va in insns:
            if va != l_va and va in leader_set:
                break
            ins = insns[va]
            blk.append(ins)
            _, base_mn = _strip_prefix_mn(ins.mnemonic)
            if (
                base_mn in (
                    "ret", "retf", "iret", "jmp", "ljmp", "call", "lcall",
                    "int3", "ud2", "hlt", "jcxz", "loop", "loope", "loopz", "loopne", "loopnz",
                )
                or base_mn in JCC16_MAP
            ):
                break
            va = ins.seg_base + ((ins.ip + ins.size) & 0xFFFF)
        blocks[l_va] = blk

    out: List[str] = []
    out.append("#define JANUS_NEED_X86_16_RUNTIME")
    # Provide janus_parity8 helper if runtime_h.py references it without defining it
    if "janus_parity8(uint8_t" not in RUNTIME_HEADER:
        out.append("#include <stdint.h>")
        out.append("static inline int janus_parity8(uint8_t v) {")
        out.append("    v ^= (uint8_t)(v >> 4); v ^= (uint8_t)(v >> 2); v ^= (uint8_t)(v >> 1);")
        out.append("    return (v & 1u) == 0u;")
        out.append("}")
    out.append(RUNTIME_HEADER)
    out.append("#ifndef JANUS_X16_EXT32_DEFINED")
    out.append("#define JANUS_X16_EXT32_DEFINED 1")
    out.append("#if defined(__GNUC__) || defined(__clang__)")
    out.append("#define JANUS_X16_UNUSED __attribute__((unused))")
    out.append("#else")
    out.append("#define JANUS_X16_UNUSED")
    out.append("#endif")
    out.append("static JANUS_X16_UNUSED uint16_t janus_x16_hi[8] = {0};")
    out.append("static JANUS_X16_UNUSED uint16_t janus_x16_fs = 0u;")
    out.append("static JANUS_X16_UNUSED uint16_t janus_x16_gs = 0u;")
    out.append("static JANUS_X16_UNUSED uint16_t janus_x16_gdtr_lim = 0u;")
    out.append("static JANUS_X16_UNUSED uint32_t janus_x16_gdtr_base = 0u;")
    out.append("static JANUS_X16_UNUSED uint16_t janus_x16_idtr_lim = 0x03FFu;")
    out.append("static JANUS_X16_UNUSED uint32_t janus_x16_idtr_base = 0u;")
    out.append("static JANUS_X16_UNUSED uint32_t janus_x16_cr[8] = {0};")
    out.append("static inline uint32_t x16_r32(const janus_x86_16_cpu_t *c, unsigned idx) {")
    out.append("    return ((uint32_t)janus_x16_hi[idx & 7u] << 16) | (uint32_t)c->r[idx & 7u];")
    out.append("}")
    out.append("static inline void x16_w32(janus_x86_16_cpu_t *c, unsigned idx, uint32_t v) {")
    out.append("    c->r[idx & 7u] = (uint16_t)(v & 0xFFFFu);")
    out.append("    janus_x16_hi[idx & 7u] = (uint16_t)(v >> 16);")
    out.append("}")
    out.append("static inline void x16_push32(janus_x86_16_cpu_t *c, uint32_t v) {")
    out.append("    x16_push16(c, (uint16_t)(v >> 16)); x16_push16(c, (uint16_t)(v & 0xFFFFu));")
    out.append("}")
    out.append("static inline uint32_t x16_pop32(janus_x86_16_cpu_t *c) {")
    out.append("    uint32_t lo = (uint32_t)x16_pop16(c); uint32_t hi = (uint32_t)x16_pop16(c);")
    out.append("    return (hi << 16) | lo;")
    out.append("}")
    out.append("#endif /* JANUS_X16_EXT32_DEFINED */")
    out.append("")
    out.append(f"/* JANUS-AOT Lifted Windows 3.1 16-bit NE Driver: {drv.name} */")
    out.append(f"/* Format: {drv.fmt} | Arch: {drv.arch} | Input SHA-256: {drv.sha256} */")
    out.append(
        f"/* ImageBase: 0x{drv.image_base:08x} | EntryVA: 0x{drv.entry_va:08x} "
        f"(CS={drv.ne_entry_cs}:IP=0x{drv.ne_entry_ip:04x}, AutoDS={drv.ne_auto_ds}) "
        f"| Blocks: {len(sorted_leaders)} | Insns: {len(insns)} */"
    )
    out.append("")

    up = pfx.upper()
    out.append(f"#define {up}_IMAGE_BASE   0x{drv.image_base:08x}u")
    out.append(f"#define {up}_IMAGE_SIZE   0x{len(drv.image):08x}u")
    out.append(f"#define {up}_ENTRY_VA     0x{drv.entry_va:08x}u")
    out.append(f"#define {up}_ENTRY_CS     0x{drv.ne_entry_cs:04x}u")
    out.append(f"#define {up}_ENTRY_IP     0x{drv.ne_entry_ip:04x}u")
    out.append(f"#define {up}_AUTO_DS      0x{drv.ne_auto_ds:04x}u")
    out.append(f"#define {up}_IMPORT_COUNT {len(drv.imports)}u")
    out.append(f"#define {up}_BLOCK_COUNT  {len(sorted_leaders)}u")
    for ename, eva in sorted(drv.exports.items()):
        san = "".join(ch if ch.isalnum() else "_" for ch in ename).upper()
        if san and not san[0].isdigit():
            out.append(f"#define {up}_EXPORT_{san} 0x{eva:08x}u")
    out.append("")

    if embed_image:
        out.append(f"static const uint8_t {pfx}_image_bytes[{len(drv.image)}] = {{")
        for i in range(0, len(drv.image), 16):
            chunk = drv.image[i : i + 16]
            out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        out.append("};")
        out.append("")

    # Segment descriptor table initializer
    out.append(f"static void {pfx}_init_segs(janus_x86_16_cpu_t *c) {{")
    for sel, base in sorted(drv.ne_seg_bases.items()):
        if 0 <= sel < 64:
            out.append(f"    c->seg_base[{sel}u] = 0x{base:08x}u;")
    out.append(f"    if (c->seg[X16_CS] == 0u) c->seg[X16_CS] = {up}_ENTRY_CS;")
    if drv.ne_auto_ds:
        out.append(f"    if (c->seg[X16_DS] == 0u) c->seg[X16_DS] = {up}_AUTO_DS;")
        out.append(f"    if (c->seg[X16_SS] == 0u) c->seg[X16_SS] = {up}_AUTO_DS;")
        out.append("    if (c->r[X16_SP] == 0u) c->r[X16_SP] = 0xFFFEu;")
    out.append("}")
    out.append("")

    # Forward declarations
    out.append(f"static void {pfx}_dispatch_ip(janus_x86_16_cpu_t *c);")
    out.append(f"static void {pfx}_dispatch(janus_x86_16_cpu_t *c, uint32_t target);")
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:08x}(janus_x86_16_cpu_t *c);")
    out.append("")

    # Basic block functions
    unsupported: List[str] = []
    for l_va in sorted_leaders:
        blk = blocks[l_va]
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:08x}(janus_x86_16_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            try:
                stmt_lines, term = _emit_insn_x86_16(ins, drv, pfx, leader_set)
                out.extend(stmt_lines)
                terminated = term
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                out.append(f"    /* UNSUPPORTED: {exc} */")
                out.append(f"    c->halted = -1; c->ip = 0x{ins.ip:04x}u; return;")
                terminated = True
                break
        if not terminated and blk:
            last = blk[-1]
            fall_ip = (last.ip + last.size) & 0xFFFF
            fall_va = last.seg_base + fall_ip
            out.append(f"    {_tail_jump_stmt(pfx, fall_va, fall_ip, leader_set)}")
        out.append("}")
        out.append("")

    # 1-arg MUSTTAIL internal dispatcher (called by basic blocks with matching signature)
    out.append(f"static void {pfx}_dispatch_ip(janus_x86_16_cpu_t *c) {{")
    out.append("    if (c->halted) return;")
    out.append("    if (c->ip == 0xFFF0u) return;")
    out.append("    uint32_t target = x16_lin(c, c->seg[X16_CS], c->ip);")
    out.append("    switch (target) {")
    for l_va in sorted_leaders:
        out.append(f"        case 0x{l_va:08x}u: JANUS_MUSTTAIL return {pfx}_bb_{l_va:08x}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    out.append("            c->halted = -2;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    # Public 2-arg linear VA dispatcher
    out.append(f"static void {pfx}_dispatch(janus_x86_16_cpu_t *c, uint32_t target) {{")
    out.append("    if (target == JANUS_RET_SENTINEL || (((target & 0xFFFFu) == 0xFFF0u) && c->seg[X16_CS] == 0xFFFFu)) {")
    out.append("        c->ip = (uint16_t)target;")
    out.append("        return;")
    out.append("    }")
    out.append("    for (uint16_t _s = 1u; _s < JANUS_X16_MAX_SEGS; ++_s) {")
    out.append("        uint32_t _b = c->seg_base[_s];")
    out.append("        if (_b != 0u && target >= _b && (target - _b) < 0x10000u) {")
    out.append("            c->seg[X16_CS] = _s;")
    out.append("            c->ip = (uint16_t)(target - _b);")
    out.append(f"            {pfx}_dispatch_ip(c);")
    out.append("            return;")
    out.append("        }")
    out.append("    }")
    out.append("    if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    out.append("    c->halted = -2;")
    out.append("}")
    out.append("")

    # Entry helper: pushes sentinel CS=0xFFFF then IP=0xFFF0 so both near `ret` and far `retf` return cleanly
    out.append(f"static void {pfx}_call(janus_x86_16_cpu_t *c, uint32_t entry_va) {{")
    out.append(f"    {pfx}_init_segs(c);")
    out.append("    x16_push16(c, 0xFFFFu);")
    out.append("    x16_push16(c, 0xFFF0u);")
    out.append(f"    {pfx}_dispatch(c, entry_va);")
    out.append("}")
    out.append("")

    res = LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="x86_16",
        entry_va=drv.entry_va,
        block_count=len(sorted_leaders),
        insn_count=len(insns),
        discovered_vas=sorted_leaders,
        import_names=[ie.full_name for ie in drv.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
    # Convenience metadata attributes matching NE / multi-lifter callers
    res.fmt = drv.fmt  # type: ignore[attr-defined]
    res.blocks_lifted = len(sorted_leaders)  # type: ignore[attr-defined]
    res.insns_lifted = len(insns)  # type: ignore[attr-defined]
    res.unsupported_insns = list(unsupported)  # type: ignore[attr-defined]
    res.unsupported_count = len(unsupported)  # type: ignore[attr-defined]
    res.image_base = drv.image_base  # type: ignore[attr-defined]
    res.image_size = len(drv.image)  # type: ignore[attr-defined]
    return res


# ============================================================================
# Clean-Room Windows 3.1 16-bit NE DP8390/NE2000 `.DRV` Builder
# ============================================================================

class _Asm16:
    """Minimal deterministic pure-Python 16-bit x86 encoder with label fixups."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, str, str]] = []  # (patch_off, label, kind: rel8|rel16)

    def pos(self) -> int:
        return len(self.buf)

    def label(self, name: str) -> None:
        self.labels[name] = len(self.buf)

    def emit(self, raw: bytes) -> int:
        off = len(self.buf)
        self.buf.extend(raw)
        return off

    def rel8(self, opcode: int, target: str) -> None:
        self.buf.append(opcode)
        self.fixups.append((len(self.buf), target, "rel8"))
        self.buf.append(0)

    def call_near(self, target: str) -> None:
        self.buf.append(0xE8)
        self.fixups.append((len(self.buf), target, "rel16"))
        self.buf.extend(b"\x00\x00")

    def finalize(self) -> bytes:
        for patch_off, target, kind in self.fixups:
            tgt = self.labels[target]
            if kind == "rel8":
                delta = tgt - (patch_off + 1)
                if not (-128 <= delta <= 127):
                    raise ValueError(f"rel8 out of range for {target}: {delta}")
                self.buf[patch_off] = delta & 0xFF
            elif kind == "rel16":
                delta = tgt - (patch_off + 2)
                struct.pack_into("<h", self.buf, patch_off, delta)
        return bytes(self.buf)


def _out_reg_imm8(a: _Asm16, reg_off: int, val: int) -> None:
    """Emit: mov dx, bx; [add dx, reg_off]; mov al, val; out dx, al."""
    a.emit(b"\x89\xDA")  # mov dx, bx
    if reg_off != 0:
        a.emit(bytes([0x83, 0xC2, reg_off & 0xFF]))  # add dx, imm8
    a.emit(bytes([0xB0, val & 0xFF]))  # mov al, imm8
    a.emit(b"\xEE")  # out dx, al


def build_win31_ne_ne2000_drv() -> bytes:
    """Build a spec-compliant Windows 3.1 16-bit NE DP8390/NE2000 `.DRV` binary.

    Layout:
      - DOS MZ stub (64 bytes, e_lfanew = 0x40)
      - 64-byte NE header (`NE`, align_shift=4, CS:IP=1:0, AutoDS=2, Win 3.1 target)
      - Segment Table: `CODE1` (executable + RELOCINFO) and `DATA2` (data, 4 KB min alloc)
      - Resident Name Table exporting `DriverProc` (#1) and `Ne2kSendFrame` (#2)
      - Entry Table (fixed bundle for segment 1)
      - `CODE1` real 16-bit x86 DP8390/NE2000 hardware driver + internal selector relocation
      - `DATA2` MAC address (`52:54:00:31:16:86`), I/O base `0x0300`, len `60`, and 60-byte Ethernet/ARP frame
    """
    # ------------------------------------------------------------------
    # 1. Assemble CODE1 (real 16-bit x86 DP8390/NE2000 transmit driver)
    # ------------------------------------------------------------------
    a = _Asm16()

    # Export #1: DriverProc (FAR): loads DATA2 via NE selector relocation, calls Ne2kSendFrame
    a.label("DriverProc")
    a.emit(b"\x55")                      # push bp
    a.emit(b"\x89\xE5")                  # mov bp, sp
    a.emit(b"\x1E")                      # push ds
    a.emit(b"\x56")                      # push si
    a.emit(b"\x52")                      # push dx
    a.emit(b"\x51")                      # push cx
    a.emit(b"\x53")                      # push bx
    a.emit(b"\xB8")                      # mov ax, imm16 (patched by NE internal selector reloc -> DATA2)
    ds_reloc_off = a.emit(b"\x00\x00")
    a.emit(b"\x8E\xD8")                  # mov ds, ax
    a.emit(b"\x8B\x1E\x06\x00")          # mov bx, [0x0006]   ; NE2000 IO base (0x0300)
    a.emit(b"\xBE\x10\x00")              # mov si, 0x0010     ; 60-byte Ethernet/ARP frame in DATA2
    a.emit(b"\x8B\x0E\x08\x00")          # mov cx, [0x0008]   ; frame length (60)
    a.call_near("Ne2kSendFrame")         # call Ne2kSendFrame -> AX = 60 (or 0 on timeout/absent NIC)
    a.emit(b"\x5B")                      # pop bx
    a.emit(b"\x59")                      # pop cx
    a.emit(b"\x5A")                      # pop dx
    a.emit(b"\x5E")                      # pop si
    a.emit(b"\x1F")                      # pop ds
    a.emit(b"\x5D")                      # pop bp
    a.emit(b"\xCB")                      # retf

    # Export #2: Ne2kSendFrame (NEAR): full DP8390/NE2000 init, Remote DMA write, TX & PTX poll
    a.label("Ne2kSendFrame")
    a.emit(b"\x57")                      # push di
    # Default BX/CX/SI from DATA2 if caller passed 0
    a.emit(b"\x85\xDB")                  # test bx, bx
    a.rel8(0x75, "have_bx")              # jnz have_bx
    a.emit(b"\x8B\x1E\x06\x00")          # mov bx, [0x0006]
    a.label("have_bx")
    a.emit(b"\x85\xC9")                  # test cx, cx
    a.rel8(0x75, "have_cx")              # jnz have_cx
    a.emit(b"\x8B\x0E\x08\x00")          # mov cx, [0x0008]
    a.label("have_cx")
    a.emit(b"\x85\xF6")                  # test si, si
    a.rel8(0x75, "have_si")              # jnz have_si
    a.emit(b"\xBE\x10\x00")              # mov si, 0x0010
    a.label("have_si")
    a.emit(b"\x89\xCF")                  # mov di, cx         ; save frame length in DI

    # DP8390 Page 0 stop & configuration
    _out_reg_imm8(a, 0x00, 0x21)         # CR     = 0x21 (Page 0, Abort DMA, STOP)
    _out_reg_imm8(a, 0x0E, 0x48)         # DCR    = 0x48 (8-bit DMA, FIFO 8B, normal mode)
    _out_reg_imm8(a, 0x0A, 0x00)         # RBCR0  = 0x00
    _out_reg_imm8(a, 0x0B, 0x00)         # RBCR1  = 0x00
    _out_reg_imm8(a, 0x0C, 0x20)         # RCR    = 0x20 (Monitor mode)
    _out_reg_imm8(a, 0x0D, 0x02)         # TCR    = 0x02 (Internal loopback)
    _out_reg_imm8(a, 0x01, 0x46)         # PSTART = 0x46
    _out_reg_imm8(a, 0x02, 0x80)         # PSTOP  = 0x80
    _out_reg_imm8(a, 0x03, 0x46)         # BNRY   = 0x46
    _out_reg_imm8(a, 0x07, 0xFF)         # ISR    = 0xFF (Clear all ISR flags)
    _out_reg_imm8(a, 0x0F, 0x00)         # IMR    = 0x00 (Polled mode)
    _out_reg_imm8(a, 0x00, 0x22)         # CR     = 0x22 (Page 0, Abort DMA, START)
    _out_reg_imm8(a, 0x0D, 0x00)         # TCR    = 0x00 (Normal TX mode)
    _out_reg_imm8(a, 0x0C, 0x04)         # RCR    = 0x04 (Accept broadcast)

    # DP8390 Remote DMA Write of DI bytes from DS:SI -> NIC SRAM 0x4000
    _out_reg_imm8(a, 0x07, 0x40)         # ISR    = 0x40 (Clear RDC)
    a.emit(b"\x89\xF8")                  # mov ax, di         ; AX = len
    a.emit(b"\x89\xDA")                  # mov dx, bx
    a.emit(b"\x83\xC2\x0A")              # add dx, 0x0A       ; RBCR0
    a.emit(b"\xEE")                      # out dx, al         ; RBCR0 = len_lo
    a.emit(b"\x42")                      # inc dx             ; RBCR1 (0x0B)
    a.emit(b"\x88\xE0")                  # mov al, ah
    a.emit(b"\xEE")                      # out dx, al         ; RBCR1 = len_hi
    _out_reg_imm8(a, 0x08, 0x00)         # RSAR0  = 0x00
    _out_reg_imm8(a, 0x09, 0x40)         # RSAR1  = 0x40 (SRAM 0x4000)
    _out_reg_imm8(a, 0x00, 0x12)         # CR     = 0x12 (Page 0, Remote Write, START)

    # Stream frame bytes from DS:SI to NE2000 Remote DMA Data Port (base + 0x10)
    a.emit(b"\xFC")                      # cld
    a.emit(b"\x89\xF9")                  # mov cx, di
    a.emit(b"\x89\xDA")                  # mov dx, bx
    a.emit(b"\x83\xC2\x10")              # add dx, 0x10       ; NE2000 Data Port
    a.emit(b"\xF3\x6E")                  # rep outsb

    # Trigger DP8390 Transmit from page 0x40
    _out_reg_imm8(a, 0x04, 0x40)         # TPSR   = 0x40
    a.emit(b"\x89\xF8")                  # mov ax, di         ; AX = len
    a.emit(b"\x89\xDA")                  # mov dx, bx
    a.emit(b"\x83\xC2\x05")              # add dx, 0x05       ; TBCR0
    a.emit(b"\xEE")                      # out dx, al         ; TBCR0 = len_lo
    a.emit(b"\x42")                      # inc dx             ; TBCR1 (0x06)
    a.emit(b"\x88\xE0")                  # mov al, ah
    a.emit(b"\xEE")                      # out dx, al         ; TBCR1 = len_hi
    _out_reg_imm8(a, 0x00, 0x26)         # CR     = 0x26 (Page 0, Abort DMA, TXP, START)

    # Poll ISR (base + 0x07) for PTX bit (0x02), rejecting 0xFF floating bus
    a.emit(b"\x89\xDA")                  # mov dx, bx
    a.emit(b"\x83\xC2\x07")              # add dx, 0x07       ; ISR
    a.emit(b"\xB9\x00\x01")              # mov cx, 0x0100     ; bounded poll count
    a.label("poll_ptx")
    a.emit(b"\xEC")                      # in al, dx
    a.emit(b"\x3C\xFF")                  # cmp al, 0xFF
    a.rel8(0x74, "tx_fail")              # je tx_fail (absent ISA NIC)
    a.emit(b"\xA8\x02")                  # test al, 0x02      ; ISR.PTX
    a.rel8(0x75, "tx_ok")                # jnz tx_ok
    a.rel8(0xE2, "poll_ptx")             # loop poll_ptx

    a.label("tx_fail")
    a.emit(b"\x31\xC0")                  # xor ax, ax
    a.emit(b"\x5F")                      # pop di
    a.emit(b"\xC3")                      # ret

    a.label("tx_ok")
    a.emit(b"\xB0\x02")                  # mov al, 0x02
    a.emit(b"\xEE")                      # out dx, al         ; ACK ISR.PTX
    a.emit(b"\x89\xF8")                  # mov ax, di         ; return AX = 60
    a.emit(b"\x5F")                      # pop di
    a.emit(b"\xC3")                      # ret

    code_bytes = a.finalize()
    driver_proc_off = a.labels["DriverProc"]
    send_frame_off = a.labels["Ne2kSendFrame"]

    # Internal NE relocation table for CODE1: 1 selector fixup (addr_type=2 -> DATA2)
    code_relocs = struct.pack("<H", 1) + struct.pack(
        "<BBHHH",
        2,              # addr_type = 2 (16-bit selector)
        0,              # rel_type = 0 (internal ref)
        ds_reloc_off,   # source offset inside CODE1
        2,              # target segment = 2 (DATA2)
        0,              # target offset = 0
    )

    # ------------------------------------------------------------------
    # 2. Build DATA2 (MAC, IO base, length, and 60-byte Ethernet/ARP frame)
    # ------------------------------------------------------------------
    mac = bytes([0x52, 0x54, 0x00, 0x31, 0x16, 0x86])
    arp_frame = bytearray()
    arp_frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")       # Dest MAC: broadcast
    arp_frame.extend(mac)                               # Src MAC: 52:54:00:31:16:86
    arp_frame.extend(struct.pack(">H", 0x0806))         # EtherType: ARP (0x0806)
    arp_frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))  # Eth/IPv4/6/4/Request
    arp_frame.extend(mac)                               # Sender MAC
    arp_frame.extend(bytes([10, 0, 2, 15]))             # Sender IP: 10.0.2.15
    arp_frame.extend(b"\x00" * 6)                       # Target MAC: 00:00:00:00:00:00
    arp_frame.extend(bytes([10, 0, 2, 2]))              # Target IP: 10.0.2.2
    arp_frame.extend(b"JANUS-WIN31-NE16!\x00")          # 18-byte pad/signature -> 60 bytes total
    assert len(arp_frame) == 60

    data_bytes = bytearray()
    data_bytes.extend(mac)                              # 0x0000: 6-byte MAC
    data_bytes.extend(struct.pack("<H", 0x0300))        # 0x0006: NE2000 I/O base
    data_bytes.extend(struct.pack("<H", len(arp_frame)))# 0x0008: frame length (60)
    data_bytes.extend(b"\x00" * 6)                      # 0x000A..0x000F: alignment pad
    data_bytes.extend(arp_frame)                        # 0x0010..0x004B: 60-byte ARP frame

    # ------------------------------------------------------------------
    # 3. Assemble MZ stub + 64-byte NE header + tables + aligned segments
    # ------------------------------------------------------------------
    ne_off = 0x40
    mz = bytearray(ne_off)
    mz[0:2] = b"MZ"
    struct.pack_into("<H", mz, 0x02, ne_off)   # bytes on last page
    struct.pack_into("<H", mz, 0x04, 1)        # 1 page
    struct.pack_into("<H", mz, 0x08, 4)        # 4 paragraphs header
    struct.pack_into("<H", mz, 0x18, 0x0040)   # reloc table offset >= 0x40 (NE/PE marker)
    struct.pack_into("<I", mz, 0x3C, ne_off)   # e_lfanew -> NE header

    # Resident Name Table (module name ord 0 + DriverProc ord 1 + Ne2kSendFrame ord 2)
    def _pascal_entry(name: str, ordinal: int) -> bytes:
        b = name.encode("ascii")
        return bytes([len(b)]) + b + struct.pack("<H", ordinal)

    res_names = (
        _pascal_entry("NE2000W3", 0)
        + _pascal_entry("DriverProc", 1)
        + _pascal_entry("Ne2kSendFrame", 2)
        + b"\x00"
    )

    # Entry Table: 1 fixed bundle of 2 entries in segment 1 (CODE1)
    entry_table = (
        bytes([2, 1])
        + struct.pack("<BH", 0x03, driver_proc_off)
        + struct.pack("<BH", 0x03, send_frame_off)
        + b"\x00"
    )

    # NE table offsets (relative to ne_off)
    seg_table_off = 0x40
    seg_table_len = 2 * 8
    res_table_off = seg_table_off + seg_table_len
    res_name_off = res_table_off  # empty resource table
    mod_ref_off = res_name_off + len(res_names)
    imp_name_off = mod_ref_off
    entry_table_off = imp_name_off + 1  # 1-byte empty import name table (\x00)
    header_end = ne_off + entry_table_off + len(entry_table)

    align_shift = 4  # 16-byte sectors
    align = 1 << align_shift

    def _align_up(n: int) -> int:
        return (n + align - 1) & ~(align - 1)

    code_file_off = _align_up(header_end)
    code_end = code_file_off + len(code_bytes) + len(code_relocs)
    data_file_off = _align_up(code_end)

    # Build 64-byte NE header
    ne = bytearray(0x40)
    ne[0:2] = b"NE"
    ne[2] = 5   # Linker major
    ne[3] = 10  # Linker minor
    struct.pack_into("<H", ne, 0x04, entry_table_off)
    struct.pack_into("<H", ne, 0x06, len(entry_table))
    struct.pack_into("<H", ne, 0x0C, 0x8302)            # DLL/DRV + protected-mode + DGROUP
    struct.pack_into("<H", ne, 0x0E, 2)                 # auto_ds = segment 2 (DATA2)
    struct.pack_into("<H", ne, 0x10, 0x0400)            # local heap
    struct.pack_into("<H", ne, 0x12, 0x0400)            # stack
    struct.pack_into("<H", ne, 0x14, driver_proc_off)   # initial IP
    struct.pack_into("<H", ne, 0x16, 1)                 # initial CS = segment 1 (CODE1)
    struct.pack_into("<H", ne, 0x1C, 2)                 # 2 segments
    struct.pack_into("<H", ne, 0x22, seg_table_off)
    struct.pack_into("<H", ne, 0x24, res_table_off)
    struct.pack_into("<H", ne, 0x26, res_name_off)
    struct.pack_into("<H", ne, 0x28, mod_ref_off)
    struct.pack_into("<H", ne, 0x2A, imp_name_off)
    struct.pack_into("<H", ne, 0x32, align_shift)
    ne[0x36] = 2                                        # Target OS = Windows
    struct.pack_into("<H", ne, 0x3E, 0x030A)            # Expected Windows 3.10

    # Segment Table entries (sector, file_len, flags, min_alloc)
    seg_table = (
        struct.pack("<4H", code_file_off >> align_shift, len(code_bytes), 0x0100, len(code_bytes))
        + struct.pack("<4H", data_file_off >> align_shift, len(data_bytes), 0x0001, 0x1000)
    )

    # Assemble full binary
    out = bytearray()
    out.extend(mz)
    out.extend(ne)
    out.extend(seg_table)
    out.extend(res_names)
    out.extend(b"\x00")  # empty imported names table
    out.extend(entry_table)
    assert len(out) == header_end
    out.extend(b"\x00" * (code_file_off - len(out)))
    out.extend(code_bytes)
    out.extend(code_relocs)
    out.extend(b"\x00" * (data_file_off - len(out)))
    out.extend(data_bytes)
    return bytes(out)
