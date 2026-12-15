"""Clean-room MIPS R4000 / MIPS32-64 LE Basic-Block-to-C Lifter for JANUS-AOT.

Lifts real Windows NT MIPS kernel drivers (e.g. NT 4.0 aha154x.sys) into
portable C that compiles cleanly to native ARM64 and x86-64 machine code.

Handles:
  - PE .pdata function table discovery + recursive descent + branch targets
  - Exact MIPS branch delay slots (evaluating branch condition BEFORE delay slot)
  - MIPS likely branches (beql/bnel/blezl/bgtzl/bltzl/bgezl) which nullify the
    delay slot when not taken
  - 32-bit sign-extension semantics on MIPS R4000 + 64-bit ld/sd
  - Indirect import dispatch via IAT sentinel (0xFF000000 | import_id)
  - Fail-closed lifting on any unimplemented opcode

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

import capstone
from capstone import mips_const as M

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


MIPS_REG_IDX: Dict[int, int] = {
    M.MIPS_REG_ZERO: 0, M.MIPS_REG_AT: 1, M.MIPS_REG_V0: 2, M.MIPS_REG_V1: 3,
    M.MIPS_REG_A0: 4, M.MIPS_REG_A1: 5, M.MIPS_REG_A2: 6, M.MIPS_REG_A3: 7,
    M.MIPS_REG_T0: 8, M.MIPS_REG_T1: 9, M.MIPS_REG_T2: 10, M.MIPS_REG_T3: 11,
    M.MIPS_REG_T4: 12, M.MIPS_REG_T5: 13, M.MIPS_REG_T6: 14, M.MIPS_REG_T7: 15,
    M.MIPS_REG_S0: 16, M.MIPS_REG_S1: 17, M.MIPS_REG_S2: 18, M.MIPS_REG_S3: 19,
    M.MIPS_REG_S4: 20, M.MIPS_REG_S5: 21, M.MIPS_REG_S6: 22, M.MIPS_REG_S7: 23,
    M.MIPS_REG_T8: 24, M.MIPS_REG_T9: 25, M.MIPS_REG_K0: 26, M.MIPS_REG_K1: 27,
    M.MIPS_REG_GP: 28, M.MIPS_REG_SP: 29, M.MIPS_REG_FP: 30, M.MIPS_REG_RA: 31,
}

BRANCH_NORMAL = {
    "b", "beq", "bne", "beqz", "bnez", "blez", "bgtz", "bltz", "bgez",
    "j", "jal", "jr", "jalr",
}
BRANCH_LIKELY = {
    "beql", "bnel", "beqzl", "bnezl", "blezl", "bgtzl", "bltzl", "bgezl",
}
ALL_BRANCHES = BRANCH_NORMAL | BRANCH_LIKELY


def _mreg(reg: int) -> int:
    if reg in MIPS_REG_IDX:
        return MIPS_REG_IDX[reg]
    raise UnsupportedInstructionError(f"Unsupported MIPS register id {reg}")


def _mr(reg: int) -> str:
    idx = _mreg(reg)
    return "0ull" if idx == 0 else f"c->gpr[{idx}]"


def _mw(reg: int, expr: str) -> str:
    idx = _mreg(reg)
    if idx == 0:
        return f"(void)({expr});"
    return f"c->gpr[{idx}] = ({expr});"


def _sext32(expr: str) -> str:
    return f"(uint64_t)(int64_t)(int32_t)({expr})"


def _emit_mips_nonbranch(ins: capstone.CsInsn) -> str:
    mn = ins.mnemonic
    ops = ins.operands

    if mn == "nop":
        return "/* nop */"
    if mn == "move":
        return _mw(ops[0].reg, _mr(ops[1].reg))
    if mn == "not":
        return _mw(ops[0].reg, f"~({_mr(ops[1].reg)})")
    if mn == "lui":
        imm = (ops[1].imm & 0xFFFF) << 16
        return _mw(ops[0].reg, _sext32(f"0x{imm:08x}u"))
    if mn in ("addiu", "addi"):
        return _mw(ops[0].reg, _sext32(f"(uint32_t){_mr(ops[1].reg)} + (uint32_t)(int32_t)({ops[2].imm})"))
    if mn in ("addu", "add"):
        return _mw(ops[0].reg, _sext32(f"(uint32_t){_mr(ops[1].reg)} + (uint32_t){_mr(ops[2].reg)}"))
    if mn in ("subu", "sub"):
        return _mw(ops[0].reg, _sext32(f"(uint32_t){_mr(ops[1].reg)} - (uint32_t){_mr(ops[2].reg)}"))
    if mn == "negu":
        return _mw(ops[0].reg, _sext32(f"0u - (uint32_t){_mr(ops[1].reg)}"))
    if mn == "andi":
        return _mw(ops[0].reg, f"({_mr(ops[1].reg)} & 0x{ops[2].imm & 0xFFFF:x}ull)")
    if mn == "ori":
        return _mw(ops[0].reg, f"({_mr(ops[1].reg)} | 0x{ops[2].imm & 0xFFFF:x}ull)")
    if mn == "xori":
        return _mw(ops[0].reg, f"({_mr(ops[1].reg)} ^ 0x{ops[2].imm & 0xFFFF:x}ull)")
    if mn == "and":
        return _mw(ops[0].reg, f"({_mr(ops[1].reg)} & {_mr(ops[2].reg)})")
    if mn == "or":
        return _mw(ops[0].reg, f"({_mr(ops[1].reg)} | {_mr(ops[2].reg)})")
    if mn == "xor":
        return _mw(ops[0].reg, f"({_mr(ops[1].reg)} ^ {_mr(ops[2].reg)})")
    if mn == "nor":
        return _mw(ops[0].reg, f"~({_mr(ops[1].reg)} | {_mr(ops[2].reg)})")
    if mn == "sll":
        sh = ops[2].imm & 31
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} << {sh}u)"))
    if mn == "srl":
        sh = ops[2].imm & 31
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} >> {sh}u)"))
    if mn == "sra":
        sh = ops[2].imm & 31
        return _mw(ops[0].reg, _sext32(f"((int32_t)(uint32_t){_mr(ops[1].reg)} >> {sh})"))
    if mn == "sllv":
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} << ((uint32_t){_mr(ops[2].reg)} & 31u))"))
    if mn == "srlv":
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} >> ((uint32_t){_mr(ops[2].reg)} & 31u))"))
    if mn == "srav":
        return _mw(ops[0].reg, _sext32(f"((int32_t)(uint32_t){_mr(ops[1].reg)} >> ((uint32_t){_mr(ops[2].reg)} & 31u))"))
    if mn == "slt":
        return _mw(ops[0].reg, f"(((int64_t){_mr(ops[1].reg)} < (int64_t){_mr(ops[2].reg)}) ? 1ull : 0ull)")
    if mn == "sltu":
        return _mw(ops[0].reg, f"(((uint64_t){_mr(ops[1].reg)} < (uint64_t){_mr(ops[2].reg)}) ? 1ull : 0ull)")
    if mn == "slti":
        return _mw(ops[0].reg, f"(((int64_t){_mr(ops[1].reg)} < (int64_t)({ops[2].imm})) ? 1ull : 0ull)")
    if mn == "sltiu":
        imm_sext = ops[2].imm & 0xFFFFFFFFFFFFFFFF
        return _mw(ops[0].reg, f"(((uint64_t){_mr(ops[1].reg)} < 0x{imm_sext:x}ull) ? 1ull : 0ull)")
    if mn == "mult":
        return (f"{{ int64_t _p = (int64_t)(int32_t){_mr(ops[0].reg)} * (int64_t)(int32_t){_mr(ops[1].reg)}; "
                f"c->lo = (uint64_t)(int64_t)(int32_t)_p; c->hi = (uint64_t)(int64_t)(int32_t)(_p >> 32); }}")
    if mn == "multu":
        return (f"{{ uint64_t _p = (uint64_t)(uint32_t){_mr(ops[0].reg)} * (uint64_t)(uint32_t){_mr(ops[1].reg)}; "
                f"c->lo = (uint64_t)(int64_t)(int32_t)(uint32_t)_p; c->hi = (uint64_t)(int64_t)(int32_t)(uint32_t)(_p >> 32); }}")
    if mn == "div":
        return (f"{{ int32_t _a = (int32_t){_mr(ops[0].reg)}, _b = (int32_t){_mr(ops[1].reg)}; "
                f"if (_b) {{ c->lo = (uint64_t)(int64_t)(_a / _b); c->hi = (uint64_t)(int64_t)(_a % _b); }} }}")
    if mn == "divu":
        return (f"{{ uint32_t _a = (uint32_t){_mr(ops[0].reg)}, _b = (uint32_t){_mr(ops[1].reg)}; "
                f"if (_b) {{ c->lo = (uint64_t)(int64_t)(int32_t)(_a / _b); c->hi = (uint64_t)(int64_t)(int32_t)(_a % _b); }} }}")
    if mn == "mfhi":
        return _mw(ops[0].reg, "c->hi")
    if mn == "mflo":
        return _mw(ops[0].reg, "c->lo")

    # Loads & stores
    if mn in ("lb", "lbu", "lh", "lhu", "lw", "lwu", "ld", "sb", "sh", "sw", "sd", "lwl", "lwr", "swl", "swr"):
        mem = ops[1].mem
        ea = f"(uint32_t)((uint32_t){_mr(mem.base)} + (uint32_t)(int32_t)({mem.disp}))"
        if mn == "lb":
            return _mw(ops[0].reg, f"(uint64_t)(int64_t)(int8_t)janus_mem_r8(c->bus, {ea})")
        if mn == "lbu":
            return _mw(ops[0].reg, f"(uint64_t)janus_mem_r8(c->bus, {ea})")
        if mn == "lh":
            return _mw(ops[0].reg, f"(uint64_t)(int64_t)(int16_t)janus_mem_r16(c->bus, {ea})")
        if mn == "lhu":
            return _mw(ops[0].reg, f"(uint64_t)janus_mem_r16(c->bus, {ea})")
        if mn == "lw":
            return _mw(ops[0].reg, _sext32(f"janus_mem_r32(c->bus, {ea})"))
        if mn == "lwu":
            return _mw(ops[0].reg, f"(uint64_t)janus_mem_r32(c->bus, {ea})")
        if mn == "ld":
            return _mw(ops[0].reg, f"janus_mem_r64(c->bus, {ea})")
        if mn == "lwl":
            dst_r = _mr(ops[0].reg)
            return (
                f"{{ uint32_t _ea = {ea}, _al = _ea & ~3u, _off = _ea & 3u, _sh = (3u - _off) * 8u; "
                f"uint32_t _w = janus_mem_r32(c->bus, _al), _kp = (_off == 3u) ? 0u : ((1u << _sh) - 1u); "
                f"{_mw(ops[0].reg, _sext32(f'(((uint32_t){dst_r} & _kp) | (_w << _sh))'))} }}"
            )
        if mn == "lwr":
            dst_r = _mr(ops[0].reg)
            return (
                f"{{ uint32_t _ea = {ea}, _al = _ea & ~3u, _off = _ea & 3u, _sh = _off * 8u; "
                f"uint32_t _w = janus_mem_r32(c->bus, _al), _kp = (_off == 0u) ? 0u : (~0u << (32u - _sh)); "
                f"{_mw(ops[0].reg, _sext32(f'(((uint32_t){dst_r} & _kp) | (_w >> _sh))'))} }}"
            )
        if mn == "sb":
            return f"janus_mem_w8(c->bus, {ea}, (uint8_t){_mr(ops[0].reg)});"
        if mn == "sh":
            return f"janus_mem_w16(c->bus, {ea}, (uint16_t){_mr(ops[0].reg)});"
        if mn == "sw":
            return f"janus_mem_w32(c->bus, {ea}, (uint32_t){_mr(ops[0].reg)});"
        if mn == "swl":
            return (
                f"{{ uint32_t _ea = {ea}, _al = _ea & ~3u, _off = _ea & 3u, _sh = (3u - _off) * 8u; "
                f"uint32_t _cur = janus_mem_r32(c->bus, _al), _kp = (_off == 3u) ? 0u : (~0u << ((_off + 1u) * 8u)); "
                f"janus_mem_w32(c->bus, _al, (_cur & _kp) | ((uint32_t){_mr(ops[0].reg)} >> _sh)); }}"
            )
        if mn == "swr":
            return (
                f"{{ uint32_t _ea = {ea}, _al = _ea & ~3u, _off = _ea & 3u, _sh = _off * 8u; "
                f"uint32_t _cur = janus_mem_r32(c->bus, _al), _kp = (_off == 0u) ? 0u : ((1u << _sh) - 1u); "
                f"janus_mem_w32(c->bus, _al, (_cur & _kp) | ((uint32_t){_mr(ops[0].reg)} << _sh)); }}"
            )
        if mn == "sd":
            return f"janus_mem_w64(c->bus, {ea}, (uint64_t){_mr(ops[0].reg)});"

    if mn in ("break", "syscall", "sync"):
        return f"/* {mn} */"

    hex_b = " ".join(f"{b:02x}" for b in ins.bytes)
    raise UnsupportedInstructionError(f"Unsupported MIPS instruction at 0x{ins.address:08x}: {mn} {ins.op_str} [{hex_b}]")


def _mips_branch_cond(ins: capstone.CsInsn) -> Tuple[Optional[str], Optional[int]]:
    """Return (condition_c_expr_or_None_for_unconditional, target_va_or_None_for_reg)."""
    mn = ins.mnemonic
    ops = ins.operands
    if mn in ("b", "j"):
        return None, ops[0].imm & 0xFFFFFFFF
    if mn == "jal":
        return None, ops[0].imm & 0xFFFFFFFF
    if mn in ("jr", "jalr"):
        return None, None
    if mn in ("beq", "beql"):
        return f"({_mr(ops[0].reg)} == {_mr(ops[1].reg)})", ops[2].imm & 0xFFFFFFFF
    if mn in ("bne", "bnel"):
        return f"({_mr(ops[0].reg)} != {_mr(ops[1].reg)})", ops[2].imm & 0xFFFFFFFF
    if mn in ("beqz", "beqzl"):
        return f"({_mr(ops[0].reg)} == 0ull)", ops[1].imm & 0xFFFFFFFF
    if mn in ("bnez", "bnezl"):
        return f"({_mr(ops[0].reg)} != 0ull)", ops[1].imm & 0xFFFFFFFF
    if mn in ("blez", "blezl"):
        return f"((int64_t){_mr(ops[0].reg)} <= 0)", ops[1].imm & 0xFFFFFFFF
    if mn in ("bgtz", "bgtzl"):
        return f"((int64_t){_mr(ops[0].reg)} > 0)", ops[1].imm & 0xFFFFFFFF
    if mn in ("bltz", "bltzl"):
        return f"((int64_t){_mr(ops[0].reg)} < 0)", ops[1].imm & 0xFFFFFFFF
    if mn in ("bgez", "bgezl"):
        return f"((int64_t){_mr(ops[0].reg)} >= 0)", ops[1].imm & 0xFFFFFFFF
    raise UnsupportedInstructionError(f"Unsupported MIPS branch at 0x{ins.address:08x}: {mn} {ins.op_str}")


def lift_mips_driver(
    driver: LoadedDriver,
    prefix: Optional[str] = None,
    embed_image: bool = True,
    strict: bool = True,
) -> LiftResult:
    """Lift a MIPS R4000 PE32 Windows NT kernel driver into portable C."""
    if driver.arch != "mips_le":
        raise ValueError(f"lift_mips_driver requires mips_le driver, got {driver.arch}")

    pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in driver.name.lower())
    md = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS64 | capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True

    insns: Dict[int, capstone.CsInsn] = {}
    leaders: Set[int] = set()
    leaders.add(driver.entry_va)

    # Decode all .pdata functions (and any reloc code targets)
    func_ranges: List[Tuple[int, int]] = [(f.begin_va, f.end_va) for f in driver.pdata_funcs]
    for begin, end in func_ranges:
        leaders.add(begin)
        code = driver.read_bytes(begin, end - begin)
        for ins in md.disasm(code, begin):
            insns[ins.address] = ins

    # Discover all branch/call targets & fallthrough leaders
    for va in sorted(insns):
        ins = insns[va]
        if ins.mnemonic in ALL_BRANCHES:
            _cond, tgt = _mips_branch_cond(ins)
            if tgt is not None and tgt in insns:
                leaders.add(tgt)
            fall = va + 8  # past branch + delay slot
            if fall in insns:
                leaders.add(fall)

    for rt in driver.reloc_targets:
        if rt in insns:
            leaders.add(rt)

    sorted_leaders = sorted(v for v in leaders if v in insns)
    leader_set = set(sorted_leaders)

    out: List[str] = []
    out.append(f"/* JANUS-AOT Lifted MIPS R4000 Driver: {driver.name} */")
    out.append(f"/* Format: {driver.fmt} | Arch: {driver.arch} | Input SHA-256: {driver.sha256} */")
    out.append(f"/* ImageBase: 0x{driver.image_base:08x} | EntryVA: 0x{driver.entry_va:08x} | Blocks: {len(sorted_leaders)} | Insns: {len(insns)} */")
    out.append("")
    out.append(RUNTIME_HEADER)
    out.append("")

    out.append(f"#define {pfx.upper()}_IMAGE_BASE  0x{driver.image_base:08x}u")
    out.append(f"#define {pfx.upper()}_IMAGE_SIZE  0x{len(driver.image):08x}u")
    out.append(f"#define {pfx.upper()}_ENTRY_VA    0x{driver.entry_va:08x}u")
    out.append(f"#define {pfx.upper()}_IMPORT_COUNT {len(driver.imports)}u")
    out.append(f"#define {pfx.upper()}_BLOCK_COUNT  {len(sorted_leaders)}u")
    out.append("")

    if driver.imports:
        out.append(f"static const char *const {pfx}_import_names[{len(driver.imports)}] = {{")
        for ie in driver.imports:
            out.append(f'    /* {ie.index:3d} @ 0x{ie.iat_va:08x} */ "{ie.full_name}",')
        out.append("};")
        out.append("")

    if embed_image:
        out.append(f"static const uint8_t {pfx}_image_bytes[{len(driver.image)}] = {{")
        for i in range(0, len(driver.image), 16):
            chunk = driver.image[i : i + 16]
            out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        out.append("};")
        out.append("")

    out.append("static void janus_mips_dispatch(janus_mips_cpu_t *c);")
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void M_{l_va:08x}(janus_mips_cpu_t *c);")
    out.append("")

    unsupported: List[str] = []
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void M_{l_va:08x}(janus_mips_cpu_t *c) {{")
        out.append("    c->block_count++;")
        va = l_va
        terminated = False
        while va in insns:
            if va != l_va and va in leader_set:
                break
            ins = insns[va]
            hex_b = " ".join(f"{b:02x}" for b in ins.bytes)
            out.append(f"    /* {va:08x}: {hex_b} | {ins.mnemonic} {ins.op_str} */")
            if ins.mnemonic in ALL_BRANCHES:
                ds_va = va + 4
                ds = insns.get(ds_va)
                if ds is not None:
                    ds_hex = " ".join(f"{b:02x}" for b in ds.bytes)
                    ds_comment = f"/* delay {ds_va:08x}: {ds_hex} | {ds.mnemonic} {ds.op_str} */"
                    try:
                        ds_stmt = _emit_mips_nonbranch(ds)
                    except UnsupportedInstructionError as exc:
                        if strict:
                            raise
                        unsupported.append(str(exc))
                        ds_stmt = f"c->halted = -1; c->pc = 0x{ds_va:08x}u; return;"
                else:
                    ds_comment = ""
                    ds_stmt = "/* missing delay slot */"
                cond, tgt = _mips_branch_cond(ins)
                fall = va + 8
                f_stmt = f"JANUS_MUSTTAIL return M_{fall:08x}(c);" if fall in leader_set else f"c->pc = 0x{fall:08x}u; JANUS_MUSTTAIL return janus_mips_dispatch(c);"

                if ins.mnemonic in ("jr", "jalr"):
                    ops = ins.operands
                    if ins.mnemonic == "jalr":
                        if len(ops) == 1:
                            rs, rd = ops[0].reg, M.MIPS_REG_RA
                        else:
                            rd, rs = ops[0].reg, ops[1].reg
                        out.append(f"    {{ uint32_t _tgt = (uint32_t){_mr(rs)}; {_mw(rd, _sext32(f'0x{fall:08x}u'))}")
                    else:
                        out.append(f"    {{ uint32_t _tgt = (uint32_t){_mr(ops[0].reg)};")
                    out.append(f"      {ds_comment} {ds_stmt}")
                    out.append("      c->pc = _tgt; JANUS_MUSTTAIL return janus_mips_dispatch(c); }")
                elif ins.mnemonic == "jal":
                    t_stmt = f"JANUS_MUSTTAIL return M_{tgt:08x}(c);" if tgt in leader_set else f"c->pc = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_mips_dispatch(c);"
                    out.append(f"    c->gpr[31] = {_sext32(f'0x{fall:08x}u')};")
                    out.append(f"    {ds_comment} {ds_stmt}")
                    out.append(f"    {t_stmt}")
                elif cond is None:  # unconditional b / j
                    t_stmt = f"JANUS_MUSTTAIL return M_{tgt:08x}(c);" if tgt in leader_set else f"c->pc = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_mips_dispatch(c);"
                    out.append(f"    {ds_comment} {ds_stmt}")
                    out.append(f"    {t_stmt}")
                elif ins.mnemonic in BRANCH_LIKELY:
                    t_stmt = f"JANUS_MUSTTAIL return M_{tgt:08x}(c);" if tgt in leader_set else f"c->pc = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_mips_dispatch(c);"
                    out.append(f"    if ({cond}) {{")
                    out.append(f"        {ds_comment} {ds_stmt}")
                    out.append(f"        {t_stmt}")
                    out.append(f"    }}")
                    out.append(f"    {f_stmt}")
                else:
                    t_stmt = f"JANUS_MUSTTAIL return M_{tgt:08x}(c);" if tgt in leader_set else f"c->pc = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_mips_dispatch(c);"
                    out.append(f"    {{ int _tk = ({cond}) ? 1 : 0;")
                    out.append(f"      {ds_comment} {ds_stmt}")
                    out.append(f"      if (_tk) {{ {t_stmt} }}")
                    out.append(f"      {f_stmt} }}")
                terminated = True
                break
            else:
                try:
                    stmt = _emit_mips_nonbranch(ins)
                    out.append(f"    {stmt}")
                except UnsupportedInstructionError as exc:
                    if strict:
                        raise
                    unsupported.append(str(exc))
                    out.append(f"    c->halted = -1; c->pc = 0x{va:08x}u; return;")
                    terminated = True
                    break
            va += 4

        if not terminated:
            if va in leader_set:
                out.append(f"    JANUS_MUSTTAIL return M_{va:08x}(c);")
            else:
                out.append(f"    c->pc = 0x{va:08x}u; JANUS_MUSTTAIL return janus_mips_dispatch(c);")
        out.append("}")
        out.append("")

    # Dispatch table
    out.append("typedef void (*janus_mips_blk_fn)(janus_mips_cpu_t *c);")
    out.append("typedef struct { uint32_t va; janus_mips_blk_fn fn; } janus_mips_map_entry_t;")
    out.append(f"static const janus_mips_map_entry_t {pfx}_block_map[{max(1, len(sorted_leaders))}] = {{")
    for l_va in sorted_leaders:
        out.append(f"    {{ 0x{l_va:08x}u, M_{l_va:08x} }},")
    if not sorted_leaders:
        out.append("    { 0u, (janus_mips_blk_fn)0 },")
    out.append("};")
    out.append("")
    out.append("static void janus_mips_dispatch(janus_mips_cpu_t *c) {")
    out.append("    uint32_t target = c->pc;")
    out.append("    if (target == JANUS_RET_SENTINEL) { return; }")
    out.append("    if ((target & JANUS_IMPORT_MASK) == JANUS_IMPORT_BASE) {")
    out.append("        if (c->on_import) c->on_import(c, target & 0x00FFFFFFu);")
    out.append("        c->pc = (uint32_t)c->gpr[31];")
    out.append("        JANUS_MUSTTAIL return janus_mips_dispatch(c);")
    out.append("    }")
    out.append(f"    size_t lo = 0, hi = {len(sorted_leaders)}u;")
    out.append("    while (lo < hi) {")
    out.append("        size_t mid = lo + ((hi - lo) >> 1);")
    out.append(f"        uint32_t v = {pfx}_block_map[mid].va;")
    out.append(f"        if (v == target) {{ JANUS_MUSTTAIL return {pfx}_block_map[mid].fn(c); }}")
    out.append("        if (v < target) lo = mid + 1; else hi = mid;")
    out.append("    }")
    out.append("    if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    out.append("    c->halted = -2;")
    out.append("}")
    out.append("")
    out.append(f"static void {pfx}_call(janus_mips_cpu_t *c, uint32_t fn_va) {{")
    out.append("    c->gpr[31] = (uint64_t)(int64_t)(int32_t)JANUS_RET_SENTINEL;")
    out.append("    c->pc = fn_va;")
    out.append("    janus_mips_dispatch(c);")
    out.append("}")
    out.append("")

    return LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=driver.name,
        input_sha256=driver.sha256,
        arch=driver.arch,
        entry_va=driver.entry_va,
        block_count=len(sorted_leaders),
        insn_count=len(insns),
        discovered_vas=sorted_leaders,
        import_names=[ie.full_name for ie in driver.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
