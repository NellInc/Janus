"""Clean-room Windows ARM64 (AArch64 PE32+) Basic-Block-to-C Lifter for JANUS-AOT.

Lifts 64-bit Windows ARM64 kernel drivers (PE32+, Machine=0xAA64, arch="arm64")
into readable, deterministic, freestanding portable C with:
  - Exact 32-bit AArch64 architectural instruction decoding paired with Capstone
    disassembly comments (`/* <va:016x>: <8-hex> | <disasm> */`)
  - Fixed-point recursive descent CFG discovery seeded from entry_va, exports,
    .pdata function entries, executable .reloc targets, ADRP+ADD / ADR code
    pointers, switch jump-table resolution, and caller-supplied extra_roots
  - One JANUS_NOINLINE C function per basic block with JANUS_MUSTTAIL tail calls
    to direct target blocks and the fail-closed central dispatcher
  - Full AArch64 integer ALU (32/64-bit, flags, SP vs XZR distinction), bitfields
    (SBFM/BFM/UBFM via exact ARMv8 DecodeBitMasks), shifts, multiply/divide,
    conditional select/compare, bit manipulation, all memory addressing modes
    (unsigned, unscaled, pre/post-index, register-offset, literal, pair,
    exclusive/acquire-release, LSE atomics), branches, system/barriers/hints,
    and compiler-emitted SIMD/FP operations
  - Fail-closed strict lifting (`strict=True`) and fail-closed runtime dispatch

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

try:
    import capstone
except ImportError:  # pragma: no cover - pure-Python / Pyodide browser mode
    capstone = None  # type: ignore[assignment]

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _u64(val: int) -> str:
    return f"0x{val & 0xFFFFFFFFFFFFFFFF:x}ull"


def _u32(val: int) -> str:
    return f"0x{val & 0xFFFFFFFF:x}u"


def _decode_bitmasks(
    sf: int, n_bit: int, imms: int, immr: int, immediate: bool
) -> Optional[Tuple[int, int]]:
    """Exact ARMv8-A DecodeBitMasks(N, imms, immr, immediate) -> (wmask, tmask)."""
    m_bits = 64 if sf else 32
    if sf == 0 and n_bit != 0:
        return None
    combined = (n_bit << 6) | ((~imms) & 0x3F)
    if combined == 0:
        return None
    length = combined.bit_length() - 1
    if length < 1:
        return None
    levels = (1 << length) - 1
    if immediate and (imms & levels) == levels:
        return None
    s_val = imms & levels
    r_val = immr & levels
    diff = (s_val - r_val) & 0x3F
    esize = 1 << length
    d_val = diff & levels
    welem = (1 << (s_val + 1)) - 1
    telem = (1 << (d_val + 1)) - 1
    e_mask = (1 << esize) - 1
    r_mod = r_val % esize
    if r_mod:
        welem_rot = ((welem >> r_mod) | ((welem << (esize - r_mod)) & e_mask)) & e_mask
    else:
        welem_rot = welem & e_mask
    wmask = 0
    tmask = 0
    for pos in range(0, m_bits, esize):
        wmask |= welem_rot << pos
        tmask |= telem << pos
    mask_m = (1 << m_bits) - 1
    return wmask & mask_m, tmask & mask_m


def _vfp_expand_imm32(imm8: int) -> int:
    sign = (imm8 >> 7) & 1
    b6 = (imm8 >> 6) & 1
    exp = ((b6 ^ 1) << 7) | (0x7C if b6 else 0x00) | ((imm8 >> 4) & 0x3)
    frac = (imm8 & 0xF) << 19
    return (sign << 31) | (exp << 23) | frac


def _vfp_expand_imm64(imm8: int) -> int:
    sign = (imm8 >> 7) & 1
    b6 = (imm8 >> 6) & 1
    exp = ((b6 ^ 1) << 10) | (0x3FC if b6 else 0x000) | ((imm8 >> 4) & 0x3)
    frac = (imm8 & 0xF) << 48
    return (sign << 63) | (exp << 52) | frac


def _advsimd_expand_imm(op: int, cmode: int, imm8: int) -> Tuple[str, int]:
    """Return (kind, val64) where kind in {'movi','mvni','orr','bic'}."""
    hi3 = (cmode >> 1) & 0x7
    if hi3 in (0, 1, 2, 3):
        shift = hi3 * 8
        w32 = (imm8 << shift) & 0xFFFFFFFF
        val64 = w32 | (w32 << 32)
        if cmode & 1:
            return ("bic" if op else "orr"), val64
        return ("mvni" if op else "movi"), val64
    if hi3 in (4, 5):
        shift = (hi3 - 4) * 8
        h16 = (imm8 << shift) & 0xFFFF
        val64 = h16 | (h16 << 16) | (h16 << 32) | (h16 << 48)
        if cmode & 1:
            return ("bic" if op else "orr"), val64
        return ("mvni" if op else "movi"), val64
    if hi3 == 6:
        if (cmode & 1) == 0:
            w32 = ((imm8 << 8) | 0xFF) & 0xFFFFFFFF
        else:
            w32 = ((imm8 << 16) | 0xFFFF) & 0xFFFFFFFF
        val64 = w32 | (w32 << 32)
        return ("mvni" if op else "movi"), val64
    # hi3 == 7
    if cmode == 0xE:
        if op == 0:
            val64 = 0
            for i in range(8):
                val64 |= imm8 << (i * 8)
            return "movi", val64
        val64 = 0
        for i in range(8):
            if (imm8 >> i) & 1:
                val64 |= 0xFF << (i * 8)
        return "movi", val64
    # cmode == 0xF -> FMOV vector immediate
    if op == 0:
        w32 = _vfp_expand_imm32(imm8)
        return "movi", w32 | (w32 << 32)
    return "movi", _vfp_expand_imm64(imm8)


def _r64(reg: int, sp_ok: bool = False) -> str:
    if reg == 31:
        return "c->sp" if sp_ok else "0ull"
    return f"a64_r(c, {reg})"


def _r32(reg: int, sp_ok: bool = False) -> str:
    if reg == 31:
        return "(uint32_t)c->sp" if sp_ok else "0u"
    return f"a64_r32(c, {reg})"


def _w64(reg: int, expr: str, sp_ok: bool = False) -> str:
    if reg == 31:
        return f"c->sp = {expr};" if sp_ok else f"(void)({expr});"
    return f"a64_w(c, {reg}, {expr});"


def _w32(reg: int, expr: str, sp_ok: bool = False) -> str:
    if reg == 31:
        return f"c->sp = (uint64_t)(uint32_t)({expr});" if sp_ok else f"(void)({expr});"
    return f"a64_w32(c, {reg}, {expr});"


def _apply_shift(expr: str, sf: int, shift_type: int, amount: int) -> str:
    if amount == 0:
        return expr
    if sf:
        if shift_type == 0:
            return f"((uint64_t)({expr}) << {amount}u)"
        if shift_type == 1:
            return f"((uint64_t)({expr}) >> {amount}u)"
        if shift_type == 2:
            return f"a64_asr64({expr}, {amount}u)"
        return f"a64_ror64({expr}, {amount}u)"
    if shift_type == 0:
        return f"((uint32_t)({expr}) << {amount}u)"
    if shift_type == 1:
        return f"((uint32_t)({expr}) >> {amount}u)"
    if shift_type == 2:
        return f"a64_asr32({expr}, {amount}u)"
    return f"a64_ror32({expr}, {amount}u)"


def _apply_extend(reg: int, option: int, shift: int, sf: int) -> str:
    """Extend Rm according to AArch64 3-bit option and shift (0..4)."""
    if option == 0:  # UXTB
        ext = f"(uint64_t)(uint8_t){_r32(reg)}"
    elif option == 1:  # UXTH
        ext = f"(uint64_t)(uint16_t){_r32(reg)}"
    elif option == 2:  # UXTW
        ext = f"(uint64_t){_r32(reg)}"
    elif option == 3:  # UXTX / LSL
        ext = _r64(reg)
    elif option == 4:  # SXTB
        ext = f"(uint64_t)(int64_t)(int8_t)(uint8_t){_r32(reg)}"
    elif option == 5:  # SXTH
        ext = f"(uint64_t)(int64_t)(int16_t)(uint16_t){_r32(reg)}"
    elif option == 6:  # SXTW
        ext = f"(uint64_t)(int64_t)(int32_t){_r32(reg)}"
    else:  # 7: SXTX
        ext = _r64(reg)
    if shift:
        ext = f"({ext} << {shift}u)"
    if sf == 0:
        return f"(uint32_t)({ext})"
    return ext


def _bname(pfx: str, va: int) -> str:
    return f"{pfx}_bb_{va:016x}"


def _jump_direct(pfx: str, tgt: int, leaders: Set[int], dispatch_fn: str) -> str:
    if tgt in leaders:
        return f"JANUS_MUSTTAIL return {_bname(pfx, tgt)}(c);"
    return f"c->pc = 0x{tgt:016x}ull; JANUS_MUSTTAIL return {dispatch_fn}(c);"


@dataclass
class DecodedArm64:
    va: int
    word: int
    disasm: str
    is_term: bool = False
    is_call: bool = False
    has_fallthrough: bool = True
    branch_target: Optional[int] = None
    # CFG metadata for ADRP+ADD / ADR code pointer & jump-table discovery
    adr_rd: Optional[int] = None
    adr_val: Optional[int] = None
    adrp_rd: Optional[int] = None
    adrp_page: Optional[int] = None
    add_imm_info: Optional[Tuple[int, int, int]] = None  # (rd, rn, imm)
    cmp_imm_bound: Optional[int] = None  # from CMP Wn/Xn, #imm -> imm + 1
    ldr_tbl_info: Optional[Tuple[int, int, int, bool]] = None  # (rt, base_rn, elem_bytes, is_signed)
    add_jt_info: Optional[Tuple[int, int, int, int, bool]] = None  # (rd, base_rn, off_rm, shift, force_signed)
    br_rn: Optional[int] = None
    mem_base_rn: Optional[int] = None


def _disasm_word(md: Any, raw4: bytes, va: int, word: int) -> str:
    if md is not None:
        for _addr, _size, mnem, op_str in md.disasm_lite(raw4, va, count=1):
            return f"{mnem} {op_str}".strip()
    return f".inst 0x{word:08x}"


def _classify_cfg(va: int, word: int, disasm: str) -> DecodedArm64:
    """Fast architectural CFG classifier for AArch64 32-bit instruction words."""
    d = DecodedArm64(va=va, word=word, disasm=disasm)

    # Unconditional branch (imm): B / BL
    top6 = (word >> 26) & 0x3F
    if top6 == 0b000101:  # B
        imm26 = _sext(word & 0x3FFFFFF, 26) << 2
        d.is_term = True
        d.has_fallthrough = False
        d.branch_target = (va + imm26) & 0xFFFFFFFFFFFFFFFF
        return d
    if top6 == 0b100101:  # BL
        imm26 = _sext(word & 0x3FFFFFF, 26) << 2
        d.is_term = True
        d.is_call = True
        d.has_fallthrough = True
        d.branch_target = (va + imm26) & 0xFFFFFFFFFFFFFFFF
        return d

    # Conditional branch (imm): B.<cc>
    if (word & 0xFF000010) == 0x54000000:
        imm19 = _sext((word >> 5) & 0x7FFFF, 19) << 2
        d.is_term = True
        d.has_fallthrough = True
        d.branch_target = (va + imm19) & 0xFFFFFFFFFFFFFFFF
        return d

    # CBZ / CBNZ
    if (word & 0x7E000000) == 0x34000000:
        imm19 = _sext((word >> 5) & 0x7FFFF, 19) << 2
        d.is_term = True
        d.has_fallthrough = True
        d.branch_target = (va + imm19) & 0xFFFFFFFFFFFFFFFF
        return d

    # TBZ / TBNZ
    if (word & 0x7E000000) == 0x36000000:
        imm14 = _sext((word >> 5) & 0x3FFF, 14) << 2
        d.is_term = True
        d.has_fallthrough = True
        d.branch_target = (va + imm14) & 0xFFFFFFFFFFFFFFFF
        return d

    # Unconditional branch (register): BR / BLR / RET (+ PAC variants)
    if (word & 0xFE000000) == 0xD6000000:
        opc = (word >> 21) & 0xF
        rn = (word >> 5) & 0x1F
        if opc in (0, 8):  # BR / BRAA / BRAB
            d.is_term = True
            d.has_fallthrough = False
            d.br_rn = rn
            return d
        if opc in (1, 9):  # BLR / BLRAA / BLRAB
            d.is_term = True
            d.is_call = True
            d.has_fallthrough = True
            return d
        if opc in (2, 4, 5):  # RET / ERET / DRPS
            d.is_term = True
            d.has_fallthrough = False
            return d

    # Exception generation: BRK / HLT
    if (word & 0xFF000000) == 0xD4000000:
        opc = (word >> 21) & 0x7
        ll = word & 0x3
        if opc in (1, 2) and ll == 0:
            d.is_term = True
            d.has_fallthrough = False
            return d

    # ADR / ADRP
    if (word & 0x1F000000) == 0x10000000:
        op = (word >> 31) & 1
        immlo = (word >> 29) & 0x3
        immhi = (word >> 5) & 0x7FFFF
        imm21 = _sext((immhi << 2) | immlo, 21)
        rd = word & 0x1F
        if rd != 31:
            if op == 0:
                d.adr_rd = rd
                d.adr_val = (va + imm21) & 0xFFFFFFFFFFFFFFFF
            else:
                d.adrp_rd = rd
                d.adrp_page = ((va & ~0xFFF) + (imm21 << 12)) & 0xFFFFFFFFFFFFFFFF
        return d

    # ADD/SUB (immediate) — track ADRP+ADD and CMP imm bounds
    if (word & 0x1F800000) == 0x11000000:
        op = (word >> 30) & 1
        s_bit = (word >> 29) & 1
        sh = (word >> 22) & 1
        imm12 = ((word >> 10) & 0xFFF) << (12 if sh else 0)
        rn = (word >> 5) & 0x1F
        rd = word & 0x1F
        if op == 0 and s_bit == 0 and rd != 31 and rn != 31:
            d.add_imm_info = (rd, rn, imm12)
        elif op == 1 and s_bit == 1 and rd == 31:
            # CMP Wn/Xn, #imm12
            if imm12 < 4096:
                d.cmp_imm_bound = imm12 + 1
        return d

    # Load/store register (track memory base & switch-table index loads)
    if (word & 0x3A000000) == 0x38000000:
        size = (word >> 30) & 0x3
        v_bit = (word >> 26) & 1
        opc = (word >> 22) & 0x3
        rn = (word >> 5) & 0x1F
        rt = word & 0x1F
        d.mem_base_rn = rn
        if v_bit == 0 and ((word >> 24) & 1) == 0 and ((word >> 21) & 1) == 1 and ((word >> 10) & 0x3) == 2:
            # Register-offset load: LDRB/LDRH/LDR/LDRSB/LDRSH/LDRSW
            if opc in (1, 2, 3) and not (size == 3 and opc == 2):
                elem_bytes = 1 << size
                is_signed = opc in (2, 3)
                d.ldr_tbl_info = (rt, rn, elem_bytes, is_signed)
        return d

    # ADD (shifted register / extended register) — track jump-table target computation
    if (word & 0x7F200000) == 0x0B000000:
        # 64-bit ADD (shifted reg): sf=1, op=0, S=0
        if (word >> 31) == 1 and ((word >> 29) & 0x3) == 0 and ((word >> 22) & 0x3) == 0:
            rm = (word >> 16) & 0x1F
            imm6 = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            d.add_jt_info = (rd, rn, rm, imm6, False)
        return d
    if (word & 0xFF200000) == 0x8B200000:
        # 64-bit ADD (extended reg): sf=1, op=0, S=0
        # option[15:13]: 4=SXTB, 5=SXTH, 6=SXTW, 7=SXTX (signed extension of table delta)
        rm = (word >> 16) & 0x1F
        option = (word >> 13) & 0x7
        imm3 = (word >> 10) & 0x7
        rn = (word >> 5) & 0x1F
        rd = word & 0x1F
        d.add_jt_info = (rd, rn, rm, imm3, option >= 4)
        return d

    return d


def _emit_arm64_insn(
    ins: DecodedArm64,
    pfx: str,
    leaders: Set[int],
    dispatch_fn: str,
) -> Tuple[List[str], bool]:
    """Emit C statements for a single AArch64 instruction. Returns (lines, terminated)."""
    va = ins.va
    word = ins.word
    comment = f"    /* {va:016x}: {word:08x} | {ins.disasm} */"

    def ok(stmts: List[str], term: bool = False) -> Tuple[List[str], bool]:
        return [comment] + [f"    {s}" for s in stmts], term

    def unsupported(detail: str) -> Tuple[List[str], bool]:
        raise UnsupportedInstructionError(
            f"Unsupported ARM64 instruction at 0x{va:016x} (0x{word:08x} '{ins.disasm}'): {detail}"
        )

    # =========================================================================
    # 1. Branches, Exception Generation, System Instructions
    # =========================================================================
    top6 = (word >> 26) & 0x3F
    if top6 == 0b000101:  # B label
        imm26 = _sext(word & 0x3FFFFFF, 26) << 2
        tgt = (va + imm26) & 0xFFFFFFFFFFFFFFFF
        return ok([_jump_direct(pfx, tgt, leaders, dispatch_fn)], term=True)

    if top6 == 0b100101:  # BL label
        imm26 = _sext(word & 0x3FFFFFF, 26) << 2
        tgt = (va + imm26) & 0xFFFFFFFFFFFFFFFF
        ret_va = (va + 4) & 0xFFFFFFFFFFFFFFFF
        return ok(
            [f"c->x[30] = {_u64(ret_va)};", _jump_direct(pfx, tgt, leaders, dispatch_fn)],
            term=True,
        )

    if (word & 0xFF000010) == 0x54000000:  # B.<cond>
        imm19 = _sext((word >> 5) & 0x7FFFF, 19) << 2
        cond = word & 0xF
        tgt = (va + imm19) & 0xFFFFFFFFFFFFFFFF
        fall = (va + 4) & 0xFFFFFFFFFFFFFFFF
        return ok(
            [
                f"if (a64_cond(c, {cond})) {{ {_jump_direct(pfx, tgt, leaders, dispatch_fn)} }}",
                _jump_direct(pfx, fall, leaders, dispatch_fn),
            ],
            term=True,
        )

    if (word & 0x7E000000) == 0x34000000:  # CBZ / CBNZ
        sf = (word >> 31) & 1
        op = (word >> 24) & 1
        imm19 = _sext((word >> 5) & 0x7FFFF, 19) << 2
        rt = word & 0x1F
        tgt = (va + imm19) & 0xFFFFFFFFFFFFFFFF
        fall = (va + 4) & 0xFFFFFFFFFFFFFFFF
        val = _r64(rt) if sf else _r32(rt)
        cmp_op = "!=" if op else "=="
        zero = "0ull" if sf else "0u"
        return ok(
            [
                f"if ({val} {cmp_op} {zero}) {{ {_jump_direct(pfx, tgt, leaders, dispatch_fn)} }}",
                _jump_direct(pfx, fall, leaders, dispatch_fn),
            ],
            term=True,
        )

    if (word & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
        b5 = (word >> 31) & 1
        op = (word >> 24) & 1
        b40 = (word >> 19) & 0x1F
        imm14 = _sext((word >> 5) & 0x3FFF, 14) << 2
        rt = word & 0x1F
        bit = (b5 << 5) | b40
        tgt = (va + imm14) & 0xFFFFFFFFFFFFFFFF
        fall = (va + 4) & 0xFFFFFFFFFFFFFFFF
        cmp_op = "!=" if op else "=="
        return ok(
            [
                f"if (((({_r64(rt)}) >> {bit}u) & 1ull) {cmp_op} 0ull) {{ {_jump_direct(pfx, tgt, leaders, dispatch_fn)} }}",
                _jump_direct(pfx, fall, leaders, dispatch_fn),
            ],
            term=True,
        )

    if (word & 0xFE000000) == 0xD6000000:  # BR / BLR / RET (+ PAC)
        opc = (word >> 21) & 0xF
        op2 = (word >> 16) & 0x1F
        op3 = (word >> 10) & 0x3F
        rn = (word >> 5) & 0x1F
        op4 = word & 0x1F
        if opc == 0 and op2 == 0x1F and op3 == 0 and op4 == 0:  # BR Xn
            return ok(
                [f"c->pc = {_r64(rn)}; JANUS_MUSTTAIL return {dispatch_fn}(c);"],
                term=True,
            )
        if opc == 1 and op2 == 0x1F and op3 == 0 and op4 == 0:  # BLR Xn
            ret_va = (va + 4) & 0xFFFFFFFFFFFFFFFF
            return ok(
                [
                    f"{{ uint64_t _tgt = {_r64(rn)}; c->x[30] = {_u64(ret_va)}; c->pc = _tgt; JANUS_MUSTTAIL return {dispatch_fn}(c); }}"
                ],
                term=True,
            )
        if opc == 2 and op2 == 0x1F and op3 == 0 and op4 == 0:  # RET {Xn}
            return ok(
                [f"c->pc = {_r64(rn)}; JANUS_MUSTTAIL return {dispatch_fn}(c);"],
                term=True,
            )
        if opc == 2 and op2 == 0x1F and op3 in (2, 3) and rn == 31 and op4 == 31:  # RETAA/RETAB
            return ok(
                [f"c->pc = c->x[30]; JANUS_MUSTTAIL return {dispatch_fn}(c);"],
                term=True,
            )
        if opc in (8, 9) and op2 == 0x1F and op3 in (2, 3):  # BRAA/BRAB/BLRAA/BLRAB
            if opc == 9:
                ret_va = (va + 4) & 0xFFFFFFFFFFFFFFFF
                return ok(
                    [
                        f"{{ uint64_t _tgt = {_r64(rn)}; c->x[30] = {_u64(ret_va)}; c->pc = _tgt; JANUS_MUSTTAIL return {dispatch_fn}(c); }}"
                    ],
                    term=True,
                )
            return ok(
                [f"c->pc = {_r64(rn)}; JANUS_MUSTTAIL return {dispatch_fn}(c);"],
                term=True,
            )
        return unsupported("unconditional branch register variant")

    if (word & 0xFF000000) == 0xD4000000:  # Exception generation: BRK / HLT / SVC
        opc = (word >> 21) & 0x7
        ll = word & 0x3
        if opc == 0 and ll == 1:  # SVC #imm16 (Linux/POSIX syscall)
            next_va = (va + 4) & 0xFFFFFFFFFFFFFFFF
            return ok(
                [
                    f"c->pc = {_u64(next_va)};",
                    'if (c->on_import) { c->on_import(c, 0xFFFF0000u, "__janus_syscall"); if (c->halted) return; }',
                    f"else {{ if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = {_u64(va)}; }} c->pc = {_u64(va)}; c->halted = 1; return; }}",
                ],
                term=False,
            )
        if opc in (1, 2) and ll == 0:  # BRK / HLT
            return ok(
                [
                    f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = {_u64(va)}; }}",
                    f"c->pc = {_u64(va)}; c->halted = 1; return;",
                ],
                term=True,
            )
        return unsupported("exception generation instruction")

    if (word & 0xFFC00000) == 0xD5000000:  # System / Hints / Barriers / MRS / MSR
        l_bit = (word >> 21) & 1
        op0 = (word >> 19) & 0x3
        op1 = (word >> 16) & 0x7
        crn = (word >> 12) & 0xF
        crm = (word >> 8) & 0xF
        op2 = (word >> 5) & 0x7
        rt = word & 0x1F
        # Hints (NOP, YIELD, WFE, WFI, SEV, SEVL, BTI, PAC hints, CSDB)
        if l_bit == 0 and op0 == 0 and op1 == 3 and crn == 2 and rt == 31:
            return ok([])
        # Barriers (CLREX, DSB, DMB, ISB, SB)
        if l_bit == 0 and op0 == 0 and op1 == 3 and crn == 3 and rt == 31:
            if op2 == 2:
                return ok(["c->reservation = 0;"])
            if op2 in (4, 5, 6, 7):
                return ok(["__atomic_thread_fence(__ATOMIC_SEQ_CST);"])
            return unsupported("reserved barrier")
        # MSR (immediate) to PSTATE
        if l_bit == 0 and op0 == 0 and crn == 4 and rt == 31:
            return unsupported("PSTATE write")
        # SYS (e.g. DC ZVA)
        if l_bit == 0 and op0 == 1:
            if op1 == 3 and crn == 7 and crm == 4 and op2 == 1:  # DC ZVA
                return ok(
                    [
                        f"{{ uint64_t _za = {_r64(rt)} & ~63ull; for (uint64_t _zi = 0; _zi < 64ull; _zi += 8ull) janus_arm64_mem_w64(c->bus, _za + _zi, 0ull); }}"
                    ]
                )
            return ok([])
        # MRS
        if l_bit == 1 and op0 in (2, 3):
            sysreg = (op0, op1, crn, crm, op2)
            if sysreg == (3, 3, 4, 2, 0):  # NZCV
                return ok([_w64(rt, "(uint64_t)c->nzcv")])
            if sysreg == (3, 3, 4, 4, 0):  # FPCR
                return ok([_w64(rt, "(uint64_t)c->fpcr")])
            if sysreg == (3, 3, 4, 4, 1):  # FPSR
                return ok([_w64(rt, "(uint64_t)c->fpsr")])
            if sysreg in ((3, 3, 13, 0, 2), (3, 3, 13, 0, 3), (3, 0, 13, 0, 4)):  # TPIDR_EL0 / TPIDRRO_EL0 / TPIDR_EL1
                return ok([_w64(rt, "c->tpidr")])
            if sysreg == (3, 3, 0, 0, 7):  # DCZID_EL0 (DZP=1)
                return ok([_w64(rt, "0x10ull")])
            return unsupported("unmodelled system register read")
        # MSR (register)
        if l_bit == 0 and op0 in (2, 3):
            sysreg = (op0, op1, crn, crm, op2)
            if sysreg == (3, 3, 4, 2, 0):  # NZCV
                return ok([f"c->nzcv = (uint32_t)({_r64(rt)} & 0xF0000000ull);"])
            if sysreg == (3, 3, 4, 4, 0):  # FPCR
                return ok([f"c->fpcr = (uint32_t){_r64(rt)};"])
            if sysreg == (3, 3, 4, 4, 1):  # FPSR
                return ok([f"c->fpsr = (uint32_t){_r64(rt)};"])
            if sysreg in ((3, 3, 13, 0, 2), (3, 3, 13, 0, 3), (3, 0, 13, 0, 4)):  # TPIDR_*
                return ok([f"c->tpidr = {_r64(rt)};"])
            return unsupported("unmodelled system register write")
        return unsupported("system instruction")

    # =========================================================================
    # 2. Data Processing -- Immediate
    # =========================================================================
    if ((word >> 26) & 0x7) == 0b100:
        op1 = (word >> 23) & 0x7
        # ADR / ADRP
        if op1 in (0, 1):
            op = (word >> 31) & 1
            immlo = (word >> 29) & 0x3
            immhi = (word >> 5) & 0x7FFFF
            imm21 = _sext((immhi << 2) | immlo, 21)
            rd = word & 0x1F
            if op == 0:
                res = (va + imm21) & 0xFFFFFFFFFFFFFFFF
            else:
                res = ((va & ~0xFFF) + (imm21 << 12)) & 0xFFFFFFFFFFFFFFFF
            return ok([_w64(rd, _u64(res))])

        # ADD / ADDS / SUB / SUBS (immediate)
        if op1 == 2:
            sf = (word >> 31) & 1
            op = (word >> 30) & 1
            s_bit = (word >> 29) & 1
            sh = (word >> 22) & 1
            imm12 = ((word >> 10) & 0xFFF) << (12 if sh else 0)
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            sp_dst = (s_bit == 0)
            if sf:
                lhs = _r64(rn, sp_ok=True)
                rhs = _u64(imm12)
                if s_bit:
                    fn = f"a64_sub64_flags(c, {lhs}, {rhs})" if op else f"a64_add64_flags(c, {lhs}, {rhs}, 0u)"
                else:
                    fn = f"({lhs} - {rhs})" if op else f"({lhs} + {rhs})"
                return ok([_w64(rd, fn, sp_ok=sp_dst)])
            lhs = _r32(rn, sp_ok=True)
            rhs = _u32(imm12)
            if s_bit:
                fn = f"a64_sub32_flags(c, {lhs}, {rhs})" if op else f"a64_add32_flags(c, {lhs}, {rhs}, 0u)"
            else:
                fn = f"(uint32_t)({lhs} - {rhs})" if op else f"(uint32_t)({lhs} + {rhs})"
            return ok([_w32(rd, fn, sp_ok=sp_dst)])

        # Logical (immediate): AND / ORR / EOR / ANDS (TST)
        if op1 == 4:
            sf = (word >> 31) & 1
            opc = (word >> 29) & 0x3
            n_bit = (word >> 22) & 1
            immr = (word >> 16) & 0x3F
            imms = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            bm = _decode_bitmasks(sf, n_bit, imms, immr, immediate=True)
            if bm is None:
                return unsupported("invalid logical immediate bitmask")
            imm_val = bm[0]
            sp_dst = (opc != 3)
            op_sym = ("&", "|", "^", "&")[opc]
            if sf:
                expr = f"({_r64(rn)} {op_sym} {_u64(imm_val)})"
                if opc == 3:
                    expr = f"a64_logic64_flags(c, {expr})"
                return ok([_w64(rd, expr, sp_ok=sp_dst)])
            expr = f"({_r32(rn)} {op_sym} {_u32(imm_val)})"
            if opc == 3:
                expr = f"a64_logic32_flags(c, {expr})"
            return ok([_w32(rd, expr, sp_ok=sp_dst)])

        # Move Wide (immediate): MOVN / MOVZ / MOVK
        if op1 == 5:
            sf = (word >> 31) & 1
            opc = (word >> 29) & 0x3
            hw = (word >> 21) & 0x3
            imm16 = (word >> 5) & 0xFFFF
            rd = word & 0x1F
            if sf == 0 and hw >= 2:
                return unsupported("32-bit move wide with hw >= 2")
            pos = hw * 16
            if opc == 0:  # MOVN
                if sf:
                    val = (~(imm16 << pos)) & 0xFFFFFFFFFFFFFFFF
                    return ok([_w64(rd, _u64(val))])
                val = (~(imm16 << pos)) & 0xFFFFFFFF
                return ok([_w32(rd, _u32(val))])
            if opc == 2:  # MOVZ
                if sf:
                    val = (imm16 << pos) & 0xFFFFFFFFFFFFFFFF
                    return ok([_w64(rd, _u64(val))])
                val = (imm16 << pos) & 0xFFFFFFFF
                return ok([_w32(rd, _u32(val))])
            if opc == 3:  # MOVK
                if sf:
                    clr = (~(0xFFFF << pos)) & 0xFFFFFFFFFFFFFFFF
                    ins_v = (imm16 << pos) & 0xFFFFFFFFFFFFFFFF
                    return ok([_w64(rd, f"(({_r64(rd)} & {_u64(clr)}) | {_u64(ins_v)})")])
                clr = (~(0xFFFF << pos)) & 0xFFFFFFFF
                ins_v = (imm16 << pos) & 0xFFFFFFFF
                return ok([_w32(rd, f"(({_r32(rd)} & {_u32(clr)}) | {_u32(ins_v)})")])
            return unsupported(f"move wide opc={opc}")

        # Bitfield: SBFM / BFM / UBFM
        if op1 == 6:
            sf = (word >> 31) & 1
            opc = (word >> 29) & 0x3
            n_bit = (word >> 22) & 1
            immr = (word >> 16) & 0x3F
            imms = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if opc > 2 or n_bit != sf:
                return unsupported(f"bitfield opc={opc} N={n_bit} sf={sf}")
            bm = _decode_bitmasks(sf, n_bit, imms, immr, immediate=False)
            if bm is None:
                return unsupported("invalid bitfield masks")
            wmask, tmask = bm
            if sf:
                ror_s = f"a64_ror64(_src, {immr}u)" if immr else "_src"
                if opc == 0:  # SBFM
                    return ok(
                        [
                            f"{{ uint64_t _src = {_r64(rn)}; uint64_t _bot = {ror_s} & {_u64(wmask)}; "
                            f"uint64_t _top = ((_src >> {imms}u) & 1ull) ? ~0ull : 0ull; "
                            f"{_w64(rd, f'((_top & {_u64(~tmask)}) | (_bot & {_u64(tmask)}))')} }}"
                        ]
                    )
                if opc == 1:  # BFM
                    return ok(
                        [
                            f"{{ uint64_t _src = {_r64(rn)}; uint64_t _dst = {_r64(rd)}; "
                            f"uint64_t _bot = (_dst & {_u64(~wmask)}) | ({ror_s} & {_u64(wmask)}); "
                            f"{_w64(rd, f'((_dst & {_u64(~tmask)}) | (_bot & {_u64(tmask)}))')} }}"
                        ]
                    )
                # UBFM
                return ok(
                    [
                        f"{{ uint64_t _src = {_r64(rn)}; {_w64(rd, f'(({ror_s}) & {_u64(wmask & tmask)})')} }}"
                    ]
                )
            ror_s = f"a64_ror32(_src, {immr}u)" if immr else "_src"
            if opc == 0:  # SBFM 32
                return ok(
                    [
                        f"{{ uint32_t _src = {_r32(rn)}; uint32_t _bot = {ror_s} & {_u32(wmask)}; "
                        f"uint32_t _top = ((_src >> {imms}u) & 1u) ? ~0u : 0u; "
                        f"{_w32(rd, f'((_top & {_u32(~tmask)}) | (_bot & {_u32(tmask)}))')} }}"
                    ]
                )
            if opc == 1:  # BFM 32
                return ok(
                    [
                        f"{{ uint32_t _src = {_r32(rn)}; uint32_t _dst = {_r32(rd)}; "
                        f"uint32_t _bot = (_dst & {_u32(~wmask)}) | ({ror_s} & {_u32(wmask)}); "
                        f"{_w32(rd, f'((_dst & {_u32(~tmask)}) | (_bot & {_u32(tmask)}))')} }}"
                    ]
                )
            # UBFM 32
            return ok(
                [
                    f"{{ uint32_t _src = {_r32(rn)}; {_w32(rd, f'(({ror_s}) & {_u32(wmask & tmask)})')} }}"
                ]
            )

        # Extract: EXTR (including ROR imm)
        if op1 == 7:
            sf = (word >> 31) & 1
            op21 = (word >> 29) & 0x3
            n_bit = (word >> 22) & 1
            o0 = (word >> 21) & 1
            rm = (word >> 16) & 0x1F
            imms = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if op21 != 0 or o0 != 0 or n_bit != sf:
                return unsupported("invalid EXTR encoding")
            if sf:
                if imms == 0:
                    return ok([_w64(rd, _r64(rm))])
                return ok(
                    [
                        _w64(
                            rd,
                            f"(({_r64(rm)} >> {imms}u) | ({_r64(rn)} << {64 - imms}u))",
                        )
                    ]
                )
            if imms >= 32:
                return unsupported("32-bit EXTR with imms >= 32")
            if imms == 0:
                return ok([_w32(rd, _r32(rm))])
            return ok(
                [
                    _w32(
                        rd,
                        f"(({_r32(rm)} >> {imms}u) | ({_r32(rn)} << {32 - imms}u))",
                    )
                ]
            )

        return unsupported(f"data-processing immediate op1={op1}")

    # =========================================================================
    # 3. Loads and Stores
    # =========================================================================
    if (word & 0x0A000000) == 0x08000000:
        # 3a. Load/Store Exclusive & Ordered (and CAS/CASP)
        if (word & 0x3F000000) == 0x08000000:
            size = (word >> 30) & 0x3
            o2 = (word >> 23) & 1
            l_bit = (word >> 22) & 1
            o1 = (word >> 21) & 1
            rs = (word >> 16) & 0x1F
            o0 = (word >> 15) & 1
            rt2 = (word >> 10) & 0x1F
            rn = (word >> 5) & 0x1F
            rt = word & 0x1F
            rd_fn = ("janus_arm64_mem_r8", "janus_arm64_mem_r16", "janus_arm64_mem_r32", "janus_arm64_mem_r64")[size]
            wr_fn = ("janus_arm64_mem_w8", "janus_arm64_mem_w16", "janus_arm64_mem_w32", "janus_arm64_mem_w64")[size]
            ct = ("uint8_t", "uint16_t", "uint32_t", "uint64_t")[size]
            base = _r64(rn, sp_ok=True)
            # CAS / CASA / CASL / CASAL: o2=1, o1=1 (bits [23:21] = 1x1)
            if o2 == 1 and o1 == 1:
                if rt2 != 31:
                    return unsupported("reserved CAS encoding")
                write = _w64 if size == 3 else _w32
                return ok([f"{{ uint64_t _old = janus_arm64_rmw(c, {base}, {1 << size}, "
                           f"JANUS_RMW_CAS, {_r64(rt)}, {_r64(rs)}); "
                           f"if (c->halted) return; {write(rs, '_old')} }}"])
            if o1:
                return unsupported("paired exclusive access")
            width = 1 << size
            write = _w64 if size == 3 else _w32
            val = _r64(rt) if size == 3 else f"({ct}){_r32(rt)}"
            fence = "__atomic_thread_fence(__ATOMIC_SEQ_CST);"
            if o2 == 0:
                target = rt if l_bit else rs
                expr = f"janus_arm64_exclusive(c, {base}, {width}, {1-l_bit}, {'0' if l_bit else val})"
                stmt = (write if l_bit else _w32)(target, "_result")
                return ok([f"{{ {fence} uint64_t _result = {expr}; if (c->halted) return; "
                           f"(void)_result; {stmt} {fence} }}"])
            if l_bit:
                return ok([f"{{ uint64_t _v = {rd_fn}(c->bus, {base}); (void)_v; {write(rt, '_v')} {fence} }}"])
            return ok([fence, f"{wr_fn}(c->bus, {base}, {val});"])

        # 3b. Load Register (PC-relative literal)
        if (word & 0x3B000000) == 0x18000000:
            opc = (word >> 30) & 0x3
            v_bit = (word >> 26) & 1
            imm19 = _sext((word >> 5) & 0x7FFFF, 19) << 2
            rt = word & 0x1F
            ea = _u64((va + imm19) & 0xFFFFFFFFFFFFFFFF)
            if v_bit == 0:
                if opc == 0:  # LDR Wt
                    return ok([_w32(rt, f"janus_arm64_mem_r32(c->bus, {ea})")])
                if opc == 1:  # LDR Xt
                    return ok([_w64(rt, f"janus_arm64_mem_r64(c->bus, {ea})")])
                if opc == 2:  # LDRSW Xt
                    return ok([_w64(rt, f"(uint64_t)(int64_t)(int32_t)janus_arm64_mem_r32(c->bus, {ea})")])
                # opc == 3: PRFM literal
                return ok([])
            # SIMD/FP literal loads
            if opc == 0:  # LDR St
                return ok([f"c->v_lo[{rt}] = (uint64_t)janus_arm64_mem_r32(c->bus, {ea}); c->v_hi[{rt}] = 0ull;"])
            if opc == 1:  # LDR Dt
                return ok([f"c->v_lo[{rt}] = janus_arm64_mem_r64(c->bus, {ea}); c->v_hi[{rt}] = 0ull;"])
            if opc == 2:  # LDR Qt
                return ok(
                    [
                        f"c->v_lo[{rt}] = janus_arm64_mem_r64(c->bus, {ea}); "
                        f"c->v_hi[{rt}] = janus_arm64_mem_r64(c->bus, {ea} + 8ull);"
                    ]
                )
            return unsupported("SIMD literal opc=3")

        # 3c. Load/Store Register Pair: LDP / STP / LDPSW / LDNP / STNP
        if (word & 0x3A000000) == 0x28000000:
            opc = (word >> 30) & 0x3
            v_bit = (word >> 26) & 1
            mode = (word >> 23) & 0x3  # 0=no-alloc, 1=post-idx, 2=signed-off, 3=pre-idx
            l_bit = (word >> 22) & 1
            imm7 = _sext((word >> 15) & 0x7F, 7)
            rt2 = (word >> 10) & 0x1F
            rn = (word >> 5) & 0x1F
            rt = word & 0x1F
            if v_bit == 0:
                if opc == 3 or (opc == 1 and l_bit == 0):
                    return unsupported(f"integer pair opc={opc} L={l_bit}")
                scale = 2 + (opc >> 1)
            else:
                if opc == 3:
                    return unsupported("SIMD pair opc=3")
                scale = 2 + opc
            off = imm7 << scale
            base = _r64(rn, sp_ok=True)
            wb_stmt = ""
            if mode == 1:  # post-index
                ea_init = f"uint64_t _base = {base}; uint64_t _ea = _base;"
                wb_stmt = _w64(rn, f"(_base + {_u64(off)})", sp_ok=True)
            elif mode == 3:  # pre-index
                ea_init = f"uint64_t _base = {base}; uint64_t _ea = _base + {_u64(off)};"
                wb_stmt = _w64(rn, "_ea", sp_ok=True)
            else:  # signed offset / no-allocate
                ea_init = f"uint64_t _ea = {base} + {_u64(off)};"

            if v_bit == 0:
                if l_bit:
                    if opc == 0:  # LDP W
                        return ok(
                            [
                                f"{{ {ea_init} uint32_t _v1 = janus_arm64_mem_r32(c->bus, _ea); "
                                f"uint32_t _v2 = janus_arm64_mem_r32(c->bus, _ea + 4ull); "
                                f"{wb_stmt} {_w32(rt, '_v1')} {_w32(rt2, '_v2')} }}"
                            ]
                        )
                    if opc == 1:  # LDPSW X
                        return ok(
                            [
                                f"{{ {ea_init} uint64_t _v1 = (uint64_t)(int64_t)(int32_t)janus_arm64_mem_r32(c->bus, _ea); "
                                f"uint64_t _v2 = (uint64_t)(int64_t)(int32_t)janus_arm64_mem_r32(c->bus, _ea + 4ull); "
                                f"{wb_stmt} {_w64(rt, '_v1')} {_w64(rt2, '_v2')} }}"
                            ]
                        )
                    # LDP X
                    return ok(
                        [
                            f"{{ {ea_init} uint64_t _v1 = janus_arm64_mem_r64(c->bus, _ea); "
                            f"uint64_t _v2 = janus_arm64_mem_r64(c->bus, _ea + 8ull); "
                            f"{wb_stmt} {_w64(rt, '_v1')} {_w64(rt2, '_v2')} }}"
                        ]
                    )
                # STP integer
                if opc == 0:  # STP W
                    return ok(
                        [
                            f"{{ {ea_init} uint32_t _v1 = {_r32(rt)}; uint32_t _v2 = {_r32(rt2)}; "
                            f"janus_arm64_mem_w32(c->bus, _ea, _v1); janus_arm64_mem_w32(c->bus, _ea + 4ull, _v2); {wb_stmt} }}"
                        ]
                    )
                # STP X
                return ok(
                    [
                        f"{{ {ea_init} uint64_t _v1 = {_r64(rt)}; uint64_t _v2 = {_r64(rt2)}; "
                        f"janus_arm64_mem_w64(c->bus, _ea, _v1); janus_arm64_mem_w64(c->bus, _ea + 8ull, _v2); {wb_stmt} }}"
                    ]
                )
            # SIMD/FP LDP / STP (S/D/Q)
            if l_bit:
                if opc == 0:  # S
                    return ok(
                        [
                            f"{{ {ea_init} uint64_t _v1 = (uint64_t)janus_arm64_mem_r32(c->bus, _ea); "
                            f"uint64_t _v2 = (uint64_t)janus_arm64_mem_r32(c->bus, _ea + 4ull); {wb_stmt} "
                            f"c->v_lo[{rt}] = _v1; c->v_hi[{rt}] = 0ull; c->v_lo[{rt2}] = _v2; c->v_hi[{rt2}] = 0ull; }}"
                        ]
                    )
                if opc == 1:  # D
                    return ok(
                        [
                            f"{{ {ea_init} uint64_t _v1 = janus_arm64_mem_r64(c->bus, _ea); "
                            f"uint64_t _v2 = janus_arm64_mem_r64(c->bus, _ea + 8ull); {wb_stmt} "
                            f"c->v_lo[{rt}] = _v1; c->v_hi[{rt}] = 0ull; c->v_lo[{rt2}] = _v2; c->v_hi[{rt2}] = 0ull; }}"
                        ]
                    )
                # Q
                return ok(
                    [
                        f"{{ {ea_init} uint64_t _a0 = janus_arm64_mem_r64(c->bus, _ea); "
                        f"uint64_t _a1 = janus_arm64_mem_r64(c->bus, _ea + 8ull); "
                        f"uint64_t _b0 = janus_arm64_mem_r64(c->bus, _ea + 16ull); "
                        f"uint64_t _b1 = janus_arm64_mem_r64(c->bus, _ea + 24ull); {wb_stmt} "
                        f"c->v_lo[{rt}] = _a0; c->v_hi[{rt}] = _a1; c->v_lo[{rt2}] = _b0; c->v_hi[{rt2}] = _b1; }}"
                    ]
                )
            # SIMD/FP STP
            if opc == 0:  # S
                return ok(
                    [
                        f"{{ {ea_init} janus_arm64_mem_w32(c->bus, _ea, (uint32_t)c->v_lo[{rt}]); "
                        f"janus_arm64_mem_w32(c->bus, _ea + 4ull, (uint32_t)c->v_lo[{rt2}]); {wb_stmt} }}"
                    ]
                )
            if opc == 1:  # D
                return ok(
                    [
                        f"{{ {ea_init} janus_arm64_mem_w64(c->bus, _ea, c->v_lo[{rt}]); "
                        f"janus_arm64_mem_w64(c->bus, _ea + 8ull, c->v_lo[{rt2}]); {wb_stmt} }}"
                    ]
                )
            # Q
            return ok(
                [
                    f"{{ {ea_init} janus_arm64_mem_w64(c->bus, _ea, c->v_lo[{rt}]); "
                    f"janus_arm64_mem_w64(c->bus, _ea + 8ull, c->v_hi[{rt}]); "
                    f"janus_arm64_mem_w64(c->bus, _ea + 16ull, c->v_lo[{rt2}]); "
                    f"janus_arm64_mem_w64(c->bus, _ea + 24ull, c->v_hi[{rt2}]); {wb_stmt} }}"
                ]
            )

        # 3d. Load/Store Register (unsigned imm12, unscaled imm9, pre/post-index, reg-offset, LSE atomics)
        if (word & 0x3A000000) == 0x38000000:
            size = (word >> 30) & 0x3
            v_bit = (word >> 26) & 1
            is_uimm = (word >> 24) & 1
            opc = (word >> 22) & 0x3
            rn = (word >> 5) & 0x1F
            rt = word & 0x1F
            is_q128 = (v_bit == 1 and size == 0 and (opc & 2) == 2)
            scale = 4 if is_q128 else size
            base = _r64(rn, sp_ok=True)

            # Check LSE atomic memory ops first: is_uimm==0, V==0, bit21==1, bits[11:10]==00
            if is_uimm == 0 and v_bit == 0 and ((word >> 21) & 1) == 1 and ((word >> 10) & 0x3) == 0:
                rs = (word >> 16) & 0x1F
                o3 = (word >> 15) & 1
                aop = (word >> 12) & 0x7
                if o3 and aop:
                    return unsupported(f"LSE atomic o3={o3} aop={aop}")
                op = "SWAP" if o3 else ("ADD", "CLR", "XOR", "OR", "SMAX", "SMIN", "UMAX", "UMIN")[aop]
                write = _w64 if size == 3 else _w32
                return ok([f"{{ uint64_t _old = janus_arm64_rmw(c, {base}, {1 << size}, "
                           f"JANUS_RMW_{op}, {_r64(rs)}, 0); "
                           f"if (c->halted) return; {write(rt, '_old')} }}"])

            wb_stmt = ""
            if is_uimm:
                imm12 = ((word >> 10) & 0xFFF) << scale
                ea_init = f"uint64_t _ea = {base} + {_u64(imm12)};" if imm12 else f"uint64_t _ea = {base};"
            elif ((word >> 21) & 1) == 0:
                imm9 = _sext((word >> 12) & 0x1FF, 9)
                am = (word >> 10) & 0x3
                if am in (0, 2):  # unscaled LDUR/STUR or unprivileged LDTR/STTR
                    ea_init = f"uint64_t _ea = {base} + {_u64(imm9)};" if imm9 else f"uint64_t _ea = {base};"
                elif am == 1:  # post-indexed
                    ea_init = f"uint64_t _base = {base}; uint64_t _ea = _base;"
                    wb_stmt = _w64(rn, f"(_base + {_u64(imm9)})", sp_ok=True)
                else:  # am == 3: pre-indexed
                    ea_init = f"uint64_t _base = {base}; uint64_t _ea = _base + {_u64(imm9)};"
                    wb_stmt = _w64(rn, "_ea", sp_ok=True)
            elif ((word >> 10) & 0x3) == 2:  # register offset
                rm = (word >> 16) & 0x1F
                option = (word >> 13) & 0x7
                s_shift = scale if ((word >> 12) & 1) else 0
                idx_expr = _apply_extend(rm, option, s_shift, sf=1)
                ea_init = f"uint64_t _ea = {base} + {idx_expr};"
            else:
                return unsupported("load/store register addressing mode")

            if v_bit == 0:
                if size == 3 and opc == 2:  # PRFM
                    return ok([])
                if opc == 0:  # Store B/H/W/X
                    wr_fn = ("janus_arm64_mem_w8", "janus_arm64_mem_w16", "janus_arm64_mem_w32", "janus_arm64_mem_w64")[size]
                    val = _r64(rt) if size == 3 else (
                        f"(uint8_t){_r32(rt)}" if size == 0 else (
                            f"(uint16_t){_r32(rt)}" if size == 1 else _r32(rt)
                        )
                    )
                    return ok([f"{{ {ea_init} {wr_fn}(c->bus, _ea, {val}); {wb_stmt} }}"])
                if opc == 1:  # Unsigned load B/H/W/X
                    if size == 3:
                        return ok([f"{{ {ea_init} uint64_t _v = janus_arm64_mem_r64(c->bus, _ea); {wb_stmt} {_w64(rt, '_v')} }}"])
                    rd_fn = ("janus_arm64_mem_r8", "janus_arm64_mem_r16", "janus_arm64_mem_r32")[size]
                    return ok([f"{{ {ea_init} uint32_t _v = (uint32_t){rd_fn}(c->bus, _ea); {wb_stmt} {_w32(rt, '_v')} }}"])
                if opc == 2:  # Signed load to 64-bit: LDRSB/LDRSH/LDRSW Xt
                    if size == 0:
                        ld = "(uint64_t)(int64_t)(int8_t)janus_arm64_mem_r8(c->bus, _ea)"
                    elif size == 1:
                        ld = "(uint64_t)(int64_t)(int16_t)janus_arm64_mem_r16(c->bus, _ea)"
                    else:
                        ld = "(uint64_t)(int64_t)(int32_t)janus_arm64_mem_r32(c->bus, _ea)"
                    return ok([f"{{ {ea_init} uint64_t _v = {ld}; {wb_stmt} {_w64(rt, '_v')} }}"])
                # opc == 3: Signed load to 32-bit: LDRSB/LDRSH Wt
                if size == 0:
                    ld = "(uint32_t)(int32_t)(int8_t)janus_arm64_mem_r8(c->bus, _ea)"
                elif size == 1:
                    ld = "(uint32_t)(int32_t)(int16_t)janus_arm64_mem_r16(c->bus, _ea)"
                else:
                    return unsupported(f"invalid signed 32-bit load size={size}")
                return ok([f"{{ {ea_init} uint32_t _v = {ld}; {wb_stmt} {_w32(rt, '_v')} }}"])

            # SIMD/FP loads & stores (B/H/S/D/Q)
            if is_q128:
                if opc == 2:  # STR Qt
                    return ok(
                        [
                            f"{{ {ea_init} janus_arm64_mem_w64(c->bus, _ea, c->v_lo[{rt}]); "
                            f"janus_arm64_mem_w64(c->bus, _ea + 8ull, c->v_hi[{rt}]); {wb_stmt} }}"
                        ]
                    )
                # LDR Qt
                return ok(
                    [
                        f"{{ {ea_init} uint64_t _lo = janus_arm64_mem_r64(c->bus, _ea); "
                        f"uint64_t _hi = janus_arm64_mem_r64(c->bus, _ea + 8ull); {wb_stmt} "
                        f"c->v_lo[{rt}] = _lo; c->v_hi[{rt}] = _hi; }}"
                    ]
                )
            if opc == 0:  # STR B/H/S/D
                wr_fn = ("janus_arm64_mem_w8", "janus_arm64_mem_w16", "janus_arm64_mem_w32", "janus_arm64_mem_w64")[size]
                ct = ("uint8_t", "uint16_t", "uint32_t", "uint64_t")[size]
                return ok([f"{{ {ea_init} {wr_fn}(c->bus, _ea, ({ct})c->v_lo[{rt}]); {wb_stmt} }}"])
            if opc == 1:  # LDR B/H/S/D
                rd_fn = ("janus_arm64_mem_r8", "janus_arm64_mem_r16", "janus_arm64_mem_r32", "janus_arm64_mem_r64")[size]
                return ok(
                    [
                        f"{{ {ea_init} uint64_t _v = (uint64_t){rd_fn}(c->bus, _ea); {wb_stmt} "
                        f"c->v_lo[{rt}] = _v; c->v_hi[{rt}] = 0ull; }}"
                    ]
                )
            return unsupported(f"SIMD load/store opc={opc} size={size}")

        # 3e. Advanced SIMD Load/Store multiple structures (LD1/ST1/LD2/ST2, with or without post-index)
        if ((word & 0xBF9F0000) in (0x0C000000, 0x0C400000)) or ((word & 0xBF800000) in (0x0C800000, 0x0CC00000)):
            q_bit = (word >> 30) & 1
            l_bit = (word >> 22) & 1
            is_post = (word >> 23) & 1
            rm = (word >> 16) & 0x1F
            opcode = (word >> 12) & 0xF
            rn = (word >> 5) & 0x1F
            rt = word & 0x1F
            # LD1/ST1 1..4 regs: opcode 7=1reg, 10=2reg, 6=3reg, 2=4reg
            nreg_map = {7: 1, 10: 2, 6: 3, 2: 4}
            if opcode in nreg_map:
                nregs = nreg_map[opcode]
                reg_bytes = 16 if q_bit else 8
                base = _r64(rn, sp_ok=True)
                stmts = [f"uint64_t _ea = {base};"]
                for k in range(nregs):
                    rk = (rt + k) & 31
                    off = k * reg_bytes
                    if l_bit:
                        stmts.append(f"c->v_lo[{rk}] = janus_arm64_mem_r64(c->bus, _ea + {off}ull);")
                        if q_bit:
                            stmts.append(f"c->v_hi[{rk}] = janus_arm64_mem_r64(c->bus, _ea + {off + 8}ull);")
                        else:
                            stmts.append(f"c->v_hi[{rk}] = 0ull;")
                    else:
                        stmts.append(f"janus_arm64_mem_w64(c->bus, _ea + {off}ull, c->v_lo[{rk}]);")
                        if q_bit:
                            stmts.append(f"janus_arm64_mem_w64(c->bus, _ea + {off + 8}ull, c->v_hi[{rk}]);")
                if is_post:
                    inc = f"{nregs * reg_bytes}ull" if rm == 31 else _r64(rm)
                    stmts.append(_w64(rn, f"(_ea + {inc})", sp_ok=True))
                return ok(["{ " + " ".join(stmts) + " }"])

            # LD2/ST2 interleaved 2-register structure: opcode == 8
            if opcode == 8:
                size = (word >> 10) & 3
                ebytes = 1 << size
                ebits = ebytes * 8
                reg_bytes = 16 if q_bit else 8
                nelem = reg_bytes // ebytes
                el_per_64 = 64 // ebits
                mask = (1 << ebits) - 1
                rd_fn = ("janus_arm64_mem_r8", "janus_arm64_mem_r16", "janus_arm64_mem_r32", "janus_arm64_mem_r64")[size]
                wr_fn = ("janus_arm64_mem_w8", "janus_arm64_mem_w16", "janus_arm64_mem_w32", "janus_arm64_mem_w64")[size]
                ct = ("uint8_t", "uint16_t", "uint32_t", "uint64_t")[size]
                r0, r1 = rt, (rt + 1) & 31
                base = _r64(rn, sp_ok=True)
                stmts = [f"uint64_t _ea = {base};"]
                if l_bit:
                    stmts.append("uint64_t _a0 = 0ull, _a1 = 0ull, _b0 = 0ull, _b1 = 0ull;")
                    for i in range(nelem):
                        sh = (i % el_per_64) * ebits
                        v0 = f"(uint64_t){rd_fn}(c->bus, _ea + {(2 * i) * ebytes}ull)"
                        v1 = f"(uint64_t){rd_fn}(c->bus, _ea + {(2 * i + 1) * ebytes}ull)"
                        if i < el_per_64:
                            stmts.append(f"_a0 |= ({v0} << {sh}); _b0 |= ({v1} << {sh});")
                        else:
                            stmts.append(f"_a1 |= ({v0} << {sh}); _b1 |= ({v1} << {sh});")
                    stmts.append(f"c->v_lo[{r0}] = _a0; c->v_hi[{r0}] = _a1; c->v_lo[{r1}] = _b0; c->v_hi[{r1}] = _b1;")
                else:
                    for i in range(nelem):
                        sh = (i % el_per_64) * ebits
                        src0 = f"c->v_lo[{r0}]" if i < el_per_64 else f"c->v_hi[{r0}]"
                        src1 = f"c->v_lo[{r1}]" if i < el_per_64 else f"c->v_hi[{r1}]"
                        stmts.append(f"{wr_fn}(c->bus, _ea + {(2 * i) * ebytes}ull, ({ct})(({src0} >> {sh}) & 0x{mask:x}ull));")
                        stmts.append(f"{wr_fn}(c->bus, _ea + {(2 * i + 1) * ebytes}ull, ({ct})(({src1} >> {sh}) & 0x{mask:x}ull));")
                if is_post:
                    inc = f"{2 * reg_bytes}ull" if rm == 31 else _r64(rm)
                    stmts.append(_w64(rn, f"(_ea + {inc})", sp_ok=True))
                return ok(["{ " + " ".join(stmts) + " }"])

            # LD4/ST4 interleaved 4-register structure: opcode == 0
            if opcode == 0:
                size = (word >> 10) & 3
                ebytes = 1 << size
                ebits = ebytes * 8
                reg_bytes = 16 if q_bit else 8
                nelem = reg_bytes // ebytes
                el_per_64 = 64 // ebits
                mask = (1 << ebits) - 1
                rd_fn = ("janus_arm64_mem_r8", "janus_arm64_mem_r16", "janus_arm64_mem_r32", "janus_arm64_mem_r64")[size]
                wr_fn = ("janus_arm64_mem_w8", "janus_arm64_mem_w16", "janus_arm64_mem_w32", "janus_arm64_mem_w64")[size]
                ct = ("uint8_t", "uint16_t", "uint32_t", "uint64_t")[size]
                regs = [(rt + k) & 31 for k in range(4)]
                base = _r64(rn, sp_ok=True)
                stmts = [f"uint64_t _ea = {base};"]
                if l_bit:
                    stmts.append("uint64_t _lo[4]={0,0,0,0}, _hi[4]={0,0,0,0};")
                    for i in range(nelem):
                        sh = (i % el_per_64) * ebits
                        for k in range(4):
                            vk = f"(uint64_t){rd_fn}(c->bus, _ea + {(4 * i + k) * ebytes}ull)"
                            arr = "_lo" if i < el_per_64 else "_hi"
                            stmts.append(f"{arr}[{k}] |= ({vk} << {sh});")
                    for k in range(4):
                        stmts.append(f"c->v_lo[{regs[k]}] = _lo[{k}]; c->v_hi[{regs[k]}] = _hi[{k}];")
                else:
                    for i in range(nelem):
                        sh = (i % el_per_64) * ebits
                        for k in range(4):
                            src = f"c->v_lo[{regs[k]}]" if i < el_per_64 else f"c->v_hi[{regs[k]}]"
                            stmts.append(f"{wr_fn}(c->bus, _ea + {(4 * i + k) * ebytes}ull, ({ct})(({src} >> {sh}) & 0x{mask:x}ull));")
                if is_post:
                    inc = f"{4 * reg_bytes}ull" if rm == 31 else _r64(rm)
                    stmts.append(_w64(rn, f"(_ea + {inc})", sp_ok=True))
                return ok(["{ " + " ".join(stmts) + " }"])

        # 3f. Advanced SIMD Load/Store single structure to one lane: LD1/ST1 {vt.<T>}[idx], [xn]
        if ((word & 0xBF9F0000) in (0x0D000000, 0x0D400000)) or ((word & 0xBF800000) in (0x0D800000, 0x0DC00000)):
            q_bit = (word >> 30) & 1
            is_post = (word >> 23) & 1
            l_bit = (word >> 22) & 1
            rm = (word >> 16) & 0x1F
            opc = (word >> 13) & 0x7
            s_bit = (word >> 12) & 1
            size = (word >> 10) & 0x3
            rn = (word >> 5) & 0x1F
            rt = word & 0x1F
            ebits, idx = 0, 0
            if opc == 0:
                ebits, idx = 8, (q_bit << 3) | (s_bit << 2) | size
            elif opc == 2 and (size & 1) == 0:
                ebits, idx = 16, (q_bit << 2) | (s_bit << 1) | (size >> 1)
            elif opc == 4 and size == 0:
                ebits, idx = 32, (q_bit << 1) | s_bit
            elif opc == 4 and size == 1 and s_bit == 0:
                ebits, idx = 64, q_bit
            if ebits:
                ebytes = ebits // 8
                el_per_64 = 64 // ebits
                sh = (idx % el_per_64) * ebits
                mask = (1 << ebits) - 1
                sz_i = {8: 0, 16: 1, 32: 2, 64: 3}[ebits]
                rd_fn = ("janus_arm64_mem_r8", "janus_arm64_mem_r16", "janus_arm64_mem_r32", "janus_arm64_mem_r64")[sz_i]
                wr_fn = ("janus_arm64_mem_w8", "janus_arm64_mem_w16", "janus_arm64_mem_w32", "janus_arm64_mem_w64")[sz_i]
                ct = ("uint8_t", "uint16_t", "uint32_t", "uint64_t")[sz_i]
                half = f"c->v_lo[{rt}]" if idx < el_per_64 else f"c->v_hi[{rt}]"
                base = _r64(rn, sp_ok=True)
                stmts = [f"uint64_t _ea = {base};"]
                if l_bit:
                    stmts.append(f"uint64_t _ev = (uint64_t){rd_fn}(c->bus, _ea);")
                    stmts.append(f"{half} = ({half} & ~(0x{mask:x}ull << {sh})) | ((_ev & 0x{mask:x}ull) << {sh});")
                else:
                    stmts.append(f"{wr_fn}(c->bus, _ea, ({ct})(({half} >> {sh}) & 0x{mask:x}ull));")
                if is_post:
                    inc = f"{ebytes}ull" if rm == 31 else _r64(rm)
                    stmts.append(_w64(rn, f"(_ea + {inc})", sp_ok=True))
                return ok(["{ " + " ".join(stmts) + " }"])

        return unsupported("load/store subgroup")

    # =========================================================================
    # 4. Data Processing -- Register
    # =========================================================================
    if (word & 0x0E000000) == 0x0A000000:
        # 4a. Logical (shifted register): AND/BIC/ORR/ORN/EOR/EON/ANDS/BICS (+ MOV/MVN/TST)
        if (word & 0x1F000000) == 0x0A000000:
            sf = (word >> 31) & 1
            opc = (word >> 29) & 0x3
            shift = (word >> 22) & 0x3
            n_bit = (word >> 21) & 1
            rm = (word >> 16) & 0x1F
            imm6 = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if sf == 0 and imm6 >= 32:
                return unsupported("32-bit logical shift >= 32")
            op2 = _apply_shift(_r64(rm) if sf else _r32(rm), sf, shift, imm6)
            if n_bit:
                op2 = f"(~({op2}))" if sf else f"(uint32_t)(~({op2}))"
            op1 = _r64(rn) if sf else _r32(rn)
            op_sym = ("&", "|", "^", "&")[opc]
            if rn == 31 and opc == 1:  # MOV / MVN (ORR/ORN with XZR)
                expr = op2
            else:
                expr = f"({op1} {op_sym} {op2})"
            if sf:
                if opc == 3:
                    expr = f"a64_logic64_flags(c, {expr})"
                return ok([_w64(rd, expr)])
            if opc == 3:
                expr = f"a64_logic32_flags(c, {expr})"
            return ok([_w32(rd, expr)])

        # 4b. Add/Subtract (shifted register)
        if (word & 0x1F200000) == 0x0B000000:
            sf = (word >> 31) & 1
            op = (word >> 30) & 1
            s_bit = (word >> 29) & 1
            shift = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            imm6 = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if shift == 3 or (sf == 0 and imm6 >= 32):
                return unsupported("invalid add/sub shifted register")
            op1 = _r64(rn) if sf else _r32(rn)
            op2 = _apply_shift(_r64(rm) if sf else _r32(rm), sf, shift, imm6)
            if sf:
                if s_bit:
                    expr = f"a64_sub64_flags(c, {op1}, {op2})" if op else f"a64_add64_flags(c, {op1}, {op2}, 0u)"
                else:
                    expr = f"({op1} - {op2})" if op else f"({op1} + {op2})"
                return ok([_w64(rd, expr)])
            if s_bit:
                expr = f"a64_sub32_flags(c, {op1}, {op2})" if op else f"a64_add32_flags(c, {op1}, {op2}, 0u)"
            else:
                expr = f"(uint32_t)({op1} - {op2})" if op else f"(uint32_t)({op1} + {op2})"
            return ok([_w32(rd, expr)])

        # 4c. Add/Subtract (extended register)
        if (word & 0x1F200000) == 0x0B200000:
            sf = (word >> 31) & 1
            op = (word >> 30) & 1
            s_bit = (word >> 29) & 1
            opt = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            option = (word >> 13) & 0x7
            imm3 = (word >> 10) & 0x7
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if opt != 0 or imm3 > 4:
                return unsupported("invalid add/sub extended register")
            sp_dst = (s_bit == 0)
            op1 = _r64(rn, sp_ok=True) if sf else _r32(rn, sp_ok=True)
            op2 = _apply_extend(rm, option, imm3, sf)
            if sf:
                if s_bit:
                    expr = f"a64_sub64_flags(c, {op1}, {op2})" if op else f"a64_add64_flags(c, {op1}, {op2}, 0u)"
                else:
                    expr = f"({op1} - {op2})" if op else f"({op1} + {op2})"
                return ok([_w64(rd, expr, sp_ok=sp_dst)])
            if s_bit:
                expr = f"a64_sub32_flags(c, {op1}, {op2})" if op else f"a64_add32_flags(c, {op1}, {op2}, 0u)"
            else:
                expr = f"(uint32_t)({op1} - {op2})" if op else f"(uint32_t)({op1} + {op2})"
            return ok([_w32(rd, expr, sp_ok=sp_dst)])

        # 4d. Add/Subtract (with carry): ADC / ADCS / SBC / SBCS / NGC / NGCS
        if (word & 0x1FE0FC00) == 0x1A000000:
            sf = (word >> 31) & 1
            op = (word >> 30) & 1
            s_bit = (word >> 29) & 1
            rm = (word >> 16) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            cf_expr = "((c->nzcv & A64_FLAG_C) ? 1u : 0u)"
            if sf:
                a, b = _r64(rn), _r64(rm)
                if op == 0:
                    expr = f"a64_add64_flags(c, {a}, {b}, {cf_expr})" if s_bit else f"({a} + {b} + (uint64_t){cf_expr})"
                else:
                    expr = f"a64_sbc64_flags(c, {a}, {b})" if s_bit else f"({a} + (~{b}) + (uint64_t){cf_expr})"
                return ok([_w64(rd, expr)])
            a, b = _r32(rn), _r32(rm)
            if op == 0:
                expr = f"a64_add32_flags(c, {a}, {b}, {cf_expr})" if s_bit else f"(uint32_t)({a} + {b} + {cf_expr})"
            else:
                expr = f"a64_sbc32_flags(c, {a}, {b})" if s_bit else f"(uint32_t)({a} + (~{b}) + {cf_expr})"
            return ok([_w32(rd, expr)])

        # 4e. Conditional Compare (register and immediate): CCMP / CCMN
        if (word & 0x1FE00410) == 0x1A400000:
            sf = (word >> 31) & 1
            op = (word >> 30) & 1  # 0=CCMN, 1=CCMP
            s_bit = (word >> 29) & 1
            if s_bit != 1:
                return unsupported("ccmp/ccmn with S=0")
            rm_imm = (word >> 16) & 0x1F
            cond = (word >> 12) & 0xF
            is_imm = (word >> 11) & 1
            rn = (word >> 5) & 0x1F
            nzcv = word & 0xF
            if sf:
                lhs = _r64(rn)
                rhs = _u64(rm_imm) if is_imm else _r64(rm_imm)
                call = f"a64_sub64_flags(c, {lhs}, {rhs})" if op else f"a64_add64_flags(c, {lhs}, {rhs}, 0u)"
            else:
                lhs = _r32(rn)
                rhs = _u32(rm_imm) if is_imm else _r32(rm_imm)
                call = f"a64_sub32_flags(c, {lhs}, {rhs})" if op else f"a64_add32_flags(c, {lhs}, {rhs}, 0u)"
            return ok(
                [
                    f"if (a64_cond(c, {cond})) {{ (void){call}; }} else {{ c->nzcv = {_u32(nzcv << 28)}; }}"
                ]
            )

        # 4f. Conditional Select: CSEL / CSINC / CSINV / CSNEG (+ CSET/CSETM/CINC/CINV/CNEG)
        if (word & 0x1FE00800) == 0x1A800000:
            sf = (word >> 31) & 1
            op = (word >> 30) & 1
            s_bit = (word >> 29) & 1
            if s_bit != 0:
                return unsupported("csel with S=1")
            rm = (word >> 16) & 0x1F
            cond = (word >> 12) & 0xF
            op2 = (word >> 10) & 0x3
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if op2 > 1:
                return unsupported(f"csel op2={op2}")
            if sf:
                t_val = _r64(rn)
                m_val = _r64(rm)
                if op == 0 and op2 == 0:
                    f_val = m_val
                elif op == 0 and op2 == 1:
                    f_val = f"({m_val} + 1ull)"
                elif op == 1 and op2 == 0:
                    f_val = f"(~({m_val}))"
                else:
                    f_val = f"(0ull - ({m_val}))"
                return ok([_w64(rd, f"(a64_cond(c, {cond}) ? {t_val} : {f_val})")])
            t_val = _r32(rn)
            m_val = _r32(rm)
            if op == 0 and op2 == 0:
                f_val = m_val
            elif op == 0 and op2 == 1:
                f_val = f"(uint32_t)({m_val} + 1u)"
            elif op == 1 and op2 == 0:
                f_val = f"(uint32_t)(~({m_val}))"
            else:
                f_val = f"(uint32_t)(0u - ({m_val}))"
            return ok([_w32(rd, f"(a64_cond(c, {cond}) ? {t_val} : {f_val})")])

        # 4g. Data-processing (2 source): UDIV / SDIV / LSLV / LSRV / ASRV / RORV
        if (word & 0x5FE00000) == 0x1AC00000:
            sf = (word >> 31) & 1
            s_bit = (word >> 29) & 1
            if s_bit != 0:
                return unsupported("2-source dp with S=1")
            rm = (word >> 16) & 0x1F
            opcode = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if sf:
                a, b = _r64(rn), _r64(rm)
                if opcode == 0x02:
                    return ok([_w64(rd, f"a64_udiv64({a}, {b})")])
                if opcode == 0x03:
                    return ok([_w64(rd, f"a64_sdiv64({a}, {b})")])
                if opcode == 0x08:
                    return ok([_w64(rd, f"({a} << ((uint32_t){b} & 63u))")])
                if opcode == 0x09:
                    return ok([_w64(rd, f"({a} >> ((uint32_t){b} & 63u))")])
                if opcode == 0x0A:
                    return ok([_w64(rd, f"a64_asr64({a}, (uint32_t){b})")])
                if opcode == 0x0B:
                    return ok([_w64(rd, f"a64_ror64({a}, (uint32_t){b})")])
                return unsupported(f"64-bit 2-source opcode=0x{opcode:02x}")
            a, b = _r32(rn), _r32(rm)
            if opcode == 0x02:
                return ok([_w32(rd, f"a64_udiv32({a}, {b})")])
            if opcode == 0x03:
                return ok([_w32(rd, f"a64_sdiv32({a}, {b})")])
            if opcode == 0x08:
                return ok([_w32(rd, f"(uint32_t)({a} << ({b} & 31u))")])
            if opcode == 0x09:
                return ok([_w32(rd, f"({a} >> ({b} & 31u))")])
            if opcode == 0x0A:
                return ok([_w32(rd, f"a64_asr32({a}, {b})")])
            if opcode == 0x0B:
                return ok([_w32(rd, f"a64_ror32({a}, {b})")])
            return unsupported(f"32-bit 2-source opcode=0x{opcode:02x}")

        # 4h. Data-processing (1 source): RBIT / REV16 / REV32 / REV / CLZ / CLS
        if (word & 0x5FE00000) == 0x5AC00000:
            sf = (word >> 31) & 1
            s_bit = (word >> 29) & 1
            opcode2 = (word >> 16) & 0x1F
            opcode = (word >> 10) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if sf and s_bit == 0 and opcode2 == 1 and opcode in (0x10, 0x11):  # XPACI / XPACD (ARMv8.3 PAC strip)
                return ok([_w64(rd, f"({_r64(rd)} & 0x0000FFFFFFFFFFFFull)")])
            if s_bit != 0 or opcode2 != 0:
                return unsupported(f"1-source dp S={s_bit} op2={opcode2}")
            if sf:
                v = _r64(rn)
                if opcode == 0x00:
                    return ok([_w64(rd, f"a64_rbit64({v})")])
                if opcode == 0x01:
                    return ok([_w64(rd, f"a64_rev16_64({v})")])
                if opcode == 0x02:  # REV32 (64-bit)
                    return ok(
                        [
                            f"{{ uint64_t _v = {v}; {_w64(rd, '((uint64_t)a64_rev32((uint32_t)_v) | ((uint64_t)a64_rev32((uint32_t)(_v >> 32)) << 32))')} }}"
                        ]
                    )
                if opcode == 0x03:  # REV (64-bit)
                    return ok([_w64(rd, f"a64_rev64({v})")])
                if opcode == 0x04:  # CLZ
                    return ok([_w64(rd, f"a64_clz64({v})")])
                if opcode == 0x05:  # CLS
                    return ok(
                        [
                            f"{{ uint64_t _v = {v}; uint64_t _m = (_v >> 63) ? ~0ull : 0ull; {_w64(rd, '(a64_clz64(_v ^ _m) - 1ull)')} }}"
                        ]
                    )
                return unsupported(f"64-bit 1-source opcode=0x{opcode:02x}")
            v = _r32(rn)
            if opcode == 0x00:
                return ok([_w32(rd, f"a64_rbit32({v})")])
            if opcode == 0x01:
                return ok([_w32(rd, f"(uint32_t)a64_rev16_64((uint64_t){v})")])
            if opcode == 0x02:  # REV (32-bit)
                return ok([_w32(rd, f"a64_rev32({v})")])
            if opcode == 0x04:  # CLZ
                return ok([_w32(rd, f"a64_clz32({v})")])
            if opcode == 0x05:  # CLS
                return ok(
                    [
                        f"{{ uint32_t _v = {v}; uint32_t _m = (_v >> 31) ? ~0u : 0u; {_w32(rd, '(a64_clz32(_v ^ _m) - 1u)')} }}"
                    ]
                )
            return unsupported(f"32-bit 1-source opcode=0x{opcode:02x}")

        # 4i. Data-processing (3 source): MADD/MSUB/MUL/MNEG/SMADDL/SMSUBL/SMULL/UMADDL/UMSUBL/UMULL/SMULH/UMULH
        if (word & 0x1F000000) == 0x1B000000:
            sf = (word >> 31) & 1
            op54 = (word >> 29) & 0x3
            op31 = (word >> 21) & 0x7
            rm = (word >> 16) & 0x1F
            o0 = (word >> 15) & 1
            ra = (word >> 10) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if op54 != 0:
                return unsupported(f"3-source dp op54={op54}")
            if op31 == 0:  # MADD / MSUB
                if sf:
                    prod = f"({_r64(rn)} * {_r64(rm)})"
                    expr = f"({_r64(ra)} - {prod})" if o0 else (prod if ra == 31 else f"({_r64(ra)} + {prod})")
                    return ok([_w64(rd, expr)])
                prod = f"(uint32_t)({_r32(rn)} * {_r32(rm)})"
                expr = f"(uint32_t)({_r32(ra)} - {prod})" if o0 else (prod if ra == 31 else f"(uint32_t)({_r32(ra)} + {prod})")
                return ok([_w32(rd, expr)])
            if sf == 1 and op31 == 1:  # SMADDL / SMSUBL / SMULL
                prod = f"(uint64_t)((int64_t)(int32_t){_r32(rn)} * (int64_t)(int32_t){_r32(rm)})"
                expr = f"({_r64(ra)} - {prod})" if o0 else (prod if ra == 31 else f"({_r64(ra)} + {prod})")
                return ok([_w64(rd, expr)])
            if sf == 1 and op31 == 2 and o0 == 0:  # SMULH
                return ok([_w64(rd, f"a64_smulh({_r64(rn)}, {_r64(rm)})")])
            if sf == 1 and op31 == 5:  # UMADDL / UMSUBL / UMULL
                prod = f"((uint64_t){_r32(rn)} * (uint64_t){_r32(rm)})"
                expr = f"({_r64(ra)} - {prod})" if o0 else (prod if ra == 31 else f"({_r64(ra)} + {prod})")
                return ok([_w64(rd, expr)])
            if sf == 1 and op31 == 6 and o0 == 0:  # UMULH
                return ok([_w64(rd, f"a64_umulh({_r64(rn)}, {_r64(rm)})")])
            return unsupported(f"3-source dp sf={sf} op31={op31} o0={o0}")

        return unsupported("data-processing register subgroup")

    # =========================================================================
    # 5. Scalar Floating-Point and Advanced SIMD (compiler-emitted subset + more)
    # =========================================================================
    if (word & 0x0E000000) == 0x0E000000:
        # 5a. SIMD Modified Immediate: MOVI / MVNI / ORR (imm) / BIC (imm) / FMOV (vec imm)
        if (word & 0x9FF80400) == 0x0F000400:
            q_bit = (word >> 30) & 1
            op = (word >> 29) & 1
            abc = (word >> 16) & 0x7
            cmode = (word >> 12) & 0xF
            defgh = (word >> 5) & 0x1F
            rd = word & 0x1F
            imm8 = (abc << 5) | defgh
            kind, val64 = _advsimd_expand_imm(op, cmode, imm8)
            v_str = _u64(val64)
            if kind == "movi":
                hi = v_str if q_bit else "0ull"
                return ok([f"c->v_lo[{rd}] = {v_str}; c->v_hi[{rd}] = {hi};"])
            if kind == "mvni":
                inv = _u64((~val64) & 0xFFFFFFFFFFFFFFFF)
                hi = inv if q_bit else "0ull"
                return ok([f"c->v_lo[{rd}] = {inv}; c->v_hi[{rd}] = {hi};"])
            if kind == "orr":
                hi = f"c->v_hi[{rd}] |= {v_str};" if q_bit else f"c->v_hi[{rd}] = 0ull;"
                return ok([f"c->v_lo[{rd}] |= {v_str}; {hi}"])
            # bic
            inv = _u64((~val64) & 0xFFFFFFFFFFFFFFFF)
            hi = f"c->v_hi[{rd}] &= {inv};" if q_bit else f"c->v_hi[{rd}] = 0ull;"
            return ok([f"c->v_lo[{rd}] &= {inv}; {hi}"])

        # 5b. SIMD Copy: DUP (general/element), INS (general/element), UMOV, SMOV
        if (word & 0x9FE08400) == 0x0E000400:
            q_bit = (word >> 30) & 1
            op = (word >> 29) & 1
            imm5 = (word >> 16) & 0x1F
            imm4 = (word >> 11) & 0xF
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if imm5 == 0:
                return unsupported("SIMD copy imm5=0")
            tz = (imm5 & -imm5).bit_length() - 1
            if tz > 3:
                return unsupported(f"SIMD copy tz={tz}")
            ebits = 8 << tz
            emask = (1 << ebits) - 1
            idx = imm5 >> (tz + 1)

            def _get_lane(vreg: int, lane: int) -> str:
                bitpos = lane * ebits
                if bitpos < 64:
                    src = f"c->v_lo[{vreg}]"
                    sh = bitpos
                else:
                    src = f"c->v_hi[{vreg}]"
                    sh = bitpos - 64
                if ebits == 64:
                    return src
                return f"(({src} >> {sh}u) & {_u64(emask)})"

            def _set_lane(vreg: int, lane: int, val_expr: str) -> str:
                bitpos = lane * ebits
                if bitpos < 64:
                    dst = f"c->v_lo[{vreg}]"
                    sh = bitpos
                else:
                    dst = f"c->v_hi[{vreg}]"
                    sh = bitpos - 64
                if ebits == 64:
                    return f"{dst} = {val_expr};"
                clr = (~(emask << sh)) & 0xFFFFFFFFFFFFFFFF
                return f"{dst} = ({dst} & {_u64(clr)}) | (((uint64_t)({val_expr}) & {_u64(emask)}) << {sh}u);"

            if op == 0 and imm4 == 0:  # DUP (element)
                rep = " | ".join(
                    f"(_el << {k * ebits}u)" for k in range(64 // ebits)
                )
                hi_s = f"c->v_hi[{rd}] = _w;" if q_bit else f"c->v_hi[{rd}] = 0ull;"
                return ok(
                    [
                        f"{{ uint64_t _el = {_get_lane(rn, idx)}; uint64_t _w = {rep}; c->v_lo[{rd}] = _w; {hi_s} }}"
                    ]
                )
            if op == 0 and imm4 == 1:  # DUP (general)
                src = _r64(rn) if ebits == 64 else f"(uint64_t)({_r32(rn)} & {_u32(emask)})"
                rep = " | ".join(
                    f"(_el << {k * ebits}u)" for k in range(64 // ebits)
                )
                hi_s = f"c->v_hi[{rd}] = _w;" if q_bit else f"c->v_hi[{rd}] = 0ull;"
                return ok(
                    [
                        f"{{ uint64_t _el = {src}; uint64_t _w = {rep}; c->v_lo[{rd}] = _w; {hi_s} }}"
                    ]
                )
            if op == 0 and imm4 == 3:  # INS (general)
                src = _r64(rn) if ebits == 64 else f"(uint64_t){_r32(rn)}"
                return ok([_set_lane(rd, idx, src)])
            if op == 0 and imm4 == 5:  # SMOV
                lane_v = _get_lane(rn, idx)
                sct = {8: "int8_t", 16: "int16_t", 32: "int32_t"}[ebits]
                if q_bit:
                    return ok([_w64(rd, f"(uint64_t)(int64_t)({sct})({lane_v})")])
                return ok([_w32(rd, f"(uint32_t)(int32_t)({sct})({lane_v})")])
            if op == 0 and imm4 == 7:  # UMOV
                lane_v = _get_lane(rn, idx)
                if q_bit and ebits == 64:
                    return ok([_w64(rd, lane_v)])
                return ok([_w32(rd, f"(uint32_t)({lane_v})")])
            if op == 1:  # INS (element)
                src_idx = imm4 >> tz
                return ok([f"{{ uint64_t _el = {_get_lane(rn, src_idx)}; {_set_lane(rd, idx, '_el')} }}"])
            return unsupported(f"SIMD copy op={op} imm4={imm4}")

        # 5c. SIMD Three Same (bitwise AND/BIC/ORR/MOV/ORN/EOR/BSL/BIT/BIF + integer ADD/SUB/CMEQ/MUL)
        if (word & 0x9F200400) == 0x0E200400:
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            size = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            opcode = (word >> 11) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            # Bitwise 3-same: opcode == 0b00011
            if opcode == 0x03:
                def _bw(lo_hi: str) -> str:
                    a = f"c->{lo_hi}[{rn}]"
                    b = f"c->{lo_hi}[{rm}]"
                    d_v = f"c->{lo_hi}[{rd}]"
                    if u_bit == 0 and size == 0:  # AND
                        return f"({a} & {b})"
                    if u_bit == 0 and size == 1:  # BIC
                        return f"({a} & ~({b}))"
                    if u_bit == 0 and size == 2:  # ORR / MOV
                        return a if rn == rm else f"({a} | {b})"
                    if u_bit == 0 and size == 3:  # ORN
                        return f"({a} | ~({b}))"
                    if u_bit == 1 and size == 0:  # EOR
                        return f"({a} ^ {b})"
                    if u_bit == 1 and size == 1:  # BSL: (d & a) | (~d & b)
                        return f"(({d_v} & {a}) | (~({d_v}) & {b}))"
                    if u_bit == 1 and size == 2:  # BIT: (d & ~b) | (a & b)
                        return f"(({d_v} & ~({b})) | ({a} & {b}))"
                    # BIF: (d & b) | (a & ~b)
                    return f"(({d_v} & {b}) | ({a} & ~({b})))"

                lo_e = _bw("v_lo")
                hi_e = _bw("v_hi") if q_bit else "0ull"
                return ok(
                    [
                        f"{{ uint64_t _lo = {lo_e}; uint64_t _hi = {hi_e}; c->v_lo[{rd}] = _lo; c->v_hi[{rd}] = _hi; }}"
                    ]
                )
            # Vector integer CMGT/CMHI/CMGE/CMHS (op=0x06,0x07), USHL/SSHL (op=0x08), ADD/SUB (op=0x10), CMTST/CMEQ (op=0x11), MUL (op=0x13)
            if opcode in (0x06, 0x07, 0x08, 0x10, 0x11, 0x13):
                ebits = 8 << size
                emask = (1 << ebits) - 1
                nlanes_half = 64 // ebits
                sty = {8: "int8_t", 16: "int16_t", 32: "int32_t", 64: "int64_t"}[ebits]
                lanes_c = []
                for half_idx, hname in ((0, "v_lo"), (1, "v_hi")):
                    if half_idx == 1 and not q_bit:
                        lanes_c.append("uint64_t _r1 = 0ull;")
                        continue
                    vname = f"_r{half_idx}"
                    lanes_c.append(f"uint64_t {vname} = 0ull;")
                    for k in range(nlanes_half):
                        sh = k * ebits
                        la = f"((c->{hname}[{rn}] >> {sh}u) & {_u64(emask)})"
                        lb = f"((c->{hname}[{rm}] >> {sh}u) & {_u64(emask)})"
                        if opcode == 0x10 and u_bit == 0:
                            lv = f"(({la} + {lb}) & {_u64(emask)})"
                        elif opcode == 0x10 and u_bit == 1:
                            lv = f"(({la} - {lb}) & {_u64(emask)})"
                        elif opcode == 0x11 and u_bit == 1:  # CMEQ
                            lv = f"(({la} == {lb}) ? {_u64(emask)} : 0ull)"
                        elif opcode == 0x11 and u_bit == 0:  # CMTST
                            lv = f"((({la} & {lb}) != 0ull) ? {_u64(emask)} : 0ull)"
                        elif opcode == 0x06 and u_bit == 1:  # CMHI (unsigned >)
                            lv = f"(({la} > {lb}) ? {_u64(emask)} : 0ull)"
                        elif opcode == 0x07 and u_bit == 1:  # CMHS (unsigned >=)
                            lv = f"(({la} >= {lb}) ? {_u64(emask)} : 0ull)"
                        elif opcode == 0x06 and u_bit == 0:  # CMGT (signed >)
                            lv = f"((({sty})({la}) > ({sty})({lb})) ? {_u64(emask)} : 0ull)"
                        elif opcode == 0x07 and u_bit == 0:  # CMGE (signed >=)
                            lv = f"((({sty})({la}) >= ({sty})({lb})) ? {_u64(emask)} : 0ull)"
                        elif opcode == 0x13 and u_bit == 0 and size < 3:
                            lv = f"(({la} * {lb}) & {_u64(emask)})"
                        elif opcode == 0x08:  # SSHL (u=0) / USHL (u=1)
                            if u_bit == 1:
                                lv = (
                                    f"(((int8_t)(uint8_t)({lb}) >= 0) "
                                    f"? (((uint32_t)(int8_t)(uint8_t)({lb}) >= {ebits}u) ? 0ull : (({la} << (uint32_t)(int8_t)(uint8_t)({lb})) & {_u64(emask)})) "
                                    f": (((uint32_t)(-(int32_t)(int8_t)(uint8_t)({lb})) >= {ebits}u) ? 0ull : ({la} >> (uint32_t)(-(int32_t)(int8_t)(uint8_t)({lb})))))"
                                )
                            else:
                                lv = (
                                    f"(((int8_t)(uint8_t)({lb}) >= 0) "
                                    f"? (((uint32_t)(int8_t)(uint8_t)({lb}) >= {ebits}u) ? 0ull : (({la} << (uint32_t)(int8_t)(uint8_t)({lb})) & {_u64(emask)})) "
                                    f": ((uint64_t)((({sty})({la})) >> ((((uint32_t)(-(int32_t)(int8_t)(uint8_t)({lb}))) >= {ebits}u) ? {ebits - 1}u : (uint32_t)(-(int32_t)(int8_t)(uint8_t)({lb})))) & {_u64(emask)}))"
                                )
                        else:
                            return unsupported(f"SIMD 3-same u={u_bit} op=0x{opcode:02x} size={size}")
                        lanes_c.append(f"{vname} |= ({lv} << {sh}u);")
                lanes_c.append(f"c->v_lo[{rd}] = _r0; c->v_hi[{rd}] = _r1;")
                return ok(["{ " + " ".join(lanes_c) + " }"])

        # 5d. SIMD Two-Reg Misc: NOT/MVN (u=1, size=0, op=0x05)
        if (word & 0x9F3E0C00) == 0x0E200800:
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            size = (word >> 22) & 0x3
            opcode = (word >> 12) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if u_bit == 1 and size == 0 and opcode == 0x05:  # NOT / MVN
                hi = f"~c->v_hi[{rn}]" if q_bit else "0ull"
                return ok([f"c->v_lo[{rd}] = ~c->v_lo[{rn}]; c->v_hi[{rd}] = {hi};"])

        # 5d-fp. SIMD Three-Same Floating-Point (FADD/FSUB/FMUL/FDIV/FMLA/FMLS/FMAX/FMIN on 2S/4S/2D)
        if (word & 0x9F200400) == 0x0E200400:
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            sz_bit = (word >> 22) & 1
            rm = (word >> 16) & 0x1F
            opcode = (word >> 11) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if not (sz_bit == 1 and q_bit == 0):
                op_kind = None
                if u_bit == 0 and opcode == 0x1A:
                    op_kind = "add" if ((word >> 23) & 1) == 0 else "sub"
                elif u_bit == 1 and opcode == 0x1B:
                    op_kind = "mul" if ((word >> 23) & 1) == 0 else None
                elif u_bit == 1 and opcode == 0x1F:
                    op_kind = "div" if ((word >> 23) & 1) == 0 else None
                elif u_bit == 0 and opcode == 0x19:
                    op_kind = "mla" if ((word >> 23) & 1) == 0 else "mls"
                elif u_bit == 0 and opcode == 0x1E:
                    op_kind = "max" if ((word >> 23) & 1) == 0 else "min"
                if op_kind is not None:
                    stmts = ["{ uint64_t _r0 = 0ull, _r1 = 0ull;"]
                    if sz_bit == 0:
                        # float32 lanes (2S or 4S)
                        halves = [0, 1] if q_bit else [0]
                        for h in halves:
                            hname = "v_lo" if h == 0 else "v_hi"
                            rname = "_r0" if h == 0 else "_r1"
                            for lane in (0, 1):
                                sh = lane * 32
                                stmts.append(
                                    f"union {{ float f; uint32_t u; }} _a{h}{lane}, _b{h}{lane}, _d{h}{lane}; "
                                    f"_a{h}{lane}.u = (uint32_t)(c->{hname}[{rn}] >> {sh}u); "
                                    f"_b{h}{lane}.u = (uint32_t)(c->{hname}[{rm}] >> {sh}u); "
                                    f"_d{h}{lane}.u = (uint32_t)(c->{hname}[{rd}] >> {sh}u); "
                                )
                                if op_kind == "add":
                                    expr = f"_a{h}{lane}.f + _b{h}{lane}.f"
                                elif op_kind == "sub":
                                    expr = f"_a{h}{lane}.f - _b{h}{lane}.f"
                                elif op_kind == "mul":
                                    expr = f"_a{h}{lane}.f * _b{h}{lane}.f"
                                elif op_kind == "div":
                                    expr = f"_a{h}{lane}.f / _b{h}{lane}.f"
                                elif op_kind == "mla":
                                    expr = f"_d{h}{lane}.f + (_a{h}{lane}.f * _b{h}{lane}.f)"
                                elif op_kind == "mls":
                                    expr = f"_d{h}{lane}.f - (_a{h}{lane}.f * _b{h}{lane}.f)"
                                elif op_kind == "max":
                                    expr = f"(_a{h}{lane}.f > _b{h}{lane}.f) ? _a{h}{lane}.f : _b{h}{lane}.f"
                                else:
                                    expr = f"(_a{h}{lane}.f < _b{h}{lane}.f) ? _a{h}{lane}.f : _b{h}{lane}.f"
                                stmts.append(f"_d{h}{lane}.f = {expr}; {rname} |= ((uint64_t)_d{h}{lane}.u << {sh}u);")
                    else:
                        # float64 lanes (2D)
                        for h, hname, rname in ((0, "v_lo", "_r0"), (1, "v_hi", "_r1")):
                            stmts.append(
                                f"union {{ double d; uint64_t u; }} _a{h}, _b{h}, _d{h}; "
                                f"_a{h}.u = c->{hname}[{rn}]; _b{h}.u = c->{hname}[{rm}]; _d{h}.u = c->{hname}[{rd}]; "
                            )
                            if op_kind == "add":
                                expr = f"_a{h}.d + _b{h}.d"
                            elif op_kind == "sub":
                                expr = f"_a{h}.d - _b{h}.d"
                            elif op_kind == "mul":
                                expr = f"_a{h}.d * _b{h}.d"
                            elif op_kind == "div":
                                expr = f"_a{h}.d / _b{h}.d"
                            elif op_kind == "mla":
                                expr = f"_d{h}.d + (_a{h}.d * _b{h}.d)"
                            elif op_kind == "mls":
                                expr = f"_d{h}.d - (_a{h}.d * _b{h}.d)"
                            elif op_kind == "max":
                                expr = f"(_a{h}.d > _b{h}.d) ? _a{h}.d : _b{h}.d"
                            else:
                                expr = f"(_a{h}.d < _b{h}.d) ? _a{h}.d : _b{h}.d"
                            stmts.append(f"_d{h}.d = {expr}; {rname} = _d{h}.u;")
                    stmts.append(f"c->v_lo[{rd}] = _r0; c->v_hi[{rd}] = _r1; }}")
                    return ok([" ".join(stmts)])

        # 5e. SIMD Extract (EXT)
        if (word & 0xBF208400) == 0x2E000000:
            q_bit = (word >> 30) & 1
            rm = (word >> 16) & 0x1F
            imm4 = (word >> 11) & 0xF
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if not q_bit:
                sh = (imm4 & 7) * 8
                if sh == 0:
                    return ok([f"c->v_lo[{rd}] = c->v_lo[{rn}]; c->v_hi[{rd}] = 0ull;"])
                return ok(
                    [
                        f"{{ uint64_t _lo = (c->v_lo[{rn}] >> {sh}u) | (c->v_lo[{rm}] << {64 - sh}u); "
                        f"c->v_lo[{rd}] = _lo; c->v_hi[{rd}] = 0ull; }}"
                    ]
                )
            if imm4 == 0:
                return ok([f"c->v_lo[{rd}] = c->v_lo[{rn}]; c->v_hi[{rd}] = c->v_hi[{rn}];"])
            if imm4 < 8:
                sh = imm4 * 8
                return ok(
                    [
                        f"{{ uint64_t _lo = (c->v_lo[{rn}] >> {sh}u) | (c->v_hi[{rn}] << {64 - sh}u); "
                        f"uint64_t _hi = (c->v_hi[{rn}] >> {sh}u) | (c->v_lo[{rm}] << {64 - sh}u); "
                        f"c->v_lo[{rd}] = _lo; c->v_hi[{rd}] = _hi; }}"
                    ]
                )
            if imm4 == 8:
                return ok([f"c->v_lo[{rd}] = c->v_hi[{rn}]; c->v_hi[{rd}] = c->v_lo[{rm}];"])
            sh = (imm4 - 8) * 8
            return ok(
                [
                    f"{{ uint64_t _lo = (c->v_hi[{rn}] >> {sh}u) | (c->v_lo[{rm}] << {64 - sh}u); "
                    f"uint64_t _hi = (c->v_lo[{rm}] >> {sh}u) | (c->v_hi[{rm}] << {64 - sh}u); "
                    f"c->v_lo[{rd}] = _lo; c->v_hi[{rd}] = _hi; }}"
                ]
            )

        # 5d-pair. AdvSIMD Scalar Pairwise: FADDP Sd, Vn.2S / FADDP Dd, Vn.2D
        if (word & 0xFFBFFC00) == 0x7E30D800:
            sz_bit = (word >> 22) & 1
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if sz_bit == 0:
                return ok(
                    [
                        f"{{ union {{ float f; uint32_t u; }} _a, _b, _r; "
                        f"_a.u = (uint32_t)c->v_lo[{rn}]; _b.u = (uint32_t)(c->v_lo[{rn}] >> 32); "
                        f"_r.f = _a.f + _b.f; c->v_lo[{rd}] = (uint64_t)_r.u; c->v_hi[{rd}] = 0ull; }}"
                    ]
                )
            return ok(
                [
                    f"{{ union {{ double d; uint64_t u; }} _a, _b, _r; "
                    f"_a.u = c->v_lo[{rn}]; _b.u = c->v_hi[{rn}]; "
                    f"_r.d = _a.d + _b.d; c->v_lo[{rd}] = _r.u; c->v_hi[{rd}] = 0ull; }}"
                ]
            )

        # 5d-shll. AdvSIMD Shift Left Long (SSHLL / USHLL / SSHLL2 / USHLL2)
        if (word & 0x9F80FC00) == 0x0F00A400:
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            immh = (word >> 19) & 0xF
            immb = (word >> 16) & 0x7
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            src_half = "v_hi" if q_bit else "v_lo"
            if immh & 0x4:  # 32 -> 64 (2S -> 2D)
                sh = ((immh & 0x3) << 3) | immb
                if u_bit == 0:
                    return ok(
                        [
                            f"{{ uint64_t _s = c->{src_half}[{rn}]; "
                            f"uint64_t _l0 = (uint64_t)(int64_t)(int32_t)(uint32_t)_s << {sh}u; "
                            f"uint64_t _l1 = (uint64_t)(int64_t)(int32_t)(uint32_t)(_s >> 32) << {sh}u; "
                            f"c->v_lo[{rd}] = _l0; c->v_hi[{rd}] = _l1; }}"
                        ]
                    )
                return ok(
                    [
                        f"{{ uint64_t _s = c->{src_half}[{rn}]; "
                        f"uint64_t _l0 = (uint64_t)(uint32_t)_s << {sh}u; "
                        f"uint64_t _l1 = (uint64_t)(uint32_t)(_s >> 32) << {sh}u; "
                        f"c->v_lo[{rd}] = _l0; c->v_hi[{rd}] = _l1; }}"
                    ]
                )
            if immh & 0x2:  # 16 -> 32 (4H -> 4S)
                sh = ((immh & 0x1) << 3) | immb
                cast = "(uint32_t)(int32_t)(int16_t)" if u_bit == 0 else "(uint32_t)"
                return ok(
                    [
                        f"{{ uint64_t _s = c->{src_half}[{rn}], _r0 = 0ull, _r1 = 0ull; "
                        f"_r0 |= (uint64_t)({cast}(uint16_t)(_s >> 0) << {sh}u); "
                        f"_r0 |= (uint64_t)({cast}(uint16_t)(_s >> 16) << {sh}u) << 32; "
                        f"_r1 |= (uint64_t)({cast}(uint16_t)(_s >> 32) << {sh}u); "
                        f"_r1 |= (uint64_t)({cast}(uint16_t)(_s >> 48) << {sh}u) << 32; "
                        f"c->v_lo[{rd}] = _r0; c->v_hi[{rd}] = _r1; }}"
                    ]
                )

        # 5d-vcvt. AdvSIMD Vector Shift-Immediate Fixed-Point SCVTF/UCVTF (0x0F00E400) & Vector SCVTF/UCVTF (0x0E21D800)
        if (word & 0x9F80FC00) == 0x0F00E400:
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            immh = (word >> 19) & 0xF
            immb = (word >> 16) & 0x7
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if immh & 0x8:  # 2D
                fbits = 128 - ((immh << 3) | immb)
                div_v = float(1 << fbits)
                cast = "(int64_t)" if u_bit == 0 else ""
                return ok(
                    [
                        f"{{ union {{ double d; uint64_t u; }} _r0, _r1; "
                        f"_r0.d = (double)({cast}c->v_lo[{rn}]) / {div_v:.1f}; "
                        f"_r1.d = (double)({cast}c->v_hi[{rn}]) / {div_v:.1f}; "
                        f"c->v_lo[{rd}] = _r0.u; c->v_hi[{rd}] = _r1.u; }}"
                    ]
                )
            if immh & 0x4:  # 2S / 4S
                fbits = 64 - ((immh << 3) | immb)
                div_v = float(1 << fbits)
                cast = "(int32_t)" if u_bit == 0 else ""
                stmts = ["{ uint64_t _r0 = 0ull, _r1 = 0ull;"]
                for h, hn, rn_v in ([(0, "v_lo", "_r0"), (1, "v_hi", "_r1")] if q_bit else [(0, "v_lo", "_r0")]):
                    for lane in (0, 1):
                        sh = lane * 32
                        stmts.append(
                            f"union {{ float f; uint32_t u; }} _u{h}{lane}; "
                            f"_u{h}{lane}.f = (float)((double)({cast}(uint32_t)(c->{hn}[{rn}] >> {sh}u)) / {div_v:.1f}); "
                            f"{rn_v} |= ((uint64_t)_u{h}{lane}.u << {sh}u);"
                        )
                stmts.append(f"c->v_lo[{rd}] = _r0; c->v_hi[{rd}] = _r1; }}")
                return ok([" ".join(stmts)])

        if (word & 0x9FBFFC00) == 0x0E21D800:  # Vector SCVTF / UCVTF (no fbits)
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            sz_bit = (word >> 22) & 1
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if sz_bit == 1 and q_bit == 1:
                cast = "(int64_t)" if u_bit == 0 else ""
                return ok(
                    [
                        f"{{ union {{ double d; uint64_t u; }} _r0, _r1; "
                        f"_r0.d = (double)({cast}c->v_lo[{rn}]); _r1.d = (double)({cast}c->v_hi[{rn}]); "
                        f"c->v_lo[{rd}] = _r0.u; c->v_hi[{rd}] = _r1.u; }}"
                    ]
                )
            if sz_bit == 0:
                cast = "(int32_t)" if u_bit == 0 else ""
                stmts = ["{ uint64_t _r0 = 0ull, _r1 = 0ull;"]
                for h, hn, rn_v in ([(0, "v_lo", "_r0"), (1, "v_hi", "_r1")] if q_bit else [(0, "v_lo", "_r0")]):
                    for lane in (0, 1):
                        sh = lane * 32
                        stmts.append(
                            f"union {{ float f; uint32_t u; }} _u{h}{lane}; "
                            f"_u{h}{lane}.f = (float)({cast}(uint32_t)(c->{hn}[{rn}] >> {sh}u)); "
                            f"{rn_v} |= ((uint64_t)_u{h}{lane}.u << {sh}u);"
                        )
                stmts.append(f"c->v_lo[{rd}] = _r0; c->v_hi[{rd}] = _r1; }}")
                return ok([" ".join(stmts)])

        # 5f-fixed. Fixed-Point Conversion between FP and Integer (SCVTF/UCVTF/FCVTZS/FCVTZU #fbits)
        if (word & 0x5F200000) == 0x1E000000:
            sf = (word >> 31) & 1
            ftype = (word >> 22) & 0x3
            rmode = (word >> 19) & 0x3
            opcode = (word >> 16) & 0x7
            scale = (word >> 10) & 0x3F
            fbits = 64 - scale
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if ftype in (0, 1) and rmode == 0 and opcode in (2, 3) and 1 <= fbits <= 64:
                src = (
                    f"(int64_t){_r64(rn)}" if (sf and opcode == 2) else (
                        _r64(rn) if (sf and opcode == 3) else (
                            f"(int32_t){_r32(rn)}" if opcode == 2 else _r32(rn)
                        )
                    )
                )
                div_val = float(1 << fbits)
                if ftype == 0:
                    return ok(
                        [
                            f"{{ union {{ float f; uint32_t u; }} _u; _u.f = (float)((double)({src}) / {div_val:.1f}); "
                            f"c->v_lo[{rd}] = (uint64_t)_u.u; c->v_hi[{rd}] = 0ull; }}"
                        ]
                    )
                return ok(
                    [
                        f"{{ union {{ double d; uint64_t u; }} _u; _u.d = (double)({src}) / {div_val:.1f}; "
                        f"c->v_lo[{rd}] = _u.u; c->v_hi[{rd}] = 0ull; }}"
                    ]
                )
            if ftype in (0, 1) and rmode == 3 and opcode in (0, 1) and 1 <= fbits <= 64:
                mul_val = float(1 << fbits)
                if ftype == 0:
                    ld = f"union {{ float f; uint32_t u; }} _u; _u.u = (uint32_t)c->v_lo[{rn}]; double _fv = (double)_u.f * {mul_val:.1f};"
                else:
                    ld = f"union {{ double d; uint64_t u; }} _u; _u.u = c->v_lo[{rn}]; double _fv = _u.d * {mul_val:.1f};"
                if sf:
                    cv = "(uint64_t)(int64_t)_fv" if opcode == 0 else "(uint64_t)_fv"
                    return ok([f"{{ {ld} {_w64(rd, cv)} }}"])
                cv = "(uint32_t)(int32_t)_fv" if opcode == 0 else "(uint32_t)_fv"
                return ok([f"{{ {ld} {_w32(rd, cv)} }}"])

        # 5f. Conversion between FP and Integer (FMOV GPR<->FP/Vec, SCVTF, UCVTF, FCVTZS, FCVTZU)
        if (word & 0x5F20FC00) == 0x1E200000:
            sf = (word >> 31) & 1
            s_bit = (word >> 29) & 1
            ftype = (word >> 22) & 0x3
            rmode = (word >> 19) & 0x3
            opcode = (word >> 16) & 0x7
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if s_bit != 0:
                return unsupported("FP-int conversion with S=1")
            if rmode == 0 and opcode == 6:  # FMOV Wd/Xd, Sn/Dn
                if sf == 0 and ftype == 0:
                    return ok([_w32(rd, f"(uint32_t)c->v_lo[{rn}]")])
                if sf == 1 and ftype == 1:
                    return ok([_w64(rd, f"c->v_lo[{rn}]")])
            if rmode == 0 and opcode == 7:  # FMOV Sd/Dd, Wn/Xn
                if sf == 0 and ftype == 0:
                    return ok([f"c->v_lo[{rd}] = (uint64_t){_r32(rn)}; c->v_hi[{rd}] = 0ull;"])
                if sf == 1 and ftype == 1:
                    return ok([f"c->v_lo[{rd}] = {_r64(rn)}; c->v_hi[{rd}] = 0ull;"])
            if rmode == 1 and ftype == 2 and sf == 1 and opcode == 6:  # FMOV Xd, Vn.D[1]
                return ok([_w64(rd, f"c->v_hi[{rn}]")])
            if rmode == 1 and ftype == 2 and sf == 1 and opcode == 7:  # FMOV Vd.D[1], Xn
                return ok([f"c->v_hi[{rd}] = {_r64(rn)};"])
            # SCVTF / UCVTF (rmode=0, opcode in (2, 3))
            if rmode == 0 and opcode in (2, 3) and ftype in (0, 1):
                src = (
                    f"(int64_t){_r64(rn)}" if (sf and opcode == 2) else (
                        _r64(rn) if (sf and opcode == 3) else (
                            f"(int32_t){_r32(rn)}" if opcode == 2 else _r32(rn)
                        )
                    )
                )
                if ftype == 0:
                    return ok(
                        [
                            f"{{ union {{ float f; uint32_t u; }} _u; _u.f = (float)({src}); "
                            f"c->v_lo[{rd}] = (uint64_t)_u.u; c->v_hi[{rd}] = 0ull; }}"
                        ]
                    )
                return ok(
                    [
                        f"{{ union {{ double d; uint64_t u; }} _u; _u.d = (double)({src}); "
                        f"c->v_lo[{rd}] = _u.u; c->v_hi[{rd}] = 0ull; }}"
                    ]
                )
            # FCVTZS / FCVTZU (rmode=3, opcode in (0, 1))
            if rmode == 3 and opcode in (0, 1) and ftype in (0, 1):
                if ftype == 0:
                    ld = f"union {{ float f; uint32_t u; }} _u; _u.u = (uint32_t)c->v_lo[{rn}]; double _fv = (double)_u.f;"
                else:
                    ld = f"union {{ double d; uint64_t u; }} _u; _u.u = c->v_lo[{rn}]; double _fv = _u.d;"
                if sf:
                    cv = "(uint64_t)(int64_t)_fv" if opcode == 0 else "(uint64_t)_fv"
                    return ok([f"{{ {ld} {_w64(rd, cv)} }}"])
                cv = "(uint32_t)(int32_t)_fv" if opcode == 0 else "(uint32_t)_fv"
                return ok([f"{{ {ld} {_w32(rd, cv)} }}"])

        # 5g. Scalar FP 1-source: FMOV Sd/Dd, Sn/Dn (plus FABS/FNEG/FCVT)
        if (word & 0x5F207C00) == 0x1E204000:
            ftype = (word >> 22) & 0x3
            opcode = (word >> 15) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if opcode == 0 and ftype in (0, 1):  # FMOV reg
                mask = " & 0xFFFFFFFFull" if ftype == 0 else ""
                return ok([f"c->v_lo[{rd}] = c->v_lo[{rn}]{mask}; c->v_hi[{rd}] = 0ull;"])
            if opcode == 1 and ftype in (0, 1):  # FABS
                mask = "0x7FFFFFFFull" if ftype == 0 else "0x7FFFFFFFFFFFFFFFull"
                return ok([f"c->v_lo[{rd}] = c->v_lo[{rn}] & {mask}; c->v_hi[{rd}] = 0ull;"])
            if opcode == 2 and ftype in (0, 1):  # FNEG
                if ftype == 0:
                    return ok([f"c->v_lo[{rd}] = (c->v_lo[{rn}] ^ 0x80000000ull) & 0xFFFFFFFFull; c->v_hi[{rd}] = 0ull;"])
                return ok([f"c->v_lo[{rd}] = c->v_lo[{rn}] ^ 0x8000000000000000ull; c->v_hi[{rd}] = 0ull;"])
            if opcode == 3 and ftype in (0, 1):  # FSQRT
                if ftype == 0:
                    return ok(
                        [
                            f"{{ union {{ float f; uint32_t u; }} _s, _d; _s.u = (uint32_t)c->v_lo[{rn}]; "
                            f"_d.f = __builtin_sqrtf(_s.f); c->v_lo[{rd}] = (uint64_t)_d.u; c->v_hi[{rd}] = 0ull; }}"
                        ]
                    )
                return ok(
                    [
                        f"{{ union {{ double d; uint64_t u; }} _s, _d; _s.u = c->v_lo[{rn}]; "
                        f"_d.d = __builtin_sqrt(_s.d); c->v_lo[{rd}] = _d.u; c->v_hi[{rd}] = 0ull; }}"
                    ]
                )
            if opcode == 5 and ftype == 0:  # FCVT Dd, Sn
                return ok(
                    [
                        f"{{ union {{ float f; uint32_t u; }} _s; union {{ double d; uint64_t u; }} _d; "
                        f"_s.u = (uint32_t)c->v_lo[{rn}]; _d.d = (double)_s.f; c->v_lo[{rd}] = _d.u; c->v_hi[{rd}] = 0ull; }}"
                    ]
                )
            if opcode == 4 and ftype == 1:  # FCVT Sd, Dn
                return ok(
                    [
                        f"{{ union {{ double d; uint64_t u; }} _s; union {{ float f; uint32_t u; }} _d; "
                        f"_s.u = c->v_lo[{rn}]; _d.f = (float)_s.d; c->v_lo[{rd}] = (uint64_t)_d.u; c->v_hi[{rd}] = 0ull; }}"
                    ]
                )

        # 5h. Scalar FP Immediate: FMOV Sd/Dd, #imm
        if (word & 0x5F201C00) == 0x1E201000:
            ftype = (word >> 22) & 0x3
            imm8 = (word >> 13) & 0xFF
            rd = word & 0x1F
            if ftype == 0:
                return ok([f"c->v_lo[{rd}] = {_u64(_vfp_expand_imm32(imm8))}; c->v_hi[{rd}] = 0ull;"])
            if ftype == 1:
                return ok([f"c->v_lo[{rd}] = {_u64(_vfp_expand_imm64(imm8))}; c->v_hi[{rd}] = 0ull;"])

        # 5i. Scalar FP 2-source: FMUL / FDIV / FADD / FSUB
        if (word & 0x5F200C00) == 0x1E200800:
            ftype = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            opcode = (word >> 12) & 0xF
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            op_map = {0: "*", 1: "/", 2: "+", 3: "-"}
            if ftype in (0, 1) and opcode in op_map:
                sym = op_map[opcode]
                if ftype == 0:
                    return ok(
                        [
                            f"{{ union {{ float f; uint32_t u; }} _a, _b, _r; "
                            f"_a.u = (uint32_t)c->v_lo[{rn}]; _b.u = (uint32_t)c->v_lo[{rm}]; "
                            f"_r.f = _a.f {sym} _b.f; c->v_lo[{rd}] = (uint64_t)_r.u; c->v_hi[{rd}] = 0ull; }}"
                        ]
                    )
                return ok(
                    [
                        f"{{ union {{ double d; uint64_t u; }} _a, _b, _r; "
                        f"_a.u = c->v_lo[{rn}]; _b.u = c->v_lo[{rm}]; "
                        f"_r.d = _a.d {sym} _b.d; c->v_lo[{rd}] = _r.u; c->v_hi[{rd}] = 0ull; }}"
                    ]
                )

            if ftype in (0, 1) and opcode == 8:  # FNMUL
                if ftype == 0:
                    return ok(
                        [
                            f"{{ union {{ float f; uint32_t u; }} _a, _b, _r; "
                            f"_a.u = (uint32_t)c->v_lo[{rn}]; _b.u = (uint32_t)c->v_lo[{rm}]; "
                            f"_r.f = -(_a.f * _b.f); c->v_lo[{rd}] = (uint64_t)_r.u; c->v_hi[{rd}] = 0ull; }}"
                        ]
                    )
                return ok(
                    [
                        f"{{ union {{ double d; uint64_t u; }} _a, _b, _r; "
                        f"_a.u = c->v_lo[{rn}]; _b.u = c->v_lo[{rm}]; "
                        f"_r.d = -(_a.d * _b.d); c->v_lo[{rd}] = _r.u; c->v_hi[{rd}] = 0ull; }}"
                    ]
                )

            if ftype in (0, 1) and opcode in (4, 5, 6, 7):  # FMAX / FMIN / FMAXNM / FMINNM
                is_max = opcode in (4, 6)
                cmp_s = ">" if is_max else "<"
                if ftype == 0:
                    return ok(
                        [
                            f"{{ union {{ float f; uint32_t u; }} _a, _b, _r; "
                            f"_a.u = (uint32_t)c->v_lo[{rn}]; _b.u = (uint32_t)c->v_lo[{rm}]; "
                            f"_r.f = (_a.f {cmp_s} _b.f) ? _a.f : _b.f; c->v_lo[{rd}] = (uint64_t)_r.u; c->v_hi[{rd}] = 0ull; }}"
                        ]
                    )
                return ok(
                    [
                        f"{{ union {{ double d; uint64_t u; }} _a, _b, _r; "
                        f"_a.u = c->v_lo[{rn}]; _b.u = c->v_lo[{rm}]; "
                        f"_r.d = (_a.d {cmp_s} _b.d) ? _a.d : _b.d; c->v_lo[{rd}] = _r.u; c->v_hi[{rd}] = 0ull; }}"
                    ]
                )

        # 5i-fma. Scalar FP 3-source: FMADD / FMSUB / FNMADD / FNMSUB
        if (word & 0x5F000000) == 0x1F000000:
            ftype = (word >> 22) & 0x3
            o1 = (word >> 21) & 1
            rm = (word >> 16) & 0x1F
            o0 = (word >> 15) & 1
            ra = (word >> 10) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if ftype in (0, 1):
                if ftype == 0:
                    expr = {
                        (0, 0): "_c.f + (_a.f * _b.f)",
                        (0, 1): "_c.f - (_a.f * _b.f)",
                        (1, 0): "-_c.f - (_a.f * _b.f)",
                        (1, 1): "-_c.f + (_a.f * _b.f)",
                    }[(o1, o0)]
                    return ok(
                        [
                            f"{{ union {{ float f; uint32_t u; }} _a, _b, _c, _r; "
                            f"_a.u = (uint32_t)c->v_lo[{rn}]; _b.u = (uint32_t)c->v_lo[{rm}]; _c.u = (uint32_t)c->v_lo[{ra}]; "
                            f"_r.f = {expr}; c->v_lo[{rd}] = (uint64_t)_r.u; c->v_hi[{rd}] = 0ull; }}"
                        ]
                    )
                expr = {
                    (0, 0): "_c.d + (_a.d * _b.d)",
                    (0, 1): "_c.d - (_a.d * _b.d)",
                    (1, 0): "-_c.d - (_a.d * _b.d)",
                    (1, 1): "-_c.d + (_a.d * _b.d)",
                }[(o1, o0)]
                return ok(
                    [
                        f"{{ union {{ double d; uint64_t u; }} _a, _b, _c, _r; "
                        f"_a.u = c->v_lo[{rn}]; _b.u = c->v_lo[{rm}]; _c.u = c->v_lo[{ra}]; "
                        f"_r.d = {expr}; c->v_lo[{rd}] = _r.u; c->v_hi[{rd}] = 0ull; }}"
                    ]
                )

        # 5j. Scalar FP Compare: FCMP / FCMPE
        if (word & 0x5F203C07) == 0x1E202000:
            ftype = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            rn = (word >> 5) & 0x1F
            is_zero = (word >> 3) & 1
            if ftype in (0, 1):
                if ftype == 0:
                    prep = (
                        f"union {{ float f; uint32_t u; }} _a, _b; _a.u = (uint32_t)c->v_lo[{rn}]; "
                        + ("_b.f = 0.0f;" if is_zero else f"_b.u = (uint32_t)c->v_lo[{rm}];")
                        + " double _da = (double)_a.f, _db = (double)_b.f;"
                    )
                else:
                    prep = (
                        f"union {{ double d; uint64_t u; }} _a, _b; _a.u = c->v_lo[{rn}]; "
                        + ("_b.d = 0.0;" if is_zero else f"_b.u = c->v_lo[{rm}];")
                        + " double _da = _a.d, _db = _b.d;"
                    )
                return ok(
                    [
                        f"{{ {prep} if (_da == _db) c->nzcv = A64_FLAG_Z | A64_FLAG_C; "
                        f"else if (_da < _db) c->nzcv = A64_FLAG_N; "
                        f"else if (_da > _db) c->nzcv = A64_FLAG_C; "
                        f"else c->nzcv = A64_FLAG_C | A64_FLAG_V; }}"
                    ]
                )

        # 5k. Scalar FP Conditional Select: FCSEL
        if (word & 0x5F200C00) == 0x1E200C00:
            ftype = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            cond = (word >> 12) & 0xF
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if ftype in (0, 1):
                mask = " & 0xFFFFFFFFull" if ftype == 0 else ""
                return ok(
                    [
                        f"c->v_lo[{rd}] = (a64_cond(c, {cond}) ? c->v_lo[{rn}] : c->v_lo[{rm}]){mask}; c->v_hi[{rd}] = 0ull;"
                    ]
                )

        # 5k2. Scalar FP Conditional Compare: FCCMP / FCCMPE
        if (word & 0x5F200C00) == 0x1E200400:
            ftype = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            cond = (word >> 12) & 0xF
            rn = (word >> 5) & 0x1F
            nzcv = word & 0xF
            if ftype in (0, 1):
                if ftype == 0:
                    prep = (
                        f"union {{ float f; uint32_t u; }} _a, _b; _a.u = (uint32_t)c->v_lo[{rn}]; "
                        f"_b.u = (uint32_t)c->v_lo[{rm}]; double _da = (double)_a.f, _db = (double)_b.f;"
                    )
                else:
                    prep = (
                        f"union {{ double d; uint64_t u; }} _a, _b; _a.u = c->v_lo[{rn}]; "
                        f"_b.u = c->v_lo[{rm}]; double _da = _a.d, _db = _b.d;"
                    )
                return ok(
                    [
                        f"if (a64_cond(c, {cond})) {{ {prep} "
                        f"if (_da == _db) c->nzcv = A64_FLAG_Z | A64_FLAG_C; "
                        f"else if (_da < _db) c->nzcv = A64_FLAG_N; "
                        f"else if (_da > _db) c->nzcv = A64_FLAG_C; "
                        f"else c->nzcv = A64_FLAG_C | A64_FLAG_V; }} "
                        f"else {{ c->nzcv = {_u32(nzcv << 28)}; }}"
                    ]
                )

        # 5l. Advanced SIMD Scalar Shift by Immediate: SHL / SSHR / USHR (64-bit Dn)
        if (word & 0xDF800400) == 0x5F000400:
            u_bit = (word >> 29) & 1
            immh = (word >> 19) & 0xF
            immb = (word >> 16) & 0x7
            opcode = (word >> 11) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if (immh & 0x8) != 0:
                if u_bit == 0 and opcode == 0b01010:  # SHL Dd, Dn, #shift
                    sh = ((immh & 7) << 3) | immb
                    return ok([f"c->v_lo[{rd}] = (c->v_lo[{rn}] << {sh}u); c->v_hi[{rd}] = 0ull;"])
                if opcode == 0b00000:  # SSHR (u=0) / USHR (u=1) Dd, Dn, #shift
                    sh = 128 - ((immh << 3) | immb)
                    if u_bit == 1:
                        expr = f"(c->v_lo[{rn}] >> {sh}u)" if sh < 64 else "0ull"
                    else:
                        expr = f"(uint64_t)((int64_t)c->v_lo[{rn}] >> {sh}u)" if sh < 64 else f"(uint64_t)((int64_t)c->v_lo[{rn}] >> 63)"
                    return ok([f"c->v_lo[{rd}] = {expr}; c->v_hi[{rd}] = 0ull;"])

        # 5m. Advanced SIMD Table Lookup: TBL / TBX (8B or 16B, 1..4 table registers)
        if (word & 0xBFE09C00) == 0x0E000000:
            q_bit = (word >> 30) & 1
            rm = (word >> 16) & 0x1F
            tlen = ((word >> 13) & 0x3) + 1
            is_tbx = (word >> 12) & 1
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            nbytes = 16 if q_bit else 8
            tbl_inits = []
            for k in range(tlen):
                rk = (rn + k) & 31
                tbl_inits.append(
                    f"for (int _j = 0; _j < 8; ++_j) {{ _tbl[{k * 16} + _j] = (uint8_t)(c->v_lo[{rk}] >> (_j * 8)); "
                    f"_tbl[{k * 16 + 8} + _j] = (uint8_t)(c->v_hi[{rk}] >> (_j * 8)); }}"
                )
            fallback_expr = "_dst[_i]" if is_tbx else "0u"
            return ok(
                [
                    f"{{ uint8_t _tbl[{tlen * 16}]; uint8_t _idx[16]; uint8_t _dst[16]; "
                    + " ".join(tbl_inits)
                    + f" for (int _j = 0; _j < 8; ++_j) {{ _idx[_j] = (uint8_t)(c->v_lo[{rm}] >> (_j * 8)); "
                    + f"_idx[8 + _j] = (uint8_t)(c->v_hi[{rm}] >> (_j * 8)); "
                    + f"_dst[_j] = (uint8_t)(c->v_lo[{rd}] >> (_j * 8)); _dst[8 + _j] = (uint8_t)(c->v_hi[{rd}] >> (_j * 8)); }} "
                    + "uint64_t _rlo = 0ull, _rhi = 0ull; "
                    + f"for (int _i = 0; _i < {nbytes}; ++_i) {{ uint8_t _v = (_idx[_i] < {tlen * 16}u) ? _tbl[_idx[_i]] : {fallback_expr}; "
                    + "if (_i < 8) _rlo |= ((uint64_t)_v << (_i * 8)); else _rhi |= ((uint64_t)_v << ((_i - 8) * 8)); } "
                    + f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = _rhi; }}"
                ]
            )

        # 5n. Advanced SIMD Permute: UZP1/TRN1/ZIP1/UZP2/TRN2/ZIP2
        if (word & 0xBF208C00) == 0x0E000800:
            q_bit = (word >> 30) & 1
            size = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            opcode = (word >> 12) & 0x7
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if size <= 3 and not (q_bit == 0 and size == 3) and opcode in (1, 2, 3, 5, 6, 7):
                eb = 1 << size
                nbytes = 16 if q_bit else 8
                nelem = nbytes // eb
                half = nelem // 2
                # Build element-index mapping: (src_is_rm, src_elem_idx) for each dst elem i
                pairs = []
                for i in range(nelem):
                    if opcode == 3:  # ZIP1
                        pairs.append((i & 1, i >> 1))
                    elif opcode == 7:  # ZIP2
                        pairs.append((i & 1, half + (i >> 1)))
                    elif opcode == 1:  # UZP1
                        pairs.append((0 if i < half else 1, (i if i < half else i - half) * 2))
                    elif opcode == 5:  # UZP2
                        pairs.append((0 if i < half else 1, (i if i < half else i - half) * 2 + 1))
                    elif opcode == 2:  # TRN1
                        pairs.append((i & 1, i & ~1))
                    else:  # TRN2 (opcode == 6)
                        pairs.append((i & 1, (i & ~1) + 1))
                copies = []
                for di, (is_m, si) in enumerate(pairs):
                    src = "_b" if is_m else "_a"
                    for b in range(eb):
                        copies.append(f"_r[{di * eb + b}] = {src}[{si * eb + b}];")
                return ok(
                    [
                        f"{{ uint8_t _a[16], _b[16], _r[16]; "
                        f"for (int _j = 0; _j < 8; ++_j) {{ "
                        f"_a[_j] = (uint8_t)(c->v_lo[{rn}] >> (_j * 8)); _a[8+_j] = (uint8_t)(c->v_hi[{rn}] >> (_j * 8)); "
                        f"_b[_j] = (uint8_t)(c->v_lo[{rm}] >> (_j * 8)); _b[8+_j] = (uint8_t)(c->v_hi[{rm}] >> (_j * 8)); "
                        f"_r[_j] = 0u; _r[8+_j] = 0u; }} "
                        + " ".join(copies)
                        + f" uint64_t _rlo = 0ull, _rhi = 0ull; "
                        f"for (int _j = 0; _j < 8; ++_j) {{ _rlo |= ((uint64_t)_r[_j] << (_j * 8)); _rhi |= ((uint64_t)_r[8+_j] << (_j * 8)); }} "
                        f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = _rhi; }}"
                    ]
                )

        # 5o. Advanced SIMD Pairwise Integer Min/Max: SMAXP / SMINP / UMAXP / UMINP
        if (word & 0x9F20FC00) == 0x0E20A400:
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            size = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            is_min = (word >> 10) & 1
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if size in (0, 1, 2):
                eb = 1 << size
                nbytes = 16 if q_bit else 8
                nelem = nbytes // eb
                half = nelem // 2
                uty = {0: "uint8_t", 1: "uint16_t", 2: "uint32_t"}[size]
                sty = {0: "int8_t", 1: "int16_t", 2: "int32_t"}[size]
                ty = uty if u_bit else sty
                cmp_op = "<" if is_min else ">"
                steps = []
                for di in range(nelem):
                    src = "_b" if di >= half else "_a"
                    si = (di - half) if di >= half else di
                    i0 = 2 * si
                    i1 = 2 * si + 1
                    steps.append(
                        f"{{ {ty} _e0 = ({ty})({src}[{i0}]); {ty} _e1 = ({ty})({src}[{i1}]); "
                        f"_r[{di}] = ({uty})((_e0 {cmp_op} _e1) ? _e0 : _e1); }}"
                    )
                bits = eb * 8
                mask = (1 << bits) - 1
                el_per_64 = 64 // bits
                unpack_a = " ".join(
                    f"_a[{k}] = ({uty})((c->v_lo[{rn}] >> {(k * bits)}) & 0x{mask:x}ull);" if k < el_per_64
                    else f"_a[{k}] = ({uty})((c->v_hi[{rn}] >> {((k - el_per_64) * bits)}) & 0x{mask:x}ull);"
                    for k in range(nelem)
                )
                unpack_b = " ".join(
                    f"_b[{k}] = ({uty})((c->v_lo[{rm}] >> {(k * bits)}) & 0x{mask:x}ull);" if k < el_per_64
                    else f"_b[{k}] = ({uty})((c->v_hi[{rm}] >> {((k - el_per_64) * bits)}) & 0x{mask:x}ull);"
                    for k in range(nelem)
                )
                pack_r = " ".join(
                    f"_rlo |= ((uint64_t)_r[{k}] << {(k * bits)});" if k < el_per_64
                    else f"_rhi |= ((uint64_t)_r[{k}] << {((k - el_per_64) * bits)});"
                    for k in range(nelem)
                )
                return ok(
                    [
                        f"{{ {uty} _a[{nelem}], _b[{nelem}], _r[{nelem}]; "
                        f"{unpack_a} {unpack_b} "
                        + " ".join(steps)
                        + f" uint64_t _rlo = 0ull, _rhi = 0ull; {pack_r} "
                        f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = _rhi; }}"
                    ]
                )

        # 5p. Advanced SIMD Scalar Int<->FP Convert: SCVTF / UCVTF / FCVTZS / FCVTZU (Dd/Sd)
        if (word & 0xDFBFFC00) == 0x5E21D800:  # SCVTF (u=0) / UCVTF (u=1)
            u_bit = (word >> 29) & 1
            sz = (word >> 22) & 1
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if sz == 1:
                cast_e = f"(double)c->v_lo[{rn}]" if u_bit else f"(double)(int64_t)c->v_lo[{rn}]"
                return ok([f"{{ union {{ double d; uint64_t u; }} _r; _r.d = {cast_e}; c->v_lo[{rd}] = _r.u; c->v_hi[{rd}] = 0ull; }}"])
            cast_e = f"(float)(uint32_t)c->v_lo[{rn}]" if u_bit else f"(float)(int32_t)(uint32_t)c->v_lo[{rn}]"
            return ok([f"{{ union {{ float f; uint32_t u; }} _r; _r.f = {cast_e}; c->v_lo[{rd}] = (uint64_t)_r.u; c->v_hi[{rd}] = 0ull; }}"])

        if (word & 0xDFBFFC00) == 0x5EA1B800:  # FCVTZS (u=0) / FCVTZU (u=1), zero-UB IEEE-754 saturation
            u_bit = (word >> 29) & 1
            sz = (word >> 22) & 1
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if sz == 1:
                if u_bit:
                    conv = "uint64_t _iv = (!(_a.d > 0.0)) ? 0ull : ((_a.d >= 18446744073709551616.0) ? 0xFFFFFFFFFFFFFFFFull : (uint64_t)_a.d);"
                else:
                    conv = "uint64_t _iv = (!(_a.d == _a.d)) ? 0ull : ((_a.d >= 9223372036854775808.0) ? 0x7FFFFFFFFFFFFFFFull : ((_a.d <= -9223372036854775808.0) ? 0x8000000000000000ull : (uint64_t)(int64_t)_a.d));"
                return ok([f"{{ union {{ double d; uint64_t u; }} _a; _a.u = c->v_lo[{rn}]; {conv} c->v_lo[{rd}] = _iv; c->v_hi[{rd}] = 0ull; }}"])
            if u_bit:
                conv = "uint32_t _iv = (!(_a.f > 0.0f)) ? 0u : ((_a.f >= 4294967296.0f) ? 0xFFFFFFFFu : (uint32_t)_a.f);"
            else:
                conv = "uint32_t _iv = (!(_a.f == _a.f)) ? 0u : ((_a.f >= 2147483648.0f) ? 0x7FFFFFFFu : ((_a.f <= -2147483648.0f) ? 0x80000000u : (uint32_t)(int32_t)_a.f));"
            return ok([f"{{ union {{ float f; uint32_t u; }} _a; _a.u = (uint32_t)c->v_lo[{rn}]; {conv} c->v_lo[{rd}] = (uint64_t)_iv; c->v_hi[{rd}] = 0ull; }}"])

        # 5q. Advanced SIMD Scalar UQSUB (saturating unsigned subtract: B/H/S/D)
        if (word & 0xFF20FC00) == 0x7E202C00:
            size = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            bits = 8 << size
            mask = (1 << bits) - 1
            return ok([
                f"{{ uint64_t _a = c->v_lo[{rn}] & 0x{mask:x}ull, _b = c->v_lo[{rm}] & 0x{mask:x}ull; "
                f"c->v_lo[{rd}] = (_a > _b) ? (_a - _b) : 0ull; c->v_hi[{rd}] = 0ull; }}"
            ])

        # 5r. Advanced SIMD CNT (per-byte popcount: 8B / 16B)
        if (word & 0xBFFFFC00) == 0x0E205800:
            q_bit = (word >> 30) & 1
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            nbytes = 16 if q_bit else 8
            return ok([
                f"{{ uint64_t _rlo = 0ull, _rhi = 0ull; "
                f"for (int _i = 0; _i < {nbytes}; ++_i) {{ "
                f"uint8_t _b = (uint8_t)(((_i < 8) ? c->v_lo[{rn}] : c->v_hi[{rn}]) >> ((_i & 7) * 8)); "
                f"uint8_t _c = 0u; while (_b) {{ _c += (_b & 1u); _b >>= 1; }} "
                f"if (_i < 8) _rlo |= ((uint64_t)_c << (_i * 8)); else _rhi |= ((uint64_t)_c << ((_i - 8) * 8)); }} "
                f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = _rhi; }}"
            ])

        # 5s. Advanced SIMD ADDV (across-vector sum: 8B/16B/4H/8H/4S)
        if (word & 0xBF3FFC00) == 0x0E31B800:
            q_bit = (word >> 30) & 1
            size = (word >> 22) & 0x3
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if size in (0, 1, 2):
                bits = 8 << size
                mask = (1 << bits) - 1
                nelem = (128 if q_bit else 64) // bits
                el_per_64 = 64 // bits
                return ok([
                    f"{{ uint64_t _sum = 0ull; "
                    f"for (int _i = 0; _i < {nelem}; ++_i) {{ "
                    f"uint64_t _w = (_i < {el_per_64}) ? c->v_lo[{rn}] : c->v_hi[{rn}]; "
                    f"_sum += (_w >> ((_i % {el_per_64}) * {bits})) & 0x{mask:x}ull; }} "
                    f"c->v_lo[{rd}] = _sum & 0x{mask:x}ull; c->v_hi[{rd}] = 0ull; }}"
                ])

        # 5t. Advanced SIMD REV32 (reverse elements within 32-bit lanes)
        if (word & 0xBF3FFC00) == 0x2E200800:
            q_bit = (word >> 30) & 1
            size = (word >> 22) & 0x3
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if size in (0, 1):
                nwords = 4 if q_bit else 2
                if size == 0:
                    swap_e = "((_w & 0xFFu) << 24) | ((_w & 0xFF00u) << 8) | ((_w >> 8) & 0xFF00u) | ((_w >> 24) & 0xFFu)"
                else:
                    swap_e = "((_w & 0xFFFFu) << 16) | ((_w >> 16) & 0xFFFFu)"
                return ok([
                    f"{{ uint64_t _rlo = 0ull, _rhi = 0ull; "
                    f"for (int _i = 0; _i < {nwords}; ++_i) {{ "
                    f"uint32_t _w = (uint32_t)(((_i < 2) ? c->v_lo[{rn}] : c->v_hi[{rn}]) >> ((_i & 1) * 32)); "
                    f"uint32_t _s = {swap_e}; "
                    f"if (_i < 2) _rlo |= ((uint64_t)_s << ((_i & 1) * 32)); else _rhi |= ((uint64_t)_s << ((_i & 1) * 32)); }} "
                    f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = _rhi; }}"
                ])

        # 5u. Advanced SIMD Vector Shift Right by Immediate: SSHR / USHR
        if (word & 0x9F80FC00) == 0x0F000400:
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            immh = (word >> 19) & 0xF
            immb = (word >> 16) & 0x7
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if immh != 0:
                if immh & 8:
                    bits = 64
                elif immh & 4:
                    bits = 32
                elif immh & 2:
                    bits = 16
                else:
                    bits = 8
                sh = (bits * 2) - ((immh << 3) | immb)
                mask = (1 << bits) - 1
                nelem = (128 if q_bit else 64) // bits
                el_per_64 = 64 // bits
                sty = {8: "int8_t", 16: "int16_t", 32: "int32_t", 64: "int64_t"}[bits]
                if u_bit:
                    sh_e = f"(_v >> {sh}u)" if sh < bits else "0ull"
                else:
                    sh_e = f"((uint64_t)(({sty})_v >> {sh}u) & 0x{mask:x}ull)" if sh < bits else f"((uint64_t)(({sty})_v >> {bits - 1}) & 0x{mask:x}ull)"
                return ok([
                    f"{{ uint64_t _rlo = 0ull, _rhi = 0ull; "
                    f"for (int _i = 0; _i < {nelem}; ++_i) {{ "
                    f"uint64_t _w = (_i < {el_per_64}) ? c->v_lo[{rn}] : c->v_hi[{rn}]; "
                    f"uint64_t _v = (_w >> ((_i % {el_per_64}) * {bits})) & 0x{mask:x}ull; "
                    f"uint64_t _o = {sh_e}; "
                    f"if (_i < {el_per_64}) _rlo |= (_o << ((_i % {el_per_64}) * {bits})); else _rhi |= (_o << ((_i % {el_per_64}) * {bits})); }} "
                    f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = _rhi; }}"
                ])

        # 5v. Advanced SIMD Vector FNEG (2S / 4S / 2D)
        if (word & 0xBFBFFC00) == 0x2EA0F800:
            q_bit = (word >> 30) & 1
            sz = (word >> 22) & 1
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if sz == 1 and q_bit == 1:
                return ok([f"c->v_lo[{rd}] = c->v_lo[{rn}] ^ 0x8000000000000000ull; c->v_hi[{rd}] = c->v_hi[{rn}] ^ 0x8000000000000000ull;"])
            if sz == 0:
                hi_e = f"c->v_hi[{rn}] ^ 0x8000000080000000ull" if q_bit else "0ull"
                return ok([f"c->v_lo[{rd}] = c->v_lo[{rn}] ^ 0x8000000080000000ull; c->v_hi[{rd}] = {hi_e};"])

        # 5w. Scalar FP Round to Integral: FRINTN(8) / FRINTP(9) / FRINTM(10) / FRINTZ(11) / FRINTA(12) / FRINTX(14) / FRINTI(15)
        if (word & 0xFF207C00) == 0x1E204000:
            ftype = (word >> 22) & 0x3
            op_r = (word >> 15) & 0x3F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if ftype in (0, 1) and op_r in (8, 9, 10, 11, 12, 14, 15):
                if ftype == 1:
                    if op_r == 10:  # FRINTM (floor)
                        body_r = "_r.d = (_a.d < _td) ? (double)(_t - 1) : _td;"
                    elif op_r == 9:  # FRINTP (ceil)
                        body_r = "_r.d = (_a.d > _td) ? (double)(_t + 1) : _td;"
                    elif op_r == 11:  # FRINTZ (trunc)
                        body_r = "_r.d = _td;"
                    elif op_r == 12:  # FRINTA (ties away)
                        body_r = "_r.d = (_a.d >= 0.0) ? (double)(int64_t)(_a.d + 0.5) : (double)(int64_t)(_a.d - 0.5);"
                    else:  # FRINTN / FRINTX / FRINTI (ties to even)
                        body_r = (
                            "double _rem = _a.d - _td; "
                            "if (_rem > 0.5) _r.d = (double)(_t + 1); "
                            "else if (_rem < -0.5) _r.d = (double)(_t - 1); "
                            "else if (_rem == 0.5) _r.d = ((_t & 1) ? (double)(_t + 1) : _td); "
                            "else if (_rem == -0.5) _r.d = ((_t & 1) ? (double)(_t - 1) : _td); "
                            "else _r.d = _td;"
                        )
                    return ok([
                        f"{{ union {{ double d; uint64_t u; }} _a, _r; _a.u = c->v_lo[{rn}]; "
                        f"if (!(_a.d == _a.d) || _a.d >= 4503599627370496.0 || _a.d <= -4503599627370496.0) {{ _r.u = _a.u; }} "
                        f"else {{ int64_t _t = (int64_t)_a.d; double _td = (double)_t; {body_r} "
                        f"if (_r.d == 0.0) _r.u = _a.u & 0x8000000000000000ull; }} "
                        f"c->v_lo[{rd}] = _r.u; c->v_hi[{rd}] = 0ull; }}"
                    ])
                else:
                    if op_r == 10:
                        body_r = "_r.f = (_a.f < _tf) ? (float)(_t - 1) : _tf;"
                    elif op_r == 9:
                        body_r = "_r.f = (_a.f > _tf) ? (float)(_t + 1) : _tf;"
                    elif op_r == 11:
                        body_r = "_r.f = _tf;"
                    elif op_r == 12:
                        body_r = "_r.f = (_a.f >= 0.0f) ? (float)(int32_t)(_a.f + 0.5f) : (float)(int32_t)(_a.f - 0.5f);"
                    else:
                        body_r = (
                            "float _rem = _a.f - _tf; "
                            "if (_rem > 0.5f) _r.f = (float)(_t + 1); "
                            "else if (_rem < -0.5f) _r.f = (float)(_t - 1); "
                            "else if (_rem == 0.5f) _r.f = ((_t & 1) ? (float)(_t + 1) : _tf); "
                            "else if (_rem == -0.5f) _r.f = ((_t & 1) ? (float)(_t - 1) : _tf); "
                            "else _r.f = _tf;"
                        )
                    return ok([
                        f"{{ union {{ float f; uint32_t u; }} _a, _r; _a.u = (uint32_t)c->v_lo[{rn}]; "
                        f"if (!(_a.f == _a.f) || _a.f >= 8388608.0f || _a.f <= -8388608.0f) {{ _r.u = _a.u; }} "
                        f"else {{ int32_t _t = (int32_t)_a.f; float _tf = (float)_t; {body_r} "
                        f"if (_r.f == 0.0f) _r.u = _a.u & 0x80000000u; }} "
                        f"c->v_lo[{rd}] = (uint64_t)_r.u; c->v_hi[{rd}] = 0ull; }}"
                    ])

        # 5x. Advanced SIMD Scalar DUP (element): MOV B/H/S/D, Vn.<Ts>[idx]
        if (word & 0xFFE0FC00) == 0x5E000400:
            imm5 = (word >> 16) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if imm5 != 0:
                if imm5 & 1:
                    ebits, idx = 8, imm5 >> 1
                elif imm5 & 2:
                    ebits, idx = 16, imm5 >> 2
                elif imm5 & 4:
                    ebits, idx = 32, imm5 >> 3
                elif imm5 & 8:
                    ebits, idx = 64, imm5 >> 4
                else:
                    ebits, idx = 0, 0
                if ebits:
                    el_per_64 = 64 // ebits
                    mask = (1 << ebits) - 1
                    src = f"c->v_lo[{rn}]" if idx < el_per_64 else f"c->v_hi[{rn}]"
                    sh = (idx % el_per_64) * ebits
                    return ok([f"c->v_lo[{rd}] = ({src} >> {sh}) & 0x{mask:x}ull; c->v_hi[{rd}] = 0ull;"])

        # 5y. Advanced SIMD USHLL / SSHLL / USHLL2 / SSHLL2 (widen + shift left by immediate)
        if (word & 0x9F80FC00) == 0x0F00A400:
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            immh = (word >> 19) & 0xF
            immb = (word >> 16) & 0x7
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if immh in (1, 2, 3, 4, 5, 6, 7):
                if immh & 4:
                    sbits, sh = 32, ((immh << 3) | immb) - 32
                elif immh & 2:
                    sbits, sh = 16, ((immh << 3) | immb) - 16
                else:
                    sbits, sh = 8, ((immh << 3) | immb) - 8
                dbits = sbits * 2
                nelem = 64 // sbits
                smask = (1 << sbits) - 1
                dmask = (1 << dbits) - 1
                d_per_64 = 64 // dbits
                src_w = f"c->v_hi[{rn}]" if q_bit else f"c->v_lo[{rn}]"
                sty = {8: "int8_t", 16: "int16_t", 32: "int32_t"}[sbits]
                ext_e = "(uint64_t)_s" if u_bit else f"(uint64_t)(int64_t)({sty})_s"
                return ok([
                    f"{{ uint64_t _src = {src_w}, _rlo = 0ull, _rhi = 0ull; "
                    f"for (int _i = 0; _i < {nelem}; ++_i) {{ "
                    f"uint64_t _s = (_src >> (_i * {sbits})) & 0x{smask:x}ull; "
                    f"uint64_t _d = (({ext_e}) << {sh}u) & 0x{dmask:x}ull; "
                    f"if (_i < {d_per_64}) _rlo |= (_d << (_i * {dbits})); else _rhi |= (_d << ((_i - {d_per_64}) * {dbits})); }} "
                    f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = _rhi; }}"
                ])

        # 5z. Advanced SIMD REV64 (reverse elements in each 64-bit lane)
        if (word & 0xBF3FFC00) == 0x0E200800:
            q_bit = (word >> 30) & 1
            size = (word >> 22) & 3
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if size in (0, 1, 2):
                ebits = 8 << size
                emask = (1 << ebits) - 1
                nelem = 64 // ebits
                return ok([
                    f"{{ uint64_t _s0 = c->v_lo[{rn}], _s1 = c->v_hi[{rn}], _r0 = 0ull, _r1 = 0ull; "
                    f"for (int _i = 0; _i < {nelem}; ++_i) {{ "
                    f"_r0 |= (((_s0 >> (_i * {ebits})) & 0x{emask:x}ull) << (({nelem - 1} - _i) * {ebits})); "
                    f"_r1 |= (((_s1 >> (_i * {ebits})) & 0x{emask:x}ull) << (({nelem - 1} - _i) * {ebits})); }} "
                    f"c->v_lo[{rd}] = _r0; c->v_hi[{rd}] = {('_r1' if q_bit else '0ull')}; }}"
                ])

        # 5aa. Advanced SIMD XTN / XTN2 (extract narrow)
        if (word & 0xBF3FFC00) == 0x0E212800:
            q_bit = (word >> 30) & 1
            size = (word >> 22) & 3
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if size in (0, 1, 2):
                dbits = 8 << size
                sbits = dbits * 2
                dmask = (1 << dbits) - 1
                nelem = 64 // dbits
                s_per_64 = 64 // sbits
                out_stmt = f"c->v_hi[{rd}] = _res;" if q_bit else f"c->v_lo[{rd}] = _res; c->v_hi[{rd}] = 0ull;"
                return ok([
                    f"{{ uint64_t _res = 0ull; "
                    f"for (int _i = 0; _i < {nelem}; ++_i) {{ "
                    f"uint64_t _sw = (_i < {s_per_64}) ? c->v_lo[{rn}] : c->v_hi[{rn}]; "
                    f"uint64_t _e = (_sw >> ((_i % {s_per_64}) * {sbits})) & 0x{dmask:x}ull; "
                    f"_res |= (_e << (_i * {dbits})); }} {out_stmt} }}"
                ])

        # 5ab. ARMv8 Crypto SHA-256: SHA256H / SHA256H2 / SHA256SU1 / SHA256SU0
        if (word & 0xFFE0FC00) in (0x5E004000, 0x5E005000, 0x5E006000):
            op_sha = (word >> 12) & 0x7
            rm = (word >> 16) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if op_sha in (4, 5):  # SHA256H (4) / SHA256H2 (5)
                x_reg, y_reg = (rd, rn) if op_sha == 4 else (rn, rd)
                ret_hi = "(_w[4] | ((uint64_t)_w[5] << 32))" if op_sha == 5 else "(_w[0] | ((uint64_t)_w[1] << 32))"
                ret_lo2 = "(_w[6] | ((uint64_t)_w[7] << 32))" if op_sha == 5 else "(_w[2] | ((uint64_t)_w[3] << 32))"
                return ok([
                    f"{{ uint32_t _w[8] = {{ (uint32_t)c->v_lo[{x_reg}], (uint32_t)(c->v_lo[{x_reg}] >> 32), "
                    f"(uint32_t)c->v_hi[{x_reg}], (uint32_t)(c->v_hi[{x_reg}] >> 32), "
                    f"(uint32_t)c->v_lo[{y_reg}], (uint32_t)(c->v_lo[{y_reg}] >> 32), "
                    f"(uint32_t)c->v_hi[{y_reg}], (uint32_t)(c->v_hi[{y_reg}] >> 32) }}; "
                    f"uint32_t _m[4] = {{ (uint32_t)c->v_lo[{rm}], (uint32_t)(c->v_lo[{rm}] >> 32), "
                    f"(uint32_t)c->v_hi[{rm}], (uint32_t)(c->v_hi[{rm}] >> 32) }}; "
                    f"for (int _r = 0; _r < 4; ++_r) {{ "
                    f"uint32_t _ch = (_w[4] & _w[5]) ^ (~_w[4] & _w[6]); "
                    f"uint32_t _maj = (_w[0] & _w[1]) ^ (_w[0] & _w[2]) ^ (_w[1] & _w[2]); "
                    f"uint32_t _s1 = a64_ror32(_w[4], 6u) ^ a64_ror32(_w[4], 11u) ^ a64_ror32(_w[4], 25u); "
                    f"uint32_t _s0 = a64_ror32(_w[0], 2u) ^ a64_ror32(_w[0], 13u) ^ a64_ror32(_w[0], 22u); "
                    f"uint32_t _t = _w[7] + _s1 + _ch + _m[_r]; "
                    f"uint32_t _na = _t + _s0 + _maj, _ne = _w[3] + _t; "
                    f"_w[7]=_w[6]; _w[6]=_w[5]; _w[5]=_w[4]; _w[4]=_ne; _w[3]=_w[2]; _w[2]=_w[1]; _w[1]=_w[0]; _w[0]=_na; }} "
                    f"c->v_lo[{rd}] = (uint64_t){ret_hi}; c->v_hi[{rd}] = (uint64_t){ret_lo2}; }}"
                ])
            if op_sha == 6:  # SHA256SU1
                return ok([
                    f"{{ uint32_t _d[4] = {{ (uint32_t)c->v_lo[{rd}], (uint32_t)(c->v_lo[{rd}] >> 32), "
                    f"(uint32_t)c->v_hi[{rd}], (uint32_t)(c->v_hi[{rd}] >> 32) }}; "
                    f"uint32_t _n[4] = {{ (uint32_t)c->v_lo[{rn}], (uint32_t)(c->v_lo[{rn}] >> 32), "
                    f"(uint32_t)c->v_hi[{rn}], (uint32_t)(c->v_hi[{rn}] >> 32) }}; "
                    f"uint32_t _m[4] = {{ (uint32_t)c->v_lo[{rm}], (uint32_t)(c->v_lo[{rm}] >> 32), "
                    f"(uint32_t)c->v_hi[{rm}], (uint32_t)(c->v_hi[{rm}] >> 32) }}; "
                    f"uint32_t _t0[4] = {{ _n[1], _n[2], _n[3], _m[0] }}; "
                    f"uint32_t _x; "
                    f"_x = _m[2]; _d[0] += _t0[0] + (a64_ror32(_x, 17u) ^ a64_ror32(_x, 19u) ^ (_x >> 10u)); "
                    f"_x = _m[3]; _d[1] += _t0[1] + (a64_ror32(_x, 17u) ^ a64_ror32(_x, 19u) ^ (_x >> 10u)); "
                    f"_x = _d[0]; _d[2] += _t0[2] + (a64_ror32(_x, 17u) ^ a64_ror32(_x, 19u) ^ (_x >> 10u)); "
                    f"_x = _d[1]; _d[3] += _t0[3] + (a64_ror32(_x, 17u) ^ a64_ror32(_x, 19u) ^ (_x >> 10u)); "
                    f"c->v_lo[{rd}] = (uint64_t)_d[0] | ((uint64_t)_d[1] << 32); "
                    f"c->v_hi[{rd}] = (uint64_t)_d[2] | ((uint64_t)_d[3] << 32); }}"
                ])
        if (word & 0xFFFFFC00) == 0x5E282800:  # SHA256SU0
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            return ok([
                f"{{ uint32_t _d[4] = {{ (uint32_t)c->v_lo[{rd}], (uint32_t)(c->v_lo[{rd}] >> 32), "
                f"(uint32_t)c->v_hi[{rd}], (uint32_t)(c->v_hi[{rd}] >> 32) }}; "
                f"uint32_t _t[4] = {{ _d[1], _d[2], _d[3], (uint32_t)c->v_lo[{rn}] }}; "
                f"for (int _i = 0; _i < 4; ++_i) {{ uint32_t _x = _t[_i]; "
                f"_d[_i] += a64_ror32(_x, 7u) ^ a64_ror32(_x, 18u) ^ (_x >> 3u); }} "
                f"c->v_lo[{rd}] = (uint64_t)_d[0] | ((uint64_t)_d[1] << 32); "
                f"c->v_hi[{rd}] = (uint64_t)_d[2] | ((uint64_t)_d[3] << 32); }}"
            ])

        # 5ac. Advanced SIMD REV16 (reverse bytes in each 16-bit halfword)
        if (word & 0xBF3FFC00) == 0x0E201800:
            q_bit = (word >> 30) & 1
            size = (word >> 22) & 3
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if size == 0:
                hi_e = f"a64_rev16_64(c->v_hi[{rn}])" if q_bit else "0ull"
                return ok([f"c->v_lo[{rd}] = a64_rev16_64(c->v_lo[{rn}]); c->v_hi[{rd}] = {hi_e};"])

        # 5ad. Scalar ADDP Dd, Vn.2D (pairwise add of 2x64-bit lanes)
        if (word & 0xFFFFFC00) == 0x5EF1B800:
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            return ok([f"c->v_lo[{rd}] = c->v_lo[{rn}] + c->v_hi[{rn}]; c->v_hi[{rd}] = 0ull;"])

        # 5ae. Scalar 64-bit integer ADD/SUB on D registers: ADD/SUB Dd, Dn, Dm
        if (word & 0xDFF0FC00) == 0x5EE08400:
            u_bit = (word >> 29) & 1
            rm = (word >> 16) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            op_s = "-" if u_bit else "+"
            return ok([f"c->v_lo[{rd}] = c->v_lo[{rn}] {op_s} c->v_lo[{rm}]; c->v_hi[{rd}] = 0ull;"])

        # 5af. Advanced SIMD FCVTL / FCVTL2 (2S -> 2D widen) & FCVTN / FCVTN2 (2D -> 2S narrow)
        if (word & 0xBFFFFC00) == 0x0E617800:
            q_bit = (word >> 30) & 1
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            src_w = f"c->v_hi[{rn}]" if q_bit else f"c->v_lo[{rn}]"
            return ok([
                f"{{ uint64_t _sw = {src_w}; "
                f"union {{ float f; uint32_t u; }} _f0, _f1; union {{ double d; uint64_t u; }} _d0, _d1; "
                f"_f0.u = (uint32_t)_sw; _f1.u = (uint32_t)(_sw >> 32); "
                f"_d0.d = (double)_f0.f; _d1.d = (double)_f1.f; "
                f"c->v_lo[{rd}] = _d0.u; c->v_hi[{rd}] = _d1.u; }}"
            ])
        if (word & 0xBFFFFC00) == 0x0E616800:
            q_bit = (word >> 30) & 1
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            out_s = f"c->v_hi[{rd}] = _pk;" if q_bit else f"c->v_lo[{rd}] = _pk; c->v_hi[{rd}] = 0ull;"
            return ok([
                f"{{ union {{ double d; uint64_t u; }} _d0, _d1; union {{ float f; uint32_t u; }} _f0, _f1; "
                f"_d0.u = c->v_lo[{rn}]; _d1.u = c->v_hi[{rn}]; "
                f"_f0.f = (float)_d0.d; _f1.f = (float)_d1.d; "
                f"uint64_t _pk = (uint64_t)_f0.u | ((uint64_t)_f1.u << 32); {out_s} }}"
            ])

        # 5ag. Scalar FP Conditional Compare: FCCMP / FCCMPE Sn/Dn, Sm/Dm, #nzcv, cond
        if (word & 0xFF200C00) == 0x1E200400:
            ftype = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            cond = (word >> 12) & 0xF
            rn = (word >> 5) & 0x1F
            nzcv = word & 0xF
            if ftype in (0, 1):
                if ftype == 1:
                    cmp_body = (
                        f"union {{ double d; uint64_t u; }} _a, _b; _a.u = c->v_lo[{rn}]; _b.u = c->v_lo[{rm}]; "
                        f"if (_a.d != _a.d || _b.d != _b.d) c->nzcv = 0x30000000u; "
                        f"else if (_a.d == _b.d) c->nzcv = 0x60000000u; "
                        f"else if (_a.d < _b.d) c->nzcv = 0x80000000u; "
                        f"else c->nzcv = 0x20000000u;"
                    )
                else:
                    cmp_body = (
                        f"union {{ float f; uint32_t u; }} _a, _b; _a.u = (uint32_t)c->v_lo[{rn}]; _b.u = (uint32_t)c->v_lo[{rm}]; "
                        f"if (_a.f != _a.f || _b.f != _b.f) c->nzcv = 0x30000000u; "
                        f"else if (_a.f == _b.f) c->nzcv = 0x60000000u; "
                        f"else if (_a.f < _b.f) c->nzcv = 0x80000000u; "
                        f"else c->nzcv = 0x20000000u;"
                    )
                return ok([f"{{ if (a64_cond(c, {cond})) {{ {cmp_body} }} else {{ c->nzcv = {_u32(nzcv << 28)}; }} }}"])

        # 5ah. Advanced SIMD Widening Add/Sub: SADDW/SADDW2/SSUBW/SSUBW2/UADDW/UADDW2/USUBW/USUBW2
        if (word & 0x9F20DC00) == 0x0E201000:
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            size = (word >> 22) & 0x3
            rm = (word >> 16) & 0x1F
            op_w = (word >> 12) & 0xF
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if size in (0, 1, 2) and op_w in (1, 3):
                sbits = 8 << size
                dbits = sbits * 2
                nelem = 64 // sbits
                smask = (1 << sbits) - 1
                dmask = (1 << dbits) - 1
                d_per_64 = 64 // dbits
                src_m = f"c->v_hi[{rm}]" if q_bit else f"c->v_lo[{rm}]"
                sty = {8: "int8_t", 16: "int16_t", 32: "int32_t"}[sbits]
                ext_e = "(uint64_t)_m" if u_bit else f"(uint64_t)(int64_t)({sty})_m"
                op_c = "-" if op_w == 3 else "+"
                return ok([
                    f"{{ uint64_t _sm = {src_m}, _rlo = 0ull, _rhi = 0ull; "
                    f"for (int _i = 0; _i < {nelem}; ++_i) {{ "
                    f"uint64_t _m = (_sm >> (_i * {sbits})) & 0x{smask:x}ull; "
                    f"uint64_t _nw = (_i < {d_per_64}) ? c->v_lo[{rn}] : c->v_hi[{rn}]; "
                    f"uint64_t _n = (_nw >> ((_i % {d_per_64}) * {dbits})) & 0x{dmask:x}ull; "
                    f"uint64_t _o = (_n {op_c} ({ext_e})) & 0x{dmask:x}ull; "
                    f"if (_i < {d_per_64}) _rlo |= (_o << ((_i % {d_per_64}) * {dbits})); else _rhi |= (_o << ((_i % {d_per_64}) * {dbits})); }} "
                    f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = _rhi; }}"
                ])

        # 5ai. Advanced SIMD Vector FMUL/FMLA/FMLS (by element): Vd.<2S/4S/2D>, Vn.<T>, Vm.<Ts>[idx]
        if (word & 0xBF807400) == 0x0F801000:
            op_e = (word >> 12) & 0xF
            if op_e in (1, 5, 9):  # 1=FMLA, 5=FMLS, 9=FMUL
                q_bit = (word >> 30) & 1
                sz = (word >> 22) & 1
                l_bit = (word >> 21) & 1
                h_bit = (word >> 11) & 1
                rm = (word >> 16) & 0xF
                rn = (word >> 5) & 0x1F
                rd = word & 0x1F
                if sz == 1 and q_bit == 1:
                    src_m = f"c->v_hi[{rm}]" if h_bit else f"c->v_lo[{rm}]"
                    if op_e == 9:
                        op_s = "_d0.d = _a0.d * _b.d; _d1.d = _a1.d * _b.d;"
                    elif op_e == 1:
                        op_s = "_d0.d += _a0.d * _b.d; _d1.d += _a1.d * _b.d;"
                    else:
                        op_s = "_d0.d -= _a0.d * _b.d; _d1.d -= _a1.d * _b.d;"
                    return ok([
                        f"{{ union {{ double d; uint64_t u; }} _a0, _a1, _b, _d0, _d1; "
                        f"_a0.u = c->v_lo[{rn}]; _a1.u = c->v_hi[{rn}]; _b.u = {src_m}; "
                        f"_d0.u = c->v_lo[{rd}]; _d1.u = c->v_hi[{rd}]; {op_s} "
                        f"c->v_lo[{rd}] = _d0.u; c->v_hi[{rd}] = _d1.u; }}"
                    ])
                if sz == 0:
                    idx = (h_bit << 1) | l_bit
                    src_m = f"c->v_lo[{rm}]" if idx < 2 else f"c->v_hi[{rm}]"
                    msh = (idx & 1) * 32
                    nlanes = 4 if q_bit else 2
                    op_f = "_d.f = _t.f * _b.f;" if op_e == 9 else ("_d.f += _t.f * _b.f;" if op_e == 1 else "_d.f -= _t.f * _b.f;")
                    return ok([
                        f"{{ union {{ float f; uint32_t u; }} _b, _t, _d; _b.u = (uint32_t)({src_m} >> {msh}); "
                        f"uint64_t _rlo = 0ull, _rhi = 0ull; "
                        f"for (int _i = 0; _i < {nlanes}; ++_i) {{ "
                        f"_t.u = (uint32_t)(((_i < 2) ? c->v_lo[{rn}] : c->v_hi[{rn}]) >> ((_i & 1) * 32)); "
                        f"_d.u = (uint32_t)(((_i < 2) ? c->v_lo[{rd}] : c->v_hi[{rd}]) >> ((_i & 1) * 32)); {op_f} "
                        f"if (_i < 2) _rlo |= ((uint64_t)_d.u << ((_i & 1) * 32)); else _rhi |= ((uint64_t)_d.u << ((_i & 1) * 32)); }} "
                        f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = _rhi; }}"
                    ])

        # 5aj. Advanced SIMD Across Lanes: UMINV/SMINV/UMAXV/SMAXV/ADDV (0 Q U 01110 size 11000 opcode[4:0] 10 Rn Rd)
        if (word & 0x9F3E0C00) == 0x0E300800:
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            size = (word >> 22) & 0x3
            op_a = (word >> 12) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if size in (0, 1, 2) and op_a in (0x0A, 0x1A, 0x1B):
                ebits = 8 << size
                nlanes = (128 if q_bit else 64) // ebits
                emask = (1 << ebits) - 1
                per64 = 64 // ebits
                sty = {8: "int8_t", 16: "int16_t", 32: "int32_t"}[ebits]
                if op_a == 0x1B:  # ADDV
                    body = (
                        f"{{ uint64_t _acc = 0ull; for (int _i = 0; _i < {nlanes}; ++_i) {{ "
                        f"uint64_t _w = (_i < {per64}) ? c->v_lo[{rn}] : c->v_hi[{rn}]; "
                        f"_acc += (_w >> ((_i % {per64}) * {ebits})) & 0x{emask:x}ull; }} "
                        f"c->v_lo[{rd}] = _acc & 0x{emask:x}ull; c->v_hi[{rd}] = 0ull; }}"
                    )
                else:
                    is_min = (op_a == 0x1A)
                    cmp_s = "<" if is_min else ">"
                    if u_bit:
                        body = (
                            f"{{ uint64_t _best = c->v_lo[{rn}] & 0x{emask:x}ull; "
                            f"for (int _i = 1; _i < {nlanes}; ++_i) {{ "
                            f"uint64_t _w = (_i < {per64}) ? c->v_lo[{rn}] : c->v_hi[{rn}]; "
                            f"uint64_t _v = (_w >> ((_i % {per64}) * {ebits})) & 0x{emask:x}ull; "
                            f"if (_v {cmp_s} _best) _best = _v; }} "
                            f"c->v_lo[{rd}] = _best; c->v_hi[{rd}] = 0ull; }}"
                        )
                    else:
                        body = (
                            f"{{ int64_t _best = (int64_t)({sty})(c->v_lo[{rn}] & 0x{emask:x}ull); "
                            f"for (int _i = 1; _i < {nlanes}; ++_i) {{ "
                            f"uint64_t _w = (_i < {per64}) ? c->v_lo[{rn}] : c->v_hi[{rn}]; "
                            f"int64_t _v = (int64_t)({sty})((_w >> ((_i % {per64}) * {ebits})) & 0x{emask:x}ull); "
                            f"if (_v {cmp_s} _best) _best = _v; }} "
                            f"c->v_lo[{rd}] = ((uint64_t)_best) & 0x{emask:x}ull; c->v_hi[{rd}] = 0ull; }}"
                        )
                return ok([body])

        # 5ak. Advanced SIMD Two-Register Misc: CMGT/CMGE/CMEQ/CMLE/CMLT (#0) & ABS/NEG
        if (word & 0x9F3E0C00) == 0x0E200800:
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            size = (word >> 22) & 0x3
            op_m = (word >> 12) & 0x1F
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if (u_bit, op_m) in ((0, 0x08), (1, 0x08), (0, 0x09), (1, 0x09), (0, 0x0A), (0, 0x0B), (1, 0x0B)):
                ebits = 8 << size
                nlanes = (128 if q_bit else 64) // ebits
                emask = (1 << ebits) - 1 if ebits < 64 else 0xFFFFFFFFFFFFFFFF
                per64 = 64 // ebits
                sty = {8: "int8_t", 16: "int16_t", 32: "int32_t", 64: "int64_t"}[ebits]
                if op_m == 0x0B:  # ABS (u=0) or NEG (u=1)
                    if u_bit == 1:
                        lane_e = f"((uint64_t)(0ull - _v)) & 0x{emask:x}ull"
                    else:
                        lane_e = f"((_sv < 0) ? ((uint64_t)(0ull - _v)) : _v) & 0x{emask:x}ull"
                else:
                    cmp_map = {
                        (0, 0x08): "_sv > 0",   # CMGT #0
                        (1, 0x08): "_sv >= 0",  # CMGE #0
                        (0, 0x09): "_v == 0ull",  # CMEQ #0
                        (1, 0x09): "_sv <= 0",  # CMLE #0
                        (0, 0x0A): "_sv < 0",   # CMLT #0
                    }[(u_bit, op_m)]
                    lane_e = f"(({cmp_map}) ? 0x{emask:x}ull : 0ull)"
                return ok([
                    f"{{ uint64_t _rlo = 0ull, _rhi = 0ull; "
                    f"for (int _i = 0; _i < {nlanes}; ++_i) {{ "
                    f"uint64_t _w = (_i < {per64}) ? c->v_lo[{rn}] : c->v_hi[{rn}]; "
                    f"uint64_t _v = (_w >> ((_i % {per64}) * {ebits})) & 0x{emask:x}ull; "
                    f"int64_t _sv = (int64_t)({sty})_v; (void)_sv; "
                    f"uint64_t _o = {lane_e}; "
                    f"if (_i < {per64}) _rlo |= (_o << ((_i % {per64}) * {ebits})); else _rhi |= (_o << ((_i % {per64}) * {ebits})); }} "
                    f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = {('_rhi' if q_bit else '0ull')}; }}"
                ])

        # 5al. Advanced SIMD Shift Left / Shift Right & Accumulate Immediate: SHL / SSRA / USRA
        if (word & 0x9F80FC00) in (0x0F005400, 0x0F001400):
            q_bit = (word >> 30) & 1
            u_bit = (word >> 29) & 1
            op_s = (word >> 11) & 0x1F
            immh = (word >> 19) & 0xF
            immb = (word >> 16) & 0x7
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            if immh != 0 and ((op_s == 0x0A and u_bit == 0) or op_s == 0x02):
                ebits = 64 if immh >= 8 else (32 if immh >= 4 else (16 if immh >= 2 else 8))
                nlanes = (128 if q_bit else 64) // ebits
                emask = (1 << ebits) - 1 if ebits < 64 else 0xFFFFFFFFFFFFFFFF
                per64 = 64 // ebits
                if op_s == 0x0A:  # SHL
                    sh = ((immh << 3) | immb) - ebits
                    lane_e = f"(_v << {sh}u) & 0x{emask:x}ull"
                    return ok([
                        f"{{ uint64_t _rlo = 0ull, _rhi = 0ull; "
                        f"for (int _i = 0; _i < {nlanes}; ++_i) {{ "
                        f"uint64_t _w = (_i < {per64}) ? c->v_lo[{rn}] : c->v_hi[{rn}]; "
                        f"uint64_t _v = (_w >> ((_i % {per64}) * {ebits})) & 0x{emask:x}ull; "
                        f"uint64_t _o = {lane_e}; "
                        f"if (_i < {per64}) _rlo |= (_o << ((_i % {per64}) * {ebits})); else _rhi |= (_o << ((_i % {per64}) * {ebits})); }} "
                        f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = {('_rhi' if q_bit else '0ull')}; }}"
                    ])
                else:  # SSRA (u=0) / USRA (u=1)
                    sh = (2 * ebits) - ((immh << 3) | immb)
                    sty = {8: "int8_t", 16: "int16_t", 32: "int32_t", 64: "int64_t"}[ebits]
                    if u_bit:
                        shr_e = f"({sh}u >= {ebits}u ? 0ull : (_v >> {sh}u))"
                    else:
                        shr_e = f"((uint64_t)((int64_t)({sty})_v >> ({sh}u >= {ebits}u ? {ebits - 1}u : {sh}u)))"
                    return ok([
                        f"{{ uint64_t _rlo = 0ull, _rhi = 0ull; "
                        f"for (int _i = 0; _i < {nlanes}; ++_i) {{ "
                        f"uint64_t _wn = (_i < {per64}) ? c->v_lo[{rn}] : c->v_hi[{rn}]; "
                        f"uint64_t _wd = (_i < {per64}) ? c->v_lo[{rd}] : c->v_hi[{rd}]; "
                        f"uint64_t _v = (_wn >> ((_i % {per64}) * {ebits})) & 0x{emask:x}ull; "
                        f"uint64_t _dv = (_wd >> ((_i % {per64}) * {ebits})) & 0x{emask:x}ull; "
                        f"uint64_t _o = (_dv + {shr_e}) & 0x{emask:x}ull; "
                        f"if (_i < {per64}) _rlo |= (_o << ((_i % {per64}) * {ebits})); else _rhi |= (_o << ((_i % {per64}) * {ebits})); }} "
                        f"c->v_lo[{rd}] = _rlo; c->v_hi[{rd}] = {('_rhi' if q_bit else '0ull')}; }}"
                    ])

        return unsupported("SIMD/FP subgroup")

    return unsupported("unrecognized AArch64 encoding")


def _discover_cfg(
    drv: LoadedDriver,
    md: Any,
    extra_roots: Optional[Iterable[int]],
) -> Tuple[Dict[int, DecodedArm64], Set[int]]:
    """Fixed-point recursive descent CFG discovery for Windows ARM64 PE32+."""
    insns: Dict[int, DecodedArm64] = {}
    leaders: Set[int] = set()
    queue: List[int] = []
    queued_or_visited: Set[int] = set()
    # Map block start VA -> optional cmp bound from predecessor (for switch jump tables)
    block_cmp_bounds: Dict[int, int] = {}

    def is_valid_code(va: int) -> bool:
        return (va & 3) == 0 and drv.is_code_va(va) and drv.va_in_image(va + 3)

    def enqueue(va: int, cmp_bound: Optional[int] = None) -> None:
        if not is_valid_code(va):
            return
        leaders.add(va)
        if cmp_bound is not None and va not in block_cmp_bounds:
            block_cmp_bounds[va] = cmp_bound
        if va not in queued_or_visited:
            queued_or_visited.add(va)
            queue.append(va)

    # Initial roots: entry_va, exports, .pdata functions, executable .reloc targets, extra_roots
    enqueue(drv.entry_va)
    for exp_va in drv.exports.values():
        enqueue(exp_va)
    for pf in drv.pdata_funcs:
        enqueue(pf.begin_va)
    for rva in drv.reloc_targets:
        if is_valid_code(rva):
            enqueue(rva)
    if extra_roots:
        for rva in extra_roots:
            enqueue(int(rva))

    # Track potential ADRP+ADD / ADR code pointers (filtered so data-table bases are not decoded)
    pending_code_ptrs: List[Tuple[int, int]] = []  # (src_block_va, candidate_va)
    used_as_mem_base: Set[int] = set()
    # Cross-block ADRP+ADD / ADR constant tracking (for loop-hoisted jump-table base registers like x25 in Clang ARM64)
    global_reg_consts: Dict[int, List[Tuple[int, int]]] = {}  # reg -> [(va, const_va), ...]
    unresolved_jt_sites: List[Tuple[int, int, int, int, int, bool, int]] = []  # (va, code_base, tbl_base_rn, elem_bytes, is_signed, sh, max_entries)

    def decode_at(va: int) -> DecodedArm64:
        if va in insns:
            return insns[va]
        raw4 = drv.read_bytes(va, 4)
        word = struct.unpack_from("<I", raw4, 0)[0]
        disasm = _disasm_word(md, raw4, va, word)
        d = _classify_cfg(va, word, disasm)
        insns[va] = d
        return d

    while True:
        while queue:
            start_va = queue.pop()
            va = start_va
            adrp_pages: Dict[int, int] = {}
            reg_consts: Dict[int, int] = {}
            ldr_tbls: Dict[int, Tuple[int, int, bool]] = {}  # rt -> (table_va, elem_bytes, is_signed)
            ldr_tbl_regs: Dict[int, Tuple[int, int, bool]] = {}  # rt -> (base_rn, elem_bytes, is_signed)
            jt_targets: Dict[int, Tuple[int, int, int, bool, int]] = {}  # rd -> (code_base, tbl_va, elem_bytes, is_signed, shift)
            jt_pending_regs: Dict[int, Tuple[int, int, int, bool, int]] = {}  # rd -> (code_base, base_rn, elem_bytes, is_signed, shift)
            cur_cmp_bound: Optional[int] = block_cmp_bounds.get(start_va)

            while is_valid_code(va):
                raw4 = drv.read_bytes(va, 4)
                word = struct.unpack_from("<I", raw4, 0)[0]
                if word == 0:
                    break
                d = decode_at(va)

                # Track ADRP / ADR / ADRP+ADD
                if d.adrp_rd is not None and d.adrp_page is not None:
                    adrp_pages[d.adrp_rd] = d.adrp_page
                    reg_consts[d.adrp_rd] = d.adrp_page
                elif d.adr_rd is not None and d.adr_val is not None:
                    reg_consts[d.adr_rd] = d.adr_val
                    if is_valid_code(d.adr_val):
                        pending_code_ptrs.append((start_va, d.adr_val))
                elif d.add_imm_info is not None:
                    rd, rn, imm = d.add_imm_info
                    if rn in adrp_pages:
                        cand = (adrp_pages[rn] + imm) & 0xFFFFFFFFFFFFFFFF
                        reg_consts[rd] = cand
                        global_reg_consts.setdefault(rd, []).append((va, cand))
                        if is_valid_code(cand):
                            pending_code_ptrs.append((start_va, cand))
                    elif rd in reg_consts:
                        reg_consts.pop(rd, None)
                    if rd != rn:
                        adrp_pages.pop(rd, None)

                if d.cmp_imm_bound is not None:
                    cur_cmp_bound = d.cmp_imm_bound

                # Track memory bases so data tables in .text aren't falsely decoded as code
                if d.mem_base_rn is not None and d.mem_base_rn in reg_consts:
                    used_as_mem_base.add(reg_consts[d.mem_base_rn])

                # Track switch-table loads: ldrb/ldrh/ldrsw rt, [table_base, idx]
                if d.ldr_tbl_info is not None:
                    rt, base_rn, elem_bytes, is_signed = d.ldr_tbl_info
                    if base_rn in reg_consts and drv.va_in_image(reg_consts[base_rn]):
                        ldr_tbls[rt] = (reg_consts[base_rn], elem_bytes, is_signed)
                    else:
                        ldr_tbl_regs[rt] = (base_rn, elem_bytes, is_signed)

                # Track jump-table address computation: add rd, code_base, off_reg, lsl/sxt* #sh
                if d.add_jt_info is not None:
                    rd, rn, rm, sh, force_signed = d.add_jt_info
                    if rn in reg_consts and rm in ldr_tbls and is_valid_code(reg_consts[rn]):
                        tbl_va, elem_bytes, is_signed = ldr_tbls[rm]
                        jt_targets[rd] = (reg_consts[rn], tbl_va, elem_bytes, is_signed or force_signed, sh)
                    elif rm in reg_consts and rn in ldr_tbls and is_valid_code(reg_consts[rm]):
                        tbl_va, elem_bytes, is_signed = ldr_tbls[rn]
                        jt_targets[rd] = (reg_consts[rm], tbl_va, elem_bytes, is_signed or force_signed, sh)
                    elif rn in reg_consts and rm in ldr_tbl_regs and is_valid_code(reg_consts[rn]):
                        base_rn, elem_bytes, is_signed = ldr_tbl_regs[rm]
                        jt_pending_regs[rd] = (reg_consts[rn], base_rn, elem_bytes, is_signed or force_signed, sh)
                    elif rm in reg_consts and rn in ldr_tbl_regs and is_valid_code(reg_consts[rm]):
                        base_rn, elem_bytes, is_signed = ldr_tbl_regs[rn]
                        jt_pending_regs[rd] = (reg_consts[rm], base_rn, elem_bytes, is_signed or force_signed, sh)

                # Invalidate overwritten GPRs in reg_consts / adrp_pages so subsequent
                # memory accesses through a reused register do not misclassify earlier
                # ADRP+ADD code pointers as data-table memory bases.
                if d.adrp_rd is None and d.adr_rd is None and d.add_imm_info is None:
                    op0 = (word >> 25) & 0xF
                    kill_regs: Tuple[int, ...] = ()
                    if (op0 & 0xE) == 0x8 or (op0 & 0x7) == 0x5:
                        rd_k = word & 0x1F
                        if rd_k != 31:
                            kill_regs = (rd_k,)
                    elif (op0 & 0x5) == 0x4:
                        v_k = (word >> 26) & 1
                        if v_k == 0:
                            rt_k = word & 0x1F
                            rn_k = (word >> 5) & 0x1F
                            if (word & 0x3A000000) == 0x28000000:
                                wb_k = ((word >> 23) & 0x3) in (1, 3)
                                if ((word >> 22) & 1) == 1:
                                    rt2_k = (word >> 10) & 0x1F
                                    kill_regs = (rt_k, rt2_k, rn_k) if wb_k else (rt_k, rt2_k)
                                elif wb_k:
                                    kill_regs = (rn_k,)
                            elif (word & 0x3A000000) == 0x38000000:
                                is_ld = ((word >> 22) & 0x3) != 0
                                wb_k = ((word >> 24) & 1) == 0 and ((word >> 21) & 1) == 0 and ((word >> 10) & 0x3) in (1, 3)
                                if is_ld:
                                    kill_regs = (rt_k, rn_k) if wb_k else (rt_k,)
                                elif wb_k:
                                    kill_regs = (rn_k,)
                            elif (word & 0x3B000000) == 0x18000000:
                                kill_regs = (rt_k,)
                            elif (word & 0x3F000000) == 0x08000000:
                                kill_regs = (rt_k, (word >> 16) & 0x1F)
                    elif (op0 & 0x7) == 0x7:
                        if (word & 0x5F200000) == 0x1E200000 or (word & 0x9FE08400) == 0x0E000400:
                            rd_k = word & 0x1F
                            if rd_k != 31:
                                kill_regs = (rd_k,)
                    for kr in kill_regs:
                        reg_consts.pop(kr, None)
                        adrp_pages.pop(kr, None)

                # Resolve switch jump table on `BR rn`
                if d.br_rn is not None and d.br_rn in jt_targets:
                    code_base, tbl_va, elem_bytes, is_signed, sh = jt_targets[d.br_rn]
                    max_entries = cur_cmp_bound if cur_cmp_bound is not None else 256
                    fmt_ch = {
                        (1, False): "<B", (1, True): "<b",
                        (2, False): "<H", (2, True): "<h",
                        (4, False): "<I", (4, True): "<i",
                    }.get((elem_bytes, is_signed))
                    if fmt_ch is not None:
                        for idx_j in range(max_entries):
                            e_va = tbl_va + idx_j * elem_bytes
                            if not drv.va_in_image(e_va + elem_bytes - 1):
                                break
                            raw_e = drv.read_bytes(e_va, elem_bytes)
                            delta = struct.unpack_from(fmt_ch, raw_e, 0)[0]
                            tgt_j = (code_base + (delta << sh)) & 0xFFFFFFFFFFFFFFFF
                            if not is_valid_code(tgt_j):
                                break
                            enqueue(tgt_j)
                elif d.br_rn is not None and d.br_rn in jt_pending_regs:
                    code_base, base_rn, elem_bytes, is_signed, sh = jt_pending_regs[d.br_rn]
                    max_entries = cur_cmp_bound if cur_cmp_bound is not None else 256
                    unresolved_jt_sites.append((va, code_base, base_rn, elem_bytes, is_signed, sh, max_entries))

                # Branch edges
                if d.branch_target is not None:
                    enqueue(d.branch_target)
                if d.is_term:
                    if d.has_fallthrough:
                        # Pass CMP bound across conditional branch fallthrough (e.g. cmp + b.hi default)
                        pass_bound = cur_cmp_bound if (not d.is_call) else None
                        enqueue((va + 4) & 0xFFFFFFFFFFFFFFFF, cmp_bound=pass_bound)
                    break
                va = (va + 4) & 0xFFFFFFFFFFFFFFFF

        # Resolve any loop-hoisted ARM64 switch jump tables whose base register was loaded in an earlier block
        added_new = False
        for br_va, code_base, base_rn, elem_bytes, is_signed, sh, max_entries in list(unresolved_jt_sites):
            cands = global_reg_consts.get(base_rn, [])
            best_tbl = None
            best_dist = 0x4000
            for def_va, tva in cands:
                if def_va < br_va and (br_va - def_va) < best_dist and drv.va_in_image(tva):
                    best_dist = br_va - def_va
                    best_tbl = tva
            if best_tbl is None:
                continue
            fmt_ch = {
                (1, False): "<B", (1, True): "<b",
                (2, False): "<H", (2, True): "<h",
                (4, False): "<I", (4, True): "<i",
            }.get((elem_bytes, is_signed))
            if fmt_ch is None:
                continue
            for idx_j in range(max_entries):
                e_va = best_tbl + idx_j * elem_bytes
                if not drv.va_in_image(e_va + elem_bytes - 1):
                    break
                raw_e = drv.read_bytes(e_va, elem_bytes)
                delta = struct.unpack_from(fmt_ch, raw_e, 0)[0]
                tgt_j = (code_base + (delta << sh)) & 0xFFFFFFFFFFFFFFFF
                if not is_valid_code(tgt_j):
                    break
                if tgt_j not in queued_or_visited:
                    added_new = True
                enqueue(tgt_j)

        # Enqueue any newly discovered ADRP+ADD / ADR code pointers not used as memory bases
        while pending_code_ptrs:
            _src, cand = pending_code_ptrs.pop()
            if cand in used_as_mem_base:
                continue
            if cand not in queued_or_visited and is_valid_code(cand):
                w_cand = drv.read_u32(cand)
                if w_cand != 0:
                    enqueue(cand)
                    added_new = True
        if not added_new:
            break

    return insns, leaders


def lift_arm64_driver(
    drv: LoadedDriver,
    prefix: Optional[str] = None,
    extra_roots: Optional[Iterable[int]] = None,
    strict: bool = False,
    embed_image: bool = True,
) -> LiftResult:
    """Lift a PE32+ Windows ARM64 (AArch64) driver into a standalone C translation unit."""
    if drv.arch != "arm64":
        raise ValueError(f"lift_arm64_driver requires arm64 driver, got {drv.arch}")

    pfx = (prefix or drv.name).lower()
    pfx = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in pfx)
    if pfx and pfx[0].isdigit():
        pfx = "_" + pfx
    upfx = pfx.upper()
    dispatch_fn = f"{pfx}_dispatch"

    if capstone is not None:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        md.detail = False
    else:
        md = None

    insns, leaders = _discover_cfg(drv, md, extra_roots)

    sorted_leaders = sorted(va for va in leaders if va in insns)
    leader_set = set(sorted_leaders)

    # Partition decoded instructions into basic blocks
    blocks: Dict[int, List[DecodedArm64]] = {}
    for lva in sorted_leaders:
        blk: List[DecodedArm64] = []
        va = lva
        while va in insns:
            if va != lva and va in leader_set:
                break
            d = insns[va]
            blk.append(d)
            if d.is_term:
                break
            va = (va + 4) & 0xFFFFFFFFFFFFFFFF
        blocks[lva] = blk

    out: List[str] = []
    out.append("/* Auto-generated by JANUS-AOT (clean-room Apache-2.0) */")
    out.append(f"/* Source: {drv.name} ({drv.fmt}/{drv.arch}, sha256={drv.sha256}) */")
    out.append(
        f"/* ImageBase=0x{drv.image_base:016x}, EntryVA=0x{drv.entry_va:016x}, Size=0x{len(drv.image):x} */"
    )
    out.append("#define JANUS_NEED_ARM64_RUNTIME 1")
    out.append(RUNTIME_HEADER)
    out.append(f"#define {upfx}_IMAGE_BASE   0x{drv.image_base:016x}ull")
    out.append(f"#define {upfx}_IMAGE_SIZE   0x{len(drv.image):x}u")
    out.append(f"#define {upfx}_ENTRY_VA     0x{drv.entry_va:016x}ull")
    out.append(f"#define {upfx}_IMPORT_COUNT {len(drv.imports)}u")
    out.append("")

    out.append(f"static const char *const {pfx}_imports[{max(1, len(drv.imports))}] = {{")
    if drv.imports:
        for ie in drv.imports:
            out.append(f'    "{ie.dll}!{ie.name}",')
    else:
        out.append('    "",')
    out.append("};")
    out.append(f"#define {pfx}_import_names {pfx}_imports")
    out.append("")

    if embed_image:
        out.append(f"static const uint8_t {pfx}_image_bytes[{len(drv.image)}] = {{")
        img = bytes(drv.image)
        for i in range(0, len(img), 16):
            chunk = img[i : i + 16]
            out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        out.append("};")
        out.append("")

    # Forward declarations (matching 1-arg signature required by Clang JANUS_MUSTTAIL)
    out.append(f"static JANUS_NOINLINE void {dispatch_fn}(janus_arm64_cpu_t *c);")
    for lva in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {_bname(pfx, lva)}(janus_arm64_cpu_t *c);")
    out.append("")

    unsupported: List[str] = []
    total_insns = 0
    for lva in sorted_leaders:
        blk = blocks[lva]
        total_insns += len(blk)
        out.append(f"static JANUS_NOINLINE void {_bname(pfx, lva)}(janus_arm64_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for d in blk:
            try:
                stmt_lines, term = _emit_arm64_insn(d, pfx, leader_set, dispatch_fn)
                out.extend(stmt_lines)
                if term:
                    terminated = True
                    break
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                out.append(f"    /* {d.va:016x}: {d.word:08x} | {d.disasm} */")
                out.append(f"    /* UNSUPPORTED: {exc} */")
                out.append(
                    f"    if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = {_u64(d.va)}; }}"
                )
                out.append(f"    c->pc = {_u64(d.va)}; c->halted = 1; return;")
                terminated = True
                break
        if not terminated and blk:
            fall = (blk[-1].va + 4) & 0xFFFFFFFFFFFFFFFF
            out.append(f"    {_jump_direct(pfx, fall, leader_set, dispatch_fn)}")
        out.append("}")
        out.append("")

    # Central fail-closed dispatcher
    out.append(f"static JANUS_NOINLINE void {dispatch_fn}(janus_arm64_cpu_t *c) {{")
    out.append("    uint64_t target = c->pc;")
    out.append("    if (target == JANUS_ARM64_RET_SENTINEL) {")
    out.append("        return;")
    out.append("    }")
    out.append("    if ((target & JANUS_ARM64_IMPORT_MASK) == JANUS_ARM64_IMPORT_BASE) {")
    out.append("        uint32_t idx = (uint32_t)(target & 0xFFFFFFFFull);")
    out.append(
        f'        const char *name = (idx < {upfx}_IMPORT_COUNT) ? {pfx}_imports[idx] : "";'
    )
    out.append("        if (c->on_import) { c->on_import(c, idx, name); }")
    out.append("        if (c->halted) { return; }")
    out.append("        c->pc = c->x[30];")
    out.append("        if (c->pc == JANUS_ARM64_RET_SENTINEL) { return; }")
    out.append(f"        JANUS_MUSTTAIL return {dispatch_fn}(c);")
    out.append("    }")
    out.append("    switch (target) {")
    for lva in sorted_leaders:
        out.append(f"        case 0x{lva:016x}ull: JANUS_MUSTTAIL return {_bname(pfx, lva)}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    out.append("            c->halted = 1;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    # Host entry helper
    out.append(f"static void {pfx}_call(janus_arm64_cpu_t *c, uint64_t entry_va) {{")
    out.append("    c->x[30] = JANUS_ARM64_RET_SENTINEL;")
    out.append("    c->pc = entry_va;")
    out.append("    c->halted = 0;")
    out.append(f"    {dispatch_fn}(c);")
    out.append("}")
    out.append("")

    return LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch=drv.arch,
        entry_va=drv.entry_va,
        block_count=len(sorted_leaders),
        insn_count=total_insns,
        discovered_vas=sorted_leaders,
        import_names=[ie.full_name for ie in drv.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
