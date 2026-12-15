"""Clean-room DEC Alpha AXP 64-bit RISC LE Basic-Block-to-C Lifter for JANUS-AOT.

Lifts real 1995/1996 Windows NT DEC Alpha AXP kernel drivers (e.g. NT 4.0
`aha154x.sys`, Machine 0x0184) into portable, readable C with original guest
addresses, raw 32-bit instruction bytes, and Alpha assembly beside every statement.

Handles:
  - PE `.pdata` 20-byte `RUNTIME_FUNCTION` table discovery + branch/reloc targets
  - Full DEC Alpha 64-bit integer instruction set (memory `lda`/`ldah`/`ldq_u`/
    `stq_u`/`ldl`/`ldq`/`stl`/`stq`/BWX, INTA `0x10`, INTL `0x11` incl. all
    `cmov*`, INTS `0x12` byte-manipulation `msk*`/`ext*`/`ins*`/`zap`/`zapnot`/
    shifts, INTM `0x13`, `fnop`, `mb`/`trapb`, `jmp`/`jsr`/`ret`, all branches)
  - Hardwired `$31 == 0` zero-register semantics
  - Indirect import dispatch via IAT sentinel (`0xFF000000 | import_id`)
  - Fail-closed lifting on any unimplemented opcode

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

import struct
from typing import Dict, List, Optional, Set, Tuple

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


ALPHA_REG_NAMES = [
    "v0", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "fp",
    "a0", "a1", "a2", "a3", "a4", "a5", "t8", "t9",
    "t10", "t11", "ra", "t12", "at", "gp", "sp", "zero",
]


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _ar(idx: int) -> str:
    return "0ull" if idx == 31 else f"c->r[{idx}]"


def _aw(idx: int, expr: str) -> str:
    if idx == 31:
        return f"(void)({expr});"
    return f"c->r[{idx}] = ({expr});"


def _sext32(expr: str) -> str:
    return f"(uint64_t)(int64_t)(int32_t)({expr})"


def _sra64(val_expr: str, sh_expr: str) -> str:
    """Portable 64-bit arithmetic right shift without C signed-shift UB."""
    return (
        f"({{ uint64_t _u = ({val_expr}); uint32_t _sh = (uint32_t)({sh_expr}) & 63u; "
        f"(_sh == 0u) ? _u : (((_u >> 63) ? ((_u >> _sh) | (~0ull << (64u - _sh))) : (_u >> _sh))); }})"
    )


def _alpha_branch_target(va: int, word: int) -> int:
    disp = _sext(word & 0x1FFFFF, 21)
    return (va + 4 + disp * 4) & 0xFFFFFFFF


def _decode_and_emit_alpha(
    va: int,
    word: int,
    leader_set: Set[int],
) -> Tuple[str, str, bool]:
    """Return (asm_str, c_stmt, is_terminator) for a single 32-bit Alpha instruction."""
    op = (word >> 26) & 0x3F
    ra = (word >> 21) & 0x1F
    rb = (word >> 16) & 0x1F
    rc = word & 0x1F
    disp16 = _sext(word & 0xFFFF, 16)
    next_va = (va + 4) & 0xFFFFFFFF

    # --- Memory format ---
    if op == 0x08:  # lda
        asm = f"lda {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        return asm, _aw(ra, f"{_ar(rb)} + (uint64_t)(int64_t)({disp16})"), False
    if op == 0x09:  # ldah
        asm = f"ldah {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        return asm, _aw(ra, f"{_ar(rb)} + (uint64_t)((int64_t)({disp16}) * 65536ll)"), False
    if op == 0x0A:  # ldbu (BWX)
        asm = f"ldbu {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)({_ar(rb)} + (uint64_t)(int64_t)({disp16}))"
        return asm, _aw(ra, f"(uint64_t)janus_mem_r8(c->bus, {ea})"), False
    if op == 0x0B:  # ldq_u
        asm = f"ldq_u {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)(({_ar(rb)} + (uint64_t)(int64_t)({disp16})) & ~7ull)"
        return asm, _aw(ra, f"janus_mem_r64(c->bus, {ea})"), False
    if op == 0x0C:  # ldwu (BWX)
        asm = f"ldwu {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)({_ar(rb)} + (uint64_t)(int64_t)({disp16}))"
        return asm, _aw(ra, f"(uint64_t)janus_mem_r16(c->bus, {ea})"), False
    if op == 0x0D:  # stw (BWX)
        asm = f"stw {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)({_ar(rb)} + (uint64_t)(int64_t)({disp16}))"
        return asm, f"janus_mem_w16(c->bus, {ea}, (uint16_t){_ar(ra)});", False
    if op == 0x0E:  # stb (BWX)
        asm = f"stb {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)({_ar(rb)} + (uint64_t)(int64_t)({disp16}))"
        return asm, f"janus_mem_w8(c->bus, {ea}, (uint8_t){_ar(ra)});", False
    if op == 0x0F:  # stq_u
        asm = f"stq_u {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)(({_ar(rb)} + (uint64_t)(int64_t)({disp16})) & ~7ull)"
        return asm, f"janus_mem_w64(c->bus, {ea}, {_ar(ra)});", False
    if op == 0x23:  # ldt (IEEE T-floating 64-bit load)
        asm = f"ldt $f{ra}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)({_ar(rb)} + (uint64_t)(int64_t)({disp16}))"
        dst = f"c->f[{ra}] = janus_mem_r64(c->bus, {ea});" if ra != 31 else f"(void)janus_mem_r64(c->bus, {ea});"
        return asm, dst, False
    if op == 0x27:  # stt (IEEE T-floating 64-bit store)
        asm = f"stt $f{ra}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)({_ar(rb)} + (uint64_t)(int64_t)({disp16}))"
        src = "0ull" if ra == 31 else f"c->f[{ra}]"
        return asm, f"janus_mem_w64(c->bus, {ea}, {src});", False
    if op == 0x28:  # ldl
        asm = f"ldl {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)({_ar(rb)} + (uint64_t)(int64_t)({disp16}))"
        return asm, _aw(ra, _sext32(f"janus_mem_r32(c->bus, {ea})")), False
    if op == 0x29:  # ldq
        asm = f"ldq {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)({_ar(rb)} + (uint64_t)(int64_t)({disp16}))"
        return asm, _aw(ra, f"janus_mem_r64(c->bus, {ea})"), False
    if op == 0x2C:  # stl
        asm = f"stl {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)({_ar(rb)} + (uint64_t)(int64_t)({disp16}))"
        return asm, f"janus_mem_w32(c->bus, {ea}, (uint32_t){_ar(ra)});", False
    if op == 0x2D:  # stq
        asm = f"stq {ALPHA_REG_NAMES[ra]}, {disp16}({ALPHA_REG_NAMES[rb]})"
        ea = f"(uint32_t)({_ar(rb)} + (uint64_t)(int64_t)({disp16}))"
        return asm, f"janus_mem_w64(c->bus, {ea}, {_ar(ra)});", False

    # --- Operate format (0x10 INTA, 0x11 INTL, 0x12 INTS, 0x13 INTM) ---
    if op in (0x10, 0x11, 0x12, 0x13):
        is_lit = bool((word >> 12) & 1)
        fn = (word >> 5) & 0x7F
        lit = (word >> 13) & 0xFF
        b_expr = f"{lit}ull" if is_lit else _ar(rb)
        b_asm = f"0x{lit:x}" if is_lit else ALPHA_REG_NAMES[rb]
        a_expr = _ar(ra)
        a_asm = ALPHA_REG_NAMES[ra]
        c_asm = ALPHA_REG_NAMES[rc]

        if op == 0x10:  # INTA
            if fn in (0x00, 0x40):  # addl / addl/v
                return f"addl {a_asm}, {b_asm}, {c_asm}", _aw(rc, _sext32(f"(uint32_t){a_expr} + (uint32_t){b_expr}")), False
            if fn == 0x02:  # s4addl
                return f"s4addl {a_asm}, {b_asm}, {c_asm}", _aw(rc, _sext32(f"((uint32_t){a_expr} << 2) + (uint32_t){b_expr}")), False
            if fn in (0x09, 0x49):  # subl / subl/v
                return f"subl {a_asm}, {b_asm}, {c_asm}", _aw(rc, _sext32(f"(uint32_t){a_expr} - (uint32_t){b_expr}")), False
            if fn == 0x0B:  # s4subl
                return f"s4subl {a_asm}, {b_asm}, {c_asm}", _aw(rc, _sext32(f"((uint32_t){a_expr} << 2) - (uint32_t){b_expr}")), False
            if fn == 0x0F:  # cmpbge
                return f"cmpbge {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"alpha_cmpbge({a_expr}, {b_expr})"), False
            if fn == 0x12:  # s8addl
                return f"s8addl {a_asm}, {b_asm}, {c_asm}", _aw(rc, _sext32(f"((uint32_t){a_expr} << 3) + (uint32_t){b_expr}")), False
            if fn == 0x1B:  # s8subl
                return f"s8subl {a_asm}, {b_asm}, {c_asm}", _aw(rc, _sext32(f"((uint32_t){a_expr} << 3) - (uint32_t){b_expr}")), False
            if fn == 0x1D:  # cmpult
                return f"cmpult {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} < {b_expr}) ? 1ull : 0ull)"), False
            if fn in (0x20, 0x60):  # addq / addq/v
                return f"addq {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} + {b_expr})"), False
            if fn == 0x22:  # s4addq
                return f"s4addq {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} << 2) + {b_expr})"), False
            if fn in (0x29, 0x69):  # subq / subq/v
                return f"subq {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} - {b_expr})"), False
            if fn == 0x2B:  # s4subq
                return f"s4subq {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} << 2) - {b_expr})"), False
            if fn == 0x2D:  # cmpeq
                return f"cmpeq {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} == {b_expr}) ? 1ull : 0ull)"), False
            if fn == 0x32:  # s8addq
                return f"s8addq {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} << 3) + {b_expr})"), False
            if fn == 0x3B:  # s8subq
                return f"s8subq {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} << 3) - {b_expr})"), False
            if fn == 0x3D:  # cmpule
                return f"cmpule {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} <= {b_expr}) ? 1ull : 0ull)"), False
            if fn == 0x4D:  # cmplt
                return f"cmplt {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(((int64_t){a_expr} < (int64_t){b_expr}) ? 1ull : 0ull)"), False
            if fn == 0x6D:  # cmple
                return f"cmple {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(((int64_t){a_expr} <= (int64_t){b_expr}) ? 1ull : 0ull)"), False

        elif op == 0x11:  # INTL
            if fn == 0x00:
                return f"and {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} & {b_expr})"), False
            if fn == 0x08:
                return f"bic {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} & ~({b_expr}))"), False
            if fn == 0x14:
                return f"cmovlbs {a_asm}, {b_asm}, {c_asm}", f"if ({a_expr} & 1ull) {{ {_aw(rc, b_expr)} }}", False
            if fn == 0x16:
                return f"cmovlbc {a_asm}, {b_asm}, {c_asm}", f"if (({a_expr} & 1ull) == 0ull) {{ {_aw(rc, b_expr)} }}", False
            if fn == 0x20:
                return f"bis {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} | {b_expr})"), False
            if fn == 0x24:
                return f"cmoveq {a_asm}, {b_asm}, {c_asm}", f"if ({a_expr} == 0ull) {{ {_aw(rc, b_expr)} }}", False
            if fn == 0x26:
                return f"cmovne {a_asm}, {b_asm}, {c_asm}", f"if ({a_expr} != 0ull) {{ {_aw(rc, b_expr)} }}", False
            if fn == 0x28:
                return f"ornot {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} | ~({b_expr}))"), False
            if fn == 0x40:
                return f"xor {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} ^ {b_expr})"), False
            if fn == 0x44:
                return f"cmovlt {a_asm}, {b_asm}, {c_asm}", f"if ((int64_t){a_expr} < 0) {{ {_aw(rc, b_expr)} }}", False
            if fn == 0x46:
                return f"cmovge {a_asm}, {b_asm}, {c_asm}", f"if ((int64_t){a_expr} >= 0) {{ {_aw(rc, b_expr)} }}", False
            if fn == 0x48:
                return f"eqv {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} ^ ~({b_expr}))"), False
            if fn == 0x64:
                return f"cmovle {a_asm}, {b_asm}, {c_asm}", f"if ((int64_t){a_expr} <= 0) {{ {_aw(rc, b_expr)} }}", False
            if fn == 0x66:
                return f"cmovgt {a_asm}, {b_asm}, {c_asm}", f"if ((int64_t){a_expr} > 0) {{ {_aw(rc, b_expr)} }}", False

        elif op == 0x12:  # INTS (shift & byte manipulation)
            sh8 = f"((uint32_t)({b_expr} & 7ull) * 8u)"
            if fn == 0x02:  # mskbl
                return f"mskbl {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} & ~(0xFFull << {sh8}))"), False
            if fn == 0x06:  # extbl
                return f"extbl {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} >> {sh8}) & 0xFFull)"), False
            if fn == 0x0B:  # insbl
                return f"insbl {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} & 0xFFull) << {sh8})"), False
            if fn == 0x12:  # mskwl
                return f"mskwl {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} & ~(0xFFFFull << {sh8}))"), False
            if fn == 0x16:  # extwl
                return f"extwl {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} >> {sh8}) & 0xFFFFull)"), False
            if fn == 0x1B:  # inswl
                return f"inswl {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} & 0xFFFFull) << {sh8})"), False
            if fn == 0x22:  # mskll
                return f"mskll {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} & ~(0xFFFFFFFFull << {sh8}))"), False
            if fn == 0x26:  # extll
                return f"extll {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} >> {sh8}) & 0xFFFFFFFFull)"), False
            if fn == 0x2B:  # insll
                return f"insll {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"(({a_expr} & 0xFFFFFFFFull) << {sh8})"), False
            if fn == 0x30:  # zap
                return f"zap {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"alpha_zap({a_expr}, {b_expr}, 0)"), False
            if fn == 0x31:  # zapnot
                return f"zapnot {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"alpha_zap({a_expr}, {b_expr}, 1)"), False
            if fn == 0x32:  # mskql
                return f"mskql {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} & ~(~0ull << {sh8}))"), False
            if fn == 0x34:  # srl
                return f"srl {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} >> ((uint32_t){b_expr} & 63u))"), False
            if fn == 0x36:  # extql
                return f"extql {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} >> {sh8})"), False
            if fn == 0x39:  # sll
                return f"sll {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} << ((uint32_t){b_expr} & 63u))"), False
            if fn == 0x3B:  # insql
                return f"insql {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} << {sh8})"), False
            if fn == 0x3C:  # sra
                return f"sra {a_asm}, {b_asm}, {c_asm}", _aw(rc, _sra64(a_expr, b_expr)), False
            if fn == 0x52:  # mskwh
                return f"mskwh {a_asm}, {b_asm}, {c_asm}", (
                    f"{{ uint32_t _s = (uint32_t)({b_expr} & 7ull); "
                    f"uint64_t _r = (_s == 0u) ? {a_expr} : ({a_expr} & ~(0xFFFFull >> ((8u - _s) * 8u))); {_aw(rc, '_r')} }}"
                ), False
            if fn == 0x57:  # inswh
                return f"inswh {a_asm}, {b_asm}, {c_asm}", (
                    f"{{ uint32_t _s = (uint32_t)({b_expr} & 7ull); "
                    f"uint64_t _r = (_s == 0u) ? 0ull : (({a_expr} & 0xFFFFull) >> ((8u - _s) * 8u)); {_aw(rc, '_r')} }}"
                ), False
            if fn == 0x5A:  # extwh
                return f"extwh {a_asm}, {b_asm}, {c_asm}", (
                    f"{{ uint32_t _s = (uint32_t)((8u - ({b_expr} & 7ull)) & 7u) * 8u; "
                    f"uint64_t _r = ({a_expr} << _s) & 0xFFFFull; {_aw(rc, '_r')} }}"
                ), False
            if fn == 0x62:  # msklh
                return f"msklh {a_asm}, {b_asm}, {c_asm}", (
                    f"{{ uint32_t _s = (uint32_t)({b_expr} & 7ull); "
                    f"uint64_t _r = (_s == 0u) ? {a_expr} : ({a_expr} & ~(0xFFFFFFFFull >> ((8u - _s) * 8u))); {_aw(rc, '_r')} }}"
                ), False
            if fn == 0x67:  # inslh
                return f"inslh {a_asm}, {b_asm}, {c_asm}", (
                    f"{{ uint32_t _s = (uint32_t)({b_expr} & 7ull); "
                    f"uint64_t _r = (_s == 0u) ? 0ull : (({a_expr} & 0xFFFFFFFFull) >> ((8u - _s) * 8u)); {_aw(rc, '_r')} }}"
                ), False
            if fn == 0x6A:  # extlh
                return f"extlh {a_asm}, {b_asm}, {c_asm}", (
                    f"{{ uint32_t _s = (uint32_t)((8u - ({b_expr} & 7ull)) & 7u) * 8u; "
                    f"uint64_t _r = ({a_expr} << _s) & 0xFFFFFFFFull; {_aw(rc, '_r')} }}"
                ), False
            if fn == 0x72:  # mskqh
                return f"mskqh {a_asm}, {b_asm}, {c_asm}", (
                    f"{{ uint32_t _s = (uint32_t)({b_expr} & 7ull); "
                    f"uint64_t _r = (_s == 0u) ? {a_expr} : ({a_expr} & ~(~0ull >> ((8u - _s) * 8u))); {_aw(rc, '_r')} }}"
                ), False
            if fn == 0x77:  # insqh
                return f"insqh {a_asm}, {b_asm}, {c_asm}", (
                    f"{{ uint32_t _s = (uint32_t)({b_expr} & 7ull); "
                    f"uint64_t _r = (_s == 0u) ? 0ull : ({a_expr} >> ((8u - _s) * 8u)); {_aw(rc, '_r')} }}"
                ), False
            if fn == 0x7A:  # extqh
                return f"extqh {a_asm}, {b_asm}, {c_asm}", (
                    f"{{ uint32_t _s = (uint32_t)((8u - ({b_expr} & 7ull)) & 7u) * 8u; "
                    f"uint64_t _r = ({a_expr} << _s); {_aw(rc, '_r')} }}"
                ), False

        elif op == 0x13:  # INTM
            if fn in (0x00, 0x40):  # mull
                return f"mull {a_asm}, {b_asm}, {c_asm}", _aw(rc, _sext32(f"(uint32_t){a_expr} * (uint32_t){b_expr}")), False
            if fn in (0x20, 0x60):  # mulq
                return f"mulq {a_asm}, {b_asm}, {c_asm}", _aw(rc, f"({a_expr} * {b_expr})"), False
            if fn == 0x30:  # umulh (portable 32-bit limb product, zero __multi3 on wasm32)
                return (
                    f"umulh {a_asm}, {b_asm}, {c_asm}",
                    f"{{ uint64_t _ua = {a_expr}, _ub = {b_expr}; "
                    f"uint64_t _a0 = _ua & 0xFFFFFFFFull, _a1 = _ua >> 32; "
                    f"uint64_t _b0 = _ub & 0xFFFFFFFFull, _b1 = _ub >> 32; "
                    f"uint64_t _p0 = _a0 * _b0, _p1 = _a0 * _b1, _p2 = _a1 * _b0, _p3 = _a1 * _b1; "
                    f"uint64_t _m = (_p0 >> 32) + (_p1 & 0xFFFFFFFFull) + (_p2 & 0xFFFFFFFFull); "
                    f"uint64_t _hi = _p3 + (_p1 >> 32) + (_p2 >> 32) + (_m >> 32); "
                    f"{_aw(rc, '_hi')} }}",
                    False,
                )

    # --- FPTI / BWX / CIX integer extensions (0x1C) ---
    if op == 0x1C:
        is_lit = bool((word >> 12) & 1)
        fn = (word >> 5) & 0x7F
        lit = (word >> 13) & 0xFF
        b_expr = f"{lit}ull" if is_lit else _ar(rb)
        b_asm = f"0x{lit:x}" if is_lit else ALPHA_REG_NAMES[rb]
        c_asm = ALPHA_REG_NAMES[rc]
        if fn == 0x00:  # sextb
            return f"sextb {b_asm}, {c_asm}", _aw(rc, f"(uint64_t)(int64_t)(int8_t)(uint8_t)({b_expr})"), False
        if fn == 0x01:  # sextw
            return f"sextw {b_asm}, {c_asm}", _aw(rc, f"(uint64_t)(int64_t)(int16_t)(uint16_t)({b_expr})"), False
        if fn == 0x30:  # ctpop
            return f"ctpop {b_asm}, {c_asm}", (
                f"{{ uint64_t _x = ({b_expr}), _n = 0ull; while (_x) {{ _x &= (_x - 1ull); _n++; }} {_aw(rc, '_n')} }}"
            ), False
        if fn == 0x32:  # ctlz
            return f"ctlz {b_asm}, {c_asm}", (
                f"{{ uint64_t _x = ({b_expr}), _n = 0ull; if (_x == 0ull) _n = 64ull; "
                f"else {{ while ((_x & (1ull << 63)) == 0ull) {{ _x <<= 1; _n++; }} }} {_aw(rc, '_n')} }}"
            ), False
        if fn == 0x33:  # cttz
            return f"cttz {b_asm}, {c_asm}", (
                f"{{ uint64_t _x = ({b_expr}), _n = 0ull; if (_x == 0ull) _n = 64ull; "
                f"else {{ while ((_x & 1ull) == 0ull) {{ _x >>= 1; _n++; }} }} {_aw(rc, '_n')} }}"
            ), False

    # --- FP canonical fnop (cpys $f31, $f31, $f31 = 0x5fff041f) ---
    if word == 0x5FFF041F:
        return "fnop", "/* fnop */", False

    # --- MISC (0x18: trapb, excb, mb, wmb) ---
    if op == 0x18 and (word & 0xFFFF) in (0x0000, 0x0400, 0x4000, 0x4400):
        mn_m = {0x0000: "trapb", 0x0400: "excb", 0x4000: "mb", 0x4400: "wmb"}[word & 0xFFFF]
        return mn_m, f"/* {mn_m} */", False

    # --- Jump / JSR / RET (0x1A) ---
    if op == 0x1A:
        sub = (word >> 14) & 3
        mn_j = ("jmp", "jsr", "ret", "jsr_coroutine")[sub]
        asm = f"{mn_j} {ALPHA_REG_NAMES[ra]}, ({ALPHA_REG_NAMES[rb]})"
        stmt = (
            f"{{ uint32_t _tgt = (uint32_t)({_ar(rb)} & ~3ull); "
            f"{_aw(ra, _sext32(f'0x{next_va:08x}u'))} "
            f"c->pc = _tgt; JANUS_MUSTTAIL return janus_alpha_dispatch(c); }}"
        )
        return asm, stmt, True

    # --- Unconditional & conditional branches (0x30..0x3F) ---
    if op in (0x30, 0x34):  # br / bsr
        tgt = _alpha_branch_target(va, word)
        mn_b = "br" if op == 0x30 else "bsr"
        asm = f"{mn_b} {ALPHA_REG_NAMES[ra]}, 0x{tgt:08x}"
        t_stmt = f"JANUS_MUSTTAIL return A_{tgt:08x}(c);" if tgt in leader_set else f"c->pc = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_alpha_dispatch(c);"
        link = f"{_aw(ra, _sext32(f'0x{next_va:08x}u'))} " if ra != 31 else ""
        return asm, f"{link}{t_stmt}", True

    br_conds = {
        0x38: ("blbc", f"(({_ar(ra)} & 1ull) == 0ull)"),
        0x39: ("beq",  f"({_ar(ra)} == 0ull)"),
        0x3A: ("blt",  f"((int64_t){_ar(ra)} < 0)"),
        0x3B: ("ble",  f"((int64_t){_ar(ra)} <= 0)"),
        0x3C: ("blbs", f"(({_ar(ra)} & 1ull) != 0ull)"),
        0x3D: ("bne",  f"({_ar(ra)} != 0ull)"),
        0x3E: ("bge",  f"((int64_t){_ar(ra)} >= 0)"),
        0x3F: ("bgt",  f"((int64_t){_ar(ra)} > 0)"),
    }
    if op in br_conds:
        mn_b, cond = br_conds[op]
        tgt = _alpha_branch_target(va, word)
        asm = f"{mn_b} {ALPHA_REG_NAMES[ra]}, 0x{tgt:08x}"
        t_stmt = f"JANUS_MUSTTAIL return A_{tgt:08x}(c);" if tgt in leader_set else f"c->pc = 0x{tgt:08x}u; JANUS_MUSTTAIL return janus_alpha_dispatch(c);"
        f_stmt = f"JANUS_MUSTTAIL return A_{next_va:08x}(c);" if next_va in leader_set else f"c->pc = 0x{next_va:08x}u; JANUS_MUSTTAIL return janus_alpha_dispatch(c);"
        return asm, f"if ({cond}) {{ {t_stmt} }} {f_stmt}", True

    b = struct.pack("<I", word)
    raise UnsupportedInstructionError(
        f"Unsupported DEC Alpha instruction at 0x{va:08x}: op=0x{op:02x} word=0x{word:08x} [{b.hex(' ')}]"
    )


def lift_alpha_driver(
    driver: LoadedDriver,
    prefix: Optional[str] = None,
    embed_image: bool = True,
    strict: bool = True,
) -> LiftResult:
    """Lift a DEC Alpha AXP PE32 Windows NT kernel driver into portable C."""
    if driver.arch != "alpha_le":
        raise ValueError(f"lift_alpha_driver requires alpha_le driver, got {driver.arch}")

    pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in driver.name.lower())
    insns: Dict[int, int] = {}
    leaders: Set[int] = {driver.entry_va}

    # Discover all instructions from .pdata function table (PE32) or recursive-descent CFG (ELF64 .so / ECOFF)
    branch_ops = {0x1A, 0x30, 0x34, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F}
    if driver.pdata_funcs:
        for pf in driver.pdata_funcs:
            leaders.add(pf.begin_va)
            for va in range(pf.begin_va, pf.end_va, 4):
                if driver.va_in_image(va) and driver.va_in_image(va + 3):
                    insns[va] = driver.read_u32(va)
    else:
        worklist: List[int] = []
        visited_starts: Set[int] = set()

        def _add_alpha_seed(va: int) -> None:
            va &= 0xFFFFFFFF
            if (va & 3) != 0 or not driver.is_code_va(va) or not driver.va_in_image(va + 3):
                return
            leaders.add(va)
            if va not in visited_starts:
                visited_starts.add(va)
                worklist.append(va)

        _add_alpha_seed(driver.entry_va)
        for ev in driver.exports.values():
            _add_alpha_seed(ev)
        for rt in driver.reloc_targets:
            _add_alpha_seed(rt)

        while worklist:
            va = worklist.pop()
            while driver.is_code_va(va) and driver.va_in_image(va + 3):
                if va in insns:
                    break
                w = driver.read_u32(va)
                insns[va] = w
                op = (w >> 26) & 0x3F
                if op in branch_ops:
                    fall = (va + 4) & 0xFFFFFFFF
                    if op == 0x1A:  # jmp / jsr / ret / jsr_coroutine
                        sub = (w >> 14) & 3
                        if sub in (1, 3):  # jsr / jsr_coroutine returns to fallthrough
                            _add_alpha_seed(fall)
                    elif op == 0x30:  # br (unconditional; ra != 31 may link)
                        tgt = _alpha_branch_target(va, w)
                        _add_alpha_seed(tgt)
                        if ((w >> 21) & 31) != 31:
                            _add_alpha_seed(fall)
                    elif op == 0x34:  # bsr
                        _add_alpha_seed(_alpha_branch_target(va, w))
                        _add_alpha_seed(fall)
                    else:  # conditional branches 0x38..0x3F
                        _add_alpha_seed(_alpha_branch_target(va, w))
                        _add_alpha_seed(fall)
                    break
                va = (va + 4) & 0xFFFFFFFF

    # Discover all branch targets & fallthrough leaders
    for va in sorted(insns):
        w = insns[va]
        op = (w >> 26) & 0x3F
        if op in branch_ops:
            if op != 0x1A:
                tgt = _alpha_branch_target(va, w)
                if tgt in insns:
                    leaders.add(tgt)
            fall = (va + 4) & 0xFFFFFFFF
            if fall in insns:
                leaders.add(fall)

    for rt in driver.reloc_targets:
        if rt in insns:
            leaders.add(rt)

    sorted_leaders = sorted(v for v in leaders if v in insns)
    leader_set = set(sorted_leaders)

    out: List[str] = []
    out.append(f"/* JANUS-AOT Lifted DEC Alpha AXP Driver: {driver.name} */")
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
        img_buf = bytearray(driver.image)
        is_elf64 = driver.fmt == "ELF64"
        for ie in driver.imports:
            rva = ie.iat_va - driver.image_base
            thunk = 0xFF000000 | ((ie.index & 0x003FFFFF) << 2)
            if is_elf64 and 0 <= rva <= len(img_buf) - 8:
                struct.pack_into("<Q", img_buf, rva, thunk)
            elif 0 <= rva <= len(img_buf) - 4:
                # 4-byte aligned synthetic IAT thunk (Alpha jsr clears target bits [1:0])
                struct.pack_into("<I", img_buf, rva, thunk)
        out.append(f"static const uint8_t {pfx}_image_bytes[{len(img_buf)}] = {{")
        for i in range(0, len(img_buf), 16):
            chunk = img_buf[i : i + 16]
            out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        out.append("};")
        out.append("")

    out.append("static void janus_alpha_dispatch(janus_alpha_cpu_t *c);")
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void A_{l_va:08x}(janus_alpha_cpu_t *c);")
    out.append("")

    unsupported: List[str] = []
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void A_{l_va:08x}(janus_alpha_cpu_t *c) {{")
        out.append("    c->block_count++;")
        va = l_va
        terminated = False
        while va in insns:
            if va != l_va and va in leader_set:
                break
            w = insns[va]
            hb = struct.pack("<I", w).hex(" ")
            try:
                asm, stmt, term = _decode_and_emit_alpha(va, w, leader_set)
                out.append(f"    /* {va:08x}: {hb} | {asm} */")
                out.append(f"    {stmt}")
                if term:
                    terminated = True
                    break
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                out.append(f"    /* {va:08x}: {hb} | UNSUPPORTED: {exc} */")
                out.append(f"    c->halted = -1; c->pc = 0x{va:08x}u; return;")
                terminated = True
                break
            va = (va + 4) & 0xFFFFFFFF

        if not terminated:
            if va in leader_set:
                out.append(f"    JANUS_MUSTTAIL return A_{va:08x}(c);")
            else:
                out.append(f"    c->pc = 0x{va:08x}u; JANUS_MUSTTAIL return janus_alpha_dispatch(c);")
        out.append("}")
        out.append("")

    out.append("typedef void (*janus_alpha_blk_fn)(janus_alpha_cpu_t *c);")
    out.append("typedef struct { uint32_t va; janus_alpha_blk_fn fn; } janus_alpha_map_entry_t;")
    out.append(f"static const janus_alpha_map_entry_t {pfx}_block_map[{max(1, len(sorted_leaders))}] = {{")
    for l_va in sorted_leaders:
        out.append(f"    {{ 0x{l_va:08x}u, A_{l_va:08x} }},")
    if not sorted_leaders:
        out.append("    { 0u, (janus_alpha_blk_fn)0 },")
    out.append("};")
    out.append("")
    out.append("static void janus_alpha_dispatch(janus_alpha_cpu_t *c) {")
    out.append("    uint32_t target = c->pc;")
    out.append("    if (target == JANUS_RET_SENTINEL) { return; }")
    out.append("    if ((target & JANUS_IMPORT_MASK) == JANUS_IMPORT_BASE) {")
    out.append("        c->pc = (uint32_t)c->r[26];")
    out.append("        if (c->on_import) c->on_import(c, (target & 0x00FFFFFFu) >> 2);")
    out.append("        JANUS_MUSTTAIL return janus_alpha_dispatch(c);")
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
    out.append(f"static void {pfx}_call(janus_alpha_cpu_t *c, uint32_t fn_va) {{")
    out.append("    c->r[26] = (uint64_t)(int64_t)(int32_t)JANUS_RET_SENTINEL;")
    out.append("    c->r[27] = (uint64_t)fn_va;")
    out.append("    c->pc = fn_va;")
    out.append("    janus_alpha_dispatch(c);")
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
