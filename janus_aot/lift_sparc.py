"""Clean-room Sun SPARC V8 (32-bit) & UltraSPARC V9 (64-bit) Basic-Block-to-C Lifter for JANUS-AOT.

Lifts big-endian SPARC V8 (`arch="sparc"`, ELF32 `EM_SPARC`/`EM_SPARC32PLUS`) and
64-bit UltraSPARC V9 (`arch="sparc64"`, ELF64 `EM_SPARCV9`) drivers and binaries into
freestanding, inspectable, deterministic portable C with:
  - Direct architectural bitfield decoding of 32-bit big-endian SPARC instruction words
    (`op`, `op2`, `op3`, `cond`, `rcond`, `a`, `i`, `x`, `cc`) paired with Capstone
    `CS_ARCH_SPARC` disassembly comments (`/* VA: hex | disasm */`)
  - Full SPARC V8 + V9 integer ISA coverage:
      * `sethi`, `nop`, `rd`/`wr` (`rdy`, `wry`, `rdccr`, `wrccr`, `rdpc`, `membar`/`stbar`, `flush`)
      * ALU: `add`/`addcc`/`addx`/`addxcc`, `sub`/`subcc`/`subx`/`subxcc`,
        `and`/`andcc`/`andn`/`andncc`, `or`/`orcc`/`orn`/`orncc`, `xor`/`xorcc`/`xnor`/`xnorcc`
      * Shifts: `sll`/`srl`/`sra` (32-bit) and `sllx`/`srlx`/`srax` (64-bit V9)
      * Multiply/Divide: `umul`/`smul`/`umulcc`/`smulcc`/`udiv`/`sdiv`/`udivcc`/`sdivcc` (with `Y` reg),
        plus V9 `mulx`/`udivx`/`sdivx`/`popc`
      * Register windows: `save`, `restore` (and V9 `return`)
      * Big-endian loads & stores: `ldub`/`ldsb`/`lduh`/`ldsh`/`ld`/`ldsw`/`ldx`/`ldd`,
        `stb`/`sth`/`st`/`stx`/`std`, plus `ldstub`/`swap`/`prefetch`
      * Exact branch delay slots & annul bit (`,a`):
          - `ba,a` never executes its delay slot
          - Conditional `b<cc>,a` / `bp<cc>,a` / `b<r>,a` executes its delay slot ONLY when taken
          - Non-annulled branches evaluate their condition BEFORE executing the delay slot
          - `call` writes `%o7 = va` BEFORE executing the delay slot
          - `jmpl` (`ret`/`retl`/indirect call) computes target and writes `rd = va` BEFORE executing
            the delay slot (so `ret; restore` and `retl; <op>` execute with exact SPARC semantics)
      * V9 conditional moves (`movcc`, `movr`) and register branches (`brz`..`brgez`)
  - Fail-closed lifting (`strict=True` default) on unsupported opcodes and fail-closed
    runtime indirect dispatch (`SPARC_RET_SENTINEL = 0xFFFFFFFFFFFFFFF8ull` / `0xFFFFFFF8u`
    with `<pfx>_call` initializing `%o7 = RET_SENTINEL - 8` so both `ret` and `retl` return cleanly)

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    import capstone
except ImportError:  # pragma: no cover - pure-Python / Pyodide browser mode
    capstone = None  # type: ignore[assignment]

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


SPARC_RET_SENTINEL_32 = 0xFFFFFFF8
SPARC_RET_SENTINEL_64 = 0xFFFFFFFFFFFFFFF8
SPARC_IMPORT_BASE_32 = 0xFF000000
SPARC_IMPORT_MASK_32 = 0xFF000000
SPARC_IMPORT_BASE_64 = 0xFFFF000000000000
SPARC_IMPORT_MASK_64 = 0xFFFF000000000000


_SPARC_EXTRA_HELPERS = r'''#ifndef JANUS_SPARC_EXTRA_HELPERS
#define JANUS_SPARC_EXTRA_HELPERS
JANUS_INLINE uint64_t sparc_sra32(uint64_t a, uint32_t sh) {
    uint32_t u = (uint32_t)a;
    sh &= 31u;
    if (sh == 0u) return (uint64_t)(int64_t)(int32_t)u;
    uint32_t r = (u & 0x80000000u) ? ((u >> sh) | (~0u << (32u - sh))) : (u >> sh);
    return (uint64_t)(int64_t)(int32_t)r;
}
JANUS_INLINE uint64_t sparc_sra64(uint64_t a, uint32_t sh) {
    sh &= 63u;
    if (sh == 0u) return a;
    return (a & (1ull << 63)) ? ((a >> sh) | (~0ull << (64u - sh))) : (a >> sh);
}
JANUS_INLINE uint64_t sparc_udiv(janus_sparc_cpu_t *c, uint64_t a, uint64_t b, int set_cc) {
    uint32_t d = (uint32_t)b;
    if (d == 0u) {
        if (c->bus) c->bus->trap_count++;
        c->halted = 1;
        return 0ull;
    }
    uint64_t num = (((uint64_t)(uint32_t)c->y) << 32) | (uint64_t)(uint32_t)a;
    uint64_t q = num / (uint64_t)d;
    int ovf = (q > 0xFFFFFFFFull);
    uint32_t r32 = ovf ? 0xFFFFFFFFu : (uint32_t)q;
    if (set_cc) {
        c->icc = ((r32 & 0x80000000u) ? SPARC_N : 0u) | (r32 == 0u ? SPARC_Z : 0u) | (ovf ? SPARC_V : 0u);
        c->xcc = (r32 == 0u) ? SPARC_Z : 0u;
    }
    return (uint64_t)r32;
}
JANUS_INLINE uint64_t sparc_sdiv(janus_sparc_cpu_t *c, uint64_t a, uint64_t b, int set_cc) {
    int32_t d = (int32_t)(uint32_t)b;
    if (d == 0) {
        if (c->bus) c->bus->trap_count++;
        c->halted = 1;
        return 0ull;
    }
    uint64_t unum = (((uint64_t)(uint32_t)c->y) << 32) | (uint64_t)(uint32_t)a;
    int64_t num = (int64_t)unum;
    int64_t q;
    int ovf = 0;
    if (num == INT64_MIN && d == -1) {
        q = 0x7FFFFFFFll;
        ovf = 1;
    } else {
        q = num / (int64_t)d;
        if (q > 0x7FFFFFFFll) { q = 0x7FFFFFFFll; ovf = 1; }
        else if (q < (int64_t)INT32_MIN) { q = (int64_t)INT32_MIN; ovf = 1; }
    }
    int32_t r32 = (int32_t)q;
    uint64_t r64 = (uint64_t)(int64_t)r32;
    if (set_cc) {
        c->icc = (((uint32_t)r32 & 0x80000000u) ? SPARC_N : 0u) | (r32 == 0 ? SPARC_Z : 0u) | (ovf ? SPARC_V : 0u);
        c->xcc = ((r64 & (1ull << 63)) ? SPARC_N : 0u) | (r64 == 0ull ? SPARC_Z : 0u);
    }
    return r64;
}
JANUS_INLINE uint64_t sparc_udivx(janus_sparc_cpu_t *c, uint64_t a, uint64_t b) {
    if (b == 0ull) {
        if (c->bus) c->bus->trap_count++;
        c->halted = 1;
        return 0ull;
    }
    return a / b;
}
JANUS_INLINE uint64_t sparc_sdivx(janus_sparc_cpu_t *c, uint64_t a, uint64_t b) {
    if (b == 0ull) {
        if (c->bus) c->bus->trap_count++;
        c->halted = 1;
        return 0ull;
    }
    if ((int64_t)a == INT64_MIN && (int64_t)b == -1ll) return (uint64_t)INT64_MIN;
    return (uint64_t)((int64_t)a / (int64_t)b);
}
JANUS_INLINE int sparc_rcond(uint64_t v, int rcond) {
    int64_t sv = (int64_t)v;
    switch (rcond & 7) {
        case 1: return sv == 0;
        case 2: return sv <= 0;
        case 3: return sv < 0;
        case 5: return sv != 0;
        case 6: return sv > 0;
        case 7: return sv >= 0;
        default: return 0;
    }
}
JANUS_INLINE uint64_t sparc_popc(uint64_t v) {
    uint64_t n = 0ull;
    while (v) { v &= (v - 1ull); n++; }
    return n;
}
#endif /* JANUS_SPARC_EXTRA_HELPERS */'''


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


def _u64(val: int) -> str:
    return f"0x{val & 0xFFFFFFFFFFFFFFFF:x}ull"


def _fmt_va(va: int, is64: bool) -> str:
    return f"{va & 0xFFFFFFFFFFFFFFFF:016x}" if is64 else f"{va & 0xFFFFFFFF:08x}"


def _bname(pfx: str, va: int, is64: bool) -> str:
    return f"{pfx}_bb_{_fmt_va(va, is64)}"


def _r(idx: int) -> str:
    idx &= 31
    return "0ull" if idx == 0 else f"sparc_r(c, {idx})"


def _w(idx: int, expr: str) -> str:
    idx &= 31
    if idx == 0:
        return f"(void)({expr});"
    return f"sparc_w(c, {idx}, {expr});"


def _op2_expr(word: int) -> str:
    i = (word >> 13) & 1
    if i:
        simm13 = _sext(word & 0x1FFF, 13)
        return _u64(simm13)
    return _r(word & 31)


def _ea_expr(word: int, is64: bool) -> str:
    rs1 = (word >> 14) & 31
    base = _r(rs1)
    op2 = _op2_expr(word)
    if base == "0ull":
        raw = op2
    elif op2 == "0x0ull" or op2 == "0ull":
        raw = base
    else:
        raw = f"({base} + {op2})"
    return raw if is64 else f"(uint64_t)(uint32_t)({raw})"


def _disasm_word(md: Any, word: int, va: int) -> str:
    if md is not None:
        raw = struct.pack(">I", word & 0xFFFFFFFF)
        for ins in md.disasm(raw, va):
            text = f"{ins.mnemonic} {ins.op_str}".strip() if ins.op_str else ins.mnemonic
            return text.replace("*/", "* /")
    return f".word 0x{word:08x}"


@dataclass
class DecodedSparc:
    va: int
    word: int
    disasm: str
    kind: str  # "normal", "call", "bicc", "bpcc", "bpr", "jmpl", "return", "ticc", "unsupported"
    annul: int = 0
    cond: int = 0
    cc_sel: int = 0  # 0=icc, 2=xcc
    rcond: int = 0
    rs1: int = 0
    rd: int = 0
    target: Optional[int] = None
    has_delay_slot: bool = False
    has_fallthrough: bool = True
    unsupported_reason: Optional[str] = None


def _decode_sparc_word(va: int, word: int, is64: bool, md: Any) -> DecodedSparc:
    """Classify and validate a single 32-bit big-endian SPARC V8/V9 instruction word."""
    addr_mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
    disasm = _disasm_word(md, word, va)
    op = (word >> 30) & 3

    if op == 1:  # CALL
        disp30 = _sext(word & 0x3FFFFFFF, 30) << 2
        target = (va + disp30) & addr_mask
        return DecodedSparc(
            va=va, word=word, disasm=disasm, kind="call",
            target=target, has_delay_slot=True, has_fallthrough=True,
        )

    if op == 0:
        op2 = (word >> 22) & 7
        a = (word >> 29) & 1
        cond = (word >> 25) & 15
        if op2 == 4:  # SETHI / NOP
            return DecodedSparc(va=va, word=word, disasm=disasm, kind="normal")
        if op2 == 2:  # Bicc
            disp22 = _sext(word & 0x3FFFFF, 22) << 2
            target = (va + disp22) & addr_mask
            is_ba = (cond == 8)
            is_bn = (cond == 0)
            has_ds = not ((is_ba or is_bn) and a == 1)
            return DecodedSparc(
                va=va, word=word, disasm=disasm, kind="bicc",
                annul=a, cond=cond, cc_sel=0,
                target=None if is_bn else target,
                has_delay_slot=has_ds,
                has_fallthrough=not is_ba,
            )
        if op2 == 1:  # V9 BPcc
            cc = (word >> 20) & 3
            if cc not in (0, 2):
                return DecodedSparc(
                    va=va, word=word, disasm=disasm, kind="unsupported",
                    has_fallthrough=False,
                    unsupported_reason=f"Unsupported BPcc cc selector {cc}",
                )
            disp19 = _sext(word & 0x7FFFF, 19) << 2
            target = (va + disp19) & addr_mask
            is_ba = (cond == 8)
            is_bn = (cond == 0)
            has_ds = not ((is_ba or is_bn) and a == 1)
            return DecodedSparc(
                va=va, word=word, disasm=disasm, kind="bpcc",
                annul=a, cond=cond, cc_sel=cc,
                target=None if is_bn else target,
                has_delay_slot=has_ds,
                has_fallthrough=not is_ba,
            )
        if op2 == 3:  # V9 BPr
            rcond = (word >> 25) & 7
            bit28 = (word >> 28) & 1
            if bit28 != 0 or rcond not in (1, 2, 3, 5, 6, 7):
                return DecodedSparc(
                    va=va, word=word, disasm=disasm, kind="unsupported",
                    has_fallthrough=False,
                    unsupported_reason=f"Invalid BPr encoding (bit28={bit28}, rcond={rcond})",
                )
            d16hi = (word >> 20) & 3
            d16lo = word & 0x3FFF
            disp16 = _sext((d16hi << 14) | d16lo, 16) << 2
            target = (va + disp16) & addr_mask
            rs1 = (word >> 14) & 31
            return DecodedSparc(
                va=va, word=word, disasm=disasm, kind="bpr",
                annul=a, rcond=rcond, rs1=rs1,
                target=target, has_delay_slot=True, has_fallthrough=True,
            )
        return DecodedSparc(
            va=va, word=word, disasm=disasm, kind="unsupported",
            has_fallthrough=False,
            unsupported_reason=f"Unsupported format-0 op2={op2} (word=0x{word:08x})",
        )

    if op == 2:
        rd = (word >> 25) & 31
        op3 = (word >> 19) & 63
        rs1 = (word >> 14) & 31
        if op3 == 0x38:  # JMPL (indirect call when rd != 0 returns to va + 8)
            return DecodedSparc(
                va=va, word=word, disasm=disasm, kind="jmpl",
                rd=rd, rs1=rs1, has_delay_slot=True, has_fallthrough=(rd != 0),
            )
        if op3 == 0x39:  # V9 RETURN
            return DecodedSparc(
                va=va, word=word, disasm=disasm, kind="return",
                rs1=rs1, has_delay_slot=True, has_fallthrough=False,
            )
        if op3 == 0x3A:  # Ticc
            cond = (word >> 25) & 15
            cc = (word >> 11) & 3
            return DecodedSparc(
                va=va, word=word, disasm=disasm, kind="ticc",
                cond=cond, cc_sel=cc, has_delay_slot=False, has_fallthrough=(cond != 8),
            )
        supported_op3 = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x1A, 0x1B, 0x1C, 0x1E, 0x1F,
            0x24, 0x25, 0x26, 0x27,
            0x28, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
            0x3B, 0x3C, 0x3D,
        }
        if op3 in supported_op3:
            if op3 == 0x28 and rs1 not in (0, 2, 5, 15):
                return DecodedSparc(
                    va=va, word=word, disasm=disasm, kind="unsupported",
                    has_fallthrough=False,
                    unsupported_reason=f"Unsupported RD state register rs1={rs1}",
                )
            if op3 == 0x30 and rd not in (0, 2):
                return DecodedSparc(
                    va=va, word=word, disasm=disasm, kind="unsupported",
                    has_fallthrough=False,
                    unsupported_reason=f"Unsupported WR state register rd={rd}",
                )
            if op3 == 0x2C:
                cc2 = (word >> 18) & 1
                cc10 = (word >> 11) & 3
                if cc2 != 1 or cc10 not in (0, 2):
                    return DecodedSparc(
                        va=va, word=word, disasm=disasm, kind="unsupported",
                        has_fallthrough=False,
                        unsupported_reason=f"Unsupported MOVcc cc2={cc2} cc={cc10}",
                    )
            if op3 == 0x2F:
                rcond = (word >> 10) & 7
                if rcond not in (1, 2, 3, 5, 6, 7):
                    return DecodedSparc(
                        va=va, word=word, disasm=disasm, kind="unsupported",
                        has_fallthrough=False,
                        unsupported_reason=f"Invalid MOVr rcond={rcond}",
                    )
            return DecodedSparc(va=va, word=word, disasm=disasm, kind="normal")
        return DecodedSparc(
            va=va, word=word, disasm=disasm, kind="unsupported",
            has_fallthrough=False,
            unsupported_reason=f"Unsupported op=2 op3=0x{op3:02x} (word=0x{word:08x})",
        )

    # op == 3: Loads / Stores / Atomics
    op3 = (word >> 19) & 63
    supported_ls = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0D, 0x0E, 0x0F, 0x2D,
    }
    if op3 in supported_ls:
        return DecodedSparc(va=va, word=word, disasm=disasm, kind="normal")
    return DecodedSparc(
        va=va, word=word, disasm=disasm, kind="unsupported",
        has_fallthrough=False,
        unsupported_reason=f"Unsupported op=3 op3=0x{op3:02x} (word=0x{word:08x})",
    )


def _emit_sparc_nonbranch(d: DecodedSparc, is64: bool) -> str:
    """Emit C statement for a non-branch SPARC V8/V9 instruction."""
    word = d.word
    op = (word >> 30) & 3

    if d.kind == "unsupported":
        raise UnsupportedInstructionError(
            f"Unsupported SPARC instruction at 0x{_fmt_va(d.va, is64)}: "
            f"0x{word:08x} ({d.disasm}) [{d.unsupported_reason}]"
        )
    if d.kind != "normal":
        raise UnsupportedInstructionError(
            f"Control-transfer instruction in delay slot at 0x{_fmt_va(d.va, is64)}: "
            f"0x{word:08x} ({d.disasm})"
        )

    if op == 0:
        op2 = (word >> 22) & 7
        if op2 == 4:  # SETHI / NOP
            rd = (word >> 25) & 31
            imm22 = word & 0x3FFFFF
            if rd == 0 and imm22 == 0:
                return "/* nop */"
            return _w(rd, _u64((imm22 << 10) & 0xFFFFFFFF))
        raise UnsupportedInstructionError(f"Unsupported format-0 op2={op2} at 0x{_fmt_va(d.va, is64)}")

    if op == 2:
        rd = (word >> 25) & 31
        op3 = (word >> 19) & 63
        rs1 = (word >> 14) & 31
        i = (word >> 13) & 1
        a = _r(rs1)
        b = _op2_expr(word)

        # Basic ALU (no CC)
        if op3 == 0x00:  # add
            return _w(rd, f"({a} + {b})")
        if op3 == 0x01:  # and
            return _w(rd, f"({a} & {b})")
        if op3 == 0x02:  # or
            return _w(rd, f"({a} | {b})")
        if op3 == 0x03:  # xor
            return _w(rd, f"({a} ^ {b})")
        if op3 == 0x04:  # sub
            return _w(rd, f"({a} - {b})")
        if op3 == 0x05:  # andn
            return _w(rd, f"({a} & ~({b}))")
        if op3 == 0x06:  # orn
            return _w(rd, f"({a} | ~({b}))")
        if op3 == 0x07:  # xnor
            return _w(rd, f"(~({a} ^ {b}))")
        if op3 == 0x08:  # addx / addc
            return f"{{ uint64_t _cin = (c->icc & SPARC_C) ? 1ull : 0ull; {_w(rd, f'({a} + {b} + _cin)')} }}"
        if op3 == 0x09:  # mulx (V9)
            return _w(rd, f"({a} * {b})")
        if op3 == 0x0A:  # umul
            return (
                f"{{ uint64_t _p = (uint64_t)(uint32_t)({a}) * (uint64_t)(uint32_t)({b}); "
                f"c->y = (uint32_t)(_p >> 32); {_w(rd, '_p')} }}"
            )
        if op3 == 0x0B:  # smul
            return (
                f"{{ int64_t _p = (int64_t)(int32_t)(uint32_t)({a}) * (int64_t)(int32_t)(uint32_t)({b}); "
                f"c->y = (uint32_t)((uint64_t)_p >> 32); {_w(rd, '(uint64_t)_p')} }}"
            )
        if op3 == 0x0C:  # subx / subc
            return f"{{ uint64_t _bin = (c->icc & SPARC_C) ? 1ull : 0ull; {_w(rd, f'({a} - {b} - _bin)')} }}"
        if op3 == 0x0D:  # udivx (V9)
            return _w(rd, f"sparc_udivx(c, {a}, {b})")
        if op3 == 0x0E:  # udiv
            return _w(rd, f"sparc_udiv(c, {a}, {b}, 0)")
        if op3 == 0x0F:  # sdiv
            return _w(rd, f"sparc_sdiv(c, {a}, {b}, 0)")

        # ALU with CC
        if op3 == 0x10:  # addcc
            return (
                f"{{ uint64_t _a = {a}, _b = {b}, _r = _a + _b; "
                f"sparc_set_add_cc(c, _a, _b, _r, 0ull); {_w(rd, '_r')} }}"
            )
        if op3 == 0x11:  # andcc
            return f"{{ uint64_t _r = ({a} & {b}); sparc_set_logic_cc(c, _r); {_w(rd, '_r')} }}"
        if op3 == 0x12:  # orcc
            return f"{{ uint64_t _r = ({a} | {b}); sparc_set_logic_cc(c, _r); {_w(rd, '_r')} }}"
        if op3 == 0x13:  # xorcc
            return f"{{ uint64_t _r = ({a} ^ {b}); sparc_set_logic_cc(c, _r); {_w(rd, '_r')} }}"
        if op3 == 0x14:  # subcc
            return (
                f"{{ uint64_t _a = {a}, _b = {b}, _r = _a - _b; "
                f"sparc_set_sub_cc(c, _a, _b, _r, 0ull); {_w(rd, '_r')} }}"
            )
        if op3 == 0x15:  # andncc
            return f"{{ uint64_t _r = ({a} & ~({b})); sparc_set_logic_cc(c, _r); {_w(rd, '_r')} }}"
        if op3 == 0x16:  # orncc
            return f"{{ uint64_t _r = ({a} | ~({b})); sparc_set_logic_cc(c, _r); {_w(rd, '_r')} }}"
        if op3 == 0x17:  # xnorcc
            return f"{{ uint64_t _r = (~({a} ^ {b})); sparc_set_logic_cc(c, _r); {_w(rd, '_r')} }}"
        if op3 == 0x18:  # addxcc / addccc
            return (
                f"{{ uint64_t _a = {a}, _b = {b}, _cin = (c->icc & SPARC_C) ? 1ull : 0ull, _r = _a + _b + _cin; "
                f"sparc_set_add_cc(c, _a, _b, _r, _cin); {_w(rd, '_r')} }}"
            )
        if op3 == 0x1A:  # umulcc
            return (
                f"{{ uint64_t _p = (uint64_t)(uint32_t)({a}) * (uint64_t)(uint32_t)({b}); "
                f"c->y = (uint32_t)(_p >> 32); sparc_set_logic_cc(c, _p); {_w(rd, '_p')} }}"
            )
        if op3 == 0x1B:  # smulcc
            return (
                f"{{ int64_t _p = (int64_t)(int32_t)(uint32_t)({a}) * (int64_t)(int32_t)(uint32_t)({b}); "
                f"c->y = (uint32_t)((uint64_t)_p >> 32); sparc_set_logic_cc(c, (uint64_t)_p); {_w(rd, '(uint64_t)_p')} }}"
            )
        if op3 == 0x1C:  # subxcc / subccc
            return (
                f"{{ uint64_t _a = {a}, _b = {b}, _bin = (c->icc & SPARC_C) ? 1ull : 0ull, _r = _a - _b - _bin; "
                f"sparc_set_sub_cc(c, _a, _b, _r, _bin); {_w(rd, '_r')} }}"
            )
        if op3 == 0x1E:  # udivcc
            return _w(rd, f"sparc_udiv(c, {a}, {b}, 1)")
        if op3 == 0x1F:  # sdivcc
            return _w(rd, f"sparc_sdiv(c, {a}, {b}, 1)")

        if op3 == 0x24:  # mulscc (SPARC V8 multiply step)
            return (
                f"{{ uint32_t _rs1 = (uint32_t)({a}); "
                f"uint32_t _nv = ((((c->icc & SPARC_N) != 0u) ^ ((c->icc & SPARC_V) != 0u)) ? 0x80000000u : 0u); "
                f"uint32_t _op1 = _nv | (_rs1 >> 1); "
                f"uint32_t _op2 = (c->y & 1u) ? (uint32_t)({b}) : 0u; "
                f"uint32_t _r = _op1 + _op2; "
                f"c->y = ((uint32_t)c->y >> 1) | ((_rs1 & 1u) << 31); "
                f"sparc_set_add_cc(c, (uint64_t)_op1, (uint64_t)_op2, (uint64_t)_r, 0ull); "
                f"{_w(rd, '(uint64_t)_r')} }}"
            )

        # Shifts: SLL/SLLX, SRL/SRLX, SRA/SRAX
        if op3 in (0x25, 0x26, 0x27):
            x_bit = (word >> 12) & 1
            if i:
                sh_str = f"{(word & 0x3F) if x_bit else (word & 0x1F)}u"
            else:
                rs2 = word & 31
                mask = 63 if x_bit else 31
                sh_str = f"((uint32_t){_r(rs2)} & {mask}u)"
            if op3 == 0x25:  # sll / sllx
                return _w(rd, f"({a} << {sh_str})")
            if op3 == 0x26:  # srl / srlx
                if x_bit:
                    return _w(rd, f"({a} >> {sh_str})")
                return _w(rd, f"((uint64_t)(uint32_t)({a}) >> {sh_str})")
            if op3 == 0x27:  # sra / srax
                if x_bit:
                    return _w(rd, f"sparc_sra64({a}, {sh_str})")
                return _w(rd, f"sparc_sra32({a}, {sh_str})")

        # RD state registers / membar / stbar
        if op3 == 0x28:
            if rs1 == 0:  # rdy
                return _w(rd, "(uint64_t)(uint32_t)c->y")
            if rs1 == 2:  # rd %ccr, rd
                return _w(rd, "(uint64_t)(((c->xcc & 0xFu) << 4) | (c->icc & 0xFu))")
            if rs1 == 5:  # rd %pc, rd
                return _w(rd, _u64(d.va))
            if rs1 == 15:  # membar / stbar
                return "/* membar/stbar */"

        # V9 MOVcc
        if op3 == 0x2C:
            cond = (word >> 14) & 15
            cc10 = (word >> 11) & 3
            fl = "c->xcc" if cc10 == 2 else "c->icc"
            src = _u64(_sext(word & 0x7FF, 11)) if i else _r(word & 31)
            return f"if (sparc_cond({fl}, {cond})) {{ {_w(rd, src)} }}"

        # V9 sdivx
        if op3 == 0x2D:
            return _w(rd, f"sparc_sdivx(c, {a}, {b})")

        # V9 popc
        if op3 == 0x2E:
            return _w(rd, f"sparc_popc({b})")

        # V9 MOVr
        if op3 == 0x2F:
            rcond = (word >> 10) & 7
            src = _u64(_sext(word & 0x3FF, 10)) if i else _r(word & 31)
            return f"if (sparc_rcond({a}, {rcond})) {{ {_w(rd, src)} }}"

        # WR state registers
        if op3 == 0x30:
            if rd == 0:  # wry
                return f"c->y = (uint32_t)({a} ^ {b});"
            if rd == 2:  # wrccr
                return (
                    f"{{ uint64_t _ccr = ({a} ^ {b}); "
                    f"c->icc = (uint32_t)(_ccr & 0xFu); c->xcc = (uint32_t)((_ccr >> 4) & 0xFu); }}"
                )

        if op3 == 0x3B:  # flush
            return "/* flush */"
        if op3 == 0x3C:  # save
            return f"sparc_save(c, {rs1}, {b}, {rd});"
        if op3 == 0x3D:  # restore
            return f"sparc_restore(c, {rs1}, {b}, {rd});"

        raise UnsupportedInstructionError(
            f"Unsupported SPARC op=2 op3=0x{op3:02x} at 0x{_fmt_va(d.va, is64)}: {d.disasm}"
        )

    # op == 3: Loads / Stores
    rd = (word >> 25) & 31
    op3 = (word >> 19) & 63
    ea = _ea_expr(word, is64)
    next_mask = "" if is64 else "(uint64_t)(uint32_t)"

    if op3 == 0x00:  # ld / lduw
        return _w(rd, f"(uint64_t)janus_sparc_mem_r32(c->bus, {ea})")
    if op3 == 0x01:  # ldub
        return _w(rd, f"(uint64_t)janus_sparc_mem_r8(c->bus, {ea})")
    if op3 == 0x02:  # lduh
        return _w(rd, f"(uint64_t)janus_sparc_mem_r16(c->bus, {ea})")
    if op3 == 0x03:  # ldd
        rd_even = rd & ~1
        return (
            f"{{ uint64_t _ea = {ea}; "
            f"uint32_t _hi = janus_sparc_mem_r32(c->bus, _ea); "
            f"uint32_t _lo = janus_sparc_mem_r32(c->bus, {next_mask}(_ea + 4ull)); "
            f"{_w(rd_even, '(uint64_t)_hi')} {_w(rd_even | 1, '(uint64_t)_lo')} }}"
        )
    if op3 == 0x04:  # st / stw
        return f"janus_sparc_mem_w32(c->bus, {ea}, (uint32_t){_r(rd)});"
    if op3 == 0x05:  # stb
        return f"janus_sparc_mem_w8(c->bus, {ea}, (uint8_t){_r(rd)});"
    if op3 == 0x06:  # sth
        return f"janus_sparc_mem_w16(c->bus, {ea}, (uint16_t){_r(rd)});"
    if op3 == 0x07:  # std
        rd_even = rd & ~1
        return (
            f"{{ uint64_t _ea = {ea}; "
            f"janus_sparc_mem_w32(c->bus, _ea, (uint32_t){_r(rd_even)}); "
            f"janus_sparc_mem_w32(c->bus, {next_mask}(_ea + 4ull), (uint32_t){_r(rd_even | 1)}); }}"
        )
    if op3 == 0x08:  # ldsw
        return _w(rd, f"(uint64_t)(int64_t)(int32_t)janus_sparc_mem_r32(c->bus, {ea})")
    if op3 == 0x09:  # ldsb
        return _w(rd, f"(uint64_t)(int64_t)(int8_t)janus_sparc_mem_r8(c->bus, {ea})")
    if op3 == 0x0A:  # ldsh
        return _w(rd, f"(uint64_t)(int64_t)(int16_t)janus_sparc_mem_r16(c->bus, {ea})")
    if op3 == 0x0B:  # ldx
        return _w(rd, f"janus_sparc_mem_r64(c->bus, {ea})")
    if op3 == 0x0D:  # ldstub
        return (
            f"{{ uint64_t _ea = {ea}; uint8_t _v = janus_sparc_mem_r8(c->bus, _ea); "
            f"janus_sparc_mem_w8(c->bus, _ea, 0xFFu); {_w(rd, '(uint64_t)_v')} }}"
        )
    if op3 == 0x0E:  # stx
        return f"janus_sparc_mem_w64(c->bus, {ea}, {_r(rd)});"
    if op3 == 0x0F:  # swap
        return (
            f"{{ uint64_t _ea = {ea}; uint32_t _v = janus_sparc_mem_r32(c->bus, _ea); "
            f"janus_sparc_mem_w32(c->bus, _ea, (uint32_t){_r(rd)}); {_w(rd, '(uint64_t)_v')} }}"
        )
    if op3 == 0x2D:  # prefetch
        return "/* prefetch */"

    raise UnsupportedInstructionError(
        f"Unsupported SPARC op=3 op3=0x{op3:02x} at 0x{_fmt_va(d.va, is64)}: {d.disasm}"
    )


def _read_be32(drv: LoadedDriver, va: int) -> Optional[int]:
    if not drv.is_code_va(va):
        return None
    off = va - drv.image_base
    if off < 0 or off + 4 > len(drv.image):
        return None
    return struct.unpack_from(">I", drv.image, off)[0]


def _discover_sparc_cfg(
    drv: LoadedDriver,
    md: capstone.Cs,
    is64: bool,
    extra_roots: Optional[Sequence[int]] = None,
) -> Tuple[Dict[int, DecodedSparc], Set[int]]:
    """Recursive descent SPARC V8/V9 CFG discovery handling delay slots and annul bits."""
    addr_mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
    insns: Dict[int, DecodedSparc] = {}
    leaders: Set[int] = set()
    worklist: List[int] = []
    visited_starts: Set[int] = set()

    def add_leader(va: int) -> None:
        va &= addr_mask
        if (va & 3) != 0 or va in drv.iat_by_va or not drv.is_code_va(va):
            return
        leaders.add(va)
        if va not in visited_starts:
            visited_starts.add(va)
            worklist.append(va)

    add_leader(drv.entry_va)
    for exp_va in drv.exports.values():
        add_leader(exp_va)
    for rel_va in drv.reloc_targets:
        add_leader(rel_va)
    if extra_roots:
        for rva in extra_roots:
            add_leader(rva)

    def decode_at(va: int) -> Optional[DecodedSparc]:
        va &= addr_mask
        if va in insns:
            return insns[va]
        word = _read_be32(drv, va)
        if word is None:
            return None
        d = _decode_sparc_word(va, word, is64, md)
        insns[va] = d
        return d

    while worklist:
        va = worklist.pop()
        while True:
            d = decode_at(va)
            if d is None:
                break
            if d.kind == "normal":
                va = (va + 4) & addr_mask
                if va in leaders:
                    break
                continue

            if d.kind == "ticc":
                if d.has_fallthrough:
                    add_leader((va + 4) & addr_mask)
                break

            if d.kind == "unsupported":
                break

            # Control transfer with optional delay slot (call, bicc, bpcc, bpr, jmpl, return)
            if d.has_delay_slot:
                decode_at((va + 4) & addr_mask)
            if d.target is not None:
                add_leader(d.target)
            if d.has_fallthrough:
                add_leader((va + 8) & addr_mask)
            break

    return insns, leaders


def _jump_target_stmt(
    pfx: str,
    target: int,
    leader_set: Set[int],
    dispatch_pc_fn: str,
    is64: bool,
    avoid_self_va: Optional[int] = None,
    iat_by_va: Optional[Dict[int, Any]] = None,
    import_base: int = 0,
) -> str:
    addr_mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
    t = target & addr_mask
    if iat_by_va and t in iat_by_va:
        ie = iat_by_va[t]
        return f"c->pc = {_u64(import_base | ie.index)}; JANUS_MUSTTAIL return {dispatch_pc_fn}(c);"
    if t in leader_set and t != avoid_self_va:
        return f"JANUS_MUSTTAIL return {_bname(pfx, t, is64)}(c);"
    return f"c->pc = {_u64(t)}; JANUS_MUSTTAIL return {dispatch_pc_fn}(c);"


def lift_sparc_driver(
    drv: LoadedDriver,
    prefix: str = "sparc_drv",
    extra_roots: Optional[Sequence[int]] = None,
    embed_image: bool = True,
    strict: bool = True,
) -> LiftResult:
    """Lift a SPARC V8 (`sparc`) or UltraSPARC V9 (`sparc64`) driver into portable C."""
    if drv.arch not in ("sparc", "sparc64"):
        raise ValueError(f"lift_sparc_driver requires 'sparc' or 'sparc64' driver, got {drv.arch!r}")

    is64 = (drv.arch == "sparc64")
    addr_mask = 0xFFFFFFFFFFFFFFFF if is64 else 0xFFFFFFFF
    ret_sentinel = SPARC_RET_SENTINEL_64 if is64 else SPARC_RET_SENTINEL_32
    import_base = SPARC_IMPORT_BASE_64 if is64 else SPARC_IMPORT_BASE_32
    import_mask = SPARC_IMPORT_MASK_64 if is64 else SPARC_IMPORT_MASK_32

    pfx_raw = (prefix or drv.name or "sparc_drv").lower()
    pfx = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in pfx_raw)
    if pfx and pfx[0].isdigit():
        pfx = "_" + pfx
    if not pfx:
        pfx = "sparc_drv"
    upfx = pfx.upper()
    dispatch_pc_fn = f"{pfx}_dispatch_pc"
    dispatch_fn = f"{pfx}_dispatch"

    if capstone is not None:
        cs_mode = capstone.CS_MODE_BIG_ENDIAN | (capstone.CS_MODE_V9 if is64 else 0)
        md = capstone.Cs(capstone.CS_ARCH_SPARC, cs_mode)
    else:
        md = None

    insns, leaders = _discover_sparc_cfg(drv, md, is64, extra_roots=extra_roots)
    sorted_leaders = sorted(va for va in leaders if va in insns)
    leader_set = set(sorted_leaders)

    out: List[str] = []
    out.append("#ifndef JANUS_MAX_REGIONS")
    out.append("#define JANUS_MAX_REGIONS 32")
    out.append("#endif")
    out.append("#define JANUS_NEED_SPARC_RUNTIME")
    out.append(RUNTIME_HEADER)
    out.append("/* Auto-generated by JANUS-AOT SPARC V8/V9 Lifter (clean-room Apache-2.0) */")
    out.append(f"/* Source: {drv.name} ({drv.fmt}/{drv.arch}, sha256={drv.sha256}) */")
    out.append(
        f"/* ImageBase=0x{_fmt_va(drv.image_base, is64)}, EntryVA=0x{_fmt_va(drv.entry_va, is64)}, "
        f"Size=0x{len(drv.image):x}, Blocks={len(sorted_leaders)} */"
    )
    out.append(_SPARC_EXTRA_HELPERS)
    out.append("")
    out.append(f"#define {upfx}_IMAGE_BASE       {_u64(drv.image_base)}")
    out.append(f"#define {upfx}_IMAGE_SIZE       0x{len(drv.image):x}u")
    out.append(f"#define {upfx}_ENTRY_VA         {_u64(drv.entry_va)}")
    out.append(f"#define {upfx}_IMPORT_COUNT     {len(drv.imports)}u")
    out.append(f"#define {upfx}_BLOCK_COUNT      {len(sorted_leaders)}u")
    out.append(f"#define {upfx}_RET_SENTINEL     {_u64(ret_sentinel)}")
    out.append(f"#define {upfx}_IMPORT_BASE      {_u64(import_base)}")
    out.append(f"#define {upfx}_IMPORT_MASK      {_u64(import_mask)}")
    out.append(f"#define {upfx}_ADDR_MASK        {_u64(addr_mask)}")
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
        out.append(f"static const uint8_t {pfx}_image_bytes[{max(1, len(drv.image))}] = {{")
        img = bytes(drv.image)
        if img:
            for i in range(0, len(img), 16):
                chunk = img[i : i + 16]
                out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        else:
            out.append("    0x00,")
        out.append("};")
        out.append("")

    # Forward declarations (1-arg signature required by Clang JANUS_MUSTTAIL)
    out.append(f"static JANUS_NOINLINE void {dispatch_pc_fn}(janus_sparc_cpu_t *c);")
    for lva in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {_bname(pfx, lva, is64)}(janus_sparc_cpu_t *c);")
    out.append("")

    unsupported: List[str] = []
    emitted_insns = 0

    def emit_delay_slot(ds_va: int) -> Tuple[str, str]:
        nonlocal emitted_insns
        ds_va &= addr_mask
        ds = insns.get(ds_va)
        if ds is None:
            word = _read_be32(drv, ds_va)
            if word is not None:
                ds = _decode_sparc_word(ds_va, word, is64, md)
                insns[ds_va] = ds
        if ds is None:
            if strict:
                raise UnsupportedInstructionError(
                    f"Missing SPARC delay slot instruction at 0x{_fmt_va(ds_va, is64)}"
                )
            unsupported.append(f"Missing SPARC delay slot at 0x{_fmt_va(ds_va, is64)}")
            return f"/* missing delay slot 0x{_fmt_va(ds_va, is64)} */", "c->halted = 1; return;"
        emitted_insns += 1
        ds_cmt = f"/* delay {_fmt_va(ds.va, is64)}: {ds.word:08x} | {ds.disasm} */"
        try:
            ds_stmt = _emit_sparc_nonbranch(ds, is64)
        except UnsupportedInstructionError as exc:
            if strict:
                raise
            unsupported.append(str(exc))
            ds_stmt = (
                f"if (c->bus) c->bus->trap_count++; c->pc = {_u64(ds.va)}; c->halted = 1; return;"
            )
        return ds_cmt, ds_stmt

    for lva in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {_bname(pfx, lva, is64)}(janus_sparc_cpu_t *c) {{")
        out.append("    c->block_count++;")
        va = lva
        terminated = False

        while va in insns:
            if va != lva and va in leader_set:
                break
            d = insns[va]
            emitted_insns += 1
            out.append(f"    /* {_fmt_va(d.va, is64)}: {d.word:08x} | {d.disasm} */")

            if d.kind == "normal":
                try:
                    stmt = _emit_sparc_nonbranch(d, is64)
                    out.append(f"    {stmt}")
                except UnsupportedInstructionError as exc:
                    if strict:
                        raise
                    unsupported.append(str(exc))
                    out.append(f"    /* UNSUPPORTED: {exc} */")
                    out.append(
                        f"    if (c->bus) c->bus->trap_count++; c->pc = {_u64(d.va)}; c->halted = 1; return;"
                    )
                    terminated = True
                    break
                va = (va + 4) & addr_mask
                continue

            if d.kind == "unsupported":
                err = UnsupportedInstructionError(
                    f"Unsupported SPARC instruction at 0x{_fmt_va(d.va, is64)}: "
                    f"0x{d.word:08x} ({d.disasm}) [{d.unsupported_reason}]"
                )
                if strict:
                    raise err
                unsupported.append(str(err))
                out.append(f"    /* UNSUPPORTED: {err} */")
                out.append(
                    f"    if (c->bus) c->bus->trap_count++; c->pc = {_u64(d.va)}; c->halted = 1; return;"
                )
                terminated = True
                break

            if d.kind == "ticc":
                fl = "c->xcc" if d.cc_sel == 2 else "c->icc"
                if d.cond == 8:
                    out.append(
                        f"    if (c->bus) c->bus->trap_count++; c->pc = {_u64(d.va)}; c->halted = 1; return;"
                    )
                    terminated = True
                    break
                out.append(
                    f"    if (sparc_cond({fl}, {d.cond})) {{ "
                    f"if (c->bus) c->bus->trap_count++; c->pc = {_u64(d.va)}; c->halted = 1; return; }}"
                )
                va = (va + 4) & addr_mask
                continue

            fall = (va + 8) & addr_mask
            fall_stmt = _jump_target_stmt(pfx, fall, leader_set, dispatch_pc_fn, is64, avoid_self_va=lva, iat_by_va=drv.iat_by_va, import_base=import_base)

            if d.kind == "call":
                assert d.target is not None
                ds_cmt, ds_stmt = emit_delay_slot(va + 4)
                tgt_stmt = _jump_target_stmt(pfx, d.target, leader_set, dispatch_pc_fn, is64, avoid_self_va=lva, iat_by_va=drv.iat_by_va, import_base=import_base)
                out.append(f"    sparc_w(c, 15, {_u64(d.va)});")
                out.append(f"    {ds_cmt}")
                out.append(f"    {ds_stmt}")
                out.append(f"    {tgt_stmt}")
                terminated = True
                break

            if d.kind == "jmpl":
                ea = _ea_expr(d.word, is64)
                ds_cmt, ds_stmt = emit_delay_slot(va + 4)
                out.append("    {")
                out.append(f"        uint64_t _tgt = {ea};")
                if d.rd != 0:
                    out.append(f"        sparc_w(c, {d.rd}, {_u64(d.va)});")
                out.append(f"        {ds_cmt}")
                out.append(f"        {ds_stmt}")
                out.append(f"        c->pc = _tgt; JANUS_MUSTTAIL return {dispatch_pc_fn}(c);")
                out.append("    }")
                terminated = True
                break

            if d.kind == "return":
                ea = _ea_expr(d.word, is64)
                ds_cmt, ds_stmt = emit_delay_slot(va + 4)
                out.append("    {")
                out.append(f"        uint64_t _tgt = {ea};")
                out.append("        c->cwp = (c->cwp + 1u) & 63u;")
                out.append(f"        {ds_cmt}")
                out.append(f"        {ds_stmt}")
                out.append(f"        c->pc = _tgt; JANUS_MUSTTAIL return {dispatch_pc_fn}(c);")
                out.append("    }")
                terminated = True
                break

            if d.kind in ("bicc", "bpcc"):
                fl = "c->xcc" if d.cc_sel == 2 else "c->icc"
                if d.cond == 8:  # ba / ba,a
                    assert d.target is not None
                    tgt_stmt = _jump_target_stmt(pfx, d.target, leader_set, dispatch_pc_fn, is64, avoid_self_va=lva, iat_by_va=drv.iat_by_va, import_base=import_base)
                    if d.annul == 0:
                        ds_cmt, ds_stmt = emit_delay_slot(va + 4)
                        out.append(f"    {ds_cmt}")
                        out.append(f"    {ds_stmt}")
                    else:
                        out.append("    /* ba,a: delay slot annulled */")
                    out.append(f"    {tgt_stmt}")
                    terminated = True
                    break
                if d.cond == 0:  # bn / bn,a
                    if d.annul == 0:
                        ds_cmt, ds_stmt = emit_delay_slot(va + 4)
                        out.append(f"    {ds_cmt}")
                        out.append(f"    {ds_stmt}")
                    else:
                        out.append("    /* bn,a: delay slot annulled */")
                    out.append(f"    {fall_stmt}")
                    terminated = True
                    break

                assert d.target is not None
                ds_cmt, ds_stmt = emit_delay_slot(va + 4)
                tgt_stmt = _jump_target_stmt(pfx, d.target, leader_set, dispatch_pc_fn, is64, avoid_self_va=lva, iat_by_va=drv.iat_by_va, import_base=import_base)
                cond_expr = f"sparc_cond({fl}, {d.cond})"
                if d.annul:
                    out.append(f"    if ({cond_expr}) {{")
                    out.append(f"        {ds_cmt}")
                    out.append(f"        {ds_stmt}")
                    out.append(f"        {tgt_stmt}")
                    out.append("    }")
                    out.append(f"    {fall_stmt}")
                else:
                    out.append("    {")
                    out.append(f"        int _tk = ({cond_expr}) ? 1 : 0;")
                    out.append(f"        {ds_cmt}")
                    out.append(f"        {ds_stmt}")
                    out.append(f"        if (_tk) {{ {tgt_stmt} }}")
                    out.append(f"        {fall_stmt}")
                    out.append("    }")
                terminated = True
                break

            if d.kind == "bpr":
                assert d.target is not None
                ds_cmt, ds_stmt = emit_delay_slot(va + 4)
                tgt_stmt = _jump_target_stmt(pfx, d.target, leader_set, dispatch_pc_fn, is64, avoid_self_va=lva)
                cond_expr = f"sparc_rcond({_r(d.rs1)}, {d.rcond})"
                if d.annul:
                    out.append(f"    if ({cond_expr}) {{")
                    out.append(f"        {ds_cmt}")
                    out.append(f"        {ds_stmt}")
                    out.append(f"        {tgt_stmt}")
                    out.append("    }")
                    out.append(f"    {fall_stmt}")
                else:
                    out.append("    {")
                    out.append(f"        int _tk = ({cond_expr}) ? 1 : 0;")
                    out.append(f"        {ds_cmt}")
                    out.append(f"        {ds_stmt}")
                    out.append(f"        if (_tk) {{ {tgt_stmt} }}")
                    out.append(f"        {fall_stmt}")
                    out.append("    }")
                terminated = True
                break

        if not terminated:
            out.append(f"    {_jump_target_stmt(pfx, va, leader_set, dispatch_pc_fn, is64, avoid_self_va=lva)}")
        out.append("}")
        out.append("")

    # Central fail-closed 1-arg tail-call dispatcher
    out.append(f"static JANUS_NOINLINE void {dispatch_pc_fn}(janus_sparc_cpu_t *c) {{")
    out.append(f"    uint64_t target = c->pc & {upfx}_ADDR_MASK;")
    out.append(f"    if (target == {upfx}_RET_SENTINEL) {{")
    out.append("        return;")
    out.append("    }")
    out.append(f"    if ((target & {upfx}_IMPORT_MASK) == {upfx}_IMPORT_BASE) {{")
    out.append("        uint32_t idx = (uint32_t)(target & 0x00FFFFFFull);")
    out.append(
        f'        const char *name = (idx < {upfx}_IMPORT_COUNT) ? {pfx}_imports[idx] : "";'
    )
    out.append("        if (c->on_import) { c->on_import(c, idx, name); }")
    out.append("        if (c->halted) { return; }")
    out.append(f"        c->pc = (sparc_r(c, 15) + 8ull) & {upfx}_ADDR_MASK;")
    out.append(f"        if (c->pc == {upfx}_RET_SENTINEL) {{ return; }}")
    out.append(f"        JANUS_MUSTTAIL return {dispatch_pc_fn}(c);")
    out.append("    }")
    out.append("    switch (target) {")
    for lva in sorted_leaders:
        out.append(f"        case {_u64(lva)}: JANUS_MUSTTAIL return {_bname(pfx, lva, is64)}(c);")
    for ie in drv.imports:
        if ie.iat_va not in leader_set:
            out.append(
                f"        case {_u64(ie.iat_va & addr_mask)}: "
                f"c->pc = {_u64(import_base | ie.index)}; JANUS_MUSTTAIL return {dispatch_pc_fn}(c);"
            )
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; }")
    out.append("            c->pc = target;")
    out.append("            c->halted = 1;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {dispatch_fn}(janus_sparc_cpu_t *c, uint64_t target) {{")
    out.append(f"    c->pc = target & {upfx}_ADDR_MASK;")
    out.append(f"    {dispatch_pc_fn}(c);")
    out.append("}")
    out.append("")

    # Host entry helper: initializes %o7 = RET_SENTINEL - 8 so both `ret` (after save) and `retl` return cleanly
    out.append(f"static void {pfx}_call(janus_sparc_cpu_t *c, uint64_t entry_va) {{")
    out.append(f"    c->is64 = {1 if is64 else 0};")
    out.append("    c->g[0] = 0ull;")
    out.append(f"    sparc_w(c, 15, ({upfx}_RET_SENTINEL - 8ull) & {upfx}_ADDR_MASK);")
    out.append("    c->halted = 0;")
    out.append(f"    {dispatch_fn}(c, entry_va);")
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
        insn_count=emitted_insns,
        discovered_vas=sorted_leaders,
        import_names=[ie.full_name for ie in drv.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
