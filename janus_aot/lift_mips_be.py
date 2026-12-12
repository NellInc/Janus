"""Clean-room Big-Endian MIPS 32-bit (SGI IRIX / Linux MIPS BE) Basic-Block-to-C Lifter for JANUS-AOT.

Lifts Big-Endian MIPS32 (`arch="mips_be"`, ELF32 MSB `EM_MIPS=8`) drivers and kernel
modules (SGI IRIX / Linux MIPS BE) into freestanding, inspectable, deterministic portable C with:
  - Recursive descent + section/pdata CFG discovery across big-endian 32-bit MIPS words
  - Capstone `CS_ARCH_MIPS` (`CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN`) decoding paired with
    per-instruction disassembly comments (`/* VA: hex | disasm */`)
  - Big-endian memory loads & stores (`janus_mips_be_r16`, `janus_mips_be_r32`,
    `janus_mips_be_w16`, `janus_mips_be_w32`, plus `lwl`/`lwr`/`swl`/`swr`) under
    `#define JANUS_NEED_MIPS_BE_RUNTIME`
  - Exact MIPS branch delay-slot semantics:
      * Branch condition evaluated BEFORE executing delay-slot instruction
      * Likely branches (`beql`/`bnel`/`beqzl`/`bnezl`/`blezl`/`bgtzl`/`bltzl`/`bgezl`)
        nullify the delay slot when not taken
      * `jal`/`jalr`/`bal`/`bgezal`/`bltzal` write link register (`va + 8`) BEFORE the delay slot
      * `jr`/`jalr` capture jump target BEFORE executing the delay slot
  - Full MIPS32/MIPS32r2 integer ISA coverage (ALU, shifts, rotates `rotr`/`rotrv`,
    bitfield `ext`/`ins`, sign-extend `seb`/`seh`, byte-swap `wsbh`, `clz`/`clo`,
    `movn`/`movz`, `mul`/`mult`/`multu`/`madd`/`maddu`/`msub`/`msubu`/`div`/`divu`,
    `teq`/`tne`/`tlt`/`tltu`/`tge`/`tgeu` traps)
  - Fail-closed lifting (`strict=True` default) and fail-closed indirect dispatch
  - 8-case semantic certifier (`certify_mips_be_semantics`) compiled via
    `clang -target mips-unknown-linux-gnu -O2 -mno-abicalls -fno-pic`, lifted strictly,
    and verified natively on Apple Silicon ARM64 against C reference + mutation control

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional, Sequence, Set, Tuple

import capstone
from capstone import mips_const as M

from .certifier import RiscCertReport
from .formats import LoadedDriver, load_driver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


CLANG_LLVM_BIN = "/opt/homebrew/opt/llvm/bin/clang"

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

MIPS_FPR_IDX: Dict[int, int] = {
    getattr(M, f"MIPS_REG_F{i}"): i for i in range(32) if hasattr(M, f"MIPS_REG_F{i}")
}

BRANCH_NORMAL = {
    "b", "beq", "bne", "beqz", "bnez", "blez", "bgtz", "bltz", "bgez",
    "bal", "bgezal", "bltzal",
    "bc1t", "bc1f",
    "j", "jal", "jr", "jalr",
}
BRANCH_LIKELY = {
    "beql", "bnel", "beqzl", "bnezl", "blezl", "bgtzl", "bltzl", "bgezl",
    "bgezall", "bltzall",
    "bc1tl", "bc1fl",
}
ALL_BRANCHES = BRANCH_NORMAL | BRANCH_LIKELY


_MIPS_BE_EXTRA_HELPERS = r'''#ifndef JANUS_MIPS_BE_EXTRA_HELPERS
#define JANUS_MIPS_BE_EXTRA_HELPERS

JANUS_INLINE uint32_t mips_be_sra32(uint32_t a, uint32_t sh) {
    sh &= 31u;
    if (sh == 0u) return a;
    return (a & 0x80000000u) ? ((a >> sh) | (~0u << (32u - sh))) : (a >> sh);
}
JANUS_INLINE uint32_t mips_be_rotr32(uint32_t a, uint32_t sh) {
    sh &= 31u;
    return sh ? ((a >> sh) | (a << (32u - sh))) : a;
}
JANUS_INLINE uint32_t mips_be_ext32(uint32_t a, uint32_t pos, uint32_t sz) {
    uint32_t mask = (sz >= 32u) ? 0xFFFFFFFFu : ((1u << sz) - 1u);
    return (a >> (pos & 31u)) & mask;
}
JANUS_INLINE uint32_t mips_be_ins32(uint32_t dst, uint32_t src, uint32_t pos, uint32_t sz) {
    uint32_t p = pos & 31u;
    uint32_t mask = (sz >= 32u) ? 0xFFFFFFFFu : (((1u << sz) - 1u) << p);
    return (dst & ~mask) | ((src << p) & mask);
}
JANUS_INLINE uint32_t mips_be_clz32(uint32_t a) {
    uint32_t n = 0u;
    for (int i = 31; i >= 0; --i) {
        if ((a >> (uint32_t)i) & 1u) break;
        n++;
    }
    return n;
}
JANUS_INLINE uint32_t mips_be_wsbh(uint32_t a) {
    return ((a & 0x00FF00FFu) << 8) | ((a & 0xFF00FF00u) >> 8);
}
JANUS_INLINE uint32_t mips_be_lwl(janus_bus_t *bus, uint32_t ea, uint32_t orig) {
    uint32_t al = ea & ~3u;
    uint32_t off = ea & 3u;
    uint32_t w = janus_mips_be_r32(bus, al);
    uint32_t sh = off * 8u;
    uint32_t keep = (off == 0u) ? 0u : ((1u << sh) - 1u);
    return (orig & keep) | (w << sh);
}
JANUS_INLINE uint32_t mips_be_lwr(janus_bus_t *bus, uint32_t ea, uint32_t orig) {
    uint32_t al = ea & ~3u;
    uint32_t off = ea & 3u;
    uint32_t w = janus_mips_be_r32(bus, al);
    uint32_t sh = (3u - off) * 8u;
    uint32_t keep = (off == 3u) ? 0u : (~0u << ((off + 1u) * 8u));
    return (orig & keep) | (w >> sh);
}
JANUS_INLINE void mips_be_swl(janus_bus_t *bus, uint32_t ea, uint32_t val) {
    uint32_t al = ea & ~3u;
    uint32_t off = ea & 3u;
    uint32_t cur = janus_mips_be_r32(bus, al);
    uint32_t sh = off * 8u;
    uint32_t keep = (off == 0u) ? 0u : (~0u << (32u - sh));
    janus_mips_be_w32(bus, al, (cur & keep) | (val >> sh));
}
JANUS_INLINE void mips_be_swr(janus_bus_t *bus, uint32_t ea, uint32_t val) {
    uint32_t al = ea & ~3u;
    uint32_t off = ea & 3u;
    uint32_t cur = janus_mips_be_r32(bus, al);
    uint32_t sh = (3u - off) * 8u;
    uint32_t keep = (off == 3u) ? 0u : ((1u << sh) - 1u);
    janus_mips_be_w32(bus, al, (cur & keep) | (val << sh));
}
#if defined(__GNUC__) || defined(__clang__)
#define JANUS_MIPS_BE_UNUSED __attribute__((unused))
#else
#define JANUS_MIPS_BE_UNUSED
#endif
static JANUS_MIPS_BE_UNUSED uint32_t janus_mips_be_fpr[32] = {0};
static JANUS_MIPS_BE_UNUSED uint32_t janus_mips_be_fcr31 = 0u;
static JANUS_MIPS_BE_UNUSED float mips_be_get_f32(unsigned i) {
    union { float f; uint32_t u; } _v; _v.u = janus_mips_be_fpr[i & 31u]; return _v.f;
}
static JANUS_MIPS_BE_UNUSED void mips_be_set_f32(unsigned i, float f) {
    union { float f; uint32_t u; } _v; _v.f = f; janus_mips_be_fpr[i & 31u] = _v.u;
}
static JANUS_MIPS_BE_UNUSED double mips_be_get_f64(unsigned i) {
    unsigned idx = i & 30u;
    /* MIPS32 FR=0 register convention: even reg = low 32 bits, odd reg = high 32 bits */
    union { double d; uint64_t u; } _v;
    _v.u = ((uint64_t)janus_mips_be_fpr[idx + 1u] << 32) | (uint64_t)janus_mips_be_fpr[idx];
    return _v.d;
}
static JANUS_MIPS_BE_UNUSED void mips_be_set_f64(unsigned i, double d) {
    unsigned idx = i & 30u;
    union { double d; uint64_t u; } _v; _v.d = d;
    janus_mips_be_fpr[idx + 1u] = (uint32_t)(_v.u >> 32);
    janus_mips_be_fpr[idx] = (uint32_t)_v.u;
}
static JANUS_MIPS_BE_UNUSED float mips_be_sqrt_f32(float x) {
#if defined(__clang__) || defined(__GNUC__)
    return __builtin_sqrtf(x);
#else
    if (x <= 0.0f) return 0.0f; float g = x; for (int k = 0; k < 16; ++k) g = 0.5f * (g + x / g); return g;
#endif
}
static JANUS_MIPS_BE_UNUSED double mips_be_sqrt_f64(double x) {
#if defined(__clang__) || defined(__GNUC__)
    return __builtin_sqrt(x);
#else
    if (x <= 0.0) return 0.0; double g = x; for (int k = 0; k < 24; ++k) g = 0.5 * (g + x / g); return g;
#endif
}
#endif /* JANUS_MIPS_BE_EXTRA_HELPERS */'''


def _mfreg(reg: int) -> int:
    if reg in MIPS_FPR_IDX:
        return MIPS_FPR_IDX[reg]
    raise UnsupportedInstructionError(f"Unsupported MIPS BE FP register id {reg}")


def _mreg(reg: int) -> int:
    if reg in MIPS_REG_IDX:
        return MIPS_REG_IDX[reg]
    raise UnsupportedInstructionError(f"Unsupported MIPS BE register id {reg}")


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


def _emit_mips_be_nonbranch(ins: capstone.CsInsn) -> str:
    mn = ins.mnemonic
    ops = ins.operands

    if mn in ("nop", "ssnop", "ehb", "sync", "pref"):
        return f"/* {mn} */"
    if mn == "move":
        return _mw(ops[0].reg, _mr(ops[1].reg))
    if mn == "not":
        return _mw(ops[0].reg, _sext32(f"~(uint32_t){_mr(ops[1].reg)}"))
    if mn == "lui":
        imm = (ops[1].imm & 0xFFFF) << 16
        return _mw(ops[0].reg, _sext32(f"0x{imm:08x}u"))
    if mn in ("addiu", "addi"):
        return _mw(ops[0].reg, _sext32(f"(uint32_t){_mr(ops[1].reg)} + (uint32_t)(int32_t)({ops[2].imm})"))
    if mn in ("addu", "add"):
        return _mw(ops[0].reg, _sext32(f"(uint32_t){_mr(ops[1].reg)} + (uint32_t){_mr(ops[2].reg)}"))
    if mn in ("subu", "sub"):
        return _mw(ops[0].reg, _sext32(f"(uint32_t){_mr(ops[1].reg)} - (uint32_t){_mr(ops[2].reg)}"))
    if mn in ("negu", "neg"):
        return _mw(ops[0].reg, _sext32(f"0u - (uint32_t){_mr(ops[1].reg)}"))
    if mn == "andi":
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} & 0x{ops[2].imm & 0xFFFF:x}u)"))
    if mn == "ori":
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} | 0x{ops[2].imm & 0xFFFF:x}u)"))
    if mn == "xori":
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} ^ 0x{ops[2].imm & 0xFFFF:x}u)"))
    if mn == "and":
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} & (uint32_t){_mr(ops[2].reg)})"))
    if mn == "or":
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} | (uint32_t){_mr(ops[2].reg)})"))
    if mn == "xor":
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} ^ (uint32_t){_mr(ops[2].reg)})"))
    if mn == "nor":
        return _mw(ops[0].reg, _sext32(f"~((uint32_t){_mr(ops[1].reg)} | (uint32_t){_mr(ops[2].reg)})"))

    # Shifts, rotates & bitfield ops
    if mn == "sll":
        sh = ops[2].imm & 31
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} << {sh}u)"))
    if mn == "srl":
        sh = ops[2].imm & 31
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} >> {sh}u)"))
    if mn == "sra":
        sh = ops[2].imm & 31
        return _mw(ops[0].reg, _sext32(f"mips_be_sra32((uint32_t){_mr(ops[1].reg)}, {sh}u)"))
    if mn == "sllv":
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} << ((uint32_t){_mr(ops[2].reg)} & 31u))"))
    if mn == "srlv":
        return _mw(ops[0].reg, _sext32(f"((uint32_t){_mr(ops[1].reg)} >> ((uint32_t){_mr(ops[2].reg)} & 31u))"))
    if mn == "srav":
        return _mw(ops[0].reg, _sext32(f"mips_be_sra32((uint32_t){_mr(ops[1].reg)}, (uint32_t){_mr(ops[2].reg)})"))
    if mn == "rotr":
        sh = ops[2].imm & 31
        return _mw(ops[0].reg, _sext32(f"mips_be_rotr32((uint32_t){_mr(ops[1].reg)}, {sh}u)"))
    if mn == "rotrv":
        return _mw(ops[0].reg, _sext32(f"mips_be_rotr32((uint32_t){_mr(ops[1].reg)}, (uint32_t){_mr(ops[2].reg)})"))
    if mn == "ext":
        return _mw(ops[0].reg, _sext32(f"mips_be_ext32((uint32_t){_mr(ops[1].reg)}, {ops[2].imm & 31}u, {ops[3].imm & 63}u)"))
    if mn == "ins":
        return _mw(ops[0].reg, _sext32(f"mips_be_ins32((uint32_t){_mr(ops[0].reg)}, (uint32_t){_mr(ops[1].reg)}, {ops[2].imm & 31}u, {ops[3].imm & 63}u)"))
    if mn == "seb":
        return _mw(ops[0].reg, _sext32(f"(uint32_t)(int32_t)(int8_t)(uint8_t){_mr(ops[1].reg)}"))
    if mn == "seh":
        return _mw(ops[0].reg, _sext32(f"(uint32_t)(int32_t)(int16_t)(uint16_t){_mr(ops[1].reg)}"))
    if mn == "wsbh":
        return _mw(ops[0].reg, _sext32(f"mips_be_wsbh((uint32_t){_mr(ops[1].reg)})"))
    if mn == "clz":
        return _mw(ops[0].reg, _sext32(f"mips_be_clz32((uint32_t){_mr(ops[1].reg)})"))
    if mn == "clo":
        return _mw(ops[0].reg, _sext32(f"mips_be_clz32(~(uint32_t){_mr(ops[1].reg)})"))

    # Comparisons & conditional moves
    if mn == "slt":
        return _mw(ops[0].reg, f"(((int32_t)(uint32_t){_mr(ops[1].reg)} < (int32_t)(uint32_t){_mr(ops[2].reg)}) ? 1ull : 0ull)")
    if mn == "sltu":
        return _mw(ops[0].reg, f"(((uint32_t){_mr(ops[1].reg)} < (uint32_t){_mr(ops[2].reg)}) ? 1ull : 0ull)")
    if mn == "slti":
        return _mw(ops[0].reg, f"(((int32_t)(uint32_t){_mr(ops[1].reg)} < (int32_t)({ops[2].imm})) ? 1ull : 0ull)")
    if mn == "sltiu":
        imm32 = ops[2].imm & 0xFFFFFFFF
        return _mw(ops[0].reg, f"(((uint32_t){_mr(ops[1].reg)} < 0x{imm32:08x}u) ? 1ull : 0ull)")
    if mn == "movn":
        return f"if ((uint32_t){_mr(ops[2].reg)} != 0u) {{ {_mw(ops[0].reg, _mr(ops[1].reg))} }}"
    if mn == "movz":
        return f"if ((uint32_t){_mr(ops[2].reg)} == 0u) {{ {_mw(ops[0].reg, _mr(ops[1].reg))} }}"

    # Multiply / Divide / HI / LO
    if mn == "mul":
        return _mw(ops[0].reg, _sext32(f"(uint32_t){_mr(ops[1].reg)} * (uint32_t){_mr(ops[2].reg)}"))
    if mn == "mult":
        return (
            f"{{ int64_t _p = (int64_t)(int32_t)(uint32_t){_mr(ops[0].reg)} * (int64_t)(int32_t)(uint32_t){_mr(ops[1].reg)}; "
            f"c->lo = (uint64_t)(int64_t)(int32_t)(uint32_t)_p; c->hi = (uint64_t)(int64_t)(int32_t)(uint32_t)((uint64_t)_p >> 32); }}"
        )
    if mn == "multu":
        return (
            f"{{ uint64_t _p = (uint64_t)(uint32_t){_mr(ops[0].reg)} * (uint64_t)(uint32_t){_mr(ops[1].reg)}; "
            f"c->lo = (uint64_t)(int64_t)(int32_t)(uint32_t)_p; c->hi = (uint64_t)(int64_t)(int32_t)(uint32_t)(_p >> 32); }}"
        )
    if mn in ("madd", "maddu", "msub", "msubu"):
        is_u = mn.endswith("u")
        is_sub = mn.startswith("msub")
        if is_u:
            return (
                f"{{ uint64_t _acc = (((uint64_t)(uint32_t)c->hi) << 32) | (uint64_t)(uint32_t)c->lo; "
                f"uint64_t _p = (uint64_t)(uint32_t){_mr(ops[0].reg)} * (uint64_t)(uint32_t){_mr(ops[1].reg)}; "
                f"_acc = _acc {'-' if is_sub else '+'} _p; "
                f"c->lo = (uint64_t)(int64_t)(int32_t)(uint32_t)_acc; c->hi = (uint64_t)(int64_t)(int32_t)(uint32_t)(_acc >> 32); }}"
            )
        return (
            f"{{ int64_t _acc = (int64_t)((((uint64_t)(uint32_t)c->hi) << 32) | (uint64_t)(uint32_t)c->lo); "
            f"int64_t _p = (int64_t)(int32_t)(uint32_t){_mr(ops[0].reg)} * (int64_t)(int32_t)(uint32_t){_mr(ops[1].reg)}; "
            f"_acc = _acc {'-' if is_sub else '+'} _p; "
            f"c->lo = (uint64_t)(int64_t)(int32_t)(uint32_t)_acc; c->hi = (uint64_t)(int64_t)(int32_t)(uint32_t)((uint64_t)_acc >> 32); }}"
        )
    if mn == "div":
        op_a, op_b = (ops[1], ops[2]) if len(ops) == 3 else (ops[0], ops[1])
        return (
            f"{{ int32_t _a = (int32_t)(uint32_t){_mr(op_a.reg)}, _b = (int32_t)(uint32_t){_mr(op_b.reg)}; "
            f"if (_b) {{ if (_a == INT32_MIN && _b == -1) {{ c->lo = (uint64_t)(int64_t)INT32_MIN; c->hi = 0ull; }} "
            f"else {{ c->lo = (uint64_t)(int64_t)(_a / _b); c->hi = (uint64_t)(int64_t)(_a % _b); }} }} }}"
        )
    if mn == "divu":
        op_a, op_b = (ops[1], ops[2]) if len(ops) == 3 else (ops[0], ops[1])
        return (
            f"{{ uint32_t _a = (uint32_t){_mr(op_a.reg)}, _b = (uint32_t){_mr(op_b.reg)}; "
            f"if (_b) {{ c->lo = (uint64_t)(int64_t)(int32_t)(_a / _b); c->hi = (uint64_t)(int64_t)(int32_t)(_a % _b); }} }}"
        )
    if mn == "mfhi":
        return _mw(ops[0].reg, "c->hi")
    if mn == "mflo":
        return _mw(ops[0].reg, "c->lo")
    if mn == "mthi":
        return f"c->hi = {_mr(ops[0].reg)};"
    if mn == "mtlo":
        return f"c->lo = {_mr(ops[0].reg)};"

    # Big-Endian Loads & Stores
    if mn in ("lb", "lbu", "lh", "lhu", "lw", "lwu", "sb", "sh", "sw", "lwl", "lwr", "swl", "swr"):
        mem = ops[1].mem
        ea = f"(uint32_t)((uint32_t){_mr(mem.base)} + (uint32_t)(int32_t)({mem.disp}))"
        if mn == "lb":
            return _mw(ops[0].reg, f"(uint64_t)(int64_t)(int8_t)janus_mem_r8(c->bus, {ea})")
        if mn == "lbu":
            return _mw(ops[0].reg, f"(uint64_t)janus_mem_r8(c->bus, {ea})")
        if mn == "lh":
            return _mw(ops[0].reg, f"(uint64_t)(int64_t)(int16_t)janus_mips_be_r16(c->bus, {ea})")
        if mn == "lhu":
            return _mw(ops[0].reg, f"(uint64_t)janus_mips_be_r16(c->bus, {ea})")
        if mn == "lw":
            return _mw(ops[0].reg, _sext32(f"janus_mips_be_r32(c->bus, {ea})"))
        if mn == "lwu":
            return _mw(ops[0].reg, f"(uint64_t)janus_mips_be_r32(c->bus, {ea})")
        if mn == "sb":
            return f"janus_mem_w8(c->bus, {ea}, (uint8_t){_mr(ops[0].reg)});"
        if mn == "sh":
            return f"janus_mips_be_w16(c->bus, {ea}, (uint16_t){_mr(ops[0].reg)});"
        if mn == "sw":
            return f"janus_mips_be_w32(c->bus, {ea}, (uint32_t){_mr(ops[0].reg)});"
        if mn == "lwl":
            return _mw(ops[0].reg, _sext32(f"mips_be_lwl(c->bus, {ea}, (uint32_t){_mr(ops[0].reg)})"))
        if mn == "lwr":
            return _mw(ops[0].reg, _sext32(f"mips_be_lwr(c->bus, {ea}, (uint32_t){_mr(ops[0].reg)})"))
        if mn == "swl":
            return f"mips_be_swl(c->bus, {ea}, (uint32_t){_mr(ops[0].reg)});"
        if mn == "swr":
            return f"mips_be_swr(c->bus, {ea}, (uint32_t){_mr(ops[0].reg)});"

    # Floating-Point (CP1) Loads, Stores, Moves, Arithmetic, Conversions & Compares
    if mn in ("lwc1", "swc1", "ldc1", "sdc1"):
        ft = _mfreg(ops[0].reg)
        m = ops[1].mem
        base = "0u" if _mreg(m.base) == 0 else f"(uint32_t)c->gpr[{_mreg(m.base)}]"
        ea = f"(uint32_t)({base} + (uint32_t)(int32_t)({m.disp}))"
        if mn == "lwc1":
            return f"janus_mips_be_fpr[{ft}] = janus_mips_be_r32(c->bus, {ea});"
        if mn == "swc1":
            return f"janus_mips_be_w32(c->bus, {ea}, janus_mips_be_fpr[{ft}]);"
        if mn == "ldc1":
            idx = ft & 30
            return (
                f"{{ uint32_t _ea = {ea}; janus_mips_be_fpr[{idx + 1}] = janus_mips_be_r32(c->bus, _ea); "
                f"janus_mips_be_fpr[{idx}] = janus_mips_be_r32(c->bus, _ea + 4u); }}"
            )
        idx = ft & 30
        return (
            f"{{ uint32_t _ea = {ea}; janus_mips_be_w32(c->bus, _ea, janus_mips_be_fpr[{idx + 1}]); "
            f"janus_mips_be_w32(c->bus, _ea + 4u, janus_mips_be_fpr[{idx}]); }}"
        )
    # Raw MIPS32r2 COP1X FMA (0x13 = madd/msub/nmadd/nmsub .s/.d; Capstone misdecodes fr>=8 as bc3f*)
    if len(ins.bytes) == 4:
        raw_w = int.from_bytes(ins.bytes, "big")
        if ((raw_w >> 26) & 0x3F) == 0x13:
            fr = (raw_w >> 21) & 0x1F
            ft = (raw_w >> 16) & 0x1F
            fs = (raw_w >> 11) & 0x1F
            fd = (raw_w >> 6) & 0x1F
            fn6 = raw_w & 0x3F
            if fn6 in (0x20, 0x28, 0x30, 0x38):  # madd.s, msub.s, nmadd.s, nmsub.s
                expr = {
                    0x20: f"(mips_be_get_f32({fs}) * mips_be_get_f32({ft})) + mips_be_get_f32({fr})",
                    0x28: f"(mips_be_get_f32({fs}) * mips_be_get_f32({ft})) - mips_be_get_f32({fr})",
                    0x30: f"-((mips_be_get_f32({fs}) * mips_be_get_f32({ft})) + mips_be_get_f32({fr}))",
                    0x38: f"-((mips_be_get_f32({fs}) * mips_be_get_f32({ft})) - mips_be_get_f32({fr}))",
                }[fn6]
                return f"mips_be_set_f32({fd}, {expr});"
            if fn6 in (0x21, 0x29, 0x31, 0x39):  # madd.d, msub.d, nmadd.d, nmsub.d
                expr = {
                    0x21: f"(mips_be_get_f64({fs}) * mips_be_get_f64({ft})) + mips_be_get_f64({fr})",
                    0x29: f"(mips_be_get_f64({fs}) * mips_be_get_f64({ft})) - mips_be_get_f64({fr})",
                    0x31: f"-((mips_be_get_f64({fs}) * mips_be_get_f64({ft})) + mips_be_get_f64({fr}))",
                    0x39: f"-((mips_be_get_f64({fs}) * mips_be_get_f64({ft})) - mips_be_get_f64({fr}))",
                }[fn6]
                return f"mips_be_set_f64({fd}, {expr});"

    if mn == "mfc1":
        return _mw(ops[0].reg, _sext32(f"janus_mips_be_fpr[{_mfreg(ops[1].reg)}]"))
    if mn == "mtc1":
        return f"janus_mips_be_fpr[{_mfreg(ops[1].reg)}] = (uint32_t){_mr(ops[0].reg)};"
    if mn == "mfhc1":
        fs = _mfreg(ops[1].reg)
        return _mw(ops[0].reg, _sext32(f"janus_mips_be_fpr[{(fs & 30) + 1}]"))
    if mn == "mthc1":
        fs = _mfreg(ops[1].reg)
        return f"janus_mips_be_fpr[{(fs & 30) + 1}] = (uint32_t){_mr(ops[0].reg)};"
    if mn in ("add.s", "sub.s", "mul.s", "div.s"):
        sym = {"add.s": "+", "sub.s": "-", "mul.s": "*", "div.s": "/"}[mn]
        fd, fs, ft = _mfreg(ops[0].reg), _mfreg(ops[1].reg), _mfreg(ops[2].reg)
        return f"mips_be_set_f32({fd}, mips_be_get_f32({fs}) {sym} mips_be_get_f32({ft}));"
    if mn in ("add.d", "sub.d", "mul.d", "div.d"):
        sym = {"add.d": "+", "sub.d": "-", "mul.d": "*", "div.d": "/"}[mn]
        fd, fs, ft = _mfreg(ops[0].reg), _mfreg(ops[1].reg), _mfreg(ops[2].reg)
        return f"mips_be_set_f64({fd}, mips_be_get_f64({fs}) {sym} mips_be_get_f64({ft}));"
    if mn == "mov.s":
        return f"janus_mips_be_fpr[{_mfreg(ops[0].reg)}] = janus_mips_be_fpr[{_mfreg(ops[1].reg)}];"
    if mn == "mov.d":
        fd, fs = _mfreg(ops[0].reg) & 30, _mfreg(ops[1].reg) & 30
        return f"{{ janus_mips_be_fpr[{fd}] = janus_mips_be_fpr[{fs}]; janus_mips_be_fpr[{fd + 1}] = janus_mips_be_fpr[{fs + 1}]; }}"
    if mn == "neg.s":
        return f"janus_mips_be_fpr[{_mfreg(ops[0].reg)}] = janus_mips_be_fpr[{_mfreg(ops[1].reg)}] ^ 0x80000000u;"
    if mn == "neg.d":
        fd, fs = _mfreg(ops[0].reg) & 30, _mfreg(ops[1].reg) & 30
        return f"{{ janus_mips_be_fpr[{fd + 1}] = janus_mips_be_fpr[{fs + 1}] ^ 0x80000000u; janus_mips_be_fpr[{fd}] = janus_mips_be_fpr[{fs}]; }}"
    if mn == "abs.s":
        return f"janus_mips_be_fpr[{_mfreg(ops[0].reg)}] = janus_mips_be_fpr[{_mfreg(ops[1].reg)}] & 0x7FFFFFFFu;"
    if mn == "abs.d":
        fd, fs = _mfreg(ops[0].reg) & 30, _mfreg(ops[1].reg) & 30
        return f"{{ janus_mips_be_fpr[{fd + 1}] = janus_mips_be_fpr[{fs + 1}] & 0x7FFFFFFFu; janus_mips_be_fpr[{fd}] = janus_mips_be_fpr[{fs}]; }}"
    if mn == "sqrt.s":
        return f"mips_be_set_f32({_mfreg(ops[0].reg)}, mips_be_sqrt_f32(mips_be_get_f32({_mfreg(ops[1].reg)})));"
    if mn == "sqrt.d":
        return f"mips_be_set_f64({_mfreg(ops[0].reg)}, mips_be_sqrt_f64(mips_be_get_f64({_mfreg(ops[1].reg)})));"
    if mn == "cvt.s.w":
        return f"mips_be_set_f32({_mfreg(ops[0].reg)}, (float)(int32_t)janus_mips_be_fpr[{_mfreg(ops[1].reg)}]);"
    if mn == "cvt.d.w":
        return f"mips_be_set_f64({_mfreg(ops[0].reg)}, (double)(int32_t)janus_mips_be_fpr[{_mfreg(ops[1].reg)}]);"
    if mn in ("cvt.w.s", "trunc.w.s"):
        return f"janus_mips_be_fpr[{_mfreg(ops[0].reg)}] = (uint32_t)(int32_t)mips_be_get_f32({_mfreg(ops[1].reg)});"
    if mn in ("cvt.w.d", "trunc.w.d"):
        return f"janus_mips_be_fpr[{_mfreg(ops[0].reg)}] = (uint32_t)(int32_t)mips_be_get_f64({_mfreg(ops[1].reg)});"
    if mn == "cvt.d.s":
        return f"mips_be_set_f64({_mfreg(ops[0].reg)}, (double)mips_be_get_f32({_mfreg(ops[1].reg)}));"
    if mn == "cvt.s.d":
        return f"mips_be_set_f32({_mfreg(ops[0].reg)}, (float)mips_be_get_f64({_mfreg(ops[1].reg)}));"
    if mn.startswith("c.") and (mn.endswith(".s") or mn.endswith(".d")):
        is_d = mn.endswith(".d")
        pred = mn[2:-2]
        fs, ft = _mfreg(ops[-2].reg), _mfreg(ops[-1].reg)
        ga = f"mips_be_get_f64({fs})" if is_d else f"mips_be_get_f32({fs})"
        gb = f"mips_be_get_f64({ft})" if is_d else f"mips_be_get_f32({ft})"
        cond_map = {
            "eq": "(_a == _b)", "olt": "(_a < _b)", "lt": "(_a < _b)",
            "ole": "(_a <= _b)", "le": "(_a <= _b)", "un": "(_a != _a || _b != _b)",
            "ueq": "(_a == _b || _a != _a || _b != _b)", "ult": "(_a < _b || _a != _a || _b != _b)",
            "ule": "(_a <= _b || _a != _a || _b != _b)",
        }
        ce = cond_map.get(pred, "(_a == _b)")
        ty = "double" if is_d else "float"
        return f"{{ {ty} _a = {ga}, _b = {gb}; janus_mips_be_fcr31 = ({ce}) ? 1u : 0u; }}"
    if mn in ("movt.s", "movf.s", "movt.d", "movf.d"):
        want = "1u" if mn.startswith("movt") else "0u"
        if mn.endswith(".s"):
            return f"if ((janus_mips_be_fcr31 & 1u) == {want}) janus_mips_be_fpr[{_mfreg(ops[0].reg)}] = janus_mips_be_fpr[{_mfreg(ops[1].reg)}];"
        fd, fs = _mfreg(ops[0].reg) & 30, _mfreg(ops[1].reg) & 30
        return f"if ((janus_mips_be_fcr31 & 1u) == {want}) {{ janus_mips_be_fpr[{fd}] = janus_mips_be_fpr[{fs}]; janus_mips_be_fpr[{fd + 1}] = janus_mips_be_fpr[{fs + 1}]; }}"
    if mn in ("movn.s", "movz.s", "movn.d", "movz.d"):
        cond = f"((uint32_t){_mr(ops[2].reg)} != 0u)" if mn.startswith("movn") else f"((uint32_t){_mr(ops[2].reg)} == 0u)"
        if mn.endswith(".s"):
            return f"if {cond} janus_mips_be_fpr[{_mfreg(ops[0].reg)}] = janus_mips_be_fpr[{_mfreg(ops[1].reg)}];"
        fd, fs = _mfreg(ops[0].reg) & 30, _mfreg(ops[1].reg) & 30
        return f"if {cond} {{ janus_mips_be_fpr[{fd}] = janus_mips_be_fpr[{fs}]; janus_mips_be_fpr[{fd + 1}] = janus_mips_be_fpr[{fs + 1}]; }}"
    if mn in ("movt", "movf"):
        want = "1u" if mn == "movt" else "0u"
        return f"if ((janus_mips_be_fcr31 & 1u) == {want}) {{ {_mw(ops[0].reg, _mr(ops[1].reg))} }}"

    # Traps (e.g., LLVM divide-by-zero teq $divisor, $zero, 7)
    if mn in ("teq", "tne", "tlt", "tltu", "tge", "tgeu"):
        cmp_map = {
            "teq":  f"((uint32_t){_mr(ops[0].reg)} == (uint32_t){_mr(ops[1].reg)})",
            "tne":  f"((uint32_t){_mr(ops[0].reg)} != (uint32_t){_mr(ops[1].reg)})",
            "tlt":  f"((int32_t)(uint32_t){_mr(ops[0].reg)} < (int32_t)(uint32_t){_mr(ops[1].reg)})",
            "tltu": f"((uint32_t){_mr(ops[0].reg)} < (uint32_t){_mr(ops[1].reg)})",
            "tge":  f"((int32_t)(uint32_t){_mr(ops[0].reg)} >= (int32_t)(uint32_t){_mr(ops[1].reg)})",
            "tgeu": f"((uint32_t){_mr(ops[0].reg)} >= (uint32_t){_mr(ops[1].reg)})",
        }
        return (
            f"if ({cmp_map[mn]}) {{ "
            f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = 0x{ins.address:08x}u; }} "
            f"c->pc = 0x{ins.address:08x}u; c->halted = 1; return; }}"
        )
    if mn in ("teqi", "tnei"):
        op_s = "==" if mn == "teqi" else "!="
        return (
            f"if ((int32_t)(uint32_t){_mr(ops[0].reg)} {op_s} (int32_t)({ops[1].imm})) {{ "
            f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = 0x{ins.address:08x}u; }} "
            f"c->pc = 0x{ins.address:08x}u; c->halted = 1; return; }}"
        )
    if mn in ("break", "syscall"):
        return (
            f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = 0x{ins.address:08x}u; }} "
            f"c->pc = 0x{ins.address:08x}u; c->halted = 1; return;"
        )

    hex_b = " ".join(f"{b:02x}" for b in ins.bytes)
    raise UnsupportedInstructionError(
        f"Unsupported MIPS BE instruction at 0x{ins.address:08x}: {mn} {ins.op_str} [{hex_b}]"
    )


def _mips_be_branch_cond(ins: capstone.CsInsn) -> Tuple[Optional[str], Optional[int]]:
    """Return (condition_c_expr_or_None_for_unconditional, target_va_or_None_for_reg)."""
    mn = ins.mnemonic
    ops = ins.operands
    if mn in ("b", "j", "jal", "bal"):
        return None, ops[0].imm & 0xFFFFFFFF
    if mn in ("jr", "jalr"):
        return None, None
    if mn in ("beq", "beql"):
        return f"((uint32_t){_mr(ops[0].reg)} == (uint32_t){_mr(ops[1].reg)})", ops[2].imm & 0xFFFFFFFF
    if mn in ("bne", "bnel"):
        return f"((uint32_t){_mr(ops[0].reg)} != (uint32_t){_mr(ops[1].reg)})", ops[2].imm & 0xFFFFFFFF
    if mn in ("beqz", "beqzl"):
        return f"((uint32_t){_mr(ops[0].reg)} == 0u)", ops[1].imm & 0xFFFFFFFF
    if mn in ("bnez", "bnezl"):
        return f"((uint32_t){_mr(ops[0].reg)} != 0u)", ops[1].imm & 0xFFFFFFFF
    if mn in ("blez", "blezl"):
        return f"((int32_t)(uint32_t){_mr(ops[0].reg)} <= 0)", ops[1].imm & 0xFFFFFFFF
    if mn in ("bgtz", "bgtzl"):
        return f"((int32_t)(uint32_t){_mr(ops[0].reg)} > 0)", ops[1].imm & 0xFFFFFFFF
    if mn in ("bltz", "bltzl", "bltzal", "bltzall"):
        return f"((int32_t)(uint32_t){_mr(ops[0].reg)} < 0)", ops[1].imm & 0xFFFFFFFF
    if mn in ("bgez", "bgezl", "bgezal", "bgezall"):
        return f"((int32_t)(uint32_t){_mr(ops[0].reg)} >= 0)", ops[1].imm & 0xFFFFFFFF
    if mn in ("bc1t", "bc1tl"):
        return "((janus_mips_be_fcr31 & 1u) != 0u)", ops[-1].imm & 0xFFFFFFFF
    if mn in ("bc1f", "bc1fl"):
        return "((janus_mips_be_fcr31 & 1u) == 0u)", ops[-1].imm & 0xFFFFFFFF
    raise UnsupportedInstructionError(f"Unsupported MIPS BE branch at 0x{ins.address:08x}: {mn} {ins.op_str}")


def _disasm_one_mips_be(md: capstone.Cs, drv: LoadedDriver, va: int) -> Optional[capstone.CsInsn]:
    if (va & 3) != 0 or not drv.is_code_va(va):
        return None
    off = va - drv.image_base
    if off < 0 or off + 4 > len(drv.image):
        return None
    chunk = bytes(drv.image[off : off + 4])
    for ins in md.disasm(chunk, va, count=1):
        return ins
    return None


def _discover_mips_be_cfg(
    drv: LoadedDriver,
    md: capstone.Cs,
    extra_roots: Optional[Sequence[int]] = None,
) -> Tuple[Dict[int, capstone.CsInsn], Set[int]]:
    """Recursive descent CFG discovery for Big-Endian MIPS32 handling branch delay slots."""
    insns: Dict[int, capstone.CsInsn] = {}
    leaders: Set[int] = set()
    worklist: List[int] = []
    visited: Set[int] = set()

    def add_leader(va: int) -> None:
        va &= 0xFFFFFFFF
        if (va & 3) != 0 or not drv.is_code_va(va):
            return
        leaders.add(va)
        if va not in visited:
            visited.add(va)
            worklist.append(va)

    add_leader(drv.entry_va)
    for exp_va in drv.exports.values():
        add_leader(exp_va)
    for rel_va in drv.reloc_targets:
        add_leader(rel_va)
    for pf in drv.pdata_funcs:
        add_leader(pf.begin_va)
    if extra_roots:
        for rva in extra_roots:
            add_leader(rva)

    def decode_at(va: int) -> Optional[capstone.CsInsn]:
        va &= 0xFFFFFFFF
        if va in insns:
            return insns[va]
        ins = _disasm_one_mips_be(md, drv, va)
        if ins is not None:
            insns[va] = ins
        return ins

    while worklist:
        va = worklist.pop()
        while True:
            ins = decode_at(va)
            if ins is None:
                break
            if ins.mnemonic in ALL_BRANCHES:
                decode_at((va + 4) & 0xFFFFFFFF)
                cond, tgt = _mips_be_branch_cond(ins)
                if tgt is not None:
                    add_leader(tgt)
                has_fall = not (ins.mnemonic in ("b", "j", "jr"))
                if has_fall:
                    add_leader((va + 8) & 0xFFFFFFFF)
                break
            va = (va + 4) & 0xFFFFFFFF
            if va in leaders:
                break

    return insns, leaders


def _bname(pfx: str, va: int) -> str:
    return f"{pfx}_bb_{va & 0xFFFFFFFF:08x}"


def _jump_stmt(pfx: str, target: int, leader_set: Set[int], dispatch_pc_fn: str, avoid_self: Optional[int] = None) -> str:
    t = target & 0xFFFFFFFF
    if t in leader_set and t != avoid_self:
        return f"JANUS_MUSTTAIL return {_bname(pfx, t)}(c);"
    return f"c->pc = 0x{t:08x}u; JANUS_MUSTTAIL return {dispatch_pc_fn}(c);"


def lift_mips_be_driver(
    drv: LoadedDriver,
    prefix: str = "mipsbe_drv",
    extra_roots: Optional[Sequence[int]] = None,
    embed_image: bool = True,
    strict: bool = True,
) -> LiftResult:
    """Lift a Big-Endian MIPS32 (SGI IRIX / Linux MIPS BE) driver into portable C."""
    if drv.arch != "mips_be":
        raise ValueError(f"lift_mips_be_driver requires arch='mips_be', got {drv.arch!r}")

    pfx_raw = (prefix or drv.name or "mipsbe_drv").lower()
    pfx = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in pfx_raw)
    if pfx and pfx[0].isdigit():
        pfx = "_" + pfx
    if not pfx:
        pfx = "mipsbe_drv"
    upfx = pfx.upper()
    dispatch_pc_fn = f"{pfx}_dispatch_pc"
    dispatch_fn = f"{pfx}_dispatch"

    md = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN)
    md.detail = True

    insns, leaders = _discover_mips_be_cfg(drv, md, extra_roots=extra_roots)
    sorted_leaders = sorted(va for va in leaders if va in insns)
    leader_set = set(sorted_leaders)

    out: List[str] = []
    out.append("#ifndef JANUS_MAX_REGIONS")
    out.append("#define JANUS_MAX_REGIONS 32")
    out.append("#endif")
    out.append("#define JANUS_NEED_MIPS_BE_RUNTIME")
    out.append(RUNTIME_HEADER)
    out.append("/* Auto-generated by JANUS-AOT Big-Endian MIPS32 Lifter (clean-room Apache-2.0) */")
    out.append(f"/* Source: {drv.name} ({drv.fmt}/{drv.arch}, sha256={drv.sha256}) */")
    out.append(
        f"/* ImageBase=0x{drv.image_base:08x}, EntryVA=0x{drv.entry_va:08x}, "
        f"Size=0x{len(drv.image):x}, Blocks={len(sorted_leaders)} */"
    )
    out.append(_MIPS_BE_EXTRA_HELPERS)
    out.append("")
    out.append(f"#define {upfx}_IMAGE_BASE       0x{drv.image_base:08x}u")
    out.append(f"#define {upfx}_IMAGE_SIZE       0x{len(drv.image):x}u")
    out.append(f"#define {upfx}_ENTRY_VA         0x{drv.entry_va:08x}u")
    out.append(f"#define {upfx}_IMPORT_COUNT     {len(drv.imports)}u")
    out.append(f"#define {upfx}_BLOCK_COUNT      {len(sorted_leaders)}u")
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

    out.append(f"static JANUS_NOINLINE void {dispatch_pc_fn}(janus_mips_cpu_t *c);")
    for lva in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {_bname(pfx, lva)}(janus_mips_cpu_t *c);")
    out.append("")

    unsupported: List[str] = []
    emitted_insns = 0

    for lva in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {_bname(pfx, lva)}(janus_mips_cpu_t *c) {{")
        out.append("    c->block_count++;")
        va = lva
        terminated = False

        while va in insns:
            if va != lva and va in leader_set:
                break
            ins = insns[va]
            emitted_insns += 1
            hex_b = " ".join(f"{b:02x}" for b in ins.bytes)
            dis_txt = f"{ins.mnemonic} {ins.op_str}".strip().replace("*/", "* /")
            out.append(f"    /* {va:08x}: {hex_b} | {dis_txt} */")

            if ins.mnemonic in ALL_BRANCHES:
                ds_va = (va + 4) & 0xFFFFFFFF
                ds = insns.get(ds_va)
                if ds is None:
                    ds = _disasm_one_mips_be(md, drv, ds_va)
                    if ds is not None:
                        insns[ds_va] = ds
                if ds is not None:
                    emitted_insns += 1
                    ds_hex = " ".join(f"{b:02x}" for b in ds.bytes)
                    ds_dis = f"{ds.mnemonic} {ds.op_str}".strip().replace("*/", "* /")
                    ds_comment = f"/* delay {ds_va:08x}: {ds_hex} | {ds_dis} */"
                    try:
                        ds_stmt = _emit_mips_be_nonbranch(ds)
                    except UnsupportedInstructionError as exc:
                        if strict:
                            raise
                        unsupported.append(str(exc))
                        ds_stmt = f"if (c->bus) c->bus->trap_count++; c->pc = 0x{ds_va:08x}u; c->halted = 1; return;"
                else:
                    if strict:
                        raise UnsupportedInstructionError(f"Missing MIPS BE delay slot instruction at 0x{ds_va:08x}")
                    unsupported.append(f"Missing MIPS BE delay slot at 0x{ds_va:08x}")
                    ds_comment = f"/* missing delay slot 0x{ds_va:08x} */"
                    ds_stmt = "c->halted = 1; return;"

                cond, tgt = _mips_be_branch_cond(ins)
                fall = (va + 8) & 0xFFFFFFFF
                f_stmt = _jump_stmt(pfx, fall, leader_set, dispatch_pc_fn, avoid_self=lva)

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
                    out.append(f"      c->pc = _tgt; JANUS_MUSTTAIL return {dispatch_pc_fn}(c); }}")
                elif ins.mnemonic in ("jal", "bal"):
                    assert tgt is not None
                    t_stmt = _jump_stmt(pfx, tgt, leader_set, dispatch_pc_fn, avoid_self=lva)
                    out.append(f"    c->gpr[31] = {_sext32(f'0x{fall:08x}u')};")
                    out.append(f"    {ds_comment} {ds_stmt}")
                    out.append(f"    {t_stmt}")
                elif cond is None:  # unconditional b / j
                    assert tgt is not None
                    t_stmt = _jump_stmt(pfx, tgt, leader_set, dispatch_pc_fn, avoid_self=lva)
                    out.append(f"    {ds_comment} {ds_stmt}")
                    out.append(f"    {t_stmt}")
                elif ins.mnemonic in BRANCH_LIKELY:
                    assert tgt is not None
                    t_stmt = _jump_stmt(pfx, tgt, leader_set, dispatch_pc_fn, avoid_self=lva)
                    link_stmt = f"c->gpr[31] = {_sext32(f'0x{fall:08x}u')}; " if ins.mnemonic in ("bgezall", "bltzall") else ""
                    out.append(f"    if ({cond}) {{")
                    out.append(f"        {link_stmt}{ds_comment} {ds_stmt}")
                    out.append(f"        {t_stmt}")
                    out.append("    }")
                    out.append(f"    {f_stmt}")
                else:
                    assert tgt is not None
                    t_stmt = _jump_stmt(pfx, tgt, leader_set, dispatch_pc_fn, avoid_self=lva)
                    link_stmt = f"c->gpr[31] = {_sext32(f'0x{fall:08x}u')}; " if ins.mnemonic in ("bgezal", "bltzal") else ""
                    out.append(f"    {{ int _tk = ({cond}) ? 1 : 0;")
                    out.append(f"      {link_stmt}{ds_comment} {ds_stmt}")
                    out.append(f"      if (_tk) {{ {t_stmt} }}")
                    out.append(f"      {f_stmt} }}")
                terminated = True
                break
            else:
                try:
                    stmt = _emit_mips_be_nonbranch(ins)
                    out.append(f"    {stmt}")
                except UnsupportedInstructionError as exc:
                    if strict:
                        raise
                    unsupported.append(str(exc))
                    out.append(f"    /* UNSUPPORTED: {exc} */")
                    out.append(
                        f"    if (c->bus) c->bus->trap_count++; c->pc = 0x{va:08x}u; c->halted = 1; return;"
                    )
                    terminated = True
                    break
            va = (va + 4) & 0xFFFFFFFF

        if not terminated:
            out.append(f"    {_jump_stmt(pfx, va, leader_set, dispatch_pc_fn, avoid_self=lva)}")
        out.append("}")
        out.append("")

    # Central fail-closed dispatcher
    out.append(f"static JANUS_NOINLINE void {dispatch_pc_fn}(janus_mips_cpu_t *c) {{")
    out.append("    uint32_t target = c->pc;")
    out.append("    if (target == JANUS_RET_SENTINEL) { return; }")
    out.append("    if ((target & JANUS_IMPORT_MASK) == JANUS_IMPORT_BASE) {")
    out.append("        if (c->on_import) c->on_import(c, target & 0x00FFFFFFu);")
    out.append("        if (c->halted) { return; }")
    out.append("        c->pc = (uint32_t)c->gpr[31];")
    out.append("        if (c->pc == JANUS_RET_SENTINEL) { return; }")
    out.append(f"        JANUS_MUSTTAIL return {dispatch_pc_fn}(c);")
    out.append("    }")
    out.append("    switch (target) {")
    for lva in sorted_leaders:
        out.append(f"        case 0x{lva:08x}u: JANUS_MUSTTAIL return {_bname(pfx, lva)}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    out.append("            c->pc = target;")
    out.append("            c->halted = 1;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {dispatch_fn}(janus_mips_cpu_t *c, uint32_t target) {{")
    out.append("    c->pc = target;")
    out.append(f"    {dispatch_pc_fn}(c);")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_mips_cpu_t *c, uint32_t fn_va) {{")
    out.append("    c->gpr[0] = 0ull;")
    out.append("    c->gpr[31] = (uint64_t)(int64_t)(int32_t)JANUS_RET_SENTINEL;")
    out.append("    c->halted = 0;")
    out.append(f"    {dispatch_fn}(c, fn_va);")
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


def _find_llvm_clang() -> str:
    if Path(CLANG_LLVM_BIN).is_file():
        return CLANG_LLVM_BIN
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError(f"LLVM clang not found at {CLANG_LLVM_BIN} or on PATH")


def certify_mips_be_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify Big-Endian MIPS32 (`mips_be`) lifted semantics across an 8-case C suite on native ARM64 (-O2)."""
    clang_bin = _find_llvm_clang()
    pfx = "cert_mips_be"
    upfx = pfx.upper()

    guest_c = r'''
#include <stdint.h>

__attribute__((noinline))
uint32_t m_alu(uint32_t a, uint32_t b) {
    uint32_t s = a + b;
    uint32_t d = a - b;
    uint32_t c = (s < a) ? 0x1111u : 0x2222u;
    return (s ^ d) + (a & ~b) + ~(a | b) + c;
}

__attribute__((noinline))
uint32_t m_shifts(uint32_t x, uint32_t s) {
    uint32_t sh = s & 31u;
    return (x << sh) ^ (x >> sh) ^ (uint32_t)((int32_t)x >> sh);
}

__attribute__((noinline))
uint32_t m_mul_div(uint32_t a, uint32_t b) {
    uint32_t p = a * b;
    uint32_t uq = b ? (a / b) : 0u;
    uint32_t ur = b ? (a % b) : 0u;
    int32_t sq = (int32_t)b ? ((int32_t)a / (int32_t)b) : 0;
    return p ^ uq ^ (ur << 2) ^ (uint32_t)sq;
}

__attribute__((noinline))
uint32_t m_branches(uint32_t a, uint32_t b) {
    uint32_t r = 0x100u;
    if ((int32_t)a < (int32_t)b) r += (a ^ 0x1234u);
    else r += (b ^ 0x5678u);
    if (a > b) r ^= 0x55AA55AAu;
    if ((int32_t)a <= 0) r += 19u;
    return r;
}

__attribute__((noinline))
uint32_t m_be_mem_loop(uint8_t *buf, uint32_t n) {
    uint32_t acc = 0x12345678u;
    for (uint32_t i = 0; i < n; ++i) {
        buf[i] = (uint8_t)(i * 17u + 11u);
    }
    for (uint32_t i = 0; i + 4u <= n; i += 4u) {
        uint32_t be_w = ((uint32_t)buf[i] << 24) | ((uint32_t)buf[i + 1u] << 16)
                      | ((uint32_t)buf[i + 2u] << 8) | (uint32_t)buf[i + 3u];
        acc = (acc * 33u) ^ be_w;
    }
    return acc;
}

__attribute__((noinline))
uint32_t m_sext_loads(const uint8_t *buf, uint32_t off) {
    int8_t sb = (int8_t)buf[off];
    uint8_t ub = buf[off + 1u];
    int16_t sh = (int16_t)(((uint16_t)buf[off + 2u] << 8) | (uint16_t)buf[off + 3u]);
    uint16_t uh = (uint16_t)(((uint16_t)buf[off + 4u] << 8) | (uint16_t)buf[off + 5u]);
    int32_t sw = (int32_t)(((uint32_t)buf[off + 6u] << 24) | ((uint32_t)buf[off + 7u] << 16)
                         | ((uint32_t)buf[off + 8u] << 8) | (uint32_t)buf[off + 9u]);
    return (uint32_t)((int32_t)sb + (int32_t)ub + (int32_t)sh + (int32_t)uh + sw);
}

__attribute__((noinline))
uint32_t m_bitops(uint32_t a, uint32_t b) {
    uint32_t r = (a << 7) | (a >> 25);
    return r ^ ((b & 0xFF00u) >> 8) ^ (a * 11u);
}

__attribute__((noinline))
uint32_t m_nested(uint32_t a, uint32_t b) {
    uint32_t x = m_alu(a, b);
    uint32_t y = m_branches(x, b);
    return m_bitops(x, y) + m_shifts(y, a);
}

uint32_t DriverEntry(uint32_t which, uint32_t a, uint32_t b) {
    if (which == 0u) return m_alu(a, b);
    if (which == 1u) return m_shifts(a, b);
    if (which == 2u) return m_mul_div(a, b);
    if (which == 3u) return m_branches(a, b);
    if (which == 4u) return m_be_mem_loop((uint8_t *)(uintptr_t)a, b);
    if (which == 5u) return m_sext_loads((const uint8_t *)(uintptr_t)a, b);
    if (which == 6u) return m_bitops(a, b);
    return m_nested(a, b);
}
'''

    with tempfile.TemporaryDirectory(prefix="janus_cert_mips_be_") as td:
        od = Path(td)
        c_p, o_p = od / "m.c", od / "m.o"
        c_p.write_text(guest_c)
        p1 = subprocess.run(
            [
                clang_bin, "-x", "c", "-target", "mips-unknown-linux-gnu",
                "-O2", "-mno-abicalls", "-fno-pic", "-fno-jump-tables",
                "-msoft-float", "-ffreestanding", "-fno-builtin",
                "-fno-stack-protector", "-c", str(c_p), "-o", str(o_p),
            ],
            capture_output=True,
            text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"mips_be cert compile failed:\n{p1.stderr}")

        drv = load_driver(o_p, name="cert_mips_be")
        lifted = lift_mips_be_driver(drv, prefix=pfx, strict=True)
        c_src = lifted.c_source

        if inject_mutation:
            old_line = "return (a & 0x80000000u) ? ((a >> sh) | (~0u << (32u - sh))) : (a >> sh);"
            new_line = "return (a >> sh);"
            mut = c_src.replace(old_line, new_line, 1)
            assert mut != c_src, "mips_be mutation control replacement did not match!"
            c_src = mut

        ref_c = guest_c.replace("DriverEntry(", "ref_DriverEntry(")
        runner = f'''
#include <stdio.h>
#include <string.h>
{ref_c}

int main(void) {{
    int failed = 0;
    uint8_t img_ram[{upfx}_IMAGE_SIZE];
    uint8_t stk_ram[16384];
    uint8_t buf_l[64], buf_r[64];
    struct {{ const char *name; uint32_t w, a, b; int mode; }} cases[8] = {{
        {{"alu",          0, 0xF1234567u, 0x1EDCBA98u, 0}},
        {{"shifts_sra",   1, 0x8000FEDCu, 13u,         0}},
        {{"mul_div",      2, 0x12345678u, 0x00000037u, 0}},
        {{"branches_ds",  3, 0xFFFFFFF0u, 0x00000010u, 0}},
        {{"be_mem_loop",  4, 0x50000000u, 32u,         1}},
        {{"sext_loads",   5, 0x50000000u, 4u,          2}},
        {{"bitops_rotr",  6, 0x89ABCDEFu, 0x0000A53Cu, 0}},
        {{"nested_calls", 7, 0x00001234u, 0x00005678u, 0}},
    }};

    for (int i = 0; i < 8; ++i) {{
        memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
        memset(stk_ram, 0, sizeof(stk_ram));
        memset(buf_l, 0, sizeof(buf_l));
        memset(buf_r, 0, sizeof(buf_r));
        if (cases[i].mode == 2) {{
            static const uint8_t pat[10] = {{
                0x85u, 0xF1u, 0x80u, 0x12u, 0xFEu, 0xDCu, 0x89u, 0xABu, 0xCDu, 0xEFu
            }};
            memcpy(buf_l + 4, pat, 10);
            memcpy(buf_r + 4, pat, 10);
        }}
        janus_bus_t bus;
        memset(&bus, 0, sizeof(bus));
        janus_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
        janus_bus_map(&bus, 0x40000000u, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
        janus_bus_map(&bus, 0x50000000u, sizeof(buf_l), buf_l, JANUS_MEM_RAM);

        janus_mips_cpu_t cpu;
        memset(&cpu, 0, sizeof(cpu));
        cpu.bus = &bus;
        cpu.gpr[29] = 0x40003800ull; /* $sp */
        cpu.gpr[4] = (uint64_t)(int64_t)(int32_t)cases[i].w;
        cpu.gpr[5] = (uint64_t)(int64_t)(int32_t)cases[i].a;
        cpu.gpr[6] = (uint64_t)(int64_t)(int32_t)cases[i].b;
        {pfx}_call(&cpu, {upfx}_ENTRY_VA);

        uint32_t got = (uint32_t)cpu.gpr[2];
        uint32_t exp = 0;
        if (cases[i].mode == 1) exp = m_be_mem_loop(buf_r, cases[i].b);
        else if (cases[i].mode == 2) exp = m_sext_loads(buf_r, cases[i].b);
        else exp = ref_DriverEntry(cases[i].w, cases[i].a, cases[i].b);

        int ok = (bus.trap_count == 0u && bus.fault_count == 0u && cpu.halted == 0 && got == exp);
        if (cases[i].mode == 1 && memcmp(buf_l, buf_r, 64) != 0) ok = 0;
        if (!ok) {{
            printf("FAIL:%s got=0x%08x exp=0x%08x traps=%u faults=%u halted=%d\\n",
                   cases[i].name, got, exp, bus.trap_count, bus.fault_count, cpu.halted);
            failed++;
        }}
    }}
    return failed ? 1 : 0;
}}
'''
        cf, bf = od / "run_mips_be.c", od / "run_mips_be"
        cf.write_text(c_src + "\n" + runner)
        p2 = subprocess.run(
            [
                "clang", "-arch", "arm64", "-O2",
                "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-const-variable",
                str(cf), "-o", str(bf),
            ],
            capture_output=True,
            text=True,
        )
        if p2.returncode != 0:
            raise RuntimeError(f"mips_be ARM64 cert runner compile failed:\n{p2.stderr}")

        try:
            r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
            fails = [ln.split()[0][5:] for ln in r.stdout.splitlines() if ln.startswith("FAIL:")]
            if r.returncode != 0 and not fails:
                fails = [f"exit_{r.returncode}"]
        except subprocess.TimeoutExpired:
            fails = ["timeout"]

    return RiscCertReport(
        arch="mips_be",
        cases_tested=8,
        cases_passed=8 - len(fails),
        cases_failed=len(fails),
        failures=fails,
        mutation_caught=bool(inject_mutation and len(fails) > 0),
    )
