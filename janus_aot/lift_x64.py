"""Clean-room x86-64 (PE32+ AMD64) ring-0 basic-block-to-C lifter for JANUS-AOT.

Lifts 64-bit Windows kernel drivers (`.sys` PE32+ Machine 0x8664) into readable,
deterministic, freestanding portable C with:
  - `.pdata` `RUNTIME_FUNCTION` boundary-aware fixed-point recursive descent
  - Relative jump-table target discovery inside each `.pdata` function range
  - Full 16-register x86-64 semantics including automatic 32-bit zero-extension
  - RIP-relative memory addressing, 64-bit RFLAGS, and `unsigned __int128`/`__int128` 64-bit mul/div
  - Direct Ring-0 Port I/O (`in`/`out`/`rep ins*`/`rep outs*`), string ops, and `lock` atomics
  - `JANUS_NOINLINE` per-block functions + `JANUS_MUSTTAIL` dispatch (fast `-O2`, zero stack growth)
  - Fail-closed strict lifting (`strict=True`) and fail-closed runtime indirect dispatch

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

import capstone
from capstone import x86 as X

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


REG64_MAP = {
    X.X86_REG_RAX: 0, X.X86_REG_RCX: 1, X.X86_REG_RDX: 2, X.X86_REG_RBX: 3,
    X.X86_REG_RSP: 4, X.X86_REG_RBP: 5, X.X86_REG_RSI: 6, X.X86_REG_RDI: 7,
    X.X86_REG_R8: 8,  X.X86_REG_R9: 9,  X.X86_REG_R10: 10, X.X86_REG_R11: 11,
    X.X86_REG_R12: 12, X.X86_REG_R13: 13, X.X86_REG_R14: 14, X.X86_REG_R15: 15,
}
REG32_MAP = {
    X.X86_REG_EAX: 0, X.X86_REG_ECX: 1, X.X86_REG_EDX: 2, X.X86_REG_EBX: 3,
    X.X86_REG_ESP: 4, X.X86_REG_EBP: 5, X.X86_REG_ESI: 6, X.X86_REG_EDI: 7,
    X.X86_REG_R8D: 8, X.X86_REG_R9D: 9, X.X86_REG_R10D: 10, X.X86_REG_R11D: 11,
    X.X86_REG_R12D: 12, X.X86_REG_R13D: 13, X.X86_REG_R14D: 14, X.X86_REG_R15D: 15,
}
REG16_MAP = {
    X.X86_REG_AX: 0, X.X86_REG_CX: 1, X.X86_REG_DX: 2, X.X86_REG_BX: 3,
    X.X86_REG_SP: 4, X.X86_REG_BP: 5, X.X86_REG_SI: 6, X.X86_REG_DI: 7,
    X.X86_REG_R8W: 8, X.X86_REG_R9W: 9, X.X86_REG_R10W: 10, X.X86_REG_R11W: 11,
    X.X86_REG_R12W: 12, X.X86_REG_R13W: 13, X.X86_REG_R14W: 14, X.X86_REG_R15W: 15,
}
REG8L_MAP = {
    X.X86_REG_AL: 0, X.X86_REG_CL: 1, X.X86_REG_DL: 2, X.X86_REG_BL: 3,
    X.X86_REG_SPL: 4, X.X86_REG_BPL: 5, X.X86_REG_SIL: 6, X.X86_REG_DIL: 7,
    X.X86_REG_R8B: 8, X.X86_REG_R9B: 9, X.X86_REG_R10B: 10, X.X86_REG_R11B: 11,
    X.X86_REG_R12B: 12, X.X86_REG_R13B: 13, X.X86_REG_R14B: 14, X.X86_REG_R15B: 15,
}
REG8H_MAP = {
    X.X86_REG_AH: 0, X.X86_REG_CH: 1, X.X86_REG_DH: 2, X.X86_REG_BH: 3,
}
SEG_REGS = {
    X.X86_REG_CS, X.X86_REG_DS, X.X86_REG_ES, X.X86_REG_FS, X.X86_REG_GS, X.X86_REG_SS,
}
XMM_REG_MAP = {
    getattr(X, f"X86_REG_XMM{i}"): i for i in range(16) if hasattr(X, f"X86_REG_XMM{i}")
}

_X64_SSE_HELPERS = r'''#ifndef JANUS_X64_SSE_HELPERS_DEFINED
#define JANUS_X64_SSE_HELPERS_DEFINED 1
#if defined(__GNUC__) || defined(__clang__)
#define JANUS_X64_UNUSED __attribute__((unused))
#else
#define JANUS_X64_UNUSED
#endif
#define janus_x64_xmm_lo (c->fp_xmm_lo)
#define janus_x64_xmm_hi (c->fp_xmm_hi)
#define janus_x64_ymm_hi_lo (c->fp_ymm_hi_lo)
#define janus_x64_ymm_hi_hi (c->fp_ymm_hi_hi)
#define janus_x64_st (c->fp_st)
#define janus_x64_ftop (c->fp_ftop)
#define janus_x64_fcw (c->fp_fcw)
#define janus_x64_fs_base (c->fs_base)
#define janus_x64_gs_base (c->gs_base)

/* CVT uses default nearest-even; CVTT truncates. No out-of-range C casts. */
static JANUS_X64_UNUSED uint64_t x64_cvt_int(janus_x64_cpu_t *c, double v, int bits, int truncate) {
    const double bound = bits == 64 ? 0x1p63 : 0x1p31;
    if (v >= -0x1p63 && v < 0x1p63) {
        int64_t n = (int64_t)v;
        double rem = v - (double)n;
        if (!truncate && (rem > 0.5 || (rem == 0.5 && (n & 1)))) ++n;
        if (!truncate && (rem < -0.5 || (rem == -0.5 && (n & 1)))) --n;
        if ((double)n >= -bound && (double)n < bound) {
            if (rem != 0.0) c->mxcsr_flags |= 32u;
            return (uint64_t)n;
        }
    }
    c->mxcsr_flags |= 1u;
    return 1ull << (bits - 1);
}
#define x64_ymm_r32(...) x64_ymm_r32_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED uint32_t x64_ymm_r32_ctx(janus_x64_cpu_t *c, unsigned i, unsigned lane) {
    uint64_t w = (lane < 2u) ? janus_x64_xmm_lo[i & 15u]
               : (lane < 4u) ? janus_x64_xmm_hi[i & 15u]
               : (lane < 6u) ? janus_x64_ymm_hi_lo[i & 15u]
               : janus_x64_ymm_hi_hi[i & 15u];
    return (uint32_t)(w >> ((lane & 1u) * 32u));
}
#define x64_ymm_w32(...) x64_ymm_w32_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED void x64_ymm_w32_ctx(janus_x64_cpu_t *c, unsigned i, unsigned lane, uint32_t v) {
    uint64_t *p = (lane < 2u) ? &janus_x64_xmm_lo[i & 15u]
                : (lane < 4u) ? &janus_x64_xmm_hi[i & 15u]
                : (lane < 6u) ? &janus_x64_ymm_hi_lo[i & 15u]
                : &janus_x64_ymm_hi_hi[i & 15u];
    unsigned sh = (lane & 1u) * 32u;
    *p = (*p & ~(0xFFFFFFFFull << sh)) | ((uint64_t)v << sh);
}
#define x64_ymm_w64(...) x64_ymm_w64_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED void x64_ymm_w64_ctx(janus_x64_cpu_t *c, unsigned i, unsigned q, uint64_t v) {
    if (q == 0u) janus_x64_xmm_lo[i & 15u] = v;
    else if (q == 1u) janus_x64_xmm_hi[i & 15u] = v;
    else if (q == 2u) janus_x64_ymm_hi_lo[i & 15u] = v;
    else janus_x64_ymm_hi_hi[i & 15u] = v;
}
static JANUS_X64_UNUSED uint32_t x64_f16_to_f32_bits(uint16_t h) {
    uint32_t sign = ((uint32_t)(h & 0x8000u)) << 16;
    uint32_t exp = (uint32_t)((h >> 10) & 0x1Fu);
    uint32_t mant = (uint32_t)(h & 0x03FFu);
    if (exp == 0u) {
        if (mant == 0u) return sign;
        exp = 1u;
        while ((mant & 0x0400u) == 0u) { mant <<= 1; exp--; }
        mant &= 0x03FFu;
        return sign | ((exp + 112u) << 23) | (mant << 13);
    }
    if (exp == 31u) return sign | 0x7F800000u | (mant << 13);
    return sign | ((exp + 112u) << 23) | (mant << 13);
}
static JANUS_X64_UNUSED uint16_t x64_f32_to_f16_bits(uint32_t u) {
    uint16_t sign = (uint16_t)((u >> 16) & 0x8000u);
    int32_t exp = (int32_t)((u >> 23) & 0xFFu) - 127 + 15;
    uint32_t mant = u & 0x007FFFFFu;
    if (exp <= 0) {
        if (exp < -10) return sign;
        mant |= 0x00800000u;
        uint32_t sh = (uint32_t)(14 - exp);
        uint32_t r = (mant + (1u << (sh - 1u))) >> sh;
        return (uint16_t)(sign | (r & 0x03FFu));
    }
    if (exp >= 31) return (uint16_t)(sign | 0x7C00u | (mant ? 0x0200u : 0u));
    uint32_t h = ((uint32_t)exp << 10) | ((mant + 0x00001000u) >> 13);
    return (uint16_t)(sign | (h & 0x7FFFu));
}
static JANUS_X64_UNUSED float x64_u32_f32(uint32_t u) { union { float f; uint32_t u; } _v; _v.u = u; return _v.f; }
static JANUS_X64_UNUSED uint32_t x64_f32_u32(float f) { union { float f; uint32_t u; } _v; _v.f = f; return _v.u; }
static JANUS_X64_UNUSED double x64_u64_f64(uint64_t u) { union { double d; uint64_t u; } _v; _v.u = u; return _v.d; }
static JANUS_X64_UNUSED uint64_t x64_f64_u64(double d) { union { double d; uint64_t u; } _v; _v.d = d; return _v.u; }
static JANUS_X64_UNUSED float x64_sqrt_f32(float x) {
#if defined(__clang__) || defined(__GNUC__)
    return __builtin_sqrtf(x);
#else
    if (x <= 0.0f) return 0.0f; float g = x; for (int i = 0; i < 16; ++i) g = 0.5f * (g + x / g); return g;
#endif
}
static JANUS_X64_UNUSED double x64_sqrt_f64(double x) {
#if defined(__clang__) || defined(__GNUC__)
    return __builtin_sqrt(x);
#else
    if (x <= 0.0) return 0.0; double g = x; for (int i = 0; i < 24; ++i) g = 0.5 * (g + x / g); return g;
#endif
}
static JANUS_X64_UNUSED void x64_ucomi_flags(janus_x64_cpu_t *c, double a, double b) {
    c->rflags &= ~(uint64_t)(X86_ZF | X86_PF | X86_CF | X86_OF | X86_SF | X86_AF);
    if (a != a || b != b) {
        c->rflags |= (X86_ZF | X86_PF | X86_CF);
    } else if (a == b) {
        c->rflags |= X86_ZF;
    } else if (a < b) {
        c->rflags |= X86_CF;
    }
}
#define x64_xmm_r32(...) x64_xmm_r32_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED uint32_t x64_xmm_r32_ctx(janus_x64_cpu_t *c, unsigned i, unsigned lane) {
    uint64_t w = (lane < 2u) ? janus_x64_xmm_lo[i & 15u] : janus_x64_xmm_hi[i & 15u];
    return (uint32_t)(w >> ((lane & 1u) * 32u));
}
#define x64_xmm_w32(...) x64_xmm_w32_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED void x64_xmm_w32_ctx(janus_x64_cpu_t *c, unsigned i, unsigned lane, uint32_t v) {
    uint64_t *p = (lane < 2u) ? &janus_x64_xmm_lo[i & 15u] : &janus_x64_xmm_hi[i & 15u];
    unsigned sh = (lane & 1u) * 32u;
    *p = (*p & ~(0xFFFFFFFFull << sh)) | ((uint64_t)v << sh);
}
#define x64_fpu_push(...) x64_fpu_push_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED void x64_fpu_push_ctx(janus_x64_cpu_t *c, double v) {
    janus_x64_ftop = (janus_x64_ftop - 1u) & 7u;
    janus_x64_st[janus_x64_ftop] = v;
}
#define x64_fpu_pop() x64_fpu_pop_ctx(c)
static JANUS_X64_UNUSED double x64_fpu_pop_ctx(janus_x64_cpu_t *c) {
    double v = janus_x64_st[janus_x64_ftop];
    janus_x64_ftop = (janus_x64_ftop + 1u) & 7u;
    return v;
}
#define x64_fpu_get(...) x64_fpu_get_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED double x64_fpu_get_ctx(janus_x64_cpu_t *c, unsigned i) {
    return janus_x64_st[(janus_x64_ftop + (i & 7u)) & 7u];
}
#define x64_fpu_set(...) x64_fpu_set_ctx(c, __VA_ARGS__)
static JANUS_X64_UNUSED void x64_fpu_set_ctx(janus_x64_cpu_t *c, unsigned i, double v) {
    janus_x64_st[(janus_x64_ftop + (i & 7u)) & 7u] = v;
}
static JANUS_X64_UNUSED double x64_mem_r80_f64(janus_x64_bus_t *bus, uint64_t ea) {
    uint64_t mant = janus_x64_mem_r64(bus, ea);
    uint16_t se = janus_x64_mem_r16(bus, ea + 8ull);
    int sign = (se >> 15) & 1;
    int exp = (int)(se & 0x7FFFu);
    if (exp == 0 && mant == 0ull) return sign ? -0.0 : 0.0;
    if (exp == 0x7FFF) return (mant & 0x7FFFFFFFFFFFFFFFull) ? (0.0 / 0.0) : (sign ? (-1.0 / 0.0) : (1.0 / 0.0));
    int d_exp = exp - 16383 + 1023;
    if (d_exp <= 0) return sign ? -0.0 : 0.0;
    if (d_exp >= 2047) return sign ? (-1.0 / 0.0) : (1.0 / 0.0);
    uint64_t frac = (mant >> 11) & 0x000FFFFFFFFFFFFFull;
    return x64_u64_f64(((uint64_t)sign << 63) | ((uint64_t)d_exp << 52) | frac);
}
static JANUS_X64_UNUSED void x64_mem_w80_f64(janus_x64_bus_t *bus, uint64_t ea, double v) {
    uint64_t bits = x64_f64_u64(v);
    uint16_t sign = (uint16_t)((bits >> 63) & 1u);
    int d_exp = (int)((bits >> 52) & 0x7FFu);
    uint64_t frac = bits & 0x000FFFFFFFFFFFFFull;
    uint16_t se = 0u; uint64_t mant = 0ull;
    if (d_exp == 0 && frac == 0ull) { se = (uint16_t)(sign << 15); mant = 0ull; }
    else if (d_exp == 0x7FF) { se = (uint16_t)((sign << 15) | 0x7FFFu); mant = 0x8000000000000000ull | (frac << 11); }
    else { se = (uint16_t)((sign << 15) | (uint16_t)(d_exp - 1023 + 16383)); mant = 0x8000000000000000ull | (frac << 11); }
    janus_x64_mem_w64(bus, ea, mant);
    janus_x64_mem_w16(bus, ea + 8ull, se);
}
#endif /* JANUS_X64_SSE_HELPERS_DEFINED */
'''

CC_EXPR = {
    "o":  "x64_cc_o(c)",
    "no": "(!x64_cc_o(c))",
    "b":  "x64_cc_b(c)", "c": "x64_cc_b(c)", "nae": "x64_cc_b(c)",
    "nb": "(!x64_cc_b(c))", "nc": "(!x64_cc_b(c))", "ae": "(!x64_cc_b(c))",
    "e":  "x64_cc_e(c)", "z": "x64_cc_e(c)",
    "ne": "(!x64_cc_e(c))", "nz": "(!x64_cc_e(c))",
    "be": "x64_cc_be(c)", "na": "x64_cc_be(c)",
    "a":  "(!x64_cc_be(c))", "nbe": "(!x64_cc_be(c))",
    "s":  "x64_cc_s(c)",
    "ns": "(!x64_cc_s(c))",
    "p":  "x64_cc_p(c)", "pe": "x64_cc_p(c)",
    "np": "(!x64_cc_p(c))", "po": "(!x64_cc_p(c))",
    "l":  "x64_cc_l(c)", "nge": "x64_cc_l(c)",
    "ge": "(!x64_cc_l(c))", "nl": "(!x64_cc_l(c))",
    "le": "x64_cc_le(c)", "ng": "x64_cc_le(c)",
    "g":  "(!x64_cc_le(c))", "nle": "(!x64_cc_le(c))",
}
JCC_MAP = {f"j{k}": v for k, v in CC_EXPR.items()}
SETCC_MAP = {f"set{k}": v for k, v in CC_EXPR.items()}
CMOVCC_MAP = {f"cmov{k}": v for k, v in CC_EXPR.items()}


@dataclass
class DecodedX64Insn:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    cs_insn: capstone.CsInsn


def _make_cs64() -> capstone.Cs:
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return md


def _strip_prefix_mn(mn: str) -> Tuple[str, str]:
    parts = mn.split()
    if len(parts) == 2 and parts[0] in ("rep", "repe", "repz", "repne", "repnz", "lock"):
        return parts[0], parts[1]
    return "", mn


def _disasm_one64(md: capstone.Cs, driver: LoadedDriver, va: int) -> Optional[DecodedX64Insn]:
    if not driver.is_code_va(va):
        return None
    avail = min(15, driver.image_base + len(driver.image) - va)
    if avail <= 0:
        return None
    chunk = driver.read_bytes(va, avail)
    for ins in md.disasm(chunk, va, count=1):
        return DecodedX64Insn(
            address=ins.address,
            size=ins.size,
            raw=bytes(ins.bytes),
            mnemonic=ins.mnemonic,
            op_str=ins.op_str,
            cs_insn=ins,
        )
    return None


def _discover_switch_targets_in_fn(driver: LoadedDriver, fn_begin: int, fn_end: int,
                                   insns: Dict[int, DecodedX64Insn]) -> List[int]:
    """Recover MSVC x64 image-base-relative 32-bit switch table targets within a .pdata function."""
    targets: List[int] = []
    base = driver.image_base
    # Pattern: `mov reg32, dword ptr [rbase + ridx*4 + disp]` where disp is an RVA table in the image
    for va in sorted(insns):
        if not (fn_begin <= va < fn_end):
            continue
        ins = insns[va]
        cs = ins.cs_insn
        if ins.mnemonic in ("mov", "movsxd") and len(cs.operands) == 2:
            op1 = cs.operands[1]
            if op1.type == X.X86_OP_MEM and op1.mem.scale == 4 and op1.mem.disp > 0:
                tbl_va = base + (op1.mem.disp & 0xFFFFFFFF)
                if not driver.va_in_image(tbl_va):
                    continue
                for i in range(128):
                    ent_va = tbl_va + i * 4
                    if not driver.va_in_image(ent_va + 3):
                        break
                    rva = driver.read_u32(ent_va)
                    tgt = base + rva
                    if not (fn_begin <= tgt < fn_end):
                        break
                    targets.append(tgt)
    return targets


def discover_x64_blocks(
    driver: LoadedDriver,
    extra_seeds: Optional[List[int]] = None,
) -> Tuple[Dict[int, DecodedX64Insn], List[int]]:
    """Fixed-point recursive descent seeded from entry, exports, and PE32+ .pdata functions."""
    md = _make_cs64()
    insns: Dict[int, DecodedX64Insn] = {}
    leaders: Set[int] = set()
    queue: List[int] = []

    fn_ranges: List[Tuple[int, int]] = [(pf.begin_va, pf.end_va) for pf in driver.pdata_funcs]

    def add_seed(va: int) -> None:
        if driver.is_code_va(va) and va not in leaders:
            leaders.add(va)
            queue.append(va)

    add_seed(driver.entry_va)
    for exp_va in driver.exports.values():
        add_seed(exp_va)
    for pf in driver.pdata_funcs:
        add_seed(pf.begin_va)
    for rt in getattr(driver, "reloc_targets", ()):
        add_seed(rt)
    if extra_seeds:
        for s in extra_seeds:
            add_seed(s)

    def drain_queue() -> None:
        while queue:
            va = queue.pop()
            run_len = 0
            while va not in insns and driver.is_code_va(va):
                ins = _disasm_one64(md, driver, va)
                if ins is None:
                    break
                insns[va] = ins
                run_len += 1
                next_va = va + ins.size
                _pfx, base_mn = _strip_prefix_mn(ins.mnemonic)

                if base_mn in ("ret", "retf", "int3", "ud2", "hlt"):
                    break
                if base_mn == "jmp":
                    if ins.cs_insn.operands:
                        op0 = ins.cs_insn.operands[0]
                        if op0.type == X.X86_OP_IMM:
                            add_seed(op0.imm & 0xFFFFFFFFFFFFFFFF)
                    break
                if base_mn in JCC_MAP or base_mn in ("loop", "loope", "loopne", "jrcxz", "jecxz"):
                    if ins.cs_insn.operands and ins.cs_insn.operands[0].type == X.X86_OP_IMM:
                        add_seed(ins.cs_insn.operands[0].imm & 0xFFFFFFFFFFFFFFFF)
                    add_seed(next_va)
                    break
                if base_mn == "call":
                    if ins.cs_insn.operands and ins.cs_insn.operands[0].type == X.X86_OP_IMM:
                        add_seed(ins.cs_insn.operands[0].imm & 0xFFFFFFFFFFFFFFFF)
                    add_seed(next_va)
                    break
                if run_len >= 128:
                    add_seed(next_va)
                    break
                va = next_va

    drain_queue()

    # Recover PIC RIP-relative 32-bit switch jump tables (Clang/GCC Mach-O & ELF64):
    #   lea rbase, [rip + disp]  -> tbl_va
    #   ...
    #   movsxd rtmp, dword ptr [rbase + ridx*4]
    #   add rtmp, rbase
    #   jmp rtmp
    # Recover GCC/Clang x86-64 PIC 32-bit relative switch jump tables:
    #   lea reg_tbl, [rip + disp]
    #   ...
    #   movsxd reg_off, dword ptr [reg_tbl + idx*4]
    #   add reg_off, reg_tbl
    #   jmp reg_off
    def _recover_pic_jump_tables() -> int:
        lea_by_reg: Dict[int, List[Tuple[int, int]]] = {}
        for va, ins in sorted(insns.items()):
            cs = ins.cs_insn
            if ins.mnemonic == "lea" and len(cs.operands) == 2:
                op0, op1 = cs.operands
                if op0.type == X.X86_OP_REG and op1.type == X.X86_OP_MEM and op1.mem.base == X.X86_REG_RIP:
                    lea_by_reg.setdefault(op0.reg, []).append((va, va + ins.size + op1.mem.disp))
        added_jt = 0
        sorted_vas = sorted(insns)
        mid_bytes: Set[int] = set()
        for kva, kins in insns.items():
            for off_b in range(1, kins.size):
                mid_bytes.add(kva + off_b)
        # Collect all PIC jump-table bases first so adjacent tables in .rodata never bleed into each other
        jt_sites: List[Tuple[int, int, int, bool]] = []  # (va, best_tbl, max_cnt, has_bound)
        for idx_i, va in enumerate(sorted_vas):
            ins = insns[va]
            cs = ins.cs_insn
            if ins.mnemonic != "movsxd" or len(cs.operands) != 2:
                continue
            op0, op1 = cs.operands
            if not (op0.type == X.X86_OP_REG and op1.type == X.X86_OP_MEM and op1.mem.scale == 4 and op1.mem.base != 0):
                continue
            add_idx = -1
            jmp_found = False
            for fwd in range(1, 8):
                if idx_i + fwd >= len(sorted_vas):
                    break
                ni = insns[sorted_vas[idx_i + fwd]]
                if ni.address - va > 0x40:
                    break
                if add_idx < 0:
                    if (
                        ni.mnemonic == "add"
                        and len(ni.cs_insn.operands) == 2
                        and ni.cs_insn.operands[0].type == X.X86_OP_REG
                        and ni.cs_insn.operands[0].reg == op0.reg
                    ):
                        add_idx = idx_i + fwd
                    elif ni.mnemonic in ("jmp", "ret", "call") or ni.mnemonic in JCC_MAP:
                        break
                else:
                    if (
                        ni.mnemonic == "jmp"
                        and len(ni.cs_insn.operands) == 1
                        and ni.cs_insn.operands[0].type == X.X86_OP_REG
                        and ni.cs_insn.operands[0].reg == op0.reg
                    ):
                        jmp_found = True
                        break
                    elif ni.mnemonic in ("jmp", "ret", "call") or ni.mnemonic in JCC_MAP:
                        break
            if not jmp_found:
                continue
            cands = lea_by_reg.get(op1.mem.base, [])
            best_tbl = None
            for lva, tva in cands:
                if lva < va and (va - lva) <= 0x2000:
                    best_tbl = tva
            if best_tbl is None or not driver.va_in_image(best_tbl):
                continue
            max_cnt = 128
            has_bound = False
            for back in range(1, 24):
                if idx_i - back >= 0:
                    prev = insns[sorted_vas[idx_i - back]]
                    if prev.address < va - 0x60:
                        break
                    if prev.mnemonic in ("cmp", "and") and len(prev.cs_insn.operands) == 2 and prev.cs_insn.operands[1].type == X.X86_OP_IMM:
                        bnd = prev.cs_insn.operands[1].imm
                        if 0 < bnd <= 512:
                            max_cnt = bnd + 1
                            has_bound = True
                            break
            jt_sites.append((va, best_tbl, max_cnt, has_bound))

        all_tbl_starts = {t for _, t, _, _ in jt_sites}
        for va, best_tbl, max_cnt, has_bound in jt_sites:
            max_dist = 0x40000 if has_bound else 0x4000
            for ti in range(max_cnt):
                ent_va = best_tbl + ti * 4
                if ti > 0 and ent_va in all_tbl_starts:
                    break
                if not driver.va_in_image(ent_va + 3):
                    break
                raw_u32 = driver.read_u32(ent_va)
                s_off = raw_u32 - 0x100000000 if (raw_u32 & 0x80000000) else raw_u32
                tgt = (best_tbl + s_off) & 0xFFFFFFFFFFFFFFFF
                if not driver.is_code_va(tgt) or abs(tgt - va) > max_dist or tgt in mid_bytes:
                    break
                if tgt not in leaders:
                    add_seed(tgt)
                    added_jt += 1
        return added_jt

    for _jt_pass in range(4):
        if not _recover_pic_jump_tables():
            break
        drain_queue()

    # PE32+ binaries (especially MinGW-w64 without .pdata) store CRT/TLS/callback function pointers
    # in .data/.rdata/.CRT/.tls; seed valid non-mid-instruction code pointers into the fixed point.
    if driver.fmt.startswith("PE"):
        for sec in driver.sections:
            if sec.name in (".data", ".rdata", ".CRT", ".tls") and sec.vsize >= 8:
                soff = sec.vaddr - driver.image_base
                if 0 <= soff and soff + sec.vsize <= len(driver.image):
                    for o in range(0, sec.vsize - 7, 8):
                        cand_va = int.from_bytes(driver.image[soff + o:soff + o + 8], "little")
                        if (
                            driver.is_code_va(cand_va)
                            and cand_va not in leaders
                            and not any(v < cand_va < v + ii.size for v, ii in insns.items())
                        ):
                            add_seed(cand_va)
        drain_queue()

    # Recover intra-function MSVC x64 switch-table targets AND RIP-relative leaf callbacks (`lea reg, [rip+disp]`)
    def _looks_like_leaf_code(va: int) -> bool:
        if not driver.is_code_va(va):
            return False
        if any(v < va < v + i.size for v, i in insns.items()):
            return False
        probe = driver.read_bytes(va, min(12, driver.image_base + len(driver.image) - va))
        if len(probe) >= 6:
            if probe[1] == 0 and probe[3] == 0 and probe[5] == 0 and all(0x20 <= probe[i] <= 0x7E for i in (0, 2, 4)):
                return False
            if all(0x20 <= b <= 0x7E for b in probe[:6]):
                return False
        cur = va
        for _ in range(32):
            if cur in insns:
                return True
            ci = _disasm_one64(md, driver, cur)
            if ci is None:
                return False
            _p, bm = _strip_prefix_mn(ci.mnemonic)
            if bm in ("int3", "ud2", "hlt", "cli", "sti", "sldt", "retf") or bm.startswith("f"):
                return False
            if bm == "call" and ci.cs_insn.operands and ci.cs_insn.operands[0].type == X.X86_OP_IMM:
                ctgt = ci.cs_insn.operands[0].imm & 0xFFFFFFFFFFFFFFFF
                if driver.is_code_va(ctgt):
                    return True
            if bm in ("ret", "jmp"):
                return True
            cur += ci.size
        return False

    changed = True
    while changed:
        changed = False
        for fn_begin, fn_end in fn_ranges:
            for tgt in _discover_switch_targets_in_fn(driver, fn_begin, fn_end, insns):
                if tgt not in leaders and not any(v < tgt < v + i.size for v, i in insns.items()):
                    add_seed(tgt)
                    changed = True
        for va, ins in list(insns.items()):
            # Recover PE32+ (MinGW/GCC) RIP-relative 32-bit signed jump tables (`lea reg, [rip + tbl]`)
            if driver.fmt.startswith("PE") and ins.mnemonic == "lea" and len(ins.cs_insn.operands) == 2:
                op1 = ins.cs_insn.operands[1]
                if op1.type == X.X86_OP_MEM and op1.mem.base == X.X86_REG_RIP and op1.mem.index == 0:
                    tbl_va = (ins.address + ins.size + op1.mem.disp) & 0xFFFFFFFFFFFFFFFF
                    if driver.va_in_image(tbl_va) and not driver.is_code_va(tbl_va):
                        cand: List[int] = []
                        for i in range(256):
                            ent_va = tbl_va + i * 4
                            if not driver.va_in_image(ent_va + 3):
                                break
                            raw_d = driver.read_u32(ent_va)
                            s_d = raw_d - 0x100000000 if raw_d >= 0x80000000 else raw_d
                            tgt_rel = (tbl_va + s_d) & 0xFFFFFFFFFFFFFFFF
                            if driver.is_code_va(tgt_rel) and abs(tgt_rel - ins.address) < 0x10000:
                                ci = _disasm_one64(md, driver, tgt_rel)
                                if ci is None or ci.mnemonic in ("int1", "int3", "ud2", "hlt"):
                                    break
                                cand.append(tgt_rel)
                            else:
                                break
                        if len(cand) >= 3:
                            for ct in cand:
                                if ct not in leaders and not any(v < ct < v + ii.size for v, ii in insns.items()):
                                    add_seed(ct)
                                    changed = True
            # Recover absolute 64-bit jump tables (`jmp qword ptr [idx*8 + disp]`)
            if ins.mnemonic == "jmp" and len(ins.cs_insn.operands) == 1:
                op0 = ins.cs_insn.operands[0]
                if op0.type == X.X86_OP_MEM and op0.mem.scale == 8 and op0.mem.disp > 0 and op0.mem.base == 0:
                    tbl_va = op0.mem.disp & 0xFFFFFFFFFFFFFFFF
                    if driver.va_in_image(tbl_va):
                        for i in range(512):
                            ent_va = tbl_va + i * 8
                            if not driver.va_in_image(ent_va + 7):
                                break
                            tgt_abs = int.from_bytes(driver.read_bytes(ent_va, 8), "little")
                            if driver.is_code_va(tgt_abs) and abs(tgt_abs - ins.address) < 0x100000:
                                if tgt_abs not in leaders and not any(v < tgt_abs < v + ii.size for v, ii in insns.items()):
                                    add_seed(tgt_abs)
                                    changed = True
                            else:
                                break
            if ins.mnemonic == "lea" and len(ins.cs_insn.operands) == 2:
                op1 = ins.cs_insn.operands[1]
                if op1.type == X.X86_OP_MEM and op1.mem.base == X.X86_REG_RIP and op1.mem.index == 0:
                    tgt = (ins.address + ins.size + op1.mem.disp) & 0xFFFFFFFFFFFFFFFF
                    if tgt not in insns and tgt not in leaders and _looks_like_leaf_code(tgt):
                        add_seed(tgt)
                        changed = True
        if _recover_pic_jump_tables():
            changed = True
        if changed:
            drain_queue()

    # Sorted instruction-boundary block leaders across .pdata, switch tables, and RIP-relative leaf callbacks
    valid_leaders = sorted(v for v in leaders if v in insns)
    return insns, valid_leaders


# ============================================================================
# Operand & Expression Emission Helpers
# ============================================================================

def _reg_read64(reg: int) -> Tuple[str, int]:
    if reg in REG64_MAP:
        return f"x64_r64(c, {REG64_MAP[reg]})", 64
    if reg in REG32_MAP:
        return f"(uint64_t)x64_r32(c, {REG32_MAP[reg]})", 32
    if reg in REG16_MAP:
        return f"(uint64_t)x64_r16(c, {REG16_MAP[reg]})", 16
    if reg in REG8L_MAP:
        return f"(uint64_t)x64_r8l(c, {REG8L_MAP[reg]})", 8
    if reg in REG8H_MAP:
        return f"(uint64_t)x64_r8h(c, {REG8H_MAP[reg]})", 8
    if reg in SEG_REGS:
        return "0ull", 16
    if reg == getattr(X, "X86_REG_CR8", -1):
        return "(c->cr8 & 0xFull)", 64
    if reg in (getattr(X, "X86_REG_RIZ", -1), getattr(X, "X86_REG_EIZ", -1)):
        return "0ull", 64
    raise UnsupportedInstructionError(f"Unsupported x86-64 register id {reg}")


def _reg_write64(reg: int, val_expr: str) -> str:
    if reg in REG64_MAP:
        return f"x64_w64(c, {REG64_MAP[reg]}, (uint64_t)({val_expr}));"
    if reg in REG32_MAP:
        return f"x64_w32(c, {REG32_MAP[reg]}, (uint32_t)({val_expr}));"
    if reg in REG16_MAP:
        return f"x64_w16(c, {REG16_MAP[reg]}, (uint16_t)({val_expr}));"
    if reg in REG8L_MAP:
        return f"x64_w8l(c, {REG8L_MAP[reg]}, (uint8_t)({val_expr}));"
    if reg in REG8H_MAP:
        return f"x64_w8h(c, {REG8H_MAP[reg]}, (uint8_t)({val_expr}));"
    if reg in SEG_REGS:
        return f"(void)({val_expr});"
    raise UnsupportedInstructionError(f"Unsupported x86-64 register id {reg}")


def _ea_expr64(ins: DecodedX64Insn, op) -> str:
    m = op.mem
    parts: List[str] = []
    if getattr(m, "segment", 0) == X.X86_REG_FS:
        parts.append("c->fs_base")
    elif getattr(m, "segment", 0) == X.X86_REG_GS:
        parts.append("c->gs_base")
    if m.base == X.X86_REG_RIP:
        rip_next = (ins.address + ins.size + m.disp) & 0xFFFFFFFFFFFFFFFF
        parts.append(f"0x{rip_next:x}ull")
        if m.index != 0:
            ire, _ = _reg_read64(m.index)
            parts.append(f"((uint64_t)({ire}) * {m.scale}ull)" if m.scale != 1 else f"(uint64_t)({ire})")
        return "(uint64_t)(" + " + ".join(parts) + ")"
    if m.base != 0:
        be, _ = _reg_read64(m.base)
        parts.append(f"(uint64_t)({be})")
    if m.index != 0:
        ire, _ = _reg_read64(m.index)
        parts.append(f"((uint64_t)({ire}) * {m.scale}ull)" if m.scale != 1 else f"(uint64_t)({ire})")
    if m.disp != 0 or not parts:
        d64 = m.disp & 0xFFFFFFFFFFFFFFFF
        parts.append(f"0x{d64:x}ull")
    return "(uint64_t)(" + " + ".join(parts) + ")"


def _mem_r64(ea_expr: str, bits: int) -> str:
    if bits == 8:
        return f"(uint64_t)janus_x64_mem_r8(c->bus, {ea_expr})"
    if bits == 16:
        return f"(uint64_t)janus_x64_mem_r16(c->bus, {ea_expr})"
    if bits == 32:
        return f"(uint64_t)janus_x64_mem_r32(c->bus, {ea_expr})"
    if bits == 64:
        return f"janus_x64_mem_r64(c->bus, {ea_expr})"
    raise UnsupportedInstructionError(f"Unsupported memory read width {bits}")


def _mem_w64(ea_expr: str, val_expr: str, bits: int) -> str:
    if bits == 8:
        return f"janus_x64_mem_w8(c->bus, {ea_expr}, (uint8_t)({val_expr}));"
    if bits == 16:
        return f"janus_x64_mem_w16(c->bus, {ea_expr}, (uint16_t)({val_expr}));"
    if bits == 32:
        return f"janus_x64_mem_w32(c->bus, {ea_expr}, (uint32_t)({val_expr}));"
    if bits == 64:
        return f"janus_x64_mem_w64(c->bus, {ea_expr}, (uint64_t)({val_expr}));"
    raise UnsupportedInstructionError(f"Unsupported memory write width {bits}")


def _op_bits64(op) -> int:
    if op.type == X.X86_OP_REG:
        if op.reg in REG64_MAP:
            return 64
        if op.reg in REG32_MAP:
            return 32
        if op.reg in REG16_MAP:
            return 16
        if op.reg in REG8L_MAP or op.reg in REG8H_MAP:
            return 8
        if op.reg in SEG_REGS:
            return 16
    if op.size in (1, 2, 4, 8):
        return op.size * 8
    return 64


def _op_read64(ins: DecodedX64Insn, op, force_bits: Optional[int] = None) -> Tuple[str, int]:
    if op.type == X.X86_OP_REG:
        return _reg_read64(op.reg)
    if op.type == X.X86_OP_IMM:
        bits = force_bits or _op_bits64(op)
        mask = (1 << bits) - 1
        return f"0x{op.imm & mask:x}ull", bits
    if op.type == X.X86_OP_MEM:
        bits = force_bits or _op_bits64(op)
        return _mem_r64(_ea_expr64(ins, op), bits), bits
    raise UnsupportedInstructionError(f"Unsupported x86-64 operand type {op.type}")


def _op_write64(ins: DecodedX64Insn, op, val_expr: str, ea_var: Optional[str] = None,
                force_bits: Optional[int] = None) -> str:
    if op.type == X.X86_OP_REG:
        return _reg_write64(op.reg, val_expr)
    if op.type == X.X86_OP_MEM:
        bits = force_bits or _op_bits64(op)
        ea = ea_var if ea_var is not None else _ea_expr64(ins, op)
        return _mem_w64(ea, val_expr, bits)
    raise UnsupportedInstructionError(f"Unsupported x86-64 destination operand type {op.type}")


def _sext_expr64(expr: str, src_bits: int) -> str:
    if src_bits == 8:
        return f"(uint64_t)(int64_t)(int8_t)({expr})"
    if src_bits == 16:
        return f"(uint64_t)(int64_t)(int16_t)({expr})"
    if src_bits == 32:
        return f"(uint64_t)(int64_t)(int32_t)({expr})"
    return f"(uint64_t)({expr})"


def _zext_expr64(expr: str, src_bits: int) -> str:
    if src_bits == 8:
        return f"((uint64_t)({expr}) & 0xffull)"
    if src_bits == 16:
        return f"((uint64_t)({expr}) & 0xffffull)"
    if src_bits == 32:
        return f"((uint64_t)({expr}) & 0xffffffffull)"
    return f"(uint64_t)({expr})"


def _bname64(va: int) -> str:
    return f"B64_{va:016x}"


def _jump_to64(tgt: int, leaders: Set[int], dispatch_fn: str) -> str:
    if tgt in leaders:
        return f"JANUS_MUSTTAIL return {_bname64(tgt)}(c);"
    return f"c->rip = 0x{tgt:x}ull; JANUS_MUSTTAIL return {dispatch_fn}(c);"


def _emit_string_op64(pfx: str, mn: str) -> List[str]:
    width_map = {"b": 1, "w": 2, "d": 4, "q": 8}
    step = width_map[mn[-1]]
    bits = step * 8
    op = mn[:-1]
    rd = {1: "janus_x64_mem_r8", 2: "janus_x64_mem_r16", 4: "janus_x64_mem_r32", 8: "janus_x64_mem_r64"}[step]
    wr = {1: "janus_x64_mem_w8", 2: "janus_x64_mem_w16", 4: "janus_x64_mem_w32", 8: "janus_x64_mem_w64"}[step]
    ct = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}[step]
    delta = f"((c->rflags & X86_DF) ? (uint64_t)(-{step}ll) : (uint64_t){step}ull)"

    if op == "movs":
        body = f"{wr}(c->bus, c->r[X64_RDI], {rd}(c->bus, c->r[X64_RSI])); c->r[X64_RSI] += _d; c->r[X64_RDI] += _d;"
    elif op == "stos":
        body = f"{wr}(c->bus, c->r[X64_RDI], ({ct})c->r[X64_RAX]); c->r[X64_RDI] += _d;"
    elif op == "lods":
        w = {1: "x64_w8l(c, X64_RAX, _v);", 2: "x64_w16(c, X64_RAX, _v);",
             4: "x64_w32(c, X64_RAX, _v);", 8: "x64_w64(c, X64_RAX, _v);"}[step]
        body = f"{ct} _v = {rd}(c->bus, c->r[X64_RSI]); {w} c->r[X64_RSI] += _d;"
    elif op == "cmps":
        body = (f"uint64_t _a = {rd}(c->bus, c->r[X64_RSI]); uint64_t _b = {rd}(c->bus, c->r[X64_RDI]); "
                f"(void)x64_sub_flags(c, _a, _b, 0ull, {bits}); c->r[X64_RSI] += _d; c->r[X64_RDI] += _d;")
    elif op == "scas":
        body = (f"uint64_t _a = (uint64_t)({ct})c->r[X64_RAX]; uint64_t _b = {rd}(c->bus, c->r[X64_RDI]); "
                f"(void)x64_sub_flags(c, _a, _b, 0ull, {bits}); c->r[X64_RDI] += _d;")
    elif op == "ins":
        body = f"uint32_t _v = x64_port_in(c, (uint16_t)c->r[X64_RDX], {step}); {wr}(c->bus, c->r[X64_RDI], ({ct})_v); c->r[X64_RDI] += _d;"
    elif op == "outs":
        body = f"uint32_t _v = (uint32_t){rd}(c->bus, c->r[X64_RSI]); x64_port_out(c, (uint16_t)c->r[X64_RDX], _v, {step}); c->r[X64_RSI] += _d;"
    else:
        raise UnsupportedInstructionError(f"Unsupported string op {pfx} {mn}")

    if pfx == "":
        return [f"    {{ uint64_t _d = {delta}; {body} }}"]
    if pfx == "rep" and op not in ("cmps", "scas"):
        return [f"    {{ uint64_t _d = {delta}; while (c->r[X64_RCX] != 0ull) {{ {body} c->r[X64_RCX]--; }} }}"]
    if pfx in ("repe", "repz", "rep"):
        return [f"    {{ uint64_t _d = {delta}; while (c->r[X64_RCX] != 0ull) {{ {body} c->r[X64_RCX]--; if (!x64_cc_e(c)) break; }} }}"]
    if pfx in ("repne", "repnz"):
        return [f"    {{ uint64_t _d = {delta}; while (c->r[X64_RCX] != 0ull) {{ {body} c->r[X64_RCX]--; if (x64_cc_e(c)) break; }} }}"]
    raise UnsupportedInstructionError(f"Unsupported string prefix {pfx} {mn}")


def _emit_insn_x64(
    ins: DecodedX64Insn,
    driver: LoadedDriver,
    leaders: Set[int],
    dispatch_fn: str,
) -> Tuple[List[str], bool]:
    lines: List[str] = []
    hex_bytes = " ".join(f"{b:02x}" for b in ins.raw)
    lines.append(f"    /* {ins.address:016x}: {hex_bytes:<24s} | {ins.mnemonic} {ins.op_str} */")

    pfx, mn = _strip_prefix_mn(ins.mnemonic)
    cs = ins.cs_insn
    ops = list(cs.operands)
    next_va = ins.address + ins.size

    if mn in ("nop", "fnop", "pause", "mfence", "lfence", "sfence",
              "prefetch", "prefetchw", "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2"):
        return lines, False
    if mn in ("int3", "int", "ud2", "hlt"):
        lines.append(f"    c->rip = 0x{ins.address:x}ull; c->halted = 1; return;")
        return lines, True
    if mn == "syscall":
        lines.append(f"    c->rip = 0x{next_va:x}ull;")
        lines.append("    if (c->on_import) { c->on_import(c, 0xFFFF0000u); if (c->halted) return; }")
        lines.append("    else { c->halted = 1; return; }")
        return lines, False
    if mn == "cld":
        lines.append("    c->rflags &= ~(uint64_t)X86_DF;")
        return lines, False
    if mn == "std":
        lines.append("    c->rflags |= (uint64_t)X86_DF;")
        return lines, False
    if mn == "clc":
        lines.append("    c->rflags &= ~(uint64_t)X86_CF;")
        return lines, False
    if mn == "stc":
        lines.append("    c->rflags |= (uint64_t)X86_CF;")
        return lines, False
    if mn == "cmc":
        lines.append("    c->rflags ^= (uint64_t)X86_CF;")
        return lines, False
    if mn == "lahf":
        lines.append("    x64_w8h(c, X64_RAX, (uint8_t)((c->rflags & 0xD5u) | 0x02u));")
        return lines, False
    if mn == "sahf":
        lines.append("    c->rflags = (c->rflags & ~0xD5ull) | (x64_r8h(c, X64_RAX) & 0xD5u);")
        return lines, False
    if mn == "pushfq":
        lines.append("    x64_push64(c, c->rflags);")
        return lines, False
    if mn == "popfq":
        lines.append("    c->rflags = x64_pop64(c);")
        return lines, False

    if (mn in ("movsb", "movsw", "movsq", "stosb", "stosw", "stosd", "stosq",
               "lodsb", "lodsw", "lodsd", "lodsq", "cmpsb", "cmpsw", "cmpsd", "cmpsq",
               "scasb", "scasw", "scasd", "scasq", "insb", "insw", "insd", "outsb", "outsw", "outsd")
            or (mn == "movsd" and (len(ops) == 0 or (len(ops) == 2 and ops[0].type == X.X86_OP_MEM and ops[1].type == X.X86_OP_MEM)))):
        lines.extend(_emit_string_op64(pfx, mn))
        return lines, False

    if mn in ("mov", "movabs", "movnti"):
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        lines.append("    " + _op_write64(ins, ops[0], src_e, force_bits=bits))
        return lines, False

    if mn == "movzx":
        dst_bits = _op_bits64(ops[0])
        src_bits = _op_bits64(ops[1])
        src_e, _ = _op_read64(ins, ops[1], force_bits=src_bits)
        lines.append("    " + _op_write64(ins, ops[0], _zext_expr64(src_e, src_bits), force_bits=dst_bits))
        return lines, False

    if mn in ("movsx", "movsxd"):
        dst_bits = _op_bits64(ops[0])
        src_bits = _op_bits64(ops[1])
        src_e, _ = _op_read64(ins, ops[1], force_bits=src_bits)
        lines.append("    " + _op_write64(ins, ops[0], _sext_expr64(src_e, src_bits), force_bits=dst_bits))
        return lines, False

    if mn == "lea":
        bits = _op_bits64(ops[0])
        lines.append("    " + _op_write64(ins, ops[0], _ea_expr64(ins, ops[1]), force_bits=bits))
        return lines, False

    if mn == "xchg":
        bits = _op_bits64(ops[0])
        if ops[0].type == X.X86_OP_MEM:
            ea = _ea_expr64(ins, ops[0])
            b_e, _ = _op_read64(ins, ops[1], force_bits=bits)
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {_mem_r64('_ea', bits)}; uint64_t _b = {b_e}; {_mem_w64('_ea', '_b', bits)} {_op_write64(ins, ops[1], '_a', force_bits=bits)} }}")
        elif ops[1].type == X.X86_OP_MEM:
            ea = _ea_expr64(ins, ops[1])
            a_e, _ = _op_read64(ins, ops[0], force_bits=bits)
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {a_e}; uint64_t _b = {_mem_r64('_ea', bits)}; {_op_write64(ins, ops[0], '_b', force_bits=bits)} {_mem_w64('_ea', '_a', bits)} }}")
        else:
            a_e, _ = _op_read64(ins, ops[0], force_bits=bits)
            b_e, _ = _op_read64(ins, ops[1], force_bits=bits)
            lines.append(f"    {{ uint64_t _a = {a_e}; uint64_t _b = {b_e}; {_op_write64(ins, ops[0], '_b', force_bits=bits)} {_op_write64(ins, ops[1], '_a', force_bits=bits)} }}")
        return lines, False

    if mn == "xadd":
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        if is_mem:
            ea = _ea_expr64(ins, ops[0])
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {_mem_r64('_ea', bits)}; uint64_t _b = {src_e}; uint64_t _r = x64_add_flags(c, _a, _b, 0ull, {bits}); {_mem_w64('_ea', '_r', bits)} {_op_write64(ins, ops[1], '_a', force_bits=bits)} }}")
        else:
            a_e, _ = _op_read64(ins, ops[0], force_bits=bits)
            lines.append(f"    {{ uint64_t _a = {a_e}; uint64_t _b = {src_e}; uint64_t _r = x64_add_flags(c, _a, _b, 0ull, {bits}); {_op_write64(ins, ops[0], '_r', force_bits=bits)} {_op_write64(ins, ops[1], '_a', force_bits=bits)} }}")
        return lines, False

    if mn == "cmpxchg":
        bits = _op_bits64(ops[0])
        acc = {8: "x64_r8l(c, X64_RAX)", 16: "x64_r16(c, X64_RAX)",
               32: "x64_r32(c, X64_RAX)", 64: "x64_r64(c, X64_RAX)"}[bits]
        acc_w = {8: "x64_w8l(c, X64_RAX, (uint8_t)_d);", 16: "x64_w16(c, X64_RAX, (uint16_t)_d);",
                 32: "x64_w32(c, X64_RAX, (uint32_t)_d);", 64: "x64_w64(c, X64_RAX, _d);"}[bits]
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        if ops[0].type == X.X86_OP_MEM:
            ea = _ea_expr64(ins, ops[0])
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _d = {_mem_r64('_ea', bits)}; uint64_t _a = {acc}; (void)x64_sub_flags(c, _a, _d, 0ull, {bits}); if (x64_cc_e(c)) {{ {_mem_w64('_ea', src_e, bits)} }} else {{ {acc_w} }} }}")
        else:
            d_e, _ = _op_read64(ins, ops[0], force_bits=bits)
            # In 64-bit mode, 32-bit CMPXCHG writes DEST <- DEST on mismatch, zero-extending upper 32 bits!
            zext_else = f" {_op_write64(ins, ops[0], '_d', force_bits=32)}" if bits == 32 else ""
            lines.append(f"    {{ uint64_t _d = {d_e}; uint64_t _a = {acc}; (void)x64_sub_flags(c, _a, _d, 0ull, {bits}); if (x64_cc_e(c)) {{ {_op_write64(ins, ops[0], src_e, force_bits=bits)} }} else {{ {acc_w}{zext_else} }} }}")
        return lines, False

    if mn == "push":
        src_e, _ = _op_read64(ins, ops[0], force_bits=64)
        if ops[0].type == X.X86_OP_IMM:
            src_e = f"0x{ops[0].imm & 0xFFFFFFFFFFFFFFFF:x}ull"
        lines.append(f"    x64_push64(c, {src_e});")
        return lines, False

    if mn == "pop":
        if ops[0].type == X.X86_OP_MEM:
            lines.append(f"    {{ uint64_t _v = x64_pop64(c); {_op_write64(ins, ops[0], '_v', force_bits=64)} }}")
        else:
            lines.append("    " + _op_write64(ins, ops[0], "x64_pop64(c)", force_bits=64))
        return lines, False

    if mn in CMOVCC_MAP:
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        # Note: on x86-64, 32-bit CMOVcc zeros upper 32 bits even if condition is false!
        if bits == 32 and ops[0].type == X.X86_OP_REG:
            lines.append(f"    if ({CMOVCC_MAP[mn]}) {{ {_op_write64(ins, ops[0], src_e, force_bits=32)} }} else {{ x64_w32(c, {REG32_MAP[ops[0].reg]}, x64_r32(c, {REG32_MAP[ops[0].reg]})); }}")
        else:
            lines.append(f"    if ({CMOVCC_MAP[mn]}) {{ {_op_write64(ins, ops[0], src_e, force_bits=bits)} }}")
        return lines, False

    if mn in SETCC_MAP:
        lines.append("    " + _op_write64(ins, ops[0], f"({SETCC_MAP[mn]} ? 1ull : 0ull)", force_bits=8))
        return lines, False

    if mn in ("add", "adc", "sub", "sbb", "cmp", "and", "or", "xor", "test"):
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr64(ins, ops[0]) if is_mem else None
        dst_r = _mem_r64("_ea", bits) if is_mem else _op_read64(ins, ops[0], force_bits=bits)[0]
        src_r, _ = _op_read64(ins, ops[1], force_bits=bits)
        if mn == "add":
            expr = f"x64_add_flags(c, _a, _b, 0ull, {bits})"
        elif mn == "adc":
            expr = f"x64_add_flags(c, _a, _b, (c->rflags & X86_CF) ? 1ull : 0ull, {bits})"
        elif mn in ("sub", "cmp"):
            expr = f"x64_sub_flags(c, _a, _b, 0ull, {bits})"
        elif mn == "sbb":
            expr = f"x64_sub_flags(c, _a, _b, (c->rflags & X86_CF) ? 1ull : 0ull, {bits})"
        elif mn in ("and", "test"):
            expr = f"x64_logic_flags(c, _a & _b, {bits})"
        elif mn == "or":
            expr = f"x64_logic_flags(c, _a | _b, {bits})"
        else:
            expr = f"x64_logic_flags(c, _a ^ _b, {bits})"
        wb = "" if mn in ("cmp", "test") else _op_write64(ins, ops[0], "_r", ea_var="_ea" if is_mem else None, force_bits=bits)
        if is_mem:
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {dst_r}; uint64_t _b = {src_r}; uint64_t _r = {expr}; (void)_r; {wb} }}")
        else:
            lines.append(f"    {{ uint64_t _a = {dst_r}; uint64_t _b = {src_r}; uint64_t _r = {expr}; (void)_r; {wb} }}")
        return lines, False

    if mn in ("inc", "dec", "neg", "not"):
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr64(ins, ops[0]) if is_mem else None
        dst_r = _mem_r64("_ea", bits) if is_mem else _op_read64(ins, ops[0], force_bits=bits)[0]
        if mn == "inc":
            expr = f"x64_inc_flags(c, _a, {bits})"
        elif mn == "dec":
            expr = f"x64_dec_flags(c, _a, {bits})"
        elif mn == "neg":
            expr = f"x64_sub_flags(c, 0ull, _a, 0ull, {bits})"
        else:
            expr = f"(~_a & x64_mask({bits}))"
        wb = _op_write64(ins, ops[0], "_r", ea_var="_ea" if is_mem else None, force_bits=bits)
        if is_mem:
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {dst_r}; uint64_t _r = {expr}; {wb} }}")
        else:
            lines.append(f"    {{ uint64_t _a = {dst_r}; uint64_t _r = {expr}; {wb} }}")
        return lines, False

    if mn in ("shld", "shrd") and len(ops) == 3:
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr64(ins, ops[0]) if is_mem else None
        dst_r = _mem_r64("_ea", bits) if is_mem else _op_read64(ins, ops[0], force_bits=bits)[0]
        src_r = _op_read64(ins, ops[1], force_bits=bits)[0]
        cnt_e = _op_read64(ins, ops[2])[0]
        wb = _op_write64(ins, ops[0], "_r", ea_var="_ea" if is_mem else None, force_bits=bits)
        cmask = 63 if bits == 64 else 31
        ea_decl = f"uint64_t _ea = {ea}; " if is_mem else ""
        if mn == "shld":
            body = (
                f"uint64_t _mask = x64_mask({bits}); uint64_t _a = ({dst_r}) & _mask, _b = ({src_r}) & _mask; "
                f"uint32_t _cnt = ((uint32_t)({cnt_e})) & {cmask}u; uint64_t _r = _a; "
                f"if (_cnt > 0u) {{ "
                f"uint32_t _ec = ({bits} == 16) ? (_cnt % 16u) : _cnt; "
                f"if (_ec == 0u) {{ _r = _a; }} else {{ "
                f"uint32_t _cf = (uint32_t)((_a >> ({bits}u - _ec)) & 1ull); "
                f"_r = ((_a << _ec) | (_b >> ({bits}u - _ec))) & _mask; "
                f"uint32_t _fl = x64_szp(_r, {bits}) | (_cf ? X86_CF : 0u); "
                f"if (_cnt == 1u && (((uint32_t)((_r >> ({bits}u - 1u)) & 1ull)) ^ _cf)) _fl |= X86_OF; "
                f"c->rflags = (c->rflags & ~(uint64_t)(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | _fl; }} }} "
            )
        else:
            body = (
                f"uint64_t _mask = x64_mask({bits}); uint64_t _a = ({dst_r}) & _mask, _b = ({src_r}) & _mask; "
                f"uint32_t _cnt = ((uint32_t)({cnt_e})) & {cmask}u; uint64_t _r = _a; "
                f"if (_cnt > 0u) {{ "
                f"uint32_t _ec = ({bits} == 16) ? (_cnt % 16u) : _cnt; "
                f"if (_ec == 0u) {{ _r = _a; }} else {{ "
                f"uint32_t _cf = (uint32_t)((_a >> (_ec - 1u)) & 1ull); "
                f"_r = ((_a >> _ec) | (_b << ({bits}u - _ec))) & _mask; "
                f"uint32_t _fl = x64_szp(_r, {bits}) | (_cf ? X86_CF : 0u); "
                f"if (_cnt == 1u && (((_r ^ _a) >> ({bits}u - 1u)) & 1ull)) _fl |= X86_OF; "
                f"c->rflags = (c->rflags & ~(uint64_t)(X86_CF | X86_PF | X86_ZF | X86_SF | X86_OF)) | _fl; }} }} "
            )
        lines.append(f"    {{ {ea_decl}{body}{wb} }}")
        return lines, False

    if mn in ("shl", "sal", "shr", "sar", "rol", "ror"):
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        ea = _ea_expr64(ins, ops[0]) if is_mem else None
        dst_r = _mem_r64("_ea", bits) if is_mem else _op_read64(ins, ops[0], force_bits=bits)[0]
        cnt_e = _op_read64(ins, ops[1])[0] if len(ops) == 2 else "1u"
        fn = {"shl": "x64_shl_flags", "sal": "x64_shl_flags", "shr": "x64_shr_flags",
              "sar": "x64_sar_flags", "rol": "x64_rol_flags", "ror": "x64_ror_flags"}[mn]
        wb = _op_write64(ins, ops[0], "_r", ea_var="_ea" if is_mem else None, force_bits=bits)
        if is_mem:
            lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {dst_r}; uint64_t _r = {fn}(c, _a, (uint32_t)({cnt_e}), {bits}); {wb} }}")
        else:
            lines.append(f"    {{ uint64_t _a = {dst_r}; uint64_t _r = {fn}(c, _a, (uint32_t)({cnt_e}), {bits}); {wb} }}")
        return lines, False

    if mn in ("shlx", "shrx", "sarx", "rorx") and len(ops) == 3:
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        cnt_e, _ = _op_read64(ins, ops[2])
        wb = _op_write64(ins, ops[0], "_r", force_bits=bits)
        if bits == 32:
            if mn == "shlx":
                expr = "(uint64_t)((uint32_t)_v << (_cnt & 31u))"
            elif mn == "shrx":
                expr = "(uint64_t)((uint32_t)_v >> (_cnt & 31u))"
            elif mn == "sarx":
                expr = "(uint64_t)(uint32_t)((int32_t)(uint32_t)_v >> (_cnt & 31u))"
            else:
                expr = "(uint64_t)((_cnt & 31u) ? (((uint32_t)_v >> (_cnt & 31u)) | ((uint32_t)_v << (32u - (_cnt & 31u)))) : (uint32_t)_v)"
        else:
            if mn == "shlx":
                expr = "(_v << (_cnt & 63u))"
            elif mn == "shrx":
                expr = "(_v >> (_cnt & 63u))"
            elif mn == "sarx":
                expr = "(uint64_t)((int64_t)_v >> (_cnt & 63u))"
            else:
                expr = "((_cnt & 63u) ? ((_v >> (_cnt & 63u)) | (_v << (64u - (_cnt & 63u)))) : _v)"
        lines.append(f"    {{ uint64_t _v = {src_e}; uint32_t _cnt = (uint32_t)({cnt_e}); uint64_t _r = {expr}; {wb} }}")
        return lines, False

    if mn == "bzhi" and len(ops) == 3:
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        idx_e, _ = _op_read64(ins, ops[2])
        wb = _op_write64(ins, ops[0], "_r", force_bits=bits)
        mask_c = "0xFFFFFFFFull" if bits == 32 else "0xFFFFFFFFFFFFFFFFull"
        sign_sh = 31 if bits == 32 else 63
        lines.append(
            f"    {{ uint64_t _v = ({src_e}) & {mask_c}; uint32_t _idx = (uint32_t)({idx_e}) & 0xFFu; "
            f"uint64_t _r = (_idx >= {bits}u) ? _v : (_v & ((1ull << _idx) - 1ull)); "
            f"uint64_t _fl = ((_idx >= {bits}u) ? X86_CF : 0ull) | ((_r == 0ull) ? X86_ZF : 0ull) | (((_r >> {sign_sh}) & 1ull) ? X86_SF : 0ull); "
            f"c->rflags = (c->rflags & ~(uint64_t)(X86_CF | X86_OF | X86_ZF | X86_SF)) | _fl; {wb} }}"
        )
        return lines, False

    if mn in ("bt", "bts", "btr", "btc"):
        bits = _op_bits64(ops[0])
        is_mem = ops[0].type == X.X86_OP_MEM
        bit_e, _ = _op_read64(ins, ops[1])
        if is_mem and ops[1].type == X.X86_OP_REG:
            # Memory BT/BTS/BTR/BTC with register bit index adds signed bit offset / 8 to EA
            ea = _ea_expr64(ins, ops[0])
            sb = _sext_expr64(bit_e, bits)
            mut = ""
            if mn == "bts":
                mut = "janus_x64_mem_w8(c->bus, _bea, (uint8_t)(_bv | (1u << _bi)));"
            elif mn == "btr":
                mut = "janus_x64_mem_w8(c->bus, _bea, (uint8_t)(_bv & ~(1u << _bi)));"
            elif mn == "btc":
                mut = "janus_x64_mem_w8(c->bus, _bea, (uint8_t)(_bv ^ (1u << _bi)));"
            lines.append(f"    {{ int64_t _bo = (int64_t)({sb}); uint64_t _bea = {ea} + (uint64_t)(_bo >> 3); uint32_t _bi = (uint32_t)(_bo & 7); uint8_t _bv = janus_x64_mem_r8(c->bus, _bea); if ((_bv >> _bi) & 1u) c->rflags |= X86_CF; else c->rflags &= ~(uint64_t)X86_CF; {mut} }}")
        else:
            ea = _ea_expr64(ins, ops[0]) if is_mem else None
            dst_r = _mem_r64("_ea", bits) if is_mem else _op_read64(ins, ops[0], force_bits=bits)[0]
            mut_expr = {"bt": "_a", "bts": "(_a | (1ull << _bi))", "btr": "(_a & ~(1ull << _bi))", "btc": "(_a ^ (1ull << _bi))"}[mn]
            wb = "" if mn == "bt" else _op_write64(ins, ops[0], mut_expr, ea_var="_ea" if is_mem else None, force_bits=bits)
            if is_mem:
                lines.append(f"    {{ uint64_t _ea = {ea}; uint64_t _a = {dst_r}; uint32_t _bi = (uint32_t)({bit_e}) & {bits - 1}u; if ((_a >> _bi) & 1ull) c->rflags |= X86_CF; else c->rflags &= ~(uint64_t)X86_CF; {wb} }}")
            else:
                lines.append(f"    {{ uint64_t _a = {dst_r}; uint32_t _bi = (uint32_t)({bit_e}) & {bits - 1}u; if ((_a >> _bi) & 1ull) c->rflags |= X86_CF; else c->rflags &= ~(uint64_t)X86_CF; {wb} }}")
        return lines, False

    if mn in ("bsf", "bsr", "tzcnt", "lzcnt"):
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        wb = _op_write64(ins, ops[0], "(uint64_t)_i", force_bits=bits)
        if mn == "tzcnt":
            wb_z = _op_write64(ins, ops[0], f"{bits}ull", force_bits=bits)
            lines.append(
                f"    {{ uint64_t _v = ({src_e}) & x64_mask({bits}); "
                f"if (_v == 0ull) {{ {wb_z} c->rflags = (c->rflags | X86_CF) & ~(uint64_t)X86_ZF; }} "
                f"else {{ int _i = 0; while (_i < {bits} && !((_v >> _i) & 1ull)) ++_i; {wb} "
                f"c->rflags = (c->rflags & ~(uint64_t)(X86_CF | X86_ZF)) | ((_i == 0) ? X86_ZF : 0u); }} }}"
            )
        elif mn == "lzcnt":
            wb_z = _op_write64(ins, ops[0], f"{bits}ull", force_bits=bits)
            lines.append(
                f"    {{ uint64_t _v = ({src_e}) & x64_mask({bits}); "
                f"if (_v == 0ull) {{ {wb_z} c->rflags = (c->rflags | X86_CF) & ~(uint64_t)X86_ZF; }} "
                f"else {{ int _i = 0; while (_i < {bits} && !((_v >> ({bits - 1} - _i)) & 1ull)) ++_i; {wb} "
                f"c->rflags = (c->rflags & ~(uint64_t)(X86_CF | X86_ZF)) | ((_i == 0) ? X86_ZF : 0u); }} }}"
            )
        else:
            loop = f"for (int _i = 0; _i < {bits}; ++_i) if ((_v >> _i) & 1ull) {{ {wb} break; }}" if mn == "bsf" else f"for (int _i = {bits - 1}; _i >= 0; --_i) if ((_v >> _i) & 1ull) {{ {wb} break; }}"
            lines.append(f"    {{ uint64_t _v = ({src_e}) & x64_mask({bits}); if (_v == 0ull) {{ c->rflags |= X86_ZF; }} else {{ c->rflags &= ~(uint64_t)X86_ZF; {loop} }} }}")
        return lines, False

    if mn == "xgetbv":
        lines.append("    x64_w32(c, X64_RAX, 3u); x64_w32(c, X64_RDX, 0u);")
        return lines, False
    if mn == "cpuid":
        # Clean deterministic baseline x86-64 CPUID (SSE2/SSSE3/SSE4.1/SSE4.2/POPCNT/AES, no AVX2/SHA-NI)
        lines.append(
            "    { uint32_t _leaf = (uint32_t)c->r[X64_RAX]; "
            "if (_leaf == 0u) { c->r[X64_RAX] = 7ull; c->r[X64_RBX] = 0x756e6547ull; c->r[X64_RDX] = 0x49656e69ull; c->r[X64_RCX] = 0x6c65746eull; } "
            "else if (_leaf == 1u) { c->r[X64_RAX] = 0x000306c3ull; c->r[X64_RBX] = 0x00010800ull; c->r[X64_RCX] = 0x02980201ull; c->r[X64_RDX] = 0x078bfbffull; } "
            "else { c->r[X64_RAX] = 0ull; c->r[X64_RBX] = 0ull; c->r[X64_RCX] = 0ull; c->r[X64_RDX] = 0ull; } }"
        )
        return lines, False

    if mn == "bswap":
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[0], force_bits=bits)
        if bits == 64:
            lines.append(f"    {{ uint64_t _v = {src_e}; uint64_t _r = ((_v & 0xFFull) << 56) | ((_v & 0xFF00ull) << 40) | ((_v & 0xFF0000ull) << 24) | ((_v & 0xFF000000ull) << 8) | ((_v >> 8) & 0xFF000000ull) | ((_v >> 24) & 0xFF0000ull) | ((_v >> 40) & 0xFF00ull) | ((_v >> 56) & 0xFFull); {_op_write64(ins, ops[0], '_r', force_bits=64)} }}")
        else:
            lines.append(f"    {{ uint32_t _v = (uint32_t)({src_e}); uint32_t _r = ((_v & 0xFFu) << 24) | ((_v & 0xFF00u) << 8) | ((_v >> 8) & 0xFF00u) | ((_v >> 24) & 0xFFu); {_op_write64(ins, ops[0], '_r', force_bits=32)} }}")
        return lines, False

    if mn == "cbw":
        lines.append("    x64_w16(c, X64_RAX, (uint16_t)(int16_t)(int8_t)x64_r8l(c, X64_RAX));")
        return lines, False
    if mn == "cwde":
        lines.append("    x64_w32(c, X64_RAX, (uint32_t)(int32_t)(int16_t)x64_r16(c, X64_RAX));")
        return lines, False
    if mn == "cdqe":
        lines.append("    x64_w64(c, X64_RAX, (uint64_t)(int64_t)(int32_t)x64_r32(c, X64_RAX));")
        return lines, False
    if mn == "cwd":
        lines.append("    x64_w16(c, X64_RDX, ((int16_t)x64_r16(c, X64_RAX) < 0) ? 0xFFFFu : 0u);")
        return lines, False
    if mn == "cdq":
        lines.append("    x64_w32(c, X64_RDX, ((int32_t)x64_r32(c, X64_RAX) < 0) ? 0xFFFFFFFFu : 0u);")
        return lines, False
    if mn == "cqo":
        lines.append("    x64_w64(c, X64_RDX, ((int64_t)x64_r64(c, X64_RAX) < 0) ? ~0ull : 0ull);")
        return lines, False

    if mn == "mul":
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[0], force_bits=bits)
        if bits == 8:
            lines.append(f"    {{ uint16_t _p = (uint16_t)x64_r8l(c, X64_RAX) * (uint16_t)(uint8_t)({src_e}); x64_w16(c, X64_RAX, _p); if (_p >> 8) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        elif bits == 16:
            lines.append(f"    {{ uint32_t _p = (uint32_t)x64_r16(c, X64_RAX) * (uint32_t)(uint16_t)({src_e}); x64_w16(c, X64_RAX, (uint16_t)_p); x64_w16(c, X64_RDX, (uint16_t)(_p >> 16)); if (_p >> 16) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        elif bits == 32:
            lines.append(f"    {{ uint64_t _p = (uint64_t)x64_r32(c, X64_RAX) * (uint64_t)(uint32_t)({src_e}); x64_w32(c, X64_RAX, (uint32_t)_p); x64_w32(c, X64_RDX, (uint32_t)(_p >> 32)); if (_p >> 32) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        else:
            lines.append(f"    {{ unsigned __int128 _p = (unsigned __int128)x64_r64(c, X64_RAX) * (unsigned __int128)({src_e}); x64_w64(c, X64_RAX, (uint64_t)_p); x64_w64(c, X64_RDX, (uint64_t)(_p >> 64)); if (_p >> 64) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        return lines, False

    if mn == "imul":
        if len(ops) == 1:
            bits = _op_bits64(ops[0])
            src_e, _ = _op_read64(ins, ops[0], force_bits=bits)
            if bits == 8:
                lines.append(f"    {{ int16_t _p = (int16_t)(int8_t)x64_r8l(c, X64_RAX) * (int16_t)(int8_t)({src_e}); x64_w16(c, X64_RAX, (uint16_t)_p); int _ov = (_p != (int16_t)(int8_t)_p); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
            elif bits == 16:
                lines.append(f"    {{ int32_t _p = (int32_t)(int16_t)x64_r16(c, X64_RAX) * (int32_t)(int16_t)({src_e}); x64_w16(c, X64_RAX, (uint16_t)_p); x64_w16(c, X64_RDX, (uint16_t)((uint32_t)_p >> 16)); int _ov = (_p != (int32_t)(int16_t)_p); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
            elif bits == 32:
                lines.append(f"    {{ int64_t _p = (int64_t)(int32_t)x64_r32(c, X64_RAX) * (int64_t)(int32_t)({src_e}); x64_w32(c, X64_RAX, (uint32_t)_p); x64_w32(c, X64_RDX, (uint32_t)((uint64_t)_p >> 32)); int _ov = (_p != (int64_t)(int32_t)_p); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
            else:
                lines.append(f"    {{ __int128 _p = (__int128)(int64_t)x64_r64(c, X64_RAX) * (__int128)(int64_t)({src_e}); x64_w64(c, X64_RAX, (uint64_t)_p); x64_w64(c, X64_RDX, (uint64_t)((unsigned __int128)_p >> 64)); int _ov = (_p != (__int128)(int64_t)_p); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        else:
            bits = _op_bits64(ops[0])
            if len(ops) == 2:
                a_e, _ = _op_read64(ins, ops[0], force_bits=bits)
                b_e, _ = _op_read64(ins, ops[1], force_bits=bits)
            else:
                a_e, _ = _op_read64(ins, ops[1], force_bits=bits)
                b_e, _ = _op_read64(ins, ops[2], force_bits=bits)
            wb = _op_write64(ins, ops[0], "(uint64_t)_p", force_bits=bits)
            if bits == 64:
                lines.append(f"    {{ __int128 _p = (__int128)(int64_t)({a_e}) * (__int128)(int64_t)({b_e}); {wb} int _ov = (_p != (__int128)(int64_t)_p); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
            else:
                sa = _sext_expr64(a_e, bits)
                sb = _sext_expr64(b_e, bits)
                tr = {16: "(int64_t)(int16_t)_p", 32: "(int64_t)(int32_t)_p"}[bits]
                lines.append(f"    {{ int64_t _p = (int64_t)({sa}) * (int64_t)({sb}); {wb} int _ov = (_p != {tr}); if (_ov) c->rflags |= (X86_CF|X86_OF); else c->rflags &= ~(uint64_t)(X86_CF|X86_OF); }}")
        return lines, False

    if mn in ("div", "idiv"):
        bits = _op_bits64(ops[0])
        src_e, _ = _op_read64(ins, ops[0], force_bits=bits)
        # Divide unsigned magnitudes so even MIN / -1 cannot overflow host C.
        wide = "unsigned __int128" if bits == 64 else "uint64_t"
        n = ("x64_r16(c, X64_RAX)" if bits == 8 else
             f"((({wide})x64_r{bits}(c, X64_RDX) << {bits}) | x64_r{bits}(c, X64_RAX))")
        sign = int(mn == "idiv")
        lines.append(
            f"    {{ {wide} _n = {n}, _d = (uint{bits}_t)({src_e}); "
            f"int _ns = {sign} && (_n >> {bits*2-1}), _ds = {sign} && (_d >> {bits-1}); "
            f"if (_ns) _n = ({wide})(0 - _n) & (((~({wide})0) >> (sizeof({wide})*8 - {2*bits}))); "
            f"if (_ds) _d = (uint{bits}_t)(0 - _d); "
            f"{wide} _limit = (({wide})1 << {bits-sign}) - 1 + (_ns != _ds); "
            f"if (!_d || _n / _d > _limit) {{ c->rip = 0x{ins.address:x}ull; c->halted = 1; "
            f"if (c->bus) {{ c->bus->trap_count++; c->bus->last_trap_target = c->rip; }} return; }} "
            f"uint{bits}_t _q = (uint{bits}_t)(_n / _d), _rem = (uint{bits}_t)(_n % _d); "
            f"if (_ns != _ds) _q = -_q; if (_ns) _rem = -_rem; "
        )
        if bits == 8:
            lines.append("    x64_w8l(c, X64_RAX, _q); x64_w8h(c, X64_RAX, _rem); }")
        else:
            lines.append(f"    x64_w{bits}(c, X64_RAX, _q); x64_w{bits}(c, X64_RDX, _rem); }}")
        return lines, False

    if mn == "in":
        bits = _op_bits64(ops[0])
        port_e, _ = _op_read64(ins, ops[1])
        lines.append("    " + _op_write64(ins, ops[0], f"x64_port_in(c, (uint16_t)({port_e}), {bits // 8})", force_bits=bits))
        return lines, False

    if mn == "out":
        bits = _op_bits64(ops[1])
        port_e, _ = _op_read64(ins, ops[0])
        val_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        lines.append(f"    x64_port_out(c, (uint16_t)({port_e}), (uint32_t)({val_e}), {bits // 8});")
        return lines, False

    if mn in JCC_MAP:
        tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
        lines.append(f"    if ({JCC_MAP[mn]}) {{ {_jump_to64(tgt, leaders, dispatch_fn)} }}")
        lines.append(f"    {_jump_to64(next_va, leaders, dispatch_fn)}")
        return lines, True

    if mn == "jmp":
        if ops[0].type == X.X86_OP_IMM:
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            lines.append(f"    {_jump_to64(tgt, leaders, dispatch_fn)}")
        else:
            src_e, _ = _op_read64(ins, ops[0], force_bits=64)
            lines.append(f"    c->rip = (uint64_t)({src_e}); JANUS_MUSTTAIL return {dispatch_fn}(c);")
        return lines, True

    if mn == "call":
        if ops[0].type == X.X86_OP_IMM:
            lines.append(f"    x64_push64(c, 0x{next_va:x}ull);")
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            lines.append(f"    {_jump_to64(tgt, leaders, dispatch_fn)}")
        else:
            src_e, _ = _op_read64(ins, ops[0], force_bits=64)
            lines.append(
                f"    {{ uint64_t _tgt = (uint64_t)({src_e}); x64_push64(c, 0x{next_va:x}ull); "
                f"c->rip = _tgt; JANUS_MUSTTAIL return {dispatch_fn}(c); }}"
            )
        return lines, True

    # ------------------------------------------------------------------
    # SSE / SSE2 Scalar & Packed Floating-Point and 128-bit SIMD
    # ------------------------------------------------------------------
    def _xmm_idx(op) -> int:
        if op.type == X.X86_OP_REG and op.reg in XMM_REG_MAP:
            return XMM_REG_MAP[op.reg]
        raise UnsupportedInstructionError(f"Expected XMM register at 0x{ins.address:016x}: {ins.mnemonic} {ins.op_str}")

    def _read_xmm128(op) -> Tuple[str, str]:
        if op.type == X.X86_OP_REG and op.reg in XMM_REG_MAP:
            i = XMM_REG_MAP[op.reg]
            return f"janus_x64_xmm_lo[{i}]", f"janus_x64_xmm_hi[{i}]"
        if op.type == X.X86_OP_MEM:
            ea = _ea_expr64(ins, op)
            return f"janus_x64_mem_r64(c->bus, {ea})", f"janus_x64_mem_r64(c->bus, ({ea}) + 8ull)"
        raise UnsupportedInstructionError(f"Unsupported 128-bit SSE operand at 0x{ins.address:016x}")

    def _read_sse32(op) -> str:
        if op.type == X.X86_OP_REG and op.reg in XMM_REG_MAP:
            return f"(uint32_t)janus_x64_xmm_lo[{XMM_REG_MAP[op.reg]}]"
        if op.type == X.X86_OP_MEM:
            return f"janus_x64_mem_r32(c->bus, {_ea_expr64(ins, op)})"
        raise UnsupportedInstructionError(f"Unsupported 32-bit SSE operand at 0x{ins.address:016x}")

    def _read_sse64(op) -> str:
        if op.type == X.X86_OP_REG and op.reg in XMM_REG_MAP:
            return f"janus_x64_xmm_lo[{XMM_REG_MAP[op.reg]}]"
        if op.type == X.X86_OP_MEM:
            return f"janus_x64_mem_r64(c->bus, {_ea_expr64(ins, op)})"
        raise UnsupportedInstructionError(f"Unsupported 64-bit SSE operand at 0x{ins.address:016x}")

    if mn == "movss" and len(ops) == 2:
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM_REG_MAP:
            d = XMM_REG_MAP[ops[0].reg]
            if ops[1].type == X.X86_OP_MEM:
                lines.append(f"    janus_x64_xmm_lo[{d}] = (uint64_t)janus_x64_mem_r32(c->bus, {_ea_expr64(ins, ops[1])}); janus_x64_xmm_hi[{d}] = 0ull;")
            else:
                s = _xmm_idx(ops[1])
                lines.append(f"    janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (janus_x64_xmm_lo[{s}] & 0xFFFFFFFFull);")
        else:
            s = _xmm_idx(ops[1])
            lines.append(f"    janus_x64_mem_w32(c->bus, {_ea_expr64(ins, ops[0])}, (uint32_t)janus_x64_xmm_lo[{s}]);")
        return lines, False

    if mn == "movsd" and len(ops) == 2:
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM_REG_MAP:
            d = XMM_REG_MAP[ops[0].reg]
            if ops[1].type == X.X86_OP_MEM:
                lines.append(f"    janus_x64_xmm_lo[{d}] = janus_x64_mem_r64(c->bus, {_ea_expr64(ins, ops[1])}); janus_x64_xmm_hi[{d}] = 0ull;")
            else:
                s = _xmm_idx(ops[1])
                lines.append(f"    janus_x64_xmm_lo[{d}] = janus_x64_xmm_lo[{s}];")
        else:
            s = _xmm_idx(ops[1])
            lines.append(f"    janus_x64_mem_w64(c->bus, {_ea_expr64(ins, ops[0])}, janus_x64_xmm_lo[{s}]);")
        return lines, False

    if mn in ("movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "movntdq", "movntps", "movntpd") and len(ops) == 2:
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM_REG_MAP:
            d = XMM_REG_MAP[ops[0].reg]
            lo_e, hi_e = _read_xmm128(ops[1])
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] = _lo; janus_x64_xmm_hi[{d}] = _hi; }}")
        else:
            s = _xmm_idx(ops[1])
            ea = _ea_expr64(ins, ops[0])
            lines.append(f"    {{ uint64_t _ea = {ea}; janus_x64_mem_w64(c->bus, _ea, janus_x64_xmm_lo[{s}]); janus_x64_mem_w64(c->bus, _ea + 8ull, janus_x64_xmm_hi[{s}]); }}")
        return lines, False

    if mn in ("movd", "movq") and len(ops) == 2:
        is_q = (mn == "movq")
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM_REG_MAP:
            d = XMM_REG_MAP[ops[0].reg]
            if ops[1].type == X.X86_OP_REG and ops[1].reg in XMM_REG_MAP:
                s = XMM_REG_MAP[ops[1].reg]
                val_e = f"janus_x64_xmm_lo[{s}]" if is_q else f"(janus_x64_xmm_lo[{s}] & 0xFFFFFFFFull)"
            else:
                val_e, _ = _op_read64(ins, ops[1], force_bits=64 if is_q else 32)
            lines.append(f"    janus_x64_xmm_lo[{d}] = (uint64_t)({val_e}); janus_x64_xmm_hi[{d}] = 0ull;")
        else:
            s = _xmm_idx(ops[1])
            val_e = f"janus_x64_xmm_lo[{s}]" if is_q else f"(uint32_t)janus_x64_xmm_lo[{s}]"
            lines.append("    " + _op_write64(ins, ops[0], val_e, force_bits=64 if is_q else 32))
        return lines, False

    if mn in ("movhlps", "movlhps", "movlps", "movhps", "movlpd", "movhpd") and len(ops) == 2:
        if mn == "movhlps":
            d, s = _xmm_idx(ops[0]), _xmm_idx(ops[1])
            lines.append(f"    janus_x64_xmm_lo[{d}] = janus_x64_xmm_hi[{s}];")
        elif mn == "movlhps":
            d, s = _xmm_idx(ops[0]), _xmm_idx(ops[1])
            lines.append(f"    janus_x64_xmm_hi[{d}] = janus_x64_xmm_lo[{s}];")
        elif mn in ("movlps", "movlpd"):
            if ops[0].type == X.X86_OP_REG:
                d = _xmm_idx(ops[0])
                lines.append(f"    janus_x64_xmm_lo[{d}] = janus_x64_mem_r64(c->bus, {_ea_expr64(ins, ops[1])});")
            else:
                s = _xmm_idx(ops[1])
                lines.append(f"    janus_x64_mem_w64(c->bus, {_ea_expr64(ins, ops[0])}, janus_x64_xmm_lo[{s}]);")
        else:
            if ops[0].type == X.X86_OP_REG:
                d = _xmm_idx(ops[0])
                lines.append(f"    janus_x64_xmm_hi[{d}] = janus_x64_mem_r64(c->bus, {_ea_expr64(ins, ops[1])});")
            else:
                s = _xmm_idx(ops[1])
                lines.append(f"    janus_x64_mem_w64(c->bus, {_ea_expr64(ins, ops[0])}, janus_x64_xmm_hi[{s}]);")
        return lines, False

    if mn in ("xorps", "xorpd", "pxor", "andps", "andpd", "pand", "orps", "orpd", "por", "andnps", "andnpd", "pandn") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn in ("xorps", "xorpd", "pxor"):
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] ^= _lo; janus_x64_xmm_hi[{d}] ^= _hi; }}")
        elif mn in ("andps", "andpd", "pand"):
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] &= _lo; janus_x64_xmm_hi[{d}] &= _hi; }}")
        elif mn in ("orps", "orpd", "por"):
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] |= _lo; janus_x64_xmm_hi[{d}] |= _hi; }}")
        else:
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] = (~janus_x64_xmm_lo[{d}]) & _lo; janus_x64_xmm_hi[{d}] = (~janus_x64_xmm_hi[{d}]) & _hi; }}")
        return lines, False

    if mn in ("addss", "subss", "mulss", "divss", "minss", "maxss", "sqrtss") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        sb = _read_sse32(ops[1])
        if mn == "sqrtss":
            expr = "x64_sqrt_f32(_b)"
        elif mn in ("minss", "maxss"):
            sym = "<" if mn == "minss" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addss": "+", "subss": "-", "mulss": "*", "divss": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ float _a = x64_u32_f32((uint32_t)janus_x64_xmm_lo[{d}]), _b = x64_u32_f32({sb}); "
            f"uint32_t _ru = x64_f32_u32({expr}); "
            f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_ru; }}"
        )
        return lines, False

    if mn in ("addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd", "sqrtsd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        sb = _read_sse64(ops[1])
        if mn == "sqrtsd":
            expr = "x64_sqrt_f64(_b)"
        elif mn in ("minsd", "maxsd"):
            sym = "<" if mn == "minsd" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addsd": "+", "subsd": "-", "mulsd": "*", "divsd": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ double _a = x64_u64_f64(janus_x64_xmm_lo[{d}]), _b = x64_u64_f64({sb}); "
            f"janus_x64_xmm_lo[{d}] = x64_f64_u64({expr}); }}"
        )
        return lines, False

    if mn in ("addps", "subps", "mulps", "divps", "minps", "maxps", "sqrtps") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "sqrtps":
            expr = "x64_sqrt_f32(_b)"
        elif mn in ("minps", "maxps"):
            sym = "<" if mn == "minps" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addps": "+", "subps": "-", "mulps": "*", "divps": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
            f"uint32_t _bu = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
            f"float _a = x64_u32_f32(x64_xmm_r32({d}u, _l)), _b = x64_u32_f32(_bu); "
            f"x64_xmm_w32({d}u, _l, x64_f32_u32({expr})); }} }}"
        )
        return lines, False

    if mn in ("addpd", "subpd", "mulpd", "divpd", "minpd", "maxpd", "sqrtpd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "sqrtpd":
            expr = "x64_sqrt_f64(_b)"
        elif mn in ("minpd", "maxpd"):
            sym = "<" if mn == "minpd" else ">"
            expr = f"(_a {sym} _b) ? _a : _b"
        else:
            sym = {"addpd": "+", "subpd": "-", "mulpd": "*", "divpd": "/"}[mn]
            expr = f"(_a {sym} _b)"
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"double _a = x64_u64_f64(janus_x64_xmm_lo[{d}]), _b = x64_u64_f64(_slo); janus_x64_xmm_lo[{d}] = x64_f64_u64({expr}); "
            f"_a = x64_u64_f64(janus_x64_xmm_hi[{d}]); _b = x64_u64_f64(_shi); janus_x64_xmm_hi[{d}] = x64_f64_u64({expr}); }}"
        )
        return lines, False

    if mn in ("ucomiss", "comiss") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        sb = _read_sse32(ops[1])
        lines.append(f"    x64_ucomi_flags(c, (double)x64_u32_f32((uint32_t)janus_x64_xmm_lo[{d}]), (double)x64_u32_f32({sb}));")
        return lines, False

    if mn in ("ucomisd", "comisd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        sb = _read_sse64(ops[1])
        lines.append(f"    x64_ucomi_flags(c, x64_u64_f64(janus_x64_xmm_lo[{d}]), x64_u64_f64({sb}));")
        return lines, False

    if mn in ("cvtsi2ss", "cvtsi2sd") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        bits = _op_bits64(ops[1])
        src_e, _ = _op_read64(ins, ops[1], force_bits=bits)
        sval = f"(int64_t)({src_e})" if bits == 64 else f"(int32_t)(uint32_t)({src_e})"
        if mn == "cvtsi2ss":
            lines.append(
                f"    {{ uint32_t _u = x64_f32_u32((float)({sval})); "
                f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_u; }}"
            )
        else:
            lines.append(f"    janus_x64_xmm_lo[{d}] = x64_f64_u64((double)({sval}));")
        return lines, False

    if mn in ("cvttss2si", "cvtss2si", "cvttsd2si", "cvtsd2si") and len(ops) == 2:
        bits = _op_bits64(ops[0])
        is_d = mn in ("cvttsd2si", "cvtsd2si")
        src_f = f"x64_u64_f64({_read_sse64(ops[1])})" if is_d else f"(double)x64_u32_f32({_read_sse32(ops[1])})"
        conv = f"x64_cvt_int(c, ({src_f}), {bits}, {int('cvtt' in mn)})"
        lines.append("    " + _op_write64(ins, ops[0], conv, force_bits=bits))
        return lines, False

    if mn == "cvtss2sd" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lines.append(f"    janus_x64_xmm_lo[{d}] = x64_f64_u64((double)x64_u32_f32({_read_sse32(ops[1])}));")
        return lines, False

    if mn == "cvtsd2ss" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lines.append(
            f"    {{ uint32_t _u = x64_f32_u32((float)x64_u64_f64({_read_sse64(ops[1])})); "
            f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_u; }}"
        )
        return lines, False

    if mn == "pclmulqdq" and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        a_sel = f"janus_x64_xmm_hi[{d}]" if (imm & 0x01) else f"janus_x64_xmm_lo[{d}]"
        b_sel = "_shi" if (imm & 0x10) else "_slo"
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _a = {a_sel}, _b = {b_sel}, _rlo = 0ull, _rhi = 0ull; "
            f"for (unsigned _k = 0u; _k < 64u; ++_k) {{ "
            f"if ((_a >> _k) & 1ull) {{ _rlo ^= (_b << _k); if (_k) _rhi ^= (_b >> (64u - _k)); }} }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn in ("shufps", "shufpd", "pshufd") and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        if mn == "shufpd":
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = {( '_dhi' if (imm & 1) else '_dlo' )}; "
                f"janus_x64_xmm_hi[{d}] = {( '_shi' if (imm & 2) else '_slo' )}; }}"
            )
        elif mn == "pshufd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; uint32_t _s[4] = {{ "
                f"(uint32_t)_slo, (uint32_t)(_slo >> 32), (uint32_t)_shi, (uint32_t)(_shi >> 32) }}; "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)_s[{imm & 3}] | ((uint64_t)_s[{(imm >> 2) & 3}] << 32); "
                f"janus_x64_xmm_hi[{d}] = (uint64_t)_s[{(imm >> 4) & 3}] | ((uint64_t)_s[{(imm >> 6) & 3}] << 32); }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
                f"uint32_t _a[4] = {{ (uint32_t)_dlo, (uint32_t)(_dlo >> 32), (uint32_t)_dhi, (uint32_t)(_dhi >> 32) }}; "
                f"uint32_t _b[4] = {{ (uint32_t)_slo, (uint32_t)(_slo >> 32), (uint32_t)_shi, (uint32_t)(_shi >> 32) }}; "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)_a[{imm & 3}] | ((uint64_t)_a[{(imm >> 2) & 3}] << 32); "
                f"janus_x64_xmm_hi[{d}] = (uint64_t)_b[{(imm >> 4) & 3}] | ((uint64_t)_b[{(imm >> 6) & 3}] << 32); }}"
            )
        return lines, False

    if mn in ("unpcklps", "unpckhps", "punpckldq", "punpckhdq", "unpcklpd", "unpckhpd", "punpcklqdq", "punpckhqdq", "punpcklwd", "punpckhwd", "punpcklbw", "punpckhbw") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn in ("unpcklpd", "punpcklqdq"):
            lines.append(f"    janus_x64_xmm_hi[{d}] = {lo_e};")
        elif mn in ("unpckhpd", "punpckhqdq"):
            lines.append(f"    {{ uint64_t _shi = {hi_e}; janus_x64_xmm_lo[{d}] = janus_x64_xmm_hi[{d}]; janus_x64_xmm_hi[{d}] = _shi; }}")
        elif mn in ("unpcklps", "punpckldq"):
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _slo = {lo_e}; "
                f"janus_x64_xmm_lo[{d}] = (_dlo & 0xFFFFFFFFull) | ((_slo & 0xFFFFFFFFull) << 32); "
                f"janus_x64_xmm_hi[{d}] = (_dlo >> 32) | ((_slo >> 32) << 32); }}"
            )
        elif mn in ("unpckhps", "punpckhdq"):
            lines.append(
                f"    {{ uint64_t _dhi = janus_x64_xmm_hi[{d}], _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = (_dhi & 0xFFFFFFFFull) | ((_shi & 0xFFFFFFFFull) << 32); "
                f"janus_x64_xmm_hi[{d}] = (_dhi >> 32) | ((_shi >> 32) << 32); }}"
            )
        elif mn in ("punpcklwd", "punpckhwd"):
            da = f"janus_x64_xmm_lo[{d}]" if mn == "punpcklwd" else f"janus_x64_xmm_hi[{d}]"
            sa = lo_e if mn == "punpcklwd" else hi_e
            lines.append(
                f"    {{ uint64_t _dw = {da}, _sw = {sa}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _i = 0u; _i < 2u; ++_i) {{ "
                f"_rlo |= (((_dw >> (_i * 16u)) & 0xFFFFull) << (_i * 32u)) | (((_sw >> (_i * 16u)) & 0xFFFFull) << (_i * 32u + 16u)); "
                f"_rhi |= (((_dw >> ((_i + 2u) * 16u)) & 0xFFFFull) << (_i * 32u)) | (((_sw >> ((_i + 2u) * 16u)) & 0xFFFFull) << (_i * 32u + 16u)); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        else:
            da = f"janus_x64_xmm_lo[{d}]" if mn == "punpcklbw" else f"janus_x64_xmm_hi[{d}]"
            sa = lo_e if mn == "punpcklbw" else hi_e
            lines.append(
                f"    {{ uint64_t _db = {da}, _sb = {sa}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                f"_rlo |= (((_db >> (_i * 8u)) & 0xFFull) << (_i * 16u)) | (((_sb >> (_i * 8u)) & 0xFFull) << (_i * 16u + 8u)); "
                f"_rhi |= (((_db >> ((_i + 4u) * 8u)) & 0xFFull) << (_i * 16u)) | (((_sb >> ((_i + 4u) * 8u)) & 0xFFull) << (_i * 16u + 8u)); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        return lines, False

    if mn in ("psllw", "psrlw", "psraw", "pslld", "psrld", "psrad", "psllq", "psrlq", "pslldq", "psrldq") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        if ops[1].type == X.X86_OP_IMM:
            sh = ops[1].imm & 0xFF
            if mn == "pslldq":
                bsh = min(16, sh)
                if bsh == 0:
                    pass
                elif bsh >= 16:
                    lines.append(f"    janus_x64_xmm_lo[{d}] = 0ull; janus_x64_xmm_hi[{d}] = 0ull;")
                elif bsh >= 8:
                    lines.append(f"    janus_x64_xmm_hi[{d}] = janus_x64_xmm_lo[{d}] << {(bsh - 8) * 8}u; janus_x64_xmm_lo[{d}] = 0ull;")
                else:
                    lines.append(f"    janus_x64_xmm_hi[{d}] = (janus_x64_xmm_hi[{d}] << {bsh * 8}u) | (janus_x64_xmm_lo[{d}] >> {(8 - bsh) * 8}u); janus_x64_xmm_lo[{d}] <<= {bsh * 8}u;")
            elif mn == "psrldq":
                bsh = min(16, sh)
                if bsh == 0:
                    pass
                elif bsh >= 16:
                    lines.append(f"    janus_x64_xmm_lo[{d}] = 0ull; janus_x64_xmm_hi[{d}] = 0ull;")
                elif bsh >= 8:
                    lines.append(f"    janus_x64_xmm_lo[{d}] = janus_x64_xmm_hi[{d}] >> {(bsh - 8) * 8}u; janus_x64_xmm_hi[{d}] = 0ull;")
                else:
                    lines.append(f"    janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] >> {bsh * 8}u) | (janus_x64_xmm_hi[{d}] << {(8 - bsh) * 8}u); janus_x64_xmm_hi[{d}] >>= {bsh * 8}u;")
            elif mn in ("psllq", "psrlq"):
                if sh >= 64:
                    lines.append(f"    janus_x64_xmm_lo[{d}] = 0ull; janus_x64_xmm_hi[{d}] = 0ull;")
                else:
                    op_s = "<<" if mn == "psllq" else ">>"
                    lines.append(f"    janus_x64_xmm_lo[{d}] {op_s}= {sh}u; janus_x64_xmm_hi[{d}] {op_s}= {sh}u;")
            elif mn in ("psllw", "psrlw", "psraw"):
                if sh >= 16:
                    if mn == "psraw":
                        lines.append(
                            f"    {{ uint64_t _rlo = 0ull, _rhi = 0ull; "
                            f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                            f"uint16_t _w0 = (uint16_t)(janus_x64_xmm_lo[{d}] >> (_i * 16u)); "
                            f"uint16_t _w1 = (uint16_t)(janus_x64_xmm_hi[{d}] >> (_i * 16u)); "
                            f"_rlo |= ((uint64_t)(((int16_t)_w0 < 0) ? 0xFFFFu : 0u)) << (_i * 16u); "
                            f"_rhi |= ((uint64_t)(((int16_t)_w1 < 0) ? 0xFFFFu : 0u)) << (_i * 16u); }} "
                            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
                        )
                    else:
                        lines.append(f"    janus_x64_xmm_lo[{d}] = 0ull; janus_x64_xmm_hi[{d}] = 0ull;")
                else:
                    wop = f"(uint16_t)(_w << {sh}u)" if mn == "psllw" else (f"(uint16_t)(_w >> {sh}u)" if mn == "psrlw" else f"(uint16_t)((int16_t)_w >> {sh}u)")
                    lines.append(
                        f"    {{ uint64_t _rlo = 0ull, _rhi = 0ull; "
                        f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                        f"uint16_t _w = (uint16_t)(janus_x64_xmm_lo[{d}] >> (_i * 16u)); _rlo |= ((uint64_t){wop}) << (_i * 16u); "
                        f"_w = (uint16_t)(janus_x64_xmm_hi[{d}] >> (_i * 16u)); _rhi |= ((uint64_t){wop}) << (_i * 16u); }} "
                        f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
                    )
            else:
                if sh >= 32:
                    if mn == "psrad":
                        lines.append(
                            f"    for (unsigned _l = 0u; _l < 4u; ++_l) x64_xmm_w32({d}u, _l, ((int32_t)x64_xmm_r32({d}u, _l) < 0) ? 0xFFFFFFFFu : 0u);"
                        )
                    else:
                        lines.append(f"    janus_x64_xmm_lo[{d}] = 0ull; janus_x64_xmm_hi[{d}] = 0ull;")
                elif mn == "pslld":
                    lines.append(f"    for (unsigned _l = 0u; _l < 4u; ++_l) x64_xmm_w32({d}u, _l, x64_xmm_r32({d}u, _l) << {sh}u);")
                elif mn == "psrld":
                    lines.append(f"    for (unsigned _l = 0u; _l < 4u; ++_l) x64_xmm_w32({d}u, _l, x64_xmm_r32({d}u, _l) >> {sh}u);")
                else:
                    lines.append(f"    for (unsigned _l = 0u; _l < 4u; ++_l) x64_xmm_w32({d}u, _l, (uint32_t)((int32_t)x64_xmm_r32({d}u, _l) >> {sh}u));")
            return lines, False
        elif mn in ("psllw", "psrlw", "psraw", "pslld", "psrld", "psrad", "psllq", "psrlq"):
            lo_c, _ = _read_xmm128(ops[1])
            if mn in ("psllq", "psrlq"):
                op_s = "<<" if mn == "psllq" else ">>"
                lines.append(
                    f"    {{ uint64_t _sh = {lo_c}; if (_sh >= 64ull) {{ janus_x64_xmm_lo[{d}] = 0ull; janus_x64_xmm_hi[{d}] = 0ull; }} "
                    f"else {{ janus_x64_xmm_lo[{d}] {op_s}= (unsigned)_sh; janus_x64_xmm_hi[{d}] {op_s}= (unsigned)_sh; }} }}"
                )
            elif mn in ("psllw", "psrlw", "psraw"):
                wop = "(uint16_t)(_w << (unsigned)_sh)" if mn == "psllw" else ("(uint16_t)(_w >> (unsigned)_sh)" if mn == "psrlw" else "(uint16_t)((int16_t)_w >> (unsigned)_sh)")
                ovf = "(((int16_t)_w < 0) ? 0xFFFFu : 0u)" if mn == "psraw" else "0u"
                lines.append(
                    f"    {{ uint64_t _sh = {lo_c}, _rlo = 0ull, _rhi = 0ull; "
                    f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                    f"uint16_t _w = (uint16_t)(janus_x64_xmm_lo[{d}] >> (_i * 16u)); _rlo |= ((uint64_t)((_sh >= 16ull) ? {ovf} : {wop})) << (_i * 16u); "
                    f"_w = (uint16_t)(janus_x64_xmm_hi[{d}] >> (_i * 16u)); _rhi |= ((uint64_t)((_sh >= 16ull) ? {ovf} : {wop})) << (_i * 16u); }} "
                    f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
                )
            else:
                dop = "(_v << (unsigned)_sh)" if mn == "pslld" else ("(_v >> (unsigned)_sh)" if mn == "psrld" else "(uint32_t)((int32_t)_v >> (unsigned)_sh)")
                ovf = "(((int32_t)_v < 0) ? 0xFFFFFFFFu : 0u)" if mn == "psrad" else "0u"
                lines.append(
                    f"    {{ uint64_t _sh = {lo_c}; for (unsigned _l = 0u; _l < 4u; ++_l) {{ uint32_t _v = x64_xmm_r32({d}u, _l); "
                    f"x64_xmm_w32({d}u, _l, (_sh >= 32ull) ? {ovf} : {dop}); }} }}"
                )
            return lines, False

    if mn in ("pextrb", "pextrw", "pextrd", "pextrq") and len(ops) == 3:
        s = _xmm_idx(ops[1])
        imm = ops[2].imm & 0xFF
        is_mem = ops[0].type == X.X86_OP_MEM
        if mn == "pextrb":
            idx = imm & 15
            lane = f"janus_x64_xmm_lo[{s}]" if idx < 8 else f"janus_x64_xmm_hi[{s}]"
            val_e = f"(({lane} >> {(idx & 7) * 8}u) & 0xFFull)"
            wbits = 8 if is_mem else _op_bits64(ops[0])
        elif mn == "pextrw":
            idx = imm & 7
            lane = f"janus_x64_xmm_lo[{s}]" if idx < 4 else f"janus_x64_xmm_hi[{s}]"
            val_e = f"(({lane} >> {(idx & 3) * 16}u) & 0xFFFFull)"
            wbits = 16 if is_mem else _op_bits64(ops[0])
        elif mn == "pextrd":
            idx = imm & 3
            val_e = f"(uint64_t)x64_xmm_r32({s}u, {idx}u)"
            wbits = 32 if is_mem else _op_bits64(ops[0])
        else:
            idx = imm & 1
            val_e = f"janus_x64_xmm_lo[{s}]" if idx == 0 else f"janus_x64_xmm_hi[{s}]"
            wbits = 64
        lines.append("    " + _op_write64(ins, ops[0], val_e, force_bits=wbits))
        return lines, False

    if mn in ("pinsrb", "pinsrw", "pinsrd", "pinsrq") and len(ops) == 3:
        d = _xmm_idx(ops[0])
        imm = ops[2].imm & 0xFF
        if mn == "pinsrb":
            idx = imm & 15
            rbits = 8 if ops[1].type == X.X86_OP_MEM else _op_bits64(ops[1])
            src_e, _ = _op_read64(ins, ops[1], force_bits=rbits)
            target = f"janus_x64_xmm_lo[{d}]" if idx < 8 else f"janus_x64_xmm_hi[{d}]"
            sh = (idx & 7) * 8
            lines.append(f"    {target} = ({target} & ~(0xFFull << {sh}u)) | (((uint64_t)({src_e}) & 0xFFull) << {sh}u);")
        elif mn == "pinsrw":
            idx = imm & 7
            rbits = 16 if ops[1].type == X.X86_OP_MEM else _op_bits64(ops[1])
            src_e, _ = _op_read64(ins, ops[1], force_bits=rbits)
            target = f"janus_x64_xmm_lo[{d}]" if idx < 4 else f"janus_x64_xmm_hi[{d}]"
            sh = (idx & 3) * 16
            lines.append(f"    {target} = ({target} & ~(0xFFFFull << {sh}u)) | (((uint64_t)({src_e}) & 0xFFFFull) << {sh}u);")
        elif mn == "pinsrd":
            idx = imm & 3
            src_e, _ = _op_read64(ins, ops[1], force_bits=32)
            lines.append(f"    x64_xmm_w32({d}u, {idx}u, (uint32_t)({src_e}));")
        else:
            idx = imm & 1
            src_e, _ = _op_read64(ins, ops[1], force_bits=64)
            target = f"janus_x64_xmm_lo[{d}]" if idx == 0 else f"janus_x64_xmm_hi[{d}]"
            lines.append(f"    {target} = (uint64_t)({src_e});")
        return lines, False

    if mn == "pblendw" and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        mlo = 0
        mhi = 0
        for i in range(4):
            if (imm >> i) & 1:
                mlo |= 0xFFFF << (i * 16)
            if (imm >> (i + 4)) & 1:
                mhi |= 0xFFFF << (i * 16)
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & ~0x{mlo:016x}ull) | (_slo & 0x{mlo:016x}ull); "
            f"janus_x64_xmm_hi[{d}] = (janus_x64_xmm_hi[{d}] & ~0x{mhi:016x}ull) | (_shi & 0x{mhi:016x}ull); }}"
        )
        return lines, False

    if mn in ("pmuldq", "pmuludq", "pmullw") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "pmuldq":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)((int64_t)(int32_t)(uint32_t)janus_x64_xmm_lo[{d}] * (int64_t)(int32_t)(uint32_t)_slo); "
                f"janus_x64_xmm_hi[{d}] = (uint64_t)((int64_t)(int32_t)(uint32_t)janus_x64_xmm_hi[{d}] * (int64_t)(int32_t)(uint32_t)_shi); }}"
            )
        elif mn == "pmuludq":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)(uint32_t)janus_x64_xmm_lo[{d}] * (uint64_t)(uint32_t)_slo; "
                f"janus_x64_xmm_hi[{d}] = (uint64_t)(uint32_t)janus_x64_xmm_hi[{d}] * (uint64_t)(uint32_t)_shi; }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                f"uint16_t _p0 = (uint16_t)((uint16_t)(_dlo >> (_i * 16u)) * (uint16_t)(_slo >> (_i * 16u))); "
                f"uint16_t _p1 = (uint16_t)((uint16_t)(_dhi >> (_i * 16u)) * (uint16_t)(_shi >> (_i * 16u))); "
                f"_rlo |= ((uint64_t)_p0) << (_i * 16u); _rhi |= ((uint64_t)_p1) << (_i * 16u); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        return lines, False

    if mn in ("movmskpd", "movmskps", "pmovmskb") and len(ops) == 2:
        s = _xmm_idx(ops[1])
        wbits = _op_bits64(ops[0])
        if mn == "movmskpd":
            expr = f"(((janus_x64_xmm_lo[{s}] >> 63u) & 1ull) | (((janus_x64_xmm_hi[{s}] >> 63u) & 1ull) << 1u))"
            lines.append("    " + _op_write64(ins, ops[0], expr, force_bits=wbits))
        elif mn == "movmskps":
            expr = (
                f"(((janus_x64_xmm_lo[{s}] >> 31u) & 1ull) | (((janus_x64_xmm_lo[{s}] >> 63u) & 1ull) << 1u) "
                f"| (((janus_x64_xmm_hi[{s}] >> 31u) & 1ull) << 2u) | (((janus_x64_xmm_hi[{s}] >> 63u) & 1ull) << 3u))"
            )
            lines.append("    " + _op_write64(ins, ops[0], expr, force_bits=wbits))
        else:
            wb = _op_write64(ins, ops[0], "_m", force_bits=wbits)
            lines.append(
                f"    {{ uint64_t _m = 0ull, _lo = janus_x64_xmm_lo[{s}], _hi = janus_x64_xmm_hi[{s}]; "
                f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
                f"if ((_lo >> (_i * 8u + 7u)) & 1ull) _m |= 1ull << _i; "
                f"if ((_hi >> (_i * 8u + 7u)) & 1ull) _m |= 1ull << (_i + 8u); }} {wb} }}"
            )
        return lines, False

    if mn == "pshufb" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint8_t _src[16], _ctl[16]; uint64_t _rlo = 0ull, _rhi = 0ull; "
            f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
            f"_src[_i] = (uint8_t)(_dlo >> (_i * 8u)); _src[_i + 8u] = (uint8_t)(_dhi >> (_i * 8u)); "
            f"_ctl[_i] = (uint8_t)(_slo >> (_i * 8u)); _ctl[_i + 8u] = (uint8_t)(_shi >> (_i * 8u)); }} "
            f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
            f"uint8_t _b0 = (_ctl[_i] & 0x80u) ? 0u : _src[_ctl[_i] & 0x0Fu]; "
            f"uint8_t _b1 = (_ctl[_i + 8u] & 0x80u) ? 0u : _src[_ctl[_i + 8u] & 0x0Fu]; "
            f"_rlo |= ((uint64_t)_b0) << (_i * 8u); _rhi |= ((uint64_t)_b1) << (_i * 8u); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn == "pcmpgtq" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"janus_x64_xmm_lo[{d}] = ((int64_t)janus_x64_xmm_lo[{d}] > (int64_t)_slo) ? 0xFFFFFFFFFFFFFFFFull : 0ull; "
            f"janus_x64_xmm_hi[{d}] = ((int64_t)janus_x64_xmm_hi[{d}] > (int64_t)_shi) ? 0xFFFFFFFFFFFFFFFFull : 0ull; }}"
        )
        return lines, False

    if mn == "pmaddubsw" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint64_t _rlo = 0ull, _rhi = 0ull; "
            f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
            f"int32_t _u0 = (int32_t)((_dlo >> (_i * 16u)) & 0xFFu), _s0 = (int32_t)(int8_t)((_slo >> (_i * 16u)) & 0xFFu); "
            f"int32_t _u1 = (int32_t)((_dlo >> (_i * 16u + 8u)) & 0xFFu), _s1 = (int32_t)(int8_t)((_slo >> (_i * 16u + 8u)) & 0xFFu); "
            f"int32_t _p0 = _u0 * _s0 + _u1 * _s1; if (_p0 > 32767) _p0 = 32767; else if (_p0 < -32768) _p0 = -32768; "
            f"_rlo |= ((uint64_t)(uint16_t)_p0) << (_i * 16u); "
            f"int32_t _v0 = (int32_t)((_dhi >> (_i * 16u)) & 0xFFu), _t0 = (int32_t)(int8_t)((_shi >> (_i * 16u)) & 0xFFu); "
            f"int32_t _v1 = (int32_t)((_dhi >> (_i * 16u + 8u)) & 0xFFu), _t1 = (int32_t)(int8_t)((_shi >> (_i * 16u + 8u)) & 0xFFu); "
            f"int32_t _p1 = _v0 * _t0 + _v1 * _t1; if (_p1 > 32767) _p1 = 32767; else if (_p1 < -32768) _p1 = -32768; "
            f"_rhi |= ((uint64_t)(uint16_t)_p1) << (_i * 16u); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn == "psadbw" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint64_t _sum0 = 0ull, _sum1 = 0ull; "
            f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
            f"int _a0 = (int)((_dlo >> (_i * 8u)) & 0xFFu), _b0 = (int)((_slo >> (_i * 8u)) & 0xFFu); "
            f"int _a1 = (int)((_dhi >> (_i * 8u)) & 0xFFu), _b1 = (int)((_shi >> (_i * 8u)) & 0xFFu); "
            f"_sum0 += (uint64_t)((_a0 >= _b0) ? (_a0 - _b0) : (_b0 - _a0)); "
            f"_sum1 += (uint64_t)((_a1 >= _b1) ? (_a1 - _b1) : (_b1 - _a1)); }} "
            f"janus_x64_xmm_lo[{d}] = _sum0 & 0xFFFFull; janus_x64_xmm_hi[{d}] = _sum1 & 0xFFFFull; }}"
        )
        return lines, False

    if mn == "pmaddwd" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint32_t _out[4]; "
            f"for (int _k = 0; _k < 4; ++_k) {{ "
            f"uint64_t _dw = (_k < 2) ? _dlo : _dhi, _sw = (_k < 2) ? _slo : _shi; "
            f"int _sh = (_k & 1) * 32; "
            f"int32_t _a0 = (int16_t)((_dw >> _sh) & 0xFFFFu), _a1 = (int16_t)((_dw >> (_sh + 16)) & 0xFFFFu); "
            f"int32_t _b0 = (int16_t)((_sw >> _sh) & 0xFFFFu), _b1 = (int16_t)((_sw >> (_sh + 16)) & 0xFFFFu); "
            f"_out[_k] = (uint32_t)(_a0 * _b0 + _a1 * _b1); }} "
            f"janus_x64_xmm_lo[{d}] = (uint64_t)_out[0] | ((uint64_t)_out[1] << 32); "
            f"janus_x64_xmm_hi[{d}] = (uint64_t)_out[2] | ((uint64_t)_out[3] << 32); }}"
        )
        return lines, False

    if mn == "palignr" and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint8_t _cat[32]; uint64_t _rlo = 0ull, _rhi = 0ull; "
            f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
            f"_cat[_i] = (uint8_t)(_slo >> (_i * 8u)); _cat[_i + 8u] = (uint8_t)(_shi >> (_i * 8u)); "
            f"_cat[_i + 16u] = (uint8_t)(_dlo >> (_i * 8u)); _cat[_i + 24u] = (uint8_t)(_dhi >> (_i * 8u)); }} "
            f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
            f"unsigned _i0 = _i + {imm}u, _i1 = _i + 8u + {imm}u; "
            f"uint8_t _b0 = (_i0 < 32u) ? _cat[_i0] : 0u; uint8_t _b1 = (_i1 < 32u) ? _cat[_i1] : 0u; "
            f"_rlo |= ((uint64_t)_b0) << (_i * 8u); _rhi |= ((uint64_t)_b1) << (_i * 8u); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn in ("pmovzxbw", "pmovzxbd", "pmovzxbq", "pmovzxwd", "pmovzxwq", "pmovzxdq") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        if ops[1].type == X.X86_OP_REG:
            s = _xmm_idx(ops[1])
            src_lo = f"janus_x64_xmm_lo[{s}]"
        else:
            ea = _ea_expr64(ins, ops[1])
            if mn in ("pmovzxbw", "pmovzxwd", "pmovzxdq"):
                src_lo = f"janus_x64_mem_r64(c->bus, {ea})"
            elif mn in ("pmovzxbd", "pmovzxwq"):
                src_lo = f"(uint64_t)janus_x64_mem_r32(c->bus, {ea})"
            else:
                src_lo = f"(uint64_t)janus_x64_mem_r16(c->bus, {ea})"
        if mn == "pmovzxbw":
            lines.append(
                f"    {{ uint64_t _s = {src_lo}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                f"_rlo |= ((_s >> (_i * 8u)) & 0xFFull) << (_i * 16u); "
                f"_rhi |= ((_s >> ((_i + 4u) * 8u)) & 0xFFull) << (_i * 16u); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        elif mn == "pmovzxbd":
            lines.append(
                f"    {{ uint64_t _s = {src_lo}; "
                f"janus_x64_xmm_lo[{d}] = (_s & 0xFFull) | (((_s >> 8u) & 0xFFull) << 32u); "
                f"janus_x64_xmm_hi[{d}] = ((_s >> 16u) & 0xFFull) | (((_s >> 24u) & 0xFFull) << 32u); }}"
            )
        elif mn == "pmovzxbq":
            lines.append(
                f"    {{ uint64_t _s = {src_lo}; janus_x64_xmm_lo[{d}] = _s & 0xFFull; janus_x64_xmm_hi[{d}] = (_s >> 8u) & 0xFFull; }}"
            )
        elif mn == "pmovzxwd":
            lines.append(
                f"    {{ uint64_t _s = {src_lo}; "
                f"janus_x64_xmm_lo[{d}] = (_s & 0xFFFFull) | (((_s >> 16u) & 0xFFFFull) << 32u); "
                f"janus_x64_xmm_hi[{d}] = ((_s >> 32u) & 0xFFFFull) | (((_s >> 48u) & 0xFFFFull) << 32u); }}"
            )
        elif mn == "pmovzxwq":
            lines.append(
                f"    {{ uint64_t _s = {src_lo}; janus_x64_xmm_lo[{d}] = _s & 0xFFFFull; janus_x64_xmm_hi[{d}] = (_s >> 16u) & 0xFFFFull; }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _s = {src_lo}; janus_x64_xmm_lo[{d}] = _s & 0xFFFFFFFFull; janus_x64_xmm_hi[{d}] = (_s >> 32u) & 0xFFFFFFFFull; }}"
            )
        return lines, False

    if mn in ("pcmpeqb", "pcmpeqw", "pcmpeqd", "pcmpeqq", "pcmpgtb", "pcmpgtw", "pcmpgtd", "pcmpgtq") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "pcmpeqq":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] == _slo) ? 0xFFFFFFFFFFFFFFFFull : 0ull; "
                f"janus_x64_xmm_hi[{d}] = (janus_x64_xmm_hi[{d}] == _shi) ? 0xFFFFFFFFFFFFFFFFull : 0ull; }}"
            )
        elif mn == "pcmpgtq":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = ((int64_t)janus_x64_xmm_lo[{d}] > (int64_t)_slo) ? 0xFFFFFFFFFFFFFFFFull : 0ull; "
                f"janus_x64_xmm_hi[{d}] = ((int64_t)janus_x64_xmm_hi[{d}] > (int64_t)_shi) ? 0xFFFFFFFFFFFFFFFFull : 0ull; }}"
            )
        elif mn in ("pcmpeqd", "pcmpgtd"):
            op_s = "==" if mn == "pcmpeqd" else ">"
            ct_s = "uint32_t" if mn == "pcmpeqd" else "int32_t"
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"uint32_t _b = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, (({ct_s})x64_xmm_r32({d}u, _l) {op_s} ({ct_s})_b) ? 0xFFFFFFFFu : 0u); }} }}"
            )
        elif mn in ("pcmpeqw", "pcmpgtw"):
            op_s = "==" if mn == "pcmpeqw" else ">"
            ct_s = "uint16_t" if mn == "pcmpeqw" else "int16_t"
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                f"if (({ct_s})((_dlo >> (_i * 16u)) & 0xFFFFull) {op_s} ({ct_s})((_slo >> (_i * 16u)) & 0xFFFFull)) _rlo |= 0xFFFFull << (_i * 16u); "
                f"if (({ct_s})((_dhi >> (_i * 16u)) & 0xFFFFull) {op_s} ({ct_s})((_shi >> (_i * 16u)) & 0xFFFFull)) _rhi |= 0xFFFFull << (_i * 16u); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        else:
            op_s = "==" if mn == "pcmpeqb" else ">"
            ct_s = "uint8_t" if mn == "pcmpeqb" else "int8_t"
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
                f"if (({ct_s})((_dlo >> (_i * 8u)) & 0xFFull) {op_s} ({ct_s})((_slo >> (_i * 8u)) & 0xFFull)) _rlo |= 0xFFull << (_i * 8u); "
                f"if (({ct_s})((_dhi >> (_i * 8u)) & 0xFFull) {op_s} ({ct_s})((_shi >> (_i * 8u)) & 0xFFull)) _rhi |= 0xFFull << (_i * 8u); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        return lines, False

    if mn in ("packuswb", "packsswb", "packssdw", "packusdw") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "packuswb":
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                f"int16_t _w0 = (int16_t)(uint16_t)(_dlo >> (_i * 16u)), _w1 = (int16_t)(uint16_t)(_dhi >> (_i * 16u)); "
                f"int16_t _w2 = (int16_t)(uint16_t)(_slo >> (_i * 16u)), _w3 = (int16_t)(uint16_t)(_shi >> (_i * 16u)); "
                f"uint8_t _b0 = (_w0 < 0) ? 0u : ((_w0 > 255) ? 255u : (uint8_t)_w0); "
                f"uint8_t _b1 = (_w1 < 0) ? 0u : ((_w1 > 255) ? 255u : (uint8_t)_w1); "
                f"uint8_t _b2 = (_w2 < 0) ? 0u : ((_w2 > 255) ? 255u : (uint8_t)_w2); "
                f"uint8_t _b3 = (_w3 < 0) ? 0u : ((_w3 > 255) ? 255u : (uint8_t)_w3); "
                f"_rlo |= (((uint64_t)_b0) << (_i * 8u)) | (((uint64_t)_b1) << ((_i + 4u) * 8u)); "
                f"_rhi |= (((uint64_t)_b2) << (_i * 8u)) | (((uint64_t)_b3) << ((_i + 4u) * 8u)); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        elif mn == "packsswb":
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                f"int16_t _w0 = (int16_t)(uint16_t)(_dlo >> (_i * 16u)), _w1 = (int16_t)(uint16_t)(_dhi >> (_i * 16u)); "
                f"int16_t _w2 = (int16_t)(uint16_t)(_slo >> (_i * 16u)), _w3 = (int16_t)(uint16_t)(_shi >> (_i * 16u)); "
                f"uint8_t _b0 = (uint8_t)(int8_t)((_w0 < -128) ? -128 : ((_w0 > 127) ? 127 : _w0)); "
                f"uint8_t _b1 = (uint8_t)(int8_t)((_w1 < -128) ? -128 : ((_w1 > 127) ? 127 : _w1)); "
                f"uint8_t _b2 = (uint8_t)(int8_t)((_w2 < -128) ? -128 : ((_w2 > 127) ? 127 : _w2)); "
                f"uint8_t _b3 = (uint8_t)(int8_t)((_w3 < -128) ? -128 : ((_w3 > 127) ? 127 : _w3)); "
                f"_rlo |= (((uint64_t)_b0) << (_i * 8u)) | (((uint64_t)_b1) << ((_i + 4u) * 8u)); "
                f"_rhi |= (((uint64_t)_b2) << (_i * 8u)) | (((uint64_t)_b3) << ((_i + 4u) * 8u)); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        elif mn == "packssdw":
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"int32_t _a[4] = {{ (int32_t)(uint32_t)_dlo, (int32_t)(uint32_t)(_dlo >> 32), (int32_t)(uint32_t)_dhi, (int32_t)(uint32_t)(_dhi >> 32) }}; "
                f"int32_t _b[4] = {{ (int32_t)(uint32_t)_slo, (int32_t)(uint32_t)(_slo >> 32), (int32_t)(uint32_t)_shi, (int32_t)(uint32_t)(_shi >> 32) }}; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                f"uint16_t _v0 = (uint16_t)(int16_t)((_a[_i] < -32768) ? -32768 : ((_a[_i] > 32767) ? 32767 : _a[_i])); "
                f"uint16_t _v1 = (uint16_t)(int16_t)((_b[_i] < -32768) ? -32768 : ((_b[_i] > 32767) ? 32767 : _b[_i])); "
                f"_rlo |= ((uint64_t)_v0) << (_i * 16u); _rhi |= ((uint64_t)_v1) << (_i * 16u); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
                f"int32_t _a[4] = {{ (int32_t)(uint32_t)_dlo, (int32_t)(uint32_t)(_dlo >> 32), (int32_t)(uint32_t)_dhi, (int32_t)(uint32_t)(_dhi >> 32) }}; "
                f"int32_t _b[4] = {{ (int32_t)(uint32_t)_slo, (int32_t)(uint32_t)(_slo >> 32), (int32_t)(uint32_t)_shi, (int32_t)(uint32_t)(_shi >> 32) }}; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ "
                f"uint16_t _v0 = (_a[_i] < 0) ? 0u : ((_a[_i] > 65535) ? 65535u : (uint16_t)_a[_i]); "
                f"uint16_t _v1 = (_b[_i] < 0) ? 0u : ((_b[_i] > 65535) ? 65535u : (uint16_t)_b[_i]); "
                f"_rlo |= ((uint64_t)_v0) << (_i * 16u); _rhi |= ((uint64_t)_v1) << (_i * 16u); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        return lines, False

    if mn == "pblendvb" and len(ops) in (2, 3):
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        m_idx = _xmm_idx(ops[2]) if len(ops) == 3 else 0
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}; "
            f"uint64_t _mlo = janus_x64_xmm_lo[{m_idx}], _mhi = janus_x64_xmm_hi[{m_idx}], _rlo = 0ull, _rhi = 0ull; "
            f"for (unsigned _i = 0u; _i < 8u; ++_i) {{ "
            f"uint64_t _b0 = ((_mlo >> (_i * 8u)) & 0x80ull) ? ((_slo >> (_i * 8u)) & 0xFFull) : ((_dlo >> (_i * 8u)) & 0xFFull); "
            f"uint64_t _b1 = ((_mhi >> (_i * 8u)) & 0x80ull) ? ((_shi >> (_i * 8u)) & 0xFFull) : ((_dhi >> (_i * 8u)) & 0xFFull); "
            f"_rlo |= _b0 << (_i * 8u); _rhi |= _b1 << (_i * 8u); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn == "ptest" and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        lines.append(
            f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
            f"uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}]; "
            f"uint32_t _fl = (((_dlo & _slo) == 0ull && (_dhi & _shi) == 0ull) ? X86_ZF : 0u) "
            f"| ((((~_dlo) & _slo) == 0ull && ((~_dhi) & _shi) == 0ull) ? X86_CF : 0u); "
            f"c->rflags = (c->rflags & ~(uint64_t)X86_ARITH_MASK) | _fl; }}"
        )
        return lines, False

    if mn in ("pshuflw", "pshufhw") and len(ops) == 3:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        imm = ops[2].imm & 0xFF
        if mn == "pshuflw":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ unsigned _sel = ({imm}u >> (_i * 2u)) & 3u; "
                f"_rlo |= ((_slo >> (_sel * 16u)) & 0xFFFFull) << (_i * 16u); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _shi; }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _rhi = 0ull; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ unsigned _sel = ({imm}u >> (_i * 2u)) & 3u; "
                f"_rhi |= ((_shi >> (_sel * 16u)) & 0xFFFFull) << (_i * 16u); }} "
                f"janus_x64_xmm_lo[{d}] = _slo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        return lines, False

    if mn in ("psubusb", "psubusw", "paddusb", "paddusw") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        eb = 8 if mn.endswith("b") else 16
        em = 0xFF if eb == 8 else 0xFFFF
        n = 64 // eb
        is_sub = mn.startswith("psub")
        op_body = "(_a > _b) ? (_a - _b) : 0u" if is_sub else f"((_a + _b) > {em}u) ? {em}u : (_a + _b)"
        lines.append(
            f"    {{ uint64_t _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _slo = {lo_e}, _shi = {hi_e}, _rlo = 0ull, _rhi = 0ull; "
            f"for (unsigned _i = 0u; _i < {n}u; ++_i) {{ "
            f"uint32_t _a = (uint32_t)((_dlo >> (_i * {eb}u)) & 0x{em:x}u), _b = (uint32_t)((_slo >> (_i * {eb}u)) & 0x{em:x}u); "
            f"_rlo |= ((uint64_t)({op_body})) << (_i * {eb}u); "
            f"_a = (uint32_t)((_dhi >> (_i * {eb}u)) & 0x{em:x}u); _b = (uint32_t)((_shi >> (_i * {eb}u)) & 0x{em:x}u); "
            f"_rhi |= ((uint64_t)({op_body})) << (_i * {eb}u); }} "
            f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
        )
        return lines, False

    if mn in ("sha256rnds2", "sha256msg1", "sha256msg2") and len(ops) in (2, 3):
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "sha256rnds2":
            wk_idx = _xmm_idx(ops[2]) if len(ops) == 3 else 0
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _wlo = janus_x64_xmm_lo[{wk_idx}]; "
                f"uint32_t _A = (uint32_t)(_shi >> 32), _B = (uint32_t)_shi, _E = (uint32_t)(_slo >> 32), _F = (uint32_t)_slo; "
                f"uint32_t _C = x64_xmm_r32({d}u, 3u), _D = x64_xmm_r32({d}u, 2u), _G = x64_xmm_r32({d}u, 1u), _H = x64_xmm_r32({d}u, 0u); "
                f"for (int _r = 0; _r < 2; ++_r) {{ uint32_t _wk = (uint32_t)(_wlo >> (_r * 32)); "
                f"uint32_t _ch = (_E & _F) ^ ((~_E) & _G), _maj = (_A & _B) ^ (_A & _C) ^ (_B & _C); "
                f"uint32_t _s0 = ((_A >> 2) | (_A << 30)) ^ ((_A >> 13) | (_A << 19)) ^ ((_A >> 22) | (_A << 10)); "
                f"uint32_t _s1 = ((_E >> 6) | (_E << 26)) ^ ((_E >> 11) | (_E << 21)) ^ ((_E >> 25) | (_E << 7)); "
                f"uint32_t _t1 = _H + _s1 + _ch + _wk, _t2 = _s0 + _maj; "
                f"_H = _G; _G = _F; _F = _E; _E = _D + _t1; _D = _C; _C = _B; _B = _A; _A = _t1 + _t2; }} "
                f"janus_x64_xmm_hi[{d}] = ((uint64_t)_A << 32) | (uint64_t)_B; "
                f"janus_x64_xmm_lo[{d}] = ((uint64_t)_E << 32) | (uint64_t)_F; }}"
            )
        elif mn == "sha256msg1":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}; uint32_t _w[5] = {{ x64_xmm_r32({d}u, 0u), x64_xmm_r32({d}u, 1u), x64_xmm_r32({d}u, 2u), x64_xmm_r32({d}u, 3u), (uint32_t)_slo }}; "
                f"for (unsigned _i = 0u; _i < 4u; ++_i) {{ uint32_t _x = _w[_i + 1u]; "
                f"uint32_t _s0 = ((_x >> 7) | (_x << 25)) ^ ((_x >> 18) | (_x << 14)) ^ (_x >> 3); "
                f"x64_xmm_w32({d}u, _i, _w[_i] + _s0); }} }}"
            )
        else:  # sha256msg2
            lines.append(
                f"    {{ uint64_t _shi = {hi_e}; uint32_t _w14 = (uint32_t)_shi, _w15 = (uint32_t)(_shi >> 32); "
                f"uint32_t _s0 = ((_w14 >> 17) | (_w14 << 15)) ^ ((_w14 >> 19) | (_w14 << 13)) ^ (_w14 >> 10); "
                f"uint32_t _w16 = x64_xmm_r32({d}u, 0u) + _s0; "
                f"uint32_t _s1 = ((_w15 >> 17) | (_w15 << 15)) ^ ((_w15 >> 19) | (_w15 << 13)) ^ (_w15 >> 10); "
                f"uint32_t _w17 = x64_xmm_r32({d}u, 1u) + _s1; "
                f"uint32_t _s2 = ((_w16 >> 17) | (_w16 << 15)) ^ ((_w16 >> 19) | (_w16 << 13)) ^ (_w16 >> 10); "
                f"uint32_t _w18 = x64_xmm_r32({d}u, 2u) + _s2; "
                f"uint32_t _s3 = ((_w17 >> 17) | (_w17 << 15)) ^ ((_w17 >> 19) | (_w17 << 13)) ^ (_w17 >> 10); "
                f"uint32_t _w19 = x64_xmm_r32({d}u, 3u) + _s3; "
                f"janus_x64_xmm_lo[{d}] = ((uint64_t)_w17 << 32) | (uint64_t)_w16; "
                f"janus_x64_xmm_hi[{d}] = ((uint64_t)_w19 << 32) | (uint64_t)_w18; }}"
            )
        return lines, False

    if mn in ("paddb", "psubb", "paddw", "psubw", "paddd", "psubd", "paddq", "psubq", "pmulld") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn in ("paddb", "psubb"):
            sym = "+" if mn == "paddb" else "-"
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _l = 0u; _l < 8u; ++_l) {{ "
                f"uint8_t _a0 = (uint8_t)(_dlo >> (_l * 8u)), _b0 = (uint8_t)(_slo >> (_l * 8u)); "
                f"uint8_t _a1 = (uint8_t)(_dhi >> (_l * 8u)), _b1 = (uint8_t)(_shi >> (_l * 8u)); "
                f"_rlo |= ((uint64_t)(uint8_t)(_a0 {sym} _b0)) << (_l * 8u); "
                f"_rhi |= ((uint64_t)(uint8_t)(_a1 {sym} _b1)) << (_l * 8u); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        elif mn in ("paddw", "psubw"):
            sym = "+" if mn == "paddw" else "-"
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}, _dlo = janus_x64_xmm_lo[{d}], _dhi = janus_x64_xmm_hi[{d}], _rlo = 0ull, _rhi = 0ull; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"uint16_t _a0 = (uint16_t)(_dlo >> (_l * 16u)), _b0 = (uint16_t)(_slo >> (_l * 16u)); "
                f"uint16_t _a1 = (uint16_t)(_dhi >> (_l * 16u)), _b1 = (uint16_t)(_shi >> (_l * 16u)); "
                f"_rlo |= ((uint64_t)(uint16_t)(_a0 {sym} _b0)) << (_l * 16u); "
                f"_rhi |= ((uint64_t)(uint16_t)(_a1 {sym} _b1)) << (_l * 16u); }} "
                f"janus_x64_xmm_lo[{d}] = _rlo; janus_x64_xmm_hi[{d}] = _rhi; }}"
            )
        elif mn in ("paddq", "psubq"):
            sym = "+" if mn == "paddq" else "-"
            lines.append(f"    {{ uint64_t _lo = {lo_e}, _hi = {hi_e}; janus_x64_xmm_lo[{d}] = (uint64_t)(janus_x64_xmm_lo[{d}] {sym} _lo); janus_x64_xmm_hi[{d}] = (uint64_t)(janus_x64_xmm_hi[{d}] {sym} _hi); }}")
        else:
            sym = {"paddd": "+", "psubd": "-", "pmulld": "*"}[mn]
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"uint32_t _bu = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, (uint32_t)(x64_xmm_r32({d}u, _l) {sym} _bu)); }} }}"
            )
        return lines, False

    if mn in ("cvtdq2ps", "cvttps2dq", "cvtps2dq", "cvtps2pd", "cvtpd2ps", "cvtdq2pd", "cvttpd2dq", "cvtpd2dq") and len(ops) == 2:
        d = _xmm_idx(ops[0])
        lo_e, hi_e = _read_xmm128(ops[1])
        if mn == "cvtdq2ps":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"int32_t _iv = (int32_t)(uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, x64_f32_u32((float)_iv)); }} }}"
            )
        elif mn in ("cvttps2dq", "cvtps2dq"):
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"uint32_t _fu = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"x64_xmm_w32({d}u, _l, (uint32_t)(int32_t)x64_u32_f32(_fu)); }} }}"
            )
        elif mn == "cvtdq2pd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}; "
                f"janus_x64_xmm_lo[{d}] = x64_f64_u64((double)(int32_t)(uint32_t)_slo); "
                f"janus_x64_xmm_hi[{d}] = x64_f64_u64((double)(int32_t)(uint32_t)(_slo >> 32)); }}"
            )
        elif mn in ("cvttpd2dq", "cvtpd2dq"):
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)(uint32_t)(int32_t)x64_u64_f64(_slo) | ((uint64_t)(uint32_t)(int32_t)x64_u64_f64(_shi) << 32); "
                f"janus_x64_xmm_hi[{d}] = 0ull; }}"
            )
        elif mn == "cvtps2pd":
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}; "
                f"janus_x64_xmm_lo[{d}] = x64_f64_u64((double)x64_u32_f32((uint32_t)_slo)); "
                f"janus_x64_xmm_hi[{d}] = x64_f64_u64((double)x64_u32_f32((uint32_t)(_slo >> 32))); }}"
            )
        else:
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"janus_x64_xmm_lo[{d}] = (uint64_t)x64_f32_u32((float)x64_u64_f64(_slo)) | ((uint64_t)x64_f32_u32((float)x64_u64_f64(_shi)) << 32); "
                f"janus_x64_xmm_hi[{d}] = 0ull; }}"
            )
        return lines, False

    _CMP_CC_ALIAS = {
        "eq": 0, "lt": 1, "le": 2, "unord": 3, "neq": 4, "nlt": 5, "nle": 6, "ord": 7,
    }
    _cmp_base, _cmp_imm = None, None
    if mn in ("cmpps", "cmppd", "cmpss", "cmpsd") and len(ops) == 3:
        _cmp_base, _cmp_imm = mn, ops[2].imm & 7
    elif mn.startswith("cmp") and len(ops) == 2 and mn[-2:] in ("ps", "pd", "ss", "sd") and mn[3:-2] in _CMP_CC_ALIAS:
        _cmp_base, _cmp_imm = "cmp" + mn[-2:], _CMP_CC_ALIAS[mn[3:-2]]
    if _cmp_base is not None:
        d = _xmm_idx(ops[0])
        imm = _cmp_imm
        cmp_ops = {
            0: "(_a == _b)", 1: "(_a < _b)", 2: "(_a <= _b)", 3: "(_a != _a || _b != _b)",
            4: "(_a != _b)", 5: "!(_a < _b)", 6: "!(_a <= _b)", 7: "(_a == _a && _b == _b)",
        }[imm]
        if _cmp_base == "cmpss":
            sb = _read_sse32(ops[1])
            lines.append(
                f"    {{ float _a = x64_u32_f32((uint32_t)janus_x64_xmm_lo[{d}]), _b = x64_u32_f32({sb}); "
                f"uint32_t _m = ({cmp_ops}) ? 0xFFFFFFFFu : 0u; "
                f"janus_x64_xmm_lo[{d}] = (janus_x64_xmm_lo[{d}] & 0xFFFFFFFF00000000ull) | (uint64_t)_m; }}"
            )
        elif _cmp_base == "cmpsd":
            sb = _read_sse64(ops[1])
            lines.append(
                f"    {{ double _a = x64_u64_f64(janus_x64_xmm_lo[{d}]), _b = x64_u64_f64({sb}); "
                f"janus_x64_xmm_lo[{d}] = ({cmp_ops}) ? 0xFFFFFFFFFFFFFFFFull : 0ull; }}"
            )
        elif _cmp_base == "cmpps":
            lo_e, hi_e = _read_xmm128(ops[1])
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"for (unsigned _l = 0u; _l < 4u; ++_l) {{ "
                f"uint32_t _bu = (uint32_t)(((_l < 2u) ? _slo : _shi) >> ((_l & 1u) * 32u)); "
                f"float _a = x64_u32_f32(x64_xmm_r32({d}u, _l)), _b = x64_u32_f32(_bu); "
                f"x64_xmm_w32({d}u, _l, ({cmp_ops}) ? 0xFFFFFFFFu : 0u); }} }}"
            )
        else:
            lo_e, hi_e = _read_xmm128(ops[1])
            lines.append(
                f"    {{ uint64_t _slo = {lo_e}, _shi = {hi_e}; "
                f"double _a = x64_u64_f64(janus_x64_xmm_lo[{d}]), _b = x64_u64_f64(_slo); janus_x64_xmm_lo[{d}] = ({cmp_ops}) ? 0xFFFFFFFFFFFFFFFFull : 0ull; "
                f"_a = x64_u64_f64(janus_x64_xmm_hi[{d}]); _b = x64_u64_f64(_shi); janus_x64_xmm_hi[{d}] = ({cmp_ops}) ? 0xFFFFFFFFFFFFFFFFull : 0ull; }}"
            )
        return lines, False

    # x87 FPU stack instructions (for musl/libm long-double & float helpers on x86-64)
    def _st_idx(op) -> int:
        for i in range(8):
            if op.type == X.X86_OP_REG and op.reg == getattr(X, f"X86_REG_ST{i}", -1):
                return i
        return 0

    if mn == "fldz":
        lines.append("    x64_fpu_push(0.0);")
        return lines, False
    if mn == "fld1":
        lines.append("    x64_fpu_push(1.0);")
        return lines, False
    if mn == "fchs":
        lines.append("    x64_fpu_set(0u, -x64_fpu_get(0u));")
        return lines, False
    if mn == "fabs":
        lines.append("    { double _v = x64_fpu_get(0u); x64_fpu_set(0u, _v < 0.0 ? -_v : _v); }")
        return lines, False
    if mn == "fxch":
        idx = _st_idx(ops[0]) if len(ops) == 1 else 1
        lines.append(f"    {{ double _t = x64_fpu_get(0u); x64_fpu_set(0u, x64_fpu_get({idx}u)); x64_fpu_set({idx}u, _t); }}")
        return lines, False
    if mn in ("fnstcw", "fstcw") and len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
        lines.append(f"    janus_x64_mem_w16(c->bus, {_ea_expr64(ins, ops[0])}, (c->fp_cw_set ? janus_x64_fcw : 0x037Fu));")
        return lines, False
    if mn in ("fnstenv", "fstenv") and len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
        ea = _ea_expr64(ins, ops[0])
        lines.append(
            f"    {{ uint64_t _ea = {ea}; for (uint64_t _i = 0u; _i < 28u; _i += 4u) janus_x64_mem_w32(c->bus, _ea + _i, 0u); "
            f"janus_x64_mem_w16(c->bus, _ea, (c->fp_cw_set ? janus_x64_fcw : 0x037Fu)); janus_x64_mem_w16(c->bus, _ea + 8u, 0xFFFFu); }}"
        )
        return lines, False
    if mn == "fldcw" and len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
        lines.append(f"    c->fp_cw_set = 1; janus_x64_fcw = janus_x64_mem_r16(c->bus, {_ea_expr64(ins, ops[0])});")
        return lines, False
    if mn == "fld" and len(ops) == 1:
        if ops[0].type == X.X86_OP_REG:
            lines.append(f"    x64_fpu_push(x64_fpu_get({_st_idx(ops[0])}u));")
        elif ops[0].size == 4:
            lines.append(f"    x64_fpu_push((double)x64_u32_f32(janus_x64_mem_r32(c->bus, {_ea_expr64(ins, ops[0])})));")
        elif ops[0].size == 8:
            lines.append(f"    x64_fpu_push(x64_u64_f64(janus_x64_mem_r64(c->bus, {_ea_expr64(ins, ops[0])})));")
        else:
            lines.append(f"    x64_fpu_push(x64_mem_r80_f64(c->bus, {_ea_expr64(ins, ops[0])}));")
        return lines, False
    if mn in ("fst", "fstp") and len(ops) == 1:
        pop_tail = " (void)x64_fpu_pop();" if mn == "fstp" else ""
        if ops[0].type == X.X86_OP_REG:
            lines.append(f"    x64_fpu_set({_st_idx(ops[0])}u, x64_fpu_get(0u));{pop_tail}")
        elif ops[0].size == 4:
            lines.append(f"    janus_x64_mem_w32(c->bus, {_ea_expr64(ins, ops[0])}, x64_f32_u32((float)x64_fpu_get(0u)));{pop_tail}")
        elif ops[0].size == 8:
            lines.append(f"    janus_x64_mem_w64(c->bus, {_ea_expr64(ins, ops[0])}, x64_f64_u64(x64_fpu_get(0u)));{pop_tail}")
        else:
            lines.append(f"    x64_mem_w80_f64(c->bus, {_ea_expr64(ins, ops[0])}, x64_fpu_get(0u));{pop_tail}")
        return lines, False
    if mn in ("fadd", "faddp", "fsub", "fsubp", "fsubr", "fsubrp", "fmul", "fmulp", "fdiv", "fdivp", "fdivr", "fdivrp"):
        is_pop = mn.endswith("p")
        base_op = mn[:-1] if is_pop else mn
        sym = {"fadd": "+", "fsub": "-", "fsubr": "-", "fmul": "*", "fdiv": "/", "fdivr": "/"}[base_op]
        rev = base_op.endswith("r")
        if len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
            ea = _ea_expr64(ins, ops[0])
            rd_e = f"(double)x64_u32_f32(janus_x64_mem_r32(c->bus, {ea}))" if ops[0].size == 4 else f"x64_u64_f64(janus_x64_mem_r64(c->bus, {ea}))"
            expr = f"(_b {sym} _a)" if rev else f"(_a {sym} _b)"
            lines.append(f"    {{ double _a = x64_fpu_get(0u), _b = {rd_e}; x64_fpu_set(0u, {expr}); }}")
        elif len(ops) == 2:
            d_i, s_i = _st_idx(ops[0]), _st_idx(ops[1])
            expr = f"(_b {sym} _a)" if rev else f"(_a {sym} _b)"
            pop_s = " (void)x64_fpu_pop();" if is_pop else ""
            lines.append(f"    {{ double _a = x64_fpu_get({d_i}u), _b = x64_fpu_get({s_i}u); x64_fpu_set({d_i}u, {expr});{pop_s} }}")
        else:
            s_i = _st_idx(ops[0]) if len(ops) == 1 else 1
            d_i = s_i if is_pop else 0
            expr = f"(_b {sym} _a)" if rev else f"(_a {sym} _b)"
            pop_s = " (void)x64_fpu_pop();" if is_pop else ""
            lines.append(f"    {{ double _a = x64_fpu_get(0u), _b = x64_fpu_get({s_i}u); x64_fpu_set({d_i}u, {expr});{pop_s} }}")
        return lines, False
    if mn in ("fucomi", "fucompi", "fcomi", "fcompi"):
        idx = _st_idx(ops[-1]) if len(ops) >= 1 else 1
        pop_s = " (void)x64_fpu_pop();" if "p" in mn else ""
        lines.append(f"    x64_ucomi_flags(c, x64_fpu_get(0u), x64_fpu_get({idx}u));{pop_s}")
        return lines, False
    if mn == "fild" and len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
        ea = _ea_expr64(ins, ops[0])
        if ops[0].size == 2:
            lines.append(f"    x64_fpu_push((double)(int16_t)janus_x64_mem_r16(c->bus, {ea}));")
        elif ops[0].size == 4:
            lines.append(f"    x64_fpu_push((double)(int32_t)janus_x64_mem_r32(c->bus, {ea}));")
        else:
            lines.append(f"    x64_fpu_push((double)(int64_t)janus_x64_mem_r64(c->bus, {ea}));")
        return lines, False
    if mn in ("fist", "fistp", "fisttp") and len(ops) == 1 and ops[0].type == X.X86_OP_MEM:
        ea = _ea_expr64(ins, ops[0])
        pop_tail = " (void)x64_fpu_pop();" if mn != "fist" else ""
        if ops[0].size == 2:
            lines.append(f"    janus_x64_mem_w16(c->bus, {ea}, (uint16_t)(int16_t)x64_fpu_get(0u));{pop_tail}")
        elif ops[0].size == 4:
            lines.append(f"    janus_x64_mem_w32(c->bus, {ea}, (uint32_t)(int32_t)x64_fpu_get(0u));{pop_tail}")
        else:
            lines.append(f"    janus_x64_mem_w64(c->bus, {ea}, (uint64_t)(int64_t)x64_fpu_get(0u));{pop_tail}")
        return lines, False

    if mn == "fninit" or mn == "finit":
        lines.append("    janus_x64_ftop = 0u; c->fp_cw_set = 1; janus_x64_fcw = 0x037Fu;")
        return lines, False
    if mn in ("loop", "loope", "loopz", "loopne", "loopnz") and len(ops) == 1 and ops[0].type == X.X86_OP_IMM:
        tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
        fall = ins.address + ins.size
        if mn == "loop":
            cond = "(c->r[1] != 0ull)"
        elif mn in ("loope", "loopz"):
            cond = "(c->r[1] != 0ull && (c->rflags & X86_ZF))"
        else:
            cond = "(c->r[1] != 0ull && !(c->rflags & X86_ZF))"
        lines.append("    c->r[1] -= 1ull;")
        lines.append(f"    if ({cond}) {{ {_jump_to64(tgt, leaders, dispatch_fn)} }}")
        lines.append(f"    {_jump_to64(fall, leaders, dispatch_fn)}")
        return lines, True

    if mn == "leave":
        lines.append("    c->r[X64_RSP] = c->r[X64_RBP]; c->r[X64_RBP] = x64_pop64(c);")
        return lines, False

    # Pass 60 AVX2 + FMA3 + F16C (FP16) clean-room VEX instruction handlers
    _YMM_MAP = {getattr(X, f"X86_REG_YMM{i}"): i for i in range(16) if hasattr(X, f"X86_REG_YMM{i}")}

    def _vinfo(op):
        if op.type == X.X86_OP_REG:
            if op.reg in _YMM_MAP:
                return _YMM_MAP[op.reg], True
            return _xmm_idx(op), False
        return 0, (op.size == 32)

    def _vread4(op, is_y):
        if op.type == X.X86_OP_REG:
            idx, _ = _vinfo(op)
            if is_y:
                return (f"janus_x64_xmm_lo[{idx}]", f"janus_x64_xmm_hi[{idx}]", f"janus_x64_ymm_hi_lo[{idx}]", f"janus_x64_ymm_hi_hi[{idx}]")
            return (f"janus_x64_xmm_lo[{idx}]", f"janus_x64_xmm_hi[{idx}]", "0ull", "0ull")
        ea = _ea_expr64(ins, op)
        if is_y:
            return (
                f"janus_x64_mem_r64(c->bus, {ea})",
                f"janus_x64_mem_r64(c->bus, ({ea}) + 8ull)",
                f"janus_x64_mem_r64(c->bus, ({ea}) + 16ull)",
                f"janus_x64_mem_r64(c->bus, ({ea}) + 24ull)",
            )
        return (f"janus_x64_mem_r64(c->bus, {ea})", f"janus_x64_mem_r64(c->bus, ({ea}) + 8ull)", "0ull", "0ull")

    if mn == "vzeroupper":
        lines.append("    for (unsigned _i = 0u; _i < 16u; ++_i) { janus_x64_ymm_hi_lo[_i] = 0ull; janus_x64_ymm_hi_hi[_i] = 0ull; }")
        return lines, False

    if mn in ("vmovd", "vmovq") and len(ops) == 2:
        is_q = mn == "vmovq"
        if ops[0].type == X.X86_OP_REG and ops[0].reg in XMM_REG_MAP:
            d = XMM_REG_MAP[ops[0].reg]
            if ops[1].type == X.X86_OP_REG and ops[1].reg in XMM_REG_MAP:
                s = XMM_REG_MAP[ops[1].reg]
                val_e = f"janus_x64_xmm_lo[{s}]" if is_q else f"(janus_x64_xmm_lo[{s}] & 0xFFFFFFFFull)"
            else:
                val_e, _ = _op_read64(ins, ops[1], force_bits=64 if is_q else 32)
            lines.append(f"    janus_x64_xmm_lo[{d}] = (uint64_t)({val_e}); janus_x64_xmm_hi[{d}] = 0ull; janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull;")
        else:
            s = _xmm_idx(ops[1])
            val_e = f"janus_x64_xmm_lo[{s}]" if is_q else f"(uint32_t)janus_x64_xmm_lo[{s}]"
            lines.append("    " + _op_write64(ins, ops[0], val_e, force_bits=64 if is_q else 32))
        return lines, False

    if mn in ("vmovaps", "vmovups", "vmovapd", "vmovupd", "vmovdqa", "vmovdqu") and len(ops) == 2:
        if ops[0].type == X.X86_OP_REG:
            d, is_y = _vinfo(ops[0])
            w0, w1, w2, w3 = _vread4(ops[1], is_y)
            lines.append(
                f"    {{ uint64_t _w0={w0}, _w1={w1}, _w2={w2}, _w3={w3}; "
                f"janus_x64_xmm_lo[{d}]=_w0; janus_x64_xmm_hi[{d}]=_w1; janus_x64_ymm_hi_lo[{d}]=_w2; janus_x64_ymm_hi_hi[{d}]=_w3; }}"
            )
        else:
            s, is_y = _vinfo(ops[1])
            ea = _ea_expr64(ins, ops[0])
            if is_y:
                lines.append(
                    f"    {{ uint64_t _ea={ea}; janus_x64_mem_w64(c->bus,_ea,janus_x64_xmm_lo[{s}]); "
                    f"janus_x64_mem_w64(c->bus,_ea+8ull,janus_x64_xmm_hi[{s}]); "
                    f"janus_x64_mem_w64(c->bus,_ea+16ull,janus_x64_ymm_hi_lo[{s}]); "
                    f"janus_x64_mem_w64(c->bus,_ea+24ull,janus_x64_ymm_hi_hi[{s}]); }}"
                )
            else:
                lines.append(
                    f"    {{ uint64_t _ea={ea}; janus_x64_mem_w64(c->bus,_ea,janus_x64_xmm_lo[{s}]); "
                    f"janus_x64_mem_w64(c->bus,_ea+8ull,janus_x64_xmm_hi[{s}]); }}"
                )
        return lines, False

    if mn in ("vbroadcastss", "vbroadcastsd", "vpbroadcastb", "vpbroadcastw", "vpbroadcastd", "vpbroadcastq") and len(ops) == 2:
        d, is_y = _vinfo(ops[0])
        is_64 = mn in ("vbroadcastsd", "vpbroadcastq")
        if ops[1].type == X.X86_OP_REG:
            s = _xmm_idx(ops[1])
            if mn == "vpbroadcastb":
                src_e = f"(uint8_t)janus_x64_xmm_lo[{s}]"
            elif mn == "vpbroadcastw":
                src_e = f"(uint16_t)janus_x64_xmm_lo[{s}]"
            elif is_64:
                src_e = f"janus_x64_xmm_lo[{s}]"
            else:
                src_e = f"(uint32_t)janus_x64_xmm_lo[{s}]"
        else:
            ea = _ea_expr64(ins, ops[1])
            if mn == "vpbroadcastb":
                src_e = f"janus_x64_mem_r8(c->bus, {ea})"
            elif mn == "vpbroadcastw":
                src_e = f"janus_x64_mem_r16(c->bus, {ea})"
            elif is_64:
                src_e = f"janus_x64_mem_r64(c->bus, {ea})"
            else:
                src_e = f"janus_x64_mem_r32(c->bus, {ea})"
        hi_w = f"janus_x64_ymm_hi_lo[{d}] = _w; janus_x64_ymm_hi_hi[{d}] = _w;" if is_y else f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull;"
        if mn == "vpbroadcastb":
            lines.append(f"    {{ uint64_t _v = (uint64_t)(uint8_t)({src_e}); uint64_t _w = _v * 0x0101010101010101ull; janus_x64_xmm_lo[{d}] = _w; janus_x64_xmm_hi[{d}] = _w; {hi_w} }}")
        elif mn == "vpbroadcastw":
            lines.append(f"    {{ uint64_t _v = (uint64_t)(uint16_t)({src_e}); uint64_t _w = _v | (_v << 16) | (_v << 32) | (_v << 48); janus_x64_xmm_lo[{d}] = _w; janus_x64_xmm_hi[{d}] = _w; {hi_w} }}")
        elif is_64:
            lines.append(f"    {{ uint64_t _w = {src_e}; janus_x64_xmm_lo[{d}] = _w; janus_x64_xmm_hi[{d}] = _w; {hi_w} }}")
        else:
            lines.append(f"    {{ uint64_t _v = (uint64_t)(uint32_t)({src_e}); uint64_t _w = _v | (_v << 32); janus_x64_xmm_lo[{d}] = _w; janus_x64_xmm_hi[{d}] = _w; {hi_w} }}")
        return lines, False

    if mn in ("vxorps", "vxorpd", "vpxor", "vandps", "vandpd", "vpand", "vorps", "vorpd", "vpor", "vandnps", "vandnpd", "vpandn") and len(ops) == 3:
        d, is_y = _vinfo(ops[0])
        a0, a1, a2, a3 = _vread4(ops[1], is_y)
        b0, b1, b2, b3 = _vread4(ops[2], is_y)
        op_s = "^" if mn in ("vxorps", "vxorpd", "vpxor") else ("&" if mn in ("vandps", "vandpd", "vpand") else ("|" if mn in ("vorps", "vorpd", "vpor") else "andn"))
        def _vbin(x, y):
            return f"((~({x})) & ({y}))" if op_s == "andn" else f"(({x}) {op_s} ({y}))"
        lines.append(
            f"    {{ uint64_t _r0={_vbin(a0,b0)}, _r1={_vbin(a1,b1)}, _r2={_vbin(a2,b2) if is_y else '0ull'}, _r3={_vbin(a3,b3) if is_y else '0ull'}; "
            f"janus_x64_xmm_lo[{d}]=_r0; janus_x64_xmm_hi[{d}]=_r1; janus_x64_ymm_hi_lo[{d}]=_r2; janus_x64_ymm_hi_hi[{d}]=_r3; }}"
        )
        return lines, False

    if mn in ("vpaddb", "vpsubb", "vpaddw", "vpsubw", "vpmullw", "vpaddd", "vpsubd", "vpmulld", "vpaddq", "vpsubq") and len(ops) == 3:
        d, is_y = _vinfo(ops[0])
        a0, a1, a2, a3 = _vread4(ops[1], is_y)
        b0, b1, b2, b3 = _vread4(ops[2], is_y)
        nq = 4 if is_y else 2
        if mn in ("vpaddb", "vpsubb"):
            sym = "+" if mn == "vpaddb" else "-"
            lines.append(
                f"    {{ uint64_t _aw[4]={{{a0},{a1},{a2},{a3}}}, _bw[4]={{{b0},{b1},{b2},{b3}}}; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                f"for (unsigned _q = 0u; _q < {nq}u; ++_q) {{ uint64_t _r = 0ull; "
                f"for (unsigned _k = 0u; _k < 8u; ++_k) {{ uint8_t _a = (uint8_t)(_aw[_q] >> (_k * 8u)); uint8_t _b = (uint8_t)(_bw[_q] >> (_k * 8u)); "
                f"_r |= ((uint64_t)(uint8_t)(_a {sym} _b)) << (_k * 8u); }} x64_ymm_w64({d}u, _q, _r); }} }}"
            )
        elif mn in ("vpaddw", "vpsubw", "vpmullw"):
            sym = {"vpaddw": "+", "vpsubw": "-", "vpmullw": "*"}[mn]
            lines.append(
                f"    {{ uint64_t _aw[4]={{{a0},{a1},{a2},{a3}}}, _bw[4]={{{b0},{b1},{b2},{b3}}}; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                f"for (unsigned _q = 0u; _q < {nq}u; ++_q) {{ uint64_t _r = 0ull; "
                f"for (unsigned _k = 0u; _k < 4u; ++_k) {{ uint16_t _a = (uint16_t)(_aw[_q] >> (_k * 16u)); uint16_t _b = (uint16_t)(_bw[_q] >> (_k * 16u)); "
                f"_r |= ((uint64_t)(uint16_t)(_a {sym} _b)) << (_k * 16u); }} x64_ymm_w64({d}u, _q, _r); }} }}"
            )
        elif mn in ("vpaddq", "vpsubq"):
            sym = "+" if mn == "vpaddq" else "-"
            lines.append(
                f"    {{ uint64_t _aw[4]={{{a0},{a1},{a2},{a3}}}, _bw[4]={{{b0},{b1},{b2},{b3}}}; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                f"for (unsigned _l = 0u; _l < {nq}u; ++_l) x64_ymm_w64({d}u, _l, _aw[_l] {sym} _bw[_l]); }}"
            )
        else:
            nl = 8 if is_y else 4
            sym = {"vpaddd": "+", "vpsubd": "-", "vpmulld": "*"}[mn]
            lines.append(
                f"    {{ uint64_t _aw[4]={{{a0},{a1},{a2},{a3}}}, _bw[4]={{{b0},{b1},{b2},{b3}}}; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
                f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ "
                f"uint32_t _a = (uint32_t)(_aw[_l >> 1] >> ((_l & 1u) * 32u)); "
                f"uint32_t _b = (uint32_t)(_bw[_l >> 1] >> ((_l & 1u) * 32u)); "
                f"x64_ymm_w32({d}u, _l, (uint32_t)(_a {sym} _b)); }} }}"
            )
        return lines, False

    if mn in ("vfmadd132ps", "vfmadd213ps", "vfmadd231ps", "vfmsub132ps", "vfmsub213ps", "vfmsub231ps") and len(ops) == 3:
        d, is_y = _vinfo(ops[0])
        w1 = _vread4(ops[0], is_y)
        w2 = _vread4(ops[1], is_y)
        w3 = _vread4(ops[2], is_y)
        nl = 8 if is_y else 4
        sign_c = "-" if "sub" in mn else "+"
        if "132" in mn:
            expr = f"(_v1 * _v3 {sign_c} _v2)"
        elif "213" in mn:
            expr = f"(_v2 * _v1 {sign_c} _v3)"
        else:
            expr = f"(_v2 * _v3 {sign_c} _v1)"
        lines.append(
            f"    {{ uint64_t _w1[4]={{{','.join(w1)}}}, _w2[4]={{{','.join(w2)}}}, _w3[4]={{{','.join(w3)}}}; "
            f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
            f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ "
            f"float _v1 = x64_u32_f32((uint32_t)(_w1[_l >> 1] >> ((_l & 1u) * 32u))); "
            f"float _v2 = x64_u32_f32((uint32_t)(_w2[_l >> 1] >> ((_l & 1u) * 32u))); "
            f"float _v3 = x64_u32_f32((uint32_t)(_w3[_l >> 1] >> ((_l & 1u) * 32u))); "
            f"x64_ymm_w32({d}u, _l, x64_f32_u32({expr})); }} }}"
        )
        return lines, False

    if mn == "vcvtph2ps" and len(ops) == 2:
        d, is_y = _vinfo(ops[0])
        nl = 8 if is_y else 4
        if ops[1].type == X.X86_OP_REG:
            s = _xmm_idx(ops[1])
            lo_e = f"janus_x64_xmm_lo[{s}]"
            hi_e = f"janus_x64_xmm_hi[{s}]" if is_y else "0ull"
        else:
            ea = _ea_expr64(ins, ops[1])
            lo_e = f"janus_x64_mem_r64(c->bus, {ea})"
            hi_e = f"janus_x64_mem_r64(c->bus, ({ea}) + 8ull)" if is_y else "0ull"
        lines.append(
            f"    {{ uint64_t _hlo = {lo_e}, _hhi = {hi_e}; "
            f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; "
            f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ "
            f"uint16_t _h = (uint16_t)(((_l < 4u) ? _hlo : _hhi) >> ((_l & 3u) * 16u)); "
            f"x64_ymm_w32({d}u, _l, x64_f16_to_f32_bits(_h)); }} }}"
        )
        return lines, False

    if mn == "vcvtps2ph" and len(ops) == 3:
        s, is_y = _vinfo(ops[1])
        nl = 8 if is_y else 4
        if ops[0].type == X.X86_OP_REG:
            d = _xmm_idx(ops[0])
            lines.append(
                f"    {{ uint64_t _olo = 0ull, _ohi = 0ull; "
                f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ "
                f"uint64_t _h = (uint64_t)x64_f32_to_f16_bits(x64_ymm_r32({s}u, _l)); "
                f"if (_l < 4u) _olo |= (_h << (_l * 16u)); else _ohi |= (_h << ((_l - 4u) * 16u)); }} "
                f"janus_x64_xmm_lo[{d}] = _olo; janus_x64_xmm_hi[{d}] = _ohi; "
                f"janus_x64_ymm_hi_lo[{d}] = 0ull; janus_x64_ymm_hi_hi[{d}] = 0ull; }}"
            )
        else:
            ea = _ea_expr64(ins, ops[0])
            hi_st = "janus_x64_mem_w64(c->bus, _ea + 8ull, _ohi);" if is_y else ""
            lines.append(
                f"    {{ uint64_t _ea = {ea}, _olo = 0ull, _ohi = 0ull; "
                f"for (unsigned _l = 0u; _l < {nl}u; ++_l) {{ "
                f"uint64_t _h = (uint64_t)x64_f32_to_f16_bits(x64_ymm_r32({s}u, _l)); "
                f"if (_l < 4u) _olo |= (_h << (_l * 16u)); else _ohi |= (_h << ((_l - 4u) * 16u)); }} "
                f"janus_x64_mem_w64(c->bus, _ea, _olo); {hi_st} }}"
            )
        return lines, False

    if mn == "ret":
        if ops:
            imm = ops[0].imm & 0xFFFF
            lines.append(f"    {{ uint64_t _ra = x64_pop64(c); c->r[X64_RSP] += 0x{imm:x}ull; c->rip = _ra; JANUS_MUSTTAIL return {dispatch_fn}(c); }}")
        else:
            lines.append(f"    c->rip = x64_pop64(c); JANUS_MUSTTAIL return {dispatch_fn}(c);")
        return lines, True

    raise UnsupportedInstructionError(
        f"Unsupported x86-64 instruction at 0x{ins.address:016x}: {ins.mnemonic} {ins.op_str} [{hex_bytes}]"
    )


def lift_x64_driver(
    driver: LoadedDriver,
    prefix: Optional[str] = None,
    strict: bool = True,
    extra_seeds: Optional[List[int]] = None,
    embed_image: bool = True,
) -> LiftResult:
    """Lift a PE32+ x86-64 Windows driver into a standalone readable C translation unit."""
    if driver.arch != "x86_64":
        raise ValueError(f"lift_x64_driver requires x86_64 driver, got {driver.arch}")

    pfx = (prefix or driver.name).lower()
    pfx = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in pfx)
    upfx = pfx.upper()
    dispatch_fn = f"{pfx}_dispatch"

    insns, leaders = discover_x64_blocks(driver, extra_seeds=extra_seeds)
    leader_set = set(leaders)

    blocks: Dict[int, List[DecodedX64Insn]] = {}
    for lva in leaders:
        blk: List[DecodedX64Insn] = []
        va = lva
        while va in insns:
            ins = insns[va]
            blk.append(ins)
            next_va = va + ins.size
            _pfx, base_mn = _strip_prefix_mn(ins.mnemonic)
            if base_mn in ("ret", "retf", "int3", "ud2", "hlt", "jmp", "call") or base_mn in JCC_MAP:
                break
            if next_va in leader_set:
                break
            va = next_va
        blocks[lva] = blk

    unsupported: List[str] = []
    out: List[str] = []
    out.append("/* Auto-generated by JANUS-AOT (clean-room Apache-2.0) */")
    out.append(f"/* Source: {driver.name} ({driver.fmt}/{driver.arch}, sha256={driver.sha256}) */")
    out.append(f"/* ImageBase=0x{driver.image_base:016x}, EntryVA=0x{driver.entry_va:016x}, Size=0x{len(driver.image):x} */")
    out.append("#define JANUS_NEED_X64_RUNTIME 1")
    out.append(RUNTIME_HEADER)
    out.append(_X64_SSE_HELPERS)
    out.append(f"#define {upfx}_IMAGE_BASE  0x{driver.image_base:016x}ull")
    out.append(f"#define {upfx}_IMAGE_SIZE  0x{len(driver.image):x}u")
    out.append(f"#define {upfx}_ENTRY_VA    0x{driver.entry_va:016x}ull")
    out.append(f"#define {upfx}_IMPORT_COUNT {len(driver.imports)}u")
    out.append("")

    # Import name table
    out.append(f"static const char *const {pfx}_import_names[{max(1, len(driver.imports))}] = {{")
    if driver.imports:
        for ie in driver.imports:
            out.append(f'    "{ie.dll}!{ie.name}",')
    else:
        out.append('    "",')
    out.append("};")
    out.append("")

    # Embedded original mapped image bytes (with synthetic 0xFFFF000000000000|idx IAT entries)
    if embed_image:
        out.append(f"static const uint8_t {pfx}_image_bytes[{len(driver.image)}] = {{")
        img = bytes(driver.image)
        for i in range(0, len(img), 16):
            chunk = img[i : i + 16]
            out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        out.append("};")
        out.append("")

    # Forward declarations
    out.append(f"static JANUS_NOINLINE void {dispatch_fn}(janus_x64_cpu_t *c);")
    for lva in leaders:
        out.append(f"static JANUS_NOINLINE void {_bname64(lva)}(janus_x64_cpu_t *c);")
    out.append("")

    # Block bodies
    total_insns = 0
    for lva in leaders:
        blk = blocks[lva]
        total_insns += len(blk)
        out.append(f"static JANUS_NOINLINE void {_bname64(lva)}(janus_x64_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            try:
                stmt_lines, term = _emit_insn_x64(ins, driver, leader_set, dispatch_fn)
                out.extend(stmt_lines)
                if term:
                    terminated = True
                    break
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                out.append(f"    /* UNSUPPORTED: {exc} */")
                out.append(f"    c->rip = 0x{ins.address:x}ull; c->halted = 1; return;")
                terminated = True
                break
        if not terminated and blk:
            fall = blk[-1].address + blk[-1].size
            out.append(f"    {_jump_to64(fall, leader_set, dispatch_fn)}")
        out.append("}")
        out.append("")

    # Central fail-closed indirect/return/import dispatcher
    out.append(f"static JANUS_NOINLINE void {dispatch_fn}(janus_x64_cpu_t *c) {{")
    out.append("    uint64_t tgt = c->rip;")
    out.append("    if (tgt == JANUS_X64_RET_SENTINEL) { return; }")
    out.append("    if ((tgt & JANUS_X64_IMPORT_MASK) == JANUS_X64_IMPORT_BASE) {")
    out.append("        uint32_t idx = (uint32_t)(tgt & 0xFFFFFFFFull);")
    out.append("        if (c->on_import) { c->on_import(c, idx); }")
    out.append("        if (c->halted || c->rip == JANUS_X64_RET_SENTINEL) { return; }")
    out.append(f"        JANUS_MUSTTAIL return {dispatch_fn}(c);")
    out.append("    }")
    out.append("    switch (tgt) {")
    for lva in leaders:
        out.append(f"        case 0x{lva:016x}ull: JANUS_MUSTTAIL return {_bname64(lva)}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = tgt; }")
    out.append("            c->halted = 1;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_x64_cpu_t *c, uint64_t fn_va) {{")
    out.append("    x64_push64(c, JANUS_X64_RET_SENTINEL);")
    out.append("    c->rip = fn_va;")
    out.append("    c->halted = 0;")
    out.append(f"    {dispatch_fn}(c);")
    out.append("}")
    out.append("")

    return LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=driver.name,
        input_sha256=driver.sha256,
        arch=driver.arch,
        entry_va=driver.entry_va,
        block_count=len(leaders),
        insn_count=total_insns,
        discovered_vas=leaders,
        import_names=[ie.full_name for ie in driver.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
