"""Clean-room Zhuhai JieLi AC7911B / Pi32v2 (EM_PI32V2 = 0xF1) ISA Lifter for JANUS-AOT.

Implements a hardware-accurate, fail-closed recursive-descent AOT lifter for Zhuhai JieLi
Technology's proprietary 32-bit RISC+DSP audio-SoC architecture (`pi32v2`, powering the
AC7911B / AC791N / WL82 SoCs and pocket synthesizers such as the M-VAVE FM-1).

Instruction bitfield encodings follow the public Apache-2.0 Ghidra SLEIGH reference
(`quarkslab/ghidra-jieli` / `kagaimiq/ghidra-jieli` `pi32v2.slaspec` and `pi32v2_ins_*.sinc`):
  - ELF32 little-endian `e_machine = 0xF1` (241)
  - 16 general-purpose 32-bit registers (`r0`..`r15`), dynamically paired into eight 64-bit
    DSP registers (`r0_r1`, `r2_r3`, ..., `r14_r15`) for 32x32->64 `mul` / `muladd.s` MACs
  - Dedicated SFRs (`reti`, `rete`, `retx`, `rets`, `psr`, `usp`, `ssp`, `sp`, `pc`)
  - Variable-length 16-bit (1 iword), 32-bit (2 iwords), and 48-bit (3 iwords) instructions
  - Group 6 (`prefix=6`) Blackfin-derived parallel dual-issue (`ins1 # ins2`)
  - Group 7 native hardware `if (rA == #imm12s) { ... } else { ... }` conditional blocks

Clean-room Apache-2.0 implementation with zero proprietary JieLi SDK/ROM bytes.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    LoadedDriver,
    SectionInfo,
)
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER

EM_PI32V2 = 0xF1  # 241: Zhuhai JieLi Pi32v2 ELF32 little-endian e_machine


def _sext(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    mask = (1 << bits) - 1
    v = val & mask
    return v - (1 << bits) if (v & sign) else v


def _u32(val: int) -> int:
    return val & 0xFFFFFFFF


def _s32(val: int) -> int:
    return _sext(val, 32)


def _u64(val: int) -> int:
    return val & 0xFFFFFFFFFFFFFFFF


# =============================================================================
# 1. Portable SMP-Safe C Runtime for JieLi Pi32v2
# =============================================================================

PI32V2_RUNTIME_C = r'''
#ifndef JANUS_PI32V2_RUNTIME_DEFINED
#define JANUS_PI32V2_RUNTIME_DEFINED

typedef struct {
    uint32_t r[16];     /* r0..r15 (pairs r0_r1..r14_r15 form 64-bit DSP accumulators) */
    uint32_t reti;      /* sr0: interrupt return address */
    uint32_t rete;      /* sr1: emulation return address */
    uint32_t retx;      /* sr2: exception return address */
    uint32_t rets;      /* sr3: subroutine return address (link register) */
    uint32_t psr;       /* sr5: processor status register (V,C,Z,N) */
    uint32_t usp;       /* sr12: user stack pointer */
    uint32_t ssp;       /* sr13: supervisor stack pointer */
    uint32_t sp;        /* sr14: active stack pointer */
    uint32_t pc;        /* sr15: program counter */
    uint32_t cres;      /* native hardware if..else condition result */
    uint8_t  if_then;   /* remaining instructions in then-clause */
    uint8_t  if_else;   /* remaining instructions in else-clause */
    uint8_t  halted;
    uint8_t  pad;
    uint64_t insn_count;
    uint64_t mac_ops;
    uint64_t para_ops;
    uint64_t if_ops;
    janus_bus_t *bus;
} janus_pi32v2_cpu_t;

static inline uint64_t pi32v2_get_pair(const janus_pi32v2_cpu_t *c, unsigned p) {
    unsigned lo = (p & 7u) << 1;
    return ((uint64_t)c->r[lo + 1u] << 32) | (uint64_t)c->r[lo];
}

static inline void pi32v2_set_pair(janus_pi32v2_cpu_t *c, unsigned p, uint64_t v) {
    unsigned lo = (p & 7u) << 1;
    c->r[lo]      = (uint32_t)(v & 0xFFFFFFFFull);
    c->r[lo + 1u] = (uint32_t)(v >> 32);
}

static inline int pi32v2_cond_exec(janus_pi32v2_cpu_t *c) {
    if (c->if_then > 0u) {
        c->if_then--;
        return (c->cres != 0u);
    }
    if (c->if_else > 0u) {
        c->if_else--;
        return (c->cres == 0u);
    }
    return 1;
}

#endif /* JANUS_PI32V2_RUNTIME_DEFINED */
'''


# =============================================================================
# 2. Authentic Pi32v2 Instruction Decoder (16-bit / 32-bit / 48-bit + Parallel)
# =============================================================================

@dataclass
class Pi32v2Insn:
    va: int
    size: int          # 2, 4, or 6 bytes (or combined parallel bundle 4/6)
    raw: bytes
    mnemonic: str
    op: str
    args: Tuple[Any, ...]
    parallel: bool = False
    partner: Optional["Pi32v2Insn"] = None
    is_branch: bool = False
    is_call: bool = False
    is_ret: bool = False
    is_uncond: bool = False
    target: Optional[int] = None


def _decode_single(code: bytes, off: int, va: int, forced_group: Optional[int] = None) -> Pi32v2Insn:
    if off + 2 > len(code):
        raise UnsupportedInstructionError(f"Pi32v2 truncated iword at 0x{va:08x}")
    w0 = struct.unpack_from("<H", code, off)[0]
    prefix = (w0 >> 13) & 7
    parallel = False
    if forced_group is not None:
        group = forced_group
    elif prefix == 6:
        group = 0
        parallel = True
    else:
        group = prefix

    ins0012 = w0 & 0x1FFF
    ins0412 = (w0 >> 4) & 0x1FF
    ins0712 = (w0 >> 7) & 0x3F
    ins0812 = (w0 >> 8) & 0x1F
    ins0912 = (w0 >> 9) & 0xF
    ins0303 = (w0 >> 3) & 1
    ins0707 = (w0 >> 7) & 1
    ins0607 = (w0 >> 6) & 3
    ins0305 = (w0 >> 3) & 7
    ins0003 = w0 & 0xF
    ins0004 = w0 & 0x1F
    ins0203 = (w0 >> 2) & 3
    regA = w0 & 0xF
    regB = (w0 >> 4) & 0xF
    regAl = w0 & 7
    regBl = (w0 >> 4) & 7
    regCxl = (((w0 >> 7) & 3) << 1) | ((w0 >> 3) & 1)
    dregA = (w0 >> 1) & 7
    dregB = (w0 >> 5) & 7
    imm0812 = (w0 >> 8) & 0x1F
    imm0812s = _sext(imm0812, 5)
    imm0406s = _sext((w0 >> 4) & 7, 3)

    # ---- Group 0 (16-bit core ops; prefix=6 parallelizes) ----
    if group == 0:
        raw2 = code[off:off + 2]
        if ins0012 == 0x0000:
            return Pi32v2Insn(va, 2, raw2, "nop", "nop", (), parallel=parallel)
        if ins0012 == 0x0001:
            return Pi32v2Insn(va, 2, raw2, "idle", "idle", (), parallel=parallel, is_ret=True, is_uncond=True)
        if ins0012 == 0x0080:
            return Pi32v2Insn(va, 2, raw2, "rts", "rts", (), is_ret=True, is_uncond=True)
        if ins0012 == 0x0081:
            return Pi32v2Insn(va, 2, raw2, "rti", "rti", (), is_ret=True, is_uncond=True)
        if ins0412 == 0x00C:
            return Pi32v2Insn(va, 2, raw2, f"call r{regA}", "call_reg", (regA,), is_call=True)
        if ins0412 == 0x00D:
            return Pi32v2Insn(va, 2, raw2, f"goto r{regA}", "goto_reg", (regA,), is_branch=True, is_uncond=True)
        if ins0812 == 0x15:
            return Pi32v2Insn(va, 2, raw2, f"mov r{2*dregA}_r{2*dregA+1}, r{2*dregB}_r{2*dregB+1}", "mov_pair", (dregA, dregB), parallel=parallel)
        if ins0812 == 0x16:
            return Pi32v2Insn(va, 2, raw2, f"mov r{regA}, r{regB}", "mov_rr", (regA, regB), parallel=parallel)
        if ins0812 == 0x18:
            return Pi32v2Insn(va, 2, raw2, f"add r{regA}, r{regB}", "add_rr", (regA, regB), parallel=parallel)
        if ins0812 == 0x1B:
            return Pi32v2Insn(va, 2, raw2, f"mul r{regA}, r{regB}", "mul_rr", (regA, regB), parallel=parallel)
        if ins0912 == 0xE:
            return Pi32v2Insn(va, 2, raw2, f"add r{regAl}, r{regBl}, r{regCxl}", "add_rrr", (regAl, regBl, regCxl), parallel=parallel)
        if ins0912 == 0xF:
            return Pi32v2Insn(va, 2, raw2, f"sub r{regAl}, r{regBl}, r{regCxl}", "sub_rrr", (regAl, regBl, regCxl), parallel=parallel)
        if ins0712 == 0x0A:
            delta = -4 if ins0303 else 4
            sgn = "--=" if ins0303 else "++="
            return Pi32v2Insn(va, 2, raw2, f"lw r{regAl}, [r{regBl} {sgn} 4]", "lw_post", (regAl, regBl, delta), parallel=parallel)
        if ins0712 == 0x0B:
            delta = -4 if ins0303 else 4
            sgn = "--=" if ins0303 else "++="
            return Pi32v2Insn(va, 2, raw2, f"sw r{regAl}, [r{regBl} {sgn} 4]", "sw_post", (regAl, regBl, delta), parallel=parallel)
        if ins0712 == 0x2E:
            op = "sxtb" if ins0303 else "uxtb"
            return Pi32v2Insn(va, 2, raw2, f"{op} r{regAl}, r{regBl}", op, (regAl, regBl), parallel=parallel)
        if ins0712 == 0x2F:
            op = "sxth" if ins0303 else "uxth"
            return Pi32v2Insn(va, 2, raw2, f"{op} r{regAl}, r{regBl}", op, (regAl, regBl), parallel=parallel)
        if ins0712 == 0x32:
            op = "xor_rr" if ins0303 else "or_rr"
            mn = "xor" if ins0303 else "or"
            return Pi32v2Insn(va, 2, raw2, f"{mn} r{regAl}, r{regBl}", op, (regAl, regBl), parallel=parallel)
        if ins0712 == 0x33:
            op = "and_rr" if ins0303 else "not_rr"
            mn = "and" if ins0303 else "not"
            return Pi32v2Insn(va, 2, raw2, f"{mn} r{regAl}, r{regBl}", op, (regAl, regBl), parallel=parallel)
        if ins0712 == 0x34:
            op = "qasl_rr" if ins0303 else "lsl_rr"
            mn = "qasl" if ins0303 else "lsl"
            return Pi32v2Insn(va, 2, raw2, f"{mn} r{regAl}, r{regBl}", op, (regAl, regBl), parallel=parallel)
        if ins0712 == 0x35:
            op = "qasr_rr" if ins0303 else "lsr_rr"
            mn = "qasr" if ins0303 else "lsr"
            return Pi32v2Insn(va, 2, raw2, f"{mn} r{regAl}, r{regBl}", op, (regAl, regBl), parallel=parallel)
        raise UnsupportedInstructionError(f"Unsupported Pi32v2 group-0 opcode 0x{w0:04x} at 0x{va:08x}")

    # ---- Group 1 (16-bit immediate load/add) ----
    if group == 1:
        raw2 = code[off:off + 2]
        if ins0607 == 0 and ins0305 == 2:
            imm = _sext(0xE0 | imm0812, 8)
            return Pi32v2Insn(va, 2, raw2, f"movs r{regAl}, #{imm}", "mov_imm", (regAl, _u32(imm)))
        if ins0607 == 1:
            imm = (ins0305 << 5) | imm0812
            return Pi32v2Insn(va, 2, raw2, f"mov r{regAl}, #{imm}", "mov_imm", (regAl, imm))
        if ins0607 == 3:
            imm = (_sext(ins0305, 3) << 5) | imm0812
            return Pi32v2Insn(va, 2, raw2, f"add r{regAl}, #{imm}", "add_ri", (regAl, regAl, imm))
        raise UnsupportedInstructionError(f"Unsupported Pi32v2 group-1 opcode 0x{w0:04x} at 0x{va:08x}")

    # ---- Group 2 (16-bit jz/jnz + lb.z) ----
    if group == 2:
        raw2 = code[off:off + 2]
        if ins0303 == 0:
            disp = (imm0406s << 6) | (imm0812 << 1)
            tgt = _u32(va + 2 + disp)
            op = "jnz" if ins0707 else "jz"
            return Pi32v2Insn(va, 2, raw2, f"{op} r{regAl}, 0x{tgt:08x}", op, (regAl, tgt), is_branch=True, target=tgt)
        if ins0707 == 0 and ins0303 == 1:
            return Pi32v2Insn(va, 2, raw2, f"lb.z r{regAl}, [r{regBl} + {imm0812s}]", "lbz_off", (regAl, regBl, imm0812s))
        raise UnsupportedInstructionError(f"Unsupported Pi32v2 group-2 opcode 0x{w0:04x} at 0x{va:08x}")

    # ---- Group 3 (16-bit lw/sw/lh.z indexed) ----
    if group == 3:
        raw2 = code[off:off + 2]
        if ins0707 == 0 and ins0303 == 0:
            soff = imm0812s << 2
            return Pi32v2Insn(va, 2, raw2, f"lw r{regAl}, [r{regBl} + {soff}]", "lw_off", (regAl, regBl, soff))
        if ins0707 == 1 and ins0303 == 0:
            soff = imm0812s << 2
            return Pi32v2Insn(va, 2, raw2, f"sw r{regAl}, [r{regBl} + {soff}]", "sw_off", (regAl, regBl, soff))
        if ins0707 == 0 and ins0303 == 1:
            soff = imm0812s << 1
            return Pi32v2Insn(va, 2, raw2, f"lh.z r{regAl}, [r{regBl} + {soff}]", "lhz_off", (regAl, regBl, soff))
        raise UnsupportedInstructionError(f"Unsupported Pi32v2 group-3 opcode 0x{w0:04x} at 0x{va:08x}")

    # ---- Group 4 (16-bit call9, goto12, add sp, add rAl, rBl, #imm5) ----
    if group == 4:
        raw2 = code[off:off + 2]
        if ins0707 == 0 and ins0003 == 1:
            disp = (imm0406s << 6) | (imm0812 << 1)
            tgt = _u32(va + 2 + disp)
            return Pi32v2Insn(va, 2, raw2, f"call 0x{tgt:08x}", "call_rel", (tgt,), is_call=True, target=tgt)
        if ins0004 == 0x02:
            imm10 = (_sext((w0 >> 5) & 7, 3) << 7) | (imm0812 << 2)
            return Pi32v2Insn(va, 2, raw2, f"add sp, #{imm10}", "add_sp", (imm10,))
        if ins0203 == 1:
            disp = (_sext(w0 & 3, 2) << 10) | (((w0 >> 4) & 0xF) << 6) | (imm0812 << 1)
            tgt = _u32(va + 2 + disp)
            return Pi32v2Insn(va, 2, raw2, f"goto 0x{tgt:08x}", "goto_rel", (tgt,), is_branch=True, is_uncond=True, target=tgt)
        if ins0707 == 0 and ins0303 == 1:
            return Pi32v2Insn(va, 2, raw2, f"add r{regAl}, r{regBl}, #{imm0812}", "add_ri", (regAl, regBl, imm0812))
        raise UnsupportedInstructionError(f"Unsupported Pi32v2 group-4 opcode 0x{w0:04x} at 0x{va:08x}")

    # ---- Group 5 (16-bit shifts by #imm5) ----
    if group == 5:
        raw2 = code[off:off + 2]
        table = {(0, 0): "lsl_ri", (0, 1): "qasl_ri", (1, 0): "lsr_ri", (1, 1): "qasr_ri"}
        op = table[(ins0707, ins0303)]
        mn = op.split("_")[0]
        return Pi32v2Insn(va, 2, raw2, f"{mn} r{regAl}, r{regBl}, #{imm0812}", op, (regAl, regBl, imm0812))

    # ---- Group 7 (32-bit and 48-bit extended RISC + 64-bit DSP MAC + native if-else) ----
    if group == 7:
        if off + 4 > len(code):
            raise UnsupportedInstructionError(f"Pi32v2 truncated 32-bit group-7 insn at 0x{va:08x}")
        w1 = struct.unpack_from("<H", code, off + 2)[0]
        raw4 = code[off:off + 4]
        ins0011 = w0 & 0xFFF
        ins0411 = (w0 >> 4) & 0xFF
        ins0612 = (w0 >> 6) & 0x7F
        ins0712_7 = (w0 >> 7) & 0x3F
        ins0812_7 = (w0 >> 8) & 0x1F
        ins0407 = (w0 >> 4) & 0xF
        ins0511 = (w0 >> 5) & 0x7F
        eregA = (w1 >> 12) & 0xF
        eregC = (w1 >> 8) & 0xF
        eregB = (w1 >> 4) & 0xF
        edregA = (w1 >> 13) & 7
        imm2828 = (w1 >> 12) & 1
        imm1619 = w1 & 0xF
        imm1627 = w1 & 0xFFF
        imm1627s = _sext(imm1627, 12)
        imm2425 = (w1 >> 8) & 3
        imm2627 = (w1 >> 10) & 3
        imm2531 = (w1 >> 9) & 0x7F
        jaddr9e = _u32(va + 4 + _sext(w1 & 0x1FF, 9) * 2)

        # 48-bit (3 iwords): mov regA, #imm32 (ins0412 == 0x1FC)
        if ins0412 == 0x1FC:
            if off + 6 > len(code):
                raise UnsupportedInstructionError(f"Pi32v2 truncated 48-bit mov at 0x{va:08x}")
            w2 = struct.unpack_from("<H", code, off + 4)[0]
            imm32 = w1 | (w2 << 16)
            return Pi32v2Insn(va, 6, code[off:off + 6], f"mov r{regA}, #0x{imm32:08x}", "mov_imm", (regA, imm32))

        # 32-bit Load Immediates
        if ins0411 == 0x004:
            return Pi32v2Insn(va, 4, raw4, f"movz r{regA}, #0x{w1:04x}", "mov_imm", (regA, w1))
        if ins0411 == 0x000:
            return Pi32v2Insn(va, 4, raw4, f"movl r{regA}, #0x{w1:04x}", "movl", (regA, w1))
        if ins0411 == 0x001:
            return Pi32v2Insn(va, 4, raw4, f"movh r{regA}, #0x{w1:04x}", "movh", (regA, w1))

        # 32-bit Immediate Arithmetic & Logic
        if ins0411 == 0x10:
            return Pi32v2Insn(va, 4, raw4, f"add r{regA}, r{eregA}, #{imm1627}", "add_ri", (regA, eregA, imm1627))
        if ins0411 == 0x13:
            return Pi32v2Insn(va, 4, raw4, f"add r{regA}, r{eregA}, #{imm1627s}", "add_ri", (regA, eregA, imm1627s))
        if ins0411 == 0x16 and imm2627 == 0:
            mask10 = w1 & 0x3FF
            return Pi32v2Insn(va, 4, raw4, f"and r{regA}, r{eregA}, #0x{mask10:x}", "and_ri", (regA, eregA, mask10))

        # 32-bit 3-Register Arithmetic & Logic
        if ins0011 == 0x0B4 and imm1619 == 0:
            return Pi32v2Insn(va, 4, raw4, f"add r{eregA}, r{eregB}, r{eregC}", "add_rrr", (eregA, eregB, eregC))
        if ins0011 == 0x0B4 and imm1619 == 2:
            return Pi32v2Insn(va, 4, raw4, f"sub r{eregA}, r{eregB}, r{eregC}", "sub_rrr", (eregA, eregB, eregC))
        if ins0011 == 0x190 and imm1619 in (0, 1, 2, 3):
            ops = {0: ("or", "or_rrr"), 1: ("xor", "xor_rrr"), 2: ("and", "and_rrr"), 3: ("andn", "andn_rrr")}
            mn, op = ops[imm1619]
            return Pi32v2Insn(va, 4, raw4, f"{mn} r{eregA}, r{eregB}, r{eregC}", op, (eregA, eregB, eregC))
        if ins0011 == 0x1C8 and imm1619 in (0, 1, 2, 3):
            ops = {0: ("lsl", "lsl_rrr"), 1: ("lsl", "lsl_rrr"), 2: ("lsr", "lsr_rrr"), 3: ("qasr", "qasr_rrr")}
            mn, op = ops[imm1619]
            return Pi32v2Insn(va, 4, raw4, f"{mn} r{eregA}, r{eregB}, r{eregC}", op, (eregA, eregB, eregC))
        if ins0011 == 0x1C0:
            imm6 = (imm2425 << 4) | imm1619
            ops = {0: ("lsl", "lsl_ri"), 1: ("qasl", "qasl_ri"), 2: ("lsr", "lsr_ri"), 3: ("qasr", "qasr_ri")}
            mn, op = ops[imm2627]
            return Pi32v2Insn(va, 4, raw4, f"{mn} r{eregA}, r{eregB}, #{imm6}", op, (eregA, eregB, imm6))

        # 32-bit 64-bit Register-Pair DSP Multiply / Multiply-Accumulate / Pair Shift!
        if ins0011 == 0x1F0 and imm1619 == 0:
            return Pi32v2Insn(va, 4, raw4, f"mul r{eregA}, r{eregB}, r{eregC}", "mul_rrr", (eregA, eregB, eregC))
        if ins0011 == 0x1F8 and imm1619 == 0:
            signed_mul = (imm2828 == 0)
            op = "mul64_s" if signed_mul else "mul64_u"
            mn = "mul" if signed_mul else "mul.z"
            return Pi32v2Insn(va, 4, raw4, f"{mn} r{2*edregA}_r{2*edregA+1}, r{eregB}, r{eregC}", op, (edregA, eregB, eregC))
        if ins0011 == 0x1FC and imm1619 == 0:
            signed_mac = (imm2828 == 1)
            op = "mac64_s" if signed_mac else "mac64_u"
            mn = "muladd.s" if signed_mac else "muladd.u"
            return Pi32v2Insn(va, 4, raw4, f"{mn} r{2*edregA}_r{2*edregA+1}, r{eregB}, r{eregC}", op, (edregA, eregB, eregC))
        if ins0011 == 0x1D0 and eregB == 0 and imm2627 in (0, 2):
            imm6 = (imm2425 << 4) | imm1619
            op = "lsr64_i" if imm2627 == 0 else "lsl64_i"
            mn = "lsr" if imm2627 == 0 else "lsl"
            return Pi32v2Insn(va, 4, raw4, f"{mn} r{2*edregA}_r{2*edregA+1}, #{imm6}", op, (edregA, imm6))

        # 32-bit Indexed Load Word & Store Immediate
        if ins0011 == 0xCD8 and imm1619 in (2, 0xA):
            sh = 2 if imm1619 == 0xA else 0
            suf = "<<2" if sh else ""
            return Pi32v2Insn(va, 4, raw4, f"lw r{eregA}, [r{eregB}+r{eregC}{suf}]", "lw_idx", (eregA, eregB, eregC, sh))
        if ins0511 == 0x52 and imm2627 == 0:
            off_b = (w0 & 0x1F) * 4
            imm10 = w1 & 0x3FF
            return Pi32v2Insn(va, 4, raw4, f"sw #{imm10}, [r{eregA} + {off_b}]", "sw_imm", (imm10, eregA, off_b))

        # 32-bit Native Hardware Conditional Block: if (rA == #imm12s) { ... } else { ... }
        if ins0411 == 0x83:
            ifcnt = ((w1 >> 14) & 3) + 1
            elsecnt = (w1 >> 12) & 3
            return Pi32v2Insn(
                va, 4, raw4,
                f"if (r{regA} == #{imm1627s}) then[{ifcnt}] else[{elsecnt}]",
                "if_eq_i", (regA, imm1627s, ifcnt, elsecnt),
            )

        # 32-bit Branches & Calls
        if ins0612 == 0x2A:
            disp = (_sext(w0 & 0x3F, 6) << 17) | (w1 << 1)
            tgt = _u32(va + 4 + disp)
            return Pi32v2Insn(va, 4, raw4, f"call 0x{tgt:08x}", "call_rel", (tgt,), is_call=True, target=tgt)
        if ins0612 == 0x2B:
            disp = (_sext(w0 & 0x3F, 6) << 17) | (w1 << 1)
            tgt = _u32(va + 4 + disp)
            return Pi32v2Insn(va, 4, raw4, f"goto 0x{tgt:08x}", "goto_rel", (tgt,), is_branch=True, is_uncond=True, target=tgt)
        if ins0812_7 == 0x18 and ins0407 == 8:
            return Pi32v2Insn(va, 4, raw4, f"jne r{regA}, #{imm2531}, 0x{jaddr9e:08x}", "jne_i", (regA, imm2531, jaddr9e), is_branch=True, target=jaddr9e)
        if ins0712_7 in (0x30, 0x38, 0x32, 0x33):
            imm10 = (((w0 >> 4) & 7) << 7) | imm2531
            bmap = {0x30: "je_i", 0x38: "ja_i", 0x32: "jae_i", 0x33: "jb_i"}
            op = bmap[ins0712_7]
            mn = op.split("_")[0]
            return Pi32v2Insn(va, 4, raw4, f"{mn} r{regA}, #{imm10}, 0x{jaddr9e:08x}", op, (regA, imm10, jaddr9e), is_branch=True, target=jaddr9e)

        raise UnsupportedInstructionError(f"Unsupported Pi32v2 group-7 opcode 0x{w0:04x} 0x{w1:04x} at 0x{va:08x}")

    raise UnsupportedInstructionError(f"Unsupported Pi32v2 prefix {prefix} (0x{w0:04x}) at 0x{va:08x}")


def decode_pi32v2_insn(code: bytes, off: int, va: int) -> Pi32v2Insn:
    """Decode one Pi32v2 instruction (combining prefix=6 parallel dual-issue bundles atomically)."""
    first = _decode_single(code, off, va)
    if first.parallel:
        second = _decode_single(code, off + first.size, va + first.size)
        return Pi32v2Insn(
            va=va,
            size=first.size + second.size,
            raw=first.raw + second.raw,
            mnemonic=f"{first.mnemonic} # {second.mnemonic}",
            op="parallel",
            args=(first, second),
            parallel=True,
            partner=second,
        )
    return first


# =============================================================================
# 3. Clean-Room Two-Pass Pi32v2 Assembler & ELF32 (e_machine = 0xF1) Builder
# =============================================================================

class Pi32v2Asm:
    """Clean-room two-pass assembler emitting hardware-accurate JieLi Pi32v2 machine code."""

    def __init__(self, base_va: int = 0x00010000) -> None:
        self.base_va = base_va
        self._items: List[Tuple[str, Any]] = []
        self._labels: Dict[str, int] = {}

    def label(self, name: str) -> None:
        self._items.append(("label", name))

    def _emit_u16(self, *words: int) -> None:
        self._items.append(("raw", b"".join(struct.pack("<H", w & 0xFFFF) for w in words)))

    def nop(self) -> None:
        self._emit_u16(0x0000)

    def idle(self) -> None:
        self._emit_u16(0x0001)

    def rts(self) -> None:
        self._emit_u16(0x0080)

    def _enc_g0_mov(self, ra: int, rb: int, para: bool = False) -> int:
        p = 6 if para else 0
        return (p << 13) | (0x16 << 8) | ((rb & 0xF) << 4) | (ra & 0xF)

    def _enc_g0_add(self, ra: int, rb: int, para: bool = False) -> int:
        p = 6 if para else 0
        return (p << 13) | (0x18 << 8) | ((rb & 0xF) << 4) | (ra & 0xF)

    def _enc_g0_mul(self, ra: int, rb: int, para: bool = False) -> int:
        p = 6 if para else 0
        return (p << 13) | (0x1B << 8) | ((rb & 0xF) << 4) | (ra & 0xF)

    def mov(self, ra: int, rb: int) -> None:
        self._emit_u16(self._enc_g0_mov(ra, rb, False))

    def add_rr(self, ra: int, rb: int) -> None:
        self._emit_u16(self._enc_g0_add(ra, rb, False))

    def mul_rr(self, ra: int, rb: int) -> None:
        self._emit_u16(self._enc_g0_mul(ra, rb, False))

    def para_add_mov(self, a1: int, b1: int, a2: int, b2: int) -> None:
        """Emit genuine JieLi Group-6 parallel dual-issue: add rA1, rB1 # mov rA2, rB2."""
        self._emit_u16(self._enc_g0_add(a1, b1, True), self._enc_g0_mov(a2, b2, False))

    def para_add_add(self, a1: int, b1: int, a2: int, b2: int) -> None:
        """Emit genuine JieLi Group-6 parallel dual-issue: add rA1, rB1 # add rA2, rB2."""
        self._emit_u16(self._enc_g0_add(a1, b1, True), self._enc_g0_add(a2, b2, False))

    def mov_imm8(self, ral: int, imm8: int) -> None:
        assert 0 <= ral <= 7 and 0 <= imm8 <= 255
        w0 = (1 << 13) | ((imm8 & 0x1F) << 8) | (1 << 6) | (((imm8 >> 5) & 7) << 3) | ral
        self._emit_u16(w0)

    def add_imm8s(self, ral: int, imm8s: int) -> None:
        assert 0 <= ral <= 7 and -128 <= imm8s <= 127
        v = imm8s & 0xFF
        w0 = (1 << 13) | ((v & 0x1F) << 8) | (3 << 6) | (((v >> 5) & 7) << 3) | ral
        self._emit_u16(w0)

    def movz(self, ra: int, imm16: int) -> None:
        w0 = (7 << 13) | (0x004 << 4) | (ra & 0xF)
        self._emit_u16(w0, imm16 & 0xFFFF)

    def mov_imm32(self, ra: int, imm32: int) -> None:
        """48-bit (3-iword) mov rA, #imm32."""
        v = imm32 & 0xFFFFFFFF
        w0 = (7 << 13) | (0x1FC << 4) | (ra & 0xF)
        self._emit_u16(w0, v & 0xFFFF, (v >> 16) & 0xFFFF)

    def add_ri12s(self, ra: int, rb: int, imm12s: int) -> None:
        assert -2048 <= imm12s <= 2047
        w0 = (7 << 13) | (0x13 << 4) | (ra & 0xF)
        w1 = ((rb & 0xF) << 12) | (imm12s & 0xFFF)
        self._emit_u16(w0, w1)

    def and_ri10(self, ra: int, rb: int, mask10: int) -> None:
        assert 0 <= mask10 <= 0x3FF
        w0 = (7 << 13) | (0x16 << 4) | (ra & 0xF)
        w1 = ((rb & 0xF) << 12) | (mask10 & 0x3FF)
        self._emit_u16(w0, w1)

    def add3(self, ra: int, rb: int, rc: int) -> None:
        w0 = (7 << 13) | 0x0B4
        w1 = ((ra & 0xF) << 12) | ((rc & 0xF) << 8) | ((rb & 0xF) << 4) | 0
        self._emit_u16(w0, w1)

    def sub3(self, ra: int, rb: int, rc: int) -> None:
        w0 = (7 << 13) | 0x0B4
        w1 = ((ra & 0xF) << 12) | ((rc & 0xF) << 8) | ((rb & 0xF) << 4) | 2
        self._emit_u16(w0, w1)

    def xor3(self, ra: int, rb: int, rc: int) -> None:
        w0 = (7 << 13) | 0x190
        w1 = ((ra & 0xF) << 12) | ((rc & 0xF) << 8) | ((rb & 0xF) << 4) | 1
        self._emit_u16(w0, w1)

    def and3(self, ra: int, rb: int, rc: int) -> None:
        w0 = (7 << 13) | 0x190
        w1 = ((ra & 0xF) << 12) | ((rc & 0xF) << 8) | ((rb & 0xF) << 4) | 2
        self._emit_u16(w0, w1)

    def or3(self, ra: int, rb: int, rc: int) -> None:
        w0 = (7 << 13) | 0x190
        w1 = ((ra & 0xF) << 12) | ((rc & 0xF) << 8) | ((rb & 0xF) << 4) | 0
        self._emit_u16(w0, w1)

    def lsl_i(self, ra: int, rb: int, sh: int) -> None:
        assert 0 <= sh <= 31
        w0 = (7 << 13) | 0x1C0
        w1 = ((ra & 0xF) << 12) | (0 << 10) | (((sh >> 4) & 3) << 8) | ((rb & 0xF) << 4) | (sh & 0xF)
        self._emit_u16(w0, w1)

    def lsr_i(self, ra: int, rb: int, sh: int) -> None:
        assert 0 <= sh <= 31
        w0 = (7 << 13) | 0x1C0
        w1 = ((ra & 0xF) << 12) | (2 << 10) | (((sh >> 4) & 3) << 8) | ((rb & 0xF) << 4) | (sh & 0xF)
        self._emit_u16(w0, w1)

    def qasr_i(self, ra: int, rb: int, sh: int) -> None:
        assert 0 <= sh <= 31
        w0 = (7 << 13) | 0x1C0
        w1 = ((ra & 0xF) << 12) | (3 << 10) | (((sh >> 4) & 3) << 8) | ((rb & 0xF) << 4) | (sh & 0xF)
        self._emit_u16(w0, w1)

    def mul3(self, ra: int, rb: int, rc: int) -> None:
        w0 = (7 << 13) | 0x1F0
        w1 = ((ra & 0xF) << 12) | ((rc & 0xF) << 8) | ((rb & 0xF) << 4) | 0
        self._emit_u16(w0, w1)

    def mul64_s(self, pair_idx: int, rb: int, rc: int) -> None:
        """Signed 32x32->64-bit register pair multiply: mul r(2p)_r(2p+1), rB, rC."""
        assert 0 <= pair_idx <= 7
        w0 = (7 << 13) | 0x1F8
        w1 = (pair_idx << 13) | (0 << 12) | ((rc & 0xF) << 8) | ((rb & 0xF) << 4) | 0
        self._emit_u16(w0, w1)

    def mac64_s(self, pair_idx: int, rb: int, rc: int) -> None:
        """Signed 64-bit DSP MAC: muladd.s r(2p)_r(2p+1), rB, rC."""
        assert 0 <= pair_idx <= 7
        w0 = (7 << 13) | 0x1FC
        w1 = (pair_idx << 13) | (1 << 12) | ((rc & 0xF) << 8) | ((rb & 0xF) << 4) | 0
        self._emit_u16(w0, w1)

    def lsr64_i(self, pair_idx: int, sh: int) -> None:
        """64-bit register pair logical shift right: lsr r(2p)_r(2p+1), #sh."""
        assert 0 <= pair_idx <= 7 and 0 <= sh <= 63
        w0 = (7 << 13) | 0x1D0
        w1 = (pair_idx << 13) | (0 << 10) | (((sh >> 4) & 3) << 8) | (0 << 4) | (sh & 0xF)
        self._emit_u16(w0, w1)

    def lw_off(self, ral: int, rbl: int, byte_off: int) -> None:
        assert 0 <= ral <= 7 and 0 <= rbl <= 7 and (byte_off % 4 == 0)
        simm5 = byte_off >> 2
        assert -16 <= simm5 <= 15
        w0 = (3 << 13) | ((simm5 & 0x1F) << 8) | (0 << 7) | (rbl << 4) | (0 << 3) | ral
        self._emit_u16(w0)

    def sw_off(self, ral: int, rbl: int, byte_off: int) -> None:
        assert 0 <= ral <= 7 and 0 <= rbl <= 7 and (byte_off % 4 == 0)
        simm5 = byte_off >> 2
        assert -16 <= simm5 <= 15
        w0 = (3 << 13) | ((simm5 & 0x1F) << 8) | (1 << 7) | (rbl << 4) | (0 << 3) | ral
        self._emit_u16(w0)

    def lw_idx_w(self, ra: int, rb: int, rc: int) -> None:
        """lw rA, [rB + rC<<2]."""
        w0 = (7 << 13) | 0xCD8
        w1 = ((ra & 0xF) << 12) | ((rc & 0xF) << 8) | ((rb & 0xF) << 4) | 0xA
        self._emit_u16(w0, w1)

    def if_eq_i(self, ra: int, imm12s: int, then_n: int = 1, else_n: int = 0) -> None:
        """JieLi native hardware conditional block: if (rA == #imm12s) { then_n } else { else_n }."""
        assert 1 <= then_n <= 4 and 0 <= else_n <= 3 and -2048 <= imm12s <= 2047
        w0 = (7 << 13) | (0x83 << 4) | (ra & 0xF)
        w1 = (((then_n - 1) & 3) << 14) | ((else_n & 3) << 12) | (imm12s & 0xFFF)
        self._emit_u16(w0, w1)

    def jz(self, ral: int, label: str) -> None:
        assert 0 <= ral <= 7
        self._items.append(("br9", (0, ral, label)))

    def jnz(self, ral: int, label: str) -> None:
        assert 0 <= ral <= 7
        self._items.append(("br9", (1, ral, label)))

    def goto(self, label: str) -> None:
        self._items.append(("goto23", label))

    def call(self, label: str) -> None:
        self._items.append(("call23", label))

    def je_i(self, ra: int, imm10: int, label: str) -> None:
        assert 0 <= imm10 <= 1023
        self._items.append(("br32_u", (0x30, ra, imm10, label)))

    def jb_i(self, ra: int, imm10: int, label: str) -> None:
        assert 0 <= imm10 <= 1023
        self._items.append(("br32_u", (0x33, ra, imm10, label)))

    def jae_i(self, ra: int, imm10: int, label: str) -> None:
        assert 0 <= imm10 <= 1023
        self._items.append(("br32_u", (0x32, ra, imm10, label)))

    def assemble(self) -> Tuple[bytes, Dict[str, int]]:
        pc = self.base_va
        self._labels = {}
        for kind, val in self._items:
            if kind == "label":
                self._labels[val] = pc
            elif kind == "raw":
                pc += len(val)
            elif kind == "br9":
                pc += 2
            elif kind in ("goto23", "call23", "br32_u"):
                pc += 4
        out = bytearray()
        pc = self.base_va
        for kind, val in self._items:
            if kind == "label":
                continue
            if kind == "raw":
                out.extend(val)
                pc += len(val)
            elif kind == "br9":
                is_nz, ral, lbl = val
                disp = self._labels[lbl] - (pc + 2)
                assert disp % 2 == 0 and -256 <= disp <= 254, f"br9 out of range: {disp} to {lbl}"
                imm0812 = (disp >> 1) & 0x1F
                imm0406 = (disp >> 6) & 7
                w0 = (2 << 13) | (imm0812 << 8) | (is_nz << 7) | (imm0406 << 4) | ral
                out.extend(struct.pack("<H", w0))
                pc += 2
            elif kind in ("goto23", "call23"):
                disp = self._labels[val] - (pc + 4)
                assert disp % 2 == 0
                imm1631 = (disp >> 1) & 0xFFFF
                imm0005 = (disp >> 17) & 0x3F
                op612 = 0x2B if kind == "goto23" else 0x2A
                w0 = (7 << 13) | (op612 << 6) | imm0005
                out.extend(struct.pack("<HH", w0, imm1631))
                pc += 4
            elif kind == "br32_u":
                op712, ra, imm10, lbl = val
                disp = self._labels[lbl] - (pc + 4)
                assert disp % 2 == 0 and -512 <= disp <= 510, f"br32_u out of range: {disp} to {lbl}"
                s9 = (disp >> 1) & 0x1FF
                w0 = (7 << 13) | (op712 << 7) | (((imm10 >> 7) & 7) << 4) | (ra & 0xF)
                w1 = ((imm10 & 0x7F) << 9) | s9
                out.extend(struct.pack("<HH", w0, w1))
                pc += 4
        return bytes(out), dict(self._labels)


def build_pi32v2_elf32(code: bytes, entry_va: int = 0x00010000, base_va: int = 0x00010000) -> bytes:
    """Wrap assembled Pi32v2 machine code in a valid ELF32 little-endian EM_PI32V2 (0xF1) image."""
    ehdr_sz = 52
    phdr_sz = 32
    code_off = 0x100
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8,
        2,              # ET_EXEC
        EM_PI32V2,      # 0xF1 (241) JieLi Pi32v2
        1,              # EV_CURRENT
        entry_va,
        ehdr_sz,        # e_phoff
        0,              # e_shoff
        0x00020000,     # e_flags (Pi32v2 ABI)
        ehdr_sz,
        phdr_sz,
        1,              # e_phnum
        0, 0, 0,
    )
    phdr = struct.pack(
        "<IIIIIIII",
        1,              # PT_LOAD
        code_off,
        base_va,
        base_va,
        len(code),
        len(code),
        5,              # PF_R | PF_X
        0x1000,
    )
    pad = b"\x00" * (code_off - len(ehdr) - len(phdr))
    return ehdr + phdr + pad + code


def load_pi32v2_elf32(elf_bytes: bytes, name: str = "pi32v2_firmware.elf") -> LoadedDriver:
    """Parse an ELF32 little-endian EM_PI32V2 (0xF1) image into a LoadedDriver."""
    if len(elf_bytes) < 52 or elf_bytes[:4] != b"\x7fELF":
        raise ValueError("Not an ELF image")
    e_machine = struct.unpack_from("<H", elf_bytes, 18)[0]
    if e_machine != EM_PI32V2:
        raise ValueError(f"Expected EM_PI32V2 (0x{EM_PI32V2:02x}), got 0x{e_machine:04x}")
    entry_va = struct.unpack_from("<I", elf_bytes, 24)[0]
    e_phoff = struct.unpack_from("<I", elf_bytes, 28)[0]
    e_phentsize = struct.unpack_from("<H", elf_bytes, 42)[0]
    e_phnum = struct.unpack_from("<H", elf_bytes, 44)[0]
    secs: List[SectionInfo] = []
    segs: List[Tuple[int, bytes]] = []
    min_va = 0xFFFFFFFF
    max_va = 0
    for i in range(e_phnum):
        p_type, p_off, p_vaddr, _, p_filesz, p_memsz, p_flags, _ = struct.unpack_from(
            "<IIIIIIII", elf_bytes, e_phoff + i * e_phentsize
        )
        if p_type != 1 or p_filesz == 0:
            continue
        seg = elf_bytes[p_off:p_off + p_filesz]
        min_va = min(min_va, p_vaddr)
        max_va = max(max_va, p_vaddr + max(p_filesz, p_memsz))
        chars = IMAGE_SCN_MEM_READ | (IMAGE_SCN_MEM_EXECUTE if (p_flags & 1) else 0)
        secs.append(
            SectionInfo(
                name=f".text{i}" if i else ".text",
                vaddr=p_vaddr,
                vsize=max(p_filesz, p_memsz),
                raw_size=p_filesz,
                characteristics=chars,
            )
        )
        segs.append((p_vaddr, seg))
    image = bytearray(max_va - min_va)
    for vaddr, seg in segs:
        image[vaddr - min_va:vaddr - min_va + len(seg)] = seg
    return LoadedDriver(
        name=name,
        source_path=name,
        sha256=hashlib.sha256(elf_bytes).hexdigest(),
        raw_size=len(elf_bytes),
        fmt="ELF32_PI32V2",
        arch="pi32v2",
        image_base=min_va,
        entry_va=entry_va,
        image=image,
        sections=secs,
        exports={"entry": entry_va},
    )


# =============================================================================
# 4. Recursive-Descent CFG Discovery & Strict Fail-Closed C Lifter
# =============================================================================

def discover_pi32v2_blocks(
    drv: LoadedDriver,
    extra_entries: Sequence[int] = (),
) -> Dict[int, List[Pi32v2Insn]]:
    """Recursive-descent basic-block discovery across variable-length 16/32/48-bit Pi32v2 code."""
    img = bytes(drv.image)
    base = drv.image_base

    def find_slice(va: int) -> Optional[Tuple[bytes, int]]:
        off = va - base
        if 0 <= off < len(img):
            return img, off
        return None

    work: List[int] = [drv.entry_va] + list(extra_entries)
    leaders: Set[int] = set(work)
    decoded_at: Dict[int, Pi32v2Insn] = {}
    visited: Set[int] = set()

    while work:
        cur = work.pop()
        if cur in visited:
            continue
        while cur not in visited:
            sl = find_slice(cur)
            if sl is None:
                break
            data, off = sl
            insn = decode_pi32v2_insn(data, off, cur)
            visited.add(cur)
            decoded_at[cur] = insn
            nxt = cur + insn.size
            if insn.is_call:
                if insn.target is not None:
                    leaders.add(insn.target)
                    work.append(insn.target)
                leaders.add(nxt)
                cur = nxt
            elif insn.is_branch:
                if insn.target is not None:
                    leaders.add(insn.target)
                    work.append(insn.target)
                if not insn.is_uncond:
                    leaders.add(nxt)
                    work.append(nxt)
                break
            elif insn.is_ret:
                break
            else:
                cur = nxt

    blocks: Dict[int, List[Pi32v2Insn]] = {}
    for start in sorted(leaders):
        if start not in decoded_at:
            continue
        blk: List[Pi32v2Insn] = []
        pc = start
        while pc in decoded_at:
            insn = decoded_at[pc]
            blk.append(insn)
            nxt = pc + insn.size
            if insn.is_branch or insn.is_call or insn.is_ret or (nxt in leaders):
                break
            pc = nxt
        blocks[start] = blk
    return blocks


def _emit_single_c(insn: Pi32v2Insn, ind: str = "    ") -> List[str]:
    op = insn.op
    a = insn.args
    if op == "nop":
        return [f"{ind}(void)0;"]
    if op == "idle":
        return [f"{ind}cpu->halted = 1; return;"]
    if op == "rts":
        return [f"{ind}cpu->pc = cpu->rets; if (cpu->pc == 0xDEAD0000u) {{ cpu->halted = 1; }} return;"]
    if op == "rti":
        return [f"{ind}cpu->pc = cpu->reti; cpu->halted = 1; return;"]
    if op == "mov_imm":
        return [f"{ind}cpu->r[{a[0]}] = 0x{a[1]:08x}u;"]
    if op == "movl":
        return [f"{ind}cpu->r[{a[0]}] = (cpu->r[{a[0]}] & 0xFFFF0000u) | 0x{a[1]:04x}u;"]
    if op == "movh":
        return [f"{ind}cpu->r[{a[0]}] = (cpu->r[{a[0]}] & 0x0000FFFFu) | (0x{a[1]:04x}u << 16);"]
    if op == "mov_rr":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}];"]
    if op == "mov_pair":
        return [f"{ind}pi32v2_set_pair(cpu, {a[0]}u, pi32v2_get_pair(cpu, {a[1]}u));"]
    if op == "add_rr":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)(cpu->r[{a[0]}] + cpu->r[{a[1]}]);"]
    if op == "mul_rr":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)(cpu->r[{a[0]}] * cpu->r[{a[1]}]);"]
    if op == "add_rrr":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)(cpu->r[{a[1]}] + cpu->r[{a[2]}]);"]
    if op == "sub_rrr":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)(cpu->r[{a[1]}] - cpu->r[{a[2]}]);"]
    if op == "mul_rrr":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)(cpu->r[{a[1]}] * cpu->r[{a[2]}]);"]
    if op == "add_ri":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)(cpu->r[{a[1]}] + (uint32_t)(int32_t)({a[2]}));"]
    if op == "add_sp":
        return [f"{ind}cpu->sp = (uint32_t)(cpu->sp + (uint32_t)(int32_t)({a[0]}));"]
    if op == "and_ri":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] & 0x{a[2]:x}u;"]
    if op == "or_rr":
        return [f"{ind}cpu->r[{a[0]}] |= cpu->r[{a[1]}];"]
    if op == "xor_rr":
        return [f"{ind}cpu->r[{a[0]}] ^= cpu->r[{a[1]}];"]
    if op == "and_rr":
        return [f"{ind}cpu->r[{a[0]}] &= cpu->r[{a[1]}];"]
    if op == "not_rr":
        return [f"{ind}cpu->r[{a[0]}] = ~cpu->r[{a[1]}];"]
    if op == "or_rrr":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] | cpu->r[{a[2]}];"]
    if op == "xor_rrr":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] ^ cpu->r[{a[2]}];"]
    if op == "and_rrr":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] & cpu->r[{a[2]}];"]
    if op == "andn_rrr":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] & ~cpu->r[{a[2]}];"]
    if op == "uxtb":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] & 0xFFu;"]
    if op == "sxtb":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)(int32_t)(int8_t)(cpu->r[{a[1]}] & 0xFFu);"]
    if op == "uxth":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] & 0xFFFFu;"]
    if op == "sxth":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)(int32_t)(int16_t)(cpu->r[{a[1]}] & 0xFFFFu);"]
    if op in ("lsl_rr", "qasl_rr"):
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[0]}] << (cpu->r[{a[1]}] & 31u);"]
    if op == "lsr_rr":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[0]}] >> (cpu->r[{a[1]}] & 31u);"]
    if op == "qasr_rr":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)((int32_t)cpu->r[{a[0]}] >> (cpu->r[{a[1]}] & 31u));"]
    if op in ("lsl_ri", "qasl_ri"):
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] << ({a[2]}u & 31u);"]
    if op == "lsr_ri":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] >> ({a[2]}u & 31u);"]
    if op == "qasr_ri":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)((int32_t)cpu->r[{a[1]}] >> ({a[2]}u & 31u));"]
    if op == "lsl_rrr":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] << (cpu->r[{a[2]}] & 31u);"]
    if op == "lsr_rrr":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] >> (cpu->r[{a[2]}] & 31u);"]
    if op == "qasr_rrr":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)((int32_t)cpu->r[{a[1]}] >> (cpu->r[{a[2]}] & 31u));"]
    if op == "mul64_s":
        return [
            f"{ind}pi32v2_set_pair(cpu, {a[0]}u, (uint64_t)((int64_t)(int32_t)cpu->r[{a[1]}] * (int64_t)(int32_t)cpu->r[{a[2]}]));",
            f"{ind}cpu->mac_ops++;",
        ]
    if op == "mul64_u":
        return [
            f"{ind}pi32v2_set_pair(cpu, {a[0]}u, (uint64_t)cpu->r[{a[1]}] * (uint64_t)cpu->r[{a[2]}]);",
            f"{ind}cpu->mac_ops++;",
        ]
    if op == "mac64_s":
        return [
            f"{ind}pi32v2_set_pair(cpu, {a[0]}u, (uint64_t)((int64_t)pi32v2_get_pair(cpu, {a[0]}u) + (int64_t)(int32_t)cpu->r[{a[1]}] * (int64_t)(int32_t)cpu->r[{a[2]}]));",
            f"{ind}cpu->mac_ops++;",
        ]
    if op == "mac64_u":
        return [
            f"{ind}pi32v2_set_pair(cpu, {a[0]}u, pi32v2_get_pair(cpu, {a[0]}u) + (uint64_t)cpu->r[{a[1]}] * (uint64_t)cpu->r[{a[2]}]);",
            f"{ind}cpu->mac_ops++;",
        ]
    if op == "lsr64_i":
        return [f"{ind}pi32v2_set_pair(cpu, {a[0]}u, pi32v2_get_pair(cpu, {a[0]}u) >> ({a[1]}u & 63u));"]
    if op == "lsl64_i":
        return [f"{ind}pi32v2_set_pair(cpu, {a[0]}u, pi32v2_get_pair(cpu, {a[0]}u) << ({a[1]}u & 63u));"]
    if op == "lw_post":
        return [
            f"{ind}{{ uint32_t _a = cpu->r[{a[1]}]; cpu->r[{a[0]}] = janus_mem_r32(cpu->bus, _a); cpu->r[{a[1]}] = (uint32_t)(_a + (uint32_t)(int32_t)({a[2]})); }}",
        ]
    if op == "sw_post":
        return [
            f"{ind}{{ uint32_t _a = cpu->r[{a[1]}]; janus_mem_w32(cpu->bus, _a, cpu->r[{a[0]}]); cpu->r[{a[1]}] = (uint32_t)(_a + (uint32_t)(int32_t)({a[2]})); }}",
        ]
    if op == "lw_off":
        return [f"{ind}cpu->r[{a[0]}] = janus_mem_r32(cpu->bus, (uint32_t)(cpu->r[{a[1]}] + (uint32_t)(int32_t)({a[2]})));"]
    if op == "sw_off":
        return [f"{ind}janus_mem_w32(cpu->bus, (uint32_t)(cpu->r[{a[1]}] + (uint32_t)(int32_t)({a[2]})), cpu->r[{a[0]}]);"]
    if op == "lhz_off":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)janus_mem_r16(cpu->bus, (uint32_t)(cpu->r[{a[1]}] + (uint32_t)(int32_t)({a[2]})));"]
    if op == "lbz_off":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)janus_mem_r8(cpu->bus, (uint32_t)(cpu->r[{a[1]}] + (uint32_t)(int32_t)({a[2]})));"]
    if op == "lw_idx":
        return [f"{ind}cpu->r[{a[0]}] = janus_mem_r32(cpu->bus, (uint32_t)(cpu->r[{a[1]}] + (cpu->r[{a[2]}] << {a[3]}u)));"]
    if op == "sw_imm":
        return [f"{ind}janus_mem_w32(cpu->bus, (uint32_t)(cpu->r[{a[1]}] + {a[2]}u), {a[0]}u);"]
    if op == "if_eq_i":
        return [
            f"{ind}cpu->cres = ((int32_t)cpu->r[{a[0]}] == (int32_t)({a[1]})) ? 1u : 0u;",
            f"{ind}cpu->if_then = {a[2]}u; cpu->if_else = {a[3]}u; cpu->if_ops++;",
        ]
    if op == "jz":
        return [f"{ind}if (cpu->r[{a[0]}] == 0u) {{ cpu->pc = 0x{a[1]:08x}u; return; }}"]
    if op == "jnz":
        return [f"{ind}if (cpu->r[{a[0]}] != 0u) {{ cpu->pc = 0x{a[1]:08x}u; return; }}"]
    if op == "je_i":
        return [f"{ind}if (cpu->r[{a[0]}] == {a[1]}u) {{ cpu->pc = 0x{a[2]:08x}u; return; }}"]
    if op == "jne_i":
        return [f"{ind}if (cpu->r[{a[0]}] != {a[1]}u) {{ cpu->pc = 0x{a[2]:08x}u; return; }}"]
    if op == "ja_i":
        return [f"{ind}if (cpu->r[{a[0]}] > {a[1]}u) {{ cpu->pc = 0x{a[2]:08x}u; return; }}"]
    if op == "jae_i":
        return [f"{ind}if (cpu->r[{a[0]}] >= {a[1]}u) {{ cpu->pc = 0x{a[2]:08x}u; return; }}"]
    if op == "jb_i":
        return [f"{ind}if (cpu->r[{a[0]}] < {a[1]}u) {{ cpu->pc = 0x{a[2]:08x}u; return; }}"]
    if op == "goto_rel":
        return [f"{ind}cpu->pc = 0x{a[0]:08x}u; return;"]
    if op == "goto_reg":
        return [f"{ind}cpu->pc = cpu->r[{a[0]}]; return;"]
    if op == "call_rel":
        return [f"{ind}cpu->rets = 0x{insn.va + insn.size:08x}u; cpu->pc = 0x{a[0]:08x}u; return;"]
    if op == "call_reg":
        return [f"{ind}cpu->rets = 0x{insn.va + insn.size:08x}u; cpu->pc = cpu->r[{a[0]}]; return;"]
    raise UnsupportedInstructionError(f"Unhandled Pi32v2 IR op {op} at 0x{insn.va:08x}")


def lift_pi32v2_driver(
    drv: LoadedDriver,
    prefix: str = "pi32v2",
    include_runtime: bool = True,
    max_dispatch_steps: int = 200000,
    extra_entries: Sequence[int] = (),
) -> Tuple[LiftResult, str]:
    """Lift a Zhuhai JieLi Pi32v2 binary strictly into portable C (zero unsupported opcodes)."""
    blocks = discover_pi32v2_blocks(drv, extra_entries=extra_entries)
    total_insns = sum(len(b) for b in blocks.values())
    lines: List[str] = []
    if include_runtime:
        lines.append(RUNTIME_HEADER)
        lines.append(PI32V2_RUNTIME_C)

    lines.append(f"/* Lifted Zhuhai JieLi Pi32v2 (EM_PI32V2=0xF1): {len(blocks)} blocks, {total_insns} insns */")
    for bva in sorted(blocks.keys()):
        lines.append(f"static void {prefix}_bb_{bva:08x}(janus_pi32v2_cpu_t *cpu);")
    lines.append("")

    for bva in sorted(blocks.keys()):
        blk = blocks[bva]
        lines.append(f"static void {prefix}_bb_{bva:08x}(janus_pi32v2_cpu_t *cpu) {{")
        for insn in blk:
            hx = insn.raw.hex()
            lines.append(f"    /* 0x{insn.va:08x}: {hx:<12s}  {insn.mnemonic} */")
            lines.append("    cpu->insn_count++;")
            if insn.op == "parallel":
                first, second = insn.args
                lines.append("    if (pi32v2_cond_exec(cpu)) {")
                lines.append("        uint32_t _snap[16];")
                lines.append("        for (int _k = 0; _k < 16; _k++) _snap[_k] = cpu->r[_k];")
                lines.append("        janus_pi32v2_cpu_t _t1 = *cpu; janus_pi32v2_cpu_t _t2 = *cpu;")
                # Evaluate both parallel instructions on the pre-bundle register snapshot
                for ln in _emit_single_c(first, "        "):
                    lines.append(ln.replace("cpu->", "_t1."))
                for ln in _emit_single_c(second, "        "):
                    lines.append(ln.replace("cpu->", "_t2."))
                lines.append("        for (int _k = 0; _k < 16; _k++) {")
                lines.append("            if (_t1.r[_k] != _snap[_k]) cpu->r[_k] = _t1.r[_k];")
                lines.append("            if (_t2.r[_k] != _snap[_k]) cpu->r[_k] = _t2.r[_k];")
                lines.append("        }")
                lines.append("        cpu->para_ops++;")
                lines.append("    }")
            elif insn.op == "if_eq_i":
                lines.extend(_emit_single_c(insn, "    "))
            else:
                lines.append("    if (pi32v2_cond_exec(cpu)) {")
                lines.extend(_emit_single_c(insn, "        "))
                lines.append("    }")
        last = blk[-1]
        if not (last.is_uncond or last.is_ret or last.is_call):
            lines.append(f"    cpu->pc = 0x{last.va + last.size:08x}u;")
        lines.append("}")
        lines.append("")

    # Strict CFI basic-block dispatcher (compatible with universal --harden)
    lines.append(f"static int {prefix}_dispatch(janus_pi32v2_cpu_t *cpu) {{")
    lines.append(f"    for (uint32_t _step = 0u; _step < {int(max_dispatch_steps)}u && !cpu->halted; _step++) {{")
    lines.append("        switch (cpu->pc) {")
    for bva in sorted(blocks.keys()):
        lines.append(f"            case 0x{bva:08x}u: {prefix}_bb_{bva:08x}(cpu); break;")
    lines.append("            default: if (cpu->bus) cpu->bus->trap_count++; cpu->halted = 1; return -13;")
    lines.append("        }")
    lines.append("    }")
    lines.append("    return cpu->halted ? 0 : -15;")
    lines.append("}")
    lines.append("")

    c_src = "\n".join(lines)
    res = LiftResult(
        c_source=c_src,
        prefix=prefix,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="pi32v2",
        entry_va=drv.entry_va,
        block_count=len(blocks),
        insn_count=total_insns,
        discovered_vas=sorted(blocks.keys()),
        import_names=[],
        vmm_services=[],
        unsupported=[],
    )
    return res, c_src


# =============================================================================
# 5. Independent Pure-Python Reference CPU (for Differential Verification)
# =============================================================================

class Pi32v2RefCPU:
    """Independent pure-Python reference interpreter for Zhuhai JieLi Pi32v2."""

    def __init__(
        self,
        code: bytes,
        base_va: int = 0x00010000,
        mmio_read: Optional[Callable[[int], int]] = None,
        mmio_write: Optional[Callable[[int, int], None]] = None,
    ) -> None:
        self.code = code
        self.base_va = base_va
        self.ram: Dict[int, int] = {}
        self.mmio_read = mmio_read
        self.mmio_write = mmio_write
        self.r = [0] * 16
        self.rets = 0xDEAD0000
        self.reti = 0xDEAD0000
        self.sp = 0x0100F000
        self.pc = base_va
        self.cres = 0
        self.if_then = 0
        self.if_else = 0
        self.halted = False
        self.mac_ops = 0
        self.para_ops = 0
        self.if_ops = 0

    def r32(self, addr: int) -> int:
        addr = _u32(addr)
        if addr >= 0xE0000000 and self.mmio_read is not None:
            return _u32(self.mmio_read(addr))
        return _u32(self.ram.get(addr, 0))

    def w32(self, addr: int, val: int) -> None:
        addr = _u32(addr)
        val = _u32(val)
        if addr >= 0xE0000000 and self.mmio_write is not None:
            self.mmio_write(addr, val)
            return
        self.ram[addr] = val

    def get_pair(self, p: int) -> int:
        lo = (p & 7) << 1
        return (self.r[lo + 1] << 32) | self.r[lo]

    def set_pair(self, p: int, v: int) -> None:
        lo = (p & 7) << 1
        v = _u64(v)
        self.r[lo] = v & 0xFFFFFFFF
        self.r[lo + 1] = (v >> 32) & 0xFFFFFFFF

    def _cond(self) -> bool:
        if self.if_then > 0:
            self.if_then -= 1
            return self.cres != 0
        if self.if_else > 0:
            self.if_else -= 1
            return self.cres == 0
        return True

    def _exec_one(self, insn: Pi32v2Insn, regs: List[int]) -> Optional[int]:
        op = insn.op
        a = insn.args
        if op == "nop":
            return None
        if op == "idle":
            self.halted = True
            return self.pc
        if op == "rts":
            if self.rets == 0xDEAD0000:
                self.halted = True
            return self.rets
        if op == "mov_imm":
            regs[a[0]] = _u32(a[1])
        elif op == "movl":
            regs[a[0]] = (regs[a[0]] & 0xFFFF0000) | (a[1] & 0xFFFF)
        elif op == "movh":
            regs[a[0]] = (regs[a[0]] & 0xFFFF) | ((a[1] & 0xFFFF) << 16)
        elif op == "mov_rr":
            regs[a[0]] = regs[a[1]]
        elif op == "add_rr":
            regs[a[0]] = _u32(regs[a[0]] + regs[a[1]])
        elif op == "mul_rr":
            regs[a[0]] = _u32(regs[a[0]] * regs[a[1]])
        elif op == "add_rrr":
            regs[a[0]] = _u32(regs[a[1]] + regs[a[2]])
        elif op == "sub_rrr":
            regs[a[0]] = _u32(regs[a[1]] - regs[a[2]])
        elif op == "mul_rrr":
            regs[a[0]] = _u32(regs[a[1]] * regs[a[2]])
        elif op == "add_ri":
            regs[a[0]] = _u32(regs[a[1]] + a[2])
        elif op == "and_ri":
            regs[a[0]] = regs[a[1]] & a[2]
        elif op == "or_rrr":
            regs[a[0]] = regs[a[1]] | regs[a[2]]
        elif op == "xor_rrr":
            regs[a[0]] = regs[a[1]] ^ regs[a[2]]
        elif op == "and_rrr":
            regs[a[0]] = regs[a[1]] & regs[a[2]]
        elif op in ("lsl_ri", "qasl_ri"):
            regs[a[0]] = _u32(regs[a[1]] << (a[2] & 31))
        elif op == "lsr_ri":
            regs[a[0]] = _u32(regs[a[1]]) >> (a[2] & 31)
        elif op == "qasr_ri":
            regs[a[0]] = _u32(_s32(regs[a[1]]) >> (a[2] & 31))
        elif op == "mul64_s":
            p = _u64(_s32(regs[a[1]]) * _s32(regs[a[2]]))
            lo = (a[0] & 7) << 1
            regs[lo] = p & 0xFFFFFFFF
            regs[lo + 1] = (p >> 32) & 0xFFFFFFFF
            self.mac_ops += 1
        elif op == "mac64_s":
            lo = (a[0] & 7) << 1
            cur64 = _sext((regs[lo + 1] << 32) | regs[lo], 64)
            p = _u64(cur64 + _s32(regs[a[1]]) * _s32(regs[a[2]]))
            regs[lo] = p & 0xFFFFFFFF
            regs[lo + 1] = (p >> 32) & 0xFFFFFFFF
            self.mac_ops += 1
        elif op == "lsr64_i":
            lo = (a[0] & 7) << 1
            v = ((regs[lo + 1] << 32) | regs[lo]) >> (a[1] & 63)
            regs[lo] = v & 0xFFFFFFFF
            regs[lo + 1] = (v >> 32) & 0xFFFFFFFF
        elif op == "lw_off":
            regs[a[0]] = self.r32(regs[a[1]] + a[2])
        elif op == "sw_off":
            self.w32(regs[a[1]] + a[2], regs[a[0]])
        elif op == "lw_idx":
            regs[a[0]] = self.r32(regs[a[1]] + (regs[a[2]] << a[3]))
        elif op == "if_eq_i":
            self.cres = 1 if _s32(regs[a[0]]) == a[1] else 0
            self.if_then = a[2]
            self.if_else = a[3]
            self.if_ops += 1
        elif op == "jz":
            if regs[a[0]] == 0:
                return a[1]
        elif op == "jnz":
            if regs[a[0]] != 0:
                return a[1]
        elif op == "je_i":
            if regs[a[0]] == a[1]:
                return a[2]
        elif op == "jb_i":
            if regs[a[0]] < a[1]:
                return a[2]
        elif op == "jae_i":
            if regs[a[0]] >= a[1]:
                return a[2]
        elif op == "goto_rel":
            return a[0]
        elif op == "call_rel":
            self.rets = insn.va + insn.size
            return a[0]
        else:
            raise UnsupportedInstructionError(f"RefCPU unhandled op {op}")
        return None

    def run(self, max_steps: int = 50000) -> int:
        steps = 0
        while not self.halted and steps < max_steps:
            off = self.pc - self.base_va
            insn = decode_pi32v2_insn(self.code, off, self.pc)
            steps += 1
            nxt_pc = self.pc + insn.size
            if insn.op == "parallel":
                if self._cond():
                    first, second = insn.args
                    snap = list(self.r)
                    r1 = list(snap)
                    r2 = list(snap)
                    self._exec_one(first, r1)
                    self._exec_one(second, r2)
                    for k in range(16):
                        if r1[k] != snap[k]:
                            self.r[k] = r1[k]
                        if r2[k] != snap[k]:
                            self.r[k] = r2[k]
                    self.para_ops += 1
                self.pc = nxt_pc
            elif insn.op == "if_eq_i":
                self._exec_one(insn, self.r)
                self.pc = nxt_pc
            else:
                if self._cond():
                    jump_tgt = self._exec_one(insn, self.r)
                    self.pc = jump_tgt if jump_tgt is not None else nxt_pc
                else:
                    self.pc = nxt_pc
        return steps
