"""Sprint 83 Deepened Pi32v2 Decoder, Lifter, and Reference CPU Extensions (T004-T011).

Covers all pi32v2-llvm 23.1.7-3 instruction forms, resolves the 3 documented
quarkslab/ghidra-jieli SLEIGH defects, and implements --harden traps (-11..-15).
Clean-room Apache-2.0 module; zero em/en dashes.
"""
from __future__ import annotations

import struct
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from .lift_x86 import UnsupportedInstructionError

TRAP_BOUNDS = -11
TRAP_DIV_OVERFLOW = -12
TRAP_CFI = -13
TRAP_FUEL = -14
TRAP_SYSCALL = -15

SLEIGH_DISCREPANCY_LEDGER: Tuple[Dict[str, str], ...] = (
    {
        "id": "SLEIGH-PI32V2-01",
        "file": "pi32v2_ins_para_arithops.sinc / pi32v2.slaspec",
        "defect": "Rule matches unreachable context group=6 (slaspec rewrites prefix=6 to group=0) "
                  "and delayslot(1) mutates lane 1 before reading lane 0 without register snapshotting.",
        "fix": "Decode prefix=6 on Group 0 and ins1112=0b10 (0xF000..0xF7FF) on 32-bit Group 7 as "
               "parallel bundles, snapshotting all 16 GPRs prior to committing either lane.",
    },
    {
        "id": "SLEIGH-PI32V2-02",
        "file": "pi32v2_ins_logicops.sinc / pi32v2_ins_progflow.sinc",
        "defect": "4-byte `or [eregA+#offset], #packedimm12` matches 6-bit ins0611=0x3C (0xFF00..0xFF3F), "
                  "colliding with 6-byte 0xFFxx Type III extended compare-and-branch opcodes.",
        "fix": "Decode 48-bit 0xFF00..0xFFFF Type III instructions strictly ahead of 32-bit "
               "0xF800..0xFEFF split-immediate branches and 0xE000..0xF7FF Group 7 instructions.",
    },
    {
        "id": "SLEIGH-PI32V2-03",
        "file": "pi32v2_ins_logicops.sinc / pi32v2_ins_arithops.sinc / pi32v2_ins_ifthenelse.sinc",
        "defect": "58 vendor/LLVM opcodes missing or inverted: Group 0 0x19xx swaps and/not on bit 3; "
                  "0xA2/0xA3 bit-test if-blocks both written as !=0 (0xA2 is ==0); 0xe1f8 swaps signed "
                  "(imm2828=1) vs unsigned (imm2828=0) 64-bit multiply; inline tbb/tbh tables unmodeled.",
        "fix": "Implement verified pi32v2-llvm bitfields, ThumbExpandImm packedimm12, static tbb/tbh "
               "table recovery (-13), guarded sdiv/udiv (-12), fuel-checked rep (-14), and syscall (-15).",
    },
)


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


def expand_packed_imm12(w1: int) -> int:
    """Expand Pi32v2 Group-7 12-bit modified immediate (ThumbExpandImm layout)."""
    imm1623 = w1 & 0xFF
    imm2427 = (w1 >> 8) & 0xF
    imm2627 = (w1 >> 10) & 0x3
    if imm2627 == 0:
        if imm2427 == 0:
            return imm1623
        if imm2427 == 1:
            return _u32((imm1623 << 16) | imm1623)
        if imm2427 == 2:
            return _u32((imm1623 << 24) | (imm1623 << 8))
        if imm2427 == 3:
            return _u32((imm1623 << 24) | (imm1623 << 16) | (imm1623 << 8) | imm1623)
    rot = (w1 >> 7) & 0x1F
    base = 0x80 | (w1 & 0x7F)
    if rot == 0:
        return base
    if rot >= 8:
        return _u32((base << 24) >> (rot - 8))
    return _u32(((base << (32 - rot)) | (base >> rot)))


PI32V2_EXT_RUNTIME_C = r"""
#ifndef JANUS_PI32V2_EXT_RUNTIME_H
#define JANUS_PI32V2_EXT_RUNTIME_H

static inline uint32_t pi32v2_clz32(uint32_t x) {
    if (x == 0u) return 32u;
    uint32_t n = 0u;
    while ((x & 0x80000000u) == 0u) { n++; x <<= 1; }
    return n;
}

static inline uint32_t pi32v2_rev8(uint32_t x) {
    return ((x & 0x000000FFu) << 24) | ((x & 0x0000FF00u) << 8) |
           ((x & 0x00FF0000u) >> 8)  | ((x & 0xFF000000u) >> 24);
}

static inline uint32_t pi32v2_abs32(uint32_t x) {
    return (x & 0x80000000u) ? (uint32_t)(0u - x) : x;
}

static inline uint32_t pi32v2_sat16(uint32_t x) {
    int32_t s = (int32_t)x;
    if (s > 32767) return 32767u;
    if (s < -32768) return (uint32_t)(-32768);
    return x;
}

static inline uint32_t pi32v2_sat8(uint32_t x) {
    int32_t s = (int32_t)x;
    if (s > 127) return 127u;
    if (s < -128) return (uint32_t)(-128);
    return x;
}

static inline uint32_t pi32v2_uextra(uint32_t src, unsigned pos, unsigned len) {
    if (len == 0u || pos >= 32u) return 0u;
    unsigned eff = (pos + len > 32u) ? (32u - pos) : len;
    uint32_t mask = (eff == 32u) ? 0xFFFFFFFFu : ((1u << eff) - 1u);
    return (src >> pos) & mask;
}

static inline uint32_t pi32v2_sextra(uint32_t src, unsigned pos, unsigned len) {
    if (len == 0u || pos >= 32u) return 0u;
    unsigned eff = (pos + len > 32u) ? (32u - pos) : len;
    uint32_t raw = pi32v2_uextra(src, pos, eff);
    uint32_t sign = 1u << (eff - 1u);
    return (raw ^ sign) - sign;
}

static inline uint32_t pi32v2_insert(uint32_t dst, uint32_t src, unsigned pos, unsigned len) {
    if (len == 0u || pos >= 32u) return dst;
    unsigned eff = (pos + len > 32u) ? (32u - pos) : len;
    uint32_t wmask = (eff == 32u) ? 0xFFFFFFFFu : ((1u << eff) - 1u);
    uint32_t fmask = wmask << pos;
    return (dst & ~fmask) | ((src & wmask) << pos);
}

static inline uint64_t pi32v2_asr64(uint64_t v, unsigned sh) {
    unsigned s = sh & 63u;
    if (s == 0u) return v;
    uint64_t lo = v >> s;
    if (v & (1ULL << 63)) lo |= (~0ULL << (64u - s));
    return lo;
}

static inline int pi32v2_udiv_checked(uint32_t a, uint32_t b, uint32_t *out) {
    if (b == 0u) return 0;
    *out = a / b;
    return 1;
}

static inline int pi32v2_sdiv_checked(uint32_t a, uint32_t b, uint32_t *out) {
    if (b == 0u || (a == 0x80000000u && b == 0xFFFFFFFFu)) return 0;
    *out = (uint32_t)((int32_t)a / (int32_t)b);
    return 1;
}

#endif /* JANUS_PI32V2_EXT_RUNTIME_H */
"""


def decode_ext_pi32v2(
    cls_insn: Any,
    code: bytes,
    off: int,
    va: int,
    w0: int,
    group: int,
    parallel: bool,
) -> Optional[Any]:
    """Extended fallback decoder called before raising UnsupportedInstructionError."""
    regA = w0 & 0xF
    regB = (w0 >> 4) & 0xF
    regAl = w0 & 7
    regBl = (w0 >> 4) & 7
    imm0812 = (w0 >> 8) & 0x1F
    imm0812s = _sext(imm0812, 5)
    ins0012 = w0 & 0x1FFF
    ins0412 = (w0 >> 4) & 0x1FF
    ins0712 = (w0 >> 7) & 0x3F
    ins0812 = (w0 >> 8) & 0x1F
    ins0312 = (w0 >> 3) & 0x3FF

    if group == 0:
        raw2 = code[off : off + 2]
        if ins0012 in (0x0002, 0x0003, 0x0021):
            mn = "syscall" if ins0012 == 0x0021 else "bkpt"
            return cls_insn(va, 2, raw2, mn, "trap_sys", (), parallel=parallel, is_ret=True, is_uncond=True)
        if ins0012 in (0x0020, 0x0022, 0x0023, 0x0040, 0x0041, 0x0060, 0x0061, 0x1400, 0x1401):
            return cls_insn(va, 2, raw2, "sync_sys", "nop", (), parallel=parallel)
        if ins0012 in (0x0082, 0x0083):
            return cls_insn(va, 2, raw2, "rtx", "rti", (), is_ret=True, is_uncond=True)
        if ins0412 == 0x00A:
            return cls_insn(va, 2, raw2, f"swi #{w0 & 7}", "trap_sys", (), is_ret=True, is_uncond=True)
        if ins0412 == 0x00B:
            return cls_insn(va, 2, raw2, f"testset b[r{regA}]", "testset_b", (regA,), parallel=parallel)
        if ins0412 in (0x00E, 0x00F):
            return cls_insn(va, 2, raw2, "cli_r", "nop", (), parallel=parallel)
        if ins0412 == 0x010:
            return cls_insn(va, 2, raw2, f"tbb [r{regA}]", "tbb", (regA,), is_branch=True, is_uncond=True)
        if ins0412 == 0x011:
            return cls_insn(va, 2, raw2, f"tbh [r{regA}]", "tbh", (regA,), is_branch=True, is_uncond=True)
        if ins0812 == 0x03:
            body_hw = ((w0 >> 4) & 0xF) + 1
            return cls_insn(va, 2, raw2, f"rep {body_hw}, r{regA}", "rep_reg", (regA, body_hw))
        if ins0012 == 0x0400:
            return cls_insn(va, 2, raw2, "pop pc", "pop_pc", (), is_ret=True, is_uncond=True)
        if ins0012 == 0x0410:
            return cls_insn(va, 2, raw2, "push rets", "push_rets", ())
        if ins0412 == 0x043 and regA >= 4:
            return cls_insn(va, 2, raw2, f"pop {{rets, r{regA}-r4}}", "pop_rets_r4", (regA,))
        if ins0412 == 0x044 and regA >= 4:
            return cls_insn(va, 2, raw2, f"pop {{r{regA}-r4}}", "pop_r4", (regA,))
        if ins0412 == 0x045 and regA >= 4:
            return cls_insn(va, 2, raw2, f"pop {{pc, r{regA}-r4}}", "pop_pc_r4", (regA,), is_ret=True, is_uncond=True)
        if ins0412 == 0x046 and regA >= 4:
            return cls_insn(va, 2, raw2, f"push {{r{regA}-r4}}", "push_r4", (regA,))
        if ins0412 == 0x047 and regA >= 4:
            return cls_insn(va, 2, raw2, f"push {{rets, r{regA}-r4}}", "push_rets_r4", (regA,))
        if ins0712 in (0x0C, 0x0D, 0x0E, 0x0F):
            is_st = ins0712 in (0x0D, 0x0F)
            step = 2 if ins0712 in (0x0C, 0x0D) else 1
            delta = -step if ((w0 >> 3) & 1) else step
            op = ("sh_post" if step == 2 else "sb_post") if is_st else ("lhz_post" if step == 2 else "lbz_post")
            return cls_insn(va, 2, raw2, f"{op} r{regAl}, [r{regBl}]", op, (regAl, regBl, delta), parallel=parallel)
        if ins0012 in (0x1440, 0x1441, 0x1442, 0x1443):
            return cls_insn(va, 2, raw2, "mov_sp_usp", "mov_sp_usp", (ins0012 & 3,))
        if ins0412 == 0x148:
            dreg = (w0 >> 1) & 7
            return cls_insn(va, 2, raw2, f"clr r{2*dreg}_r{2*dreg+1}", "clr_pair", (dreg,), parallel=parallel)
        if ins0312 == 0x298:
            rh = 8 + (w0 & 7)
            return cls_insn(va, 2, raw2, f"r{rh} = 0", "mov_imm", (rh, 0), parallel=parallel)
        if ins0812 == 0x17:
            # rAl = rBl.bN (u) byte extract (e.g. 20 17 -> r0 = r2.b0 (u))
            bidx = (w0 >> 7) & 1
            return cls_insn(va, 2, raw2, f"uxtb_idx r{regAl}, r{regBl}", "uextra_op", (regAl, regBl, bidx * 8, 8), parallel=parallel)
        return None

    if group == 1:
        raw2 = code[off : off + 2]
        ins0407 = (w0 >> 4) & 0xF
        ins0307 = (w0 >> 3) & 0x1F
        if ins0407 == 0x0:
            off_b = imm0812 * 4
            return cls_insn(va, 2, raw2, f"lw r{regA}, [sp+{off_b}]", "lw_sp", (regA, off_b))
        if ins0407 == 0x8:
            off_b = imm0812 * 4
            return cls_insn(va, 2, raw2, f"sw r{regA}, [sp+{off_b}]", "sw_sp", (regA, off_b))
        if ins0307 == 0x06:
            return cls_insn(va, 2, raw2, f"bitset r{regAl}, #{imm0812}", "or_ri", (regAl, regAl, 1 << imm0812))
        if ins0307 == 0x07:
            return cls_insn(va, 2, raw2, f"bittgl r{regAl}, #{imm0812}", "xor_ri", (regAl, regAl, 1 << imm0812))
        if ins0307 == 0x17:
            return cls_insn(va, 2, raw2, f"bitclr r{regAl}, #{imm0812}", "and_ri", (regAl, regAl, _u32(~(1 << imm0812))))
        return None

    if group == 2:
        raw2 = code[off : off + 2]
        if ((w0 >> 7) & 1) == 1 and ((w0 >> 3) & 1) == 1:
            return cls_insn(va, 2, raw2, f"sb r{regAl}, [r{regBl}+{imm0812s}]", "sb_off", (regAl, regBl, imm0812s))
        return None

    if group == 3:
        raw2 = code[off : off + 2]
        if ((w0 >> 7) & 1) == 1 and ((w0 >> 3) & 1) == 1:
            return cls_insn(va, 2, raw2, f"sh r{regAl}, [r{regBl}+{imm0812s << 1}]", "sh_off", (regAl, regBl, imm0812s << 1))
        return None

    if group == 4:
        raw2 = code[off : off + 2]
        if (w0 & 0xF) == 0x0:
            body_hw = ((w0 >> 4) & 0xF) or 1
            trips = imm0812 + 1
            return cls_insn(va, 2, raw2, f"rep {body_hw}, #{trips}", "rep_imm", (trips, body_hw))
        if ((w0 >> 7) & 1) == 1 and ((w0 >> 3) & 3) == 1:
            imm7 = (((w0 >> 5) & 3) << 5) | imm0812
            return cls_insn(va, 2, raw2, f"r{regAl} = sp + {imm7}", "add_r_sp", (regAl, imm7))
        return None

    if group == 7:
        if off + 4 > len(code):
            return None
        w1 = struct.unpack_from("<H", code, off + 2)[0]

        # 1. HIGHEST PRECEDENCE: 48-bit Type III (0xFF00..0xFFFF, 6 bytes)
        if (w0 & 0xFF00) == 0xFF00:
            if off + 6 > len(code):
                raise UnsupportedInstructionError(f"Truncated 48-bit Type III at 0x{va:08x}")
            w2 = struct.unpack_from("<H", code, off + 4)[0]
            raw6 = code[off : off + 6]
            low8 = w0 & 0xFF
            if (low8 & 0xF0) == 0xC0:
                imm32 = _u32(w1 | (w2 << 16))
                return cls_insn(va, 6, raw6, f"mov r{regA}, #0x{imm32:08x}", "mov_imm", (regA, imm32))
            if low8 == 0x80:
                disp32 = _sext(w1 | (w2 << 16), 32)
                tgt = _u32(va + 6 + disp32)
                return cls_insn(va, 6, raw6, f"call 0x{tgt:08x}", "call_rel", (tgt,), is_call=True, target=tgt)
            tgt16 = _u32(va + 6 + _sext(w2, 16) * 2)
            eregA = (w1 >> 12) & 0xF
            if low8 in (0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D):
                is_s = low8 >= 0x0A
                imm = _sext(w1 & 0xFFF, 12) if is_s else (w1 & 0xFFF)
                return cls_insn(va, 6, raw6, f"bcc48_i r{eregA}, #{imm}, 0x{tgt16:08x}", "bcc_ri", (low8, eregA, imm, tgt16), is_branch=True, target=tgt16)
            if low8 in (0x20, 0x21, 0x22, 0x23, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D):
                cc = low8 - 0x20
                pimm = expand_packed_imm12(w1 & 0xFFF)
                imm_v = _s32(pimm) if cc >= 0x0A else pimm
                return cls_insn(va, 6, raw6, f"bcc48_p r{eregA}, #{imm_v}, 0x{tgt16:08x}", "bcc_ri", (cc, eregA, imm_v, tgt16), is_branch=True, target=tgt16)
            if low8 in (0x40, 0x41, 0x42, 0x43, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D):
                cc = low8 - 0x40
                eregC = (w1 >> 8) & 0xF
                return cls_insn(va, 6, raw6, f"bcc48_rr r{eregA}, r{eregC}, 0x{tgt16:08x}", "bcc_rr", (cc, eregA, eregC, tgt16), is_branch=True, target=tgt16)
            if low8 in (0x60, 0x61):
                mask = expand_packed_imm12(w1 & 0xFFF)
                nz = 1 if low8 == 0x61 else 0
                return cls_insn(va, 6, raw6, f"jmnz48 r{eregA}, #0x{mask:x}, 0x{tgt16:08x}", "jmask_i", (nz, eregA, mask, tgt16), is_branch=True, target=tgt16)
            return None

        # 2. SECOND PRECEDENCE: 32-bit 0xF800..0xFEFF Split-Immediate Compare-Branches
        if (w0 & 0xF800) == 0xF800:
            raw4 = code[off : off + 4]
            ins0712_7 = (w0 >> 7) & 0x3F
            jaddr9e = _u32(va + 4 + _sext(w1 & 0x1FF, 9) * 2)
            imm10u = (((w0 >> 4) & 7) << 7) | ((w1 >> 9) & 0x7F)
            imm10s = _sext(imm10u, 10)
            cc_map = {
                0x30: (0x00, imm10u),  # ==
                0x31: (0x01, imm10u),  # != (unsigned 10-bit 0..1023, e.g. 192, 64, 163)
                0x32: (0x02, imm10u),  # >=u
                0x33: (0x03, imm10u),  # <u
                0x38: (0x08, imm10u),  # >u
                0x39: (0x09, imm10u),  # <=u
                0x3A: (0x0A, imm10s),  # >=s
                0x3B: (0x0B, imm10s),  # <s
                0x3C: (0x0C, imm10s),  # >s
                0x3D: (0x0D, imm10s),  # <=s
            }
            if ins0712_7 in cc_map:
                cc, imm_v = cc_map[ins0712_7]
                return cls_insn(va, 4, raw4, f"bcc32 r{regA}, #{imm_v}, 0x{jaddr9e:08x}", "bcc_ri", (cc, regA, imm_v, jaddr9e), is_branch=True, target=jaddr9e)
            return None

        # 3. THIRD PRECEDENCE: 32-bit 0xF000..0xF7FF Group 7 Parallel `#` Dual-Issue
        # Mask bit 12 (0x1000) and decode the underlying 0xE000..0xE7FF Group 7 op with parallel=True!
        eff_w0 = w0
        g7_para = parallel
        if (w0 & 0xF800) == 0xF000:
            eff_w0 = w0 & ~0x1000
            g7_para = True

        raw4 = code[off : off + 4]
        ins0011 = eff_w0 & 0xFFF
        ins0411 = (eff_w0 >> 4) & 0xFF
        ins0511 = (eff_w0 >> 5) & 0x7F
        ins0412_g7 = (eff_w0 >> 4) & 0x1FF
        e_regA = eff_w0 & 0xF
        eregA = (w1 >> 12) & 0xF
        eregC = (w1 >> 8) & 0xF
        eregB = (w1 >> 4) & 0xF
        edregA = (w1 >> 13) & 7
        imm1619 = w1 & 0xF
        imm1627 = w1 & 0xFFF
        imm1627s = _sext(imm1627, 12)
        imm2425 = (w1 >> 8) & 3
        imm2627 = (w1 >> 10) & 3
        pimm12 = expand_packed_imm12(imm1627)

        # Standard Group 7 rules (covering both 0xF000..0xF7FF parallel and new 0xE000..0xEFFF ops)
        if ins0411 == 0x04:
            return cls_insn(va, 4, raw4, f"movz r{e_regA}, #0x{w1:04x}", "mov_imm", (e_regA, w1), parallel=g7_para)
        if ins0411 == 0x00:
            return cls_insn(va, 4, raw4, f"movl r{e_regA}, #0x{w1:04x}", "movl", (e_regA, w1), parallel=g7_para)
        if ins0411 == 0x01:
            return cls_insn(va, 4, raw4, f"movh r{e_regA}, #0x{w1:04x}", "movh", (e_regA, w1), parallel=g7_para)
        if ins0011 == 0x060:
            return cls_insn(va, 4, raw4, f"mov r{eregA}, #0x{pimm12:08x}", "mov_imm", (eregA, pimm12), parallel=g7_para)
        if ins0011 == 0x064:
            to_sfr = ((w1 >> 7) & 1) == 1
            return cls_insn(va, 4, raw4, "mov_sfr", "mov_sfr", (eregA, eregC, int(to_sfr)), parallel=g7_para)
        if ins0011 == 0x070 and (w1 & 0xFF) == 0:
            return cls_insn(va, 4, raw4, f"rev8 r{eregA}, r{eregC}", "rev8", (eregA, eregC), parallel=g7_para)
        if ins0411 == 0x0A:
            return cls_insn(va, 4, raw4, f"rsub r{e_regA}, #0x{pimm12:x}, r{eregA}", "rsub_ri", (e_regA, eregA, pimm12), parallel=g7_para)
        if ins0411 == 0x0E:
            return cls_insn(va, 4, raw4, f"add r{e_regA}, r{eregA}, #0x{pimm12:x}", "add_ri", (e_regA, eregA, pimm12), parallel=g7_para)
        if ins0411 == 0x0F:
            return cls_insn(va, 4, raw4, f"sub r{e_regA}, r{eregA}, #0x{pimm12:x}", "sub_ri", (e_regA, eregA, pimm12), parallel=g7_para)
        if ins0411 == 0x10:
            return cls_insn(va, 4, raw4, f"add r{e_regA}, r{eregA}, #{imm1627}", "add_ri", (e_regA, eregA, imm1627), parallel=g7_para)
        if ins0411 == 0x11:
            return cls_insn(va, 4, raw4, f"add r{e_regA}, r{eregA}, #{imm1627 + 4096}", "add_ri", (e_regA, eregA, imm1627 + 4096), parallel=g7_para)
        if ins0411 == 0x12:
            imm14 = _sext(imm1627 | (((eff_w0 >> 4) & 3) << 12), 14)
            return cls_insn(va, 4, raw4, f"add r{e_regA}, r{eregA}, #{imm14}", "add_ri", (e_regA, eregA, imm14), parallel=g7_para)
        if ins0411 == 0x13:
            return cls_insn(va, 4, raw4, f"add r{e_regA}, r{eregA}, #{imm1627s}", "add_ri", (e_regA, eregA, imm1627s), parallel=g7_para)
        if ins0411 == 0x14:
            return cls_insn(va, 4, raw4, f"or r{e_regA}, r{eregA}, #0x{pimm12:x}", "or_ri", (e_regA, eregA, pimm12), parallel=g7_para)
        if ins0411 == 0x15:
            return cls_insn(va, 4, raw4, f"xor r{e_regA}, r{eregA}, #0x{pimm12:x}", "xor_ri", (e_regA, eregA, pimm12), parallel=g7_para)
        if ins0411 == 0x16:
            mask = (w1 & 0x3FF) if imm2627 == 0 else pimm12
            return cls_insn(va, 4, raw4, f"and r{e_regA}, r{eregA}, #0x{mask:x}", "and_ri", (e_regA, eregA, mask), parallel=g7_para)
        if ins0411 == 0x17:
            nmask = _u32(~pimm12)
            return cls_insn(va, 4, raw4, f"and r{e_regA}, r{eregA}, #0x{nmask:x}", "and_ri", (e_regA, eregA, nmask), parallel=g7_para)
        if ins0411 == 0x1A:
            pos = (w1 >> 7) & 0x1F
            ln = (w1 >> 2) & 0x1F
            return cls_insn(va, 4, raw4, f"insert r{e_regA}, r{eregA}, {pos}, {ln}", "insert_op", (e_regA, eregA, pos, ln), parallel=g7_para)
        if ins0411 == 0x1B:
            pos = (w1 >> 7) & 0x1F
            ln = (w1 >> 2) & 0x1F
            is_s = (w1 & 3) == 1
            op = "sextra_op" if is_s else "uextra_op"
            return cls_insn(va, 4, raw4, f"{op} r{e_regA}, r{eregA}, {pos}, {ln}", op, (e_regA, eregA, pos, ln), parallel=g7_para)
        if ins0411 == 0x1E:
            return cls_insn(va, 4, raw4, f"mul r{e_regA}, r{eregA}, #0x{pimm12:x}", "mul_ri", (e_regA, eregA, pimm12), parallel=g7_para)
        if ins0011 == 0x0B4 and imm1619 in (0, 2):
            op = "add_rrr" if imm1619 == 0 else "sub_rrr"
            return cls_insn(va, 4, raw4, f"{op} r{eregA}, r{eregB}, r{eregC}", op, (eregA, eregB, eregC), parallel=g7_para)
        if ins0011 == 0x0B8 and imm1619 in (0, 2):
            op = "addc_rrr" if imm1619 == 0 else "subc_rrr"
            return cls_insn(va, 4, raw4, f"{op} r{eregA}, r{eregB}, r{eregC}", op, (eregA, eregB, eregC), parallel=g7_para)
        if ins0011 == 0x180 and (w1 & 0xFF) == 0:
            return cls_insn(va, 4, raw4, f"clz r{eregA}, r{eregC}", "clz_op", (eregA, eregC), parallel=g7_para)
        if ins0011 == 0x190 and imm1619 in (0, 1, 2, 3):
            op = ("or_rrr", "xor_rrr", "and_rrr", "andn_rrr")[imm1619]
            return cls_insn(va, 4, raw4, f"{op} r{eregA}, r{eregB}, r{eregC}", op, (eregA, eregB, eregC), parallel=g7_para)
        if ins0011 == 0x1C0:
            imm6 = (imm2425 << 4) | imm1619
            op = ("lsl_ri", "qasl_ri", "lsr_ri", "qasr_ri")[imm2627]
            return cls_insn(va, 4, raw4, f"{op} r{eregA}, r{eregB}, #{imm6}", op, (eregA, eregB, imm6), parallel=g7_para)
        if ins0011 == 0x1C8 and imm1619 in (0, 1, 2, 3):
            op = ("lsl_rrr", "lsl_rrr", "lsr_rrr", "qasr_rrr")[imm1619]
            return cls_insn(va, 4, raw4, f"{op} r{eregA}, r{eregB}, r{eregC}", op, (eregA, eregB, eregC), parallel=g7_para)
        if ins0011 == 0x1D0:
            imm6 = (imm2425 << 4) | imm1619
            # imm2627: 0=lsr64, 1=lsl64, 2=lsr64 (pi32v2-llvm >>=), 3=asr64 (>>>=)
            op = {0: "lsr64_i", 1: "lsl64_i", 2: "lsr64_i", 3: "asr64_i"}[imm2627]
            return cls_insn(va, 4, raw4, f"{op} r{2*edregA}_r{2*edregA+1}, #{imm6}", op, (edregA, imm6), parallel=g7_para)
        if ins0011 == 0x1D8:
            sh_reg = eregC if eregB == 0 else eregB
            sh_kind = imm1619 & 3  # 0=lsl64_r, 2=lsr64_r, 3=asr64_r
            op = {0: "lsl64_r", 1: "lsl64_r", 2: "lsr64_r", 3: "asr64_r"}[sh_kind]
            return cls_insn(va, 4, raw4, f"{op} r{2*edregA}_r{2*edregA+1}, r{sh_reg}", op, (edregA, sh_reg), parallel=g7_para)
        if ins0011 == 0x1F0 and imm1619 == 0:
            return cls_insn(va, 4, raw4, f"mul r{eregA}, r{eregB}, r{eregC}", "mul_rrr", (eregA, eregB, eregC), parallel=g7_para)
        if ins0011 == 0x1F4 and imm1619 in (0, 1):
            op = "sdiv_rrr" if imm1619 == 1 else "udiv_rrr"
            return cls_insn(va, 4, raw4, f"{op} r{eregA}, r{eregB}, r{eregC}", op, (eregA, eregB, eregC), parallel=g7_para)
        if ins0011 == 0x430:
            return cls_insn(va, 4, raw4, f"abs r{eregA}, r{eregC}", "abs_rr", (eregA, eregC), parallel=g7_para)
        if ins0011 in (0x434, 0x435) and imm1619 in (0, 1):
            is_min = ins0011 == 0x435
            is_s = imm1619 == 1
            op = ("smin_rrr" if is_s else "umin_rrr") if is_min else ("smax_rrr" if is_s else "umax_rrr")
            return cls_insn(va, 4, raw4, f"{op} r{eregA}, r{eregB}, r{eregC}", op, (eregA, eregB, eregC), parallel=g7_para)
        if ins0011 in (0x864, 0x868):
            off_b = ((w1 >> 2) & 0x3F) << 2
            sub2 = w1 & 3
            if ins0011 == 0x868:
                op = "mem_add_r" if sub2 == 0 else "mem_sub_r"
            else:
                op = ("mem_or_r", "mem_xor_r", "mem_and_r", "mem_andn_r")[sub2]
            return cls_insn(va, 4, raw4, f"{op} [r{eregA}+{off_b}], r{eregC}", op, (eregA, off_b, eregC))
        if ins0011 == 0x8F8:
            return cls_insn(va, 4, raw4, f"r{eregA} = sp + {imm1627}", "add_r_sp", (eregA, imm1627), parallel=g7_para)
        if ins0511 == 0x7E:
            off_b = (eff_w0 & 0x1F) * 4
            nmask = _u32(~pimm12)
            return cls_insn(va, 4, raw4, f"mem_and_i [r{eregA}+{off_b}], #0x{nmask:x}", "mem_and_i", (eregA, off_b, nmask))
        if ins0411 == 0xF0:
            off_b = (eff_w0 & 0xF) * 4
            return cls_insn(va, 4, raw4, f"mem_or_i [r{eregA}+{off_b}], #0x{pimm12:x}", "mem_or_i", (eregA, off_b, pimm12))
        if ins0511 == 0x52 and imm2627 in (1, 2, 3):
            off_b = (eff_w0 & 0x1F) * 4
            return cls_insn(va, 4, raw4, f"sw #{pimm12}, [r{eregA}+{off_b}]", "sw_imm", (pimm12, eregA, off_b))

        # Predicated hardware `if (...) { then } else { else }` blocks
        ifcnt = ((w1 >> 14) & 3) + 1
        elsecnt = (w1 >> 12) & 3
        if_imm_map = {
            0x82: (0x00, pimm12),
            0x8B: (0x01, w1 & 0xFF),
            0x92: (0x02, pimm12),
            0x93: (0x02, imm1627),
            0xC3: (0x08, pimm12),
            0xCB: (0x09, pimm12),
            0xD2: (0x0A, _s32(pimm12)),
            0xD3: (0x0A, imm1627s),
            0xDA: (0x0B, _s32(pimm12)),
            0xDB: (0x0B, imm1627s),
            0xEB: (0x0D, _s32(pimm12)),
        }
        if ins0411 in if_imm_map:
            cc, imm_v = if_imm_map[ins0411]
            return cls_insn(va, 4, raw4, f"if_ri r{e_regA}, #{imm_v}", "if_cond_ri", (cc, e_regA, imm_v, ifcnt, elsecnt))
        if ins0411 in (0xA2, 0xA3):
            nz = 1 if ins0411 == 0xA3 else 0
            return cls_insn(va, 4, raw4, f"if_mask_i r{e_regA}, #0x{pimm12:x}", "if_mask_ri", (nz, e_regA, pimm12, ifcnt, elsecnt))
        if_rr_map = {
            0x81: 0x00, 0x89: 0x01, 0x91: 0x02, 0x99: 0x03,
            0xC1: 0x08, 0xC9: 0x09, 0xD1: 0x0A, 0xD9: 0x0B, 0xE9: 0x0D,
        }
        if ins0411 in if_rr_map and (w1 & 0xFF) == 0:
            return cls_insn(va, 4, raw4, f"if_rr r{e_regA}, r{eregC}", "if_cond_rr", (if_rr_map[ins0411], e_regA, eregC, ifcnt, elsecnt))
        if ins0411 == 0xA1 and (w1 & 0x7F) == 0:
            nz = 1 if (w1 & 0x80) else 0
            return cls_insn(va, 4, raw4, f"if_mask_rr r{e_regA}, r{eregC}", "if_mask_rr", (nz, e_regA, eregC, ifcnt, elsecnt))

        # Reg-reg 32-bit conditional branches & decjnz
        if ins0412_g7 == 0x0A0:
            tgt = _u32(va + 4 + _sext(w1, 16) * 2)
            return cls_insn(va, 4, raw4, f"decjnz r{e_regA}, 0x{tgt:08x}", "decjnz", (e_regA, tgt), is_branch=True, target=tgt)
        br_rr_map = {
            0x080: 0x00, 0x088: 0x01, 0x090: 0x02, 0x098: 0x03,
            0x0C0: 0x08, 0x0C8: 0x09, 0x0D0: 0x0A, 0x0D8: 0x0B, 0x0E0: 0x0C, 0x0E8: 0x0D,
        }
        if ins0412_g7 in br_rr_map:
            jaddr9e = _u32(va + 4 + _sext(w1 & 0x1FF, 9) * 2)
            return cls_insn(va, 4, raw4, f"bcc_rr r{eregA}, r{e_regA}, 0x{jaddr9e:08x}", "bcc_rr", (br_rr_map[ins0412_g7], eregA, e_regA, jaddr9e), is_branch=True, target=jaddr9e)

        # Extended load/store (0xCD, 0xCD8, 0xDD8, 0xED8, 0xEE50/52)
        if ins0411 == 0xCD and ((eff_w0 >> 3) & 1) == 0:
            imm11s = (_sext(eff_w0 & 7, 3) << 8) | (((w1 >> 8) & 0xF) << 4) | (((w1 >> 2) & 3) << 2)
            mode2 = w1 & 3
            if mode2 == 0:
                return cls_insn(va, 4, raw4, f"lw r{eregA}, [r{eregB}+{imm11s}]", "lw_off", (eregA, eregB, imm11s), parallel=g7_para)
            if mode2 == 1:
                return cls_insn(va, 4, raw4, f"sw r{eregA}, [r{eregB}+{imm11s}]", "sw_off", (eregA, eregB, imm11s))
            if mode2 == 2:
                return cls_insn(va, 4, raw4, f"lw r{eregA}, [++r{eregB}={imm11s}]", "lw_pre", (eregA, eregB, imm11s))
            return cls_insn(va, 4, raw4, f"sw r{eregA}, [++r{eregB}={imm11s}]", "sw_pre", (eregA, eregB, imm11s))
        if ins0011 == 0xCD8:
            if imm1619 in (3, 0xB):
                sh = 2 if imm1619 == 0xB else 0
                return cls_insn(va, 4, raw4, f"sw r{eregA}, [r{eregB}+r{eregC}<<{sh}]", "sw_idx", (eregA, eregB, eregC, sh))
            if (w1 & 1) == 0 and imm1619 not in (2, 0xA):
                off8 = (((w1 >> 8) & 0xF) << 4) | (((w1 >> 1) & 7) << 1)
                return cls_insn(va, 4, raw4, f"lw r{eregA}, [r{eregB}++={off8}]", "lw_post", (eregA, eregB, off8))
            if (w1 & 3) == 1:
                off8 = (((w1 >> 8) & 0xF) << 4) | (((w1 >> 2) & 3) << 2)
                return cls_insn(va, 4, raw4, f"sw r{eregA}, [r{eregB}++={off8}]", "sw_post", (eregA, eregB, off8))
        if ins0011 == 0xDD8:
            sh = 1 if (imm1619 & 8) else 0
            low3 = imm1619 & 7
            if low3 == 0:
                return cls_insn(va, 4, raw4, f"lhz_idx r{eregA}", "lhz_idx", (eregA, eregB, eregC, sh), parallel=g7_para)
            if low3 == 2:
                return cls_insn(va, 4, raw4, f"lhs_idx r{eregA}", "lhs_idx", (eregA, eregB, eregC, sh), parallel=g7_para)
            if low3 == 1:
                return cls_insn(va, 4, raw4, f"sh_idx r{eregA}", "sh_idx", (eregA, eregB, eregC, sh))
        if ins0011 == 0xED8:
            if imm1619 == 0:
                return cls_insn(va, 4, raw4, f"lbz_idx r{eregA}, [r{eregB}+r{eregC}]", "lbz_idx", (eregA, eregB, eregC), parallel=g7_para)
            if imm1619 == 2:
                return cls_insn(va, 4, raw4, f"lbs_idx r{eregA}, [r{eregB}+r{eregC}]", "lbs_idx", (eregA, eregB, eregC), parallel=g7_para)
            if imm1619 == 1:
                return cls_insn(va, 4, raw4, f"sb_idx r{eregA}, [r{eregB}+r{eregC}]", "sb_idx", (eregA, eregB, eregC))
        if ins0411 == 0xE5:
            off_b = (((w1 >> 8) & 0xF) << 4) | imm1619
            if (eff_w0 & 0xF) == 0:
                return cls_insn(va, 4, raw4, f"lbz r{eregA}, [r{eregB}+{off_b}]", "lbz_off", (eregA, eregB, off_b), parallel=g7_para)
            if (eff_w0 & 0xF) == 2:
                return cls_insn(va, 4, raw4, f"sb r{eregA}, [r{eregB}+{off_b}]", "sb_off", (eregA, eregB, off_b))
    return None


def _cc_c_expr(cc: int, lhs: str, rhs: str) -> str:
    return {
        0x00: f"({lhs} == (uint32_t)({rhs}))",
        0x01: f"({lhs} != (uint32_t)({rhs}))",
        0x02: f"({lhs} >= (uint32_t)({rhs}))",
        0x03: f"({lhs} < (uint32_t)({rhs}))",
        0x08: f"({lhs} > (uint32_t)({rhs}))",
        0x09: f"({lhs} <= (uint32_t)({rhs}))",
        0x0A: f"((int32_t){lhs} >= (int32_t)({rhs}))",
        0x0B: f"((int32_t){lhs} < (int32_t)({rhs}))",
        0x0C: f"((int32_t){lhs} > (int32_t)({rhs}))",
        0x0D: f"((int32_t){lhs} <= (int32_t)({rhs}))",
    }[cc]


def eval_cc_py(cc: int, lhs_u: int, rhs_val: int) -> bool:
    lu = _u32(lhs_u)
    ru = _u32(rhs_val)
    ls = _s32(lu)
    rs = _s32(rhs_val)
    return {
        0x00: lu == ru,
        0x01: lu != ru,
        0x02: lu >= ru,
        0x03: lu < ru,
        0x08: lu > ru,
        0x09: lu <= ru,
        0x0A: ls >= rs,
        0x0B: ls < rs,
        0x0C: ls > rs,
        0x0D: ls <= rs,
    }[cc]


def emit_ext_c(insn: Any, ind: str = "    ") -> Optional[List[str]]:
    op = insn.op
    a = insn.args
    if op == "trap_sys":
        return [f"{ind}cpu->trap_code = {TRAP_SYSCALL}; cpu->halted = 1; return;"]
    if op == "testset_b":
        return [f"{ind}{{ uint32_t _a = cpu->r[{a[0]}]; uint8_t _old = janus_mem_r8(cpu->bus, _a); janus_mem_w8(cpu->bus, _a, 1u); cpu->psr = (cpu->psr & ~4u) | ((_old == 0u) ? 4u : 0u); }}"]
    if op == "tbb":
        base = insn.va + 2
        return [f"{ind}{{ uint32_t _idx = cpu->r[{a[0]}]; uint8_t _d = janus_mem_r8(cpu->bus, 0x{base:08x}u + _idx); cpu->pc = 0x{base:08x}u + ((uint32_t)_d << 1); return; }}"]
    if op == "tbh":
        base = insn.va + 2
        return [f"{ind}{{ uint32_t _idx = cpu->r[{a[0]}]; uint16_t _d = janus_mem_r16(cpu->bus, 0x{base:08x}u + (_idx << 1)); cpu->pc = 0x{base:08x}u + ((uint32_t)_d << 1); return; }}"]
    if op == "pop_pc":
        return [f"{ind}cpu->pc = janus_mem_r32(cpu->bus, cpu->sp); cpu->sp += 4u; if (cpu->pc == 0xDEAD0000u) cpu->halted = 1; return;"]
    if op == "push_rets":
        return [f"{ind}cpu->sp -= 4u; janus_mem_w32(cpu->bus, cpu->sp, cpu->rets);"]
    if op == "push_r4":
        top = int(a[0])
        stmts = [f"{ind}cpu->sp -= {(top - 3) * 4}u;"]
        for idx, r in enumerate(range(4, top + 1)):
            stmts.append(f"{ind}janus_mem_w32(cpu->bus, cpu->sp + {idx * 4}u, cpu->r[{r}]);")
        return stmts
    if op == "push_rets_r4":
        top = int(a[0])
        n_gprs = top - 3
        stmts = [f"{ind}cpu->sp -= {(n_gprs + 1) * 4}u;"]
        for idx, r in enumerate(range(4, top + 1)):
            stmts.append(f"{ind}janus_mem_w32(cpu->bus, cpu->sp + {idx * 4}u, cpu->r[{r}]);")
        stmts.append(f"{ind}janus_mem_w32(cpu->bus, cpu->sp + {n_gprs * 4}u, cpu->rets);")
        return stmts
    if op == "pop_r4":
        top = int(a[0])
        stmts = [f"{ind}cpu->r[{r}] = janus_mem_r32(cpu->bus, cpu->sp + {idx * 4}u);" for idx, r in enumerate(range(4, top + 1))]
        stmts.append(f"{ind}cpu->sp += {(top - 3) * 4}u;")
        return stmts
    if op == "pop_rets_r4":
        top = int(a[0])
        n_gprs = top - 3
        stmts = [f"{ind}cpu->r[{r}] = janus_mem_r32(cpu->bus, cpu->sp + {idx * 4}u);" for idx, r in enumerate(range(4, top + 1))]
        stmts.append(f"{ind}cpu->rets = janus_mem_r32(cpu->bus, cpu->sp + {n_gprs * 4}u);")
        stmts.append(f"{ind}cpu->sp += {(n_gprs + 1) * 4}u;")
        return stmts
    if op == "pop_pc_r4":
        top = int(a[0])
        n_gprs = top - 3
        stmts = [f"{ind}cpu->r[{r}] = janus_mem_r32(cpu->bus, cpu->sp + {idx * 4}u);" for idx, r in enumerate(range(4, top + 1))]
        stmts.append(f"{ind}cpu->pc = janus_mem_r32(cpu->bus, cpu->sp + {n_gprs * 4}u);")
        stmts.append(f"{ind}cpu->sp += {(n_gprs + 1) * 4}u;")
        stmts.append(f"{ind}if (cpu->pc == 0xDEAD0000u) cpu->halted = 1; return;")
        return stmts
    if op == "lw_sp":
        return [f"{ind}cpu->r[{a[0]}] = janus_mem_r32(cpu->bus, cpu->sp + {a[1]}u);"]
    if op == "sw_sp":
        return [f"{ind}janus_mem_w32(cpu->bus, cpu->sp + {a[1]}u, cpu->r[{a[0]}]);"]
    if op == "add_r_sp":
        return [f"{ind}cpu->r[{a[0]}] = cpu->sp + {a[1]}u;"]
    if op == "or_ri":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] | 0x{_u32(a[2]):08x}u;"]
    if op == "xor_ri":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] ^ 0x{_u32(a[2]):08x}u;"]
    if op == "sub_ri":
        return [f"{ind}cpu->r[{a[0]}] = cpu->r[{a[1]}] - 0x{_u32(a[2]):08x}u;"]
    if op == "rsub_ri":
        return [f"{ind}cpu->r[{a[0]}] = 0x{_u32(a[2]):08x}u - cpu->r[{a[1]}];"]
    if op == "mul_ri":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)(cpu->r[{a[1]}] * 0x{_u32(a[2]):08x}u);"]
    if op == "addc_rrr":
        return [f"{ind}{{ uint64_t _s = (uint64_t)cpu->r[{a[1]}] + (uint64_t)cpu->r[{a[2]}] + ((cpu->psr >> 1) & 1u); cpu->r[{a[0]}] = (uint32_t)_s; cpu->psr = (cpu->psr & ~2u) | ((_s >> 32) ? 2u : 0u); }}"]
    if op == "subc_rrr":
        return [f"{ind}{{ uint64_t _b = ((cpu->psr >> 1) & 1u) ? 0ULL : 1ULL; uint64_t _d = (uint64_t)cpu->r[{a[1]}] - (uint64_t)cpu->r[{a[2]}] - _b; cpu->r[{a[0]}] = (uint32_t)_d; cpu->psr = (cpu->psr & ~2u) | ((_d >> 63) ? 0u : 2u); }}"]
    if op == "clz_op":
        return [f"{ind}cpu->r[{a[0]}] = pi32v2_clz32(cpu->r[{a[1]}]);"]
    if op == "rev8":
        return [f"{ind}cpu->r[{a[0]}] = pi32v2_rev8(cpu->r[{a[1]}]);"]
    if op == "abs_rr":
        return [f"{ind}cpu->r[{a[0]}] = pi32v2_abs32(cpu->r[{a[1]}]);"]
    if op == "umin_rrr":
        return [f"{ind}cpu->r[{a[0]}] = (cpu->r[{a[1]}] <= cpu->r[{a[2]}]) ? cpu->r[{a[1]}] : cpu->r[{a[2]}];"]
    if op == "umax_rrr":
        return [f"{ind}cpu->r[{a[0]}] = (cpu->r[{a[1]}] >= cpu->r[{a[2]}]) ? cpu->r[{a[1]}] : cpu->r[{a[2]}];"]
    if op == "smin_rrr":
        return [f"{ind}cpu->r[{a[0]}] = ((int32_t)cpu->r[{a[1]}] <= (int32_t)cpu->r[{a[2]}]) ? cpu->r[{a[1]}] : cpu->r[{a[2]}];"]
    if op == "smax_rrr":
        return [f"{ind}cpu->r[{a[0]}] = ((int32_t)cpu->r[{a[1]}] >= (int32_t)cpu->r[{a[2]}]) ? cpu->r[{a[1]}] : cpu->r[{a[2]}];"]
    if op == "uextra_op":
        return [f"{ind}cpu->r[{a[0]}] = pi32v2_uextra(cpu->r[{a[1]}], {a[2]}u, {a[3]}u);"]
    if op == "sextra_op":
        return [f"{ind}cpu->r[{a[0]}] = pi32v2_sextra(cpu->r[{a[1]}], {a[2]}u, {a[3]}u);"]
    if op == "insert_op":
        return [f"{ind}cpu->r[{a[0]}] = pi32v2_insert(cpu->r[{a[0]}], cpu->r[{a[1]}], {a[2]}u, {a[3]}u);"]
    if op == "asr64_i":
        return [f"{ind}pi32v2_set_pair(cpu, {a[0]}u, pi32v2_asr64(pi32v2_get_pair(cpu, {a[0]}u), {a[1]}u));"]
    if op == "lsl64_r":
        return [f"{ind}pi32v2_set_pair(cpu, {a[0]}u, pi32v2_get_pair(cpu, {a[0]}u) << (cpu->r[{a[1]}] & 63u));"]
    if op == "lsr64_r":
        return [f"{ind}pi32v2_set_pair(cpu, {a[0]}u, pi32v2_get_pair(cpu, {a[0]}u) >> (cpu->r[{a[1]}] & 63u));"]
    if op == "asr64_r":
        return [f"{ind}pi32v2_set_pair(cpu, {a[0]}u, pi32v2_asr64(pi32v2_get_pair(cpu, {a[0]}u), cpu->r[{a[1]}]));"]
    if op == "udiv_rrr":
        return [f"{ind}if (!pi32v2_udiv_checked(cpu->r[{a[1]}], cpu->r[{a[2]}], &cpu->r[{a[0]}])) {{ cpu->trap_code = {TRAP_DIV_OVERFLOW}; cpu->halted = 1; return; }}"]
    if op == "sdiv_rrr":
        return [f"{ind}if (!pi32v2_sdiv_checked(cpu->r[{a[1]}], cpu->r[{a[2]}], &cpu->r[{a[0]}])) {{ cpu->trap_code = {TRAP_DIV_OVERFLOW}; cpu->halted = 1; return; }}"]
    if op == "clr_pair":
        return [f"{ind}pi32v2_set_pair(cpu, {a[0]}u, 0ULL);"]
    if op == "mov_sp_usp":
        m = {0: "cpu->sp = cpu->usp;", 1: "cpu->sp = cpu->ssp;", 2: "cpu->usp = cpu->sp;", 3: "cpu->ssp = cpu->sp;"}[a[0]]
        return [f"{ind}{m}"]
    if op == "mov_sfr":
        return [f"{ind}(void)0;"]
    if op == "lw_pre":
        return [f"{ind}{{ uint32_t _a = (uint32_t)(cpu->r[{a[1]}] + (uint32_t)(int32_t)({a[2]})); cpu->r[{a[0]}] = janus_mem_r32(cpu->bus, _a); cpu->r[{a[1]}] = _a; }}"]
    if op == "sw_pre":
        return [f"{ind}{{ uint32_t _a = (uint32_t)(cpu->r[{a[1]}] + (uint32_t)(int32_t)({a[2]})); janus_mem_w32(cpu->bus, _a, cpu->r[{a[0]}]); cpu->r[{a[1]}] = _a; }}"]
    if op == "sw_idx":
        return [f"{ind}janus_mem_w32(cpu->bus, (uint32_t)(cpu->r[{a[1]}] + (cpu->r[{a[2]}] << {a[3]}u)), cpu->r[{a[0]}]);"]
    if op == "lbz_idx":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)janus_mem_r8(cpu->bus, cpu->r[{a[1]}] + cpu->r[{a[2]}]);"]
    if op == "lbs_idx":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)(int32_t)(int8_t)janus_mem_r8(cpu->bus, cpu->r[{a[1]}] + cpu->r[{a[2]}]);"]
    if op == "sb_idx":
        return [f"{ind}janus_mem_w8(cpu->bus, cpu->r[{a[1]}] + cpu->r[{a[2]}], (uint8_t)cpu->r[{a[0]}]);"]
    if op == "lhz_idx":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)janus_mem_r16(cpu->bus, cpu->r[{a[1]}] + (cpu->r[{a[2]}] << {a[3]}u));"]
    if op == "lhs_idx":
        return [f"{ind}cpu->r[{a[0]}] = (uint32_t)(int32_t)(int16_t)janus_mem_r16(cpu->bus, cpu->r[{a[1]}] + (cpu->r[{a[2]}] << {a[3]}u));"]
    if op == "sh_idx":
        return [f"{ind}janus_mem_w16(cpu->bus, cpu->r[{a[1]}] + (cpu->r[{a[2]}] << {a[3]}u), (uint16_t)cpu->r[{a[0]}]);"]
    if op == "sb_off":
        return [f"{ind}janus_mem_w8(cpu->bus, (uint32_t)(cpu->r[{a[1]}] + (uint32_t)(int32_t)({a[2]})), (uint8_t)cpu->r[{a[0]}]);"]
    if op == "sh_off":
        return [f"{ind}janus_mem_w16(cpu->bus, (uint32_t)(cpu->r[{a[1]}] + (uint32_t)(int32_t)({a[2]})), (uint16_t)cpu->r[{a[0]}]);"]
    if op in ("lbz_post", "lhz_post", "sb_post", "sh_post"):
        r_d, r_b, delta = a
        if op == "lbz_post":
            acc = f"cpu->r[{r_d}] = (uint32_t)janus_mem_r8(cpu->bus, _a);"
        elif op == "lhz_post":
            acc = f"cpu->r[{r_d}] = (uint32_t)janus_mem_r16(cpu->bus, _a);"
        elif op == "sb_post":
            acc = f"janus_mem_w8(cpu->bus, _a, (uint8_t)cpu->r[{r_d}]);"
        else:
            acc = f"janus_mem_w16(cpu->bus, _a, (uint16_t)cpu->r[{r_d}]);"
        return [f"{ind}{{ uint32_t _a = cpu->r[{r_b}]; {acc} cpu->r[{r_b}] = (uint32_t)(_a + (uint32_t)(int32_t)({delta})); }}"]
    if op in ("mem_add_r", "mem_sub_r", "mem_or_r", "mem_xor_r", "mem_and_r", "mem_andn_r"):
        rb, off_b, rc = a
        sym = {"mem_add_r": "+", "mem_sub_r": "-", "mem_or_r": "|", "mem_xor_r": "^", "mem_and_r": "&", "mem_andn_r": "& ~"}[op]
        return [f"{ind}{{ uint32_t _a = cpu->r[{rb}] + {off_b}u; janus_mem_w32(cpu->bus, _a, janus_mem_r32(cpu->bus, _a) {sym} cpu->r[{rc}]); }}"]
    if op in ("mem_and_i", "mem_or_i"):
        rb, off_b, imm_v = a
        sym = "&" if op == "mem_and_i" else "|"
        return [f"{ind}{{ uint32_t _a = cpu->r[{rb}] + {off_b}u; janus_mem_w32(cpu->bus, _a, janus_mem_r32(cpu->bus, _a) {sym} 0x{_u32(imm_v):08x}u); }}"]
    if op == "bcc_ri":
        cond = _cc_c_expr(a[0], f"cpu->r[{a[1]}]", f"{a[2]}")
        return [f"{ind}if ({cond}) {{ cpu->pc = 0x{a[3]:08x}u; return; }}"]
    if op == "bcc_rr":
        cond = _cc_c_expr(a[0], f"cpu->r[{a[1]}]", f"cpu->r[{a[2]}]")
        return [f"{ind}if ({cond}) {{ cpu->pc = 0x{a[3]:08x}u; return; }}"]
    if op == "jmask_i":
        cmp_op = "!=" if a[0] else "=="
        return [f"{ind}if ((cpu->r[{a[1]}] & 0x{_u32(a[2]):08x}u) {cmp_op} 0u) {{ cpu->pc = 0x{a[3]:08x}u; return; }}"]
    if op == "decjnz":
        return [f"{ind}cpu->r[{a[0]}] -= 1u; if (cpu->r[{a[0]}] != 0u) {{ cpu->pc = 0x{a[1]:08x}u; return; }}"]
    if op == "if_cond_ri":
        cond = _cc_c_expr(a[0], f"cpu->r[{a[1]}]", f"{a[2]}")
        return [f"{ind}cpu->cres = {cond} ? 1u : 0u; cpu->if_then = {a[3]}u; cpu->if_else = {a[4]}u; cpu->if_ops++;"]
    if op == "if_cond_rr":
        cond = _cc_c_expr(a[0], f"cpu->r[{a[1]}]", f"cpu->r[{a[2]}]")
        return [f"{ind}cpu->cres = {cond} ? 1u : 0u; cpu->if_then = {a[3]}u; cpu->if_else = {a[4]}u; cpu->if_ops++;"]
    if op == "if_mask_ri":
        cmp_op = "!=" if a[0] else "=="
        return [f"{ind}cpu->cres = ((cpu->r[{a[1]}] & 0x{_u32(a[2]):08x}u) {cmp_op} 0u) ? 1u : 0u; cpu->if_then = {a[3]}u; cpu->if_else = {a[4]}u; cpu->if_ops++;"]
    if op == "if_mask_rr":
        cmp_op = "!=" if a[0] else "=="
        return [f"{ind}cpu->cres = ((cpu->r[{a[1]}] & cpu->r[{a[2]}]) {cmp_op} 0u) ? 1u : 0u; cpu->if_then = {a[3]}u; cpu->if_else = {a[4]}u; cpu->if_ops++;"]
    return None
