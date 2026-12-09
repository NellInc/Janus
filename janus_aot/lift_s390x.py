"""Clean-room IBM Mainframe z/Architecture (s390x 64-bit MSB) Basic-Block-to-C Lifter for JANUS-AOT.

Lifts 64-bit big-endian IBM z/Architecture (`arch="s390x"`, ELF64 MSB `EM_S390=22`)
kernel modules and binaries into freestanding, inspectable, deterministic portable C with:
  - Capstone `CS_ARCH_SYSZ` (`CS_MODE_BIG_ENDIAN`) decoding paired with exact z/Architecture
    instruction semantics and per-instruction disassembly comments (`/* VA: hex | disasm */`)
  - Full coverage of standard LLVM `-O2` s390x C code generation:
      * 64/32/16-bit immediate & halfword loads (`lghi`, `lgfi`, `lhi`, `llihl`, `llihh`,
        `llilf`, `llihf`, `llilh`, `llill`, `iihf`, `iilf`, `iihh`, `iihl`, `iilh`, `iill`)
      * Register moves, extensions & sign ops (`lgr`, `lr`, `lgfr`, `llgfr`, `lghr`, `lgbr`,
        `llghr`, `llgcr`, `lcr`, `lcgr`, `lnr`, `lngr`, `lpr`, `lpgr`)
      * Signed & logical arithmetic, multiply & divide (`ag`, `agr`, `agfi`, `aghi`, `ahi`,
        `ar`, `alr`, `algr`, `algfi`, `sg`, `sgr`, `sr`, `slr`, `slgr`, `a`, `s`, `al`, `sl`,
        `alg`, `slg`, `agf`, `agfr`, `algf`, `algfr`, `sgf`, `sgfr`, `slgf`, `slgfr`, `afi`,
        `alfi`, `slfi`, `slgfi`, `ark`/`agrk`/`srk`/`sgrk`/`alrk`/`algrk`/`slrk`/`slgrk`,
        `ahik`/`aghik`/`alhsik`/`alghsik`, `asi`/`agsi`, `msg`, `msgr`, `msgfi`, `msfi`,
        `mghi`, `mhi`, `ms`, `msr`, `dsgr`, `dlgr`, `dsgfr`, `dlr`, `dr`, `mlgr`, `alcgr`, `slbgr`)
      * Bitwise & rotate-and-insert/logical (`ng`, `ngr`, `nr`, `n`, `nihf`, `nilf`, `nihh`,
        `nihl`, `nilh`, `nill`, `og`, `ogr`, `or`, `o`, `oihf`, `oilf`, `oihh`, `oihl`,
        `oilh`, `oill`, `xg`, `xgr`, `xr`, `x`, `xihf`, `xilf`, `risbg`, `risbgn`, `rnsbg`,
        `rosbg`, `rxsbg`)
      * Shifts & rotates (`sllg`, `srlg`, `srag`, `sll`, `srl`, `sra`, `sllk`, `srlk`, `srak`,
        `rll`, `rllg`)
      * Compares, compare-and-branch, test-under-mask, load-and-test (`cg`, `cgr`, `cgfi`,
        `cghi`, `cr`, `chi`, `cfi`, `clg`, `clgr`, `clgfi`, `clr`, `clfi`, `c`, `cy`, `cl`,
        `cly`, `cgf`, `cgfr`, `clgf`, `clgfr`, `ch`, `chy`, `cgh`, `clij*`, `clgij*`, `cij*`,
        `cgij*`, `crj*`, `cgrj*`, `clrj*`, `clgrj*`, `tm`, `tmy`, `tmll`, `tmlh`, `tmhl`,
        `tmhh`, `ltgr`, `ltr`, `lt`, `ltg`, `ltgf`, `ltgfr`)
      * Big-endian memory loads, stores, load-multiple, load-address & PC-relative (`lg`, `l`,
        `ly`, `lh`, `lhy`, `lgh`, `lgf`, `llgf`, `llgh`, `llgc`, `lb`, `lgb`, `ic`, `icy`,
        `lrl`, `lgrl`, `llgfrl`, `lghrl`, `llghrl`, `stg`, `st`, `sty`, `sth`, `sthy`, `stc`,
        `stcy`, `strl`, `stgrl`, `sthrl`, `stmg`, `lmg`, `stm`, `lm`, `la`, `lay`, `larl`,
        `mvhi`, `mvghi`, `mvsi`, `lrvh`, `lrv`, `lrvg`, `strvh`, `strv`, `strvg`)
      * Load/store-on-condition (`loc*`, `locg*`, `locr*`, `locgr*`, `lochi*`, `locghi*`,
        `stoc*`, `stocg*`)
      * Branches, calls & counted loops (`brasl`, `bras`, `basr`, `br`, `bcr`, `brcl`, `brc`,
        `j*`, `jg*`, `brctg`, `brct`)
      * SS/SI storage ops (`mvc`, `xc`, `nc`, `oc`, `clc`, `cli`, `cliy`, `mvi`, `mviy`)
  - Exact z/Architecture 32-bit partial register write preservation, `r0` zero-as-base/index
    addressing rule, and condition code (CC 0..3) semantics
  - Fail-closed lifting (`strict=True` default) on unsupported opcodes and fail-closed runtime
    indirect dispatch (`trap_count++`, `halted = 1`)
  - 8-case semantic certifier (`certify_s390x_semantics`) compiled via
    `clang -target s390x-unknown-linux-gnu -O2`, lifted strictly, and verified natively on
    Apple Silicon ARM64 against C reference + assertion-guarded mutation control

Clean-room Apache-2.0 implementation.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from typing import Dict, List, Optional, Sequence, Set, Tuple

import capstone
from capstone import sysz_const as S

from .certifier import RiscCertReport
from .formats import LoadedDriver, load_driver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


S390X_RET_SENTINEL = 0xFFFFFFFFFFFFFFF8
S390X_IMPORT_BASE = 0xFFFF000000000000
S390X_IMPORT_MASK = 0xFFFF000000000000

CLANG_LLVM_BIN = "/opt/homebrew/opt/llvm/bin/clang"


# Map Capstone SYSZ_REG_0..SYSZ_REG_15 -> 0..15
SYSZ_REG_IDX: Dict[int, int] = {
    S.SYSZ_REG_0: 0, S.SYSZ_REG_1: 1, S.SYSZ_REG_2: 2, S.SYSZ_REG_3: 3,
    S.SYSZ_REG_4: 4, S.SYSZ_REG_5: 5, S.SYSZ_REG_6: 6, S.SYSZ_REG_7: 7,
    S.SYSZ_REG_8: 8, S.SYSZ_REG_9: 9, S.SYSZ_REG_10: 10, S.SYSZ_REG_11: 11,
    S.SYSZ_REG_12: 12, S.SYSZ_REG_13: 13, S.SYSZ_REG_14: 14, S.SYSZ_REG_15: 15,
}
SYSZ_FREG_IDX: Dict[int, int] = {getattr(S, f"SYSZ_REG_F{i}"): i for i in range(16)}

# Condition mnemonic suffix -> 4-bit z/Architecture branch/condition mask
# Bit 3 (8) = CC0, Bit 2 (4) = CC1, Bit 1 (2) = CC2, Bit 0 (1) = CC3
COND_SUFFIX_MASK: Dict[str, int] = {
    "o": 1,
    "h": 2, "p": 2,
    "nle": 3,
    "l": 4, "m": 4,
    "nhe": 5,
    "lh": 6,
    "ne": 7, "nz": 7,
    "e": 8, "z": 8,
    "nlh": 9,
    "he": 10,
    "nl": 11, "nm": 11,
    "le": 12,
    "nh": 13, "np": 13,
    "no": 14,
}


_S390X_EXTRA_HELPERS = r'''#ifndef JANUS_S390X_EXTRA_HELPERS
#define JANUS_S390X_EXTRA_HELPERS

JANUS_INLINE void s390x_w32(janus_s390x_cpu_t *c, int reg, uint32_t v) {
    c->r[reg] = (c->r[reg] & 0xFFFFFFFF00000000ull) | (uint64_t)v;
}
JANUS_INLINE void s390x_w32h(janus_s390x_cpu_t *c, int reg, uint32_t v) {
    c->r[reg] = (c->r[reg] & 0x00000000FFFFFFFFull) | ((uint64_t)v << 32);
}
JANUS_INLINE void s390x_w16_part(janus_s390x_cpu_t *c, int reg, uint16_t v, int shift) {
    uint64_t mask = 0xFFFFull << shift;
    c->r[reg] = (c->r[reg] & ~mask) | ((uint64_t)v << shift);
}
JANUS_INLINE void s390x_w8l(janus_s390x_cpu_t *c, int reg, uint8_t v) {
    c->r[reg] = (c->r[reg] & ~0xFFull) | (uint64_t)v;
}
JANUS_INLINE int s390x_cc_match(uint32_t cc, uint32_t mask) {
    return ((mask >> (3u - (cc & 3u))) & 1u) != 0u;
}
JANUS_INLINE uint32_t s390x_cmp_s64(int64_t a, int64_t b) {
    return (a == b) ? 0u : ((a < b) ? 1u : 2u);
}
JANUS_INLINE uint32_t s390x_cmp_u64(uint64_t a, uint64_t b) {
    return (a == b) ? 0u : ((a < b) ? 1u : 2u);
}
JANUS_INLINE uint32_t s390x_cmp_s32(int32_t a, int32_t b) {
    return (a == b) ? 0u : ((a < b) ? 1u : 2u);
}
JANUS_INLINE uint32_t s390x_cmp_u32(uint32_t a, uint32_t b) {
    return (a == b) ? 0u : ((a < b) ? 1u : 2u);
}
JANUS_INLINE uint64_t s390x_add_s64(janus_s390x_cpu_t *c, uint64_t a, uint64_t b) {
    uint64_t r = a + b;
    int ovf = ((~(a ^ b) & (a ^ r)) >> 63) != 0ull;
    if (ovf) c->cc = 3u;
    else if (r == 0ull) c->cc = 0u;
    else if ((int64_t)r < 0) c->cc = 1u;
    else c->cc = 2u;
    return r;
}
JANUS_INLINE uint32_t s390x_add_s32(janus_s390x_cpu_t *c, uint32_t a, uint32_t b) {
    uint32_t r = a + b;
    int ovf = ((~(a ^ b) & (a ^ r)) >> 31) != 0u;
    if (ovf) c->cc = 3u;
    else if (r == 0u) c->cc = 0u;
    else if ((int32_t)r < 0) c->cc = 1u;
    else c->cc = 2u;
    return r;
}
JANUS_INLINE uint64_t s390x_sub_s64(janus_s390x_cpu_t *c, uint64_t a, uint64_t b) {
    uint64_t r = a - b;
    int ovf = (((a ^ b) & (a ^ r)) >> 63) != 0ull;
    if (ovf) c->cc = 3u;
    else if (r == 0ull) c->cc = 0u;
    else if ((int64_t)r < 0) c->cc = 1u;
    else c->cc = 2u;
    return r;
}
JANUS_INLINE uint32_t s390x_sub_s32(janus_s390x_cpu_t *c, uint32_t a, uint32_t b) {
    uint32_t r = a - b;
    int ovf = (((a ^ b) & (a ^ r)) >> 31) != 0u;
    if (ovf) c->cc = 3u;
    else if (r == 0u) c->cc = 0u;
    else if ((int32_t)r < 0) c->cc = 1u;
    else c->cc = 2u;
    return r;
}
JANUS_INLINE uint64_t s390x_add_u64(janus_s390x_cpu_t *c, uint64_t a, uint64_t b, uint64_t cin) {
    uint64_t r1 = a + b;
    uint64_t r = r1 + cin;
    uint32_t carry = (r1 < a) || (r < r1);
    c->cc = (carry ? 2u : 0u) | (r != 0ull ? 1u : 0u);
    return r;
}
JANUS_INLINE uint32_t s390x_add_u32(janus_s390x_cpu_t *c, uint32_t a, uint32_t b, uint32_t cin) {
    uint64_t full = (uint64_t)a + (uint64_t)b + (uint64_t)cin;
    uint32_t r = (uint32_t)full;
    uint32_t carry = (full > 0xFFFFFFFFull) ? 1u : 0u;
    c->cc = (carry ? 2u : 0u) | (r != 0u ? 1u : 0u);
    return r;
}
JANUS_INLINE uint64_t s390x_sub_u64(janus_s390x_cpu_t *c, uint64_t a, uint64_t b, uint64_t borrow_in) {
    /* z/Architecture SLG/SLBG: computes a + (~b) + (1 - borrow_in); CC bit1 = carry out (no borrow) */
    uint64_t nb = ~b;
    uint64_t cin = borrow_in ? 0ull : 1ull;
    uint64_t r1 = a + nb;
    uint64_t r = r1 + cin;
    uint32_t no_borrow = (r1 < a) || (r < r1);
    c->cc = (no_borrow ? 2u : 0u) | (r != 0ull ? 1u : 0u);
    return r;
}
JANUS_INLINE uint32_t s390x_sub_u32(janus_s390x_cpu_t *c, uint32_t a, uint32_t b, uint32_t borrow_in) {
    uint64_t full = (uint64_t)a + (uint64_t)(~b) + (borrow_in ? 0ull : 1ull);
    uint32_t r = (uint32_t)full;
    uint32_t no_borrow = (full > 0xFFFFFFFFull) ? 1u : 0u;
    c->cc = (no_borrow ? 2u : 0u) | (r != 0u ? 1u : 0u);
    return r;
}
JANUS_INLINE uint64_t s390x_sra64(janus_s390x_cpu_t *c, uint64_t a, uint32_t sh) {
    sh &= 63u;
    uint64_t r = (sh == 0u) ? a : ((a & (1ull << 63)) ? ((a >> sh) | (~0ull << (64u - sh))) : (a >> sh));
    c->cc = (r == 0ull) ? 0u : (((int64_t)r < 0) ? 1u : 2u);
    return r;
}
JANUS_INLINE uint32_t s390x_sra32(janus_s390x_cpu_t *c, uint32_t a, uint32_t sh) {
    sh &= 63u;
    uint32_t r;
    if (sh == 0u) {
        r = a;
    } else if (sh >= 32u) {
        r = (a & 0x80000000u) ? 0xFFFFFFFFu : 0u;
    } else {
        r = (a & 0x80000000u) ? ((a >> sh) | (~0u << (32u - sh))) : (a >> sh);
    }
    c->cc = (r == 0u) ? 0u : (((int32_t)r < 0) ? 1u : 2u);
    return r;
}
JANUS_INLINE uint64_t s390x_rol64(uint64_t a, uint32_t sh) {
    sh &= 63u;
    return sh ? ((a << sh) | (a >> (64u - sh))) : a;
}
JANUS_INLINE uint32_t s390x_rol32(uint32_t a, uint32_t sh) {
    sh &= 31u;
    return sh ? ((a << sh) | (a >> (32u - sh))) : a;
}
JANUS_INLINE uint64_t s390x_rot_mask(uint32_t i3, uint32_t i4) {
    uint32_t s = i3 & 63u;
    uint32_t e = i4 & 63u;
    uint64_t m = 0ull;
    uint32_t idx = s;
    for (;;) {
        m |= (1ull << (63u - idx));
        if (idx == e) break;
        idx = (idx + 1u) & 63u;
    }
    return m;
}
JANUS_INLINE void s390x_tm16(janus_s390x_cpu_t *c, uint16_t val, uint16_t mask) {
    uint16_t sel = (uint16_t)(val & mask);
    if (mask == 0u || sel == 0u) { c->cc = 0u; return; }
    if (sel == mask) { c->cc = 3u; return; }
    /* Find leftmost (highest) bit set in mask */
    uint16_t bit = 0x8000u;
    while (bit && !(mask & bit)) bit >>= 1;
    c->cc = (val & bit) ? 2u : 1u;
}
JANUS_INLINE void s390x_tm8(janus_s390x_cpu_t *c, uint8_t val, uint8_t mask) {
    uint8_t sel = (uint8_t)(val & mask);
    if (mask == 0u || sel == 0u) c->cc = 0u;
    else if (sel == mask) c->cc = 3u;
    else c->cc = 1u;
}
JANUS_INLINE void s390x_dlgr(janus_s390x_cpu_t *c, int r1, uint64_t divisor) {
    if (divisor == 0ull) {
        if (c->bus) c->bus->trap_count++;
        c->halted = 1;
        return;
    }
    unsigned __int128 num = (((unsigned __int128)c->r[r1]) << 64) | (unsigned __int128)c->r[(r1 + 1) & 15];
    unsigned __int128 q = num / (unsigned __int128)divisor;
    unsigned __int128 rem = num % (unsigned __int128)divisor;
    c->r[r1] = (uint64_t)rem;
    c->r[(r1 + 1) & 15] = (uint64_t)q;
}
JANUS_INLINE void s390x_dsgr(janus_s390x_cpu_t *c, int r1, int64_t divisor) {
    if (divisor == 0) {
        if (c->bus) c->bus->trap_count++;
        c->halted = 1;
        return;
    }
    int64_t num = (int64_t)c->r[(r1 + 1) & 15];
    if (num == INT64_MIN && divisor == -1) {
        c->r[r1] = 0ull;
        c->r[(r1 + 1) & 15] = (uint64_t)INT64_MIN;
        return;
    }
    c->r[r1] = (uint64_t)(num % divisor);
    c->r[(r1 + 1) & 15] = (uint64_t)(num / divisor);
}
JANUS_INLINE void s390x_dlr(janus_s390x_cpu_t *c, int r1, uint32_t divisor) {
    if (divisor == 0u) {
        if (c->bus) c->bus->trap_count++;
        c->halted = 1;
        return;
    }
    uint64_t num = (((uint64_t)(uint32_t)c->r[r1]) << 32) | (uint64_t)(uint32_t)c->r[(r1 + 1) & 15];
    s390x_w32(c, r1, (uint32_t)(num % divisor));
    s390x_w32(c, (r1 + 1) & 15, (uint32_t)(num / divisor));
}
JANUS_INLINE void s390x_dr(janus_s390x_cpu_t *c, int r1, int32_t divisor) {
    if (divisor == 0) {
        if (c->bus) c->bus->trap_count++;
        c->halted = 1;
        return;
    }
    int64_t num = (int64_t)((((uint64_t)(uint32_t)c->r[r1]) << 32) | (uint64_t)(uint32_t)c->r[(r1 + 1) & 15]);
    s390x_w32(c, r1, (uint32_t)(int32_t)(num % divisor));
    s390x_w32(c, (r1 + 1) & 15, (uint32_t)(int32_t)(num / divisor));
}
JANUS_INLINE uint16_t s390x_bswap16(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}
JANUS_INLINE uint32_t s390x_bswap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8)
         | ((v & 0x00FF0000u) >> 8)  | ((v & 0xFF000000u) >> 24);
}
JANUS_INLINE uint64_t s390x_bswap64(uint64_t v) {
    return ((uint64_t)s390x_bswap32((uint32_t)v) << 32) | (uint64_t)s390x_bswap32((uint32_t)(v >> 32));
}
#if defined(__GNUC__) || defined(__clang__)
#define JANUS_S390X_UNUSED __attribute__((unused))
#else
#define JANUS_S390X_UNUSED
#endif
static JANUS_S390X_UNUSED uint64_t janus_s390x_ctrl[16] = {0};
static JANUS_S390X_UNUSED uint32_t janus_s390x_ar[16] = {0};
static JANUS_S390X_UNUSED uint64_t janus_s390x_fpr[16] = {0};
#endif /* JANUS_S390X_EXTRA_HELPERS */'''


def _u64(val: int) -> str:
    return f"0x{val & 0xFFFFFFFFFFFFFFFF:x}ull"


def _u32(val: int) -> str:
    return f"0x{val & 0xFFFFFFFF:x}u"


def _sreg(reg_id: int) -> int:
    if reg_id in SYSZ_REG_IDX:
        return SYSZ_REG_IDX[reg_id]
    raise UnsupportedInstructionError(f"Unsupported s390x register id {reg_id}")


def _freg(reg_id: int) -> int:
    if reg_id in SYSZ_FREG_IDX:
        return SYSZ_FREG_IDX[reg_id]
    raise UnsupportedInstructionError(f"Unsupported s390x FP register id {reg_id}")


def _mem_ea(mem) -> str:
    """Build 64-bit effective address expression for z/Architecture D(X,B) operand.

    In z/Architecture, register 0 (SYSZ_REG_INVALID or SYSZ_REG_0) never contributes
    as a base or index register.
    """
    terms: List[str] = []
    if mem.base not in (S.SYSZ_REG_INVALID, S.SYSZ_REG_0):
        terms.append(f"c->r[{_sreg(mem.base)}]")
    if mem.index not in (S.SYSZ_REG_INVALID, S.SYSZ_REG_0):
        terms.append(f"c->r[{_sreg(mem.index)}]")
    if mem.disp != 0 or not terms:
        terms.append(_u64(mem.disp))
    return "(" + " + ".join(terms) + ")"


def _shift_amt(op) -> str:
    """Decode s390x shift amount encoded as D(B) or immediate (low 6 bits)."""
    if op.type == S.SYSZ_OP_IMM:
        return f"({op.imm & 63}u)"
    if op.type == S.SYSZ_OP_MEM:
        return f"((uint32_t){_mem_ea(op.mem)} & 63u)"
    if op.type == S.SYSZ_OP_REG:
        return f"((uint32_t)c->r[{_sreg(op.reg)}] & 63u)"
    raise UnsupportedInstructionError(f"Unsupported s390x shift operand type {op.type}")


def _split_cond_mnemonic(mn: str, stems: Tuple[str, ...]) -> Optional[Tuple[str, int]]:
    """Split extended mnemonic like `cgrjhe` -> (`cgrj`, 10) or `locghie` -> (`locghi`, 8)."""
    for stem in sorted(stems, key=len, reverse=True):
        if mn.startswith(stem):
            suf = mn[len(stem):]
            if suf in COND_SUFFIX_MASK:
                return stem, COND_SUFFIX_MASK[suf]
    return None


def _is_branch_or_term(ins: capstone.CsInsn) -> bool:
    mn = ins.mnemonic
    if mn in ("br", "b", "bc", "bcr", "brc", "brcl", "j", "jg", "bras", "brasl", "basr", "brct", "brctg", "brxh", "brxhg", "brxle", "brxlg"):
        return True
    if mn in ("crj", "cgrj", "clrj", "clgrj", "cij", "cgij", "clij", "clgij"):
        return True
    if _split_cond_mnemonic(mn, ("jg", "j", "clgrj", "cgrj", "clrj", "crj", "clgij", "cgij", "clij", "cij")):
        return True
    if mn.startswith("b") and mn.endswith("r") and len(mn) >= 3 and len(ins.operands) == 1 and mn[1:-1] in (
        "e", "z", "ne", "nz", "h", "p", "l", "m", "he", "nl", "nm", "le", "nh", "np", "o", "no",
    ):
        return True
    return False


def _extract_branch_info(ins: capstone.CsInsn) -> Tuple[str, Optional[int], bool]:
    """Return (kind, static_target_va_or_None, has_fallthrough) for CFG discovery."""
    mn = ins.mnemonic
    ops = ins.operands
    if mn in ("nop", "nopr", "jnop", "jgnop"):
        return "nop", None, True
    if mn == "bcr":
        mask = ops[0].imm & 0xF
        r2 = _sreg(ops[1].reg)
        if mask == 0 or r2 == 0:
            return "nop", None, True
        if mask == 15:
            return "br_reg", None, False
        return "bcr_reg", None, True
    if mn == "br":
        r2 = _sreg(ops[0].reg)
        if r2 == 0:
            return "nop", None, True
        return "br_reg", None, False
    # Extended conditional register branches (ber, bner, bhr, blr, bher, bler, bnlr, bnhr, bor, bnor, bmr, bpr, bzr, bnzr)
    if mn.startswith("b") and mn.endswith("r") and len(mn) >= 3 and len(ops) == 1:
        _cond_suffix = mn[1:-1]
        _br_masks = {
            "e": 8, "z": 8, "ne": 7, "nz": 7, "h": 2, "p": 2, "l": 4, "m": 4,
            "he": 10, "nl": 11, "nm": 11, "le": 12, "nh": 13, "np": 13, "o": 1, "no": 14,
        }
        if _cond_suffix in _br_masks:
            r2 = _sreg(ops[0].reg)
            if r2 == 0:
                return "nop", None, True
            return "bcr_reg_ext", None, True
    if mn == "b":
        return "b_mem", None, False
    if mn == "bc":
        mask = ops[0].imm & 0xF
        if mask == 0:
            return "nop", None, True
        if mask == 15:
            return "b_mem", None, False
        return "bc_mem", None, True
    if mn in ("brxh", "brxhg", "brxle", "brxlg"):
        return "brxh", ops[2].imm & 0xFFFFFFFFFFFFFFFF, True
    if mn in ("j", "jg"):
        return "j_uncond", ops[0].imm & 0xFFFFFFFFFFFFFFFF, False
    if mn in ("brc", "brcl"):
        mask = ops[0].imm & 0xF
        tgt = ops[1].imm & 0xFFFFFFFFFFFFFFFF
        if mask == 0:
            return "nop", None, True
        if mask == 15:
            return "j_uncond", tgt, False
        return "j_cond", tgt, True
    if mn in ("bras", "brasl"):
        return "call_rel", ops[1].imm & 0xFFFFFFFFFFFFFFFF, True
    if mn == "basr":
        r2 = _sreg(ops[1].reg)
        if r2 == 0:
            return "basr_pc", None, True
        return "call_reg", None, True
    if mn in ("brct", "brctg"):
        return "brct", ops[1].imm & 0xFFFFFFFFFFFFFFFF, True
    if mn in ("crj", "cgrj", "clrj", "clgrj", "cij", "cgij", "clij", "clgij"):
        tgt = ops[3].imm & 0xFFFFFFFFFFFFFFFF
        return "cmp_br_base", tgt, True
    sp_j = _split_cond_mnemonic(mn, ("jg", "j"))
    if sp_j:
        return "j_cond_ext", ops[0].imm & 0xFFFFFFFFFFFFFFFF, True
    sp_cb = _split_cond_mnemonic(mn, ("clgrj", "cgrj", "clrj", "crj", "clgij", "cgij", "clij", "cij"))
    if sp_cb:
        return "cmp_br_ext", ops[2].imm & 0xFFFFFFFFFFFFFFFF, True
    return "normal", None, True


def _disasm_one_s390x(md: capstone.Cs, drv: LoadedDriver, va: int) -> Optional[capstone.CsInsn]:
    if not drv.is_code_va(va):
        return None
    off = va - drv.image_base
    if off < 0 or off + 2 > len(drv.image):
        return None
    avail = min(6, len(drv.image) - off)
    chunk = bytes(drv.image[off : off + avail])
    for ins in md.disasm(chunk, va, count=1):
        return ins
    return None


def _discover_s390x_cfg(
    drv: LoadedDriver,
    md: capstone.Cs,
    extra_roots: Optional[Sequence[int]] = None,
) -> Tuple[Dict[int, capstone.CsInsn], Set[int]]:
    """Fixed-point recursive descent CFG discovery for s390x variable-length (2/4/6-byte) instructions."""
    insns: Dict[int, capstone.CsInsn] = {}
    leaders: Set[int] = set()
    worklist: List[int] = []
    visited: Set[int] = set()

    def add_leader(va: int) -> None:
        va &= 0xFFFFFFFFFFFFFFFF
        if (va & 1) != 0 or not drv.is_code_va(va):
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
    if extra_roots:
        for rva in extra_roots:
            add_leader(rva)

    larl_regs: Dict[int, int] = {}
    scanned_tables: Set[int] = set()

    def scan_pic_table(table_va: int, branch_va: int) -> bool:
        if table_va in scanned_tables:
            return True
        toff = table_va - drv.image_base
        if toff < 0 or toff + 8 > len(drv.image):
            return False
        found: List[int] = []
        for idx in range(256):
            p = toff + idx * 8
            if p + 8 > len(drv.image):
                break
            rel = struct.unpack_from(">q", drv.image, p)[0]
            cand = (table_va + rel) & 0xFFFFFFFFFFFFFFFF
            if (cand & 1) != 0 or not drv.is_code_va(cand) or abs(cand - branch_va) > 0x10000:
                break
            found.append(cand)
        if len(found) >= 2:
            scanned_tables.add(table_va)
            for cand in found:
                add_leader(cand)
            return True
        return False

    while worklist:
        va = worklist.pop()
        block_larl: Dict[int, int] = {}
        while True:
            if va in insns:
                ins = insns[va]
            else:
                ins = _disasm_one_s390x(md, drv, va)
                if ins is None:
                    break
                insns[va] = ins

            nxt = (va + ins.size) & 0xFFFFFFFFFFFFFFFF
            if ins.mnemonic == "larl" and len(ins.operands) >= 2 and ins.operands[0].type == S.SYSZ_OP_REG:
                r_dst = _sreg(ins.operands[0].reg)
                t_va = ins.operands[1].imm & 0xFFFFFFFFFFFFFFFF
                if (t_va & 1) == 0 and drv.is_code_va(t_va):
                    add_leader(t_va)
                elif drv.image_base <= t_va < drv.image_base + len(drv.image):
                    block_larl[r_dst] = t_va
                    larl_regs[r_dst] = t_va
            if _is_branch_or_term(ins):
                kind, tgt, has_fall = _extract_branch_info(ins)
                if kind == "b_mem" and ins.operands:
                    mem_op = ins.operands[0].mem if ins.mnemonic == "b" else ins.operands[1].mem
                    for reg_id in (mem_op.base, mem_op.index):
                        if reg_id not in (S.SYSZ_REG_INVALID, S.SYSZ_REG_0):
                            rn = _sreg(reg_id)
                            tbase = block_larl.get(rn) or larl_regs.get(rn)
                            if tbase is not None:
                                scan_pic_table(tbase, va)
                if kind in ("nop", "basr_pc"):
                    va = nxt
                    if va in leaders:
                        break
                    continue
                if tgt is not None:
                    add_leader(tgt)
                if has_fall:
                    add_leader(nxt)
                break

            va = nxt
            if va in leaders:
                break

    return insns, leaders


def _emit_s390x_nonbranch(ins: capstone.CsInsn, drv: Optional[LoadedDriver] = None) -> str:
    """Emit C statement(s) for a non-branch IBM z/Architecture instruction."""
    mn = ins.mnemonic
    ops = ins.operands

    if mn in ("nop", "nopr", "jnop", "jgnop", "pfd", "pfdrl"):
        return "/* nop / prefetch */"

    # ------------------------------------------------------------------
    # Immediate & halfword/fullword loads
    # ------------------------------------------------------------------
    if mn == "lghi":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = {_u64(ops[1].imm)};"
    if mn == "lgfi":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = {_u64(ops[1].imm)};"
    if mn == "lhi":
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, {_u32(ops[1].imm)});"
    if mn == "llill":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = {_u64(ops[1].imm & 0xFFFF)};"
    if mn == "llilh":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = {_u64((ops[1].imm & 0xFFFF) << 16)};"
    if mn == "llihl":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = {_u64((ops[1].imm & 0xFFFF) << 32)};"
    if mn == "llihh":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = {_u64((ops[1].imm & 0xFFFF) << 48)};"
    if mn == "llilf":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = {_u64(ops[1].imm & 0xFFFFFFFF)};"
    if mn == "llihf":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = {_u64((ops[1].imm & 0xFFFFFFFF) << 32)};"
    if mn == "iilf":
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, {_u32(ops[1].imm)});"
    if mn == "iihf":
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32h(c, {r1}, {_u32(ops[1].imm)});"
    if mn == "iill":
        return f"s390x_w16_part(c, {_sreg(ops[0].reg)}, (uint16_t)0x{ops[1].imm & 0xFFFF:x}u, 0);"
    if mn == "iilh":
        return f"s390x_w16_part(c, {_sreg(ops[0].reg)}, (uint16_t)0x{ops[1].imm & 0xFFFF:x}u, 16);"
    if mn == "iihl":
        return f"s390x_w16_part(c, {_sreg(ops[0].reg)}, (uint16_t)0x{ops[1].imm & 0xFFFF:x}u, 32);"
    if mn == "iihh":
        return f"s390x_w16_part(c, {_sreg(ops[0].reg)}, (uint16_t)0x{ops[1].imm & 0xFFFF:x}u, 48);"

    # ------------------------------------------------------------------
    # Register-to-register moves, extensions, sign/complement/abs
    # ------------------------------------------------------------------
    if mn == "lgr":
        return f"c->r[{_sreg(ops[0].reg)}] = c->r[{_sreg(ops[1].reg)}];"
    if mn == "lr":
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, (uint32_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn == "lgfr":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)(int64_t)(int32_t)(uint32_t)c->r[{_sreg(ops[1].reg)}];"
    if mn == "llgfr":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)(uint32_t)c->r[{_sreg(ops[1].reg)}];"
    if mn == "lghr":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)(int64_t)(int16_t)(uint16_t)c->r[{_sreg(ops[1].reg)}];"
    if mn == "lgbr":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)(int64_t)(int8_t)(uint8_t)c->r[{_sreg(ops[1].reg)}];"
    if mn == "llghr":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)(uint16_t)c->r[{_sreg(ops[1].reg)}];"
    if mn == "llgcr":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)(uint8_t)c->r[{_sreg(ops[1].reg)}];"
    if mn == "lhr":
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, (uint32_t)(int32_t)(int16_t)(uint16_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn == "lbr":
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, (uint32_t)(int32_t)(int8_t)(uint8_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn == "llhr":
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, (uint32_t)(uint16_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn == "llcr":
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, (uint32_t)(uint8_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn == "lcgr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return (
            f"{{ uint64_t _v = c->r[{r2}]; uint64_t _r = 0ull - _v; "
            f"c->cc = (_v == (1ull << 63)) ? 3u : ((_r == 0ull) ? 0u : (((int64_t)_r < 0) ? 1u : 2u)); "
            f"c->r[{r1}] = _r; }}"
        )
    if mn == "lcr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return (
            f"{{ uint32_t _v = (uint32_t)c->r[{r2}]; uint32_t _r = 0u - _v; "
            f"c->cc = (_v == 0x80000000u) ? 3u : ((_r == 0u) ? 0u : (((int32_t)_r < 0) ? 1u : 2u)); "
            f"s390x_w32(c, {r1}, _r); }}"
        )
    if mn == "lngr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return (
            f"{{ int64_t _v = (int64_t)c->r[{r2}]; "
            f"uint64_t _r = (_v > 0) ? (0ull - (uint64_t)_v) : (uint64_t)_v; "
            f"c->cc = (_r == 0ull) ? 0u : 1u; c->r[{r1}] = _r; }}"
        )
    if mn == "lnr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return (
            f"{{ int32_t _v = (int32_t)(uint32_t)c->r[{r2}]; "
            f"uint32_t _r = (_v > 0) ? (0u - (uint32_t)_v) : (uint32_t)_v; "
            f"c->cc = (_r == 0u) ? 0u : 1u; s390x_w32(c, {r1}, _r); }}"
        )
    if mn == "lpgr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return (
            f"{{ uint64_t _v = c->r[{r2}]; "
            f"uint64_t _r = ((int64_t)_v < 0) ? (0ull - _v) : _v; "
            f"c->cc = (_v == (1ull << 63)) ? 3u : ((_r == 0ull) ? 0u : 2u); c->r[{r1}] = _r; }}"
        )
    if mn == "lpr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return (
            f"{{ uint32_t _v = (uint32_t)c->r[{r2}]; "
            f"uint32_t _r = ((int32_t)_v < 0) ? (0u - _v) : _v; "
            f"c->cc = (_v == 0x80000000u) ? 3u : ((_r == 0u) ? 0u : 2u); s390x_w32(c, {r1}, _r); }}"
        )
    if mn == "lrvr":
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, s390x_bswap32((uint32_t)c->r[{_sreg(ops[1].reg)}]));"
    if mn == "lrvgr":
        return f"c->r[{_sreg(ops[0].reg)}] = s390x_bswap64(c->r[{_sreg(ops[1].reg)}]);"

    # ------------------------------------------------------------------
    # Load Address & PC-Relative Load Address
    # ------------------------------------------------------------------
    if mn in ("la", "lay"):
        return f"c->r[{_sreg(ops[0].reg)}] = {_mem_ea(ops[1].mem)};"
    if mn == "larl":
        return f"c->r[{_sreg(ops[0].reg)}] = {_u64(ops[1].imm)};"

    # ------------------------------------------------------------------
    # Memory Loads & Stores (Big-Endian)
    # ------------------------------------------------------------------
    if mn == "lg":
        return f"c->r[{_sreg(ops[0].reg)}] = janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)});"
    if mn in ("l", "ly"):
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn in ("lh", "lhy"):
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, (uint32_t)(int32_t)(int16_t)janus_s390x_mem_r16(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "lgh":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)(int64_t)(int16_t)janus_s390x_mem_r16(c->bus, {_mem_ea(ops[1].mem)});"
    if mn == "lgf":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)(int64_t)(int32_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)});"
    if mn == "llgf":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)});"
    if mn == "llgh":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)janus_s390x_mem_r16(c->bus, {_mem_ea(ops[1].mem)});"
    if mn == "llgc":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)janus_s390x_mem_r8(c->bus, {_mem_ea(ops[1].mem)});"
    if mn == "llh":
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, (uint32_t)janus_s390x_mem_r16(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "llc":
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, (uint32_t)janus_s390x_mem_r8(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "lb":
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, (uint32_t)(int32_t)(int8_t)janus_s390x_mem_r8(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "lgb":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)(int64_t)(int8_t)janus_s390x_mem_r8(c->bus, {_mem_ea(ops[1].mem)});"
    if mn in ("ic", "icy"):
        return f"s390x_w8l(c, {_sreg(ops[0].reg)}, janus_s390x_mem_r8(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "lrvh":
        return f"s390x_w16_part(c, {_sreg(ops[0].reg)}, s390x_bswap16(janus_s390x_mem_r16(c->bus, {_mem_ea(ops[1].mem)})), 0);"
    if mn == "lrv":
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, s390x_bswap32(janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)})));"
    if mn == "lrvg":
        return f"c->r[{_sreg(ops[0].reg)}] = s390x_bswap64(janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}));"

    # PC-relative loads & stores
    if mn == "lrl":
        return f"s390x_w32(c, {_sreg(ops[0].reg)}, janus_s390x_mem_r32(c->bus, {_u64(ops[1].imm)}));"
    if mn == "lgrl":
        return f"c->r[{_sreg(ops[0].reg)}] = janus_s390x_mem_r64(c->bus, {_u64(ops[1].imm)});"
    if mn == "llgfrl":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)janus_s390x_mem_r32(c->bus, {_u64(ops[1].imm)});"
    if mn == "lgfrl":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)(int64_t)(int32_t)janus_s390x_mem_r32(c->bus, {_u64(ops[1].imm)});"
    if mn == "lghrl":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)(int64_t)(int16_t)janus_s390x_mem_r16(c->bus, {_u64(ops[1].imm)});"
    if mn == "llghrl":
        return f"c->r[{_sreg(ops[0].reg)}] = (uint64_t)janus_s390x_mem_r16(c->bus, {_u64(ops[1].imm)});"
    if mn == "strl":
        return f"janus_s390x_mem_w32(c->bus, {_u64(ops[1].imm)}, (uint32_t)c->r[{_sreg(ops[0].reg)}]);"
    if mn == "stgrl":
        return f"janus_s390x_mem_w64(c->bus, {_u64(ops[1].imm)}, c->r[{_sreg(ops[0].reg)}]);"
    if mn == "sthrl":
        return f"janus_s390x_mem_w16(c->bus, {_u64(ops[1].imm)}, (uint16_t)c->r[{_sreg(ops[0].reg)}]);"

    # Standard stores
    if mn == "stg":
        return f"janus_s390x_mem_w64(c->bus, {_mem_ea(ops[1].mem)}, c->r[{_sreg(ops[0].reg)}]);"
    if mn in ("st", "sty"):
        return f"janus_s390x_mem_w32(c->bus, {_mem_ea(ops[1].mem)}, (uint32_t)c->r[{_sreg(ops[0].reg)}]);"
    if mn in ("sth", "sthy"):
        return f"janus_s390x_mem_w16(c->bus, {_mem_ea(ops[1].mem)}, (uint16_t)c->r[{_sreg(ops[0].reg)}]);"
    if mn in ("stc", "stcy"):
        return f"janus_s390x_mem_w8(c->bus, {_mem_ea(ops[1].mem)}, (uint8_t)c->r[{_sreg(ops[0].reg)}]);"
    if mn == "strvh":
        return f"janus_s390x_mem_w16(c->bus, {_mem_ea(ops[1].mem)}, s390x_bswap16((uint16_t)c->r[{_sreg(ops[0].reg)}]));"
    if mn == "strv":
        return f"janus_s390x_mem_w32(c->bus, {_mem_ea(ops[1].mem)}, s390x_bswap32((uint32_t)c->r[{_sreg(ops[0].reg)}]));"
    if mn == "strvg":
        return f"janus_s390x_mem_w64(c->bus, {_mem_ea(ops[1].mem)}, s390x_bswap64(c->r[{_sreg(ops[0].reg)}]));"
    if mn in ("mvi", "mviy"):
        return f"janus_s390x_mem_w8(c->bus, {_mem_ea(ops[0].mem)}, (uint8_t)0x{ops[1].imm & 0xFF:x}u);"
    if mn == "mvhhi":
        return f"janus_s390x_mem_w16(c->bus, {_mem_ea(ops[0].mem)}, (uint16_t)0x{ops[1].imm & 0xFFFF:x}u);"
    if mn in ("mvhi", "mvsi"):
        return f"janus_s390x_mem_w32(c->bus, {_mem_ea(ops[0].mem)}, {_u32(ops[1].imm)});"
    if mn == "mvghi":
        return f"janus_s390x_mem_w64(c->bus, {_mem_ea(ops[0].mem)}, {_u64(ops[1].imm)});"

    # Load/Store Multiple (stmg / lmg / stm / lm / stmy / lmy)
    if mn == "stmg":
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        ea = _mem_ea(ops[2].mem)
        regs: List[int] = []
        cur = r1
        while True:
            regs.append(cur)
            if cur == r3:
                break
            cur = (cur + 1) & 15
        parts = [f"uint64_t _ea = {ea};"]
        for i, rr in enumerate(regs):
            parts.append(f"janus_s390x_mem_w64(c->bus, _ea + {i * 8}ull, c->r[{rr}]);")
        return "{ " + " ".join(parts) + " }"
    if mn == "lmg":
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        ea = _mem_ea(ops[2].mem)
        regs = []
        cur = r1
        while True:
            regs.append(cur)
            if cur == r3:
                break
            cur = (cur + 1) & 15
        parts = [f"uint64_t _ea = {ea};"]
        for i, rr in enumerate(regs):
            parts.append(f"c->r[{rr}] = janus_s390x_mem_r64(c->bus, _ea + {i * 8}ull);")
        return "{ " + " ".join(parts) + " }"
    if mn in ("stm", "stmy"):
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        ea = _mem_ea(ops[2].mem)
        regs = []
        cur = r1
        while True:
            regs.append(cur)
            if cur == r3:
                break
            cur = (cur + 1) & 15
        parts = [f"uint64_t _ea = {ea};"]
        for i, rr in enumerate(regs):
            parts.append(f"janus_s390x_mem_w32(c->bus, _ea + {i * 4}ull, (uint32_t)c->r[{rr}]);")
        return "{ " + " ".join(parts) + " }"
    if mn in ("lm", "lmy"):
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        ea = _mem_ea(ops[2].mem)
        regs = []
        cur = r1
        while True:
            regs.append(cur)
            if cur == r3:
                break
            cur = (cur + 1) & 15
        parts = [f"uint64_t _ea = {ea};"]
        for i, rr in enumerate(regs):
            parts.append(f"s390x_w32(c, {rr}, janus_s390x_mem_r32(c->bus, _ea + {i * 4}ull));")
        return "{ " + " ".join(parts) + " }"

    # ------------------------------------------------------------------
    # Arithmetic: Add, Sub, Logical Add/Sub, Multiply, Divide
    # ------------------------------------------------------------------
    if mn == "agr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_add_s64(c, c->r[{r1}], c->r[{r2}]);"
    if mn == "ag":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_add_s64(c, c->r[{r1}], janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "agf":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_add_s64(c, c->r[{r1}], (uint64_t)(int64_t)(int32_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "agfr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_add_s64(c, c->r[{r1}], (uint64_t)(int64_t)(int32_t)(uint32_t)c->r[{r2}]);"
    if mn == "agh":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_add_s64(c, c->r[{r1}], (uint64_t)(int64_t)(int16_t)janus_s390x_mem_r16(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn in ("aghi", "agfi"):
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_add_s64(c, c->r[{r1}], {_u64(ops[1].imm)});"
    if mn == "agrk":
        r1, r2, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg), _sreg(ops[2].reg)
        return f"c->r[{r1}] = s390x_add_s64(c, c->r[{r2}], c->r[{r3}]);"
    if mn == "aghik":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_add_s64(c, c->r[{r2}], {_u64(ops[2].imm)});"
    if mn == "agsi":
        ea = _mem_ea(ops[0].mem)
        return f"{{ uint64_t _ea = {ea}; janus_s390x_mem_w64(c->bus, _ea, s390x_add_s64(c, janus_s390x_mem_r64(c->bus, _ea), {_u64(ops[1].imm)})); }}"
    if mn == "ar":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"s390x_w32(c, {r1}, s390x_add_s32(c, (uint32_t)c->r[{r1}], (uint32_t)c->r[{r2}]));"
    if mn in ("a", "ay"):
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, s390x_add_s32(c, (uint32_t)c->r[{r1}], janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)})));"
    if mn in ("ah", "ahy"):
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, s390x_add_s32(c, (uint32_t)c->r[{r1}], (uint32_t)(int32_t)(int16_t)janus_s390x_mem_r16(c->bus, {_mem_ea(ops[1].mem)})));"
    if mn in ("ahi", "afi"):
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, s390x_add_s32(c, (uint32_t)c->r[{r1}], {_u32(ops[1].imm)}));"
    if mn == "ark":
        r1, r2, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg), _sreg(ops[2].reg)
        return f"s390x_w32(c, {r1}, s390x_add_s32(c, (uint32_t)c->r[{r2}], (uint32_t)c->r[{r3}]));"
    if mn == "ahik":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"s390x_w32(c, {r1}, s390x_add_s32(c, (uint32_t)c->r[{r2}], {_u32(ops[2].imm)}));"
    if mn == "asi":
        ea = _mem_ea(ops[0].mem)
        return f"{{ uint64_t _ea = {ea}; janus_s390x_mem_w32(c->bus, _ea, s390x_add_s32(c, janus_s390x_mem_r32(c->bus, _ea), {_u32(ops[1].imm)})); }}"

    if mn == "algr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_add_u64(c, c->r[{r1}], c->r[{r2}], 0ull);"
    if mn == "alg":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_add_u64(c, c->r[{r1}], janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}), 0ull);"
    if mn == "algf":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_add_u64(c, c->r[{r1}], (uint64_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}), 0ull);"
    if mn == "algfr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_add_u64(c, c->r[{r1}], (uint64_t)(uint32_t)c->r[{r2}], 0ull);"
    if mn == "algfi":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_add_u64(c, c->r[{r1}], {_u64(ops[1].imm & 0xFFFFFFFF)}, 0ull);"
    if mn == "algrk":
        r1, r2, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg), _sreg(ops[2].reg)
        return f"c->r[{r1}] = s390x_add_u64(c, c->r[{r2}], c->r[{r3}], 0ull);"
    if mn == "alghsik":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_add_u64(c, c->r[{r2}], {_u64(ops[2].imm)}, 0ull);"
    if mn == "alcgr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_add_u64(c, c->r[{r1}], c->r[{r2}], (c->cc >= 2u) ? 1ull : 0ull);"
    if mn == "alr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"s390x_w32(c, {r1}, s390x_add_u32(c, (uint32_t)c->r[{r1}], (uint32_t)c->r[{r2}], 0u));"
    if mn in ("al", "aly"):
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, s390x_add_u32(c, (uint32_t)c->r[{r1}], janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}), 0u));"
    if mn == "alfi":
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, s390x_add_u32(c, (uint32_t)c->r[{r1}], {_u32(ops[1].imm)}, 0u));"
    if mn == "alrk":
        r1, r2, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg), _sreg(ops[2].reg)
        return f"s390x_w32(c, {r1}, s390x_add_u32(c, (uint32_t)c->r[{r2}], (uint32_t)c->r[{r3}], 0u));"
    if mn == "alhsik":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"s390x_w32(c, {r1}, s390x_add_u32(c, (uint32_t)c->r[{r2}], {_u32(ops[2].imm)}, 0u));"
    if mn == "alcr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"s390x_w32(c, {r1}, s390x_add_u32(c, (uint32_t)c->r[{r1}], (uint32_t)c->r[{r2}], (c->cc >= 2u) ? 1u : 0u));"

    if mn == "sgr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_sub_s64(c, c->r[{r1}], c->r[{r2}]);"
    if mn == "sg":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_sub_s64(c, c->r[{r1}], janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "sgf":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_sub_s64(c, c->r[{r1}], (uint64_t)(int64_t)(int32_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "sgfr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_sub_s64(c, c->r[{r1}], (uint64_t)(int64_t)(int32_t)(uint32_t)c->r[{r2}]);"
    if mn == "sgh":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_sub_s64(c, c->r[{r1}], (uint64_t)(int64_t)(int16_t)janus_s390x_mem_r16(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "sgrk":
        r1, r2, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg), _sreg(ops[2].reg)
        return f"c->r[{r1}] = s390x_sub_s64(c, c->r[{r2}], c->r[{r3}]);"
    if mn == "sr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"s390x_w32(c, {r1}, s390x_sub_s32(c, (uint32_t)c->r[{r1}], (uint32_t)c->r[{r2}]));"
    if mn in ("s", "sy"):
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, s390x_sub_s32(c, (uint32_t)c->r[{r1}], janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)})));"
    if mn in ("sh", "shy"):
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, s390x_sub_s32(c, (uint32_t)c->r[{r1}], (uint32_t)(int32_t)(int16_t)janus_s390x_mem_r16(c->bus, {_mem_ea(ops[1].mem)})));"
    if mn == "srk":
        r1, r2, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg), _sreg(ops[2].reg)
        return f"s390x_w32(c, {r1}, s390x_sub_s32(c, (uint32_t)c->r[{r2}], (uint32_t)c->r[{r3}]));"

    if mn == "slgr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_sub_u64(c, c->r[{r1}], c->r[{r2}], 0ull);"
    if mn == "slg":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_sub_u64(c, c->r[{r1}], janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}), 0ull);"
    if mn == "slgf":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_sub_u64(c, c->r[{r1}], (uint64_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}), 0ull);"
    if mn == "slgfr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_sub_u64(c, c->r[{r1}], (uint64_t)(uint32_t)c->r[{r2}], 0ull);"
    if mn == "slgfi":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = s390x_sub_u64(c, c->r[{r1}], {_u64(ops[1].imm & 0xFFFFFFFF)}, 0ull);"
    if mn == "slgrk":
        r1, r2, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg), _sreg(ops[2].reg)
        return f"c->r[{r1}] = s390x_sub_u64(c, c->r[{r2}], c->r[{r3}], 0ull);"
    if mn == "slbgr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_sub_u64(c, c->r[{r1}], c->r[{r2}], (c->cc < 2u) ? 1ull : 0ull);"
    if mn == "slr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"s390x_w32(c, {r1}, s390x_sub_u32(c, (uint32_t)c->r[{r1}], (uint32_t)c->r[{r2}], 0u));"
    if mn in ("sl", "sly"):
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, s390x_sub_u32(c, (uint32_t)c->r[{r1}], janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}), 0u));"
    if mn == "slfi":
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, s390x_sub_u32(c, (uint32_t)c->r[{r1}], {_u32(ops[1].imm)}, 0u));"
    if mn == "slrk":
        r1, r2, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg), _sreg(ops[2].reg)
        return f"s390x_w32(c, {r1}, s390x_sub_u32(c, (uint32_t)c->r[{r2}], (uint32_t)c->r[{r3}], 0u));"
    if mn == "slbr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"s390x_w32(c, {r1}, s390x_sub_u32(c, (uint32_t)c->r[{r1}], (uint32_t)c->r[{r2}], (c->cc < 2u) ? 1u : 0u));"

    # Multiply
    if mn == "msgr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = c->r[{r1}] * c->r[{r2}];"
    if mn == "msg":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = c->r[{r1}] * janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)});"
    if mn in ("mghi", "msgfi"):
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = c->r[{r1}] * {_u64(ops[1].imm)};"
    if mn == "msgfr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = c->r[{r1}] * (uint64_t)(int64_t)(int32_t)(uint32_t)c->r[{r2}];"
    if mn == "msgf":
        r1 = _sreg(ops[0].reg)
        return f"c->r[{r1}] = c->r[{r1}] * (uint64_t)(int64_t)(int32_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)});"
    if mn in ("mhi", "msfi"):
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, (uint32_t)c->r[{r1}] * {_u32(ops[1].imm)});"
    if mn == "msr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"s390x_w32(c, {r1}, (uint32_t)c->r[{r1}] * (uint32_t)c->r[{r2}]);"
    if mn in ("ms", "msy"):
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, (uint32_t)c->r[{r1}] * janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "mlgr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return (
            f"{{ unsigned __int128 _p = (unsigned __int128)c->r[{(r1 + 1) & 15}] * (unsigned __int128)c->r[{r2}]; "
            f"c->r[{r1}] = (uint64_t)(_p >> 64); c->r[{(r1 + 1) & 15}] = (uint64_t)_p; }}"
        )
    if mn == "mlr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return (
            f"{{ uint64_t _p = (uint64_t)(uint32_t)c->r[{(r1 + 1) & 15}] * (uint64_t)(uint32_t)c->r[{r2}]; "
            f"s390x_w32(c, {r1}, (uint32_t)(_p >> 32)); s390x_w32(c, {(r1 + 1) & 15}, (uint32_t)_p); }}"
        )

    # Divide
    if mn == "dlgr":
        return f"s390x_dlgr(c, {_sreg(ops[0].reg)}, c->r[{_sreg(ops[1].reg)}]);"
    if mn == "dlg":
        return f"s390x_dlgr(c, {_sreg(ops[0].reg)}, janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "dsgr":
        return f"s390x_dsgr(c, {_sreg(ops[0].reg)}, (int64_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn == "dsg":
        return f"s390x_dsgr(c, {_sreg(ops[0].reg)}, (int64_t)janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "dsgfr":
        return f"s390x_dsgr(c, {_sreg(ops[0].reg)}, (int64_t)(int32_t)(uint32_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn == "dsgf":
        return f"s390x_dsgr(c, {_sreg(ops[0].reg)}, (int64_t)(int32_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "dlr":
        return f"s390x_dlr(c, {_sreg(ops[0].reg)}, (uint32_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn == "dl":
        return f"s390x_dlr(c, {_sreg(ops[0].reg)}, janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "dr":
        return f"s390x_dr(c, {_sreg(ops[0].reg)}, (int32_t)(uint32_t)c->r[{_sreg(ops[1].reg)}]);"

    # ------------------------------------------------------------------
    # Bitwise Logical (AND / OR / XOR)
    # ------------------------------------------------------------------
    if mn in ("ngr", "ogr", "xgr"):
        op_c = {"ngr": "&", "ogr": "|", "xgr": "^"}[mn]
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"{{ uint64_t _r = c->r[{r1}] {op_c} c->r[{r2}]; c->r[{r1}] = _r; c->cc = (_r == 0ull) ? 0u : 1u; }}"
    if mn in ("ngrk", "ogrk", "xgrk"):
        op_c = {"ngrk": "&", "ogrk": "|", "xgrk": "^"}[mn]
        r1, r2, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg), _sreg(ops[2].reg)
        return f"{{ uint64_t _r = c->r[{r2}] {op_c} c->r[{r3}]; c->r[{r1}] = _r; c->cc = (_r == 0ull) ? 0u : 1u; }}"
    if mn in ("ng", "og", "xg"):
        op_c = {"ng": "&", "og": "|", "xg": "^"}[mn]
        r1 = _sreg(ops[0].reg)
        return f"{{ uint64_t _r = c->r[{r1}] {op_c} janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}); c->r[{r1}] = _r; c->cc = (_r == 0ull) ? 0u : 1u; }}"
    if mn in ("nr", "or", "xr"):
        op_c = {"nr": "&", "or": "|", "xr": "^"}[mn]
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"{{ uint32_t _r = (uint32_t)c->r[{r1}] {op_c} (uint32_t)c->r[{r2}]; s390x_w32(c, {r1}, _r); c->cc = (_r == 0u) ? 0u : 1u; }}"
    if mn in ("nrk", "ork", "xrk"):
        op_c = {"nrk": "&", "ork": "|", "xrk": "^"}[mn]
        r1, r2, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg), _sreg(ops[2].reg)
        return f"{{ uint32_t _r = (uint32_t)c->r[{r2}] {op_c} (uint32_t)c->r[{r3}]; s390x_w32(c, {r1}, _r); c->cc = (_r == 0u) ? 0u : 1u; }}"
    if mn in ("n", "ny", "o", "oy", "x", "xy"):
        op_c = {"n": "&", "ny": "&", "o": "|", "oy": "|", "x": "^", "xy": "^"}[mn]
        r1 = _sreg(ops[0].reg)
        return f"{{ uint32_t _r = (uint32_t)c->r[{r1}] {op_c} janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}); s390x_w32(c, {r1}, _r); c->cc = (_r == 0u) ? 0u : 1u; }}"
    if mn in ("ni", "niy", "oi", "oiy", "xi", "xiy"):
        op_c = {"ni": "&", "niy": "&", "oi": "|", "oiy": "|", "xi": "^", "xiy": "^"}[mn]
        ea = _mem_ea(ops[0].mem)
        imm = ops[1].imm & 0xFF
        return f"{{ uint64_t _ea = {ea}; uint8_t _r = (uint8_t)(janus_s390x_mem_r8(c->bus, _ea) {op_c} 0x{imm:x}u); janus_s390x_mem_w8(c->bus, _ea, _r); c->cc = (_r == 0u) ? 0u : 1u; }}"
    if mn in ("nilf", "oilf", "xilf"):
        op_c = {"nilf": "&", "oilf": "|", "xilf": "^"}[mn]
        r1 = _sreg(ops[0].reg)
        return f"{{ uint32_t _r = (uint32_t)c->r[{r1}] {op_c} {_u32(ops[1].imm)}; s390x_w32(c, {r1}, _r); c->cc = (_r == 0u) ? 0u : 1u; }}"
    if mn in ("nihf", "oihf", "xihf"):
        op_c = {"nihf": "&", "oihf": "|", "xihf": "^"}[mn]
        r1 = _sreg(ops[0].reg)
        return f"{{ uint32_t _r = (uint32_t)(c->r[{r1}] >> 32) {op_c} {_u32(ops[1].imm)}; s390x_w32h(c, {r1}, _r); c->cc = (_r == 0u) ? 0u : 1u; }}"
    if mn in ("nill", "nilh", "nihl", "nihh", "oill", "oilh", "oihl", "oihh"):
        op_c = "&" if mn[0] == "n" else "|"
        sh = {"ll": 0, "lh": 16, "hl": 32, "hh": 48}[mn[2:]]
        r1 = _sreg(ops[0].reg)
        imm = ops[1].imm & 0xFFFF
        return (
            f"{{ uint16_t _r = (uint16_t)(((c->r[{r1}] >> {sh}) & 0xFFFFull) {op_c} 0x{imm:x}u); "
            f"s390x_w16_part(c, {r1}, _r, {sh}); c->cc = (_r == 0u) ? 0u : 1u; }}"
        )

    # Rotate-then-insert / AND / OR / XOR selected bits (RISBG/RISBGN/RNSBG/ROSBG/RXSBG)
    if mn in ("risbg", "risbgn", "rnsbg", "rosbg", "rxsbg"):
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        i3, i4, i5 = ops[2].imm & 0xFF, ops[3].imm & 0xFF, ops[4].imm & 0xFF
        rot = i5 & 63
        if mn in ("risbg", "risbgn"):
            zero_unsel = 1 if (i4 & 0x80) else 0
            set_cc = (mn == "risbg")
            base_expr = "0ull" if zero_unsel else f"(c->r[{r1}] & ~_m)"
            cc_stmt = "c->cc = (_res == 0ull) ? 0u : 1u;" if set_cc else ""
            return (
                f"{{ uint64_t _m = s390x_rot_mask({i3}u, {i4}u); "
                f"uint64_t _rot = s390x_rol64(c->r[{r2}], {rot}u); "
                f"uint64_t _res = {base_expr} | (_rot & _m); "
                f"c->r[{r1}] = _res; {cc_stmt} }}"
            )
        op_c = {"rnsbg": "&", "rosbg": "|", "rxsbg": "^"}[mn]
        no_store = (i3 & 0x80) != 0
        store_stmt = "" if no_store else f"c->r[{r1}] = (c->r[{r1}] & ~_m) | _sel;"
        return (
            f"{{ uint64_t _m = s390x_rot_mask({i3}u, {i4}u); "
            f"uint64_t _rot = s390x_rol64(c->r[{r2}], {rot}u); "
            f"uint64_t _sel = (c->r[{r1}] {op_c} _rot) & _m; "
            f"{store_stmt} c->cc = (_sel == 0ull) ? 0u : 1u; }}"
        )

    # ------------------------------------------------------------------
    # Shifts & Rotates
    # ------------------------------------------------------------------
    if mn == "sllg":
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = c->r[{r3}] << {_shift_amt(ops[2])};"
    if mn == "srlg":
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = c->r[{r3}] >> {_shift_amt(ops[2])};"
    if mn == "srag":
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_sra64(c, c->r[{r3}], {_shift_amt(ops[2])});"
    if mn == "rllg":
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"c->r[{r1}] = s390x_rol64(c->r[{r3}], {_shift_amt(ops[2])});"
    if mn == "sll":
        r1 = _sreg(ops[0].reg)
        return f"{{ uint32_t _sh = {_shift_amt(ops[1])}; s390x_w32(c, {r1}, (_sh >= 32u) ? 0u : ((uint32_t)c->r[{r1}] << _sh)); }}"
    if mn == "srl":
        r1 = _sreg(ops[0].reg)
        return f"{{ uint32_t _sh = {_shift_amt(ops[1])}; s390x_w32(c, {r1}, (_sh >= 32u) ? 0u : ((uint32_t)c->r[{r1}] >> _sh)); }}"
    if mn == "sra":
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, s390x_sra32(c, (uint32_t)c->r[{r1}], {_shift_amt(ops[1])}));"
    if mn == "sllk":
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"{{ uint32_t _sh = {_shift_amt(ops[2])}; s390x_w32(c, {r1}, (_sh >= 32u) ? 0u : ((uint32_t)c->r[{r3}] << _sh)); }}"
    if mn == "srlk":
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"{{ uint32_t _sh = {_shift_amt(ops[2])}; s390x_w32(c, {r1}, (_sh >= 32u) ? 0u : ((uint32_t)c->r[{r3}] >> _sh)); }}"
    if mn == "srak":
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"s390x_w32(c, {r1}, s390x_sra32(c, (uint32_t)c->r[{r3}], {_shift_amt(ops[2])}));"
    if mn == "rll":
        r1, r3 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"s390x_w32(c, {r1}, s390x_rol32((uint32_t)c->r[{r3}], {_shift_amt(ops[2])}));"

    # ------------------------------------------------------------------
    # Compares, Test-Under-Mask, Load-and-Test
    # ------------------------------------------------------------------
    if mn == "cgr":
        return f"c->cc = s390x_cmp_s64((int64_t)c->r[{_sreg(ops[0].reg)}], (int64_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn == "cg":
        return f"c->cc = s390x_cmp_s64((int64_t)c->r[{_sreg(ops[0].reg)}], (int64_t)janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn in ("cghi", "cgfi"):
        return f"c->cc = s390x_cmp_s64((int64_t)c->r[{_sreg(ops[0].reg)}], (int64_t){_u64(ops[1].imm)});"
    if mn == "cgf":
        return f"c->cc = s390x_cmp_s64((int64_t)c->r[{_sreg(ops[0].reg)}], (int64_t)(int32_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "cgfr":
        return f"c->cc = s390x_cmp_s64((int64_t)c->r[{_sreg(ops[0].reg)}], (int64_t)(int32_t)(uint32_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn == "cgh":
        return f"c->cc = s390x_cmp_s64((int64_t)c->r[{_sreg(ops[0].reg)}], (int64_t)(int16_t)janus_s390x_mem_r16(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "cr":
        return f"c->cc = s390x_cmp_s32((int32_t)(uint32_t)c->r[{_sreg(ops[0].reg)}], (int32_t)(uint32_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn in ("c", "cy"):
        return f"c->cc = s390x_cmp_s32((int32_t)(uint32_t)c->r[{_sreg(ops[0].reg)}], (int32_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn in ("ch", "chy"):
        return f"c->cc = s390x_cmp_s32((int32_t)(uint32_t)c->r[{_sreg(ops[0].reg)}], (int32_t)(int16_t)janus_s390x_mem_r16(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn in ("chi", "cfi"):
        return f"c->cc = s390x_cmp_s32((int32_t)(uint32_t)c->r[{_sreg(ops[0].reg)}], (int32_t){_u32(ops[1].imm)});"
    if mn == "clgr":
        return f"c->cc = s390x_cmp_u64(c->r[{_sreg(ops[0].reg)}], c->r[{_sreg(ops[1].reg)}]);"
    if mn == "clg":
        return f"c->cc = s390x_cmp_u64(c->r[{_sreg(ops[0].reg)}], janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "clgfi":
        return f"c->cc = s390x_cmp_u64(c->r[{_sreg(ops[0].reg)}], {_u64(ops[1].imm & 0xFFFFFFFF)});"
    if mn == "clgf":
        return f"c->cc = s390x_cmp_u64(c->r[{_sreg(ops[0].reg)}], (uint64_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "clgfr":
        return f"c->cc = s390x_cmp_u64(c->r[{_sreg(ops[0].reg)}], (uint64_t)(uint32_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn == "clr":
        return f"c->cc = s390x_cmp_u32((uint32_t)c->r[{_sreg(ops[0].reg)}], (uint32_t)c->r[{_sreg(ops[1].reg)}]);"
    if mn in ("cl", "cly"):
        return f"c->cc = s390x_cmp_u32((uint32_t)c->r[{_sreg(ops[0].reg)}], janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}));"
    if mn == "clfi":
        return f"c->cc = s390x_cmp_u32((uint32_t)c->r[{_sreg(ops[0].reg)}], {_u32(ops[1].imm)});"
    if mn in ("cli", "cliy"):
        return f"c->cc = s390x_cmp_u32((uint32_t)janus_s390x_mem_r8(c->bus, {_mem_ea(ops[0].mem)}), 0x{ops[1].imm & 0xFF:x}u);"
    if mn == "chsi":
        return f"c->cc = s390x_cmp_s32((int32_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[0].mem)}), (int32_t){_u32(ops[1].imm)});"
    if mn == "cghsi":
        return f"c->cc = s390x_cmp_s64((int64_t)janus_s390x_mem_r64(c->bus, {_mem_ea(ops[0].mem)}), (int64_t){_u64(ops[1].imm)});"
    if mn == "clhhsi":
        return f"c->cc = s390x_cmp_u32((uint32_t)janus_s390x_mem_r16(c->bus, {_mem_ea(ops[0].mem)}), 0x{ops[1].imm & 0xFFFF:x}u);"
    if mn == "clfhsi":
        return f"c->cc = s390x_cmp_u32(janus_s390x_mem_r32(c->bus, {_mem_ea(ops[0].mem)}), 0x{ops[1].imm & 0xFFFF:x}u);"
    if mn == "clghsi":
        return f"c->cc = s390x_cmp_u64(janus_s390x_mem_r64(c->bus, {_mem_ea(ops[0].mem)}), 0x{ops[1].imm & 0xFFFF:x}ull);"

    if mn in ("tm", "tmy"):
        return f"s390x_tm8(c, janus_s390x_mem_r8(c->bus, {_mem_ea(ops[0].mem)}), (uint8_t)0x{ops[1].imm & 0xFF:x}u);"
    if mn in ("tmll", "tmlh", "tmhl", "tmhh"):
        sh = {"ll": 0, "lh": 16, "hl": 32, "hh": 48}[mn[2:]]
        return f"s390x_tm16(c, (uint16_t)(c->r[{_sreg(ops[0].reg)}] >> {sh}), (uint16_t)0x{ops[1].imm & 0xFFFF:x}u);"

    if mn == "ltgr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"{{ uint64_t _v = c->r[{r2}]; c->r[{r1}] = _v; c->cc = s390x_cmp_s64((int64_t)_v, 0ll); }}"
    if mn == "ltg":
        r1 = _sreg(ops[0].reg)
        return f"{{ uint64_t _v = janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}); c->r[{r1}] = _v; c->cc = s390x_cmp_s64((int64_t)_v, 0ll); }}"
    if mn == "ltr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"{{ uint32_t _v = (uint32_t)c->r[{r2}]; s390x_w32(c, {r1}, _v); c->cc = s390x_cmp_s32((int32_t)_v, 0); }}"
    if mn == "lt":
        r1 = _sreg(ops[0].reg)
        return f"{{ uint32_t _v = janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}); s390x_w32(c, {r1}, _v); c->cc = s390x_cmp_s32((int32_t)_v, 0); }}"
    if mn == "ltgf":
        r1 = _sreg(ops[0].reg)
        return f"{{ int64_t _v = (int64_t)(int32_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}); c->r[{r1}] = (uint64_t)_v; c->cc = s390x_cmp_s64(_v, 0ll); }}"
    if mn == "ltgfr":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return f"{{ int64_t _v = (int64_t)(int32_t)(uint32_t)c->r[{r2}]; c->r[{r1}] = (uint64_t)_v; c->cc = s390x_cmp_s64(_v, 0ll); }}"

    # ------------------------------------------------------------------
    # Load / Store On Condition (loc*, locg*, locr*, locgr*, lochi*, locghi*, stoc*, stocg*)
    # ------------------------------------------------------------------
    loc_stems = ("locghi", "lochi", "locgr", "locr", "locg", "loc", "stocg", "stoc")
    loc_match: Optional[Tuple[str, int]] = None
    if mn in loc_stems and len(ops) == 3:
        loc_match = (mn, ops[2].imm & 0xF)
    else:
        loc_match = _split_cond_mnemonic(mn, loc_stems)
    if loc_match is not None:
        stem, mask = loc_match
        cond = f"s390x_cc_match(c->cc, {mask}u)"
        if stem == "locg":
            return f"if ({cond}) {{ c->r[{_sreg(ops[0].reg)}] = janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)}); }}"
        if stem == "loc":
            return f"if ({cond}) {{ s390x_w32(c, {_sreg(ops[0].reg)}, janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)})); }}"
        if stem == "locgr":
            return f"if ({cond}) {{ c->r[{_sreg(ops[0].reg)}] = c->r[{_sreg(ops[1].reg)}]; }}"
        if stem == "locr":
            return f"if ({cond}) {{ s390x_w32(c, {_sreg(ops[0].reg)}, (uint32_t)c->r[{_sreg(ops[1].reg)}]); }}"
        if stem == "locghi":
            return f"if ({cond}) {{ c->r[{_sreg(ops[0].reg)}] = {_u64(ops[1].imm)}; }}"
        if stem == "lochi":
            return f"if ({cond}) {{ s390x_w32(c, {_sreg(ops[0].reg)}, {_u32(ops[1].imm)}); }}"
        if stem == "stocg":
            return f"if ({cond}) {{ janus_s390x_mem_w64(c->bus, {_mem_ea(ops[1].mem)}, c->r[{_sreg(ops[0].reg)}]); }}"
        if stem == "stoc":
            return f"if ({cond}) {{ janus_s390x_mem_w32(c->bus, {_mem_ea(ops[1].mem)}, (uint32_t)c->r[{_sreg(ops[0].reg)}]); }}"

    # ------------------------------------------------------------------
    # SS Storage-to-Storage ops (mvc, xc, nc, oc, clc)
    # ------------------------------------------------------------------
    if mn in ("mvc", "xc", "nc", "oc", "clc"):
        dst_ea = _mem_ea(ops[0].mem)
        src_ea = _mem_ea(ops[1].mem)
        length = int(ops[0].mem.length)
        if length <= 0:
            length = 1
        if mn == "mvc":
            return (
                f"{{ uint64_t _d = {dst_ea}, _s = {src_ea}; "
                f"for (uint32_t _i = 0u; _i < {length}u; ++_i) {{ "
                f"janus_s390x_mem_w8(c->bus, _d + _i, janus_s390x_mem_r8(c->bus, _s + _i)); }} }}"
            )
        if mn == "clc":
            return (
                f"{{ uint64_t _d = {dst_ea}, _s = {src_ea}; uint32_t _cc = 0u; "
                f"for (uint32_t _i = 0u; _i < {length}u; ++_i) {{ "
                f"uint8_t _a = janus_s390x_mem_r8(c->bus, _d + _i), _b = janus_s390x_mem_r8(c->bus, _s + _i); "
                f"if (_a != _b) {{ _cc = (_a < _b) ? 1u : 2u; break; }} }} c->cc = _cc; }}"
            )
        op_c = {"xc": "^", "nc": "&", "oc": "|"}[mn]
        return (
            f"{{ uint64_t _d = {dst_ea}, _s = {src_ea}; uint8_t _nz = 0u; "
            f"for (uint32_t _i = 0u; _i < {length}u; ++_i) {{ "
            f"uint8_t _v = (uint8_t)(janus_s390x_mem_r8(c->bus, _d + _i) {op_c} janus_s390x_mem_r8(c->bus, _s + _i)); "
            f"janus_s390x_mem_w8(c->bus, _d + _i, _v); _nz |= _v; }} "
            f"c->cc = (_nz == 0u) ? 0u : 1u; }}"
        )

    # Real-world z/Architecture system/firmware opcodes (icm/icmy, clm/clmy, stck/stckf/stcke, diag)
    if mn in ("icm", "icmy"):
        r1 = _sreg(ops[0].reg)
        mask = ops[1].imm & 0xF
        ea = _mem_ea(ops[2].mem)
        return (
            f"{{ uint64_t _ea = {ea}; uint32_t _lo = (uint32_t)c->r[{r1}]; "
            f"uint32_t _nz = 0u, _first_set = 0u, _seen = 0u; "
            f"for (int _b = 3; _b >= 0; --_b) {{ if ({mask}u & (1u << _b)) {{ "
            f"uint8_t _v = janus_s390x_mem_r8(c->bus, _ea++); "
            f"_lo = (_lo & ~(0xFFu << (_b * 8))) | ((uint32_t)_v << (_b * 8)); "
            f"if (!_seen) {{ _first_set = (_v & 0x80u) ? 1u : 0u; _seen = 1u; }} "
            f"if (_v) _nz = 1u; }} }} "
            f"s390x_w32(c, {r1}, _lo); "
            f"c->cc = (!_nz) ? 0u : (_first_set ? 1u : 2u); }}"
        )
    if mn in ("clm", "clmy"):
        r1 = _sreg(ops[0].reg)
        mask = ops[1].imm & 0xF
        ea = _mem_ea(ops[2].mem)
        return (
            f"{{ uint64_t _ea = {ea}; uint32_t _lo = (uint32_t)c->r[{r1}]; uint32_t _cc = 0u; "
            f"for (int _b = 3; _b >= 0; --_b) {{ if ({mask}u & (1u << _b)) {{ "
            f"uint8_t _rb = (uint8_t)((_lo >> (_b * 8)) & 0xFFu); "
            f"uint8_t _mb = janus_s390x_mem_r8(c->bus, _ea++); "
            f"if (_rb != _mb) {{ _cc = (_rb < _mb) ? 1u : 2u; break; }} }} }} c->cc = _cc; }}"
        )
    if mn in ("stck", "stckf", "stcke"):
        ea = _mem_ea(ops[0].mem)
        return f"{{ janus_s390x_mem_w64(c->bus, {ea}, (uint64_t)(c->block_count << 12)); c->cc = 0u; }}"
    if mn == "icmh":
        r1 = _sreg(ops[0].reg)
        mask = ops[1].imm & 0xF
        ea = _mem_ea(ops[2].mem)
        return (
            f"{{ uint64_t _ea = {ea}; uint32_t _hi = (uint32_t)(c->r[{r1}] >> 32); "
            f"uint32_t _nz = 0u, _first_set = 0u, _seen = 0u; "
            f"for (int _b = 3; _b >= 0; --_b) {{ if ({mask}u & (1u << _b)) {{ "
            f"uint8_t _v = janus_s390x_mem_r8(c->bus, _ea++); "
            f"_hi = (_hi & ~(0xFFu << (_b * 8))) | ((uint32_t)_v << (_b * 8)); "
            f"if (!_seen) {{ _first_set = (_v & 0x80u) ? 1u : 0u; _seen = 1u; }} "
            f"if (_v) _nz = 1u; }} }} "
            f"c->r[{r1}] = ((uint64_t)_hi << 32) | (c->r[{r1}] & 0xFFFFFFFFull); "
            f"c->cc = (!_nz) ? 0u : (_first_set ? 1u : 2u); }}"
        )
    if mn in ("stctg", "lctlg", "stctl", "lctl"):
        c1 = int(ops[0].reg - S.SYSZ_REG_C0) & 15 if hasattr(S, "SYSZ_REG_C0") and ops[0].reg >= S.SYSZ_REG_C0 else 0
        c3 = int(ops[1].reg - S.SYSZ_REG_C0) & 15 if hasattr(S, "SYSZ_REG_C0") and ops[1].reg >= S.SYSZ_REG_C0 else c1
        ea = _mem_ea(ops[2].mem)
        is_64 = mn in ("stctg", "lctlg")
        is_store = mn in ("stctg", "stctl")
        step = 8 if is_64 else 4
        if is_store:
            fn = "janus_s390x_mem_w64" if is_64 else "janus_s390x_mem_w32"
            cast = "" if is_64 else "(uint32_t)"
            return (
                f"{{ uint64_t _ea = {ea}; int _cr = {c1}; "
                f"for (;;) {{ {fn}(c->bus, _ea, {cast}janus_s390x_ctrl[_cr & 15]); _ea += {step}u; "
                f"if ((_cr & 15) == {c3}) break; _cr = (_cr + 1) & 15; }} }}"
            )
        fn = "janus_s390x_mem_r64" if is_64 else "janus_s390x_mem_r32"
        return (
            f"{{ uint64_t _ea = {ea}; int _cr = {c1}; "
            f"for (;;) {{ janus_s390x_ctrl[_cr & 15] = (uint64_t){fn}(c->bus, _ea); _ea += {step}u; "
            f"if ((_cr & 15) == {c3}) break; _cr = (_cr + 1) & 15; }} }}"
        )
    if mn in ("ear", "sar", "stam", "lam"):
        if mn == "ear":
            r1 = _sreg(ops[0].reg)
            a2 = int(ops[1].reg - S.SYSZ_REG_A0) & 15 if hasattr(S, "SYSZ_REG_A0") else 0
            return f"s390x_w32(c, {r1}, janus_s390x_ar[{a2}]);"
        if mn == "sar":
            a1 = int(ops[0].reg - S.SYSZ_REG_A0) & 15 if hasattr(S, "SYSZ_REG_A0") else 0
            r2 = _sreg(ops[1].reg)
            return f"janus_s390x_ar[{a1}] = (uint32_t)c->r[{r2}];"
        a1 = int(ops[0].reg - S.SYSZ_REG_A0) & 15 if hasattr(S, "SYSZ_REG_A0") else 0
        a3 = int(ops[1].reg - S.SYSZ_REG_A0) & 15 if hasattr(S, "SYSZ_REG_A0") else a1
        ea = _mem_ea(ops[2].mem)
        if mn == "stam":
            return (
                f"{{ uint64_t _ea = {ea}; int _ar = {a1}; "
                f"for (;;) {{ janus_s390x_mem_w32(c->bus, _ea, janus_s390x_ar[_ar & 15]); _ea += 4u; "
                f"if ((_ar & 15) == {a3}) break; _ar = (_ar + 1) & 15; }} }}"
            )
        return (
            f"{{ uint64_t _ea = {ea}; int _ar = {a1}; "
            f"for (;;) {{ janus_s390x_ar[_ar & 15] = janus_s390x_mem_r32(c->bus, _ea); _ea += 4u; "
            f"if ((_ar & 15) == {a3}) break; _ar = (_ar + 1) & 15; }} }}"
        )
    if mn in ("stsch", "ssch", "tsch", "stsi", "sckc", "spx", "lpswe", "ex"):
        if mn == "ex":
            r1 = _sreg(ops[0].reg)
            ea = _mem_ea(ops[1].mem)
            return f"{{ uint64_t _ex_ea = {ea}; (void)_ex_ea; if (c->on_import) c->on_import(c, (uint32_t)(c->r[{r1}] & 0xFFu), \"s390x!ex\"); }}"
        ea = _mem_ea(ops[0].mem)
        return f"{{ uint64_t _sys_ea = {ea}; (void)_sys_ea; if (c->on_import) c->on_import(c, (uint32_t)_sys_ea, \"s390x!{mn}\"); c->cc = 0u; }}"
    if mn == "ipm":
        r1 = _sreg(ops[0].reg)
        return f"s390x_w32(c, {r1}, ((uint32_t)c->r[{r1}] & 0x00FFFFFFu) | ((c->cc & 3u) << 28));"
    if mn == "diag":
        code_imm = (ops[2].imm & 0xFFFF) if len(ops) >= 3 else 0
        return f"{{ if (c->on_import) c->on_import(c, 0x{code_imm:04x}u, \"s390x!diag\"); c->cc = 0u; }}"

    # ------------------------------------------------------------------
    # FPR raw bitwise moves & loads/stores (GCC callee-saved FPR spill slots)
    # ------------------------------------------------------------------
    if mn == "ldgr":
        return f"janus_s390x_fpr[{_freg(ops[0].reg)}] = c->r[{_sreg(ops[1].reg)}];"
    if mn == "lgdr":
        return f"c->r[{_sreg(ops[0].reg)}] = janus_s390x_fpr[{_freg(ops[1].reg)}];"
    if mn == "ldr":
        return f"janus_s390x_fpr[{_freg(ops[0].reg)}] = janus_s390x_fpr[{_freg(ops[1].reg)}];"
    if mn in ("ld", "ldy"):
        return f"janus_s390x_fpr[{_freg(ops[0].reg)}] = janus_s390x_mem_r64(c->bus, {_mem_ea(ops[1].mem)});"
    if mn in ("std", "stdy"):
        return f"janus_s390x_mem_w64(c->bus, {_mem_ea(ops[1].mem)}, janus_s390x_fpr[{_freg(ops[0].reg)}]);"
    if mn in ("le", "ley"):
        f1 = _freg(ops[0].reg)
        return (
            f"janus_s390x_fpr[{f1}] = ((uint64_t)janus_s390x_mem_r32(c->bus, {_mem_ea(ops[1].mem)}) << 32) "
            f"| (janus_s390x_fpr[{f1}] & 0xFFFFFFFFull);"
        )
    if mn in ("ste", "stey"):
        return f"janus_s390x_mem_w32(c->bus, {_mem_ea(ops[1].mem)}, (uint32_t)(janus_s390x_fpr[{_freg(ops[0].reg)}] >> 32));"

    # ------------------------------------------------------------------
    # Compare-and-Trap (clgrt*, cgrt*, clrt*, crt*)
    # ------------------------------------------------------------------
    sp_trap = _split_cond_mnemonic(mn, ("clgrt", "cgrt", "clrt", "crt"))
    if sp_trap is not None or mn in ("clgrt", "cgrt", "clrt", "crt"):
        if sp_trap is not None:
            tstem, tmask = sp_trap
        else:
            tstem, tmask = mn, (ops[2].imm & 0xF)
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        if tstem == "clgrt":
            cmp_e = f"s390x_cmp_u64(c->r[{r1}], c->r[{r2}])"
        elif tstem == "cgrt":
            cmp_e = f"s390x_cmp_s64((int64_t)c->r[{r1}], (int64_t)c->r[{r2}])"
        elif tstem == "clrt":
            cmp_e = f"s390x_cmp_u32((uint32_t)c->r[{r1}], (uint32_t)c->r[{r2}])"
        else:
            cmp_e = f"s390x_cmp_s32((int32_t)(uint32_t)c->r[{r1}], (int32_t)(uint32_t)c->r[{r2}])"
        return (
            f"if (s390x_cc_match({cmp_e}, {tmask}u)) {{ "
            f"if (c->bus) c->bus->trap_count++; c->pc = {_u64(ins.address)}; c->halted = 1; return; }}"
        )

    # ------------------------------------------------------------------
    # Search String (srst %r1, %r2: search [r2..r1) for byte r0 & 0xFF)
    # ------------------------------------------------------------------
    if mn == "srst":
        r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
        return (
            f"{{ uint64_t _p = c->r[{r2}], _end = c->r[{r1}]; uint8_t _needle = (uint8_t)(c->r[0] & 0xFFu); "
            f"int _found = 0; while (_p < _end) {{ if (janus_s390x_mem_r8(c->bus, _p) == _needle) {{ "
            f"c->r[{r1}] = _p; c->cc = 1u; _found = 1; break; }} _p++; }} "
            f"if (!_found) {{ c->cc = 2u; }} }}"
        )

    # ------------------------------------------------------------------
    # Execute Relative Long (exrl %r1, target_va: OR low byte of r1 into byte 1 of target SS op)
    # ------------------------------------------------------------------
    if mn == "exrl" and drv is not None:
        r1 = _sreg(ops[0].reg)
        tva = int(ops[1].imm) & 0xFFFFFFFFFFFFFFFF
        toff = tva - drv.image_base
        if 0 <= toff <= len(drv.image) - 6:
            tb = drv.image[toff : toff + 6]
            op_b, base_l = tb[0], tb[1]
            b1 = (tb[2] >> 4) & 0xF
            d1 = ((tb[2] & 0xF) << 8) | tb[3]
            b2 = (tb[4] >> 4) & 0xF
            d2 = ((tb[4] & 0xF) << 8) | tb[5]
            ea1 = f"(c->r[{b1}] + {_u64(d1)})" if b1 != 0 else _u64(d1)
            ea2 = f"(c->r[{b2}] + {_u64(d2)})" if b2 != 0 else _u64(d2)
            len_expr = f"(({base_l}u | (uint32_t)(c->r[{r1}] & 0xFFu)) + 1u)" if r1 != 0 else f"({base_l}u + 1u)"
            if op_b == 0xD2:  # MVC
                return (
                    f"{{ uint64_t _d = {ea1}, _s = {ea2}; uint32_t _len = {len_expr}; "
                    f"for (uint32_t _i = 0u; _i < _len; ++_i) {{ "
                    f"janus_s390x_mem_w8(c->bus, _d + _i, janus_s390x_mem_r8(c->bus, _s + _i)); }} }}"
                )
            if op_b == 0xD5:  # CLC
                return (
                    f"{{ uint64_t _d = {ea1}, _s = {ea2}; uint32_t _len = {len_expr}, _cc = 0u; "
                    f"for (uint32_t _i = 0u; _i < _len; ++_i) {{ "
                    f"uint8_t _a = janus_s390x_mem_r8(c->bus, _d + _i), _b = janus_s390x_mem_r8(c->bus, _s + _i); "
                    f"if (_a != _b) {{ _cc = (_a < _b) ? 1u : 2u; break; }} }} c->cc = _cc; }}"
                )
            if op_b in (0xD4, 0xD6, 0xD7):  # NC, OC, XC
                op_c = {0xD4: "&", 0xD6: "|", 0xD7: "^"}[op_b]
                return (
                    f"{{ uint64_t _d = {ea1}, _s = {ea2}; uint32_t _len = {len_expr}; uint8_t _nz = 0u; "
                    f"for (uint32_t _i = 0u; _i < _len; ++_i) {{ "
                    f"uint8_t _v = (uint8_t)(janus_s390x_mem_r8(c->bus, _d + _i) {op_c} janus_s390x_mem_r8(c->bus, _s + _i)); "
                    f"janus_s390x_mem_w8(c->bus, _d + _i, _v); _nz |= _v; }} "
                    f"c->cc = (_nz == 0u) ? 0u : 1u; }}"
                )

    hex_b = " ".join(f"{b:02x}" for b in ins.bytes)
    raise UnsupportedInstructionError(
        f"Unsupported s390x instruction at 0x{ins.address:016x}: {mn} {ins.op_str} [{hex_b}]"
    )


def _bname(pfx: str, va: int) -> str:
    return f"{pfx}_bb_{va & 0xFFFFFFFFFFFFFFFF:016x}"


def _jump_stmt(pfx: str, target: int, leader_set: Set[int], dispatch_pc_fn: str, avoid_self: Optional[int] = None) -> str:
    t = target & 0xFFFFFFFFFFFFFFFF
    if t in leader_set and t != avoid_self:
        return f"JANUS_MUSTTAIL return {_bname(pfx, t)}(c);"
    return f"c->pc = {_u64(t)}; JANUS_MUSTTAIL return {dispatch_pc_fn}(c);"


def lift_s390x_driver(
    drv: LoadedDriver,
    prefix: str = "s390x_drv",
    extra_roots: Optional[Sequence[int]] = None,
    embed_image: bool = True,
    strict: bool = True,
) -> LiftResult:
    """Lift an IBM Mainframe z/Architecture (`s390x`) ELF64 MSB driver into portable C."""
    if drv.arch != "s390x":
        raise ValueError(f"lift_s390x_driver requires arch='s390x', got {drv.arch!r}")

    pfx_raw = (prefix or drv.name or "s390x_drv").lower()
    pfx = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in pfx_raw)
    if pfx and pfx[0].isdigit():
        pfx = "_" + pfx
    if not pfx:
        pfx = "s390x_drv"
    upfx = pfx.upper()
    dispatch_pc_fn = f"{pfx}_dispatch_pc"
    dispatch_fn = f"{pfx}_dispatch"

    md = capstone.Cs(capstone.CS_ARCH_SYSZ, capstone.CS_MODE_BIG_ENDIAN)
    md.detail = True

    insns, leaders = _discover_s390x_cfg(drv, md, extra_roots=extra_roots)
    sorted_leaders = sorted(va for va in leaders if va in insns)
    leader_set = set(sorted_leaders)

    out: List[str] = []
    out.append("#ifndef JANUS_MAX_REGIONS")
    out.append("#define JANUS_MAX_REGIONS 32")
    out.append("#endif")
    out.append("#define JANUS_NEED_S390X_RUNTIME")
    out.append(RUNTIME_HEADER)
    out.append("/* Auto-generated by JANUS-AOT IBM z/Architecture (s390x) Lifter (clean-room Apache-2.0) */")
    out.append(f"/* Source: {drv.name} ({drv.fmt}/{drv.arch}, sha256={drv.sha256}) */")
    out.append(
        f"/* ImageBase=0x{drv.image_base:016x}, EntryVA=0x{drv.entry_va:016x}, "
        f"Size=0x{len(drv.image):x}, Blocks={len(sorted_leaders)} */"
    )
    out.append(_S390X_EXTRA_HELPERS)
    out.append("")
    out.append(f"#define {upfx}_IMAGE_BASE       {_u64(drv.image_base)}")
    out.append(f"#define {upfx}_IMAGE_SIZE       0x{len(drv.image):x}u")
    out.append(f"#define {upfx}_ENTRY_VA         {_u64(drv.entry_va)}")
    out.append(f"#define {upfx}_IMPORT_COUNT     {len(drv.imports)}u")
    out.append(f"#define {upfx}_BLOCK_COUNT      {len(sorted_leaders)}u")
    out.append(f"#define {upfx}_RET_SENTINEL     {_u64(S390X_RET_SENTINEL)}")
    out.append(f"#define {upfx}_IMPORT_BASE      {_u64(S390X_IMPORT_BASE)}")
    out.append(f"#define {upfx}_IMPORT_MASK      {_u64(S390X_IMPORT_MASK)}")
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

    out.append(f"static JANUS_NOINLINE void {dispatch_pc_fn}(janus_s390x_cpu_t *c);")
    for lva in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {_bname(pfx, lva)}(janus_s390x_cpu_t *c);")
    out.append("")

    unsupported: List[str] = []
    emitted_insns = 0

    for lva in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {_bname(pfx, lva)}(janus_s390x_cpu_t *c) {{")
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
            out.append(f"    /* {va:016x}: {hex_b} | {dis_txt} */")

            nxt = (va + ins.size) & 0xFFFFFFFFFFFFFFFF
            if _is_branch_or_term(ins):
                mn = ins.mnemonic
                ops = ins.operands
                kind, tgt, _has_fall = _extract_branch_info(ins)
                fall_stmt = _jump_stmt(pfx, nxt, leader_set, dispatch_pc_fn, avoid_self=lva)

                if kind == "nop":
                    out.append("    /* nop branch */")
                    va = nxt
                    continue
                if kind == "basr_pc":
                    out.append(f"    c->r[{_sreg(ops[0].reg)}] = {_u64(nxt)};")
                    va = nxt
                    continue
                if kind == "br_reg":
                    r2 = _sreg(ops[0].reg if mn == "br" else ops[1].reg)
                    out.append(f"    c->pc = c->r[{r2}]; JANUS_MUSTTAIL return {dispatch_pc_fn}(c);")
                    terminated = True
                    break
                if kind == "bcr_reg":
                    mask = ops[0].imm & 0xF
                    r2 = _sreg(ops[1].reg)
                    out.append(
                        f"    if (s390x_cc_match(c->cc, {mask}u)) {{ "
                        f"c->pc = c->r[{r2}]; JANUS_MUSTTAIL return {dispatch_pc_fn}(c); }}"
                    )
                    out.append(f"    {fall_stmt}")
                    terminated = True
                    break
                if kind == "bcr_reg_ext":
                    _br_masks = {
                        "e": 8, "z": 8, "ne": 7, "nz": 7, "h": 2, "p": 2, "l": 4, "m": 4,
                        "he": 10, "nl": 11, "nm": 11, "le": 12, "nh": 13, "np": 13, "o": 1, "no": 14,
                    }
                    mask = _br_masks[mn[1:-1]]
                    r2 = _sreg(ops[0].reg)
                    out.append(
                        f"    if (s390x_cc_match(c->cc, {mask}u)) {{ "
                        f"c->pc = c->r[{r2}]; JANUS_MUSTTAIL return {dispatch_pc_fn}(c); }}"
                    )
                    out.append(f"    {fall_stmt}")
                    terminated = True
                    break
                if kind == "b_mem":
                    mem_op = ops[0].mem if mn == "b" else ops[1].mem
                    out.append(f"    c->pc = {_mem_ea(mem_op)}; JANUS_MUSTTAIL return {dispatch_pc_fn}(c);")
                    terminated = True
                    break
                if kind == "bc_mem":
                    mask = ops[0].imm & 0xF
                    out.append(
                        f"    if (s390x_cc_match(c->cc, {mask}u)) {{ "
                        f"c->pc = {_mem_ea(ops[1].mem)}; JANUS_MUSTTAIL return {dispatch_pc_fn}(c); }}"
                    )
                    out.append(f"    {fall_stmt}")
                    terminated = True
                    break
                if kind == "brxh":
                    assert tgt is not None
                    r1 = _sreg(ops[0].reg)
                    r3 = _sreg(ops[1].reg)
                    r3_cmp = r3 | 1
                    t_stmt = _jump_stmt(pfx, tgt, leader_set, dispatch_pc_fn, avoid_self=lva)
                    cmp_op = ">" if mn in ("brxh", "brxhg") else "<="
                    if mn in ("brxhg", "brxlg"):
                        out.append(
                            f"    {{ int64_t _nv = (int64_t)c->r[{r1}] + (int64_t)c->r[{r3}]; "
                            f"c->r[{r1}] = (uint64_t)_nv; if (_nv {cmp_op} (int64_t)c->r[{r3_cmp}]) {{ {t_stmt} }} }}"
                        )
                    else:
                        out.append(
                            f"    {{ int32_t _nv = (int32_t)(uint32_t)c->r[{r1}] + (int32_t)(uint32_t)c->r[{r3}]; "
                            f"s390x_w32(c, {r1}, (uint32_t)_nv); if (_nv {cmp_op} (int32_t)(uint32_t)c->r[{r3_cmp}]) {{ {t_stmt} }} }}"
                        )
                    out.append(f"    {fall_stmt}")
                    terminated = True
                    break
                if kind == "j_uncond":
                    assert tgt is not None
                    out.append(f"    {_jump_stmt(pfx, tgt, leader_set, dispatch_pc_fn, avoid_self=lva)}")
                    terminated = True
                    break
                if kind in ("j_cond", "j_cond_ext"):
                    assert tgt is not None
                    if kind == "j_cond":
                        mask = ops[0].imm & 0xF
                    else:
                        sp = _split_cond_mnemonic(mn, ("jg", "j"))
                        assert sp is not None
                        mask = sp[1]
                    t_stmt = _jump_stmt(pfx, tgt, leader_set, dispatch_pc_fn, avoid_self=lva)
                    out.append(f"    if (s390x_cc_match(c->cc, {mask}u)) {{ {t_stmt} }}")
                    out.append(f"    {fall_stmt}")
                    terminated = True
                    break
                if kind == "call_rel":
                    assert tgt is not None
                    r1 = _sreg(ops[0].reg)
                    t_stmt = _jump_stmt(pfx, tgt, leader_set, dispatch_pc_fn, avoid_self=lva)
                    out.append(f"    c->r[{r1}] = {_u64(nxt)};")
                    out.append(f"    {t_stmt}")
                    terminated = True
                    break
                if kind == "call_reg":
                    r1, r2 = _sreg(ops[0].reg), _sreg(ops[1].reg)
                    out.append(f"    {{ uint64_t _tgt = c->r[{r2}]; c->r[{r1}] = {_u64(nxt)}; c->pc = _tgt; JANUS_MUSTTAIL return {dispatch_pc_fn}(c); }}")
                    terminated = True
                    break
                if kind == "brct":
                    assert tgt is not None
                    r1 = _sreg(ops[0].reg)
                    t_stmt = _jump_stmt(pfx, tgt, leader_set, dispatch_pc_fn, avoid_self=lva)
                    if mn == "brctg":
                        out.append(f"    c->r[{r1}] -= 1ull;")
                        out.append(f"    if (c->r[{r1}] != 0ull) {{ {t_stmt} }}")
                    else:
                        out.append(f"    {{ uint32_t _nv = (uint32_t)c->r[{r1}] - 1u; s390x_w32(c, {r1}, _nv); if (_nv != 0u) {{ {t_stmt} }} }}")
                    out.append(f"    {fall_stmt}")
                    terminated = True
                    break
                if kind in ("cmp_br_base", "cmp_br_ext"):
                    assert tgt is not None
                    if kind == "cmp_br_base":
                        stem = mn
                        mask = ops[2].imm & 0xF
                    else:
                        sp_cb = _split_cond_mnemonic(mn, ("clgrj", "cgrj", "clrj", "crj", "clgij", "cgij", "clij", "cij"))
                        assert sp_cb is not None
                        stem, mask = sp_cb
                    r1 = _sreg(ops[0].reg)
                    if stem == "cgrj":
                        cmp_expr = f"s390x_cmp_s64((int64_t)c->r[{r1}], (int64_t)c->r[{_sreg(ops[1].reg)}])"
                    elif stem == "clgrj":
                        cmp_expr = f"s390x_cmp_u64(c->r[{r1}], c->r[{_sreg(ops[1].reg)}])"
                    elif stem == "crj":
                        cmp_expr = f"s390x_cmp_s32((int32_t)(uint32_t)c->r[{r1}], (int32_t)(uint32_t)c->r[{_sreg(ops[1].reg)}])"
                    elif stem == "clrj":
                        cmp_expr = f"s390x_cmp_u32((uint32_t)c->r[{r1}], (uint32_t)c->r[{_sreg(ops[1].reg)}])"
                    elif stem == "cgij":
                        cmp_expr = f"s390x_cmp_s64((int64_t)c->r[{r1}], (int64_t){_u64(ops[1].imm)})"
                    elif stem == "clgij":
                        cmp_expr = f"s390x_cmp_u64(c->r[{r1}], {_u64(ops[1].imm & 0xFF)})"
                    elif stem == "cij":
                        cmp_expr = f"s390x_cmp_s32((int32_t)(uint32_t)c->r[{r1}], (int32_t){_u32(ops[1].imm)})"
                    elif stem == "clij":
                        cmp_expr = f"s390x_cmp_u32((uint32_t)c->r[{r1}], 0x{ops[1].imm & 0xFF:x}u)"
                    else:
                        raise UnsupportedInstructionError(f"Unsupported s390x compare-branch {mn} at 0x{va:016x}")
                    t_stmt = _jump_stmt(pfx, tgt, leader_set, dispatch_pc_fn, avoid_self=lva)
                    out.append(f"    if (s390x_cc_match({cmp_expr}, {mask}u)) {{ {t_stmt} }}")
                    out.append(f"    {fall_stmt}")
                    terminated = True
                    break

            try:
                stmt = _emit_s390x_nonbranch(ins, drv=drv)
                out.append(f"    {stmt}")
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                out.append(f"    /* UNSUPPORTED: {exc} */")
                out.append(
                    f"    if (c->bus) c->bus->trap_count++; c->pc = {_u64(va)}; c->halted = 1; return;"
                )
                terminated = True
                break
            va = nxt

        if not terminated:
            out.append(f"    {_jump_stmt(pfx, va, leader_set, dispatch_pc_fn, avoid_self=lva)}")
        out.append("}")
        out.append("")

    # Central fail-closed 1-arg tail-call dispatcher
    out.append(f"static JANUS_NOINLINE void {dispatch_pc_fn}(janus_s390x_cpu_t *c) {{")
    out.append("    uint64_t target = c->pc;")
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
    out.append("        c->pc = c->r[14];")
    out.append(f"        if (c->pc == {upfx}_RET_SENTINEL) {{ return; }}")
    out.append(f"        JANUS_MUSTTAIL return {dispatch_pc_fn}(c);")
    out.append("    }")
    out.append("    switch (target) {")
    for lva in sorted_leaders:
        out.append(f"        case {_u64(lva)}: JANUS_MUSTTAIL return {_bname(pfx, lva)}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; }")
    out.append("            c->pc = target;")
    out.append("            c->halted = 1;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {dispatch_fn}(janus_s390x_cpu_t *c, uint64_t target) {{")
    out.append("    c->pc = target;")
    out.append(f"    {dispatch_pc_fn}(c);")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_s390x_cpu_t *c, uint64_t entry_va) {{")
    out.append(f"    c->r[14] = {upfx}_RET_SENTINEL;")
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


def _find_llvm_clang() -> str:
    if Path(CLANG_LLVM_BIN).is_file():
        return CLANG_LLVM_BIN
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError(f"LLVM clang not found at {CLANG_LLVM_BIN} or on PATH")


def certify_s390x_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify IBM z/Architecture (`s390x`) lifted semantics across an 8-case C suite on native ARM64 (-O2)."""
    clang_bin = _find_llvm_clang()
    pfx = "cert_s390x"
    upfx = pfx.upper()

    guest_c = r'''
#include <stdint.h>

__attribute__((noinline))
uint64_t s_alu64(uint64_t a, uint64_t b) {
    uint64_t s = a + b;
    uint64_t d = a - b;
    uint64_t c = (s < a) ? 0x1111ull : 0x2222ull;
    uint64_t bw = (a < b) ? 0x3333ull : 0x4444ull;
    return (s ^ d) + (a & ~b) + (a | (b ^ 0x5A5A5A5A5A5A5A5Aull)) + c + bw;
}

__attribute__((noinline))
uint64_t s_alu32_ext(uint64_t a, uint64_t b) {
    int32_t sa = (int32_t)a, sb = (int32_t)b;
    int16_t h = (int16_t)a;
    int8_t by = (int8_t)b;
    uint32_t u = (uint32_t)a + (uint32_t)b;
    return (uint64_t)(int64_t)(sa - sb) ^ (uint64_t)(int64_t)h ^ (uint64_t)(int64_t)by
         ^ (uint64_t)u ^ (uint64_t)(-(int64_t)a);
}

__attribute__((noinline))
uint64_t s_shifts(uint64_t x, uint64_t s) {
    uint32_t sh64 = (uint32_t)(s & 63u);
    uint32_t sh32 = (uint32_t)(s & 31u);
    uint64_t r64 = (x << sh64) ^ (x >> sh64) ^ (uint64_t)((int64_t)x >> sh64);
    uint32_t x32 = (uint32_t)x;
    uint32_t r32 = (x32 << sh32) ^ (x32 >> sh32) ^ (uint32_t)((int32_t)x32 >> sh32);
    return r64 ^ (uint64_t)r32;
}

__attribute__((noinline))
uint64_t s_mul_div(uint64_t a, uint64_t b) {
    uint64_t p = a * b;
    uint64_t p3 = a * 13ull + (uint64_t)((uint32_t)a * 7u);
    uint64_t uq = b ? (a / b) : 0ull;
    uint64_t ur = b ? (a % b) : 0ull;
    int64_t sq = (int64_t)b ? ((int64_t)a / (int64_t)b) : 0ll;
    int64_t sr = (int64_t)b ? ((int64_t)a % (int64_t)b) : 0ll;
    return p ^ p3 ^ uq ^ (ur << 3) ^ (uint64_t)sq ^ (uint64_t)sr;
}

__attribute__((noinline))
uint64_t s_branches(uint64_t a, uint64_t b) {
    uint64_t r = 0x100ull;
    if ((int64_t)a < (int64_t)b) r += (a ^ 0x1234ull);
    else r += (b ^ 0x5678ull);
    if (a > b) r ^= 0x55AA55AA55AA55AAull;
    if ((int64_t)a <= 0) r += 19ull;
    if ((a & 0xF0u) == 0x50u) r ^= 0x9999ull;
    if ((a & 0x04u) != 0u) r += 33ull;
    return r;
}

__attribute__((noinline))
uint64_t s_be_mem_loop(uint8_t *buf, uint64_t n) {
    uint64_t acc = 0x0123456789ABCDEFULL;
    for (uint64_t i = 0; i < n; ++i) {
        buf[i] = (uint8_t)(i * 17u + 11u);
    }
    for (uint64_t i = 0; i + 4u <= n; i += 4u) {
        uint32_t be_w = ((uint32_t)buf[i] << 24) | ((uint32_t)buf[i + 1u] << 16)
                      | ((uint32_t)buf[i + 2u] << 8) | (uint32_t)buf[i + 3u];
        acc = (acc * 33ull) ^ (uint64_t)be_w;
    }
    return acc;
}

__attribute__((noinline))
uint64_t s_sext_loads(const uint8_t *buf, uint64_t off) {
    int8_t sb = (int8_t)buf[off];
    uint8_t ub = buf[off + 1u];
    int16_t sh = (int16_t)(((uint16_t)buf[off + 2u] << 8) | (uint16_t)buf[off + 3u]);
    uint16_t uh = (uint16_t)(((uint16_t)buf[off + 4u] << 8) | (uint16_t)buf[off + 5u]);
    int32_t sw = (int32_t)(((uint32_t)buf[off + 6u] << 24) | ((uint32_t)buf[off + 7u] << 16)
                         | ((uint32_t)buf[off + 8u] << 8) | (uint32_t)buf[off + 9u]);
    uint64_t qw = 0ull;
    for (uint64_t k = 0; k < 8u; ++k) {
        qw = (qw << 8) | (uint64_t)buf[off + 10u + k];
    }
    return ((uint64_t)(int64_t)sb + (uint64_t)ub + (uint64_t)(int64_t)sh
            + (uint64_t)uh + (uint64_t)(int64_t)sw) ^ qw;
}

__attribute__((noinline))
uint64_t s_nested_calls(uint64_t a, uint64_t b) {
    uint64_t x = s_alu64(a, b);
    uint64_t y = s_branches(x, b);
    return s_alu32_ext(x, y) + s_shifts(y, a);
}

uint64_t DriverEntry(uint64_t which, uint64_t a, uint64_t b) {
    if (which == 0ull) return s_alu64(a, b);
    if (which == 1ull) return s_alu32_ext(a, b);
    if (which == 2ull) return s_shifts(a, b);
    if (which == 3ull) return s_mul_div(a, b);
    if (which == 4ull) return s_branches(a, b);
    if (which == 5ull) return s_be_mem_loop((uint8_t *)(uintptr_t)a, b);
    if (which == 6ull) return s_sext_loads((const uint8_t *)(uintptr_t)a, b);
    return s_nested_calls(a, b);
}
'''

    with tempfile.TemporaryDirectory(prefix="janus_cert_s390x_") as td:
        od = Path(td)
        c_p, o_p = od / "s.c", od / "s.o"
        c_p.write_text(guest_c)
        p1 = subprocess.run(
            [
                clang_bin, "-x", "c", "-target", "s390x-unknown-linux-gnu",
                "-O2", "-fno-jump-tables", "-ffreestanding", "-fno-builtin",
                "-fno-stack-protector", "-c", str(c_p), "-o", str(o_p),
            ],
            capture_output=True,
            text=True,
        )
        if p1.returncode != 0:
            raise RuntimeError(f"s390x cert compile failed:\n{p1.stderr}")

        drv = load_driver(o_p, name="cert_s390x")
        lifted = lift_s390x_driver(drv, prefix=pfx, strict=True)
        c_src = lifted.c_source

        if inject_mutation:
            old_line = "uint64_t r = (sh == 0u) ? a : ((a & (1ull << 63)) ? ((a >> sh) | (~0ull << (64u - sh))) : (a >> sh));"
            new_line = "uint64_t r = (sh == 0u) ? a : (a >> sh);"
            mut = c_src.replace(old_line, new_line, 1)
            assert mut != c_src, "s390x mutation control replacement did not match!"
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
    struct {{ const char *name; uint64_t w, a, b; int mode; }} cases[8] = {{
        {{"alu64",        0, 0xF123456789ABCDEFULL, 0x1EDCBA9876543210ULL, 0}},
        {{"alu32_ext",    1, 0x8000F12387654321ULL, 0x0000123400000085ULL, 0}},
        {{"shifts_sra",   2, 0x80001234FEDCBA98ULL, 13ULL,                 0}},
        {{"mul_div",      3, 0x00000123456789ABULL, 0x0000000000000037ULL, 0}},
        {{"branches_tm",  4, 0xFFFFFFFFFFFFFF54ULL, 0x0000000000000010ULL, 0}},
        {{"be_mem_loop",  5, 0x0000000050000000ULL, 32ULL,                 1}},
        {{"sext_loads",   6, 0x0000000050000000ULL, 4ULL,                  2}},
        {{"nested_calls", 7, 0x0000000000001254ULL, 0x0000000000005678ULL, 0}},
    }};

    for (int i = 0; i < 8; ++i) {{
        memcpy(img_ram, {pfx}_image_bytes, {upfx}_IMAGE_SIZE);
        memset(stk_ram, 0, sizeof(stk_ram));
        memset(buf_l, 0, sizeof(buf_l));
        memset(buf_r, 0, sizeof(buf_r));
        if (cases[i].mode == 2) {{
            static const uint8_t pat[18] = {{
                0x85u, 0xF1u, 0x80u, 0x12u, 0xFEu, 0xDCu,
                0x89u, 0xABu, 0xCDu, 0xEFu,
                0x01u, 0x23u, 0x45u, 0x67u, 0x89u, 0xABu, 0xCDu, 0xEFu
            }};
            memcpy(buf_l + 4, pat, 18);
            memcpy(buf_r + 4, pat, 18);
        }}
        janus_s390x_bus_t bus;
        memset(&bus, 0, sizeof(bus));
        janus_s390x_bus_map(&bus, {upfx}_IMAGE_BASE, {upfx}_IMAGE_SIZE, img_ram, JANUS_MEM_RAM);
        janus_s390x_bus_map(&bus, 0x40000000ull, sizeof(stk_ram), stk_ram, JANUS_MEM_RAM);
        janus_s390x_bus_map(&bus, 0x50000000ull, sizeof(buf_l), buf_l, JANUS_MEM_RAM);

        janus_s390x_cpu_t cpu;
        memset(&cpu, 0, sizeof(cpu));
        cpu.bus = &bus;
        cpu.r[15] = 0x40003800ull;
        cpu.r[2] = cases[i].w;
        cpu.r[3] = cases[i].a;
        cpu.r[4] = cases[i].b;
        {pfx}_call(&cpu, {upfx}_ENTRY_VA);

        uint64_t got = cpu.r[2];
        uint64_t exp = 0;
        if (cases[i].mode == 1) exp = s_be_mem_loop(buf_r, cases[i].b);
        else if (cases[i].mode == 2) exp = s_sext_loads(buf_r, cases[i].b);
        else exp = ref_DriverEntry(cases[i].w, cases[i].a, cases[i].b);

        int ok = (bus.trap_count == 0u && bus.fault_count == 0u && cpu.halted == 0 && got == exp);
        if (cases[i].mode == 1 && memcmp(buf_l, buf_r, 64) != 0) ok = 0;
        if (!ok) {{
            printf("FAIL:%s got=0x%llx exp=0x%llx traps=%u faults=%u halted=%d\\n",
                   cases[i].name, (unsigned long long)got, (unsigned long long)exp,
                   bus.trap_count, bus.fault_count, cpu.halted);
            failed++;
        }}
    }}
    return failed ? 1 : 0;
}}
'''
        cf, bf = od / "run_s390x.c", od / "run_s390x"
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
            raise RuntimeError(f"s390x ARM64 cert runner compile failed:\n{p2.stderr}")

        try:
            r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
            fails = [ln.split()[0][5:] for ln in r.stdout.splitlines() if ln.startswith("FAIL:")]
            if r.returncode != 0 and not fails:
                fails = [f"exit_{r.returncode}"]
        except subprocess.TimeoutExpired:
            fails = ["timeout"]

    return RiscCertReport(
        arch="s390x",
        cases_tested=8,
        cases_passed=8 - len(fails),
        cases_failed=len(fails),
        failures=fails,
        mutation_caught=bool(inject_mutation and len(fails) > 0),
    )
