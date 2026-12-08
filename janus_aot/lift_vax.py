"""Clean-room DEC VAX-11/780 (`arch="vax"`, CPU ISA #20) Basic-Block-to-C Lifter,
Two-Pass VAX Assembler, 4.3BSD VAX `0407` `a.out` & OpenVMS VAX `.EXE` Parsers/Builders,
Modern ARM64 -> DEC VAX Native Recompiler, Independent Pure-Python Reference CPU, and
8-Case Differential/Semantic Certifier for JANUS-AOT.

Implements DEC VAX-11/780 (1977-1999, 32-bit CISC, little-endian) end-to-end:
  1. Stack-allocated SMP-safe portable C runtime (`VAX_RUNTIME_C`) reusing
     `runtime_h.py`'s `janus_bus_t` (`janus_vax_cpu_t` with `r[0..15]`,
     `r[12]=AP`, `r[13]=FP`, `r[14]=SP`, `r[15]=PC`, `psl` with `N=8,Z=4,V=2,C=1`).
  2. Authentic DEC VAX variable-length instruction decoder and basic-block-to-C lifter
     (`decode_vax_insn`, `discover_vax_blocks`, `lift_vax_driver`) supporting authentic
     VAX operand specifier modes (`0x00..0x3F` short literal, `0x50..0x5F` register,
     `0x60..0x6F` register deferred, `0x70..0x7F` autodecrement, `0x80..0x8E`
     autoincrement, `0x8F` size-dependent immediate, `0x90..0x9E` autoincrement deferred,
     `0x9F` absolute, `0xA0..0xAF` byte disp / PC-rel byte, `0xC0..0xCF` word disp /
     PC-rel word, `0xE0..0xEF` long disp / PC-rel long) and authentic VAX Architecture
     Reference Manual hex opcodes, failing closed via `UnsupportedInstructionError`.
  3. Clean-room two-pass VAX assembler (`VaxAsm`), independent Python DEC VAX-11/780
     reference CPU (`VaxRefCPU`), and 8-case differential/semantic certifier
     (`certify_vax_semantics`) with assertion-guarded mutation control.
  4. Authentic 4.3BSD VAX `0407` `a.out` (`VAX_AOUT`) and OpenVMS VAX `.EXE`
     (`VMS_VAX_EXE`) parsers and live UNIBUS DP8390/NE2000 (`0x20000300`) driver
     builders (`build_vax_bsd43_ne2000_aout`, `build_openvms_vax_ne2000_exe`).
  5. Direct clean-room AArch64 ARM64 -> DEC VAX-11/780 native machine-code recompiler
     (`build_vax_target`, `VaxTargetAudit`) targeting both 4.3BSD VAX `a.out` and
     OpenVMS VAX `.EXE`, plus portable envelope fallback and end-to-end reversibility
     verification (`verify_vax_reversible`).

Clean-room Apache-2.0 implementation with zero external VAX toolchains.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

try:
    import capstone
    from capstone import arm64_const as A64
except ImportError:  # pragma: no cover - pure-Python / Pyodide browser mode
    capstone = None  # type: ignore[assignment]
    A64 = None  # type: ignore[assignment]

try:
    from .certifier import RiscCertReport
except ImportError:  # pragma: no cover - slim Pyodide browser bundle
    RiscCertReport = Any  # type: ignore[misc,assignment]
from .formats import (
    IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_READ,
    IMAGE_SCN_MEM_WRITE,
    LoadedDriver,
    SectionInfo,
    load_driver_bytes,
)
from .lift_arm64 import lift_arm64_driver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


# ============================================================================
# DEC VAX-11/780 Architectural Constants
# ============================================================================

VAX_C = 0x00000001
VAX_V = 0x00000002
VAX_Z = 0x00000004
VAX_N = 0x00000008
VAX_CC_MASK = 0x0000000F

VAX_RET_SENTINEL = 0xFFFFFFF0

# 4.3BSD VAX a.out magic numbers
VAX_AOUT_OMAGIC = 0x00000107   # 0407 octal (impure format)
VAX_AOUT_NMAGIC = 0x00000108   # 0410 octal (read-only text)
VAX_AOUT_ZMAGIC = 0x0000010B   # 0413 octal (demand-paged)

# OpenVMS VAX .EXE Image Header (IHD / EIH) constants
VMS_IHD_MAJORID = 0x3032       # "02" (little-endian ASCII '2','0')
VMS_IHD_MINORID = 0x3035       # "05" (little-endian ASCII '5','0')
VMS_IHD_IMGTYPE_EXE = 1        # IHD$K_EXE
VMS_VAX_DEFAULT_BASE = 0x00000200  # Classic VMS P0 base (page 1)
VMS_VAX_IMAGE_ID = b"VMS-VAX-JANUS"

# VAX-11/780 UNIBUS DP8390/NE2000 MMIO window
VAX_UNIBUS_NE2K_BASE = 0x20000300
VAX_DP8390_CR = VAX_UNIBUS_NE2K_BASE + 0x00
VAX_DP8390_PSTART = VAX_UNIBUS_NE2K_BASE + 0x01
VAX_DP8390_PSTOP = VAX_UNIBUS_NE2K_BASE + 0x02
VAX_DP8390_BNRY = VAX_UNIBUS_NE2K_BASE + 0x03
VAX_DP8390_TPSR = VAX_UNIBUS_NE2K_BASE + 0x04
VAX_DP8390_TBCR0 = VAX_UNIBUS_NE2K_BASE + 0x05
VAX_DP8390_TBCR1 = VAX_UNIBUS_NE2K_BASE + 0x06
VAX_DP8390_ISR = VAX_UNIBUS_NE2K_BASE + 0x07
VAX_DP8390_RSAR0 = VAX_UNIBUS_NE2K_BASE + 0x08
VAX_DP8390_RSAR1 = VAX_UNIBUS_NE2K_BASE + 0x09
VAX_DP8390_RBCR0 = VAX_UNIBUS_NE2K_BASE + 0x0A
VAX_DP8390_RBCR1 = VAX_UNIBUS_NE2K_BASE + 0x0B
VAX_DP8390_RCR = VAX_UNIBUS_NE2K_BASE + 0x0C
VAX_DP8390_TCR = VAX_UNIBUS_NE2K_BASE + 0x0D
VAX_DP8390_DCR = VAX_UNIBUS_NE2K_BASE + 0x0E
VAX_DP8390_DATA = VAX_UNIBUS_NE2K_BASE + 0x0F

VAX_HW_SP_INIT = 0x0000F000
VAX_VSTACK_TOP = 0x0000E000
VAX_RAM_SIZE = 0x00010000      # 64 KB low RAM for lifted VAX drivers
VAX_ENODEV_RET = 0xFFFFFFED    # -19 (signed 32-bit -ENODEV)

VAX_BSD43_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x78, 0x04, 0x3B])
VAX_BSD43_ARP_SENTINEL = b"JANUS-VAX-43BSD-1986!!!!"
assert len(VAX_BSD43_ARP_SENTINEL) == 24

VAX_OPENVMS_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x78, 0x07, 0x77])
VAX_OPENVMS_ARP_SENTINEL = b"JANUS-OPENVMS-VAX-1977!!"
assert len(VAX_OPENVMS_ARP_SENTINEL) == 24

VAX_REG_NAMES: Tuple[str, ...] = (
    "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7",
    "R8", "R9", "R10", "R11", "AP", "FP", "SP", "PC",
)


# ============================================================================
# 1. Portable C Runtime for DEC VAX-11/780 (SMP-Safe, Stack-Allocated)
# ============================================================================

VAX_RUNTIME_C = r'''#ifndef JANUS_VAX_RUNTIME_DEFINED
#define JANUS_VAX_RUNTIME_DEFINED

#ifndef JANUS_BUS_RW_ALIASES_DEFINED
#define JANUS_BUS_RW_ALIASES_DEFINED
JANUS_INLINE uint8_t  janus_bus_read8(janus_bus_t *bus, uint32_t addr)  { return janus_mem_r8(bus, addr); }
JANUS_INLINE uint16_t janus_bus_read16(janus_bus_t *bus, uint32_t addr) { return janus_mem_r16(bus, addr); }
JANUS_INLINE uint32_t janus_bus_read32(janus_bus_t *bus, uint32_t addr) { return janus_mem_r32(bus, addr); }
JANUS_INLINE void janus_bus_write8(janus_bus_t *bus, uint32_t addr, uint8_t val)   { janus_mem_w8(bus, addr, val); }
JANUS_INLINE void janus_bus_write16(janus_bus_t *bus, uint32_t addr, uint16_t val) { janus_mem_w16(bus, addr, val); }
JANUS_INLINE void janus_bus_write32(janus_bus_t *bus, uint32_t addr, uint32_t val) { janus_mem_w32(bus, addr, val); }
#endif /* JANUS_BUS_RW_ALIASES_DEFINED */

#define VAX_C 0x00000001u
#define VAX_V 0x00000002u
#define VAX_Z 0x00000004u
#define VAX_N 0x00000008u
#define VAX_CC_MASK 0x0000000Fu

#define VAX_AP 12
#define VAX_FP 13
#define VAX_SP 14
#define VAX_PC 15

#ifndef VAX_RET_SENTINEL
#define VAX_RET_SENTINEL 0xFFFFFFF0u
#endif

typedef struct janus_vax_cpu janus_vax_cpu_t;
typedef void (*janus_vax_import_fn)(janus_vax_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_vax_cpu {
    uint32_t r[16];       /* r[0..11], r[12]=AP, r[13]=FP, r[14]=SP, r[15]=PC */
    uint32_t psl;         /* Processor Status Longword (N=8, Z=4, V=2, C=1) */
    janus_bus_t *bus;
    janus_vax_import_fn on_import;
    uint64_t insn_count;
    uint64_t block_count;
    uint32_t fault;
    uint32_t halt_flag;
};

JANUS_INLINE uint8_t vax_read8(janus_vax_cpu_t *c, uint32_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint8_t v = janus_bus_read8(c->bus, addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE uint16_t vax_read16(janus_vax_cpu_t *c, uint32_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint16_t v = janus_bus_read16(c->bus, addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE uint32_t vax_read32(janus_vax_cpu_t *c, uint32_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint32_t v = janus_bus_read32(c->bus, addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE void vax_write8(janus_vax_cpu_t *c, uint32_t addr, uint8_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write8(c->bus, addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE void vax_write16(janus_vax_cpu_t *c, uint32_t addr, uint16_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write16(c->bus, addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE void vax_write32(janus_vax_cpu_t *c, uint32_t addr, uint32_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_bus_write32(c->bus, addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE void vax_push32(janus_vax_cpu_t *c, uint32_t val) {
    c->r[VAX_SP] -= 4u;
    vax_write32(c, c->r[VAX_SP], val);
}

JANUS_INLINE uint32_t vax_pop32(janus_vax_cpu_t *c) {
    uint32_t v = vax_read32(c, c->r[VAX_SP]);
    c->r[VAX_SP] += 4u;
    return v;
}

/* Sets N and Z, clears V, preserves C (standard VAX MOV/BIS/BIC/XOR/MCOM/PUSHL) */
JANUS_INLINE void vax_set_nz(janus_vax_cpu_t *c, uint32_t val, int bits) {
    uint32_t mask = (bits == 8) ? 0xFFu : ((bits == 16) ? 0xFFFFu : 0xFFFFFFFFu);
    uint32_t sign = (bits == 8) ? 0x80u : ((bits == 16) ? 0x8000u : 0x80000000u);
    uint32_t v = val & mask;
    uint32_t fl = ((v & sign) ? VAX_N : 0u) | ((v == 0u) ? VAX_Z : 0u);
    c->psl = (c->psl & ~(VAX_N | VAX_Z | VAX_V)) | fl;
}

/* TSTx clears V and C in addition to setting N and Z */
JANUS_INLINE void vax_tst(janus_vax_cpu_t *c, uint32_t val, int bits) {
    uint32_t mask = (bits == 8) ? 0xFFu : ((bits == 16) ? 0xFFFFu : 0xFFFFFFFFu);
    uint32_t sign = (bits == 8) ? 0x80u : ((bits == 16) ? 0x8000u : 0x80000000u);
    uint32_t v = val & mask;
    uint32_t fl = ((v & sign) ? VAX_N : 0u) | ((v == 0u) ? VAX_Z : 0u);
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
}

JANUS_INLINE uint8_t vax_add8(janus_vax_cpu_t *c, uint8_t a, uint8_t b) {
    uint32_t sum = (uint32_t)a + (uint32_t)b;
    uint8_t res = (uint8_t)sum;
    uint32_t fl = ((res & 0x80u) ? VAX_N : 0u)
                | ((res == 0u) ? VAX_Z : 0u)
                | ((~(a ^ b) & (a ^ res) & 0x80u) ? VAX_V : 0u)
                | ((sum > 0xFFu) ? VAX_C : 0u);
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
    return res;
}

JANUS_INLINE uint16_t vax_add16(janus_vax_cpu_t *c, uint16_t a, uint16_t b) {
    uint32_t sum = (uint32_t)a + (uint32_t)b;
    uint16_t res = (uint16_t)sum;
    uint32_t fl = ((res & 0x8000u) ? VAX_N : 0u)
                | ((res == 0u) ? VAX_Z : 0u)
                | ((~(a ^ b) & (a ^ res) & 0x8000u) ? VAX_V : 0u)
                | ((sum > 0xFFFFu) ? VAX_C : 0u);
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
    return res;
}

JANUS_INLINE uint32_t vax_add32(janus_vax_cpu_t *c, uint32_t a, uint32_t b) {
    uint64_t sum = (uint64_t)a + (uint64_t)b;
    uint32_t res = (uint32_t)sum;
    uint32_t fl = ((res & 0x80000000u) ? VAX_N : 0u)
                | ((res == 0u) ? VAX_Z : 0u)
                | ((~(a ^ b) & (a ^ res) & 0x80000000u) ? VAX_V : 0u)
                | ((sum > 0xFFFFFFFFull) ? VAX_C : 0u);
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
    return res;
}

/* VAX SUB evaluates minuend - subtrahend */
JANUS_INLINE uint8_t vax_sub8(janus_vax_cpu_t *c, uint8_t minuend, uint8_t subtrahend) {
    uint8_t res = (uint8_t)(minuend - subtrahend);
    uint32_t fl = ((res & 0x80u) ? VAX_N : 0u)
                | ((res == 0u) ? VAX_Z : 0u)
                | (((minuend ^ subtrahend) & (minuend ^ res) & 0x80u) ? VAX_V : 0u)
                | ((minuend < subtrahend) ? VAX_C : 0u);
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
    return res;
}

JANUS_INLINE uint16_t vax_sub16(janus_vax_cpu_t *c, uint16_t minuend, uint16_t subtrahend) {
    uint16_t res = (uint16_t)(minuend - subtrahend);
    uint32_t fl = ((res & 0x8000u) ? VAX_N : 0u)
                | ((res == 0u) ? VAX_Z : 0u)
                | (((minuend ^ subtrahend) & (minuend ^ res) & 0x8000u) ? VAX_V : 0u)
                | ((minuend < subtrahend) ? VAX_C : 0u);
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
    return res;
}

JANUS_INLINE uint32_t vax_sub32(janus_vax_cpu_t *c, uint32_t minuend, uint32_t subtrahend) {
    uint32_t res = minuend - subtrahend;
    uint32_t fl = ((res & 0x80000000u) ? VAX_N : 0u)
                | ((res == 0u) ? VAX_Z : 0u)
                | (((minuend ^ subtrahend) & (minuend ^ res) & 0x80000000u) ? VAX_V : 0u)
                | ((minuend < subtrahend) ? VAX_C : 0u);
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
    return res;
}

/* VAX CMP compares src1 against src2: N=(signed src1 < signed src2), Z=(eq), V=0, C=(u src1 < u src2) */
JANUS_INLINE void vax_cmp8(janus_vax_cpu_t *c, uint8_t src1, uint8_t src2) {
    uint32_t fl = (((int8_t)src1 < (int8_t)src2) ? VAX_N : 0u)
                | ((src1 == src2) ? VAX_Z : 0u)
                | ((src1 < src2) ? VAX_C : 0u);
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
}

JANUS_INLINE void vax_cmp16(janus_vax_cpu_t *c, uint16_t src1, uint16_t src2) {
    uint32_t fl = (((int16_t)src1 < (int16_t)src2) ? VAX_N : 0u)
                | ((src1 == src2) ? VAX_Z : 0u)
                | ((src1 < src2) ? VAX_C : 0u);
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
}

JANUS_INLINE void vax_cmp32(janus_vax_cpu_t *c, uint32_t src1, uint32_t src2) {
    uint32_t fl = (((int32_t)src1 < (int32_t)src2) ? VAX_N : 0u)
                | ((src1 == src2) ? VAX_Z : 0u)
                | ((src1 < src2) ? VAX_C : 0u);
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
}

JANUS_INLINE uint32_t vax_mul32(janus_vax_cpu_t *c, uint32_t a, uint32_t b) {
    int64_t prod = (int64_t)(int32_t)a * (int64_t)(int32_t)b;
    uint32_t res = (uint32_t)(uint64_t)prod;
    uint32_t ovf = (prod != (int64_t)(int32_t)res) ? VAX_V : 0u;
    uint32_t fl = ((res & 0x80000000u) ? VAX_N : 0u)
                | ((res == 0u) ? VAX_Z : 0u)
                | ovf;
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
    return res;
}

JANUS_INLINE uint32_t vax_ashl(janus_vax_cpu_t *c, int8_t cnt, uint32_t src) {
    uint32_t res = 0u;
    uint32_t ovf = 0u;
    if (cnt > 0) {
        int sh = (int)cnt;
        if (sh >= 32) {
            res = 0u;
            ovf = (src != 0u) ? VAX_V : 0u;
        } else {
            res = (uint32_t)(src << sh);
            int64_t full = (int64_t)(int32_t)src * ((int64_t)1 << sh);
            ovf = (full != (int64_t)(int32_t)res) ? VAX_V : 0u;
        }
    } else if (cnt < 0) {
        int sh = -(int)cnt;
        if (sh >= 32) {
            res = (src & 0x80000000u) ? 0xFFFFFFFFu : 0u;
        } else {
            if (src & 0x80000000u) {
                res = (src >> sh) | (~0u << (32 - sh));
            } else {
                res = src >> sh;
            }
        }
    } else {
        res = src;
    }
    uint32_t fl = ((res & 0x80000000u) ? VAX_N : 0u)
                | ((res == 0u) ? VAX_Z : 0u)
                | ovf;
    c->psl = (c->psl & ~VAX_CC_MASK) | fl;
    return res;
}

JANUS_INLINE void vax_calls_frame(janus_vax_cpu_t *c, uint32_t numarg, uint32_t dst_addr, uint32_t ret_pc) {
    uint16_t mask = vax_read16(c, dst_addr);
    vax_push32(c, numarg);
    uint32_t tmp_ap = c->r[VAX_SP];
    uint32_t spa = c->r[VAX_SP] & 3u;
    c->r[VAX_SP] &= ~3u;
    for (int i = 11; i >= 0; --i) {
        if ((mask >> i) & 1u) {
            vax_push32(c, c->r[i]);
        }
    }
    vax_push32(c, ret_pc);
    vax_push32(c, c->r[VAX_FP]);
    vax_push32(c, c->r[VAX_AP]);
    uint32_t hdr = (spa << 30) | (1u << 29) | (((uint32_t)(mask & 0x0FFFu)) << 16) | (c->psl & 0xFFF0u);
    vax_push32(c, hdr);
    vax_push32(c, 0u);
    c->r[VAX_FP] = c->r[VAX_SP];
    c->r[VAX_AP] = tmp_ap;
    c->psl &= ~VAX_CC_MASK;
    c->r[VAX_PC] = dst_addr + 2u;
}

JANUS_INLINE void vax_ret_frame(janus_vax_cpu_t *c) {
    uint32_t sp = c->r[VAX_FP] + 4u;
    uint32_t hdr = vax_read32(c, sp); sp += 4u;
    c->r[VAX_AP] = vax_read32(c, sp); sp += 4u;
    c->r[VAX_FP] = vax_read32(c, sp); sp += 4u;
    uint32_t ret_pc = vax_read32(c, sp); sp += 4u;
    uint32_t mask = (hdr >> 16) & 0x0FFFu;
    for (int i = 0; i < 12; ++i) {
        if ((mask >> i) & 1u) {
            c->r[i] = vax_read32(c, sp);
            sp += 4u;
        }
    }
    sp += (hdr >> 30) & 3u;
    if ((hdr >> 29) & 1u) {
        uint32_t nargs = vax_read32(c, sp) & 0xFFu;
        sp += 4u + 4u * nargs;
    }
    c->r[VAX_SP] = sp;
    c->psl = (c->psl & ~0xFFFFu) | (hdr & 0xFFFFu);
    c->r[VAX_PC] = ret_pc;
}

#endif /* JANUS_VAX_RUNTIME_DEFINED */
'''


# ============================================================================
# 2. Authentic DEC VAX-11/780 Variable-Length Instruction Decoder & Lifter
# ============================================================================

def _sext8(v: int) -> int:
    v &= 0xFF
    return v - 0x100 if v >= 0x80 else v


def _sext16(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if v >= 0x8000 else v


def _sext32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


@dataclass
class DecodedVaxOperand:
    spec: int
    mode: int           # 0..3 short lit, 5 reg, 6 (Rn), 7 -(Rn), 8 (Rn)+/#imm, 9 @(Rn)+/@#abs, 10 B^, 12 W^, 14 L^
    reg: int
    width: int          # 1, 2, or 4 bytes
    access: str         # "r", "w", "m", "a"
    imm: Optional[int]  # short literal, immediate value, absolute addr, or signed displacement
    pc_after: int       # PC immediately after this operand's bytes
    text: str           # VAX assembly syntax


@dataclass
class DecodedVaxInsn:
    va: int
    size: int
    raw: bytes
    opcode: int
    mnemonic: str
    disasm: str
    stmts: List[str]
    terminates: bool = False
    branch_targets: Tuple[int, ...] = ()
    falls_through: bool = True
    is_unsupported: bool = False
    unsupported_reason: str = ""


# Conditional & unconditional branch table: opcode -> (mnemonic, width_bytes, C_cond or None)
VAX_BRANCH_OPS: Dict[int, Tuple[str, int, Optional[str]]] = {
    0x10: ("BSBB", 1, None),
    0x11: ("BRB", 1, None),
    0x12: ("BNEQ", 1, "((c->psl & VAX_Z) == 0u)"),
    0x13: ("BEQL", 1, "((c->psl & VAX_Z) != 0u)"),
    0x14: ("BGTR", 1, "((c->psl & (VAX_N | VAX_Z)) == 0u)"),
    0x15: ("BLEQ", 1, "((c->psl & (VAX_N | VAX_Z)) != 0u)"),
    0x18: ("BGEQ", 1, "((c->psl & VAX_N) == 0u)"),
    0x19: ("BLSS", 1, "((c->psl & VAX_N) != 0u)"),
    0x1A: ("BGTRU", 1, "((c->psl & (VAX_C | VAX_Z)) == 0u)"),
    0x1B: ("BLEQU", 1, "((c->psl & (VAX_C | VAX_Z)) != 0u)"),
    0x1C: ("BVC", 1, "((c->psl & VAX_V) == 0u)"),
    0x1D: ("BVS", 1, "((c->psl & VAX_V) != 0u)"),
    0x1E: ("BGEQU", 1, "((c->psl & VAX_C) == 0u)"),
    0x1F: ("BLSSU", 1, "((c->psl & VAX_C) != 0u)"),
    0x30: ("BSBW", 2, None),
    0x31: ("BRW", 2, None),
}

# General operand-specifier opcode table: opcode -> (mnemonic, tuple of (access, width))
# access: "r" read, "w" write, "m" modify, "a" address
VAX_OPCODE_TABLE: Dict[int, Tuple[str, Tuple[Tuple[str, int], ...]]] = {
    0x00: ("HALT", ()),
    0x01: ("NOP", ()),
    0x04: ("RET", ()),
    0x05: ("RSB", ()),
    0x16: ("JSB", (("a", 1),)),
    0x17: ("JMP", (("a", 1),)),
    0x3C: ("MOVZWL", (("r", 2), ("w", 4))),
    0x78: ("ASHL", (("r", 1), ("r", 4), ("w", 4))),
    0x80: ("ADDB2", (("r", 1), ("m", 1))),
    0x82: ("SUBB2", (("r", 1), ("m", 1))),
    0x88: ("BISB2", (("r", 1), ("m", 1))),
    0x8A: ("BICB2", (("r", 1), ("m", 1))),
    0x90: ("MOVB", (("r", 1), ("w", 1))),
    0x91: ("CMPB", (("r", 1), ("r", 1))),
    0x94: ("CLRB", (("w", 1),)),
    0x95: ("TSTB", (("r", 1),)),
    0x9A: ("MOVZBL", (("r", 1), ("w", 4))),
    0xA0: ("ADDW2", (("r", 2), ("m", 2))),
    0xA2: ("SUBW2", (("r", 2), ("m", 2))),
    0xB0: ("MOVW", (("r", 2), ("w", 2))),
    0xB1: ("CMPW", (("r", 2), ("r", 2))),
    0xB4: ("CLRW", (("w", 2),)),
    0xB5: ("TSTW", (("r", 2),)),
    0xC0: ("ADDL2", (("r", 4), ("m", 4))),
    0xC1: ("ADDL3", (("r", 4), ("r", 4), ("w", 4))),
    0xC2: ("SUBL2", (("r", 4), ("m", 4))),
    0xC3: ("SUBL3", (("r", 4), ("r", 4), ("w", 4))),
    0xC4: ("MULL2", (("r", 4), ("m", 4))),
    0xC8: ("BISL2", (("r", 4), ("m", 4))),
    0xCA: ("BICL2", (("r", 4), ("m", 4))),
    0xCC: ("XORL2", (("r", 4), ("m", 4))),
    0xD0: ("MOVL", (("r", 4), ("w", 4))),
    0xD1: ("CMPL", (("r", 4), ("r", 4))),
    0xD2: ("MCOML", (("r", 4), ("w", 4))),
    0xD4: ("CLRL", (("w", 4),)),
    0xD5: ("TSTL", (("r", 4),)),
    0xD6: ("INCL", (("m", 4),)),
    0xD7: ("DECL", (("m", 4),)),
    0xDD: ("PUSHL", (("r", 4),)),
    0xFB: ("CALLS", (("r", 4), ("a", 1))),
}


def _is_code_va(drv: LoadedDriver, va: int) -> bool:
    va &= 0xFFFFFFFF
    if drv.sections:
        return drv.is_code_va(va) and drv.va_in_image(va)
    return drv.va_in_image(va)


def _drv_read_bytes_safe(drv: LoadedDriver, va: int, n: int) -> Optional[bytes]:
    va &= 0xFFFFFFFF
    if not drv.va_in_image(va) or not drv.va_in_image(va + n - 1):
        return None
    return drv.read_bytes(va, n)


def _decode_vax_operand(
    drv: LoadedDriver,
    pc: int,
    access: str,
    width: int,
) -> Tuple[Optional[DecodedVaxOperand], int, Optional[str]]:
    raw1 = _drv_read_bytes_safe(drv, pc, 1)
    if raw1 is None:
        return None, pc, f"Truncated VAX operand specifier at 0x{pc:08X}"
    spec = raw1[0]
    pc1 = (pc + 1) & 0xFFFFFFFF
    mode = (spec >> 4) & 0xF
    reg = spec & 0xF

    # 0x00..0x3F: Short literal (6-bit unsigned constant)
    if mode <= 3:
        if access != "r":
            return None, pc1, f"Illegal short literal specifier 0x{spec:02X} for access={access} at 0x{pc:08X}"
        lit = spec & 0x3F
        return DecodedVaxOperand(spec, mode, reg, width, access, lit, pc1, f"S^#0x{lit:X}"), pc1, None

    # 0x50..0x5F: Register Rn
    if mode == 5:
        if access == "a":
            return None, pc1, f"Illegal register specifier {VAX_REG_NAMES[reg]} for address operand at 0x{pc:08X}"
        return DecodedVaxOperand(spec, mode, reg, width, access, None, pc1, VAX_REG_NAMES[reg]), pc1, None

    # 0x60..0x6F: Register deferred (Rn)
    if mode == 6:
        return DecodedVaxOperand(spec, mode, reg, width, access, None, pc1, f"({VAX_REG_NAMES[reg]})"), pc1, None

    # 0x70..0x7F: Autodecrement -(Rn)
    if mode == 7:
        if reg == 15:
            return None, pc1, f"Illegal autodecrement on PC (0x7F) at 0x{pc:08X}"
        return DecodedVaxOperand(spec, mode, reg, width, access, None, pc1, f"-({VAX_REG_NAMES[reg]})"), pc1, None

    # 0x80..0x8E: Autoincrement (Rn)+ ; 0x8F: Immediate #imm (size-dependent 1/2/4 bytes)
    if mode == 8:
        if reg == 15:
            if access != "r":
                return None, pc1, f"Illegal immediate specifier 0x8F for access={access} at 0x{pc:08X}"
            ext = _drv_read_bytes_safe(drv, pc1, width)
            if ext is None:
                return None, pc1, f"Truncated VAX immediate ({width} B) at 0x{pc1:08X}"
            val = int.from_bytes(ext, "little")
            pc2 = (pc1 + width) & 0xFFFFFFFF
            return DecodedVaxOperand(spec, mode, reg, width, access, val, pc2, f"#0x{val:X}"), pc2, None
        return DecodedVaxOperand(spec, mode, reg, width, access, None, pc1, f"({VAX_REG_NAMES[reg]})+"), pc1, None

    # 0x90..0x9E: Autoincrement deferred @(Rn)+ ; 0x9F: Absolute @#addr
    if mode == 9:
        if reg == 15:
            ext = _drv_read_bytes_safe(drv, pc1, 4)
            if ext is None:
                return None, pc1, f"Truncated VAX absolute address at 0x{pc1:08X}"
            addr = struct.unpack("<I", ext)[0]
            pc2 = (pc1 + 4) & 0xFFFFFFFF
            return DecodedVaxOperand(spec, mode, reg, width, access, addr, pc2, f"@#0x{addr:08X}"), pc2, None
        return DecodedVaxOperand(spec, mode, reg, width, access, None, pc1, f"@({VAX_REG_NAMES[reg]})+"), pc1, None

    # 0xA0..0xAF: Byte displacement B^disp(Rn) (0xAF = PC-relative byte)
    if mode == 10:
        ext = _drv_read_bytes_safe(drv, pc1, 1)
        if ext is None:
            return None, pc1, f"Truncated VAX byte displacement at 0x{pc1:08X}"
        disp = _sext8(ext[0])
        pc2 = (pc1 + 1) & 0xFFFFFFFF
        if reg == 15:
            tgt = (pc2 + disp) & 0xFFFFFFFF
            txt = f"B^0x{tgt:08X}"
        else:
            txt = f"B^{disp}({VAX_REG_NAMES[reg]})"
        return DecodedVaxOperand(spec, mode, reg, width, access, disp, pc2, txt), pc2, None

    # 0xC0..0xCF: Word displacement W^disp(Rn) (0xCF = PC-relative word)
    if mode == 12:
        ext = _drv_read_bytes_safe(drv, pc1, 2)
        if ext is None:
            return None, pc1, f"Truncated VAX word displacement at 0x{pc1:08X}"
        disp = _sext16(struct.unpack("<H", ext)[0])
        pc2 = (pc1 + 2) & 0xFFFFFFFF
        if reg == 15:
            tgt = (pc2 + disp) & 0xFFFFFFFF
            txt = f"W^0x{tgt:08X}"
        else:
            txt = f"W^{disp}({VAX_REG_NAMES[reg]})"
        return DecodedVaxOperand(spec, mode, reg, width, access, disp, pc2, txt), pc2, None

    # 0xE0..0xEF: Long displacement L^disp(Rn) (0xEF = PC-relative long)
    if mode == 14:
        ext = _drv_read_bytes_safe(drv, pc1, 4)
        if ext is None:
            return None, pc1, f"Truncated VAX long displacement at 0x{pc1:08X}"
        disp = _sext32(struct.unpack("<I", ext)[0])
        pc2 = (pc1 + 4) & 0xFFFFFFFF
        if reg == 15:
            tgt = (pc2 + disp) & 0xFFFFFFFF
            txt = f"L^0x{tgt:08X}"
        else:
            txt = f"L^{disp}({VAX_REG_NAMES[reg]})"
        return DecodedVaxOperand(spec, mode, reg, width, access, disp, pc2, txt), pc2, None

    return None, pc1, f"Unsupported VAX addressing mode 0x{spec:02X} (mode={mode}, reg={reg}) at 0x{pc:08X}"


def _tail_target(pfx: str, target: int, leader_set: Set[int]) -> str:
    target &= 0xFFFFFFFF
    if target in leader_set:
        return f"JANUS_MUSTTAIL return {pfx}_bb_{target:08x}(c);"
    return f"c->r[VAX_PC] = 0x{target:08x}u; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"


def _c_type(width: int) -> str:
    return {1: "uint8_t", 2: "uint16_t", 4: "uint32_t"}[width]


def _c_read_fn(width: int) -> str:
    return {1: "vax_read8", 2: "vax_read16", 4: "vax_read32"}[width]


def _c_write_fn(width: int) -> str:
    return {1: "vax_write8", 2: "vax_write16", 4: "vax_write32"}[width]


def _emit_ea(op: DecodedVaxOperand, ea_var: str) -> Tuple[List[str], Optional[int]]:
    """Emit C statements computing effective address into `uint32_t <ea_var>`."""
    step = op.width
    if op.mode == 6:  # (Rn)
        if op.reg == 15:
            return [f"uint32_t {ea_var} = 0x{op.pc_after:08x}u;"], op.pc_after
        return [f"uint32_t {ea_var} = c->r[{op.reg}];"], None
    if op.mode == 7:  # -(Rn)
        return [f"c->r[{op.reg}] -= {step}u; uint32_t {ea_var} = c->r[{op.reg}];"], None
    if op.mode == 8:  # (Rn)+
        return [f"uint32_t {ea_var} = c->r[{op.reg}]; c->r[{op.reg}] += {step}u;"], None
    if op.mode == 9:
        if op.reg == 15:  # @#abs
            assert op.imm is not None
            addr = op.imm & 0xFFFFFFFF
            return [f"uint32_t {ea_var} = 0x{addr:08x}u;"], addr
        return [f"uint32_t {ea_var} = vax_read32(c, c->r[{op.reg}]); c->r[{op.reg}] += 4u;"], None
    if op.mode in (10, 12, 14):  # B^ / W^ / L^ displacement
        assert op.imm is not None
        if op.reg == 15:
            addr = (op.pc_after + op.imm) & 0xFFFFFFFF
            return [f"uint32_t {ea_var} = 0x{addr:08x}u;"], addr
        disp_u = op.imm & 0xFFFFFFFF
        return [f"uint32_t {ea_var} = c->r[{op.reg}] + 0x{disp_u:08x}u;"], None
    raise ValueError(f"Operand mode {op.mode} has no effective address")


def _emit_read_op(op: DecodedVaxOperand, val_var: str, ea_var: str) -> List[str]:
    ct = _c_type(op.width)
    mask = {1: "0xFFu", 2: "0xFFFFu", 4: "0xFFFFFFFFu"}[op.width]
    if op.mode <= 3:
        assert op.imm is not None
        return [f"{ct} {val_var} = ({ct})0x{op.imm:x}u;"]
    if op.mode == 8 and op.reg == 15:
        assert op.imm is not None
        return [f"{ct} {val_var} = ({ct})0x{op.imm:x}u;"]
    if op.mode == 5:
        if op.reg == 15:
            return [f"{ct} {val_var} = ({ct})(0x{op.pc_after:08x}u & {mask});"]
        return [f"{ct} {val_var} = ({ct})(c->r[{op.reg}] & {mask});"]
    ea_stmts, _ = _emit_ea(op, ea_var)
    return ea_stmts + [f"{ct} {val_var} = {_c_read_fn(op.width)}(c, {ea_var});"]


def _emit_write_reg(reg: int, expr: str, width: int) -> str:
    if width == 1:
        return f"c->r[{reg}] = (c->r[{reg}] & 0xFFFFFF00u) | (uint32_t)(uint8_t)({expr});"
    if width == 2:
        return f"c->r[{reg}] = (c->r[{reg}] & 0xFFFF0000u) | (uint32_t)(uint16_t)({expr});"
    return f"c->r[{reg}] = (uint32_t)({expr});"


def _emit_write_op(op: DecodedVaxOperand, expr: str, ea_var: str) -> List[str]:
    if op.mode == 5:
        return [_emit_write_reg(op.reg, expr, op.width)]
    ea_stmts, _ = _emit_ea(op, ea_var)
    return ea_stmts + [f"{_c_write_fn(op.width)}(c, {ea_var}, ({_c_type(op.width)})({expr}));"]


def decode_vax_insn(
    drv: LoadedDriver,
    va: int,
    pfx: str = "vax",
    leader_set: Optional[Set[int]] = None,
) -> Optional[DecodedVaxInsn]:
    """Decode and lift a single DEC VAX-11/780 variable-length instruction at `va`."""
    if leader_set is None:
        leader_set = set()
    va &= 0xFFFFFFFF
    op_raw = _drv_read_bytes_safe(drv, va, 1)
    if op_raw is None:
        return None
    opc = op_raw[0]
    pc_cur = (va + 1) & 0xFFFFFFFF

    def unsupported(reason: str, sz: int = 1) -> DecodedVaxInsn:
        raw_b = _drv_read_bytes_safe(drv, va, sz) or op_raw
        return DecodedVaxInsn(
            va=va, size=len(raw_b), raw=raw_b, opcode=opc,
            mnemonic=f".BYTE 0x{opc:02X}", disasm=f".BYTE 0x{opc:02X}",
            stmts=[], terminates=True, falls_through=False,
            is_unsupported=True, unsupported_reason=reason,
        )

    # 1. Branch instructions (byte / word PC-relative displacements)
    if opc in VAX_BRANCH_OPS:
        mn, dwidth, cond = VAX_BRANCH_OPS[opc]
        ext = _drv_read_bytes_safe(drv, pc_cur, dwidth)
        if ext is None:
            return unsupported(f"Truncated VAX {mn} at 0x{va:08X}", 1)
        disp = _sext8(ext[0]) if dwidth == 1 else _sext16(struct.unpack("<H", ext)[0])
        next_va = (pc_cur + dwidth) & 0xFFFFFFFF
        target = (next_va + disp) & 0xFFFFFFFF
        raw = drv.read_bytes(va, 1 + dwidth)
        if opc in (0x10, 0x30):  # BSBB / BSBW
            stmts = [
                f"vax_push32(c, 0x{next_va:08x}u);",
                _tail_target(pfx, target, leader_set),
            ]
            return DecodedVaxInsn(
                va=va, size=1 + dwidth, raw=raw, opcode=opc, mnemonic=mn,
                disasm=f"{mn} 0x{target:08X}", stmts=stmts,
                terminates=True, branch_targets=(target, next_va), falls_through=False,
            )
        if cond is None:  # BRB / BRW
            return DecodedVaxInsn(
                va=va, size=1 + dwidth, raw=raw, opcode=opc, mnemonic=mn,
                disasm=f"{mn} 0x{target:08X}",
                stmts=[_tail_target(pfx, target, leader_set)],
                terminates=True, branch_targets=(target,), falls_through=False,
            )
        stmts = [
            f"if ({cond}) {{ {_tail_target(pfx, target, leader_set)} }}",
            _tail_target(pfx, next_va, leader_set),
        ]
        return DecodedVaxInsn(
            va=va, size=1 + dwidth, raw=raw, opcode=opc, mnemonic=mn,
            disasm=f"{mn} 0x{target:08X}", stmts=stmts,
            terminates=True, branch_targets=(target, next_va), falls_through=False,
        )

    # 2. General opcode table
    if opc not in VAX_OPCODE_TABLE:
        return unsupported(f"Unsupported DEC VAX opcode 0x{opc:02X} at 0x{va:08X}")

    mn, op_specs = VAX_OPCODE_TABLE[opc]
    ops: List[DecodedVaxOperand] = []
    for acc, w in op_specs:
        opnd, pc_cur, err = _decode_vax_operand(drv, pc_cur, acc, w)
        if err is not None or opnd is None:
            return unsupported(err or f"Operand decode error for {mn} at 0x{va:08X}", max(1, (pc_cur - va) & 0xFFFFFFFF))
        ops.append(opnd)

    next_va = pc_cur
    size = (next_va - va) & 0xFFFFFFFF
    raw = drv.read_bytes(va, size)
    disasm = mn if not ops else f"{mn} " + ", ".join(o.text for o in ops)

    # Control zero-operand instructions
    if opc == 0x00:  # HALT
        return DecodedVaxInsn(
            va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
            stmts=[f"c->r[VAX_PC] = 0x{next_va:08x}u; c->halt_flag = 1u; return;"],
            terminates=True, falls_through=False,
        )
    if opc == 0x01:  # NOP
        return DecodedVaxInsn(
            va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
            stmts=["(void)0;"],
        )
    if opc == 0x04:  # RET
        return DecodedVaxInsn(
            va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
            stmts=[
                "vax_ret_frame(c);",
                f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);",
            ],
            terminates=True, falls_through=False,
        )
    if opc == 0x05:  # RSB
        return DecodedVaxInsn(
            va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
            stmts=[
                "c->r[VAX_PC] = vax_pop32(c);",
                f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);",
            ],
            terminates=True, falls_through=False,
        )

    # Control with address operands: JMP, JSB, CALLS
    if opc == 0x17:  # JMP dst.ab
        ea_stmts, static_tgt = _emit_ea(ops[0], "_tgt")
        if static_tgt is not None:
            stmts = [_tail_target(pfx, static_tgt, leader_set)]
            btargets: Tuple[int, ...] = (static_tgt,)
        else:
            stmts = ["{ " + " ".join(ea_stmts) + " c->r[VAX_PC] = _tgt; }", f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"]
            btargets = ()
        return DecodedVaxInsn(
            va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
            stmts=stmts, terminates=True, branch_targets=btargets, falls_through=False,
        )

    if opc == 0x16:  # JSB dst.ab
        ea_stmts, static_tgt = _emit_ea(ops[0], "_tgt")
        if static_tgt is not None:
            stmts = [f"vax_push32(c, 0x{next_va:08x}u);", _tail_target(pfx, static_tgt, leader_set)]
            btargets = (static_tgt, next_va)
        else:
            stmts = [
                "{ " + " ".join(ea_stmts) + f" vax_push32(c, 0x{next_va:08x}u); c->r[VAX_PC] = _tgt; }}",
                f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);",
            ]
            btargets = (next_va,)
        return DecodedVaxInsn(
            va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
            stmts=stmts, terminates=True, branch_targets=btargets, falls_through=False,
        )

    if opc == 0xFB:  # CALLS numarg.rl, dst.ab
        num_stmts = _emit_read_op(ops[0], "_narg", "_nea")
        ea_stmts, static_tgt = _emit_ea(ops[1], "_tgt")
        body = num_stmts + ea_stmts + [f"vax_calls_frame(c, _narg, _tgt, 0x{next_va:08x}u);"]
        if static_tgt is not None:
            entry_after_mask = (static_tgt + 2) & 0xFFFFFFFF
            stmts = ["{ " + " ".join(body) + " }", _tail_target(pfx, entry_after_mask, leader_set)]
            btargets = (entry_after_mask, next_va)
        else:
            stmts = ["{ " + " ".join(body) + " }", f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"]
            btargets = (next_va,)
        return DecodedVaxInsn(
            va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
            stmts=stmts, terminates=True, branch_targets=btargets, falls_through=False,
        )

    # PUSHL src.rl
    if opc == 0xDD:
        rd = _emit_read_op(ops[0], "_v", "_ea")
        stmts = ["{ " + " ".join(rd) + " vax_push32(c, _v); vax_set_nz(c, _v, 32); }"]
        return DecodedVaxInsn(va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm, stmts=stmts)

    # Data movement: MOVB / MOVW / MOVL / MOVZBL / MOVZWL / MCOML
    if opc in (0x90, 0xB0, 0xD0, 0x9A, 0x3C, 0xD2):
        src_op, dst_op = ops[0], ops[1]
        bits = dst_op.width * 8
        rd = _emit_read_op(src_op, "_s", "_sea")
        if opc == 0xD2:  # MCOML
            val_expr = "(uint32_t)(~_s)"
        elif opc in (0x9A, 0x3C):  # MOVZBL / MOVZWL
            val_expr = "(uint32_t)_s"
        else:
            val_expr = "_s"
        wr = _emit_write_op(dst_op, "_r", "_dea")
        body = rd + [f"{_c_type(dst_op.width)} _r = {val_expr};"] + wr + [f"vax_set_nz(c, (uint32_t)_r, {bits});"]
        stmts = ["{ " + " ".join(body) + " }"]
        if dst_op.mode == 5 and dst_op.reg == 15:
            stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            return DecodedVaxInsn(
                va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
                stmts=stmts, terminates=True, falls_through=False,
            )
        return DecodedVaxInsn(va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm, stmts=stmts)

    # Clear: CLRB / CLRW / CLRL
    if opc in (0x94, 0xB4, 0xD4):
        dst_op = ops[0]
        wr = _emit_write_op(dst_op, "0u", "_dea")
        body = wr + ["c->psl = (c->psl & ~(VAX_N | VAX_Z | VAX_V)) | VAX_Z;"]
        stmts = ["{ " + " ".join(body) + " }"]
        if dst_op.mode == 5 and dst_op.reg == 15:
            stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            return DecodedVaxInsn(
                va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
                stmts=stmts, terminates=True, falls_through=False,
            )
        return DecodedVaxInsn(va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm, stmts=stmts)

    # Test: TSTB / TSTW / TSTL
    if opc in (0x95, 0xB5, 0xD5):
        src_op = ops[0]
        rd = _emit_read_op(src_op, "_v", "_ea")
        stmts = ["{ " + " ".join(rd) + f" vax_tst(c, (uint32_t)_v, {src_op.width * 8}); }}"]
        return DecodedVaxInsn(va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm, stmts=stmts)

    # Compare: CMPB / CMPW / CMPL (src1 vs src2)
    if opc in (0x91, 0xB1, 0xD1):
        op1, op2 = ops[0], ops[1]
        r1 = _emit_read_op(op1, "_a", "_ea1")
        r2 = _emit_read_op(op2, "_b", "_ea2")
        cmp_fn = {1: "vax_cmp8", 2: "vax_cmp16", 4: "vax_cmp32"}[op1.width]
        stmts = ["{ " + " ".join(r1 + r2) + f" {cmp_fn}(c, _a, _b); }}"]
        return DecodedVaxInsn(va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm, stmts=stmts)

    # INCL / DECL (single modify longword)
    if opc in (0xD6, 0xD7):
        dst_op = ops[0]
        fn = "vax_add32" if opc == 0xD6 else "vax_sub32"
        if dst_op.mode == 5:
            stmts = [f"c->r[{dst_op.reg}] = {fn}(c, c->r[{dst_op.reg}], 1u);"]
        else:
            ea_stmts, _ = _emit_ea(dst_op, "_ea")
            stmts = ["{ " + " ".join(ea_stmts) + f" vax_write32(c, _ea, {fn}(c, vax_read32(c, _ea), 1u)); }}"]
        if dst_op.mode == 5 and dst_op.reg == 15:
            stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            return DecodedVaxInsn(
                va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
                stmts=stmts, terminates=True, falls_through=False,
            )
        return DecodedVaxInsn(va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm, stmts=stmts)

    # 3-operand ALU: ADDL3 / SUBL3 / ASHL
    if opc in (0xC1, 0xC3, 0x78):
        op1, op2, dst_op = ops[0], ops[1], ops[2]
        r1 = _emit_read_op(op1, "_a", "_ea1")
        r2 = _emit_read_op(op2, "_b", "_ea2")
        if opc == 0xC1:      # ADDL3 add1, add2, sum
            calc = "uint32_t _r = vax_add32(c, _b, _a);"
        elif opc == 0xC3:    # SUBL3 sub, min, dif -> min - sub
            calc = "uint32_t _r = vax_sub32(c, _b, _a);"
        else:                # ASHL cnt.rb, src.rl, dst.wl
            calc = "uint32_t _r = vax_ashl(c, (int8_t)_a, _b);"
        wr = _emit_write_op(dst_op, "_r", "_dea")
        stmts = ["{ " + " ".join(r1 + r2 + [calc] + wr) + " }"]
        if dst_op.mode == 5 and dst_op.reg == 15:
            stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            return DecodedVaxInsn(
                va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
                stmts=stmts, terminates=True, falls_through=False,
            )
        return DecodedVaxInsn(va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm, stmts=stmts)

    # 2-operand ALU & Logic: ADDB2/W2/L2, SUBB2/W2/L2, MULL2, BISB2/L2, BICB2/L2, XORL2
    if opc in (0x80, 0xA0, 0xC0, 0x82, 0xA2, 0xC2, 0xC4, 0x88, 0xC8, 0x8A, 0xCA, 0xCC):
        src_op, dst_op = ops[0], ops[1]
        w = dst_op.width
        ct = _c_type(w)
        bits = w * 8
        mask_str = {1: "0xFFu", 2: "0xFFFFu", 4: "0xFFFFFFFFu"}[w]
        rd_s = _emit_read_op(src_op, "_s", "_sea")

        if dst_op.mode == 5:
            rd_d = [f"{ct} _d = ({ct})(c->r[{dst_op.reg}] & {mask_str});"]
            wr_d = [_emit_write_reg(dst_op.reg, "_r", w)]
        else:
            ea_d, _ = _emit_ea(dst_op, "_dea")
            rd_d = ea_d + [f"{ct} _d = {_c_read_fn(w)}(c, _dea);"]
            wr_d = [f"{_c_write_fn(w)}(c, _dea, _r);"]

        if opc in (0x80, 0xA0, 0xC0):      # ADD*2: dst = dst + src
            fn = {1: "vax_add8", 2: "vax_add16", 4: "vax_add32"}[w]
            op_stmts = [f"{ct} _r = {fn}(c, _d, _s);"]
        elif opc in (0x82, 0xA2, 0xC2):    # SUB*2: dst = dst - src
            fn = {1: "vax_sub8", 2: "vax_sub16", 4: "vax_sub32"}[w]
            op_stmts = [f"{ct} _r = {fn}(c, _d, _s);"]
        elif opc == 0xC4:                  # MULL2: dst = dst * src
            op_stmts = ["uint32_t _r = vax_mul32(c, _d, _s);"]
        elif opc in (0x88, 0xC8):          # BIS*2: dst = dst | src
            op_stmts = [f"{ct} _r = ({ct})(_d | _s);", f"vax_set_nz(c, (uint32_t)_r, {bits});"]
        elif opc in (0x8A, 0xCA):          # BIC*2: dst = dst & ~src
            op_stmts = [f"{ct} _r = ({ct})(_d & ({ct})~_s);", f"vax_set_nz(c, (uint32_t)_r, {bits});"]
        else:                              # XORL2: dst = dst ^ src
            op_stmts = ["uint32_t _r = _d ^ _s;", "vax_set_nz(c, _r, 32);"]

        stmts = ["{ " + " ".join(rd_s + rd_d + op_stmts + wr_d) + " }"]
        if dst_op.mode == 5 and dst_op.reg == 15:
            stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            return DecodedVaxInsn(
                va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm,
                stmts=stmts, terminates=True, falls_through=False,
            )
        return DecodedVaxInsn(va=va, size=size, raw=raw, opcode=opc, mnemonic=mn, disasm=disasm, stmts=stmts)

    return unsupported(f"Unhandled DEC VAX opcode 0x{opc:02X} ({mn}) at 0x{va:08X}")


def discover_vax_blocks(
    drv: LoadedDriver,
    extra_roots: Optional[Sequence[int]] = None,
) -> Tuple[Dict[int, DecodedVaxInsn], List[int]]:
    """Fixed-point recursive-descent basic-block discovery for DEC VAX-11/780 binaries."""
    insns: Dict[int, DecodedVaxInsn] = {}
    leaders: Set[int] = set()
    queue: List[int] = []

    def add_seed(va: int) -> None:
        va &= 0xFFFFFFFF
        if _is_code_va(drv, va) and va not in leaders:
            leaders.add(va)
            queue.append(va)

    add_seed(drv.entry_va)
    for exp_va in drv.exports.values():
        add_seed(exp_va)
    if extra_roots:
        for root in extra_roots:
            add_seed(int(root))

    dummy_leaders: Set[int] = set()
    while queue:
        va = queue.pop()
        while va not in insns and _is_code_va(drv, va):
            ins = decode_vax_insn(drv, va, "_tmp", dummy_leaders)
            if ins is None:
                break
            insns[va] = ins
            for tgt in ins.branch_targets:
                add_seed(tgt)
            if ins.terminates:
                break
            va = (va + ins.size) & 0xFFFFFFFF

    sorted_leaders = sorted(v for v in leaders if v in insns)
    return insns, sorted_leaders


def lift_vax_driver(
    drv: LoadedDriver,
    prefix: str = "vax_drv",
    extra_roots: Optional[Sequence[int]] = None,
    embed_image: bool = True,
    strict: bool = True,
) -> LiftResult:
    """Lift a DEC VAX-11/780 (`arch="vax"`) binary into portable, warning-free C."""
    if drv.arch != "vax":
        raise ValueError(f"lift_vax_driver requires arch='vax', got {drv.arch!r}")

    raw_pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in drv.name.lower())
    pfx = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in raw_pfx)
    if not pfx or pfx[0].isdigit():
        pfx = "vax_" + pfx

    discovered, sorted_leaders = discover_vax_blocks(drv, extra_roots=extra_roots)
    leader_set = set(sorted_leaders)

    blocks: Dict[int, List[DecodedVaxInsn]] = {}
    total_insns = 0
    unsupported: List[str] = []

    for l_va in sorted_leaders:
        blk: List[DecodedVaxInsn] = []
        va = l_va
        while va in discovered:
            if va != l_va and va in leader_set:
                break
            ins = decode_vax_insn(drv, va, pfx, leader_set)
            if ins is None:
                break
            if ins.is_unsupported:
                if strict:
                    raise UnsupportedInstructionError(ins.unsupported_reason)
                unsupported.append(ins.unsupported_reason)
            blk.append(ins)
            total_insns += 1
            if ins.terminates:
                break
            va = (va + ins.size) & 0xFFFFFFFF
        blocks[l_va] = blk

    up = pfx.upper()
    out: List[str] = []
    out.append("#define JANUS_NEED_VAX_RUNTIME")
    out.append(RUNTIME_HEADER)
    out.append(VAX_RUNTIME_C)
    out.append("")
    out.append(f"/* JANUS-AOT Lifted DEC VAX-11/780 Driver: {drv.name} */")
    out.append(f"/* Format: {drv.fmt} | Arch: {drv.arch} | Input SHA-256: {drv.sha256} */")
    out.append(
        f"/* ImageBase: 0x{drv.image_base:08X} | EntryVA: 0x{drv.entry_va:08X} "
        f"| Blocks: {len(sorted_leaders)} | Insns: {total_insns} */"
    )
    out.append("")
    out.append(f"#define {up}_IMAGE_BASE   0x{drv.image_base:08x}u")
    out.append(f"#define {up}_IMAGE_SIZE   0x{len(drv.image):08x}u")
    out.append(f"#define {up}_ENTRY_VA     0x{drv.entry_va:08x}u")
    out.append(f"#define {up}_BLOCK_COUNT  {len(sorted_leaders)}u")
    for ename, eva in sorted(drv.exports.items()):
        san = "".join(ch if ch.isalnum() else "_" for ch in ename).upper()
        if san and not san[0].isdigit():
            out.append(f"#define {up}_EXPORT_{san} 0x{eva:08x}u")
    out.append("")

    if embed_image:
        out.append(f"static const uint8_t {pfx}_image_bytes[{max(1, len(drv.image))}] = {{")
        if drv.image:
            for i in range(0, len(drv.image), 16):
                chunk = drv.image[i : i + 16]
                out.append("    " + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
        else:
            out.append("    0x00,")
        out.append("};")
        out.append("")

    out.append(f"static void {pfx}_dispatch_pc(janus_vax_cpu_t *c);")
    out.append(f"static void {pfx}_dispatch(janus_vax_cpu_t *c, uint32_t target);")
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:08x}(janus_vax_cpu_t *c);")
    out.append("")

    for l_va in sorted_leaders:
        blk = blocks[l_va]
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:08x}(janus_vax_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            bytes_hex = " ".join(f"{b:02X}" for b in ins.raw).ljust(20)
            out.append(f"    /* 0x{ins.va:08X}: {bytes_hex} | {ins.disasm} */")
            out.append("    c->insn_count++;")
            if ins.is_unsupported:
                out.append(f"    /* UNSUPPORTED: {ins.unsupported_reason} */")
                out.append(f"    c->r[VAX_PC] = 0x{ins.va:08x}u; c->halt_flag = 1u; return;")
                terminated = True
                break
            for st in ins.stmts:
                out.append(f"    {st}")
            if ins.terminates:
                terminated = True
                break
        if not terminated and blk:
            last = blk[-1]
            fall_va = (last.va + last.size) & 0xFFFFFFFF
            out.append(f"    {_tail_target(pfx, fall_va, leader_set)}")
        out.append("}")
        out.append("")

    out.append(f"static void {pfx}_dispatch_pc(janus_vax_cpu_t *c) {{")
    out.append("    if (c->halt_flag) return;")
    out.append("    uint32_t target = c->r[VAX_PC];")
    out.append("    if (target == VAX_RET_SENTINEL) return;")
    out.append("    switch (target) {")
    for l_va in sorted_leaders:
        out.append(f"        case 0x{l_va:08x}u: JANUS_MUSTTAIL return {pfx}_bb_{l_va:08x}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    out.append("            c->fault++;")
    out.append("            c->halt_flag = 1u;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_dispatch(janus_vax_cpu_t *c, uint32_t target) {{")
    out.append("    c->r[VAX_PC] = target;")
    out.append(f"    {pfx}_dispatch_pc(c);")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_vax_cpu_t *c, uint32_t entry_va) {{")
    out.append("    vax_push32(c, VAX_RET_SENTINEL);")
    out.append(f"    {pfx}_dispatch(c, entry_va);")
    out.append("}")
    out.append("")

    res = LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="vax",
        entry_va=drv.entry_va,
        block_count=len(sorted_leaders),
        insn_count=total_insns,
        discovered_vas=sorted_leaders,
        import_names=[ie.full_name for ie in drv.imports],
        vmm_services=[],
        unsupported=unsupported,
    )
    res.fmt = drv.fmt  # type: ignore[attr-defined]
    res.blocks_lifted = len(sorted_leaders)  # type: ignore[attr-defined]
    res.insns_lifted = total_insns  # type: ignore[attr-defined]
    res.unsupported_insns = list(unsupported)  # type: ignore[attr-defined]
    res.unsupported_count = len(unsupported)  # type: ignore[attr-defined]
    res.image_base = drv.image_base  # type: ignore[attr-defined]
    res.image_size = len(drv.image)  # type: ignore[attr-defined]
    return res


# ============================================================================
# 3. Clean-Room Two-Pass DEC VAX-11/780 Assembler (VaxAsm)
# ============================================================================

_VAX_REG_MAP: Dict[str, int] = {
    "R0": 0, "R1": 1, "R2": 2, "R3": 3,
    "R4": 4, "R5": 5, "R6": 6, "R7": 7,
    "R8": 8, "R9": 9, "R10": 10, "R11": 11,
    "R12": 12, "AP": 12,
    "R13": 13, "FP": 13,
    "R14": 14, "SP": 14,
    "R15": 15, "PC": 15,
}

_VAX_MNEMONIC_TO_OPCODE: Dict[str, int] = {
    mn: opc for opc, (mn, _ops) in VAX_OPCODE_TABLE.items()
}
_VAX_BRANCH_MN_TO_OPC: Dict[str, Tuple[int, int]] = {
    mn: (opc, dw) for opc, (mn, dw, _cond) in VAX_BRANCH_OPS.items()
}
# Standard VAX aliases
_VAX_BRANCH_MN_TO_OPC["BNEQU"] = (0x12, 1)
_VAX_BRANCH_MN_TO_OPC["BEQLU"] = (0x13, 1)
_VAX_BRANCH_MN_TO_OPC["BCC"] = (0x1E, 1)
_VAX_BRANCH_MN_TO_OPC["BCS"] = (0x1F, 1)

_EXPR_TOK_RE = re.compile(
    r"\s*(?:"
    r"(?P<hex>0[xX][0-9A-Fa-f]+)"
    r"|(?P<bin>0[bB][01]+)"
    r"|(?P<dec>[0-9]+)"
    r"|(?P<ident>[A-Za-z_.][A-Za-z0-9_.]*)"
    r"|(?P<op><<|>>|[+\-*/&|^~()])"
    r")"
)


def _strip_vax_comment(line: str) -> str:
    in_dq = False
    esc = False
    for i, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_dq:
            esc = True
            continue
        if ch == '"':
            in_dq = not in_dq
        elif ch == ";" and not in_dq:
            return line[:i]
    return line


def _split_vax_csv(text: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    in_dq = False
    esc = False
    depth = 0
    for ch in text:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\" and in_dq:
            cur.append(ch)
            esc = True
            continue
        if ch == '"':
            in_dq = not in_dq
            cur.append(ch)
        elif not in_dq:
            if ch == "(":
                depth += 1
                cur.append(ch)
            elif ch == ")":
                depth -= 1
                cur.append(ch)
            elif ch == "," and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _eval_vax_expr(expr: str, symbols: Dict[str, int], pc: int, strict: bool) -> Tuple[int, bool]:
    """Evaluate an integer/symbol expression. Returns (value, fully_resolved)."""
    tokens: List[Tuple[str, str]] = []
    pos = 0
    s = expr.strip()
    while pos < len(s):
        m = _EXPR_TOK_RE.match(s, pos)
        if not m:
            raise ValueError(f"Invalid VAX expression syntax at {s[pos:]!r} in {expr!r}")
        kind = m.lastgroup or ""
        tokens.append((kind, m.group(kind)))
        pos = m.end()

    idx = 0
    resolved = True

    def peek() -> Optional[Tuple[str, str]]:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> Tuple[str, str]:
        nonlocal idx
        t = tokens[idx]
        idx += 1
        return t

    def parse_bitor() -> int:
        v = parse_bitxor()
        while peek() == ("op", "|"):
            consume()
            v = v | parse_bitxor()
        return v

    def parse_bitxor() -> int:
        v = parse_bitand()
        while peek() == ("op", "^"):
            consume()
            v = v ^ parse_bitand()
        return v

    def parse_bitand() -> int:
        v = parse_shift()
        while peek() == ("op", "&"):
            consume()
            v = v & parse_shift()
        return v

    def parse_shift() -> int:
        v = parse_add()
        while peek() in (("op", "<<"), ("op", ">>")):
            _, op = consume()
            r = parse_add()
            v = (v << r) if op == "<<" else (v >> r)
        return v

    def parse_add() -> int:
        v = parse_mul()
        while peek() in (("op", "+"), ("op", "-")):
            _, op = consume()
            r = parse_mul()
            v = (v + r) if op == "+" else (v - r)
        return v

    def parse_mul() -> int:
        v = parse_unary()
        while peek() in (("op", "*"), ("op", "/")):
            _, op = consume()
            r = parse_unary()
            v = (v * r) if op == "*" else (v // r if r != 0 else 0)
        return v

    def parse_unary() -> int:
        t = peek()
        if t == ("op", "-"):
            consume()
            return -parse_unary()
        if t == ("op", "+"):
            consume()
            return +parse_unary()
        if t == ("op", "~"):
            consume()
            return ~parse_unary()
        return parse_primary()

    def parse_primary() -> int:
        nonlocal resolved
        t = peek()
        if t is None:
            raise ValueError(f"Unexpected end of VAX expression {expr!r}")
        kind, val = consume()
        if kind == "hex":
            return int(val, 16)
        if kind == "bin":
            return int(val, 2)
        if kind == "dec":
            return int(val, 10)
        if kind == "ident":
            if val == ".":
                return pc
            if val in symbols:
                return symbols[val]
            if strict:
                raise ValueError(f"Undefined VAX symbol {val!r} in {expr!r}")
            resolved = False
            return 0
        if kind == "op" and val == "(":
            v = parse_bitor()
            if peek() != ("op", ")"):
                raise ValueError(f"Missing ')' in VAX expression {expr!r}")
            consume()
            return v
        raise ValueError(f"Unexpected token {val!r} in VAX expression {expr!r}")

    val = parse_bitor()
    if idx != len(tokens):
        raise ValueError(f"Trailing tokens in VAX expression {expr!r}")
    return val, resolved


class VaxAsm:
    """Clean-room two-pass DEC VAX-11/780 macro/assembly encoder."""

    def __init__(self, origin: int = 0) -> None:
        self.origin = origin & 0xFFFFFFFF

    @staticmethod
    def _encode_operand(
        text: str,
        access: str,
        width: int,
        symbols: Dict[str, int],
        cur_pc: int,
        pass_num: int,
    ) -> bytes:
        s = text.strip()
        up = s.upper()
        strict = pass_num == 2

        # 1. Explicit short literal: S^#expr
        if up.startswith("S^#"):
            val, _ = _eval_vax_expr(s[3:], symbols, cur_pc, strict)
            if strict and not (0 <= val <= 63):
                raise ValueError(f"Short literal {val} out of 0..63 range in {text!r}")
            return bytes([val & 0x3F])

        # 2. Explicit immediate: I^#expr
        if up.startswith("I^#"):
            val, _ = _eval_vax_expr(s[3:], symbols, cur_pc, strict)
            mask = (1 << (width * 8)) - 1
            return bytes([0x8F]) + (val & mask).to_bytes(width, "little")

        # 3. Immediate / automatic short literal: #expr (or $expr)
        if s.startswith("#") or s.startswith("$"):
            expr = s[1:]
            # Only emit 1-byte short literal for pure literal integers in 0..63 (never symbols, so pass sizes match)
            pure_const = re.fullmatch(r"\s*(?:0[xX][0-9A-Fa-f]+|0[bB][01]+|[0-9]+)\s*", expr) is not None
            if pure_const:
                val, _ = _eval_vax_expr(expr, symbols, cur_pc, True)
                if 0 <= val <= 63:
                    return bytes([val & 0x3F])
            val, _ = _eval_vax_expr(expr, symbols, cur_pc, strict)
            mask = (1 << (width * 8)) - 1
            return bytes([0x8F]) + (val & mask).to_bytes(width, "little")

        # 4. Absolute address: @#expr
        if s.startswith("@#"):
            val, _ = _eval_vax_expr(s[2:], symbols, cur_pc, strict)
            return bytes([0x9F]) + struct.pack("<I", val & 0xFFFFFFFF)

        # 5. Register: Rn / AP / FP / SP / PC
        if up in _VAX_REG_MAP:
            return bytes([0x50 | _VAX_REG_MAP[up]])

        # 6. Autoincrement deferred: @(Rn)+
        m = re.fullmatch(r"@\(\s*([A-Za-z0-9]+)\s*\)\+", s)
        if m and m.group(1).upper() in _VAX_REG_MAP:
            reg = _VAX_REG_MAP[m.group(1).upper()]
            if reg == 15:
                raise ValueError(f"Cannot use @(PC)+ directly; use @#addr ({text!r})")
            return bytes([0x90 | reg])

        # 7. Autoincrement: (Rn)+
        m = re.fullmatch(r"\(\s*([A-Za-z0-9]+)\s*\)\+", s)
        if m and m.group(1).upper() in _VAX_REG_MAP:
            reg = _VAX_REG_MAP[m.group(1).upper()]
            if reg == 15:
                raise ValueError(f"Cannot use (PC)+ directly; use #imm ({text!r})")
            return bytes([0x80 | reg])

        # 8. Autodecrement: -(Rn)
        m = re.fullmatch(r"-\(\s*([A-Za-z0-9]+)\s*\)", s)
        if m and m.group(1).upper() in _VAX_REG_MAP:
            reg = _VAX_REG_MAP[m.group(1).upper()]
            return bytes([0x70 | reg])

        # 9. Register deferred: (Rn)
        m = re.fullmatch(r"\(\s*([A-Za-z0-9]+)\s*\)", s)
        if m and m.group(1).upper() in _VAX_REG_MAP:
            reg = _VAX_REG_MAP[m.group(1).upper()]
            return bytes([0x60 | reg])

        # 10. Explicit displacement with register: B^disp(Rn), W^disp(Rn), L^disp(Rn)
        m = re.fullmatch(r"([BbWwLl])\^(.+)\(\s*([A-Za-z0-9]+)\s*\)", s)
        if m and m.group(3).upper() in _VAX_REG_MAP:
            sz_ch = m.group(1).upper()
            reg = _VAX_REG_MAP[m.group(3).upper()]
            val, _ = _eval_vax_expr(m.group(2), symbols, cur_pc, strict)
            if sz_ch == "B":
                if strict and not (-128 <= val <= 127):
                    raise ValueError(f"Byte displacement {val} out of range in {text!r}")
                return bytes([0xA0 | reg, val & 0xFF])
            if sz_ch == "W":
                if strict and not (-32768 <= val <= 32767):
                    raise ValueError(f"Word displacement {val} out of range in {text!r}")
                return bytes([0xC0 | reg]) + struct.pack("<h", val if strict else 0)
            return bytes([0xE0 | reg]) + struct.pack("<i", _sext32(val) if strict else 0)

        # 11. Explicit PC-relative: B^target, W^target, L^target
        m = re.fullmatch(r"([BbWwLl])\^(.+)", s)
        if m:
            sz_ch = m.group(1).upper()
            val, _ = _eval_vax_expr(m.group(2), symbols, cur_pc, strict)
            if sz_ch == "B":
                pc_after = (cur_pc + 2) & 0xFFFFFFFF
                rel = _sext32(val - pc_after) if strict else 0
                if strict and not (-128 <= rel <= 127):
                    raise ValueError(f"PC-relative byte disp {rel} out of range in {text!r}")
                return bytes([0xAF, rel & 0xFF])
            if sz_ch == "W":
                pc_after = (cur_pc + 3) & 0xFFFFFFFF
                rel = _sext32(val - pc_after) if strict else 0
                if strict and not (-32768 <= rel <= 32767):
                    raise ValueError(f"PC-relative word disp {rel} out of range in {text!r}")
                return bytes([0xCF]) + struct.pack("<h", rel)
            pc_after = (cur_pc + 5) & 0xFFFFFFFF
            rel = _sext32(val - pc_after) if strict else 0
            return bytes([0xEF]) + struct.pack("<i", rel)

        # 12. Unprefixed displacement with register: disp(Rn)
        m = re.fullmatch(r"(.+)\(\s*([A-Za-z0-9]+)\s*\)", s)
        if m and m.group(2).upper() in _VAX_REG_MAP:
            reg = _VAX_REG_MAP[m.group(2).upper()]
            expr = m.group(1).strip()
            pure_const = re.fullmatch(r"[+\-]?(?:0[xX][0-9A-Fa-f]+|[0-9]+)", expr) is not None
            if pure_const:
                val, _ = _eval_vax_expr(expr, symbols, cur_pc, True)
                if -128 <= val <= 127:
                    return bytes([0xA0 | reg, val & 0xFF])
                if -32768 <= val <= 32767:
                    return bytes([0xC0 | reg]) + struct.pack("<h", val)
                return bytes([0xE0 | reg]) + struct.pack("<i", _sext32(val))
            val, _ = _eval_vax_expr(expr, symbols, cur_pc, strict)
            return bytes([0xE0 | reg]) + struct.pack("<i", _sext32(val) if strict else 0)

        # 13. Bare symbol/expression -> PC-relative long (0xEF + rel32)
        val, _ = _eval_vax_expr(s, symbols, cur_pc, strict)
        pc_after = (cur_pc + 5) & 0xFFFFFFFF
        rel = _sext32(val - pc_after) if strict else 0
        return bytes([0xEF]) + struct.pack("<i", rel)

    def assemble(self, source: str, origin: Optional[int] = None) -> Tuple[bytes, Dict[str, int]]:
        """Two-pass assemble DEC VAX-11/780 assembly source into `(code_bytes, symbols)`."""
        base_org = self.origin if origin is None else (origin & 0xFFFFFFFF)
        lines = source.splitlines()
        symbols: Dict[str, int] = {}
        out = bytearray()

        for pass_num in (1, 2):
            out = bytearray()
            pc = base_org

            for lineno, raw_line in enumerate(lines, start=1):
                line = _strip_vax_comment(raw_line).strip()
                if not line:
                    continue

                # Handle leading labels (one or more `lbl:`)
                while True:
                    mlbl = re.match(r"^([A-Za-z_.][A-Za-z0-9_.]*):(?:\s*(.*))?$", line)
                    if not mlbl:
                        break
                    lbl = mlbl.group(1)
                    if pass_num == 1:
                        symbols[lbl] = pc
                    line = (mlbl.group(2) or "").strip()
                    if not line:
                        break
                if not line:
                    continue

                # Constant assignment `NAME = expr`
                meq = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", line)
                if meq:
                    val, resolved = _eval_vax_expr(meq.group(2), symbols, pc, pass_num == 2)
                    if resolved or pass_num == 2:
                        symbols[meq.group(1)] = val
                    continue

                parts = line.split(None, 1)
                op_tok = parts[0]
                rest = parts[1].strip() if len(parts) > 1 else ""
                op_up = op_tok.upper()

                # Directives
                if op_up == ".ORG":
                    val, _ = _eval_vax_expr(rest, symbols, pc, True)
                    target_pc = val & 0xFFFFFFFF
                    if target_pc < base_org:
                        raise ValueError(f"Line {lineno}: .org 0x{target_pc:X} < base 0x{base_org:X}")
                    pad = target_pc - pc
                    if pad > 0:
                        out.extend(b"\x00" * pad)
                    pc = target_pc
                    continue

                if op_up == ".BYTE":
                    for item in _split_vax_csv(rest):
                        v, _ = _eval_vax_expr(item, symbols, pc, pass_num == 2)
                        out.append(v & 0xFF)
                        pc = (pc + 1) & 0xFFFFFFFF
                    continue

                if op_up == ".WORD":
                    for item in _split_vax_csv(rest):
                        v, _ = _eval_vax_expr(item, symbols, pc, pass_num == 2)
                        out.extend(struct.pack("<H", v & 0xFFFF))
                        pc = (pc + 2) & 0xFFFFFFFF
                    continue

                if op_up == ".LONG":
                    for item in _split_vax_csv(rest):
                        v, _ = _eval_vax_expr(item, symbols, pc, pass_num == 2)
                        out.extend(struct.pack("<I", v & 0xFFFFFFFF))
                        pc = (pc + 4) & 0xFFFFFFFF
                    continue

                if op_up in (".ASCII", ".ASCIZ"):
                    mstr = re.fullmatch(r'"((?:\\.|[^"\\])*)"', rest)
                    if not mstr:
                        raise ValueError(f"Line {lineno}: invalid string literal {rest!r}")
                    data = bytes(mstr.group(1), "utf-8").decode("unicode_escape").encode("latin-1")
                    if op_up == ".ASCIZ":
                        data += b"\x00"
                    out.extend(data)
                    pc = (pc + len(data)) & 0xFFFFFFFF
                    continue

                if op_up in (".SPACE", ".ZERO"):
                    cnt, _ = _eval_vax_expr(rest, symbols, pc, True)
                    out.extend(b"\x00" * cnt)
                    pc = (pc + cnt) & 0xFFFFFFFF
                    continue

                if op_up == ".ALIGN":
                    al, _ = _eval_vax_expr(rest, symbols, pc, True)
                    if al > 1:
                        rem = pc % al
                        if rem:
                            pad = al - rem
                            out.extend(b"\x00" * pad)
                            pc = (pc + pad) & 0xFFFFFFFF
                    continue

                # Branch instructions
                if op_up in _VAX_BRANCH_MN_TO_OPC:
                    opc, dw = _VAX_BRANCH_MN_TO_OPC[op_up]
                    next_pc = (pc + 1 + dw) & 0xFFFFFFFF
                    out.append(opc)
                    if pass_num == 1:
                        out.extend(b"\x00" * dw)
                    else:
                        tgt, _ = _eval_vax_expr(rest, symbols, pc, True)
                        rel = _sext32(tgt - next_pc)
                        if dw == 1:
                            if not (-128 <= rel <= 127):
                                raise ValueError(
                                    f"Line {lineno}: {op_up} target 0x{tgt:X} out of byte branch range (rel={rel})"
                                )
                            out.append(rel & 0xFF)
                        else:
                            if not (-32768 <= rel <= 32767):
                                raise ValueError(
                                    f"Line {lineno}: {op_up} target 0x{tgt:X} out of word branch range (rel={rel})"
                                )
                            out.extend(struct.pack("<h", rel))
                    pc = next_pc
                    continue

                # General VAX instructions
                if op_up not in _VAX_MNEMONIC_TO_OPCODE:
                    raise ValueError(f"Line {lineno}: unknown VAX mnemonic {op_tok!r}")
                opc = _VAX_MNEMONIC_TO_OPCODE[op_up]
                _, spec_list = VAX_OPCODE_TABLE[opc]
                arg_strs = _split_vax_csv(rest) if rest else []
                if len(arg_strs) != len(spec_list):
                    raise ValueError(
                        f"Line {lineno}: {op_up} expects {len(spec_list)} operand(s), got {len(arg_strs)}: {rest!r}"
                    )
                out.append(opc)
                cur_pc = (pc + 1) & 0xFFFFFFFF
                for arg_s, (acc, w) in zip(arg_strs, spec_list):
                    enc = self._encode_operand(arg_s, acc, w, symbols, cur_pc, pass_num)
                    out.extend(enc)
                    cur_pc = (cur_pc + len(enc)) & 0xFFFFFFFF
                pc = cur_pc

        return bytes(out), symbols


def assemble_vax(source: str, origin: int = 0) -> Tuple[bytes, Dict[str, int]]:
    """Convenience wrapper around `VaxAsm(origin).assemble(source)`."""
    return VaxAsm(origin=origin).assemble(source)


# ============================================================================
# 4. Independent Pure-Python DEC VAX-11/780 Reference CPU (VaxRefCPU)
# ============================================================================

@dataclass
class VaxRefTrace:
    r: List[int]
    psl: int
    insn_count: int
    halt_flag: int
    fault: int
    ram: bytearray


class VaxRefCPU:
    """Independent pure-Python DEC VAX-11/780 reference CPU interpreter."""

    def __init__(
        self,
        ram_size: int = VAX_RAM_SIZE,
        *,
        mmio_read: Optional[Callable[[int, int], Optional[int]]] = None,
        mmio_write: Optional[Callable[[int, int, int], Optional[bool]]] = None,
    ) -> None:
        self.ram = bytearray(ram_size)
        self.r: List[int] = [0] * 16
        self.psl: int = 0
        self.insn_count: int = 0
        self.halt_flag: int = 0
        self.fault: int = 0
        self.mmio_read = mmio_read
        self.mmio_write = mmio_write

    def load_image(self, data: bytes, base_addr: int = 0) -> None:
        end = base_addr + len(data)
        if end > len(self.ram):
            raise ValueError(f"Image [{base_addr:#x}..{end:#x}) exceeds VAX RAM {len(self.ram):#x}")
        self.ram[base_addr:end] = data

    def read_u8(self, addr: int) -> int:
        addr &= 0xFFFFFFFF
        if self.mmio_read is not None:
            v = self.mmio_read(addr, 1)
            if v is not None:
                return v & 0xFF
        if addr < len(self.ram):
            return self.ram[addr]
        self.fault += 1
        return 0

    def read_u16(self, addr: int) -> int:
        addr &= 0xFFFFFFFF
        if self.mmio_read is not None:
            v = self.mmio_read(addr, 2)
            if v is not None:
                return v & 0xFFFF
        if addr + 2 <= len(self.ram):
            return struct.unpack_from("<H", self.ram, addr)[0]
        self.fault += 1
        return 0

    def read_u32(self, addr: int) -> int:
        addr &= 0xFFFFFFFF
        if self.mmio_read is not None:
            v = self.mmio_read(addr, 4)
            if v is not None:
                return v & 0xFFFFFFFF
        if addr + 4 <= len(self.ram):
            return struct.unpack_from("<I", self.ram, addr)[0]
        self.fault += 1
        return 0

    def write_u8(self, addr: int, val: int) -> None:
        addr &= 0xFFFFFFFF
        val &= 0xFF
        if self.mmio_write is not None:
            handled = self.mmio_write(addr, val, 1)
            if handled:
                return
        if addr < len(self.ram):
            self.ram[addr] = val
            return
        self.fault += 1

    def write_u16(self, addr: int, val: int) -> None:
        addr &= 0xFFFFFFFF
        val &= 0xFFFF
        if self.mmio_write is not None:
            handled = self.mmio_write(addr, val, 2)
            if handled:
                return
        if addr + 2 <= len(self.ram):
            struct.pack_into("<H", self.ram, addr, val)
            return
        self.fault += 1

    def write_u32(self, addr: int, val: int) -> None:
        addr &= 0xFFFFFFFF
        val &= 0xFFFFFFFF
        if self.mmio_write is not None:
            handled = self.mmio_write(addr, val, 4)
            if handled:
                return
        if addr + 4 <= len(self.ram):
            struct.pack_into("<I", self.ram, addr, val)
            return
        self.fault += 1

    def _read_w(self, addr: int, width: int) -> int:
        if width == 1:
            return self.read_u8(addr)
        if width == 2:
            return self.read_u16(addr)
        return self.read_u32(addr)

    def _write_w(self, addr: int, val: int, width: int) -> None:
        if width == 1:
            self.write_u8(addr, val)
        elif width == 2:
            self.write_u16(addr, val)
        else:
            self.write_u32(addr, val)

    def _push32(self, val: int) -> None:
        self.r[14] = (self.r[14] - 4) & 0xFFFFFFFF
        self.write_u32(self.r[14], val)

    def _pop32(self) -> int:
        v = self.read_u32(self.r[14])
        self.r[14] = (self.r[14] + 4) & 0xFFFFFFFF
        return v

    def _fetch_u8(self) -> int:
        v = self.read_u8(self.r[15])
        self.r[15] = (self.r[15] + 1) & 0xFFFFFFFF
        return v

    def _fetch_u16(self) -> int:
        v = self.read_u16(self.r[15])
        self.r[15] = (self.r[15] + 2) & 0xFFFFFFFF
        return v

    def _fetch_u32(self) -> int:
        v = self.read_u32(self.r[15])
        self.r[15] = (self.r[15] + 4) & 0xFFFFFFFF
        return v

    def _set_nz(self, val: int, width: int) -> None:
        mask = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF}[width]
        sign = {1: 0x80, 2: 0x8000, 4: 0x80000000}[width]
        v = val & mask
        fl = (VAX_N if (v & sign) else 0) | (VAX_Z if v == 0 else 0)
        self.psl = (self.psl & ~(VAX_N | VAX_Z | VAX_V)) | fl

    def _set_flags(self, n: bool, z: bool, v: bool, c: bool) -> None:
        fl = (VAX_N if n else 0) | (VAX_Z if z else 0) | (VAX_V if v else 0) | (VAX_C if c else 0)
        self.psl = (self.psl & ~VAX_CC_MASK) | fl

    def _eval_operand(self, access: str, width: int) -> Tuple[str, int]:
        """Decode and evaluate operand. Returns (kind, loc_or_val):
        kind in ('imm', 'reg', 'mem').
        """
        spec = self._fetch_u8()
        mode = (spec >> 4) & 0xF
        reg = spec & 0xF

        if mode <= 3:  # Short literal
            if access != "r":
                self.fault += 1
                self.halt_flag = 1
                return ("imm", 0)
            return ("imm", spec & 0x3F)

        if mode == 5:  # Register
            return ("reg", reg)

        if mode == 6:  # (Rn)
            return ("mem", self.r[reg])

        if mode == 7:  # -(Rn)
            self.r[reg] = (self.r[reg] - width) & 0xFFFFFFFF
            return ("mem", self.r[reg])

        if mode == 8:
            if reg == 15:  # #imm (size-dependent)
                if width == 1:
                    return ("imm", self._fetch_u8())
                if width == 2:
                    return ("imm", self._fetch_u16())
                return ("imm", self._fetch_u32())
            ea = self.r[reg]
            self.r[reg] = (self.r[reg] + width) & 0xFFFFFFFF
            return ("mem", ea)

        if mode == 9:
            if reg == 15:  # @#abs
                return ("mem", self._fetch_u32())
            ea = self.read_u32(self.r[reg])
            self.r[reg] = (self.r[reg] + 4) & 0xFFFFFFFF
            return ("mem", ea)

        if mode == 10:  # B^disp(Rn)
            disp = _sext8(self._fetch_u8())
            return ("mem", (self.r[reg] + disp) & 0xFFFFFFFF)

        if mode == 12:  # W^disp(Rn)
            disp = _sext16(self._fetch_u16())
            return ("mem", (self.r[reg] + disp) & 0xFFFFFFFF)

        if mode == 14:  # L^disp(Rn)
            disp = _sext32(self._fetch_u32())
            return ("mem", (self.r[reg] + disp) & 0xFFFFFFFF)

        self.fault += 1
        self.halt_flag = 1
        return ("imm", 0)

    def _read_loc(self, loc: Tuple[str, int], width: int) -> int:
        kind, val = loc
        mask = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF}[width]
        if kind == "imm":
            return val & mask
        if kind == "reg":
            return self.r[val] & mask
        return self._read_w(val, width) & mask

    def _write_loc(self, loc: Tuple[str, int], val: int, width: int) -> None:
        kind, target = loc
        if kind == "reg":
            if width == 1:
                self.r[target] = (self.r[target] & 0xFFFFFF00) | (val & 0xFF)
            elif width == 2:
                self.r[target] = (self.r[target] & 0xFFFF0000) | (val & 0xFFFF)
            else:
                self.r[target] = val & 0xFFFFFFFF
        elif kind == "mem":
            self._write_w(target, val, width)
        else:
            self.fault += 1
            self.halt_flag = 1

    def _add(self, a: int, b: int, width: int) -> int:
        mask = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF}[width]
        sign = {1: 0x80, 2: 0x8000, 4: 0x80000000}[width]
        s = (a & mask) + (b & mask)
        res = s & mask
        ovf = ((~(a ^ b) & (a ^ res)) & sign) != 0
        self._set_flags((res & sign) != 0, res == 0, ovf, s > mask)
        return res

    def _sub(self, minuend: int, subtrahend: int, width: int) -> int:
        mask = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF}[width]
        sign = {1: 0x80, 2: 0x8000, 4: 0x80000000}[width]
        a = minuend & mask
        b = subtrahend & mask
        res = (a - b) & mask
        ovf = (((a ^ b) & (a ^ res)) & sign) != 0
        self._set_flags((res & sign) != 0, res == 0, ovf, a < b)
        return res

    def _cmp(self, src1: int, src2: int, width: int) -> None:
        mask = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF}[width]
        a = src1 & mask
        b = src2 & mask
        sext = {1: _sext8, 2: _sext16, 4: _sext32}[width]
        self._set_flags(sext(a) < sext(b), a == b, False, a < b)

    def run(self, entry_va: int, *, sp: int = VAX_HW_SP_INIT, max_steps: int = 500_000) -> VaxRefTrace:
        """Execute starting at `entry_va` (with `VAX_RET_SENTINEL` pushed on SP)."""
        self.r[14] = sp & 0xFFFFFFFF
        self._push32(VAX_RET_SENTINEL)
        self.r[15] = entry_va & 0xFFFFFFFF
        self.insn_count = 0
        self.halt_flag = 0

        for _ in range(max_steps):
            if self.halt_flag or self.r[15] == VAX_RET_SENTINEL:
                break
            opc = self._fetch_u8()
            self.insn_count += 1

            # Zero-operand control
            if opc == 0x00:  # HALT
                self.halt_flag = 1
                break
            if opc == 0x01:  # NOP
                continue
            if opc == 0x05:  # RSB
                self.r[15] = self._pop32()
                continue
            if opc == 0x04:  # RET
                sp_cur = (self.r[13] + 4) & 0xFFFFFFFF
                hdr = self.read_u32(sp_cur); sp_cur = (sp_cur + 4) & 0xFFFFFFFF
                self.r[12] = self.read_u32(sp_cur); sp_cur = (sp_cur + 4) & 0xFFFFFFFF
                self.r[13] = self.read_u32(sp_cur); sp_cur = (sp_cur + 4) & 0xFFFFFFFF
                ret_pc = self.read_u32(sp_cur); sp_cur = (sp_cur + 4) & 0xFFFFFFFF
                mask = (hdr >> 16) & 0x0FFF
                for i in range(12):
                    if (mask >> i) & 1:
                        self.r[i] = self.read_u32(sp_cur)
                        sp_cur = (sp_cur + 4) & 0xFFFFFFFF
                sp_cur = (sp_cur + ((hdr >> 30) & 3)) & 0xFFFFFFFF
                if (hdr >> 29) & 1:
                    nargs = self.read_u32(sp_cur) & 0xFF
                    sp_cur = (sp_cur + 4 + 4 * nargs) & 0xFFFFFFFF
                self.r[14] = sp_cur
                self.psl = (self.psl & ~0xFFFF) | (hdr & 0xFFFF)
                self.r[15] = ret_pc
                continue

            # Branches
            if opc in VAX_BRANCH_OPS:
                _, dw, _ = VAX_BRANCH_OPS[opc]
                disp = _sext8(self._fetch_u8()) if dw == 1 else _sext16(self._fetch_u16())
                target = (self.r[15] + disp) & 0xFFFFFFFF
                if opc in (0x10, 0x30):  # BSBB / BSBW
                    self._push32(self.r[15])
                    self.r[15] = target
                    continue
                if opc in (0x11, 0x31):  # BRB / BRW
                    self.r[15] = target
                    continue
                n = (self.psl & VAX_N) != 0
                z = (self.psl & VAX_Z) != 0
                v = (self.psl & VAX_V) != 0
                c = (self.psl & VAX_C) != 0
                cond_map = {
                    0x12: not z,
                    0x13: z,
                    0x14: not (n or z),
                    0x15: (n or z),
                    0x18: not n,
                    0x19: n,
                    0x1A: not (c or z),
                    0x1B: (c or z),
                    0x1C: not v,
                    0x1D: v,
                    0x1E: not c,
                    0x1F: c,
                }
                if cond_map[opc]:
                    self.r[15] = target
                continue

            # JMP / JSB / CALLS
            if opc == 0x17:  # JMP
                loc = self._eval_operand("a", 1)
                self.r[15] = loc[1] & 0xFFFFFFFF
                continue
            if opc == 0x16:  # JSB
                loc = self._eval_operand("a", 1)
                self._push32(self.r[15])
                self.r[15] = loc[1] & 0xFFFFFFFF
                continue
            if opc == 0xFB:  # CALLS
                nloc = self._eval_operand("r", 4)
                numarg = self._read_loc(nloc, 4)
                dloc = self._eval_operand("a", 1)
                dst_addr = dloc[1] & 0xFFFFFFFF
                ret_pc = self.r[15]
                mask = self.read_u16(dst_addr)
                self._push32(numarg)
                tmp_ap = self.r[14]
                spa = self.r[14] & 3
                self.r[14] &= ~3
                for i in range(11, -1, -1):
                    if (mask >> i) & 1:
                        self._push32(self.r[i])
                self._push32(ret_pc)
                self._push32(self.r[13])
                self._push32(self.r[12])
                hdr = (spa << 30) | (1 << 29) | ((mask & 0x0FFF) << 16) | (self.psl & 0xFFF0)
                self._push32(hdr)
                self._push32(0)
                self.r[13] = self.r[14]
                self.r[12] = tmp_ap
                self.psl &= ~VAX_CC_MASK
                self.r[15] = (dst_addr + 2) & 0xFFFFFFFF
                continue

            # PUSHL
            if opc == 0xDD:
                sloc = self._eval_operand("r", 4)
                val = self._read_loc(sloc, 4)
                self._push32(val)
                self._set_nz(val, 4)
                continue

            # MOVB / MOVW / MOVL / MOVZBL / MOVZWL / MCOML
            if opc in (0x90, 0xB0, 0xD0, 0x9A, 0x3C, 0xD2):
                _, ((_, sw), (_, dw)) = VAX_OPCODE_TABLE[opc]
                sloc = self._eval_operand("r", sw)
                sval = self._read_loc(sloc, sw)
                dloc = self._eval_operand("w", dw)
                rval = (~sval & 0xFFFFFFFF) if opc == 0xD2 else sval
                self._write_loc(dloc, rval, dw)
                self._set_nz(rval, dw)
                continue

            # CLRB / CLRW / CLRL
            if opc in (0x94, 0xB4, 0xD4):
                w = {0x94: 1, 0xB4: 2, 0xD4: 4}[opc]
                dloc = self._eval_operand("w", w)
                self._write_loc(dloc, 0, w)
                self.psl = (self.psl & ~(VAX_N | VAX_Z | VAX_V)) | VAX_Z
                continue

            # TSTB / TSTW / TSTL
            if opc in (0x95, 0xB5, 0xD5):
                w = {0x95: 1, 0xB5: 2, 0xD5: 4}[opc]
                sign = {1: 0x80, 2: 0x8000, 4: 0x80000000}[w]
                sloc = self._eval_operand("r", w)
                val = self._read_loc(sloc, w)
                self._set_flags((val & sign) != 0, val == 0, False, False)
                continue

            # CMPB / CMPW / CMPL
            if opc in (0x91, 0xB1, 0xD1):
                w = {0x91: 1, 0xB1: 2, 0xD1: 4}[opc]
                loc1 = self._eval_operand("r", w)
                v1 = self._read_loc(loc1, w)
                loc2 = self._eval_operand("r", w)
                v2 = self._read_loc(loc2, w)
                self._cmp(v1, v2, w)
                continue

            # INCL / DECL
            if opc in (0xD6, 0xD7):
                dloc = self._eval_operand("m", 4)
                dv = self._read_loc(dloc, 4)
                rv = self._add(dv, 1, 4) if opc == 0xD6 else self._sub(dv, 1, 4)
                self._write_loc(dloc, rv, 4)
                continue

            # ADDL3 / SUBL3 / ASHL
            if opc in (0xC1, 0xC3, 0x78):
                w1 = 1 if opc == 0x78 else 4
                loc1 = self._eval_operand("r", w1)
                v1 = self._read_loc(loc1, w1)
                loc2 = self._eval_operand("r", 4)
                v2 = self._read_loc(loc2, 4)
                dloc = self._eval_operand("w", 4)
                if opc == 0xC1:
                    rv = self._add(v2, v1, 4)
                elif opc == 0xC3:
                    rv = self._sub(v2, v1, 4)
                else:
                    cnt = _sext8(v1)
                    ovf = False
                    if cnt > 0:
                        if cnt >= 32:
                            rv = 0
                            ovf = v2 != 0
                        else:
                            rv = (v2 << cnt) & 0xFFFFFFFF
                            ovf = (_sext32(v2) << cnt) != _sext32(rv)
                    elif cnt < 0:
                        k = -cnt
                        if k >= 32:
                            rv = 0xFFFFFFFF if (v2 & 0x80000000) else 0
                        else:
                            rv = (_sext32(v2) >> k) & 0xFFFFFFFF
                    else:
                        rv = v2
                    self._set_flags((rv & 0x80000000) != 0, rv == 0, ovf, False)
                self._write_loc(dloc, rv, 4)
                continue

            # 2-operand ALU / Logic
            if opc in (0x80, 0xA0, 0xC0, 0x82, 0xA2, 0xC2, 0xC4, 0x88, 0xC8, 0x8A, 0xCA, 0xCC):
                _, ((_, w), _) = VAX_OPCODE_TABLE[opc]
                mask = {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF}[w]
                sloc = self._eval_operand("r", w)
                sv = self._read_loc(sloc, w)
                dloc = self._eval_operand("m", w)
                dv = self._read_loc(dloc, w)
                if opc in (0x80, 0xA0, 0xC0):
                    rv = self._add(dv, sv, w)
                elif opc in (0x82, 0xA2, 0xC2):
                    rv = self._sub(dv, sv, w)
                elif opc == 0xC4:
                    prod = _sext32(dv) * _sext32(sv)
                    rv = prod & 0xFFFFFFFF
                    self._set_flags((rv & 0x80000000) != 0, rv == 0, prod != _sext32(rv), False)
                elif opc in (0x88, 0xC8):
                    rv = (dv | sv) & mask
                    self._set_nz(rv, w)
                elif opc in (0x8A, 0xCA):
                    rv = dv & (~sv & mask)
                    self._set_nz(rv, w)
                else:  # XORL2
                    rv = (dv ^ sv) & 0xFFFFFFFF
                    self._set_nz(rv, 4)
                self._write_loc(dloc, rv, w)
                continue

            # Unknown opcode: fail closed
            self.fault += 1
            self.halt_flag = 1
            break

        return VaxRefTrace(
            r=list(self.r),
            psl=self.psl,
            insn_count=self.insn_count,
            halt_flag=self.halt_flag,
            fault=self.fault,
            ram=self.ram,
        )


# ============================================================================
# 5. Authentic Binary Formats: 4.3BSD VAX a.out & OpenVMS VAX .EXE
# ============================================================================

def package_vax_bsd43_aout(
    text: bytes,
    data: bytes = b"",
    *,
    bss: int = 0,
    entry: int = 0,
    magic: int = VAX_AOUT_OMAGIC,
) -> bytes:
    """Package text/data into an authentic 4.3BSD VAX 32-byte `exec` `a.out` binary."""
    hdr = struct.pack(
        "<8I",
        magic & 0xFFFFFFFF,
        len(text),
        len(data),
        bss & 0xFFFFFFFF,
        0,
        entry & 0xFFFFFFFF,
        0,
        0,
    )
    return hdr + text + data


def parse_vax_bsd43_aout(raw: bytes, name: str = "vax_bsd43.out") -> LoadedDriver:
    """Parse an authentic 4.3BSD VAX `a.out` (`0407`/`0410`/`0413`) binary into `LoadedDriver`."""
    if len(raw) < 32:
        raise ValueError(f"4.3BSD VAX a.out {name!r} too short ({len(raw)} B < 32 B header)")
    a_magic, a_text, a_data, a_bss, _a_syms, a_entry, _a_tr, _a_dr = struct.unpack_from("<8I", raw, 0)
    if a_magic not in (VAX_AOUT_OMAGIC, VAX_AOUT_NMAGIC, VAX_AOUT_ZMAGIC):
        raise ValueError(
            f"Invalid 4.3BSD VAX a.out magic 0x{a_magic:08X} in {name!r} "
            f"(expected 0x0107/0x0108/0x010B)"
        )
    if a_text == 0:
        raise ValueError(f"4.3BSD VAX a.out {name!r} has empty .text segment")
    body_end = 32 + a_text + a_data
    if body_end > len(raw):
        raise ValueError(
            f"4.3BSD VAX a.out {name!r} truncated: need {body_end} B, have {len(raw)} B"
        )
    if not (0 <= a_entry < a_text):
        raise ValueError(f"4.3BSD VAX a.out {name!r} entry 0x{a_entry:08X} outside .text [0, 0x{a_text:X})")

    text_bytes = raw[32 : 32 + a_text]
    data_bytes = raw[32 + a_text : 32 + a_text + a_data]
    image = bytearray(text_bytes + data_bytes)
    if a_bss > 0:
        image.extend(b"\x00" * a_bss)

    sections = [
        SectionInfo(
            name=".text",
            vaddr=0,
            vsize=a_text,
            raw_size=a_text,
            characteristics=IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
        )
    ]
    if a_data + a_bss > 0:
        sections.append(
            SectionInfo(
                name=".data",
                vaddr=a_text,
                vsize=a_data + a_bss,
                raw_size=a_data,
                characteristics=IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            )
        )

    return LoadedDriver(
        name=name,
        source_path=f"<memory:{name}>",
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="VAX_AOUT",
        arch="vax",
        image_base=0,
        entry_va=a_entry,
        image=image,
        sections=sections,
        exports={"_start": a_entry},
    )


def package_openvms_vax_exe(
    text: bytes,
    data: bytes = b"",
    *,
    base_va: int = VMS_VAX_DEFAULT_BASE,
    entry_va: Optional[int] = None,
    image_id: bytes = VMS_VAX_IMAGE_ID,
) -> bytes:
    """Package text/data into an authentic OpenVMS VAX `.EXE` with 512-byte IHD/EIH header."""
    if entry_va is None:
        entry_va = base_va
    hdr = bytearray(512)

    # Fixed IHD header (0x00..0x2F)
    ihd_activoff = 0x0030
    ihd_symdbgoff = 0x0048
    ihd_imgidoff = 0x0050
    ihd_size = 0x0080  # Offset to ISD descriptors inside the 512-byte header block

    struct.pack_into(
        "<HHHHHHHBB",
        hdr,
        0x00,
        ihd_size,              # IHD$W_SIZE
        ihd_activoff,          # IHD$W_ACTIVOFF
        ihd_symdbgoff,         # IHD$W_SYMDBGOFF
        ihd_imgidoff,          # IHD$W_IMGIDOFF
        0,                     # IHD$W_PATCHOFF
        VMS_IHD_MAJORID,       # IHD$W_MAJORID = 0x3032 ("02")
        VMS_IHD_MINORID,       # IHD$W_MINORID = 0x3035 ("05")
        1,                     # IHD$B_HDRBLKCNT = 1 (512-byte header)
        VMS_IHD_IMGTYPE_EXE,   # IHD$B_IMGTYPE = 1 (executable)
    )

    # Image Header Activation / Transfer Address Vector (IHA) at 0x30
    struct.pack_into("<4I", hdr, ihd_activoff, entry_va & 0xFFFFFFFF, 0, 0, 0)

    # Image Identification (IHI) at 0x50: counted ASCII string
    id_trim = image_id[:39]
    hdr[ihd_imgidoff] = len(id_trim)
    hdr[ihd_imgidoff + 1 : ihd_imgidoff + 1 + len(id_trim)] = id_trim

    # Image Section Descriptors (ISD) starting at ihd_size (0x80)
    # Descriptor layout (20 bytes each):
    #   uint16 isd_size (20), uint16 flags (1=RX code, 2=RW data),
    #   uint32 vaddr, uint32 vsize, uint32 file_off, uint32 raw_size
    pos = ihd_size
    struct.pack_into(
        "<HHIIII",
        hdr,
        pos,
        20,
        1,  # executable/read
        base_va & 0xFFFFFFFF,
        len(text),
        512,
        len(text),
    )
    pos += 20
    if data:
        struct.pack_into(
            "<HHIIII",
            hdr,
            pos,
            20,
            2,  # read/write data
            (base_va + len(text)) & 0xFFFFFFFF,
            len(data),
            512 + len(text),
            len(data),
        )
        pos += 20
    struct.pack_into("<H", hdr, pos, 0xFFFF)  # ISD list terminator

    body = text + data
    # Pad total image to 512-byte VMS disk block boundary
    rem = len(body) % 512
    if rem:
        body += b"\x00" * (512 - rem)
    return bytes(hdr) + body


def parse_openvms_vax_exe(raw: bytes, name: str = "openvms_vax.exe") -> LoadedDriver:
    """Parse an authentic OpenVMS VAX `.EXE` (512-byte EIH/IHD header) into `LoadedDriver`."""
    if len(raw) < 512:
        raise ValueError(f"OpenVMS VAX .EXE {name!r} too short ({len(raw)} B < 512 B header)")
    ihd_size, activ_off, _sym_off, imgid_off, _patch_off, major_id, minor_id = struct.unpack_from("<7H", raw, 0)
    hdr_blk_cnt = raw[0x0E]
    img_type = raw[0x0F]

    if major_id != VMS_IHD_MAJORID or minor_id != VMS_IHD_MINORID:
        raise ValueError(
            f"Invalid OpenVMS VAX IHD version 0x{major_id:04X}/0x{minor_id:04X} in {name!r} "
            f"(expected 0x{VMS_IHD_MAJORID:04X}/0x{VMS_IHD_MINORID:04X})"
        )
    if hdr_blk_cnt < 1 or hdr_blk_cnt * 512 >= len(raw):
        raise ValueError(f"Invalid OpenVMS VAX header block count {hdr_blk_cnt} in {name!r}")
    if img_type != VMS_IHD_IMGTYPE_EXE:
        raise ValueError(f"Unsupported OpenVMS VAX image type {img_type} in {name!r} (expected 1)")
    if activ_off + 16 > 512 or ihd_size < 0x40 or ihd_size >= 512:
        raise ValueError(f"Invalid OpenVMS VAX header offsets (size=0x{ihd_size:X}, activ=0x{activ_off:X})")

    entry_va = struct.unpack_from("<I", raw, activ_off)[0]
    img_id_str = ""
    if imgid_off + 1 < 512:
        id_len = raw[imgid_off]
        if imgid_off + 1 + id_len <= 512:
            img_id_str = raw[imgid_off + 1 : imgid_off + 1 + id_len].decode("ascii", errors="replace")

    sections: List[SectionInfo] = []
    sec_payloads: List[Tuple[int, bytes]] = []
    pos = ihd_size
    while pos + 2 <= 512:
        isd_sz = struct.unpack_from("<H", raw, pos)[0]
        if isd_sz == 0xFFFF or isd_sz == 0:
            break
        if isd_sz < 20 or pos + isd_sz > 512:
            raise ValueError(f"Corrupt OpenVMS ISD entry at header offset 0x{pos:X}")
        _, flags, vaddr, vsize, file_off, raw_size = struct.unpack_from("<HHIIII", raw, pos)
        if file_off + raw_size > len(raw):
            raise ValueError(f"OpenVMS ISD payload out of range (off=0x{file_off:X}, size={raw_size})")
        is_exec = (flags & 1) != 0
        chars = (
            (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ)
            if is_exec
            else (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE)
        )
        sec_name = ".text" if is_exec else ".data"
        sections.append(SectionInfo(name=sec_name, vaddr=vaddr, vsize=vsize, raw_size=raw_size, characteristics=chars))
        sec_payloads.append((vaddr, raw[file_off : file_off + raw_size]))
        pos += isd_sz

    if not sections:
        raise ValueError(f"OpenVMS VAX .EXE {name!r} has no ISD sections")

    image_base = min(s.vaddr for s in sections)
    image_end = max(s.vaddr + s.vsize for s in sections)
    image = bytearray(image_end - image_base)
    for vaddr, payload in sec_payloads:
        off = vaddr - image_base
        image[off : off + len(payload)] = payload

    exports: Dict[str, int] = {"_start": entry_va}
    if img_id_str:
        exports["VMS_IMAGE_ENTRY"] = entry_va

    return LoadedDriver(
        name=name,
        source_path=f"<memory:{name}>",
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="VMS_VAX_EXE",
        arch="vax",
        image_base=image_base,
        entry_va=entry_va,
        image=image,
        sections=sections,
        exports=exports,
    )


# ============================================================================
# 6. Authentic DEC VAX UNIBUS DP8390/NE2000 Sample Drivers (4.3BSD & OpenVMS)
# ============================================================================

def _build_arp_frame(mac: bytes, sentinel: bytes) -> bytes:
    assert len(mac) == 6 and len(sentinel) == 24
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")                  # 0..5:   Dst MAC (broadcast)
    frame.extend(mac)                                          # 6..11:  Src MAC
    frame.extend(struct.pack(">H", 0x0806))                    # 12..13: EtherType ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))    # 14..21: Eth/IPv4/6/4/Request
    frame.extend(mac)                                          # 22..27: Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                        # 28..31: Sender IP
    frame.extend(b"\x00\x00\x00\x00")                          # 32..35: Target MAC prefix
    frame.extend(sentinel)                                     # 36..59: 24-byte ASCII sentinel
    assert len(frame) == 60
    return bytes(frame)


def expected_vax_bsd43_arp_frame() -> bytes:
    """Return the exact 60-byte Ethernet ARP frame emitted by the 4.3BSD VAX driver."""
    return _build_arp_frame(VAX_BSD43_ARP_MAC, VAX_BSD43_ARP_SENTINEL)


def expected_openvms_vax_arp_frame() -> bytes:
    """Return the exact 60-byte Ethernet ARP frame emitted by the OpenVMS VAX driver."""
    return _build_arp_frame(VAX_OPENVMS_ARP_MAC, VAX_OPENVMS_ARP_SENTINEL)


def _vax_ne2000_driver_asm(
    frame: bytes,
    *,
    origin: int,
    mutate_break_io: bool = False,
    use_calls_helper: bool = False,
) -> str:
    """Generate authentic DEC VAX-11/780 assembly driving DP8390 UNIBUS MMIO at 0x20000300."""
    tx_cr = 0x21 if mutate_break_io else 0x26
    frame_lines: List[str] = []
    for i in range(0, len(frame), 12):
        chunk = frame[i : i + 12]
        frame_lines.append("    .byte " + ", ".join(f"0x{b:02X}" for b in chunk))
    frame_asm = "\n".join(frame_lines)

    if use_calls_helper:
        dma_call = """
    PUSHL #60
    PUSHL #arp_frame
    PUSHL R6
    CALLS #3, vms_dma_stream
"""
        helper_sub = """
vms_dma_stream:
    .word 0x000C                  ; VAX entry mask: save R2, R3
    MOVL 4(AP), R2                ; R2 = UNIBUS NIC base (0x20000300)
    MOVL 8(AP), R3                ; R3 = source frame pointer
    MOVL 12(AP), R1               ; R1 = byte count (60)
vms_dma_lp:
    MOVB (R3)+, 15(R2)            ; write byte to DP8390 DATA (+0x0F)
    DECL R1
    BNEQ vms_dma_lp
    MOVL #60, R0
    RET
"""
    else:
        dma_call = """
    MOVL #arp_frame, R1
    MOVL #60, R2
bsd_dma_lp:
    MOVB (R1)+, 15(R6)            ; write byte to DP8390 DATA (+0x0F)
    DECL R2
    BNEQ bsd_dma_lp
"""
        helper_sub = ""

    return f"""; JANUS-AOT Authentic DEC VAX-11/780 UNIBUS DP8390/NE2000 Driver
    .org 0x{origin:08X}
entry:
    MOVL #0x20000300, R6          ; UNIBUS DP8390 MMIO base
    ; Hardware presence probe: floating UNIBUS reads 0xFF at ISR (+0x07)
    MOVZBL 7(R6), R0
    CMPL R0, #0xFF
    BEQL nic_absent

    ; Configure DP8390 Page 0 registers
    MOVB #0x21, 0(R6)             ; CR: Page 0, Abort DMA, STOP
    MOVB #0x48, 14(R6)            ; DCR: 8-bit DMA, normal, 8-byte FIFO
    MOVB #0x46, 1(R6)             ; PSTART = 0x46
    MOVB #0x80, 2(R6)             ; PSTOP  = 0x80
    MOVB #0x46, 3(R6)             ; BNRY   = 0x46
    MOVB #0xFF, 7(R6)             ; ISR: clear interrupts
    MOVB #0x22, 0(R6)             ; CR: Page 0, Abort DMA, START
    MOVB #0x04, 12(R6)            ; RCR: accept broadcast
    CLRB 13(R6)                   ; TCR: normal transmit

    ; Program Remote DMA Write: 60 bytes -> NIC SRAM 0x4000
    CLRB 8(R6)                    ; RSAR0 = 0x00
    MOVB #0x40, 9(R6)             ; RSAR1 = 0x40
    MOVB #60, 10(R6)              ; RBCR0 = 60
    CLRB 11(R6)                   ; RBCR1 = 0
    MOVB #0x12, 0(R6)             ; CR: Page 0, Remote Write, START
{dma_call}
    ; Trigger DP8390 Packet Transmit from page 0x40, 60 bytes
    MOVB #0x40, 4(R6)             ; TPSR  = 0x40
    MOVB #60, 5(R6)               ; TBCR0 = 60
    CLRB 6(R6)                    ; TBCR1 = 0
    MOVB #0x{tx_cr:02X}, 0(R6)    ; CR: TXP | START (or 0x21 STOP when mutated)
    MOVL #60, R0
    RSB

nic_absent:
    MOVL #0xFFFFFFED, R0          ; -19 (-ENODEV)
    RSB
{helper_sub}
    .align 4
data_start:
arp_frame:
{frame_asm}
"""


def build_vax_bsd43_ne2000_aout(mutate_break_io: bool = False) -> bytes:
    """Build an authentic 4.3BSD VAX `0407` `a.out` UNIBUS DP8390/NE2000 driver."""
    asm = _vax_ne2000_driver_asm(
        expected_vax_bsd43_arp_frame(),
        origin=0,
        mutate_break_io=mutate_break_io,
        use_calls_helper=False,
    )
    img, syms = assemble_vax(asm, origin=0)
    data_off = syms["data_start"]
    return package_vax_bsd43_aout(img[:data_off], img[data_off:], entry=syms["entry"])


def build_openvms_vax_ne2000_exe(mutate_break_io: bool = False) -> bytes:
    """Build an authentic OpenVMS VAX `.EXE` UNIBUS DP8390/NE2000 driver."""
    asm = _vax_ne2000_driver_asm(
        expected_openvms_vax_arp_frame(),
        origin=VMS_VAX_DEFAULT_BASE,
        mutate_break_io=mutate_break_io,
        use_calls_helper=True,
    )
    img, syms = assemble_vax(asm, origin=VMS_VAX_DEFAULT_BASE)
    data_off = syms["data_start"] - VMS_VAX_DEFAULT_BASE
    return package_openvms_vax_exe(
        img[:data_off],
        img[data_off:],
        base_va=VMS_VAX_DEFAULT_BASE,
        entry_va=syms["entry"],
    )


# ============================================================================
# 7. UNIBUS DP8390 Hardware Model & Live Apple Silicon ARM64 Harness
# ============================================================================

class VaxUnibusDp8390Model:
    """Clean-room VAX-11/780 UNIBUS (`0x20000300..0x2000030F`) DP8390/NE2000 NIC model."""

    def __init__(self, card_present: bool = True, base_addr: int = VAX_UNIBUS_NE2K_BASE) -> None:
        self.card_present = card_present
        self.base_addr = base_addr
        self.regs: Dict[int, int] = {i: 0 for i in range(16)}
        self.sram = bytearray(0x10000)
        self.dma_addr = 0
        self.dma_rem = 0
        self.dma_write_active = False
        self.dma_bytes_written = 0
        self.tx_kicked = False
        self.tx_frames: List[bytes] = []
        self.io_reads = 0
        self.io_writes = 0

    def mmio_read(self, addr: int, width: int = 1) -> Optional[int]:
        if not (self.base_addr <= addr <= self.base_addr + 0x0F):
            return None
        self.io_reads += 1
        if not self.card_present:
            return {1: 0xFF, 2: 0xFFFF, 4: 0xFFFFFFFF}[width]
        off = addr - self.base_addr
        if width == 1:
            return self.regs[off] & 0xFF
        val = 0
        for i in range(width):
            b = self.regs[off + i] if (off + i) <= 0x0F else 0
            val |= (b & 0xFF) << (8 * i)
        return val

    def mmio_write(self, addr: int, val: int, width: int = 1) -> Optional[bool]:
        if not (self.base_addr <= addr <= self.base_addr + 0x0F):
            return None
        self.io_writes += 1
        if not self.card_present:
            return True
        off = addr - self.base_addr
        for i in range(width):
            if off + i <= 0x0F:
                self._write_byte(off + i, (val >> (8 * i)) & 0xFF)
        return True

    def _write_byte(self, reg: int, val: int) -> None:
        val &= 0xFF
        if reg == 0x07:  # ISR write-1-to-clear
            self.regs[0x07] &= (~val) & 0xFF
            return
        if reg == 0x0F:  # DATA port
            self.regs[0x0F] = val
            if self.dma_write_active and self.dma_rem > 0:
                self.sram[self.dma_addr & 0xFFFF] = val
                self.dma_addr = (self.dma_addr + 1) & 0xFFFF
                self.dma_rem -= 1
                self.dma_bytes_written += 1
                if self.dma_rem == 0:
                    self.dma_write_active = False
                    self.regs[0x07] |= 0x40  # RDC
            return
        self.regs[reg] = val
        if reg == 0x00:  # CR
            rd_cmd = (val >> 3) & 0x07
            if rd_cmd == 0x02:  # Remote Write
                self.dma_addr = self.regs[0x08] | (self.regs[0x09] << 8)
                self.dma_rem = self.regs[0x0A] | (self.regs[0x0B] << 8)
                self.dma_write_active = self.dma_rem > 0
            elif rd_cmd == 0x04:  # Abort DMA
                self.dma_write_active = False
            if (val & 0x07) == 0x06:  # START + TXP and NOT STOP
                tx_start = self.regs[0x04] << 8
                tx_len = self.regs[0x05] | (self.regs[0x06] << 8)
                if tx_len > 0 and tx_start + tx_len <= len(self.sram):
                    self.tx_frames.append(bytes(self.sram[tx_start : tx_start + tx_len]))
                    self.tx_kicked = True
                    self.regs[0x07] |= 0x02  # PTX

    def init_regs_match(self) -> bool:
        return (
            self.regs[0x0E] == 0x48
            and self.regs[0x01] == 0x46
            and self.regs[0x02] == 0x80
            and self.regs[0x03] == 0x46
            and self.regs[0x0C] == 0x04
            and self.regs[0x0D] == 0x00
        )


def _run_tool(cmd: List[str], label: str) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"{label} failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\n"
            f"STDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )
    return proc


def _run_vax_driver_on_ref_cpu(
    drv: LoadedDriver,
    *,
    card_present: bool = True,
) -> Dict[str, Any]:
    """Execute a parsed VAX driver on the independent pure-Python `VaxRefCPU`."""
    nic = VaxUnibusDp8390Model(card_present=card_present)
    cpu = VaxRefCPU(ram_size=VAX_RAM_SIZE, mmio_read=nic.mmio_read, mmio_write=nic.mmio_write)
    cpu.load_image(bytes(drv.image), base_addr=drv.image_base)
    tr = cpu.run(drv.entry_va, sp=VAX_HW_SP_INIT)
    return {
        "r0": tr.r[0],
        "sp": tr.r[14],
        "psl": tr.psl,
        "insn_count": tr.insn_count,
        "halt_flag": tr.halt_flag,
        "fault": tr.fault,
        "card_present": card_present,
        "init_regs_match": nic.init_regs_match(),
        "dma_bytes_written": nic.dma_bytes_written,
        "tx_kicked": nic.tx_kicked,
        "tx_frame_count": len(nic.tx_frames),
        "tx_frames": [fr.hex() for fr in nic.tx_frames],
        "tx_frames_raw": nic.tx_frames,
    }


def _compile_and_run_arm64_harness(
    lift: LiftResult,
    *,
    card_present: bool = True,
    opt_level: str = "-O2",
) -> Dict[str, Any]:
    """Compile lifted VAX C natively for Apple Silicon ARM64 (`-Wall -Wextra -Werror`) and execute."""
    pfx = lift.prefix
    upfx = pfx.upper()
    harness_c = f'''#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

{lift.c_source}

typedef struct vax_dp8390 {{
    int card_present;
    uint8_t regs[16];
    uint8_t sram[0x10000];
    uint16_t dma_addr;
    uint16_t dma_rem;
    int dma_write_active;
    uint32_t dma_bytes_written;
    int tx_kicked;
    uint8_t tx_frame[256];
    uint16_t tx_len;
    uint32_t tx_count;
}} vax_dp8390_t;

static uint32_t vax_mmio_read(janus_bus_t *bus, uint32_t addr, int width) {{
    vax_dp8390_t *nic = (vax_dp8390_t *)bus->user_ctx;
    if (addr < 0x20000300u || addr > 0x2000030Fu) return 0xFFu;
    if (!nic->card_present) {{
        if (width == 4) return 0xFFFFFFFFu;
        if (width == 2) return 0xFFFFu;
        return 0xFFu;
    }}
    uint32_t off = addr - 0x20000300u;
    uint32_t val = 0u;
    for (int i = 0; i < width; ++i) {{
        uint8_t b = (off + (uint32_t)i <= 0x0Fu) ? nic->regs[off + (uint32_t)i] : 0u;
        val |= ((uint32_t)b) << (8 * i);
    }}
    return val;
}}

static void vax_dp8390_wbyte(vax_dp8390_t *nic, uint32_t reg, uint8_t b) {{
    if (reg == 0x07u) {{
        nic->regs[0x07] = (uint8_t)(nic->regs[0x07] & (uint8_t)~b);
        return;
    }}
    if (reg == 0x0Fu) {{
        nic->regs[0x0F] = b;
        if (nic->dma_write_active && nic->dma_rem > 0u) {{
            nic->sram[nic->dma_addr] = b;
            nic->dma_addr = (uint16_t)(nic->dma_addr + 1u);
            nic->dma_rem = (uint16_t)(nic->dma_rem - 1u);
            nic->dma_bytes_written++;
            if (nic->dma_rem == 0u) {{
                nic->dma_write_active = 0;
                nic->regs[0x07] |= 0x40u;
            }}
        }}
        return;
    }}
    nic->regs[reg] = b;
    if (reg == 0x00u) {{
        uint8_t rd_cmd = (uint8_t)((b >> 3) & 0x07u);
        if (rd_cmd == 0x02u) {{
            nic->dma_addr = (uint16_t)((uint16_t)nic->regs[0x08] | ((uint16_t)nic->regs[0x09] << 8));
            nic->dma_rem = (uint16_t)((uint16_t)nic->regs[0x0A] | ((uint16_t)nic->regs[0x0B] << 8));
            nic->dma_write_active = (nic->dma_rem > 0u);
        }} else if (rd_cmd == 0x04u) {{
            nic->dma_write_active = 0;
        }}
        if ((b & 0x07u) == 0x06u) {{
            uint32_t tx_start = (uint32_t)nic->regs[0x04] << 8;
            uint32_t tx_len = (uint32_t)nic->regs[0x05] | ((uint32_t)nic->regs[0x06] << 8);
            if (tx_len > 0u && tx_len <= sizeof(nic->tx_frame) && tx_start + tx_len <= sizeof(nic->sram)) {{
                memcpy(nic->tx_frame, &nic->sram[tx_start], tx_len);
                nic->tx_len = (uint16_t)tx_len;
                nic->tx_kicked = 1;
                nic->tx_count++;
                nic->regs[0x07] |= 0x02u;
            }}
        }}
    }}
}}

static void vax_mmio_write(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    vax_dp8390_t *nic = (vax_dp8390_t *)bus->user_ctx;
    if (addr < 0x20000300u || addr > 0x2000030Fu) return;
    if (!nic->card_present) return;
    uint32_t off = addr - 0x20000300u;
    for (int i = 0; i < width; ++i) {{
        if (off + (uint32_t)i <= 0x0Fu) {{
            vax_dp8390_wbyte(nic, off + (uint32_t)i, (uint8_t)((val >> (8 * i)) & 0xFFu));
        }}
    }}
}}

static uint8_t g_ram[0x{VAX_RAM_SIZE:08x}u];
static vax_dp8390_t g_nic;

int main(void) {{
    memset(g_ram, 0, sizeof(g_ram));
    memset(&g_nic, 0, sizeof(g_nic));
    g_nic.card_present = {1 if card_present else 0};
    memcpy(&g_ram[{upfx}_IMAGE_BASE], {pfx}_image_bytes, {upfx}_IMAGE_SIZE);

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &g_nic;
    bus.mmio_read = vax_mmio_read;
    bus.mmio_write = vax_mmio_write;
    janus_bus_map(&bus, 0x00000000u, (uint32_t)sizeof(g_ram), g_ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x20000000u, 0x00001000u, (uint8_t *)0, JANUS_MEM_MMIO);

    janus_vax_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[VAX_SP] = 0x{VAX_HW_SP_INIT:08x}u;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    printf("{{\\"r0\\":%u,\\"sp\\":%u,\\"psl\\":%u,\\"halt_flag\\":%u,\\"fault\\":%u,"
           "\\"insn_count\\":%llu,\\"block_count\\":%llu,\\"bus_faults\\":%u,\\"bus_traps\\":%u,"
           "\\"dma_bytes_written\\":%u,\\"tx_kicked\\":%s,\\"tx_count\\":%u,\\"tx_len\\":%u,"
           "\\"dcr\\":%u,\\"pstart\\":%u,\\"pstop\\":%u,\\"bnry\\":%u,\\"rcr\\":%u,\\"tcr\\":%u,"
           "\\"tx_hex\\":\\"",
           cpu.r[0],
           cpu.r[VAX_SP],
           cpu.psl,
           cpu.halt_flag,
           cpu.fault,
           (unsigned long long)cpu.insn_count,
           (unsigned long long)cpu.block_count,
           bus.fault_count,
           bus.trap_count,
           g_nic.dma_bytes_written,
           g_nic.tx_kicked ? "true" : "false",
           g_nic.tx_count,
           (unsigned)g_nic.tx_len,
           (unsigned)g_nic.regs[0x0E],
           (unsigned)g_nic.regs[0x01],
           (unsigned)g_nic.regs[0x02],
           (unsigned)g_nic.regs[0x03],
           (unsigned)g_nic.regs[0x0C],
           (unsigned)g_nic.regs[0x0D]);
    for (uint16_t i = 0; i < g_nic.tx_len; ++i) {{
        printf("%02x", g_nic.tx_frame[i]);
    }}
    printf("\\"}}\\n");
    return 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_vax_arm64_run_") as td:
        c_path = Path(td) / "harness.c"
        exe_path = Path(td) / "harness_arm64"
        c_path.write_text(harness_c, encoding="utf-8")
        cmd = [
            "clang",
            "-arch", "arm64",
            opt_level,
            "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function", "-Wno-unused-const-variable",
            str(c_path), "-o", str(exe_path),
        ]
        _run_tool(cmd, "clang live Apple Silicon ARM64 VAX runner")
        proc = _run_tool([str(exe_path)], "live Apple Silicon ARM64 VAX execution")
        data = json.loads(proc.stdout.strip())
        data["tx_frame_raw"] = bytes.fromhex(data["tx_hex"]) if data["tx_hex"] else b""
        data["init_regs_match"] = (
            data["dcr"] == 0x48
            and data["pstart"] == 0x46
            and data["pstop"] == 0x80
            and data["bnry"] == 0x46
            and data["rcr"] == 0x04
            and data["tcr"] == 0x00
        )
        return data


# ============================================================================
# 8. 8-Case Differential & Semantic Certifier (certify_vax_semantics)
# ============================================================================

def certify_vax_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """Certify DEC VAX-11/780 lifter semantics across 8 differential cases + mutation control.

    Compares independent pure-Python `VaxRefCPU` bit-for-bit against native Apple Silicon
    `clang -arch arm64 -O2 -Wall -Wextra -Werror` lifted C across:
      1. `movl_addl2_subl2`: MOVL, ADDL2, ADDL3, SUBL2, SUBL3, ADDB2, ADDW2, SUBB2, SUBW2
      2. `cmpb_beql_bneq`: CMPB, CMPW, CMPL, BEQL, BNEQ, BRB, BRW, NOP
      3. `bisl2_bicl2_xorl2_mcoml`: BISB2, BISL2, BICB2, BICL2, XORL2, MCOML (with C preservation)
      4. `ashl_mull2_incl_decl`: ASHL (left, right negative, overflow), MULL2, INCL, DECL
      5. `movzbl_clrl_tstl`: MOVZBL, MOVZWL, MOVB, MOVW, CLRB, CLRW, CLRL, TSTB, TSTW, TSTL
      6. `jsb_rsb_pushl_calls_ret`: JSB, RSB, BSBB, PUSHL, CALLS (save mask + AP args), RET, JMP
      7. `unibus_mmio_addressing`: (Rn), (Rn)+, -(Rn), B^/W^/L^disp(Rn), PC-rel, UNIBUS MMIO
      8. `signed_unsigned_branches`: BLSS, BGEQ, BGTR, BLEQ, BLSSU, BGEQU, BGTRU, BLEQU
    """
    cases_asm: List[Tuple[str, str]] = [
        (
            "movl_addl2_subl2",
            """
            .org 0x0000
            MOVL #0x7FFFFFFF, R0
            ADDL2 #1, R0                  ; 0x80000000, N=1, Z=0, V=1, C=0
            MOVL R0, @#0x0800
            ADDL3 #0x100, #0x250, R1      ; R1 = 0x350
            MOVL R1, @#0x0804
            SUBL2 #0x500, R1              ; R1 = 0xFFFFFE50, N=1, C=1
            MOVL R1, @#0x0808
            SUBL3 #0x10, #0x55, R2        ; R2 = 0x55 - 0x10 = 0x45
            MOVL R2, @#0x080C
            MOVL #0x123400F0, R3
            ADDB2 #0x20, R3               ; low byte 0x10, upper bytes preserved -> 0x12340010
            MOVL R3, @#0x0810
            SUBB2 #0x30, R3               ; low byte 0xE0 -> 0x123400E0
            MOVL R3, @#0x0814
            MOVL #0xABCD1000, R4
            ADDW2 #0x2345, R4             ; 0xABCD3345
            SUBW2 #0x0345, R4             ; 0xABCD3000
            MOVL R4, @#0x0818
            RSB
            """,
        ),
        (
            "cmpb_beql_bneq",
            """
            .org 0x0000
            CLRL R0
            NOP
            MOVL #0x11223344, R1
            CMPB R1, #0x44
            BEQL eq_b
            BRB fail_end
        eq_b:
            BISL2 #1, R0
            CMPB #0x44, #0x45
            BNEQ ne_b
            BRB fail_end
        ne_b:
            BISL2 #2, R0
            CMPW R1, #0x3344
            BEQL eq_w
            BRW fail_end
        eq_w:
            BISL2 #4, R0
            CMPL R1, #0x11223344
            BEQL eq_l
            BRW fail_end
        eq_l:
            BISL2 #8, R0
            MOVL R0, @#0x0800
            RSB
        fail_end:
            MOVL #0xDEAD, @#0x0800
            RSB
            """,
        ),
        (
            "bisl2_bicl2_xorl2_mcoml",
            """
            .org 0x0000
            ; Set Carry=1 first to verify logical ops preserve C
            MOVL #5, R9
            SUBL2 #10, R9                 ; C=1
            MOVL #0x0F0F0000, R0
            BISL2 #0x00FF00AA, R0         ; 0x0FFF00AA, C still 1
            MOVL R0, @#0x0800
            BICL2 #0x00F0000A, R0         ; 0x0F0F00A0
            MOVL R0, @#0x0804
            XORL2 #0xF0F0FF00, R0         ; 0xFFFFFFA0
            MOVL R0, @#0x0808
            MCOML R0, R1                  ; 0x0000005F
            MOVL R1, @#0x080C
            MOVL #0xAA551100, R2
            BISB2 #0x3C, R2               ; 0xAA55113C
            BICB2 #0x0C, R2               ; 0xAA551130
            MOVL R2, @#0x0810
            RSB
            """,
        ),
        (
            "ashl_mull2_incl_decl",
            """
            .org 0x0000
            MOVL #0x00000015, R0
            ASHL #4, R0, R1               ; 0x00000150
            MOVL R1, @#0x0800
            MOVL #0x80000010, R2
            ASHL #0xFC, R2, R3            ; -4 arithmetic right shift -> 0xF8000001
            MOVL R3, @#0x0804
            MOVL #0x40000000, R4
            ASHL #2, R4, R5               ; overflow left shift -> 0x00000000, V=1
            MOVL R5, @#0x0808
            MOVL #1234, R6
            MULL2 #5678, R6               ; 7006652 = 0x006AE9BC
            MOVL R6, @#0x080C
            MOVL #0xFFFFFFFE, R7
            INCL R7                       ; 0xFFFFFFFF
            INCL R7                       ; 0x00000000, Z=1, C=1
            MOVL R7, @#0x0810
            DECL R7                       ; 0xFFFFFFFF, N=1, C=1
            MOVL R7, @#0x0814
            RSB
            """,
        ),
        (
            "movzbl_clrl_tstl",
            """
            .org 0x0000
            MOVL #0xAABBCCDD, R0
            MOVB #0x7E, R0                ; 0xAABBCC7E
            MOVL R0, @#0x0800
            MOVW #0x1234, R0              ; 0xAABB1234
            MOVL R0, @#0x0804
            MOVZBL #0xFE, R1              ; 0x000000FE
            MOVL R1, @#0x0808
            MOVZWL #0x8123, R2            ; 0x00008123
            MOVL R2, @#0x080C
            MOVL #0x55667788, R3
            CLRB R3                       ; 0x55667700
            MOVL R3, @#0x0810
            CLRW R3                       ; 0x55660000
            MOVL R3, @#0x0814
            CLRL R3                       ; 0x00000000
            MOVL R3, @#0x0818
            ; Set C=1 then verify TSTL clears C while setting N=1
            MOVL #1, R4
            SUBL2 #2, R4                  ; C=1
            TSTB #0x80                    ; N=1, Z=0, V=0, C=0
            TSTW #0x0000                  ; N=0, Z=1, V=0, C=0
            TSTL #0x80000001              ; N=1, Z=0, V=0, C=0
            RSB
            """,
        ),
        (
            "jsb_rsb_pushl_calls_ret",
            """
            .org 0x0000
            MOVL #10, R0
            BSBB add_five                 ; R0 = 15
            MOVL R0, @#0x0800
            JSB double_r0                 ; R0 = 30
            MOVL R0, @#0x0804
            MOVL #0x11112222, R2
            MOVL #0x33334444, R3
            PUSHL #25
            PUSHL #17
            CALLS #2, sum_two_args        ; R0 = 42, R2 & R3 preserved by save mask!
            MOVL R0, @#0x0808
            MOVL R2, @#0x080C
            MOVL R3, @#0x0810
            JMP done_lbl
        add_five:
            ADDL2 #5, R0
            RSB
        double_r0:
            ADDL2 R0, R0
            RSB
        sum_two_args:
            .word 0x000C                  ; save R2, R3
            MOVL 4(AP), R2                ; arg1 = 17
            MOVL 8(AP), R3                ; arg2 = 25
            ADDL3 R2, R3, R0              ; R0 = 42
            MOVL #0x99999999, R2          ; clobber saved regs to prove RET restores them
            MOVL #0x88888888, R3
            RET
        done_lbl:
            MOVL #0xCAFEBABE, @#0x0814
            RSB
            """,
        ),
        (
            "unibus_mmio_addressing",
            """
            .org 0x0000
            ; Exercise (Rn), (Rn)+, -(Rn), B^/W^/L^disp(Rn), PC-relative, and UNIBUS MMIO
            MOVL #0x0820, R1
            MOVL #0x11223344, (R1)+       ; [0x0820]=0x11223344, R1=0x0824
            MOVL #0x55667788, (R1)+       ; [0x0824]=0x55667788, R1=0x0828
            MOVL -(R1), R2                ; R1=0x0824, R2=0x55667788
            MOVL -(R1), R3                ; R1=0x0820, R3=0x11223344
            MOVL R2, @#0x0800
            MOVL R3, @#0x0804
            MOVL B^4(R1), R4              ; [0x0824] = 0x55667788
            MOVL W^0x0000(R1), R5         ; [0x0820] = 0x11223344
            MOVL L^0x00000004(R1), R6     ; [0x0824] = 0x55667788
            MOVL R4, @#0x0808
            MOVL R5, @#0x080C
            MOVL R6, @#0x0810
            ; PC-relative load of constant table
            MOVL L^const_magic, R7
            MOVL R7, @#0x0814
            ; UNIBUS MMIO write + readback via register deferred & byte disp
            MOVL #0x20000300, R8
            MOVB #0x48, 14(R8)            ; DCR = 0x48
            MOVB #0x46, 1(R8)             ; PSTART = 0x46
            MOVZBL 14(R8), R9
            MOVZBL 1(R8), R10
            ADDL3 R9, R10, R0             ; 0x48 + 0x46 = 0x8E
            MOVL R0, @#0x0818
            RSB
        const_magic:
            .long 0x19771986
            """,
        ),
        (
            "signed_unsigned_branches",
            """
            .org 0x0000
            CLRL R0
            ; Signed edge case: 0x7FFFFFFF (+max) vs 0x80000000 (-min)
            CMPL #0x80000000, #0x7FFFFFFF
            BLSS s_lss
            BRB s1_done
        s_lss:
            BISL2 #1, R0
        s1_done:
            CMPL #0x7FFFFFFF, #0x80000000
            BGTR s_gtr
            BRB s2_done
        s_gtr:
            BISL2 #2, R0
        s2_done:
            CMPL #0x80000000, #0x7FFFFFFF
            BGEQU u_gequ                  ; unsigned 0x80000000 >= 0x7FFFFFFF
            BRB u1_done
        u_gequ:
            BISL2 #4, R0
        u1_done:
            CMPL #0x7FFFFFFF, #0x80000000
            BLSSU u_lssu                  ; unsigned 0x7FFFFFFF < 0x80000000
            BRB u2_done
        u_lssu:
            BISL2 #8, R0
        u2_done:
            CMPL #10, #10
            BGEQ s_geq
            BRB s3_done
        s_geq:
            BISL2 #16, R0
        s3_done:
            CMPL #10, #10
            BLEQ s_leq
            BRB s4_done
        s4_done:
            CMPL #20, #10
            BGTRU u_gtru
            BRB u3_done
        u_gtru:
            BISL2 #64, R0
        u3_done:
            CMPL #10, #20
            BLEQU u_lequ
            BRB u4_done
        u_lequ:
            BISL2 #128, R0
        u4_done:
            MOVL R0, @#0x0800             ; expect 1|2|4|8|16|32|64|128 = 255
            RSB
        s_leq:
            BISL2 #32, R0
            BRB s4_done
            """,
        ),
    ]

    fails: List[str] = []
    with tempfile.TemporaryDirectory(prefix="janus_cvax_") as td:
        od = Path(td)
        for cname, asm_src in cases_asm:
            code, syms = assemble_vax(asm_src, origin=0)
            aout = package_vax_bsd43_aout(code, entry=0)
            drv = parse_vax_bsd43_aout(aout, name=f"cvax_{cname}.out")

            nic_ref = VaxUnibusDp8390Model(card_present=True)
            ref_cpu = VaxRefCPU(ram_size=VAX_RAM_SIZE, mmio_read=nic_ref.mmio_read, mmio_write=nic_ref.mmio_write)
            ref_cpu.load_image(bytes(drv.image), base_addr=drv.image_base)
            ref = ref_cpu.run(drv.entry_va, sp=VAX_HW_SP_INIT)

            lifted = lift_vax_driver(drv, prefix="cvax", strict=True)
            c_src = lifted.c_source
            if inject_mutation:
                mut = c_src.replace(
                    "uint64_t sum = (uint64_t)a + (uint64_t)b;",
                    "uint64_t sum = (uint64_t)a + (uint64_t)b + 1ull;",
                    1,
                )
                assert mut != c_src, "VAX mutation control replacement did not match!"
                c_src = mut

            ref_mem = ", ".join(f"0x{b:02x}u" for b in ref.ram[0x0800:0x0830])
            reg_checks = " && ".join(f"cpu.r[{i}] == 0x{ref.r[i]:08x}u" for i in range(15))
            runner = f'''
#include <stdio.h>
#include <string.h>
static const uint8_t k_ref_mem[48] = {{ {ref_mem} }};
static uint8_t g_mmio[16];
static uint32_t c_mmio_r(janus_bus_t *bus, uint32_t addr, int width) {{
    (void)bus; (void)width;
    if (addr < 0x20000300u || addr > 0x2000030Fu) return 0xFFu;
    return (uint32_t)g_mmio[addr - 0x20000300u];
}}
static void c_mmio_w(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    (void)bus; (void)width;
    if (addr < 0x20000300u || addr > 0x2000030Fu) return;
    g_mmio[addr - 0x20000300u] = (uint8_t)(val & 0xFFu);
}}
int main(void) {{
    static uint8_t ram[0x{VAX_RAM_SIZE:08x}u];
    memset(ram, 0, sizeof(ram));
    memset(g_mmio, 0, sizeof(g_mmio));
    memcpy(ram + CVAX_IMAGE_BASE, cvax_image_bytes, CVAX_IMAGE_SIZE);
    janus_bus_t bus; memset(&bus, 0, sizeof(bus));
    bus.mmio_read = c_mmio_r;
    bus.mmio_write = c_mmio_w;
    janus_bus_map(&bus, 0x00000000u, (uint32_t)sizeof(ram), ram, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0x20000000u, 0x00001000u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_vax_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    cpu.r[VAX_SP] = 0x{VAX_HW_SP_INIT:08x}u;
    cvax_call(&cpu, CVAX_ENTRY_VA);
    int ok = (bus.trap_count == 0 && bus.fault_count == 0 && cpu.fault == 0 && cpu.halt_flag == 0
        && {reg_checks}
        && (cpu.psl & 0xFu) == 0x{ref.psl & 0xF:x}u
        && memcmp(ram + 0x0800, k_ref_mem, 48) == 0);
    return ok ? 0 : 1;
}}
'''
            cf, bf = od / f"{cname}.c", od / cname
            cf.write_text(c_src + "\n" + runner, encoding="utf-8")
            p = subprocess.run(
                [
                    "clang", "-arch", "arm64", "-O2",
                    "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-function", "-Wno-unused-const-variable",
                    str(cf), "-o", str(bf),
                ],
                capture_output=True, text=True,
            )
            if p.returncode != 0:
                raise RuntimeError(f"VAX cert compile failed ({cname}):\n{p.stderr}")
            r = subprocess.run([str(bf)], capture_output=True, text=True, timeout=10)
            if r.returncode != 0 or ref.fault != 0 or ref.halt_flag != 0:
                fails.append(cname)

    return RiscCertReport("vax", len(cases_asm), len(cases_asm) - len(fails), len(fails), fails, False)


# ============================================================================
# 9. Direct Clean-Room Modern AArch64 -> DEC VAX-11/780 Native Recompiler
# ============================================================================

@dataclass
class VaxTargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_vax_recompiled: bool
    magic: int
    c_source_path: str
    asm_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


class _UnsupportedVaxRecompileOp(Exception):
    """Raised when an input driver cannot be directly recompiled to native DEC VAX."""


_A64_BRANCH_CC: Dict[str, str] = {
    "b.eq": "eq", "b.ne": "ne",
    "b.cs": "cs", "b.hs": "cs",
    "b.cc": "cc", "b.lo": "cc",
    "b.mi": "mi", "b.pl": "pl",
    "b.vs": "vs", "b.vc": "vc",
    "b.hi": "hi", "b.ls": "ls",
    "b.ge": "ge", "b.lt": "lt",
    "b.gt": "gt", "b.le": "le",
    "b.al": "al", "b.nv": "al",
}

_A64_REG_INFO: Dict[int, Tuple[Optional[int], int]] = {}
if A64 is not None:
    for _ri in range(29):
        _A64_REG_INFO[getattr(A64, f"ARM64_REG_X{_ri}")] = (_ri, 64)
        _A64_REG_INFO[getattr(A64, f"ARM64_REG_W{_ri}")] = (_ri, 32)
    _A64_REG_INFO[A64.ARM64_REG_FP] = (29, 64)
    _A64_REG_INFO[A64.ARM64_REG_W29] = (29, 32)
    _A64_REG_INFO[A64.ARM64_REG_LR] = (30, 64)
    _A64_REG_INFO[A64.ARM64_REG_W30] = (30, 32)
    _A64_REG_INFO[A64.ARM64_REG_SP] = (31, 64)
    _A64_REG_INFO[A64.ARM64_REG_WSP] = (31, 32)
    _A64_REG_INFO[A64.ARM64_REG_XZR] = (None, 64)
    _A64_REG_INFO[A64.ARM64_REG_WZR] = (None, 32)

_VAX_EMBED_VA_BASE = 0x10000000


def _a64_reg_info(reg_id: int) -> Tuple[Optional[int], int]:
    info = _A64_REG_INFO.get(reg_id)
    if info is None:
        raise _UnsupportedVaxRecompileOp(f"Unsupported ARM64 register id {reg_id}")
    return info


def _discover_arm64_insns(drv: LoadedDriver) -> Tuple[Dict[int, capstone.CsInsn], Set[int]]:
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    insns: Dict[int, capstone.CsInsn] = {}
    leaders: Set[int] = set()
    call_returns: Set[int] = set()
    queue: List[int] = []

    def add_seed(va: int) -> None:
        if va not in leaders and drv.is_code_va(va):
            leaders.add(va)
            queue.append(va)

    add_seed(drv.entry_va)
    while queue:
        va = queue.pop()
        while va not in insns and drv.is_code_va(va) and drv.va_in_image(va + 3):
            raw4 = drv.read_bytes(va, 4)
            decoded = list(md.disasm(raw4, va, count=1))
            if not decoded:
                break
            ins = decoded[0]
            insns[va] = ins
            mn = ins.mnemonic.lower()
            if mn == "b":
                add_seed(ins.operands[0].imm)
                break
            if mn == "bl":
                add_seed(ins.operands[0].imm)
                call_returns.add(va + 4)
                add_seed(va + 4)
                break
            if mn == "ret":
                break
            if mn in _A64_BRANCH_CC:
                add_seed(ins.operands[0].imm)
                add_seed(va + 4)
                break
            if mn in ("cbz", "cbnz"):
                add_seed(ins.operands[1].imm)
                add_seed(va + 4)
                break
            if mn in ("tbz", "tbnz"):
                add_seed(ins.operands[2].imm)
                add_seed(va + 4)
                break
            va += 4

    return insns, call_returns


def _collect_arm64_embedded_secs(drv: LoadedDriver) -> List[Tuple[int, int, bytes, str]]:
    """Collect non-executable data/rodata sections for embedding into VAX RAM.
    Returns list of (tag_start, tag_end, raw_bytes, label).
    """
    out: List[Tuple[int, int, bytes, str]] = []
    total = 0
    for sec in drv.sections:
        if sec.executable or sec.vsize <= 0:
            continue
        if sec.vsize > 0x6000:
            raise _UnsupportedVaxRecompileOp(f"Section {sec.name!r} ({sec.vsize} B) exceeds VAX embedded budget")
        off = sec.vaddr - drv.image_base
        if 0 <= off and off + sec.vsize <= len(drv.image):
            raw = bytes(drv.image[off : off + sec.vsize])
        else:
            raw = b"\x00" * sec.vsize
        tag_start = (_VAX_EMBED_VA_BASE + (sec.vaddr - drv.image_base)) & 0xFFFFFFFF
        tag_end = (tag_start + len(raw)) & 0xFFFFFFFF
        out.append((tag_start, tag_end, raw, f"vax_sec_{len(out)}"))
        total += len(raw)
    if total > 0x7000:
        raise _UnsupportedVaxRecompileOp(f"Embedded data ({total} B) exceeds VAX embedded budget")
    return out


def _translate_arm64_to_vax_asm(drv: LoadedDriver, *, origin: int = 0) -> str:
    """Directly compile an AArch64 hardware driver into native DEC VAX-11/780 assembly.

    Register allocation on DEC VAX-11/780:
      - `R11`: base pointer to `vregs[0..31]` (32 x 32-bit virtual ARM64 regs, each at `B^(4*r)(R11)`)
      - `R10`: virtual ARM64 NZCV flags (`N=8, Z=4, V=2, C=1`, untouched by VAX MOV/MMIO!)
      - `R0..R5`: scratch registers for native VAX ALU / address translation
      - `SP` (`R14`): VAX hardware call stack
    """
    if drv.imports:
        raise _UnsupportedVaxRecompileOp(
            f"Driver {drv.name!r} has {len(drv.imports)} external OS imports; direct VAX recompilation skipped"
        )
    insns, call_returns = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedVaxRecompileOp(f"No reachable ARM64 instructions discovered in {drv.name!r}")

    embedded_secs = _collect_arm64_embedded_secs(drv)
    lbl_seq = 0

    def next_lbl(tag: str) -> str:
        nonlocal lbl_seq
        lbl_seq += 1
        return f"v_{tag}_{lbl_seq}"

    def vreg_op(r: int) -> str:
        return f"B^{4 * r}(R11)"

    def emit_read_vreg(lines: List[str], r: Optional[int], dst_vax: str) -> None:
        if r is None:
            lines.append(f"    CLRL {dst_vax}")
        else:
            lines.append(f"    MOVL {vreg_op(r)}, {dst_vax}")

    def emit_write_vreg(lines: List[str], r: Optional[int], src_vax: str) -> None:
        if r is not None:
            lines.append(f"    MOVL {src_vax}, {vreg_op(r)}")

    def emit_shift(lines: List[str], reg_vax: str, shift_type: int, shift_val: int) -> None:
        if shift_val == 0 or shift_type == A64.ARM64_SFT_INVALID:
            return
        if shift_type == A64.ARM64_SFT_LSL:
            lines.append(f"    ASHL #{shift_val}, {reg_vax}, {reg_vax}")
        elif shift_type == A64.ARM64_SFT_ASR:
            lines.append(f"    ASHL #{(-shift_val) & 0xFF}, {reg_vax}, {reg_vax}")
        elif shift_type == A64.ARM64_SFT_LSR:
            # Logical right shift via arithmetic right shift + mask
            lines.append(f"    ASHL #{(-shift_val) & 0xFF}, {reg_vax}, {reg_vax}")
            mask_clear = (~((1 << (32 - shift_val)) - 1)) & 0xFFFFFFFF
            lines.append(f"    BICL2 #0x{mask_clear:08X}, {reg_vax}")
        else:
            raise _UnsupportedVaxRecompileOp(f"Unsupported ARM64 shift type {shift_type}")

    def emit_mem_ea(
        lines: List[str],
        ins: capstone.CsInsn,
        mem_op: Any,
        post_op: Optional[Any],
    ) -> Tuple[Optional[int], int]:
        """Compute translated VAX effective address into R0. Returns (wb_reg, post_disp)."""
        base_r, _ = _a64_reg_info(mem_op.mem.base)
        emit_read_vreg(lines, base_r, "R0")
        disp = int(mem_op.mem.disp)
        wb_base: Optional[int] = None
        wb_disp = 0

        if mem_op.mem.index != 0:
            idx_r, _ = _a64_reg_info(mem_op.mem.index)
            emit_read_vreg(lines, idx_r, "R1")
            if mem_op.shift.value:
                emit_shift(lines, "R1", mem_op.shift.type, mem_op.shift.value)
            lines.append("    ADDL2 R1, R0")
        elif disp != 0:
            if disp > 0:
                lines.append(f"    ADDL2 #0x{disp & 0xFFFFFFFF:X}, R0")
            else:
                lines.append(f"    SUBL2 #0x{(-disp) & 0xFFFFFFFF:X}, R0")

        if ins.writeback:
            if post_op is not None and post_op.type == A64.ARM64_OP_IMM:
                wb_base = base_r
                wb_disp = int(post_op.imm)
            else:
                emit_write_vreg(lines, base_r, "R0")

        if embedded_secs:
            lines.append("    JSB rt_xlat_addr")
        return wb_base, wb_disp

    def emit_post_wb(lines: List[str], wb_base: Optional[int], wb_disp: int) -> None:
        if wb_base is None or wb_disp == 0:
            return
        if wb_disp > 0:
            lines.append(f"    ADDL2 #0x{wb_disp & 0xFFFFFFFF:X}, {vreg_op(wb_base)}")
        else:
            lines.append(f"    SUBL2 #0x{(-wb_disp) & 0xFFFFFFFF:X}, {vreg_op(wb_base)}")

    def emit_cond_branch(lines: List[str], cc: str, target_lbl: str) -> None:
        if cc == "al":
            lines.append(f"    BRW {target_lbl}")
            return
        skip = next_lbl("cc_skip")
        if cc == "eq":
            lines.append("    MOVL R10, R0")
            lines.append("    BICL2 #0xFFFFFFFB, R0")
            lines.append(f"    BEQL {skip}")
            lines.append(f"    BRW {target_lbl}")
            lines.append(f"{skip}:")
            return
        if cc == "ne":
            lines.append("    MOVL R10, R0")
            lines.append("    BICL2 #0xFFFFFFFB, R0")
            lines.append(f"    BNEQ {skip}")
            lines.append(f"    BRW {target_lbl}")
            lines.append(f"{skip}:")
            return
        if cc == "cs":
            lines.append("    MOVL R10, R0")
            lines.append("    BICL2 #0xFFFFFFFE, R0")
            lines.append(f"    BEQL {skip}")
            lines.append(f"    BRW {target_lbl}")
            lines.append(f"{skip}:")
            return
        if cc == "cc":
            lines.append("    MOVL R10, R0")
            lines.append("    BICL2 #0xFFFFFFFE, R0")
            lines.append(f"    BNEQ {skip}")
            lines.append(f"    BRW {target_lbl}")
            lines.append(f"{skip}:")
            return
        if cc == "mi":
            lines.append("    MOVL R10, R0")
            lines.append("    BICL2 #0xFFFFFFF7, R0")
            lines.append(f"    BEQL {skip}")
            lines.append(f"    BRW {target_lbl}")
            lines.append(f"{skip}:")
            return
        if cc == "pl":
            lines.append("    MOVL R10, R0")
            lines.append("    BICL2 #0xFFFFFFF7, R0")
            lines.append(f"    BNEQ {skip}")
            lines.append(f"    BRW {target_lbl}")
            lines.append(f"{skip}:")
            return
        if cc == "vs":
            lines.append("    MOVL R10, R0")
            lines.append("    BICL2 #0xFFFFFFFD, R0")
            lines.append(f"    BEQL {skip}")
            lines.append(f"    BRW {target_lbl}")
            lines.append(f"{skip}:")
            return
        if cc == "vc":
            lines.append("    MOVL R10, R0")
            lines.append("    BICL2 #0xFFFFFFFD, R0")
            lines.append(f"    BNEQ {skip}")
            lines.append(f"    BRW {target_lbl}")
            lines.append(f"{skip}:")
            return
        # Composite conditions: hi, ls, ge, lt, gt, le via helper setting R0 = 1/0
        lines.append(f"    JSB rt_cc_{cc}")
        lines.append("    TSTL R0")
        lines.append(f"    BEQL {skip}")
        lines.append(f"    BRW {target_lbl}")
        lines.append(f"{skip}:")

    lines: List[str] = [
        f"; JANUS-AOT Native AArch64 -> DEC VAX-11/780 Recompiled Driver ({drv.name})",
        f"    .org 0x{origin:08X}",
        "vax_entry:",
        "    MOVL #vregs, R11",
        "    ; Zero virtual ARM64 register file (32 longwords)",
        "    MOVL R11, R0",
        "    MOVL #32, R1",
        "v_zero_lp:",
        "    CLRL (R0)+",
        "    DECL R1",
        "    BNEQ v_zero_lp",
        f"    MOVL #0x{VAX_UNIBUS_NE2K_BASE:08X}, B^0(R11)   ; x0 = UNIBUS DP8390 MMIO base",
        f"    MOVL #0x{VAX_RET_SENTINEL:08X}, B^120(R11)       ; lr = return sentinel",
        f"    MOVL #0x{VAX_VSTACK_TOP:08X}, B^124(R11)         ; sp = virtual ARM64 stack",
        "    CLRL R10                                         ; virtual NZCV = 0",
        f"    BRW a64_{drv.entry_va:x}",
        "",
    ]

    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        lines.append(f"a64_{va:x}: ; {mn} {ins.op_str}")

        if mn == "nop":
            lines.append("    NOP")
            continue

        if mn == "b":
            lines.append(f"    BRW a64_{ops[0].imm:x}")
            continue

        if mn == "bl":
            lines.append(f"    MOVL #0x{(va + 4) & 0xFFFFFFFF:08X}, B^120(R11)")
            lines.append(f"    BRW a64_{ops[0].imm:x}")
            continue

        if mn == "ret":
            lines.append("    BRW vax_ret_dispatch")
            continue

        if mn in _A64_BRANCH_CC:
            emit_cond_branch(lines, _A64_BRANCH_CC[mn], f"a64_{ops[0].imm:x}")
            continue

        if mn in ("cbz", "cbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_read_vreg(lines, rt, "R0")
            lines.append("    TSTL R0")
            skip = next_lbl("cbz_skip")
            lines.append(f"    {'BNEQ' if mn == 'cbz' else 'BEQL'} {skip}")
            lines.append(f"    BRW a64_{ops[1].imm:x}")
            lines.append(f"{skip}:")
            continue

        if mn in ("tbz", "tbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            bit = int(ops[1].imm)
            emit_read_vreg(lines, rt, "R0")
            mask_clear = (~(1 << bit)) & 0xFFFFFFFF
            lines.append(f"    BICL2 #0x{mask_clear:08X}, R0")
            skip = next_lbl("tbz_skip")
            lines.append(f"    {'BNEQ' if mn == 'tbz' else 'BEQL'} {skip}")
            lines.append(f"    BRW a64_{ops[2].imm:x}")
            lines.append(f"{skip}:")
            continue

        if mn in ("adrp", "adr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            imm_va = int(ops[1].imm)
            if drv.image_base <= imm_va < drv.image_base + 0x0FFFFFFF:
                mapped = (_VAX_EMBED_VA_BASE + (imm_va - drv.image_base)) & 0xFFFFFFFF
            else:
                mapped = imm_va & 0xFFFFFFFF
            lines.append(f"    MOVL #0x{mapped:08X}, R0")
            emit_write_vreg(lines, rd, "R0")
            continue

        if mn in ("mov", "movz", "movn", "mvn"):
            rd, _ = _a64_reg_info(ops[0].reg)
            src = ops[1]
            if src.type == A64.ARM64_OP_IMM:
                val = int(src.imm)
                if src.shift.type == A64.ARM64_SFT_LSL:
                    val <<= src.shift.value
                if mn in ("movn", "mvn"):
                    val = (~val) & 0xFFFFFFFF
                else:
                    val &= 0xFFFFFFFF
                lines.append(f"    MOVL #0x{val:08X}, R0")
            elif src.type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(src.reg)
                emit_read_vreg(lines, rs, "R0")
                if mn in ("movn", "mvn"):
                    lines.append("    MCOML R0, R0")
            else:
                raise _UnsupportedVaxRecompileOp(f"Unsupported {mn} operand at 0x{va:x}")
            emit_write_vreg(lines, rd, "R0")
            continue

        if mn == "movk":
            rd, _ = _a64_reg_info(ops[0].reg)
            sh = ops[1].shift.value if ops[1].shift.type == A64.ARM64_SFT_LSL else 0
            if sh < 32:
                emit_read_vreg(lines, rd, "R0")
                lines.append(f"    BICL2 #0x{(0xFFFF << sh) & 0xFFFFFFFF:08X}, R0")
                lines.append(f"    BISL2 #0x{((int(ops[1].imm) & 0xFFFF) << sh) & 0xFFFFFFFF:08X}, R0")
                emit_write_vreg(lines, rd, "R0")
            continue

        if mn in ("add", "adds", "sub", "subs"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            emit_read_vreg(lines, rn, "R0")
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                val = int(op2.imm)
                if op2.shift.type == A64.ARM64_SFT_LSL:
                    val <<= op2.shift.value
                lines.append(f"    MOVL #0x{val & 0xFFFFFFFF:08X}, R1")
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                emit_read_vreg(lines, rm, "R1")
                if op2.shift.value:
                    emit_shift(lines, "R1", op2.shift.type, op2.shift.value)
            else:
                raise _UnsupportedVaxRecompileOp(f"Unsupported {mn} op2 at 0x{va:x}")
            if mn == "add":
                lines.append("    ADDL2 R1, R0")
            elif mn == "sub":
                lines.append("    SUBL2 R1, R0")
            elif mn == "adds":
                lines.append("    JSB rt_adds32")
            else:
                lines.append("    JSB rt_subs32")
            emit_write_vreg(lines, rd, "R0")
            continue

        if mn in ("cmp", "cmn", "tst"):
            rn, _ = _a64_reg_info(ops[0].reg)
            emit_read_vreg(lines, rn, "R0")
            op1 = ops[1]
            if op1.type == A64.ARM64_OP_IMM:
                val = int(op1.imm)
                if op1.shift.type == A64.ARM64_SFT_LSL:
                    val <<= op1.shift.value
                lines.append(f"    MOVL #0x{val & 0xFFFFFFFF:08X}, R1")
            elif op1.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op1.reg)
                emit_read_vreg(lines, rm, "R1")
                if op1.shift.value:
                    emit_shift(lines, "R1", op1.shift.type, op1.shift.value)
            else:
                raise _UnsupportedVaxRecompileOp(f"Unsupported {mn} op1 at 0x{va:x}")
            if mn == "cmp":
                lines.append("    JSB rt_subs32")
            elif mn == "cmn":
                lines.append("    JSB rt_adds32")
            else:
                lines.append("    JSB rt_tst32")
            continue

        if mn in ("and", "ands", "orr", "eor", "bic"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            emit_read_vreg(lines, rn, "R0")
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                lines.append(f"    MOVL #0x{int(op2.imm) & 0xFFFFFFFF:08X}, R1")
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                emit_read_vreg(lines, rm, "R1")
                if op2.shift.value:
                    emit_shift(lines, "R1", op2.shift.type, op2.shift.value)
            else:
                raise _UnsupportedVaxRecompileOp(f"Unsupported {mn} op2 at 0x{va:x}")
            if mn == "orr":
                lines.append("    BISL2 R1, R0")
            elif mn == "eor":
                lines.append("    XORL2 R1, R0")
            elif mn == "bic":
                lines.append("    BICL2 R1, R0")
            elif mn == "and":
                lines.append("    MCOML R1, R1")
                lines.append("    BICL2 R1, R0")
            else:  # ands
                lines.append("    JSB rt_tst32")
            emit_write_vreg(lines, rd, "R0")
            continue

        if mn == "mul":
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            rm, _ = _a64_reg_info(ops[2].reg)
            emit_read_vreg(lines, rn, "R0")
            emit_read_vreg(lines, rm, "R1")
            lines.append("    MULL2 R1, R0")
            emit_write_vreg(lines, rd, "R0")
            continue

        if mn in ("lsl", "lsr", "asr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            emit_read_vreg(lines, rn, "R0")
            if ops[2].type == A64.ARM64_OP_IMM:
                sh = int(ops[2].imm) & 31
                sft = {"lsl": A64.ARM64_SFT_LSL, "lsr": A64.ARM64_SFT_LSR, "asr": A64.ARM64_SFT_ASR}[mn]
                emit_shift(lines, "R0", sft, sh)
            else:
                raise _UnsupportedVaxRecompileOp(f"Register-count {mn} at 0x{va:x}")
            emit_write_vreg(lines, rd, "R0")
            continue

        if mn in ("uxtb", "uxth"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            emit_read_vreg(lines, rn, "R0")
            lines.append(f"    BICL2 #0x{0xFFFFFF00 if mn == 'uxtb' else 0xFFFF0000:08X}, R0")
            emit_write_vreg(lines, rd, "R0")
            continue

        # Single Loads: ldr, ldrb, ldrh, ldur, ldurb, ldurh
        if mn in ("ldr", "ldrb", "ldrh", "ldur", "ldurb", "ldurh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_base, wb_disp = emit_mem_ea(lines, ins, ops[1], post_op)
            if mn in ("ldrb", "ldurb"):
                lines.append("    MOVZBL (R0), R2")
            elif mn in ("ldrh", "ldurh"):
                lines.append("    MOVZWL (R0), R2")
            else:
                lines.append("    MOVL (R0), R2")
            emit_write_vreg(lines, rt, "R2")
            emit_post_wb(lines, wb_base, wb_disp)
            continue

        # Single Stores: str, strb, strh, stur, sturb, sturh
        if mn in ("str", "strb", "strh", "stur", "sturb", "sturh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            post_op = ops[2] if len(ops) >= 3 else None
            wb_base, wb_disp = emit_mem_ea(lines, ins, ops[1], post_op)
            emit_read_vreg(lines, rt, "R2")
            if mn in ("strb", "sturb"):
                lines.append("    MOVB R2, (R0)")
            elif mn in ("strh", "sturh"):
                lines.append("    MOVW R2, (R0)")
            else:
                lines.append("    MOVL R2, (R0)")
            emit_post_wb(lines, wb_base, wb_disp)
            continue

        # Pair Loads / Stores: ldp, stp
        if mn in ("ldp", "stp"):
            r1, rw = _a64_reg_info(ops[0].reg)
            r2, _ = _a64_reg_info(ops[1].reg)
            step = 8 if rw == 64 else 4
            post_op = ops[3] if len(ops) >= 4 else None
            wb_base, wb_disp = emit_mem_ea(lines, ins, ops[2], post_op)
            if mn == "ldp":
                lines.append("    MOVL (R0), R2")
                emit_write_vreg(lines, r1, "R2")
                lines.append(f"    MOVL B^{step}(R0), R2")
                emit_write_vreg(lines, r2, "R2")
            else:
                emit_read_vreg(lines, r1, "R2")
                lines.append("    MOVL R2, (R0)")
                emit_read_vreg(lines, r2, "R2")
                lines.append(f"    MOVL R2, B^{step}(R0)")
            emit_post_wb(lines, wb_base, wb_disp)
            continue

        raise _UnsupportedVaxRecompileOp(f"Unsupported ARM64 instruction at 0x{va:x}: {mn} {ins.op_str}")

    # Return dispatcher for AArch64 `ret`
    lines.append("")
    lines.append("vax_ret_dispatch:")
    lines.append("    MOVL B^120(R11), R0")
    for rva in sorted(call_returns):
        sk = next_lbl("ret_skip")
        lines.append(f"    CMPL R0, #0x{rva & 0xFFFFFFFF:08X}")
        lines.append(f"    BNEQ {sk}")
        lines.append(f"    BRW a64_{rva:x}")
        lines.append(f"{sk}:")
    lines.append("    MOVL B^0(R11), R0             ; return x0 in VAX R0")
    lines.append("    RSB")
    lines.append("")

    # Compact VAX-11/780 runtime helpers for AArch64 NZCV & embedded section translation
    lines.append("; Virtual ARM64 NZCV helpers (R10: N=8, Z=4, V=2, C=1)")
    lines.append("rt_subs32:")
    lines.append("    ; Compute R0 = R0 - R1 and record ARM64 NZCV (C=1 if R0 >=u R1) into R10")
    lines.append("    MOVL R0, R3                   ; save minuend a")
    lines.append("    MOVL R1, R4                   ; save subtrahend b")
    lines.append("    CLRL R10")
    lines.append("    CMPL R3, R4")
    lines.append("    BLSSU rt_sub_nc")
    lines.append("    BISL2 #1, R10                 ; ARM64 C = (a >=u b)")
    lines.append("rt_sub_nc:")
    lines.append("    SUBL2 R4, R0                  ; R0 = a - b")
    lines.append("    BVC rt_sub_nv")
    lines.append("    BISL2 #2, R10                 ; V")
    lines.append("rt_sub_nv:")
    lines.append("    TSTL R0")
    lines.append("    BNEQ rt_sub_nz")
    lines.append("    BISL2 #4, R10                 ; Z")
    lines.append("rt_sub_nz:")
    lines.append("    BGEQ rt_sub_nn")
    lines.append("    BISL2 #8, R10                 ; N")
    lines.append("rt_sub_nn:")
    lines.append("    RSB")
    lines.append("")

    lines.append("rt_adds32:")
    lines.append("    CLRL R10")
    lines.append("    ADDL2 R1, R0")
    lines.append("    BGEQU rt_add_nc")
    lines.append("    BISL2 #1, R10                 ; C")
    lines.append("rt_add_nc:")
    lines.append("    BVC rt_add_nv")
    lines.append("    BISL2 #2, R10                 ; V")
    lines.append("rt_add_nv:")
    lines.append("    TSTL R0")
    lines.append("    BNEQ rt_add_nz")
    lines.append("    BISL2 #4, R10                 ; Z")
    lines.append("rt_add_nz:")
    lines.append("    BGEQ rt_add_nn")
    lines.append("    BISL2 #8, R10                 ; N")
    lines.append("rt_add_nn:")
    lines.append("    RSB")
    lines.append("")

    lines.append("rt_tst32:")
    lines.append("    MCOML R1, R3")
    lines.append("    BICL2 R3, R0                  ; R0 = R0 & R1")
    lines.append("    CLRL R10")
    lines.append("    TSTL R0")
    lines.append("    BNEQ rt_tst_nz")
    lines.append("    BISL2 #4, R10                 ; Z")
    lines.append("rt_tst_nz:")
    lines.append("    BGEQ rt_tst_nn")
    lines.append("    BISL2 #8, R10                 ; N")
    lines.append("rt_tst_nn:")
    lines.append("    RSB")
    lines.append("")

    # Composite ARM64 condition helpers (hi, ls, ge, lt, gt, le) -> R0 = 1 if true else 0
    lines.append("rt_cc_hi:")  # C==1 && Z==0
    lines.append("    CLRL R0")
    lines.append("    MOVL R10, R1")
    lines.append("    BICL2 #0xFFFFFFFA, R1         ; keep Z(4) | C(1)")
    lines.append("    CMPL R1, #1")
    lines.append("    BNEQ rt_cc_hi_f")
    lines.append("    MOVL #1, R0")
    lines.append("rt_cc_hi_f:")
    lines.append("    RSB")
    lines.append("rt_cc_ls:")  # !(C==1 && Z==0)
    lines.append("    JSB rt_cc_hi")
    lines.append("    XORL2 #1, R0")
    lines.append("    RSB")
    lines.append("rt_cc_lt:")  # N != V
    lines.append("    MOVL R10, R1")
    lines.append("    ASHL #0xFD, R1, R1            ; N>>3 in bit 0")
    lines.append("    MOVL R10, R2")
    lines.append("    ASHL #0xFF, R2, R2            ; V>>1 in bit 0")
    lines.append("    XORL2 R2, R1")
    lines.append("    BICL2 #0xFFFFFFFE, R1")
    lines.append("    MOVL R1, R0")
    lines.append("    RSB")
    lines.append("rt_cc_ge:")  # N == V
    lines.append("    JSB rt_cc_lt")
    lines.append("    XORL2 #1, R0")
    lines.append("    RSB")
    lines.append("rt_cc_le:")  # Z==1 || (N != V)
    lines.append("    JSB rt_cc_lt")
    lines.append("    MOVL R10, R1")
    lines.append("    BICL2 #0xFFFFFFFB, R1")
    lines.append("    BEQL rt_cc_le_done")
    lines.append("    MOVL #1, R0")
    lines.append("rt_cc_le_done:")
    lines.append("    RSB")
    lines.append("rt_cc_gt:")  # !(Z==1 || N!=V)
    lines.append("    JSB rt_cc_le")
    lines.append("    XORL2 #1, R0")
    lines.append("    RSB")
    lines.append("")

    if embedded_secs:
        lines.append("rt_xlat_addr:")
        for idx, (tag_start, tag_end, _raw, sec_lbl) in enumerate(embedded_secs):
            nxt = f"rt_xlat_n{idx}"
            lines.append(f"    CMPL R0, #0x{tag_start:08X}")
            lines.append(f"    BLSSU {nxt}")
            lines.append(f"    CMPL R0, #0x{tag_end:08X}")
            lines.append(f"    BGEQU {nxt}")
            lines.append(f"    SUBL2 #0x{tag_start:08X}, R0")
            lines.append(f"    ADDL2 #{sec_lbl}, R0")
            lines.append("    RSB")
            lines.append(f"{nxt}:")
        lines.append("    RSB")
        lines.append("")

    # Data section: virtual ARM64 register file + embedded .rodata/.data sections
    lines.append("    .align 4")
    lines.append("data_start:")
    lines.append("vregs:")
    lines.append("    .space 128")
    for _ts, _te, raw_bytes, sec_lbl in embedded_secs:
        lines.append("    .align 4")
        lines.append(f"{sec_lbl}:")
        for i in range(0, len(raw_bytes), 16):
            chunk = raw_bytes[i : i + 16]
            lines.append("    .byte " + ", ".join(f"0x{b:02X}" for b in chunk))

    return "\n".join(lines) + "\n"


def _build_vax_stub_asm(reason: str, *, origin: int) -> str:
    safe_reason = re.sub(r"[^\x20-\x7E]", " ", reason)[:120]
    return f"""; JANUS-AOT DEC VAX-11/780 Portable Envelope Stub
; Direct native VAX recompilation unavailable: {safe_reason}
    .org 0x{origin:08X}
vax_entry:
    MOVL #0xFFFFFFED, R0          ; -19 (-ENODEV)
    RSB
    .align 4
data_start:
    .long 0x00000107
"""


def _sanitize_ident(name: str) -> str:
    out = re.sub(r"[^A-Za-z0-9_]", "_", name.lower()).strip("_")
    if not out or out[0].isdigit():
        out = "vax_" + out
    return out


def _extract_source_driver_and_c(
    src: Union[LoadedDriver, LiftResult],
) -> Tuple[Optional[LoadedDriver], str, str, str]:
    if isinstance(src, LoadedDriver):
        drv = src
        if drv.arch == "arm64":
            c_src = lift_arm64_driver(drv, strict=False).c_source
        elif drv.arch == "vax":
            c_src = lift_vax_driver(drv, strict=False).c_source
        else:
            c_src = f"/* Portable JANUS-AOT C source envelope for {drv.name} ({drv.arch}) */\n"
        return drv, drv.arch, drv.name, c_src

    raw_drv = getattr(src, "raw_driver", None)
    if isinstance(raw_drv, LoadedDriver):
        return raw_drv, raw_drv.arch, raw_drv.name, src.c_source
    return None, src.arch, src.driver_name, src.c_source


def build_vax_target(
    src: Union[LoadedDriver, LiftResult],
    target: str = "vax_bsd43_aout",
    out_dir: Union[str, Path] = ".",
) -> VaxTargetAudit:
    """Recompile a driver into 4.3BSD VAX `0407` `a.out` (`vax_bsd43_aout`) or OpenVMS VAX `.EXE` (`openvms_vax_exe`).

    Directly compiles AArch64 hardware-register drivers into native DEC VAX-11/780
    machine code (`native_vax_recompiled=True`); falls back cleanly to a valid VAX
    portable envelope + lifted C (`native_vax_recompiled=False`) for arbitrary
    non-ARM64 or import-heavy `LiftResult` inputs.
    """
    if target not in ("vax_bsd43_aout", "openvms_vax_exe"):
        raise ValueError(f"Unsupported VAX target {target!r} (expected 'vax_bsd43_aout' or 'openvms_vax_exe')")

    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_source = _extract_source_driver_and_c(src)
    pfx = _sanitize_ident(drv_name)

    is_vms = target == "openvms_vax_exe"
    origin = VMS_VAX_DEFAULT_BASE if is_vms else 0
    ext = ".exe" if is_vms else ".out"
    fmt_name = "VMS_VAX_EXE" if is_vms else "VAX_AOUT"

    out_path = od / f"{pfx}_{target}{ext}"
    c_path = od / f"{pfx}_{target}.c"
    asm_path = od / f"{pfx}_{target}.s"
    c_path.write_text(c_source, encoding="utf-8")

    native_recompiled = False
    reason = ""
    errors: List[str] = []
    asm_src = ""
    raw_img = b""
    labels: Dict[str, int] = {}

    if drv is not None and drv.arch == "arm64":
        try:
            asm_src = _translate_arm64_to_vax_asm(drv, origin=origin)
            raw_img, labels = assemble_vax(asm_src, origin=origin)
            native_recompiled = True
        except _UnsupportedVaxRecompileOp as exc:
            reason = str(exc)
    else:
        reason = (
            f"source arch {src_arch!r} is outside direct AArch64->VAX recompiler scope"
            if drv is not None
            else "LiftResult did not carry raw LoadedDriver bytes for direct AArch64->VAX recompilation"
        )

    if not native_recompiled:
        asm_src = _build_vax_stub_asm(reason, origin=origin)
        raw_img, labels = assemble_vax(asm_src, origin=origin)

    data_off = labels.get("data_start", origin + len(raw_img)) - origin
    text_sec = raw_img[:data_off]
    data_sec = raw_img[data_off:]
    entry_va = labels.get("vax_entry", origin)

    if is_vms:
        bin_bytes = package_openvms_vax_exe(text_sec, data_sec, base_va=origin, entry_va=entry_va)
        magic = struct.unpack_from("<H", bin_bytes, 0x0A)[0]
        try:
            parse_openvms_vax_exe(bin_bytes, name=out_path.name)
        except ValueError as exc:
            errors.append(str(exc))
    else:
        bin_bytes = package_vax_bsd43_aout(text_sec, data_sec, entry=entry_va)
        magic = struct.unpack_from("<I", bin_bytes, 0)[0]
        try:
            parse_vax_bsd43_aout(bin_bytes, name=out_path.name)
        except ValueError as exc:
            errors.append(str(exc))

    asm_path.write_text(asm_src, encoding="utf-8")
    out_path.write_bytes(bin_bytes)

    activation_note = (
        f"Native DEC VAX-11/780 machine code recompiled directly from {src_arch} into "
        f"{fmt_name} ({len(text_sec)} B .text + {len(data_sec)} B .data, UNIBUS I/O @ 0x20000300)."
        if native_recompiled
        else f"Portable {fmt_name} envelope + lifted C emitted ({reason})."
    )

    return VaxTargetAudit(
        path=str(out_path),
        target=target,
        source_arch=src_arch,
        format=fmt_name,
        size_bytes=len(bin_bytes),
        sha256=hashlib.sha256(bin_bytes).hexdigest(),
        native_vax_recompiled=native_recompiled,
        magic=magic,
        c_source_path=str(c_path),
        asm_source_path=str(asm_path),
        activation_note=activation_note,
        valid=(len(errors) == 0),
        errors=errors,
    )


# ============================================================================
# 10. End-to-End Bidirectional DEC VAX Reversibility Verifier
# ============================================================================

def verify_vax_reversible() -> Dict[str, Any]:
    """Verify DEC VAX-11/780 (CPU ISA #20) end-to-end across all formats, legs, and controls."""
    from .pdp11_unix_reversible import (
        SENTINEL_MODERN_TO_PDP11V7,
        build_modern_arm64_unix_ne2000_drv,
        expected_modern_arm64_arp_frame,
    )

    exp_bsd = expected_vax_bsd43_arp_frame()
    exp_vms = expected_openvms_vax_arp_frame()
    exp_mod = expected_modern_arm64_arp_frame()

    # 1. 8-Case Differential/Semantic Certifier + Mutation Control
    cert_ok = certify_vax_semantics(inject_mutation=False)
    cert_mut = certify_vax_semantics(inject_mutation=True)
    cert_ok.mutation_caught = cert_mut.cases_failed > 0
    cert_passed = (
        cert_ok.cases_tested == 8
        and cert_ok.cases_passed == 8
        and cert_ok.cases_failed == 0
        and cert_ok.mutation_caught
    )

    # 2. Authentic 4.3BSD VAX a.out sample (live RefCPU + Apple Silicon ARM64 + absent + mutated)
    bsd_raw = build_vax_bsd43_ne2000_aout(mutate_break_io=False)
    bsd_drv = parse_vax_bsd43_aout(bsd_raw, name="bsd43_vax_ne2k.out")
    bsd_lift = lift_vax_driver(bsd_drv, prefix="bsd43_vax", strict=True)
    bsd_ref = _run_vax_driver_on_ref_cpu(bsd_drv, card_present=True)
    bsd_ref_abs = _run_vax_driver_on_ref_cpu(bsd_drv, card_present=False)
    bsd_arm64 = _compile_and_run_arm64_harness(bsd_lift, card_present=True)
    bsd_arm64_abs = _compile_and_run_arm64_harness(bsd_lift, card_present=False)

    bsd_mut_raw = build_vax_bsd43_ne2000_aout(mutate_break_io=True)
    bsd_mut_drv = parse_vax_bsd43_aout(bsd_mut_raw, name="bsd43_vax_ne2k_mut.out")
    bsd_mut_lift = lift_vax_driver(bsd_mut_drv, prefix="bsd43_vax_mut", strict=True)
    bsd_mut_arm64 = _compile_and_run_arm64_harness(bsd_mut_lift, card_present=True)

    bsd_sample_ok = (
        bsd_drv.fmt == "VAX_AOUT"
        and bsd_drv.arch == "vax"
        and len(bsd_lift.unsupported) == 0
        and bsd_ref["fault"] == 0 and bsd_ref["halt_flag"] == 0
        and bsd_ref["r0"] == 60 and bsd_ref["tx_frames_raw"] == [exp_bsd]
        and bsd_ref_abs["r0"] == VAX_ENODEV_RET and bsd_ref_abs["tx_frame_count"] == 0
        and bsd_arm64["fault"] == 0 and bsd_arm64["bus_faults"] == 0 and bsd_arm64["bus_traps"] == 0
        and bsd_arm64["halt_flag"] == 0 and bsd_arm64["r0"] == 60
        and bsd_arm64["init_regs_match"] and bsd_arm64["tx_kicked"]
        and bsd_arm64["tx_frame_raw"] == exp_bsd
        and VAX_BSD43_ARP_SENTINEL in bsd_arm64["tx_frame_raw"]
        and bsd_arm64_abs["r0"] == VAX_ENODEV_RET and bsd_arm64_abs["tx_count"] == 0
        and not bsd_mut_arm64["tx_kicked"] and bsd_mut_arm64["tx_count"] == 0
    )

    # 3. Authentic OpenVMS VAX .EXE sample (live RefCPU + Apple Silicon ARM64 + absent + mutated)
    vms_raw = build_openvms_vax_ne2000_exe(mutate_break_io=False)
    vms_drv = parse_openvms_vax_exe(vms_raw, name="openvms_vax_ne2k.exe")
    vms_lift = lift_vax_driver(vms_drv, prefix="vms_vax", strict=True)
    vms_ref = _run_vax_driver_on_ref_cpu(vms_drv, card_present=True)
    vms_ref_abs = _run_vax_driver_on_ref_cpu(vms_drv, card_present=False)
    vms_arm64 = _compile_and_run_arm64_harness(vms_lift, card_present=True)
    vms_arm64_abs = _compile_and_run_arm64_harness(vms_lift, card_present=False)

    vms_mut_raw = build_openvms_vax_ne2000_exe(mutate_break_io=True)
    vms_mut_drv = parse_openvms_vax_exe(vms_mut_raw, name="openvms_vax_ne2k_mut.exe")
    vms_mut_lift = lift_vax_driver(vms_mut_drv, prefix="vms_vax_mut", strict=True)
    vms_mut_arm64 = _compile_and_run_arm64_harness(vms_mut_lift, card_present=True)

    vms_sample_ok = (
        vms_drv.fmt == "VMS_VAX_EXE"
        and vms_drv.arch == "vax"
        and len(vms_lift.unsupported) == 0
        and vms_ref["fault"] == 0 and vms_ref["halt_flag"] == 0
        and vms_ref["r0"] == 60 and vms_ref["tx_frames_raw"] == [exp_vms]
        and vms_ref_abs["r0"] == VAX_ENODEV_RET and vms_ref_abs["tx_frame_count"] == 0
        and vms_arm64["fault"] == 0 and vms_arm64["bus_faults"] == 0 and vms_arm64["bus_traps"] == 0
        and vms_arm64["halt_flag"] == 0 and vms_arm64["r0"] == 60
        and vms_arm64["init_regs_match"] and vms_arm64["tx_kicked"]
        and vms_arm64["tx_frame_raw"] == exp_vms
        and VAX_OPENVMS_ARP_SENTINEL in vms_arm64["tx_frame_raw"]
        and vms_arm64_abs["r0"] == VAX_ENODEV_RET and vms_arm64_abs["tx_count"] == 0
        and not vms_mut_arm64["tx_kicked"] and vms_mut_arm64["tx_count"] == 0
    )

    # 4 & 5. Modern ARM64 -> 4.3BSD VAX a.out & OpenVMS VAX .EXE native recompilation + roundtrip
    with tempfile.TemporaryDirectory(prefix="janus_vax_recomp_") as td:
        od = Path(td)
        mod_raw = build_modern_arm64_unix_ne2000_drv(mutate_break_io=False)
        mod_drv = load_driver_bytes(mod_raw, name="modern_arm64_ne2k")
        mod_mut_raw = build_modern_arm64_unix_ne2000_drv(mutate_break_io=True)
        mod_mut_drv = load_driver_bytes(mod_mut_raw, name="modern_arm64_ne2k_mut")

        # 4a. Modern ARM64 -> 4.3BSD VAX a.out
        bsd_audit = build_vax_target(mod_drv, target="vax_bsd43_aout", out_dir=od / "bsd")
        bsd_rt_drv = parse_vax_bsd43_aout(Path(bsd_audit.path).read_bytes(), name="rt_bsd43.out")
        bsd_rt_lift = lift_vax_driver(bsd_rt_drv, prefix="rt_bsd43", strict=True)
        bsd_rt_ref = _run_vax_driver_on_ref_cpu(bsd_rt_drv, card_present=True)
        bsd_rt_ref_abs = _run_vax_driver_on_ref_cpu(bsd_rt_drv, card_present=False)
        bsd_rt_arm64 = _compile_and_run_arm64_harness(bsd_rt_lift, card_present=True)
        bsd_rt_arm64_abs = _compile_and_run_arm64_harness(bsd_rt_lift, card_present=False)

        bsd_mut_audit = build_vax_target(mod_mut_drv, target="vax_bsd43_aout", out_dir=od / "bsd_mut")
        bsd_mut_rt_drv = parse_vax_bsd43_aout(Path(bsd_mut_audit.path).read_bytes(), name="rt_bsd43_mut.out")
        bsd_mut_rt_ref = _run_vax_driver_on_ref_cpu(bsd_mut_rt_drv, card_present=True)

        arm64_to_bsd_ok = (
            bsd_audit.valid
            and bsd_audit.native_vax_recompiled
            and bsd_audit.magic == VAX_AOUT_OMAGIC
            and len(bsd_rt_lift.unsupported) == 0
            and bsd_rt_ref["fault"] == 0 and bsd_rt_ref["r0"] == 60
            and bsd_rt_ref["tx_frames_raw"] == [exp_mod]
            and bsd_rt_ref_abs["r0"] == 0xFFFF and bsd_rt_ref_abs["tx_frame_count"] == 0
            and bsd_rt_arm64["fault"] == 0 and bsd_rt_arm64["bus_faults"] == 0 and bsd_rt_arm64["bus_traps"] == 0
            and bsd_rt_arm64["r0"] == 60 and bsd_rt_arm64["init_regs_match"] and bsd_rt_arm64["tx_kicked"]
            and bsd_rt_arm64["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in bsd_rt_arm64["tx_frame_raw"]
            and bsd_rt_arm64_abs["r0"] == 0xFFFF and bsd_rt_arm64_abs["tx_count"] == 0
            and bsd_mut_audit.native_vax_recompiled
            and not bsd_mut_rt_ref["tx_kicked"] and bsd_mut_rt_ref["tx_frame_count"] == 0
        )

        # 4b. Modern ARM64 -> OpenVMS VAX .EXE
        vms_audit = build_vax_target(mod_drv, target="openvms_vax_exe", out_dir=od / "vms")
        vms_rt_drv = parse_openvms_vax_exe(Path(vms_audit.path).read_bytes(), name="rt_openvms.exe")
        vms_rt_lift = lift_vax_driver(vms_rt_drv, prefix="rt_vms", strict=True)
        vms_rt_ref = _run_vax_driver_on_ref_cpu(vms_rt_drv, card_present=True)
        vms_rt_arm64 = _compile_and_run_arm64_harness(vms_rt_lift, card_present=True)
        vms_rt_arm64_abs = _compile_and_run_arm64_harness(vms_rt_lift, card_present=False)

        arm64_to_vms_ok = (
            vms_audit.valid
            and vms_audit.native_vax_recompiled
            and vms_audit.magic == VMS_IHD_MAJORID
            and len(vms_rt_lift.unsupported) == 0
            and vms_rt_ref["fault"] == 0 and vms_rt_ref["r0"] == 60
            and vms_rt_ref["tx_frames_raw"] == [exp_mod]
            and vms_rt_arm64["fault"] == 0 and vms_rt_arm64["bus_faults"] == 0 and vms_rt_arm64["bus_traps"] == 0
            and vms_rt_arm64["r0"] == 60 and vms_rt_arm64["init_regs_match"] and vms_rt_arm64["tx_kicked"]
            and vms_rt_arm64["tx_frame_raw"] == exp_mod
            and vms_rt_arm64_abs["r0"] == 0xFFFF and vms_rt_arm64_abs["tx_count"] == 0
        )

        # 4c. Portable fallback envelope check (non-ARM64 LiftResult)
        fb_audit = build_vax_target(bsd_lift, target="vax_bsd43_aout", out_dir=od / "fallback")
        fallback_ok = fb_audit.valid and (not fb_audit.native_vax_recompiled)

    # 6. Corrupt magic mutation controls fail closed
    corrupt_aout_caught = False
    try:
        bad_aout = b"\xDE\xAD\xBE\xEF" + bsd_raw[4:]
        parse_vax_bsd43_aout(bad_aout, name="corrupt.out")
    except ValueError:
        corrupt_aout_caught = True

    corrupt_vms_caught = False
    try:
        bad_vms = bytearray(vms_raw)
        bad_vms[0x0A] = 0xFF
        bad_vms[0x0B] = 0xFF
        parse_openvms_vax_exe(bytes(bad_vms), name="corrupt.exe")
    except ValueError:
        corrupt_vms_caught = True

    # 7. Strict-mode unknown opcode fail-closed check
    strict_fail_closed = False
    try:
        bad_code_drv = parse_vax_bsd43_aout(package_vax_bsd43_aout(b"\xFF\xFF", entry=0), name="bad_op.out")
        lift_vax_driver(bad_code_drv, prefix="bad_op", strict=True)
    except UnsupportedInstructionError:
        strict_fail_closed = True

    controls_ok = corrupt_aout_caught and corrupt_vms_caught and strict_fail_closed and fallback_ok
    all_passed = bool(cert_passed and bsd_sample_ok and vms_sample_ok and arm64_to_bsd_ok and arm64_to_vms_ok and controls_ok)

    return {
        "all_passed": all_passed,
        "rosetta_disabled": os.environ.get("JANUS_NO_ROSETTA") == "1",
        "certify_vax_semantics": {
            "passed": cert_passed,
            **asdict(cert_ok),
            "mutation_cases_failed": cert_mut.cases_failed,
        },
        "bsd43_vax_aout_sample": {
            "passed": bsd_sample_ok,
            "size_bytes": len(bsd_raw),
            "blocks_lifted": bsd_lift.block_count,
            "insns_lifted": bsd_lift.insn_count,
            "unsupported_count": len(bsd_lift.unsupported),
            "ref_r0": bsd_ref["r0"],
            "arm64_r0": bsd_arm64["r0"],
            "arm64_faults": bsd_arm64["fault"] + bsd_arm64["bus_faults"],
            "arm64_frame_len": bsd_arm64["tx_len"],
            "sentinel_verified": VAX_BSD43_ARP_SENTINEL in bsd_arm64["tx_frame_raw"],
            "absent_nic_r0": bsd_arm64_abs["r0"],
            "absent_nic_tx_count": bsd_arm64_abs["tx_count"],
            "mutated_tx_count": bsd_mut_arm64["tx_count"],
        },
        "openvms_vax_exe_sample": {
            "passed": vms_sample_ok,
            "size_bytes": len(vms_raw),
            "blocks_lifted": vms_lift.block_count,
            "insns_lifted": vms_lift.insn_count,
            "unsupported_count": len(vms_lift.unsupported),
            "ref_r0": vms_ref["r0"],
            "arm64_r0": vms_arm64["r0"],
            "arm64_faults": vms_arm64["fault"] + vms_arm64["bus_faults"],
            "arm64_frame_len": vms_arm64["tx_len"],
            "sentinel_verified": VAX_OPENVMS_ARP_SENTINEL in vms_arm64["tx_frame_raw"],
            "absent_nic_r0": vms_arm64_abs["r0"],
            "absent_nic_tx_count": vms_arm64_abs["tx_count"],
            "mutated_tx_count": vms_mut_arm64["tx_count"],
        },
        "arm64_to_vax_bsd43_roundtrip": {
            "passed": arm64_to_bsd_ok,
            "emitted_size_bytes": bsd_audit.size_bytes,
            "native_vax_recompiled": bsd_audit.native_vax_recompiled,
            "blocks_lifted": bsd_rt_lift.block_count,
            "insns_lifted": bsd_rt_lift.insn_count,
            "unsupported_count": len(bsd_rt_lift.unsupported),
            "ref_r0": bsd_rt_ref["r0"],
            "arm64_r0": bsd_rt_arm64["r0"],
            "arm64_faults": bsd_rt_arm64["fault"] + bsd_rt_arm64["bus_faults"],
            "bit_exact_roundtrip": bsd_rt_arm64["tx_frame_raw"] == exp_mod,
            "absent_nic_tx_count": bsd_rt_arm64_abs["tx_count"],
            "mutated_tx_count": bsd_mut_rt_ref["tx_frame_count"],
        },
        "arm64_to_openvms_vax_roundtrip": {
            "passed": arm64_to_vms_ok,
            "emitted_size_bytes": vms_audit.size_bytes,
            "native_vax_recompiled": vms_audit.native_vax_recompiled,
            "blocks_lifted": vms_rt_lift.block_count,
            "insns_lifted": vms_rt_lift.insn_count,
            "unsupported_count": len(vms_rt_lift.unsupported),
            "ref_r0": vms_rt_ref["r0"],
            "arm64_r0": vms_rt_arm64["r0"],
            "arm64_faults": vms_rt_arm64["fault"] + vms_rt_arm64["bus_faults"],
            "bit_exact_roundtrip": vms_rt_arm64["tx_frame_raw"] == exp_mod,
            "absent_nic_tx_count": vms_rt_arm64_abs["tx_count"],
        },
        "negative_and_fallback_controls": {
            "passed": controls_ok,
            "corrupt_aout_magic_caught": corrupt_aout_caught,
            "corrupt_vms_magic_caught": corrupt_vms_caught,
            "strict_unknown_opcode_caught": strict_fail_closed,
            "portable_fallback_valid": fallback_ok,
        },
    }


__all__ = [
    "VAX_C",
    "VAX_V",
    "VAX_Z",
    "VAX_N",
    "VAX_CC_MASK",
    "VAX_RET_SENTINEL",
    "VAX_AOUT_OMAGIC",
    "VAX_AOUT_NMAGIC",
    "VAX_AOUT_ZMAGIC",
    "VMS_IHD_MAJORID",
    "VMS_IHD_MINORID",
    "VMS_IHD_IMGTYPE_EXE",
    "VMS_VAX_DEFAULT_BASE",
    "VMS_VAX_IMAGE_ID",
    "VAX_UNIBUS_NE2K_BASE",
    "VAX_DP8390_CR",
    "VAX_DP8390_PSTART",
    "VAX_DP8390_PSTOP",
    "VAX_DP8390_BNRY",
    "VAX_DP8390_TPSR",
    "VAX_DP8390_TBCR0",
    "VAX_DP8390_TBCR1",
    "VAX_DP8390_ISR",
    "VAX_DP8390_RSAR0",
    "VAX_DP8390_RSAR1",
    "VAX_DP8390_RBCR0",
    "VAX_DP8390_RBCR1",
    "VAX_DP8390_RCR",
    "VAX_DP8390_TCR",
    "VAX_DP8390_DCR",
    "VAX_DP8390_DATA",
    "VAX_BSD43_ARP_MAC",
    "VAX_BSD43_ARP_SENTINEL",
    "VAX_OPENVMS_ARP_MAC",
    "VAX_OPENVMS_ARP_SENTINEL",
    "VAX_REG_NAMES",
    "VAX_RUNTIME_C",
    "VAX_BRANCH_OPS",
    "VAX_OPCODE_TABLE",
    "DecodedVaxOperand",
    "DecodedVaxInsn",
    "decode_vax_insn",
    "discover_vax_blocks",
    "lift_vax_driver",
    "VaxAsm",
    "assemble_vax",
    "VaxRefTrace",
    "VaxRefCPU",
    "package_vax_bsd43_aout",
    "parse_vax_bsd43_aout",
    "package_openvms_vax_exe",
    "parse_openvms_vax_exe",
    "expected_vax_bsd43_arp_frame",
    "expected_openvms_vax_arp_frame",
    "build_vax_bsd43_ne2000_aout",
    "build_openvms_vax_ne2000_exe",
    "VaxUnibusDp8390Model",
    "certify_vax_semantics",
    "VaxTargetAudit",
    "build_vax_target",
    "verify_vax_reversible",
]


if __name__ == "__main__":
    summary = verify_vax_reversible()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["all_passed"] else 1)
