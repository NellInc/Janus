"""Clean-room DEC PDP-11 (`arch="pdp11"`) Basic-Block-to-C Lifter, Two-Pass Assembler,
1975 Research Unix V7 `a.out` Packager, UNIBUS DP8390/NE2000 Driver Builder, and
Independent Pure-Python Reference CPU Interpreter for JANUS-AOT.

Lifts 1975 Research Unix V6/V7 and 2.11BSD DEC PDP-11 `a.out` binaries
(`fmt="PDP11_AOUT"`, `arch="pdp11"`) into portable, freestanding, warning-free C with:
  - All 8 DEC PDP-11 addressing modes (`0`: Rn, `1`: (Rn), `2`: (Rn)+ / `#imm`,
    `3`: @(Rn)+ / `@#abs`, `4`: -(Rn), `5`: @-(Rn), `6`: X(Rn) / PC-relative,
    `7`: @X(Rn) / PC-relative deferred) with authentic byte-mode increment rules
    (`R6=SP` and `R7=PC` always step by +/-2 even in byte operations; `R0..R5`
    step by +/-1 in byte operations, +/-2 in deferred/word operations; `MOVB`
    sign-extends to 16 bits on register destinations while other byte ops
    preserve the high register byte)
  - Full core + EIS instruction coverage:
      * Double-operand: `MOV`, `MOVB`, `CMP`, `CMPB`, `BIT`, `BITB`, `BIC`,
        `BICB`, `BIS`, `BISB`, `ADD`, `SUB`
      * Single-operand: `CLR/CLRB`, `COM/COMB`, `INC/INCB`, `DEC/DECB`,
        `NEG/NEGB`, `ADC/ADCB`, `SBC/SBCB`, `TST/TSTB`, `ROR/RORB`, `ROL/ROLB`,
        `ASR/ASRB`, `ASL/ASLB`, `SWAB`, `SXT`, `JMP`
      * Extended / EIS: `XOR`, `SOB`, `ASH`, `MUL`, `DIV`
      * All 15 branch opcodes (17 mnemonics with aliases): `BR`, `BNE`, `BEQ`, `BGE`, `BLT`, `BGT`, `BLE`,
        `BPL`, `BMI`, `BHI`, `BLOS`, `BVC`, `BVS`, `BCC`/`BHIS`, `BCS`/`BLO`
      * Control / Subroutine / Traps / Flags: `JSR`, `RTS`, `RTI`, `RTT`,
        `TRAP`, `EMT`, `HALT`, `WAIT`, `NOP`, `CLC/CLV/CLZ/CLN/CCC`,
        `SEC/SEV/SEZ/SEN/SCC`
  - Readable C comments showing `$ADDR` and octal address, raw hex words, and
    PDP-11 disassembly (`/* $0000 (000000): 95DF E307 00FF | CMPB @#0xE307, #0xFF */`)
  - `<pfx>_call` pushes sentinel return PC `0xFFFE` (`PDP11_RET_SENTINEL`) so
    `RTS PC` returns cleanly to native C host callers
  - Built-in clean-room two-pass PDP-11 assembler (`assemble_pdp11`) and 1975
    Research Unix V7 `0407` `a.out` packager (`package_pdp11_aout`)
  - Authentic 1975 Research Unix V7 UNIBUS DP8390/NE2000 driver
    (`build_unix_v7_pdp11_ne2000_aout`) driving UNIBUS `0xE300..0xE30F`
    (`0161400..0161417` octal) to transmit a 60-byte Ethernet ARP frame carrying
    `JANUS-UNIX-V7-PDP11-1975!`
  - Independent pure-Python DEC PDP-11 reference CPU (`run_pdp11_cpu`) for
    differential verification against compiled ARM64 lifted C

Clean-room Apache-2.0 implementation with zero external PDP-11 tools.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import struct
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


# ============================================================================
# DEC PDP-11 Architectural Constants
# ============================================================================

PDP11_C = 0x0001
PDP11_V = 0x0002
PDP11_Z = 0x0004
PDP11_N = 0x0008

PDP11_RET_SENTINEL = 0xFFFE
PDP11_AOUT_OMAGIC = 0x0107   # 0407 octal (impure executable)
PDP11_UNIBUS_BASE = 0xE000   # 0160000 octal (UNIBUS 8 KB I/O page)

# UNIBUS DP8390/NE2000 register window at 0xE300..0xE30F (0161400..0161417 octal)
PDP11_UNIBUS_NE2K_BASE = 0xE300
P11_DP8390_CR = 0xE300
P11_DP8390_PSTART = 0xE301
P11_DP8390_PSTOP = 0xE302
P11_DP8390_BNRY = 0xE303
P11_DP8390_TPSR = 0xE304
P11_DP8390_TBCR0 = 0xE305
P11_DP8390_TBCR1 = 0xE306
P11_DP8390_ISR = 0xE307
P11_DP8390_RSAR0 = 0xE308
P11_DP8390_RSAR1 = 0xE309
P11_DP8390_RBCR0 = 0xE30A
P11_DP8390_RBCR1 = 0xE30B
P11_DP8390_RCR = 0xE30C
P11_DP8390_TCR = 0xE30D
P11_DP8390_DCR = 0xE30E
P11_DP8390_DATA = 0xE30F

UNIX_V7_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x11, 0x07, 0x75])
UNIX_V7_ARP_SENTINEL = b"JANUS-UNIX-V7-PDP11-1975!"
assert len(UNIX_V7_ARP_SENTINEL) == 25

REG_NAMES = ("R0", "R1", "R2", "R3", "R4", "R5", "SP", "PC")


# ============================================================================
# Extra Inline C Runtime Helpers for PDP-11 ALU / Shifts / EIS (Warning-Free)
# ============================================================================

_PDP11_EXTRA_HELPERS = r'''#ifndef JANUS_PDP11_EXTRA_HELPERS
#define JANUS_PDP11_EXTRA_HELPERS

JANUS_INLINE uint16_t pdp11_add16(janus_pdp11_cpu_t *c, uint16_t dst, uint16_t src) {
    uint32_t sum = (uint32_t)dst + (uint32_t)src;
    uint16_t res = (uint16_t)sum;
    uint16_t fl = (uint16_t)(
        ((res & 0x8000u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | ((~(dst ^ src) & (dst ^ res) & 0x8000u) ? PDP11_V : 0u)
        | ((sum > 0xFFFFu) ? PDP11_C : 0u)
    );
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu) | fl);
    return res;
}

JANUS_INLINE uint16_t pdp11_sub16(janus_pdp11_cpu_t *c, uint16_t dst, uint16_t src) {
    uint16_t res = (uint16_t)(dst - src);
    uint16_t fl = (uint16_t)(
        ((res & 0x8000u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | (((dst ^ src) & (dst ^ res) & 0x8000u) ? PDP11_V : 0u)
        | ((dst < src) ? PDP11_C : 0u)
    );
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu) | fl);
    return res;
}

JANUS_INLINE void pdp11_cmp16(janus_pdp11_cpu_t *c, uint16_t src, uint16_t dst) {
    /* PDP-11 CMP evaluates src - dst */
    uint16_t res = (uint16_t)(src - dst);
    uint16_t fl = (uint16_t)(
        ((res & 0x8000u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | (((src ^ dst) & (src ^ res) & 0x8000u) ? PDP11_V : 0u)
        | ((src < dst) ? PDP11_C : 0u)
    );
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu) | fl);
}

JANUS_INLINE void pdp11_cmp8(janus_pdp11_cpu_t *c, uint8_t src, uint8_t dst) {
    /* PDP-11 CMPB evaluates src - dst */
    uint8_t res = (uint8_t)(src - dst);
    uint16_t fl = (uint16_t)(
        ((res & 0x80u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | (((src ^ dst) & (src ^ res) & 0x80u) ? PDP11_V : 0u)
        | ((src < dst) ? PDP11_C : 0u)
    );
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu) | fl);
}

JANUS_INLINE uint16_t pdp11_com16(janus_pdp11_cpu_t *c, uint16_t v) {
    uint16_t res = (uint16_t)(~v);
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((res & 0x8000u) ? PDP11_N : 0u) | ((res == 0u) ? PDP11_Z : 0u) | PDP11_C);
    return res;
}

JANUS_INLINE uint8_t pdp11_com8(janus_pdp11_cpu_t *c, uint8_t v) {
    uint8_t res = (uint8_t)(~v);
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((res & 0x80u) ? PDP11_N : 0u) | ((res == 0u) ? PDP11_Z : 0u) | PDP11_C);
    return res;
}

JANUS_INLINE uint16_t pdp11_inc16(janus_pdp11_cpu_t *c, uint16_t v) {
    uint16_t res = (uint16_t)(v + 1u);
    c->psw = (uint16_t)((c->psw & (uint16_t)~(PDP11_N | PDP11_Z | PDP11_V))
        | ((res & 0x8000u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | ((v == 0x7FFFu) ? PDP11_V : 0u));
    return res;
}

JANUS_INLINE uint8_t pdp11_inc8(janus_pdp11_cpu_t *c, uint8_t v) {
    uint8_t res = (uint8_t)(v + 1u);
    c->psw = (uint16_t)((c->psw & (uint16_t)~(PDP11_N | PDP11_Z | PDP11_V))
        | ((res & 0x80u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | ((v == 0x7Fu) ? PDP11_V : 0u));
    return res;
}

JANUS_INLINE uint16_t pdp11_dec16(janus_pdp11_cpu_t *c, uint16_t v) {
    uint16_t res = (uint16_t)(v - 1u);
    c->psw = (uint16_t)((c->psw & (uint16_t)~(PDP11_N | PDP11_Z | PDP11_V))
        | ((res & 0x8000u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | ((v == 0x8000u) ? PDP11_V : 0u));
    return res;
}

JANUS_INLINE uint8_t pdp11_dec8(janus_pdp11_cpu_t *c, uint8_t v) {
    uint8_t res = (uint8_t)(v - 1u);
    c->psw = (uint16_t)((c->psw & (uint16_t)~(PDP11_N | PDP11_Z | PDP11_V))
        | ((res & 0x80u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | ((v == 0x80u) ? PDP11_V : 0u));
    return res;
}

JANUS_INLINE uint16_t pdp11_neg16(janus_pdp11_cpu_t *c, uint16_t v) {
    uint16_t res = (uint16_t)(0u - (uint32_t)v);
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((res & 0x8000u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | ((res == 0x8000u) ? PDP11_V : 0u)
        | ((res != 0u) ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint8_t pdp11_neg8(janus_pdp11_cpu_t *c, uint8_t v) {
    uint8_t res = (uint8_t)(0u - (uint32_t)v);
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((res & 0x80u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | ((res == 0x80u) ? PDP11_V : 0u)
        | ((res != 0u) ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint16_t pdp11_adc16(janus_pdp11_cpu_t *c, uint16_t v) {
    uint16_t cin = (c->psw & PDP11_C) ? 1u : 0u;
    uint16_t res = (uint16_t)(v + cin);
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((res & 0x8000u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | ((v == 0x7FFFu && cin) ? PDP11_V : 0u)
        | ((v == 0xFFFFu && cin) ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint8_t pdp11_adc8(janus_pdp11_cpu_t *c, uint8_t v) {
    uint8_t cin = (c->psw & PDP11_C) ? 1u : 0u;
    uint8_t res = (uint8_t)(v + cin);
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((res & 0x80u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | ((v == 0x7Fu && cin) ? PDP11_V : 0u)
        | ((v == 0xFFu && cin) ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint16_t pdp11_sbc16(janus_pdp11_cpu_t *c, uint16_t v) {
    uint16_t bin = (c->psw & PDP11_C) ? 1u : 0u;
    uint16_t res = (uint16_t)(v - bin);
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((res & 0x8000u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | ((v == 0x8000u && bin) ? PDP11_V : 0u)
        | ((v == 0x0000u && bin) ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint8_t pdp11_sbc8(janus_pdp11_cpu_t *c, uint8_t v) {
    uint8_t bin = (c->psw & PDP11_C) ? 1u : 0u;
    uint8_t res = (uint8_t)(v - bin);
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((res & 0x80u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | ((v == 0x80u && bin) ? PDP11_V : 0u)
        | ((v == 0x00u && bin) ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE void pdp11_tst16(janus_pdp11_cpu_t *c, uint16_t v) {
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((v & 0x8000u) ? PDP11_N : 0u) | ((v == 0u) ? PDP11_Z : 0u));
}

JANUS_INLINE void pdp11_tst8(janus_pdp11_cpu_t *c, uint8_t v) {
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((v & 0x80u) ? PDP11_N : 0u) | ((v == 0u) ? PDP11_Z : 0u));
}

JANUS_INLINE uint16_t pdp11_ror16(janus_pdp11_cpu_t *c, uint16_t v) {
    uint16_t old_c = (c->psw & PDP11_C) ? 0x8000u : 0u;
    uint16_t new_c = (v & 1u) ? 1u : 0u;
    uint16_t res = (uint16_t)((v >> 1) | old_c);
    uint16_t new_n = (res & 0x8000u) ? 1u : 0u;
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | (new_n ? PDP11_N : 0u) | ((res == 0u) ? PDP11_Z : 0u)
        | ((new_n ^ new_c) ? PDP11_V : 0u) | (new_c ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint8_t pdp11_ror8(janus_pdp11_cpu_t *c, uint8_t v) {
    uint8_t old_c = (c->psw & PDP11_C) ? 0x80u : 0u;
    uint16_t new_c = (v & 1u) ? 1u : 0u;
    uint8_t res = (uint8_t)((v >> 1) | old_c);
    uint16_t new_n = (res & 0x80u) ? 1u : 0u;
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | (new_n ? PDP11_N : 0u) | ((res == 0u) ? PDP11_Z : 0u)
        | ((new_n ^ new_c) ? PDP11_V : 0u) | (new_c ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint16_t pdp11_rol16(janus_pdp11_cpu_t *c, uint16_t v) {
    uint16_t old_c = (c->psw & PDP11_C) ? 1u : 0u;
    uint16_t new_c = (v & 0x8000u) ? 1u : 0u;
    uint16_t res = (uint16_t)((uint16_t)(v << 1) | old_c);
    uint16_t new_n = (res & 0x8000u) ? 1u : 0u;
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | (new_n ? PDP11_N : 0u) | ((res == 0u) ? PDP11_Z : 0u)
        | ((new_n ^ new_c) ? PDP11_V : 0u) | (new_c ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint8_t pdp11_rol8(janus_pdp11_cpu_t *c, uint8_t v) {
    uint8_t old_c = (c->psw & PDP11_C) ? 1u : 0u;
    uint16_t new_c = (v & 0x80u) ? 1u : 0u;
    uint8_t res = (uint8_t)((uint8_t)(v << 1) | old_c);
    uint16_t new_n = (res & 0x80u) ? 1u : 0u;
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | (new_n ? PDP11_N : 0u) | ((res == 0u) ? PDP11_Z : 0u)
        | ((new_n ^ new_c) ? PDP11_V : 0u) | (new_c ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint16_t pdp11_asr16(janus_pdp11_cpu_t *c, uint16_t v) {
    uint16_t new_c = (v & 1u) ? 1u : 0u;
    uint16_t res = (uint16_t)((v >> 1) | (v & 0x8000u));
    uint16_t new_n = (res & 0x8000u) ? 1u : 0u;
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | (new_n ? PDP11_N : 0u) | ((res == 0u) ? PDP11_Z : 0u)
        | ((new_n ^ new_c) ? PDP11_V : 0u) | (new_c ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint8_t pdp11_asr8(janus_pdp11_cpu_t *c, uint8_t v) {
    uint16_t new_c = (v & 1u) ? 1u : 0u;
    uint8_t res = (uint8_t)((v >> 1) | (v & 0x80u));
    uint16_t new_n = (res & 0x80u) ? 1u : 0u;
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | (new_n ? PDP11_N : 0u) | ((res == 0u) ? PDP11_Z : 0u)
        | ((new_n ^ new_c) ? PDP11_V : 0u) | (new_c ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint16_t pdp11_asl16(janus_pdp11_cpu_t *c, uint16_t v) {
    uint16_t new_c = (v & 0x8000u) ? 1u : 0u;
    uint16_t res = (uint16_t)(v << 1);
    uint16_t new_n = (res & 0x8000u) ? 1u : 0u;
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | (new_n ? PDP11_N : 0u) | ((res == 0u) ? PDP11_Z : 0u)
        | ((new_n ^ new_c) ? PDP11_V : 0u) | (new_c ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint8_t pdp11_asl8(janus_pdp11_cpu_t *c, uint8_t v) {
    uint16_t new_c = (v & 0x80u) ? 1u : 0u;
    uint8_t res = (uint8_t)(v << 1);
    uint16_t new_n = (res & 0x80u) ? 1u : 0u;
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | (new_n ? PDP11_N : 0u) | ((res == 0u) ? PDP11_Z : 0u)
        | ((new_n ^ new_c) ? PDP11_V : 0u) | (new_c ? PDP11_C : 0u));
    return res;
}

JANUS_INLINE uint16_t pdp11_swab(janus_pdp11_cpu_t *c, uint16_t v) {
    uint16_t res = (uint16_t)(((v & 0x00FFu) << 8) | ((v >> 8) & 0x00FFu));
    uint8_t lo = (uint8_t)(res & 0xFFu);
    /* Authentic PDP-11 SWAB: N and Z come from the low byte of the swapped result */
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((lo & 0x80u) ? PDP11_N : 0u) | ((lo == 0u) ? PDP11_Z : 0u));
    return res;
}

JANUS_INLINE uint16_t pdp11_sxt(janus_pdp11_cpu_t *c) {
    int neg = (c->psw & PDP11_N) != 0u;
    c->psw = (uint16_t)((c->psw & (uint16_t)~(PDP11_Z | PDP11_V)) | (neg ? 0u : PDP11_Z));
    return neg ? 0xFFFFu : 0x0000u;
}

JANUS_INLINE uint16_t pdp11_ash(janus_pdp11_cpu_t *c, uint16_t val, uint16_t cnt_word) {
    int sh = (int)(cnt_word & 0x3Fu);
    if (sh >= 32) sh -= 64;
    uint16_t res = val;
    uint16_t fl_c = 0u, fl_v = 0u;
    if (sh > 0) {
        if (sh < 16) {
            fl_c = ((val >> (16 - sh)) & 1u) ? PDP11_C : 0u;
            res = (uint16_t)((uint32_t)val << sh);
            int32_t orig_s = (int32_t)(int16_t)val;
            int32_t full_s = (int32_t)((uint32_t)orig_s << sh);
            if (full_s != (int32_t)(int16_t)res) fl_v = PDP11_V;
        } else {
            fl_c = (sh == 16 && (val & 1u)) ? PDP11_C : 0u;
            fl_v = (val != 0u) ? PDP11_V : 0u;
            res = 0u;
        }
    } else if (sh < 0) {
        int k = -sh;
        if (k >= 16) {
            int neg = (val & 0x8000u) != 0u;
            res = neg ? 0xFFFFu : 0x0000u;
            fl_c = neg ? PDP11_C : 0u;
        } else {
            fl_c = ((val >> (k - 1)) & 1u) ? PDP11_C : 0u;
            uint16_t sign_fill = (val & 0x8000u) ? (uint16_t)(0xFFFFu << (16 - k)) : 0u;
            res = (uint16_t)((val >> k) | sign_fill);
        }
    }
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((res & 0x8000u) ? PDP11_N : 0u)
        | ((res == 0u) ? PDP11_Z : 0u)
        | fl_v | fl_c);
    return res;
}

JANUS_INLINE void pdp11_mul(janus_pdp11_cpu_t *c, int reg, uint16_t src) {
    int32_t a = (int32_t)(int16_t)c->r[reg];
    int32_t b = (int32_t)(int16_t)src;
    int32_t prod = a * b;
    uint32_t uprod = (uint32_t)prod;
    if ((reg & 1) == 0) {
        c->r[reg] = (uint16_t)(uprod >> 16);
        c->r[reg | 1] = (uint16_t)(uprod & 0xFFFFu);
    } else {
        c->r[reg] = (uint16_t)(uprod & 0xFFFFu);
    }
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((prod < 0) ? PDP11_N : 0u)
        | ((prod == 0) ? PDP11_Z : 0u)
        | ((prod < -32768 || prod > 32767) ? PDP11_C : 0u));
}

JANUS_INLINE void pdp11_div(janus_pdp11_cpu_t *c, int reg, uint16_t src) {
    int32_t divisor = (int32_t)(int16_t)src;
    if (divisor == 0) {
        c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu) | PDP11_V | PDP11_C);
        return;
    }
    uint32_t udiv = ((uint32_t)c->r[reg] << 16) | (uint32_t)c->r[reg | 1];
    int32_t dividend = (int32_t)udiv;
    if (dividend == (-2147483647 - 1) && divisor == -1) {
        c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu) | PDP11_V);
        return;
    }
    int32_t q = dividend / divisor;
    int32_t rem = dividend % divisor;
    if (q < -32768 || q > 32767) {
        c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu) | PDP11_V);
        return;
    }
    c->r[reg] = (uint16_t)(uint32_t)q;
    c->r[reg | 1] = (uint16_t)(uint32_t)rem;
    c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu)
        | ((q < 0) ? PDP11_N : 0u) | ((q == 0) ? PDP11_Z : 0u));
}

#endif /* JANUS_PDP11_EXTRA_HELPERS */
'''


# ============================================================================
# DEC PDP-11 Decoder, Disassembler & C Lifter
# ============================================================================

@dataclass
class DecodedOperand:
    mode: int
    reg: int
    ext: Optional[int]
    pc_after: int
    text: str


@dataclass
class DecodedPdp11:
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


def _sext8(val: int) -> int:
    val &= 0xFF
    return val - 256 if val >= 128 else val


def _sext16(val: int) -> int:
    val &= 0xFFFF
    return val - 65536 if val >= 32768 else val


def _is_code_va(drv: LoadedDriver, va: int) -> bool:
    if (va & 1) != 0 or not drv.va_in_image(va) or not drv.va_in_image(va + 1):
        return False
    return drv.is_code_va(va) if drv.sections else True


def _tail_target(pfx: str, target: int, leader_set: Set[int]) -> str:
    target &= 0xFFFF
    if target in leader_set:
        return f"JANUS_MUSTTAIL return {pfx}_bb_{target:04x}(c);"
    return f"c->r[7] = 0x{target:04x}u; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"


def _operand_has_ext(mode: int, reg: int) -> bool:
    return mode in (6, 7) or (reg == 7 and mode in (2, 3))


def _decode_operand(
    drv: LoadedDriver,
    spec: int,
    pc_cur: int,
) -> Optional[Tuple[DecodedOperand, int]]:
    mode = (spec >> 3) & 7
    reg = spec & 7
    rname = REG_NAMES[reg]
    ext: Optional[int] = None
    if _operand_has_ext(mode, reg):
        if not drv.va_in_image(pc_cur) or not drv.va_in_image(pc_cur + 1):
            return None
        ext = drv.read_u16(pc_cur)
        pc_cur = (pc_cur + 2) & 0xFFFF

    if mode == 0:
        text = rname
    elif mode == 1:
        text = f"({rname})"
    elif mode == 2:
        text = f"#0x{ext:04X}" if reg == 7 and ext is not None else f"({rname})+"
    elif mode == 3:
        text = f"@#0x{ext:04X}" if reg == 7 and ext is not None else f"@({rname})+"
    elif mode == 4:
        text = f"-({rname})"
    elif mode == 5:
        text = f"@-({rname})"
    elif mode == 6:
        assert ext is not None
        if reg == 7:
            target = (pc_cur + ext) & 0xFFFF
            text = f"0x{target:04X}"
        else:
            disp_s = _sext16(ext)
            text = f"{disp_s}({rname})" if disp_s < 0 else f"0x{ext:X}({rname})"
    else:  # mode == 7
        assert ext is not None
        if reg == 7:
            target = (pc_cur + ext) & 0xFFFF
            text = f"@0x{target:04X}"
        else:
            disp_s = _sext16(ext)
            text = f"@{disp_s}({rname})" if disp_s < 0 else f"@0x{ext:X}({rname})"

    return DecodedOperand(mode=mode, reg=reg, ext=ext, pc_after=pc_cur, text=text), pc_cur


def _emit_ea_stmts(
    op: DecodedOperand,
    var: str,
    is_byte: bool,
    pc_next: int,
) -> Tuple[List[str], Optional[int]]:
    """Emit C statements computing memory effective address into `uint16_t <var>`.

    Returns `(stmts, static_addr_or_None)`. Raises `ValueError` for mode 0.
    """
    m, r = op.mode, op.reg
    step = 1 if (is_byte and r < 6) else 2
    if m == 0:
        raise ValueError("Mode 0 has no memory effective address")
    if m == 1:
        if r == 7:
            return [f"uint16_t {var} = 0x{pc_next:04x}u;"], pc_next
        return [f"uint16_t {var} = c->r[{r}];"], None
    if m == 2:
        if r == 7:
            # PC immediate mode has no memory address for general EA unless JMP/JSR
            return [f"uint16_t {var} = 0x{(op.pc_after - 2) & 0xFFFF:04x}u;"], (op.pc_after - 2) & 0xFFFF
        return [
            f"uint16_t {var} = c->r[{r}];",
            f"c->r[{r}] = (uint16_t)(c->r[{r}] + {step}u);",
        ], None
    if m == 3:
        if r == 7:
            assert op.ext is not None
            return [f"uint16_t {var} = 0x{op.ext:04x}u;"], op.ext
        return [
            f"uint16_t {var}_p = c->r[{r}];",
            f"c->r[{r}] = (uint16_t)(c->r[{r}] + 2u);",
            f"uint16_t {var} = pdp11_r16(c, {var}_p);",
        ], None
    if m == 4:
        return [
            f"c->r[{r}] = (uint16_t)(c->r[{r}] - {step}u);",
            f"uint16_t {var} = c->r[{r}];",
        ], None
    if m == 5:
        return [
            f"c->r[{r}] = (uint16_t)(c->r[{r}] - 2u);",
            f"uint16_t {var} = pdp11_r16(c, c->r[{r}]);",
        ], None
    if m == 6:
        assert op.ext is not None
        if r == 7:
            addr = (op.pc_after + op.ext) & 0xFFFF
            return [f"uint16_t {var} = 0x{addr:04x}u;"], addr
        return [f"uint16_t {var} = (uint16_t)(c->r[{r}] + 0x{op.ext:04x}u);"], None
    if m == 7:
        assert op.ext is not None
        if r == 7:
            ptr = (op.pc_after + op.ext) & 0xFFFF
            return [f"uint16_t {var} = pdp11_r16(c, 0x{ptr:04x}u);"], None
        return [f"uint16_t {var} = pdp11_r16(c, (uint16_t)(c->r[{r}] + 0x{op.ext:04x}u));"], None
    raise AssertionError(f"Invalid PDP-11 addressing mode {m}")


def _emit_read_op(
    op: DecodedOperand,
    val_var: str,
    ea_var: str,
    is_byte: bool,
    pc_next: int,
) -> List[str]:
    """Emit C statements reading an operand value into `uint8_t`/`uint16_t <val_var>`."""
    ctype = "uint8_t" if is_byte else "uint16_t"
    if op.mode == 0:
        if op.reg == 7:
            val_expr = f"0x{pc_next & 0xFF:02x}u" if is_byte else f"0x{pc_next:04x}u"
        else:
            val_expr = f"(uint8_t)(c->r[{op.reg}] & 0xFFu)" if is_byte else f"c->r[{op.reg}]"
        return [f"{ctype} {val_var} = {val_expr};"]
    if op.mode == 2 and op.reg == 7:
        assert op.ext is not None
        imm = (op.ext & 0xFF) if is_byte else (op.ext & 0xFFFF)
        return [f"{ctype} {val_var} = 0x{imm:02x}u;" if is_byte else f"{ctype} {val_var} = 0x{imm:04x}u;"]
    ea_stmts, _ = _emit_ea_stmts(op, ea_var, is_byte, pc_next)
    rd_fn = "pdp11_r8" if is_byte else "pdp11_r16"
    return ea_stmts + [f"{ctype} {val_var} = {rd_fn}(c, {ea_var});"]


def _emit_write_reg(reg: int, val_expr: str, is_byte: bool, sign_extend: bool = False) -> str:
    if not is_byte:
        return f"c->r[{reg}] = (uint16_t)({val_expr});"
    if sign_extend:
        return f"c->r[{reg}] = (uint16_t)(int16_t)(int8_t)({val_expr});"
    return f"c->r[{reg}] = (uint16_t)((c->r[{reg}] & 0xFF00u) | (uint16_t)(uint8_t)({val_expr}));"


BRANCH_TABLE: Dict[int, Tuple[str, str]] = {
    0x01: ("BR", "1"),
    0x02: ("BNE", "(c->psw & PDP11_Z) == 0u"),
    0x03: ("BEQ", "(c->psw & PDP11_Z) != 0u"),
    0x04: ("BGE", "(((c->psw & PDP11_N) != 0u) == ((c->psw & PDP11_V) != 0u))"),
    0x05: ("BLT", "(((c->psw & PDP11_N) != 0u) != ((c->psw & PDP11_V) != 0u))"),
    0x06: ("BGT", "(((c->psw & PDP11_Z) == 0u) && (((c->psw & PDP11_N) != 0u) == ((c->psw & PDP11_V) != 0u)))"),
    0x07: ("BLE", "(((c->psw & PDP11_Z) != 0u) || (((c->psw & PDP11_N) != 0u) != ((c->psw & PDP11_V) != 0u)))"),
    0x80: ("BPL", "(c->psw & PDP11_N) == 0u"),
    0x81: ("BMI", "(c->psw & PDP11_N) != 0u"),
    0x82: ("BHI", "(c->psw & (PDP11_C | PDP11_Z)) == 0u"),
    0x83: ("BLOS", "(c->psw & (PDP11_C | PDP11_Z)) != 0u"),
    0x84: ("BVC", "(c->psw & PDP11_V) == 0u"),
    0x85: ("BVS", "(c->psw & PDP11_V) != 0u"),
    0x86: ("BCC", "(c->psw & PDP11_C) == 0u"),
    0x87: ("BCS", "(c->psw & PDP11_C) != 0u"),
}

SINGLE_OP_NAMES: Dict[int, Tuple[str, bool]] = {
    0o0050: ("CLR", False),
    0o0051: ("COM", False),
    0o0052: ("INC", False),
    0o0053: ("DEC", False),
    0o0054: ("NEG", False),
    0o0055: ("ADC", False),
    0o0056: ("SBC", False),
    0o0057: ("TST", False),
    0o0060: ("ROR", False),
    0o0061: ("ROL", False),
    0o0062: ("ASR", False),
    0o0063: ("ASL", False),
    0o0067: ("SXT", False),
    0o1050: ("CLRB", True),
    0o1051: ("COMB", True),
    0o1052: ("INCB", True),
    0o1053: ("DECB", True),
    0o1054: ("NEGB", True),
    0o1055: ("ADCB", True),
    0o1056: ("SBCB", True),
    0o1057: ("TSTB", True),
    0o1060: ("RORB", True),
    0o1061: ("ROLB", True),
    0o1062: ("ASRB", True),
    0o1063: ("ASLB", True),
}


def _cc_mnemonic(w: int) -> str:
    mask = w & 0x0F
    is_set = (w & 0x10) != 0
    if mask == 0:
        return "NOP"
    if mask == 0x0F:
        return "SCC" if is_set else "CCC"
    exact = {
        0x01: ("SEC" if is_set else "CLC"),
        0x02: ("SEV" if is_set else "CLV"),
        0x04: ("SEZ" if is_set else "CLZ"),
        0x08: ("SEN" if is_set else "CLN"),
    }
    if mask in exact:
        return exact[mask]
    parts = []
    for bit, nm in ((8, "N"), (4, "Z"), (2, "V"), (1, "C")):
        if mask & bit:
            parts.append(("SE" if is_set else "CL") + nm)
    return "|".join(parts)


def decode_pdp11_insn(
    drv: LoadedDriver,
    va: int,
    pfx: str,
    leader_set: Set[int],
) -> Optional[DecodedPdp11]:
    """Decode one DEC PDP-11 instruction at `va` and generate lifted C statements."""
    if not _is_code_va(drv, va):
        return None
    w = drv.read_u16(va)
    pc_cur = (va + 2) & 0xFFFF

    def unsupported(reason: str, size: int = 2) -> DecodedPdp11:
        raw = drv.read_bytes(va, min(size, (drv.image_base + len(drv.image)) - va))
        return DecodedPdp11(
            va=va,
            size=len(raw),
            raw=raw,
            opcode=w,
            mnemonic=".WORD",
            disasm=f".WORD 0x{w:04X}",
            stmts=[],
            terminates=True,
            falls_through=False,
            is_unsupported=True,
            unsupported_reason=reason,
        )

    # 1. Fixed control / trap / CC / RTS opcodes
    if w == 0o000000:  # HALT
        raw = drv.read_bytes(va, 2)
        return DecodedPdp11(
            va=va, size=2, raw=raw, opcode=w, mnemonic="HALT", disasm="HALT",
            stmts=[f"c->r[7] = 0x{va:04x}u;", "c->halted = 1; return;"],
            terminates=True, falls_through=False,
        )
    if w == 0o000001:  # WAIT
        raw = drv.read_bytes(va, 2)
        return DecodedPdp11(
            va=va, size=2, raw=raw, opcode=w, mnemonic="WAIT", disasm="WAIT",
            stmts=["(void)0;"],
        )
    if w in (0o000002, 0o000006):  # RTI / RTT
        mn = "RTI" if w == 0o000002 else "RTT"
        raw = drv.read_bytes(va, 2)
        return DecodedPdp11(
            va=va, size=2, raw=raw, opcode=w, mnemonic=mn, disasm=mn,
            stmts=[
                "c->r[7] = pdp11_pop(c);",
                "c->psw = pdp11_pop(c);",
                f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);",
            ],
            terminates=True, falls_through=False,
        )
    if (w & 0o177770) == 0o000200:  # RTS Rn
        reg = w & 7
        raw = drv.read_bytes(va, 2)
        if reg == 7:
            stmts = [
                "c->r[7] = pdp11_pop(c);",
                f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);",
            ]
        else:
            stmts = [
                f"{{ uint16_t _ret = c->r[{reg}]; c->r[{reg}] = pdp11_pop(c); c->r[7] = _ret; }}",
                f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);",
            ]
        return DecodedPdp11(
            va=va, size=2, raw=raw, opcode=w, mnemonic="RTS",
            disasm=f"RTS {REG_NAMES[reg]}",
            stmts=stmts, terminates=True, falls_through=False,
        )
    if (w & 0o177740) == 0o000240:  # Condition code ops + NOP
        mn = _cc_mnemonic(w)
        mask = w & 0x0F
        is_set = (w & 0x10) != 0
        raw = drv.read_bytes(va, 2)
        if mask == 0:
            stmts = ["(void)0;"]
        elif is_set:
            stmts = [f"c->psw = (uint16_t)(c->psw | 0x{mask:04x}u);"]
        else:
            stmts = [f"c->psw = (uint16_t)(c->psw & (uint16_t)~0x{mask:04x}u);"]
        return DecodedPdp11(
            va=va, size=2, raw=raw, opcode=w, mnemonic=mn, disasm=mn, stmts=stmts,
        )
    if (w & 0o177400) in (0o104000, 0o104400):  # EMT / TRAP
        mn = "EMT" if (w & 0o177400) == 0o104000 else "TRAP"
        imm = w & 0xFF
        raw = drv.read_bytes(va, 2)
        stmts = [
            f"c->r[7] = 0x{pc_cur:04x}u;",
            f"if (c->on_trap) {{ c->on_trap(c, 0x{w:04x}u); if (c->halted) return; }}",
        ]
        return DecodedPdp11(
            va=va, size=2, raw=raw, opcode=w, mnemonic=mn,
            disasm=f"{mn} 0x{imm:02X}", stmts=stmts,
        )

    # 2. Branches (all 15 branch opcodes / 17 mnemonics with aliases)
    hi = (w >> 8) & 0xFF
    if hi in BRANCH_TABLE:
        mn, cond = BRANCH_TABLE[hi]
        off8 = _sext8(w & 0xFF)
        target = (pc_cur + 2 * off8) & 0xFFFF
        raw = drv.read_bytes(va, 2)
        if hi == 0x01:  # BR unconditional
            return DecodedPdp11(
                va=va, size=2, raw=raw, opcode=w, mnemonic=mn,
                disasm=f"{mn} 0x{target:04X}",
                stmts=[_tail_target(pfx, target, leader_set)],
                terminates=True, branch_targets=(target,), falls_through=False,
            )
        return DecodedPdp11(
            va=va, size=2, raw=raw, opcode=w, mnemonic=mn,
            disasm=f"{mn} 0x{target:04X}",
            stmts=[
                f"if ({cond}) {{ {_tail_target(pfx, target, leader_set)} }}",
                _tail_target(pfx, pc_cur, leader_set),
            ],
            terminates=True, branch_targets=(target, pc_cur), falls_through=False,
        )

    # 3. JMP (0001 dd) and JSR (004 r dd)
    if (w & 0o177700) == 0o000100:  # JMP dst
        dec = _decode_operand(drv, w & 0x3F, pc_cur)
        if dec is None:
            return unsupported(f"Truncated PDP-11 JMP at $0x{va:04X}")
        dst_op, next_va = dec
        size = (next_va - va) & 0xFFFF
        raw = drv.read_bytes(va, size)
        if dst_op.mode == 0:
            return unsupported(f"Illegal register mode JMP {dst_op.text} at $0x{va:04X}", size)
        ea_stmts, static_tgt = _emit_ea_stmts(dst_op, "_tgt", False, next_va)
        if static_tgt is not None:
            stmts = [_tail_target(pfx, static_tgt, leader_set)]
            btargets: Tuple[int, ...] = (static_tgt,)
        else:
            stmts = ["{ " + " ".join(ea_stmts) + " c->r[7] = _tgt; }", f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"]
            btargets = ()
        return DecodedPdp11(
            va=va, size=size, raw=raw, opcode=w, mnemonic="JMP",
            disasm=f"JMP {dst_op.text}", stmts=stmts,
            terminates=True, branch_targets=btargets, falls_through=False,
        )

    if (w & 0o177000) == 0o004000:  # JSR Rn, dst
        reg = (w >> 6) & 7
        dec = _decode_operand(drv, w & 0x3F, pc_cur)
        if dec is None:
            return unsupported(f"Truncated PDP-11 JSR at $0x{va:04X}")
        dst_op, next_va = dec
        size = (next_va - va) & 0xFFFF
        raw = drv.read_bytes(va, size)
        if dst_op.mode == 0:
            return unsupported(f"Illegal register mode JSR at $0x{va:04X}", size)
        ea_stmts, static_tgt = _emit_ea_stmts(dst_op, "_tgt", False, next_va)
        if reg == 7:
            push_stmt = f"pdp11_push(c, 0x{next_va:04x}u);"
        else:
            push_stmt = f"pdp11_push(c, c->r[{reg}]); c->r[{reg}] = 0x{next_va:04x}u;"
        if static_tgt is not None:
            stmts = [push_stmt, _tail_target(pfx, static_tgt, leader_set)]
            btargets = (static_tgt, next_va)
        else:
            stmts = [
                "{ " + " ".join(ea_stmts) + " " + push_stmt + " c->r[7] = _tgt; }",
                f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);",
            ]
            btargets = (next_va,)
        return DecodedPdp11(
            va=va, size=size, raw=raw, opcode=w, mnemonic="JSR",
            disasm=f"JSR {REG_NAMES[reg]}, {dst_op.text}", stmts=stmts,
            terminates=True, branch_targets=btargets, falls_through=False,
        )

    # 4. SWAB (0003 dd)
    if (w & 0o177700) == 0o000300:
        dec = _decode_operand(drv, w & 0x3F, pc_cur)
        if dec is None:
            return unsupported(f"Truncated PDP-11 SWAB at $0x{va:04X}")
        dst_op, next_va = dec
        size = (next_va - va) & 0xFFFF
        raw = drv.read_bytes(va, size)
        if dst_op.mode == 0:
            if dst_op.reg == 7:
                stmts = [f"c->r[7] = pdp11_swab(c, 0x{next_va:04x}u);", f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"]
                return DecodedPdp11(
                    va=va, size=size, raw=raw, opcode=w, mnemonic="SWAB",
                    disasm=f"SWAB {dst_op.text}", stmts=stmts, terminates=True, falls_through=False,
                )
            stmts = [f"c->r[{dst_op.reg}] = pdp11_swab(c, c->r[{dst_op.reg}]);"]
        else:
            ea_stmts, _ = _emit_ea_stmts(dst_op, "_ea", False, next_va)
            stmts = ["{ " + " ".join(ea_stmts) + " pdp11_w16(c, _ea, pdp11_swab(c, pdp11_r16(c, _ea))); }"]
        return DecodedPdp11(va=va, size=size, raw=raw, opcode=w, mnemonic="SWAB", disasm=f"SWAB {dst_op.text}", stmts=stmts)

    # 5. Single-operand instructions (0050..0067 word, 1050..1063 byte)
    sop_code = (w >> 6) & 0o1777
    if sop_code in SINGLE_OP_NAMES:
        mn, is_byte = SINGLE_OP_NAMES[sop_code]
        dec = _decode_operand(drv, w & 0x3F, pc_cur)
        if dec is None:
            return unsupported(f"Truncated PDP-11 {mn} at $0x{va:04X}")
        dst_op, next_va = dec
        size = (next_va - va) & 0xFFFF
        raw = drv.read_bytes(va, size)
        writes_pc = (dst_op.mode == 0 and dst_op.reg == 7 and mn not in ("TST", "TSTB"))
        suffix = "8" if is_byte else "16"
        rd_fn = "pdp11_r8" if is_byte else "pdp11_r16"
        wr_fn = "pdp11_w8" if is_byte else "pdp11_w16"

        if mn in ("CLR", "CLRB"):
            flag_stmt = "c->psw = (uint16_t)((c->psw & (uint16_t)~0x000Fu) | PDP11_Z);"
            if dst_op.mode == 0:
                stmts = [_emit_write_reg(dst_op.reg, "0u", is_byte), flag_stmt]
            else:
                ea_stmts, _ = _emit_ea_stmts(dst_op, "_ea", is_byte, next_va)
                stmts = ["{ " + " ".join(ea_stmts) + f" {wr_fn}(c, _ea, 0u); {flag_stmt} }}"]
        elif mn in ("TST", "TSTB"):
            rd_stmts = _emit_read_op(dst_op, "_v", "_ea", is_byte, next_va)
            stmts = ["{ " + " ".join(rd_stmts) + f" pdp11_tst{suffix}(c, _v); }}"]
        elif mn == "SXT":
            if dst_op.mode == 0:
                stmts = [f"c->r[{dst_op.reg}] = pdp11_sxt(c);"]
            else:
                ea_stmts, _ = _emit_ea_stmts(dst_op, "_ea", False, next_va)
                stmts = ["{ " + " ".join(ea_stmts) + " pdp11_w16(c, _ea, pdp11_sxt(c)); }"]
        else:
            base_fn = f"pdp11_{mn.rstrip('B').lower()}{suffix}"
            if dst_op.mode == 0:
                if dst_op.reg == 7:
                    in_v = f"0x{next_va & 0xFF:02x}u" if is_byte else f"0x{next_va:04x}u"
                else:
                    in_v = f"(uint8_t)(c->r[{dst_op.reg}] & 0xFFu)" if is_byte else f"c->r[{dst_op.reg}]"
                stmts = [_emit_write_reg(dst_op.reg, f"{base_fn}(c, {in_v})", is_byte)]
            else:
                ea_stmts, _ = _emit_ea_stmts(dst_op, "_ea", is_byte, next_va)
                stmts = ["{ " + " ".join(ea_stmts) + f" {wr_fn}(c, _ea, {base_fn}(c, {rd_fn}(c, _ea))); }}"]

        if writes_pc:
            stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            return DecodedPdp11(
                va=va, size=size, raw=raw, opcode=w, mnemonic=mn,
                disasm=f"{mn} {dst_op.text}", stmts=stmts, terminates=True, falls_through=False,
            )
        return DecodedPdp11(
            va=va, size=size, raw=raw, opcode=w, mnemonic=mn,
            disasm=f"{mn} {dst_op.text}", stmts=stmts,
        )

    # 6. Extended / EIS instructions (07x r dd)
    op4 = (w >> 12) & 0xF
    if op4 == 0o07:
        subop = (w >> 9) & 7
        reg = (w >> 6) & 7
        if subop == 7:  # SOB Rn, label
            off6 = w & 0x3F
            target = (pc_cur - 2 * off6) & 0xFFFF
            raw = drv.read_bytes(va, 2)
            stmts = [
                f"c->r[{reg}] = (uint16_t)(c->r[{reg}] - 1u);",
                f"if (c->r[{reg}] != 0u) {{ {_tail_target(pfx, target, leader_set)} }}",
                _tail_target(pfx, pc_cur, leader_set),
            ]
            return DecodedPdp11(
                va=va, size=2, raw=raw, opcode=w, mnemonic="SOB",
                disasm=f"SOB {REG_NAMES[reg]}, 0x{target:04X}",
                stmts=stmts, terminates=True, branch_targets=(target, pc_cur), falls_through=False,
            )
        if subop in (0, 1, 2, 4):  # MUL, DIV, ASH, XOR
            dec = _decode_operand(drv, w & 0x3F, pc_cur)
            if dec is None:
                return unsupported(f"Truncated PDP-11 EIS opcode 0x{w:04X} at $0x{va:04X}")
            opnd, next_va = dec
            size = (next_va - va) & 0xFFFF
            raw = drv.read_bytes(va, size)
            if subop == 0:  # MUL src, Rn
                rd_stmts = _emit_read_op(opnd, "_s", "_ea", False, next_va)
                stmts = ["{ " + " ".join(rd_stmts) + f" pdp11_mul(c, {reg}, _s); }}"]
                return DecodedPdp11(
                    va=va, size=size, raw=raw, opcode=w, mnemonic="MUL",
                    disasm=f"MUL {opnd.text}, {REG_NAMES[reg]}", stmts=stmts,
                )
            if subop == 1:  # DIV src, Rn
                rd_stmts = _emit_read_op(opnd, "_s", "_ea", False, next_va)
                stmts = ["{ " + " ".join(rd_stmts) + f" pdp11_div(c, {reg}, _s); }}"]
                return DecodedPdp11(
                    va=va, size=size, raw=raw, opcode=w, mnemonic="DIV",
                    disasm=f"DIV {opnd.text}, {REG_NAMES[reg]}", stmts=stmts,
                )
            if subop == 2:  # ASH src, Rn
                rd_stmts = _emit_read_op(opnd, "_s", "_ea", False, next_va)
                stmts = ["{ " + " ".join(rd_stmts) + f" c->r[{reg}] = pdp11_ash(c, c->r[{reg}], _s); }}"]
                return DecodedPdp11(
                    va=va, size=size, raw=raw, opcode=w, mnemonic="ASH",
                    disasm=f"ASH {opnd.text}, {REG_NAMES[reg]}", stmts=stmts,
                )
            # subop == 4: XOR Rn, dst
            if opnd.mode == 0:
                in_d = f"0x{next_va:04x}u" if opnd.reg == 7 else f"c->r[{opnd.reg}]"
                stmts = [
                    f"{{ uint16_t _r = (uint16_t)({in_d} ^ c->r[{reg}]); "
                    f"c->r[{opnd.reg}] = _r; pdp11_set_nz16(c, _r); }}"
                ]
                if opnd.reg == 7:
                    stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
                    return DecodedPdp11(
                        va=va, size=size, raw=raw, opcode=w, mnemonic="XOR",
                        disasm=f"XOR {REG_NAMES[reg]}, {opnd.text}", stmts=stmts,
                        terminates=True, falls_through=False,
                    )
            else:
                ea_stmts, _ = _emit_ea_stmts(opnd, "_ea", False, next_va)
                stmts = [
                    "{ " + " ".join(ea_stmts) +
                    f" uint16_t _r = (uint16_t)(pdp11_r16(c, _ea) ^ c->r[{reg}]); "
                    "pdp11_w16(c, _ea, _r); pdp11_set_nz16(c, _r); }"
                ]
            return DecodedPdp11(
                va=va, size=size, raw=raw, opcode=w, mnemonic="XOR",
                disasm=f"XOR {REG_NAMES[reg]}, {opnd.text}", stmts=stmts,
            )
        return unsupported(f"Unsupported PDP-11 EIS opcode 0x{w:04X} (0{w:06o}) at $0x{va:04X}")

    # 7. Double-operand instructions (op4 in 1..6, 9..14)
    double_ops: Dict[int, Tuple[str, bool]] = {
        0o01: ("MOV", False),
        0o02: ("CMP", False),
        0o03: ("BIT", False),
        0o04: ("BIC", False),
        0o05: ("BIS", False),
        0o06: ("ADD", False),
        0o11: ("MOVB", True),
        0o12: ("CMPB", True),
        0o13: ("BITB", True),
        0o14: ("BICB", True),
        0o15: ("BISB", True),
        0o16: ("SUB", False),
    }
    if op4 in double_ops:
        mn, is_byte = double_ops[op4]
        dec_s = _decode_operand(drv, (w >> 6) & 0x3F, pc_cur)
        if dec_s is None:
            return unsupported(f"Truncated PDP-11 {mn} src at $0x{va:04X}")
        src_op, pc_mid = dec_s
        dec_d = _decode_operand(drv, w & 0x3F, pc_mid)
        if dec_d is None:
            return unsupported(f"Truncated PDP-11 {mn} dst at $0x{va:04X}")
        dst_op, next_va = dec_d
        size = (next_va - va) & 0xFFFF
        raw = drv.read_bytes(va, size)

        ctype = "uint8_t" if is_byte else "uint16_t"
        rd_fn = "pdp11_r8" if is_byte else "pdp11_r16"
        wr_fn = "pdp11_w8" if is_byte else "pdp11_w16"
        nz_fn = "pdp11_set_nz8" if is_byte else "pdp11_set_nz16"
        src_stmts = _emit_read_op(src_op, "_s", "_sea", is_byte, next_va)
        writes_pc = (dst_op.mode == 0 and dst_op.reg == 7 and mn not in ("CMP", "CMPB", "BIT", "BITB"))
        static_pc_tgt: Optional[int] = None

        if mn in ("MOV", "MOVB"):
            if dst_op.mode == 0:
                if mn == "MOV" and dst_op.reg == 7 and src_op.mode == 2 and src_op.reg == 7 and src_op.ext is not None:
                    static_pc_tgt = src_op.ext & 0xFFFF
                body = src_stmts + [
                    _emit_write_reg(dst_op.reg, "_s", is_byte, sign_extend=(mn == "MOVB")),
                    f"{nz_fn}(c, _s);",
                ]
            else:
                dea_stmts, _ = _emit_ea_stmts(dst_op, "_dea", is_byte, next_va)
                body = src_stmts + dea_stmts + [
                    f"{wr_fn}(c, _dea, _s);",
                    f"{nz_fn}(c, _s);",
                ]
        elif mn in ("CMP", "CMPB"):
            dst_stmts = _emit_read_op(dst_op, "_d", "_dea", is_byte, next_va)
            cmp_fn = "pdp11_cmp8" if is_byte else "pdp11_cmp16"
            body = src_stmts + dst_stmts + [f"{cmp_fn}(c, _s, _d);"]
        elif mn in ("BIT", "BITB"):
            dst_stmts = _emit_read_op(dst_op, "_d", "_dea", is_byte, next_va)
            body = src_stmts + dst_stmts + [f"{nz_fn}(c, ({ctype})(_s & _d));"]
        elif mn in ("BIC", "BICB", "BIS", "BISB"):
            op_expr = f"({ctype})(_d & ({ctype})~_s)" if mn.startswith("BIC") else f"({ctype})(_d | _s)"
            if dst_op.mode == 0:
                in_d = f"0x{next_va & 0xFF:02x}u" if (dst_op.reg == 7 and is_byte) else (
                    f"0x{next_va:04x}u" if dst_op.reg == 7 else (
                        f"(uint8_t)(c->r[{dst_op.reg}] & 0xFFu)" if is_byte else f"c->r[{dst_op.reg}]"
                    )
                )
                body = src_stmts + [
                    f"{ctype} _d = {in_d};",
                    f"{ctype} _r = {op_expr};",
                    _emit_write_reg(dst_op.reg, "_r", is_byte),
                    f"{nz_fn}(c, _r);",
                ]
            else:
                dea_stmts, _ = _emit_ea_stmts(dst_op, "_dea", is_byte, next_va)
                body = src_stmts + dea_stmts + [
                    f"{ctype} _d = {rd_fn}(c, _dea);",
                    f"{ctype} _r = {op_expr};",
                    f"{wr_fn}(c, _dea, _r);",
                    f"{nz_fn}(c, _r);",
                ]
        else:  # ADD / SUB (word)
            alu_fn = "pdp11_add16" if mn == "ADD" else "pdp11_sub16"
            if dst_op.mode == 0:
                in_d = f"0x{next_va:04x}u" if dst_op.reg == 7 else f"c->r[{dst_op.reg}]"
                body = src_stmts + [f"c->r[{dst_op.reg}] = {alu_fn}(c, {in_d}, _s);"]
            else:
                dea_stmts, _ = _emit_ea_stmts(dst_op, "_dea", False, next_va)
                body = src_stmts + dea_stmts + [
                    f"pdp11_w16(c, _dea, {alu_fn}(c, pdp11_r16(c, _dea), _s));"
                ]

        stmts = ["{ " + " ".join(body) + " }"]
        if writes_pc:
            if static_pc_tgt is not None:
                stmts.append(_tail_target(pfx, static_pc_tgt, leader_set))
                return DecodedPdp11(
                    va=va, size=size, raw=raw, opcode=w, mnemonic=mn,
                    disasm=f"{mn} {src_op.text}, {dst_op.text}", stmts=stmts,
                    terminates=True, branch_targets=(static_pc_tgt,), falls_through=False,
                )
            stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            return DecodedPdp11(
                va=va, size=size, raw=raw, opcode=w, mnemonic=mn,
                disasm=f"{mn} {src_op.text}, {dst_op.text}", stmts=stmts,
                terminates=True, falls_through=False,
            )
        return DecodedPdp11(
            va=va, size=size, raw=raw, opcode=w, mnemonic=mn,
            disasm=f"{mn} {src_op.text}, {dst_op.text}", stmts=stmts,
        )

    return unsupported(f"Unsupported DEC PDP-11 opcode 0x{w:04X} (0{w:06o}) at $0x{va:04X}")


# ============================================================================
# Recursive-Descent Basic-Block Discovery & C Lifter
# ============================================================================

def discover_pdp11_blocks(
    drv: LoadedDriver,
    extra_roots: Optional[Sequence[int]] = None,
) -> Tuple[Dict[int, DecodedPdp11], List[int]]:
    """Fixed-point recursive-descent basic-block discovery for DEC PDP-11 binaries."""
    insns: Dict[int, DecodedPdp11] = {}
    leaders: Set[int] = set()
    queue: List[int] = []

    def add_seed(va: int) -> None:
        va &= 0xFFFF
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
            ins = decode_pdp11_insn(drv, va, "_tmp", dummy_leaders)
            if ins is None:
                break
            insns[va] = ins
            for tgt in ins.branch_targets:
                add_seed(tgt)
            if ins.terminates:
                break
            va = (va + ins.size) & 0xFFFF

    sorted_leaders = sorted(v for v in leaders if v in insns)
    return insns, sorted_leaders


def lift_pdp11_driver(
    drv: LoadedDriver,
    prefix: str = "pdp11_v7",
    extra_roots: Optional[Sequence[int]] = None,
    embed_image: bool = True,
    strict: bool = True,
) -> LiftResult:
    """Lift a DEC PDP-11 (`arch="pdp11"`) 1975 Research Unix V7 `a.out` binary into portable C."""
    if drv.arch != "pdp11":
        raise ValueError(f"lift_pdp11_driver requires arch='pdp11', got {drv.arch!r}")

    raw_pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in drv.name.lower())
    pfx = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in raw_pfx)
    if not pfx or pfx[0].isdigit():
        pfx = "pdp11_" + pfx

    discovered, sorted_leaders = discover_pdp11_blocks(drv, extra_roots=extra_roots)
    leader_set = set(sorted_leaders)

    blocks: Dict[int, List[DecodedPdp11]] = {}
    total_insns = 0
    unsupported: List[str] = []

    for l_va in sorted_leaders:
        blk: List[DecodedPdp11] = []
        va = l_va
        while va in discovered:
            if va != l_va and va in leader_set:
                break
            ins = decode_pdp11_insn(drv, va, pfx, leader_set)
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
            va = (va + ins.size) & 0xFFFF
        blocks[l_va] = blk

    up = pfx.upper()
    out: List[str] = []
    out.append("#define JANUS_NEED_PDP11_RUNTIME")
    out.append(RUNTIME_HEADER)
    out.append("#ifndef PDP11_RET_SENTINEL")
    out.append(f"#define PDP11_RET_SENTINEL 0x{PDP11_RET_SENTINEL:04x}u")
    out.append("#endif")
    out.append(_PDP11_EXTRA_HELPERS)
    out.append("")
    out.append(f"/* JANUS-AOT Lifted DEC PDP-11 Driver: {drv.name} */")
    out.append(f"/* Format: {drv.fmt} | Arch: {drv.arch} | Input SHA-256: {drv.sha256} */")
    out.append(
        f"/* ImageBase: $0x{drv.image_base:04X} (0{drv.image_base:06o}) "
        f"| EntryVA: $0x{drv.entry_va:04X} (0{drv.entry_va:06o}) "
        f"| Blocks: {len(sorted_leaders)} | Insns: {total_insns} */"
    )
    out.append("")
    out.append(f"#define {up}_IMAGE_BASE   0x{drv.image_base:04x}u")
    out.append(f"#define {up}_IMAGE_SIZE   0x{len(drv.image):04x}u")
    out.append(f"#define {up}_ENTRY_VA     0x{drv.entry_va:04x}u")
    out.append(f"#define {up}_BLOCK_COUNT  {len(sorted_leaders)}u")
    for ename, eva in sorted(drv.exports.items()):
        san = "".join(ch if ch.isalnum() else "_" for ch in ename).upper()
        if san and not san[0].isdigit():
            out.append(f"#define {up}_EXPORT_{san} 0x{eva:04x}u")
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

    # Forward declarations
    out.append(f"static void {pfx}_dispatch_pc(janus_pdp11_cpu_t *c);")
    out.append(f"static void {pfx}_dispatch(janus_pdp11_cpu_t *c, uint16_t target);")
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:04x}(janus_pdp11_cpu_t *c);")
    out.append("")

    # Basic block functions
    for l_va in sorted_leaders:
        blk = blocks[l_va]
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:04x}(janus_pdp11_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            words_hex = " ".join(
                f"{struct.unpack_from('<H', ins.raw, i)[0]:04X}"
                for i in range(0, len(ins.raw) - 1, 2)
            ).ljust(14)
            out.append(f"    /* ${ins.va:04X} (0{ins.va:06o}): {words_hex} | {ins.disasm} */")
            if ins.is_unsupported:
                out.append(f"    /* UNSUPPORTED: {ins.unsupported_reason} */")
                out.append(f"    c->r[7] = 0x{ins.va:04x}u; c->halted = 1; return;")
                terminated = True
                break
            for st in ins.stmts:
                out.append(f"    {st}")
            if ins.terminates:
                terminated = True
                break
        if not terminated and blk:
            last = blk[-1]
            fall_va = (last.va + last.size) & 0xFFFF
            out.append(f"    {_tail_target(pfx, fall_va, leader_set)}")
        out.append("}")
        out.append("")

    # 1-arg MUSTTAIL PC dispatcher (fail-closed on unknown target)
    out.append(f"static void {pfx}_dispatch_pc(janus_pdp11_cpu_t *c) {{")
    out.append("    if (c->halted) return;")
    out.append("    uint16_t target = c->r[7];")
    out.append("    if (target == PDP11_RET_SENTINEL) return;")
    out.append("    switch (target) {")
    for l_va in sorted_leaders:
        out.append(f"        case 0x{l_va:04x}u: JANUS_MUSTTAIL return {pfx}_bb_{l_va:04x}(c);")
    out.append("        default:")
    out.append("            if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = (uint32_t)target; }")
    out.append("            c->halted = 1;")
    out.append("            return;")
    out.append("    }")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_dispatch(janus_pdp11_cpu_t *c, uint16_t target) {{")
    out.append("    c->r[7] = target;")
    out.append(f"    {pfx}_dispatch_pc(c);")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_pdp11_cpu_t *c, uint16_t entry_va) {{")
    out.append("    /* Push PDP11_RET_SENTINEL (0xFFFE) so final RTS PC returns cleanly */")
    out.append("    pdp11_push(c, PDP11_RET_SENTINEL);")
    out.append(f"    {pfx}_dispatch(c, entry_va);")
    out.append("}")
    out.append("")

    res = LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="pdp11",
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
# Clean-Room Two-Pass DEC PDP-11 Assembler & Unix V7 a.out Packager
# ============================================================================

_REG_MAP: Dict[str, int] = {
    "R0": 0, "R1": 1, "R2": 2, "R3": 3,
    "R4": 4, "R5": 5, "R6": 6, "SP": 6, "R7": 7, "PC": 7,
}

_EXPR_TOK_RE = re.compile(
    r"\s*(?:"
    r"(?P<hex>0[xX][0-9A-Fa-f]+|\$[0-9A-Fa-f]+)"
    r"|(?P<oct>0[oO][0-7]+|0[0-7]+)"
    r"|(?P<bin>0[bB][01]+)"
    r"|(?P<dec>[0-9]+)"
    r"|(?P<char>'(?:\\.|[^'\\])')"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<op><<|>>|[+\-*/&|^~()])"
    r")"
)

_ASM_DOUBLE_OPS: Dict[str, int] = {
    "MOV": 0o010000, "MOVB": 0o110000,
    "CMP": 0o020000, "CMPB": 0o120000,
    "BIT": 0o030000, "BITB": 0o130000,
    "BIC": 0o040000, "BICB": 0o140000,
    "BIS": 0o050000, "BISB": 0o150000,
    "ADD": 0o060000, "SUB": 0o160000,
}

_ASM_SINGLE_OPS: Dict[str, int] = {
    "JMP": 0o000100, "SWAB": 0o000300,
    "CLR": 0o005000, "CLRB": 0o105000,
    "COM": 0o005100, "COMB": 0o105100,
    "INC": 0o005200, "INCB": 0o105200,
    "DEC": 0o005300, "DECB": 0o105300,
    "NEG": 0o005400, "NEGB": 0o105400,
    "ADC": 0o005500, "ADCB": 0o105500,
    "SBC": 0o005600, "SBCB": 0o105600,
    "TST": 0o005700, "TSTB": 0o105700,
    "ROR": 0o006000, "RORB": 0o106000,
    "ROL": 0o006100, "ROLB": 0o106100,
    "ASR": 0o006200, "ASRB": 0o106200,
    "ASL": 0o006300, "ASLB": 0o106300,
    "SXT": 0o006700,
}

_ASM_BRANCH_OPS: Dict[str, int] = {
    "BR": 0o000400,
    "BNE": 0o001000,
    "BEQ": 0o001400,
    "BGE": 0o002000,
    "BLT": 0o002400,
    "BGT": 0o003000,
    "BLE": 0o003400,
    "BPL": 0o100000,
    "BMI": 0o100400,
    "BHI": 0o101000,
    "BLOS": 0o101400,
    "BVC": 0o102000,
    "BVS": 0o102400,
    "BCC": 0o103000, "BHIS": 0o103000,
    "BCS": 0o103400, "BLO": 0o103400,
}

_ASM_FIXED_OPS: Dict[str, int] = {
    "HALT": 0o000000,
    "WAIT": 0o000001,
    "RTI": 0o000002,
    "RTT": 0o000006,
    "NOP": 0o000240,
    "CLC": 0o000241,
    "CLV": 0o000242,
    "CLZ": 0o000244,
    "CLN": 0o000250,
    "CCC": 0o000257,
    "SEC": 0o000261,
    "SEV": 0o000262,
    "SEZ": 0o000264,
    "SEN": 0o000270,
    "SCC": 0o000277,
    "RETURN": 0o000207,  # RTS PC alias
}


def _strip_comment(line: str) -> str:
    in_sq = False
    in_dq = False
    esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if ch == "\\" and (in_sq or in_dq):
            esc = True
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == ";" and not in_sq and not in_dq:
            return line[:idx]
    return line


def _split_csv(text: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    in_sq = in_dq = esc = False
    depth = 0
    for ch in text:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\" and (in_sq or in_dq):
            cur.append(ch)
            esc = True
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            cur.append(ch)
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
            cur.append(ch)
        elif not in_sq and not in_dq:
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


def _unescape_ascii(lit: str) -> bytes:
    if len(lit) < 2 or lit[0] != '"' or lit[-1] != '"':
        raise ValueError(f"Expected quoted ASCII string, got {lit!r}")
    out = bytearray()
    i = 1
    end = len(lit) - 1
    while i < end:
        ch = lit[i]
        if ch == "\\" and i + 1 < end:
            nxt = lit[i + 1]
            esc_map = {"n": 0x0A, "r": 0x0D, "t": 0x09, "0": 0x00, "\\": 0x5C, '"': 0x22}
            if nxt in esc_map:
                out.append(esc_map[nxt])
                i += 2
            elif nxt == "x" and i + 3 < end:
                out.append(int(lit[i + 2 : i + 4], 16))
                i += 4
            else:
                out.append(ord(nxt) & 0xFF)
                i += 2
        else:
            out.append(ord(ch) & 0xFF)
            i += 1
    return bytes(out)


def _eval_expr(expr: str, symbols: Dict[str, int], *, allow_unresolved: bool = False) -> Optional[int]:
    tokens: List[Tuple[str, str]] = []
    pos = 0
    s = expr.strip()
    while pos < len(s):
        m = _EXPR_TOK_RE.match(s, pos)
        if not m:
            raise ValueError(f"Invalid PDP-11 expression token at {s[pos:]!r} in {expr!r}")
        kind = m.lastgroup
        assert kind is not None
        tokens.append((kind, m.group(kind)))
        pos = m.end()
    if not tokens:
        raise ValueError(f"Empty expression: {expr!r}")

    idx = 0
    unresolved = False

    def peek() -> Optional[Tuple[str, str]]:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> Tuple[str, str]:
        nonlocal idx
        t = tokens[idx]
        idx += 1
        return t

    def parse_or() -> int:
        v = parse_xor()
        while (t := peek()) is not None and t == ("op", "|"):
            consume()
            v = v | parse_xor()
        return v

    def parse_xor() -> int:
        v = parse_and()
        while (t := peek()) is not None and t == ("op", "^"):
            consume()
            v = v ^ parse_and()
        return v

    def parse_and() -> int:
        v = parse_shift()
        while (t := peek()) is not None and t == ("op", "&"):
            consume()
            v = v & parse_shift()
        return v

    def parse_shift() -> int:
        v = parse_add()
        while (t := peek()) is not None and t[0] == "op" and t[1] in ("<<", ">>"):
            op = consume()[1]
            r = parse_add()
            v = (v << r) if op == "<<" else (v >> r)
        return v

    def parse_add() -> int:
        v = parse_mul()
        while (t := peek()) is not None and t[0] == "op" and t[1] in ("+", "-"):
            op = consume()[1]
            r = parse_mul()
            v = (v + r) if op == "+" else (v - r)
        return v

    def parse_mul() -> int:
        v = parse_unary()
        while (t := peek()) is not None and t[0] == "op" and t[1] in ("*", "/"):
            op = consume()[1]
            r = parse_unary()
            v = (v * r) if op == "*" else (v // r if r != 0 else 0)
        return v

    def parse_unary() -> int:
        t = peek()
        if t is None:
            raise ValueError(f"Unexpected end of expression: {expr!r}")
        if t == ("op", "+"):
            consume()
            return parse_unary()
        if t == ("op", "-"):
            consume()
            return -parse_unary()
        if t == ("op", "~"):
            consume()
            return ~parse_unary()
        return parse_primary()

    def parse_primary() -> int:
        nonlocal unresolved
        t = peek()
        if t is None:
            raise ValueError(f"Unexpected end of expression: {expr!r}")
        kind, val = consume()
        if kind == "hex":
            return int(val[1:] if val.startswith("$") else val[2:], 16)
        if kind == "oct":
            return int(val[2:] if val.lower().startswith("0o") else val, 8)
        if kind == "bin":
            return int(val[2:], 2)
        if kind == "dec":
            return int(val, 10)
        if kind == "char":
            inner = val[1:-1]
            if inner.startswith("\\") and len(inner) == 2:
                return {"n": 10, "r": 13, "t": 9, "0": 0}.get(inner[1], ord(inner[1]))
            return ord(inner[0])
        if kind == "ident":
            if val in symbols:
                return symbols[val]
            if allow_unresolved:
                unresolved = True
                return 0
            raise ValueError(f"Undefined PDP-11 symbol: {val!r}")
        if kind == "op" and val == "(":
            v = parse_or()
            if peek() != ("op", ")"):
                raise ValueError(f"Unclosed '(' in expression: {expr!r}")
            consume()
            return v
        raise ValueError(f"Unexpected token {val!r} in expression: {expr!r}")

    res = parse_or()
    if idx != len(tokens):
        raise ValueError(f"Trailing tokens in expression: {expr!r}")
    return None if unresolved else res


_IDX_OP_RE = re.compile(r"^(@?)(.+?)\(\s*([A-Za-z][A-Za-z0-9])\s*\)$")


def _parse_pdp11_operand(text: str) -> Tuple[int, int, Optional[Tuple[str, bool]]]:
    """Parse one PDP-11 operand.

    Returns `(mode, reg, ext_info)` where `ext_info` is `None` or `(expr_str, is_pc_rel)`.
    """
    s = text.strip()
    su = s.upper()
    # Mode 0: Rn
    if su in _REG_MAP:
        return 0, _REG_MAP[su], None
    # Mode 1: (Rn) or @Rn
    if su.startswith("@") and su[1:].strip() in _REG_MAP:
        return 1, _REG_MAP[su[1:].strip()], None
    m1 = re.match(r"^\(\s*([A-Za-z][A-Za-z0-9])\s*\)$", su)
    if m1 and m1.group(1) in _REG_MAP:
        return 1, _REG_MAP[m1.group(1)], None
    # Mode 2: (Rn)+ or #imm
    m2 = re.match(r"^\(\s*([A-Za-z][A-Za-z0-9])\s*\)\+$", su)
    if m2 and m2.group(1) in _REG_MAP:
        return 2, _REG_MAP[m2.group(1)], None
    if s.startswith("#"):
        return 2, 7, (s[1:].strip(), False)
    # Mode 3: @(Rn)+ or @#abs
    m3 = re.match(r"^@\(\s*([A-Za-z][A-Za-z0-9])\s*\)\+$", su)
    if m3 and m3.group(1) in _REG_MAP:
        return 3, _REG_MAP[m3.group(1)], None
    if s.startswith("@#"):
        return 3, 7, (s[2:].strip(), False)
    # Mode 4: -(Rn)
    m4 = re.match(r"^-\(\s*([A-Za-z][A-Za-z0-9])\s*\)$", su)
    if m4 and m4.group(1) in _REG_MAP:
        return 4, _REG_MAP[m4.group(1)], None
    # Mode 5: @-(Rn)
    m5 = re.match(r"^@-\(\s*([A-Za-z][A-Za-z0-9])\s*\)$", su)
    if m5 and m5.group(1) in _REG_MAP:
        return 5, _REG_MAP[m5.group(1)], None
    # Mode 6/7: X(Rn) or @X(Rn)
    mi = _IDX_OP_RE.match(s)
    if mi and mi.group(3).upper() in _REG_MAP:
        is_def = (mi.group(1) == "@")
        expr_s = mi.group(2).strip()
        reg = _REG_MAP[mi.group(3).upper()]
        return (7 if is_def else 6), reg, (expr_s, False)
    # Mode 7 PC-relative deferred: @expr
    if s.startswith("@"):
        return 7, 7, (s[1:].strip(), True)
    # Mode 6 PC-relative: expr
    return 6, 7, (s, True)


def _parse_reg_only(text: str, line_no: int) -> int:
    su = text.strip().upper()
    if su not in _REG_MAP:
        raise ValueError(f"Line {line_no}: expected PDP-11 register (R0..R7/SP/PC), got {text!r}")
    return _REG_MAP[su]


def assemble_pdp11(
    lines: Union[str, Sequence[str]],
    origin: int = 0,
) -> Tuple[bytes, Dict[str, int]]:
    """Clean-room two-pass DEC PDP-11 assembler.

    Supports labels, `NAME = expr` equates, `.org`, `.word`, `.byte`, `.ascii`,
    `.asciz`, `.even`, `.space`/`.blkb`, hex (`0x..`/`$..`), octal (`0o..`/`0..`),
    decimal, all 8 PDP-11 addressing modes, double/single/EIS/branch/control
    instructions.

    Returns `(machine_code_bytes, label_to_address_dict)`.
    """
    src_lines = lines.splitlines() if isinstance(lines, str) else list(lines)
    symbols: Dict[str, int] = {}
    labels: Dict[str, int] = {}
    items: List[Tuple[int, str, object]] = []  # (pc, kind, payload)

    pc = origin & 0xFFFF
    start_origin: Optional[int] = None

    def ensure_started() -> None:
        nonlocal start_origin
        if start_origin is None:
            start_origin = pc

    # Pass 1: parse directives & instructions, compute addresses
    for line_no, raw_line in enumerate(src_lines, start=1):
        line = _strip_comment(raw_line).strip()
        if not line:
            continue

        # Symbol assignment: NAME = expr
        eq_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", line)
        if eq_m and not line.upper().startswith(("MOV", "CMP", "ADD", "SUB")):
            sname, sexpr = eq_m.group(1), eq_m.group(2)
            val = _eval_expr(sexpr, symbols, allow_unresolved=False)
            assert val is not None
            symbols[sname] = val
            continue

        # Leading label(s): lbl:
        while True:
            lm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$", line)
            if not lm:
                break
            lname, rest = lm.group(1), lm.group(2).strip()
            symbols[lname] = pc
            labels[lname] = pc
            line = rest
            if not line:
                break
        if not line:
            continue

        parts = line.split(None, 1)
        head = parts[0]
        arg_str = parts[1].strip() if len(parts) > 1 else ""
        head_u = head.upper()

        # Directives
        if head_u == ".ORG":
            new_pc = _eval_expr(arg_str, symbols, allow_unresolved=False)
            assert new_pc is not None
            new_pc &= 0xFFFF
            if start_origin is None:
                start_origin = new_pc
                pc = new_pc
            else:
                if new_pc < pc:
                    raise ValueError(f"Line {line_no}: .org 0x{new_pc:04X} moves backward from 0x{pc:04X}")
                if new_pc > pc:
                    items.append((pc, "pad", new_pc - pc))
                    pc = new_pc
            continue

        if head_u == ".EVEN":
            ensure_started()
            if pc & 1:
                items.append((pc, "pad", 1))
                pc = (pc + 1) & 0xFFFF
            continue

        if head_u in (".SPACE", ".BLKB"):
            ensure_started()
            cnt = _eval_expr(arg_str, symbols, allow_unresolved=False)
            assert cnt is not None and cnt >= 0
            if cnt > 0:
                items.append((pc, "pad", cnt))
                pc = (pc + cnt) & 0xFFFF
            continue

        if head_u == ".WORD":
            ensure_started()
            args = _split_csv(arg_str)
            if not args:
                raise ValueError(f"Line {line_no}: .word requires at least one argument")
            items.append((pc, "word", (line_no, args)))
            pc = (pc + 2 * len(args)) & 0xFFFF
            continue

        if head_u == ".BYTE":
            ensure_started()
            args = _split_csv(arg_str)
            if not args:
                raise ValueError(f"Line {line_no}: .byte requires at least one argument")
            b_items: List[Tuple[str, object]] = []
            blen = 0
            for a in args:
                if a.startswith('"') and a.endswith('"'):
                    bs = _unescape_ascii(a)
                    b_items.append(("bytes", bs))
                    blen += len(bs)
                else:
                    b_items.append(("expr", a))
                    blen += 1
            items.append((pc, "byte", (line_no, b_items)))
            pc = (pc + blen) & 0xFFFF
            continue

        if head_u in (".ASCII", ".ASCIZ"):
            ensure_started()
            args = _split_csv(arg_str)
            bs = bytearray()
            for a in args:
                bs.extend(_unescape_ascii(a))
                if head_u == ".ASCIZ":
                    bs.append(0)
            items.append((pc, "raw", bytes(bs)))
            pc = (pc + len(bs)) & 0xFFFF
            continue

        # Executable instructions require word alignment
        ensure_started()
        if pc & 1:
            raise ValueError(f"Line {line_no}: PDP-11 instruction {head_u} at odd address 0x{pc:04X} (add .even)")

        if head_u in _ASM_FIXED_OPS:
            if arg_str:
                raise ValueError(f"Line {line_no}: {head_u} takes no operands, got {arg_str!r}")
            items.append((pc, "fixed", _ASM_FIXED_OPS[head_u]))
            pc = (pc + 2) & 0xFFFF
            continue

        if head_u in ("TRAP", "EMT"):
            base_op = 0o104400 if head_u == "TRAP" else 0o104000
            expr_s = arg_str or "0"
            items.append((pc, "trap", (line_no, base_op, expr_s)))
            pc = (pc + 2) & 0xFFFF
            continue

        if head_u == "RTS":
            reg = _parse_reg_only(arg_str or "PC", line_no)
            items.append((pc, "fixed", 0o000200 | reg))
            pc = (pc + 2) & 0xFFFF
            continue

        if head_u in _ASM_BRANCH_OPS:
            if not arg_str:
                raise ValueError(f"Line {line_no}: branch {head_u} requires target expression")
            items.append((pc, "branch", (line_no, head_u, _ASM_BRANCH_OPS[head_u], arg_str)))
            pc = (pc + 2) & 0xFFFF
            continue

        if head_u == "SOB":
            args = _split_csv(arg_str)
            if len(args) != 2:
                raise ValueError(f"Line {line_no}: SOB requires 2 operands (Rn, target), got {arg_str!r}")
            reg = _parse_reg_only(args[0], line_no)
            items.append((pc, "sob", (line_no, reg, args[1])))
            pc = (pc + 2) & 0xFFFF
            continue

        if head_u == "CALL":  # Convenience alias: CALL dst -> JSR PC, dst
            mode, reg, ext_info = _parse_pdp11_operand(arg_str)
            if mode == 0:
                raise ValueError(f"Line {line_no}: CALL cannot use register mode")
            opw = 0o004700 | (mode << 3) | reg
            ext_list = [ext_info] if ext_info is not None else []
            items.append((pc, "op_ext", (line_no, opw, ext_list)))
            pc = (pc + 2 + 2 * len(ext_list)) & 0xFFFF
            continue

        if head_u == "JSR":
            args = _split_csv(arg_str)
            if len(args) != 2:
                raise ValueError(f"Line {line_no}: JSR requires 2 operands (Rn, dst), got {arg_str!r}")
            lreg = _parse_reg_only(args[0], line_no)
            mode, reg, ext_info = _parse_pdp11_operand(args[1])
            if mode == 0:
                raise ValueError(f"Line {line_no}: JSR dst cannot use register mode")
            opw = 0o004000 | (lreg << 6) | (mode << 3) | reg
            ext_list = [ext_info] if ext_info is not None else []
            items.append((pc, "op_ext", (line_no, opw, ext_list)))
            pc = (pc + 2 + 2 * len(ext_list)) & 0xFFFF
            continue

        if head_u in ("MUL", "DIV", "ASH"):
            args = _split_csv(arg_str)
            if len(args) != 2:
                raise ValueError(f"Line {line_no}: {head_u} requires 2 operands (src, Rn), got {arg_str!r}")
            mode, reg, ext_info = _parse_pdp11_operand(args[0])
            dreg = _parse_reg_only(args[1], line_no)
            base_map = {"MUL": 0o070000, "DIV": 0o071000, "ASH": 0o072000}
            opw = base_map[head_u] | (dreg << 6) | (mode << 3) | reg
            ext_list = [ext_info] if ext_info is not None else []
            items.append((pc, "op_ext", (line_no, opw, ext_list)))
            pc = (pc + 2 + 2 * len(ext_list)) & 0xFFFF
            continue

        if head_u == "XOR":
            args = _split_csv(arg_str)
            if len(args) != 2:
                raise ValueError(f"Line {line_no}: XOR requires 2 operands (Rn, dst), got {arg_str!r}")
            sreg = _parse_reg_only(args[0], line_no)
            mode, reg, ext_info = _parse_pdp11_operand(args[1])
            opw = 0o074000 | (sreg << 6) | (mode << 3) | reg
            ext_list = [ext_info] if ext_info is not None else []
            items.append((pc, "op_ext", (line_no, opw, ext_list)))
            pc = (pc + 2 + 2 * len(ext_list)) & 0xFFFF
            continue

        if head_u in _ASM_SINGLE_OPS:
            if not arg_str:
                raise ValueError(f"Line {line_no}: {head_u} requires 1 operand")
            mode, reg, ext_info = _parse_pdp11_operand(arg_str)
            if head_u == "JMP" and mode == 0:
                raise ValueError(f"Line {line_no}: JMP cannot use register mode")
            opw = _ASM_SINGLE_OPS[head_u] | (mode << 3) | reg
            ext_list = [ext_info] if ext_info is not None else []
            items.append((pc, "op_ext", (line_no, opw, ext_list)))
            pc = (pc + 2 + 2 * len(ext_list)) & 0xFFFF
            continue

        if head_u in _ASM_DOUBLE_OPS:
            args = _split_csv(arg_str)
            if len(args) != 2:
                raise ValueError(f"Line {line_no}: {head_u} requires 2 operands, got {arg_str!r}")
            sm, sr, sext = _parse_pdp11_operand(args[0])
            dm, dr, dext = _parse_pdp11_operand(args[1])
            opw = _ASM_DOUBLE_OPS[head_u] | (sm << 9) | (sr << 6) | (dm << 3) | dr
            ext_list: List[Tuple[str, bool]] = []
            if sext is not None:
                ext_list.append(sext)
            if dext is not None:
                ext_list.append(dext)
            items.append((pc, "op_ext", (line_no, opw, ext_list)))
            pc = (pc + 2 + 2 * len(ext_list)) & 0xFFFF
            continue

        raise ValueError(f"Line {line_no}: unknown PDP-11 mnemonic or directive {head!r}")

    # Pass 2: resolve symbols & emit little-endian machine code
    out = bytearray()
    for item_pc, kind, payload in items:
        if kind == "pad":
            out.extend(b"\x00" * int(payload))  # type: ignore[arg-type]
        elif kind == "raw":
            out.extend(payload)  # type: ignore[arg-type]
        elif kind == "fixed":
            out.extend(struct.pack("<H", int(payload) & 0xFFFF))  # type: ignore[arg-type]
        elif kind == "trap":
            line_no, base_op, expr_s = payload  # type: ignore[misc]
            v = _eval_expr(expr_s, symbols, allow_unresolved=False)
            assert v is not None
            if not (0 <= v <= 0xFF):
                raise ValueError(f"Line {line_no}: trap vector out of range: {v}")
            out.extend(struct.pack("<H", base_op | (v & 0xFF)))
        elif kind == "word":
            line_no, args = payload  # type: ignore[misc]
            for a in args:
                v = _eval_expr(a, symbols, allow_unresolved=False)
                assert v is not None
                if not (-32768 <= v <= 65535):
                    raise ValueError(f"Line {line_no}: .word out of range: {v}")
                out.extend(struct.pack("<H", v & 0xFFFF))
        elif kind == "byte":
            line_no, b_items = payload  # type: ignore[misc]
            for bk, bv in b_items:
                if bk == "bytes":
                    out.extend(bv)
                else:
                    v = _eval_expr(bv, symbols, allow_unresolved=False)
                    assert v is not None
                    if not (-128 <= v <= 255):
                        raise ValueError(f"Line {line_no}: .byte out of range: {v}")
                    out.append(v & 0xFF)
        elif kind == "branch":
            line_no, mn, base_op, expr_s = payload  # type: ignore[misc]
            tgt = _eval_expr(expr_s, symbols, allow_unresolved=False)
            assert tgt is not None
            delta_bytes = tgt - ((item_pc + 2) & 0xFFFF)
            if delta_bytes & 1:
                raise ValueError(f"Line {line_no}: {mn} target 0x{tgt:04X} is not word-aligned")
            delta_words = delta_bytes // 2
            if not (-128 <= delta_words <= 127):
                raise ValueError(
                    f"Line {line_no}: {mn} target 0x{tgt:04X} out of 8-bit word range "
                    f"from 0x{item_pc:04X} ({delta_words} words)"
                )
            out.extend(struct.pack("<H", base_op | (delta_words & 0xFF)))
        elif kind == "sob":
            line_no, reg, expr_s = payload  # type: ignore[misc]
            tgt = _eval_expr(expr_s, symbols, allow_unresolved=False)
            assert tgt is not None
            delta_bytes = ((item_pc + 2) & 0xFFFF) - tgt
            if delta_bytes < 0 or (delta_bytes & 1) or (delta_bytes // 2) > 63:
                raise ValueError(
                    f"Line {line_no}: SOB target 0x{tgt:04X} must be 0..126 bytes backward from 0x{item_pc + 2:04X}"
                )
            off6 = (delta_bytes // 2) & 0x3F
            out.extend(struct.pack("<H", 0o077000 | (reg << 6) | off6))
        elif kind == "op_ext":
            line_no, opw, ext_list = payload  # type: ignore[misc]
            out.extend(struct.pack("<H", opw & 0xFFFF))
            cur_ext_pc = (item_pc + 2) & 0xFFFF
            for expr_s, is_pc_rel in ext_list:
                cur_ext_pc = (cur_ext_pc + 2) & 0xFFFF
                v = _eval_expr(expr_s, symbols, allow_unresolved=False)
                assert v is not None
                if is_pc_rel:
                    word_val = (v - cur_ext_pc) & 0xFFFF
                else:
                    if not (-32768 <= v <= 65535):
                        raise ValueError(f"Line {line_no}: operand value out of 16-bit range: {v}")
                    word_val = v & 0xFFFF
                out.extend(struct.pack("<H", word_val))
        else:
            raise AssertionError(f"Unknown PDP-11 assembler item kind: {kind}")

    return bytes(out), labels


def package_pdp11_aout(
    text: bytes,
    data: bytes = b"",
    entry: int = 0,
    symbols: Optional[Union[Dict[str, int], Sequence[Tuple[str, int, int]]]] = None,
) -> bytes:
    """Package PDP-11 `.text`, `.data`, and 12-byte `nlist` symbols as a 1975 Research Unix V7 `0407` `a.out`.

    Header layout (`<8H`, 16 bytes):
      - `a_magic = 0x0107` (`0407` octal, impure executable)
      - `a_text  = len(text)` (word-aligned, non-zero)
      - `a_data  = len(data)` (word-aligned)
      - `a_bss   = 0`
      - `a_syms  = len(sym_table)` (12 bytes per `nlist` entry: 8B name + 2B type + 2B value)
      - `a_entry = entry & 0xFFFF`
      - `a_unused = 0`
      - `a_flag  = 1` (relocation info stripped -> `16 + a_text + a_data + a_syms == len(raw)`)
    """
    t_bytes = bytes(text)
    if len(t_bytes) == 0:
        raise ValueError("PDP-11 a.out .text section cannot be empty")
    if len(t_bytes) & 1:
        t_bytes += b"\x00"
    d_bytes = bytes(data)
    if len(d_bytes) & 1:
        d_bytes += b"\x00"

    sym_buf = bytearray()
    if symbols:
        if isinstance(symbols, dict):
            for sname, sval in symbols.items():
                name8 = sname.encode("ascii", errors="replace")[:8].ljust(8, b"\x00")
                stype = 0x0022 if (sval & 0xFFFF) < len(t_bytes) else 0x0023  # N_EXT|N_TEXT or N_DATA
                sym_buf.extend(name8)
                sym_buf.extend(struct.pack("<HH", stype, sval & 0xFFFF))
        else:
            for sname, stype, sval in symbols:
                name8 = sname.encode("ascii", errors="replace")[:8].ljust(8, b"\x00")
                sym_buf.extend(name8)
                sym_buf.extend(struct.pack("<HH", stype & 0xFFFF, sval & 0xFFFF))

    hdr = struct.pack(
        "<8H",
        PDP11_AOUT_OMAGIC,
        len(t_bytes) & 0xFFFF,
        len(d_bytes) & 0xFFFF,
        0,
        len(sym_buf) & 0xFFFF,
        entry & 0xFFFF,
        0,
        1,  # a_flag = 1 (stripped relocs)
    )
    return hdr + t_bytes + d_bytes + bytes(sym_buf)


# ============================================================================
# Authentic 1975 Research Unix V7 DEC PDP-11 UNIBUS DP8390/NE2000 Driver
# ============================================================================

def expected_unix_v7_arp_frame() -> bytes:
    """Return the exact 60-byte Ethernet ARP frame emitted by the 1975 Unix V7 PDP-11 driver."""
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")                  # 0..5:   Dst MAC (broadcast)
    frame.extend(UNIX_V7_ARP_MAC)                              # 6..11:  Src MAC (52:54:00:11:07:75)
    frame.extend(struct.pack(">H", 0x0806))                    # 12..13: EtherType ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))    # 14..21: Eth/IPv4/6/4/Request
    frame.extend(UNIX_V7_ARP_MAC)                              # 22..27: Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                        # 28..31: Sender IP (10.0.2.15)
    frame.extend(b"\x00\x00\x00")                              # 32..34: Target MAC prefix (3 B)
    frame.extend(UNIX_V7_ARP_SENTINEL)                         # 35..59: 25-byte ASCII sentinel
    assert len(frame) == 60
    return bytes(frame)


def build_unix_v7_pdp11_ne2000_aout() -> bytes:
    """Build an authentic 1975 Research Unix V7 DEC PDP-11 `0407` `a.out` UNIBUS DP8390 driver.

    Drives a UNIBUS DP8390/NE2000 controller mapped at `0xE300..0xE30F` (`0161400..0161417` octal):
      - Probes card presence (`ISR == 0xFF` -> returns `R0 = 0xFFFF` without TX)
      - Initializes DP8390 (`DCR=0x48`, `PSTART=0x46`, `PSTOP=0x80`, `BNRY=0x46`,
        `RCR=0x04`, `TCR=0x00`)
      - Streams a 60-byte Ethernet ARP frame (MAC `52:54:00:11:07:75`, EtherType `0x0806`,
        ASCII sentinel `JANUS-UNIX-V7-PDP11-1975!`) via `(R1)+` and `SOB`
      - Triggers TX (`CR=0x26`) and returns `R0 = 60` via `RTS PC`.
    """
    frame = expected_unix_v7_arp_frame()
    frame_rows: List[str] = []
    for i in range(0, len(frame), 10):
        chunk = frame[i : i + 10]
        frame_rows.append("    .byte " + ", ".join(f"0x{b:02X}" for b in chunk))
    frame_asm = "\n".join(frame_rows)

    asm_src = f"""
; 1975 Research Unix V7 DEC PDP-11 UNIBUS DP8390/NE2000 Driver
; UNIBUS register window: 0xE300..0xE30F (0161400..0161417 octal)
CR     = 0161400
PSTART = 0161401
PSTOP  = 0161402
BNRY   = 0161403
TPSR   = 0161404
TBCR0  = 0161405
TBCR1  = 0161406
ISR    = 0161407
RSAR0  = 0161410
RSAR1  = 0161411
RBCR0  = 0161412
RBCR1  = 0161413
RCR    = 0161414
TCR    = 0161415
DCR    = 0161416
DATA   = 0161417

    .org 0x0000
v7_entry:
    ; 1. Presence probe: floating UNIBUS reads 0xFF at ISR
    CMPB @#ISR, #0xFF
    BEQ card_absent

    ; 2. Initialize DP8390 Page 0 registers
    MOVB #0x21, @#CR       ; Page 0, Abort DMA, STOP
    MOVB #0x48, @#DCR      ; 8-bit DMA, normal operation, 8-byte FIFO
    MOVB #0x46, @#PSTART   ; RX ring start page 0x46
    MOVB #0x80, @#PSTOP    ; RX ring stop page 0x80
    MOVB #0x46, @#BNRY     ; Boundary pointer 0x46
    MOVB #0xFF, @#ISR      ; Clear pending interrupts
    MOVB #0x22, @#CR       ; Page 0, Abort DMA, START
    MOVB #0x04, @#RCR      ; Accept broadcast packets
    CLRB @#TCR             ; Normal transmit mode (0x00)

    ; 3. Call ARP frame transmitter subroutine
    JSR PC, tx_arp
    RTS PC

card_absent:
    MOV #0xFFFF, R0
    RTS PC

tx_arp:
    ; Program DP8390 Remote DMA Write: 60 bytes to SRAM 0x4000
    CLRB @#RSAR0
    MOVB #0x40, @#RSAR1
    MOVB #60, @#RBCR0
    CLRB @#RBCR1
    MOVB #0x12, @#CR       ; Page 0, Remote Write, START

    ; Stream 60-byte Ethernet ARP frame to UNIBUS DATA port using (R1)+ and SOB
    MOV #arp_frm, R1
    MOV #60, R2
tx_loop:
    MOVB (R1)+, @#DATA
    SOB R2, tx_loop

    ; Trigger DP8390 Packet Transmit from page 0x40, 60 bytes
    MOVB #0x40, @#TPSR
    MOVB #60, @#TBCR0
    CLRB @#TBCR1
    MOVB #0x26, @#CR       ; Page 0, Abort DMA, TXP, START
    MOV #60, R0
    RTS PC

    .even
data_start:
arp_frm:
{frame_asm}
    .even
"""
    raw_img, labels = assemble_pdp11(asm_src, origin=0)
    data_off = labels["data_start"]
    text_sec = raw_img[:data_off]
    data_sec = raw_img[data_off:]
    syms = {
        "_v7main": labels["v7_entry"],
        "_txarp": labels["tx_arp"],
        "_absent": labels["card_absent"],
        "_arpfrm": labels["arp_frm"],
    }
    return package_pdp11_aout(text_sec, data=data_sec, entry=labels["v7_entry"], symbols=syms)


# ============================================================================
# Independent Clean-Room Pure-Python DEC PDP-11 Reference CPU
# ============================================================================

@dataclass
class CpuPdp11Trace:
    r: List[int]
    psw: int
    insns_executed: int
    halted: bool
    ram: bytearray


def run_pdp11_cpu(
    ram: Union[bytearray, bytes],
    entry_pc: int,
    *,
    load_addr: int = 0,
    regs: Optional[Sequence[int]] = None,
    sp: int = 0xD000,
    psw: int = 0,
    io_read: Optional[Callable[[int, int], Optional[int]]] = None,
    io_write: Optional[Callable[[int, int, int], Optional[bool]]] = None,
    on_trap: Optional[Callable[[int, List[int]], None]] = None,
    max_steps: int = 500_000,
    push_sentinel: bool = True,
) -> CpuPdp11Trace:
    """Independent pure-Python DEC PDP-11 CPU reference interpreter (64 KB address space).

    Completely independent of the C lifter. Executes raw PDP-11 machine code from
    `entry_pc`, routing UNIBUS I/O page (`0xE000..0xFFFF`) or any address through
    optional `io_read(addr, width)` and `io_write(addr, val, width)` hooks.

    Hook conventions:
      - `io_read(addr, width)`: return an int to override read, or `None` for RAM.
        Also supports 1-arg `(addr)` callbacks transparently if `io_read` takes 1 arg.
      - `io_write(addr, val, width)`: return `True` if handled as MMIO, or
        `False`/`None` to also store into RAM. Also supports 2-arg `(addr, val)`.

    Stops cleanly (`halted=False`) when `RTS PC` pops `PDP11_RET_SENTINEL` (`0xFFFE`),
    or halts (`halted=True`) on `HALT`, illegal opcode, or `max_steps`.
    """
    if len(ram) == 0x10000 and load_addr == 0:
        mem = bytearray(ram)
    else:
        mem = bytearray(0x10000)
        end = load_addr + len(ram)
        if load_addr < 0 or end > 0x10000:
            raise ValueError(f"RAM slice [{load_addr:#x}, {end:#x}) outside 64 KB address space")
        mem[load_addr:end] = ram

    r = [0] * 8
    if regs is not None:
        for i, v in enumerate(regs[:8]):
            r[i] = int(v) & 0xFFFF
    else:
        r[6] = sp & 0xFFFF
    r[7] = entry_pc & 0xFFFF
    psw_v = psw & 0xFFFF

    # Detect 1-arg/2-arg vs 2-arg/3-arg I/O hooks once
    io_r_arity = 0
    if io_read is not None:
        import inspect
        try:
            sig = inspect.signature(io_read)
            io_r_arity = len([p for p in sig.parameters.values() if p.default is inspect.Parameter.empty])
        except (TypeError, ValueError):
            io_r_arity = 2
    io_w_arity = 0
    if io_write is not None:
        import inspect
        try:
            sig = inspect.signature(io_write)
            io_w_arity = len([p for p in sig.parameters.values() if p.default is inspect.Parameter.empty])
        except (TypeError, ValueError):
            io_w_arity = 3

    def r8(addr: int) -> int:
        addr &= 0xFFFF
        if io_read is not None:
            v = io_read(addr) if io_r_arity == 1 else io_read(addr, 1)  # type: ignore[call-arg]
            if v is not None:
                return int(v) & 0xFF
        return mem[addr]

    def w8(addr: int, val: int) -> None:
        addr &= 0xFFFF
        val &= 0xFF
        if io_write is not None:
            handled = io_write(addr, val) if io_w_arity == 2 else io_write(addr, val, 1)  # type: ignore[call-arg]
            if handled:
                return
        mem[addr] = val

    def r16(addr: int) -> int:
        addr &= 0xFFFE
        if io_read is not None and addr >= PDP11_UNIBUS_BASE:
            v = io_read(addr) if io_r_arity == 1 else io_read(addr, 2)  # type: ignore[call-arg]
            if v is not None:
                return int(v) & 0xFFFF
        return mem[addr] | (mem[(addr + 1) & 0xFFFF] << 8)

    def w16(addr: int, val: int) -> None:
        addr &= 0xFFFE
        val &= 0xFFFF
        if io_write is not None and addr >= PDP11_UNIBUS_BASE:
            handled = io_write(addr, val) if io_w_arity == 2 else io_write(addr, val, 2)  # type: ignore[call-arg]
            if handled:
                return
        mem[addr] = val & 0xFF
        mem[(addr + 1) & 0xFFFF] = (val >> 8) & 0xFF

    def push(val: int) -> None:
        r[6] = (r[6] - 2) & 0xFFFF
        w16(r[6], val)

    def pop() -> int:
        v = r16(r[6])
        r[6] = (r[6] + 2) & 0xFFFF
        return v

    def fetch_word() -> int:
        v = r16(r[7])
        r[7] = (r[7] + 2) & 0xFFFF
        return v

    def eval_ea(spec: int, is_byte: bool) -> Tuple[bool, int]:
        """Evaluate operand specifier. Returns `(is_reg, reg_or_addr)`."""
        mode = (spec >> 3) & 7
        reg = spec & 7
        step = 1 if (is_byte and reg < 6) else 2
        if mode == 0:
            return True, reg
        if mode == 1:
            return False, r[reg]
        if mode == 2:
            ea = r[reg]
            r[reg] = (r[reg] + step) & 0xFFFF
            return False, ea
        if mode == 3:
            ptr = r[reg]
            r[reg] = (r[reg] + 2) & 0xFFFF
            return False, r16(ptr)
        if mode == 4:
            r[reg] = (r[reg] - step) & 0xFFFF
            return False, r[reg]
        if mode == 5:
            r[reg] = (r[reg] - 2) & 0xFFFF
            return False, r16(r[reg])
        if mode == 6:
            disp = fetch_word()
            return False, (r[reg] + disp) & 0xFFFF
        # mode == 7
        disp = fetch_word()
        return False, r16((r[reg] + disp) & 0xFFFF)

    def read_loc(is_reg: bool, loc: int, is_byte: bool) -> int:
        if is_reg:
            return (r[loc] & 0xFF) if is_byte else r[loc]
        return r8(loc) if is_byte else r16(loc)

    def write_loc(is_reg: bool, loc: int, val: int, is_byte: bool, sign_ext: bool = False) -> None:
        if is_reg:
            if not is_byte:
                r[loc] = val & 0xFFFF
            elif sign_ext:
                b = val & 0xFF
                r[loc] = (b | 0xFF00) if (b & 0x80) else b
            else:
                r[loc] = (r[loc] & 0xFF00) | (val & 0xFF)
        else:
            if is_byte:
                w8(loc, val & 0xFF)
            else:
                w16(loc, val & 0xFFFF)

    def set_nz_v0(val: int, is_byte: bool) -> None:
        nonlocal psw_v
        mask = 0xFF if is_byte else 0xFFFF
        sign = 0x80 if is_byte else 0x8000
        v = val & mask
        psw_v = (psw_v & ~(PDP11_N | PDP11_Z | PDP11_V)) | (PDP11_N if (v & sign) else 0) | (PDP11_Z if v == 0 else 0)

    def set_flags(n: bool, z: bool, v: bool, c: bool) -> None:
        nonlocal psw_v
        psw_v = (
            (psw_v & ~0x000F)
            | (PDP11_N if n else 0)
            | (PDP11_Z if z else 0)
            | (PDP11_V if v else 0)
            | (PDP11_C if c else 0)
        )

    if push_sentinel:
        push(PDP11_RET_SENTINEL)

    insns_executed = 0
    halted = False

    while True:
        if r[7] == PDP11_RET_SENTINEL:
            break
        if insns_executed >= max_steps:
            halted = True
            break

        op_pc = r[7]
        w = fetch_word()
        insns_executed += 1

        # Fixed control ops
        if w == 0o000000:  # HALT
            r[7] = op_pc
            halted = True
            break
        if w == 0o000001:  # WAIT
            continue
        if w in (0o000002, 0o000006):  # RTI / RTT
            r[7] = pop()
            psw_v = pop()
            continue
        if (w & 0o177770) == 0o000200:  # RTS Rn
            reg = w & 7
            if reg == 7:
                r[7] = pop()
            else:
                ret = r[reg]
                r[reg] = pop()
                r[7] = ret
            continue
        if (w & 0o177740) == 0o000240:  # Condition codes / NOP
            mask = w & 0x0F
            if w & 0x10:
                psw_v |= mask
            else:
                psw_v &= ~mask
            continue
        if (w & 0o177400) in (0o104000, 0o104400):  # EMT / TRAP
            if on_trap is not None:
                on_trap(w, r)
            continue

        # Branches
        hi = (w >> 8) & 0xFF
        if hi in BRANCH_TABLE:
            n_f = (psw_v & PDP11_N) != 0
            z_f = (psw_v & PDP11_Z) != 0
            v_f = (psw_v & PDP11_V) != 0
            c_f = (psw_v & PDP11_C) != 0
            cond_map = {
                0x01: True,
                0x02: not z_f,
                0x03: z_f,
                0x04: n_f == v_f,
                0x05: n_f != v_f,
                0x06: (not z_f) and (n_f == v_f),
                0x07: z_f or (n_f != v_f),
                0x80: not n_f,
                0x81: n_f,
                0x82: (not c_f) and (not z_f),
                0x83: c_f or z_f,
                0x84: not v_f,
                0x85: v_f,
                0x86: not c_f,
                0x87: c_f,
            }
            if cond_map[hi]:
                r[7] = (r[7] + 2 * _sext8(w & 0xFF)) & 0xFFFF
            continue

        # JMP / JSR / SWAB
        if (w & 0o177700) == 0o000100:  # JMP
            is_reg, ea = eval_ea(w & 0x3F, False)
            if is_reg:
                r[7] = op_pc
                halted = True
                break
            r[7] = ea
            continue
        if (w & 0o177000) == 0o004000:  # JSR
            reg = (w >> 6) & 7
            is_reg, ea = eval_ea(w & 0x3F, False)
            if is_reg:
                r[7] = op_pc
                halted = True
                break
            push(r[reg])
            r[reg] = r[7]
            r[7] = ea
            continue
        if (w & 0o177700) == 0o000300:  # SWAB
            is_reg, loc = eval_ea(w & 0x3F, False)
            v = read_loc(is_reg, loc, False)
            res = ((v & 0xFF) << 8) | ((v >> 8) & 0xFF)
            write_loc(is_reg, loc, res, False)
            lo = res & 0xFF
            set_flags((lo & 0x80) != 0, lo == 0, False, False)
            continue

        # Single-operand instructions
        sop_code = (w >> 6) & 0o1777
        if sop_code in SINGLE_OP_NAMES:
            mn, is_byte = SINGLE_OP_NAMES[sop_code]
            mask = 0xFF if is_byte else 0xFFFF
            sign = 0x80 if is_byte else 0x8000
            max_pos = 0x7F if is_byte else 0x7FFF
            is_reg, loc = eval_ea(w & 0x3F, is_byte)
            base_mn = mn.rstrip("B") if mn != "SWAB" else mn
            if base_mn == "CLR":
                write_loc(is_reg, loc, 0, is_byte)
                set_flags(False, True, False, False)
            elif base_mn == "TST":
                v = read_loc(is_reg, loc, is_byte)
                set_flags((v & sign) != 0, v == 0, False, False)
            elif base_mn == "SXT":
                neg = (psw_v & PDP11_N) != 0
                res = 0xFFFF if neg else 0x0000
                write_loc(is_reg, loc, res, False)
                psw_v = (psw_v & ~(PDP11_Z | PDP11_V)) | (0 if neg else PDP11_Z)
            else:
                v = read_loc(is_reg, loc, is_byte)
                if base_mn == "COM":
                    res = (~v) & mask
                    write_loc(is_reg, loc, res, is_byte)
                    set_flags((res & sign) != 0, res == 0, False, True)
                elif base_mn == "INC":
                    res = (v + 1) & mask
                    write_loc(is_reg, loc, res, is_byte)
                    psw_v = (
                        (psw_v & ~(PDP11_N | PDP11_Z | PDP11_V))
                        | (PDP11_N if (res & sign) else 0)
                        | (PDP11_Z if res == 0 else 0)
                        | (PDP11_V if v == max_pos else 0)
                    )
                elif base_mn == "DEC":
                    res = (v - 1) & mask
                    write_loc(is_reg, loc, res, is_byte)
                    psw_v = (
                        (psw_v & ~(PDP11_N | PDP11_Z | PDP11_V))
                        | (PDP11_N if (res & sign) else 0)
                        | (PDP11_Z if res == 0 else 0)
                        | (PDP11_V if v == sign else 0)
                    )
                elif base_mn == "NEG":
                    res = (-v) & mask
                    write_loc(is_reg, loc, res, is_byte)
                    set_flags((res & sign) != 0, res == 0, res == sign, res != 0)
                elif base_mn == "ADC":
                    cin = 1 if (psw_v & PDP11_C) else 0
                    res = (v + cin) & mask
                    write_loc(is_reg, loc, res, is_byte)
                    set_flags((res & sign) != 0, res == 0, v == max_pos and bool(cin), v == mask and bool(cin))
                elif base_mn == "SBC":
                    bin_v = 1 if (psw_v & PDP11_C) else 0
                    res = (v - bin_v) & mask
                    write_loc(is_reg, loc, res, is_byte)
                    set_flags((res & sign) != 0, res == 0, v == sign and bool(bin_v), v == 0 and bool(bin_v))
                elif base_mn == "ROR":
                    old_c = sign if (psw_v & PDP11_C) else 0
                    new_c = (v & 1) != 0
                    res = ((v >> 1) | old_c) & mask
                    write_loc(is_reg, loc, res, is_byte)
                    new_n = (res & sign) != 0
                    set_flags(new_n, res == 0, new_n != new_c, new_c)
                elif base_mn == "ROL":
                    old_c = 1 if (psw_v & PDP11_C) else 0
                    new_c = (v & sign) != 0
                    res = ((v << 1) | old_c) & mask
                    write_loc(is_reg, loc, res, is_byte)
                    new_n = (res & sign) != 0
                    set_flags(new_n, res == 0, new_n != new_c, new_c)
                elif base_mn == "ASR":
                    new_c = (v & 1) != 0
                    res = ((v >> 1) | (v & sign)) & mask
                    write_loc(is_reg, loc, res, is_byte)
                    new_n = (res & sign) != 0
                    set_flags(new_n, res == 0, new_n != new_c, new_c)
                elif base_mn == "ASL":
                    new_c = (v & sign) != 0
                    res = (v << 1) & mask
                    write_loc(is_reg, loc, res, is_byte)
                    new_n = (res & sign) != 0
                    set_flags(new_n, res == 0, new_n != new_c, new_c)
                else:
                    raise AssertionError(f"Unhandled single op {mn}")
            continue

        # EIS (07x)
        op4 = (w >> 12) & 0xF
        if op4 == 0o07:
            subop = (w >> 9) & 7
            reg = (w >> 6) & 7
            if subop == 7:  # SOB
                off6 = w & 0x3F
                r[reg] = (r[reg] - 1) & 0xFFFF
                if r[reg] != 0:
                    r[7] = (r[7] - 2 * off6) & 0xFFFF
                continue
            if subop in (0, 1, 2, 4):
                is_reg, loc = eval_ea(w & 0x3F, False)
                if subop == 0:  # MUL
                    src_v = read_loc(is_reg, loc, False)
                    prod = _sext16(r[reg]) * _sext16(src_v)
                    uprod = prod & 0xFFFFFFFF
                    if (reg & 1) == 0:
                        r[reg] = (uprod >> 16) & 0xFFFF
                        r[reg | 1] = uprod & 0xFFFF
                    else:
                        r[reg] = uprod & 0xFFFF
                    set_flags(prod < 0, prod == 0, False, prod < -32768 or prod > 32767)
                    continue
                if subop == 1:  # DIV
                    src_v = read_loc(is_reg, loc, False)
                    divisor = _sext16(src_v)
                    if divisor == 0:
                        set_flags(False, False, True, True)
                        continue
                    udiv = (r[reg] << 16) | r[reg | 1]
                    dividend = udiv - 0x100000000 if (udiv & 0x80000000) else udiv
                    if dividend == -2147483648 and divisor == -1:
                        set_flags(False, False, True, False)
                        continue
                    # C-style truncation toward zero
                    q = int(dividend / divisor)
                    rem = dividend - q * divisor
                    if q < -32768 or q > 32767:
                        set_flags(False, False, True, False)
                        continue
                    r[reg] = q & 0xFFFF
                    r[reg | 1] = rem & 0xFFFF
                    set_flags(q < 0, q == 0, False, False)
                    continue
                if subop == 2:  # ASH
                    cnt_word = read_loc(is_reg, loc, False)
                    sh = cnt_word & 0x3F
                    if sh >= 32:
                        sh -= 64
                    val = r[reg]
                    res = val
                    fl_c = False
                    fl_v = False
                    if sh > 0:
                        if sh < 16:
                            fl_c = ((val >> (16 - sh)) & 1) != 0
                            res = (val << sh) & 0xFFFF
                            full_s = _sext16(val) << sh
                            fl_v = (full_s != _sext16(res))
                        else:
                            fl_c = (sh == 16 and (val & 1) != 0)
                            fl_v = (val != 0)
                            res = 0
                    elif sh < 0:
                        k = -sh
                        if k >= 16:
                            neg = (val & 0x8000) != 0
                            res = 0xFFFF if neg else 0
                            fl_c = neg
                        else:
                            fl_c = ((val >> (k - 1)) & 1) != 0
                            res = (_sext16(val) >> k) & 0xFFFF
                    r[reg] = res
                    set_flags((res & 0x8000) != 0, res == 0, fl_v, fl_c)
                    continue
                # subop == 4: XOR Rn, dst
                dst_v = read_loc(is_reg, loc, False)
                res = (dst_v ^ r[reg]) & 0xFFFF
                write_loc(is_reg, loc, res, False)
                set_nz_v0(res, False)
                continue
            r[7] = op_pc
            halted = True
            break

        # Double-operand instructions
        if op4 in (0o01, 0o02, 0o03, 0o04, 0o05, 0o06, 0o11, 0o12, 0o13, 0o14, 0o15, 0o16):
            is_byte = op4 in (0o11, 0o12, 0o13, 0o14, 0o15)
            mask = 0xFF if is_byte else 0xFFFF
            sign = 0x80 if is_byte else 0x8000
            s_is_reg, s_loc = eval_ea((w >> 6) & 0x3F, is_byte)
            src_v = read_loc(s_is_reg, s_loc, is_byte)
            d_is_reg, d_loc = eval_ea(w & 0x3F, is_byte)

            if op4 in (0o01, 0o11):  # MOV / MOVB
                write_loc(d_is_reg, d_loc, src_v, is_byte, sign_ext=(op4 == 0o11))
                set_nz_v0(src_v, is_byte)
            elif op4 in (0o02, 0o12):  # CMP / CMPB (src - dst)
                dst_v = read_loc(d_is_reg, d_loc, is_byte)
                res = (src_v - dst_v) & mask
                ovf = ((src_v ^ dst_v) & (src_v ^ res) & sign) != 0
                set_flags((res & sign) != 0, res == 0, ovf, src_v < dst_v)
            elif op4 in (0o03, 0o13):  # BIT / BITB
                dst_v = read_loc(d_is_reg, d_loc, is_byte)
                set_nz_v0(src_v & dst_v, is_byte)
            elif op4 in (0o04, 0o14):  # BIC / BICB
                dst_v = read_loc(d_is_reg, d_loc, is_byte)
                res = dst_v & (~src_v & mask)
                write_loc(d_is_reg, d_loc, res, is_byte)
                set_nz_v0(res, is_byte)
            elif op4 in (0o05, 0o15):  # BIS / BISB
                dst_v = read_loc(d_is_reg, d_loc, is_byte)
                res = (dst_v | src_v) & mask
                write_loc(d_is_reg, d_loc, res, is_byte)
                set_nz_v0(res, is_byte)
            elif op4 == 0o06:  # ADD (word)
                dst_v = read_loc(d_is_reg, d_loc, False)
                s_full = dst_v + src_v
                res = s_full & 0xFFFF
                write_loc(d_is_reg, d_loc, res, False)
                ovf = (~(dst_v ^ src_v) & (dst_v ^ res) & 0x8000) != 0
                set_flags((res & 0x8000) != 0, res == 0, ovf, s_full > 0xFFFF)
            else:  # op4 == 0o16: SUB (word)
                dst_v = read_loc(d_is_reg, d_loc, False)
                res = (dst_v - src_v) & 0xFFFF
                write_loc(d_is_reg, d_loc, res, False)
                ovf = ((dst_v ^ src_v) & (dst_v ^ res) & 0x8000) != 0
                set_flags((res & 0x8000) != 0, res == 0, ovf, dst_v < src_v)
            continue

        # Unknown opcode: fail closed
        r[7] = op_pc
        halted = True
        break

    return CpuPdp11Trace(
        r=r,
        psw=psw_v,
        insns_executed=insns_executed,
        halted=halted,
        ram=mem,
    )


__all__ = [
    "PDP11_C",
    "PDP11_V",
    "PDP11_Z",
    "PDP11_N",
    "PDP11_RET_SENTINEL",
    "PDP11_AOUT_OMAGIC",
    "PDP11_UNIBUS_BASE",
    "PDP11_UNIBUS_NE2K_BASE",
    "P11_DP8390_CR",
    "P11_DP8390_PSTART",
    "P11_DP8390_PSTOP",
    "P11_DP8390_BNRY",
    "P11_DP8390_TPSR",
    "P11_DP8390_TBCR0",
    "P11_DP8390_TBCR1",
    "P11_DP8390_ISR",
    "P11_DP8390_RSAR0",
    "P11_DP8390_RSAR1",
    "P11_DP8390_RBCR0",
    "P11_DP8390_RBCR1",
    "P11_DP8390_RCR",
    "P11_DP8390_TCR",
    "P11_DP8390_DCR",
    "P11_DP8390_DATA",
    "UNIX_V7_ARP_MAC",
    "UNIX_V7_ARP_SENTINEL",
    "DecodedOperand",
    "DecodedPdp11",
    "CpuPdp11Trace",
    "decode_pdp11_insn",
    "discover_pdp11_blocks",
    "lift_pdp11_driver",
    "assemble_pdp11",
    "package_pdp11_aout",
    "expected_unix_v7_arp_frame",
    "build_unix_v7_pdp11_ne2000_aout",
    "run_pdp11_cpu",
]
