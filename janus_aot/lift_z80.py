"""Clean-room Zilog Z80 (`arch="z80"`) Basic-Block-to-C Lifter, Two-Pass Assembler,
1974 Digital Research CP/M-80 `.COM` Driver Builder, and Independent Python
Reference CPU Interpreter for JANUS-AOT.

Lifts 1974 Digital Research CP/M-80 Zilog Z80 `.COM` binaries (`fmt="CPM_Z80"`,
`arch="z80"`, TPA origin `$0100`) into portable, inspectable C with:
  - Full core Z80 + `CB`/`ED`/`DD`/`FD` opcode decoding, disassembly, CFG
    discovery, and lifting (loads/stores, register exchanges `EX DE,HL`,
    `EX AF,AF'`, `EXX`, `EX (SP),HL/IX/IY`, stack `PUSH`/`POP`, 8-bit and
    16-bit ALU + `DAA`/`CPL`/`SCF`/`CCF`/`NEG`, accumulator and `CB`
    rotates/shifts/`BIT`/`SET`/`RES`, `LDI`/`LDD`/`LDIR`/`LDDR`/`CPI`/`CPD`/
    `CPIR`/`CPDR`, port `IN`/`OUT`, `IX+d`/`IY+d` indexed memory and `DD CB`/
    `FD CB`, jumps, branches, `DJNZ`, calls, returns, `RST`, `HALT`, and
    CP/M BDOS `CALL 0x0005` hook via `cpu->on_bdos`)
  - Fixed-point recursive-descent basic-block discovery from entry, exports,
    and `extra_roots`
  - One C function per basic block (`<pfx>_bb_<va:04x>`) with 1-arg
    `JANUS_MUSTTAIL` tail-call dispatch (`<pfx>_dispatch_pc`, `<pfx>_dispatch`,
    `<pfx>_call` pushing `Z80_RET_SENTINEL = 0xFFFE`)
  - Original guest `$ADDR`, raw hex bytes, and Z80 disassembly in comments
    beside every lifted instruction (`/* $0110: 3E 21       | LD A, $21 */`)
  - Fail-closed lifting (`strict=True` raises `UnsupportedInstructionError`)
    and fail-closed indirect dispatch (`bus->trap_count++`, `halted = 1`)
  - Built-in clean-room two-pass Z80 assembler (`assemble_z80`) and CP/M-80
    `.COM` packager (`package_cpm_z80_com`)
  - Authentic 1974 CP/M-80 Z80 DP8390/NE2000 `.COM` driver builder
    (`build_cpm80_z80_ne2000_com`) driving S-100 / RC2014 I/O ports
    `0x30..0x3F`, probing `ISR == 0xFF` -> `A = 0xFF`, emitting a 60-byte
    Ethernet ARP frame (MAC `52:54:00:80:19:74`, sentinel
    `JANUS-CPM80-Z80-1974!!!!`), invoking BDOS `CALL 0x0005` (`C=9`), and
    returning `A = 60`
  - Independent clean-room Python Zilog Z80 CPU reference interpreter
    (`run_z80_cpu`) with port I/O and BDOS hooks for bit-exact differential
    verification against compiled C

Clean-room Apache-2.0 implementation with zero external dependencies.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
import struct
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from .formats import LoadedDriver, _looks_like_cpm_z80
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


# ============================================================================
# Zilog Z80 Architectural Constants
# ============================================================================

Z80_C = 0x01
Z80_N = 0x02
Z80_PV = 0x04
Z80_H = 0x10
Z80_Z = 0x40
Z80_S = 0x80

Z80_RET_SENTINEL = 0xFFFE
CPM_TPA_BASE = 0x0100
CPM_CODE_ORIGIN = 0x0110
CPM_BDOS_ENTRY = 0x0005

# S-100 / RC2014 NE2000 / DP8390 I/O port base (0x30..0x3F)
CPM_NE2K_PORT_BASE = 0x30
CPM_DP8390_CR = 0x30
CPM_DP8390_PSTART = 0x31
CPM_DP8390_PSTOP = 0x32
CPM_DP8390_BNRY = 0x33
CPM_DP8390_TPSR = 0x34
CPM_DP8390_TBCR0 = 0x35
CPM_DP8390_TBCR1 = 0x36
CPM_DP8390_ISR = 0x37
CPM_DP8390_RSAR0 = 0x38
CPM_DP8390_RSAR1 = 0x39
CPM_DP8390_RBCR0 = 0x3A
CPM_DP8390_RBCR1 = 0x3B
CPM_DP8390_RCR = 0x3C
CPM_DP8390_TCR = 0x3D
CPM_DP8390_DCR = 0x3E
CPM_DP8390_DATA = 0x3F

CPM_Z80_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x80, 0x19, 0x74])
CPM_Z80_ARP_MAC_STR = "52:54:00:80:19:74"
CPM_Z80_ARP_SENTINEL = b"JANUS-CPM80-Z80-1974!!!!"
assert len(CPM_Z80_ARP_SENTINEL) == 24

_R8_NAMES = ("B", "C", "D", "E", "H", "L", "(HL)", "A")
_R8_FIELDS = ("b", "c", "d", "e", "h", "l", None, "a")
_DD_NAMES = ("BC", "DE", "HL", "SP")
_QQ_NAMES = ("BC", "DE", "HL", "AF")
_CC_NAMES = ("NZ", "Z", "NC", "C", "PO", "PE", "P", "M")
_CC_EXPRS = (
    "(c->f & Z80_Z) == 0u",
    "(c->f & Z80_Z) != 0u",
    "(c->f & Z80_C) == 0u",
    "(c->f & Z80_C) != 0u",
    "(c->f & Z80_PV) == 0u",
    "(c->f & Z80_PV) != 0u",
    "(c->f & Z80_S) == 0u",
    "(c->f & Z80_S) != 0u",
)
_ALU_NAMES = ("ADD", "ADC", "SUB", "SBC", "AND", "XOR", "OR", "CP")
_CB_ROT_NAMES = ("RLC", "RRC", "RL", "RR", "SLA", "SRA", None, "SRL")


# ============================================================================
# Extra C Runtime Helpers (emitted alongside RUNTIME_HEADER)
# ============================================================================

_Z80_EXTRA_HELPERS = r'''#ifndef JANUS_Z80_EXTRA_HELPERS
#define JANUS_Z80_EXTRA_HELPERS

#ifndef Z80_RET_SENTINEL
#define Z80_RET_SENTINEL 0xFFFEu
#endif

JANUS_INLINE uint16_t z80_bc(const janus_z80_cpu_t *c) {
    return (uint16_t)(((uint16_t)c->b << 8) | (uint16_t)c->c);
}
JANUS_INLINE uint16_t z80_de(const janus_z80_cpu_t *c) {
    return (uint16_t)(((uint16_t)c->d << 8) | (uint16_t)c->e);
}
JANUS_INLINE uint16_t z80_hl(const janus_z80_cpu_t *c) {
    return (uint16_t)(((uint16_t)c->h << 8) | (uint16_t)c->l);
}
JANUS_INLINE uint16_t z80_af(const janus_z80_cpu_t *c) {
    return (uint16_t)(((uint16_t)c->a << 8) | (uint16_t)c->f);
}
JANUS_INLINE void z80_set_bc(janus_z80_cpu_t *c, uint16_t v) {
    c->b = (uint8_t)(v >> 8);
    c->c = (uint8_t)(v & 0xFFu);
}
JANUS_INLINE void z80_set_de(janus_z80_cpu_t *c, uint16_t v) {
    c->d = (uint8_t)(v >> 8);
    c->e = (uint8_t)(v & 0xFFu);
}
JANUS_INLINE void z80_set_hl(janus_z80_cpu_t *c, uint16_t v) {
    c->h = (uint8_t)(v >> 8);
    c->l = (uint8_t)(v & 0xFFu);
}
JANUS_INLINE void z80_set_af(janus_z80_cpu_t *c, uint16_t v) {
    c->a = (uint8_t)(v >> 8);
    c->f = (uint8_t)(v & 0xFFu);
}

JANUS_INLINE void z80_and8(janus_z80_cpu_t *c, uint8_t v) {
    c->a = (uint8_t)(c->a & v);
    c->f = (uint8_t)(z80_szp(c->a) | Z80_H);
}
JANUS_INLINE void z80_xor8(janus_z80_cpu_t *c, uint8_t v) {
    c->a = (uint8_t)(c->a ^ v);
    c->f = z80_szp(c->a);
}
JANUS_INLINE void z80_or8(janus_z80_cpu_t *c, uint8_t v) {
    c->a = (uint8_t)(c->a | v);
    c->f = z80_szp(c->a);
}

JANUS_INLINE uint16_t z80_add16(janus_z80_cpu_t *c, uint16_t a, uint16_t b) {
    uint32_t sum = (uint32_t)a + (uint32_t)b;
    uint8_t h = (((a & 0x0FFFu) + (b & 0x0FFFu)) > 0x0FFFu) ? (uint8_t)Z80_H : 0u;
    uint8_t cf = (sum > 0xFFFFu) ? (uint8_t)Z80_C : 0u;
    c->f = (uint8_t)((c->f & (Z80_S | Z80_Z | Z80_PV)) | h | cf);
    return (uint16_t)sum;
}

JANUS_INLINE void z80_adc_hl(janus_z80_cpu_t *c, uint16_t val) {
    uint16_t hl = z80_hl(c);
    uint32_t cin = (c->f & Z80_C) ? 1u : 0u;
    uint32_t sum = (uint32_t)hl + (uint32_t)val + cin;
    uint16_t res = (uint16_t)sum;
    uint8_t h = (((hl & 0x0FFFu) + (val & 0x0FFFu) + cin) > 0x0FFFu) ? (uint8_t)Z80_H : 0u;
    uint8_t v = ((~(uint32_t)(hl ^ val) & (uint32_t)(hl ^ res) & 0x8000u) != 0u) ? (uint8_t)Z80_PV : 0u;
    z80_set_hl(c, res);
    c->f = (uint8_t)(((res & 0x8000u) ? Z80_S : 0u) | (res == 0u ? Z80_Z : 0u) | h | v | ((sum > 0xFFFFu) ? Z80_C : 0u));
}

JANUS_INLINE void z80_sbc_hl(janus_z80_cpu_t *c, uint16_t val) {
    uint16_t hl = z80_hl(c);
    uint32_t bin = (c->f & Z80_C) ? 1u : 0u;
    int32_t diff = (int32_t)(uint32_t)hl - (int32_t)(uint32_t)val - (int32_t)bin;
    uint16_t res = (uint16_t)diff;
    uint8_t h = (((int32_t)(hl & 0x0FFFu) - (int32_t)(val & 0x0FFFu) - (int32_t)bin) < 0) ? (uint8_t)Z80_H : 0u;
    uint8_t v = (((uint32_t)(hl ^ val) & (uint32_t)(hl ^ res) & 0x8000u) != 0u) ? (uint8_t)Z80_PV : 0u;
    z80_set_hl(c, res);
    c->f = (uint8_t)(((res & 0x8000u) ? Z80_S : 0u) | (res == 0u ? Z80_Z : 0u) | h | v | Z80_N | ((diff < 0) ? Z80_C : 0u));
}

JANUS_INLINE uint8_t z80_rlc(janus_z80_cpu_t *c, uint8_t v) {
    uint8_t b7 = (uint8_t)((v >> 7) & 1u);
    uint8_t res = (uint8_t)((uint8_t)(v << 1) | b7);
    c->f = (uint8_t)(z80_szp(res) | (b7 ? Z80_C : 0u));
    return res;
}
JANUS_INLINE uint8_t z80_rrc(janus_z80_cpu_t *c, uint8_t v) {
    uint8_t b0 = (uint8_t)(v & 1u);
    uint8_t res = (uint8_t)((v >> 1) | (uint8_t)(b0 << 7));
    c->f = (uint8_t)(z80_szp(res) | (b0 ? Z80_C : 0u));
    return res;
}
JANUS_INLINE uint8_t z80_rl(janus_z80_cpu_t *c, uint8_t v) {
    uint8_t b7 = (uint8_t)((v >> 7) & 1u);
    uint8_t oc = (c->f & Z80_C) ? 1u : 0u;
    uint8_t res = (uint8_t)((uint8_t)(v << 1) | oc);
    c->f = (uint8_t)(z80_szp(res) | (b7 ? Z80_C : 0u));
    return res;
}
JANUS_INLINE uint8_t z80_rr(janus_z80_cpu_t *c, uint8_t v) {
    uint8_t b0 = (uint8_t)(v & 1u);
    uint8_t oc = (c->f & Z80_C) ? 0x80u : 0u;
    uint8_t res = (uint8_t)((v >> 1) | oc);
    c->f = (uint8_t)(z80_szp(res) | (b0 ? Z80_C : 0u));
    return res;
}
JANUS_INLINE uint8_t z80_sla(janus_z80_cpu_t *c, uint8_t v) {
    uint8_t b7 = (uint8_t)((v >> 7) & 1u);
    uint8_t res = (uint8_t)(v << 1);
    c->f = (uint8_t)(z80_szp(res) | (b7 ? Z80_C : 0u));
    return res;
}
JANUS_INLINE uint8_t z80_sra(janus_z80_cpu_t *c, uint8_t v) {
    uint8_t b0 = (uint8_t)(v & 1u);
    uint8_t res = (uint8_t)((v >> 1) | (v & 0x80u));
    c->f = (uint8_t)(z80_szp(res) | (b0 ? Z80_C : 0u));
    return res;
}
JANUS_INLINE uint8_t z80_srl(janus_z80_cpu_t *c, uint8_t v) {
    uint8_t b0 = (uint8_t)(v & 1u);
    uint8_t res = (uint8_t)(v >> 1);
    c->f = (uint8_t)(z80_szp(res) | (b0 ? Z80_C : 0u));
    return res;
}
JANUS_INLINE void z80_bit(janus_z80_cpu_t *c, uint8_t bit, uint8_t v) {
    uint8_t m = (uint8_t)(v & (uint8_t)(1u << bit));
    uint8_t cf = (uint8_t)(c->f & Z80_C);
    c->f = (uint8_t)((m == 0u ? (Z80_Z | Z80_PV) : 0u) | ((bit == 7u && m != 0u) ? Z80_S : 0u) | Z80_H | cf);
}

JANUS_INLINE void z80_ex_de_hl(janus_z80_cpu_t *c) {
    uint8_t td = c->d, te = c->e;
    c->d = c->h; c->e = c->l;
    c->h = td; c->l = te;
}
JANUS_INLINE void z80_ex_af(janus_z80_cpu_t *c) {
    uint8_t ta = c->a, tf = c->f;
    c->a = c->a2; c->f = c->f2;
    c->a2 = ta; c->f2 = tf;
}
JANUS_INLINE void z80_exx(janus_z80_cpu_t *c) {
    uint8_t t;
    t = c->b; c->b = c->b2; c->b2 = t;
    t = c->c; c->c = c->c2; c->c2 = t;
    t = c->d; c->d = c->d2; c->d2 = t;
    t = c->e; c->e = c->e2; c->e2 = t;
    t = c->h; c->h = c->h2; c->h2 = t;
    t = c->l; c->l = c->l2; c->l2 = t;
}

JANUS_INLINE void z80_ldi_step(janus_z80_cpu_t *c, int delta) {
    uint16_t hl = z80_hl(c);
    uint16_t de = z80_de(c);
    uint16_t bc = z80_bc(c);
    uint8_t v = z80_r8(c, hl);
    z80_w8(c, de, v);
    hl = (uint16_t)(hl + (uint16_t)(int16_t)delta);
    de = (uint16_t)(de + (uint16_t)(int16_t)delta);
    bc = (uint16_t)(bc - 1u);
    z80_set_hl(c, hl);
    z80_set_de(c, de);
    z80_set_bc(c, bc);
    c->f = (uint8_t)((c->f & (Z80_S | Z80_Z | Z80_C)) | (bc != 0u ? Z80_PV : 0u));
}

JANUS_INLINE void z80_cpi_step(janus_z80_cpu_t *c, int delta) {
    uint16_t hl = z80_hl(c);
    uint16_t bc = z80_bc(c);
    uint8_t val = z80_r8(c, hl);
    uint8_t res = (uint8_t)(c->a - val);
    uint8_t h = (((int)(c->a & 0x0Fu) - (int)(val & 0x0Fu)) < 0) ? (uint8_t)Z80_H : 0u;
    hl = (uint16_t)(hl + (uint16_t)(int16_t)delta);
    bc = (uint16_t)(bc - 1u);
    z80_set_hl(c, hl);
    z80_set_bc(c, bc);
    c->f = (uint8_t)((res & 0x80u) | (res == 0u ? Z80_Z : 0u) | h | (bc != 0u ? Z80_PV : 0u) | Z80_N | (c->f & Z80_C));
}

JANUS_INLINE uint8_t z80_in_c_flags(janus_z80_cpu_t *c) {
    uint8_t v = z80_in8(c, (uint16_t)c->c);
    c->f = (uint8_t)(z80_szp(v) | (c->f & Z80_C));
    return v;
}

#endif /* JANUS_Z80_EXTRA_HELPERS */
'''


# ============================================================================
# Z80 Decoder & Disassembler
# ============================================================================

@dataclass
class DecodedZ80:
    va: int
    size: int
    raw: bytes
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


def _fmt_disp(reg: str, d_u8: int) -> str:
    d = _sext8(d_u8)
    if d >= 0:
        return f"({reg}+${d:02X})"
    return f"({reg}-${-d:02X})"


def _is_code_va(drv: LoadedDriver, va: int) -> bool:
    if not drv.va_in_image(va):
        return False
    return drv.is_code_va(va) if drv.sections else True


def _tail_target(pfx: str, target: int, leader_set: Set[int]) -> str:
    if target in leader_set:
        return f"JANUS_MUSTTAIL return {pfx}_bb_{target:04x}(c);"
    return f"c->pc = 0x{target:04x}u; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"


def _r8_read_c(idx: int) -> str:
    f = _R8_FIELDS[idx]
    if f is None:
        return "z80_r8(c, z80_hl(c))"
    return f"c->{f}"


def _r8_write_c(idx: int, expr: str) -> str:
    f = _R8_FIELDS[idx]
    if f is None:
        return f"z80_w8(c, z80_hl(c), {expr});"
    return f"c->{f} = {expr};"


def _dd_read_c(p: int, hl_override: Optional[str] = None) -> str:
    if p == 0:
        return "z80_bc(c)"
    if p == 1:
        return "z80_de(c)"
    if p == 2:
        return f"c->{hl_override}" if hl_override else "z80_hl(c)"
    return "c->sp"


def _dd_write_c(p: int, expr: str, hl_override: Optional[str] = None) -> str:
    if p == 0:
        return f"z80_set_bc(c, {expr});"
    if p == 1:
        return f"z80_set_de(c, {expr});"
    if p == 2:
        if hl_override:
            return f"c->{hl_override} = {expr};"
        return f"z80_set_hl(c, {expr});"
    return f"c->sp = {expr};"


def _qq_read_c(p: int) -> str:
    if p == 0:
        return "z80_bc(c)"
    if p == 1:
        return "z80_de(c)"
    if p == 2:
        return "z80_hl(c)"
    return "z80_af(c)"


def _qq_write_c(p: int, expr: str) -> str:
    if p == 0:
        return f"z80_set_bc(c, {expr});"
    if p == 1:
        return f"z80_set_de(c, {expr});"
    if p == 2:
        return f"z80_set_hl(c, {expr});"
    return f"z80_set_af(c, {expr});"


def _alu8_stmt(op_y: int, val_expr: str) -> str:
    if op_y == 0:
        return f"z80_add8(c, {val_expr}, 0u);"
    if op_y == 1:
        return f"z80_add8(c, {val_expr}, (c->f & Z80_C) ? 1u : 0u);"
    if op_y == 2:
        return f"z80_sub8(c, {val_expr}, 0u, 1);"
    if op_y == 3:
        return f"z80_sub8(c, {val_expr}, (c->f & Z80_C) ? 1u : 0u, 1);"
    if op_y == 4:
        return f"z80_and8(c, {val_expr});"
    if op_y == 5:
        return f"z80_xor8(c, {val_expr});"
    if op_y == 6:
        return f"z80_or8(c, {val_expr});"
    return f"z80_sub8(c, {val_expr}, 0u, 0);"


def _alu8_disasm(op_y: int, operand_str: str) -> str:
    mn = _ALU_NAMES[op_y]
    if op_y in (0, 1, 3):
        return f"{mn} A, {operand_str}"
    return f"{mn} {operand_str}"


def decode_z80_insn(
    drv: LoadedDriver,
    va: int,
    pfx: str,
    leader_set: Set[int],
) -> Optional[DecodedZ80]:
    """Decode one Zilog Z80 instruction at `va` and generate its lifted C statements."""
    if not _is_code_va(drv, va):
        return None

    img_end = drv.image_base + len(drv.image)

    def need(n: int) -> bool:
        return va + n <= img_end

    def fail(reason: str, size: int = 1) -> DecodedZ80:
        avail = max(1, min(size, img_end - va))
        raw = drv.read_bytes(va, avail)
        return DecodedZ80(
            va=va,
            size=len(raw),
            raw=raw,
            disasm=f".DB {', '.join(f'${b:02X}' for b in raw)}",
            stmts=[],
            terminates=True,
            falls_through=False,
            is_unsupported=True,
            unsupported_reason=reason,
        )

    op = drv.read_u8(va)

    # ------------------------------------------------------------------
    # CB Prefix (Bit / Shift / Rotate)
    # ------------------------------------------------------------------
    if op == 0xCB:
        if not need(2):
            return fail(f"Truncated CB instruction at ${va:04X}", 1)
        cb = drv.read_u8(va + 1)
        raw = drv.read_bytes(va, 2)
        x = cb >> 6
        y = (cb >> 3) & 7
        z = cb & 7
        rname = _R8_NAMES[z]
        stmts: List[str] = []
        if x == 0:
            rot = _CB_ROT_NAMES[y]
            if rot is None:
                return fail(f"Unsupported undocumented Z80 opcode CB {cb:02X} at ${va:04X}", 2)
            fn = f"z80_{rot.lower()}"
            disasm = f"{rot} {rname}"
            if z == 6:
                stmts.append(f"{{ uint16_t _ea = z80_hl(c); z80_w8(c, _ea, {fn}(c, z80_r8(c, _ea))); }}")
            else:
                rf = _R8_FIELDS[z]
                stmts.append(f"c->{rf} = {fn}(c, c->{rf});")
        elif x == 1:
            disasm = f"BIT {y}, {rname}"
            stmts.append(f"z80_bit(c, {y}u, {_r8_read_c(z)});")
        elif x == 2:
            disasm = f"RES {y}, {rname}"
            mask = (~(1 << y)) & 0xFF
            if z == 6:
                stmts.append(f"{{ uint16_t _ea = z80_hl(c); z80_w8(c, _ea, (uint8_t)(z80_r8(c, _ea) & 0x{mask:02x}u)); }}")
            else:
                rf = _R8_FIELDS[z]
                stmts.append(f"c->{rf} &= 0x{mask:02x}u;")
        else:
            disasm = f"SET {y}, {rname}"
            mask = 1 << y
            if z == 6:
                stmts.append(f"{{ uint16_t _ea = z80_hl(c); z80_w8(c, _ea, (uint8_t)(z80_r8(c, _ea) | 0x{mask:02x}u)); }}")
            else:
                rf = _R8_FIELDS[z]
                stmts.append(f"c->{rf} |= 0x{mask:02x}u;")
        return DecodedZ80(va=va, size=2, raw=raw, disasm=disasm, stmts=stmts)

    # ------------------------------------------------------------------
    # ED Prefix (Extended: 16-bit ADC/SBC, Block ops, Port I/O (C), NEG)
    # ------------------------------------------------------------------
    if op == 0xED:
        if not need(2):
            return fail(f"Truncated ED instruction at ${va:04X}", 1)
        ed = drv.read_u8(va + 1)
        y = (ed >> 3) & 7
        z = ed & 7
        p = y >> 1
        q = y & 1
        stmts = []
        terminates = False
        falls_through = True
        branch_targets: Tuple[int, ...] = ()

        if 0x40 <= ed <= 0x7F:
            if z == 0:  # IN r, (C)
                raw = drv.read_bytes(va, 2)
                if y == 6:
                    disasm = "IN (C)"
                    stmts.append("(void)z80_in_c_flags(c);")
                else:
                    rf = _R8_FIELDS[y]
                    disasm = f"IN {_R8_NAMES[y]}, (C)"
                    stmts.append(f"c->{rf} = z80_in_c_flags(c);")
                return DecodedZ80(va=va, size=2, raw=raw, disasm=disasm, stmts=stmts)
            if z == 1:  # OUT (C), r
                raw = drv.read_bytes(va, 2)
                if y == 6:
                    disasm = "OUT (C), 0"
                    stmts.append("z80_out8(c, (uint16_t)c->c, 0u);")
                else:
                    rf = _R8_FIELDS[y]
                    disasm = f"OUT (C), {_R8_NAMES[y]}"
                    stmts.append(f"z80_out8(c, (uint16_t)c->c, c->{rf});")
                return DecodedZ80(va=va, size=2, raw=raw, disasm=disasm, stmts=stmts)
            if z == 2:  # SBC HL, dd / ADC HL, dd
                raw = drv.read_bytes(va, 2)
                if q == 0:
                    disasm = f"SBC HL, {_DD_NAMES[p]}"
                    stmts.append(f"z80_sbc_hl(c, {_dd_read_c(p)});")
                else:
                    disasm = f"ADC HL, {_DD_NAMES[p]}"
                    stmts.append(f"z80_adc_hl(c, {_dd_read_c(p)});")
                return DecodedZ80(va=va, size=2, raw=raw, disasm=disasm, stmts=stmts)
            if z == 3:  # LD (nn), dd / LD dd, (nn)
                if not need(4):
                    return fail(f"Truncated ED {ed:02X} at ${va:04X}", 2)
                raw = drv.read_bytes(va, 4)
                nn = raw[2] | (raw[3] << 8)
                if q == 0:
                    disasm = f"LD (${nn:04X}), {_DD_NAMES[p]}"
                    stmts.append(f"z80_w16(c, 0x{nn:04x}u, {_dd_read_c(p)});")
                else:
                    disasm = f"LD {_DD_NAMES[p]}, (${nn:04X})"
                    stmts.append(_dd_write_c(p, f"z80_r16(c, 0x{nn:04x}u)"))
                return DecodedZ80(va=va, size=4, raw=raw, disasm=disasm, stmts=stmts)
            if ed == 0x44:  # NEG
                raw = drv.read_bytes(va, 2)
                stmts.append("{ uint8_t _old = c->a; c->a = 0u; z80_sub8(c, _old, 0u, 1); }")
                return DecodedZ80(va=va, size=2, raw=raw, disasm="NEG", stmts=stmts)
            if ed in (0x45, 0x4D):  # RETN / RETI
                raw = drv.read_bytes(va, 2)
                disasm = "RETN" if ed == 0x45 else "RETI"
                if ed == 0x45:
                    stmts.append("c->iff1 = c->iff2;")
                stmts.append("c->pc = z80_pop16(c);")
                stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
                return DecodedZ80(va=va, size=2, raw=raw, disasm=disasm, stmts=stmts, terminates=True, falls_through=False)
            if ed in (0x46, 0x56, 0x5E):  # IM 0/1/2
                raw = drv.read_bytes(va, 2)
                imv = {0x46: 0, 0x56: 1, 0x5E: 2}[ed]
                stmts.append(f"c->im = {imv}u;")
                return DecodedZ80(va=va, size=2, raw=raw, disasm=f"IM {imv}", stmts=stmts)
            if ed == 0x47:
                return DecodedZ80(va=va, size=2, raw=drv.read_bytes(va, 2), disasm="LD I, A", stmts=["c->i = c->a;"])
            if ed == 0x4F:
                return DecodedZ80(va=va, size=2, raw=drv.read_bytes(va, 2), disasm="LD R, A", stmts=["c->r = c->a;"])
            if ed == 0x57:
                return DecodedZ80(
                    va=va,
                    size=2,
                    raw=drv.read_bytes(va, 2),
                    disasm="LD A, I",
                    stmts=[
                        "c->a = c->i; c->f = (uint8_t)((c->a & 0x80u) | (c->a == 0u ? Z80_Z : 0u) "
                        "| (c->iff2 ? Z80_PV : 0u) | (c->f & Z80_C));"
                    ],
                )
            if ed == 0x5F:
                return DecodedZ80(
                    va=va,
                    size=2,
                    raw=drv.read_bytes(va, 2),
                    disasm="LD A, R",
                    stmts=[
                        "c->a = c->r; c->f = (uint8_t)((c->a & 0x80u) | (c->a == 0u ? Z80_Z : 0u) "
                        "| (c->iff2 ? Z80_PV : 0u) | (c->f & Z80_C));"
                    ],
                )
            if ed == 0x67:  # RRD
                return DecodedZ80(
                    va=va,
                    size=2,
                    raw=drv.read_bytes(va, 2),
                    disasm="RRD",
                    stmts=[
                        "{ uint16_t _ea = z80_hl(c); uint8_t _m = z80_r8(c, _ea); uint8_t _a = c->a; "
                        "z80_w8(c, _ea, (uint8_t)((_m >> 4) | (uint8_t)((_a & 0x0Fu) << 4))); "
                        "c->a = (uint8_t)((_a & 0xF0u) | (_m & 0x0Fu)); "
                        "c->f = (uint8_t)(z80_szp(c->a) | (c->f & Z80_C)); }"
                    ],
                )
            if ed == 0x6F:  # RLD
                return DecodedZ80(
                    va=va,
                    size=2,
                    raw=drv.read_bytes(va, 2),
                    disasm="RLD",
                    stmts=[
                        "{ uint16_t _ea = z80_hl(c); uint8_t _m = z80_r8(c, _ea); uint8_t _a = c->a; "
                        "z80_w8(c, _ea, (uint8_t)((uint8_t)(_m << 4) | (_a & 0x0Fu))); "
                        "c->a = (uint8_t)((_a & 0xF0u) | (_m >> 4)); "
                        "c->f = (uint8_t)(z80_szp(c->a) | (c->f & Z80_C)); }"
                    ],
                )
        elif ed == 0xA2:  # INI reads the port before decrementing B.
            return DecodedZ80(
                va=va, size=2, raw=drv.read_bytes(va, 2), disasm="INI",
                stmts=[
                    f"{{ uint8_t _v = z80_in8(c, {bc_port}); "
                    "z80_w8(c, z80_hl(c), _v); c->b--; "
                    "z80_set_hl(c, (uint16_t)(z80_hl(c) + 1u)); "
                    "uint16_t _sum = (uint16_t)_v + (uint8_t)(c->c + 1u); "
                    "c->f = (uint8_t)((c->b & 0xa8u) | (!c->b ? Z80_Z : 0u) | "
                    "((_v & 0x80u) ? Z80_N : 0u) | (_sum > 255u ? Z80_C | Z80_H : 0u) | "
                    "(z80_szp((uint8_t)((_sum & 7u) ^ c->b)) & Z80_PV)); }"
                ],
            )
        elif ed == 0xA3:  # OUTI presents the decremented B.
            return DecodedZ80(
                va=va, size=2, raw=drv.read_bytes(va, 2), disasm="OUTI",
                stmts=[
                    "{ uint8_t _v = z80_r8(c, z80_hl(c)); "
                    f"c->b--; z80_out8(c, c->c, _v); "
                    "z80_set_hl(c, (uint16_t)(z80_hl(c) + 1u)); "
                    "uint16_t _sum = (uint16_t)_v + c->l; "
                    "c->f = (uint8_t)((c->b & 0xa8u) | (!c->b ? Z80_Z : 0u) | "
                    "((_v & 0x80u) ? Z80_N : 0u) | (_sum > 255u ? Z80_C | Z80_H : 0u) | "
                    "(z80_szp((uint8_t)((_sum & 7u) ^ c->b)) & Z80_PV)); }"
                ],
            )
        elif ed == 0xA0:
            return DecodedZ80(va=va, size=2, raw=drv.read_bytes(va, 2), disasm="LDI", stmts=["z80_ldi_step(c, 1);"])
        elif ed == 0xA8:
            return DecodedZ80(va=va, size=2, raw=drv.read_bytes(va, 2), disasm="LDD", stmts=["z80_ldi_step(c, -1);"])
        elif ed == 0xB0:
            return DecodedZ80(
                va=va,
                size=2,
                raw=drv.read_bytes(va, 2),
                disasm="LDIR",
                stmts=["do { z80_ldi_step(c, 1); } while (z80_bc(c) != 0u);"],
            )
        elif ed == 0xB8:
            return DecodedZ80(
                va=va,
                size=2,
                raw=drv.read_bytes(va, 2),
                disasm="LDDR",
                stmts=["do { z80_ldi_step(c, -1); } while (z80_bc(c) != 0u);"],
            )
        elif ed == 0xA1:
            return DecodedZ80(va=va, size=2, raw=drv.read_bytes(va, 2), disasm="CPI", stmts=["z80_cpi_step(c, 1);"])
        elif ed == 0xA9:
            return DecodedZ80(va=va, size=2, raw=drv.read_bytes(va, 2), disasm="CPD", stmts=["z80_cpi_step(c, -1);"])
        elif ed == 0xB1:
            return DecodedZ80(
                va=va,
                size=2,
                raw=drv.read_bytes(va, 2),
                disasm="CPIR",
                stmts=["do { z80_cpi_step(c, 1); } while (z80_bc(c) != 0u && (c->f & Z80_Z) == 0u);"],
            )
        elif ed == 0xB9:
            return DecodedZ80(
                va=va,
                size=2,
                raw=drv.read_bytes(va, 2),
                disasm="CPDR",
                stmts=["do { z80_cpi_step(c, -1); } while (z80_bc(c) != 0u && (c->f & Z80_Z) == 0u);"],
            )

        return fail(f"Unsupported Z80 ED opcode ED {ed:02X} at ${va:04X}", 2)

    # ------------------------------------------------------------------
    # DD (IX) / FD (IY) Prefixes
    # ------------------------------------------------------------------
    if op in (0xDD, 0xFD):
        if not need(2):
            return fail(f"Truncated {op:02X} prefix at ${va:04X}", 1)
        xy_name = "IX" if op == 0xDD else "IY"
        xy_field = "ix" if op == 0xDD else "iy"
        op2 = drv.read_u8(va + 1)

        def ea_xy(d_u8: int) -> str:
            return f"(uint16_t)(c->{xy_field} + (uint16_t)(int16_t)(int8_t)0x{d_u8:02x}u)"

        if op2 in (0x69, 0x4D):
            low = op2 == 0x69
            return DecodedZ80(
                va=va, size=2, raw=drv.read_bytes(va, 2),
                disasm=f"LD {xy_name}L, C" if low else f"LD C, {xy_name}L",
                stmts=[f"c->{xy_field} = (uint16_t)((c->{xy_field} & 0xff00u) | c->c);"
                       if low else f"c->c = (uint8_t)c->{xy_field};"],
            )
        if op2 == 0x2D:  # DEC IXL / IYL, preserving the high byte and carry
            return DecodedZ80(
                va=va, size=2, raw=drv.read_bytes(va, 2), disasm=f"DEC {xy_name}L",
                stmts=[
                    f"{{ uint8_t _lo = z80_dec8(c, (uint8_t)c->{xy_field}); "
                    f"c->{xy_field} = (uint16_t)((c->{xy_field} & 0xff00u) | _lo); "
                    "c->f |= _lo & 0x28u; }"
                ],
            )
        if op2 in (0x09, 0x19, 0x29, 0x39):
            p = (op2 >> 4) & 3
            rhs_name = xy_name if p == 2 else _DD_NAMES[p]
            raw = drv.read_bytes(va, 2)
            return DecodedZ80(
                va=va,
                size=2,
                raw=raw,
                disasm=f"ADD {xy_name}, {rhs_name}",
                stmts=[f"c->{xy_field} = z80_add16(c, c->{xy_field}, {_dd_read_c(p, hl_override=xy_field)});"],
            )
        if op2 == 0x21:
            if not need(4):
                return fail(f"Truncated LD {xy_name}, nn at ${va:04X}", 2)
            raw = drv.read_bytes(va, 4)
            nn = raw[2] | (raw[3] << 8)
            return DecodedZ80(va=va, size=4, raw=raw, disasm=f"LD {xy_name}, ${nn:04X}", stmts=[f"c->{xy_field} = 0x{nn:04x}u;"])
        if op2 == 0x22:
            if not need(4):
                return fail(f"Truncated LD (nn), {xy_name} at ${va:04X}", 2)
            raw = drv.read_bytes(va, 4)
            nn = raw[2] | (raw[3] << 8)
            return DecodedZ80(va=va, size=4, raw=raw, disasm=f"LD (${nn:04X}), {xy_name}", stmts=[f"z80_w16(c, 0x{nn:04x}u, c->{xy_field});"])
        if op2 == 0x23:
            return DecodedZ80(va=va, size=2, raw=drv.read_bytes(va, 2), disasm=f"INC {xy_name}", stmts=[f"c->{xy_field} = (uint16_t)(c->{xy_field} + 1u);"])
        if op2 == 0x2A:
            if not need(4):
                return fail(f"Truncated LD {xy_name}, (nn) at ${va:04X}", 2)
            raw = drv.read_bytes(va, 4)
            nn = raw[2] | (raw[3] << 8)
            return DecodedZ80(va=va, size=4, raw=raw, disasm=f"LD {xy_name}, (${nn:04X})", stmts=[f"c->{xy_field} = z80_r16(c, 0x{nn:04x}u);"])
        if op2 == 0x2B:
            return DecodedZ80(va=va, size=2, raw=drv.read_bytes(va, 2), disasm=f"DEC {xy_name}", stmts=[f"c->{xy_field} = (uint16_t)(c->{xy_field} - 1u);"])
        if op2 == 0x34:
            if not need(3):
                return fail(f"Truncated INC ({xy_name}+d) at ${va:04X}", 2)
            raw = drv.read_bytes(va, 3)
            d = raw[2]
            return DecodedZ80(
                va=va,
                size=3,
                raw=raw,
                disasm=f"INC {_fmt_disp(xy_name, d)}",
                stmts=[f"{{ uint16_t _ea = {ea_xy(d)}; z80_w8(c, _ea, z80_inc8(c, z80_r8(c, _ea))); }}"],
            )
        if op2 == 0x35:
            if not need(3):
                return fail(f"Truncated DEC ({xy_name}+d) at ${va:04X}", 2)
            raw = drv.read_bytes(va, 3)
            d = raw[2]
            return DecodedZ80(
                va=va,
                size=3,
                raw=raw,
                disasm=f"DEC {_fmt_disp(xy_name, d)}",
                stmts=[f"{{ uint16_t _ea = {ea_xy(d)}; z80_w8(c, _ea, z80_dec8(c, z80_r8(c, _ea))); }}"],
            )
        if op2 == 0x36:
            if not need(4):
                return fail(f"Truncated LD ({xy_name}+d), n at ${va:04X}", 2)
            raw = drv.read_bytes(va, 4)
            d, n = raw[2], raw[3]
            return DecodedZ80(
                va=va,
                size=4,
                raw=raw,
                disasm=f"LD {_fmt_disp(xy_name, d)}, ${n:02X}",
                stmts=[f"z80_w8(c, {ea_xy(d)}, 0x{n:02x}u);"],
            )
        if op2 in (0x46, 0x4E, 0x56, 0x5E, 0x66, 0x6E, 0x7E):
            if not need(3):
                return fail(f"Truncated LD r, ({xy_name}+d) at ${va:04X}", 2)
            raw = drv.read_bytes(va, 3)
            y = (op2 >> 3) & 7
            d = raw[2]
            return DecodedZ80(
                va=va,
                size=3,
                raw=raw,
                disasm=f"LD {_R8_NAMES[y]}, {_fmt_disp(xy_name, d)}",
                stmts=[f"c->{_R8_FIELDS[y]} = z80_r8(c, {ea_xy(d)});"],
            )
        if op2 in (0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x77):
            if not need(3):
                return fail(f"Truncated LD ({xy_name}+d), r at ${va:04X}", 2)
            raw = drv.read_bytes(va, 3)
            z = op2 & 7
            d = raw[2]
            return DecodedZ80(
                va=va,
                size=3,
                raw=raw,
                disasm=f"LD {_fmt_disp(xy_name, d)}, {_R8_NAMES[z]}",
                stmts=[f"z80_w8(c, {ea_xy(d)}, c->{_R8_FIELDS[z]});"],
            )
        if op2 in (0x86, 0x8E, 0x96, 0x9E, 0xA6, 0xAE, 0xB6, 0xBE):
            if not need(3):
                return fail(f"Truncated ALU ({xy_name}+d) at ${va:04X}", 2)
            raw = drv.read_bytes(va, 3)
            y = (op2 >> 3) & 7
            d = raw[2]
            return DecodedZ80(
                va=va,
                size=3,
                raw=raw,
                disasm=_alu8_disasm(y, _fmt_disp(xy_name, d)),
                stmts=[_alu8_stmt(y, f"z80_r8(c, {ea_xy(d)})")],
            )
        if op2 == 0xE1:
            return DecodedZ80(va=va, size=2, raw=drv.read_bytes(va, 2), disasm=f"POP {xy_name}", stmts=[f"c->{xy_field} = z80_pop16(c);"])
        if op2 == 0xE3:
            return DecodedZ80(
                va=va,
                size=2,
                raw=drv.read_bytes(va, 2),
                disasm=f"EX (SP), {xy_name}",
                stmts=[f"{{ uint16_t _t = z80_r16(c, c->sp); z80_w16(c, c->sp, c->{xy_field}); c->{xy_field} = _t; }}"],
            )
        if op2 == 0xE5:
            return DecodedZ80(va=va, size=2, raw=drv.read_bytes(va, 2), disasm=f"PUSH {xy_name}", stmts=[f"z80_push16(c, c->{xy_field});"])
        if op2 == 0xE9:
            return DecodedZ80(
                va=va,
                size=2,
                raw=drv.read_bytes(va, 2),
                disasm=f"JP ({xy_name})",
                stmts=[f"c->pc = c->{xy_field};", f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"],
                terminates=True,
                falls_through=False,
            )
        if op2 == 0xF9:
            return DecodedZ80(va=va, size=2, raw=drv.read_bytes(va, 2), disasm=f"LD SP, {xy_name}", stmts=[f"c->sp = c->{xy_field};"])
        if op2 == 0xCB:
            if not need(4):
                return fail(f"Truncated {op:02X} CB at ${va:04X}", 2)
            raw = drv.read_bytes(va, 4)
            d, cb = raw[2], raw[3]
            x = cb >> 6
            y = (cb >> 3) & 7
            z = cb & 7
            if z != 6:
                return fail(f"Unsupported undocumented Z80 opcode {op:02X} CB {d:02X} {cb:02X} at ${va:04X}", 4)
            disp_s = _fmt_disp(xy_name, d)
            if x == 0:
                rot = _CB_ROT_NAMES[y]
                if rot is None:
                    return fail(f"Unsupported undocumented Z80 opcode {op:02X} CB {d:02X} {cb:02X} at ${va:04X}", 4)
                fn = f"z80_{rot.lower()}"
                return DecodedZ80(
                    va=va,
                    size=4,
                    raw=raw,
                    disasm=f"{rot} {disp_s}",
                    stmts=[f"{{ uint16_t _ea = {ea_xy(d)}; z80_w8(c, _ea, {fn}(c, z80_r8(c, _ea))); }}"],
                )
            if x == 1:
                return DecodedZ80(
                    va=va,
                    size=4,
                    raw=raw,
                    disasm=f"BIT {y}, {disp_s}",
                    stmts=[f"z80_bit(c, {y}u, z80_r8(c, {ea_xy(d)}));"],
                )
            if x == 2:
                mask = (~(1 << y)) & 0xFF
                return DecodedZ80(
                    va=va,
                    size=4,
                    raw=raw,
                    disasm=f"RES {y}, {disp_s}",
                    stmts=[f"{{ uint16_t _ea = {ea_xy(d)}; z80_w8(c, _ea, (uint8_t)(z80_r8(c, _ea) & 0x{mask:02x}u)); }}"],
                )
            mask = 1 << y
            return DecodedZ80(
                va=va,
                size=4,
                raw=raw,
                disasm=f"SET {y}, {disp_s}",
                stmts=[f"{{ uint16_t _ea = {ea_xy(d)}; z80_w8(c, _ea, (uint8_t)(z80_r8(c, _ea) | 0x{mask:02x}u)); }}"],
            )
        return fail(f"Unsupported Z80 {xy_name} opcode {op:02X} {op2:02X} at ${va:04X}", 2)

    # ------------------------------------------------------------------
    # Unprefixed Opcodes (0x00..0xFF)
    # ------------------------------------------------------------------
    x = op >> 6
    y = (op >> 3) & 7
    z = op & 7
    p = y >> 1
    q = y & 1

    # Quadrant 0 (0x00..0x3F)
    if x == 0:
        if z == 0:
            if y == 0:
                return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="NOP", stmts=["(void)0;"])
            if y == 1:
                return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="EX AF, AF'", stmts=["z80_ex_af(c);"])
            if not need(2):
                return fail(f"Truncated relative branch at ${va:04X}", 1)
            raw = drv.read_bytes(va, 2)
            disp = _sext8(raw[1])
            next_va = (va + 2) & 0xFFFF
            target = (next_va + disp) & 0xFFFF
            if y == 2:  # DJNZ e
                return DecodedZ80(
                    va=va,
                    size=2,
                    raw=raw,
                    disasm=f"DJNZ ${target:04X}",
                    stmts=[
                        "c->b = (uint8_t)(c->b - 1u);",
                        f"if (c->b != 0u) {{ {_tail_target(pfx, target, leader_set)} }}",
                        _tail_target(pfx, next_va, leader_set),
                    ],
                    terminates=True,
                    branch_targets=(target, next_va),
                    falls_through=False,
                )
            if y == 3:  # JR e
                return DecodedZ80(
                    va=va,
                    size=2,
                    raw=raw,
                    disasm=f"JR ${target:04X}",
                    stmts=[_tail_target(pfx, target, leader_set)],
                    terminates=True,
                    branch_targets=(target,),
                    falls_through=False,
                )
            cc_idx = y - 4
            return DecodedZ80(
                va=va,
                size=2,
                raw=raw,
                disasm=f"JR {_CC_NAMES[cc_idx]}, ${target:04X}",
                stmts=[
                    f"if ({_CC_EXPRS[cc_idx]}) {{ {_tail_target(pfx, target, leader_set)} }}",
                    _tail_target(pfx, next_va, leader_set),
                ],
                terminates=True,
                branch_targets=(target, next_va),
                falls_through=False,
            )

        if z == 1:
            if q == 0:  # LD dd, nn
                if not need(3):
                    return fail(f"Truncated LD {_DD_NAMES[p]}, nn at ${va:04X}", 1)
                raw = drv.read_bytes(va, 3)
                nn = raw[1] | (raw[2] << 8)
                return DecodedZ80(
                    va=va,
                    size=3,
                    raw=raw,
                    disasm=f"LD {_DD_NAMES[p]}, ${nn:04X}",
                    stmts=[_dd_write_c(p, f"0x{nn:04x}u")],
                )
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm=f"ADD HL, {_DD_NAMES[p]}",
                stmts=[f"z80_set_hl(c, z80_add16(c, z80_hl(c), {_dd_read_c(p)}));"],
            )

        if z == 2:
            if op == 0x02:
                return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="LD (BC), A", stmts=["z80_w8(c, z80_bc(c), c->a);"])
            if op == 0x0A:
                return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="LD A, (BC)", stmts=["c->a = z80_r8(c, z80_bc(c));"])
            if op == 0x12:
                return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="LD (DE), A", stmts=["z80_w8(c, z80_de(c), c->a);"])
            if op == 0x1A:
                return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="LD A, (DE)", stmts=["c->a = z80_r8(c, z80_de(c));"])
            if not need(3):
                return fail(f"Truncated indirect LD at ${va:04X}", 1)
            raw = drv.read_bytes(va, 3)
            nn = raw[1] | (raw[2] << 8)
            if op == 0x22:
                return DecodedZ80(va=va, size=3, raw=raw, disasm=f"LD (${nn:04X}), HL", stmts=[f"z80_w16(c, 0x{nn:04x}u, z80_hl(c));"])
            if op == 0x2A:
                return DecodedZ80(va=va, size=3, raw=raw, disasm=f"LD HL, (${nn:04X})", stmts=[f"z80_set_hl(c, z80_r16(c, 0x{nn:04x}u));"])
            if op == 0x32:
                return DecodedZ80(va=va, size=3, raw=raw, disasm=f"LD (${nn:04X}), A", stmts=[f"z80_w8(c, 0x{nn:04x}u, c->a);"])
            return DecodedZ80(va=va, size=3, raw=raw, disasm=f"LD A, (${nn:04X})", stmts=[f"c->a = z80_r8(c, 0x{nn:04x}u);"])

        if z == 3:
            if q == 0:
                return DecodedZ80(
                    va=va,
                    size=1,
                    raw=bytes([op]),
                    disasm=f"INC {_DD_NAMES[p]}",
                    stmts=[_dd_write_c(p, f"(uint16_t)({_dd_read_c(p)} + 1u)")],
                )
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm=f"DEC {_DD_NAMES[p]}",
                stmts=[_dd_write_c(p, f"(uint16_t)({_dd_read_c(p)} - 1u)")],
            )

        if z == 4:
            if y == 6:
                st = "{ uint16_t _ea = z80_hl(c); z80_w8(c, _ea, z80_inc8(c, z80_r8(c, _ea))); }"
            else:
                rf = _R8_FIELDS[y]
                st = f"c->{rf} = z80_inc8(c, c->{rf});"
            return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm=f"INC {_R8_NAMES[y]}", stmts=[st])

        if z == 5:
            if y == 6:
                st = "{ uint16_t _ea = z80_hl(c); z80_w8(c, _ea, z80_dec8(c, z80_r8(c, _ea))); }"
            else:
                rf = _R8_FIELDS[y]
                st = f"c->{rf} = z80_dec8(c, c->{rf});"
            return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm=f"DEC {_R8_NAMES[y]}", stmts=[st])

        if z == 6:
            if not need(2):
                return fail(f"Truncated LD {_R8_NAMES[y]}, n at ${va:04X}", 1)
            raw = drv.read_bytes(va, 2)
            n = raw[1]
            return DecodedZ80(
                va=va,
                size=2,
                raw=raw,
                disasm=f"LD {_R8_NAMES[y]}, ${n:02X}",
                stmts=[_r8_write_c(y, f"0x{n:02x}u")],
            )

        # z == 7
        if op == 0x07:
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm="RLCA",
                stmts=[
                    "{ uint8_t _b7 = (uint8_t)((c->a >> 7) & 1u); "
                    "c->a = (uint8_t)((uint8_t)(c->a << 1) | _b7); "
                    "c->f = (uint8_t)((c->f & (Z80_S | Z80_Z | Z80_PV)) | (_b7 ? Z80_C : 0u)); }"
                ],
            )
        if op == 0x0F:
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm="RRCA",
                stmts=[
                    "{ uint8_t _b0 = (uint8_t)(c->a & 1u); "
                    "c->a = (uint8_t)((c->a >> 1) | (uint8_t)(_b0 << 7)); "
                    "c->f = (uint8_t)((c->f & (Z80_S | Z80_Z | Z80_PV)) | (_b0 ? Z80_C : 0u)); }"
                ],
            )
        if op == 0x17:
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm="RLA",
                stmts=[
                    "{ uint8_t _b7 = (uint8_t)((c->a >> 7) & 1u); uint8_t _oc = (c->f & Z80_C) ? 1u : 0u; "
                    "c->a = (uint8_t)((uint8_t)(c->a << 1) | _oc); "
                    "c->f = (uint8_t)((c->f & (Z80_S | Z80_Z | Z80_PV)) | (_b7 ? Z80_C : 0u)); }"
                ],
            )
        if op == 0x1F:
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm="RRA",
                stmts=[
                    "{ uint8_t _b0 = (uint8_t)(c->a & 1u); uint8_t _oc = (c->f & Z80_C) ? 0x80u : 0u; "
                    "c->a = (uint8_t)((c->a >> 1) | _oc); "
                    "c->f = (uint8_t)((c->f & (Z80_S | Z80_Z | Z80_PV)) | (_b0 ? Z80_C : 0u)); }"
                ],
            )
        if op == 0x27:
            return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="DAA", stmts=["z80_daa(c);"])
        if op == 0x2F:
            return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="CPL", stmts=["c->a = (uint8_t)~c->a; c->f |= (uint8_t)(Z80_H | Z80_N);"])
        if op == 0x37:
            return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="SCF", stmts=["c->f = (uint8_t)((c->f & (uint8_t)~(Z80_H | Z80_N)) | Z80_C);"])
        return DecodedZ80(
            va=va,
            size=1,
            raw=bytes([op]),
            disasm="CCF",
            stmts=[
                "{ uint8_t _oc = (c->f & Z80_C) ? 1u : 0u; "
                "c->f = (uint8_t)((c->f & (uint8_t)~(Z80_H | Z80_N | Z80_C)) | (_oc ? Z80_H : Z80_C)); }"
            ],
        )

    # Quadrant 1 (0x40..0x7F): LD r, r' and HALT
    if x == 1:
        if op == 0x76:
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm="HALT",
                stmts=[f"c->pc = 0x{va:04x}u;", "c->halted = 1; return;"],
                terminates=True,
                falls_through=False,
            )
        return DecodedZ80(
            va=va,
            size=1,
            raw=bytes([op]),
            disasm=f"LD {_R8_NAMES[y]}, {_R8_NAMES[z]}",
            stmts=[_r8_write_c(y, _r8_read_c(z))],
        )

    # Quadrant 2 (0x80..0xBF): 8-bit ALU A, r
    if x == 2:
        return DecodedZ80(
            va=va,
            size=1,
            raw=bytes([op]),
            disasm=_alu8_disasm(y, _R8_NAMES[z]),
            stmts=[_alu8_stmt(y, _r8_read_c(z))],
        )

    # Quadrant 3 (0xC0..0xFF)
    if z == 0:  # RET cc
        next_va = (va + 1) & 0xFFFF
        return DecodedZ80(
            va=va,
            size=1,
            raw=bytes([op]),
            disasm=f"RET {_CC_NAMES[y]}",
            stmts=[
                f"if ({_CC_EXPRS[y]}) {{ c->pc = z80_pop16(c); JANUS_MUSTTAIL return {pfx}_dispatch_pc(c); }}",
                _tail_target(pfx, next_va, leader_set),
            ],
            terminates=True,
            branch_targets=(next_va,),
            falls_through=False,
        )

    if z == 1:
        if q == 0:  # POP qq
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm=f"POP {_QQ_NAMES[p]}",
                stmts=[_qq_write_c(p, "z80_pop16(c)")],
            )
        if op == 0xC9:  # RET
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm="RET",
                stmts=["c->pc = z80_pop16(c);", f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"],
                terminates=True,
                falls_through=False,
            )
        if op == 0xD9:  # EXX
            return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="EXX", stmts=["z80_exx(c);"])
        if op == 0xE9:  # JP (HL)
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm="JP (HL)",
                stmts=["c->pc = z80_hl(c);", f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"],
                terminates=True,
                falls_through=False,
            )
        return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="LD SP, HL", stmts=["c->sp = z80_hl(c);"])

    if z == 2:  # JP cc, nn
        if not need(3):
            return fail(f"Truncated JP {_CC_NAMES[y]}, nn at ${va:04X}", 1)
        raw = drv.read_bytes(va, 3)
        nn = raw[1] | (raw[2] << 8)
        next_va = (va + 3) & 0xFFFF
        return DecodedZ80(
            va=va,
            size=3,
            raw=raw,
            disasm=f"JP {_CC_NAMES[y]}, ${nn:04X}",
            stmts=[
                f"if ({_CC_EXPRS[y]}) {{ {_tail_target(pfx, nn, leader_set)} }}",
                _tail_target(pfx, next_va, leader_set),
            ],
            terminates=True,
            branch_targets=(nn, next_va),
            falls_through=False,
        )

    if z == 3:
        if op == 0xC3:  # JP nn
            if not need(3):
                return fail(f"Truncated JP nn at ${va:04X}", 1)
            raw = drv.read_bytes(va, 3)
            nn = raw[1] | (raw[2] << 8)
            return DecodedZ80(
                va=va,
                size=3,
                raw=raw,
                disasm=f"JP ${nn:04X}",
                stmts=[_tail_target(pfx, nn, leader_set)],
                terminates=True,
                branch_targets=(nn,),
                falls_through=False,
            )
        if op == 0xD3:  # OUT (n), A
            if not need(2):
                return fail(f"Truncated OUT (n), A at ${va:04X}", 1)
            raw = drv.read_bytes(va, 2)
            port = raw[1]
            return DecodedZ80(
                va=va,
                size=2,
                raw=raw,
                disasm=f"OUT (${port:02X}), A",
                stmts=[f"z80_out8(c, 0x{port:04x}u, c->a);"],
            )
        if op == 0xDB:  # IN A, (n)
            if not need(2):
                return fail(f"Truncated IN A, (n) at ${va:04X}", 1)
            raw = drv.read_bytes(va, 2)
            port = raw[1]
            return DecodedZ80(
                va=va,
                size=2,
                raw=raw,
                disasm=f"IN A, (${port:02X})",
                stmts=[f"c->a = z80_in8(c, 0x{port:04x}u);"],
            )
        if op == 0xE3:  # EX (SP), HL
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm="EX (SP), HL",
                stmts=["{ uint16_t _t = z80_r16(c, c->sp); z80_w16(c, c->sp, z80_hl(c)); z80_set_hl(c, _t); }"],
            )
        if op == 0xEB:  # EX DE, HL
            return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="EX DE, HL", stmts=["z80_ex_de_hl(c);"])
        if op == 0xF3:  # DI
            return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="DI", stmts=["c->iff1 = 0u; c->iff2 = 0u;"])
        return DecodedZ80(va=va, size=1, raw=bytes([op]), disasm="EI", stmts=["c->iff1 = 1u; c->iff2 = 1u;"])

    if z == 4:  # CALL cc, nn
        if not need(3):
            return fail(f"Truncated CALL {_CC_NAMES[y]}, nn at ${va:04X}", 1)
        raw = drv.read_bytes(va, 3)
        nn = raw[1] | (raw[2] << 8)
        next_va = (va + 3) & 0xFFFF
        if nn == CPM_BDOS_ENTRY:
            return DecodedZ80(
                va=va,
                size=3,
                raw=raw,
                disasm=f"CALL {_CC_NAMES[y]}, $0005 ; BDOS",
                stmts=[f"if ({_CC_EXPRS[y]}) {{ if (c->on_bdos) {{ c->on_bdos(c, 0x0005u); }} }}"],
            )
        return DecodedZ80(
            va=va,
            size=3,
            raw=raw,
            disasm=f"CALL {_CC_NAMES[y]}, ${nn:04X}",
            stmts=[
                f"if ({_CC_EXPRS[y]}) {{ z80_push16(c, 0x{next_va:04x}u); {_tail_target(pfx, nn, leader_set)} }}",
                _tail_target(pfx, next_va, leader_set),
            ],
            terminates=True,
            branch_targets=(nn, next_va),
            falls_through=False,
        )

    if z == 5:
        if q == 0:  # PUSH qq
            return DecodedZ80(
                va=va,
                size=1,
                raw=bytes([op]),
                disasm=f"PUSH {_QQ_NAMES[p]}",
                stmts=[f"z80_push16(c, {_qq_read_c(p)});"],
            )
        # op == 0xCD: CALL nn
        if not need(3):
            return fail(f"Truncated CALL nn at ${va:04X}", 1)
        raw = drv.read_bytes(va, 3)
        nn = raw[1] | (raw[2] << 8)
        next_va = (va + 3) & 0xFFFF
        if nn == CPM_BDOS_ENTRY:
            return DecodedZ80(
                va=va,
                size=3,
                raw=raw,
                disasm="CALL $0005 ; CP/M BDOS",
                stmts=["if (c->on_bdos) { c->on_bdos(c, 0x0005u); }"],
            )
        return DecodedZ80(
            va=va,
            size=3,
            raw=raw,
            disasm=f"CALL ${nn:04X}",
            stmts=[f"z80_push16(c, 0x{next_va:04x}u);", _tail_target(pfx, nn, leader_set)],
            terminates=True,
            branch_targets=(nn, next_va),
            falls_through=False,
        )

    if z == 6:  # ALU A, n
        if not need(2):
            return fail(f"Truncated {_ALU_NAMES[y]} n at ${va:04X}", 1)
        raw = drv.read_bytes(va, 2)
        n = raw[1]
        return DecodedZ80(
            va=va,
            size=2,
            raw=raw,
            disasm=_alu8_disasm(y, f"${n:02X}"),
            stmts=[_alu8_stmt(y, f"0x{n:02x}u")],
        )

    # z == 7: RST p
    vec = y * 8
    next_va = (va + 1) & 0xFFFF
    return DecodedZ80(
        va=va,
        size=1,
        raw=bytes([op]),
        disasm=f"RST ${vec:02X}",
        stmts=[f"z80_push16(c, 0x{next_va:04x}u);", _tail_target(pfx, vec, leader_set)],
        terminates=True,
        branch_targets=(vec, next_va),
        falls_through=False,
    )


# ============================================================================
# Recursive-Descent CFG Discovery & Basic-Block-to-C Lifter
# ============================================================================

def discover_z80_blocks(
    drv: LoadedDriver,
    extra_roots: Optional[Sequence[int]] = None,
) -> Tuple[Dict[int, DecodedZ80], List[int]]:
    """Fixed-point recursive-descent basic-block discovery for Zilog Z80 binaries."""
    insns: Dict[int, DecodedZ80] = {}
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
            ins = decode_z80_insn(drv, va, "_tmp", dummy_leaders)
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


def lift_z80_driver(
    drv: LoadedDriver,
    prefix: str = "z80_cpm",
    extra_roots: Optional[Sequence[int]] = None,
    embed_image: bool = True,
    strict: bool = True,
) -> LiftResult:
    """Lift a Zilog Z80 (`arch="z80"`) CP/M-80 `.COM` driver into portable C."""
    if drv.arch != "z80":
        raise ValueError(f"lift_z80_driver requires arch='z80', got {drv.arch!r}")

    raw_pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in drv.name.lower())
    pfx = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in raw_pfx)
    if not pfx or pfx[0].isdigit():
        pfx = "z80_" + pfx

    discovered, sorted_leaders = discover_z80_blocks(drv, extra_roots=extra_roots)
    leader_set = set(sorted_leaders)

    blocks: Dict[int, List[DecodedZ80]] = {}
    total_insns = 0
    unsupported: List[str] = []

    for l_va in sorted_leaders:
        blk: List[DecodedZ80] = []
        va = l_va
        while va in discovered:
            if va != l_va and va in leader_set:
                break
            ins = decode_z80_insn(drv, va, pfx, leader_set)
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
    out.append("#define JANUS_NEED_Z80_RUNTIME")
    out.append(RUNTIME_HEADER)
    out.append(_Z80_EXTRA_HELPERS)
    out.append("")
    out.append(f"/* JANUS-AOT Lifted Zilog Z80 Driver: {drv.name} */")
    out.append(f"/* Format: {drv.fmt} | Arch: {drv.arch} | Input SHA-256: {drv.sha256} */")
    out.append(
        f"/* ImageBase: ${drv.image_base:04X} | EntryVA: ${drv.entry_va:04X} "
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
    out.append(f"static void {pfx}_dispatch_pc(janus_z80_cpu_t *c);")
    out.append(f"static void {pfx}_dispatch(janus_z80_cpu_t *c, uint16_t target);")
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:04x}(janus_z80_cpu_t *c);")
    out.append("")

    # Basic block functions
    for l_va in sorted_leaders:
        blk = blocks[l_va]
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:04x}(janus_z80_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            hb = " ".join(f"{b:02X}" for b in ins.raw).ljust(11)
            out.append(f"    /* ${ins.va:04X}: {hb} | {ins.disasm} */")
            if ins.is_unsupported:
                out.append(f"    /* UNSUPPORTED: {ins.unsupported_reason} */")
                out.append(f"    c->pc = 0x{ins.va:04x}u; c->halted = 1; return;")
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
    out.append(f"static void {pfx}_dispatch_pc(janus_z80_cpu_t *c) {{")
    out.append("    if (c->halted) return;")
    out.append("    uint16_t target = c->pc;")
    out.append("    if (target == Z80_RET_SENTINEL) return;")
    out.append("    if (target == 0x0005u) {")
    out.append("        if (c->on_bdos) { c->on_bdos(c, 0x0005u); }")
    out.append("        c->pc = z80_pop16(c);")
    out.append(f"        JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
    out.append("    }")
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

    out.append(f"static void {pfx}_dispatch(janus_z80_cpu_t *c, uint16_t target) {{")
    out.append("    c->pc = target;")
    out.append(f"    {pfx}_dispatch_pc(c);")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_z80_cpu_t *cpu, uint16_t entry) {{")
    out.append("    if (cpu->sp == 0u) cpu->sp = 0xF000u;")
    out.append("    z80_push16(cpu, Z80_RET_SENTINEL);")
    out.append(f"    {pfx}_dispatch(cpu, entry);")
    out.append("}")
    out.append("")

    res = LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="z80",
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
# Clean-Room Two-Pass Zilog Z80 Assembler & CP/M-80 .COM Packager
# ============================================================================

_Z80_EXPR_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<hex>\$[0-9A-Fa-f]+|0[xX][0-9A-Fa-f]+|[0-9][0-9A-Fa-f]*[hH]\b)"
    r"|(?P<bin>%[01]+|0[bB][01]+)"
    r"|(?P<dec>[0-9]+)"
    r"|(?P<char>'(?:\\.|[^'\\])')"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<shl><<)"
    r"|(?P<shr>>>)"
    r"|(?P<op>[+\-*/&|^()<>])"
    r")"
)

_R8_MAP = {"B": 0, "C": 1, "D": 2, "E": 3, "H": 4, "L": 5, "(HL)": 6, "A": 7}
_DD_MAP = {"BC": 0, "DE": 1, "HL": 2, "SP": 3}
_QQ_MAP = {"BC": 0, "DE": 1, "HL": 2, "AF": 3}
_CC_MAP = {"NZ": 0, "Z": 1, "NC": 2, "C": 3, "PO": 4, "PE": 5, "P": 6, "M": 7}
_JR_CC_MAP = {"NZ": 0x20, "Z": 0x28, "NC": 0x30, "C": 0x38}
_ALU_MAP = {"ADD": 0, "ADC": 1, "SUB": 2, "SBC": 3, "AND": 4, "XOR": 5, "OR": 6, "CP": 7}
_CB_ROT_MAP = {"RLC": 0, "RRC": 1, "RL": 2, "RR": 3, "SLA": 4, "SRA": 5, "SRL": 7}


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
            # Handle Z80 `AF'` without opening a single-quoted char literal
            if not in_sq and idx >= 2 and line[idx - 2 : idx].upper() == "AF":
                continue
            in_sq = not in_sq
        elif ch == ";" and not in_sq and not in_dq:
            return line[:idx]
    return line


def _split_csv(text: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    in_sq = False
    in_dq = False
    esc = False
    depth = 0
    for idx, ch in enumerate(text):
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
            if not in_sq and idx >= 2 and text[idx - 2 : idx].upper() == "AF":
                cur.append(ch)
                continue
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
        raise ValueError(f"Expected quoted string literal, got {lit!r}")
    out = bytearray()
    i = 1
    end = len(lit) - 1
    while i < end:
        ch = lit[i]
        if ch == "\\" and i + 1 < end:
            nxt = lit[i + 1]
            if nxt == "n":
                out.append(0x0A)
                i += 2
            elif nxt == "r":
                out.append(0x0D)
                i += 2
            elif nxt == "t":
                out.append(0x09)
                i += 2
            elif nxt == "0":
                out.append(0x00)
                i += 2
            elif nxt == "\\":
                out.append(0x5C)
                i += 2
            elif nxt == '"':
                out.append(0x22)
                i += 2
            elif nxt == "x" and i + 3 < end:
                out.append(int(lit[i + 2 : i + 4], 16))
                i += 4
            else:
                out.append(ord(nxt))
                i += 2
        else:
            out.append(ord(ch))
            i += 1
    return bytes(out)


def _eval_expr(
    expr: str,
    symbols: Dict[str, int],
    *,
    allow_unresolved: bool = False,
) -> Optional[int]:
    s = expr.strip()
    if not s:
        raise ValueError("Empty Z80 assembly expression")
    tokens: List[Tuple[str, str]] = []
    pos = 0
    while pos < len(s):
        if s[pos].isspace():
            pos += 1
            continue
        m = _Z80_EXPR_TOKEN_RE.match(s, pos)
        if not m:
            raise ValueError(f"Invalid token in Z80 expression {expr!r} at {s[pos:]!r}")
        kind = m.lastgroup
        assert kind is not None
        tokens.append((kind, m.group(kind)))
        pos = m.end()

    idx = 0
    unresolved = False

    def peek() -> Optional[Tuple[str, str]]:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> Tuple[str, str]:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def parse_bitwise() -> int:
        val = parse_shift()
        while True:
            t = peek()
            if t and t[0] == "op" and t[1] in ("&", "|", "^"):
                op = consume()[1]
                rhs = parse_shift()
                if op == "&":
                    val &= rhs
                elif op == "|":
                    val |= rhs
                else:
                    val ^= rhs
            else:
                break
        return val

    def parse_shift() -> int:
        val = parse_add()
        while True:
            t = peek()
            if t and t[0] in ("shl", "shr"):
                kind = consume()[0]
                rhs = parse_add()
                val = (val << rhs) if kind == "shl" else (val >> rhs)
            else:
                break
        return val

    def parse_add() -> int:
        val = parse_mul()
        while True:
            t = peek()
            if t and t[0] == "op" and t[1] in ("+", "-"):
                op = consume()[1]
                rhs = parse_mul()
                val = val + rhs if op == "+" else val - rhs
            else:
                break
        return val

    def parse_mul() -> int:
        val = parse_unary()
        while True:
            t = peek()
            if t and t[0] == "op" and t[1] in ("*", "/"):
                op = consume()[1]
                rhs = parse_unary()
                if op == "*":
                    val *= rhs
                else:
                    val = val // rhs if rhs != 0 else 0
            else:
                break
        return val

    def parse_unary() -> int:
        nonlocal unresolved
        t = peek()
        if t is None:
            raise ValueError(f"Unexpected end of expression {expr!r}")
        if t[0] == "op" and t[1] in ("+", "-", "<", ">"):
            op = consume()[1]
            v = parse_unary()
            if op == "+":
                return v
            if op == "-":
                return -v
            if op == "<":
                return v & 0xFF
            return (v >> 8) & 0xFF
        if t[0] == "op" and t[1] == "(":
            consume()
            v = parse_bitwise()
            closing = peek()
            if not closing or closing != ("op", ")"):
                raise ValueError(f"Missing ')' in expression {expr!r}")
            consume()
            return v
        kind, text = consume()
        if kind == "hex":
            if text.startswith("$"):
                return int(text[1:], 16)
            if text.lower().startswith("0x"):
                return int(text, 16)
            return int(text[:-1], 16)
        if kind == "bin":
            return int(text[1:], 2) if text.startswith("%") else int(text[2:], 2)
        if kind == "dec":
            return int(text, 10)
        if kind == "char":
            inner = text[1:-1]
            if inner.startswith("\\") and len(inner) == 2:
                return {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92, "'": 39}.get(inner[1], ord(inner[1]))
            return ord(inner)
        if kind == "ident":
            if text in symbols:
                return symbols[text]
            if allow_unresolved:
                unresolved = True
                return 0
            raise ValueError(f"Undefined symbol {text!r} in expression {expr!r}")
        raise ValueError(f"Unexpected token {text!r} in expression {expr!r}")

    result = parse_bitwise()
    if idx != len(tokens):
        raise ValueError(f"Trailing tokens in expression {expr!r}: {tokens[idx:]!r}")
    return None if unresolved else result


def _parse_xy_indexed(op: str) -> Optional[Tuple[int, str]]:
    """Parse `(IX+d)`, `(IX-d)`, `(IX)`, `(IY+d)`, `(IY-d)`, `(IY)` -> `(prefix_byte, disp_expr)`."""
    s = op.strip()
    if not (s.startswith("(") and s.endswith(")")):
        return None
    inner = s[1:-1].strip()
    m = re.match(r"^(IX|IY)(.*)$", inner, re.IGNORECASE)
    if not m:
        return None
    reg = m.group(1).upper()
    rest = m.group(2).strip()
    prefix = 0xDD if reg == "IX" else 0xFD
    if not rest:
        return prefix, "0"
    if rest[0] in ("+", "-"):
        return prefix, rest
    return None


def _is_paren_expr(op: str) -> Optional[str]:
    """Return inner expression if `op` is a single outer-parenthesized `(expr)` memory/port operand."""
    s = op.strip()
    if not (s.startswith("(") and s.endswith(")")):
        return None
    depth = 0
    for idx, ch in enumerate(s):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and idx != len(s) - 1:
                return None
    return s[1:-1].strip() if depth == 0 else None


def _plan_z80_insn(mn: str, args: List[str], line_no: int) -> Tuple[int, Callable[[int, Dict[str, int]], bytes]]:
    """Plan one Z80 instruction, returning `(byte_size, emit_fn(pc, symbols) -> bytes)`."""

    def norm(s: str) -> str:
        return re.sub(r"\s+", "", s).upper()

    def eval_u8(expr: str, syms: Dict[str, int]) -> int:
        v = _eval_expr(expr, syms, allow_unresolved=False)
        assert v is not None
        if not (-128 <= v <= 255):
            raise ValueError(f"Line {line_no}: 8-bit value out of range: {v} ({expr!r})")
        return v & 0xFF

    def eval_s8(expr: str, syms: Dict[str, int]) -> int:
        v = _eval_expr(expr, syms, allow_unresolved=False)
        assert v is not None
        if not (-128 <= v <= 127):
            raise ValueError(f"Line {line_no}: signed 8-bit displacement out of range: {v} ({expr!r})")
        return v & 0xFF

    def eval_u16(expr: str, syms: Dict[str, int]) -> int:
        v = _eval_expr(expr, syms, allow_unresolved=False)
        assert v is not None
        if not (-32768 <= v <= 65535):
            raise ValueError(f"Line {line_no}: 16-bit value out of range: {v} ({expr!r})")
        return v & 0xFFFF

    def eval_rel8(expr: str, pc: int, syms: Dict[str, int]) -> int:
        tgt = eval_u16(expr, syms)
        delta = tgt - ((pc + 2) & 0xFFFF)
        if not (-128 <= delta <= 127):
            raise ValueError(f"Line {line_no}: relative jump target ${tgt:04X} out of range from ${pc:04X} (delta={delta})")
        return delta & 0xFF

    # 1-byte / 2-byte fixed no-operand instructions
    fixed_ops: Dict[str, bytes] = {
        "NOP": b"\x00",
        "HALT": b"\x76",
        "DI": b"\xF3",
        "EI": b"\xFB",
        "RLCA": b"\x07",
        "RRCA": b"\x0F",
        "RLA": b"\x17",
        "RRA": b"\x1F",
        "DAA": b"\x27",
        "CPL": b"\x2F",
        "SCF": b"\x37",
        "CCF": b"\x3F",
        "EXX": b"\xD9",
        "NEG": b"\xED\x44",
        "RETN": b"\xED\x45",
        "RETI": b"\xED\x4D",
        "RRD": b"\xED\x67",
        "RLD": b"\xED\x6F",
        "LDI": b"\xED\xA0",
        "CPI": b"\xED\xA1",
        "LDD": b"\xED\xA8",
        "CPD": b"\xED\xA9",
        "LDIR": b"\xED\xB0",
        "CPIR": b"\xED\xB1",
        "LDDR": b"\xED\xB8",
        "CPDR": b"\xED\xB9",
    }
    if mn in fixed_ops and not args:
        b = fixed_ops[mn]
        return len(b), (lambda _pc, _s, _b=b: _b)

    if mn == "IM":
        if len(args) != 1:
            raise ValueError(f"Line {line_no}: IM requires 0, 1, or 2")
        im_map = {0: b"\xED\x46", 1: b"\xED\x56", 2: b"\xED\x5E"}
        imv = _eval_expr(args[0], {}, allow_unresolved=False)
        if imv not in im_map:
            raise ValueError(f"Line {line_no}: invalid IM mode {args[0]!r}")
        b = im_map[imv]
        return 2, (lambda _pc, _s, _b=b: _b)

    # EX
    if mn == "EX":
        if len(args) != 2:
            raise ValueError(f"Line {line_no}: EX requires 2 operands")
        a0, a1 = norm(args[0]), norm(args[1])
        if a0 == "DE" and a1 == "HL":
            return 1, (lambda _pc, _s: b"\xEB")
        if a0 == "AF" and a1 == "AF'":
            return 1, (lambda _pc, _s: b"\x08")
        if a0 == "(SP)" and a1 == "HL":
            return 1, (lambda _pc, _s: b"\xE3")
        if a0 == "(SP)" and a1 == "IX":
            return 2, (lambda _pc, _s: b"\xDD\xE3")
        if a0 == "(SP)" and a1 == "IY":
            return 2, (lambda _pc, _s: b"\xFD\xE3")
        raise ValueError(f"Line {line_no}: unsupported EX {args[0]}, {args[1]}")

    # PUSH / POP
    if mn in ("PUSH", "POP"):
        if len(args) != 1:
            raise ValueError(f"Line {line_no}: {mn} requires 1 operand")
        a0 = norm(args[0])
        is_push = (mn == "PUSH")
        if a0 in _QQ_MAP:
            op = (0xC5 if is_push else 0xC1) | (_QQ_MAP[a0] << 4)
            return 1, (lambda _pc, _s, _op=op: bytes([_op]))
        if a0 == "IX":
            b = b"\xDD\xE5" if is_push else b"\xDD\xE1"
            return 2, (lambda _pc, _s, _b=b: _b)
        if a0 == "IY":
            b = b"\xFD\xE5" if is_push else b"\xFD\xE1"
            return 2, (lambda _pc, _s, _b=b: _b)
        raise ValueError(f"Line {line_no}: unsupported {mn} {args[0]}")

    # INC / DEC
    if mn in ("INC", "DEC"):
        if len(args) != 1:
            raise ValueError(f"Line {line_no}: {mn} requires 1 operand")
        is_inc = (mn == "INC")
        a0 = norm(args[0])
        if a0 in _DD_MAP:
            op = (0x03 if is_inc else 0x0B) | (_DD_MAP[a0] << 4)
            return 1, (lambda _pc, _s, _op=op: bytes([_op]))
        if a0 == "IX":
            b = b"\xDD\x23" if is_inc else b"\xDD\x2B"
            return 2, (lambda _pc, _s, _b=b: _b)
        if a0 == "IY":
            b = b"\xFD\x23" if is_inc else b"\xFD\x2B"
            return 2, (lambda _pc, _s, _b=b: _b)
        if a0 in _R8_MAP:
            op = (0x04 if is_inc else 0x05) | (_R8_MAP[a0] << 3)
            return 1, (lambda _pc, _s, _op=op: bytes([_op]))
        xy = _parse_xy_indexed(args[0])
        if xy is not None:
            pref, dexpr = xy
            op2 = 0x34 if is_inc else 0x35
            return 3, (lambda _pc, s, _p=pref, _o=op2, _d=dexpr: bytes([_p, _o, eval_s8(_d, s)]))
        raise ValueError(f"Line {line_no}: unsupported {mn} {args[0]}")

    # LD
    if mn == "LD":
        if len(args) != 2:
            raise ValueError(f"Line {line_no}: LD requires 2 operands")
        dst_raw, src_raw = args[0].strip(), args[1].strip()
        dst, src = norm(dst_raw), norm(src_raw)

        # Special I/R transfers
        if dst == "I" and src == "A":
            return 2, (lambda _pc, _s: b"\xED\x47")
        if dst == "R" and src == "A":
            return 2, (lambda _pc, _s: b"\xED\x4F")
        if dst == "A" and src == "I":
            return 2, (lambda _pc, _s: b"\xED\x57")
        if dst == "A" and src == "R":
            return 2, (lambda _pc, _s: b"\xED\x5F")

        # LD SP, HL/IX/IY
        if dst == "SP" and src == "HL":
            return 1, (lambda _pc, _s: b"\xF9")
        if dst == "SP" and src == "IX":
            return 2, (lambda _pc, _s: b"\xDD\xF9")
        if dst == "SP" and src == "IY":
            return 2, (lambda _pc, _s: b"\xFD\xF9")

        # LD A, (BC)/(DE) and LD (BC)/(DE), A
        if dst == "(BC)" and src == "A":
            return 1, (lambda _pc, _s: b"\x02")
        if dst == "A" and src == "(BC)":
            return 1, (lambda _pc, _s: b"\x0A")
        if dst == "(DE)" and src == "A":
            return 1, (lambda _pc, _s: b"\x12")
        if dst == "A" and src == "(DE)":
            return 1, (lambda _pc, _s: b"\x1A")

        # LD r, r' (excluding (HL),(HL) which is HALT)
        if dst in _R8_MAP and src in _R8_MAP and not (dst == "(HL)" and src == "(HL)"):
            op = 0x40 | (_R8_MAP[dst] << 3) | _R8_MAP[src]
            return 1, (lambda _pc, _s, _op=op: bytes([_op]))

        # Indexed (IX+d)/(IY+d)
        dst_xy = _parse_xy_indexed(dst_raw)
        src_xy = _parse_xy_indexed(src_raw)
        if dst in _R8_MAP and dst != "(HL)" and src_xy is not None:
            pref, dexpr = src_xy
            op2 = 0x46 | (_R8_MAP[dst] << 3)
            return 3, (lambda _pc, s, _p=pref, _o=op2, _d=dexpr: bytes([_p, _o, eval_s8(_d, s)]))
        if dst_xy is not None and src in _R8_MAP and src != "(HL)":
            pref, dexpr = dst_xy
            op2 = 0x70 | _R8_MAP[src]
            return 3, (lambda _pc, s, _p=pref, _o=op2, _d=dexpr: bytes([_p, _o, eval_s8(_d, s)]))
        if dst_xy is not None:
            pref, dexpr = dst_xy
            return 4, (lambda _pc, s, _p=pref, _d=dexpr, _n=src_raw: bytes([_p, 0x36, eval_s8(_d, s), eval_u8(_n, s)]))

        # Indirect memory (nn)
        dst_mem = _is_paren_expr(dst_raw)
        src_mem = _is_paren_expr(src_raw)
        if dst == "A" and src_mem is not None:
            return 3, (lambda _pc, s, _e=src_mem: b"\x3A" + struct.pack("<H", eval_u16(_e, s)))
        if dst_mem is not None and src == "A":
            return 3, (lambda _pc, s, _e=dst_mem: b"\x32" + struct.pack("<H", eval_u16(_e, s)))
        if dst == "HL" and src_mem is not None:
            return 3, (lambda _pc, s, _e=src_mem: b"\x2A" + struct.pack("<H", eval_u16(_e, s)))
        if dst_mem is not None and src == "HL":
            return 3, (lambda _pc, s, _e=dst_mem: b"\x22" + struct.pack("<H", eval_u16(_e, s)))
        if dst in ("IX", "IY") and src_mem is not None:
            pref = 0xDD if dst == "IX" else 0xFD
            return 4, (lambda _pc, s, _p=pref, _e=src_mem: bytes([_p, 0x2A]) + struct.pack("<H", eval_u16(_e, s)))
        if dst_mem is not None and src in ("IX", "IY"):
            pref = 0xDD if src == "IX" else 0xFD
            return 4, (lambda _pc, s, _p=pref, _e=dst_mem: bytes([_p, 0x22]) + struct.pack("<H", eval_u16(_e, s)))
        if dst in _DD_MAP and src_mem is not None:
            op2 = 0x4B | (_DD_MAP[dst] << 4)
            return 4, (lambda _pc, s, _o=op2, _e=src_mem: bytes([0xED, _o]) + struct.pack("<H", eval_u16(_e, s)))
        if dst_mem is not None and src in _DD_MAP:
            op2 = 0x43 | (_DD_MAP[src] << 4)
            return 4, (lambda _pc, s, _o=op2, _e=dst_mem: bytes([0xED, _o]) + struct.pack("<H", eval_u16(_e, s)))

        # LD dd/IX/IY, nn
        if dst in _DD_MAP:
            op = 0x01 | (_DD_MAP[dst] << 4)
            return 3, (lambda _pc, s, _op=op, _e=src_raw: bytes([_op]) + struct.pack("<H", eval_u16(_e, s)))
        if dst in ("IX", "IY"):
            pref = 0xDD if dst == "IX" else 0xFD
            return 4, (lambda _pc, s, _p=pref, _e=src_raw: bytes([_p, 0x21]) + struct.pack("<H", eval_u16(_e, s)))

        # LD r, n
        if dst in _R8_MAP:
            op = 0x06 | (_R8_MAP[dst] << 3)
            return 2, (lambda _pc, s, _op=op, _e=src_raw: bytes([_op, eval_u8(_e, s)]))

        raise ValueError(f"Line {line_no}: unsupported LD {dst_raw}, {src_raw}")

    # 8-bit and 16-bit ALU
    if mn in _ALU_MAP:
        if len(args) == 2:
            a0 = norm(args[0])
            a1 = norm(args[1])
            if mn == "ADD" and a0 == "HL" and a1 in _DD_MAP:
                op = 0x09 | (_DD_MAP[a1] << 4)
                return 1, (lambda _pc, _s, _op=op: bytes([_op]))
            if mn == "ADD" and a0 in ("IX", "IY"):
                pref = 0xDD if a0 == "IX" else 0xFD
                pp_map = {"BC": 0, "DE": 1, a0: 2, "SP": 3}
                if a1 not in pp_map:
                    raise ValueError(f"Line {line_no}: invalid ADD {a0}, {args[1]}")
                op2 = 0x09 | (pp_map[a1] << 4)
                return 2, (lambda _pc, _s, _p=pref, _o=op2: bytes([_p, _o]))
            if mn in ("ADC", "SBC") and a0 == "HL" and a1 in _DD_MAP:
                op2 = (0x4A if mn == "ADC" else 0x42) | (_DD_MAP[a1] << 4)
                return 2, (lambda _pc, _s, _o=op2: bytes([0xED, _o]))
            if a0 != "A":
                raise ValueError(f"Line {line_no}: unsupported {mn} {args[0]}, {args[1]}")
            src_raw = args[1].strip()
        elif len(args) == 1:
            src_raw = args[0].strip()
        else:
            raise ValueError(f"Line {line_no}: {mn} takes 1 or 2 operands")

        alu_y = _ALU_MAP[mn]
        src = norm(src_raw)
        if src in _R8_MAP:
            op = 0x80 | (alu_y << 3) | _R8_MAP[src]
            return 1, (lambda _pc, _s, _op=op: bytes([_op]))
        src_xy = _parse_xy_indexed(src_raw)
        if src_xy is not None:
            pref, dexpr = src_xy
            op2 = 0x86 | (alu_y << 3)
            return 3, (lambda _pc, s, _p=pref, _o=op2, _d=dexpr: bytes([_p, _o, eval_s8(_d, s)]))
        op = 0xC6 | (alu_y << 3)
        return 2, (lambda _pc, s, _op=op, _e=src_raw: bytes([_op, eval_u8(_e, s)]))

    # CB Rotates/Shifts
    if mn in _CB_ROT_MAP:
        if len(args) != 1:
            raise ValueError(f"Line {line_no}: {mn} requires 1 operand")
        y = _CB_ROT_MAP[mn]
        a0 = norm(args[0])
        if a0 in _R8_MAP:
            cb = (y << 3) | _R8_MAP[a0]
            return 2, (lambda _pc, _s, _cb=cb: bytes([0xCB, _cb]))
        xy = _parse_xy_indexed(args[0])
        if xy is not None:
            pref, dexpr = xy
            cb = (y << 3) | 6
            return 4, (lambda _pc, s, _p=pref, _d=dexpr, _cb=cb: bytes([_p, 0xCB, eval_s8(_d, s), _cb]))
        raise ValueError(f"Line {line_no}: unsupported {mn} {args[0]}")

    # CB BIT / RES / SET
    if mn in ("BIT", "RES", "SET"):
        if len(args) != 2:
            raise ValueError(f"Line {line_no}: {mn} requires bit, operand")
        bit = _eval_expr(args[0], {}, allow_unresolved=False)
        if bit is None or not (0 <= bit <= 7):
            raise ValueError(f"Line {line_no}: bit index out of range 0..7: {args[0]!r}")
        x_bits = {"BIT": 0x40, "RES": 0x80, "SET": 0xC0}[mn]
        a1 = norm(args[1])
        if a1 in _R8_MAP:
            cb = x_bits | (bit << 3) | _R8_MAP[a1]
            return 2, (lambda _pc, _s, _cb=cb: bytes([0xCB, _cb]))
        xy = _parse_xy_indexed(args[1])
        if xy is not None:
            pref, dexpr = xy
            cb = x_bits | (bit << 3) | 6
            return 4, (lambda _pc, s, _p=pref, _d=dexpr, _cb=cb: bytes([_p, 0xCB, eval_s8(_d, s), _cb]))
        raise ValueError(f"Line {line_no}: unsupported {mn} {args[0]}, {args[1]}")

    # IN / OUT
    if mn == "IN":
        if len(args) != 2:
            raise ValueError(f"Line {line_no}: IN requires 2 operands")
        a0, a1 = norm(args[0]), norm(args[1])
        if a1 == "(C)" and a0 in _R8_MAP and a0 != "(HL)":
            op2 = 0x40 | (_R8_MAP[a0] << 3)
            return 2, (lambda _pc, _s, _o=op2: bytes([0xED, _o]))
        port_expr = _is_paren_expr(args[1])
        if a0 == "A" and port_expr is not None:
            return 2, (lambda _pc, s, _e=port_expr: bytes([0xDB, eval_u8(_e, s)]))
        raise ValueError(f"Line {line_no}: unsupported IN {args[0]}, {args[1]}")

    if mn == "OUT":
        if len(args) != 2:
            raise ValueError(f"Line {line_no}: OUT requires 2 operands")
        a0, a1 = norm(args[0]), norm(args[1])
        if a0 == "(C)" and a1 in _R8_MAP and a1 != "(HL)":
            op2 = 0x41 | (_R8_MAP[a1] << 3)
            return 2, (lambda _pc, _s, _o=op2: bytes([0xED, _o]))
        port_expr = _is_paren_expr(args[0])
        if a1 == "A" and port_expr is not None:
            return 2, (lambda _pc, s, _e=port_expr: bytes([0xD3, eval_u8(_e, s)]))
        raise ValueError(f"Line {line_no}: unsupported OUT {args[0]}, {args[1]}")

    # Jumps / Branches / Calls / Returns / RST
    if mn == "JP":
        if len(args) == 1:
            a0 = norm(args[0])
            if a0 == "(HL)":
                return 1, (lambda _pc, _s: b"\xE9")
            if a0 == "(IX)":
                return 2, (lambda _pc, _s: b"\xDD\xE9")
            if a0 == "(IY)":
                return 2, (lambda _pc, _s: b"\xFD\xE9")
            return 3, (lambda _pc, s, _e=args[0]: b"\xC3" + struct.pack("<H", eval_u16(_e, s)))
        if len(args) == 2:
            cc = norm(args[0])
            if cc not in _CC_MAP:
                raise ValueError(f"Line {line_no}: invalid JP condition {args[0]!r}")
            op = 0xC2 | (_CC_MAP[cc] << 3)
            return 3, (lambda _pc, s, _op=op, _e=args[1]: bytes([_op]) + struct.pack("<H", eval_u16(_e, s)))
        raise ValueError(f"Line {line_no}: invalid JP operands")

    if mn == "JR":
        if len(args) == 1:
            return 2, (lambda pc, s, _e=args[0]: bytes([0x18, eval_rel8(_e, pc, s)]))
        if len(args) == 2:
            cc = norm(args[0])
            if cc not in _JR_CC_MAP:
                raise ValueError(f"Line {line_no}: invalid JR condition {args[0]!r}")
            op = _JR_CC_MAP[cc]
            return 2, (lambda pc, s, _op=op, _e=args[1]: bytes([_op, eval_rel8(_e, pc, s)]))
        raise ValueError(f"Line {line_no}: invalid JR operands")

    if mn == "DJNZ":
        if len(args) != 1:
            raise ValueError(f"Line {line_no}: DJNZ requires 1 target")
        return 2, (lambda pc, s, _e=args[0]: bytes([0x10, eval_rel8(_e, pc, s)]))

    if mn == "CALL":
        if len(args) == 1:
            return 3, (lambda _pc, s, _e=args[0]: b"\xCD" + struct.pack("<H", eval_u16(_e, s)))
        if len(args) == 2:
            cc = norm(args[0])
            if cc not in _CC_MAP:
                raise ValueError(f"Line {line_no}: invalid CALL condition {args[0]!r}")
            op = 0xC4 | (_CC_MAP[cc] << 3)
            return 3, (lambda _pc, s, _op=op, _e=args[1]: bytes([_op]) + struct.pack("<H", eval_u16(_e, s)))
        raise ValueError(f"Line {line_no}: invalid CALL operands")

    if mn == "RET":
        if not args:
            return 1, (lambda _pc, _s: b"\xC9")
        if len(args) == 1:
            cc = norm(args[0])
            if cc not in _CC_MAP:
                raise ValueError(f"Line {line_no}: invalid RET condition {args[0]!r}")
            op = 0xC0 | (_CC_MAP[cc] << 3)
            return 1, (lambda _pc, _s, _op=op: bytes([_op]))
        raise ValueError(f"Line {line_no}: invalid RET operands")

    if mn == "RST":
        if len(args) != 1:
            raise ValueError(f"Line {line_no}: RST requires 1 vector")
        vec = _eval_expr(args[0], {}, allow_unresolved=False)
        if vec is None or vec not in (0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38):
            raise ValueError(f"Line {line_no}: invalid RST vector {args[0]!r}")
        op = 0xC7 | vec
        return 1, (lambda _pc, _s, _op=op: bytes([_op]))

    raise ValueError(f"Line {line_no}: unsupported Z80 mnemonic {mn!r}")


def assemble_z80(
    lines: Sequence[str] | str,
    origin: int = CPM_TPA_BASE,
) -> Tuple[bytes, Dict[str, int]]:
    """Clean-room two-pass Zilog Z80 assembler.

    Supports labels (`label:`), constants (`NAME = expr`, `NAME EQU expr`,
    `.equ NAME, expr`), directives (`.org`/`ORG`, `.byte`/`.db`/`DB`,
    `.word`/`.dw`/`DW`, `.ascii`/`.asciz`, `.fill`/`.ds`/`.space`/`DS`),
    hex (`$xx`, `0x..`, `xxH`), binary (`%..`, `0b..`), decimal, char literals,
    expressions (`+`, `-`, `*`, `/`, `&`, `|`, `^`, `<<`, `>>`, `<`, `>`), and
    core Z80 + `CB`/`ED`/`DD`/`FD` opcodes.

    Returns `(machine_code_bytes, label_addresses)`.
    """
    raw_lines = lines.splitlines() if isinstance(lines, str) else list(lines)

    items: List[Tuple[str, int, Any]] = []
    symbols: Dict[str, int] = {}
    labels: Dict[str, int] = {}
    pc = origin & 0xFFFF
    emitted_any = False

    for line_no, raw in enumerate(raw_lines, start=1):
        clean = _strip_comment(raw).strip()
        if not clean:
            continue

        # Handle `label:` prefixes
        while True:
            m_lbl = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*:(.*)$", clean)
            if not m_lbl:
                break
            lname = m_lbl.group(1)
            if lname in labels:
                raise ValueError(f"Line {line_no}: duplicate label {lname!r}")
            labels[lname] = pc
            symbols[lname] = pc
            clean = m_lbl.group(2).strip()
            if not clean:
                break
        if not clean:
            continue

        # Constant assignments: `NAME = expr` or `NAME EQU expr`
        m_eq = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", clean)
        if m_eq:
            cval = _eval_expr(m_eq.group(2), symbols, allow_unresolved=False)
            assert cval is not None
            symbols[m_eq.group(1)] = cval
            continue
        m_equ = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s+[Ee][Qq][Uu]\s+(.+)$", clean)
        if m_equ:
            cval = _eval_expr(m_equ.group(2), symbols, allow_unresolved=False)
            assert cval is not None
            symbols[m_equ.group(1)] = cval
            continue

        parts = clean.split(None, 1)
        head = parts[0]
        rest = parts[1].strip() if len(parts) > 1 else ""
        head_low = head.lower()

        if head_low in (".org", "org"):
            target = _eval_expr(rest, symbols, allow_unresolved=False)
            assert target is not None
            if not (0 <= target <= 0xFFFF):
                raise ValueError(f"Line {line_no}: .org address out of range: {target:#x}")
            if not emitted_any:
                pc = target
            else:
                if target < pc:
                    raise ValueError(f"Line {line_no}: .org ${target:04X} moves backward past PC ${pc:04X}")
                pad = target - pc
                if pad:
                    items.append(("fill", pc, (pad, 0)))
                    pc = target
            continue

        if head_low == ".equ":
            args = _split_csv(rest)
            if len(args) != 2:
                raise ValueError(f"Line {line_no}: .equ requires NAME, EXPR")
            cval = _eval_expr(args[1], symbols, allow_unresolved=False)
            assert cval is not None
            symbols[args[0].strip()] = cval
            continue

        if head_low in (".byte", ".db", "db"):
            args = _split_csv(rest)
            if not args:
                raise ValueError(f"Line {line_no}: {head} requires at least one argument")
            byte_items: List[Tuple[str, Any]] = []
            start_pc = pc
            for arg in args:
                if arg.startswith('"') and arg.endswith('"'):
                    b = _unescape_ascii(arg)
                    byte_items.append(("bytes", b))
                    pc = (pc + len(b)) & 0xFFFF
                else:
                    byte_items.append(("expr", arg))
                    pc = (pc + 1) & 0xFFFF
            items.append(("byte", start_pc, (line_no, byte_items)))
            emitted_any = True
            continue

        if head_low in (".word", ".dw", "dw"):
            args = _split_csv(rest)
            if not args:
                raise ValueError(f"Line {line_no}: {head} requires at least one argument")
            items.append(("word", pc, (line_no, args)))
            pc = (pc + 2 * len(args)) & 0xFFFF
            emitted_any = True
            continue

        if head_low in (".ascii", ".asciz"):
            args = _split_csv(rest)
            if not args:
                raise ValueError(f"Line {line_no}: {head} requires a quoted string")
            blob = bytearray()
            for arg in args:
                blob.extend(_unescape_ascii(arg))
            if head_low == ".asciz":
                blob.append(0)
            items.append(("bytes", pc, bytes(blob)))
            pc = (pc + len(blob)) & 0xFFFF
            emitted_any = True
            continue

        if head_low in (".fill", ".space", ".ds", "ds"):
            args = _split_csv(rest)
            if not (1 <= len(args) <= 2):
                raise ValueError(f"Line {line_no}: {head} requires count [, value]")
            cnt = _eval_expr(args[0], symbols, allow_unresolved=False)
            val = _eval_expr(args[1], symbols, allow_unresolved=False) if len(args) == 2 else 0
            assert cnt is not None and val is not None
            if cnt < 0:
                raise ValueError(f"Line {line_no}: negative fill count {cnt}")
            items.append(("fill", pc, (cnt, val & 0xFF)))
            pc = (pc + cnt) & 0xFFFF
            emitted_any = True
            continue

        # Instruction
        mn = head.upper()
        args = _split_csv(rest) if rest else []
        size, emit_fn = _plan_z80_insn(mn, args, line_no)
        items.append(("insn", pc, (size, emit_fn)))
        pc = (pc + size) & 0xFFFF
        emitted_any = True

    out = bytearray()
    for kind, item_pc, payload in items:
        if kind == "bytes":
            out.extend(payload)
        elif kind == "fill":
            cnt, fill_val = payload
            out.extend(bytes([fill_val & 0xFF]) * cnt)
        elif kind == "byte":
            line_no, byte_items = payload
            for bkind, bval in byte_items:
                if bkind == "bytes":
                    out.extend(bval)
                else:
                    v = _eval_expr(bval, symbols, allow_unresolved=False)
                    assert v is not None
                    if not (-128 <= v <= 255):
                        raise ValueError(f"Line {line_no}: .byte value out of range: {v}")
                    out.append(v & 0xFF)
        elif kind == "word":
            line_no, args = payload
            for arg in args:
                v = _eval_expr(arg, symbols, allow_unresolved=False)
                assert v is not None
                if not (-32768 <= v <= 65535):
                    raise ValueError(f"Line {line_no}: .word value out of range: {v}")
                out.extend(struct.pack("<H", v & 0xFFFF))
        elif kind == "insn":
            size, emit_fn = payload
            encoded = emit_fn(item_pc, symbols)
            assert len(encoded) == size, f"Internal Z80 assembler size mismatch at ${item_pc:04X}: {len(encoded)} != {size}"
            out.extend(encoded)
        else:
            raise AssertionError(f"Unknown Z80 assembler item kind: {kind}")

    return bytes(out), labels


def package_cpm_z80_com(
    code: bytes,
    entry: int = CPM_TPA_BASE,
    banner: bytes = b"JANUS-CPM80",
    *,
    code_origin: Optional[int] = None,
) -> bytes:
    """Package Zilog Z80 machine code as a 1974 Digital Research CP/M-80 `.COM` binary.

    Starts with `C3 <entry_lo> <entry_hi>` (`JP entry`) followed by `banner`
    (containing `JANUS-CPM80` or `CPM80` within bytes 3..31) so
    `formats._looks_like_cpm_z80` detects it cleanly at TPA `$0100`.
    """
    raw_code = bytes(code)
    if _looks_like_cpm_z80(raw_code):
        out = bytearray(raw_code)
        if entry != CPM_TPA_BASE and 0x0103 <= entry < CPM_TPA_BASE + len(out):
            struct.pack_into("<H", out, 1, entry & 0xFFFF)
        return bytes(out)

    b_bytes = bytes(banner)
    if b"CPM80" not in b_bytes:
        b_bytes = b"JANUS-CPM80-" + b_bytes
    if len(b_bytes) > 28:
        b_bytes = b_bytes[:28]

    min_hdr = 3 + len(b_bytes)
    default_hdr = max(16, min_hdr + 1)

    if code_origin is not None:
        hdr_len = code_origin - CPM_TPA_BASE
        if hdr_len < min_hdr:
            raise ValueError(
                f"CP/M-80 code_origin ${code_origin:04X} too small for {min_hdr}-byte JP+banner header"
            )
        jump_target = entry if entry != CPM_TPA_BASE else code_origin
    elif entry == CPM_TPA_BASE:
        hdr_len = default_hdr
        jump_target = CPM_TPA_BASE + hdr_len
    elif CPM_TPA_BASE + min_hdr <= entry <= CPM_TPA_BASE + 32:
        hdr_len = entry - CPM_TPA_BASE
        jump_target = entry
    else:
        hdr_len = default_hdr
        jump_target = entry

    hdr = bytearray(hdr_len)
    hdr[0] = 0xC3
    struct.pack_into("<H", hdr, 1, jump_target & 0xFFFF)
    hdr[3 : 3 + len(b_bytes)] = b_bytes

    com = bytes(hdr) + raw_code
    if CPM_TPA_BASE + len(com) > 0xFE00:
        raise ValueError(f"CP/M-80 .COM image ({len(com)} B) exceeds TPA limit (0x0100..0xFE00)")
    if not _looks_like_cpm_z80(com):
        raise ValueError(
            f"Packaged CP/M-80 .COM failed format validation (len={len(com)}, entry=${jump_target:04X})"
        )
    return com


# ============================================================================
# Authentic 1974 CP/M-80 Z80 DP8390/NE2000 .COM Driver Builder
# ============================================================================

def expected_cpm80_arp_frame() -> bytes:
    """Return the exact 60-byte Ethernet ARP frame emitted by the 1974 CP/M-80 Z80 driver."""
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")                  # 0..5:   Dst MAC (broadcast)
    frame.extend(CPM_Z80_ARP_MAC)                              # 6..11:  Src MAC (52:54:00:80:19:74)
    frame.extend(struct.pack(">H", 0x0806))                    # 12..13: EtherType ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))    # 14..21: Eth/IPv4/6/4/Request
    frame.extend(CPM_Z80_ARP_MAC)                              # 22..27: Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                        # 28..31: Sender IP (10.0.2.15)
    frame.extend(b"\x00\x00\x00\x00")                          # 32..35: Target MAC prefix
    frame.extend(CPM_Z80_ARP_SENTINEL)                         # 36..59: 24-byte ASCII sentinel
    assert len(frame) == 60
    return bytes(frame)


def build_cpm80_z80_ne2000_com(mutate_break_io: bool = False) -> bytes:
    """Build an authentic 1974 Digital Research CP/M-80 Z80 DP8390/NE2000 `.COM` driver.

    Drives S-100 / RC2014 NE2000 I/O ports `0x30..0x3F`:
      - Probes hardware presence (`IN A, ($37)` ISR == `$FF` -> returns `A = $FF`)
      - Initializes DP8390 Page 0 registers (`CR`, `DCR`, `PSTART`, `PSTOP`,
        `BNRY`, `ISR`, `RCR`, `TCR`)
      - Programs Remote DMA Write to NIC SRAM `$4000` and streams the 60-byte
        Ethernet ARP frame (MAC `52:54:00:80:19:74`, sentinel
        `JANUS-CPM80-Z80-1974!!!!`) via `OUT (C), A` + `DJNZ`
      - Triggers transmit (`CR = $26`, or mutated `$21` STOP when
        `mutate_break_io=True`)
      - Invokes CP/M-80 BDOS `CALL $0005` (`C = 9`, print `$`-terminated string)
      - Returns `A = 60`
    """
    tx_cr = "$21" if mutate_break_io else "$26"
    frame = expected_cpm80_arp_frame()
    frame_lines: List[str] = []
    for i in range(0, len(frame), 12):
        chunk = frame[i : i + 12]
        frame_lines.append("    .byte " + ", ".join(f"${b:02X}" for b in chunk))
    frame_db = "\n".join(frame_lines)

    asm = f"""
    .org $0100
    JP cpm_main
    .ascii "JANUS-CPM80\\0\\0"

; S-100 / RC2014 DP8390 / NE2000 I/O ports ($30..$3F)
PORT_CR     = $30
PORT_PSTART = $31
PORT_PSTOP  = $32
PORT_BNRY   = $33
PORT_TPSR   = $34
PORT_TBCR0  = $35
PORT_TBCR1  = $36
PORT_ISR    = $37
PORT_RSAR0  = $38
PORT_RSAR1  = $39
PORT_RBCR0  = $3A
PORT_RBCR1  = $3B
PORT_RCR    = $3C
PORT_TCR    = $3D
PORT_DCR    = $3E
PORT_DATA   = $3F
BDOS        = $0005

cpm_main:
    ; 1. Hardware presence probe on ISR ($37): floating bus reads $FF
    IN A, (PORT_ISR)
    CP $FF
    JR Z, card_absent

    ; 2. Configure DP8390 Page 0 registers
    LD A, $21           ; Page 0, Abort DMA, STOP
    OUT (PORT_CR), A
    LD A, $48           ; 8-bit DMA, normal operation, 8-byte FIFO
    OUT (PORT_DCR), A
    LD A, $46           ; PSTART = $46
    OUT (PORT_PSTART), A
    LD A, $80           ; PSTOP = $80
    OUT (PORT_PSTOP), A
    LD A, $46           ; BNRY = $46
    OUT (PORT_BNRY), A
    LD A, $FF           ; Clear pending ISR bits
    OUT (PORT_ISR), A
    LD A, $22           ; Page 0, Abort DMA, START
    OUT (PORT_CR), A
    LD A, $04           ; RCR: accept broadcast
    OUT (PORT_RCR), A
    LD A, $00           ; TCR: normal transmit
    OUT (PORT_TCR), A

    ; 3. Program Remote DMA Write: 60 bytes to NIC SRAM $4000
    LD A, $00
    OUT (PORT_RSAR0), A
    LD A, $40
    OUT (PORT_RSAR1), A
    LD A, 60
    OUT (PORT_RBCR0), A
    LD A, $00
    OUT (PORT_RBCR1), A
    LD A, $12           ; Page 0, Remote Write, START
    OUT (PORT_CR), A

    ; Stream 60-byte ARP frame to PORT_DATA ($3F)
    LD HL, arp_frame_data
    LD B, 60
    LD C, PORT_DATA
tx_stream_loop:
    LD A, (HL)
    OUT (C), A
    INC HL
    DJNZ tx_stream_loop

    ; 4. Trigger DP8390 Packet Transmit from page $40, 60 bytes
    LD A, $40
    OUT (PORT_TPSR), A
    LD A, 60
    OUT (PORT_TBCR0), A
    LD A, $00
    OUT (PORT_TBCR1), A
    LD A, {tx_cr}
    OUT (PORT_CR), A

    ; 5. Announce completion via CP/M-80 BDOS function 9 (C_WRITESTR)
    LD C, 9
    LD DE, bdos_ok_msg
    CALL BDOS

    LD A, 60
    RET

card_absent:
    LD A, $FF
    RET

arp_frame_data:
{frame_db}

bdos_ok_msg:
    .ascii "JANUS CP/M-80 Z80 NE2000 TX OK\\r\\n$"
"""
    code, labels = assemble_z80(asm, origin=CPM_TPA_BASE)
    return package_cpm_z80_com(code, entry=labels["cpm_main"])


# ============================================================================
# Independent Clean-Room Python Zilog Z80 CPU Reference Interpreter
# ============================================================================

@dataclass
class CpuZ80Trace:
    a: int
    f: int
    b: int
    c: int
    d: int
    e: int
    h: int
    l: int
    ix: int
    iy: int
    sp: int
    pc: int
    insns_executed: int
    halted: bool
    ram: bytearray
    bdos_calls: List[Tuple[int, int, str]] = field(default_factory=list)


def run_z80_cpu(
    ram: bytearray | bytes,
    entry_pc: int,
    *,
    load_addr: int = CPM_TPA_BASE,
    a: int = 0,
    f: int = 0,
    b: int = 0,
    c: int = 0,
    d: int = 0,
    e: int = 0,
    h: int = 0,
    l: int = 0,
    ix: int = 0,
    iy: int = 0,
    sp: int = 0xF000,
    port_in: Optional[Callable[[int], int]] = None,
    port_out: Optional[Callable[[int, int], None]] = None,
    on_bdos: Optional[Callable[[Dict[str, Any]], None]] = None,
    max_steps: int = 250_000,
    push_sentinel: bool = True,
) -> CpuZ80Trace:
    """Independent clean-room Zilog Z80 CPU reference interpreter (64 KB RAM + 256 I/O ports).

    Completely independent of the C lifter. Executes raw Z80 machine code from
    `entry_pc`, routing `IN`/`OUT` through `port_in(port)` / `port_out(port, val)`
    and CP/M BDOS `CALL 0x0005` through `on_bdos` (and capturing `C=9` strings).

    Stops cleanly (`halted=False`) when `RET` returns to `Z80_RET_SENTINEL`
    (`0xFFFE`), or halts (`halted=True`) on `HALT`, unsupported opcode, or
    `max_steps`.
    """
    if len(ram) == 0x10000 and load_addr == 0:
        mem = bytearray(ram)
    else:
        mem = bytearray(0x10000)
        end = load_addr + len(ram)
        if load_addr < 0 or end > 0x10000:
            raise ValueError(f"RAM slice [{load_addr:#x}, {end:#x}) outside 64 KB Z80 address space")
        mem[load_addr:end] = ram

    regs = {
        "a": a & 0xFF, "f": f & 0xFF,
        "b": b & 0xFF, "c": c & 0xFF,
        "d": d & 0xFF, "e": e & 0xFF,
        "h": h & 0xFF, "l": l & 0xFF,
        "a2": 0, "f2": 0, "b2": 0, "c2": 0, "d2": 0, "e2": 0, "h2": 0, "l2": 0,
        "ix": ix & 0xFFFF, "iy": iy & 0xFFFF,
        "sp": sp & 0xFFFF, "pc": entry_pc & 0xFFFF,
        "i": 0, "r": 0, "iff1": 0, "iff2": 0, "im": 0,
    }
    bdos_calls: List[Tuple[int, int, str]] = []

    def r8(addr: int) -> int:
        return mem[addr & 0xFFFF]

    def w8(addr: int, val: int) -> None:
        mem[addr & 0xFFFF] = val & 0xFF

    def r16(addr: int) -> int:
        return r8(addr) | (r8(addr + 1) << 8)

    def w16(addr: int, val: int) -> None:
        w8(addr, val & 0xFF)
        w8(addr + 1, (val >> 8) & 0xFF)

    def push16(val: int) -> None:
        regs["sp"] = (regs["sp"] - 2) & 0xFFFF
        w16(regs["sp"], val)

    def pop16() -> int:
        v = r16(regs["sp"])
        regs["sp"] = (regs["sp"] + 2) & 0xFFFF
        return v

    def get_bc() -> int:
        return (regs["b"] << 8) | regs["c"]

    def get_de() -> int:
        return (regs["d"] << 8) | regs["e"]

    def get_hl() -> int:
        return (regs["h"] << 8) | regs["l"]

    def get_af() -> int:
        return (regs["a"] << 8) | regs["f"]

    def set_bc(v: int) -> None:
        regs["b"] = (v >> 8) & 0xFF
        regs["c"] = v & 0xFF

    def set_de(v: int) -> None:
        regs["d"] = (v >> 8) & 0xFF
        regs["e"] = v & 0xFF

    def set_hl(v: int) -> None:
        regs["h"] = (v >> 8) & 0xFF
        regs["l"] = v & 0xFF

    def set_af(v: int) -> None:
        regs["a"] = (v >> 8) & 0xFF
        regs["f"] = v & 0xFF

    def get_dd(p: int, hl_key: Optional[str] = None) -> int:
        if p == 0:
            return get_bc()
        if p == 1:
            return get_de()
        if p == 2:
            return regs[hl_key] if hl_key else get_hl()
        return regs["sp"]

    def set_dd(p: int, v: int, hl_key: Optional[str] = None) -> None:
        v &= 0xFFFF
        if p == 0:
            set_bc(v)
        elif p == 1:
            set_de(v)
        elif p == 2:
            if hl_key:
                regs[hl_key] = v
            else:
                set_hl(v)
        else:
            regs["sp"] = v

    def get_qq(p: int) -> int:
        if p == 0:
            return get_bc()
        if p == 1:
            return get_de()
        if p == 2:
            return get_hl()
        return get_af()

    def set_qq(p: int, v: int) -> None:
        v &= 0xFFFF
        if p == 0:
            set_bc(v)
        elif p == 1:
            set_de(v)
        elif p == 2:
            set_hl(v)
        else:
            set_af(v)

    def get_r8(idx: int) -> int:
        fn = _R8_FIELDS[idx]
        return r8(get_hl()) if fn is None else regs[fn]

    def set_r8(idx: int, v: int) -> None:
        v &= 0xFF
        fn = _R8_FIELDS[idx]
        if fn is None:
            w8(get_hl(), v)
        else:
            regs[fn] = v

    def parity(v: int) -> int:
        v &= 0xFF
        v ^= v >> 4
        v ^= v >> 2
        v ^= v >> 1
        return 0 if (v & 1) else Z80_PV

    def szp(v: int) -> int:
        v &= 0xFF
        return (v & 0x80) | (Z80_Z if v == 0 else 0) | parity(v)

    def do_add8(val: int, cin: int) -> None:
        a0 = regs["a"]
        s = a0 + val + cin
        res = s & 0xFF
        hf = Z80_H if ((a0 & 0x0F) + (val & 0x0F) + cin) > 0x0F else 0
        vf = Z80_PV if (~(a0 ^ val) & (a0 ^ res) & 0x80) else 0
        regs["a"] = res
        regs["f"] = (res & 0x80) | (Z80_Z if res == 0 else 0) | hf | vf | (Z80_C if s > 0xFF else 0)

    def do_sub8(val: int, bin_: int, store: bool) -> None:
        a0 = regs["a"]
        diff = a0 - val - bin_
        res = diff & 0xFF
        hf = Z80_H if ((a0 & 0x0F) - (val & 0x0F) - bin_) < 0 else 0
        vf = Z80_PV if ((a0 ^ val) & (a0 ^ res) & 0x80) else 0
        if store:
            regs["a"] = res
        regs["f"] = (res & 0x80) | (Z80_Z if res == 0 else 0) | hf | vf | Z80_N | (Z80_C if diff < 0 else 0)

    def do_alu8(op_y: int, val: int) -> None:
        val &= 0xFF
        if op_y == 0:
            do_add8(val, 0)
        elif op_y == 1:
            do_add8(val, 1 if (regs["f"] & Z80_C) else 0)
        elif op_y == 2:
            do_sub8(val, 0, True)
        elif op_y == 3:
            do_sub8(val, 1 if (regs["f"] & Z80_C) else 0, True)
        elif op_y == 4:
            regs["a"] &= val
            regs["f"] = szp(regs["a"]) | Z80_H
        elif op_y == 5:
            regs["a"] ^= val
            regs["f"] = szp(regs["a"])
        elif op_y == 6:
            regs["a"] |= val
            regs["f"] = szp(regs["a"])
        else:
            do_sub8(val, 0, False)

    def do_inc8(val: int) -> int:
        res = (val + 1) & 0xFF
        cf = regs["f"] & Z80_C
        hf = Z80_H if (val & 0x0F) == 0x0F else 0
        vf = Z80_PV if val == 0x7F else 0
        regs["f"] = (res & 0x80) | (Z80_Z if res == 0 else 0) | hf | vf | cf
        return res

    def do_dec8(val: int) -> int:
        res = (val - 1) & 0xFF
        cf = regs["f"] & Z80_C
        hf = Z80_H if (val & 0x0F) == 0x00 else 0
        vf = Z80_PV if val == 0x80 else 0
        regs["f"] = (res & 0x80) | (Z80_Z if res == 0 else 0) | hf | vf | Z80_N | cf
        return res

    def do_add16(x16: int, y16: int) -> int:
        s = x16 + y16
        hf = Z80_H if ((x16 & 0x0FFF) + (y16 & 0x0FFF)) > 0x0FFF else 0
        cf = Z80_C if s > 0xFFFF else 0
        regs["f"] = (regs["f"] & (Z80_S | Z80_Z | Z80_PV)) | hf | cf
        return s & 0xFFFF

    def do_adc_hl(val: int) -> None:
        hl0 = get_hl()
        cin = 1 if (regs["f"] & Z80_C) else 0
        s = hl0 + val + cin
        res = s & 0xFFFF
        hf = Z80_H if ((hl0 & 0x0FFF) + (val & 0x0FFF) + cin) > 0x0FFF else 0
        vf = Z80_PV if (~(hl0 ^ val) & (hl0 ^ res) & 0x8000) else 0
        set_hl(res)
        regs["f"] = (
            (Z80_S if (res & 0x8000) else 0)
            | (Z80_Z if res == 0 else 0)
            | hf
            | vf
            | (Z80_C if s > 0xFFFF else 0)
        )

    def do_sbc_hl(val: int) -> None:
        hl0 = get_hl()
        bin_ = 1 if (regs["f"] & Z80_C) else 0
        diff = hl0 - val - bin_
        res = diff & 0xFFFF
        hf = Z80_H if ((hl0 & 0x0FFF) - (val & 0x0FFF) - bin_) < 0 else 0
        vf = Z80_PV if ((hl0 ^ val) & (hl0 ^ res) & 0x8000) else 0
        set_hl(res)
        regs["f"] = (
            (Z80_S if (res & 0x8000) else 0)
            | (Z80_Z if res == 0 else 0)
            | hf
            | vf
            | Z80_N
            | (Z80_C if diff < 0 else 0)
        )

    def do_daa() -> None:
        a0 = regs["a"]
        corr = 0
        cf = 1 if (regs["f"] & Z80_C) else 0
        if (regs["f"] & Z80_H) or ((a0 & 0x0F) > 9):
            corr |= 0x06
        if cf or (a0 > 0x99):
            corr |= 0x60
            cf = 1
        res = ((a0 - corr) if (regs["f"] & Z80_N) else (a0 + corr)) & 0xFF
        hf = Z80_H if ((a0 ^ res) & 0x10) else 0
        regs["a"] = res
        regs["f"] = szp(res) | hf | (regs["f"] & Z80_N) | (Z80_C if cf else 0)

    def do_cb_op(cb: int, val: int) -> Optional[int]:
        x_b = cb >> 6
        y_b = (cb >> 3) & 7
        if x_b == 0:
            if y_b == 0:  # RLC
                b7 = (val >> 7) & 1
                res = ((val << 1) | b7) & 0xFF
                regs["f"] = szp(res) | (Z80_C if b7 else 0)
                return res
            if y_b == 1:  # RRC
                b0 = val & 1
                res = ((val >> 1) | (b0 << 7)) & 0xFF
                regs["f"] = szp(res) | (Z80_C if b0 else 0)
                return res
            if y_b == 2:  # RL
                b7 = (val >> 7) & 1
                oc = 1 if (regs["f"] & Z80_C) else 0
                res = ((val << 1) | oc) & 0xFF
                regs["f"] = szp(res) | (Z80_C if b7 else 0)
                return res
            if y_b == 3:  # RR
                b0 = val & 1
                oc = 0x80 if (regs["f"] & Z80_C) else 0
                res = ((val >> 1) | oc) & 0xFF
                regs["f"] = szp(res) | (Z80_C if b0 else 0)
                return res
            if y_b == 4:  # SLA
                b7 = (val >> 7) & 1
                res = (val << 1) & 0xFF
                regs["f"] = szp(res) | (Z80_C if b7 else 0)
                return res
            if y_b == 5:  # SRA
                b0 = val & 1
                res = ((val >> 1) | (val & 0x80)) & 0xFF
                regs["f"] = szp(res) | (Z80_C if b0 else 0)
                return res
            if y_b == 7:  # SRL
                b0 = val & 1
                res = (val >> 1) & 0xFF
                regs["f"] = szp(res) | (Z80_C if b0 else 0)
                return res
            return None
        if x_b == 1:  # BIT
            m = val & (1 << y_b)
            cf = regs["f"] & Z80_C
            regs["f"] = (
                ((Z80_Z | Z80_PV) if m == 0 else 0)
                | (Z80_S if (y_b == 7 and m != 0) else 0)
                | Z80_H
                | cf
            )
            return val
        if x_b == 2:  # RES
            return val & (~(1 << y_b) & 0xFF)
        return val | (1 << y_b)  # SET

    def test_cc(cc_idx: int) -> bool:
        fl = regs["f"]
        if cc_idx == 0:
            return (fl & Z80_Z) == 0
        if cc_idx == 1:
            return (fl & Z80_Z) != 0
        if cc_idx == 2:
            return (fl & Z80_C) == 0
        if cc_idx == 3:
            return (fl & Z80_C) != 0
        if cc_idx == 4:
            return (fl & Z80_PV) == 0
        if cc_idx == 5:
            return (fl & Z80_PV) != 0
        if cc_idx == 6:
            return (fl & Z80_S) == 0
        return (fl & Z80_S) != 0

    def handle_bdos() -> None:
        func = regs["c"]
        de_val = get_de()
        printed = ""
        if func == 9:
            chars: List[int] = []
            ptr = de_val
            for _ in range(256):
                ch = r8(ptr)
                if ch == ord("$"):
                    break
                chars.append(ch)
                ptr = (ptr + 1) & 0xFFFF
            printed = bytes(chars).decode("ascii", errors="replace")
        bdos_calls.append((func, de_val, printed))
        if on_bdos is not None:
            on_bdos({"func": func, "de": de_val, "printed": printed, "regs": regs, "ram": mem})

    def fetch8() -> int:
        v = r8(regs["pc"])
        regs["pc"] = (regs["pc"] + 1) & 0xFFFF
        return v

    def fetch16() -> int:
        lo = fetch8()
        hi = fetch8()
        return lo | (hi << 8)

    if push_sentinel:
        push16(Z80_RET_SENTINEL)

    insns_executed = 0
    halted = False

    while True:
        if regs["pc"] == Z80_RET_SENTINEL:
            break
        if regs["pc"] == CPM_BDOS_ENTRY:
            handle_bdos()
            regs["pc"] = pop16()
            continue
        if insns_executed >= max_steps:
            halted = True
            break

        op_pc = regs["pc"]
        op = fetch8()
        insns_executed += 1

        if op == 0xCB:
            cb = fetch8()
            z = cb & 7
            if (cb >> 6) == 0 and ((cb >> 3) & 7) == 6:
                regs["pc"] = op_pc
                halted = True
                break
            res = do_cb_op(cb, get_r8(z))
            if res is None:
                regs["pc"] = op_pc
                halted = True
                break
            if (cb >> 6) != 1:  # BIT does not write back
                set_r8(z, res)
            continue

        if op == 0xED:
            ed = fetch8()
            y = (ed >> 3) & 7
            z = ed & 7
            p = y >> 1
            q = y & 1
            if 0x40 <= ed <= 0x7F:
                if z == 0:
                    v = (port_in(regs["c"]) & 0xFF) if port_in else 0xFF
                    regs["f"] = szp(v) | (regs["f"] & Z80_C)
                    if y != 6:
                        regs[_R8_FIELDS[y]] = v  # type: ignore[index]
                    continue
                if z == 1:
                    v = 0 if y == 6 else regs[_R8_FIELDS[y]]  # type: ignore[index]
                    if port_out:
                        port_out(regs["c"], v & 0xFF)
                    continue
                if z == 2:
                    if q == 0:
                        do_sbc_hl(get_dd(p))
                    else:
                        do_adc_hl(get_dd(p))
                    continue
                if z == 3:
                    nn = fetch16()
                    if q == 0:
                        w16(nn, get_dd(p))
                    else:
                        set_dd(p, r16(nn))
                    continue
                if ed == 0x44:
                    old = regs["a"]
                    regs["a"] = 0
                    do_sub8(old, 0, True)
                    continue
                if ed in (0x45, 0x4D):
                    if ed == 0x45:
                        regs["iff1"] = regs["iff2"]
                    regs["pc"] = pop16()
                    continue
                if ed in (0x46, 0x56, 0x5E):
                    regs["im"] = {0x46: 0, 0x56: 1, 0x5E: 2}[ed]
                    continue
                if ed == 0x47:
                    regs["i"] = regs["a"]
                    continue
                if ed == 0x4F:
                    regs["r"] = regs["a"]
                    continue
                if ed in (0x57, 0x5F):
                    regs["a"] = regs["i"] if ed == 0x57 else regs["r"]
                    regs["f"] = (
                        (regs["a"] & 0x80)
                        | (Z80_Z if regs["a"] == 0 else 0)
                        | (Z80_PV if regs["iff2"] else 0)
                        | (regs["f"] & Z80_C)
                    )
                    continue
                if ed == 0x67:  # RRD
                    ea = get_hl()
                    m = r8(ea)
                    a0 = regs["a"]
                    w8(ea, ((m >> 4) | ((a0 & 0x0F) << 4)) & 0xFF)
                    regs["a"] = (a0 & 0xF0) | (m & 0x0F)
                    regs["f"] = szp(regs["a"]) | (regs["f"] & Z80_C)
                    continue
                if ed == 0x6F:  # RLD
                    ea = get_hl()
                    m = r8(ea)
                    a0 = regs["a"]
                    w8(ea, (((m << 4) & 0xF0) | (a0 & 0x0F)) & 0xFF)
                    regs["a"] = (a0 & 0xF0) | (m >> 4)
                    regs["f"] = szp(regs["a"]) | (regs["f"] & Z80_C)
                    continue
            elif ed in (0xA2, 0xA3):
                if ed == 0xA2:
                    port = regs["c"]
                    data = (port_in(port) & 255) if port_in else 255
                    w8(get_dd(2), data)
                else:
                    data = r8(get_dd(2))
                regs["b"] = (regs["b"] - 1) & 255
                if ed == 0xA3 and port_out:
                    port_out(regs["c"], data)
                set_dd(2, (get_dd(2) + 1) & 65535)
                total = data + (((regs["c"] + 1) & 255) if ed == 0xA2 else regs["l"])
                regs["f"] = ((regs["b"] & 0xA8) | (Z80_Z if not regs["b"] else 0)
                             | (Z80_N if data >= 128 else 0)
                             | (Z80_H | Z80_C if total >= 256 else 0)
                             | parity((total & 7) ^ regs["b"]))
                continue
            elif ed in (0xA0, 0xA8, 0xB0, 0xB8):
                delta = 1 if ed in (0xA0, 0xB0) else -1
                repeat = ed in (0xB0, 0xB8)
                while True:
                    hl0 = get_hl()
                    de0 = get_de()
                    bc0 = get_bc()
                    w8(de0, r8(hl0))
                    set_hl((hl0 + delta) & 0xFFFF)
                    set_de((de0 + delta) & 0xFFFF)
                    bc0 = (bc0 - 1) & 0xFFFF
                    set_bc(bc0)
                    regs["f"] = (regs["f"] & (Z80_S | Z80_Z | Z80_C)) | (Z80_PV if bc0 != 0 else 0)
                    if not repeat or bc0 == 0:
                        break
                continue
            elif ed in (0xA1, 0xA9, 0xB1, 0xB9):
                delta = 1 if ed in (0xA1, 0xB1) else -1
                repeat = ed in (0xB1, 0xB9)
                while True:
                    hl0 = get_hl()
                    bc0 = get_bc()
                    val = r8(hl0)
                    res = (regs["a"] - val) & 0xFF
                    hf = Z80_H if ((regs["a"] & 0x0F) - (val & 0x0F)) < 0 else 0
                    set_hl((hl0 + delta) & 0xFFFF)
                    bc0 = (bc0 - 1) & 0xFFFF
                    set_bc(bc0)
                    regs["f"] = (
                        (res & 0x80)
                        | (Z80_Z if res == 0 else 0)
                        | hf
                        | (Z80_PV if bc0 != 0 else 0)
                        | Z80_N
                        | (regs["f"] & Z80_C)
                    )
                    if not repeat or bc0 == 0 or res == 0:
                        break
                continue
            regs["pc"] = op_pc
            halted = True
            break

        if op in (0xDD, 0xFD):
            xy_key = "ix" if op == 0xDD else "iy"
            op2 = fetch8()
            if op2 == 0x69:
                regs[xy_key] = (regs[xy_key] & 0xff00) | regs["c"]
                continue
            if op2 == 0x4D:
                regs["c"] = regs[xy_key] & 255
                continue
            if op2 == 0x2D:
                low = do_dec8(regs[xy_key] & 255)
                regs[xy_key] = (regs[xy_key] & 0xFF00) | low
                regs["f"] |= low & 0x28
                continue
            if op2 in (0x09, 0x19, 0x29, 0x39):
                p = (op2 >> 4) & 3
                regs[xy_key] = do_add16(regs[xy_key], get_dd(p, hl_key=xy_key))
                continue
            if op2 == 0x21:
                regs[xy_key] = fetch16()
                continue
            if op2 == 0x22:
                w16(fetch16(), regs[xy_key])
                continue
            if op2 == 0x23:
                regs[xy_key] = (regs[xy_key] + 1) & 0xFFFF
                continue
            if op2 == 0x2A:
                regs[xy_key] = r16(fetch16())
                continue
            if op2 == 0x2B:
                regs[xy_key] = (regs[xy_key] - 1) & 0xFFFF
                continue
            if op2 == 0x34:
                ea = (regs[xy_key] + _sext8(fetch8())) & 0xFFFF
                w8(ea, do_inc8(r8(ea)))
                continue
            if op2 == 0x35:
                ea = (regs[xy_key] + _sext8(fetch8())) & 0xFFFF
                w8(ea, do_dec8(r8(ea)))
                continue
            if op2 == 0x36:
                ea = (regs[xy_key] + _sext8(fetch8())) & 0xFFFF
                w8(ea, fetch8())
                continue
            if op2 in (0x46, 0x4E, 0x56, 0x5E, 0x66, 0x6E, 0x7E):
                ea = (regs[xy_key] + _sext8(fetch8())) & 0xFFFF
                regs[_R8_FIELDS[(op2 >> 3) & 7]] = r8(ea)  # type: ignore[index]
                continue
            if op2 in (0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x77):
                ea = (regs[xy_key] + _sext8(fetch8())) & 0xFFFF
                w8(ea, regs[_R8_FIELDS[op2 & 7]])  # type: ignore[index]
                continue
            if op2 in (0x86, 0x8E, 0x96, 0x9E, 0xA6, 0xAE, 0xB6, 0xBE):
                ea = (regs[xy_key] + _sext8(fetch8())) & 0xFFFF
                do_alu8((op2 >> 3) & 7, r8(ea))
                continue
            if op2 == 0xE1:
                regs[xy_key] = pop16()
                continue
            if op2 == 0xE3:
                t = r16(regs["sp"])
                w16(regs["sp"], regs[xy_key])
                regs[xy_key] = t
                continue
            if op2 == 0xE5:
                push16(regs[xy_key])
                continue
            if op2 == 0xE9:
                regs["pc"] = regs[xy_key]
                continue
            if op2 == 0xF9:
                regs["sp"] = regs[xy_key]
                continue
            if op2 == 0xCB:
                d_b = fetch8()
                cb = fetch8()
                if (cb & 7) != 6 or ((cb >> 6) == 0 and ((cb >> 3) & 7) == 6):
                    regs["pc"] = op_pc
                    halted = True
                    break
                ea = (regs[xy_key] + _sext8(d_b)) & 0xFFFF
                res = do_cb_op(cb, r8(ea))
                if res is None:
                    regs["pc"] = op_pc
                    halted = True
                    break
                if (cb >> 6) != 1:
                    w8(ea, res)
                continue
            regs["pc"] = op_pc
            halted = True
            break

        # Unprefixed opcodes
        x = op >> 6
        y = (op >> 3) & 7
        z = op & 7
        p = y >> 1
        q = y & 1

        if x == 0:
            if z == 0:
                if y == 0:
                    pass
                elif y == 1:
                    regs["a"], regs["a2"] = regs["a2"], regs["a"]
                    regs["f"], regs["f2"] = regs["f2"], regs["f"]
                elif y == 2:
                    disp = _sext8(fetch8())
                    regs["b"] = (regs["b"] - 1) & 0xFF
                    if regs["b"] != 0:
                        regs["pc"] = (regs["pc"] + disp) & 0xFFFF
                elif y == 3:
                    disp = _sext8(fetch8())
                    regs["pc"] = (regs["pc"] + disp) & 0xFFFF
                else:
                    disp = _sext8(fetch8())
                    if test_cc(y - 4):
                        regs["pc"] = (regs["pc"] + disp) & 0xFFFF
            elif z == 1:
                if q == 0:
                    set_dd(p, fetch16())
                else:
                    set_hl(do_add16(get_hl(), get_dd(p)))
            elif z == 2:
                if op == 0x02:
                    w8(get_bc(), regs["a"])
                elif op == 0x0A:
                    regs["a"] = r8(get_bc())
                elif op == 0x12:
                    w8(get_de(), regs["a"])
                elif op == 0x1A:
                    regs["a"] = r8(get_de())
                elif op == 0x22:
                    w16(fetch16(), get_hl())
                elif op == 0x2A:
                    set_hl(r16(fetch16()))
                elif op == 0x32:
                    w8(fetch16(), regs["a"])
                else:
                    regs["a"] = r8(fetch16())
            elif z == 3:
                set_dd(p, (get_dd(p) + (1 if q == 0 else -1)) & 0xFFFF)
            elif z == 4:
                set_r8(y, do_inc8(get_r8(y)))
            elif z == 5:
                set_r8(y, do_dec8(get_r8(y)))
            elif z == 6:
                set_r8(y, fetch8())
            else:
                if op == 0x07:
                    b7 = (regs["a"] >> 7) & 1
                    regs["a"] = ((regs["a"] << 1) | b7) & 0xFF
                    regs["f"] = (regs["f"] & (Z80_S | Z80_Z | Z80_PV)) | (Z80_C if b7 else 0)
                elif op == 0x0F:
                    b0 = regs["a"] & 1
                    regs["a"] = ((regs["a"] >> 1) | (b0 << 7)) & 0xFF
                    regs["f"] = (regs["f"] & (Z80_S | Z80_Z | Z80_PV)) | (Z80_C if b0 else 0)
                elif op == 0x17:
                    b7 = (regs["a"] >> 7) & 1
                    oc = 1 if (regs["f"] & Z80_C) else 0
                    regs["a"] = ((regs["a"] << 1) | oc) & 0xFF
                    regs["f"] = (regs["f"] & (Z80_S | Z80_Z | Z80_PV)) | (Z80_C if b7 else 0)
                elif op == 0x1F:
                    b0 = regs["a"] & 1
                    oc = 0x80 if (regs["f"] & Z80_C) else 0
                    regs["a"] = ((regs["a"] >> 1) | oc) & 0xFF
                    regs["f"] = (regs["f"] & (Z80_S | Z80_Z | Z80_PV)) | (Z80_C if b0 else 0)
                elif op == 0x27:
                    do_daa()
                elif op == 0x2F:
                    regs["a"] = (~regs["a"]) & 0xFF
                    regs["f"] |= Z80_H | Z80_N
                elif op == 0x37:
                    regs["f"] = (regs["f"] & ~(Z80_H | Z80_N)) | Z80_C
                else:
                    oc = 1 if (regs["f"] & Z80_C) else 0
                    regs["f"] = (regs["f"] & ~(Z80_H | Z80_N | Z80_C)) | (Z80_H if oc else Z80_C)
        elif x == 1:
            if op == 0x76:
                regs["pc"] = op_pc
                halted = True
                break
            set_r8(y, get_r8(z))
        elif x == 2:
            do_alu8(y, get_r8(z))
        else:
            if z == 0:
                if test_cc(y):
                    regs["pc"] = pop16()
            elif z == 1:
                if q == 0:
                    set_qq(p, pop16())
                elif op == 0xC9:
                    regs["pc"] = pop16()
                elif op == 0xD9:
                    for k in ("b", "c", "d", "e", "h", "l"):
                        regs[k], regs[k + "2"] = regs[k + "2"], regs[k]
                elif op == 0xE9:
                    regs["pc"] = get_hl()
                else:
                    regs["sp"] = get_hl()
            elif z == 2:
                nn = fetch16()
                if test_cc(y):
                    regs["pc"] = nn
            elif z == 3:
                if op == 0xC3:
                    regs["pc"] = fetch16()
                elif op == 0xD3:
                    port = fetch8()
                    if port_out:
                        port_out(port, regs["a"])
                elif op == 0xDB:
                    port = fetch8()
                    regs["a"] = (port_in(port) & 0xFF) if port_in else 0xFF
                elif op == 0xE3:
                    t = r16(regs["sp"])
                    w16(regs["sp"], get_hl())
                    set_hl(t)
                elif op == 0xEB:
                    regs["d"], regs["h"] = regs["h"], regs["d"]
                    regs["e"], regs["l"] = regs["l"], regs["e"]
                elif op == 0xF3:
                    regs["iff1"] = 0
                    regs["iff2"] = 0
                elif op == 0xFB:
                    regs["iff1"] = 1
                    regs["iff2"] = 1
            elif z == 4:
                nn = fetch16()
                if test_cc(y):
                    if nn == CPM_BDOS_ENTRY:
                        handle_bdos()
                    else:
                        push16(regs["pc"])
                        regs["pc"] = nn
            elif z == 5:
                if q == 0:
                    push16(get_qq(p))
                elif op == 0xCD:
                    nn = fetch16()
                    if nn == CPM_BDOS_ENTRY:
                        handle_bdos()
                    else:
                        push16(regs["pc"])
                        regs["pc"] = nn
            elif z == 6:
                do_alu8(y, fetch8())
            else:
                push16(regs["pc"])
                regs["pc"] = y * 8

    return CpuZ80Trace(
        a=regs["a"],
        f=regs["f"],
        b=regs["b"],
        c=regs["c"],
        d=regs["d"],
        e=regs["e"],
        h=regs["h"],
        l=regs["l"],
        ix=regs["ix"],
        iy=regs["iy"],
        sp=regs["sp"],
        pc=regs["pc"],
        insns_executed=insns_executed,
        halted=halted,
        ram=mem,
        bdos_calls=bdos_calls,
    )


__all__ = [
    "Z80_C",
    "Z80_N",
    "Z80_PV",
    "Z80_H",
    "Z80_Z",
    "Z80_S",
    "Z80_RET_SENTINEL",
    "CPM_TPA_BASE",
    "CPM_CODE_ORIGIN",
    "CPM_BDOS_ENTRY",
    "CPM_NE2K_PORT_BASE",
    "CPM_Z80_ARP_MAC",
    "CPM_Z80_ARP_MAC_STR",
    "CPM_Z80_ARP_SENTINEL",
    "DecodedZ80",
    "CpuZ80Trace",
    "decode_z80_insn",
    "discover_z80_blocks",
    "lift_z80_driver",
    "assemble_z80",
    "package_cpm_z80_com",
    "expected_cpm80_arp_frame",
    "build_cpm80_z80_ne2000_com",
    "run_z80_cpu",
]
