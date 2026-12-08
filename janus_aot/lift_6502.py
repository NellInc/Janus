"""Clean-room MOS 6502 (`arch="mos6502"`) Basic-Block-to-C Lifter, Two-Pass Assembler,
Apple II (1977) Slot 3 Peripheral Card Driver ROM / DOS 3.3 B-file Builders, and
Independent Python Reference CPU Interpreter for JANUS-AOT.

Lifts 1977 Apple II Slot ROMs (`$C300`, Pascal 1.1 / ProDOS signature) and
DOS 3.3 / ProDOS `B`-files (`fmt="APPLE2_6502"`, `arch="mos6502"`) into portable,
inspectable C with:
  - Complete official NMOS 6502 opcode table (all 151 official opcodes across
    all 13 addressing modes: imp, acc, imm, zp, zpx, zpy, abs, abx, aby, ind,
    izx, izy, rel)
  - Fixed-point recursive-descent basic-block discovery from entry, exports,
    and `extra_roots`
  - One C function per basic block (`<pfx>_bb_<va:04x>`) with 1-arg
    `JANUS_MUSTTAIL` tail-call dispatch (`<pfx>_dispatch_pc`, `<pfx>_dispatch`,
    `<pfx>_call`)
  - Original guest `$ADDR`, raw hex bytes, and disassembly in comments beside
    every lifted instruction (`/* $C311: A9 21    | LDA #$21 */`)
  - Authentic NMOS 6502 quirks: `JMP ($xxFF)` page-boundary wrap, zero-page
    wraparound on `zpx`/`zpy`/`izx`/`izy`, `JSR` pushing `next_pc - 1` and
    `RTS` adding 1, `PHP` pushing `B|U` and `PLP`/`RTI` masking `B` and forcing
    `U`, full binary + BCD decimal `ADC`/`SBC`
  - Fail-closed lifting (`strict=True` raises `UnsupportedInstructionError`) and
    fail-closed runtime dispatch (`bus->trap_count++`, `halted = 1`)
  - Built-in clean-room two-pass MOS 6502 assembler (`assemble_6502`) and
    DOS 3.3 `B`-file packager (`package_apple2_dos33_bin`)
  - Authentic 256-byte Apple II Slot 3 DP8390/NE2000 driver ROM
    (`build_apple2_6502_ne2000_rom`) and DOS 3.3 `B`-file
    (`build_apple2_6502_dos33_bin`) transmitting a 60-byte Ethernet ARP frame
    carrying `JANUS-APPLE2-6502-SLOT3!`
  - Independent clean-room Python MOS 6502 CPU reference interpreter
    (`run_6502_cpu`) for bit-exact differential verification against compiled C

Clean-room Apache-2.0 implementation with zero external dependencies.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import struct
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .formats import LoadedDriver
from .lift_x86 import LiftResult, UnsupportedInstructionError
from .runtime_h import RUNTIME_HEADER


# ============================================================================
# MOS 6502 Architectural Constants & Complete 151-Opcode Official Table
# ============================================================================

M6502_C = 0x01
M6502_Z = 0x02
M6502_I = 0x04
M6502_D = 0x08
M6502_B = 0x10
M6502_U = 0x20
M6502_V = 0x40
M6502_N = 0x80

M6502_RET_SENTINEL = 0xFFFF

# Apple II Slot 3 ($C0B0..$C0BF) DP8390 / Uthernet-style register window
APPLE2_SLOT3_ROM_BASE = 0xC300
APPLE2_SLOT3_IO_BASE = 0xC0B0
A2_DP8390_CR = 0xC0B0
A2_DP8390_PSTART = 0xC0B1
A2_DP8390_PSTOP = 0xC0B2
A2_DP8390_BNRY = 0xC0B3
A2_DP8390_TPSR = 0xC0B4
A2_DP8390_TBCR0 = 0xC0B5
A2_DP8390_TBCR1 = 0xC0B6
A2_DP8390_ISR = 0xC0B7
A2_DP8390_RSAR0 = 0xC0B8
A2_DP8390_RSAR1 = 0xC0B9
A2_DP8390_RBCR0 = 0xC0BA
A2_DP8390_RBCR1 = 0xC0BB
A2_DP8390_RCR = 0xC0BC
A2_DP8390_TCR = 0xC0BD
A2_DP8390_DCR = 0xC0BE
A2_DP8390_DATA = 0xC0BF

APPLE2_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x65, 0x02, 0x03])
APPLE2_ARP_SENTINEL = b"JANUS-APPLE2-6502-SLOT3!"

# Instruction lengths in bytes for all 13 MOS 6502 addressing modes
MODE_SIZE: Dict[str, int] = {
    "imp": 1,
    "acc": 1,
    "imm": 2,
    "zp": 2,
    "zpx": 2,
    "zpy": 2,
    "abs": 3,
    "abx": 3,
    "aby": 3,
    "ind": 3,
    "izx": 2,
    "izy": 2,
    "rel": 2,
}

# Complete table of all 151 official NMOS 6502 opcodes: opcode -> (mnemonic, mode)
OPCODES_6502: Dict[int, Tuple[str, str]] = {
    # 0x00 - 0x0F
    0x00: ("BRK", "imp"),
    0x01: ("ORA", "izx"),
    0x05: ("ORA", "zp"),
    0x06: ("ASL", "zp"),
    0x08: ("PHP", "imp"),
    0x09: ("ORA", "imm"),
    0x0A: ("ASL", "acc"),
    0x0D: ("ORA", "abs"),
    0x0E: ("ASL", "abs"),
    # 0x10 - 0x1F
    0x10: ("BPL", "rel"),
    0x11: ("ORA", "izy"),
    0x15: ("ORA", "zpx"),
    0x16: ("ASL", "zpx"),
    0x18: ("CLC", "imp"),
    0x19: ("ORA", "aby"),
    0x1D: ("ORA", "abx"),
    0x1E: ("ASL", "abx"),
    # 0x20 - 0x2F
    0x20: ("JSR", "abs"),
    0x21: ("AND", "izx"),
    0x24: ("BIT", "zp"),
    0x25: ("AND", "zp"),
    0x26: ("ROL", "zp"),
    0x28: ("PLP", "imp"),
    0x29: ("AND", "imm"),
    0x2A: ("ROL", "acc"),
    0x2C: ("BIT", "abs"),
    0x2D: ("AND", "abs"),
    0x2E: ("ROL", "abs"),
    # 0x30 - 0x3F
    0x30: ("BMI", "rel"),
    0x31: ("AND", "izy"),
    0x35: ("AND", "zpx"),
    0x36: ("ROL", "zpx"),
    0x38: ("SEC", "imp"),
    0x39: ("AND", "aby"),
    0x3D: ("AND", "abx"),
    0x3E: ("ROL", "abx"),
    # 0x40 - 0x4F
    0x40: ("RTI", "imp"),
    0x41: ("EOR", "izx"),
    0x45: ("EOR", "zp"),
    0x46: ("LSR", "zp"),
    0x48: ("PHA", "imp"),
    0x49: ("EOR", "imm"),
    0x4A: ("LSR", "acc"),
    0x4C: ("JMP", "abs"),
    0x4D: ("EOR", "abs"),
    0x4E: ("LSR", "abs"),
    # 0x50 - 0x5F
    0x50: ("BVC", "rel"),
    0x51: ("EOR", "izy"),
    0x55: ("EOR", "zpx"),
    0x56: ("LSR", "zpx"),
    0x58: ("CLI", "imp"),
    0x59: ("EOR", "aby"),
    0x5D: ("EOR", "abx"),
    0x5E: ("LSR", "abx"),
    # 0x60 - 0x6F
    0x60: ("RTS", "imp"),
    0x61: ("ADC", "izx"),
    0x65: ("ADC", "zp"),
    0x66: ("ROR", "zp"),
    0x68: ("PLA", "imp"),
    0x69: ("ADC", "imm"),
    0x6A: ("ROR", "acc"),
    0x6C: ("JMP", "ind"),
    0x6D: ("ADC", "abs"),
    0x6E: ("ROR", "abs"),
    # 0x70 - 0x7F
    0x70: ("BVS", "rel"),
    0x71: ("ADC", "izy"),
    0x75: ("ADC", "zpx"),
    0x76: ("ROR", "zpx"),
    0x78: ("SEI", "imp"),
    0x79: ("ADC", "aby"),
    0x7D: ("ADC", "abx"),
    0x7E: ("ROR", "abx"),
    # 0x80 - 0x8F
    0x81: ("STA", "izx"),
    0x84: ("STY", "zp"),
    0x85: ("STA", "zp"),
    0x86: ("STX", "zp"),
    0x88: ("DEY", "imp"),
    0x8A: ("TXA", "imp"),
    0x8C: ("STY", "abs"),
    0x8D: ("STA", "abs"),
    0x8E: ("STX", "abs"),
    # 0x90 - 0x9F
    0x90: ("BCC", "rel"),
    0x91: ("STA", "izy"),
    0x94: ("STY", "zpx"),
    0x95: ("STA", "zpx"),
    0x96: ("STX", "zpy"),
    0x98: ("TYA", "imp"),
    0x99: ("STA", "aby"),
    0x9A: ("TXS", "imp"),
    0x9D: ("STA", "abx"),
    # 0xA0 - 0xAF
    0xA0: ("LDY", "imm"),
    0xA1: ("LDA", "izx"),
    0xA2: ("LDX", "imm"),
    0xA4: ("LDY", "zp"),
    0xA5: ("LDA", "zp"),
    0xA6: ("LDX", "zp"),
    0xA8: ("TAY", "imp"),
    0xA9: ("LDA", "imm"),
    0xAA: ("TAX", "imp"),
    0xAC: ("LDY", "abs"),
    0xAD: ("LDA", "abs"),
    0xAE: ("LDX", "abs"),
    # 0xB0 - 0xBF
    0xB0: ("BCS", "rel"),
    0xB1: ("LDA", "izy"),
    0xB4: ("LDY", "zpx"),
    0xB5: ("LDA", "zpx"),
    0xB6: ("LDX", "zpy"),
    0xB8: ("CLV", "imp"),
    0xB9: ("LDA", "aby"),
    0xBA: ("TSX", "imp"),
    0xBC: ("LDY", "abx"),
    0xBD: ("LDA", "abx"),
    0xBE: ("LDX", "aby"),
    # 0xC0 - 0xCF
    0xC0: ("CPY", "imm"),
    0xC1: ("CMP", "izx"),
    0xC4: ("CPY", "zp"),
    0xC5: ("CMP", "zp"),
    0xC6: ("DEC", "zp"),
    0xC8: ("INY", "imp"),
    0xC9: ("CMP", "imm"),
    0xCA: ("DEX", "imp"),
    0xCC: ("CPY", "abs"),
    0xCD: ("CMP", "abs"),
    0xCE: ("DEC", "abs"),
    # 0xD0 - 0xDF
    0xD0: ("BNE", "rel"),
    0xD1: ("CMP", "izy"),
    0xD5: ("CMP", "zpx"),
    0xD6: ("DEC", "zpx"),
    0xD8: ("CLD", "imp"),
    0xD9: ("CMP", "aby"),
    0xDD: ("CMP", "abx"),
    0xDE: ("DEC", "abx"),
    # 0xE0 - 0xEF
    0xE0: ("CPX", "imm"),
    0xE1: ("SBC", "izx"),
    0xE4: ("CPX", "zp"),
    0xE5: ("SBC", "zp"),
    0xE6: ("INC", "zp"),
    0xE8: ("INX", "imp"),
    0xE9: ("SBC", "imm"),
    0xEA: ("NOP", "imp"),
    0xEC: ("CPX", "abs"),
    0xED: ("SBC", "abs"),
    0xEE: ("INC", "abs"),
    # 0xF0 - 0xFF
    0xF0: ("BEQ", "rel"),
    0xF1: ("SBC", "izy"),
    0xF5: ("SBC", "zpx"),
    0xF6: ("INC", "zpx"),
    0xF8: ("SED", "imp"),
    0xF9: ("SBC", "aby"),
    0xFD: ("SBC", "abx"),
    0xFE: ("INC", "abx"),
}

assert len(OPCODES_6502) == 151

# Reverse lookup for assembler: (mnemonic, mode) -> opcode
MNEMONIC_MODE_TO_OPCODE: Dict[Tuple[str, str], int] = {
    (mn, mode): op for op, (mn, mode) in OPCODES_6502.items()
}

BRANCH_MNEMONICS: Dict[str, str] = {
    "BPL": "(c->p & M6502_N) == 0u",
    "BMI": "(c->p & M6502_N) != 0u",
    "BVC": "(c->p & M6502_V) == 0u",
    "BVS": "(c->p & M6502_V) != 0u",
    "BCC": "(c->p & M6502_C) == 0u",
    "BCS": "(c->p & M6502_C) != 0u",
    "BNE": "(c->p & M6502_Z) == 0u",
    "BEQ": "(c->p & M6502_Z) != 0u",
}


# ============================================================================
# MOS 6502 Decoder & Disassembler
# ============================================================================

@dataclass
class Decoded6502:
    va: int
    size: int
    raw: bytes
    opcode: int
    mnemonic: str
    mode: str
    operand: int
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


def format_6502_disasm(va: int, mnemonic: str, mode: str, operand: int) -> str:
    """Format a canonical MOS 6502 disassembly string for comments and listings."""
    if mode == "imp":
        return mnemonic
    if mode == "acc":
        return f"{mnemonic} A"
    if mode == "imm":
        return f"{mnemonic} #${operand:02X}"
    if mode == "zp":
        return f"{mnemonic} ${operand:02X}"
    if mode == "zpx":
        return f"{mnemonic} ${operand:02X},X"
    if mode == "zpy":
        return f"{mnemonic} ${operand:02X},Y"
    if mode == "abs":
        return f"{mnemonic} ${operand:04X}"
    if mode == "abx":
        return f"{mnemonic} ${operand:04X},X"
    if mode == "aby":
        return f"{mnemonic} ${operand:04X},Y"
    if mode == "ind":
        return f"{mnemonic} (${operand:04X})"
    if mode == "izx":
        return f"{mnemonic} (${operand:02X},X)"
    if mode == "izy":
        return f"{mnemonic} (${operand:02X}),Y"
    if mode == "rel":
        target = (va + 2 + _sext8(operand)) & 0xFFFF
        return f"{mnemonic} ${target:04X}"
    return f"{mnemonic} ${operand:X}"


def _addr_expr(mode: str, operand: int) -> str:
    """Return C expression (type uint16_t) computing effective address for memory modes."""
    if mode == "zp":
        return f"0x{operand:04x}u"
    if mode == "zpx":
        return f"(uint16_t)(uint8_t)(0x{operand:02x}u + c->x)"
    if mode == "zpy":
        return f"(uint16_t)(uint8_t)(0x{operand:02x}u + c->y)"
    if mode == "abs":
        return f"0x{operand:04x}u"
    if mode == "abx":
        return f"(uint16_t)(0x{operand:04x}u + (uint16_t)c->x)"
    if mode == "aby":
        return f"(uint16_t)(0x{operand:04x}u + (uint16_t)c->y)"
    if mode == "izx":
        return f"m6502_r16_zp(c, (uint8_t)(0x{operand:02x}u + c->x))"
    if mode == "izy":
        return f"(uint16_t)(m6502_r16_zp(c, 0x{operand:02x}u) + (uint16_t)c->y)"
    raise ValueError(f"Addressing mode {mode!r} has no effective memory address")


def _val_expr(mode: str, operand: int) -> str:
    """Return C expression (type uint8_t) reading an operand value."""
    if mode == "imm":
        return f"0x{operand:02x}u"
    return f"m6502_r8(c, {_addr_expr(mode, operand)})"


def _tail_target(pfx: str, target: int, leader_set: Set[int]) -> str:
    if target in leader_set:
        return f"JANUS_MUSTTAIL return {pfx}_bb_{target:04x}(c);"
    return f"c->pc = 0x{target:04x}u; JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);"


def _is_code_va(drv: LoadedDriver, va: int) -> bool:
    if not drv.va_in_image(va):
        return False
    return drv.is_code_va(va) if drv.sections else True


def decode_6502_insn(
    drv: LoadedDriver,
    va: int,
    pfx: str,
    leader_set: Set[int],
) -> Optional[Decoded6502]:
    """Decode one MOS 6502 instruction at `va` and generate its lifted C statements."""
    if not _is_code_va(drv, va):
        return None
    op = drv.read_u8(va)
    entry = OPCODES_6502.get(op)
    if entry is None:
        raw = bytes([op])
        return Decoded6502(
            va=va,
            size=1,
            raw=raw,
            opcode=op,
            mnemonic="ILL",
            mode="imp",
            operand=0,
            disasm=f".BYTE ${op:02X}",
            stmts=[],
            terminates=True,
            falls_through=False,
            is_unsupported=True,
            unsupported_reason=f"Unsupported/illegal MOS 6502 opcode 0x{op:02X} at ${va:04X}",
        )

    mn, mode = entry
    size = MODE_SIZE[mode]
    if not drv.va_in_image(va + size - 1):
        avail = (drv.image_base + len(drv.image)) - va
        raw = drv.read_bytes(va, max(1, avail))
        return Decoded6502(
            va=va,
            size=len(raw),
            raw=raw,
            opcode=op,
            mnemonic=mn,
            mode=mode,
            operand=0,
            disasm=f"{mn} <truncated>",
            stmts=[],
            terminates=True,
            falls_through=False,
            is_unsupported=True,
            unsupported_reason=f"Truncated MOS 6502 instruction {mn} ({mode}) at ${va:04X}",
        )

    raw = drv.read_bytes(va, size)
    if size == 1:
        operand = 0
    elif size == 2:
        operand = raw[1]
    else:
        operand = raw[1] | (raw[2] << 8)

    disasm = format_6502_disasm(va, mn, mode, operand)
    next_va = (va + size) & 0xFFFF
    stmts: List[str] = []
    terminates = False
    branch_targets: Tuple[int, ...] = ()
    falls_through = True

    # ---- Loads ----
    if mn == "LDA":
        stmts.append(f"c->a = m6502_set_nz(c, {_val_expr(mode, operand)});")
    elif mn == "LDX":
        stmts.append(f"c->x = m6502_set_nz(c, {_val_expr(mode, operand)});")
    elif mn == "LDY":
        stmts.append(f"c->y = m6502_set_nz(c, {_val_expr(mode, operand)});")

    # ---- Stores ----
    elif mn == "STA":
        stmts.append(f"m6502_w8(c, {_addr_expr(mode, operand)}, c->a);")
    elif mn == "STX":
        stmts.append(f"m6502_w8(c, {_addr_expr(mode, operand)}, c->x);")
    elif mn == "STY":
        stmts.append(f"m6502_w8(c, {_addr_expr(mode, operand)}, c->y);")

    # ---- Register Transfers ----
    elif mn == "TAX":
        stmts.append("c->x = m6502_set_nz(c, c->a);")
    elif mn == "TXA":
        stmts.append("c->a = m6502_set_nz(c, c->x);")
    elif mn == "TAY":
        stmts.append("c->y = m6502_set_nz(c, c->a);")
    elif mn == "TYA":
        stmts.append("c->a = m6502_set_nz(c, c->y);")
    elif mn == "TSX":
        stmts.append("c->x = m6502_set_nz(c, c->sp);")
    elif mn == "TXS":
        stmts.append("c->sp = c->x;")

    # ---- Stack Operations ----
    elif mn == "PHA":
        stmts.append("m6502_push(c, c->a);")
    elif mn == "PHP":
        stmts.append("m6502_push(c, (uint8_t)(c->p | M6502_B | M6502_U));")
    elif mn == "PLA":
        stmts.append("c->a = m6502_set_nz(c, m6502_pop(c));")
    elif mn == "PLP":
        stmts.append("c->p = (uint8_t)((m6502_pop(c) & (uint8_t)~M6502_B) | M6502_U);")

    # ---- Logical & BIT ----
    elif mn == "AND":
        stmts.append(f"c->a = m6502_set_nz(c, (uint8_t)(c->a & {_val_expr(mode, operand)}));")
    elif mn == "EOR":
        stmts.append(f"c->a = m6502_set_nz(c, (uint8_t)(c->a ^ {_val_expr(mode, operand)}));")
    elif mn == "ORA":
        stmts.append(f"c->a = m6502_set_nz(c, (uint8_t)(c->a | {_val_expr(mode, operand)}));")
    elif mn == "BIT":
        stmts.append(
            f"{{ uint8_t _v = {_val_expr(mode, operand)}; "
            f"c->p = (uint8_t)((c->p & (uint8_t)~(M6502_N | M6502_V | M6502_Z)) "
            f"| (_v & (M6502_N | M6502_V)) "
            f"| (((uint8_t)(c->a & _v) == 0u) ? M6502_Z : 0u)); }}"
        )

    # ---- Arithmetic & Compares ----
    elif mn == "ADC":
        stmts.append(f"m6502_adc(c, {_val_expr(mode, operand)});")
    elif mn == "SBC":
        stmts.append(f"m6502_sbc(c, {_val_expr(mode, operand)});")
    elif mn == "CMP":
        stmts.append(f"m6502_cmp(c, c->a, {_val_expr(mode, operand)});")
    elif mn == "CPX":
        stmts.append(f"m6502_cmp(c, c->x, {_val_expr(mode, operand)});")
    elif mn == "CPY":
        stmts.append(f"m6502_cmp(c, c->y, {_val_expr(mode, operand)});")

    # ---- Increments & Decrements ----
    elif mn == "INC":
        stmts.append(
            f"{{ uint16_t _ea = {_addr_expr(mode, operand)}; "
            f"uint8_t _r = m6502_set_nz(c, (uint8_t)(m6502_r8(c, _ea) + 1u)); "
            f"m6502_w8(c, _ea, _r); }}"
        )
    elif mn == "DEC":
        stmts.append(
            f"{{ uint16_t _ea = {_addr_expr(mode, operand)}; "
            f"uint8_t _r = m6502_set_nz(c, (uint8_t)(m6502_r8(c, _ea) - 1u)); "
            f"m6502_w8(c, _ea, _r); }}"
        )
    elif mn == "INX":
        stmts.append("c->x = m6502_set_nz(c, (uint8_t)(c->x + 1u));")
    elif mn == "INY":
        stmts.append("c->y = m6502_set_nz(c, (uint8_t)(c->y + 1u));")
    elif mn == "DEX":
        stmts.append("c->x = m6502_set_nz(c, (uint8_t)(c->x - 1u));")
    elif mn == "DEY":
        stmts.append("c->y = m6502_set_nz(c, (uint8_t)(c->y - 1u));")

    # ---- Shifts & Rotates ----
    elif mn == "ASL":
        if mode == "acc":
            stmts.append(
                "{ uint8_t _v = c->a; "
                "c->p = (uint8_t)((c->p & (uint8_t)~M6502_C) | ((_v & 0x80u) ? M6502_C : 0u)); "
                "c->a = m6502_set_nz(c, (uint8_t)(_v << 1)); }"
            )
        else:
            stmts.append(
                f"{{ uint16_t _ea = {_addr_expr(mode, operand)}; uint8_t _v = m6502_r8(c, _ea); "
                f"c->p = (uint8_t)((c->p & (uint8_t)~M6502_C) | ((_v & 0x80u) ? M6502_C : 0u)); "
                f"m6502_w8(c, _ea, m6502_set_nz(c, (uint8_t)(_v << 1))); }}"
            )
    elif mn == "LSR":
        if mode == "acc":
            stmts.append(
                "{ uint8_t _v = c->a; "
                "c->p = (uint8_t)((c->p & (uint8_t)~M6502_C) | ((_v & 0x01u) ? M6502_C : 0u)); "
                "c->a = m6502_set_nz(c, (uint8_t)(_v >> 1)); }"
            )
        else:
            stmts.append(
                f"{{ uint16_t _ea = {_addr_expr(mode, operand)}; uint8_t _v = m6502_r8(c, _ea); "
                f"c->p = (uint8_t)((c->p & (uint8_t)~M6502_C) | ((_v & 0x01u) ? M6502_C : 0u)); "
                f"m6502_w8(c, _ea, m6502_set_nz(c, (uint8_t)(_v >> 1))); }}"
            )
    elif mn == "ROL":
        if mode == "acc":
            stmts.append(
                "{ uint8_t _v = c->a; uint8_t _oc = (c->p & M6502_C) ? 1u : 0u; "
                "c->p = (uint8_t)((c->p & (uint8_t)~M6502_C) | ((_v & 0x80u) ? M6502_C : 0u)); "
                "c->a = m6502_set_nz(c, (uint8_t)((uint8_t)(_v << 1) | _oc)); }"
            )
        else:
            stmts.append(
                f"{{ uint16_t _ea = {_addr_expr(mode, operand)}; uint8_t _v = m6502_r8(c, _ea); "
                f"uint8_t _oc = (c->p & M6502_C) ? 1u : 0u; "
                f"c->p = (uint8_t)((c->p & (uint8_t)~M6502_C) | ((_v & 0x80u) ? M6502_C : 0u)); "
                f"m6502_w8(c, _ea, m6502_set_nz(c, (uint8_t)((uint8_t)(_v << 1) | _oc))); }}"
            )
    elif mn == "ROR":
        if mode == "acc":
            stmts.append(
                "{ uint8_t _v = c->a; uint8_t _oc = (c->p & M6502_C) ? 0x80u : 0u; "
                "c->p = (uint8_t)((c->p & (uint8_t)~M6502_C) | ((_v & 0x01u) ? M6502_C : 0u)); "
                "c->a = m6502_set_nz(c, (uint8_t)((uint8_t)(_v >> 1) | _oc)); }"
            )
        else:
            stmts.append(
                f"{{ uint16_t _ea = {_addr_expr(mode, operand)}; uint8_t _v = m6502_r8(c, _ea); "
                f"uint8_t _oc = (c->p & M6502_C) ? 0x80u : 0u; "
                f"c->p = (uint8_t)((c->p & (uint8_t)~M6502_C) | ((_v & 0x01u) ? M6502_C : 0u)); "
                f"m6502_w8(c, _ea, m6502_set_nz(c, (uint8_t)((uint8_t)(_v >> 1) | _oc))); }}"
            )

    # ---- Flag Ops ----
    elif mn == "CLC":
        stmts.append("c->p &= (uint8_t)~M6502_C;")
    elif mn == "SEC":
        stmts.append("c->p |= M6502_C;")
    elif mn == "CLI":
        stmts.append("c->p &= (uint8_t)~M6502_I;")
    elif mn == "SEI":
        stmts.append("c->p |= M6502_I;")
    elif mn == "CLV":
        stmts.append("c->p &= (uint8_t)~M6502_V;")
    elif mn == "CLD":
        stmts.append("c->p &= (uint8_t)~M6502_D;")
    elif mn == "SED":
        stmts.append("c->p |= M6502_D;")
    elif mn == "NOP":
        stmts.append("(void)0;")

    # ---- Branches ----
    elif mn in BRANCH_MNEMONICS:
        target = (next_va + _sext8(operand)) & 0xFFFF
        cond = BRANCH_MNEMONICS[mn]
        stmts.append(f"if ({cond}) {{ {_tail_target(pfx, target, leader_set)} }}")
        stmts.append(_tail_target(pfx, next_va, leader_set))
        terminates = True
        branch_targets = (target, next_va)
        falls_through = False

    # ---- Control Flow ----
    elif mn == "JMP":
        terminates = True
        falls_through = False
        if mode == "abs":
            target = operand & 0xFFFF
            stmts.append(_tail_target(pfx, target, leader_set))
            branch_targets = (target,)
        else:  # indirect JMP ($xxxx) with authentic NMOS 6502 page-wrap quirk
            stmts.append(f"c->pc = m6502_r16_ind_bug(c, 0x{operand:04x}u);")
            stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
            branch_targets = ()
    elif mn == "JSR":
        target = operand & 0xFFFF
        ret_minus_1 = (next_va - 1) & 0xFFFF
        stmts.append(
            f"m6502_push(c, 0x{(ret_minus_1 >> 8) & 0xFF:02x}u); "
            f"m6502_push(c, 0x{ret_minus_1 & 0xFF:02x}u);"
        )
        stmts.append(_tail_target(pfx, target, leader_set))
        terminates = True
        branch_targets = (target, next_va)
        falls_through = False
    elif mn == "RTS":
        stmts.append(
            "{ uint16_t _lo = (uint16_t)m6502_pop(c); "
            "uint16_t _hi = (uint16_t)m6502_pop(c); "
            "c->pc = (uint16_t)((uint16_t)(_lo | (uint16_t)(_hi << 8)) + 1u); }"
        )
        stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
        terminates = True
        falls_through = False
    elif mn == "RTI":
        stmts.append("c->p = (uint8_t)((m6502_pop(c) & (uint8_t)~M6502_B) | M6502_U);")
        stmts.append(
            "{ uint16_t _lo = (uint16_t)m6502_pop(c); "
            "uint16_t _hi = (uint16_t)m6502_pop(c); "
            "c->pc = (uint16_t)(_lo | (uint16_t)(_hi << 8)); }"
        )
        stmts.append(f"JANUS_MUSTTAIL return {pfx}_dispatch_pc(c);")
        terminates = True
        falls_through = False
    elif mn == "BRK":
        stmts.append(f"c->pc = 0x{va:04x}u;")
        stmts.append(f"if (c->on_brk) {{ c->on_brk(c, 0x{va:04x}u); }}")
        stmts.append("c->halted = 1; return;")
        terminates = True
        falls_through = False
    else:
        raise AssertionError(f"Unhandled official 6502 mnemonic: {mn}")

    return Decoded6502(
        va=va,
        size=size,
        raw=raw,
        opcode=op,
        mnemonic=mn,
        mode=mode,
        operand=operand,
        disasm=disasm,
        stmts=stmts,
        terminates=terminates,
        branch_targets=branch_targets,
        falls_through=falls_through,
    )


# ============================================================================
# Recursive-Descent CFG Discovery & Basic-Block-to-C Lifter
# ============================================================================

def discover_6502_blocks(
    drv: LoadedDriver,
    extra_roots: Optional[Sequence[int]] = None,
) -> Tuple[Dict[int, Decoded6502], List[int]]:
    """Fixed-point recursive-descent basic-block discovery for MOS 6502 binaries."""
    insns: Dict[int, Decoded6502] = {}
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
            ins = decode_6502_insn(drv, va, "_tmp", dummy_leaders)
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


def lift_6502_driver(
    drv: LoadedDriver,
    prefix: str = "a2_6502",
    extra_roots: Optional[Sequence[int]] = None,
    embed_image: bool = True,
    strict: bool = True,
) -> LiftResult:
    """Lift a MOS 6502 (`arch="mos6502"`) driver or ROM into portable C."""
    if drv.arch != "mos6502":
        raise ValueError(f"lift_6502_driver requires arch='mos6502', got {drv.arch!r}")

    raw_pfx = prefix or "".join(ch if ch.isalnum() else "_" for ch in drv.name.lower())
    pfx = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in raw_pfx)
    if not pfx or pfx[0].isdigit():
        pfx = "m6502_" + pfx

    discovered, sorted_leaders = discover_6502_blocks(drv, extra_roots=extra_roots)
    leader_set = set(sorted_leaders)

    blocks: Dict[int, List[Decoded6502]] = {}
    total_insns = 0
    unsupported: List[str] = []

    for l_va in sorted_leaders:
        blk: List[Decoded6502] = []
        va = l_va
        while va in discovered:
            if va != l_va and va in leader_set:
                break
            ins = decode_6502_insn(drv, va, pfx, leader_set)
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
    out.append("#define JANUS_NEED_6502_RUNTIME")
    out.append(RUNTIME_HEADER)
    out.append("#ifndef M6502_RET_SENTINEL")
    out.append("#define M6502_RET_SENTINEL 0xFFFFu")
    out.append("#endif")
    out.append("")
    out.append(f"/* JANUS-AOT Lifted MOS 6502 Driver: {drv.name} */")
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
    out.append(f"static void {pfx}_dispatch_pc(janus_6502_cpu_t *c);")
    out.append(f"static void {pfx}_dispatch(janus_6502_cpu_t *c, uint16_t target);")
    for l_va in sorted_leaders:
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:04x}(janus_6502_cpu_t *c);")
    out.append("")

    # Basic block functions
    for l_va in sorted_leaders:
        blk = blocks[l_va]
        out.append(f"static JANUS_NOINLINE void {pfx}_bb_{l_va:04x}(janus_6502_cpu_t *c) {{")
        out.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            hb = " ".join(f"{b:02X}" for b in ins.raw).ljust(8)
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
    out.append(f"static void {pfx}_dispatch_pc(janus_6502_cpu_t *c) {{")
    out.append("    if (c->halted) return;")
    out.append("    uint16_t target = c->pc;")
    out.append("    if (target == M6502_RET_SENTINEL) return;")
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

    out.append(f"static void {pfx}_dispatch(janus_6502_cpu_t *c, uint16_t target) {{")
    out.append("    c->pc = target;")
    out.append(f"    {pfx}_dispatch_pc(c);")
    out.append("}")
    out.append("")

    out.append(f"static void {pfx}_call(janus_6502_cpu_t *c, uint16_t entry_va) {{")
    out.append("    /* Push 0xFFFE so final RTS returns to 0xFFFF (M6502_RET_SENTINEL) */")
    out.append("    m6502_push(c, 0xFFu);")
    out.append("    m6502_push(c, 0xFEu);")
    out.append(f"    {pfx}_dispatch(c, entry_va);")
    out.append("}")
    out.append("")

    res = LiftResult(
        c_source="\n".join(out),
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="mos6502",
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
# Clean-Room Two-Pass MOS 6502 Assembler & DOS 3.3 B-file Packager
# ============================================================================

_EXPR_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<hex>\$[0-9A-Fa-f]+|0[xX][0-9A-Fa-f]+)"
    r"|(?P<bin>%[01]+)"
    r"|(?P<dec>[0-9]+)"
    r"|(?P<char>'(?:\\.|[^'\\])')"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<op>[+\-*/&|^()<>])"
    r")"
)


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


def _split_csv_args(text: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    in_sq = False
    in_dq = False
    esc = False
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
    """Evaluate a 6502 assembly expression supporting labels, <lo, >hi, hex/bin/dec, +, -, *, /, &, |, ^."""
    s = expr.strip()
    if not s:
        raise ValueError("Empty assembly expression")
    tokens: List[Tuple[str, str]] = []
    pos = 0
    while pos < len(s):
        if s[pos].isspace():
            pos += 1
            continue
        m = _EXPR_TOKEN_RE.match(s, pos)
        if not m:
            raise ValueError(f"Invalid token in expression {expr!r} at {s[pos:]!r}")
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
        val = parse_add()
        while True:
            t = peek()
            if t and t[0] == "op" and t[1] in ("&", "|", "^"):
                op = consume()[1]
                rhs = parse_add()
                if op == "&":
                    val &= rhs
                elif op == "|":
                    val |= rhs
                else:
                    val ^= rhs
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
            return int(text[1:], 16) if text.startswith("$") else int(text, 16)
        if kind == "bin":
            return int(text[1:], 2)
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


def _looks_explicit_16bit_hex(expr: str) -> bool:
    """Return True if operand is a bare 4-digit hex literal like `$0020` or `0x0020`."""
    s = expr.strip()
    if s.startswith("$") and len(s) >= 5 and all(c in "0123456789abcdefABCDEF" for c in s[1:]):
        return True
    if (s.startswith("0x") or s.startswith("0X")) and len(s) >= 6 and all(
        c in "0123456789abcdefABCDEF" for c in s[2:]
    ):
        return True
    return False


def _classify_operand(
    mn: str,
    operand_str: str,
    symbols: Dict[str, int],
) -> Tuple[str, str]:
    """Choose MOS 6502 addressing mode and extract the operand expression string."""
    op = operand_str.strip()
    if not op:
        if (mn, "imp") in MNEMONIC_MODE_TO_OPCODE:
            return "imp", ""
        if (mn, "acc") in MNEMONIC_MODE_TO_OPCODE:
            return "acc", ""
        raise ValueError(f"Missing operand for {mn}")

    if op.upper() == "A" and (mn, "acc") in MNEMONIC_MODE_TO_OPCODE:
        return "acc", ""

    if (mn, "rel") in MNEMONIC_MODE_TO_OPCODE:
        return "rel", op

    if op.startswith("#"):
        if (mn, "imm") not in MNEMONIC_MODE_TO_OPCODE:
            raise ValueError(f"Mnemonic {mn} does not support immediate addressing")
        return "imm", op[1:].strip()

    # Indirect forms: ($nn,X), ($nn),Y, ($nnnn)
    m_izx = re.fullmatch(r"\((.+),\s*[Xx]\)", op)
    if m_izx:
        if (mn, "izx") not in MNEMONIC_MODE_TO_OPCODE:
            raise ValueError(f"Mnemonic {mn} does not support (zp,X) addressing")
        return "izx", m_izx.group(1).strip()

    m_izy = re.fullmatch(r"\((.+)\)\s*,\s*[Yy]", op)
    if m_izy:
        if (mn, "izy") not in MNEMONIC_MODE_TO_OPCODE:
            raise ValueError(f"Mnemonic {mn} does not support (zp),Y addressing")
        return "izy", m_izy.group(1).strip()

    m_ind = re.fullmatch(r"\((.+)\)", op)
    if m_ind and (mn, "ind") in MNEMONIC_MODE_TO_OPCODE:
        return "ind", m_ind.group(1).strip()

    # Indexed direct forms: expr,X or expr,Y
    m_idx = re.fullmatch(r"(.+),\s*([XxYy])", op)
    if m_idx:
        inner = m_idx.group(1).strip()
        reg = m_idx.group(2).upper()
        zp_mode = "zpx" if reg == "X" else "zpy"
        abs_mode = "abx" if reg == "X" else "aby"
        val = _eval_expr(inner, symbols, allow_unresolved=True)
        has_zp = (mn, zp_mode) in MNEMONIC_MODE_TO_OPCODE
        has_abs = (mn, abs_mode) in MNEMONIC_MODE_TO_OPCODE
        if has_zp and (
            not has_abs
            or (val is not None and 0 <= val <= 0xFF and not _looks_explicit_16bit_hex(inner))
        ):
            return zp_mode, inner
        if has_abs:
            return abs_mode, inner
        raise ValueError(f"Mnemonic {mn} does not support indexed-{reg} addressing: {op!r}")

    # Direct zero-page vs absolute
    val = _eval_expr(op, symbols, allow_unresolved=True)
    has_zp = (mn, "zp") in MNEMONIC_MODE_TO_OPCODE
    has_abs = (mn, "abs") in MNEMONIC_MODE_TO_OPCODE
    if has_zp and (
        not has_abs
        or (val is not None and 0 <= val <= 0xFF and not _looks_explicit_16bit_hex(op))
    ):
        return "zp", op
    if has_abs:
        return "abs", op
    raise ValueError(f"Unsupported operand {op!r} for mnemonic {mn}")


def assemble_6502(
    lines: Sequence[str] | str,
    origin: int = 0x0800,
) -> Tuple[bytes, Dict[str, int]]:
    """Clean-room two-pass MOS 6502 assembler.

    Supports:
      - Labels (`label:`) and symbol definitions (`NAME = expr` / `.equ NAME, expr`)
      - Directives: `.org`, `.byte`/`.db`, `.word`/`.dw`, `.ascii`, `.fill`
      - Hex (`$xx`, `$xxxx`, `0x..`), binary (`%..`), decimal, char literals (`'A'`)
      - Expressions with `+`, `-`, `*`, `/`, `&`, `|`, `^`, `<` (lo byte), `>` (hi byte)
      - All 151 official NMOS 6502 opcodes across all 13 addressing modes
      - Automatic signed 8-bit branch range checking

    Returns `(machine_code_bytes, label_addresses)`.
    """
    raw_lines = lines.splitlines() if isinstance(lines, str) else list(lines)

    # Parsed intermediate items for pass 2: (kind, pc, payload)
    items: List[Tuple[str, int, object]] = []
    symbols: Dict[str, int] = {}
    labels: Dict[str, int] = {}
    pc = origin & 0xFFFF
    emitted_any = False

    # Pass 1: record labels, constants, addressing modes, and instruction sizes
    for line_no, raw in enumerate(raw_lines, start=1):
        clean = _strip_comment(raw).strip()
        if not clean:
            continue

        # Handle one or more `label:` prefixes on the same line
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

        # Constant assignment: `NAME = expr`
        m_eq = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", clean)
        if m_eq:
            cname = m_eq.group(1)
            cval = _eval_expr(m_eq.group(2), symbols, allow_unresolved=False)
            assert cval is not None
            symbols[cname] = cval
            continue

        parts = clean.split(None, 1)
        head = parts[0]
        rest = parts[1].strip() if len(parts) > 1 else ""
        head_low = head.lower()

        # Directives
        if head_low == ".org":
            target = _eval_expr(rest, symbols, allow_unresolved=False)
            assert target is not None
            if not (0 <= target <= 0xFFFF):
                raise ValueError(f"Line {line_no}: .org address out of range: {target:#x}")
            if not emitted_any:
                pc = target
            else:
                if target < pc:
                    raise ValueError(
                        f"Line {line_no}: .org ${target:04X} moves backward past PC ${pc:04X}"
                    )
                pad = target - pc
                if pad:
                    items.append(("fill", pc, (pad, 0)))
                    pc = target
            continue

        if head_low == ".equ":
            args = _split_csv_args(rest)
            if len(args) != 2:
                raise ValueError(f"Line {line_no}: .equ requires NAME, EXPR")
            cval = _eval_expr(args[1], symbols, allow_unresolved=False)
            assert cval is not None
            symbols[args[0].strip()] = cval
            continue

        if head_low in (".byte", ".db"):
            args = _split_csv_args(rest)
            if not args:
                raise ValueError(f"Line {line_no}: {head} requires at least one argument")
            byte_items: List[Tuple[str, object]] = []
            for arg in args:
                if arg.startswith('"') and arg.endswith('"'):
                    b = _unescape_ascii(arg)
                    byte_items.append(("bytes", b))
                    pc = (pc + len(b)) & 0xFFFF
                else:
                    byte_items.append(("expr", arg))
                    pc = (pc + 1) & 0xFFFF
            items.append(("byte", pc, (line_no, byte_items)))
            emitted_any = True
            continue

        if head_low in (".word", ".dw"):
            args = _split_csv_args(rest)
            if not args:
                raise ValueError(f"Line {line_no}: {head} requires at least one argument")
            items.append(("word", pc, (line_no, args)))
            pc = (pc + 2 * len(args)) & 0xFFFF
            emitted_any = True
            continue

        if head_low == ".ascii":
            args = _split_csv_args(rest)
            if not args:
                raise ValueError(f"Line {line_no}: .ascii requires a quoted string")
            blob = bytearray()
            for arg in args:
                blob.extend(_unescape_ascii(arg))
            items.append(("bytes", pc, bytes(blob)))
            pc = (pc + len(blob)) & 0xFFFF
            emitted_any = True
            continue

        if head_low == ".fill":
            args = _split_csv_args(rest)
            if not (1 <= len(args) <= 2):
                raise ValueError(f"Line {line_no}: .fill requires count [, value]")
            cnt = _eval_expr(args[0], symbols, allow_unresolved=False)
            val = _eval_expr(args[1], symbols, allow_unresolved=False) if len(args) == 2 else 0
            assert cnt is not None and val is not None
            if cnt < 0:
                raise ValueError(f"Line {line_no}: negative .fill count {cnt}")
            items.append(("fill", pc, (cnt, val & 0xFF)))
            pc = (pc + cnt) & 0xFFFF
            emitted_any = True
            continue

        # Instruction
        mn = head.upper()
        try:
            mode, expr_str = _classify_operand(mn, rest, symbols)
        except ValueError as exc:
            raise ValueError(f"Line {line_no}: {exc}") from exc
        opcode = MNEMONIC_MODE_TO_OPCODE[(mn, mode)]
        size = MODE_SIZE[mode]
        items.append(("insn", pc, (line_no, opcode, mn, mode, expr_str)))
        pc = (pc + size) & 0xFFFF
        emitted_any = True

    # Pass 2: resolve all symbols and emit final bytes
    out = bytearray()
    for kind, item_pc, payload in items:
        if kind == "bytes":
            assert isinstance(payload, bytes)
            out.extend(payload)
        elif kind == "fill":
            cnt, fill_val = payload  # type: ignore[misc]
            out.extend(bytes([fill_val & 0xFF]) * cnt)
        elif kind == "byte":
            line_no, byte_items = payload  # type: ignore[misc]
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
            line_no, args = payload  # type: ignore[misc]
            for arg in args:
                v = _eval_expr(arg, symbols, allow_unresolved=False)
                assert v is not None
                if not (-32768 <= v <= 65535):
                    raise ValueError(f"Line {line_no}: .word value out of range: {v}")
                out.extend(struct.pack("<H", v & 0xFFFF))
        elif kind == "insn":
            line_no, opcode, mn, mode, expr_str = payload  # type: ignore[misc]
            out.append(opcode)
            size = MODE_SIZE[mode]
            if size == 1:
                continue
            v = _eval_expr(expr_str, symbols, allow_unresolved=False)
            assert v is not None
            if mode == "rel":
                delta = v - ((item_pc + 2) & 0xFFFF)
                if not (-128 <= delta <= 127):
                    raise ValueError(
                        f"Line {line_no}: {mn} branch target ${v:04X} out of 8-bit range "
                        f"from ${item_pc:04X} (delta={delta})"
                    )
                out.append(delta & 0xFF)
            elif size == 2:
                if mode == "imm":
                    if not (-128 <= v <= 255):
                        raise ValueError(f"Line {line_no}: immediate out of range: {v}")
                else:
                    if not (0 <= v <= 0xFF):
                        raise ValueError(
                            f"Line {line_no}: zero-page address out of range for {mn} ({mode}): ${v:X}"
                        )
                out.append(v & 0xFF)
            else:
                if not (0 <= v <= 0xFFFF):
                    raise ValueError(f"Line {line_no}: 16-bit address out of range: ${v:X}")
                out.extend(struct.pack("<H", v & 0xFFFF))
        else:
            raise AssertionError(f"Unknown assembler item kind: {kind}")

    return bytes(out), labels


def package_apple2_dos33_bin(code: bytes, load_addr: int = 0x0800) -> bytes:
    """Wrap raw MOS 6502 machine code in a 4-byte Apple II DOS 3.3 B-file header (`<HH`)."""
    if not (0x0300 <= load_addr <= 0xC700):
        raise ValueError(f"Apple II DOS 3.3 B-file load_addr out of range: ${load_addr:04X}")
    if not (4 <= len(code) <= 0xC000) or load_addr + len(code) > 0x10000:
        raise ValueError(f"Apple II DOS 3.3 B-file length invalid: {len(code)} bytes at ${load_addr:04X}")
    return struct.pack("<HH", load_addr & 0xFFFF, len(code) & 0xFFFF) + bytes(code)


# ============================================================================
# Authentic 1977 Apple II Slot 3 Peripheral Card Driver ROM & DOS 3.3 B-file
# ============================================================================

def expected_apple2_arp_frame() -> bytes:
    """Return the exact 60-byte Ethernet ARP frame transmitted by the Apple II Slot 3 drivers."""
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")                  # 0..5:   Dst MAC (broadcast)
    frame.extend(APPLE2_ARP_MAC)                               # 6..11:  Src MAC (52:54:00:65:02:03)
    frame.extend(struct.pack(">H", 0x0806))                    # 12..13: EtherType ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))    # 14..21: Eth/IPv4/6/4/Request
    frame.extend(APPLE2_ARP_MAC)                               # 22..27: Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                        # 28..31: Sender IP (10.0.2.15)
    frame.extend(b"\x00\x00\x00\x00")                          # 32..35: Target MAC prefix
    frame.extend(APPLE2_ARP_SENTINEL)                          # 36..59: 24-byte ASCII sentinel
    assert len(frame) == 60
    return bytes(frame)


_APPLE2_SLOT3_DRIVER_BODY = r"""
; Slot 3 DP8390/Uthernet hardware register addresses ($C0B0..$C0BF)
CR     = $C0B0
PSTART = $C0B1
PSTOP  = $C0B2
BNRY   = $C0B3
TPSR   = $C0B4
TBCR0  = $C0B5
TBCR1  = $C0B6
ISR    = $C0B7
RSAR0  = $C0B8
RSAR1  = $C0B9
RBCR0  = $C0BA
RBCR1  = $C0BB
RCR    = $C0BC
TCR    = $C0BD
DCR    = $C0BE
DATA   = $C0BF

pascal_init:
    LDA #$21            ; Page 0, Abort DMA, STOP
    STA CR
    LDA ISR             ; Hardware presence check (floating bus reads $FF)
    CMP #$FF
    BEQ card_absent
    LDA #$48            ; 8-bit DMA, normal operation, 8-byte FIFO
    STA DCR
    LDA #$46            ; RX ring start page $46
    STA PSTART
    LDA #$80            ; RX ring stop page $80
    STA PSTOP
    LDA #$46            ; Boundary pointer = $46
    STA BNRY
    LDA #$FF            ; Clear pending interrupt flags
    STA ISR
    LDA #$22            ; Page 0, Abort DMA, START
    STA CR
    LDA #$04            ; Accept broadcast packets
    STA RCR
    LDA #$00            ; Normal transmit mode
    STA TCR
    JSR tx_arp_frame    ; Transmit 60-byte ARP announcement frame
    RTS

pascal_write:
    LDA ISR             ; Presence check before TX
    CMP #$FF
    BEQ card_absent
    JMP tx_arp_frame

pascal_status:
    LDA ISR             ; Presence check: returns $00 if ready, $FF if absent
    CMP #$FF
    BEQ card_absent
pascal_read:
    LDA #$00
    CLC
    RTS

card_absent:
    LDA #$FF
    SEC
    RTS

tx_arp_frame:
    ; Program DP8390 Remote DMA Write: 60 bytes to SRAM $4000
    LDA #$00
    STA RSAR0
    LDA #$40
    STA RSAR1
    LDA #60
    STA RBCR0
    LDA #$00
    STA RBCR1
    LDA #$12            ; Page 0, Remote Write, START
    STA CR

    ; Bytes 0..5: broadcast destination MAC (FF:FF:FF:FF:FF:FF)
    LDA #$FF
    LDX #6
loop_bcast:
    STA DATA
    DEX
    BNE loop_bcast

    ; Bytes 6..21: Src MAC (6B) + EtherType $0806 (2B) + ARP header (8B)
    LDX #0
loop_hdr:
    LDA tbl_hdr,X
    STA DATA
    INX
    CPX #16
    BNE loop_hdr

    ; Bytes 22..27: Sender MAC (reuse first 6 bytes of tbl_hdr)
    LDX #0
loop_smac:
    LDA tbl_hdr,X
    STA DATA
    INX
    CPX #6
    BNE loop_smac

    ; Bytes 28..59: Sender IP (4B) + 4 zero bytes + 24B ASCII sentinel
    LDX #0
loop_tail:
    LDA tbl_tail,X
    STA DATA
    INX
    CPX #32
    BNE loop_tail

    ; Trigger DP8390 Transmit from page $40, 60 bytes
    LDA #$40
    STA TPSR
    LDA #60
    STA TBCR0
    LDA #$00
    STA TBCR1
    LDA #$26            ; Page 0, Abort DMA, TXP, START
    STA CR
    LDA #60             ; Return 60 bytes transmitted
    CLC
    RTS

tbl_hdr:
    .byte $52, $54, $00, $65, $02, $03
    .byte $08, $06
    .byte $00, $01, $08, $00, $06, $04, $00, $01

tbl_tail:
    .byte 10, 0, 2, 15
    .byte $00, $00, $00, $00
    .ascii "JANUS-APPLE2-6502-SLOT3!"
"""


def build_apple2_6502_ne2000_rom() -> bytes:
    """Build an authentic 256-byte 1977 Apple II Slot 3 ($C300) DP8390 driver ROM.

    Layout:
      - `$C300..$C304`: `LDX #$03; JMP pascal_init` (SlotEntry)
      - `$C305`: `$38` (`SEC`), `$C307`: `$18` (`CLC`), `$C30B`: `$01`, `$C30C`: `$20`
        (Apple II Pascal 1.1 / ProDOS firmware signature bytes)
      - `$C30D..$C310`: Pascal 1.1 entry offsets (`PascalInit`, `PascalRead`,
        `PascalWrite`, `PascalStatus`)
      - `$C311..`: Real MOS 6502 firmware driving Slot 3 `$C0B0..$C0BF` registers,
        detecting absent hardware (`ISR == $FF` -> `A=$FF`, carry set), initializing
        the DP8390, and transmitting a 60-byte Ethernet ARP frame carrying
        `JANUS-APPLE2-6502-SLOT3!` (`A=60`, carry clear).
      - Zero-padded to exact 256 bytes (`$C300..$C3FF`).
    """
    src = (
        """
        .org $C300
slot_entry:
        LDX #$03
        JMP pascal_init
        .byte $38, $B0, $18, $90, $00, $00, $01, $20
        .byte <(pascal_init - $C300)
        .byte <(pascal_read - $C300)
        .byte <(pascal_write - $C300)
        .byte <(pascal_status - $C300)
        """
        + _APPLE2_SLOT3_DRIVER_BODY
    )
    code, labels = assemble_6502(src, origin=APPLE2_SLOT3_ROM_BASE)
    if len(code) > 256:
        raise ValueError(f"Apple II Slot 3 ROM overflowed 256 bytes: {len(code)} bytes")
    rom = bytearray(code)
    rom.extend(b"\x00" * (256 - len(rom)))
    # Sanity checks against Apple II Pascal 1.1 signature
    assert len(rom) == 256
    assert rom[0x05] == 0x38 and rom[0x07] == 0x18 and rom[0x0B] == 0x01 and rom[0x0C] == 0x20
    assert rom[0x0D] == (labels["pascal_init"] - APPLE2_SLOT3_ROM_BASE)
    assert rom[0x0E] == (labels["pascal_read"] - APPLE2_SLOT3_ROM_BASE)
    assert rom[0x0F] == (labels["pascal_write"] - APPLE2_SLOT3_ROM_BASE)
    assert rom[0x10] == (labels["pascal_status"] - APPLE2_SLOT3_ROM_BASE)
    return bytes(rom)


def build_apple2_6502_dos33_bin(load_addr: int = 0x0800) -> bytes:
    """Build an authentic Apple II DOS 3.3 `B`-file at `$0800` driving Slot 3 `$C0B0..$C0BF`."""
    code, _labels = assemble_6502(_APPLE2_SLOT3_DRIVER_BODY, origin=load_addr)
    return package_apple2_dos33_bin(code, load_addr=load_addr)


# ============================================================================
# Independent Clean-Room Python MOS 6502 CPU Reference Interpreter
# ============================================================================

@dataclass
class Cpu6502Trace:
    a: int
    x: int
    y: int
    sp: int
    p: int
    pc: int
    insns_executed: int
    halted: bool
    ram: bytearray


def run_6502_cpu(
    ram: bytearray | bytes,
    entry_pc: int,
    *,
    load_addr: int = 0,
    a: int = 0,
    x: int = 0,
    y: int = 0,
    sp: int = 0xFD,
    p: int = 0x24,
    io_read: Optional[Callable[[int], Optional[int]]] = None,
    io_write: Optional[Callable[[int, int], Optional[bool]]] = None,
    on_brk: Optional[Callable[[int], None]] = None,
    max_steps: int = 100_000,
    push_sentinel: bool = True,
) -> Cpu6502Trace:
    """Independent clean-room NMOS 6502 CPU reference interpreter (64 KB address space).

    Completely independent of the C lifter. Executes raw MOS 6502 machine code from
    `entry_pc`, routing memory accesses through optional `io_read(addr)` and
    `io_write(addr, val)` hooks (e.g. for Apple II `$C000..$C0FF` I/O).

    Hook conventions:
      - `io_read(addr)`: return an `int` (0..255) to override memory read, or `None`
        to read from `ram[addr]`.
      - `io_write(addr, val)`: return `True` if handled as MMIO (skipping RAM write),
        or `False`/`None` to also store into `ram[addr]`.

    Stops cleanly (`halted=False`) when `RTS` returns to `M6502_RET_SENTINEL` (`$FFFF`),
    or halts (`halted=True`) on `BRK`, illegal opcode, or `max_steps`.
    """
    if len(ram) == 0x10000 and load_addr == 0:
        mem = bytearray(ram)
    else:
        mem = bytearray(0x10000)
        end = load_addr + len(ram)
        if load_addr < 0 or end > 0x10000:
            raise ValueError(f"RAM slice [{load_addr:#x}, {end:#x}) outside 64 KB address space")
        mem[load_addr:end] = ram

    a &= 0xFF
    x &= 0xFF
    y &= 0xFF
    sp &= 0xFF
    p &= 0xFF
    pc = entry_pc & 0xFFFF

    def r8(addr: int) -> int:
        addr &= 0xFFFF
        if io_read is not None:
            v = io_read(addr)
            if v is not None:
                return v & 0xFF
        return mem[addr]

    def w8(addr: int, val: int) -> None:
        addr &= 0xFFFF
        val &= 0xFF
        if io_write is not None:
            handled = io_write(addr, val)
            if handled:
                return
        mem[addr] = val

    def r16(addr: int) -> int:
        return r8(addr) | (r8((addr + 1) & 0xFFFF) << 8)

    def r16_zp(zp: int) -> int:
        zp &= 0xFF
        return r8(zp) | (r8((zp + 1) & 0xFF) << 8)

    def r16_ind_bug(addr: int) -> int:
        lo = r8(addr)
        hi_addr = (addr & 0xFF00) | ((addr + 1) & 0x00FF)
        hi = r8(hi_addr)
        return lo | (hi << 8)

    def push(val: int) -> None:
        nonlocal sp
        w8(0x0100 | sp, val & 0xFF)
        sp = (sp - 1) & 0xFF

    def pop() -> int:
        nonlocal sp
        sp = (sp + 1) & 0xFF
        return r8(0x0100 | sp)

    def set_nz(val: int) -> int:
        nonlocal p
        val &= 0xFF
        p = (p & ~(M6502_N | M6502_Z)) | (M6502_Z if val == 0 else 0) | (val & 0x80)
        return val

    def do_cmp(reg: int, val: int) -> None:
        nonlocal p
        diff = (reg - val) & 0xFF
        p = (
            (p & ~(M6502_N | M6502_Z | M6502_C))
            | (M6502_C if reg >= val else 0)
            | (M6502_Z if diff == 0 else 0)
            | (diff & 0x80)
        )

    def do_adc(val: int) -> None:
        nonlocal a, p
        cin = 1 if (p & M6502_C) else 0
        bin_sum = a + val + cin
        bin8 = bin_sum & 0xFF
        ovf = M6502_V if (~(a ^ val) & (a ^ bin8) & 0x80) else 0
        if p & M6502_D:
            lo = (a & 0x0F) + (val & 0x0F) + cin
            if lo > 9:
                lo += 6
            hi = (a >> 4) + (val >> 4) + (1 if lo > 0x0F else 0)
            zf = M6502_Z if bin8 == 0 else 0
            nf = (hi << 4) & 0x80
            if hi > 9:
                hi += 6
            cf = M6502_C if hi > 0x0F else 0
            a = ((hi & 0x0F) << 4) | (lo & 0x0F)
            p = (p & ~(M6502_N | M6502_V | M6502_Z | M6502_C)) | nf | ovf | zf | cf
        else:
            a = bin8
            p = (
                (p & ~(M6502_N | M6502_V | M6502_Z | M6502_C))
                | (M6502_C if bin_sum > 0xFF else 0)
                | ovf
                | (M6502_Z if bin8 == 0 else 0)
                | (bin8 & 0x80)
            )

    def do_sbc(val: int) -> None:
        nonlocal a, p
        borrow = 0 if (p & M6502_C) else 1
        bin_diff = (a - val - borrow) & 0xFFFF
        bin8 = bin_diff & 0xFF
        ovf = M6502_V if ((a ^ val) & (a ^ bin8) & 0x80) else 0
        cf = M6502_C if bin_diff < 0x100 else 0
        if p & M6502_D:
            lo = (a & 0x0F) - (val & 0x0F) - borrow
            hb = 0
            if lo < 0:
                lo = (lo - 6) & 0x0F
                hb = 1
            hi = (a >> 4) - (val >> 4) - hb
            if hi < 0:
                hi = (hi - 6) & 0x0F
            a = ((hi & 0x0F) << 4) | (lo & 0x0F)
            p = (
                (p & ~(M6502_N | M6502_V | M6502_Z | M6502_C))
                | cf
                | ovf
                | (M6502_Z if bin8 == 0 else 0)
                | (bin8 & 0x80)
            )
        else:
            a = bin8
            p = (
                (p & ~(M6502_N | M6502_V | M6502_Z | M6502_C))
                | cf
                | ovf
                | (M6502_Z if bin8 == 0 else 0)
                | (bin8 & 0x80)
            )

    if push_sentinel:
        push(0xFF)
        push(0xFE)

    insns_executed = 0
    halted = False

    while True:
        if pc == M6502_RET_SENTINEL:
            break
        if insns_executed >= max_steps:
            halted = True
            break

        op_pc = pc
        op = r8(pc)
        entry = OPCODES_6502.get(op)
        if entry is None:
            halted = True
            break

        mn, mode = entry
        size = MODE_SIZE[mode]
        if size == 1:
            operand = 0
        elif size == 2:
            operand = r8((pc + 1) & 0xFFFF)
        else:
            operand = r16((pc + 1) & 0xFFFF)
        pc = (pc + size) & 0xFFFF
        insns_executed += 1

        # Compute effective address for memory modes
        ea = 0
        if mode == "zp":
            ea = operand
        elif mode == "zpx":
            ea = (operand + x) & 0xFF
        elif mode == "zpy":
            ea = (operand + y) & 0xFF
        elif mode == "abs":
            ea = operand
        elif mode == "abx":
            ea = (operand + x) & 0xFFFF
        elif mode == "aby":
            ea = (operand + y) & 0xFFFF
        elif mode == "izx":
            ea = r16_zp((operand + x) & 0xFF)
        elif mode == "izy":
            ea = (r16_zp(operand) + y) & 0xFFFF

        def read_op() -> int:
            return operand if mode == "imm" else r8(ea)

        # Execute instruction
        if mn == "LDA":
            a = set_nz(read_op())
        elif mn == "LDX":
            x = set_nz(read_op())
        elif mn == "LDY":
            y = set_nz(read_op())
        elif mn == "STA":
            w8(ea, a)
        elif mn == "STX":
            w8(ea, x)
        elif mn == "STY":
            w8(ea, y)
        elif mn == "TAX":
            x = set_nz(a)
        elif mn == "TXA":
            a = set_nz(x)
        elif mn == "TAY":
            y = set_nz(a)
        elif mn == "TYA":
            a = set_nz(y)
        elif mn == "TSX":
            x = set_nz(sp)
        elif mn == "TXS":
            sp = x
        elif mn == "PHA":
            push(a)
        elif mn == "PHP":
            push(p | M6502_B | M6502_U)
        elif mn == "PLA":
            a = set_nz(pop())
        elif mn == "PLP":
            p = (pop() & ~M6502_B) | M6502_U
        elif mn == "AND":
            a = set_nz(a & read_op())
        elif mn == "EOR":
            a = set_nz(a ^ read_op())
        elif mn == "ORA":
            a = set_nz(a | read_op())
        elif mn == "BIT":
            v = read_op()
            p = (
                (p & ~(M6502_N | M6502_V | M6502_Z))
                | (v & (M6502_N | M6502_V))
                | (M6502_Z if (a & v) == 0 else 0)
            )
        elif mn == "ADC":
            do_adc(read_op())
        elif mn == "SBC":
            do_sbc(read_op())
        elif mn == "CMP":
            do_cmp(a, read_op())
        elif mn == "CPX":
            do_cmp(x, read_op())
        elif mn == "CPY":
            do_cmp(y, read_op())
        elif mn == "INC":
            w8(ea, set_nz((r8(ea) + 1) & 0xFF))
        elif mn == "DEC":
            w8(ea, set_nz((r8(ea) - 1) & 0xFF))
        elif mn == "INX":
            x = set_nz((x + 1) & 0xFF)
        elif mn == "INY":
            y = set_nz((y + 1) & 0xFF)
        elif mn == "DEX":
            x = set_nz((x - 1) & 0xFF)
        elif mn == "DEY":
            y = set_nz((y - 1) & 0xFF)
        elif mn == "ASL":
            v = a if mode == "acc" else r8(ea)
            p = (p & ~M6502_C) | (M6502_C if (v & 0x80) else 0)
            r = set_nz((v << 1) & 0xFF)
            if mode == "acc":
                a = r
            else:
                w8(ea, r)
        elif mn == "LSR":
            v = a if mode == "acc" else r8(ea)
            p = (p & ~M6502_C) | (M6502_C if (v & 0x01) else 0)
            r = set_nz(v >> 1)
            if mode == "acc":
                a = r
            else:
                w8(ea, r)
        elif mn == "ROL":
            v = a if mode == "acc" else r8(ea)
            old_c = 1 if (p & M6502_C) else 0
            p = (p & ~M6502_C) | (M6502_C if (v & 0x80) else 0)
            r = set_nz(((v << 1) | old_c) & 0xFF)
            if mode == "acc":
                a = r
            else:
                w8(ea, r)
        elif mn == "ROR":
            v = a if mode == "acc" else r8(ea)
            old_c = 0x80 if (p & M6502_C) else 0
            p = (p & ~M6502_C) | (M6502_C if (v & 0x01) else 0)
            r = set_nz((v >> 1) | old_c)
            if mode == "acc":
                a = r
            else:
                w8(ea, r)
        elif mn == "CLC":
            p &= ~M6502_C
        elif mn == "SEC":
            p |= M6502_C
        elif mn == "CLI":
            p &= ~M6502_I
        elif mn == "SEI":
            p |= M6502_I
        elif mn == "CLV":
            p &= ~M6502_V
        elif mn == "CLD":
            p &= ~M6502_D
        elif mn == "SED":
            p |= M6502_D
        elif mn == "NOP":
            pass
        elif mn == "BPL":
            if not (p & M6502_N):
                pc = (pc + _sext8(operand)) & 0xFFFF
        elif mn == "BMI":
            if p & M6502_N:
                pc = (pc + _sext8(operand)) & 0xFFFF
        elif mn == "BVC":
            if not (p & M6502_V):
                pc = (pc + _sext8(operand)) & 0xFFFF
        elif mn == "BVS":
            if p & M6502_V:
                pc = (pc + _sext8(operand)) & 0xFFFF
        elif mn == "BCC":
            if not (p & M6502_C):
                pc = (pc + _sext8(operand)) & 0xFFFF
        elif mn == "BCS":
            if p & M6502_C:
                pc = (pc + _sext8(operand)) & 0xFFFF
        elif mn == "BNE":
            if not (p & M6502_Z):
                pc = (pc + _sext8(operand)) & 0xFFFF
        elif mn == "BEQ":
            if p & M6502_Z:
                pc = (pc + _sext8(operand)) & 0xFFFF
        elif mn == "JMP":
            pc = operand if mode == "abs" else r16_ind_bug(operand)
        elif mn == "JSR":
            ret_m1 = (pc - 1) & 0xFFFF
            push((ret_m1 >> 8) & 0xFF)
            push(ret_m1 & 0xFF)
            pc = operand
        elif mn == "RTS":
            lo = pop()
            hi = pop()
            pc = ((lo | (hi << 8)) + 1) & 0xFFFF
        elif mn == "RTI":
            p = (pop() & ~M6502_B) | M6502_U
            lo = pop()
            hi = pop()
            pc = lo | (hi << 8)
        elif mn == "BRK":
            pc = op_pc
            if on_brk is not None:
                on_brk(op_pc)
            halted = True
            break
        else:
            raise AssertionError(f"Unhandled official 6502 mnemonic: {mn}")

    return Cpu6502Trace(
        a=a,
        x=x,
        y=y,
        sp=sp,
        p=p,
        pc=pc,
        insns_executed=insns_executed,
        halted=halted,
        ram=mem,
    )
