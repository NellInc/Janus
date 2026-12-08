"""Clean-room Embedded MCU, Medical DSP, and Defense Avionics ISA Lifters for JANUS-AOT:
  - CPU ISA #25: Intel 8051 / MCS-51 (`arch="mcs51"`, format `MCS51_ROM`)
  - CPU ISA #26: Texas Instruments TMS320 Fixed-Point DSP (`arch="tms320"`, format `TI_COFF_TMS320`)
  - CPU ISA #27: MIL-STD-1750A Avionics Processor (`arch="mil1750a"`, format `MIL1750A_BIN`)

Each ISA includes:
  1. Stack-allocated SMP-safe portable C runtime (`MCS51_RUNTIME_C`, `TMS320_RUNTIME_C`,
     `MIL1750A_RUNTIME_C`) guarded by `#ifndef JANUS_*_RUNTIME_DEFINED` and emitted
     right after `RUNTIME_HEADER` so `runtime_h.py` remains untouched.
  2. Authentic instruction decoder, recursive-descent basic-block discovery, and strict
     fail-closed basic-block-to-C lifter (`UnsupportedInstructionError` on unknown opcodes).
  3. Clean-room two-pass assembler (`Mcs51Asm`, `Tms320Asm`, `Mil1750aAsm`), independent
     pure-Python reference CPU (`Mcs51RefCPU`, `Tms320RefCPU`, `Mil1750aRefCPU`), and
     8-case differential/semantic certifier with assertion-guarded mutation control.
  4. Authentic binary format parser, live hardware-model sample driver (DP8390/NE2000,
     Medical Ultrasound Doppler Envelope MAC Filter, and MIL-STD-1553B Avionics Bus),
     and direct native AArch64 -> target ISA machine-code recompiler.

Clean-room Apache-2.0 implementation with zero external cross-toolchains.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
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
# Shared Helpers (Compiler, ARM64 Discovery, DP8390 Reference Device Model)
# ============================================================================

def _find_arm64_clang() -> str:
    for cand in ("/usr/bin/clang", "/opt/homebrew/opt/llvm/bin/clang"):
        if Path(cand).is_file():
            return cand
    found = shutil.which("clang")
    if found:
        return found
    raise RuntimeError("No clang compiler found for Apple Silicon ARM64 harness compilation")


def _compile_arm64_c(c_source: str, out_bin: Path, *, opt: str = "-O2") -> None:
    clang = _find_arm64_clang()
    c_path = out_bin.with_suffix(".c")
    c_path.write_text(c_source, encoding="utf-8")
    cmd = [
        clang,
        "-arch",
        "arm64",
        opt,
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wno-unused-function",
        "-Wno-unused-const-variable",
        str(c_path),
        "-o",
        str(out_bin),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"ARM64 clang compilation failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\nSTDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )


def _run_native_bin(bin_path: Path, args: Optional[List[str]] = None) -> str:
    cmd = [str(bin_path)] + (args or [])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Native ARM64 binary failed (rc={proc.returncode}):\n"
            f"CMD: {' '.join(cmd)}\nSTDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"
        )
    return proc.stdout


def _sanitize_ident(name: str, fallback_prefix: str = "janus") -> str:
    out = re.sub(r"[^A-Za-z0-9_]", "_", name.lower()).strip("_")
    if not out or out[0].isdigit():
        out = f"{fallback_prefix}_{out}"
    return out


def _build_arp_frame(mac: bytes, sentinel: bytes) -> bytes:
    assert len(mac) == 6
    assert len(sentinel) <= 24
    padded = sentinel + b"\x00" * (24 - len(sentinel))
    frame = bytearray()
    frame.extend(b"\xFF\xFF\xFF\xFF\xFF\xFF")                  # 0..5:   Dst MAC (broadcast)
    frame.extend(mac)                                          # 6..11:  Src MAC
    frame.extend(struct.pack(">H", 0x0806))                    # 12..13: EtherType ARP
    frame.extend(struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1))    # 14..21: Eth/IPv4/6/4/Request
    frame.extend(mac)                                          # 22..27: Sender MAC
    frame.extend(bytes([10, 0, 2, 15]))                        # 28..31: Sender IP
    frame.extend(b"\x00\x00\x00\x00")                          # 32..35: Target MAC prefix
    frame.extend(padded)                                       # 36..59: 24-byte sentinel
    assert len(frame) == 60
    return bytes(frame)


class Dp8390DeviceModel:
    """Clean-room DP8390/NE2000 16-register MMIO/port device model."""

    def __init__(self, *, card_present: bool = True) -> None:
        self.card_present = card_present
        self.regs = bytearray(16)
        self.sram = bytearray(0x10000)
        self.dma_addr = 0
        self.dma_rem = 0
        self.dma_bytes_written = 0
        self.tx_kicked = False
        self.tx_frames: List[bytes] = []

    def read_reg(self, offset: int) -> int:
        if not self.card_present:
            return 0xFF
        off = offset & 0x0F
        if off == 0x07:
            return self.regs[0x07] & 0x7F
        return self.regs[off]

    def write_reg(self, offset: int, val: int) -> None:
        if not self.card_present:
            return
        off = offset & 0x0F
        b = val & 0xFF
        self.regs[off] = b
        if off == 0x00:
            if (b & 0x38) == 0x10:
                self.dma_addr = self.regs[0x08] | (self.regs[0x09] << 8)
                self.dma_rem = self.regs[0x0A] | (self.regs[0x0B] << 8)
            if (b & 0x06) == 0x06:
                self.tx_kicked = True
                tx_addr = (self.regs[0x04] << 8) & 0xFFFF
                tx_len = self.regs[0x05] | (self.regs[0x06] << 8)
                if 0 < tx_len <= 1536 and tx_addr + tx_len <= len(self.sram):
                    self.tx_frames.append(bytes(self.sram[tx_addr : tx_addr + tx_len]))
        elif off == 0x0F:
            if self.dma_rem > 0:
                self.sram[self.dma_addr & 0xFFFF] = b
                self.dma_addr = (self.dma_addr + 1) & 0xFFFF
                self.dma_rem -= 1
                self.dma_bytes_written += 1

    def init_regs_match(self) -> bool:
        return (
            self.regs[0x01] == 0x46
            and self.regs[0x02] == 0x80
            and self.regs[0x03] == 0x46
            and self.regs[0x0C] == 0x04
            and self.regs[0x0D] == 0x00
            and self.regs[0x0E] == 0x48
        )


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


class _UnsupportedRecompileOp(ValueError):
    """Raised when an AArch64 instruction is outside direct native recompilation scope."""


def _a64_reg_info(reg_id: int) -> Tuple[Optional[int], int]:
    """Return (virtual_reg_index_0_to_31, bit_width) or (None, width) for XZR/WZR."""
    if reg_id in (A64.ARM64_REG_XZR, A64.ARM64_REG_WZR):
        return None, (64 if reg_id == A64.ARM64_REG_XZR else 32)
    if reg_id == A64.ARM64_REG_SP:
        return 31, 64
    if reg_id == A64.ARM64_REG_WSP:
        return 31, 32
    if reg_id == A64.ARM64_REG_FP:
        return 29, 64
    if reg_id == A64.ARM64_REG_LR:
        return 30, 64
    for i in range(31):
        if reg_id == getattr(A64, f"ARM64_REG_X{i}", -1):
            return i, 64
        if reg_id == getattr(A64, f"ARM64_REG_W{i}", -1):
            return i, 32
    raise _UnsupportedRecompileOp(f"Unsupported ARM64 register id {reg_id}")


def _discover_arm64_insns(drv: LoadedDriver) -> Tuple[Dict[int, capstone.CsInsn], Set[int]]:
    """Discover all reachable AArch64 instructions from `drv.entry_va`."""
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    exec_ranges = [
        (s.vaddr, s.vaddr + s.vsize)
        for s in drv.sections
        if s.executable and s.vsize > 0
    ]

    def in_exec(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in exec_ranges)

    insns: Dict[int, capstone.CsInsn] = {}
    call_returns: Set[int] = set()
    work: List[int] = [drv.entry_va]
    visited: Set[int] = set()

    def add_seed(va: int) -> None:
        if in_exec(va) and va not in visited:
            work.append(va)

    while work:
        va = work.pop()
        if va in visited or not in_exec(va):
            continue
        while in_exec(va) and va not in visited:
            visited.add(va)
            off = va - drv.image_base
            if off < 0 or off + 4 > len(drv.image):
                break
            decoded = list(md.disasm(bytes(drv.image[off : off + 4]), va, count=1))
            if not decoded:
                break
            ins = decoded[0]
            insns[va] = ins
            mn = ins.mnemonic.lower()
            if mn == "b":
                add_seed(int(ins.operands[0].imm))
                break
            if mn == "bl":
                add_seed(int(ins.operands[0].imm))
                call_returns.add(va + 4)
                add_seed(va + 4)
                break
            if mn == "ret":
                break
            if mn in _A64_BRANCH_CC:
                add_seed(int(ins.operands[0].imm))
                add_seed(va + 4)
                break
            if mn in ("cbz", "cbnz"):
                add_seed(int(ins.operands[1].imm))
                add_seed(va + 4)
                break
            if mn in ("tbz", "tbnz"):
                add_seed(int(ins.operands[2].imm))
                add_seed(va + 4)
                break
            va += 4
    return insns, call_returns


def _collect_arm64_rodata(drv: LoadedDriver) -> List[Tuple[int, int, bytes]]:
    """Collect non-executable sections as (va_start, va_end, raw_bytes)."""
    out: List[Tuple[int, int, bytes]] = []
    for sec in drv.sections:
        if sec.executable or sec.vsize <= 0:
            continue
        off = sec.vaddr - drv.image_base
        if 0 <= off and off + sec.vsize <= len(drv.image):
            raw = bytes(drv.image[off : off + sec.vsize])
        else:
            raw = b"\x00" * sec.vsize
        out.append((sec.vaddr, sec.vaddr + len(raw), raw))
    return out


def _extract_source_driver_and_c(
    src: Union[LoadedDriver, LiftResult],
) -> Tuple[Optional[LoadedDriver], str, str, str]:
    if isinstance(src, LoadedDriver):
        drv = src
        if drv.arch == "arm64":
            c_src = lift_arm64_driver(drv, strict=False).c_source
        else:
            c_src = f"/* Portable JANUS-AOT C envelope for {drv.name} ({drv.arch}) */\n"
        return drv, drv.arch, drv.name, c_src
    raw_drv = getattr(src, "raw_driver", None)
    if isinstance(raw_drv, LoadedDriver):
        return raw_drv, raw_drv.arch, raw_drv.name, src.c_source
    return None, src.arch, src.driver_name, src.c_source


# ============================================================================
# ============================================================================
# CPU ISA #25: INTEL 8051 / MCS-51 (arch="mcs51", format="MCS51_ROM")
# ============================================================================
# ============================================================================

MCS51_CY = 0x80
MCS51_AC = 0x40
MCS51_OV = 0x04
MCS51_P = 0x01

MCS51_RET_SENTINEL = 0xFFFF
MCS51_CODE_BUS_BASE = 0x00010000
MCS51_XDATA_NE2K_BASE = 0xE000
MCS51_ROM_MAGIC = b"JANUS-8051"
MCS51_ROM_HEADER_SIZE = 0x20

MCS51_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x80, 0x51, 0x01])
MCS51_ARP_SENTINEL = b"JANUS-MCS51-8051-1980!!"

MCS51_RUNTIME_C = r'''#ifndef JANUS_MCS51_RUNTIME_DEFINED
#define JANUS_MCS51_RUNTIME_DEFINED

#define MCS51_CY 0x80u
#define MCS51_AC 0x40u
#define MCS51_OV 0x04u
#define MCS51_P  0x01u

#define MCS51_RET_SENTINEL  0xFFFFu
#define MCS51_CODE_BUS_BASE 0x00010000u

typedef struct janus_mcs51_cpu janus_mcs51_cpu_t;
typedef void (*janus_mcs51_import_fn)(janus_mcs51_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_mcs51_cpu {
    uint8_t a;
    uint8_t b;
    uint8_t psw;
    uint8_t sp;
    uint8_t r[8];
    uint8_t iram[256];
    uint16_t dptr;
    uint16_t pc;
    janus_bus_t *bus;
    janus_mcs51_import_fn on_import;
    uint64_t block_count;
    uint64_t insn_count;
    uint32_t fault;
    uint32_t halt_flag;
};

JANUS_INLINE void mcs51_update_p(janus_mcs51_cpu_t *c) {
    uint8_t v = c->a;
    v ^= (uint8_t)(v >> 4);
    v ^= (uint8_t)(v >> 2);
    v ^= (uint8_t)(v >> 1);
    if (v & 1u) c->psw |= MCS51_P;
    else c->psw &= (uint8_t)(~MCS51_P);
}

JANUS_INLINE void mcs51_set_a(janus_mcs51_cpu_t *c, uint8_t val) {
    c->a = val;
    mcs51_update_p(c);
}

JANUS_INLINE void mcs51_add(janus_mcs51_cpu_t *c, uint8_t val, uint8_t cin) {
    uint16_t a = c->a;
    uint16_t b = val;
    uint16_t sum = (uint16_t)(a + b + cin);
    uint8_t res = (uint8_t)(sum & 0xFFu);
    uint8_t psw = (uint8_t)(c->psw & (uint8_t)(~(MCS51_CY | MCS51_AC | MCS51_OV)));
    if (sum > 0xFFu) psw |= MCS51_CY;
    if (((a & 0x0Fu) + (b & 0x0Fu) + cin) > 0x0Fu) psw |= MCS51_AC;
    if (((~(a ^ b)) & (a ^ res) & 0x80u) != 0u) psw |= MCS51_OV;
    c->psw = psw;
    mcs51_set_a(c, res);
}

JANUS_INLINE void mcs51_subb(janus_mcs51_cpu_t *c, uint8_t val) {
    uint16_t a = c->a;
    uint16_t b = val;
    uint16_t cy = (c->psw & MCS51_CY) ? 1u : 0u;
    uint16_t diff = (uint16_t)(a - b - cy);
    uint8_t res = (uint8_t)(diff & 0xFFu);
    uint8_t psw = (uint8_t)(c->psw & (uint8_t)(~(MCS51_CY | MCS51_AC | MCS51_OV)));
    if (a < (b + cy)) psw |= MCS51_CY;
    if ((a & 0x0Fu) < ((b & 0x0Fu) + cy)) psw |= MCS51_AC;
    if (((a ^ b) & (a ^ res) & 0x80u) != 0u) psw |= MCS51_OV;
    c->psw = psw;
    mcs51_set_a(c, res);
}

JANUS_INLINE uint8_t mcs51_read_dir(janus_mcs51_cpu_t *c, uint8_t addr) {
    if (addr < 8u) return c->r[addr];
    if (addr == 0x81u) return c->sp;
    if (addr == 0x82u) return (uint8_t)(c->dptr & 0xFFu);
    if (addr == 0x83u) return (uint8_t)((c->dptr >> 8) & 0xFFu);
    if (addr == 0xD0u) return c->psw;
    if (addr == 0xE0u) return c->a;
    if (addr == 0xF0u) return c->b;
    return c->iram[addr];
}

JANUS_INLINE void mcs51_write_dir(janus_mcs51_cpu_t *c, uint8_t addr, uint8_t val) {
    if (addr < 8u) { c->r[addr] = val; return; }
    if (addr == 0x81u) { c->sp = val; return; }
    if (addr == 0x82u) { c->dptr = (uint16_t)((c->dptr & 0xFF00u) | val); return; }
    if (addr == 0x83u) { c->dptr = (uint16_t)((c->dptr & 0x00FFu) | ((uint16_t)val << 8)); return; }
    if (addr == 0xD0u) { c->psw = val; return; }
    if (addr == 0xE0u) { mcs51_set_a(c, val); return; }
    if (addr == 0xF0u) { c->b = val; return; }
    c->iram[addr] = val;
}

JANUS_INLINE uint8_t mcs51_xdata_r8(janus_mcs51_cpu_t *c, uint16_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint8_t v = janus_mem_r8(c->bus, (uint32_t)addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE void mcs51_xdata_w8(janus_mcs51_cpu_t *c, uint16_t addr, uint8_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_mem_w8(c->bus, (uint32_t)addr, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE uint8_t mcs51_code_r8(janus_mcs51_cpu_t *c, uint16_t addr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint8_t v = janus_mem_r8(c->bus, MCS51_CODE_BUS_BASE + (uint32_t)addr);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE void mcs51_push16(janus_mcs51_cpu_t *c, uint16_t v) {
    c->sp = (uint8_t)(c->sp + 1u);
    c->iram[c->sp] = (uint8_t)(v & 0xFFu);
    c->sp = (uint8_t)(c->sp + 1u);
    c->iram[c->sp] = (uint8_t)((v >> 8) & 0xFFu);
}

JANUS_INLINE uint16_t mcs51_pop16(janus_mcs51_cpu_t *c) {
    uint8_t hi = c->iram[c->sp];
    c->sp = (uint8_t)(c->sp - 1u);
    uint8_t lo = c->iram[c->sp];
    c->sp = (uint8_t)(c->sp - 1u);
    return (uint16_t)(((uint16_t)hi << 8) | lo);
}

#endif /* JANUS_MCS51_RUNTIME_DEFINED */
'''


@dataclass
class DecodedMcs51Insn:
    address: int
    size: int
    raw: bytes
    mnemonic: str
    op_str: str
    opcode: int
    reg: Optional[int] = None
    imm: Optional[int] = None
    direct: Optional[int] = None
    target: Optional[int] = None


def _sext8(b: int) -> int:
    return b - 256 if (b & 0x80) else b


def decode_mcs51_insn(code: Union[bytes, bytearray], pc: int, base: int = 0) -> DecodedMcs51Insn:
    """Decode one authentic Intel 8051 / MCS-51 instruction at `pc`. Fail-closed on unknown opcodes."""
    off = pc - base
    if off < 0 or off >= len(code):
        raise UnsupportedInstructionError(f"MCS-51 PC 0x{pc:04X} out of ROM bounds")

    def need(n: int) -> bytes:
        if off + n > len(code):
            raise UnsupportedInstructionError(f"MCS-51 truncated instruction at 0x{pc:04X} (need {n} B)")
        return bytes(code[off : off + n])

    op = code[off]
    if op == 0x00:
        return DecodedMcs51Insn(pc, 1, need(1), "NOP", "", op)
    if op == 0x02:
        raw = need(3)
        tgt = (raw[1] << 8) | raw[2]
        return DecodedMcs51Insn(pc, 3, raw, "LJMP", f"0x{tgt:04X}", op, target=tgt)
    if op == 0x03:
        return DecodedMcs51Insn(pc, 1, need(1), "RR", "A", op)
    if op == 0x04:
        return DecodedMcs51Insn(pc, 1, need(1), "INC", "A", op)
    if 0x08 <= op <= 0x0F:
        rn = op - 0x08
        return DecodedMcs51Insn(pc, 1, need(1), "INC", f"R{rn}", op, reg=rn)
    if op == 0x12:
        raw = need(3)
        tgt = (raw[1] << 8) | raw[2]
        return DecodedMcs51Insn(pc, 3, raw, "LCALL", f"0x{tgt:04X}", op, target=tgt)
    if op == 0x13:
        return DecodedMcs51Insn(pc, 1, need(1), "RRC", "A", op)
    if op == 0x14:
        return DecodedMcs51Insn(pc, 1, need(1), "DEC", "A", op)
    if 0x18 <= op <= 0x1F:
        rn = op - 0x18
        return DecodedMcs51Insn(pc, 1, need(1), "DEC", f"R{rn}", op, reg=rn)
    if op == 0x22:
        return DecodedMcs51Insn(pc, 1, need(1), "RET", "", op)
    if op == 0x23:
        return DecodedMcs51Insn(pc, 1, need(1), "RL", "A", op)
    if op == 0x24:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "ADD", f"A, #0x{raw[1]:02X}", op, imm=raw[1])
    if op == 0x25:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "ADD", f"A, 0x{raw[1]:02X}", op, direct=raw[1])
    if 0x28 <= op <= 0x2F:
        rn = op - 0x28
        return DecodedMcs51Insn(pc, 1, need(1), "ADD", f"A, R{rn}", op, reg=rn)
    if op == 0x33:
        return DecodedMcs51Insn(pc, 1, need(1), "RLC", "A", op)
    if op == 0x34:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "ADDC", f"A, #0x{raw[1]:02X}", op, imm=raw[1])
    if op == 0x35:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "ADDC", f"A, 0x{raw[1]:02X}", op, direct=raw[1])
    if 0x38 <= op <= 0x3F:
        rn = op - 0x38
        return DecodedMcs51Insn(pc, 1, need(1), "ADDC", f"A, R{rn}", op, reg=rn)
    if op == 0x40:
        raw = need(2)
        tgt = (pc + 2 + _sext8(raw[1])) & 0xFFFF
        return DecodedMcs51Insn(pc, 2, raw, "JC", f"0x{tgt:04X}", op, target=tgt)
    if op == 0x44:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "ORL", f"A, #0x{raw[1]:02X}", op, imm=raw[1])
    if op == 0x45:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "ORL", f"A, 0x{raw[1]:02X}", op, direct=raw[1])
    if 0x48 <= op <= 0x4F:
        rn = op - 0x48
        return DecodedMcs51Insn(pc, 1, need(1), "ORL", f"A, R{rn}", op, reg=rn)
    if op == 0x50:
        raw = need(2)
        tgt = (pc + 2 + _sext8(raw[1])) & 0xFFFF
        return DecodedMcs51Insn(pc, 2, raw, "JNC", f"0x{tgt:04X}", op, target=tgt)
    if op == 0x54:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "ANL", f"A, #0x{raw[1]:02X}", op, imm=raw[1])
    if op == 0x55:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "ANL", f"A, 0x{raw[1]:02X}", op, direct=raw[1])
    if 0x58 <= op <= 0x5F:
        rn = op - 0x58
        return DecodedMcs51Insn(pc, 1, need(1), "ANL", f"A, R{rn}", op, reg=rn)
    if op == 0x60:
        raw = need(2)
        tgt = (pc + 2 + _sext8(raw[1])) & 0xFFFF
        return DecodedMcs51Insn(pc, 2, raw, "JZ", f"0x{tgt:04X}", op, target=tgt)
    if op == 0x64:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "XRL", f"A, #0x{raw[1]:02X}", op, imm=raw[1])
    if op == 0x65:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "XRL", f"A, 0x{raw[1]:02X}", op, direct=raw[1])
    if 0x68 <= op <= 0x6F:
        rn = op - 0x68
        return DecodedMcs51Insn(pc, 1, need(1), "XRL", f"A, R{rn}", op, reg=rn)
    if op == 0x70:
        raw = need(2)
        tgt = (pc + 2 + _sext8(raw[1])) & 0xFFFF
        return DecodedMcs51Insn(pc, 2, raw, "JNZ", f"0x{tgt:04X}", op, target=tgt)
    if op == 0x74:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "MOV", f"A, #0x{raw[1]:02X}", op, imm=raw[1])
    if op == 0x75:
        raw = need(3)
        return DecodedMcs51Insn(pc, 3, raw, "MOV", f"0x{raw[1]:02X}, #0x{raw[2]:02X}", op, direct=raw[1], imm=raw[2])
    if 0x78 <= op <= 0x7F:
        rn = op - 0x78
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "MOV", f"R{rn}, #0x{raw[1]:02X}", op, reg=rn, imm=raw[1])
    if op == 0x80:
        raw = need(2)
        tgt = (pc + 2 + _sext8(raw[1])) & 0xFFFF
        return DecodedMcs51Insn(pc, 2, raw, "SJMP", f"0x{tgt:04X}", op, target=tgt)
    if op == 0x90:
        raw = need(3)
        imm16 = (raw[1] << 8) | raw[2]
        return DecodedMcs51Insn(pc, 3, raw, "MOV", f"DPTR, #0x{imm16:04X}", op, imm=imm16)
    if op == 0x93:
        return DecodedMcs51Insn(pc, 1, need(1), "MOVC", "A, @A+DPTR", op)
    if op == 0x94:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "SUBB", f"A, #0x{raw[1]:02X}", op, imm=raw[1])
    if op == 0x95:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "SUBB", f"A, 0x{raw[1]:02X}", op, direct=raw[1])
    if 0x98 <= op <= 0x9F:
        rn = op - 0x98
        return DecodedMcs51Insn(pc, 1, need(1), "SUBB", f"A, R{rn}", op, reg=rn)
    if op == 0xA3:
        return DecodedMcs51Insn(pc, 1, need(1), "INC", "DPTR", op)
    if op == 0xB4:
        raw = need(3)
        tgt = (pc + 3 + _sext8(raw[2])) & 0xFFFF
        return DecodedMcs51Insn(pc, 3, raw, "CJNE", f"A, #0x{raw[1]:02X}, 0x{tgt:04X}", op, imm=raw[1], target=tgt)
    if op == 0xC3:
        return DecodedMcs51Insn(pc, 1, need(1), "CLR", "C", op)
    if op == 0xD3:
        return DecodedMcs51Insn(pc, 1, need(1), "SETB", "C", op)
    if 0xD8 <= op <= 0xDF:
        rn = op - 0xD8
        raw = need(2)
        tgt = (pc + 2 + _sext8(raw[1])) & 0xFFFF
        return DecodedMcs51Insn(pc, 2, raw, "DJNZ", f"R{rn}, 0x{tgt:04X}", op, reg=rn, target=tgt)
    if op == 0xE0:
        return DecodedMcs51Insn(pc, 1, need(1), "MOVX", "A, @DPTR", op)
    if op == 0xE4:
        return DecodedMcs51Insn(pc, 1, need(1), "CLR", "A", op)
    if op == 0xE5:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "MOV", f"A, 0x{raw[1]:02X}", op, direct=raw[1])
    if 0xE8 <= op <= 0xEF:
        rn = op - 0xE8
        return DecodedMcs51Insn(pc, 1, need(1), "MOV", f"A, R{rn}", op, reg=rn)
    if op == 0xF0:
        return DecodedMcs51Insn(pc, 1, need(1), "MOVX", "@DPTR, A", op)
    if op == 0xF4:
        return DecodedMcs51Insn(pc, 1, need(1), "CPL", "A", op)
    if op == 0xF5:
        raw = need(2)
        return DecodedMcs51Insn(pc, 2, raw, "MOV", f"0x{raw[1]:02X}, A", op, direct=raw[1])
    if 0xF8 <= op <= 0xFF:
        rn = op - 0xF8
        return DecodedMcs51Insn(pc, 1, need(1), "MOV", f"R{rn}, A", op, reg=rn)

    raise UnsupportedInstructionError(
        f"Unsupported Intel 8051 opcode 0x{op:02X} at 0x{pc:04X}"
    )


def discover_mcs51_blocks(
    drv: LoadedDriver,
    extra_seeds: Optional[Sequence[int]] = None,
    *,
    strict: bool = True,
) -> Tuple[Dict[int, List[DecodedMcs51Insn]], List[str]]:
    """Recursive-descent basic-block discovery for Intel 8051 / MCS-51."""
    base = drv.image_base
    end = base + len(drv.image)
    seeds: Set[int] = {drv.entry_va}
    if extra_seeds:
        seeds.update(extra_seeds)

    insns_by_pc: Dict[int, DecodedMcs51Insn] = {}
    block_starts: Set[int] = set(seeds)
    work: List[int] = list(seeds)
    unsupported: List[str] = []

    while work:
        pc = work.pop()
        while base <= pc < end and pc not in insns_by_pc:
            try:
                ins = decode_mcs51_insn(drv.image, pc, base=base)
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                break
            insns_by_pc[pc] = ins
            nxt = (pc + ins.size) & 0xFFFF
            mn = ins.mnemonic
            if mn in ("LJMP", "SJMP"):
                assert ins.target is not None
                block_starts.add(ins.target)
                work.append(ins.target)
                break
            if mn == "LCALL":
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            if mn == "RET":
                break
            if mn in ("JZ", "JNZ", "JC", "JNC", "CJNE", "DJNZ"):
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            pc = nxt

    blocks: Dict[int, List[DecodedMcs51Insn]] = {}
    for start in sorted(block_starts):
        if start not in insns_by_pc:
            continue
        cur = start
        blk: List[DecodedMcs51Insn] = []
        while cur in insns_by_pc:
            if cur != start and cur in block_starts:
                break
            ins = insns_by_pc[cur]
            blk.append(ins)
            if ins.mnemonic in ("LJMP", "SJMP", "LCALL", "RET", "JZ", "JNZ", "JC", "JNC", "CJNE", "DJNZ"):
                break
            cur = (cur + ins.size) & 0xFFFF
        if blk:
            blocks[start] = blk
    return blocks, unsupported


def lift_mcs51_driver(
    drv: LoadedDriver,
    *,
    prefix: str = "mcs51_drv",
    extra_seeds: Optional[Sequence[int]] = None,
    strict: bool = True,
) -> LiftResult:
    """Lift an Intel 8051 / MCS-51 `LoadedDriver` into portable, inspectable C."""
    pfx = _sanitize_ident(prefix, "mcs51")
    upfx = pfx.upper()
    blocks, unsupported = discover_mcs51_blocks(drv, extra_seeds=extra_seeds, strict=strict)
    if not blocks:
        raise UnsupportedInstructionError(f"No reachable MCS-51 basic blocks discovered in {drv.name!r}")

    def bb_name(va: int) -> str:
        return f"{pfx}_bb_{va:04x}"

    def jump_expr(va: int) -> str:
        if va in blocks:
            return f"JANUS_MUSTTAIL return {bb_name(va)}(c);"
        return f"{{ c->pc = 0x{va:04X}u; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}"

    lines: List[str] = [
        RUNTIME_HEADER,
        MCS51_RUNTIME_C,
        f"/* Lifted Intel 8051 / MCS-51 Driver: {drv.name} (sha256={drv.sha256[:16]}) */",
        f"#define {upfx}_IMAGE_BASE 0x{drv.image_base:04X}u",
        f"#define {upfx}_IMAGE_SIZE {len(drv.image)}u",
        f"#define {upfx}_ENTRY_VA   0x{drv.entry_va:04X}u",
        f"static const uint8_t {pfx}_image_bytes[{len(drv.image)}] = {{",
    ]
    for i in range(0, len(drv.image), 16):
        chunk = drv.image[i : i + 16]
        lines.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    lines.append("};")
    lines.append("")
    lines.append(f"static void {pfx}_dispatch(janus_mcs51_cpu_t *c);")
    for va in sorted(blocks.keys()):
        lines.append(f"static void {bb_name(va)}(janus_mcs51_cpu_t *c);")
    lines.append("")

    total_insns = 0
    for va in sorted(blocks.keys()):
        blk = blocks[va]
        total_insns += len(blk)
        lines.append(f"static void {bb_name(va)}(janus_mcs51_cpu_t *c) {{")
        lines.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            raw_hex = ins.raw.hex()
            lines.append(f"    /* 0x{ins.address:04X}: {raw_hex:<6s} {ins.mnemonic} {ins.op_str} */")
            lines.append(f"    c->pc = 0x{ins.address:04X}u; c->insn_count++;")
            op = ins.opcode
            nxt = (ins.address + ins.size) & 0xFFFF

            if op == 0x00:
                lines.append("    (void)0;")
            elif op == 0x02:
                assert ins.target is not None
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif op == 0x03:
                lines.append("    mcs51_set_a(c, (uint8_t)((c->a >> 1) | ((c->a & 1u) << 7)));")
            elif op == 0x04:
                lines.append("    mcs51_set_a(c, (uint8_t)(c->a + 1u));")
            elif 0x08 <= op <= 0x0F:
                lines.append(f"    c->r[{ins.reg}] = (uint8_t)(c->r[{ins.reg}] + 1u);")
            elif op == 0x12:
                assert ins.target is not None
                lines.append(f"    mcs51_push16(c, 0x{nxt:04X}u);")
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif op == 0x13:
                lines.append(
                    "    { uint8_t old_cy = (c->psw & MCS51_CY) ? 0x80u : 0u;"
                    " if (c->a & 1u) c->psw |= MCS51_CY; else c->psw &= (uint8_t)(~MCS51_CY);"
                    " mcs51_set_a(c, (uint8_t)((c->a >> 1) | old_cy)); }"
                )
            elif op == 0x14:
                lines.append("    mcs51_set_a(c, (uint8_t)(c->a - 1u));")
            elif 0x18 <= op <= 0x1F:
                lines.append(f"    c->r[{ins.reg}] = (uint8_t)(c->r[{ins.reg}] - 1u);")
            elif op == 0x22:
                lines.append("    { uint16_t ret_pc = mcs51_pop16(c);")
                lines.append("      if (ret_pc == MCS51_RET_SENTINEL) return;")
                lines.append(f"      c->pc = ret_pc; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}")
                terminated = True
            elif op == 0x23:
                lines.append("    mcs51_set_a(c, (uint8_t)((c->a << 1) | ((c->a >> 7) & 1u)));")
            elif op == 0x24:
                lines.append(f"    mcs51_add(c, 0x{ins.imm:02X}u, 0u);")
            elif op == 0x25:
                lines.append(f"    mcs51_add(c, mcs51_read_dir(c, 0x{ins.direct:02X}u), 0u);")
            elif 0x28 <= op <= 0x2F:
                lines.append(f"    mcs51_add(c, c->r[{ins.reg}], 0u);")
            elif op == 0x33:
                lines.append(
                    "    { uint8_t old_cy = (c->psw & MCS51_CY) ? 1u : 0u;"
                    " if (c->a & 0x80u) c->psw |= MCS51_CY; else c->psw &= (uint8_t)(~MCS51_CY);"
                    " mcs51_set_a(c, (uint8_t)((c->a << 1) | old_cy)); }"
                )
            elif op == 0x34:
                lines.append(f"    mcs51_add(c, 0x{ins.imm:02X}u, (c->psw & MCS51_CY) ? 1u : 0u);")
            elif op == 0x35:
                lines.append(f"    mcs51_add(c, mcs51_read_dir(c, 0x{ins.direct:02X}u), (c->psw & MCS51_CY) ? 1u : 0u);")
            elif 0x38 <= op <= 0x3F:
                lines.append(f"    mcs51_add(c, c->r[{ins.reg}], (c->psw & MCS51_CY) ? 1u : 0u);")
            elif op == 0x40:
                assert ins.target is not None
                lines.append(f"    if (c->psw & MCS51_CY) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif op == 0x44:
                lines.append(f"    mcs51_set_a(c, (uint8_t)(c->a | 0x{ins.imm:02X}u));")
            elif op == 0x45:
                lines.append(f"    mcs51_set_a(c, (uint8_t)(c->a | mcs51_read_dir(c, 0x{ins.direct:02X}u)));")
            elif 0x48 <= op <= 0x4F:
                lines.append(f"    mcs51_set_a(c, (uint8_t)(c->a | c->r[{ins.reg}]));")
            elif op == 0x50:
                assert ins.target is not None
                lines.append(f"    if (!(c->psw & MCS51_CY)) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif op == 0x54:
                lines.append(f"    mcs51_set_a(c, (uint8_t)(c->a & 0x{ins.imm:02X}u));")
            elif op == 0x55:
                lines.append(f"    mcs51_set_a(c, (uint8_t)(c->a & mcs51_read_dir(c, 0x{ins.direct:02X}u)));")
            elif 0x58 <= op <= 0x5F:
                lines.append(f"    mcs51_set_a(c, (uint8_t)(c->a & c->r[{ins.reg}]));")
            elif op == 0x60:
                assert ins.target is not None
                lines.append(f"    if (c->a == 0u) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif op == 0x64:
                lines.append(f"    mcs51_set_a(c, (uint8_t)(c->a ^ 0x{ins.imm:02X}u));")
            elif op == 0x65:
                lines.append(f"    mcs51_set_a(c, (uint8_t)(c->a ^ mcs51_read_dir(c, 0x{ins.direct:02X}u)));")
            elif 0x68 <= op <= 0x6F:
                lines.append(f"    mcs51_set_a(c, (uint8_t)(c->a ^ c->r[{ins.reg}]));")
            elif op == 0x70:
                assert ins.target is not None
                lines.append(f"    if (c->a != 0u) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif op == 0x74:
                lines.append(f"    mcs51_set_a(c, 0x{ins.imm:02X}u);")
            elif op == 0x75:
                lines.append(f"    mcs51_write_dir(c, 0x{ins.direct:02X}u, 0x{ins.imm:02X}u);")
            elif 0x78 <= op <= 0x7F:
                lines.append(f"    c->r[{ins.reg}] = 0x{ins.imm:02X}u;")
            elif op == 0x80:
                assert ins.target is not None
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif op == 0x90:
                lines.append(f"    c->dptr = 0x{ins.imm:04X}u;")
            elif op == 0x93:
                lines.append("    mcs51_set_a(c, mcs51_code_r8(c, (uint16_t)((c->a + c->dptr) & 0xFFFFu)));")
            elif op == 0x94:
                lines.append(f"    mcs51_subb(c, 0x{ins.imm:02X}u);")
            elif op == 0x95:
                lines.append(f"    mcs51_subb(c, mcs51_read_dir(c, 0x{ins.direct:02X}u));")
            elif 0x98 <= op <= 0x9F:
                lines.append(f"    mcs51_subb(c, c->r[{ins.reg}]);")
            elif op == 0xA3:
                lines.append("    c->dptr = (uint16_t)(c->dptr + 1u);")
            elif op == 0xB4:
                assert ins.target is not None and ins.imm is not None
                lines.append(f"    if (c->a < 0x{ins.imm:02X}u) c->psw |= MCS51_CY; else c->psw &= (uint8_t)(~MCS51_CY);")
                lines.append(f"    if (c->a != 0x{ins.imm:02X}u) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif op == 0xC3:
                lines.append("    c->psw &= (uint8_t)(~MCS51_CY);")
            elif op == 0xD3:
                lines.append("    c->psw |= MCS51_CY;")
            elif 0xD8 <= op <= 0xDF:
                assert ins.target is not None
                lines.append(f"    c->r[{ins.reg}] = (uint8_t)(c->r[{ins.reg}] - 1u);")
                lines.append(f"    if (c->r[{ins.reg}] != 0u) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif op == 0xE0:
                lines.append("    mcs51_set_a(c, mcs51_xdata_r8(c, c->dptr));")
            elif op == 0xE4:
                lines.append("    mcs51_set_a(c, 0u);")
            elif op == 0xE5:
                lines.append(f"    mcs51_set_a(c, mcs51_read_dir(c, 0x{ins.direct:02X}u));")
            elif 0xE8 <= op <= 0xEF:
                lines.append(f"    mcs51_set_a(c, c->r[{ins.reg}]);")
            elif op == 0xF0:
                lines.append("    mcs51_xdata_w8(c, c->dptr, c->a);")
            elif op == 0xF4:
                lines.append("    mcs51_set_a(c, (uint8_t)(~c->a));")
            elif op == 0xF5:
                lines.append(f"    mcs51_write_dir(c, 0x{ins.direct:02X}u, c->a);")
            elif 0xF8 <= op <= 0xFF:
                lines.append(f"    c->r[{ins.reg}] = c->a;")
            else:
                raise UnsupportedInstructionError(f"MCS-51 lifter unhandled opcode 0x{op:02X} at 0x{ins.address:04X}")

        if not terminated:
            fall = (blk[-1].address + blk[-1].size) & 0xFFFF
            lines.append(f"    {jump_expr(fall)}")
        lines.append("}")
        lines.append("")

    lines.append(f"static void {pfx}_dispatch(janus_mcs51_cpu_t *c) {{")
    lines.append("    uint16_t target = c->pc;")
    lines.append("    if (target == MCS51_RET_SENTINEL) return;")
    lines.append("    switch (target) {")
    for va in sorted(blocks.keys()):
        lines.append(f"    case 0x{va:04X}u: JANUS_MUSTTAIL return {bb_name(va)}(c);")
    lines.append("    default:")
    lines.append("        c->fault++;")
    lines.append("        c->halt_flag = 1u;")
    lines.append("        if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    lines.append("        return;")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append(f"static void {pfx}_call(janus_mcs51_cpu_t *c, uint16_t entry_va) {{")
    lines.append("    mcs51_push16(c, MCS51_RET_SENTINEL);")
    lines.append(f"    c->pc = entry_va; {pfx}_dispatch(c);")
    lines.append("}")

    return LiftResult(
        c_source="\n".join(lines) + "\n",
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="mcs51",
        entry_va=drv.entry_va,
        block_count=len(blocks),
        insn_count=total_insns,
        discovered_vas=sorted(blocks.keys()),
        import_names=[],
        vmm_services=[],
        unsupported=unsupported,
    )


class Mcs51Asm:
    """Clean-room two-pass Intel 8051 / MCS-51 assembler."""

    def __init__(self, origin: int = 0) -> None:
        self.origin = origin
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self._fixups: List[Tuple[int, str, str, int]] = []  # (offset, kind, label, pc_after)

    @property
    def pc(self) -> int:
        return self.origin + len(self.buf)

    def label(self, name: str) -> "Mcs51Asm":
        if name in self.labels:
            raise ValueError(f"Duplicate MCS-51 label: {name}")
        self.labels[name] = self.pc
        return self

    def db(self, data: Union[bytes, Sequence[int]]) -> "Mcs51Asm":
        self.buf.extend(data)
        return self

    def nop(self) -> "Mcs51Asm":
        self.buf.append(0x00)
        return self

    def ret(self) -> "Mcs51Asm":
        self.buf.append(0x22)
        return self

    def mov_a_imm(self, imm: int) -> "Mcs51Asm":
        self.buf.extend([0x74, imm & 0xFF])
        return self

    def mov_rn_imm(self, rn: int, imm: int) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        self.buf.extend([0x78 + rn, imm & 0xFF])
        return self

    def mov_a_rn(self, rn: int) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        self.buf.append(0xE8 + rn)
        return self

    def mov_rn_a(self, rn: int) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        self.buf.append(0xF8 + rn)
        return self

    def mov_a_dir(self, d: int) -> "Mcs51Asm":
        self.buf.extend([0xE5, d & 0xFF])
        return self

    def mov_dir_a(self, d: int) -> "Mcs51Asm":
        self.buf.extend([0xF5, d & 0xFF])
        return self

    def mov_dir_imm(self, d: int, imm: int) -> "Mcs51Asm":
        self.buf.extend([0x75, d & 0xFF, imm & 0xFF])
        return self

    def mov_dptr(self, target: Union[int, str]) -> "Mcs51Asm":
        self.buf.append(0x90)
        if isinstance(target, str):
            self._fixups.append((len(self.buf), "abs16", target, self.pc + 2))
            self.buf.extend([0, 0])
        else:
            self.buf.extend([(target >> 8) & 0xFF, target & 0xFF])
        return self

    def movx_a_dptr(self) -> "Mcs51Asm":
        self.buf.append(0xE0)
        return self

    def movx_dptr_a(self) -> "Mcs51Asm":
        self.buf.append(0xF0)
        return self

    def movc_a_adptr(self) -> "Mcs51Asm":
        self.buf.append(0x93)
        return self

    def inc_a(self) -> "Mcs51Asm":
        self.buf.append(0x04)
        return self

    def dec_a(self) -> "Mcs51Asm":
        self.buf.append(0x14)
        return self

    def inc_dptr(self) -> "Mcs51Asm":
        self.buf.append(0xA3)
        return self

    def inc_rn(self, rn: int) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        self.buf.append(0x08 + rn)
        return self

    def dec_rn(self, rn: int) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        self.buf.append(0x18 + rn)
        return self

    def add_a_imm(self, imm: int) -> "Mcs51Asm":
        self.buf.extend([0x24, imm & 0xFF])
        return self

    def add_a_dir(self, d: int) -> "Mcs51Asm":
        self.buf.extend([0x25, d & 0xFF])
        return self

    def add_a_rn(self, rn: int) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        self.buf.append(0x28 + rn)
        return self

    def addc_a_imm(self, imm: int) -> "Mcs51Asm":
        self.buf.extend([0x34, imm & 0xFF])
        return self

    def addc_a_dir(self, d: int) -> "Mcs51Asm":
        self.buf.extend([0x35, d & 0xFF])
        return self

    def addc_a_rn(self, rn: int) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        self.buf.append(0x38 + rn)
        return self

    def subb_a_imm(self, imm: int) -> "Mcs51Asm":
        self.buf.extend([0x94, imm & 0xFF])
        return self

    def subb_a_dir(self, d: int) -> "Mcs51Asm":
        self.buf.extend([0x95, d & 0xFF])
        return self

    def subb_a_rn(self, rn: int) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        self.buf.append(0x98 + rn)
        return self

    def anl_a_imm(self, imm: int) -> "Mcs51Asm":
        self.buf.extend([0x54, imm & 0xFF])
        return self

    def anl_a_dir(self, d: int) -> "Mcs51Asm":
        self.buf.extend([0x55, d & 0xFF])
        return self

    def anl_a_rn(self, rn: int) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        self.buf.append(0x58 + rn)
        return self

    def orl_a_imm(self, imm: int) -> "Mcs51Asm":
        self.buf.extend([0x44, imm & 0xFF])
        return self

    def orl_a_dir(self, d: int) -> "Mcs51Asm":
        self.buf.extend([0x45, d & 0xFF])
        return self

    def orl_a_rn(self, rn: int) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        self.buf.append(0x48 + rn)
        return self

    def xrl_a_imm(self, imm: int) -> "Mcs51Asm":
        self.buf.extend([0x64, imm & 0xFF])
        return self

    def xrl_a_dir(self, d: int) -> "Mcs51Asm":
        self.buf.extend([0x65, d & 0xFF])
        return self

    def xrl_a_rn(self, rn: int) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        self.buf.append(0x68 + rn)
        return self

    def clr_a(self) -> "Mcs51Asm":
        self.buf.append(0xE4)
        return self

    def clr_c(self) -> "Mcs51Asm":
        self.buf.append(0xC3)
        return self

    def setb_c(self) -> "Mcs51Asm":
        self.buf.append(0xD3)
        return self

    def cpl_a(self) -> "Mcs51Asm":
        self.buf.append(0xF4)
        return self

    def rl_a(self) -> "Mcs51Asm":
        self.buf.append(0x23)
        return self

    def rr_a(self) -> "Mcs51Asm":
        self.buf.append(0x03)
        return self

    def rlc_a(self) -> "Mcs51Asm":
        self.buf.append(0x33)
        return self

    def rrc_a(self) -> "Mcs51Asm":
        self.buf.append(0x13)
        return self

    def _emit_rel(self, op: int, label: str) -> "Mcs51Asm":
        self.buf.append(op)
        self._fixups.append((len(self.buf), "rel8", label, self.pc + 1))
        self.buf.append(0)
        return self

    def sjmp(self, label: str) -> "Mcs51Asm":
        return self._emit_rel(0x80, label)

    def jz(self, label: str) -> "Mcs51Asm":
        return self._emit_rel(0x60, label)

    def jnz(self, label: str) -> "Mcs51Asm":
        return self._emit_rel(0x70, label)

    def jc(self, label: str) -> "Mcs51Asm":
        return self._emit_rel(0x40, label)

    def jnc(self, label: str) -> "Mcs51Asm":
        return self._emit_rel(0x50, label)

    def cjne_a_imm(self, imm: int, label: str) -> "Mcs51Asm":
        self.buf.extend([0xB4, imm & 0xFF])
        self._fixups.append((len(self.buf), "rel8", label, self.pc + 1))
        self.buf.append(0)
        return self

    def djnz(self, rn: int, label: str) -> "Mcs51Asm":
        assert 0 <= rn <= 7
        return self._emit_rel(0xD8 + rn, label)

    def ljmp(self, target: Union[int, str]) -> "Mcs51Asm":
        self.buf.append(0x02)
        if isinstance(target, str):
            self._fixups.append((len(self.buf), "abs16", target, self.pc + 2))
            self.buf.extend([0, 0])
        else:
            self.buf.extend([(target >> 8) & 0xFF, target & 0xFF])
        return self

    def lcall(self, target: Union[int, str]) -> "Mcs51Asm":
        self.buf.append(0x12)
        if isinstance(target, str):
            self._fixups.append((len(self.buf), "abs16", target, self.pc + 2))
            self.buf.extend([0, 0])
        else:
            self.buf.extend([(target >> 8) & 0xFF, target & 0xFF])
        return self

    def finish(self) -> Tuple[bytes, Dict[str, int]]:
        out = bytearray(self.buf)
        for off, kind, lbl, pc_after in self._fixups:
            if lbl not in self.labels:
                raise ValueError(f"Unresolved MCS-51 label: {lbl}")
            tgt = self.labels[lbl]
            if kind == "abs16":
                out[off] = (tgt >> 8) & 0xFF
                out[off + 1] = tgt & 0xFF
            elif kind == "rel8":
                rel = tgt - pc_after
                if not (-128 <= rel <= 127):
                    raise ValueError(f"MCS-51 rel8 branch out of range to {lbl}: {rel}")
                out[off] = rel & 0xFF
            else:
                raise ValueError(f"Unknown MCS-51 fixup kind {kind}")
        return bytes(out), dict(self.labels)


class Mcs51RefCPU:
    """Independent pure-Python Intel 8051 / MCS-51 reference CPU for differential certification."""

    def __init__(
        self,
        code_rom: bytes,
        *,
        xdata_size: int = 0x10000,
        mmio_read: Optional[Callable[[int], Optional[int]]] = None,
        mmio_write: Optional[Callable[[int, int], bool]] = None,
    ) -> None:
        self.code = bytearray(0x10000)
        self.code[: len(code_rom)] = code_rom
        self.xdata = bytearray(xdata_size)
        self.mmio_read = mmio_read
        self.mmio_write = mmio_write
        self.a = 0
        self.b = 0
        self.psw = 0
        self.sp = 0x07
        self.r = [0] * 8
        self.iram = bytearray(256)
        self.dptr = 0
        self.pc = 0
        self.insn_count = 0
        self.fault = 0

    def _update_p(self) -> None:
        if bin(self.a & 0xFF).count("1") & 1:
            self.psw |= MCS51_P
        else:
            self.psw &= (~MCS51_P) & 0xFF

    def _set_a(self, v: int) -> None:
        self.a = v & 0xFF
        self._update_p()

    def _add(self, val: int, cin: int) -> None:
        a = self.a
        b = val & 0xFF
        s = a + b + cin
        res = s & 0xFF
        self.psw &= (~(MCS51_CY | MCS51_AC | MCS51_OV)) & 0xFF
        if s > 0xFF:
            self.psw |= MCS51_CY
        if ((a & 0x0F) + (b & 0x0F) + cin) > 0x0F:
            self.psw |= MCS51_AC
        if ((~(a ^ b)) & (a ^ res) & 0x80) != 0:
            self.psw |= MCS51_OV
        self._set_a(res)

    def _subb(self, val: int) -> None:
        a = self.a
        b = val & 0xFF
        cy = 1 if (self.psw & MCS51_CY) else 0
        res = (a - b - cy) & 0xFF
        self.psw &= (~(MCS51_CY | MCS51_AC | MCS51_OV)) & 0xFF
        if a < b + cy:
            self.psw |= MCS51_CY
        if (a & 0x0F) < ((b & 0x0F) + cy):
            self.psw |= MCS51_AC
        if ((a ^ b) & (a ^ res) & 0x80) != 0:
            self.psw |= MCS51_OV
        self._set_a(res)

    def _r_dir(self, addr: int) -> int:
        addr &= 0xFF
        if addr < 8:
            return self.r[addr]
        if addr == 0x81:
            return self.sp
        if addr == 0x82:
            return self.dptr & 0xFF
        if addr == 0x83:
            return (self.dptr >> 8) & 0xFF
        if addr == 0xD0:
            return self.psw
        if addr == 0xE0:
            return self.a
        if addr == 0xF0:
            return self.b
        return self.iram[addr]

    def _w_dir(self, addr: int, val: int) -> None:
        addr &= 0xFF
        val &= 0xFF
        if addr < 8:
            self.r[addr] = val
        elif addr == 0x81:
            self.sp = val
        elif addr == 0x82:
            self.dptr = (self.dptr & 0xFF00) | val
        elif addr == 0x83:
            self.dptr = (self.dptr & 0x00FF) | (val << 8)
        elif addr == 0xD0:
            self.psw = val
        elif addr == 0xE0:
            self._set_a(val)
        elif addr == 0xF0:
            self.b = val
        else:
            self.iram[addr] = val

    def _push16(self, val: int) -> None:
        self.sp = (self.sp + 1) & 0xFF
        self.iram[self.sp] = val & 0xFF
        self.sp = (self.sp + 1) & 0xFF
        self.iram[self.sp] = (val >> 8) & 0xFF

    def _pop16(self) -> int:
        hi = self.iram[self.sp]
        self.sp = (self.sp - 1) & 0xFF
        lo = self.iram[self.sp]
        self.sp = (self.sp - 1) & 0xFF
        return (hi << 8) | lo

    def run(self, entry_va: int, *, max_steps: int = 200000) -> Dict[str, Any]:
        self._push16(MCS51_RET_SENTINEL)
        self.pc = entry_va & 0xFFFF
        for _ in range(max_steps):
            ins = decode_mcs51_insn(self.code, self.pc, base=0)
            self.insn_count += 1
            op = ins.opcode
            nxt = (self.pc + ins.size) & 0xFFFF

            if op == 0x00:
                self.pc = nxt
            elif op == 0x02:
                assert ins.target is not None
                self.pc = ins.target
            elif op == 0x03:
                self._set_a((self.a >> 1) | ((self.a & 1) << 7))
                self.pc = nxt
            elif op == 0x04:
                self._set_a(self.a + 1)
                self.pc = nxt
            elif 0x08 <= op <= 0x0F:
                assert ins.reg is not None
                self.r[ins.reg] = (self.r[ins.reg] + 1) & 0xFF
                self.pc = nxt
            elif op == 0x12:
                assert ins.target is not None
                self._push16(nxt)
                self.pc = ins.target
            elif op == 0x13:
                old_cy = 0x80 if (self.psw & MCS51_CY) else 0
                if self.a & 1:
                    self.psw |= MCS51_CY
                else:
                    self.psw &= (~MCS51_CY) & 0xFF
                self._set_a((self.a >> 1) | old_cy)
                self.pc = nxt
            elif op == 0x14:
                self._set_a(self.a - 1)
                self.pc = nxt
            elif 0x18 <= op <= 0x1F:
                assert ins.reg is not None
                self.r[ins.reg] = (self.r[ins.reg] - 1) & 0xFF
                self.pc = nxt
            elif op == 0x22:
                ret_pc = self._pop16()
                if ret_pc == MCS51_RET_SENTINEL:
                    break
                self.pc = ret_pc
            elif op == 0x23:
                self._set_a(((self.a << 1) | ((self.a >> 7) & 1)) & 0xFF)
                self.pc = nxt
            elif op == 0x24:
                assert ins.imm is not None
                self._add(ins.imm, 0)
                self.pc = nxt
            elif op == 0x25:
                assert ins.direct is not None
                self._add(self._r_dir(ins.direct), 0)
                self.pc = nxt
            elif 0x28 <= op <= 0x2F:
                assert ins.reg is not None
                self._add(self.r[ins.reg], 0)
                self.pc = nxt
            elif op == 0x33:
                old_cy = 1 if (self.psw & MCS51_CY) else 0
                if self.a & 0x80:
                    self.psw |= MCS51_CY
                else:
                    self.psw &= (~MCS51_CY) & 0xFF
                self._set_a(((self.a << 1) | old_cy) & 0xFF)
                self.pc = nxt
            elif op == 0x34:
                assert ins.imm is not None
                self._add(ins.imm, 1 if (self.psw & MCS51_CY) else 0)
                self.pc = nxt
            elif op == 0x35:
                assert ins.direct is not None
                self._add(self._r_dir(ins.direct), 1 if (self.psw & MCS51_CY) else 0)
                self.pc = nxt
            elif 0x38 <= op <= 0x3F:
                assert ins.reg is not None
                self._add(self.r[ins.reg], 1 if (self.psw & MCS51_CY) else 0)
                self.pc = nxt
            elif op == 0x40:
                assert ins.target is not None
                self.pc = ins.target if (self.psw & MCS51_CY) else nxt
            elif op == 0x44:
                assert ins.imm is not None
                self._set_a(self.a | ins.imm)
                self.pc = nxt
            elif op == 0x45:
                assert ins.direct is not None
                self._set_a(self.a | self._r_dir(ins.direct))
                self.pc = nxt
            elif 0x48 <= op <= 0x4F:
                assert ins.reg is not None
                self._set_a(self.a | self.r[ins.reg])
                self.pc = nxt
            elif op == 0x50:
                assert ins.target is not None
                self.pc = ins.target if not (self.psw & MCS51_CY) else nxt
            elif op == 0x54:
                assert ins.imm is not None
                self._set_a(self.a & ins.imm)
                self.pc = nxt
            elif op == 0x55:
                assert ins.direct is not None
                self._set_a(self.a & self._r_dir(ins.direct))
                self.pc = nxt
            elif 0x58 <= op <= 0x5F:
                assert ins.reg is not None
                self._set_a(self.a & self.r[ins.reg])
                self.pc = nxt
            elif op == 0x60:
                assert ins.target is not None
                self.pc = ins.target if self.a == 0 else nxt
            elif op == 0x64:
                assert ins.imm is not None
                self._set_a(self.a ^ ins.imm)
                self.pc = nxt
            elif op == 0x65:
                assert ins.direct is not None
                self._set_a(self.a ^ self._r_dir(ins.direct))
                self.pc = nxt
            elif 0x68 <= op <= 0x6F:
                assert ins.reg is not None
                self._set_a(self.a ^ self.r[ins.reg])
                self.pc = nxt
            elif op == 0x70:
                assert ins.target is not None
                self.pc = ins.target if self.a != 0 else nxt
            elif op == 0x74:
                assert ins.imm is not None
                self._set_a(ins.imm)
                self.pc = nxt
            elif op == 0x75:
                assert ins.direct is not None and ins.imm is not None
                self._w_dir(ins.direct, ins.imm)
                self.pc = nxt
            elif 0x78 <= op <= 0x7F:
                assert ins.reg is not None and ins.imm is not None
                self.r[ins.reg] = ins.imm
                self.pc = nxt
            elif op == 0x80:
                assert ins.target is not None
                self.pc = ins.target
            elif op == 0x90:
                assert ins.imm is not None
                self.dptr = ins.imm & 0xFFFF
                self.pc = nxt
            elif op == 0x93:
                self._set_a(self.code[(self.a + self.dptr) & 0xFFFF])
                self.pc = nxt
            elif op == 0x94:
                assert ins.imm is not None
                self._subb(ins.imm)
                self.pc = nxt
            elif op == 0x95:
                assert ins.direct is not None
                self._subb(self._r_dir(ins.direct))
                self.pc = nxt
            elif 0x98 <= op <= 0x9F:
                assert ins.reg is not None
                self._subb(self.r[ins.reg])
                self.pc = nxt
            elif op == 0xA3:
                self.dptr = (self.dptr + 1) & 0xFFFF
                self.pc = nxt
            elif op == 0xB4:
                assert ins.imm is not None and ins.target is not None
                if self.a < ins.imm:
                    self.psw |= MCS51_CY
                else:
                    self.psw &= (~MCS51_CY) & 0xFF
                self.pc = ins.target if self.a != ins.imm else nxt
            elif op == 0xC3:
                self.psw &= (~MCS51_CY) & 0xFF
                self.pc = nxt
            elif op == 0xD3:
                self.psw |= MCS51_CY
                self.pc = nxt
            elif 0xD8 <= op <= 0xDF:
                assert ins.reg is not None and ins.target is not None
                self.r[ins.reg] = (self.r[ins.reg] - 1) & 0xFF
                self.pc = ins.target if self.r[ins.reg] != 0 else nxt
            elif op == 0xE0:
                mv = self.mmio_read(self.dptr) if self.mmio_read is not None else None
                self._set_a(mv if mv is not None else self.xdata[self.dptr])
                self.pc = nxt
            elif op == 0xE4:
                self._set_a(0)
                self.pc = nxt
            elif op == 0xE5:
                assert ins.direct is not None
                self._set_a(self._r_dir(ins.direct))
                self.pc = nxt
            elif 0xE8 <= op <= 0xEF:
                assert ins.reg is not None
                self._set_a(self.r[ins.reg])
                self.pc = nxt
            elif op == 0xF0:
                handled = self.mmio_write(self.dptr, self.a) if self.mmio_write is not None else False
                if not handled:
                    self.xdata[self.dptr] = self.a
                self.pc = nxt
            elif op == 0xF4:
                self._set_a((~self.a) & 0xFF)
                self.pc = nxt
            elif op == 0xF5:
                assert ins.direct is not None
                self._w_dir(ins.direct, self.a)
                self.pc = nxt
            elif 0xF8 <= op <= 0xFF:
                assert ins.reg is not None
                self.r[ins.reg] = self.a
                self.pc = nxt
            else:
                self.fault += 1
                break
        else:
            self.fault += 1

        return {
            "a": self.a,
            "b": self.b,
            "psw": self.psw,
            "sp": self.sp,
            "r": list(self.r),
            "dptr": self.dptr,
            "insn_count": self.insn_count,
            "fault": self.fault,
        }


def package_mcs51_rom(body: bytes, *, entry_va: int = MCS51_ROM_HEADER_SIZE) -> bytes:
    """Package Intel 8051 code/data starting at `0x0020` into an authentic `MCS51_ROM` image."""
    total_size = MCS51_ROM_HEADER_SIZE + len(body)
    if total_size > 0x10000:
        raise ValueError(f"MCS51_ROM exceeds 64 KB address space ({total_size} B)")
    if not (MCS51_ROM_HEADER_SIZE <= entry_va < total_size):
        raise ValueError(f"MCS51_ROM entry 0x{entry_va:04X} outside code range")
    hdr = bytearray(MCS51_ROM_HEADER_SIZE)
    hdr[0] = 0x02  # authentic 8051 LJMP reset vector at 0x0000
    hdr[1] = (entry_va >> 8) & 0xFF
    hdr[2] = entry_va & 0xFF
    hdr[3:13] = MCS51_ROM_MAGIC
    struct.pack_into(">HH", hdr, 13, total_size, entry_va)
    tail = bytes(hdr[19:]) + body
    cksum = (sum(tail) + 0x8051) & 0xFFFF
    struct.pack_into(">H", hdr, 17, cksum)
    return bytes(hdr) + body


def parse_mcs51_rom(raw: bytes, *, name: str = "firmware.8051") -> LoadedDriver:
    """Parse and strictly validate an authentic Intel 8051 `MCS51_ROM` image."""
    if len(raw) < MCS51_ROM_HEADER_SIZE:
        raise ValueError(f"MCS51_ROM too small ({len(raw)} B)")
    if raw[0] != 0x02:
        raise ValueError(f"MCS51_ROM missing LJMP (0x02) reset vector at 0x0000 (got 0x{raw[0]:02X})")
    if raw[3:13] != MCS51_ROM_MAGIC:
        raise ValueError(f"MCS51_ROM bad magic tag: {raw[3:13]!r}")
    rom_size, entry_va, cksum = struct.unpack_from(">HHH", raw, 13)
    if rom_size != len(raw):
        raise ValueError(f"MCS51_ROM size mismatch: header={rom_size}, actual={len(raw)}")
    ljmp_tgt = (raw[1] << 8) | raw[2]
    if ljmp_tgt != entry_va or not (MCS51_ROM_HEADER_SIZE <= entry_va < len(raw)):
        raise ValueError(f"MCS51_ROM reset vector 0x{ljmp_tgt:04X} mismatches entry 0x{entry_va:04X}")
    exp_cksum = (sum(raw[19:]) + 0x8051) & 0xFFFF
    if cksum != exp_cksum:
        raise ValueError(f"MCS51_ROM checksum mismatch: header=0x{cksum:04X}, computed=0x{exp_cksum:04X}")

    return LoadedDriver(
        name=name,
        source_path=name,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="MCS51_ROM",
        arch="mcs51",
        image_base=0,
        entry_va=0,
        image=bytearray(raw),
        sections=[
            SectionInfo(
                name=".code",
                vaddr=0,
                vsize=len(raw),
                raw_size=len(raw),
                characteristics=IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            )
        ],
    )


def expected_mcs51_arp_frame() -> bytes:
    return _build_arp_frame(MCS51_ARP_MAC, MCS51_ARP_SENTINEL)


def build_sample_mcs51_rom(*, mutate_break_io: bool = False) -> bytes:
    """Build an authentic Intel 8051 firmware ROM driving XDATA DP8390/NE2000 at 0xE000..0xE00F."""
    asm = Mcs51Asm(origin=MCS51_ROM_HEADER_SIZE)
    asm.label("main")
    # 1. Probe ISR at 0xE007; 0xFF indicates absent NIC
    asm.mov_dptr(MCS51_XDATA_NE2K_BASE + 0x07).movx_a_dptr()
    asm.cjne_a_imm(0xFF, "nic_present")
    asm.mov_rn_imm(0, 0xFF).mov_rn_imm(1, 0xFF).mov_a_imm(0xFF).ret()

    asm.label("nic_present")
    init_seq = [
        (0x00, 0x21), (0x0E, 0x48), (0x01, 0x46), (0x02, 0x80),
        (0x03, 0x46), (0x07, 0xFF), (0x00, 0x22), (0x0C, 0x04),
        (0x0D, 0x00), (0x08, 0x00), (0x09, 0x40), (0x0A, 60),
        (0x0B, 0x00), (0x00, 0x12),
    ]
    for reg_off, val in init_seq:
        asm.mov_dptr(MCS51_XDATA_NE2K_BASE + reg_off).mov_a_imm(val).movx_dptr_a()

    # Stream 60 bytes from CODE ROM via MOVC A, @A+DPTR to XDATA 0xE00F
    asm.mov_rn_imm(2, 0)     # R2 = index 0..59
    asm.mov_rn_imm(3, 60)    # R3 = loop counter
    asm.label("tx_loop")
    asm.mov_dptr("arp_frame")
    asm.mov_a_rn(2)
    asm.movc_a_adptr()
    asm.mov_dptr(MCS51_XDATA_NE2K_BASE + 0x0F)
    asm.movx_dptr_a()
    asm.inc_rn(2)
    asm.djnz(3, "tx_loop")

    # Trigger transmit (mutated control writes 0x21 STOP instead of 0x26 TXP|START)
    tx_cr = 0x21 if mutate_break_io else 0x26
    for reg_off, val in [(0x04, 0x40), (0x05, 60), (0x06, 0x00), (0x00, tx_cr)]:
        asm.mov_dptr(MCS51_XDATA_NE2K_BASE + reg_off).mov_a_imm(val).movx_dptr_a()

    asm.mov_rn_imm(0, 60).mov_rn_imm(1, 0).mov_a_imm(60).ret()
    asm.label("arp_frame")
    asm.db(expected_mcs51_arp_frame())

    body, labels = asm.finish()
    return package_mcs51_rom(body, entry_va=labels["main"])


def certify_mcs51_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """8-case differential/semantic certifier comparing Mcs51RefCPU vs ARM64 `-O2` lifted C."""
    cases: List[Tuple[str, Callable[[Mcs51Asm], None]]] = []

    def c1(a: Mcs51Asm) -> None:
        a.clr_c().mov_a_imm(0x7E).add_a_imm(0x05).mov_rn_a(0)
        a.mov_rn_imm(1, 0x90).add_a_rn(1).mov_rn_a(2).ret()

    def c2(a: Mcs51Asm) -> None:
        a.setb_c().mov_a_imm(0x10).subb_a_imm(0x20).mov_rn_a(0)
        a.clr_c().subb_a_imm(0x05).mov_rn_a(1).ret()

    def c3(a: Mcs51Asm) -> None:
        a.clr_a().orl_a_imm(0x5A).xrl_a_imm(0xFF).anl_a_imm(0x3C)
        a.inc_a().inc_a().dec_a().mov_rn_a(0).ret()

    def c4(a: Mcs51Asm) -> None:
        a.clr_a().mov_rn_imm(4, 10)
        a.label("lp4").add_a_rn(4).djnz(4, "lp4")
        a.mov_rn_a(0).inc_rn(5).inc_rn(5).dec_rn(5).ret()

    def c5(a: Mcs51Asm) -> None:
        a.mov_a_imm(0x20).cjne_a_imm(0x30, "lt5")
        a.mov_rn_imm(0, 0xEE).sjmp("done5")
        a.label("lt5").jc("cy5").mov_rn_imm(0, 0xDD).sjmp("done5")
        a.label("cy5").mov_rn_imm(0, 0x11).clr_a().jz("z5")
        a.mov_rn_imm(1, 0xEE).sjmp("done5")
        a.label("z5").inc_a().jnz("nz5").mov_rn_imm(1, 0xDD).sjmp("done5")
        a.label("nz5").clr_c().jnc("nc5").mov_rn_imm(2, 0xEE).sjmp("done5")
        a.label("nc5").mov_rn_imm(1, 0x22).mov_rn_imm(2, 0x33)
        a.label("done5").ret()

    def c6(a: Mcs51Asm) -> None:
        a.mov_a_imm(0x10).lcall("sub6a").ljmp("end6")
        a.label("sub6a").add_a_imm(0x05).lcall("sub6b").ret()
        a.label("sub6b").add_a_imm(0x07).ret()
        a.label("end6").mov_rn_a(0).ret()

    def c7(a: Mcs51Asm) -> None:
        a.mov_dptr(0x0100).mov_a_imm(0xA5).movx_dptr_a()
        a.inc_dptr().mov_a_imm(0x5A).movx_dptr_a()
        a.mov_dptr(0x0100).movx_a_dptr().mov_rn_a(0)
        a.inc_dptr().movx_a_dptr().mov_rn_a(1)
        a.xrl_a_rn(0).ret()

    def c8(a: Mcs51Asm) -> None:
        a.mov_dptr("tbl8").mov_a_imm(3).movc_a_adptr().mov_rn_a(0)
        a.mov_a_imm(1).movc_a_adptr().add_a_rn(0).mov_rn_a(1).ret()
        a.label("tbl8").db(bytes([0x11, 0x22, 0x33, 0x44, 0x55]))

    cases = [
        ("add_flags_cy_ac_ov_p", c1),
        ("subb_borrow_chain", c2),
        ("logic_clr_anl_orl_xrl", c3),
        ("reg_transfer_and_djnz_loop", c4),
        ("cjne_and_cond_branches", c5),
        ("lcall_ret_and_ljmp_nesting", c6),
        ("movx_xdata_mmio_and_inc_dptr", c7),
        ("movc_code_table_lookup", c8),
    ]

    # Build a single multi-entry ROM image containing all 8 cases
    asm = Mcs51Asm(origin=MCS51_ROM_HEADER_SIZE)
    entry_labels: List[str] = []
    for idx, (cname, builder) in enumerate(cases):
        lbl = f"case_{idx}_{cname}"
        entry_labels.append(lbl)
        asm.label(lbl)
        builder(asm)
    body, labels = asm.finish()
    rom = package_mcs51_rom(body, entry_va=labels[entry_labels[0]])
    drv = parse_mcs51_rom(rom, name="cert_mcs51.8051")
    seeds = [labels[lbl] for lbl in entry_labels]
    lifted = lift_mcs51_driver(drv, prefix="cert_mcs51", extra_seeds=seeds, strict=True)
    lifted_c = lifted.c_source
    if inject_mutation:
        mutated_c = lifted_c.replace("if (sum > 0xFFu) psw |= MCS51_CY;", "if (sum <= 0xFFu) psw |= MCS51_CY;", 1)
        assert mutated_c != lifted_c, "MCS-51 certifier mutation control did not match!"
        lifted_c = mutated_c

    # Run all 8 cases on independent Python RefCPU
    ref_results: List[Dict[str, Any]] = []
    for va in seeds:
        rcpu = Mcs51RefCPU(rom)
        st = rcpu.run(va)
        st["xdata_100"] = rcpu.xdata[0x0100]
        st["xdata_101"] = rcpu.xdata[0x0101]
        ref_results.append(st)

    # Compile and execute lifted C natively on Apple Silicon ARM64
    harness = [
        "#include <stdio.h>",
        "#include <string.h>",
        lifted_c,
        f"static const uint16_t SEEDS[{len(seeds)}] = {{ " + ", ".join(f"0x{s:04X}u" for s in seeds) + " };",
        "int main(void) {",
        f"    for (int i = 0; i < {len(seeds)}; ++i) {{",
        "        uint8_t xdata[65536]; memset(xdata, 0, sizeof(xdata));",
        "        janus_bus_t bus; memset(&bus, 0, sizeof(bus));",
        "        janus_bus_map(&bus, 0u, sizeof(xdata), xdata, JANUS_MEM_RAM);",
        "        janus_bus_map(&bus, MCS51_CODE_BUS_BASE, CERT_MCS51_IMAGE_SIZE, (uint8_t *)cert_mcs51_image_bytes, JANUS_MEM_RO);",
        "        janus_mcs51_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        "        cpu.sp = 0x07u; cpu.bus = &bus;",
        "        cert_mcs51_call(&cpu, SEEDS[i]);",
        '        printf("%d %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u\\n",',
        "            i, cpu.a, cpu.psw, cpu.sp, cpu.dptr, cpu.fault,",
        "            cpu.r[0], cpu.r[1], cpu.r[2], cpu.r[3], cpu.r[4], cpu.r[5], cpu.r[6], cpu.r[7],",
        "            xdata[0x0100], xdata[0x0101]);",
        "    }",
        "    return 0;",
        "}",
    ]
    with tempfile.TemporaryDirectory(prefix="janus_cert_mcs51_") as td:
        bin_path = Path(td) / "cert_mcs51"
        _compile_arm64_c("\n".join(harness), bin_path)
        out = _run_native_bin(bin_path)

    passed = 0
    failures: List[str] = []
    for line in out.strip().splitlines():
        parts = [int(x) for x in line.split()]
        idx = parts[0]
        got = {
            "a": parts[1], "psw": parts[2], "sp": parts[3], "dptr": parts[4], "fault": parts[5],
            "r": parts[6:14], "xdata_100": parts[14], "xdata_101": parts[15],
        }
        exp = ref_results[idx]
        ok = (
            got["fault"] == 0 and exp["fault"] == 0
            and got["a"] == exp["a"]
            and got["psw"] == exp["psw"]
            and got["sp"] == exp["sp"]
            and got["dptr"] == exp["dptr"]
            and got["r"] == exp["r"]
            and got["xdata_100"] == exp["xdata_100"]
            and got["xdata_101"] == exp["xdata_101"]
        )
        if ok:
            passed += 1
        else:
            failures.append(f"{cases[idx][0]}: got={got} exp={exp}")

    return RiscCertReport(
        arch="mcs51",
        cases_tested=len(cases),
        cases_passed=passed,
        cases_failed=len(cases) - passed,
        failures=failures,
        mutation_caught=False,
    )


@dataclass
class Mcs51TargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_mcs51_recompiled: bool
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _translate_arm64_to_mcs51(drv: LoadedDriver) -> bytes:
    """Directly recompile an AArch64 hardware driver into authentic native Intel 8051 `MCS51_ROM`.

    Virtual register/memory layout on Intel 8051:
      - Virtual 16-bit ARM64 registers `v[r]` (for r in 0..15 and SP=31 mapped to slot 15) live in
        IRAM direct addresses `0x20 + 2*slot` (low byte) and `0x21 + 2*slot` (high byte).
      - Virtual ARM64 flags byte (bit 0 = Z) lives at IRAM `0x40`.
      - Scratch bytes live at IRAM `0x42..0x47`.
      - Hardware call stack `SP` starts at `0x50`.
      - Virtual ARM64 stack lives in XDATA at `0x1800` (grows down).
      - Embedded `.rodata` sections are copied from CODE ROM into XDATA `0x2000+` at startup.
      - DP8390/NE2000 MMIO window passed in `x0` is `0xE000`.
    """
    if drv.imports:
        raise _UnsupportedRecompileOp(f"Driver {drv.name!r} has external imports")
    insns, _call_returns = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedRecompileOp(f"No reachable ARM64 instructions in {drv.name!r}")
    rodata_secs = _collect_arm64_rodata(drv)

    # Map ARM64 VA -> 16-bit XDATA address for embedded .rodata
    rodata_map: List[Tuple[int, int, int, bytes, str]] = []  # (va_lo, va_hi, xdata_base, raw, label)
    next_xdata = 0x2000
    for idx, (va_lo, va_hi, raw) in enumerate(rodata_secs):
        if len(raw) > 255:
            raise _UnsupportedRecompileOp(f"RODATA section too large for 8051 compact ROM ({len(raw)} B)")
        rodata_map.append((va_lo, va_hi, next_xdata, raw, f"rodata_{idx}"))
        next_xdata += len(raw)

    def map_a64_va_to_xdata(va: int) -> int:
        for va_lo, va_hi, xbase, _raw, _lbl in rodata_map:
            if va_lo <= va < va_hi:
                return xbase + (va - va_lo)
        return va & 0xFFFF

    def slot_of(r: Optional[int]) -> Optional[int]:
        if r is None:
            return None
        if r == 31:
            return 15
        if 0 <= r <= 14:
            return r
        raise _UnsupportedRecompileOp(f"ARM64 reg x{r} outside 8051 IRAM register slots")

    def vlo(r: int) -> int:
        return 0x20 + 2 * r

    def vhi(r: int) -> int:
        return 0x21 + 2 * r

    FLAGS_Z = 0x40
    TMP_LO = 0x42
    TMP_HI = 0x43
    EA_LO = 0x44
    EA_HI = 0x45
    SFR_DPL = 0x82
    SFR_DPH = 0x83

    asm = Mcs51Asm(origin=MCS51_ROM_HEADER_SIZE)
    lbl_seq = 0

    def next_lbl(tag: str) -> str:
        nonlocal lbl_seq
        lbl_seq += 1
        return f"m51_{tag}_{lbl_seq}"

    def emit_load_v16_to_tmp(r: Optional[int], dst_lo: int, dst_hi: int) -> None:
        sl = slot_of(r)
        if sl is None:
            asm.mov_dir_imm(dst_lo, 0).mov_dir_imm(dst_hi, 0)
        else:
            asm.mov_a_dir(vlo(sl)).mov_dir_a(dst_lo)
            asm.mov_a_dir(vhi(sl)).mov_dir_a(dst_hi)

    def emit_store_tmp_to_v16(r: Optional[int], src_lo: int, src_hi: int) -> None:
        sl = slot_of(r)
        if sl is not None:
            asm.mov_a_dir(src_lo).mov_dir_a(vlo(sl))
            asm.mov_a_dir(src_hi).mov_dir_a(vhi(sl))

    def emit_set_dptr_from_ea() -> None:
        asm.mov_a_dir(EA_LO).mov_dir_a(SFR_DPL)
        asm.mov_a_dir(EA_HI).mov_dir_a(SFR_DPH)

    def emit_ea(mem_op: Any) -> None:
        base_r, _ = _a64_reg_info(mem_op.mem.base)
        emit_load_v16_to_tmp(base_r, EA_LO, EA_HI)
        if mem_op.mem.index != 0:
            idx_r, _ = _a64_reg_info(mem_op.mem.index)
            emit_load_v16_to_tmp(idx_r, TMP_LO, TMP_HI)
            asm.clr_c().mov_a_dir(EA_LO).add_a_dir(TMP_LO).mov_dir_a(EA_LO)
            asm.mov_a_dir(EA_HI).addc_a_dir(TMP_HI).mov_dir_a(EA_HI)
        disp = int(mem_op.mem.disp) & 0xFFFF
        if disp != 0:
            asm.clr_c().mov_a_dir(EA_LO).add_a_imm(disp & 0xFF).mov_dir_a(EA_LO)
            asm.mov_a_dir(EA_HI).addc_a_imm((disp >> 8) & 0xFF).mov_dir_a(EA_HI)

    # Entry stub: init stack/regs and copy .rodata from CODE ROM to XDATA
    asm.label("mcs51_entry")
    asm.mov_dir_imm(0x81, 0x50)  # SP = 0x50 (above virtual reg file)
    # Push return sentinel onto new stack so RET exits cleanly
    asm.mov_dir_imm(0x51, 0xFF).mov_dir_imm(0x52, 0xFF).mov_dir_imm(0x81, 0x52)
    for sl in range(16):
        asm.mov_dir_imm(vlo(sl), 0).mov_dir_imm(vhi(sl), 0)
    # x0 = 0xE000 (DP8390 XDATA MMIO base), sp (slot 15) = 0x1800
    asm.mov_dir_imm(vlo(0), MCS51_XDATA_NE2K_BASE & 0xFF)
    asm.mov_dir_imm(vhi(0), (MCS51_XDATA_NE2K_BASE >> 8) & 0xFF)
    asm.mov_dir_imm(vlo(15), 0x00).mov_dir_imm(vhi(15), 0x18)
    asm.mov_dir_imm(FLAGS_Z, 0)

    # Copy embedded .rodata sections from CODE ROM into XDATA
    for _vlo, _vhi, xbase, raw, ro_lbl in rodata_map:
        if not raw:
            continue
        lp = next_lbl("cp")
        asm.mov_rn_imm(2, 0)
        asm.mov_rn_imm(3, len(raw))
        asm.mov_dir_imm(EA_LO, xbase & 0xFF).mov_dir_imm(EA_HI, (xbase >> 8) & 0xFF)
        asm.label(lp)
        asm.mov_dptr(ro_lbl).mov_a_rn(2).movc_a_adptr()
        asm.mov_rn_a(4)
        emit_set_dptr_from_ea()
        asm.mov_a_rn(4).movx_dptr_a()
        asm.inc_dptr()
        asm.mov_a_dir(SFR_DPL).mov_dir_a(EA_LO)
        asm.mov_a_dir(SFR_DPH).mov_dir_a(EA_HI)
        asm.inc_rn(2)
        asm.djnz(3, lp)

    asm.ljmp(f"a64_{drv.entry_va:x}")

    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        asm.label(f"a64_{va:x}")

        if mn == "nop":
            asm.nop()
            continue
        if mn == "b":
            asm.ljmp(f"a64_{int(ops[0].imm):x}")
            continue
        if mn == "ret":
            # Return x0 in R0 (low), R1 (high), A (low)
            asm.mov_a_dir(vlo(0)).mov_rn_a(0)
            asm.mov_a_dir(vhi(0)).mov_rn_a(1)
            asm.mov_a_rn(0)
            asm.ret()
            continue
        if mn in ("adrp", "adr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            mapped = map_a64_va_to_xdata(int(ops[1].imm))
            sl = slot_of(rd)
            if sl is not None:
                asm.mov_dir_imm(vlo(sl), mapped & 0xFF).mov_dir_imm(vhi(sl), (mapped >> 8) & 0xFF)
            continue
        if mn in ("mov", "movz", "movn"):
            rd, _ = _a64_reg_info(ops[0].reg)
            src = ops[1]
            if src.type == A64.ARM64_OP_IMM:
                val = int(src.imm)
                if src.shift.type == A64.ARM64_SFT_LSL:
                    val <<= src.shift.value
                if mn == "movn":
                    val = (~val) & 0xFFFF
                else:
                    val &= 0xFFFF
                sl = slot_of(rd)
                if sl is not None:
                    asm.mov_dir_imm(vlo(sl), val & 0xFF).mov_dir_imm(vhi(sl), (val >> 8) & 0xFF)
            elif src.type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(src.reg)
                emit_load_v16_to_tmp(rs, TMP_LO, TMP_HI)
                emit_store_tmp_to_v16(rd, TMP_LO, TMP_HI)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported 8051 mov at 0x{va:x}")
            continue
        if mn in ("add", "sub"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            emit_load_v16_to_tmp(rn, TMP_LO, TMP_HI)
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                imm = int(op2.imm)
                if op2.shift.type == A64.ARM64_SFT_LSL:
                    imm <<= op2.shift.value
                imm &= 0xFFFF
                if mn == "add":
                    asm.clr_c().mov_a_dir(TMP_LO).add_a_imm(imm & 0xFF).mov_dir_a(TMP_LO)
                    asm.mov_a_dir(TMP_HI).addc_a_imm((imm >> 8) & 0xFF).mov_dir_a(TMP_HI)
                else:
                    asm.clr_c().mov_a_dir(TMP_LO).subb_a_imm(imm & 0xFF).mov_dir_a(TMP_LO)
                    asm.mov_a_dir(TMP_HI).subb_a_imm((imm >> 8) & 0xFF).mov_dir_a(TMP_HI)
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                emit_load_v16_to_tmp(rm, EA_LO, EA_HI)
                if mn == "add":
                    asm.clr_c().mov_a_dir(TMP_LO).add_a_dir(EA_LO).mov_dir_a(TMP_LO)
                    asm.mov_a_dir(TMP_HI).addc_a_dir(EA_HI).mov_dir_a(TMP_HI)
                else:
                    asm.clr_c().mov_a_dir(TMP_LO).subb_a_dir(EA_LO).mov_dir_a(TMP_LO)
                    asm.mov_a_dir(TMP_HI).subb_a_dir(EA_HI).mov_dir_a(TMP_HI)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported 8051 {mn} at 0x{va:x}")
            emit_store_tmp_to_v16(rd, TMP_LO, TMP_HI)
            continue
        if mn == "cmp":
            rn, _ = _a64_reg_info(ops[0].reg)
            emit_load_v16_to_tmp(rn, TMP_LO, TMP_HI)
            op1 = ops[1]
            if op1.type == A64.ARM64_OP_IMM:
                imm = int(op1.imm) & 0xFFFF
                asm.mov_dir_imm(EA_LO, imm & 0xFF).mov_dir_imm(EA_HI, (imm >> 8) & 0xFF)
            elif op1.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op1.reg)
                emit_load_v16_to_tmp(rm, EA_LO, EA_HI)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported 8051 cmp at 0x{va:x}")
            # Z = 1 iff (TMP_LO ^ EA_LO) | (TMP_HI ^ EA_HI) == 0
            ne_lbl = next_lbl("cmp_ne")
            end_lbl = next_lbl("cmp_end")
            asm.mov_a_dir(TMP_LO).xrl_a_dir(EA_LO).jnz(ne_lbl)
            asm.mov_a_dir(TMP_HI).xrl_a_dir(EA_HI).jnz(ne_lbl)
            asm.mov_dir_imm(FLAGS_Z, 1).sjmp(end_lbl)
            asm.label(ne_lbl).mov_dir_imm(FLAGS_Z, 0)
            asm.label(end_lbl)
            continue
        if mn in ("b.eq", "b.ne"):
            tgt = f"a64_{int(ops[0].imm):x}"
            skip = next_lbl("br_skip")
            asm.mov_a_dir(FLAGS_Z)
            if mn == "b.eq":
                asm.jz(skip)
            else:
                asm.jnz(skip)
            asm.ljmp(tgt)
            asm.label(skip)
            continue
        if mn in ("cbz", "cbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_load_v16_to_tmp(rt, TMP_LO, TMP_HI)
            tgt = f"a64_{int(ops[1].imm):x}"
            skip = next_lbl("cbz_skip")
            asm.mov_a_dir(TMP_LO).orl_a_dir(TMP_HI)
            if mn == "cbz":
                asm.jnz(skip)
            else:
                asm.jz(skip)
            asm.ljmp(tgt)
            asm.label(skip)
            continue
        if mn in ("ldrb", "ldurb"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea(ops[1])
            emit_set_dptr_from_ea()
            asm.movx_a_dptr()
            sl = slot_of(rt)
            if sl is not None:
                asm.mov_dir_a(vlo(sl)).mov_dir_imm(vhi(sl), 0)
            continue
        if mn in ("ldr", "ldur", "ldrh", "ldurh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea(ops[1])
            emit_set_dptr_from_ea()
            asm.movx_a_dptr().mov_dir_a(TMP_LO)
            asm.inc_dptr().movx_a_dptr().mov_dir_a(TMP_HI)
            emit_store_tmp_to_v16(rt, TMP_LO, TMP_HI)
            continue
        if mn in ("strb", "sturb"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea(ops[1])
            emit_set_dptr_from_ea()
            sl = slot_of(rt)
            if sl is None:
                asm.clr_a()
            else:
                asm.mov_a_dir(vlo(sl))
            asm.movx_dptr_a()
            continue
        if mn in ("str", "stur", "strh", "sturh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea(ops[1])
            emit_set_dptr_from_ea()
            emit_load_v16_to_tmp(rt, TMP_LO, TMP_HI)
            asm.mov_a_dir(TMP_LO).movx_dptr_a()
            asm.inc_dptr().mov_a_dir(TMP_HI).movx_dptr_a()
            continue

        raise _UnsupportedRecompileOp(f"Unsupported ARM64 op for 8051 at 0x{va:x}: {mn} {ins.op_str}")

    for _vlo, _vhi, _xbase, raw, ro_lbl in rodata_map:
        asm.label(ro_lbl).db(raw)

    body, labels = asm.finish()
    return package_mcs51_rom(body, entry_va=labels["mcs51_entry"])


def build_mcs51_8051_target(
    src: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
) -> Mcs51TargetAudit:
    """Recompile a driver into an authentic Intel 8051 `MCS51_ROM` image."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_source = _extract_source_driver_and_c(src)
    pfx = _sanitize_ident(drv_name, "mcs51")
    out_path = od / f"{pfx}_mcs51.8051"
    c_path = od / f"{pfx}_mcs51.c"
    c_path.write_text(c_source, encoding="utf-8")

    native_ok = False
    reason = ""
    errors: List[str] = []
    if drv is not None and drv.arch == "arm64":
        try:
            rom_bytes = _translate_arm64_to_mcs51(drv)
            native_ok = True
        except _UnsupportedRecompileOp as exc:
            reason = str(exc)
            rom_bytes = b""
    else:
        reason = f"source arch {src_arch!r} outside direct AArch64->8051 scope"
        rom_bytes = b""

    if not native_ok:
        stub = Mcs51Asm(origin=MCS51_ROM_HEADER_SIZE)
        stub.label("stub").mov_rn_imm(0, 0xFF).mov_rn_imm(1, 0xFF).mov_a_imm(0xFF).ret()
        body, lbls = stub.finish()
        rom_bytes = package_mcs51_rom(body, entry_va=lbls["stub"])

    try:
        parse_mcs51_rom(rom_bytes, name=out_path.name)
    except ValueError as exc:
        errors.append(str(exc))

    out_path.write_bytes(rom_bytes)
    note = (
        f"Native Intel 8051 machine code recompiled directly from {src_arch} into MCS51_ROM ({len(rom_bytes)} B)."
        if native_ok
        else f"Portable MCS51_ROM envelope + lifted C emitted ({reason})."
    )
    return Mcs51TargetAudit(
        path=str(out_path),
        target="mcs51_8051_rom",
        source_arch=src_arch,
        format="MCS51_ROM",
        size_bytes=len(rom_bytes),
        sha256=hashlib.sha256(rom_bytes).hexdigest(),
        native_mcs51_recompiled=native_ok,
        c_source_path=str(c_path),
        activation_note=note,
        valid=(len(errors) == 0),
        errors=errors,
    )


def _run_mcs51_ref_ne2k(drv: LoadedDriver, *, card_present: bool = True) -> Dict[str, Any]:
    nic = Dp8390DeviceModel(card_present=card_present)

    def mmio_r(addr: int) -> Optional[int]:
        if MCS51_XDATA_NE2K_BASE <= addr < MCS51_XDATA_NE2K_BASE + 16:
            return nic.read_reg(addr - MCS51_XDATA_NE2K_BASE)
        return None

    def mmio_w(addr: int, val: int) -> bool:
        if MCS51_XDATA_NE2K_BASE <= addr < MCS51_XDATA_NE2K_BASE + 16:
            nic.write_reg(addr - MCS51_XDATA_NE2K_BASE, val)
            return True
        return False

    cpu = Mcs51RefCPU(bytes(drv.image), mmio_read=mmio_r, mmio_write=mmio_w)
    tr = cpu.run(drv.entry_va)
    ret16 = tr["r"][0] | (tr["r"][1] << 8)
    return {
        "ret16": ret16,
        "a": tr["a"],
        "fault": tr["fault"],
        "insn_count": tr["insn_count"],
        "init_regs_match": nic.init_regs_match(),
        "tx_kicked": nic.tx_kicked,
        "tx_frames_raw": nic.tx_frames,
        "tx_frame_count": len(nic.tx_frames),
    }


def _run_mcs51_arm64_ne2k(lift: LiftResult, *, card_present: bool = True) -> Dict[str, Any]:
    pfx = lift.prefix
    upfx = pfx.upper()
    c_src = f'''#include <stdio.h>
#include <string.h>

{lift.c_source}

typedef struct dp8390_st {{
    int present;
    uint8_t regs[16];
    uint8_t sram[65536];
    uint16_t dma_addr;
    uint16_t dma_rem;
    int tx_kicked;
    int tx_count;
    uint8_t last_frame[1536];
    uint16_t last_len;
}} dp8390_st_t;

static uint32_t ne2k_mmio_r(janus_bus_t *bus, uint32_t addr, int width) {{
    (void)width;
    dp8390_st_t *d = (dp8390_st_t *)bus->user_ctx;
    if (!d->present) return 0xFFu;
    uint32_t off = (addr - 0xE000u) & 0x0Fu;
    if (off == 7u) return d->regs[7] & 0x7Fu;
    return d->regs[off];
}}

static void ne2k_mmio_w(janus_bus_t *bus, uint32_t addr, uint32_t val, int width) {{
    (void)width;
    dp8390_st_t *d = (dp8390_st_t *)bus->user_ctx;
    if (!d->present) return;
    uint32_t off = (addr - 0xE000u) & 0x0Fu;
    uint8_t b = (uint8_t)(val & 0xFFu);
    d->regs[off] = b;
    if (off == 0u) {{
        if ((b & 0x38u) == 0x10u) {{
            d->dma_addr = (uint16_t)(d->regs[8] | ((uint16_t)d->regs[9] << 8));
            d->dma_rem = (uint16_t)(d->regs[10] | ((uint16_t)d->regs[11] << 8));
        }}
        if ((b & 0x06u) == 0x06u) {{
            d->tx_kicked = 1;
            uint16_t ta = (uint16_t)((uint16_t)d->regs[4] << 8);
            uint16_t tl = (uint16_t)(d->regs[5] | ((uint16_t)d->regs[6] << 8));
            if (tl > 0u && tl <= 1536u && (uint32_t)ta + tl <= 65536u) {{
                memcpy(d->last_frame, &d->sram[ta], tl);
                d->last_len = tl;
                d->tx_count++;
            }}
        }}
    }} else if (off == 15u) {{
        if (d->dma_rem > 0u) {{
            d->sram[d->dma_addr++] = b;
            d->dma_rem--;
        }}
    }}
}}

int main(void) {{
    static uint8_t xdata_lo[0xE000];
    static dp8390_st_t dev;
    memset(xdata_lo, 0, sizeof(xdata_lo));
    memset(&dev, 0, sizeof(dev));
    dev.present = {1 if card_present else 0};

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &dev;
    bus.mmio_read = ne2k_mmio_r;
    bus.mmio_write = ne2k_mmio_w;
    janus_bus_map(&bus, 0x0000u, 0xE000u, xdata_lo, JANUS_MEM_RAM);
    janus_bus_map(&bus, 0xE000u, 16u, (uint8_t *)0, JANUS_MEM_MMIO);
    janus_bus_map(&bus, MCS51_CODE_BUS_BASE, {upfx}_IMAGE_SIZE, (uint8_t *){pfx}_image_bytes, JANUS_MEM_RO);

    janus_mcs51_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.sp = 0x07u;
    cpu.bus = &bus;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    uint16_t ret16 = (uint16_t)(cpu.r[0] | ((uint16_t)cpu.r[1] << 8));
    int init_ok = (dev.regs[1]==0x46 && dev.regs[2]==0x80 && dev.regs[3]==0x46
                   && dev.regs[12]==0x04 && dev.regs[13]==0x00 && dev.regs[14]==0x48);
    printf("META %u %u %u %u %d %d %d %u\\n",
           ret16, cpu.fault, bus.fault_count, bus.trap_count,
           init_ok, dev.tx_kicked, dev.tx_count, dev.last_len);
    printf("FRAME ");
    for (uint16_t i = 0; i < dev.last_len; ++i) printf("%02x", dev.last_frame[i]);
    printf("\\n");
    return 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_mcs51_arm64_") as td:
        bin_path = Path(td) / f"{pfx}_run"
        _compile_arm64_c(c_src, bin_path)
        out = _run_native_bin(bin_path)

    meta_line = [l for l in out.splitlines() if l.startswith("META ")][0].split()
    frame_line = [l for l in out.splitlines() if l.startswith("FRAME ")][0]
    hex_str = frame_line[len("FRAME "):].strip()
    return {
        "ret16": int(meta_line[1]),
        "fault": int(meta_line[2]),
        "bus_faults": int(meta_line[3]),
        "bus_traps": int(meta_line[4]),
        "init_regs_match": bool(int(meta_line[5])),
        "tx_kicked": bool(int(meta_line[6])),
        "tx_count": int(meta_line[7]),
        "tx_len": int(meta_line[8]),
        "tx_frame_raw": bytes.fromhex(hex_str) if hex_str else b"",
    }


# ============================================================================
# ============================================================================
# CPU ISA #26: TEXAS INSTRUMENTS TMS320 FIXED-POINT DSP
# (arch="tms320", format="TI_COFF_TMS320")
# ============================================================================
# ============================================================================

TI_COFF2_MAGIC = 0x0099
TI_COFF_TARGET_TMS320C2X = 0x0092
TI_COFF_OPTHDR_MAGIC = 0x0108
TMS320_RET_SENTINEL = 0xFFFF
TMS320_DATA_WORD_BASE = 0x2000
TMS320_IO_BUS_BASE = 0x00020000

TMS320_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x32, 0x0C, 0x25])
TMS320_ARP_SENTINEL = b"JANUS-TMS320-ULTRASOUND!"
assert len(TMS320_ARP_SENTINEL) == 24

# Medical Ultrasound Doppler I/Q Echo Samples & Matched FIR Filter Coefficients
TMS320_DOPPLER_SAMPLES: Tuple[int, ...] = (120, -45, 210, -80, 165, -30, 95, -50)
TMS320_DOPPLER_COEFFS: Tuple[int, ...] = (3, -2, 5, -4, 4, -2, 2, -1)
TMS320_DOPPLER_EXPECTED_MAC: int = sum(s * c for s, c in zip(TMS320_DOPPLER_SAMPLES, TMS320_DOPPLER_COEFFS))
TMS320_DOPPLER_EXPECTED_ENVELOPE: int = abs(TMS320_DOPPLER_EXPECTED_MAC) >> 1  # 2780 >> 1 = 1390
TMS320_DOPPLER_RESULT_WORD_ADDR = 0x2040
TMS320_DOPPLER_ENVELOPE_WORD_ADDR = 0x2041

TMS320_RUNTIME_C = r'''#ifndef JANUS_TMS320_RUNTIME_DEFINED
#define JANUS_TMS320_RUNTIME_DEFINED

#define TMS320_RET_SENTINEL 0xFFFFu
#define TMS320_IO_BUS_BASE  0x00020000u

typedef struct janus_tms320_cpu janus_tms320_cpu_t;
typedef void (*janus_tms320_import_fn)(janus_tms320_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_tms320_cpu {
    int32_t acc;
    int32_t p;
    int16_t t;
    uint16_t ar[8];
    uint16_t arp;
    uint16_t sp;
    uint16_t pc;
    uint16_t st0;
    uint16_t stack[16];
    janus_bus_t *bus;
    janus_tms320_import_fn on_import;
    uint64_t block_count;
    uint64_t insn_count;
    uint32_t fault;
    uint32_t halt_flag;
};

JANUS_INLINE uint16_t tms320_dmem_r16(janus_tms320_cpu_t *c, uint16_t waddr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint16_t v = janus_mem_r16(c->bus, (uint32_t)waddr * 2u);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE void tms320_dmem_w16(janus_tms320_cpu_t *c, uint16_t waddr, uint16_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    janus_mem_w16(c->bus, (uint32_t)waddr * 2u, val);
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE uint16_t tms320_ind_addr(janus_tms320_cpu_t *c, uint8_t ind) {
    uint16_t idx = (uint16_t)(c->arp & 7u);
    uint16_t addr = c->ar[idx];
    if (ind & 0x20u) c->ar[idx] = (uint16_t)(c->ar[idx] + 1u);
    else if (ind & 0x10u) c->ar[idx] = (uint16_t)(c->ar[idx] - 1u);
    if (ind & 0x08u) c->arp = (uint16_t)(ind & 7u);
    return addr;
}

JANUS_INLINE uint16_t tms320_port_in(janus_tms320_cpu_t *c, uint16_t port) {
    if (!c->bus) { c->fault++; return 0u; }
    if (c->bus->port_in) return (uint16_t)(c->bus->port_in(c->bus, port, 1) & 0xFFFFu);
    uint32_t before = c->bus->fault_count;
    uint8_t v = janus_mem_r8(c->bus, TMS320_IO_BUS_BASE + (uint32_t)port);
    if (c->bus->fault_count != before) c->fault++;
    return (uint16_t)v;
}

JANUS_INLINE void tms320_port_out(janus_tms320_cpu_t *c, uint16_t port, uint16_t val) {
    if (!c->bus) { c->fault++; return; }
    if (c->bus->port_out) { c->bus->port_out(c->bus, port, (uint32_t)(val & 0xFFu), 1); return; }
    uint32_t before = c->bus->fault_count;
    janus_mem_w8(c->bus, TMS320_IO_BUS_BASE + (uint32_t)port, (uint8_t)(val & 0xFFu));
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE void tms320_push(janus_tms320_cpu_t *c, uint16_t ret_pc) {
    if (c->sp >= 16u) { c->fault++; c->halt_flag = 1u; return; }
    c->stack[c->sp++] = ret_pc;
}

JANUS_INLINE uint16_t tms320_pop(janus_tms320_cpu_t *c) {
    if (c->sp == 0u) return TMS320_RET_SENTINEL;
    return c->stack[--c->sp];
}

JANUS_INLINE int32_t tms320_sfr(int32_t v) {
    if (v < 0) return (int32_t)(~((~(uint32_t)v) >> 1));
    return (int32_t)((uint32_t)v >> 1);
}

JANUS_INLINE int32_t tms320_abs32(int32_t v) {
    if (v < 0) return (int32_t)(0u - (uint32_t)v);
    return v;
}

#endif /* JANUS_TMS320_RUNTIME_DEFINED */
'''


@dataclass
class DecodedTms320Insn:
    address: int     # 16-bit word address
    size_words: int  # 1 or 2 words
    raw: bytes
    mnemonic: str
    op_str: str
    word0: int
    word1: Optional[int] = None
    reg: Optional[int] = None
    imm: Optional[int] = None
    ind: Optional[int] = None
    target: Optional[int] = None


def _fmt_tms320_ind(ind: int) -> str:
    base = "*+" if (ind & 0x20) else ("*-" if (ind & 0x10) else "*")
    if ind & 0x08:
        return f"{base}, AR{ind & 7}"
    return base


def decode_tms320_insn(code: Union[bytes, bytearray], wpc: int, base_word: int = 0) -> DecodedTms320Insn:
    """Decode one authentic TI TMS320C2x/C5x instruction at word address `wpc`. Fail-closed on unknown opcodes."""
    boff = (wpc - base_word) * 2
    if boff < 0 or boff + 2 > len(code):
        raise UnsupportedInstructionError(f"TMS320 PC 0x{wpc:04X} out of .text bounds")
    w0 = struct.unpack_from("<H", code, boff)[0]

    def need2() -> Tuple[int, bytes]:
        if boff + 4 > len(code):
            raise UnsupportedInstructionError(f"TMS320 truncated 2-word op 0x{w0:04X} at 0x{wpc:04X}")
        w1 = struct.unpack_from("<H", code, boff + 2)[0]
        return w1, bytes(code[boff : boff + 4])

    raw1 = bytes(code[boff : boff + 2])
    hi = (w0 >> 8) & 0xFF
    lo = w0 & 0xFF

    if w0 == 0x5500:
        return DecodedTms320Insn(wpc, 1, raw1, "NOP", "", w0)
    if 0x5588 <= w0 <= 0x558F:
        n = w0 & 7
        return DecodedTms320Insn(wpc, 1, raw1, "LARP", f"{n}", w0, reg=n)
    if w0 == 0xEF00:
        return DecodedTms320Insn(wpc, 1, raw1, "RET", "", w0)
    if w0 == 0xCA00:
        return DecodedTms320Insn(wpc, 1, raw1, "ZAC", "", w0, imm=0)
    if 0xCA01 <= w0 <= 0xCAFF:
        return DecodedTms320Insn(wpc, 1, raw1, "LACK", f"#0x{lo:02X}", w0, imm=lo)
    if 0xC000 <= w0 <= 0xC7FF:
        ar = (w0 >> 8) & 7
        return DecodedTms320Insn(wpc, 1, raw1, "LARK", f"AR{ar}, #0x{lo:02X}", w0, reg=ar, imm=lo)
    if 0xCC00 <= w0 <= 0xCCFF:
        return DecodedTms320Insn(wpc, 1, raw1, "ADDK", f"#0x{lo:02X}", w0, imm=lo)
    if 0xCD00 <= w0 <= 0xCDFF:
        return DecodedTms320Insn(wpc, 1, raw1, "SUBK", f"#0x{lo:02X}", w0, imm=lo)
    if w0 == 0xCE14:
        return DecodedTms320Insn(wpc, 1, raw1, "PAC", "", w0)
    if w0 == 0xCE15:
        return DecodedTms320Insn(wpc, 1, raw1, "APAC", "", w0)
    if w0 == 0xCE16:
        return DecodedTms320Insn(wpc, 1, raw1, "SPAC", "", w0)
    if w0 == 0xCE18:
        return DecodedTms320Insn(wpc, 1, raw1, "SFL", "", w0)
    if w0 == 0xCE19:
        return DecodedTms320Insn(wpc, 1, raw1, "SFR", "", w0)
    if w0 == 0xCE1B:
        return DecodedTms320Insn(wpc, 1, raw1, "ABS", "", w0)

    # Indirect memory ops (bit 7 of low byte set)
    if (lo & 0x80) != 0:
        if hi == 0x60:
            return DecodedTms320Insn(wpc, 1, raw1, "SACL", _fmt_tms320_ind(lo), w0, ind=lo)
        if hi == 0x68:
            return DecodedTms320Insn(wpc, 1, raw1, "SACH", _fmt_tms320_ind(lo), w0, ind=lo)
        if hi == 0x20:
            return DecodedTms320Insn(wpc, 1, raw1, "LACL", _fmt_tms320_ind(lo), w0, ind=lo)
        if hi == 0x21:
            return DecodedTms320Insn(wpc, 1, raw1, "LAC", _fmt_tms320_ind(lo), w0, ind=lo)
        if hi == 0x00:
            return DecodedTms320Insn(wpc, 1, raw1, "ADD", _fmt_tms320_ind(lo), w0, ind=lo)
        if hi == 0x10:
            return DecodedTms320Insn(wpc, 1, raw1, "SUB", _fmt_tms320_ind(lo), w0, ind=lo)
        if hi == 0x3C:
            return DecodedTms320Insn(wpc, 1, raw1, "LT", _fmt_tms320_ind(lo), w0, ind=lo)
        if hi == 0x38:
            return DecodedTms320Insn(wpc, 1, raw1, "MPY", _fmt_tms320_ind(lo), w0, ind=lo)
        if 0x30 <= hi <= 0x37:
            ar = hi & 7
            return DecodedTms320Insn(wpc, 1, raw1, "LAR", f"AR{ar}, {_fmt_tms320_ind(lo)}", w0, reg=ar, ind=lo)
        if 0x70 <= hi <= 0x77:
            ar = hi & 7
            return DecodedTms320Insn(wpc, 1, raw1, "SAR", f"AR{ar}, {_fmt_tms320_ind(lo)}", w0, reg=ar, ind=lo)
        if hi == 0xE1:
            return DecodedTms320Insn(wpc, 1, raw1, "OUT_IND", _fmt_tms320_ind(lo), w0, ind=lo)
        if hi == 0x81:
            return DecodedTms320Insn(wpc, 1, raw1, "IN_IND", _fmt_tms320_ind(lo), w0, ind=lo)

    # Port I/O direct (1 word)
    if 0xE000 <= w0 <= 0xE0FF:
        return DecodedTms320Insn(wpc, 1, raw1, "OUT", f"0x{lo:02X}", w0, imm=lo)
    if 0x8000 <= w0 <= 0x80FF:
        return DecodedTms320Insn(wpc, 1, raw1, "IN", f"0x{lo:02X}", w0, imm=lo)

    # 2-word immediate & branch instructions
    if (w0 & 0xF8FF) == 0xD000:
        ar = (w0 >> 8) & 7
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "LRLK", f"AR{ar}, #0x{w1:04X}", w0, word1=w1, reg=ar, imm=w1)
    if w0 == 0xD001:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "LALK", f"#0x{w1:04X}", w0, word1=w1, imm=w1)
    if w0 == 0xD002:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "ADLK", f"#0x{w1:04X}", w0, word1=w1, imm=w1)
    if w0 == 0xD003:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "SBLK", f"#0x{w1:04X}", w0, word1=w1, imm=w1)
    if w0 == 0xD004:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "ANDK", f"#0x{w1:04X}", w0, word1=w1, imm=w1)
    if w0 == 0xD005:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "ORK", f"#0x{w1:04X}", w0, word1=w1, imm=w1)
    if w0 == 0xD006:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "XORK", f"#0x{w1:04X}", w0, word1=w1, imm=w1)
    if w0 == 0xFF80:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "B", f"0x{w1:04X}", w0, word1=w1, target=w1)
    if w0 == 0xF680:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "BZ", f"0x{w1:04X}", w0, word1=w1, target=w1)
    if w0 == 0xF580:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "BNZ", f"0x{w1:04X}", w0, word1=w1, target=w1)
    if w0 == 0xF480:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "BGEZ", f"0x{w1:04X}", w0, word1=w1, target=w1)
    if w0 == 0xF380:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "BLZ", f"0x{w1:04X}", w0, word1=w1, target=w1)
    if w0 == 0xFE80:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "CALL", f"0x{w1:04X}", w0, word1=w1, target=w1)
    if w0 == 0xFB80:
        w1, raw2 = need2()
        return DecodedTms320Insn(wpc, 2, raw2, "BANZ", f"0x{w1:04X}", w0, word1=w1, target=w1)

    raise UnsupportedInstructionError(
        f"Unsupported TI TMS320 opcode 0x{w0:04X} at word 0x{wpc:04X}"
    )


def discover_tms320_blocks(
    drv: LoadedDriver,
    extra_seeds: Optional[Sequence[int]] = None,
    *,
    strict: bool = True,
) -> Tuple[Dict[int, List[DecodedTms320Insn]], List[str]]:
    """Recursive-descent basic-block discovery for TI TMS320."""
    text_sec = next((s for s in drv.sections if s.executable), None)
    if text_sec is None:
        raise UnsupportedInstructionError(f"No executable .text section in TMS320 driver {drv.name!r}")
    base_word = text_sec.vaddr // 2
    end_word = base_word + text_sec.vsize // 2
    code_bytes = drv.image[text_sec.vaddr : text_sec.vaddr + text_sec.vsize]

    seeds: Set[int] = {drv.entry_va}
    if extra_seeds:
        seeds.update(extra_seeds)

    insns_by_pc: Dict[int, DecodedTms320Insn] = {}
    block_starts: Set[int] = set(seeds)
    work: List[int] = list(seeds)
    unsupported: List[str] = []

    while work:
        wpc = work.pop()
        while base_word <= wpc < end_word and wpc not in insns_by_pc:
            try:
                ins = decode_tms320_insn(code_bytes, wpc, base_word=base_word)
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                break
            insns_by_pc[wpc] = ins
            nxt = (wpc + ins.size_words) & 0xFFFF
            mn = ins.mnemonic
            if mn == "B":
                assert ins.target is not None
                block_starts.add(ins.target)
                work.append(ins.target)
                break
            if mn == "CALL":
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            if mn == "RET":
                break
            if mn in ("BZ", "BNZ", "BGEZ", "BLZ", "BANZ"):
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            wpc = nxt

    blocks: Dict[int, List[DecodedTms320Insn]] = {}
    for start in sorted(block_starts):
        if start not in insns_by_pc:
            continue
        cur = start
        blk: List[DecodedTms320Insn] = []
        while cur in insns_by_pc:
            if cur != start and cur in block_starts:
                break
            ins = insns_by_pc[cur]
            blk.append(ins)
            if ins.mnemonic in ("B", "CALL", "RET", "BZ", "BNZ", "BGEZ", "BLZ", "BANZ"):
                break
            cur = (cur + ins.size_words) & 0xFFFF
        if blk:
            blocks[start] = blk
    return blocks, unsupported


def lift_tms320_driver(
    drv: LoadedDriver,
    *,
    prefix: str = "tms320_drv",
    extra_seeds: Optional[Sequence[int]] = None,
    strict: bool = True,
) -> LiftResult:
    """Lift a TI TMS320 `LoadedDriver` into portable, inspectable C."""
    pfx = _sanitize_ident(prefix, "tms320")
    upfx = pfx.upper()
    blocks, unsupported = discover_tms320_blocks(drv, extra_seeds=extra_seeds, strict=strict)
    if not blocks:
        raise UnsupportedInstructionError(f"No reachable TMS320 basic blocks discovered in {drv.name!r}")

    data_sec = next((s for s in drv.sections if not s.executable), None)
    data_bytes = (
        bytes(drv.image[data_sec.vaddr : data_sec.vaddr + data_sec.vsize])
        if data_sec is not None and data_sec.vsize > 0
        else b""
    )
    data_byte_base = data_sec.vaddr if data_sec is not None else (TMS320_DATA_WORD_BASE * 2)

    def bb_name(va: int) -> str:
        return f"{pfx}_bb_{va:04x}"

    def jump_expr(va: int) -> str:
        if va in blocks:
            return f"JANUS_MUSTTAIL return {bb_name(va)}(c);"
        return f"{{ c->pc = 0x{va:04X}u; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}"

    img_bytes = bytes(drv.image) if drv.image else b"\x00"
    lines: List[str] = [
        RUNTIME_HEADER,
        TMS320_RUNTIME_C,
        f"/* Lifted TI TMS320 Fixed-Point DSP Driver: {drv.name} (sha256={drv.sha256[:16]}) */",
        f"#define {upfx}_IMAGE_BASE     0x{drv.image_base:08X}u",
        f"#define {upfx}_IMAGE_SIZE     {len(img_bytes)}u",
        f"#define {upfx}_ENTRY_VA       0x{drv.entry_va:04X}u",
        f"#define {upfx}_DATA_BYTE_BASE 0x{data_byte_base:08X}u",
        f"#define {upfx}_DATA_BYTE_SIZE {len(data_bytes)}u",
        f"static const uint8_t {pfx}_image_bytes[{len(img_bytes)}] = {{",
    ]
    for i in range(0, len(img_bytes), 16):
        chunk = img_bytes[i : i + 16]
        lines.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    lines.append("};")
    lines.append(f"static const uint8_t {pfx}_data_init[{max(1, len(data_bytes))}] = {{")
    if data_bytes:
        for i in range(0, len(data_bytes), 16):
            chunk = data_bytes[i : i + 16]
            lines.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    else:
        lines.append("    0x00u,")
    lines.append("};")
    lines.append("")
    lines.append(f"static void {pfx}_dispatch(janus_tms320_cpu_t *c);")
    for va in sorted(blocks.keys()):
        lines.append(f"static void {bb_name(va)}(janus_tms320_cpu_t *c);")
    lines.append("")

    total_insns = 0
    for va in sorted(blocks.keys()):
        blk = blocks[va]
        total_insns += len(blk)
        lines.append(f"static void {bb_name(va)}(janus_tms320_cpu_t *c) {{")
        lines.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            lines.append(f"    /* 0x{ins.address:04X}: {ins.raw.hex():<8s} {ins.mnemonic} {ins.op_str} */")
            lines.append(f"    c->pc = 0x{ins.address:04X}u; c->insn_count++;")
            mn = ins.mnemonic
            nxt = (ins.address + ins.size_words) & 0xFFFF

            if mn == "NOP":
                lines.append("    (void)0;")
            elif mn == "LARP":
                lines.append(f"    c->arp = {ins.reg}u;")
            elif mn == "ZAC":
                lines.append("    c->acc = 0;")
            elif mn == "LACK":
                lines.append(f"    c->acc = (int32_t)0x{ins.imm:02X}u;")
            elif mn == "LARK":
                lines.append(f"    c->ar[{ins.reg}] = 0x{ins.imm:04X}u;")
            elif mn == "LRLK":
                lines.append(f"    c->ar[{ins.reg}] = 0x{ins.imm:04X}u;")
            elif mn == "LALK":
                lines.append(f"    c->acc = (int32_t)0x{ins.imm:04X}u;")
            elif mn == "ADDK":
                lines.append(f"    c->acc = (int32_t)((uint32_t)c->acc + 0x{ins.imm:02X}u);")
            elif mn == "SUBK":
                lines.append(f"    c->acc = (int32_t)((uint32_t)c->acc - 0x{ins.imm:02X}u);")
            elif mn == "ADLK":
                lines.append(f"    c->acc = (int32_t)((uint32_t)c->acc + 0x{ins.imm:04X}u);")
            elif mn == "SBLK":
                lines.append(f"    c->acc = (int32_t)((uint32_t)c->acc - 0x{ins.imm:04X}u);")
            elif mn == "ANDK":
                lines.append(f"    c->acc = (int32_t)((uint32_t)c->acc & 0x{ins.imm:04X}u);")
            elif mn == "ORK":
                lines.append(f"    c->acc = (int32_t)((uint32_t)c->acc | 0x{ins.imm:04X}u);")
            elif mn == "XORK":
                lines.append(f"    c->acc = (int32_t)((uint32_t)c->acc ^ 0x{ins.imm:04X}u);")
            elif mn == "PAC":
                lines.append("    c->acc = c->p;")
            elif mn == "APAC":
                lines.append("    c->acc = (int32_t)((uint32_t)c->acc + (uint32_t)c->p);")
            elif mn == "SPAC":
                lines.append("    c->acc = (int32_t)((uint32_t)c->acc - (uint32_t)c->p);")
            elif mn == "SFL":
                lines.append("    c->acc = (int32_t)((uint32_t)c->acc << 1);")
            elif mn == "SFR":
                lines.append("    c->acc = tms320_sfr(c->acc);")
            elif mn == "ABS":
                lines.append("    c->acc = tms320_abs32(c->acc);")
            elif mn == "SACL":
                lines.append(f"    tms320_dmem_w16(c, tms320_ind_addr(c, 0x{ins.ind:02X}u), (uint16_t)((uint32_t)c->acc & 0xFFFFu));")
            elif mn == "SACH":
                lines.append(f"    tms320_dmem_w16(c, tms320_ind_addr(c, 0x{ins.ind:02X}u), (uint16_t)(((uint32_t)c->acc >> 16) & 0xFFFFu));")
            elif mn == "LACL":
                lines.append(f"    c->acc = (int32_t)(uint32_t)tms320_dmem_r16(c, tms320_ind_addr(c, 0x{ins.ind:02X}u));")
            elif mn == "LAC":
                lines.append(f"    c->acc = (int32_t)(int16_t)tms320_dmem_r16(c, tms320_ind_addr(c, 0x{ins.ind:02X}u));")
            elif mn == "ADD":
                lines.append(f"    c->acc = (int32_t)((uint32_t)c->acc + (uint32_t)(int32_t)(int16_t)tms320_dmem_r16(c, tms320_ind_addr(c, 0x{ins.ind:02X}u)));")
            elif mn == "SUB":
                lines.append(f"    c->acc = (int32_t)((uint32_t)c->acc - (uint32_t)(int32_t)(int16_t)tms320_dmem_r16(c, tms320_ind_addr(c, 0x{ins.ind:02X}u)));")
            elif mn == "LT":
                lines.append(f"    c->t = (int16_t)tms320_dmem_r16(c, tms320_ind_addr(c, 0x{ins.ind:02X}u));")
            elif mn == "MPY":
                lines.append(f"    c->p = (int32_t)c->t * (int32_t)(int16_t)tms320_dmem_r16(c, tms320_ind_addr(c, 0x{ins.ind:02X}u));")
            elif mn == "LAR":
                lines.append(f"    c->ar[{ins.reg}] = tms320_dmem_r16(c, tms320_ind_addr(c, 0x{ins.ind:02X}u));")
            elif mn == "SAR":
                lines.append(f"    tms320_dmem_w16(c, tms320_ind_addr(c, 0x{ins.ind:02X}u), c->ar[{ins.reg}]);")
            elif mn == "OUT":
                lines.append(f"    tms320_port_out(c, 0x{ins.imm:02X}u, (uint16_t)((uint32_t)c->acc & 0xFFFFu));")
            elif mn == "IN":
                lines.append(f"    c->acc = (int32_t)(uint32_t)tms320_port_in(c, 0x{ins.imm:02X}u);")
            elif mn == "OUT_IND":
                lines.append(f"    tms320_port_out(c, tms320_ind_addr(c, 0x{ins.ind:02X}u), (uint16_t)((uint32_t)c->acc & 0xFFFFu));")
            elif mn == "IN_IND":
                lines.append(f"    c->acc = (int32_t)(uint32_t)tms320_port_in(c, tms320_ind_addr(c, 0x{ins.ind:02X}u));")
            elif mn == "B":
                assert ins.target is not None
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "BZ":
                assert ins.target is not None
                lines.append(f"    if (c->acc == 0) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "BNZ":
                assert ins.target is not None
                lines.append(f"    if (c->acc != 0) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "BGEZ":
                assert ins.target is not None
                lines.append(f"    if (c->acc >= 0) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "BLZ":
                assert ins.target is not None
                lines.append(f"    if (c->acc < 0) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "BANZ":
                assert ins.target is not None
                lines.append("    { uint16_t cur_ar = c->ar[c->arp & 7u];")
                lines.append("      c->ar[c->arp & 7u] = (uint16_t)(cur_ar - 1u);")
                lines.append(f"      if (cur_ar != 0u) {{ {jump_expr(ins.target)} }} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "CALL":
                assert ins.target is not None
                lines.append(f"    tms320_push(c, 0x{nxt:04X}u);")
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "RET":
                lines.append("    { uint16_t ret_pc = tms320_pop(c);")
                lines.append("      if (ret_pc == TMS320_RET_SENTINEL) return;")
                lines.append(f"      c->pc = ret_pc; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}")
                terminated = True
            else:
                raise UnsupportedInstructionError(f"TMS320 lifter unhandled {mn} at 0x{ins.address:04X}")

        if not terminated:
            fall = (blk[-1].address + blk[-1].size_words) & 0xFFFF
            lines.append(f"    {jump_expr(fall)}")
        lines.append("}")
        lines.append("")

    lines.append(f"static void {pfx}_dispatch(janus_tms320_cpu_t *c) {{")
    lines.append("    uint16_t target = c->pc;")
    lines.append("    if (target == TMS320_RET_SENTINEL) return;")
    lines.append("    switch (target) {")
    for va in sorted(blocks.keys()):
        lines.append(f"    case 0x{va:04X}u: JANUS_MUSTTAIL return {bb_name(va)}(c);")
    lines.append("    default:")
    lines.append("        c->fault++;")
    lines.append("        c->halt_flag = 1u;")
    lines.append("        if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    lines.append("        return;")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append(f"static void {pfx}_call(janus_tms320_cpu_t *c, uint16_t entry_va) {{")
    lines.append("    tms320_push(c, TMS320_RET_SENTINEL);")
    lines.append(f"    c->pc = entry_va; {pfx}_dispatch(c);")
    lines.append("}")

    return LiftResult(
        c_source="\n".join(lines) + "\n",
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="tms320",
        entry_va=drv.entry_va,
        block_count=len(blocks),
        insn_count=total_insns,
        discovered_vas=sorted(blocks.keys()),
        import_names=[],
        vmm_services=[],
        unsupported=unsupported,
    )


class Tms320Asm:
    """Clean-room two-pass TI TMS320C2x/C5x assembler (word-addressed, little-endian)."""

    IND_STAR = 0x80
    IND_INC = 0xA0
    IND_DEC = 0x90

    def __init__(self, origin_word: int = 0) -> None:
        self.origin = origin_word
        self.words: List[int] = []
        self.labels: Dict[str, int] = {}
        self._fixups: List[Tuple[int, str]] = []

    @property
    def pc(self) -> int:
        return self.origin + len(self.words)

    def label(self, name: str) -> "Tms320Asm":
        if name in self.labels:
            raise ValueError(f"Duplicate TMS320 label: {name}")
        self.labels[name] = self.pc
        return self

    def _w(self, w: int) -> None:
        self.words.append(w & 0xFFFF)

    def _ind_byte(self, mode: str, next_arp: Optional[int] = None) -> int:
        if mode == "*":
            b = self.IND_STAR
        elif mode == "*+":
            b = self.IND_INC
        elif mode == "*-":
            b = self.IND_DEC
        else:
            raise ValueError(f"Invalid TMS320 indirect mode: {mode!r}")
        if next_arp is not None:
            assert 0 <= next_arp <= 7
            b |= 0x08 | next_arp
        return b

    def nop(self) -> "Tms320Asm":
        self._w(0x5500)
        return self

    def ret(self) -> "Tms320Asm":
        self._w(0xEF00)
        return self

    def zac(self) -> "Tms320Asm":
        self._w(0xCA00)
        return self

    def lack(self, imm8: int) -> "Tms320Asm":
        self._w(0xCA00 | (imm8 & 0xFF))
        return self

    def lark(self, ar: int, imm8: int) -> "Tms320Asm":
        assert 0 <= ar <= 7
        self._w(0xC000 | (ar << 8) | (imm8 & 0xFF))
        return self

    def lrlk(self, ar: int, imm16: int) -> "Tms320Asm":
        assert 0 <= ar <= 7
        self._w(0xD000 | (ar << 8))
        self._w(imm16)
        return self

    def larp(self, n: int) -> "Tms320Asm":
        assert 0 <= n <= 7
        self._w(0x5588 | n)
        return self

    def lalk(self, imm16: int) -> "Tms320Asm":
        self._w(0xD001)
        self._w(imm16)
        return self

    def adlk(self, imm16: int) -> "Tms320Asm":
        self._w(0xD002)
        self._w(imm16)
        return self

    def sblk(self, imm16: int) -> "Tms320Asm":
        self._w(0xD003)
        self._w(imm16)
        return self

    def andk(self, imm16: int) -> "Tms320Asm":
        self._w(0xD004)
        self._w(imm16)
        return self

    def ork(self, imm16: int) -> "Tms320Asm":
        self._w(0xD005)
        self._w(imm16)
        return self

    def xork(self, imm16: int) -> "Tms320Asm":
        self._w(0xD006)
        self._w(imm16)
        return self

    def addk(self, imm8: int) -> "Tms320Asm":
        self._w(0xCC00 | (imm8 & 0xFF))
        return self

    def subk(self, imm8: int) -> "Tms320Asm":
        self._w(0xCD00 | (imm8 & 0xFF))
        return self

    def pac(self) -> "Tms320Asm":
        self._w(0xCE14)
        return self

    def apac(self) -> "Tms320Asm":
        self._w(0xCE15)
        return self

    def spac(self) -> "Tms320Asm":
        self._w(0xCE16)
        return self

    def sfl(self) -> "Tms320Asm":
        self._w(0xCE18)
        return self

    def sfr(self) -> "Tms320Asm":
        self._w(0xCE19)
        return self

    def abs_(self) -> "Tms320Asm":
        self._w(0xCE1B)
        return self

    def sacl(self, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        self._w(0x6000 | self._ind_byte(mode, next_arp))
        return self

    def sach(self, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        self._w(0x6800 | self._ind_byte(mode, next_arp))
        return self

    def lacl(self, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        self._w(0x2000 | self._ind_byte(mode, next_arp))
        return self

    def lac(self, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        self._w(0x2100 | self._ind_byte(mode, next_arp))
        return self

    def add(self, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        self._w(0x0000 | self._ind_byte(mode, next_arp))
        return self

    def sub(self, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        self._w(0x1000 | self._ind_byte(mode, next_arp))
        return self

    def lt(self, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        self._w(0x3C00 | self._ind_byte(mode, next_arp))
        return self

    def mpy(self, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        self._w(0x3800 | self._ind_byte(mode, next_arp))
        return self

    def lar(self, ar: int, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        assert 0 <= ar <= 7
        self._w(0x3000 | (ar << 8) | self._ind_byte(mode, next_arp))
        return self

    def sar(self, ar: int, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        assert 0 <= ar <= 7
        self._w(0x7000 | (ar << 8) | self._ind_byte(mode, next_arp))
        return self

    def out_port(self, port: int) -> "Tms320Asm":
        self._w(0xE000 | (port & 0xFF))
        return self

    def in_port(self, port: int) -> "Tms320Asm":
        self._w(0x8000 | (port & 0xFF))
        return self

    def out_ind(self, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        self._w(0xE100 | self._ind_byte(mode, next_arp))
        return self

    def in_ind(self, mode: str = "*", next_arp: Optional[int] = None) -> "Tms320Asm":
        self._w(0x8100 | self._ind_byte(mode, next_arp))
        return self

    def _emit_br(self, op: int, target: Union[int, str]) -> "Tms320Asm":
        self._w(op)
        if isinstance(target, str):
            self._fixups.append((len(self.words), target))
            self._w(0)
        else:
            self._w(target)
        return self

    def b(self, target: Union[int, str]) -> "Tms320Asm":
        return self._emit_br(0xFF80, target)

    def bz(self, target: Union[int, str]) -> "Tms320Asm":
        return self._emit_br(0xF680, target)

    def bnz(self, target: Union[int, str]) -> "Tms320Asm":
        return self._emit_br(0xF580, target)

    def bgez(self, target: Union[int, str]) -> "Tms320Asm":
        return self._emit_br(0xF480, target)

    def blz(self, target: Union[int, str]) -> "Tms320Asm":
        return self._emit_br(0xF380, target)

    def banz(self, target: Union[int, str]) -> "Tms320Asm":
        return self._emit_br(0xFB80, target)

    def call(self, target: Union[int, str]) -> "Tms320Asm":
        return self._emit_br(0xFE80, target)

    def finish(self) -> Tuple[bytes, Dict[str, int]]:
        words = list(self.words)
        for idx, lbl in self._fixups:
            if lbl not in self.labels:
                raise ValueError(f"Unresolved TMS320 label: {lbl}")
            words[idx] = self.labels[lbl] & 0xFFFF
        raw = b"".join(struct.pack("<H", w) for w in words)
        return raw, dict(self.labels)


def _i32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if (v & 0x80000000) else v


def _i16(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if (v & 0x8000) else v


class Tms320RefCPU:
    """Independent pure-Python TI TMS320C2x/C5x reference CPU."""

    def __init__(
        self,
        text_bytes: bytes,
        *,
        data_words: Optional[Dict[int, int]] = None,
        port_in: Optional[Callable[[int], int]] = None,
        port_out: Optional[Callable[[int, int], None]] = None,
    ) -> None:
        self.text = bytes(text_bytes)
        self.dmem = [0] * 0x10000
        if data_words:
            for k, v in data_words.items():
                self.dmem[k & 0xFFFF] = v & 0xFFFF
        self.port_in_cb = port_in
        self.port_out_cb = port_out
        self.acc = 0
        self.p = 0
        self.t = 0
        self.ar = [0] * 8
        self.arp = 0
        self.sp = 0
        self.pc = 0
        self.st0 = 0
        self.stack: List[int] = []
        self.insn_count = 0
        self.fault = 0

    def _ind(self, ind: int) -> int:
        idx = self.arp & 7
        addr = self.ar[idx]
        if ind & 0x20:
            self.ar[idx] = (self.ar[idx] + 1) & 0xFFFF
        elif ind & 0x10:
            self.ar[idx] = (self.ar[idx] - 1) & 0xFFFF
        if ind & 0x08:
            self.arp = ind & 7
        return addr

    def run(self, entry_va: int, *, max_steps: int = 200000) -> Dict[str, Any]:
        self.stack = [TMS320_RET_SENTINEL]
        self.sp = 1
        self.pc = entry_va & 0xFFFF
        for _ in range(max_steps):
            ins = decode_tms320_insn(self.text, self.pc, base_word=0)
            self.insn_count += 1
            mn = ins.mnemonic
            nxt = (self.pc + ins.size_words) & 0xFFFF

            if mn == "NOP":
                self.pc = nxt
            elif mn == "LARP":
                assert ins.reg is not None
                self.arp = ins.reg
                self.pc = nxt
            elif mn == "ZAC":
                self.acc = 0
                self.pc = nxt
            elif mn == "LACK":
                assert ins.imm is not None
                self.acc = ins.imm & 0xFF
                self.pc = nxt
            elif mn in ("LARK", "LRLK"):
                assert ins.reg is not None and ins.imm is not None
                self.ar[ins.reg] = ins.imm & 0xFFFF
                self.pc = nxt
            elif mn == "LALK":
                assert ins.imm is not None
                self.acc = ins.imm & 0xFFFF
                self.pc = nxt
            elif mn in ("ADDK", "ADLK"):
                assert ins.imm is not None
                self.acc = _i32(self.acc + ins.imm)
                self.pc = nxt
            elif mn in ("SUBK", "SBLK"):
                assert ins.imm is not None
                self.acc = _i32(self.acc - ins.imm)
                self.pc = nxt
            elif mn == "ANDK":
                assert ins.imm is not None
                self.acc = _i32((self.acc & 0xFFFFFFFF) & ins.imm)
                self.pc = nxt
            elif mn == "ORK":
                assert ins.imm is not None
                self.acc = _i32((self.acc & 0xFFFFFFFF) | ins.imm)
                self.pc = nxt
            elif mn == "XORK":
                assert ins.imm is not None
                self.acc = _i32((self.acc & 0xFFFFFFFF) ^ ins.imm)
                self.pc = nxt
            elif mn == "PAC":
                self.acc = self.p
                self.pc = nxt
            elif mn == "APAC":
                self.acc = _i32(self.acc + self.p)
                self.pc = nxt
            elif mn == "SPAC":
                self.acc = _i32(self.acc - self.p)
                self.pc = nxt
            elif mn == "SFL":
                self.acc = _i32((self.acc & 0xFFFFFFFF) << 1)
                self.pc = nxt
            elif mn == "SFR":
                self.acc = self.acc >> 1
                self.pc = nxt
            elif mn == "ABS":
                self.acc = _i32(-self.acc) if self.acc < 0 else self.acc
                self.pc = nxt
            elif mn == "SACL":
                assert ins.ind is not None
                self.dmem[self._ind(ins.ind)] = self.acc & 0xFFFF
                self.pc = nxt
            elif mn == "SACH":
                assert ins.ind is not None
                self.dmem[self._ind(ins.ind)] = (self.acc >> 16) & 0xFFFF
                self.pc = nxt
            elif mn == "LACL":
                assert ins.ind is not None
                self.acc = self.dmem[self._ind(ins.ind)] & 0xFFFF
                self.pc = nxt
            elif mn == "LAC":
                assert ins.ind is not None
                self.acc = _i16(self.dmem[self._ind(ins.ind)])
                self.pc = nxt
            elif mn == "ADD":
                assert ins.ind is not None
                self.acc = _i32(self.acc + _i16(self.dmem[self._ind(ins.ind)]))
                self.pc = nxt
            elif mn == "SUB":
                assert ins.ind is not None
                self.acc = _i32(self.acc - _i16(self.dmem[self._ind(ins.ind)]))
                self.pc = nxt
            elif mn == "LT":
                assert ins.ind is not None
                self.t = _i16(self.dmem[self._ind(ins.ind)])
                self.pc = nxt
            elif mn == "MPY":
                assert ins.ind is not None
                self.p = _i32(self.t * _i16(self.dmem[self._ind(ins.ind)]))
                self.pc = nxt
            elif mn == "LAR":
                assert ins.reg is not None and ins.ind is not None
                self.ar[ins.reg] = self.dmem[self._ind(ins.ind)]
                self.pc = nxt
            elif mn == "SAR":
                assert ins.reg is not None and ins.ind is not None
                self.dmem[self._ind(ins.ind)] = self.ar[ins.reg]
                self.pc = nxt
            elif mn == "OUT":
                assert ins.imm is not None
                if self.port_out_cb is not None:
                    self.port_out_cb(ins.imm, self.acc & 0xFF)
                self.pc = nxt
            elif mn == "IN":
                assert ins.imm is not None
                self.acc = (self.port_in_cb(ins.imm) & 0xFFFF) if self.port_in_cb is not None else 0
                self.pc = nxt
            elif mn == "OUT_IND":
                assert ins.ind is not None
                port = self._ind(ins.ind)
                if self.port_out_cb is not None:
                    self.port_out_cb(port, self.acc & 0xFF)
                self.pc = nxt
            elif mn == "IN_IND":
                assert ins.ind is not None
                port = self._ind(ins.ind)
                self.acc = (self.port_in_cb(port) & 0xFFFF) if self.port_in_cb is not None else 0
                self.pc = nxt
            elif mn == "B":
                assert ins.target is not None
                self.pc = ins.target
            elif mn == "BZ":
                assert ins.target is not None
                self.pc = ins.target if self.acc == 0 else nxt
            elif mn == "BNZ":
                assert ins.target is not None
                self.pc = ins.target if self.acc != 0 else nxt
            elif mn == "BGEZ":
                assert ins.target is not None
                self.pc = ins.target if self.acc >= 0 else nxt
            elif mn == "BLZ":
                assert ins.target is not None
                self.pc = ins.target if self.acc < 0 else nxt
            elif mn == "BANZ":
                assert ins.target is not None
                cur = self.ar[self.arp & 7]
                self.ar[self.arp & 7] = (cur - 1) & 0xFFFF
                self.pc = ins.target if cur != 0 else nxt
            elif mn == "CALL":
                assert ins.target is not None
                if len(self.stack) >= 16:
                    self.fault += 1
                    break
                self.stack.append(nxt)
                self.sp = len(self.stack)
                self.pc = ins.target
            elif mn == "RET":
                if not self.stack:
                    break
                ret_pc = self.stack.pop()
                self.sp = len(self.stack)
                if ret_pc == TMS320_RET_SENTINEL:
                    break
                self.pc = ret_pc
            else:
                self.fault += 1
                break
        else:
            self.fault += 1

        return {
            "acc": self.acc,
            "p": self.p,
            "t": self.t,
            "ar": list(self.ar),
            "arp": self.arp,
            "sp": self.sp,
            "insn_count": self.insn_count,
            "fault": self.fault,
        }


def package_ti_coff_tms320(
    text_bytes: bytes,
    data_bytes: bytes = b"",
    *,
    entry_word: int = 0,
    data_word_base: int = TMS320_DATA_WORD_BASE,
) -> bytes:
    """Package TMS320 `.text` and `.data` into an authentic TI COFF2 (`0x0099`, target `0x0092`) image."""
    if len(text_bytes) % 2 != 0 or len(data_bytes) % 2 != 0:
        raise ValueError("TI_COFF_TMS320 sections must be 16-bit word aligned")
    nscns = 2 if data_bytes else 1
    fhdr_size = 22
    opthdr_size = 28
    shdr_size = 48
    text_off = fhdr_size + opthdr_size + nscns * shdr_size
    data_off = text_off + len(text_bytes)

    fhdr = struct.pack(
        "<HHIIIHHH",
        TI_COFF2_MAGIC,
        nscns,
        0x20261207,
        0,
        0,
        opthdr_size,
        0x0102,
        TI_COFF_TARGET_TMS320C2X,
    )
    opthdr = struct.pack(
        "<HHIIIIII",
        TI_COFF_OPTHDR_MAGIC,
        1,
        len(text_bytes),
        len(data_bytes),
        0,
        entry_word,
        0,
        data_word_base,
    )
    sec_text = struct.pack(
        "<8sIIIIIIIIIHH",
        b".text\x00\x00\x00",
        0,
        0,
        len(text_bytes),
        text_off,
        0,
        0,
        0,
        0,
        0x00000020,  # STYP_TEXT
        0,
        0,
    )
    out = bytearray(fhdr + opthdr + sec_text)
    if data_bytes:
        sec_data = struct.pack(
            "<8sIIIIIIIIIHH",
            b".data\x00\x00\x00",
            data_word_base * 2,
            data_word_base * 2,
            len(data_bytes),
            data_off,
            0,
            0,
            0,
            0,
            0x00000040,  # STYP_DATA
            0,
            1,
        )
        out.extend(sec_data)
    out.extend(text_bytes)
    out.extend(data_bytes)
    return bytes(out)


def parse_ti_coff_tms320(raw: bytes, *, name: str = "dsp.out") -> LoadedDriver:
    """Parse and strictly validate an authentic TI COFF2 TMS320 (`0x0099` / target `0x0092`) image."""
    if len(raw) < 22 + 28 + 48:
        raise ValueError(f"TI_COFF_TMS320 image too small ({len(raw)} B)")
    ver, nscns, _ts, _symp, _nsyms, opthdr_sz, _flags, target_id = struct.unpack_from("<HHIIIHHH", raw, 0)
    if ver != TI_COFF2_MAGIC:
        raise ValueError(f"TI_COFF_TMS320 bad COFF2 magic 0x{ver:04X} (expected 0x{TI_COFF2_MAGIC:04X})")
    if target_id != TI_COFF_TARGET_TMS320C2X:
        raise ValueError(f"TI_COFF_TMS320 bad target_id 0x{target_id:04X} (expected 0x{TI_COFF_TARGET_TMS320C2X:04X})")
    if opthdr_sz != 28 or nscns == 0 or nscns > 16:
        raise ValueError(f"TI_COFF_TMS320 invalid opthdr_sz={opthdr_sz} or nscns={nscns}")
    opt_magic, _vst, _tsize, _dsize, _bsize, entry_word, _tstart, _dstart = struct.unpack_from("<HHIIIIII", raw, 22)
    if opt_magic != TI_COFF_OPTHDR_MAGIC:
        raise ValueError(f"TI_COFF_TMS320 bad optional header magic 0x{opt_magic:04X}")

    sh_off = 22 + opthdr_sz
    if sh_off + nscns * 48 > len(raw):
        raise ValueError("TI_COFF_TMS320 section header table truncated")

    sections: List[SectionInfo] = []
    max_end = 0
    sec_blobs: List[Tuple[int, bytes]] = []
    text_found = False
    for i in range(nscns):
        sname_b, _paddr, vaddr, size, scnptr, _rp, _lp, _nr, _nl, sflags, _res, _mp = struct.unpack_from(
            "<8sIIIIIIIIIHH", raw, sh_off + i * 48
        )
        sname = sname_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if scnptr + size > len(raw):
            raise ValueError(f"TI_COFF_TMS320 section {sname!r} out of file bounds")
        is_text = bool(sflags & 0x20) or sname == ".text"
        if is_text:
            text_found = True
        chars = (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ) if is_text else (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE)
        sections.append(SectionInfo(name=sname, vaddr=vaddr, vsize=size, raw_size=size, characteristics=chars))
        sec_blobs.append((vaddr, raw[scnptr : scnptr + size]))
        max_end = max(max_end, vaddr + size)

    if not text_found:
        raise ValueError("TI_COFF_TMS320 missing .text section")
    text_sec = next(s for s in sections if s.executable)
    if not (text_sec.vaddr // 2 <= entry_word < (text_sec.vaddr + text_sec.vsize) // 2):
        raise ValueError(f"TI_COFF_TMS320 entry word 0x{entry_word:04X} outside .text")

    img = bytearray(max_end)
    for vaddr, blob in sec_blobs:
        img[vaddr : vaddr + len(blob)] = blob

    return LoadedDriver(
        name=name,
        source_path=name,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="TI_COFF_TMS320",
        arch="tms320",
        image_base=0,
        entry_va=entry_word,
        image=img,
        sections=sections,
    )


def expected_tms320_arp_frame() -> bytes:
    return _build_arp_frame(TMS320_ARP_MAC, TMS320_ARP_SENTINEL)


def build_sample_tms320_ultrasound_coff(*, mutate_break_io: bool = False) -> bytes:
    """Build an authentic TI COFF TMS320 Medical Ultrasound Doppler Envelope MAC Filter + NE2000 driver.

    Data RAM layout starting at word `0x2000`:
      - `0x2000..0x2007`: 8 signed 16-bit Doppler ultrasound echo samples
      - `0x2008..0x200F`: 8 signed 16-bit matched FIR filter coefficients
      - `0x2010..0x204B`: (offset `0x2050..0x208B`) 60-byte Ethernet ARP frame (1 byte per word)
      - `0x2040`: output word receiving exact 16-bit MAC sum (`2780`)
      - `0x2041`: output word receiving envelope magnitude `abs(MAC) >> 1` (`1390`)
    """
    frame = expected_tms320_arp_frame()
    data_words = [0] * 0x90
    for i, s in enumerate(TMS320_DOPPLER_SAMPLES):
        data_words[0x00 + i] = s & 0xFFFF
    for i, c in enumerate(TMS320_DOPPLER_COEFFS):
        data_words[0x08 + i] = c & 0xFFFF
    frame_word_base = TMS320_DATA_WORD_BASE + 0x50
    for i, b in enumerate(frame):
        data_words[0x50 + i] = b & 0xFF
    data_bytes = b"".join(struct.pack("<H", w) for w in data_words)

    asm = Tms320Asm(origin_word=0)
    asm.label("main")
    # 1. Medical Ultrasound Doppler FIR MAC filter: sum_{i=0..7} sample[i] * coeff[i]
    asm.zac()
    asm.lrlk(0, TMS320_DATA_WORD_BASE + 0x00)  # AR0 = samples
    asm.lrlk(1, TMS320_DATA_WORD_BASE + 0x08)  # AR1 = coeffs
    asm.lark(2, 7)                             # AR2 = 7 (8 iterations via BANZ)
    asm.label("mac_loop")
    asm.larp(0).lt("*+", next_arp=1)           # T = samples[i++], ARP = 1
    asm.mpy("*+", next_arp=2)                  # P = T * coeffs[i++], ARP = 2
    asm.apac()                                 # ACC += P
    asm.banz("mac_loop")                       # loop while AR2-- != 0

    # Store raw MAC sum at 0x2040 and envelope abs(ACC)>>1 at 0x2041
    asm.lrlk(3, TMS320_DOPPLER_RESULT_WORD_ADDR)
    asm.larp(3).sacl("*+")                     # [0x2040] = 2780
    asm.abs_().sfr()                           # ACC = abs(2780) >> 1 = 1390
    asm.sacl("*")                              # [0x2041] = 1390

    # 2. Probe DP8390/NE2000 ISR on port 0x07; 0xFF means absent NIC
    asm.in_port(0x07)
    asm.subk(0xFF)
    asm.bnz("nic_present")
    asm.lalk(0xFFFF).ret()

    asm.label("nic_present")
    for port, val in [
        (0x00, 0x21), (0x0E, 0x48), (0x01, 0x46), (0x02, 0x80),
        (0x03, 0x46), (0x07, 0xFF), (0x00, 0x22), (0x0C, 0x04),
        (0x0D, 0x00), (0x08, 0x00), (0x09, 0x40), (0x0A, 60),
        (0x0B, 0x00), (0x00, 0x12),
    ]:
        asm.lack(val).out_port(port)

    # Stream 60-byte Doppler telemetry ARP frame via OUT 0x0F
    asm.lrlk(4, frame_word_base)
    asm.lark(5, 59)  # 60 iterations via BANZ
    asm.label("tx_loop")
    asm.larp(4).lacl("*+", next_arp=5)
    asm.out_port(0x0F)
    asm.banz("tx_loop")

    tx_cr = 0x21 if mutate_break_io else 0x26
    for port, val in [(0x04, 0x40), (0x05, 60), (0x06, 0x00), (0x00, tx_cr)]:
        asm.lack(val).out_port(port)

    asm.lack(60).ret()
    text_bytes, labels = asm.finish()
    return package_ti_coff_tms320(text_bytes, data_bytes, entry_word=labels["main"])


def certify_tms320_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """8-case differential/semantic certifier comparing Tms320RefCPU vs ARM64 `-O2` lifted C."""
    def c1(a: Tms320Asm) -> None:
        a.zac().lack(0x35).addk(0x2A).subk(0x0F).ret()

    def c2(a: Tms320Asm) -> None:
        a.lalk(0xF0F0).andk(0x0FF0).ork(0x000A).xork(0x0F0F).ret()

    def c3(a: Tms320Asm) -> None:
        a.lrlk(0, 0x0200).lrlk(1, 0x0202).larp(0)
        a.lalk(0xFFF6).sacl("*+")  # -10
        a.lalk(0x0019).sacl("*")   # +25
        a.lrlk(0, 0x0200).larp(0).lt("*+").mpy("*").pac().abs_().ret()

    def c4(a: Tms320Asm) -> None:
        a.lrlk(0, 0x0210).larp(0)
        a.lalk(12).sacl("*+").lalk(5).sacl("*+")
        a.lalk(7).sacl("*+").lalk(3).sacl("*")
        a.zac().lrlk(0, 0x0210).larp(0)
        a.lt("*+").mpy("*+").apac()
        a.lt("*+").mpy("*").spac().ret()  # 12*5 - 7*3 = 39

    def c5(a: Tms320Asm) -> None:
        a.lalk(0xFFF0).lrlk(0, 0x0220).larp(0).sacl("*")
        a.lac("*").sfl().sfl().sfr().ret()  # -16 << 2 >> 1 = -32

    def c6(a: Tms320Asm) -> None:
        a.zac().lalk(5).subk(5).bz("z6")
        a.lack(0xEE).b("end6")
        a.label("z6").subk(3).blz("neg6")
        a.lack(0xDD).b("end6")
        a.label("neg6").addk(10).bgez("pos6")
        a.lack(0xCC).b("end6")
        a.label("pos6").bnz("ok6")
        a.lack(0xBB).b("end6")
        a.label("ok6").addk(35)
        a.label("end6").ret()  # 7 + 35 = 42

    def c7(a: Tms320Asm) -> None:
        a.lack(10).call("sub7a").b("done7")
        a.label("sub7a").addk(5).call("sub7b").ret()
        a.label("sub7b").addk(7).ret()
        a.label("done7").ret()  # 22

    def c8(a: Tms320Asm) -> None:
        a.lrlk(0, 0x0230).larp(0)
        a.lack(100).sacl("*+").lack(40).sacl("*")
        a.lrlk(0, 0x0230).larp(0).lacl("*+").sub("*").out_port(0x10).in_port(0x10).addk(5).ret()

    cases: List[Tuple[str, Callable[[Tms320Asm], None]]] = [
        ("zac_lack_addk_subk", c1),
        ("lalk_andk_ork_xork", c2),
        ("signed_lt_mpy_pac_abs", c3),
        ("mac_apac_spac_dot", c4),
        ("signed_lac_sfl_sfr", c5),
        ("branches_bz_bnz_bgez_blz", c6),
        ("nested_call_ret_hw_stack", c7),
        ("dmem_indirect_and_port_io", c8),
    ]

    asm = Tms320Asm(origin_word=0)
    entry_labels: List[str] = []
    for idx, (cname, builder) in enumerate(cases):
        lbl = f"case_{idx}_{cname}"
        entry_labels.append(lbl)
        asm.label(lbl)
        builder(asm)
    text_bytes, labels = asm.finish()
    coff = package_ti_coff_tms320(text_bytes, b"", entry_word=labels[entry_labels[0]])
    drv = parse_ti_coff_tms320(coff, name="cert_tms320.out")
    seeds = [labels[lbl] for lbl in entry_labels]
    lifted = lift_tms320_driver(drv, prefix="cert_tms320", extra_seeds=seeds, strict=True)
    lifted_c = lifted.c_source
    if inject_mutation:
        mutated_c = lifted_c.replace(
            "c->acc = (int32_t)((uint32_t)c->acc + (uint32_t)c->p);",
            "c->acc = (int32_t)((uint32_t)c->acc - (uint32_t)c->p);",
            1,
        )
        assert mutated_c != lifted_c, "TMS320 certifier mutation control did not match!"
        lifted_c = mutated_c

    ref_results: List[Dict[str, Any]] = []
    for va in seeds:
        port_latch = [0] * 256

        def pin(p: int, pl: List[int] = port_latch) -> int:
            return pl[p & 0xFF]

        def pout(p: int, v: int, pl: List[int] = port_latch) -> None:
            pl[p & 0xFF] = (v ^ 0x55) & 0xFF

        rcpu = Tms320RefCPU(text_bytes, port_in=pin, port_out=pout)
        ref_results.append(rcpu.run(va))

    harness = [
        "#include <stdio.h>",
        "#include <string.h>",
        lifted_c,
        "static uint8_t g_ports[256];",
        "static uint32_t cert_pin(janus_bus_t *b, uint16_t p, int w) { (void)b; (void)w; return g_ports[p & 0xFFu]; }",
        "static void cert_pout(janus_bus_t *b, uint16_t p, uint32_t v, int w) { (void)b; (void)w; g_ports[p & 0xFFu] = (uint8_t)((v ^ 0x55u) & 0xFFu); }",
        f"static const uint16_t SEEDS[{len(seeds)}] = {{ " + ", ".join(f"0x{s:04X}u" for s in seeds) + " };",
        "int main(void) {",
        "    static uint8_t dmem[131072];",
        f"    for (int i = 0; i < {len(seeds)}; ++i) {{",
        "        memset(dmem, 0, sizeof(dmem)); memset(g_ports, 0, sizeof(g_ports));",
        "        janus_bus_t bus; memset(&bus, 0, sizeof(bus));",
        "        bus.port_in = cert_pin; bus.port_out = cert_pout;",
        "        janus_bus_map(&bus, 0u, sizeof(dmem), dmem, JANUS_MEM_RAM);",
        "        janus_tms320_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        "        cpu.bus = &bus;",
        "        cert_tms320_call(&cpu, SEEDS[i]);",
        '        printf("%d %d %d %d %u %u %u\\n", i, cpu.acc, cpu.p, (int)cpu.t, cpu.arp, cpu.sp, cpu.fault);',
        "    }",
        "    return 0;",
        "}",
    ]
    with tempfile.TemporaryDirectory(prefix="janus_cert_tms320_") as td:
        bin_path = Path(td) / "cert_tms320"
        _compile_arm64_c("\n".join(harness), bin_path)
        out = _run_native_bin(bin_path)

    passed = 0
    failures: List[str] = []
    for line in out.strip().splitlines():
        parts = [int(x) for x in line.split()]
        idx = parts[0]
        got = {"acc": parts[1], "p": parts[2], "t": parts[3], "arp": parts[4], "sp": parts[5], "fault": parts[6]}
        exp = ref_results[idx]
        ok = (
            got["fault"] == 0 and exp["fault"] == 0
            and got["acc"] == exp["acc"]
            and got["p"] == exp["p"]
            and got["t"] == exp["t"]
            and got["arp"] == exp["arp"]
            and got["sp"] == exp["sp"]
        )
        if ok:
            passed += 1
        else:
            failures.append(f"{cases[idx][0]}: got={got} exp={exp}")

    return RiscCertReport(
        arch="tms320",
        cases_tested=len(cases),
        cases_passed=passed,
        cases_failed=len(cases) - passed,
        failures=failures,
        mutation_caught=False,
    )


@dataclass
class Tms320TargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_tms320_recompiled: bool
    magic: int
    target_id: int
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _translate_arm64_to_tms320(drv: LoadedDriver) -> bytes:
    """Directly recompile an AArch64 hardware driver into authentic native TI COFF TMS320."""
    if drv.imports:
        raise _UnsupportedRecompileOp(f"Driver {drv.name!r} has external imports")
    insns, _call_returns = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedRecompileOp(f"No reachable ARM64 instructions in {drv.name!r}")
    rodata_secs = _collect_arm64_rodata(drv)

    VREG_BASE = 0x1000
    FLAGS_Z = 0x1020
    TMP_EA = 0x1021
    TMP_OP2 = 0x1022
    TMP_VAL = 0x1023
    MMIO_BASE = 0xE000

    # Embed .rodata into .data starting at TMS320_DATA_WORD_BASE (1 byte per 16-bit word)
    data_words: List[int] = []
    rodata_map: List[Tuple[int, int, int]] = []  # (va_lo, va_hi, word_base)
    for va_lo, va_hi, raw in rodata_secs:
        wbase = TMS320_DATA_WORD_BASE + len(data_words)
        rodata_map.append((va_lo, va_hi, wbase))
        data_words.extend(b & 0xFF for b in raw)
    data_bytes = b"".join(struct.pack("<H", w) for w in data_words)

    def map_a64_va(va: int) -> int:
        for va_lo, va_hi, wbase in rodata_map:
            if va_lo <= va < va_hi:
                return wbase + (va - va_lo)
        return va & 0xFFFF

    asm = Tms320Asm(origin_word=0)
    lbl_seq = 0

    def next_lbl(tag: str) -> str:
        nonlocal lbl_seq
        lbl_seq += 1
        return f"t320_{tag}_{lbl_seq}"

    def emit_read_vreg(r: Optional[int]) -> None:
        if r is None:
            asm.zac()
        else:
            asm.lrlk(7, VREG_BASE + r).larp(7).lacl("*")

    def emit_write_vreg(r: Optional[int]) -> None:
        if r is not None:
            asm.lrlk(7, VREG_BASE + r).larp(7).sacl("*")

    def emit_ea_to_acc(mem_op: Any) -> None:
        base_r, _ = _a64_reg_info(mem_op.mem.base)
        emit_read_vreg(base_r)
        if mem_op.mem.index != 0:
            idx_r, _ = _a64_reg_info(mem_op.mem.index)
            asm.lrlk(6, TMP_EA).larp(6).sacl("*")
            emit_read_vreg(idx_r)
            asm.lrlk(6, TMP_EA).larp(6).add("*")
        disp = int(mem_op.mem.disp)
        if disp > 0:
            asm.adlk(disp & 0xFFFF)
        elif disp < 0:
            asm.sblk((-disp) & 0xFFFF)
        asm.andk(0xFFFF)

    asm.label("tms320_entry")
    asm.zac()
    for r in range(32):
        asm.lrlk(7, VREG_BASE + r).larp(7).sacl("*")
    asm.lalk(MMIO_BASE).lrlk(7, VREG_BASE + 0).larp(7).sacl("*")
    asm.lalk(0x1180).lrlk(7, VREG_BASE + 31).larp(7).sacl("*")
    asm.zac().lrlk(7, FLAGS_Z).larp(7).sacl("*")
    asm.b(f"a64_{drv.entry_va:x}")

    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        asm.label(f"a64_{va:x}")

        if mn == "nop":
            asm.nop()
            continue
        if mn == "b":
            asm.b(f"a64_{int(ops[0].imm):x}")
            continue
        if mn == "ret":
            emit_read_vreg(0)
            asm.ret()
            continue
        if mn in ("adrp", "adr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            asm.lalk(map_a64_va(int(ops[1].imm)))
            emit_write_vreg(rd)
            continue
        if mn in ("mov", "movz", "movn"):
            rd, _ = _a64_reg_info(ops[0].reg)
            src = ops[1]
            if src.type == A64.ARM64_OP_IMM:
                val = int(src.imm)
                if src.shift.type == A64.ARM64_SFT_LSL:
                    val <<= src.shift.value
                val = ((~val) if mn == "movn" else val) & 0xFFFF
                asm.lalk(val)
            elif src.type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(src.reg)
                emit_read_vreg(rs)
                if mn == "movn":
                    asm.xork(0xFFFF)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported TMS320 mov at 0x{va:x}")
            emit_write_vreg(rd)
            continue
        if mn in ("add", "sub"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            emit_read_vreg(rn)
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                imm = int(op2.imm) & 0xFFFF
                if mn == "add":
                    asm.adlk(imm)
                else:
                    asm.sblk(imm)
            elif op2.type == A64.ARM64_OP_REG:
                asm.lrlk(6, TMP_OP2).larp(6).sacl("*")
                rm, _ = _a64_reg_info(op2.reg)
                emit_read_vreg(rm)
                asm.lrlk(6, TMP_VAL).larp(6).sacl("*")
                asm.lrlk(6, TMP_OP2).larp(6).lacl("*")
                if mn == "add":
                    asm.lrlk(6, TMP_VAL).larp(6).add("*")
                else:
                    asm.lrlk(6, TMP_VAL).larp(6).sub("*")
            else:
                raise _UnsupportedRecompileOp(f"Unsupported TMS320 {mn} at 0x{va:x}")
            asm.andk(0xFFFF)
            emit_write_vreg(rd)
            continue
        if mn == "cmp":
            rn, _ = _a64_reg_info(ops[0].reg)
            emit_read_vreg(rn)
            op1 = ops[1]
            if op1.type == A64.ARM64_OP_IMM:
                asm.sblk(int(op1.imm) & 0xFFFF)
            elif op1.type == A64.ARM64_OP_REG:
                asm.lrlk(6, TMP_OP2).larp(6).sacl("*")
                rm, _ = _a64_reg_info(op1.reg)
                emit_read_vreg(rm)
                asm.lrlk(6, TMP_VAL).larp(6).sacl("*")
                asm.lrlk(6, TMP_OP2).larp(6).lacl("*")
                asm.lrlk(6, TMP_VAL).larp(6).sub("*")
            else:
                raise _UnsupportedRecompileOp(f"Unsupported TMS320 cmp at 0x{va:x}")
            eq_lbl = next_lbl("eq")
            end_lbl = next_lbl("end")
            asm.bz(eq_lbl)
            asm.zac().lrlk(7, FLAGS_Z).larp(7).sacl("*").b(end_lbl)
            asm.label(eq_lbl).lack(1).lrlk(7, FLAGS_Z).larp(7).sacl("*")
            asm.label(end_lbl)
            continue
        if mn in ("b.eq", "b.ne"):
            tgt = f"a64_{int(ops[0].imm):x}"
            asm.lrlk(7, FLAGS_Z).larp(7).lacl("*")
            if mn == "b.eq":
                asm.bnz(tgt)
            else:
                asm.bz(tgt)
            continue
        if mn in ("cbz", "cbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_read_vreg(rt)
            tgt = f"a64_{int(ops[1].imm):x}"
            if mn == "cbz":
                asm.bz(tgt)
            else:
                asm.bnz(tgt)
            continue
        if mn in ("ldrb", "ldurb", "ldr", "ldur", "ldrh", "ldurh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_acc(ops[1])
            asm.lrlk(6, TMP_EA).larp(6).sacl("*")
            asm.sblk(MMIO_BASE)
            ram_lbl = next_lbl("ld_ram")
            done_lbl = next_lbl("ld_done")
            asm.blz(ram_lbl)
            # MMIO port read: ACC already holds EA - 0xE000
            asm.lrlk(6, TMP_VAL).larp(6).sacl("*")
            asm.lar(0, "*").larp(0).in_ind("*")
            asm.b(done_lbl)
            asm.label(ram_lbl)
            asm.lrlk(6, TMP_EA).larp(6).lar(0, "*").larp(0).lacl("*")
            asm.label(done_lbl)
            if mn in ("ldrb", "ldurb"):
                asm.andk(0xFF)
            emit_write_vreg(rt)
            continue
        if mn in ("strb", "sturb", "str", "stur", "strh", "sturh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_acc(ops[1])
            asm.lrlk(6, TMP_EA).larp(6).sacl("*")
            emit_read_vreg(rt)
            if mn in ("strb", "sturb"):
                asm.andk(0xFF)
            asm.lrlk(6, TMP_VAL).larp(6).sacl("*")
            asm.lrlk(6, TMP_EA).larp(6).lacl("*").sblk(MMIO_BASE)
            ram_lbl = next_lbl("st_ram")
            done_lbl = next_lbl("st_done")
            asm.blz(ram_lbl)
            # MMIO port write: ACC holds port = EA - 0xE000
            asm.lrlk(6, TMP_OP2).larp(6).sacl("*").lar(0, "*")
            asm.lrlk(6, TMP_VAL).larp(6).lacl("*")
            asm.larp(0).out_ind("*")
            asm.b(done_lbl)
            asm.label(ram_lbl)
            asm.lrlk(6, TMP_EA).larp(6).lar(0, "*")
            asm.lrlk(6, TMP_VAL).larp(6).lacl("*")
            asm.larp(0).sacl("*")
            asm.label(done_lbl)
            continue

        raise _UnsupportedRecompileOp(f"Unsupported ARM64 op for TMS320 at 0x{va:x}: {mn} {ins.op_str}")

    text_bytes, labels = asm.finish()
    return package_ti_coff_tms320(text_bytes, data_bytes, entry_word=labels["tms320_entry"])


def build_tms320_coff_target(
    src: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
) -> Tms320TargetAudit:
    """Recompile a driver into an authentic TI COFF2 TMS320 (`0x0099` / `0x0092`) image."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_source = _extract_source_driver_and_c(src)
    pfx = _sanitize_ident(drv_name, "tms320")
    out_path = od / f"{pfx}_tms320.out"
    c_path = od / f"{pfx}_tms320.c"
    c_path.write_text(c_source, encoding="utf-8")

    native_ok = False
    reason = ""
    errors: List[str] = []
    if drv is not None and drv.arch == "arm64":
        try:
            coff_bytes = _translate_arm64_to_tms320(drv)
            native_ok = True
        except _UnsupportedRecompileOp as exc:
            reason = str(exc)
            coff_bytes = b""
    else:
        reason = f"source arch {src_arch!r} outside direct AArch64->TMS320 scope"
        coff_bytes = b""

    if not native_ok:
        stub = Tms320Asm(origin_word=0)
        stub.label("stub").lalk(0xFFFF).ret()
        tb, lbls = stub.finish()
        coff_bytes = package_ti_coff_tms320(tb, b"", entry_word=lbls["stub"])

    try:
        parse_ti_coff_tms320(coff_bytes, name=out_path.name)
    except ValueError as exc:
        errors.append(str(exc))

    out_path.write_bytes(coff_bytes)
    magic, target_id = struct.unpack_from("<H", coff_bytes, 0)[0], struct.unpack_from("<H", coff_bytes, 20)[0]
    note = (
        f"Native TI TMS320 DSP machine code recompiled directly from {src_arch} into TI_COFF_TMS320 ({len(coff_bytes)} B)."
        if native_ok
        else f"Portable TI_COFF_TMS320 envelope + lifted C emitted ({reason})."
    )
    return Tms320TargetAudit(
        path=str(out_path),
        target="tms320_dsp_coff",
        source_arch=src_arch,
        format="TI_COFF_TMS320",
        size_bytes=len(coff_bytes),
        sha256=hashlib.sha256(coff_bytes).hexdigest(),
        native_tms320_recompiled=native_ok,
        magic=magic,
        target_id=target_id,
        c_source_path=str(c_path),
        activation_note=note,
        valid=(len(errors) == 0),
        errors=errors,
    )


def _run_tms320_ref_ne2k(drv: LoadedDriver, *, card_present: bool = True) -> Dict[str, Any]:
    nic = Dp8390DeviceModel(card_present=card_present)
    text_sec = next(s for s in drv.sections if s.executable)
    text_bytes = bytes(drv.image[text_sec.vaddr : text_sec.vaddr + text_sec.vsize])
    data_words: Dict[int, int] = {}
    for s in drv.sections:
        if not s.executable and s.vsize > 0:
            wbase = s.vaddr // 2
            raw = drv.image[s.vaddr : s.vaddr + s.vsize]
            for i in range(0, len(raw), 2):
                data_words[wbase + i // 2] = struct.unpack_from("<H", raw, i)[0]

    cpu = Tms320RefCPU(
        text_bytes,
        data_words=data_words,
        port_in=lambda p: nic.read_reg(p),
        port_out=lambda p, v: nic.write_reg(p, v),
    )
    tr = cpu.run(drv.entry_va)
    return {
        "acc": tr["acc"],
        "fault": tr["fault"],
        "insn_count": tr["insn_count"],
        "doppler_mac": cpu.dmem[TMS320_DOPPLER_RESULT_WORD_ADDR],
        "doppler_envelope": cpu.dmem[TMS320_DOPPLER_ENVELOPE_WORD_ADDR],
        "init_regs_match": nic.init_regs_match(),
        "tx_kicked": nic.tx_kicked,
        "tx_frames_raw": nic.tx_frames,
        "tx_frame_count": len(nic.tx_frames),
    }


def _run_tms320_arm64_ne2k(lift: LiftResult, *, card_present: bool = True) -> Dict[str, Any]:
    pfx = lift.prefix
    upfx = pfx.upper()
    c_src = f'''#include <stdio.h>
#include <string.h>

{lift.c_source}

typedef struct dp8390_st {{
    int present;
    uint8_t regs[16];
    uint8_t sram[65536];
    uint16_t dma_addr;
    uint16_t dma_rem;
    int tx_kicked;
    int tx_count;
    uint8_t last_frame[1536];
    uint16_t last_len;
}} dp8390_st_t;

static uint32_t dsp_port_in(janus_bus_t *bus, uint16_t port, int width) {{
    (void)width;
    dp8390_st_t *d = (dp8390_st_t *)bus->user_ctx;
    if (!d->present) return 0xFFu;
    uint16_t off = (uint16_t)(port & 0x0Fu);
    if (off == 7u) return d->regs[7] & 0x7Fu;
    return d->regs[off];
}}

static void dsp_port_out(janus_bus_t *bus, uint16_t port, uint32_t val, int width) {{
    (void)width;
    dp8390_st_t *d = (dp8390_st_t *)bus->user_ctx;
    if (!d->present) return;
    uint16_t off = (uint16_t)(port & 0x0Fu);
    uint8_t b = (uint8_t)(val & 0xFFu);
    d->regs[off] = b;
    if (off == 0u) {{
        if ((b & 0x38u) == 0x10u) {{
            d->dma_addr = (uint16_t)(d->regs[8] | ((uint16_t)d->regs[9] << 8));
            d->dma_rem = (uint16_t)(d->regs[10] | ((uint16_t)d->regs[11] << 8));
        }}
        if ((b & 0x06u) == 0x06u) {{
            d->tx_kicked = 1;
            uint16_t ta = (uint16_t)((uint16_t)d->regs[4] << 8);
            uint16_t tl = (uint16_t)(d->regs[5] | ((uint16_t)d->regs[6] << 8));
            if (tl > 0u && tl <= 1536u && (uint32_t)ta + tl <= 65536u) {{
                memcpy(d->last_frame, &d->sram[ta], tl);
                d->last_len = tl;
                d->tx_count++;
            }}
        }}
    }} else if (off == 15u) {{
        if (d->dma_rem > 0u) {{
            d->sram[d->dma_addr++] = b;
            d->dma_rem--;
        }}
    }}
}}

int main(void) {{
    static uint8_t dmem[131072];
    static dp8390_st_t dev;
    memset(dmem, 0, sizeof(dmem));
    memset(&dev, 0, sizeof(dev));
    dev.present = {1 if card_present else 0};
    if ({upfx}_DATA_BYTE_SIZE > 0u && {upfx}_DATA_BYTE_BASE + {upfx}_DATA_BYTE_SIZE <= sizeof(dmem)) {{
        memcpy(&dmem[{upfx}_DATA_BYTE_BASE], {pfx}_data_init, {upfx}_DATA_BYTE_SIZE);
    }}

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &dev;
    bus.port_in = dsp_port_in;
    bus.port_out = dsp_port_out;
    janus_bus_map(&bus, 0u, sizeof(dmem), dmem, JANUS_MEM_RAM);

    janus_tms320_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.bus = &bus;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    uint16_t mac_w = (uint16_t)(dmem[0x2040u * 2u] | ((uint16_t)dmem[0x2040u * 2u + 1u] << 8));
    uint16_t env_w = (uint16_t)(dmem[0x2041u * 2u] | ((uint16_t)dmem[0x2041u * 2u + 1u] << 8));
    int init_ok = (dev.regs[1]==0x46 && dev.regs[2]==0x80 && dev.regs[3]==0x46
                   && dev.regs[12]==0x04 && dev.regs[13]==0x00 && dev.regs[14]==0x48);
    printf("META %d %u %u %u %u %u %d %d %d %u\\n",
           cpu.acc, cpu.fault, bus.fault_count, bus.trap_count,
           mac_w, env_w, init_ok, dev.tx_kicked, dev.tx_count, dev.last_len);
    printf("FRAME ");
    for (uint16_t i = 0; i < dev.last_len; ++i) printf("%02x", dev.last_frame[i]);
    printf("\\n");
    return 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_tms320_arm64_") as td:
        bin_path = Path(td) / f"{pfx}_run"
        _compile_arm64_c(c_src, bin_path)
        out = _run_native_bin(bin_path)

    meta_line = [l for l in out.splitlines() if l.startswith("META ")][0].split()
    frame_line = [l for l in out.splitlines() if l.startswith("FRAME ")][0]
    hex_str = frame_line[len("FRAME "):].strip()
    return {
        "acc": int(meta_line[1]),
        "fault": int(meta_line[2]),
        "bus_faults": int(meta_line[3]),
        "bus_traps": int(meta_line[4]),
        "doppler_mac": int(meta_line[5]),
        "doppler_envelope": int(meta_line[6]),
        "init_regs_match": bool(int(meta_line[7])),
        "tx_kicked": bool(int(meta_line[8])),
        "tx_count": int(meta_line[9]),
        "tx_len": int(meta_line[10]),
        "tx_frame_raw": bytes.fromhex(hex_str) if hex_str else b"",
    }


# ============================================================================
# ============================================================================
# CPU ISA #27: MIL-STD-1750A AVIONICS PROCESSOR
# (arch="mil1750a", format="MIL1750A_BIN")
# ============================================================================
# ============================================================================

MIL1750A_CS_C = 0x0008
MIL1750A_CS_P = 0x0004
MIL1750A_CS_Z = 0x0002
MIL1750A_CS_N = 0x0001
MIL1750A_CS_MASK = 0x000F

MIL1750A_RET_SENTINEL = 0xFFFF
MIL1750A_SP_INIT = 0x3F00
MIL1750A_LOAD_ADDR_DEFAULT = 0x0100
MIL1750A_XIO_BUS_BASE = 0x00030000
MIL1750A_BIN_MAGIC = b"1750A\x00"
MIL1750A_BIN_HEADER_SIZE = 16

# MIL-STD-1553B Command/Data/Status Bus constants (RT=3, T/R=0 Receive, SA=5, WC=4)
MIL1553B_CMD_RT3_SA5_WC4 = (3 << 11) | (0 << 10) | (5 << 5) | 4  # 0x18A4
MIL1553B_STATUS_RT3_OK = 3 << 11                                  # 0x1800
MIL1553B_TELEMETRY_WORDS: Tuple[int, ...] = (0x1750, 0x1553, 0xA001, 0x5AA5)

MIL1750A_ARP_MAC = bytes([0x52, 0x54, 0x00, 0x17, 0x50, 0x0A])
MIL1750A_ARP_SENTINEL = b"JANUS-MIL1750A-1553B!!!!"
assert len(MIL1750A_ARP_SENTINEL) == 24

MIL1750A_RUNTIME_C = r'''#ifndef JANUS_MIL1750A_RUNTIME_DEFINED
#define JANUS_MIL1750A_RUNTIME_DEFINED

#define MIL1750A_CS_C 0x0008u
#define MIL1750A_CS_P 0x0004u
#define MIL1750A_CS_Z 0x0002u
#define MIL1750A_CS_N 0x0001u
#define MIL1750A_CS_MASK 0x000Fu

#define MIL1750A_RET_SENTINEL 0xFFFFu
#define MIL1750A_XIO_BUS_BASE 0x00030000u

typedef struct janus_mil1750a_cpu janus_mil1750a_cpu_t;
typedef void (*janus_mil1750a_import_fn)(janus_mil1750a_cpu_t *cpu, uint32_t import_index, const char *name);

struct janus_mil1750a_cpu {
    uint16_t r[16];     /* r[0]=ret, r[15]=sp */
    uint16_t sw;        /* Status Word (CS flags: C=8, P=4, Z=2, N=1) */
    uint16_t pc;
    janus_bus_t *bus;
    janus_mil1750a_import_fn on_import;
    uint64_t block_count;
    uint64_t insn_count;
    uint32_t fault;
    uint32_t halt_flag;
};

JANUS_INLINE void mil1750a_set_cs(janus_mil1750a_cpu_t *c, uint16_t val, int carry) {
    uint16_t cs = carry ? MIL1750A_CS_C : 0u;
    int16_t sv = (int16_t)val;
    if (sv > 0) cs |= MIL1750A_CS_P;
    else if (sv == 0) cs |= MIL1750A_CS_Z;
    else cs |= MIL1750A_CS_N;
    c->sw = (uint16_t)((c->sw & (uint16_t)(~MIL1750A_CS_MASK)) | cs);
}

JANUS_INLINE void mil1750a_cmp16(janus_mil1750a_cpu_t *c, uint16_t a, uint16_t b) {
    int16_t sa = (int16_t)a;
    int16_t sb = (int16_t)b;
    uint16_t cs = (a >= b) ? MIL1750A_CS_C : 0u;
    if (sa > sb) cs |= MIL1750A_CS_P;
    else if (sa == sb) cs |= MIL1750A_CS_Z;
    else cs |= MIL1750A_CS_N;
    c->sw = (uint16_t)((c->sw & (uint16_t)(~MIL1750A_CS_MASK)) | cs);
}

JANUS_INLINE uint16_t mil1750a_r16(janus_mil1750a_cpu_t *c, uint16_t waddr) {
    if (!c->bus) { c->fault++; return 0u; }
    uint32_t before = c->bus->fault_count;
    uint32_t ba = (uint32_t)waddr * 2u;
    uint8_t hi = janus_mem_r8(c->bus, ba);
    uint8_t lo = janus_mem_r8(c->bus, ba + 1u);
    if (c->bus->fault_count != before) c->fault++;
    return (uint16_t)(((uint16_t)hi << 8) | lo);
}

JANUS_INLINE void mil1750a_w16(janus_mil1750a_cpu_t *c, uint16_t waddr, uint16_t val) {
    if (!c->bus) { c->fault++; return; }
    uint32_t before = c->bus->fault_count;
    uint32_t ba = (uint32_t)waddr * 2u;
    janus_mem_w8(c->bus, ba, (uint8_t)((val >> 8) & 0xFFu));
    janus_mem_w8(c->bus, ba + 1u, (uint8_t)(val & 0xFFu));
    if (c->bus->fault_count != before) c->fault++;
}

JANUS_INLINE uint16_t mil1750a_xio_in(janus_mil1750a_cpu_t *c, uint16_t cmd) {
    if (!c->bus) { c->fault++; return 0u; }
    if (c->bus->port_in) return (uint16_t)(c->bus->port_in(c->bus, cmd, 2) & 0xFFFFu);
    uint32_t before = c->bus->fault_count;
    uint16_t v = janus_mem_r16(c->bus, MIL1750A_XIO_BUS_BASE + (uint32_t)cmd * 2u);
    if (c->bus->fault_count != before) c->fault++;
    return v;
}

JANUS_INLINE void mil1750a_xio_out(janus_mil1750a_cpu_t *c, uint16_t cmd, uint16_t val) {
    if (!c->bus) { c->fault++; return; }
    if (c->bus->port_out) { c->bus->port_out(c->bus, cmd, (uint32_t)val, 2); return; }
    uint32_t before = c->bus->fault_count;
    janus_mem_w16(c->bus, MIL1750A_XIO_BUS_BASE + (uint32_t)cmd * 2u, val);
    if (c->bus->fault_count != before) c->fault++;
}

#endif /* JANUS_MIL1750A_RUNTIME_DEFINED */
'''


@dataclass
class DecodedMil1750aInsn:
    address: int     # 16-bit word address
    size_words: int  # 1 or 2 words
    raw: bytes
    mnemonic: str
    op_str: str
    opcode: int
    ra: int
    rb: int
    word1: Optional[int] = None
    target: Optional[int] = None


def decode_mil1750a_insn(code: Union[bytes, bytearray], wpc: int, base_word: int = 0) -> DecodedMil1750aInsn:
    """Decode one authentic big-endian MIL-STD-1750A instruction at word address `wpc`."""
    boff = (wpc - base_word) * 2
    if boff < 0 or boff + 2 > len(code):
        raise UnsupportedInstructionError(f"MIL-STD-1750A PC 0x{wpc:04X} out of image bounds")
    w0 = struct.unpack_from(">H", code, boff)[0]
    raw1 = bytes(code[boff : boff + 2])
    op = (w0 >> 8) & 0xFF
    ra = (w0 >> 4) & 0x0F
    rb = w0 & 0x0F

    def need2() -> Tuple[int, bytes]:
        if boff + 4 > len(code):
            raise UnsupportedInstructionError(f"MIL-STD-1750A truncated 2-word op 0x{w0:04X} at 0x{wpc:04X}")
        w1 = struct.unpack_from(">H", code, boff + 2)[0]
        return w1, bytes(code[boff : boff + 4])

    if w0 == 0x4F00:
        return DecodedMil1750aInsn(wpc, 1, raw1, "NOP", "", op, ra, rb)
    if op == 0x81:
        return DecodedMil1750aInsn(wpc, 1, raw1, "LR", f"R{ra}, R{rb}", op, ra, rb)
    if op == 0x80:
        w1, raw2 = need2()
        idx_s = f", R{rb}" if rb else ""
        return DecodedMil1750aInsn(wpc, 2, raw2, "L", f"R{ra}, 0x{w1:04X}{idx_s}", op, ra, rb, word1=w1)
    if op == 0x85:
        w1, raw2 = need2()
        idx_s = f", R{rb}" if rb else ""
        return DecodedMil1750aInsn(wpc, 2, raw2, "LIM", f"R{ra}, #0x{w1:04X}{idx_s}", op, ra, rb, word1=w1)
    if op == 0x82:
        return DecodedMil1750aInsn(wpc, 1, raw1, "LISP", f"R{ra}, #{rb + 1}", op, ra, rb)
    if op == 0x83:
        return DecodedMil1750aInsn(wpc, 1, raw1, "LISN", f"R{ra}, #-{rb + 1}", op, ra, rb)
    if op == 0x84:
        w1, raw2 = need2()
        return DecodedMil1750aInsn(wpc, 2, raw2, "LX", f"R{ra}, 0x{w1:04X}(R{rb})", op, ra, rb, word1=w1)
    if op == 0x90:
        w1, raw2 = need2()
        idx_s = f", R{rb}" if rb else ""
        return DecodedMil1750aInsn(wpc, 2, raw2, "ST", f"R{ra}, 0x{w1:04X}{idx_s}", op, ra, rb, word1=w1)
    if op == 0x91:
        w1, raw2 = need2()
        return DecodedMil1750aInsn(wpc, 2, raw2, "STX", f"R{ra}, 0x{w1:04X}(R{rb})", op, ra, rb, word1=w1)
    if op == 0xA1:
        return DecodedMil1750aInsn(wpc, 1, raw1, "AR", f"R{ra}, R{rb}", op, ra, rb)
    if op == 0xA0:
        w1, raw2 = need2()
        idx_s = f", R{rb}" if rb else ""
        return DecodedMil1750aInsn(wpc, 2, raw2, "A", f"R{ra}, 0x{w1:04X}{idx_s}", op, ra, rb, word1=w1)
    if op in (0x4A, 0xA2):
        w1, raw2 = need2()
        return DecodedMil1750aInsn(wpc, 2, raw2, "AIM", f"R{ra}, #0x{w1:04X}", op, ra, rb, word1=w1)
    if op == 0xB1:
        return DecodedMil1750aInsn(wpc, 1, raw1, "SR", f"R{ra}, R{rb}", op, ra, rb)
    if op == 0xB0:
        w1, raw2 = need2()
        idx_s = f", R{rb}" if rb else ""
        return DecodedMil1750aInsn(wpc, 2, raw2, "S", f"R{ra}, 0x{w1:04X}{idx_s}", op, ra, rb, word1=w1)
    if op == 0xB2:
        w1, raw2 = need2()
        return DecodedMil1750aInsn(wpc, 2, raw2, "SIM", f"R{ra}, #0x{w1:04X}", op, ra, rb, word1=w1)
    if op == 0xE2:
        return DecodedMil1750aInsn(wpc, 1, raw1, "ANDR", f"R{ra}, R{rb}", op, ra, rb)
    if op == 0xE0:
        return DecodedMil1750aInsn(wpc, 1, raw1, "ORR", f"R{ra}, R{rb}", op, ra, rb)
    if op == 0xE4:
        return DecodedMil1750aInsn(wpc, 1, raw1, "XORR", f"R{ra}, R{rb}", op, ra, rb)
    if op == 0xF1:
        return DecodedMil1750aInsn(wpc, 1, raw1, "CR", f"R{ra}, R{rb}", op, ra, rb)
    if op == 0xF2:
        w1, raw2 = need2()
        return DecodedMil1750aInsn(wpc, 2, raw2, "CIM", f"R{ra}, #0x{w1:04X}", op, ra, rb, word1=w1)
    if op == 0x74:
        w1, raw2 = need2()
        mn = "BR" if ra == 0xF else "JC"
        return DecodedMil1750aInsn(wpc, 2, raw2, mn, f"0x{ra:X}, 0x{w1:04X}", op, ra, rb, word1=w1, target=w1)
    if op in (0x75, 0x76, 0x79, 0x7A):
        disp = _sext8(w0 & 0xFF)
        tgt = (wpc + disp) & 0xFFFF
        mn = {0x75: "BEZ", 0x76: "BLT", 0x79: "BGT", 0x7A: "BNZ"}[op]
        return DecodedMil1750aInsn(wpc, 1, raw1, mn, f"0x{tgt:04X}", op, ra, rb, target=tgt)
    if op == 0x7E:
        w1, raw2 = need2()
        return DecodedMil1750aInsn(wpc, 2, raw2, "SJS", f"R{ra}, 0x{w1:04X}", op, ra, rb, word1=w1, target=w1)
    if op == 0x7F:
        return DecodedMil1750aInsn(wpc, 1, raw1, "URS", f"R{ra}", op, ra, rb)
    if op == 0x60:
        return DecodedMil1750aInsn(wpc, 1, raw1, "SLL", f"R{ra}, #{rb + 1}", op, ra, rb)
    if op == 0x61:
        return DecodedMil1750aInsn(wpc, 1, raw1, "SRL", f"R{ra}, #{rb + 1}", op, ra, rb)
    if op == 0x48:
        w1, raw2 = need2()
        idx_s = f", R{rb}" if rb else ""
        return DecodedMil1750aInsn(wpc, 2, raw2, "XIO", f"R{ra}, 0x{w1:04X}{idx_s}", op, ra, rb, word1=w1)

    raise UnsupportedInstructionError(
        f"Unsupported MIL-STD-1750A opcode 0x{w0:04X} at word 0x{wpc:04X}"
    )


def discover_mil1750a_blocks(
    drv: LoadedDriver,
    extra_seeds: Optional[Sequence[int]] = None,
    *,
    strict: bool = True,
) -> Tuple[Dict[int, List[DecodedMil1750aInsn]], List[str]]:
    """Recursive-descent basic-block discovery for MIL-STD-1750A."""
    base_word = drv.image_base
    end_word = base_word + len(drv.image) // 2
    seeds: Set[int] = {drv.entry_va}
    if extra_seeds:
        seeds.update(extra_seeds)

    insns_by_pc: Dict[int, DecodedMil1750aInsn] = {}
    block_starts: Set[int] = set(seeds)
    work: List[int] = list(seeds)
    unsupported: List[str] = []

    while work:
        wpc = work.pop()
        while base_word <= wpc < end_word and wpc not in insns_by_pc:
            try:
                ins = decode_mil1750a_insn(drv.image, wpc, base_word=base_word)
            except UnsupportedInstructionError as exc:
                if strict:
                    raise
                unsupported.append(str(exc))
                break
            insns_by_pc[wpc] = ins
            nxt = (wpc + ins.size_words) & 0xFFFF
            mn = ins.mnemonic
            if mn == "BR":
                assert ins.target is not None
                block_starts.add(ins.target)
                work.append(ins.target)
                break
            if mn == "SJS":
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            if mn == "URS":
                break
            if mn in ("JC", "BEZ", "BNZ", "BLT", "BGT"):
                assert ins.target is not None
                block_starts.add(ins.target)
                block_starts.add(nxt)
                work.append(ins.target)
                work.append(nxt)
                break
            wpc = nxt

    blocks: Dict[int, List[DecodedMil1750aInsn]] = {}
    for start in sorted(block_starts):
        if start not in insns_by_pc:
            continue
        cur = start
        blk: List[DecodedMil1750aInsn] = []
        while cur in insns_by_pc:
            if cur != start and cur in block_starts:
                break
            ins = insns_by_pc[cur]
            blk.append(ins)
            if ins.mnemonic in ("BR", "JC", "BEZ", "BNZ", "BLT", "BGT", "SJS", "URS"):
                break
            cur = (cur + ins.size_words) & 0xFFFF
        if blk:
            blocks[start] = blk
    return blocks, unsupported


def lift_mil1750a_driver(
    drv: LoadedDriver,
    *,
    prefix: str = "mil1750a_drv",
    extra_seeds: Optional[Sequence[int]] = None,
    strict: bool = True,
) -> LiftResult:
    """Lift a MIL-STD-1750A `LoadedDriver` into portable, inspectable C."""
    pfx = _sanitize_ident(prefix, "mil1750a")
    upfx = pfx.upper()
    blocks, unsupported = discover_mil1750a_blocks(drv, extra_seeds=extra_seeds, strict=strict)
    if not blocks:
        raise UnsupportedInstructionError(f"No reachable MIL-STD-1750A basic blocks in {drv.name!r}")

    def bb_name(va: int) -> str:
        return f"{pfx}_bb_{va:04x}"

    def jump_expr(va: int) -> str:
        if va in blocks:
            return f"JANUS_MUSTTAIL return {bb_name(va)}(c);"
        return f"{{ c->pc = 0x{va:04X}u; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}"

    lines: List[str] = [
        RUNTIME_HEADER,
        MIL1750A_RUNTIME_C,
        f"/* Lifted MIL-STD-1750A Avionics Driver: {drv.name} (sha256={drv.sha256[:16]}) */",
        f"#define {upfx}_LOAD_WORD_BASE 0x{drv.image_base:04X}u",
        f"#define {upfx}_IMAGE_BASE     0x{drv.image_base:04X}u",
        f"#define {upfx}_IMAGE_BYTES    {len(drv.image)}u",
        f"#define {upfx}_IMAGE_SIZE     {len(drv.image)}u",
        f"#define {upfx}_ENTRY_VA       0x{drv.entry_va:04X}u",
        f"static const uint8_t {pfx}_image_bytes[{len(drv.image)}] = {{",
    ]
    for i in range(0, len(drv.image), 16):
        chunk = drv.image[i : i + 16]
        lines.append("    " + ", ".join(f"0x{b:02X}u" for b in chunk) + ",")
    lines.append("};")
    lines.append("")
    lines.append(f"static void {pfx}_dispatch(janus_mil1750a_cpu_t *c);")
    for va in sorted(blocks.keys()):
        lines.append(f"static void {bb_name(va)}(janus_mil1750a_cpu_t *c);")
    lines.append("")

    total_insns = 0
    for va in sorted(blocks.keys()):
        blk = blocks[va]
        total_insns += len(blk)
        lines.append(f"static void {bb_name(va)}(janus_mil1750a_cpu_t *c) {{")
        lines.append("    c->block_count++;")
        terminated = False
        for ins in blk:
            lines.append(f"    /* 0x{ins.address:04X}: {ins.raw.hex():<8s} {ins.mnemonic} {ins.op_str} */")
            lines.append(f"    c->pc = 0x{ins.address:04X}u; c->insn_count++;")
            mn = ins.mnemonic
            ra, rb = ins.ra, ins.rb
            nxt = (ins.address + ins.size_words) & 0xFFFF

            def ea_opt() -> str:
                assert ins.word1 is not None
                if rb:
                    return f"(uint16_t)(0x{ins.word1:04X}u + c->r[{rb}])"
                return f"0x{ins.word1:04X}u"

            if mn == "NOP":
                lines.append("    (void)0;")
            elif mn == "LR":
                lines.append(f"    c->r[{ra}] = c->r[{rb}]; mil1750a_set_cs(c, c->r[{ra}], 0);")
            elif mn == "L":
                lines.append(f"    c->r[{ra}] = mil1750a_r16(c, {ea_opt()}); mil1750a_set_cs(c, c->r[{ra}], 0);")
            elif mn == "LX":
                assert ins.word1 is not None
                lines.append(f"    c->r[{ra}] = mil1750a_r16(c, (uint16_t)(0x{ins.word1:04X}u + c->r[{rb}])); mil1750a_set_cs(c, c->r[{ra}], 0);")
            elif mn == "LIM":
                lines.append(f"    c->r[{ra}] = {ea_opt()}; mil1750a_set_cs(c, c->r[{ra}], 0);")
            elif mn == "LISP":
                lines.append(f"    c->r[{ra}] = {rb + 1}u; mil1750a_set_cs(c, c->r[{ra}], 0);")
            elif mn == "LISN":
                val = (-(rb + 1)) & 0xFFFF
                lines.append(f"    c->r[{ra}] = 0x{val:04X}u; mil1750a_set_cs(c, c->r[{ra}], 0);")
            elif mn == "ST":
                lines.append(f"    mil1750a_w16(c, {ea_opt()}, c->r[{ra}]);")
            elif mn == "STX":
                assert ins.word1 is not None
                lines.append(f"    mil1750a_w16(c, (uint16_t)(0x{ins.word1:04X}u + c->r[{rb}]), c->r[{ra}]);")
            elif mn == "AR":
                lines.append(f"    {{ uint32_t s = (uint32_t)c->r[{ra}] + (uint32_t)c->r[{rb}]; c->r[{ra}] = (uint16_t)s; mil1750a_set_cs(c, c->r[{ra}], s > 0xFFFFu); }}")
            elif mn == "A":
                lines.append(f"    {{ uint32_t s = (uint32_t)c->r[{ra}] + (uint32_t)mil1750a_r16(c, {ea_opt()}); c->r[{ra}] = (uint16_t)s; mil1750a_set_cs(c, c->r[{ra}], s > 0xFFFFu); }}")
            elif mn == "AIM":
                assert ins.word1 is not None
                lines.append(f"    {{ uint32_t s = (uint32_t)c->r[{ra}] + 0x{ins.word1:04X}u; c->r[{ra}] = (uint16_t)s; mil1750a_set_cs(c, c->r[{ra}], s > 0xFFFFu); }}")
            elif mn == "SR":
                lines.append(f"    {{ int nb = (c->r[{ra}] >= c->r[{rb}]); c->r[{ra}] = (uint16_t)(c->r[{ra}] - c->r[{rb}]); mil1750a_set_cs(c, c->r[{ra}], nb); }}")
            elif mn == "S":
                lines.append(f"    {{ uint16_t mv = mil1750a_r16(c, {ea_opt()}); int nb = (c->r[{ra}] >= mv); c->r[{ra}] = (uint16_t)(c->r[{ra}] - mv); mil1750a_set_cs(c, c->r[{ra}], nb); }}")
            elif mn == "SIM":
                assert ins.word1 is not None
                lines.append(f"    {{ int nb = (c->r[{ra}] >= 0x{ins.word1:04X}u); c->r[{ra}] = (uint16_t)(c->r[{ra}] - 0x{ins.word1:04X}u); mil1750a_set_cs(c, c->r[{ra}], nb); }}")
            elif mn == "ANDR":
                lines.append(f"    c->r[{ra}] = (uint16_t)(c->r[{ra}] & c->r[{rb}]); mil1750a_set_cs(c, c->r[{ra}], 0);")
            elif mn == "ORR":
                lines.append(f"    c->r[{ra}] = (uint16_t)(c->r[{ra}] | c->r[{rb}]); mil1750a_set_cs(c, c->r[{ra}], 0);")
            elif mn == "XORR":
                lines.append(f"    c->r[{ra}] = (uint16_t)(c->r[{ra}] ^ c->r[{rb}]); mil1750a_set_cs(c, c->r[{ra}], 0);")
            elif mn == "CR":
                lines.append(f"    mil1750a_cmp16(c, c->r[{ra}], c->r[{rb}]);")
            elif mn == "CIM":
                assert ins.word1 is not None
                lines.append(f"    mil1750a_cmp16(c, c->r[{ra}], 0x{ins.word1:04X}u);")
            elif mn == "SLL":
                cnt = rb + 1
                lines.append(f"    c->r[{ra}] = (uint16_t)((uint32_t)c->r[{ra}] << {cnt}u); mil1750a_set_cs(c, c->r[{ra}], 0);")
            elif mn == "SRL":
                cnt = rb + 1
                lines.append(f"    c->r[{ra}] = (uint16_t)((uint32_t)c->r[{ra}] >> {cnt}u); mil1750a_set_cs(c, c->r[{ra}], 0);")
            elif mn == "XIO":
                lines.append(f"    {{ uint16_t cmd = {ea_opt()};")
                lines.append(f"      if (cmd & 0x8000u) {{ c->r[{ra}] = mil1750a_xio_in(c, (uint16_t)(cmd & 0x7FFFu)); mil1750a_set_cs(c, c->r[{ra}], 0); }}")
                lines.append(f"      else {{ mil1750a_xio_out(c, (uint16_t)(cmd & 0x7FFFu), c->r[{ra}]); }} }}")
            elif mn == "BR":
                assert ins.target is not None
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "JC":
                assert ins.target is not None
                lines.append(f"    if ((c->sw & 0x{ra:X}u) != 0u) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "BEZ":
                assert ins.target is not None
                lines.append(f"    if (c->sw & MIL1750A_CS_Z) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "BNZ":
                assert ins.target is not None
                lines.append(f"    if (!(c->sw & MIL1750A_CS_Z)) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "BLT":
                assert ins.target is not None
                lines.append(f"    if (c->sw & MIL1750A_CS_N) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "BGT":
                assert ins.target is not None
                lines.append(f"    if (c->sw & MIL1750A_CS_P) {{ {jump_expr(ins.target)} }}")
                lines.append(f"    {jump_expr(nxt)}")
                terminated = True
            elif mn == "SJS":
                assert ins.target is not None
                lines.append(f"    c->r[{ra}] = (uint16_t)(c->r[{ra}] - 1u);")
                lines.append(f"    mil1750a_w16(c, c->r[{ra}], 0x{nxt:04X}u);")
                lines.append(f"    {jump_expr(ins.target)}")
                terminated = True
            elif mn == "URS":
                lines.append(f"    {{ uint16_t ret_pc = mil1750a_r16(c, c->r[{ra}]);")
                lines.append(f"      c->r[{ra}] = (uint16_t)(c->r[{ra}] + 1u);")
                lines.append("      if (ret_pc == MIL1750A_RET_SENTINEL) return;")
                lines.append(f"      c->pc = ret_pc; JANUS_MUSTTAIL return {pfx}_dispatch(c); }}")
                terminated = True
            else:
                raise UnsupportedInstructionError(f"MIL-STD-1750A lifter unhandled {mn} at 0x{ins.address:04X}")

        if not terminated:
            fall = (blk[-1].address + blk[-1].size_words) & 0xFFFF
            lines.append(f"    {jump_expr(fall)}")
        lines.append("}")
        lines.append("")

    lines.append(f"static void {pfx}_dispatch(janus_mil1750a_cpu_t *c) {{")
    lines.append("    uint16_t target = c->pc;")
    lines.append("    if (target == MIL1750A_RET_SENTINEL) return;")
    lines.append("    switch (target) {")
    for va in sorted(blocks.keys()):
        lines.append(f"    case 0x{va:04X}u: JANUS_MUSTTAIL return {bb_name(va)}(c);")
    lines.append("    default:")
    lines.append("        c->fault++;")
    lines.append("        c->halt_flag = 1u;")
    lines.append("        if (c->bus) { c->bus->trap_count++; c->bus->last_trap_target = target; }")
    lines.append("        return;")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append(f"static void {pfx}_call(janus_mil1750a_cpu_t *c, uint16_t entry_va) {{")
    lines.append("    c->r[15] = (uint16_t)(c->r[15] - 1u);")
    lines.append("    mil1750a_w16(c, c->r[15], MIL1750A_RET_SENTINEL);")
    lines.append(f"    c->pc = entry_va; {pfx}_dispatch(c);")
    lines.append("}")

    return LiftResult(
        c_source="\n".join(lines) + "\n",
        prefix=pfx,
        driver_name=drv.name,
        input_sha256=drv.sha256,
        arch="mil1750a",
        entry_va=drv.entry_va,
        block_count=len(blocks),
        insn_count=total_insns,
        discovered_vas=sorted(blocks.keys()),
        import_names=[],
        vmm_services=[],
        unsupported=unsupported,
    )


class Mil1750aAsm:
    """Clean-room two-pass big-endian MIL-STD-1750A assembler."""

    def __init__(self, origin_word: int = MIL1750A_LOAD_ADDR_DEFAULT) -> None:
        self.origin = origin_word
        self.words: List[int] = []
        self.labels: Dict[str, int] = {}
        self._fixups: List[Tuple[int, str, str, int]] = []  # (word_idx, kind, label, wpc)

    @property
    def pc(self) -> int:
        return self.origin + len(self.words)

    def label(self, name: str) -> "Mil1750aAsm":
        if name in self.labels:
            raise ValueError(f"Duplicate MIL-STD-1750A label: {name}")
        self.labels[name] = self.pc
        return self

    def dw(self, vals: Sequence[int]) -> "Mil1750aAsm":
        for v in vals:
            self.words.append(v & 0xFFFF)
        return self

    def _w(self, w: int) -> None:
        self.words.append(w & 0xFFFF)

    def _emit_op2(self, op: int, ra: int, rb: int, arg: Union[int, str]) -> "Mil1750aAsm":
        self._w(((op & 0xFF) << 8) | ((ra & 0xF) << 4) | (rb & 0xF))
        if isinstance(arg, str):
            self._fixups.append((len(self.words), "abs16", arg, self.pc))
            self._w(0)
        else:
            self._w(arg & 0xFFFF)
        return self

    def nop(self) -> "Mil1750aAsm":
        self._w(0x4F00)
        return self

    def lr(self, ra: int, rb: int) -> "Mil1750aAsm":
        self._w(0x8100 | ((ra & 0xF) << 4) | (rb & 0xF))
        return self

    def l(self, ra: int, addr: Union[int, str], rx: int = 0) -> "Mil1750aAsm":
        return self._emit_op2(0x80, ra, rx, addr)

    def lx(self, ra: int, disp: Union[int, str], rx: int) -> "Mil1750aAsm":
        return self._emit_op2(0x84, ra, rx, disp)

    def lim(self, ra: int, imm: Union[int, str], rx: int = 0) -> "Mil1750aAsm":
        return self._emit_op2(0x85, ra, rx, imm)

    def lisp(self, ra: int, n: int) -> "Mil1750aAsm":
        assert 1 <= n <= 16
        self._w(0x8200 | ((ra & 0xF) << 4) | ((n - 1) & 0xF))
        return self

    def lisn(self, ra: int, n: int) -> "Mil1750aAsm":
        assert 1 <= n <= 16
        self._w(0x8300 | ((ra & 0xF) << 4) | ((n - 1) & 0xF))
        return self

    def st(self, ra: int, addr: Union[int, str], rx: int = 0) -> "Mil1750aAsm":
        return self._emit_op2(0x90, ra, rx, addr)

    def stx(self, ra: int, disp: Union[int, str], rx: int) -> "Mil1750aAsm":
        return self._emit_op2(0x91, ra, rx, disp)

    def ar(self, ra: int, rb: int) -> "Mil1750aAsm":
        self._w(0xA100 | ((ra & 0xF) << 4) | (rb & 0xF))
        return self

    def a(self, ra: int, addr: Union[int, str], rx: int = 0) -> "Mil1750aAsm":
        return self._emit_op2(0xA0, ra, rx, addr)

    def aim(self, ra: int, imm: int) -> "Mil1750aAsm":
        return self._emit_op2(0x4A, ra, 0, imm)

    def sr(self, ra: int, rb: int) -> "Mil1750aAsm":
        self._w(0xB100 | ((ra & 0xF) << 4) | (rb & 0xF))
        return self

    def s(self, ra: int, addr: Union[int, str], rx: int = 0) -> "Mil1750aAsm":
        return self._emit_op2(0xB0, ra, rx, addr)

    def sim(self, ra: int, imm: int) -> "Mil1750aAsm":
        return self._emit_op2(0xB2, ra, 0, imm)

    def andr(self, ra: int, rb: int) -> "Mil1750aAsm":
        self._w(0xE200 | ((ra & 0xF) << 4) | (rb & 0xF))
        return self

    def orr(self, ra: int, rb: int) -> "Mil1750aAsm":
        self._w(0xE000 | ((ra & 0xF) << 4) | (rb & 0xF))
        return self

    def xorr(self, ra: int, rb: int) -> "Mil1750aAsm":
        self._w(0xE400 | ((ra & 0xF) << 4) | (rb & 0xF))
        return self

    def cr(self, ra: int, rb: int) -> "Mil1750aAsm":
        self._w(0xF100 | ((ra & 0xF) << 4) | (rb & 0xF))
        return self

    def cim(self, ra: int, imm: int) -> "Mil1750aAsm":
        return self._emit_op2(0xF2, ra, 0, imm)

    def sll(self, ra: int, count: int) -> "Mil1750aAsm":
        assert 1 <= count <= 16
        self._w(0x6000 | ((ra & 0xF) << 4) | ((count - 1) & 0xF))
        return self

    def srl(self, ra: int, count: int) -> "Mil1750aAsm":
        assert 1 <= count <= 16
        self._w(0x6100 | ((ra & 0xF) << 4) | ((count - 1) & 0xF))
        return self

    def xio(self, ra: int, cmd: int, rx: int = 0) -> "Mil1750aAsm":
        return self._emit_op2(0x48, ra, rx, cmd)

    def br(self, target: Union[int, str]) -> "Mil1750aAsm":
        return self._emit_op2(0x74, 0xF, 0, target)

    def jc(self, cond_mask: int, target: Union[int, str]) -> "Mil1750aAsm":
        return self._emit_op2(0x74, cond_mask & 0xF, 0, target)

    def _emit_rel(self, op: int, label: str) -> "Mil1750aAsm":
        self._fixups.append((len(self.words), "rel8", label, self.pc))
        self._w((op & 0xFF) << 8)
        return self

    def bez(self, label: str) -> "Mil1750aAsm":
        return self._emit_rel(0x75, label)

    def blt(self, label: str) -> "Mil1750aAsm":
        return self._emit_rel(0x76, label)

    def bgt(self, label: str) -> "Mil1750aAsm":
        return self._emit_rel(0x79, label)

    def bnz(self, label: str) -> "Mil1750aAsm":
        return self._emit_rel(0x7A, label)

    def sjs(self, ra: int, target: Union[int, str]) -> "Mil1750aAsm":
        return self._emit_op2(0x7E, ra, 0, target)

    def urs(self, ra: int = 15) -> "Mil1750aAsm":
        self._w(0x7F00 | ((ra & 0xF) << 4))
        return self

    def finish(self) -> Tuple[bytes, Dict[str, int]]:
        words = list(self.words)
        for idx, kind, lbl, wpc in self._fixups:
            if lbl not in self.labels:
                raise ValueError(f"Unresolved MIL-STD-1750A label: {lbl}")
            tgt = self.labels[lbl]
            if kind == "abs16":
                words[idx] = tgt & 0xFFFF
            elif kind == "rel8":
                rel = tgt - wpc
                if not (-128 <= rel <= 127):
                    raise ValueError(f"MIL-STD-1750A rel8 branch out of range to {lbl}: {rel}")
                words[idx] = (words[idx] & 0xFF00) | (rel & 0xFF)
            else:
                raise ValueError(f"Unknown MIL-STD-1750A fixup kind {kind}")
        raw = b"".join(struct.pack(">H", w) for w in words)
        return raw, dict(self.labels)


class Mil1750aRefCPU:
    """Independent pure-Python big-endian MIL-STD-1750A reference CPU."""

    def __init__(
        self,
        image_bytes: bytes,
        *,
        load_addr: int = MIL1750A_LOAD_ADDR_DEFAULT,
        xio_in: Optional[Callable[[int], int]] = None,
        xio_out: Optional[Callable[[int, int], None]] = None,
    ) -> None:
        self.mem = [0] * 0x10000
        for i in range(0, len(image_bytes), 2):
            self.mem[(load_addr + i // 2) & 0xFFFF] = struct.unpack_from(">H", image_bytes, i)[0]
        self.xio_in_cb = xio_in
        self.xio_out_cb = xio_out
        self.r = [0] * 16
        self.r[15] = MIL1750A_SP_INIT
        self.sw = 0
        self.pc = 0
        self.insn_count = 0
        self.fault = 0

    def _set_cs(self, val: int, carry: bool = False) -> None:
        val &= 0xFFFF
        sv = _i16(val)
        cs = MIL1750A_CS_C if carry else 0
        if sv > 0:
            cs |= MIL1750A_CS_P
        elif sv == 0:
            cs |= MIL1750A_CS_Z
        else:
            cs |= MIL1750A_CS_N
        self.sw = (self.sw & ~MIL1750A_CS_MASK) | cs

    def _cmp16(self, a: int, b: int) -> None:
        a &= 0xFFFF
        b &= 0xFFFF
        sa, sb = _i16(a), _i16(b)
        cs = MIL1750A_CS_C if a >= b else 0
        if sa > sb:
            cs |= MIL1750A_CS_P
        elif sa == sb:
            cs |= MIL1750A_CS_Z
        else:
            cs |= MIL1750A_CS_N
        self.sw = (self.sw & ~MIL1750A_CS_MASK) | cs

    def run(self, entry_va: int, *, max_steps: int = 200000) -> Dict[str, Any]:
        self.r[15] = (self.r[15] - 1) & 0xFFFF
        self.mem[self.r[15]] = MIL1750A_RET_SENTINEL
        self.pc = entry_va & 0xFFFF

        for _ in range(max_steps):
            w0 = self.mem[self.pc]
            w1 = self.mem[(self.pc + 1) & 0xFFFF]
            raw = struct.pack(">HH", w0, w1)
            ins = decode_mil1750a_insn(raw, self.pc, base_word=self.pc)
            self.insn_count += 1
            mn = ins.mnemonic
            ra, rb = ins.ra, ins.rb
            nxt = (self.pc + ins.size_words) & 0xFFFF

            def ea_opt() -> int:
                assert ins.word1 is not None
                return (ins.word1 + (self.r[rb] if rb else 0)) & 0xFFFF

            if mn == "NOP":
                self.pc = nxt
            elif mn == "LR":
                self.r[ra] = self.r[rb]
                self._set_cs(self.r[ra])
                self.pc = nxt
            elif mn == "L":
                self.r[ra] = self.mem[ea_opt()]
                self._set_cs(self.r[ra])
                self.pc = nxt
            elif mn == "LX":
                assert ins.word1 is not None
                self.r[ra] = self.mem[(ins.word1 + self.r[rb]) & 0xFFFF]
                self._set_cs(self.r[ra])
                self.pc = nxt
            elif mn == "LIM":
                self.r[ra] = ea_opt()
                self._set_cs(self.r[ra])
                self.pc = nxt
            elif mn == "LISP":
                self.r[ra] = rb + 1
                self._set_cs(self.r[ra])
                self.pc = nxt
            elif mn == "LISN":
                self.r[ra] = (-(rb + 1)) & 0xFFFF
                self._set_cs(self.r[ra])
                self.pc = nxt
            elif mn == "ST":
                self.mem[ea_opt()] = self.r[ra]
                self.pc = nxt
            elif mn == "STX":
                assert ins.word1 is not None
                self.mem[(ins.word1 + self.r[rb]) & 0xFFFF] = self.r[ra]
                self.pc = nxt
            elif mn == "AR":
                s = self.r[ra] + self.r[rb]
                self.r[ra] = s & 0xFFFF
                self._set_cs(self.r[ra], s > 0xFFFF)
                self.pc = nxt
            elif mn == "A":
                s = self.r[ra] + self.mem[ea_opt()]
                self.r[ra] = s & 0xFFFF
                self._set_cs(self.r[ra], s > 0xFFFF)
                self.pc = nxt
            elif mn == "AIM":
                assert ins.word1 is not None
                s = self.r[ra] + ins.word1
                self.r[ra] = s & 0xFFFF
                self._set_cs(self.r[ra], s > 0xFFFF)
                self.pc = nxt
            elif mn == "SR":
                nb = self.r[ra] >= self.r[rb]
                self.r[ra] = (self.r[ra] - self.r[rb]) & 0xFFFF
                self._set_cs(self.r[ra], nb)
                self.pc = nxt
            elif mn == "S":
                mv = self.mem[ea_opt()]
                nb = self.r[ra] >= mv
                self.r[ra] = (self.r[ra] - mv) & 0xFFFF
                self._set_cs(self.r[ra], nb)
                self.pc = nxt
            elif mn == "SIM":
                assert ins.word1 is not None
                nb = self.r[ra] >= ins.word1
                self.r[ra] = (self.r[ra] - ins.word1) & 0xFFFF
                self._set_cs(self.r[ra], nb)
                self.pc = nxt
            elif mn == "ANDR":
                self.r[ra] &= self.r[rb]
                self._set_cs(self.r[ra])
                self.pc = nxt
            elif mn == "ORR":
                self.r[ra] |= self.r[rb]
                self._set_cs(self.r[ra])
                self.pc = nxt
            elif mn == "XORR":
                self.r[ra] ^= self.r[rb]
                self._set_cs(self.r[ra])
                self.pc = nxt
            elif mn == "CR":
                self._cmp16(self.r[ra], self.r[rb])
                self.pc = nxt
            elif mn == "CIM":
                assert ins.word1 is not None
                self._cmp16(self.r[ra], ins.word1)
                self.pc = nxt
            elif mn == "SLL":
                self.r[ra] = (self.r[ra] << (rb + 1)) & 0xFFFF
                self._set_cs(self.r[ra])
                self.pc = nxt
            elif mn == "SRL":
                self.r[ra] = (self.r[ra] >> (rb + 1)) & 0xFFFF
                self._set_cs(self.r[ra])
                self.pc = nxt
            elif mn == "XIO":
                cmd = ea_opt()
                if cmd & 0x8000:
                    ch = cmd & 0x7FFF
                    self.r[ra] = (self.xio_in_cb(ch) & 0xFFFF) if self.xio_in_cb is not None else 0
                    self._set_cs(self.r[ra])
                else:
                    ch = cmd & 0x7FFF
                    if self.xio_out_cb is not None:
                        self.xio_out_cb(ch, self.r[ra])
                self.pc = nxt
            elif mn == "BR":
                assert ins.target is not None
                self.pc = ins.target
            elif mn == "JC":
                assert ins.target is not None
                self.pc = ins.target if (self.sw & ra) else nxt
            elif mn == "BEZ":
                assert ins.target is not None
                self.pc = ins.target if (self.sw & MIL1750A_CS_Z) else nxt
            elif mn == "BNZ":
                assert ins.target is not None
                self.pc = ins.target if not (self.sw & MIL1750A_CS_Z) else nxt
            elif mn == "BLT":
                assert ins.target is not None
                self.pc = ins.target if (self.sw & MIL1750A_CS_N) else nxt
            elif mn == "BGT":
                assert ins.target is not None
                self.pc = ins.target if (self.sw & MIL1750A_CS_P) else nxt
            elif mn == "SJS":
                assert ins.target is not None
                self.r[ra] = (self.r[ra] - 1) & 0xFFFF
                self.mem[self.r[ra]] = nxt
                self.pc = ins.target
            elif mn == "URS":
                ret_pc = self.mem[self.r[ra]]
                self.r[ra] = (self.r[ra] + 1) & 0xFFFF
                if ret_pc == MIL1750A_RET_SENTINEL:
                    break
                self.pc = ret_pc
            else:
                self.fault += 1
                break
        else:
            self.fault += 1

        return {
            "r": list(self.r),
            "sw": self.sw,
            "insn_count": self.insn_count,
            "fault": self.fault,
        }


def package_mil1750a_bin(
    payload_bytes: bytes,
    *,
    entry_va: int = MIL1750A_LOAD_ADDR_DEFAULT,
    load_addr: int = MIL1750A_LOAD_ADDR_DEFAULT,
) -> bytes:
    """Package big-endian MIL-STD-1750A words into an authentic `MIL1750A_BIN` image."""
    if len(payload_bytes) == 0 or len(payload_bytes) % 2 != 0:
        raise ValueError("MIL1750A_BIN payload must be a non-empty even number of bytes")
    word_count = len(payload_bytes) // 2
    if not (load_addr <= entry_va < load_addr + word_count):
        raise ValueError(f"MIL1750A_BIN entry 0x{entry_va:04X} outside loaded word range")
    words = struct.unpack(f">{word_count}H", payload_bytes)
    cksum = (sum(words) + 0x1750) & 0xFFFF
    hdr = struct.pack(">6sHHHHH", MIL1750A_BIN_MAGIC, 1, entry_va, load_addr, word_count, cksum)
    return hdr + payload_bytes


def parse_mil1750a_bin(raw: bytes, *, name: str = "avionics.1750a") -> LoadedDriver:
    """Parse and strictly validate a `MIL1750A_BIN` big-endian avionics image."""
    if len(raw) < MIL1750A_BIN_HEADER_SIZE:
        raise ValueError(f"MIL1750A_BIN too small ({len(raw)} B)")
    magic, version, entry_va, load_addr, word_count, cksum = struct.unpack_from(">6sHHHHH", raw, 0)
    if magic != MIL1750A_BIN_MAGIC:
        raise ValueError(f"MIL1750A_BIN bad magic: {magic!r}")
    if version != 1:
        raise ValueError(f"MIL1750A_BIN unsupported version: {version}")
    if word_count == 0 or len(raw) != MIL1750A_BIN_HEADER_SIZE + word_count * 2:
        raise ValueError(f"MIL1750A_BIN length mismatch: words={word_count}, len={len(raw)}")
    if not (load_addr <= entry_va < load_addr + word_count):
        raise ValueError(f"MIL1750A_BIN entry 0x{entry_va:04X} outside [0x{load_addr:04X}, 0x{load_addr + word_count:04X})")
    payload = raw[MIL1750A_BIN_HEADER_SIZE:]
    words = struct.unpack(f">{word_count}H", payload)
    exp_cksum = (sum(words) + 0x1750) & 0xFFFF
    if cksum != exp_cksum:
        raise ValueError(f"MIL1750A_BIN checksum mismatch: header=0x{cksum:04X}, computed=0x{exp_cksum:04X}")

    return LoadedDriver(
        name=name,
        source_path=name,
        sha256=hashlib.sha256(raw).hexdigest(),
        raw_size=len(raw),
        fmt="MIL1750A_BIN",
        arch="mil1750a",
        image_base=load_addr,
        entry_va=entry_va,
        image=bytearray(payload),
        sections=[
            SectionInfo(
                name=".text",
                vaddr=load_addr,
                vsize=len(payload),
                raw_size=len(payload),
                characteristics=IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
            )
        ],
    )


def expected_mil1750a_arp_frame() -> bytes:
    return _build_arp_frame(MIL1750A_ARP_MAC, MIL1750A_ARP_SENTINEL)


class Mil1553bAndNe2kModel:
    """Combined MIL-STD-1553B Avionics Bus + DP8390/NE2000 Bridge XIO Device Model."""

    def __init__(self, *, present: bool = True) -> None:
        self.present = present
        self.nic = Dp8390DeviceModel(card_present=present)
        self.bus_1553_cmds: List[int] = []
        self.bus_1553_data: List[int] = []
        self.bus_1553_status = MIL1553B_STATUS_RT3_OK if present else 0xFFFF

    def xio_in(self, ch: int) -> int:
        if not self.present:
            return 0xFFFF
        if ch == 0x0102:
            return self.bus_1553_status
        if 0x0000 <= ch <= 0x000F:
            return self.nic.read_reg(ch)
        return 0xFFFF

    def xio_out(self, ch: int, val: int) -> None:
        if not self.present:
            return
        if ch == 0x0100:
            self.bus_1553_cmds.append(val & 0xFFFF)
        elif ch == 0x0101:
            self.bus_1553_data.append(val & 0xFFFF)
        elif 0x0000 <= ch <= 0x000F:
            self.nic.write_reg(ch, val & 0xFF)


def build_sample_mil1750a_avionics(*, mutate_break_io: bool = False) -> bytes:
    """Build an authentic MIL-STD-1750A avionics image driving MIL-STD-1553B + DP8390/NE2000."""
    asm = Mil1750aAsm(origin_word=MIL1750A_LOAD_ADDR_DEFAULT)
    asm.label("main")

    # 1. Probe MIL-STD-1553B RT3 status word via XIO read 0x8102
    asm.xio(1, 0x8102)
    asm.cim(1, MIL1553B_STATUS_RT3_OK)
    asm.bez("bus_online")
    asm.lim(0, 0xFFFF).urs(15)

    asm.label("bus_online")
    # 2. Issue MIL-STD-1553B Command Word (RT=3, T/R=0, SA=5, WC=4 -> 0x18A4) + 4 telemetry words
    asm.lim(1, MIL1553B_CMD_RT3_SA5_WC4).xio(1, 0x0100)
    asm.lim(2, "telem_words")
    asm.lisp(3, len(MIL1553B_TELEMETRY_WORDS))
    asm.label("telem_lp")
    asm.lx(1, 0, 2).xio(1, 0x0101)
    asm.aim(2, 1).sim(3, 1).bnz("telem_lp")

    # 3. Probe DP8390/NE2000 ISR via XIO read 0x8007; 0xFF means absent
    asm.xio(1, 0x8007)
    asm.cim(1, 0x00FF)
    asm.bnz("nic_present")
    asm.lim(0, 0xFFFF).urs(15)

    asm.label("nic_present")
    for ch, val in [
        (0x00, 0x21), (0x0E, 0x48), (0x01, 0x46), (0x02, 0x80),
        (0x03, 0x46), (0x07, 0xFF), (0x00, 0x22), (0x0C, 0x04),
        (0x0D, 0x00), (0x08, 0x00), (0x09, 0x40), (0x0A, 60),
        (0x0B, 0x00), (0x00, 0x12),
    ]:
        asm.lim(1, val).xio(1, ch)

    # Stream 60-byte avionics ARP frame from embedded words (1 byte per word) via XIO 0x000F
    asm.lim(2, "arp_frame_words")
    asm.lim(3, 60)
    asm.label("tx_lp")
    asm.lx(1, 0, 2).xio(1, 0x000F)
    asm.aim(2, 1).sim(3, 1).bnz("tx_lp")

    tx_cr = 0x21 if mutate_break_io else 0x26
    for ch, val in [(0x04, 0x40), (0x05, 60), (0x06, 0x00), (0x00, tx_cr)]:
        asm.lim(1, val).xio(1, ch)

    asm.lim(0, 60).urs(15)

    asm.label("telem_words")
    asm.dw(MIL1553B_TELEMETRY_WORDS)
    asm.label("arp_frame_words")
    asm.dw(list(expected_mil1750a_arp_frame()))

    payload, labels = asm.finish()
    return package_mil1750a_bin(payload, entry_va=labels["main"], load_addr=MIL1750A_LOAD_ADDR_DEFAULT)


def certify_mil1750a_semantics(inject_mutation: bool = False) -> RiscCertReport:
    """8-case differential/semantic certifier comparing Mil1750aRefCPU vs ARM64 `-O2` lifted C."""
    def c1(a: Mil1750aAsm) -> None:
        a.lisp(1, 16).lisn(2, 5).ar(1, 2).aim(1, 0x0020).lr(0, 1).urs(15)

    def c2(a: Mil1750aAsm) -> None:
        a.lim(1, 0xF000).lim(2, 0x2000).ar(1, 2).sim(1, 0x0500).sr(1, 2).lr(0, 1).urs(15)

    def c3(a: Mil1750aAsm) -> None:
        a.lim(1, 0xF0F0).lim(2, 0x0FF0).andr(1, 2).lim(3, 0x000A).orr(1, 3)
        a.lim(4, 0x0F0F).xorr(1, 4).lr(0, 1).urs(15)

    def c4(a: Mil1750aAsm) -> None:
        a.lim(1, 0x00A5).sll(1, 4).srl(1, 2).lr(0, 1).urs(15)

    def c5(a: Mil1750aAsm) -> None:
        a.lim(1, 0x2200).lim(2, 0x1750).st(2, 0x2200)
        a.lim(3, 0x0001).lim(4, 0x1553).stx(4, 0x2200, 3)
        a.l(0, 0x2200).lx(5, 0x2200, 3).ar(0, 5).urs(15)

    def c6(a: Mil1750aAsm) -> None:
        a.lim(1, 0xFFFE).cim(1, 0x0002).blt("lt6")
        a.lim(0, 0xEEEE).br("end6")
        a.label("lt6").lim(2, 5).cr(2, 1).bgt("gt6")
        a.lim(0, 0xDDDD).br("end6")
        a.label("gt6").sim(2, 5).bez("eq6")
        a.lim(0, 0xCCCC).br("end6")
        a.label("eq6").aim(2, 42).bnz("nz6")
        a.lim(0, 0xBBBB).br("end6")
        a.label("nz6").lr(0, 2)
        a.label("end6").urs(15)

    def c7(a: Mil1750aAsm) -> None:
        a.lim(0, 10).sjs(15, "sub7a").br("end7")
        a.label("sub7a").aim(0, 5).sjs(15, "sub7b").urs(15)
        a.label("sub7b").aim(0, 7).urs(15)
        a.label("end7").urs(15)

    def c8(a: Mil1750aAsm) -> None:
        a.lim(1, 0x18A4).xio(1, 0x0100).xio(0, 0x8100).aim(0, 1).urs(15)

    cases: List[Tuple[str, Callable[[Mil1750aAsm], None]]] = [
        ("lisp_lisn_ar_aim_lr", c1),
        ("carry_add_sub_sim_sr", c2),
        ("logic_andr_orr_xorr", c3),
        ("shifts_sll_srl", c4),
        ("big_endian_st_stx_l_lx", c5),
        ("signed_cmp_blt_bgt_bez_bnz", c6),
        ("nested_sjs_urs_br", c7),
        ("xio_mil1553b_roundtrip", c8),
    ]

    asm = Mil1750aAsm(origin_word=MIL1750A_LOAD_ADDR_DEFAULT)
    entry_labels: List[str] = []
    for idx, (cname, builder) in enumerate(cases):
        lbl = f"case_{idx}_{cname}"
        entry_labels.append(lbl)
        asm.label(lbl)
        builder(asm)
    payload, labels = asm.finish()
    img = package_mil1750a_bin(payload, entry_va=labels[entry_labels[0]], load_addr=MIL1750A_LOAD_ADDR_DEFAULT)
    drv = parse_mil1750a_bin(img, name="cert_mil1750a.1750a")
    seeds = [labels[lbl] for lbl in entry_labels]
    lifted = lift_mil1750a_driver(drv, prefix="cert_mil1750a", extra_seeds=seeds, strict=True)
    lifted_c = lifted.c_source
    if inject_mutation:
        mutated_c = lifted_c.replace(
            "if (sa > sb) cs |= MIL1750A_CS_P;",
            "if (sa < sb) cs |= MIL1750A_CS_P;",
            1,
        )
        assert mutated_c != lifted_c, "MIL-STD-1750A certifier mutation control did not match!"
        lifted_c = mutated_c

    ref_results: List[Dict[str, Any]] = []
    for va in seeds:
        xio_regs: Dict[int, int] = {}

        def xin(ch: int, xr: Dict[int, int] = xio_regs) -> int:
            return xr.get(ch, 0)

        def xout(ch: int, v: int, xr: Dict[int, int] = xio_regs) -> None:
            xr[ch] = (v ^ 0x00FF) & 0xFFFF

        rcpu = Mil1750aRefCPU(payload, load_addr=MIL1750A_LOAD_ADDR_DEFAULT, xio_in=xin, xio_out=xout)
        ref_results.append(rcpu.run(va))

    harness = [
        "#include <stdio.h>",
        "#include <string.h>",
        lifted_c,
        "static uint16_t g_xio[512];",
        "static uint32_t cert_xin(janus_bus_t *b, uint16_t ch, int w) { (void)b; (void)w; return g_xio[ch & 511u]; }",
        "static void cert_xout(janus_bus_t *b, uint16_t ch, uint32_t v, int w) { (void)b; (void)w; g_xio[ch & 511u] = (uint16_t)((v ^ 0x00FFu) & 0xFFFFu); }",
        f"static const uint16_t SEEDS[{len(seeds)}] = {{ " + ", ".join(f"0x{s:04X}u" for s in seeds) + " };",
        "int main(void) {",
        "    static uint8_t ram[131072];",
        f"    for (int i = 0; i < {len(seeds)}; ++i) {{",
        "        memset(ram, 0, sizeof(ram)); memset(g_xio, 0, sizeof(g_xio));",
        "        memcpy(&ram[CERT_MIL1750A_LOAD_WORD_BASE * 2u], cert_mil1750a_image_bytes, CERT_MIL1750A_IMAGE_BYTES);",
        "        janus_bus_t bus; memset(&bus, 0, sizeof(bus));",
        "        bus.port_in = cert_xin; bus.port_out = cert_xout;",
        "        janus_bus_map(&bus, 0u, sizeof(ram), ram, JANUS_MEM_RAM);",
        "        janus_mil1750a_cpu_t cpu; memset(&cpu, 0, sizeof(cpu));",
        f"        cpu.r[15] = 0x{MIL1750A_SP_INIT:04X}u; cpu.bus = &bus;",
        "        cert_mil1750a_call(&cpu, SEEDS[i]);",
        '        printf("%d %u %u %u %u %u %u %u\\n", i, cpu.r[0], cpu.r[1], cpu.r[2], cpu.r[5], cpu.r[15], cpu.sw, cpu.fault);',
        "    }",
        "    return 0;",
        "}",
    ]
    with tempfile.TemporaryDirectory(prefix="janus_cert_1750a_") as td:
        bin_path = Path(td) / "cert_1750a"
        _compile_arm64_c("\n".join(harness), bin_path)
        out = _run_native_bin(bin_path)

    passed = 0
    failures: List[str] = []
    for line in out.strip().splitlines():
        parts = [int(x) for x in line.split()]
        idx = parts[0]
        got = {
            "r0": parts[1], "r1": parts[2], "r2": parts[3], "r5": parts[4],
            "r15": parts[5], "sw": parts[6], "fault": parts[7],
        }
        exp = ref_results[idx]
        ok = (
            got["fault"] == 0 and exp["fault"] == 0
            and got["r0"] == exp["r"][0]
            and got["r1"] == exp["r"][1]
            and got["r2"] == exp["r"][2]
            and got["r5"] == exp["r"][5]
            and got["r15"] == exp["r"][15]
            and got["sw"] == exp["sw"]
        )
        if ok:
            passed += 1
        else:
            failures.append(f"{cases[idx][0]}: got={got} exp={exp}")

    return RiscCertReport(
        arch="mil1750a",
        cases_tested=len(cases),
        cases_passed=passed,
        cases_failed=len(cases) - passed,
        failures=failures,
        mutation_caught=False,
    )


@dataclass
class Mil1750aTargetAudit:
    path: str
    target: str
    source_arch: str
    format: str
    size_bytes: int
    sha256: str
    native_mil1750a_recompiled: bool
    c_source_path: str
    activation_note: str
    valid: bool
    errors: List[str] = field(default_factory=list)


def _translate_arm64_to_mil1750a(drv: LoadedDriver) -> bytes:
    """Directly recompile an AArch64 hardware driver into authentic native MIL-STD-1750A `MIL1750A_BIN`.

    Register allocation on MIL-STD-1750A:
      - `R15`: hardware stack pointer (`SJS R15` / `URS R15`)
      - `R14`: pointer to `vregs[0..31]` virtual ARM64 register file in 1750A RAM
      - `R13`: virtual ARM64 Z flag (`1` if equal, `0` otherwise)
      - `R0..R5`: scratch registers for ALU, address calculation, and `XIO`
      - Virtual `x0` initialized to `0xE000` (XIO MMIO base); `sp` (`v[31]`) to `0x3000`.
    """
    if drv.imports:
        raise _UnsupportedRecompileOp(f"Driver {drv.name!r} has external imports")
    insns, _call_returns = _discover_arm64_insns(drv)
    if not insns:
        raise _UnsupportedRecompileOp(f"No reachable ARM64 instructions in {drv.name!r}")
    rodata_secs = _collect_arm64_rodata(drv)

    MMIO_BASE = 0xE000
    asm = Mil1750aAsm(origin_word=MIL1750A_LOAD_ADDR_DEFAULT)
    lbl_seq = 0

    def next_lbl(tag: str) -> str:
        nonlocal lbl_seq
        lbl_seq += 1
        return f"m1750_{tag}_{lbl_seq}"

    rodata_labels: List[Tuple[int, int, str, bytes]] = []
    for idx, (va_lo, va_hi, raw) in enumerate(rodata_secs):
        rodata_labels.append((va_lo, va_hi, f"rodata_{idx}", raw))

    def emit_read_vreg(r: Optional[int], dst: int) -> None:
        if r is None:
            asm.lim(dst, 0)
        else:
            asm.lx(dst, r, 14)

    def emit_write_vreg(r: Optional[int], src: int) -> None:
        if r is not None:
            asm.stx(src, r, 14)

    def emit_ea_to_r1(mem_op: Any) -> None:
        base_r, _ = _a64_reg_info(mem_op.mem.base)
        emit_read_vreg(base_r, 1)
        if mem_op.mem.index != 0:
            idx_r, _ = _a64_reg_info(mem_op.mem.index)
            emit_read_vreg(idx_r, 2)
            asm.ar(1, 2)
        disp = int(mem_op.mem.disp)
        if disp > 0:
            asm.aim(1, disp & 0xFFFF)
        elif disp < 0:
            asm.sim(1, (-disp) & 0xFFFF)

    asm.label("mil1750a_entry")
    asm.lim(14, "vregs")
    asm.lim(1, 0)
    for r in range(32):
        asm.stx(1, r, 14)
    asm.lim(1, MMIO_BASE).stx(1, 0, 14)
    asm.lim(1, 0x3000).stx(1, 31, 14)
    asm.lim(13, 0)
    asm.br(f"a64_{drv.entry_va:x}")

    for va in sorted(insns.keys()):
        ins = insns[va]
        mn = ins.mnemonic.lower()
        ops = ins.operands
        asm.label(f"a64_{va:x}")

        if mn == "nop":
            asm.nop()
            continue
        if mn == "b":
            asm.br(f"a64_{int(ops[0].imm):x}")
            continue
        if mn == "ret":
            emit_read_vreg(0, 0)
            asm.urs(15)
            continue
        if mn in ("adrp", "adr"):
            rd, _ = _a64_reg_info(ops[0].reg)
            imm_va = int(ops[1].imm)
            matched_lbl: Optional[Tuple[str, int]] = None
            for va_lo, va_hi, ro_lbl, _raw in rodata_labels:
                if va_lo <= imm_va < va_hi:
                    matched_lbl = (ro_lbl, imm_va - va_lo)
                    break
            if matched_lbl is not None:
                asm.lim(1, matched_lbl[0])
                if matched_lbl[1]:
                    asm.aim(1, matched_lbl[1])
            else:
                asm.lim(1, imm_va & 0xFFFF)
            emit_write_vreg(rd, 1)
            continue
        if mn in ("mov", "movz", "movn"):
            rd, _ = _a64_reg_info(ops[0].reg)
            src = ops[1]
            if src.type == A64.ARM64_OP_IMM:
                val = int(src.imm)
                if src.shift.type == A64.ARM64_SFT_LSL:
                    val <<= src.shift.value
                val = ((~val) if mn == "movn" else val) & 0xFFFF
                asm.lim(1, val)
            elif src.type == A64.ARM64_OP_REG:
                rs, _ = _a64_reg_info(src.reg)
                emit_read_vreg(rs, 1)
                if mn == "movn":
                    asm.lim(2, 0xFFFF).xorr(1, 2)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported 1750A mov at 0x{va:x}")
            emit_write_vreg(rd, 1)
            continue
        if mn in ("add", "sub"):
            rd, _ = _a64_reg_info(ops[0].reg)
            rn, _ = _a64_reg_info(ops[1].reg)
            emit_read_vreg(rn, 1)
            op2 = ops[2]
            if op2.type == A64.ARM64_OP_IMM:
                imm = int(op2.imm) & 0xFFFF
                if mn == "add":
                    asm.aim(1, imm)
                else:
                    asm.sim(1, imm)
            elif op2.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op2.reg)
                emit_read_vreg(rm, 2)
                if mn == "add":
                    asm.ar(1, 2)
                else:
                    asm.sr(1, 2)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported 1750A {mn} at 0x{va:x}")
            emit_write_vreg(rd, 1)
            continue
        if mn == "cmp":
            rn, _ = _a64_reg_info(ops[0].reg)
            emit_read_vreg(rn, 1)
            op1 = ops[1]
            if op1.type == A64.ARM64_OP_IMM:
                asm.cim(1, int(op1.imm) & 0xFFFF)
            elif op1.type == A64.ARM64_OP_REG:
                rm, _ = _a64_reg_info(op1.reg)
                emit_read_vreg(rm, 2)
                asm.cr(1, 2)
            else:
                raise _UnsupportedRecompileOp(f"Unsupported 1750A cmp at 0x{va:x}")
            eq_lbl = next_lbl("eq")
            end_lbl = next_lbl("end")
            asm.bez(eq_lbl)
            asm.lim(13, 0).br(end_lbl)
            asm.label(eq_lbl).lisp(13, 1)
            asm.label(end_lbl)
            continue
        if mn in ("b.eq", "b.ne"):
            tgt = f"a64_{int(ops[0].imm):x}"
            asm.cim(13, 1)
            if mn == "b.eq":
                asm.jc(MIL1750A_CS_Z, tgt)
            else:
                asm.jc(MIL1750A_CS_P | MIL1750A_CS_N, tgt)
            continue
        if mn in ("cbz", "cbnz"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_read_vreg(rt, 1)
            tgt = f"a64_{int(ops[1].imm):x}"
            asm.cim(1, 0)
            if mn == "cbz":
                asm.jc(MIL1750A_CS_Z, tgt)
            else:
                asm.jc(MIL1750A_CS_P | MIL1750A_CS_N, tgt)
            continue
        if mn in ("ldrb", "ldurb", "ldr", "ldur", "ldrh", "ldurh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_r1(ops[1])
            # Check unsigned EA >= MMIO_BASE (0xE000): R1 >=u 0xE000 -> CS_C set by CIM!
            ram_lbl = next_lbl("ld_ram")
            done_lbl = next_lbl("ld_done")
            asm.cim(1, MMIO_BASE)
            asm.jc(MIL1750A_CS_C, next_lbl_mmio := next_lbl("ld_mmio"))
            asm.br(ram_lbl)
            asm.label(next_lbl_mmio)
            # XIO read: channel = (R1 - 0xE000) | 0x8000 -> XIO R2, 0x8000, R1
            asm.sim(1, MMIO_BASE)
            asm.xio(2, 0x8000, 1)
            asm.br(done_lbl)
            asm.label(ram_lbl)
            asm.lx(2, 0, 1)
            asm.label(done_lbl)
            if mn in ("ldrb", "ldurb"):
                asm.lim(3, 0x00FF).andr(2, 3)
            emit_write_vreg(rt, 2)
            continue
        if mn in ("strb", "sturb", "str", "stur", "strh", "sturh"):
            rt, _ = _a64_reg_info(ops[0].reg)
            emit_ea_to_r1(ops[1])
            emit_read_vreg(rt, 2)
            if mn in ("strb", "sturb"):
                asm.lim(3, 0x00FF).andr(2, 3)
            ram_lbl = next_lbl("st_ram")
            mmio_lbl = next_lbl("st_mmio")
            done_lbl = next_lbl("st_done")
            asm.cim(1, MMIO_BASE)
            asm.jc(MIL1750A_CS_C, mmio_lbl)
            asm.br(ram_lbl)
            asm.label(mmio_lbl)
            asm.sim(1, MMIO_BASE)
            asm.xio(2, 0x0000, 1)
            asm.br(done_lbl)
            asm.label(ram_lbl)
            asm.stx(2, 0, 1)
            asm.label(done_lbl)
            continue

        raise _UnsupportedRecompileOp(f"Unsupported ARM64 op for MIL-STD-1750A at 0x{va:x}: {mn} {ins.op_str}")

    # Data area: vregs[32] + embedded .rodata (1 byte per 16-bit word)
    asm.label("vregs").dw([0] * 32)
    for _va_lo, _va_hi, ro_lbl, raw in rodata_labels:
        asm.label(ro_lbl).dw([b & 0xFF for b in raw])

    payload, labels = asm.finish()
    return package_mil1750a_bin(payload, entry_va=labels["mil1750a_entry"], load_addr=MIL1750A_LOAD_ADDR_DEFAULT)


def build_mil1750a_target(
    src: Union[LoadedDriver, LiftResult],
    out_dir: Union[str, Path] = ".",
) -> Mil1750aTargetAudit:
    """Recompile a driver into an authentic MIL-STD-1750A `MIL1750A_BIN` avionics image."""
    od = Path(out_dir)
    od.mkdir(parents=True, exist_ok=True)
    drv, src_arch, drv_name, c_source = _extract_source_driver_and_c(src)
    pfx = _sanitize_ident(drv_name, "mil1750a")
    out_path = od / f"{pfx}_mil1750a.bin"
    c_path = od / f"{pfx}_mil1750a.c"
    c_path.write_text(c_source, encoding="utf-8")

    native_ok = False
    reason = ""
    errors: List[str] = []
    if drv is not None and drv.arch == "arm64":
        try:
            bin_bytes = _translate_arm64_to_mil1750a(drv)
            native_ok = True
        except _UnsupportedRecompileOp as exc:
            reason = str(exc)
            bin_bytes = b""
    else:
        reason = f"source arch {src_arch!r} outside direct AArch64->MIL-STD-1750A scope"
        bin_bytes = b""

    if not native_ok:
        stub = Mil1750aAsm(origin_word=MIL1750A_LOAD_ADDR_DEFAULT)
        stub.label("stub").lim(0, 0xFFFF).urs(15)
        pl, lbls = stub.finish()
        bin_bytes = package_mil1750a_bin(pl, entry_va=lbls["stub"], load_addr=MIL1750A_LOAD_ADDR_DEFAULT)

    try:
        parse_mil1750a_bin(bin_bytes, name=out_path.name)
    except ValueError as exc:
        errors.append(str(exc))

    out_path.write_bytes(bin_bytes)
    note = (
        f"Native MIL-STD-1750A machine code recompiled directly from {src_arch} into MIL1750A_BIN ({len(bin_bytes)} B)."
        if native_ok
        else f"Portable MIL1750A_BIN envelope + lifted C emitted ({reason})."
    )
    return Mil1750aTargetAudit(
        path=str(out_path),
        target="mil1750a_avionics",
        source_arch=src_arch,
        format="MIL1750A_BIN",
        size_bytes=len(bin_bytes),
        sha256=hashlib.sha256(bin_bytes).hexdigest(),
        native_mil1750a_recompiled=native_ok,
        c_source_path=str(c_path),
        activation_note=note,
        valid=(len(errors) == 0),
        errors=errors,
    )


def _run_mil1750a_ref_avionics(drv: LoadedDriver, *, present: bool = True) -> Dict[str, Any]:
    dev = Mil1553bAndNe2kModel(present=present)
    cpu = Mil1750aRefCPU(
        bytes(drv.image),
        load_addr=drv.image_base,
        xio_in=dev.xio_in,
        xio_out=dev.xio_out,
    )
    tr = cpu.run(drv.entry_va)
    return {
        "r0": tr["r"][0],
        "sw": tr["sw"],
        "fault": tr["fault"],
        "insn_count": tr["insn_count"],
        "bus_1553_cmds": list(dev.bus_1553_cmds),
        "bus_1553_data": list(dev.bus_1553_data),
        "init_regs_match": dev.nic.init_regs_match(),
        "tx_kicked": dev.nic.tx_kicked,
        "tx_frames_raw": dev.nic.tx_frames,
        "tx_frame_count": len(dev.nic.tx_frames),
    }


def _run_mil1750a_arm64_avionics(lift: LiftResult, *, present: bool = True) -> Dict[str, Any]:
    pfx = lift.prefix
    upfx = pfx.upper()
    c_src = f'''#include <stdio.h>
#include <string.h>

{lift.c_source}

typedef struct av_dev {{
    int present;
    uint16_t cmds[16];
    int cmd_count;
    uint16_t data[32];
    int data_count;
    uint8_t regs[16];
    uint8_t sram[65536];
    uint16_t dma_addr;
    uint16_t dma_rem;
    int tx_kicked;
    int tx_count;
    uint8_t last_frame[1536];
    uint16_t last_len;
}} av_dev_t;

static uint32_t av_xio_in(janus_bus_t *bus, uint16_t ch, int width) {{
    (void)width;
    av_dev_t *d = (av_dev_t *)bus->user_ctx;
    if (!d->present) return 0xFFFFu;
    if (ch == 0x0102u) return 0x{MIL1553B_STATUS_RT3_OK:04X}u;
    if (ch < 16u) {{
        if (ch == 7u) return d->regs[7] & 0x7Fu;
        return d->regs[ch];
    }}
    return 0xFFFFu;
}}

static void av_xio_out(janus_bus_t *bus, uint16_t ch, uint32_t val, int width) {{
    (void)width;
    av_dev_t *d = (av_dev_t *)bus->user_ctx;
    if (!d->present) return;
    if (ch == 0x0100u) {{
        if (d->cmd_count < 16) d->cmds[d->cmd_count++] = (uint16_t)(val & 0xFFFFu);
        return;
    }}
    if (ch == 0x0101u) {{
        if (d->data_count < 32) d->data[d->data_count++] = (uint16_t)(val & 0xFFFFu);
        return;
    }}
    if (ch < 16u) {{
        uint8_t b = (uint8_t)(val & 0xFFu);
        d->regs[ch] = b;
        if (ch == 0u) {{
            if ((b & 0x38u) == 0x10u) {{
                d->dma_addr = (uint16_t)(d->regs[8] | ((uint16_t)d->regs[9] << 8));
                d->dma_rem = (uint16_t)(d->regs[10] | ((uint16_t)d->regs[11] << 8));
            }}
            if ((b & 0x06u) == 0x06u) {{
                d->tx_kicked = 1;
                uint16_t ta = (uint16_t)((uint16_t)d->regs[4] << 8);
                uint16_t tl = (uint16_t)(d->regs[5] | ((uint16_t)d->regs[6] << 8));
                if (tl > 0u && tl <= 1536u && (uint32_t)ta + tl <= 65536u) {{
                    memcpy(d->last_frame, &d->sram[ta], tl);
                    d->last_len = tl;
                    d->tx_count++;
                }}
            }}
        }} else if (ch == 15u) {{
            if (d->dma_rem > 0u) {{
                d->sram[d->dma_addr++] = b;
                d->dma_rem--;
            }}
        }}
    }}
}}

int main(void) {{
    static uint8_t ram[131072];
    static av_dev_t dev;
    memset(ram, 0, sizeof(ram));
    memset(&dev, 0, sizeof(dev));
    dev.present = {1 if present else 0};
    memcpy(&ram[{upfx}_LOAD_WORD_BASE * 2u], {pfx}_image_bytes, {upfx}_IMAGE_BYTES);

    janus_bus_t bus;
    memset(&bus, 0, sizeof(bus));
    bus.user_ctx = &dev;
    bus.port_in = av_xio_in;
    bus.port_out = av_xio_out;
    janus_bus_map(&bus, 0u, sizeof(ram), ram, JANUS_MEM_RAM);

    janus_mil1750a_cpu_t cpu;
    memset(&cpu, 0, sizeof(cpu));
    cpu.r[15] = 0x{MIL1750A_SP_INIT:04X}u;
    cpu.bus = &bus;
    {pfx}_call(&cpu, {upfx}_ENTRY_VA);

    int init_ok = (dev.regs[1]==0x46 && dev.regs[2]==0x80 && dev.regs[3]==0x46
                   && dev.regs[12]==0x04 && dev.regs[13]==0x00 && dev.regs[14]==0x48);
    printf("META %u %u %u %u %d %d %d %u %d %d\\n",
           cpu.r[0], cpu.fault, bus.fault_count, bus.trap_count,
           init_ok, dev.tx_kicked, dev.tx_count, dev.last_len,
           dev.cmd_count, dev.data_count);
    printf("BUS1553");
    for (int i = 0; i < dev.cmd_count; ++i) printf(" C:%04x", dev.cmds[i]);
    for (int i = 0; i < dev.data_count; ++i) printf(" D:%04x", dev.data[i]);
    printf("\\n");
    printf("FRAME ");
    for (uint16_t i = 0; i < dev.last_len; ++i) printf("%02x", dev.last_frame[i]);
    printf("\\n");
    return 0;
}}
'''
    with tempfile.TemporaryDirectory(prefix="janus_1750a_arm64_") as td:
        bin_path = Path(td) / f"{pfx}_run"
        _compile_arm64_c(c_src, bin_path)
        out = _run_native_bin(bin_path)

    meta = [l for l in out.splitlines() if l.startswith("META ")][0].split()
    bus_line = [l for l in out.splitlines() if l.startswith("BUS1553")][0].split()[1:]
    frame_line = [l for l in out.splitlines() if l.startswith("FRAME ")][0]
    hex_str = frame_line[len("FRAME "):].strip()
    cmds = [int(t[2:], 16) for t in bus_line if t.startswith("C:")]
    data = [int(t[2:], 16) for t in bus_line if t.startswith("D:")]
    return {
        "r0": int(meta[1]),
        "fault": int(meta[2]),
        "bus_faults": int(meta[3]),
        "bus_traps": int(meta[4]),
        "init_regs_match": bool(int(meta[5])),
        "tx_kicked": bool(int(meta[6])),
        "tx_count": int(meta[7]),
        "tx_len": int(meta[8]),
        "bus_1553_cmds": cmds,
        "bus_1553_data": data,
        "tx_frame_raw": bytes.fromhex(hex_str) if hex_str else b"",
    }


# ============================================================================
# ============================================================================
# Unified Verifier for ISAs #25 (mcs51), #26 (tms320), and #27 (mil1750a)
# ============================================================================
# ============================================================================

def verify_dsp_and_avionics_isas() -> Dict[str, Any]:
    """Verify Intel 8051 (ISA #25), TI TMS320 (ISA #26), and MIL-STD-1750A (ISA #27) end-to-end."""
    from .pdp11_unix_reversible import (
        SENTINEL_MODERN_TO_PDP11V7,
        build_modern_arm64_unix_ne2000_drv,
        expected_modern_arm64_arp_frame,
    )

    exp_mcs51 = expected_mcs51_arp_frame()
    exp_tms320 = expected_tms320_arp_frame()
    exp_1750a = expected_mil1750a_arp_frame()
    exp_mod = expected_modern_arm64_arp_frame()

    # 1. All 3 8-Case Differential/Semantic Certifiers + Mutation Controls
    c_mcs = certify_mcs51_semantics(inject_mutation=False)
    c_mcs_mut = certify_mcs51_semantics(inject_mutation=True)
    c_mcs.mutation_caught = c_mcs_mut.cases_failed > 0
    mcs_cert_ok = (c_mcs.cases_tested == 8 and c_mcs.cases_passed == 8 and c_mcs.cases_failed == 0 and c_mcs.mutation_caught)

    c_tms = certify_tms320_semantics(inject_mutation=False)
    c_tms_mut = certify_tms320_semantics(inject_mutation=True)
    c_tms.mutation_caught = c_tms_mut.cases_failed > 0
    tms_cert_ok = (c_tms.cases_tested == 8 and c_tms.cases_passed == 8 and c_tms.cases_failed == 0 and c_tms.mutation_caught)

    c_1750 = certify_mil1750a_semantics(inject_mutation=False)
    c_1750_mut = certify_mil1750a_semantics(inject_mutation=True)
    c_1750.mutation_caught = c_1750_mut.cases_failed > 0
    mil_cert_ok = (c_1750.cases_tested == 8 and c_1750.cases_passed == 8 and c_1750.cases_failed == 0 and c_1750.mutation_caught)

    # 2. Sample #1: Intel 8051 / MCS-51 Firmware ROM (DP8390/NE2000 XDATA MMIO)
    mcs_raw = build_sample_mcs51_rom(mutate_break_io=False)
    mcs_drv = parse_mcs51_rom(mcs_raw, name="mcs51_ne2k.8051")
    mcs_lift = lift_mcs51_driver(mcs_drv, prefix="sample_mcs51", strict=True)
    mcs_ref = _run_mcs51_ref_ne2k(mcs_drv, card_present=True)
    mcs_ref_abs = _run_mcs51_ref_ne2k(mcs_drv, card_present=False)
    mcs_arm = _run_mcs51_arm64_ne2k(mcs_lift, card_present=True)
    mcs_arm_abs = _run_mcs51_arm64_ne2k(mcs_lift, card_present=False)
    mcs_mut_drv = parse_mcs51_rom(build_sample_mcs51_rom(mutate_break_io=True), name="mcs51_ne2k_mut.8051")
    mcs_mut_arm = _run_mcs51_arm64_ne2k(lift_mcs51_driver(mcs_mut_drv, prefix="sample_mcs51_mut", strict=True), card_present=True)

    mcs_sample_ok = (
        mcs_drv.fmt == "MCS51_ROM" and mcs_drv.arch == "mcs51"
        and len(mcs_lift.unsupported) == 0
        and mcs_ref["fault"] == 0 and mcs_ref["ret16"] == 60
        and mcs_ref["tx_frames_raw"] == [exp_mcs51]
        and mcs_ref_abs["ret16"] == 0xFFFF and mcs_ref_abs["tx_frame_count"] == 0
        and mcs_arm["fault"] == 0 and mcs_arm["bus_faults"] == 0 and mcs_arm["bus_traps"] == 0
        and mcs_arm["ret16"] == 60 and mcs_arm["init_regs_match"] and mcs_arm["tx_kicked"]
        and mcs_arm["tx_frame_raw"] == exp_mcs51
        and MCS51_ARP_SENTINEL in mcs_arm["tx_frame_raw"]
        and mcs_arm_abs["ret16"] == 0xFFFF and mcs_arm_abs["tx_count"] == 0
        and not mcs_mut_arm["tx_kicked"] and mcs_mut_arm["tx_count"] == 0
    )

    # 3. Sample #2: TI TMS320 Medical Ultrasound Doppler MAC Filter + NE2000
    tms_raw = build_sample_tms320_ultrasound_coff(mutate_break_io=False)
    tms_drv = parse_ti_coff_tms320(tms_raw, name="tms320_ultrasound.out")
    tms_lift = lift_tms320_driver(tms_drv, prefix="sample_tms320", strict=True)
    tms_ref = _run_tms320_ref_ne2k(tms_drv, card_present=True)
    tms_ref_abs = _run_tms320_ref_ne2k(tms_drv, card_present=False)
    tms_arm = _run_tms320_arm64_ne2k(tms_lift, card_present=True)
    tms_arm_abs = _run_tms320_arm64_ne2k(tms_lift, card_present=False)
    tms_mut_drv = parse_ti_coff_tms320(build_sample_tms320_ultrasound_coff(mutate_break_io=True), name="tms320_mut.out")
    tms_mut_arm = _run_tms320_arm64_ne2k(lift_tms320_driver(tms_mut_drv, prefix="sample_tms320_mut", strict=True), card_present=True)

    tms_sample_ok = (
        tms_drv.fmt == "TI_COFF_TMS320" and tms_drv.arch == "tms320"
        and len(tms_lift.unsupported) == 0
        and tms_ref["fault"] == 0 and tms_ref["acc"] == 60
        and tms_ref["doppler_mac"] == TMS320_DOPPLER_EXPECTED_MAC
        and tms_ref["doppler_envelope"] == TMS320_DOPPLER_EXPECTED_ENVELOPE
        and tms_ref["tx_frames_raw"] == [exp_tms320]
        and tms_ref_abs["acc"] == 0xFFFF and tms_ref_abs["tx_frame_count"] == 0
        and tms_arm["fault"] == 0 and tms_arm["bus_faults"] == 0 and tms_arm["bus_traps"] == 0
        and tms_arm["acc"] == 60 and tms_arm["init_regs_match"] and tms_arm["tx_kicked"]
        and tms_arm["doppler_mac"] == TMS320_DOPPLER_EXPECTED_MAC
        and tms_arm["doppler_envelope"] == TMS320_DOPPLER_EXPECTED_ENVELOPE
        and tms_arm["tx_frame_raw"] == exp_tms320
        and TMS320_ARP_SENTINEL in tms_arm["tx_frame_raw"]
        and tms_arm_abs["acc"] == 0xFFFF and tms_arm_abs["tx_count"] == 0
        and not tms_mut_arm["tx_kicked"] and tms_mut_arm["tx_count"] == 0
    )

    # 4. Sample #3: MIL-STD-1750A Avionics (MIL-STD-1553B Bus + NE2000)
    mil_raw = build_sample_mil1750a_avionics(mutate_break_io=False)
    mil_drv = parse_mil1750a_bin(mil_raw, name="mil1750a_avionics.bin")
    mil_lift = lift_mil1750a_driver(mil_drv, prefix="sample_mil1750a", strict=True)
    mil_ref = _run_mil1750a_ref_avionics(mil_drv, present=True)
    mil_ref_abs = _run_mil1750a_ref_avionics(mil_drv, present=False)
    mil_arm = _run_mil1750a_arm64_avionics(mil_lift, present=True)
    mil_arm_abs = _run_mil1750a_arm64_avionics(mil_lift, present=False)
    mil_mut_drv = parse_mil1750a_bin(build_sample_mil1750a_avionics(mutate_break_io=True), name="mil1750a_mut.bin")
    mil_mut_arm = _run_mil1750a_arm64_avionics(lift_mil1750a_driver(mil_mut_drv, prefix="sample_mil1750a_mut", strict=True), present=True)

    mil_sample_ok = (
        mil_drv.fmt == "MIL1750A_BIN" and mil_drv.arch == "mil1750a"
        and len(mil_lift.unsupported) == 0
        and mil_ref["fault"] == 0 and mil_ref["r0"] == 60
        and mil_ref["bus_1553_cmds"] == [MIL1553B_CMD_RT3_SA5_WC4]
        and mil_ref["bus_1553_data"] == list(MIL1553B_TELEMETRY_WORDS)
        and mil_ref["tx_frames_raw"] == [exp_1750a]
        and mil_ref_abs["r0"] == 0xFFFF and mil_ref_abs["tx_frame_count"] == 0
        and mil_arm["fault"] == 0 and mil_arm["bus_faults"] == 0 and mil_arm["bus_traps"] == 0
        and mil_arm["r0"] == 60 and mil_arm["init_regs_match"] and mil_arm["tx_kicked"]
        and mil_arm["bus_1553_cmds"] == [MIL1553B_CMD_RT3_SA5_WC4]
        and mil_arm["bus_1553_data"] == list(MIL1553B_TELEMETRY_WORDS)
        and mil_arm["tx_frame_raw"] == exp_1750a
        and MIL1750A_ARP_SENTINEL in mil_arm["tx_frame_raw"]
        and mil_arm_abs["r0"] == 0xFFFF and mil_arm_abs["tx_count"] == 0
        and not mil_mut_arm["tx_kicked"] and mil_mut_arm["tx_count"] == 0
    )

    # 5. Native ARM64 -> 8051 / TMS320 / MIL-STD-1750A Recompilation + Roundtrip Lift + Live ARM64
    with tempfile.TemporaryDirectory(prefix="janus_dsp_av_recomp_") as td:
        od = Path(td)
        mod_raw = build_modern_arm64_unix_ne2000_drv(mutate_break_io=False)
        mod_drv = load_driver_bytes(mod_raw, name="modern_arm64_ne2k")
        mod_mut_raw = build_modern_arm64_unix_ne2000_drv(mutate_break_io=True)
        mod_mut_drv = load_driver_bytes(mod_mut_raw, name="modern_arm64_ne2k_mut")

        # 5a. ARM64 -> Intel 8051 MCS51_ROM
        mcs_audit = build_mcs51_8051_target(mod_drv, out_dir=od / "mcs51")
        mcs_rt_drv = parse_mcs51_rom(Path(mcs_audit.path).read_bytes(), name="rt_mcs51.8051")
        mcs_rt_lift = lift_mcs51_driver(mcs_rt_drv, prefix="rt_mcs51", strict=True)
        mcs_rt_ref = _run_mcs51_ref_ne2k(mcs_rt_drv, card_present=True)
        mcs_rt_arm = _run_mcs51_arm64_ne2k(mcs_rt_lift, card_present=True)
        mcs_rt_arm_abs = _run_mcs51_arm64_ne2k(mcs_rt_lift, card_present=False)
        mcs_mut_audit = build_mcs51_8051_target(mod_mut_drv, out_dir=od / "mcs51_mut")
        mcs_mut_rt_ref = _run_mcs51_ref_ne2k(parse_mcs51_rom(Path(mcs_mut_audit.path).read_bytes()), card_present=True)
        mcs_fb_audit = build_mcs51_8051_target(mcs_lift, out_dir=od / "mcs51_fb")

        arm64_to_mcs51_ok = (
            mcs_audit.valid and mcs_audit.native_mcs51_recompiled
            and len(mcs_rt_lift.unsupported) == 0
            and mcs_rt_ref["fault"] == 0 and mcs_rt_ref["ret16"] == 60
            and mcs_rt_ref["tx_frames_raw"] == [exp_mod]
            and mcs_rt_arm["fault"] == 0 and mcs_rt_arm["bus_faults"] == 0 and mcs_rt_arm["bus_traps"] == 0
            and mcs_rt_arm["ret16"] == 60 and mcs_rt_arm["init_regs_match"] and mcs_rt_arm["tx_kicked"]
            and mcs_rt_arm["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in mcs_rt_arm["tx_frame_raw"]
            and mcs_rt_arm_abs["ret16"] == 0xFFFF and mcs_rt_arm_abs["tx_count"] == 0
            and mcs_mut_audit.native_mcs51_recompiled
            and not mcs_mut_rt_ref["tx_kicked"] and mcs_mut_rt_ref["tx_frame_count"] == 0
            and mcs_fb_audit.valid and (not mcs_fb_audit.native_mcs51_recompiled)
        )

        # 5b. ARM64 -> TI COFF TMS320
        tms_audit = build_tms320_coff_target(mod_drv, out_dir=od / "tms320")
        tms_rt_drv = parse_ti_coff_tms320(Path(tms_audit.path).read_bytes(), name="rt_tms320.out")
        tms_rt_lift = lift_tms320_driver(tms_rt_drv, prefix="rt_tms320", strict=True)
        tms_rt_ref = _run_tms320_ref_ne2k(tms_rt_drv, card_present=True)
        tms_rt_arm = _run_tms320_arm64_ne2k(tms_rt_lift, card_present=True)
        tms_rt_arm_abs = _run_tms320_arm64_ne2k(tms_rt_lift, card_present=False)
        tms_mut_audit = build_tms320_coff_target(mod_mut_drv, out_dir=od / "tms320_mut")
        tms_mut_rt_ref = _run_tms320_ref_ne2k(parse_ti_coff_tms320(Path(tms_mut_audit.path).read_bytes()), card_present=True)
        tms_fb_audit = build_tms320_coff_target(tms_lift, out_dir=od / "tms320_fb")

        arm64_to_tms320_ok = (
            tms_audit.valid and tms_audit.native_tms320_recompiled
            and tms_audit.magic == TI_COFF2_MAGIC and tms_audit.target_id == TI_COFF_TARGET_TMS320C2X
            and len(tms_rt_lift.unsupported) == 0
            and tms_rt_ref["fault"] == 0 and tms_rt_ref["acc"] == 60
            and tms_rt_ref["tx_frames_raw"] == [exp_mod]
            and tms_rt_arm["fault"] == 0 and tms_rt_arm["bus_faults"] == 0 and tms_rt_arm["bus_traps"] == 0
            and tms_rt_arm["acc"] == 60 and tms_rt_arm["init_regs_match"] and tms_rt_arm["tx_kicked"]
            and tms_rt_arm["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in tms_rt_arm["tx_frame_raw"]
            and tms_rt_arm_abs["acc"] == 0xFFFF and tms_rt_arm_abs["tx_count"] == 0
            and tms_mut_audit.native_tms320_recompiled
            and not tms_mut_rt_ref["tx_kicked"] and tms_mut_rt_ref["tx_frame_count"] == 0
            and tms_fb_audit.valid and (not tms_fb_audit.native_tms320_recompiled)
        )

        # 5c. ARM64 -> MIL-STD-1750A MIL1750A_BIN
        mil_audit = build_mil1750a_target(mod_drv, out_dir=od / "mil1750a")
        mil_rt_drv = parse_mil1750a_bin(Path(mil_audit.path).read_bytes(), name="rt_mil1750a.bin")
        mil_rt_lift = lift_mil1750a_driver(mil_rt_drv, prefix="rt_mil1750a", strict=True)
        mil_rt_ref = _run_mil1750a_ref_avionics(mil_rt_drv, present=True)
        mil_rt_arm = _run_mil1750a_arm64_avionics(mil_rt_lift, present=True)
        mil_rt_arm_abs = _run_mil1750a_arm64_avionics(mil_rt_lift, present=False)
        mil_mut_audit = build_mil1750a_target(mod_mut_drv, out_dir=od / "mil1750a_mut")
        mil_mut_rt_ref = _run_mil1750a_ref_avionics(parse_mil1750a_bin(Path(mil_mut_audit.path).read_bytes()), present=True)
        mil_fb_audit = build_mil1750a_target(mil_lift, out_dir=od / "mil1750a_fb")

        arm64_to_mil1750a_ok = (
            mil_audit.valid and mil_audit.native_mil1750a_recompiled
            and len(mil_rt_lift.unsupported) == 0
            and mil_rt_ref["fault"] == 0 and mil_rt_ref["r0"] == 60
            and mil_rt_ref["tx_frames_raw"] == [exp_mod]
            and mil_rt_arm["fault"] == 0 and mil_rt_arm["bus_faults"] == 0 and mil_rt_arm["bus_traps"] == 0
            and mil_rt_arm["r0"] == 60 and mil_rt_arm["init_regs_match"] and mil_rt_arm["tx_kicked"]
            and mil_rt_arm["tx_frame_raw"] == exp_mod
            and SENTINEL_MODERN_TO_PDP11V7 in mil_rt_arm["tx_frame_raw"]
            and mil_rt_arm_abs["r0"] == 0xFFFF and mil_rt_arm_abs["tx_count"] == 0
            and mil_mut_audit.native_mil1750a_recompiled
            and not mil_mut_rt_ref["tx_kicked"] and mil_mut_rt_ref["tx_frame_count"] == 0
            and mil_fb_audit.valid and (not mil_fb_audit.native_mil1750a_recompiled)
        )

    # 6. 3/3 Format/Magic/Checksum Mutation Controls + 3/3 Strict Fail-Closed Opcode Controls
    corrupt_mcs51_caught = False
    try:
        bad = bytearray(mcs_raw)
        bad[18] ^= 0xFF  # corrupt ROM checksum
        parse_mcs51_rom(bytes(bad))
    except ValueError:
        corrupt_mcs51_caught = True

    corrupt_tms320_caught = False
    try:
        bad = bytearray(tms_raw)
        bad[20] ^= 0xFF  # corrupt TI COFF target_id
        parse_ti_coff_tms320(bytes(bad))
    except ValueError:
        corrupt_tms320_caught = True

    corrupt_mil1750a_caught = False
    try:
        bad = bytearray(mil_raw)
        bad[15] ^= 0xFF  # corrupt MIL1750A_BIN checksum
        parse_mil1750a_bin(bytes(bad))
    except ValueError:
        corrupt_mil1750a_caught = True

    strict_mcs51_caught = False
    try:
        bad_drv = parse_mcs51_rom(package_mcs51_rom(b"\xA5"))
        lift_mcs51_driver(bad_drv, strict=True)
    except UnsupportedInstructionError:
        strict_mcs51_caught = True

    strict_tms320_caught = False
    try:
        bad_drv = parse_ti_coff_tms320(package_ti_coff_tms320(b"\xFF\xFF", b"", entry_word=0))
        lift_tms320_driver(bad_drv, strict=True)
    except UnsupportedInstructionError:
        strict_tms320_caught = True

    strict_mil1750a_caught = False
    try:
        bad_drv = parse_mil1750a_bin(package_mil1750a_bin(b"\xFF\x00"))
        lift_mil1750a_driver(bad_drv, strict=True)
    except UnsupportedInstructionError:
        strict_mil1750a_caught = True

    controls_ok = (
        corrupt_mcs51_caught and corrupt_tms320_caught and corrupt_mil1750a_caught
        and strict_mcs51_caught and strict_tms320_caught and strict_mil1750a_caught
    )

    all_passed = bool(
        mcs_cert_ok and tms_cert_ok and mil_cert_ok
        and mcs_sample_ok and tms_sample_ok and mil_sample_ok
        and arm64_to_mcs51_ok and arm64_to_tms320_ok and arm64_to_mil1750a_ok
        and controls_ok
    )

    return {
        "all_passed": all_passed,
        "rosetta_disabled": os.environ.get("JANUS_NO_ROSETTA") == "1",
        "certifiers": {
            "mcs51": {"passed": mcs_cert_ok, **asdict(c_mcs), "mutation_cases_failed": c_mcs_mut.cases_failed},
            "tms320": {"passed": tms_cert_ok, **asdict(c_tms), "mutation_cases_failed": c_tms_mut.cases_failed},
            "mil1750a": {"passed": mil_cert_ok, **asdict(c_1750), "mutation_cases_failed": c_1750_mut.cases_failed},
        },
        "samples": {
            "mcs51_8051_rom": {
                "passed": mcs_sample_ok,
                "size_bytes": len(mcs_raw),
                "blocks_lifted": mcs_lift.block_count,
                "insns_lifted": mcs_lift.insn_count,
                "unsupported_count": len(mcs_lift.unsupported),
                "ref_ret16": mcs_ref["ret16"],
                "arm64_ret16": mcs_arm["ret16"],
                "arm64_faults": mcs_arm["fault"] + mcs_arm["bus_faults"],
                "arm64_frame_len": mcs_arm["tx_len"],
                "sentinel_verified": MCS51_ARP_SENTINEL in mcs_arm["tx_frame_raw"],
                "absent_tx_count": mcs_arm_abs["tx_count"],
                "mutated_tx_count": mcs_mut_arm["tx_count"],
            },
            "tms320_dsp_coff": {
                "passed": tms_sample_ok,
                "size_bytes": len(tms_raw),
                "blocks_lifted": tms_lift.block_count,
                "insns_lifted": tms_lift.insn_count,
                "unsupported_count": len(tms_lift.unsupported),
                "doppler_mac_expected": TMS320_DOPPLER_EXPECTED_MAC,
                "doppler_mac_ref": tms_ref["doppler_mac"],
                "doppler_mac_arm64": tms_arm["doppler_mac"],
                "doppler_envelope_expected": TMS320_DOPPLER_EXPECTED_ENVELOPE,
                "doppler_envelope_arm64": tms_arm["doppler_envelope"],
                "arm64_acc": tms_arm["acc"],
                "arm64_faults": tms_arm["fault"] + tms_arm["bus_faults"],
                "arm64_frame_len": tms_arm["tx_len"],
                "sentinel_verified": TMS320_ARP_SENTINEL in tms_arm["tx_frame_raw"],
                "absent_tx_count": tms_arm_abs["tx_count"],
                "mutated_tx_count": tms_mut_arm["tx_count"],
            },
            "mil1750a_avionics": {
                "passed": mil_sample_ok,
                "size_bytes": len(mil_raw),
                "blocks_lifted": mil_lift.block_count,
                "insns_lifted": mil_lift.insn_count,
                "unsupported_count": len(mil_lift.unsupported),
                "bus_1553_cmds": mil_arm["bus_1553_cmds"],
                "bus_1553_data": mil_arm["bus_1553_data"],
                "arm64_r0": mil_arm["r0"],
                "arm64_faults": mil_arm["fault"] + mil_arm["bus_faults"],
                "arm64_frame_len": mil_arm["tx_len"],
                "sentinel_verified": MIL1750A_ARP_SENTINEL in mil_arm["tx_frame_raw"],
                "absent_tx_count": mil_arm_abs["tx_count"],
                "mutated_tx_count": mil_mut_arm["tx_count"],
            },
        },
        "native_arm64_recompilations": {
            "arm64_to_mcs51": {
                "passed": arm64_to_mcs51_ok,
                "native_mcs51_recompiled": mcs_audit.native_mcs51_recompiled,
                "size_bytes": mcs_audit.size_bytes,
                "blocks_lifted": mcs_rt_lift.block_count,
                "insns_lifted": mcs_rt_lift.insn_count,
                "unsupported_count": len(mcs_rt_lift.unsupported),
                "bit_exact_roundtrip": mcs_rt_arm["tx_frame_raw"] == exp_mod,
                "absent_tx_count": mcs_rt_arm_abs["tx_count"],
                "mutated_tx_count": mcs_mut_rt_ref["tx_frame_count"],
            },
            "arm64_to_tms320": {
                "passed": arm64_to_tms320_ok,
                "native_tms320_recompiled": tms_audit.native_tms320_recompiled,
                "size_bytes": tms_audit.size_bytes,
                "blocks_lifted": tms_rt_lift.block_count,
                "insns_lifted": tms_rt_lift.insn_count,
                "unsupported_count": len(tms_rt_lift.unsupported),
                "bit_exact_roundtrip": tms_rt_arm["tx_frame_raw"] == exp_mod,
                "absent_tx_count": tms_rt_arm_abs["tx_count"],
                "mutated_tx_count": tms_mut_rt_ref["tx_frame_count"],
            },
            "arm64_to_mil1750a": {
                "passed": arm64_to_mil1750a_ok,
                "native_mil1750a_recompiled": mil_audit.native_mil1750a_recompiled,
                "size_bytes": mil_audit.size_bytes,
                "blocks_lifted": mil_rt_lift.block_count,
                "insns_lifted": mil_rt_lift.insn_count,
                "unsupported_count": len(mil_rt_lift.unsupported),
                "bit_exact_roundtrip": mil_rt_arm["tx_frame_raw"] == exp_mod,
                "absent_tx_count": mil_rt_arm_abs["tx_count"],
                "mutated_tx_count": mil_mut_rt_ref["tx_frame_count"],
            },
        },
        "negative_controls": {
            "passed": controls_ok,
            "corrupt_mcs51_checksum_caught": corrupt_mcs51_caught,
            "corrupt_tms320_target_id_caught": corrupt_tms320_caught,
            "corrupt_mil1750a_checksum_caught": corrupt_mil1750a_caught,
            "strict_mcs51_unknown_opcode_caught": strict_mcs51_caught,
            "strict_tms320_unknown_opcode_caught": strict_tms320_caught,
            "strict_mil1750a_unknown_opcode_caught": strict_mil1750a_caught,
        },
    }


__all__ = [
    # ISA #25: Intel 8051 / MCS-51
    "MCS51_CY",
    "MCS51_AC",
    "MCS51_OV",
    "MCS51_P",
    "MCS51_RET_SENTINEL",
    "MCS51_CODE_BUS_BASE",
    "MCS51_XDATA_NE2K_BASE",
    "MCS51_ROM_MAGIC",
    "MCS51_ARP_SENTINEL",
    "MCS51_RUNTIME_C",
    "DecodedMcs51Insn",
    "decode_mcs51_insn",
    "discover_mcs51_blocks",
    "lift_mcs51_driver",
    "Mcs51Asm",
    "Mcs51RefCPU",
    "package_mcs51_rom",
    "parse_mcs51_rom",
    "expected_mcs51_arp_frame",
    "build_sample_mcs51_rom",
    "certify_mcs51_semantics",
    "Mcs51TargetAudit",
    "build_mcs51_8051_target",
    # ISA #26: Texas Instruments TMS320 Fixed-Point DSP
    "TI_COFF2_MAGIC",
    "TI_COFF_TARGET_TMS320C2X",
    "TMS320_RET_SENTINEL",
    "TMS320_DOPPLER_SAMPLES",
    "TMS320_DOPPLER_COEFFS",
    "TMS320_DOPPLER_EXPECTED_MAC",
    "TMS320_DOPPLER_EXPECTED_ENVELOPE",
    "TMS320_ARP_SENTINEL",
    "TMS320_RUNTIME_C",
    "DecodedTms320Insn",
    "decode_tms320_insn",
    "discover_tms320_blocks",
    "lift_tms320_driver",
    "Tms320Asm",
    "Tms320RefCPU",
    "package_ti_coff_tms320",
    "parse_ti_coff_tms320",
    "expected_tms320_arp_frame",
    "build_sample_tms320_ultrasound_coff",
    "certify_tms320_semantics",
    "Tms320TargetAudit",
    "build_tms320_coff_target",
    # ISA #27: MIL-STD-1750A Avionics
    "MIL1750A_CS_C",
    "MIL1750A_CS_P",
    "MIL1750A_CS_Z",
    "MIL1750A_CS_N",
    "MIL1750A_RET_SENTINEL",
    "MIL1750A_BIN_MAGIC",
    "MIL1553B_CMD_RT3_SA5_WC4",
    "MIL1553B_STATUS_RT3_OK",
    "MIL1553B_TELEMETRY_WORDS",
    "MIL1750A_ARP_SENTINEL",
    "MIL1750A_RUNTIME_C",
    "DecodedMil1750aInsn",
    "decode_mil1750a_insn",
    "discover_mil1750a_blocks",
    "lift_mil1750a_driver",
    "Mil1750aAsm",
    "Mil1750aRefCPU",
    "package_mil1750a_bin",
    "parse_mil1750a_bin",
    "expected_mil1750a_arp_frame",
    "Mil1553bAndNe2kModel",
    "build_sample_mil1750a_avionics",
    "certify_mil1750a_semantics",
    "Mil1750aTargetAudit",
    "build_mil1750a_target",
    # Unified verifier
    "Dp8390DeviceModel",
    "verify_dsp_and_avionics_isas",
]


if __name__ == "__main__":
    summary = verify_dsp_and_avionics_isas()
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary["all_passed"] else 1)
